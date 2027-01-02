package maildomain

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Issuers write every certificate that browsers accept into public logs. A
// certificate that nobody in the company asked for means that somebody else
// controls a name of it, or wants to pretend so.

const (
	certificateAnswer = 64 << 20
	certificatePages  = 8 // Cert Spotter allows ten questions an hour without an account
	maxCertificates   = 50_000
	maxRemembered     = 100_000 // names in the file
)

// Certificates searches the logs through two public services. They learn which
// domain somebody looks at, so only an option may ask them.
type Certificates struct {
	spotter, crtsh string
	client         *http.Client
	pause          time.Duration // before crt.sh is asked again
}

// NewCertificates asks nobody yet.
func NewCertificates() *Certificates {
	return newCertificates("https://api.certspotter.com", "https://crt.sh", publicOnly)
}

func newCertificates(spotter, crtsh string, allowed func(netip.Addr) bool) *Certificates {
	return &Certificates{spotter: spotter, crtsh: crtsh, client: registryClient(90*time.Second, allowed), pause: 10 * time.Second}
}

// Certificate is one that has not ended.
type Certificate struct {
	Names  []string  `json:"names"` // only those of the domain that was asked about
	Issuer string    `json:"issuer"`
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
}

// CertificateList is the answer of one service, the newest first.
type CertificateList struct {
	Domain       string        `json:"domain"`
	Source       string        `json:"source"`
	Complete     bool          `json:"complete"` // the service had no more
	Certificates []Certificate `json:"certificates"`
}

// Find lists the certificates of a domain and the names below it. The first
// service sends the oldest entries first, so when it has more than are read, the
// newest are missing, and the second one is asked too.
func (c *Certificates) Find(ctx context.Context, domain string) (*CertificateList, error) {
	list, err := c.askSpotter(ctx, domain)
	if err != nil {
		var second error
		if list, second = c.askCrtsh(ctx, domain); second != nil {
			return nil, fmt.Errorf("no list from Cert Spotter (%w) or crt.sh (%w)", err, second)
		}
	} else if !list.Complete {
		if other, err := c.askCrtsh(ctx, domain); err == nil && other.Complete {
			list = other
		}
	}
	slices.SortStableFunc(list.Certificates, func(a, b Certificate) int { return b.From.Compare(a.From) })
	return list, nil
}

func (c *Certificates) askSpotter(ctx context.Context, domain string) (*CertificateList, error) {
	out := &CertificateList{Domain: domain, Source: "Cert Spotter", Certificates: []Certificate{}}
	after := ""
	for range certificatePages {
		ask := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names", "issuer"}}
		if after != "" {
			ask.Set("after", after)
		}
		raw, head, err := c.get(ctx, c.spotter+"/v1/issuances?"+ask.Encode())
		if err != nil {
			if after != "" && ctx.Err() == nil {
				return out, nil // what came before is still true
			}
			return nil, err
		}
		var page []struct {
			ID     string   `json:"id"`
			Names  []string `json:"dns_names"`
			Issuer struct {
				Name string `json:"name"`
			} `json:"issuer"`
			From time.Time `json:"not_before"`
			To   time.Time `json:"not_after"`
		}
		if json.Unmarshal(raw, &page) != nil {
			return nil, errors.New("the answer cannot be read")
		}
		for _, one := range page {
			out.add(one.Names, one.Issuer.Name, one.From, one.To)
		}
		if len(page) == 0 || strings.Contains(head.Get("Link"), `results="false"`) {
			out.Complete = true
			return out, nil
		}
		if after = page[len(page)-1].ID; after == "" || len(out.Certificates) >= maxCertificates {
			break
		}
	}
	return out, nil
}

// crtshEntry is one certificate in an answer of crt.sh.
type crtshEntry struct {
	ID     int64  `json:"id"`
	Names  string `json:"name_value"`
	Issuer string `json:"issuer_name"`
	From   string `json:"not_before"`
	To     string `json:"not_after"`
}

// askCrtsh asks two questions, because crt.sh looks for whole names: one for the
// domain and one for the names below it.
func (c *Certificates) askCrtsh(ctx context.Context, domain string) (*CertificateList, error) {
	all, err := c.searchCrtsh(ctx, domain)
	if err != nil {
		return nil, err
	}
	below, second := c.searchCrtsh(ctx, "%."+domain)
	if second != nil && ctx.Err() != nil {
		return nil, second
	}
	all = append(all, below...)
	out := &CertificateList{Domain: domain, Source: "crt.sh", Complete: second == nil && len(all) <= maxCertificates, Certificates: []Certificate{}}
	all = all[:min(len(all), maxCertificates)]
	names := map[int64][]string{} // a certificate can stand in both answers, each time with other names
	for _, one := range all {
		names[one.ID] = append(names[one.ID], strings.Split(one.Names, "\n")...)
	}
	for _, one := range all {
		from, _ := time.Parse("2006-01-02T15:04:05", one.From)
		to, _ := time.Parse("2006-01-02T15:04:05", one.To)
		out.add(names[one.ID], one.Issuer, from, to)
		delete(names, one.ID)
	}
	return out, nil
}

func (c *Certificates) searchCrtsh(ctx context.Context, name string) ([]crtshEntry, error) {
	ask := url.Values{"q": {name}, "output": {"json"}, "exclude": {"expired"}, "deduplicate": {"Y"}}
	var raw []byte
	for try := 0; ; try++ {
		var err error
		if raw, _, err = c.get(ctx, c.crtsh+"/?"+ask.Encode()); err == nil {
			break
		}
		var status *refusedStatus
		if try == 2 || !errors.As(err, &status) || status.code < 500 { // it is often too busy for a moment
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(c.pause):
		}
	}
	var all []crtshEntry
	if json.Unmarshal(raw, &all) != nil {
		return nil, errors.New("the answer cannot be read")
	}
	return all, nil
}

var certificateName = regexp.MustCompile(`^(?:\*\.)?[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$`)

func (l *CertificateList) add(names []string, issuer string, from, to time.Time) {
	var own []string
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if (name == l.Domain || strings.HasSuffix(name, "."+l.Domain)) && len(name) <= LongestName && certificateName.MatchString(name) {
			own = append(own, name)
		}
	}
	if len(own) == 0 {
		return
	}
	slices.Sort(own)
	one := Certificate{Names: slices.Compact(own), Issuer: organisation(issuer), From: from.UTC(), To: to.UTC()}
	l.Certificates = append(l.Certificates, one)
}

var organisationPart = regexp.MustCompile(`(?:^|,\s*)O=("[^"]*"|(?:\\.|[^,\\])*)`)

// organisation takes the company out of the name of an issuer. The rest of the
// name changes every few months.
func organisation(issuer string) string {
	name := issuer
	if m := organisationPart.FindStringSubmatch(issuer); m != nil {
		name = strings.TrimSpace(strings.NewReplacer(`"`, "", `\`, "").Replace(m[1]))
	}
	return cmp.Or(short(name), "unknown")
}

func (c *Certificates) get(ctx context.Context, address string) ([]byte, http.Header, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, nil, errors.New("the address of the server cannot be used")
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", "1sec")
	answer, err := c.client.Do(r)
	if err != nil {
		var failed *url.Error
		if errors.As(err, &failed) {
			err = failed.Err
		}
		return nil, nil, fmt.Errorf("no answer: %s", short(err.Error()))
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusOK {
		return nil, nil, &refusedStatus{code: answer.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(answer.Body, certificateAnswer+1))
	switch {
	case err != nil:
		return nil, nil, errors.New("the answer broke off")
	case len(raw) > certificateAnswer:
		return nil, nil, errors.New("the answer is too large")
	}
	return raw, answer.Header, nil
}

// KnownCertificates is what an earlier look found: the issuers of each name.
// The dates are left out, because certificates are renewed all the time.
type KnownCertificates struct {
	Domain  string              `json:"domain"`
	Sources []string            `json:"sources,omitempty"` // the services that answered so far
	Issuers map[string][]string `json:"issuers"`
}

// Strange says that all earlier looks got their list from another service. Each
// lacks some entries of the other, so what is new here can be old.
func (k *KnownCertificates) Strange(l *CertificateList) bool {
	return len(k.Sources) > 0 && !slices.Contains(k.Sources, l.Source)
}

// NewCertificate is a name with a certificate from an issuer that it never had.
type NewCertificate struct {
	Name     string    `json:"name"`
	Issuer   string    `json:"issuer"`
	From     time.Time `json:"from"`
	KnownAs  []string  `json:"earlier_issuers,omitempty"`
	FirstOne bool      `json:"new_name"` // this name had no certificate before
}

// ReadKnownCertificates reads what Learn left. Nil data means a first look.
func ReadKnownCertificates(data []byte, domain string) (*KnownCertificates, error) {
	if data == nil {
		return &KnownCertificates{Domain: domain, Issuers: map[string][]string{}}, nil
	}
	k := &KnownCertificates{}
	if json.Unmarshal(data, k) != nil || k.Issuers == nil || len(k.Issuers) > maxRemembered {
		return nil, errors.New("it does not hold the certificates of an earlier look")
	}
	if k.Domain != domain {
		return nil, fmt.Errorf("it belongs to %q", short(k.Domain))
	}
	return k, nil
}

// Learn adds a list and returns what was not known.
func (k *KnownCertificates) Learn(l *CertificateList) ([]NewCertificate, error) {
	fresh := []NewCertificate{}
	before := map[string][]string{}
	for _, c := range slices.Backward(l.Certificates) { // the oldest first
		for _, name := range c.Names {
			known, ok := k.Issuers[name]
			if slices.Contains(known, c.Issuer) {
				continue
			}
			if _, seen := before[name]; !seen {
				before[name] = known
			}
			if !ok && len(k.Issuers) >= maxRemembered {
				return nil, fmt.Errorf("the domain has more than %d names with certificates", maxRemembered)
			}
			fresh = append(fresh, NewCertificate{Name: name, Issuer: c.Issuer, From: c.From, KnownAs: before[name], FirstOne: len(before[name]) == 0})
			k.Issuers[name] = append(slices.Clone(known), c.Issuer)
		}
	}
	if !slices.Contains(k.Sources, l.Source) {
		k.Sources = append(k.Sources, l.Source)
	}
	slices.Reverse(fresh)
	return fresh, nil
}
