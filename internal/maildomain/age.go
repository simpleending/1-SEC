package maildomain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	rdapList      = "https://data.iana.org/rdap/dns.json"
	rdapListAge   = 24 * time.Hour
	rdapListSize  = 2 << 20
	rdapAnswer    = 256 << 10
	rdapPerHour   = 60
	rdapPause     = 10 * time.Minute // after a server gave no answer
	rdapLongPause = 6 * time.Hour    // the most that a server can ask for
	rdapRemember  = 4096
)

// Ages asks registries when a domain was registered, over RDAP (RFC 9082 and
// 9083). Each question tells the registry which domain somebody looks at, so
// only an option or a setting that is off by default may make one.
type Ages struct {
	list   string // where IANA says which server knows which ending (RFC 9224)
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex
	servers map[string]string // ending to address, never changed in place
	loaded  time.Time
	loading bool
	pauses  map[string]time.Time // server to the end of its pause
	hour    time.Time
	asked   int
	known   *lru.Cache[string, registration]
	stats   AgeStats
}

// AgeStats counts the questions. Held are those not asked because of the limit
// or because a server is in a pause.
type AgeStats struct{ Asked, Unknown, Held int64 }

type registration struct {
	at    time.Time
	err   error
	until time.Time
}

var (
	errNoRDAP   = errors.New("its registry offers no RDAP over an encrypted connection")
	errPause    = errors.New("the server gave no answer a short while ago and is asked again later")
	errManyAges = fmt.Errorf("the limit of %d questions an hour is reached", rdapPerHour)
)

// NewAges asks nobody yet.
func NewAges() *Ages { return newAges(rdapList, publicOnly) }

func newAges(list string, allowed func(netip.Addr) bool) *Ages {
	known, _ := lru.New[string, registration](rdapRemember)
	return &Ages{list: list, now: time.Now, known: known, pauses: map[string]time.Time{}, client: registryClient(20*time.Second, allowed)}
}

func registryClient(most time.Duration, allowed func(netip.Addr) bool) *http.Client {
	// The check runs on the address that is dialed, so a name that answers
	// with another address the second time gains nothing. There is no proxy,
	// because its address would hide the real one.
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		to, err := netip.ParseAddrPort(address)
		if err != nil || !allowed(to.Addr().Unmap()) {
			return errors.New("the server has no public address")
		}
		return nil
	}}
	return &http.Client{
		Timeout: most,
		Transport: &http.Transport{DialContext: dialer.DialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 5 * time.Second,
			IdleConnTimeout: 30 * time.Second, MaxIdleConns: 4, MaxResponseHeaderBytes: 64 << 10},
		CheckRedirect: func(next *http.Request, before []*http.Request) error {
			if len(before) > 3 || next.URL.Scheme != "https" || next.URL.User != nil {
				return errors.New("redirect refused")
			}
			next.Header.Del("Referer")
			return nil
		},
	}
}

// Networks that count as unicast but belong to nobody on the internet.
var reservedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("64:ff9b:1::/48"),
}

var translated = netip.MustParsePrefix("64:ff9b::/96") // an IPv4 address seen from an IPv6 network

func publicOnly(a netip.Addr) bool {
	if translated.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	for _, p := range reservedNets {
		if p.Contains(a) {
			return false
		}
	}
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

// Stats returns the counts since the start.
func (a *Ages) Stats() AgeStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stats
}

// Prepare fetches the list of servers, which says nothing about any domain.
func (a *Ages) Prepare(ctx context.Context) { _, _ = a.endings(ctx) }

// Registered returns the registered part of a host name and the day of its
// registration. The error says why the day is unknown.
func (a *Ages) Registered(ctx context.Context, host string) (string, time.Time, error) {
	name := askable(host)
	if name == "" {
		return "", time.Time{}, errors.New("this is not a name that somebody registers")
	}
	now := a.now()
	a.mu.Lock()
	r, ok := a.known.Get(name)
	a.mu.Unlock()
	if ok && now.Before(r.until) {
		return name, r.at, r.err
	}
	at, keep, err := a.find(ctx, name)
	a.mu.Lock()
	defer a.mu.Unlock()
	if keep > 0 {
		a.known.Add(name, registration{at, err, now.Add(keep)})
	}
	switch {
	case errors.Is(err, errManyAges) || errors.Is(err, errPause):
		a.stats.Held++
	case err != nil:
		a.stats.Unknown++
	}
	return name, at, err
}

// askable returns the registered name as DNS writes it, or nothing for a name
// that only a provider knows, such as shop.myshopify.com.
func askable(host string) string {
	if len(host) > LongestName {
		return ""
	}
	parts := strings.Split(strings.ToLower(strings.Trim(host, ".")), ".")
	for i, part := range parts {
		part = toASCII(part)
		if part == "" || len(part) > 63 || part[0] == '-' || strings.Trim(part, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return ""
		}
		parts[i] = part
	}
	name, ending := Split(strings.Join(parts, "."))
	if name == "" || rented[ending] || rented[name+"."+ending] {
		return ""
	}
	return name + "." + ending
}

// find also says how long the answer may be kept.
func (a *Ages) find(ctx context.Context, name string) (time.Time, time.Duration, error) {
	servers, err := a.endings(ctx)
	if err != nil {
		return time.Time{}, 0, err
	}
	server := ""
	for rest := name; server == ""; { // the longest ending counts
		_, after, found := strings.Cut(rest, ".")
		if !found {
			return time.Time{}, 24 * time.Hour, errNoRDAP
		}
		server, rest = servers[after], after
	}
	now := a.now()
	if err := a.mayAsk(server, now); err != nil {
		return time.Time{}, 0, err
	}
	raw, err := a.get(ctx, server+"domain/"+name, rdapAnswer)
	var status *refusedStatus
	switch {
	case errors.As(err, &status) && status.code == http.StatusNotFound:
		return time.Time{}, time.Hour, errors.New("the registry does not know this name")
	case errors.As(err, &status) && status.code < 500 && status.code != http.StatusTooManyRequests:
		return time.Time{}, 24 * time.Hour, err
	case err != nil:
		a.pause(server, now, status)
		return time.Time{}, 0, err
	}
	at, err := registeredOn(raw, name, now)
	return at, 24 * time.Hour, err
}

func (a *Ages) mayAsk(server string, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if now.Before(a.pauses[server]) {
		return errPause
	}
	if since := now.Sub(a.hour); since < 0 || since >= time.Hour {
		a.hour, a.asked = now, 0
	}
	if a.asked >= rdapPerHour {
		return errManyAges
	}
	a.asked++
	a.stats.Asked++
	return nil
}

func (a *Ages) pause(server string, now time.Time, status *refusedStatus) {
	wait := rdapPause
	if status != nil {
		wait = min(max(wait, status.wait), rdapLongPause)
	}
	a.mu.Lock()
	a.pauses[server] = now.Add(wait)
	a.mu.Unlock()
}

// endings returns the list of servers and renews it once a day. An old list is
// better than none.
func (a *Ages) endings(ctx context.Context) (map[string]string, error) {
	now := a.now()
	a.mu.Lock()
	servers := a.servers
	due := (servers == nil || now.Sub(a.loaded) >= rdapListAge) && !a.loading && !now.Before(a.pauses[a.list])
	a.loading = a.loading || due
	a.mu.Unlock()
	if !due {
		if servers == nil {
			return nil, errPause
		}
		return servers, nil
	}
	fresh, err := a.load(ctx)
	if err != nil {
		a.pause(a.list, now, nil)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.loading = false
	if err == nil {
		a.servers, a.loaded = fresh, now
	}
	if a.servers == nil {
		return nil, fmt.Errorf("the list of registries at IANA: %w", err)
	}
	return a.servers, nil
}

func (a *Ages) load(ctx context.Context) (map[string]string, error) {
	raw, err := a.get(ctx, a.list, rdapListSize)
	if err != nil {
		return nil, err
	}
	var list struct {
		Services [][][]string `json:"services"`
	}
	if json.Unmarshal(raw, &list) != nil {
		return nil, errors.New("the answer cannot be read")
	}
	servers := map[string]string{}
	for _, service := range list.Services {
		if len(service) != 2 {
			continue
		}
		for _, address := range service[1] {
			u, err := url.Parse(address)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				continue
			}
			for _, ending := range service[0] {
				servers[strings.ToLower(strings.Trim(ending, "."))] = strings.TrimSuffix(address, "/") + "/"
			}
			break
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("the answer names no server")
	}
	return servers, nil
}

type refusedStatus struct {
	code int
	wait time.Duration
}

func (r *refusedStatus) Error() string {
	return fmt.Sprintf("the server answered with status %d", r.code)
}

func (a *Ages) get(ctx context.Context, address string, most int64) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("the address of the server cannot be used")
	}
	r.Header.Set("Accept", "application/rdap+json, application/json")
	r.Header.Set("User-Agent", "1sec")
	answer, err := a.client.Do(r)
	if err != nil {
		var failed *url.Error
		if errors.As(err, &failed) {
			err = failed.Err
		}
		return nil, fmt.Errorf("no answer: %s", short(err.Error()))
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusOK {
		seconds, _ := strconv.Atoi(answer.Header.Get("Retry-After"))
		return nil, &refusedStatus{answer.StatusCode, time.Duration(min(max(seconds, 0), 1<<20)) * time.Second}
	}
	raw, err := io.ReadAll(io.LimitReader(answer.Body, most+1))
	switch {
	case err != nil:
		return nil, errors.New("the answer broke off")
	case int64(len(raw)) > most:
		return nil, errors.New("the answer is too large")
	}
	return raw, nil
}

// registeredOn reads the day from an answer about a domain. A name that was
// free and registered again has a new owner, so the later day counts.
func registeredOn(raw []byte, name string, now time.Time) (time.Time, error) {
	var answer struct {
		Class  string `json:"objectClassName"`
		Name   string `json:"ldhName"`
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if json.Unmarshal(raw, &answer) != nil || answer.Class != "domain" {
		return time.Time{}, errors.New("the answer of the registry cannot be read")
	}
	if answer.Name != "" && !strings.EqualFold(strings.Trim(answer.Name, "."), name) {
		return time.Time{}, errors.New("the registry answered about another name")
	}
	var at time.Time
	for _, e := range answer.Events {
		if action := strings.ToLower(strings.TrimSpace(e.Action)); action != "registration" && action != "reregistration" {
			continue
		}
		for _, form := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", time.DateOnly} {
			if t, err := time.Parse(form, strings.TrimSpace(e.Date)); err == nil {
				if t.After(at) {
					at = t
				}
				break
			}
		}
	}
	switch {
	case at.Year() < 1980:
		return time.Time{}, errors.New("the registry names no day of registration")
	case at.After(now.Add(48 * time.Hour)):
		return time.Time{}, errors.New("the registry names a day in the future")
	case at.After(now):
		at = now
	}
	return at.UTC(), nil
}

// newName is the age below which Check points at it.
const newName = 90 * 24 * time.Hour

func (c *check) age(ages *Ages) {
	name, at, err := ages.Registered(c.ctx, c.report.Domain)
	if err != nil {
		c.add(Unknown, "AGE", "%s", short(err.Error()))
		return
	}
	days := int(ages.now().Sub(at).Hours() / 24)
	if ages.now().Sub(at) < newName {
		c.add(Note, "AGE", "%s was registered %d days ago, on %s. Frauds often use names that are this new, and so do honest new companies", name, days, at.Format(time.DateOnly))
		return
	}
	c.add(Good, "AGE", "%s was registered on %s, %d days ago", name, at.Format(time.DateOnly), days)
}
