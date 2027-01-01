package network

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Lists that a server of threat data gives out: a TAXII 2.1 collection, the
// attributes of a MISP, or the decisions of a CrowdSec. All are read only, and learn nothing about this network.

const (
	taxiiType       = "application/taxii+json;version=2.1"
	maxTAXIIPages   = 2000
	feedServerTime  = 10 * time.Minute
	defaultMISPDays = 90
)

// mispTypes are the attributes that one exact comparison can find.
var mispTypes = []string{"ip-src", "ip-dst", "domain", "hostname", "md5", "sha1", "sha256", "ja3-fingerprint-md5", "x509-fingerprint-md5", "x509-fingerprint-sha1", "x509-fingerprint-sha256"}

// useServer reads the settings of a download that is more than one file.
func (d *feedDownload) useServer(block map[string]interface{}, name string) error {
	text := func(key string) string { s, _ := block[key].(string); return s }
	switch d.kind = text("kind"); d.kind {
	case "", "list", "taxii", "misp", "crowdsec":
	default:
		return fmt.Errorf("%s.kind %q is unknown (use list, taxii, misp or crowdsec)", name, d.kind)
	}
	if _, set := block["days"]; set && d.kind != "misp" {
		return fmt.Errorf("%s.days is only for kind misp", name)
	}
	var err error
	if d.days, err = wholeSetting(block, name, "days", defaultMISPDays, 1, 3650); err != nil {
		return err
	}
	variable := text("token_env")
	token := os.Getenv(variable)
	switch {
	case variable == "" && text("auth") != "":
		return fmt.Errorf("%s.auth needs token_env", name)
	case variable == "" && d.kind == "crowdsec":
		return fmt.Errorf("%s needs token_env, the name of the environment variable with the key that cscli bouncers add gave you", name)
	case d.kind == "crowdsec" && text("auth") != "":
		return fmt.Errorf("%s.auth is not for kind crowdsec, which has one way to send a key", name)
	case variable == "" && d.kind == "misp":
		return fmt.Errorf("%s needs token_env, the name of the environment variable with the MISP key", name)
	case variable == "":
	case strings.TrimSpace(token) == "" || strings.ContainsAny(token, "\r\n"):
		return fmt.Errorf("%s: the environment variable of token_env is empty or has more than one line", name)
	case text("auth") == "bearer":
		d.authorization = "Bearer " + token
	case text("auth") == "basic":
		if !strings.Contains(token, ":") {
			return fmt.Errorf("%s: with auth basic, the environment variable must hold user:password", name)
		}
		d.authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(token))
	case text("auth") == "" || text("auth") == "plain":
		d.authorization = token
	default:
		return fmt.Errorf("%s.auth is unknown (use plain, bearer or basic)", name)
	}
	if file := text("ca_file"); file != "" {
		info, err := os.Stat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
			return fmt.Errorf("%s.ca_file must be a readable file of at most 1 MiB", name)
		}
		data, err := os.ReadFile(file) // #nosec G304 -- the operator names it
		d.roots = x509.NewCertPool()
		if err != nil || !d.roots.AppendCertsFromPEM(data) {
			return fmt.Errorf("%s.ca_file holds no certificate in PEM form", name)
		}
	}
	return nil
}

// httpClient trusts the operator's own certificate authority where one is named.
func (d *feedDownload) httpClient(client *http.Client) *http.Client {
	if d.roots == nil {
		return client
	}
	own, transport := *client, http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: d.roots, MinVersion: tls.VersionTLS12}
	own.Transport = transport
	return &own
}

// gather writes the list of a server in a form that loadThreatFeed reads.
func (d *feedDownload) gather(ctx context.Context, client *http.Client) ([]byte, error) {
	ctx, stop := context.WithTimeout(ctx, feedServerTime)
	defer stop()
	client = d.httpClient(client)
	defer func() {
		if d.roots != nil {
			client.CloseIdleConnections()
		}
	}()
	switch d.kind {
	case "misp":
		return d.fromMISP(ctx, client)
	case "crowdsec":
		return d.fromCrowdSec(ctx, client)
	}
	return d.fromTAXII(ctx, client)
}

func (d *feedDownload) fromMISP(ctx context.Context, client *http.Client) ([]byte, error) {
	address := strings.TrimRight(d.address, "/")
	if !strings.HasSuffix(address, "/attributes/restSearch") {
		address += "/attributes/restSearch"
	}
	question, err := json.Marshal(map[string]interface{}{"returnFormat": "text", "type": mispTypes, "to_ids": 1, "published": 1,
		"enforceWarninglist": 1, "timestamp": fmt.Sprintf("%dd", d.days), "limit": maxFeedIndicators + 1, "page": 1})
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(question))
	if err != nil {
		return nil, errors.New("the address cannot be used")
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json") // otherwise it answers a wrong key with a sign-in page
	answer, err := d.do(client, r)
	if err != nil {
		return nil, err
	}
	defer answer.Body.Close()
	if text := strings.ToLower(answer.Header.Get("Content-Type")); strings.Contains(text, "html") && !strings.Contains(text, "plain") {
		// MISP can name its plain text text/html, so the text decides.
		start := make([]byte, 64)
		n, _ := io.ReadFull(answer.Body, start)
		if bytes.HasPrefix(bytes.TrimSpace(start[:n]), []byte("<")) {
			return nil, errors.New("it answered with a web page; check the address and the key")
		}
		rest, err := readUpTo(answer.Body, maxFeedBytes-n)
		return append(start[:n], rest...), err
	}
	return readUpTo(answer.Body, maxFeedBytes)
}

func (d *feedDownload) fromTAXII(ctx context.Context, client *http.Client) ([]byte, error) {
	base, err := url.Parse(d.address)
	if err != nil {
		return nil, errors.New("the address cannot be used")
	}
	if base.Path = strings.TrimRight(base.Path, "/"); !strings.HasSuffix(base.Path, "/objects") {
		base.Path += "/objects"
	}
	base.Path += "/"
	question := base.Query()
	question.Set("match[type]", "indicator")
	if !question.Has("limit") { // the OASIS server fails on its second page without one
		question.Set("limit", "1000")
	}
	var list bytes.Buffer
	list.WriteString(`{"type":"bundle","objects":[`)
	first := true
	var last []byte
	for range maxTAXIIPages {
		base.RawQuery = question.Encode()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
		if err != nil {
			return nil, errors.New("the address cannot be used")
		}
		r.Header.Set("Accept", taxiiType)
		answer, err := d.do(client, r)
		if err != nil {
			return nil, err
		}
		data, err := readUpTo(answer.Body, maxFeedBytes-list.Len())
		answer.Body.Close()
		if err != nil {
			return nil, err
		}
		var page struct {
			More    bool              `json:"more"`
			Next    string            `json:"next"`
			Objects []json.RawMessage `json:"objects"`
			Type    string            `json:"type"`
		}
		if json.Unmarshal(data, &page) != nil || !strings.Contains(strings.ToLower(answer.Header.Get("Content-Type")), "json") {
			return nil, errors.New("the answer is no TAXII 2.1 envelope; the address must be the one of a collection")
		}
		for _, object := range page.Objects {
			if !first {
				list.WriteByte(',')
			}
			first = false
			list.Write(object)
		}
		if !page.More {
			list.WriteString("]}")
			return list.Bytes(), nil
		}
		// Without "next", the time of the last object is where the next page begins.
		before := question.Encode()
		if page.Next != "" {
			question.Set("next", page.Next)
		} else {
			question.Del("next")
			question.Set("added_after", answer.Header.Get("X-TAXII-Date-Added-Last"))
		}
		// Some servers keep one "next" for all pages and count for themselves.
		same := question.Encode() == before && (page.Next == "" || len(page.Objects) == 0 || bytes.Equal(data, last))
		last = data
		if same || page.Next == "" && question.Get("added_after") == "" {
			return nil, errors.New("the server says that there is more, but not where")
		}
	}
	return nil, fmt.Errorf("the collection has more than %d pages", maxTAXIIPages)
}

// do sends a request and turns everything but an answer of 200 into an error
// that does not show the address, which can hold a key.
func (d *feedDownload) do(client *http.Client, r *http.Request) (*http.Response, error) {
	r.Header.Set("User-Agent", "1sec")
	switch {
	case d.kind == "crowdsec":
		r.Header.Set("X-Api-Key", d.authorization)
	case d.authorization != "":
		r.Header.Set("Authorization", d.authorization)
	}
	answer, err := client.Do(r)
	if err != nil {
		var failed *url.Error // its text has the whole address
		if errors.As(err, &failed) {
			err = failed.Err
		}
		return nil, fmt.Errorf("no answer: %w", err)
	}
	if answer.StatusCode == http.StatusOK || answer.StatusCode == http.StatusNotModified {
		return answer, nil
	}
	answer.Body.Close()
	if d.authorization != "" && (answer.StatusCode == http.StatusUnauthorized || answer.StatusCode == http.StatusForbidden) {
		return nil, fmt.Errorf("the server answered with status %d; check the key and its rights", answer.StatusCode)
	}
	return nil, fmt.Errorf("the server answered with status %d", answer.StatusCode)
}

func readUpTo(body io.Reader, most int) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, int64(most)+1))
	if err != nil {
		return nil, fmt.Errorf("the download broke off: %w", err)
	}
	if len(data) > most {
		return nil, fmt.Errorf("the list is larger than %d MiB", maxFeedBytes>>20)
	}
	return data, nil
}

// A pattern of several comparisons that each are enough alone, in one pair of
// brackets or in several. MISP writes an address with its kind in front.
var (
	stixAddressKind = regexp.MustCompile(`network-traffic:(?:src|dst)_ref\.type\s*=\s*'(ipv[46]-addr)'\s+AND\s+network-traffic:(?:src|dst)_ref\.value\s*=`)
	stixTraffic     = regexp.MustCompile(`network-traffic:(?:src|dst)_ref\.value\s*=\s*'([^'\\]+)'`)
	stixOr          = regexp.MustCompile(`'\s*(?:\]\s*OR\s*\[|OR)\s*`)
	stixSameFile    = regexp.MustCompile(`^\s*\[\s*file:hashes\.'?[A-Za-z0-9-]+'?\s*=\s*'[0-9A-Fa-f]+'(?:\s+AND\s+file:hashes\.'?[A-Za-z0-9-]+'?\s*=\s*'[0-9A-Fa-f]+')*\s*\]\s*$`)
	stixFileSum     = regexp.MustCompile(`file:hashes\.'?[A-Za-z0-9-]+'?\s*=\s*'[0-9A-Fa-f]+'`)
)

// stixParts splits such a pattern into patterns of one comparison each.
func stixParts(pattern string) []string {
	if len(pattern) > 16384 {
		return nil
	}
	pattern = stixAddressKind.ReplaceAllString(pattern, "$1:value =")
	pattern = stixTraffic.ReplaceAllStringFunc(pattern, func(text string) string {
		address := stixTraffic.FindStringSubmatch(text)[1]
		if strings.Contains(address, ":") {
			return "ipv6-addr:value = '" + address + "'"
		}
		return "ipv4-addr:value = '" + address + "'"
	})
	if stixSameFile.MatchString(pattern) { // two checksums of one file: each of them names it
		var out []string
		for _, sum := range stixFileSum.FindAllString(pattern, -1) {
			if one := "[" + sum + "]"; stixChecksum.MatchString(one) { // not SHA-512 or SSDEEP, which no log has
				out = append(out, one)
			}
		}
		return out
	}
	parts := stixOr.Split(strings.TrimSpace(pattern), -1)
	for i := range parts {
		if i > 0 {
			parts[i] = "[" + strings.TrimSpace(parts[i])
		}
		if i < len(parts)-1 {
			parts[i] += "']"
		}
	}
	return parts
}
