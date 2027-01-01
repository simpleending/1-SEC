package network

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	feedDownloadTime   = 2 * time.Minute
	feedRetryDelay     = time.Hour
	feedFolder         = "threat-feeds"
	unusableLineShare  = 10 // one in ten lines may be something else
	maxDaysOfDownloads = 7 * 24
)

var (
	hostName     = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	checksum     = regexp.MustCompile(`^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$`)
	ja4Mark      = regexp.MustCompile(`^[tqd][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$`)
	stixChecksum = regexp.MustCompile(`(?i)^\s*\[\s*(?:file|x509-certificate):hashes\.'?(?:MD5|SHA-?1|SHA-?256)'?\s*=\s*'([0-9a-f]+)'\s*\]\s*$`)
)

// parseList reads the plain forms in which lists are shared: one address, range,
// name or checksum per line, comma-separated columns, and hosts files. A list can
// hold a few lines of another kind. They are counted, and too many make it fail.
func (f *threatFeed) parseList(text string) error {
	number, lines, firstBad := 0, 0, error(nil)
	for line := range strings.Lines(text) {
		number++
		if cut := strings.IndexAny(line, "#;"); cut >= 0 {
			line = line[:cut]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "!") {
			continue
		}
		lines++
		added, err := f.addLine(line)
		if err != nil {
			f.unsupported++
			if firstBad == nil {
				firstBad = fmt.Errorf("line %d: %w", number, err)
			}
		}
		if added && f.indicators > maxFeedIndicators {
			return errTooManyIndicators
		}
	}
	if bad := f.unsupported + f.leftOut[commonName]; bad*unusableLineShare > lines {
		if firstBad == nil {
			firstBad = errors.New("a name that everybody uses")
		}
		return fmt.Errorf("%d of %d lines cannot be used, the first is %w", bad, lines, firstBad)
	}
	if len(f.domains)+len(f.marks) > 0 {
		f.kind = "list"
	}
	return nil
}

func (f *threatFeed) addLine(line string) (bool, error) {
	if len(line) > 4096 {
		return false, errors.New("longer than 4096 characters")
	}
	columns := []string{line}
	if strings.Contains(line, ",") {
		columns = strings.Split(line, ",")
	} else if fields := strings.Fields(line); len(fields) > 1 {
		// "0.0.0.0 bad.example" in a hosts file is about the name.
		if addr, err := netip.ParseAddr(fields[0]); err == nil && (addr.IsUnspecified() || addr.IsLoopback()) {
			return f.addHosts(fields[1:])
		}
		columns = fields[:1]
	}
	var why error
	for _, column := range columns {
		column = strings.Trim(strings.TrimSpace(column), `"'`)
		if column == "" {
			continue
		}
		added, err := f.addText(column, validity{})
		if added {
			return true, nil
		}
		if why == nil || err != errNoIndicator {
			why = err
		}
	}
	if why == nil {
		why = errNoIndicator
	}
	return false, why
}

// Entries that are left out, because they match ordinary traffic all day.
const (
	noComputer   = iota // no other computer has such an address
	privatePlace        // in a downloaded list: its author does not know this network
	commonName
	leftOutKinds
)

var (
	noComputers   = ranges("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/3", "::/127", "fe00::/9", "ff00::/8")
	privatePlaces = ranges("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24", "198.18.0.0/15", "fc00::/7", "fe80::/10")
)

func ranges(list ...string) (out []netip.Prefix) {
	for _, text := range list {
		out = append(out, netip.MustParsePrefix(text))
	}
	return out
}

func within(prefix netip.Prefix, list []netip.Prefix) bool {
	return slices.ContainsFunc(list, func(wide netip.Prefix) bool {
		return wide.Bits() <= prefix.Bits() && wide.Contains(prefix.Addr())
	})
}

// leaveOut counts an address that is no threat. In a file of the operator a
// private address can be meant, so only a downloaded list loses those.
func (f *threatFeed) leaveOut(text string, prefix netip.Prefix) bool {
	addr, err := netip.ParseAddr(text)
	switch {
	case err == nil && addr.Zone() != "", prefix.IsValid() && within(prefix, noComputers): // "fe80::1%lo0 localhost"
		f.leftOut[noComputer]++
	case f.downloaded && prefix.IsValid() && within(prefix, privatePlaces):
		f.leftOut[privatePlace]++
	default:
		return false
	}
	return true
}

var errNoIndicator = errors.New("not an IP address, range, name or checksum")

// addHosts skips the names that every hosts file has for the computer itself.
func (f *threatFeed) addHosts(names []string) (added bool, err error) {
	for _, name := range names {
		if !strings.Contains(name, ".") || strings.HasSuffix(name, ".localdomain") {
			continue
		}
		if addr, err := netip.ParseAddr(name); err == nil && addr.IsUnspecified() {
			continue
		}
		ok, wrong := f.addText(name, validity{})
		added = added || ok
		if wrong != nil {
			err = wrong
		}
	}
	return added, err
}

func (f *threatFeed) addText(text string, v validity) (bool, error) {
	if first := strings.ToLower(text); checksum.MatchString(first) || ja4Mark.MatchString(first) {
		f.marks[first] = append(f.marks[first], v)
		f.indicators++
		return true, nil
	}
	prefix, err := parseIndicatorPrefix(text)
	if f.leaveOut(text, prefix) {
		return true, nil
	}
	if err == nil {
		f.addPrefix(prefix, v)
		return true, nil
	} else if errors.Is(err, errTooBroad) {
		return false, err
	}
	// "||bad.example^", "*.bad.example" and ".bad.example" are common spellings.
	name := strings.TrimSuffix(strings.TrimPrefix(text, "||"), "^")
	name = normalizeDomain(strings.TrimPrefix(strings.TrimPrefix(name, "*"), "."))
	if !hostName.MatchString(name) {
		return false, errNoIndicator
	}
	if isCommonDomain(name) {
		f.leftOut[commonName]++
		return true, nil
	}
	f.domains[name] = append(f.domains[name], v)
	f.indicators++
	return true, nil
}

// lookupName also finds a listed name above this one, down to the part that
// somebody registered, so "co.uk" in a list can never match.
func lookupName(name string) func(*threatFeed, func(string, []validity)) {
	owned := ownedName(name)
	return func(f *threatFeed, hit func(string, []validity)) {
		for at := name; ; {
			if list := f.domains[at]; list != nil {
				hit(at, list)
			}
			_, parent, more := strings.Cut(at, ".")
			if !more || owned == "" || at == owned || len(at) <= len(owned) {
				return
			}
			at = parent
		}
	}
}

func lookupMark(mark string) func(*threatFeed, func(string, []validity)) {
	return func(f *threatFeed, hit func(string, []validity)) {
		if list := f.marks[mark]; list != nil {
			hit(mark, list)
		}
	}
}

// checkFeedNames compares names, TLS fingerprints and checksums. What a stranger
// on the internet sends to a server here says nothing about this network, so only
// connections that began inside count, and files from outside get a lower grade.
func (g *Guardian) checkFeedNames(event *core.SecurityEvent) {
	outside := onInternet(event.SourceIP)
	if event.Type == "network_file" {
		for _, key := range []string{"sha256", "sha1", "md5", "hash"} {
			if mark := strings.ToLower(getStringDetail(event, key)); mark != "" && g.reportMark(event, "file", mark, outside) {
				return
			}
		}
		return
	}
	if outside {
		return
	}
	names := []string{"dest_host", "server_name"}
	if fromNetworkSensor(event) {
		names = append(names, "host")
	}
	if event.Type == "network_connection" || event.Type == "connection_established" || event.Type == "tls_handshake" || fromNetworkSensor(event) {
		for _, key := range names {
			if name := normalizeDomain(getStringDetail(event, key)); name != "" && g.reportFeedMatch(event, "server name", name, lookupName(name), true) {
				return
			}
		}
	}
	if event.Type != "tls_handshake" && !(event.Type == "certificate_event" && fromNetworkSensor(event)) {
		return
	}
	if mark := strings.ToLower(getStringDetail(event, "fingerprint")); mark != "" && g.reportMark(event, "certificate", mark, false) {
		return
	}
	for _, key := range []string{"ja3", "ja4", "ja3s"} {
		if mark := strings.ToLower(getStringDetail(event, key)); mark != "" && g.reportMark(event, "TLS fingerprint", mark, true) {
			return
		}
	}
}

func (g *Guardian) reportMark(event *core.SecurityEvent, role, mark string, weak bool) bool {
	if weak {
		role += weakMatch
	}
	return g.reportFeedMatch(event, role, mark, lookupMark(mark), true)
}

// weakMatch marks a role whose match has harmless readings.
const weakMatch = " (weak)"

// feedDownload is a list that the operator lets the engine fetch.
type feedDownload struct {
	address   string // can hold a key, so it is never shown
	kind      string // taxii, misp or crowdsec; otherwise one file
	days      int    // misp: how old an entry may be
	roots     *x509.CertPool
	host      string
	every     time.Duration
	path      string
	version   feedVersion
	next      time.Time
	lastError string
	told      time.Time

	authorization string // never shown
}

// feedVersion is what the server said about the stored copy. Our own clock says
// nothing about it: a list can be made before our download and published later.
type feedVersion struct {
	ETag     string `json:"etag,omitempty"`
	Modified string `json:"last_modified,omitempty"`
}

func (d *feedDownload) versionPath() string { return d.path + ".version" }

// readVersion gives nothing for a missing or damaged file, so that the whole
// list is fetched.
func (d *feedDownload) readVersion() (v feedVersion) {
	if data, err := os.ReadFile(d.versionPath()); err != nil || json.Unmarshal(data, &v) != nil {
		return feedVersion{}
	}
	return v
}

func newFeedDownloads(raw interface{}, folder string) ([]*feedDownload, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]interface{})
	if !ok || len(list) == 0 {
		return nil, errors.New("threat_feed.downloads must be a list of entries with a url")
	}
	if folder == "" {
		return nil, errors.New("threat_feed.downloads needs a data folder (bus.data_dir)")
	}
	var out []*feedDownload
	for i, entry := range list {
		name := fmt.Sprintf("threat_feed.downloads[%d]", i)
		block, err := settingsBlock(map[string]interface{}{name: entry}, name, "url", "url_env", "every_hours", "kind", "token_env", "auth", "ca_file", "days")
		if err != nil {
			return nil, err
		}
		kind, _ := block["kind"].(string)
		usual := 24
		if kind == "crowdsec" { // a block lasts for hours
			usual = 1
		}
		hours, err := wholeSetting(block, name, "every_hours", usual, 1, maxDaysOfDownloads)
		if err != nil {
			return nil, err
		}
		address, _ := block["url"].(string)
		if variable, _ := block["url_env"].(string); variable != "" {
			if address != "" {
				return nil, fmt.Errorf("%s needs either url or url_env, not both", name)
			}
			if address = os.Getenv(variable); address == "" {
				return nil, fmt.Errorf("%s: the environment variable %s is empty", name, variable)
			}
		}
		u, err := url.Parse(address)
		if err != nil || u.Scheme != "https" && !mayUseHTTP(kind, u) || u.Hostname() == "" || u.User != nil {
			return nil, fmt.Errorf("%s.url must be an https address without a user name", name)
		}
		sum := sha256.Sum256([]byte(address))
		d := &feedDownload{address: address, host: u.Hostname(), every: time.Duration(hours) * time.Hour,
			path: filepath.Join(folder, feedFolder, hex.EncodeToString(sum[:8])+".txt")}
		if err := d.useServer(block, name); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// newFeedClient follows a few redirects, and only to https.
var newFeedClient = func() *http.Client {
	return &http.Client{Timeout: feedDownloadTime, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Scheme != "https" {
			return errors.New("redirect refused")
		}
		r.Header.Del("Referer") // the address of the list can hold a key
		if r.URL.Host != via[0].URL.Host {
			r.Header.Del("Authorization") // also for another port
			r.Header.Del("X-Api-Key")
		}
		return nil
	}}
}

// fetch replaces the stored copy when the new one can be used.
func (d *feedDownload) fetch(ctx context.Context, client *http.Client) error {
	if d.kind != "" && d.kind != "list" {
		data, err := d.gather(ctx, client)
		if err != nil {
			return err
		}
		return d.store(bytes.NewReader(data), feedVersion{})
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, d.address, nil)
	if err != nil {
		return errors.New("the address cannot be used")
	}
	if d.version.ETag != "" {
		r.Header.Set("If-None-Match", d.version.ETag)
	}
	if d.version.Modified != "" {
		r.Header.Set("If-Modified-Since", d.version.Modified)
	}
	client = d.httpClient(client)
	if d.roots != nil {
		defer client.CloseIdleConnections()
	}
	answer, err := d.do(client, r)
	if err != nil {
		return err
	}
	defer answer.Body.Close()
	if answer.StatusCode == http.StatusNotModified && d.version != (feedVersion{}) {
		now := time.Now()
		return os.Chtimes(d.path, now, now)
	}
	if answer.StatusCode != http.StatusOK {
		return fmt.Errorf("the server answered with status %d", answer.StatusCode)
	}
	return d.store(answer.Body, feedVersion{answer.Header.Get("ETag"), answer.Header.Get("Last-Modified")})
}

// store keeps a list that can be used in place of the last one.
func (d *feedDownload) store(body io.Reader, v feedVersion) error {
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		return err
	}
	fresh := d.path + ".new"
	defer os.Remove(fresh)
	file, err := os.OpenFile(fresh, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	size, err := io.Copy(file, io.LimitReader(body, maxFeedBytes+1))
	err = errors.Join(err, file.Sync(), file.Close())
	if err != nil {
		return fmt.Errorf("the download broke off: %w", err)
	}
	if size > maxFeedBytes {
		return fmt.Errorf("the list is larger than %d MiB", maxFeedBytes>>20)
	}
	if _, err := loadThreatFeed(fresh, true); err != nil {
		return fmt.Errorf("the list cannot be used: %s", strings.ReplaceAll(err.Error(), fresh, "from "+d.host))
	}
	// Without a version the next question gets the whole list. So a stop between
	// these steps costs one download and never leaves an old list in use.
	d.version = feedVersion{}
	if err := os.Remove(d.versionPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(fresh, d.path); err != nil {
		return err
	}
	if data, err := json.Marshal(v); err == nil && len(data) < 2048 && os.WriteFile(d.versionPath(), data, 0o600) == nil {
		d.version = v
	}
	return nil
}

// downloadThreatFeeds fetches what is due. The reload that follows reads it.
func (g *Guardian) downloadThreatFeeds(ctx context.Context) {
	t := g.ipReputation.feeds
	for _, d := range t.downloads {
		if ctx.Err() != nil || time.Now().Before(d.next) {
			continue
		}
		err := d.fetch(ctx, t.client)
		if ctx.Err() != nil {
			return
		}
		message := ""
		d.next = time.Now().Add(d.every)
		if err != nil {
			message = err.Error()
			d.next = time.Now().Add(min(d.every, feedRetryDelay))
		}
		t.mu.Lock()
		d.lastError = message
		t.mu.Unlock()
		if err == nil || time.Since(d.told) < 24*time.Hour {
			continue
		}
		d.told = time.Now()
		g.logger.Warn().Str("host", d.host).Str("reason", message).Msg("threat feed download failed")
		event := core.NewSecurityEvent(ModuleName, "threat_feed_download_failed", core.SeverityLow, "threat feed download failed")
		event.ObservationOnly = true
		g.raiseAlert(event, core.SeverityLow, "Threat Feed Download Failed",
			fmt.Sprintf("The list from %s could not be downloaded: %s. The last good copy stays in use. 1-SEC tries again every hour.", d.host, message), "threat_feed_download_failed")
	}
}
