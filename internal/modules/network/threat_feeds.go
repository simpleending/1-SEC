package network

// Opt-in threat-indicator files. They extend IPReputation, whose built-in list is
// otherwise empty, with operator-supplied addresses, names and checksums that
// carry an age and an expiry. Only lists under "downloads" are fetched.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	maxFeedFiles      = 8
	maxFeedBytes      = 16 << 20
	maxFeedIndicators = 100000 // per file
	feedAlertInterval = 10 * time.Minute
	feedAlertMemory   = 10000
)

// One equality comparison of a STIX pattern (see stixParts). Anything richer is
// counted as unsupported instead of being half understood.
var stixEquality = regexp.MustCompile(`^\s*\[\s*(ipv4-addr|ipv6-addr|domain-name):value\s*=\s*'([^'\\]+)'\s*\]\s*$`)

type validity struct {
	from, until time.Time // zero means no bound
}

func (v validity) active(now time.Time) bool {
	return !now.Before(v.from) && (v.until.IsZero() || now.Before(v.until))
}

func (v validity) expired(now time.Time) bool { return !v.until.IsZero() && !now.Before(v.until) }

type threatFeed struct {
	path, kind  string
	prefixes    map[netip.Prefix][]validity
	v4, v6      []int // prefix lengths present, so a lookup is a few map reads
	domains     map[string][]validity
	marks       map[string][]validity // checksums of files and certificates, JA3 and JA4
	from        *feedDownload         // nil for a file of the operator
	downloaded  bool
	waiting     bool // not downloaded yet
	indicators  int
	unsupported int
	revoked     int
	leftOut     [leftOutKinds]int
	newest      time.Time // latest STIX "modified"
	fileTime    time.Time
	size        int64
	loadedAt    time.Time
	lastError   string
}

type threatFeeds struct {
	mu         sync.RWMutex
	feeds      []*threatFeed
	staleAfter time.Duration
	downloads  []*feedDownload
	client     *http.Client

	matches, staleMatches, expiredMatches int64
	alerted                               *lru.Cache[string, time.Time]
}

// ThreatFeedStatus describes one configured feed file.
type ThreatFeedStatus struct {
	File           string
	Kind           string // ip-list, list or stix-2.1
	DownloadedFrom string // computer name, never the whole address
	Indicators     int
	Active         int
	Expired        int
	Unsupported    int
	Revoked        int
	// Entries that could match ordinary traffic are left out and counted here.
	LeftOutNoComputer int // loopback, multicast and broadcast
	LeftOutPrivate    int // private addresses in a downloaded list
	LeftOutCommon     int // names that everybody uses
	LoadedAt          time.Time
	FileTime          time.Time
	Age               time.Duration // since FileTime; meaningless when FileTime is in the future
	Newest            time.Time     // newest STIX indicator change; zero for a plain list
	Stale             bool
	LastError         string // set while the last good copy is in use after a failed reload
}

// ThreatIntelStatus covers every configured feed. No feeds means the feature is off.
type ThreatIntelStatus struct {
	Enabled        bool
	StaleAfter     time.Duration
	Feeds          []ThreatFeedStatus
	Matches        int64 // against an indicator from a current feed
	StaleMatches   int64
	ExpiredMatches int64 // hits only on expired indicators; these raise no alert
}

func (g *Guardian) ThreatIntelStatus() ThreatIntelStatus {
	if g.ipReputation == nil || g.ipReputation.feeds == nil {
		return ThreatIntelStatus{}
	}
	return g.ipReputation.feeds.status(time.Now())
}

func (t *threatFeeds) status(now time.Time) ThreatIntelStatus {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := ThreatIntelStatus{Enabled: true, StaleAfter: t.staleAfter, Matches: t.matches, StaleMatches: t.staleMatches, ExpiredMatches: t.expiredMatches}
	for _, f := range t.feeds {
		s := ThreatFeedStatus{File: f.path, Kind: f.kind, Indicators: f.indicators, Unsupported: f.unsupported, Revoked: f.revoked,
			LeftOutNoComputer: f.leftOut[noComputer], LeftOutPrivate: f.leftOut[privatePlace], LeftOutCommon: f.leftOut[commonName],
			LoadedAt: f.loadedAt, FileTime: f.fileTime, Age: now.Sub(f.fileTime), Newest: f.newest,
			Stale: t.stale(f, now), LastError: f.lastError}
		if f.from != nil {
			s.DownloadedFrom = f.from.host
			s.LastError = cmp.Or(f.lastError, f.from.lastError)
		}
		if f.waiting {
			s.Kind, s.Age, s.Stale = "waiting for the first download", 0, false
		}
		count := func(list []validity) {
			for _, v := range list {
				if v.active(now) {
					s.Active++
				} else if v.expired(now) {
					s.Expired++
				}
			}
		}
		for _, list := range f.prefixes {
			count(list)
		}
		for _, list := range f.domains {
			count(list)
		}
		for _, list := range f.marks {
			count(list)
		}
		out.Feeds = append(out.Feeds, s)
	}
	return out
}

// A file dated in the future has no usable age, so it is not trusted as current.
func (t *threatFeeds) stale(f *threatFeed, now time.Time) bool {
	return now.Sub(f.fileTime) > t.staleAfter || f.fileTime.After(now.Add(5*time.Minute))
}

func settingsBlock(settings map[string]interface{}, name string, keys ...string) (map[string]interface{}, error) {
	raw, set := settings[name]
	if !set {
		return nil, nil
	}
	block, ok := raw.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("%s must be a settings block", name)
	}
next:
	for key := range block {
		for _, known := range keys {
			if key == known {
				continue next
			}
		}
		return nil, fmt.Errorf("%s has an unknown setting %q", name, key)
	}
	return block, nil
}

func wholeSetting(block map[string]interface{}, name, key string, fallback, low, high int) (int, error) {
	raw, set := block[key]
	if !set {
		return fallback, nil
	}
	value, ok := raw.(int)
	if f, isFloat := raw.(float64); isFloat && f >= float64(low) && f <= float64(high) && f == float64(int(f)) {
		value, ok = int(f), true
	}
	if !ok || value < low || value > high {
		return 0, fmt.Errorf("%s.%s must be a whole number from %d to %d", name, key, low, high)
	}
	return value, nil
}

func newThreatFeeds(settings map[string]interface{}, folder string) (*threatFeeds, time.Duration, error) {
	block, err := settingsBlock(settings, "threat_feed", "files", "downloads", "stale_after_hours", "check_seconds")
	if block == nil || err != nil {
		return nil, 0, err
	}
	hours, err := wholeSetting(block, "threat_feed", "stale_after_hours", 72, 1, 8760)
	if err != nil {
		return nil, 0, err
	}
	seconds, err := wholeSetting(block, "threat_feed", "check_seconds", 60, 1, 86400)
	if err != nil {
		return nil, 0, err
	}
	var files []string
	switch list := block["files"].(type) {
	case []string:
		files = list
	case []interface{}:
		for _, entry := range list {
			path, ok := entry.(string)
			if !ok {
				return nil, 0, errors.New("threat_feed.files entries must be file paths")
			}
			files = append(files, path)
		}
	}
	downloads, err := newFeedDownloads(block["downloads"], folder)
	if err != nil {
		return nil, 0, err
	}
	if block["files"] != nil && len(files) == 0 || len(files)+len(downloads) == 0 || len(files)+len(downloads) > maxFeedFiles {
		return nil, 0, fmt.Errorf("threat_feed.files must list 1 to %d file paths (together with downloads)", maxFeedFiles)
	}
	t := &threatFeeds{staleAfter: time.Duration(hours) * time.Hour, downloads: downloads, client: newFeedClient()}
	t.alerted, _ = lru.New[string, time.Time](feedAlertMemory)
	for _, path := range files {
		f, err := loadThreatFeed(path, false)
		if err != nil {
			return nil, 0, fmt.Errorf("threat_feed: %w", err)
		}
		t.feeds = append(t.feeds, f)
	}
	for _, d := range downloads {
		f, err := loadThreatFeed(d.path, true) // from an earlier run
		if err != nil {
			f = &threatFeed{path: d.path, downloaded: true, waiting: true}
		} else {
			d.version = d.readVersion()
			d.next = f.fileTime.Add(d.every)
			if d.next.After(time.Now().Add(d.every)) { // the clock was wrong
				d.next = time.Time{}
			}
		}
		f.from = d
		t.feeds = append(t.feeds, f)
	}
	return t, time.Duration(seconds) * time.Second, nil
}

func loadThreatFeed(path string, downloaded bool) (*threatFeed, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read feed: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxFeedBytes {
		return nil, fmt.Errorf("feed %s must be a regular file of at most %d MiB", path, maxFeedBytes>>20)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read feed: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFeedBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read feed: %w", err)
	}
	if len(data) > maxFeedBytes {
		return nil, fmt.Errorf("feed %s is larger than %d MiB", path, maxFeedBytes>>20)
	}
	f := &threatFeed{path: path, downloaded: downloaded, prefixes: map[netip.Prefix][]validity{}, domains: map[string][]validity{}, marks: map[string][]validity{},
		fileTime: info.ModTime(), size: info.Size(), loadedAt: time.Now()}
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if bytes.HasPrefix(data, []byte("{")) {
		f.kind = "stix-2.1"
		err = f.parseSTIX(data)
	} else {
		f.kind = "ip-list"
		err = f.parseList(string(data))
	}
	if err != nil {
		return nil, fmt.Errorf("feed %s: %w", path, err)
	}
	// A bundle that only revokes is a valid update, not a damaged file.
	// Neither is a file of the operator with only entries that are never used.
	// A CrowdSec that blocks nobody is healthy too.
	quiet := downloaded && f.unsupported == 0 && bytes.HasPrefix(data, []byte(crowdSecMark))
	if f.indicators == 0 && f.revoked == 0 && !quiet && (downloaded || f.leftOut == [leftOutKinds]int{}) {
		return nil, fmt.Errorf("feed %s has no usable indicators (%d unsupported)", path, f.unsupported)
	}
	return f, nil
}

var errTooManyIndicators = fmt.Errorf("more than %d indicators", maxFeedIndicators)

var errTooBroad = errors.New("range is too broad for a threat indicator (IPv4 /8 or IPv6 /16 is the widest)")

func parseIndicatorPrefix(text string) (netip.Prefix, error) {
	if len(text) > 64 {
		return netip.Prefix{}, errors.New("not an IP address or CIDR")
	}
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		addr, addrErr := netip.ParseAddr(text)
		if addrErr != nil || addr.Zone() != "" {
			return netip.Prefix{}, errors.New("not an IP address or CIDR")
		}
		prefix = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return prefix, errTooBroad
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	// One bad line such as 0.0.0.0/0 must not mark every address as a threat.
	if (prefix.Addr().Is4() && prefix.Bits() < 8) || (prefix.Addr().Is6() && prefix.Bits() < 16) {
		return prefix.Masked(), errTooBroad
	}
	return prefix.Masked(), nil
}

func (f *threatFeed) addPrefix(prefix netip.Prefix, v validity) {
	if _, exists := f.prefixes[prefix]; !exists {
		lengths := &f.v6
		if prefix.Addr().Is4() {
			lengths = &f.v4
		}
		found := false
		for _, bits := range *lengths {
			found = found || bits == prefix.Bits()
		}
		if !found {
			*lengths = append(*lengths, prefix.Bits())
		}
	}
	f.prefixes[prefix] = append(f.prefixes[prefix], v)
	f.indicators++
}

type stixIndicator struct {
	ID          string   `json:"id"`
	SpecVersion string   `json:"spec_version"`
	Modified    string   `json:"modified"`
	Revoked     bool     `json:"revoked"`
	Pattern     string   `json:"pattern"`
	PatternType string   `json:"pattern_type"`
	ValidFrom   string   `json:"valid_from"`
	ValidUntil  string   `json:"valid_until"`
	Types       []string `json:"indicator_types"`

	modified time.Time
}

func (f *threatFeed) parseSTIX(data []byte) error {
	var bundle struct {
		Type    string            `json:"type"`
		Objects []json.RawMessage `json:"objects"`
	}
	if err := json.Unmarshal(data, &bundle); err != nil {
		return fmt.Errorf("invalid STIX JSON: %w", err)
	}
	if bundle.Type != "bundle" {
		return errors.New("JSON is not a STIX bundle")
	}
	// A bundle may carry several versions of one object; only the newest counts,
	// so a later revocation removes an earlier indicator.
	latest := map[string]stixIndicator{}
	for _, raw := range bundle.Objects {
		var kind struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &kind); err != nil {
			return fmt.Errorf("invalid STIX object: %w", err)
		}
		if kind.Type != "indicator" {
			continue
		}
		var ind stixIndicator
		if err := json.Unmarshal(raw, &ind); err != nil {
			return fmt.Errorf("invalid STIX indicator: %w", err)
		}
		var err error
		if ind.modified, err = time.Parse(time.RFC3339, ind.Modified); err != nil || ind.ID == "" || ind.SpecVersion != "2.1" {
			f.unsupported++
			continue
		}
		if previous, seen := latest[ind.ID]; !seen && len(latest) >= maxFeedIndicators {
			return errTooManyIndicators
		} else if !seen || ind.modified.After(previous.modified) {
			latest[ind.ID] = ind
		}
	}
	for _, ind := range latest {
		if ind.modified.After(f.newest) {
			f.newest = ind.modified
		}
		if ind.Revoked {
			f.revoked++
		} else if slices.Contains(ind.Types, "benign") { // says that it is no threat
			f.unsupported++
		} else if !f.addSTIX(ind) {
			f.unsupported++
		}
	}
	return nil
}

// addSTIX takes an indicator when every one of its comparisons can be used.
func (f *threatFeed) addSTIX(ind stixIndicator) bool {
	parts := stixParts(ind.Pattern)
	for _, part := range parts {
		if stixEquality.FindString(part) == "" && stixChecksum.FindString(part) == "" {
			return false
		}
	}
	used := false
	for _, part := range parts {
		one := ind
		one.Pattern = part
		used = f.addComparison(one) || used
	}
	return used
}

func (f *threatFeed) addComparison(ind stixIndicator) bool {
	match := stixEquality.FindStringSubmatch(ind.Pattern)
	sum := stixChecksum.FindStringSubmatch(ind.Pattern)
	if match == nil && sum == nil || ind.PatternType != "stix" {
		return false
	}
	var v validity
	var err error
	if v.from, err = time.Parse(time.RFC3339, ind.ValidFrom); err != nil {
		return false
	}
	if ind.ValidUntil != "" {
		if v.until, err = time.Parse(time.RFC3339, ind.ValidUntil); err != nil || !v.until.After(v.from) {
			return false
		}
	}
	if sum != nil {
		mark := strings.ToLower(sum[1])
		if !checksum.MatchString(mark) {
			return false
		}
		f.marks[mark] = append(f.marks[mark], v)
		f.indicators++
		return true
	}
	if match[1] == "domain-name" {
		name := normalizeDomain(match[2])
		if name == "" {
			return false
		}
		if isCommonDomain(name) {
			f.leftOut[commonName]++
			return true
		}
		f.domains[name] = append(f.domains[name], v)
		f.indicators++
		return true
	}
	prefix, err := parseIndicatorPrefix(match[2])
	if f.leaveOut(match[2], prefix) {
		return true
	}
	if err != nil || prefix.Addr().Is4() != (match[1] == "ipv4-addr") {
		return false
	}
	f.addPrefix(prefix, v)
	return true
}

func normalizeDomain(name string) string {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if len(name) > 253 || strings.ContainsAny(name, " \t\r\n/") {
		return ""
	}
	return name
}

func parseEventAddr(ip string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(ip)
	return addr.Unmap().WithZone(""), err == nil
}

type feedMatch struct {
	indicator string
	feed      *threatFeed
	stale     bool
}

// find prefers a current feed over a stale one. The second result reports that
// only expired indicators matched.
func (t *threatFeeds) find(now time.Time, look func(*threatFeed, func(string, []validity))) (*feedMatch, bool) {
	var best *feedMatch
	expired := false
	for _, f := range t.feeds {
		stale := t.stale(f, now)
		look(f, func(indicator string, list []validity) {
			for _, v := range list {
				if v.active(now) {
					if best == nil || (best.stale && !stale) {
						best = &feedMatch{indicator, f, stale}
					}
				} else if v.expired(now) {
					expired = true
				}
			}
		})
	}
	return best, expired && best == nil
}

func lookupAddr(addr netip.Addr) func(*threatFeed, func(string, []validity)) {
	return func(f *threatFeed, hit func(string, []validity)) {
		if f.downloaded && within(netip.PrefixFrom(addr, addr.BitLen()), privatePlaces) {
			return // a wide range of the list can hold it
		}
		lengths := f.v6
		if addr.Is4() {
			lengths = f.v4
		}
		for _, bits := range lengths {
			prefix, _ := addr.Prefix(bits)
			if list := f.prefixes[prefix]; list != nil {
				hit(prefix.String(), list)
			}
		}
	}
}

// checkThreatFeeds compares one event's addresses and DNS name with the feeds.
func (g *Guardian) checkThreatFeeds(event *core.SecurityEvent) {
	t := g.ipReputation.feeds
	if t == nil {
		return
	}
	told := false
	if addr, ok := parseEventAddr(event.SourceIP); ok {
		told = g.reportFeedMatch(event, "source", addr.String(), lookupAddr(addr), !addr.IsGlobalUnicast() || addr.IsPrivate())
	}
	// The source of an outbound connection or lookup is the local machine that
	// may need help, so these matches must never cause it to be blocked.
	if addr, ok := parseEventAddr(event.DestIP); ok {
		told = g.reportFeedMatch(event, "destination", addr.String(), lookupAddr(addr), true) || told
	}
	if event.Type == "dns_query" || event.Type == "dns_response" {
		// Strangers can ask a public name server here for any name.
		if name := normalizeDomain(getStringDetail(event, "domain")); name != "" && !onInternet(event.SourceIP) {
			g.reportFeedMatch(event, "DNS name", name, lookupName(name), true)
		}
		return
	}
	if !told { // one connection, one alert
		g.checkFeedNames(event)
	}
}

// reportFeedMatch reports whether an indicator matched.
func (g *Guardian) reportFeedMatch(event *core.SecurityEvent, role, value string, look func(*threatFeed, func(string, []validity)), adviseOnly bool) bool {
	t := g.ipReputation.feeds
	now := time.Now()
	t.mu.Lock()
	match, expired := t.find(now, look)
	switch {
	case expired:
		t.expiredMatches++
	case match != nil && match.stale:
		t.staleMatches++
	case match != nil:
		t.matches++
	}
	if match == nil {
		t.mu.Unlock()
		return false
	}
	role, weak := strings.CutSuffix(role, weakMatch)
	// Advisory reports keep their own key so they cannot silence an alert that
	// is allowed to trigger a response.
	key := fmt.Sprintf("%t|%t|%s|%s|%s|%s", core.EventMayAffectLocalResponse(event), match.stale, role, value, event.SourceIP, event.DestIP)
	if role == "DNS name" || role == "server name" {
		// The lookup and the connections after it are one contact.
		key = fmt.Sprintf("name|%t|%s|%s", match.stale, match.indicator, asker(event))
	} else if weak {
		key = fmt.Sprintf("weak|%t|%s|%s", match.stale, value, event.SourceIP)
	}
	last, seen := t.alerted.Get(key)
	repeat := seen && now.Sub(last) < feedAlertInterval
	if !repeat {
		t.alerted.Add(key, now)
	}
	fileTime := match.feed.fileTime
	t.mu.Unlock()
	if repeat {
		return true
	}

	observed := *event
	observed.ObservationOnly = event.ObservationOnly || adviseOnly || match.stale
	where := fmt.Sprintf("The %s %s matches indicator %s in feed %s", role, value, match.indicator, filepath.Base(match.feed.path))
	if match.stale {
		g.raiseAlert(&observed, core.SeverityMedium, "Stale Threat Indicator Match",
			fmt.Sprintf("%s, but that feed is stale (file dated %s, limit %s). Refresh the feed before acting on this match.",
				where, fileTime.UTC().Format(time.RFC3339), t.staleAfter), "threat_feed_stale_match")
		return true
	}
	severity, note := core.SeverityHigh, "A match shows contact with a listed indicator, not a confirmed compromise."
	if role == "source" && stoppedByFirewall(event) {
		severity, note = core.SeverityLow, "The firewall stopped the packet, so nothing is left to do."
	}
	if weak {
		severity, note = core.SeverityMedium, "Harmless programs can have the same TLS fingerprint, so check which program made the connection."
		if role == "file" {
			note = "The connection came from the internet. Check if the server keeps or runs the file."
		}
	}
	g.raiseAlert(&observed, severity, "Threat Indicator Match",
		fmt.Sprintf("%s (file dated %s). %s", where, fileTime.UTC().Format(time.RFC3339), note), "threat_feed_match")
	return true
}

func (g *Guardian) watchThreatFeeds(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	if len(g.ipReputation.feeds.downloads) > 0 {
		g.downloadThreatFeeds(ctx)
		g.reloadThreatFeeds()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.downloadThreatFeeds(ctx)
			g.reloadThreatFeeds()
		}
	}
}

// reloadThreatFeeds replaces changed feeds. A failed reload keeps the last good
// copy, which goes on aging toward the stale limit, and says so once per error.
func (g *Guardian) reloadThreatFeeds() {
	t := g.ipReputation.feeds
	for i := range t.feeds { // only this goroutine replaces entries
		old := t.feeds[i]
		info, err := os.Stat(old.path)
		if err == nil && old.lastError == "" && info.Size() == old.size && info.ModTime().Equal(old.fileTime) {
			continue
		}
		if old.waiting && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		fresh, err := loadThreatFeed(old.path, old.downloaded)
		if err == nil {
			fresh.from = old.from
			t.mu.Lock()
			t.feeds[i] = fresh
			t.mu.Unlock()
			g.logger.Info().Str("feed", old.path).Int("indicators", fresh.indicators).Msg("threat feed reloaded")
			continue
		}
		if old.from != nil {
			old.from.version = feedVersion{} // ask for the whole list next time
		}
		message := err.Error()
		if message == old.lastError {
			continue
		}
		t.mu.Lock()
		old.lastError = message
		t.mu.Unlock()
		g.logger.Warn().Str("feed", old.path).Err(err).Msg("threat feed reload failed; the last good copy stays in use")
		event := core.NewSecurityEvent(ModuleName, "threat_feed_reload_failed", core.SeverityLow, "threat feed reload failed")
		event.ObservationOnly = true
		g.raiseAlert(event, core.SeverityLow, "Threat Feed Reload Failed",
			fmt.Sprintf("Feed %s could not be reloaded. The last good copy (file dated %s, %d indicators) stays in use. Reason: %s",
				filepath.Base(old.path), old.fileTime.UTC().Format(time.RFC3339), old.indicators, message), "threat_feed_reload_failed")
	}
}
