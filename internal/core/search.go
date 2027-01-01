package core

// Search reads stored events and alerts, newest first. It reads the store once
// per question instead of keeping an index, so it is bounded in time, records
// and answer size, and it always says how much it read.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nats-io/nats.go"
)

const (
	maxSearchResults = 1000
	maxSearchReply   = 8 << 20
	searchBlockBytes = 32 << 20
)

var (
	// The API has to answer within 15 seconds.
	searchTime      = 8 * time.Second
	searchBlockTime = 12 * time.Second

	ErrSearchRequest = errors.New("this search is not possible")
	ErrSearchBusy    = errors.New("another search is running; try again in a few seconds")
	ErrSearchSlow    = errors.New("the event store answers too slowly; try again or search a shorter time")
)

// SearchFilter is what a record must fit. Every field that is set counts.
type SearchFilter struct {
	Since, Until time.Time // when 1-SEC stored it
	Addresses    netip.Prefix
	User         string
	Module       string
	Type         string
	MinSeverity  Severity
	Text         string
	Limit        int
	Before       string // go on after the last page
}

// Searched says what the answer stands for.
type Searched struct {
	Records  int        `json:"records"` // read, not found
	Bytes    int64      `json:"bytes"`
	From     *time.Time `json:"from,omitempty"` // the oldest and newest record that was read
	To       *time.Time `json:"to,omitempty"`
	Complete bool       `json:"complete"`                // everything that the question covers was read
	Stopped  string     `json:"stopped,omitempty"`       // why not
	Next     string     `json:"next,omitempty"`          // the value of before for the next page
	Oldest   *time.Time `json:"oldest_stored,omitempty"` // older ones are gone
}

var searchParams = []string{"since", "until", "ip", "user", "module", "type", "min_severity", "text", "limit", "before"}

// SearchParams are the names of all filters.
func SearchParams() []string { return searchParams }

// ParseSearch reads the question strictly. An unknown or wrong filter is an
// error, because without it the answer would look right and be wrong.
func ParseSearch(q url.Values, now time.Time, defaultLimit int) (f SearchFilter, err error) {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrSearchRequest, fmt.Sprintf(format, args...))
	}
	for name, values := range q {
		if !slices.Contains(searchParams, name) {
			return f, bad("unknown filter %q (use %s)", PlainText(name, 40), strings.Join(searchParams, ", "))
		}
		if len(values) != 1 || len(values[0]) > 300 || !utf8.ValidString(values[0]) {
			return f, bad("%s needs one value of at most 300 bytes", name)
		}
	}
	if f.Since, err = ParseSearchTime(q.Get("since"), now); err != nil {
		return f, bad("since: %v", err)
	}
	if f.Until, err = ParseSearchTime(q.Get("until"), now); err != nil {
		return f, bad("until: %v", err)
	}
	if !f.Since.IsZero() && !f.Until.IsZero() && !f.Since.Before(f.Until) {
		return f, bad("since must be before until")
	}
	if text := strings.TrimSpace(q.Get("ip")); text != "" {
		if f.Addresses, err = netip.ParsePrefix(text); err != nil {
			ip, err := netip.ParseAddr(text)
			if err != nil {
				return f, bad("ip %q is no address and no network", PlainText(text, 60))
			}
			ip = ip.Unmap().WithZone("")
			f.Addresses = netip.PrefixFrom(ip, ip.BitLen())
		}
	}
	if text := q.Get("min_severity"); text != "" {
		if !KnownSeverity(text) {
			return f, bad("unknown severity %q; use INFO, LOW, MEDIUM, HIGH or CRITICAL", PlainText(text, 40))
		}
		f.MinSeverity = ParseSeverity(text)
	}
	f.User, f.Module, f.Type, f.Text, f.Before = strings.TrimSpace(q.Get("user")), q.Get("module"), q.Get("type"), q.Get("text"), q.Get("before")
	if f.Text != "" && utf8.RuneCountInString(f.Text) < 2 {
		return f, bad("text needs at least 2 characters")
	}
	f.Limit = defaultLimit
	if text := q.Get("limit"); text != "" {
		if f.Limit, err = strconv.Atoi(text); err != nil || f.Limit < 1 || f.Limit > maxSearchResults {
			return f, bad("limit must be between 1 and %d; for more, ask for the next page with before", maxSearchResults)
		}
	}
	return f, nil
}

// ParseSearchTime reads a time, a day (local time of this computer) or how long
// ago, such as 24h or 7d.
func ParseSearchTime(text string, now time.Time) (time.Time, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, text); err == nil {
		return t, nil
	}
	for _, layout := range []string{"2006-01-02", "2006-01-02 15:04", "2006-01-02T15:04"} {
		if t, err := time.ParseInLocation(layout, text, time.Local); err == nil {
			return t, nil
		}
	}
	ago, err := ParseLongDuration(text)
	if err != nil || ago <= 0 {
		return time.Time{}, fmt.Errorf("%q is no time; write 24h, 7d, 2027-01-31 or 2027-01-31T08:00", PlainText(text, 40))
	}
	return now.Add(-ago), nil
}

// anyText shows each text and number in a value until found says yes.
func anyText(v any, found func(string) bool) bool {
	switch v := v.(type) {
	case nil:
		return false
	case string:
		return found(v)
	case map[string]any:
		for _, item := range v {
			if anyText(item, found) {
				return true
			}
		}
		return false
	case []any:
		for _, item := range v {
			if anyText(item, found) {
				return true
			}
		}
		return false
	case []string:
		return slices.ContainsFunc(v, found)
	default:
		return found(fmt.Sprint(v))
	}
}

func (f *SearchFilter) hasAddress(details map[string]any, more ...string) bool {
	if !f.Addresses.IsValid() {
		return true
	}
	fits := func(text string) bool {
		ip, err := netip.ParseAddr(strings.TrimSpace(text))
		return err == nil && f.Addresses.Contains(ip.Unmap().WithZone(""))
	}
	if slices.ContainsFunc(more, fits) {
		return true
	}
	for _, value := range details { // target_ip, client_ip and so on
		if text, ok := value.(string); ok && fits(text) {
			return true
		}
	}
	return false
}

var searchUserKeys = append(slices.Clone(subjectUserKeys), "email", "actor", "target_user")

func (f *SearchFilter) hasUser(details map[string]any, more string) bool {
	if f.User == "" || strings.EqualFold(more, f.User) {
		return true
	}
	for _, key := range searchUserKeys {
		if text, ok := details[key].(string); ok && strings.EqualFold(strings.TrimSpace(text), f.User) {
			return true
		}
	}
	return false
}

func (f *SearchFilter) hasText(values ...any) bool {
	if f.Text == "" {
		return true
	}
	want := strings.ToLower(f.Text)
	return anyText(values, func(text string) bool { return strings.Contains(strings.ToLower(text), want) })
}

// SearchAlerts looks through the alert list, which has the newest
// alerts.max_store alerts of the last weeks with their current status.
func (p *AlertPipeline) SearchAlerts(f SearchFilter) ([]*Alert, Searched, error) {
	all := p.GetAlerts(SeverityInfo, int(^uint(0)>>1))
	if f.Before != "" {
		i := slices.IndexFunc(all, func(a *Alert) bool { return a.ID == f.Before })
		if i < 0 {
			return nil, Searched{}, fmt.Errorf("%w: the alert named in before is gone; start again without it", ErrSearchRequest)
		}
		all = all[i+1:]
	}
	s := Searched{Complete: true}
	found := []*Alert{}
	for _, a := range all {
		at := a.Timestamp
		if !f.Until.IsZero() && !at.Before(f.Until) {
			continue
		}
		if !f.Since.IsZero() && at.Before(f.Since) {
			continue // restored alerts are not strictly in order
		}
		if len(found) == f.Limit {
			s.Complete, s.Stopped, s.Next = false, "limit", found[len(found)-1].ID
			break
		}
		s.Records++
		if s.To == nil || at.After(*s.To) {
			s.To = &at
		}
		if s.From == nil || at.Before(*s.From) {
			s.From = &at
		}
		about := a.About()
		if a.Severity >= f.MinSeverity && (f.Module == "" || f.Module == a.Module) && (f.Type == "" || f.Type == a.Type) &&
			f.hasAddress(a.Metadata) && f.hasUser(a.Metadata, about.User) &&
			f.hasText(a.ID, a.Title, a.Description, a.Type, a.Metadata, about.User, about.Path, about.Host, a.Mitigations) {
			found = append(found, a)
		}
	}
	return found, s, nil
}

// SearchEvents reads the event store backwards in blocks. What an event says
// that looks like a credential is hidden, and the text filter sees only the rest.
func (b *EventBus) SearchEvents(ctx context.Context, f SearchFilter, secrets []string) ([]map[string]any, Searched, error) {
	if !b.searching.TryLock() {
		return nil, Searched{}, ErrSearchBusy
	}
	defer b.searching.Unlock()
	started := time.Now()
	info, err := b.js.StreamInfo(eventStreamName, nats.Context(ctx))
	if err != nil {
		return nil, Searched{}, fmt.Errorf("opening stored events: %w", err)
	}
	s := Searched{Complete: true}
	found := []map[string]any{}
	if info.State.Msgs == 0 {
		return found, s, nil
	}
	s.Oldest = &info.State.FirstTime
	first, end := info.State.FirstSeq, info.State.LastSeq+1 // end is not read
	at := func(t time.Time) (uint64, error) {
		if t.After(info.State.LastTime) {
			return info.State.LastSeq + 1, nil
		}
		return b.sequenceAt(ctx, t)
	}
	if !f.Since.IsZero() {
		if first, err = at(f.Since); err != nil {
			return nil, s, err
		}
	}
	if !f.Until.IsZero() {
		if end, err = at(f.Until); err != nil {
			return nil, s, err
		}
	}
	if f.Before != "" {
		before, err := strconv.ParseUint(f.Before, 10, 64)
		if err != nil {
			return nil, s, fmt.Errorf("%w: before must come from the last page", ErrSearchRequest)
		}
		end = min(end, before)
	}
	block := min(max(searchBlockBytes/max(info.State.Bytes/info.State.Msgs, 1), 50), 5000)
	needles := [][]byte{jsonNeedle(f.Text), jsonNeedle(f.User)}
	size := 0
	for end > first {
		if time.Since(started) > searchTime {
			s.Complete, s.Stopped, s.Next = false, "time", fmt.Sprint(end)
			break
		}
		start := first
		if end-first > block {
			start = end - block
		}
		page, err := b.searchBlock(ctx, start, end, f, needles, secrets, started.Add(searchBlockTime))
		if errors.Is(err, ErrSearchSlow) && s.Records > 0 {
			s.Complete, s.Stopped, s.Next = false, "time", fmt.Sprint(end)
			break
		}
		if err != nil {
			return nil, s, err
		}
		s.Records += page.records
		s.Bytes += page.bytes
		if !page.from.IsZero() {
			s.From = &page.from
			if s.To == nil {
				s.To = &page.to
			}
		}
		for i := len(page.found) - 1; i >= 0; i-- {
			hit := page.found[i]
			if len(found) == f.Limit || size+hit.size > maxSearchReply && len(found) > 0 {
				s.Complete, s.Stopped, s.Next = false, "limit", fmt.Sprint(hit.seq+1)
				return found, s, nil
			}
			found, size = append(found, hit.event), size+hit.size
		}
		if page.more > 0 { // older ones of this block were dropped
			s.Complete, s.Stopped, s.Next = false, "limit", fmt.Sprint(page.found[0].seq)
			return found, s, nil
		}
		end = start
	}
	return found, s, nil
}

type searchHit struct {
	event map[string]any
	seq   uint64
	size  int
}

type searchPage struct {
	found    []searchHit // oldest first
	more     uint64      // fits that gave way to newer ones
	records  int
	bytes    int64
	from, to time.Time
}

// sequenceAt is the first stored event at or after a time.
func (b *EventBus) sequenceAt(ctx context.Context, t time.Time) (uint64, error) {
	sub, err := b.js.SubscribeSync("sec.events.>", nats.BindStream(eventStreamName), nats.OrderedConsumer(), nats.StartTime(t))
	if err != nil {
		return 0, fmt.Errorf("reading stored events: %w", err)
	}
	defer sub.Unsubscribe()
	wait, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	msg, err := sub.NextMsgWithContext(wait)
	if err != nil {
		return 0, ErrSearchSlow
	}
	meta, err := msg.Metadata()
	if err != nil {
		return 0, err
	}
	return meta.Sequence.Stream, nil
}

func (b *EventBus) searchBlock(ctx context.Context, start, end uint64, f SearchFilter, needles [][]byte, secrets []string, until time.Time) (page searchPage, err error) {
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	sub, err := b.js.SubscribeSync("sec.events.>", nats.BindStream(eventStreamName), nats.OrderedConsumer(), nats.StartSequence(start))
	if err != nil {
		return page, fmt.Errorf("reading stored events: %w", err)
	}
	defer sub.Unsubscribe()
	size := 0
	for {
		msg, err := sub.NextMsgWithContext(ctx)
		if err != nil {
			return page, ErrSearchSlow
		}
		meta, err := msg.Metadata()
		if err != nil {
			return page, err
		}
		seq := meta.Sequence.Stream
		if seq >= end { // the oldest ones can expire while we read
			return page, nil
		}
		page.records++
		page.bytes += int64(len(msg.Data))
		if page.from.IsZero() {
			page.from = meta.Timestamp
		}
		page.to = meta.Timestamp
		if event := f.matchEvent(msg, needles, secrets); event != nil {
			event["stored_at"] = meta.Timestamp.UTC()
			page.found = append(page.found, searchHit{event, seq, len(msg.Data)})
			size += len(msg.Data)
			for len(page.found) > f.Limit || size > maxSearchReply && len(page.found) > 1 {
				size -= page.found[0].size
				page.found = page.found[1:]
				page.more++
			}
		}
		if seq+1 >= end || meta.NumPending == 0 {
			return page, nil
		}
	}
}

// jsonNeedle is the text as it is stored, in small letters. It rules most
// events out without decoding them.
func jsonNeedle(text string) []byte {
	if text == "" {
		return nil
	}
	data, _ := json.Marshal(text)
	return bytes.ToLower(data[1 : len(data)-1])
}

// sameEvent names the other word for one kind of event. Programs send either,
// and a search for one must not hide the other.
var sameEvent = map[string]string{"login_failure": "auth_failure", "login_success": "auth_success", "api_request": "http_request", "api_response": "http_response"}

func eventKind(name string) string { return cmp.Or(sameEvent[name], name) }

func (f *SearchFilter) matchEvent(msg *nats.Msg, needles [][]byte, secrets []string) map[string]any {
	// The subject is sec.events.<module>.<type>.
	module, kind, _ := strings.Cut(strings.TrimPrefix(msg.Subject, "sec.events."), ".")
	if f.Module != "" && f.Module != module || f.Type != "" && eventKind(f.Type) != eventKind(kind) {
		return nil
	}
	if f.Text != "" || f.User != "" {
		small := bytes.ToLower(msg.Data)
		for _, needle := range needles {
			if !bytes.Contains(small, needle) {
				return nil
			}
		}
	}
	var event map[string]any
	d := json.NewDecoder(bytes.NewReader(msg.Data))
	d.UseNumber() // large numbers stay exact
	if d.Decode(&event) != nil || event == nil {
		return nil
	}
	text := func(name string) string { s, _ := event[name].(string); return s }
	details, _ := event["details"].(map[string]any)
	if ParseSeverity(text("severity")) < f.MinSeverity || !f.hasAddress(details, text("source_ip"), text("dest_ip")) || !f.hasUser(details, "") {
		return nil
	}
	if raw := text("raw_data"); raw != "" {
		delete(event, "raw_data")
		event["raw_data_hidden"] = true
	}
	event = hideSecrets("", event, secrets).(map[string]any)
	if !f.hasText(event) {
		return nil
	}
	return event
}

var (
	// Names of values that are long and harmless, such as a hash or a path.
	openDetail = regexp.MustCompile(`(?i)(hash|sha\d*|md5|digest|fingerprint|path|file|name|user|host|id|ip|address|type|module|time(stamp)?|_at|port|severity|source)$`)
	hideDetail = regexp.MustCompile(`(?i)(cookies?|credentials?|passphrase|passwd|private_?key|session_?id|jwt|signature)$`)
)

// hideSecrets returns a copy of an event without what looks like a credential.
func hideSecrets(key string, v any, secrets []string) any {
	if key != "" && (isSensitiveKey(key) || hideDetail.MatchString(key)) {
		return redactedSecretValue(v)
	}
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for name, item := range v {
			out[name] = hideSecrets(name, item, secrets)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = hideSecrets(key, item, secrets)
		}
		return out
	case string:
		v = RedactString(v, secrets)
		if openDetail.MatchString(key) {
			return v
		}
		return RedactCommandLine(v)
	}
	return v
}
