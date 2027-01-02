package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
)

// OfficeCollector reads the audit log of Exchange and SharePoint of one
// Microsoft 365 tenant through the Management Activity API:
// https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference
//
// Config:
//
//	type: office365
//	log_path: "<tenant ID>"
//
// Environment: ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET, an app registration with
// the application permission ActivityFeed.Read of the Office 365 Management APIs.
//
// The API gives nothing before somebody asked for the log once. The collector
// does this. It is the only thing that it changes.
type OfficeCollector struct {
	pollLoop
	api       *EntraCollector // signs in and sends the calls
	tag       string
	stateFile string
	state     officeState
	seen      *lru.Cache[string, struct{}]
	notBefore time.Time
	asked     map[string]time.Time
	tries     map[string]int // failed tries to read a file of records
	saved     time.Time
	span      time.Duration // when officeWindow holds too many files for one poll
}

type officeState struct {
	Version int       `json:"version"`
	Cursor  time.Time `json:"cursor"`
	Seen    []string  `json:"seen"`
}

const (
	officeStateVers = 1
	officeMaxParts  = 200 // files of records in one poll
	officeMaxPages  = 20
	officeWindow    = 12 * time.Hour // the API allows 24 hours for one question
	officeMaxBehind = 7*24*time.Hour - 30*time.Minute
	officeOverlap   = 30 * time.Minute
	officeAskAgain  = 15 * time.Minute // as Microsoft asks for
	officeTries     = 5                // to read the same file of records
	officeTriesDown = 60               // the same when Microsoft says that the fault is on its side
)

var (
	officeLogs     = []string{"Audit.Exchange", "Audit.SharePoint"}
	officeTenantRX = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func NewOfficeCollector(tenant, tag string) *OfficeCollector {
	seen, _ := lru.New[string, struct{}](50000)
	tag = cmp.Or(tag, "office365")
	api := NewEntraCollector(tenant, tag)
	api.graph = "https://manage.office.com"
	return &OfficeCollector{pollLoop: pollLoop{interval: time.Minute, pause: oktaCatchUpPause}, api: api, tag: tag, seen: seen, asked: map[string]time.Time{}, tries: map[string]int{}}
}

func (c *OfficeCollector) Name() string { return "office365:" + c.api.tenant }

func (c *OfficeCollector) useCheckpointDir(dir string) {
	if dir != "" {
		hash := sha256.Sum256([]byte(c.api.tenant + "\x00" + c.tag))
		c.stateFile = filepath.Join(dir, fmt.Sprintf("office365-%x.json", hash[:16]))
	}
}

func (c *OfficeCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if err := c.prepare(); err != nil {
		return err
	}
	c.pollLoop.start(ctx, func(ctx context.Context) string { return c.poll(ctx, bus.PublishEvent, logger) })
	return nil
}

func (c *OfficeCollector) prepare() error {
	if !officeTenantRX.MatchString(c.api.tenant) {
		return errors.New("office365 needs the tenant ID in log_path, such as 00000000-0000-0000-0000-000000000000; the overview page of Entra ID shows it")
	}
	c.api.id, c.api.secret = os.Getenv("ENTRA_CLIENT_ID"), os.Getenv("ENTRA_CLIENT_SECRET")
	if c.api.id == "" || c.api.secret == "" {
		return errors.New("ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET are needed for Microsoft 365")
	}
	if err := loadPollState(c.stateFile, &c.state); err != nil {
		return fmt.Errorf("office365: %w", err)
	}
	if c.state.Version != 0 && c.state.Version != officeStateVers {
		return errors.New("the Microsoft 365 checkpoint comes from another version of 1-SEC; move it away to start again")
	}
	for _, id := range c.state.Seen {
		c.seen.Add(id, struct{}{})
	}
	c.state.Seen = nil
	return nil
}

func (c *OfficeCollector) feed() string {
	return c.api.graph + "/api/v1.0/" + c.api.tenant + "/activity/feed"
}

func (c *OfficeCollector) poll(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) (state string) {
	now := time.Now().UTC()
	if now.Before(c.notBefore) {
		return "rate_limited"
	}
	changed := false
	defer func() {
		if changed || now.Sub(c.saved).Abs() >= pollSaveEvery {
			c.saved = now
			if err := savePollState(c.stateFile, officeState{officeStateVers, c.state.Cursor, c.seen.Keys()}); err != nil {
				c.saved = time.Time{}
				logger.Error().Err(err).Str("source", c.Name()).Msg("the place in the Microsoft 365 log cannot be saved; events may repeat after a restart")
				if state == "current" {
					state = "checkpoint_failed"
				}
			}
		}
		if ctx.Err() != nil {
			state = "stopped"
		}
	}()
	if c.state.Cursor.IsZero() {
		c.state.Cursor, changed = now.Add(-oktaFirstLookback), true
	}
	if c.state.Cursor.After(now.Add(5 * time.Minute)) {
		logger.Error().Msg("the clock is behind the last Microsoft 365 record read; waiting for the right time")
		return "clock_behind"
	}
	if oldest := now.Add(-officeMaxBehind); c.state.Cursor.Before(oldest) {
		logger.Error().Str("source", c.Name()).Time("from", c.state.Cursor).Time("to", oldest).Msg("the engine was away for about 7 days or more; Microsoft no longer gives the records of this time")
		c.state.Cursor, changed = oldest, true
	}
	from, to, behind := c.state.Cursor.Add(-officeOverlap), now, false
	if oldest := now.Add(-officeMaxBehind); from.Before(oldest) {
		from = oldest
	}
	if end := from.Add(cmp.Or(c.span, officeWindow)); end.Before(now) {
		to, behind = end, true
	}
	failed := func(err error) string {
		var refused entraStatus
		if errors.As(err, &refused) && refused.wait > 0 {
			c.notBefore = now.Add(min(refused.wait, entraMaxWait))
			return "rate_limited"
		}
		if ctx.Err() == nil {
			logger.Error().Err(err).Str("source", c.Name()).Msg("reading the Microsoft 365 log failed")
		}
		return "fetch_failed"
	}

	whole, cut, off, parts := true, false, false, 0
	for _, log := range officeLogs {
		found, all, err := c.list(ctx, log, from, to)
		if errors.Is(err, errManyPages) {
			if half := to.Sub(from) / 2; half > officeOverlap { // less would not move the place forward
				c.span = half
				logger.Info().Str("source", c.Name()).Str("log", log).Msg("Microsoft 365 has more records than one poll may read; 1-SEC asks again for half of the time")
				return "catching_up"
			}
			cut, err = true, nil
		}
		var refused entraStatus
		if errors.As(err, &refused) && (refused.reason == "AF20022" || refused.reason == "AF20023") {
			again, stopped := !c.asked[log].IsZero(), refused.reason == "AF20023"
			if now.Sub(c.asked[log]) >= officeAskAgain {
				err := c.api.get(ctx, http.MethodPost, c.feed()+"/subscriptions/start?"+url.Values{"contentType": {log}, "PublisherIdentifier": {c.api.tenant}}.Encode(), nil)
				if err != nil && (!errors.As(err, &refused) || refused.wait > 0) {
					return failed(err)
				}
				c.asked[log] = now
				switch {
				case err != nil:
					again = true
					logger.Error().Err(err).Str("source", c.Name()).Str("log", log).Msg("Microsoft does not hand out this log, so nothing in it is checked; is auditing on for the company, and may the app read it?")
				case stopped:
					logger.Warn().Str("source", c.Name()).Str("log", log).Msg("somebody switched off at Microsoft that this log is handed out; 1-SEC switched it on again")
				default:
					logger.Info().Str("source", c.Name()).Str("log", log).Msg("asked Microsoft to hand out this log from now on; the first records can take up to 12 hours")
				}
			}
			off = off || again // after the first request it should be there
			continue
		}
		if err != nil {
			return failed(err)
		}
		whole = whole && all
		for _, part := range found {
			if c.seen.Contains(part.ID) {
				continue
			}
			if parts++; parts > officeMaxParts {
				return "catching_up" // the rest comes with the next poll
			}
			var records []json.RawMessage
			if err := c.api.get(ctx, http.MethodGet, part.Address, &records); err != nil {
				if !c.leaveOut(part.ID, err) {
					return failed(err)
				}
				if n := c.tries[part.ID]; n > 0 {
					logger.Error().Err(err).Str("source", c.Name()).Str("file", part.ID).Int("tries", n).Msg("a file of Microsoft 365 records could not be read and is left out; it was not checked")
				}
				delete(c.tries, part.ID)
				c.seen.Add(part.ID, struct{}{})
				whole, changed = false, true
				continue
			}
			delete(c.tries, part.ID)
			for _, data := range records {
				var raw record
				if json.Unmarshal(data, &raw) != nil || !isOffice(raw) {
					whole = false
					continue
				}
				id := cutTo(raw.text("Id"), 128)
				if id == "" { // it should always have one; two such records are still two
					id = fmt.Sprintf("%x", sha256.Sum256(data))
				}
				id = "record " + id
				if c.seen.Contains(id) {
					continue
				}
				if event := officeEvent(c.tag, raw); event != nil {
					event.Source = "collector:" + c.tag
					if err := publish(event); err != nil {
						logger.Error().Err(err).Str("source", c.Name()).Msg("a Microsoft 365 event could not be published; it is read again")
						return "publish_failed"
					}
					c.seen.Add(id, struct{}{})
					changed = true
				}
			}
			c.seen.Add(part.ID, struct{}{})
			changed = true
		}
	}
	c.state.Cursor = to
	if !behind {
		c.span = 0
	}
	switch {
	case cut:
		logger.Error().Str("source", c.Name()).Msg("Microsoft 365 has more records than one poll may read, also in a short time; some were left out")
		return "partial_response"
	case !whole:
		logger.Error().Str("source", c.Name()).Msg("some Microsoft 365 records were unreadable or no longer there; they were left out")
		return "partial_response"
	case behind:
		return "catching_up"
	case off:
		return "log_off"
	}
	return "current"
}

// leaveOut counts the tries to read a file of records. It is true when a better
// answer is no longer expected. A lost connection and a request to wait do not
// count.
func (c *OfficeCollector) leaveOut(id string, err error) bool {
	var refused entraStatus
	var syntax *json.SyntaxError
	var kind *json.UnmarshalTypeError
	most := officeTries
	switch {
	case errors.As(err, &refused):
		if refused.reason == "AF20051" { // it is older than 7 days
			return true
		}
		if refused.wait > 0 {
			return false
		}
		if refused.code >= http.StatusInternalServerError {
			most = officeTriesDown
		}
	case !errors.As(err, &syntax) && !errors.As(err, &kind) && !errors.Is(err, errEntraTooLarge):
		return false
	}
	c.tries[id]++
	return c.tries[id] >= most
}

type officePart struct {
	ID      string `json:"contentId"`
	Address string `json:"contentUri"`
}

// list names the parts of a log that became ready in a time span. With
// errManyPages they are not all.
func (c *OfficeCollector) list(ctx context.Context, log string, from, to time.Time) (parts []officePart, whole bool, err error) {
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05") }
	base, whole := c.feed()+"/subscriptions/content", true
	next := base + "?" + url.Values{"contentType": {log}, "startTime": {stamp(from)}, "endTime": {stamp(to)}, "PublisherIdentifier": {c.api.tenant}}.Encode()
	for page := 0; next != ""; page++ {
		if page == officeMaxPages {
			return parts, whole, errManyPages
		}
		var found []officePart
		if err := c.api.get(ctx, http.MethodGet, next, &found); err != nil {
			return nil, false, err
		}
		for _, part := range found {
			// The token goes only to the same feed of the same host.
			if part.ID == "" || len(part.ID) > 512 || !inOfficeFeed(part.Address, c.feed()+"/audit/") {
				whole = false
				continue
			}
			parts = append(parts, part)
		}
		if next = c.api.answered.Get("NextPageUri"); next != "" && !sameGraphLog(next, base) {
			return nil, false, errors.New("the link to the next page leads somewhere else")
		}
	}
	return parts, whole, nil
}

func inOfficeFeed(link, base string) bool {
	a, err := url.Parse(link)
	b, _ := url.Parse(base)
	return err == nil && a.User == nil && a.Scheme == b.Scheme && strings.EqualFold(a.Host, b.Host) && !strings.Contains(a.Path, "..") &&
		strings.HasPrefix(strings.ToLower(a.Path), strings.ToLower(b.Path))
}
