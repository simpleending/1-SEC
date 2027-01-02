package collect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
)

// EntraCollector reads the sign-in log and the audit log of one Microsoft Entra
// ID tenant through Microsoft Graph. Every event is observation-only.
//
// Config:
//
//	type: entra
//	log_path: "<tenant ID or domain>"
//
// Environment:
//
//	ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET: an app registration with the
//	application permission AuditLog.Read.All, and IdentityRiskEvent.Read.All
//	for what Microsoft finds after a sign-in
//
// Microsoft gives the sign-in log only to tenants with a P1 or P2 licence.
type EntraCollector struct {
	pollLoop
	tenant, tag  string
	id, secret   string
	login, graph string // tests only point these elsewhere
	http         *http.Client
	token        string
	answered     http.Header // of the last answer
	until        time.Time
	notBefore    time.Time // Graph asked to wait
	mapper       entraMapper
	stateFile    string
	state        entraState
	seen         *lru.Cache[string, struct{}]
	saved        time.Time
	span         time.Duration // when an hour holds too many records for one poll
	noSignIns    bool
	noRisks      bool      // Microsoft does not give them to this tenant or app
	askRisks     time.Time // not before: the last answer was no
}

const (
	entraPage      = 500
	entraMaxPages  = 40
	entraMaxBytes  = 16 << 20
	entraWindow    = time.Hour        // one poll reads at most this much of the log
	entraOverlap   = 10 * time.Minute // records arrive some minutes late
	entraMaxBehind = 7 * 24 * time.Hour
	entraStateVers = 1
	entraMaxWait   = time.Hour
	entraLeastSpan = time.Minute
	entraRiskPause = 10 * time.Minute // all programs of a company share a low limit for them
	entraRisks     = "identityProtection/riskDetections"
)

type entraState struct {
	Version int       `json:"version"`
	Cursor  time.Time `json:"cursor"`
	Seen    []string  `json:"seen"`
	Risks   time.Time `json:"risks"` // the place in what Microsoft finds after a sign-in
}

var errEntraTooLarge = fmt.Errorf("the answer exceeds %d bytes", entraMaxBytes)

var entraReasonRX = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

var entraID = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

var entraTenantRX = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{1,126}[a-z0-9])$`)

func NewEntraCollector(tenant, tag string) *EntraCollector {
	seen, _ := lru.New[string, struct{}](2 * entraPage * entraMaxPages)
	tenant, tag = strings.ToLower(strings.TrimSpace(tenant)), cmp.Or(tag, "entra")
	return &EntraCollector{
		pollLoop: pollLoop{interval: time.Minute, pause: oktaCatchUpPause}, tenant: tenant, tag: tag,
		login: "https://login.microsoftonline.com", graph: "https://graph.microsoft.com",
		http: core.NewAuthenticatedHTTPClient(60 * time.Second), seen: seen, mapper: entraMapper{tag: tag, tenant: tenant},
	}
}

func (c *EntraCollector) Name() string { return "entra:" + c.tenant }

func (c *EntraCollector) useCheckpointDir(dir string) {
	if dir != "" {
		hash := sha256.Sum256([]byte(c.tenant + "\x00" + c.tag))
		c.stateFile = filepath.Join(dir, fmt.Sprintf("entra-%x.json", hash[:16]))
	}
}

func (c *EntraCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if err := c.prepare(); err != nil {
		return err
	}
	c.pollLoop.start(ctx, func(ctx context.Context) string { return c.poll(ctx, bus.PublishEvent, logger) })
	return nil
}

func (c *EntraCollector) prepare() error {
	if err := c.useApp("ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET"); err != nil {
		return err
	}
	if err := loadPollState(c.stateFile, &c.state); err != nil {
		return fmt.Errorf("entra: %w", err)
	}
	if c.state.Version != 0 && c.state.Version != entraStateVers {
		return errors.New("the Entra ID checkpoint comes from another version of 1-SEC; move it away to start again")
	}
	for _, id := range c.state.Seen {
		c.seen.Add(id, struct{}{})
	}
	c.state.Seen = nil
	return nil
}

// useApp takes the access of an app registration from two variables.
func (c *EntraCollector) useApp(id, secret string) error {
	if !entraTenantRX.MatchString(c.tenant) || c.tenant == "common" || c.tenant == "organizations" || c.tenant == "consumers" {
		return errors.New("entra needs the ID or the domain of your tenant, such as contoso.onmicrosoft.com")
	}
	if c.id, c.secret = os.Getenv(id), os.Getenv(secret); c.id == "" || c.secret == "" {
		return fmt.Errorf("%s and %s are needed for Microsoft Entra ID", id, secret)
	}
	return nil
}

func (c *EntraCollector) poll(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) (state string) {
	now := time.Now().UTC()
	if now.Before(c.notBefore) {
		return "rate_limited"
	}
	changed := false
	defer func() {
		if changed || now.Sub(c.saved).Abs() >= pollSaveEvery {
			c.saved = now
			saved := entraState{entraStateVers, c.state.Cursor, c.seen.Keys(), c.state.Risks}
			if err := savePollState(c.stateFile, saved); err != nil {
				c.saved = time.Time{}
				logger.Error().Err(err).Str("source", c.Name()).Msg("the place in the Entra ID log cannot be saved; events may repeat after a restart")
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
		logger.Error().Msg("the clock is behind the last Entra ID record read; waiting for the right time")
		return "clock_behind"
	}
	if oldest := now.Add(-entraMaxBehind); c.state.Cursor.Before(oldest) {
		logger.Error().Str("source", c.Name()).Time("from", c.state.Cursor).Time("to", oldest).Msg("the engine was away for more than 7 days; the Entra ID records of this time are not read")
		c.state.Cursor, changed = oldest, true
	}
	if c.noRisks || c.state.Risks.IsZero() || c.state.Risks.After(c.state.Cursor) {
		c.state.Risks = c.state.Cursor
	}
	if oldest := now.Add(-entraMaxBehind); c.state.Risks.Before(oldest) {
		c.state.Risks = oldest
	}
	to, behind := now, false
	if end := c.state.Cursor.Add(cmp.Or(c.span, entraWindow)); end.Before(now) {
		to, behind = end, true
	}

	var rows []entraRow
	whole, cut, risksRead := true, false, false
	for _, log := range []struct{ path, field string }{{"auditLogs/signIns", "createdDateTime"}, {"auditLogs/directoryAudits", "activityDateTime"}, {entraRisks, "detectedDateTime"}} {
		if log.path == entraRisks && now.Before(c.askRisks) {
			continue
		}
		from := c.state.Cursor.Add(-entraOverlap)
		if log.path == entraRisks {
			from = c.state.Risks.Add(-time.Hour) // found late, shown later
		}
		found, all, err := c.read(ctx, log.path, log.field, from, to)
		if errors.Is(err, errManyPages) {
			if half := to.Sub(c.state.Cursor) / 2; log.path != entraRisks && half >= entraLeastSpan {
				c.span = half
				logger.Info().Str("source", c.Name()).Str("log", log.path).Msg("Entra ID has more records than one poll may read; 1-SEC asks again for half of the time")
				return "catching_up"
			}
			cut, err = true, nil
		}
		var refused entraStatus
		if errors.As(err, &refused) && refused.code == http.StatusForbidden && log.path == "auditLogs/signIns" {
			if !c.noSignIns {
				logger.Warn().Str("source", c.Name()).Msg("Microsoft does not give the sign-in log of this tenant; it needs a P1 or P2 licence and the permission AuditLog.Read.All. Only the audit log is read")
			}
			c.noSignIns = true
			continue
		}
		if refused.code == http.StatusForbidden && log.path == entraRisks {
			if !c.noRisks {
				logger.Info().Str("source", c.Name()).Msg("what Microsoft finds after a sign-in is not read; it needs a P1 or P2 licence and the permission IdentityRiskEvent.Read.All")
			}
			c.noRisks, c.askRisks = true, now.Add(time.Hour)
			continue
		}
		if err != nil && log.path == entraRisks { // it must not hold up the other two
			if ctx.Err() == nil {
				logger.Warn().Err(err).Str("source", c.Name()).Msg("what Microsoft finds after a sign-in cannot be read now; 1-SEC tries again later and goes on with the other logs")
			}
			c.askRisks = now.Add(min(max(refused.wait, entraRiskPause), entraMaxWait))
			continue
		}
		if err != nil {
			if ctx.Err() == nil {
				logger.Error().Err(err).Str("source", c.Name()).Msg("reading Microsoft Entra ID failed")
			}
			if refused.wait > 0 {
				c.notBefore = now.Add(min(refused.wait, entraMaxWait))
				return "rate_limited"
			}
			return "fetch_failed"
		}
		switch log.path {
		case "auditLogs/signIns":
			c.noSignIns = false
		case entraRisks:
			c.noRisks, risksRead = false, true
		}
		rows, whole = append(rows, found...), whole && all
	}
	slices.SortStableFunc(rows, func(a, b entraRow) int { return a.time().Compare(b.time()) })
	for i := range rows {
		if ctx.Err() != nil {
			return "stopped"
		}
		if c.seen.Contains(rows[i].ID) {
			continue
		}
		if event := c.mapper.read(&rows[i]); event != nil {
			markEntra(event, &rows[i])
			if err := publish(event); err != nil {
				logger.Error().Err(err).Str("source", c.Name()).Msg("an Entra ID event could not be published; it is read again")
				return "publish_failed"
			}
		}
		c.seen.Add(rows[i].ID, struct{}{})
		changed = true
	}
	c.state.Cursor = to
	if risksRead {
		c.state.Risks = to
	}
	if !behind {
		c.span = 0
	}
	switch {
	case cut:
		logger.Error().Str("source", c.Name()).Int("read", len(rows)).Msg("Entra ID has more records than one poll may read, also in a short time; some were left out")
		return "partial_response"
	case !whole:
		logger.Error().Str("source", c.Name()).Int("read", len(rows)).Msg("some Entra ID records were unreadable; they were left out")
		return "partial_response"
	case behind:
		return "catching_up"
	case c.noSignIns:
		return "log_off"
	}
	return "current"
}

// read returns the records of a time span. whole is false when some are
// unreadable. With errManyPages the rows are only a part.
func (c *EntraCollector) read(ctx context.Context, log, field string, from, to time.Time) (rows []entraRow, whole bool, err error) {
	stamp := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	base := c.graph + "/v1.0/" + log
	next := base + "?" + url.Values{
		"$filter": {field + " ge " + stamp(from) + " and " + field + " le " + stamp(to.Add(time.Second))}, "$top": {fmt.Sprint(entraPage)}}.Encode()
	whole = true
	for page := 0; next != ""; page++ {
		if page == entraMaxPages {
			return rows, whole, errManyPages
		}
		var answer struct {
			Value []json.RawMessage `json:"value"`
			Next  string            `json:"@odata.nextLink"`
		}
		if err := c.get(ctx, http.MethodGet, next, &answer); err != nil {
			return nil, false, err
		}
		for _, data := range answer.Value {
			var row entraRow
			if json.Unmarshal(data, &row) != nil || row.ID == "" || row.time().IsZero() {
				whole = false
				continue
			}
			rows = append(rows, row)
		}
		// The token goes only to the same log of the same host.
		if next = answer.Next; next != "" && !sameGraphLog(next, base) {
			return nil, false, errors.New("the link to the next page leads somewhere else")
		}
	}
	return rows, whole, nil
}

// markEntra names the accounts that an action at Entra ID may change. Apps have
// the same kind of ID, and they are no people.
func markEntra(event *core.SecurityEvent, row *entraRow) {
	user, _ := event.Details["user_id"].(string)
	actor, _ := event.Details["actor_id"].(string)
	by, app := row.Initiator.User, row.Initiator.App
	if entraID.MatchString(user) && event.Details["account_type"] != "service_account" && (app == nil || user != app.Service && user != app.ID) {
		core.MarkProviderAccount(event, "entra")
	}
	if by != nil && by.ID == actor && entraID.MatchString(actor) {
		core.MarkProviderActor(event, "entra")
	}
}

func sameGraphLog(link, base string) bool {
	a, err := url.Parse(link)
	b, _ := url.Parse(base)
	return err == nil && a.User == nil && a.Scheme == b.Scheme && strings.EqualFold(a.Host, b.Host) && strings.EqualFold(a.Path, b.Path)
}

type entraStatus struct {
	code   int
	reason string // Microsoft's own code for it
	wait   time.Duration
}

func (s entraStatus) Error() string {
	return strings.TrimSpace(fmt.Sprintf("Microsoft answered %d %s", s.code, s.reason))
}

// get sends one call with the token, and reads the answer unless into is nil.
func (c *EntraCollector) get(ctx context.Context, method, address string, into any) error {
	return c.ask(ctx, method, address, nil, into)
}

// send changes something and ignores the answer. body becomes JSON, or is nil.
func (c *EntraCollector) send(ctx context.Context, method, address string, body any) error {
	if body == nil {
		return c.ask(ctx, method, address, nil, nil)
	}
	text, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.ask(ctx, method, address, bytes.NewReader(text), nil)
}

func (c *EntraCollector) ask(ctx context.Context, method, address string, body io.Reader, into any) error {
	if _, err := c.currentToken(ctx); err != nil {
		return err
	}
	err := c.call(ctx, method, address, body, into)
	var refused entraStatus
	if errors.As(err, &refused) && refused.code == http.StatusUnauthorized {
		c.until = time.Time{}
	}
	return err
}

// currentToken signs in when the last token is used up.
func (c *EntraCollector) currentToken(ctx context.Context) (string, error) {
	if time.Now().After(c.until) {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.id}, "client_secret": {c.secret}, "scope": {c.graph + "/.default"}}
		var answer struct {
			Token   string `json:"access_token"`
			Seconds int    `json:"expires_in"`
		}
		c.token = ""
		if err := c.call(ctx, http.MethodPost, c.login+"/"+url.PathEscape(c.tenant)+"/oauth2/v2.0/token", strings.NewReader(form.Encode()), &answer); err != nil {
			return "", fmt.Errorf("signing in to Microsoft: %w", err)
		}
		if answer.Token == "" {
			return "", errors.New("signing in to Microsoft: the answer holds no token")
		}
		c.token, c.until = answer.Token, time.Now().Add(time.Duration(min(max(answer.Seconds, 120), 86400)-60)*time.Second)
	}
	return c.token, nil
}

func (c *EntraCollector) call(ctx context.Context, method, address string, body io.Reader, into any) error {
	req, err := http.NewRequestWithContext(ctx, method, address, body)
	if err != nil {
		return errors.New("invalid Microsoft Graph address")
	}
	if strings.HasSuffix(address, "/oauth2/v2.0/token") {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req.Header.Set("Authorization", "Bearer "+c.token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err // the address holds a paging token
		}
		return err
	}
	defer resp.Body.Close()
	c.answered = resp.Header
	if resp.StatusCode/100 != 2 {
		refused := entraStatus{code: resp.StatusCode}
		var said struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if data, err := core.ReadBoundedResponse(resp.Body, 64<<10); err == nil && json.Unmarshal(data, &said) == nil && entraReasonRX.MatchString(said.Error.Code) {
			refused.reason = said.Error.Code
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
			refused.wait = time.Minute
			if wait, err := time.ParseDuration(resp.Header.Get("Retry-After") + "s"); err == nil && wait > 0 {
				refused.wait = wait
			}
		}
		return refused
	}
	if into == nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, entraMaxBytes+1))
	if err != nil {
		return err
	}
	if len(data) > entraMaxBytes {
		return errEntraTooLarge
	}
	return json.Unmarshal(data, into)
}
