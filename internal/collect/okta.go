package collect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
)

// OktaCollector polls the Okta System Log and emits existing sign-in, session,
// MFA, account and configuration event types. Every event is observation-only:
// a remote report can raise an alert but never authorize a local action.
//
// Config:
//
//	type: okta
//	log_path: "example.okta.com"  (the org host, nothing else)
//	tag: "okta"
//
// Environment:
//
//	OKTA_API_TOKEN: API token of a read-only administrator
//
// Delivery is at least once: a stop between publishing and saving the
// checkpoint can repeat events after a restart.
type OktaCollector struct {
	host       string
	tag        string
	token      string
	baseURL    string // tests only point this away from https://host
	interval   time.Duration
	cancel     context.CancelFunc
	done       chan struct{}
	stateFile  string
	httpClient *http.Client

	// Owned by the poll loop.
	cursor   time.Time // source time of the last entry handled
	partial  bool      // an entry since the last complete read was unreadable
	caughtUp bool      // false: resume exactly at cursor, without the overlap
	seen     *lru.Cache[string, struct{}]
	notUntil time.Time // provider rate limit
	dirty    bool

	lastPoll atomic.Pointer[remotePollReceipt]
}

const (
	oktaPageSize       = 500
	oktaMaxPages       = 10
	oktaCatchUpPause   = 5 * time.Second
	oktaMaxPageBytes   = 16 << 20
	oktaMaxSeen        = 20000
	oktaOverlap        = 2 * time.Minute // Okta can add entries late
	oktaFirstLookback  = 5 * time.Minute
	oktaMaxRateWait    = 15 * time.Minute
	oktaMaxLabel       = 256
	oktaMaxCheckpoint  = 8 << 20
	oktaLogsPath       = "/api/v1/logs"
	oktaTimeLayout     = "2006-01-02T15:04:05.000Z"
	oktaCheckpointVers = 1
)

var oktaHostRX = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// remotePollReceipt is the last poll outcome of a remote collector.
type remotePollReceipt struct {
	at    time.Time
	state string
}

func remotePollState(receipt *remotePollReceipt, interval time.Duration, now time.Time) string {
	if receipt == nil {
		return "unknown"
	}
	if receipt.state == "current" && now.Sub(receipt.at) > 2*interval {
		return "overdue"
	}
	return receipt.state
}

func NewOktaCollector(target, tag string) *OktaCollector {
	if tag == "" {
		tag = "okta"
	}
	host := strings.ToLower(strings.TrimSpace(target))
	seen, _ := lru.New[string, struct{}](oktaMaxSeen)
	return &OktaCollector{
		host:       host,
		tag:        tag,
		baseURL:    "https://" + host,
		interval:   60 * time.Second,
		httpClient: core.NewAuthenticatedHTTPClient(30 * time.Second),
		seen:       seen,
	}
}

func (c *OktaCollector) Name() string { return "okta:" + c.host }

// pollState is one of unknown, current, overdue, catching_up, rate_limited,
// partial_response, fetch_failed, publish_failed, checkpoint_failed or stopped.
func (c *OktaCollector) pollState(now time.Time) string {
	return remotePollState(c.lastPoll.Load(), c.interval, now)
}

func (c *OktaCollector) useCheckpointDir(dir string) {
	if dir != "" {
		hash := sha256.Sum256([]byte(c.host + "\x00" + c.tag))
		c.stateFile = filepath.Join(dir, fmt.Sprintf("okta-%x.json", hash[:16]))
	}
}

func (c *OktaCollector) useToken() error {
	if len(c.host) > 128 || !oktaHostRX.MatchString(c.host) {
		return fmt.Errorf("okta target must be only the org host name, such as example.okta.com")
	}
	c.token = os.Getenv("OKTA_API_TOKEN")
	if c.token == "" || strings.ContainsFunc(c.token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return fmt.Errorf("OKTA_API_TOKEN environment variable with a valid API token is required for the Okta collector")
	}
	return nil
}

func (c *OktaCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if err := c.useToken(); err != nil {
		return err
	}
	if err := c.loadCheckpoint(); err != nil {
		return err
	}
	ctx, c.cancel = context.WithCancel(ctx)
	c.done = make(chan struct{})
	c.lastPoll.Store(nil)
	go func() {
		defer close(c.done)
		defer func() { c.lastPoll.Store(&remotePollReceipt{time.Now(), "stopped"}) }()
		ticker := time.NewTicker(c.interval)
		defer ticker.Stop()
		for {
			c.poll(ctx, bus.PublishEvent, logger)
			// More entries are waiting: read on, with a pause for the rate limit.
			for c.lastPoll.Load().state == "catching_up" {
				select {
				case <-ctx.Done():
					return
				case <-time.After(oktaCatchUpPause):
				}
				c.poll(ctx, bus.PublishEvent, logger)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return nil
}

func (c *OktaCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
		<-c.done
	}
	return nil
}

type oktaRateLimit struct{ until time.Time }

func (e oktaRateLimit) Error() string {
	return "Okta rate limit reached; waiting until " + e.until.UTC().Format(time.RFC3339)
}

func (c *OktaCollector) poll(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) {
	publish = shortened(publish, logger)
	now := time.Now()
	if now.Before(c.notUntil) {
		c.lastPoll.Store(&remotePollReceipt{now, "rate_limited"})
		return
	}
	state := "fetch_failed"
	defer func() {
		if err := c.saveCheckpoint(); err != nil {
			if state == "current" || state == "catching_up" {
				state = "checkpoint_failed"
			}
			logger.Error().Err(err).Str("org", c.host).Msg("failed to save Okta checkpoint; events may repeat after restart")
		}
		if ctx.Err() != nil {
			state = "stopped"
		}
		c.lastPoll.Store(&remotePollReceipt{time.Now(), state})
	}()

	if c.seen.Len() == 0 && c.cursor.After(now) {
		c.cursor = time.Time{} // it only repeats a clock that ran ahead, not an entry
	}
	since := c.cursor
	if since.After(now.Add(5 * time.Minute)) {
		// This computer's clock is behind, for example after a power cut. Reading
		// from here would skip nothing but also find nothing.
		state = "clock_behind"
		logger.Error().Time("cursor", since).Msg("the clock is behind the last Okta entry read; waiting for the right time")
		return
	}
	if since.IsZero() {
		// Fixed before the first request, so an outage at the start leaves no gap.
		since = now.Add(-oktaFirstLookback)
		c.cursor, c.caughtUp, c.dirty = since, false, true
	} else if c.caughtUp {
		since = since.Add(-oktaOverlap)
	}
	query := url.Values{"since": {since.UTC().Format(oktaTimeLayout)}, "sortOrder": {"ASCENDING"}, "limit": {strconv.Itoa(oktaPageSize)}}
	next := c.baseURL + oktaLogsPath + "?" + query.Encode()

	highest := c.cursor
	if highest.IsZero() {
		highest = since // a quiet start still leaves a point to resume from
	}
	failedSignIns := map[string]bool{} // one request can log the same failure twice
	for page := 0; page < oktaMaxPages; page++ {
		result, err := c.fetchPage(ctx, next)
		if err != nil {
			var limited oktaRateLimit
			if errors.As(err, &limited) {
				c.notUntil = limited.until
				state = "rate_limited"
			}
			if ctx.Err() == nil {
				logger.Error().Err(err).Str("org", c.host).Msg("failed to read the Okta System Log")
			}
			return
		}
		for _, raw := range result.entries {
			if ctx.Err() != nil {
				return
			}
			var entry oktaLogEntry
			if err := json.Unmarshal(raw, &entry); err != nil || oktaLabel(entry.UUID) == "" {
				c.partial = true // without its ID an entry cannot be told from a repeat
				continue
			}
			at, err := time.Parse(time.RFC3339, entry.Published)
			if err != nil {
				at, c.partial = time.Time{}, true
			}
			if !c.seen.Contains(entry.UUID) {
				if event := c.buildEvent(&entry, at, failedSignIns); event != nil {
					if err := publish(event); err != nil {
						state = "publish_failed"
						logger.Error().Err(err).Str("org", c.host).Msg("failed to publish Okta event; will retry")
						return
					}
					c.partial = c.partial || core.IsCut(event)
				}
			}
			c.seen.Add(entry.UUID, struct{}{})
			c.dirty = true
			if !at.IsZero() && !at.After(time.Now()) { // a future time must not skip real entries
				// Until the end of the log is reached, resume from this entry.
				c.cursor, c.caughtUp = at, false
				if at.After(highest) {
					highest = at
				}
			}
		}
		if result.badNext {
			state = "partial_response"
			logger.Error().Str("org", c.host).Msg("Okta next-page link was refused because it is not the same host and log path")
			return
		}
		if len(result.entries) == 0 || result.next == "" {
			c.dirty = c.dirty || !c.caughtUp || !c.cursor.Equal(highest)
			c.cursor, c.caughtUp = highest, true
			state = "current"
			if c.partial {
				c.partial = false
				state = "partial_response"
				logger.Warn().Str("org", c.host).Msg("some Okta log entries were unreadable and were skipped")
			}
			return
		}
		if result.next == next {
			state = "partial_response"
			return
		}
		next = result.next
		if !result.waitUntil.IsZero() {
			c.notUntil, state = result.waitUntil, "rate_limited"
			return
		}
	}
	state = "catching_up"
	logger.Warn().Str("org", c.host).Msg("Okta poll stopped at its page limit; the next poll continues from there")
}

type oktaPage struct {
	entries   []json.RawMessage
	next      string
	nextLink  string // as Okta wrote it, not checked
	badNext   bool
	waitUntil time.Time
}

func (c *OktaCollector) fetch(ctx context.Context, target string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, errors.New("invalid Okta request address")
	}
	req.Header.Set("Authorization", "SSWS "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err // the address holds a paging token
		}
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, nil, oktaRateLimit{oktaResetTime(resp.Header, time.Now())}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("Okta API returned %d", resp.StatusCode)
	}
	body, err := core.ReadBoundedResponse(resp.Body, oktaMaxPageBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("reading Okta response: %w", err)
	}
	return body, resp.Header, nil
}

func (c *OktaCollector) fetchPage(ctx context.Context, target string) (*oktaPage, error) {
	body, header, err := c.fetch(ctx, target)
	if err != nil {
		return nil, err
	}
	page := &oktaPage{}
	if err := json.Unmarshal(body, &page.entries); err != nil {
		return nil, errors.New("Okta response was not a JSON list")
	}
	if page.entries == nil {
		return nil, errors.New("Okta response did not contain a list")
	}
	if len(page.entries) > oktaPageSize {
		return nil, errors.New("Okta response exceeded the page size")
	}
	if header.Get("X-Rate-Limit-Remaining") == "0" {
		page.waitUntil = oktaResetTime(header, time.Now())
	}
	if link := nextLink(header.Values("Link")); link != "" {
		page.nextLink = link
		if page.next = c.trustedNext(link); page.next == "" {
			page.badNext = true
		}
	}
	return page, nil
}

// oktaResetTime bounds the provider's wait, so a wrong header can neither stop
// collection for good nor cause a tight retry loop.
func oktaResetTime(header http.Header, now time.Time) time.Time {
	until := now.Add(time.Minute)
	if seconds, err := strconv.ParseInt(header.Get("X-Rate-Limit-Reset"), 10, 64); err == nil {
		until = time.Unix(seconds, 0).Add(time.Second)
	}
	if low := now.Add(time.Second); until.Before(low) {
		return low
	}
	if high := now.Add(oktaMaxRateWait); until.After(high) {
		return high
	}
	return until
}

func nextLink(values []string) string {
	for _, value := range values {
		for value != "" {
			start := strings.IndexByte(value, '<')
			if start < 0 {
				break
			}
			end := strings.IndexByte(value[start:], '>')
			if end < 0 {
				break
			}
			link, rest := value[start+1:start+end], value[start+end+1:]
			params := rest
			if following := strings.IndexByte(rest, '<'); following >= 0 {
				params, value = rest[:following], rest[following:]
			} else {
				value = ""
			}
			for _, param := range strings.FieldsFunc(params, func(r rune) bool { return r == ';' || r == ',' }) {
				name, rel, _ := strings.Cut(strings.TrimSpace(param), "=")
				if strings.EqualFold(strings.TrimSpace(name), "rel") && strings.EqualFold(strings.Trim(strings.TrimSpace(rel), `"`), "next") {
					return link
				}
			}
		}
	}
	return ""
}

// trustedNext returns the link only if the token would go back to the same
// origin and the same read-only endpoint.
func (c *OktaCollector) trustedNext(link string) string { return c.trustedLink(link, oktaLogsPath) }

func (c *OktaCollector) trustedLink(link, path string) string {
	base, err := url.Parse(c.baseURL)
	if err != nil || len(link) > 4096 {
		return ""
	}
	u, err := url.Parse(link)
	if err != nil || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.Scheme != base.Scheme ||
		!strings.EqualFold(u.Host, base.Host) || u.EscapedPath() != path {
		return ""
	}
	return u.String()
}

type oktaParty struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	AlternateID string `json:"alternateId"`
	DisplayName string `json:"displayName"`
}

type oktaLogEntry struct {
	UUID      string      `json:"uuid"`
	Published string      `json:"published"`
	EventType string      `json:"eventType"`
	Actor     oktaParty   `json:"actor"`
	Target    []oktaParty `json:"target"`
	Client    struct {
		IPAddress string `json:"ipAddress"`
		UserAgent struct {
			Raw string `json:"rawUserAgent"`
		} `json:"userAgent"`
		Geo struct {
			Country string `json:"country"`
			Point   struct {
				Lat float64 `json:"lat"`
				Lon float64 `json:"lon"`
			} `json:"geolocation"`
		} `json:"geographicalContext"`
	} `json:"client"`
	Outcome struct {
		Result string `json:"result"`
		Reason string `json:"reason"`
	} `json:"outcome"`
	Auth struct {
		SessionID string `json:"externalSessionId"`
		Provider  string `json:"authenticationProvider"`
		Kind      string `json:"credentialType"`
	} `json:"authenticationContext"`
	Transaction struct {
		ID string `json:"id"`
	} `json:"transaction"`
	Debug struct {
		Data map[string]any `json:"debugData"`
	} `json:"debugContext"`
}

// oktaLabel drops an unusable value instead of cutting it, because two cut IDs
// could look the same.
func oktaLabel(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > oktaMaxLabel || strings.EqualFold(value, "unknown") || strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	return value
}

func (e *oktaLogEntry) debug(key string) string {
	value, _ := e.Debug.Data[key].(string)
	return oktaLabel(value)
}

// account is the user an entry is about: the target when an administrator acts
// on someone, otherwise the actor. It is false when no single user is named.
func (e *oktaLogEntry) account(onTarget bool) (oktaParty, bool) {
	if !onTarget {
		return e.Actor, e.Actor.Type == "" || strings.EqualFold(e.Actor.Type, "User")
	}
	return e.named("User") // several users: do not guess which one
}

var oktaEventKinds = map[string]string{
	"user.lifecycle.deactivate":                      "account_disabled",
	"user.lifecycle.suspend":                         "account_suspended",
	"user.lifecycle.activate":                        "account_enabled",
	"user.lifecycle.reactivate":                      "account_enabled",
	"user.lifecycle.unsuspend":                       "account_enabled",
	"user.lifecycle.delete.completed":                "account_deleted",
	"user.account.lock":                              "account_locked",
	"user.account.unlock":                            "account_unlocked",
	"user.account.unlock_by_admin":                   "account_unlocked",
	"user.mfa.factor.activate":                       "mfa_factor_added",
	"user.mfa.factor.deactivate":                     "mfa_factor_removed",
	"user.mfa.factor.reset_all":                      "mfa_factors_reset",
	"user.mfa.factor.suspend":                        "mfa_factor_suspended",
	"user.mfa.factor.unsuspend":                      "mfa_factor_restored",
	"user.mfa.factor.update":                         "mfa_factor_updated",
	"user.account.update_profile":                    "profile_updated",
	"user.account.privilege.grant":                   "role_change",
	"user.account.privilege.revoke":                  "role_change",
	"group.privilege.grant":                          "role_change",
	"user.account.update_password":                   "password_changed",
	"user.account.reset_password":                    "password_reset",
	"user.lifecycle.create":                          "user_created",
	"user.session.clear":                             "logout",
	"user.session.end":                               "logout",
	"user.session.start":                             "sign_in",
	"user.session.access_admin_app":                  "session_activity",
	"user.authentication.sso":                        "session_activity",
	"user.authentication.auth_via_mfa":               "mfa_attempt",
	"user.mfa.attempt_bypass":                        "mfa_attempt",
	"user.mfa.okta_verify.deny_push":                 "mfa_attempt",
	"policy.evaluate_sign_on":                        "sign_on_policy",
	"app.oauth2.as.consent.grant":                    "oauth_consent",
	"user.authentication.slo":                        "", // the end of one app's session, no sign-in
	"user.authentication.universal_logout":           "",
	"user.authentication.universal_logout.scheduled": "",
}

// oktaWarnings are Okta's own findings, and the changes that an attacker with an
// administrator account makes first.
var oktaWarnings = map[string]string{
	"security.threat.detected":                           "listed_address",
	"security.threat.ioc.detect":                         "listed_address",
	"security.breached_credential.detected":              "leaked_password",
	"user.risk.detect":                                   "risky_user",
	"user.risk.change":                                   "risky_user",
	"user.account.report_suspicious_activity_by_enduser": "reported_by_person",
	"user.session.impersonation.initiate":                "impersonation",
	"system.api_token.create":                            "api_token_created",
	"system.idp.lifecycle.create":                        "identity_provider_added",
}

var oktaRiskRX = regexp.MustCompile(`(?i)\blevel\W{1,3}(high|medium|low|none)\b`)

// risk reads Okta's own risk level, which it writes as text inside another
// field: "{reasons=Anomalous Device, level=MEDIUM}".
func (e *oktaLogEntry) risk() string {
	for key, value := range e.Debug.Data {
		text, _ := value.(string)
		if !strings.Contains(strings.ToLower(key), "risk") || len(text) > 4096 {
			continue
		}
		if found := oktaRiskRX.FindStringSubmatch(text); found != nil {
			return strings.ToLower(found[1])
		}
		switch level := strings.ToLower(strings.TrimSpace(text)); level {
		case "high", "medium", "low", "none":
			return level
		}
	}
	return ""
}

// named returns the only target of this type.
func (e *oktaLogEntry) named(kind string) (oktaParty, bool) {
	var found []oktaParty
	for _, target := range e.Target {
		if strings.EqualFold(target.Type, kind) {
			found = append(found, target)
		}
	}
	if len(found) != 1 {
		return oktaParty{}, false
	}
	return found[0], true
}

// buildEvent maps one log entry to an existing event type, or returns nil for
// an entry that no module here can use.
func (c *OktaCollector) buildEvent(e *oktaLogEntry, at time.Time, failedSignIns map[string]bool) *core.SecurityEvent {
	result := strings.ToUpper(e.Outcome.Result)
	succeeded, failed := result == "SUCCESS" || result == "ALLOW", result == "FAILURE" || result == "DENY"
	kind, known := oktaEventKinds[e.EventType]
	warning := oktaWarnings[e.EventType]
	policyChange := strings.HasPrefix(e.EventType, "policy.lifecycle.") || strings.HasPrefix(e.EventType, "policy.rule.")
	switch {
	case warning != "":
		kind = "provider_warning"
	case known && kind == "":
		return nil
	case known:
	case strings.HasPrefix(e.EventType, "user.authentication."):
		kind = "sign_in"
	case policyChange:
		kind = "config_change"
	default:
		return nil
	}

	details := map[string]interface{}{}
	set := func(key, value string) {
		if value = oktaLabel(value); value != "" {
			details[key] = value
		}
	}
	eventType, severity, onTarget := kind, core.SeverityInfo, false
	switch kind {
	case "sign_in", "sign_on_policy":
		switch {
		case failed:
			eventType, severity = "auth_failure", core.SeverityLow
		case succeeded && kind == "sign_in":
			eventType = "auth_success"
		default:
			eventType = "auth_attempt" // challenged, or a policy decision before the result
		}
	case "session_activity":
		if failed {
			eventType, severity = "auth_failure", core.SeverityLow
		}
	case "mfa_attempt":
		passed := succeeded && e.EventType == "user.authentication.auth_via_mfa"
		if !passed && !failed && e.EventType == "user.authentication.auth_via_mfa" {
			eventType = "auth_attempt" // still waiting for the user
			break
		}
		details["success"] = strconv.FormatBool(passed)
		method := strings.ToLower(e.debug("factor"))
		if strings.Contains(method, "push") || strings.HasSuffix(e.EventType, "deny_push") {
			method = "push"
		}
		if method == "" {
			method = "unreported"
		}
		details["method"] = method
		set("reason", e.Outcome.Reason)
	case "provider_warning":
		severity = core.SeverityLow
		details["warning"] = warning
		// The risk and a leaked password are about a user who may not be the actor.
		_, onTarget = e.named("User")
		if warning == "api_token_created" || warning == "identity_provider_added" || warning == "impersonation" || warning == "log_turned_off" {
			onTarget = false
			if len(e.Target) > 0 && warning != "log_turned_off" {
				set("target_name", e.Target[0].DisplayName)
			}
		}
	case "oauth_consent":
		if !succeeded {
			return nil
		}
		for _, target := range e.Target {
			if strings.EqualFold(target.Type, "PublicClientApp") || strings.EqualFold(target.Type, "AppInstance") {
				set("app_id", target.ID)
				set("app_name", target.DisplayName)
			}
		}
		scopes := []string{e.debug("scopes")}
		for _, target := range e.Target[:min(len(e.Target), 100)] {
			if strings.Contains(strings.ToLower(target.Type), "scope") {
				scopes = append(scopes, oktaLabel(target.DisplayName))
			}
		}
		details["scopes"] = strings.Join(strings.Fields(strings.Join(scopes, " ")), " ")
	case "logout":
		if !succeeded {
			return nil // the session did not end
		}
		if e.EventType == "user.session.clear" {
			onTarget = true
			details["session_scope"] = "all"
		}
	default: // account and policy changes
		if !succeeded {
			return nil // nothing changed
		}
		severity = core.SeverityLow
		onTarget = !policyChange
		set("action", e.EventType) // the rules read which change it was
		if strings.HasPrefix(kind, "account_") || strings.HasPrefix(kind, "mfa_factor") {
			eventType = "user_updated"
			details["mutation_type"] = kind
		}
	}

	if eventType == "auth_failure" && oktaLabel(e.Transaction.ID) != "" {
		key := e.Transaction.ID + "\x00" + e.Actor.ID + "\x00" + e.Actor.AlternateID
		if failedSignIns[key] {
			eventType, severity = "auth_attempt", core.SeverityInfo
			details["duplicate_failure"] = true
		}
		failedSignIns[key] = true
	}

	account, clear := e.account(onTarget)
	if policyChange {
		resource := oktaParty{}
		if len(e.Target) > 0 {
			resource = e.Target[0]
		}
		if set("resource", resource.ID); details["resource"] == nil {
			return nil
		}
		details["resource_type"] = "okta_policy"
		details["change_type"] = e.EventType
		set("resource_name", resource.DisplayName)
		set("user", e.Actor.AlternateID)
	} else if clear {
		set("user_id", account.ID)
		set("username", account.AlternateID)
	}
	if onTarget || policyChange {
		set("actor", e.Actor.AlternateID)
		set("actor_id", e.Actor.ID)
		set("actor_session_id", e.Auth.SessionID)
	} else {
		set("session_id", e.Auth.SessionID)
	}
	switch eventType {
	case "user_created":
		set("name", account.DisplayName)
		if strings.Contains(account.AlternateID, "@") {
			set("email", account.AlternateID)
		}
		set("created_by", e.Actor.AlternateID)
		details["source"] = "okta"
	case "role_change":
		// Long lists of roles are cut, never dropped: the first ones already tell.
		granted, _ := e.Debug.Data["privilegeGranted"].(string)
		if len(granted) > 2048 {
			granted = granted[:2048]
		}
		details["new_role"] = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, strings.ToValidUTF8(strings.TrimSpace(granted), ""))
		set("granted_by", e.Actor.ID)
		if e.EventType == "user.account.privilege.revoke" { // all of them
			details["old_role"], details["new_role"] = "administrator", "none"
		}
		if group, ok := e.named("UserGroup"); ok && !clear {
			set("user_id", group.ID)
			set("group_id", group.ID)
			set("group_name", group.DisplayName)
		}
	case "auth_success", "auth_failure", "auth_attempt":
		method := e.Auth.Kind
		if method == "" {
			method = e.Auth.Provider
		}
		set("auth_method", method)
	}

	details["provider"] = "okta"
	details["tenant_id"] = c.host // keeps the history of two orgs apart
	details["okta_event_type"] = oktaLabel(e.EventType)
	details["okta_event_id"] = e.UUID
	details["outcome"] = "unknown"
	set("outcome", strings.ToLower(result))
	set("reason", e.Outcome.Reason)
	set("risk_level", e.risk())
	set("country", cmp.Or(core.CountryCode(e.Client.Geo.Country), e.Client.Geo.Country))
	if at := e.Client.Geo.Point; at.Lat != 0 || at.Lon != 0 {
		details["latitude"], details["longitude"] = at.Lat, at.Lon
	}
	if !at.IsZero() {
		details["event_time"] = at.UTC().Format(time.RFC3339Nano)
	}

	event := core.NewSecurityEvent(c.tag, eventType, severity, "Okta "+oktaLabel(e.EventType)+": "+details["outcome"].(string))
	event.Source = "collector:" + c.tag
	event.ObservationOnly = true
	event.Details = details
	event.UserAgent = oktaLabel(e.Client.UserAgent.Raw)
	if ip := net.ParseIP(strings.TrimSpace(e.Client.IPAddress)); ip != nil {
		event.SourceIP = ip.String()
	}
	core.MarkProviderAccount(event, "okta")
	if strings.EqualFold(e.Actor.Type, "User") {
		core.MarkProviderActor(event, "okta")
	}
	return event
}

type oktaCheckpoint struct {
	Version  int       `json:"version"`
	Cursor   time.Time `json:"cursor"`
	CaughtUp bool      `json:"caught_up"`
	Seen     []string  `json:"seen"` // oldest first
}

func (c *OktaCollector) loadCheckpoint() error {
	if c.stateFile == "" {
		return nil
	}
	dir := filepath.Dir(c.stateFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating checkpoint directory: %w", err)
	}
	if err := core.RestrictPrivatePath(dir, true); err != nil {
		return fmt.Errorf("securing checkpoint directory: %w", err)
	}
	f, err := os.Open(c.stateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening Okta checkpoint: %w", err)
	}
	defer f.Close()
	data, err := core.ReadBoundedResponse(f, oktaMaxCheckpoint)
	if err != nil {
		return fmt.Errorf("reading Okta checkpoint: %w", err)
	}
	var saved oktaCheckpoint
	if err := json.Unmarshal(data, &saved); err != nil || saved.Version != oktaCheckpointVers || len(saved.Seen) > oktaMaxSeen {
		return fmt.Errorf("invalid Okta checkpoint; preserve it before starting with an empty state directory")
	}
	c.cursor, c.caughtUp = saved.Cursor, saved.CaughtUp
	for _, id := range saved.Seen {
		if oktaLabel(id) == "" {
			return fmt.Errorf("invalid entry ID in Okta checkpoint")
		}
		c.seen.Add(id, struct{}{})
	}
	return nil
}

func (c *OktaCollector) saveCheckpoint() error {
	if c.stateFile == "" || !c.dirty {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(c.stateFile), ".okta-checkpoint-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = core.RestrictPrivatePath(f.Name(), false)
	if err == nil {
		err = json.NewEncoder(f).Encode(oktaCheckpoint{oktaCheckpointVers, c.cursor, c.caughtUp, c.seen.Keys()})
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), c.stateFile)
	}
	if err == nil {
		c.dirty = false
	}
	return err
}
