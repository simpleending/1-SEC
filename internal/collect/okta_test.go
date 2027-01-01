package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func oktaFixture(t *testing.T, handler http.HandlerFunc) (*OktaCollector, *httptest.Server) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	c := NewOktaCollector("example.okta.com", "")
	c.baseURL, c.token = server.URL, "fixture-token"
	c.httpClient.Transport = server.Client().Transport
	return c, server
}

func oktaEntry(id, kind, result string, at time.Time, extra string) string {
	if extra != "" {
		extra = "," + extra
	}
	return fmt.Sprintf(`{"uuid":%q,"published":%q,"eventType":%q,"outcome":{"result":%q},
		"actor":{"id":"00u1","type":"User","alternateId":"Ana@Example.com","displayName":"Ana"},
		"client":{"ipAddress":"192.0.2.10","userAgent":{"rawUserAgent":"agent/1"}},
		"authenticationContext":{"externalSessionId":"sess-1","credentialType":"PASSWORD"}%s}`,
		id, at.UTC().Format(oktaTimeLayout), kind, result, extra)
}

func pollOkta(c *OktaCollector) []*core.SecurityEvent {
	var events []*core.SecurityEvent
	c.poll(context.Background(), func(e *core.SecurityEvent) error { events = append(events, e); return nil }, zerolog.Nop())
	return events
}

func TestOktaPagesAuthenticationAndRestart(t *testing.T) {
	base := time.Now().Add(-3 * time.Minute)
	entries := []string{
		oktaEntry("a", "user.session.start", "SUCCESS", base, ""),
		oktaEntry("b", "user.session.end", "SUCCESS", base.Add(time.Second), ""),
	}
	var sinces []time.Time
	var server *httptest.Server
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != oktaLogsPath || r.Header.Get("Authorization") != "SSWS fixture-token" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		q := r.URL.Query()
		if q.Get("after") == "" {
			since, err := time.Parse(time.RFC3339, q.Get("since"))
			if err != nil || q.Get("sortOrder") != "ASCENDING" {
				t.Errorf("bad query %s", r.URL.RawQuery)
			}
			sinces = append(sinces, since)
		}
		n := len(q.Get("after"))
		w.Header().Add("Link", "<"+server.URL+oktaLogsPath+`>; rel="self"`)
		w.Header().Add("Link", "<"+server.URL+oktaLogsPath+"?after="+strings.Repeat("x", n+1)+`>; rel="next"`)
		if n < len(entries) {
			fmt.Fprintf(w, "[%s]", entries[n])
		} else {
			fmt.Fprint(w, "[]")
		}
	}
	c, s := oktaFixture(t, handler)
	server = s
	dir := t.TempDir()
	c.useCheckpointDir(dir)
	if err := c.loadCheckpoint(); err != nil {
		t.Fatal(err)
	}
	events := pollOkta(c)
	if len(events) != 2 || events[0].Type != "auth_success" || events[1].Type != "logout" || c.pollState(time.Now()) != "current" {
		t.Fatalf("got %d events, state %s", len(events), c.pollState(time.Now()))
	}
	e := events[0]
	if !e.ObservationOnly || core.EventMayAffectLocalResponse(e) || e.Details["user_id"] != "00u1" || e.Details["session_id"] != "sess-1" ||
		e.Details["username"] != "Ana@Example.com" || e.SourceIP != "192.0.2.10" || e.Details["tenant_id"] != "example.okta.com" {
		t.Fatalf("event lost identity or authority limits: %+v", e)
	}
	if len(pollOkta(c)) != 0 {
		t.Fatal("entries repeated within one run")
	}

	entries = append(entries, oktaEntry("late", "user.session.start", "FAILURE", base.Add(-time.Second), ""))
	restarted, s2 := oktaFixture(t, handler)
	server = s2
	restarted.useCheckpointDir(dir)
	if err := restarted.loadCheckpoint(); err != nil {
		t.Fatal(err)
	}
	events = pollOkta(restarted)
	if len(events) != 1 || events[0].Details["okta_event_id"] != "late" || events[0].Type != "auth_failure" {
		t.Fatalf("restart repeated or lost entries: %d", len(events))
	}
	// The overlap that catches late entries starts before the last known entry.
	if got := base.Add(time.Second).Sub(sinces[len(sinces)-1]); got < oktaOverlap-time.Second || got > oktaOverlap+time.Second {
		t.Fatalf("restart overlap was %s", got)
	}
	raw, err := os.ReadFile(restarted.stateFile)
	if err != nil || strings.Contains(string(raw), "fixture-token") {
		t.Fatal("checkpoint missing or holds the token")
	}
	if err := os.WriteFile(restarted.stateFile, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if NewOktaCollector("example.okta.com", "").loadCheckpoint() != nil || restarted.loadCheckpoint() == nil {
		t.Fatal("a damaged checkpoint must stop the start, and no checkpoint must not")
	}
}

func TestOktaNeverSendsTokenToAnotherAddress(t *testing.T) {
	hits := 0
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; fmt.Fprint(w, "[]") }))
	defer other.Close()
	var origin string
	for _, link := range []string{
		other.URL + oktaLogsPath,
		"ORIGIN@" + strings.TrimPrefix(other.URL, "https://") + oktaLogsPath,
		"ORIGIN/api/v1/users",
		"ORIGIN/api/v1/logs/../users",
		"ORIGIN/api/v1/%6cogs",
		"HTTPORIGIN" + oktaLogsPath,
		"//evil.example" + oktaLogsPath,
		"javascript:alert(1)",
		"%zz",
	} {
		requests := 0
		c, server := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) {
			requests++
			target := strings.Replace(link, "HTTPORIGIN", strings.Replace(origin, "https:", "http:", 1), 1)
			w.Header().Set("Link", "<"+strings.Replace(target, "ORIGIN", origin, 1)+`>; rel="next"`)
			fmt.Fprintf(w, "[%s]", oktaEntry("a", "user.session.start", "SUCCESS", time.Now().Add(-time.Minute), ""))
		})
		origin = server.URL
		events := pollOkta(c)
		if len(events) != 1 || requests != 1 || hits != 0 || c.pollState(time.Now()) != "partial_response" {
			t.Errorf("link %q: events=%d requests=%d other=%d state=%s", link, len(events), requests, hits, c.pollState(time.Now()))
		}
	}
	c, _ := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+oktaLogsPath, http.StatusFound)
	})
	if pollOkta(c); hits != 0 || c.pollState(time.Now()) != "fetch_failed" {
		t.Fatal("followed a redirect to another origin")
	}
}

func TestOktaRateLimitWaitsAndIsBounded(t *testing.T) {
	requests := 0
	c, _ := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("X-Rate-Limit-Reset", fmt.Sprint(time.Now().Add(40*time.Second).Unix()))
		w.WriteHeader(http.StatusTooManyRequests)
	})
	pollOkta(c)
	pollOkta(c)
	if wait := time.Until(c.notUntil); requests != 1 || c.pollState(time.Now()) != "rate_limited" || wait < 30*time.Second || wait > 45*time.Second {
		t.Fatalf("requests=%d wait=%s", requests, wait)
	}
	now := time.Now()
	for header, want := range map[string]time.Duration{"1": time.Second, "99999999999999": oktaMaxRateWait, "soon": time.Minute, "-5": time.Second} {
		if got := oktaResetTime(http.Header{"X-Rate-Limit-Reset": {header}}, now).Sub(now); got != want {
			t.Errorf("reset %q waits %s, want %s", header, got, want)
		}
	}
}

func TestOktaFailureKeepsOverlapAndMalformedDataIsNotComplete(t *testing.T) {
	body, status := "", http.StatusOK
	c, _ := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status); fmt.Fprint(w, body) })
	good := oktaEntry("good", "user.session.start", "SUCCESS", time.Now().Add(-time.Minute), "")
	body = `[{"uuid":"x","published":5},7,null,{"eventType":"user.session.start"},` + good + `]`
	if events := pollOkta(c); len(events) != 1 || c.pollState(time.Now()) != "partial_response" {
		t.Fatalf("usable entry lost or damage hidden: %d %s", len(events), c.pollState(time.Now()))
	}
	cursor := c.cursor
	for _, bad := range []string{"", "null", "{}", `{"errorCode":"E1"}`, "[" + good, strings.Repeat(" ", oktaMaxPageBytes+1) + "[]"} {
		body = bad
		if events := pollOkta(c); len(events) != 0 || c.pollState(time.Now()) != "fetch_failed" || !c.caughtUp || !c.cursor.Equal(cursor) {
			t.Fatalf("bad body of %d bytes changed the position or read as good", len(bad))
		}
	}
	body, status = "[]", http.StatusUnauthorized
	if pollOkta(c); c.pollState(time.Now()) != "fetch_failed" {
		t.Fatal("a refused token read as good")
	}
}

func TestOktaPageLimitContinuesWithoutLoss(t *testing.T) {
	base := time.Now().Add(-4 * time.Minute).Truncate(time.Millisecond)
	const total = oktaMaxPages + 5
	var origin string
	c, server := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		since, _ := time.Parse(time.RFC3339, q.Get("since"))
		var n int
		fmt.Sscan(q.Get("after"), &n)
		for n < total && base.Add(time.Duration(n)*time.Second).Before(since) {
			n++
		}
		if n >= total {
			fmt.Fprint(w, "[]")
			return
		}
		next := url.Values{"since": {q.Get("since")}, "after": {fmt.Sprint(n + 1)}}
		w.Header().Set("Link", "<"+origin+oktaLogsPath+"?"+next.Encode()+`>; rel="next"`)
		fmt.Fprintf(w, "[%s]", oktaEntry(fmt.Sprint("id-", n), "user.session.start", "SUCCESS", base.Add(time.Duration(n)*time.Second), ""))
	})
	origin = server.URL
	first := pollOkta(c)
	if len(first) != oktaMaxPages || c.pollState(time.Now()) != "catching_up" {
		t.Fatalf("first poll %d %s", len(first), c.pollState(time.Now()))
	}
	second := pollOkta(c)
	if len(first)+len(second) != total || c.pollState(time.Now()) != "current" {
		t.Fatalf("lost or repeated entries: %d + %d of %d", len(first), len(second), total)
	}
}

func TestOktaPublishFailureRetries(t *testing.T) {
	c, _ := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "[%s]", oktaEntry("a", "user.session.start", "SUCCESS", time.Now().Add(-time.Minute), ""))
	})
	c.poll(context.Background(), func(*core.SecurityEvent) error { return errors.New("bus down") }, zerolog.Nop())
	if c.pollState(time.Now()) != "publish_failed" || len(pollOkta(c)) != 1 {
		t.Fatal("an unpublished entry was forgotten")
	}
}

func TestOktaEventMapping(t *testing.T) {
	user := `"target":[{"id":"00u9","type":"User","alternateId":"bo@example.com","displayName":"Bo"}]`
	for _, tc := range []struct {
		kind, result, extra, want string
		details                   map[string]any
	}{
		{"user.session.start", "FAILURE", "", "auth_failure", map[string]any{"username": "Ana@Example.com"}},
		{"user.authentication.sso", "SUCCESS", "", "session_activity", map[string]any{"session_id": "sess-1", "user_id": "00u1"}},
		{"user.authentication.auth_via_radius", "SUCCESS", "", "auth_success", nil},
		{"user.authentication.auth_via_mfa", "FAILURE", `"debugContext":{"debugData":{"factor":"OKTA_VERIFY_PUSH","n":1}}`, "mfa_attempt", map[string]any{"success": "false", "method": "push"}},
		{"user.authentication.auth_via_mfa", "SUCCESS", "", "mfa_attempt", map[string]any{"success": "true"}},
		{"user.authentication.auth_via_mfa", "CHALLENGE", "", "auth_attempt", nil},
		{"policy.evaluate_sign_on", "DENY", "", "auth_failure", nil},
		{"policy.evaluate_sign_on", "ALLOW", "", "auth_attempt", nil},
		{"user.lifecycle.create", "SUCCESS", user, "user_created", map[string]any{"user_id": "00u9", "username": "bo@example.com", "created_by": "Ana@Example.com"}},
		{"user.lifecycle.deactivate", "SUCCESS", user, "user_updated", map[string]any{"user_id": "00u9", "mutation_type": "account_disabled", "actor_id": "00u1"}},
		{"user.lifecycle.deactivate", "FAILURE", user, "", nil},
		{"user.session.clear", "SUCCESS", user, "logout", map[string]any{"user_id": "00u9", "session_scope": "all", "session_id": nil}},
		{"user.session.end", "FAILURE", "", "", nil},
		{"policy.lifecycle.update", "SUCCESS", `"target":[{"id":"pol1","type":"PolicyEntity"}]`, "config_change", map[string]any{"resource": "pol1"}},
		{"app.generic.unrelated", "SUCCESS", "", "", nil},
		{"security.threat.detected", "DENY", "", "provider_warning", map[string]any{"warning": "listed_address", "username": "Ana@Example.com"}},
		{"security.breached_credential.detected", "SUCCESS", "", "provider_warning", map[string]any{"warning": "leaked_password", "user_id": "00u1"}},
		{"user.risk.detect", "SUCCESS", user + `,"debugContext":{"debugData":{"risk":"{reasons=Session influenced, level=HIGH}"}}`, "provider_warning", map[string]any{"warning": "risky_user", "risk_level": "high", "user_id": "00u9"}},
		{"user.account.report_suspicious_activity_by_enduser", "SUCCESS", user, "provider_warning", map[string]any{"warning": "reported_by_person", "username": "bo@example.com"}},
		{"user.session.impersonation.initiate", "SUCCESS", user, "provider_warning", map[string]any{"warning": "impersonation", "username": "Ana@Example.com", "target_name": "Bo"}},
		{"system.api_token.create", "SUCCESS", `"target":[{"id":"00T1","type":"Token","displayName":"ci"}]`, "provider_warning", map[string]any{"warning": "api_token_created", "target_name": "ci"}},
		{"system.idp.lifecycle.create", "SUCCESS", `"target":[{"id":"0oa1","type":"IdentityProvider","displayName":"new idp"}]`, "provider_warning", map[string]any{"warning": "identity_provider_added", "target_name": "new idp"}},
		{"group.privilege.grant", "SUCCESS", `"target":[{"id":"00g1","type":"UserGroup","displayName":"Ops"}],"debugContext":{"debugData":{"privilegeGranted":"Organization administrator"}}`, "role_change", map[string]any{"user_id": "00g1", "group_name": "Ops", "new_role": "Organization administrator"}},
		{"user.account.privilege.grant", "SUCCESS", user + `,"debugContext":{"debugData":{"privilegeGranted":"` + strings.Repeat("Read-only administrator, ", 20) + `Super administrator"}}`, "role_change", map[string]any{"user_id": "00u9"}},
		{"user.account.privilege.revoke", "SUCCESS", user, "role_change", map[string]any{"old_role": "administrator", "new_role": "none"}},
		{"app.oauth2.as.consent.grant", "SUCCESS", `"target":[{"id":"0oa2","type":"PublicClientApp","displayName":"Notes"},{"type":"scope","displayName":"Mail.Read"},{"type":"scope","displayName":"offline_access"}]`, "oauth_consent", map[string]any{"app_id": "0oa2", "app_name": "Notes", "scopes": "Mail.Read offline_access", "username": "Ana@Example.com"}},
		{"app.oauth2.as.consent.grant", "FAILURE", "", "", nil},
		{"user.authentication.slo", "SUCCESS", "", "", nil},
		{"user.authentication.universal_logout", "SUCCESS", "", "", nil},
		{"user.authentication.auth_via_mfa", "FAILURE", `"outcome":{"result":"FAILURE","reason":"FastPass declined phishing attempt"}`, "mfa_attempt", map[string]any{"success": "false", "reason": "FastPass declined phishing attempt"}},
	} {
		var entry oktaLogEntry
		if err := json.Unmarshal([]byte(oktaEntry("id", tc.kind, tc.result, time.Now(), tc.extra)), &entry); err != nil {
			t.Fatal(err)
		}
		event := NewOktaCollector("example.okta.com", "").buildEvent(&entry, time.Now(), map[string]bool{})
		if event == nil {
			if tc.want != "" {
				t.Errorf("%s %s was dropped", tc.kind, tc.result)
			}
			continue
		}
		if event.Type != tc.want || !event.ObservationOnly {
			t.Errorf("%s %s became %s, want %q", tc.kind, tc.result, event.Type, tc.want)
		}
		for key, want := range tc.details {
			if event.Details[key] != want {
				t.Errorf("%s %s: %s = %v, want %v", tc.kind, tc.result, key, event.Details[key], want)
			}
		}
	}

	// Two users in one entry: neither is chosen. One request, one failure.
	var entry oktaLogEntry
	two := `"target":[{"id":"1","type":"User"},{"id":"2","type":"User"}],"transaction":{"id":"tx"}`
	if err := json.Unmarshal([]byte(oktaEntry("id", "user.lifecycle.suspend", "SUCCESS", time.Now(), two)), &entry); err != nil {
		t.Fatal(err)
	}
	c, failed := NewOktaCollector("example.okta.com", ""), map[string]bool{}
	if event := c.buildEvent(&entry, time.Now(), failed); event.Details["user_id"] != nil {
		t.Fatal("guessed one of two users")
	}
	entry.EventType, entry.Outcome.Result = "user.session.start", "FAILURE"
	if a, b := c.buildEvent(&entry, time.Now(), failed), c.buildEvent(&entry, time.Now(), failed); a.Type != "auth_failure" || b.Type != "auth_attempt" {
		t.Fatalf("one failed request counted twice: %s %s", a.Type, b.Type)
	}
}

func TestOktaStartRefusesBadConfiguration(t *testing.T) {
	t.Setenv("OKTA_API_TOKEN", "fixture")
	for _, target := range []string{"", "http://example.okta.com", "https://example.okta.com", "example.okta.com/api", "example.okta.com:443", "user@example.okta.com", "127.0.0.1", "example", "éxample.okta.com"} {
		if err := NewOktaCollector(target, "").Start(t.Context(), nil, zerolog.Nop()); err == nil {
			t.Errorf("target %q accepted", target)
		}
	}
	for _, token := range []string{"", "a b", "a\nb"} {
		t.Setenv("OKTA_API_TOKEN", token)
		err := NewOktaCollector("example.okta.com", "").Start(t.Context(), nil, zerolog.Nop())
		if err == nil || token != "" && strings.Contains(err.Error(), token) {
			t.Errorf("token %q accepted or printed", token)
		}
	}
}

func TestOktaStartAndStop(t *testing.T) {
	called := make(chan struct{}, 8)
	c, _ := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "[]"); called <- struct{}{} })
	t.Setenv("OKTA_API_TOKEN", "fixture-token")
	var _ Collector = c
	if err := c.Start(t.Context(), nil, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	<-called
	if err := c.Stop(); err != nil || c.pollState(time.Now()) != "stopped" {
		t.Fatal("collector did not stop")
	}
}

func TestOktaRecoversFromAClockThatRanAhead(t *testing.T) {
	asked := 0
	c, _ := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) { asked++; _, _ = w.Write([]byte("[]")) })
	c.cursor, c.caughtUp = time.Now().Add(30*24*time.Hour), true // stored by a quiet first poll
	pollOkta(c)
	if asked != 1 || c.cursor.After(time.Now()) {
		t.Fatalf("%d requests, position %s", asked, c.cursor)
	}
	// An entry that was really read keeps its place while this clock is behind.
	c.seen.Add("entry", struct{}{})
	c.cursor = time.Now().Add(time.Hour)
	pollOkta(c)
	if asked != 1 {
		t.Fatal("read from a position in the future")
	}
}

func TestOktaPlaceAndRiskReachTheEvent(t *testing.T) {
	at := func(client, debug string) map[string]any {
		raw := `{"uuid":"1","eventType":"user.session.start","outcome":{"result":"SUCCESS"},"actor":{"id":"1","type":"User"},"client":{"ipAddress":"192.0.2.1","geographicalContext":` + client + `},"debugContext":{"debugData":` + debug + `}}`
		var entry oktaLogEntry
		if err := json.Unmarshal([]byte(raw), &entry); err != nil {
			t.Fatal(err)
		}
		return NewOktaCollector("example.okta.com", "").buildEvent(&entry, time.Now(), map[string]bool{}).Details
	}
	d := at(`{"city":"Kyiv","country":"Ukraine","geolocation":{"lat":50.45,"lon":30.52}}`, `{"risk":"{reasons=Anomalous Device, level=MEDIUM}","behaviors":"{New Device=POSITIVE}"}`)
	if d["country"] != "UA" || d["latitude"] != 50.45 || d["longitude"] != 30.52 || d["risk_level"] != "medium" {
		t.Errorf("got %v", d)
	}
	d = at(`{"country":"Atlantis"}`, `{"riskLevel":"LOW"}`)
	if d["country"] != "Atlantis" || d["latitude"] != nil || d["risk_level"] != "low" {
		t.Errorf("got %v", d)
	}
	if d = at(`{"country":null}`, `{"risk":"level=EXTREME","behaviorRisk":5}`); d["country"] != nil || d["risk_level"] != nil {
		t.Errorf("made something up: %v", d)
	}
}
