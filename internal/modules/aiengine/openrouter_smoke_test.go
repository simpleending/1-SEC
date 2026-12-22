//go:build windows || linux || darwin

package aiengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func runOpenRouterSmokeFixture(s *openRouterSmoke, ctx context.Context, root *os.Root, a openRouterSmokeApproval, resolve openRouterSecretResolver) OpenRouterPilotReceipt {
	return s.run(ctx, root, a, resolve, func(_ context.Context, mark func() bool) bool { return mark() })
}

const syntheticRouterKey = "sk-or-v1-synthetic-fixture-only"

func exampleRouterApproval(now time.Time) openRouterSmokeApproval {
	id := strings.Repeat("a", 64)
	return openRouterSmokeApproval{
		ID: id, BudgetID: strings.Repeat("e", 64), CredentialMode: openRouterOperatorBYOK,
		Model: openRouterSmokeModel, Purpose: openRouterDeepAnalysisPurpose, EndpointSlug: "fixture-upstream/fixture-region",
		ReplyProvider: "Fixture Upstream", SecretRef: openRouterSmokeSecretNamespace + id,
		ApprovedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute),
		SyntheticConsent: true, RouteReviewed: true, ZDROnlyReviewed: true,
		CappedDedicatedKeyReviewed: true, BilledTokenBoundsReviewed: true,
		PromptMicrosPerMillion: 100_000, OutputMicrosPerMillion: 500_000,
		KeyCapMicros: 5_000, AuthorizedMicros: 5_000,
	}
}

func exampleRouterTicket(t *testing.T, a openRouterSmokeApproval) (*os.Root, string) {
	t.Helper()
	dir := routerFixtureDirectory(t)
	seedRouterBudget(t, dir, routerFixtureBudget(a.ApprovedAt.Add(time.Minute), a.BudgetID))
	stageRouterApproval(t, dir, a)
	name := filepath.Join(dir, a.ID+".ticket")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root, name
}

func routerFixtureReply() string {
	return `{"model":"` + openRouterSmokeModel + `","provider":"Fixture Upstream","openrouter_metadata":{"requested":"` + openRouterSmokeModel + `","attempt":1,"is_byok":false,"endpoints":{"total":1,"available":[{"provider":"Fixture Upstream","model":"` + openRouterSmokeModel + `","selected":true}]}},"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"status\":\"ready\"}"}}],"usage":{"prompt_tokens":64,"completion_tokens":8,"total_tokens":72,"cost":0.000011}}`
}

func TestOpenRouterSmokeDeniesUnapprovedUseBeforeKeyOrTransport(t *testing.T) {
	now := time.Now().UTC()
	approval := exampleRouterApproval(now)
	root, _ := exampleRouterTicket(t, approval)
	s := newOpenRouterSmoke()
	s.now = func() time.Time { return now }
	s.client.Transport = localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unauthorized smoke reached transport")
		return nil, errors.New("unexpected request")
	})
	resolve := func(context.Context, string) ([]byte, error) {
		t.Fatal("unauthorized smoke reached protected key resolver")
		return nil, errors.New("unexpected lookup")
	}
	for _, bad := range []func(*openRouterSmokeApproval){
		func(a *openRouterSmokeApproval) { a.SyntheticConsent = false },
		func(a *openRouterSmokeApproval) { a.RouteReviewed = false },
		func(a *openRouterSmokeApproval) { a.ZDROnlyReviewed = false },
		func(a *openRouterSmokeApproval) { a.CappedDedicatedKeyReviewed = false },
		func(a *openRouterSmokeApproval) { a.BilledTokenBoundsReviewed = false },
		func(a *openRouterSmokeApproval) { a.Model = "openrouter/auto" },
		func(a *openRouterSmokeApproval) { a.EndpointSlug = "fixture-upstream" },
		func(a *openRouterSmokeApproval) { a.SecretRef = "../fixture" },
		func(a *openRouterSmokeApproval) { a.KeyCapMicros = 1 },
		func(a *openRouterSmokeApproval) { a.ExpiresAt = now },
		func(a *openRouterSmokeApproval) { a.EndpointSlug = "fixture-upstream/other-eligible-region" },
	} {
		copy := approval
		bad(&copy)
		if receipt := runOpenRouterSmokeFixture(s, context.Background(), root, copy, resolve); receipt.AttemptStarted || receipt.Disposition != "not_sent" {
			t.Fatal("unapproved request did not fail closed")
		}
	}
	if receipt := runOpenRouterSmokeFixture(s, context.Background(), nil, approval, resolve); receipt.AttemptStarted {
		t.Fatal("missing state root made an attempt")
	}
}

func TestOpenRouterSmokeClaimsTicketBeforeOneFixedExchange(t *testing.T) {
	now := time.Now().UTC()
	approval := exampleRouterApproval(now)
	root, path := exampleRouterTicket(t, approval)
	s := newOpenRouterSmoke()
	tr := s.client.Transport.(*http.Transport)
	if tr.Proxy != nil || !tr.DisableKeepAlives || !tr.DisableCompression || tr.TLSClientConfig == nil ||
		tr.TLSClientConfig.InsecureSkipVerify || s.client.Timeout != openRouterSmokeTimeout {
		t.Fatal("expected pinned, authenticated HTTPS transport with bounded lifetime")
	}
	s.now = func() time.Time { return now }
	var lookups, calls atomic.Int32
	restore := func(_ context.Context, ref string) ([]byte, error) {
		lookups.Add(1)
		if ref != approval.SecretRef {
			t.Error("unexpected credential reference")
		}
		state, err := os.ReadFile(path)
		if err != nil || len(state) == 0 || state[len(state)-1] != openRouterTicketSpent {
			t.Error("credential read preceded durable admission")
		}
		return []byte(syntheticRouterKey), nil
	}
	s.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		if req.Method != http.MethodPost || req.URL.String() != openRouterSmokeEndpoint ||
			req.GetBody != nil || req.Header.Get("Authorization") != "Bearer "+syntheticRouterKey ||
			req.Header.Get("Cookie") != "" || req.Header.Get("X-OpenRouter-Metadata") != "enabled" {
			t.Error("route, secret placement, or replay boundary changed")
		}
		body, err := io.ReadAll(req.Body)
		req.Body.Close()
		var wire struct {
			Model     string
			Messages  []struct{ Role, Content string }
			MaxTokens int `json:"max_tokens"`
			Stream    bool
			Provider  struct {
				Only              []string
				AllowFallbacks    *bool  `json:"allow_fallbacks"`
				RequireParameters bool   `json:"require_parameters"`
				DataCollection    string `json:"data_collection"`
				ZDR               bool
			}
		}
		if err != nil || json.Unmarshal(body, &wire) != nil || wire.Model != openRouterSmokeModel ||
			len(wire.Messages) != 1 || wire.Messages[0].Content != openRouterSmokePrompt ||
			wire.MaxTokens != openRouterSmokeOutputTokens || wire.Stream || len(wire.Provider.Only) != 1 ||
			wire.Provider.Only[0] != approval.EndpointSlug || wire.Provider.AllowFallbacks == nil || *wire.Provider.AllowFallbacks ||
			!wire.Provider.RequireParameters || wire.Provider.DataCollection != "deny" || !wire.Provider.ZDR ||
			strings.Contains(string(body), syntheticRouterKey) || strings.Contains(string(body), approval.SecretRef) ||
			strings.Contains(string(body), approval.ID) {
			t.Error("request exceeded approved fixed synthetic scope")
		}
		return localFixtureResponse(http.StatusOK, routerFixtureReply()), nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() { runOpenRouterSmokeFixture(s, context.Background(), root, approval, restore) })
	}
	wg.Wait()
	if calls.Load() != 1 || lookups.Load() != 1 {
		t.Fatalf("one admission must yield one request/lookup, got %d/%d", calls.Load(), lookups.Load())
	}
	reopened := newOpenRouterSmoke()
	reopened.client.Transport = s.client.Transport
	reopened.now = s.now
	if got := runOpenRouterSmokeFixture(reopened, context.Background(), root, approval, restore); got.AttemptStarted ||
		got.Disposition != "not_sent" || calls.Load() != 1 || lookups.Load() != 1 {
		t.Fatal("reopening the runner must not replay a used ticket")
	}
}

func TestOpenRouterSmokeDoesNotSendOnTicketSyncFailure(t *testing.T) {
	now := time.Now().UTC()
	a := exampleRouterApproval(now)
	root, _ := exampleRouterTicket(t, a)
	s := newOpenRouterSmoke()
	s.now = func() time.Time { return now }
	s.syncTicket = func(*os.File) error { return errors.New("fixture sync fault") }
	s.client.Transport = localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unsynced ticket must not reach transport")
		return nil, errors.New("unexpected request")
	})
	key := func(context.Context, string) ([]byte, error) {
		t.Fatal("unsynced ticket must not reach key resolver")
		return nil, errors.New("unexpected lookup")
	}
	if r := runOpenRouterSmokeFixture(s, context.Background(), root, a, key); r.AttemptStarted || r.Disposition != "not_sent" {
		t.Fatal("unsynced ticket made an attempt")
	}
	s.syncTicket = nil
	if r := runOpenRouterSmokeFixture(s, context.Background(), root, a, key); r.AttemptStarted || r.Disposition != "not_sent" {
		t.Fatal("uncertain ticket was rearmed")
	}
}

func TestOpenRouterSmokeRespectsTicketLockOnSeparateHandle(t *testing.T) {
	now := time.Now().UTC()
	a := exampleRouterApproval(now)
	root := exampleRouterLockTicket(t, a)
	file, err := root.OpenFile(a.ID+".ticket", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	unlock, err := lockOpenRouterTicket(file, int64(openRouterTicketSize))
	if err != nil {
		t.Fatal(err)
	}
	s := newOpenRouterSmoke()
	s.now = func() time.Time { return now }
	var calls int
	s.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		req.Body.Close()
		return localFixtureResponse(http.StatusOK, routerFixtureReply()), nil
	})
	key := func(context.Context, string) ([]byte, error) { return []byte(syntheticRouterKey), nil }
	blocked := runOpenRouterSmokeFixture(s, context.Background(), root, a, key)
	unlock()
	if blocked.AttemptStarted || calls != 0 {
		t.Fatal("connector ignored a lock held by a separate file handle")
	}
	checkReleasedFixtureTicket(t, root, a)
	var syncTried, syncOK bool
	s.syncTicket = func(f *os.File) error {
		syncTried = true
		err := f.Sync() // same native flush, with a fixed diagnostic marker
		syncOK = err == nil
		return err
	}
	ready := runOpenRouterSmokeFixture(s, context.Background(), root, a, key)
	if syncTried && !syncOK {
		t.Fatal("post-release-ticket-flush")
	}
	if ready.Reason == "approval_unavailable" && !syncTried {
		t.Fatal("post-release-ticket-consume-before-flush")
	}
	if ready.Disposition != "verified_synthetic_reply" || calls != 1 {
		t.Fatalf("unused released ticket must permit exactly one attempt: %s", ready.Reason)
	}
}

// Inspect only the temporary fixture's own released ticket. Preserve the
// production predicate, whole byte range, record, and provider gates. Emit
// fixed category labels, not paths, credentials, SIDs, ACLs or OS error text.
func checkReleasedFixtureTicket(t *testing.T, root *os.Root, a openRouterSmokeApproval) {
	t.Helper()
	name := a.ID + ".ticket"
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() != int64(openRouterTicketSize) {
		t.Fatal("post-release-ticket-shape")
	}
	file, err := root.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		t.Fatal("post-release-ticket-reopen")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) {
		t.Fatal("post-release-ticket-identity")
	}
	if !privateOpenRouterTicket(file, info) {
		t.Fatal("post-release-ticket-owner-dacl")
	}
	unlock, err := lockOpenRouterTicket(file, int64(openRouterTicketSize))
	if err != nil {
		t.Fatal("post-release-ticket-relock")
	}
	defer unlock()
	var state [openRouterTicketSize]byte
	if _, err := file.ReadAt(state[:], 0); err != nil || !bytes.Equal(state[:], openRouterTicketBytes(a)) {
		t.Fatal("post-release-ticket-pending-record")
	}
}

func TestOpenRouterSmokeDoesNotRetryUnknownTransportOutcome(t *testing.T) {
	now := time.Now().UTC()
	a := exampleRouterApproval(now)
	root, _ := exampleRouterTicket(t, a)
	s := newOpenRouterSmoke()
	s.now = func() time.Time { return now }
	calls := 0
	s.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		req.Body.Close()
		return nil, errors.New("private-fixture-transport-text")
	})
	key := func(context.Context, string) ([]byte, error) { return []byte(syntheticRouterKey), nil }
	first := runOpenRouterSmokeFixture(s, context.Background(), root, a, key)
	if !first.AttemptStarted || first.Disposition != "indeterminate" || first.Reason != "exchange_not_confirmed" {
		t.Fatal("uncertain charge or reply must not be summarized as not sent or disclose raw errors")
	}
	if next := runOpenRouterSmokeFixture(s, context.Background(), root, a, key); next.AttemptStarted || calls != 1 {
		t.Fatal("an unknown outcome rearmed an approval")
	}
}

func TestOpenRouterSmokeRechecksWallExpiryAfterSyncAndKeyResolution(t *testing.T) {
	for _, stage := range []string{"sync", "key"} {
		t.Run(stage, func(t *testing.T) {
			now := time.Now().UTC()
			a := exampleRouterApproval(now)
			root, _ := exampleRouterTicket(t, a)
			s := newOpenRouterSmoke()
			s.now = func() time.Time { return now }
			s.syncTicket = func(f *os.File) error {
				err := f.Sync()
				if stage == "sync" {
					now = a.ExpiresAt
				}
				return err
			}
			s.client.Transport = localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("wall-clock expiry must not permit egress")
				return nil, errors.New("unexpected transport")
			})
			var resolves int
			key := func(context.Context, string) ([]byte, error) {
				resolves++
				if stage == "key" {
					now = a.ExpiresAt
				}
				return []byte(syntheticRouterKey), nil
			}
			receipt := runOpenRouterSmokeFixture(s, context.Background(), root, a, key)
			if receipt.AttemptStarted || receipt.Reason != "approval_expired" ||
				(stage == "sync" && resolves != 0) || (stage == "key" && resolves != 1) {
				t.Fatalf("expired approval did not fail at the expected gate: %s, lookups=%d", receipt.Reason, resolves)
			}
		})
	}
}

func TestOpenRouterSmokeOnlyReturnsVerifiedSyntheticResult(t *testing.T) {
	for _, test := range []struct {
		code       int
		body, want string
	}{
		{200, routerFixtureReply(), "verified_synthetic_reply"},
		{307, "private-fixture-message", "rejected"},
		{200, strings.Replace(routerFixtureReply(), "Fixture Upstream", "another provider", 1), "rejected"},
		{200, strings.Replace(routerFixtureReply(), `"openrouter_metadata"`, `"unreported_metadata"`, 1), "rejected"},
		{200, strings.Replace(routerFixtureReply(), `"attempt":1`, `"attempt":2`, 1), "rejected"},
		{200, strings.Replace(routerFixtureReply(), `"is_byok":false`, `"is_byok":true`, 1), "rejected"},
		{200, strings.Replace(routerFixtureReply(), `"total":1`, `"total":2`, 1), "rejected"},
		{200, strings.Replace(routerFixtureReply(), `"selected":true`, `"selected":false`, 1), "rejected"},
		{200, strings.Replace(routerFixtureReply(), "0.000011", "0.001", 1), "rejected"},
		{200, strings.Replace(routerFixtureReply(), "0.000011", "0.000119000000000000000001", 1), "rejected"},
		{200, strings.Replace(routerFixtureReply(), "0.000011", "1.19e-4", 1), "verified_synthetic_reply"},
		{200, strings.Replace(routerFixtureReply(), `"role":"assistant"`, `"role":"assistant","tool_calls":[{}]`, 1), "rejected"},
		{200, strings.Replace(routerFixtureReply(), `\"status\":\"ready\"`, `\"status\":\"private-fixture-message\"`, 1), "rejected"},
		{200, routerFixtureReply() + strings.Repeat(" ", 8192), "rejected"},
	} {
		now := time.Now().UTC()
		a := exampleRouterApproval(now)
		root, _ := exampleRouterTicket(t, a)
		s := newOpenRouterSmoke()
		s.now = func() time.Time { return now }
		var sends int
		s.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			sends++
			req.Body.Close()
			reply := localFixtureResponse(test.code, test.body)
			reply.Header.Set("Location", "/unexpected")
			return reply, nil
		})
		// Receipt validation uses a local transport. Keep the real ticket and
		// budget writes, but do not let scheduler or disk latency decide whether
		// a reply fixture reaches validation. Exercise the deadline separately.
		var r OpenRouterPilotReceipt
		synctest.Test(t, func(t *testing.T) {
			r = runOpenRouterSmokeFixture(s, context.Background(), root, a, func(context.Context, string) ([]byte, error) {
				return []byte(syntheticRouterKey), nil
			})
		})
		encoded, _ := json.Marshal(r)
		if r.Disposition != test.want || !r.AttemptStarted || sends != 1 || strings.Contains(string(encoded), "private-fixture") ||
			strings.Contains(string(encoded), syntheticRouterKey) || strings.Contains(string(encoded), a.ReplyProvider) {
			t.Fatalf("unexpected redacted receipt for case %d: %q (%s), sends=%d", test.code, r.Disposition, r.Reason, sends)
		}
	}
}

func TestOpenRouterSmokeDeadlineDuringTicketSync(t *testing.T) {
	now := time.Now().UTC()
	approval := exampleRouterApproval(now)
	root, _ := exampleRouterTicket(t, approval)
	smoke := newOpenRouterSmoke()
	smoke.now = func() time.Time { return now }
	smoke.syncTicket = func(f *os.File) error {
		if err := f.Sync(); err != nil {
			return err
		}
		time.Sleep(openRouterSmokeTimeout + time.Second)
		return nil
	}
	smoke.client.Transport = localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("unexpected fixture transport")
	})
	var resolutions int
	resolve := func(context.Context, string) ([]byte, error) {
		resolutions++
		return nil, errors.New("unexpected lookup")
	}
	synctest.Test(t, func(t *testing.T) {
		r := runOpenRouterSmokeFixture(smoke, context.Background(), root, approval, resolve)
		if r.AttemptStarted || r.Disposition != "not_sent" || r.Reason != "request_cancelled" || resolutions != 0 {
			t.Fatal(r, resolutions)
		}
	})
	smoke.syncTicket = nil
	if retry := runOpenRouterSmokeFixture(smoke, context.Background(), root, approval, resolve); retry.AttemptStarted || retry.Reason != "approval_unavailable" || resolutions != 0 {
		t.Fatal(retry, resolutions)
	}
}
