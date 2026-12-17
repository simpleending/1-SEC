package aiengine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// All authority, budget, request bytes and replies stay in memory. The fixed
// signing seed and fake credential are not configured or usable outside tests.
type directRouteFixture struct {
	t              *testing.T
	approval       directProviderApproval
	issuer         ed25519.PrivateKey
	host           directProviderHost
	current        directProviderScope
	now            time.Time
	mu             sync.Mutex
	spent          bool
	failClaim      bool
	events         []string
	ownedKey       []byte
	afterRead      func()
	beforeExchange func(*http.Request) (*http.Response, error)
}

func directRouteHarness(t *testing.T) *directRouteFixture {
	t.Helper()
	var fixtureSeed [ed25519.SeedSize]byte
	fixtureSeed[0] = 7
	scope := directProviderScope{
		Operator:    directProviderOperator{"fixture-tenant", "fixture-instance", "fixture-owner", strings.Repeat("1", 32)},
		PolicyEpoch: strings.Repeat("2", 32), Provider: "openai", Purpose: "triage", Plan: "pro",
		SlotRef: strings.Repeat("3", 64), SlotRevision: strings.Repeat("4", 32),
	}
	now := time.Now()
	f := &directRouteFixture{
		t: t, current: scope, now: now, issuer: ed25519.NewKeyFromSeed(fixtureSeed[:]),
		approval: directProviderApproval{
			Version: 1, SyntheticConsent: true, IssuedUnix: now.Unix() - 1, ExpiresUnix: now.Unix() + 60,
			Pin: directProviderPin{
				Scope: scope, RouteID: "openai.direct.luna-synthetic.v1",
				GrantID: strings.Repeat("5", 64), BudgetID: strings.Repeat("6", 64),
				ReservationMicros: 4000, AuthorizedMicros: 5000,
				IndependentBoundReviewed: true, RetentionReviewed: true,
			},
		},
	}
	f.host = directProviderHost{
		withCurrent: func(ctx context.Context, scope directProviderScope, mark func() bool) bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, "fence")
			return ctx.Err() == nil && f.current == scope && mark()
		},
		consume: func(ctx context.Context, pin directProviderPin, proof [sha256.Size]byte) bool {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, "reservation")
			expected, err := json.Marshal(f.approval)
			if ctx.Err() != nil || err != nil || f.failClaim || f.spent || pin != f.approval.Pin || proof != sha256.Sum256(expected) {
				return false
			}
			f.spent = true
			return true
		},
		resolve: func(ctx context.Context, scope directProviderScope) ([]byte, error) {
			f.mu.Lock()
			if ctx.Err() != nil || !f.spent || f.current != scope {
				f.mu.Unlock()
				return nil, errors.New("fixture resolution rejected")
			}
			f.events = append(f.events, "read")
			f.ownedKey = []byte(fictionalOpenAIKey)
			key := f.ownedKey
			f.mu.Unlock()
			if f.afterRead != nil {
				f.afterRead()
			}
			return key, nil
		},
		sendOnce: func(req *http.Request) (*http.Response, error) {
			f.mu.Lock()
			f.events = append(f.events, "send")
			f.mu.Unlock()
			defer req.Body.Close()
			if req.Method != http.MethodPost || req.URL.String() != openAISyntheticEndpoint || req.GetBody != nil ||
				req.Header.Get("Authorization") != "Bearer "+fictionalOpenAIKey {
				t.Error("exchange left the one authorized provider wire")
			}
			body, err := io.ReadAll(req.Body)
			if err != nil || string(body) != openAISyntheticBody ||
				bytes.Contains(body, []byte(scope.Operator.ID)) || bytes.Contains(body, []byte(scope.SlotRef)) {
				t.Error("the fixed request included local authorization data")
			}
			if f.beforeExchange != nil {
				return f.beforeExchange(req)
			}
			return localFixtureResponse(http.StatusOK, openAIFixture), nil
		},
	}
	return f
}

func (f *directRouteFixture) newRoute() *directProviderRoute {
	f.t.Helper()
	r := newDirectProviderRoute(true, f.approval.Pin, f.issuer.Public().(ed25519.PublicKey), f.host)
	if r == nil {
		f.t.Fatal("exact fixture route did not opt in")
	}
	r.now = func() time.Time { return f.now }
	return r
}

func (f *directRouteFixture) sign(a directProviderApproval) ([]byte, []byte) {
	f.t.Helper()
	b, err := json.Marshal(a)
	if err != nil {
		f.t.Fatal("fixture approval encoding failed")
	}
	sig, err := f.issuer.Sign(nil, b, &ed25519.Options{Context: directProviderApprovalContext})
	if err != nil {
		f.t.Fatal("fixture approval signing failed")
	}
	return b, sig
}

func (f *directRouteFixture) run(r *directProviderRoute) directProviderReceipt {
	b, sig := f.sign(f.approval)
	return r.run(context.Background(), f.approval.Pin.Scope.Operator, "openai", "triage", b, sig)
}

func TestDirectProviderRouteDeniesInsufficientUnreviewedOrUnwiredPin(t *testing.T) {
	f := directRouteHarness(t)
	issuer := f.issuer.Public().(ed25519.PublicKey)
	base := f.approval.Pin
	if directProviderOpenAIFloor != 93 {
		t.Fatal("the fixed reviewed standard text reserve unexpectedly changed")
	}
	for _, tc := range []struct {
		name   string
		change func(*directProviderPin)
	}{
		{"unreviewed retention", func(p *directProviderPin) { p.RetentionReviewed = false }},
		{"unverified independent bound", func(p *directProviderPin) { p.IndependentBoundReviewed = false }},
		{"below route floor", func(p *directProviderPin) { p.ReservationMicros = directProviderOpenAIFloor - 1 }},
		{"over operator limit", func(p *directProviderPin) { p.ReservationMicros = p.AuthorizedMicros + 1 }},
		{"over hard local pilot limit", func(p *directProviderPin) { p.AuthorizedMicros = directProviderMaxMicros + 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := base
			tc.change(&p)
			if route := newDirectProviderRoute(true, p, issuer, f.host); route != nil || len(f.events) != 0 {
				t.Fatal("ineligible or unreviewed pin made a provider route")
			}
		})
	}
	if route := newDirectProviderRoute(true, base, issuer, directProviderHost{}); route != nil {
		t.Fatal("missing host capabilities silently activated a default provider")
	}
}

func TestDirectProviderRouteBindsApprovalBeforeLookup(t *testing.T) {
	f := directRouteHarness(t)
	signingKey := f.issuer.Public().(ed25519.PublicKey)
	if off := newDirectProviderRoute(false, f.approval.Pin, signingKey, f.host); off != nil ||
		f.run(off) != (directProviderReceipt{false, "not_sent", "route_unavailable"}) {
		t.Fatal("default off did not refuse the route before any host operation")
	}
	if len(f.events) != 0 {
		t.Fatal("default off reached a trusted host capability")
	}
	tests := []struct {
		name   string
		change func(*directProviderApproval)
	}{
		{"missing consent", func(a *directProviderApproval) { a.SyntheticConsent = false }},
		{"other tenant", func(a *directProviderApproval) { a.Pin.Scope.Operator.TenantID = "fixture-other" }},
		{"other install", func(a *directProviderApproval) { a.Pin.Scope.Operator.InstanceID = "fixture-other" }},
		{"other operator", func(a *directProviderApproval) { a.Pin.Scope.Operator.ID = "fixture-other" }},
		{"old authority epoch", func(a *directProviderApproval) { a.Pin.Scope.Operator.AuthorityEpoch = strings.Repeat("7", 32) }},
		{"old policy epoch", func(a *directProviderApproval) { a.Pin.Scope.PolicyEpoch = strings.Repeat("7", 32) }},
		{"different provider", func(a *directProviderApproval) { a.Pin.Scope.Provider = "anthropic" }},
		{"different tier", func(a *directProviderApproval) { a.Pin.Scope.Purpose = "deep_analysis" }},
		{"different route", func(a *directProviderApproval) { a.Pin.RouteID = "openrouter" }},
		{"different grant", func(a *directProviderApproval) { a.Pin.GrantID = strings.Repeat("7", 64) }},
		{"different slot", func(a *directProviderApproval) { a.Pin.Scope.SlotRef = strings.Repeat("7", 64) }},
		{"different revision", func(a *directProviderApproval) { a.Pin.Scope.SlotRevision = strings.Repeat("7", 32) }},
		{"different plan", func(a *directProviderApproval) { a.Pin.Scope.Plan = "enterprise" }},
		{"other budget", func(a *directProviderApproval) { a.Pin.BudgetID = strings.Repeat("7", 64) }},
		{"smaller reserve", func(a *directProviderApproval) { a.Pin.ReservationMicros-- }},
		{"unreviewed bound", func(a *directProviderApproval) { a.Pin.IndependentBoundReviewed = false }},
		{"retention not reviewed", func(a *directProviderApproval) { a.Pin.RetentionReviewed = false }},
		{"future consent", func(a *directProviderApproval) { a.IssuedUnix = f.now.Unix() + 1 }},
		{"expired consent", func(a *directProviderApproval) { a.ExpiresUnix = f.now.Unix() }},
		{"overlong consent", func(a *directProviderApproval) { a.ExpiresUnix = f.now.Unix() + 901 }},
	}
	route := f.newRoute()
	who := f.approval.Pin.Scope.Operator
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := f.approval
			tc.change(&a)
			b, sig := f.sign(a)
			if got := route.run(context.Background(), who, "openai", "triage", b, sig); got != (directProviderReceipt{false, "not_sent", "approval_required"}) {
				t.Fatal("signed but inapplicable approval reached the pinned route")
			}
		})
	}
	b, sig := f.sign(f.approval)
	for _, provider := range []string{"", "OpenAI", "openrouter", "deepseek", "gemini", "anthropic"} {
		if got := route.run(context.Background(), who, provider, "triage", b, sig); got.Reason != "route_unavailable" || got.AttemptStarted {
			t.Fatal("invalid provider could fall back to a different route")
		}
	}
	if got := route.run(context.Background(), who, "openai", "deep_analysis", b, sig); got.Reason != "route_unavailable" {
		t.Fatal("different purpose was accepted")
	}
	other := who
	other.AuthorityEpoch = strings.Repeat("7", 32)
	if got := route.run(context.Background(), other, "openai", "triage", b, sig); got.Reason != "approval_required" {
		t.Fatal("approval was accepted with another authenticated epoch")
	}
	if got := route.run(context.Background(), who, "openai", "triage", b, nil); got.Reason != "approval_required" {
		t.Fatal("possessing a key or UI provider selection substituted for signed consent")
	}
	bad := append([]byte(" "), b...)
	badSig, err := f.issuer.Sign(nil, bad, &ed25519.Options{Context: directProviderApprovalContext})
	if err != nil {
		t.Fatal("fixture signing failed")
	}
	if got := route.run(context.Background(), who, "openai", "triage", bad, badSig); got.Reason != "approval_required" {
		t.Fatal("noncanonical approval reached the route")
	}
	if len(f.events) != 0 {
		t.Fatal("refused approval touched authority, reservation, key or transport")
	}
}

func TestDirectProviderRouteConsumesOnePinnedApproval(t *testing.T) {
	f := directRouteHarness(t)
	r := f.newRoute()
	copyOfRoute := *r
	if got := f.run(r); got != (directProviderReceipt{true, "verified_synthetic_reply", "contract_matched"}) {
		t.Fatalf("fixed fixture did not complete: %v", got)
	}
	if !reflect.DeepEqual(f.events, []string{"fence", "reservation", "read", "fence", "send"}) ||
		!bytes.Equal(f.ownedKey, make([]byte, len(f.ownedKey))) {
		t.Fatal("I/O order or key ownership was inconsistent")
	}
	if got := f.run(&copyOfRoute); got.AttemptStarted || got.Reason != "approval_used" || len(f.events) != 5 {
		t.Fatal("copied route bypassed the write-once latch")
	}
	if got := f.run(f.newRoute()); got.AttemptStarted || got.Reason != "reservation_unavailable" ||
		!reflect.DeepEqual(f.events[5:], []string{"fence", "reservation"}) {
		t.Fatal("a fresh in-process handle bypassed the host's pre-provisioned claim")
	}
}

func TestDirectProviderRouteFailsClosedAfterClaimOrKeyChange(t *testing.T) {
	t.Run("missing reservation", func(t *testing.T) {
		f := directRouteHarness(t)
		f.failClaim = true
		r := f.newRoute()
		if got := f.run(r); got != (directProviderReceipt{false, "not_sent", "reservation_unavailable"}) ||
			!reflect.DeepEqual(f.events, []string{"fence", "reservation"}) {
			t.Fatal("failed durable claim reached key lookup")
		}
		f.failClaim = false
		if got := f.run(r); got.Reason != "approval_used" {
			t.Fatal("indeterminate claim rearmed the local approval")
		}
	})
	for _, change := range []string{"revoke", "replace key", "retire policy", "expire"} {
		t.Run(change, func(t *testing.T) {
			f := directRouteHarness(t)
			f.afterRead = func() {
				switch change {
				case "revoke":
					f.current.Operator.AuthorityEpoch = strings.Repeat("8", 32)
				case "replace key":
					f.current.SlotRevision = strings.Repeat("8", 32)
				case "retire policy":
					f.current.PolicyEpoch = strings.Repeat("8", 32)
				case "expire":
					f.now = time.Unix(f.approval.ExpiresUnix, 0)
				}
			}
			want := "authority_changed"
			if change == "expire" {
				want = "approval_expired"
			}
			got := f.run(f.newRoute())
			if got != (directProviderReceipt{false, "not_sent", want}) || slices.Contains(f.events, "send") ||
				!f.spent || !bytes.Equal(f.ownedKey, make([]byte, len(f.ownedKey))) {
				t.Fatal("stale permit dispatched, rearmed or retained the owned key bytes")
			}
		})
	}
	t.Run("credential absent despite legitimate consent", func(t *testing.T) {
		f := directRouteHarness(t)
		f.host.resolve = func(context.Context, directProviderScope) ([]byte, error) {
			return nil, errors.New("opaque-fixture-credential-unavailable-value")
		}
		got := f.run(f.newRoute())
		if got != (directProviderReceipt{false, "not_sent", "credential_unavailable"}) || slices.Contains(f.events, "send") {
			t.Fatal("missing key reached the circuit or exposed resolver diagnostics")
		}
	})
}

func TestDirectProviderRouteRejectsChangedGrantBytesAndIncompleteFence(t *testing.T) {
	t.Run("new valid approval over existing grant id", func(t *testing.T) {
		f := directRouteHarness(t)
		changed := f.approval
		changed.ExpiresUnix--
		payload, sig := f.sign(changed)
		out := f.newRoute().run(context.Background(), changed.Pin.Scope.Operator, "openai", "triage", payload, sig)
		if out != (directProviderReceipt{false, "not_sent", "reservation_unavailable"}) ||
			!reflect.DeepEqual(f.events, []string{"fence", "reservation"}) || f.spent {
			t.Fatal("the pre-provisioned reservation was not bound to exact signed bytes")
		}
	})
	t.Run("host must mark permit inside short fence", func(t *testing.T) {
		f := directRouteHarness(t)
		f.host.withCurrent = func(context.Context, directProviderScope, func() bool) bool { return true }
		if got := f.run(f.newRoute()); got != (directProviderReceipt{false, "not_sent", "authority_changed"}) ||
			len(f.events) != 0 {
			t.Fatal("a missing authorization latch reached state or key")
		}
	})
	t.Run("key revision changes after reservation before secure read", func(t *testing.T) {
		f := directRouteHarness(t)
		orig := f.host.consume
		f.host.consume = func(ctx context.Context, p directProviderPin, proof [sha256.Size]byte) bool {
			if !orig(ctx, p, proof) {
				return false
			}
			f.current.SlotRevision = strings.Repeat("8", 32)
			return true
		}
		if got := f.run(f.newRoute()); got != (directProviderReceipt{false, "not_sent", "credential_unavailable"}) ||
			!reflect.DeepEqual(f.events, []string{"fence", "reservation"}) || !f.spent || len(f.ownedKey) != 0 {
			t.Fatal("a stale protected slot was read after a durable claim")
		}
	})
}

func TestDirectProviderRouteClaimsOnceAcrossConcurrentCalls(t *testing.T) {
	f := directRouteHarness(t)
	r := f.newRoute()
	alias := *r
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	atSend := make(chan struct{})
	f.beforeExchange = func(req *http.Request) (*http.Response, error) {
		close(atSend)
		<-req.Context().Done() // The test never requires a real provider.
		return nil, req.Context().Err()
	}
	payload, sig := f.sign(f.approval)
	actor := f.approval.Pin.Scope.Operator
	first := make(chan directProviderReceipt, 1)
	go func() { first <- r.run(ctx, actor, "openai", "triage", payload, sig) }()
	select {
	case <-atSend:
	case got := <-first:
		t.Fatalf("winner did not reach its one exchange: %v", got)
	case <-ctx.Done():
		t.Fatal("winner did not reach the fake exchange before deadline")
	}
	if got := f.run(&alias); got != (directProviderReceipt{false, "not_sent", "approval_used"}) {
		t.Fatal("a concurrent call bypassed the same spend latch")
	}
	cancel()
	select {
	case got := <-first:
		if got != (directProviderReceipt{true, "indeterminate", "exchange_not_confirmed"}) {
			t.Fatalf("cancel after cutoff must not claim no exchange: %v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled fake sender did not exit")
	}
	if !reflect.DeepEqual(f.events, []string{"fence", "reservation", "read", "fence", "send"}) {
		t.Fatal("more than one concurrent dispatch crossed the local cutoff")
	}
}

func TestDirectProviderRouteProcessesOneDispatchWithoutRetryOrFallback(t *testing.T) {
	for _, outcome := range []string{"unknown transport", "no receipt", "redirect", "different model"} {
		t.Run(outcome, func(t *testing.T) {
			f := directRouteHarness(t)
			f.beforeExchange = func(req *http.Request) (*http.Response, error) {
				if _, bounded := req.Context().Deadline(); !bounded {
					t.Error("sender received no deadline")
				}
				// Changing authorization now cannot recall bytes after cutoff.
				// A non-network outcome must not become certain delivery.
				f.current.Operator.AuthorityEpoch = strings.Repeat("8", 32)
				switch outcome {
				case "unknown transport":
					return nil, errors.New("fixture-provider-diagnostic-with-credential")
				case "no receipt":
					return nil, nil
				case "redirect":
					r := localFixtureResponse(http.StatusTemporaryRedirect, openAIFixture)
					r.Header.Set("Location", "https://peer.invalid/fixture")
					return r, nil
				default:
					return localFixtureResponse(http.StatusOK, strings.Replace(openAIFixture, openAISyntheticModel, "unrelated-id", 1)), nil
				}
			}
			r := f.newRoute()
			want := directProviderReceipt{true, "rejected", "invalid_reply"}
			if outcome == "unknown transport" || outcome == "no receipt" {
				want = directProviderReceipt{true, "indeterminate", "exchange_not_confirmed"}
			}
			if got := f.run(r); got != want {
				t.Fatalf("unexpected synthetic disposition: %v", got)
			}
			if got := f.run(r); got.Reason != "approval_used" ||
				!reflect.DeepEqual(f.events, []string{"fence", "reservation", "read", "fence", "send"}) {
				t.Fatal("the initiator retried or changed route after cutoff")
			}
		})
	}
}

func TestDirectProviderRouteDoesNotGateDeterministicCorrelation(t *testing.T) {
	observe := func() []string {
		logger := zerolog.Nop()
		pipeline := core.NewAlertPipeline(logger, 16)
		rules := core.NewThreatCorrelator(logger, pipeline, nil)
		for n, module := range []string{"auth_fortress", "network_guardian"} {
			event := core.NewSecurityEvent(module, "benign_fixture", core.SeverityHigh, "synthetic collector observation")
			event.SourceIP = "192.0.2.17"
			alert := core.NewAlert(event, "Fixture observation", "No external events or effects")
			alert.EventIDs = []string{[]string{"fixture-auth", "fixture-network"}[n]}
			rules.Ingest(alert)
		}
		var result []string
		for _, a := range pipeline.GetAlerts(core.SeverityCritical, 4) {
			result = append(result, a.Module, a.Type, a.Severity.String())
		}
		return result
	}
	noProvider := observe()
	if len(noProvider) != 3 || noProvider[0] != "threat_correlator" {
		t.Fatal("the existing deterministic fixture did not emit its expected correlation")
	}
	f := directRouteHarness(t)
	f.beforeExchange = func(req *http.Request) (*http.Response, error) {
		// Invoke the real local correlation path while the fake connector is
		// outstanding, not starting a listener, event bus, worker or executor.
		if live := observe(); !reflect.DeepEqual(noProvider, live) {
			t.Error("advisory connector altered local deterministic correlation")
		}
		return nil, errors.New("fixture offline")
	}
	if got := f.run(f.newRoute()); got.Disposition != "indeterminate" || !reflect.DeepEqual(noProvider, observe()) {
		t.Fatal("provider failure suppressed or changed an unrelated rules result")
	}
}
