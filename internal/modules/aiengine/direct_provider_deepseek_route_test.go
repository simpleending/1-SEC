package aiengine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDirectProviderRouteDeepSeekIsManualRetainedAliasOnly(t *testing.T) {
	for _, mode := range []string{"alias receipt", "retention changed", "foreign credential"} {
		t.Run(mode, func(t *testing.T) {
			f := directRouteHarness(t)
			a := f.approval
			a.AliasOnlyConsent, a.RetainedDataConsent = true, true
			a.Pin.RouteID = "deepseek.direct.alias-synthetic.v1"
			a.Pin.Scope.Provider = "deepseek"
			a.Pin.Scope.SlotRef, a.Pin.Scope.SlotRevision = strings.Repeat("8", 64), strings.Repeat("9", 32)
			a.Pin.Scope.RetentionReviewRef = strings.Repeat("7", 64)
			a.Pin.GrantID, a.Pin.BudgetID = strings.Repeat("a", 64), strings.Repeat("b", 64)
			a.Pin.ReviewedRequestMicros, a.Pin.ReservationMicros, a.Pin.AuthorizedMicros = 320, 5000, 5000
			active := a.Pin.Scope
			var events []string
			spent := false
			sign := func(value directProviderApproval, domain string) ([]byte, []byte) {
				t.Helper()
				b, err := json.Marshal(value)
				if err != nil {
					t.Fatal("fixture approval encoding failed")
				}
				sig, err := f.issuer.Sign(nil, b, &ed25519.Options{Context: domain})
				if err != nil {
					t.Fatal("fixture approval signing failed")
				}
				return b, sig
			}
			b, sig := sign(a, directProviderDeepSeekApprovalContext)
			host := directProviderHost{
				withCurrent: func(ctx context.Context, scope directProviderScope, mark func() bool) bool {
					events = append(events, "authority")
					return ctx.Err() == nil && scope == active && mark()
				},
				consume: func(ctx context.Context, pin directProviderPin, proof [sha256.Size]byte) bool {
					events = append(events, "reserve")
					if spent || ctx.Err() != nil || pin != a.Pin || pin.ReservationMicros != 5000 || proof != sha256.Sum256(b) {
						t.Error("the direct alias was not bound to its reviewed full reservation")
						return false
					}
					spent = true
					return true
				},
				resolve: func(_ context.Context, scope directProviderScope) ([]byte, error) {
					events = append(events, "lookup")
					if !spent || scope != active || scope.Provider != "deepseek" {
						t.Error("a foreign slot, missing retention binding or unreserved lookup reached the broker")
					}
					if mode == "retention changed" {
						active.RetentionReviewRef = strings.Repeat("c", 64)
					}
					if mode == "foreign credential" {
						return []byte("sk-or-v1-fictional-router-credential-fixture"), nil
					}
					return []byte(fictionalDeepSeekKey), nil
				},
				sendOnce: func(req *http.Request) (*http.Response, error) {
					events = append(events, "send")
					defer req.Body.Close()
					data, err := io.ReadAll(req.Body)
					if err != nil || string(data) != deepSeekDirectBody || req.Method != http.MethodPost ||
						req.URL.String() != deepSeekDirectEndpoint || req.GetBody != nil ||
						req.Header.Get("Authorization") != "Bearer "+fictionalDeepSeekKey ||
						req.Header.Get("X-OpenRouter-Metadata") != "" ||
						bytes.Contains(data, []byte(a.Pin.Scope.RetentionReviewRef)) ||
						bytes.Contains(data, []byte(a.Pin.Scope.Operator.ID)) {
						t.Error("fixed direct exchange included a foreign route or local data")
					}
					// An apparently versioned fingerprint and a correct cache
					// hit count still cannot prove this revision or retention.
					cached := strings.NewReplacer("fixture-backend-not-revision", "DeepSeek-V4.1-Flash-1214",
						`"cached_tokens":0`, `"cached_tokens":4`, `"prompt_cache_hit_tokens":0`, `"prompt_cache_hit_tokens":4`,
						`"prompt_cache_miss_tokens":53`, `"prompt_cache_miss_tokens":49`).Replace(deepSeekDirectFixture)
					return localFixtureResponse(http.StatusOK, cached), nil
				},
			}
			issuer := f.issuer.Public().(ed25519.PublicKey)
			for name, edit := range map[string]func(*directProviderPin){
				"no storage review reference": func(p *directProviderPin) { p.Scope.RetentionReviewRef = "" },
				"unknown retention":           func(p *directProviderPin) { p.RetentionReviewed = false },
				"unverified ceiling":          func(p *directProviderPin) { p.IndependentBoundReviewed = false },
				"under-reserved":              func(p *directProviderPin) { p.ReservationMicros-- },
				"below reviewed peak floor":   func(p *directProviderPin) { p.ReviewedRequestMicros = directProviderDeepSeekFloor - 1 },
			} {
				p := a.Pin
				edit(&p)
				if routed := newDirectProviderRoute(true, p, issuer, host); routed != nil {
					t.Fatalf("ineligible direct DeepSeek pin was accepted: %s", name)
				}
			}
			route := newDirectProviderRoute(true, a.Pin, issuer, host)
			if route == nil {
				t.Fatal("eligible-looking fictional DeepSeek pin did not load")
			}
			route.now = func() time.Time { return f.now }
			who := a.Pin.Scope.Operator
			if got := route.run(context.Background(), who, "openrouter", "triage", b, sig); got.AttemptStarted || got.Reason != "route_unavailable" {
				t.Fatal("router selection fell back to the direct alias")
			}
			for _, variant := range []string{"no retained data consent", "no alias consent", "other budget", "old review", "router domain"} {
				m, domain := a, directProviderDeepSeekApprovalContext
				switch variant {
				case "no retained data consent":
					m.RetainedDataConsent = false
				case "no alias consent":
					m.AliasOnlyConsent = false
				case "other budget":
					m.Pin.BudgetID = f.approval.Pin.BudgetID
				case "old review":
					m.Pin.Scope.RetentionReviewRef = strings.Repeat("c", 64)
				case "router domain":
					domain = openRouterPilotIntent
				}
				payload, proof := sign(m, domain)
				got := route.run(context.Background(), who, "deepseek", "triage", payload, proof)
				if got.AttemptStarted || got.Reason != "approval_required" || len(events) != 0 {
					t.Fatal("unauthorized DeepSeek input reached a host capability")
				}
			}
			want := directProviderReceipt{true, "alias_reply_only", "rolling_alias_matched"}
			steps := []string{"authority", "reserve", "lookup", "authority", "send"}
			switch mode {
			case "retention changed":
				want = directProviderReceipt{false, "not_sent", "authority_changed"}
				steps = steps[:4]
			case "foreign credential":
				want = directProviderReceipt{false, "not_sent", "credential_unavailable"}
				steps = steps[:3]
			}
			if got := route.run(context.Background(), who, "deepseek", "triage", b, sig); got != want || !reflect.DeepEqual(events, steps) {
				t.Fatalf("unexpected direct-alias decision: %v", got)
			}
			if got := route.run(context.Background(), who, "deepseek", "triage", b, sig); got.AttemptStarted || got.Reason != "approval_used" {
				t.Fatal("the used direct alias approval was replayable")
			}
		})
	}
}
