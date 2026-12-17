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

func TestDirectProviderRouteAnthropicKeepsConsentSlotAndBudgetSeparate(t *testing.T) {
	for _, foreignKey := range []bool{false, true} {
		name := "exact provider"
		if foreignKey {
			name = "wrong provider credential"
		}
		t.Run(name, func(t *testing.T) {
			f := directRouteHarness(t)
			openAI := f.approval
			a := openAI
			a.Pin.Scope.Provider = "anthropic"
			a.Pin.Scope.SlotRef = strings.Repeat("7", 64)
			a.Pin.Scope.SlotRevision = strings.Repeat("8", 32)
			a.Pin.GrantID = strings.Repeat("9", 64)
			a.Pin.BudgetID = strings.Repeat("a", 64)
			a.Pin.RouteID = "anthropic.direct.haiku-5-5-synthetic.v1"
			a.Pin.ReservationMicros = 7000
			a.Pin.AuthorizedMicros = 8000
			var ops []string
			var owned []byte
			spent := false
			sign := func(a directProviderApproval, domain string) ([]byte, []byte) {
				t.Helper()
				b, err := json.Marshal(a)
				if err != nil {
					t.Fatal("fixture approval encoding failed")
				}
				sig, err := f.issuer.Sign(nil, b, &ed25519.Options{Context: domain})
				if err != nil {
					t.Fatal("fixture approval signing failed")
				}
				return b, sig
			}
			b, sig := sign(a, directProviderAnthropicApprovalContext)
			host := directProviderHost{
				withCurrent: func(ctx context.Context, s directProviderScope, mark func() bool) bool {
					ops = append(ops, "authority")
					return s == a.Pin.Scope && ctx.Err() == nil && mark()
				},
				consume: func(ctx context.Context, p directProviderPin, digest [sha256.Size]byte) bool {
					ops = append(ops, "reserve")
					if spent || ctx.Err() != nil || p != a.Pin || p.ReservationMicros != 7000 || digest != sha256.Sum256(b) {
						t.Error("approval did not debit the pinned Anthropic reservation")
						return false
					}
					spent = true
					return true
				},
				resolve: func(ctx context.Context, s directProviderScope) ([]byte, error) {
					ops = append(ops, "lookup")
					if !spent || ctx.Err() != nil || s != a.Pin.Scope || s.SlotRef == openAI.Pin.Scope.SlotRef {
						t.Error("protected lookup did not use the independently bound Anthropic slot")
					}
					key := fictionalAnthropicKey
					if foreignKey {
						key = fictionalOpenAIKey
					}
					owned = []byte(key)
					return owned, nil
				},
				sendOnce: func(req *http.Request) (*http.Response, error) {
					ops = append(ops, "send")
					defer req.Body.Close()
					data, err := io.ReadAll(req.Body)
					if err != nil || req.Method != http.MethodPost || req.URL.String() != anthropicSyntheticEndpoint ||
						req.GetBody != nil || req.Header.Get("Authorization") != "Bearer "+fictionalAnthropicKey ||
						req.Header.Get("Anthropic-Version") != "2026-10-21" || string(data) != anthropicSyntheticBody ||
						bytes.Contains(data, []byte(a.Pin.GrantID)) || bytes.Contains(data, []byte(a.Pin.Scope.Operator.ID)) {
						t.Error("exchange used a foreign wire, extra data or unpinned credential")
					}
					return localFixtureResponse(http.StatusOK, anthropicFixture), nil
				},
			}
			issuer := f.issuer.Public().(ed25519.PublicKey)
			if r := newDirectProviderRoute(false, a.Pin, issuer, host); r != nil {
				t.Fatal("unselected Anthropic route became available")
			}
			for _, missing := range []string{"budget proof", "retention", "minimum"} {
				pin := a.Pin
				switch missing {
				case "budget proof":
					pin.IndependentBoundReviewed = false
				case "retention":
					pin.RetentionReviewed = false
				default:
					pin.ReservationMicros = directProviderAnthropicFloor - 1
				}
				if r := newDirectProviderRoute(true, pin, issuer, host); r != nil {
					t.Fatalf("Anthropic was made available without required %s", missing)
				}
			}
			r := newDirectProviderRoute(true, a.Pin, issuer, host)
			if r == nil {
				t.Fatal("exact Anthropic fixture pin unavailable")
			}
			r.now = func() time.Time { return f.now }
			who := a.Pin.Scope.Operator
			for _, provider := range []string{"openai", "openrouter", "Anthropic", ""} {
				if got := r.run(context.Background(), who, provider, "triage", b, sig); got.AttemptStarted || got.Reason != "route_unavailable" {
					t.Fatal("foreign route fell through to an Anthropic send")
				}
			}
			if got := r.run(context.Background(), who, "anthropic", "deep_analysis", b, sig); got.Reason != "route_unavailable" {
				t.Fatal("an Anthropic triage approval was accepted for deep analysis")
			}
			for _, wrong := range []string{"other signature domain", "other budget", "other slot", "other revision", "missing consent"} {
				altered, domain := a, directProviderAnthropicApprovalContext
				switch wrong {
				case "other signature domain":
					domain = directProviderApprovalContext
				case "other budget":
					altered.Pin.BudgetID = openAI.Pin.BudgetID
				case "other slot":
					altered.Pin.Scope.SlotRef = openAI.Pin.Scope.SlotRef
				case "other revision":
					altered.Pin.Scope.SlotRevision = openAI.Pin.Scope.SlotRevision
				case "missing consent":
					altered.SyntheticConsent = false
				}
				payload, signed := sign(altered, domain)
				if got := r.run(context.Background(), who, "anthropic", "triage", payload, signed); got.AttemptStarted || got.Reason != "approval_required" {
					t.Fatal("unrelated consent, budget or credential binding was accepted")
				}
			}
			if len(ops) != 0 {
				t.Fatal("unadmitted candidate touched host authority, state or transport")
			}
			got := r.run(context.Background(), who, "anthropic", "triage", b, sig)
			expected := directProviderReceipt{true, "verified_synthetic_reply", "contract_matched"}
			steps := []string{"authority", "reserve", "lookup", "authority", "send"}
			if foreignKey {
				expected = directProviderReceipt{false, "not_sent", "credential_unavailable"}
				steps = steps[:3]
			}
			if got != expected || !reflect.DeepEqual(ops, steps) || !spent ||
				!bytes.Equal(owned, make([]byte, len(owned))) {
				t.Fatalf("unexpected exact Anthropic disposition or local key lifetime: %v", got)
			}
			if replay := r.run(context.Background(), who, "anthropic", "triage", b, sig); replay.Reason != "approval_used" || replay.AttemptStarted {
				t.Fatal("one earned reservation was replayed")
			}
		})
	}
}
