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

func TestDirectProviderRouteGeminiRequiresOwnPaidProjectAndReserve(t *testing.T) {
	for _, state := range []string{"exact paid project", "project changed before send", "wrong provider key", "reservation unavailable"} {
		t.Run(state, func(t *testing.T) {
			f := directRouteHarness(t)
			a := f.approval
			a.Pin.Scope.Provider = "gemini"
			a.Pin.Scope.PaidProjectRef = strings.Repeat("7", 64)
			a.Pin.Scope.SlotRef, a.Pin.Scope.SlotRevision = strings.Repeat("8", 64), strings.Repeat("9", 32)
			a.Pin.GrantID, a.Pin.BudgetID = strings.Repeat("a", 64), strings.Repeat("b", 64)
			a.Pin.PaidProjectReviewed, a.Pin.ReviewedRequestMicros = true, 2500
			a.Pin.ReservationMicros, a.Pin.AuthorizedMicros = 5000, 5000
			a.Pin.RouteID = "gemini.direct.hydrogen-low-synthetic.v1"
			who, active := a.Pin.Scope.Operator, a.Pin.Scope
			var ops []string
			var sent *http.Request
			spent := false
			sign := func(value directProviderApproval, domain string) ([]byte, []byte) {
				t.Helper()
				body, err := json.Marshal(value)
				if err != nil {
					t.Fatal("fixture encoding failed")
				}
				signed, err := f.issuer.Sign(nil, body, &ed25519.Options{Context: domain})
				if err != nil {
					t.Fatal("fixture signing failed")
				}
				return body, signed
			}
			b, sig := sign(a, directProviderGeminiApprovalContext)
			h := directProviderHost{
				withCurrent: func(ctx context.Context, scope directProviderScope, mark func() bool) bool {
					ops = append(ops, "authority")
					return ctx.Err() == nil && scope == active && mark()
				},
				consume: func(ctx context.Context, pin directProviderPin, digest [sha256.Size]byte) bool {
					ops = append(ops, "reserve")
					if spent || ctx.Err() != nil || pin != a.Pin || pin.ReservationMicros != 5000 || digest != sha256.Sum256(b) {
						t.Error("Gemini accounting reused a mismatched scope or reserved only part of the grant")
						return false
					}
					spent = state != "reservation unavailable"
					return spent
				},
				resolve: func(_ context.Context, scope directProviderScope) ([]byte, error) {
					ops = append(ops, "lookup")
					if !spent || scope != active || scope.PaidProjectRef != a.Pin.Scope.PaidProjectRef {
						t.Error("paid project and credential lookup were not bound behind a reservation")
					}
					if state == "project changed before send" {
						active.PaidProjectRef = strings.Repeat("c", 64)
					}
					if state == "wrong provider key" {
						return []byte(fictionalAnthropicKey), nil
					}
					return []byte(fictionalGeminiKey), nil
				},
				sendOnce: func(req *http.Request) (*http.Response, error) {
					ops = append(ops, "send")
					sent = req
					defer req.Body.Close()
					body, err := io.ReadAll(req.Body)
					if err != nil || string(body) != geminiDirectBody || req.Method != http.MethodPost ||
						req.URL.String() != geminiDirectEndpoint || req.URL.RawQuery != "" || req.GetBody != nil ||
						req.Header.Get("X-Goog-Api-Key") != fictionalGeminiKey || req.Header.Get("Authorization") != "" ||
						bytes.Contains(body, []byte(a.Pin.Scope.PaidProjectRef)) || bytes.Contains(body, []byte(a.Pin.Scope.SlotRef)) {
						t.Error("the paid Gemini route used foreign wire, key or identifying data")
					}
					return localFixtureResponse(http.StatusOK, geminiDirectFixtureReply), nil
				},
			}
			issuer := f.issuer.Public().(ed25519.PublicKey)
			tests := []struct {
				name string
				edit func(*directProviderPin)
			}{
				{"unreviewed paid project", func(p *directProviderPin) { p.PaidProjectReviewed = false }},
				{"no protected paid-project binding", func(p *directProviderPin) { p.Scope.PaidProjectRef = "" }},
				{"partial reserve", func(p *directProviderPin) { p.ReservationMicros-- }},
				{"unknown billable overhead", func(p *directProviderPin) { p.ReviewedRequestMicros = 0 }},
				{"below text reserve floor", func(p *directProviderPin) { p.ReviewedRequestMicros = directProviderGeminiFloor - 1 }},
			}
			for _, tc := range tests {
				invalid := a.Pin
				tc.edit(&invalid)
				if route := newDirectProviderRoute(true, invalid, issuer, h); route != nil {
					t.Fatalf("ineligible Gemini route was configured: %s", tc.name)
				}
			}
			r := newDirectProviderRoute(true, a.Pin, issuer, h)
			if r == nil {
				t.Fatal("exact paid project route did not load")
			}
			r.now = func() time.Time { return f.now }
			for _, provider := range []string{"", "Gemini", "gemіni", "gemini ", "anthropic", "openai", "openrouter"} {
				if out := r.run(context.Background(), who, provider, "triage", b, sig); out.AttemptStarted || out.Reason != "route_unavailable" {
					t.Fatal("foreign, case/glyph variant or unknown provider selected the fixed route")
				}
			}
			wrong := a
			wrong.Pin.Scope.PaidProjectRef = strings.Repeat("c", 64)
			otherProject, otherSig := sign(wrong, directProviderGeminiApprovalContext)
			wrong = a
			wrong.Pin.Scope.SlotRevision = strings.Repeat("c", 32)
			staleEpoch, staleSig := sign(wrong, directProviderGeminiApprovalContext)
			foreignProof, foreignSig := sign(a, directProviderAnthropicApprovalContext)
			for _, pair := range [][2][]byte{{otherProject, otherSig}, {staleEpoch, staleSig}, {foreignProof, foreignSig}, {b, nil}} {
				if out := r.run(context.Background(), who, "gemini", "triage", pair[0], pair[1]); out.AttemptStarted || out.Reason != "approval_required" {
					t.Fatal("paid Gemini consulted the wrong approval, revision or signer domain")
				}
			}
			if len(ops) != 0 {
				t.Fatal("unadmitted Gemini selection touched the state or transport")
			}
			want := directProviderReceipt{true, "verified_synthetic_reply", "contract_matched"}
			steps := []string{"authority", "reserve", "lookup", "authority", "send"}
			switch state {
			case "project changed before send":
				want = directProviderReceipt{false, "not_sent", "authority_changed"}
				steps = steps[:4]
			case "wrong provider key":
				want = directProviderReceipt{false, "not_sent", "credential_unavailable"}
				steps = steps[:3]
			case "reservation unavailable":
				want = directProviderReceipt{false, "not_sent", "reservation_unavailable"}
				steps = steps[:2]
			}
			if got := r.run(context.Background(), who, "gemini", "triage", b, sig); got != want || !reflect.DeepEqual(ops, steps) {
				t.Fatalf("unexpected paid-project result: %v", got)
			}
			if sent != nil && sent.Header.Get("X-Goog-Api-Key") != "" {
				t.Fatal("Gemini header remained attached after the one call")
			}
		})
	}
}
