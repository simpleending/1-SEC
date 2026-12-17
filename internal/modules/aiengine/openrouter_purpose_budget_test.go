//go:build windows || linux || darwin

package aiengine

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func seedRouterBudget(t *testing.T, dir string, budget openRouterBudget) {
	t.Helper()
	path := filepath.Join(dir, openRouterBudgetName)
	if err := os.WriteFile(path, budget.bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := core.RestrictPrivatePath(path, false); err != nil {
		t.Fatal(err)
	}
}

func stageRouterApproval(t *testing.T, dir string, a openRouterSmokeApproval) {
	t.Helper()
	path := filepath.Join(dir, a.ID+".ticket")
	if err := os.WriteFile(path, openRouterTicketBytes(a), 0600); err != nil {
		t.Fatal(err)
	}
	if err := core.RestrictPrivatePath(path, false); err != nil {
		t.Fatal(err)
	}
}

func routerFixtureBudget(now time.Time, budgetID string) openRouterBudget {
	policy := openRouterBudget{
		StartsUnix: now.Add(-3 * time.Minute).Unix(),
		EndsUnix:   now.Add(3 * time.Minute).Unix(),
		MaxMicros:  20_000, MaxAttempts: 8,
		Triage: openRouterBudgetLane{MaxMicros: 10_000, MaxAttempts: 4},
		Deep:   openRouterBudgetLane{MaxMicros: 10_000, MaxAttempts: 4},
	}
	_, _ = hex.Decode(policy.ID[:], []byte(budgetID))
	return policy
}

func routerTriageExample(a openRouterSmokeApproval, id string) openRouterSmokeApproval {
	a.ID, a.Purpose, a.Model = strings.Repeat(id, 64), openRouterTriagePurpose, openRouterTriageSmokeModel
	a.SecretRef = openRouterSmokeSecretNamespace + a.ID
	return a
}

func TestOpenRouterSmokePurposePolicyBindsModelAndCredentialScope(t *testing.T) {
	now := time.Now().UTC()
	deep := exampleRouterApproval(now)
	triage := routerTriageExample(deep, "b")
	for _, a := range []openRouterSmokeApproval{deep, triage} {
		p, _ := a.Purpose.policy()
		encoded, err := openRouterSmokeBody(a, p)
		var wire struct {
			Model     string
			MaxTokens int64 `json:"max_tokens"`
		}
		if err != nil || json.Unmarshal(encoded, &wire) != nil || wire.Model != a.Model ||
			wire.MaxTokens != p.outputTokens {
			t.Fatal("purpose did not bind its exact model and generation cap")
		}
		if _, ok := a.reserveMicros(now); !ok {
			t.Fatal("valid explicit scope rejected")
		}
	}
	dp, _ := deep.Purpose.policy()
	tp, _ := triage.Purpose.policy()
	if tp.timeout >= dp.timeout || tp.inputTokens >= dp.inputTokens || tp.outputTokens >= dp.outputTokens {
		t.Fatal("triage must be more tightly bounded; profiles are not interchangeable")
	}
	for _, bad := range []func(*openRouterSmokeApproval){
		func(a *openRouterSmokeApproval) { a.Purpose = "" },
		func(a *openRouterSmokeApproval) { a.Purpose = openRouterTriagePurpose },
		func(a *openRouterSmokeApproval) { a.Model = "nvidia/nemotron-3.5-lightning" },
		func(a *openRouterSmokeApproval) { a.CredentialMode = "organization_managed" },
		func(a *openRouterSmokeApproval) { a.BudgetID = a.ID },
	} {
		a := deep
		bad(&a)
		if _, ok := a.reserveMicros(now); ok {
			t.Fatal("unexpected purpose, credential authority or unbound ledger accepted")
		}
	}
}

func TestOpenRouterSmokeReservesWholeKeyCapAcrossPurposeAndHost(t *testing.T) {
	now := time.Now().UTC()
	deep := exampleRouterApproval(now)
	triage := routerTriageExample(deep, "b")
	root, path := exampleRouterTicket(t, deep)
	dir := filepath.Dir(path)
	policy := routerFixtureBudget(now, deep.BudgetID)
	policy.MaxMicros, policy.MaxAttempts = 10_000, 2
	policy.Triage.MaxMicros, policy.Triage.MaxAttempts = 5_000, 1
	policy.Deep.MaxMicros, policy.Deep.MaxAttempts = 10_000, 2
	seedRouterBudget(t, dir, policy)
	stageRouterApproval(t, dir, triage)
	try := func(a openRouterSmokeApproval, status string, sendCount int) {
		t.Helper()
		s := newOpenRouterSmoke()
		s.now = func() time.Time { return now }
		calls, lookups := 0, 0
		s.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			req.Body.Close()
			return nil, errors.New("synthetic exchange outcome unconfirmed")
		})
		got := runOpenRouterSmokeFixture(s, context.Background(), root, a, func(context.Context, string) ([]byte, error) {
			lookups++
			return []byte(syntheticRouterKey), nil
		})
		if got.Disposition != status || calls != sendCount || lookups != sendCount {
			t.Fatalf("wrong disposition or reservation order: %+v, lookups=%d calls=%d", got, lookups, calls)
		}
	}
	try(triage, "indeterminate", 1)
	again := routerTriageExample(deep, "c")
	stageRouterApproval(t, dir, again)
	try(again, "not_sent", 0) // A new ticket may not exceed the triage cap.
	try(deep, "indeterminate", 1)
	deep.ID = strings.Repeat("d", 64)
	deep.SecretRef = openRouterSmokeSecretNamespace + deep.ID
	stageRouterApproval(t, dir, deep)
	try(deep, "not_sent", 0) // Deep still has its own capacity but the host does not.
	saved, err := os.ReadFile(filepath.Join(dir, openRouterBudgetName))
	used, ok := decodeOpenRouterBudget(saved)
	if err != nil || !ok || used.Triage.ReservedMicros != 5_000 || used.Deep.ReservedMicros != 5_000 ||
		used.Triage.ReservedAttempts != 1 || used.Deep.ReservedAttempts != 1 {
		t.Fatal("window did not conservatively persist both reservations")
	}
}

func TestOpenRouterSmokeRejectsMissingInvalidAndInsufficientBudgetBeforeLookup(t *testing.T) {
	for _, mode := range []string{"missing", "wrong_window", "wrong_binding", "malformed", "whole_cap", "sync_failed"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now().UTC()
			a := exampleRouterApproval(now)
			root, path := exampleRouterTicket(t, a)
			dir := filepath.Dir(path)
			policy := routerFixtureBudget(now, a.BudgetID)
			s := newOpenRouterSmoke()
			s.now = func() time.Time { return now }
			switch mode {
			case "wrong_window":
				policy.EndsUnix = now.Add(10 * time.Second).Unix() // The consent expires later.
			case "wrong_binding":
				policy.ID[0]++
			case "whole_cap":
				// This exceeds the quote, but not the dedicated key's maximum.
				policy.Deep.MaxMicros = 1_000
			case "sync_failed":
				s.syncBudget = func(*os.File) error { return errors.New("synthetic budget sync failure") }
			}
			if mode != "missing" {
				seedRouterBudget(t, dir, policy)
			} else if err := os.Remove(filepath.Join(dir, openRouterBudgetName)); err != nil {
				t.Fatal(err)
			}
			if mode == "malformed" {
				bytes := policy.bytes()
				bytes[len(bytes)-1] ^= 1
				if err := os.WriteFile(filepath.Join(dir, openRouterBudgetName), bytes, 0600); err != nil {
					t.Fatal(err)
				}
			}
			s.client.Transport = localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("bad budget reached transport")
				return nil, errors.New("unexpected exchange")
			})
			got := runOpenRouterSmokeFixture(s, context.Background(), root, a, func(context.Context, string) ([]byte, error) {
				t.Fatal("bad budget reached credential resolver")
				return nil, errors.New("unexpected credential read")
			})
			if got.AttemptStarted || got.Disposition != "not_sent" || got.Reason != "budget_unavailable" {
				t.Fatalf("budget didn't fail closed: %+v", got)
			}
		})
	}
}

func TestOpenRouterSmokeHostGateSingleFlightAcrossTickets(t *testing.T) {
	now := time.Now().UTC()
	a := exampleRouterApproval(now)
	root, path := exampleRouterTicket(t, a)
	b := routerTriageExample(a, "b")
	stageRouterApproval(t, filepath.Dir(path), b)
	otherRoot, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer otherRoot.Close()
	s := newOpenRouterSmoke()
	s.now = func() time.Time { return now }
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	s.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		req.Body.Close()
		close(entered)
		<-release
		return nil, errors.New("synthetic unknown outcome")
	})
	done := make(chan OpenRouterPilotReceipt, 1)
	go func() {
		done <- runOpenRouterSmokeFixture(s, context.Background(), root, a, func(context.Context, string) ([]byte, error) {
			return []byte(syntheticRouterKey), nil
		})
	}()
	t.Cleanup(func() {
		<-done // deferred release executes first, so no helper outlives the test.
	})
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first admitted attempt did not reach synthetic transport")
	}
	other := newOpenRouterSmoke()
	other.now = s.now
	other.client.Transport = localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("parallel attempt bypassed host lock")
		return nil, errors.New("unexpected exchange")
	})
	got := runOpenRouterSmokeFixture(other, context.Background(), otherRoot, b, func(context.Context, string) ([]byte, error) {
		t.Fatal("parallel attempt reached resolver")
		return nil, errors.New("unexpected credential read")
	})
	if got.AttemptStarted || got.Reason != "budget_unavailable" {
		t.Fatalf("parallel attempt was not refused on the protected root: %+v", got)
	}
}

func TestOpenRouterSmokeTriageRequiresThePinnedRevisionReceipt(t *testing.T) {
	for _, exact := range []bool{true, false} {
		now := time.Now().UTC()
		a := routerTriageExample(exampleRouterApproval(now), "b")
		root, _ := exampleRouterTicket(t, a)
		s := newOpenRouterSmoke()
		s.now = func() time.Time { return now }
		model := a.Model
		want := "verified_synthetic_reply"
		if !exact {
			model = "nvidia/nemotron-3.5-lightning"
			want = "rejected"
		}
		calls := 0
		s.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			req.Body.Close()
			if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) > 3*time.Second ||
				req.URL.String() != openRouterSmokeEndpoint || req.GetBody != nil {
				t.Error("triage exceeded its own transport boundary")
			}
			body := strings.ReplaceAll(routerFixtureReply(), openRouterSmokeModel, model)
			return localFixtureResponse(http.StatusOK, body), nil
		})
		got := runOpenRouterSmokeFixture(s, context.Background(), root, a, func(context.Context, string) ([]byte, error) {
			return []byte(syntheticRouterKey), nil
		})
		if got.Disposition != want || !got.AttemptStarted || calls != 1 {
			t.Fatalf("wrong triage receipt: %+v (calls=%d)", got, calls)
		}
	}
}
