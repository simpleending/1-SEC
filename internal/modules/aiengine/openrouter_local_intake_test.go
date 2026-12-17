//go:build windows || linux || darwin

package aiengine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// The prior lower-layer intake remains testable in isolation. No public
// method bypasses the independent review when building the product.
func (p *OpenRouterOperatorPilot) RunLocalApproval(ctx context.Context, token, approvalID string) OpenRouterPilotReceipt {
	return p.runLocalApproval(ctx, token, approvalID, nil)
}

func stageLocalApproval(t *testing.T, dir, id string, frame []byte) {
	t.Helper()
	name := filepath.Join(dir, id+".grant")
	if err := os.WriteFile(name, frame, 0600); err != nil {
		t.Fatal(err)
	}
	if err := core.RestrictPrivatePath(name, false); err != nil {
		t.Fatal(err)
	}
}

type localApprovalFixture struct {
	p       *OpenRouterOperatorPilot
	now     time.Time
	rootDir string
	ops     *core.OperatorRegistry
	actor   core.OperatorInfo
	token   string
	sign    ed25519.PrivateKey
	grant   openRouterPilotGrant
	lookups int
	sends   int
}

func newLocalApprovalFixture(t *testing.T) *localApprovalFixture {
	t.Helper()
	now := time.Now().UTC()
	a := exampleRouterApproval(now)
	root, path := exampleRouterTicket(t, a)
	scope, operators, actor, signer := syntheticOperatorPilot(t)
	actor, token, err := operators.Rotate(actor.ID, now.Add(time.Hour), actor)
	if err != nil {
		t.Fatal(err)
	}
	f := &localApprovalFixture{
		now: now, rootDir: filepath.Dir(path), ops: operators, actor: actor, token: token, sign: signer,
		grant: openRouterPilotGrant{Version: 1, Scope: scope, OperatorID: actor.ID, CredentialID: actor.CredentialID, Approval: a},
	}
	f.p = NewOpenRouterOperatorPilot(true, scope, signer.Public().(ed25519.PublicKey), root, operators,
		func(ctx context.Context, ref OpenRouterPilotKeyReference) ([]byte, error) {
			f.lookups++
			if ref.Scope != scope || ref.Purpose != "deep_analysis" || ref.Reference != a.SecretRef || ctx.Err() != nil {
				t.Error("local assembly did not retain the approved reference or deadline")
				return nil, errors.New("fixture lookup rejected")
			}
			return []byte(syntheticRouterKey), nil
		},
	)
	if f.p == nil {
		t.Fatal("local pilot could not be constructed")
	}
	t.Cleanup(f.p.Retire)
	f.p.exchange.now = func() time.Time { return now }
	f.p.exchange.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		f.sends++
		defer req.Body.Close()
		body, err := io.ReadAll(req.Body)
		if err != nil || !bytes.Contains(body, []byte(openRouterSmokePrompt)) ||
			bytes.Contains(body, []byte(f.token)) || bytes.Contains(body, []byte(actor.ID)) ||
			bytes.Contains(body, []byte(a.ID)) || bytes.Contains(body, []byte(a.SecretRef)) ||
			req.URL.String() != openRouterSmokeEndpoint || req.Header.Get("Authorization") != "Bearer "+syntheticRouterKey {
			t.Error("local assembly changed the approved, fictional outbound request")
		}
		return localFixtureResponse(http.StatusOK, routerFixtureReply()), nil
	})
	return f
}

func (f *localApprovalFixture) frame(t *testing.T, grant openRouterPilotGrant) []byte {
	t.Helper()
	payload, sig := signSyntheticPilot(t, f.sign, grant)
	frame := append([]byte("1SEC-OPENROUTER-GRANT-V1\n"), sig...)
	return append(frame, payload...)
}

func (f *localApprovalFixture) state(t *testing.T) (ticket, budget []byte) {
	t.Helper()
	var err error
	ticket, err = os.ReadFile(filepath.Join(f.rootDir, f.grant.Approval.ID+".ticket"))
	if err != nil {
		t.Fatal(err)
	}
	budget, err = os.ReadFile(filepath.Join(f.rootDir, openRouterBudgetName))
	if err != nil {
		t.Fatal(err)
	}
	return ticket, budget
}

func TestOpenRouterLocalApprovalOneNamedOperatorAndOneDurableDispatch(t *testing.T) {
	f := newLocalApprovalFixture(t)
	id := f.grant.Approval.ID
	frame := f.frame(t, f.grant)
	stageLocalApproval(t, f.rootDir, id, frame)
	oldTicket, oldBudget := f.state(t)

	got := f.p.RunLocalApproval(context.Background(), f.token, id)
	if got != (OpenRouterPilotReceipt{true, "verified_synthetic_reply", "contract_matched"}) ||
		f.lookups != 1 || f.sends != 1 {
		t.Fatalf("local operator entry did not complete one guarded exchange: %+v", got)
	}
	ticket, budget := f.state(t)
	approval, err := os.ReadFile(filepath.Join(f.rootDir, id+".grant"))
	if err != nil || !bytes.Equal(approval, frame) || bytes.Equal(ticket, oldTicket) ||
		ticket[len(ticket)-1] != openRouterTicketSpent || bytes.Equal(budget, oldBudget) {
		t.Fatal("approval envelope was modified or durable accounting did not advance")
	}
	receivedBudget, ok := decodeOpenRouterBudget(budget)
	if !ok || receivedBudget.Deep.ReservedAttempts != 1 ||
		receivedBudget.Deep.ReservedMicros != f.grant.Approval.KeyCapMicros || receivedBudget.Triage.ReservedAttempts != 0 {
		t.Fatal("the selected purpose and host budget did not retain the full reservation")
	}
	replay := f.p.RunLocalApproval(context.Background(), f.token, id)
	if replay.AttemptStarted || replay.Reason != "approval_unavailable" || f.lookups != 1 || f.sends != 1 {
		t.Fatal("a second local request rearmed its grant")
	}
	encoded, err := json.Marshal(got)
	if err != nil || string(encoded) != `{"attempt_started":true,"disposition":"verified_synthetic_reply","reason":"contract_matched"}` {
		t.Fatal("local result exposed more than its fixed receipt")
	}
}

func TestOpenRouterLocalApprovalRefusesBeforeLookupOrStateChange(t *testing.T) {
	f := newLocalApprovalFixture(t)
	id := f.grant.Approval.ID
	stageLocalApproval(t, f.rootDir, id, f.frame(t, f.grant))
	oldTicket, oldBudget := f.state(t)
	_, viewerToken, err := f.ops.Enroll(core.OperatorSpec{ID: "fixture-viewer", Role: "viewer"}, f.actor)
	if err != nil {
		t.Fatal(err)
	}
	alias := strings.Repeat("b", 64)
	stageLocalApproval(t, f.rootDir, alias, f.frame(t, f.grant)) // An authentic signature for the wrong requested ID.
	oversize := strings.Repeat("c", 64)
	stageLocalApproval(t, f.rootDir, oversize, bytes.Repeat([]byte{1}, 1<<13))
	malformed := strings.Repeat("d", 64)
	stageLocalApproval(t, f.rootDir, malformed, []byte("incomplete"))
	missing := strings.Repeat("f", 64)
	dirEntry := strings.Repeat("9", 64)
	miscDir := filepath.Join(f.rootDir, dirEntry+".grant")
	if err := os.Mkdir(miscDir, 0700); err != nil {
		t.Fatal(err)
	}
	disabled := NewOpenRouterOperatorPilot(false, f.grant.Scope, f.sign.Public().(ed25519.PublicKey), f.p.root, f.ops, f.p.resolve)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for _, test := range []struct {
		name, token, id string
		p               *OpenRouterOperatorPilot
		ctx             context.Context
	}{
		{"disabled", f.token, id, disabled, context.Background()},
		{"cancelled", f.token, id, f.p, ctx},
		{"invalid operator", "not-a-token", id, f.p, context.Background()},
		{"viewer", viewerToken, id, f.p, context.Background()},
		{"invalid reference", f.token, "../bad", f.p, context.Background()},
		{"signed but different approval", f.token, alias, f.p, context.Background()},
		{"oversize", f.token, oversize, f.p, context.Background()},
		{"malformed", f.token, malformed, f.p, context.Background()},
		{"missing", f.token, missing, f.p, context.Background()},
		{"directory leaf", f.token, dirEntry, f.p, context.Background()},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := test.p.RunLocalApproval(test.ctx, test.token, test.id)
			if got.AttemptStarted || got.Disposition != "not_sent" ||
				f.lookups != 0 || f.sends != 0 {
				t.Fatalf("refused local intake reached the request boundary: %+v", got)
			}
			ticket, budget := f.state(t)
			if !bytes.Equal(ticket, oldTicket) || !bytes.Equal(budget, oldBudget) {
				t.Fatal("refused local intake changed one-use or spend state")
			}
		})
	}
	valid := f.frame(t, f.grant)
	forged := bytes.Clone(valid)
	forged[len(openRouterLocalGrantHeader)] ^= 1
	stageLocalApproval(t, f.rootDir, id, forged)
	if got := f.p.RunLocalApproval(context.Background(), f.token, id); got.Reason != "signed_approval_unavailable" ||
		got.AttemptStarted || f.lookups != 0 || f.sends != 0 {
		t.Fatal("a changed signature for the exact live approval reached the fixture")
	}
	stageLocalApproval(t, f.rootDir, id, valid)
	if _, _, err := f.ops.Rotate(f.actor.ID, f.now.Add(time.Hour), f.actor); err != nil {
		t.Fatal(err)
	}
	if got := f.p.RunLocalApproval(context.Background(), f.token, id); got.Reason != "operator_authority_unavailable" ||
		got.AttemptStarted || f.lookups != 0 || f.sends != 0 {
		t.Fatal("a stale named local credential reached the fixture")
	}
	ticket, budget := f.state(t)
	if !bytes.Equal(ticket, oldTicket) || !bytes.Equal(budget, oldBudget) {
		t.Fatal("stale local authority touched one-use or spend state")
	}
}
