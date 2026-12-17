//go:build windows || linux || darwin

package aiengine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Preserve the lower-layer regressions without leaving a second public
// admission entry beside the independently reviewed host bridge.
func (p *OpenRouterOperatorPilot) RunSignedSynthetic(ctx context.Context, caller core.OperatorInfo, payload, signature []byte) OpenRouterPilotReceipt {
	return p.runSignedSynthetic(ctx, caller, payload, signature, "", nil)
}

func syntheticOperatorPilot(t *testing.T) (OpenRouterPilotScope, *core.OperatorRegistry, core.OperatorInfo, ed25519.PrivateKey) {
	t.Helper()
	operators, err := core.NewOperatorRegistry(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = operators.Close() })
	actor, token, err := operators.Enroll(core.OperatorSpec{ID: "fixture-owner", Role: "administrator"})
	if err != nil {
		t.Fatal(err)
	}
	if authenticated, ok := operators.Authenticate(token); !ok || authenticated.CredentialID != actor.CredentialID {
		t.Fatal("fixture operator auth unavailable")
	}
	return OpenRouterPilotScope{
		TenantID: strings.Repeat("1", 64), InstanceID: strings.Repeat("2", 64),
		PolicyRevision: strings.Repeat("3", 64), Plan: "pro",
	}, operators, actor, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
}

func signSyntheticPilot(t *testing.T, signer ed25519.PrivateKey, grant openRouterPilotGrant) ([]byte, []byte) {
	t.Helper()
	payload, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(nil, payload, &ed25519.Options{Context: openRouterPilotIntent})
	if err != nil {
		t.Fatal(err)
	}
	return payload, sig
}

func TestOpenRouterOperatorPilotRequiresOptInApprovalAndExactScope(t *testing.T) {
	now := time.Now().UTC()
	a := exampleRouterApproval(now)
	root, path := exampleRouterTicket(t, a)
	scope, operators, actor, signer := syntheticOperatorPilot(t)
	pub := signer.Public().(ed25519.PublicKey)

	otherPlan := scope
	otherPlan.Plan = "enterprise"
	count, sends := 0, 0
	resolve := func(_ context.Context, ref OpenRouterPilotKeyReference) ([]byte, error) {
		count++
		if ref.Scope != scope || ref.Purpose != "deep_analysis" || ref.Reference != a.SecretRef {
			t.Error("resolver escaped signed scope")
		}
		return []byte(syntheticRouterKey), nil
	}
	if NewOpenRouterOperatorPilot(false, scope, pub, root, operators, resolve) != nil ||
		NewOpenRouterOperatorPilot(true, scope, pub, root, operators, nil) != nil {
		t.Fatal("disabled or missing protected integration must not create a pilot")
	}
	if NewOpenRouterOperatorPilot(true, otherPlan, pub, root, operators, resolve) != nil {
		t.Fatal("unavailable managed plan must not silently use operator BYOK")
	}
	p := NewOpenRouterOperatorPilot(true, scope, pub, root, operators, resolve)
	if p == nil {
		t.Fatal("valid private fixture could not be constructed")
	}
	p.exchange.now = func() time.Time { return now }
	p.exchange.client.Transport = localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		sends++
		req.Body.Close()
		return localFixtureResponse(http.StatusOK, routerFixtureReply()), nil
	})
	grant := openRouterPilotGrant{Version: 1, Scope: scope, OperatorID: actor.ID, CredentialID: actor.CredentialID, Approval: a}
	for _, tweak := range []func(*openRouterPilotGrant){
		func(g *openRouterPilotGrant) { g.Version++ },
		func(g *openRouterPilotGrant) { g.Scope.TenantID = strings.Repeat("f", 64) },
		func(g *openRouterPilotGrant) { g.Scope.InstanceID = strings.Repeat("f", 64) },
		func(g *openRouterPilotGrant) { g.Scope.PolicyRevision = strings.Repeat("f", 64) },
		func(g *openRouterPilotGrant) { g.Scope.Plan = "community" },
		func(g *openRouterPilotGrant) { g.OperatorID = "not-the-owner" },
		func(g *openRouterPilotGrant) { g.CredentialID = "rotated-credential" },
		func(g *openRouterPilotGrant) { g.Approval.SyntheticConsent = false },
	} {
		copy := grant
		tweak(&copy)
		body, sig := signSyntheticPilot(t, signer, copy)
		if got := p.RunSignedSynthetic(context.Background(), actor, body, sig); got.AttemptStarted || got.Disposition != "not_sent" {
			t.Fatal("signed approval crossed its fixed actor, host, purpose or plan scope")
		}
	}
	wrongSigner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	badBody, badSig := signSyntheticPilot(t, wrongSigner, grant)
	if p.RunSignedSynthetic(context.Background(), actor, badBody, badSig).AttemptStarted {
		t.Fatal("unexpected issuer reached transport")
	}
	// Valid signature alone isn't enough for even an ambiguous JSON envelope.
	badBody = append([]byte{' '}, badBody...)
	badSig, _ = signer.Sign(nil, badBody, &ed25519.Options{Context: openRouterPilotIntent})
	if p.RunSignedSynthetic(context.Background(), actor, badBody, badSig).AttemptStarted {
		t.Fatal("non-canonical signed grant was accepted")
	}
	unchanged, _ := os.ReadFile(path)
	if !bytes.Equal(unchanged, openRouterTicketBytes(a)) || count != 0 || sends != 0 {
		t.Fatal("denied grant interacted with ticket, key or network")
	}
	body, sig := signSyntheticPilot(t, signer, grant)
	got := p.RunSignedSynthetic(context.Background(), actor, body, sig)
	if got.Disposition != "verified_synthetic_reply" || count != 1 || sends != 1 {
		t.Fatalf("exact scoped approval did not admit one real transport path: %+v", got)
	}
	if p.RunSignedSynthetic(context.Background(), actor, body, sig).AttemptStarted || count != 1 || sends != 1 {
		t.Fatal("same signed grant rearmed a spent ticket")
	}
}

func TestOpenRouterOperatorPilotRechecksActiveAuthorityAtKeyAndSend(t *testing.T) {
	for _, phase := range []string{"budget_flush", "resolver"} {
		t.Run(phase, func(t *testing.T) {
			now := time.Now().UTC()
			a := exampleRouterApproval(now)
			root, _ := exampleRouterTicket(t, a)
			scope, operators, actor, signer := syntheticOperatorPilot(t)
			rotate := func() {
				_, _, err := operators.Rotate(actor.ID, now.Add(time.Hour), actor)
				if err != nil {
					t.Fatal(err)
				}
			}
			lookups := 0
			p := NewOpenRouterOperatorPilot(true, scope, signer.Public().(ed25519.PublicKey), root, operators,
				func(context.Context, OpenRouterPilotKeyReference) ([]byte, error) {
					lookups++
					if phase == "resolver" {
						rotate()
					}
					return []byte(syntheticRouterKey), nil
				},
			)
			if p == nil {
				t.Fatal("valid private fixture could not be constructed")
			}
			p.exchange.now = func() time.Time { return now }
			p.exchange.syncBudget = func(f *os.File) error {
				err := f.Sync()
				if phase == "budget_flush" {
					rotate()
				}
				return err
			}
			p.exchange.client.Transport = localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
				t.Fatal("stale credential authority reached the transport")
				return nil, errors.New("unexpected network attempt")
			})
			g := openRouterPilotGrant{Version: 1, Scope: scope, OperatorID: actor.ID, CredentialID: actor.CredentialID, Approval: a}
			body, sig := signSyntheticPilot(t, signer, g)
			got := p.RunSignedSynthetic(context.Background(), actor, body, sig)
			if got.AttemptStarted || got.Reason != "operator_authority_unavailable" ||
				(phase == "budget_flush" && lookups != 0) || (phase == "resolver" && lookups != 1) {
				t.Fatalf("authority was not rechecked after %s: %+v, lookups=%d", phase, got, lookups)
			}
		})
	}
}

func TestOpenRouterOperatorPilotRequiresCurrentRegistryRoleNotCallerClaim(t *testing.T) {
	now := time.Now().UTC()
	a := exampleRouterApproval(now)
	root, path := exampleRouterTicket(t, a)
	scope, operators, owner, signer := syntheticOperatorPilot(t)
	viewer, _, err := operators.Enroll(core.OperatorSpec{ID: "fixture-viewer", Role: "viewer"}, owner)
	if err != nil {
		t.Fatal(err)
	}
	viewer.Role = "administrator" // A caller snapshot must not supply permission.
	p := NewOpenRouterOperatorPilot(true, scope, signer.Public().(ed25519.PublicKey), root, operators,
		func(context.Context, OpenRouterPilotKeyReference) ([]byte, error) {
			t.Fatal("viewer reached credential resolver")
			return nil, errors.New("unexpected lookup")
		},
	)
	if p == nil {
		t.Fatal("valid private fixture could not be constructed")
	}
	p.exchange.now = func() time.Time { return now }
	p.exchange.client.Transport = localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("viewer reached transport")
		return nil, errors.New("unexpected network attempt")
	})
	g := openRouterPilotGrant{Version: 1, Scope: scope, OperatorID: viewer.ID, CredentialID: viewer.CredentialID, Approval: a}
	body, sig := signSyntheticPilot(t, signer, g)
	got := p.RunSignedSynthetic(context.Background(), viewer, body, sig)
	unchanged, _ := os.ReadFile(path)
	if got.AttemptStarted || got.Reason != "operator_authority_unavailable" || !bytes.Equal(unchanged, openRouterTicketBytes(a)) {
		t.Fatal("viewer approval touched one-use state")
	}
}

func TestOpenRouterOperatorPilotRetiresOnlyTheCurrentPolicyRevision(t *testing.T) {
	now := time.Now().UTC()
	a := exampleRouterApproval(now)
	root, _ := exampleRouterTicket(t, a)
	scope, operators, actor, signer := syntheticOperatorPilot(t)
	lookups := 0
	p := NewOpenRouterOperatorPilot(true, scope, signer.Public().(ed25519.PublicKey), root, operators,
		func(context.Context, OpenRouterPilotKeyReference) ([]byte, error) {
			lookups++
			return []byte(syntheticRouterKey), nil
		},
	)
	if p == nil {
		t.Fatal("valid private fixture could not be constructed")
	}
	p.exchange.now = func() time.Time { return now }
	p.exchange.syncBudget = func(f *os.File) error {
		err := f.Sync()
		p.Retire()
		return err
	}
	p.exchange.client.Transport = localRoundTripperFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("retired policy revision reached transport")
		return nil, errors.New("unexpected exchange")
	})
	g := openRouterPilotGrant{Version: 1, Scope: scope, OperatorID: actor.ID, CredentialID: actor.CredentialID, Approval: a}
	body, sig := signSyntheticPilot(t, signer, g)
	first := p.RunSignedSynthetic(context.Background(), actor, body, sig)
	again := p.RunSignedSynthetic(context.Background(), actor, body, sig)
	if first.AttemptStarted || again.AttemptStarted || first.Disposition != "not_sent" ||
		again.Reason != "signed_approval_unavailable" || lookups != 0 {
		t.Fatal("retired private scope permitted a key read or exchange")
	}
}
