package aiengine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"sync"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	openRouterPilotIntent   = "1sec.openrouter.synthetic.v1"
	openRouterPilotGrantMax = 4096
)

// OpenRouterPilotScope is the verified local installation's immutable
// enrollment, not a client-supplied tier, tenant or policy selection.
type OpenRouterPilotScope struct {
	TenantID       string `json:"tenant_id"`
	InstanceID     string `json:"instance_id"`
	PolicyRevision string `json:"policy_revision"`
	Plan           string `json:"plan"`
}

func (s OpenRouterPilotScope) valid() bool {
	return openRouterTicketID.MatchString(s.TenantID) && openRouterTicketID.MatchString(s.InstanceID) &&
		openRouterTicketID.MatchString(s.PolicyRevision) && (s.Plan == "community" || s.Plan == "pro")
}

type openRouterPilotGrant struct {
	Version      int                     `json:"v"`
	Scope        OpenRouterPilotScope    `json:"scope"`
	OperatorID   string                  `json:"operator_id"`
	CredentialID string                  `json:"credential_id"`
	Approval     openRouterSmokeApproval `json:"approval"`
}

// OpenRouterPilotKeyReference is only passed within the host to its protected
// key resolver. It is not dashboard or CLI output, and contains no key value.
type OpenRouterPilotKeyReference struct {
	Scope       OpenRouterPilotScope
	Purpose     string
	Reference   string
	KeyRevision string // the trusted hosted bridge requires an exact provider epoch
}

// OpenRouterOperatorPilot connects the same protected installation, named
// operator registry, issuer trust, review state, and OS-backed resolver. No
// existing command, API, agent or background worker constructs this pilot.
type OpenRouterOperatorPilot struct {
	scope     OpenRouterPilotScope
	issuer    ed25519.PublicKey
	root      *os.Root
	operators *core.OperatorRegistry
	resolve   func(context.Context, OpenRouterPilotKeyReference) ([]byte, error)
	exchange  *openRouterSmoke
	lifetime  context.Context
	retire    context.CancelFunc
	fence     *sync.RWMutex
}

// NewOpenRouterOperatorPilot requires an explicitly opted-in trusted host.
// issuer, root and resolve must come from that host's independently verified
// protected setup. Never derive them from a signed-grant submission or a
// web/CLI request, and never wire resolve to an environment or chat key.
func NewOpenRouterOperatorPilot(enabled bool, scope OpenRouterPilotScope, issuer ed25519.PublicKey,
	root *os.Root, operators *core.OperatorRegistry, resolve func(context.Context, OpenRouterPilotKeyReference) ([]byte, error)) *OpenRouterOperatorPilot {
	if !enabled || !scope.valid() || len(issuer) != ed25519.PublicKeySize || root == nil || operators == nil || resolve == nil {
		return nil
	}
	lifetime, retire := context.WithCancel(context.Background())
	return &OpenRouterOperatorPilot{scope: scope, issuer: bytes.Clone(issuer), root: root, operators: operators, resolve: resolve,
		exchange: newOpenRouterSmoke(), lifetime: lifetime, retire: retire, fence: new(sync.RWMutex)}
}

// Retire invalidates this configuration revision; the former object cannot
// be re-enabled. Cancellation cannot recall a request that already left.
func (p *OpenRouterOperatorPilot) Retire() {
	if p != nil && p.fence != nil && p.retire != nil {
		p.fence.Lock()
		defer p.fence.Unlock()
		p.retire()
	}
}

func (p *OpenRouterOperatorPilot) runSignedSynthetic(ctx context.Context, caller core.OperatorInfo, payload, signature []byte, expectedApproval string, review *openRouterRouteReview) OpenRouterPilotReceipt {
	refused := OpenRouterPilotReceipt{Disposition: "not_sent", Reason: "signed_approval_unavailable"}
	if p == nil || p.lifetime == nil || p.lifetime.Err() != nil || ctx == nil || ctx.Err() != nil ||
		len(payload) == 0 || len(payload) > openRouterPilotGrantMax || len(signature) != ed25519.SignatureSize {
		return refused
	}
	// Verify and decode the same bounded, privately owned bytes.
	payload, signature = bytes.Clone(payload), bytes.Clone(signature)
	var grant openRouterPilotGrant
	if ed25519.VerifyWithOptions(p.issuer, payload, signature, &ed25519.Options{Context: openRouterPilotIntent}) != nil ||
		json.Unmarshal(payload, &grant) != nil || grant.Version != 1 || grant.Scope != p.scope ||
		grant.OperatorID != caller.ID || grant.CredentialID != caller.CredentialID ||
		(expectedApproval != "" && grant.Approval.ID != expectedApproval) {
		return refused
	}
	// The signer and verifier agree on one versioned byte representation.
	// This excludes unknown keys, duplicate/case aliases and trailing data.
	canonical, err := json.Marshal(grant)
	if err != nil || !bytes.Equal(payload, canonical) || (review != nil && !review.matches(grant, canonical)) {
		return refused
	}
	runtime, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(p.lifetime, cancel)
	defer cancel()
	defer stop()
	ref := OpenRouterPilotKeyReference{Scope: p.scope, Purpose: string(grant.Approval.Purpose), Reference: grant.Approval.SecretRef}
	if review != nil {
		ref.KeyRevision = review.keyRevision
		stopReview := context.AfterFunc(review.lifetime, cancel)
		defer stopReview()
	}
	fence := func(ctx context.Context, mark func() bool) bool {
		return p.withCutoff(ctx, caller, ref, review, mark)
	}
	return p.exchange.run(runtime, p.root, grant.Approval, func(ctx context.Context, requested string) ([]byte, error) {
		if requested != ref.Reference || ctx.Err() != nil {
			return nil, core.ErrOperatorPermission
		}
		// A real protected resolver must bind ref.KeyRevision while
		// reading; the epoch check is not a replacement for that rule.
		return p.resolve(ctx, ref)
	}, fence)
}

// The explicit mark is the local ordering point against both policy retirement
// and named registry revocation. No secret, file flush or transport I/O runs
// while these locks are held. A review guard only checks the current host epoch.
func (p *OpenRouterOperatorPilot) withCutoff(ctx context.Context, actor core.OperatorInfo, ref OpenRouterPilotKeyReference,
	review *openRouterRouteReview, mark func() bool) bool {
	if p.fence == nil || ctx.Err() != nil {
		return false
	}
	p.fence.RLock()
	defer p.fence.RUnlock()
	return p.operators.WithPermission(actor, core.PermissionOperators, func(core.OperatorInfo) error {
		checked := func() bool {
			return ctx.Err() == nil && p.lifetime.Err() == nil && (review == nil || review.ready()) && mark()
		}
		if review == nil {
			if checked() {
				return nil
			}
		} else {
			marked := false
			if review.ready() && review.withCurrent(ctx, ref, func() bool {
				marked = checked()
				return marked
			}) && marked {
				return nil
			}
		}
		return core.ErrOperatorPermission
	}) == nil
}
