package aiengine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"sync/atomic"
	"time"
)

const (
	directProviderApprovalContext          = "1sec.direct-provider.synthetic.v1"
	directProviderOpenAIRoute              = "openai.direct.luna-synthetic.v1"
	directProviderAnthropicApprovalContext = "1sec.direct-anthropic.synthetic.v1"
	directProviderAnthropicRoute           = "anthropic.direct.haiku-5-5-synthetic.v1"
	directProviderGeminiApprovalContext    = "1sec.direct-gemini.synthetic.v1"
	directProviderDeepSeekApprovalContext  = "1sec.direct-deepseek.synthetic.v1"
	directProviderGrantLimit               = 4096
	directProviderLifetimeSeconds          = 15 * 60
	directProviderMaxMicros                = 20_000

	// Baseline at reviewed standard text rates; not an independent cap.
	directProviderOpenAIFloor = (openAISyntheticInput*100_000+999_999)/1_000_000 +
		(openAISyntheticOutput*500_000+999_999)/1_000_000
	directProviderAnthropicFloor = (anthropicSyntheticInput*100_000+999_999)/1_000_000 +
		(anthropicSyntheticOutput*500_000+999_999)/1_000_000
	directProviderGeminiFloor = (geminiDirectInput*1_500_000+999_999)/1_000_000 +
		(geminiDirectOutput*7_500_000+999_999)/1_000_000
	// Peak cache-miss pricing, never assuming a cache hit or off-peak quota.
	directProviderDeepSeekFloor = (deepSeekDirectInput*300_000 + deepSeekDirectOutput*1_200_000 + 999_999) / 1_000_000
)

var directProviderName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

type directProviderOperator struct {
	TenantID       string `json:"tenant_id"`
	InstanceID     string `json:"instance_id"`
	ID             string `json:"operator_id"`
	AuthorityEpoch string `json:"authority_epoch"`
}

type directProviderScope struct {
	Operator           directProviderOperator `json:"operator"`
	PolicyEpoch        string                 `json:"policy_epoch"`
	Plan               string                 `json:"plan"`
	Provider           string                 `json:"provider"`
	Purpose            string                 `json:"purpose"`
	SlotRef            string                 `json:"slot_ref"`
	SlotRevision       string                 `json:"slot_revision"`
	PaidProjectRef     string                 `json:"paid_project_ref,omitempty"`
	RetentionReviewRef string                 `json:"retention_review_ref,omitempty"`
}

// Pin is supplied separately by the trusted host. A signed submission cannot
// choose the slot, widen the license, route, action or reopen held budget.
type directProviderPin struct {
	Scope                    directProviderScope `json:"scope"`
	RouteID                  string              `json:"route_id"`
	GrantID                  string              `json:"grant_id"`
	BudgetID                 string              `json:"budget_id"`
	ReservationMicros        int64               `json:"reservation_micros"`
	AuthorizedMicros         int64               `json:"authorized_micros"`
	IndependentBoundReviewed bool                `json:"independent_bound_reviewed"`
	RetentionReviewed        bool                `json:"retention_reviewed"`
	PaidProjectReviewed      bool                `json:"paid_project_reviewed,omitempty"`
	ReviewedRequestMicros    int64               `json:"reviewed_request_micros,omitempty"`
}

type directProviderApproval struct {
	Version             int               `json:"v"`
	Pin                 directProviderPin `json:"pin"`
	SyntheticConsent    bool              `json:"synthetic_consent"`
	AliasOnlyConsent    bool              `json:"alias_only_consent,omitempty"`
	RetainedDataConsent bool              `json:"retained_data_consent,omitempty"`
	IssuedUnix          int64             `json:"issued_unix"`
	ExpiresUnix         int64             `json:"expires_unix"`
}

type directProviderReceipt struct {
	AttemptStarted bool   `json:"attempt_started"`
	Disposition    string `json:"disposition"`
	Reason         string `json:"reason"`
}

// No default implementation. A trusted local host must supply all capabilities:
//
//   - withCurrent checks current policy, named operator authorization/epoch,
//     plan, reviewed retention, enrolled project (where required), and exact
//     present credential revision under one short fence. It
//     invokes mark synchronously under that fence, without network or disk
//     I/O in mark, and releases the fence before returning.
//   - consume durably claims an existing one-use grant matching the exact pin
//     and canonical approval hash, and reserves the entire independent bound
//     against the scoped route and host budget before returning success. It
//     must fail closed on missing, contested or unknown state; never refund.
//   - resolve rechecks the same scope with its protected local broker before
//     reading the exact key; it transfers owned bytes, never an env fallback.
//   - sendOnce synchronously sends the exact prepared request without proxy,
//     redirect, retry, fallback or retained request data, honoring its context.
type directProviderHost struct {
	withCurrent func(context.Context, directProviderScope, func() bool) bool
	consume     func(context.Context, directProviderPin, [sha256.Size]byte) bool
	resolve     func(context.Context, directProviderScope) ([]byte, error)
	sendOnce    func(*http.Request) (*http.Response, error)
}

// The selector is closed: the signed intent, protected key format, reserve
// floor and wire protocol are chosen together, never from submitted values.
type directProviderWire struct {
	id, signingContext string
	credentialHeader   string
	floor              int64
	timeout            time.Duration
	aliasOnly          bool
	acceptKey          func([]byte) bool
	prepare            func(context.Context, directProviderApproval, []byte) (*http.Request, error)
	accept             func(context.Context, *http.Response) bool
}

func selectDirectProviderWire(provider string) (directProviderWire, bool) {
	switch provider {
	case "openai":
		return directProviderWire{
			id: directProviderOpenAIRoute, signingContext: directProviderApprovalContext, credentialHeader: "Authorization",
			floor: directProviderOpenAIFloor, timeout: openAISyntheticDeadline, acceptKey: openAISyntheticHeaderValue.Match,
			prepare: directProviderWireOnly(prepareOpenAISyntheticRequest), accept: acceptOpenAISyntheticReply,
		}, true
	case "anthropic":
		return directProviderWire{
			id: directProviderAnthropicRoute, signingContext: directProviderAnthropicApprovalContext, credentialHeader: "Authorization",
			floor: directProviderAnthropicFloor, timeout: anthropicSyntheticDeadline, acceptKey: anthropicSyntheticHeaderValue.Match,
			prepare: directProviderWireOnly(prepareAnthropicSyntheticRequest), accept: acceptAnthropicSyntheticReply,
		}, true
	case geminiDirectProvider:
		return directProviderWire{
			id: geminiDirectIntent, signingContext: directProviderGeminiApprovalContext, credentialHeader: geminiDirectKeyHeader,
			floor: directProviderGeminiFloor, timeout: geminiDirectDeadline, acceptKey: validGeminiDirectKey,
			prepare: prepareReservedGeminiDirect, accept: acceptGeminiDirectSyntheticReply,
		}, true
	case deepSeekDirectProvider:
		return directProviderWire{
			id: deepSeekDirectIntent, signingContext: directProviderDeepSeekApprovalContext, credentialHeader: "Authorization",
			floor: directProviderDeepSeekFloor, timeout: deepSeekDirectDeadline, aliasOnly: true, acceptKey: validDeepSeekDirectKey,
			prepare: prepareReservedDeepSeekDirect, accept: matchDeepSeekDirectAlias,
		}, true
	default:
		return directProviderWire{}, false
	}
}

// Older private direct codecs do not need Gemini's paid-project metadata.
func directProviderWireOnly(prepare func(context.Context, []byte) (*http.Request, error)) func(context.Context, directProviderApproval, []byte) (*http.Request, error) {
	return func(ctx context.Context, _ directProviderApproval, key []byte) (*http.Request, error) {
		return prepare(ctx, key)
	}
}

func validDirectProviderReview(p directProviderPin, floor int64) bool {
	fullBudget := p.ReviewedRequestMicros >= floor && p.ReviewedRequestMicros <= p.ReservationMicros &&
		p.ReservationMicros == p.AuthorizedMicros
	switch p.Scope.Provider {
	case geminiDirectProvider:
		return p.Scope.RetentionReviewRef == "" && p.PaidProjectReviewed &&
			directProviderHex(p.Scope.PaidProjectRef, 64) && fullBudget
	case deepSeekDirectProvider:
		return p.Scope.PaidProjectRef == "" && !p.PaidProjectReviewed &&
			directProviderHex(p.Scope.RetentionReviewRef, 64) && fullBudget
	default:
		return p.Scope.RetentionReviewRef == "" && p.Scope.PaidProjectRef == "" &&
			!p.PaidProjectReviewed && p.ReviewedRequestMicros == 0
	}
}

func (a directProviderApproval) manualConsent() bool {
	if !a.SyntheticConsent {
		return false
	}
	if a.Pin.Scope.Provider == deepSeekDirectProvider {
		return a.AliasOnlyConsent && a.RetainedDataConsent
	}
	return !a.AliasOnlyConsent && !a.RetainedDataConsent
}

func closedDirectProviderObject(data []byte, fields ...string) map[string]json.RawMessage {
	m := exactLocalObject(data, fields...)
	for name := range m {
		if !slices.Contains(fields, name) {
			return nil
		}
	}
	return m
}

func emptyDirectProviderJSON(raw json.RawMessage, want string) bool {
	if localFieldEmpty(raw, "") {
		return true
	}
	var compact bytes.Buffer
	return json.Compact(&compact, raw) == nil && compact.String() == want
}

type directProviderRoute struct {
	wire   directProviderWire
	pin    directProviderPin
	issuer ed25519.PublicKey
	host   directProviderHost
	now    func() time.Time
	used   *atomic.Bool // Value copies share the local one-use claim.
}

// This private seam is not registered in any command, API or engine worker.
func newDirectProviderRoute(enabled bool, pin directProviderPin, issuer ed25519.PublicKey, host directProviderHost) *directProviderRoute {
	s, op := pin.Scope, pin.Scope.Operator
	wire, available := selectDirectProviderWire(s.Provider)
	if !enabled || !available || len(issuer) != ed25519.PublicKeySize || !directProviderName.MatchString(op.TenantID) ||
		!directProviderName.MatchString(op.InstanceID) || !directProviderName.MatchString(op.ID) ||
		!directProviderHex(op.AuthorityEpoch, 32) || !directProviderHex(s.PolicyEpoch, 32) ||
		!directProviderHex(s.SlotRef, 64) || !directProviderHex(s.SlotRevision, 32) ||
		(s.Plan != "community" && s.Plan != "pro") || s.Purpose != "triage" ||
		pin.RouteID != wire.id || !directProviderHex(pin.GrantID, 64) ||
		!directProviderHex(pin.BudgetID, 64) || pin.GrantID == pin.BudgetID ||
		!pin.IndependentBoundReviewed || !pin.RetentionReviewed || pin.ReservationMicros < wire.floor ||
		pin.ReservationMicros > pin.AuthorizedMicros || pin.AuthorizedMicros > directProviderMaxMicros || !validDirectProviderReview(pin, wire.floor) ||
		host.withCurrent == nil || host.consume == nil || host.resolve == nil || host.sendOnce == nil {
		return nil
	}
	return &directProviderRoute{wire: wire, pin: pin, issuer: bytes.Clone(issuer), host: host, now: time.Now, used: new(atomic.Bool)}
}

func directProviderHex(v string, width int) bool {
	if len(v) != width {
		return false
	}
	nonzero := false
	for i := range len(v) {
		c := v[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

func (a directProviderApproval) fresh(now time.Time) bool {
	s := now.Unix()
	return a.IssuedUnix > 0 && a.IssuedUnix <= s && s < a.ExpiresUnix &&
		a.ExpiresUnix-a.IssuedUnix <= directProviderLifetimeSeconds
}

func (p *directProviderRoute) approval(ctx context.Context, actor directProviderOperator, b, sig []byte) (directProviderApproval, [sha256.Size]byte, bool) {
	var a directProviderApproval
	var proof [sha256.Size]byte
	if ctx == nil || ctx.Err() != nil || actor != p.pin.Scope.Operator ||
		len(b) == 0 || len(b) > directProviderGrantLimit || len(sig) != ed25519.SignatureSize {
		return a, proof, false
	}
	b, sig = bytes.Clone(b), bytes.Clone(sig)
	if ed25519.VerifyWithOptions(p.issuer, b, sig, &ed25519.Options{Context: p.wire.signingContext}) != nil ||
		json.Unmarshal(b, &a) != nil || a.Version != 1 || !a.manualConsent() || a.Pin != p.pin || !a.fresh(p.now()) {
		return a, proof, false
	}
	canonical, err := json.Marshal(a)
	if err != nil || !bytes.Equal(b, canonical) {
		return a, proof, false
	}
	return a, sha256.Sum256(b), true
}

// run receives an already-authenticated named operator from the trusted local
// host, not an actor parsed from flags or the signed approval. Selection
// doesn't imply consent. Unsupported, missing and changed choices never fall
// through to another provider or to the legacy Gemini worker.
func (p *directProviderRoute) run(ctx context.Context, actor directProviderOperator, provider, purpose string, payload, signature []byte) directProviderReceipt {
	notSent := func(reason string) directProviderReceipt { return directProviderReceipt{false, "not_sent", reason} }
	if p == nil || p.used == nil || provider != p.pin.Scope.Provider || purpose != p.pin.Scope.Purpose {
		return notSent("route_unavailable")
	}
	a, proof, ok := p.approval(ctx, actor, payload, signature)
	if !ok {
		return notSent("approval_required")
	}
	if p.used.Load() {
		return notSent("approval_used")
	}
	deadline := p.now().Add(p.wire.timeout)
	if expiry := time.Unix(a.ExpiresUnix, 0); expiry.Before(deadline) {
		deadline = expiry
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stopped := func() string {
		if !a.fresh(p.now()) {
			return "approval_expired"
		}
		if ctx.Err() != nil {
			return "cancelled_before_dispatch"
		}
		return ""
	}
	checkFence := func() string {
		marked := false
		current := p.host.withCurrent(ctx, p.pin.Scope, func() bool {
			marked = stopped() == ""
			return marked
		})
		if reason := stopped(); reason != "" {
			return reason
		}
		if !current || !marked {
			return "authority_changed"
		}
		return ""
	}

	if reason := checkFence(); reason != "" {
		return notSent(reason)
	}
	if !p.used.CompareAndSwap(false, true) {
		return notSent("approval_used")
	}
	if !p.host.consume(ctx, p.pin, proof) {
		return notSent("reservation_unavailable")
	}
	if reason := stopped(); reason != "" {
		return notSent(reason)
	}
	key, err := p.host.resolve(ctx, p.pin.Scope)
	defer clear(key)
	if reason := stopped(); reason != "" {
		return notSent(reason)
	}
	if err != nil || len(key) > 256 || !p.wire.acceptKey(key) {
		return notSent("credential_unavailable")
	}
	req, err := p.wire.prepare(ctx, a, key)
	clear(key)
	if err != nil {
		if reason := stopped(); reason != "" {
			return notSent(reason)
		}
		return notSent("request_not_prepared")
	}
	defer req.Body.Close()
	defer req.Header.Del(p.wire.credentialHeader)

	// This is the auditable authorization cutoff, not a delivery receipt.
	// Revocation before it must deny; after it, bytes cannot be recalled.
	// No registry/broker lock spans the network.
	if reason := checkFence(); reason != "" {
		return notSent(reason)
	}
	res, err := p.host.sendOnce(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			res.Body.Close()
		}
		return directProviderReceipt{true, "indeterminate", "exchange_not_confirmed"}
	}
	matched := p.wire.accept(ctx, res)
	if ctx.Err() != nil || !a.fresh(p.now()) {
		return directProviderReceipt{true, "indeterminate", "exchange_not_confirmed"}
	}
	if !matched {
		return directProviderReceipt{true, "rejected", "invalid_reply"}
	}
	if p.wire.aliasOnly {
		return directProviderReceipt{true, string(deepSeekDirectAliasReplyOnly), "rolling_alias_matched"}
	}
	return directProviderReceipt{true, "verified_synthetic_reply", "contract_matched"}
}
