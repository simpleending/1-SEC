package identity

import (
	"context"
	"sync"
	"time"
)

// RelyingEnrollment is the host's policy for one already verified local
// caller. An identifier in a request is never proof of that enrollment.
type RelyingEnrollment struct {
	CallerID  string
	ExpiresAt time.Time
}

type relyingRole uint8

const (
	relyingAppRole relyingRole = iota + 1
	relyingResponseRole
)

// RelyingService owns one process-local identity instance and grant. Keep
// this handle with the trusted installer; never expose it to app requests.
type RelyingService struct{ state *relyingServiceState }

type relyingServiceState struct {
	mu            sync.Mutex
	adapter       *Adapter
	app, response RelyingEnrollment
}

// RelyingCaller is an in-process capability, not an identity assertion or a
// wire credential. Only distribute it to its enrolled local component.
type RelyingCaller struct {
	state *relyingServiceState
	role  relyingRole
}

// NewRelyingService creates separate app and response capabilities. No
// loader or public request creates or obtains these capabilities.
func NewRelyingService(cfg Config, app, response RelyingEnrollment) (*RelyingService, RelyingCaller, RelyingCaller, error) {
	now := time.Now()
	if !opaque(app.CallerID) || !opaque(response.CallerID) || app.CallerID == response.CallerID ||
		!now.Before(app.ExpiresAt) || !now.Before(response.ExpiresAt) {
		return nil, RelyingCaller{}, RelyingCaller{}, ErrDenied
	}
	ad, err := New(cfg)
	if err != nil {
		return nil, RelyingCaller{}, RelyingCaller{}, err
	}
	// Anchor wall-only installation deadlines to this process's monotonic clock.
	app.ExpiresAt = now.Add(app.ExpiresAt.Sub(now))
	response.ExpiresAt = now.Add(response.ExpiresAt.Sub(now))
	state := &relyingServiceState{adapter: ad, app: app, response: response}
	return &RelyingService{state}, RelyingCaller{state, relyingAppRole}, RelyingCaller{state, relyingResponseRole}, nil
}

// Epoch is for the independently enrolled identity and risk verifiers.
func (h *RelyingService) Epoch() string {
	if h == nil || h.state == nil {
		return ""
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adapter.Epoch()
}

// WithdrawCaller retires the exact enrollment without changing other local
// roles or claiming the caller's existing sessions were individually revoked.
func (h *RelyingService) WithdrawCaller(id string) bool {
	if h == nil || h.state == nil || !opaque(id) {
		return false
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range []*RelyingEnrollment{&s.app, &s.response} {
		if p.CallerID == id {
			*p = RelyingEnrollment{}
			return true
		}
	}
	return false
}

// Retire closes both callers and the underlying session grant. Existing
// copies share this state and cannot resume after return.
func (h *RelyingService) Retire() {
	if h == nil || h.state == nil {
		return
	}
	s := h.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.app, s.response = RelyingEnrollment{}, RelyingEnrollment{}
	s.adapter.Retire()
	s.adapter = nil
}

func (c RelyingCaller) acquire(ctx context.Context, role relyingRole) (*relyingServiceState, error) {
	if c.state == nil || c.role != role {
		return nil, ErrDenied
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	s := c.state
	s.mu.Lock()
	if ctx.Err() != nil {
		s.mu.Unlock()
		return nil, ErrUnavailable
	}
	p := &s.app
	if role == relyingResponseRole {
		p = &s.response
	}
	if s.adapter == nil || p.CallerID == "" || !s.adapter.now().Before(p.ExpiresAt) {
		*p = RelyingEnrollment{} // An observed-expired capability cannot revive.
		s.mu.Unlock()
		return nil, ErrDenied
	}
	return s, nil
}

func relyingRefused(err error) Receipt {
	if err == ErrUnavailable {
		return status("unavailable", "authority_unavailable")
	}
	return status("denied", "caller_not_authorized")
}

// Begin is the app's pre-issuance gate. The relying app must return no session
// unless the authority actually returned credentials, including in DryRun.
func (c RelyingCaller) Begin(ctx context.Context, primary, risk Signed) Issuance {
	s, err := c.acquire(ctx, relyingAppRole)
	if err != nil {
		return Issuance{Receipt: relyingRefused(err)}
	}
	defer s.mu.Unlock()
	return s.adapter.Begin(ctx, primary, risk)
}

func (c RelyingCaller) Complete(ctx context.Context, proof Signed) Issuance {
	s, err := c.acquire(ctx, relyingAppRole)
	if err != nil {
		return Issuance{Receipt: relyingRefused(err)}
	}
	defer s.mu.Unlock()
	return s.adapter.Complete(ctx, proof)
}

func (c RelyingCaller) Access(ctx context.Context, sc Scope, id, access string) bool {
	s, err := c.acquire(ctx, relyingAppRole)
	if err != nil {
		return false
	}
	defer s.mu.Unlock()
	return s.adapter.Access(ctx, sc, id, access)
}

func (c RelyingCaller) Refresh(ctx context.Context, sc Scope, id, refresh string) (Credentials, error) {
	s, err := c.acquire(ctx, relyingAppRole)
	if err != nil {
		return Credentials{}, err
	}
	defer s.mu.Unlock()
	return s.adapter.Refresh(ctx, sc, id, refresh)
}

// WithSensitiveAccess authorizes the bounded local commit under both fences.
// As with Adapter, the callback must not perform I/O or reenter this service.
func (c RelyingCaller) WithSensitiveAccess(ctx context.Context, sc Scope, id, access string, commit func() error) error {
	s, err := c.acquire(ctx, relyingAppRole)
	if err != nil {
		return err
	}
	defer s.mu.Unlock()
	return s.adapter.WithSensitiveAccess(ctx, sc, id, access, commit)
}

// RevokeCompromised requires both the exact response capability and a fresh
// separately signed finding for this authority's exact session family.
func (c RelyingCaller) RevokeCompromised(ctx context.Context, signal Signed) Receipt {
	s, err := c.acquire(ctx, relyingResponseRole)
	if err != nil {
		return relyingRefused(err)
	}
	defer s.mu.Unlock()
	return s.adapter.Revoke(ctx, signal)
}
