// Package guard enforces exact operation grants before a Go HTTP handler runs.
// Build one shared Guard for all protected routes in the process.
package guard

import (
	"errors"
	"github.com/1sec-project/1sec/internal/core"
	"net/http"
)

type Grant = core.OperationGrant

// Identity must be provided by trusted authentication middleware. Resolve
// the real peer and current principal, including tenant, and check revocation
// on every call. Never take these values from an unverified request body.
type Identity struct{ Operator, SourceIP string }
type Authenticate func(*http.Request) (Identity, error)
type Guard struct {
	policy       *core.ManagementAccessPolicy
	authenticate Authenticate
}

type HoldRule = core.GatewayHoldRule
type HoldState = core.GatewayHoldState
type HoldCommand = core.GatewayHoldCommand

func New(sources []string, grants []Grant, auth Authenticate) (*Guard, error) {
	return NewWithHolds(sources, grants, nil, auth)
}

// NewWithHolds enrolls dedicated workload principals. Keep the Guard itself
// with the trusted supervisor. Give clients access only to protected handlers.
func NewWithHolds(sources []string, grants []Grant, holds []HoldRule, auth Authenticate) (*Guard, error) {
	if auth == nil || len(sources) == 0 || len(grants) == 0 {
		return nil, errors.New("guard requires authentication, sources and grants")
	}
	cfg := core.ManagementAccessConfig{Holds: holds, AllowedSources: sources, RequireGrants: true, Grants: grants}
	for _, g := range grants {
		cfg.AllowedOperators = append(cfg.AllowedOperators, g.Operator)
	}
	p, err := core.NewManagementAccessPolicy(cfg)
	if err != nil {
		return nil, err
	}
	return &Guard{p, auth}, nil
}

func (g *Guard) Holds() []HoldState { return g.policy.GatewayHolds() }
func (g *Guard) ChangeHold(cmd HoldCommand) (HoldState, error) {
	return g.policy.ChangeGatewayHold(cmd)
}

// Protect binds a single method and logical operation to a handler. It must
// perform only that operation on that target. Put it inside the route mux.
func (g *Guard) Protect(method, target, action string, next http.Handler) http.Handler {
	return g.protect(method, target, action, next, false)
}

// ProtectInterruptible requires an enrolled workload and requests cancellation
// on pause. Use only with handlers that honor the context and stop their work
// before returning. Already committed effects cannot be undone here.
func (g *Guard) ProtectInterruptible(method, target, action string, next http.Handler) http.Handler {
	return g.protect(method, target, action, next, true)
}
func (g *Guard) protect(method, target, action string, next http.Handler, interruptible bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if g == nil || g.authenticate == nil || method == "" || r.Method != method || next == nil || r.Context().Err() != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		id, err := g.authenticate(r)
		if err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		req := core.ManagementAccessRequest{SourceIP: id.SourceIP, Operator: id.Operator, IdentityVerified: true, Target: target, Action: action}
		var decision core.ManagementAccessDecision
		var dispatched, returned bool
		if interruptible {
			ctx, finish, d := g.policy.BeginWorkload(r.Context(), req)
			defer func() { finish(dispatched, returned) }()
			decision = d
			if ctx != nil {
				r = r.WithContext(ctx)
			}
		} else {
			decision = g.policy.Admit(req)
		}
		if !decision.Allowed || r.Context().Err() != nil {
			if decision.Reason == "operation_rate_limited" {
				http.Error(w, "rate limited", http.StatusTooManyRequests)
				return
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		dispatched = true
		next.ServeHTTP(w, r)
		returned = true
	})
}
