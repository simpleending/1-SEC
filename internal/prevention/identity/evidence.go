// Package identity contains a private reference gate placed at the app's actual
// session and protected-operation boundaries. It has no engine/HTTP binding.
package identity

import (
	"crypto/ed25519"
	"encoding/json"
	"time"
)

// Scope uses opaque app-issued identifiers. No source address chooses a target.
type Scope struct {
	InstanceID string `json:"instance_id"`
	GrantID    string `json:"grant_id"`
	SubjectID  string `json:"subject_id"`
}

type Kind string

const (
	PrimaryVerified    Kind = "primary_verified"
	ChallengePassed    Kind = "challenge_passed"
	RiskClear          Kind = "risk_clear"
	RiskNeedsStepUp    Kind = "risk_needs_step_up"
	SessionCompromised Kind = "session_compromised"
)

// Evidence comes from a configured identity verifier or local risk authority,
// never user input, an AI opinion or a generic monitoring event.
type Evidence struct {
	Kind       Kind   `json:"kind"`
	Scope      Scope  `json:"scope"`
	Epoch      string `json:"epoch"`
	ID         string `json:"id"`
	Target     string `json:"target"` // The exact login attempt or session.
	Challenge  string `json:"challenge"`
	ObservedMS int64  `json:"observed_ms"`
}

type Signed struct {
	Evidence  Evidence
	Signature [ed25519.SignatureSize]byte
}

// SigningBytes is the exact app-authority representation; it is not a JSON
// ingress format. Each issuer must verify the evidence before signing it.
func SigningBytes(e Evidence) []byte {
	raw, _ := json.Marshal(e) // Only fixed struct, opaque strings and an integer.
	return append([]byte("1sec.identity-prevention.v1\x00"), raw...)
}

func opaque(s string) bool {
	if len(s) != 32 {
		return false
	}
	var nonzero bool
	for _, c := range []byte(s) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
		nonzero = nonzero || c != '0'
	}
	return nonzero
}

func (a *Adapter) scoped(s Scope) bool {
	return s.InstanceID == a.instance && s.GrantID == a.grant && opaque(s.SubjectID)
}

func (a *Adapter) verify(s Signed, now time.Time) bool {
	e := s.Evidence
	if !a.scoped(e.Scope) || e.Epoch != a.epoch || !opaque(e.ID) || !opaque(e.Target) ||
		e.ObservedMS < now.Add(-30*time.Second).UnixMilli() || e.ObservedMS > now.UnixMilli() {
		return false
	}
	key := a.risk
	switch e.Kind {
	case PrimaryVerified:
		key = a.identity
	case ChallengePassed:
		if !opaque(e.Challenge) {
			return false
		}
		key = a.identity
	case RiskClear, RiskNeedsStepUp, SessionCompromised:
	default:
		return false
	}
	return (e.Kind == ChallengePassed || e.Challenge == "") && ed25519.Verify(key, SigningBytes(e), s.Signature[:])
}
