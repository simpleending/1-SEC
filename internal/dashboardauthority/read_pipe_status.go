package dashboardauthority

import (
	"context"
	"encoding/json"
	"time"
)

const (
	readPipeStatusBody  = 3072
	readPipeStatusFrame = 4096
)

// PipeStatusProjection carries only a typed engine encoder's sanitized status v1 DTO. This
// callback is trusted host code, not a generic body/header/provider transport.
// Current revalidates the same route/key generations and named read lease;
// it cannot perform I/O or acquire an account/parent lock from a held marker.
type PipeStatusProjection struct {
	Body       json.RawMessage
	ValidUntil time.Time
	Current    func(context.Context) bool
}

type PipeStatusReader func(context.Context, Lease) PipeStatusProjection

// This private read pipe binds to the first delivered status generation.
// Never rebind it after a change. Fleet read remains independently gated.
type readPipeStatus struct {
	reader  PipeStatusReader
	current func(context.Context) bool
}

func readPipeDeny(q readPipeRequest) []byte {
	raw, _ := json.Marshal([]any{readPipeVersion, q.seq, q.id, q.permission, q.phase, "denied", nil, 0})
	return append(raw, '\n')
}

func (s *readPipeStatus) reply(ctx context.Context, l Lease, q readPipeRequest) ([]byte, int) {
	if q.phase == "status" {
		return s.project(ctx, l, q), readPipeStatusFrame
	}
	result := readPipeReply(ctx, l, q)
	if s.reader != nil && q.permission == ProviderStatusRead {
		// A status response can be released only while the exact status
		// generation that this child observed remains independently current.
		if (q.phase == "reply" && s.current == nil) || (s.current != nil && !s.current(ctx)) {
			return readPipeDeny(q), readPipeFrame
		}
	}
	return result, readPipeFrame
}

func (s *readPipeStatus) project(ctx context.Context, l Lease, q readPipeRequest) []byte {
	if s.reader == nil || q.permission != ProviderStatusRead || (s.current != nil && !s.current(ctx)) {
		return readPipeDeny(q)
	}
	var target ReadDataset
	if !l.WithReadDataset(ctx, ProviderStatusRead, func(r ReadDataset) bool {
		target = r
		return true
	}) {
		return readPipeDeny(q)
	}
	p := s.reader(ctx, l)
	now := l.Clock()
	end := now.Add(readPipeEvidence)
	if p.ValidUntil.Before(end) {
		end = p.ValidUntil
	}
	if nativeExpiry := l.Binding().ExpiresAt; nativeExpiry.Before(end) {
		end = nativeExpiry
	}
	if len(p.Body) == 0 || len(p.Body) > readPipeStatusBody || p.Body[0] != '{' ||
		!json.Valid(p.Body) || p.Current == nil || end.UnixMilli() <= now.UnixMilli() {
		return readPipeDeny(q)
	}
	d := target.Dataset
	dataset := []any{d.Tenant, d.Instance, d.WriterGrant, d.Epoch, target.NamedOperator}
	raw, err := json.Marshal([]any{readPipeVersion, q.seq, q.id, q.permission, q.phase,
		"current", []any{dataset, p.Body}, end.UnixMilli()})
	if err != nil || len(raw) >= readPipeStatusFrame || !p.Current(ctx) ||
		(s.current != nil && !s.current(ctx)) || !l.Clock().Before(end) {
		return readPipeDeny(q)
	}
	if s.current == nil {
		s.current = p.Current
	}
	return append(raw, '\n')
}
