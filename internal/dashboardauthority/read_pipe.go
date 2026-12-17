package dashboardauthority

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

const (
	readPipeVersion  = "1sec-protected-read-v1"
	readPipeFrame    = 512 // includes the trailing LF
	readPipeRequests = 32
	readPipeLifetime = 15 * time.Second
	readPipeEvidence = 500 * time.Millisecond
)

var ErrReadPipe = errors.New("protected reader channel unavailable")

type readPipeRequest struct {
	seq        uint64
	id, phase  string
	permission Permission
}

func parseReadPipeRequest(raw []byte, seq uint64) (readPipeRequest, bool) {
	var fields []json.RawMessage
	var v string
	var q readPipeRequest
	if seq == 0 || seq > readPipeRequests || len(raw) >= readPipeFrame ||
		json.Unmarshal(raw, &fields) != nil || len(fields) != 5 ||
		json.Unmarshal(fields[0], &v) != nil || v != readPipeVersion ||
		json.Unmarshal(fields[1], &q.seq) != nil || q.seq != seq ||
		json.Unmarshal(fields[2], &q.id) != nil || !validHex(q.id) || strings.Trim(q.id, "0") == "" ||
		json.Unmarshal(fields[3], &q.permission) != nil ||
		(q.permission != FleetRead && q.permission != ProviderStatusRead) ||
		json.Unmarshal(fields[4], &q.phase) != nil ||
		(q.phase != "read" && q.phase != "reply" && !(q.phase == "status" && q.permission == ProviderStatusRead)) {
		return readPipeRequest{}, false
	}
	canonical, _ := json.Marshal([]any{v, q.seq, q.id, q.permission, q.phase})
	if !bytes.Equal(raw, canonical) {
		return readPipeRequest{}, false
	}
	return q, true
}

func readPipeReply(ctx context.Context, lease Lease, q readPipeRequest) []byte {
	var locator []any
	var expires int64
	status := "denied"
	if lease.WithReadDataset(ctx, q.permission, func(read ReadDataset) bool {
		now := lease.Clock()
		end := now.Add(readPipeEvidence)
		if limit := lease.Binding().ExpiresAt; limit.Before(end) {
			end = limit
		}
		if end.UnixMilli() <= now.UnixMilli() {
			return false
		}
		d := read.Dataset
		locator = []any{d.Tenant, d.Instance, d.WriterGrant, d.Epoch, read.NamedOperator}
		expires = end.UnixMilli()
		return true
	}) {
		status = "current"
	} else {
		locator, expires = nil, 0
	}
	raw, _ := json.Marshal([]any{readPipeVersion, q.seq, q.id, q.permission, q.phase, status, locator, expires})
	return append(raw, '\n')
}

// ServeReadPipe takes ownership of existing private child stdout/stdin handles
// from a trusted launcher. It must never accept a listener, externally
// passed file name or user-supplied process. Closing either handle must
// unblock I/O; the launcher also owns child termination on deadline.
// There is no browser/OS login, data access or receiver control on this pipe.
func (p *Parent) ServeReadPipe(ctx context.Context, fromChild io.ReadCloser, toChild io.WriteCloser) error {
	return p.serveReadPipe(ctx, fromChild, toChild, nil)
}

// ServeReadPipeWithStatus is the same one-use protected pipe with an
// explicitly installed native status source, never a probe or a second
// authority. No product launch path registers it by default.
func (p *Parent) ServeReadPipeWithStatus(ctx context.Context, fromChild io.ReadCloser, toChild io.WriteCloser,
	readStatus PipeStatusReader) error {
	return p.serveReadPipe(ctx, fromChild, toChild, readStatus)
}

func (p *Parent) serveReadPipe(ctx context.Context, fromChild io.ReadCloser, toChild io.WriteCloser,
	readStatus PipeStatusReader) error {
	if fromChild != nil {
		defer fromChild.Close()
	}
	if toChild != nil {
		defer toChild.Close()
	}
	if fromChild == nil || toChild == nil || p == nil || p.state == nil || ctx == nil || ctx.Err() != nil {
		return ErrReadPipe
	}
	s := p.state
	// All three bindings share the parent cutoff. Even an idle child
	// cannot keep its authority pipe after the residual lease window.
	remaining := s.bindings[FleetRead-1].ExpiresAt.Sub(s.now().UTC())
	if remaining <= 0 {
		return ErrReadPipe
	}
	ctx, cancel := context.WithTimeout(ctx, min(remaining, readPipeLifetime))
	defer cancel()
	ownersLive := func() bool {
		return live(s.done) && live(s.local) && live(s.account) && live(s.engine)
	}
	s.mu.Lock()
	canClaim := !s.readPipeClaimed && !s.stopped && ownersLive() && ctx.Err() == nil
	if canClaim {
		s.readPipeClaimed = true // terminal, even on malformed frame/disconnect
	}
	s.mu.Unlock()
	if !canClaim {
		return ErrReadPipe
	}
	go func() {
		select {
		case <-s.done:
		case <-s.local:
		case <-s.account:
		case <-s.engine:
		case <-ctx.Done():
		}
		cancel()
	}()
	stopClose := context.AfterFunc(ctx, func() {
		_ = toChild.Close()
		_ = fromChild.Close()
	})
	defer stopClose()

	input := bufio.NewReaderSize(fromChild, readPipeFrame)
	seen := make(map[string]struct{}, readPipeRequests)
	status := readPipeStatus{reader: readStatus}
	for seq := uint64(1); seq <= readPipeRequests; seq++ {
		line, err := input.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 && seq > 1 && ctx.Err() == nil && ownersLive() {
			return nil
		}
		if err != nil || len(line) < 2 || len(line) > readPipeFrame || ctx.Err() != nil || !ownersLive() {
			return ErrReadPipe
		}
		q, ok := parseReadPipeRequest(line[:len(line)-1], seq)
		if _, duplicate := seen[q.id]; !ok || duplicate {
			return ErrReadPipe
		}
		seen[q.id] = struct{}{}
		// Native/account fencing is over before pipe I/O. The reply is a
		// short routing observation, not a detached read credential.
		response, limit := status.reply(ctx, p.Lease(q.permission), q)
		if len(response) > limit || ctx.Err() != nil || !ownersLive() {
			return ErrReadPipe
		}
		if n, err := toChild.Write(response); n != len(response) || err != nil {
			return ErrReadPipe
		}
	}
	return nil // only a bounded pilot, never recycle an exhausted session
}
