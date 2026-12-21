package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Summary is a deliberately narrow schema. Counts can still be sensitive.
// Keep them local unless the owner has approved the destination and retention.
type Summary struct {
	Allowed     uint32 `json:"allowed"`
	Denied      uint32 `json:"denied"`
	Unavailable uint32 `json:"unavailable"`
}

const SummaryAction = "report_counts"

type SummarySender struct {
	guard       *Guard
	transport   http.RoundTripper
	destination string
}

// NewSummarySender binds a single operator-approved HTTPS endpoint at setup.
// Its exact canonical URL must be a grant target. The trusted transport owns
// endpoint verification, networking and service authentication. It must not
// redirect, retry or modify the destination. The guard's Authenticate callback
// must establish the caller from trusted local context, never from the report.
func (g *Guard) NewSummarySender(destination string, transport http.RoundTripper) (*SummarySender, error) {
	u, err := url.Parse(destination)
	if g == nil || g.policy == nil || g.authenticate == nil || transport == nil || err != nil || len(destination) > 256 ||
		u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.String() != destination {
		return nil, errors.New("expected trusted transport and fixed HTTPS endpoint without credentials, query or fragment")
	}
	return &SummarySender{g, transport, destination}, nil
}

// Send performs at most one RoundTrip. It never follows redirects. A nil error
// means a 2xx response was received. It is not evidence of downstream storage.
func (s *SummarySender) Send(parent context.Context, summary Summary) error {
	denied := errors.New("summary dispatch denied")
	if s == nil || s.guard == nil || parent == nil || parent.Err() != nil {
		return denied
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	// Authentication receives no body or control over the actual send request.
	check, err := http.NewRequestWithContext(ctx, http.MethodPost, s.destination, nil)
	if err != nil {
		return denied
	}
	id, err := s.guard.authenticate(check)
	if err != nil || ctx.Err() != nil {
		return denied
	}
	data, err := json.Marshal(summary)
	if err != nil {
		return denied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.destination, bytes.NewReader(data))
	if err != nil {
		return denied
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	decision := s.guard.policy.Admit(core.ManagementAccessRequest{Operator: id.Operator, SourceIP: id.SourceIP, IdentityVerified: true, Target: s.destination, Action: SummaryAction})
	if !decision.Allowed || ctx.Err() != nil {
		req.Body.Close()
		return denied
	}
	resp, err := s.transport.RoundTrip(req)
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	if err != nil || resp == nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("summary not acknowledged, delivery unknown")
	}
	return nil
}
