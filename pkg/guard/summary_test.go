package guard_test

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/1sec-project/1sec/pkg/guard"
)

type capture func(*http.Request) (*http.Response, error)

func (c capture) RoundTrip(r *http.Request) (*http.Response, error) { return c(r) }

func TestFixedSummary(t *testing.T) {
	const url = "https://reports.example.invalid/v1/counts"
	calls := 0
	g, err := guard.New([]string{"192.0.2.1"}, []guard.Grant{{Operator: "job", Target: url, Action: guard.SummaryAction, Expires: time.Now().Add(time.Hour), PerMinute: 2}}, func(req *http.Request) (guard.Identity, error) {
		if req.Body != nil {
			t.Fatal("input passed to authentication")
		}
		return guard.Identity{Operator: "job", SourceIP: "192.0.2.1"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	mock := capture(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		calls++
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != `{"allowed":5,"denied":3,"unavailable":0}` || r.URL.String() != url || r.Method != "POST" {
			t.Fatal("unexpected outbound request")
		}
		if calls == 1 {
			return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://other.example.invalid/"}}, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	})
	for _, dest := range []string{"http://example.invalid", url + "?debug", url + "#foo"} {
		if _, err := g.NewSummarySender(dest, mock); err == nil {
			t.Fatal("accepted destination")
		}
	}
	s, err := g.NewSummarySender(url, mock)
	if err != nil {
		t.Fatal(err)
	}
	other, err := g.NewSummarySender(url+"/other", mock)
	if err != nil {
		t.Fatal(err)
	}
	summary := guard.Summary{Allowed: 5, Denied: 3}
	ctx := context.Background()
	if other.Send(ctx, summary) == nil || calls != 0 {
		t.Fatal("wrong scope")
	}
	if s.Send(ctx, summary) == nil || calls != 1 {
		t.Fatal("redirect followed")
	}
	if s.Send(ctx, summary) != nil || calls != 2 {
		t.Fatal("missing acknowledgement")
	}
	if s.Send(ctx, summary) == nil || calls != 2 {
		t.Fatal("budget exceeded")
	}
}
