package guard_test

import (
	"bytes"
	"context"
	"errors"
	"github.com/1sec-project/1sec/pkg/guard"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func reportPolicy() guard.JSONContract {
	return guard.JSONContract{MaxBytes: 96, Fields: map[string][]string{"format": {"csv", "json"}, "period": {"day", "week"}}}
}

const weekly = `{"format":"csv","period":"week"}`

func request(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/reports", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	return r
}

func TestJSONAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		code       int
	}{
		{"regular", weekly, 204},
		{"order", "  { \"period\": \"day\", \"format\":\"json\" }\n", 204},
		{"exact limit", weekly + strings.Repeat(" ", 96-len(weekly)), 204},
		{"too long", weekly + strings.Repeat(" ", 97-len(weekly)), 413},
		{"incomplete", `{"format":"csv"}`, 403},
		{"unknown", `{"format":"csv","period":"year"}`, 403},
		{"spelling", `{"Format":"csv","period":"week"}`, 403},
		{"extra", `{"format":"json","period":"day","style":"plain"}`, 403},
		{"repeated", `{"format":"csv","format":"csv","period":"week"}`, 403},
		{"array", `["csv","week"]`, 403},
		{"wrong type", `{"format":"csv","period":2}`, 403},
		{"null", `{"format":null,"period":"week"}`, 403},
		{"nested", `{"format":"csv","period":{"key":"week"}}`, 403},
		{"empty", "", 400},
		{"invalid utf8", string([]byte{255}), 400},
		{"multiple", weekly + weekly, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			gate, err := guard.RequireJSON(reportPolicy(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				data, err := io.ReadAll(r.Body)
				if err != nil || string(data) != tc.body {
					t.Fatal("body changed")
				}
				again, err := r.GetBody()
				if err != nil {
					t.Fatal(err)
				}
				defer again.Close()
				copy, err := io.ReadAll(again)
				if err != nil || !bytes.Equal(copy, data) {
					t.Fatal("second read differed")
				}
				w.WriteHeader(204)
			}))
			if err != nil {
				t.Fatal(err)
			}
			for _, length := range []int64{int64(len(tc.body)), -1} {
				before := calls
				w := httptest.NewRecorder()
				r := request(tc.body)
				r.ContentLength = length
				gate.ServeHTTP(w, r)
				if w.Code != tc.code || (calls != before) != (tc.code == 204) {
					t.Fatal(w.Code, calls)
				}
				if tc.code != 204 && w.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("cached rejection")
				}
			}
		})
	}
}

type failedBody struct{}

func (failedBody) Read([]byte) (int, error) { return 0, errors.New("no input") }
func (failedBody) Close() error             { return nil }

func TestJSONRejectBeforeHandler(t *testing.T) {
	gate, err := guard.RequireJSON(reportPolicy(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("dispatched") }))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label  string
		want   int
		change func(*http.Request)
	}{
		{"missing type", 415, func(r *http.Request) { r.Header.Del("Content-Type") }},
		{"unsupported", 415, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }},
		{"encoding", 415, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		{"two types", 415, func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }},
		{"charset", 415, func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-16") }},
		{"query", 400, func(r *http.Request) { r.URL.RawQuery = "page=2" }},
		{"trailer", 400, func(r *http.Request) { r.Trailer = http.Header{"Stamp": {"1"}} }},
		{"length", 400, func(r *http.Request) { r.ContentLength++ }},
		{"read failure", 400, func(r *http.Request) { r.Body = failedBody{} }},
		{"no body", 400, func(r *http.Request) { r.Body = nil }},
		{"canceled", 400, func(r *http.Request) { ctx, stop := context.WithCancel(r.Context()); stop(); *r = *r.WithContext(ctx) }},
	} {
		w := httptest.NewRecorder()
		r := request(weekly)
		tc.change(r)
		gate.ServeHTTP(w, r)
		if w.Code != tc.want || strings.Contains(w.Body.String(), "week") {
			t.Fatal(tc.label, w.Code)
		}
	}
}

func TestJSONContractRegistration(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	if _, err := guard.RequireJSON(reportPolicy(), nil); err == nil {
		t.Fatal("nil handler")
	}
	if _, err := guard.RequireJSON(reportPolicy(), http.HandlerFunc(nil)); err == nil {
		t.Fatal("nil handler function")
	}
	for _, c := range []guard.JSONContract{
		{}, {MaxBytes: 1}, {MaxBytes: 1 << 20, Fields: reportPolicy().Fields},
		{MaxBytes: 32, Fields: map[string][]string{"format": {}}},
		{MaxBytes: 32, Fields: map[string][]string{"format": {""}}},
		{MaxBytes: 32, Fields: map[string][]string{"format": {"csv"}, "Format": {"json"}}},
		{MaxBytes: 32, Fields: map[string][]string{"": {"csv"}}},
	} {
		if _, err := guard.RequireJSON(c, next); err == nil {
			t.Fatal("accepted invalid contract")
		}
	}
}

func TestJSONConcurrentImmutableContract(t *testing.T) {
	var calls atomic.Int64
	c := reportPolicy()
	h, err := guard.RequireJSON(c, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(204) }))
	if err != nil {
		t.Fatal(err)
	}
	c.Fields["format"][0] = "draft"
	delete(c.Fields, "period")
	var wg sync.WaitGroup
	for i := range 96 {
		wg.Go(func() {
			body, want := weekly, 204
			if i%2 == 1 {
				body = strings.Replace(weekly, "csv", "draft", 1)
				want = 403
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, request(body))
			if w.Code != want {
				t.Errorf("request %d returned %d", i, w.Code)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 48 {
		t.Fatal(calls.Load())
	}
}

func TestJSONWithOperationGuard(t *testing.T) {
	g, err := guard.New([]string{"192.0.2.1"}, []guard.Grant{{Operator: "team/reporter", Target: "team/catalog", Action: "read", Expires: time.Now().Add(time.Hour), PerMinute: 10}}, func(*http.Request) (guard.Identity, error) {
		return guard.Identity{Operator: "team/reporter", SourceIP: "192.0.2.1"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	h, err := guard.RequireJSON(reportPolicy(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(204) }))
	if err != nil {
		t.Fatal(err)
	}
	run := func(action, body string) int {
		rec := httptest.NewRecorder()
		g.Protect("POST", "team/catalog", action, h).ServeHTTP(rec, request(body))
		return rec.Code
	}
	if run("write", weekly) != 403 || run("read", "{}") != 403 || run("read", weekly) != 204 || calls != 1 {
		t.Fatal(calls)
	}
}
