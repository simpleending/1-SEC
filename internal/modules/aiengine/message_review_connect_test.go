package aiengine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCheapestRoute(t *testing.T) {
	row := func(tag, keeps, prompt string) string {
		return `{"model_id":"fixture/model","tag":"` + tag + `","provider_name":"Fixture","safety_retention":` + keeps + `,"status":0,"supported_parameters":["max_tokens","response_format","structured_outputs","reasoning"],"pricing":{"prompt":"` + prompt + `","completion":"0.000001","request":"0"}}`
	}
	catalog := `{"data":[` + row("dear/one", "false", "0.000009") + "," + row("good/one", "false", "0.000002") + "," + row("curious/one", "true", "0.000001") + `]}`
	limit := "1.000000"
	source := func(context.Context) ([]byte, error) { return []byte("sk-or-v1-fictional-offline-only"), nil }
	c := newOpenRouterCatalog(source, &http.Client{Transport: localRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method != http.MethodGet:
		case r.URL.String() == openRouterAdvisoryKeyURL:
			return localFixtureResponse(200, `{"data":{"limit":`+limit+`,"limit_remaining":0.5,"limit_reset":null,"is_management_key":false,"is_provisioning_key":false}}`), nil
		case r.URL.String() == openRouterUserModelsURL:
			return localFixtureResponse(200, `{"data":[{"id":"fixture/model"}]}`), nil
		case r.URL.String() == openRouterZDREndpointsURL && r.Header.Get("Authorization") == "":
			return localFixtureResponse(200, catalog), nil
		}
		t.Errorf("unexpected request to %s", r.URL)
		return nil, io.EOF
	})}, time.Now)
	for _, tc := range []struct{ model, provider, want, problem string }{
		{"fixture/model", "", "good/one", ""},
		{"fixture/model", "dear/one", "dear/one", ""},
		{"fixture/model", "curious/one", "", "no provider"},
		{"fixture/other", "", "", "does not offer"},
	} {
		got, err := c.CheapestRoute(t.Context(), tc.model, tc.provider, 5_000_000)
		if got.ProviderSlug != tc.want || (err == nil) != (tc.problem == "") || err != nil && !strings.Contains(err.Error(), tc.problem) {
			t.Errorf("%s %s: %q, %v", tc.model, tc.provider, got.ProviderSlug, err)
		}
		if err == nil && (got.KeyLimitMicros != 5_000_000 || got.CompletionMicrosPerMillion != 1_000_000) {
			t.Errorf("limit or price: %+v", got)
		}
	}
	limit = "null" // a key without a limit
	if _, err := c.CheapestRoute(t.Context(), "fixture/model", "", 5_000_000); err == nil || !strings.Contains(err.Error(), "spending limit") {
		t.Error(err)
	}
}
