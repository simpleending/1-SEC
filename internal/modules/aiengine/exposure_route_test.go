package aiengine

import (
	"context"
	"encoding/json"
	"github.com/1sec-project/1sec/internal/exposure"
	x "github.com/1sec-project/1sec/internal/exposureexplain"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const exposureRouterReceipt = `{"model":"fixture/model","provider":"Fixture","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"review_focus\":\"review_sources\"}"}}],"usage":{"prompt_tokens":10,"completion_tokens":4,"total_tokens":14,"cost":0,"is_byok":false},"openrouter_metadata":{"requested":"fixture/model","attempt":1,"is_byok":false,"endpoints":{"total":1,"available":[{"provider":"Fixture","model":"fixture/model","selected":true}]}}}`
const exposureRouterCatalog = `{"data":[{"model_id":"fixture/model","tag":"fixture/region","provider_name":"Fixture","safety_retention":false,"status":0,"supported_parameters":["max_tokens","response_format","structured_outputs","reasoning"],"pricing":{"prompt":"0","completion":"0","request":"0"}}]}`

type explanationFixture struct {
	cfg                              map[string]any
	b                                exposureBindings
	posts                            []string
	gets                             []string
	reserved                         int
	fail, differentTask, denyReserve bool
}

func explanationHarness(t *testing.T, provider string) *explanationFixture {
	t.Helper()
	f := &explanationFixture{}
	cfg := map[string]any{"tenant": "fixture", "provider": provider, "public_feeds": []any{"vendor"}, "operators": []any{"operator"}, "confirm_public_facts_only": true, "confirm_spend_and_retention_reviewed": true, "approved_total_attempts": 2}
	f.cfg = map[string]any{"exposure_explain": cfg}
	prof, ok := directAdvisoryProfileFor(provider)
	if ok {
		cfg["model"] = prof.model
		cfg["confirm_dedicated_provider_cap"] = true
		if prof.alias {
			cfg["confirm_rolling_model_alias"] = true
		}
	} else {
		cfg["route"] = map[string]any{"model": "fixture/model", "provider_name": "Fixture", "provider_slug": "fixture/region", "key_limit_micros": 100, "prompt_micros_per_million": 0, "completion_micros_per_million": 0, "request_micros": 0, "confirm_external_advisory": true, "confirm_zdr_only_policy_reviewed": true}
	}
	key := map[string]string{"openai": fictionalOpenAIKey, "anthropic": fictionalAnthropicKey, "gemini": fictionalGeminiKey, "deepseek": fictionalDeepSeekKey, "openrouter": "sk-or-v1-fictional-offline-only"}[provider]
	src := func(p DirectAdvisoryPurpose) OpenRouterCredentialSource {
		if p != exposurePurpose && !f.differentTask {
			return nil
		}
		return func(context.Context) ([]byte, error) { return []byte(key), nil }
	}
	tr := localRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if _, ok := r.Context().Deadline(); !ok {
			t.Fatal("unbounded provider request")
		}
		if r.Method == http.MethodPost {
			body, e := io.ReadAll(r.Body)
			if e != nil {
				t.Fatal(e)
			}
			f.posts = append(f.posts, string(body))
			if f.fail {
				return localFixtureResponse(503, "unavailable"), nil
			}
			if provider == "openrouter" {
				if r.URL.String() != openRouterSmokeEndpoint {
					t.Fatal("unapproved route")
				}
				return localFixtureResponse(200, exposureRouterReceipt), nil
			}
			if r.URL.String() != prof.inference {
				t.Fatal("unapproved route")
			}
			response := map[string]string{"openai": openAIFixture, "anthropic": anthropicFixture, "gemini": geminiDirectFixtureReply, "deepseek": deepSeekDirectFixture}[provider]
			return localFixtureResponse(200, strings.Replace(response, `{\"status\":\"ready\"}`, `{\"review_focus\":\"review_sources\"}`, 1)), nil
		}
		if r.Method != "GET" {
			t.Fatal("unexpected HTTP method")
		}
		f.gets = append(f.gets, r.URL.String())
		if provider == "openrouter" {
			switch r.URL.String() {
			case openRouterAdvisoryKeyURL:
				return localFixtureResponse(200, `{"data":{"limit":0.000100,"limit_remaining":0.000100,"limit_reset":null,"is_management_key":false,"is_provisioning_key":false}}`), nil
			case openRouterZDREndpointsURL:
				if r.Header.Get("Authorization") != "" {
					t.Fatal("credential on public catalog")
				}
				return localFixtureResponse(200, exposureRouterCatalog), nil
			}
			t.Fatal("unexpected metadata route")
		}
		if r.URL.String() != prof.lookup {
			t.Fatal("unapproved metadata")
		}
		var data any
		switch provider {
		case "openai":
			data = map[string]any{"id": prof.model, "object": "model"}
		case "anthropic":
			data = map[string]any{"id": prof.model, "type": "model"}
		case "gemini":
			data = map[string]any{"name": "models/" + prof.model, "supportedGenerationMethods": []string{"generateContent"}}
		case "deepseek":
			data = map[string]any{"object": "list", "data": []any{map[string]string{"id": prof.model, "object": "model"}}}
		}
		b, _ := json.Marshal(data)
		return localFixtureResponse(200, string(b)), nil
	})
	f.b = exposureBindings{func(p DirectAdvisoryPurpose, _ directAdvisoryProfile, _ bool) OpenRouterCredentialSource {
		return src(p)
	}, func(p DirectAdvisoryPurpose, _ bool) OpenRouterCredentialSource { return src(p) }, func() OpenRouterCredentialSource { return nil }, func(c directAdvisoryRouteConfig) func(context.Context) bool {
		if c.purpose != exposurePurpose || c.quota != 2 {
			t.Fatal("wrong spending scope")
		}
		return func(context.Context) bool {
			if f.denyReserve {
				return false
			}
			f.reserved++
			return true
		}
	}, func(p directAdvisoryProfile, k OpenRouterCredentialSource) directAdvisoryConnection {
		return directAdvisoryConnection{p, k, newDirectAdvisoryClient(p, tr)}
	}, func(c OpenRouterAdvisoryConfig, k OpenRouterCredentialSource) *openRouterAdvisory {
		return newOpenRouterAdvisory(c, k, &http.Client{Transport: tr}, time.Now)
	}, ""}
	return f
}
func callExplanation(t *testing.T, r *ExposureRoute, asset, status string, allowed func() bool) (x.Result, error) {
	t.Helper()
	source := exposure.Source{Feed: "vendor", Record: "LOCAL-VENDOR-ID", Authority: exposure.AuthorityVendor, URL: "https://private.invalid/record"}
	a := exposure.Advisory{ID: source.Record, Feed: source.Feed, Severity: "high", Mitigation: "private source notes"}
	f := exposure.Finding{ID: "private-id-" + asset, Revision: "secret-revision", Asset: asset, Summary: "private summary", Component: exposure.Component{Name: "private-package", Version: "77.32.6"}, Status: status, FixState: exposure.FixMitigation, Mitigation: "private mitigation", Sources: []exposure.Source{source}}
	return x.Explain(context.Background(), x.Consent{Enabled: true, AllowPublicFacts: true, ExplicitRequest: true}, f, a, r.Guard(allowed))
}
func TestExposureFiveRealAdapterWires(t *testing.T) {
	for _, p := range []string{"openrouter", "gemini", "deepseek", "anthropic", "openai"} {
		t.Run(p, func(t *testing.T) {
			var previous string
			for _, status := range []string{exposure.StatusNoFix, exposure.StatusReview} {
				f := explanationHarness(t, p)
				r := newExposureRoute(f.cfg, "fixture", f.b)
				if r == nil || !r.Permits("fixture", "operator") || r.Permits("another", "operator") || r.Permits("fixture", "different") || !r.PublicFeed("vendor") || r.PublicFeed("private") {
					t.Fatal("provisioning/authorization")
				}
				always := func() bool { return true }
				out, e := callExplanation(t, r, "private-host-"+status, status, always)
				if e != nil || !out.Assisted || out.Focus != x.Verify || len(out.Citations) != 1 || len(f.posts) != 1 || f.reserved != 1 {
					t.Fatalf("wire rejected: err=%v, posts=%d, metadata=%d, reserved=%d, assisted=%t", e, len(f.posts), len(f.gets), f.reserved, out.Assisted)
				}
				wire := f.posts[0]
				if previous != "" && previous != wire {
					t.Fatal("private asset affected outgoing bytes")
				}
				previous = wire
				for _, s := range []string{"private-host", "private-package", "77.32.6", "LOCAL-VENDOR-ID", "private.invalid", "secret-revision", "private source notes", "private mitigation", "fictional", "alerts.triage"} {
					if strings.Contains(wire, s) {
						t.Fatalf("wire leaked a private input")
					}
				}
				for _, s := range []string{"published_severity", "published_fix", "published_mitigation", "publisher_reports_no_fix", "withdrawn", "disputed"} {
					if !strings.Contains(wire, s) {
						t.Fatalf("missing public fact %q", s)
					}
				}
				if _, e = callExplanation(t, r, "private-host-other", status, always); e != nil || len(f.posts) != 1 || f.reserved != 1 {
					t.Fatal("cache triggered another paid call")
				}
			}
			for _, kind := range []string{"revoked", "separate purpose reused", "no budget", "outage"} {
				f := explanationHarness(t, p)
				f.differentTask = kind == "separate purpose reused"
				f.denyReserve = kind == "no budget"
				f.fail = kind == "outage"
				r := newExposureRoute(f.cfg, "fixture", f.b)
				if r == nil {
					t.Fatal("missing fixture")
				}
				out, e := callExplanation(t, r, "private-host", exposure.StatusReview, func() bool { return kind != "revoked" })
				calls := 0
				if f.fail {
					calls = 1
				}
				if e == nil || out.Assisted || len(f.posts) != calls || len(out.Citations) != 1 {
					t.Fatalf("failure behavior %s", kind)
				}
			}
			f := explanationHarness(t, p)
			delete(f.cfg["exposure_explain"].(map[string]any), "confirm_public_facts_only")
			if newExposureRoute(f.cfg, "fixture", f.b) != nil {
				t.Fatal("missing consent accepted")
			}
		})
	}
	for _, s := range []string{`{"review_focus":"free-form advice"}`, `{"review_focus":"review_sources","private":"extra"}`, `{"review_focus":"review_sources","review_focus":"check_vendor_fix"}`, `{"review_focus":"refresh_evidence"}`} {
		if exposureFocus(s) != "" {
			t.Fatal("unexpected output accepted", s)
		}
	}
}
