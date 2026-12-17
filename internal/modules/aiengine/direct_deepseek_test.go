package aiengine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const fictionalDeepSeekKey = "sk-fictional-deepseek-direct-fixture"
const deepSeekDirectFixture = `{"id":"fixture","object":"chat.completion","created":1793084842,"model":"deepseek-flash","system_fingerprint":"fixture-backend-not-revision","choices":[{"index":0,"message":{"role":"assistant","content":"{\"status\":\"ready\"}"},"logprobs":null,"finish_reason":"stop"}],"usage":{"prompt_tokens":53,"completion_tokens":8,"total_tokens":61,"prompt_tokens_details":{"cached_tokens":0},"prompt_cache_hit_tokens":0,"prompt_cache_miss_tokens":53}}`

func deepSeekDirectFixtureAdmission(now time.Time) deepSeekDirectAdmission {
	return deepSeekDirectAdmission{providerID: "deepseek", intent: "deepseek.direct.alias-synthetic.v1",
		retentionReviewed: true, dedicatedCapVerified: true, oneUseReserved: true,
		approvedAt: now.Add(-time.Minute), expiresAt: now.Add(time.Minute),
		authorizedMicros: 5_000, reservedMicros: 5_000, reviewedMaxChargeMicros: 320}
}

func TestDeepSeekDirectSyntheticWireOneExplicitAliasOnlyRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := prepareDeepSeekDirectSyntheticRequest(ctx, deepSeekDirectFixtureAdmission(time.Now()), []byte(fictionalDeepSeekKey))
	if err != nil {
		t.Fatal("scoped fake admission did not prepare the fixed request")
	}
	sends := 0
	client := &http.Client{Transport: localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		sends++
		defer req.Body.Close()
		if req.Method != http.MethodPost || req.URL.String() != "https://api.deepseek.com/chat/completions" ||
			req.GetBody != nil || req.Header.Get("Authorization") != "Bearer "+fictionalDeepSeekKey ||
			req.Header.Get("Accept") != "application/json" || req.Header.Get("Content-Type") != "application/json" ||
			req.Header.Get("X-OpenRouter-Metadata") != "" {
			t.Error("unexpected direct destination, authorization or replay")
		}
		const expected = `{"model":"deepseek-flash","messages":[{"role":"user","content":"For this fictional connectivity check return JSON exactly: {\"status\":\"ready\"}."}],"thinking":{"type":"disabled"},"response_format":{"type":"json_object"},"max_tokens":32,"stream":false}`
		body, err := io.ReadAll(req.Body)
		if err != nil || string(body) != expected || strings.Contains(string(body), fictionalDeepSeekKey) {
			t.Error("unexpected prompt, request parameters or credential placement")
		}
		return localFixtureResponse(http.StatusOK, deepSeekDirectFixture), nil
	})}
	res, err := client.Do(req)
	if err != nil || inspectDeepSeekDirectSyntheticReply(ctx, res) != deepSeekDirectAliasReplyOnly || sends != 1 {
		t.Fatal("a single valid wire fixture did not resolve to the alias-only receipt")
	}
}

func TestDeepSeekDirectSyntheticWireRefusesUnverifiedPreconditions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	now := time.Now()
	ok := deepSeekDirectFixtureAdmission(now)
	check := func(a deepSeekDirectAdmission, ctx context.Context, key string) {
		t.Helper()
		req, err := prepareDeepSeekDirectSyntheticRequest(ctx, a, []byte(key))
		if req != nil || err != errDeepSeekDirectSyntheticPrepare {
			t.Fatal("unverified direct admission did not fail generically before preparation")
		}
	}
	for _, test := range []struct {
		name string
		edit func(*deepSeekDirectAdmission)
	}{
		{"unknown", func(a *deepSeekDirectAdmission) { *a = deepSeekDirectAdmission{} }},
		{"OpenRouter authority", func(a *deepSeekDirectAdmission) {
			a.providerID, a.intent = "openrouter", "1sec.openrouter.synthetic.v1"
		}},
		{"alias not accepted", func(a *deepSeekDirectAdmission) { a.intent = "deepseek.direct.pinned-revision" }},
		{"unknown retention", func(a *deepSeekDirectAdmission) { a.retentionReviewed = false }},
		{"unverified hard cap", func(a *deepSeekDirectAdmission) { a.dedicatedCapVerified = false }},
		{"no durable reservation", func(a *deepSeekDirectAdmission) { a.oneUseReserved = false }},
		{"expired", func(a *deepSeekDirectAdmission) { a.expiresAt = now.Add(-time.Second) }},
		{"future approval", func(a *deepSeekDirectAdmission) { a.approvedAt = now.Add(time.Second) }},
		{"deadline runs past approval", func(a *deepSeekDirectAdmission) { a.expiresAt = now.Add(time.Second) }},
		{"under-reserved", func(a *deepSeekDirectAdmission) { a.reservedMicros = a.authorizedMicros - 1 }},
		{"unknown worst case", func(a *deepSeekDirectAdmission) { a.reviewedMaxChargeMicros = 0 }},
		{"worst case not covered", func(a *deepSeekDirectAdmission) { a.reviewedMaxChargeMicros = a.authorizedMicros + 1 }},
		{"over scope ceiling", func(a *deepSeekDirectAdmission) { a.authorizedMicros, a.reservedMicros = 20_001, 20_001 }},
		{"too long", func(a *deepSeekDirectAdmission) { a.expiresAt = now.Add(time.Hour) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := ok
			test.edit(&a)
			check(a, ctx, fictionalDeepSeekKey)
		})
	}
	check(ok, context.Background(), fictionalDeepSeekKey)
	check(ok, ctx, fictionalOpenAIKey)
	check(ok, ctx, fictionalDeepSeekKey+"\r\n")
	cancel()
	check(ok, ctx, fictionalDeepSeekKey)
}

func TestDeepSeekDirectSyntheticWireNeverAttestsTheExactRevision(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ok := deepSeekDirectFixture
	// A fingerprint or a discounted cached token cannot attest model revision
	// or privacy. Even this perfectly formed reply can only be alias evidence.
	similar := strings.Replace(ok, "fixture-backend-not-revision", "DeepSeek-V4.1-Flash-1214", 1)
	discounted := strings.NewReplacer(`"cached_tokens":0`, `"cached_tokens":4`, `"prompt_cache_hit_tokens":0`, `"prompt_cache_hit_tokens":4`, `"prompt_cache_miss_tokens":53`, `"prompt_cache_miss_tokens":49`).Replace(similar)
	if inspectDeepSeekDirectSyntheticReply(ctx, localFixtureResponse(http.StatusOK, discounted)) != deepSeekDirectAliasReplyOnly {
		t.Fatal("valid cache accounting or opaque fingerprint changed the alias-only classification")
	}
	for _, test := range []struct {
		name, from, to string
	}{
		{"direct version claim", `"model":"deepseek-flash"`, `"model":"DeepSeek-V4.1-Flash-1214"`},
		{"router model ID", `"model":"deepseek-flash"`, `"model":"deepseek/deepseek-v4.1-flash-1214"`},
		{"ambiguous revision", `"model":`, `"Model":"another","model":`},
		{"wrong choice", `"index":0`, `"index":1`},
		{"not complete", `"finish_reason":"stop"`, `"finish_reason":"length"`},
		{"content filtered", `"finish_reason":"stop"`, `"finish_reason":"content_filter"`},
		{"tool content", `"message":{`, `"message":{"tool_calls":[{}],`},
		{"server tool context", `"message":{`, `"message":{"server_tool_calls":[{}],`},
		{"annotations present", `"message":{`, `"message":{"annotations":[{}],`},
		{"external title", `"message":{`, `"message":{"title":"untrusted fixture",`},
		{"unknown billed envelope", `"usage":`, `"unreviewed_bill":0,"usage":`},
		{"thought content", `"message":{`, `"message":{"reasoning_content":"fictional-extra",`},
		{"blank JSON", `"content":"{\"status\":\"ready\"}"`, `"content":"   "`},
		{"added JSON key", `"content":"{\"status\":\"ready\"}"`, `"content":"{\"status\":\"ready\",\"other\":0}"`},
		{"wrong total", `"total_tokens":61`, `"total_tokens":62`},
		{"incorrect cache counts", `"prompt_cache_miss_tokens":53`, `"prompt_cache_miss_tokens":54`},
		{"overlong output", `"completion_tokens":8`, `"completion_tokens":33`},
		{"thinking billed", `"total_tokens":61`, `"total_tokens":61,"completion_tokens_details":{"reasoning_tokens":1}`},
		{"tool billed", `"total_tokens":61`, `"total_tokens":61,"server_tool_use":{"tool_fetch":1}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := strings.Replace(ok, test.from, test.to, 1)
			if bad == ok || inspectDeepSeekDirectSyntheticReply(ctx, localFixtureResponse(http.StatusOK, bad)) != deepSeekDirectReplyRejected {
				t.Fatal("invalid fixture or unverified reply")
			}
		})
	}
	if inspectDeepSeekDirectSyntheticReply(ctx, localFixtureResponse(http.StatusTooManyRequests, ok)) != deepSeekDirectReplyRejected ||
		inspectDeepSeekDirectSyntheticReply(ctx, localFixtureResponse(http.StatusOK, ok+strings.Repeat(" ", 8192))) != deepSeekDirectReplyRejected {
		t.Fatal("unbounded or rejected reply reached the alias receipt")
	}
	cancel()
	if inspectDeepSeekDirectSyntheticReply(ctx, localFixtureResponse(http.StatusOK, ok)) != deepSeekDirectReplyRejected {
		t.Fatal("cancelled context accepted a reply")
	}
}
