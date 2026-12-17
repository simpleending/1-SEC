package aiengine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const fictionalGeminiKey = "fictional-gemini-project-fixture-key"
const geminiDirectFixtureReply = `{"modelVersion":"gemini-4-hydrogen","serviceTier":"standard","responseId":"fictional-response","candidates":[{"index":0,"finishReason":"STOP","content":{"role":"model","parts":[{"text":"{\"status\":\"ready\"}","thoughtSignature":"ZmljdGlvbmFs"}]}}],"usageMetadata":{"promptTokenCount":79,"candidatesTokenCount":9,"thoughtsTokenCount":27,"cachedContentTokenCount":0,"toolUsePromptTokenCount":0,"totalTokenCount":115,"promptTokensDetails":[{"modality":"TEXT","tokenCount":79}]}}`

func exampleGeminiDirectAdmission(now time.Time) geminiDirectAdmission {
	return geminiDirectAdmission{
		providerID: "gemini", intent: "gemini.direct.hydrogen-low-synthetic.v1", purpose: "triage",
		paidProjectReviewed: true, retentionReviewed: true, reviewedBillingControl: true, oneUseReserved: true,
		reviewedMaxMicros: 2_500, authorizedMicros: 5_000, reservedMicros: 5_000,
		approvedAt: now.Add(-time.Minute), expiresAt: now.Add(time.Minute),
	}
}

func TestGeminiDirectSyntheticWireOneFixedStandardLowRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := prepareGeminiDirectSyntheticRequest(ctx, exampleGeminiDirectAdmission(time.Now()), []byte(fictionalGeminiKey))
	if err != nil {
		t.Fatal("scoped fixture did not prepare the fixed Gemini request")
	}
	sends := 0
	client := &http.Client{Transport: localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		sends++
		defer req.Body.Close()
		if req.Method != http.MethodPost ||
			req.URL.String() != "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent" ||
			req.GetBody != nil || req.Header.Get("X-Goog-Api-Key") != fictionalGeminiKey ||
			req.Header.Get("Authorization") != "" || req.Header.Get("Content-Type") != "application/json" ||
			req.Header.Get("Accept") != "application/json" || req.URL.RawQuery != "" {
			t.Error("unexpected direct route, replay, or header")
		}
		const expected = `{"contents":[{"role":"user","parts":[{"text":"Return the synthetic status ready."}]}],"serviceTier":"standard","store":false,"generationConfig":{"candidateCount":1,"maxOutputTokens":128,"responseMimeType":"application/json","responseSchema":{"type":"OBJECT","properties":{"status":{"type":"STRING","enum":["ready"]}},"required":["status"]},"thinkingConfig":{"thinkingLevel":"LOW","includeThoughts":false}}}`
		body, err := io.ReadAll(req.Body)
		if err != nil || string(body) != expected || strings.Contains(string(body), fictionalGeminiKey) {
			t.Error("request left the exact paid-standard fictional profile")
		}
		return localFixtureResponse(http.StatusOK, geminiDirectFixtureReply), nil
	})}
	res, err := client.Do(req)
	if err != nil || !acceptGeminiDirectSyntheticReply(ctx, res) || sends != 1 {
		t.Fatal("the no-socket fixture did not match one bounded reply")
	}
}

func TestGeminiDirectSyntheticWireRejectsUnknownPaidScopeOrSpendBeforePreparing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	now := time.Now()
	check := func(a geminiDirectAdmission, ctx context.Context, key string) {
		t.Helper()
		req, err := prepareGeminiDirectSyntheticRequest(ctx, a, []byte(key))
		if req != nil || err != errGeminiDirectSyntheticPrepare {
			t.Fatal("invalid handoff did not refuse preparation")
		}
	}
	for _, test := range []struct {
		name string
		edit func(*geminiDirectAdmission)
	}{
		{"unknown", func(a *geminiDirectAdmission) { *a = geminiDirectAdmission{} }},
		{"foreign provider", func(a *geminiDirectAdmission) { a.providerID, a.intent = "openrouter", "1sec.openrouter.synthetic.v1" }},
		{"other purpose", func(a *geminiDirectAdmission) { a.purpose = "deep_analysis" }},
		{"free or unverified project", func(a *geminiDirectAdmission) { a.paidProjectReviewed = false }},
		{"retention unknown", func(a *geminiDirectAdmission) { a.retentionReviewed = false }},
		{"unknown billing control", func(a *geminiDirectAdmission) { a.reviewedBillingControl = false }},
		{"unknown worst case", func(a *geminiDirectAdmission) { a.reviewedMaxMicros = 0 }},
		{"worst case above authorized", func(a *geminiDirectAdmission) { a.reviewedMaxMicros = a.authorizedMicros + 1 }},
		{"unreserved", func(a *geminiDirectAdmission) { a.oneUseReserved = false }},
		{"partial reservation", func(a *geminiDirectAdmission) { a.reservedMicros-- }},
		{"over ceiling", func(a *geminiDirectAdmission) { a.authorizedMicros, a.reservedMicros = 20_001, 20_001 }},
		{"expired", func(a *geminiDirectAdmission) { a.expiresAt = now.Add(-time.Second) }},
		{"future approval", func(a *geminiDirectAdmission) { a.approvedAt = now.Add(time.Second) }},
		{"deadline past expiry", func(a *geminiDirectAdmission) { a.expiresAt = now.Add(time.Second) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := exampleGeminiDirectAdmission(now)
			test.edit(&a)
			check(a, ctx, fictionalGeminiKey)
		})
	}
	check(exampleGeminiDirectAdmission(now), context.Background(), fictionalGeminiKey)
	check(exampleGeminiDirectAdmission(now), ctx, fictionalGeminiKey+"\r\n")
	cancel()
	check(exampleGeminiDirectAdmission(now), ctx, fictionalGeminiKey)
}

func TestGeminiDirectSyntheticWireCountsThoughtsAndRejectsUnverifiedReplies(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ok := geminiDirectFixtureReply
	for _, test := range []struct {
		name, from, to string
	}{
		{"different model", `"gemini-4-hydrogen"`, `"gemini-4-neon"`},
		{"ambiguous model", `"modelVersion":`, `"ModelVersion":"other","modelVersion":`},
		{"other billing class", `"serviceTier":"standard"`, `"serviceTier":"priority"`},
		{"unexpected storage echo", `"responseId":`, `"store":true,"responseId":`},
		{"continuation", `"responseId":`, `"continuationToken":"fictional-next","responseId":`},
		{"noncomplete", `"finishReason":"STOP"`, `"finishReason":"MAX_TOKENS"`},
		{"prompt blocked", `"responseId":`, `"promptFeedback":{"blockReason":"SAFETY"},"responseId":`},
		{"candidate blocked", `"finishReason":`, `"safetyRatings":[{"blocked":true}],"finishReason":`},
		{"thought text", `"thoughtSignature":`, `"thought":true,"thoughtSignature":`},
		{"extra function", `"thoughtSignature":`, `"functionCall":{"name":"fictional"},"thoughtSignature":`},
		{"unknown reply part", `"thoughtSignature":`, `"inlineData":{},"thoughtSignature":`},
		{"malformed opaque metadata", `"thoughtSignature":"ZmljdGlvbmFs"`, `"thoughtSignature":{}`},
		{"unexpected JSON key", `"text":"{\"status\":\"ready\"}"`, `"text":"{\"status\":\"ready\",\"other\":0}"`},
		{"thoughts unaccounted", `"totalTokenCount":115`, `"totalTokenCount":88`},
		{"combined billed output exceeds cap", `"thoughtsTokenCount":27,"cachedContentTokenCount":0,"toolUsePromptTokenCount":0,"totalTokenCount":115`, `"thoughtsTokenCount":120,"cachedContentTokenCount":0,"toolUsePromptTokenCount":0,"totalTokenCount":208`},
		{"cache use", `"cachedContentTokenCount":0`, `"cachedContentTokenCount":1`},
		{"tool charged", `"toolUsePromptTokenCount":0`, `"toolUsePromptTokenCount":1`},
		{"unknown metered field", `"totalTokenCount":115`, `"totalTokenCount":115,"extraTokens":1`},
		{"unexpected input modality", `"modality":"TEXT"`, `"modality":"IMAGE"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := strings.Replace(ok, test.from, test.to, 1)
			if bad == ok || acceptGeminiDirectSyntheticReply(ctx, localFixtureResponse(http.StatusOK, bad)) {
				t.Fatal("unverifiable or no-op fixture was accepted")
			}
		})
	}
	if acceptGeminiDirectSyntheticReply(ctx, localFixtureResponse(http.StatusTooManyRequests, ok)) ||
		acceptGeminiDirectSyntheticReply(ctx, localFixtureResponse(http.StatusOK, ok+strings.Repeat(" ", 8192))) {
		t.Fatal("a denied or oversized response became a success")
	}
	res := localFixtureResponse(http.StatusOK, ok)
	res.Header.Set("Content-Type", "text/event-stream")
	if acceptGeminiDirectSyntheticReply(ctx, res) {
		t.Fatal("unexpected SSE framing was accepted")
	}
	cancel()
	if acceptGeminiDirectSyntheticReply(ctx, localFixtureResponse(http.StatusOK, ok)) {
		t.Fatal("a cancelled context accepted a response")
	}
}
