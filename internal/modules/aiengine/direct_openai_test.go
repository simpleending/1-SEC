package aiengine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const fictionalOpenAIKey = "sk-proj-fictional-onesec-test-fixture-key"

const openAIFixture = `{"id":"fixture-response","object":"response","status":"completed","model":"gpt-6-luna","store":false,"background":false,"previous_response_id":null,"service_tier":"default","error":null,"incomplete_details":null,"tools":[],"tool_choice":"none","output":[{"id":"fixture-answer","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"{\"status\":\"ready\"}","annotations":[],"logprobs":[]}]}],"usage":{"input_tokens":62,"input_tokens_details":{"cached_tokens":0,"cache_write_tokens":0},"output_tokens":8,"output_tokens_details":{"reasoning_tokens":0},"total_tokens":70}}`

func TestOpenAISyntheticWireOneFixedStatelessRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := prepareOpenAISyntheticRequest(ctx, []byte(fictionalOpenAIKey))
	if err != nil {
		t.Fatal("fixed synthetic request was not prepared")
	}
	sends := 0
	client := &http.Client{Transport: localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		sends++
		defer req.Body.Close()
		if req.Method != http.MethodPost || req.URL.String() != "https://api.openai.com/v1/responses" ||
			req.GetBody != nil || req.Header.Get("Authorization") != "Bearer "+fictionalOpenAIKey ||
			req.Header.Get("Content-Type") != "application/json" ||
			req.Header.Get("Accept") != "application/json" ||
			req.Header.Get("OpenAI-Organization") != "" || req.Header.Get("OpenAI-Project") != "" {
			t.Error("unexpected destination, path, replay or header scope")
		}
		const expect = `{"model":"gpt-6-luna","input":"Return the synthetic status ready.","store":false,"stream":false,"background":false,"max_output_tokens":32,"service_tier":"default","reasoning":{"effort":"none"},"tools":[],"tool_choice":"none","parallel_tool_calls":false,"truncation":"disabled","prompt_cache_options":{"mode":"explicit"},"text":{"format":{"type":"json_schema","name":"one_sec_synthetic_smoke","strict":true,"schema":{"type":"object","properties":{"status":{"type":"string","enum":["ready"]}},"required":["status"],"additionalProperties":false}}}}`
		body, err := io.ReadAll(req.Body)
		if err != nil || string(body) != expect || strings.Contains(string(body), fictionalOpenAIKey) {
			t.Error("request left the fixed private input and schema")
		}
		return localFixtureResponse(http.StatusOK, openAIFixture), nil
	})}
	res, err := client.Do(req)
	if err != nil || !acceptOpenAISyntheticReply(ctx, res) || sends != 1 {
		t.Fatal("the fake transport did not match one complete exchange")
	}
}

func TestOpenAISyntheticWireRejectsUnboundedOrInvalidHeadersBeforeSend(t *testing.T) {
	short, cancelShort := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShort()
	long, cancelLong := context.WithTimeout(context.Background(), time.Minute)
	defer cancelLong()
	stopped, stop := context.WithTimeout(context.Background(), 2*time.Second)
	stop()
	for _, test := range []struct {
		name string
		ctx  context.Context
		key  string
	}{
		{"no context", nil, fictionalOpenAIKey},
		{"no deadline", context.Background(), fictionalOpenAIKey},
		{"long deadline", long, fictionalOpenAIKey},
		{"cancelled", stopped, fictionalOpenAIKey},
		{"missing key", short, ""},
		{"other provider format", short, "sk-other-provider-fixture-value-only"},
		{"malformed header", short, fictionalOpenAIKey + "\r\n"},
		{"oversized key", short, strings.Repeat("k", 257)},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, err := prepareOpenAISyntheticRequest(test.ctx, []byte(test.key))
			if req != nil || err != errOpenAISyntheticPrepare {
				t.Fatal("invalid preparation did not fail closed with a fixed error")
			}
		})
	}
}

func TestOpenAISyntheticWireRefusesWrongIncompleteOrBillableReply(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ok := openAIFixture
	noToolUsage := strings.Replace(ok, `"usage":`, `"metadata":{ },"parallel_tool_calls":false,"prompt_cache_options":{"mode":"explicit","ttl":"30m","comparison_response_id":null},"reasoning":{"effort":"none","summary":null,"context":null},"tool_usage":{"web_search":{"num_requests":0},"image_gen":{"input_tokens":0,"input_tokens_details":{"text_tokens":0,"image_tokens":0},"output_tokens":0,"output_tokens_details":{"text_tokens":0,"image_tokens":0},"total_tokens":0}},"usage":`, 1)
	if !acceptOpenAISyntheticReply(ctx, localFixtureResponse(http.StatusOK, noToolUsage)) {
		t.Fatal("documented zero tool summaries should not reject a fixed text receipt")
	}
	for _, test := range []struct {
		name, old, replacement string
	}{
		{"other model", `"gpt-6-luna"`, `"different-id"`},
		{"ambiguous model", `"model":`, `"Model":"other","model":`},
		{"not completed", `"status":"completed"`, `"status":"incomplete"`},
		{"saved response", `"store":false`, `"store":true`},
		{"unexpected background", `"background":false`, `"background":true`},
		{"prior state", `"previous_response_id":null`, `"previous_response_id":"fixture-other-response"`},
		{"unexpected priority", `"service_tier":"default"`, `"service_tier":"priority"`},
		{"extra tool", `"tools":[]`, `"tools":[{"type":"web_search"}]`},
		{"tool output", `"type":"message"`, `"type":"function_call"`},
		{"not final phase", `"type":"message"`, `"type":"message","phase":"commentary"`},
		{"invalid tool usage", `"usage":`, `"tool_usage":{"web_search":0},"usage":`},
		{"refusal output", `"type":"output_text"`, `"type":"refusal"`},
		{"extra annotation", `"annotations":[]`, `"annotations":[{"type":"fictional"}]`},
		{"unknown content", "ready", "ignored"},
		{"input over guard", `"input_tokens":62`, `"input_tokens":769`},
		{"reasoning tokens", `"reasoning_tokens":0`, `"reasoning_tokens":1`},
		{"unknown envelope bill", `"usage":`, `"novel_bill":1,"usage":`},
		{"unknown output member", `"id":"fixture-answer"`, `"extra_bill":0,"id":"fixture-answer"`},
		{"known envelope wrong-case alias", `"background":false`, `"Prompt_cache_options":null,"background":false`},
		{"unknown nested tool charge", `"usage":`, `"tool_usage":{"web_search":{"num_requests":0,"novel_counter":0}},"usage":`},
		{"changed reasoning mode", `"usage":`, `"reasoning":{"effort":"low"},"usage":`},
		{"changed cache mode", `"usage":`, `"prompt_cache_options":{"mode":"implicit"},"usage":`},
		{"created cache", `"cache_write_tokens":0`, `"cache_write_tokens":1`},
		{"reused cache", `"cached_tokens":0`, `"cached_tokens":1`},
		{"wrong total", `"total_tokens":70`, `"total_tokens":71`},
		{"output over guard", `"output_tokens":8`, `"output_tokens":33`},
		{"separate tool charge", `"usage":`, `"tool_usage":{"web_search":{"num_requests":1}},"usage":`},
		{"unknown running cost", `"total_tokens":70`, `"total_tokens":70,"additional_tokens":1`},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := strings.Replace(ok, test.old, test.replacement, 1)
			if bad == ok {
				t.Fatal("fixture mutation did not apply")
			}
			if acceptOpenAISyntheticReply(ctx, localFixtureResponse(http.StatusOK, bad)) {
				t.Fatal("an unverifiable receipt was accepted")
			}
		})
	}
	res := localFixtureResponse(http.StatusOK, ok)
	res.Header.Set("Content-Type", "text/event-stream")
	if acceptOpenAISyntheticReply(ctx, res) ||
		acceptOpenAISyntheticReply(ctx, localFixtureResponse(http.StatusTooManyRequests, ok)) ||
		acceptOpenAISyntheticReply(ctx, localFixtureResponse(http.StatusOK, ok+strings.Repeat(" ", 8192))) ||
		acceptOpenAISyntheticReply(ctx, nil) {
		t.Fatal("an unbounded or invalid HTTP reply reached the receipt")
	}
}

func TestOpenAISyntheticWireRefusesAReplyAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res := localFixtureResponse(http.StatusOK, openAIFixture)
	res.Body = cancelOpenAISyntheticFixtureReader{res.Body, cancel}
	if acceptOpenAISyntheticReply(ctx, res) {
		t.Fatal("a completed body arriving after cancellation became a success")
	}
}

type cancelOpenAISyntheticFixtureReader struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (r cancelOpenAISyntheticFixtureReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.cancel()
	return n, err
}
