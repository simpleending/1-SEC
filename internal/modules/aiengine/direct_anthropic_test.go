package aiengine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const fictionalAnthropicKey = "sk-ant-api03-fictional-do-not-send-fixture-key"

const anthropicFixture = `{"type":"message","id":"fixture-message","role":"assistant","model":"claude-haiku-5-5","stop_reason":"end_turn","stop_details":null,"container":null,"content":[{"type":"text","text":"{\"status\":\"ready\"}","citations":null}],"usage":{"input_tokens":63,"output_tokens":8,"cache_read_input_tokens":0,"cache_creation_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0},"output_tokens_details":{"thinking_tokens":0},"server_tool_use":{"web_fetch_requests":0,"web_search_requests":0},"service_tier":"standard","speed":"standard","inference_geo":"global"}}`

func TestAnthropicSyntheticWireUsesOnlyOneFixedDocumentedMessage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := prepareAnthropicSyntheticRequest(ctx, []byte(fictionalAnthropicKey))
	if err != nil {
		t.Fatal("fixed synthetic request was not prepared")
	}
	var sends int
	client := &http.Client{Transport: localRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		sends++
		defer req.Body.Close()
		if req.Method != http.MethodPost || req.URL.String() != "https://api.anthropic.com/v1/messages" ||
			req.GetBody != nil || req.Header.Get("Authorization") != "Bearer "+fictionalAnthropicKey ||
			req.Header.Get("Anthropic-Version") != "2026-10-21" ||
			req.Header.Get("Content-Type") != "application/json" ||
			req.Header.Get("Accept") != "application/json" || req.Header.Get("X-Api-Key") != "" ||
			req.Header.Get("Anthropic-Workspace-Id") != "" {
			t.Error("unexpected request origin, version, replay or credential shape")
		}
		body, err := io.ReadAll(req.Body)
		const expect = `{"model":"claude-haiku-5-5","max_tokens":32,"stream":false,"service_tier":"standard_only","thinking":{"type":"disabled"},"messages":[{"role":"user","content":"Return the synthetic status ready."}],"output_config":{"effort":"low","format":{"type":"json_schema","schema":{"type":"object","properties":{"status":{"type":"string","enum":["ready"]}},"required":["status"],"additionalProperties":false}}}}`
		compact := strings.Join(strings.FieldsFunc(string(body), func(r rune) bool { return r == '\r' || r == '\n' || r == '\t' }), "")
		if err != nil || compact != expect || strings.Contains(string(body), fictionalAnthropicKey) {
			t.Error("fixture left the fixed prompt or schema")
		}
		return localFixtureResponse(http.StatusOK, anthropicFixture), nil
	})}
	res, err := client.Do(req)
	if err != nil || !acceptAnthropicSyntheticReply(ctx, res) || sends != 1 {
		t.Fatal("fixture did not match one fixed wire exchange")
	}
}

func TestAnthropicSyntheticWireRequiresBoundedContextAndSafeHeader(t *testing.T) {
	short, cancelShort := context.WithTimeout(context.Background(), time.Second)
	defer cancelShort()
	long, cancelLong := context.WithTimeout(context.Background(), time.Minute)
	defer cancelLong()
	cancelled, cancel := context.WithTimeout(context.Background(), time.Second)
	cancel()
	for _, test := range []struct {
		name string
		ctx  context.Context
		key  string
	}{
		{"nil", nil, fictionalAnthropicKey},
		{"unbounded", context.Background(), fictionalAnthropicKey},
		{"too much time", long, fictionalAnthropicKey},
		{"cancelled", cancelled, fictionalAnthropicKey},
		{"missing", short, ""},
		{"foreign provider credential", short, fictionalOpenAIKey},
		{"malformed header", short, fictionalAnthropicKey + "\r\n"},
		{"oversize credential", short, strings.Repeat("k", 257)},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, err := prepareAnthropicSyntheticRequest(test.ctx, []byte(test.key))
			if req != nil || err != errAnthropicSyntheticPrepare {
				t.Fatal("unbounded or malformed preparation was not declined generically")
			}
		})
	}
}

func TestAnthropicSyntheticWireRejectsInvalidReplyWithoutUsingText(t *testing.T) {
	ok := anthropicFixture
	for _, test := range []struct {
		name, body string
		status     int
	}{
		{"HTTP rejected", ok, http.StatusTooManyRequests},
		{"different model", strings.Replace(ok, "claude-haiku-5-5", "other-model", 1), http.StatusOK},
		{"ambiguous model", strings.Replace(ok, "\"model\":", "\"MODEL\":\"other-model\",\"model\":", 1), http.StatusOK},
		{"refusal", strings.Replace(ok, "end_turn", "refusal", 1), http.StatusOK},
		{"content cut off", strings.Replace(ok, "end_turn", "max_tokens", 1), http.StatusOK},
		{"container", strings.Replace(ok, "\"container\":null", "\"container\":{}", 1), http.StatusOK},
		{"tool use", strings.Replace(ok, "\"type\":\"text\"", "\"type\":\"tool_use\"", 1), http.StatusOK},
		{"unexpected output", strings.Replace(ok, "ready", "different", 1), http.StatusOK},
		{"tool charge", strings.Replace(ok, "\"web_search_requests\":0", "\"web_search_requests\":1", 1), http.StatusOK},
		{"writing cache", strings.Replace(ok, "\"cache_creation_input_tokens\":0", "\"cache_creation_input_tokens\":1", 1), http.StatusOK},
		{"thinking tokens", strings.Replace(ok, "\"thinking_tokens\":0", "\"thinking_tokens\":1", 1), http.StatusOK},
		{"billed output above budget", strings.Replace(ok, "\"output_tokens\":8", "\"output_tokens\":33", 1), http.StatusOK},
		{"unexpected service tier", strings.Replace(ok, "\"service_tier\":\"standard\"", "\"service_tier\":\"priority\"", 1), http.StatusOK},
		{"unknown envelope charge", strings.Replace(ok, `"usage":`, `"unreviewed_charge":0,"usage":`, 1), http.StatusOK},
		{"unknown output block charge", strings.Replace(ok, `"type":"text"`, `"type":"text","unreviewed_charge":null`, 1), http.StatusOK},
		{"unknown nested usage field even when zero", strings.Replace(ok, `"thinking_tokens":0`, `"thinking_tokens":0,"unknown_tokens":0`, 1), http.StatusOK},
		{"ambiguous tool counter", strings.Replace(ok, `"web_search_requests":0`, `"WEB_SEARCH_REQUESTS":1,"web_search_requests":0`, 1), http.StatusOK},
		{"null recognized tool count", strings.Replace(ok, `"web_search_requests":0`, `"web_search_requests":null`, 1), http.StatusOK},
		{"different billed geography", strings.Replace(ok, `"inference_geo":"global"`, `"inference_geo":"us"`, 1), http.StatusOK},
		{"oversized", ok + strings.Repeat(" ", 8192), http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			if acceptAnthropicSyntheticReply(context.Background(), localFixtureResponse(test.status, test.body)) {
				t.Fatal("the unsafe or incomplete envelope was accepted")
			}
		})
	}
	res := localFixtureResponse(http.StatusOK, ok)
	res.Header.Set("Content-Type", "text/html")
	if acceptAnthropicSyntheticReply(context.Background(), res) || acceptAnthropicSyntheticReply(context.Background(), nil) {
		t.Fatal("an untyped response reached the receipt")
	}
}

func TestAnthropicSyntheticWireRejectsLateBody(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := localFixtureResponse(http.StatusOK, anthropicFixture)
	r.Body = cancelOpenAISyntheticFixtureReader{r.Body, cancel}
	if acceptAnthropicSyntheticReply(ctx, r) {
		t.Fatal("a response arriving after cancellation was accepted")
	}
}
