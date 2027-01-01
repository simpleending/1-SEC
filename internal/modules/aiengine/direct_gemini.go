package aiengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	geminiDirectProvider   = "gemini"
	geminiDirectKeyHeader  = "X-Goog-Api-Key"
	geminiDirectModel      = "gemini-4-hydrogen"
	geminiDirectEndpoint   = "https://generativelanguage.googleapis.com/v1beta/models/" + geminiDirectModel + ":generateContent"
	geminiDirectIntent     = "gemini.direct.hydrogen-low-synthetic.v1"
	geminiDirectPurpose    = "triage"
	geminiDirectDeadline   = 5 * time.Second
	geminiDirectInput      = 768
	geminiDirectOutput     = 128
	geminiDirectReplyLimit = 8192
	geminiDirectMaxMicros  = 20_000
)

var (
	errGeminiDirectSyntheticPrepare = errors.New("direct Gemini readiness request not prepared")
	geminiDirectHeaderValue         = regexp.MustCompile("^[a-zA-Z0-9_.-]{24,256}$")
)

// This private handoff stands behind a future issuer, verified paid-project
// account policy and durable reservation. These fields cannot authorize a
// request independently and must never be constructed from UI/config claims.
type geminiDirectAdmission struct {
	providerID, intent, purpose                         string
	paidProjectReviewed, retentionReviewed              bool
	reviewedBillingControl, oneUseReserved              bool
	approvedAt, expiresAt                               time.Time
	reviewedMaxMicros, authorizedMicros, reservedMicros int64
}

func (a geminiDirectAdmission) valid(now, deadline time.Time) bool {
	return a.providerID == geminiDirectProvider && a.intent == geminiDirectIntent && a.purpose == geminiDirectPurpose &&
		a.paidProjectReviewed && a.retentionReviewed && a.reviewedBillingControl && a.oneUseReserved &&
		!a.approvedAt.IsZero() && !now.Before(a.approvedAt) && now.Before(a.expiresAt) &&
		a.expiresAt.Sub(a.approvedAt) <= 15*time.Minute && deadline.After(now) && !deadline.After(a.expiresAt) &&
		deadline.Sub(now) <= geminiDirectDeadline && a.reviewedMaxMicros > 0 &&
		a.reviewedMaxMicros <= a.authorizedMicros && a.authorizedMicros <= geminiDirectMaxMicros &&
		a.reservedMicros == a.authorizedMicros
}

const geminiDirectBody = `{"contents":[{"role":"user","parts":[{"text":"Return the synthetic status ready."}]}],"serviceTier":"standard","store":false,"generationConfig":{"candidateCount":1,"maxOutputTokens":128,"responseMimeType":"application/json","responseSchema":{"type":"OBJECT","properties":{"status":{"type":"STRING","enum":["ready"]}},"required":["status"]},"thinkingConfig":{"thinkingLevel":"LOW","includeThoughts":false}}}`

// This wrapper is reached only after the exact signed grant is durably
// consumed and the installation's paid project and key revision are checked.
func prepareReservedGeminiDirect(ctx context.Context, a directProviderApproval, key []byte) (*http.Request, error) {
	p := a.Pin
	return prepareGeminiDirectSyntheticRequest(ctx, geminiDirectAdmission{
		providerID: p.Scope.Provider, intent: p.RouteID, purpose: p.Scope.Purpose,
		paidProjectReviewed: p.PaidProjectReviewed, retentionReviewed: p.RetentionReviewed,
		reviewedBillingControl: p.IndependentBoundReviewed, oneUseReserved: true,
		approvedAt: time.Unix(a.IssuedUnix, 0), expiresAt: time.Unix(a.ExpiresUnix, 0),
		reviewedMaxMicros: p.ReviewedRequestMicros, authorizedMicros: p.AuthorizedMicros, reservedMicros: p.ReservationMicros,
	}, key)
}

func validGeminiDirectKey(key []byte) bool {
	// Google has multiple key formats. This rejects obviously foreign
	// sk-prefixed providers; format is not a substitute for broker binding.
	return len(key) <= 256 && !bytes.HasPrefix(key, []byte("sk-")) && geminiDirectHeaderValue.Match(key)
}

// prepareGeminiDirectSyntheticRequest only constructs the paid-standard
// fictional triage smoke request. It does not invoke the legacy key manager,
// resolve a protected key, attach it to a worker or send the request.
func prepareGeminiDirectSyntheticRequest(ctx context.Context, a geminiDirectAdmission, key []byte) (*http.Request, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errGeminiDirectSyntheticPrepare
	}
	deadline, ok := ctx.Deadline()
	if !ok || !a.valid(time.Now(), deadline) || !validGeminiDirectKey(key) {
		return nil, errGeminiDirectSyntheticPrepare
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, geminiDirectEndpoint, strings.NewReader(geminiDirectBody))
	if err != nil {
		return nil, errGeminiDirectSyntheticPrepare
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(geminiDirectKeyHeader, string(key))
	return req, nil
}

// The only outcome is a match for the fixed synthetic reply. Successful
// provider text and opaque signatures are never emitted, stored or replayed.
func acceptGeminiDirectSyntheticReply(ctx context.Context, res *http.Response) bool {
	if res == nil || res.Body == nil {
		return false
	}
	defer res.Body.Close()
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if ctx == nil || ctx.Err() != nil || res.StatusCode != http.StatusOK || err != nil || media != "application/json" {
		return false
	}
	data, err := core.ReadBoundedResponse(res.Body, geminiDirectReplyLimit)
	if err != nil || ctx.Err() != nil {
		return false
	}
	r := exactLocalObject(data, "modelVersion", "serviceTier", "store", "continuationToken", "promptFeedback",
		"error", "candidates", "usageMetadata")
	var candidates []json.RawMessage
	if localJSONString(r["modelVersion"]) != geminiDirectModel || localJSONString(r["serviceTier"]) != "standard" ||
		!localFieldEmpty(r["store"], "false") || !localFieldEmpty(r["continuationToken"], "") ||
		!localFieldEmpty(r["error"], "") || !clearGeminiDirectPromptFeedback(r["promptFeedback"]) ||
		json.Unmarshal(r["candidates"], &candidates) != nil || len(candidates) != 1 {
		return false
	}
	c := exactLocalObject(candidates[0], "index", "finishReason", "content", "safetyRatings")
	content := exactLocalObject(c["content"], "role", "parts")
	var parts []json.RawMessage
	if !localFieldEmpty(c["index"], "0") || localJSONString(c["finishReason"]) != "STOP" ||
		!clearGeminiDirectSafetyRatings(c["safetyRatings"]) || localJSONString(content["role"]) != "model" ||
		json.Unmarshal(content["parts"], &parts) != nil || len(parts) != 1 {
		return false
	}
	part := exactLocalObject(parts[0], "text", "thought", "thoughtSignature")
	for name := range part {
		if name != "text" && name != "thought" && name != "thoughtSignature" {
			return false
		}
	}
	text := localJSONString(part["text"])
	if raw := part["thoughtSignature"]; !localFieldEmpty(raw, "") && localJSONString(raw) == "" {
		return false
	}
	if !localFieldEmpty(part["thought"], "false") || len(text) > 64 {
		return false
	}
	ready := exactLocalObject([]byte(text), "status")
	return len(ready) == 1 && localJSONString(ready["status"]) == "ready" &&
		boundedGeminiDirectUsage(r["usageMetadata"], geminiDirectInput, geminiDirectOutput, false) && ctx.Err() == nil
}

func clearGeminiDirectPromptFeedback(raw json.RawMessage) bool {
	if localFieldEmpty(raw, "") {
		return true
	}
	f := exactLocalObject(raw, "blockReason", "blockReasonMessage", "safetyRatings")
	return f != nil && localFieldEmpty(f["blockReason"], "\"BLOCK_REASON_UNSPECIFIED\"") &&
		localFieldEmpty(f["blockReasonMessage"], "\"\"") && clearGeminiDirectSafetyRatings(f["safetyRatings"])
}

func clearGeminiDirectSafetyRatings(raw json.RawMessage) bool {
	if localFieldEmpty(raw, "") {
		return true
	}
	var ratings []json.RawMessage
	if json.Unmarshal(raw, &ratings) != nil {
		return false
	}
	for _, rating := range ratings {
		fields := exactLocalObject(rating, "blocked")
		if fields == nil || !localFieldEmpty(fields["blocked"], "false") {
			return false
		}
	}
	return true
}

// Google keeps longer prompts for a while without being asked, so an answer to a
// repeated one may report tokens from there (cached).
func boundedGeminiDirectUsage(raw json.RawMessage, most, mostOut int64, cached bool) bool {
	names := []string{"promptTokenCount", "candidatesTokenCount", "thoughtsTokenCount", "totalTokenCount",
		"cachedContentTokenCount", "toolUsePromptTokenCount", "promptTokensDetails", "candidatesTokensDetails",
		"cacheTokensDetails", "toolUsePromptTokensDetails"}
	u := exactLocalObject(raw, names...)
	for name := range u {
		if !slices.Contains(names, name) {
			return false
		}
	}
	in, inErr := strconv.ParseInt(string(u["promptTokenCount"]), 10, 64)
	out, outErr := strconv.ParseInt(string(u["candidatesTokenCount"]), 10, 64)
	total, totalErr := strconv.ParseInt(string(u["totalTokenCount"]), 10, 64)
	thought := int64(0)
	if !localFieldEmpty(u["thoughtsTokenCount"], "") {
		var err error
		thought, err = strconv.ParseInt(string(u["thoughtsTokenCount"]), 10, 64)
		if err != nil {
			return false
		}
	}
	// LOW is a reasoning effort, not a promise of zero thought tokens or
	// a pre-billing guarantee. Count them against our observed usage cap.
	return inErr == nil && outErr == nil && totalErr == nil && in > 0 && in <= most &&
		out > 0 && out <= mostOut && thought >= 0 && thought <= mostOut-out &&
		total == in+out+thought && (cached || localFieldEmpty(u["cachedContentTokenCount"], "0")) &&
		localFieldEmpty(u["toolUsePromptTokenCount"], "0") && textOnlyGeminiDirectTokens(u["promptTokensDetails"], in) &&
		textOnlyGeminiDirectTokens(u["candidatesTokensDetails"], out) &&
		(cached || localFieldEmpty(u["cacheTokensDetails"], "[]")) && localFieldEmpty(u["toolUsePromptTokensDetails"], "[]")
}

func textOnlyGeminiDirectTokens(raw json.RawMessage, expected int64) bool {
	if localFieldEmpty(raw, "[]") {
		return true
	}
	var details []json.RawMessage
	if json.Unmarshal(raw, &details) != nil || len(details) != 1 {
		return false
	}
	d := exactLocalObject(details[0], "modality", "tokenCount")
	return len(d) == 2 && localJSONString(d["modality"]) == "TEXT" &&
		string(d["tokenCount"]) == strconv.FormatInt(expected, 10)
}
