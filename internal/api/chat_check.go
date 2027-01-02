package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/1sec-project/1sec/internal/modules/llmfirewall"
)

const (
	chatCheckPath = "/api/v1/chat/check"
	// liteLLMPath is fixed by LiteLLM's generic guardrail API.
	liteLLMPath = "/beta/litellm_basic_guardrail_api"
	// These are set in the configuration of LiteLLM, so the person who chats
	// cannot change them.
	appHeader     = "X-OneSec-App"
	targetHeader  = "X-OneSec-Output-Target"
	callerHeader  = "X-OneSec-Caller" // "application" means that only the owner's own program uses the gateway
	chatCheckBody = 4 << 20           // a long conversation; LiteLLM sends the text of it twice
	chatFilesBody = 24 << 20          // the same with pictures or documents
	// A gateway sends the messages of all its users from one address.
	chatChecksPerSecond = 2000
	agentCallPath       = "/api/v1/agents/call"
	agentCallsPerSecond = 2000 // many sessions and agents on one computer
)

// largeChats bounds the memory for requests with pictures or documents. The
// files live until the answer is written, and so does the place.
var largeChats = make(chan struct{}, 2)

const largeChatWait = 5 * time.Second

func isLargeChat(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == liteLLMPath && r.ContentLength > chatCheckBody && r.ContentLength <= chatFilesBody
}

// placeForLargeChat waits for a place. When it returns false it has answered
// already, or nobody waits for an answer.
func placeForLargeChat(w http.ResponseWriter, r *http.Request) (leave func(), ok bool) {
	if !isLargeChat(r) {
		return func() {}, true
	}
	wait := time.NewTimer(largeChatWait)
	defer wait.Stop()
	select {
	case largeChats <- struct{}{}:
		return func() { <-largeChats }, true
	case <-wait.C:
		w.Header().Set("Cache-Control", "no-store")
		writeError(w, http.StatusServiceUnavailable, "busy", "too many chats with large files at the same time")
	case <-r.Context().Done():
	}
	return nil, false
}

func isChatCheck(path string) bool { return path == chatCheckPath || path == liteLLMPath }

// ownRates gives the chat checks and the agent calls limits of their own, so
// that other requests from the same address cannot use them up.
func ownRates(next http.Handler, general http.Handler) http.Handler {
	checks := rateLimitMiddleware(next, chatChecksPerSecond)
	calls := rateLimitMiddleware(next, agentCallsPerSecond)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isChatCheck(r.URL.Path) {
			checks.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == agentCallPath {
			calls.ServeHTTP(w, r)
			return
		}
		general.ServeHTTP(w, r)
	})
}

func (s *Server) chatFirewall() *llmfirewall.Firewall {
	mod, ok := s.engine.Registry.Get(llmfirewall.ModuleName)
	firewall, isFirewall := mod.(*llmfirewall.Firewall)
	if !ok || !isFirewall || !s.engine.Config.IsModuleEnabled(llmfirewall.ModuleName) {
		return nil
	}
	return firewall
}

// readChatCheck reads one bounded JSON value. When it returns false it has
// answered already.
func (s *Server) readChatCheck(w http.ResponseWriter, r *http.Request, body any, strict bool) bool {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return false
	}
	most, limit := int64(chatCheckBody), "4 MiB"
	if isLargeChat(r) { // and has a place
		most = chatFilesBody
	}
	if r.URL.Path == liteLLMPath {
		limit = "24 MiB"
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, most))
	if strict {
		decoder.DisallowUnknownFields()
	}
	err := decoder.Decode(body)
	if err == nil && decoder.Decode(new(any)) != io.EOF {
		err = errors.New("expected exactly one request")
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		status := http.StatusRequestEntityTooLarge
		if r.URL.Path == liteLLMPath {
			status = http.StatusServiceUnavailable // for this its unreachable_fallback decides
		}
		writeError(w, status, "body_too_large", "a chat check holds at most "+limit)
		return false
	}
	if err != nil {
		// The message of the decoder can name a field, never a value.
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid chat check: expected one JSON object with the documented fields")
		return false
	}
	return true
}

func (s *Server) runChatCheck(w http.ResponseWriter, r *http.Request, request llmfirewall.CheckRequest) (reply llmfirewall.CheckReply, ok bool) {
	firewall := s.chatFirewall()
	if firewall == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the llm_firewall module is off")
		return reply, false
	}
	sum := sha256.Sum256([]byte(requestAPIKey(r)))
	request.Caller = hex.EncodeToString(sum[:])
	reply, err := firewall.Check(r.Context(), request)
	switch {
	case errors.Is(err, llmfirewall.ErrCheckOff):
		writeError(w, http.StatusServiceUnavailable, "unavailable", err.Error())
		return reply, false
	case errors.Is(err, llmfirewall.ErrTooManyMessages) && r.URL.Path == liteLLMPath:
		writeError(w, http.StatusServiceUnavailable, "too_many_messages", err.Error()) // its unreachable_fallback decides
		return reply, false
	case err != nil:
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return reply, false
	}
	return reply, true
}

func (s *Server) handleChatCheck(w http.ResponseWriter, r *http.Request) {
	var request llmfirewall.CheckRequest
	if !s.readChatCheck(w, r, &request, true) {
		return
	}
	reply, ok := s.runChatCheck(w, r, request)
	if !ok {
		return
	}
	status := http.StatusOK
	if reply.Failed() {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, reply)
}

// liteLLMRequest holds the fields of LiteLLM's generic guardrail API that are
// used here. Other fields are allowed: newer versions add some.
type liteLLMRequest struct {
	Texts      []string `json:"texts"`
	Images     []string `json:"images"`
	InputType  string   `json:"input_type"`
	CallID     string   `json:"litellm_call_id"`
	TraceID    string   `json:"litellm_trace_id"`
	Model      string   `json:"model"`
	Structured []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"structured_messages"`
	ToolCalls []struct {
		Function struct {
			Arguments string `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
	// Written by the proxy. The field additional_provider_specific_params is not
	// read: the person who sends the chat can change it. The end user is the field
	// "user" of that person's request or a header of it, so it is no name to trust.
	Caller struct {
		UserID    string `json:"user_api_key_user_id"`
		EndUserID string `json:"user_api_key_end_user_id"`
		KeyHash   string `json:"user_api_key_hash"`
		KeyAlias  string `json:"user_api_key_alias"`
		TeamID    string `json:"user_api_key_team_id"`
		TeamAlias string `json:"user_api_key_team_alias"`
	} `json:"request_data"`
}

type liteLLMReply struct {
	Action        string   `json:"action"`
	BlockedReason string   `json:"blocked_reason,omitempty"`
	Texts         []string `json:"texts,omitempty"`
	// Holdback is how many letters at the end of each text may still change when
	// more of a streamed answer arrives.
	Holdback []int `json:"stream_holdback_chars,omitempty"`
}

func (s *Server) handleLiteLLM(w http.ResponseWriter, r *http.Request) {
	leave, ok := placeForLargeChat(w, r)
	if !ok {
		return
	}
	defer leave()
	var body liteLLMRequest
	if !s.readChatCheck(w, r, &body, false) {
		return
	}
	letters := 0
	for _, text := range body.Texts {
		letters += len(text)
	}
	if letters > chatCheckBody/2 { // only files may make a request larger
		writeError(w, http.StatusServiceUnavailable, "body_too_large", "a chat check holds at most 2 MiB of text")
		return
	}
	fromApplication := strings.EqualFold(r.Header.Get(callerHeader), "application")
	user := firstOf(body.Caller.UserID, body.Caller.KeyHash, body.Caller.EndUserID)
	if fromApplication {
		user = firstOf(body.Caller.EndUserID, user)
	}
	request := llmfirewall.CheckRequest{RequestID: firstOf(body.CallID), SessionID: firstOf(body.TraceID), UserID: user, OpenRoles: !fromApplication,
		App: r.Header.Get(appHeader), Target: r.Header.Get(targetHeader), Model: firstOf(body.Model), Team: firstOf(body.Caller.TeamAlias, body.Caller.TeamID), KeyName: firstOf(body.Caller.KeyAlias, body.Caller.KeyHash)}
	switch body.InputType {
	case "request":
		request.Direction = "prompt"
	case "response":
		request.Direction = "answer"
	default:
		writeError(w, http.StatusBadRequest, "invalid_request", "input_type must be request or response")
		return
	}
	roles := body.roles()
	for i, text := range body.Texts {
		role := "assistant"
		if request.Direction == "prompt" {
			role = roles[i]
		}
		request.Messages = append(request.Messages, llmfirewall.CheckMessage{Role: role, Text: text})
	}
	if request.Direction == "answer" {
		for _, call := range body.ToolCalls {
			if call.Function.Arguments != "" {
				request.Messages = append(request.Messages, llmfirewall.CheckMessage{Role: "assistant", Text: call.Function.Arguments, Fixed: true})
			}
		}
	}
	if request.Direction == "prompt" {
		request.Files, request.FilesLeft = body.files()
	}
	if len(request.Messages)+len(request.Files)+request.FilesLeft == 0 {
		writeJSON(w, http.StatusOK, liteLLMReply{Action: "NONE"}) // only tool calls
		return
	}
	reply, ok := s.runChatCheck(w, r, request)
	if !ok {
		return
	}
	if reply.Failed() {
		// LiteLLM has its own setting for this case: unreachable_fallback.
		writeError(w, http.StatusServiceUnavailable, "no_result", "the chat check gave no result: "+reply.Unchecked)
		return
	}
	answer := liteLLMReply{Action: "NONE"}
	if reply.Texts != nil {
		answer = liteLLMReply{Action: "GUARDRAIL_INTERVENED", Texts: reply.Texts[:len(body.Texts)]}
	}
	if request.Direction == "answer" {
		answer.Holdback = reply.Held[:min(len(reply.Held), len(body.Texts))]
	}
	if reply.Verdict == "block" {
		answer = liteLLMReply{Action: "BLOCKED", BlockedReason: blockedReason(reply)}
	}
	writeJSON(w, http.StatusOK, answer)
}

// firstOf returns the first name that is there, and a hash of one that is too
// long to keep.
func firstOf(names ...string) string {
	for _, name := range names {
		switch {
		case name == "":
		case len(name) > 200 || strings.ContainsFunc(name, unicode.IsControl):
			sum := sha256.Sum256([]byte(name))
			return hex.EncodeToString(sum[:])
		default:
			return name
		}
	}
	return ""
}

// blockedReason goes to the person who wrote the message, so it names only the
// kind of problem.
func blockedReason(reply llmfirewall.CheckReply) string {
	var groups []string
	earlier := true
	for _, reason := range reply.Reasons {
		if reason.Action == "block" {
			earlier = earlier && reason.Earlier
			if !slices.Contains(groups, reason.Group) {
				groups = append(groups, reason.Group)
			}
		}
	}
	if len(groups) == 0 {
		return "1-SEC could not check this message completely"
	}
	if earlier {
		return "1-SEC stopped this message because of an earlier one in the same chat: " + strings.Join(groups, ", ") + ". Remove that message or start a new chat"
	}
	return "1-SEC stopped this message: " + strings.Join(groups, ", ")
}

// roles finds the part that each text plays. LiteLLM sends the texts of all
// messages in order. If that does not add up, every text counts as the user's.
func (b liteLLMRequest) roles() []string {
	roles := make([]string, 0, len(b.Texts))
	for _, message := range b.Structured {
		role := map[string]string{"system": "system", "developer": "system", "assistant": "assistant", "tool": "context", "function": "context"}[message.Role]
		if role == "" {
			role = "user"
		}
		var text string
		var parts []struct {
			Text *string `json:"text"`
		}
		if json.Unmarshal(message.Content, &text) == nil && string(message.Content) != "null" {
			parts = append(parts, struct {
				Text *string `json:"text"`
			}{&text})
		} else {
			_ = json.Unmarshal(message.Content, &parts)
		}
		for _, part := range parts {
			if part.Text == nil {
				continue
			}
			if len(roles) == len(b.Texts) || b.Texts[len(roles)] != *part.Text {
				return everyUser(len(b.Texts))
			}
			roles = append(roles, role)
		}
	}
	if len(roles) != len(b.Texts) {
		return everyUser(len(b.Texts))
	}
	return roles
}

func everyUser(n int) []string {
	roles := make([]string, n)
	for i := range roles {
		roles[i] = "user"
	}
	return roles
}
