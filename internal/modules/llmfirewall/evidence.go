package llmfirewall

import "github.com/1sec-project/1sec/internal/core"

// Evidence implements core.EvidenceReporter.
func (f *Firewall) Evidence() map[string]any {
	return map[string]any{"enforcement_outcomes": f.OutcomeStatus(), "chat_check": f.CheckStatus()}
}

func promptOf(event *core.SecurityEvent) string {
	return firstDetail(event, "prompt", "user_input", "content", "message", "question", "text")
}

func answerOf(event *core.SecurityEvent) string {
	return firstDetail(event, "output", "response", "completion", "answer", "content", "text")
}
