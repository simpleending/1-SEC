package main

import (
	"bytes"
	"context"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
	"strings"
	"testing"
)

func TestOfflineProviderSettings(t *testing.T) {
	for _, provider := range []string{"openai", "anthropic", "gemini", "deepseek"} {
		for reason, want := range map[string]string{"provider_access_denied": "403", "provider_payment_required": "402", "provider_limit_reported": "429", "provider_temporarily_unavailable": "temporarily", "provider_reply_rejected": "could not verify", "credential_rejected": "credential", "model_not_listed": "did not list", "inference_not_tested": "Metadata only"} {
			var out bytes.Buffer
			count := 0
			handled, err := runDirectProviderSettings([]string{directProviderSettingsArg, provider, "triage"}, &out, func(ctx context.Context, purpose aiengine.DirectAdvisoryPurpose, name string) aiengine.DirectAdvisoryModelCheck {
				count++
				if purpose != aiengine.DirectAdvisoryTriage || name != provider {
					t.Fatal("purpose changed")
				}
				status := aiengine.DirectAdvisoryStatus{State: "unavailable", Reason: reason}
				if reason == "inference_not_tested" {
					status.ModelListed = true
					status.State = "model_listed"
				}
				return aiengine.DirectAdvisoryModelCheck{Provider: name, Purpose: purpose, Model: "fixture", Status: status}
			})
			if !handled || count != 1 || (err == nil) != (reason == "inference_not_tested") {
				t.Fatalf("%s %s %v", provider, reason, err)
			}
			msg := out.String()
			if err != nil {
				msg = err.Error()
				if out.Len() > 0 {
					t.Fatal("failure rendered success")
				}
			}
			if !strings.Contains(msg, want) {
				t.Fatal(msg)
			}
		}
	}
	s := newOpenRouterDraftSession(openRouterDraftBackend{})
	if frame := s.frame(105, 30); !strings.Contains(frame, ":free") || !strings.Contains(frame, "excluded") {
		t.Fatal("free-model scope hidden", frame)
	}
}
