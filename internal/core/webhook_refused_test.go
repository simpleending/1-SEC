package core

import (
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func TestRefusedWebhookAddressIsReportedAtOnce(t *testing.T) {
	d := NewWebhookDispatcher(zerolog.Nop(), DefaultWebhookRetryConfig())
	defer d.Stop()
	d.Enqueue("http://127.0.0.1:9/hook", map[string]any{"a": "b"}, nil)
	for end := time.Now().Add(5 * time.Second); d.Stats()["dead_letters"] != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a refused address was not reported")
		}
	}
	for target, want := range map[string]bool{"http://10.0.0.5/x": true, "https://LOCALHOST/x": true, "http://[::1]:80/": true, "https://hooks.example.com/x": false, "https://8.8.8.8/": false} {
		if refusedWebhookHost(target) != want {
			t.Errorf("%s: want refused=%v", target, want)
		}
	}
	cfg := DefaultConfig()
	cfg.Alerts.WebhookURLs = []string{"http://10.0.0.5/secret-token"}
	warnings, _ := cfg.Validate()
	if text := strings.Join(warnings, " "); !strings.Contains(text, "entry 1 is not a public address") || strings.Contains(text, "secret-token") {
		t.Errorf("warnings: %s", text)
	}
}
