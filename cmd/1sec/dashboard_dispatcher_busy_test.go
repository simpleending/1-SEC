package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// A busy engine lists its last deliveries, which must not hide the counts.
func TestDispatcherEvidenceOnABusyEngine(t *testing.T) {
	receipts := make([]core.DeliveryReceipt, 200)
	for i := range receipts {
		receipts[i] = core.DeliveryReceipt{ID: strings.Repeat("a", 36), Host: "hooks.example.com", Status: 200, QueuedAt: time.Now(), DeliveredAt: time.Now()}
	}
	alerts := map[string]any{"delivered": 4711, "waiting": 3, "dead_letters": 2, "recent_receipts": receipts}
	for _, reply := range []map[string]any{
		{"queue_depth": 5, "queue_capacity": 1000, "recent_receipts": receipts, "alerts": alerts},
		{"message": "webhook dispatcher not configured", "alerts": alerts},
	} {
		raw, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		renderDispatcherEvidence(&out, raw, nil)
		text := out.String()
		if strings.Contains(text, "statistics: unknown") || !strings.Contains(text, "Alert webhooks: delivered 4711, waiting 3, given up 2") ||
			!strings.Contains(text, "Queue depth: 5") && !strings.Contains(text, "not configured") {
			t.Error(text)
		}
	}
}

// The table must say why an output does not get through.
func TestAlertOutputTableShowsTheError(t *testing.T) {
	var out bytes.Buffer
	renderAlertOutputs(&out, []any{map[string]any{"name": "mail", "sent": 0.0, "last_error": "the server refused the password\x1b[2J\n"}, map[string]any{"name": "log", "last_error": ""}})
	if text := out.String(); strings.Count(text, "last error:") != 1 || !strings.Contains(text, "refused the password") || strings.Contains(text, "\x1b") {
		t.Errorf("%q", text)
	}
}
