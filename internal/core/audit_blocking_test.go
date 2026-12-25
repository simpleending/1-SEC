package core

import "testing"

// Audit 2026-12-22, findings 1 and 2.

func blockingEngine(t *testing.T) (*ResponseEngine, *mockExecutor) {
	t.Helper()
	re := testResponseEngine(t, enforcementConfig("safe", false))
	t.Cleanup(re.Stop)
	block := &mockExecutor{}
	re.executors[ActionBlockIP] = block
	re.executors[ActionWebhook] = &mockExecutor{}
	re.executors[ActionLog] = &mockExecutor{}
	return re, block
}

func typedAlert(module, alertType, ip string, severity Severity) *Alert {
	alert := testAlertWithIP(module, ip, severity)
	alert.Type = alertType
	return alert
}

func TestSafePresetBlocksBruteForceAndPortScansAtHigh(t *testing.T) {
	for _, tc := range []struct {
		module, alertType string
		severity          Severity
		blocks            int
	}{
		{"auth_fortress", "brute_force", SeverityHigh, 1},
		{"network_guardian", "horizontal_scan", SeverityHigh, 1},
		{"network_guardian", "vertical_scan", SeverityHigh, 1},
		{"auth_fortress", "credential_stuffing", SeverityCritical, 1},
		{"auth_fortress", "post_bruteforce_login", SeverityHigh, 0},
		{"network_guardian", "rate_limit", SeverityHigh, 0},
		{"network_guardian", "brute_force", SeverityHigh, 0},
		{"auth_fortress", "brute_force", SeverityMedium, 0},
	} {
		t.Run(tc.module+"/"+tc.alertType+"/"+tc.severity.String(), func(t *testing.T) {
			re, block := blockingEngine(t)
			re.handleAlert(typedAlert(tc.module, tc.alertType, "198.51.100.7", tc.severity))
			if block.callCount != tc.blocks {
				t.Fatalf("block calls = %d, want %d", block.callCount, tc.blocks)
			}
		})
	}
}

func TestNotificationsCannotUseUpTheBlockingLimit(t *testing.T) {
	re, block := blockingEngine(t)
	// Ten distinct sources of HIGH noise fill the notification budget.
	for n := 0; n < 30; n++ {
		re.handleAlert(typedAlert("auth_fortress", "post_bruteforce_login", "203.0.113."+string(rune('0'+n%10)), SeverityHigh))
	}
	re.handleAlert(typedAlert("auth_fortress", "credential_stuffing", "198.51.100.7", SeverityCritical))
	if block.callCount != 1 {
		t.Fatalf("block calls = %d after notification noise", block.callCount)
	}
}
