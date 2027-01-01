package quantumcrypto

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/cryptoscan"
)

// Records of Suricata and Zeek reach the checks of this module.
func TestLogRecordsReachTheModule(t *testing.T) {
	now := time.Now().UTC()
	for _, tt := range []struct {
		record string
		want   []string
	}{
		{`{"event_type":"tls","tls":{"sni":"a.test","version":"TLSv1"}}`, []string{"weak_tls_version"}},
		{`{"event_type":"tls","tls":{"sni":"a.test","version":"TLS 1.3","subject":"CN=a.test","notafter":"` + now.Add(-48*time.Hour).Format("2006-01-02T15:04:05") + `"}}`, []string{"cert_expiry"}},
		{`{"version":"TLSv12","cipher":"TLS_RSA_WITH_RC4_128_SHA","server_name":"a.test"}`, []string{"weak_cipher"}},
		{`{"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"X25519MLKEM768","server_name":"a.test"}`, nil},
	} {
		m, cp, err := startConfigured(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(tt.record), &record); err != nil {
			t.Fatal(err)
		}
		for _, e := range cryptoscan.TLSLog(record, now) {
			event := core.NewSecurityEvent("test", e.Type, core.SeverityInfo, "x")
			event.Details = e.Details
			_ = m.HandleEvent(event)
		}
		var got []string
		for _, a := range cp.take() {
			if a.Severity > core.SeverityLow {
				got = append(got, a.Type)
			}
		}
		for _, w := range tt.want {
			if !slices.Contains(got, w) {
				t.Errorf("%s: %v", tt.record, got)
			}
		}
		if tt.want == nil && len(got) > 0 {
			t.Errorf("%s: %v", tt.record, got)
		}
	}
}
