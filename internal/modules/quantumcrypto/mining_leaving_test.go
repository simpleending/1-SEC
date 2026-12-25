package quantumcrypto

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestMiningLeavingAndOldEquipment(t *testing.T) {
	type d = map[string]any
	const here, there = "10.1.0.5", "142.202.242.45"
	for _, c := range []struct {
		name, kind, from, to, title string
		times                       int
		details                     d
		want                        bool
	}{
		{"pool protocol", "tls_connection", here, there, "Connection To A Mining Pool", 3, d{"protocol": "stratum+ssl"}, true},
		{"pool words", "tls_connection", here, there, "Connection To A Mining Pool", 1, d{"purpose": "mining.subscribe observed"}, true},
		{"time server stratum", "tls_connection", here, there, "Connection To A Mining Pool", 1, d{"purpose": "NTS to a stratum 2 server"}, false},
		{"labelled data leaving", "encrypted_exfiltration", here, there, "Large Encrypted Transfer Reported As Data Leaving", 3, d{"bytes_transferred": 700 << 20}, true},
		{"one small transfer", "encrypted_exfiltration", here, there, "Large Encrypted Transfer Reported As Data Leaving", 1, d{"bytes_transferred": 700 << 20}, false},
		{"labelled but inside", "encrypted_exfiltration", here, "10.2.0.9", "Large Encrypted Transfer Reported As Data Leaving", 9, d{"bytes_transferred": 700 << 20}, false},
		{"plain bulk copy", "bulk_transfer", here, there, "Large Encrypted Transfer Reported As Data Leaving", 9, d{"bytes_transferred": 700 << 20}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cp := makeCapturingPipeline()
			m := startedModuleWithPipeline(t, cp)
			for range c.times {
				e := core.NewSecurityEvent("test", c.kind, core.SeverityInfo, "x")
				e.SourceIP, e.DestIP, e.Details = c.from, c.to, c.details
				if err := m.HandleEvent(e); err != nil {
					t.Fatal(err)
				}
			}
			if got := cp.hasTitle(c.title); got != c.want {
				t.Errorf("reported %v, alerts %v", got, cp.alertTitles())
			}
		})
	}

	for name, c := range map[string]struct {
		from, to, version, offered string
		want                       core.Severity
	}{
		"old device inside":          {here, "10.1.0.9", "TLSv1.1", "", core.SeverityLow},
		"old version to the outside": {here, there, "TLSv1.1", "", core.SeverityHigh},
		"talked down inside":         {here, "10.1.0.9", "TLSv1.0", "TLSv1.0 TLSv1.3", core.SeverityHigh},
		"SSL inside":                 {here, "10.1.0.9", "SSLv3", "", core.SeverityHigh},
	} {
		t.Run(name, func(t *testing.T) {
			cp := makeCapturingPipeline()
			m := startedModuleWithPipeline(t, cp)
			e := core.NewSecurityEvent("test", "tls_connection", core.SeverityInfo, "x")
			e.SourceIP, e.DestIP, e.Details = c.from, c.to, d{"tls_version": c.version, "offered_versions": c.offered}
			if err := m.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
			for _, a := range cp.alerts {
				if a.Type == "weak_tls_version" && a.Severity == c.want {
					return
				}
			}
			t.Errorf("want weak_tls_version %s, got %v", c.want, cp.alertTitles())
		})
	}
}
