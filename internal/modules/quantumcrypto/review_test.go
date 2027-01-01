package quantumcrypto

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/cryptoscan"
)

// Servers that never answer may not hold up the others, and not all servers may
// be looked at at once.
func TestScanLooksAtSeveralServersAtOnce(t *testing.T) {
	m, _ := scanner(t, t.TempDir(), nil)
	m.scan.tls, m.scan.ssh, m.scan.files = nil, nil, nil
	for i := range 30 {
		m.scan.tls = append(m.scan.tls, cryptoscan.Target{Host: fmt.Sprintf("a%d.test", i), Port: 443})
		m.scan.ssh = append(m.scan.ssh, cryptoscan.Target{Host: fmt.Sprintf("a%d.test", i), Port: 22})
	}
	var mu sync.Mutex
	now, most := 0, 0
	m.scan.run = func(_ context.Context, kind string, target cryptoscan.Target) cryptoscan.Report {
		mu.Lock()
		now++
		most = max(most, now)
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		now--
		mu.Unlock()
		return cryptoscan.Report{Kind: kind, Target: target.String(), Findings: []cryptoscan.Finding{found("cert-dates", cryptoscan.Fail, cryptoscan.High)}}
	}
	reports := m.scan.servers(context.Background())
	if most != scansAtOnce {
		t.Errorf("%d at once, want %d", most, scansAtOnce)
	}
	if len(reports) != 60 || reports[3].Target != "a3.test:443" || reports[3].Kind != "tls" || reports[33].Target != "a3.test:22" || reports[33].Kind != "ssh" {
		t.Errorf("%d reports, %+v, %+v", len(reports), reports[3], reports[33])
	}
}

func TestCertificateEventsFollowTheLife(t *testing.T) {
	for _, tt := range []struct {
		days, life int
		want       core.Severity
		quiet      bool
	}{
		{6, 6, 0, true}, {3, 6, 0, true}, {1, 6, core.SeverityMedium, false}, {0, 6, core.SeverityHigh, false}, {0, 1, 0, true}, {-1, 6, core.SeverityCritical, false}, {-1, 1, core.SeverityCritical, false},
		{29, 45, 0, true}, {15, 45, 0, true}, {10, 45, core.SeverityMedium, false}, {3, 45, core.SeverityHigh, false},
		{29, 90, 0, true}, {20, 90, core.SeverityLow, false}, {7, 90, core.SeverityHigh, false},
		{29, 398, core.SeverityLow, false}, {12, 398, core.SeverityMedium, false}, {5, 398, core.SeverityHigh, false}, {1, 398, core.SeverityCritical, false},
		{29, 0, core.SeverityLow, false}, {5, 0, core.SeverityHigh, false}, {1, 0, core.SeverityCritical, false}, {31, 0, 0, true},
	} {
		m, cp, err := startConfigured(t, nil)
		if err != nil {
			t.Fatal(err)
		}
		event := core.NewSecurityEvent("test", "certificate_event", core.SeverityInfo, "x")
		event.Details = map[string]any{"domain": "a.test", "days_until_expiry": tt.days}
		if tt.life > 0 {
			event.Details["lifetime_days"] = tt.life
		}
		_ = m.HandleEvent(event)
		got := cp.ofType("cert_expiry")
		if tt.quiet != (len(got) == 0) || len(got) > 0 && got[0].Severity != tt.want {
			t.Errorf("%d of %d days: %+v", tt.days, tt.life, got)
		}
	}
}

func TestCBOMShortLivedCertificates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cbom.json")
	writeCBOM(t, path, document(inDays(-1), certificate(`"notValidBefore":"`+inDays(-1)+`","notValidAfter":"`+inDays(5)+`"`),
		certificate(`"notValidBefore":"`+inDays(-360)+`","notValidAfter":"`+inDays(5)+`"`), certificate(`"notValidAfter":"`+inDays(5)+`"`)), time.Now())
	m, _, err := startConfigured(t, cbomSettings(path))
	if err != nil {
		t.Fatal(err)
	}
	m.checkCBOM()
	if s := m.CBOMStatus(); s.CertificatesExpiring != 2 || s.CertificatesExpired != 0 {
		t.Errorf("%d expiring, %d expired; want 2 and 0", s.CertificatesExpiring, s.CertificatesExpired)
	}
}
