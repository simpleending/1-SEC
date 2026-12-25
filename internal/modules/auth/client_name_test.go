package auth

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestClientNameMustLeadBackToItsAddress(t *testing.T) {
	names := map[string][]string{
		"trusted.example": {"203.0.113.10"},
		"home.example":    {"2001:db8::7", "198.51.100.7"},
	}
	for name, c := range map[string]struct {
		field, host, ip string
		want            bool
	}{
		"forged name":            {"client_hostname", "trusted.example", "198.51.100.7", true},
		"honest name":            {"client_hostname", "home.example.", "198.51.100.7", false},
		"honest IPv6":            {"client_hostname", "home.example", "2001:DB8:0::7", false},
		"name without addresses": {"client_hostname", "dsl-7.example", "198.51.100.7", false},
		"plain word":             {"client_hostname", "laptop", "198.51.100.7", false},
		"the server's own name":  {"hostname", "trusted.example", "198.51.100.7", false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cp := makeCapturingPipeline()
				f := startedModuleWithPipeline(t, cp)
				defer f.Stop()
				lookup := func(_ context.Context, host string) ([]string, error) {
					time.Sleep(time.Second) // slow DNS
					if found := names[host]; found != nil {
						return found, nil
					}
					return nil, errors.New("no such host")
				}
				f.lookupHost, f.observations.lookupHost = lookup, lookup
				began := time.Now()
				for range 100 {
					e := core.NewSecurityEvent("test", "login_success", core.SeverityInfo, "x")
					e.SourceIP = c.ip
					e.Details["username"], e.Details[c.field] = "ana", c.host
					if err := f.HandleEvent(e); err != nil {
						t.Fatal(err)
					}
				}
				if waited := time.Since(began); waited != 0 {
					t.Errorf("sign-ins waited %v for DNS", waited)
				}
				time.Sleep(3 * time.Second)
				synctest.Wait()
				if got := cp.hasAlertType("ptr_spoofing"); got != c.want {
					t.Errorf("reported %v, want %v", got, c.want)
				}
			})
		})
	}
}
