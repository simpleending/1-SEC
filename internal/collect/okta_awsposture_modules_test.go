package collect

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/awsfindings"
	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/auth"
	"github.com/1sec-project/1sec/internal/modules/cloudposture"
	"github.com/1sec-project/1sec/internal/modules/identity"
	"github.com/rs/zerolog"
)

func startModule(t *testing.T, module core.Module, settings map[string]interface{}) *core.AlertPipeline {
	t.Helper()
	pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
	cfg := core.DefaultConfig()
	cfg.Modules[module.Name()] = core.ModuleConfig{Enabled: true, Settings: settings}
	if err := module.Start(context.Background(), nil, pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = module.Stop() })
	return pipeline
}

func alertTypes(pipeline *core.AlertPipeline) map[string]int {
	types := map[string]int{}
	for _, a := range pipeline.GetAlerts(core.SeverityInfo, 100) {
		types[a.Type]++
	}
	return types
}

func TestOktaEntriesReachSessionAndLifecycleChecks(t *testing.T) {
	t0 := time.Now().Add(-time.Minute)
	target := `"target":[{"id":"00u1","type":"User","alternateId":"ana@example.com"}]`
	c, _ := oktaFixture(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "[%s,%s,%s,%s]",
			oktaEntry("1", "user.session.start", "SUCCESS", t0, ""),
			oktaEntry("2", "user.session.clear", "SUCCESS", t0.Add(time.Second), target),
			oktaEntry("3", "user.lifecycle.deactivate", "SUCCESS", t0.Add(2*time.Second), target),
			oktaEntry("4", "user.authentication.sso", "SUCCESS", t0.Add(3*time.Second), ""))
	})
	fortress, monitor := auth.New(), identity.New()
	sessions := startModule(t, fortress, map[string]interface{}{"session_state": map[string]interface{}{"enabled": true}})
	accounts := startModule(t, monitor, map[string]interface{}{"account_lifecycle": map[string]interface{}{"enabled": true}})
	for _, event := range pollOkta(c) {
		if err := fortress.HandleEvent(event); err != nil {
			t.Fatal(err)
		}
		if err := monitor.HandleEvent(event); err != nil {
			t.Fatal(err)
		}
	}
	if got := alertTypes(sessions); len(got) != 1 || got["session_used_after_end"] != 1 {
		t.Errorf("session alerts %v", got)
	}
	if got := alertTypes(accounts); len(got) != 1 || got["offboarded_account_active"] != 1 {
		t.Errorf("account alerts %v", got)
	}
}

func TestAWSSnapshotsReachPostureEvidence(t *testing.T) {
	for name, tc := range map[string]struct {
		overrides             map[string]awsOverride
		reported, unavailable uint64
	}{
		"complete": {nil, 13, 0},
		"denied":   {map[string]awsOverride{"ec2:DescribeSecurityGroups": respond(403, "")}, 12, 1},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := awsFixture(t, "us-east-1", tc.overrides)
			manager := cloudposture.New()
			alerts := startModule(t, manager, map[string]interface{}{})
			snapshots, _ := pollAWS(c)
			for _, event := range snapshots {
				_ = manager.HandleEvent(event)
			}
			s := manager.InputSummary()
			if s.Reported != tc.reported || s.Unavailable != tc.unavailable || s.Samples != 13 || len(alertTypes(alerts)) != 0 {
				t.Fatalf("summary %+v alerts %v", s, alertTypes(alerts))
			}
		})
	}
}

// Each new finding becomes one alert with the command to fix it, and a second
// scan of the same faults raises nothing, also not from the counts.
func TestAWSFindingsBecomeOneAlertEach(t *testing.T) {
	c, _ := awsFixture(t, awsFaultyRegions, awsFaulty())
	manager := cloudposture.New()
	pipeline := startModule(t, manager, map[string]interface{}{})
	sent := 0
	for range 2 {
		c.poll(t.Context(), func(e *core.SecurityEvent) error {
			if e.Type == "posture_check" {
				sent++
			}
			return manager.HandleEvent(e)
		}, zerolog.Nop())
	}
	alerts := pipeline.GetAlerts(core.SeverityInfo, 1000)
	if len(alerts) != sent || sent < len(awsfindings.IDs())-1 {
		t.Fatalf("%d alerts for %d findings", len(alerts), sent)
	}
	for _, a := range alerts {
		if !a.ObservationOnly || len(a.Mitigations) < 2 || !strings.HasPrefix(a.Mitigations[1], "aws ") || !strings.Contains(a.Mitigations[0], "1-SEC does not run") || !strings.Contains(a.Description, "123456789012") {
			t.Errorf("%s: %q %q", a.Type, a.Description, a.Mitigations)
		}
	}
	for _, want := range []string{
		"aws ec2 modify-snapshot-attribute --region us-east-1 --snapshot-id snap-0a --attribute createVolumePermission --operation-type remove --group-names all",
		"aws s3control put-public-access-block --account-id 123456789012 ",
		"aws lambda remove-permission --region us-east-1 --function-name mail --statement-id all",
		"aws iam create-policy-version --policy-arn arn:aws:iam::123456789012:policy/team/all ",
		"aws cloudtrail start-logging --region us-east-1 --name arn:aws:cloudtrail:us-east-1:123456789012:trail/off",
		"aws iam detach-role-policy --role-name server --policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
	} {
		if !slices.ContainsFunc(alerts, func(a *core.Alert) bool {
			return slices.ContainsFunc(a.Mitigations, func(step string) bool { return strings.HasPrefix(step, want) })
		}) {
			t.Errorf("no alert has the command %s", want)
		}
	}
}
