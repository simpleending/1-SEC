package cloudposture

import (
	"context"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestResourceFindingsAreExactAndSeparateFromSnapshots(t *testing.T) {
	for finding, want := range map[string]string{
		"open_ingress":                   "open_security_group",
		"public_access_block_incomplete": "bucket_public_access_block",
		"root_without_mfa":               "aws_root_without_mfa",
		"root_access_key":                "aws_root_access_key",
		"no_trail":                       "aws_no_trail",
		"made_up":                        "",
	} {
		pipeline := core.NewAlertPipeline(zerolog.Nop(), 10)
		m := New()
		if err := m.Start(context.Background(), nil, pipeline, core.DefaultConfig()); err != nil {
			t.Fatal(err)
		}
		e := core.NewSecurityEvent("aws", "posture_check", core.SeverityHigh, "finding")
		e.ObservationOnly = true
		e.Details = map[string]any{"resource_finding": true, "finding": finding, "resource": "name-1", "port": "22", "scope_id": "123456789012", "region": "eu-west-1"}
		_ = m.HandleEvent(e)
		alerts := pipeline.GetAlerts(core.SeverityInfo, 10)
		if m.InputSummary().Samples != 0 {
			t.Error("a finding counted as a snapshot receipt")
		}
		if want == "" {
			if len(alerts) != 0 {
				t.Error("unknown finding raised an alert")
			}
		} else if len(alerts) != 1 || alerts[0].Type != want || !alerts[0].ObservationOnly || !strings.Contains(alerts[0].Description, "123456789012") {
			t.Errorf("%s: %+v", finding, alerts)
		}
		_ = m.Stop()
	}
}
