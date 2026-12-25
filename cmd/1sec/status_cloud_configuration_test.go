package main

import "testing"

func TestCloudReportingLabelUsesLocalEvidenceOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire string
		want string
	}{
		{"configured is not hosted receipt", "reporting", "configured locally; delivery not verified"},
		{"disabled or incomplete setup", "disabled", "not enabled or incomplete locally"},
		{"not reported", "", "unknown"},
		{"unrecognized is not an outcome", "FICTIONAL-PRIVATE-MARKER", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := statusCloudConfigurationLabel(tc.wire); got != tc.want {
				t.Errorf("got %q; want %q", got, tc.want)
			}
		})
	}
}
