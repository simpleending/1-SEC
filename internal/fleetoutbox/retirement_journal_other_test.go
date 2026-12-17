//go:build !windows && !linux && !darwin

package fleetoutbox

import "testing"

func newRetirementJournalFixture(t *testing.T, _ string, _ []byte) string {
	t.Helper()
	t.Skip("private journal fixture unsupported on this platform")
	return ""
}
