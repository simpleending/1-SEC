package iot

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSmallStepDoesNotHideALargeOne(t *testing.T) {
	file := filepath.Join(t.TempDir(), "limits.json")
	if err := os.WriteFile(file, []byte(`{"limits":[{"device":"10.20.0.10","name":"reactor temperature","address":100,"scale":0.1,"low":0,"high":400,"unit":"C"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, cp := startIn(t, t.TempDir(), map[string]any{"setpoint_limits": file})
	for _, value := range []string{"4010", "4010", "4015", "20000", "20000", "19000"} { // 401 C, then 2000 C
		send(t, s, write("10.20.0.10", 100, value))
	}
	if got := says(cp, "ot_out_of_range"); len(got) != 2 {
		t.Errorf("%d alerts, want one for 401 C and one for 2000 C: %q", len(got), got)
	}
}
