package core

import (
	"encoding/json"
	"testing"
)

func TestExposureFleetWireContainsExactlySevenCounters(t *testing.T) {
	b, e := json.Marshal(ExposureCounts{Enrolled: 1, Fresh: 1})
	if e != nil {
		t.Fatal(e)
	}
	var d map[string]int
	if e = json.Unmarshal(b, &d); e != nil {
		t.Fatal(e)
	}
	for _, k := range []string{"enrolled", "fresh", "partial", "stale", "notReported", "affected", "open"} {
		if _, ok := d[k]; !ok {
			t.Fatal(k)
		}
		delete(d, k)
	}
	if len(d) != 0 {
		t.Fatalf("unexpected fields: %v", d)
	}
	b, _ = json.Marshal(CloudHeartbeat{})
	var hb map[string]interface{}
	_ = json.Unmarshal(b, &hb)
	if _, ok := hb["exposure"]; ok {
		t.Fatal("disabled exposure sent over wire")
	}
}
