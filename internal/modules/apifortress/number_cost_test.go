package apifortress

import (
	"encoding/json"
	"testing"
	"time"
)

// A request can carry a tiny literal with an enormous exponent. Comparing it
// with an enum must not expand it into decimal digits.
func TestHugeExponentIsCheapToCompare(t *testing.T) {
	done := make(chan string, 1)
	go func() { done <- canonical(json.Number("1e20000000")) }()
	select {
	case got := <-done:
		if got == canonical(json.Number("1e20000001")) {
			t.Fatal("different numbers compare equal")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("comparing one number took more than 2 seconds")
	}
	for _, pair := range [][2]any{{1, "1.0"}, {0.1, "1e-1"}, {0, "-0"}, {100, "1e2"}} {
		if canonical(pair[0]) != canonical(json.Number(pair[1].(string))) {
			t.Errorf("%v and %v must compare equal", pair[0], pair[1])
		}
	}
}
