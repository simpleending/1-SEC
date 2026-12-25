package iot

import "testing"

func TestAbsurdFirstValueDoesNotHideALaterOne(t *testing.T) {
	for _, poison := range []float64{0, 1e308, -1e308} {
		w := newPlantWatch()
		if poison != 0 {
			w.strange("pump", poison)
		}
		for i := range 40 {
			if _, strange := w.strange("pump", 1000+float64(i%7)); strange {
				t.Fatalf("after %g: an ordinary value was reported", poison)
			}
		}
		if _, strange := w.strange("pump", 9e6); !strange {
			t.Errorf("after %g: 9,000,000 was not reported", poison)
		}
	}
}
