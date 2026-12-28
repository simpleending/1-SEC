package deepfake

import (
	"math"
	"testing"
)

func TestAudioDFTMatchesDirectSum(t *testing.T) {
	for _, n := range []int{16, 127, 255, 256, 257, 512} {
		window := make([]float64, n)
		for i := range window {
			window[i] = math.Sin(float64(i)*0.013) + float64(i%11)/50
		}
		for k := 0; k < n/2; k++ {
			var wantR, wantI float64
			for i, x := range window {
				a := -2.0 * math.Pi * float64(k) * float64(i) / float64(n)
				wantR += x * math.Cos(a)
				wantI += x * math.Sin(a)
			}
			gotR, gotI := audioDFTBin(window, k)
			if math.Float64bits(gotR) != math.Float64bits(wantR) || math.Float64bits(gotI) != math.Float64bits(wantI) {
				t.Fatalf("window %d bin %d changed", n, k)
			}
		}
	}
}
