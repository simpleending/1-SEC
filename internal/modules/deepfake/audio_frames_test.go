package deepfake

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
	"sync"
	"testing"
)

func instrumentFrame(t testing.TB, n int) []byte {
	t.Helper()
	samples := make([]int16, n)
	for i := range samples {
		x := 2 * math.Pi * 330 * float64(i) / 16000
		samples[i] = int16(8000*math.Sin(x) + 1000*math.Sin(3*x))
	}
	var b bytes.Buffer
	if err := binary.Write(&b, binary.LittleEndian, samples); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestOfflineAudioBinOrder(t *testing.T) {
	samples := pcmToFloat64(instrumentFrame(t, 768))
	for start := 0; start+256 <= len(samples); start += 128 {
		frame := samples[start : start+256]
		var result [128]complex128
		pairedAudioBins(frame, &result)
		for k, z := range result {
			re, im := audioDFTBin(frame, k)
			if math.Float64bits(real(z)) != math.Float64bits(re) || math.Float64bits(imag(z)) != math.Float64bits(im) {
				t.Fatalf("bin %d at frame %d lost scalar order", k, start)
			}
		}
	}
}

// Compare to two independent passes over the original scalar bins. The
// number of flatness windows and phase comparisons has different limits.
func independentToneStats(raw []byte) (float64, float64) {
	x := pcmToFloat64(raw)
	if len(x) < 256 {
		return byteSpectralFlatness(raw), -1
	}
	windows := min(len(x)/256, 16)
	flat := 0.0
	for i := range windows {
		logSum, sum := 0.0, 0.0
		for k := range 128 {
			re, im := audioDFTBin(x[i*256:(i+1)*256], k)
			v := math.Sqrt(re*re+im*im) + 1e-10
			sum += v
			logSum += math.Log(v)
		}
		flat += math.Exp(logSum/128) / (sum / 128)
	}
	flat /= float64(windows)
	if len(x) < 512 {
		return flat, -1
	}
	var last [128]float64
	var coherence []float64
	for start := 0; start+256 <= len(x) && len(coherence) < 32; start += 128 {
		count := 0
		for k := 1; k < 128; k++ {
			re, im := audioDFTBin(x[start:start+256], k)
			phase := math.Atan2(im, re)
			delta := phase - (last[k] + math.Pi*float64(k))
			if math.Abs(math.Mod(delta+math.Pi, 2*math.Pi)-math.Pi) < 0.5 {
				count++
			}
			last[k] = phase
		}
		if start > 0 {
			coherence = append(coherence, float64(count)/127)
		}
	}
	return flat, mean(coherence)
}

func TestOfflineAudioFrameLimits(t *testing.T) {
	for _, n := range []int{255, 256, 384, 511, 512, 639, 640, 1600, 4096, 4352, 4480, 8320, 16000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			raw := instrumentFrame(t, n)
			flat, phase := independentToneStats(raw)
			got := NewAudioAnalyzer().Analyze(raw)
			if got.Insufficient || got.SpectralFlat != flat || got.PhaseCoherence != phase ||
				estimateSpectralFlatness(raw) != flat || phaseCoherence(raw) != phase {
				t.Fatal("spectral measurements or frame limits changed")
			}
			if got.MFCCSmoothness != mfccSmoothness(raw) || (got.MFCCSmoothness < 0) != (n < 640) || got.PitchMean != analyzeProsody(raw).PitchMean {
				t.Fatal("first four frames or decoded samples changed")
			}
		})
	}
}

// The reference computes every weight directly. It uses neither the
// shared filter bank nor the adjacent-bin implementation.
func singleFrameReference(frame []float64, rate float64, count, filters int) []float64 {
	n := len(frame)
	x := make([]float64, n)
	for i, v := range frame {
		x[i] = v * (0.54 - 0.46*math.Cos(2*math.Pi*float64(i)/float64(n-1)))
	}
	power := make([]float64, n/2)
	for k := range power {
		re, im := audioDFTBin(x, k)
		power[k] = (re*re + im*im) / float64(n)
	}
	edges := make([]int, filters+2)
	for i := range edges {
		h := melToHz(float64(i) * hzToMel(rate/2) / float64(filters+1))
		edges[i] = min(int(math.Floor(h/rate*float64(n))), n/2-1)
	}
	out := make([]float64, count)
	for j := range filters {
		energy := 0.0
		for k := edges[j]; k < edges[j+1]; k++ {
			energy += power[k] * float64(k-edges[j]) / float64(edges[j+1]-edges[j])
		}
		for k := edges[j+1]; k < edges[j+2]; k++ {
			energy += power[k] * float64(edges[j+2]-k) / float64(edges[j+2]-edges[j+1])
		}
		for i := range out {
			out[i] += math.Log(max(energy, 1e-10)) * math.Cos(math.Pi*float64(i)*(float64(j)+0.5)/float64(filters))
		}
	}
	return out
}

func TestOfflineAudioFilterSettings(t *testing.T) {
	if computeMFCC(make([]float64, 15), 16000, 13, 26) != nil {
		t.Fatal("short frame")
	}
	for _, tc := range []struct {
		n              int
		rate           float64
		count, filters int
	}{
		{256, 16000, 13, 26}, {256, 8000, 12, 23}, {128, 8000, 10, 20}, {320, 44100, 14, 32},
	} {
		input := pcmToFloat64(instrumentFrame(t, tc.n))
		got := computeMFCC(input, tc.rate, tc.count, tc.filters)
		want := singleFrameReference(input, tc.rate, tc.count, tc.filters)
		if len(got) != len(want) {
			t.Fatal("coefficient count")
		}
		for i, v := range got {
			if math.IsNaN(v) || math.Abs(v-want[i]) > 1e-10 {
				t.Fatalf("%+v coefficient %d, got %.15g want %.15g", tc, i, v, want[i])
			}
		}
	}
}

func TestOfflineAudioParallelFrames(t *testing.T) {
	a := NewAudioAnalyzer()
	data := instrumentFrame(t, 1600)
	copyOfData := bytes.Clone(data)
	want := a.Analyze(data)
	var group sync.WaitGroup
	for range 6 {
		group.Add(1)
		go func() {
			defer group.Done()
			for range 3 {
				if !reflect.DeepEqual(a.Analyze(data), want) {
					t.Error("sample state leaked across calls")
					return
				}
			}
		}()
	}
	group.Wait()
	if !bytes.Equal(copyOfData, data) {
		t.Fatal("sample input changed")
	}
	full := instrumentFrame(t, 16001)
	limited := a.Analyze(full[:32000])
	limited.Truncated = true
	if !reflect.DeepEqual(a.Analyze(full), limited) {
		t.Fatal("one-second boundary changed")
	}
}

func BenchmarkOfflineInstrumentFrames(b *testing.B) {
	for _, n := range []int{1600, 16000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			a := NewAudioAnalyzer()
			clip := instrumentFrame(b, n)
			expected := a.Analyze(clip)
			b.ReportAllocs()
			for b.Loop() {
				r := a.Analyze(clip)
				if r.Insufficient || r.AnalyzedBytes != len(clip) || r.Score != expected.Score {
					b.Fatal("result changed")
				}
			}
		})
	}
}
