package datapoisoning

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// answers feeds a model for some hours and gives the alerts it caused.
func answers(dm *ModelDriftMonitor, r *rand.Rand, hours, perHour int, one func(*rand.Rand) (float64, string)) (found []string) {
	for range hours {
		for range perHour {
			confidence, class := one(r)
			if text := dm.Watch("m", confidence, class); text != "" {
				found = append(found, text)
			}
			time.Sleep(time.Hour / time.Duration(perHour))
		}
	}
	return found
}

// shares gives an answer with classes in these shares.
func shares(confidence float64, parts map[string]float64) func(*rand.Rand) (float64, string) {
	return func(r *rand.Rand) (float64, string) {
		at := r.Float64()
		for _, name := range []string{"ok", "spam", "fraud", "new"} {
			if at -= parts[name]; at < 0 {
				return confidence, name
			}
		}
		return confidence, "ok"
	}
}

func TestDriftWhileTheModelRuns(t *testing.T) {
	normal := shares(0.9, map[string]float64{"ok": 0.75, "spam": 0.2, "fraud": 0.05})
	for _, c := range []struct {
		name string
		then func(*rand.Rand) (float64, string)
		want string
	}{
		{"nothing", normal, ""},
		{"a little more spam", shares(0.9, map[string]float64{"ok": 0.68, "spam": 0.27, "fraud": 0.05}), ""},
		{"slightly less sure", shares(0.8, map[string]float64{"ok": 0.75, "spam": 0.2, "fraud": 0.05}), ""},
		{"spam passes", shares(0.9, map[string]float64{"ok": 0.95, "fraud": 0.05}), `"ok" went from`},
		{"a rare class is gone", shares(0.9, map[string]float64{"ok": 0.8, "spam": 0.2}), `"fraud"`},
		{"a class that is new", shares(0.9, map[string]float64{"ok": 0.65, "spam": 0.2, "fraud": 0.05, "new": 0.1}), `"new" went from 0.0%`},
		{"less sure, same classes", shares(0.6, map[string]float64{"ok": 0.75, "spam": 0.2, "fraud": 0.05}), "average 0.90 before, 0.60 now"},
		{"no confidence sent", shares(-1, map[string]float64{"ok": 0.2, "spam": 0.8}), `went from`},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dm, r := NewModelDriftMonitor(), rand.New(rand.NewPCG(1, 2))
				if early := answers(dm, r, 72, 1000, normal); len(early) != 0 {
					t.Fatal("ordinary days:", early)
				}
				// Two hours make it sure. Later the new answers are the normal ones.
				found := answers(dm, r, 3, 1000, c.then)
				found = append(found, answers(dm, r, 72, 1000, c.then)...)
				if c.want == "" && len(found) != 0 || c.want != "" && (len(found) != 1 || !strings.Contains(found[0], c.want)) {
					t.Errorf("%q", found)
				}
			})
		})
	}
}

func TestConfidenceSplitsWithTheSameAverage(t *testing.T) {
	var half, split, near period
	for i := range minPredictions {
		half.add(0.5, "")
		near.add(0.49, "")
		split.add(float64(i%2), "")
	}
	if split.changedFrom(&half) == "" || near.changedFrom(&half) != "" {
		t.Errorf("%q %q", split.changedFrom(&half), near.changedFrom(&half))
	}
}

func TestDriftNeedsEnoughAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dm, r := NewModelDriftMonitor(), rand.New(rand.NewPCG(1, 2))
		// One bad hour between good ones.
		normal, other := shares(0.9, map[string]float64{"ok": 1}), shares(0.9, map[string]float64{"spam": 1})
		answers(dm, r, 30, 1000, normal)
		found := answers(dm, r, 1, 1000, other)
		found = append(found, answers(dm, r, 5, 1000, normal)...)
		// Few answers a day.
		quiet := NewModelDriftMonitor()
		answers(quiet, r, 25, 10, normal)
		found = append(found, answers(quiet, r, 20, 10, other)...)
		if len(found) != 0 {
			t.Error(found)
		}
		if s := quiet.stats(); s.Learning != 1 || s.PeriodsCompared != 0 {
			t.Errorf("%+v", s)
		}
		// Numbers are no classes, and a percentage is no confidence from 0 to 1.
		prices := NewModelDriftMonitor()
		price := func(r *rand.Rand) (float64, string) { return 90, fmt.Sprint(r.Float64()) }
		answers(prices, r, 30, 1000, price)
		if s := prices.stats(); s.OutOfRange != 30_000 {
			t.Errorf("%+v", s)
		}
		if m, _ := prices.models.Get("m"); m.current != nil && len(m.current.classes) > maxClasses {
			t.Error("the classes grow without end")
		}
	})
}

func TestDriftAlertFromEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cp := makeCapturingPipeline()
		g := startedModuleWithPipeline(t, cp)
		defer g.Stop()
		for i := range 30 * 600 {
			class := "ok"
			if i > 26*600 {
				class = "spam"
			}
			e := core.NewSecurityEvent("test", "prediction", core.SeverityInfo, "")
			e.Details = map[string]any{"model_id": "m", "prediction": class}
			_ = g.HandleEvent(e)
			time.Sleep(6 * time.Second)
		}
		if len(cp.alerts) != 1 || cp.alerts[0].Type != "model_drift" || cp.alerts[0].Severity != core.SeverityMedium {
			t.Fatal(cp.alerts)
		}
		// A missing confidence is not a confidence of zero.
		if m, _ := g.driftMonitor.models.Get("m"); m.currentCount != 0 {
			t.Error(m.currentCount)
		}
	})
}

func TestNamesAreForgottenAtTheLimit(t *testing.T) {
	g := startedModuleWithPipeline(t, makeCapturingPipeline())
	defer g.Stop()
	for i := range maxNames + 5 {
		g.dataTracker.RecordUpdate(fmt.Sprint("d", i), "", "h", 1, 1)
		g.webContentTracker.RecordContent(fmt.Sprint("w", i), "", "h", 1)
	}
	for i := range maxModels + 5 {
		g.driftMonitor.Watch(fmt.Sprint("m", i), 0.5, "")
	}
	if got, want := g.trackedNames(), (TrackedNames{maxNames, maxNames, maxModels, 15}); got != want {
		t.Errorf("%+v", got)
	}
}

// TestDriftOnRealAnswers replays the answers of a real classifier, made by
// tests/real/datasets.py. An hour of the check needs no hour here.
func TestDriftOnRealAnswers(t *testing.T) {
	path := os.Getenv("DRIFT_ANSWERS")
	if path == "" {
		t.Skip("DRIFT_ANSWERS names no file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var runs []struct {
		Kind    string
		Periods [][][2]float64 // confidence and class; the first period is the day of learning
	}
	if err := json.Unmarshal(data, &runs); err != nil {
		t.Fatal(err)
	}
	told, all := map[string]int{}, map[string]int{}
	synctest.Test(t, func(t *testing.T) {
		for _, run := range runs {
			dm, alerts := NewModelDriftMonitor(), 0
			for i, answers := range run.Periods {
				length := time.Hour
				if i == 0 {
					length = learnFor
				}
				for _, a := range answers {
					time.Sleep(length / time.Duration(len(answers)-1))
					if dm.Watch("m", a[0], fmt.Sprint(a[1])) != "" {
						alerts++
					}
				}
			}
			all[run.Kind]++
			if alerts > 0 {
				told[run.Kind]++
			}
			if alerts > 1 {
				t.Errorf("%s: %d alerts for one change", run.Kind, alerts)
			}
		}
	})
	for kind, n := range all {
		fmt.Printf("DRIFT %s %d %d\n", kind, told[kind], n)
	}
}
