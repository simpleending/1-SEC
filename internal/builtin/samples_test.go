package builtin

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// The 200 stories in each file, half attacks and half ordinary work, were
// written by separate AI writers who saw only the published field names, not the
// rules. The first scores were 60 attacks found with 19 false alarms for the
// first file, 67 with 18, 64 with 24, 68 with 19, and 72 with 20 for the fifth.
// The rules were improved with all of them since then, so passing them now guards
// against losses and says nothing about attacks that nobody has written down.
// unseen.jsonl is a sixth file. It was scored once on the finished rules, with 77
// and 15, and is not tested here. unseen-first-result.txt holds that run.
func TestSampleStories(t *testing.T) {
	for file, known := range map[string]map[string]bool{
		// The answer uses XML prefixes that it never declares, so the warning is right.
		"testdata/samples.jsonl":  {"o009": true},
		"testdata/samples2.jsonl": {},
		"testdata/samples3.jsonl": {},
		// a083: nobody can know from the event that the issuer is new. o019 and o097
		// look the same as data theft and a walk through other people's records.
		"testdata/samples4.jsonl": {"a083": true, "o019": true, "o097": true},
		// o045: a report with critical weaknesses deserves a look. o086: a large
		// night copy to an outside address looks the same as data theft.
		"testdata/samples5.jsonl": {"o045": true, "o086": true},
	} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			tellStories(t, file, known)
		})
	}
}

func tellStories(t *testing.T, file string, known map[string]bool) {
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	scan.Buffer(nil, 1<<20)
	for scan.Scan() {
		var item struct {
			ID, Kind, Area, Name string
			Steps                []struct {
				After  float64 `json:"after_s"`
				Repeat int
				Every  float64 `json:"every_s"`
				Event  json.RawMessage
			}
		}
		if err := json.Unmarshal(scan.Bytes(), &item); err != nil {
			t.Fatal(err)
		}
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			var all []string
			loud := false
			pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
			pipeline.AddHandler(func(x *core.Alert) {
				mu.Lock()
				defer mu.Unlock()
				loud = loud || x.Severity >= core.SeverityMedium && x.Type != "new_device"
				if s := x.Severity.String() + " " + x.Type; !slices.Contains(all, s) {
					all = append(all, s)
				}
			})
			modules := New()
			cfg := &core.Config{Modules: map[string]core.ModuleConfig{}}
			for _, m := range modules {
				cfg.Modules[m.Name()] = core.ModuleConfig{Enabled: true, Settings: fields{"realtime_enabled": false, "process_monitor": false, "autostart_watch": false, "watch_paths": []string{}}}
			}
			for _, m := range modules {
				if err := m.Start(t.Context(), nil, pipeline, cfg); err != nil {
					t.Fatal(err)
				}
				defer m.Stop()
			}
			time.Sleep(25 * time.Hour)
			n := 0
			for _, s := range item.Steps {
				time.Sleep(time.Duration(s.After * float64(time.Second)))
				for i := range max(1, s.Repeat) {
					n++
					var e core.SecurityEvent
					if err := json.Unmarshal([]byte(strings.ReplaceAll(string(s.Event), "{i}", fmt.Sprint(i))), &e); err != nil {
						t.Fatal(item.ID, err)
					}
					e.ID, e.Timestamp, e.Source = fmt.Sprintf("e%d", n), time.Now(), "collector"
					for _, m := range modules {
						if types := m.EventTypes(); types == nil || slices.Contains(types, e.Type) {
							_ = m.HandleEvent(&e)
						}
					}
					time.Sleep(time.Duration(s.Every * float64(time.Second)))
				}
			}
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if loud != (item.Kind == "attack") && !known[item.ID] {
				t.Errorf("%s (%s, %s): %s: got %v", item.ID, item.Kind, item.Area, item.Name, all)
			}
		})
	}
}
