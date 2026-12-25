package collect

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestSourceCoverageLifecycle(t *testing.T) {
	m := NewManager(zerolog.Nop())
	path := filepath.Join(t.TempDir(), "never-export-private-name")
	cfg := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: "nginx", LogPath: path, Tag: "never-export-private-tag"}}}
	at := func() SourceRow {
		t.Helper()
		rows := m.SourceCoverage(cfg, time.Now()).Rows
		if len(rows) != 1 {
			t.Fatalf("rows=%+v", rows)
		}
		return rows[0]
	}
	if at().Reason != "not_started" {
		t.Fatal(at())
	}
	if err := m.StartAll(context.Background(), cfg, nil); err != nil {
		t.Fatal("a missing log stopped the engine:", err)
	}
	if at().Reason != "start_failed" {
		t.Fatal(at())
	}
	m.StopAll()
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.StartAll(context.Background(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	defer m.StopAll()
	wait := func(reason string) {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if at().Reason == reason {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("want %s: %+v", reason, at())
	}
	wait("readable_quiet")
	quiet := at()
	if quiet.Lines == nil || *quiet.Lines != 0 || quiet.LastCheck == nil || quiet.LastLine != nil {
		t.Fatalf("bad quiet: %+v", quiet)
	}
	// Do not synthesize heartbeat from this status query. No new real reads occur at the future test clock.
	stale := m.SourceCoverage(cfg, time.Now().Add(time.Minute)).Rows[0]
	if stale.State != "stale" {
		t.Fatalf("want stale: %+v", stale)
	}
	if err := os.WriteFile(path, []byte("invalid record\n"), 0600); err != nil {
		t.Fatal(err)
	}
	wait("unconfirmed_input")
	if e := at(); e.Unconfirmed == nil || *e.Unconfirmed != 1 || e.LastLine == nil || e.Receipt.Acknowledged != nil || e.Receipt.Delivered != nil {
		t.Fatalf("invented stage: %+v", e)
	}
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	wait("reader_impaired")
	m.StopAll()
	if at().Reason != "reader_stopped" {
		t.Fatal(at())
	}
	data, _ := json.Marshal(at())
	if strings.Contains(string(data), "never-export") {
		t.Fatal(string(data))
	}
}

func TestSourceCoverageBoundsAndUnknown(t *testing.T) {
	var m *Manager
	cfg := core.CollectorsConfig{Enabled: true}
	if g := m.SourceCoverage(cfg, time.Now()); g.State != "no_denominator" {
		t.Fatal(g)
	}
	cfg.Sources = make([]core.CollectorConfig, maxCoverageSources+5)
	cfg.Sources[0].Type = "github"
	cfg.Sources[1].Type = "private-bogus-type"
	g := m.SourceCoverage(cfg, time.Now())
	if len(g.Rows) != maxCoverageSources || g.Omitted != 5 || g.Expected != len(cfg.Sources) || g.Rows[0].State != "unsupported" || g.Rows[1].Kind != "other" {
		t.Fatalf("bad bounded result: %+v", g)
	}
	if d, _ := json.Marshal(g); strings.Contains(string(d), "private-bogus") {
		t.Fatal("source leak")
	}
	cfg.Enabled = false
	if g := m.SourceCoverage(cfg, time.Now()); g.State != "off" || len(g.Rows) != 0 {
		t.Fatal(g)
	}
}
