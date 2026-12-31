package runtime

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/knownbad"
	lru "github.com/hashicorp/golang-lru/v2"
)

func TestKnownMaliciousFiles(t *testing.T) {
	dir := t.TempDir()
	bad, good := filepath.Join(dir, "bad"), filepath.Join(dir, "good")
	for path, text := range map[string]string{bad: "harmless stand-in", good: "ordinary"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("harmless stand-in")))
	list := filepath.Join(dir, "list")
	if err := os.WriteFile(list, []byte(sum+" Test.Sample\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := quietConfig()
	m := cfg.Modules[ModuleName]
	if m.Settings == nil {
		m.Settings = map[string]interface{}{}
	}
	m.Settings["known_bad_files"] = map[string]interface{}{"lists": []interface{}{list}}
	cfg.Modules[ModuleName] = m
	cp := makeCapturingPipeline()
	w := New()
	if err := w.Start(context.Background(), nil, cp.pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Stop() }()

	event := core.NewSecurityEvent(ModuleName, "process_start", core.SeverityInfo, "started")
	event.Details["process_name"] = "bad"
	for range 2 { // each start of a known bad file is reported, the good one is read once
		w.known.ask(event, bad, bad)
		w.known.ask(event, good, "/proc/1/exe") // that number belongs to another program
	}
	w.known.ask(event, filepath.Join(dir, "gone"), filepath.Join(dir, "gone"))
	reported := core.NewSecurityEvent("x", "driver_load", core.SeverityInfo, "driver")
	reported.Details["hash"], reported.Details["path"] = sum, `C:\x.sys`
	if err := w.HandleEvent(reported); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if s := w.known.snapshot(); s.Failed == 1 {
			break
		}
	}
	if s := w.known.snapshot(); s.Entries != 1 || s.Checked != 3 || s.Found != 3 || s.Failed != 1 || s.NotAsked != 0 {
		t.Fatalf("%+v", s)
	}
	found := 0
	for _, a := range cp.alerts {
		if a.Type != "known_malicious_file" {
			continue
		}
		found++
		if a.Module != ModuleName || a.Severity != core.SeverityCritical || a.Metadata["known_as"] != "Test.Sample" || a.Metadata["sha256"] != sum || len(a.Mitigations) == 0 || !strings.Contains(a.Description, "list of known malicious files") {
			t.Errorf("%+v", a)
		}
	}
	if found != 3 {
		t.Fatalf("%d alerts", found)
	}
	if _, shown := w.Evidence()["known_bad_files"]; !shown {
		t.Error("status is missing")
	}
}

func TestKnownFileSettings(t *testing.T) {
	for _, v := range []interface{}{true, map[string]interface{}{"list": []interface{}{"x"}}, map[string]interface{}{"lists": "x"},
		map[string]interface{}{"lists": []interface{}{1}}, map[string]interface{}{"max_file_mb": 0}, map[string]interface{}{"yara_program": 1}} {
		if _, err := parseKnownFiles(map[string]interface{}{"known_bad_files": v}); err == nil {
			t.Errorf("accepted %v", v)
		}
	}
	if cfg, err := parseKnownFiles(nil); cfg != nil || err != nil {
		t.Error("must be off by default")
	}
}

func TestFullQueueIsCounted(t *testing.T) {
	k := &knownFiles{queue: make(chan knownFileJob, 1)}
	for range 3 {
		k.ask(nil, "/x", "/x")
	}
	if k.snapshot().NotAsked != 2 {
		t.Fatalf("%+v", k.snapshot())
	}
}

func TestKnownFilesAfterARestartWithout(t *testing.T) {
	w := New()
	w.known = &knownFiles{}
	if err := w.startKnownFiles(nil); err != nil || w.known != nil {
		t.Fatal("the old lists stayed", err)
	}
	if ValidateKnownFiles(map[string]interface{}{"known_bad_files": map[string]interface{}{"lists": []interface{}{filepath.Join(t.TempDir(), "none")}}}) == nil {
		t.Error("a missing list was accepted")
	}
	if err := ValidateKnownFiles(nil); err != nil {
		t.Error(err)
	}
}

func newKnownFilesForTest(checker *knownbad.Checker, report func(knownFileJob, knownbad.Result)) *knownFiles {
	k := &knownFiles{checker: checker, report: report}
	k.seen, _ = lru.New[string, knownFileState](10)
	return k
}
