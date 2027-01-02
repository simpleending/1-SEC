package runtime

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/knownbad"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rs/zerolog"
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
	if err := w.startKnownFiles(nil, false); err != nil || w.known != nil {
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
	k.seen, _ = lru.New[string, harmlessFile](10)
	return k
}

func TestKnownFileIsReadAgainAfterAHiddenChange(t *testing.T) {
	dir := t.TempDir()
	list, path := filepath.Join(dir, "list"), filepath.Join(dir, "file")
	if err := os.WriteFile(list, fmt.Appendf(nil, "%x\n", sha256.Sum256([]byte("evil"))), 0o600); err != nil {
		t.Fatal(err)
	}
	checker, err := knownbad.Open(knownbad.Config{Lists: []string{list}})
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	k := newKnownFilesForTest(checker, func(knownFileJob, knownbad.Result) { found++ })
	old := time.Now().Add(-time.Hour)
	for _, text := range []string{"good", "evil"} { // same size, and the time is set back
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		k.check(context.Background(), knownFileJob{event: &core.SecurityEvent{}, path: path, open: path})
		time.Sleep(20 * time.Millisecond)
	}
	if found != 1 {
		t.Fatalf("%+v", k.snapshot())
	}
}

// A policy may move only what a sensor of this engine named and read.
func TestKnownFileFromOwnSensorIsMoved(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bad, list := filepath.Join(dir, "bad"), filepath.Join(dir, "list")
	if err := os.WriteFile(bad, []byte("harmless stand-in"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("harmless stand-in")))
	if err := os.WriteFile(list, []byte(sum+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := quietConfig()
	m := cfg.Modules[ModuleName]
	m.Settings = map[string]interface{}{"known_bad_files": map[string]interface{}{"lists": []interface{}{list}}, "process_monitor": false}
	cfg.Modules[ModuleName] = m
	cfg.Enforcement = &core.EnforcementConfig{Enabled: true, Policies: map[string]core.ResponsePolicyYAML{ModuleName: {Enabled: true,
		Actions: []core.ResponseRuleYAML{{Action: "quarantine_file", SkipApproval: true, Params: map[string]string{"quarantine_dir": filepath.Join(dir, "private")}}}}}}
	cp := makeCapturingPipeline()
	re := core.NewResponseEngine(zerolog.Nop(), nil, cp.pipeline, cfg)
	re.Start(context.Background())
	defer re.Stop()
	w := New()
	if err := w.Start(context.Background(), nil, cp.pipeline, cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Stop() }()

	for range 10 { // as often as it wants: it neither moves the file nor uses up our own alert
		reported := core.NewSecurityEvent("api", "file_created", core.SeverityInfo, "another tool")
		reported.Details["sha256"], reported.Details["path"] = sum, bad
		if err := w.HandleEvent(reported); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(bad); err != nil {
		t.Fatal("another tool moved a file", err)
	}
	w.emitFileChange(FileChange{Path: bad, Type: "created"}, "polling")
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Lstat(bad); os.IsNotExist(err) {
			return
		}
	}
	for _, r := range re.GetRecords(20, "") {
		t.Logf("%+v", *r)
	}
	t.Fatal("the file stayed")
}

// A process event only observes. The file that was read from it may still be
// moved, but not one that another tool named.
func TestStartedKnownFileMayBeActedOn(t *testing.T) {
	dir := t.TempDir()
	list, path := filepath.Join(dir, "list"), filepath.Join(dir, "program")
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("harmless stand-in")))
	for name, text := range map[string]string{path: "harmless stand-in", list: sum + "\n"} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cp := makeCapturingPipeline()
	w := New()
	w.pipeline, w.ctx = cp.pipeline, t.Context()
	if err := w.startKnownFiles(map[string]interface{}{"known_bad_files": map[string]interface{}{"lists": []interface{}{list}}}, false); err != nil {
		t.Fatal(err)
	}
	event := core.NewSecurityEvent(ModuleName, "process_start", core.SeverityInfo, "started")
	event.ObservationOnly = true
	w.known.check(t.Context(), knownFileJob{event: event, path: path, open: path, own: true})
	event.Details["hash"], event.Details["path"] = sum, path
	w.known.askAbout(event)
	if len(cp.alerts) != 2 || cp.alerts[0].ObservationOnly || !cp.alerts[1].ObservationOnly {
		t.Fatalf("%+v", cp.alerts)
	}
}

func TestFilesOfTheSystemStay(t *testing.T) {
	for text, stays := range map[string]bool{"package cron": true, "package cron, but changed since": true, "Homebrew package jq, not signed by a maker": true,
		"signed by Microsoft Windows": true, "signed by Software Signing": true, "signed by Example Ltd": false, "signed by Microsofty Ltd": false, "not signed": false, "": false} {
		if got := keptOrigin(fileOrigin{text: text, intact: !strings.Contains(text, "changed")}) != ""; got != stays {
			t.Errorf("%q: %v", text, got)
		}
	}
	if keptOrigin(fileOrigin{text: "signed by Microsoft Windows, but the signature is not valid"}) != "" {
		t.Error("a broken signature protects a file")
	}
}

func TestOnlyTheProgramOfThisFile(t *testing.T) {
	if goruntime.GOOS != "linux" && goruntime.GOOS != "windows" {
		t.Skip("not available here")
	}
	self, err := os.Open(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	info, _ := self.Stat()
	pid := fmt.Sprint(os.Getpid())
	if run, same := runsFrom(pid, info); !same || fmt.Sprint(run.PID) != pid {
		t.Fatalf("%+v %v", run, same)
	}
	other, err := os.Open("known_files_test.go")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	info, _ = other.Stat()
	for _, number := range []string{pid, "", "x", "-1", "0"} {
		if _, same := runsFrom(number, info); same {
			t.Errorf("%q runs from a text file", number)
		}
	}
}

type feedForTest map[string]core.ListedFile

func (f feedForTest) HasChecksums() bool { return len(f) > 0 }
func (f feedForTest) ListedFile(sums []string) (core.ListedFile, bool) {
	for _, sum := range sums {
		if l, found := f[sum]; found {
			return l, true
		}
	}
	return core.ListedFile{}, false
}

// A feed can list a file by any checksum, also after the file was read. It only
// tells: no policy may stop or move something because of it.
func TestFileOnAThreatFeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte("harmless stand-in"), 0o600); err != nil {
		t.Fatal(err)
	}
	cp := makeCapturingPipeline()
	w := New()
	w.pipeline, w.ctx = cp.pipeline, t.Context()
	if err := w.startKnownFiles(nil, true); err != nil {
		t.Fatal(err)
	}
	event := core.NewSecurityEvent(ModuleName, "process_start", core.SeverityInfo, "started")
	w.known.ask(event, path, path)
	if s := w.known.snapshot(); s.Checked != 0 || !s.Feeds {
		t.Fatalf("read without a feed: %+v", s)
	}
	job := knownFileJob{event: event, path: path, open: path, own: true}
	feed := feedForTest{}
	t.Cleanup(core.OfferFileFeeds(feed))
	w.known.check(t.Context(), job)
	if cp.count() != 0 {
		t.Fatal("told without a match")
	}
	feed[fmt.Sprintf("%x", md5.Sum([]byte("harmless stand-in")))] = core.ListedFile{Feed: "lists.example", Dated: time.Now()}
	w.known.check(t.Context(), job) // not read again
	alerts := cp.alerts
	if len(alerts) != 1 || alerts[0].Severity != core.SeverityHigh || !alerts[0].ObservationOnly || !strings.Contains(alerts[0].Description, "lists.example") ||
		alerts[0].Metadata["sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte("harmless stand-in"))) {
		t.Fatalf("%+v", alerts)
	}
	if s := w.known.snapshot(); s.Checked != 1 || s.Found != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestChangedListIsReadWithoutARestart(t *testing.T) {
	dir := t.TempDir()
	list, path := filepath.Join(dir, "list"), filepath.Join(dir, "file")
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path+".new", []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	line := func(text string) string { return fmt.Sprintf("%x\n", sha256.Sum256([]byte(text))) }
	write(list, line("other"))
	write(path, "evil")
	cfg := knownbad.Config{Lists: []string{list}}
	checker, err := knownbad.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	found, unread := 0, 0
	k := newKnownFilesForTest(checker, func(knownFileJob, knownbad.Result) { found++ })
	k.cfg, k.unread = cfg, func(string) { unread++ }
	k.loaded = listMarks(cfg)
	k.looked = k.loaded
	look := func(wantFound, wantUnread int) {
		t.Helper()
		k.check(t.Context(), knownFileJob{event: &core.SecurityEvent{}, path: path, open: path})
		if found != wantFound || unread != wantUnread {
			t.Fatalf("found %d, unread %d: %+v", found, unread, k.snapshot())
		}
	}
	k.reread()
	look(0, 0)
	write(list, line("other")+line("evil"))
	k.reread() // it may still be written
	look(0, 0)
	k.reread()
	look(1, 0)
	write(list, "broken\n")
	for range 4 {
		k.reread()
	}
	look(2, 1)
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		k.reread()
	}
	look(3, 2)
	write(list, line("other"))
	k.reread()
	k.reread()
	look(3, 2)
}
