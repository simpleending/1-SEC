package ransomware

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// scrambler starts the helper of this test as a program of its own.
func scrambler(t *testing.T, dir string) (cmd *exec.Cmd, ended chan struct{}) {
	t.Helper()
	data, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(t.TempDir(), "scrambler.exe")
	if err := os.WriteFile(program, data, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(program, "-test.run=^TestScrambleHelper$")
	cmd.Env = append(os.Environ(), "ONESEC_TEST_SCRAMBLE="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended = make(chan struct{})
	go func() { _ = cmd.Wait(); close(ended) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-ended
		time.Sleep(50 * time.Millisecond) // Windows frees the file a moment later
	})
	return cmd, ended
}

// TestStopProgramEndsOnlyTheProgramOfThisTest runs the whole way: real changes
// by a program that the test started, the alert, and the response.
func TestStopProgramEndsOnlyTheProgramOfThisTest(t *testing.T) {
	if runtime.GOOS != "windows" && (runtime.GOOS != "linux" || os.Geteuid() != 0) {
		t.Skip("the system does not name the program here")
	}
	for _, c := range []struct {
		what      string
		stop, dry bool
		status    core.ActionStatus
	}{
		{"not chosen", false, false, ""},
		{"dry run", true, true, core.ActionStatusDryRun},
		{"on", true, false, core.ActionStatusSuccess},
	} {
		attack := func(t *testing.T) (named bool) {
			d := newDocFixture(t, true)
			names := d.documents(400)
			cfg := core.DefaultConfig()
			cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{
				"watch_documents": []any{d.dir}, "stop_program": c.stop, "encryption_threshold": 10, "canary_state_file": filepath.Join(t.TempDir(), "s.json")}}
			cfg.Enforcement = &core.EnforcementConfig{Enabled: true, DryRun: c.dry, Policies: map[string]core.ResponsePolicyYAML{
				ModuleName: {Enabled: true, MinSeverity: "HIGH", MaxActionsPerMin: 5, Actions: []core.ResponseRuleYAML{{Action: "kill_process", MinSeverity: "CRITICAL"}}}}}
			pipeline := core.NewAlertPipeline(zerolog.Nop(), 1000)
			response := core.NewResponseEngine(zerolog.Nop(), nil, pipeline, cfg)
			alerts := make(chan *core.Alert, 10)
			pipeline.AddHandler(func(a *core.Alert) { response.HandleAlertForTest(a); alerts <- a })
			module := New()
			if err := module.Start(t.Context(), nil, pipeline, cfg); err != nil {
				t.Fatal(err)
			}
			defer module.Stop()
			for end := time.Now().Add(20 * time.Second); module.DocumentStatus().Folders[0].State == "learning" && time.Now().Before(end); {
				time.Sleep(50 * time.Millisecond)
			}
			time.Sleep(1500 * time.Millisecond)
			want := map[string]string{"": stopOff, string(core.ActionStatusDryRun): stopDryRun, string(core.ActionStatusSuccess): stopEnabled}[string(c.status)]
			if got := module.DocumentStatus().Stop; got != want {
				t.Fatalf("status says %q, want %q", got, want)
			}
			cmd, ended := scrambler(t, d.dir)
			over, last := ended, (<-chan time.Time)(nil)
			for told := 1; !named; {
				select {
				case <-over:
					over, last = nil, time.After(searchTime+2*time.Second) // a search may still be at work
				case <-last:
					if told == 1 {
						t.Fatal("no alert")
					}
					return false // Windows did not show it in time
				case a := <-alerts:
					named = a.Metadata["executable_path"] == cmd.Path
					if !named && (runtime.GOOS != "windows" || told > 1 || !strings.Contains(a.Description, notCaught)) {
						t.Fatalf("alert %d %q names %v", told, a.Description, a.Metadata)
					}
					told++
				case <-time.After(60 * time.Second):
					t.Fatal("no alert")
				}
			}
			<-ended
			left := 0
			for _, name := range names {
				if data, err := os.ReadFile(d.path(name)); err == nil && len(data) > 0 {
					left++
				}
			}
			t.Logf("%d of %d files are still there", left, len(names))
			if stopped := left > len(names)/10; stopped != (c.status == core.ActionStatusSuccess) {
				t.Fatalf("%d files are left", left)
			}
			var got core.ActionStatus
			for end := time.Now().Add(3 * time.Second); got != c.status && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				for _, r := range response.GetRecords(10, ModuleName) {
					got = r.Status
				}
			}
			if got != c.status {
				t.Fatalf("record says %q, want %q", got, c.status)
			}
			return true
		}
		t.Run(c.what, func(t *testing.T) {
			for n := range 3 { // Windows cannot promise the name, see TestTheSystemTellsAboutRealChanges
				if attack(t) {
					return
				}
				t.Logf("attempt %d did not name the program", n+1)
			}
			t.Fatal("the program was not named in three attacks")
		})
	}
}

func TestDecoysNameTheProgram(t *testing.T) {
	dir := t.TempDir()
	settings := canarySettings(t, dir)
	module, got := startCanaryModule(t, settings)
	first, second := module.canaries.files[0], module.canaries.files[1]
	_ = module.Stop() // this test speaks for the system
	run := &core.ProcessRun{PID: 4711, Start: 5, Name: "locker", Path: "/tmp/locker"}
	if err := os.WriteFile(first.Path, noise(5000), 0o600); err != nil {
		t.Fatal(err)
	}
	if !encryptedDecoy(first.Path) {
		t.Error("a decoy with random data was not seen as encrypted")
	}
	module.reportCanary([]canaryFinding{{file: first, change: "modified", by: run}})
	module.reportCanary([]canaryFinding{{file: second, change: "modified", by: run}})
	alerts := got.all()
	if len(alerts) != 1 {
		t.Fatalf("%d alerts for two decoys of one program", len(alerts))
	}
	if a := alerts[0]; a.Metadata["process_id"] != "4711" || !strings.Contains(a.Description, "locker (process 4711, /tmp/locker)") {
		t.Fatalf("alert = %q, %v", a.Description, a.Metadata)
	}

	// Somebody cleans up. That is worth an alert, but no proof against a program.
	if err := os.Remove(second.Path); err != nil {
		t.Fatal(err)
	}
	if encryptedDecoy(second.Path) {
		t.Error("a deleted decoy was called encrypted")
	}
}

func TestDecoysAreCheckedAtOnce(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("the system does not report changes here")
	}
	dir := t.TempDir()
	module, got := startCanaryModule(t, canarySettings(t, dir)) // looks by itself once an hour
	if err := os.WriteFile(module.CanaryStatus().Paths[0], noise(3000), 0o600); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); len(got.all()) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			if runtime.GOOS == "linux" {
				t.Skip("this Linux does not report changes to the test")
			}
			t.Fatal("the change was not reported")
		}
	}
	_ = module.Stop()
}

func TestOneAttackOnDecoysAndDocumentsIsOneAlert(t *testing.T) {
	d := newDocFixture(t, false)
	files := d.documents(40)
	d.learn()
	module := New()
	module.documents = d.w
	decoy := canaryFile{Path: d.path("letters/!decoy.csv")}
	s := d.w.decoyTouched(decoy.Path, d.run, true)
	if !s.tell || !s.proof {
		t.Fatalf("the first sign was not told: %+v", s)
	}
	d.w.decoyTold(decoy.Path, s)
	for _, f := range files {
		d.write(f, noise(5000))
	}
	d.settle()
	if len(d.found) != 0 {
		t.Fatalf("a second alert: %+v", d.found)
	}
	d.w.roots[0].burst = nil
	for _, f := range d.documents(20) {
		d.w.files[d.w.key(d.path(f))] = docFile{kind: contentKnown, since: 1}
		d.write(f, noise(5000))
	}
	if s := d.w.decoyTouched(decoy.Path, nil, false); s.tell || s.lost != 20 || len(d.found) != 1 {
		t.Fatalf("%+v, alerts %+v", s, d.found)
	}
}

func TestStopModeIsHonest(t *testing.T) {
	kill := map[string]core.ResponsePolicyYAML{ModuleName: {Enabled: true, Actions: []core.ResponseRuleYAML{{Action: "kill_process"}}}}
	for _, c := range []struct {
		want  string
		asked bool
		e     *core.EnforcementConfig
	}{
		{stopOff, false, &core.EnforcementConfig{Enabled: true, Policies: kill}},
		{stopNoRule, true, nil},
		{stopNoRule, true, &core.EnforcementConfig{Policies: kill}},
		{stopNoRule, true, &core.EnforcementConfig{Enabled: true, Preset: "lax"}},
		{stopDryRun, true, &core.EnforcementConfig{Enabled: true, DryRun: true, Preset: "safe"}},
		{stopEnabled, true, &core.EnforcementConfig{Enabled: true, Preset: "safe"}},
		{stopEnabled, true, &core.EnforcementConfig{Enabled: true, Policies: kill}},
	} {
		if got := stopMode(&core.Config{Enforcement: c.e}, c.asked); got != c.want {
			t.Errorf("%+v: %q, want %q", c.e, got, c.want)
		}
	}
}

// A program has finished one decoy and still writes the next, so the system has
// named it only for the first one.
func TestDecoysOfOneProgramAreOneAlert(t *testing.T) {
	run := &core.ProcessRun{PID: 4711, Start: 5, Name: "locker", Path: "/tmp/locker"}
	other := &core.ProcessRun{PID: 4712, Start: 6, Name: "cleaner", Path: "/tmp/cleaner"}
	for _, c := range []struct {
		name          string
		first, second *core.ProcessRun // known at the first look
		later         *core.ProcessRun // the second one, a moment later
		alerts        int
		names         string
	}{
		{"both known", run, run, nil, 1, "locker"},
		{"the second later", run, nil, run, 1, "locker"},
		{"the second never", run, nil, nil, 1, "locker"},
		{"the first look was too early for both", nil, nil, run, 1, "locker"},
		{"never known", nil, nil, nil, 1, "did not say"},
		{"another program", run, nil, other, 2, "cleaner"},
	} {
		t.Run(c.name, func(t *testing.T) {
			module, got := startCanaryModule(t, canarySettings(t, t.TempDir()))
			_ = module.Stop() // this test speaks for the system
			m := module.canaries
			m.hold = 300 * time.Millisecond
			files := m.files
			clear(m.seen)
			for n, by := range []*core.ProcessRun{c.first, c.second} {
				if err := os.WriteFile(files[n].Path, noise(3000), 0o600); err != nil {
					t.Fatal(err)
				}
				if by != nil {
					m.seen[filepath.Base(files[n].Path)] = by
				}
			}
			m.scan()
			if c.first == nil && len(got.all()) != 0 {
				t.Fatal("the alert did not wait for the name")
			}
			if c.first != nil && len(got.all()) != 1 {
				t.Fatal("a known program must be told at once")
			}
			if c.later != nil {
				for _, f := range files {
					if m.seen[filepath.Base(f.Path)] == nil {
						m.seen[filepath.Base(f.Path)] = c.later
					}
				}
			}
			m.scan()
			time.Sleep(350 * time.Millisecond)
			m.scan()
			m.scan()
			alerts := got.all()
			if len(alerts) != c.alerts || !strings.Contains(alerts[len(alerts)-1].Description, c.names) {
				t.Fatalf("%d alerts, the last is %q", len(alerts), alerts[len(alerts)-1].Description)
			}
			for _, f := range files {
				if !strings.Contains(alerts[0].Description, f.Path) {
					t.Errorf("the alert lost %s: %q", f.Path, alerts[0].Description)
				}
			}
			if s := module.CanaryStatus(); len(s.Changed) != 2 || s.Triggered != 2 || len(m.held)+len(m.mentioned) != 0 {
				t.Errorf("status %+v, held %v, mentioned %v", s, m.held, m.mentioned)
			}
		})
	}
}

// What is left running could write into a folder that is gone, or meet the next start.
func TestNothingRunsAfterStop(t *testing.T) {
	d := newDocFixture(t, true)
	d.documents(300)
	decoys, backups := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(backups, "a.tar"), prose(100), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := canarySettings(t, decoys)
	settings["watch_documents"] = []any{d.dir}
	settings["backups"] = []any{map[string]any{"name": "nas", "from": "folder", "path": backups}}
	settings["backup_state_file"] = filepath.Join(t.TempDir(), "backups.json")
	for _, wait := range []time.Duration{0, time.Millisecond, 100 * time.Millisecond, time.Second} {
		module, _ := startCanaryModule(t, settings)
		time.Sleep(wait)
		module.documents.mu.Lock() // as if many files were just lost
		root := module.documents.roots[0]
		b := module.documents.burst(root, time.Now())
		module.documents.mu.Unlock()
		if module.documents.search != nil {
			module.documents.run(func() { module.documents.find(root, b, d.dir) })
		}
		began := time.Now()
		_ = module.Stop()
		stacks := make([]byte, 1<<20)
		stacks = stacks[:runtime.Stack(stacks, true)]
		for _, part := range []string{"(*documentWatch)", "(*canaryMonitor).watch", "(*backupWatch)", "readFolder", "(*folderGuard)", "(*writeSearch)"} {
			if strings.Contains(string(stacks), part) {
				t.Errorf("%s runs on after Stop, %s after the start", part, wait)
			}
		}
		if took := time.Since(began); took > 2500*time.Millisecond {
			t.Errorf("Stop took %s", took)
		}
	}
}

// The same with a real program, which writes each decoy in several parts.
func TestARealProgramOnTwoDecoysIsOneAlert(t *testing.T) {
	dir := t.TempDir()
	letters := filepath.Join(dir, "letters")
	if err := os.Mkdir(letters, 0o700); err != nil {
		t.Fatal(err)
	}
	settings := canarySettings(t, letters)
	settings["canary_check_seconds"] = 1
	module, got := startCanaryModule(t, settings)
	module.canaries.mu.Lock()
	module.canaries.hold = canaryHold
	paths := []string{module.canaries.files[0].Path, module.canaries.files[1].Path}
	module.canaries.mu.Unlock()
	cmd, ended := scrambler(t, dir)
	<-ended
	time.Sleep(canaryHold + 2*time.Second)
	alerts, status := got.all(), module.CanaryStatus()
	if len(alerts) != 1 || len(status.Changed) != 2 {
		t.Fatalf("%d alerts, changes %q", len(alerts), status.Changed)
	}
	if status.Named && alerts[0].Metadata["executable_path"] != cmd.Path {
		t.Fatalf("the alert does not name the program: %q", alerts[0].Description)
	}
	if !status.Named && (!strings.Contains(alerts[0].Description, paths[0]) || !strings.Contains(alerts[0].Description, paths[1])) {
		t.Fatalf("the alert lost a decoy: %q", alerts[0].Description)
	}
}
