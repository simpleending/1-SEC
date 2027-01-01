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
		t.Run(c.what, func(t *testing.T) {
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
			defer func() { _ = module.Stop(); time.Sleep(400 * time.Millisecond) }()
			for end := time.Now().Add(20 * time.Second); module.DocumentStatus().Folders[0].State == "learning" && time.Now().Before(end); {
				time.Sleep(50 * time.Millisecond)
			}
			time.Sleep(1500 * time.Millisecond)
			want := map[string]string{"": stopOff, string(core.ActionStatusDryRun): stopDryRun, string(core.ActionStatusSuccess): stopEnabled}[string(c.status)]
			if got := module.DocumentStatus().Stop; got != want {
				t.Fatalf("status says %q, want %q", got, want)
			}
			cmd, ended := scrambler(t, d.dir)
			select {
			case a := <-alerts:
				if a.Metadata["executable_path"] != cmd.Path {
					t.Fatalf("alert %q names %v", a.Description, a.Metadata)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("no alert")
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
		})
	}
}

func TestDecoysNameTheProgram(t *testing.T) {
	dir := t.TempDir()
	settings := canarySettings(t, dir)
	module, got := startCanaryModule(t, settings)
	first, second := module.canaries.files[0], module.canaries.files[1]
	_ = module.Stop() // this test speaks for the system
	time.Sleep(400 * time.Millisecond)
	run := &core.ProcessRun{PID: 4711, Start: 5, Name: "locker", Path: "/tmp/locker"}
	if err := os.WriteFile(first.Path, noise(5000), 0o600); err != nil {
		t.Fatal(err)
	}
	if !encryptedDecoy(first.Path) {
		t.Error("a decoy with random data was not seen as encrypted")
	}
	module.reportCanary(first, "modified", run)
	module.reportCanary(second, "modified", run)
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
	time.Sleep(400 * time.Millisecond)
}

func TestOneAttackOnDecoysAndDocumentsIsOneAlert(t *testing.T) {
	d := newDocFixture(t, false)
	files := d.documents(40)
	d.learn()
	module := New()
	module.documents = d.w
	decoy := canaryFile{Path: d.path("letters/!decoy.csv")}
	if _, _, tell := d.w.decoyTouched(decoy.Path, d.run); !tell {
		t.Fatal("the first sign was not told")
	}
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
	if _, lost, tell := d.w.decoyTouched(decoy.Path, nil); tell || lost != 20 || len(d.found) != 1 {
		t.Fatalf("lost %d, told %v, alerts %+v", lost, tell, d.found)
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
