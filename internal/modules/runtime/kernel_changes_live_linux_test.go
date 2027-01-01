//go:build linux && (amd64 || arm64)

package runtime

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"

	"github.com/1sec-project/1sec/internal/core"
)

// TestLoadsKernelProgram is the other program in the test below. It loads
// something harmless into the kernel.
func TestLoadsKernelProgram(t *testing.T) {
	if os.Getenv("ONESEC_TEST_LOAD_KERNEL_PROGRAM") == "" {
		t.Skip("only for the test below")
	}
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Name: "harmless", Type: ebpf.TracePoint, License: "GPL", Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()}})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	_ = p.Close()
}

// Uses the real kernel, so it needs root and a computer that is thrown away.
func TestLiveKernelChanges(t *testing.T) {
	if os.Getenv("ONESEC_TEST_LIVE_CONNECTOR") == "" {
		t.Skip("needs a Linux host and root")
	}
	w, cp, config := New(), makeCapturingPipeline(), core.DefaultConfig()
	mod := config.Modules[ModuleName]
	mod.Settings = map[string]any{"realtime_enabled": false, "autostart_watch": false}
	config.Modules[ModuleName] = mod
	if err := w.Start(t.Context(), nil, cp.pipeline, config); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	// What the kernel tells about root rights, beside what becomes of it.
	var rootMu sync.Mutex
	var roots []string
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go watchKernelCalls(ctx, callListener{status: func(string, string, int) {}, failed: func(string, error) {}, lost: func(uint64) {}, take: func(c kernelCall) {
		if c.kind == callRoot {
			exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", c.pid))
			rootMu.Lock()
			defer rootMu.Unlock()
			roots = append(roots, fmt.Sprintf("%+v runs %q %v", c, exe, err))
		}
	}})
	for end := time.Now().Add(10 * time.Second); w.ProcessMonitorStatus().Calls.State == "starting"; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the kernel checks did not start")
		}
	}
	t.Logf("%+v", *w.ProcessMonitorStatus().Calls)
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Errorf("%s %v: %v %s", name, args, err, out)
		}
	}
	// The package lists are read before some alerts, which takes seconds on a slow disk.
	titles := func(from int, want string) []string {
		for end := time.Now().Add(20 * time.Second); want != "" && len(cp.alertTitles()) == from && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		}
		time.Sleep(time.Second)
		return cp.alertTitles()[from:]
	}
	expect := func(what string, want string, act func()) {
		t.Helper()
		before := len(cp.alertTitles())
		act()
		got := titles(before, want)
		if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0] != want) {
			cp.mu.Lock()
			defer cp.mu.Unlock()
			for _, a := range cp.alerts[before:] {
				t.Log(a.Description)
			}
			t.Errorf("%s: got %q, want %q", what, got, want)
		}
	}

	loaded, _ := os.ReadFile("/proc/modules")
	module := ""
	for _, name := range []string{"dummy", "ifb", "nlmon", "veth", "zram", "sctp"} {
		where, _ := exec.Command("modinfo", "-n", name).Output()
		if strings.HasPrefix(string(where), "/") && !strings.Contains("\n"+string(loaded), "\n"+name+" ") {
			module = name
			break
		}
	}
	if module != "" {
		expect("module by hand", "Kernel Module Loaded", func() { run("sh", "-c", "modprobe "+module+"; true") })
		run("modprobe", "-r", module)
	} else {
		t.Log("this kernel has no module to load")
	}

	expect("program inside the kernel", "Program Placed Inside The Kernel", func() {
		c := exec.Command(os.Args[0], "-test.run=^TestLoadsKernelProgram$")
		c.Env = append(os.Environ(), "ONESEC_TEST_LOAD_KERNEL_PROGRAM=1")
		if out, err := c.CombinedOutput(); err != nil {
			t.Errorf("%v %s", err, out)
		}
	})

	target := func(name string, args ...string) string {
		c := exec.Command(name, args...)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
		time.Sleep(200 * time.Millisecond)
		return fmt.Sprint(c.Process.Pid)
	}
	// Both write the bytes that are there already.
	find := "import ctypes,sys\np=int(sys.argv[1])\na=[int(l.split('-')[0],16) for l in open(f'/proc/{p}/maps') if '[stack]' in l][0]\n"
	expect("memory through its file", "Program Wrote Into The Memory Of Another One", func() {
		run("python3", "-c", find+"f=open(f'/proc/{p}/mem','r+b',0); f.seek(a); b=f.read(8); f.seek(a); f.write(b)\nimport time; time.sleep(.3)", target("sleep", "60"))
	})
	expect("memory through a call", "Program Wrote Into The Memory Of Another One", func() {
		run("python3", "-c", find+`class V(ctypes.Structure): _fields_=[('b',ctypes.c_void_p),('l',ctypes.c_size_t)]
b=ctypes.create_string_buffer(8); l=V(ctypes.cast(b,ctypes.c_void_p).value,8); r=V(a,8); c=ctypes.CDLL(None,use_errno=True)
assert c.process_vm_readv(p,ctypes.byref(l),1,ctypes.byref(r),1,0)==8
assert c.process_vm_writev(p,ctypes.byref(l),1,ctypes.byref(r),1,0)==8
import time; time.sleep(.3)`, target("tail", "-f", "/dev/null"))
	})
	expect("its own memory", "", func() {
		run("python3", "-c", "import os\np=os.getpid()\n"+strings.ReplaceAll(strings.TrimPrefix(find, "import ctypes,sys\np=int(sys.argv[1])\n"), "{p}", "self")+"f=open('/proc/self/mem','r+b',0); f.seek(a); b=f.read(8); f.seek(a); f.write(b)")
	})

	expect("ordinary change of account", "", func() {
		run("setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "sh", "-c", "passwd -S nobody >/dev/null 2>&1; true")
	})
	// Some disks do not give such rights at all (nosuid), and then nothing happens.
	dir, rooted := "", ""
	for _, parent := range []string{"/var/tmp", "/opt", "/usr/local"} {
		made, err := os.MkdirTemp(parent, "onesec-live-")
		if err != nil {
			continue
		}
		defer os.RemoveAll(made)
		_ = os.Chmod(made, 0o755) // #nosec G302 -- another account has to reach it
		dir = made
		who := filepath.Join(made, "who")
		run("cp", "/usr/bin/id", who)
		_ = os.Chmod(who, 0o755|os.ModeSetuid) // #nosec G302 -- the thing under test, deleted below
		out, err := exec.Command("setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", who, "-u").CombinedOutput()
		t.Logf("a file with root rights in %s makes its user %s %v", parent, strings.TrimSpace(string(out)), err)
		if strings.TrimSpace(string(out)) == "0" {
			rooted = filepath.Join(made, "rooted")
			break
		}
	}
	if rooted == "" {
		t.Error("no disk here gives root rights through a file")
	} else {
		run("cp", "/usr/bin/sleep", rooted)
		_ = os.Chmod(rooted, 0o755|os.ModeSetuid) // #nosec G302 -- as above
		// setpriv keeps the right to change accounts until it starts something, so a
		// shell without that right has to start the file.
		run("setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "sh", "-c", rooted+" 1; true")
		// The try above can have an alert of its own, so only this file counts.
		about := func() (n int) {
			cp.mu.Lock()
			defer cp.mu.Unlock()
			for _, a := range cp.alerts {
				if a.Title == "Program Outside The System Folders Gives Root Rights" && strings.Contains(a.Description, rooted) {
					n++
				}
			}
			return n
		}
		for end := time.Now().Add(20 * time.Second); about() == 0 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		}
		time.Sleep(time.Second)
		if n := about(); n != 1 {
			t.Errorf("left behind file with root rights: %d alerts about %s; all: %q; %+v", n, rooted, cp.alertTitles(), *w.ProcessMonitorStatus().Calls)
			rootMu.Lock()
			t.Logf("the kernel told: %q", roots)
			rootMu.Unlock()
		}
	}

	search := &hiddenSearch{proc: "/proc", pause: func() bool { time.Sleep(time.Millisecond); return true }, exists: func(pid int) bool { _, err := unix.Getpgid(pid); return err == nil }}
	began := time.Now()
	hidden, covered, err := search.pass(1 << 22)
	t.Logf("searched in %v: %v %v %v", time.Since(began), hidden, covered, err)
	if err != nil || len(hidden) != 0 || len(covered) != 0 {
		t.Error("an ordinary computer has no hidden programs")
	}
	victim := target("sleep", "61")
	run("mount", "--bind", dir, "/proc/"+victim)
	_, covered, _ = search.pass(1 << 16)
	run("umount", "/proc/"+victim)
	if !slices.Contains(strings.Fields(strings.Trim(fmt.Sprint(covered), "[]")), victim) {
		t.Errorf("the covered program %s was not found: %v", victim, covered)
	}
	t.Logf("%+v", *w.ProcessMonitorStatus().Calls)
}
