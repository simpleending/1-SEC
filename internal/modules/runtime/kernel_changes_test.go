package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func changeGuard(targets map[uint32]program) *callGuard {
	seen := map[string]bool{}
	return &callGuard{
		files:     newFileGuard(func(pid uint32) (program, bool) { p, ok := targets[pid]; return p, ok }, nil),
		installed: func(name string) bool { return slices.Contains([]string{"dummy", "nvidia", "wireguard"}, name) },
		origin: func(path string) fileOrigin {
			return fileOrigin{text: "package x", intact: strings.HasPrefix(path, "/usr/bin/") && path != "/usr/bin/own"}
		},
		first: func(key string) bool { old := seen[key]; seen[key] = true; return !old },
	}
}

func placed(p program, path string) program {
	p.detail.path = path
	return p
}

func TestKernelChangesAreJudged(t *testing.T) {
	sshd := calledBy("sshd", "systemd", "sshd: ana", "")
	sshd.detail.uid = "0"
	browser := placed(calledBy("firefox", "bash", "firefox", ""), "/usr/lib/firefox/firefox")
	setuid := struct{ mode, owner uint32 }{0o104755, 0}
	plain := struct{ mode, owner uint32 }{0o100755, 1000}
	for _, c := range []struct {
		why  string
		call kernelCall
		by   program
		want core.Severity // Info: no alert
	}{
		{"udev", kernelCall{kind: callModule, text: "dummy"}, calledBy("(udev-worker)", "systemd-udevd", "", ""), core.SeverityInfo},
		{"kernel asks for it", kernelCall{kind: callModule, text: "dummy"}, calledBy("modprobe", "kworker/u8:1", "/sbin/modprobe -q -- dummy", ""), core.SeverityInfo},
		{"container engine", kernelCall{kind: callModule, text: "dummy"}, calledBy("modprobe", "dockerd", "modprobe dummy", ""), core.SeverityInfo},
		{"graphics driver", kernelCall{kind: callModule, text: "nvidia", disk: moduleOutside | moduleUnsigned}, calledBy("modprobe", "kworker/0:1", "", ""), core.SeverityLow},
		{"by hand", kernelCall{kind: callModule, text: "dummy"}, calledBy("modprobe", "sudo", "modprobe dummy", ""), core.SeverityLow},
		{"own module", kernelCall{kind: callModule, text: "hello", disk: moduleOutside | moduleUnsigned}, calledBy("insmod", "sudo", "insmod hello.ko", ""), core.SeverityMedium},
		{"rootkit with its own loader", kernelCall{kind: callModule, text: "diamorphine", disk: moduleOutside | moduleUnsigned}, placed(calledBy("loader", "bash", "./loader", ""), "/root/loader"), core.SeverityHigh},
		{"copy named modprobe", kernelCall{kind: callModule, text: "x", disk: moduleOutside}, placed(calledBy("modprobe", "bash", "./modprobe", ""), "/tmp/modprobe"), core.SeverityHigh},
		{"from a container", kernelCall{kind: callModule, text: "dummy"}, calledBy("modprobe", "sh", "modprobe dummy", "mnt:[1]"), core.SeverityHigh},
		{"from a web server", kernelCall{kind: callModule, text: "dummy"}, calledBy("modprobe", "php-fpm", "modprobe dummy", ""), core.SeverityHigh},
		{"reported by its command", kernelCall{kind: callModule, text: "x", disk: moduleOutside}, calledBy("insmod", "bash", "insmod /tmp/x.ko", ""), core.SeverityInfo},

		{"systemd", kernelCall{kind: callBPF, disk: 26, text: "restrict_fs"}, calledBy("systemd", "", "", ""), core.SeverityInfo},
		{"filter of a container", kernelCall{kind: callBPF, disk: 15}, calledBy("own", "bash", "", ""), core.SeverityInfo},
		{"tool from a package", kernelCall{kind: callBPF, disk: 2}, calledBy("execsnoop-bpfcc", "bash", "", ""), core.SeverityInfo},
		{"falco in a container", kernelCall{kind: callBPF, disk: 17}, calledBy("falco", "", "", "mnt:[1]"), core.SeverityLow},
		{"unknown", kernelCall{kind: callBPF, disk: 2, text: "hook"}, calledBy("own", "bash", "./own", ""), core.SeverityMedium},
		{"script", kernelCall{kind: callBPF, disk: 5}, calledBy("python3", "bash", "python3 a.py", ""), core.SeverityMedium},
		{"network hook from a container", kernelCall{kind: callBPF, disk: 6}, calledBy("own", "sh", "", "mnt:[1]"), core.SeverityMedium},
		{"copy named bpftool", kernelCall{kind: callBPF, disk: 2}, placed(calledBy("bpftool", "bash", "", ""), "/tmp/bpftool"), core.SeverityMedium},

		{"sudo", kernelCall{kind: callRoot, name: "sudo", file: 1000, exe: setuid}, calledBy("sudo", "bash", "sudo id", ""), core.SeverityInfo},
		{"doas, already replaced by its command", kernelCall{kind: callRoot, name: "doas", file: 1000, exe: setuid}, placed(calledBy("backup", "bash", "", ""), "/opt/backup"), core.SeverityInfo},
		{"ended at once", kernelCall{kind: callRoot, name: "ping", file: 1000, exe: setuid}, program{}, core.SeverityInfo},
		{"sandbox of a browser", kernelCall{kind: callRoot, name: "chrome-sandbox", file: 1000, exe: setuid}, placed(calledBy("chrome-sandbox", "chrome", "", ""), "/opt/google/chrome/chrome-sandbox"), core.SeverityInfo},
		{"own tool with root rights", kernelCall{kind: callRoot, name: "mount-nas", file: 1000, exe: setuid}, placed(calledBy("mount-nas", "bash", "", ""), "/opt/nas/mount-nas"), core.SeverityMedium},
		{"left behind shell", kernelCall{kind: callRoot, name: "sh2", file: 33, exe: setuid}, placed(calledBy("sh2", "php", "", ""), "/var/tmp/sh2"), core.SeverityHigh},
		{"kernel exploit", kernelCall{kind: callRoot, name: "a", file: 1000, exe: plain}, placed(calledBy("a", "bash", "./a", ""), "/home/ana/a"), core.SeverityHigh},
		{"kernel exploit named sudo", kernelCall{kind: callRoot, name: "sudo", file: 1000, exe: plain}, placed(calledBy("sudo", "bash", "./sudo", ""), "/home/ana/sudo"), core.SeverityHigh},
		{"file with root rights of somebody else", kernelCall{kind: callRoot, name: "b", file: 1000, exe: struct{ mode, owner uint32 }{0o104755, 1000}}, calledBy("b", "bash", "", ""), core.SeverityHigh},

		{"debugger", kernelCall{kind: callMemory, pid: 7, file: 21}, calledBy("gdb", "bash", "", ""), core.SeverityInfo},
		{"itself", kernelCall{kind: callMemory, pid: 7, file: 7}, calledBy("own", "bash", "", ""), core.SeverityInfo},
		{"parts of a browser", kernelCall{kind: callMemory, pid: 7, file: 22}, browser, core.SeverityInfo},
		{"into the sign-in server", kernelCall{kind: callMemory, pid: 7, file: 21}, calledBy("own", "bash", "", ""), core.SeverityHigh},
		{"into another program", kernelCall{kind: callMemory, pid: 7, file: 22}, calledBy("python3", "bash", "", ""), core.SeverityMedium},
		{"target that ended", kernelCall{kind: callMemory, pid: 7, file: 99}, calledBy("own", "bash", "", ""), core.SeverityMedium},
		{"copy named gdb", kernelCall{kind: callMemory, pid: 7, file: 21}, placed(calledBy("gdb", "bash", "", ""), "/dev/shm/gdb"), core.SeverityHigh},
	} {
		g := changeGuard(map[uint32]program{21: sshd, 22: browser})
		f, did, found := g.changed(c.call, c.by)
		if !found {
			f.severity = core.SeverityInfo
		}
		if f.severity != c.want || found && (did == "" || f.why == "") {
			t.Errorf("%s: %v %q %v", c.why, f, did, found)
		}
		if found && len(getRuntimeMitigations(f.kind)) < 2 {
			t.Errorf("%s: no advice for %s", c.why, f.kind)
		}
		if found && c.call.kind != callModule && c.call.kind != callRoot {
			if _, _, again := g.changed(c.call, c.by); again {
				t.Errorf("%s: reported twice in an hour", c.why)
			}
		}
	}
}

func TestInstalledModule(t *testing.T) {
	root := t.TempDir()
	for path, text := range map[string]string{
		"proc/sys/kernel/osrelease":       "6.8.0-1\n",
		"lib/modules/6.8.0-1/modules.dep": "kernel/net/wireguard/wireguard.ko.zst: kernel/x.ko\nupdates/dkms/vbox-drv.ko:\n",
	} {
		full := filepath.Join(root, filepath.FromSlash(path))
		_ = os.MkdirAll(filepath.Dir(full), 0o700)
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]bool{"wireguard": true, "vbox_drv": true, "x": false, "wire": false, "": false} {
		if got := installedModule(root, name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
	if installedModule(t.TempDir(), "wireguard") {
		t.Error("without a list nothing is installed")
	}
}

func TestHiddenPrograms(t *testing.T) {
	proc := t.TempDir()
	put := func(pid int, text string) {
		dir := filepath.Join(proc, fmt.Sprint(pid))
		_ = os.MkdirAll(dir, 0o700)
		if err := os.WriteFile(filepath.Join(dir, "status"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(1, "Name:\tinit\nTgid:\t1\n")
	put(50, "Name:\tapp\nTgid:\t50\n")
	alive := map[int]bool{1: true, 50: true, 77: true}
	passes := 0
	h := &hiddenSearch{proc: proc, exists: func(pid int) bool { return alive[pid] }, pause: func() bool { passes++; return true }}
	hidden, covered, err := h.pass(10000)
	if err != nil || len(covered) != 0 || !slices.Equal(hidden, []int{77}) {
		t.Fatalf("%v %v %v", hidden, covered, err)
	}
	if hidden, _, _ = h.pass(10000); len(hidden) != 0 {
		t.Fatalf("reported twice: %v", hidden)
	}
	// One that only starts or ends during the search is not hidden.
	h.known = nil
	h.pause = func() bool { delete(alive, 77); return true }
	if hidden, _, _ = h.pass(10000); len(hidden) != 0 {
		t.Fatalf("a program that ended: %v", hidden)
	}
	_ = os.MkdirAll(filepath.Join(proc, "self"), 0o700)
	if err := os.WriteFile(filepath.Join(proc, "self", "mountinfo"), []byte("1 2 0:5 / /proc rw - proc proc rw\n3 2 0:6 / /proc/50 rw - tmpfs none rw\n4 2 0:6 / /proc/sys/fs rw - x x rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, covered, _ = h.pass(100); !slices.Equal(covered, []int{50}) {
		t.Fatalf("covered: %v", covered)
	}
	h.pause = func() bool { return false }
	if hidden, covered, err = h.pass(1 << 20); hidden != nil || covered != nil || err != nil {
		t.Fatal("a stopped search still reported")
	}
	h.proc = filepath.Join(proc, "none")
	if _, _, err = h.pass(10); err == nil {
		t.Fatal("no error without a list")
	}

	cp := makeCapturingPipeline()
	w := startedModuleWithPipeline(t, cp)
	defer func() { _ = w.Stop() }()
	w.reportHidden(proc, "host", []int{77, 78}, false)
	if cp.count() != 1 || !cp.hasAlertType("hidden_process") {
		t.Fatalf("%v", cp.alertTitles())
	}
}

func TestThreadsAreNotHiddenPrograms(t *testing.T) {
	proc := t.TempDir()
	dir := filepath.Join(proc, "60")
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "status"), []byte("Name:\tworker\nTgid:\t50\n"), 0o600)
	h := &hiddenSearch{proc: proc}
	if !h.thread(60) || h.thread(61) {
		t.Fatal("a part of a program was not recognized")
	}
}

func TestHidesOthers(t *testing.T) {
	for line, want := range map[string]bool{
		"24 30 0:22 / /proc rw,nosuid - proc proc rw":                   false,
		"24 30 0:22 / /proc rw,nosuid - proc proc rw,hidepid=2":         true,
		"24 30 0:22 / /proc rw,nosuid - proc proc rw,hidepid=invisible": true,
		"24 30 0:22 / /proc rw,nosuid - proc proc rw,hidepid=0":         false,
		"24 30 0:22 / /mnt/proc rw - proc proc rw,hidepid=2":            false,
	} {
		if hidesOthers(line) != want {
			t.Errorf("%q: %v", line, !want)
		}
	}
}
