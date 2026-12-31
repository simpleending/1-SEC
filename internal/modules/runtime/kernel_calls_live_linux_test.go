//go:build linux && (amd64 || arm64)

package runtime

import (
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// Uses the real kernel, so it needs root. Everything stays on 127.0.0.1 and in
// a temporary folder. The links it makes are deleted again at once.
func TestLiveKernelCalls(t *testing.T) {
	if os.Getenv("ONESEC_TEST_LIVE_CONNECTOR") == "" {
		t.Skip("needs a Linux host and root")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("needs python3")
	}
	w, cp, config := New(), makeCapturingPipeline(), core.DefaultConfig()
	mod := config.Modules[ModuleName]
	mod.Settings = map[string]any{"realtime_enabled": false} // the rest is on by default
	config.Modules[ModuleName] = mod
	if err := w.Start(t.Context(), nil, cp.pipeline, config); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	for end := time.Now().Add(10 * time.Second); w.ProcessMonitorStatus().Calls.State == "starting"; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the kernel checks did not start")
		}
	}
	calls := *w.ProcessMonitorStatus().Calls
	t.Logf("%+v", calls)
	if calls.State != "observed" || calls.Checks != callChecks {
		t.Fatal("not every kernel check works here")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	port := listener.Addr().String()[strings.LastIndex(listener.Addr().String(), ":")+1:]
	dir, hard := t.TempDir(), "/etc/onesec-live-test-link"
	defer os.Remove(hard)
	python := func(code string) {
		if out, err := exec.Command("python3", "-c", "import os,socket,time,ctypes,subprocess\n"+code).CombinedOutput(); err != nil {
			t.Errorf("%v %s", err, out)
		}
	}
	// None of these command lines gives the act away to the older checks.
	python("a='sha'; os.symlink('/etc/'+a+'dow','" + dir + "/a'); os.unlink('" + dir + "/a')")
	python("os.symlink('/ro'+'ot','" + dir + "/b')")
	python("a='sha'; os.link('/etc/'+a+'dow','" + hard + "'); time.sleep(.2); os.unlink('" + hard + "')")
	python("ctypes.CDLL(None).ptrace(0,0,0,0)")
	python("os.chdir('/usr/lib'); subprocess.run(['true']); open('../../et'+'c/passwd').read()")
	python("s=socket.create_connection(('127.0.0.1'," + port + "))\nfor n in (0,1,2): os.dup2(s.fileno(),n)\ntime.sleep(1)")
	want := []string{"Second Name For A Password File", "Link To A Protected Folder", "Program Keeps Debuggers Away", "File Reached By Climbing Out Of A Folder", "Shell Handed To A Remote Computer"}
	count := func(title string) (n int) {
		for _, x := range cp.alertTitles() {
			if x == title {
				n++
			}
		}
		return n
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if !slices.ContainsFunc(want, func(x string) bool { return count(x) == 0 }) && count(want[0]) == 2 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%+v got %s", *w.ProcessMonitorStatus().Calls, strings.Join(cp.alertTitles(), "|"))
		}
	}
	container(t, w, cp, port)
	// Ordinary use of the same calls.
	before := len(cp.alertTitles())
	python("os.symlink('a','" + dir + "/c'); os.link('" + dir + "/c','" + dir + "/d'); s=socket.create_connection(('127.0.0.1'," + port + ")); getattr(os,'du'+'p2')(1,2); open('" + dir + "/../../etc-not','w').close(); os.unlink('" + dir + "/../../etc-not')")
	time.Sleep(300 * time.Millisecond)
	if after := cp.alertTitles(); len(after) != before {
		t.Errorf("ordinary calls raised %v", after[before:])
	}
	t.Logf("%+v", *w.ProcessMonitorStatus().Calls)
}

// container starts programs the way a container runtime does: with their own
// view of the disks, on a layered disk of its own.
func container(t *testing.T, w *Watcher, cp *capturingPipeline, port string) {
	dir := t.TempDir()
	script := `set -e
mount -t tmpfs none "$1"; cd "$1"; mkdir up work all; mount -t overlay overlay -o lowerdir=/,upperdir=$1/up,workdir=$1/work all
mount --rbind /proc all/proc; mount --rbind /dev all/dev
export KUBERNETES_SERVICE_HOST=127.0.0.1
exec chroot all sh -c 'sleep 4; cd /etc; head -c1 shadow >/dev/null; python3 -c "
import socket,time
socket.socket(socket.AF_PACKET,socket.SOCK_RAW,0)
s=socket.socket()
try: s.connect((\"127.0.0.1\",443))
except OSError: pass
time.sleep(.3)"'`
	command := exec.Command("unshare", "-m", "--propagation", "private", "sh", "-c", script, "sh", dir)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Skipf("no container here: %v %s", err, out)
	}
	time.Sleep(300 * time.Millisecond)
	for _, title := range []string{"Password Or Sign-In File Read", "Container Listens To Raw Network Traffic", "Container Talks To The Kubernetes Control Address"} {
		if !slices.Contains(cp.alertTitles(), title) {
			t.Errorf("no %q in %v; %+v", title, cp.alertTitles(), *w.ProcessMonitorStatus().Files)
		}
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for _, a := range cp.alerts {
		if a.Title == "Password Or Sign-In File Read" {
			t.Log(a.Description)
		}
	}
}
