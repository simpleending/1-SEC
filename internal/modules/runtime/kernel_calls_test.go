package runtime

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func calledBy(name, parent, line, container string) program {
	p := program{entry: processEntry{pid: 7, name: name}, parent: parent}
	p.detail.commandLine, p.detail.path, p.detail.place.container = line, "/usr/bin/"+name, container
	return p
}

func TestKernelCallsAreJudged(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "7"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "7", "environ"), []byte("A=b\x00KUBERNETES_SERVICE_HOST=10.96.0.1\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := &callGuard{root: root}
	cluster, other := netip.MustParseAddrPort("10.96.0.1:443"), netip.MustParseAddrPort("192.0.2.1:443")
	for _, c := range []struct {
		why  string
		call kernelCall
		by   program
		want core.Severity // Info: no alert
	}{
		{"link from code", kernelCall{kind: callSymlink, text: "/etc/shadow"}, calledBy("python3", "sh", "python3 a.py", ""), core.SeverityHigh},
		{"link to the top", kernelCall{kind: callSymlink, text: "/root/"}, calledBy("a", "sh", "./a", ""), core.SeverityMedium},
		{"already reported by its command", kernelCall{kind: callSymlink, text: "/etc"}, calledBy("ln", "sh", "ln -s /etc /tmp/x", ""), core.SeverityInfo},
		{"command that hides its goal", kernelCall{kind: callSymlink, text: "/etc"}, calledBy("ln", "sh", "ln -s /etc/ssh/.. /tmp/x", ""), core.SeverityMedium},
		{"package manager", kernelCall{kind: callSymlink, text: "/etc"}, calledBy("dpkg", "apt", "dpkg -i x", ""), core.SeverityInfo},
		{"tricked web server", kernelCall{kind: callOpenUp, text: "/var/www/../../../etc/passwd"}, calledBy("nginx", "nginx", "nginx", ""), core.SeverityHigh},
		{"app", kernelCall{kind: callOpenUp, text: "/srv/a/../../home/x/.ssh/id_ed25519"}, calledBy("python3", "gunicorn", "", ""), core.SeverityMedium},
		{"own settings", kernelCall{kind: callOpenUp, text: "/usr/lib/x/../../../etc/fonts/fonts.conf"}, calledBy("app", "systemd", "", ""), core.SeverityLow},
		{"compiler", kernelCall{kind: callOpenUp, text: "/usr/lib/gcc/x86_64-linux-gnu/13/../../../crt1.o"}, calledBy("ld", "collect2", "", ""), core.SeverityInfo},
		{"typed in a shell", kernelCall{kind: callOpenUp, text: "../../etc/passwd"}, calledBy("cat", "bash", "", ""), core.SeverityInfo},
		{"malware", kernelCall{kind: callTraceMe}, calledBy("x", "sh", "", ""), core.SeverityLow},
		{"debugger", kernelCall{kind: callTraceMe}, calledBy("gdb", "gdb", "", ""), core.SeverityInfo},
		{"raw packets on the host", kernelCall{kind: callPacket}, calledBy("tcpdump", "bash", "", ""), core.SeverityInfo},
		{"raw packets in a container", kernelCall{kind: callPacket}, calledBy("tcpdump", "bash", "", "mnt:[1]"), core.SeverityMedium},
		{"cluster by hand", kernelCall{kind: callConnect, address: cluster}, calledBy("curl", "sh", "", "mnt:[1]"), core.SeverityMedium},
		{"cluster by a service", kernelCall{kind: callConnect, address: cluster}, calledBy("operator", "", "", "mnt:[1]"), core.SeverityLow},
		{"another address", kernelCall{kind: callConnect, address: other}, calledBy("curl", "sh", "", "mnt:[1]"), core.SeverityInfo},
		{"cluster from the host", kernelCall{kind: callConnect, address: cluster}, calledBy("curl", "sh", "", ""), core.SeverityInfo},
		{"ordinary input and output", kernelCall{kind: callStreams}, calledBy("sh", "x", "", ""), core.SeverityInfo},
	} {
		c.call.pid = 7
		f, did, found := g.judge(c.call, c.by)
		if !found {
			f.severity = core.SeverityInfo
		}
		if f.severity != c.want || found && (did == "" || f.why == "") {
			t.Errorf("%s: %v %v", c.why, f, found)
		}
		if found && len(getRuntimeMitigations(f.kind)) < 2 {
			t.Errorf("%s: no advice for %s", c.why, f.kind)
		}
	}
}

func TestKernelAddress(t *testing.T) {
	v4 := append([]byte{2, 0, 0x01, 0xbb, 10, 96, 0, 1}, make([]byte, 20)...)
	if got := kernelAddress(v4).String(); got != "10.96.0.1:443" {
		t.Error(got)
	}
	v6 := append([]byte{10, 0, 0x01, 0xbb, 0, 0, 0, 0, 0xfd}, make([]byte, 19)...)
	if got := kernelAddress(v6).String(); got != "[fd00::]:443" {
		t.Error(got)
	}
	if kernelAddress(make([]byte, 28)).IsValid() {
		t.Error("an empty address counts")
	}
}

func TestErasedHistoryIsNoticed(t *testing.T) {
	for line, want := range map[string]bool{
		"sh -c history -c; rm -f ~/.bash_history; ln -sf /dev/null ~/.bash_history": true,
		"ln -sf /dev/null /root/.bash_history":                                      true,
		"sh -c unset HISTFILE":                                                      true,
		"sh -c cat /dev/null > ~/.zsh_history":                                      true,
		"grep ssh /root/.bash_history":                                              false,
		"ln -s ../lib/a.so b.so":                                                    false,
	} {
		cp := makeCapturingPipeline()
		w := &Watcher{pipeline: cp.pipeline, procMon: NewProcessMonitor()}
		event := core.NewSecurityEvent(ModuleName, "process_start", core.SeverityInfo, "")
		event.Details["process_name"], event.Details["command_line"] = "sh", line
		_ = w.HandleEvent(event)
		found := false
		for _, title := range cp.alertTitles() {
			found = found || title == "List Of Typed Commands Erased"
		}
		if found != want {
			t.Errorf("%q: %v", line, cp.alertTitles())
		}
	}
}
