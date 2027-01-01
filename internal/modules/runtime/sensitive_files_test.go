package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func opener(name, path, line string) program {
	return program{entry: processEntry{pid: 5, name: name, started: time.Now().Add(-time.Hour)}, detail: processDetail{path: path, commandLine: line}, parent: "bash"}
}

func TestSensitiveFilesAreJudgedByWhoOpensThem(t *testing.T) {
	g := newFileGuard(nil, nil)
	young := opener("nginx", "/usr/sbin/nginx", "nginx")
	young.entry.started = time.Now()
	for _, c := range []struct {
		what  string
		open  fileOpen
		by    program
		level core.Severity
		found bool
	}{
		{"cat", fileOpen{path: "/etc/shadow"}, opener("cat", "/usr/bin/cat", "cat /etc/shadow"), core.SeverityMedium, true},
		{"script", fileOpen{path: "/etc/shadow"}, opener("python3", "/usr/bin/python3.12", "python3 -c open('/etc/shadow')"), core.SeverityMedium, true},
		{"false sudo", fileOpen{path: "/etc/shadow"}, opener("sudo", "/tmp/sudo", "/tmp/sudo"), core.SeverityMedium, true},
		{"script called sudo", fileOpen{path: "/etc/shadow"}, opener("sudo", "/usr/bin/bash", "/bin/bash /tmp/sudo"), core.SeverityMedium, true},
		{"path tricks", fileOpen{path: "/etc/shadow"}, opener("sudo", "/usr/bin/bash", "/bin/bash /usr/bin/../../tmp/sudo"), core.SeverityMedium, true},
		{"web server", fileOpen{path: "/etc/shadow"}, opener("nginx", "/usr/sbin/nginx", "nginx: worker"), core.SeverityHigh, true},
		{"password rules", fileOpen{path: "/etc/pam.d/common-password"}, opener("grep", "/usr/bin/grep", "grep x"), core.SeverityMedium, true},
		{"new root rule", fileOpen{path: "/etc/sudoers.d/x", wrote: true}, opener("tee", "/usr/bin/tee", "tee /etc/sudoers.d/x"), core.SeverityMedium, true},
		{"backup", fileOpen{path: "/etc/shadow"}, opener("tar", "/usr/bin/tar", "tar czf /b.tgz /etc"), core.SeverityLow, true},
		{"ansible", fileOpen{path: "/etc/shadow"}, opener("python3", "/usr/bin/python3.12", "python3 /root/.ansible/tmp/AnsiballZ_user.py"), core.SeverityLow, true},
		{"private key", fileOpen{path: "/home/a/.ssh/id_ed25519"}, opener("cat", "/usr/bin/cat", "cat"), core.SeverityMedium, true},
		{"accepted keys", fileOpen{path: "/root/.ssh/authorized_keys", wrote: true}, opener("bash", "/usr/bin/bash", "bash"), core.SeverityLow, true},
		{"preload", fileOpen{path: preloadFile, wrote: true}, program{}, core.SeverityHigh, true},

		{"sudo", fileOpen{path: "/etc/sudoers"}, opener("sudo", "/usr/bin/sudo", "sudo ls"), 0, false},
		{"sshd", fileOpen{path: "/etc/shadow"}, opener("sshd-session", "/usr/lib/openssh/sshd-session", "sshd-session: a"), 0, false},
		{"systemd before a service", fileOpen{path: "/etc/pam.d/cron"}, opener("(cron)", "/usr/lib/systemd/systemd-executor", "(cron)"), 0, false},
		{"package script", fileOpen{path: "/etc/pam.d/x", wrote: true}, opener("pam-auth-update", "/usr/bin/perl", "/usr/bin/perl -w /usr/sbin/pam-auth-update --package"), 0, false},
		{"nginx starts", fileOpen{path: "/etc/shadow"}, young, 0, false},
		{"ended and unknown", fileOpen{path: "/etc/shadow"}, program{}, 0, false},
		{"ssh reads its key", fileOpen{path: "/home/a/.ssh/id_ed25519"}, opener("ssh", "/usr/bin/ssh", "ssh h"), 0, false},
		{"public key", fileOpen{path: "/home/a/.ssh/id_ed25519.pub"}, opener("cat", "/usr/bin/cat", "cat"), 0, false},
		{"accepted keys read", fileOpen{path: "/root/.ssh/authorized_keys"}, opener("cat", "/usr/bin/cat", "cat"), 0, false},
	} {
		f, found := g.judge(c.open, c.by)
		if found != c.found || found && f.severity != c.level {
			t.Errorf("%s: %v %+v", c.what, found, f)
		}
	}
}

// The kernel names a program that ended before anybody could look at it.
func TestProgramsThatEndAtOnceAreNamedByTheKernel(t *testing.T) {
	var told []string
	g := newFileGuard(func(uint32) (program, bool) { return program{}, false }, func(_ fileOpen, p program, f fileFinding) { told = append(told, p.entry.name+": "+f.title) })
	calls := &callGuard{files: g}
	kernelSays := func(pid uint32, path, name string) {
		calls.take(kernelCall{kind: callOpenUp, pid: pid, text: path, name: name})
	}

	kernelSays(900001, "/etc/shadow", "cat")
	g.opened(fileOpen{path: "/etc/shadow", pid: 900001})
	kernelSays(900002, "/etc/sudoers", "cat") // another file
	g.opened(fileOpen{path: "/etc/shadow", pid: 900002})
	kernelSays(900003, "/etc/shadow", "sudo")
	g.opened(fileOpen{path: "/etc/shadow", pid: 900003})
	kernelSays(900004, "/etc/shadow", "nginx") // nginx -t
	g.opened(fileOpen{path: "/etc/shadow", pid: 900004})
	kernelSays(900005, "/etc/shadow", "cat")
	g.now = func() time.Time { return time.Now().Add(time.Minute) } // the number belongs to somebody else by now
	g.opened(fileOpen{path: "/etc/shadow", pid: 900005})
	if len(told) != 1 || told[0] != "cat: Password Or Sign-In File Read" || g.snapshot().Unnamed != 2 {
		t.Errorf("%q %+v", told, g.snapshot())
	}
}

func TestLogsAndRepeats(t *testing.T) {
	var got []string
	who := opener("bash", "/usr/bin/bash", "bash -c '> /var/log/auth.log'")
	g := newFileGuard(func(uint32) (program, bool) { return who, true }, func(_ fileOpen, _ program, f fileFinding) { got = append(got, f.title) })
	log := func(inode uint64, size int64) {
		g.opened(fileOpen{path: "/var/log/auth.log", pid: 1 << 30, inode: inode, size: size})
	}
	log(1, 0) // a new log
	log(2, 500)
	log(2, 0)
	log(2, 0) // still empty
	if len(got) != 1 || got[0] != "Log Emptied" {
		t.Fatal(got)
	}
	who = opener("logrotate", "/usr/sbin/logrotate", "logrotate")
	log(3, 500)
	log(3, 0)
	if len(got) != 1 {
		t.Fatal("logrotate was reported")
	}
	who, got = opener("cat", "/usr/bin/cat", "cat /etc/shadow"), nil
	for range 3 {
		g.opened(fileOpen{path: "/etc/shadow", pid: 1 << 30})
	}
	if len(got) != 1 {
		t.Fatal("the same open was reported again")
	}
	for i := range 2 * maxAccountAlerts {
		who.detail.commandLine = fmt.Sprint("cat /etc/shadow ", i)
		g.opened(fileOpen{path: "/etc/shadow", pid: 1 << 30})
	}
	if s := g.snapshot(); len(got) > maxAccountAlerts+1 || got[len(got)-1] != heldBack.title || s.NotShown == 0 {
		t.Fatalf("%d alerts, %+v", len(got), s)
	}
	// An emptied log does not hide behind many files that were read.
	log(4, 500)
	log(4, 0)
	if got[len(got)-1] != "Log Emptied" {
		t.Fatalf("hidden by other alerts: %q", got[len(got)-3:])
	}
	// What one account does hides neither another account nor a serious alert.
	busy, before := who, len(got)
	who.detail.uid, who.entry.started = "1001", who.entry.started.Add(-time.Hour)
	g.opened(fileOpen{path: "/etc/shadow", pid: 1 << 30})
	who = opener("nginx", "/usr/sbin/nginx", "nginx: worker process")
	g.opened(fileOpen{path: "/etc/shadow", pid: 1 << 30})
	if len(got) != before+2 {
		t.Fatalf("a busy account hid others: %q", got[before:])
	}
	who = busy
	// The program ended before its open was handled, but its start was read.
	g.read, got = func(uint32) (program, bool) { return program{}, false }, nil
	g.alerts = allowance{}
	g.recent.Add(1<<30, opener("head", "/usr/bin/head", "head /etc/shadow"))
	g.opened(fileOpen{path: "/etc/shadow", pid: 1 << 30})
	if len(got) != 1 {
		t.Fatal("a program that ended early was not named")
	}
}

func TestPlacesAndCommandsFalcoWatches(t *testing.T) {
	for _, c := range []struct {
		title, name, parent, line string
		details                   map[string]any
	}{
		{"Program Started From Shared Memory", "x", "bash", "/dev/shm/x", map[string]any{"executable_path": "/dev/shm/x"}},
		{"Program Started From Shared Memory", "sh", "bash", "sh /dev/shm/x.sh", nil},
		{"Program Started From Shared Memory", "x.sh", "bash", "/bin/bash ./x.sh", map[string]any{"working_folder": "/dev/shm"}},
		{"Container Runs A Program That Is Not In Its Image", "x", "bash", "/x", map[string]any{"executable_path": "/x", "container_mount_id": "mnt:[1]", "not_in_container_image": true}},
		{"Container Loads Code Into The Kernel", "insmod", "bash", "insmod x.ko", map[string]any{"container_mount_id": "mnt:[2]"}},
		{"Container Opens A Disk Directly", "debugfs", "bash", "debugfs /dev/sda1", map[string]any{"container_mount_id": "mnt:[2]"}},
		{"Somebody Opened A Shell In A Container", "bash", "containerd-shim", "bash", map[string]any{"container_mount_id": "mnt:[2]", "terminal": true}},
		{"Disk Searched For Private Keys", "grep", "bash", "grep -r BEGIN RSA PRIVATE /", nil},
		{"Disk Searched For Private Keys", "find", "bash", "find / -name id_rsa", nil},
		{"Disk Searched For Cloud Keys", "grep", "bash", "grep -ri aws_secret_access_key /home", nil},
		{"Disk Searched For Cloud Keys", "find", "bash", "find / -path */.aws/credentials", nil},
		{"Data Wiped For Good", "shred", "bash", "shred -u /var/log/auth.log", nil},
		{"Second Name For A Password File", "ln", "bash", "ln /etc/shadow /tmp/x", nil},
		{"Link To A Protected Folder", "ln", "bash", "ln -s /etc /tmp/x", nil},
		{"Symlink Attack on Sensitive Path Detected", "ln", "bash", "ln -s /etc/shadow /tmp/x", nil},
		{"Remote Sign-In Over A Port Of Another Service", "ssh", "bash", "ssh -p 443 a@h", nil},
		{"Suspicious Process Detected", "sh", "nginx", "sh -c id", nil},
		{"", "ssh", "bash", "ssh -p 443 git@ssh.github.com", nil},
		{"", "ln", "bash", "ln -sf /etc/nginx/sites-available/default /etc/nginx/sites-enabled/default", nil},
		{"", "ln", "bash", "ln -s /usr/bin/python3 /usr/local/bin/python", nil},
		{"", "grep", "bash", "grep -r private /srv/app", nil},
		{"", "cat", "bash", "cat shredder.txt", nil},
		{"", "sh", "postgres", "sh -c test ! -f /b/0001 && cp pg_wal/0001 /b/0001", nil},
		{"", "bash", "bash", "bash /home/a/run.sh", map[string]any{"executable_path": "/usr/bin/bash", "container_mount_id": "mnt:[2]"}},
	} {
		cp := makeCapturingPipeline()
		w := &Watcher{pipeline: cp.pipeline, procMon: NewProcessMonitor()}
		event := core.NewSecurityEvent(ModuleName, "process_start", core.SeverityInfo, "")
		event.Source, event.ObservationOnly = processMonitorSource, true
		event.Details["process_name"], event.Details["parent_process"], event.Details["command_line"] = c.name, c.parent, c.line
		for key, value := range c.details {
			event.Details[key] = value
		}
		_ = w.HandleEvent(event)
		if titles := strings.Join(cp.alertTitles(), "|"); c.title == "" && titles != "" || !strings.Contains(titles, c.title) {
			t.Errorf("%s: got %q, want %q", c.line, titles, c.title)
		}
	}
	cp := makeCapturingPipeline()
	(&Watcher{pipeline: cp.pipeline}).reportAttach(opener("gdb", "/usr/bin/gdb", "gdb -p 9 --password=hunter2"), opener("app", "/srv/app", "app"))
	if got := cp.alertTitles(); len(got) != 1 {
		t.Fatal(got)
	}
}

func TestContainerIsToldFromTheHost(t *testing.T) {
	const image = `100 99 0:50 / / rw - overlay overlay rw,lowerdir=/l,upperdir=UPPER,workdir=/w`
	for mounts, want := range map[string]string{
		image: "UPPER",
		"1 0 8:1 / / rw shared:1 - ext4 /dev/sda1 rw":   "",
		image + "\n101 100 8:1 / / rw - ext4 /dev/a rw": "",
		"5 1 0:5 / /data rw - overlay o rw,upperdir=/u": "",
	} {
		if got := writtenLayer(mounts); got != want {
			t.Errorf("%q: %q", mounts, got)
		}
	}
	root, upper := t.TempDir(), t.TempDir()
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "self", "mountinfo"), "1 0 8:1 / / rw - ext4 /dev/sda1 rw")
	write(filepath.Join(root, "7", "mountinfo"), strings.Replace(image, "UPPER", filepath.ToSlash(upper), 1))
	write(filepath.Join(root, "7", "stat"), "7 (a) b) S 1 7 7 34816 7 0")
	write(filepath.Join(upper, "tmp", "x"), "x")
	for pid, id := range map[string]string{"self": "mnt:[1]", "7": "mnt:[7]"} {
		if err := os.MkdirAll(filepath.Join(root, pid, "ns"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(id, filepath.Join(root, pid, "ns", "mnt")); err != nil {
			t.Skip("no links here")
		}
	}
	source := &procfsSource{root: root}
	if at := source.place(7, "/tmp/x"); at.container != "mnt:[7]" || !at.added || !at.terminal {
		t.Fatalf("%+v", at)
	}
	if at := source.place(7, "/usr/bin/x"); at.container == "" || at.added {
		t.Fatalf("%+v", at)
	}
}
