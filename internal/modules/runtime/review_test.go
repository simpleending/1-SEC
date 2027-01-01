package runtime

// Faults that a review found. Each test failed before its fix.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func TestPasswordsInOrdinaryForms(t *testing.T) {
	const secret = "Hunter2pass"
	r := newFileRig(t)
	lines := []string{
		`'password' => 'X',`, `define( 'DB_PASSWORD', 'X' );`, `$cfg['Servers'][$i]['password'] = 'X';`, `<password>X</password>`,
		`<add key="SmtpPassword" value="X" />`, `<add value="X" key="SmtpPassword"/>`, `bob Cleartext-Password := "X"`, `createUser mon SHA "X" AES "X"`,
		`createUser mon SHA X AES X`, `$db = new mysqli("localhost", "shop", "X");`, `password => "X"`, `password: correct X battery`, `password = correct X`,
		`$pdo = new PDO($dsn, 'shop', 'X');`, `mysql_connect('h','u','X');`, `ALTER USER 'a'@'b' IDENTIFIED BY 'X';`, `{"user":"a","password":"X","port":1}`,
		`Authorization: Basic X`, `db.auth("shop", "X")`, `<connectionString>Server=a;Pwd=X;</connectionString>`, `<string name="api_token">X</string>`,
		`password "a \"X\""`, `user.password.set('a', "X")`, `if ($_POST['pass'] == 'X') {`, `<user name="a" password='X' roles="b"/>`, `setenv DB_PASS "X"`,
		`http://shop:X@db.example.net/`, `"password" , "X"`, `-----BEGIN X`, `password=X # the old one was X`, `passwd|X`, `curl -u shop:X https://a.example.net`,
		`password	X`, `passphrase=X,mode=1`, `$password = <<<X`, `password(X)`, `'passwd','X'`,
	}
	r.write("a.txt", "first\n")
	r.start()
	for _, l := range lines {
		l = strings.ReplaceAll(l, "X", secret)
		r.write("a.txt", "first\n"+l+"\n")
		if got := strings.Join(r.pass(), ""); got == "" || strings.Contains(got, secret) {
			t.Errorf("%s: %s", l, got)
		}
		r.write("a.txt", "first\n")
		r.pass()
	}
}

func TestSecretsOverSeveralLines(t *testing.T) {
	const secret = "Hunter2pass"
	for name, text := range map[string]string{
		"xml":       "<password>\n  X\n</password>\n<port>80</port>\n",
		"php":       "define('DB_PASSWORD',\n  'X');\nport=80\n",
		"yaml":      "password: |\n  one\n  X\nport=80\n",
		"yaml list": "passwords:\n  - one\n  - X\nport=80\n",
		"array":     "'password' =>\n  'X',\nport=80\n",
		"key":       "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("A", 64) + "\nX\n-----END PRIVATE KEY-----\nport=80\n",
		"continued": "password = \\\n X\nport=80\n",
	} {
		r := newFileRig(t)
		r.write("a.txt", "first\n")
		r.start()
		r.write("a.txt", "first\n"+strings.ReplaceAll(text, "X", secret))
		got := strings.Join(r.pass(), "")
		if strings.Contains(got, secret) || !strings.Contains(got, "80") {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestFilesThatHoldPasswordsAreNeverShown(t *testing.T) {
	r := newFileRig(t)
	names := []string{"wp-config.php", "wp-config-old.php", "settings.php", "settings.local.php", "config.php", "config.inc.php", "web.config", "configuration.php", "appsettings.Production.json", "tomcat-users.xml", "database.yml"}
	for _, n := range names {
		r.write(n, "first\n")
	}
	r.write("nginx.conf", "first\n")
	r.start()
	for _, n := range append(names, "nginx.conf") {
		r.write(n, "first\nsecond line\n")
		if got := strings.Join(r.pass(), ""); got == "" || strings.Contains(got, "second line") != (n == "nginx.conf") {
			t.Error(n, got)
		}
	}
}

func TestSeriousFindingAfterAnotherSensor(t *testing.T) {
	for _, c := range []struct {
		first, second core.Severity
		again         bool
	}{
		{core.SeverityMedium, core.SeverityHigh, false}, {core.SeverityLow, core.SeverityMedium, true}, {core.SeverityLow, core.SeverityHigh, false},
		{core.SeverityMedium, core.SeverityMedium, true}, {core.SeverityHigh, core.SeverityMedium, true}, {core.SeverityHigh, core.SeverityHigh, true},
	} {
		s := newSeenStarts()
		s.again("open", "file\x00/a", "", c.first)
		if got := s.again("watch", "file\x00/a", "", c.second); got != c.again {
			t.Errorf("%v after %v: %v", c.second, c.first, got)
		}
	}
	// The same with both watches and one file.
	r := newFileRig(t)
	r.start()
	path := r.write("profile.d/x.sh", "/tmp/.x/run\n")
	r.pass()
	before := r.cp.count()
	entry := startChange{startEntry: startEntry{kind: "startup_item", place: placeShell, path: path}, isNew: true}
	r.w.reportStart("host", core.SeverityHigh, "Suspicious Program Set To Start By Itself", "malicious_persistence", "text", entry, fileOrigin{})
	if len(r.texts(before)) != 1 {
		t.Error("the High finding was dropped")
	}
}

func TestInterruptedFirstPassIsNoTampering(t *testing.T) {
	cfg := quietConfig()
	cfg.Bus.DataDir = t.TempDir()
	for run := range 3 {
		var s savedFiles
		found, err := openSavedState(cfg, "watched-files").load(&s)
		if err != nil || found == savedGone || found == savedChanged || s.Files != nil {
			t.Fatalf("start %d: %s %v %v", run, found, err, s)
		}
	}
	// Removing the record is still noticed.
	if err := os.Remove(filepath.Join(cfg.Bus.DataDir, "runtime", "watched-files.baseline")); err != nil {
		t.Fatal(err)
	}
	var s savedFiles
	if found, _ := openSavedState(cfg, "watched-files").load(&s); found != savedGone {
		t.Error(found)
	}

	r := newStartRig(t)
	r.start(openSavedState(cfg, "start-entries"))
	good := r.watch.list
	r.watch.list = func() (startList, error) { return startList{}, errors.New("not now") }
	r.look()
	r.look()
	r.watch.list = good
	if first := r.look(); len(first) != 0 || len(r.saved) != 0 || len(r.watch.known.Entries) == 0 {
		t.Errorf("%v %v", r.saved, first)
	}
}

func TestRecordThatIsTooLarge(t *testing.T) {
	cfg := quietConfig()
	cfg.Bus.DataDir = t.TempDir()
	old := maxSavedState
	maxSavedState = 2000
	defer func() { maxSavedState = old }()
	s := openSavedState(cfg, "watched-files")
	var out savedFiles
	if _, err := s.load(&out); err != nil {
		t.Fatal(err)
	}
	big := savedFiles{Files: map[string]fileRecord{}}
	for i := range 200 {
		big.Files[fmt.Sprint("/etc/", i)] = fileRecord{Hash: "x"}
	}
	if _, err := s.save(big); err == nil {
		t.Error("a record that cannot be read again was saved")
	}
	out = savedFiles{}
	if found, _ := openSavedState(cfg, "watched-files").load(&out); found != savedKept {
		t.Error(found)
	}
}

func TestHugeStartFileDoesNotHoldUpTheWatch(t *testing.T) {
	r := newStartRig(t)
	r.look()
	path := filepath.Join(r.root, "home", "ana", ".bashrc")
	if err := os.WriteFile(path, []byte("/tmp/.x/run\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 1<<30); err != nil {
		t.Skip(err)
	}
	began := time.Now()
	got := r.look()
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("it took %v", took)
	}
	if len(got) != 1 || got[0].severity != core.SeverityHigh || !strings.Contains(got[0].text, "/tmp/.x/run") {
		t.Errorf("the command before the padding: %v", got)
	}
	if got = r.look(); len(got) != 0 {
		t.Errorf("reported again: %v", got)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("# padding\n", 200000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got = r.look(); len(got) != 1 || got[0].severity != core.SeverityMedium || !strings.Contains(got[0].text, "too large") {
		t.Errorf("a command can hide in a large file: %v", got)
	}
}

func TestZeroByteDoesNotHideACommand(t *testing.T) {
	r := newStartRig(t)
	r.look()
	r.write("/home/ana/.bashrc", "echo hi\nx=\x00\n/tmp/.x/run\n")
	if got := r.look(); len(got) != 1 || got[0].severity != core.SeverityHigh {
		t.Errorf("%v", got)
	}
}

func TestHiddenProgramIsReportedOnce(t *testing.T) {
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "self"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "self", "mountinfo"), []byte("3 2 0:6 / /proc/50 rw - tmpfs none rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &hiddenSearch{proc: proc, exists: func(pid int) bool { return pid == 77 }, pause: func() bool { return true }}
	hidden, covered := 0, 0
	for range 6 {
		a, b, _ := h.pass(1000)
		hidden, covered = hidden+len(a), covered+len(b)
	}
	if hidden != 1 || covered != 1 {
		t.Errorf("%d %d", hidden, covered)
	}
	h.exists = func(int) bool { return false }
	_, _, _ = h.pass(1000)
	h.exists = func(pid int) bool { return pid == 77 }
	if again, _, _ := h.pass(1000); len(again) != 1 {
		t.Error("a new one with an old number was not reported")
	}
}

// linkTo makes a link to a folder, which needs no rights on any system.
func linkTo(t *testing.T, target, link string) {
	t.Helper()
	if goruntime.GOOS != "windows" {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		return
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skip(string(out))
	}
}

func TestLinkInAHomeShowsNoFileOfOthers(t *testing.T) {
	r := newStartRig(t)
	private := filepath.Join(r.root, "root", "private")
	base, err := realPath(r.root) // tests of macOS run behind a link
	if err != nil {
		t.Fatal(err)
	}
	r.files.owner = func(path string, _ fs.FileInfo) string {
		if within(path, filepath.Join(r.root, "home", "ana")) || within(path, filepath.Join(base, "home", "ana")) {
			return "ana"
		}
		return "root"
	}
	r.write("/root/private/rc", "safe opens with 4711\n")
	r.write("/root/private/authorized_keys", "safe opens with 4711\n")
	r.write("/root/private/a4711.service", "[Service]\nExecStart=/opt/4711\n")
	if err := os.Chmod(private, 0o700); err != nil {
		t.Fatal(err)
	}
	r.write("/home/ana/dotfiles/rc", "/opt/own\n")
	r.look()
	linkTo(t, private, filepath.Join(r.root, "home", "ana", ".ssh"))
	if err := os.MkdirAll(filepath.Join(r.root, "home", "ana", ".config", "systemd"), 0o700); err != nil {
		t.Fatal(err)
	}
	linkTo(t, private, filepath.Join(r.root, "home", "ana", ".config", "systemd", "user"))
	got := r.look()
	for _, a := range got {
		if strings.Contains(a.text, "4711") {
			t.Errorf("%s", a.text)
		}
	}
	if len(got) == 0 {
		t.Error("the links themselves are worth a word")
	}
	// People keep their own settings in another folder.
	if err := os.Remove(filepath.Join(r.root, "home", "ana", ".ssh")); err != nil {
		t.Fatal(err)
	}
	r.look()
	linkTo(t, filepath.Join(r.root, "home", "ana", "dotfiles"), filepath.Join(r.root, "home", "ana", ".ssh"))
	if got = r.look(); len(got) != 1 || !strings.Contains(got[0].text, "/opt/own") {
		t.Errorf("%v", got)
	}
}

func TestWatchedLinkShowsNoFileOfOthers(t *testing.T) {
	r := newFileRig(t)
	outside := t.TempDir()
	secret := filepath.Join(outside, "shadow")
	if err := os.WriteFile(secret, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(r.root, "page.txt")); err != nil {
		t.Skip(err)
	}
	r.start()
	if err := os.WriteFile(secret, []byte("first\nsafe opens with 4711\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.pass(), ""); got == "" || strings.Contains(got, "4711") {
		t.Error(got)
	}
}

func TestHomeThatDoesNotAnswer(t *testing.T) {
	r := newStartRig(t)
	r.write("/etc/passwd", "ana:x:1000:1000::/home/ana:/bin/bash\nbo:x:1001:1001::/home/bo:/bin/bash\n")
	r.write("/home/bo/.profile", "umask 022\n")
	dead := make(chan struct{})
	old := homePatience
	homePatience = 2 * time.Second
	defer func() { homePatience = old }()
	hang := false
	r.files.owner = func(path string, _ fs.FileInfo) string {
		if hang && within(path, filepath.Join(r.root, "home", "ana")) {
			<-dead
		}
		return "x"
	}
	r.look()
	hang = true
	r.write("/home/bo/.bashrc", "/tmp/.x/run\n")
	for range 2 {
		found := 0
		for try := 0; found == 0 && try < 20; try++ { // a slow computer may need more than one look for the other home
			began := time.Now()
			found = len(r.look())
			if time.Since(began) > 10*time.Second {
				t.Fatal("the watch waited")
			}
		}
		if found != 1 {
			t.Errorf("%d findings", found)
		}
		r.write("/home/bo/.bash_aliases", "/tmp/.y/run\n")
	}
	if s := r.watch.snapshot(); s.State != "degraded" || !slices.Contains(s.Unread, "/home/ana") {
		t.Errorf("%+v", s)
	}
	close(dead)
	time.Sleep(100 * time.Millisecond)
	if got := r.look(); len(got) != 0 {
		t.Errorf("%v", got)
	}
	if s := r.watch.snapshot(); slices.Contains(s.Unread, "/home/ana") {
		t.Errorf("%+v", s)
	}
}

func TestHugeWatchedFile(t *testing.T) {
	file, always, pass := maxReadFile, maxReadAlways, maxReadPass
	maxReadFile, maxReadAlways, maxReadPass = 1000, 10, 250
	defer func() { maxReadFile, maxReadAlways, maxReadPass = file, always, pass }()
	r := newFileRig(t)
	r.write("huge.img", strings.Repeat("x", 2000))
	for i := range 5 {
		r.write(fmt.Sprintf("part%d", i), strings.Repeat("x", 100))
	}
	r.start()
	for path, record := range r.w.fim.baseline {
		if strings.HasPrefix(record.Hash, "not read") != (filepath.Base(path) == "huge.img") {
			t.Errorf("%s: %q", path, record.Hash)
		}
	}
	time.Sleep(clockStep + 300*time.Millisecond) // files written just now are read twice
	// Two files fit into each pass. What is read later is learned, not new.
	for range 3 {
		if got := strings.Join(r.pass(), ""); strings.Contains(got, "Violation") || strings.Contains(got, "Files Changed") {
			t.Errorf("%q", got)
		}
	}
	if len(r.w.fim.baseline) != 6 {
		t.Errorf("%d files are known", len(r.w.fim.baseline))
	}
	r.write("part4", strings.Repeat("y", 100))
	one(t, r.pass(), "part4")
	r.write("huge.img", strings.Repeat("y", 2001))
	one(t, r.pass(), "huge.img")
}

func TestOrdinaryProgramsWithRootRights(t *testing.T) {
	g := changeGuard(map[uint32]program{})
	for path, want := range map[string]core.Severity{
		"/home/ana/app/node_modules/electron/dist/chrome-sandbox":       core.SeverityMedium,
		"/run/wrappers/bin/sudo":                                        core.SeverityInfo,
		"/run/wrappers/wrappers.Ab3dE/sudo":                             core.SeverityInfo,
		"/var/lib/snapd/snap/snapd/1/usr/lib/snapd/snap-confine":        core.SeverityInfo,
		"/run/user/1000/wrappers/bin/sudo":                              core.SeverityHigh,
		"/tmp/chrome-sandbox":                                           core.SeverityHigh,
		"/home/ana/x/chrome-sandbox-2":                                  core.SeverityHigh,
		"/run/wrappers/bin/../../user/1000/sudo":                        core.SeverityMedium,
		"/home/ana/.cache/node_modules/electron/dist/chrome-sandbox/sh": core.SeverityHigh,
	} {
		p := placed(program{}, path)
		p.entry.name = cutName(baseName(path))
		c := kernelCall{kind: callRoot, pid: 9, file: 1000, name: cutName(baseName(path))}
		c.exe.mode, c.exe.owner = 0o104755, 0
		f, _, found := g.changed(c, p)
		if !found {
			f.severity = core.SeverityInfo
		}
		if f.severity != want {
			t.Errorf("%s: %v", path, f.severity)
		}
	}
}

func TestWhatIsNoSecretStaysReadable(t *testing.T) {
	for _, line := range []string{
		"proxy_pass http://127.0.0.1:8080;", "ProxyPass /app http://127.0.0.1:8080/", "PermitEmptyPasswords no", "auth required pam_unix.so nullok",
		"password sufficient pam_permit.so", `<add key="SmtpHost" value="mail.example.net" />`, "monkey business", "PubkeyAuthentication yes", "AuthorizedKeysFile /etc/ssh/keys/list",
		"server_tokens off;", "127.0.0.1 localhost", "net.ipv4.ip_forward=1", "ExecStart=/opt/app/run --port 80",
	} {
		if got := shownFileLine(line); got != line {
			t.Errorf("%q is shown as %q", line, got)
		}
	}
}

func TestDeleteOnlyCommandsOfAnUpdate(t *testing.T) {
	const update = `HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\RunOnce`
	s := newStartWatch()
	s.origins, s.resolve = func([]string) map[string]fileOrigin { return nil }, nil
	grade := func(path, command string) core.Severity {
		l := startLine{text: command, command: command}
		return s.grade(startChange{startEntry: startEntry{kind: "registry_run_key", place: placeRunKey, path: path, name: "x", lines: []startLine{l}}, added: []startLine{l}, isNew: true}, nil).severity
	}
	for _, command := range []string{
		`C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\ana\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe"`,
		`C:\WINDOWS\system32\cmd.exe /q /c rmdir /s /q "C:\Users\ana\AppData\Local\Microsoft\OneDrive\24.010.0114.0003"`,
		`C:\Windows\System32\cmd.exe /q /c rmdir /s /q "C:\Users\ana b\AppData\Local\Temp\setup"`,
	} {
		if got := grade(update, command); got != core.SeverityLow {
			t.Errorf("%s: %v", command, got)
		}
		if got := grade(strings.TrimSuffix(update, "Once"), command); got < core.SeverityMedium {
			t.Errorf("at every sign-in: %s: %v", command, got)
		}
	}
	for _, command := range []string{
		`C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\ana\AppData\Local\x" & C:\Users\ana\AppData\Local\x.exe`,
		`C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\ana\AppData\Local\x"&x"`,
		`C:\WINDOWS\system32\cmd.exe /q /c del /q "C:\Users\ana\AppData\Local\%x:~0,1%"`,
		`C:\WINDOWS\system32\cmd.exe /q /c rmdir /s /q "C:\Users\ana\AppData\Local\..\..\..\..\Program Files\Defender"`,
		`C:\WINDOWS\system32\cmd.exe /q /c rmdir /s /q "C:\Users\ana\Documents"`,
		`C:\WINDOWS\system32\cmd.exe /q /c rmdir /s /q "C:\Program Files\Windows Defender"`,
		`C:\Users\ana\cmd.exe /q /c del /q "C:\Users\ana\AppData\Local\x"`,
		`cmd.exe /q /c del /q "C:\Users\ana\AppData\Local\x"`,
		"C:\\WINDOWS\\system32\\cmd.exe /q /c del /q \"C:\\Users\\ana\\AppData\\Local\\x\"\nx.exe",
	} {
		if got := grade(update, command); got < core.SeverityMedium {
			t.Errorf("%s: %v", command, got)
		}
	}
}

func TestLibraryOfAServiceIsResolved(t *testing.T) {
	s := newStartWatch()
	s.resolve = func(p string) string { return strings.ReplaceAll(p, "%SystemRoot%", `C:\Windows`) }
	var asked []string
	s.origins = func(paths []string) map[string]fileOrigin {
		asked = paths
		return map[string]fileOrigin{`C:\Windows\System32\a.dll`: {text: "signed by Microsoft Windows", intact: true}}
	}
	var got core.Severity
	s.report = func(severity core.Severity, _, _, _ string, _ startChange, _ fileOrigin) { got = severity }
	e := startEntry{kind: "persistence_created", place: placeService, path: `HKLM\SYSTEM\CurrentControlSet\Services\A`, program: `%SystemRoot%\System32\a.dll`, lines: []startLine{{text: "x", command: `C:\Windows\System32\svchost.exe -k a`}}}
	s.judge([]startChange{{startEntry: e, added: e.lines, isNew: true}}, time.Now())
	if got != core.SeverityLow {
		t.Errorf("%v %v", got, asked)
	}
}

func TestReadmeThatRuns(t *testing.T) {
	r := newStartRig(t)
	r.look()
	r.write("/etc/profile.d/README.md", "/tmp/.x/run\n")
	r.write("/etc/profile.d/README.sh", "/tmp/.x/run\n")
	if got := r.look(); len(got) != 1 || !strings.Contains(got[0].text, "README.sh") || strings.Contains(got[0].text, "README.md") {
		t.Errorf("%v", got)
	}
}

func TestStartupFolderOfAPerson(t *testing.T) {
	f := newFakeWindows(t)
	home := filepath.Join(t.TempDir(), "ana")
	startup := filepath.Join(home, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "StartUp")
	f.people = func() map[string]string { return map[string]string{"S-1-5-21-1": home} }
	f.account = func(string) string { return "ana" }
	f.files.owner = func(path string, _ fs.FileInfo) string {
		if slices.Contains(strings.Split(filepath.ToSlash(path), "/"), "ana") {
			return "ana"
		}
		return "SYSTEM"
	}
	look := watchOf(f)
	f.put(t, filepath.Join(startup, "old.exe"), []byte("MZ"))
	look()
	f.put(t, filepath.Join(startup, "tool.exe"), []byte("MZ"))
	f.put(t, filepath.Join(startup, "README.exe"), []byte("MZ2"))
	got := look()
	if len(got) != 2 || got[0].severity != core.SeverityMedium || got[0].change.account != "ana" || !filepath.IsAbs(got[0].change.program) {
		t.Fatalf("%+v", got)
	}
	// A folder of somebody else in its place.
	other := filepath.Join(t.TempDir(), "other")
	f.put(t, filepath.Join(other, "4711.exe"), []byte("MZ3"))
	if err := os.RemoveAll(startup); err != nil {
		t.Fatal(err)
	}
	linkTo(t, other, startup)
	if got = look(); len(got) != 1 || strings.Contains(got[0].text, "4711") {
		t.Fatalf("%+v", got)
	}
}

func TestWatchedFolderKeepsTheNameItWasGiven(t *testing.T) {
	r := newFileRig(t)
	first, second := filepath.Join(r.root, "release-1"), filepath.Join(r.root, "release-2")
	r.write("release-1/a.conf", "one\n")
	r.write("release-1/cache/x", "one\n")
	r.write("release-2/a.conf", "two\n")
	current := filepath.Join(t.TempDir(), "current")
	linkTo(t, first, current)
	r.root = current
	r.start(first) // the same folder under both names
	r.w.fim.ignore = []string{filepath.ToSlash(filepath.Join(current, "cache"))}
	r.pass()
	if err := os.WriteFile(filepath.Join(first, "b.conf"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	one(t, r.pass(), filepath.Join(first, "b.conf"))

	r.start()
	if err := os.WriteFile(filepath.Join(first, "cache", "y"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.w.fim.ignore = []string{filepath.ToSlash(filepath.Join(current, "cache"))}
	r.write("a.conf", "changed\n")
	one(t, r.pass(), filepath.Join(current, "a.conf"), `Added: ["changed"]`)
	// The link moves on to the next version.
	if err := os.WriteFile(filepath.Join(second, "b.conf"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	linkTo(t, second, current)
	one(t, r.pass(), filepath.Join(current, "a.conf"), `Added: ["two"]`)
}

func TestOneWriteIsOneFileAlert(t *testing.T) {
	r := newFileRig(t)
	r.write("app.conf", "port=1\n")
	tool := r.write("tool", "x\n")
	r.start()
	told := func(name string, types ...string) {
		for _, kind := range types {
			r.w.emitFileChange(FileChange{Path: filepath.Join(r.root, name), Type: kind}, "realtime")
		}
	}
	round := func(act func()) []string {
		before := r.cp.count()
		act()
		r.w.pollFileIntegrity()
		return r.texts(before)
	}
	one(t, round(func() { r.write("app.conf", "port=2\n"); told("app.conf", "modified", "close_write", "attrib") }), "MEDIUM", "port=2")
	if got := round(func() { told("app.conf", "attrib") }); len(got) != 0 { // told late
		t.Errorf("%q", got)
	}
	// What a pass alone would miss.
	one(t, round(func() { told("gone.sh", "created", "modified", "close_write", "deleted") }), "MEDIUM", "created", "gone again")
	one(t, round(func() { told("tool", "modified", "close_write") }), "LOW", filepath.Base(tool), "same as before")
	if len(r.w.held) != 0 {
		t.Error("something is still held")
	}
	// Without a pass over the folder.
	other := filepath.Join(t.TempDir(), "x.conf")
	before := r.cp.count()
	for _, kind := range []string{"created", "modified", "close_write", "attrib"} {
		r.w.emitFileChange(FileChange{Path: other, Type: kind}, "realtime")
	}
	one(t, r.texts(before), "created")
	r.w.emitFileChange(FileChange{Path: other, Type: "deleted"}, "realtime")
	if got := r.texts(before); len(got) != 2 {
		t.Errorf("%q", got)
	}
}

func TestTwoWatchesAtOnce(t *testing.T) {
	a, b := newStartWatch(), newStartWatch()
	done := make(chan bool)
	for _, s := range []*startWatch{a, b} {
		go func() { s.check(); done <- true }()
	}
	<-done
	<-done
}

func TestOneDeedIsOneFileAlert(t *testing.T) {
	var got []string
	var waiting []func()
	python := opener("python", "/usr/bin/python3.12", "python x.py")
	read := func(pid uint32) (program, bool) {
		if pid == 1<<30 {
			return python, true
		}
		return program{}, false
	}
	g := newFileGuard(read, func(o fileOpen, p program, f fileFinding) { got = append(got, f.title+" by "+p.entry.name) })
	g.later = func(_ time.Duration, do func()) { waiting = append(waiting, do) }
	round := func(opens ...fileOpen) []string {
		got = nil
		for _, o := range opens {
			g.opened(o)
		}
		for len(waiting) > 0 {
			do := waiting[0]
			waiting = waiting[1:]
			do()
		}
		return got
	}
	rules, me := "/etc/pam.d/own", uint32(1<<30)
	if r := round(fileOpen{path: rules, pid: me}, fileOpen{path: rules, pid: me, wrote: true}); !slices.Equal(r, []string{"Rules For Root Rights Changed by python"}) {
		t.Errorf("writing opens the file first: %q", r)
	}
	if r := round(fileOpen{path: "/etc/sudoers", pid: me}); !slices.Equal(r, []string{"Password Or Sign-In File Read by python"}) {
		t.Errorf("only read: %q", r)
	}
	for _, o := range [][]fileOpen{{{path: preloadFile, wrote: true}, {path: preloadFile, pid: me, wrote: true}}, {{path: preloadFile, pid: me, wrote: true}, {path: preloadFile, wrote: true}}} {
		g.seen.Purge()
		if r := round(o...); !slices.Equal(r, []string{"Library Forced Into Every Program by python"}) {
			t.Errorf("%q", r)
		}
	}
	g.seen.Purge()
	if r := round(fileOpen{path: preloadFile, wrote: true}); len(r) != 1 {
		t.Errorf("a writer that nobody saw: %q", r)
	}
}

func TestScriptsOfPackagesThatReadAccounts(t *testing.T) {
	for line, want := range map[string]bool{
		"/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u": true,
		"/usr/bin/perl -w /usr/share/debconf/frontend /x.postinst":             true,
		"perl /tmp/frontend":                            false,
		"perl /tmp/x /usr/share/debconf/frontend":       false,
		"perl -I/tmp /usr/share/debconf/frontend":       false,
		"perl -MEvil /usr/share/debconf/frontend":       false,
		"perl -s /usr/share/debconf/frontend":           false,
		"perl /usr/share/debconf/../../../tmp/frontend": false,
		"perl":    false,
		"perl -w": false,
		"perl /home/ana/.local/share/debconf/frontend -m u": false,
	} {
		if got := opener("frontend", "/usr/bin/perl", line).known(accountPrograms); got != want {
			t.Errorf("%s: %v", line, got)
		}
	}
	if !opener("unattended-upgr", "/usr/bin/python3.12", "/usr/bin/python3 -Es /usr/bin/unattended-upgrade").known(accountPrograms) {
		t.Error("python with switches")
	}
}

func TestWhatFollowsFromAnEntryIsNoSecondAlert(t *testing.T) {
	r := newStartRig(t)
	r.write("/var/spool/cron/atjobs/.SEQ", "0\n")
	r.look()
	r.write("/var/spool/cron/atjobs/.SEQ", "1\n")
	r.write("/etc/systemd/system/own.service", "[Service]\nExecStart=/opt/own/run\n")
	if got := r.look(); len(got) != 1 || got[0].severity != core.SeverityMedium {
		t.Fatalf("%+v", got)
	}
	s, now := newStartWatch(), time.Now()
	s.now = func() time.Time { return now }
	s.origins, s.resolve = func([]string) map[string]fileOrigin { return nil }, nil
	var got []core.Severity
	s.report = func(severity core.Severity, _, _, _ string, _ startChange, _ fileOrigin) { got = append(got, severity) }
	look := func(entries ...startEntry) []core.Severity {
		got = nil
		var changes []startChange
		for _, e := range entries {
			changes = append(changes, startChange{startEntry: e, added: e.lines, isNew: true})
		}
		s.judge(changes, now)
		return got
	}
	const wants = "/etc/systemd/system/multi-user.target.wants/"
	entry := func(place, name, path, file, command string, linked bool) startEntry {
		return startEntry{kind: "startup_item", place: place, name: name, path: path, file: file, linked: linked, lines: []startLine{{text: command, command: command}}}
	}
	unit := entry(placeUnit, "", "/etc/systemd/system/a.service", "/etc/systemd/system/a.service", "/opt/a/run", false)
	on := entry(placeUnit, "", wants+"a.service", unit.file, "/opt/a/run", true)
	if r := look(unit, on); len(r) != 1 {
		t.Errorf("in one look: %v", r)
	}
	if r := look(on); len(r) != 0 {
		t.Errorf("a look later: %v", r)
	}
	if r := look(entry(placeUnit, "", wants+"old.service", "/etc/systemd/system/old.service", "/opt/old/run", true)); len(r) != 1 {
		t.Errorf("an old unit that is switched on: %v", r)
	}
	launch := entry(placeLaunch, "org.a", "/Library/LaunchDaemons/a.plist", "/Library/LaunchDaemons/a.plist", "/opt/b/run", false)
	login := entry(placeLoginItem, "16.org.a", "login items", "", `"/opt/b/run"`, false)
	if r := append(look(launch), look(login)...); len(r) != 1 {
		t.Errorf("launch item and its login item: %v", r)
	}
	other := login
	other.lines = []startLine{{text: "x", command: "/opt/evil/run"}}
	if r := look(other); len(r) != 1 {
		t.Errorf("the same label with another program: %v", r)
	}
	now = now.Add(2 * startMemory)
	if r := look(on); len(r) != 1 {
		t.Errorf("much later: %v", r)
	}
}

func TestModuleLoadedByAScript(t *testing.T) {
	for parent, want := range map[string]bool{"python": true, "python3.13": true, "perl": true, "bash": true, "sudo": true, "systemd": false, "cron": false} {
		if typedByPerson(program{parent: parent}) != want {
			t.Error(parent)
		}
	}
}

func TestACommandThatRunsAgainIsOneAlert(t *testing.T) {
	now, n := time.Now(), 0
	who := opener("cat", "/usr/bin/cat", "cat /etc/shadow")
	g := newFileGuard(func(uint32) (program, bool) { return who, true }, func(fileOpen, program, fileFinding) { n++ })
	g.now = func() time.Time { return now }
	read := func(pid uint32) int {
		n = 0
		who.entry.started = now
		g.opened(fileOpen{path: "/etc/shadow", pid: pid})
		return n
	}
	if read(1<<30) != 1 || read(1<<30+1) != 0 || read(1<<30+2) != 0 || g.snapshot().Repeats != 2 {
		t.Errorf("%+v", g.snapshot())
	}
	for what, change := range map[string]func(){
		"account": func() { who.detail.uid = "33" }, "program": func() { who.detail.path = "/tmp/cat" }, "parent": func() { who.parent = "php" }, "command": func() { who.detail.commandLine += " x" },
	} {
		now = now.Add(time.Second)
		if change(); read(1<<30+3) != 1 {
			t.Errorf("another %s is another cause", what)
		}
	}
	now = now.Add(sameCommand)
	if read(1<<30+4) != 1 {
		t.Error("still going on after a while")
	}
}

func TestAProgramThatControlsItsOwnCopy(t *testing.T) {
	trace := opener("strace", "/usr/bin/strace", "strace -p 9")
	trace.entry.pid = 7
	for _, c := range []struct {
		name, path string
		ppid       uint32
		want       int
	}{{"x", "/usr/bin/strace", 7, 0}, {"strace", "", 7, 0}, {"strace", "", 0, 0}, {"sleep", "", 0, 1}, {"strace", "", 1, 1}, {"x", "/usr/bin/strace", 1, 1}, {"x", "/usr/bin/sleep", 7, 1}, {"x", "", 7, 1}, {"", "", 0, 0}} {
		target := opener(c.name, c.path, c.name)
		target.entry.ppid = c.ppid
		cp := makeCapturingPipeline()
		(&Watcher{pipeline: cp.pipeline}).reportAttach(trace, target)
		if cp.count() != c.want {
			t.Errorf("%+v: %d alerts", c, cp.count())
		}
	}
}

func TestAProgramKnownOnlyInPartIsNoNewAlert(t *testing.T) {
	full := opener("cat", "/usr/bin/cat", "cat /etc/shadow")
	full.parent, full.entry.ppid, full.detail.uid = "sh", 9, "0"
	noLine, noParent, other := full, full, full
	noLine.detail.commandLine, noLine.detail.uid, noParent.parent = "", "", ""
	other.detail.commandLine = "cat /etc/passwd /etc/shadow"
	for name, c := range map[string]struct {
		seen []program
		want int
	}{"the full one first": {[]program{full, noLine, noParent, noLine}, 1}, "a part first": {[]program{noParent, noLine, full, noParent}, 2}, "another command": {[]program{full, other}, 2}} {
		got, i := 0, 0
		g := newFileGuard(nil, func(fileOpen, program, fileFinding) { got++ })
		for ; i < len(c.seen); i++ {
			g.openedBy(fileOpen{path: "/etc/shadow", pid: uint32(1000 + i)}, c.seen[i], true)
		}
		if got != c.want || int(g.snapshot().Repeats) != len(c.seen)-c.want {
			t.Errorf("%s: %d alerts, %+v", name, got, g.snapshot())
		}
	}
}

func TestRootRightsSeenInTheMiddleOfAStart(t *testing.T) {
	old := opener("setpriv", "/usr/bin/setpriv", "setpriv x")
	rooted := opener("rooted", "/var/tmp/rooted", "rooted 1")
	rooted.entry.started = old.entry.started
	for name, looks := range map[string][]program{"still the old program": {old, rooted}, "no path yet": {{entry: old.entry}, rooted}, "at once": {rooted, {}}} {
		i, got := 0, 0
		read := func(uint32) (program, bool) { p := looks[min(i, 1)]; i++; return p, p.detail.path != "" }
		g := &callGuard{files: newFileGuard(read, nil), origin: func(string) fileOrigin { return fileOrigin{} }, later: func(do func()) { do() },
			raise: func(_ kernelCall, _ program, f fileFinding, _ string) { got++ }}
		c := kernelCall{kind: callRoot, pid: 1 << 30, file: 1000, name: "rooted"}
		c.exe.mode = 0o104755
		if g.take(c); got != 1 {
			t.Errorf("%s: %d alerts", name, got)
		}
	}
}

// An ordinary value first must not hide a dangerous one in the same place.
func TestAnotherValueInTheSameSettingIsToldAgain(t *testing.T) {
	const winlogon = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	cp := makeCapturingPipeline()
	w := startedModuleWithPipeline(t, cp)
	defer w.Stop()
	if err := w.HandleEvent(windowsEvent("registry_change", "path", winlogon+`\Shell`, "value", `explorer.exe, C:\a.exe`, "lead", "a program starts at every sign-in")); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{`explorer.exe, C:\a.exe`, `explorer.exe, C:\a.exe -enc SQBFAFgA`} {
		e := startEntry{kind: "startup_item", place: placeWinlogon, path: winlogon, name: "Shell", lines: []startLine{{command: command}}}
		w.reportStart("PC1", core.SeverityHigh, "found", "malicious_persistence", "found", startChange{startEntry: e, added: e.lines}, fileOrigin{})
	}
	if got := cp.alertTitles(); len(got) != 2 {
		t.Errorf("%q", got)
	}
}
