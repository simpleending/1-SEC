package runtime

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// fileRig runs the watch over a folder without waiting for its clock.
type fileRig struct {
	t     *testing.T
	cfg   *core.Config
	root  string
	w     *Watcher
	cp    *capturingPipeline
	found string
}

func newFileRig(t *testing.T) *fileRig {
	r := &fileRig{t: t, cfg: quietConfig(), root: t.TempDir()}
	r.cfg.Bus.DataDir = t.TempDir()
	return r
}

func (r *fileRig) start(roots ...string) {
	r.t.Helper()
	r.cp = makeCapturingPipeline()
	r.w = startedModuleWithPipeline(r.t, r.cp)
	r.w.fim = NewFileIntegrityMonitor(append(roots, r.root), time.Minute)
	r.w.fim.store = openSavedState(r.cfg, "watched-files")
	var err error
	if r.found, err = r.w.fim.load(); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = r.w.Stop() })
	r.w.pollFileIntegrity()
}

func (r *fileRig) write(name, text string) string {
	r.t.Helper()
	path := filepath.Join(r.root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		r.t.Fatal(err)
	}
	return path
}

// pass returns what the alerts of one pass say.
func (r *fileRig) pass() []string {
	before := r.cp.count()
	r.w.pollFileIntegrity()
	return r.texts(before)
}

func (r *fileRig) texts(from int) (out []string) {
	r.cp.mu.Lock()
	defer r.cp.mu.Unlock()
	for _, a := range r.cp.alerts[from:] {
		out = append(out, a.Severity.String()+" "+a.Title+": "+a.Description)
	}
	return out
}

func one(t *testing.T, got []string, parts ...string) {
	t.Helper()
	if len(got) != 1 {
		t.Fatalf("%d alerts: %q", len(got), got)
	}
	for _, p := range parts {
		if !strings.Contains(got[0], p) {
			t.Errorf("the alert does not say %q: %s", p, got[0])
		}
	}
}

func TestFileIntegritySaysWhatChanged(t *testing.T) {
	r := newFileRig(t)
	path := r.write("app.conf", "listen 80\nworkers 4\n")
	r.start()
	if r.cp.count() != 0 {
		t.Fatalf("the first pass reported %q", r.texts(0))
	}
	r.write("app.conf", "listen 8080\nworkers 4\nadmin on\n")
	one(t, r.pass(), "MEDIUM", "Changed: contents, size 20 to 31 bytes", `Added: ["listen 8080" "admin on"]`, `Removed: ["listen 80"]`, "Who changed it is not known")
	if got := r.pass(); len(got) != 0 {
		t.Fatalf("reported twice: %q", got)
	}
	old := time.Now().Add(-400 * 24 * time.Hour)
	r.write("app.conf", "listen 8081\nworkers 4\nadmin on\n")
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	one(t, r.pass(), "its time was set back to")
	if err := os.Chtimes(path, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := r.pass(); len(got) != 0 {
		t.Fatalf("a new time alone: %q", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	one(t, r.pass(), "was deleted")
}

func TestFileIntegrityNeverShowsSecrets(t *testing.T) {
	r := newFileRig(t)
	const secret = "Zk4tR9wQx7"
	files := map[string]string{
		"app/config.ini":      "db_password = %s\n",
		"app/settings.yaml":   "database:\n  password: \"%s\"\n",
		"app/app.json":        "{\"apiKey\": \"%s\"}\n",
		"app/.env":            "ANYTHING=%s\n",
		"app/site.conf":       "proxy_set_header X-Auth-Token %s;\n",
		"etc/shadow":          "root:$6$salt$%s:19000:0:99999:7:::\n",
		"etc/snmpd.conf":      "rocommunity %s\n",
		"etc/url.conf":        "upstream https://ana:%s@example.test/\n",
		"etc/my-secrets.conf": "value %s\n",
		"etc/cert.conf":       "-----BEGIN PRIVATE KEY----- %s\n",
		"etc/ppp/options":     "pppd call x user ana password %s\n",
		"etc/hash.conf":       "user ana $2y$10$%sabcdefghijklmnopqrstuv\n",
		"etc/cloud.conf":      "AKIAIOSFODNN7%s12\n",
		"etc/wifi.conf":       "psk_passphrase=%s\n",
		"etc/old.conf":        "user ana\npassword %s\n",
		"etc/chap.conf":       "ana * %s1234567890abc *\n",
	}
	for name := range files {
		r.write(name, "first\n")
	}
	r.start()
	for name, text := range files {
		r.write(name, "first\n"+fmt.Sprintf(text, secret))
		got := r.pass()
		if len(got) != 1 {
			t.Errorf("%s: %q", name, got)
		}
		if strings.Contains(strings.Join(got, ""), secret) {
			t.Errorf("%s shows a secret: %q", name, got)
		}
	}
	saved, err := os.ReadFile(r.w.fim.store.file)
	if err != nil || strings.Contains(string(saved), secret) {
		t.Errorf("the saved record: %v", err)
	}
	for _, line := range []string{"password hunter", "token = correct", "secret: horse"} {
		if got := shownFileLine(line); !strings.Contains(got, core.RedactedValue) {
			t.Errorf("%q is shown as %q", line, got)
		}
	}
	// What is no secret stays readable.
	for _, line := range []string{"listen 8080", "PermitRootLogin yes", "PasswordAuthentication yes", "server_name example.test", "0 3 * * * root /usr/local/bin/backup.sh", "ana:x:0:0:Ana:/home/ana:/bin/bash", "ssl_certificate_key /etc/ssl/site"} {
		if got := shownFileLine(line); got != line {
			t.Errorf("%q is shown as %q", line, got)
		}
	}
}

func TestFileIntegritySurvivesARestart(t *testing.T) {
	r := newFileRig(t)
	r.write("a.conf", "one\ntwo\n")
	r.write("b.conf", "one\n")
	r.start()
	r.start()
	if r.found != savedKept || r.cp.count() != 0 {
		t.Fatalf("nothing changed: %s, %q", r.found, r.texts(0))
	}
	if s := r.w.FileIntegrityStatus(); s.Files != 2 || !s.Saved || s.Learned == nil {
		t.Fatalf("status %+v", s)
	}
	r.write("a.conf", "one\nthree\n")
	r.start()
	one(t, r.texts(0), "while 1-SEC was not running", `Added: ["three"]`, "Older lines that are gone: 1")
	// A folder that is new in the settings is learned, not reported.
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.start(other)
	if r.cp.count() != 0 {
		t.Fatalf("a new folder: %q", r.texts(0))
	}
	if err := os.WriteFile(r.w.fim.store.file, []byte("edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r.start(); r.found != savedChanged {
		t.Fatalf("an edited record was found as %q", r.found)
	}
}

func TestFileIntegrityManyChangesShareOneAlert(t *testing.T) {
	r := newFileRig(t)
	r.start()
	for i := range 40 {
		r.write(fmt.Sprintf("site/f%d.html", i), "x")
	}
	one(t, r.pass(), "Many Watched Files Changed", "40 files changed", "and 32 more")
}

func TestFileIntegrityIgnoresWhatTheOwnerNames(t *testing.T) {
	r := newFileRig(t)
	r.start()
	r.w.fim.ignore = []string{"*.log", filepath.ToSlash(filepath.Join(r.root, "cache"))}
	r.write("a.log", "x")
	r.write("cache/deep/b", "x")
	r.write("c.conf", "x")
	one(t, r.pass(), "c.conf")
}

func TestFileIntegrityRightsAndLinks(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("rights and links of this kind are not on Windows")
	}
	r := newFileRig(t)
	path := r.write("tool", "x")
	r.start()
	_ = os.Chmod(path, 0o640) // #nosec G302 -- the change under test
	one(t, r.pass(), "LOW", "rights -rw------- to -rw-r-----")
	_ = os.Chmod(path, 0o666) // #nosec G302 -- as above
	one(t, r.pass(), "MEDIUM")
	_ = os.Chmod(path, 0o755|fs.ModeSetuid) // #nosec G302 -- as above
	one(t, r.pass(), "HIGH", "rights")
	link := filepath.Join(r.root, "link")
	if err := os.Symlink("tool", link); err != nil {
		t.Fatal(err)
	}
	one(t, r.pass(), "created")
	_ = os.Remove(link)
	_ = os.Symlink("other", link)
	one(t, r.pass(), `it points to \"other\" instead of \"tool\"`)
}

// A file that did not change is not read again and again.
func TestFileIntegrityReadsOnlyWhatMayHaveChanged(t *testing.T) {
	r := newFileRig(t)
	path := r.write("big", "x")
	if changed, _ := lastChange(path, mustStat(t, path)); changed == 0 {
		t.Skip("this disk keeps no time of change")
	}
	r.start()
	reads := 0
	count := func(p string) (string, error) { reads++; return hashFile(p) }
	old := r.w.fim.baseline[path]
	old.Checked = old.Changed + int64(time.Minute)
	r.w.fim.baseline[path] = old
	r.w.fim.scan(context.Background(), false, count)
	if reads != 0 {
		t.Fatalf("read %d times", reads)
	}
	old.Checked = time.Now().Add(-25 * time.Hour).UnixNano()
	old.Changed = old.Checked - int64(time.Hour)
	r.w.fim.baseline[path] = old
	if r.w.fim.scan(context.Background(), false, count); reads != 1 {
		t.Fatalf("after a day it was read %d times", reads)
	}
}

func mustStat(t *testing.T, path string) fs.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestFileWatchSettings(t *testing.T) {
	s, err := parseFileWatchSettings(map[string]any{"file_integrity_presets": []any{"system", "configuration"}, "file_integrity_ignore": []any{"*.log", "/etc/app/cache"}})
	if err != nil || len(s.roots) == 0 || len(s.ignore) != 2 {
		t.Fatalf("%+v, %v", s, err)
	}
	for _, bad := range []map[string]any{{"file_integrity_presets": []any{"everything"}}, {"file_integrity_presets": 1}, {"file_integrity_ignore": []any{"*"}}, {"file_integrity_ignore": []any{"/"}}, {"file_integrity_ignore": []any{"[a"}}} {
		if ValidateFileWatchSettings(bad) == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	for _, goos := range []string{"linux", "windows", "darwin"} {
		for _, name := range []string{"system", "configuration", "web"} {
			if len(filePresets(name, goos)) == 0 {
				t.Errorf("%s has no folders for %s", goos, name)
			}
		}
	}
}

// The watch of start entries and this one see the same file.
func TestFileIntegrityAndStartWatchRaiseOneAlert(t *testing.T) {
	r := newFileRig(t)
	r.start()
	path := r.write("cron.d/new", "* * * * * root /opt/x\n")
	entry := startChange{startEntry: startEntry{kind: "cron_job", place: placeCron, path: path}, isNew: true}
	r.w.reportStart("host", core.SeverityMedium, "New Program Starts By Itself", "persistence_created", "text", entry, fileOrigin{})
	if got := r.pass(); len(got) != 0 {
		t.Fatalf("a second alert: %q", got)
	}
	path = r.write("cron.d/second", "* * * * * root /opt/y\n")
	if got := r.pass(); len(got) != 1 {
		t.Fatalf("%q", got)
	}
	before := r.cp.count()
	entry.path = path
	r.w.reportStart("host", core.SeverityMedium, "New Program Starts By Itself", "persistence_created", "text", entry, fileOrigin{})
	if got := r.texts(before); len(got) != 0 {
		t.Fatalf("a second alert: %q", got)
	}
}
