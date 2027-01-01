package ransomware

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

type fileStep struct{ kind, path string }

func sendSteps(t *testing.T, i *Interceptor, steps []fileStep) {
	t.Helper()
	for _, s := range steps {
		e := core.NewSecurityEvent("osquery", s.kind, core.SeverityInfo, "file")
		e.Details["path"], e.Details["host_id"] = s.path, "office-1"
		if err := i.HandleEvent(e); err != nil {
			t.Fatal(err)
		}
	}
}

// replaced gives the two events that Sysmon, osquery and Wazuh report for each
// file that got another name.
func replaced(n int, newFirst bool, old, now string) (steps []fileStep) {
	for k := range n {
		kinds := []string{"docx", "xlsx", "jpg", "pdf"}
		from := strings.NewReplacer("#", fmt.Sprint(k), "@", kinds[k%4]).Replace(old)
		to := strings.NewReplacer("#", fmt.Sprint(k), "@", kinds[k%4]).Replace(now)
		pair := []fileStep{{"file_deleted", from}, {"file_created", to}}
		if newFirst {
			pair[0], pair[1] = pair[1], pair[0]
		}
		steps = append(steps, pair...)
	}
	return steps
}

func onlyNew(n int, name string) (steps []fileStep) {
	for _, s := range replaced(n, true, "x", name) {
		if s.kind == "file_created" {
			steps = append(steps, s)
		}
	}
	return steps
}

func TestNewFilesWithRansomwareEndings(t *testing.T) {
	for _, c := range []struct {
		what  string
		steps []fileStep
		want  core.Severity
		kind  string
	}{
		{"family ending", onlyNew(200, "/srv/a#.docx.lockbit"), core.SeverityCritical, "ransomware_extension"},
		{"family ending on Windows", onlyNew(200, `C:\Users\a\Documents\a#.docx.WNCRY`), core.SeverityCritical, "ransomware_extension"},
		{"usual word, old files gone", replaced(200, true, "/srv/a#.@", "/srv/a#.@.encrypted"), core.SeverityCritical, "ransomware_extension"},
		{"usual word, old files gone first", replaced(200, false, "/srv/a#.@", "/srv/a#.@.locked"), core.SeverityCritical, "ransomware_extension"},
		{"unknown ending added", replaced(200, true, "/srv/a#.@", "/srv/a#.@.k7x2q"), core.SeverityHigh, "strange_ending"},
		{"unknown ending, old files gone first", replaced(200, false, "/srv/a#.@", "/srv/a#.@.k7x2q"), core.SeverityHigh, "strange_ending"},
		{"unknown ending instead of the old one", replaced(200, true, "/srv/a#.@", "/srv/a#.k7x2q"), core.SeverityHigh, "strange_ending"},
		{"only one kind of file", replaced(200, true, "/srv/a#.docx", "/srv/a#.docx.k7x2q"), core.SeverityMedium, "strange_ending"},
		{"copies encrypted by somebody", onlyNew(200, "/srv/a#.docx.enc"), core.SeverityMedium, "ransomware_extension"},
	} {
		cp := makeCapturingPipeline()
		i := startedModuleWithPipeline(t, cp)
		sendSteps(t, i, c.steps)
		if cp.count() != 1 || cp.alerts[0].Severity != c.want || cp.alerts[0].Type != c.kind {
			t.Errorf("%s: %d alerts %q", c.what, cp.count(), cp.alertTitles())
		}
		_ = i.Stop()
	}
}

func TestOrdinaryNewFilesStayQuiet(t *testing.T) {
	for what, steps := range map[string][]fileStep{
		"photo conversion":      replaced(300, true, "/p/a#.heic", "/p/a#.jpg"),
		"logs compressed":       replaced(300, true, "/l/a#.log", "/l/a#.log.gz"),
		"logs numbered":         replaced(300, false, "/l/a.log.#", "/l/a.log.1#"),
		"saved with a new file": replaced(300, true, "/d/a#.tmp", "/d/a#.docx"),
		"kept copies":           replaced(300, true, "/d/a#.docx", "/d/a#.docx.bak"),
		"importer marks files":  replaced(300, true, "/in/a#.xml", "/in/a#.xml.processed"),
		"downloads finished":    replaced(300, true, "/d/a#.zip.crdownload", "/d/a#.zip"),
		"gpg for a friend":      onlyNew(300, "/d/a#.pdf.gpg"),
		"registry copies":       onlyNew(300, `C:\b\SOFTWARE#.hive`),
		"two samples":           onlyNew(2, "/lab/a#.docx.lockbit"),
		"a few secrets":         onlyNew(5, "/d/a#.yaml.enc"),
		"package install":       onlyNew(3000, "/app/node_modules/a#/index.js"),
		"object files":          replaced(300, true, "/b/a#.c", "/b/a#.o"),
		"strange but few":       replaced(9, true, "/d/a#.@", "/d/a#.@.k7x2q"),
		"video export":          replaced(20, true, "/v/a#.mp4.part", "/v/a#.mp4"),
	} {
		cp := makeCapturingPipeline()
		i := startedModuleWithPipeline(t, cp)
		sendSteps(t, i, steps)
		if cp.count() != 0 {
			t.Errorf("%s: %q", what, cp.alertTitles())
		}
		_ = i.Stop()
	}
}

// A program that touches thousands of files fills neither the memory nor the
// alert list.
func TestEndingsAreBounded(t *testing.T) {
	cp := makeCapturingPipeline()
	i := startedModuleWithPipeline(t, cp)
	defer i.Stop()
	sendSteps(t, i, onlyNew(3*maxEndingFiles, "/srv/a#.docx.lockbit"))
	if cp.count() != 1 {
		t.Fatalf("%d alerts", cp.count())
	}
	r, _ := i.endings.hosts.Get("office-1")
	if len(r.fresh) > maxEndingFiles || len(r.family[".lockbit"]) > maxEndingFiles {
		t.Fatalf("%d names kept", len(r.fresh))
	}
	for n := range 200 { // the same program renames more files
		e := core.NewSecurityEvent("sensor", "file_modified", core.SeverityInfo, "file")
		e.Details["path"], e.Details["process_name"], e.Details["host_id"] = fmt.Sprintf("/x/%d.akira", n), "x", "office-2"
		_ = i.HandleEvent(e)
	}
	if cp.count() != 2 {
		t.Fatalf("one program caused %d alerts", cp.count()-1)
	}
}
