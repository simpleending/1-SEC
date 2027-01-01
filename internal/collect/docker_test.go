package collect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

type fakeContainer struct{ dir, log string }

// addContainer makes the files that Docker makes for a container.
func addContainer(t *testing.T, folder, id, name string) fakeContainer {
	t.Helper()
	dir := filepath.Join(folder, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := fakeContainer{dir, filepath.Join(dir, id+"-json.log")}
	c.rename(t, name)
	appendTo(t, c.log, "")
	return c
}

func (c fakeContainer) rename(t *testing.T, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(c.dir, "config.v2.json"), fmt.Appendf(nil, `{"Config":{"Env":["SECRET=x"]},"Name":"/%s"}`, name), 0o600); err != nil {
		t.Fatal(err)
	}
}

func dockerRecord(stream, text string) string {
	log, _ := json.Marshal(text)
	return fmt.Sprintf(`{"log":%s,"stream":"%s","time":"2026-12-01T10:00:00.123456789Z"}`, log, stream) + "\n"
}

func (c fakeContainer) print(t *testing.T, texts ...string) {
	t.Helper()
	for _, text := range texts {
		appendTo(t, c.log, dockerRecord("stdout", text))
	}
}

func visitLine(from, path string) string {
	return from + ` - - [01/Dec/2026:10:00:00 +0000] "GET ` + path + ` HTTP/1.1" 200 12 "-" "curl/8"` + "\n"
}

func visits(events []*core.SecurityEvent) (list []string) {
	for _, e := range events {
		if e.Type == "http_request" {
			list = append(list, fmt.Sprint(e.Source, " ", e.SourceIP, " ", e.Details["path"]))
		}
	}
	return list
}

func quickLooks(t *testing.T) {
	before := containerLook
	containerLook = 30 * time.Millisecond
	t.Cleanup(func() { containerLook = before })
}

func dockerSource(kind, folder string, names ...string) core.CollectorsConfig {
	return core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{{Type: kind, LogPath: folder, Containers: names}}}
}

func waitVisits(t *testing.T, events func() []*core.SecurityEvent, want ...string) {
	t.Helper()
	var got []string
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if got = visits(events()); strings.Join(got, "\n") == strings.Join(want, "\n") {
			return
		}
	}
	t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
}

func TestWebLogOfAContainer(t *testing.T) {
	quickLooks(t)
	folder := t.TempDir()
	web, other := addContainer(t, folder, "aaa", "shop-web-1"), addContainer(t, folder, "bbb", "worker")
	web.print(t, visitLine("203.0.113.1", "/before"))
	m, events := eventsOf(t, dockerSource("nginx", folder, "shop-*"))
	other.print(t, visitLine("203.0.113.9", "/forged"))
	web.print(t, visitLine("203.0.113.1", "/first"), "2026/12/01 10:00:00 [notice] 1#1: start\n", "\n")
	want := []string{"collector:nginx:shop-web-1 203.0.113.1 /first"}
	waitVisits(t, events, want...)

	// Docker splits a long line. The other stream may write in between.
	long := visitLine("203.0.113.2", "/"+strings.Repeat("a", 6000)) // the reader shortens longer ones
	appendTo(t, web.log, dockerRecord("stdout", long[:3000])+dockerRecord("stderr", "10.0.0.1 an error\n")+dockerRecord("stdout", long[3000:]))
	web.print(t, visitLine("203.0.113.3", "/after"))
	deadline := time.Now().Add(15 * time.Second)
	for len(visits(events())) < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := visits(events())
	if len(got) != 3 || !strings.Contains(got[1], " 203.0.113.2 /aaaa") || !strings.HasSuffix(got[2], " 203.0.113.3 /after") {
		t.Fatalf("%.300q", got)
	}

	// Rotation: Docker renames the file and starts a new one.
	want = append(got, "collector:nginx:shop-web-1 203.0.113.4 /rotated")
	if err := os.Rename(web.log, web.log+".1"); err != nil {
		t.Skip("this system cannot rename an open file: ", err)
	}
	web.print(t, visitLine("203.0.113.4", "/rotated"))
	waitVisits(t, events, want...)

	// A new container is read from its first line, and its old one ends.
	if err := os.RemoveAll(web.dir); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(folder, "ccc")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fresh := fakeContainer{dir, filepath.Join(dir, "ccc-json.log")}
	fresh.print(t, visitLine("203.0.113.5", "/new"))
	time.Sleep(10 * containerLook) // seen without its name first
	fresh.rename(t, "shop-web-2")
	want = append(want, "collector:nginx:shop-web-2 203.0.113.5 /new")
	waitVisits(t, events, want...)

	row := m.SourceCoverage(dockerSource("nginx", folder, "shop-*"), time.Now()).Rows[0]
	if row.Lines == nil || *row.Lines < 7 || row.State == "unreported" {
		t.Errorf("status: %+v", row)
	}
	if kinds := m.RunningTypes(); len(kinds) != 1 || kinds[0] != "nginx" {
		t.Error(kinds)
	}
}

// Sign-ins of a server in a container count like those of any other one.
func TestSignInsInAContainer(t *testing.T) {
	quickLooks(t)
	folder := t.TempDir()
	db := addContainer(t, folder, "aaa", "db")
	_, events := eventsOf(t, dockerSource("auth", folder, "db"))
	db.print(t,
		"2026-12-01 10:00:00.000 UTC [71] LOG:  connection received: host=203.0.113.7 port=51000\n",
		"2026-12-01 10:00:00.010 UTC [71] FATAL:  password authentication failed for user \"bob\"\n")
	deadline := time.Now().Add(10 * time.Second)
	for len(events()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := events()
	if len(got) != 1 || got[0].Type != "auth_failure" || got[0].SourceIP != "203.0.113.7" || got[0].Source != "collector:auth:db" {
		for _, e := range got {
			t.Errorf("%s %s from %s", e.Type, e.SourceIP, e.Source)
		}
	}
}

// What is not read must be seen in the status.
func TestContainersThatCannotBeRead(t *testing.T) {
	quickLooks(t)
	folder := t.TempDir()
	web := addContainer(t, folder, "aaa", "web")
	if err := os.Remove(web.log); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"web", "missing"} {
		cfg := dockerSource("nginx", folder, name)
		m, _ := eventsOf(t, cfg)
		if got := m.SourceCoverage(cfg, time.Now()).Rows[0]; got.Reason != "reader_impaired" {
			t.Errorf("%s: %+v", name, got)
		}
		m.StopAll()
	}
}

func TestPiecesOfDockerLines(t *testing.T) {
	var got []string
	d := &dockerLines{pieces: map[string]string{}}
	read := func(stream, text string) bool {
		return d.read(strings.TrimSpace(dockerRecord(stream, text)), func(line string) bool { got = append(got, line); return true })
	}
	big := strings.Repeat("x", 600<<10)
	for i, want := range []bool{
		read("stdout", "one\r\n"), read("stdout", "tw"), read("stderr", "three\n"), read("stdout", "o\n"),
		read("stdout", big), !read("stdout", big), !read("stdout", "forged"), !read("stdout", " end\n"), read("stdout", "four\n"),
		!d.read(`{"log":"no stream\n"}`, nil), !d.read("not JSON", nil), !read("other", "x\n"),
	} {
		if !want {
			t.Errorf("step %d", i)
		}
	}
	if strings.Join(got, "|") != "one|three|two|four" {
		t.Errorf("%.200q", got)
	}
}

func TestContainerSettings(t *testing.T) {
	for name, c := range map[string]struct {
		source core.CollectorConfig
		want   string
	}{
		"no folder":     {core.CollectorConfig{Type: "nginx", Containers: []string{"web"}}, ""},
		"all":           {core.CollectorConfig{Type: "auth", LogPath: "/data/containers", Containers: []string{"*"}}, ""},
		"another type":  {core.CollectorConfig{Type: "mail", Containers: []string{"web"}}, "works only with"},
		"a file name":   {core.CollectorConfig{Type: "nginx", LogPath: "/x/*/*-json.log", Containers: []string{"web"}}, "the folder"},
		"empty name":    {core.CollectorConfig{Type: "nginx", Containers: []string{" "}}, "not a name"},
		"bad pattern":   {core.CollectorConfig{Type: "nginx", Containers: []string{"web["}}, "not a name"},
		"whole files":   {core.CollectorConfig{Type: "json", WholeFiles: true, Containers: []string{"web"}}, "does not work with"},
		"without names": {core.CollectorConfig{Type: "nginx"}, "log_path is required"},
	} {
		err := core.CollectorsConfig{Enabled: true, Sources: []core.CollectorConfig{c.source}}.Validate()
		if c.want == "" && err != nil || c.want != "" && !strings.Contains(fmt.Sprint(err), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
