package restore

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

var old = time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
}

func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir()) // macOS has a link in it
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func plenty(string) (uint64, error) { return 1 << 40, nil }

func marked(name string, f io.ReaderAt, size int64) bool {
	head := make([]byte, 4)
	n, _ := f.ReadAt(head, 0)
	return string(head[:n]) == "LOST" && size > 0
}

var testOptions = Options{Suspicious: marked, Free: plenty}

// snapperHome makes a folder with two snapshots.
func snapperHome(t *testing.T) (folder string, src Source) {
	t.Helper()
	top := tempDir(t)
	folder = filepath.Join(top, "home", "docs")
	for number, date := range map[string]string{"7": "2027-01-01 09:00:00", "12": "2027-01-02 09:00:00"} {
		base := filepath.Join(top, ".snapshots", number)
		write(t, filepath.Join(base, "info.xml"), `<?xml version="1.0"?><snapshot><type>single</type><num>`+number+`</num><date>`+date+`</date><description>timeline</description></snapshot>`)
		write(t, filepath.Join(base, "snapshot", "home", "docs", "a.txt"), "first")
		write(t, filepath.Join(base, "snapshot", "home", "docs", "deep", "b.txt"), "second")
		write(t, filepath.Join(base, "snapshot", "home", "docs", "c.pdf"), "LOST")
	}
	write(t, filepath.Join(top, ".snapshots", "13", "snapshot", "other"), "x") // without our folder
	write(t, filepath.Join(top, ".snapshots", "notes", "snapshot", "home", "docs", "x"), "x")
	write(t, filepath.Join(folder, "a.txt"), "first")
	write(t, filepath.Join(folder, "deep", "b.txt"), "changed")
	write(t, filepath.Join(folder, "new.txt"), "x")
	return folder, onDisk{folder: folder}
}

func TestSnapperCopies(t *testing.T) {
	folder, src := snapperHome(t)
	copies, notes, err := src.Copies(t.Context())
	if err != nil || len(copies) != 2 || copies[0].ID != "snapper:12" || copies[1].ID != "snapper:7" || !copies[1].Time.Equal(time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("%+v %v %v", copies, notes, err)
	}
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "1 more copies") {
		t.Errorf("notes: %q", notes)
	}
	for at, want := range map[time.Time]string{
		time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC): "snapper:12", time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC): "snapper:7", time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC): "", {}: "",
	} {
		if c, found := Before(copies, at); c.ID != want || found != (want != "") {
			t.Errorf("before %s: %q", at, c.ID)
		}
	}

	d, err := Preview(t.Context(), src, copies[1], folder, testOptions)
	if err != nil || d.Files != 3 || d.Same != 1 || !slices.Equal(d.Changed.First, []string{"deep/b.txt"}) || !slices.Equal(d.Missing.First, []string{"c.pdf"}) ||
		!slices.Equal(d.OnlyHere.First, []string{"new.txt"}) || !slices.Equal(d.Suspicious.First, []string{"c.pdf"}) || !d.AllChecked {
		t.Fatalf("%+v %v", d, err)
	}

	to := filepath.Join(tempDir(t), "back")
	r, err := CopyOut(t.Context(), src, copies[1], folder, to, testOptions)
	if err != nil || r.Copied != 3 || r.Bytes != 15 || r.Suspicious.Count != 1 || len(r.Skipped) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	info, err := os.Stat(filepath.Join(to, "deep", "b.txt"))
	if err != nil || info.Size() != 6 || info.ModTime().Sub(old).Abs() > sameTime {
		t.Fatal(info, err)
	}
	if text, _ := os.ReadFile(filepath.Join(folder, "deep", "b.txt")); string(text) != "changed" {
		t.Error("the folder itself was changed")
	}

	// The whole folder can be gone.
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	if clean, err := Clean(folder); err != nil || clean != folder {
		t.Error(clean, err)
	}
	if copies, _, err := src.Copies(t.Context()); err != nil || len(copies) != 2 {
		t.Error(copies, err)
	}
	if d, err := Preview(t.Context(), src, copies[1], folder, testOptions); err != nil || d.Missing.Count != 3 {
		t.Error(d, err)
	}
}

func TestZFSTimesComeFromItsProgram(t *testing.T) {
	top := tempDir(t)
	mount := filepath.Join(top, "my data")
	write(t, filepath.Join(mount, ".zfs", "snapshot", "daily-1", "docs", "a.txt"), "a")
	write(t, filepath.Join(mount, ".zfs", "snapshot", "daily-2", "docs", "a.txt"), "a")
	mounts := filepath.Join(top, "mountinfo")
	write(t, mounts, "22 1 0:20 / / rw - ext4 /dev/sda1 rw\n90 22 0:50 / "+strings.ReplaceAll(mount, " ", `\040`)+" rw,noatime shared:1 - zfs tank/data rw\n")
	var asked string
	src := onDisk{folder: filepath.Join(mount, "docs"), mounts: mounts, tool: func(_ context.Context, name string, args ...string) ([]byte, error) {
		asked = name + " " + strings.Join(args, " ")
		return []byte("tank/data@daily-1\t1798790400\ntank/data@daily-2\t1798876800\ntank/data/child@daily-3\t1\n"), nil
	}}
	copies, notes, err := src.Copies(t.Context())
	if err != nil || len(notes) != 0 || len(copies) != 2 || copies[0].ID != "zfs:daily-2" || !copies[0].Time.Equal(time.Unix(1798876800, 0)) {
		t.Fatalf("%+v %q %v", copies, notes, err)
	}
	if asked != "zfs list -H -p -t snapshot -d 1 -o name,creation tank/data" {
		t.Error(asked)
	}
	src.tool = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("missing") }
	copies, notes, err = src.Copies(t.Context())
	if err != nil || len(copies) != 2 || !copies[0].Time.IsZero() || len(notes) != 1 {
		t.Errorf("without the program: %+v %q %v", copies, notes, err)
	}
	if _, found := Before(copies, time.Now()); found {
		t.Error("a copy without a time was called the last one")
	}
}

func TestLinksAreNotFollowed(t *testing.T) {
	folder, src := snapperHome(t)
	top := filepath.Dir(filepath.Dir(folder))
	secret := filepath.Join(tempDir(t), "secret")
	write(t, filepath.Join(secret, "key.txt"), "private")
	docs := filepath.Join(top, ".snapshots", "7", "snapshot", "home", "docs")
	if err := os.Symlink(secret, filepath.Join(docs, "way-out")); err != nil {
		t.Skip("this account cannot make links:", err)
	}
	if err := os.Symlink(filepath.Join(secret, "key.txt"), filepath.Join(docs, "key.txt")); err != nil {
		t.Fatal(err)
	}
	copies, _, err := src.Copies(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(tempDir(t), "back")
	r, err := CopyOut(t.Context(), src, copies[1], folder, to, testOptions)
	if err != nil || r.Copied != 3 || r.Skipped[reasonFor(Link)] == nil || r.Skipped[reasonFor(Link)].Count != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := os.Lstat(filepath.Join(to, "way-out")); err == nil {
		t.Error("a link was copied")
	}

	// A link above the folder must not lead to the files of today.
	if err := os.RemoveAll(docs); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, docs); err != nil {
		t.Fatal(err)
	}
	if copies, _, _ := src.Copies(t.Context()); len(copies) != 1 {
		t.Errorf("a link out of the copy was followed: %+v", copies)
	}
}

func TestTargetMustBeNew(t *testing.T) {
	top := tempDir(t)
	folder := filepath.Join(top, "docs")
	write(t, filepath.Join(folder, "a"), "a")
	write(t, filepath.Join(top, "full", "a"), "a")
	empty := filepath.Join(top, "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	for to, good := range map[string]bool{
		empty: true, filepath.Join(top, "new"): true, filepath.Join(top, "docs-back"): true,
		folder: false, filepath.Join(folder, "back"): false, filepath.Join(top, "full"): false, filepath.Join(top, "full", "a"): false,
		filepath.Join(top, "no", "such"): false, filepath.Join(top, "empty", "..", "docs", "x"): false,
	} {
		if _, err := CheckTarget(folder, to); (err == nil) != good {
			t.Errorf("%s: %v", to, err)
		}
	}
}

// fixed is a copy with the entries of a test.
type fixed []Entry

func (fixed) Copies(context.Context) ([]Copy, []string, error) { return nil, nil, nil }
func (fixed) OnDisk() bool                                     { return false }
func (f fixed) Read(_ context.Context, _ Copy, content bool, visit func(Entry, io.Reader) error) error {
	for _, e := range f {
		var r io.Reader
		if content && e.Kind == File {
			r = strings.NewReader("1234")
		}
		if err := visit(e, r); err != nil {
			return err
		}
	}
	return nil
}

func TestNothingIsWrittenOutside(t *testing.T) {
	top := tempDir(t)
	src := fixed{
		{Path: "good", Size: 4}, {Path: "good", Size: 4}, {Path: "../evil", Size: 4}, {Path: "a/../../evil", Size: 4}, {Path: "/evil", Size: 4}, {Path: ".", Size: 4}, {Path: "short", Size: 9},
		{Path: "good/below", Size: 4}, {Path: "pipe", Kind: Special}, {Path: "dir", Kind: Folder}, {Path: "closed", Kind: Unreadable},
	}
	to := filepath.Join(top, "back")
	r, err := CopyOut(t.Context(), src, Copy{}, filepath.Join(top, "docs"), to, testOptions)
	if err != nil || r.Copied != 1 || !r.Private {
		t.Fatalf("%+v %v", r, err)
	}
	total := 0
	for _, n := range r.Skipped {
		total += n.Count
	}
	if total != 9 { // all but the good file and the folder
		t.Errorf("%d skipped: %+v", total, r.Skipped)
	}
	entries, _ := os.ReadDir(top)
	files, _ := os.ReadDir(to)
	if len(entries) != 1 || len(files) != 2 {
		t.Error(entries, files)
	}
}

func TestOldNamesAndEmptyFolders(t *testing.T) {
	top := tempDir(t)
	folder, base := filepath.Join(top, "docs"), filepath.Join(top, ".snapshots", "3", "snapshot", "docs")
	old := "caf\xe9" // Latin-1, which is not UTF-8
	if err := os.MkdirAll(filepath.Join(base, old), 0o700); err != nil || runtime.GOOS == "windows" {
		t.Skip("this disk takes no such name")
	}
	for _, dir := range []string{base, folder} {
		write(t, filepath.Join(dir, old, "menu.txt"), "soup")
	}
	if err := os.MkdirAll(filepath.Join(base, "empty", "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("x", filepath.Join(base, "now a file")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(folder, "now a file"), "x")
	src := onDisk{folder: folder}
	copies, _, err := src.Copies(t.Context())
	if err != nil || len(copies) != 1 {
		t.Fatal(copies, err)
	}
	d, err := Preview(t.Context(), src, copies[0], folder, testOptions)
	if err != nil || d.Files != 1 || d.Same != 1 || d.OnlyHere.Count != 0 || !d.AllChecked || len(d.Skipped) != 1 {
		t.Errorf("%+v %v", d, err)
	}
	to := filepath.Join(top, "back")
	r, err := CopyOut(t.Context(), src, copies[0], folder, to, testOptions)
	if err != nil || r.Copied != 1 {
		t.Errorf("%+v %v", r, err)
	}
	if text, err := os.ReadFile(filepath.Join(to, old, "menu.txt")); err != nil || string(text) != "soup" {
		t.Error(string(text), err)
	}
	if info, err := os.Stat(filepath.Join(to, "empty", "inside")); err != nil || !info.IsDir() {
		t.Error("an empty folder is missing", err)
	}
}

func TestSpaceIsCheckedFirst(t *testing.T) {
	top := tempDir(t)
	to := filepath.Join(top, "back")
	src := fixed{{Path: "big", Size: 10 << 30}}
	o := testOptions
	o.Free = func(string) (uint64, error) { return 10<<30 + 1, nil }
	if r, err := CopyOut(t.Context(), src, Copy{}, filepath.Join(top, "docs"), to, o); err == nil || r != nil || !strings.Contains(err.Error(), "not enough space") {
		t.Fatal(r, err)
	}
	if _, err := os.Lstat(to); err == nil {
		t.Error("the folder was made although nothing fits")
	}
	// An empty disk can be mounted at the target.
	if err := os.Mkdir(to, 0o700); err != nil {
		t.Fatal(err)
	}
	var asked string
	o.Free = func(dir string) (uint64, error) { asked = dir; return 0, nil }
	if _, err := CopyOut(t.Context(), src, Copy{}, filepath.Join(top, "docs"), to, o); err == nil || asked != to {
		t.Errorf("the space of %s was asked: %v", asked, err)
	}
	if _, err := CopyOut(t.Context(), fixed{}, Copy{}, filepath.Join(top, "docs"), to, testOptions); err == nil {
		t.Error("an empty copy counts as a success")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r, err := CopyOut(ctx, fixed{{Path: "a", Size: 4}}, Copy{}, filepath.Join(top, "docs"), to, testOptions); !errors.Is(err, context.Canceled) || r.Copied != 0 {
		t.Error(r, err)
	}
}

func TestShadowCopiesOfTheRightVolume(t *testing.T) {
	const volume = `\\?\Volume{11111111-2222-3333-4444-555555555555}\`
	device := `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy`
	text := device + "3|" + volume + "|2027-01-01T08:00:00.1234567Z\r\n" + device + "4|" + strings.Replace(volume, "1111", "9999", 1) + "|2027-01-01T09:00:00Z\r\n" +
		`C:\elsewhere|` + volume + "|2027-01-01T09:00:00Z\r\n" + device + `5\..\x|` + volume + "|2027-01-01T09:00:00Z\r\nan error\r\n"
	copies := readShadows(text, strings.ToUpper(volume), `Users\a`)
	if len(copies) != 1 || copies[0].ID != "shadow:3" || copies[0].base != device+`3\` || copies[0].rel != `Users\a` || copies[0].Time.Hour() != 8 {
		t.Fatalf("%+v", copies)
	}
}

func TestListsOfResticAndBorg(t *testing.T) {
	folder := filepath.Join(tempDir(t), "docs")
	quoted := strings.ReplaceAll(filepath.Dir(folder), `\`, `\\`)
	id := strings.Repeat("ab12", 16)
	copies, others, err := resticCopies([]byte(`[{"time":"2027-01-01T08:00:00.5+07:00","paths":["`+quoted+`"],"hostname":"pc","id":"`+id+`"},
		{"time":"2027-01-02T08:00:00Z","paths":["`+quoted+`x"],"id":"`+id+`"},{"time":"2027-01-02T08:00:00Z","paths":["`+quoted+`"],"id":"--delete"}]`), folder)
	if err != nil || others != 2 || len(copies) != 1 || copies[0].ID != "restic:ab12ab12" || copies[0].name != id {
		t.Fatalf("%+v %d %v", copies, others, err)
	}
	copies, strange, err := borgCopies([]byte(`{"archives":[{"name":"pc-1","start":"2027-01-01T08:00:00.000000"},{"name":"--repo x","start":"2027-01-01T08:00:00.000000"},{"name":"pc-2","time":"2027-01-02T08:00:00.000000"}]}`))
	if err != nil || strange != 1 || len(copies) != 2 || copies[0].ID != "borg:pc-2" || copies[0].Time.Hour() != 8 {
		t.Fatalf("%+v %d %v", copies, strange, err)
	}
	for _, bad := range []string{"", "{", "Fatal: no password"} {
		if _, _, err := resticCopies([]byte(bad), folder); err == nil {
			t.Errorf("restic: %q was accepted", bad)
		}
		if _, _, err := borgCopies([]byte(bad)); err == nil {
			t.Errorf("borg: %q was accepted", bad)
		}
	}
	for _, c := range [][2]string{{"rm", ""}, {"restic", "--password-command=x"}, {"borg", "place::archive"}, {filepath.Join(folder, "restic"), ""}} {
		if _, err := Program(c[0], c[1], folder); err == nil {
			t.Errorf("%q was accepted", c)
		}
	}
}

func TestListAndTarOfAProgram(t *testing.T) {
	p := &program{folder: string(filepath.Separator) + filepath.Join("home", "u", "docs")}
	var got []string
	visit := func(e Entry, r io.Reader) error {
		text := ""
		if r != nil {
			data, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			text = string(data)
		}
		got = append(got, fmt.Sprintf("%s %d %d %s", e.Path, e.Kind, e.Size, text))
		return nil
	}
	lines := `{"time":"2027-01-01T08:00:00Z","paths":["/home/u/docs"],"message_type":"snapshot"}
{"name":"docs","type":"dir","path":"/home/u/docs"}
{"name":"a","type":"file","path":"/home/u/docs/a","size":3,"mtime":"2027-01-01T08:00:00Z"}
{"name":"l","type":"symlink","path":"/home/u/docs/l"}
{"name":"x","type":"file","path":"/home/u/docs2/x","size":3}
{"type":"-","path":"home/u/docs/b","size":4,"mtime":"2027-01-01T08:00:00.000000","source":""}
{"type":"-","mode":"hrw-r--r--","path":"home/u/docs/b2","size":0,"mtime":"2027-01-01T08:00:00.000000","source":"home/u/docs/b"}
`
	if err := p.readLines(strings.NewReader(lines), visit); err != nil || !slices.Equal(got, []string{"a 0 3 ", "l 2 0 ", "b 0 4 ", "b2 2 0 "}) {
		t.Fatalf("%q %v", got, err)
	}
	if p.readLines(strings.NewReader(lines+"{broken"), visit) == nil {
		t.Error("a list that broke off was accepted")
	}

	var data bytes.Buffer
	archive := tar.NewWriter(&data)
	for _, h := range []tar.Header{{Name: "home/u/docs/", Typeflag: tar.TypeDir}, {Name: "home/u/docs/a", Typeflag: tar.TypeReg, Size: 3}, {Name: "/home/u/docs/../../../etc/x", Typeflag: tar.TypeReg, Size: 3},
		{Name: "home/u/docs/l", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}, {Name: "etc/passwd", Typeflag: tar.TypeReg, Size: 3}} {
		if err := archive.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			_, _ = archive.Write([]byte("abc"))
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	got = nil
	if err := p.readTar(bytes.NewReader(data.Bytes()), visit); err != nil || !slices.Equal(got, []string{"a 0 3 abc", "../../../etc/x 0 3 abc", "l 2 0 "}) { // the writer refuses the second one
		t.Fatalf("%q %v", got, err)
	}
	if p.readTar(bytes.NewReader(data.Bytes()[:700]), visit) == nil {
		t.Error("an archive that broke off was accepted")
	}
}

// The test program itself plays the backup program.
func TestHelperProgram(t *testing.T) {
	switch os.Getenv("RESTORE_TEST_PROGRAM") {
	case "fails":
		fmt.Print("half")
		fmt.Fprint(os.Stderr, "wrong\x1b[31m password"+strings.Repeat("x", 1<<20))
		os.Exit(3)
	case "endless":
		for {
			if _, err := os.Stdout.Write(make([]byte, 1<<16)); err != nil {
				os.Exit(1)
			}
		}
	}
}

func TestAProblemOfTheProgramIsShown(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(how string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), self, "-test.run=^TestHelperProgram$")
		cmd.Env = append(os.Environ(), "RESTORE_TEST_PROGRAM="+how)
		return cmd
	}
	_, err = output(run("fails"))
	if err == nil || !strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), "\x1b") || len(err.Error()) > 1000 {
		t.Errorf("%v", err)
	}
	if _, err := output(run("endless")); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("%v", err)
	}
}
