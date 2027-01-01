package ransomware

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/rand"
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

func noise(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func prose(n int) []byte {
	return bytes.Repeat([]byte("The meeting moved to Tuesday. Please bring the report with you.\r\n"), n/65+1)[:n]
}

// docFixture is a folder whose changes reach the watch as Linux reports them,
// or, with compared, only through looking at the folder again as on macOS.
type docFixture struct {
	t        *testing.T
	dir      string
	w        *documentWatch
	found    []docFinding
	compared bool
	run      *core.ProcessRun
	clock    time.Time
	later    []func() // what would run in the background
}

func newDocFixture(t *testing.T, compared bool) *docFixture {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir()) // the module uses the real name, and macOS and Windows give another
	if err != nil {
		t.Fatal(err)
	}
	d := &docFixture{t: t, dir: dir, compared: compared, clock: time.Now(), run: &core.ProcessRun{PID: 4711, Start: 9, Name: "locker", Path: "/tmp/locker"}}
	d.w = newDocumentWatch([]string{d.dir}, nil, 10, func(f docFinding) { d.found = append(d.found, f) })
	d.w.still = 0
	d.w.now = func() time.Time { return d.clock }
	return d
}

func (d *docFixture) path(name string) string { return filepath.Join(d.dir, filepath.FromSlash(name)) }

// old makes a file that is there for days already.
func (d *docFixture) old(name string, data []byte) {
	d.put(name, data)
	day := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(d.path(name), day, day); err != nil {
		d.t.Fatal(err)
	}
}

func (d *docFixture) put(name string, data []byte) {
	d.t.Helper()
	if err := os.MkdirAll(filepath.Dir(d.path(name)), 0o700); err != nil {
		d.t.Fatal(err)
	}
	if err := os.WriteFile(d.path(name), data, 0o600); err != nil {
		d.t.Fatal(err)
	}
}

func (d *docFixture) learn() { d.w.scan(context.Background(), 0, true) }

func (d *docFixture) tell(c docChange) {
	if d.compared {
		return
	}
	c.run = d.run
	d.w.handle(c)
}

func (d *docFixture) write(name string, data []byte) {
	_, err := os.Lstat(d.path(name))
	d.put(name, data)
	d.tell(docChange{path: d.path(name), created: err != nil})
}

func (d *docFixture) remove(name string) {
	if err := os.Remove(d.path(name)); err != nil {
		d.t.Fatal(err)
	}
	d.tell(docChange{path: d.path(name), gone: true})
}

func (d *docFixture) rename(from, to string) {
	if err := os.MkdirAll(filepath.Dir(d.path(to)), 0o700); err != nil {
		d.t.Fatal(err)
	}
	if err := os.Rename(d.path(from), d.path(to)); err != nil {
		d.t.Fatal(err)
	}
	d.tell(docChange{path: d.path(to), old: d.path(from)})
}

// settle lets time pass until everything that waits has been judged.
func (d *docFixture) settle() {
	if d.compared {
		d.w.scan(context.Background(), 0, false)
	}
	d.w.tidy()
	d.clock = d.clock.Add(10 * time.Second)
	d.w.tidy()
}

var officeKinds = []string{".docx", ".pdf", ".txt", ".jpg", ".xlsx"}

func office(t *testing.T, name string) []byte {
	switch filepath.Ext(name) {
	case ".pdf":
		return append([]byte("%PDF-1.7\n"), noise(9000)...)
	case ".txt":
		return prose(3000)
	case ".jpg":
		return append([]byte("\xff\xd8\xff\xe0\x00\x10JFIF"), noise(9000)...)
	case ".png":
		var b bytes.Buffer
		if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 40, 40))); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	f, err := z.Create("word/document.xml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(append(prose(4000), noise(6000)...))
	_ = z.Close()
	return b.Bytes()
}

func (d *docFixture) documents(n int) (names []string) {
	for i := range n {
		name := fmt.Sprintf("letters/%03d%s", i, officeKinds[i%len(officeKinds)])
		d.old(name, office(d.t, name))
		names = append(names, name)
	}
	return names
}

func bothWays(t *testing.T, test func(t *testing.T, d *docFixture)) {
	t.Run("told", func(t *testing.T) { test(t, newDocFixture(t, false)) })
	t.Run("compared", func(t *testing.T) { test(t, newDocFixture(t, true)) })
}

func TestEncryptionOfDocumentsRaisesOneAlert(t *testing.T) {
	attacks := map[string]func(d *docFixture, name string, n int){
		"over the file":     func(d *docFixture, name string, _ int) { d.write(name, noise(9000)) },
		"only a part of it": func(d *docFixture, name string, _ int) { d.write(name, append(noise(4096), prose(8000)...)) },
		"copy and delete":   func(d *docFixture, name string, _ int) { d.write(name+".k7x2q", noise(9000)); d.remove(name) },
		"other ending": func(d *docFixture, name string, _ int) {
			d.write(strings.TrimSuffix(name, filepath.Ext(name))+".k7x2q", noise(9000))
			d.remove(name)
		},
		"openssl": func(d *docFixture, name string, _ int) {
			d.write(name+".enc", append([]byte("Salted__"), noise(9000)...))
			d.remove(name)
		},
		"with the victim's id": func(d *docFixture, name string, _ int) {
			d.write(name+".id[1E857D00-2803].[x@y.z].eking", noise(9000))
			d.remove(name)
		},
		"renamed first": func(d *docFixture, name string, _ int) {
			d.rename(name, name+".k7x2q")
			d.write(name+".k7x2q", noise(9000))
		},
		"renamed afterwards": func(d *docFixture, name string, _ int) { d.write(name, noise(9000)); d.rename(name, name+".k7x2q") },
		"copy, then wiped": func(d *docFixture, name string, _ int) {
			d.write(name+".k7x2q", noise(9000))
			d.write(name, noise(9000))
			d.remove(name)
		},
		"small files": func(d *docFixture, name string, _ int) { d.write(name, noise(300)) },
	}
	for name, attack := range attacks {
		t.Run(name, func(t *testing.T) {
			bothWays(t, func(t *testing.T, d *docFixture) {
				files := d.documents(40)
				d.learn()
				for n, file := range files {
					attack(d, file, n)
				}
				d.settle()
				if len(d.found) != 1 {
					t.Fatalf("one attack gave %d alerts: %+v", len(d.found), d.found)
				}
				f := d.found[0]
				if f.severity != core.SeverityCritical || f.kind != "mass_encryption" || f.folder != d.path("letters") {
					t.Fatalf("alert = %+v", f)
				}
				if named := f.run != nil; named == d.compared {
					t.Fatalf("the program was named: %v", named)
				}
				if !d.compared && f.files > 12 {
					t.Fatalf("the alert came only after %d files", f.files)
				}
				if d.w.status().LostFiles < 39 { // chance can make one look like a known format
					t.Fatalf("status = %+v", d.w.status())
				}
			})
		})
	}
}

func TestRandomNamesAreReported(t *testing.T) {
	bothWays(t, func(t *testing.T, d *docFixture) {
		files := d.documents(60)
		d.learn()
		for n, file := range files {
			d.write(fmt.Sprintf("letters/%x%d.k7x2q", noise(8), n), noise(5000))
			d.remove(file)
		}
		d.settle()
		if len(d.found) == 0 || d.found[len(d.found)-1].severity != core.SeverityHigh {
			t.Fatalf("found = %+v", d.found)
		}
	})
}

func TestKnownToolIsOnlyALook(t *testing.T) {
	d := newDocFixture(t, false)
	files := d.documents(40)
	d.learn()
	for _, file := range files {
		d.write(file+".gpg", append([]byte{0x8c, 0x0d, 0x04, 0x09, 0x03, 0x08}, noise(5000)...))
		d.remove(file)
	}
	d.settle()
	if len(d.found) != 1 || d.found[0].severity != core.SeverityMedium || d.found[0].kind != "encrypted_with_tool" {
		t.Fatalf("found = %+v", d.found)
	}
}

func TestSafeDeletionIsOnlyALook(t *testing.T) {
	d := newDocFixture(t, false)
	files := d.documents(40)
	d.learn()
	for n, file := range files {
		d.write(file, noise(5000))
		d.rename(file, fmt.Sprintf("letters/%08d", n))
		d.remove(fmt.Sprintf("letters/%08d", n))
	}
	d.settle()
	if len(d.found) != 1 || d.found[0].severity != core.SeverityMedium || d.found[0].kind != "files_erased" {
		t.Fatalf("found = %+v", d.found)
	}
}

func TestRenamedButReadableFiles(t *testing.T) {
	bothWays(t, func(t *testing.T, d *docFixture) {
		files := d.documents(40)
		d.learn()
		for _, file := range files {
			d.rename(file, file+".k7x2q")
		}
		d.settle()
		if len(d.found) != 1 || d.found[0].kind != "strange_ending" || d.found[0].severity != core.SeverityHigh {
			t.Fatalf("found = %+v", d.found)
		}
	})
}

func compressed(t *testing.T, data []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	return b.Bytes()
}

func TestOrdinaryBurstsStayQuiet(t *testing.T) {
	bursts := map[string]func(d *docFixture, files []string){
		"one large zip": func(d *docFixture, files []string) { d.write("all.zip", append([]byte("PK\x03\x04"), noise(90000)...)) },
		"gzip each file": func(d *docFixture, files []string) {
			for _, f := range files {
				d.write(f+".gz", compressed(d.t, append(prose(4000), noise(4000)...)))
				d.remove(f)
			}
		},
		"old files packed while a backup writes its pieces": func(d *docFixture, files []string) {
			for _, f := range files {
				d.write(f+".gz", compressed(d.t, prose(4000)))
				d.remove(f)
			}
			for n := range 100 {
				d.write(fmt.Sprintf("pieces/%02x/%x", n%16, noise(32)), noise(20000))
			}
		},
		"git checkout": func(d *docFixture, files []string) {
			for n, f := range files {
				var b bytes.Buffer
				w := zlib.NewWriter(&b)
				_, _ = w.Write(append(prose(600), noise(3000)...))
				_ = w.Close()
				d.write(fmt.Sprintf(".git/objects/%02x/%x", n, noise(19)), b.Bytes())
				if n%3 == 0 {
					d.remove(f)
				} else if filepath.Ext(f) == ".txt" {
					d.write(f, prose(2000+n))
				}
			}
		},
		"photo import": func(d *docFixture, _ []string) {
			for n := range 60 {
				d.write(fmt.Sprintf("photos/IMG_%04d.jpg", n), office(d.t, "a.jpg"))
				d.write(fmt.Sprintf("photos/IMG_%04d.cr3", n), append([]byte("\x00\x00\x00\x18ftypcrx "), noise(9000)...))
			}
		},
		"photos saved again": func(d *docFixture, files []string) {
			for _, f := range files {
				if filepath.Ext(f) == ".jpg" {
					d.write(f, office(d.t, f))
				}
			}
		},
		"package build": func(d *docFixture, files []string) {
			for n := range 60 {
				d.write(fmt.Sprintf("build/m%d.o", n), append([]byte("\x7fELF\x02\x01\x01"), noise(6000)...))
				d.write(fmt.Sprintf("build/cache/%x", noise(20)), noise(5000))
			}
			for n := range 60 {
				d.remove(fmt.Sprintf("build/m%d.o", n))
			}
		},
		"database dump": func(d *docFixture, _ []string) {
			for n := range 30 {
				d.write(fmt.Sprintf("dump/db%d.sql", n), prose(9000))
				d.write(fmt.Sprintf("dump/db%d.sql.gz", n), compressed(d.t, prose(9000)))
				d.remove(fmt.Sprintf("dump/db%d.sql", n))
			}
		},
		"dump that is encrypted for the backup": func(d *docFixture, _ []string) {
			for n := range 30 {
				d.write(fmt.Sprintf("dump/db%d.sql", n), prose(9000))
				d.write(fmt.Sprintf("dump/db%d.sql.enc", n), append([]byte("Salted__"), noise(9000)...))
				d.remove(fmt.Sprintf("dump/db%d.sql", n))
			}
		},
		"encrypted backup next to the files": func(d *docFixture, _ []string) {
			for range 80 {
				name := fmt.Sprintf("%x", noise(32))
				d.write("repo/data/"+name[:2]+"/"+name, noise(9000))
			}
		},
		"encrypted copies of all files": func(d *docFixture, files []string) {
			for _, f := range files {
				d.write("vault/"+f+".enc", noise(9000))
			}
		},
		"container of a disk encryption tool": func(d *docFixture, _ []string) { d.write("safe.hc", noise(300000)) },
		"video export": func(d *docFixture, _ []string) {
			for n := range 30 {
				d.write(fmt.Sprintf("film/part%d.tmp", n), noise(9000))
			}
			d.write("film/film.mp4", append([]byte("\x00\x00\x00\x20ftypisom"), noise(90000)...))
			for n := range 30 {
				d.remove(fmt.Sprintf("film/part%d.tmp", n))
			}
		},
		"office saves": func(d *docFixture, files []string) {
			for n, f := range files {
				tmp := fmt.Sprintf("letters/~WRD%04d.tmp", n)
				d.write(tmp, office(d.t, f))
				d.rename(tmp, f)
			}
		},
		"clean up of a folder": func(d *docFixture, files []string) {
			for _, f := range files {
				d.remove(f)
			}
		},
		"music and notes in another form": func(d *docFixture, files []string) {
			for n, f := range files {
				if filepath.Ext(f) == ".txt" {
					d.write(strings.TrimSuffix(f, ".txt")+".pdf.new", office(d.t, "a.pdf"))
					d.remove(f)
				}
				d.write(fmt.Sprintf("music/%d.flac", n), append([]byte("fLaC"), noise(5000)...))
			}
		},
		"files moved to the archive": func(d *docFixture, files []string) {
			for _, f := range files {
				d.rename(f, "archive/"+f)
			}
		},
		"a few files encrypted by hand": func(d *docFixture, files []string) {
			for _, f := range files[:4] {
				d.write(f+".enc", append([]byte("Salted__"), noise(5000)...))
				d.remove(f)
			}
		},
	}
	for name, burst := range bursts {
		t.Run(name, func(t *testing.T) {
			bothWays(t, func(t *testing.T, d *docFixture) {
				files := d.documents(60)
				d.learn()
				burst(d, files)
				d.settle()
				if len(d.found) != 0 {
					t.Fatalf("alerts = %+v", d.found)
				}
			})
		})
	}
}

func TestTwoProgramsAreNotMixed(t *testing.T) {
	d := newDocFixture(t, false)
	files := d.documents(18)
	d.learn()
	for n, f := range files {
		d.run = &core.ProcessRun{PID: uint32(1000 + n), Start: uint64(n + 1), Name: "tool", Parent: 1}
		d.write(f, noise(5000))
	}
	d.settle()
	if len(d.found) != 0 {
		t.Fatalf("18 files by 18 programs: %+v", d.found)
	}
	more := newDocFixture(t, false)
	for n, f := range func() []string { l := more.documents(25); more.learn(); return l }() {
		more.run = &core.ProcessRun{PID: uint32(1000 + n), Start: uint64(n + 1), Name: "tool", Parent: 1}
		more.write(f, noise(5000))
	}
	if len(more.found) != 1 || more.found[0].run != nil || !strings.Contains(more.found[0].text, "several short runs, mostly tool") {
		t.Fatalf("found = %+v", more.found)
	}
}

func TestDocumentWatchKeepsItsLimits(t *testing.T) {
	d := newDocFixture(t, false)
	d.documents(5)
	d.learn()
	d.w.mu.Lock()
	for n := uint64(0); len(d.w.files) < maxKnownFiles; n++ {
		d.w.files[n] = docFile{kind: contentText}
	}
	d.w.mu.Unlock()
	d.write("one-more.txt", prose(500))
	if s := d.w.status(); s.OverLimit != 1 || s.Files != maxKnownFiles {
		t.Fatalf("status = %+v", s)
	}
	for range maxPending + 50 {
		d.w.offer(docChange{path: d.path("x")})
	}
	if s := d.w.status(); s.Gaps != 50 {
		t.Fatalf("%d lost changes were counted, want 50", s.Gaps)
	}
	select {
	case <-d.w.again:
	default:
		t.Fatal("lost changes must lead to a new look at the folders")
	}
}

func TestAFolderThatIsAwayIsNotAnAttack(t *testing.T) {
	d := newDocFixture(t, true)
	d.documents(40)
	d.learn()
	moved := d.dir + "-away"
	if err := os.Rename(d.dir, moved); err != nil {
		t.Skip(err)
	}
	d.settle()
	if s := d.w.status(); len(d.found) != 0 || s.Folders[0].State != "unavailable" {
		t.Fatalf("found %+v, status %+v", d.found, s)
	}
	if err := os.Rename(moved, d.dir); err != nil {
		t.Fatal(err)
	}
	d.settle()
	if s := d.w.status(); len(d.found) != 0 || s.Folders[0].State != "compared" || s.Files != 40 {
		t.Fatalf("found %+v, status %+v", d.found, s)
	}
}

func TestDocumentSettings(t *testing.T) {
	dir := t.TempDir()
	inner := filepath.Join(dir, "inner")
	if err := os.Mkdir(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	disk := filepath.VolumeName(dir) + string(filepath.Separator)
	for name, settings := range map[string]map[string]any{
		"relative":     {"watch_documents": []any{"docs"}},
		"missing":      {"watch_documents": []any{filepath.Join(dir, "no")}},
		"not text":     {"watch_documents": []any{3}},
		"not a list":   {"watch_documents": dir},
		"a whole disk": {"watch_documents": []any{disk}},
		"only skip":    {"watch_documents_skip": []any{dir}},
		"skip is bad":  {"watch_documents": []any{dir}, "watch_documents_skip": []any{"x"}},
	} {
		if roots, _, err := documentSettings(settings); err == nil {
			t.Errorf("%s: accepted as %v", name, roots)
		}
	}
	roots, _, err := documentSettings(map[string]any{"watch_documents": []any{inner, dir, dir}})
	if err != nil || len(roots) != 1 {
		t.Fatalf("nested folders = %v, %v", roots, err)
	}
	if _, err := switchSetting(map[string]any{"stop_program": "yes"}, "stop_program"); err == nil {
		t.Error("stop_program accepted text")
	}
}

func TestChanceIsNotTakenForAFormat(t *testing.T) {
	wrong := 0
	for range 20_000 {
		if k := formatOf(noise(4096)); k != contentRandom {
			wrong++
		}
	}
	if wrong > 10 {
		t.Fatalf("%d of 20000 random blocks look like a known format", wrong)
	}
	mp3 := make([]byte, 4096) // 128 kbit/s, 44.1 kHz: a block every 417 bytes
	copy(mp3, "\xff\xfb\x90\x00")
	copy(mp3[417:], "\xff\xfb\x90\x00")
	old := make([]byte, 4096) // 64 kbit/s, 22.05 kHz
	copy(old, "\xff\xf3\x80\x00")
	copy(old[208:], "\xff\xf3\x80\x00")
	for name, b := range map[string][]byte{"mp3": mp3, "mp3 with half the speed": old} {
		if formatOf(b) != contentKnown {
			t.Errorf("%s is not known", name)
		}
	}
}
