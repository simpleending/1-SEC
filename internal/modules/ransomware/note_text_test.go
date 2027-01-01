package ransomware

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/rs/zerolog"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/racetest"
)

const testNote = "This is a test. All your files have been encrypted. To decrypt them, pay 1 bitcoin. Your number is 4F77A."

func wide(text string) string {
	out := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(text)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return string(out)
}

// The texts are invented for this test. Each has the parts of a real form.
func TestNotesInManyFoldersRaiseOneAlert(t *testing.T) {
	for name, file := range map[string]func(folder int) (name, text string){
		"plain": func(int) (string, string) { return "readme.txt", testNote },
		"web page with tags inside": func(int) (string, string) {
			return "info.html", "<html><style>p{color:red}</style><h1>Your <b>files</b> are <u>encrypted</u>!</h1><p>Install Tor&nbsp;Browser to talk to us.</p><p>Do not rename the files.</p></html>"
		},
		"stolen data": func(int) (string, string) {
			return "note.txt", "We have downloaded all data of your company network. If you do not answer with qTox, it will be published."
		},
		"price of a key": func(int) (string, string) {
			return "_open_.txt", "Don't worry, you can return all your files! They are encrypted. The price of private key and decrypt software is $980."
		},
		"free proof": func(int) (string, string) {
			return "restore.hta", "Your documents and databases were locked. We can decrypt two files for free as a guarantee. Third-party software will not help."
		},
		"two bytes per letter":     func(int) (string, string) { return "readme.txt", wide(testNote) },
		"no ending":                func(int) (string, string) { return "HOW TO RESTORE", testNote },
		"another name each time":   func(n int) (string, string) { return fmt.Sprintf("r%d.txt", n), testNote },
		"another number each time": func(n int) (string, string) { return "x.txt", testNote + fmt.Sprintf(" Key %d-AB%d.", n, n*77) },
		"another text, telling name": func(n int) (string, string) {
			return "how_to_decrypt.txt", testNote + strings.Repeat(" please", n)
		},
	} {
		t.Run(name, func(t *testing.T) {
			bothWays(t, func(t *testing.T, d *docFixture) {
				d.learn()
				for n := range 4 {
					file, text := file(n)
					d.write(fmt.Sprintf("dir%d/%s", n, file), []byte(text))
				}
				d.settle()
				if len(d.found) != 0 {
					t.Fatalf("too early: %+v", d.found)
				}
				for n := 4; n < 40; n++ {
					file, text := file(n)
					d.write(fmt.Sprintf("dir%d/%s", n, file), []byte(text))
				}
				d.settle()
				if len(d.found) != 1 || d.found[0].kind != "ransom_note" || d.found[0].severity != core.SeverityHigh || d.found[0].files != noteFolderNeed {
					t.Fatalf("%+v", d.found)
				}
				if s := d.w.status(); s.Notes != 40 || s.Alerts != 1 {
					t.Fatalf("%+v", s)
				}
			})
		})
	}
}

func TestNotesBesideEncryptionAreCritical(t *testing.T) {
	d := newDocFixture(t, false)
	names := d.documents(6)
	d.learn()
	for _, name := range names { // fewer than an alert about the files needs
		d.write(name, noise(4000))
	}
	d.write("letters/readme.txt", []byte(testNote))
	d.write("pictures/readme.txt", []byte(testNote))
	if len(d.found) != 1 || d.found[0].severity != core.SeverityCritical || d.found[0].run == nil || d.found[0].run.Name != "locker" {
		t.Fatalf("%+v", d.found)
	}
}

func TestOrdinaryTextsInManyFoldersStayQuiet(t *testing.T) {
	for name, file := range map[string]func(folder int) (name, text string){
		"readme of a package": func(int) (string, string) {
			return "README.md", "# left-pad\nPads a text. Run npm install. All files are covered by the licence."
		},
		"licence": func(int) (string, string) {
			return "LICENSE", "Permission is granted, free of charge, to any person to deal in the Software. You must not remove this notice from all copies."
		},
		"build output": func(n int) (string, string) {
			return "index.html", fmt.Sprintf("<html><title>Page %d</title><p>Welcome to our shop. All data is protected.</p></html>", n)
		},
		"encryption tool": func(int) (string, string) {
			return "README.txt", "Your files are encrypted on this computer before upload. Keep the recovery key. Without it nobody can decrypt your files, and the data will be lost. Do not delete the key file."
		},
		"privacy policy": func(int) (string, string) {
			return "privacy.html", "<p>Your data is encrypted in transit. We process payment data to fulfil your order. To recover your account, contact us.</p>"
		},
		"bitcoin wallet manual": func(int) (string, string) {
			return "readme.txt", "This wallet holds bitcoin. Your wallet file is encrypted with your password. Write the words down."
		},
		"backup instructions": func(int) (string, string) {
			return "RESTORE.txt", "To restore your files, open the backup program and choose a day. Do not rename the folders."
		},
		"decrypt instructions": func(int) (string, string) {
			return "how_to_decrypt.txt", "These reports are encrypted with gpg. Run gpg --decrypt report.gpg and type the password from the meeting."
		},
		"security news in each page": func(n int) (string, string) {
			return "index.html", fmt.Sprintf("<title>Story %s</title><p>%s</p><aside>News: your files are encrypted by ransomware? Do not pay the ransom.</aside>", strings.Repeat("a", n+1), strings.Repeat("word ", n))
		},
		"invoice": func(int) (string, string) {
			return "invoice.txt", "Please pay within 14 days. All documents were sent to your company by post. The price of the service is 980 euros."
		},
		"incident plan": func(int) (string, string) {
			return "plan.md", "If a computer is infected, unplug it and call the help desk. Do not turn off the computer."
		},
		"terms of a VPN": func(int) (string, string) {
			return "terms.txt", "All your network data is encrypted. You can pay with a card or with bitcoin."
		},
		"Tor guide": func(int) (string, string) {
			return "guide.txt", "Tor Browser hides where you are. Your network traffic is encrypted three times."
		},
		"empty":        func(int) (string, string) { return "readme.txt", "" },
		"program text": func(int) (string, string) { return "main.go", testNote },
		"large page":   func(int) (string, string) { return "all.html", testNote + strings.Repeat(" ", maxNoteFile) },
	} {
		t.Run(name, func(t *testing.T) {
			d := newDocFixture(t, false)
			d.learn()
			for n := range 12 {
				file, text := file(n)
				d.write(fmt.Sprintf("dir%d/%s", n, file), []byte(text))
			}
			d.settle()
			if len(d.found) != 0 {
				t.Fatalf("%+v", d.found)
			}
		})
	}
	t.Run("one note saved often", func(t *testing.T) {
		d := newDocFixture(t, false)
		d.learn()
		for n := range 30 {
			d.write("course/readme.txt", []byte(testNote+strings.Repeat("!", n)))
		}
		if len(d.found) != 0 {
			t.Fatalf("%+v", d.found)
		}
	})
	t.Run("old notes", func(t *testing.T) { // the engine starts long after the attack, or a folder comes into view
		d := newDocFixture(t, false)
		for n := range 12 {
			d.old(fmt.Sprintf("dir%d/readme.txt", n), []byte(testNote))
		}
		d.learn()
		for n := range 12 {
			_ = os.Chtimes(d.path(fmt.Sprintf("dir%d/readme.txt", n)), time.Now(), time.Now())
			d.tell(docChange{path: d.path(fmt.Sprintf("dir%d/readme.txt", n))})
		}
		if len(d.found) != 0 {
			t.Fatalf("%+v", d.found)
		}
	})
	t.Run("one each hour", func(t *testing.T) {
		d := newDocFixture(t, false)
		d.learn()
		for n := range 12 {
			d.write(fmt.Sprintf("dir%d/readme.txt", n), []byte(testNote))
			d.clock = d.clock.Add(time.Hour)
		}
		if len(d.found) != 0 {
			t.Fatalf("%+v", d.found)
		}
	})
}

// A single copy now and then must not keep the alert about another note away.
func TestOneNoteDoesNotHideAnother(t *testing.T) {
	d := newDocFixture(t, false)
	d.learn()
	for n := range 6 {
		d.write(fmt.Sprintf("dir%d/course.txt", n), []byte(testNote))
	}
	d.clock = d.clock.Add(burstQuiet - time.Minute)
	d.write("dir7/course.txt", []byte(testNote))
	other := strings.Replace(testNote, "This is a test.", "Hello.", 1)
	for n := range 6 {
		d.write(fmt.Sprintf("other%d/help.txt", n), []byte(other))
	}
	d.settle()
	if len(d.found) != 2 || !strings.Contains(d.found[1].text, "help.txt") || len(d.found[1].names) != 1 || d.found[1].names[0] != "help.txt" {
		t.Fatalf("%+v", d.found)
	}
}

// A page made to be slow must not hold up the watch.
func TestOpenTagsAreReadOnce(t *testing.T) {
	for _, tag := range []string{"<style>", "<script>", "<", "<style></style>"} {
		start := time.Now()
		plainNote([]byte(strings.Repeat(tag, maxNoteRead/len(tag))))
		if took := time.Since(start); took > 2*time.Second*racetest.Slow {
			t.Errorf("%s: %v", tag, took)
		}
	}
}

func TestNoteMemoryIsBounded(t *testing.T) {
	d := newDocFixture(t, false)
	d.learn()
	for n := range 3 * maxNoteTexts {
		d.w.noteFound(d.w.roots[0], docChange{path: d.path(fmt.Sprintf("%d/x.txt", n))}, fmt.Sprintf("text %s", strings.Repeat("a", n)))
	}
	if len(d.w.notes) != maxNoteTexts {
		t.Fatalf("%d texts", len(d.w.notes))
	}
}

// The whole way, with the real watch of this system.
func TestNotesReachTheAlerts(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{
		"watch_documents": []any{dir}, "canary_state_file": filepath.Join(t.TempDir(), "s.json")}}
	i, p := New(), core.NewAlertPipeline(zerolog.Nop(), 100)
	if err := i.Start(t.Context(), nil, p, cfg); err != nil {
		t.Fatal(err)
	}
	defer i.Stop()
	for until := time.Now().Add(10 * time.Second); i.DocumentStatus().Folders[0].State == "learning" && time.Now().Before(until); {
		time.Sleep(20 * time.Millisecond)
	}
	for n := range 8 {
		folder := filepath.Join(dir, fmt.Sprint(n))
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, "_readme.txt"), []byte(testNote), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for until := time.Now().Add(20 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
		for _, a := range p.GetAlerts(core.SeverityInfo, 10) {
			if a.Type == "ransom_note" {
				if a.Severity != core.SeverityHigh || a.Metadata["files"] != noteFolderNeed {
					t.Fatalf("%+v", a)
				}
				return
			}
		}
	}
	t.Fatalf("no alert: %+v", i.DocumentStatus())
}

func TestNoteTextIsPlain(t *testing.T) {
	for in, want := range map[string]string{"A <b>B</b>\r\n\tc": "a b c", "x\x00y": "", "don\u2019t": "don't", wide("Ab c"): "ab c", "<script>your files</script>ok": "ok", "\xff\xfe": ""} {
		if got := plainNote([]byte(in)); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
