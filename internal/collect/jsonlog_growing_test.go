package collect

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func callNames(from, to int) (names []string) {
	for i := from; i < to; i++ {
		names = append(names, fmt.Sprint("Call", i))
	}
	return names
}

func asLines(names []string) (text string) {
	for _, name := range names {
		text += trailRecord(name) + "\r\n"
	}
	return text
}

func asList(names []string) string {
	var records []string
	for _, name := range names {
		records = append(records, trailRecord(name))
	}
	return `{"records":[` + strings.Join(records, ",\n") + `]}`
}

// Azure adds to PT1H.json for an hour. Other tools write a list again with more in it.
func TestGrowingFilesAreReadOnce(t *testing.T) {
	for form, make := range map[string]func([]string) []byte{
		"lines":  func(names []string) []byte { return []byte(asLines(names)) },
		"list":   func(names []string) []byte { return []byte(asList(names)) },
		"packed": func(names []string) []byte { return zipped(t, asLines(names)) },
	} {
		t.Run(form, func(t *testing.T) {
			folder := t.TempDir()
			path := filepath.Join(folder, "h=01", "PT1H.json")
			r := &reading{}
			write(t, filepath.Join(folder, "h=00", "PT1H.json"), make([]string{"Old"}))
			r.start(t, filepath.Join(folder, "*", "PT1H.json"), false)
			for _, n := range []int{1, 2, 5, 9} {
				write(t, path, nil) // a tool empties the file before it writes again
				time.Sleep(60 * time.Millisecond)
				write(t, path, make(callNames(0, n)))
				eventually(t, fmt.Sprint(n, " records"), func() bool { return len(r.names()) >= n })
			}
			// The same file again, as a tool does that copies all files once more.
			later := time.Now().Add(time.Hour)
			if err := os.Chtimes(path, later, later); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
			if got := r.names(); !slices.Equal(got, callNames(0, 9)) {
				t.Errorf("read %v", got)
			}
			// Other contents under the same name are new, longer or shorter.
			write(t, path, make(callNames(20, 32)))
			eventually(t, "a longer file", func() bool { return len(r.names()) >= 21 })
			write(t, path, make(callNames(40, 42)))
			eventually(t, "a shorter file", func() bool { return len(r.names()) >= 23 })
			changed := callNames(40, 44)
			changed[0] = "Changed"
			write(t, path, make(changed))
			eventually(t, "a changed beginning", func() bool { return len(r.names()) >= 27 })
			time.Sleep(200 * time.Millisecond)
			if got, want := r.names(), slices.Concat(callNames(0, 9), callNames(20, 32), callNames(40, 42), changed); !slices.Equal(got, want) {
				t.Errorf("read %v", got)
			}
			if records, files := r.left(); records+files != 0 {
				t.Errorf("left out %d records, %d files", records, files)
			}
			r.files.mu.Lock()
			defer r.files.mu.Unlock()
			if r.files.summary.Lines != 27 {
				t.Errorf("counted %d records", r.files.summary.Lines)
			}
		})
	}
}

// 1-SEC starts in the middle of the hour: the file is known, its end is not.
func TestFileThatWasHereAndGrows(t *testing.T) {
	for form, make := range map[string]func([]string) []byte{
		"lines":  func(names []string) []byte { return []byte(asLines(names)) },
		"list":   func(names []string) []byte { return []byte(asList(names)) },
		"packed": func(names []string) []byte { return zipped(t, asLines(names)) },
	} {
		path := filepath.Join(t.TempDir(), "PT1H.json")
		write(t, path, make(callNames(0, 3)))
		r := &reading{}
		r.start(t, path, false)
		time.Sleep(100 * time.Millisecond)
		if got := r.names(); len(got) != 0 {
			t.Errorf("%s: read %v at the start", form, got)
		}
		write(t, path, make(callNames(0, 5)))
		eventually(t, form+": new records", func() bool { return len(r.names()) >= 2 })
		time.Sleep(100 * time.Millisecond)
		if got := r.names(); !slices.Equal(got, callNames(3, 5)) {
			t.Errorf("%s: read %v", form, got)
		}
	}
}

// A file is sometimes seen while its last record is half written.
func TestHalfARecordIsReadWhenItIsWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "PT1H.json")
	whole := asLines(callNames(0, 3))
	write(t, path, []byte(whole[:len(whole)-40]))
	r := &reading{}
	r.start(t, path, true)
	eventually(t, "the whole records", func() bool { return len(r.names()) == 2 })
	write(t, path, []byte(whole))
	eventually(t, "the last one", func() bool { return len(r.names()) >= 3 })
	time.Sleep(100 * time.Millisecond)
	if got := r.names(); !slices.Equal(got, callNames(0, 3)) {
		t.Errorf("read %v", got)
	}
}

// A tool empties a file and writes it again while 1-SEC reads it. Nothing in it
// is new, so nothing may be sent.
func TestFileThatIsWrittenWhileItIsRead(t *testing.T) {
	names := callNames(0, 300)
	for form, data := range map[string][]byte{"lines": []byte(asLines(names)), "packed": zipped(t, asLines(names))} {
		path := filepath.Join(t.TempDir(), "PT1H.json")
		write(t, path, data)
		c, sent := NewJSONLogCollector(path, "trail"), 0
		send := func(*core.SecurityEvent) bool { sent++; return true }
		var mark atomic.Pointer[fileMark] // the file when it was last finished
		finished := func() error {
			info, err := os.Stat(path)
			if err == nil {
				mark.Store(&fileMark{info.Size(), info.ModTime()})
			}
			return err
		}
		if err := finished(); err != nil {
			t.Fatal(err)
		}
		look := func(place filePlace) filePlace {
			return c.readWholeFile(t.Context(), path, place, *mark.Load(), nil, send, zerolog.Nop())
		}
		place := look(filePlace{})
		if sent != len(names) || place.records != len(names) {
			t.Fatalf("%s: %d records sent, %d read", form, sent, place.records)
		}
		written := make(chan error, 1)
		go func() {
			var err error
			for until := time.Now().Add(1500 * time.Millisecond); err == nil && time.Now().Before(until); {
				time.Sleep(20 * time.Millisecond) // so that the time of the file changes
				err = errors.Join(os.WriteFile(path, data, 0o600), finished())
			}
			written <- err
		}()
		looks := 0
		for busy := true; busy; looks++ {
			select {
			case err := <-written:
				if busy = false; err != nil {
					t.Fatal(err)
				}
			default:
				if now := look(place); now != place {
					t.Fatalf("%s: after %d looks the place is %d, not %d, and %d records were sent", form, looks, now.records, place.records, sent)
				}
			}
		}
		if look(place); sent != len(names) {
			t.Errorf("%s: %d records sent of %d in %d looks", form, sent, len(names), looks)
		}
	}
}

// What is left out counts once, and the limit holds for what is new.
func TestGrowingFilesCountWhatTheyLeaveOut(t *testing.T) {
	path := filepath.Join(t.TempDir(), "PT1H.json")
	long := `{"eventName":"` + strings.Repeat("x", maxListRecordBytes) + `"}` + "\n"
	r := &reading{}
	write(t, path, []byte(asLines(callNames(0, 1))+long+asLines(callNames(1, 2))))
	r.start(t, path, true)
	eventually(t, "two records", func() bool { return len(r.names()) == 2 })
	write(t, path, []byte(asLines(callNames(0, 1))+long+asLines(callNames(1, 3))))
	eventually(t, "one more", func() bool { return len(r.names()) >= 3 })
	time.Sleep(100 * time.Millisecond)
	if records, files := r.left(); !slices.Equal(r.names(), callNames(0, 3)) || records != 1 || files != 0 {
		t.Errorf("read %v, left out %d records, %d files", r.names(), records, files)
	}
}

// Ten wrong passwords in a growing file are ten, not fifty.
func TestGrowingFilesDoNotInflateCounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "PT1H.json")
	failed := func(n int) (text string) {
		for i := range n {
			text += fmt.Sprintf(`{"time":"2027-01-01T00:00:%02dZ","resourceId":"/tenants/t/providers/Microsoft.aadiam","operationName":"Sign-in activity","category":"SignInLogs","properties":{"userPrincipalName":"ana@example.com","ipAddress":"198.51.100.20","status":{"errorCode":50126}}}`, i) + "\n"
		}
		return text
	}
	r := &reading{}
	write(t, path, []byte(failed(1)))
	r.start(t, path, true)
	for n := 1; n <= 4; n++ {
		write(t, path, []byte(failed(n)))
		eventually(t, "sign-ins", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return len(r.events) >= n })
	}
	time.Sleep(100 * time.Millisecond)
	r.mu.Lock()
	events := append([]*core.SecurityEvent(nil), r.events...)
	r.mu.Unlock()
	if len(events) != 4 {
		t.Errorf("%d sign-ins from 4 records", len(events))
	}
	for _, a := range alertsOf(t, events) {
		if a.Module == "auth_fortress" && a.Severity >= core.SeverityMedium {
			t.Errorf("4 wrong passwords: %s %s", a.Severity, a.Type)
		}
	}
}
