package ransomware

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// TestScrambleHelper is no test. It is the program that the tests below start,
// and it only changes the folder that the test made.
func TestScrambleHelper(t *testing.T) {
	dir := os.Getenv("ONESEC_TEST_SCRAMBLE")
	if dir == "" {
		t.Skip("only runs as a helper")
	}
	files, err := filepath.Glob(filepath.Join(dir, "letters", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		f, err := os.OpenFile(file, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		for range 4 {
			_, _ = f.Write(noise(4096))
			time.Sleep(3 * time.Millisecond)
		}
		_ = f.Close()
		_ = os.Rename(file, file+".k7x2q")
	}
}

// Windows names the program only when the engine catches it with files open. That
// can fail on a busy computer, so it has three attempts. No alert, a second
// alert or a wrong name fails at once.
func TestTheSystemTellsAboutRealChanges(t *testing.T) {
	for n := range 3 {
		if realChanges(t) {
			return
		}
		t.Logf("attempt %d did not name the program", n+1)
	}
	t.Fatal("the program was not named in three attacks")
}

func realChanges(t *testing.T) (named bool) {
	d := newDocFixture(t, false)
	d.documents(200)
	found := make(chan docFinding, 10)
	d.w = newDocumentWatch([]string{d.dir}, nil, 10, func(f docFinding) { found <- f })
	ctx, stop := context.WithCancel(context.Background())
	defer func() { stop(); time.Sleep(400 * time.Millisecond) }()
	d.w.start(ctx)
	for end := time.Now().Add(20 * time.Second); d.w.status().Files < 200 || d.w.status().Folders[0].State == "learning"; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the folder was not learned: %+v", d.w.status())
		}
	}
	time.Sleep(2500 * time.Millisecond) // Windows needs one look at the programs before
	state := d.w.status().Folders[0]
	t.Logf("folder: %+v", state)
	if runtime.GOOS == "windows" && state.State != "live" {
		t.Fatalf("Windows reports changes, but the folder is %+v", state)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestScrambleHelper$")
	cmd.Env = append(os.Environ(), "ONESEC_TEST_SCRAMBLE="+d.dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	select {
	case f := <-found:
		t.Logf("after %s: %s", time.Since(began).Round(time.Millisecond), f.text)
		if f.severity != core.SeverityCritical || f.kind != "mass_encryption" {
			t.Fatalf("alert = %+v", f)
		}
		named = f.run != nil || state.Names == "no"
		if f.run == nil && state.Names == "usually" && !strings.Contains(f.text, notCaught) {
			t.Fatalf("the alert does not say why the name is missing: %s", f.text)
		}
		if f.run != nil && int(f.run.PID) != cmd.Process.Pid || !named && state.Names == "always" {
			t.Fatalf("program = %+v, want process %d", f.run, cmd.Process.Pid)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("no alert: %+v", d.w.status())
	}
	time.Sleep(3 * time.Second)
	if len(found) != 0 {
		t.Fatalf("a second alert: %+v", <-found)
	}
	return named
}

// folderEventBytes builds what Linux writes for one change.
func folderEventBytes(mask uint64, pid int32, places map[byte]string) []byte {
	order := binary.NativeEndian
	var info []byte
	for _, kind := range []byte{placeName, placeOld, placeNew} {
		name, ok := places[kind]
		if !ok {
			continue
		}
		body := append([]byte("DISKDISK"), 8, 0, 0, 0, 1, 0, 0, 0)
		order.PutUint32(body[8:], 8)
		order.PutUint32(body[12:], 1)
		body = append(body, "FOLDERID"...)
		body = append(append(body, name...), 0)
		for (len(body)+folderInfoHead)%4 != 0 {
			body = append(body, 0)
		}
		head := []byte{kind, 0, 0, 0}
		order.PutUint16(head[2:], uint16(len(body)+folderInfoHead))
		info = append(append(info, head...), body...)
	}
	b := make([]byte, folderRecord)
	order.PutUint32(b, uint32(folderRecord+len(info)))
	b[4] = 3
	order.PutUint16(b[6:], folderRecord)
	order.PutUint64(b[8:], mask)
	order.PutUint32(b[20:], uint32(pid))
	return append(b, info...)
}

func TestLinuxFolderEventsAreRead(t *testing.T) {
	first := folderEventBytes(8, 77, map[byte]string{placeName: "report.docx"})
	second := folderEventBytes(0x10000000, 78, map[byte]string{placeOld: "a.txt", placeNew: "a.txt.locked"})
	events, whole := parseFolderEvents(append(append([]byte{}, first...), second...))
	if !whole || len(events) != 2 {
		t.Fatalf("events = %+v, whole = %v", events, whole)
	}
	where := handleKey([]byte("DISKDISK"), 1, []byte("FOLDERID"))
	if e := events[0]; e.pid != 77 || e.mask != 8 || e.where != (folderPlace{where, "report.docx"}) {
		t.Fatalf("first = %+v", e)
	}
	if e := events[1]; e.pid != 78 || e.before.name != "a.txt" || e.where.name != "a.txt.locked" {
		t.Fatalf("second = %+v", e)
	}
	for n := 1; n < len(first); n++ { // cut off, or with a wrong length
		if _, whole := parseFolderEvents(first[:n]); whole {
			t.Fatalf("%d of %d bytes were accepted", n, len(first))
		}
	}
	for n := range first {
		broken := append([]byte{}, first...)
		broken[n] = 0xff
		parseFolderEvents(broken) // must not panic
	}
}
