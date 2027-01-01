package collect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

type mailBox struct {
	t   *testing.T
	dir string
	n   int
}

func newMailBox(t *testing.T) *mailBox {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "box")
	for _, sub := range []string{"new", "cur", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return &mailBox{t: t, dir: dir}
}

// deliver writes a message as a mail server does.
func (b *mailBox) deliver(subject string, age time.Duration) string {
	b.t.Helper()
	b.n++
	name := fmt.Sprintf("%d.M%dP1.host", time.Now().Unix(), b.n)
	tmp := filepath.Join(b.dir, "tmp", name)
	if err := os.WriteFile(tmp, []byte("From: a@b.example\nSubject: "+subject+"\n\nsecret words\n"), 0o600); err != nil {
		b.t.Fatal(err)
	}
	at := time.Now().Add(-age)
	if err := os.Chtimes(tmp, at, at); err != nil {
		b.t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(b.dir, "new", name)); err != nil {
		b.t.Fatal(err)
	}
	return name
}

// session starts a collector without its loop, and returns what each look finds.
func session(t *testing.T, dir, state string) (look func() []string, c *MailCollector) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // the loop of Start ends at once
	c = NewMailCollector(dir, "")
	c.useCheckpointDir(state)
	if err := c.Start(ctx, nil, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	<-c.done
	return func() (got []string) {
		err := c.read(t.Context(), nil, func(e *core.SecurityEvent) bool {
			got = append(got, e.Details["subject"].(string))
			return true
		}, zerolog.Nop())
		if err != nil {
			t.Error(err)
		}
		slices.Sort(got)
		return got
	}, c
}

func expect(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %v, want %v", what, got, want)
	}
}

func TestMailFolder(t *testing.T) {
	box, state := newMailBox(t), filepath.Join(t.TempDir(), "state")
	box.deliver("old", 24*time.Hour)
	box.deliver("just before", time.Minute)
	look, _ := session(t, box.dir, state)
	expect(t, "before the start", look())
	first := box.deliver("one", 0)
	expect(t, "a new message", look(), "one")
	expect(t, "again", look())
	flag := ":2,S"
	if runtime.GOOS == "windows" {
		flag = ";2,S"
	}
	if err := os.Rename(filepath.Join(box.dir, "new", first), filepath.Join(box.dir, "cur", first+flag)); err != nil {
		t.Fatal(err)
	}
	expect(t, "the person read it", look())
	box.deliver("written earlier, moved now", 30*time.Second)
	expect(t, "slow delivery", look(), "written earlier, moved now")

	// The engine is off while mail arrives.
	box.deliver("two", 0)
	box.deliver("three", 5*time.Second)
	look, _ = session(t, box.dir, state)
	expect(t, "after a restart", look(), "three", "two")
	look, _ = session(t, box.dir, state)
	expect(t, "after another restart", look())

	// Without a folder for the place, only new mail counts.
	box.deliver("four", 0)
	look, _ = session(t, box.dir, "")
	expect(t, "no place", look())

	files, _ := filepath.Glob(filepath.Join(state, "*"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	saved, _ := os.ReadFile(files[0])
	if strings.Contains(string(saved), "host") || strings.Contains(string(saved), "secret") {
		t.Errorf("the saved place names messages: %s", saved)
	}
	if err := os.WriteFile(files[0], []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := NewMailCollector(box.dir, "")
	c.useCheckpointDir(state)
	if err := c.Start(t.Context(), nil, zerolog.Nop()); err == nil {
		t.Error("a broken place was accepted")
	}
}

func TestMailPlainFolder(t *testing.T) {
	dir := t.TempDir()
	look, _ := session(t, dir, "")
	put := func(name, text string, age time.Duration) {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	put("a.eml", "From: a@b.example\nSubject: a\n\nx", time.Minute)
	put("writing.eml", "From: a@b.example\nSub", 0)
	put("b.txt", "From: a@b.example\nSubject: b\n\nx", time.Minute)
	put("none.eml", "no mail", time.Minute)
	expect(t, "plain folder", look(), "a")
	put("writing.eml", "From: a@b.example\nSubject: done\n\nx", 3*time.Second)
	expect(t, "a finished file", look(), "done")

	c := NewMailCollector(filepath.Join(dir, "a.eml"), "")
	if err := c.Start(t.Context(), nil, zerolog.Nop()); err == nil || !strings.Contains(err.Error(), "1sec check mail") {
		t.Errorf("a file was followed: %v", err)
	}
}

// A message counts as read only after the engine took it.
func TestMailIsNotLost(t *testing.T) {
	box := newMailBox(t)
	look, c := session(t, box.dir, t.TempDir())
	box.deliver("one", 0)
	if err := c.read(t.Context(), nil, func(*core.SecurityEvent) bool { return false }, zerolog.Nop()); err == nil {
		t.Error("the failure was not told")
	}
	expect(t, "later", look(), "one")
}

func TestMailCollectorInTheEngine(t *testing.T) {
	box := newMailBox(t)
	bus, err := core.NewEventBus(&core.BusConfig{Embedded: true, DataDir: t.TempDir(), Port: -1}, zerolog.Nop())
	if err != nil {
		t.Skip("no embedded bus on a free port here: ", err)
	}
	defer bus.Close()
	got := make(chan *core.SecurityEvent, 10)
	if err := bus.SubscribeToAllEvents(func(e *core.SecurityEvent) { got <- e }); err != nil {
		t.Fatal(err)
	}
	m := NewManager(zerolog.Nop())
	cfg := core.CollectorsConfig{Enabled: true, StateDir: t.TempDir(), Sources: []core.CollectorConfig{{Type: "mail", LogPath: box.dir}}}
	if err := m.StartAll(t.Context(), cfg, bus); err != nil {
		t.Fatal(err)
	}
	defer m.StopAll()
	box.deliver("hello", 0)
	select {
	case e := <-got:
		if e.Type != "email_received" || e.Source != "collector:mail" || !e.ObservationOnly || e.Details["subject"] != "hello" {
			t.Errorf("%+v", e)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no event")
	}
	for range 50 {
		if m.FileEvidence().Lines == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s := m.FileEvidence(); s.Lines != 1 || s.Impaired != 0 || !slices.Equal(m.RunningTypes(), []string{"mail"}) {
		t.Errorf("status: %+v %v", s, m.RunningTypes())
	}
	// The folder goes away and comes back.
	if err := os.Rename(box.dir, box.dir+"2"); err != nil {
		t.Fatal(err)
	}
	for i := 0; m.FileEvidence().Impaired != 1; i++ {
		if i == 200 {
			t.Fatal("a missing folder is not shown")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
