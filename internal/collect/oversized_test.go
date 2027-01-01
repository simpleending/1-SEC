package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/nats-io/nats.go"
	"github.com/rs/zerolog"
)

// smallBus refuses what is over its limit, as the real one does.
func smallBus(got *[]*core.SecurityEvent) func(*core.SecurityEvent) error {
	return func(e *core.SecurityEvent) error {
		data, err := e.Marshal()
		if err != nil {
			return fmt.Errorf("marshaling event: %w", err)
		}
		if len(data) > 2000 {
			return fmt.Errorf("publishing: %w", nats.ErrMaxPayload)
		}
		*got = append(*got, e)
		return nil
	}
}

// One crafted mail must not hold up the ones behind it, also after a restart.
func TestCraftedMailDoesNotStopTheOthers(t *testing.T) {
	box := newMailBox(t)
	m, events := eventsOf(t, core.CollectorsConfig{Enabled: true, StateDir: t.TempDir(), Sources: []core.CollectorConfig{{Type: "mail", LogPath: box.dir}}})
	signs := strings.Repeat("<", 300<<10)
	crafted := "Subject: crafted\nFrom: " + signs[:5000] + "\nTo: " + signs[:5000] + "\nReferences: " + signs[:5000] + "\nContent-Type: multipart/mixed; boundary=b\nX-A: " + signs[:70<<10] + "\n\n--b\nContent-Type: text/plain\n\n" + signs +
		"\n--b\nContent-Type: text/html\n\n" + strings.Repeat("&lt;", 300<<10) + "\n"
	for range 40 {
		crafted += "--b\nContent-Disposition: attachment; filename=\"" + signs[:255] + "\"\n\nx\n"
	}
	path := filepath.Join(box.dir, "new", "1.crafted")
	if err := os.WriteFile(path, []byte(crafted+"--b--\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Second)
	_ = os.Chtimes(path, old, old)
	box.deliver("ordinary", 0)
	eventually(t, "both messages", func() bool { return len(events()) == 2 && m.FileEvidence().Lines == 2 })
	first, second := events()[0].Details, events()[1].Details
	if first["subject"] != "crafted" || first["mail_incomplete"] != true || len(first["attachments"].([]any)) != 40 || second["subject"] != "ordinary" || second["mail_incomplete"] != nil {
		t.Errorf("%v %v, then %v", first["subject"], first["mail_incomplete"], second["subject"])
	}
	if s := m.FileEvidence(); s.Unconfirmed != 1 {
		t.Errorf("the gap is not counted: %+v", s)
	}
}

// What the reader of mail lets through can still be too large for a bus with a
// smaller limit.
func TestMailOverTheLimitIsShortenedOnce(t *testing.T) {
	box := newMailBox(t)
	_, c := session(t, box.dir, t.TempDir())
	if err := os.WriteFile(filepath.Join(box.dir, "new", "1.long"), []byte("From: a@b.example\nSubject: long\n\n"+strings.Repeat("word ", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	box.deliver("next", 0)
	var got []*core.SecurityEvent
	var log bytes.Buffer
	for range 2 {
		if err := c.read(t.Context(), nil, taken(smallBus(&got), zerolog.Nop()), zerolog.New(&log)); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 2 || !core.IsCut(got[0]) || core.IsCut(got[1]) || !strings.Contains(log.String(), "too large for the event bus") {
		t.Errorf("%d events; %s", len(got), log.String())
	}
}

func TestLargeJournalEntryDoesNotStopTheReader(t *testing.T) {
	c := NewJournalCollector("sign-ins")
	var got []*core.SecurityEvent
	c.publish = taken(smallBus(&got), zerolog.Nop())
	evidence := (&fileCounters{}).start()
	for i, user := range []string{strings.Repeat("<", 3000), "ann"} {
		data, _ := json.Marshal(signIn(i+1, user))
		if !c.entry(data, evidence, zerolog.Nop()) {
			t.Fatalf("entry %d is read again", i+1)
		}
	}
	if len(got) != 2 || !core.IsCut(got[0]) || got[1].Details["username"] != "ann" || c.position != "s=abc;i=2" {
		t.Errorf("%d events, place %q", len(got), c.position)
	}
	if s := evidence.counters.summary; s.Lines != 2 || s.Unconfirmed != 1 {
		t.Errorf("%+v", s)
	}
}

func TestLargeWindowsRecordDoesNotStopTheLog(t *testing.T) {
	log := &fakeLog{enabled: true}
	logs := &fakeLogs{logs: map[string]*fakeLog{systemLog: log}}
	var got []*core.SecurityEvent
	c := NewWindowsEventsCollector([]string{"services"}, "")
	c.logs, c.publish = logs, taken(smallBus(&got), zerolog.Nop())
	c.useCheckpointDir(t.TempDir())
	if err := c.Start(context.Background(), nil, zerolog.Nop()); err != nil {
		t.Fatal(err)
	}
	// The year 10000 in UTC cannot be written as JSON.
	far := windowsXML(systemLog, "Service Control Manager", 7045, 2, time.Now(), "ServiceName", "far", "ImagePath", `C:\far.exe`, "ServiceType", "user mode service", "StartType", "auto start", "AccountName", "LocalSystem")
	at := strings.Index(far, "SystemTime='")
	far = far[:at] + "SystemTime='9999-12-31T23:59:59-05:00'" + far[strings.Index(far, "'/><EventRecordID>")+1:]
	logs.change(func() {
		log.first, log.records = 1, []string{newService(1, strings.Repeat("<", 1000)), far, newService(3, "ordinary")}
	})
	eventually(t, "all records", func() bool { return statusOf(c, systemLog).Events == 3 })
	_ = c.Stop()
	if s := statusOf(c, systemLog); len(got) != 3 || !core.IsCut(got[0]) || core.IsCut(got[2]) || s.Gaps == 0 {
		t.Errorf("%d events, %+v", len(got), s)
	}
}

func TestLargeOktaEntryDoesNotStopTheLog(t *testing.T) {
	now := time.Now().Add(-time.Minute)
	c, _ := oktaFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "[%s,%s]", strings.ReplaceAll(oktaEntry("a", "user.session.start", "SUCCESS", now, ""), "Ana@Example.com", strings.Repeat("<", 250)),
			oktaEntry("b", "user.session.start", "SUCCESS", now, ""))
	})
	var got []*core.SecurityEvent
	c.poll(t.Context(), smallBus(&got), zerolog.Nop())
	if len(got) != 2 || !core.IsCut(got[0]) || c.pollState(time.Now()) != "partial_response" {
		t.Errorf("%d events, %s", len(got), c.pollState(time.Now()))
	}
	c.poll(t.Context(), smallBus(&got), zerolog.Nop())
	if len(got) != 2 {
		t.Error("the entry was sent again")
	}
}

func TestFullMailListIsReadAfterARestart(t *testing.T) {
	state := t.TempDir()
	c := NewMailCollector(t.TempDir(), "")
	c.useCheckpointDir(state)
	now := time.Now()
	c.place = mailPlace{Since: now, times: map[string]time.Time{}}
	for i := range maxMailRecent + 10 {
		c.place.times[fmt.Sprintf("%024x", i)] = now.Add(time.Duration(i) * time.Microsecond)
	}
	c.savePlace(zerolog.Nop())
	found, err := c.loadPlace()
	if err != nil || !found || len(c.place.Recent) != maxMailRecent {
		t.Fatalf("%v %v %d", found, err, len(c.place.Recent))
	}
	if _, oldest := c.place.Recent[fmt.Sprintf("%024x", 0)]; oldest {
		t.Error("the oldest message was kept instead of a newer one")
	}
}

// A mail program may move a folder or a message at any moment.
func TestMailFilesAreNotHeld(t *testing.T) {
	box := newMailBox(t)
	name := box.deliver("one", 0)
	path := filepath.Join(box.dir, "new", name)
	f, err := openFollowingLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	folder, err := listFolder(filepath.Join(box.dir, "new"))
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	if err := os.Rename(path, filepath.Join(box.dir, "cur", name)); err != nil {
		t.Error(err)
	}
	c := NewMailCollector(box.dir, "")
	c.dirs, c.maildir, c.seen = []string{filepath.Join(box.dir, "new"), filepath.Join(box.dir, "cur")}, true, map[string]bool{}
	items, err := c.list()
	if err != nil || !slices.ContainsFunc(items, func(i mailItem) bool { return i.name == name && !i.time.IsZero() }) {
		t.Errorf("%v %v", items, err)
	}
}
