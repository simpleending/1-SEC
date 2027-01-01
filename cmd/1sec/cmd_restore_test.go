package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/restore"
)

type fakeCopies struct{ broken bool }

func (fakeCopies) OnDisk() bool { return false }
func (fakeCopies) Copies(context.Context) ([]restore.Copy, []string, error) {
	return []restore.Copy{{ID: "restic:new", Time: time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)}, {ID: "restic:old", Time: time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC), About: "\x1b]0;title"}}, []string{"a note"}, nil
}
func (f fakeCopies) Read(_ context.Context, c restore.Copy, content bool, visit func(restore.Entry, io.Reader) error) error {
	if err := visit(restore.Entry{Path: c.ID[7:] + ".txt", Size: 4}, strings.NewReader("text")); err != nil {
		return err
	}
	if f.broken && content {
		return errors.New("the copy broke off")
	}
	return visit(restore.Entry{Path: "link", Kind: restore.Link}, nil)
}

func TestRestoreCommand(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var out bytes.Buffer
	run := func(word string, change func(*restoreJob)) (string, error) {
		out.Reset()
		j := restoreJob{source: fakeCopies{}, folder: filepath.Join(t.TempDir(), "docs"), options: restore.Options{Free: func(string) (uint64, error) { return 1 << 40, nil }}, out: &out}
		if change != nil {
			change(&j)
		}
		err := j.run(t.Context(), word)
		return out.String(), err
	}
	alert := time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC)

	text, err := run("list", func(j *restoreJob) { j.before = alert })
	if err != nil || !strings.Contains(text, "restic:new") || !strings.Contains(text, "a note") || strings.Contains(text, "\x1b]") {
		t.Fatal(text, err)
	}
	for line := range strings.Lines(text) {
		if strings.Contains(line, "the last one before") != strings.Contains(line, "restic:old") {
			t.Errorf("the wrong copy is marked: %s", line)
		}
	}
	if text, err = run("preview", func(j *restoreJob) { j.before = alert }); err != nil || !strings.Contains(text, "restic:old") || !strings.Contains(text, "cannot tell") || !strings.Contains(text, "Nothing was changed") {
		t.Error(text, err)
	}
	to := filepath.Join(t.TempDir(), "back")
	if text, err = run("copy", func(j *restoreJob) { j.id, j.to = "restic:new", to }); err != nil || !strings.Contains(text, "1 files, 4 B") || !strings.Contains(text, "1 not copied: a link") || !strings.Contains(text, "cannot tell") {
		t.Error(text, err)
	}
	if _, err := os.Stat(filepath.Join(to, "new.txt")); err != nil {
		t.Error(err)
	}
	if text, err = run("copy", func(j *restoreJob) {
		j.source, j.id, j.to = fakeCopies{broken: true}, "restic:new", filepath.Join(t.TempDir(), "half")
	}); err == nil || !strings.Contains(text, "Not complete") {
		t.Error("a copy that broke off looks complete:", text, err)
	}
	for name, change := range map[string]func(*restoreJob){
		"no choice":     nil,
		"unknown copy":  func(j *restoreJob) { j.id = "restic:none" },
		"nothing older": func(j *restoreJob) { j.before = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) },
	} {
		if text, err := run("preview", change); err == nil {
			t.Errorf("%s: %s", name, text)
		}
	}
	if _, err := run("copy", func(j *restoreJob) { j.id, j.to = "restic:new", to }); err == nil {
		t.Error("copied into a folder that is not empty")
	}
}

func TestMomentsOfAPerson(t *testing.T) {
	for _, text := range []string{"2027-01-02 14:30", "2027-01-02T14:30", "2027-01-02 14:30:00"} {
		if at, err := readMoment(text); err != nil || !at.Equal(time.Date(2027, 1, 2, 14, 30, 0, 0, time.Local)) {
			t.Error(text, at, err)
		}
	}
	if at, err := readMoment("2027-01-02T14:30:00Z"); err != nil || !at.Equal(time.Date(2027, 1, 2, 14, 30, 0, 0, time.UTC)) {
		t.Error(at, err)
	}
	for _, text := range []string{"", "yesterday", "02.01.2027", "14:30"} {
		if _, err := readMoment(text); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}

func TestTimeOfAnAlert(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/api/v1/alerts/a%2Fb" {
			_, _ = io.WriteString(w, `{}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"a/b","timestamp":"2027-01-02T09:00:00Z"}`)
	}))
	defer server.Close()
	if at, err := alertTime(server.URL, "k", "a/b", time.Second); err != nil || at.Hour() != 9 {
		t.Error(at, err)
	}
	if _, err := alertTime(server.URL, "k", "other", time.Second); err == nil {
		t.Error("an alert without a time was accepted")
	}
}
