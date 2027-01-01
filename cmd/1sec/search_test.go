package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestSearchPagesJoinUntilEverythingIsRead(t *testing.T) {
	var asked []string
	get := func(query string) ([]byte, error) {
		q, _ := url.ParseQuery(query)
		asked = append(asked, q.Get("limit")+"/"+q.Get("before"))
		switch q.Get("before") {
		case "":
			return []byte(`{"events":[{"summary":"a"}],"searched":{"records":10,"to":"2027-01-02T00:00:00Z","from":"2027-01-01T12:00:00Z","stopped":"time","next":"5"}}`), nil
		case "5":
			return []byte(`{"events":[{"summary":"b"}],"searched":{"records":4,"from":"2027-01-01T00:00:00Z","complete":true}}`), nil
		}
		return nil, errors.New("unexpected page")
	}
	rows, s, err := searchPages(get, "events", url.Values{}, 50, func(core.Searched) {})
	if err != nil || len(rows) != 2 || s.Records != 14 || !s.Complete || s.To.Day() != 2 || s.From.Hour() != 0 || strings.Join(asked, " ") != "50/ 49/5" {
		t.Fatal(rows, s, err, asked)
	}
	if rows, s, _ := searchPages(get, "events", url.Values{}, 1, func(core.Searched) {}); len(rows) != 1 || !strings.Contains(searchNote(s, "events"), "--before 5") {
		t.Fatal("stops without saying so", s)
	}
	// An older engine ignores the filters, so its answer must not pass for one.
	for body, want := range map[string]string{
		`{"alerts":[{"id":"x"}],"total":1}`:           errOldEngine.Error(),
		`<html>`:                                      errOldEngine.Error(),
		`{"events":["x"],"searched":{}}`:              "cannot be read",
		`{"events":[],"searched":{"stopped":"time"}}`: "next page",
	} {
		_, _, err := searchPages(func(string) ([]byte, error) { return []byte(body), nil }, "events", url.Values{}, 5, func(core.Searched) {})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", body, err)
		}
	}
}

func TestSearchOptionsAreReadHere(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	o := addSearchOptions(fs)
	if err := fs.Parse([]string{"--since", "2027-01-31", "--user", "a&b=c", "--text", `say "hi"`}); err != nil {
		t.Fatal(err)
	}
	q, err := o.query()
	if err != nil || q.Get("user") != "a&b=c" || !strings.HasSuffix(q.Get("since"), "Z") || len(q) != 3 {
		t.Fatal(q, err)
	}
	*o.since = "last week"
	if _, err := o.query(); err == nil || !strings.Contains(err.Error(), "--since") {
		t.Fatal(err)
	}
}

func TestEventTableIsReadable(t *testing.T) {
	rows := []any{map[string]any{"stored_at": "2027-01-01T00:00:00Z", "severity": "LOW", "type": "login_failure", "source_ip": "192.0.2.7",
		"summary": "bad\x1b[2J line", "details": map[string]any{"username": "alice"}}}
	var out bytes.Buffer
	renderEvents(&out, FormatTable, rows, core.Searched{Records: 3, Complete: true})
	if !strings.Contains(out.String(), "alice") || !strings.Contains(out.String(), "Read 3 events") || strings.Contains(out.String(), "\x1b[2J") {
		t.Fatal(out.String())
	}
	out.Reset()
	renderEvents(&out, FormatTable, nil, core.Searched{Records: 3, Complete: true})
	if !strings.Contains(out.String(), "No event fits") {
		t.Fatal(out.String())
	}
}

func TestEventSearchUsesTheLocalKey(t *testing.T) {
	old := localKey
	defer func() { localKey = old }()
	localKey = func() string { return "local" }
	for address, want := range map[string]string{"http://127.0.0.1:1780/api/v1/events?user=a": "Bearer local", "http://127.0.0.1:1780/api/v1/alerts": "", "http://192.0.2.7/api/v1/events": ""} {
		r, _ := http.NewRequest("GET", address, nil)
		authorize(r, "")
		if got := r.Header.Get("Authorization"); got != want {
			t.Error(fmt.Sprint(address, ": ", got))
		}
	}
}
