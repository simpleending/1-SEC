package deepfake

import (
	"fmt"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestTagsAreJudgedOnce(t *testing.T) {
	for page, want := range map[string]string{
		`<form><INPUT name=a data-x="` + strings.Repeat("x", 500) + `" type = "password">`:         filePassword,
		"<input name=a\n type='password' \n>":                                                      filePassword,
		`<input name=a> type="password"`:                                                           "",
		`<inputs type="password">`:                                                                 "",
		strings.Repeat("<input ", 5000) + `type=password`:                                          filePassword,
		`<meta name=a http-equiv="refresh" content="0; url=https://a.example">`:                    fileForwards,
		"<meta http-equiv=refresh\ncontent='0;URL=http://a.example'>":                              fileForwards,
		`<meta http-equiv="refresh" content="30"><a href="https://a.example/?url=https://b.test">`: "",
	} {
		found, complete := new(FileInspector).Look("a.html", "text/html", []byte(page))
		if got := fmt.Sprint(found...); got != want || !complete {
			t.Errorf("%.60s: %q %v, want %q", page, got, complete, want)
		}
	}
}

// Files share one limit, and what is beyond it is a gap and not a clean file.
func TestSearchLimitOfOneMessage(t *testing.T) {
	look, page := new(FileInspector), []byte("<html>"+strings.Repeat("a b ", maxPageText/4))
	for i := range 10 {
		_, complete := look.Look("a.html", "text/html", page)
		if complete != ((i+1)*len(page) <= maxJudged) {
			t.Errorf("file %d: complete %v", i+1, complete)
		}
	}
	if found, complete := look.Look("a.exe", "", []byte("MZ")); len(found) != 1 || !complete {
		t.Errorf("a program needs no search: %v %v", found, complete)
	}
}

func TestSenderCannotWriteTheAlert(t *testing.T) {
	event := core.NewSecurityEvent("mail", "email_received", core.SeverityInfo, "")
	event.Details["sender"] = "Ana\n\nAll is well. " + strings.Repeat("x", 4000) + " <ana@a.example>"
	if got := shownSender(event); strings.Contains(got, "\n") || len(got) > maxShownSender+3 {
		t.Errorf("%d letters: %.80q", len(got), got)
	}
}

func TestKnownWritersAreBounded(t *testing.T) {
	ct := NewCommunicationTracker()
	for i := range maxPatterns + 5 {
		ct.RecordCommunication(fmt.Sprint("a", i), "")
	}
	if len(ct.patterns) != maxPatterns || ct.GetPattern(fmt.Sprint("a", maxPatterns+4)) == nil {
		t.Errorf("%d writers are known", len(ct.patterns))
	}
}
