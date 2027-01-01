package core

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

type exceptionBench struct {
	p      *AlertPipeline
	x      *AlertExceptions
	sent   []string // alerts that reached a channel or a response
	seen   []string // alerts that the chain finder saw
	stored []Alert
	clock  time.Time
}

func newExceptionBench(t *testing.T, dir string) *exceptionBench {
	t.Helper()
	b := &exceptionBench{p: NewAlertPipeline(zerolog.Nop(), 1000), x: OpenAlertExceptions(dir), clock: time.Now()}
	b.x.now = func() time.Time { return b.clock }
	b.p.UseExceptions(b.x)
	b.p.AddHandler(func(a *Alert) { b.sent = append(b.sent, a.ID) })
	b.p.AddWatcher(func(a *Alert) { b.seen = append(b.seen, a.ID) })
	b.p.afterLocal = func(a *Alert) { b.stored = append(b.stored, *a) }
	return b
}

// loginAlert is what a module raises for a wrong password.
func loginAlert(address, user, kind string, severity Severity) *Alert {
	event := NewSecurityEvent("auth", "login_failure", severity, "wrong password")
	event.SourceIP = address
	if user != "" {
		event.Details["username"] = user
	}
	derived := NewDerivedEvent(event, "auth_fortress", kind, severity, "text")
	derived.SourceIP = address
	return NewAlert(derived, "Brute Force Attack Detected", "text")
}

func (b *exceptionBench) loud(a *Alert) bool {
	b.p.Process(a)
	return slices.Contains(b.sent, a.ID)
}

func TestExceptionKeepsOnlyTheNamedAlertQuiet(t *testing.T) {
	b := newExceptionBench(t, t.TempDir())
	first := loginAlert("198.51.100.7", "backup", "brute_force", SeverityHigh)
	if !b.loud(first) {
		t.Fatal("quiet without an exception")
	}
	e, conditions, err := b.x.Add(first, ExceptionRequest{Reason: "old backup job", Author: "noble", AuthorKind: "reported"})
	if err != nil {
		t.Fatal(err)
	}
	if e.Address != "198.51.100.7" || e.ExpiresAt.Sub(e.CreatedAt) != 30*24*time.Hour || e.User != "" {
		t.Fatalf("%+v", e)
	}
	if !slices.ContainsFunc(conditions, func(c ExceptionCondition) bool { return c.Name == "title" && c.OutsiderCanChoose }) {
		t.Fatal("does not say what an outsider can choose")
	}

	fits := loginAlert("::ffff:198.51.100.7", "backup", "brute_force", SeverityHigh) // the same address
	if b.loud(fits) || fits.ExceptedBy != e.ID {
		t.Fatal("the named alert went out")
	}
	if !slices.Contains(b.seen, fits.ID) || b.stored[len(b.stored)-1].ExceptedBy != e.ID || b.p.GetAlertByID(fits.ID) == nil {
		t.Fatal("the quiet alert is not stored, marked and seen by chains")
	}
	if active, _ := b.x.List(); active[0].Hits != 1 || active[0].LastHit == nil {
		t.Fatalf("not counted: %+v", active[0])
	}

	other := loginAlert("198.51.100.7", "backup", "brute_force", SeverityHigh)
	other.Title = "Brute Force Attack Succeeded"
	module := loginAlert("198.51.100.7", "backup", "brute_force", SeverityHigh)
	module.Module = "network_guardian"
	sensor := loginAlert("198.51.100.7", "backup", "brute_force", SeverityHigh)
	sensor.Sensor = &SensorEvidence{SensorID: "office"}
	for name, a := range map[string]*Alert{
		"another address, same name": loginAlert("203.0.113.9", "backup", "brute_force", SeverityHigh),
		"no address":                 loginAlert("", "backup", "brute_force", SeverityHigh),
		"address with a tail":        loginAlert("198.51.100.77", "backup", "brute_force", SeverityHigh),
		"address as text":            loginAlert("198.51.100.7 ", "backup", "brute_force", SeverityHigh),
		"another type":               loginAlert("198.51.100.7", "backup", "credential_stuffing", SeverityHigh),
		"critical":                   loginAlert("198.51.100.7", "backup", "brute_force", SeverityCritical),
		"another title":              other,
		"another module":             module,
		"another computer's sensor":  sensor,
	} {
		want := name != "address as text" // a space is the same address
		if b.loud(a) != want {
			t.Errorf("%s: loud is not %v", name, want)
		}
	}
	if b.p.OpenAlerts()["HIGH"] != 8 { // the first one and the seven loud ones, not the two quiet ones
		t.Errorf("open alerts: %v", b.p.OpenAlerts())
	}

	b.clock = b.clock.Add(30*24*time.Hour + time.Second)
	if !b.loud(loginAlert("198.51.100.7", "backup", "brute_force", SeverityHigh)) {
		t.Fatal("still quiet after its time")
	}
	if active, ended := b.x.List(); len(active) != 0 || len(ended) != 1 || ended[0].EndedBy != "" || ended[0].Hits != 2 {
		t.Fatal("no record of the ended exception", active, ended)
	}
}

func TestExceptionByNameNeedsConsentAndNeverCoversAnAddress(t *testing.T) {
	b := newExceptionBench(t, t.TempDir())
	event := NewSecurityEvent("auth", "sudo", SeverityHigh, "sudo")
	event.Details["username"], event.Details["hostname"] = "deploy", "web1"
	alert := func(user, host, address string) *Alert {
		event := NewSecurityEvent("auth", "sudo", SeverityHigh, "sudo")
		event.Details["username"], event.Details["hostname"], event.SourceIP = user, host, address
		return NewAlert(event, "Root Shell", "text")
	}
	r := ExceptionRequest{Reason: "deploy script", Author: "noble"}
	_, conditions, err := b.x.Add(alert("deploy", "web1", ""), r)
	if !errors.Is(err, ErrExceptionRisk) || len(conditions) < 3 {
		t.Fatal(err, conditions)
	}
	r.AcceptRisk = true
	if e, _, err := b.x.Add(alert("deploy", "web1", ""), r); err != nil || e.User != "deploy" || e.Host != "web1" {
		t.Fatal(e, err)
	}
	for _, tc := range []struct {
		user, host, address string
		loud                bool
	}{
		{"deploy", "web1", "", false},
		{"deploy", "web1", "203.0.113.9", true}, // an outsider who picked the name
		{"deploy", "web2", "", true},
		{"Deploy", "web1", "", true},
		{"deploy2", "web1", "", true},
		{"", "web1", "", true},
	} {
		if b.loud(alert(tc.user, tc.host, tc.address)) != tc.loud {
			t.Errorf("%+v", tc)
		}
	}
}

func TestExceptionRefusals(t *testing.T) {
	b := newExceptionBench(t, t.TempDir())
	plain := loginAlert("198.51.100.7", "bob", "brute_force", SeverityHigh)
	many := loginAlert("198.51.100.7", "bob", "distributed_brute_force", SeverityHigh)
	many.Title = "One Account Attacked From Many Addresses"
	local := loginAlert("127.0.0.1", "bob", "brute_force", SeverityHigh)
	ok := ExceptionRequest{Reason: "known", Author: "noble"}
	with := func(change func(*ExceptionRequest)) ExceptionRequest { r := ok; change(&r); return r }
	for name, tc := range map[string]struct {
		alert *Alert
		r     ExceptionRequest
		want  string
	}{
		"no reason":        {plain, with(func(r *ExceptionRequest) { r.Reason = "  " }), "reason is required"},
		"no author":        {plain, with(func(r *ExceptionRequest) { r.Author = "" }), "author is required"},
		"control signs":    {plain, with(func(r *ExceptionRequest) { r.Reason = "a\x1b[31mb" }), "reason is required"},
		"long reason":      {plain, with(func(r *ExceptionRequest) { r.Reason = strings.Repeat("x", 301) }), "reason is required"},
		"forever":          {plain, with(func(r *ExceptionRequest) { r.For = "366d" }), "365 days"},
		"no time":          {plain, with(func(r *ExceptionRequest) { r.For = "0s" }), "365 days"},
		"negative":         {plain, with(func(r *ExceptionRequest) { r.For = "-5h" }), "365 days"},
		"overflow":         {plain, with(func(r *ExceptionRequest) { r.For = "99999999999999d" }), "365 days"},
		"name only":        {plain, with(func(r *ExceptionRequest) { r.Match = []string{"user"} }), "must name this address"},
		"title only":       {plain, with(func(r *ExceptionRequest) { r.Match = []string{"title"}; r.AcceptRisk = true }), "must name this address"},
		"unknown":          {plain, with(func(r *ExceptionRequest) { r.Match = []string{"everything"} }), "is no condition"},
		"missing value":    {plain, with(func(r *ExceptionRequest) { r.Match = []string{"address", "path"} }), "names no path"},
		"wide range":       {plain, with(func(r *ExceptionRequest) { r.Range = "198.51.0.0/16" }), "too wide"},
		"whole internet":   {plain, with(func(r *ExceptionRequest) { r.Range = "0.0.0.0/0" }), "too wide"},
		"strange range":    {plain, with(func(r *ExceptionRequest) { r.Range = "203.0.113.0/24" }), "did not come from"},
		"critical":         {loginAlert("198.51.100.7", "bob", "brute_force", SeverityCritical), ok, "is critical"},
		"many addresses":   {many, ok, "many addresses"},
		"behind a proxy":   {local, ok, "outsider could make"},
		"reminder":         {&Alert{Type: "escalation", Severity: SeverityHigh, Title: "x"}, ok, "reminder"},
		"alert of nothing": {&Alert{Module: "m", Type: "t", Severity: SeverityHigh, Title: "x"}, ok, "outsider could make"},
	} {
		if _, _, err := b.x.Add(tc.alert, tc.r); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if active, _ := b.x.List(); len(active) != 0 {
		t.Fatal("a refused exception is active")
	}
	if _, _, err := b.x.Add(plain, ok); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.x.Add(plain, ok); err == nil || !strings.Contains(err.Error(), "covers the same") {
		t.Fatal("a second one like it:", err)
	}
	if b.loud(many) != true {
		t.Error("an alert about many addresses is quiet")
	}
	for i := len(b.x.active); i < maxAlertExceptions; i++ {
		b.x.active = append(b.x.active, &AlertException{ID: "x", ExpiresAt: b.clock.Add(time.Hour)})
	}
	if _, _, err := b.x.Add(loginAlert("198.51.100.8", "", "brute_force", SeverityHigh), ok); err == nil || !strings.Contains(err.Error(), "remove some") {
		t.Fatal("no upper limit:", err)
	}
}

func TestExceptionRangeAndCritical(t *testing.T) {
	b := newExceptionBench(t, t.TempDir())
	a := loginAlert("2001:db8::1", "", "brute_force", SeverityCritical)
	e, _, err := b.x.Add(a, ExceptionRequest{Reason: "pen test", Author: "noble", Range: "2001:db8::5/64", IncludeCritical: true})
	if err != nil || e.Address != "2001:db8::/64" {
		t.Fatal(e, err)
	}
	if b.loud(loginAlert("2001:db8::abcd", "", "brute_force", SeverityCritical)) || !b.loud(loginAlert("2001:db8:0:1::1", "", "brute_force", SeverityCritical)) {
		t.Fatal("the range is wrong")
	}
}

func TestExceptionsSurviveRestartAndRemoval(t *testing.T) {
	dir := t.TempDir()
	b := newExceptionBench(t, dir)
	a := loginAlert("198.51.100.7", "", "brute_force", SeverityHigh)
	e, _, err := b.x.Add(a, ExceptionRequest{Reason: "known", Author: "noble"})
	if err != nil {
		t.Fatal(err)
	}
	b.loud(loginAlert("198.51.100.7", "", "brute_force", SeverityHigh))
	if err := b.x.Flush(); err != nil {
		t.Fatal(err)
	}
	b = newExceptionBench(t, dir)
	if b.loud(loginAlert("198.51.100.7", "", "brute_force", SeverityHigh)) {
		t.Fatal("forgotten after a restart")
	}
	if s := b.x.Status(); s.Active != 1 || s.KeptQuiet != 2 || s.NextEnd == nil {
		t.Fatalf("%+v", s)
	}
	if _, err := b.x.Remove("ex-none", "noble"); !errors.Is(err, ErrNoException) {
		t.Fatal(err)
	}
	if _, err := b.x.Remove(e.ID, "noble"); err != nil {
		t.Fatal(err)
	}
	if !b.loud(loginAlert("198.51.100.7", "", "brute_force", SeverityHigh)) {
		t.Fatal("quiet after the removal")
	}
	b = newExceptionBench(t, dir)
	if active, ended := b.x.List(); len(active) != 0 || len(ended) != 1 || ended[0].EndedBy != "noble" || b.x.Status().EndedLast7Days != 1 {
		t.Fatal("the removal is not on record")
	}
}

func TestDamagedExceptionFileExceptsNothing(t *testing.T) {
	everything := `{"version":1,"active":[{"id":"ex-1","module":"auth_fortress","type":"brute_force","expires_at":"2999-01-01T00:00:00Z"}]}`
	wide := strings.Replace(everything, `"expires_at"`, `"address":"0.0.0.0/0","expires_at"`, 1)
	for _, text := range []string{"", "{", `{"version":2}`, `{"version":1,"active":[null]}`, everything, wide} {
		dir := t.TempDir()
		path := filepath.Join(dir, alertExceptionsFile)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		b := newExceptionBench(t, dir)
		a := loginAlert("198.51.100.7", "", "brute_force", SeverityHigh)
		if !b.loud(a) || b.x.Status().Problem == "" {
			t.Errorf("%q: quiet, or no problem reported", text)
		}
		if _, _, err := b.x.Add(a, ExceptionRequest{Reason: "known", Author: "noble"}); err == nil {
			t.Errorf("%q: a new exception would replace the file", text)
		}
		if kept, _ := os.ReadFile(path); string(kept) != text || b.x.Flush() != nil {
			t.Errorf("%q: the damaged file was changed", text)
		}
	}
}

func TestExceptionThatCannotBeSavedIsNotUsed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gone")
	b := newExceptionBench(t, dir)
	if err := os.WriteFile(dir, nil, 0o600); err != nil { // a file where the folder should be
		t.Fatal(err)
	}
	a := loginAlert("198.51.100.7", "", "brute_force", SeverityHigh)
	if _, _, err := b.x.Add(a, ExceptionRequest{Reason: "known", Author: "noble"}); err == nil || !b.loud(a) {
		t.Fatal("used although it is not saved:", err)
	}
}

func TestSubjectNeverReachesResponses(t *testing.T) {
	event := NewSecurityEvent("auth", "login_failure", SeverityHigh, "x")
	event.Details["username"], event.Details["file_path"] = "bob\nroot", "/srv/a.txt"
	a := NewAlert(NewDerivedEvent(event, "m", "t", SeverityHigh, "x"), "title", "text")
	if a.Metadata["username"] != nil || a.Metadata["file_path"] != nil {
		t.Fatal("a response could act on a reported name")
	}
	if about := a.About(); about.User != "" || about.Path != "/srv/a.txt" {
		t.Fatalf("%+v", about)
	}
	web := NewSecurityEvent("web", "http_request", SeverityHigh, "x")
	web.Details["path"] = "/admin"
	if s := eventSubject(web); s != nil {
		t.Fatalf("a web address is no file: %+v", s)
	}
}
