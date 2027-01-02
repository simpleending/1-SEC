package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

const officeTenant = "0f0f0f0f-0000-4000-8000-000000000001"

// officeRecord has the fields of the documented schema. No live tenant was used.
func officeRecord(operation, by string, more map[string]any, parameters ...string) string {
	record := map[string]any{"CreationTime": "2026-12-30T09:15:00", "Id": operation + by, "Operation": operation, "OrganizationId": officeTenant,
		"RecordType": 1, "ResultStatus": "True", "UserKey": by, "UserType": 2, "Version": 1, "Workload": "Exchange", "UserId": by, "ClientIP": "203.0.113.7:4711"}
	var list []any
	for i := 0; i < len(parameters); i += 2 {
		list = append(list, map[string]any{"Name": parameters[i], "Value": parameters[i+1]})
	}
	if list != nil {
		record["Parameters"] = list
	}
	for key, value := range more {
		record[key] = value
	}
	data, _ := json.Marshal(record)
	return string(data)
}

func officeDetails(t *testing.T, text string) (*core.SecurityEvent, map[string]string) {
	t.Helper()
	var raw record
	if err := json.Unmarshal([]byte(text), &raw); err != nil || !isOffice(raw) {
		t.Fatal(err, text)
	}
	event := officeEvent("office", raw)
	if event == nil {
		return nil, nil
	}
	said := map[string]string{}
	for key := range event.Details {
		said[key] = core.DetailText(event, key)
	}
	return event, said
}

func TestOfficeRecords(t *testing.T) {
	for name, c := range map[string]struct {
		record string
		kind   string
		want   map[string]string
	}{
		"rule that hides": {officeRecord("New-InboxRule", "anna@corp.example", nil, "Name", ".", "SubjectContainsWords", "invoice", "MoveToFolder", "RSS Feeds", "StopProcessingRules", "False"),
			"user_updated", map[string]string{"user_id": "anna@corp.example", "mail_rule": "SubjectContainsWords: invoice; MoveToFolder: RSS Feeds", "mail_rule_for": "", "forward_to": "", "event_time": "2026-12-30T09:15:00Z"}},
		"rule for all mail": {officeRecord("New-InboxRule", "anna@corp.example", nil, "Name", ".", "DeleteMessage", "True"),
			"user_updated", map[string]string{"mail_rule": "DeleteMessage: True", "mail_rule_for": "all mail"}},
		"a changed rule may have a condition": {officeRecord("Set-InboxRule", "anna@corp.example", nil, "Identity", "x", "DeleteMessage", "True"),
			"user_updated", map[string]string{"mail_rule_for": ""}},
		"rule that forwards": {officeRecord("New-InboxRule", "anna@corp.example", nil, "ForwardTo", `"Drop" [SMTP:drop@mail.example.net]`),
			"user_updated", map[string]string{"forward_to": "drop@mail.example.net"}},
		"set by an administrator": {officeRecord("Set-Mailbox", "admin@corp.example", nil, "Identity", "dora@corp.example", "ForwardingSmtpAddress", "smtp:drop@mail.example.net", "AuditEnabled", "True"),
			"user_updated", map[string]string{"user_id": "dora@corp.example", "initiated_by": "admin@corp.example", "forward_to": "drop@mail.example.net", "mail_rule": "ForwardingSmtpAddress: smtp:drop@mail.example.net"}},
		"rule for everybody": {officeRecord("New-TransportRule", "admin@corp.example", nil, "Name", "x", "BlindCopyTo", "drop@mail.example.net"),
			"user_updated", map[string]string{"mail_rule_of": "everybody", "mail_rule_for": "all mail", "forward_to": "drop@mail.example.net"}},
		"rule made in Outlook": {officeRecord("UpdateInboxRules", "anna@corp.example", map[string]any{"MailboxOwnerUPN": "boss@corp.example", "RecordType": "ExchangeItem", "OperationProperties": []any{
			map[string]any{"Name": "RuleOperation", "Value": "AddMailboxRule"}, map[string]any{"Name": "RuleName", "Value": "x"},
			map[string]any{"Name": "RuleActions", "Value": `[{"ActionType":"Forward","Recipients":["drop@mail.example.net"]}]`}}}),
			"user_updated", map[string]string{"user_id": "boss@corp.example", "forward_to": "drop@mail.example.net", "rule_name": "x"}},
		"right": {officeRecord("Add-MailboxPermission", "admin@corp.example", nil, "Identity", "boss@corp.example", "User", "eve@corp.example", "AccessRights", "FullAccess"),
			"permission_grant", map[string]string{"user_id": "eve@corp.example", "mailbox": "boss@corp.example", "mailbox_right": "FullAccess", "shared_with": "", "granted_by": "admin@corp.example"}},
		"folder for everybody": {officeRecord("Set-MailboxFolderPermission", "anna@corp.example", nil, "Identity", `anna:\Inbox`, "User", "Default", "AccessRights", "Reviewer"),
			"permission_grant", map[string]string{"shared_with": "everybody", "mailbox_right": "Reviewer"}},
		"open link": {officeRecord("AnonymousLinkCreated", "finn@corp.example", map[string]any{"Workload": "OneDrive", "RecordType": 14, "ObjectId": "https://x.example/prices.xlsx"}),
			"permission_grant", map[string]string{"shared_with": "everybody", "shared_file": "https://x.example/prices.xlsx"}},

		"rule removed":            {officeRecord("UpdateInboxRules", "a@corp.example", map[string]any{"OperationProperties": []any{map[string]any{"Name": "RuleOperation", "Value": "RemoveMailboxRule"}, map[string]any{"Name": "RuleActions", "Value": "x"}}}), "", nil},
		"another setting":         {officeRecord("Set-Mailbox", "admin@corp.example", nil, "Identity", "x", "AuditEnabled", "True"), "", nil},
		"forwarding switched off": {officeRecord("Set-Mailbox", "admin@corp.example", nil, "Identity", "x", "ForwardingSmtpAddress", ""), "", nil},
		"refused":                 {officeRecord("New-InboxRule", "a@corp.example", map[string]any{"ResultStatus": "Failed"}, "DeleteMessage", "True"), "", nil},
		"new mailbox":             {officeRecord("Add-MailboxPermission", `NT AUTHORITY\SYSTEM (w3wp)`, nil, "Identity", "x", "User", `NT AUTHORITY\SELF`, "AccessRights", "FullAccess"), "", nil},
		"calendar for everybody":  {officeRecord("Set-MailboxFolderPermission", "a@corp.example", nil, "Identity", `a:\Calendar`, "User", "Default", "AccessRights", "Reviewer"), "", nil},
		"calendar in German":      {officeRecord("Set-MailboxFolderPermission", "a@corp.example", nil, "Identity", `a:\Kalender`, "User", "Default", "AccessRights", "Reviewer"), "", nil},
		"only free and busy":      {officeRecord("Set-MailboxFolderPermission", "a@corp.example", nil, "Identity", `a:\x`, "User", "Default", "AccessRights", "AvailabilityOnly"), "", nil},
		"daily work":              {officeRecord("MailItemsAccessed", "a@corp.example", nil), "", nil},
	} {
		event, said := officeDetails(t, c.record)
		if (event == nil) != (c.kind == "") || event != nil && event.Type != c.kind {
			t.Errorf("%s: %+v", name, event)
			continue
		}
		for key, want := range c.want {
			if said[key] != want {
				t.Errorf("%s: %s is %q, want %q", name, key, said[key], want)
			}
		}
		if event != nil && (!event.ObservationOnly || event.SourceIP != "203.0.113.7" || said["provider"] != "office365") {
			t.Errorf("%s: %+v", name, event)
		}
	}
}

func TestOfficeExport(t *testing.T) {
	inner := officeRecord("New-InboxRule", "anna@corp.example", nil, "DeleteMessage", "True")
	row := record{"RecordType": "ExchangeAdmin", "Operations": "New-InboxRule", "AuditData": inner}
	got, unwrapped := unwrap(row)
	if !unwrapped || got.text("UserId") != "anna@corp.example" || !known(got) {
		t.Fatal(got)
	}
	if _, unwrapped = unwrap(record{"AuditData": "{broken"}); unwrapped {
		t.Fatal("broken text was unwrapped")
	}
}

// fakeOffice answers as the Management Activity API is documented.
type fakeOffice struct {
	*httptest.Server
	mu      sync.Mutex
	started map[string]bool
	parts   map[string][]string // content ID: records
	order   []string
	fail    int
	code    string
	asked   []string
	uri     string         // where the next part leads
	broken  map[string]int // content ID: the status that it gives
	off     string         // the log that nobody may switch on
	most    time.Duration  // the list of a longer time has pages without end
}

func newFakeOffice(t *testing.T) (*fakeOffice, func(dir string) *OfficeCollector) {
	f := &fakeOffice{started: map[string]bool{}, parts: map[string][]string{}}
	feed := "/api/v1.0/" + officeTenant + "/activity/feed"
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			if r.FormValue("scope") != f.URL+"/.default" || r.Header.Get("Authorization") != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3599}`))
			return
		}
		log := r.URL.Query().Get("contentType")
		f.asked = append(f.asked, r.Method+" "+strings.TrimPrefix(r.URL.Path, feed)+" "+log)
		refuse := func(status int, code string) {
			w.WriteHeader(status)
			_, _ = fmt.Fprintf(w, `{"error":{"code":%q,"message":"no"}}`, code)
		}
		switch {
		case r.Header.Get("Authorization") != "Bearer tok":
			refuse(http.StatusUnauthorized, "AF10001")
		case f.fail != 0:
			w.Header().Set("Retry-After", "120")
			refuse(f.fail, f.code)
		case r.Method == http.MethodPost && log == f.off:
			refuse(http.StatusBadRequest, "AF20024")
		case r.Method == http.MethodPost && r.URL.Path == feed+"/subscriptions/start":
			f.started[log] = true
			_, _ = w.Write([]byte(`{"contentType":"x","status":"enabled","webhook":null}`))
		case r.URL.Path == feed+"/subscriptions/content" && !f.started[log]:
			refuse(http.StatusBadRequest, "AF20022")
		case r.URL.Path == feed+"/subscriptions/content" && log != "Audit.Exchange":
			_, _ = w.Write([]byte(`[]`))
		case r.URL.Path == feed+"/subscriptions/content":
			from, err1 := time.Parse("2006-01-02T15:04:05", r.URL.Query().Get("startTime"))
			to, err2 := time.Parse("2006-01-02T15:04:05", r.URL.Query().Get("endTime"))
			if err1 != nil || err2 != nil || !to.After(from) || to.Sub(from) > 24*time.Hour || time.Since(from) > 7*24*time.Hour {
				refuse(http.StatusBadRequest, "AF20030")
				return
			}
			if f.most != 0 && to.Sub(from) > f.most {
				w.Header().Set("NextPageUri", f.URL+r.URL.String())
				_, _ = w.Write([]byte(`[]`))
				return
			}
			// One part for each page.
			page := 0
			_, _ = fmt.Sscan(r.URL.Query().Get("nextPage"), &page)
			if page+1 < len(f.order) {
				w.Header().Set("NextPageUri", fmt.Sprintf("%s%s?%s&nextPage=%d", f.URL, r.URL.Path, strings.Split(r.URL.RawQuery, "&nextPage")[0], page+1))
			}
			if page >= len(f.order) {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			where := f.URL + feed + "/audit/" + f.order[page]
			if f.uri != "" {
				where = f.uri
			}
			_, _ = fmt.Fprintf(w, `[{"contentType":"Audit.Exchange","contentId":%q,"contentUri":%q,"contentCreated":"2026-12-30T10:00:00.000Z","contentExpiration":"2027-01-06T10:00:00.000Z"}]`, f.order[page], where)
		case f.broken[strings.TrimPrefix(r.URL.Path, feed+"/audit/")] != 0:
			refuse(f.broken[strings.TrimPrefix(r.URL.Path, feed+"/audit/")], "AF20050")
		case strings.HasPrefix(r.URL.Path, feed+"/audit/"):
			_, _ = w.Write([]byte("[" + strings.Join(f.parts[strings.TrimPrefix(r.URL.Path, feed+"/audit/")], ",") + "]"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.Close)
	t.Setenv("ENTRA_CLIENT_ID", "app")
	t.Setenv("ENTRA_CLIENT_SECRET", "s3cret")
	return f, func(dir string) *OfficeCollector {
		c := NewOfficeCollector(strings.ToUpper(officeTenant), "")
		c.api.login, c.api.graph = f.URL, f.URL
		c.useCheckpointDir(dir)
		if err := c.prepare(); err != nil {
			t.Fatal(err)
		}
		return c
	}
}

func (f *fakeOffice) add(id string, records ...string) {
	f.parts[id] = records
	f.order = append(f.order, id)
}

func readOffice(c *OfficeCollector) (users []string, state string) {
	state = c.poll(context.Background(), func(e *core.SecurityEvent) error {
		users = append(users, core.DetailText(e, "user_id"))
		return nil
	}, zerolog.Nop())
	return users, state
}

func TestOfficePoller(t *testing.T) {
	f, open := newFakeOffice(t)
	dir := t.TempDir()
	rule := func(by string) string { return officeRecord("New-InboxRule", by, nil, "DeleteMessage", "True") }
	c := open(dir)
	if users, state := readOffice(c); users != nil || state != "current" || !f.started["Audit.Exchange"] || !f.started["Audit.SharePoint"] {
		t.Fatal(users, state, f.asked)
	}
	f.add("one", rule("a@corp.example"), officeRecord("MailItemsAccessed", "a@corp.example", nil))
	f.add("two", rule("b@corp.example"))
	if users, state := readOffice(c); strings.Join(users, " ") != "a@corp.example b@corp.example" || state != "current" {
		t.Fatal(users, state, f.asked)
	}
	// Microsoft can hand out the same record twice, and a new part late.
	f.add("three", rule("a@corp.example"), rule("c@corp.example"))
	c = open(dir)
	if users, state := readOffice(c); strings.Join(users, " ") != "c@corp.example" || state != "current" {
		t.Fatal(users, state)
	}
	// A record without its name does not hide the next one.
	nameless := func(by string) string {
		var r map[string]any
		if err := json.Unmarshal([]byte(rule(by)), &r); err != nil {
			t.Fatal(err)
		}
		delete(r, "Id")
		data, _ := json.Marshal(r)
		return string(data)
	}
	f.add("four", nameless("d@corp.example"), nameless("e@corp.example"), nameless("e@corp.example"))
	if users, state := readOffice(c); strings.Join(users, " ") != "d@corp.example e@corp.example" || state != "current" {
		t.Fatal(users, state)
	}
	// Away for three days: one span after the other, and nothing twice.
	c.state.Cursor = time.Now().Add(-72 * time.Hour)
	states := ""
	for range 8 {
		users, state := readOffice(c)
		if users != nil {
			t.Fatal(users)
		}
		states += state + " "
	}
	if !strings.HasPrefix(states, "catching_up catching_up") || !strings.HasSuffix(states, "current current ") {
		t.Fatal(states)
	}
}

// One file that cannot be read must not hide the rest.
func TestOfficeFileThatCannotBeRead(t *testing.T) {
	rule := func(by string) string { return officeRecord("New-InboxRule", by, nil, "DeleteMessage", "True") }
	for name, c := range map[string]struct {
		status int
		record string
		tries  int
		state  string
	}{
		"gone":               {http.StatusNotFound, rule("x@corp.example"), officeTries, "fetch_failed"},
		"no JSON":            {0, "{broken", officeTries, "fetch_failed"},
		"fault at Microsoft": {http.StatusInternalServerError, rule("x@corp.example"), officeTriesDown, "fetch_failed"},
		"Microsoft is busy":  {http.StatusTooManyRequests, rule("x@corp.example"), 0, "rate_limited"},
	} {
		t.Run(name, func(t *testing.T) {
			f, open := newFakeOffice(t)
			f.started["Audit.Exchange"], f.started["Audit.SharePoint"] = true, true
			f.add("bad", c.record)
			f.add("good", rule("a@corp.example"))
			f.broken = map[string]int{"bad": c.status}
			office := open("")
			for try := 1; try < c.tries || c.tries == 0 && try <= 2*officeTriesDown; try++ {
				if users, state := readOffice(office); users != nil || state != c.state {
					t.Fatal(try, users, state)
				}
				office.notBefore = time.Time{}
			}
			if c.tries == 0 {
				return // it waits as long as Microsoft asks for that
			}
			if users, state := readOffice(office); strings.Join(users, " ") != "a@corp.example" || state != "partial_response" {
				t.Fatal("the next file was not read", users, state)
			}
			if users, state := readOffice(office); users != nil || state != "current" || len(office.tries) != 0 {
				t.Fatal(users, state, office.tries)
			}
		})
	}
}

// A log that Microsoft does not hand out is not "current", and the other one is
// still read.
func TestOfficeLogThatIsOff(t *testing.T) {
	f, open := newFakeOffice(t)
	f.off = "Audit.SharePoint"
	c := open("")
	if _, state := readOffice(c); state != "log_off" || !f.started["Audit.Exchange"] {
		t.Fatal(state)
	}
	f.add("one", officeRecord("New-InboxRule", "a@corp.example", nil, "DeleteMessage", "True"))
	if users, state := readOffice(c); len(users) != 1 || state != "log_off" {
		t.Fatal("the next 15 minutes", users, state)
	}
	f.off, c.asked["Audit.SharePoint"] = "", time.Now().Add(-officeAskAgain)
	_, _ = readOffice(c)
	if _, state := readOffice(c); state != "current" {
		t.Fatal(state)
	}
}

func TestOfficeManyFiles(t *testing.T) {
	f, open := newFakeOffice(t)
	f.started["Audit.Exchange"], f.started["Audit.SharePoint"] = true, true
	f.add("one", officeRecord("New-InboxRule", "a@corp.example", nil, "DeleteMessage", "True"))
	f.most = 3 * time.Hour
	c := open("")
	c.state.Cursor = time.Now().Add(-6 * time.Hour)
	place := c.state.Cursor
	if users, state := readOffice(c); users != nil || state != "catching_up" || !c.state.Cursor.Equal(place) {
		t.Fatal("the place must stay", users, state, c.state.Cursor.Sub(place))
	}
	var all []string
	state := ""
	for try := 0; try < 20 && state != "current"; try++ {
		users, next := readOffice(c)
		if all, state = append(all, users...), next; state != "current" && state != "catching_up" {
			t.Fatal(state)
		}
	}
	if state != "current" || len(all) != 1 || c.span != 0 {
		t.Fatal(state, all, c.span)
	}
	f.most = time.Minute // also half an hour holds too many: say so and go on
	if _, state := readOffice(c); state != "partial_response" {
		t.Fatal(state)
	}
}

func TestOfficePollerFailures(t *testing.T) {
	f, open := newFakeOffice(t)
	f.started["Audit.Exchange"], f.started["Audit.SharePoint"] = true, true
	f.add("one", officeRecord("New-InboxRule", "a@corp.example", nil, "DeleteMessage", "True"))

	c := open(t.TempDir())
	if state := c.poll(context.Background(), func(*core.SecurityEvent) error { return errors.New("full") }, zerolog.Nop()); state != "publish_failed" {
		t.Fatal(state)
	}
	if users, state := readOffice(c); len(users) != 1 || state != "current" {
		t.Fatal("an event that was not taken is lost", users, state)
	}

	f.fail, f.code = http.StatusForbidden, "AF10001"
	if _, state := readOffice(c); state != "fetch_failed" {
		t.Fatal(state)
	}
	f.fail = http.StatusTooManyRequests
	if _, state := readOffice(c); state != "rate_limited" {
		t.Fatal(state)
	}
	asked := len(f.asked)
	if _, state := readOffice(c); state != "rate_limited" || len(f.asked) != asked {
		t.Fatal("asked again at once", state)
	}

	// The token must not go to another computer.
	f.fail, c.notBefore = 0, time.Time{}
	for _, uri := range []string{"https://evil.example/api/v1.0/" + officeTenant + "/activity/feed/audit/x", f.URL + "/api/v1.0/" + officeTenant + "/activity/feed/audit/../../x"} {
		f.uri, f.order = uri, []string{uri}
		if users, state := readOffice(c); users != nil || state != "partial_response" {
			t.Fatal(uri, users, state)
		}
	}
	if err := NewOfficeCollector("corp.onmicrosoft.com", "").prepare(); err == nil {
		t.Fatal("a name was taken for the tenant ID")
	}
}
