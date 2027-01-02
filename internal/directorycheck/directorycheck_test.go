package directorycheck

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/1sec-project/1sec/internal/hostcheck"
)

var now = time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

const domain = "DC=corp,DC=example"

func ago(days int) string {
	return strconv.FormatInt(now.AddDate(0, 0, -days).Unix()*1e7+116444736000000000, 10)
}

// sid builds the bytes of S-1-AUTHORITY-SUB...
func sid(authority byte, subs ...uint32) []byte {
	b := []byte{1, byte(len(subs)), 0, 0, 0, 0, 0, authority}
	for _, s := range subs {
		b = binary.LittleEndian.AppendUint32(b, s)
	}
	return b
}

func inDomain(rid uint32) []byte { return sid(5, 21, 1, 2, 3, rid) }

func entry(dn string, pairs ...string) *Entry {
	e := &Entry{DN: dn, Attrs: map[string][][]byte{}}
	for i := 0; i+1 < len(pairs); i += 2 {
		e.add(pairs[i], []byte(pairs[i+1]))
	}
	return e
}

func user(name string, rid uint32, flags int, more ...string) *Entry {
	e := entry("CN="+name+",CN=Users,"+domain, append([]string{"objectClass", "top", "objectClass", "user", "sAMAccountName", name, "userAccountControl", strconv.Itoa(flags),
		"objectSid", string(inDomain(rid)), "primaryGroupID", "513", "whenCreated", "20200101120000.0Z"}, more...)...)
	if v := e.Attrs["primarygroupid"]; len(v) > 1 {
		e.Attrs["primarygroupid"] = v[1:]
	}
	return e
}

func groupEntry(name string, sid []byte, parents ...string) *Entry {
	e := entry("CN="+name+",CN=Users,"+domain, "objectClass", "group", "sAMAccountName", name, "objectSid", string(sid))
	for _, p := range parents {
		e.add("memberOf", []byte("CN="+p+",CN=Users,"+domain))
	}
	return e
}

// ace is an entry of an access list.
func ace(kind, flags byte, mask uint32, right []byte, who []byte) []byte {
	body := binary.LittleEndian.AppendUint32(nil, mask)
	if kind == 5 || kind == 6 {
		if right == nil {
			body = append(body, 0, 0, 0, 0)
		} else {
			body = append(append(body, 1, 0, 0, 0), right...)
		}
	}
	body = append(body, who...)
	return append(binary.LittleEndian.AppendUint16([]byte{kind, flags}, uint16(4+len(body))), body...)
}

func descriptor(aces ...[]byte) []byte {
	list := bytes.Join(aces, nil)
	sd := binary.LittleEndian.AppendUint32([]byte{1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 20)
	sd = append(sd, 4, 0)
	sd = binary.LittleEndian.AppendUint16(sd, uint16(8+len(list)))
	sd = binary.LittleEndian.AppendUint16(sd, uint16(len(aces)))
	return append(append(sd, 0, 0), list...)
}

var otherRight = bytes.Repeat([]byte{7}, 16)

// goodDomain has nothing to change.
func goodDomain() []*Entry {
	access := descriptor(ace(5, 0, 0x100, copyRight[:], sid(5, 32, 544)), ace(5, 0, 0x100, copyRight[:], inDomain(516)), ace(0, 0, 0xf01ff, nil, sid(5, 18)),
		ace(0, 0, 0xf01ff, nil, inDomain(512)), ace(5, 0, 0x100, otherRight, sid(5, 11)), ace(5, 0x0a, 0x100, nil, inDomain(1200)), ace(6, 0, 0x100, copyRight[:], sid(1, 0)), ace(0, 0, 0x20094, nil, sid(5, 11)))
	return []*Entry{
		entry(domain, "objectClass", "domainDNS", "objectSid", string(sid(5, 21, 1, 2, 3)), "ms-DS-MachineAccountQuota", "0", "nTSecurityDescriptor", string(access)),
		groupEntry("Administrators", sid(5, 32, 544)),
		groupEntry("Domain Admins", inDomain(512), "Administrators"),
		groupEntry("Tier0", inDomain(1300), "Domain Admins"),
		groupEntry("Helpdesk", inDomain(1301)),
		user("krbtgt", 502, 514, "pwdLastSet", ago(90), "servicePrincipalName", "kadmin/changepw"),
		user("chief", 1101, 512, "pwdLastSet", ago(30), "lastLogonTimestamp", ago(5), "memberOf", "CN=Tier0,CN=Users,"+domain),
		user("anna", 1102, 0x10200, "pwdLastSet", ago(900), "lastLogonTimestamp", ago(300)),     // an ordinary person
		user("svc-new", 1103, 512, "pwdLastSet", ago(10), "servicePrincipalName", "HTTP/web"),   // recent
		user("svc-off", 1104, 514, "pwdLastSet", ago(3000), "servicePrincipalName", "HTTP/old"), // disabled
		user("DC1$", 1000, 0x82000, "objectClass", "computer", "primaryGroupID", "516", "pwdLastSet", ago(20)),
		user("gmsa$", 1105, 0x1000, "objectClass", "computer", "objectClass", "msDS-GroupManagedServiceAccount", "pwdLastSet", ago(900), "servicePrincipalName", "HTTP/g"),
	}
}

func build(entries ...*Entry) *Directory {
	d := newDirectory("test")
	guest := false
	d.anonymous = &guest
	for _, e := range entries {
		d.add(e)
	}
	return d
}

func statusOf(t *testing.T, results []Result, id string) Result {
	t.Helper()
	for _, r := range results {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no result %s", id)
	return Result{}
}

func TestGoodDomainPasses(t *testing.T) {
	for _, r := range build(goodDomain()...).Run(now) {
		if r.Status != hostcheck.Pass || r.Fix != "" {
			t.Errorf("%s: %s, %s", r.ID, r.Status, r.Detail)
		}
	}
}

func TestBadSettingsFail(t *testing.T) {
	admin := "CN=Administrators,CN=Users," + domain
	for name, c := range map[string]struct {
		check string
		who   string
		entry *Entry
	}{
		"no pre-authentication":         {"kerberos_preauthentication", "weak", user("weak", 2000, 512|0x400000)},
		"old password of a service":     {"service_password_age", "svc-sql", user("svc-sql", 2000, 512, "servicePrincipalName", "MSSQLSvc/sql", "pwdLastSet", ago(366))},
		"a server with delegation":      {"unconstrained_delegation", "WEB1$", user("WEB1$", 2000, 0x81000, "objectClass", "computer")},
		"a server posing as a DC":       {"unconstrained_delegation", "WEB1$", user("WEB1$", 2000, 0x82000, "objectClass", "computer")},
		"a user with delegation":        {"unconstrained_delegation", "svc-web", user("svc-web", 2000, 0x80200)},
		"password that never expires":   {"admin_password_expires", "boss", user("boss", 2000, 0x10200, "memberOf", admin)},
		"through another group":         {"admin_password_expires", "boss", user("boss", 2000, 0x10200, "memberOf", "cn=tier0,cn=users,"+strings.ToLower(domain))},
		"old password of an admin":      {"admin_password_age", "boss", user("boss", 2000, 512, "memberOf", admin, "pwdLastSet", ago(400))},
		"an admin away for 91 days":     {"unused_administrators", "boss", user("boss", 2000, 512, "memberOf", admin, "lastLogonTimestamp", ago(91))},
		"an admin who never signed in":  {"unused_administrators", "boss", user("boss", 2000, 512, "memberOf", admin)},
		"a backup operator is an admin": {"admin_password_expires", "boss", user("boss", 2000, 0x10200, "memberOf", "CN=Backup Operators,CN=Users,"+domain)},
	} {
		entries := append(goodDomain(), groupEntry("Backup Operators", sid(5, 32, 551)), c.entry)
		r := statusOf(t, build(entries...).Run(now), c.check)
		if r.Status != hostcheck.Fail || r.Fix == "" || strings.Join(r.Accounts, ",") != c.who {
			t.Errorf("%s: %+v", name, r)
		}
	}
	for name, c := range map[string]struct {
		check  string
		change func([]*Entry)
	}{
		"old krbtgt":    {"krbtgt_password_age", func(e []*Entry) { e[5].Attrs["pwdlastset"] = [][]byte{[]byte(ago(181))} }},
		"machine quota": {"machine_account_quota", func(e []*Entry) { e[0].Attrs["ms-ds-machineaccountquota"] = [][]byte{[]byte("10")} }},
		"right to copy": {"directory_replication", func(e []*Entry) {
			e[0].Attrs["ntsecuritydescriptor"] = [][]byte{descriptor(ace(5, 0, 0x100, copyRight[:], inDomain(1102)))}
		}},
		"every right": {"directory_replication", func(e []*Entry) {
			e[0].Attrs["ntsecuritydescriptor"] = [][]byte{descriptor(ace(5, 0, 0x130, nil, inDomain(1102)))}
		}},
		"full control": {"directory_replication", func(e []*Entry) {
			e[0].Attrs["ntsecuritydescriptor"] = [][]byte{descriptor(ace(0, 0, 0x10000000, nil, inDomain(1102)))}
		}},
		"an empty place": {"directory_replication", func(e []*Entry) {
			e[0].Attrs["ntsecuritydescriptor"] = [][]byte{{1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}}
		}},
	} {
		entries := goodDomain()
		c.change(entries)
		r := statusOf(t, build(entries...).Run(now), c.check)
		if r.Status != hostcheck.Fail || c.check == "directory_replication" && !strings.Contains(r.Detail, "anna") && !strings.Contains(r.Detail, "Everyone") {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// What was not read is unknown and never a pass.
func TestMissingFactsAreUnknown(t *testing.T) {
	for name, entries := range map[string][]*Entry{
		"only people": {entry("CN=anna,"+domain, "objectClass", "user", "sAMAccountName", "anna")},
		"no dates, no groups": {entry(domain, "objectClass", "domainDNS", "objectSid", string(sid(5, 21, 1, 2, 3))),
			user("anna", 1102, 512), user("svc", 1103, 512, "servicePrincipalName", "HTTP/x")},
	} {
		d := build(entries...)
		d.active, d.Ordinary = true, true
		for _, r := range d.Run(now) {
			asked := name == "no dates, no groups" && (r.ID == "kerberos_preauthentication" || r.ID == "unconstrained_delegation")
			if r.ID != "anonymous_read" && !asked && r.Status != hostcheck.Unknown {
				t.Errorf("%s: %s is %s: %s", name, r.ID, r.Status, r.Detail)
			}
		}
	}
	d := build(goodDomain()...)
	d.cut, d.anonymous, d.Ordinary = true, nil, true
	for _, r := range d.Run(now) {
		if r.Status == hostcheck.Pass {
			t.Errorf("%s passes although not everything was read", r.ID)
		}
	}
	for _, r := range build().Run(now) {
		if r.ID != "anonymous_read" && (r.Status != hostcheck.Unknown || !strings.Contains(r.Detail, "Active Directory")) {
			t.Errorf("another kind of directory: %+v", r)
		}
	}
}

func TestAccountInTooManyGroups(t *testing.T) {
	e := user("anna", 1102, 512)
	for i := range maxParents + 1 {
		e.add("memberOf", []byte("CN=g"+strconv.Itoa(i)))
	}
	if a := build(e).accounts[0]; !a.partly || len(a.groups) != maxParents {
		t.Errorf("partly %v, %d groups", a.partly, len(a.groups))
	}
}

func TestDamagedAccessListNeverPanics(t *testing.T) {
	good := descriptor(ace(5, 0, 0x100, copyRight[:], inDomain(1102)), ace(0, 0, 0x100, nil, inDomain(1103)))
	for i := range good {
		_, _ = holdersOf(good[:i], copyRight)
		for _, b := range []byte{0, 1, 0x7f, 0xff} {
			changed := bytes.Clone(good)
			changed[i] = b
			_, _ = holdersOf(changed, copyRight)
		}
	}
	if _, err := holdersOf(good[:len(good)-1], copyRight); err == nil {
		t.Error("a list that is cut off was accepted")
	}
}

func ldifOf(entries []*Entry, fold bool) string {
	var b strings.Builder
	b.WriteString("# extended LDIF\n#\nversion: 1\n\n")
	line := func(text string) {
		for fold && len(text) > 40 {
			b.WriteString(text[:40] + "\n ")
			text = text[40:]
		}
		b.WriteString(text + "\n")
	}
	for _, e := range entries {
		line("dn: " + e.DN)
		line("changetype: add")
		for name, values := range e.Attrs {
			for _, v := range values {
				if name == "objectsid" || name == "ntsecuritydescriptor" {
					line(name + ":: " + base64.StdEncoding.EncodeToString(v))
				} else {
					line(name + ": " + string(v))
				}
			}
		}
		b.WriteString("\n")
	}
	return b.String() + "search: 2\nresult: 0 Success\n"
}

func TestReadsExports(t *testing.T) {
	text := ldifOf(append(goodDomain(), user("weak", 2000, 512|0x400000)), true)
	wide := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(strings.ReplaceAll(text, "\n", "\r\n"))) {
		wide = binary.LittleEndian.AppendUint16(wide, u)
	}
	for name, data := range map[string]string{"ldapsearch": text, "ldifde": strings.ReplaceAll(text, "\n", "\r\n"), "ldifde -u": string(wide), "no last empty line": strings.TrimSpace(strings.TrimSuffix(text, "search: 2\nresult: 0 Success\n"))} {
		path := filepath.Join(t.TempDir(), "out.ldf")
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		d, err := ReadExport(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		results := d.Run(now)
		if len(d.Notes) != 0 || d.Name != domain || len(d.accounts) != 8 {
			t.Errorf("%s: %v %q, %d accounts", name, d.Notes, d.Name, len(d.accounts))
		}
		for id, want := range map[string]string{"kerberos_preauthentication": hostcheck.Fail, "directory_replication": hostcheck.Pass, "machine_account_quota": hostcheck.Pass,
			"admin_password_age": hostcheck.Pass, "krbtgt_password_age": hostcheck.Pass, "anonymous_read": hostcheck.Unknown} {
			if r := statusOf(t, results, id); r.Status != want {
				t.Errorf("%s: %s is %s: %s", name, id, r.Status, r.Detail)
			}
		}
	}
	// Without pages, Active Directory sends 1,000 entries and then this.
	limited, err := readLDIF(strings.NewReader(strings.Replace(text, "result: 0 Success", "result: 4 Size limit exceeded", 1)), "x")
	if err != nil || len(limited.Notes) != 1 || !strings.Contains(limited.Notes[0], "4 Size limit exceeded") {
		t.Fatalf("%v %+v", err, limited)
	}
	if r := statusOf(t, limited.Run(now), "machine_account_quota"); r.Status != hostcheck.Unknown {
		t.Errorf("a file that was cut off passes: %+v", r)
	}
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("from another file"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := readLDIF(strings.NewReader("dn: CN=a,"+domain+"\nsAMAccountName:< file://"+secret+"\nuserAccountControl: 512\nobjectClass: user\nno colon\nobjectSid:: !!\n"), "x")
	if err != nil || len(d.Notes) != 3 || len(d.accounts) != 1 || strings.Contains(d.accounts[0].name, "another file") {
		t.Errorf("%v %+v", err, d)
	}
	if r := statusOf(t, d.Run(now), "kerberos_preauthentication"); r.Status != hostcheck.Unknown {
		t.Errorf("a file with damaged lines passes: %+v", r)
	}
	for _, text := range []string{"", "hello", "<html>\n</html>", "version: 1\n\n\n", "dn: CN=a\nchangetype: modify\nadd: x\n\n"} {
		if _, err := readLDIF(strings.NewReader(text), "x"); err == nil {
			t.Errorf("%q was read", text)
		}
	}
	if d, err := readLDIF(strings.NewReader("dn: uid=a,dc=x\nobjectClass: inetOrgPerson\nuid: a\n"), "x"); err != nil || d.active {
		t.Errorf("another directory: %v", err)
	}
}

func TestSmallParts(t *testing.T) {
	for text, want := range map[string]string{"S-1-5-32-544": string(sid(5, 32, 544)), "S-1-5-18": string(sid(5, 18)), "": "\x01\x05short"} {
		if got := sidText([][]byte{[]byte(want)}); got != text {
			t.Errorf("%q, want %q", got, text)
		}
	}
	for text, never := range map[string]bool{"0": true, fmt.Sprint(int64(math.MaxInt64)): true, "133500000000000000": false} {
		if s := fileTime(entry("", "x", text), "x"); !s.known || s.at.IsZero() != never {
			t.Errorf("%s: %+v", text, s)
		}
	}
	for _, text := range []string{"", "-5", "soon", "99999999999999999999"} {
		if s := fileTime(entry("", "x", text), "x"); s.known {
			t.Errorf("%q is a time: %+v", text, s)
		}
	}
	if e := entry("", "memberOf;range=0-1499", "a"); !e.Partial || e.text("memberof") != "a" {
		t.Errorf("a cut list: %+v", e)
	}
	if e := entry("", "memberOf;range=1500-*", "a"); e.Partial {
		t.Error("the last part of a list")
	}
}

// ordinaryDomain is the good domain without the two habits of anna.
func ordinaryDomain(more ...*Entry) *Directory {
	entries := goodDomain()
	entries[0].add("maxPwdAge", []byte("-36288000000000"))
	entries[7] = user("anna", 1102, 512, "pwdLastSet", ago(900), "lastLogonTimestamp", ago(89))
	entries[8].add("lastLogonTimestamp", []byte(ago(3)))
	d := build(append(entries, more...)...)
	d.Ordinary = true
	return d
}

func TestOrdinaryAccountsAreOnlyLookedAtWhenAsked(t *testing.T) {
	d := build(goodDomain()...)
	if got := len(d.Run(now)); got != len(checks) {
		t.Errorf("%d results without the option", got)
	}
	for _, r := range ordinaryDomain().Run(now) {
		if r.Status != hostcheck.Pass || r.Fix != "" {
			t.Errorf("%s: %s, %s", r.ID, r.Status, r.Detail)
		}
	}
}

func TestUnusedAccounts(t *testing.T) {
	admin := "CN=Administrators,CN=Users," + domain
	young := user("new", 2000, 512)
	young.Attrs["whencreated"] = [][]byte{[]byte(now.AddDate(0, 0, -29).Format("20060102150405") + ".0Z")}
	undated := user("x", 2000, 512)
	delete(undated.Attrs, "whencreated")
	cut := user("x", 2000, 512)
	cut.Partial = true
	for name, c := range map[string]struct {
		entry       *Entry
		status, who string
		says        string
	}{
		"used 89 days ago":                 {user("x", 2000, 512, "lastLogonTimestamp", ago(89)), hostcheck.Pass, "", "more than 104 days"},
		"the date can be 14 days late":     {user("x", 2000, 512, "lastLogonTimestamp", ago(100)), hostcheck.Unknown, "", "1 more accounts"},
		"too old also when it is late":     {user("x", 2000, 512, "lastLogonTimestamp", ago(105)), hostcheck.Fail, "x", "up to 14 days late"},
		"never, for a long time":           {user("x", 2000, 512), hostcheck.Fail, "x", "or never"},
		"never, and the date is zero":      {user("x", 2000, 512, "lastLogonTimestamp", "0"), hostcheck.Fail, "x", "or never"},
		"never, but new":                   {young, hostcheck.Pass, "", ""},
		"never, and nobody knows its age":  {undated, hostcheck.Unknown, "", "does not say enough about 1"},
		"maybe an administrator":           {cut, hostcheck.Unknown, "", "does not say enough about 1"},
		"disabled":                         {user("x", 2000, 514), hostcheck.Pass, "", ""},
		"a computer":                       {user("X$", 2000, 0x1000, "objectClass", "computer"), hostcheck.Pass, "", ""},
		"an administrator is named before": {user("x", 2000, 512, "memberOf", admin), hostcheck.Pass, "", ""},
	} {
		r := statusOf(t, ordinaryDomain(c.entry).Run(now), "unused_accounts")
		if r.Status != c.status || strings.Join(r.Accounts, ",") != c.who || !strings.Contains(r.Detail, c.says) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// The domain can set another delay, or write no date at all.
	for days, want := range map[string]string{"30": hostcheck.Unknown, "5": hostcheck.Fail, "0": hostcheck.Unknown, "-1": hostcheck.Fail, "soon": hostcheck.Fail} {
		d := ordinaryDomain(user("x", 2000, 512, "lastLogonTimestamp", ago(110)))
		first := goodDomain()[0]
		first.add("msDS-LogonTimeSyncInterval", []byte(days))
		d.domainSID = ""
		d.add(first)
		if r := statusOf(t, d.Run(now), "unused_accounts"); r.Status != want {
			t.Errorf("a delay of %s days: %+v", days, r)
		}
	}
}

func TestPeoplePasswordsThatNeverExpire(t *testing.T) {
	with := func(age string, more ...*Entry) Result {
		d := ordinaryDomain(more...)
		d.expiry = readExpiry(age)
		return statusOf(t, d.Run(now), "people_password_expires")
	}
	marked := user("x", 2000, 0x10200)
	for name, c := range map[string]struct {
		got               Result
		status, who, says string
	}{
		"marked":                         {with("-36288000000000", marked), hostcheck.Fail, "x", "1 ordinary people"},
		"marked, and no word of policy":  {with("", marked), hostcheck.Fail, "x", "1 ordinary people"},
		"a service":                      {with("-36288000000000", user("x", 2000, 0x10200, "servicePrincipalName", "HTTP/x")), hostcheck.Pass, "", ""},
		"disabled":                       {with("-36288000000000", user("x", 2000, 0x10202)), hostcheck.Pass, "", ""},
		"the policy is not in the file":  {with(""), hostcheck.Unknown, "", "does not say whether"},
		"the policy is zero":             {with("0"), hostcheck.Fail, "", "sets no maximum age"},
		"the policy is the least number": {with("-9223372036854775808", marked), hostcheck.Fail, "x", "Also, 1 ordinary people"},
	} {
		if c.got.Status != c.status || strings.Join(c.got.Accounts, ",") != c.who || !strings.Contains(c.got.Detail, c.says) {
			t.Errorf("%s: %+v", name, c.got)
		}
	}
}
