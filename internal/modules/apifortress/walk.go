package apifortress

// Many applications put the number of a record only into the web address. Who
// counts through them reads the records of other people.

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	walkStep = 100 // records, checked again at every further hundred
	walkMost = 300
)

var (
	// privateRecords are collections whose entries belong to one person or
	// firm. Products and articles are for everyone and are not listed.
	privateRecords = regexp.MustCompile(`(?i)^(invoices?|orders?|users?|accounts?|customers?|clients?|members?|profiles?|documents?|files?|attachments?|messages?|conversations?|payments?|transactions?|statements?|receipts?|tickets?|patients?|records?|policies|policy|claims?|contracts?|employees?|bookings?|reservations?|shipments?|addresses|cards?|subscriptions?|applications?|cases?|loans?|payslips?|prescriptions?|appointments?|reports?|quotes?|contacts?|candidates?|students?|rechnung(en)?|bestellung(en)?|kunden?|factures?|commandes?|facturas?|pedidos?|clientes?|fatture|ordini)$`)
	// recordNumber is 4711, INV-2026-4711 or 4711.pdf.
	recordNumber = regexp.MustCompile(`(?i)^([a-z]{1,6}[-_](\d{4}[-_])?)?(\d{1,15})(\.(pdf|json|xml|csv|html?))?$`)
	idParameter  = regexp.MustCompile(`(?i)^(id|no|num|number|doc|file|([a-z]{2,20})[_-]?(id|no|nr|number))$`)
	staffRole    = regexp.MustCompile(`(?i)\b(admin\w*|staff|support|agent|operator|auditor|employee|backoffice|back[_-]office)\b`)
)

// numberedRecord finds the collection and the record number of a request that
// names them only in the web address.
func numberedRecord(path, query string) (collection string, number int, ok bool) {
	if len(path) > 500 || len(query) > 500 {
		return "", 0, false
	}
	path, inPath, _ := strings.Cut(path, "?")
	if query == "" {
		query = inPath
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i := len(parts) - 1; i > 0; i-- {
		if m := recordNumber.FindStringSubmatch(parts[i]); m != nil && privateRecords.MatchString(parts[i-1]) {
			n, err := strconv.Atoi(m[3])
			return strings.ToLower(strings.Join(parts[:i], "/")), n, err == nil
		}
	}
	values, err := url.ParseQuery(strings.TrimPrefix(query, "?"))
	if err != nil {
		return "", 0, false
	}
	named := privateRecords.MatchString(parts[len(parts)-1])
	for name, list := range values {
		m := idParameter.FindStringSubmatch(name)
		if m == nil || len(list) == 0 || !named && !privateRecords.MatchString(m[2]) {
			continue
		}
		if n := recordNumber.FindStringSubmatch(list[0]); n != nil {
			number, err := strconv.Atoi(n[3])
			return strings.ToLower(path + "?" + name), number, err == nil
		}
	}
	return "", 0, false
}

type walkWatch struct {
	mu   sync.Mutex
	seen *lru.Cache[string, *walk]
}

type walk struct {
	since    time.Time
	numbers  map[int]bool // at most walkMost
	reported bool
}

func newWalkWatch() *walkWatch {
	seen, _ := lru.New[string, *walk](4096)
	return &walkWatch{seen: seen}
}

// add is true once an hour, when the records are many and mostly neighbours.
// A customer's own records lie far apart among those of everyone else.
func (w *walkWatch) add(who string, number int) (count int, walking bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.seen.Get(who)
	if !ok || time.Since(r.since) > time.Hour {
		r = &walk{since: time.Now(), numbers: map[int]bool{}}
		w.seen.Add(who, r)
	}
	if r.reported || len(r.numbers) >= walkMost || r.numbers[number] {
		return 0, false
	}
	r.numbers[number] = true
	if len(r.numbers)%walkStep != 0 {
		return 0, false
	}
	near := 0
	for n := range r.numbers {
		if r.numbers[n-1] || r.numbers[n+1] || r.numbers[n-2] || r.numbers[n+2] {
			near++
		}
	}
	if near*5 < len(r.numbers)*4 {
		return 0, false
	}
	r.reported = true
	return len(r.numbers), true
}

func (f *Fortress) checkRecordWalk(event *core.SecurityEvent, path, userID string, status int) {
	if status < 200 || status > 299 || getStringDetail(event, "resource_id") != "" {
		return // with a resource ID the record rules judge it
	}
	collection, number, ok := numberedRecord(path, getStringDetail(event, "query"))
	if !ok {
		return
	}
	who := userID
	if who == "" {
		who = getStringDetail(event, "username")
	}
	key := who
	if userID == "" {
		key = strings.ToLower(who) // a name can be typed in many ways
	}
	if key == "" {
		who, key = "An unnamed caller", core.AddressKey(event.SourceIP)
	}
	if key == "" {
		return
	}
	count, walking := f.walks.add(truncateStr(key, 200)+"\x00"+collection, number)
	if !walking {
		return
	}
	severity, note := core.SeverityHigh, ""
	switch {
	case ownRecords(event, userID, status):
		severity, note = core.SeverityLow, " The key was made for exactly these records."
	case core.OwnTestRun(event):
		severity, note = core.SeverityLow, " This is a test tool against a test system."
	case staffRole.MatchString(getStringDetail(event, "user_role")) && privateSender(event.SourceIP):
		severity, note = core.SeverityLow, " The caller has a staff role and works from inside."
	case privateSender(event.SourceIP):
		// Many a nightly job reads every record. The second time it is a habit.
		if !f.walkHabits.Add(truncateStr(key, 200)+"\x00"+collection, "x") {
			return
		}
		severity, note = core.SeverityMedium, " The caller is inside. A job that does this again is not reported for a month."
	}
	f.raiseAlert(event, severity,
		"Numbered Records Read One After Another [API1:2023]",
		fmt.Sprintf("%s read %d neighbouring records under /%s from %s, and the server gave each one. If they are not all this caller's own, check on the server who may read each record. MITRE ATT&CK T1213, OWASP API1.%s", truncateStr(who, 100), count, truncateStr(collection, 200), event.SourceIP, note),
		"bola")
}

func privateSender(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && (a.Unmap().IsPrivate() || a.IsLoopback())
}
