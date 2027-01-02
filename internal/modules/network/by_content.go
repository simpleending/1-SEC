package network

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// checkByContent gives a plain connection or flow record to the rules for what
// it carries. Many sensors use one record type for name lookups, sign-ins and
// file sharing alike.
func (g *Guardian) checkByContent(event *core.SecurityEvent) {
	if getStringDetail(event, "domain") != "" && getStringDetail(event, "query_type") != "" {
		g.handleDNSEvent(event)
	}
	// Automation signs in to all servers with an SSH key; Windows sign-ins carry
	// the stolen hashes and tickets.
	switch strings.ToLower(getStringDetail(event, "auth_protocol")) {
	case "ntlm", "ntlmv1", "ntlmv2", "kerberos", "negotiate":
		g.handleLateralMovementEvent(event, true)
	default:
		if found, _ := replication(event); found || getStringDetail(event, "ticket_type") != "" {
			g.handleLateralMovementEvent(event, true)
		} else {
			g.learnController(event)
			g.checkTunnel(event)
		}
	}
	g.checkHalfOpen(event)
	g.checkReach(event)
	if getFloatDetail(event, "amplification_factor") >= 10 && g.once("reflection "+event.DestIP, 10*time.Minute) {
		g.handleAmplificationEvent(event)
	}
	g.checkForcedLogin(event)
	protocol := strings.ToLower(getStringDetail(event, "protocol"))
	if protocol == "tcp" && unanswered(event) && event.DestIP != "" && !onInternet(event.DestIP) {
		g.handlePortScanEvent(event)
	}
	if protocol == "icmp" && onInternet(event.DestIP) && getIntDetail(event, "bytes_out") >= bigPing &&
		g.pings.count(event.SourceIP+" "+event.DestIP) == manyBigPings {
		g.raiseAlert(event, core.SeverityHigh,
			"Data Hidden In Pings",
			fmt.Sprintf("%s sent %d pings of %d bytes or more to %s within an hour. Normal pings are small. Programs hide data in them because few firewalls look inside. MITRE ATT&CK T1095.",
				event.SourceIP, manyBigPings, bigPing, event.DestIP),
			"icmp_tunnel")
	}
}

var (
	// forcesLogin names calls that make a server sign in somewhere else.
	forcesLogin = regexp.MustCompile(`(?i)\b(EfsRpc(OpenFileRaw|EncryptFileSrv|DecryptFileSrv|QueryUsersOnFile|QueryRecoveryAgents|AddUsersToFile|FileKeyInfo|DuplicateEncryptionInfoFile)|RpcRemoteFindFirstPrinterChangeNotification\w*|NetrDfs(Add|Remove)StdRoot|PetitPotam|DFSCoerce|PrinterBug|ShadowCoerce)\b`)
	certPages   = regexp.MustCompile(`(?i)\bcert(srv|fnsh|rqxt)\b|/certenroll\b`)
)

// checkForcedLogin reports the two halves of a relayed sign-in: a call that
// makes a server sign in, and a computer account that arrives with NTLM at the
// web page that gives out certificates. Computers themselves use Kerberos there.
func (g *Guardian) checkForcedLogin(event *core.SecurityEvent) {
	service, user := getStringDetail(event, "service_name")+" "+getStringDetail(event, "path"), getStringDetail(event, "username")
	if call := forcesLogin.FindString(service + " " + getStringDetail(event, "operation")); call != "" && g.once("coerce "+event.SourceIP+" "+event.DestIP, time.Hour) {
		report, severity := event, core.SeverityHigh
		if strings.HasPrefix(strings.ToLower(call), "rpcremotefind") { // every computer that uses a shared printer
			observed := *event
			observed.ObservationOnly = true
			report, severity = &observed, core.SeverityLow
		}
		g.raiseAlert(report, severity,
			"Server Is Forced To Sign In",
			fmt.Sprintf("%s called %s on %s. This makes the server send its own sign-in to another computer, which can pass it on. Install the Windows updates and block this call. MITRE ATT&CK T1187.", event.SourceIP, call, event.DestIP),
			"forced_login")
	}
	if strings.HasPrefix(strings.ToLower(getStringDetail(event, "auth_protocol")), "ntlm") && strings.HasSuffix(user, "$") && certPages.MatchString(service) && g.once("certificate "+event.SourceIP+" "+event.DestIP+" "+user, time.Hour) {
		g.raiseAlert(event, core.SeverityCritical,
			"Passed-on Sign-in Asks For A Certificate",
			fmt.Sprintf("%s signed in as the computer %q with NTLM at the certificate page of %s. With that certificate it can act as this computer. Revoke the certificate and turn NTLM off on that page. MITRE ATT&CK T1557.001, T1649.", event.SourceIP, user, event.DestIP),
			"certificate_relay")
	}
}

// unanswered reports a finished connection without a reply. A record written
// when the connection opens has no bytes yet either, so that alone says nothing.
func unanswered(event *core.SecurityEvent) bool {
	if fromNetworkSensor(event) { // it knows, also when a check by a load balancer carried no data
		return neverOpened.MatchString(getStringDetail(event, "state"))
	}
	_, reported := event.Details["bytes_in"]
	if !reported || getIntDetail(event, "bytes_in") != 0 || event.Type == "connection_established" {
		return false
	}
	return getIntDetail(event, "bytes_out") > 0 || getIntDetail(event, "duration_ms") > 0 ||
		failedState.MatchString(getStringDetail(event, "state")+" "+getStringDetail(event, "status"))
}

var failedState = regexp.MustCompile(`(?i)\b(s0|rej|rst\w*|reset|refused|time(d[ _-]?)?out|failed|syn[ _-]?sent|unanswered|closed)\b`)

// backupJob names the programs whose work it is to send a lot away.
var backupJob = regexp.MustCompile(`(?i)\b(veeam\w*|backup\w*|restic|borg\w*|duplicacy|duplicati|acronis\w*|commvault\w*|rubrik\w*|cohesity\w*|carbonite|backblaze)\b|backup[_-]?(job|copy)`)

var (
	backupHost    = regexp.MustCompile(`(?i)(^|[.-])(\w*backups?|bkp|offsite)([.-])`)
	backupAccount = regexp.MustCompile(`(?i)(^|[\W_])(\w*backup|bkp|veeam|restic|borg|duplicati|rubrik|commvault|cohesity)([\W_]|$)`)
)

// ownBackup needs two marks: the account that sends is a backup account and the
// place is named as a backup service. The name of the program does not count:
// thieves use ordinary backup programs to carry data away.
func ownBackup(event *core.SecurityEvent) bool {
	host, account := getStringDetail(event, "dest_host"), getStringDetail(event, "username")
	return len(host) <= 253 && len(account) <= 300 && backupHost.MatchString(host) && backupAccount.MatchString(account)
}

const (
	bigPing      = 512
	manyBigPings = 60
	bigUpload    = 5 << 30
	usualUpload  = 1 << 30
	farMore      = 3 // times the largest day before
)

// checkUpload reports a lot of data sent to a place that nobody here sends much
// to. Backups go to the same place every day and stay quiet.
func (g *Guardian) checkUpload(event *core.SecurityEvent) {
	sent := getFloatDetail(event, "bytes_out")
	_, out := event.Details["bytes_out"]
	_, in := event.Details["bytes_in"]
	if !out && !in { // the sender does not tell the directions apart
		sent = getFloatDetail(event, "bytes_transferred")
	}
	if sent <= 0 || event.SourceIP == "" || onInternet(event.SourceIP) || !onInternet(event.DestIP) {
		return
	}
	place := uploadPlace(getStringDetail(event, "dest_host"), event.DestIP)
	if total := g.uploads.record(event.SourceIP, place, sent); total > 0 {
		severity := core.SeverityMedium
		if isCommonDomain(place) || backupJob.MatchString(getStringDetail(event, "service_name")) || ownBackup(event) {
			severity = core.SeverityLow
		}
		g.raiseAlert(event, severity,
			"Large Upload To A New Place",
			fmt.Sprintf("%s sent %.1f GB to %s within a day, far more than any computer here sent there before. Check who started it. MITRE ATT&CK T1048.",
				event.SourceIP, total/(1<<30), place),
			"large_upload")
	}
}

// uploadPlace names the owner of a destination. Large services change their
// addresses all the time but keep their name or their network.
func uploadPlace(host, address string) string {
	if parts := strings.Split(strings.ToLower(strings.Trim(host, ".")), "."); len(parts) >= 2 {
		if _, err := netip.ParseAddr(host); err != nil {
			name := registeredName(parts)
			for i := len(parts) - 1; i >= 0; i-- {
				if parts[i] == name {
					return strings.Join(parts[i:], ".")
				}
			}
		}
	}
	a, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	bits := 16
	if a = a.Unmap(); a.Is6() {
		bits = 32
	}
	network, _ := a.Prefix(bits)
	return network.String()
}

type uploadWatch struct {
	mu     sync.Mutex
	began  time.Time
	usual  *lru.Cache[string, *usualPlace]
	recent *lru.Cache[[2]string, *upload]
}

// usualPlace knows the most that one computer sent there in a day.
type usualPlace struct {
	since         time.Time // start of the current day
	before, today float64
}

type upload struct {
	since    time.Time
	bytes    float64
	reported bool
}

func newUploadWatch() *uploadWatch {
	usual, _ := lru.New[string, *usualPlace](8192)
	recent, _ := lru.New[[2]string, *upload](16384)
	// Round(0) keeps only the clock of the wall: the other one stands still while a laptop sleeps.
	return &uploadWatch{began: time.Now().Round(0), usual: usual, recent: recent}
}

// record returns the day's total once, when it becomes large. It stays silent
// for the first day, while the usual places are not known yet.
func (w *uploadWatch) record(source, place string, sent float64) float64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now().Round(0)
	key := [2]string{source, place}
	u, ok := w.recent.Get(key)
	if !ok || now.Sub(u.since) > 24*time.Hour {
		u = &upload{since: now}
		w.recent.Add(key, u)
	}
	u.bytes += sent
	p, known := w.usual.Get(place)
	if !known && u.bytes >= usualUpload {
		p = &usualPlace{since: now}
		w.usual.Add(place, p)
	}
	if p != nil {
		if now.Sub(p.since) > 24*time.Hour {
			p.since, p.before, p.today = now, max(p.before, p.today), 0
		}
		p.today = max(p.today, u.bytes)
	}
	if u.reported || u.bytes < bigUpload || u.bytes <= farMore*p.before || now.Sub(w.began) < 24*time.Hour {
		return 0
	}
	u.reported = true
	return u.bytes
}

// hourly counts how often something happened within an hour.
type hourly struct {
	mu   sync.Mutex
	span time.Duration // an hour unless set
	seen *lru.Cache[string, *hourCount]
}

type hourCount struct {
	since time.Time
	n     int
}

func newHourly() *hourly {
	seen, _ := lru.New[string, *hourCount](8192)
	return &hourly{seen: seen}
}

func (h *hourly) count(key string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.seen.Get(key)
	if !ok || time.Since(c.since) > cmp.Or(h.span, time.Hour) {
		c = &hourCount{since: time.Now()}
		h.seen.Add(key, c)
	}
	c.n++
	return c.n
}

// toldOf reports that once was true for this key in the given time.
func (g *Guardian) toldOf(key string, within time.Duration) bool {
	g.onceMu.Lock()
	defer g.onceMu.Unlock()
	last, ok := g.reported.Peek(key)
	return ok && time.Since(last) < within
}

// once is true the first time and then again only after the given time.
func (g *Guardian) once(key string, every time.Duration) bool {
	g.onceMu.Lock()
	defer g.onceMu.Unlock()
	if last, ok := g.reported.Get(key); ok && time.Since(last) < every {
		return false
	}
	g.reported.Add(key, time.Now())
	return true
}
