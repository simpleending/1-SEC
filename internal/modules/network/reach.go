package network

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	manyHalfOpen   = 100 // never completed connections from one outside address in a minute
	manyReached    = 50  // computers that one computer opens for administration
	reachWindow    = 10 * time.Minute
	routineDays    = 2 // earlier days with the same work
	controllerUses = 3 // computers that asked it for Kerberos tickets
)

// reachWatch remembers who reaches many computers, who keeps a way out open and
// which computers hand out Kerberos tickets.
type reachWatch struct {
	mu          sync.Mutex
	sources     *lru.Cache[string, *reachRecord]
	tunnels     *lru.Cache[string, tunnel]
	controllers *lru.Cache[string, map[string]bool] // at most controllerUses clients
}

type reachRecord struct {
	since, last time.Time
	targets     map[string]bool // at most manyReached
	rollout     int             // of those, copies by the software distribution
	days        int             // separate days on which it reached that many
}

type tunnel struct {
	at   time.Time
	name string
}

func newReachWatch() *reachWatch {
	sources, _ := lru.New[string, *reachRecord](8192)
	tunnels, _ := lru.New[string, tunnel](4096)
	controllers, _ := lru.New[string, map[string]bool](1024)
	return &reachWatch{sources: sources, tunnels: tunnels, controllers: controllers}
}

// add returns how many days before today the source did the same, once, when it
// reaches manyReached computers. allRollout is true when every one of them got
// a copy from the software distribution.
func (w *reachWatch) add(source, target string, rollout bool) (earlier int, allRollout, many bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	r, ok := w.sources.Get(source)
	if !ok {
		r = &reachRecord{}
		w.sources.Add(source, r)
	}
	if now.Sub(r.since) > reachWindow {
		r.since, r.targets, r.rollout = now, map[string]bool{}, 0
	}
	if len(r.targets) >= manyReached || r.targets[target] {
		return 0, false, false
	}
	r.targets[target] = true
	if rollout {
		r.rollout++
	}
	if len(r.targets) < manyReached || !r.last.IsZero() && now.Sub(r.last) < 20*time.Hour {
		return 0, false, false
	}
	if now.Sub(r.last) > 14*24*time.Hour {
		r.days = 0
	}
	earlier = r.days
	r.days, r.last = r.days+1, now
	return earlier, r.rollout >= manyReached, true
}

var (
	distributionName    = regexp.MustCompile(`(?i)(^|[\W_])(sccm|mecm|configmgr|intune|wsus|pdq[ _-]?deploy|ansible|puppet|saltstack|tanium|bigfix|ivanti|landesk|desktop[ _-]?central|automox|software[ _-]?(distribution|deployment|center)|patch[ _-]?(distribution|deployment|management))([\W_]|$)`)
	distributionAccount = regexp.MustCompile(`(?i)^([\w.-]{1,64}\\)?(svc|sa|srv|service)[-_.]?(sccm|mecm|configmgr|intune|wsus|pdq|deploy|ansible|puppet|salt|tanium|bigfix|ivanti|patch|software)[\w.-]{0,32}\$?(@[\w.-]{1,128})?$`)
)

// rolloutCopy is one copy that the software distribution sends out: it is named
// by the sensor, signs in with its own service account and Kerberos, and sends
// more than it reads. A worm mostly has none of this.
func rolloutCopy(event *core.SecurityEvent) bool {
	name := getStringDetail(event, "service_name") + " " + getStringDetail(event, "process_name")
	user := getStringDetail(event, "username")
	return len(name) <= 300 && len(user) <= 256 && distributionName.MatchString(name) && distributionAccount.MatchString(user) &&
		strings.EqualFold(getStringDetail(event, "auth_protocol"), "kerberos") &&
		getFloatDetail(event, "bytes_out") > 2*getFloatDetail(event, "bytes_in")
}

func (w *reachWatch) opened(source, name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tunnels.Add(source, tunnel{at: time.Now(), name: name})
}

func (w *reachWatch) tunnelOf(source string) (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	t, ok := w.tunnels.Get(source)
	return t.name, ok && time.Since(t.at) < 24*time.Hour
}

func (w *reachWatch) asked(controller, client string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	clients, ok := w.controllers.Get(controller)
	if !ok {
		clients = map[string]bool{}
		w.controllers.Add(controller, clients)
	}
	if len(clients) < controllerUses {
		clients[client] = true
	}
}

func (w *reachWatch) controller(address string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	clients, ok := w.controllers.Get(address)
	return ok && len(clients) >= controllerUses
}

func connectionRecord(event *core.SecurityEvent) bool {
	return event.Type == "network_connection" || event.Type == "connection_established" || event.Type == "network_flow"
}

// Windows work between computers: file sharing, remote calls, remote desktop,
// remote shells and telnet. SSH is left out, as automation uses it on all hosts.
var adminPorts = map[int]bool{23: true, 135: true, 139: true, 445: true, 3389: true, 5985: true, 5986: true}

// checkReach reports one inside computer that opens such a service on very many
// others, as worms and people who look for open shares do. A scanner or a
// management server that did the same on earlier days is only recorded.
func (g *Guardian) checkReach(event *core.SecurityEvent) {
	port := getIntDetail(event, "dest_port")
	if !connectionRecord(event) || !adminPorts[port] || event.SourceIP == "" || event.DestIP == "" || onInternet(event.SourceIP) || onInternet(event.DestIP) {
		return
	}
	earlier, rollout, many := g.reach.add(event.SourceIP, event.DestIP, rolloutCopy(event))
	if !many || g.toldOf(sweepKey(event.SourceIP, port), 10*time.Minute) {
		return // the same sweep was told as a scan
	}
	severity := core.SeverityHigh
	// A scanner is named by the sensor's own configuration and signs in as no
	// person. One of the two alone is too easy to imitate.
	service := getStringDetail(event, "service_name")
	if earlier >= routineDays || rollout || len(service) <= 200 && scannerService.MatchString(service) && getStringDetail(event, "username") == "" {
		severity = core.SeverityLow
	}
	g.raiseAlert(event, severity,
		"One Computer Reaches Very Many Others",
		fmt.Sprintf("%s connected to %d computers on port %d within ten minutes. Worms and intruders who look for open file shares do this; so do scanners and management servers. MITRE ATT&CK T1135, T1021.",
			event.SourceIP, manyReached, port),
		"share_sweep")
}

var scannerService = regexp.MustCompile(`(?i)\b(nessus|qualys|openvas|greenbone|nexpose|insightvm|tenable|lansweeper|runzero|vuln(erability)?[ _-]?scan\w*)`)

var halfOpenState = regexp.MustCompile(`(?i)\b(syn_without_ack|half[ _-]?open|syn[ _-]?(sent|flood|only)|s0|incomplete[ _-]handshake)\b`)

// checkHalfOpen reports an outside address that starts very many connections and
// completes none. The sensor's note counts, or the connection state.
func (g *Guardian) checkHalfOpen(event *core.SecurityEvent) {
	// A connection that carried data was completed, whatever a note says.
	if !onInternet(event.SourceIP) || getIntDetail(event, "bytes_in") > 200 || getIntDetail(event, "bytes_out") > 200 {
		return
	}
	said := getStringDetail(event, "state") + " " + getStringDetail(event, "tcp_flags") + " " + core.DetailList(event, "packet_anomalies", " ")
	if list, ok := event.Details["packet_anomalies"].([]string); ok {
		said += " " + strings.Join(list, " ")
	}
	if len(said) > 1000 {
		said = said[:1000]
	}
	if !halfOpenState.MatchString(said) || g.halfOpen.count(event.SourceIP) != manyHalfOpen || !g.once("half-open "+event.SourceIP, time.Hour) {
		return
	}
	g.raiseAlert(event, core.SeverityHigh,
		"Flood Of Half-open Connections",
		fmt.Sprintf("%s started %d connections within a minute and completed none of them, the latest to %s. This is a port scan or a SYN flood. MITRE ATT&CK T1046, T1499.001.",
			event.SourceIP, manyHalfOpen, event.DestIP),
		"half_open_flood")
}

var (
	// tunnelProgram and tunnelHost name tools and services that let the outside
	// come in through a connection made from inside.
	tunnelProgram = regexp.MustCompile(`(?i)reverse[ _-]?(tunnel|ssh|shell)|\b(ngrok|chisel|frpc|cloudflared|localtonet|pinggy|serveo|localtunnel|playit|rathole|zrok)\b`)
	tunnelHost    = regexp.MustCompile(`(?i)(^|\.)(ngrok(-free)?\.(io|app|dev)|ngrok\.com|trycloudflare\.com|serveo\.net|localtunnel\.me|loca\.lt|localhost\.run|localtonet\.com|pinggy\.(io|link)|bore\.pub|playit\.gg|portmap\.io)\.?$`)
	remoteControl = map[int]bool{22: true, 135: true, 445: true, 3389: true, 5985: true, 5986: true}
)

// checkTunnel reports a computer with an open tunnel that then takes control of
// another inside computer: whoever is at the far end moves through it.
func (g *Guardian) checkTunnel(event *core.SecurityEvent) {
	if event.SourceIP == "" || onInternet(event.SourceIP) {
		return
	}
	if onInternet(event.DestIP) {
		name := getStringDetail(event, "service_name") + " " + getStringDetail(event, "process_name")
		host := getStringDetail(event, "dest_host")
		if len(name) > 300 {
			name = name[:300]
		}
		if len(host) <= 253 && (tunnelHost.MatchString(host) || tunnelProgram.MatchString(name)) {
			g.reach.opened(event.SourceIP, strings.TrimSpace(host+" "+name))
		}
		return
	}
	remote := remoteControl[getIntDetail(event, "dest_port")] || event.Type == "rdp_connection" || event.Type == "ssh_connection" || event.Type == "winrm_connection" || event.Type == "psexec" || event.Type == "wmi_exec"
	if !remote || event.DestIP == "" || event.DestIP == event.SourceIP {
		return
	}
	name, open := g.reach.tunnelOf(event.SourceIP)
	if !open || !g.once("tunnel "+event.SourceIP+" "+event.DestIP, 24*time.Hour) {
		return
	}
	g.raiseAlert(event, core.SeverityHigh,
		"Remote Control Through A Tunnel",
		fmt.Sprintf("%s keeps a tunnel to the internet open (%s) and then connected to %s for remote control. Someone outside can reach your network this way. MITRE ATT&CK T1572, T1021.",
			event.SourceIP, name, event.DestIP),
		"tunnel_remote_access")
}

// replicationCall is the request that copies the directory with its passwords,
// also as the right that allows it.
var replicationCall = regexp.MustCompile(`(?i)\b(dcsync|drs_replication|(IDL_)?(DRS|Ds)_?GetNCChanges|DS-Replication-Get-Changes(-All|-In-Filtered-Set)?|1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c|T1003\.006)\b`)

// learnController notes which computers others ask for Kerberos tickets.
func (g *Guardian) learnController(event *core.SecurityEvent) {
	if event.SourceIP == "" || event.DestIP == "" || event.SourceIP == event.DestIP || onInternet(event.DestIP) {
		return
	}
	if getIntDetail(event, "dest_port") == 88 || event.Type == "kerberos_event" {
		g.reach.asked(event.DestIP, event.SourceIP)
	}
}

// controllerAtWork is one domain controller copying from another, which network
// records show all day: it signs with its own computer account, if it is named.
func (g *Guardian) controllerAtWork(event *core.SecurityEvent) bool {
	user := getStringDetail(event, "username")
	return (connectionRecord(event) || event.Type == "network_request") && (user == "" || strings.HasSuffix(user, "$")) && g.reach.controller(event.SourceIP)
}

// namedAsController is a computer account named like the controller it copies
// from, such as DC02$ and dc01. A record without that name counts when the
// account is plainly a controller's and both addresses are inside. Before this
// engine has seen who is a controller, that is only recorded: a thief with a
// controller's own account looks alike.
func namedAsController(event *core.SecurityEvent) bool {
	user, computer := strings.CutSuffix(strings.ToLower(getStringDetail(event, "username")), "$")
	host, _, _ := strings.Cut(strings.ToLower(getStringDetail(event, "dest_host")), ".")
	role := func(name string) string { return strings.TrimRight(name, "0123456789-_") }
	if !(connectionRecord(event) || event.Type == "network_request") || !computer || len(user) > 63 {
		return false
	}
	if host == "" {
		return controllerName.MatchString(user) && insideAddress(event.SourceIP) && insideAddress(event.DestIP)
	}
	return user != host && role(user) != "" && role(user) == role(host)
}

var controllerName = regexp.MustCompile(`^([a-z0-9]{1,20}[-_])?(dc|pdc|bdc|addc)[-_]?\d{1,3}$`)

func insideAddress(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Unmap().IsPrivate()
}
