package ransomware

// Files that another computer changes over a network share. The program that
// encrypts runs over there, so the file server can only name the address and
// the user. They come from Samba's full_audit lines and from Windows event 5145.

import (
	"cmp"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxShareClients = 1024
	maxShareNames   = 2048 // names kept for each client, twice
	shareMemory     = 10 * time.Minute
)

// shareClient is somebody who uses a share. The user is in lower case: both
// Windows and Samba take any spelling at the sign-in.
type shareClient struct{ server, user, addr string }

func (c shareClient) String() string {
	who := "user " + core.PlainText(cmp.Or(c.user, "unknown"), 80)
	if c.addr == "" {
		return who + " (the log does not name the address)"
	}
	return who + " at " + c.addr
}

// shareWrites holds the names of files that one client changed lately.
type shareWrites struct {
	since    time.Time
	now, old map[string]bool
	observed bool // the line came from a source that must never lead to a block
	told     core.Severity
	toldAt   time.Time
}

type shareWatch struct {
	endings *endingWatch
	allowed []netip.Prefix
	block   bool

	mu      sync.Mutex
	clients *lru.Cache[shareClient, *shareWrites]
	status  ShareStatus
}

// ShareStatus counts what the logs of network shares said.
type ShareStatus struct {
	Changes   uint64 `json:"changes"`
	Clients   int    `json:"clients"`
	Allowed   uint64 `json:"from_allowed_clients"`
	NoAddress uint64 `json:"without_address"`
}

func newShareWatch(settings map[string]any) (*shareWatch, error) {
	w := &shareWatch{endings: newEndingWatch()}
	w.clients, _ = lru.New[shareClient, *shareWrites](maxShareClients)
	list, err := core.TextListSetting(settings, "share_clients_allowed")
	if err != nil {
		return nil, err
	}
	for _, text := range list {
		prefix, err := netip.ParsePrefix(text)
		if addr, single := netip.ParseAddr(text); single == nil {
			prefix, err = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()), nil
		}
		if err != nil || prefix.Bits() == 0 {
			return nil, fmt.Errorf("share_clients_allowed: %q is not an address or a network", core.PlainText(text, 60))
		}
		w.allowed = append(w.allowed, prefix.Masked())
	}
	w.block, err = switchSetting(settings, "block_share_clients")
	return w, err
}

func (w *shareWatch) snapshot() ShareStatus {
	if w == nil {
		return ShareStatus{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.status
	s.Clients = w.clients.Len()
	return s
}

func (w *shareWatch) isAllowed(text string) bool {
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return false
	}
	for _, p := range w.allowed {
		if p.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func shareName(path string) string { return strings.ToLower(fileName(path)) }

// remember keeps the name, so that lost files can be tied to the client.
func (w *shareWatch) remember(c shareClient, observed bool, paths ...string) (judge bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.status.Changes++
	if c.addr == "" {
		w.status.NoAddress++
	}
	r, ok := w.clients.Get(c)
	if now := time.Now(); !ok {
		r = &shareWrites{since: now, now: map[string]bool{}}
		w.clients.Add(c, r)
	} else if now.Sub(r.since) > shareMemory/2 || len(r.now) >= maxShareNames {
		if r.old = r.now; now.Sub(r.since) > shareMemory {
			r.old = nil
		}
		r.since, r.now = now, map[string]bool{}
	}
	r.observed = observed
	for _, path := range paths {
		r.now[shareName(path)] = true
	}
	if w.isAllowed(c.addr) {
		w.status.Allowed++
		return false
	}
	return true
}

// news reports whether an alert about this client says more than the last one.
// The names in the log and the content of the files show the same attack.
func (w *shareWatch) news(c shareClient, severity core.Severity) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.clients.Peek(c)
	if !ok {
		return true
	}
	if severity <= r.told && time.Since(r.toldAt) < shareMemory {
		r.toldAt = time.Now()
		return false
	}
	r.told, r.toldAt = severity, time.Now()
	return true
}

// who finds the client that changed at least half of these files.
func (w *shareWatch) who(names []string) (client shareClient, observed, found bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	most := 0
	for _, c := range w.clients.Keys() {
		r, _ := w.clients.Peek(c)
		if time.Since(r.since) > shareMemory {
			continue
		}
		n := 0
		for _, name := range names {
			if r.now[name] || r.old[name] {
				n++
			}
		}
		if n > most && 2*n >= len(names) {
			client, observed, found, most = c, r.observed, true, n
		}
	}
	return client, observed, found
}

func fileServer(event *core.SecurityEvent) string {
	return cmp.Or(getStringDetail(event, "host_id"), getStringDetail(event, "hostname"), getStringDetail(event, "syslog_hostname"), event.Source)
}

// checkShareFile handles a file event of the Windows log reader. It is false
// for files that a program on the computer itself changed.
func (i *Interceptor) checkShareFile(event *core.SecurityEvent) bool {
	path := getStringDetail(event, "path")
	if !strings.HasPrefix(path, `\\`) || event.SourceIP == "" || processID(event) != "" {
		return false
	}
	client := shareClient{server: fileServer(event), user: strings.ToLower(getStringDetail(event, "user")), addr: event.SourceIP}
	if !i.shares.remember(client, event.ObservationOnly, path) {
		return true
	}
	key := fmt.Sprintf("%q", client)
	// Windows reports an access, not what became of the file. One program that
	// touches both report.docx and report.docx.k7x2q has replaced it. A rename
	// names only report.docx, so that is left to watch_documents.
	ending := strings.ToLower(pathExtension(path))
	judge := i.shares.endings.deleted
	if isRansomwareExtension(path) || strangeEnding(ending) {
		judge = i.shares.endings.created
	}
	if f, found := judge(key, path); found {
		i.reportShare(event, client, path, f)
	}
	return true
}

// checkSambaLine handles a line of Samba's full_audit module. It is false for
// any other log line.
func (i *Interceptor) checkSambaLine(event *core.SecurityEvent) bool {
	text, tagged := strings.CutPrefix(event.Summary, "smbd_audit: ")
	if app := getStringDetail(event, "syslog_app"); app != "smbd_audit" && !(tagged && app == "") {
		return false
	}
	r, ok := readSambaLine(text)
	if !ok {
		return true
	}
	r.client.server = fileServer(event)
	paths := []string{r.path}
	if r.to != "" {
		paths = append(paths, r.to)
	}
	if !i.shares.remember(r.client, event.ObservationOnly, paths...) {
		return true
	}
	key, endings := fmt.Sprintf("%q", r.client), i.shares.endings
	var f endingFinding
	found := false
	switch {
	case r.to != "": // the pair is complete only with both names
		if f, found = endings.deleted(key, r.path); !found {
			f, found = endings.created(key, r.to)
		}
	case r.gone:
		f, found = endings.deleted(key, r.path)
	default:
		f, found = endings.created(key, r.path)
	}
	if found {
		i.reportShare(event, r.client, cmp.Or(r.to, r.path), f)
	}
	return true
}

type sambaRecord struct {
	client   shareClient
	path, to string // to is the new name
	gone     bool
}

// readSambaLine reads "user|address|operation|ok|file" and the other orders
// that full_audit:prefix allows. Only what changes a file counts.
func readSambaLine(line string) (r sambaRecord, ok bool) {
	parts := strings.Split(line, "|")
	at := -1
	for n := 1; n+2 < len(parts); n++ {
		if parts[n+1] == "ok" && sambaChanges[parts[n]] {
			at = n
			break
		}
		if parts[n+1] == "ok" || strings.HasPrefix(parts[n+1], "fail") {
			return r, false // reading, or refused
		}
	}
	if at < 0 || len(line) > 16<<10 {
		return r, false
	}
	for _, field := range parts[:at] {
		field = strings.TrimSpace(field)
		if addr, err := netip.ParseAddr(field); err == nil {
			r.client.addr = addr.Unmap().WithZone("").String()
		} else if r.client.user == "" {
			r.client.user = strings.ToLower(field)
		}
	}
	args := parts[at+2:]
	last := args[len(args)-1]
	switch parts[at] {
	case "rename", "renameat":
		if len(args) < 2 {
			return r, false
		}
		// A name can hold this sign too. Then the old name is only a part.
		r.path, r.to = args[0], last
	case "unlink", "unlinkat":
		r.path, r.gone = last, true
	case "open", "openat":
		if len(args) < 2 || args[0] != "w" {
			return r, false
		}
		r.path = strings.Join(args[1:], "|")
	default:
		r.path = strings.Join(args, "|")
	}
	return r, r.path != ""
}

var sambaChanges = map[string]bool{"rename": true, "renameat": true, "unlink": true, "unlinkat": true, "open": true, "openat": true,
	"write": true, "pwrite": true, "pwrite_send": true, "pwrite_recv": true, "ftruncate": true}

// nameClient puts the other computer on an alert. Whether it may be blocked is
// a choice of its own, because many people can work behind one address.
func (i *Interceptor) nameClient(event *core.SecurityEvent, c shareClient, observed bool) {
	event.SourceIP = c.addr
	event.ObservationOnly = observed || !i.shares.block || c.addr == ""
	event.Details["share_user"] = core.PlainText(c.user, 80)
}

func (i *Interceptor) reportShare(event *core.SecurityEvent, c shareClient, path string, f endingFinding) {
	if !i.shares.news(c, f.severity) {
		return
	}
	own := ownEvent("share_files_changed", f.severity, "files on a share got another ending")
	own.Details["hostname"] = c.server
	own.Details["path"] = path
	own.Details["files"] = f.files
	i.nameClient(own, c, event.ObservationOnly)
	text := fmt.Sprintf("On the file server %s, %s changed %d files over the network, and they now end with %s. %d of the files they stand for are gone.",
		cmp.Or(core.PlainText(c.server, 80), "(not named)"), c, f.files, core.PlainText(f.ending, 40), f.replaced)
	if f.known {
		text += " Ransomware uses this ending."
	} else {
		text += fmt.Sprintf(" They had %d kinds of ending before. Ransomware takes all kinds. A program that marks finished files usually takes one.", f.kinds)
	}
	text += " Latest file: " + path + ". The program runs on the other computer, so look there. MITRE ATT&CK T1486: Data Encrypted for Impact."
	i.raiseAlert(own, f.severity, "Files Encrypted Over A Network Share [T1486]", text, "share_encryption")
}
