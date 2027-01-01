package runtime

// Judges a few calls that running programs make to the kernel. Neither the
// list of programs nor the opened files show them.

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	callTraceMe uint32 = iota + 1 // a program asks to be controlled by its parent
	callSymlink
	callOpenUp // opens a path that climbs with ..
	callPacket // opens a socket that sees every network packet
	callConnect
	callStreams // moves a network connection to its own input or output
	callLink
	callAccept // only marks the program as a user of the network
	callModule // the kernel got a new module
	callBPF    // a program was placed inside the kernel
	callRoot   // a program became root
	callMemory // a program wrote into another one
)

const (
	callChecks    = 11 // the kinds above that can end in an alert
	callNameAt    = 24
	callNameBytes = 16
	callTextAt    = callNameAt + callNameBytes
	callTextBytes = 128
	callBytes     = callTextAt + callTextBytes
)

// KernelCallStatus describes what the kernel reports about running programs.
type KernelCallStatus struct {
	State       string `json:"state"` // observed, degraded, unavailable or stopped
	Reason      string `json:"reason,omitempty"`
	Checks      int    `json:"checks"` // how many of the 11 checks work on this kernel
	Calls       uint64 `json:"calls"`
	LossSignals uint64 `json:"loss_signals"`
}

type kernelCall struct {
	kind, pid uint32
	file      uint64 // inode, for a link; the account before, for root; the other program, for memory
	disk      uint32 // also marks of a module, and the kind of a program inside the kernel
	exe       struct{ mode, owner uint32 }
	name      string // of the program, as the kernel knows it
	text      string
	address   netip.AddrPort
}

// kernelAddress reads a struct sockaddr.
func kernelAddress(b []byte) netip.AddrPort {
	port := uint16(b[2])<<8 | uint16(b[3])
	switch {
	case b[0] == 2 && b[1] == 0:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port)
	case b[0] == 10 && b[1] == 0:
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])).Unmap(), port)
	}
	return netip.AddrPort{}
}

var (
	debugPrograms   = names(`gdb gdbserver lldb lldb-server lldb-dap debugserver strace ltrace dlv rr proot fakeroot-ng valgrind perf`)
	addressPrograms = names(`dhclient dhcpcd udhcpc keepalived calico-node cilium-agent flanneld kube-proxy speaker frr zebra`)
	clientPrograms  = names(`kubectl curl wget`)
	passwordFiles   = []string{"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/pam.conf", "/etc/security/pwquality.conf"}
	passwordStarts  = []string{"/etc/sha", "/etc/gsh", "/etc/sud"} // eight letters each
	// Reached with .. these say more than a program's own settings do.
	climbedTo = regexp.MustCompile(`^/etc/(passwd|g?shadow|group|sudoers|hosts|hostname|issue|crontab|ssh/|pam\.d/|sudoers\.d/)|/\.ssh/|id_rsa`)
)

type callGuard struct {
	files *fileGuard // names programs, drops repeats and floods
	root  string     // of the process files, /proc
	raise func(c kernelCall, p program, f fileFinding, did string)
	first func(container string) bool
	later func(func()) // a call is reported before it is done

	installed func(module string) bool
	origin    func(path string) fileOrigin
}

// judge returns what the program did and whether that is worth an alert.
func (g *callGuard) judge(c kernelCall, p program) (f fileFinding, did string, found bool) {
	box := p.detail.place.container
	switch c.kind {
	case callTraceMe:
		if debugPrograms[p.entry.name] || debugPrograms[p.parent] {
			return f, "", false
		}
		return fileFinding{core.SeverityLow, "Program Keeps Debuggers Away", "A program can have one debugger at a time, so malware takes that place itself. Some games and licence checks do too. MITRE ATT&CK T1622.", "debugger_blocked"},
			"asked to be controlled like a program under a debugger", true
	case callSymlink:
		target := "/" + strings.Trim(c.text, "/")
		if p.known(accountPrograms) || attackCommandLink(p) {
			return f, "", false
		}
		if slices.Contains(passwordFiles, target) {
			return fileFinding{core.SeverityHigh, "Second Name For A Password File", "The file can then be reached under another name that nobody watches. MITRE ATT&CK T1003.008.", "sensitive_file_link"},
				"made a link to " + target, true
		}
		if slices.Contains([]string{"/", "/etc", "/root"}, target) {
			return fileFinding{core.SeverityMedium, "Link To A Protected Folder", "A program with more rights that follows the link can be led to files it should not touch. MITRE ATT&CK T1547.", "sensitive_file_link"},
				"made a link to " + target, true
		}
	case callOpenUp:
		return g.climbed(c, p)
	case callPacket:
		if box == "" || p.known(addressPrograms) {
			return f, "", false
		}
		return fileFinding{core.SeverityMedium, "Container Listens To Raw Network Traffic", "It can read and forge the packets of its neighbours. Tools such as tcpdump do this too. MITRE ATT&CK T1040, T1557.", "container_raw_network"},
			"opened a socket for raw network packets in a container", true
	case callConnect:
		if box == "" || !g.isClusterAddress(c) {
			return f, "", false
		}
		f = fileFinding{core.SeverityLow, "Container Talks To The Kubernetes Control Address", "Whoever controls that address controls the cluster. Operators and dashboards use it all day. MITRE ATT&CK T1613.", "container_cluster_access"}
		if clientPrograms[p.entry.name] || scriptProgram.MatchString(p.entry.name) {
			f.severity = core.SeverityMedium
		} else if g.first != nil && !g.first("cluster\x00"+box) {
			return f, "", false
		}
		return f, "connected to " + c.address.String(), true
	case callStreams:
		if remoteStarters[p.entry.name] || remoteStarters[p.parent] || !networkStreams(g.root, c.pid) {
			return f, "", false
		}
		return remoteShell(p.entry.name), "tied its input and output to a network connection", true
	}
	return f, "", false
}

// climbed judges a path such as ../../../etc/passwd. A web server that is
// tricked into opening one hands the file to the attacker.
func (g *callGuard) climbed(c kernelCall, p program) (f fileFinding, did string, found bool) {
	if strings.Count(c.text, "../") < 2 || p.entry.name == "" || shellProgram.MatchString(p.parent) && !serverPrograms[programName(p.entry.name)] {
		return f, "", false
	}
	full := c.text
	if !strings.HasPrefix(full, "/") {
		folder, err := os.Readlink(filepath.Join(g.root, strconv.FormatUint(uint64(c.pid), 10), "cwd"))
		if err != nil {
			folder = "/" // it ended; climbing far enough always ends at the top
		}
		full = folder + "/" + full
	}
	full = path.Clean(full)
	if !strings.HasPrefix(full, "/etc/") && !climbedTo.MatchString(full) {
		return f, "", false
	}
	f = fileFinding{core.SeverityLow, "File Reached By Climbing Out Of A Folder", "Some programs write their own paths this way. Attackers use it to read files that a website should not give out. MITRE ATT&CK T1083, T1190.", "path_climb"}
	if climbedTo.MatchString(full) {
		f.severity = core.SeverityMedium
		if serverPrograms[programName(p.entry.name)] {
			f.severity = core.SeverityHigh
		}
	}
	return f, "opened " + full + " as " + cleanProcessText(c.text, callTextBytes), true
}

// attackCommandLink is true when the command line alone already raised this alert.
func attackCommandLink(p program) bool {
	return p.entry.name == "ln" && slices.ContainsFunc(attackCommands, func(c attackCommand) bool {
		return c.alertType == "sensitive_file_link" && c.line.MatchString(p.detail.commandLine)
	})
}

// isClusterAddress compares with the address that Kubernetes gives each container.
func (g *callGuard) isClusterAddress(c kernelCall) bool {
	data, _ := readBounded(filepath.Join(g.root, strconv.FormatUint(uint64(c.pid), 10), "environ"), 256<<10)
	for _, line := range strings.Split(string(data), "\x00") {
		if host, ok := strings.CutPrefix(line, "KUBERNETES_SERVICE_HOST="); ok {
			address, err := netip.ParseAddr(host)
			return err == nil && address.Unmap() == c.address.Addr()
		}
	}
	return false
}

// linked judges a second name for a file. The file is known by its number, so
// it does not matter how the program wrote its path.
func (g *callGuard) linked(c kernelCall, p program) (f fileFinding, did string, found bool) {
	if p.known(accountPrograms) || attackCommandLink(p) {
		return f, "", false
	}
	root := ""
	if p.detail.place.container != "" {
		root = filepath.Join(g.root, strconv.FormatUint(uint64(c.pid), 10), "root")
	}
	files := slices.Clone(passwordFiles)
	if root == "" {
		keys, _ := filepath.Glob("/root/.ssh/id_*")
		files = append(files, keys...)
	}
	for _, file := range files {
		if strings.HasSuffix(file, ".pub") {
			continue
		}
		if number, disk, names := fileNumber(root + file); number == c.file && number != 0 && (disk == c.disk || names > 1) {
			return fileFinding{core.SeverityHigh, "Second Name For A Password File", "The file can then be reached under another name that nobody watches. MITRE ATT&CK T1003.008.", "sensitive_file_link"},
				"gave " + file + " a second name", true
		}
	}
	return f, "", false
}

var remoteStarters = names(`inetd xinetd tcpd sshd sshd-session rshd in.rshd telnetd in.telnetd`)

// remoteShell is the finding for a program whose input and output are a network connection.
func remoteShell(name string) fileFinding {
	f := fileFinding{core.SeverityMedium, "Program Tied To A Network Connection", "Whoever is at the other end types its input and reads its output. MITRE ATT&CK T1059.004, T1071.", "reverse_shell"}
	if scriptProgram.MatchString(name) || shellProgram.MatchString(name) {
		f.severity, f.title = core.SeverityHigh, "Shell Handed To A Remote Computer"
	}
	return f
}

// networkStreams is true when input and output are both a TCP or UDP connection.
func networkStreams(root string, pid uint32) bool {
	dir := filepath.Join(root, strconv.FormatUint(uint64(pid), 10))
	socket := func(n string) string {
		to, _ := os.Readlink(filepath.Join(dir, "fd", n))
		to, ok := strings.CutPrefix(to, "socket:[")
		if !ok {
			return ""
		}
		return strings.TrimSuffix(to, "]")
	}
	in, out := socket("0"), socket("1")
	if in == "" || out == "" {
		return false
	}
	open := map[string]bool{}
	for _, table := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, _ := readBounded(filepath.Join(dir, "net", table), 8<<20)
		for _, line := range strings.Split(string(data), "\n") {
			if fields := strings.Fields(line); len(fields) > 9 && (fields[9] == in || fields[9] == out) {
				open[fields[9]] = true
			}
		}
		if open[in] && open[out] {
			return true
		}
	}
	return false
}

func (g *callGuard) take(c kernelCall) {
	if int(c.pid) == os.Getpid() {
		return
	}
	if c.kind == callOpenUp && !strings.Contains(c.text, "../") {
		g.files.noteOpener(c.pid, c.text, c.name)
		return
	}
	// Most of these are ordinary, and the text alone shows it.
	_, wide := wideKernelPrograms[c.disk]
	switch {
	case c.kind == callBPF && !wide, c.kind == callMemory && c.file == uint64(c.pid),
		c.kind == callOpenUp && strings.Count(c.text, "../") < 2,
		c.kind == callSymlink && !slices.Contains([]string{"/", "/etc", "/root"}, "/"+strings.Trim(c.text, "/")) && !slices.Contains(passwordFiles, c.text):
		return
	}
	p, named := g.files.who(c.pid)
	if p.entry.name == "" {
		p.entry.name = c.name
	}
	if c.kind == callRoot {
		// The kernel tells this in the middle of the start, so look once more.
		g.later(func() {
			if again, ok := g.files.read(c.pid); ok && again.detail.path != "" && (p.detail.path == "" || again.entry.started.Equal(p.entry.started) && cutName(baseName(again.detail.path)) == c.name) {
				p, named = again, true
			}
			f, did, found := g.changed(c, p)
			if f, found = g.files.allow(fileOpen{path: did, pid: c.pid}, p, f, named, found); found {
				g.raise(c, p, f, did)
			}
		})
		return
	}
	report := func(judge func(kernelCall, program) (fileFinding, string, bool)) {
		f, did, found := judge(c, p)
		if f, found = g.files.allow(fileOpen{path: did, pid: c.pid}, p, f, named, found); found {
			g.raise(c, p, f, did)
		}
	}
	switch c.kind {
	case callStreams:
		g.later(func() { report(g.judge) })
	case callModule, callBPF, callMemory:
		g.later(func() { report(g.changed) }) // these are rare and can need a look at the package lists
	case callLink:
		if n, _, _ := fileNumber("/etc/shadow"); n == c.file || p.detail.place.container != "" {
			g.later(func() { report(g.linked) })
		} else {
			report(g.linked)
		}
	default:
		report(g.judge)
	}
}

// startCallGuard listens until ctx ends.
func (w *Watcher) startCallGuard(ctx context.Context, s *processSensor) {
	g := &callGuard{files: s.files, root: "/proc", first: w.firstIn, origin: originOf,
		installed: func(name string) bool { return installedModule("/", name) }, later: func(f func()) { time.AfterFunc(20*time.Millisecond, f) }}
	g.raise = func(c kernelCall, p program, f fileFinding, did string) {
		if f.kind == "reverse_shell" && !w.firstIn(streamsKey(c.pid, p.entry.started)) {
			return // reported when the shell started
		}
		event := s.programEvent("kernel_call", did, p, f.severity)
		event.Details["process_id"], event.Details["monitor_source"] = strconv.FormatUint(uint64(c.pid), 10), "kernel_call"
		if f.kind == "root_without_known_way" {
			event = event.WithNames("user", accountName(strconv.FormatUint(c.file, 10))) // the text names it
		}
		name := event.Details["process_name"].(string)
		if name == "" {
			name = "A program that had already ended"
		}
		w.raiseAlert(event, f.severity, f.title, fmt.Sprintf("%s %s. Command: %s (parent: %s). %s",
			name, did, truncate(shownCommandLine(event, p.detail.commandLine), 200), event.Details["parent_process"], f.why), f.kind)
	}
	update := func(change func(*KernelCallStatus)) {
		s.mu.Lock()
		defer s.mu.Unlock()
		change(s.status.Calls)
	}
	go func() {
		defer close(s.callsDone)
		watchKernelCalls(ctx, callListener{
			status: func(state, reason string, checks int) {
				update(func(k *KernelCallStatus) { k.State, k.Reason, k.Checks = state, reason, checks })
				if state != "observed" {
					w.logger.Info().Str("reason", reason).Int("checks", checks).Msg("the kernel does not report every call that 1-SEC asks for")
				}
			},
			failed: func(check string, err error) {
				w.logger.Debug().Err(err).Str("check", check).Msg("kernel check not available")
			},
			lost: func(n uint64) {
				update(func(k *KernelCallStatus) { k.State, k.Reason = "degraded", "incomplete_stream"; k.LossSignals += n })
			},
			take: func(c kernelCall) {
				update(func(k *KernelCallStatus) { k.Calls++ })
				g.take(c)
			},
		})
	}()
}

func streamsKey(pid uint32, started time.Time) string {
	return fmt.Sprint("streams\x00", pid, "\x00", started.UnixNano())
}

type callListener struct {
	status func(state, reason string, checks int)
	failed func(check string, err error)
	lost   func(uint64)
	take   func(kernelCall)
}
