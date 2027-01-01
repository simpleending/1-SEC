package runtime

// Judges changes to the kernel itself, a program that becomes root in an
// unknown way, and programs that write into the memory of others.

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// Marks that the kernel puts on a module (Documentation/admin-guide/tainted-kernels.rst).
const (
	moduleForced   = 1 << 1
	moduleOutside  = 1 << 12 // built outside the kernel
	moduleUnsigned = 1 << 13
)

// What a small program inside the kernel can be (enum bpf_prog_type). These see
// what every program on the computer does, or its network traffic.
var wideKernelPrograms = map[uint32]string{
	2: "calls of all programs", 5: "calls of all programs", 7: "calls of all programs", 17: "calls of all programs", 26: "calls of all programs",
	29: "decisions of the kernel", 3: "network traffic", 6: "network traffic",
}

var (
	// Only root writes here: NixOS puts sudo and others there, and Fedora its snaps.
	rootWrapper      = regexp.MustCompile(`^/run/wrappers/(bin|wrappers\.\w+)/[^/]+$|^/var/lib/snapd/snap/`)
	moduleTools      = names(`insmod modprobe kmod`)
	moduleStarters   = names(`systemd systemd-udevd (udev-worker) systemd-modules-load systemd-modules kthreadd udevd mdev eudev`)
	containerEngines = names(`dockerd containerd`) // they need modules for their networks
	kernelWatchers   = names(`systemd systemd-executo bpfilter_umh tetragon falco tracee cilium-agent cilium calico-node sysdig scap-driver-loader osqueryd
		datadog-agent system-probe ebpf_exporter node_exporter beyla otelcol parca-agent pyroscope alloy inspektor-gadget ig kubectl-gadget bpftrace bpftool perf bcc
		netdata ebpf.plugin elastic-agent auditbeat packetbeat wazuh-modulesd mdatp wdavdaemon falcon-sensor crio dockerd containerd runc crun conmon tc ip xdp-loader
		suricata keepalived katran xdpdump pwru scx_lavd scx_rusty scx_bpfland scx_loader tuned`)
	// They write into other programs because that is their task.
	memoryWriters = names(`gdb gdbserver lldb lldb-server debugserver strace ltrace dlv rr wineserver wine wine64 wine-preloader wine64-preloader criu runsc runsc-sandbox scanmem gameconqueror kpatch bwrap`)
	// Whoever changes one of these gets passwords or root.
	signInPrograms = names(`sshd sshd-session sshd-auth sudo sudo-rs su login systemd systemd-logind polkitd gdm gdm3 gdm-session-wor lightdm sddm sssd sssd_pam
		passwd gnome-keyring-d kwalletd5 kwalletd6 ssh-agent gpg-agent 1sec dbus-daemon dbus-broker cron crond auditd`)
)

// changed judges the calls that change the kernel, rights or memory.
func (g *callGuard) changed(c kernelCall, p program) (f fileFinding, did string, found bool) {
	switch c.kind {
	case callModule:
		return g.module(c, p)
	case callBPF:
		sees, wide := wideKernelPrograms[c.disk]
		if !wide {
			return f, "", false
		}
		f = fileFinding{core.SeverityMedium, "Program Placed Inside The Kernel", "Such a program (eBPF) can read " + sees + " and hide what an attacker does. Monitoring, network and container tools use the same way. MITRE ATT&CK T1014.", "kernel_program_loaded"}
		box := p.detail.place.container
		switch name := p.entry.name; {
		case p.known(kernelWatchers) && box == "":
			return f, "", false
		case p.known(kernelWatchers):
			f.severity = core.SeverityLow
		case box == "" && !launcher.MatchString(name) && g.origin(p.detail.path).intact:
			return f, "", false
		}
		if g.first != nil && !g.first("bpf\x00"+box+"\x00"+cmp.Or(p.detail.path, p.entry.name)) {
			return f, "", false
		}
		return f, fmt.Sprintf("asked the kernel to run a program %q inside it", cmp.Or(cleanProcessText(c.text, 16), "without a name")), true
	case callRoot:
		if c.exe.mode&0o4000 != 0 && c.exe.owner == 0 {
			if path := p.detail.path; path == "" || (packagedProgram.MatchString(path) || rootWrapper.MatchString(path)) && !strings.Contains(path, "/../") || !strings.EqualFold(cutName(baseName(path)), c.name) {
				return f, "", false
			}
			if g.origin(p.detail.path).intact || g.first != nil && !g.first("setuid\x00"+p.detail.path) {
				return f, "", false
			}
			f = fileFinding{core.SeverityMedium, "Program Outside The System Folders Gives Root Rights", "Its file lets everybody who starts it act as root. Attackers leave such a file behind to come back. MITRE ATT&CK T1548.001.", "root_without_known_way"}
			switch path := p.detail.path; {
			case openUnixFolder.MatchString(path), strings.HasPrefix(path, "/home/") && !strings.HasSuffix(path, "/chrome-sandbox"):
				f.severity = core.SeverityHigh
			case strings.HasSuffix(path, "/chrome-sandbox"):
				f.why += " Apps built with Electron ask people to set up their sandbox like this."
			}
			return f, "became root through its own file " + p.detail.path, true
		}
		return fileFinding{core.SeverityHigh, "Program Became Root Without A Known Way", "It had no right to change its account, and its file does not give root rights, as the one of sudo does. This is what an attack on the kernel looks like. MITRE ATT&CK T1068.", "root_without_known_way"},
			"got root rights while it ran as " + accountName(strconv.FormatUint(c.file, 10)), true
	case callMemory:
		return g.memory(c, p)
	}
	return f, "", false
}

// cutName shortens a program name as Linux does.
func cutName(name string) string { return name[:min(len(name), 15)] }

func (g *callGuard) module(c kernelCall, p program) (f fileFinding, did string, found bool) {
	name := cleanProcessText(c.text, 64)
	did = "loaded the kernel module " + name
	if slices.ContainsFunc(attackCommands, func(a attackCommand) bool {
		return a.alertType == "kernel_module_open_folder" && a.in(p.detail.commandLine, p.parent)
	}) {
		return f, "", false // that command raised its own alert
	}
	installed, outside := g.installed(name), c.disk&(moduleOutside|moduleForced|moduleUnsigned) != 0
	byItself := p.known(moduleStarters) || p.known(moduleTools) && (moduleStarters[p.parent] || strings.HasPrefix(p.parent, "kworker"))
	f = fileFinding{core.SeverityMedium, "Kernel Module Loaded", "", "kernel_module_loaded"}
	switch {
	case p.detail.place.container != "":
		f.severity, f.why = core.SeverityHigh, "A container did this. A module has full control over the host."
	case (serverPrograms[programName(p.parent)] || serverPrograms[programName(p.entry.name)]) && !containerEngines[p.parent]:
		f.severity, f.why = core.SeverityHigh, "A server program started this. That happens after a break-in."
	case !installed && !p.known(moduleTools) && !p.known(moduleStarters) && p.entry.name != "":
		f.severity, f.why = core.SeverityHigh, "It is not among the installed modules, and the program that loaded it is not the usual tool. Programs that hide an attacker (rootkits) come this way."
	case !installed:
		f.why = "It is not among the installed modules of this kernel. Drivers under development do this, and so do programs that hide an attacker (rootkits)."
	case c.disk&moduleForced != 0:
		f.why = "It was forced, although it does not fit this kernel."
	case outside:
		f.severity, f.why = core.SeverityLow, "It is installed but was built outside the kernel, as graphics drivers and virtual machines do."
	case byItself || !typedByPerson(p):
		return f, "", false // the system loads its own modules when they are needed
	default:
		f.severity, f.why = core.SeverityLow, "It belongs to this kernel. Somebody loaded it by hand."
	}
	f.why += " MITRE ATT&CK T1547.006."
	return f, did, true
}

// typedByPerson is true for a command that came from a shell, a script or sudo.
func typedByPerson(p program) bool {
	return shellProgram.MatchString(p.parent) || scriptProgram.MatchString(p.parent) || slices.Contains([]string{"sudo", "sudo-rs", "su", "doas"}, p.parent)
}

func (g *callGuard) memory(c kernelCall, p program) (f fileFinding, did string, found bool) {
	if p.known(memoryWriters) || uint64(c.pid) == c.file {
		return f, "", false
	}
	var target program
	if c.file != 0 && c.file <= 1<<22 && p.detail.place.container == "" {
		target, _ = g.files.who(uint32(c.file)) // #nosec G115 -- bounded above
	}
	same := target.detail.path != "" && target.detail.path == p.detail.path && target.detail.uid == p.detail.uid && !scriptProgram.MatchString(baseName(p.detail.path))
	if same { // parts of one program, such as a browser or a parallel calculation
		return f, "", false
	}
	to := cmp.Or(cleanProcessText(target.entry.name, maxProcessNameBytes), "another program")
	if g.first != nil && !g.first("memory\x00"+cmp.Or(p.detail.path, p.entry.name)+"\x00"+to) {
		return f, "", false
	}
	f = fileFinding{core.SeverityMedium, "Program Wrote Into The Memory Of Another One", "This puts code into a program that is trusted. Debuggers and some games do it too. MITRE ATT&CK T1055.", "process_memory_write"}
	if signInPrograms[target.entry.name] {
		f.severity, f.why = core.SeverityHigh, "That program handles passwords or root rights. MITRE ATT&CK T1055, T1556."
	}
	return f, "wrote into the memory of " + to, true
}

// installedModule looks into the list that belongs to the running kernel.
func installedModule(root, name string) bool {
	release, err := readBounded(filepath.Join(root, "/proc/sys/kernel/osrelease"), 256)
	if err != nil || name == "" {
		return false
	}
	folder := filepath.Join(root, "/lib/modules", strings.TrimSpace(string(release)))
	want, found := strings.ReplaceAll(name, "-", "_"), false
	for _, list := range []string{"modules.dep", "modules.builtin"} {
		eachLine(filepath.Join(folder, list), func(line string) {
			file, _, _ := strings.Cut(line, ":")
			file = slashBase(file)
			if at := strings.Index(file, ".ko"); at > 0 && strings.ReplaceAll(file[:at], "-", "_") == want {
				found = true
			}
		})
	}
	return found
}

// originOf asks for one program.
func originOf(path string) fileOrigin {
	if path == "" {
		return fileOrigin{}
	}
	return fileOrigins([]string{path})[path]
}

// HiddenProgramStatus describes the search for programs that the list leaves out.
type HiddenProgramStatus struct {
	State  string `json:"state"` // starting, observed, unavailable or stopped
	Reason string `json:"reason,omitempty"`
	Passes uint64 `json:"passes"`
	Found  uint64 `json:"found"`
}

// hiddenSearch compares two answers of the kernel: the list of programs, and
// whether each possible number belongs to one. A rootkit usually changes only
// the list.
type hiddenSearch struct {
	proc   string
	exists func(pid int) bool
	pause  func() bool // between small steps; false ends the pass
	known  map[int]bool
}

func (h *hiddenSearch) listed() (map[int]bool, error) {
	dir, err := os.Open(h.proc)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	out := make(map[int]bool, len(entries))
	for _, n := range entries {
		if pid, err := strconv.Atoi(n); err == nil {
			out[pid] = true
		}
	}
	return out, nil
}

// thread is true for a part of a program. The list leaves those out on purpose.
func (h *hiddenSearch) thread(pid int) bool {
	data, _ := readBounded(filepath.Join(h.proc, strconv.Itoa(pid), "status"), 4096)
	for _, line := range strings.Split(string(data), "\n") {
		if group, ok := strings.CutPrefix(line, "Tgid:"); ok {
			return strings.TrimSpace(group) != strconv.Itoa(pid)
		}
	}
	return false
}

const (
	hiddenStep   = 4096
	hiddenChecks = 3 // programs start and end all the time
)

// pass returns programs that answer but are not in the list, and programs whose
// folder is covered by another disk.
func (h *hiddenSearch) pass(highest int) (hidden, covered []int, err error) {
	list, err := h.listed()
	if err != nil {
		return nil, nil, err
	}
	var suspects []int
	for pid := 1; pid <= highest; pid++ {
		if pid%hiddenStep == 0 && !h.pause() {
			return nil, nil, nil
		}
		if !list[pid] && h.exists(pid) && !h.thread(pid) {
			suspects = append(suspects, pid)
		}
	}
	for range hiddenChecks {
		if len(suspects) == 0 {
			break
		}
		if !h.pause() {
			return nil, nil, nil
		}
		if list, err = h.listed(); err != nil {
			return nil, nil, err
		}
		suspects = slices.DeleteFunc(suspects, func(pid int) bool { return list[pid] || !h.exists(pid) || h.thread(pid) })
	}
	mounts, _ := readBounded(filepath.Join(h.proc, "self", "mountinfo"), 4<<20)
	for _, line := range strings.Split(string(mounts), "\n") {
		if f := strings.Fields(line); len(f) > 4 {
			if pid, err := strconv.Atoi(strings.TrimPrefix(f[4], "/proc/")); err == nil && strings.HasPrefix(f[4], "/proc/") {
				covered = append(covered, pid)
			}
		}
	}
	known, now := h.known, map[int]bool{}
	for _, pid := range slices.Concat(suspects, covered) {
		now[pid] = true
	}
	h.known = now
	fresh := func(pids []int) []int {
		return slices.DeleteFunc(pids, func(pid int) bool { return known[pid] })
	}
	return fresh(suspects), fresh(covered), nil
}

// reportHidden raises one alert for everything that one pass found.
func (w *Watcher) reportHidden(proc, host string, pids []int, covered bool) {
	if len(pids) == 0 {
		return
	}
	var names []string
	for _, pid := range pids[:min(len(pids), 10)] {
		name, _ := readBounded(filepath.Join(proc, strconv.Itoa(pid), "comm"), 64)
		names = append(names, fmt.Sprintf("%d (%s)", pid, cmp.Or(cleanProcessText(string(name), 16), "name unknown")))
	}
	how := "The kernel knows these programs, but the list of programs leaves them out: "
	if covered {
		how = "Another folder was placed over the entry of these programs, so that tools such as ps show something else: "
	}
	text := how + strings.Join(names, ", ") + ". Programs that hide an attacker (rootkits) do this. Do not trust what tools on this computer show. MITRE ATT&CK T1014."
	event := core.NewSecurityEvent(ModuleName, "hidden_process", core.SeverityHigh, text)
	event.Source, event.ObservationOnly = processMonitorSource, true
	event.Details["process_id"], event.Details["host_id"], event.Details["count"] = strconv.Itoa(pids[0]), host, len(pids)
	w.raiseAlert(event, core.SeverityHigh, "Program Hidden From The Process List", text, "hidden_process")
}

// hidesOthers is true when the system hides the programs of other accounts.
func hidesOthers(mounts string) bool {
	for _, line := range strings.Split(mounts, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[4] != "/proc" {
			continue
		}
		for _, option := range strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == ',' }) {
			if value, ok := strings.CutPrefix(option, "hidepid="); ok && value != "0" && value != "off" {
				return true
			}
		}
	}
	return false
}
