package hostcheck

import (
	"errors"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}
	nftPaths       = []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"}
	iptablesPaths  = []string{"/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"}
	auditPaths     = []string{"/usr/sbin/auditd", "/sbin/auditd", "/usr/bin/auditd"}
)

var linuxChecks = []check{
	sshRootCheck,
	sshPasswordCheck,
	sshEmptyCheck,
	{"ssh-max-auth-tries", "SSH: few password tries per connection", "Set MaxAuthTries to 4 or less in the SSH server configuration.",
		sshCheck("maxauthtries", func(v string) bool { n, err := strconv.Atoi(v); return err == nil && n >= 1 && n <= 4 })},
	{"ssh-login-grace", "SSH: a time limit for signing in", "Set LoginGraceTime to 120 seconds or less, and not 0.",
		sshCheck("logingracetime", func(v string) bool { n := seconds(v); return n >= 1 && n <= 120 })},
	{"ssh-x11-forwarding", "SSH: no X11 forwarding", "Set X11Forwarding no unless you need remote graphical programs.",
		sshCheck("x11forwarding", isNo)},

	{"root-accounts", "Only root has user ID 0", "Give the other accounts their own user ID, or remove them.", rootAccounts},
	{"empty-passwords", "No account has an empty password", "Set a password with passwd, or lock the account with passwd -l.", emptyPasswords},
	passwdCheck,
	{"shadow-permissions", "Only root can read the password hashes", "Run chown root and chmod 640 on /etc/shadow.", permissions("/etc/shadow", 0o027)},
	{"group-permissions", "Only root can change /etc/group", "Run chown root and chmod 644 on /etc/group.", permissions("/etc/group", 0o022)},
	sudoersCheck,
	nopasswdCheck,
	{"crontab-permissions", "Only root can change the system cron table", "Run chown root and chmod 600 on /etc/crontab.", permissions("/etc/crontab", 0o022)},
	pathCheck,

	{"firewall", "A firewall filters incoming connections", "Turn on ufw or firewalld, or add nftables rules that drop unwanted input.", linuxFirewall},
	{"auto-updates", "Security updates install by themselves", "Turn on unattended-upgrades (Debian, Ubuntu) or dnf-automatic with apply_updates = yes (Fedora, RHEL).", linuxUpdates},
	{"aslr", "Program memory addresses are random", "Set kernel.randomize_va_space = 2 with sysctl.", sysctl("kernel/randomize_va_space", "2")},
	{"kernel-pointers", "Kernel addresses are hidden from users", "Set kernel.kptr_restrict = 1 with sysctl.", sysctl("kernel/kptr_restrict", "1", "2")},
	{"kernel-log", "Only root reads the kernel log", "Set kernel.dmesg_restrict = 1 with sysctl.", sysctl("kernel/dmesg_restrict", "1")},
	{"ptrace-scope", "One program cannot trace another of the same user", "Set kernel.yama.ptrace_scope = 1 with sysctl.", sysctl("kernel/yama/ptrace_scope", "1", "2", "3")},
	{"syn-cookies", "Protection against connection floods is on", "Set net.ipv4.tcp_syncookies = 1 with sysctl.", sysctl("net/ipv4/tcp_syncookies", "1", "2")},
	{"icmp-redirects", "Route changes from the network are ignored", "Set net.ipv4.conf.all.accept_redirects and net.ipv4.conf.default.accept_redirects to 0 with sysctl, and the same for each network card that is there already.", redirects},
	{"source-routing", "Source routed packets are refused", "Set net.ipv4.conf.all.accept_source_route = 0 with sysctl.", sysctl("net/ipv4/conf/all/accept_source_route", "0")},
	{"link-protection", "Link tricks in shared folders are blocked", "Set fs.protected_symlinks = 1 and fs.protected_hardlinks = 1 with sysctl.", linkProtection},
	{"setuid-core-dumps", "Setuid programs leave no readable core dumps", "Set fs.suid_dumpable = 0 with sysctl.", sysctl("fs/suid_dumpable", "0", "2")},
	{"tmp-mount", "/tmp cannot hold devices or setuid programs", "Mount /tmp on its own with the options nosuid and nodev.", mountOptions("/tmp", "nosuid", "nodev")},
	{"shm-mount", "/dev/shm cannot run programs", "Mount /dev/shm with the options nosuid, nodev and noexec.", mountOptions("/dev/shm", "nosuid", "nodev", "noexec")},
	{"time-sync", "The clock follows a time server", "Turn on systemd-timesyncd or chrony.", timeSync},
	{"audit-daemon", "The audit daemon records system events", "Install and start auditd.", auditDaemon},
	{"exposed-services", "Databases and old services do not listen on all addresses", "Bind the service to 127.0.0.1 or an internal address, or stop it.", exposedServices},
	{"docker-socket", "Only root and the docker group reach the Docker socket", "Run chmod 660 on the Docker socket.", dockerSocket},
	{"secure-boot", "Secure Boot is on", "Turn on Secure Boot in the firmware settings.", linuxSecureBoot},
	{"disk-encryption", "The system disk is encrypted", "Use LUKS disk encryption (usually chosen at installation), or confirm your provider encrypts the disk.", linuxDiskEncryption},
}

func passwdLines(h *host, name string) ([][]string, error) {
	data, err := h.Read(name)
	if err != nil {
		return nil, err
	}
	var lines [][]string
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Split(strings.TrimRight(line, "\r"), ":"); len(f) > 2 && !strings.HasPrefix(line, "#") {
			lines = append(lines, f)
		}
	}
	if len(lines) == 0 {
		return nil, errors.New("no account lines")
	}
	return lines, nil
}

func rootAccounts(h *host) outcome {
	lines, err := passwdLines(h, "/etc/passwd")
	if err != nil {
		return why(err, "/etc/passwd")
	}
	var other []string
	for _, f := range lines {
		if id, err := strconv.Atoi(f[2]); err == nil && id == 0 && f[0] != "root" {
			other = append(other, f[0])
		}
	}
	if len(other) > 0 {
		return fail("also user ID 0: %s", list(other))
	}
	return pass("only root in /etc/passwd; accounts from a directory service are not listed there")
}

func emptyPasswords(h *host) outcome {
	passwd, err := passwdLines(h, "/etc/passwd")
	if err != nil {
		return why(err, "/etc/passwd")
	}
	var empty []string
	for _, f := range passwd {
		if f[1] == "" {
			empty = append(empty, f[0])
		}
	}
	shadow, err := passwdLines(h, "/etc/shadow")
	for _, f := range shadow {
		if f[1] == "" {
			empty = append(empty, f[0])
		}
	}
	switch {
	case len(empty) > 0:
		return fail("empty password: %s", list(empty))
	case err != nil:
		return why(err, "/etc/shadow")
	}
	return pass("%d accounts checked", len(shadow))
}

// unit asks systemd for the state of a unit.
func (h *host) unit(verb, name string) (string, bool) {
	if !h.exists("/run/systemd/system") {
		return "", false
	}
	out, _, err := h.run(systemctlPaths, verb, name)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(out), true
}

func (h *host) activeUnit(names ...string) (string, bool) {
	known := false
	for _, name := range names {
		state, ok := h.unit("is-active", name)
		known = known || ok
		if state == "active" {
			return name, true
		}
	}
	return "", known
}

func linuxFirewall(h *host) outcome {
	if name, _ := h.activeUnit("firewalld"); name != "" {
		return pass("firewalld is active")
	}
	if data, err := h.Read("/etc/ufw/ufw.conf"); err == nil && ufwEnabled.Match(data) {
		if state, _ := h.unit("is-active", "ufw"); state == "active" {
			return pass("ufw is enabled")
		}
	}
	var denied string
	read, most := false, single
	out, exit, err := h.run(nftPaths, "list", "ruleset")
	switch {
	case errors.Is(err, errNoProgram):
	case err != nil:
		denied = err.Error()
	case exit != 0:
		denied = "nft needs root"
	case nftFiltersInput(out) == all:
		return pass("nftables rules drop or reject incoming traffic")
	default:
		read, most = true, nftFiltersInput(out)
	}
	out, exit, err = h.run(iptablesPaths, "-S")
	switch {
	case errors.Is(err, errNoProgram):
	case err != nil:
		denied = err.Error()
	case exit != 0:
		denied = "iptables needs root"
	case iptablesFiltersInput(out) == all:
		return pass("iptables rules drop or reject incoming traffic")
	default:
		read, most = true, max(most, iptablesFiltersInput(out))
	}
	switch {
	case denied != "":
		return unknown("the firewall rules could not be read: %s", denied)
	case most == some:
		return unknown("rules drop some incoming traffic, on one network card or of one protocol; whether they cover all of it is not clear")
	case read:
		return fail("no rule drops or rejects the incoming traffic that nobody allowed")
	}
	return fail("no active firewalld or ufw, and no nft or iptables program")
}

var ufwEnabled = regexp.MustCompile(`(?m)^\s*ENABLED\s*=\s*yes\b`)

// nftLines joins the lines of a set that nft wrote over several lines.
func nftLines(ruleset string) (out []string) {
	open := ""
	for _, line := range strings.Split(ruleset, "\n") {
		if open += line; !strings.HasSuffix(strings.TrimSpace(line), "{") && strings.Count(open, "{") > strings.Count(open, "}") {
			open += " "
			continue
		}
		out, open = append(out, open), ""
	}
	return append(out, open)
}

// reach says how much of the incoming traffic something catches.
type reach int

const (
	single reach = iota // one port, one sender, broken packets and the like
	some                // one network card or one protocol
	all
)

// rule is one line of a chain. A rule without a verdict is left out.
type rule struct {
	caught reach
	drops  bool
	passes bool   // accept or return
	to     string // the chain it goes on in
}

// filtersInput follows the rules from the given chain and says how much of the
// incoming traffic they stop. It looks no further behind a rule that lets
// everything through.
func filtersInput(chains map[string][]rule, name string, limit reach, depth int) (stopped reach, open bool) {
	if depth > 20 {
		return single, false
	}
	for _, r := range chains[name] {
		caught := min(r.caught, limit)
		switch {
		case r.drops:
			stopped = max(stopped, caught)
		case r.to != "":
			inner, _ := filtersInput(chains, r.to, caught, depth+1)
			stopped = max(stopped, inner)
		case r.passes && r.caught == all:
			return stopped, true
		}
		if stopped == all {
			return all, false
		}
	}
	return stopped, false
}

var (
	// Words of a rule that say what it does, and not for which packets.
	nftNoMatch = regexp.MustCompile(`\bcomment "[^"]*"|\bxt match "comment"|\bcounter( packets \d+ bytes \d+)?|\blog( (prefix "[^"]*"|level \w+|flags [\w ,]+?|group \d+))*( |$)`)
	// Matches that leave out a few, and the one for new connections.
	nftAllBut = regexp.MustCompile(`\b(ip6? [a-z]+|iif(name)?|(meta|ct|tcp|udp|th|ether) [a-z]+) != (\{[^}]*\}|\S+)|\bct state (new|\{ ?new ?\})( |$)`)
	nftSome   = regexp.MustCompile(`\biif(name)? (\{[^}]*\}|\S+)|\bmeta (l4proto|nfproto|iif|iifname) (\{[^}]*\}|\S+)|\bip protocol \S+|\bxt match \S+|\btcp flags (syn / fin,syn,rst,ack|& \(fin \| syn \| rst \| ack\) == syn|syn)( |$)`)
	nftGo     = regexp.MustCompile(`\b(jump|goto) ([\w.-]+)`)
	nftEnd    = regexp.MustCompile(`(^| )(drop|reject( with .*)?|accept|return)$`)
)

// nftFiltersInput reads the output of nft list ruleset: how much the chains on
// the input hook drop or reject, by themselves or through the chains they jump
// to.
func nftFiltersInput(ruleset string) reach {
	table, chain := "", ""
	chains, inputs := map[string][]rule{}, map[string]bool{} // by chain: whether its policy is to drop
	for _, line := range nftLines(ruleset) {
		f := strings.Fields(line)
		switch {
		case len(f) >= 3 && f[0] == "table":
			table = f[1] + " " + f[2] + " "
		case len(f) >= 2 && f[0] == "chain":
			chain = table + f[1]
		case strings.Contains(line, "hook input "):
			inputs[chain] = strings.Contains(line, "policy drop")
		default:
			chains[chain] = append(chains[chain], nftRules(strings.Join(f, " "), table)...)
		}
	}
	most := single
	for name, drops := range inputs {
		stopped, open := filtersInput(chains, name, all, 0)
		if drops && !open {
			stopped = all
		}
		most = max(most, stopped)
	}
	return most
}

func nftRules(line, table string) (out []rule) {
	line = strings.Join(strings.Fields(nftNoMatch.ReplaceAllString(line, " ")), " ")
	if strings.Contains(line, " vmap ") {
		for _, m := range nftGo.FindAllStringSubmatch(line, -1) {
			out = append(out, rule{caught: some, to: table + m[2]})
		}
		return out
	}
	r, when := rule{}, line
	if m := nftGo.FindStringSubmatchIndex(line); m != nil {
		r.to, when = table+line[m[4]:m[5]], line[:m[0]]
	} else if m := nftEnd.FindStringSubmatchIndex(line); m != nil {
		verdict := line[m[4]:m[5]]
		r.drops = verdict == "drop" || strings.HasPrefix(verdict, "reject")
		r.passes, when = !r.drops, line[:m[0]]
	} else {
		return nil
	}
	when = nftAllBut.ReplaceAllString(when, " ")
	rest := nftSome.ReplaceAllString(when, " ")
	switch {
	case strings.TrimSpace(when) == "":
		r.caught = all
	case strings.TrimSpace(rest) == "":
		r.caught = some
	}
	return []rule{r}
}

var (
	iptablesNoMatch = regexp.MustCompile(` --comment ("(\\.|[^"\\])*"|\S+)| -m \S+| --(reject-with|log-prefix|log-level) ("[^"]*"|\S+)`)
	iptablesAllBut  = regexp.MustCompile(` ! -\S+ \S+( src| dst)*| --(ct)?state NEW( |$)`)
	iptablesSome    = regexp.MustCompile(` -i \S+| -p \S+| --syn( |$)| --tcp-flags (FIN,SYN,RST,ACK|SYN,RST,ACK|SYN,ACK,FIN,RST) SYN( |$)`)
	iptablesTarget  = regexp.MustCompile(` -[jg] (\S+)`)
)

// iptablesFiltersInput reads the output of iptables -S.
func iptablesFiltersInput(rules string) reach {
	chains, drops := map[string][]rule{}, false
	for _, line := range strings.Split(rules, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "-P" && f[1] == "INPUT" {
			drops = f[2] == "DROP"
		}
		line = iptablesNoMatch.ReplaceAllString(strings.Join(f, " "), "")
		m := iptablesTarget.FindStringSubmatchIndex(line)
		if len(f) < 4 || f[0] != "-A" || m == nil {
			continue
		}
		r, target := rule{}, line[m[2]:m[3]]
		switch target {
		case "DROP", "REJECT":
			r.drops = true
		case "ACCEPT", "RETURN":
			r.passes = true
		default:
			r.to = target
		}
		when := iptablesAllBut.ReplaceAllString(strings.TrimPrefix(line[:m[0]], "-A "+f[1])+" ", " ")
		rest := iptablesSome.ReplaceAllString(when, " ")
		switch {
		case strings.TrimSpace(when) == "":
			r.caught = all
		case strings.TrimSpace(rest) == "":
			r.caught = some
		}
		chains[f[1]] = append(chains[f[1]], r)
	}
	stopped, open := filtersInput(chains, "INPUT", all, 0)
	if drops && !open {
		return all
	}
	return stopped
}

var (
	aptWords = regexp.MustCompile(`(?s)"[^"]*"|//[^\n]*|/\*.*?\*/|#clear\b|#[^\n]*|[{};]|[^\s{};"]+`)
	aptName  = regexp.MustCompile(`^[\w:-][\w:.-]*$`)
	dnfApply = regexp.MustCompile(`(?mi)^\s*apply_updates\s*=\s*(yes|true|1)\s*$`)
)

func linuxUpdates(h *host) outcome {
	data, err := h.Read("/etc/os-release")
	if err != nil {
		return why(err, "/etc/os-release")
	}
	var family []string
	for _, line := range strings.Split(string(data), "\n") {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok && (key == "ID" || key == "ID_LIKE") {
			family = append(family, strings.Fields(strings.Trim(value, `"'`))...)
		}
	}
	switch {
	case slices.Contains(family, "debian") || slices.Contains(family, "ubuntu"):
		return aptUpdates(h)
	case slices.Contains(family, "rhel") || slices.Contains(family, "fedora"):
		return dnfUpdates(h)
	}
	return unknown("not applicable: automatic updates are checked on Debian, Ubuntu, Fedora and RHEL families only")
}

// aptSettings reads apt's own format into values: names in capitals or not, one
// after the other with :: or nested in braces.
func aptSettings(text string, values map[string]string) {
	var around, words []string
	for _, w := range aptWords.FindAllString(text, -1) {
		switch {
		case strings.HasPrefix(w, "//"), strings.HasPrefix(w, "/*"), w[0] == '#' && w != "#clear":
		case w == "{":
			around, words = append(around, strings.Join(words, "")), nil
		case w == "}":
			around, words = around[:max(0, len(around)-1)], nil
		case w == ";":
			name := strings.ToLower(strings.Join(append(slices.Clone(around), words[:min(1, len(words))]...), "::"))
			if len(words) == 2 && words[0] == "#clear" {
				cleared := strings.ToLower(words[1])
				maps.DeleteFunc(values, func(k, _ string) bool { return k == cleared || strings.HasPrefix(k, cleared+"::") })
			} else if len(words) == 2 {
				values[name] = strings.Trim(words[1], `"`)
			}
			words = nil
		default:
			words = append(words, w)
		}
	}
}

func aptUpdates(h *host) outcome {
	if !h.exists("/usr/bin/unattended-upgrade") {
		return fail("unattended-upgrades is not installed")
	}
	files, err := h.Glob("/etc/apt/apt.conf.d/*")
	if err != nil {
		return why(err, "/etc/apt/apt.conf.d")
	}
	slices.Sort(files)
	if len(files) > maxFiles {
		return unknown("more than %d apt configuration files", maxFiles)
	}
	values := map[string]string{}
	for _, name := range append(files, "/etc/apt/apt.conf") { // apt.conf is read last
		if base := path.Base(name); !aptName.MatchString(base) || strings.Contains(base, ".") && !strings.HasSuffix(base, ".conf") {
			continue // apt skips it too, for example a copy called 20auto-upgrades.bak
		}
		data, err := h.Read(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return why(err, name)
		}
		aptSettings(string(data), values)
	}
	switch values["apt::periodic::unattended-upgrade"] {
	case "", "0", "false", "no", "off":
		return fail("APT::Periodic::Unattended-Upgrade is not turned on")
	}
	if state, ok := h.unit("is-enabled", "apt-daily-upgrade.timer"); ok && state != "enabled" && state != "static" {
		return fail("apt-daily-upgrade.timer is %s", state)
	}
	return pass("unattended-upgrades runs")
}

func dnfUpdates(h *host) outcome {
	enabled := func(name string) (bool, bool) {
		state, ok := h.unit("is-enabled", name)
		return state == "enabled", ok
	}
	install, known := enabled("dnf-automatic-install.timer")
	if install {
		return pass("dnf-automatic-install.timer is enabled")
	}
	if !known {
		return unknown("systemd is not available, so the update timer cannot be read")
	}
	a, _ := enabled("dnf-automatic.timer")
	b, _ := enabled("dnf5-automatic.timer")
	if !a && !b {
		return fail("no dnf-automatic timer is enabled")
	}
	for _, name := range []string{"/etc/dnf/automatic.conf", "/etc/dnf/dnf5-plugins/automatic.conf"} {
		data, err := h.Read(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return why(err, name)
		}
		if dnfApply.Match(data) {
			return pass("dnf-automatic applies updates")
		}
	}
	return fail("dnf-automatic runs but apply_updates is not on")
}

func sysctl(name string, good ...string) func(*host) outcome {
	return func(h *host) outcome {
		data, err := h.Read("/proc/sys/" + name)
		key := strings.ReplaceAll(name, "/", ".")
		if errors.Is(err, fs.ErrNotExist) {
			return unknown("not applicable: this kernel has no %s", key)
		}
		if err != nil {
			return why(err, key)
		}
		value := strings.TrimSpace(string(data))
		if !slices.Contains(good, value) {
			return fail("%s is %s", key, value)
		}
		return pass("%s is %s", key, value)
	}
}

// redirects reads the setting of each network card too. On a computer that is
// no router, one card that accepts them is enough.
func redirects(h *host) outcome {
	const folder = "net/ipv4/conf/"
	if r := sysctl(folder+"all/accept_redirects", "0")(h); r.status != Pass {
		return r
	}
	files, err := h.Glob("/proc/sys/" + folder + "*/accept_redirects")
	if err != nil {
		return why(err, folder)
	}
	var open []string
	for _, name := range files[:min(len(files), maxFiles)] {
		card := path.Base(path.Dir(name))
		value, err := h.Read(name)
		routes, _ := h.Read(path.Dir(name) + "/forwarding")
		if card == "all" || card == "lo" || errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return why(err, name)
		}
		if strings.TrimSpace(string(value)) != "0" && strings.TrimSpace(string(routes)) != "1" {
			open = append(open, "net.ipv4.conf."+card+".accept_redirects is 1")
		}
	}
	if len(open) > 0 {
		return fail("%s", strings.Join(open, ", "))
	}
	return pass("no network card accepts them")
}

func linkProtection(h *host) outcome {
	soft := sysctl("fs/protected_symlinks", "1")(h)
	hard := sysctl("fs/protected_hardlinks", "1")(h)
	if soft.status == Pass {
		return hard
	}
	return soft
}

func mountOptions(point string, want ...string) func(*host) outcome {
	return func(h *host) outcome {
		data, err := h.Read("/proc/self/mounts")
		if err != nil {
			return why(err, "/proc/self/mounts")
		}
		var options []string
		for _, line := range strings.Split(string(data), "\n") {
			if f := strings.Fields(line); len(f) > 3 && f[1] == point {
				options = strings.Split(f[3], ",") // the last mount on a point is the visible one
			}
		}
		if options == nil {
			return fail("%s is not a separate mount", point)
		}
		var missing []string
		for _, w := range want {
			if !slices.Contains(options, w) {
				missing = append(missing, w)
			}
		}
		if len(missing) > 0 {
			return fail("%s is mounted without %s", point, strings.Join(missing, ", "))
		}
		return pass("%s is mounted with %s", point, strings.Join(want, ", "))
	}
}

func timeSync(h *host) outcome {
	name, known := h.activeUnit("systemd-timesyncd", "chronyd", "chrony", "ntpd", "ntp", "ntpsec")
	switch {
	case name != "":
		return pass("%s is active", name)
	case !known:
		return unknown("systemd is not available, so the time service cannot be read (a container uses the clock of its host)")
	}
	return fail("no time service is active")
}

func auditDaemon(h *host) outcome {
	name, known := h.activeUnit("auditd")
	switch {
	case name != "":
		return pass("auditd is active")
	case h.program(auditPaths...) == "":
		return fail("auditd is not installed")
	case !known:
		return unknown("auditd is installed, but systemd is not available to say if it runs")
	}
	return fail("auditd is installed but not active")
}

// Services that should rarely be reachable from every network.
var localServices = map[int]string{
	21: "FTP", 23: "Telnet", 111: "rpcbind", 512: "rexec", 513: "rlogin", 514: "rsh",
	2375: "Docker without encryption", 2379: "etcd", 3306: "MySQL", 5432: "PostgreSQL", 5900: "VNC",
	5984: "CouchDB", 6379: "Redis", 9200: "Elasticsearch", 11211: "memcached", 27017: "MongoDB",
}

func exposedServices(h *host) outcome {
	open := map[int]bool{}
	read := false
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := h.Read(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue // IPv6 can be off
		}
		if err != nil {
			return why(err, name)
		}
		read = true
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || f[3] != "0A" { // 0A is listening
				continue
			}
			address, hexPort, ok := strings.Cut(f[1], ":")
			port, err := strconv.ParseUint(hexPort, 16, 16)
			if ok && err == nil && strings.Trim(address, "0") == "" {
				open[int(port)] = true
			}
		}
	}
	if !read {
		return unknown("the list of listening ports was not found")
	}
	var ports []int
	for p := range open {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	var bad, all []string
	for _, p := range ports {
		all = append(all, strconv.Itoa(p))
		if service := localServices[p]; service != "" {
			bad = append(bad, service+" (port "+strconv.Itoa(p)+")")
		}
	}
	switch {
	case len(bad) > 0:
		return fail("listening on all addresses: %s", list(bad))
	case len(all) == 0:
		return pass("no TCP service listens on all addresses")
	}
	return pass("TCP ports open on all addresses, none from the watched list: %s", list(all))
}

func dockerSocket(h *host) outcome {
	m, err := h.Stat("/var/run/docker.sock")
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return unknown("not installed: there is no Docker socket")
	case err != nil:
		return why(err, "the Docker socket")
	case m.Mode.Perm()&0o006 != 0:
		return fail("every user can use the Docker socket (mode %04o), which gives root", m.Mode.Perm())
	}
	return pass("the Docker socket has mode %04o", m.Mode.Perm())
}

const secureBootVariable = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

func linuxSecureBoot(h *host) outcome {
	if !h.exists("/sys/firmware/efi") {
		return unknown("not applicable: this computer did not start with UEFI")
	}
	data, err := h.Read(secureBootVariable)
	if err != nil {
		return why(err, "the Secure Boot variable")
	}
	if len(data) != 5 {
		return unknown("the Secure Boot variable has an unexpected form")
	}
	if data[4] != 1 {
		return fail("Secure Boot is off")
	}
	return pass("Secure Boot is on")
}

func linuxDiskEncryption(h *host) outcome {
	data, err := h.Read("/proc/self/mountinfo")
	if err != nil {
		return why(err, "/proc/self/mountinfo")
	}
	device, kind, source := "", "", ""
	for _, line := range strings.Split(string(data), "\n") {
		before, after, ok := strings.Cut(line, " - ")
		f, a := strings.Fields(before), strings.Fields(after)
		if ok && len(f) > 4 && len(a) > 1 && f[4] == "/" {
			device, kind, source = f[2], a[0], a[1]
		}
	}
	if device == "" || kind == "overlay" || !strings.HasPrefix(source, "/dev/") {
		return unknown("not applicable: the root file system is not on a local disk device (%s)", kind)
	}
	block := "/sys/dev/block/" + device
	if strings.HasPrefix(device, "0:") { // btrfs has no device number of its own
		block = "/sys/class/block/" + path.Base(source)
		if name, mapped := strings.CutPrefix(source, "/dev/mapper/"); mapped {
			names, err := h.Glob("/sys/class/block/dm-*/dm/name")
			if err != nil {
				return why(err, "/sys/class/block")
			}
			for _, file := range names {
				if text, err := h.Read(file); err == nil && strings.TrimSpace(string(text)) == name {
					block = strings.TrimSuffix(file, "/dm/name")
				}
			}
		}
	}
	if !h.exists(block) {
		return unknown("the disk below the root file system could not be read")
	}
	// The encryption layer can be below LVM or RAID.
	level := block
	for range 4 {
		ids, err := h.Glob(level + "/dm/uuid")
		if err != nil {
			return why(err, level)
		}
		for _, file := range ids {
			text, err := h.Read(file)
			if err != nil {
				return why(err, file)
			}
			if strings.HasPrefix(string(text), "CRYPT-") {
				return pass("the root file system is on an encrypted volume")
			}
		}
		level += "/slaves/*"
	}
	return fail("the root file system is not encrypted by this system; encryption by a disk or provider cannot be seen here")
}
