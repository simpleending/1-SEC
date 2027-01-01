package runtime

// Watches who opens the files that hold passwords, root rights, private keys
// and logs. Linux reports each open as it happens (fanotify). The watch only
// observes: it never holds up or refuses an open.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

// SensitiveFileStatus describes what the watch can see.
type SensitiveFileStatus struct {
	State       string `json:"state"` // observed, degraded, unavailable or stopped
	Watched     int    `json:"watched"`
	Opens       uint64 `json:"opens"`
	Unnamed     uint64 `json:"unnamed_programs"` // the program had ended before it could be read
	LossSignals uint64 `json:"loss_signals"`
	NotShown    uint64 `json:"alerts_over_limit"`
	Repeats     uint64 `json:"alerts_repeated"` // the same command did the same again
}

// fileOpen is one open, or one close after writing.
type fileOpen struct {
	path  string
	pid   uint32
	wrote bool
	size  int64
	inode uint64
}

// program is what was known about the process that opened a file.
type program struct {
	entry  processEntry
	detail processDetail
	parent string
}

type fileFinding struct {
	severity         core.Severity
	title, why, kind string
}

type fileGuard struct {
	recent *lru.Cache[uint32, program] // started lately, so also programs that already ended
	seen   *lru.Cache[string, time.Time]
	logs   *lru.Cache[uint64, knownLog]
	opener *lru.Cache[uint32, openerNote] // who opened a password file, as the kernel tells it
	read   func(pid uint32) (program, bool)
	place  func(pid uint32) processPlace
	boxes  sync.Map    // containers whose files are watched
	newBox atomic.Bool // one started just now
	starts func() bool // start notices arrive, so recent fills up
	now    func() time.Time
	age    func(started time.Time) time.Duration
	report func(fileOpen, program, fileFinding)
	wrote  func(fileOpen, program) // told about every write
	more   func() []string         // folders where only writes matter

	// later waits for what belongs to the same deed. Nil does everything at once.
	later   func(time.Duration, func())
	waiting atomic.Int64

	alerts allowance

	mu     sync.Mutex
	status SensitiveFileStatus
}

// knownLog is a log as it was last seen. A new log can get the number of a
// deleted one, so the path has to match too.
type knownLog struct {
	path string
	size int64
}

func newFileGuard(read func(uint32) (program, bool), report func(fileOpen, program, fileFinding)) *fileGuard {
	g := &fileGuard{read: read, report: report, now: time.Now, starts: func() bool { return false }, status: SensitiveFileStatus{State: "starting"}}
	g.recent, _ = lru.New[uint32, program](4096) // fails only for a size below one
	g.seen, _ = lru.New[string, time.Time](4096)
	g.logs, _ = lru.New[uint64, knownLog](4096)
	g.opener, _ = lru.New[uint32, openerNote](1024)
	g.age = func(started time.Time) time.Duration { return g.now().Sub(started) }
	return g
}

var (
	accountFile = regexp.MustCompile(`^/etc/(g?shadow-?|sudoers|sudoers\.d/[^/]+|pam\.conf|pam\.d/[^/]+|security/pwquality\.conf)$`)
	rootRights  = regexp.MustCompile(`^/etc/(sudoers|pam\.conf|sudoers\.d/|pam\.d/)`)
	keyFile     = regexp.MustCompile(`/\.ssh/id_[^/]+$`)
	preloadFile = "/etc/ld.so.preload"
	logFolder   = "/var/log/"

	scriptProgram = regexp.MustCompile(`^(ba|da|z|k|a)?sh$|^(python|perl|ruby|php|node|lua)[\d.]*$`)
	managesHosts  = regexp.MustCompile(`(?i)\b(ansible|ansiballz\w*|salt-(call|minion)|puppet|chef-client|cloud-init)\b`)
)

func names(list string) map[string]bool {
	out := map[string]bool{}
	for _, name := range strings.Fields(list) {
		out[name] = true
	}
	return out
}

// Linux cuts program names to 15 characters.
var (
	accountPrograms = names(`sudo sudo-rs sudoedit su su-rs doas runuser login sshd sshd-session sshd-auth systemd systemd-executo systemd-logind
		systemd-sysuser systemd-tmpfile systemd-userdbd systemd-userwor homectl userdbctl cron crond anacron crontab atd at fcron passwd chpasswd
		chage chfn chsh gpasswd newgrp sg useradd userdel usermod groupadd groupdel groupmod groupmems grpck pwck pwconv pwunconv grpconv
		grpunconv vipw vigr visudo visudo-rs expiry unix_chkpwd unix_update pwhistory_helpe newusers adduser deluser addgroup delgroup faillock
		faillog pam-auth-update pam_timestamp_c authselect dpkg dpkg-preconfigu dpkg-reconfigur dpkg-divert dpkg-statoverri apt apt-get
		apt-listchanges frontend unattended-upgr rpm rpmdb dnf dnf5 yum microdnf zypper pacman apk snapd update-passwd needrestart etckeeper
		aide tripwire samhain osqueryd ossec-syscheckd wazuh-syscheckd wazuh-modulesd rkhunter chkrootkit logcheck lynis falco polkitd
		polkit-agent-he accounts-daemon gdm-session-wor gdm3 lightdm sddm sddm-helper xdm kcheckpass kscreenlocker_g xscreensaver swaylock
		i3lock vlock screen vsftpd proftpd pure-ftpd dovecot auth saslauthd sssd sssd_pam cockpit-session cockpit-tls cupsd openvpn samba smbd
		winbindd newaliases accountsservice debconf-show google_guest_ag waagent amazon-ssm-agen pkexec greetd xrdp-sesman VGAuthService`)
	backupPrograms = names(`tar bsdtar rsync restic borg duplicity duplicati kopia bacula-fd rsnapshot rdiff-backup tarsnap amanda cpio dump`)
	keyPrograms    = names(`ssh ssh-add ssh-agent ssh-keygen ssh-copy-id scp sftp sshd sshd-session sshfs git git-remote-http mosh autossh
		gpg-agent gnome-keyring-d kwalletd5 kwalletd6 ansible-playboo ansible terraform packer vagrant code remmina filezilla`)
	logPrograms = names(`logrotate rsyslogd syslogd syslog-ng systemd-journal journalctl savelog newsyslog cronolog rotatelogs dpkg apt apt-get
		cloud-init auditd wazuh-logcollec`)
	serverPrograms = names(`nginx apache2 httpd lighttpd caddy php-fpm uwsgi gunicorn tomcat java node postgres mysqld mariadbd mongod
		redis-server memcached dockerd containerd`)
)

// known is true when the program has a name from the list and really is that
// program: a copy or script called "sudo" in another folder does not count.
func (p program) known(list map[string]bool) bool {
	name, path := p.entry.name, strings.TrimSuffix(p.detail.path, " (deleted)")
	if strings.HasPrefix(name, "(") { // systemd before it starts the service
		return strings.HasPrefix(path, "/usr/lib/systemd/") || strings.HasPrefix(path, "/lib/systemd/")
	}
	if !list[name] || path == "" {
		return list[name]
	}
	if !packagedProgram.MatchString(path) || strings.Contains(path, "/../") {
		return false
	}
	if !scriptProgram.MatchString(filepath.Base(path)) {
		return true
	}
	// Only the script itself counts, not a name that stands somewhere behind it.
	for i, arg := range strings.Fields(p.detail.commandLine) {
		if i == 0 || plainSwitch.MatchString(arg) && (!strings.Contains(arg, "s") || strings.HasPrefix(filepath.Base(path), "python")) {
			continue
		}
		return (packagedProgram.MatchString(arg) || arg == packageQuestions) && !strings.Contains(arg, "/../") && strings.HasPrefix(filepath.Base(arg), name)
	}
	return false
}

// packageQuestions asks the questions of packages on Debian and Ubuntu.
const packageQuestions = "/usr/share/debconf/frontend"

// plainSwitch are settings of an interpreter that bring no code along. A shell
// with -s reads its commands from somewhere else.
var plainSwitch = regexp.MustCompile(`^-[wTtuEesIBO]+$`)

// judge decides whether this program has a reason to open the file.
func (g *fileGuard) judge(o fileOpen, p program) (f fileFinding, found bool) {
	switch {
	case o.path == preloadFile:
		if !o.wrote || p.known(accountPrograms) {
			return f, false
		}
		return fileFinding{core.SeverityHigh, "Library Forced Into Every Program", "Linux loads the library named there into every program that starts. Almost nothing needs this. MITRE ATT&CK T1574.006.", "library_path_hijack"}, true
	case accountFile.MatchString(o.path):
		if p.known(accountPrograms) || p.entry.name == "" && !o.wrote {
			return f, false
		}
		if o.wrote && rootRights.MatchString(o.path) {
			f = fileFinding{core.SeverityMedium, "Rules For Root Rights Changed", "These files decide who may sign in and who gets root rights. MITRE ATT&CK T1548.003, T1556.003.", "sensitive_file_change"}
		} else {
			f = fileFinding{core.SeverityMedium, "Password Or Sign-In File Read", "Programs that check passwords read it. This one does not. MITRE ATT&CK T1003.008.", "sensitive_file_read"}
		}
		switch server := serverPrograms[programName(p.entry.name)]; {
		case server && !p.entry.started.IsZero() && g.age(p.entry.started) <= 5*time.Second:
			return f, false // it looks up its account while it starts
		case server && p.entry.started.IsZero() && !o.wrote:
			return f, false // it ended at once, as with nginx -t
		case server:
			f.severity, f.why = core.SeverityHigh, "A server program that was already running opened it. That happens after a break-in. MITRE ATT&CK T1003.008."
		case p.known(backupPrograms) || managesHosts.MatchString(p.detail.commandLine):
			f.severity = core.SeverityLow
		}
		return f, true
	case keyFile.MatchString(o.path) && !strings.HasSuffix(o.path, ".pub"):
		if p.known(keyPrograms) || p.known(accountPrograms) || p.entry.name == "" {
			return f, false
		}
		f = fileFinding{core.SeverityMedium, "Private Key Read", "Whoever has this key can sign in as its owner. MITRE ATT&CK T1552.004.", "sensitive_file_read"}
		if p.known(backupPrograms) || managesHosts.MatchString(p.detail.commandLine) {
			f.severity = core.SeverityLow
		}
		return f, true
	case strings.HasSuffix(o.path, "/.ssh/authorized_keys"):
		if !o.wrote || p.known(keyPrograms) || p.known(accountPrograms) {
			return f, false
		}
		return fileFinding{core.SeverityLow, "List Of Accepted Keys Changed", "A key in this file can sign in without a password. Check that you know the new one. MITRE ATT&CK T1098.004.", "sensitive_file_change"}, true
	case strings.HasPrefix(o.path, logFolder):
		before, _ := g.logs.Get(o.inode)
		g.logs.Add(o.inode, knownLog{o.path, o.size})
		if before.size == 0 || before.path != o.path || o.size != 0 || p.known(logPrograms) {
			return f, false
		}
		return fileFinding{core.SeverityMedium, "Log Emptied", "The file held entries before this program opened it. Attackers wipe logs to hide what they did. MITRE ATT&CK T1685.006.", "protection_disabled"}, true
	}
	return f, false
}

func (g *fileGuard) who(pid uint32) (program, bool) {
	if p, ok := g.read(pid); ok {
		return p, true
	} else {
		return g.ended(pid, p)
	}
}

// ended looks for a program that is gone among those that started lately.
func (g *fileGuard) ended(pid uint32, ending program) (program, bool) {
	for range 3 { // the start notice may still be on its way
		if p, ok := g.recent.Get(pid); ok {
			return p, true
		}
		if !g.starts() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return ending, ending.entry.name != "" // a name can be all that is left
}

func (g *fileGuard) opened(o fileOpen) {
	if int(o.pid) == os.Getpid() {
		return
	}
	g.mu.Lock()
	g.status.Opens++
	g.mu.Unlock()
	if strings.HasPrefix(o.path, logFolder) && o.size != 0 {
		g.logs.Add(o.inode, knownLog{o.path, o.size})
		return // no need to look up the program
	}
	// Waiting here would hold up the look at the next program, which can end too.
	p, named := g.read(o.pid)
	if named || strings.HasPrefix(o.path, logFolder) {
		if !named {
			p, named = g.ended(o.pid, p)
		}
		g.openedBy(o, p, named)
		return
	}
	g.after(time.Millisecond, func() {
		p, named := g.ended(o.pid, p)
		if p.entry.name != "" || g.nameOf(o, &p) {
			g.openedBy(o, p, named || p.entry.name != "")
			return
		}
		g.after(100*time.Millisecond, func() { // the word of the kernel may come a little later
			g.nameOf(o, &p)
			g.openedBy(o, p, p.entry.name != "")
		})
	})
}

type openerNote struct {
	path, name string
	at         time.Time
}

func (g *fileGuard) noteOpener(pid uint32, path, name string) {
	g.opener.Add(pid, openerNote{path, name, g.now()})
}

// nameOf gives a program that ended the name that the kernel knew it by.
func (g *fileGuard) nameOf(o fileOpen, p *program) bool {
	note, ok := g.opener.Get(o.pid)
	if !ok || note.path != o.path || g.now().Sub(note.at) > 2*time.Second {
		return false
	}
	p.entry.name = note.name
	return note.name != ""
}

// after does something a little later, unless too much waits already.
func (g *fileGuard) after(wait time.Duration, do func()) {
	if g.later == nil || g.waiting.Load() >= 1000 {
		do()
		return
	}
	g.waiting.Add(1)
	g.later(wait, func() { defer g.waiting.Add(-1); do() })
}

const (
	sameDeed    = 1500 * time.Millisecond
	sameCommand = 10 * time.Minute
)

func (g *fileGuard) openedBy(o fileOpen, p program, named bool) {
	if o.wrote && g.wrote != nil {
		g.wrote(o, p)
	}
	f, found := g.judge(o, p)
	tell := func() {
		if f, found := g.allow(o, p, f, named, found); found {
			g.report(o, p, f)
		}
	}
	wrote := fmt.Sprint("wrote\x00", o.path, "\x00", o.pid)
	switch {
	case o.wrote:
		if rootRights.MatchString(o.path) {
			g.seen.Add(wrote, g.now())
		}
		if found && !named {
			g.after(sameDeed, tell) // another notice may still name the program
			return
		}
	case found && rootRights.MatchString(o.path):
		// Whoever writes a file opens it first. That is one deed.
		g.after(sameDeed, func() {
			if last, ok := g.seen.Get(wrote); !ok || g.now().Sub(last) > 2*sameDeed {
				tell()
			}
		})
		return
	}
	tell()
}

// allow counts the open, and drops repeats and floods. Each account has a limit
// of its own for each kind of alert, so that nobody can hide what others do, or
// one deed behind many of another kind.
func (g *fileGuard) allow(o fileOpen, p program, f fileFinding, named, found bool) (fileFinding, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !named {
		g.status.Unnamed++
	}
	if !found {
		return f, false
	}
	now, key := g.now(), fmt.Sprint(f.title, "\x00", o.path, "\x00", o.pid, p.entry.started, p.detail.commandLine)
	if last, again := g.seen.Get(key); again && now.Sub(last) < time.Minute {
		return f, false
	}
	// A command that runs again and again is one cause.
	same := fmt.Sprint("same\x00", f.severity, f.title, "\x00", o.path, "\x00", p.detail.uid, "\x00", p.detail.place.container, "\x00", p.detail.path, "\x00", p.entry.name, "\x00", p.detail.commandLine, "\x00", p.parent)
	if last, again := g.seen.Get(same); again && now.Sub(last) < sameCommand {
		g.seen.Add(key, now)
		g.status.Repeats++
		return f, false
	}
	// A program that ended at once is often known only in part. The same program
	// at the same file is no new alert then, but it is counted.
	partly := func(uid string) string {
		return fmt.Sprint("partly\x00", f.severity, f.title, "\x00", o.path, "\x00", uid, "\x00", p.detail.place.container, "\x00", p.entry.name)
	}
	if p.detail.path == "" || p.detail.commandLine == "" || p.parent == "" && p.entry.ppid != 0 {
		if last, again := g.seen.Get(partly(p.detail.uid)); again && now.Sub(last) < sameCommand {
			g.seen.Add(key, now)
			g.status.Repeats++
			return f, false
		}
	}
	if o.wrote {
		write := fmt.Sprint("told\x00", f.title, "\x00", o.path)
		if last, again := g.seen.Get(write); again && !named && now.Sub(last) < time.Minute {
			return f, false // the writer is known by now
		}
		g.seen.Add(write, now)
	}
	g.seen.Add(key, now)
	account := p.detail.uid + " " + f.title
	if f.severity >= core.SeverityHigh {
		account += " serious"
	}
	if ok, tell := g.alerts.take(now, account, 1, maxAccountAlerts); !ok {
		g.status.NotShown++
		return heldBack, tell
	}
	g.seen.Add(same, now)
	g.seen.Add(partly(p.detail.uid), now)
	g.seen.Add(partly(""), now)
	return f, true
}

func (g *fileGuard) set(state string, watched int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.status.State != "stopped" {
		g.status.State, g.status.Watched = state, watched
		if state == "observed" && g.status.LossSignals > 0 {
			g.status.State = "degraded"
		}
	}
}

func (g *fileGuard) lost() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.status.LossSignals++
	g.status.State = "degraded"
}

func (g *fileGuard) snapshot() *SensitiveFileStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	status := g.status
	return &status
}

// programEvent describes something that a running program did.
func (s *processSensor) programEvent(kind, summary string, p program, severity core.Severity) *core.SecurityEvent {
	event := core.NewSecurityEvent(ModuleName, kind, severity, summary)
	event.Source, event.ObservationOnly = processMonitorSource, true
	event.Details["process_name"], event.Details["host_id"] = cleanProcessText(p.entry.name, maxProcessNameBytes), s.host
	event.Details["process_uid"], event.Details["parent_process"] = p.detail.uid, cleanProcessText(p.parent, maxProcessNameBytes)
	if box := p.detail.place.container; box != "" {
		event.Details["container_mount_id"] = box
	}
	if source, ok := s.source.(interface {
		entry(uint32) (processEntry, bool, error)
	}); ok {
		if line := ancestors(p.entry, func(pid uint32) (processEntry, bool) { e, _, err := source.entry(pid); return e, err == nil }); line != "" {
			event.Details["ancestors"] = line
		}
	}
	return event
}

// startFileGuard follows the sensitive files until ctx ends.
func (w *Watcher) startFileGuard(ctx context.Context, s *processSensor) {
	source, ok := s.source.(interface {
		entry(uint32) (processEntry, bool, error)
	})
	if !ok {
		return
	}
	g := newFileGuard(func(pid uint32) (program, bool) {
		entry, _, err := source.entry(pid)
		if err != nil {
			return program{}, false
		}
		p := program{entry: entry, detail: s.source.detail(entry)}
		parent, _, _ := source.entry(entry.ppid)
		p.parent = parent.name
		return p, p.detail.commandLine != "" || p.detail.path != ""
	}, func(o fileOpen, p program, f fileFinding) {
		event := s.programEvent("sensitive_file_open", f.title+": "+o.path, p, f.severity)
		event.Details["path"], event.Details["monitor_source"] = o.path, "file_open"
		name := event.Details["process_name"].(string)
		if name == "" {
			name = "A program that had already ended"
		}
		if o.wrote && w.startSeen.again("open", "file\x00"+o.path, "", f.severity) {
			return
		}
		w.raiseAlert(event, f.severity, f.title,
			name+" opened "+o.path+". Command: "+truncate(shownCommandLine(event, p.detail.commandLine), 200)+" (parent: "+event.Details["parent_process"].(string)+"). "+f.why, f.kind)
	})
	if from, ok := s.source.(interface {
		age(time.Time) time.Duration
	}); ok {
		g.age = from.age
	}
	g.starts = func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.status.Kernel != nil && (s.status.Kernel.State == "observed" || s.status.Kernel.State == "degraded")
	}
	if from, ok := s.source.(interface {
		place(uint32, string) processPlace
	}); ok {
		g.place = func(pid uint32) processPlace { return from.place(pid, "") }
	}
	g.wrote, g.more = w.noteWriter, w.writtenFolders
	g.later = func(wait time.Duration, do func()) {
		time.AfterFunc(wait, func() {
			if ctx.Err() == nil {
				do()
			}
		})
	}
	s.files = g
	go func() {
		defer close(s.filesDone)
		watchSensitiveFiles(ctx, g)
	}()
}

// sensitiveFolders lists what is watched now. New homes are found later.
func sensitiveFolders() (files, folders []string) {
	files = []string{"/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", "/etc/sudoers", "/etc/pam.conf", "/etc/security/pwquality.conf", preloadFile}
	folders = []string{"/etc/sudoers.d", "/etc/pam.d", "/root/.ssh"}
	homes, _ := filepath.Glob("/home/*/.ssh")
	folders = append(folders, homes[:min(len(homes), 1000)]...)
	folders = append(folders, "/var/log")
	below, _ := os.ReadDir("/var/log")
	for _, d := range below[:min(len(below), 200)] {
		if d.IsDir() && d.Name() != "journal" {
			folders = append(folders, logFolder+d.Name())
		}
	}
	return files, folders
}
