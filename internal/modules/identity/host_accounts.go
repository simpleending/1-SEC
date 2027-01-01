package identity

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

// hostAccounts remembers what was done to the accounts of a computer within a
// day, so that one piece of work gives one alert.
type hostAccounts struct {
	mu       sync.Mutex
	accounts *lru.Cache[string, *hostAccount]
	hosts    *lru.Cache[string, *newAccounts]
}

type hostAccount struct {
	created time.Time
	power   core.AdminPower // highest group that was reported
	told    time.Time
	shell   string // the last one that the log named
}

// programNames are accounts that Linux systems and packages make for programs.
var programNames = regexp.MustCompile(`^(_.*|systemd-.*|nobody|daemon|bin|sys|games|man|lp|mail|news|uucp|proxy|www-data|backup|list|irc|sshd|ftp|apache|nginx|httpd|www|mysql|mariadb|postgres|redis|mongodb?|rabbitmq|memcache|elasticsearch|tomcat|jenkins|git|postfix|dovecot|exim|named|bind|ntp|chrony|messagebus|dbus|syslog|polkitd|rpc|rpcuser|squid|haproxy|grafana|prometheus|zabbix|nagios|docker)$`)

type newAccounts struct {
	since   time.Time
	n, told int
}

func newHostAccounts() *hostAccounts {
	accounts, _ := lru.New[string, *hostAccount](10000)
	hosts, _ := lru.New[string, *newAccounts](1000)
	return &hostAccounts{accounts: accounts, hosts: hosts}
}

func (h *hostAccounts) account(event *core.SecurityEvent, name string) *hostAccount {
	key := core.HistoryKey(event, name, "")
	a, ok := h.accounts.Get(key)
	if !ok {
		a = &hostAccount{}
		h.accounts.Add(key, a)
	}
	return a
}

// signInShell is false for the programs that end at once.
func signInShell(shell string) bool {
	switch path.Base(shell) {
	case "nologin", "false", "true", "sync", "halt", "shutdown":
		return false
	}
	return true // no shell at all means /bin/sh
}

// firstPersonUID is the lowest number that Linux gives to people. Programs get
// the numbers below it.
const firstPersonUID = 1000

func (m *Monitor) handleLinuxAccount(event *core.SecurityEvent) {
	name := getStringDetail(event, "username")
	if name == "" {
		return
	}
	m.hosts.mu.Lock()
	defer m.hosts.mu.Unlock()
	account := m.hosts.account(event, name)
	action := getStringDetail(event, "action")
	shell := getStringDetail(event, "shell")
	uid, err := strconv.ParseUint(getStringDetail(event, "uid"), 10, 32)
	oldShell := cmp.Or(getStringDetail(event, "old_shell"), account.shell) // chsh names only the new one

	switch {
	case err == nil && uid == 0 && name != "root":
		m.raiseAlert(event, core.SeverityHigh, "Second Root Account",
			fmt.Sprintf("Account %q has the number 0 on this computer, which gives it all rights of root under another name. MITRE ATT&CK T1136.001, T1098.", name),
			"second_root_account")
	case event.Type == "user_created":
		*account = hostAccount{created: time.Now(), shell: shell}
		if err == nil && uid < firstPersonUID && !signInShell(shell) {
			return // an installer made it for a program
		}
		host := core.HistoryKey(event, "", "")
		count, ok := m.hosts.hosts.Get(host)
		if !ok || time.Since(count.since) > 24*time.Hour {
			count = &newAccounts{since: time.Now()}
			m.hosts.hosts.Add(host, count)
		}
		count.n++
		if !core.WorthTelling(count.n, &count.told) {
			return
		}
		more := ""
		if count.n > 1 {
			more = fmt.Sprintf(" It is number %d within a day; the others are in the event list.", count.n)
		}
		m.raiseAlert(event, core.SeverityLow, "New Account On This Computer",
			fmt.Sprintf("Account %q (number %s, shell %s) was made on this computer.%s Check that somebody asked for it. MITRE ATT&CK T1136.001.",
				name, cmp.Or(getStringDetail(event, "uid"), "unknown"), cmp.Or(shell, "not set"), more),
			"host_account_created")
	case event.Type == "role_change":
		power := core.EventAdminRole(event)
		if power == core.NoAdmin || name == "root" || power <= account.power && time.Since(account.told) < 24*time.Hour {
			return
		}
		account.power, account.told = power, time.Now()
		severity, can := core.SeverityHigh, "Its members can do everything that root can."
		if power == core.PartialAdmin {
			severity, can = core.SeverityMedium, "Its members can become root with a few commands. Developers are often put into it."
		}
		group := getStringDetail(event, "new_role")
		made := ""
		if !account.created.IsZero() && time.Since(account.created) < 24*time.Hour {
			made = fmt.Sprintf(" The account is new: it was made %s before.", time.Since(account.created).Round(time.Second))
		}
		by := ""
		if who := getStringDetail(event, "granted_by"); who != "" {
			by = fmt.Sprintf(" by %q", who)
		}
		m.raiseAlert(event, severity, "Account Put Into An Administrator Group",
			fmt.Sprintf("Account %q was added to the group %q%s. %s%s Remove it if nobody asked for it. MITRE ATT&CK T1098.007.", name, group, by, can, made),
			"privilege_escalation")
	case action == "shell" && oldShell == "" && signInShell(shell) && (programNames.MatchString(name) || core.ServiceAccount(event, name)):
		account.shell = cmp.Or(shell, "/bin/sh")
		m.raiseAlert(event, core.SeverityLow, "Account Of A Program Got A Command Line",
			fmt.Sprintf("Account %q now gets %s. The log does not say what it had before, and by its name it belongs to a program, which needs none. MITRE ATT&CK T1098, T1078.003.", name, account.shell),
			"account_weakened")
	case action == "shell" && (oldShell == "" || signInShell(oldShell) || !signInShell(shell)):
		account.shell = cmp.Or(shell, "/bin/sh")
	case action == "shell":
		account.shell = cmp.Or(shell, "/bin/sh")
		m.raiseAlert(event, core.SeverityMedium, "Account Without A Command Line Got One",
			fmt.Sprintf("Account %q could not sign in to a command line before and now gets %s. Accounts of programs do not need one. MITRE ATT&CK T1098, T1078.003.", name, shell),
			"account_weakened")
	case event.Type == "password_changed":
		if time.Since(account.created) < 10*time.Minute {
			return // the first password of a new account
		}
		m.raiseAlert(event, core.SeverityLow, "Password Changed On This Computer",
			fmt.Sprintf("The password of account %q was changed. The log does not say by whom. MITRE ATT&CK T1098.", name),
			"account_mutation")
	}
}
