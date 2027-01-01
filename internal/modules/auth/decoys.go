package auth

// Decoy accounts exist only to be found by an attacker. Nobody uses them, so
// each sign-in attempt with one is told, also one that was refused.

import (
	"cmp"
	"fmt"
	"os/user"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

const (
	decoyRepeat    = 24 * time.Hour
	decoyAddresses = 5 // are told one by one, and then a few of many
	maxDecoyPlaces = 1000
)

type decoyWatch struct {
	clock *eventClock
	names core.DecoyAccounts
	mu    sync.Mutex
	// people are the keys of those who got in under such a name. A later event
	// may hold only their ID, or a new name.
	people *lru.Cache[string, bool]
	told   *lru.Cache[string, *decoyRecord]
}

type decoyRecord struct {
	since time.Time
	from  map[string]bool
	told  int // the number of addresses in the latest alert
}

func newDecoyWatch(names core.DecoyAccounts) *decoyWatch {
	if len(names) == 0 {
		return nil
	}
	people, _ := lru.New[string, bool](2000)
	told, _ := lru.New[string, *decoyRecord](4096)
	return &decoyWatch{names: names, people: people, told: told}
}

// tell is true once a day for each account and address. With many addresses it
// is true for the first ones, and then each time when they are ten times as many.
func (w *decoyWatch) tell(account, address string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.told.Get(account)
	if !ok || w.clock.since(r.since).Abs() >= decoyRepeat {
		r = &decoyRecord{since: w.clock.now(), from: map[string]bool{}}
		w.told.Add(account, r)
	}
	if r.from[address] || len(r.from) >= maxDecoyPlaces {
		return false
	}
	r.from[address] = true
	return core.WorthTelling(len(r.from), &r.told) || len(r.from) <= decoyAddresses
}

type decoyUse int

const (
	decoyUnused decoyUse = iota
	decoyTried
	decoyIn // somebody is signed in with it
)

// accountTools write about an account into the sign-in log when an
// administrator sets it up. That is no sign-in.
var accountTools = []string{"useradd", "usermod", "userdel", "adduser", "deluser", "newusers", "groupadd", "groupmod", "groupdel", "gpasswd", "passwd", "chpasswd", "chage", "chfn", "chsh"}

func decoyUseOf(event *core.SecurityEvent) decoyUse {
	switch event.Type {
	case "login_success", "auth_success", "session_activity", "token_usage", "api_key_usage", "oauth_token", "smb_connection", "winrm_connection":
		if worked(event) {
			return decoyIn
		}
		return decoyTried
	case "mfa_attempt":
		if getStringDetail(event, "success") == "true" {
			return decoyIn
		}
		return decoyTried
	case "rdp_connection":
		if getStringDetail(event, "reported_by") == "windows" {
			return decoyIn
		}
		return decoyTried // a network sensor sees only the name that was typed
	case "auth_attempt", "login_attempt":
		if slices.Contains(accountTools, strings.ToLower(getStringDetail(event, "syslog_app"))) {
			return decoyUnused
		}
		return decoyTried
	case "login_failure", "auth_failure", "passkey_auth", "password_spray", "distributed_auth", "auth_downgrade":
		return decoyTried
	case "kerberos_event":
		if ticket := kerberosAsks(event); strings.HasSuffix(ticket, "REQ") || !worked(event) || getStringDetail(event, "pre_auth_type") == "0" {
			return decoyTried // a ticket without pre-authentication proves no password
		}
		return decoyIn
	}
	return decoyUnused
}

func kerberosAsks(event *core.SecurityEvent) string {
	return strings.ToUpper(cmp.Or(getStringDetail(event, "ticket_type"), getStringDetail(event, "kerberos_message"), getStringDetail(event, "message_type")))
}

// find returns the entry of the settings that an event is about.
func (w *decoyWatch) find(event *core.SecurityEvent, person func(*core.SecurityEvent) string) string {
	domain := getStringDetail(event, "domain")
	exact := core.AccountName(event, "A") == "A"
	for _, key := range []string{"username", "user_id", "account_id", "user_sid"} {
		if entry := w.names.Match(getStringDetail(event, key), domain, exact); entry != "" {
			return entry
		}
	}
	if n := namesOf(event); w.people.Len() > 0 && n.byID != "" && w.people.Contains(person(event)) {
		return cmp.Or(getStringDetail(event, "username"), getStringDetail(event, "user_id"), getStringDetail(event, "account_id"), getStringDetail(event, "user_sid"))
	}
	return ""
}

func (f *Fortress) checkDecoy(event *core.SecurityEvent) {
	if f.decoys == nil {
		return
	}
	use := decoyUseOf(event)
	if use == decoyUnused {
		return
	}
	from := event.SourceIP
	if from == "" {
		from = "an unknown address"
		if computer := getStringDetail(event, "workstation"); computer != "" {
			from = fmt.Sprintf("a computer that calls itself %q", truncate(computer, 100))
		}
	}
	entry := f.decoys.find(event, f.person)
	if entry == "" {
		f.checkDecoyService(event, from)
		return
	}
	typed := truncate(cmp.Or(getStringDetail(event, "username"), entry), 100)
	place := core.AddressKey(event.SourceIP)
	if place == "" {
		place = from
	}
	if use == decoyTried {
		if f.decoys.tell(entry, place) {
			f.raiseAlert(event.WithNames("user", entry), core.SeverityHigh,
				"Somebody Tries A Decoy Account",
				fmt.Sprintf("A sign-in as %q was tried from %s. This is one of your decoy accounts, and nobody has a reason to use it. Somebody found the name in your directory or on a computer, or guesses names. MITRE ATT&CK T1110.", typed, from),
				"decoy_account_tried")
		}
		return
	}
	if namesOf(event).byID != "" {
		f.decoys.people.Add(f.person(event), true)
	}
	if f.decoys.tell("in "+entry, place) {
		f.raiseAlert(event.WithNames("user", entry), core.SeverityCritical,
			"Somebody Is Signed In With A Decoy Account",
			fmt.Sprintf("The account %q is in use from %s (%s). This is one of your decoy accounts, and nobody has a reason to use it, so an attacker very likely has its password or key. MITRE ATT&CK T1078.", typed, from, event.Type),
			"decoy_account_used")
	}
}

// checkDecoyService reports a Kerberos ticket for the service of a decoy.
// Attackers ask for such tickets to guess the password without further sign-ins.
func (f *Fortress) checkDecoyService(event *core.SecurityEvent, from string) {
	if event.Type != "kerberos_event" {
		return
	}
	service := getStringDetail(event, "service_name")
	entry := f.decoys.names.Match(service, getStringDetail(event, "domain"), false)
	if entry == "" || !f.decoys.tell("ticket "+entry, core.AddressKey(event.SourceIP)) {
		return
	}
	f.raiseAlert(event.WithNames("user", entry, service), core.SeverityHigh,
		"Service Ticket For A Decoy Account",
		fmt.Sprintf("%q asked from %s for a Kerberos ticket of %q. This is one of your decoy accounts, and no program uses its service. Attackers collect such tickets to guess the passwords behind them. Look at this computer and account first. MITRE ATT&CK T1558.003.",
			truncate(cmp.Or(getStringDetail(event, "username"), "An account without a name"), 100), from, truncate(service, 100)),
		"decoy_account_tried")
}

// guessedNames are tried against every open server all day long.
var guessedNames = strings.Fields(`root admin administrator administrador administrateur adm user users guest test testuser test1 demo support backup info mail
	ubuntu debian centos ec2-user azureuser opc pi vagrant ansible jenkins deploy deployer git gitlab github docker hadoop spark kafka elastic elasticsearch
	oracle postgres mysql mariadb mssql sa sys system mongodb redis ftp ftpuser anonymous nobody www www-data web webmaster apache nginx tomcat
	nagios zabbix minecraft steam server office sales scan scanner printer student public default operator manager dev developer service krbtgt`)

// DecoyWarnings names decoys that will not work as such.
func DecoyWarnings(cfg *core.Config) (warnings []string) {
	decoys, err := core.ReadDecoyAccounts(cfg)
	if err != nil || len(decoys) == 0 {
		return nil
	}
	admins, _ := core.AdminAccounts(cfg)
	own := ""
	if u, err := user.Current(); err == nil {
		own = u.Username
	}
	return decoyWarnings(decoys, admins, own)
}

func decoyWarnings(decoys core.DecoyAccounts, admins map[string]bool, own string) (warnings []string) {
	warn := func(entry, why string) {
		warnings = append(warnings, fmt.Sprintf("auth_fortress decoy_accounts: %q %s", core.PlainText(entry, 100), why))
	}
	entries := map[string]bool{}
	for _, entry := range decoys {
		entries[entry] = true
	}
	for entry := range entries {
		name := strings.ToLower(entry)
		if _, after, ok := strings.Cut(name, `\`); ok {
			name = after
		}
		name, _, _ = strings.Cut(name, "@")
		if slices.Contains(guessedNames, name) {
			warn(entry, "is a name that bots try all day, so it will raise alerts without an attack on you; choose a name that fits your company and that nobody would guess")
		}
		if admins[strings.ToLower(entry)] {
			warn(entry, "is also in identity_monitor admin_accounts; a decoy must be an account that nobody uses")
		}
	}
	if entry := decoys.Match(own, "", false); own != "" && entry != "" {
		warn(entry, "is the account that runs 1-SEC itself; a decoy must be an account that nobody uses")
	}
	slices.Sort(warnings)
	return warnings
}
