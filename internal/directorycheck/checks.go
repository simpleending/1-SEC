package directorycheck

import (
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

const (
	day               = 24 * time.Hour
	oldServiceKey     = 365 * day
	oldAdminKey       = 365 * day
	oldTicketKey      = 180 * day
	unusedAdmin       = 90 * day
	unusedAccount     = 90 * day
	usualDelay        = 14 * day // of lastLogonTimestamp, if the domain sets nothing else
	newAccount        = 30 * day
	namesInText       = 10
	maxListedAccounts = 1000
)

// Result is one check, with the accounts that it is about.
type Result struct {
	hostcheck.Result
	Accounts []string `json:"accounts,omitempty"` // at most 1000
	Total    int      `json:"accounts_total,omitempty"`
}

type check struct {
	id, title, fix string
	run            func(*Directory, time.Time) finding
}

type finding struct {
	status, detail string
	accounts       []string
}

func unknown(format string, a ...any) finding {
	return finding{status: hostcheck.Unknown, detail: fmt.Sprintf(format, a...)}
}
func pass(format string, a ...any) finding {
	return finding{status: hostcheck.Pass, detail: fmt.Sprintf(format, a...)}
}

var checks = []check{
	{"anonymous_read", "Nobody can read accounts without signing in", "Take the right to read away from ANONYMOUS LOGON and turn off anonymous access: in Active Directory, the 7th character of dSHeuristics must not be 2", checkAnonymous},
	{"kerberos_preauthentication", "Every account needs Kerberos pre-authentication", "Turn off \"Do not require Kerberos preauthentication\" for these accounts and change their passwords", checkPreAuth},
	{"service_password_age", "Service accounts have recent passwords", "Change these passwords to long random ones, or better, move the services to group managed service accounts", checkServicePasswords},
	{"unconstrained_delegation", "Only domain controllers have unconstrained delegation", "Turn it off, or use constrained or resource-based delegation. Mark administrators as \"sensitive and cannot be delegated\"", checkDelegation},
	{"admin_password_expires", "Passwords of administrators expire", "Turn off \"Password never expires\". For one account for emergencies, a long random password in a safe is a good reason to accept this", checkAdminExpiry},
	{"admin_password_age", "Administrators have recent passwords", "Change these passwords", checkAdminPasswords},
	{"unused_administrators", "Every administrator account is in use", "Ask who owns them, and disable those that nobody needs", checkUnusedAdmins},
	{"krbtgt_password_age", "The password of krbtgt is recent", "Change it twice, and wait at least one ticket lifetime (10 hours) and a complete replication in between. Microsoft describes the steps", checkTicketKey},
	{"machine_account_quota", "Users cannot add computers to the domain", "Set ms-DS-MachineAccountQuota of the domain to 0, and give the right to join computers to one group", checkQuota},
	{"directory_replication", "Only domain controllers and administrators can copy the passwords", "Take the right \"Replicating Directory Changes All\" away. A server that syncs the directory, such as Entra Connect, can need it: protect it like a domain controller", checkCopy},
}

// ordinaryChecks run only when somebody asks for them.
var ordinaryChecks = []check{
	{"unused_accounts", "Every ordinary account is in use", "Ask who owns them, and disable those that nobody needs. Delete them later, when nobody missed them", checkUnusedAccounts},
	{"people_password_expires", "Passwords of ordinary people expire", "Turn off \"Password never expires\", or set a maximum age in the password policy. A second factor for everybody and a check for leaked passwords are a good reason to accept this", checkPeopleExpiry},
}

// Run does all checks. The same directory and time give the same results.
func (d *Directory) Run(now time.Time) []Result {
	todo := checks
	if d.Ordinary {
		todo = slices.Concat(checks, ordinaryChecks)
	}
	results := make([]Result, 0, len(todo))
	for _, c := range todo {
		f := unknown("only an Active Directory has this")
		if d.active || c.id == "anonymous_read" {
			f = c.run(d, now)
		}
		if d.cut && f.status == hostcheck.Pass {
			f.status, f.detail = hostcheck.Unknown, "not everything was read. So far: "+f.detail
		}
		r := Result{Result: hostcheck.Result{ID: c.id, Title: c.title, Status: f.status, Detail: core.PlainText(f.detail, 1500)}, Total: len(f.accounts)}
		if f.status == hostcheck.Fail {
			r.Fix = c.fix
		}
		for _, name := range f.accounts[:min(len(f.accounts), maxListedAccounts)] {
			r.Accounts = append(r.Accounts, plain(name))
		}
		results = append(results, r)
	}
	return results
}

// judge goes through accounts. bad returns whether an account is a finding, and
// false in known when the directory does not say it.
func (d *Directory) judge(which func(*account) bool, bad func(*account) (bad, known bool), text, good string) finding {
	var names []string
	seen, dark := 0, 0
	for _, a := range d.accounts {
		if !a.flagsKnown {
			dark++
			continue
		}
		if !which(a) {
			continue
		}
		seen++
		isBad, known := bad(a)
		if !known {
			dark++
		} else if isBad {
			names = append(names, a.name)
		}
	}
	switch {
	case len(names) > 0:
		return named(names, text)
	case len(d.accounts) == 0:
		return unknown("no account was read")
	case dark > 0:
		return unknown("the directory does not say enough about %d accounts", dark)
	}
	return pass("%s (%d looked at)", good, seen)
}

func named(names []string, text string) finding {
	slices.Sort(names)
	detail := fmt.Sprintf("%d %s: %s", len(names), text, strings.Join(names[:min(len(names), namesInText)], ", "))
	if more := len(names) - namesInText; more > 0 {
		detail += fmt.Sprintf(" and %d more", more)
	}
	return finding{hostcheck.Fail, detail, names}
}

func person(a *account) bool { return a.enabled() && !a.computer && !a.managed }

func checkAnonymous(d *Directory, _ time.Time) finding {
	switch {
	case d.anonymous == nil:
		return unknown("only a connection can tell this")
	case *d.anonymous:
		return finding{status: hostcheck.Fail, detail: "a person was found without a sign-in"}
	}
	return pass("the server gave nothing without a sign-in")
}

func checkPreAuth(d *Directory, _ time.Time) finding {
	return d.judge((*account).enabled, func(a *account) (bool, bool) { return a.flags&flagNoPreAuth != 0, true },
		"accounts give everybody something to guess their password with", "no account does without it")
}

func older(s stamp, than time.Duration, now time.Time) (bad, known bool) {
	return s.known && !s.at.IsZero() && now.Sub(s.at) > than, s.known
}

func checkServicePasswords(d *Directory, now time.Time) finding {
	return d.judge(func(a *account) bool { return person(a) && a.hasService && !strings.HasSuffix(a.sid, "-502") },
		func(a *account) (bool, bool) { return older(a.passwordSet, oldServiceKey, now) },
		"service accounts have a password older than a year", "no service account has a password older than a year")
}

func checkDelegation(d *Directory, _ time.Time) finding {
	return d.judge(func(a *account) bool {
		// A domain controller has both marks. Only administrators can set them.
		controller := a.flags&flagDomainServer != 0 && a.primaryGroup == 516
		return a.enabled() && !controller
	}, func(a *account) (bool, bool) { return a.flags&flagUnconstrained != 0, true },
		"accounts or computers can act as anybody who signs in to them", "no other account or computer has it")
}

// admins marks the accounts with far-reaching groups, also through other groups.
func (d *Directory) admins() (map[*account]bool, string) {
	if d.domainSID == "" {
		return nil, "the entry of the domain was not read"
	}
	strong := map[string]bool{"S-1-5-32-544": true, "S-1-5-32-548": true, "S-1-5-32-549": true, "S-1-5-32-550": true, "S-1-5-32-551": true}
	for _, number := range []string{"-512", "-518", "-519"} {
		strong[d.domainSID+number] = true
	}
	inside, bySID := map[string][]string{}, map[string]string{}
	var open []string
	for dn, g := range d.groups {
		bySID[g.sid] = dn
		for _, parent := range g.parents {
			inside[parent] = append(inside[parent], dn)
		}
		if strong[g.sid] {
			open = append(open, dn)
		}
	}
	if len(open) == 0 {
		return nil, "the groups of administrators were not read"
	}
	wide := map[string]bool{}
	for len(open) > 0 {
		dn := open[len(open)-1]
		open = open[:len(open)-1]
		if !wide[dn] {
			wide[dn] = true
			open = append(open, inside[dn]...)
		}
	}
	found := map[*account]bool{}
	for _, a := range d.accounts {
		if wide[bySID[fmt.Sprintf("%s-%d", d.domainSID, a.primaryGroup)]] || slices.ContainsFunc(a.groups, func(dn string) bool { return wide[dn] }) {
			found[a] = true
		}
	}
	if len(found) == 0 {
		return nil, "no administrator was found, so the memberships cannot be read"
	}
	return found, ""
}

func (d *Directory) judgeAdmins(bad func(*account) (bool, bool), text, good string) finding {
	admins, why := d.admins()
	if admins == nil {
		return unknown("%s", why)
	}
	f := d.judge(func(a *account) bool { return admins[a] && person(a) }, bad, text, good)
	if f.status == hostcheck.Pass {
		if n := len(slices.DeleteFunc(slices.Clone(d.accounts), func(a *account) bool { return !a.partly })); n > 0 {
			return unknown("the groups of %d accounts are too many to be read", n)
		}
	}
	return f
}

func checkAdminExpiry(d *Directory, _ time.Time) finding {
	return d.judgeAdmins(func(a *account) (bool, bool) { return a.flags&flagNeverExpires != 0, true },
		"administrators have a password that never expires", "no administrator has a password that never expires")
}

func checkAdminPasswords(d *Directory, now time.Time) finding {
	return d.judgeAdmins(func(a *account) (bool, bool) { return older(a.passwordSet, oldAdminKey, now) },
		"administrators have a password older than a year", "no administrator has a password older than a year")
}

func checkUnusedAdmins(d *Directory, now time.Time) finding {
	dated := d.dated()
	return d.judgeAdmins(func(a *account) (bool, bool) {
		switch {
		case !dated || !a.lastUsed.known && a.created.IsZero():
			return false, false
		case !a.lastUsed.known || a.lastUsed.at.IsZero():
			return now.Sub(a.created) > newAccount, !a.created.IsZero()
		}
		return now.Sub(a.lastUsed.at) > unusedAdmin, true
	}, "administrators have no sign-in on record in the last 90 days, or none at all. Windows writes it down up to 14 days late", "every administrator signed in during the last 90 days")
}

// dated is true when the directory writes down sign-ins. An account that never
// signed in has no date at all. So the date must be there for others before its
// absence says anything.
func (d *Directory) dated() bool {
	return slices.ContainsFunc(d.accounts, func(a *account) bool { return a.lastUsed.known })
}

// judgeOrdinary goes through the people and services that are no administrators.
func (d *Directory) judgeOrdinary(which func(*account) bool, bad func(*account) (bool, bool), text, good string) finding {
	admins, why := d.admins()
	if admins == nil {
		return unknown("%s", why)
	}
	return d.judge(func(a *account) bool { return person(a) && !admins[a] && which(a) }, func(a *account) (bool, bool) {
		if a.partly { // it can be an administrator through a group that was not read
			return false, false
		}
		return bad(a)
	}, text, good)
}

func checkUnusedAccounts(d *Directory, now time.Time) finding {
	if !d.dated() {
		return unknown("the directory does not say when accounts were used")
	}
	if d.lateBy == 0 {
		return unknown("the domain does not write down the last sign-in (msDS-LogonTimeSyncInterval is 0)")
	}
	days := func(t time.Duration) int { return int(t / day) }
	between := 0
	f := d.judgeOrdinary(func(*account) bool { return true }, func(a *account) (bool, bool) {
		if !a.lastUsed.known || a.lastUsed.at.IsZero() {
			return now.Sub(a.created) > newAccount, !a.created.IsZero()
		}
		quiet := now.Sub(a.lastUsed.at)
		if quiet > unusedAccount && quiet <= unusedAccount+d.lateBy {
			between++
		}
		return quiet > unusedAccount+d.lateBy, true
	}, "ordinary accounts were not used for 90 days, or never", "no ordinary account was unused for 90 days")
	late := fmt.Sprintf("Domain controllers write the last sign-in up to %d days late, so only dates more than %d days old count", days(d.lateBy), days(unusedAccount+d.lateBy))
	if between > 0 {
		late += fmt.Sprintf(". For %d more accounts the date is between 90 and %d days old, which does not decide it", between, days(unusedAccount+d.lateBy))
		if f.status == hostcheck.Pass {
			f = unknown("no account is surely unused")
		}
	}
	if f.accounts != nil || between > 0 || f.status == hostcheck.Pass {
		f.detail += ". " + late
	}
	return f
}

func checkPeopleExpiry(d *Directory, _ time.Time) finding {
	// An account with a service name belongs to a program: service_password_age looks at it.
	f := d.judgeOrdinary(func(a *account) bool { return !a.hasService }, func(a *account) (bool, bool) { return a.flags&flagNeverExpires != 0, true },
		"ordinary people have a password that never expires", "nobody has the mark \"Password never expires\"")
	switch {
	case d.expiry == neverExpires:
		text := "the password policy of the domain sets no maximum age, so no password expires unless another policy says so"
		if f.status == hostcheck.Fail {
			text += ". Also, " + f.detail
		}
		return finding{hostcheck.Fail, text, f.accounts}
	case d.expiry == expiryUnknown && f.status == hostcheck.Pass:
		return unknown("%s, but the directory does not say whether its password policy sets a maximum age", f.detail)
	}
	return f
}

func checkTicketKey(d *Directory, now time.Time) finding {
	for _, a := range d.accounts {
		if !strings.EqualFold(a.name, "krbtgt") && (d.domainSID == "" || a.sid != d.domainSID+"-502") {
			continue
		}
		if !a.passwordSet.known || a.passwordSet.at.IsZero() {
			return unknown("the directory does not say when it was set")
		}
		age := int(now.Sub(a.passwordSet.at) / day)
		text := fmt.Sprintf("it was set %d days ago, on %s", age, a.passwordSet.at.UTC().Format(time.DateOnly))
		if now.Sub(a.passwordSet.at) > oldTicketKey {
			return finding{status: hostcheck.Fail, detail: text + ". Whoever copied it once can still make tickets for any account", accounts: []string{a.name}}
		}
		return pass("%s", text)
	}
	return unknown("the account krbtgt was not read")
}

func checkQuota(d *Directory, _ time.Time) finding {
	switch {
	case d.quota == nil:
		return unknown("the directory does not say it")
	case *d.quota > 0:
		return finding{status: hostcheck.Fail, detail: fmt.Sprintf("every user can add %d computers, and such a computer account helps in several attacks", *d.quota)}
	}
	return pass("the quota is %d", *d.quota)
}

// The right that gives out password hashes, as it stands in an access list
// (MS-ADTS 5.1.3.2.1): DS-Replication-Get-Changes-All.
var copyRight = [16]byte{0xad, 0xf6, 0x31, 0x11, 0x07, 0x9c, 0xd1, 0x11, 0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2}

var wellKnown = map[string]string{
	"S-1-1-0": "Everyone", "S-1-5-7": "ANONYMOUS LOGON", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-32-554": "Pre-Windows 2000 Compatible Access",
	"S-1-5-32-548": "Account Operators", "S-1-5-32-549": "Server Operators", "S-1-5-32-551": "Backup Operators",
}

func checkCopy(d *Directory, _ time.Time) finding {
	if d.access == nil {
		return unknown("the access list of the domain is missing: %s", d.accessWhy)
	}
	holders, err := holdersOf(d.access, copyRight)
	if err != nil {
		return unknown("the access list of the domain cannot be read: %v", err)
	}
	if d.domainSID == "" {
		return unknown("the SID of the domain was not read")
	}
	expected := map[string]bool{"S-1-5-18": true, "S-1-5-9": true, "S-1-5-32-544": true, d.domainSID + "-512": true, d.domainSID + "-516": true, d.domainSID + "-519": true}
	var names []string
	for _, sid := range slices.Sorted(maps.Keys(holders)) {
		if expected[sid] || d.child && strings.HasPrefix(sid, "S-1-5-21-") && strings.HasSuffix(sid, "-519") {
			continue // the last is the group Enterprise Admins of the forest
		}
		name := d.names[sid]
		if name == "" {
			name = wellKnown[sid]
		}
		if name == "" {
			name = sid
		}
		names = append(names, name)
	}
	if len(names) > 0 {
		return finding{hostcheck.Fail, "these can copy the passwords of all accounts: " + strings.Join(names[:min(len(names), namesInText)], ", "), names}
	}
	return pass("only domain controllers and administrators can do it")
}

// holdersOf returns who has an extended right on an object. It reads a security
// descriptor in the form of MS-DTYP 2.4.6. An entry that denies the right is not
// used, because it can stand behind one that allows it.
func holdersOf(sd []byte, right [16]byte) (map[string]bool, error) {
	bad := func(what string) (map[string]bool, error) { return nil, fmt.Errorf("damaged %s", what) }
	if len(sd) < 20 || sd[0] != 1 {
		return bad("descriptor")
	}
	control, offset := binary.LittleEndian.Uint16(sd[2:]), uint64(binary.LittleEndian.Uint32(sd[16:]))
	const daclPresent = 0x4
	if control&daclPresent == 0 {
		return nil, fmt.Errorf("the server left it out")
	}
	if offset == 0 {
		return map[string]bool{"S-1-1-0": true}, nil // no list at all: everybody may do everything
	}
	if offset+8 > uint64(len(sd)) {
		return bad("list")
	}
	list := sd[offset:]
	size, count := int(binary.LittleEndian.Uint16(list[2:])), int(binary.LittleEndian.Uint16(list[4:]))
	if size < 8 || size > len(list) {
		return bad("list")
	}
	list = list[8:size]
	holders := map[string]bool{}
	for range count {
		if len(list) < 8 {
			return bad("list")
		}
		kind, flags, length := list[0], list[1], int(binary.LittleEndian.Uint16(list[2:]))
		if length < 8 || length > len(list) {
			return bad("entry")
		}
		entry := list[4:length]
		list = list[length:]
		const (
			allow, allowObject = 0, 5
			inheritOnly        = 0x08 // for the objects below only
			extendedRight      = 0x100
			everything         = 0x10000000
		)
		if kind != allow && kind != allowObject || flags&inheritOnly != 0 {
			continue
		}
		mask := binary.LittleEndian.Uint32(entry)
		entry = entry[4:]
		if kind == allowObject {
			if len(entry) < 4 {
				return bad("entry")
			}
			parts := binary.LittleEndian.Uint32(entry)
			entry = entry[4:]
			for bit := range uint32(2) { // the right, and the kind of object that inherits it
				if parts&(1<<bit) == 0 {
					continue
				}
				if len(entry) < 16 {
					return bad("entry")
				}
				if bit == 0 && [16]byte(entry[:16]) != right {
					mask = 0
				}
				entry = entry[16:]
			}
		}
		if mask&(extendedRight|everything) == 0 {
			continue
		}
		sid, n := readSID(entry)
		if n == 0 {
			return bad("entry")
		}
		holders[sid] = true
	}
	return holders, nil
}
