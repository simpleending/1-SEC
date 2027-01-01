package network

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// A Windows domain controller says in its own log who copied the directory and
// who got a ticket. The record of a copy names the account but not always the
// address, and controllers copy from each other all day.

const (
	roastedAccounts = 3 // accounts without pre-authentication that one address asks for
	day             = 24 * time.Hour
)

// syncAccount is the name Entra Connect gives the account that copies password
// hashes to the cloud.
var syncAccount = regexp.MustCompile(`(?i)^(MSOL|AAD)_[0-9a-f]{8,}$`)

type controllerLog struct {
	homes   *lru.Cache[string, string] // where a copying account works, by account
	roasted *core.ManyWatch
}

func newControllerLog() *controllerLog {
	homes, _ := lru.New[string, string](1024)
	return &controllerLog{homes: homes, roasted: core.NewManyWatch(roastedAccounts, 10*time.Minute, false)}
}

func fromWindowsLog(event *core.SecurityEvent) bool {
	return getStringDetail(event, "windows_event_id") != ""
}

// moved reports an account that worked from one IPv4 address and now uses
// another. A record without an address proves nothing.
func (c *controllerLog) moved(account, address string) (old string, yes bool) {
	if a, err := netip.ParseAddr(address); err != nil || !a.Is4() {
		return "", false
	}
	old, known := c.homes.Get(account)
	if !known {
		c.homes.Add(account, address)
	}
	return old, known && old != address
}

// directoryCopied judges record 4662 with the right to copy password hashes.
func (g *Guardian) directoryCopied(event *core.SecurityEvent) {
	user := getStringDetail(event, "username")
	account := strings.ToLower(getStringDetail(event, "domain") + `\` + user)
	from := cmp.Or(event.SourceIP, "an address the record does not name")
	if strings.HasSuffix(user, "$") {
		if old, moved := g.controllers.moved(account, event.SourceIP); moved && g.once("copy moved "+account+" "+event.SourceIP, day) {
			g.raiseAlert(event, core.SeverityHigh,
				"Controller Account Used From Another Address",
				fmt.Sprintf("%q copied the password hashes of the domain from %s. Until now it worked from %s. A controller with two addresses does this too. If it has only one, somebody stole the account of the controller. MITRE ATT&CK T1003.006.",
					user, event.SourceIP, old),
				"dcsync")
		}
		return
	}
	if syncAccount.MatchString(user) {
		if _, moved := g.controllers.moved(account, event.SourceIP); !moved {
			if g.once("copy sync "+account, 30*day) {
				g.raiseAlert(event, core.SeverityMedium,
					"Directory Sync Account Copies Passwords",
					fmt.Sprintf("%q copied password hashes from %s. Entra Connect does this to keep passwords the same in the cloud. Check that this is your sync server. It is told once; another address is reported as an attack. MITRE ATT&CK T1003.006.", user, from),
					"dcsync")
			}
			return
		}
	}
	if g.once("copy "+account, 10*time.Minute) {
		g.raiseAlert(event, core.SeverityCritical,
			"DCSync Attack Detected",
			fmt.Sprintf("The account %q copied password hashes of the domain from %s. Only domain controllers and the sync to Entra ID need this right. MITRE ATT&CK T1003.006.", user, from),
			"dcsync")
	}
}

// checkRoastableAccount judges record 4768. Without pre-authentication anybody
// can ask for a ticket that is encrypted with the password of the account.
func (g *Guardian) checkRoastableAccount(event *core.SecurityEvent) {
	user := kerberosUser(event)
	if getStringDetail(event, "pre_auth_type") != "0" || kerberosTicket(event) != "TGT" || user == "" || computerService(user) {
		return
	}
	where := cmp.Or(event.SourceIP, "an address the record does not name")
	if g.controllers.roasted.Add(where, strings.ToLower(user)) && g.once("asrep many "+where, day) {
		g.raiseAlert(event, core.SeverityHigh,
			"AS-REP Roasting Detected",
			fmt.Sprintf("Within ten minutes, %s asked for tickets of %d accounts that need no proof of the password, the last one %q. Each answer can be used to guess the password offline. MITRE ATT&CK T1558.004.", where, roastedAccounts, user),
			"asrep_roasting")
		return
	}
	if g.once("asrep "+where, day) {
		g.raiseAlert(event, core.SeverityMedium,
			"Password Hash Given Without A Password",
			fmt.Sprintf("%s asked for a ticket of %q, and this account needs no proof of the password first. Some old systems need that. Attackers use it to guess the password offline. Turn on Kerberos pre-authentication for the account if you can. This is told once a day. MITRE ATT&CK T1558.004.", where, user),
			"asrep_roasting")
	}
}
