package auth

import (
	"cmp"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	addsMethod = regexp.MustCompile(`(?i)\b(method|device|factor|authenticator|passkey|mfa|security key)\W*(regist|enrol|add|activat)|\b(regist|enrol)\w*`)
	// deskReset reads who reset a password when no field names a person.
	deskReset     = regexp.MustCompile(`(?i)\b(help|service)[ -]?desk|\b(reset|forced|changed) by (an? )?(admin|support|operator)|\badmin(istrator)? (password )?reset`)
	passwordReset = regexp.MustCompile(`(?i)\b(reset|change|set)\W*password|\bpassword\W*(reset|change)`)
	// scriptClient matches programming libraries, which no person's own program announces.
	scriptClient = regexp.MustCompile(`(?i)^\s*(python-requests|python-httpx|python-urllib|python/|aiohttp|httpx|curl/|wget/|go-http-client|node-fetch|axios|undici|libwww-perl)`)
	officeApp    = regexp.MustCompile(`(?i)^\s*(microsoft )?(office|teams|outlook|onedrive|sharepoint|word|excel)\b`)
	readsData    = regexp.MustCompile(`(?i)\b(mail\.(read|send)|files\.read|sites\.(read|full|manage)|(imap|pop|ews)\.accessasuser|full_access_as_user|gmail\.)|auth/drive|mail\.google\.com`)
	brokerApp    = regexp.MustCompile(`(?i)^(29d9ed98-a469-4536-ade2-f981bc1d605e|microsoft authentication broker)$`)
	approvedAt   = regexp.MustCompile(`(?i)\b(confirm|approv|enter|authori[sz])\w*\b[^\n]{0,60}\(([A-Z]{2})\)`)
	movedOn      = regexp.MustCompile(`(?i)\bwithout\s+(a\s+)?(new\s+)?(sign|log)[\s-]?(in|on)\b[^\n]{0,40}\b(new|other|another|different)\b|\b(new|other|another|different)\s+address\b[^\n]{0,40}\bwithout\s+(a\s+)?(new\s+)?(sign|log)[\s-]?(in|on)\b`)
)

func onInternet(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.Unmap().IsGlobalUnicast() && !a.Unmap().IsPrivate()
}

func deviceCode(event *core.SecurityEvent) bool {
	for _, key := range []string{"grant_type", "auth_method", "authenticationProtocol", "authentication_protocol"} {
		if strings.HasSuffix(strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(getStringDetail(event, key))), "devicecode") {
			return true
		}
	}
	return false
}

func worked(event *core.SecurityEvent) bool {
	return !strings.EqualFold(getStringDetail(event, "success"), "false") && !strings.HasPrefix(strings.ToLower(getStringDetail(event, "status")), "fail")
}

// checkDeviceCode reports a device code sign-in that has the marks of a trick.
// The code itself is an ordinary way in for televisions and command line tools.
func (f *Fortress) checkDeviceCode(event *core.SecurityEvent, abroad bool) {
	if !deviceCode(event) || !worked(event) {
		return
	}
	person, name := f.person(event), getStringDetail(event, "username")
	f.codes.issued(person)
	why, severity := "", core.SeverityHigh
	country, _ := reportedPlace(event)
	data := readsData.MatchString(truncate(core.DetailList(event, "scopes", " ")+" "+core.DetailList(event, "scope", " "), 4096))
	script := scriptClient.MatchString(truncate(event.UserAgent, 200))
	if data && onInternet(event.SourceIP) && (script || abroad) {
		f.codes.watch(person, event.SourceIP)
	}
	if place := approvedAt.FindStringSubmatch(getStringDetail(event, "reason")); place != nil && country != "" && !strings.EqualFold(place[2], country) {
		why = fmt.Sprintf("The person approved it in %s, but the token went to %s.", strings.ToUpper(place[2]), strings.ToUpper(country))
	} else if brokerApp.MatchString(getStringDetail(event, "app_id")) || brokerApp.MatchString(getStringDetail(event, "app_name")) {
		why = "It is for the program that registers new computers, which signs in with codes only on a few meeting room devices."
	} else if data && onInternet(event.SourceIP) && (script || abroad) {
		// A developer's own script does this too, so that alone is only recorded.
		switch {
		case script && officeApp.MatchString(getStringDetail(event, "app_name")):
			why = "The token may read mail or files. It was asked for in the name of an Office program, but a script received it."
		case script && abroad:
			why = fmt.Sprintf("A script received a token that may read mail or files, in %s, a country this person never signed in from.", country)
		case abroad:
			why, severity = fmt.Sprintf("The token may read mail or files, and it went to %s, a country this person never signed in from.", country), core.SeverityMedium
		default:
			why, severity = "A script received a token that may read mail or files.", core.SeverityLow
		}
	}
	if why == "" || !f.codes.first(severity.String()+" "+person) {
		return
	}
	f.raiseAlert(event, severity,
		"Somebody Else May Hold This Sign-in",
		fmt.Sprintf("%q entered a code on another device, and the token went to %s. %s Attackers send such codes in fake meeting invitations. Ask the person, end all their sessions and remove new devices. MITRE ATT&CK T1566, T1528.", name, event.SourceIP, why),
		"device_code_takeover")
}

// checkHandover reports an account whose password was reset by somebody else
// and that gets a new second factor from the internet right after. Both proofs
// then belong to whoever called the help desk.
func (f *Fortress) checkHandover(event *core.SecurityEvent) {
	name := getStringDetail(event, "username")
	action := truncate(getStringDetail(event, "action")+" "+getStringDetail(event, "mutation_type"), 200)
	adds := event.Type == "passkey_register" || event.Type == "webauthn_ceremony" && strings.EqualFold(getStringDetail(event, "action"), "register") ||
		addsMethod.MatchString(strings.ReplaceAll(action, "_", " "))
	if !worked(event) || !adds || !onInternet(event.SourceIP) {
		return
	}
	at, by := f.accounts.resetBy(f.person(event))
	if by == "" || f.clock.since(at) > 2*time.Hour {
		return
	}
	f.raiseAlert(event.WithNames("user", by), core.SeverityHigh,
		"Password And Second Factor Both Replaced",
		fmt.Sprintf("%s reset the password of %q, and within two hours %s registered a new sign-in method for it. Callers who pretend to be an employee take accounts over this way. Call the person back on the number in your own directory. MITRE ATT&CK T1684.001, T1556.006.", by, name, event.SourceIP),
		"account_handover")
}

// handleUserUpdate reads identity provider records, which report a new second
// factor, and sometimes a password reset, as a change to the user.
func (f *Fortress) handleUserUpdate(event *core.SecurityEvent) {
	if passwordReset.MatchString(strings.ReplaceAll(truncate(getStringDetail(event, "action"), 200), "_", " ")) {
		f.handlePasswordChange(event)
		return
	}
	f.checkHandover(event)
}

func (f *Fortress) handlePasswordChange(event *core.SecurityEvent) {
	user := cmp.Or(getStringDetail(event, "user_id"), getStringDetail(event, "account_id"), getStringDetail(event, "username"))
	if user == "" || !worked(event) {
		return
	}
	by := cmp.Or(getStringDetail(event, "initiated_by"), getStringDetail(event, "actor"))
	if by == "" {
		said := getStringDetail(event, "method") + " " + getStringDetail(event, "reason") + " " + getStringDetail(event, "action") + " " + getStringDetail(event, "recovery_channel")
		if deskReset.MatchString(strings.ReplaceAll(truncate(said, 500), "_", " ")) {
			by = "The help desk"
		}
	}
	names := []string{user, getStringDetail(event, "username"), getStringDetail(event, "user_id"), getStringDetail(event, "email")}
	for _, own := range append([]string{"self", "user", "system"}, names...) {
		if own != "" && strings.EqualFold(shortName(by), shortName(own)) {
			by = ""
		}
	}
	if actor, id := getStringDetail(event, "actor_id"), getStringDetail(event, "user_id"); actor != "" && id != "" {
		if by = cmp.Or(getStringDetail(event, "initiated_by"), getStringDetail(event, "actor"), actor); actor == id {
			by = "" // names can be alike, IDs are not
		}
	}
	// The next record may name the person by any of these.
	people := []string{f.person(event)}
	for _, name := range names {
		if key := f.named(event, name); name != "" && !slices.Contains(people, key) {
			people = append(people, key)
		}
	}
	for _, person := range people {
		f.accounts.changed(person, by)
	}
	if n := namesOf(event); n.byName != "" {
		f.names.changed(n.byName, by)
	}
}

// shortName drops the domain, because logs write one person as jane and as
// jane@example.com.
func shortName(name string) string {
	name, _, _ = strings.Cut(name, "@")
	return name
}
