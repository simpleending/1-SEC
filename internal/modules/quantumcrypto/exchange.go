package quantumcrypto

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

// brokenGroup names key exchange groups that a large attacker can calculate.
var brokenGroup = regexp.MustCompile(`(?i)^(ffdhe|modp|dh)[_-]?(512|768|1024)$|^(secp|sect)(1[0-9]{2})[rk]\d$|^(dh )?group ?[125]$`)

// checkWeakExchange reports a connection that leaves only broken key exchange.
func (m *Monitor) checkWeakExchange(event *core.SecurityEvent, server, exchange string) {
	name, size := strings.ToLower(exchange), getIntDetail(event, "key_size")
	weak := ""
	if (name == "dh" || name == "dhe" || strings.HasPrefix(name, "dhe_") || strings.HasPrefix(name, "dhe-")) && size > 0 && size < 2048 {
		weak = fmt.Sprintf("%s with %d bits", exchange, size)
	}
	groups := strings.FieldsFunc(core.DetailList(event, "supported_groups", ","), func(r rune) bool { return strings.ContainsRune(`,:; []"`, r) })
	if weak == "" && len(groups) > 0 {
		for _, group := range groups {
			if !brokenGroup.MatchString(group) {
				return
			}
		}
		weak = strings.Join(groups, ", ")
	}
	if weak == "" {
		return
	}
	if !m.told.Add("exchange "+event.SourceIP+" "+event.DestIP+" "+server, weak) {
		return
	}
	m.raiseAlert(event, core.SeverityHigh,
		"Breakable Key Exchange",
		fmt.Sprintf("The connection from %s to %s only offers %s. A well-equipped attacker can calculate these keys and read the traffic. If the computer itself offers better, something on the way removes it. MITRE ATT&CK T1557, T1600.", event.SourceIP, server, weak),
		"weak_key_size",
		[]string{
			"Compare the offer at the computer with the one at the server",
			"Turn off key exchange groups below 2048 bits on both sides",
		})
}

var (
	askedBy   = regexp.MustCompile(`(?i)\b(?:requester|requested\s+by)\s*[:=]?\s*"?([\w.\\@$-]+)`)
	madeFor   = regexp.MustCompile(`(?i)\bupn\s*[:=]\s*"?([\w.\\@$-]+)`)
	forLogin  = regexp.MustCompile(`(?i)client\s*auth|smart\s*card|pkinit|any\s*purpose`)
	enrolment = regexp.MustCompile(`(?i)(^|[\W_])(ndes|scep|intune|mdm|jamf|workspace\s?one|mobileiron)([\W_]|$)`)
	mayAll    = regexp.MustCompile(`(?i)^(admin\w*|root|krbtgt|da|adm|t0)$|^(da|adm|admin|t0|tier0)[._-]|[._-](da|adm|admin|t0)$|admin(istrator)?s?$`)
)

// checkOtherName reports a sign-in certificate that one person asked for in the
// name of another. The holder can then sign in as that other person.
func (m *Monitor) checkOtherName(event *core.SecurityEvent) {
	pick := func(keys []string, in *regexp.Regexp) string {
		for _, key := range keys {
			if value := getStringDetail(event, key); value != "" {
				return value
			}
		}
		if found := in.FindStringSubmatch(event.Summary + "\n" + getStringDetail(event, "component")); found != nil {
			return found[1]
		}
		return ""
	}
	requester := pick([]string{"requester", "requested_by"}, askedBy)
	person := pick([]string{"upn", "subject_alt_name", "san"}, madeFor)
	if found := madeFor.FindStringSubmatch(person); found != nil {
		person = found[1]
	}
	if !strings.Contains(person, "@") || requester == "" || !forLogin.MatchString(getStringDetail(event, "purpose")) || samePerson(shortName(requester), shortName(person)) {
		return
	}
	severity := core.SeverityMedium // a clerk may ask for a colleague
	switch {
	case mayAll.MatchString(shortName(person)) && !strings.Contains(shortName(person), shortName(requester)):
		severity = core.SeverityCritical
	case enrolment.MatchString(requester):
		severity = core.SeverityLow // device management asks for people all day
	}
	m.raiseAlert(event, severity,
		"Sign-in Certificate For Somebody Else",
		fmt.Sprintf("%s asked %s for a certificate that signs in as %s. With it they become that person without a password. Revoke it, and do not let requesters choose the name in this template. MITRE ATT&CK T1649.", requester, getStringDetail(event, "issuer"), person),
		"certificate_for_other_user",
		[]string{
			"Revoke the certificate and reset the sign-ins of the named person",
			"Turn off 'Supply in the request' in the certificate template",
		})
}

// shortName turns CORP\anna and anna@corp.example into anna.
func shortName(user string) string {
	user = strings.ToLower(user[strings.LastIndexByte(user, '\\')+1:])
	name, _, _ := strings.Cut(user, "@")
	return name
}

// samePerson accepts the usual ways to write one name: anna.schmidt, aschmidt,
// annas, schmidta, a.schmidt.
func samePerson(a, b string) bool {
	if a == b {
		return true
	}
	return slices.Contains(spellings(a), b) || slices.Contains(spellings(b), a)
}

func spellings(name string) []string {
	parts := strings.FieldsFunc(name, func(r rune) bool { return strings.ContainsRune("._-", r) })
	if len(parts) < 2 || len(parts[0]) == 0 {
		return nil
	}
	first, last := parts[0], parts[len(parts)-1]
	i, l := first[:1], last[:1]
	return []string{i + last, i + "." + last, i + "_" + last, first + l, first + last, last + i, last + first, last, last + "." + first}
}

var (
	miningProtocol = regexp.MustCompile(`(?i)^\s*stratum([ _+-]?(v?[12]|tcp|ssl|tls))*\s*$`)
	miningTalk     = regexp.MustCompile(`(?i)\bstratum\+(tcp|ssl|tls)\b|\bmining\.(subscribe|authorize|submit|notify)\b`)
	newerOffered   = regexp.MustCompile(`(?i)1[._]?[23]\b|0x030[34]`)
)

// oldInside reports TLS 1.0 or 1.1 between two private addresses, where nothing
// says that one side offered better and was talked down.
func oldInside(event *core.SecurityEvent, version string) bool {
	private := func(address string) bool {
		a, err := netip.ParseAddr(address)
		return err == nil && a.Unmap().IsPrivate()
	}
	if name := tlsName(version); name != "tls1.0" && name != "tls1.1" || !private(event.SourceIP) || !private(event.DestIP) {
		return false
	}
	for _, key := range []string{"offered_versions", "supported_versions", "client_max_version"} {
		if newerOffered.MatchString(core.DetailList(event, key, " ")) {
			return false
		}
	}
	return true
}

// checkMining reports a connection that speaks the protocol of a mining pool.
func (m *Monitor) checkMining(event *core.SecurityEvent) {
	protocol := getStringDetail(event, "protocol")
	said := protocol + "\n" + getStringDetail(event, "purpose") + "\n" + event.Summary
	if len(said) > core.ShortText {
		said = said[:core.ShortText]
	}
	if !miningProtocol.MatchString(protocol) && !miningTalk.MatchString(said) || !m.told.Add("mining "+event.SourceIP+" "+event.DestIP, "x") {
		return
	}
	m.raiseAlert(event, core.SeverityHigh,
		"Connection To A Mining Pool",
		fmt.Sprintf("%s talks to %s (%s) in the protocol that coin miners use to get work from a pool. Somebody may be mining on this computer. MITRE ATT&CK T1496.", event.SourceIP, event.DestIP, getStringDetail(event, "server_name")),
		"mining_connection",
		[]string{"Find the program that holds this connection and stop it", "Check how it got there, and replace the keys of this computer", "Block the pool at the firewall"})
}

var (
	notAllowed = regexp.MustCompile(`(?i)\b(issuer\s+)?not\s+(in|allowed\s+by|covered\s+by)\s+(the\s+)?caa\b|\bcaa\s+(violation|mismatch)|\bno\s+matching\s+(internal\s+)?request\b|\bnot\s+requested\s+by\s+us\b|\bunexpected\s+issuer\b|\b(requester|requestor|request|order|issuer|certificate)\b[^.;\n]{0,30}?\b(not\s+(found\s+)?(in|on)\s+(the\s+|our\s+|any\s+)?(certificate\s+|asset\s+)?(inventory|records?|register|cmdb)|unknown\s+to\s+us)\b|\bunknown\s+(requester|requestor)\b|\bno\s+(internal\s+)?(record|ticket|order)\s+(of|for)\s+this\s+(certificate|request)\b|\bwe\s+did\s+not\s+(request|order)\b`)
	onlyIssuer = regexp.MustCompile(`(?i)\bcaa\b[^.\n]{0,30}\ballows?\s+only\s+([^.,;\n]{3,60})`)
	toolIssuer = regexp.MustCompile(`(?i)\bcobalt\s?strike\b|\bmetasploit|\basyncrat\b|\bdcrat\b|\bquasar\s+server|\bbitrat\b|\bmythic\b|\bhavoc\b|\bbrute\s?ratel\b|\bvenomrat\b|\bposhc2\b|\bpupy\b|\bcovenant\b`)
)

// namesStranger reads what the watcher wrote: a plain finding, or the only
// issuer that the name records allow.
func namesStranger(event *core.SecurityEvent) bool {
	if saysNo(event, "requester_known") || saysNo(event, "in_inventory") {
		return true
	}
	text := strings.Join([]string{event.Summary, getStringDetail(event, "component"), getStringDetail(event, "purpose"),
		getStringDetail(event, "finding"), getStringDetail(event, "reason")}, "\n")
	if notAllowed.MatchString(text) {
		return true
	}
	allowed, issuer := onlyIssuer.FindStringSubmatch(text), strings.ToLower(getStringDetail(event, "issuer"))
	return allowed != nil && issuer != "" && !strings.Contains(issuer, strings.ToLower(strings.TrimSpace(allowed[1])))
}

// checkUnknownIssuer reports a certificate for an own address that a watcher of
// the public lists could not match with a request.
func (m *Monitor) checkUnknownIssuer(event *core.SecurityEvent) {
	domain := getStringDetail(event, "domain")
	issued := event.Type == "cert_issued" || event.Type == "certificate_event"
	if !issued || !namesStranger(event) || !m.told.Add("issuer "+domain, getStringDetail(event, "issuer")) {
		return
	}
	m.raiseAlert(event, core.SeverityHigh,
		"Certificate That Nobody Asked For",
		fmt.Sprintf("%s issued a certificate for %s, and your own records do not explain it. Whoever holds it can pretend to be this site. Somebody may control the domain's name records. MITRE ATT&CK T1588.004, T1557.", getStringDetail(event, "issuer"), domain),
		"unexpected_certificate",
		[]string{"Ask the issuer to revoke the certificate", "Check the name records and the account at the registrar", "Allow only your own issuers with a CAA record"})
}

// checkAttackTool reports the certificate that a remote control tool for
// attackers makes for itself.
func (m *Monitor) checkAttackTool(event *core.SecurityEvent) {
	issuer := getStringDetail(event, "issuer")
	tool := toolIssuer.FindString(issuer)
	if tool == "" || !m.told.Add("tool "+event.SourceIP+" "+event.DestIP, tool) {
		return
	}
	m.raiseAlert(event, core.SeverityCritical,
		"Connection To An Attack Tool",
		fmt.Sprintf("%s talks to %s, whose certificate is the one that %q makes for itself (%s). The computer is probably under remote control. Take it off the network and keep it switched on for examination. MITRE ATT&CK T1071.001, T1573.", event.SourceIP, event.DestIP, tool, issuer),
		"attack_tool_certificate",
		[]string{"Take the computer off the network, but leave it on", "Look for other computers that talk to the same address"})
}

// daysLeft tells an unknown date from the last day.
func daysLeft(event *core.SecurityEvent) (float64, bool) {
	switch v := event.Details["days_until_expiry"].(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case float64:
		return v, true
	case string:
		days, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return days, err == nil
	}
	return 0, false
}

// leaving adds up what goes out in many small parts, and remembers who records.
type leaving struct {
	mu    sync.Mutex
	sums  *lru.Cache[string, *daySum]
	tapes *lru.Cache[string, time.Time]
}

type daySum struct {
	since    time.Time
	bytes    int64
	reported bool
	told     time.Time // of the latest report
}

func newLeaving() *leaving {
	sums, _ := lru.New[string, *daySum](8192)
	tapes, _ := lru.New[string, time.Time](1024)
	return &leaving{sums: sums, tapes: tapes}
}

const (
	muchLeft     = 5 << 30
	muchSaidLeft = 1 << 30 // when the sensor itself calls it data leaving
)

// add reports once a day when key has sent more than limit.
func (l *leaving) add(key string, sent int, limit int64) (int64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s, ok := l.sums.Get(key)
	if !ok {
		s = &daySum{}
		l.sums.Add(key, s)
	}
	if time.Since(s.since) > 24*time.Hour {
		*s = daySum{since: time.Now(), told: s.told}
	}
	s.bytes += int64(sent)
	if s.reported || s.bytes < limit {
		return s.bytes, false
	}
	s.reported = true
	usual := time.Since(s.told) < 30*24*time.Hour // the nightly copy to the second site
	s.told = time.Now()
	return s.bytes, !usual
}

var (
	homeMade = regexp.MustCompile(`(?i)self.?signed|\bcn\s*=\s*localhost\b`)
	wholeTap = regexp.MustCompile(`(?i)\bfull\b|full_packet|\bpayload\b`)
)

// checkLeaving reports data that leaves for a place with a home-made
// certificate, and recordings of traffic that go to whoever started them.
func (m *Monitor) checkLeaving(event *core.SecurityEvent) {
	if !public(event.DestIP) && event.Type != "traffic_capture" {
		return
	}
	sent := getIntDetail(event, "bytes_transferred")
	if event.Type == "traffic_capture" {
		if public(event.SourceIP) && wholeTap.MatchString(getStringDetail(event, "capture_type")) {
			m.leaving.tapes.Add(event.SourceIP+" "+event.DestIP, time.Now())
			m.raiseAlert(event, core.SeverityHigh,
				"Traffic Recorded From The Internet",
				fmt.Sprintf("%s started a full recording of the traffic at %s (%s). An administrator would do this from inside. MITRE ATT&CK T1040.", event.SourceIP, event.DestIP, getStringDetail(event, "component")),
				"bulk_traffic_capture",
				[]string{"Stop the recording and check who may sign in to this device", "Renew the keys of the connections that pass it"})
		}
		return
	}
	if started, ok := m.leaving.tapes.Get(event.DestIP + " " + event.SourceIP); ok && time.Since(started) < 7*24*time.Hour && sent >= 100<<20 {
		m.raiseAlert(event, core.SeverityCritical,
			"Recorded Traffic Copied Out",
			fmt.Sprintf("%s sent %.1f GB to %s, the address that started a recording there. MITRE ATT&CK T1040, T1048.", event.SourceIP, float64(sent)/(1<<30), event.DestIP),
			"hndl_attack",
			[]string{"Cut the connection and keep the device for examination", "Renew every key and password that passed this device"})
		return
	}
	title, why, limit := "Data Leaves To A Server With A Home-made Certificate", "whose certificate nobody vouches for. Services do not use such certificates", int64(muchLeft)
	if !homeMade.MatchString(getStringDetail(event, "issuer")) {
		if event.Type != "encrypted_exfiltration" {
			return
		}
		title, why, limit = "Large Encrypted Transfer Reported As Data Leaving", "and your sensor reports this as data being taken out. If it is not a known backup, treat it as theft", muchSaidLeft
	}
	if total, now := m.leaving.add(event.SourceIP+" "+event.DestIP, sent, limit); now {
		m.raiseAlert(event, core.SeverityHigh,
			title,
			fmt.Sprintf("%s sent %.1f GB within a day to %s, %s. MITRE ATT&CK T1048.002, T1567.", event.SourceIP, float64(total)/(1<<30), event.DestIP, why),
			"encrypted_upload",
			[]string{"Find the program on the sending computer", "Block the address until the reason is known"})
	}
}

func public(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.Unmap().IsGlobalUnicast() && !a.Unmap().IsPrivate()
}
