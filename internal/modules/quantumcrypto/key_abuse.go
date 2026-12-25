package quantumcrypto

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	manyLargePayouts = 5  // new addresses paid large sums within ten minutes
	manyNewPayouts   = 30 // new addresses paid any sum within ten minutes
	manyVictims      = 3  // computers shown the other certificate within an hour
	manyHandSigned   = 10 // different files signed by hand within ten minutes
)

var (
	takesOut = regexp.MustCompile(`(?i)(^|[^a-z])(export(s|ed|ing)?|extract(s|ed|ing|ion)?|c_wrapkey|exportpfx)($|[^a-z])|\bexport[\s_-]*(the[\s_-]*)?private[\s_-]*key|-exportpfx\b`)
	wraps    = regexp.MustCompile(`(?i)(^|[^a-z])wrap(s|ped|ping)?($|[^a-z])`)
	ownerKey = regexp.MustCompile(`(?i)private[\s_-]*key|(^|[^a-z])priv[\s_-]?key($|[^a-z])`)
	// signerKey names a key that others trust: that of an authority or of
	// software releases.
	signerKey    = regexp.MustCompile(`(?i)\b(root|issuing|intermediate|subordinate)[\s_-]*(ca\b|certificate[\s_-]*authority)|\bcertificat(e|ion)[\s_-]*authority\b|\bca[\s_-]*(private[\s_-]*|signing[\s_-]*)?key\b|\bcode[\s_-]*sign\w*[\s_-]*(private[\s_-]*)?key\b`)
	onlyPublic   = regexp.MustCompile(`(?i)public[\s_-]*key|public[\s_-]*certificate|\.(crt|cer)\b|\b(crl|chain)\b`)
	notTaken     = regexp.MustCompile(`(?i)non[\s_-]*export|not[\s_-]+(be[\s_-]+)?export|export\w*[\s_-]*(is[\s_-]*)?(disabled|prohibited|forbidden)`)
	keyUsed      = regexp.MustCompile(`(?i)\b(with|using|by)[\s_-]+((the|a|its|our)[\s_-]+)?([\w-]+[\s_-]+){0,2}?private[\s_-]*key`)
	refusedByKey = regexp.MustCompile(`(?i)\b(denied|refused|blocked|rejected|failed|failure|not[\s_-]*permitted)\b`)

	signsMoney = regexp.MustCompile(`(?i)\bsign(s|ed|ing)?\b`)
	moneyOut   = regexp.MustCompile(`(?i)\b(withdraw\w*|transfer|payout|pay[\s-]*out|payment|remittance|send|transaction|tx)\b`)
	newPayee   = regexp.MustCompile(`(?i)\b(new|unknown|unseen|unrecognised|unrecognized|first[\s-]*time|never[\s-]*(before[\s-]*)?(seen|paid|used)|not[\s-]*(white|allow)[\s-]*listed|non[\s-]*(white|allow)[\s-]*listed)[\s_-]+(recipient|destination|address|payee|wallet|beneficiary|account)\b|\b(recipient|destination|address|payee|beneficiary)\b[^\n]{0,20}?\b(never[\s-]*(seen|paid|used)|not[\s-]*(white|allow)[\s-]*listed|not[\s-]*seen[\s-]*before)\b`)
	payeeName  = regexp.MustCompile(`(?i)\b(?:recipient|destination|address|payee|wallet|beneficiary|account|to)\b\s*[:=#]?\s*"?([\w.:…-]*\d[\w.:…-]*)`)
	amountOf   = regexp.MustCompile(`(?i)\b(\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*(BTC|XBT|ETH|USDT|USDC|DAI|USD|EUR|GBP|CHF)\b`)

	signsOnly    = regexp.MustCompile(`(?i)(^|[^a-z])(code[\s_-]*)?(sign|signs|signed|signing|signature|codesign\w*)($|[^a-z])`)
	keepsSecrets = regexp.MustCompile(`(?i)encrypt|decrypt|key[\s_-]*(exchange|agreement|transport)|wrap|\bkem\b|confidential`)

	otherThanKnown = regexp.MustCompile(`(?i)\b(differs?|different|mismatch(es|ed)?|changed|unexpected|does[\s-]*(not|n't)[\s-]*match(es)?)\b[^\n]{0,40}?\b(known|expected|pinned|usual|previous(ly)?|stored|earlier|recorded|certificate|fingerprint)\b|\b(certificate|fingerprint|thumbprint|public[\s_-]*key)\b[^\n]{0,30}?\b(has[\s-]*changed|changed|differs|mismatch|does[\s-]*(not|n't)[\s-]*match)\b`)
	saidSame       = regexp.MustCompile(`(?i)\b(no|not)[\s-]+(mismatch|change|difference|different)\b`)
	// signInName is a name where people type their password.
	signInName = regexp.MustCompile(`(?i)(^|[.-])(sso|login|signin|sign-in|auth|idp|adfs|sts|vpn|mail|webmail|owa|portal|accounts?|id|okta|keycloak)\d*([.-]|$)`)
)

// words joins the details in which a sensor says what happened.
func words(event *core.SecurityEvent, keys ...string) string {
	var said []string
	for _, key := range keys {
		if text := core.DetailList(event, key, " "); text != "" {
			said = append(said, text)
		}
	}
	text := strings.Join(said, "\n")
	text, _ = core.ScanText(text, core.ShortText)
	return text
}

// checkKeyExport reports the private key of an authority leaving the place that
// is meant to hold it for good.
func (m *Monitor) checkKeyExport(event *core.SecurityEvent) {
	// A key that is used to sign an export is not the thing exported.
	said := keyUsed.ReplaceAllString(words(event, "purpose", "action", "operation", "event_name", "command"), " ")
	// "Not exportable" describes a key. It does not clear the rest of the line.
	said = notTaken.ReplaceAllString(said, " ")
	named := said + "\n" + words(event, "key_name", "key_label", "key_id", "key_type", "resource")
	authority := signerKey.MatchString(named)
	private := ownerKey.MatchString(named)
	switch {
	case takesOut.MatchString(said) && (private || authority && !onlyPublic.MatchString(named)):
	case wraps.MatchString(said) && private && authority:
	default:
		return
	}
	component := getStringDetail(event, "component")
	if !m.told.Add("export "+event.SourceIP+" "+component, truncateKey(said)) {
		return
	}
	severity, what := core.SeverityMedium, "A private key"
	if authority {
		severity, what = core.SeverityHigh, "The private key of a certificate authority or of software signing"
	}
	outcome := "was taken out"
	if refusedByKey.MatchString(said + "\n" + words(event, "outcome", "status", "result")) {
		severity, outcome = core.SeverityMedium, "was asked for, and the request was refused"
	}
	m.raiseAlert(event, severity, "Private Key Taken Out Of Its Safe Store",
		fmt.Sprintf("%s %s on %s: %q. Whoever holds it can make certificates or signatures that everybody trusts. If this was no planned key ceremony, treat the key as stolen. MITRE ATT&CK T1552.004, T1649.", what, outcome, component, truncateKey(said)),
		"private_key_exported",
		[]string{"Ask the key owners whether this export was planned", "If not, revoke the authority and issue a new key", "Turn off export for this key and check who may sign in to the store"})
}

func truncateKey(text string) string {
	if len(text) > 200 {
		return strings.ToValidUTF8(text[:200], "")
	}
	return text
}

func saysNo(event *core.SecurityEvent, key string) bool {
	switch strings.ToLower(getStringDetail(event, key)) {
	case "false", "no", "0":
		return true
	}
	return false
}

// largeSum is true for an amount that few people pay at once.
func largeSum(text string) bool {
	for _, found := range amountOf.FindAllStringSubmatch(text, 5) {
		amount, err := strconv.ParseFloat(strings.ReplaceAll(found[1], ",", ""), 64)
		if err != nil {
			continue
		}
		limit := 100_000.0
		switch strings.ToUpper(found[2]) {
		case "BTC", "XBT":
			limit = 5
		case "ETH":
			limit = 50
		}
		if amount >= limit {
			return true
		}
	}
	return false
}

// checkPayoutBurst reports a signer that suddenly pays many addresses it never
// paid before. Exchanges pay new addresses all day, so only a burst of large
// sums, or a far bigger burst, counts.
func (m *Monitor) checkPayoutBurst(event *core.SecurityEvent) {
	said := words(event, "purpose", "action", "operation")
	if !signsMoney.MatchString(said) || !moneyOut.MatchString(said) {
		return
	}
	isNew := newPayee.MatchString(said) || saysNo(event, "destination_known") || saysNo(event, "whitelisted")
	for _, key := range []string{"new_destination", "new_address", "new_recipient", "first_time_destination"} {
		isNew = isNew || strings.EqualFold(getStringDetail(event, key), "true")
	}
	if !isNew {
		return
	}
	payee := ""
	for _, key := range []string{"destination_address", "to_address", "recipient", "destination"} {
		if payee = getStringDetail(event, key); payee != "" {
			break
		}
	}
	if payee == "" {
		if found := payeeName.FindStringSubmatch(said); found != nil {
			payee = found[1]
		} else {
			payee = said
		}
	}
	signer := event.SourceIP + " " + getStringDetail(event, "component")
	large := largeSum(said + "\n" + words(event, "amount") + " " + words(event, "asset", "currency"))
	switch {
	case large && m.largePayouts.Add(signer, truncateKey(payee)):
		m.reportPayouts(event, core.SeverityHigh, fmt.Sprintf("large sums to %d addresses", manyLargePayouts))
	case m.newPayouts.Add(signer, truncateKey(payee)):
		m.reportPayouts(event, core.SeverityMedium, fmt.Sprintf("payments to %d addresses", manyNewPayouts))
	}
}

func (m *Monitor) reportPayouts(event *core.SecurityEvent, severity core.Severity, what string) {
	m.raiseAlert(event, severity, "Burst Of Payments To New Addresses Signed",
		fmt.Sprintf("Within ten minutes the signing service %s at %s signed %s that it had never paid. Thieves who reach a hot wallet empty it this way. Stop the signer and check each payment with the customer. MITRE ATT&CK T1657.", getStringDetail(event, "component"), event.SourceIP, what),
		"signing_burst",
		[]string{"Stop the signing service and hold payments not yet sent", "Check who or what asked for these signatures", "Move the remaining funds to a new key that only cold storage can sign for"})
}

var (
	signsSoftware = regexp.MustCompile(`(?i)code[\s_-]*sign|release[\s_-]*(signing[\s_-]*)?key|sign\w*[\s_-]*(the[\s_-]*)?(installer|release|driver|binary|firmware)`)
	noRelease     = regexp.MustCompile(`(?i)\bnot[\s_-]+(a[\s_-]+)?(part[\s_-]+of|in|from)[\s_-]+(any|a|the)[\s_-]+(release|build|pipeline)\b|\bunknown[\s_-]+(file|binary|program|executable|artifact)\b|\bno[\s_-]+(matching[\s_-]+)?(release|build)[\s_-]+(job|record|ticket)\b`)
	ownComputer   = regexp.MustCompile(`(?i)\b(?-i:LAPTOP|DESKTOP)-[a-z0-9]{2,}|\b(client|from|on)[\s:=]+(an?[\s_-]+)?(developer[\s_-]*)?(laptop|desktop|workstation)\b|\bnot[\s_-]+(the|a)[\s_-]+build[\s_-]+(server|machine|host)\b`)
	byHand        = regexp.MustCompile(`(?i)\b(interactive(ly)?|manual(ly)?|by[\s_-]+hand|ad[\s_-]?hoc)\b`)
	notByHand     = regexp.MustCompile(`(?i)\bnon[\s_-]?interactive`)
	keepsKeyIn    = regexp.MustCompile(`(?i)CKA_EXTRACTABLE\W{0,6}(to\W{1,3})?(false|no|0)\b|CKA_SENSITIVE\W{0,6}(to\W{1,3})?(true|yes|1)\b`)
	freeingKey    = regexp.MustCompile(`(?i)\bCKA_(EXTRACTABLE|SENSITIVE)\b[^\n]{0,40}?\b(chang\w*|set|refused|denied)\b|\b(chang\w*|set\w*)\b[^\n]{0,40}?\bCKA_(EXTRACTABLE|SENSITIVE)\b|\bkey[\s_-]*export[\s_-]*(was[\s_-]*)?(refused|denied|blocked)\b`)
)

// checkCodeSigning reports a software signing key that is used beside the
// build, and attempts to make a key leave its store.
func (m *Monitor) checkCodeSigning(event *core.SecurityEvent) {
	said := words(event, "purpose", "component", "action", "operation", "server_name", "client") + "\n" + truncateKey(event.Summary)
	severity, title, why := core.SeverityMedium, "", ""
	switch {
	case freeingKey.MatchString(said) && !keepsKeyIn.MatchString(said):
		title, why = "Attempt To Take A Key Out Of Its Store", "somebody tried to make a protected key copyable"
	case !signsSoftware.MatchString(said):
		return
	case noRelease.MatchString(said):
		severity, title, why = core.SeverityHigh, "Signing Key Signed Something Outside Any Release", "the signed file belongs to no release"
	case ownComputer.MatchString(said):
		title, why = "Software Signed From A Personal Computer", "the request came from a personal computer and not from the build"
	// A build signs many files too, but no person asks for each of them.
	case byHand.MatchString(said) && !notByHand.MatchString(said) &&
		m.handSigned.Add(event.SourceIP+" "+getStringDetail(event, "component"), truncateKey(words(event, "purpose", "file", "resource"))):
		severity, title, why = core.SeverityHigh, "Many Files Signed By Hand", fmt.Sprintf("%d different files were signed within ten minutes at a person's request", manyHandSigned)
	default:
		return
	}
	component := getStringDetail(event, "component")
	if !m.told.Add("signing "+title+" "+event.SourceIP, "x") {
		return
	}
	m.raiseAlert(event, severity, title,
		fmt.Sprintf("On %s (%s), %s: %q. Signed software is trusted by everybody who gets it. Find out who asked for this, and stop the signing access until you know. MITRE ATT&CK T1553.002, T1552.004.", component, event.SourceIP, why, truncateKey(words(event, "purpose"))),
		"signing_key_misuse",
		[]string{"Ask the key owners who asked for this and why", "Stop the access of that computer to the signing key", "Collect what was signed, and revoke the certificate if it was not yours"})
}

// homeMadeCertificate is true when the certificate vouches for itself.
func homeMadeCertificate(event *core.SecurityEvent, name string) bool {
	issuer := getStringDetail(event, "issuer")
	if homeMade.MatchString(issuer) || strings.EqualFold(getStringDetail(event, "self_signed"), "true") {
		return true
	}
	cn := strings.ToLower(strings.TrimSpace(issuer))
	cn, _, _ = strings.Cut(strings.TrimPrefix(cn, "cn="), ",")
	return name != "" && cn == strings.ToLower(name)
}

// checkSwappedCertificate reports a known name that suddenly answers with a
// home-made certificate unlike the one seen before.
func (m *Monitor) checkSwappedCertificate(event *core.SecurityEvent) {
	name := getStringDetail(event, "domain")
	if name == "" {
		name = getStringDetail(event, "server_name")
	}
	if name == "" || !homeMadeCertificate(event, name) {
		return
	}
	said := words(event, "purpose", "finding", "description", "reason", "message") + "\n" + truncateKey(event.Summary)
	other := otherThanKnown.MatchString(said) && !saidSame.MatchString(said)
	seen := getStringDetail(event, "fingerprint")
	for _, key := range []string{"known_fingerprint", "expected_fingerprint", "pinned_fingerprint"} {
		known := getStringDetail(event, key)
		other = other || known != "" && seen != "" && !strings.EqualFold(known, seen)
	}
	other = other || strings.EqualFold(getStringDetail(event, "fingerprint_changed"), "true")
	if !other {
		return
	}
	place := strings.ToLower(name) + " " + event.DestIP
	where := event.DestIP
	if address, err := netip.ParseAddr(event.DestIP); err == nil && address.Unmap().IsPrivate() {
		where += " inside your own network"
	}
	many := m.victims.Add(place, event.SourceIP)
	first := m.told.Add("swapped "+place, "x")
	if !many && !first {
		return
	}
	severity, seenBy := core.SeverityLow, ""
	if signInName.MatchString(name) {
		severity = core.SeverityMedium
	}
	if many {
		severity, seenBy = core.SeverityHigh, fmt.Sprintf(" At least %d computers were shown it.", manyVictims)
	}
	m.raiseAlert(event, severity, "Somebody May Sit Between Users And This Name",
		fmt.Sprintf("%s answers from %s with a home-made certificate that is not the one seen before.%s Somebody in the middle can read passwords. A rebuilt server can look the same: ask its owner. MITRE ATT&CK T1557.", name, where, seenBy),
		"certificate_swapped",
		[]string{"Ask the owner of the name whether the certificate was replaced", "If not, take the answering computer off the network", "Make users who signed in since then change their passwords"})
}
