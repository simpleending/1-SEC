package auth

import (
	"cmp"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	slowFailures  = 20 // wrong passwords for one person in a day from places they never used
	manyAddresses = 10 // such places trying one person in a day
	maxStrangers  = 200
)

// accountWatch follows each person across addresses and hours. The counter per
// address and minute sees neither a patient guesser nor one with many addresses.
type accountWatch struct {
	mu       sync.Mutex
	clock    *eventClock
	history  *signInHistory                     // may be nil
	accounts *lru.Cache[string, *accountRecord] // people who signed in, or whose password was changed
	others   *lru.Cache[string, *accountRecord] // only failures: a flood of invented names fills this list alone
	again    *lru.Cache[string, *accountRecord] // two failures or more, which an invented name seldom has
}

type accountRecord struct {
	since     time.Time
	failures  int
	strangers map[string]int // those failures per address, at most maxStrangers
	slow      bool           // reported today
	spread    bool           // reported today
	known     []string       // the last 20 addresses with a good sign-in, or networks from before a restart
	countries map[string]time.Time
	country   string // where the latest good sign-in came from
	where     spot
	changedAt time.Time // when the password was changed
	resetBy   string    // who did it, if not the owner
	retry     retries
	signIns   int // good ones from an address we know of
}

// retries is the pace of the wrong passwords for one person. A device with a
// stored password repeats itself from one address on a timer.
type retries struct {
	address, agent string
	last           time.Time
	low, high      time.Duration // shortest and longest pause
	count          int
	mixed          bool // another address, program or kind of error
}

func newAccountWatch() *accountWatch {
	accounts, _ := lru.New[string, *accountRecord](50000)
	others, _ := lru.New[string, *accountRecord](20000)
	again, _ := lru.New[string, *accountRecord](20000)
	return &accountWatch{accounts: accounts, others: others, again: again}
}

func (w *accountWatch) find(person string) (*accountRecord, bool) {
	if r, ok := w.accounts.Get(person); ok {
		return r, true
	}
	if r, ok := w.again.Get(person); ok {
		return r, true
	}
	return w.others.Get(person)
}

// real is record for somebody who exists.
func (w *accountWatch) real(person string) *accountRecord {
	r := w.record(person)
	if w.others.Remove(person) || w.again.Remove(person) {
		w.accounts.Add(person, r)
	}
	return r
}

func (w *accountWatch) record(person string) *accountRecord {
	r, ok := w.find(person)
	if !ok {
		r = &accountRecord{countries: map[string]time.Time{}}
		if w.history.seed(person, r); r.signIns > 0 {
			w.accounts.Add(person, r)
		} else {
			w.others.Add(person, r)
		}
	}
	if w.clock.since(r.since) > 24*time.Hour {
		r.since, r.failures, r.strangers = w.clock.now(), 0, map[string]int{}
		r.slow, r.spread, r.retry = false, false, retries{}
	}
	return r
}

// failed counts a wrong password. A device with an old password keeps failing
// from an address its owner uses, so those do not count. Each answer is true once.
func (w *accountWatch) failed(person, ip string) (slow, spread bool) {
	if person == "" || ip == "" {
		return false, false
	}
	ip = core.AddressKey(ip)
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.record(person)
	if r.uses(ip) {
		return false, false
	}
	r.failures++
	if r.failures > 1 && w.others.Remove(person) {
		w.again.Add(person, r)
	}
	if _, seen := r.strangers[ip]; seen || len(r.strangers) < maxStrangers {
		r.strangers[ip]++
	}
	slow = !r.slow && r.failures >= slowFailures && !w.oldPassword(r, ip)
	spread = !r.spread && len(r.strangers) >= manyAddresses
	r.slow, r.spread = r.slow || slow, r.spread || spread
	return slow, spread
}

// oldPassword reports a device inside the network that still has the password
// from before the latest change. A guesser has no reason to start just then.
func (w *accountWatch) oldPassword(r *accountRecord, ip string) bool {
	return !r.changedAt.IsZero() && w.clock.since(r.changedAt) < 7*24*time.Hour && len(r.strangers) == 1 && !onInternet(ip)
}

// changed notes a new password and who set it, if not the owner.
func (w *accountWatch) changed(person, by string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.real(person)
	// After a reset the caller has to replace the temporary password. That step
	// does not undo who reset it.
	if by != "" || w.clock.since(r.changedAt) > 2*time.Hour {
		r.changedAt, r.resetBy = w.clock.now(), by
	}
	r.failures, r.strangers, r.retry = 0, map[string]int{}, retries{}
}

var wrongPassword = regexp.MustCompile(`(?i)^$|password|credential|authentication[ _]failed`)

// retried follows the pace of the failures from places the person never used.
func (w *accountWatch) retried(person, ip, agent, reason string) {
	if person == "" || ip == "" {
		return
	}
	ip, agent = core.AddressKey(ip), truncate(agent, 200)
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.record(person)
	if r.uses(ip) {
		return
	}
	t, now := &r.retry, w.clock.now()
	if !wrongPassword.MatchString(truncate(reason, 200)) {
		t.mixed = true
	}
	switch {
	case t.count == 0:
		t.address, t.agent = ip, agent
	case t.address != ip || t.agent != agent:
		t.mixed = true
	default:
		pause := now.Sub(t.last)
		if t.count == 1 {
			t.low, t.high = pause, pause
		}
		t.low, t.high = min(t.low, pause), max(t.high, pause)
	}
	t.last = now
	t.count++
}

// onTimer reports ten or more failures from one address and program, at least a
// minute apart and evenly paced.
func (w *accountWatch) onTimer(person, ip, agent string) bool {
	ip, agent = core.AddressKey(ip), truncate(agent, 200)
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.find(person)
	if !ok {
		return false
	}
	t := r.retry
	return !t.mixed && t.count >= 10 && t.address == ip && t.agent == agent && t.low >= time.Minute && t.high-t.low <= t.low/10
}

// foreign reports a country that a person with a known history never used.
func (w *accountWatch) foreign(person, country string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if person == "" || country == "" {
		return false
	}
	r := w.record(person)
	if len(r.countries) == 0 {
		return false
	}
	_, used := r.countries[country]
	return !used
}

func (w *accountWatch) resetBy(person string) (time.Time, string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if r, ok := w.find(person); ok {
		return r.changedAt, r.resetBy
	}
	return time.Time{}, ""
}

// uses reports whether this person signed in from the address before.
func (w *accountWatch) uses(person, ip string) bool {
	ip = core.AddressKey(ip)
	w.mu.Lock()
	defer w.mu.Unlock()
	return person != "" && ip != "" && w.record(person).uses(ip)
}

func (r *accountRecord) uses(ip string) bool {
	return slices.Contains(r.known, ip) || slices.Contains(r.known, networkOf(ip))
}

// tried counts the wrong passwords that this address sent for a person today.
func (w *accountWatch) tried(person, ip string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if person == "" || ip == "" {
		return 0
	}
	return w.record(person).strangers[core.AddressKey(ip)]
}

// tried is the same for the person of a sign-in. The failures before it often
// hold no ID, and then they can be meant for anybody with this name.
func (f *Fortress) tried(event *core.SecurityEvent) int {
	n := f.accounts.tried(f.person(event), event.SourceIP)
	if names := namesOf(event); names.byID != "" {
		n = max(n, f.names.tried(names.byName, event.SourceIP))
	}
	return n
}

const knownSignIns = 5 // with fewer, every address would look new

// stranger reports an address in a network that a person with a history never
// used. familiar tells that the country, as far as it is known, is a usual one.
func (w *accountWatch) stranger(person, ip, country string) (stranger, familiar bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if person == "" || ip == "" {
		return false, false
	}
	r := w.record(person)
	if r.signIns < knownSignIns {
		return false, false
	}
	place := networkOf(ip)
	if slices.ContainsFunc(r.known, func(known string) bool { return networkOf(known) == place }) {
		return false, false
	}
	_, familiar = r.countries[country]
	return true, familiar
}

// networkOf is the part of an address that stays the same at home or at work.
// It also takes what AddressKey returns.
func networkOf(address string) string {
	a, err := netip.ParseAddr(address)
	if err != nil {
		p, err := netip.ParsePrefix(address)
		if err != nil {
			return address
		}
		a = p.Addr()
	}
	bits := 48
	if a = a.Unmap().WithZone(""); a.Is4() {
		bits = 24
	}
	network, _ := a.Prefix(bits)
	return network.String()
}

// signedIn reports whether many failures from this kind of stranger came first,
// and the earlier country when nobody could have travelled from there in time.
// A country the person used before is never far: many people use a VPN.
func (w *accountWatch) signedIn(person, ip, country string, where spot) (guessed bool, farFrom string) {
	if person == "" {
		return false, ""
	}
	ip = core.AddressKey(ip)
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.real(person)
	if ip != "" {
		r.signIns++
	}
	if ip != "" && !r.uses(ip) {
		guessed = r.failures >= slowFailures && r.strangers[ip] > 0 && !w.oldPassword(r, ip)
		if len(r.known) == 20 {
			r.known = r.known[1:]
		}
		r.known = append(r.known, ip)
	}
	// The owner's own mistakes are forgiven. Wrong passwords from elsewhere are
	// not, or a guesser could wait for the owner to sign in and go on.
	r.failures -= r.strangers[ip]
	delete(r.strangers, ip)
	if country == "" {
		return guessed, ""
	}
	if _, used := r.countries[country]; !used && r.country != "" && tooFar(r.where, where, w.clock.since(r.countries[r.country])) {
		farFrom = r.country
	}
	if len(r.countries) < 50 {
		r.countries[country] = w.clock.now()
		r.country, r.where = country, where
	}
	return guessed, farFrom
}

// spot is a point on the map. ok is false when nobody told where.
type spot struct {
	lat, lon float64
	ok       bool
}

// reportedPlace reads the country of an event as a two-letter code, and the
// point that the source gives, or else the middle of that country. A name that
// is not known is kept as it is: it can still be compared with itself.
func reportedPlace(event *core.SecurityEvent) (string, spot) {
	country := cmp.Or(getStringDetail(event, "country"), getStringDetail(event, "country_code"))
	if code := core.CountryCode(country); code != "" {
		country = code
	}
	lat, lon := core.DetailFloat(event, "latitude"), core.DetailFloat(event, "longitude")
	if (lat != 0 || lon != 0) && math.Abs(lat) <= 90 && math.Abs(lon) <= 180 {
		return country, spot{lat, lon, true}
	}
	lat, lon, ok := countryCentroid(country)
	return country, spot{lat, lon, ok}
}

// tooFar reports whether an airliner would need longer than this.
func tooFar(from, to spot, took time.Duration) bool {
	km := haversineDistance(from.lat, from.lon, to.lat, to.lon)
	return from.ok && to.ok && km > 500 && km > took.Hours()*1000
}

const slowSprayAccounts = 15 // accounts that one address fails to open in a day

// addressWatch finds one address that tries a password on many accounts,
// slowly enough to stay under every limit per minute.
type addressWatch struct {
	mu        sync.Mutex
	clock     *eventClock
	addresses *lru.Cache[string, *addressRecord]
}

type addressRecord struct {
	since    time.Time
	failed   map[string]bool
	opened   map[string]bool
	reported bool
}

func newAddressWatch() *addressWatch {
	addresses, _ := lru.New[string, *addressRecord](20000)
	return &addressWatch{addresses: addresses}
}

// trusted reports an address from which most people got in today.
func (w *addressWatch) trusted(ip string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, found := w.addresses.Get(core.AddressKey(ip))
	return found && len(r.opened) > len(r.failed)
}

// record is true once a day. An office with one address has many people who
// mistype a password, but most of them get in.
func (w *addressWatch) record(ip, person string, ok bool) bool {
	if ip == "" || person == "" {
		return false
	}
	ip = core.AddressKey(ip)
	w.mu.Lock()
	defer w.mu.Unlock()
	r, found := w.addresses.Get(ip)
	if !found || w.clock.since(r.since) > 24*time.Hour {
		r = &addressRecord{since: w.clock.now(), failed: map[string]bool{}, opened: map[string]bool{}}
		w.addresses.Add(ip, r)
	}
	if ok {
		if len(r.opened) < 10*slowSprayAccounts {
			r.opened[person] = true
		}
		return false
	}
	if len(r.failed) < 10*slowSprayAccounts {
		r.failed[person] = true
	}
	if r.reported || len(r.failed) < slowSprayAccounts || 2*len(r.opened) > len(r.failed) {
		return false
	}
	r.reported = true
	return true
}

// mailProgram matches the mail programs of phones and computers, which keep a
// password and try it again on their own.
var mailProgram = regexp.MustCompile(`(?i)\b(i(phone|pad|os) ?mail|apple[ -]?mail|apple-i(phone|pad)|dataaccessd|outlook|thunderbird|android[ -]?mail|samsung ?e?mail|k-9 mail|activesync)`)

// oldDevice is a mail program that still holds an earlier password: it retries
// on a timer, from one address that fails for nobody else. A patient guesser can
// copy this, so the sign-in is still recorded.
func (f *Fortress) oldDevice(event *core.SecurityEvent, ip, username string) bool {
	return username != "" && ip != "" && mailProgram.MatchString(truncate(event.UserAgent, 200)) &&
		f.addresses.failedFor(ip) == 1 && f.accounts.onTimer(f.person(event), ip, event.UserAgent)
}

// failedFor counts the accounts this address failed to open today.
func (w *addressWatch) failedFor(ip string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if r, ok := w.addresses.Get(core.AddressKey(ip)); ok {
		return len(r.failed)
	}
	return 0
}

const (
	clientAccounts  = 20  // accounts that one program fails to open in a day
	clientAddresses = 15  // from at least this many addresses
	clientTries     = 3   // a stored old password is tried far more often
	maxClientPeople = 200 // kept for each program
)

// clientWatch finds an attack that changes its address for every try. What
// stays the same is the program: its TLS fingerprint, or else its user agent.
type clientWatch struct {
	mu      sync.Mutex
	clock   *eventClock
	clients *lru.Cache[string, *clientRecord]
}

type clientRecord struct {
	since    time.Time
	failed   map[string]*clientFailure // people who did not get in since
	opened   map[string]bool           // people who got in with this program
	reported bool
}

type clientFailure struct {
	tries   int
	address string
}

func newClientWatch() *clientWatch {
	clients, _ := lru.New[string, *clientRecord](1000)
	return &clientWatch{clients: clients}
}

func clientKey(event *core.SecurityEvent) (key string, fingerprint bool) {
	for _, name := range []string{"tls_fingerprint", "ja4", "ja3"} {
		if value := getStringDetail(event, name); value != "" {
			return core.HistoryKey(event, "tls "+truncate(value, 200), ""), true
		}
	}
	if event.UserAgent == "" {
		return "", false
	}
	return core.HistoryKey(event, "agent "+truncate(event.UserAgent, 300), ""), false
}

func (w *clientWatch) record(key string) *clientRecord {
	r, ok := w.clients.Get(key)
	if !ok || w.clock.since(r.since) > 24*time.Hour {
		r = &clientRecord{since: w.clock.now(), failed: map[string]*clientFailure{}, opened: map[string]bool{}}
		w.clients.Add(key, r)
	}
	return r
}

// failure returns the accounts and addresses once a day, when they are many. A
// browser that everyone uses also lets many people in, which keeps it quiet. A
// user agent is shared far more than a fingerprint, so it must almost never work.
func (w *clientWatch) failure(key, person, ip string, fingerprint bool) (accounts, addresses int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.record(key)
	f := r.failed[person]
	if f == nil {
		if len(r.failed) >= maxClientPeople {
			return 0, 0
		}
		f = &clientFailure{address: core.AddressKey(ip)}
		r.failed[person] = f
	}
	f.tries++
	share := 2
	if !fingerprint {
		share = 10
	}
	if r.reported || len(r.failed) < clientAccounts || share*len(r.opened) >= len(r.failed) {
		return 0, 0
	}
	from := map[string]bool{}
	for _, f := range r.failed {
		if f.tries <= clientTries {
			accounts++
			from[f.address] = true
		}
	}
	if accounts < clientAccounts || len(from) < clientAddresses {
		return 0, 0
	}
	r.reported = true
	return accounts, len(from)
}

func (w *clientWatch) success(key, person string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r := w.record(key)
	delete(r.failed, person) // a mistake, followed by the right password
	if len(r.opened) < maxClientPeople {
		r.opened[person] = true
	}
}

func (f *Fortress) checkClientSpray(event *core.SecurityEvent, ip, username string) {
	key, fingerprint := clientKey(event)
	person := f.person(event)
	if key == "" || username == "" || !onInternet(ip) || f.accounts.uses(person, ip) ||
		strings.Contains(strings.ToLower(truncate(getStringDetail(event, "reason"), 200)), "expired") {
		return
	}
	accounts, addresses := f.clients.failure(key, person, ip, fingerprint)
	if accounts == 0 {
		return
	}
	// The latest address is only one of many, so nothing is blocked for this.
	observed := *event
	observed.ObservationOnly = true
	mark := "user agent"
	if fingerprint {
		mark = "TLS fingerprint"
	}
	f.raiseAlert(&observed, core.SeverityHigh,
		"Password Spraying From Many Addresses",
		fmt.Sprintf("Within a day, %d accounts had a failed sign-in or two from %d addresses that they never used, all with the same %s. One program changes its address to stay under the limits. MITRE ATT&CK T1110.003.",
			accounts, addresses, mark),
		"password_spray")
}

func (f *Fortress) recordClientSuccess(event *core.SecurityEvent, username string) {
	if key, _ := clientKey(event); key != "" && username != "" {
		f.clients.success(key, f.person(event))
	}
}

const bulkReads = 20 // messages or files read within an hour of a device code token

var readAction = regexp.MustCompile(`(?i)mail|message|drive|file|attachment|document|download`)

// codeWatch remembers who got a token through a device code. A thief sends the
// code to a victim, then uses the token to add a sign-in method of their own,
// or to read their mail.
type codeWatch struct {
	clock            *eventClock
	people, reported *lru.Cache[string, time.Time]
	mu               sync.Mutex
	readers          *lru.Cache[string, *codeReader]
}

type codeReader struct {
	address string
	since   time.Time
	reads   int
}

func newCodeWatch() *codeWatch {
	people, _ := lru.New[string, time.Time](20000)
	reported, _ := lru.New[string, time.Time](20000)
	readers, _ := lru.New[string, *codeReader](5000)
	return &codeWatch{people: people, reported: reported, readers: readers}
}

// watch notes a token that a script or a new country received.
func (w *codeWatch) watch(person, ip string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if person != "" {
		w.readers.Add(person, &codeReader{address: core.AddressKey(ip), since: w.clock.now()})
	}
}

// bulkRead is true once, when that receiver has read a lot.
func (w *codeWatch) bulkRead(person, ip, action string) bool {
	if !readAction.MatchString(truncate(action, 200)) {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.readers.Get(person)
	if !ok || r.address != core.AddressKey(ip) || w.clock.since(r.since) > time.Hour {
		return false
	}
	r.reads++
	return r.reads == bulkReads
}

func (w *codeWatch) issued(person string) {
	if person != "" {
		w.people.Add(person, w.clock.now())
	}
}

// first is true once a day for each person.
func (w *codeWatch) first(person string) bool {
	if at, ok := w.reported.Get(person); ok && w.clock.since(at) < 24*time.Hour {
		return false
	}
	w.reported.Add(person, w.clock.now())
	return true
}

func (w *codeWatch) recent(person string) bool {
	at, ok := w.people.Get(person)
	return ok && w.clock.since(at) < time.Hour
}

// addsSignIn matches the registration of a device or another sign-in method.
var addsSignIn = regexp.MustCompile(`(?i)\bdevice\W*(regist|enrol|join)|\b(regist\w*|enrol\w*|join|add)\W*(a\W*)?(new\W*)?(device|passkey|authenticator|mfa|security\W*key)`)

// provesDevice reports sign-in methods that need the person's own key. Nobody
// can use them from afar with a stolen password.
func provesDevice(method string) bool {
	return len(method) <= 100 && deviceProof.MatchString(strings.NewReplacer("_", "", "-", "", " ", "", "+", "").Replace(method))
}

// deviceProof names the methods, alone or as "certificate_mfa".
var deviceProof = regexp.MustCompile(`(?i)^(mfa)?(fido2?|passkeys?|webauthn|smartcard|certificate|clientcertificate|certificatebasedauth(entication)?|x509|piv|windowshello(forbusiness)?|securitykey|hardwarekey|yubikey|phishingresistant)(mfa|auth(entication)?)?$`)
