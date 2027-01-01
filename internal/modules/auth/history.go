package auth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	lru "github.com/hashicorp/golang-lru/v2"
)

// signInHistory remembers the networks, countries and devices each person uses,
// also after a restart. Off until sign_in_history.enabled is true.
//
// One new thing alone says little: people travel, use a VPN and buy phones. So
// it takes two of them, or something else that fits an attack.

const (
	historyPeople    = 20000
	maxHistoryPeople = 50000
	maxHistoryItems  = 20
	maxHistoryBytes  = 256 << 20
	historyVersion   = 1
	historyLearn     = 14 // days
	historyForget    = 180
	historySave      = 10 * time.Minute
)

type seenItem struct {
	Name  string `json:"n"`
	First int64  `json:"f"` // days since 1970
	Last  int64  `json:"l"`
}

// personHistory holds no name: its key is a hash.
type personHistory struct {
	First     int64         `json:"first"`
	SignIns   int           `json:"sign_ins"`
	Networks  []seenItem    `json:"networks,omitempty"`
	Countries []seenItem    `json:"countries,omitempty"`
	Devices   []seenItem    `json:"devices,omitempty"`
	Told      int64         `json:"told,omitempty"`
	ToldAs    core.Severity `json:"told_as,omitempty"` // the highest severity of that day
	Names     []string      `json:"names,omitempty"`   // hashes too
	IDs       []personID    `json:"ids,omitempty"`
}

type signInHistory struct {
	mu        sync.Mutex
	people    *lru.Cache[string, *personHistory]
	names     map[string]string // other names of these people to their keys in people, all hashed
	networks  *lru.Cache[string, *sharedNetwork]
	stateFile string
	places    *addressPlaces
	trusted   []netip.Prefix
	dirty     bool
	status    SignInHistoryStatus
	done      chan struct{}
}

// sharedNetwork counts people who came from one new network on one day.
type sharedNetwork struct {
	day     int64
	n, told int
}

// SignInHistoryStatus is what the module can say about its own work.
type SignInHistoryStatus struct {
	Enabled      bool
	People       int
	Learning     int // fewer than 14 days or 5 sign-ins
	NewThings    int64
	Forgotten    int64 // dropped because all places were taken
	SaveFailures int64
	StateError   string
}

func newSignInHistory(settings map[string]any) (*signInHistory, error) {
	raw, set := settings["sign_in_history"]
	if !set {
		return nil, nil
	}
	block, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("sign_in_history must be a settings block")
	}
	h := &signInHistory{}
	people, enabled := historyPeople, false
	for key, value := range block {
		switch key {
		case "enabled":
			if enabled, ok = value.(bool); !ok {
				return nil, errors.New("sign_in_history.enabled must be true or false")
			}
		case "state_file", "ip_country_file":
			text, ok := value.(string)
			if !ok || strings.TrimSpace(text) == "" {
				return nil, fmt.Errorf("sign_in_history.%s must be a file path", key)
			}
			if key == "state_file" {
				h.stateFile = filepath.Clean(text)
			}
		case "max_people":
			if people, ok = value.(int); !ok || people < 1 || people > maxHistoryPeople {
				return nil, fmt.Errorf("sign_in_history.max_people must be a whole number from 1 to %d", maxHistoryPeople)
			}
		case "trusted_ranges":
			list, ok := value.([]any)
			if !ok || len(list) > 1000 {
				return nil, errors.New("sign_in_history.trusted_ranges must be a list of at most 1000 networks")
			}
			for _, item := range list {
				text, _ := item.(string)
				prefix, err := netip.ParsePrefix(text)
				if err != nil {
					return nil, fmt.Errorf("sign_in_history.trusted_ranges: %q is not a network such as 198.51.100.0/24", text)
				}
				h.trusted = append(h.trusted, prefix.Masked())
			}
		default:
			return nil, fmt.Errorf("sign_in_history has no setting %q", key)
		}
	}
	if !enabled {
		return nil, nil
	}
	h.names = map[string]string{}
	h.people, _ = lru.NewWithEvict(people, h.forgotten)
	h.networks, _ = lru.New[string, *sharedNetwork](10000)
	h.done = make(chan struct{})
	if file, _ := block["ip_country_file"].(string); file != "" {
		var err error
		if h.places, err = readPlaces(file); err != nil {
			return nil, fmt.Errorf("sign_in_history.%w", err)
		}
	}
	return h, h.load()
}

func (h *signInHistory) load() error {
	if h.stateFile == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(h.stateFile), 0o700); err != nil {
		return fmt.Errorf("create the folder of sign_in_history.state_file: %w", err)
	}
	f, err := os.Open(h.stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return h.write() // prove now that later saves can work
	}
	if err != nil {
		return fmt.Errorf("open sign_in_history.state_file: %w", err)
	}
	defer f.Close()
	var stored struct {
		Version int                       `json:"version"`
		People  map[string]*personHistory `json:"people"`
	}
	data, err := core.ReadBoundedResponse(f, maxHistoryBytes)
	if err == nil {
		err = json.Unmarshal(data, &stored)
	}
	if err != nil || stored.Version != historyVersion {
		// Detection goes on without it. The file stays for a repair.
		h.status.StateError = fmt.Sprintf("%s is damaged or from another version; move it away to start again", h.stateFile)
		h.stateFile = ""
		return nil
	}
	keys := make([]string, 0, len(stored.People))
	for key, p := range stored.People {
		if p != nil && len(p.Networks) <= maxHistoryItems && len(p.Countries) <= maxHistoryItems && len(p.Devices) <= maxHistoryItems &&
			len(p.Names) <= maxHistoryItems && len(p.IDs) <= maxPersonServices {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Compare(stored.People[a].last(), stored.People[b].last()) })
	for _, key := range keys {
		h.people.Add(key, stored.People[key])
		for _, name := range stored.People[key].Names {
			h.names[name] = key
		}
	}
	return nil
}

func (p *personHistory) last() (day int64) {
	for _, item := range p.Networks {
		day = max(day, item.Last)
	}
	return day
}

func (h *signInHistory) write() error {
	h.mu.Lock()
	people := map[string]*personHistory{}
	for _, key := range h.people.Keys() {
		people[key], _ = h.people.Peek(key)
	}
	data, err := json.Marshal(map[string]any{"version": historyVersion, "people": people})
	h.dirty = false
	h.mu.Unlock()
	if err == nil {
		err = core.WritePrivateFile(h.stateFile, data)
	}
	return err
}

func (h *signInHistory) save(warn func(error)) {
	h.mu.Lock()
	needed := h.dirty && h.stateFile != ""
	h.mu.Unlock()
	if !needed {
		return
	}
	if err := h.write(); err != nil {
		h.mu.Lock()
		h.dirty = true
		h.status.SaveFailures++
		h.mu.Unlock()
		warn(err)
	}
}

func (h *signInHistory) run(ctx context.Context, warn func(error)) {
	defer close(h.done)
	ticker := time.NewTicker(historySave)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			h.save(warn)
			return
		case <-ticker.C:
			h.save(warn)
		}
	}
}

func (f *Fortress) SignInHistoryStatus() SignInHistoryStatus {
	h := f.history
	if h == nil {
		return SignInHistoryStatus{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.status
	s.Enabled, s.People = true, h.people.Len()
	today := dayNumber(time.Now())
	for _, p := range h.people.Values() {
		if !p.learned(today) {
			s.Learning++
		}
	}
	return s
}

func dayNumber(t time.Time) int64 { return t.Unix() / 86400 }

func (p *personHistory) learned(today int64) bool {
	return today-p.First >= historyLearn && p.SignIns >= knownSignIns
}

func historyKey(person string) string {
	if hash, done := strings.CutPrefix(person, "\x01"); done {
		return hash
	}
	sum := sha256.Sum256([]byte(person))
	return hex.EncodeToString(sum[:16])
}

// note adds or renews an item. news is true when the person used others before,
// but not this one.
func note(items *[]seenItem, name string, today int64) (news bool) {
	if name == "" {
		return false
	}
	*items = slices.DeleteFunc(*items, func(i seenItem) bool { return i.Name != name && today-i.Last > historyForget })
	for i := range *items {
		if (*items)[i].Name == name {
			(*items)[i].Last = today
			return false
		}
	}
	news = len(*items) > 0
	if len(*items) >= maxHistoryItems {
		oldest := 0
		for i, item := range *items {
			if item.Last < (*items)[oldest].Last {
				oldest = i
			}
		}
		*items = slices.Delete(*items, oldest, oldest+1)
	}
	*items = append(*items, seenItem{name, today, today})
	return news
}

type signInNews struct {
	network, country, device string        // only what is new
	told                     core.Severity // the highest one today
	people                   int           // today, from this network; 0 when it was told
}

// signedIn learns from a good sign-in and returns what was new about it.
func (h *signInHistory) signedIn(person string, names personNames, ip, country, device string, now time.Time) (n signInNews) {
	if h == nil || ip == "" {
		return n
	}
	today := dayNumber(now)
	h.mu.Lock()
	defer h.mu.Unlock()
	key := historyKey(person)
	p, ok := h.people.Get(key)
	if !ok {
		p = &personHistory{First: today}
		h.people.Add(key, p)
	}
	h.called(key, p, names)
	h.dirty = true
	p.SignIns++
	network := networkOf(ip)
	newNetwork, newCountry, newDevice := note(&p.Networks, network, today), note(&p.Countries, country, today), note(&p.Devices, device, today)
	if !p.learned(today) || h.trusts(ip) {
		return n
	}
	if newNetwork {
		n.network = network
	}
	if newCountry {
		n.country = country
	}
	if newDevice {
		n.device = device
	}
	if !newNetwork && !newCountry && !newDevice {
		return n
	}
	h.status.NewThings++
	if p.Told == today {
		n.told = p.ToldAs
	}
	shared, ok := h.networks.Get(network)
	if !ok || shared.day != today {
		shared = &sharedNetwork{day: today}
		h.networks.Add(network, shared)
	}
	shared.n++
	if core.WorthTelling(shared.n, &shared.told) {
		n.people = shared.n
	}
	return n
}

func (h *signInHistory) told(person string, severity core.Severity, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p, ok := h.people.Get(historyKey(person)); ok {
		p.Told, p.ToldAs = dayNumber(now), severity
	}
}

func (h *signInHistory) trusts(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && slices.ContainsFunc(h.trusted, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
}

// seed gives the short memory of accountWatch what was known before a restart.
func (h *signInHistory) seed(person string, r *accountRecord) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.people.Peek(historyKey(person))
	if !ok {
		return
	}
	for _, network := range p.Networks {
		r.known = append(r.known, network.Name)
	}
	for _, country := range p.Countries {
		r.countries[country.Name] = time.Unix(country.Last*86400, 0)
	}
	r.signIns = p.SignIns
}

// deviceName is the browser and the system, without versions, which change every
// month.
func deviceName(agent string) string {
	agent = strings.ToLower(truncate(agent, 400))
	if agent == "" {
		return ""
	}
	find := func(list ...string) string { // pairs of what to look for and its name
		for i := 0; i < len(list); i += 2 {
			if strings.Contains(agent, list[i]) {
				return list[i+1]
			}
		}
		return ""
	}
	system := find("iphone", "iPhone", "ipad", "iPad", "android", "Android", "windows", "Windows", "mac os", "Mac", "macos", "Mac", "darwin", "Mac", "cros", "ChromeOS", "linux", "Linux")
	browser := find("edg", "Edge", "opr/", "Opera", "samsungbrowser", "Samsung Internet", "firefox", "Firefox", "fxios", "Firefox",
		"crios", "Chrome", "chrome", "Chrome", "safari", "Safari", "outlook", "Outlook", "thunderbird", "Thunderbird",
		"python", "Python", "curl", "curl", "go-http-client", "Go", "powershell", "PowerShell", "okhttp", "an Android app", "axios", "a script", "node", "a script")
	switch {
	case browser != "" && system != "":
		return browser + " on " + system
	case browser != "" || system != "":
		return browser + system
	}
	name, _, _ := strings.Cut(agent, "/")
	return strings.TrimSpace(truncate(name, 40))
}

// newPlace judges what was new about a good sign-in. signs are the other things
// that fit an attack.
func (f *Fortress) newPlace(event *core.SecurityEvent, username, country string, signs []string, told core.Severity) {
	person := f.person(event)
	news := f.history.signedIn(person, namesOf(event), event.SourceIP, country, deviceName(event.UserAgent), f.clock.now())
	if username == "" || core.ServiceAccount(event, username) {
		return
	}
	severity := core.SeverityInfo
	switch {
	case news.country != "" && news.device != "":
		severity = core.SeverityMedium
	case news.country != "":
		severity = core.SeverityLow
	case news.network != "" && news.device != "" && len(signs) > 0:
		severity = core.SeverityLow
	default:
		return // one new thing, which is counted in the status
	}
	if len(signs) > 0 {
		severity++
	}
	if severity <= max(told, news.told) {
		return // the same sign-in, or the same day, was told as loudly
	}
	if severity == core.SeverityLow && news.people == 0 {
		return // many people came from this network today: it is a new exit of a company or a VPN
	}
	var what []string
	if news.country != "" {
		what = append(what, "a new country ("+news.country+")")
	}
	if news.network != "" {
		what = append(what, "a new network")
	}
	if news.device != "" {
		what = append(what, "a new device ("+news.device+")")
	}
	text := fmt.Sprintf("%q signed in from %s: %s.", username, event.SourceIP, strings.Join(what, ", "))
	if len(signs) > 0 {
		text += " Also: " + strings.Join(signs, "; ") + "."
	}
	if news.people > 1 {
		text += fmt.Sprintf(" It is person number %d today who is new in this network.", news.people)
	}
	text += " Travel, a VPN or a new phone look the same, so ask the person. MITRE ATT&CK T1078."
	f.history.told(person, severity, f.clock.now())
	observed := *event
	observed.ObservationOnly = true
	f.raiseAlert(&observed, severity, "Sign-in From A New Place", text, "new_sign_in_place")
}

// attackSigns collects what else speaks against a sign-in. It must run before
// the sign-in is learned.
func (f *Fortress) attackSigns(event *core.SecurityEvent, username string) (signs []string) {
	person := f.person(event)
	if n := f.accounts.tried(person, event.SourceIP); n >= 3 {
		signs = append(signs, fmt.Sprintf("%d wrong passwords came from the same address first", n))
	}
	if at, by := f.accounts.resetBy(person); by != "" && f.clock.since(at) < 24*time.Hour {
		signs = append(signs, "somebody else set the password less than a day before")
	}
	if f.once.told.Contains("listed_address " + core.HistoryKey(event, core.AddressKey(event.SourceIP), "")) {
		signs = append(signs, "the sign-in service knows this address from attacks")
	}
	if strings.EqualFold(getStringDetail(event, "risk_level"), "high") {
		signs = append(signs, "the sign-in service calls it risky")
	}
	return signs
}
