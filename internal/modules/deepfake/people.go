package deepfake

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxSenders     = 20000
	maxNames       = 5000
	maxNameHomes   = 8
	maxSenderFile  = 8 << 20
	senderSave     = time.Minute
	bookMustBeOld  = 7 // days of mail before "never wrote before" means something
	secondsOfDay   = 24 * 60 * 60
	longestAddress = 320
)

// senderBook remembers who wrote on which days, and the names of proven
// colleagues. It holds salted hashes, no addresses and no names.
type senderBook struct {
	mu    sync.Mutex
	path  string
	dirty bool
	fails int64
	now   func() time.Time
	data  bookData
}

type bookData struct {
	Version int                  `json:"version"`
	Salt    []byte               `json:"salt"`
	Since   int64                `json:"since"` // days since 1970, as all dates here
	Senders map[string]*habit    `json:"senders"`
	Names   map[string]*nameHome `json:"names"`
}

type habit struct {
	Days int   `json:"days"`
	Last int64 `json:"last"`
}

type nameHome struct {
	habit
	Addresses []string `json:"addresses"`
}

// add counts a day once.
func (h *habit) add(day int64) {
	if day > h.Last {
		h.Days, h.Last = min(h.Days+1, 1000), day
	}
}

// before is the number of earlier days.
func (h *habit) before(day int64) int {
	if h == nil {
		return 0
	}
	if h.Last == day {
		return h.Days - 1
	}
	return h.Days
}

// openSenderBook reads the file of an earlier run. It writes nothing yet.
func openSenderBook(path string) (*senderBook, error) {
	b := &senderBook{path: path, now: time.Now}
	b.data = bookData{Version: 1, Salt: make([]byte, 16), Since: b.day(), Senders: map[string]*habit{}, Names: map[string]*nameHome{}}
	_, _ = rand.Read(b.data.Salt) // never fails
	if path == "" {
		return b, nil
	}
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return b, nil
	}
	if err == nil && (!info.Mode().IsRegular() || info.Size() > maxSenderFile) {
		err = errors.New("it is no file of this kind")
	}
	var raw []byte
	if err == nil {
		raw, err = os.ReadFile(path)
	}
	data := bookData{}
	if err == nil {
		err = json.Unmarshal(raw, &data)
	}
	if err == nil && (data.Version != 1 || len(data.Salt) != 16 || data.Senders == nil || data.Names == nil || data.Since <= 0) {
		err = errors.New("its content is not what this version writes")
	}
	if err != nil {
		return nil, fmt.Errorf("mail.sender_memory: %s cannot be used (%w); remove it to start again", path, err)
	}
	maps.DeleteFunc(data.Senders, func(_ string, h *habit) bool { return h == nil })
	maps.DeleteFunc(data.Names, func(_ string, n *nameHome) bool { return n == nil })
	b.data = data
	return b, nil
}

func (b *senderBook) day() int64 { return b.now().Unix() / secondsOfDay }

func (b *senderBook) hash(kind, text string) string {
	h := sha256.New()
	h.Write(b.data.Salt)
	h.Write([]byte(kind + "\x00" + strings.ToLower(text)))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:12])
}

// A proven sender and somebody who only writes that address are two people.
func contactKind(proven bool) string {
	if proven {
		return "proven"
	}
	return "claimed"
}

// contact returns on how many earlier days the address wrote, and whether the
// book is old enough to call somebody new.
func (b *senderBook) contact(address string, proven bool) (days int, old bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Senders[b.hash(contactKind(proven), address)].before(b.day()), b.day()-b.data.Since >= bookMustBeOld
}

func (b *senderBook) saw(address string, proven bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	note(b.data.Senders, b.hash(contactKind(proven), address), b.day(), maxSenders, func() *habit { return &habit{} }, func(h *habit) *habit { return h })
	b.dirty = true
}

// wroteTo remembers somebody whom a colleague wrote to, as known from then on.
func (b *senderBook) wroteTo(address string) {
	b.saw(address, true)
	b.saw(address, false)
}

// learnName remembers the address that a proven colleague uses.
func (b *senderBook) learnName(key, address string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := note(b.data.Names, b.hash("name", key), b.day(), maxNames, func() *nameHome { return &nameHome{} }, func(n *nameHome) *habit { return &n.habit })
	if home := b.hash("home", address); !slices.Contains(n.Addresses, home) && len(n.Addresses) < maxNameHomes {
		n.Addresses = append(n.Addresses, home)
	}
	b.dirty = true
}

// knowsName says whether a colleague had this name on three earlier days, and
// whether the address is one of theirs.
func (b *senderBook) knowsName(key, address string) (known, theirs bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := b.data.Names[b.hash("name", key)]
	if n == nil {
		return false, false
	}
	return n.before(b.day()) >= habitDays, slices.Contains(n.Addresses, b.hash("home", address))
}

// note adds a day to an entry. When the list is full, the tenth that was seen
// longest ago makes room.
func note[T any](list map[string]*T, key string, day int64, most int, empty func() *T, days func(*T) *habit) *T {
	entry := list[key]
	if entry == nil {
		if len(list) >= most {
			keys := slices.Collect(maps.Keys(list))
			slices.SortFunc(keys, func(a, b string) int { return int(days(list[a]).Last - days(list[b]).Last) })
			for _, old := range keys[:most/10] {
				delete(list, old)
			}
		}
		entry = empty()
		list[key] = entry
	}
	days(entry).add(day)
	return entry
}

// save writes the book when something is new in it.
func (b *senderBook) save() error {
	b.mu.Lock()
	if b.path == "" || !b.dirty {
		b.mu.Unlock()
		return nil
	}
	raw, err := json.Marshal(b.data)
	b.dirty = false
	b.mu.Unlock()
	if err == nil {
		if err = os.MkdirAll(filepath.Dir(b.path), 0o700); err == nil {
			err = core.WritePrivateFile(b.path, raw)
		}
	}
	if err != nil {
		b.mu.Lock()
		b.dirty = true
		b.fails++
		b.mu.Unlock()
	}
	return err
}

// MailStats counts what the mail checks keep back and remember.
type MailStats struct {
	Enabled      bool // a file for the senders is set
	KnownSenders int
	KnownNames   int
	SaveFailures int64
	NotRepeated  int64 // findings that were told earlier the same day
	Pictures     bool  // pictures are searched for QR codes, which has no switch
	CodesRead    int64
	CodesUnread  int64 // pictures too large or broken, or with a code that is no clean one
	AgeEnabled   bool
	AgesAsked    int64 // questions to registries
	AgesUnknown  int64
	AgesHeld     int64 // not asked: the limit of an hour, or a server in a pause
}

func (s *Shield) mailStats() MailStats {
	m := MailStats{NotRepeated: s.repeats.Load(), Pictures: true, CodesRead: s.codesRead.Load(), CodesUnread: s.unread.Load()}
	if s.ages != nil {
		ages := s.ages.Stats()
		m.AgeEnabled, m.AgesAsked, m.AgesUnknown, m.AgesHeld = true, ages.Asked, ages.Unknown, ages.Held
	}
	if b := s.book; b != nil {
		b.mu.Lock()
		defer b.mu.Unlock()
		m.Enabled, m.KnownSenders, m.KnownNames, m.SaveFailures = b.path != "", len(b.data.Senders), len(b.data.Names), b.fails
	}
	return m
}

func (s *Shield) keepSenderBook() {
	defer close(s.bookDone)
	ticker := time.NewTicker(senderSave)
	defer ticker.Stop()
	for {
		stop := false
		select {
		case <-s.ctx.Done():
			stop = true
		case <-ticker.C:
		}
		if err := s.book.save(); err != nil {
			s.logger.Error().Err(err).Msg("the list of known senders was not saved")
		}
		if stop {
			return
		}
	}
}

var (
	// What an impostor opens with before the real request comes.
	favour = regexp.MustCompile(`(?i)\b(are\s+you\s+(free|available|busy|around|at\s+your\s+desk|in\s+the\s+office)|(quick|small|little)\s+(favou?r|task|errand|request)|(need|do\s+me)\s+(a|your)\s+(favou?r|help)|(your|whatsapp|mobile|cell)\s+(phone\s+)?number|text\s+me|(kleinen|einen)\s+gefallen|handynummer|sind\s+sie\s+(gerade\s+)?(im\s+büro|am\s+platz|erreichbar)|un\s+(petit\s+)?(service|favor|favore)|numéro\s+(de\s+)?(portable|whatsapp)|êtes-vous\s+(disponible|au\s+bureau)|número\s+de\s+(móvil|whatsapp)|estás?\s+(disponible|en\s+la\s+oficina)|um\s+favor|sei\s+in\s+ufficio|numero\s+di\s+(cellulare|telefono))\b`)

	robotName = regexp.MustCompile(`(?i)^(no-?_?reply|do-?not-?reply|notifications?|notify|invitations?|calendar|comments?|mailer|messages?|jira|confluence|tickets?|support|service-?desk|help-?desk|hub|drive-shares|meetings?)([+._-].*)?$|[._+-](no-?reply|notifications?)$`)
	autoMail  = regexp.MustCompile(`(?im)^(auto-submitted\s*:\s*auto|x-auto-response-suppress\s*:|x-jira-fingerprint\s*:|x-github-reason\s*:)`)
)

// wantsFavour reports a request that somebody with a false name would make.
func wantsFavour(text string) bool {
	t := core.NewRuleText(text)
	return valuable.MatchString(text) || favour.MatchString(text) || t.Match(keepQuiet) || giftCardRequest(t) || paymentRedirect(t) || asksForSecretData(text)
}

// mailSender splits "Anna Boss <anna@company.example>".
func mailSender(event *core.SecurityEvent) (name, address string) {
	sender := strings.TrimSpace(getStringDetail(event, "sender"))
	if at := strings.LastIndexByte(sender, '<'); at >= 0 {
		name, address = strings.Trim(sender[:at], " \t\"'"), strings.Trim(sender[at+1:], "<> ")
	} else {
		address = sender
	}
	if len(address) > longestAddress || strings.Count(address, "@") != 1 {
		return name, ""
	}
	return name, strings.ToLower(address)
}

// checkPerson reports mail that carries the name of one of the reader's own
// people and comes from an address that is not theirs.
func (s *Shield) checkPerson(event *core.SecurityEvent, headers, text string) {
	name, address := mailSender(event)
	if name == "" || address == "" || len(name) > 400 {
		return
	}
	from := messageOrigin(event)
	own := from.inside || slices.ContainsFunc(s.mail.own, func(d string) bool { return belongsTo(from.domain, d) })
	if own && !isFreeMail(from.domain) {
		return // a forged own domain is another finding
	}
	key := nameKey(name)
	shown, listed := s.mail.shown[key], false
	if fullName(key) {
		if listed = shown != ""; listed && slices.Contains(s.mail.people[key], address) {
			return
		}
	}
	learned := false
	if !listed && fullName(key) {
		var theirs bool
		if learned, theirs = s.book.knowsName(key, address); theirs {
			return
		}
	}
	// "anna@company.example" <somebody@else.example>
	inName := false
	for _, m := range mailAt.FindAllStringSubmatch(name, 3) {
		inName = inName || slices.ContainsFunc(s.knownDomains(event), func(d string) bool { return !isFreeMail(d) && belongsTo(strings.ToLower(m[1]), d) })
	}
	if !listed && !learned && !inName {
		return
	}

	wants := wantsFavour(text)
	days, _ := s.book.contact(address, from.proven)
	// Ticket systems, calendars and shared documents write in people's names.
	robot := from.proven && (robotName.MatchString(address[:strings.IndexByte(address, '@')]) || autoMail.MatchString(headers) || provenList(headers, from.checks) != "")
	severity := core.SeverityMedium
	switch {
	case robot && (!wants || s.domainCheck.trusts(from.domain) || days >= habitDays), !wants && days >= habitDays:
		return
	case robot || learned && !inName:
		if !wants {
			severity = core.SeverityLow // many people share a name
		}
	case wants && days < habitDays:
		severity = core.SeverityHigh
	}
	if !s.firstToday("person "+severity.String(), address) {
		return
	}
	whose := "a colleague, whose mail was seen on earlier days"
	if listed {
		whose = "a person on your list"
	} else if inName {
		whose = "an address of your own company, which stands in the name"
	}
	s.raiseAlert(event, severity, "Name Of A Colleague On Another Address",
		fmt.Sprintf("A message from %s uses the name of %s, but comes from an address that is not theirs. Ask the person on a number you already know before you answer. If the address is theirs, add it to mail.people. More messages from it are not reported today. MITRE ATT&CK T1684.001.", shownSender(event), whose),
		"colleague_name")
}

// withContact marks the first message of a sender. It is no finding by itself.
func (s *Shield) withContact(event *core.SecurityEvent) *core.SecurityEvent {
	_, address := mailSender(event)
	if address == "" || event.Type != "email_received" {
		return event
	}
	if days, old := s.book.contact(address, messageOrigin(event).proven); days > 0 || !old {
		return event
	}
	seen := *event
	seen.Details = maps.Clone(event.Details)
	seen.Details["first_contact"] = true
	return &seen
}

// remember notes who wrote, after the message was judged.
func (s *Shield) remember(event *core.SecurityEvent) {
	if event.Type == "email_sent" {
		people, _ := core.ScanText(core.DetailList(event, "recipients", " ")+" "+getStringDetail(event, "recipient")+" "+getStringDetail(event, "to"), core.ShortText)
		for _, address := range wholeAddress.FindAllString(people, 20) {
			s.book.wroteTo(address)
		}
		return
	}
	name, address := mailSender(event)
	if address == "" || event.Type != "email_received" {
		return
	}
	from := messageOrigin(event)
	if from.forged {
		return
	}
	s.book.saw(address, from.proven)
	if key := nameKey(name); from.proven && !isFreeMail(from.domain) && fullName(key) && len(key) < 200 &&
		(from.inside || slices.ContainsFunc(s.mail.own, func(d string) bool { return belongsTo(from.domain, d) })) {
		s.book.learnName(key, address)
	}
}

var wholeAddress = regexp.MustCompile(`[^\s<>"(),;:\\\[\]@]{1,64}@[\pL\pN_-]+(?:\.[\pL\pN_-]+)+`)

// These findings say so when the sender is new. True: that makes them more
// serious by one step.
var worseFromStrangers = map[string]bool{
	"payment_redirect": true, "help_desk_scam": true, "callback_scam": true, "credential_lure": true, "brand_in_domain": true, "colleague_name": false,
}

// firstContact adds what the memory of senders knows to a finding.
func firstContact(event *core.SecurityEvent, severity core.Severity, description, alertType string) (core.Severity, string) {
	worse, named := worseFromStrangers[alertType]
	if first, _ := event.Details["first_contact"].(bool); !first || !named {
		return severity, description
	}
	if worse && severity == core.SeverityMedium {
		severity = core.SeverityHigh
	}
	return severity, description + " This address never wrote here before."
}
