package core

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	lru "github.com/hashicorp/golang-lru/v2"
)

// An alert keeps only some fields of its event, but its text can repeat a name
// from any of them. The names that are in the text are kept with the alert, so
// that they can be found again and taken out before it goes to a cloud model. No
// output, list, export or archive of alerts has them as a field of their own.

// alertName is a name and what it stands for: user, account, host or resource.
type alertName struct{ kind, value string }

// nameField is the value of a field that holds names. It is taken apart only
// when an alert is finished, because most events raise none.
type nameField struct {
	kind  string // "" for the fields beyond the limit
	value any
}

func (f nameField) size() int {
	switch v := f.value.(type) {
	case []string:
		return len(v)
	case []any:
		return len(v)
	}
	return 0
}

// storedNames is what the store of this engine keeps beside an alert.
type storedNames struct {
	NamesInText map[string][]string `json:"names_in_text,omitempty"` // by kind
	// NamesMissing: the text can hold names that are not in the list, because the
	// event had too many of them or one that is too long.
	NamesMissing bool `json:"names_missing,omitempty"`
}

// LongestName is how many bytes of a name can be found again in a text.
const LongestName = 512

// Limits for one event.
const (
	mostNames      = 2000
	mostNameFields = 500
)

var nameKinds = []struct {
	kind  string
	field *regexp.Regexp
}{
	// What the field is about comes last in its name, apart from _id and _name.
	{"", regexp.MustCompile(`(?:_type|_role|_count|user_agent|_class|_hash|_kind|_status)$|^reported_by$|^(?:threat|supported|named)_groups?$`)},
	{"account", regexp.MustCompile(`(?:^|_)(?:account_(?:id|number)|wallet_id|merchant_id|api_key_id|scope_id|(?:to|destination|new)_address)s?$`)},
	{"user", regexp.MustCompile(`(?:^|_)(?:user|username|login|account|actor|owner|operator|author|approver|requester|caller|sender|recipient|employee|person|subject|subject_alt_name|san|signer|upn|e?mail|email_address|phone|phone_number|mailbox|principal|identity|member|display_name|target_?user_?name)s?(?:_id|_name|_email|_account)?s?$|_by$|^name_id$|^user_sid$|^(?:email_)?from$|^to$`)},
	{"host", regexp.MustCompile(`(?:^|_)(?:host|hostname|website|computer|workstation|machine|server|device|asset|station|terminal|controller|domain|sensor)s?(?:_id|_name)?s?$`)},
	{"resource", regexp.MustCompile(`(?:^|_)(?:resource|share|cluster|bucket|vm|datastore|database|namespace|tenant|organi[sz]ation|team|project|repository|repo|dataset|pipeline|component|agent|site|substation|zone|segment|workload|target|destination|location|container|pod|function|object|target_service|group)(?:_id|_name)?s?$|^(?:name|task_name|parent_id|old_name|new_name|issuer|src_zone|dst_zone|delegate_to|delegation_chain|key_label|backup_name|restore_name|key_name)$|(?:^|_)spn$|^sname$`)},
	{"user", regexp.MustCompile(`^forward_to$`)},
	{"resource", regexp.MustCompile(`^shared_file$`)},
}

// knownFields remembers what was found out about the names of fields. A sender
// can invent names, so the memory is small and keeps the ones in use.
var knownFields, _ = lru.New[string, string](4096)

// NameKind says what the value of an event or alert field is the name of, or "".
func NameKind(field string) string {
	if kind, ok := knownFields.Get(field); ok {
		return kind
	}
	kind := readNameKind(strings.ToLower(field))
	if len(field) <= 64 {
		knownFields.Add(field, kind)
	}
	return kind
}

func readNameKind(field string) string {
	for _, k := range nameKinds {
		if k.field.MatchString(field) {
			return k.kind
		}
	}
	return ""
}

var (
	commonName = regexp.MustCompile(`(?i)(?:^|[,/\s])(?:cn|uid|o|ou)=([^,/=]{2,128})`)
	namedMail  = regexp.MustCompile(`^"?([^"<>]+?)"?\s*<([^<>\s]+)>$`)
)

// isPlace is true for a path or a web address. It names no one; homes and the
// hosts of addresses are found in the text.
func isPlace(v string) bool {
	return v[0] == '/' || len(v) > 2 && v[1] == ':' && (v[2] == '\\' || v[2] == '/') || strings.Contains(v, "://")
}

// namesIn lists the names in a field: the value and the parts that a text may
// show alone, as in CORP\kim, kim@corp.example, CN=Kim or arn:...:user/kim. It
// stops when add returns false. A name can be longer than LongestName; then it
// comes whole.
func namesIn(kind string, value any, add func(alertName) bool) bool {
	switch v := value.(type) {
	case []string:
		for _, one := range v {
			if !namesIn(kind, one, add) {
				return false
			}
		}
	case []any:
		for _, one := range v {
			if text, ok := one.(string); ok && !namesIn(kind, text, add) {
				return false
			}
		}
	case string:
		v = singleSpaced(v)
		if len(v) < 2 || !utf8.ValidString(v) || isPlace(v) {
			return true
		}
		if len(v) > LongestName {
			if !strings.ContainsAny(v, ",;") {
				return add(alertName{kind, v})
			}
			for part := range strings.FieldsFuncSeq(v, func(r rune) bool { return r == ',' || r == ';' }) {
				if !namesIn(kind, part, add) {
					return false
				}
			}
			return true
		}
		if strings.HasSuffix(v, ">") {
			if m := namedMail.FindStringSubmatch(v); m != nil { // "Kim Larsen" <kim@corp.example>
				return namesIn(kind, m[1], add) && namesIn(kind, m[2], add)
			}
		}
		if !add(alertName{kind, v}) {
			return false
		}
		if at := strings.LastIndexByte(v, '@'); at > 0 && !(add(alertName{kind, v[:at]}) && add(alertName{"host", v[at+1:]})) {
			return false
		}
		separators := `\/:,;`
		if strings.ContainsRune(v, ' ') {
			separators = `\` // a sentence or a full name
		}
		if !strings.ContainsAny(v, separators+"=") {
			return true
		}
		parts := strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(separators, r) })
		for i, part := range parts {
			if part = strings.TrimSpace(part); len(parts) > 1 && len(part) > 1 && !strings.Contains(part, "=") {
				of := kind
				if i == 0 && strings.Contains(v, `\`) {
					of = "host" // the domain or the computer in front of the name
				}
				if !add(alertName{of, part}) {
					return false
				}
				if at := strings.LastIndexByte(part, '@'); at > 0 && !add(alertName{of, part[:at]}) {
					return false
				}
			}
		}
		if strings.Contains(v, "=") {
			for _, m := range commonName.FindAllStringSubmatch(v, 20) {
				if !add(alertName{kind, strings.TrimSpace(m[1])}) {
					return false
				}
			}
		}
	}
	return true
}

func eventNames(event *SecurityEvent) []nameField {
	names := slices.Clip(event.names)
	looked := 0
	for field, value := range event.Details {
		if looked++; looked > mostNameFields {
			return append(names, nameField{})
		}
		switch value.(type) {
		case string, []string, []any:
			if kind := NameKind(field); kind != "" {
				names = append(names, nameField{kind, value})
			}
		}
	}
	return names
}

// singleSpaced puts one space between words.
func singleSpaced(s string) string {
	for i := range len(s) {
		if c := s[i]; c < ' ' || c >= utf8.RuneSelf || c == ' ' && (i == 0 || i+1 == len(s) || s[i+1] == ' ') {
			return strings.Join(strings.Fields(s), " ")
		}
	}
	return s
}

// WithNames returns the event with names that stand in no field of it, for
// example one that a module remembers from earlier events. An alert about the
// event needs them if its text holds such a name.
func (e *SecurityEvent) WithNames(kind string, values ...string) *SecurityEvent {
	known := *e
	known.names = append(slices.Clip(e.names), nameField{kind, slices.Clone(values)})
	return &known
}

// noteNames keeps the names that the finished text of the alert repeats. The
// others are in no place that anybody gets to see.
func (a *Alert) noteNames() {
	fields := slices.Clone(a.names) // events share the list
	a.names = nil
	for key, value := range a.Metadata {
		if s, ok := value.(string); ok && len(s) > LongestName && NameKind(key) != "" {
			fields = append(fields, nameField{NameKind(key), s})
		}
	}
	if len(fields) == 0 {
		return
	}
	told := strings.ToLower(singleSpaced(a.Title + " " + a.Description))
	var all strings.Builder
	all.WriteString(told)
	for _, value := range a.Metadata {
		if s, ok := value.(string); ok {
			all.WriteByte('\n')
			all.WriteString(strings.ToLower(singleSpaced(s)))
		}
	}
	text := all.String()
	var names []alertName
	slices.SortStableFunc(fields, func(a, b nameField) int { return a.size() - b.size() }) // a long list must not push out the others
	for _, field := range fields {
		if field.kind == "" || !namesIn(field.kind, field.value, func(n alertName) bool {
			names = append(names, n)
			return len(names) < mostNames
		}) {
			a.noted.NamesMissing = true
		}
	}
	var begins map[string]bool
	if len(names) > 50 {
		begins = wordBegins(text)
	}
	found := map[string][]string{}
	for _, n := range names {
		whole := strings.ToLower(n.value)
		if begins != nil {
			if begin := firstWord(whole); begin != "" && !begins[begin] {
				continue
			}
		}
		if len(n.value) > LongestName {
			a.noted.NamesMissing = a.noted.NamesMissing || cutName(text, whole) != ""
			continue
		}
		quoted := strconv.Quote(whole) // as %q prints it
		for _, value := range []string{whole, cutName(told, whole), quoted[1 : len(quoted)-1]} {
			if value != "" && !slices.Contains(found[n.kind], value) && holdsWord(text, value) {
				if value == whole && !strings.EqualFold(whole, n.value) {
					value = singleSpaced(n.value) // small letters of İ do not find it again
				}
				found[n.kind] = append(found[n.kind], value)
			}
		}
	}
	if len(found) == 0 {
		return
	}
	for _, values := range found {
		slices.Sort(values)
	}
	a.noted.NamesInText = found
}

const enoughOfName = 12 // bytes that show which name was cut

func inWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

// firstWord is the beginning of the first word of a name. A name that stands in
// a text has it among the wordBegins of that text, so this spares a search.
func firstWord(name string) string {
	for word := range strings.FieldsFuncSeq(name, func(r rune) bool { return !inWord(r) }) {
		return word[:min(len(word), enoughOfName)]
	}
	return ""
}

func wordBegins(text string) map[string]bool {
	begins := map[string]bool{}
	for word := range strings.FieldsFuncSeq(text, func(r rune) bool { return !inWord(r) }) {
		begins[word[:min(len(word), enoughOfName)]] = true
	}
	return begins
}

// cutName finds a long name of which the text shows only the beginning.
func cutName(text, name string) string {
	if len(name) <= enoughOfName {
		return ""
	}
	at := strings.Index(text, name[:enoughOfName])
	if at < 0 {
		return ""
	}
	n := enoughOfName
	for n < len(name) && at+n < len(text) && text[at+n] == name[n] {
		n++
	}
	return strings.TrimSpace(strings.ToValidUTF8(name[:n], ""))
}

func holdsWord(text, word string) bool {
	for from := 0; ; {
		at := strings.Index(text[from:], word)
		if at < 0 {
			return false
		}
		at += from
		before, _ := utf8.DecodeLastRuneInString(text[:at])
		after, _ := utf8.DecodeRuneInString(text[at+len(word):])
		if !inWord(before) && !inWord(after) {
			return true
		}
		from = at + 1
	}
}

// Names returns the names that an alert is known to hold, each with its kind.
func (a *Alert) Names() map[string]string {
	names := map[string]string{}
	add := func(n alertName) bool {
		if names[n.value] == "" {
			names[n.value] = n.kind
		}
		return true
	}
	for kind, values := range a.noted.NamesInText {
		namesIn(kind, values, add)
	}
	for field, value := range a.Metadata {
		if kind := NameKind(field); kind != "" {
			namesIn(kind, value, add)
		}
	}
	about := a.About()
	namesIn("user", about.User, add)
	namesIn("host", about.Host, add)
	for _, s := range a.Subjects() {
		if s.Kind == "user" {
			namesIn("user", s.Value, add)
		}
		if s.host != "" {
			namesIn("host", s.host, add)
		}
	}
	return names
}

// NamesMissing is true if the text of an alert can hold names that Names does
// not know, because its event had too many of them or one that is too long.
func (a *Alert) NamesMissing() bool { return a.noted.NamesMissing }
