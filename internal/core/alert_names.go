package core

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// An alert keeps only some fields of its event, but its text can repeat a name
// from any of them. The names that are in the text are kept with the alert, so
// that they can be found again and taken out before it goes to a cloud model. No
// output, list or export of alerts shows them as a field of their own.

// alertName is a name and what it stands for: user, account, host or resource.
type alertName struct{ kind, value string }

var nameKinds = []struct {
	kind  string
	field *regexp.Regexp
}{
	// What the field is about comes last in its name, apart from _id and _name.
	{"", regexp.MustCompile(`(?:_type|_role|_count|user_agent|_class|_hash|_kind|_status)$|^reported_by$`)},
	{"account", regexp.MustCompile(`(?:^|_)(?:account_(?:id|number)|wallet_id|merchant_id)s?$`)},
	{"user", regexp.MustCompile(`(?:^|_)(?:user|username|login|account|actor|owner|operator|author|requester|caller|sender|recipient|employee|person|subject|subject_alt_name|san|signer|upn|e?mail|email_address|mailbox|principal|identity|member|display_name|target_?user_?name)s?(?:_id|_name|_email|_account)?s?$|_by$`)},
	{"host", regexp.MustCompile(`(?:^|_)(?:host|hostname|computer|workstation|machine|server|device|asset|station|terminal|controller|domain)s?(?:_id|_name)?s?$`)},
	{"resource", regexp.MustCompile(`(?:^|_)(?:resource|share|cluster|bucket|vm|datastore|database|namespace|tenant|organi[sz]ation|team|project|repository|repo|dataset|pipeline|component|agent|site|substation|zone|target|destination|location|container|pod|function|object|target_service)(?:_id|_name)?s?$|^(?:name|old_name|new_name|issuer|src_zone|dst_zone|delegate_to|delegation_chain|key_label|backup_name|restore_name|key_name)$|(?:^|_)spn$|^sname$`)},
}

// NameKind says what the value of an event or alert field is the name of, or "".
func NameKind(field string) string {
	field = strings.ToLower(field)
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
	windowPath = regexp.MustCompile(`^[a-zA-Z]:[\\/]`)
)

// namesIn lists the names in a field: the value and the parts that a text may
// show alone, as in CORP\kim, kim@corp.example, CN=Kim or arn:...:user/kim.
func namesIn(kind string, value any, add func(alertName)) {
	switch v := value.(type) {
	case []string:
		for _, one := range v {
			namesIn(kind, one, add)
		}
	case []any:
		for _, one := range v {
			if text, ok := one.(string); ok {
				namesIn(kind, text, add)
			}
		}
	case string:
		v = strings.Join(strings.Fields(v), " ")
		if len(v) < 2 || len(v) > 512 || !utf8.ValidString(v) || v[0] == '/' || windowPath.MatchString(v) || strings.Contains(v, "://") {
			return // a path names no one; homes and web addresses are found in the text
		}
		if m := namedMail.FindStringSubmatch(v); m != nil { // "Kim Larsen" <kim@corp.example>
			namesIn(kind, m[1], add)
			namesIn(kind, m[2], add)
			return
		}
		add(alertName{kind, v})
		if at := strings.LastIndexByte(v, '@'); at > 0 {
			add(alertName{kind, v[:at]})
			add(alertName{"host", v[at+1:]})
		}
		separators := `\/:,;`
		if strings.ContainsRune(v, ' ') {
			separators = `\` // a sentence or a full name
		}
		parts := strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(separators, r) })
		for i, part := range parts {
			if part = strings.TrimSpace(part); len(parts) > 1 && len(part) > 1 && !strings.Contains(part, "=") {
				of := kind
				if i == 0 && strings.Contains(v, `\`) {
					of = "host" // the domain or the computer in front of the name
				}
				add(alertName{of, part})
			}
		}
		for _, m := range commonName.FindAllStringSubmatch(v, 20) {
			add(alertName{kind, strings.TrimSpace(m[1])})
		}
	}
}

func eventNames(event *SecurityEvent) []alertName {
	names := slices.Clip(event.names)
	for field, value := range event.Details {
		if kind := NameKind(field); kind != "" {
			namesIn(kind, value, func(n alertName) { names = append(names, n) })
		}
	}
	return names
}

// WithNames returns the event with names that stand in no field of it, for
// example one that a module remembers from earlier events. An alert about the
// event needs them if its text holds such a name.
func (e *SecurityEvent) WithNames(kind string, values ...string) *SecurityEvent {
	known := *e
	known.names = slices.Clip(e.names)
	namesIn(kind, values, func(n alertName) { known.names = append(known.names, n) })
	return &known
}

// noteNames keeps the names that the finished text of the alert repeats. The
// others are in no place that anybody gets to see.
func (a *Alert) noteNames() {
	if len(a.names) == 0 {
		return
	}
	told := strings.Join(strings.Fields(strings.ToLower(a.Title+"\n"+a.Description)), " ")
	text := told
	for _, value := range a.Metadata {
		if s, ok := value.(string); ok {
			text += "\n" + strings.Join(strings.Fields(strings.ToLower(s)), " ")
		}
	}
	found := map[string][]string{}
	for _, n := range a.names {
		whole := strings.ToLower(n.value)
		for _, value := range []string{whole, cutName(told, whole)} {
			if value != "" && !slices.Contains(found[n.kind], value) && holdsWord(text, value) {
				found[n.kind] = append(found[n.kind], value)
			}
		}
	}
	a.names = nil
	if len(found) == 0 {
		return
	}
	for _, values := range found {
		slices.Sort(values)
	}
	a.namesInText = found
}

// cutName finds a long name of which the text shows only the beginning.
func cutName(text, name string) string {
	const enough = 12
	if len(name) <= enough {
		return ""
	}
	at := strings.Index(text, name[:enough])
	if at < 0 {
		return ""
	}
	n := enough
	for n < len(name) && at+n < len(text) && text[at+n] == name[n] {
		n++
	}
	return strings.TrimSpace(strings.ToValidUTF8(name[:n], ""))
}

func holdsWord(text, word string) bool {
	inWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }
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
	add := func(n alertName) {
		if names[n.value] == "" {
			names[n.value] = n.kind
		}
	}
	for kind, values := range a.namesInText {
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
