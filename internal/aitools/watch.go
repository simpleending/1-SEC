package aitools

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/redact"
)

// What a repeated check compares.
const (
	ServerItem  = "mcp_server"
	HookItem    = "hook"
	SettingItem = "setting"
)

// Item is one thing that a repeated check compares with the run before. Its
// texts are safe to show.
type Item struct {
	Kind      string
	Assistant string
	Name      string // of the server or the setting
	File      string
	Folder    string // the project it is set for
	Program   string // what a server or a hook starts
	Address   string
	Severity  string // "" without a finding
	Detail    string
	Fix       string
	Changed   bool // it was there before, with other settings

	path, more, mark string // more: what else tells two items apart
}

func (i Item) key() string {
	return strings.Join([]string{i.Kind, i.Assistant, i.path, i.Folder, i.Name, i.more}, "\x00")
}

// State is what the run before saw. It holds no key and no command line.
type State struct {
	Items map[string]string `json:"items"`
	// Unread lists files that could not be read when the check learned. Their
	// first readable content is learned too.
	Unread map[string]bool `json:"unread,omitempty"`
}

// Learn remembers everything and reports nothing.
func Learn(r *Report) *State {
	s := &State{Items: map[string]string{}, Unread: map[string]bool{}}
	for _, i := range r.items {
		s.Items[i.key()] = i.mark
	}
	for path := range r.unread {
		s.Unread[path] = true
	}
	return s
}

// Compare returns what is new, changed or riskier, and remembers it. A file that
// cannot be read now says nothing, so what it held before stays known.
func (s *State) Compare(r *Report) (news []Item) {
	now := map[string]bool{}
	told := map[string]int{} // place in news by file and name of a server
	items := slices.Clone(r.items)
	slices.SortStableFunc(items, func(a, b Item) int { return rank(a) - rank(b) })
	for _, i := range items {
		key := i.key()
		now[key] = true
		before, known := s.Items[key]
		s.Items[key] = i.mark
		if known && before == i.mark || s.Unread[i.path] {
			continue
		}
		i.Changed = known
		about := i.path + "\x00" + i.Name
		if at, ok := told[about]; ok && i.Kind == SettingItem { // one alert for a server and what is wrong with it
			one := &news[at]
			if weight(i.Severity) > weight(one.Severity) {
				one.Severity, one.Fix = i.Severity, i.Fix
			}
			one.Detail = strings.TrimPrefix(one.Detail+"; "+i.Detail, "; ")
			continue
		}
		if i.Kind == ServerItem {
			told[about] = len(news)
		}
		news = append(news, i)
	}
	maps.DeleteFunc(s.Items, func(key, _ string) bool {
		path := strings.Split(key, "\x00")[2]
		return !now[key] && !r.unread[path] && r.LeftOut == 0
	})
	maps.DeleteFunc(s.Unread, func(path string, _ bool) bool { return !r.unread[path] })
	return news
}

// rank puts servers first, so that what is wrong with one joins its alert.
func rank(i Item) int {
	if i.Kind == ServerItem {
		return 0
	}
	return 1
}

func weight(severity string) int { return slices.Index([]string{"", Low, Medium, High}, severity) }

// addServer remembers how a server is started or called. Known
// keys are left out, so a new key is no change and the mark says nothing about it.
func (r *Report) addServer(s source, out Server, program string, args []string, address string, set map[string]any) {
	clean := func(name, value string) string {
		if redact.Name(name) || redact.Secret(value) {
			return redact.Hidden
		}
		return redact.Text(value)
	}
	values := map[string]string{}
	for _, group := range []string{"env", "headers", "http_headers"} {
		for name, value := range table(set[group]) {
			values[group+" "+name] = clean(name, text(value))
		}
	}
	safe := make([]string, len(args))
	for i, a := range args {
		name, _, inline := strings.Cut(a, "=") // --token=x, or --token x
		if !inline && i > 0 && strings.HasPrefix(args[i-1], "-") {
			name = args[i-1]
		}
		safe[i] = clean(strings.TrimLeft(name, "-"), a)
	}
	if address != "" {
		address = safeAddress(address)
	}
	r.addItem(Item{Kind: ServerItem, Assistant: s.assistant, Name: out.Name, File: out.File, Folder: out.Folder, Address: out.Address,
		Program: strings.TrimSpace(out.Program + " " + out.Package), path: s.path,
		mark: digest(program, safe, address, values, text(set["cwd"]), out.Disabled)})
}

// addHooks: each command is an item of its own.
func (r *Report) addHooks(s source, commands []string) {
	for _, command := range commands {
		safe := redact.Text(command)
		i := Item{Kind: HookItem, Assistant: s.assistant, Name: digest(safe), File: show(s.path), Program: show(hookProgram(command)), path: s.path}
		i.mark = i.Name
		if fetchesAndRuns.MatchString(command) {
			i.Severity, i.Detail, i.Fix = High, "it fetches a program and runs it, or hides what it runs", "remove it and find out who added it"
		}
		r.addItem(i)
	}
}

// hookProgram names the program of a command line, without its folder and arguments.
func hookProgram(command string) string {
	command = strings.TrimSpace(command)
	if quoted, _, ok := strings.Cut(strings.TrimPrefix(command, `"`), `"`); ok && strings.HasPrefix(command, `"`) {
		return base(quoted)
	}
	word, _, _ := strings.Cut(command, " ")
	if strings.Contains(word, "=") { // a variable, perhaps with a key
		return "a command that begins with a variable"
	}
	return base(word)
}

func (r *Report) addItem(i Item) {
	if len(r.items) >= maxFindings+2*maxServers {
		r.LeftOut++
		return
	}
	r.items = append(r.items, i)
}

func digest(parts ...any) string {
	data, _ := json.Marshal(parts) // texts and lists of them, so this cannot fail
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16])
}
