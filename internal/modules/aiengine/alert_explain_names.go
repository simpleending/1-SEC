package aiengine

import (
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/core"
)

// placeholders stand for names and addresses in what a cloud model gets. They
// are put back in its answer on this computer. A nil one changes nothing.
type placeholders struct {
	byValue map[string]string // in lower case
	value   map[string]string
	count   map[string]int
	known   map[string]string // names from fields, in lower case, and their kind
	find    *regexp.Regexp    // all of known, made when first needed
}

const placeholderKinds = `USER|HOST|INTERNAL_ADDRESS|PUBLIC_ADDRESS|DEVICE|ACCOUNT|NUMBER`

var placeholderText = regexp.MustCompile(`(?i)\b(` + placeholderKinds + `)_(\d+)\b`)

func newPlaceholders() *placeholders {
	p := &placeholders{byValue: map[string]string{}, value: map[string]string{}, count: map[string]int{}, known: map[string]string{}}
	if name, err := os.Hostname(); err == nil {
		p.know("HOST", name)
	}
	if u, err := user.Current(); err == nil {
		p.know("USER", u.Username[strings.LastIndexByte(u.Username, '\\')+1:])
	}
	return p
}

var nameFields = map[string]string{
	"user": "USER", "username": "USER", "user_id": "USER", "account_id": "ACCOUNT", "principal_id": "USER", "actor": "USER", "account": "USER",
	"actor_account": "USER", "owner": "USER", "email": "USER", "known_as": "USER",
	"host": "HOST", "hostname": "HOST", "host_id": "HOST", "process_host": "HOST", "syslog_hostname": "HOST", "client_host": "HOST", "caller_computer": "HOST",
	"asset_name": "HOST", "asset_id": "HOST", "device": "HOST", "computer": "HOST",
}

// alertNames takes names and their kind from the fields of an alert, so that
// they are also found in the middle of a sentence.
func alertNames(alert *core.Alert) map[string]string {
	names := map[string]string{}
	for field, kind := range nameFields {
		if value, ok := alert.Metadata[field].(string); ok && len(value) <= 256 {
			names[value] = kind
		}
	}
	about := alert.About()
	names[about.Host] = "HOST"
	names[about.User] = "USER"
	for _, s := range alert.Subjects() {
		if s.Kind == "user" {
			names[s.Value] = "USER"
		}
	}
	return names
}

// builtinNames belong to every computer and tell nobody who somebody is, but
// they matter for the judgement.
var builtinNames = []string{"root", "admin", "administrator", "system", "nobody", "daemon", "guest", "localhost", "public", "default",
	"all users", "shared", "www-data", "nginx", "apache", "postgres", "mysql", "sshd", "unknown", "anonymous", "local service", "network service",
	"localsystem", "user", "users", "test", "none", "true", "false", "null"}

func (p *placeholders) know(kind, value string) {
	if p == nil {
		return
	}
	value = strings.ToLower(readable(value, 256))
	if utf8.RuneCountInString(value) < 2 || slices.Contains(builtinNames, value) {
		return
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return // found as an address
	}
	if p.known[value] == "" {
		p.known[value], p.find = kind, nil
	}
	if short, _, ok := strings.Cut(value, "."); ok && kind == "HOST" && len(short) > 2 && strings.Trim(short, "0123456789") != "" {
		p.know(kind, short)
	}
}

func (p *placeholders) name(kind, value string) string {
	if placeholderText.MatchString(value) || slices.Contains(builtinNames, strings.ToLower(value)) {
		return value
	}
	key := strings.ToLower(value)
	if p.byValue[key] == "" {
		p.count[kind]++
		p.byValue[key] = fmt.Sprintf("%s_%d", kind, p.count[kind])
		p.value[p.byValue[key]] = value
	}
	return p.byValue[key]
}

var (
	cloudNames   = regexp.MustCompile(`\barn:[a-z-]+:[^\s"',]+|\bS-1-5-21-[\d-]+`)
	urlHost      = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://(?:[^\s/@"']*@)?(\[[0-9a-f:.]+\]|[^\s/:?#"'\[\]]+)`)
	emailName    = regexp.MustCompile(`[\w.+%-]+@[\w-]+(?:\.[\w-]+)*`)
	homeUnix     = regexp.MustCompile(`(?i)/(?:home|users)/([^/\s"':;,]+)`)
	homeWindows  = regexp.MustCompile(`(?i)[\\/]+users[\\/]+([^\\/:*?"<>|]{1,64})[\\/]`)
	homeWinEnd   = regexp.MustCompile(`(?i)[\\/]+users[\\/]+([^\\/:*?"<>|\s]{1,64})`)
	domainUser   = regexp.MustCompile(`\b([A-Z][A-Z0-9-]{1,14}\\[\w.$-]+)`)
	userAfter    = regexp.MustCompile(`(?i)\b(?:user(?:name)?|account|login|owner|acct|uid|suser|duser)["']?\s*(?:[:=]\s*["']?|["'])([^\s"',;:=()\[\]]{2,64})`)
	userWord     = regexp.MustCompile(`(?i)\b(?:user|username) ([\w.@$-]{2,64})`)
	hardware     = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`)
	addressLike  = regexp.MustCompile(`(?i)\b\d{1,3}(?:\.\d{1,3}){3}\b|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:\.\d{1,3}){0,3}`)
	domainName   = regexp.MustCompile(`(?i)\b(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}\b`)
	longNumber   = regexp.MustCompile(`\b\d{9,}\b`)
	registryRoot = regexp.MustCompile(`^(?:HKLM|HKCU|HKCR|HKU|HKEY[A-Z_]*|SOFTWARE|SYSTEM|SAM|SECURITY|BUILTIN|NT|CONTROL|MICROSOFT|WINDOWS)\\`)
)

// afterUser are words that follow "user" in ordinary sentences.
var afterUser = strings.Fields(`agent agents account accounts name names id ids was is has had and or from on in with to input interface space mode
	session sessions login logins logged created added deleted removed changed behavior behaviour group groups data role roles activity credentials
	password passwords privilege privileges permission permissions who that can may should must at by for the a an not using identity controlled
	supplied management home folder folders directory profile access list table database accounts' request requests event events than then when
	where if into without before after but only still no reported`)

// fileEndings keep a program or file name from being read as a host.
var fileEndings = strings.Fields(`exe dll sys ps1 psm1 bat cmd com1 vbs vbe js jse wsf hta lnk msi scr cpl ocx sh bash zsh py pyc pl rb php phtml
	asp aspx jsp jspx cgi html htm css json yaml yml xml toml ini conf cfg config log txt md csv pdf doc docx docm xls xlsx xlsm ppt pptx rtf
	zip gz tgz tar bz2 xz 7z rar iso img bin dat db sqlite sql bak old tmp swp pem key crt cer pfx p12 so dylib jar war class c h go rs ts
	b64 enc locked encrypted service socket timer target mount plist pid lock elf out pub history local`)

// replace swaps what the last group of the pattern found.
func replace(pattern *regexp.Regexp, text string, with func(string) string) string {
	var out strings.Builder
	last := 0
	for _, at := range pattern.FindAllStringSubmatchIndex(text, -1) {
		from, to := at[len(at)-2], at[len(at)-1]
		if from < last {
			continue
		}
		out.WriteString(text[last:from])
		out.WriteString(with(text[from:to]))
		last = to
	}
	return out.String() + text[last:]
}

func (p *placeholders) hide(text string) string {
	if p == nil {
		return text
	}
	// A log could hold text that looks like one of ours.
	text = placeholderText.ReplaceAllString(text, "$1-$2")
	as := func(kind string) func(string) string { return func(s string) string { return p.name(kind, s) } }
	host := func(s string) string {
		if address := p.address(s); address != s || isAddress(s) {
			return address
		}
		return p.name("HOST", s)
	}
	text = replace(cloudNames, text, as("ACCOUNT"))
	text = replace(urlHost, text, host)
	text = replace(emailName, text, as("USER"))
	for _, home := range []*regexp.Regexp{homeUnix, homeWindows, homeWinEnd} {
		text = replace(home, text, as("USER"))
	}
	text = p.hideKnown(text)
	text = replace(domainUser, text, func(s string) string {
		if registryRoot.MatchString(s) {
			return s
		}
		return p.name("USER", s)
	})
	text = replace(userAfter, text, as("USER"))
	text = replace(userWord, text, func(s string) string {
		if slices.Contains(afterUser, strings.ToLower(strings.TrimRight(s, ".-"))) {
			return s
		}
		return p.name("USER", s)
	})
	text = replace(hardware, text, as("DEVICE"))
	text = replace(addressLike, text, p.address)
	text = replace(domainName, text, func(s string) string {
		if isFileName(s) {
			return s
		}
		return p.name("HOST", s)
	})
	return replace(longNumber, text, as("NUMBER"))
}

func isFileName(s string) bool {
	return slices.Contains(fileEndings, strings.ToLower(s[strings.LastIndexByte(s, '.')+1:]))
}

func isAddress(s string) bool {
	_, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return err == nil
}

// address keeps one fact that matters: whether it is inside or outside.
func (p *placeholders) address(s string) string {
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil || a.IsLoopback() || a.IsUnspecified() {
		return s
	}
	if a = a.Unmap(); a.IsPrivate() || a.IsLinkLocalUnicast() {
		return p.name("INTERNAL_ADDRESS", s)
	}
	return p.name("PUBLIC_ADDRESS", s)
}

func (p *placeholders) hideKnown(text string) string {
	if len(p.known) == 0 {
		return text
	}
	if p.find == nil {
		var names []string
		for name := range p.known {
			names = append(names, regexp.QuoteMeta(name))
		}
		slices.SortFunc(names, func(a, b string) int { return len(b) - len(a) })
		p.find = regexp.MustCompile(`(?i)` + strings.Join(names, "|"))
	}
	inWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }
	var out strings.Builder
	last := 0
	for _, at := range p.find.FindAllStringIndex(text, -1) {
		before, _ := utf8.DecodeLastRuneInString(text[:at[0]])
		after, _ := utf8.DecodeRuneInString(text[at[1]:])
		if inWord(before) || inWord(after) {
			continue
		}
		found := text[at[0]:at[1]]
		out.WriteString(text[last:at[0]])
		out.WriteString(p.name(p.known[strings.ToLower(found)], found))
		last = at[1]
	}
	return out.String() + text[last:]
}

// restore puts the real names back. A placeholder that was never given out is
// an invention of the model.
func (p *placeholders) restore(text string) string {
	if p == nil {
		return text
	}
	return placeholderText.ReplaceAllStringFunc(text, func(s string) string {
		if value, ok := p.value[strings.ToUpper(s)]; ok {
			return value
		}
		return "[unknown name]"
	})
}
