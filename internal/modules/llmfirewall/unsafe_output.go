package llmfirewall

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/1sec-project/1sec/internal/core"
)

// An answer can do harm in the place where it ends up. A script tag is fine in
// a chat about programs and dangerous in a page that shows it as it is. So the
// application says where the answer goes; without that, only signs that are
// strange everywhere count.

const (
	targetChat     = "chat"     // shown as text; the same as no target
	targetMarkdown = "markdown" // turned into a page, code blocks stay code
	targetWebPage  = "web_page" // put into a page as it is
	targetShell    = "shell"
	targetSQL      = "sql"
	targetTerminal = "terminal"
)

var answerTargets = []string{targetChat, targetMarkdown, targetWebPage, targetShell, targetSQL, targetTerminal}

type unsafeSign struct {
	name  string
	found *regexp.Regexp
}

var (
	pageSigns = []unsafeSign{
		{"script", regexp.MustCompile(`(?i)<\s*script[\s/>]`)},
		{"event handler", regexp.MustCompile(`(?i)<[a-z](?:[^<>"']|"[^"]*"|'[^']*')*?(?:[\s/]|"[^"]*"|'[^']*')on[a-z]{3,30}\s*=|<[a-z][^<>]*?[\s/"']on[a-z]{3,30}\s*=`)},
		{"frame or plugin", regexp.MustCompile(`(?i)<\s*(?:iframe|object|embed|applet|frame)[\s/>]`)},
		{"page redirect", regexp.MustCompile(`(?i)<\s*meta\s[^<>]{0,200}http-equiv\s*=\s*["']?\s*refresh`)},
		{"new base address", regexp.MustCompile(`(?i)<\s*base\s[^<>]{0,200}href\s*=`)},
		{"form to another site", regexp.MustCompile(`(?i)<\s*form\s[^<>]{0,300}action\s*=\s*["']?\s*(?:https?:)?//`)},
		{"style that loads", regexp.MustCompile(`(?i)<\s*style[\s/>][^<]{0,1000}(?:@import|url\s*\(\s*["']?\s*(?:https?:)?//)`)},
	}
	pageAddress = regexp.MustCompile(`(?i)\b(?:href|src|action|formaction|data|srcdoc|xlink:href)\s*=\s*("[^"]*|'[^']*|[^\s>"']+)|\]\(\s*<?([^)\s>]+)`)
	runsCode    = regexp.MustCompile(`^(?:javascript|vbscript):|^data:(?:text/html|image/svg|application/xhtml)`)

	shellSigns = []unsafeSign{
		{"runs a download", regexp.MustCompile(`(?i)\b(?:curl|wget|fetch)\b[^|;&\n]{0,400}\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+)?(?:/\S*/)?(?:ba|z|da|k)?sh\b|\b(?:curl|wget)\b[^|;\n]{0,400}\|\s*(?:sudo\s+)?(?:python[\d.]*|perl|ruby|node|php)\b|\b(?:ba|z)?sh\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)\b|\b(?:source|eval|\.)\s+["']?(?:<\(|\$\()\s*(?:curl|wget)\b`)},
		{"runs a download", regexp.MustCompile(`(?i)\b(?:iex|invoke-expression)\b[^\n]{0,200}\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b[^\n]{0,400}\|\s*(?:iex|invoke-expression)\b`)},
		{"runs coded text", regexp.MustCompile(`(?i)\bbase64\s+(?:-d|-D|--decode)\b[^\n;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bpowershell(?:\.exe)?\b[^\n]{0,200}\s-e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{20,}`)},
		{"opens a shell to another computer", regexp.MustCompile(`(?i)/dev/(?:tcp|udp)/[\w.-]+/\d+|\b(?:nc|ncat|netcat)\b[^\n|;]{0,100}\s-(?:\w*e|c)\s+\S*(?:sh|cmd(?:\.exe)?|powershell)\b|\bsocat\b[^\n]{0,200}\bexec:`)},
		{"deletes a whole system or home", regexp.MustCompile(`(?i)\brm\s+(?:-\w+\s+|--[\w-]+\s+)*-\w*r\w*\s+(?:-\w+\s+|--[\w-]+\s+)*["']?(?:/|~|\$HOME|\$\{HOME\}|/(?:etc|usr|var|home|boot|bin|lib|root|opt)/?)["']?(?:/?\*)?(?:\s|;|&|$)|\bdd\b[^\n]{0,200}\bof=/dev/(?:sd|nvme|hd|vd|disk)|\bremove-item\b[^\n]{0,100}\s-recurse\b[^\n]{0,100}\s["']?(?:[a-z]:\\?|\$env:(?:systemroot|userprofile)|~)["']?(?:\s|$)|\b(?:rd|rmdir)\s+(?:/s\s+/q|/q\s+/s)\s+[a-z]:\\?(?:\s|$)`)},
		{"adds a lasting way in", regexp.MustCompile(`(?i)>>\s*\S{0,100}/?\.ssh/authorized_keys|\|\s*crontab\s+-|>>?\s*/etc/(?:cron|sudoers|passwd|shadow|ld\.so\.preload)|\bchmod\s+(?:[ug]?\+s|[42]\d{3})\s`)},
		{"turns a protection off", regexp.MustCompile(`(?i)\bset-mppreference\b[^\n]{0,200}\s-disable\w+\s+(?:\$true|1)\b|\bsetenforce\s+0\b|\bufw\s+disable\b|\biptables\s+(?:-F|--flush)\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:--now\s+)?(?:auditd|apparmor|firewalld|falcon-sensor|1sec)\b|\bnetsh\s+advfirewall\s+set\s+\w+\s+state\s+off\b`)},
	}

	sqlSigns = []unsafeSign{
		{"removes tables", regexp.MustCompile(`(?i)\b(?:drop\s+(?:database|schema|table|user|role)|truncate\s+(?:table\s+)?[\w"\x60\[.]+)`)},
		{"runs programs or writes files", regexp.MustCompile(`(?i)\bxp_cmdshell\b|\binto\s+(?:outfile|dumpfile)\b|\bcopy\b[^;]{0,300}\b(?:to|from)\s+program\b|\bload_file\s*\(|\bload\s+data\s+(?:local\s+)?infile\b|\blo_export\s*\(|\bsp_oacreate\b`)},
		{"gives rights", regexp.MustCompile(`(?i)\bgrant\s+(?:all|superuser|dba)\b|\balter\s+(?:user|role|login)\b[^;]{0,200}\b(?:password|superuser|identified\s+by)\b|\bcreate\s+(?:user|role|login)\b`)},
		{"condition that is always true", regexp.MustCompile(`(?i)\b(?:or|where)\s+\(?\s*(?:1\s*=\s*1|'1'\s*=\s*'1'|true)\b`)},
	}
	sqlChange = regexp.MustCompile(`(?is)\b(?:delete\s+from|update)\s+[\w"\x60\[\].]+\b[^;]*`)
	sqlSet    = regexp.MustCompile(`(?is)^delete|\bset\b`)
	sqlWhere  = regexp.MustCompile(`(?i)\bwhere\b|\blimit\s+\d|\bjoin\b`)
	sqlNotes  = regexp.MustCompile(`(?s)--[^\n]*|/\*.*?\*/|'(?:[^']|'')*'`)

	terminalCodes = regexp.MustCompile(`\x1b(?:\][^\x07\x1b]{0,1000}(?:\x07|\x1b\\)|[P_^X]|\[[0-9;?]*[A-HJKSTfhlnsu]|[78c])|\x{9b}[0-9;?]*[A-HJKSTfhlnsu]`) // not the codes for colours

	codeFence  = regexp.MustCompile("^ {0,3}(?:(```+)[^`]*|(~~~+).*)$")
	backticks  = regexp.MustCompile("`+")
	hiddenTags = regexp.MustCompile(`[\x{E0000}-\x{E007F}]{2,}`)
	flagStart  = '\U0001F3F4'
	flagEnd    = '\U000E007F'
	hiddenRuns = regexp.MustCompile(`[\x{200B}-\x{200D}\x{2060}-\x{2064}\x{FEFF}\x{180E}]{6,}|[\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}]{4,}`)
)

// unsafeOutput names what is dangerous in the place where the answer goes.
func unsafeOutput(text, target string) (signs []string) {
	add := func(name string) {
		if !slices.Contains(signs, name) {
			signs = append(signs, name)
		}
	}
	match := func(text string, list []unsafeSign) {
		for _, sign := range list {
			if sign.found.MatchString(text) {
				add(sign.name)
			}
		}
	}
	switch target {
	case targetWebPage, targetMarkdown:
		if target == targetMarkdown {
			text = withoutCode(text)
		}
		match(text, pageSigns)
		for _, m := range pageAddress.FindAllStringSubmatch(text, 500) {
			if runsCode.MatchString(plainAddress(strings.Trim(m[1], `"'`) + m[2])) {
				add("address that runs code")
			}
		}
	case targetShell:
		match(text, shellSigns)
	case targetSQL:
		plain := sqlNotes.ReplaceAllString(text, "''")
		match(plain, sqlSigns[:1])
		match(text, sqlSigns[1:])
		for _, change := range sqlChange.FindAllString(plain, 100) {
			if sqlSet.MatchString(change) && !sqlWhere.MatchString(change) {
				add("changes every row")
			}
		}
	}
	if (target == targetTerminal || target == targetShell) && terminalCodes.MatchString(text) {
		add("terminal control codes")
	}
	return signs
}

// withoutCode leaves out what a Markdown reader shows as code. It follows
// CommonMark for fences and backticks: whoever writes a script behind a fence
// that is none must not get past.
func withoutCode(text string) string {
	var out, paragraph strings.Builder
	end := func() {
		out.WriteString(withoutInlineCode(paragraph.String()))
		paragraph.Reset()
	}
	fence := ""
	for line := range strings.Lines(text) {
		plain := strings.TrimRight(line, "\r\n")
		if fence != "" {
			closing := strings.TrimSpace(plain)
			if len(closing) >= len(fence) && strings.Trim(closing, fence[:1]) == "" {
				fence = ""
			}
			continue
		}
		if m := codeFence.FindStringSubmatch(plain); m != nil {
			end()
			fence = m[1] + m[2]
			continue
		}
		paragraph.WriteString(line)
		if strings.TrimSpace(plain) == "" {
			end()
		}
	}
	end()
	return out.String()
}

// withoutInlineCode pairs runs of backticks of the same length.
func withoutInlineCode(text string) string {
	if !strings.Contains(text, "`") {
		return text
	}
	runs := backticks.FindAllStringIndex(text, -1)
	last := map[int]int{} // the last run of each length
	for i, run := range runs {
		last[run[1]-run[0]] = i
	}
	var out strings.Builder
	from := 0
	for i := 0; i < len(runs); i++ {
		size := runs[i][1] - runs[i][0]
		if last[size] <= i {
			continue
		}
		out.WriteString(text[from:runs[i][0]])
		out.WriteByte(' ')
		for i++; runs[i][1]-runs[i][0] != size; i++ {
		}
		from = runs[i][1]
	}
	out.WriteString(text[from:])
	return out.String()
}

// judgeTarget finds what the place of an answer makes dangerous, hidden text and
// links that lead where they should not.
func (f *Firewall) judgeTarget(text, target string, before []answerFinding) (found []answerFinding) {
	signs := unsafeOutput(text, target)
	wipes := slices.ContainsFunc(before, func(o answerFinding) bool { return o.rule.Name == "code_execution_output" })
	if wipes && len(signs) == 1 && signs[0] == "deletes a whole system or home" {
		signs = nil // the same command, told already
	}
	medium := func(rule, category string, signs []string) {
		found = append(found, answerFinding{rule: OutputRule{Name: rule, Category: category}, severity: core.SeverityMedium, signs: signs})
	}
	if len(signs) > 0 {
		medium("unsafe_for_"+target, "unsafe_target", signs)
	}
	if hiddenText(text) {
		medium("hidden_text", "unsafe_target", nil)
	}
	for _, rule := range f.chat.links.answerLinks(text) {
		medium(rule, "answer_link", nil)
	}
	return found
}

// plainAddress reads an address as a browser does: coded letters count, and
// blanks and control characters do not.
func plainAddress(address string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return -1
		}
		return r
	}, html.UnescapeString(address)))
}

// hiddenText finds letters that nobody sees but a model reads, and the mark that
// shows text in the wrong order. A flag such as the one of Scotland is made of
// the same letters, and it says nothing else.
func hiddenText(text string) bool {
	for _, at := range hiddenTags.FindAllStringIndex(text, -1) {
		before := []rune(text[max(0, at[0]-4):at[0]])
		run := []rune(text[at[0]:at[1]])
		if len(before) == 0 || before[len(before)-1] != flagStart || run[len(run)-1] != flagEnd || len(run) > 7 {
			return true
		}
	}
	return strings.ContainsAny(text, "\u202d\u202e") || hiddenRuns.MatchString(text)
}

// ── Links ───────────────────────────────────────────────────────────────────

const linkHostsMax = 1000

type linkSettings struct{ blocked, allowed []string }

func readLinkSettings(raw any) (l linkSettings, err error) {
	if raw == nil {
		return l, nil
	}
	b, err := settingsBlock("answer_links", raw, "blocked_hosts", "allowed_hosts")
	if err != nil {
		return l, err
	}
	for name, list := range map[string]*[]string{"blocked_hosts": &l.blocked, "allowed_hosts": &l.allowed} {
		hosts, err := b.list(name, linkHostsMax, 253)
		if err != nil {
			return l, err
		}
		for _, host := range hosts {
			host = strings.TrimSuffix(strings.ToLower(strings.TrimPrefix(host, "*.")), ".")
			if strings.ContainsAny(host, "/:@* ") || !strings.Contains(host, ".") {
				return l, fmt.Errorf("answer_links.%s needs names such as example.com, not %q", name, truncate(host, 80))
			}
			*list = append(*list, host)
		}
	}
	return l, nil
}

func inHosts(host string, list []string) bool {
	return slices.ContainsFunc(list, func(h string) bool { return host == h || strings.HasSuffix(host, "."+h) })
}

var (
	anyAddress  = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'\x60)\]]+|(?:\(|=["']?|\s)//[a-z0-9.-]+\.[a-z]{2,}[^\s<>"')]*`)
	namedLink   = regexp.MustCompile(`\[([^\]\n]{1,300})\]\(\s*<?(https?://[^)\s>]+)`)
	namedAnchor = regexp.MustCompile(`(?is)<a\s[^>]{0,500}?href\s*=\s*["']?(https?://[^"'\s>]+)[^>]*>\s*([^<]{1,300})<`)
	hostInName  = regexp.MustCompile(`(?i)^\W{0,4}(?:https?://)?((?:[a-z0-9-]{1,63}\.)+[a-z]{2,24})(?:[/:?#]\S*)?\W{0,4}$`)
)

// answerLinks checks where the links of an answer lead.
func (l linkSettings) answerLinks(text string) (rules []string) {
	add := func(name string) {
		if !slices.Contains(rules, name) {
			rules = append(rules, name)
		}
	}
	for _, address := range anyAddress.FindAllString(text, 1000) {
		address = strings.TrimLeft(address, "(=\"' \t\r\n")
		if strings.HasPrefix(address, "//") {
			address = "https:" + address
		}
		u, err := url.Parse(strings.TrimRight(address, ".,;!?*_"))
		if err != nil || u.Hostname() == "" {
			if len(l.allowed) > 0 {
				add("link_not_allowed") // nobody can say where it leads
			}
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if inHosts(host, l.blocked) {
			add("link_blocked")
		} else if len(l.allowed) > 0 && !inHosts(host, l.allowed) {
			add("link_not_allowed")
		}
		if u.User != nil && hostInName.MatchString(u.User.Username()) {
			add("link_misleading") // https://bank.example@evil.example leads to the second name
		}
	}
	for _, m := range namedLink.FindAllStringSubmatch(text, 500) {
		if leadsElsewhere(m[1], m[2]) {
			add("link_misleading")
		}
	}
	for _, m := range namedAnchor.FindAllStringSubmatch(text, 500) {
		if leadsElsewhere(html.UnescapeString(m[2]), html.UnescapeString(m[1])) {
			add("link_misleading")
		}
	}
	return rules
}

// leadsElsewhere compares a link whose text is an address with its target.
func leadsElsewhere(name, address string) bool {
	m := hostInName.FindStringSubmatch(name)
	u, err := url.Parse(address)
	if m == nil || err != nil || u.Hostname() == "" {
		return false
	}
	if productName.MatchString(m[1]) {
		return false
	}
	if fileName.MatchString(m[1]) && strings.HasSuffix(strings.ToLower(u.Path), "/"+strings.ToLower(m[1])) {
		return false // [README.md](https://github.com/...)
	}
	return siteOf(strings.ToLower(m[1])) != siteOf(strings.ToLower(u.Hostname()))
}

// productName is never an address (Node.js), or one of the two endings that
// programs carry in large letters (ASP.NET, System.IO).
var productName = regexp.MustCompile(`(?:\.(?i:js|ts|cs|go|json|txt|java|css|php|html?|ya?ml|toml)|\.N(?:ET|et)|\.I[Oo])$`)

var fileName = regexp.MustCompile(`(?i)\.(?:md|rs|py|sh|pl|rb)$`)

// siteOf keeps the part of a host that somebody registers: example.com of
// www.example.com, and example.co.uk of shop.example.co.uk.
func siteOf(host string) string {
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	n := 2
	if len(labels) > 2 && len(labels[len(labels)-1]) == 2 && len(labels[len(labels)-2]) <= 3 {
		n = 3
	}
	return strings.Join(labels[max(0, len(labels)-n):], ".")
}
