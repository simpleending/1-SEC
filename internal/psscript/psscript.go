// Package psscript checks the text of PowerShell scripts that Windows logs when
// they run. The text can hold passwords, so the checks run where the log is
// read, and only the name of a rule and a short excerpt leave that place.
package psscript

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// Rule is one thing a script can do. High means that no ordinary use is known.
type Rule struct {
	ID, AlertType, Title, Why string
	Severity                  core.Severity
}

// Finding is a rule that matched, with the place in the script.
type Finding struct {
	Rule    Rule
	Excerpt string
}

const maxExcerpt = 240

var rules = []struct {
	Rule
	match func(*script) []int // the place, or nil
}{
	{Rule{"amsi_off", "amsi_bypass", "Script Switches Off Script Scanning",
		"It changes the part of Windows that lets the virus scanner see scripts (AMSI). MITRE ATT&CK T1562.001.", core.SeverityCritical}, amsiOff},
	{Rule{"logging_off", "etw_bypass", "Script Switches Off Its Own Logging",
		"It changes the logging of PowerShell or of Windows events, so that what follows is not recorded. MITRE ATT&CK T1562.002, T1562.006.", core.SeverityHigh}, loggingOff},
	{Rule{"attack_tool", "attack_tool_script", "Known Attack Tool For PowerShell",
		"It defines or starts a function of a public attack tool. Penetration testers use them too. MITRE ATT&CK T1059.001.", core.SeverityHigh}, all(attackTool)},
	{Rule{"password_memory", "credential_store_copy", "Script Copies The Passwords Of Windows",
		"It saves the memory of the sign-in service or the store of local accounts, where passwords are. MITRE ATT&CK T1003.001, T1003.002.", core.SeverityHigh}, passwordMemory},
	{Rule{"shellcode", "shellcode_script", "Script Runs Machine Code In Memory",
		"It reserves memory, fills it with machine code and starts it. Nothing is written to the disk. MITRE ATT&CK T1055, T1620.", core.SeverityHigh}, shellcode},
	{Rule{"remote_shell", "reverse_shell", "Script Gives Its Shell To The Network",
		"It opens a connection and runs what comes back. MITRE ATT&CK T1059.001, T1095.", core.SeverityHigh}, remoteShell},
	{Rule{"backup_copies", "shadow_copy_delete", "Script Deletes The Backup Copies Of Windows",
		"Ransomware deletes the shadow copies before it encrypts. MITRE ATT&CK T1490.", core.SeverityHigh}, all(deletesCopies)},
	{Rule{"download_run_address", "download_cradle", "Script From A Bare Internet Address Was Run",
		"It downloads a script from an address without a name and runs it without saving it. MITRE ATT&CK T1059.001, T1105.", core.SeverityHigh}, downloadFromAddress},
	{Rule{"protection_off", "protection_disabled", "Script Switches Off Virus Protection",
		"It turns off a part of Microsoft Defender. MITRE ATT&CK T1562.001.", core.SeverityHigh}, all(protectionOff)},
	{Rule{"download_run", "download_cradle", "Script Downloaded And Run In Memory",
		"It downloads a script and runs it without saving it. Installers such as Chocolatey and Scoop do this too. Check the address. MITRE ATT&CK T1059.001, T1105.", core.SeverityMedium}, downloadRun},
	{Rule{"hidden_code", "hidden_code", "Script Unpacks Hidden Code And Runs It",
		"The code is packed or encoded, and it is run without being saved. Some management tools do this too. MITRE ATT&CK T1027, T1140.", core.SeverityMedium}, hiddenCode},
	{Rule{"protection_exclusion", "protection_disabled", "Script Makes An Exception In Virus Protection",
		"Microsoft Defender no longer looks there. Developers and some installers do this too. Check the place. MITRE ATT&CK T1562.001.", core.SeverityMedium}, all(exclusion)},
	{Rule{"service_ticket", "kerberoasting_script", "Script Asks For A Kerberos Service Ticket",
		"The password of a service account can be guessed from such a ticket. Administrators use this to test sign-in. MITRE ATT&CK T1558.003.", core.SeverityMedium}, all(serviceTicket)},
	{Rule{"key_recorder", "keylogger_script", "Script Reads Every Key And Saves It",
		"It asks Windows again and again which key is pressed, and writes it away. MITRE ATT&CK T1056.001.", core.SeverityMedium}, keyRecorder},
	{Rule{"wmi_start", "wmi_persistence", "Script Makes Windows Start A Command On An Event",
		"A WMI subscription starts the command again after every restart. Some management tools use it. MITRE ATT&CK T1546.003.", core.SeverityMedium}, wmiStart},
}

// ByID returns the rule with this name.
func ByID(id string) (Rule, bool) {
	for _, r := range rules {
		if r.ID == id {
			return r.Rule, true
		}
	}
	return Rule{}, false
}

// Check returns what was found, the most serious first. One action can match a
// strict rule and a wide one, so a finding of a kind is given once.
func Check(text string) []Finding {
	s := newScript(text)
	var found []Finding
	for _, rule := range rules {
		if slices.ContainsFunc(found, func(f Finding) bool { return f.Rule.AlertType == rule.AlertType }) {
			continue
		}
		if at := rule.match(s); at != nil {
			found = append(found, Finding{rule.Rule, s.excerpt(at)})
		}
	}
	slices.SortStableFunc(found, func(a, b Finding) int { return int(b.Rule.Severity) - int(a.Rule.Severity) })
	return found
}

// script holds the text in lower case, without the marks that attackers put
// into words, such as 'am'+'si' and am`si.
type script struct{ text string }

var (
	joined  = regexp.MustCompile(`'\s*\+\s*'|"\s*\+\s*"|'\s*\+\s*"|"\s*\+\s*'`)
	castTag = regexp.MustCompile(`\[(string|char\[\])\]`)
)

func newScript(text string) *script {
	text, _ = core.ScanText(text, core.LongText)
	text = strings.ToLower(text)
	text = strings.NewReplacer("`\r\n", " ", "`\n", " ", "`\"", "'", "`", "").Replace(text)
	text = joined.ReplaceAllString(text, "")
	return &script{castTag.ReplaceAllString(text, "")}
}

const quoted = `(?:"(?:[^"]|"")*"?|'(?:[^']|'')*'?)` // as PowerShell reads it, also without an end

const secretNames = `(?:passw\w*|\bpass\b|\bpw\b|pwd|passphrase|secret|token|key|credentials?)[\w.-]*["']?\]?\s*`

var secretTexts = []*regexp.Regexp{
	regexp.MustCompile(`(` + secretNames + `[=:]\s*)(?:@'[^\n]*\n(?s:.*?)(?:\n'@|$)|@"[^\n]*\n(?s:.*?)(?:\n"@|$))`), // over several lines
	regexp.MustCompile(`(\b(?:setpassword|changepassword)\s*\()[^)\n]*`),
	regexp.MustCompile(`(\bgetbytes\s*\(\s*)(?:"[^"\n]*:[^"\n]*"|'[^'\n]*:[^'\n]*')`), // name:password for a web request
	regexp.MustCompile(`(` + secretNames + `[=:,]?\s*)` + quoted + `(?:\s*\+\s*` + quoted + `)*`),
	regexp.MustCompile(`(\bconvertto-securestring\b(?:\s+-\w+(?:\s+\$\w+)?)*?\s+(?:-string\s+)?)(?:` + quoted + `|[^\s$|;'"-][^\s|;]*)`),
	regexp.MustCompile(`()` + quoted + `(?:\s*\|\s*convertto-securestring\b)`),
	regexp.MustCompile(`(\bnetworkcredential\b['"]?\]?(?:::new)?\s*\()[^)\n]*`),
}

func hideSecrets(text string) string {
	for _, re := range secretTexts {
		text = re.ReplaceAllString(text, "${1}"+core.RedactedValue)
	}
	return core.RedactCommandLine(text)
}

// around is how much text beside a find is searched for secrets.
const around = 8 << 10

// excerpt cuts out the place of a find. Secrets are hidden first, because a
// piece of a password does not show what it is.
func (s *script) excerpt(at []int) string {
	from, to := max(at[0]-around, 0), min(at[0]+around, len(s.text))
	text, place := hideSecrets(s.text[from:to]), len(hideSecrets(s.text[from:at[0]]))
	start := min(max(place-40, 0), len(text))
	end := min(max(place+at[1]-at[0], place+80)+40, start+maxExcerpt, len(text))
	return strings.Join(strings.Fields(strings.ToValidUTF8(text[start:end], "")), " ")
}

func (s *script) has(words ...string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(s.text, w) })
}

func all(re *regexp.Regexp) func(*script) []int {
	return func(s *script) []int { return re.FindStringIndex(s.text) }
}

// where gives the place of a word when the script also has one of each group.
func (s *script) where(word string, groups ...[]string) []int {
	at := strings.Index(s.text, word)
	if at < 0 {
		return nil
	}
	for _, words := range groups {
		if !s.has(words...) {
			return nil
		}
	}
	return []int{at, at + len(word)}
}

var patches = []string{"virtualprotect", "marshal]::copy", "marshal]::writebyte", "writeprocessmemory"}

func amsiOff(s *script) []int {
	for _, word := range []string{"amsiutils", "amsiinitfailed", "amsicontext", "amsisession", "*iutils"} {
		if at := s.where(word, []string{"setvalue", "nonpublic"}); at != nil {
			return at
		}
	}
	for _, word := range []string{"amsiscanbuffer", "amsiopensession", "amsiscanstring", "amsi.dll"} {
		if at := s.where(word, patches); at != nil {
			return at
		}
	}
	return nil
}

var blockLoggingOff = regexp.MustCompile(`\b(enablescriptblocklogging|enablemodulelogging|enabletranscripting)\b['"]?\]?\s*(-propertytype\s+\w+\s+)?(-value|,|=)?\s*['"]?\$?(0|false)\b|\benablescriptblocklogging['"]?\s+/t\s+\w+\s+/d\s+0\b`)

func loggingOff(s *script) []int {
	if at := s.where("cachedgrouppolicysettings", []string{"nonpublic"}); at != nil {
		return at
	}
	for _, word := range []string{"etweventwrite", "nttraceevent"} {
		if at := s.where(word, patches); at != nil {
			return at
		}
	}
	if at := s.where("etwprovider", []string{"setvalue"}, []string{"m_enabled"}); at != nil {
		return at
	}
	return blockLoggingOff.FindStringIndex(s.text)
}

// A name counts where a command or a new function stands, so that a list of
// such names in a scanner or a report does not.
var attackTool = regexp.MustCompile(`(^|[\n;|{(&=]\s*|\bfunction\s+(global:|script:)?)(invoke-(mimikatz|mimidogz|kerberoast|bloodhound|sharphound|powershelltcp|powershelludp|reflectivepeinjection|shellcode|shellcodemsil|tokenmanipulation|dcsync|dcshadow|smbexec|wmiexec|thehash|ninjacopy|credentialinjection|psinject|dllinjection|rubeus|seatbelt|safetykatz|sharpkatz|inveigh|inveighrelay|domainpasswordspray|petitpotam|printnightmare|nightmare|zerologon|privesccheck|allchecks|sharefinder|userhunter|eventhunter|psimage|powerdump|bypassuac|fodhelperbypass|eventvwrbypass)|get-(gpppassword|gppautologon|keystrokes|timedscreenshot|vaultcredential|asrephash|domainspnticket|lsasecret|passhashes|decryptedcpassword)|out-minidump|new-elevatedpersistenceoption|find-avsignature)\b|\b(sekurlsa::(logonpasswords|pth|minidump|wdigest|ekeys)|lsadump::(sam|dcsync|lsa|secrets|cache|trust)|kerberos::(golden|ptt))\b`)

func passwordMemory(s *script) []int {
	if at := s.where("minidumpwritedump", []string{"lsass"}); at != nil {
		return at
	}
	return lsassDump.FindStringIndex(s.text)
}

var lsassDump = regexp.MustCompile(`\bcomsvcs(\.dll)?\b.{0,80}(\bminidump\b|#\+?0*24\b)|\bprocdump\S*\s[^\n]{0,120}\blsass\b|\breg(\.exe)?['"]?\s+save\s+['"]?(hklm|hkey_local_machine)\\(sam|security|system)\b`)

func shellcode(s *script) []int {
	return s.where("virtualalloc",
		[]string{"createthread", "createremotethread", "queueuserapc", "getdelegateforfunctionpointer", "ntcreatethreadex"},
		[]string{"marshal]::copy", "writeprocessmemory", "rtlmovememory", "[byte[]]"})
}

func remoteShell(s *script) []int {
	return s.where("sockets.tcpclient", []string{"getstream()"},
		[]string{"iex ", "iex(", "invoke-expression", "scriptblock]::create", "redirectstandardinput"})
}

var deletesCopies = regexp.MustCompile(`\bwin32_shadowcopy\b[^\n]{0,300}(\.delete\(|\bremove-(wmiobject|ciminstance)\b)|\bremove-(wmiobject|ciminstance)\b[^\n;]{0,100}win32_shadowcopy|\bvssadmin(\.exe)?\s+delete\s+shadows\b|\bwmic(\.exe)?\s+shadowcopy\s+delete\b`)

const (
	runsText  = `(\biex\b|\binvoke-expression\b|\[(system\.management\.automation\.)?scriptblock\]::create\b|\.invokescript\b|\.newscriptblock\b)`
	downloads = `(\.downloadstring\b|\.downloaddata\b|\biwr\b|\birm\b|\binvoke-webrequest\b|\binvoke-restmethod\b|\bcurl(\.exe)?\s|\bwget(\.exe)?\s|\.getstringasync\()`
	unpacks   = `(\bfrombase64string\b|\bgzipstream\b|\bdeflatestream\b|-bxor\b)`
	loadsCode = `(\[(system\.)?reflection\.assembly\]::load\(|\[(system\.)?appdomain\]::currentdomain\.load\()`
)

var (
	// iex (download) and download | iex
	runDownload  = regexp.MustCompile(runsText + `[^\n;]{0,200}` + downloads + `|` + downloads + `[^\n;]{0,400}\|\s*` + runsText)
	runUnpacked  = regexp.MustCompile(runsText + `[^\n;]{0,300}` + unpacks + `|` + unpacks + `[^\n]{0,800}\|\s*` + runsText)
	loadUnpacked = regexp.MustCompile(loadsCode + `[^\n;]{0,300}(` + unpacks + `|` + downloads + `)`)
	setDownload  = regexp.MustCompile(`\$(\w{1,40})\s*=\s*[^\n;]{0,200}` + downloads)
	setUnpacked  = regexp.MustCompile(`\$(\w{1,40})\s*=\s*[^\n]{0,300}` + unpacks)
	runVariable  = regexp.MustCompile(`(` + runsText + `|` + loadsCode + `)[\s("'&{]{0,10}[^\n;]{0,120}|\$\w{1,40}(\.content)?\s*\|\s*` + runsText)
	passesOn     = regexp.MustCompile(`\$(\w{1,40})\s*=\s*([^\n;]{0,200})`)
	variable     = regexp.MustCompile(`\$\w{1,40}`)
	address      = regexp.MustCompile(`\bhttps?://([\d.]{7,15})\b`)
)

// runsSet follows a value through the variables of a script: $a = download,
// $b = decode($a), iex $b.
func (s *script) runsSet(set *regexp.Regexp) []int {
	from := map[string][]int{}
	for _, m := range set.FindAllStringSubmatchIndex(s.text, 64) {
		if name := "$" + s.text[m[2]:m[3]]; from[name] == nil {
			from[name] = m[:2]
		}
	}
	if len(from) == 0 {
		return nil
	}
	assigned := passesOn.FindAllStringSubmatch(s.text, 2000)
	for range 3 {
		for _, m := range assigned {
			for _, used := range variable.FindAllString(m[2], 8) {
				if at := from[used]; at != nil && from["$"+m[1]] == nil && len(from) < 256 {
					from["$"+m[1]] = at
				}
			}
		}
	}
	for _, m := range runVariable.FindAllString(s.text, 256) {
		for _, used := range variable.FindAllString(m, 4) {
			if at := from[used]; at != nil {
				return at
			}
		}
	}
	return nil
}

func downloadRun(s *script) []int {
	if at := runDownload.FindStringIndex(s.text); at != nil {
		return at
	}
	return s.runsSet(setDownload)
}

func downloadFromAddress(s *script) []int {
	at := address.FindAllStringSubmatchIndex(s.text, 32)
	if at == nil || downloadRun(s) == nil {
		return nil
	}
	for _, m := range at {
		ip, err := netip.ParseAddr(s.text[m[2]:m[3]])
		if err == nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return m[:2]
		}
	}
	return nil
}

func hiddenCode(s *script) []int {
	for _, re := range []*regexp.Regexp{runUnpacked, loadUnpacked} {
		if at := re.FindStringIndex(s.text); at != nil {
			return at
		}
	}
	return s.runsSet(setUnpacked)
}

var (
	protectionOff = regexp.MustCompile(`\bset-mppreference\b[^\n;|]*\s-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|blockatfirstseen|intrusionpreventionsystem|archivescanning|onaccessprotection)[\s:]+['"]?(\$true|true|1)\b|\b(stop-service|sc(\.exe)?\s+(stop|delete))\b[^\n;|]*\b(windefend|sense|wdnissvc)\b|\b(set|new)-itemproperty\b[^\n;|]*windows defender[^\n;|]*\bdisable(antispyware|antivirus|realtimemonitoring|behaviormonitoring)\b[^\n;|]*-value\s+['"]?1\b|\buninstall-windowsfeature\b[^\n;|]*windows-defender`)
	exclusion     = regexp.MustCompile(`\b(add|set)-mppreference\b[^;|{}]{0,400}?\s-exclusion(path|process|extension|ipaddress)\b`)
	serviceTicket = regexp.MustCompile(`\bkerberosrequestorsecuritytoken\b`)
)

func wmiStart(s *script) []int {
	return s.where("__filtertoconsumerbinding", []string{"commandlineeventconsumer", "activescripteventconsumer"}, []string{"set-wmiinstance", "swmi ", "new-ciminstance", ".put()", "createinstance()"})
}

func keyRecorder(s *script) []int {
	return s.where("getasynckeystate", []string{"while", "for(", "for (", "do{", "do {"},
		[]string{"out-file", "add-content", "appendalltext", "writealltext", "streamwriter", "set-content", "invoke-restmethod", "invoke-webrequest"})
}
