package aiengine

import (
	"cmp"
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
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

const placeholderKinds = `USER|HOST|RESOURCE|INTERNAL_ADDRESS|PUBLIC_ADDRESS|DEVICE|ACCOUNT|NUMBER`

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

// builtinNames belong to every computer and tell nobody who somebody is, but
// they matter for the judgement.
var builtinNames = []string{"root", "admin", "administrator", "system", "nobody", "daemon", "guest", "localhost", "public", "default",
	"all users", "shared", "www-data", "nginx", "apache", "postgres", "mysql", "sshd", "unknown", "anonymous", "local service", "network service",
	"localsystem", "user", "users", "test", "none", "true", "false", "null", "nt authority", "builtin", "host", "server", "device",
	"administrators", "guests", "domain admins", "domain users", "domain controllers", "enterprise admins", "schema admins", "group policy creator owners",
	"remote desktop users", "remote management users", "backup operators", "account operators", "server operators", "print operators", "power users",
	"hyper-v administrators", "dnsadmins", "key admins", "enterprise key admins", "protected users", "everyone", "authenticated users",
	"wheel", "sudo", "adm", "docker", "system:masters", "system:anonymous", "system:unauthenticated", "system:authenticated", "cluster-admin"}

// plainWords are the words in the names of resources that say what kind of thing
// it is. A model needs them, and they are the same in every organisation.
var plainWords = strings.Fields(`arn aws azure gcp iam sts s3 ec2 rds kms role roles group groups policy policies account accounts bucket buckets
	secret secrets pod pods node nodes configmap configmaps service services serviceaccount serviceaccounts deployment deployments namespace namespaces
	cluster clusters clusterrole clusterrolebinding rolebinding clusterrolebindings rolebindings kube-system database databases db file files folder disk
	backup backups snapshot snapshots volume image images container containers key keys token tokens api app web internet internal external outside
	inside production staging development prod dev data email mail calendar name id http https tcp udp tls unnamed resource resources target agent
	shadow copy copies vm vms cloud local remote password passwords session sessions registry pipe ipc$ admin$ c$ print$`)

func (p *placeholders) know(kind, value string) {
	if p == nil {
		return
	}
	spelled := readable(value, len(value))
	value = strings.ToLower(spelled)
	if utf8.RuneCountInString(value) < 2 || slices.Contains(builtinNames, value) || kind != "USER" && slices.Contains(plainWords, value) {
		return
	}
	if at := strings.LastIndexByte(value, '\\'); at > 0 && slices.Contains(builtinNames, value[at+1:]) {
		return // the part before it is known as a name of its own
	}
	if strings.Trim(value, "0123456789.,%") == "" && len(value) < 5 || kind == "RESOURCE" && program.MatchString(value) {
		return // a count, or a program
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return // found as an address
	}
	if p.known[value] == "" {
		p.known[value], p.find = kind, nil
	}
	if !strings.EqualFold(spelled, value) { // small letters of İ do not find it again
		p.known[spelled], p.find = kind, nil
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
	cloudNames = regexp.MustCompile(`\barn:[a-z-]+:[^\s"',]+|\bS-1-5-21-[\d-]+`)
	urlHost    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://(?:[^\s/@"']*@)?(\[[0-9a-f:.]+\]|[^\s/:?#"'\[\]]+)`)
	emailName  = regexp.MustCompile(`[\w.+%-]+@[\w-]+(?:\.[\w-]+)*`)
	// name@1.2.3 is a software package.
	packageVersion = regexp.MustCompile(`^\d+(?:\.\d+)*(?:[-.][a-z]+\d*)?$`)
	homeUnix       = regexp.MustCompile(`(?i)/(?:home|users)/([^/\s"':;,]+)`)
	homeWindows    = regexp.MustCompile(`(?i)[\\/]+users[\\/]+([^\\/:*?"<>|]{1,64})[\\/]`)
	homeWinEnd     = regexp.MustCompile(`(?i)[\\/]+users[\\/]+([^\\/:*?"<>|\s]{1,64})`)
	domainUser     = regexp.MustCompile(`\b([A-Z][A-Z0-9-]{1,14}\\{1,2}[\w.$-]+)`)
	networkHost    = regexp.MustCompile(`(?:^|[^\w:\\%)\]])\\{2,4}(\w[\w.-]{0,253})`)
	userAfter      = regexp.MustCompile(`(?i)\b(?:user(?:name)?|account|login|owner|acct|uid|suser|duser)["']?\s*(?:[:=]\s*["']?|["'])([^\s"',;:=()\[\]]{2,64})`)
	userWord       = regexp.MustCompile(`(?i)\b(?:user|username) ([\w.@$-]{2,64})`)
	hardware       = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`)
	address4       = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	address6       = regexp.MustCompile(`(?i)(?:^|[^\w:.])([0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:\.\d{1,3}){0,3})`)
	program        = regexp.MustCompile(`^\S+\.(?:exe|dll|sys|com|scr|ps1|bat|cmd|sh|so)$`)
	domainName     = regexp.MustCompile(`(?i)\b(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}\b`)
	atlasTechnique = regexp.MustCompile(`^AML\.(?:T|TA|M|CS)\d{4}$`) // a public number, such as AML.T0081
	longNumber     = regexp.MustCompile(`\b\d{9,}\b`)
	registryRoot   = regexp.MustCompile(`^(?:HKLM|HKCU|HKCR|HKU|HKEY[A-Z_]*|SOFTWARE|SYSTEM|SAM|SECURITY|BUILTIN|NT|CONTROL|MICROSOFT|WINDOWS)\\`)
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
	b64 enc locked encrypted pth pt pkl onnx gguf safetensors jsonl service socket timer target mount plist pid lock elf out pub history local`)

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
	text = replace(emailName, text, func(s string) string {
		if _, version, _ := strings.Cut(s, "@"); packageVersion.MatchString(version) && !isAddress(version) {
			return s
		}
		return p.name("USER", s)
	})
	for _, home := range []*regexp.Regexp{homeUnix, homeWindows, homeWinEnd} {
		text = replace(home, text, as("USER"))
	}
	text = replace(networkHost, text, func(s string) string {
		if isFileName(s) && strings.Contains(s, ".") || strings.EqualFold(s, "registry") {
			return s
		}
		return host(s)
	})
	text = p.hideKnown(text)
	text = replace(domainUser, text, func(s string) string {
		if registryRoot.MatchString(s) {
			return s
		}
		return p.name("USER", p.restore(s)) // a known name in it is replaced already, but not the rest
	})
	text = replace(userAfter, text, as("USER"))
	text = replace(userWord, text, func(s string) string {
		if slices.Contains(afterUser, strings.ToLower(strings.TrimRight(s, ".-"))) {
			return s
		}
		return p.name("USER", s)
	})
	text = replace(hardware, text, as("DEVICE"))
	text = replace(address6, text, p.address)
	text = replace(address4, text, p.address)
	text = replace(domainName, text, func(s string) string {
		if isFileName(s) || atlasTechnique.MatchString(s) {
			return s
		}
		return p.name("HOST", p.restore(s))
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
		// The longest name that ends here, at the end of a word.
		p.find = regexp.MustCompile(`(?i)(` + strings.Join(names, "|") + `)(?:[^\pL\pN_]|$)`)
	}
	inWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }
	var out strings.Builder
	last := 0
	for from := 0; ; {
		at := p.find.FindStringSubmatchIndex(text[from:])
		if at == nil {
			break
		}
		start, end := from+at[2], from+at[3]
		if before, _ := utf8.DecodeLastRuneInString(text[:start]); inWord(before) {
			_, size := utf8.DecodeRuneInString(text[start:])
			from = start + size
			continue
		}
		out.WriteString(text[last:start])
		kind := p.known[strings.ToLower(text[start:end])]
		if kind == "" {
			kind = p.known[text[start:end]]
		}
		out.WriteString(p.name(cmp.Or(kind, "USER"), text[start:end]))
		last, from = end, end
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
