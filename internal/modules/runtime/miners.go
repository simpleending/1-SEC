package runtime

// Finds programs that use this computer to mine digital coins for somebody.

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	// Miners talk to their pool with the Stratum protocol, and its address is written like this.
	minerAddress = regexp.MustCompile(`(?i)\b(?:stratum[12]?(?:\+[a-z0-9]{2,8})?|(?:daemon|ethproxy|zstratum)\+(?:tcp|ssl|tls|https?))://[^\s"'<>]{4,200}`)
	// Addresses of large public pools. With a port this is how a miner names them.
	minerPool = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.){0,4}(?:supportxmr\.com|minexmr\.com|nanopool\.org|moneroocean\.stream|hashvault\.pro|nicehash\.com|herominers\.com|2miners\.com|f2pool\.com|unmineable\.com|c3pool\.(?:com|org)|ethermine\.org|flexpool\.io|hiveon\.net|antpool\.com|viabtc\.(?:com|io|top)|woolypooly\.com|xmrpool\.eu|monerohash\.com|p2pool\.io|minergate\.com|kryptex\.network|zergpool\.com|miningocean\.org):\d{2,5}\b`)
	// Settings that only miners have. One could be chance, so two are needed.
	minerSettings = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:^|\s)--(?:donate-level|nicehash|randomx-[a-z0-9-]+|cpu-max-threads-hint|cuda-bfactor|rig-id|dev-fee|ethstratum|ergodicity|no-huge-pages|huge-pages-jit|asm=\w+)\b`),
		regexp.MustCompile(`(?i)(?:^|\s)(?:-a|--?algo(?:rithm)?|--coin)[ =](?:rx/\w+|randomx|cn(?:-\w+)?/\w+|cryptonight\S*|argon2/chukwa\S*|kawpow|ethash|etchash|autolykos2?|octopus|equihash\S*|progpow\S*|kheavyhash|sha256d|scrypt|x1[1-7]\w?|ghostrider|monero|xmr|rvn|ravencoin|etc|ergo|kaspa)\b`),
		regexp.MustCompile(`(?:^|[\s=:])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?(?:[.+\s"']|$)`), // the account of somebody for Monero
		regexp.MustCompile(`(?i)(?:^|\s)(?:-o|-pool|--pool|--url|-P|--server|-epool)[ =](?:[a-z0-9-]+\.)+[a-z0-9]+:\d{2,5}\b`),
	}

	// These only show, search, fetch or store such a text.
	textPrograms = names(`grep egrep fgrep zgrep rg ag ack git gh glab sed awk gawk mawk jq yq cat less more head tail vi vim nvim nano emacs micro code cursor echo printf man
		tee diff curl wget dig nslookup host whois ping findstr notepad notepad++ select-string clamscan yara suricata snort apt apt-get dnf yum zypper pacman brew pip npm
		find locate logger journalctl iptables ip6tables nft ufw semgrep psql mysql sqlite3 1sec`)
	windowsPrograms = regexp.MustCompile(`(?i)^[a-z]:\\(windows|program files( \(x86\))?)\\`)
	shellCommand    = regexp.MustCompile(`(?i)^\S*?(?:sh|bash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)["']?\s+(?:-\w+\s+)*?(?:-[a-z]*c(?:ommand)?|/[ck])\s+(.+)$`)
	commandEnds     = regexp.MustCompile(`&&|\|\||[;|&\n]`)
)

// minerIn returns what gives a miner away in a command line.
func minerIn(line string) string {
	if at := minerAddress.FindString(line); at != "" {
		return at
	}
	if at := minerPool.FindString(line); at != "" {
		return at
	}
	var found []string
	for _, setting := range minerSettings {
		if at := strings.Trim(setting.FindString(line), " \t=:\"'"); at != "" {
			found = append(found, at)
		}
	}
	if len(found) < 2 {
		return ""
	}
	return found[0]
}

// onlyText is true for a system program that handles text. A copy of a miner
// with the name of such a program lies elsewhere, so its folder counts too.
func onlyText(name, file string) bool {
	return textPrograms[programName(name)] && (file == "" || packagedProgram.MatchString(file) || windowsPrograms.MatchString(file))
}

// mines looks at a program, and at each command when a shell got several.
func mines(name, file, line string) string {
	if onlyText(name, file) {
		return ""
	}
	inside := shellCommand.FindStringSubmatch(line)
	if inside == nil {
		return minerIn(line)
	}
	for _, part := range commandEnds.Split(inside[1], -1) {
		words := strings.Fields(strings.Trim(strings.TrimSpace(part), `"'`))
		for len(words) > 1 && (words[0] == "sudo" || words[0] == "exec" || words[0] == "nohup") {
			words = words[1:]
		}
		if len(words) == 0 {
			continue
		}
		file := ""
		if strings.ContainsAny(words[0], `/\`) {
			file = words[0]
		}
		if onlyText(words[0], file) {
			continue
		}
		if at := minerIn(part); at != "" {
			return at
		}
	}
	return ""
}

// checkMiner reports a miner once an hour for each pool, and returns true when
// the program is one.
func (w *Watcher) checkMiner(event *core.SecurityEvent, name, line string, shown func() string) bool {
	at := mines(name, getStringDetail(event, "executable_path"), line)
	if at == "" {
		return false
	}
	if w.firstIn("miner\x00" + getStringDetail(event, "host_id") + "\x00" + strings.ToLower(at)) {
		w.raiseAlert(event, core.SeverityHigh, "Program Mines Digital Coins",
			fmt.Sprintf("%s was started with the address or the settings of a coin miner: %s (parent: %s). Attackers use computers of others for this, and the way they came in is still open. MITRE ATT&CK T1496.001.",
				name, truncate(shown(), 200), getStringDetail(event, "parent_process")), "coin_miner")
	}
	return true
}
