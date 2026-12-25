package ransomware

import (
	"cmp"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// The places where browsers and systems keep saved passwords and sign-ins. A
// program that is not their owner and opens them is how password thieves work.
var passwordStores = []struct {
	kind, name string
	path       *regexp.Regexp // on a path with forward slashes, in lower case
}{
	{"browser", "the saved passwords of a browser", regexp.MustCompile(`/login data( for account)?$|/(logins\.json|key[34]\.db|signons\.sqlite)$|/((chrome( (beta|dev|sxs))?|edge( (beta|dev|sxs))?|brave-browser[\w-]*|chromium|vivaldi|yandexbrowser)/user data|google-chrome[\w-]*|google/chrome( (beta|canary|dev))?|chromium|brave-browser[\w-]*|microsoft[ -]edge[\w-]*|vivaldi|com\.operasoftware\.[^/]+|opera software/[^/]+)(/[^/]+){0,3}/(web data|local state|cookies)$|/cookies\.(sqlite|binarycookies)$`)},
	{"keychain", "the macOS keychain", regexp.MustCompile(`/keychains/[^/]+\.keychain(-db)?$|/(login|system)\.keychain(-db)?$`)},
	{"keyring", "the password safe of the desktop", regexp.MustCompile(`/\.local/share/(keyrings|kwalletd)/|/\.gnome2/keyrings/|\.(keyring|kwl)$`)},
	{"vault", "the Windows credential store", regexp.MustCompile(`/(appdata/(local|roaming)|programdata)/microsoft/(credentials|vault)/`)},
	{"wallet", "a crypto wallet", regexp.MustCompile(`/(exodus/exodus\.wallet|electrum/wallets|wallet\.dat$)`)},
}

// storeWords are the names that sensors give such a place instead of its path.
var storeWords = map[string]string{
	"browser_passwords": "browser", "browser_password": "browser", "browser_credentials": "browser", "saved_passwords": "browser", "browser_cookies": "browser", "login_data": "browser",
	"keychain": "keychain", "macos_keychain": "keychain", "login_keychain": "keychain",
	"keyring": "keyring", "gnome_keyring": "keyring", "kwallet": "keyring",
	"credential_manager": "vault", "windows_vault": "vault", "credential_vault": "vault",
	"crypto_wallet": "wallet", "wallet": "wallet",
}

func storeOf(event *core.SecurityEvent) (kind, name string) {
	for _, key := range []string{"path", "file_path", "file", "target", "store", "object_name"} {
		value := strings.ToLower(strings.ReplaceAll(truncateShell(getStringDetail(event, key)), `\`, "/"))
		if value == "" {
			continue
		}
		if kind := storeWords[strings.NewReplacer(" ", "_", "-", "_").Replace(value)]; kind != "" {
			for _, s := range passwordStores {
				if s.kind == kind {
					return kind, s.name
				}
			}
		}
		for _, s := range passwordStores {
			if s.path.MatchString(value) {
				return s.kind, s.name
			}
		}
	}
	return "", ""
}

var (
	browserNames = regexp.MustCompile(`^(google[ -]?chrome( beta| canary| dev)?|chrome(\.exe)?|chromium(-browser)?|msedge(\.exe)?|microsoft[ -]edge|firefox(-bin|-esr|\.exe)?|safari|brave([ -]browser)?(\.exe)?|opera(\.exe)?|vivaldi(-bin|\.exe)?|arc)( helper.*)?$`)
	// Where a browser is installed. Chrome and others also install per user.
	browserPlaces = regexp.MustCompile(`^([a-z]:/program files( \(x86\))?/|[a-z]:/users/[^/]+/appdata/local/(google/chrome( (beta|dev|sxs))?/application|microsoft/edge/application|bravesoftware/brave-browser/application|vivaldi/application|programs/opera|mozilla firefox)/|/applications/[^/]+\.app/|/users/[^/]+/applications/[^/]+\.app/|/system/|/usr/|/opt/|/snap/)`)
	// Parts of the system that guard or index these files all day.
	systemKeepers = regexp.MustCompile(`^(securityd|secd|trustd|accountsd|securityagent|loginwindow|backupd|mds|mds_stores|mdworker(_shared)?|gnome-keyring-daemon|kwalletd[56]?|lsass\.exe|searchindexer\.exe|searchprotocolhost\.exe)$`)
	systemPlaces  = regexp.MustCompile(`^(/system/|/usr/(libexec|sbin|lib|bin)/|/sbin/|[a-z]:/windows/system32/)`)
	adminPlaces   = regexp.MustCompile(`^([a-z]:/program files( \(x86\))?/|/applications/|/system/|/usr/(libexec|sbin|lib|bin)/|/s?bin/|/opt/)`)
	// A program that runs what it is given says nothing about itself by its folder.
	runsAnything = regexp.MustCompile(`^(python[\d.]*|pythonw|powershell|pwsh|cmd|node|ruby|perl|php|java|javaw|bash|sh|zsh|osascript|curl|wget|cp|cat|ditto|zip|tar|wscript|cscript|mshta|rundll32|regsvr32|security|sqlite3?|base64|dd|openssl|xxd|od|hexdump|strings|head|tail|less|more|grep|find|awk|sed|tee|mv|ln|split|rsync|scp|sftp|nc|ncat|socat|gzip|bzip2|xz|zstd|7z|7za|rar)(\.exe)?$`)
)

// readerPath is the program file of the one that reads, or "".
func readerPath(event *core.SecurityEvent) string {
	for _, key := range []string{"executable_path", "process_path", "executed_path", "image_path"} {
		if p := getStringDetail(event, key); p != "" {
			return strings.ToLower(strings.ReplaceAll(truncateShell(p), `\`, "/"))
		}
	}
	return ""
}

type reader int

const (
	owner     reader = iota // the browser or the system itself
	installed               // a program from a folder that only an administrator writes to
	stranger
)

func whoReads(event *core.SecurityEvent, kind string) reader {
	path := readerPath(event)
	name := strings.ToLower(getStringDetail(event, "process_name"))
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	if name == "" {
		name = path[strings.LastIndexByte(path, '/')+1:]
	}
	if strings.Contains(path, "..") || name == "" {
		return stranger
	}
	file := path[strings.LastIndexByte(path, '/')+1:]
	// A sensor that names no program file leaves only the name to go by.
	// Then, and in a folder that the user may write to, it is told once an hour.
	if browserNames.MatchString(name) && kind != "wallet" {
		if path != "" && adminPlaces.MatchString(path) && browserNames.MatchString(file) {
			return owner
		}
		if path == "" || browserPlaces.MatchString(path) && browserNames.MatchString(file) {
			return installed
		}
	}
	if systemKeepers.MatchString(name) {
		if systemPlaces.MatchString(path) && file == name {
			return owner
		}
		if path == "" {
			return installed
		}
	}
	if windowsAntivirus(path) && file == name {
		return owner
	}
	if path != "" && adminPlaces.MatchString(path) && !runsAnything.MatchString(file) && !runsAnything.MatchString(name) {
		return installed
	}
	return stranger
}

const (
	manyStores       = 2 // kinds of password places read by one program
	storeMemory      = 30 * time.Minute
	maxRememberTaken = 4096
)

type takenStores struct {
	since time.Time
	kinds []string
}

// robbery is a strange program that read saved passwords on a computer.
type robbery struct {
	at time.Time
	by string
}

func hostKey(event *core.SecurityEvent) string {
	return cmp.Or(getStringDetail(event, "hostname"), getStringDetail(event, "host_id"), event.SourceIP)
}

// checkPasswordStore judges who opens a place that holds saved passwords. It is
// true when the report was about such a place.
func (i *Interceptor) checkPasswordStore(event *core.SecurityEvent) bool {
	kind, name := storeOf(event)
	if kind == "" {
		return false
	}
	process := cmp.Or(getStringDetail(event, "process_name"), readerPath(event), "a program the record does not name")
	host := hostKey(event)
	switch whoReads(event, kind) {
	case owner:
		return true
	case installed:
		if i.told.Add("store "+host+" "+process+" "+kind, "x") {
			seen := *event
			seen.ObservationOnly = true
			i.raiseAlert(&seen, core.SeverityLow,
				"Installed Program Opened Saved Passwords",
				fmt.Sprintf("%s opened %s. Backup, security and password programs do this. Check that you installed it. MITRE ATT&CK T1555.", process, name),
				"password_store_read")
		}
		return true
	}
	key := host + "\x00" + process
	i.storeMu.Lock()
	taken, ok := i.taken.Get(key)
	if !ok || time.Since(taken.since) > storeMemory {
		taken = &takenStores{since: time.Now()}
		i.taken.Add(key, taken)
	}
	if !slices.Contains(taken.kinds, kind) && len(taken.kinds) < len(passwordStores) {
		taken.kinds = append(taken.kinds, kind)
	}
	kinds := len(taken.kinds)
	// Other programs keep their own entries in a keychain, so that alone is no theft.
	if host != "" && (kinds >= manyStores || kind != "keychain" && kind != "keyring") {
		i.robbed.Add(host, robbery{time.Now(), process})
	}
	i.storeMu.Unlock()

	severity := core.SeverityHigh
	if kind == "keychain" || kind == "keyring" {
		severity = core.SeverityMedium // other programs keep their own entries there
	}
	if kinds >= manyStores {
		severity = core.SeverityCritical
	}
	if i.told.Add("stores "+key+" "+severity.String(), kind) {
		more := ""
		if kinds >= manyStores {
			more = fmt.Sprintf(" It is the %d. kind of password place that this program opened within half an hour.", kinds)
		}
		i.raiseAlert(event, severity,
			"Program Reads Saved Passwords",
			fmt.Sprintf("%s opened %s.%s Only the browser or the system itself needs this file. Take the computer off the network and change the passwords saved on it. MITRE ATT&CK T1555.003.", process, name, more),
			"password_store_read")
	}
	return true
}

// checkStolenUpload reports data that leaves a computer shortly after a strange
// program read saved passwords on it.
func (i *Interceptor) checkStolenUpload(event *core.SecurityEvent, destination string) {
	host := hostKey(event)
	if host == "" || destination == "" {
		return
	}
	if u, err := url.Parse(destination); err == nil && u.Hostname() != "" {
		destination = u.Hostname()
	}
	if addr, err := netip.ParseAddr(destination); err == nil {
		if addr = addr.Unmap(); addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
			return
		}
	}
	sender := strings.ToLower(getStringDetail(event, "process_name"))
	sender = sender[strings.LastIndexAny(sender, `/\`)+1:]
	path := readerPath(event)
	i.storeMu.Lock()
	theft, ok := i.robbed.Get(host)
	// People go on using their browser. Its traffic says nothing about the thief.
	if ok && browserNames.MatchString(sender) && browserPlaces.MatchString(path) && !strings.Contains(path, "..") {
		i.storeMu.Unlock()
		return
	}
	i.robbed.Remove(host)
	i.storeMu.Unlock()
	if !ok || time.Since(theft.at) > storeMemory {
		return
	}
	severity, by := core.SeverityCritical, ""
	if sender != "" {
		by = " by " + sender
		if !strings.EqualFold(sender, theft.by[strings.LastIndexAny(theft.by, `/\`)+1:]) && !runsAnything.MatchString(sender) {
			severity = core.SeverityHigh // another program, which may have its own reasons
		}
	}
	i.raiseAlert(event, severity,
		"Data Sent Out After Saved Passwords Were Read",
		fmt.Sprintf("%s sent %d bytes to %s%s %s after a strange program read saved passwords on it. Treat every password saved there as stolen. MITRE ATT&CK T1041, T1555.",
			host, egressBytes(event.Details["bytes"]), destination, by, time.Since(theft.at).Round(time.Second)),
		"stolen_passwords_sent")
}

// windowsAntivirus is the built-in virus scanner at its real place, which only
// the system can write to.
var windowsAntivirusPath = regexp.MustCompile(`^c:/(programdata/microsoft/windows defender/platform/[\w.-]+/|program files/windows defender/)msmpeng\.exe$`)

func windowsAntivirus(path string) bool {
	return !strings.Contains(path, "..") && windowsAntivirusPath.MatchString(path)
}

var limitedWords = map[string]bool{"query_limited_information": true, "process_query_limited_information": true, "query_limited": true, "query_information": true, "process_query_information": true}

// onlyLooks is true when every reported right is one that cannot read memory.
func onlyLooks(event *core.SecurityEvent) bool {
	reported := false
	for _, key := range []string{"action", "granted_access", "access", "access_mask", "access_rights"} {
		value := strings.ToLower(strings.TrimSpace(getStringDetail(event, key)))
		switch {
		case value == "":
			continue
		case limitedWords[value]:
		case strings.HasPrefix(value, "0x"):
			// Query, query limited and wait; nothing that reads or changes.
			mask, err := strconv.ParseUint(value[2:], 16, 32)
			if err != nil || mask == 0 || mask&^uint64(0x1000|0x400|0x100000) != 0 {
				return false
			}
		default:
			return false
		}
		reported = true
	}
	trace := strings.ToLower(getStringDetail(event, "call_trace"))
	return reported && !strings.Contains(trace, "unknown") && !strings.Contains(trace, "dbgcore") && !strings.Contains(trace, "dbghelp")
}

// antivirusLooked reports the built-in scanner that only asked about the
// sign-in process. It is true when nothing louder is needed.
func (i *Interceptor) antivirusLooked(event *core.SecurityEvent, technique string) bool {
	path := readerPath(event)
	if path == "" {
		path = strings.ToLower(strings.ReplaceAll(getStringDetail(event, "path"), `\`, "/"))
	}
	name := strings.ToLower(getStringDetail(event, "process_name"))
	if !windowsAntivirus(path) || name != "" && name != "msmpeng.exe" || strings.Contains(technique, "dump") || !onlyLooks(event) {
		return false
	}
	if i.told.Add("defender "+hostKey(event), "x") {
		seen := *event
		seen.ObservationOnly = true
		i.raiseAlert(&seen, core.SeverityLow,
			"Windows Antivirus Looked At The Sign-in Service",
			"The built-in antivirus asked about lsass.exe with a right that cannot read passwords. It does this during scans. This is reported once an hour.",
			"lsass_query")
	}
	return true
}
