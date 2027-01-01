package collect

import (
	"regexp"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// Places that people without rights can write to. A program from there is not
// wrong, but it is not an installed program either.
var (
	openFolder      = regexp.MustCompile(`(?i)\\(temp|tmp|downloads|perflogs|\$recycle\.bin)\\|^[a-z]:\\users\\public\\|^[a-z]:\\programdata\\[^\\]+$|^[a-z]:\\windows\\(tasks|tracing|debug)\\`)
	scriptProgram   = regexp.MustCompile(`(?i)^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|python[\d.]*|node)\.exe$`)
	installedFolder = regexp.MustCompile(`(?i)^[a-z]:\\(windows|program files( \(x86\))?)\\`)
	executable      = regexp.MustCompile(`(?i)\.(exe|dll|sys|scr|com|ps1|bat|cmd|vbs|js|hta)$`)
)

// toolPipes are names that attack tools use unless somebody changes them.
// Sources: the public code of the tools and the pipe events of Sysmon.
var toolPipes = regexp.MustCompile(`(?i)^\\(msagent_[0-9a-f]{2,}|msse-\d+-server|postex_(ssh_)?[0-9a-f]{4,}|status_[0-9a-f]{2,}$|paexec|remcom_(communicaton|stdin|stdout|stderr)|csexec|psexesvc|isapi_(http|dg)|sdlrpc|ahexec|winsession|lsassw|wce_|cachedump|gsecdump|pwdump|mimikatz)`)

// registryPlaces start a program or switch a protection off. want says which
// values count; the empty one means every value.
var registryPlaces = []struct {
	path *regexp.Regexp
	want *regexp.Regexp
	lead string
}{
	{regexp.MustCompile(`(?i)\\image file execution options\\[^\\]+\\debugger$`), nil, "another program starts in place of this one"},
	{regexp.MustCompile(`(?i)\\silentprocessexit\\[^\\]+\\monitorprocess$`), nil, "a program starts when this one ends"},
	{regexp.MustCompile(`(?i)\\winlogon\\shell$`), notValue(`explorer\.exe`), "a program starts at every sign-in"},
	{regexp.MustCompile(`(?i)\\winlogon\\userinit$`), notValue(`([a-z]:\\windows\\system32\\)?userinit\.exe,?`), "a program starts at every sign-in"},
	{regexp.MustCompile(`(?i)\\windows\\appinit_dlls$`), notValue(``), "a library loads into every program with a window"},
	{regexp.MustCompile(`(?i)\\session manager\\appcertdlls\\`), nil, "a library loads into every started program"},
	{regexp.MustCompile(`(?i)\\control\\lsa\\(osconfig\\)?(security|authentication|notification) packages$`), nil, "a library loads into the sign-in service"},
	{regexp.MustCompile(`(?i)\\services\\[^\\]+\\(parameters\\)?servicedll$`), nil, "the library of a service"},
	{regexp.MustCompile(`(?i)_classes\\(ms-settings|mscfile|exefile)\\shell\\(open|runas)\\command\\`), nil, "a command starts with administrator rights without asking"},
	{regexp.MustCompile(`(?i)\\environment\\userinitmprlogonscript$`), nil, "a script starts at every sign-in"},
	{regexp.MustCompile(`(?i)\\(cor|coreclr)_profiler(_path(_(32|64))?)?$`), nil, "a library loads into every .NET program"},
	{regexp.MustCompile(`(?i)\\wdigest\\uselogoncredential$`), number1, "Windows keeps passwords readable in memory"},
	{regexp.MustCompile(`(?i)\\control\\lsa\\runasppl$`), number0, "the sign-in service loses its protection"},
	{regexp.MustCompile(`(?i)\\policies\\system\\enablelua$`), number0, "Windows no longer asks before giving administrator rights"},
	{regexp.MustCompile(`(?i)\\windows defender\\.*\\?disable(antispyware|antivirus|realtimemonitoring|behaviormonitoring|ioavprotection|onaccessprotection|scriptscanning)$`), number1, "a part of virus protection is switched off"},
	{regexp.MustCompile(`(?i)\\(scriptblocklogging\\enablescriptblocklogging|modulelogging\\enablemodulelogging)$`), number0, "Windows no longer records PowerShell scripts"},
}

var (
	number0 = regexp.MustCompile(`(?i)^(dword \(0x0+\)|0x0+|0)$`)
	number1 = regexp.MustCompile(`(?i)^(dword \(0x0*1\)|0x0*1|1)$`)
)

// notValue marks the ordinary value of a place, which is quiet.
func notValue(ordinary string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)^not:(` + ordinary + `)$`)
}

// registryLead says what a changed value of the registry does, or "".
func registryLead(path, value string) string {
	value = strings.Trim(strings.TrimSpace(value), `"`)
	for _, place := range registryPlaces {
		if !place.path.MatchString(path) {
			continue
		}
		if place.want != nil {
			ordinary := strings.HasPrefix(place.want.String(), `(?i)^not:`)
			if ordinary == place.want.MatchString(map[bool]string{true: "not:"}[ordinary]+value) {
				return ""
			}
		}
		return place.lead
	}
	return ""
}

// sysmonLead finds what is worth a look in the record types that Sysmon writes
// beside the main ones. Most of these records are ordinary, so each needs a
// second sign. It returns the event type, or "".
func sysmonLead(id string, d record) (kind string, fields []string) {
	image := d.text("Image")
	lead := func(text string, more ...string) (string, []string) { return "sysmon_lead", append(more, "lead", text) }
	outside := image != "" && !installedFolder.MatchString(image) && !strings.EqualFold(image, "System")
	switch id {
	case "2":
		if target := d.text("TargetFilename"); outside && openFolder.MatchString(image) && executable.MatchString(target) {
			return lead("the date of a program file was changed", "path", target)
		}
	case "4":
		if strings.EqualFold(d.text("State"), "Stopped") {
			return "protection_change", []string{"change", "Sysmon was stopped", "product", "Sysmon"}
		}
	case "7":
		loaded := d.text("ImageLoaded")
		if installedFolder.MatchString(image) && openFolder.MatchString(loaded) && !strings.EqualFold(d.text("Signed"), "true") {
			return lead("an installed program loaded an unsigned library from an open folder", "path", loaded, "signature", d.text("SignatureStatus"))
		}
	case "9":
		if scriptProgram.MatchString(baseName(image)) || openFolder.MatchString(image) {
			return lead("the disk was read directly, past the rights on files", "path", d.text("Device"))
		}
	case "13", "14":
		path, value := d.text("TargetObject"), d.text("Details")
		if id == "14" {
			path, value = d.text("NewName"), ""
		}
		if what := registryLead(path, value); what != "" {
			return "registry_change", []string{"path", path, "value", core.RedactCommandLine(value), "lead", what}
		}
	case "15":
		// Browsers write Zone.Identifier to every download. A program inside
		// such a stream is hidden from the folder.
		name := d.text("TargetFilename")
		if at := strings.LastIndexByte(name, ':'); at > 2 && executable.MatchString(name[at+1:]) {
			return lead("a program is hidden in a stream of a file", "path", name)
		}
	case "16":
		return "protection_change", []string{"change", "the settings of Sysmon were changed", "product", "Sysmon", "value", d.text("Configuration")}
	case "17", "18":
		if pipe := d.text("PipeName"); toolPipes.MatchString(pipe) {
			return lead("the name of this pipe belongs to an attack or remote control tool", "pipe", pipe)
		}
	case "27", "28":
		target := d.text("TargetFilename")
		return "external_finding", []string{"rule", "Sysmon blocked a file", "vendor_level", "blocked", "path", target}
	case "29":
		if target := d.text("TargetFilename"); target != "" {
			return "file_created", []string{"path", target}
		}
	}
	return "", nil
}
