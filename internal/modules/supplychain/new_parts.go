package supplychain

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	partMemory = 7 * 24 * time.Hour // how long a part that just arrived is watched
	manyParts  = 20                 // new parts remembered from one release
)

var (
	// sendsOut is an install step that gives something away. Fetching a file is
	// not enough: many honest packages download their program.
	sendsOut = regexp.MustCompile(`(?i)\b(sends?|sending|posts?|posting|uploads?|uploading|transmits?|exfiltrat\w*|beacons?|phon(es|ing)\s+home)\b[^\n]{0,120}?\b(to|outside|remote|external|home|server|host)\b|\bcurl\b[^\n|;&]{0,160}\s(-d|-F|-T|--data(-\w+)?|--form|--upload-file|-X\s*(POST|PUT))\b|\bwget\b[^\n|;&]{0,160}--post-(data|file)\b|\bmethod\s*:\s*['"](POST|PUT)['"]|\brequests\.(post|put)\s*\(`)
	fetches  = regexp.MustCompile(`(?i)\b(downloads?|downloading|fetch(es|ing)?|curl|wget|Invoke-WebRequest|iwr|urlretrieve|urlopen)\b|https?://|\brequests\.get\s*\(`)

	// Lines that a change adds to the list of what a package needs.
	needsJSON   = regexp.MustCompile(`(?m)^([+-])\s*"(@?[A-Za-z0-9][\w.-]*(?:/[\w.-]+)?)"\s*:\s*"(?:[~^]|[<>]=?|=|npm:|git\+|https?:|file:|github:)?\s*v?(?:\d|\*|latest\b)`)
	needsPython = regexp.MustCompile(`(?m)^([+-])\s*(?:Requires-Dist:\s*)?["']?([A-Za-z0-9][\w.-]+)\s*(?:\[[\w,-]*\])?\s*\(?(?:==|>=|~=)\s*\d`)
	// Keys of a manifest that look like a part but are none.
	notAPart = map[string]bool{"version": true, "node": true, "npm": true, "yarn": true, "pnpm": true, "vscode": true, "engines": true, "python": true}

	// Python runs these files by itself each time it starts. A file deeper in
	// a folder is not run, and so model weights named .pth do not count.
	hookFile    = regexp.MustCompile(`(?im)(?:^|["'\s,(\[]|site-packages[/\\]|purelib[/\\]|\+\+\+ b/)([\w.-]+\.pth|(?:site|user)customize\.py)\b`)
	hookRuns    = regexp.MustCompile(`(?i)\bimport\s+[\w ,]{0,80}?\b(subprocess|base64)\b|\b(subprocess|base64)\.\w+|\bb64decode\b|\bos\.(system|popen)\b|\bPopen\b|\bruns?\b[^\n]{0,40}\b(every|each)\b[^\n]{0,20}\b(python|interpreter)\b`)
	changedFile = regexp.MustCompile(`(?m)^\+\+\+ .{0,300}`)
	readsModel  = regexp.MustCompile(`(?i)\btorch\.(load|save)\b|\bstate_dict\b|\bload_weights\b`)
)

type newPart struct {
	of string // the package whose release brought it
	at time.Time
}

func partKey(registry, name string) string {
	return ecosystem(registry) + " " + pypiNameSeparators.ReplaceAllString(strings.ToLower(name), "-")
}

func installText(event *core.SecurityEvent) string {
	var out []string
	for _, key := range []string{"preinstall_script", "install_script", "postinstall_script"} {
		if text := getStringDetail(event, key); text != "" {
			out = append(out, text)
		}
	}
	manifest, _ := core.ScanText(getStringDetail(event, "package_json"), core.LongText)
	for line := range strings.Lines(manifest) {
		if addsInstallStep.MatchString(line) {
			out = append(out, truncate(line, 2000))
		}
	}
	text, _ := core.ScanText(strings.Join(out, "\n"), core.LongText)
	return text
}

// addedParts gives the names that a change newly lists as needed.
func addedParts(event *core.SecurityEvent) (names []string) {
	diff, _ := core.ScanText(getStringDetail(event, "diff"), core.LongText)
	found := append(needsJSON.FindAllStringSubmatch(diff, 200), needsPython.FindAllStringSubmatch(diff, 200)...)
	gone := map[string]bool{}
	for _, line := range found {
		if line[1] == "-" {
			gone[strings.ToLower(line[2])] = true
		}
	}
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name != "" && len(name) <= 214 && !gone[strings.ToLower(name)] && !notAPart[strings.ToLower(name)] &&
			!slices.Contains(names, name) && len(names) < manyParts {
			names = append(names, name)
		}
	}
	for _, line := range found {
		if line[1] == "+" {
			add(line[2])
		}
	}
	for _, key := range []string{"new_dependencies", "added_dependencies"} {
		list, _ := core.ScanText(core.DetailList(event, key, ","), core.ShortText)
		for _, item := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == '\n' }) {
			name := strings.TrimSpace(item)
			if at := strings.LastIndexByte(name, '@'); at > 0 {
				name = name[:at]
			}
			add(name)
		}
	}
	return names
}

// checkNewParts follows a release without proof of origin to the part that it
// brings along, and the install step of that part.
func (s *Sentinel) checkNewParts(event *core.SecurityEvent, name, version, registry string) {
	install := installText(event)
	if part, ok := s.parts.Get(partKey(registry, name)); ok && time.Since(part.at) < partMemory &&
		(fetches.MatchString(install) || sendsOut.MatchString(install) || startsIt.MatchString(install)) &&
		s.seen.Add("part "+partKey(registry, name), "x") {
		s.raiseAlert(event, core.SeverityHigh, "New Part Of A Suspect Release Runs At Installation",
			fmt.Sprintf("%s@%s arrived as a new part of %s, a release that does not show where it was built, and it fetches or starts something while it is installed. Stolen publishing keys are used this way. Remove it, go back to the earlier version of %s and replace the keys of this computer. MITRE ATT&CK T1195.002.", name, version, part.of, part.of),
			"release_new_part")
	}
	if !lostProof.MatchString(getStringDetail(event, "provenance")) {
		return
	}
	added := addedParts(event)
	if len(added) == 0 {
		return
	}
	for _, part := range added {
		s.parts.Add(partKey(registry, part), newPart{of: truncate(name, 214), at: time.Now()})
	}
	s.raiseAlert(event, core.SeverityMedium, "Release Without Proof Of Origin Brings A New Part",
		fmt.Sprintf("Unlike earlier releases, %s@%s does not show where it was built, and it now needs %s, which it did not need before. Stay on the earlier version until the project explains it. MITRE ATT&CK T1195.002.", name, version, truncate(strings.Join(added, ", "), 200)),
		"release_new_part")
}

// checkSendingRelease reports a public package with a very high first number
// whose install step gives something away, whatever it is called.
func (s *Sentinel) checkSendingRelease(event *core.SecurityEvent, name, version, registry string) bool {
	install := installText(event)
	if !farAhead(version) || !publicRegistry.MatchString(registry) || ownScope.MatchString(getStringDetail(event, "scope")) ||
		!sendsOut.MatchString(install) && !dropSite.MatchString(install) {
		return false
	}
	s.raiseAlert(event, core.SeverityHigh, "High Version From Outside Sends Data At Installation",
		fmt.Sprintf("Package %q came from %s in version %s and sends data away while it is installed. Attackers publish the name of a private package with a high number so that it wins over yours. Remove it, replace the keys of this computer and check which package of this name you meant. MITRE ATT&CK T1195.001.", name, registry, version),
		"dependency_confusion")
	return true
}

// checkStartupHook reports a release that puts code into a file which Python
// runs at every start.
func (s *Sentinel) checkStartupHook(event *core.SecurityEvent, name string) {
	var names []string
	for _, key := range []string{"artifact_name", "files", "file_list", "new_files", "added_files"} {
		names = append(names, core.DetailList(event, key, "\n"))
	}
	code := []string{addedLines(getStringDetail(event, "diff"))}
	for _, key := range []string{"artifact_preview", "artifact_content", "code_snippet"} {
		code = append(code, getStringDetail(event, key))
	}
	listed, _ := core.ScanText(strings.Join(names, "\n"), core.LongText)
	text, _ := core.ScanText(strings.Join(code, "\n"), core.LongText)
	var hook string
	found := hookFile.FindStringSubmatch(listed)
	if found == nil {
		// Only the header of a change says that a text is about this file.
		diff, _ := core.ScanText(getStringDetail(event, "diff"), core.LongText)
		for _, header := range changedFile.FindAllString(diff, 200) {
			if found = hookFile.FindStringSubmatch(header); found != nil {
				break
			}
		}
	}
	if found != nil {
		hook = found[1]
	}
	switch {
	case hook == "":
	case hookRuns.MatchString(text) && readsModel.MatchString(text) && strings.HasSuffix(strings.ToLower(hook), ".pth"):
		// Model weights carry the same ending. These words alone clear nothing.
		s.raiseAlert(event, core.SeverityMedium, "Package Adds A Python Start-up File",
			fmt.Sprintf("Package %s brings %s beside code that starts programs or hides what it does. It may hold model weights, but a file of this name at the top of a package is run at every start. Open it and read it before you install. MITRE ATT&CK T1546.018.", name, hook),
			"startup_hook")
	case hookRuns.MatchString(text):
		s.raiseAlert(event, core.SeverityCritical, "Package Contains Hostile Code",
			fmt.Sprintf("Package %s brings %s, a file that Python runs at every start, with code that starts programs or hides what it does. Remove the package, delete this file and replace every key this computer could read. MITRE ATT&CK T1546.018, T1195.002.", name, hook),
			"hostile_package_code")
	case strings.HasSuffix(strings.ToLower(hook), "customize.py"):
		s.raiseAlert(event, core.SeverityMedium, "Package Adds A Python Start-up File",
			fmt.Sprintf("Package %s brings %s, which Python runs at every start. A library has no need for this file of your own system. Read it before you install the release. MITRE ATT&CK T1546.018.", name, hook),
			"startup_hook")
	}
}
