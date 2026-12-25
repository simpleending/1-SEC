package runtime

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode/utf16"
)

var (
	// These assistants wrap each PowerShell command they run for their user.
	codingAssistant = regexp.MustCompile(`^(claude|codex|cursor|code|windsurf|gemini|copilot)$`)

	riskyScript = regexp.MustCompile(`(?i)\b(iex|iwr|irm|icm|curl|wget|sal|saps)\b|invoke-|download|webclient|http|bits|base64|hidden|-enc?\b|amsi|mppreference|start-process|reflection|add-type|dllimport|virtualalloc|lsass|mimikatz|\[char\]|-join|-bxor|\x60|scriptblock|schtasks|scheduledtask|currentversion|vssadmin|shadow|net\s+user|localgroup|firewall|wevtutil|clear-eventlog|rundll32|regsvr32|mshta|certutil`)
)

// assistantScript reports an encoded command that an AI assistant started and
// that names nothing attackers need. It is still reported, only less loudly:
// a program can call itself anything, and an assistant can be misled.
func assistantScript(parent, line string) bool {
	if !codingAssistant.MatchString(programName(parent)) {
		return false
	}
	flags := encodedPowerShellFlag.FindAllStringSubmatch(line, -1)
	if len(flags) != 1 {
		return false
	}
	text := strings.TrimRight(flags[0][2], "=")
	raw, err := base64.RawStdEncoding.DecodeString(text)
	if err != nil || len(raw)%2 != 0 {
		return false
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return !riskyScript.MatchString(string(utf16.Decode(units)))
}
