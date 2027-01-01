package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// Check the new status options independently, then remove only the exact
// reviewed additions and replay every historical completion checksum.
func beforeV072Completions(t *testing.T, shell, out string) string {
	t.Helper()
	for _, added := range map[string][]string{ // 1sec alerts explain
		"bash": {"explain delete clear --show-prompt "},
		"zsh":  {"'explain:Ask the connected AI model about an alert' "},
		"fish": {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -a explain -d 'Ask the connected AI model about an alert'\n",
			"complete -c 1sec -n 'contains -- (__fish_nth_token 1) alerts' -l show-prompt -d 'With explain: print the request and send nothing'\n"},
		"powershell": {"'explain', ", ", '--show-prompt'"},
	}[shell] {
		out = withoutOnce(t, out, added)
	}
	if shell == "bash" {
		out = strings.Replace(out, "reviews get --note", "reviews get delete clear --note", 1)
	}
	out = withoutOnce(t, out, checkThingCompletions[shell])
	out = beforeCryptoCompletions(t, shell, out)
	out = beforeScanCompletions(t, shell, out)
	out = beforeSecondCommands(t, shell, out)
	out = withoutOnce(t, out, map[string]string{
		"bash":       "rules service ",
		"zsh":        "        'rules:Check your own detection rules'\n        'service:Let the system start 1-SEC and keep it running'\n",
		"fish":       "complete -c 1sec -n '__fish_use_subcommand' -a rules -d 'Check your own detection rules'\ncomplete -c 1sec -n '__fish_use_subcommand' -a service -d 'Let the system start 1-SEC and keep it running'\n",
		"powershell": "        'rules' = 'Check your own detection rules'\n        'service' = 'Let the system start 1-SEC and keep it running'\n",
	}[shell])
	out = beforeAPICompletions(t, shell, out)
	out = beforeComplianceCompletions(t, shell, out)
	// Check the exact placement of the offline subcommand, then replay
	// the old module suggestions byte for byte.
	evidence := map[string][2]string{
		"bash":       {"compgen -W \"info ", "evidence "},
		"zsh":        {"mod_cmds=('info:Show module details' ", "'evidence:Read saved module evidence offline' "},
		"fish":       {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) modules' -a info -d 'Module details'\n", "complete -c 1sec -n 'contains -- (__fish_nth_token 1) modules' -a evidence -d 'Read saved module evidence offline'\n"},
		"powershell": {"@('info', ", "'evidence', "},
	}[shell]
	if strings.Count(out, evidence[0]+evidence[1]) != 1 {
		t.Fatalf("%s missing or misplaced modules evidence", shell)
	}
	out = strings.Replace(out, evidence[0]+evidence[1], evidence[0], 1)
	// Require the new option in the status block before comparing the original bytes.
	added := map[string][2]string{
		"bash":       {"--inputs-stdin ", "--by-module "},
		"zsh":        {"'--inputs-stdin' ", "'--by-module' "},
		"powershell": {"'--inputs-stdin', ", "'--by-module', "},
		"fish":       {"-l inputs-stdin\n", "complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l by-module\n"},
	}[shell]
	if !strings.Contains(out, added[0]+added[1]) || strings.Count(out, "by-module") != 1 {
		t.Fatalf("%s missing or misplaced --by-module", shell)
	}
	out = withoutOnce(t, out, added[1])
	out = beforeTimelineCompletions(t, shell, out)
	spec := map[string]struct {
		start, digest, window string
		size                  int
	}{
		"bash":       {"    if [[ \"${COMP_WORDS[1]}\" == status && COMP_CWORD -gt 1 ]]; then\n", "760e6bb627c87dff035626b1bf6647d6309a31dea45aae085ef851857fcd65b8", "--expect-input ", 438},
		"zsh":        {"                status)\n", "0178d1c2c90a187d7bebb22a764c769f12f7355eab1f96fa8e8c67cbb7f48059", "'*--expect-input:value:' ", 315},
		"powershell": {"            'status' {\n", "b53cab9d036c861302913a5880e3ae4405176d9221acdbac7bf7ff1d9837fd8e", "'--expect-input', ", 620},
		"fish":       {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) status' -l config -r -F\n", "3975eecc127614e40b1fc436d4ef820b0ec1ca99dae6ef72d8a92d5d82626966", "complete -c 1sec -n 'contains -- (__fish_nth_token 1) dashboard' -l expect-input -x\n", 929},
	}[shell]
	from := strings.Index(out, spec.start)
	if from < 0 || from+spec.size > len(out) {
		t.Fatalf("%s status options missing", shell)
	}
	block := out[from : from+spec.size]
	if fmt.Sprintf("%x", sha256.Sum256([]byte(block))) != spec.digest {
		t.Fatalf("%s status options changed", shell)
	}
	for _, name := range []string{"inputs", "inputs-stdin", "expect-input", "format", "json", "output", "timeout", "api-key", "config", "host", "port", "profile"} {
		if !strings.Contains(block, name) {
			t.Fatal(shell, name)
		}
	}
	out = withoutOnce(t, out, block)
	if shell == "fish" {
		const scope = "dashboard exposure uninstall update status' -l"
		if strings.Count(out, scope) != 8 {
			t.Fatal("expected all global flags to exclude status")
		}
		out = strings.ReplaceAll(out, scope, "dashboard exposure uninstall update' -l")
	}
	return withoutOnce(t, out, spec.window)
}

// Verify timeline options in each generated shell script before comparing
// the unchanged command sections with all previous release checksums.
func beforeTimelineCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	spec := map[string]struct {
		start, digest string
		size          int
		mode          string
	}{
		"bash":       {"    if [[ \"${COMP_WORDS[1]}\" == correlator && \"${COMP_WORDS[2]}\" == timeline && COMP_CWORD -gt 2 ]]; then\n", "8a1fe7dd3c014f9c681d80c3669f640d377d1655875067691c2befdfc71c5749", 412, "history timeline "},
		"zsh":        {"                    if [[ \"${words[2]}\" == timeline && CURRENT -gt 2 ]]; then\n", "8c133145b9b52d170981814bb515bf4e9b093147bdfc0cecf92ff55995ad497b", 307, "'1:mode:(history timeline)' "},
		"fish":       {"complete -c 1sec -n 'contains -- (__fish_nth_token 1) correlator; and test (count (commandline -opc)) -eq 2' -a 'history timeline'\n", "7129429c3036b854b8f8cba8a2fbfb6fc5485cb163d85ce7efe1fb8187c993ed", 526, ""},
		"powershell": {"                if ($elements.Count -gt 2 -and $elements[2].Value -eq 'timeline') {\n", "240d510ae9c580dc8b912f1be7643a22da367a4708d7e85bce754a1828718668", 582, "'history', 'timeline', "},
	}[shell]
	idx := strings.Index(out, spec.start)
	if idx < 0 || idx+spec.size > len(out) {
		t.Fatalf("missing %s timeline completion", shell)
	}
	block := out[idx : idx+spec.size]
	if fmt.Sprintf("%x", sha256.Sum256([]byte(block))) != spec.digest {
		t.Fatalf("%s timeline options changed", shell)
	}
	for _, word := range []string{"timeline", "format", "table", "json", "html", "output"} {
		if !strings.Contains(block, word) {
			t.Fatal(shell, word)
		}
	}
	out = withoutOnce(t, out, block)
	if spec.mode != "" {
		out = withoutOnce(t, out, spec.mode)
	}
	if shell == "fish" {
		const condition = "; and not contains -- (__fish_nth_token 1)/(__fish_nth_token 2) correlator/timeline"
		if strings.Count(out, condition) != 8 {
			t.Fatal("expected exactly eight scoped global fish flags")
		}
		out = strings.ReplaceAll(out, condition, "")
	}
	return out
}

// beforeScanCompletions checks the block of scan and removes it.
func beforeScanCompletions(t *testing.T, shell, out string) string {
	t.Helper()
	block := map[string][2]string{
		"bash":       {"        scan)\n", "        modules)\n"},
		"zsh":        {"                scan)\n", "                check)\n"},
		"fish":       {"\n# scan subcommands and options\n", "\n# docker subcommands\n"},
		"powershell": {"            'scan' {\n", "            'check' {\n"},
	}[shell]
	from := strings.Index(out, block[0])
	if from < 0 || strings.Count(out, block[0]) != 1 {
		t.Fatalf("%s has no options for scan", shell)
	}
	size := strings.Index(out[from:], block[1])
	if size < 0 || size > 3000 {
		t.Fatalf("%s has the options for scan in another place", shell)
	}
	for _, word := range []string{"model", "dataset", "wheelhouse"} {
		if !strings.Contains(out[from:from+size], word) {
			t.Errorf("%s does not complete scan %s", shell, word)
		}
	}
	return out[:from] + out[from+size:]
}
