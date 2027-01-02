package main

import (
	"fmt"
	"slices"
	"strings"
)

// secondCommand is a command of two words that reads files of its own and has
// no options for a server.
type secondCommand struct {
	first, second string
	folder        bool // takes a folder; otherwise a file or nothing
	target        bool
	options       []string // name, or name=values; "file", "dir" and "text" say what follows
}

const (
	failLevels  = "critical high medium low never"
	scanFormats = "table json sarif"
)

var packageScanOptions = []string{"fail-on=" + failLevels, "format=" + scanFormats, "json", "output=file", "data-dir=dir", "update", "max-data-days=text",
	"allow-unchecked", "ignore-dev", "sbom=cyclonedx spdx", "sbom-file=file", "allow-licenses=text", "licenses", "ask-registries", "min-age-days=text"}

var secondCommands = []secondCommand{
	{"scan", "project", true, true, append(slices.Clone(packageScanOptions), "exclude=text", "trusted-action-owners=text", "usage", "govulncheck=file")},
	{"scan", "secrets", true, true, []string{"fail-on=" + failLevels, "format=" + scanFormats, "json", "output=file", "history", "staged", "install-hook",
		"known-findings=file", "write-known-findings=file", "reason=text", "allow-unchecked", "exclude=text"}},
	{"scan", "image", false, true, packageScanOptions},
	{"scan", "install", false, false, []string{"fail-on=" + failLevels, "data-dir=dir", "update", "max-data-days=text", "allow-unchecked", "min-age-days=text", "allow-source", "check-only"}},
	{"service", "install", false, false, []string{"yes", "dry-run", "no-start", "full"}},
	{"service", "uninstall", false, false, []string{"yes", "dry-run", "purge"}},
	{"service", "status", false, false, []string{"json"}},
	{"api", "test", false, true, []string{"url=text", "dry-run", "value=text", "record=text", "skip=text", "rate=text", "max-requests=text", "max-time=text", "ca-file=file", "json"}},
	{"exposure", "update", false, false, []string{"ecosystem=text", "project=dir", "no-kev", "epss", "import=text", "data-dir=dir", "show"}},
}

// withSecondCommands puts the options of these commands into a script, before
// the part that looks only at the first word.
func withSecondCommands(shell, script string) string {
	block, before := secondCompletions(shell)
	if shell == "fish" { // these commands take no options for a server
		script = strings.ReplaceAll(script, fishServerOptions, fishServerOptions[:len(fishServerOptions)-1]+fishSecondCommands()+"'")
	}
	return strings.Replace(script, before, block+before, 1)
}

const fishServerOptions = "(__fish_nth_token 1)/(__fish_nth_token 2) correlator/timeline'"

func fishSecondCommands() string {
	out := ""
	for _, c := range secondCommands {
		out += " " + c.first + "/" + c.second
	}
	return out
}

// secondCompletions gives the new lines for a shell and the line they stand before.
func secondCompletions(shell string) (block, before string) {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	var names []string
	scans := []string{"model", "dataset", "wheelhouse"} // their options stand with those of scan
	for _, c := range secondCommands {
		if c.first == "scan" {
			scans = append(scans, c.second)
		}
	}
	services := []string{"install", "uninstall", "start", "stop", "status"}
	switch shell {
	case "bash":
		before = "    if [[ \"${COMP_WORDS[1]}\" == status && COMP_CWORD -gt 1 ]]; then\n"
		line(`    if [[ "${COMP_WORDS[1]}" == scan && COMP_CWORD -eq 2 && "${cur}" != -* ]]; then`)
		line(`        COMPREPLY=( $(compgen -W "%s" -- "${cur}") )`, strings.Join(scans, " "))
		line("        return 0\n    fi")
		line(`    if [[ "${COMP_WORDS[1]}" == service && COMP_CWORD -eq 2 ]]; then`)
		line(`        COMPREPLY=( $(compgen -W "%s" -- "${cur}") )`, strings.Join(services, " "))
		line("        return 0\n    fi")
		for _, c := range secondCommands {
			line(`    if [[ "${COMP_WORDS[1]}" == %s && "${COMP_WORDS[2]}" == %s && COMP_CWORD -gt 2 ]]; then`, c.first, c.second)
			line(`        case "${prev}" in`)
			names = names[:0]
			for _, o := range c.options {
				name, values, _ := strings.Cut(o, "=")
				names = append(names, "--"+name)
				choose := `-W "` + values + `"`
				switch values {
				case "":
					continue
				case "file":
					choose = "-f"
				case "dir":
					choose = "-d"
				case "text":
					line("            --%s) return 0 ;;", name)
					continue
				}
				line(`            --%s) COMPREPLY=( $(compgen %s -- "${cur}") ); return 0 ;;`, name, choose)
			}
			line("        esac")
			if c.target {
				line(`        if [[ "${cur}" != -* ]]; then COMPREPLY=( $(compgen %s -- "${cur}") ); return 0; fi`, map[bool]string{true: "-d", false: "-f"}[c.folder])
			}
			line(`        COMPREPLY=( $(compgen -W "%s" -- "${cur}") )`, strings.Join(names, " "))
			line("        return 0\n    fi")
		}
	case "zsh":
		before = "            case \"${words[1]}\" in\n                alerts)\n"
		line(`            if [[ "${words[1]}" == scan && CURRENT -eq 2 && "${words[2]}" != -* ]]; then`)
		line("                _values 'what to scan' %s", strings.Join(scans, " "))
		line("                return\n            fi")
		line(`            if [[ "${words[1]}" == service && CURRENT -eq 2 ]]; then`)
		line("                _values 'what to do' %s", strings.Join(services, " "))
		line("                return\n            fi")
		for _, c := range secondCommands {
			line(`            if [[ "${words[1]}" == %s && "${words[2]}" == %s && CURRENT -gt 2 ]]; then`, c.first, c.second)
			args := []string{"'1:mode:(" + c.second + ")'"}
			if c.target {
				args = append(args, map[bool]string{true: "'2:folder:_directories'", false: "'2:file:_files'"}[c.folder])
			}
			for _, o := range c.options {
				name, values, _ := strings.Cut(o, "=")
				end := map[string]string{"": "", "file": ":file:_files", "dir": ":folder:_directories", "text": ":value:"}
				what, ok := end[values]
				if !ok {
					what = ":value:(" + values + ")"
				}
				args = append(args, "'--"+name+what+"'")
			}
			line("                _arguments %s", strings.Join(args, " "))
			line("                return\n            fi")
		}
	case "fish":
		before = "complete -c 1sec -n '__fish_use_subcommand' -a scan -d 'Scan a payload'\n"
		line("complete -c 1sec -n 'contains -- (__fish_nth_token 1) scan; and test (count (commandline -opc)) -eq 2' -xa '%s'", strings.Join(scans, " "))
		line("complete -c 1sec -n 'contains -- (__fish_nth_token 1) service; and test (count (commandline -opc)) -eq 2' -xa '%s'", strings.Join(services, " "))
		for _, c := range secondCommands {
			for _, o := range c.options {
				name, values, _ := strings.Cut(o, "=")
				what, ok := map[string]string{"": "", "file": " -r -F", "dir": " -xa '(__fish_complete_directories)'", "text": " -x"}[values]
				if !ok {
					what = " -xa '" + values + "'"
				}
				line("complete -c 1sec -n 'contains -- (__fish_nth_token 1)/(__fish_nth_token 2) %s/%s' -l %s%s", c.first, c.second, name, what)
			}
		}
	case "powershell":
		before = "        switch ($command) {\n"
		line("        $second = if ($elements.Count -gt 2) { $elements[2].Value } else { '' }")
		line("        $prev = if ($wordToComplete) { $elements[-2].Value } else { $elements[-1].Value }")
		line("        $options = $null")
		line("        if ($command -eq 'scan' -and ($elements.Count -eq 2 -or ($elements.Count -eq 3 -and $wordToComplete -and $wordToComplete -notlike '-*'))) { $options = @('%s') }", strings.Join(scans, "', '"))
		line("        elseif ($command -eq 'service' -and ($elements.Count -eq 2 -or ($elements.Count -eq 3 -and $wordToComplete))) { $options = @('%s') }", strings.Join(services, "', '"))
		for _, c := range secondCommands {
			names = names[:0]
			var choices []string
			for _, o := range c.options {
				name, values, _ := strings.Cut(o, "=")
				names = append(names, "'--"+name+"'")
				switch values {
				case "":
				case "file", "dir", "text": // PowerShell then offers files by itself
					choices = append(choices, fmt.Sprintf("'--%s' { return }", name))
				default:
					choices = append(choices, fmt.Sprintf("'--%s' { $options = @('%s') }", name, strings.Join(strings.Fields(values), "', '")))
				}
			}
			line("        elseif ($command -eq '%s' -and $second -eq '%s' -and ($elements.Count -gt 3 -or -not $wordToComplete)) {", c.first, c.second)
			line("            $options = @(%s)", strings.Join(names, ", "))
			line("            switch ($prev) { %s }", strings.Join(choices, "; "))
			line("        }")
		}
		line("        if ($options) {")
		line(`            $options | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {`)
		line("                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)")
		line("            }\n            return\n        }")
	}
	return b.String(), before
}
