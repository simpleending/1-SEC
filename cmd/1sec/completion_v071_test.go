package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Check the new blocks, then replay the published v0.7.0 text through the
// original compatibility checks. Changes outside these blocks still fail.
func beforeV071Completions(t *testing.T, shell, out string) string {
	t.Helper()
	if shell == "fish" {
		// Restore the previous spelling only for the published text comparison.
		// The command-specific values below and the native Fish test check the new behavior.
		const scope = "contains -- (__fish_nth_token 1) "
		const guard = " -n 'not " + scope + "dashboard exposure uninstall update'"
		if strings.Count(out, guard) != 8 || strings.Contains(out, "__fish_seen_subcommand_from ") {
			t.Fatal("expected first-command conditions and eight scoped fallback flags")
		}
		out = strings.ReplaceAll(out, guard, "")
		out = strings.ReplaceAll(out, scope, "__fish_seen_subcommand_from ")
	}
	if shell == "bash" {
		out = withoutOnce(t, out, "    if (( COMP_CWORD > 2 )); then\n        case \"${COMP_WORDS[1]}\" in\n            dashboard|exposure|uninstall|update)\n                case \"${prev}\" in\n                    --remind|--archive-dir|--config) ;;\n                    --format) COMPREPLY=( $(compgen -W \"json\" -- \"${cur}\") ); return 0 ;;\n                    *) prev=\"${COMP_WORDS[1]}\" ;;\n                esac\n                ;;\n        esac\n    fi\n")
	}
	patch := map[string]struct{ start, end, checksum, published string }{
		"bash":       {"        dashboard)", "        protect)", "e1378db5107a8be4a988e047994133855dabf82c84bf6ba96e35237da14f49cd", "        dashboard)\n            COMPREPLY=( $(compgen -W \"--once --full --web --refresh --plain --config --profile --host --port\" -- \"${cur}\") )\n            return 0\n            ;;\n"},
		"zsh":        {"                dashboard)", "                protect)", "12ada527e6888e47a84780accd2b17f42d02872681eff4b5942abc13864c0446", "                dashboard)\n                    _arguments '--once' '--full' '--web' '--refresh' '--plain' '--config' '--profile' '--host' '--port'\n                    ;;\n"},
		"fish":       {"complete -c 1sec -n '__fish_seen_subcommand_from dashboard'", "complete -c 1sec -n '__fish_seen_subcommand_from protect'", "deb6f2a68521a2f39e40c6fa7b3a9378351001600d4405c1df235ed46a893f99", "complete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l once\ncomplete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l full\ncomplete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l web\ncomplete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l refresh\ncomplete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l plain\ncomplete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l config\ncomplete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l profile\ncomplete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l host\ncomplete -c 1sec -n '__fish_seen_subcommand_from dashboard' -l port\n"},
		"powershell": {"            'dashboard' {", "            'protect' {", "aa774886b87adae758aa4ee9482d0c93418929affc9536474ee2e78b54c9456c", "            'dashboard' {\n                @('--once', '--full', '--web', '--refresh', '--plain', '--config', '--profile', '--host', '--port') | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n                    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n                }\n            }\n"},
	}[shell]
	before, rest, ok := strings.Cut(out, patch.start)
	block, after, found := strings.Cut(rest, patch.end)
	if !ok || !found || fmt.Sprintf("%x", sha256.Sum256([]byte(patch.start+block))) != patch.checksum {
		t.Fatalf("%s update and dashboard completion block changed", shell)
	}
	out = before + patch.published + patch.end + after
	out = withoutOnce(t, out, map[string]string{
		"bash":       " uninstall",
		"zsh":        "        'uninstall:Preview removal and keep user data'\n",
		"fish":       "complete -c 1sec -n '__fish_use_subcommand' -a uninstall -d 'Preview removal and keep user data'\n",
		"powershell": "        'uninstall' = 'Preview removal and keep user data'\n",
	}[shell])
	return out
}

func TestV071CompletionOptionsPerCommand(t *testing.T) {
	option := regexp.MustCompile("fs[.]\\w+\\((?:&[\\w.]+, )?\"([a-z-]+)\"")
	flags := regexp.MustCompile("--([a-z-]+)")
	for _, command := range []string{"dashboard", "exposure", "uninstall", "update"} {
		source, err := os.ReadFile("cmd_" + command + ".go")
		if err != nil {
			t.Fatal(err)
		}
		body, _, _ := strings.Cut(string(source), "fs.Parse(")
		var want []string
		for _, m := range option.FindAllStringSubmatch(body, -1) {
			want = append(want, m[1])
		}
		if command == "update" {
			want = []string{"remind", "format", "json"}
		}
		if len(want) == 0 {
			t.Fatal("missing parser", command)
		}
		slices.Sort(want)
		for shell, script := range map[string]string{"bash": bashCompletions(), "zsh": zshCompletions(), "fish": fishCompletions(), "pwsh": powershellCompletions()} {
			var block string
			switch shell {
			case "fish":
				for _, line := range strings.Split(script, "\n") {
					if strings.Contains(line, "contains -- (__fish_nth_token 1) "+command+"' -l ") {
						block += strings.Replace(line, " -l ", " --", 1) + "\n"
					}
				}
			case "pwsh":
				_, block, _ = strings.Cut(script, "\n            '"+command+"' {")
				block, _, _ = strings.Cut(block, "\n            }")
				if command == "update" {
					block, _, _ = strings.Cut(block, "$prev =")
				}
			default:
				_, block, _ = strings.Cut(script, " "+command+")\n")
				block, _, _ = strings.Cut(block, ";;")
			}
			var got []string
			for _, m := range flags.FindAllStringSubmatch(block, -1) {
				got = append(got, m[1])
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("%s %s: got %v want %v", shell, command, got, want)
			}
		}
	}
}
