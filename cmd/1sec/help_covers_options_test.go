package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every option that a command accepts must be in its help or among the global
// flags. The options are read from the source of the commands.
func TestHelpNamesEveryOption(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var global bytes.Buffer
	printUsage(&global)
	set := regexp.MustCompile(`flag\.NewFlagSet\("([a-z][^"]*)"`)
	option := regexp.MustCompile(`fs\.\w+\((?:&\w+, )?"([a-z][a-z-]+)"`)
	files, _ := filepath.Glob("*.go")
	checked := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		source := strings.ReplaceAll(string(data), "\r\n", "\n")
		for _, at := range set.FindAllStringSubmatchIndex(source, -1) {
			name := source[at[2]:at[3]]
			body, _, _ := strings.Cut(source[at[1]:], "\n}\n")
			command, _, _ := strings.Cut(strings.ReplaceAll(name, "-", " "), " ")
			if command == "audit" || command == "self" || name == "agent-hook" || name == "mcp-gateway" {
				command = name
			}
			if command == "uninstall" || command == "t" {
				continue // the flag package prints the first one's help; the second is no command
			}
			help := global.String() + legacyStdout(t, func() { cmdHelp(command) })
			for _, m := range option.FindAllStringSubmatch(body, -1) {
				checked++
				if !strings.Contains(help, "--"+m[1]) {
					t.Errorf("1sec help %s does not mention --%s of %q", command, m[1], name)
				}
			}
		}
	}
	if checked < 200 {
		t.Errorf("only %d options were found", checked)
	}
}
