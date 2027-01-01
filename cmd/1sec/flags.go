package main

import (
	"flag"

	"github.com/1sec-project/1sec/internal/core"
)

// parseAnywhere accepts options before and after an ID or a name. The flag
// package stops at the first plain word and would ignore every later option.
func parseAnywhere(fs *flag.FlagSet, args []string) {
	var words []string
	for {
		fs.Parse(args)
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		if read := len(args) - len(rest); read > 0 && args[read-1] == "--" {
			words = append(words, rest...)
			break
		}
		words, args = append(words, rest[0]), rest[1:]
	}
	fs.Parse(append([]string{"--"}, words...))
}

func checkSeverity(name string) {
	if name != "" && !core.KnownSeverity(name) {
		errorf("unknown severity %q; use INFO, LOW, MEDIUM, HIGH or CRITICAL", name)
	}
}

// parseFlags is for commands that take options only. A stray word would hide
// every option after it, such as --dry-run, so it is an error.
func parseFlags(fs *flag.FlagSet, args []string) {
	fs.Parse(args)
	if fs.NArg() > 0 {
		errorf("unexpected %q; run '1sec help' for the commands and their options", fs.Arg(0))
	}
}

// flagsGiven returns the options that stand on the command line.
func flagsGiven(fs *flag.FlagSet) map[string]bool {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	return given
}
