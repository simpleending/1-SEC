package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const techniquesNote = `These are the techniques that alerts of 1-SEC can name, each with the modules that look for it. An
alert also needs the matching records: see 1sec status for missing sources. A technique can be used in
many ways, and 1-SEC does not know all of them. Techniques that are not listed are not covered.`

// navigatorLayer is the file that the free ATT&CK Navigator opens.
func navigatorLayer(list []core.Technique, matrix string, off map[string]bool) map[string]any {
	techniques := []map[string]any{}
	for _, t := range list {
		if t.Matrix != matrix {
			continue
		}
		var on, sleeping []string
		for _, module := range slices.Sorted(maps.Keys(t.Modules)) {
			if off[module] {
				sleeping = append(sleeping, module)
			} else {
				on = append(on, module)
			}
		}
		comment, color := "Modules: "+strings.Join(on, ", "), "#74c476"
		if len(on) == 0 {
			comment, color = "Switched off: "+strings.Join(sleeping, ", "), "#d9d9d9"
		}
		techniques = append(techniques, map[string]any{"techniqueID": t.ID, "color": color, "comment": comment, "enabled": true})
	}
	return map[string]any{
		"name": "1-SEC " + version, "domain": matrix + "-attack", "description": "Techniques that alerts of 1-SEC can name. This does not mean that every use is found.",
		"versions":    map[string]string{"attack": strings.Split(core.AttackVersion, ".")[0], "navigator": "5.1.0", "layer": "4.5"},
		"techniques":  techniques,
		"legendItems": []map[string]string{{"label": "looked for", "color": "#74c476"}, {"label": "module is switched off", "color": "#d9d9d9"}},
	}
}

func runModuleTechniques(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("modules techniques", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("format", "table", "Output format: table, json, navigator")
	matrix := fs.String("matrix", "", "Only enterprise, ics or atlas")
	module := fs.String("module", "", "Only this module")
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	profile := fs.String("profile", "", "Named profile to use")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if *matrix != "" && !slices.Contains([]string{"enterprise", "ics", "atlas"}, *matrix) {
		return fmt.Errorf("--matrix must be enterprise, ics or atlas")
	}
	if *module != "" && !builtinModuleNames()[*module] {
		return fmt.Errorf("unknown module %q; use 1sec modules to see the names", *module)
	}
	path := *configPath
	if *profile != "" {
		path = resolveProfile(*profile, path)
	}
	cfg, err := core.LoadConfig(path)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	off := map[string]bool{}
	for _, m := range allModules {
		off[m.Name] = !cfg.IsModuleEnabled(m.Name)
	}
	list := core.Techniques()
	list = slices.DeleteFunc(list, func(t core.Technique) bool {
		return *matrix != "" && t.Matrix != *matrix || *module != "" && t.Modules[*module] == nil
	})
	switch *format {
	case "navigator":
		if *matrix == "atlas" {
			return fmt.Errorf("the ATT&CK Navigator does not read ATLAS; use --format json")
		}
		if *matrix == "" {
			*matrix = "enterprise"
		}
		return writeIndented(out, navigatorLayer(list, *matrix, off))
	case "json":
		var sleeping []string
		for _, name := range slices.Sorted(maps.Keys(off)) {
			if off[name] {
				sleeping = append(sleeping, name)
			}
		}
		return writeIndented(out, map[string]any{"attack_version": core.AttackVersion, "techniques": list, "modules_off": sleeping, "note": strings.ReplaceAll(techniquesNote, "\n", " ")})
	case "table":
	default:
		return fmt.Errorf("unknown format %q; use table, json or navigator", *format)
	}
	table := NewTable(out, "TECHNIQUE", "NAME", "MODULES")
	for _, t := range list {
		var names []string
		for _, name := range slices.Sorted(maps.Keys(t.Modules)) {
			if off[name] {
				name += " (off)"
			}
			names = append(names, name)
		}
		table.AddRow(t.ID, t.Name, strings.Join(names, ", "))
	}
	table.Render()
	_, err = fmt.Fprintf(out, "\n%s\nNumbers: MITRE ATT&CK %s and MITRE ATLAS (AML).\n", techniquesNote, core.AttackVersion)
	return err
}

func writeIndented(out io.Writer, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err == nil {
		_, err = fmt.Fprintln(out, string(data))
	}
	return err
}

func cmdModulesTechniques(args []string) {
	if err := runModuleTechniques(args, os.Stdout); err != nil {
		errorf("%v", err)
	}
}
