package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/aitools"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

// cmdCheckAITools lists the AI assistants of this computer. It reads settings
// files, starts no MCP server and changes nothing.
func cmdCheckAITools(outFmt OutputFormat, project string, allUsers bool) {
	env, err := aitools.System()
	if err != nil {
		errorf("cannot find your home folder: %v", err)
	}
	if allUsers {
		if !hostcheck.System().Admin {
			errorf("--all-users reads the settings of other people: run it as root or administrator")
		}
		if env.Homes, err = aitools.Homes(env.OS, "", env.Home); err != nil {
			errorf("cannot list the home folders: %v", err)
		}
	}
	if project != "" {
		if env.Project, err = filepath.Abs(project); err == nil {
			var info os.FileInfo
			if info, err = os.Stat(env.Project); err == nil && !info.IsDir() {
				err = fmt.Errorf("%s is not a folder", project)
			}
		}
		if err != nil {
			errorf("--project: %v", err)
		}
	}
	report := aitools.Scan(env)
	writeAITools(os.Stdout, outFmt, report, allUsers)
	if report.Count(aitools.High) > 0 {
		os.Exit(1)
	}
}

func writeAITools(w io.Writer, outFmt OutputFormat, r *aitools.Report, allUsers bool) {
	high, medium, low := r.Count(aitools.High), r.Count(aitools.Medium), r.Count(aitools.Low)
	if outFmt == FormatJSON {
		data, _ := json.MarshalIndent(struct {
			*aitools.Report
			Known    []string       `json:"assistants_known"`
			AllUsers bool           `json:"all_users"`
			Summary  map[string]int `json:"summary"`
		}{r, aitools.Names, allUsers, map[string]int{"high": high, "medium": medium, "low": low}}, "", "  ")
		fmt.Fprintln(w, string(data))
		return
	}

	fmt.Fprintf(w, "%s AI assistants on this computer (nothing is started or changed)\n\n", bold("🔍"))
	if len(r.Files)+len(r.Additions) == 0 {
		fmt.Fprintf(w, "No settings file found of: %s.\n", strings.Join(aitools.Names, ", "))
		fmt.Fprintln(w, "An assistant without a settings file, or another one, is not seen.")
		return
	}
	if len(r.Assistants) > 0 {
		tbl := NewTable(w, "ASSISTANT", "FILES", "MCP SERVERS", "HOOKS", "1SEC HOOK")
		for _, a := range r.Assistants {
			own := "no"
			if a.Watched {
				own = "yes"
			}
			tbl.AddRow(a.Name, strconv.Itoa(a.Files), strconv.Itoa(a.Servers), strconv.Itoa(a.Hooks), own)
		}
		tbl.Render()
	}

	if len(r.Servers) > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("MCP servers"))
		tbl := NewTable(w, "ASSISTANT", "NAME", "SCOPE", "STARTS OR CALLS")
		for _, s := range r.Servers {
			target := s.Address
			if s.Transport == "local" {
				target = strings.TrimSpace(s.Program + " " + s.Package)
			} else if s.Transport == "unknown" {
				target = "unknown"
			}
			if s.Disabled {
				target += " (off)"
			}
			tbl.AddRow(s.Assistant, s.Name, s.Scope, target)
		}
		tbl.Render()
	}

	if len(r.Additions) > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("Skills, extensions and plug-ins"))
		tbl := NewTable(w, "ASSISTANT", "KIND", "NAME", "SCOPE", "PLACE")
		for _, a := range r.Additions {
			tbl.AddRow(a.Assistant, a.Kind, a.Name, a.Scope, a.Place)
		}
		tbl.Render()
	}

	if len(r.Findings) > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("Worth a look"))
		for _, f := range r.Findings {
			severity := dim("LOW   ")
			switch f.Severity {
			case aitools.High:
				severity = red("HIGH  ")
			case aitools.Medium:
				severity = yellow("MEDIUM")
			}
			fmt.Fprintf(w, "  %s  %s, %s: %s\n", severity, f.Assistant, f.Subject, f.Detail)
			fmt.Fprintf(w, "          %s\n          To change: %s\n", f.File, f.Fix)
		}
	}
	unread := 0
	for _, f := range r.Files {
		if !f.Read {
			if unread++; unread == 1 {
				fmt.Fprintf(w, "\n%s\n", bold("Not read, so unknown"))
			}
			fmt.Fprintf(w, "  %s (%s)\n", f.Path, f.Problem)
		}
	}
	fmt.Fprintf(w, "\n%d high, %d medium, %d low, %d files not read.\n", high, medium, low, unread)
	if r.LeftOut > 0 {
		fmt.Fprintf(w, "%d more entries did not fit and are not shown.\n", r.LeftOut)
	}
	fmt.Fprintln(w, "This reads known settings files and the text of skills. It does not judge what a server, skill or plug-in really does.")
}
