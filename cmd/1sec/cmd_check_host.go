package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/1sec-project/1sec/internal/hostcheck"
)

// cmdCheckHost reads the security settings of this computer. It changes nothing.
func cmdCheckHost(format string) {
	env := hostcheck.System()
	if !hostcheck.Supported(env.OS) {
		errorf("there are no host checks for %s; Linux, macOS and Windows have them", env.OS)
	}
	results := hostcheck.Run(context.Background(), env)
	if format == "csv" || format == "html" {
		if err := writeCheckReport(os.Stdout, format, hostReport(results, env.Admin)); err != nil {
			errorf("%v", err)
		}
	} else {
		writeHostChecks(os.Stdout, parseFormat(format), env.OS, env.Admin, results)
	}
	if hostcheck.Summarize(results).Fail > 0 {
		os.Exit(1)
	}
}

func writeHostChecks(w io.Writer, outFmt OutputFormat, system string, admin bool, results []hostcheck.Result) {
	s := hostcheck.Summarize(results)
	if outFmt == FormatJSON {
		data, _ := json.MarshalIndent(map[string]any{
			"system": system, "administrator": admin, "checks": results, "total": len(results), "summary": s,
		}, "", "  ")
		fmt.Fprintln(w, string(data))
		return
	}

	fmt.Fprintf(w, "%s Security settings of this computer (nothing is changed)\n\n", bold("🔍"))
	tbl := NewTable(w, "CHECK", "STATUS", "DETAIL")
	for _, r := range results {
		status := yellow("UNKNOWN")
		switch r.Status {
		case hostcheck.Pass:
			status = green("PASS")
		case hostcheck.Fail:
			status = red("FAIL")
		}
		tbl.AddRow(r.ID, status, r.Detail)
	}
	tbl.Render()
	if s.Fail > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("What to change"))
		for _, r := range results {
			if r.Status == hostcheck.Fail {
				fmt.Fprintf(w, "  %-22s %s\n", r.ID, r.Fix)
			}
		}
	}
	fmt.Fprintf(w, "\n%d pass, %d fail, %d unknown. Unknown is not a pass.\n", s.Pass, s.Fail, s.Unknown)
	if !admin && s.Unknown > 0 {
		fmt.Fprintln(w, "This ran without administrator rights. Run it as root or administrator to read more.")
	}
	fmt.Fprintln(w, "These checks cover common settings only. A pass does not mean the computer is secure.")
}
