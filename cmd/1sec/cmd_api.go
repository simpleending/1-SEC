package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/apifortress"
)

const apiUsage = "usage: 1sec api list|exceptions|check <openapi file>|test <openapi file> --url <address>"

func cmdAPI(args []string) {
	if len(args) == 0 {
		errorf("%s", apiUsage)
	}
	if args[0] == "test" {
		code, err := apiTest(args[1:], os.Stdout, os.Stderr)
		if err != nil {
			fmt.Fprintf(os.Stderr, red("error: ")+"%v\n", err)
		}
		os.Exit(code)
	}
	fs := flag.NewFlagSet("api", flag.ExitOnError)
	undeclared := fs.Bool("undeclared", false, "Only routes that are not in the OpenAPI file")
	open := fs.Bool("open", false, "Only routes that answered without a sign-in")
	strict := fs.Bool("strict", false, "Exit with 1 when something was found")
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	jsonOut := fs.Bool("json", false, "Output as JSON")
	timeout := fs.Duration("timeout", 5*time.Second, "Request timeout")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseAnywhere(fs, args[1:])

	if args[0] == "check" {
		if fs.NArg() != 1 {
			errorf("usage: 1sec api check <openapi file>")
		}
		checkOpenAPIFile(os.Stdout, fs.Arg(0), *jsonOut, *strict)
		return
	}
	if fs.NArg() != 0 {
		errorf("%s", apiUsage)
	}
	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	base, key := apiBase(*configPath, envHost(*host), envPort(*port)), resolveAPIKey(*apiKeyFlag, *configPath)
	get := func(path string, into any) {
		body, err := apiGet(base+path, key, *timeout)
		if err == nil {
			err = json.Unmarshal(body, into)
		}
		if err != nil {
			errorf("%v", err)
		}
	}
	switch args[0] {
	case "list":
		var list core.APIRouteList
		get("/api/v1/apis", &list)
		kept := []core.APIRoute{}
		for _, r := range list.Routes {
			if (!*undeclared || r.Group == "not declared") && (!*open || r.SignIn == "none" || r.SignIn == "mixed") {
				kept = append(kept, r)
			}
		}
		if *undeclared && !list.Compared {
			errorf("no OpenAPI file is set, so nothing can be compared: set modules.api_fortress.settings.openapi_spec")
		}
		list.Routes = kept
		if *jsonOut {
			printJSON(os.Stdout, list)
			return
		}
		renderRoutes(os.Stdout, list)
	case "exceptions":
		var reply struct {
			Modules []struct {
				Name     string `json:"name"`
				Evidence struct {
					Exceptions []core.WebExceptionStatus `json:"exceptions"`
				} `json:"evidence"`
			} `json:"modules"`
		}
		get("/api/v1/modules", &reply)
		found := map[string][]core.WebExceptionStatus{}
		for _, m := range reply.Modules {
			if len(m.Evidence.Exceptions) > 0 {
				found[m.Name] = m.Evidence.Exceptions
			}
		}
		if *jsonOut {
			printJSON(os.Stdout, found)
			return
		}
		renderWebExceptions(os.Stdout, found)
	default:
		errorf("%s", apiUsage)
	}
}

func renderRoutes(w io.Writer, list core.APIRouteList) {
	if len(list.Routes) == 0 {
		fmt.Fprintln(w, "No routes. The engine learns them from requests with an answer of 200 to 299.")
		return
	}
	table := NewTable(w, "METHOD", "PATH", "GROUP", "SIGN-IN", "CALLS", "LAST SEEN", "PERSONAL DATA", "FIELDS")
	for _, r := range list.Routes {
		last := "-"
		if !r.LastSeen.IsZero() {
			last = r.LastSeen.Local().Format("2006-01-02 15:04")
		}
		names := append(append([]string{}, r.Parameters...), r.Fields...)
		if len(names) > 6 {
			names = append(names[:6], fmt.Sprintf("and %d more", len(names)-6))
		}
		table.AddRow(r.Method, core.PlainText(r.Path, 80), r.Group, r.SignIn, fmt.Sprint(r.Calls), last,
			strings.Join(r.PersonalData, ", "), core.PlainText(strings.Join(names, ", "), 80))
	}
	table.Render()
	fmt.Fprintf(w, "\n%d routes, seen since %s. Routes without traffic are not known.\n", len(list.Routes), list.Since.Local().Format("2006-01-02 15:04"))
	if list.Full {
		fmt.Fprintln(w, "The list is full, so some routes are missing.")
	}
	if !list.Compared {
		fmt.Fprintln(w, "Nothing was compared: set modules.api_fortress.settings.openapi_spec to your OpenAPI file.")
	}
}

func renderWebExceptions(w io.Writer, found map[string][]core.WebExceptionStatus) {
	if len(found) == 0 {
		fmt.Fprintln(w, "No exceptions for web rules. Add them under modules.injection_shield.settings.exceptions or modules.api_fortress.settings.exceptions.")
		return
	}
	table := NewTable(w, "MODULE", "PATH", "PARAMETER", "RULES", "UNTIL", "STATE", "KEPT QUIET", "LAST", "REASON")
	for _, module := range []string{"injection_shield", "api_fortress"} {
		for _, e := range found[module] {
			last := "-"
			if e.LastHit != nil {
				last = e.LastHit.Local().Format("2006-01-02 15:04")
			}
			table.AddRow(module, core.PlainText(e.Path, 60), core.PlainText(e.Parameter, 40), strings.Join(e.Rules, ", "), e.Until, e.State,
				fmt.Sprint(e.Hits), last, core.PlainText(e.Reason, 80))
		}
	}
	table.Render()
	fmt.Fprintln(w, "\nKept quiet counts findings since the engine started.")
}

func checkOpenAPIFile(w io.Writer, path string, asJSON, strict bool) {
	found, err := apifortress.AuditOpenAPI(path)
	if err != nil {
		errorf("%v", err)
	}
	if asJSON {
		printJSON(os.Stdout, map[string]any{"file": path, "findings": found})
	} else {
		for _, f := range found {
			fmt.Fprintf(w, "%-7s %s\n        %s %s\n", f.Level, core.PlainText(f.Where, 200), core.PlainText(f.Text, 300), f.Advice)
		}
		fmt.Fprintf(w, "%d findings. The file says what your application means to do, not what it does.\n", len(found))
	}
	if strict && len(found) > 0 {
		os.Exit(1)
	}
}
