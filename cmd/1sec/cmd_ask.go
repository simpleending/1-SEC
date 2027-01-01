package main

import (
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

// cmdAsk lets the connected model turn a question into a search, shows what it
// understood, and searches. The model does not see what is found.
func cmdAsk(args []string) {
	fs := flag.NewFlagSet("ask", flag.ExitOnError)
	o := addAPIOptions(fs)
	*o.timeout = 11 * time.Minute
	fs.Lookup("timeout").DefValue = "11m"
	showPrompt := fs.Bool("show-prompt", false, "Print exactly what would be sent to the model, and send nothing")
	limit := fs.Int("limit", 50, "Maximum records to show")
	format := fs.String("format", "table", "Output format: table, json, csv")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	parseAnywhere(fs, args)
	question := strings.Join(fs.Args(), " ")
	if question == "" {
		errorf(`a question is needed. Usage: 1sec ask "which sign-ins failed since yesterday?" [--show-prompt] [--json]`)
	}
	if *limit < 1 || *limit > 100_000 {
		errorf("--limit must be between 1 and 100000")
	}
	if *jsonOut {
		*format = "json"
	}
	outFmt := parseFormat(*format)
	if outFmt == FormatSARIF {
		errorf("an answer has no SARIF form; use table, json or csv")
	}

	base, key := o.connect()
	var understood aiengine.SearchQuestion
	if _, err := askModel(base+"/api/v1/ask", key, map[string]any{"question": question, "show_prompt": *showPrompt}, *o.timeout, &understood); err != nil {
		errorf("%v", err)
	}
	switch {
	case understood.Request != "":
		if outFmt == FormatJSON {
			printJSON(os.Stdout, understood)
			return
		}
		printAskPrompt(os.Stdout, understood)
		return
	case !understood.Usable:
		if outFmt == FormatJSON {
			printJSON(os.Stdout, understood)
			os.Exit(1)
		}
		errorf("%s", oneLine(understood.Message))
	}
	fmt.Fprintf(os.Stderr, "Understood as: %s\n%s\n\n", filterInWords(understood),
		dim("An AI model made this filter. If it is not what you meant, ask in other words, or use 1sec events search."))

	q := url.Values{}
	for name, value := range understood.Filters {
		q.Set(name, value)
	}
	if understood.LookIn == "alerts" && !q.Has("since") {
		q.Set("since", "2000-01-01T00:00:00Z") // without a filter the engine gives its plain list, which does not say how much it read
	}
	rows, searched, err := searchPages(func(query string) ([]byte, error) {
		return apiGet(base+"/api/v1/"+understood.LookIn+"?"+query, key, min(*o.timeout, 20*time.Second))
	}, understood.LookIn, q, *limit, func(s core.Searched) {
		fmt.Fprintf(os.Stderr, "%s %d records read, still looking\n", dim("…"), s.Records)
	})
	if err != nil {
		errorf("%v", err)
	}
	searched.Next = "" // the next page belongs to the filter, and this command makes a new one each time
	renderAnswer(os.Stdout, outFmt, understood, rows, searched)
}

func renderAnswer(w io.Writer, format OutputFormat, understood aiengine.SearchQuestion, rows []any, searched core.Searched) {
	switch {
	case format == FormatJSON:
		printJSON(w, map[string]any{"understood": understood, understood.LookIn: rows, "total": len(rows), "searched": searched})
	case understood.LookIn == "events":
		renderEvents(w, format, rows, searched)
	case format == FormatTable:
		renderAlertReport(w, format, map[string]any{"ungrouped_total": len(rows)}, groupAlerts(rows))
		fmt.Fprintln(w, searchNote(searched, "alerts"))
	default:
		renderAlertReport(w, format, nil, rows)
	}
}

// filterInWords is "events, since 2027-01-01 08:00, user alice".
func filterInWords(q aiengine.SearchQuestion) string {
	words := oneLine(q.LookIn)
	for _, name := range core.SearchParams() {
		value, found := q.Filters[name]
		if !found {
			continue
		}
		if t, err := time.Parse(time.RFC3339, value); err == nil {
			value = t.Local().Format("2006-01-02 15:04")
		}
		words += ", " + strings.ReplaceAll(name, "_", " ") + " " + oneLine(value)
	}
	return words
}

func printAskPrompt(w io.Writer, out aiengine.SearchQuestion) {
	fmt.Fprintf(w, "%s\n\n", bold("Nothing was sent. This is what would be sent."))
	fmt.Fprintf(w, "  %-10s %s\n", "To:", oneLine(out.Destination))
	fmt.Fprintf(w, "  %-10s %s\n", "Model:", explainedBy(aiengine.Explanation{Model: out.Model, Connection: out.Connection, Cloud: out.Cloud}))
	if len(out.Names) > 0 {
		fmt.Fprintf(w, "\nPlaceholders. The real names stay on this computer.\n")
		for _, name := range slices.Sorted(maps.Keys(out.Names)) {
			fmt.Fprintf(w, "  %-20s %s\n", name, oneLine(out.Names[name]))
		}
	}
	if out.Cloud {
		fmt.Fprintf(w, "\nA name that 1-SEC has not seen in an alert goes out as you typed it. To hide it, put it in double quotes.\n")
	}
	fmt.Fprintf(w, "\nThe exact body of the request:\n%s\n", out.Request)
}
