package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// searchOptions are the filters that events and alerts share.
type searchOptions struct {
	since, until, ip, user, kind, text, before *string
}

func addSearchOptions(fs *flag.FlagSet) searchOptions {
	return searchOptions{
		since:  fs.String("since", "", "Only after this: 24h, 7d, 2027-01-31 or 2027-01-31T08:00"),
		until:  fs.String("until", "", "Only before this, written like --since"),
		ip:     fs.String("ip", "", "Address or network, such as 192.0.2.7 or 192.0.2.0/24"),
		user:   fs.String("user", "", "Exact user name or user ID"),
		kind:   fs.String("type", "", "Exact type, such as login_failure"),
		text:   fs.String("text", "", "Text anywhere in the record"),
		before: fs.String("before", "", "Go on after the last page"),
	}
}

// query reads the times here, because a day means a day of this computer.
func (o searchOptions) query() (url.Values, error) {
	q := url.Values{}
	for name, value := range map[string]string{"since": *o.since, "until": *o.until} {
		t, err := core.ParseSearchTime(value, time.Now())
		if err != nil {
			return nil, fmt.Errorf("--%s: %w", name, err)
		}
		if !t.IsZero() {
			q.Set(name, t.UTC().Format(time.RFC3339))
		}
	}
	for name, value := range map[string]string{"ip": *o.ip, "user": *o.user, "type": *o.kind, "text": *o.text, "before": *o.before} {
		if value != "" {
			q.Set(name, value)
		}
	}
	return q, nil
}

const searchPageSize = 1000

var errOldEngine = errors.New("this engine cannot search yet; update it and restart it")

// searchPages asks until it has want records or the engine read everything.
func searchPages(get func(query string) ([]byte, error), kind string, q url.Values, want int, progress func(core.Searched)) ([]any, core.Searched, error) {
	rows := []any{}
	var all core.Searched
	for {
		q.Set("limit", fmt.Sprint(min(max(want-len(rows), 1), searchPageSize)))
		body, err := get(q.Encode())
		if err != nil {
			return nil, all, err
		}
		var reply map[string]json.RawMessage
		var page []any
		var s *core.Searched
		if json.Unmarshal(body, &reply) != nil || json.Unmarshal(reply["searched"], &s) != nil || s == nil {
			return nil, all, errOldEngine
		}
		if err := json.Unmarshal(reply[kind], &page); err != nil {
			return nil, all, errors.New("the engine did not return a list")
		}
		for _, row := range page {
			if _, ok := row.(map[string]any); !ok {
				return nil, all, errors.New("the engine returned a record that cannot be read")
			}
		}
		rows = append(rows, page...)
		all.Records += s.Records
		all.Bytes += s.Bytes
		if all.To == nil {
			all.To = s.To
		}
		if s.From != nil {
			all.From = s.From
		}
		all.Complete, all.Stopped, all.Next, all.Oldest = s.Complete, s.Stopped, s.Next, s.Oldest
		if s.Complete || len(rows) >= want {
			return rows, all, nil
		}
		if s.Next == "" || s.Next == q.Get("before") {
			return nil, all, errors.New("the engine did not say where the next page starts")
		}
		q.Set("before", s.Next)
		progress(all)
	}
}

// searchNote says what the answer stands for.
func searchNote(s core.Searched, kind string) string {
	day := func(t *time.Time) string { return t.Local().Format("2006-01-02 15:04") }
	note := fmt.Sprintf("Read %d %s", s.Records, kind)
	if s.From != nil && s.To != nil {
		note += fmt.Sprintf(" from %s to %s", day(s.From), day(s.To))
	}
	note += "."
	if !s.Complete && s.Next == "" {
		note += " There are older ones that were not read. To see more, raise --limit."
	} else if !s.Complete {
		note += " There are older ones that were not read. To go on, repeat the command with --before " + s.Next
	} else if s.Oldest != nil {
		note += " The store has nothing older than " + day(s.Oldest) + "."
	}
	return note
}

func cmdEventsSearch(args []string) {
	fs := flag.NewFlagSet("events-search", flag.ExitOnError)
	o := addAPIOptions(fs)
	*o.timeout = 20 * time.Second
	fs.Lookup("timeout").DefValue = "20s"
	s := addSearchOptions(fs)
	module := fs.String("module", "", "Exact module")
	severity := fs.String("severity", "", "Minimum severity: INFO, LOW, MEDIUM, HIGH, CRITICAL")
	limit := fs.Int("limit", 50, "Maximum events to show")
	format := fs.String("format", "table", "Output format: table, json, csv")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	output := fs.String("output", "", "Write output to file")
	parseFlags(fs, args)
	checkSeverity(*severity)
	if *limit < 1 || *limit > 100_000 {
		errorf("--limit must be between 1 and 100000")
	}
	if *jsonOut {
		*format = "json"
	}
	outFmt := parseFormat(*format)
	if outFmt == FormatSARIF {
		errorf("events have no SARIF form; use table, json or csv")
	}
	q, err := s.query()
	if err != nil {
		errorf("%v", err)
	}
	if *module != "" {
		q.Set("module", *module)
	}
	if *severity != "" {
		q.Set("min_severity", strings.ToUpper(*severity))
	}
	base, key := o.connect()
	rows, searched, err := searchPages(func(query string) ([]byte, error) {
		return apiGet(base+"/api/v1/events?"+query, key, *o.timeout)
	}, "events", q, *limit, func(s core.Searched) {
		fmt.Fprintf(os.Stderr, "%s %d events read, still looking\n", dim("…"), s.Records)
	})
	if err != nil {
		errorf("%v", err)
	}
	if err := deliverAlertReport(*output, false, func(w io.Writer) { renderEvents(w, outFmt, rows, searched) }); err != nil {
		errorf("writing the events: %v", err)
	}
}

func renderEvents(w io.Writer, format OutputFormat, rows []any, searched core.Searched) {
	text := func(event map[string]any, name string) string { return alertField(event, name) }
	switch format {
	case FormatJSON:
		data, _ := json.MarshalIndent(map[string]any{"events": rows, "total": len(rows), "searched": searched}, "", "  ")
		fmt.Fprintln(w, string(data))
		return
	case FormatCSV:
		table := make([][]string, 0, len(rows))
		for _, row := range rows {
			e := row.(map[string]any)
			table = append(table, []string{text(e, "stored_at"), text(e, "severity"), text(e, "module"), text(e, "type"), text(e, "source_ip"), eventUser(e), text(e, "summary"), text(e, "id")})
		}
		writeCSV(w, []string{"stored_at", "severity", "module", "type", "source_ip", "user", "summary", "id"}, table)
		return
	}
	if len(rows) == 0 {
		fmt.Fprintf(w, "%s No event fits.\n", dim("▸"))
	} else {
		table := NewTable(w, "TIME", "SEVERITY", "TYPE", "ADDRESS", "USER", "SUMMARY")
		for _, row := range rows {
			e := row.(map[string]any)
			at := text(e, "stored_at")
			if t, err := time.Parse(time.RFC3339, at); err == nil {
				at = t.Local().Format("2006-01-02 15:04:05")
			}
			table.AddRow(at, text(e, "severity"), text(e, "type"), text(e, "source_ip"), eventUser(e), core.PlainText(text(e, "summary"), 100))
		}
		table.Render()
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, searchNote(searched, "events"))
}

func eventUser(event map[string]any) string {
	details, _ := event["details"].(map[string]any)
	for _, name := range []string{"username", "user", "user_id", "account_id"} {
		if value := alertField(details, name); value != "" {
			return value
		}
	}
	return ""
}

// needsLocalKey is true for what the engine tells only its own user.
func needsLocalKey(req *http.Request) bool {
	return req.Method != http.MethodGet || req.URL.Path == "/api/v1/events"
}
