package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const exceptionsPath = "/api/v1/alerts/exceptions"

type exceptionRow struct {
	core.AlertException
	Conditions []core.ExceptionCondition `json:"conditions"`
}

// apiOptions are the options of every command that talks to the engine.
type apiOptions struct {
	config, host, key, profile *string
	port                       *int
	timeout                    *time.Duration
}

func addAPIOptions(fs *flag.FlagSet) apiOptions {
	return apiOptions{
		config:  fs.String("config", "configs/default.yaml", "Config file path"),
		host:    fs.String("host", "", "API host override"),
		port:    fs.Int("port", 0, "API port override"),
		key:     fs.String("api-key", "", "API key for authentication"),
		profile: fs.String("profile", "", "Named profile to use"),
		timeout: fs.Duration("timeout", 5*time.Second, "Request timeout"),
	}
}

func (o apiOptions) connect() (base, key string) {
	config := resolveProfile(*o.profile, envConfig(*o.config))
	return apiBase(config, envHost(*o.host), envPort(*o.port)), resolveAPIKey(*o.key, config)
}

func cmdAlertsIgnore(args []string) {
	fs := flag.NewFlagSet("alerts-ignore", flag.ExitOnError)
	o := addAPIOptions(fs)
	life := fs.String("for", "30d", "How long, such as 30d or 12h (at most 365d)")
	reason := fs.String("reason", "", "Why these alerts are harmless (required)")
	by := fs.String("by", "", "Your name for the record (default: your login name; an operator key always uses its own name)")
	match := fs.String("match", "", "What must be the same: address, user, path, title (separate with commas)")
	network := fs.String("range", "", "A small network instead of the one address, such as 192.0.2.0/28")
	critical := fs.Bool("critical", false, "Also keep critical alerts quiet")
	risk := fs.Bool("accept-risk", false, "Accept that an outsider could make events that fit")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	parseAnywhere(fs, args)
	if fs.NArg() != 1 {
		errorf("one alert ID is required: 1sec alerts ignore ID --for 30d --reason \"nightly backup\"")
	}
	if strings.TrimSpace(*reason) == "" {
		errorf("--reason is required; write why these alerts are harmless")
	}
	if *by == "" {
		if who, err := user.Current(); err == nil {
			*by = who.Username
		}
	}
	request := core.ExceptionRequest{AlertID: fs.Arg(0), For: *life, Reason: *reason, Author: *by, Range: *network, IncludeCritical: *critical, AcceptRisk: *risk}
	for _, name := range strings.Split(*match, ",") {
		if name = strings.TrimSpace(name); name != "" {
			request.Match = append(request.Match, name)
		}
	}
	payload, _ := json.Marshal(request)
	base, key := o.connect()
	body, err := apiPost(base+exceptionsPath, payload, key, *o.timeout)
	var reply struct {
		exceptionRow
		Error     string `json:"error"`
		NeedsRisk bool   `json:"needs_accept_risk"`
	}
	_ = json.Unmarshal(body, &reply)
	if err != nil {
		if reply.NeedsRisk {
			printConditions(os.Stderr, reply.Conditions)
			errorf("nothing was changed: an outsider could make events that fit all of this. If that is fine, add --accept-risk")
		}
		if reply.Error != "" && !errors.Is(err, errNotAuthorized) {
			err = errors.New(reply.Error)
		}
		errorf("%v", err)
	}
	if *jsonOut {
		fmt.Println(string(body))
		return
	}
	if reply.ID == "" {
		errorf("the engine did not return the exception")
	}
	fmt.Printf("%s %s is active until %s. Alerts like this one are still saved and counted, but nobody gets a message and no response starts.\n\n",
		green("✓"), reply.ID, reply.ExpiresAt.Local().Format("2006-01-02 15:04"))
	printConditions(os.Stdout, reply.Conditions)
	fmt.Printf("\nTo end it earlier: 1sec alerts exceptions remove %s\n", reply.ID)
}

func printConditions(w io.Writer, conditions []core.ExceptionCondition) {
	fmt.Fprintln(w, "An alert must fit all of this:")
	for _, c := range conditions {
		who := "An outsider cannot choose this"
		if c.OutsiderCanChoose {
			who = "An outsider can choose this"
		}
		fmt.Fprintf(w, "  %-10s %s\n  %-10s %s: %s.\n", c.Name, core.PlainText(c.Value, 200), "", who, c.Why)
	}
}

func cmdAlertsExceptions(args []string) {
	if len(args) > 0 && args[0] == "remove" {
		removeException(args[1:])
		return
	}
	fs := flag.NewFlagSet("alerts-exceptions", flag.ExitOnError)
	o := addAPIOptions(fs)
	all := fs.Bool("all", false, "Also show the ended ones")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	parseFlags(fs, args)
	base, key := o.connect()
	body, err := apiGet(base+exceptionsPath, key, *o.timeout)
	if err != nil {
		errorf("%v", err)
	}
	if *jsonOut {
		fmt.Println(string(body))
		return
	}
	if err := renderExceptions(os.Stdout, body, *all); err != nil {
		errorf("%v", err)
	}
}

func renderExceptions(w io.Writer, body []byte, all bool) error {
	var reply struct {
		Status     *core.AlertExceptionsStatus `json:"status"`
		Exceptions []exceptionRow              `json:"exceptions"`
		Ended      []exceptionRow              `json:"ended"`
	}
	if err := json.Unmarshal(body, &reply); err != nil || reply.Status == nil {
		return errors.New("the engine did not return a list of exceptions")
	}
	if reply.Status.Problem != "" {
		fmt.Fprintf(w, "No exception is used, so every alert goes out: %s\n", core.PlainText(reply.Status.Problem, 400))
	} else if len(reply.Exceptions) == 0 {
		fmt.Fprintln(w, "No exception is active.")
	}
	day := func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }
	for _, e := range reply.Exceptions {
		fmt.Fprintf(w, "%s  until %s  %d alerts kept quiet", e.ID, day(e.ExpiresAt), e.Hits)
		if e.LastHit != nil {
			fmt.Fprintf(w, ", the last one %s", day(*e.LastHit))
		}
		fmt.Fprintf(w, "\n    %s\n    reason: %s (%s, %s)\n", exceptionAbout(e), core.PlainText(e.Reason, 300), core.PlainText(e.Author, 128), day(e.CreatedAt))
		if e.IncludeCritical {
			fmt.Fprintf(w, "    %s\n", yellow("covers critical alerts too"))
		}
		if e.RiskAccepted {
			fmt.Fprintf(w, "    %s\n", yellow("an outsider could make events that fit; somebody accepted this"))
		}
	}
	if !all {
		if len(reply.Ended) > 0 {
			fmt.Fprintf(w, "%d ended exceptions are not shown. To see them: --all\n", len(reply.Ended))
		}
		return nil
	}
	for _, e := range reply.Ended {
		how := "its time was over"
		if e.EndedBy != "" {
			how = "removed by " + core.PlainText(e.EndedBy, 128)
		}
		ended := e.ExpiresAt
		if e.EndedAt != nil {
			ended = *e.EndedAt
		}
		fmt.Fprintf(w, "%s  ended %s, %s  %d alerts kept quiet\n    %s\n    reason: %s (%s, %s)\n", e.ID, day(ended), how, e.Hits,
			exceptionAbout(e), core.PlainText(e.Reason, 300), core.PlainText(e.Author, 128), day(e.CreatedAt))
	}
	return nil
}

func exceptionAbout(e exceptionRow) string {
	parts := make([]string, len(e.Conditions))
	for i, c := range e.Conditions {
		parts[i] = c.Name + " " + core.PlainText(c.Value, 200)
	}
	return strings.Join(parts, ", ")
}

func removeException(args []string) {
	fs := flag.NewFlagSet("alerts-exceptions-remove", flag.ExitOnError)
	o := addAPIOptions(fs)
	parseAnywhere(fs, args)
	if fs.NArg() != 1 {
		errorf("one exception ID is required: 1sec alerts exceptions remove ex-0123456789")
	}
	base, key := o.connect()
	body, err := apiDelete(base+exceptionsPath+"/"+url.PathEscape(fs.Arg(0)), key, *o.timeout)
	if err != nil {
		errorf("%v", err)
	}
	var reply struct {
		Warning string `json:"warning"`
	}
	_ = json.Unmarshal(body, &reply)
	fmt.Printf("%s %s is removed. These alerts send messages again.\n", green("✓"), fs.Arg(0))
	if reply.Warning != "" {
		warnf("%s", reply.Warning)
	}
}

// offerException prints the exact command after a false alarm. It says nothing
// when the engine is older or an exception is not possible.
func offerException(w io.Writer, base, key, id string, timeout time.Duration) {
	body, err := apiGet(base+exceptionsPath+"?like="+url.QueryEscape(id), key, timeout)
	if err != nil {
		return
	}
	if command := exceptionOffer(body, id); command != "" {
		fmt.Fprintf(w, "%s\n", command)
	}
}

func exceptionOffer(body []byte, id string) string {
	var reply struct {
		Exception     exceptionRow `json:"exception"`
		Possible      bool         `json:"possible"`
		NeedsRisk     bool         `json:"needs_accept_risk"`
		NeedsCritical bool         `json:"needs_include_critical"`
	}
	if json.Unmarshal(body, &reply) != nil || !reply.Possible {
		return ""
	}
	command := "1sec alerts ignore " + id + " --for 30d --reason \"write why\""
	note := ""
	if reply.NeedsCritical {
		command += " --critical"
	}
	if reply.NeedsRisk {
		command += " --accept-risk"
		note = "\nCareful: an outsider could make events that fit this exception."
	}
	return "To keep alerts like this one quiet for 30 days:\n  " + command + "\nIt covers: " + exceptionAbout(reply.Exception) + note
}

// withoutExcepted hides the alerts that an exception keeps quiet.
func withoutExcepted(alerts []any) (shown []any, hidden int) {
	shown = make([]any, 0, len(alerts))
	for _, row := range alerts {
		if alertField(row.(map[string]any), "excepted_by") != "" {
			hidden++
			continue
		}
		shown = append(shown, row)
	}
	return shown, hidden
}

func exceptionStatusLine(status map[string]any) string {
	data, _ := json.Marshal(status["alert_exceptions"])
	var s *core.AlertExceptionsStatus
	if json.Unmarshal(data, &s) != nil || s == nil {
		return ""
	}
	if s.Problem != "" {
		return yellow("not used, every alert goes out: " + core.PlainText(s.Problem, 300))
	}
	if s.Active == 0 && s.EndedLast7Days == 0 {
		return "none"
	}
	line := fmt.Sprintf("%d active, %d alerts kept quiet", s.Active, s.KeptQuiet)
	if s.NextEnd != nil {
		line += ", next end " + s.NextEnd.Local().Format("2006-01-02 15:04")
	}
	if s.CoverCritical > 0 {
		line += fmt.Sprintf(", %d cover critical alerts", s.CoverCritical)
	}
	if s.EndedLast7Days > 0 {
		line += fmt.Sprintf(", %d ended in the last 7 days", s.EndedLast7Days)
	}
	return line
}
