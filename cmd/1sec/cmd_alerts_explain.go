package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/aiengine"
)

// cmdAlertsExplain asks the engine, because only the engine holds the key of a
// cloud model.
func cmdAlertsExplain(args []string) {
	explainOne("alert", "/api/v1/alerts/", args)
}

// explainOne asks about one alert or one incident.
func explainOne(kind, path string, args []string) {
	fs := flag.NewFlagSet(kind+"s-explain", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	host := fs.String("host", "", "API host override")
	port := fs.Int("port", 0, "API port override")
	apiKeyFlag := fs.String("api-key", "", "API key for authentication")
	showPrompt := fs.Bool("show-prompt", false, "Print exactly what would be sent to the model, and send nothing")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	timeout := fs.Duration("timeout", 11*time.Minute, "How long to wait for the engine; the model has its own timeout_seconds")
	profileFlag := fs.String("profile", "", "Named profile to use")
	parseAnywhere(fs, args)
	if fs.NArg() != 1 {
		errorf("one %s ID required. Usage: 1sec %ss explain <%s-id> [--show-prompt] [--json]", kind, kind, kind)
	}

	*configPath = resolveProfile(*profileFlag, envConfig(*configPath))
	base := apiBase(*configPath, envHost(*host), envPort(*port))
	address := base + path + url.PathEscape(fs.Arg(0)) + "/explain"
	out, body, err := askExplanation(address, resolveAPIKey(*apiKeyFlag, *configPath), *showPrompt, *timeout)
	if err != nil {
		errorf("%v", err)
	}
	failed := !out.Usable && out.Request == ""
	switch {
	case *jsonOut:
		fmt.Println(strings.TrimSpace(string(body)))
	case failed:
		errorf("%s", oneLine(out.Message))
	case *showPrompt:
		printExplainPrompt(os.Stdout, out)
	default:
		printExplanation(os.Stdout, out)
	}
	if failed {
		os.Exit(1)
	}
}

// askExplanation keeps the bytes as they are: the shown request must be exactly
// what would be sent.
func askExplanation(address, apiKey string, showPrompt bool, timeout time.Duration) (out aiengine.Explanation, body []byte, err error) {
	body, err = askModel(address, apiKey, map[string]any{"show_prompt": showPrompt}, timeout, &out)
	return out, body, err
}

// askModel lets the engine ask its model and reads the answer into out.
func askModel(address, apiKey string, question map[string]any, timeout time.Duration, out any) (body []byte, err error) {
	payload, _ := json.Marshal(question)
	req, err := http.NewRequest(http.MethodPost, address, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	authorize(req, apiKey)
	resp, err := core.NewAuthenticatedHTTPClient(timeout).Do(req)
	if err != nil {
		return nil, cannotConnect(address, err)
	}
	defer resp.Body.Close()
	if body, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20)); err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, notAuthorized(resp.StatusCode, printableJSON(body))
	}
	if resp.StatusCode != http.StatusOK {
		var reply struct{ Error string }
		if json.Unmarshal(body, &reply) != nil || reply.Error == "" {
			reply.Error = fmt.Sprintf("the engine answered with HTTP %d; an engine older than this command does not know it", resp.StatusCode)
		}
		return nil, fmt.Errorf("%s", oneLine(reply.Error))
	}
	if err = json.Unmarshal(body, out); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}
	return body, nil
}

func explainedBy(out aiengine.Explanation) string {
	where := "on this computer"
	if out.Cloud {
		where = "in the cloud"
	}
	return fmt.Sprintf("%s (%s, %s)", oneLine(out.Model), oneLine(out.Connection), where)
}

func printExplanation(w io.Writer, out aiengine.Explanation) {
	fmt.Fprintf(w, "%s\n%s\n\n", bold("AI opinion, not checked"), oneLine(out.Note))
	kind, title, severity, status := "Alert:", out.AlertTitle, out.AlertSeverity, out.AlertStatus
	if i := out.Incident; i != nil {
		kind, title, severity, status = "Incident:", i.Title, i.Severity, fmt.Sprintf("%s, %d alerts", i.State, i.Alerts)
	}
	fmt.Fprintf(w, "  %-10s %s\n", kind, oneLine(title))
	fmt.Fprintf(w, "  %-10s %s, as 1-SEC rated it\n", "Severity:", oneLine(severity))
	fmt.Fprintf(w, "  %-10s %s\n", "Status:", oneLine(status))
	fmt.Fprintf(w, "  %-10s %s\n\n", "Model:", explainedBy(out))
	verdict := map[string]string{"likely_real": "likely real", "likely_harmless": "likely harmless"}[out.Verdict]
	if verdict == "" {
		verdict = "not enough data"
	}
	fmt.Fprintf(w, "The model says: %s\n%s\n", bold(verdict), oneLine(out.Summary))
	if len(out.Reasons) > 0 {
		fmt.Fprintf(w, "\nReasons, with the numbers of the evidence\n")
		for _, r := range out.Reasons {
			fmt.Fprintf(w, "  - %s %s\n", oneLine(r.Text), strings.ReplaceAll(fmt.Sprint(r.Evidence), " ", ", "))
		}
	}
	if len(out.NextSteps) > 0 {
		fmt.Fprintf(w, "\nWhat it would look at next\n")
		for _, step := range out.NextSteps {
			fmt.Fprintf(w, "  - %s\n", oneLine(step))
		}
	}
	printExplainEvidence(w, out)
}

func printExplainEvidence(w io.Writer, out aiengine.Explanation) {
	fmt.Fprintf(w, "\nEvidence\n")
	for _, e := range out.Evidence {
		times := ""
		if e.Times > 1 {
			times = fmt.Sprintf(", %d times", e.Times)
		}
		fmt.Fprintf(w, "  [%d] %s  %s  %s (%s%s)\n", e.Number, e.Time.Local().Format("2006-01-02 15:04:05"), oneLine(e.Severity), oneLine(e.Title), oneLine(e.What), times)
	}
	notes := make([]string, 0, 4)
	for _, remark := range out.Remarks {
		notes = append(notes, oneLine(remark))
	}
	if out.Dropped > 0 {
		notes = append(notes, fmt.Sprintf("%d reason(s) of the model named evidence that does not exist, or none. They are left out.", out.Dropped))
	}
	if out.LeftOut > 0 {
		more := "%d more related alert(s) did not fit."
		if out.Incident != nil {
			more = "%d more alert(s) of this incident did not fit, so the model does not know them."
		}
		notes = append(notes, fmt.Sprintf(more, out.LeftOut))
	}
	if out.Request != "" && out.Orders > 0 {
		notes = append(notes, fmt.Sprintf("%d text(s) read like an order to an AI and are left out.", out.Orders))
	}
	if len(notes) > 0 {
		fmt.Fprintf(w, "\nNotes\n")
		for _, note := range notes {
			fmt.Fprintf(w, "  - %s\n", note)
		}
	}
}

func printExplainPrompt(w io.Writer, out aiengine.Explanation) {
	fmt.Fprintf(w, "%s\n\n", bold("Nothing was sent. This is what would be sent."))
	fmt.Fprintf(w, "  %-10s %s\n", "To:", oneLine(out.Destination))
	fmt.Fprintf(w, "  %-10s %s\n", "Model:", explainedBy(out))
	printExplainEvidence(w, out)
	if len(out.Names) > 0 {
		fmt.Fprintf(w, "\nPlaceholders. The real names stay on this computer.\n")
		for _, name := range slices.Sorted(maps.Keys(out.Names)) {
			fmt.Fprintf(w, "  %-20s %s\n", name, oneLine(out.Names[name]))
		}
	}
	if out.Cloud {
		about := "alert"
		if out.Incident != nil {
			about = "incident"
		}
		fmt.Fprintf(w, "\nBefore it, 1-SEC asks the provider about the key and the model. That holds nothing about the %s.\n", about)
	}
	// JSON has no raw control characters, and the evidence lost the invisible ones.
	fmt.Fprintf(w, "\nThe exact body of the request:\n%s\n", out.Request)
}
