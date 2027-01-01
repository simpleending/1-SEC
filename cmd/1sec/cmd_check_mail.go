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
	"github.com/1sec-project/1sec/internal/mailfile"
	"github.com/1sec-project/1sec/internal/modules/deepfake"
)

// checkThing runs "1sec check mail PATH" and its relatives. It reports false
// when the arguments ask for the usual check of the setup.
func checkThing(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "mail":
		cmdCheckMail(args[1:])
	case "media":
		cmdCheckMedia(args[1:])
	case "domain":
		cmdCheckDomain(args[1:])
	case "directory":
		cmdCheckDirectory(args[1:])
	case "services":
		cmdCheckServices(args[1:])
	default:
		return false
	}
	return true
}

// thingFlags are the options that every one of these checks has.
type thingFlags struct {
	*flag.FlagSet
	config, format *string
	json           *bool
}

func newThingFlags(name string) thingFlags {
	fs := flag.NewFlagSet("check "+name, flag.ExitOnError)
	return thingFlags{fs, fs.String("config", "configs/default.yaml", "Config file path"),
		fs.String("format", "table", "Output format: table, json"), fs.Bool("json", false, "Output results as JSON")}
}

// read returns the one thing to check. Options may stand before or after it.
func (f thingFlags) read(args []string, usage string) (thing string, asJSON bool) {
	for f.Parse(args); f.NArg() > 0; f.Parse(args) {
		if thing != "" {
			errorf("give one at a time. Usage: %s", usage)
		}
		thing, args = f.Arg(0), f.Args()[1:]
	}
	if thing == "" {
		errorf("usage: %s", usage)
	}
	switch strings.ToLower(*f.format) {
	case "table", "json":
	default:
		errorf("--format is table or json here")
	}
	return thing, *f.json || strings.EqualFold(*f.format, "json")
}

// shieldSettings reads the settings of the module. Without a settings file the
// built-in ones are used, unless the person named a file.
func (f thingFlags) shieldSettings() map[string]any {
	path := envConfig(*f.config)
	if _, err := os.Stat(path); err != nil && path == "configs/default.yaml" {
		return map[string]any{}
	}
	cfg, err := core.LoadConfig(path)
	if err != nil {
		errorf("loading config: %v", err)
	}
	settings := maps.Clone(cfg.GetModuleSettings(deepfake.ModuleName))
	if settings == nil {
		settings = map[string]any{}
	}
	return settings
}

// mailFinding leaves out the subject and the text, which are private.
type mailFinding struct {
	File      string       `json:"file"`
	Number    int          `json:"number,omitempty"`
	Sender    string       `json:"sender,omitempty"`
	Recipient string       `json:"recipient_domain,omitempty"`
	Checked   string       `json:"sender_check"`
	Findings  []mailReason `json:"findings"`
	Gaps      []string     `json:"not_read,omitempty"`
	Error     string       `json:"error,omitempty"`
}

type mailReason struct {
	Severity string `json:"severity"`
	Type     string `json:"type"`
	Title    string `json:"title"`
	Reason   string `json:"reason"`
}

type mailReport struct {
	Messages int           `json:"messages"`
	Look     int           `json:"need_a_look"`
	Failed   int           `json:"not_readable"`
	Partly   int           `json:"read_in_part"`
	Omitted  int           `json:"omitted"`
	Results  []mailFinding `json:"results"`
}

func cmdCheckMail(args []string) {
	f := newThingFlags("mail")
	servers := f.String("server", "", "Your own mail servers, separated by commas")
	path, asJSON := f.read(args, "1sec check mail <file or folder> [--server mx.company.example]")
	settings := f.shieldSettings()
	if *servers != "" {
		block, _ := settings["mail"].(map[string]any)
		if block = maps.Clone(block); block == nil {
			block = map[string]any{}
		}
		list := []any{}
		for name := range strings.SplitSeq(*servers, ",") {
			list = append(list, strings.TrimSpace(name))
		}
		block["servers"] = list
		settings["mail"] = block
	}
	report, err := checkMail(path, settings)
	if err != nil {
		errorf("%v", err)
	}
	writeMailReport(os.Stdout, report, asJSON)
	if report.Look > 0 || report.Failed > 0 {
		os.Exit(1)
	}
}

const maxMailResults = 1000

func checkMail(path string, settings map[string]any) (*mailReport, error) {
	judge, err := deepfake.NewJudge(settings)
	if err != nil {
		return nil, err
	}
	defer judge.Close()
	report := &mailReport{Results: []mailFinding{}}
	err = mailfile.Walk(path, func(r mailfile.Result) bool {
		found := mailFinding{File: core.PlainText(r.File, 1000), Number: r.Number, Findings: []mailReason{}, Checked: "unknown"}
		look := false
		if r.Err != nil {
			report.Failed++
			found.Error = core.PlainText(r.Err.Error(), 500)
		} else {
			report.Messages++
			details := r.Message.Event.Details
			found.Sender = core.PlainText(fmt.Sprint(details["sender"]), 300)
			if recipient := fmt.Sprint(details["recipient"]); strings.Contains(recipient, "@") {
				found.Recipient = core.PlainText(strings.Trim(recipient[strings.LastIndex(recipient, "@")+1:], "> "), 253)
			}
			found.Gaps = r.Message.Gaps
			if n := r.Message.Pictures; n > 0 {
				found.Gaps = append(found.Gaps, fmt.Sprintf("%d pictures: too large or broken to look for a QR code, or with a code that could not be read", n))
			}
			if len(found.Gaps) > 0 {
				report.Partly++
			}
			found.Checked = judge.Sender(r.Message.Event)
			for _, a := range judge.Mail(r.Message.Event) {
				look = look || a.Severity >= core.SeverityMedium
				found.Findings = append(found.Findings, mailReason{a.Severity.String(), a.Type, a.Title, core.PlainText(a.Description, 1000)})
			}
		}
		if look {
			report.Look++
		}
		if len(report.Results) == maxMailResults {
			report.Omitted++
		} else {
			report.Results = append(report.Results, found)
		}
		return true
	})
	return report, err
}

func writeMailReport(w io.Writer, report *mailReport, asJSON bool) {
	if asJSON {
		data, _ := json.MarshalIndent(report, "", "  ")
		fmt.Fprintln(w, string(data))
		return
	}
	for _, r := range report.Results {
		if len(r.Findings) == 0 && len(r.Gaps) == 0 && r.Error == "" && report.Messages > 1 {
			continue
		}
		name := r.File
		if r.Number > 0 {
			name += fmt.Sprintf(" (message %d)", r.Number)
		}
		fmt.Fprintf(w, "%s\n", bold(name))
		if r.Error != "" {
			fmt.Fprintf(w, "  %s  %s\n\n", red("NOT READABLE"), r.Error)
			continue
		}
		fmt.Fprintf(w, "  from %s\n  sender check by your mail server: %s\n", r.Sender, r.Checked)
		for _, reason := range r.Findings {
			color := yellow
			if slices.Contains([]string{"HIGH", "CRITICAL"}, reason.Severity) {
				color = red
			}
			fmt.Fprintf(w, "  %s  %s\n    %s\n", color(reason.Severity), reason.Title, reason.Reason)
		}
		for _, gap := range r.Gaps {
			fmt.Fprintf(w, "  %s  %s\n", yellow("NOT READ"), gap)
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "%d messages read, %d need a look, %d in part, %d not readable.\n", report.Messages, report.Look, report.Partly, report.Failed)
	if report.Omitted > 0 {
		fmt.Fprintf(w, "%d more results are counted but not listed.\n", report.Omitted)
	}
	fmt.Fprintln(w, "No finding does not prove that a message is honest.")
}
