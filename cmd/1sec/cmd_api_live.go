package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/apifortress"
)

// The tokens of the test users come from here, so that they never stand in a
// list of processes or in the history of a shell.
const (
	apiTestToken      = "ONESEC_API_TEST_TOKEN"       // #nosec G101 -- the name of a variable
	apiTestOtherToken = "ONESEC_API_TEST_OTHER_TOKEN" // #nosec G101 -- the name of a variable
)

// namedValues is an option of the form name=value that can be repeated.
type namedValues map[string]string

func (v namedValues) String() string { return "" }
func (v namedValues) Set(s string) error {
	name, value, ok := strings.Cut(s, "=")
	if name = strings.TrimSpace(name); !ok || name == "" || value == "" {
		return errors.New("write it as name=value")
	}
	if old, twice := v[name]; twice && old != value {
		return fmt.Errorf("%q has two values", name)
	}
	v[name] = value
	return nil
}

// apiTest asks the user's own application questions that only read.
func apiTest(args []string, out, notes io.Writer) (int, error) {
	fs := flag.NewFlagSet("api test", flag.ContinueOnError)
	fs.SetOutput(notes)
	o := apifortress.LiveOptions{Values: namedValues{}, Records: namedValues{}, Agent: "1sec-api-test/" + version}
	var skip commaList
	fs.StringVar(&o.Address, "url", "", "Address of your application; nothing else is asked")
	fs.BoolVar(&o.DryRun, "dry-run", false, "Show what would be asked, and send nothing")
	fs.Var(namedValues(o.Values), "value", "Value of a parameter, as name=value; can be repeated")
	fs.Var(namedValues(o.Records), "record", "The same, for a record that only the first test user may read")
	fs.Var(&skip, "skip", "Path of the file to leave out; a * at the end stands for the rest")
	fs.Float64Var(&o.Rate, "rate", 2, "Requests per second, at most 10")
	fs.IntVar(&o.MaxRequests, "max-requests", 500, "Stop after this many requests, at most 5000")
	fs.DurationVar(&o.MaxTime, "max-time", 10*time.Minute, "Stop after this time, at most 1h")
	caFile := fs.String("ca-file", "", "PEM file with the issuers to trust instead of the list of this computer")
	asJSON := fs.Bool("json", false, "Output as JSON")
	var files []string
	for {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			return 0, nil
		} else if err != nil {
			return scanError, err
		}
		if args = fs.Args(); len(args) == 0 {
			break
		}
		files, args = append(files, args[0]), args[1:]
	}
	switch {
	case len(files) != 1 || o.Address == "":
		return scanError, errors.New("usage: 1sec api test <openapi file> --url <address of your application>")
	case !(o.Rate > 0 && o.Rate <= 10):
		return scanError, errors.New("--rate is a number above 0 and up to 10")
	case o.MaxRequests < 1 || o.MaxRequests > 5000:
		return scanError, errors.New("--max-requests is a number from 1 to 5000")
	case o.MaxTime < time.Second || o.MaxTime > time.Hour:
		return scanError, errors.New("--max-time is a time from 1s to 1h")
	}
	for name := range o.Records {
		if _, twice := o.Values[name]; twice {
			return scanError, fmt.Errorf("%q stands in --value and in --record", name)
		}
	}
	if *caFile != "" {
		data, err := readBoundedFile(*caFile, 1<<20)
		if err != nil {
			return scanError, fmt.Errorf("--ca-file: %w", err)
		}
		if o.Roots = x509.NewCertPool(); !o.Roots.AppendCertsFromPEM(data) {
			return scanError, errors.New("--ca-file holds no certificate")
		}
	}
	o.Skip, o.Token, o.OtherToken = skip, strings.TrimSpace(os.Getenv(apiTestToken)), strings.TrimSpace(os.Getenv(apiTestOtherToken))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	report, err := apifortress.TestLive(ctx, files[0], o)
	if err != nil {
		return scanError, err
	}
	if *asJSON {
		printJSON(out, report)
	} else {
		writeAPITest(out, report)
	}
	open, protected := report.Open()
	switch {
	case o.DryRun:
		return scanGood, nil
	case len(report.Findings) > 0:
		return 1, nil
	case open > 0 || !protected:
		return scanUnknown, nil
	}
	return scanGood, nil
}

func writeAPITest(w io.Writer, r apifortress.LiveReport) {
	line := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	if r.DryRun {
		line("%s with %s: at most %d requests. Nothing was sent.\n", bold(r.Address), core.PlainText(r.File, 200), r.Planned)
	} else {
		line("%s with %s: %d requests, and each of them only read.\n", bold(r.Address), core.PlainText(r.File, 200), r.Requests)
	}
	for _, f := range r.Findings {
		line("%-7s %s\n        %s %s", f.Level, core.PlainText(f.Where, 200), core.PlainText(f.Text, 600), f.Advice)
	}
	if len(r.Findings) > 0 {
		line("")
	}
	fine := 0
	list := func(title, result string) {
		first := true
		for _, route := range r.Routes {
			var reasons []string
			asks := map[string][]string{}
			for _, q := range route.Questions {
				if q.Result != result {
					continue
				}
				if asks[q.Why] == nil {
					reasons = append(reasons, q.Why)
				}
				asks[q.Why] = append(asks[q.Why], q.Ask)
			}
			for _, why := range reasons {
				if first {
					line("%s", bold(title))
					first = false
				}
				text := strings.Join(asks[why], ", ")
				if why != "" {
					text += ": " + why
				}
				path := route.Path
				if result == apifortress.LivePlanned {
					path = route.Asked
				}
				line("  %-4s %s\n       %s", route.Method, core.PlainText(path, 200), core.PlainText(text, 400))
			}
		}
		if !first {
			line("")
		}
	}
	list("Would be asked", apifortress.LivePlanned)
	list("Not clear, decide yourself", apifortress.LiveUnclear)
	list("Not tested", apifortress.LiveNotTested)
	for _, route := range r.Routes {
		for _, q := range route.Questions {
			if q.Result == apifortress.LiveFine {
				fine++
			}
		}
	}
	if r.Writing > 0 {
		line("%d operations of the file write or delete. This command never asks them.", r.Writing)
	}
	for _, note := range r.Notes {
		line("%s", note)
	}
	if !r.DryRun {
		line("%d findings, %d questions with a good answer. This is no proof that the API is safe.", len(r.Findings), fine)
	}
}
