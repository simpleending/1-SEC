package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/1sec-project/1sec/internal/cryptoscan"
	"github.com/1sec-project/1sec/internal/directorycheck"
	"github.com/1sec-project/1sec/internal/filecheck"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

const (
	directoryUsage    = "1sec check directory <domain controller> --user <name> | --ldif <file>"
	directoryPassword = "ONESEC_LDAP_PASSWORD" // #nosec G101 -- the name of a variable, no password
)

// cmdCheckDirectory reads the settings of an Active Directory. It changes nothing.
func cmdCheckDirectory(args []string) {
	fs := flag.NewFlagSet("check directory", flag.ExitOnError)
	user := fs.String("user", "", "Account that reads, such as CORP\\reader or reader@corp.example")
	ldif := fs.String("ldif", "", "Read this LDIF export instead of a server")
	starttls := fs.Bool("starttls", false, "Use port 389 and turn on TLS there, instead of LDAPS on port 636")
	caFile := fs.String("ca-file", "", "PEM file with the issuers to trust instead of the list of this computer")
	base := fs.String("base", "", "Read this domain, such as DC=corp,DC=example")
	ordinary := fs.Bool("ordinary", false, "Also name ordinary accounts that nobody uses or whose password never expires")
	format := fs.String("format", "table", "Output format: table, json, csv, html")
	jsonOut := fs.Bool("json", false, "Same as --format json")
	servers := parseMixedFlags(fs, args)
	kind := strings.ToLower(strings.TrimSpace(*format))
	if *jsonOut {
		kind = "json"
	}
	if !slices.Contains([]string{"table", "json", "csv", "html"}, kind) {
		errorf("--format of check directory is table, json, csv or html")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()

	var directory *directorycheck.Directory
	var err error
	if *ldif != "" {
		if len(servers) > 0 || *user != "" || *starttls || *caFile != "" || *base != "" {
			errorf("--ldif runs without a server and its options")
		}
		directory, err = directorycheck.ReadExport(*ldif)
	} else {
		if len(servers) != 1 || *user == "" {
			errorf("usage: %s", directoryUsage)
		}
		server := directorycheck.Server{Address: servers[0], StartTLS: *starttls, User: *user, Base: *base}
		if *caFile != "" {
			if server.Roots, err = cryptoscan.ReadRoots(*caFile); err != nil {
				errorf("--ca-file: %v", err)
			}
		}
		if server.Password = os.Getenv(directoryPassword); server.Password == "" {
			if server.Password, err = askPassword("Password of " + oneLine(*user) + " (not shown): "); err != nil {
				errorf("%v", err)
			}
		}
		directory, err = directorycheck.Read(ctx, server)
	}
	if err != nil {
		errorf("%s", oneLine(err.Error()))
	}
	directory.Ordinary = *ordinary
	results := directory.Run(time.Now())
	if err := writeDirectory(os.Stdout, kind, directory, results); err != nil {
		errorf("%v", err)
	}
	if directoryCounts(results).Fail > 0 {
		cancel()
		os.Exit(1)
	}
}

func askPassword(prompt string) (string, error) {
	restore, err := openConsoleTerminal()
	if err != nil {
		return "", fmt.Errorf("put the password into the variable %s, or run this in a terminal without sending the output to a file", directoryPassword)
	}
	defer func() { restore(); fmt.Fprintln(os.Stderr) }()
	fmt.Fprint(os.Stderr, prompt)
	return readPassword(os.Stdin)
}

// readPassword reads up to Enter from a terminal that does nothing by itself.
func readPassword(r io.Reader) (string, error) {
	var typed []byte
	for in := bufio.NewReader(r); ; {
		b, err := in.ReadByte()
		if err != nil {
			return "", errors.New("no password was typed")
		}
		switch b {
		case '\r', '\n':
			if len(typed) == 0 {
				return "", errors.New("no password was typed")
			}
			return string(typed), nil
		case 3, 4, 27: // Ctrl+C, Ctrl+D, Escape
			return "", errors.New("stopped")
		case 8, 127: // Backspace takes a whole letter
			if len(typed) > 0 {
				_, size := utf8.DecodeLastRune(typed)
				typed = typed[:len(typed)-size]
			}
		default:
			if typed = append(typed, b); len(typed) > 1024 {
				return "", errors.New("the password is too long")
			}
		}
	}
}

func directoryCounts(results []directorycheck.Result) hostcheck.Summary {
	plain := make([]hostcheck.Result, len(results))
	for i, r := range results {
		plain[i] = r.Result
	}
	return hostcheck.Summarize(plain)
}

func writeDirectory(w io.Writer, format string, d *directorycheck.Directory, results []directorycheck.Result) error {
	s := directoryCounts(results)
	title := "Settings of the directory " + oneLine(cmp.Or(d.Name, d.Source))
	switch format {
	case "json":
		data, err := json.MarshalIndent(map[string]any{
			"directory": d.Name, "source": d.Source, "checks": results, "total": len(results), "summary": s, "notes": append([]string{}, d.Notes...),
		}, "", "  ")
		if err == nil {
			_, err = fmt.Fprintln(w, string(data))
		}
		return err
	case "csv", "html":
		out := checkReport{Title: title, Notes: d.Notes, ByCheck: true, Counts: filecheck.Counts{Pass: s.Pass, Fail: s.Fail, Unknown: s.Unknown}}
		for _, r := range results {
			if r.Status == hostcheck.Pass {
				out.Passed = append(out.Passed, r.ID+": "+r.Title)
				continue
			}
			row := checkReportRow{Status: r.Status, Check: r.ID, Title: r.Title, Detail: r.Detail, Fix: r.Fix}
			if r.Total > 1 {
				row.Resource = strings.Join(r.Accounts, ", ")
			}
			out.Rows = append(out.Rows, row)
		}
		return writeCheckReport(w, format, out)
	}
	fmt.Fprintf(w, "%s %s (nothing is changed)\n\n", bold("🔍"), title)
	tbl := NewTable(w, "CHECK", "STATUS", "DETAIL")
	for _, r := range results {
		status := yellow("UNKNOWN")
		switch r.Status {
		case hostcheck.Pass:
			status = green("PASS")
		case hostcheck.Fail:
			status = red("FAIL")
		}
		tbl.AddRow(r.ID, status, oneLine(r.Detail))
	}
	tbl.Render()
	if s.Fail > 0 {
		fmt.Fprintf(w, "\n%s\n", bold("What to change"))
		for _, r := range results {
			if r.Status == hostcheck.Fail {
				fmt.Fprintf(w, "  %-27s %s\n", r.ID, r.Fix)
			}
		}
	}
	for _, note := range d.Notes {
		fmt.Fprintf(w, "\nNote: %s\n", oneLine(note))
	}
	fmt.Fprintf(w, "\n%d pass, %d fail, %d unknown. Unknown is not a pass. Use --json for all names.\n", s.Pass, s.Fail, s.Unknown)
	fmt.Fprintln(w, "These checks cover common settings only. A pass does not mean that the directory is secure.")
	return nil
}
