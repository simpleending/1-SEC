package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/cryptoscan"
)

// cryptoChecks are the words after `1sec check` that this file answers.
var cryptoChecks = map[string]func([]string){"tls": cmdCheckTLS, "ssh": cmdCheckSSH, "crypto": cmdCheckCryptoFiles}

func cryptoCheck(args []string) bool {
	if len(args) == 0 || cryptoChecks[args[0]] == nil {
		return false
	}
	cryptoChecks[args[0]](args[1:])
	return true
}

func cmdCheckTLS(args []string) {
	fs := flag.NewFlagSet("check tls", flag.ExitOnError)
	starttls := fs.String("starttls", "", "Ask for TLS inside this protocol first: smtp, imap, pop3 or postgres")
	name := fs.String("name", "", "Name to ask for and to expect in the certificate, when it differs from HOST")
	caFile := fs.String("ca-file", "", "PEM file with the issuers to trust instead of the list of this computer")
	days := fs.Int("expiring-days", 30, "Report a certificate that runs out within this many days")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Same as --format json")
	hosts := parseMixedFlags(fs, args)
	outFmt := cryptoFormat(*format, *jsonOut)
	if len(hosts) == 0 {
		errorf("name the server, as in 1sec check tls www.example.com")
	}
	options := tlsOptions(*caFile, *days)
	options.Name = *name
	var targets []cryptoscan.Target
	for _, host := range hosts {
		if *starttls != "" {
			host = *starttls + "://" + host
		}
		targets = append(targets, cryptoTarget(host, 443))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var reports []cryptoscan.Report
	for _, t := range targets {
		reports = append(reports, cryptoscan.ScanTLS(ctx, t, options))
	}
	finishCryptoCheck(outFmt, reports)
}

func tlsOptions(caFile string, days int) cryptoscan.TLSOptions {
	if days < 1 || days > 365 {
		errorf("--expiring-days must be from 1 to 365")
	}
	o := cryptoscan.TLSOptions{ExpiringDays: days}
	if caFile != "" {
		roots, err := cryptoscan.ReadRoots(caFile)
		if err != nil {
			errorf("--ca-file: %v", err)
		}
		o.Roots, o.RootsFrom = roots, caFile
	}
	return o
}

func cryptoTarget(text string, port int) cryptoscan.Target {
	t, err := cryptoscan.ParseTarget(text, port)
	if err != nil {
		errorf("%v", err)
	}
	return t
}

func cryptoFormat(format string, jsonOut bool) OutputFormat {
	if jsonOut {
		format = "json"
	}
	if !slices.Contains([]string{"table", "json"}, strings.ToLower(strings.TrimSpace(format))) {
		errorf("--format is table or json")
	}
	return parseFormat(format)
}

func cmdCheckSSH(args []string) {
	fs := flag.NewFlagSet("check ssh", flag.ExitOnError)
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Same as --format json")
	hosts := parseMixedFlags(fs, args)
	outFmt := cryptoFormat(*format, *jsonOut)
	if len(hosts) == 0 {
		errorf("name the server, as in 1sec check ssh server1.example.com")
	}
	var targets []cryptoscan.Target
	for _, host := range hosts {
		targets = append(targets, cryptoTarget(host, 22))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var reports []cryptoscan.Report
	for _, t := range targets {
		reports = append(reports, cryptoscan.ScanSSH(ctx, t))
	}
	finishCryptoCheck(outFmt, reports)
}

func cmdCheckCryptoFiles(args []string) {
	fs := flag.NewFlagSet("check crypto", flag.ExitOnError)
	days := fs.Int("expiring-days", 30, "Report a certificate that runs out within this many days")
	format := fs.String("format", "table", "Output format: table, json")
	jsonOut := fs.Bool("json", false, "Same as --format json")
	paths := parseMixedFlags(fs, args)
	outFmt := cryptoFormat(*format, *jsonOut)
	if *days < 1 || *days > 365 {
		errorf("--expiring-days must be from 1 to 365")
	}
	if len(paths) == 0 {
		paths = cryptoscan.DefaultPaths()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	finishCryptoCheck(outFmt, []cryptoscan.Report{cryptoscan.ScanFiles(ctx, paths, cryptoscan.FileLimits{ExpiringDays: *days})})
}

// finishCryptoCheck ends with 1 when a check failed or a server gave no answer.
func finishCryptoCheck(outFmt OutputFormat, reports []cryptoscan.Report) {
	writeCryptoReports(os.Stdout, outFmt, reports)
	for _, r := range reports {
		if _, fail, _ := r.Count(); fail > 0 || !r.Reached() && r.Kind != "files" {
			os.Exit(1)
		}
	}
}

func writeCryptoReports(w io.Writer, outFmt OutputFormat, reports []cryptoscan.Report) {
	var pass, fail, unknown int
	for _, r := range reports {
		p, f, u := r.Count()
		pass, fail, unknown = pass+p, fail+f, unknown+u
	}
	if outFmt == FormatJSON {
		data, _ := json.MarshalIndent(map[string]any{
			"reports": reports, "summary": map[string]int{"pass": pass, "fail": fail, "unknown": unknown},
		}, "", "  ")
		fmt.Fprintln(w, string(data))
		return
	}
	for _, r := range reports {
		title := map[string]string{"tls": "TLS of ", "ssh": "SSH of ", "files": "Certificates, keys and server settings on "}[r.Kind] + r.Target
		fmt.Fprintf(w, "%s\n\n", bold(title))
		tbl := NewTable(w, "CHECK", "STATUS", "DETAIL")
		for _, f := range r.Findings {
			status := yellow("UNKNOWN")
			switch f.Status {
			case cryptoscan.Pass:
				status = green("PASS")
			case cryptoscan.Fail:
				status = red("FAIL " + f.Severity)
			}
			tbl.AddRow(f.ID, status, f.Detail)
		}
		tbl.Render()
		told := map[string]bool{}
		for _, f := range r.Findings {
			if f.Status == cryptoscan.Pass || f.Fix == "" || told[f.ID+f.Fix] {
				continue
			}
			if len(told) == 0 {
				fmt.Fprintf(w, "\n%s\n", bold("What to do"))
			}
			told[f.ID+f.Fix] = true
			fmt.Fprintf(w, "  %-22s %s\n", f.ID, f.Fix)
		}
		if len(r.Gaps) > 0 {
			fmt.Fprintf(w, "\n%s\n", bold("Not looked at"))
			for _, g := range r.Gaps {
				fmt.Fprintf(w, "  %s\n", g)
			}
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "%d pass, %d fail, %d unknown. Unknown is not a pass.\n", pass, fail, unknown)
}

// manyValues is an option that can be given more than once.
type manyValues []string

func (v *manyValues) String() string { return strings.Join(*v, ", ") }
func (v *manyValues) Set(s string) error {
	*v = append(*v, s)
	return nil
}

// cryptoExport answers `1sec export cbom` and `1sec export crypto-plan`.
func cryptoExport(args []string) bool {
	if len(args) == 0 || args[0] != "cbom" && args[0] != "crypto-plan" {
		return false
	}
	cmdExportCrypto(args[0], args[1:])
	return true
}

func cmdExportCrypto(what string, args []string) {
	fs := flag.NewFlagSet("export crypto", flag.ExitOnError)
	var tlsHosts, sshHosts, paths manyValues
	fs.Var(&tlsHosts, "tls", "Also look at this TLS server, as in www.example.com or smtp://mail.example.com; can be repeated")
	fs.Var(&sshHosts, "ssh", "Also look at this SSH server; can be repeated")
	fs.Var(&paths, "path", "Look at this file or folder instead of the usual ones; can be repeated")
	noFiles := fs.Bool("no-files", false, "Look at the named servers only")
	caFile := fs.String("ca-file", "", "PEM file with the issuers to trust instead of the list of this computer")
	format := fs.String("format", "table", "For crypto-plan: table or json. A CBOM is always CycloneDX JSON")
	output := fs.String("output", "", "Write to this file (default: stdout)")
	rules := fs.String("rules", "nist", "For crypto-plan: nist (NIST IR 8547) or cnsa2 (NSA CNSA 2.0, for US National Security Systems)")
	parseFlags(fs, args)
	outFmt := cryptoFormat(*format, false)
	plan, source := cryptoscan.Plan, cryptoscan.PlanSource
	switch *rules {
	case "nist":
	case "cnsa2":
		plan, source = cryptoscan.PlanCNSA, cryptoscan.CNSASource
	default:
		errorf("--rules must be nist or cnsa2")
	}
	if what == "cbom" && *rules != "nist" {
		errorf("--rules belongs to crypto-plan; an inventory has no rules")
	}
	if *noFiles && (len(paths) > 0 || len(tlsHosts)+len(sshHosts) == 0) {
		errorf("--no-files needs at least one --tls or --ssh server, and no --path")
	}
	options := tlsOptions(*caFile, 30)
	var servers []func(context.Context) cryptoscan.Report
	for _, h := range tlsHosts {
		t := cryptoTarget(h, 443)
		servers = append(servers, func(ctx context.Context) cryptoscan.Report { return cryptoscan.ScanTLS(ctx, t, options) })
	}
	for _, h := range sshHosts {
		t := cryptoTarget(h, 22)
		servers = append(servers, func(ctx context.Context) cryptoscan.Report { return cryptoscan.ScanSSH(ctx, t) })
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var reports []cryptoscan.Report
	for _, look := range servers {
		reports = append(reports, look(ctx))
	}
	if !*noFiles {
		if len(paths) == 0 {
			paths = cryptoscan.DefaultPaths()
		}
		reports = append(reports, cryptoscan.ScanFiles(ctx, paths, cryptoscan.FileLimits{}))
	}
	if ctx.Err() != nil {
		errorf("stopped, so nothing was written")
	}
	render := func(w io.Writer) { writeCryptoPlan(w, outFmt, plan(reports), source) }
	if what == "cbom" {
		data, err := cryptoscan.Bill(reports, version, time.Now())
		if err != nil {
			errorf("%v", err)
		}
		render = func(w io.Writer) { fmt.Fprintln(w, string(data)) }
	}
	if err := deliverBulkExport(*output, os.Stdout, render, createBulkExportTemp); err != nil {
		errorf("could not write the export: %v", err)
	}
	for _, r := range reports {
		if r.Kind != "files" && !r.Reached() {
			warnf("%s gave no answer, so nothing about it is in the export", r.Target)
		}
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(os.Stderr, "%s Written to %s\n", green("✓"), *output)
	}
}

func writeCryptoPlan(w io.Writer, outFmt OutputFormat, steps []cryptoscan.Step, source string) {
	if outFmt == FormatJSON {
		if steps == nil {
			steps = []cryptoscan.Step{}
		}
		data, _ := json.MarshalIndent(map[string]any{"steps": steps, "source": source}, "", "  ")
		fmt.Fprintln(w, string(data))
		return
	}
	fmt.Fprintf(w, "%s\n", bold("Migration plan for cryptography"))
	if len(steps) == 0 {
		fmt.Fprintln(w, "\nNothing was found that needs a change. This covers only what was looked at.")
	}
	for _, s := range steps {
		fmt.Fprintf(w, "\n%s\n  %s\n  When: %s\n", bold(fmt.Sprintf("%d. %s", s.Number, s.Title)), s.Why, s.When)
		for _, work := range s.Work {
			fmt.Fprintf(w, "  - %s\n", oneLine(work.What))
			if work.Do != "" {
				fmt.Fprintf(w, "    Do: %s\n", work.Do)
			}
			for _, p := range work.Places {
				fmt.Fprintf(w, "      %s\n", oneLine(p))
			}
			if work.More > 0 {
				fmt.Fprintf(w, "      and %d more\n", work.More)
			}
		}
	}
	fmt.Fprintf(w, "\n%s\n", source)
}

func cryptoCheckHelp(printHelp func(string, ...any) (int, error), bold func(string) string) {
	printHelp("\n%s\n\n", bold("TLS, SSH AND KEYS"))
	printHelp("  %-28s  %s\n", "1sec check tls HOST...", "Versions, ciphers, key exchange and certificate of a server")
	printHelp("  %-28s  %s\n", "1sec check ssh HOST...", "Algorithms that an SSH server offers, without a sign-in")
	printHelp("  %-28s  %s\n", "1sec check crypto [PATH...]", "Certificates, keys and TLS settings in files (default: the usual folders)")
	printHelp("\nOnly the servers that you name are contacted. Check only servers that you may check.\n")
	printHelp("HOST can have a port. For mail and databases use smtp://, imap://, pop3:// or postgres://.\n")
	printHelp("SSLv2, SSLv3 and some old ciphers cannot be tested. The result says so.\n")
	printHelp("Exit code 1 means a check failed, or a server gave no answer.\n\n")
	printHelp("  %-28s  %s\n", "--starttls <protocol>", "tls: smtp, imap, pop3 or postgres")
	printHelp("  %-28s  %s\n", "--name <name>", "tls: name to expect in the certificate, if not HOST")
	printHelp("  %-28s  %s\n", "--ca-file <file>", "tls: issuers to trust instead of the list of this computer")
	printHelp("  %-28s  %s\n", "--expiring-days <n>", "tls, crypto: report certificates that run out within n days (30), sooner for a short life")
	printHelp("\n  1sec check tls www.example.com\n")
	printHelp("  1sec check tls smtp://mail.example.com\n")
	printHelp("  1sec check ssh server1.example.com:2222 --json\n")
}

func cryptoExportHelp(printHelp func(string, ...any) (int, error), bold func(string) string) {
	printHelp("\n%s\n\n", bold("CRYPTOGRAPHY INVENTORY AND PLAN"))
	printHelp("  %-28s  %s\n", "1sec export cbom", "List certificates, keys and algorithms as CycloneDX 1.6 JSON")
	printHelp("  %-28s  %s\n", "1sec export crypto-plan", "What to change first, with the dates of NIST IR 8547")
	printHelp("\nBoth look at the usual folders of this computer and the servers that you name.\n\n")
	printHelp("  %-28s  %s\n", "--tls <host>", "Also look at this TLS server (can be repeated)")
	printHelp("  %-28s  %s\n", "--ssh <host>", "Also look at this SSH server (can be repeated)")
	printHelp("  %-28s  %s\n", "--path <path>", "Look here instead of the usual folders (can be repeated)")
	printHelp("  %-28s  %s\n", "--no-files", "Look at the named servers only")
	printHelp("  %-28s  %s\n", "--ca-file <file>", "Issuers to trust instead of the list of this computer")
	printHelp("  %-28s  %s\n", "--rules <name>", "crypto-plan: nist (default), or cnsa2 for US National Security Systems")
	printHelp("\n  1sec export cbom --tls www.example.com --output cbom.json\n")
}
