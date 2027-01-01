package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/maildomain"
)

var (
	mailDomainName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
	selectorName   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,80}[A-Za-z0-9])?$`)
)

const domainUsage = "1sec check domain <name> [--selector s1,s2] [--no-look-alikes] [--age] | --list-names | --report <file or folder> | --certificates [--remember <file>]"

// cmdCheckDomain says what the records of a mail domain let others do. It is
// the only one of these checks that asks DNS, the registry with --age, and the
// public lists of certificates with --certificates.
func cmdCheckDomain(args []string) {
	f := newThingFlags("domain")
	selectors := f.String("selector", "", "Names of your DKIM keys, separated by commas")
	noNames := f.Bool("no-look-alikes", false, "Do not ask for look-alike names")
	age := f.Bool("age", false, "Ask the registry when the name was registered")
	listNames := f.Bool("list-names", false, "Only list look-alike names, without asking DNS")
	reports := f.String("report", "", "Only sum up DMARC report files, without asking DNS")
	certificates := f.Bool("certificates", false, "Only list the certificates that issuers gave out for the name and below it")
	remember := f.String("remember", "", "With --certificates: file that holds what is known, to show only what is new")
	server := f.String("dns-server", "", "Ask this DNS server instead of the one of this computer (address, or address:port)")
	name, asJSON := f.read(args, domainUsage)
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if len(name) > maildomain.LongestName || !mailDomainName.MatchString(name) {
		errorf("give a domain name such as company.example, without an address or https://")
	}
	switch {
	case *remember != "" && !*certificates:
		errorf("use --remember together with --certificates")
	case *certificates && (*listNames || *reports != "" || *age || *selectors != "" || *noNames || *server != ""):
		errorf("--certificates works alone or with --remember")
	case *certificates:
		checkCertificates(name, *remember, asJSON)
		return
	case *listNames && *reports != "":
		errorf("use --list-names or --report, not both")
	case *listNames:
		writeNames(os.Stdout, maildomain.LookAlikes(name), asJSON)
		return
	case *reports != "":
		usage, err := maildomain.ReadReports(*reports, name)
		if err != nil {
			errorf("%v", err)
		}
		writeUsage(os.Stdout, usage, asJSON)
		if usage.Files == 0 {
			os.Exit(1)
		}
		return
	}
	o := maildomain.Options{SkipLookAlikes: *noNames, Allow: ownNames(f.shieldSettings())}
	for s := range strings.SplitSeq(*selectors, ",") {
		if s = strings.TrimSpace(s); s != "" {
			if !selectorName.MatchString(s) {
				errorf("--selector: %q is not the name of a DKIM key", s)
			}
			o.Selectors = append(o.Selectors, s)
		}
	}
	if *age {
		o.Ages = maildomain.NewAges()
	}
	dns, err := domainResolver(*server)
	if err != nil {
		errorf("%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	report := maildomain.Check(ctx, dns, name, o)
	writeDomain(os.Stdout, report, asJSON)
	if needsLook(report) {
		cancel()
		os.Exit(1)
	}
}

// needsLook is true for a weak record and when DNS did not say whether the
// records that protect the sender are good.
func needsLook(report *maildomain.Report) bool {
	for _, finding := range report.Findings {
		if finding.Level == maildomain.Weak || finding.Level == maildomain.Unknown && (finding.About == "SPF" || finding.About == "DMARC") {
			return true
		}
	}
	return false
}

// ownNames are the names in the settings that belong to the same owner.
func ownNames(settings map[string]any) (names []string) {
	block, _ := settings["mail"].(map[string]any)
	for _, list := range []any{settings["trusted_domains"], block["own_domains"]} {
		entries, _ := list.([]any)
		for _, entry := range entries {
			if name, ok := entry.(string); ok {
				names = append(names, name)
			}
		}
	}
	return names
}

func domainResolver(server string) (*net.Resolver, error) {
	if server == "" {
		return net.DefaultResolver, nil
	}
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		host, port = strings.Trim(server, "[]"), "53"
	}
	if net.ParseIP(host) == nil {
		return nil, fmt.Errorf("--dns-server: %q is not an address such as 192.0.2.53 or 192.0.2.53:5353", server)
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(host, port))
	}}, nil
}

func printJSON(w io.Writer, value any) {
	data, _ := json.MarshalIndent(value, "", "  ")
	fmt.Fprintln(w, string(data))
}

func writeNames(w io.Writer, names []maildomain.LookAlike, asJSON bool) {
	if asJSON {
		printJSON(w, names)
		return
	}
	for _, n := range names {
		fmt.Fprintf(w, "%-45s %s %s\n", n.Name, n.How, n.Seen)
	}
}

func writeDomain(w io.Writer, r *maildomain.Report, asJSON bool) {
	if asJSON {
		printJSON(w, r)
		return
	}
	fmt.Fprintf(w, "%s\n", bold(r.Domain))
	for _, f := range r.Findings {
		word := map[string]string{maildomain.Good: green("GOOD   "), maildomain.Weak: red("WEAK   "), maildomain.Note: yellow("NOTE   "), maildomain.Unknown: yellow("UNKNOWN")}[f.Level]
		fmt.Fprintf(w, "  %s  %-12s %s\n", word, f.About, f.Text)
	}
	if r.Asked == 0 {
		return
	}
	fmt.Fprintf(w, "\nLook-alike names that can receive mail: %d of %d asked\n", len(r.LookAlikes), r.Asked)
	for _, n := range r.LookAlikes {
		seen := ""
		if n.Seen != "" {
			seen = ", shown as " + n.Seen
		}
		fmt.Fprintf(w, "  %-40s %s%s, mail goes to %s\n", n.Name, n.How, seen, n.MailServer)
	}
	if r.NotAsked > 0 || r.Unanswered > 0 {
		fmt.Fprintf(w, "%d more names were not asked, %d gave no answer.\n", r.NotAsked, r.Unanswered)
	}
	if len(r.LookAlikes) > 0 {
		fmt.Fprintln(w, "Many of these belong to honest owners. Put your own names into trusted_domains.")
	}
}

func writeUsage(w io.Writer, u *maildomain.Usage, asJSON bool) {
	if asJSON {
		printJSON(w, u)
		return
	}
	fmt.Fprintf(w, "%s\n  %d messages from %s to %s, reported by %d receivers in %d files\n", bold(u.Domain), u.Messages, dashIfEmpty(u.From), dashIfEmpty(u.To), u.Senders, u.Files)
	fmt.Fprintf(w, "  %d passed, %d failed, and %d of those were delivered\n", u.Passed, u.Failed, u.Let)
	const most = 30
	for i, s := range u.Sources {
		if i == most {
			fmt.Fprintf(w, "  %d more servers. Use --json to see them.\n", len(u.Sources)-most)
			break
		}
		also := ""
		if s.DKIM != "" {
			also = ", signed by " + s.DKIM
		} else if s.SPF != "" {
			also = ", sent for " + s.SPF
		}
		fmt.Fprintf(w, "  %7d  %-39s as %s%s\n", s.Messages, s.Address, s.Header, also)
	}
	for _, text := range u.Skipped {
		fmt.Fprintf(w, "  %s  %s\n", yellow("NOT READ"), text)
	}
	if u.Failed > 0 {
		fmt.Fprintln(w, "\nA server that failed is a forger, a forwarder, or a service of yours that is not set up yet.")
	}
}

func dashIfEmpty(text string) string {
	if text == "" {
		return "-"
	}
	return text
}
