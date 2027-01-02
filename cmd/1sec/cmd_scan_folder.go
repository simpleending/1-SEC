package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/exposure"
	"github.com/1sec-project/1sec/internal/modules/supplychain"
)

// Exit codes of the folder scans. 1 stays the code for "it did not run".
const (
	scanClean     = 0
	scanFound     = 2
	scanUnchecked = 3
)

// scanLocal runs the scans that need no engine and end the program.
func scanLocal(args []string) bool {
	if len(args) == 0 {
		return false
	}
	var run func([]string, io.Writer, io.Writer) (int, error)
	switch args[0] {
	case "project":
		run = scanProject
	case "image":
		run = scanImage
	case "secrets":
		run = scanSecrets
	case "install":
		run = scanInstall
	default:
		return false
	}
	code, err := run(args[1:], os.Stdout, os.Stderr)
	if err != nil {
		errorf("%v", err)
	}
	os.Exit(code)
	return true
}

// commaList is an option that can be given several times or as "a,b".
type commaList []string

func (l *commaList) String() string { return strings.Join(*l, ",") }
func (l *commaList) Set(s string) error {
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*l = append(*l, part)
		}
	}
	return nil
}

// scanOptions are shared by the scans of a project and of an image.
type scanOptions struct {
	failOn, format, output, dataDir string
	update, allowUnchecked, skipDev bool
	usage                           func(*exposure.Report) error // set by --usage
	maxDays, minAge                 int
	sbom, sbomFile                  string
	licenses                        commaList
	showLicenses, askRegistries     bool
	folder                          string // with the installed packages, for their licences
	install                         bool   // nothing hostile or too new may pass, whatever failOn says
}

// register adds the options that scans of packages have in common.
func (o *scanOptions) register(fs *flag.FlagSet) {
	fs.StringVar(&o.failOn, "fail-on", "high", "Lowest severity that gives exit code 2")
	fs.StringVar(&o.format, "format", "table", "table, json or sarif")
	fs.BoolFunc("json", "Same as --format json", func(string) error { o.format = "json"; return nil })
	fs.StringVar(&o.output, "output", "", "Write the result to a file")
	fs.StringVar(&o.dataDir, "data-dir", "", "Folder of the fetched advisory data")
	fs.BoolVar(&o.update, "update", false, "Fetch the data that this project needs first")
	fs.IntVar(&o.maxDays, "max-data-days", 7, "Older data counts as not checked")
	fs.BoolVar(&o.allowUnchecked, "allow-unchecked", false, "Exit 0 although something was not checked")
	fs.BoolVar(&o.skipDev, "ignore-dev", false, "Packages only for development do not fail the scan")
	fs.StringVar(&o.sbom, "sbom", "", "Also write the list of packages: cyclonedx or spdx")
	fs.StringVar(&o.sbomFile, "sbom-file", "", "File for the list of packages")
	fs.IntVar(&o.minAge, "min-age-days", 0, "Ask npm, PyPI and RubyGems, and report releases younger than this")
	fs.Var(&o.licenses, "allow-licenses", "Licences that packages may have, such as MIT,Apache-2.0")
	fs.BoolVar(&o.showLicenses, "licenses", false, "Show the licences of the packages, also from installed copies")
	fs.BoolVar(&o.askRegistries, "ask-registries", false, "Ask the public registries for licences that are not known here")
}

func (o *scanOptions) check() error {
	if !slices.Contains([]string{"critical", "high", "medium", "low", "never"}, o.failOn) {
		return fmt.Errorf("--fail-on is critical, high, medium, low or never, not %q", o.failOn)
	}
	if !slices.Contains([]string{"table", "json", "sarif"}, o.format) {
		return fmt.Errorf("--format is table, json or sarif, not %q", o.format)
	}
	if (o.sbom != "") != (o.sbomFile != "") {
		return errors.New("--sbom and --sbom-file belong together")
	}
	if o.sbom != "" && o.sbom != exposure.SBOMCycloneDX && o.sbom != exposure.SBOMSPDX {
		return fmt.Errorf("--sbom is cyclonedx or spdx, not %q", o.sbom)
	}
	if o.maxDays < 1 || o.maxDays > 3650 {
		return errors.New("--max-data-days is a number from 1 to 3650")
	}
	if o.minAge < 0 || o.minAge > 365 {
		return errors.New("--min-age-days is a number from 1 to 365, or 0 to ask nobody")
	}
	if o.askRegistries && !o.showLicenses && len(o.licenses) == 0 {
		return errors.New("--ask-registries belongs to --licenses or --allow-licenses")
	}
	return nil
}

func scanProject(args []string, out, notes io.Writer) (int, error) {
	fs := flag.NewFlagSet("scan project", flag.ContinueOnError)
	fs.SetOutput(notes)
	var o scanOptions
	var exclude, owners commaList
	o.register(fs)
	fs.Var(&exclude, "exclude", "Folder or file below the project to leave out; can be repeated")
	fs.Var(&owners, "trusted-action-owners", "GitHub owners whose actions may be named by tag or branch")
	usage := fs.Bool("usage", false, "Say where your own source imports the packages with findings")
	calls := fs.String("govulncheck", "", "File written by govulncheck -format json, to say which weak Go functions are reached")
	target, err := oneTarget(fs, args, "a project folder, a lock file or an SBOM")
	if err != nil {
		return 1, err
	}
	if err := o.check(); err != nil {
		return 1, err
	}
	for _, name := range owners {
		if !supplychain.IsWorkflowOwner(name) {
			return 1, fmt.Errorf("%q is not a GitHub owner name", name)
		}
	}
	for i := range exclude {
		exclude[i] = strings.Trim(filepath.ToSlash(filepath.Clean(exclude[i])), "/")
	}
	project, err := exposure.ScanProject(target, exclude)
	if err != nil {
		return 1, err
	}
	if *usage || *calls != "" {
		var told []byte
		if *calls != "" {
			if told, err = readBoundedFile(*calls, maxCallFile); err != nil {
				return 1, fmt.Errorf("--govulncheck: %w", err)
			}
		}
		o.usage = func(r *exposure.Report) error {
			if *usage {
				if err := r.AddUses(target, exclude); err != nil {
					return err
				}
			}
			if *calls != "" {
				return r.AddGovulncheck(target, told)
			}
			return nil
		}
	}
	o.folder = target
	builds := reviewBuilds(project, owners)
	return finishScan(project, builds, o, out, notes)
}

func scanImage(args []string, out, notes io.Writer) (int, error) {
	fs := flag.NewFlagSet("scan image", flag.ContinueOnError)
	fs.SetOutput(notes)
	var o scanOptions
	o.register(fs)
	target, err := oneTarget(fs, args, "a file written by docker save")
	if err != nil {
		return 1, err
	}
	if err := o.check(); err != nil {
		return 1, err
	}
	image, err := exposure.ScanImage(target)
	if err != nil {
		return 1, err
	}
	return finishScan(image, []buildIssue{}, o, out, notes)
}

// oneTarget reads the options and the one folder or file, in any order.
func oneTarget(set *flag.FlagSet, args []string, what string) (string, error) {
	var words []string
	for {
		if err := set.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return "", errors.New("see 1sec help scan")
			}
			return "", err
		}
		if args = set.Args(); len(args) == 0 {
			break
		}
		words, args = append(words, args[0]), args[1:]
	}
	if len(words) != 1 {
		return "", fmt.Errorf("name %s, and only one", what)
	}
	return words[0], nil
}

// buildIssue is a weak place in a build file of the project.
type buildIssue struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Text     string `json:"text"`
}

func reviewBuilds(p *exposure.Project, trusted []string) []buildIssue {
	out := []buildIssue{}
	for _, file := range slices.Sorted(maps.Keys(p.Workflows)) {
		issues, err := supplychain.ReviewBuildFile(p.Workflows[file], trusted)
		if errors.Is(err, supplychain.ErrNotWorkflow) && !strings.HasPrefix(file, ".github/") {
			continue // another program's action.yml
		}
		if err != nil {
			p.Unchecked = append(p.Unchecked, exposure.Unchecked{Path: file, Reason: err.Error()})
			continue
		}
		for _, i := range issues {
			out = append(out, buildIssue{file, i.Line, i.Kind, strings.ToLower(i.Severity.String()), i.Text})
		}
	}
	return out
}

const maxCallFile = 256 << 20

func readBoundedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("the file cannot be opened")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, errors.New("the file cannot be read")
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("the file is larger than %d MiB", limit>>20)
	}
	return raw, nil
}

// lookAlike is a package whose name is close to that of a well-known one.
type lookAlike struct {
	exposure.DirectPackage
	Known string `json:"looks_like"`
}

func lookAlikes(p *exposure.Project) (out []lookAlike) {
	names := supplychain.NewTyposquatDetector()
	for _, d := range p.Direct {
		if known := names.LookAlike(d.Scope, d.Name); known != "" {
			out = append(out, lookAlike{d, known})
		}
	}
	return out
}

type scanOutput struct {
	*exposure.Report
	Builds   []buildIssue            `json:"build_issues"`
	Licenses []exposure.LicenseIssue `json:"license_issues,omitempty"`
	Young    []exposure.YoungRelease `json:"young_releases,omitempty"`
	Under    []exposure.LicenseCount `json:"licenses,omitempty"`
	Similar  []lookAlike             `json:"look_alikes,omitempty"`
	EPSSFrom string                  `json:"epss_source,omitempty"`
	ExitCode int                     `json:"exit_code"`
}

// finishScan compares the packages with the data, writes the result and gives
// the exit code.
func finishScan(p *exposure.Project, builds []buildIssue, o scanOptions, out, notes io.Writer) (int, error) {
	if o.showLicenses || len(o.licenses) > 0 {
		p.AddLicenses(o.folder)
		if o.askRegistries {
			fmt.Fprintln(notes, "asking the public registries for the licences that are not known here")
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
			p.AskLicenses(ctx, exposure.NewRegistries())
			cancel()
			stop()
		}
	}
	if o.sbom != "" {
		if err := writeTo(o.sbomFile, out, func(w io.Writer) error { return p.WriteSBOM(w, o.sbom, version, time.Now()) }); err != nil {
			return 1, fmt.Errorf("writing the SBOM: %w", err)
		}
	}
	dir, err := dataFolder(o.dataDir)
	if err != nil {
		return 1, err
	}
	data := exposure.OpenPublicData(dir, func(s string) { fmt.Fprintln(notes, s) })
	if o.update {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		err := data.Update(ctx, append(p.Ecosystems(), "KEV"))
		stop()
		if err != nil { // the older data, if any, is still there and gets its age shown
			p.Unchecked = append(p.Unchecked, exposure.Unchecked{Reason: "the data could not be fetched: " + strings.ReplaceAll(err.Error(), "\n", "; ")})
		}
	}
	var young []exposure.YoungRelease
	if o.minAge > 0 {
		fmt.Fprintln(notes, "asking npm, PyPI and RubyGems for the age of the releases")
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
		young = p.YoungReleases(ctx, exposure.NewRegistries(), time.Duration(o.minAge)*24*time.Hour)
		cancel()
		stop()
	}
	report, err := p.Match(data, time.Duration(o.maxDays)*24*time.Hour)
	if err != nil {
		return 1, err
	}
	addKnownReleases(report)
	if o.usage != nil {
		if err := o.usage(report); err != nil {
			return 1, err
		}
	}
	r := scanOutput{Report: report, Builds: builds, Young: young, Similar: lookAlikes(p)}
	if len(o.licenses) > 0 {
		r.Licenses = p.CheckLicenses(o.licenses)
	}
	if o.showLicenses {
		r.Under = p.CountLicenses()
	}
	for _, d := range report.Data {
		if d.Name == "EPSS" {
			r.EPSSFrom = exposure.EPSSSource
		}
	}
	r.ExitCode = scanExit(r, o)
	write := func(w io.Writer) error {
		switch o.format {
		case "json":
			e := json.NewEncoder(w)
			e.SetIndent("", "  ")
			return e.Encode(r)
		case "sarif":
			return scanSARIF(w, r.sarif(), uncheckedLines(p))
		}
		return r.text(w, o)
	}
	if err := writeTo(o.output, out, write); err != nil {
		return 1, fmt.Errorf("writing the output: %w", err)
	}
	return r.ExitCode, nil
}

func dataFolder(given string) (string, error) {
	if given != "" {
		return given, nil
	}
	return exposure.DefaultPublicDataDir()
}

func writeTo(path string, out io.Writer, write func(io.Writer) error) error {
	if path == "" || path == "-" {
		return write(out)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	err = write(f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func scanExit(r scanOutput, o scanOptions) int {
	if (len(r.Licenses) > 0 || len(r.Young) > 0) && (o.failOn != "never" || o.install) || len(r.Similar) > 0 && o.failOn == "low" {
		return scanFound
	}
	if o.install && r.Count(exposure.FindingMalicious) > 0 {
		return scanFound
	}
	if o.failOn != "never" {
		for _, f := range r.Findings {
			if f.Fails(o.failOn) && !(o.skipDev && f.Dev && f.Kind != exposure.FindingMalicious) {
				return scanFound
			}
		}
		order := []string{"low", "medium", "high", "critical"}
		for _, b := range r.Builds {
			if slices.Index(order, b.Severity) >= slices.Index(order, o.failOn) {
				return scanFound
			}
		}
	}
	// Before an installation without --fail-on, only doubt about hostile packages counts.
	doubt := func(u exposure.Unchecked) bool { return !o.install || o.failOn != "never" || !u.Weakness }
	if slices.ContainsFunc(r.Unchecked, doubt) && !o.allowUnchecked {
		return scanUnchecked
	}
	return scanClean
}

// addKnownReleases adds the hostile releases that are part of this program, for
// a scan without fetched data.
func addKnownReleases(r *exposure.Report) {
	for i := range r.Packages {
		p := &r.Packages[i]
		id := supplychain.ReportedMaliciousRelease(p.Scope, p.Name, p.Version)
		if id == "" {
			continue
		}
		at := slices.IndexFunc(r.Findings, func(f exposure.ProjectFinding) bool {
			return f.Scope == p.Scope && f.Name == p.Name && f.Version == p.Version && (f.ID == id || slices.Contains(f.Aliases, id))
		})
		if at >= 0 {
			r.Findings[at].Kind, r.Findings[at].Severity = exposure.FindingMalicious, "critical"
			continue
		}
		r.Findings = append([]exposure.ProjectFinding{{Kind: exposure.FindingMalicious, ID: id, Scope: p.Scope, Name: p.Name, Version: p.Version, Files: p.Files, Dev: p.Dev,
			Severity: "critical", Summary: "A release that was reported as hostile", URL: "https://osv.dev/vulnerability/" + id}}, r.Findings...)
	}
}

func uncheckedLines(p *exposure.Project) (out []string) {
	for _, u := range p.Unchecked {
		if u.Path == "" {
			out = append(out, u.Reason)
		} else {
			out = append(out, u.Path+": "+u.Reason)
		}
	}
	return out
}

func (r scanOutput) sarif() (out []scanResult) {
	for _, f := range r.Findings {
		item := scanResult{rule: f.ID, title: f.Summary, help: f.URL, severity: f.Severity, file: f.Files[0],
			fingerprint: strings.Join([]string{f.ID, f.Scope, f.Name, f.Version}, "/"),
			message:     fmt.Sprintf("%s %s %s: %s%s. %s", exposure.EcosystemName(f.Scope), f.Name, f.Version, findingState(f), usedInText(f.Use, "; "), f.Summary)}
		if item.title == "" {
			item.title = f.ID
		}
		if f.Kind == exposure.FindingUndecided {
			item.severity = "low"
		}
		out = append(out, item)
	}
	for _, l := range r.Licenses {
		out = append(out, scanResult{rule: "license_not_allowed", title: "Licence that is not in the allowed list", severity: "medium", file: l.Files[0],
			message: fmt.Sprintf("%s %s %s is under %s", exposure.EcosystemName(l.Scope), l.Name, l.Version, l.License), fingerprint: strings.Join([]string{"license", l.Scope, l.Name, l.Version}, "/")})
	}
	for _, y := range r.Young {
		out = append(out, scanResult{rule: "young_release", title: "Release that is younger than allowed", severity: "medium", file: y.Files[0],
			message: fmt.Sprintf("%s %s %s came out on %s. Wait, or use an older release", exposure.EcosystemName(y.Scope), y.Name, y.Version, y.Published.Format(time.DateOnly)), fingerprint: strings.Join([]string{"young", y.Scope, y.Name, y.Version}, "/")})
	}
	for _, l := range r.Similar {
		out = append(out, scanResult{rule: "look_alike_name", title: "Package name that is close to a well-known one", severity: "low", file: l.File,
			message: fmt.Sprintf("%s %s looks like %s. Check that it is the one you mean", exposure.EcosystemName(l.Scope), l.Name, l.Known), fingerprint: strings.Join([]string{"look_alike", l.Scope, l.Name}, "/")})
	}
	for _, b := range r.Builds {
		out = append(out, scanResult{rule: b.Kind, title: strings.ReplaceAll(b.Kind, "_", " "), severity: b.Severity, message: b.Text, file: b.File, line: b.Line})
	}
	return out
}

// usedInText says how the own source uses a package, after the given sign.
func usedInText(u *exposure.Use, before string) string {
	if u == nil {
		return ""
	}
	place := ""
	if len(u.Places) > 0 {
		place = u.Places[0]
		if len(u.Places) > 1 {
			place += " and more"
		}
	}
	switch u.State {
	case exposure.UseCalled:
		if place != "" {
			place = ", from " + place
		}
		return before + "your code reaches " + strings.Join(u.Functions, ", ") + place
	case exposure.UseNotCalled:
		return before + "govulncheck sees no way from your code to it"
	case exposure.UseFunction:
		return before + "calls " + strings.Join(u.Functions, ", ") + " in " + place
	case exposure.UsePackage:
		return before + "imported in " + place
	case exposure.UseOther:
		return before + "only other parts are imported, in " + place
	}
	return before + "no import seen in your source"
}

func findingState(f exposure.ProjectFinding) string {
	switch {
	case f.Kind == exposure.FindingMalicious:
		return "hostile package, remove it and replace the keys it could read"
	case f.Kind == exposure.FindingUndecided:
		return "may be affected, the version cannot be compared"
	case f.FixedVersion != "":
		return "fixed in " + f.FixedVersion
	case f.NoFix:
		return "no fixed version is listed"
	}
	return "affected"
}

func (r scanOutput) text(w io.Writer, o scanOptions) error {
	line := func(format string, args ...any) { fmt.Fprintln(w, oneLine(fmt.Sprintf(format, args...))) }
	line("%s: %d packages from %d files", bold(r.Name), len(r.Packages), len(r.Files))
	for i, f := range r.Files {
		if i == 20 {
			line("  and %d more files", len(r.Files)-i)
			break
		}
		line("  %s (%s), %d packages", f.Path, f.Kind, f.Packages)
	}
	if r.Skipped > 0 {
		line("  %d folders or files were left out (installed copies, Git data, or named with --exclude)", r.Skipped)
	}
	if r.FromSystem > 0 {
		line("  %d packages of a language came with a system package and are judged as part of it", r.FromSystem)
	}
	if r.Links > 0 {
		line("  %d links were not followed", r.Links)
	}
	fmt.Fprintln(w)
	shown := 0
	epss := r.EPSSFrom != ""
	heads := []string{"SEVERITY", "PACKAGE", "VERSION", "ADVISORY", "STATE", "FILE"}
	if epss {
		heads = slices.Insert(heads, 1, "EPSS")
	}
	if o.usage != nil {
		heads = append(heads, "YOUR SOURCE")
	}
	t := NewTable(w, heads...)
	for _, f := range r.Findings {
		if f.Kind == exposure.FindingUndecided {
			continue
		}
		severity := f.Severity
		if f.Kind == exposure.FindingMalicious {
			severity = "MALICIOUS"
		} else if f.KnownExploited {
			severity += ", attacked now"
		}
		file := f.Files[0]
		if len(f.Files) > 1 {
			file += fmt.Sprintf(" and %d more", len(f.Files)-1)
		}
		if f.Dev {
			file += " (development)"
		}
		name := exposure.EcosystemName(f.Scope) + " " + f.Name
		if f.Source != "" {
			name += " (from " + f.Source + ")"
		}
		if f.Registry != "" {
			name += " from " + f.Registry
		}
		row := []string{severity, name, f.Version, f.ID, findingState(f), file}
		if epss {
			chance := "unknown"
			if f.EPSS != nil {
				chance = fmt.Sprintf("%.1f%%", f.EPSS.Chance*100)
			}
			row = slices.Insert(row, 1, chance)
		}
		if o.usage != nil {
			row = append(row, cmp.Or(usedInText(f.Use, ""), "not known"))
		}
		t.AddRow(row...)
		shown++
	}
	if shown > 0 {
		line("%s, the first ones first:", bold(fmt.Sprintf("%d known weaknesses or hostile packages", shown)))
		t.Render()
	} else if len(r.Data) == 0 || len(r.Packages) == 0 {
		line("No package was compared with advisory data.")
	} else {
		line("No known weakness was found in the packages that were checked.")
	}
	if o.usage != nil && shown > 0 {
		line("YOUR SOURCE is a hint for what to repair first. A package without an import in your source can still be used by another package.")
		for _, note := range r.UsageNotes {
			line("  %s", note)
		}
	}
	if len(r.Similar) > 0 {
		fmt.Fprintln(w)
		line("%s", bold(fmt.Sprintf("%d package names are close to a well-known one. Check that they are the ones you mean:", len(r.Similar))))
		for _, l := range r.Similar {
			line("  %s %s looks like %s (%s)", exposure.EcosystemName(l.Scope), l.Name, l.Known, l.File)
		}
	}
	if len(r.Builds) > 0 {
		fmt.Fprintln(w)
		line("%s", bold(fmt.Sprintf("%d weak places in build files:", len(r.Builds))))
		for _, b := range r.Builds {
			line("  %s  %s:%d  %s", b.Severity, b.File, b.Line, b.Text)
		}
	}
	if len(r.Licenses) > 0 {
		fmt.Fprintln(w)
		line("%s", bold(fmt.Sprintf("%d packages are under a licence that is not in your list:", len(r.Licenses))))
		for _, l := range r.Licenses {
			line("  %s %s %s: %s", exposure.EcosystemName(l.Scope), l.Name, l.Version, l.License)
		}
	}
	if len(r.Under) > 0 {
		fmt.Fprintln(w)
		line("%s", bold("Licences:"))
		for _, l := range r.Under {
			if l.License == "" {
				line("  not known: %d packages, such as %s", l.Packages, strings.Join(l.Examples, ", "))
			} else {
				line("  %s: %d packages", l.License, l.Packages)
			}
		}
	}
	if len(r.Young) > 0 {
		fmt.Fprintln(w)
		line("%s", bold(fmt.Sprintf("%d releases are younger than %d days. Most hostile releases are found within days, so wait or use an older one:", len(r.Young), o.minAge)))
		for _, y := range r.Young {
			line("  %s  %s %s %s (%s)", y.Published.Local().Format("2006-01-02 15:04"), exposure.EcosystemName(y.Scope), y.Name, y.Version, y.Files[0])
		}
	}
	if list := uncheckedLines(r.Project); len(list) > 0 {
		fmt.Fprintln(w)
		line("%s", bold(fmt.Sprintf("%d things were not checked:", len(list))))
		for i, u := range list {
			if i == 50 {
				line("  and %d more; use --format json for all", len(list)-i)
				break
			}
			line("  %s", u)
		}
	}
	fmt.Fprintln(w)
	if len(r.Data) == 0 {
		line("No advisory data is on this computer. Add --update, or run 1sec exposure update.")
	}
	for _, d := range r.Data {
		line("Data: %s, %d records, %s (%s)", d.Name, d.Records, d.DataAge(time.Now()), d.Source)
	}
	if epss {
		line("The EPSS column is the estimated chance of an attack in the next 30 days. %s. Unknown does not mean low.", r.EPSSFrom)
	}
	return nil
}

// --- 1sec exposure update ---

func updateExposureData(args []string, out io.Writer) error {
	set := flag.NewFlagSet("exposure update", flag.ContinueOnError)
	set.SetOutput(out)
	var names, files commaList
	set.Var(&names, "ecosystem", "Ecosystems to fetch, such as npm,PyPI")
	project := set.String("project", "", "Fetch what this project folder needs")
	noKEV := set.Bool("no-kev", false, "Leave out the list of weaknesses that are attacked now")
	epss := set.Bool("epss", false, "Also fetch the EPSS scores")
	set.Var(&files, "import", "Read a file instead of fetching it, such as npm=all.zip")
	dir := set.String("data-dir", "", "Folder of the fetched data")
	show := set.Bool("show", false, "Only show what is there and how old it is")
	if err := set.Parse(args); err != nil {
		return errors.New("see 1sec help exposure")
	}
	if set.NArg() > 0 {
		return fmt.Errorf("unexpected %q; see 1sec help exposure", set.Arg(0))
	}
	folder, err := dataFolder(*dir)
	if err != nil {
		return err
	}
	data := exposure.OpenPublicData(folder, func(s string) { fmt.Fprintln(out, s) })
	if *show {
		heads := data.Heads()
		if len(heads) == 0 {
			fmt.Fprintf(out, "no data in %s\n", folder)
		}
		for _, h := range heads {
			fmt.Fprintf(out, "%s: %d records, %s, fetched %s\n", h.Name, h.Records, h.DataAge(time.Now()), h.FetchedAt.Format(time.DateTime))
		}
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	for _, item := range files {
		name, file, ok := strings.Cut(item, "=")
		if !ok {
			return fmt.Errorf("--import needs NAME=FILE, not %q", item)
		}
		if name, err = dataName(name); err != nil {
			return err
		}
		if err := data.Import(ctx, name, file); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	for i := range names {
		if names[i], err = dataName(names[i]); err != nil {
			return err
		}
	}
	if *project != "" {
		p, err := exposure.ScanProject(*project, nil)
		if err != nil {
			return err
		}
		names = append(names, p.Ecosystems()...)
	}
	if len(names) == 0 && len(files) > 0 && !*epss {
		return nil
	}
	if len(names) == 0 && !*epss {
		return fmt.Errorf("name what to fetch with --ecosystem or --project; known are %s", strings.Join(exposure.PublicEcosystems(), ", "))
	}
	if !*noKEV {
		names = append(names, "KEV")
	}
	if *epss {
		names = append(names, "EPSS")
	}
	slices.Sort(names)
	return data.Update(ctx, slices.Compact(names))
}

func dataName(given string) (string, error) {
	for _, name := range append(exposure.PublicEcosystems(), "KEV", "EPSS") {
		if strings.EqualFold(name, given) {
			return name, nil
		}
	}
	return "", fmt.Errorf("no data is known for %q; use KEV, EPSS, %s", given, strings.Join(exposure.PublicEcosystems(), ", "))
}
