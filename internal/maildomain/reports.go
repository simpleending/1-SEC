package maildomain

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Limits for DMARC reports, which arrive by mail from anybody.
const (
	maxReportFile  = 10 << 20
	maxReportXML   = 50 << 20
	maxReportPart  = 256 << 10 // one record, which has about 1 KB
	maxAllXML      = 200 << 20
	maxReportFiles = 1000
	maxRows        = 200000
	maxSources     = 10000
)

// Usage sums up what receivers reported about mail in the name of a domain.
type Usage struct {
	Domain   string   `json:"domain"`
	Files    int      `json:"files"`
	Skipped  []string `json:"not_read,omitempty"`
	From     string   `json:"from,omitempty"`
	To       string   `json:"to,omitempty"`
	Senders  int      `json:"reporters"`
	Messages int      `json:"messages"`
	Passed   int      `json:"passed"`
	Failed   int      `json:"failed"`
	Let      int      `json:"failed_and_delivered"`
	Sources  []Source `json:"failing_servers"`
	Omitted  int      `json:"failing_servers_not_listed"`
}

// Source is a server whose mail in this name failed the check.
type Source struct {
	Address   string `json:"address"`
	Messages  int    `json:"messages"`
	Delivered int    `json:"delivered"`
	Header    string `json:"header_from"`
	SPF       string `json:"spf_domain,omitempty"`  // who passed SPF with another name
	DKIM      string `json:"dkim_domain,omitempty"` // who signed with another name
}

// tally is the sum of one report (RFC 7489, appendix C). The records of a report
// are added one by one and not kept, because anybody can send a huge one.
type tally struct {
	reporter, domain         string
	begin, end               int64
	messages, passed, failed int
	let, omitted             int
	cut                      bool // more records than may be read
	sources                  map[string]*Source
}

type metadata struct {
	Reporter string `xml:"org_name"`
	Begin    int64  `xml:"date_range>begin"`
	End      int64  `xml:"date_range>end"`
}

type record struct {
	Address string `xml:"row>source_ip"`
	Count   int    `xml:"row>count"`
	Done    string `xml:"row>policy_evaluated>disposition"`
	DKIM    string `xml:"row>policy_evaluated>dkim"`
	SPF     string `xml:"row>policy_evaluated>spf"`
	Header  string `xml:"identifiers>header_from"`
	Signed  []auth `xml:"auth_results>dkim"`
	Sent    []auth `xml:"auth_results>spf"`
}

type auth struct {
	Domain string `xml:"domain"`
	Result string `xml:"result"`
}

func (t *tally) add(r record) {
	if r.Count < 0 || r.Count > 1<<40 {
		return
	}
	t.messages += r.Count
	if pass(r.DKIM) || pass(r.SPF) {
		t.passed += r.Count
		return
	}
	t.failed += r.Count
	one := Source{Address: short(r.Address), Messages: r.Count, Header: short(strings.ToLower(r.Header)), SPF: passing(r.Sent), DKIM: passing(r.Signed)}
	if strings.EqualFold(strings.TrimSpace(r.Done), "none") {
		one.Delivered = r.Count
		t.let += r.Count
	}
	t.omitted += join(t.sources, one)
}

// join adds a server to the list, or returns 1 when the list is full.
func join(sources map[string]*Source, one Source) int {
	key := strings.Join([]string{one.Address, one.Header, one.SPF, one.DKIM}, " ")
	s := sources[key]
	switch {
	case s != nil:
		s.Messages += one.Messages
		s.Delivered += one.Delivered
	case len(sources) >= maxSources:
		return 1
	default:
		sources[key] = &one
	}
	return 0
}

// ReadReports sums up DMARC reports (XML, GZ or ZIP) from a file or a folder.
func ReadReports(path, domain string) (*Usage, error) {
	u := &Usage{Domain: domain, Sources: []Source{}}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	files := []string{path}
	if info.IsDir() {
		files = nil
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if name := strings.ToLower(e.Name()); e.Type().IsRegular() && (strings.HasSuffix(name, ".xml") || strings.HasSuffix(name, ".gz") || strings.HasSuffix(name, ".zip")) {
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("%s holds no .xml, .gz or .zip file", path)
		}
	}
	if len(files) > maxReportFiles {
		u.skip("%d files over the limit of %d", len(files)-maxReportFiles, maxReportFiles)
		files = files[:maxReportFiles]
	}
	sources := map[string]*Source{}
	reporters := map[string]bool{}
	var from, to int64
	left := &allowance{rows: maxRows, bytes: maxAllXML}
	for i, file := range files {
		if left.rows <= 0 || left.bytes <= 0 {
			u.skip("%d files, because the ones before them hold more than is read at once", len(files)-i)
			break
		}
		reports, err := readReportFile(file, left)
		if err != nil {
			u.skip("%s: %v", filepath.Base(file), err)
			continue
		}
		u.Files++
		for _, r := range reports {
			if name := strings.ToLower(strings.Trim(strings.TrimSpace(r.domain), ".")); name != domain && !strings.HasSuffix(name, "."+domain) {
				u.skip("%s: a report about %s", filepath.Base(file), short(name))
				continue
			}
			if r.cut {
				u.skip("%s: records over the limit of %d for all files", filepath.Base(file), maxRows)
			}
			reporters[r.reporter] = true
			if r.begin > 0 && (from == 0 || r.begin < from) {
				from = r.begin
			}
			to = max(to, r.end)
			u.Messages += r.messages
			u.Passed += r.passed
			u.Failed += r.failed
			u.Let += r.let
			u.Omitted += r.omitted
			for _, s := range r.sources {
				u.Omitted += join(sources, *s)
			}
		}
	}
	u.Senders, u.From, u.To = len(reporters), day(from), day(to)
	for _, s := range sources {
		u.Sources = append(u.Sources, *s)
	}
	slices.SortFunc(u.Sources, func(a, b Source) int {
		if a.Messages != b.Messages {
			return b.Messages - a.Messages
		}
		return strings.Compare(a.Address+a.Header+a.SPF+a.DKIM, b.Address+b.Header+b.SPF+b.DKIM)
	})
	return u, nil
}

func (u *Usage) skip(text string, values ...any) {
	if text = short(fmt.Sprintf(text, values...)); len(u.Skipped) < 100 && !slices.Contains(u.Skipped, text) {
		u.Skipped = append(u.Skipped, text)
	}
}

func day(at int64) string {
	if at <= 0 || at > 1<<35 {
		return ""
	}
	return time.Unix(at, 0).UTC().Format(time.DateOnly)
}

func pass(result string) bool { return strings.EqualFold(strings.TrimSpace(result), "pass") }

func passing(list []auth) string {
	for _, a := range list {
		if pass(a.Result) {
			return short(strings.ToLower(a.Domain))
		}
	}
	return ""
}

// allowance is what may still be read in all files together.
type allowance struct{ rows, bytes int }

func readReportFile(path string, left *allowance) ([]*tally, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxReportFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxReportFile {
		return nil, fmt.Errorf("larger than %d MB", maxReportFile>>20)
	}
	return left.reports(data)
}

func (left *allowance) reports(data []byte) ([]*tally, error) {
	switch {
	case bytes.HasPrefix(data, []byte("\x1F\x8B")):
		r, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, errors.New("not a readable GZ file")
		}
		one, err := left.report(r)
		return []*tally{one}, err
	case bytes.HasPrefix(data, []byte("PK")):
		r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil || len(r.File) > 100 {
			return nil, errors.New("not a readable ZIP file with reports")
		}
		var all []*tally
		for _, f := range r.File {
			if !strings.HasSuffix(strings.ToLower(f.Name), ".xml") {
				continue
			}
			inside, err := f.Open()
			if err != nil {
				return nil, err
			}
			one, err := left.report(inside)
			_ = inside.Close()
			if err != nil {
				return nil, err
			}
			all = append(all, one)
			if len(all) == 10 {
				break // a receiver puts one report into an archive
			}
		}
		if len(all) == 0 {
			return nil, errors.New("no XML file inside")
		}
		return all, nil
	}
	one, err := left.report(bytes.NewReader(data))
	return []*tally{one}, err
}

// reportReader ends a report that is too long, and one with a single part that
// is, because the XML reader keeps a whole part in memory.
type reportReader struct {
	r         io.Reader
	all       *int
	one, part int
}

var (
	errLongReport = fmt.Errorf("unpacks to more than %d MB", maxReportXML>>20)
	errLongPart   = fmt.Errorf("has a part of more than %d KB", maxReportPart>>10)
)

func (r *reportReader) Read(b []byte) (int, error) {
	switch {
	case r.one <= 0 || *r.all <= 0:
		return 0, errLongReport
	case r.part <= 0:
		return 0, errLongPart
	}
	n, err := r.r.Read(b[:min(len(b), r.part)])
	r.one, r.part, *r.all = r.one-n, r.part-n, *r.all-n
	return n, err
}

func (left *allowance) report(r io.Reader) (*tally, error) {
	in := &reportReader{r: r, all: &left.bytes, one: maxReportXML}
	d := xml.NewDecoder(in)
	d.CharsetReader = func(name string, in io.Reader) (io.Reader, error) {
		if strings.EqualFold(name, "us-ascii") {
			return in, nil
		}
		return nil, fmt.Errorf("the character set %s is not supported", short(name))
	}
	t := &tally{sources: map[string]*Source{}}
	err := left.read(d, in, t)
	switch {
	case errors.Is(err, errLongReport) || errors.Is(err, errLongPart):
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("not a DMARC report: %s", short(err.Error()))
	case t.domain == "":
		return nil, errors.New("not a DMARC report: it names no domain")
	}
	return t, nil
}

func (left *allowance) read(d *xml.Decoder, in *reportReader, t *tally) error {
	inside := false
	for {
		in.part = maxReportPart
		token, err := d.Token()
		if err != nil {
			return err
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			if _, end := token.(xml.EndElement); end {
				return nil // of the whole report, as the parts are read below
			}
			continue
		}
		if !inside {
			if start.Name.Local != "feedback" {
				return fmt.Errorf("it starts with %s", short(start.Name.Local))
			}
			inside = true
			continue
		}
		switch start.Name.Local {
		case "report_metadata":
			var m metadata
			if err := d.DecodeElement(&m, &start); err != nil {
				return err
			}
			t.reporter, t.begin, t.end = short(m.Reporter), m.Begin, m.End
		case "policy_published":
			var p struct {
				Domain string `xml:"domain"`
			}
			if err := d.DecodeElement(&p, &start); err != nil {
				return err
			}
			t.domain = p.Domain
		case "record":
			if left.rows <= 0 {
				t.cut = true
				return nil
			}
			left.rows--
			var r record
			if err := d.DecodeElement(&r, &start); err != nil {
				return err
			}
			t.add(r)
		default:
			if err := d.Skip(); err != nil {
				return err
			}
		}
	}
}
