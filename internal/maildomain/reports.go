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

// aggregate is a report as RFC 7489, appendix C describes it.
type aggregate struct {
	XMLName  xml.Name `xml:"feedback"`
	Reporter string   `xml:"report_metadata>org_name"`
	Begin    int64    `xml:"report_metadata>date_range>begin"`
	End      int64    `xml:"report_metadata>date_range>end"`
	Domain   string   `xml:"policy_published>domain"`
	Rows     []struct {
		Address string `xml:"row>source_ip"`
		Count   int    `xml:"row>count"`
		Done    string `xml:"row>policy_evaluated>disposition"`
		DKIM    string `xml:"row>policy_evaluated>dkim"`
		SPF     string `xml:"row>policy_evaluated>spf"`
		Header  string `xml:"identifiers>header_from"`
		Signed  []auth `xml:"auth_results>dkim"`
		Sent    []auth `xml:"auth_results>spf"`
	} `xml:"record"`
}

type auth struct {
	Domain string `xml:"domain"`
	Result string `xml:"result"`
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
	rows := 0
	for _, file := range files {
		reports, err := readReportFile(file)
		if err != nil {
			u.skip("%s: %v", filepath.Base(file), err)
			continue
		}
		u.Files++
		for _, r := range reports {
			if name := strings.ToLower(strings.Trim(strings.TrimSpace(r.Domain), ".")); name != domain && !strings.HasSuffix(name, "."+domain) {
				u.skip("%s: a report about %s", filepath.Base(file), short(name))
				continue
			}
			reporters[r.Reporter] = true
			if r.Begin > 0 && (from == 0 || r.Begin < from) {
				from = r.Begin
			}
			to = max(to, r.End)
			for _, row := range r.Rows {
				if rows++; rows > maxRows {
					u.skip("records over the limit of %d", maxRows)
					break
				}
				if row.Count < 0 || row.Count > 1<<40 {
					continue
				}
				u.Messages += row.Count
				if pass(row.DKIM) || pass(row.SPF) {
					u.Passed += row.Count
					continue
				}
				u.Failed += row.Count
				one := Source{Address: short(row.Address), Header: short(strings.ToLower(row.Header)), SPF: passing(row.Sent), DKIM: passing(row.Signed)}
				key := strings.Join([]string{one.Address, one.Header, one.SPF, one.DKIM}, " ")
				s := sources[key]
				if s == nil {
					if len(sources) >= maxSources {
						u.Omitted++
						continue
					}
					s = &one
					sources[key] = s
				}
				s.Messages += row.Count
				if strings.EqualFold(strings.TrimSpace(row.Done), "none") {
					s.Delivered += row.Count
					u.Let += row.Count
				}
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

func readReportFile(path string) ([]aggregate, error) {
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
	return parseReports(data)
}

func parseReports(data []byte) ([]aggregate, error) {
	switch {
	case bytes.HasPrefix(data, []byte("\x1F\x8B")):
		r, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, errors.New("not a readable GZ file")
		}
		one, err := parseReport(r)
		return []aggregate{one}, err
	case bytes.HasPrefix(data, []byte("PK")):
		r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil || len(r.File) > 100 {
			return nil, errors.New("not a readable ZIP file with reports")
		}
		var all []aggregate
		for _, f := range r.File {
			if !strings.HasSuffix(strings.ToLower(f.Name), ".xml") {
				continue
			}
			inside, err := f.Open()
			if err != nil {
				return nil, err
			}
			one, err := parseReport(inside)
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
	one, err := parseReport(bytes.NewReader(data))
	return []aggregate{one}, err
}

func parseReport(r io.Reader) (a aggregate, err error) {
	limit := &io.LimitedReader{R: r, N: maxReportXML}
	d := xml.NewDecoder(limit)
	d.CharsetReader = func(name string, in io.Reader) (io.Reader, error) {
		if strings.EqualFold(name, "us-ascii") {
			return in, nil
		}
		return nil, fmt.Errorf("the character set %s is not supported", short(name))
	}
	if err = d.Decode(&a); err != nil {
		if limit.N <= 0 {
			return a, fmt.Errorf("unpacks to more than %d MB", maxReportXML>>20)
		}
		return a, fmt.Errorf("not a DMARC report: %s", short(err.Error()))
	}
	if a.Domain == "" {
		return a, errors.New("not a DMARC report: it names no domain")
	}
	return a, nil
}
