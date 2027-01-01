package exposure

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Public advisory data is fetched only when somebody asks for it or switches it
// on. Whole files are fetched, so no package name leaves this computer.
//
//	OSV   https://osv.dev, licences per source at https://google.github.io/osv.dev/data/
//	KEV   CISA Known Exploited Vulnerabilities, CC0
//	EPSS  https://www.first.org/epss/, see epss.go
const (
	osvBase = "https://osv-vulnerabilities.storage.googleapis.com/"
	kevURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

	publicFormat = "onesec.public-advisories/1"

	maxOSVArchive = 3 << 30  // Ubuntu alone is about 1 GiB
	maxOSVRecords = 2 << 20  // npm has several hundred thousand, most of them hostile packages
	maxOSVRecord  = 64 << 20 // one advisory, unpacked. SUSE has one of 19 MiB
	maxOSVTotal   = 200 << 30
	maxKEV        = 64 << 20
)

// osvNames maps the scopes of this program to the folders of OSV. The folders
// with a release in their name, such as Debian:12, are old and not kept up.
var osvNames = map[string]string{
	"npm": "npm", "pypi": "PyPI", "go": "Go", "maven": "Maven", "nuget": "NuGet", "rubygems": "RubyGems", "packagist": "Packagist", "crates.io": "crates.io",
	"debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine",
	"rhel": "Red Hat", "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "suse": "SUSE", "opensuse": "openSUSE",
}

func osvName(scope string) string { return osvNames[family(scope)] }

// PublicEcosystems lists the systems whose data can be fetched.
func PublicEcosystems() (out []string) {
	for _, n := range osvNames {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// PublicData is a folder with fetched advisory files.
type PublicData struct {
	dir    string
	client *http.Client
	osv    string // addresses, other ones only in tests
	kev    string
	epss   string
	now    func() time.Time
	say    func(string)
}

// DefaultPublicDataDir is the folder that the commands use.
func DefaultPublicDataDir() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", errors.New("no folder for downloaded data is known; name one with --data-dir")
	}
	return filepath.Join(dir, "1sec", "advisories"), nil
}

// OpenPublicData names a data folder. Nothing is created or fetched.
func OpenPublicData(dir string, say func(string)) *PublicData {
	if say == nil {
		say = func(string) {}
	}
	return &PublicData{dir: dir, osv: osvBase, kev: kevURL, epss: epssURL, now: time.Now, say: say, client: &http.Client{
		Timeout: 2 * time.Hour,
		CheckRedirect: func(next *http.Request, before []*http.Request) error {
			if len(before) > 3 || next.URL.Scheme != "https" || next.URL.Host != before[0].URL.Host {
				return errors.New("the server sent the request somewhere else")
			}
			return nil
		},
	}}
}

// DataFile describes one file of public data.
type DataFile struct {
	Format    string    `json:"format"`
	Name      string    `json:"name"` // an OSV ecosystem, KEV or EPSS
	Source    string    `json:"source"`
	FetchedAt time.Time `json:"fetched_at"`
	// Made is when the source says it made the file.
	Made     time.Time `json:"made_at"`
	Records  int       `json:"records"`
	Hostile  int       `json:"malicious_packages,omitempty"`
	Rejected int       `json:"unreadable_records,omitempty"`
}

// Age counts from the time the source made the data, not from the download.
func (f DataFile) Age(now time.Time) time.Duration {
	if f.Made.IsZero() || f.Made.After(f.FetchedAt) {
		return now.Sub(f.FetchedAt)
	}
	return now.Sub(f.Made)
}

func (d *PublicData) path(name string) string {
	return filepath.Join(d.dir, strings.ToLower(strings.NewReplacer(".", "-", " ", "-").Replace(name))+".advisories.gz")
}

// Update fetches the named files. Each one is checked as a whole before it
// takes the place of the older one; after a failure the older one stays.
func (d *PublicData) Update(ctx context.Context, names []string) error {
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return errors.New("the data folder cannot be made")
	}
	var failed []error
	for _, name := range names {
		if err := d.update(ctx, name); err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", name, err))
			if ctx.Err() != nil {
				break
			}
		}
	}
	return errors.Join(failed...)
}

func (d *PublicData) address(name string) (string, int64, error) {
	switch {
	case name == "KEV":
		return d.kev, maxKEV, nil
	case name == "EPSS":
		return d.epss, maxEPSS, nil
	case slices.Contains(PublicEcosystems(), name):
		return d.osv + url.PathEscape(name) + "/all.zip", maxOSVArchive, nil
	}
	return "", 0, fmt.Errorf("unknown data; use KEV, EPSS, %s", strings.Join(PublicEcosystems(), ", "))
}

func (d *PublicData) update(ctx context.Context, name string) error {
	address, limit, err := d.address(name)
	if err != nil {
		return err
	}
	d.say(fmt.Sprintf("fetching %s from %s", name, address))
	temp, err := os.CreateTemp(d.dir, "download-*.tmp")
	if err != nil {
		return errors.New("the data folder cannot be written")
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	made, err := d.fetch(ctx, address, limit, temp)
	if err != nil {
		return err
	}
	return d.take(ctx, name, address, made, temp)
}

// Import reads a file that was fetched in another way, for a computer without
// a connection.
func (d *PublicData) Import(ctx context.Context, name, file string) error {
	address, limit, err := d.address(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return errors.New("the data folder cannot be made")
	}
	f, err := os.Open(file)
	if err != nil {
		return errors.New("the file cannot be opened")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return errors.New("the file is no ordinary file or too large")
	}
	return d.take(ctx, name, "file, normally from "+address, info.ModTime(), f)
}

func (d *PublicData) fetch(ctx context.Context, address string, limit int64, to *os.File) (made time.Time, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return made, err
	}
	request.Header.Set("User-Agent", "1sec")
	response, err := d.client.Do(request)
	if err != nil {
		return made, fmt.Errorf("the download failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return made, fmt.Errorf("the server answered %d", response.StatusCode)
	}
	if response.ContentLength > limit {
		return made, errors.New("the file is larger than allowed")
	}
	n, err := io.Copy(to, io.LimitReader(response.Body, limit+1))
	if err != nil {
		return made, fmt.Errorf("the download broke off: %w", err)
	}
	if n > limit {
		return made, errors.New("the file is larger than allowed")
	}
	made, _ = http.ParseTime(response.Header.Get("Last-Modified"))
	return made, nil
}

// take checks a fetched file, writes the short form that the scan reads, and
// puts it in place in one step.
func (d *PublicData) take(ctx context.Context, name, source string, made time.Time, from *os.File) error {
	body, err := os.CreateTemp(d.dir, "body-*.tmp")
	if err != nil {
		return errors.New("the data folder cannot be written")
	}
	defer os.Remove(body.Name())
	defer body.Close()
	now := d.now().UTC()
	head := DataFile{Format: publicFormat, Name: name, Source: source, FetchedAt: now, Made: made.UTC()}
	packed := gzip.NewWriter(body)
	switch name {
	case "KEV":
		err = takeKEV(&head, from, packed, now)
	case "EPSS":
		err = takeEPSS(&head, from, packed, now)
	default:
		err = takeOSV(ctx, &head, from, packed, now)
	}
	if err == nil {
		err = packed.Close()
	}
	if err != nil {
		return err
	}
	if old, err := d.Head(name); err == nil && head.Records < old.Records/2 {
		return fmt.Errorf("the new file has %d records and the present one %d, so it is not used; delete %s to accept it", head.Records, old.Records, d.path(name))
	}
	// The description comes first, as a gzip part of its own.
	final, err := os.CreateTemp(d.dir, "ready-*.tmp")
	if err != nil {
		return errors.New("the data folder cannot be written")
	}
	defer os.Remove(final.Name())
	defer final.Close()
	line, err := json.Marshal(head)
	if err != nil {
		return err
	}
	top := gzip.NewWriter(final)
	_, err = top.Write(append(line, '\n'))
	if err == nil {
		err = top.Close()
	}
	if err == nil {
		_, err = body.Seek(0, io.SeekStart)
	}
	if err == nil {
		_, err = io.Copy(final, body)
	}
	if err == nil {
		err = final.Sync()
	}
	if closeErr := final.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(final.Name(), d.path(name))
	}
	if err != nil {
		return fmt.Errorf("the data cannot be saved: %w", err)
	}
	d.say(fmt.Sprintf("%s: %d records, made %s", name, head.Records, head.Made.Format("2006-01-02")))
	return nil
}

func takeKEV(head *DataFile, from *os.File, to io.Writer, now time.Time) error {
	if _, err := from.Seek(0, io.SeekStart); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(from, maxKEV+1))
	if err != nil {
		return err
	}
	p, err := parseExploited(data, FeedConfig{Name: "KEV", Authority: AuthorityExploited}, now)
	if err != nil {
		return err
	}
	if !p.complete || len(p.exploited) == 0 {
		return errors.New("the catalogue is not complete")
	}
	head.Made, head.Records = p.generated, len(p.exploited)
	_, err = io.WriteString(to, strings.Join(p.exploited, "\n")+"\n")
	return err
}

// takeOSV turns an archive with one file per advisory into lines of
// "packages<TAB>advisory", so that a scan only unpacks what it needs.
func takeOSV(ctx context.Context, head *DataFile, from *os.File, to io.Writer, now time.Time) error {
	info, err := from.Stat()
	if err != nil {
		return err
	}
	archive, err := zip.NewReader(from, info.Size())
	if err != nil {
		return errors.New("the file is no complete ZIP archive")
	}
	if len(archive.File) > maxOSVRecords {
		return errors.New("the archive has too many entries")
	}
	var total uint64
	for _, f := range archive.File {
		total += f.UncompressedSize64
		if total > maxOSVTotal { // one that is too large counts as not read
			return errors.New("the archive unpacks to more than is allowed")
		}
	}
	type out struct {
		line     []byte
		hostile  bool
		rejected bool
	}
	// Reading some hundred thousand small files takes a while, so share it out.
	// The results keep their order and wait in a short queue.
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	type job struct {
		file *zip.File
		done chan out
	}
	jobs, queue := make(chan job), make(chan chan out, 256)
	var group sync.WaitGroup
	defer group.Wait()
	defer stop()
	for range min(runtime.GOMAXPROCS(0), 8) {
		group.Go(func() {
			for j := range jobs {
				line, hostile, ok := osvLine(j.file, head.Name, now)
				j.done <- out{line, hostile, !ok}
			}
		})
	}
	group.Go(func() {
		defer close(jobs)
		defer close(queue)
		for _, f := range archive.File {
			if f.FileInfo().IsDir() {
				continue
			}
			j := job{f, make(chan out, 1)}
			select {
			case queue <- j.done:
			case <-ctx.Done():
				return
			}
			select {
			case jobs <- j:
			case <-ctx.Done():
				j.done <- out{}
				return
			}
		}
	})
	w := bufio.NewWriter(to)
	for done := range queue {
		o := <-done
		switch {
		case o.rejected:
			head.Rejected++
		case o.line != nil:
			head.Records++
			if o.hostile {
				head.Hostile++
			}
			if _, err := w.Write(o.line); err != nil {
				return fmt.Errorf("the data cannot be saved: %w", err)
			}
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if head.Records == 0 || head.Rejected > head.Records/20 {
		return fmt.Errorf("%d advisories were read and %d could not be, so the file is not used", head.Records, head.Rejected)
	}
	return w.Flush()
}

// osvLine reads one advisory. Withdrawn ones and those for other systems give
// no line. ok is false when the record is broken.
func osvLine(f *zip.File, name string, now time.Time) (line []byte, hostile, ok bool) {
	r, err := f.Open()
	if err != nil {
		return nil, false, false
	}
	defer r.Close()
	raw, err := io.ReadAll(io.LimitReader(r, maxOSVRecord+1))
	if err != nil || len(raw) > maxOSVRecord {
		return nil, false, false
	}
	a, ok := parseOSV(raw, "osv", now)
	if !ok {
		return nil, false, false
	}
	if a.Withdrawn != nil {
		return nil, false, true
	}
	var keys []string
	kept := a.Affected[:0]
	for _, p := range a.Affected {
		if osvName(p.Scope) != name {
			continue
		}
		// Distributions list every release inside their ranges once more.
		if osFamily(family(p.Scope)) && len(p.Ranges) > 0 {
			p.Versions = nil
		}
		kept = append(kept, p)
		if key := p.Scope + "\x00" + matchName(p.Scope, p.Name); !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	if a.Affected = kept; len(kept) == 0 {
		return nil, false, true
	}
	text, err := json.Marshal(a)
	if err != nil {
		return nil, false, false
	}
	line = append(line, strings.Join(keys, "\x01")...)
	line = append(line, '\t')
	line = append(line, text...)
	return append(line, '\n'), hostileID(a.ID), true
}

// hostileID marks records of the OpenSSF list of malicious packages.
func hostileID(id string) bool { return strings.HasPrefix(id, "MAL-") }

// open returns the description of a file and a reader for the rest.
func (d *PublicData) open(name string) (DataFile, *bufio.Reader, func(), error) {
	var head DataFile
	f, err := os.Open(d.path(name))
	if err != nil {
		return head, nil, nil, fmt.Errorf("there is no %s data", name)
	}
	damaged := fmt.Errorf("the %s data is damaged; fetch it again", name)
	unpacked, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		f.Close()
		return head, nil, nil, damaged
	}
	r := bufio.NewReaderSize(unpacked, 1<<20)
	line, err := r.ReadSlice('\n')
	if err != nil || json.Unmarshal(line, &head) != nil || head.Format != publicFormat || head.Name != name {
		f.Close()
		return head, nil, nil, damaged
	}
	return head, r, func() { f.Close() }, nil
}

// Head describes a file without reading all of it.
func (d *PublicData) Head(name string) (DataFile, error) {
	head, _, done, err := d.open(name)
	if err == nil {
		done()
	}
	return head, err
}

// Heads describes every file in the folder.
func (d *PublicData) Heads() (out []DataFile) {
	for _, name := range append(PublicEcosystems(), "KEV", "EPSS") {
		if head, err := d.Head(name); err == nil {
			out = append(out, head)
		}
	}
	return out
}

// eachLine reads a file up to its end, where gzip checks that nothing is
// missing or changed.
func (d *PublicData) eachLine(name string, each func([]byte) error) (DataFile, error) {
	head, r, done, err := d.open(name)
	if err != nil {
		return head, err
	}
	defer done()
	s := bufio.NewScanner(r)
	s.Buffer(nil, 2*maxOSVRecord)
	n := 0
	for s.Scan() {
		n++
		if err := each(s.Bytes()); err != nil {
			return head, err
		}
	}
	if s.Err() != nil || n != head.Records {
		return head, fmt.Errorf("the %s data is damaged; fetch it again", name)
	}
	return head, nil
}

// advisories reads the records that name one of the wanted packages.
func (d *PublicData) advisories(name string, want map[string]bool, limit int) (out []Advisory, head DataFile, err error) {
	head, err = d.eachLine(name, func(line []byte) error {
		keys, text, _ := bytes.Cut(line, []byte{'\t'})
		for len(keys) > 0 {
			var key []byte
			key, keys, _ = bytes.Cut(keys, []byte{1})
			if !want[string(key)] {
				continue
			}
			var a Advisory
			if json.Unmarshal(text, &a) != nil {
				return fmt.Errorf("the %s data is damaged; fetch it again", name)
			}
			if len(out) >= limit {
				return errors.New("more advisories fit these packages than can be held")
			}
			out = append(out, a)
			return nil
		}
		return nil
	})
	return out, head, err
}

func (d *PublicData) exploited() (map[string]bool, DataFile, error) {
	out := map[string]bool{}
	head, err := d.eachLine("KEV", func(line []byte) error {
		out[string(line)] = true
		return nil
	})
	return out, head, err
}

// packageKeys are the names under which advisories for a component are filed.
func packageKeys(c Component) []string {
	keys := []string{c.Scope + "\x00" + matchName(c.Scope, c.Name)}
	if c.Source != "" && c.Source != c.Name {
		keys = append(keys, c.Scope+"\x00"+matchName(c.Scope, c.Source))
	}
	return keys
}

func dataAge(age time.Duration) string {
	switch days := int(age.Hours() / 24); {
	case age < 0:
		return "from the future, so the clock of this computer is wrong"
	case days == 0:
		return "less than a day old"
	case days == 1:
		return "1 day old"
	default:
		return strconv.Itoa(days) + " days old"
	}
}

// DataAge says how old a file is in words.
func (f DataFile) DataAge(now time.Time) string { return dataAge(f.Age(now)) }
