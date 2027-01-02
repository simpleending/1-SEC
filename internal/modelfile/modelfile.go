// Package modelfile reads files that hold machine learning models and says
// whether opening one runs code. It reads them as data: nothing in a file is
// ever loaded, imported or run. What it cannot read, it reports as not read.
package modelfile

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Level says how much a finding matters.
type Level int

const (
	Note    Level = iota // worth knowing, changes nothing
	NotRead              // a part that was not judged
	Review               // no proof of harm, but a person should look
	Danger               // opening or using the file runs code or leaves its folder
)

var levelNames = [...]string{"note", "not_read", "review", "danger"}

func (l Level) String() string               { return levelNames[l] }
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// Kinds of findings.
const (
	KindCode     = "code"           // runs when the file is opened or used
	KindPath     = "path"           // points outside the folder of the model
	KindUnknown  = "unknown_code"   // needs program parts that are not known here
	KindTemplate = "template"       // chat template
	KindBroken   = "broken"         // does not follow its format
	KindNotRead  = "not_read"       // not read, or only partly
	KindName     = "name"           // the name says another format
	KindMetadata = "metadata"       // texts next to the weights
	KindExtra    = "unused_content" // bytes that no loader reads
)

type Finding struct {
	Level Level  `json:"level"`
	Kind  string `json:"kind"`
	Where string `json:"where,omitempty"` // the part inside the file
	What  string `json:"what"`
}

// Report is what is known about one file.
type Report struct {
	File     string    `json:"file,omitempty"`
	Format   string    `json:"format"`
	Size     int64     `json:"size"`
	Verdict  string    `json:"verdict"`
	Findings []Finding `json:"findings,omitempty"`
	LeftOut  int       `json:"findings_left_out,omitempty"`
}

// Verdicts of a file, from good to bad.
const (
	Clean   = "clean"
	Partly  = "not_fully_read"
	Look    = "review"
	Harmful = "dangerous"
)

func (r *Report) Worst() Level {
	worst := Note
	for _, f := range r.Findings {
		worst = max(worst, f.Level)
	}
	return worst
}

// Limits keep one file from taking all memory or time.
type Limits struct {
	Unpacked int64 // bytes that come out of compressed parts, all together
	Steps    int64 // pickle instructions, all together
	Values   int64 // of one pickle, kept at the same time; each takes about 100 bytes
}

var (
	FileLimits  = Limits{Unpacked: 8 << 30, Steps: 200_000_000, Values: 4_000_000}
	EventLimits = Limits{Unpacked: 32 << 20, Steps: 2_000_000, Values: 250_000}
)

const (
	maxFindings = 50
	maxDepth    = 5        // a file inside a file inside a file
	maxInMemory = 64 << 20 // a packed part that must be read from both ends
	maxMembers  = 100_000
	atTheEnd    = "archive at the end"
)

// Files that are no model at all end with one of these.
const (
	notKnown  = "the format is not known here"
	noneKnown = "an archive with no part that is known here"
)

type scan struct {
	report  *Report
	limits  *Limits // shared with trials
	depth   int
	packs   int
	cut     bool // only the first bytes of the file are there
	unknown map[string]bool
	seen    map[Finding]bool
	script  bool // inside a TorchScript file, whose own classes have names of their own
}

func newScan(name string, size int64, limits Limits) *scan {
	return &scan{report: &Report{File: name, Size: size}, limits: &limits, unknown: map[string]bool{}, seen: map[Finding]bool{}}
}

func (s *scan) add(level Level, kind, where, what string) {
	f := Finding{level, kind, where, what}
	if s.seen[f] {
		return
	}
	if len(s.seen) < 10*maxFindings {
		s.seen[f] = true
	}
	if len(s.report.Findings) < maxFindings {
		s.report.Findings = append(s.report.Findings, f)
		return
	}
	s.report.LeftOut++
	// A file can hold fifty harmless findings to hide the one that counts.
	for i, old := range s.report.Findings {
		if old.Level < level {
			s.report.Findings[i] = f
			return
		}
	}
}

// failed reports why reading stopped. Bytes that were never sent are no fault
// of the file.
func (s *scan) failed(where string, err error) {
	switch {
	case s.cut && errors.Is(err, io.ErrUnexpectedEOF):
		s.add(NotRead, KindNotRead, where, "only the first part of the file was there to read")
	case errors.Is(err, errLimit), errors.Is(err, errNotRead):
		s.add(NotRead, KindNotRead, where, err.Error())
	case errors.Is(err, io.ErrUnexpectedEOF):
		s.add(Review, KindBroken, where, "the file ends too early; the download may be incomplete")
	default:
		s.add(Review, KindBroken, where, "the file does not follow its format: "+err.Error())
	}
}

func (s *scan) finish() Report {
	if len(s.unknown) > 0 {
		names := make([]string, 0, len(s.unknown))
		for name := range s.unknown {
			names = append(names, name)
		}
		slices.Sort(names)
		more := ""
		if len(names) > 8 {
			names, more = names[:8], fmt.Sprintf(" and %d more", len(s.unknown)-8)
		}
		s.add(Review, KindUnknown, "", "opening it needs program parts that are not known here: "+strings.Join(names, ", ")+more)
	}
	slices.SortStableFunc(s.report.Findings, func(a, b Finding) int { return cmp.Compare(b.Level, a.Level) })
	s.report.Verdict = [...]string{Clean, Partly, Look, Harmful}[s.report.Worst()]
	if s.report.Format == "" {
		s.report.Format = "unknown"
	}
	return *s.report
}

// ReadFile judges one file on disk.
func ReadFile(path string) (Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return Report{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Report{}, err
	}
	if !info.Mode().IsRegular() {
		return Report{}, fmt.Errorf("%s is not a regular file", path)
	}
	return Read(f, info.Size(), path, FileLimits), nil
}

// Read judges a whole file.
func Read(at io.ReaderAt, size int64, name string, limits Limits) Report {
	s := newScan(name, size, limits)
	s.read(atSource(at, size), "", filepath.Base(name))
	return s.finish()
}

// ReadStart judges the first bytes of a file. fullSize is zero when it is not
// known, and then the bytes may be all of it or only a part.
func ReadStart(data []byte, fullSize int64, name string, limits Limits) Report {
	s := newScan(name, max(fullSize, int64(len(data))), limits)
	s.cut = fullSize != int64(len(data))
	s.read(atSource(strings.NewReader(string(data)), int64(len(data))), "", filepath.Base(name))
	return s.finish()
}

// read finds the format by the first bytes, because a name can say anything.
func (s *scan) read(src *source, where, name string) {
	if s.depth >= maxDepth {
		s.add(NotRead, KindNotRead, where, "files are packed into each other too deeply")
		return
	}
	s.depth++
	defer func() { s.depth-- }()

	head := src.peek(512)
	name = strings.ToLower(name)
	format := formatOf(head, name)
	outer := s.depth == 1
	if outer {
		s.report.Format = format
		if said := formatOfName(name); said != "" && format != "" && !fits(said, format) {
			s.add(Review, KindName, "", fmt.Sprintf("the name says %s, and the content is %s", said, format))
		}
	}
	if format != "" && format != "pickle" && format != "zip" {
		s.alsoPickle(src, where)
	}
	switch format {
	case "zip":
		s.readZip(src, where)
	case "tar":
		s.readTar(src, where)
	case "gzip", "zlib", "bzip2", "xz", "lzma":
		s.readPacked(src, where, name, format)
	case "lz4", "zstandard":
		s.add(NotRead, KindNotRead, where, "it is packed with "+format+", which is not read. Unpack it and check it again")
	case "numpy":
		s.readNumPy(src, where)
	case "hdf5":
		s.readHDF5(src, where)
	case "gguf":
		s.readGGUF(src, where)
	case "safetensors":
		s.readSafetensors(src, where)
	case "onnx":
		s.readONNX(src, where)
	case "tensorflow":
		s.readTensorFlow(src, where, name)
	case "json":
		s.readSettings(src, where, name)
	case "template":
		s.readTemplateFile(src, where)
	case "pickle":
		s.readPickles(src, where)
	default:
		if s.readTextPickle(src, where, name) {
			if outer {
				s.report.Format = "pickle"
			}
			return
		}
		if err := src.broken(); err != nil {
			s.failed(where, err)
		} else if outer {
			s.add(NotRead, KindNotRead, where, notKnown)
		} else {
			s.add(NotRead, KindNotRead, where, "it has the name of a model, and its format is not known here")
		}
	}
	// Some loaders look for an archive at the end, whatever stands before it.
	if format != "zip" && outer && src.at != nil && !s.cut && hasZipEnd(src) {
		s.readZip(atSource(src.at, src.size), atTheEnd)
	}
}
