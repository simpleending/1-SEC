package exposure

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// What govulncheck says about the way from the own source to the weak function.
const (
	UseCalled    = "called"
	UseNotCalled = "no_call_seen"
)

// callFrame is one step of a way through the source. The first step is the weak
// function, and the last one is in the own source.
type callFrame struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Package  string `json:"package"`
	Function string `json:"function"`
	Receiver string `json:"receiver"`
	Position *struct {
		File string `json:"filename"`
		Line int    `json:"line"`
	} `json:"position"`
}

type callReport struct {
	module, version string
	imported        bool
	functions       []string
	places          []string
}

const maxCallFindings = 200_000

// AddGovulncheck reads the JSON that govulncheck wrote for the same project. It
// follows calls through other packages, which AddUses does not. It can only order the
// findings: none is left out because of it.
func (r *Report) AddGovulncheck(target string, raw []byte) error {
	known := map[string][]*callReport{}
	level, mode, count := "", "", 0
	d := json.NewDecoder(bytes.NewReader(raw))
	for {
		var message struct {
			Config *struct {
				Level string `json:"scan_level"`
				Mode  string `json:"scan_mode"`
			} `json:"config"`
			Finding *struct {
				OSV   string      `json:"osv"`
				Trace []callFrame `json:"trace"`
			} `json:"finding"`
		}
		err := d.Decode(&message)
		if err == io.EOF {
			break
		}
		if count++; err != nil || count > maxCallFindings {
			return errors.New("the file is not the whole output of govulncheck -format json")
		}
		if message.Config != nil {
			level, mode = message.Config.Level, message.Config.Mode
		}
		if message.Finding == nil || len(message.Finding.Trace) == 0 {
			continue
		}
		weak, own := message.Finding.Trace[0], message.Finding.Trace[len(message.Finding.Trace)-1]
		id := message.Finding.OSV
		at := slices.IndexFunc(known[id], func(c *callReport) bool { return c.module == weak.Module })
		if at < 0 {
			known[id] = append(known[id], &callReport{module: weak.Module, version: strings.TrimPrefix(weak.Version, "v")})
			at = len(known[id]) - 1
		}
		c := known[id][at]
		c.imported = c.imported || weak.Package != ""
		if weak.Function == "" {
			continue
		}
		name := path.Base(weak.Package) + "."
		if weak.Receiver != "" {
			name += strings.TrimPrefix(weak.Receiver, "*") + "."
		}
		if name = clean(name+weak.Function, 200); !slices.Contains(c.functions, name) && len(c.functions) < maxUsePlaces {
			c.functions = append(c.functions, name)
		}
		if own.Position != nil && own.Position.File != "" {
			place := fmt.Sprintf("%s:%d", clean(inside(target, own.Position.File), 1024), own.Position.Line)
			if !slices.Contains(c.places, place) && len(c.places) < maxUsePlaces {
				c.places = append(c.places, place)
			}
		}
	}
	if level == "" {
		return errors.New("the file is not the output of govulncheck -format json")
	}
	if level != "symbol" {
		r.UsageNotes = append(r.UsageNotes, "govulncheck did not look at functions; run it without -scan")
	}
	if mode == "binary" {
		r.UsageNotes = append(r.UsageNotes, "govulncheck read a program and not the source, so it names functions that are in the program, called or not")
	}
	missing, other := 0, 0
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Scope != "go" {
			continue
		}
		var c *callReport
		for _, id := range append([]string{f.ID}, f.Aliases...) {
			for _, one := range known[id] {
				if one.module == f.Name {
					c = one
				}
			}
		}
		switch {
		case c == nil:
			missing++
		case c.version != strings.TrimPrefix(f.Version, "v"):
			other++
		case len(c.functions) > 0 && mode != "binary":
			f.Use = &Use{State: UseCalled, Places: c.places, Functions: c.functions}
		case level == "symbol" && mode != "binary":
			f.Use = &Use{State: UseNotCalled}
		}
	}
	if missing > 0 {
		r.UsageNotes = append(r.UsageNotes, fmt.Sprintf("govulncheck says nothing about %d Go findings. Its list may be older, or it left out a package of another system", missing))
	}
	if other > 0 {
		r.UsageNotes = append(r.UsageNotes, fmt.Sprintf("govulncheck saw another version in %d Go findings, so its answer was not used there", other))
	}
	return nil
}

// inside shortens a path to the part below the project.
func inside(target, file string) string {
	if full, err := filepath.Abs(target); err == nil && filepath.IsAbs(file) {
		if rel, err := filepath.Rel(full, file); err == nil && filepath.IsLocal(rel) {
			file = rel
		}
	}
	return filepath.ToSlash(file)
}
