package collect

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// Docker writes what a container prints into <folder>/<id>/<id>-json.log, one
// JSON record per line. This collector follows the containers with the wanted
// names, one reader for each, and hands the inner line to the usual readers. It
// needs no access to the Docker socket.

const (
	maxContainers      = 200
	maxContainerConfig = 8 << 20
	maxContainerLine   = 1 << 20
)

// containerLook is the time between two looks for new containers. Tests shorten it.
var containerLook = 2 * time.Second

type dockerCollector struct {
	folder string
	names  []string
	make   func(path, container string) Collector
	known  map[string]*container // by id
	stop   func()
	logger zerolog.Logger
	// problem is why something is not read, as it was last logged.
	problem string
}

type container struct {
	name    string
	config  os.FileInfo
	hadLog  bool // at the last look that knew the name
	missing bool
	reader  Collector
}

func newDockerCollector(folder string, names []string, reader func(path, container string) Collector) *dockerCollector {
	return &dockerCollector{folder: cmp.Or(folder, core.DockerFolder), names: names, make: reader, known: map[string]*container{}}
}

func (c *dockerCollector) Name() string {
	kind, _, _ := strings.Cut(c.make("", "").Name(), ":")
	return kind + ":" + c.folder
}

func (c *dockerCollector) Stop() error {
	if c.stop != nil {
		c.stop()
	}
	return nil
}

func (c *dockerCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if _, err := os.ReadDir(c.folder); err != nil {
		return err
	}
	c.logger = logger
	witness, _ := ctx.Value(sourceWitnessKey{}).(*sourceWitness)
	allNew := ctx.Value(fromStartKey{}) != nil
	// This collector reports for its readers: one that ends is no fault.
	ctx, cancel := context.WithCancel(context.WithValue(context.WithValue(ctx, mayVanishKey{}, true), sourceWitnessKey{}, (*sourceWitness)(nil)))
	look := func(first bool) {
		problem := c.look(ctx, bus, witness, first && !allNew)
		witness.check(problem != "", false, false)
		if problem != c.problem && problem != "" {
			logger.Warn().Str("folder", c.folder).Msg(problem)
		}
		c.problem = problem
	}
	look(true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer witness.stop()
		ticker := time.NewTicker(containerLook)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				for _, one := range c.known {
					c.end(one)
				}
				return
			case <-ticker.C:
				look(false)
			}
		}
	}()
	c.stop = func() { cancel(); <-done }
	return nil
}

func (c *dockerCollector) end(one *container) {
	if one.reader != nil {
		_ = one.reader.Stop()
		one.reader = nil
	}
}

// look starts a reader for each new container and ends those of removed ones. It
// returns what it could not do.
func (c *dockerCollector) look(ctx context.Context, bus *core.EventBus, witness *sourceWitness, atEnd bool) string {
	entries, err := os.ReadDir(c.folder)
	if err != nil {
		return "the folder with the containers cannot be read; 1-SEC needs the rights of root for it"
	}
	problems := map[string]bool{}
	there := map[string]bool{}
	wanted, reading := 0, 0
	for _, one := range c.known {
		if one.reader != nil {
			reading++
		}
	}
	for _, entry := range entries {
		id := entry.Name()
		if !entry.IsDir() {
			continue
		}
		one := c.known[id]
		if one == nil {
			one = &container{}
			c.known[id] = one
		}
		there[id], one.missing = true, false
		if err := one.readName(filepath.Join(c.folder, id, "config.v2.json")); err != nil {
			problems["the name of a container cannot be read, so its log is left out"] = true
		}
		log := filepath.Join(c.folder, id, id+"-json.log")
		_, err := os.Stat(log)
		// A log that was not there a moment ago is new as a whole. Docker can
		// write the name after it, so a container without a name is not seen yet.
		fromStart := !atEnd && !one.hadLog
		if atEnd || one.name != "" {
			one.hadLog = err == nil
		}
		if !c.wants(one.name) {
			c.end(one)
			continue
		}
		wanted++
		switch {
		case one.reader != nil:
			continue
		case err != nil:
			problems["the container "+one.name+" has no json-file log. Docker must use the log driver json-file for it"] = true
			continue
		case reading >= maxContainers:
			problems[fmt.Sprintf("more than %d containers fit these names; the others are not read. Use narrower names", maxContainers)] = true
			continue
		}
		readerCtx := context.WithValue(ctx, dockerLinesKey{}, &dockerLines{pieces: map[string]string{}, seen: witness})
		if readerCtx = context.WithValue(readerCtx, fromStartKey{}, nil); fromStart {
			readerCtx = context.WithValue(readerCtx, fromStartKey{}, true)
		}
		reader := c.make(log, one.name)
		if err := reader.Start(readerCtx, bus, c.logger); err != nil {
			one.hadLog = !fromStart
			problems["the log of the container "+one.name+" cannot be opened"] = true
			continue
		}
		one.reader = reader
		reading++
		c.logger.Info().Str("container", one.name).Msg("reading the log of a container")
	}
	for id, one := range c.known {
		if there[id] {
			continue
		}
		// The reader gets one more look to finish the last lines.
		if !one.missing {
			one.missing = true
			continue
		}
		c.end(one)
		delete(c.known, id)
	}
	if wanted == 0 {
		problems["no container has one of these names: "+strings.Join(c.names, ", ")] = true
	}
	return strings.Join(slices.Sorted(maps.Keys(problems)), "; ")
}

func (c *dockerCollector) wants(name string) bool {
	return name != "" && slices.ContainsFunc(c.names, func(pattern string) bool {
		ok, _ := path.Match(pattern, name) // checked by Validate
		return ok
	})
}

// readName takes only the name. The same file holds the secrets of the container.
func (one *container) readName(file string) error {
	info, err := os.Stat(file)
	if err != nil {
		return err
	}
	if one.config != nil && one.config.ModTime().Equal(info.ModTime()) && one.config.Size() == info.Size() {
		return nil
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	var about struct{ Name string }
	if err := json.NewDecoder(io.LimitReader(f, maxContainerConfig)).Decode(&about); err != nil {
		return err
	}
	one.config, one.name = info, strings.TrimPrefix(about.Name, "/")
	return nil
}

type dockerLinesKey struct{}

// dockerLines takes the records of Docker apart. Docker splits lines over 16
// KiB, and all pieces but the last have no line break.
type dockerLines struct {
	pieces map[string]string // by stream
	seen   *sourceWitness
}

func (d *dockerLines) read(line string, handler func(string) bool) bool {
	ok := d.inner(line, handler)
	d.seen.check(false, true, ok)
	return ok
}

func (d *dockerLines) inner(line string, handler func(string) bool) bool {
	var r struct {
		Log    *string `json:"log"`
		Stream string  `json:"stream"`
	}
	if json.Unmarshal([]byte(line), &r) != nil || r.Log == nil || r.Stream != "stdout" && r.Stream != "stderr" {
		return false
	}
	before, waiting := d.pieces[r.Stream]
	text, whole := strings.CutSuffix(*r.Log, "\n")
	tooLong := waiting && before == "" || len(before)+len(text) > maxContainerLine
	if !whole {
		if tooLong {
			before, text = "", "" // the rest is left out too
		}
		d.pieces[r.Stream] = before + text
		return !tooLong
	}
	delete(d.pieces, r.Stream)
	if tooLong {
		return false
	}
	text = strings.TrimSuffix(before+text, "\r")
	return text == "" || handler(text)
}
