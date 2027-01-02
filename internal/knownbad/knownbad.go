// Package knownbad compares files with lists of known malicious files and,
// when the operator has YARA installed, with YARA rules.
package knownbad

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"  // #nosec G501 -- old public lists name files by MD5
	"crypto/sha1" // #nosec G505 -- and by SHA-1
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	maxListBytes   = 1 << 30
	maxEntries     = 5_000_000
	maxNameBytes   = 100
	yaraTimeout    = 20 * time.Second
	maxYaraOutput  = 64 << 10
	defaultMaxFile = 64 << 20
	largestMaxFile = 1 << 30
)

// Config is what the operator sets.
type Config struct {
	Lists       []string
	YaraProgram string
	YaraRules   []string
	MaxFile     int64 // larger files are not read; 0 means 64 MiB
	AllSums     bool  // another list is asked too, so give every checksum of a file
}

type entry struct {
	key  [16]byte // the first half of a longer hash is unique enough
	name uint32
}

type kind struct {
	size    int
	new     func() hash.Hash
	entries []entry
}

// Checker holds the lists. It may be used by many goroutines.
type Checker struct {
	cfg     Config
	kinds   []*kind
	names   []string
	Entries int
	Ignored int // lines that hold no usable hash
}

// Result says what is known about one file.
type Result struct {
	Names  []string // what the lists or rules call it; empty when nothing is known
	SHA256 string
	Sums   []string // each checksum that was made, as the lists write it
	Rules  bool     // found by a YARA rule, not by its hash
	Info   os.FileInfo
}

var (
	// ErrSkipped marks files that are not checked: too large, not regular, or empty.
	ErrSkipped = errors.New("not checked")
	hexHash    = regexp.MustCompile(`(?i)^"?([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})"?$`)
	separator  = regexp.MustCompile(`[\s,;:]+`)
)

// Open reads the lists. One hash stands on each line, with an optional name.
// Lists in the ClamAV form hash:size:name work too.
func Open(cfg Config) (*Checker, error) {
	c := &Checker{cfg: cfg, names: []string{"Listed file"}, kinds: []*kind{
		{size: sha256.Size, new: sha256.New}, {size: sha1.Size, new: sha1.New}, {size: md5.Size, new: md5.New}}}
	if len(cfg.Lists) == 0 && len(cfg.YaraRules) == 0 && !cfg.AllSums {
		return nil, errors.New("needs at least one list or YARA rule file")
	}
	if c.cfg.MaxFile == 0 {
		c.cfg.MaxFile = defaultMaxFile
	}
	if c.cfg.MaxFile < 1 || c.cfg.MaxFile > largestMaxFile {
		return nil, fmt.Errorf("the largest file must be between 1 byte and %d MiB", largestMaxFile>>20)
	}
	if (cfg.YaraProgram == "") != (len(cfg.YaraRules) == 0) {
		return nil, errors.New("the YARA program and its rule files must be set together")
	}
	if cfg.YaraProgram != "" {
		if !filepath.IsAbs(cfg.YaraProgram) {
			return nil, errors.New("the YARA program needs its full path")
		}
		for _, path := range append([]string{cfg.YaraProgram}, cfg.YaraRules...) {
			if info, err := os.Stat(path); err != nil {
				return nil, err
			} else if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("%s is not a file", path)
			}
		}
	}
	named := map[string]uint32{}
	for _, path := range cfg.Lists {
		before := c.Entries
		if err := c.read(path, named); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if c.Entries == before {
			return nil, fmt.Errorf("%s holds no hash", path)
		}
	}
	for _, k := range c.kinds {
		slices.SortFunc(k.entries, func(a, b entry) int { return bytes.Compare(a.key[:], b.key[:]) })
	}
	return c, nil
}

func (c *Checker) read(path string, named map[string]uint32) error {
	f, err := os.Open(path) // #nosec G304 -- the operator names the list
	if err != nil {
		return err
	}
	defer f.Close()
	in := bufio.NewScanner(io.LimitReader(f, maxListBytes))
	in.Buffer(make([]byte, 64<<10), 64<<10)
	for in.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(in.Text(), "\ufeff"))
		if line == "" || line[0] == '#' {
			continue
		}
		words := separator.Split(line, 4)
		m := hexHash.FindStringSubmatch(words[0])
		if m == nil {
			c.Ignored++
			continue
		}
		if c.Entries >= maxEntries {
			return fmt.Errorf("more than %d hashes", maxEntries)
		}
		raw, _ := hex.DecodeString(m[1])
		e := entry{}
		copy(e.key[:], raw)
		if len(words) > 1 {
			name := strings.Trim(words[len(words)-1], `"`)
			if len(name) > maxNameBytes {
				name = name[:maxNameBytes]
			}
			if name = strings.ToValidUTF8(name, ""); name != "" && len(named) < 1<<20 {
				at, found := named[name]
				if !found {
					at = uint32(len(c.names)) // #nosec G115 -- at most a million names
					named[name] = at
					c.names = append(c.names, name)
				}
				e.name = at
			}
		}
		for _, k := range c.kinds {
			if k.size == len(raw) {
				k.entries = append(k.entries, e)
			}
		}
		c.Entries++
	}
	return in.Err()
}

// Hash looks up a hash that another program reported.
func (c *Checker) Hash(text string) (string, bool) {
	m := hexHash.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return "", false
	}
	raw, _ := hex.DecodeString(m[1])
	for _, k := range c.kinds {
		if k.size == len(raw) {
			return c.find(k, raw)
		}
	}
	return "", false
}

func (c *Checker) find(k *kind, sum []byte) (string, bool) {
	at, found := slices.BinarySearchFunc(k.entries, sum[:16], func(e entry, key []byte) int { return bytes.Compare(e.key[:], key) })
	if !found {
		return "", false
	}
	return c.names[k.entries[at].name], true
}

// File reads one file and says whether it is known.
func (c *Checker) File(ctx context.Context, path string) (Result, error) {
	// Without waiting: somebody may put a pipe there, which has no other end.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- reading the file is the purpose
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Result{}, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > c.cfg.MaxFile {
		return Result{}, ErrSkipped
	}
	sums := make([]hash.Hash, len(c.kinds))
	var out []io.Writer
	for i, k := range c.kinds {
		if len(k.entries) > 0 || k.size == sha256.Size || c.cfg.AllSums {
			sums[i] = k.new()
			out = append(out, sums[i])
		}
	}
	n, err := io.Copy(io.MultiWriter(out...), io.LimitReader(f, c.cfg.MaxFile+1))
	if err != nil {
		return Result{}, err
	}
	if n > c.cfg.MaxFile {
		return Result{}, ErrSkipped // it grew while it was read
	}
	r := Result{Info: info}
	for i, k := range c.kinds {
		if sums[i] == nil {
			continue
		}
		sum := sums[i].Sum(nil)
		r.Sums = append(r.Sums, hex.EncodeToString(sum))
		if k.size == sha256.Size {
			r.SHA256 = hex.EncodeToString(sum)
		}
		if name, found := c.find(k, sum); found && len(r.Names) == 0 {
			r.Names = []string{name}
		}
	}
	if len(r.Names) > 0 || c.cfg.YaraProgram == "" {
		return r, nil
	}
	r.Names, err = c.yara(ctx, path)
	r.Rules = len(r.Names) > 0
	return r, err
}

// yara runs the operator's own YARA program. Every rule file is its own run,
// so one broken file does not switch off the others.
func (c *Checker) yara(ctx context.Context, path string) (names []string, failed error) {
	target, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	for _, rules := range c.cfg.YaraRules {
		run, stop := context.WithTimeout(ctx, yaraTimeout)
		cmd := exec.CommandContext(run, c.cfg.YaraProgram, "--no-warnings", "--timeout=10", rules, target) // #nosec G204 -- set by the operator, no shell
		out, complaint := &limited{}, &limited{}
		cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, complaint, time.Second
		err := cmd.Run()
		stop()
		if err != nil {
			line, _, _ := strings.Cut(strings.TrimSpace(complaint.String()), "\n")
			failed = fmt.Errorf("YARA with %s: %w: %.200s", rules, err, line)
			continue
		}
		for line := range strings.Lines(out.String()) {
			if name, _, found := strings.Cut(line, " "); found && len(names) < 20 && len(name) <= maxNameBytes && !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	return names, failed
}

// limited keeps the first part of what a program writes.
type limited struct{ bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if room := maxYaraOutput - l.Len(); room > 0 {
		l.Buffer.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
