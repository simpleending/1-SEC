// Package hostcheck reads the security settings of this computer. It changes
// nothing. A setting that cannot be read is unknown, never a pass.
package hostcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	Pass    = "pass"
	Fail    = "fail"
	Unknown = "unknown"

	maxRead        = 1 << 20
	maxFiles       = 64
	commandTimeout = 10 * time.Second
)

// Result is one check of this computer.
type Result struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"` // pass, fail or unknown
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"` // only for a fail
}

// Summary counts the results.
type Summary struct {
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	Unknown int `json:"unknown"`
}

func Summarize(results []Result) (s Summary) {
	for _, r := range results {
		switch r.Status {
		case Pass:
			s.Pass++
		case Fail:
			s.Fail++
		default:
			s.Unknown++
		}
	}
	return s
}

// Meta is what a permission check needs to know about a file.
type Meta struct {
	Mode     fs.FileMode
	UID      uint32
	OwnerSet bool // false where the system has no owner numbers
}

// Account is a local account of Windows.
type Account struct {
	Name     string
	RID      uint32
	Disabled bool
}

// Policy is the local password policy of Windows.
type Policy struct {
	MinPasswordLength uint32
	LockoutThreshold  uint32
}

// Env reads this computer. Tests put sample files and outputs in its place.
type Env struct {
	OS     string // linux, darwin or windows
	Admin  bool   // root, or an elevated administrator
	Path   string // the PATH of this process
	System string // the Windows system folder

	Read func(path string) ([]byte, error)
	Stat func(path string) (Meta, error)
	Glob func(pattern string) ([]string, error)
	// Run starts one program by its full path and returns both outputs.
	Run func(ctx context.Context, path string, args ...string) (out string, exit int, err error)

	// Windows only. A missing key or value is fs.ErrNotExist.
	Number   func(key, value string) (uint64, error)
	Text     func(key, value string) (string, error)
	HasKey   func(key string) (bool, error)
	Accounts func() ([]Account, error)
	Policy   func() (Policy, error)

	AccountDetails func() ([]AccountDetail, error)
}

type outcome struct{ status, detail string }

func pass(format string, a ...any) outcome    { return outcome{Pass, fmt.Sprintf(format, a...)} }
func fail(format string, a ...any) outcome    { return outcome{Fail, fmt.Sprintf(format, a...)} }
func unknown(format string, a ...any) outcome { return outcome{Unknown, fmt.Sprintf(format, a...)} }

type check struct {
	id, title, fix string
	run            func(*host) outcome
}

// host is one run of the checks. Answers that several checks use are kept.
type host struct {
	*Env
	ctx context.Context
	ssh *sshSettings
}

func checks(goos string) []check {
	switch goos {
	case "linux":
		return linuxChecks
	case "darwin":
		return macChecks
	case "windows":
		return windowsChecks
	}
	return nil
}

// Supported says if there are checks for this system.
func Supported(goos string) bool { return checks(goos) != nil }

// IDs returns every check ID on any system, once.
func IDs() []string {
	var ids []string
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, c := range checks(goos) {
			ids = append(ids, c.id)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// Run does every check for env.OS, in the order of the table.
func Run(ctx context.Context, env *Env) []Result {
	h := &host{Env: env, ctx: ctx}
	table := checks(env.OS)
	results := make([]Result, 0, len(table))
	for _, c := range table {
		o := unknown("stopped before this check ran")
		if ctx.Err() == nil {
			o = c.run(h)
		}
		r := Result{ID: c.id, Title: c.title, Status: o.status, Detail: clip(o.detail)}
		if o.status == Fail {
			r.Fix = c.fix
		}
		results = append(results, r)
	}
	return results
}

// clip keeps one result to one short line.
func clip(s string) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "?")), " ")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r < 0xa0 {
			return '?'
		}
		return r
	}, s)
	if len(s) > 240 {
		s = strings.ToValidUTF8(s[:237], "") + "..."
	}
	return s
}

// list shows a few names and counts the rest.
func list(names []string) string {
	const shown = 8
	if len(names) <= shown {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:shown], ", "), len(names)-shown)
}

// why says in plain words why something could not be read.
func why(err error, what string) outcome {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return unknown("not enough rights to read %s; run as root or administrator", what)
	case errors.Is(err, fs.ErrNotExist):
		return unknown("%s was not found", what)
	}
	return unknown("could not read %s: %v", what, err)
}

func (h *host) exists(path string) bool { _, err := h.Stat(path); return err == nil }

// program returns the first of these full paths that exists.
func (h *host) program(paths ...string) string {
	for _, p := range paths {
		if h.exists(p) {
			return p
		}
	}
	return ""
}

var errNoProgram = errors.New("the program is not installed")

// run starts the first of these programs that exists.
func (h *host) run(paths []string, args ...string) (string, int, error) {
	p := h.program(paths...)
	if p == "" {
		return "", -1, errNoProgram
	}
	return h.Run(h.ctx, p, args...)
}

// readBounded reads a whole ordinary file, up to the limit.
func readBounded(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not an ordinary file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRead+1))
	if err == nil && len(data) > maxRead {
		err = fmt.Errorf("larger than %d bytes", maxRead)
	}
	return data, err
}

// glob is filepath.Glob, but a folder that may not be read is an error there
// and not an empty list.
func glob(pattern string) ([]string, error) {
	if dir := filepath.Dir(pattern); !strings.ContainsAny(dir, "*?[") {
		f, err := os.Open(dir)
		if err == nil {
			_, err = f.Readdirnames(1)
			_ = f.Close()
		}
		if errors.Is(err, fs.ErrPermission) {
			return nil, err
		}
	}
	return filepath.Glob(pattern)
}

type capped struct {
	buf  bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := maxRead - c.buf.Len(); n > room {
		p, c.over = p[:max(room, 0)], true
	}
	c.buf.Write(p)
	return n, nil
}

// runProgram starts a program without a shell, with a time and an output limit.
// A program that ran and ended with an error code is not an error here.
func runProgram(ctx context.Context, env []string, path string, args ...string) (string, int, error) {
	if !filepath.IsAbs(path) {
		return "", -1, errors.New("a full program path is needed")
	}
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- full paths from the check tables, fixed arguments
	cmd.Env = env
	cmd.WaitDelay = time.Second
	var out capped
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var ended *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return "", -1, fmt.Errorf("%s did not finish in time", filepath.Base(path))
	case out.over:
		return "", -1, fmt.Errorf("%s printed more than %d bytes", filepath.Base(path), maxRead)
	case errors.As(err, &ended):
		return out.buf.String(), ended.ExitCode(), nil
	case err != nil:
		return "", -1, err
	}
	return out.buf.String(), 0, nil
}
