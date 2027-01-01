package restore

// Copies that restic or borg made. The user's own program reads them, with the
// password and the place that the user gave it. 1-SEC never asks for a password.

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxProgramOutput = 64 << 20
	maxErrorText     = 4 << 10
)

// firstBytes keeps the start of what a program says about a problem.
type firstBytes struct{ text bytes.Buffer }

func (b *firstBytes) Write(p []byte) (int, error) {
	b.text.Write(p[:min(len(p), max(0, maxErrorText-b.text.Len()))])
	return len(p), nil
}

func programError(cmd *exec.Cmd, err error, said *firstBytes) error {
	return fmt.Errorf("%s: %w: %s", filepath.Base(cmd.Path), err, core.PlainText(said.text.String(), 400))
}

// streamed runs a program and hands its output to read while it runs.
func streamed(cmd *exec.Cmd, read func(io.Reader) error) error {
	said := &firstBytes{}
	cmd.Stderr, cmd.WaitDelay = said, 5*time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	readErr := read(out)
	if readErr != nil {
		_ = cmd.Process.Kill() // it would wait for somebody who reads
	} else {
		_, _ = io.Copy(io.Discard, out)
	}
	err = cmd.Wait()
	if readErr != nil {
		if said.text.Len() > 0 { // usually the reason why the output broke off
			return programError(cmd, readErr, said)
		}
		return readErr
	}
	if err != nil {
		return programError(cmd, err, said)
	}
	return nil
}

func output(cmd *exec.Cmd) (data []byte, err error) {
	err = streamed(cmd, func(r io.Reader) error {
		var err error
		if data, err = io.ReadAll(io.LimitReader(r, maxProgramOutput+1)); err == nil && len(data) > maxProgramOutput {
			err = errors.New("the answer is too long")
		}
		return err
	})
	return data, err
}

type program struct {
	path   string
	borg   bool
	repo   string // "" leaves it to the environment of the program
	folder string
}

var borgArchive = regexp.MustCompile(`^[^\s:/][^\s/]{0,254}$`)

// Program reads the copies of restic or borg. word is the name of the program
// or its full path.
func Program(word, repo, folder string) (Source, error) {
	kind := strings.TrimSuffix(strings.ToLower(filepath.Base(word)), ".exe")
	if kind != "restic" && kind != "borg" {
		return nil, fmt.Errorf("%q is not known; use restic or borg, or the full path of one", core.PlainText(word, 80))
	}
	if strings.HasPrefix(repo, "-") || strings.Contains(repo, "::") {
		return nil, errors.New("the repository must be a place, without the name of an archive")
	}
	path, err := exec.LookPath(word)
	if err != nil {
		return nil, fmt.Errorf("1-SEC does not install %s: %w", kind, err)
	}
	return &program{path: path, borg: kind == "borg", repo: repo, folder: folder}, nil
}

func (*program) OnDisk() bool { return false }

func (p *program) command(ctx context.Context, args ...string) *exec.Cmd {
	if !p.borg {
		args = append(args, "--no-lock") // change nothing in the repository
		if p.repo != "" {
			args = append(args, "--repo="+p.repo)
		}
	}
	return exec.CommandContext(ctx, p.path, args...) // #nosec G204 -- the program that the user named, no shell
}

func (p *program) Copies(ctx context.Context) (copies []Copy, notes []string, err error) {
	if p.borg {
		place := p.repo
		if place == "" {
			place = "::" // borg takes it from BORG_REPO
		}
		out, err := output(p.command(ctx, "list", "--json", place))
		if err != nil {
			return nil, nil, err
		}
		copies, strange, err := borgCopies(out)
		notes = append(notes, "borg does not say here which folders an archive holds.")
		if strange > 0 {
			notes = append(notes, fmt.Sprintf("%d archives have a name that 1-SEC does not pass on.", strange))
		}
		return copies, notes, err
	}
	out, err := output(p.command(ctx, "snapshots", "--json"))
	if err != nil {
		return nil, nil, err
	}
	copies, others, err := resticCopies(out, p.folder)
	if others > 0 {
		notes = append(notes, fmt.Sprintf("%d more snapshots do not hold this folder.", others))
	}
	return copies, notes, err
}

func resticCopies(data []byte, folder string) (copies []Copy, others int, err error) {
	var list []struct {
		ID    string    `json:"id"`
		Time  time.Time `json:"time"`
		Host  string    `json:"hostname"`
		Paths []string  `json:"paths"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, 0, fmt.Errorf("the list of restic cannot be read: %w", err)
	}
	for _, s := range list {
		holds := false
		for _, path := range s.Paths {
			holds = holds || inside(path, folder)
		}
		if !holds || !resticID.MatchString(s.ID) {
			others++
			continue
		}
		copies = append(copies, Copy{ID: "restic:" + s.ID[:8], Time: s.Time, About: "restic, computer " + core.PlainText(s.Host, 60), name: s.ID})
	}
	newestFirst(copies)
	return copies, others, nil
}

var resticID = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

func borgCopies(data []byte) (copies []Copy, strange int, err error) {
	var list struct {
		Archives []struct {
			Name  string `json:"name"`
			Start string `json:"start"`
			Time  string `json:"time"`
		} `json:"archives"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, 0, fmt.Errorf("the list of borg cannot be read: %w", err)
	}
	for _, a := range list.Archives {
		if !borgArchive.MatchString(a.Name) {
			strange++
			continue
		}
		text := a.Start
		if text == "" {
			text = a.Time
		}
		copies = append(copies, Copy{ID: "borg:" + a.Name, Time: borgTime(text), About: "borg", name: a.Name})
	}
	newestFirst(copies)
	return copies, strange, nil
}

// borgTime reads the local time without a zone that borg 1 writes.
func borgTime(text string) time.Time {
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		at, _ = time.ParseInLocation("2006-01-02T15:04:05", text, time.Local)
	}
	return at
}

// treePath is how the program writes the folder: restic puts the letter of a
// drive first, and borg leaves out the first slash.
func (p *program) treePath() string {
	volume := filepath.VolumeName(p.folder)
	path := strings.Trim(filepath.ToSlash(p.folder[len(volume):]), "/")
	if letter := strings.TrimSuffix(volume, ":"); letter != "" && !p.borg {
		path = strings.Trim(letter+"/"+path, "/")
	}
	return path
}

// relative gives the name below the folder, or "" for what is not below it.
func (p *program) relative(name string) string {
	name = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(name, "./"), "/"), "/")
	folder := p.treePath()
	if folder == "" {
		return name
	}
	below, ok := strings.CutPrefix(name, folder+"/")
	if !ok {
		return ""
	}
	return below
}

func (p *program) Read(ctx context.Context, c Copy, content bool, visit func(Entry, io.Reader) error) error {
	archive := p.repo + "::" + c.name
	switch {
	case content && p.borg:
		return streamed(p.command(ctx, "export-tar", archive, "-", "pp:"+p.treePath()), func(r io.Reader) error { return p.readTar(r, visit) })
	case content:
		cmd := p.command(ctx, "dump", "--archive=tar", c.name, "/"+p.treePath())
		return streamed(cmd, func(r io.Reader) error { return p.readTar(r, visit) })
	case p.borg:
		return streamed(p.command(ctx, "list", "--json-lines", archive, "pp:"+p.treePath()), func(r io.Reader) error { return p.readLines(r, visit) })
	}
	return streamed(p.command(ctx, "ls", "--json", "--recursive", c.name, "/"+p.treePath()), func(r io.Reader) error { return p.readLines(r, visit) })
}

// readLines reads the list of files, where restic and borg use the same words
// for the path, the size and the time.
func (p *program) readLines(r io.Reader, visit func(Entry, io.Reader) error) error {
	d := json.NewDecoder(r)
	for {
		var line struct {
			Type   string `json:"type"`
			Path   string `json:"path"`
			Size   int64  `json:"size"`
			MTime  string `json:"mtime"`
			Source string `json:"source"`
		}
		if err := d.Decode(&line); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return fmt.Errorf("the list of files cannot be read: %w", err)
		}
		e := Entry{Path: p.relative(line.Path), Size: max(0, line.Size), Time: borgTime(line.MTime)}
		if e.Path == "" { // also the first line of restic, which describes the snapshot
			continue
		}
		switch line.Type {
		case "file", "-":
			if line.Source != "" { // borg: a second name of this other file
				e.Kind = Link
			}
		case "dir", "d":
			e.Kind = Folder
		case "symlink", "l":
			e.Kind = Link
		default:
			e.Kind = Special
		}
		if err := visit(e, nil); err != nil {
			return err
		}
	}
}

func (p *program) readTar(r io.Reader, visit func(Entry, io.Reader) error) error {
	archive := tar.NewReader(r)
	for {
		h, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) { // the writer checks each name
			return fmt.Errorf("the copy broke off: %w", err)
		}
		e := Entry{Path: p.relative(h.Name), Size: h.Size, Time: h.ModTime}
		if e.Path == "" {
			continue
		}
		var content io.Reader
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeGNUSparse:
			content = archive
		case tar.TypeDir:
			e.Kind = Folder
		case tar.TypeSymlink, tar.TypeLink:
			e.Kind = Link
		default:
			e.Kind = Special
		}
		if err := visit(e, content); err != nil {
			return err
		}
	}
}
