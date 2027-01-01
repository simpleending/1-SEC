package restore

// Copies that lie on the disk as folders: ZFS, snapper on Btrfs, and the shadow
// copies of Windows.

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

type onDisk struct {
	folder  string
	shadows func(ctx context.Context, folder string) ([]Copy, error) // nil outside Windows
	tool    func(ctx context.Context, name string, args ...string) ([]byte, error)
	mounts  string // /proc/self/mountinfo
}

// OnDisk finds the copies that this computer made of a folder by itself.
func OnDisk(folder string) Source {
	return onDisk{folder: folder, shadows: shadowCopies, tool: systemProgram, mounts: "/proc/self/mountinfo"}
}

func (onDisk) OnDisk() bool { return true }

func (s onDisk) Copies(ctx context.Context) (copies []Copy, notes []string, err error) {
	for here := s.folder; ; here = filepath.Dir(here) {
		rel, relErr := filepath.Rel(here, s.folder)
		if relErr != nil {
			return nil, nil, relErr
		}
		// The nearest place counts: above it begins another file system.
		found, note := s.zfs(ctx, here, rel)
		if found == nil && note == "" {
			found, note = snapper(here, rel)
		}
		if note != "" {
			notes = append(notes, note)
		}
		if found != nil || note != "" {
			copies = found
			break
		}
		if here == filepath.Dir(here) {
			break
		}
	}
	if s.shadows != nil {
		found, err := s.shadows(ctx, s.folder)
		if err != nil {
			notes = append(notes, "The shadow copies of Windows could not be read: "+core.PlainText(err.Error(), 300))
		}
		copies = append(copies, found...)
	}
	if len(copies) > maxCopies {
		notes = append(notes, fmt.Sprintf("Only %d of %d copies are looked at.", maxCopies, len(copies)))
		copies = copies[:maxCopies]
	}
	without := 0
	copies = slices.DeleteFunc(copies, func(c Copy) bool {
		root, err := openCopy(c)
		if err != nil {
			without++
			return true
		}
		_ = root.Close()
		return false
	})
	if without > 0 {
		notes = append(notes, fmt.Sprintf("%d more copies do not hold this folder, or you may not read them.", without))
	}
	newestFirst(copies)
	return copies, notes, ctx.Err()
}

func newestFirst(copies []Copy) {
	slices.SortStableFunc(copies, func(a, b Copy) int { return b.Time.Compare(a.Time) })
}

// names lists the folders in a folder that holds snapshots.
func names(folder string) ([]string, error) {
	entries, err := os.ReadDir(folder)
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, err
}

// zfs looks for the folder that every ZFS file system has, also if it is hidden.
// Only the program of ZFS knows the time of a snapshot.
func (s onDisk) zfs(ctx context.Context, here, rel string) (copies []Copy, note string) {
	place := filepath.Join(here, ".zfs", "snapshot")
	found, err := names(place)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ""
	}
	if err != nil {
		return nil, "The snapshots in " + place + " could not be read. Try again as administrator."
	}
	times, err := s.zfsTimes(ctx, here)
	if err != nil {
		note = "The times of the ZFS snapshots are not known: " + core.PlainText(err.Error(), 200)
	}
	copies = []Copy{} // found, even if it is empty
	for _, name := range found {
		copies = append(copies, Copy{ID: "zfs:" + name, Time: times[name], About: "ZFS snapshot", base: filepath.Join(place, name), rel: rel})
	}
	return copies, note
}

var mountSpaces = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

func (s onDisk) zfsTimes(ctx context.Context, mount string) (map[string]time.Time, error) {
	data, err := os.ReadFile(s.mounts)
	if err != nil {
		return nil, err
	}
	dataset := ""
	for line := range strings.Lines(string(data)) {
		before, after, _ := strings.Cut(line, " - ")
		left, right := strings.Fields(before), strings.Fields(after)
		if len(left) > 4 && len(right) > 1 && right[0] == "zfs" && mountSpaces.Replace(left[4]) == mount {
			dataset = mountSpaces.Replace(right[1])
		}
	}
	if dataset == "" || dataset[0] == '-' {
		return nil, errors.New("the ZFS file system was not found in the list of mounts")
	}
	out, err := s.tool(ctx, "zfs", "list", "-H", "-p", "-t", "snapshot", "-d", "1", "-o", "name,creation", dataset)
	if err != nil {
		return nil, err
	}
	times := map[string]time.Time{}
	for line := range strings.Lines(string(out)) {
		name, created, _ := strings.Cut(strings.TrimRight(line, "\r\n"), "\t")
		seconds, err := strconv.ParseInt(strings.TrimSpace(created), 10, 64)
		if snapshot, ok := strings.CutPrefix(name, dataset+"@"); ok && err == nil {
			times[snapshot] = time.Unix(seconds, 0)
		}
	}
	return times, nil
}

// snapper reads .snapshots/NUMBER/snapshot and the time next to it, in UTC.
func snapper(here, rel string) (copies []Copy, note string) {
	place := filepath.Join(here, ".snapshots")
	found, err := names(place)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ""
	}
	if err != nil {
		return nil, "The snapshots in " + place + " could not be read. Try again as administrator."
	}
	for _, name := range found {
		if _, err := strconv.ParseUint(name, 10, 32); err != nil {
			continue
		}
		c := Copy{ID: "snapper:" + name, About: "snapper snapshot", base: filepath.Join(place, name, "snapshot"), rel: rel}
		var info struct {
			Date        string `xml:"date"`
			Description string `xml:"description"`
		}
		if data, err := readSmall(filepath.Join(place, name, "info.xml")); err == nil && xml.Unmarshal(data, &info) == nil {
			c.Time, _ = time.Parse(time.DateTime, strings.TrimSpace(info.Date))
			if info.Description != "" {
				c.About += ", " + core.PlainText(info.Description, 60)
			}
		}
		copies = append(copies, c)
	}
	return copies, "" // another program can use the same name, so go on if nothing fits
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 64<<10))
}

// openCopy goes into the folder inside the copy. A link in the copy cannot lead
// out of it, to files as they are now.
func openCopy(c Copy) (*os.Root, error) {
	base, err := os.OpenRoot(c.base)
	if err != nil || c.rel == "." {
		return base, err
	}
	defer base.Close()
	return base.OpenRoot(c.rel)
}

func (onDisk) Read(ctx context.Context, c Copy, content bool, visit func(Entry, io.Reader) error) error {
	root, err := openCopy(c)
	if err != nil {
		return fmt.Errorf("the copy %s cannot be read: %w", c.ID, err)
	}
	defer root.Close()
	return walk(root, ".", func(path string, entry fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if path == "." {
				return err
			}
			return visit(Entry{Path: path, Kind: Unreadable}, nil)
		}
		e := Entry{Path: path, Kind: kindOf(entry.Type())}
		if e.Kind != File {
			return visit(e, nil)
		}
		info, err := entry.Info()
		if err != nil {
			e.Kind = Unreadable
			return visit(e, nil)
		}
		e.Size, e.Time = info.Size(), info.ModTime()
		if !content {
			return visit(e, nil)
		}
		f, err := root.Open(filepath.FromSlash(path))
		if err != nil {
			e.Kind = Unreadable
			return visit(e, nil)
		}
		defer f.Close()
		return visit(e, f)
	})
}

// walk visits what is in a folder. fs.WalkDir goes into no folder whose name is
// not UTF-8, and old servers have such names. entry is nil with an error, which
// is about the folder itself.
func walk(root *os.Root, dir string, visit fs.WalkDirFunc) error {
	var entries []fs.DirEntry
	f, err := root.Open(filepath.FromSlash(dir))
	if err == nil {
		entries, err = f.ReadDir(-1)
		_ = f.Close()
	}
	if err != nil {
		if err := visit(dir, nil, err); err != nil {
			return err
		}
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, entry := range entries {
		name := entry.Name()
		if dir != "." {
			name = dir + "/" + name
		}
		err := visit(name, entry, nil)
		if err == nil && entry.IsDir() {
			err = walk(root, name, visit)
		}
		if err != nil && !errors.Is(err, fs.SkipDir) {
			return err
		}
	}
	return nil
}

func kindOf(mode fs.FileMode) Kind {
	switch {
	case mode.IsDir():
		return Folder
	case mode.IsRegular():
		return File
	case mode&fs.ModeSymlink != 0:
		return Link
	}
	return Special
}

// systemProgram runs a program from a folder of the system only.
func systemProgram(ctx context.Context, name string, args ...string) ([]byte, error) {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin"} {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			ctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			return output(exec.CommandContext(ctx, path, args...)) // #nosec G204 -- fixed program of the system, no shell
		}
	}
	return nil, fmt.Errorf("the program %s is missing", name)
}

// readShadows reads what the query of Windows gave: device, volume and time.
func readShadows(text, volume, rel string) (copies []Copy) {
	for line := range strings.Lines(text) {
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) != 3 || !strings.EqualFold(fields[1], volume) {
			continue
		}
		_, number, ok := strings.Cut(fields[0], "HarddiskVolumeShadowCopy")
		if _, err := strconv.ParseUint(number, 10, 32); err != nil || !ok || !strings.HasPrefix(fields[0], `\\?\GLOBALROOT\Device\`) {
			continue
		}
		at, _ := time.Parse(time.RFC3339Nano, fields[2])
		copies = append(copies, Copy{ID: "shadow:" + number, Time: at, About: "shadow copy of Windows", base: fields[0] + `\`, rel: rel})
	}
	return copies
}

// Clean gives the full path of a folder without links. The folder can be gone,
// because ransomware may have renamed it.
func Clean(folder string) (string, error) {
	folder, err := filepath.Abs(folder)
	if err != nil {
		return "", err
	}
	rest := ""
	for here := folder; ; here = filepath.Dir(here) {
		if real, err := filepath.EvalSymlinks(here); err == nil {
			return filepath.Join(real, rest), nil
		}
		if here == filepath.Dir(here) {
			return folder, nil
		}
		rest = filepath.Join(filepath.Base(here), rest)
	}
}
