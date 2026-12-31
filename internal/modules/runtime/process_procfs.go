package runtime

// Linux /proc parsing. It has no build tag so fixtures can test it on any system.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	procTicksPerSecond = 100        // USER_HZ on every Linux platform Go builds for here
	kernelThreadFlag   = 0x00200000 // PF_KTHREAD
	maxProcStatBytes   = 4 << 20
)

type procfsSource struct {
	root string
	boot time.Time
}

func newProcfsSource(root string) (*procfsSource, error) {
	data, err := readBounded(filepath.Join(root, "stat"), maxProcStatBytes)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "btime "); ok {
			if seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil && seconds > 0 {
				return &procfsSource{root: root, boot: time.Unix(seconds, 0).UTC()}, nil
			}
		}
	}
	return nil, errors.New("boot time not found")
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func (p *procfsSource) snapshot(limit int) (processSnapshot, error) {
	dir, err := os.Open(p.root)
	if err != nil {
		return processSnapshot{}, err
	}
	names, err := dir.Readdirnames(-1)
	_ = dir.Close()
	if err != nil {
		return processSnapshot{}, err
	}
	var pids []uint32
	for _, name := range names {
		if pid, err := strconv.ParseUint(name, 10, 31); err == nil && pid > 0 {
			pids = append(pids, uint32(pid))
		}
	}
	if len(pids) == 0 {
		return processSnapshot{}, errors.New("no process entries")
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	snap := processSnapshot{hidden: pids[0] != 1}
	for _, pid := range pids {
		entry, kernel, err := p.entry(pid)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) || kernel {
			continue // ended during the read, or a kernel thread
		}
		if len(snap.entries) >= limit {
			snap.truncated = true
			break
		}
		if err != nil {
			entry = processEntry{pid: pid}
		}
		snap.entries = append(snap.entries, entry)
	}
	return snap, nil
}

func (p *procfsSource) entry(pid uint32) (processEntry, bool, error) {
	data, err := readBounded(p.file(pid, "stat"), 4096)
	if err != nil {
		return processEntry{}, false, err
	}
	entry, ticks, flags, err := parseProcStat(string(data))
	if err != nil || entry.pid != pid {
		return processEntry{}, false, errors.New("invalid process stat")
	}
	const perTick = uint64(time.Second / procTicksPerSecond)
	if ticks > uint64(1<<62)/perTick {
		return processEntry{}, false, errors.New("invalid process start time")
	}
	entry.started = p.boot.Add(time.Duration(ticks * perTick))
	return entry, flags&kernelThreadFlag != 0, nil
}

// parseProcStat finds the last ')' because a program name may contain anything.
func parseProcStat(line string) (entry processEntry, ticks, flags uint64, err error) {
	open, end := strings.IndexByte(line, '('), strings.LastIndexByte(line, ')')
	bad := errors.New("invalid process stat")
	if open < 1 || end <= open {
		return entry, 0, 0, bad
	}
	pid, err := strconv.ParseUint(strings.TrimSpace(line[:open]), 10, 31)
	fields := strings.Fields(line[end+1:]) // starts at field 3, state
	if err != nil || len(fields) < 20 {
		return entry, 0, 0, bad
	}
	ppid, err1 := strconv.ParseUint(fields[1], 10, 31)
	flags, err2 := strconv.ParseUint(fields[6], 10, 64)
	ticks, err3 := strconv.ParseUint(fields[19], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return entry, 0, 0, bad
	}
	name := line[open+1 : end]
	if name == "" {
		name = "?"
	}
	return processEntry{pid: uint32(pid), ppid: uint32(ppid), name: name}, ticks, flags, nil
}

func (p *procfsSource) detail(entry processEntry) processDetail {
	var d processDetail
	// The program may end at any moment, so the most telling part comes first.
	if data, err := readBounded(p.file(entry.pid, "cmdline"), maxCommandLineBytes+1); err == nil {
		d.commandLine, d.cut = joinArguments(data)
	}
	d.path, _ = os.Readlink(p.file(entry.pid, "exe"))
	if data, err := readBounded(p.file(entry.pid, "status"), 16<<10); err == nil {
		d.uid = parseStatusUID(string(data))
	}
	d.place = p.place(entry.pid, d.path)
	// This reads the tables of all connections, so only for programs that take commands.
	if name := programName(entry.name); shellProgram.MatchString(name) || scriptProgram.MatchString(name) {
		d.place.network = networkStreams(p.root, entry.pid)
	}
	if again, _, err := p.entry(entry.pid); err == nil && !again.started.Equal(entry.started) {
		return processDetail{} // another program has this number now
	}
	// When it ended while reading, what was read before that is still true.
	return d
}

// place looks for a container: other mounts than the host, on a layered disk of
// its own. A systemd service with a private folder has other mounts only.
func (p *procfsSource) place(pid uint32, program string) (at processPlace) {
	if dir, err := os.Readlink(p.file(pid, "cwd")); err == nil && strings.HasPrefix(dir+"/", "/dev/shm/") {
		at.folder = dir
	}
	if in, err := os.Readlink(p.file(pid, "fd/0")); err == nil {
		at.piped = strings.HasPrefix(in, "pipe:[")
	}
	own, _ := os.Readlink(filepath.Join(p.root, "self", "ns", "mnt"))
	its, _ := os.Readlink(p.file(pid, "ns/mnt"))
	if own == "" || its == "" || own == its {
		return at
	}
	layers := func(file string) string {
		data, _ := readBounded(file, 256<<10)
		return writtenLayer(string(data))
	}
	layer := layers(p.file(pid, "mountinfo"))
	if layer == "" || layer == layers(filepath.Join(p.root, "self", "mountinfo")) {
		return at
	}
	at.container = its
	if stat, err := readBounded(p.file(pid, "stat"), 4096); err == nil {
		_, rest, _ := strings.Cut(string(stat[bytes.LastIndexByte(stat, ')')+1:]), " ")
		fields := strings.Fields(rest) // starts at field 3, state
		at.terminal = len(fields) > 4 && fields[4] != "0"
	}
	if strings.HasPrefix(program, "/") && !strings.Contains(program, "/../") {
		info, err := os.Lstat(layer + program)
		at.added = err == nil && info.Mode().IsRegular()
	}
	return at
}

// writtenLayer is the folder that holds what a container changed on its disk.
func writtenLayer(mounts string) (upper string) {
	for _, line := range strings.Split(mounts, "\n") {
		left, right, ok := strings.Cut(line, " - ")
		fields, disk := strings.Fields(left), strings.Fields(right)
		if !ok || len(fields) < 5 || len(disk) < 3 || fields[4] != "/" {
			continue
		}
		upper = "" // the last one mounted there counts
		if disk[0] != "overlay" {
			continue
		}
		for _, option := range strings.Split(disk[len(disk)-1], ",") {
			if dir, found := strings.CutPrefix(option, "upperdir="); found {
				upper = dir
			}
		}
	}
	return upper
}

// age does not depend on the clock, which may be set after the start.
func (p *procfsSource) age(started time.Time) time.Duration {
	data, _ := readBounded(filepath.Join(p.root, "uptime"), 100)
	up, _, _ := strings.Cut(string(data), " ")
	seconds, err := strconv.ParseFloat(up, 64)
	if err != nil {
		return time.Since(started)
	}
	return time.Duration(seconds*float64(time.Second)) - started.Sub(p.boot)
}

func (p *procfsSource) file(pid uint32, name string) string {
	return filepath.Join(p.root, strconv.FormatUint(uint64(pid), 10), name)
}

func joinArguments(data []byte) (string, bool) {
	cut := len(data) > maxCommandLineBytes
	if cut {
		data = data[:maxCommandLineBytes]
	}
	data = bytes.TrimRight(data, "\x00")
	return strings.ToValidUTF8(string(bytes.ReplaceAll(data, []byte{0}, []byte{' '})), "?"), cut
}

func parseStatusUID(status string) string {
	for _, line := range strings.Split(status, "\n") {
		if value, ok := strings.CutPrefix(line, "Uid:"); ok {
			fields := strings.Fields(value)
			if len(fields) == 4 {
				if _, err := strconv.ParseUint(fields[1], 10, 32); err == nil {
					return fields[1] // effective
				}
			}
			return ""
		}
	}
	return ""
}

// parseProcArgs reads the macOS kern.procargs2 layout: argument count, program
// path, padding, then arguments. The environment follows and is never returned.
func parseProcArgs(data []byte) (path, commandLine string, cut bool) {
	if len(data) < 5 {
		return "", "", false
	}
	count := binary.LittleEndian.Uint32(data)
	rest := data[4:]
	end := bytes.IndexByte(rest, 0)
	if end < 0 {
		return "", "", false
	}
	path = string(rest[:end])
	rest = bytes.TrimLeft(rest[end:], "\x00")
	size := 0
	for ; count > 0; count-- {
		end := bytes.IndexByte(rest[size:], 0)
		if end < 0 {
			return path, "", false // incomplete: the end of the arguments is unknown
		}
		size += end + 1
		if size > maxCommandLineBytes {
			break
		}
	}
	commandLine, cut = joinArguments(rest[:size])
	return path, commandLine, cut
}
