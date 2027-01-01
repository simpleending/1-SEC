package core

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// FindProcess reads which program has this process number now.
func FindProcess(pid uint32) (ProcessRun, error) {
	dir := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	f, err := os.Open(dir + "/stat")
	if err != nil {
		return ProcessRun{}, errProcessGone
	}
	data, err := io.ReadAll(io.LimitReader(f, 4096))
	_ = f.Close()
	if err != nil {
		return ProcessRun{}, errProcessGone
	}
	p, err := parseProcessStat(data)
	if err != nil || p.PID != pid {
		return ProcessRun{}, errors.New("unreadable process record")
	}
	p.Path, _ = os.Readlink(dir + "/exe")
	return p, nil
}

// parseProcessStat looks for the last ')', because a name may hold anything.
func parseProcessStat(line []byte) (ProcessRun, error) {
	bad := errors.New("unreadable process record")
	open, end := bytes.IndexByte(line, '('), bytes.LastIndexByte(line, ')')
	if open < 1 || end <= open {
		return ProcessRun{}, bad
	}
	fields := strings.Fields(string(line[end+1:])) // from field 3, the state
	if len(fields) < 20 {
		return ProcessRun{}, bad
	}
	pid, err1 := strconv.ParseUint(strings.TrimSpace(string(line[:open])), 10, 31)
	parent, err2 := strconv.ParseUint(fields[1], 10, 31)
	start, err3 := strconv.ParseUint(fields[19], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return ProcessRun{}, bad
	}
	return ProcessRun{PID: uint32(pid), Parent: uint32(parent), Start: start, Name: string(line[open+1 : end])}, nil
}

// endProcess opens a handle first. It stays bound to one run, so the check and
// the signal are about the same program.
func endProcess(p ProcessRun) error {
	fd, err := unix.PidfdOpen(int(p.PID), 0)
	if errors.Is(err, unix.ESRCH) {
		return errProcessGone
	}
	if err != nil {
		return fmt.Errorf("this system offers no safe way to stop one program: %w", err)
	}
	defer unix.Close(fd)
	now, err := FindProcess(p.PID)
	if err != nil {
		return err
	}
	if now.Start != p.Start || now.Path != p.Path {
		return errProcessChanged
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil {
		if errors.Is(err, unix.ESRCH) {
			return errProcessGone
		}
		return fmt.Errorf("stop process %d: %w", p.PID, err)
	}
	// #nosec G115 -- the kernel returns descriptors as a C int, so this one fits.
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		if n, err := unix.Poll(poll, 200); n > 0 && err == nil {
			return nil
		}
	}
	return fmt.Errorf("process %d got the signal but has not ended yet", p.PID)
}
