package core

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// FindProcess reads which program has this process number now.
func FindProcess(pid uint32) (ProcessRun, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return ProcessRun{}, errProcessGone
	}
	if err != nil {
		return ProcessRun{}, err
	}
	defer windows.CloseHandle(h)
	return readRun(h, pid)
}

func readRun(h windows.Handle, pid uint32) (ProcessRun, error) {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return ProcessRun{}, err
	}
	// Somebody may still hold a handle to a program that has ended.
	const stillActive = 259
	var code uint32
	if windows.GetExitCodeProcess(h, &code) == nil && code != stillActive {
		return ProcessRun{}, errProcessGone
	}
	p := ProcessRun{PID: pid, Start: uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)}
	path := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(path))
	if windows.QueryFullProcessImageName(h, 0, &path[0], &size) == nil {
		p.Path = windows.UTF16ToString(path[:size])
		p.Name = p.Path
		for i := len(p.Path) - 1; i >= 0; i-- {
			if p.Path[i] == '\\' {
				p.Name = p.Path[i+1:]
				break
			}
		}
	}
	return p, nil
}

// endProcess checks and ends the program through the same handle, which stays
// bound to one run.
func endProcess(p ProcessRun) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, p.PID)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return errProcessGone
	}
	if err != nil {
		return fmt.Errorf("open process %d: %w", p.PID, err)
	}
	defer windows.CloseHandle(h)
	now, err := readRun(h, p.PID)
	if err != nil {
		return err
	}
	if now.Start != p.Start || now.Path != p.Path {
		return errProcessChanged
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("stop process %d: %w", p.PID, err)
	}
	if event, err := windows.WaitForSingleObject(h, 3000); err != nil || event != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("process %d was told to end but has not ended yet", p.PID)
	}
	return nil
}
