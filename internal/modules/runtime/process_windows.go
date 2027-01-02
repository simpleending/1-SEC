package runtime

import (
	"errors"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type toolhelpSource struct{}

func newProcessSource() (processSource, error) { return toolhelpSource{}, nil }

func (toolhelpSource) snapshot(limit int) (processSnapshot, error) {
	handle, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return processSnapshot{}, err
	}
	defer windows.CloseHandle(handle)
	var snap processSnapshot
	var row windows.ProcessEntry32
	row.Size = uint32(unsafe.Sizeof(row))
	for err = windows.Process32First(handle, &row); err == nil; err = windows.Process32Next(handle, &row) {
		if row.ProcessID == 0 || row.ProcessID == 4 { // Idle and System are the kernel
			continue
		}
		if len(snap.entries) >= limit {
			snap.truncated = true
			return snap, nil
		}
		entry := processEntry{pid: row.ProcessID, ppid: row.ParentProcessID, name: processBaseName(windows.UTF16ToString(row.ExeFile[:]))}
		process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.pid)
		if err == nil {
			entry.started = creationTime(process)
			_ = windows.CloseHandle(process)
		} else if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			continue // ended during the read
		}
		snap.entries = append(snap.entries, entry)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return processSnapshot{}, err
	}
	return snap, nil
}

// processBaseName drops ".exe" because the detector's names have no extension.
// The full name stays in executable_path.
func processBaseName(name string) string {
	if n := len(name) - 4; n > 0 && strings.EqualFold(name[n:], ".exe") {
		return name[:n]
	}
	return name
}

func creationTime(process windows.Handle) time.Time {
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(process, &created, &exited, &kernel, &user) != nil || created.Nanoseconds() <= 0 {
		return time.Time{}
	}
	return time.Unix(0, created.Nanoseconds()).UTC()
}

// created is the start time of the program that has this number now.
func (toolhelpSource) created(pid uint32) time.Time {
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return time.Time{}
	}
	defer windows.CloseHandle(process)
	return creationTime(process)
}

func (toolhelpSource) detail(entry processEntry) processDetail {
	var d processDetail
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.pid)
	if err != nil {
		return d
	}
	defer windows.CloseHandle(process)
	// The open handle pins this process, so one identity check covers all reads.
	if entry.started.IsZero() || !creationTime(process).Equal(entry.started) {
		return d
	}
	path := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(path))
	if windows.QueryFullProcessImageName(process, 0, &path[0], &size) == nil {
		d.path = windows.UTF16ToString(path[:size])
	}
	d.commandLine, d.cut = windowsCommandLine(process)
	return d
}

// windowsCommandLine asks the kernel for the command line (Windows 8.1 and
// later) instead of reading the other process's memory.
func windowsCommandLine(process windows.Handle) (string, bool) {
	const header = unsafe.Sizeof(windows.NTUnicodeString{})
	var need uint32
	_ = windows.NtQueryInformationProcess(process, windows.ProcessCommandLineInformation, nil, 0, &need)
	if uintptr(need) <= header || need > 128<<10 {
		return "", false
	}
	buffer := make([]uint64, (need+7)/8) // aligned for the header's pointer
	if windows.NtQueryInformationProcess(process, windows.ProcessCommandLineInformation, unsafe.Pointer(&buffer[0]), need, &need) != nil {
		return "", false
	}
	length := uintptr((*windows.NTUnicodeString)(unsafe.Pointer(&buffer[0])).Length)
	if length == 0 || header+length > uintptr(len(buffer))*8 {
		return "", false
	}
	// The text directly follows the header in the same buffer.
	text := unsafe.Slice((*uint16)(unsafe.Add(unsafe.Pointer(&buffer[0]), header)), length/2)
	line := strings.ToValidUTF8(windows.UTF16ToString(text), "?")
	if len(line) > maxCommandLineBytes {
		return strings.ToValidUTF8(line[:maxCommandLineBytes], ""), true
	}
	return line, false
}
