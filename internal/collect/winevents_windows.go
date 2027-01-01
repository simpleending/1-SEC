package collect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	evtCreateBookmark = wevtapi.NewProc("EvtCreateBookmark")
	evtOpenLog        = wevtapi.NewProc("EvtOpenLog")
	evtGetLogInfo     = wevtapi.NewProc("EvtGetLogInfo")
	evtOpenConfig     = wevtapi.NewProc("EvtOpenChannelConfig")
	evtGetConfig      = wevtapi.NewProc("EvtGetChannelConfigProperty")

	advapi32    = windows.NewLazySystemDLL("advapi32.dll")
	auditQuery  = advapi32.NewProc("AuditQuerySystemPolicy")
	auditFree   = advapi32.NewProc("AuditFree")
	errAccessNo = windows.ERROR_ACCESS_DENIED
)

const (
	evtAfterBookmark  = 3
	evtChannelPath    = 1
	evtRecordCount    = 5
	evtOldestRecord   = 6
	evtConfigEnabled  = 0
	errChannelMissing = windows.Errno(15007) // ERROR_EVT_CHANNEL_NOT_FOUND
)

// evtVariant is EVT_VARIANT: a value of up to 8 bytes, a count and a type.
type evtVariant struct {
	value uint64
	count uint32
	kind  uint32
}

type wevtLogs struct{}

func systemWindowsLogs() windowsLogs { return wevtLogs{} }

func windowsLogError(err error) error {
	if errors.Is(err, errChannelMissing) {
		return errNoSuchLog
	}
	return err
}

func (wevtLogs) info(log string) (windowsLogInfo, error) {
	info := windowsLogInfo{}
	if err := wevtapi.Load(); err != nil {
		return info, err
	}
	path, err := windows.UTF16PtrFromString(log)
	if err != nil {
		return info, err
	}
	config, _, err := evtOpenConfig.Call(0, uintptr(unsafe.Pointer(path)), 0)
	if config == 0 {
		return info, windowsLogError(err)
	}
	defer evtClose.Call(config) //nolint:errcheck // nothing to do about it
	var value evtVariant
	var used uint32
	if ok, _, err := evtGetConfig.Call(config, evtConfigEnabled, 0, unsafe.Sizeof(value), uintptr(unsafe.Pointer(&value)), uintptr(unsafe.Pointer(&used))); ok == 0 {
		return info, err
	}
	if info.enabled = uint32(value.value) != 0; !info.enabled {
		return info, nil
	}
	handle, _, err := evtOpenLog.Call(0, uintptr(unsafe.Pointer(path)), evtChannelPath)
	if handle == 0 {
		return info, windowsLogError(err)
	}
	defer evtClose.Call(handle) //nolint:errcheck // nothing to do about it
	var numbers [2]int64
	for i, property := range []uintptr{evtRecordCount, evtOldestRecord} {
		value = evtVariant{}
		if ok, _, err := evtGetLogInfo.Call(handle, property, unsafe.Sizeof(value), uintptr(unsafe.Pointer(&value)), uintptr(unsafe.Pointer(&used))); ok == 0 {
			return info, err
		}
		numbers[i] = int64(value.value & (1<<62 - 1)) // #nosec G115 -- the mask keeps it positive
	}
	if numbers[0] > 0 {
		info.oldest, info.newest = numbers[1], numbers[1]+numbers[0]-1
	}
	return info, nil
}

type wevtLog struct {
	*eventLog
	busy bool // more records wait than the last turn took
}

func (wevtLogs) open(log, query string, from int64) (windowsLog, error) {
	if from <= 0 {
		mode := uintptr(evtFutureEvents)
		if from == fromOldest {
			mode = evtFromOldest
		}
		l, err := subscribeEventLog(log, query, 0, mode)
		if err != nil {
			return nil, windowsLogError(err)
		}
		return &wevtLog{eventLog: l}, nil
	}
	mark, err := windows.UTF16PtrFromString(fmt.Sprintf("<BookmarkList><Bookmark Channel='%s' RecordId='%d' IsCurrent='true'/></BookmarkList>", log, from))
	if err != nil {
		return nil, err
	}
	bookmark, _, err := evtCreateBookmark.Call(uintptr(unsafe.Pointer(mark)))
	if bookmark == 0 {
		return nil, fmt.Errorf("the place in the log %s cannot be used: %w", log, err)
	}
	defer evtClose.Call(bookmark) //nolint:errcheck // nothing to do about it
	l, err := subscribeEventLog(log, query, bookmark, evtAfterBookmark)
	if err != nil {
		return nil, windowsLogError(err)
	}
	return &wevtLog{eventLog: l}, nil
}

func (l *wevtLog) read(limit int, each func(string) bool) (bool, error) {
	if !l.busy {
		// Without the signal nothing waits, and Windows calls the question an
		// error. The signal is reset first: a record that comes while the others
		// are read sets it again.
		if state, err := windows.WaitForSingleObject(l.signal, 0); err != nil || state != windows.WAIT_OBJECT_0 {
			return false, err
		}
		if err := windows.ResetEvent(l.signal); err != nil {
			return false, err
		}
	}
	l.busy = false
	for read := 0; read < limit; read += evtBatch {
		more, err := l.batch(each)
		if err != nil || !more {
			return false, err
		}
	}
	l.busy = true
	return true, nil
}

func (wevtLogs) wait(ctx context.Context, logs []windowsLog) {
	signals := []windows.Handle{}
	for _, l := range logs {
		if log, ok := l.(*wevtLog); ok {
			signals = append(signals, log.signal)
		}
	}
	if len(signals) > 0 {
		if _, err := windows.WaitForMultipleObjects(signals, false, 1000); err == nil {
			return
		}
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
	}
}

// The parts of the audit policy that the groups need. Windows knows them by
// these numbers in every language.
var auditParts = []struct {
	group string
	parts []windows.GUID // the group is silent when all of them are off
}{
	{"signins", []windows.GUID{auditGUID(0x15)}},
	{"processes", []windows.GUID{auditGUID(0x2b)}},
	{"tasks", []windows.GUID{auditGUID(0x27)}},
	{"accounts", []windows.GUID{auditGUID(0x35), auditGUID(0x37)}},
	{"kerberos", []windows.GUID{auditGUID(0x40), auditGUID(0x42)}},
	{"directory", []windows.GUID{auditGUID(0x3b)}},
	{"shares", []windows.GUID{auditGUID(0x44)}},
}

// auditGUID is 0cce92xx-69ae-11d9-bed3-505054503030, as ntsecapi.h has it.
func auditGUID(n uint32) windows.GUID {
	return windows.GUID{Data1: 0x0cce9200 + n, Data2: 0x69ae, Data3: 0x11d9, Data4: [8]byte{0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30}}
}

func (wevtLogs) unaudited(groups []string) ([]string, error) {
	var silent []string
	for _, a := range auditParts {
		if !slices.Contains(groups, a.group) {
			continue
		}
		on := false
		for _, part := range a.parts {
			state, err := auditState(part)
			if err != nil {
				return nil, err
			}
			on = on || state
		}
		if !on {
			silent = append(silent, a.group)
		}
	}
	return silent, nil
}

// auditState reads whether one part of the audit policy is on. It changes nothing.
func auditState(part windows.GUID) (bool, error) {
	if err := auditQuery.Find(); err != nil {
		return false, err
	}
	// AUDIT_POLICY_INFORMATION: the part, what is recorded, the category.
	var info *struct {
		part     windows.GUID
		recorded uint32
		category windows.GUID
	}
	ok, _, err := auditQuery.Call(uintptr(unsafe.Pointer(&part)), 1, uintptr(unsafe.Pointer(&info)))
	if ok&0xff == 0 || info == nil {
		if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
			err = errAccessNo
		}
		return false, err
	}
	on := info.recorded&3 != 0 // 1 success, 2 failure
	_, _, _ = auditFree.Call(uintptr(unsafe.Pointer(info)))
	return on, nil
}
