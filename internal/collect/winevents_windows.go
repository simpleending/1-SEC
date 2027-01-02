package collect

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	evtCreateBookmark = wevtapi.NewProc("EvtCreateBookmark")
	evtQuery          = wevtapi.NewProc("EvtQuery")
	evtOpenConfig     = wevtapi.NewProc("EvtOpenChannelConfig")
	evtGetConfig      = wevtapi.NewProc("EvtGetChannelConfigProperty")

	advapi32    = windows.NewLazySystemDLL("advapi32.dll")
	auditQuery  = advapi32.NewProc("AuditQuerySystemPolicy")
	auditFree   = advapi32.NewProc("AuditFree")
	errAccessNo = windows.ERROR_ACCESS_DENIED
)

const (
	evtAfterBookmark  = 3
	evtChannelPath    = 0x1
	evtOldestFirst    = 0x100
	evtNewestFirst    = 0x200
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
	if info.enabled = value.value&0xffffffff != 0; !info.enabled {
		return info, nil
	}
	if info.oldest, err = endOfLog(path, evtOldestFirst); err != nil || info.oldest == 0 {
		return info, err
	}
	info.newest, err = endOfLog(path, evtNewestFirst)
	return info, err
}

var recordNumber = regexp.MustCompile(`<EventRecordID>(\d{1,18})</EventRecordID>`)

// endOfLog is the number of the first or last record, or 0 in an empty log. The
// log has a number for its oldest record too, but that one starts again when
// the log is cleared, while the records keep counting.
func endOfLog(path *uint16, from uintptr) (int64, error) {
	results, _, err := evtQuery.Call(0, uintptr(unsafe.Pointer(path)), 0, evtChannelPath|from)
	if results == 0 {
		return 0, windowsLogError(err)
	}
	defer evtClose.Call(results) //nolint:errcheck // nothing to do about it
	var record uintptr
	var n uint32
	if ok, _, err := evtNext.Call(results, 1, uintptr(unsafe.Pointer(&record)), 0, 0, uintptr(unsafe.Pointer(&n))); ok == 0 {
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return 0, nil
		}
		return 0, err
	}
	defer evtClose.Call(record) //nolint:errcheck // nothing to do about it
	m := recordNumber.FindStringSubmatch(renderRecord(record))
	if m == nil {
		return 0, errors.New("a record of the log has no number")
	}
	return strconv.ParseInt(m[1], 10, 64)
}

// accountName is the name that this computer knows for an account, or "".
func accountName(sid string) string {
	id, err := windows.StringToSid(sid)
	if err != nil {
		return ""
	}
	name, _, _, err := id.LookupAccount("")
	if err != nil {
		return ""
	}
	return name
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
	recorded, err := auditBits(part)
	return recorded != 0, err
}

// auditBits is 1 when success is recorded, 2 for failure and 3 for both.
func auditBits(part windows.GUID) (uint32, error) {
	if err := auditQuery.Find(); err != nil {
		return 0, err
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
		return 0, err
	}
	recorded := info.recorded & 3
	_, _, _ = auditFree.Call(uintptr(unsafe.Pointer(info)))
	return recorded, nil
}
