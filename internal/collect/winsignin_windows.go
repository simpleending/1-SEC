package collect

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"github.com/rs/zerolog"
	"golang.org/x/sys/windows"

	"github.com/1sec-project/1sec/internal/core"
)

var (
	wevtapi      = windows.NewLazySystemDLL("wevtapi.dll")
	evtSubscribe = wevtapi.NewProc("EvtSubscribe")
	evtNext      = wevtapi.NewProc("EvtNext")
	evtRender    = wevtapi.NewProc("EvtRender")
	evtClose     = wevtapi.NewProc("EvtClose")
)

const (
	evtFutureEvents = 1
	evtFromOldest   = 2
	evtRenderXML    = 1
	evtBatch        = 64
	// Windows limits an event to 64 KB, but marks like < grow when it is written
	// as XML.
	maxRecordBytes = 1 << 20
)

var signInQuery = fmt.Sprintf("*[System[(EventID=%d or EventID=%d)]]", windowsSignedIn, windowsRefused)

// eventLog is one subscription. Windows sets the signal when records wait.
type eventLog struct {
	results uintptr
	signal  windows.Handle
}

func openEventLog(channel, query string, from uintptr) (*eventLog, error) {
	return subscribeEventLog(channel, query, 0, from)
}

func subscribeEventLog(channel, query string, bookmark, from uintptr) (*eventLog, error) {
	if err := wevtapi.Load(); err != nil {
		return nil, err
	}
	path, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return nil, err
	}
	filter, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(query, "<") {
		path = nil // a query in XML names the log itself
	}
	signal, err := windows.CreateEvent(nil, 1, 1, nil) // reset by hand, set now
	if err != nil {
		return nil, err
	}
	results, _, callErr := evtSubscribe.Call(0, uintptr(signal), uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(filter)), bookmark, 0, 0, from)
	if results == 0 {
		_ = windows.CloseHandle(signal)
		return nil, fmt.Errorf("opening the Windows log %s: %w", channel, callErr)
	}
	return &eventLog{results, signal}, nil
}

func (l *eventLog) close() {
	_, _, _ = evtClose.Call(l.results)
	_ = windows.CloseHandle(l.signal)
}

// read hands every waiting record to each until it returns false.
func (l *eventLog) read(each func(record string) bool) error {
	for {
		more, err := l.batch(each)
		if err != nil {
			return err
		}
		if !more {
			return windows.ResetEvent(l.signal)
		}
	}
}

// batch hands over the next records and reports whether more may wait. A record
// that is too large or cannot be read comes as an empty text.
func (l *eventLog) batch(each func(record string) bool) (bool, error) {
	var records [evtBatch]uintptr
	var n uint32
	ok, _, err := evtNext.Call(l.results, evtBatch, uintptr(unsafe.Pointer(&records[0])), 0, 0, uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return false, nil
		}
		return false, err
	}
	more := true
	for _, record := range records[:n] {
		if more {
			more = each(renderRecord(record))
		}
		_, _, _ = evtClose.Call(record)
	}
	return more, nil
}

func renderRecord(record uintptr) string {
	buffer := make([]uint16, 4<<10)
	for {
		var used, properties uint32
		ok, _, err := evtRender.Call(0, record, evtRenderXML, uintptr(len(buffer)*2), uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&properties)))
		if ok != 0 {
			return windows.UTF16ToString(buffer)
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || used > maxRecordBytes || int(used) <= len(buffer)*2 {
			return ""
		}
		buffer = make([]uint16, used/2+1)
	}
}

// WindowsSignInsProblem says why the Security log cannot be read, or returns nil.
func WindowsSignInsProblem() error {
	log, err := openEventLog("Security", signInQuery, evtFutureEvents)
	if err != nil {
		return err
	}
	log.close()
	return nil
}

func (c *WindowsSignInCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	log, err := openEventLog(c.channel, signInQuery, evtFutureEvents)
	if err != nil {
		return err
	}
	witness, _ := ctx.Value(sourceWitnessKey{}).(*sourceWitness)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.stop = func() { cancel(); <-done }
	go func() {
		defer close(done)
		defer witness.stop()
		defer func() { log.close() }()
		for ctx.Err() == nil {
			state, err := windows.WaitForSingleObject(log.signal, 1000)
			if err == nil && state == uint32(windows.WAIT_TIMEOUT) {
				witness.check(false, false, false)
				continue
			}
			if err == nil {
				err = log.read(func(record string) bool {
					confirmed := record != "" // too large or damaged
					if event := c.parse(record); event != nil {
						confirmed = publishCollectedEvent(bus, event, logger)
					}
					witness.check(false, true, confirmed)
					return ctx.Err() == nil
				})
			}
			if err == nil {
				continue
			}
			// The log service restarted, or records were overwritten before they
			// were read. Start again at the newest record.
			logger.Warn().Err(err).Str("collector", c.Name()).Msg("reading sign-ins was interrupted; some may be missing")
			for err != nil && ctx.Err() == nil {
				witness.check(true, false, false)
				select {
				case <-ctx.Done():
				case <-time.After(2 * time.Second):
				}
				var next *eventLog
				if next, err = openEventLog(c.channel, signInQuery, evtFutureEvents); err == nil {
					log.close()
					log = next
				}
			}
		}
	}()
	return nil
}
