package collect

import (
	"cmp"
	"context"
	"errors"
	"strconv"
	"time"

	"golang.org/x/sys/windows"

	"github.com/1sec-project/1sec/internal/core"
)

func init() { core.FollowStartRecords = followStartRecords }

// followStartRecords reads record 4688 of the Security log as it is written.
func followStartRecords(ctx context.Context, each func(core.StartRecord), state func(string)) {
	query := windowsQuery(securityLog, []string{"processes"})
	last := fromNewest
	var log *eventLog
	defer func() {
		if log != nil {
			log.close()
		}
	}()
	pause := func(reason string) {
		state(reason)
		select {
		case <-ctx.Done():
		case <-time.After(windowsRetry):
		}
	}
	var asked time.Time
	for ctx.Err() == nil {
		if log == nil {
			next, err := wevtLogs{}.open(securityLog, query, last)
			if err != nil {
				pause(map[bool]string{true: core.StartRecordsNoRights, false: core.StartRecordsBroken}[errors.Is(err, windows.ERROR_ACCESS_DENIED)])
				continue
			}
			log, asked = next.(*wevtLog).eventLog, time.Time{}
		}
		if time.Since(asked) > 20*time.Second {
			asked = time.Now()
			if on, err := ProgramStartsRecorded(); err == nil && !on {
				state(core.StartRecordsOff)
			} else {
				state("")
			}
		}
		waiting, err := windows.WaitForSingleObject(log.signal, 500)
		if err == nil && waiting == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		if err == nil {
			err = log.read(func(text string) bool {
				r := decodeWindowsRecord(text)
				if r == nil || r.id != 4688 {
					return ctx.Err() == nil
				}
				last = max(last, r.number)
				number := func(name string) uint32 {
					n, _ := strconv.ParseUint(r.get(name), 0, 32)
					return uint32(n)
				}
				each(core.StartRecord{PID: number("NewProcessId"), Parent: number("ProcessId"), At: r.at, Path: r.get("NewProcessName"),
					ParentPath: r.get("ParentProcessName"), CommandLine: r.get("CommandLine"), User: cmp.Or(r.get("TargetUserName"), r.get("SubjectUserName"))})
				return ctx.Err() == nil
			})
		}
		if err != nil { // the log service restarted; go on behind the last record
			log.close()
			log = nil
			pause(core.StartRecordsBroken)
		}
	}
}

// ProgramStartsRecorded tells whether Windows writes a record for each program
// that starts.
func ProgramStartsRecorded() (bool, error) {
	recorded, err := auditBits(auditGUID(0x2b))
	return recorded&1 != 0, err
}
