package runtime

import (
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

type sysctlSource struct{}

func newProcessSource() (processSource, error) { return sysctlSource{}, nil }

func (sysctlSource) snapshot(limit int) (processSnapshot, error) {
	list, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return processSnapshot{}, err
	}
	var snap processSnapshot
	for i := range list {
		if list[i].Proc.P_pid <= 0 { // kernel_task
			continue
		}
		if len(snap.entries) >= limit {
			snap.truncated = true
			break
		}
		snap.entries = append(snap.entries, kinfoEntry(&list[i]))
	}
	return snap, nil
}

func kinfoEntry(k *unix.KinfoProc) processEntry {
	entry := processEntry{pid: uint32(k.Proc.P_pid), ppid: uint32(max(k.Eproc.Ppid, 0)), name: unix.ByteSliceToString(k.Proc.P_comm[:])}
	if k.Proc.P_starttime.Sec > 0 {
		entry.started = time.Unix(k.Proc.P_starttime.Unix()).UTC()
	}
	return entry
}

func (sysctlSource) detail(entry processEntry) processDetail {
	var d processDetail
	if data, err := unix.SysctlRaw("kern.procargs2", int(entry.pid)); err == nil { // same account only
		d.path, d.commandLine, d.cut = parseProcArgs(data)
	}
	again, err := unix.SysctlKinfoProc("kern.proc.pid", int(entry.pid))
	if err != nil || !kinfoEntry(again).started.Equal(entry.started) {
		return processDetail{} // ended or replaced while reading
	}
	d.uid = strconv.FormatUint(uint64(again.Eproc.Ucred.Uid), 10)
	return d
}
