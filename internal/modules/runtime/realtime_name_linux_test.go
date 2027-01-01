package runtime

import (
	"syscall"
	"testing"
	"unsafe"
)

func TestInotifyNameEndsAtFirstZeroByte(t *testing.T) {
	const size = syscall.SizeofInotifyEvent
	name := []byte("drop.sh\x00\x00\x00\x00\x00\x00\x00\x0d")
	buf := make([]byte, size+len(name))
	raw := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[0]))
	raw.Wd, raw.Mask, raw.Len = 1, syscall.IN_CREATE, uint32(len(name))
	copy(buf[size:], name)
	m := &linuxRealtimeFileMonitor{fd: -1, wds: map[int]string{1: "/dev/shm"}}
	var got []FileChange
	m.parseEvents(buf, func(c FileChange) { got = append(got, c) }, func(string) {})
	if len(got) != 1 || got[0].Path != "/dev/shm/drop.sh" || classifyRealtimeFileChange(got[0]) == nil {
		t.Fatalf("padding became part of the name, so the script was not recognised: %+v", got)
	}
}
