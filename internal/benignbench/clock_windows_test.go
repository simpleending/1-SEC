package benignbench

import (
	"golang.org/x/sys/windows"
	"unsafe"
)

// QueryPerformanceCounter avoids millisecond clock quantization on Windows.
// Each serial measurement loop owns its own scratch value.
func newClock() func() int64 {
	dll := windows.NewLazySystemDLL("kernel32.dll")
	counter := dll.NewProc("QueryPerformanceCounter")
	frequency := dll.NewProc("QueryPerformanceFrequency")
	var stamp, hz int64
	if ok, _, _ := frequency.Call(uintptr(unsafe.Pointer(&hz))); ok == 0 || hz <= 0 {
		panic("no counter frequency")
	}
	read := func() int64 {
		if ok, _, _ := counter.Call(uintptr(unsafe.Pointer(&stamp))); ok == 0 {
			panic("no performance counter")
		}
		return stamp
	}
	zero := read()
	return func() int64 {
		elapsed := read() - zero
		return (elapsed/hz)*1e9 + (elapsed%hz)*1e9/hz
	}
}
