package runtime

// Asks WMI for programs and scripts that it starts when something happens. This
// talks to the COM interface of Windows itself (wbemcli.h).

import (
	"cmp"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ole32            = windows.NewLazySystemDLL("ole32.dll")
	oleaut32         = windows.NewLazySystemDLL("oleaut32.dll")
	coCreateInstance = ole32.NewProc("CoCreateInstance")
	coSetBlanket     = ole32.NewProc("CoSetProxyBlanket")
	sysAllocString   = oleaut32.NewProc("SysAllocString")
	sysFreeString    = oleaut32.NewProc("SysFreeString")
	variantClear     = oleaut32.NewProc("VariantClear")

	wbemLocatorClass = windows.GUID{Data1: 0x4590F811, Data2: 0x1D3A, Data3: 0x11D0, Data4: [8]byte{0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}
	wbemLocatorID    = windows.GUID{Data1: 0xDC12A687, Data2: 0x737F, Data3: 0x11CF, Data4: [8]byte{0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24}}
)

// Places in the tables of functions, in the order of wbemcli.h.
const (
	comRelease        = 2
	wbemConnectServer = 3
	wbemExecQuery     = 20
	wbemNext          = 4
	wbemGet           = 4

	maxConsumers = 1000
)

type comObject struct{ table *[32]uintptr }

func (o *comObject) call(function int, arguments ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.table[function], append([]uintptr{uintptr(unsafe.Pointer(o))}, arguments...)...) // #nosec G103 -- a call through the function table
	if int32(r) < 0 {                                                                                              // #nosec G115 -- a result code has 32 bits
		return fmt.Errorf("WMI answered 0x%08X", uint32(r)) // #nosec G115 -- as above
	}
	if function != comRelease && r == 1 {
		return errNoMore
	}
	return nil
}

var errNoMore = fmt.Errorf("no more")

type comText struct{ at uintptr }

func newComText(s string) comText {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return comText{}
	}
	r, _, _ := sysAllocString.Call(uintptr(unsafe.Pointer(p))) // #nosec G103 -- copied by the call
	return comText{r}
}

func (t comText) free() { _, _, _ = sysFreeString.Call(t.at) }

type comVariant struct {
	kind uint16
	_    [3]uint16
	data [2]uintptr
}

// text reads one value of a WMI object.
func (o *comObject) text(name string) string {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	var v comVariant
	if o.call(wbemGet, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&v)), 0, 0) != nil { // #nosec G103 -- arguments of the call
		return ""
	}
	defer func() { _, _, _ = variantClear.Call(uintptr(unsafe.Pointer(&v))) }() // #nosec G103 -- as above
	runtime.KeepAlive(p)
	if v.kind != 8 || v.data[0] == 0 { // VT_BSTR
		return ""
	}
	return windows.UTF16PtrToString(*(**uint16)(unsafe.Pointer(&v.data[0]))) // #nosec G103 -- the value is a text
}

func wmiConsumers() (entries []startEntry, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err == nil || err == syscall.Errno(1) { // #nosec G115 -- 1: done already
		defer windows.CoUninitialize()
	}
	var locator, service, list *comObject
	const inProcess = 1
	if r, _, _ := coCreateInstance.Call(uintptr(unsafe.Pointer(&wbemLocatorClass)), 0, inProcess, uintptr(unsafe.Pointer(&wbemLocatorID)), uintptr(unsafe.Pointer(&locator))); int32(r) < 0 || locator == nil { // #nosec G103 G115 -- arguments of the call
		return nil, fmt.Errorf("WMI is not available: 0x%08X", uint32(r)) // #nosec G115 -- a result code has 32 bits
	}
	defer func() { _ = locator.call(comRelease) }()
	space := newComText(`ROOT\subscription`)
	defer space.free()
	const notLonger = 0x80                                                                                                         // give up after two minutes instead of waiting for ever
	if err := locator.call(wbemConnectServer, space.at, 0, 0, 0, notLonger, 0, 0, uintptr(unsafe.Pointer(&service))); err != nil { // #nosec G103 -- arguments of the call
		return nil, err
	}
	defer func() { _ = service.call(comRelease) }()
	blanket := func(o *comObject) {
		const windowsSignIn, perCall, impersonate = 10, 3, 3
		_, _, _ = coSetBlanket.Call(uintptr(unsafe.Pointer(o)), windowsSignIn, 0, 0, perCall, impersonate, 0, 0) // #nosec G103 -- arguments of the call
	}
	blanket(service)
	language, query := newComText("WQL"), newComText("SELECT * FROM __EventConsumer")
	defer language.free()
	defer query.free()
	const forwardOnly, atOnce = 0x20, 0x10
	if err := service.call(wbemExecQuery, language.at, query.at, forwardOnly|atOnce, 0, uintptr(unsafe.Pointer(&list))); err != nil { // #nosec G103 -- arguments of the call
		return nil, err
	}
	defer func() { _ = list.call(comRelease) }()
	blanket(list)
	for range maxConsumers {
		var object *comObject
		var got uint32
		const wait = 10000                                                                                   // milliseconds
		err := list.call(wbemNext, wait, 1, uintptr(unsafe.Pointer(&object)), uintptr(unsafe.Pointer(&got))) // #nosec G103 -- arguments of the call
		if err == errNoMore || err == nil && got == 0 {
			return entries, nil
		}
		if err != nil {
			return nil, err
		}
		if e, ok := consumerEntry(object.text); ok {
			entries = append(entries, e)
		}
		_ = object.call(comRelease)
	}
	return entries, nil
}

// consumerEntry keeps the two kinds that start something.
func consumerEntry(text func(string) string) (e startEntry, ok bool) {
	e.name = text("Name")
	var command string
	switch text("__CLASS") {
	case "CommandLineEventConsumer":
		command = cmp.Or(text("CommandLineTemplate"), text("ExecutablePath"))
		e.program = text("ExecutablePath")
	case "ActiveScriptEventConsumer":
		command = cmp.Or(text("ScriptFileName"), text("ScriptText"))
		e.program = text("ScriptFileName")
	default:
		return e, false
	}
	e.lines = []startLine{{text: "starts " + command, command: command}}
	return e, e.name != ""
}
