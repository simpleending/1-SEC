package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	providerConsoleHiddenBits = windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT |
		windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_VIRTUAL_TERMINAL_INPUT
	providerConsoleKey  = 1
	providerConsoleCtrl = 0x0004 | 0x0008 // RIGHT_CTRL_PRESSED | LEFT_CTRL_PRESSED
)

// INPUT_RECORD containing the KEY_EVENT_RECORD view of its aligned union.
type providerConsoleRecord struct {
	kind, _               uint16
	keyDown               int32
	remaining, vk, _, chr uint16
	control               uint32
}

var (
	providerConsoleKernel     = windows.NewLazySystemDLL("kernel32.dll")
	providerReadConsoleRecord = providerConsoleKernel.NewProc("ReadConsoleInputW")
	providerConsoleProcesses  = providerConsoleKernel.NewProc("GetConsoleProcessList")
	providerConsoleInputLock  sync.Mutex
)

type protectedWindowsConsole interface {
	probe() (uint32, error)
	set(uint32) error
	flush() error
	next(context.Context) (providerConsoleRecord, error)
	prompt(string) error
}

type nativeProviderConsole struct{ input, output windows.Handle }

func providerOwnsWindowsConsole() bool {
	if providerConsoleProcesses.Find() != nil {
		return false
	}
	var pid uint32
	n, _, _ := providerConsoleProcesses.Call(uintptr(unsafe.Pointer(&pid)), 1)
	return n == 1 && pid == windows.GetCurrentProcessId()
}

func (c nativeProviderConsole) probe() (uint32, error) {
	var mode, queued uint32
	var out windows.ConsoleScreenBufferInfo
	if c.input == 0 || c.output == 0 || c.input == windows.InvalidHandle || c.output == windows.InvalidHandle ||
		c.input == c.output || !providerOwnsWindowsConsole() || providerReadConsoleRecord.Find() != nil ||
		windows.GetNumberOfConsoleInputEvents(c.input, &queued) != nil ||
		windows.GetConsoleScreenBufferInfo(c.output, &out) != nil ||
		windows.GetConsoleMode(c.input, &mode) != nil {
		return 0, errProviderUnapproved
	}
	return mode, nil
}

func (c nativeProviderConsole) set(mode uint32) error { return windows.SetConsoleMode(c.input, mode) }
func (c nativeProviderConsole) flush() error {
	if !providerOwnsWindowsConsole() {
		// Do not discard another client's queued input if ownership changed.
		return errProviderUnapproved
	}
	return windows.FlushConsoleInputBuffer(c.input)
}

func (c nativeProviderConsole) next(ctx context.Context) (providerConsoleRecord, error) {
	for ctx.Err() == nil {
		wait, err := windows.WaitForSingleObject(c.input, 40)
		if err != nil {
			return providerConsoleRecord{}, errProviderInput
		}
		switch wait {
		case uint32(windows.WAIT_TIMEOUT):
			continue
		case windows.WAIT_OBJECT_0:
			var mode uint32
			if ctx.Err() != nil || !providerOwnsWindowsConsole() ||
				windows.GetConsoleMode(c.input, &mode) != nil || mode&providerConsoleHiddenBits != 0 ||
				providerReadConsoleRecord.Find() != nil {
				return providerConsoleRecord{}, errProviderInput
			}
			var r providerConsoleRecord
			var n uint32
			ok, _, _ := providerReadConsoleRecord.Call(uintptr(c.input), uintptr(unsafe.Pointer(&r)), 1, uintptr(unsafe.Pointer(&n)))
			runtime.KeepAlive(&r)
			runtime.KeepAlive(&n)
			if ok == 0 || n != 1 || ctx.Err() != nil {
				r = providerConsoleRecord{}
				return providerConsoleRecord{}, errProviderInput
			}
			return r, nil
		default:
			return providerConsoleRecord{}, errProviderInput
		}
	}
	return providerConsoleRecord{}, errProviderCanceled
}

func (c nativeProviderConsole) prompt(text string) error {
	msg, err := windows.UTF16FromString(text)
	if err != nil {
		return errProviderInput
	}
	var n uint32
	chars := uint32(len(msg) - 1)
	if windows.WriteConsole(c.output, &msg[0], chars, &n, nil) != nil || n != chars {
		return errProviderInput
	}
	return nil
}

// Standalone protected command candidates can use only the current native
// terminal. No CONIN$ reopen, pipe reader, UI launch, or shell fallback.
func bindNativeProviderKeyTerminal(ctx context.Context) (providerKeyTerminal, error) {
	return bindWindowsProviderTerminal(ctx, nativeProviderConsole{
		input: windows.Handle(os.Stdin.Fd()), output: windows.Handle(os.Stdout.Fd()),
	})
}

func bindWindowsProviderTerminal(ctx context.Context, console protectedWindowsConsole) (providerKeyTerminal, error) {
	if ctx == nil || ctx.Err() != nil || console == nil {
		return providerKeyTerminal{}, errProviderUnapproved
	}
	if _, err := console.probe(); err != nil {
		return providerKeyTerminal{}, errProviderUnapproved
	}
	return providerKeyTerminal{
		verifiedTTY: true,
		confirm: func(label string, action providerCredentialAction) (approved bool, result error) {
			verb := "Add"
			switch action {
			case credentialReplace:
				verb = "Replace"
			case credentialRemove:
				verb = "Remove"
			case credentialAdd:
			default:
				return false, errProviderUnapproved
			}
			p, err := openWindowsProviderInput(ctx, console,
				fmt.Sprintf("%s the local key for %s? Type y then Enter to confirm; Esc cancels (input hidden).\r\n", verb, label))
			if err != nil {
				return false, err
			}
			var yes [2]byte
			defer clear(yes[:])
			defer func() {
				if p.finish() != nil {
					approved, result = false, errProviderInput
				}
			}()
			if _, err = io.ReadFull(p, yes[:1]); err != nil {
				return false, err
			}
			if yes[0] != 'y' && yes[0] != 'Y' {
				return false, errProviderCanceled
			}
			if _, err = io.ReadFull(p, yes[1:]); err != nil {
				return false, err
			}
			return ctx.Err() == nil && (yes[1] == '\r' || yes[1] == '\n'), nil
		},
		openHidden: func() (protectedProviderInput, error) {
			p, err := openWindowsProviderInput(ctx, console, "Enter the provider key (input hidden). Enter submits; Esc cancels.\r\n")
			if err != nil {
				return nil, err // don't return a typed nil interface
			}
			return p, nil
		},
	}, nil
}

type windowsProviderInput struct {
	ctx       context.Context
	console   protectedWindowsConsole
	original  uint32
	finished  bool
	finishErr error
	pending   byte
	repeat    uint16
}

func openWindowsProviderInput(ctx context.Context, console protectedWindowsConsole, message string) (*windowsProviderInput, error) {
	if ctx == nil || console == nil || ctx.Err() != nil || !providerConsoleInputLock.TryLock() {
		return nil, errProviderUnapproved
	}
	original, err := console.probe()
	if err != nil {
		providerConsoleInputLock.Unlock()
		return nil, errProviderUnapproved
	}
	if err = console.set(original &^ providerConsoleHiddenBits); err != nil {
		_ = console.set(original)
		providerConsoleInputLock.Unlock()
		return nil, errProviderUnapproved
	}
	input := &windowsProviderInput{ctx: ctx, console: console, original: original}
	actual, err := console.probe()
	if err != nil || (actual&providerConsoleHiddenBits) != 0 || console.flush() != nil ||
		ctx.Err() != nil || console.prompt(message) != nil {
		_ = input.finish()
		return nil, errProviderInput
	}
	return input, nil
}

func (p *windowsProviderInput) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	for !p.finished && p.ctx.Err() == nil {
		if p.repeat != 0 {
			dst[0] = p.pending
			p.repeat--
			if p.repeat == 0 {
				p.pending = 0
			}
			return 1, nil
		}
		r, err := p.console.next(p.ctx)
		if err != nil {
			if p.ctx.Err() != nil || errors.Is(err, errProviderCanceled) {
				return 0, errProviderCanceled
			}
			return 0, errProviderInput
		}
		ch, n, accept := r.key()
		if accept {
			p.pending, p.repeat = ch, n
		}
	}
	return 0, errProviderCanceled
}

func (r *providerConsoleRecord) key() (byte, uint16, bool) {
	defer func() { *r = providerConsoleRecord{} }()
	if r.kind != providerConsoleKey || r.keyDown == 0 || r.remaining == 0 {
		return 0, 0, false
	}
	switch {
	case r.vk == 0x1b || r.vk == 0x03: // Esc or Ctrl+Break
		return 27, 1, true
	case r.control&providerConsoleCtrl != 0 && (r.vk == 'C' || r.vk == 'D' || r.vk == 'U'):
		return byte(r.vk - '@'), 1, true
	case r.chr == 0:
		return 0, 0, false // navigation/modifiers carry no character
	case r.chr > 127:
		return 0, 1, true // invalid ASCII: don't silently omit key material
	default:
		return byte(r.chr), r.remaining, true
	}
}

func (p *windowsProviderInput) finish() error {
	if p.finished {
		return p.finishErr
	}
	p.finished, p.pending, p.repeat = true, 0, 0
	defer providerConsoleInputLock.Unlock()
	// Drain residual Enter/paste before re-enabling echo. Still attempt
	// restoration after a flush error; the caller must not use any input.
	flushErr := p.console.flush()
	modeErr := p.console.set(p.original)
	got, queryErr := p.console.probe()
	if flushErr != nil || modeErr != nil || queryErr != nil || got != p.original {
		p.finishErr = errProviderInput
	}
	return p.finishErr
}
