package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unsafe"
)

const providerFixtureEchoMode = uint32(providerConsoleHiddenBits | 0x80)

type fakeWindowsProviderTTY struct {
	t            *testing.T
	mode         uint32
	probeErr     bool
	ignoreMask   bool
	failCleanup  bool
	failRestore  bool
	flushCount   int
	writes       int
	queued       []providerConsoleRecord
	confirmation []providerConsoleRecord
	hidden       []providerConsoleRecord
	prompted     []string
	interrupt    func()
}

func (f *fakeWindowsProviderTTY) probe() (uint32, error) {
	if f.probeErr {
		return 0, errors.New("fictional pipe or wrong console handle")
	}
	return f.mode, nil
}

func (f *fakeWindowsProviderTTY) set(mode uint32) error {
	f.writes++
	if f.failRestore && f.writes == 4 {
		return errors.New("fictional mode restoration failure")
	}
	if !f.ignoreMask {
		f.mode = mode
	}
	return nil
}

func (f *fakeWindowsProviderTTY) flush() error {
	if f.mode&providerConsoleHiddenBits != 0 && !f.ignoreMask {
		f.t.Fatal("input queue cleared after restoring echo")
	}
	f.flushCount++
	if f.failCleanup && f.flushCount == 4 {
		return errors.New("fictional interrupted input cleanup")
	}
	f.queued = nil
	return nil
}

func (f *fakeWindowsProviderTTY) next(context.Context) (providerConsoleRecord, error) {
	if f.mode&providerConsoleHiddenBits != 0 {
		f.t.Fatal("a key was read without masking")
	}
	if len(f.queued) == 0 {
		if f.interrupt != nil {
			f.interrupt()
		}
		return providerConsoleRecord{}, errors.New("fictional interrupted input")
	}
	v := f.queued[0]
	f.queued[0] = providerConsoleRecord{}
	f.queued = f.queued[1:]
	return v, nil
}

func (f *fakeWindowsProviderTTY) prompt(s string) error {
	if f.mode&providerConsoleHiddenBits != 0 || len(f.queued) != 0 {
		f.t.Fatal("prompt started without verified masking and an empty input queue")
	}
	f.prompted = append(f.prompted, s)
	if len(f.prompted) == 1 {
		f.queued = append(f.queued, f.confirmation...)
	} else {
		f.queued = append(f.queued, f.hidden...)
	}
	return nil
}

func fixtureWindowsProviderKeys(s string) []providerConsoleRecord {
	r := make([]providerConsoleRecord, len(s))
	for i := range len(s) {
		r[i] = providerConsoleRecord{kind: providerConsoleKey, keyDown: 1, remaining: 1, chr: uint16(s[i])}
	}
	return r
}

type windowsProviderFixtureWrite struct {
	*fakeProviderNativeVault
	t  *testing.T
	ui *fakeWindowsProviderTTY
}

func (f windowsProviderFixtureWrite) write(name string, blob []byte) error {
	if f.ui.mode != providerFixtureEchoMode || f.ui.flushCount != 4 || len(f.ui.queued) != 0 {
		f.t.Fatal("save started before the protected console was fully cleaned and restored")
	}
	return f.fakeProviderNativeVault.write(name, blob)
}

func TestWindowsProtectedProviderTerminalMaskedLifecycle(t *testing.T) {
	s := fixtureProviderScope()
	a := &fakeProviderVaultAuthority{wanted: s, epoch: [16]byte{9}}
	f := &fakeWindowsProviderTTY{
		t: t, mode: providerFixtureEchoMode,
		confirmation: fixtureWindowsProviderKeys("y\rwrong-phase-data\r"),
		hidden:       fixtureWindowsProviderKeys("fixture-provider-private\rtrailing\r"),
	}
	terminal, err := bindWindowsProviderTerminal(t.Context(), f)
	if err != nil {
		t.Fatal(err)
	}
	host := enrolledProviderKeyHost{s, a.authorize, terminal.verifiedTTY, terminal.confirm, terminal.openHidden}
	storage := windowsProviderFixtureWrite{newFakeProviderNativeVault(), t, f}
	got, err := runProviderKeyCommand(t.Context(), []string{"openai", "add"}, host,
		func(s providerVaultScope, a authorizeProviderVault) (*scopedProviderBroker, error) {
			return newScopedProviderBroker(s, a, storage)
		})
	shown := strings.Join(f.prompted, "\n")
	if got != credentialStored || err != nil || storage.writes != 1 || f.writes != 4 ||
		len(f.prompted) != 2 || !strings.Contains(shown, "OpenAI") ||
		strings.Contains(shown, "fixture-provider-private") || strings.Contains(shown, "wrong-phase-data") {
		t.Fatal("command did not mask both phases or did not return a local unverified state")
	}
	for _, blob := range storage.records {
		record, err := decodeProviderVaultRecord(blob, true)
		if err != nil || string(record.key) != "fixture-provider-private" {
			t.Fatal("confirmation typeahead or post-Enter data reached storage")
		}
	}
}

func TestWindowsProtectedProviderTerminalWrongHandleNoFallback(t *testing.T) {
	f := &fakeWindowsProviderTTY{t: t, mode: providerFixtureEchoMode, probeErr: true}
	terminal, err := bindWindowsProviderTerminal(t.Context(), f)
	if err != errProviderUnapproved || terminal.verifiedTTY || f.writes != 0 || f.flushCount != 0 || len(f.prompted) != 0 {
		t.Fatal("a pipe, wrong-direction handle, or shared console reached a fallback")
	}
}

func TestWindowsProtectedProviderTerminalCancelRestoresWithoutWriting(t *testing.T) {
	for _, tc := range []struct {
		name, confirm, hidden             string
		flushFails, restoreFails, refused bool
		cancelContext                     bool
		want                              error
	}{
		{name: "decline confirmation", confirm: "n\r", want: errProviderCanceled},
		{name: "cancel after partial entry", confirm: "y\r", hidden: "partial\x03plus-more\r", want: errProviderCanceled},
		{name: "escape after partial entry", confirm: "y\r", hidden: "partial\x1bplus-more\r", want: errProviderCanceled},
		{name: "interrupted read", confirm: "y\r", hidden: "partial", want: errProviderInput},
		{name: "canceled context interrupts input", confirm: "y\r", hidden: "partial", cancelContext: true, want: errProviderCanceled},
		{name: "cleanup cannot prove flush", confirm: "y\r", hidden: "fixture-key\rstill queued", flushFails: true, want: errProviderInput},
		{name: "cleanup cannot restore mode", confirm: "y\r", hidden: "fixture-key\rstill queued", restoreFails: true, want: errProviderInput},
		{name: "console refuses to turn echo off", confirm: "y\r", refused: true, want: errProviderInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s := fixtureProviderScope()
			auth := &fakeProviderVaultAuthority{wanted: s, epoch: [16]byte{4}}
			f := &fakeWindowsProviderTTY{
				t: t, mode: providerFixtureEchoMode,
				confirmation: fixtureWindowsProviderKeys(tc.confirm), hidden: fixtureWindowsProviderKeys(tc.hidden),
				failCleanup: tc.flushFails, failRestore: tc.restoreFails, ignoreMask: tc.refused,
			}
			if tc.cancelContext {
				f.interrupt = cancel
			}
			terminal, err := bindWindowsProviderTerminal(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			host := enrolledProviderKeyHost{s, auth.authorize, terminal.verifiedTTY, terminal.confirm, terminal.openHidden}
			v := newFakeProviderNativeVault()
			got, err := runProviderKeyCommand(ctx, []string{"openrouter", "add"}, host,
				func(s providerVaultScope, a authorizeProviderVault) (*scopedProviderBroker, error) {
					return newScopedProviderBroker(s, a, v)
				})
			wantMode := providerFixtureEchoMode
			if tc.restoreFails {
				wantMode &^= providerConsoleHiddenBits
			}
			if got != credentialNotConfigured || err != tc.want || v.writes != 0 ||
				f.mode != wantMode || f.writes < 2 ||
				strings.Contains(strings.Join(f.prompted, "\n"), "partial") ||
				(tc.refused && len(f.prompted) != 0) {
				t.Fatal("masked cancellation or refuse path failed closed or forgot to restore echo")
			}
			if !tc.flushFails && len(f.queued) != 0 {
				t.Fatal("unconsumed input was left for another command")
			}
		})
	}
}

func TestWindowsProtectedProviderTerminalSoleReaderAndRecordABI(t *testing.T) {
	var r providerConsoleRecord
	if unsafe.Sizeof(r) != 20 || unsafe.Offsetof(r.keyDown) != 4 ||
		unsafe.Offsetof(r.chr) != 14 || unsafe.Offsetof(r.control) != 16 {
		t.Fatal("native INPUT_RECORD ABI shifted")
	}
	ctrl := providerConsoleRecord{kind: providerConsoleKey, keyDown: 1, remaining: 2, vk: 'C', control: providerConsoleCtrl}
	if ch, n, ok := ctrl.key(); !ok || n != 1 || ch != 3 {
		t.Fatal("raw Ctrl+C record did not become a cancellation byte")
	}
	f := &fakeWindowsProviderTTY{t: t, mode: providerFixtureEchoMode}
	one, err := openWindowsProviderInput(t.Context(), f, "fixture prompt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = one.finish() })
	if two, err := openWindowsProviderInput(t.Context(), f, "unexpected parallel prompt"); err != errProviderUnapproved || two != nil ||
		len(f.prompted) != 1 || f.flushCount != 1 {
		t.Fatal("a second reader acquired the protected terminal")
	}
	if err := one.finish(); err != nil {
		t.Fatalf("first cleanup: %v", err)
	}
	if err := one.finish(); err != nil {
		t.Fatalf("repeated cleanup: %v", err)
	}
	if f.mode != providerFixtureEchoMode || f.flushCount != 2 {
		t.Fatal("cleanup did not release once with the original mode")
	}
}
