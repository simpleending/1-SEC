package main

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

type dummyCredentialRecord struct {
	revision [16]byte
	key      []byte
}

type dummyCredentialBroker struct {
	records map[providerID]dummyCredentialRecord
	lookups int
	commits int
	failure error
	rebind  providerID
}

func newDummyCredentialBroker() *dummyCredentialBroker {
	return &dummyCredentialBroker{records: map[providerID]dummyCredentialRecord{}}
}

func (d *dummyCredentialBroker) selectSlot(_ context.Context, id providerID, _ providerCredentialAction) (providerSlot, error) {
	d.lookups++
	if d.rebind != "" {
		id = d.rebind
	}
	r, ok := d.records[id]
	if !ok {
		r.revision[0] = 1
	}
	return providerSlot{provider: id, scope: [32]byte{1}, authority: [16]byte{1}, revision: r.revision, present: len(r.key) != 0}, nil
}

func (d *dummyCredentialBroker) commitLocal(_ context.Context, r providerSlot, action providerCredentialAction, payload []byte) error {
	d.commits++
	if d.failure != nil {
		return d.failure
	}
	prior, ok := d.records[r.provider]
	if !ok {
		prior.revision[0] = 1
	}
	if r.scope != ([32]byte{1}) || r.revision != prior.revision || r.present != (len(prior.key) != 0) {
		return errProviderConflict
	}
	prior.revision[0]++
	switch action {
	case credentialAdd, credentialReplace:
		prior.key = bytes.Clone(payload)
	case credentialRemove:
		if payload != nil {
			return errors.New("delete had a secret payload")
		}
		prior.key = nil
	default:
		return errors.New("unknown fixture operation")
	}
	d.records[r.provider] = prior
	return nil
}

func dummyPrompt(t *testing.T, label string, action providerCredentialAction, key []byte) providerCredentialPrompt {
	t.Helper()
	auth := false
	return providerCredentialPrompt{
		verifiedTTY: true,
		confirm: func(got string, op providerCredentialAction) (bool, error) {
			if label != got || op != action {
				t.Fatal("changed selected provider or operation in confirmation")
			}
			auth = true
			return true, nil
		},
		readHidden: func() ([]byte, error) {
			if !auth || action == credentialRemove {
				t.Fatal("read input without approval, or tried to read on remove")
			}
			return key, nil
		},
	}
}

func TestProviderCredentialLifecycleKeepsAllFiveRecordsSeparate(t *testing.T) {
	b := newDummyCredentialBroker()
	for _, p := range credentialProviders {
		t.Run(string(p.id), func(t *testing.T) {
			secret := []byte("fixture-only-" + p.id)
			want := bytes.Clone(secret)
			tty := dummyPrompt(t, p.label, credentialAdd, secret)
			state, err := changeProviderCredential(t.Context(), p.id, credentialAdd, b, tty)
			if err != nil || state != credentialStored || !bytes.Equal(b.records[p.id].key, want) ||
				!bytes.Equal(secret, make([]byte, len(secret))) {
				t.Fatal("save must be isolated, clear its own buffer and stay unverified")
			}
		})
	}
	router := bytes.Clone(b.records[providerOpenRouter].key)
	deepseek, _ := findCredentialProvider(providerDeepSeek)
	newSecret := []byte("fixture-new-deepseek")
	state, err := changeProviderCredential(t.Context(), providerDeepSeek, credentialReplace, b,
		dummyPrompt(t, deepseek.label, credentialReplace, newSecret))
	if err != nil || state != credentialStored || string(b.records[providerDeepSeek].key) != "fixture-new-deepseek" ||
		!bytes.Equal(b.records[providerOpenRouter].key, router) {
		t.Fatal("replace affected an unrelated route")
	}
	claude, _ := findCredentialProvider(providerAnthropic)
	state, err = changeProviderCredential(t.Context(), providerAnthropic, credentialRemove, b,
		dummyPrompt(t, claude.label, credentialRemove, nil))
	if err != nil || state != credentialNotConfigured || len(b.records[providerAnthropic].key) != 0 ||
		len(b.records[providerOpenAI].key) == 0 || len(b.records[providerGemini].key) == 0 || b.commits != 7 {
		t.Fatal("local deletion affected another route or did not verify the store result")
	}
}

func TestProviderCredentialCancelOpaqueErrorsAndStaleSlot(t *testing.T) {
	b := newDummyCredentialBroker()
	p, _ := findCredentialProvider(providerOpenRouter)
	for _, action := range []providerCredentialAction{credentialAdd, credentialRemove} {
		tty := providerCredentialPrompt{
			verifiedTTY: true,
			confirm:     func(string, providerCredentialAction) (bool, error) { return false, nil },
			readHidden: func() ([]byte, error) {
				t.Fatal("read after cancel")
				return nil, nil
			},
		}
		if action == credentialRemove {
			b.records[p.id] = dummyCredentialRecord{revision: [16]byte{1}, key: []byte("fixture-existing")}
		}
		before := b.records[p.id]
		_, err := changeProviderCredential(t.Context(), p.id, action, b, tty)
		if err != errProviderCanceled || b.commits != 0 ||
			!reflect.DeepEqual(before, b.records[p.id]) {
			t.Fatal("cancel changed state or read a key")
		}
	}

	original := bytes.Clone(b.records[p.id].key)
	secret := []byte("fixture-should-be-cleared")
	tty := dummyPrompt(t, p.label, credentialReplace, secret)
	b.failure = errors.New("FIXTURE-UNSAFE-BACKEND-DETAIL")
	state, err := changeProviderCredential(t.Context(), p.id, credentialReplace, b, tty)
	if err != errProviderStore || state != credentialUnknown ||
		!bytes.Equal(secret, make([]byte, len(secret))) || !bytes.Equal(original, b.records[p.id].key) {
		t.Fatal("store error exposed details, promised success, or kept the submitted buffer")
	}

	b.failure = nil
	tty = dummyPrompt(t, p.label, credentialReplace, []byte("fixture-stale"))
	before := tty.confirm
	tty.confirm = func(label string, action providerCredentialAction) (bool, error) {
		r := b.records[p.id]
		r.revision[0]++
		b.records[p.id] = r
		return before(label, action)
	}
	state, err = changeProviderCredential(t.Context(), p.id, credentialReplace, b, tty)
	if err != errProviderConflict || state != credentialUnknown ||
		!bytes.Equal(original, b.records[p.id].key) {
		t.Fatal("stale consent silently overwrote a key")
	}
}

func TestProviderCredentialFailsClosedBeforeRead(t *testing.T) {
	b := newDummyCredentialBroker()
	tty := providerCredentialPrompt{
		verifiedTTY: true,
		confirm: func(string, providerCredentialAction) (bool, error) {
			t.Fatal("unexpected prompt in a disallowed state")
			return false, nil
		},
		readHidden: func() ([]byte, error) {
			t.Fatal("a pipe, unsupported route, or unavailable broker reached hidden input")
			return nil, nil
		},
	}
	pipe := tty
	pipe.verifiedTTY = false
	for _, row := range []struct {
		id providerID
		t  providerCredentialPrompt
		b  providerCredentialBroker
	}{
		{providerGemini, pipe, b},
		{providerGemini, tty, nil},
		{"DeepSeek", tty, b},
		{"deepseek/deepseek-v4.1-flash-1214", tty, b},
	} {
		got, err := changeProviderCredential(t.Context(), row.id, credentialAdd, row.b, row.t)
		if err != errProviderUnapproved || got != credentialUnknown {
			t.Fatal("unapproved credential entry proceeded")
		}
	}
	if b.lookups != 0 || b.commits != 0 {
		t.Fatal("no store access permitted before a valid protected session")
	}
	b.rebind = providerOpenRouter
	if _, err := changeProviderCredential(t.Context(), providerDeepSeek, credentialAdd, b, tty); err != errProviderUnapproved || b.commits != 0 {
		t.Fatal("protected prompt trusted metadata for another route")
	}
}

func TestReadPrivateProviderLineDiscardsPartialSecret(t *testing.T) {
	for _, tc := range []struct {
		input, want string
		err         error
	}{
		{"dummy123\r", "dummy123", nil},
		{"dummy12x\x7f3\n", "dummy123", nil},
		{"discarded\x15dummy123\n", "dummy123", nil},
		{"dummy123", "", errProviderCanceled},
		{"dummy123\x03", "", errProviderCanceled},
		{"dummy123\x1b[201~\n", "", errProviderCanceled},
		{"dummy 123\n", "", errProviderInput},
		{"\n", "", errProviderInput},
		{strings.Repeat("a", maxProviderKeyBytes+1) + "\n", "", errProviderInput},
	} {
		got, err := readPrivateProviderLine(strings.NewReader(tc.input))
		if err != tc.err || string(got) != tc.want {
			t.Fatal("hidden line parser accepted invalid or partial credential input")
		}
		clear(got)
	}
}

type dummyHiddenTerminal struct {
	*strings.Reader
	finished bool
	endErr   error
}

func (d *dummyHiddenTerminal) finish() error {
	d.finished = true
	return d.endErr
}

func TestProtectedCredentialSessionAlwaysRestores(t *testing.T) {
	for _, c := range []struct {
		input     string
		finishErr error
		want      error
	}{
		{"fixture-only\r", nil, nil},
		{"fixture-partial\x03", nil, errProviderCanceled},
		{"fixture-only\r", errors.New("FIXTURE-TERMINAL-ERROR"), errProviderInput},
	} {
		session := &dummyHiddenTerminal{Reader: strings.NewReader(c.input), endErr: c.finishErr}
		key, err := readCredentialFromPTY(func() (protectedProviderInput, error) { return session, nil })
		if err != c.want || !session.finished || (err != nil && len(key) != 0) ||
			(err == nil && string(key) != "fixture-only") {
			t.Fatal("terminal was not restored or returned input after cancellation/failure")
		}
		clear(key)
	}
	if key, err := readCredentialFromPTY(nil); key != nil || err != errProviderUnapproved {
		t.Fatal("missing protected terminal was accepted")
	}
}
