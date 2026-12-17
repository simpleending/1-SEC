package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestProviderKeyCommandRejectsArgumentsAndUnenrolledHostBeforeIOModes(t *testing.T) {
	neverConfirm := func(string, providerCredentialAction) (bool, error) {
		t.Fatal("unexpected confirmation")
		return false, nil
	}
	neverOpen := func() (protectedProviderInput, error) {
		t.Fatal("unexpected terminal input")
		return nil, nil
	}
	s := fixtureProviderScope()
	auth := (&fakeProviderVaultAuthority{wanted: s, epoch: [16]byte{2}}).authorize
	host := enrolledProviderKeyHost{scope: s, authorize: auth, verifiedTTY: true, confirm: neverConfirm, openHidden: neverOpen}
	openBroker := func(providerVaultScope, authorizeProviderVault) (*scopedProviderBroker, error) {
		t.Fatal("unadmitted invocation reached native broker construction")
		return nil, nil
	}
	for _, args := range [][]string{
		nil, {"openrouter"}, {"OpenRouter", "add"}, {"deepseek/deepseek-v4.1-flash-1214", "add"},
		{"openrouter", "Add"}, {"openrouter", "status"}, {"openrouter", "add", "fictional-should-not-echo"},
		{"gemini", "replace", "--token-file"}, {"openai", "--key=fictional-should-not-echo"},
	} {
		if result, err := runProviderKeyCommand(t.Context(), args, host, openBroker); result != credentialUnknown || err != errProviderKeyUsage ||
			strings.Contains(err.Error(), "fictional-should-not-echo") {
			t.Fatal("malformed invocation was accepted or reflected user input")
		}
	}
	args := []string{"openrouter", "add"}
	for _, d := range []enrolledProviderKeyHost{
		{}, {scope: s, verifiedTTY: true, confirm: neverConfirm, openHidden: neverOpen},
		{scope: s, authorize: auth, confirm: neverConfirm, openHidden: neverOpen},
		{scope: s, authorize: auth, verifiedTTY: true, confirm: neverConfirm},
	} {
		if got, err := runProviderKeyCommand(t.Context(), args, d, openBroker); got != credentialUnknown || err != errProviderUnapproved {
			t.Fatal("unbound host, pipe, or missing protected TTY was admitted")
		}
	}
	var missingContext context.Context // Deliberately absent: the command must deny it before opening any store.
	if result, err := runProviderKeyCommand(missingContext, args, host, openBroker); result != credentialUnknown || err != errProviderUnapproved {
		t.Fatal("an absent context was admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := runProviderKeyCommand(ctx, args, host, openBroker); result != credentialUnknown || err != errProviderCanceled {
		t.Fatal("a canceled runner constructed its native vault")
	}
	if result, err := runNativeProviderKeyCommand(t.Context(), args, nil); result != credentialUnknown || err != errProviderUnapproved {
		t.Fatal("native runner selected a default or fallback vault")
	}
	unavailable := func(providerVaultScope, authorizeProviderVault) (*scopedProviderBroker, error) {
		return nil, errors.New("fictional-store-details-must-not-echo")
	}
	if got, err := runProviderKeyCommand(t.Context(), args, host, unavailable); got != credentialUnknown || err != errProviderUnapproved {
		t.Fatal("unavailable native storage was not a fixed error before prompting")
	}
}

func TestProviderKeyCommandExactFiveSlotLifecycleThroughProtectedInput(t *testing.T) {
	f := newFakeProviderNativeVault()
	s := fixtureProviderScope()
	auth := &fakeProviderVaultAuthority{wanted: s, epoch: [16]byte{2}}
	factory := func(scope providerVaultScope, authority authorizeProviderVault) (*scopedProviderBroker, error) {
		if scope != s {
			t.Fatal("runner did not keep the enrolled scope")
		}
		return newScopedProviderBroker(scope, authority, f)
	}
	b, _ := fixtureBroker(t, f, s)
	for _, p := range credentialProviders {
		t.Run(string(p.id), func(t *testing.T) {
			saved := "fixture-command-" + string(p.id)
			var session *dummyHiddenTerminal
			confirmed := false
			host := enrolledProviderKeyHost{
				scope: s, authorize: auth.authorize, verifiedTTY: true,
				confirm: func(label string, action providerCredentialAction) (bool, error) {
					if label != p.label+" (Triage only)" || action != credentialAdd || strings.Contains(label, saved) {
						t.Fatal("confirmation changed the action or provider or exposed input")
					}
					confirmed = true
					return true, nil
				},
				openHidden: func() (protectedProviderInput, error) {
					if !confirmed || session != nil {
						t.Fatal("terminal opened before confirmation or more than once")
					}
					session = &dummyHiddenTerminal{Reader: strings.NewReader(saved + "\r")}
					return session, nil
				},
			}
			got, err := runProviderKeyCommand(t.Context(), []string{string(p.id), "add"}, host, factory)
			record, recordErr := decodeProviderVaultRecord(f.records[b.target(p.id)], true)
			if got != credentialStored || err != nil || recordErr != nil || session == nil || !session.finished ||
				!bytes.Equal(record.key, []byte(saved)) {
				t.Fatal("command did not restore the protected reader and write exactly its unverified slot")
			}
		})
	}
	routerBefore := bytes.Clone(f.records[b.target(providerOpenRouter)])
	var session *dummyHiddenTerminal
	host := enrolledProviderKeyHost{scope: s, authorize: auth.authorize, verifiedTTY: true,
		confirm: func(label string, action providerCredentialAction) (bool, error) {
			if label != "DeepSeek (direct) (Triage only)" || action != credentialReplace {
				t.Fatal("unexpected replacement confirmation")
			}
			return true, nil
		},
		openHidden: func() (protectedProviderInput, error) {
			session = &dummyHiddenTerminal{Reader: strings.NewReader("fixture-replacement\r")}
			return session, nil
		},
	}
	if got, err := runProviderKeyCommand(t.Context(), []string{"deepseek", "replace"}, host, factory); got != credentialStored || err != nil || session == nil || !session.finished {
		t.Fatal("replace did not complete with restored protected input")
	}
	record, err := decodeProviderVaultRecord(f.records[b.target(providerDeepSeek)], true)
	if err != nil || !bytes.Equal(record.key, []byte("fixture-replacement")) {
		t.Fatal("direct replacement did not write its own key")
	}
	host.openHidden = nil // remove never asks for a key
	host.confirm = func(label string, action providerCredentialAction) (bool, error) {
		if label != "DeepSeek (direct) (Triage only)" || action != credentialRemove {
			t.Fatal("unexpected removal confirmation")
		}
		return true, nil
	}
	if got, err := runProviderKeyCommand(t.Context(), []string{"deepseek", "remove"}, host, factory); got != credentialNotConfigured || err != nil ||
		!bytes.Equal(routerBefore, f.records[b.target(providerOpenRouter)]) ||
		len(f.records[b.target(providerDeepSeek)]) != len(providerVaultHeader)+16 || f.writes != 7 {
		t.Fatal("remove required secret input, affected a different slot or wrote a non-tombstone")
	}
}

func TestProviderKeyCommandMutationPermissionRequiredBeforePrompt(t *testing.T) {
	s := fixtureProviderScope()
	for label, action := range map[string]providerCredentialAction{"add": credentialAdd, "replace": credentialReplace, "remove": credentialRemove} {
		t.Run(label, func(t *testing.T) {
			f := newFakeProviderNativeVault()
			auth := &fakeProviderVaultAuthority{wanted: s, epoch: [16]byte{2}}
			calls := 0
			host := enrolledProviderKeyHost{scope: s, verifiedTTY: true,
				authorize: func(ctx context.Context, scope providerVaultScope, id providerID, op providerCredentialAction) (providerAuthorityLease, error) {
					calls++
					if id != providerOpenAI || scope != s {
						t.Fatal("mutation changed the enrolled scope")
					}
					if op == credentialInspect {
						return auth.authorize(ctx, scope, id, op)
					}
					if op != action {
						t.Fatal("mutation switched requested actions")
					}
					return providerAuthorityLease{}, errProviderUnapproved
				},
				confirm: func(string, providerCredentialAction) (bool, error) {
					t.Fatal("inspection-only operator was offered confirmation")
					return false, nil
				},
				openHidden: func() (protectedProviderInput, error) {
					t.Fatal("inspection-only operator was asked for a key")
					return nil, nil
				},
			}
			b, err := newScopedProviderBroker(s, auth.authorize, f)
			if err != nil {
				t.Fatal(err)
			}
			if action != credentialAdd {
				blob, err := newProviderVaultRecord([]byte("fixture-prior-key"))
				if err != nil {
					t.Fatal(err)
				}
				f.records[b.target(providerOpenAI)] = blob
			}
			factory := func(s providerVaultScope, auth authorizeProviderVault) (*scopedProviderBroker, error) {
				return newScopedProviderBroker(s, auth, f)
			}
			got, err := runProviderKeyCommand(t.Context(), []string{"openai", label}, host, factory)
			if got != credentialUnknown || err != errProviderUnapproved || calls != 1 || f.reads != 0 || f.writes != 0 {
				t.Fatal("denied mutation touched credential storage or an interactive prompt")
			}
		})
	}
}

func TestProviderKeyCommandCancelAndChangedAuthorityNeverWrite(t *testing.T) {
	for _, tc := range []struct {
		name      string
		approved  bool
		line      string
		finishErr error
		rotate    bool
		want      error
	}{
		{name: "explicit cancellation", want: errProviderCanceled},
		{name: "Ctrl+C with partial entry", approved: true, line: "fixture-partial\x03", want: errProviderCanceled},
		{name: "unconfirmed terminal cleanup", approved: true, line: "fixture-key\r", finishErr: errors.New("ignored private hardware error"), want: errProviderInput},
		{name: "authority changed during input", approved: true, line: "fixture-key\r", rotate: true, want: errProviderConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeProviderNativeVault()
			s := fixtureProviderScope()
			auth := &fakeProviderVaultAuthority{wanted: s, epoch: [16]byte{2}}
			var session *dummyHiddenTerminal
			host := enrolledProviderKeyHost{scope: s, authorize: auth.authorize, verifiedTTY: true,
				confirm: func(string, providerCredentialAction) (bool, error) { return tc.approved, nil },
				openHidden: func() (protectedProviderInput, error) {
					if tc.rotate {
						if !auth.mu.TryLock() {
							t.Fatal("named authority lease was held during protected input")
						}
						auth.epoch[0]++
						auth.mu.Unlock()
					}
					session = &dummyHiddenTerminal{Reader: strings.NewReader(tc.line), endErr: tc.finishErr}
					return session, nil
				},
			}
			got, err := runProviderKeyCommand(t.Context(), []string{"gemini", "add"}, host,
				func(s providerVaultScope, auth authorizeProviderVault) (*scopedProviderBroker, error) {
					return newScopedProviderBroker(s, auth, f)
				})
			wantStatus := credentialNotConfigured
			if tc.rotate {
				wantStatus = credentialUnknown
			}
			if got != wantStatus || err != tc.want || f.writes != 0 || f.reads != 1 ||
				(tc.approved && (session == nil || !session.finished)) || (!tc.approved && session != nil) {
				t.Fatal("cancellation, cleanup failure or rotated authority was not fail-closed")
			}
		})
	}
}

func TestProviderKeyCommandConfirmsAndBindsTheExactPurpose(t *testing.T) {
	native := newFakeProviderNativeVault()
	triage := fixtureProviderScope()
	deep := triage
	deep.tier = providerTierDeep
	id := providerOpenAI
	var firstSlot, secondSlot string
	for _, tc := range []struct {
		scope        providerVaultScope
		label, input string
		target       *string
	}{
		{triage, "OpenAI (Triage only)", "fictional-triage-input", &firstSlot},
		{deep, "OpenAI (Deep analysis only)", "fictional-deep-input", &secondSlot},
	} {
		auth := (&fakeProviderVaultAuthority{wanted: tc.scope, epoch: [16]byte{2}}).authorize
		broker, err := newScopedProviderBroker(tc.scope, auth, native)
		if err != nil {
			t.Fatal(err)
		}
		var hidden *dummyHiddenTerminal
		confirmed := false
		host := enrolledProviderKeyHost{scope: tc.scope, authorize: auth, verifiedTTY: true,
			confirm: func(label string, op providerCredentialAction) (bool, error) {
				if label != tc.label || op != credentialAdd {
					t.Fatal("confirmation hid or changed the authorized purpose")
				}
				confirmed = true
				return true, nil
			},
			openHidden: func() (protectedProviderInput, error) {
				if !confirmed {
					t.Fatal("secret prompt opened before purpose confirmation")
				}
				hidden = &dummyHiddenTerminal{Reader: strings.NewReader(tc.input + "\r")}
				return hidden, nil
			},
		}
		result, err := runProviderKeyCommand(t.Context(), []string{string(id), "add"}, host,
			func(providerVaultScope, authorizeProviderVault) (*scopedProviderBroker, error) { return broker, nil })
		*tc.target = broker.target(id)
		got, decodeErr := decodeProviderVaultRecord(native.records[*tc.target], true)
		if result != credentialStored || err != nil || decodeErr != nil || hidden == nil || !hidden.finished ||
			!bytes.Equal(got.key, []byte(tc.input)) {
			t.Fatal("protected save did not stay scoped to the confirmed purpose")
		}
	}
	if firstSlot == secondSlot || len(native.records) != 2 || native.writes != 2 {
		t.Fatal("the same provider in another purpose reused a key slot")
	}
	triageAuth := (&fakeProviderVaultAuthority{wanted: triage, epoch: [16]byte{2}}).authorize
	other, err := newScopedProviderBroker(deep, (&fakeProviderVaultAuthority{wanted: deep, epoch: [16]byte{2}}).authorize, native)
	if err != nil {
		t.Fatal(err)
	}
	host := enrolledProviderKeyHost{scope: triage, authorize: triageAuth, verifiedTTY: true,
		confirm: func(string, providerCredentialAction) (bool, error) {
			t.Fatal("a mismatched broker reached confirmation")
			return false, nil
		},
		openHidden: func() (protectedProviderInput, error) {
			t.Fatal("a mismatched broker reached protected input")
			return nil, nil
		},
	}
	if result, err := runProviderKeyCommand(t.Context(), []string{string(id), "replace"}, host,
		func(providerVaultScope, authorizeProviderVault) (*scopedProviderBroker, error) { return other, nil }); result != credentialUnknown ||
		err != errProviderUnapproved || native.writes != 2 {
		t.Fatal("the command accepted a broker for another purpose")
	}
}
