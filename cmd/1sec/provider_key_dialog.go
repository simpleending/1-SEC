package main

import (
	"context"
	"errors"
	"io"
)

type providerID string

const (
	providerOpenRouter providerID = "openrouter"
	providerDeepSeek   providerID = "deepseek"
	providerGemini     providerID = "gemini"
	providerAnthropic  providerID = "anthropic"
	providerOpenAI     providerID = "openai"
)

type credentialProvider struct {
	id                   providerID
	label, state, detail string
}

// This is reference copy, not a capability query. In particular, a model
// served by OpenRouter is not a direct DeepSeek or Anthropic connection.
var credentialProviders = [...]credentialProvider{
	{providerOpenRouter, "OpenRouter", "In development", "Routed models use a separate OpenRouter account. Guarded connection checking is in development; this build does not save a protected OpenRouter credential or verify access."},
	{providerDeepSeek, "DeepSeek (direct)", "In development", "A direct DeepSeek account and its key are distinct from a DeepSeek model routed through OpenRouter. Protected direct setup and runtime verification are not available here."},
	{providerGemini, "Google Gemini", "Shipped (optional)", "The legacy separately configured Gemini engine is available. Protected credential setup is in development; this console does not check the legacy configuration."},
	{providerAnthropic, "Claude (Anthropic)", "In development", "Direct Claude requires an Anthropic account, not a key for a router or another provider. Protected direct setup and runtime verification are not available here."},
	{providerOpenAI, "OpenAI", "In development", "A direct OpenAI account is separate from a ChatGPT or Codex sign-in. Protected direct setup and runtime verification are not available here."},
}

func findCredentialProvider(id providerID) (credentialProvider, bool) {
	for _, p := range credentialProviders {
		if p.id == id {
			return p, true
		}
	}
	return credentialProvider{}, false
}

type providerCredentialAction uint8

const (
	credentialAdd providerCredentialAction = iota + 1
	credentialReplace
	credentialRemove
)

func providerIsMutation(action providerCredentialAction) bool {
	return action == credentialAdd || action == credentialReplace || action == credentialRemove
}

type providerCredentialStatus string

const (
	credentialNotConfigured providerCredentialStatus = "not_configured"
	credentialStored        providerCredentialStatus = "configured_not_verified"
	credentialUnknown       providerCredentialStatus = "unavailable"
)

var (
	errProviderUnapproved = errors.New("protected credential setup is not available")
	errProviderConflict   = errors.New("credential state changed; reopen the provider picker")
	errProviderInput      = errors.New("credential was not accepted")
	errProviderCanceled   = errors.New("credential setup canceled")
	errProviderStore      = errors.New("protected store did not confirm the operation")
)

type providerSlot struct {
	provider  providerID
	scope     [32]byte // opaque, already authorized by the local broker
	authority [16]byte // current named authorization generation
	revision  [16]byte // compare-and-swap witness; also available for an empty slot
	present   bool
}

// This contract requires an approved OS-backed broker. A concrete backend
// must recheck provider, installation, tenant, purpose, operator and revision
// atomically when mutating; neither a profile name nor a model ID is authority.
// Snapshot selection must require the requested action before any prompt.
// This candidate does not register a command or default protected terminal.
type providerCredentialBroker interface {
	selectSlot(context.Context, providerID, providerCredentialAction) (providerSlot, error)
	commitLocal(context.Context, providerSlot, providerCredentialAction, []byte) error
}

type providerCredentialPrompt struct {
	verifiedTTY bool
	confirm     func(label string, action providerCredentialAction) (bool, error)
	readHidden  func() ([]byte, error)
}

// It is deliberately disconnected from the offline console and all model
// clients. Save/replace/delete never trigger verification, egress or remote
// revocation. Only an explicitly approved protected broker can activate it.
func changeProviderCredential(ctx context.Context, id providerID, action providerCredentialAction,
	broker providerCredentialBroker, tty providerCredentialPrompt) (providerCredentialStatus, error) {
	provider, ok := findCredentialProvider(id)
	if ctx == nil || !ok || broker == nil || !tty.verifiedTTY || tty.confirm == nil ||
		!providerIsMutation(action) ||
		(action != credentialRemove && tty.readHidden == nil) {
		return credentialUnknown, errProviderUnapproved
	}
	if ctx.Err() != nil {
		return credentialUnknown, errProviderCanceled
	}
	// Inspect permission alone does not authorize soliciting a secret.
	slot, err := broker.selectSlot(ctx, id, action)
	if err != nil || slot.provider != id || slot.scope == ([32]byte{}) ||
		slot.authority == ([16]byte{}) || slot.revision == ([16]byte{}) {
		return credentialUnknown, errProviderUnapproved
	}
	if ctx.Err() != nil {
		return credentialUnknown, errProviderCanceled
	}
	if (action == credentialAdd) == slot.present {
		return credentialUnknown, errProviderConflict
	}
	prior := credentialNotConfigured
	if slot.present {
		prior = credentialStored
	}
	approved, err := tty.confirm(provider.label, action)
	if errors.Is(err, errProviderInput) {
		return prior, errProviderInput
	}
	if err != nil || !approved || ctx.Err() != nil {
		return prior, errProviderCanceled
	}
	if action == credentialRemove {
		return commitProviderCredential(ctx, broker, slot, action, nil)
	}

	key, err := tty.readHidden()
	defer clear(key)
	if ctx.Err() != nil || errors.Is(err, errProviderCanceled) {
		return prior, errProviderCanceled
	}
	if err != nil || !validPrivateProviderBytes(key) {
		return prior, errProviderInput
	}
	return commitProviderCredential(ctx, broker, slot, action, key)
}

func commitProviderCredential(ctx context.Context, broker providerCredentialBroker, slot providerSlot,
	action providerCredentialAction, secret []byte) (providerCredentialStatus, error) {
	if ctx.Err() != nil {
		return credentialUnknown, errProviderCanceled
	}
	if err := broker.commitLocal(ctx, slot, action, secret); err != nil {
		if errors.Is(err, errProviderConflict) {
			return credentialUnknown, errProviderConflict
		}
		// Do not render credential backend errors or claim either old/new
		// state when the write outcome is uncertain.
		return credentialUnknown, errProviderStore
	}
	if action == credentialRemove {
		return credentialNotConfigured, nil
	}
	return credentialStored, nil
}

const maxProviderKeyBytes = 512

func validPrivateProviderBytes(key []byte) bool {
	if len(key) < 8 || len(key) > maxProviderKeyBytes {
		return false
	}
	for _, b := range key {
		if b < '!' || b > '~' {
			return false
		}
	}
	return true
}

// A platform adapter may supply an exclusively verified terminal session.
// finish must restore the original console modes and flush unread input,
// especially incomplete escape/paste sequences and trailing text.
type protectedProviderInput interface {
	io.Reader
	finish() error
}

func readCredentialFromPTY(open func() (protectedProviderInput, error)) (secret []byte, result error) {
	if open == nil {
		return nil, errProviderUnapproved
	}
	session, err := open()
	if err != nil || session == nil {
		if session != nil {
			_ = session.finish()
		}
		return nil, errProviderUnapproved
	}
	defer func() {
		if session.finish() != nil {
			clear(secret)
			secret, result = nil, errProviderInput
		}
	}()
	return readPrivateProviderLine(session)
}

// The caller must own a verified non-echo terminal and flush unread input
// before restoring it on cancellation. This parser never writes to a
// terminal, decodes an escape string, returns partial input, or uses strings
// to store credential bytes.
func readPrivateProviderLine(in io.Reader) ([]byte, error) {
	var key [maxProviderKeyBytes]byte
	var cell [1]byte
	defer clear(key[:])
	defer clear(cell[:])
	n := 0
	for range 2*maxProviderKeyBytes + 1 {
		if _, err := io.ReadFull(in, cell[:]); err != nil {
			if errors.Is(err, errProviderInput) {
				return nil, errProviderInput
			}
			return nil, errProviderCanceled
		}
		b := cell[0]
		cell[0] = 0
		switch {
		case b == 3 || b == 4 || b == 27:
			return nil, errProviderCanceled
		case b == 8 || b == 127:
			if n > 0 {
				n--
				key[n] = 0
			}
		case b == 21:
			clear(key[:n])
			n = 0
		case b == '\r' || b == '\n':
			if !validPrivateProviderBytes(key[:n]) {
				return nil, errProviderInput
			}
			out := make([]byte, n)
			copy(out, key[:n])
			return out, nil
		case n == len(key) || b < '!' || b > '~':
			return nil, errProviderInput
		default:
			key[n] = b
			n++
		}
	}
	return nil, errProviderInput
}
