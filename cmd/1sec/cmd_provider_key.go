package main

import (
	"context"
	"errors"

	"github.com/1sec-project/1sec/internal/core"
)

var errProviderKeyUsage = errors.New("expected an exact provider and add, replace or remove; do not pass a key as an argument")

// The host, not command arguments or environment, supplies the enrolled
// scope and current named authority. Production binds its own terminal;
// only the unregistered injected runner accepts fixture handles.
type enrolledProviderKeyHost struct {
	scope       providerVaultScope
	authorize   authorizeProviderVault
	verifiedTTY bool
	confirm     func(label string, action providerCredentialAction) (bool, error)
	openHidden  func() (protectedProviderInput, error)
}

type providerKeyTerminal struct {
	verifiedTTY bool
	confirm     func(label string, action providerCredentialAction) (bool, error)
	openHidden  func() (protectedProviderInput, error)
}

type openProviderKeyBroker func(providerVaultScope, authorizeProviderVault) (*scopedProviderBroker, error)

// Unregistered. Use only an enrolled engine capability and this command's
// actual verified native console bound to the very same cancellation context.
func runNativeProviderKeyCommand(ctx context.Context, args []string, grant *core.LocalProviderKeyAuthority) (providerCredentialStatus, error) {
	id, op, err := parseProviderKeyArgs(args)
	if err != nil {
		return credentialUnknown, err
	}
	scope, authority, err := bindEngineProviderKeyAuthority(grant)
	if err != nil {
		return credentialUnknown, errProviderUnapproved
	}
	lease, err := authority(ctx, scope, id, op)
	if err != nil {
		return credentialUnknown, errProviderUnapproved
	}
	lease.release()

	return withExclusiveProviderKeyDialog(func() (providerCredentialStatus, error) {
		terminal, err := bindNativeProviderKeyTerminal(ctx)
		if err != nil {
			return credentialUnknown, errProviderUnapproved
		}
		host := enrolledProviderKeyHost{
			scope: scope, authorize: authority, verifiedTTY: terminal.verifiedTTY,
			confirm: terminal.confirm, openHidden: terminal.openHidden,
		}
		return runProviderKeySelection(ctx, id, op, host, newNativeProviderBroker)
	})
}

// Exactly <provider> <add|replace|remove>, with no secret field, scope, or
// general command. Parse once before selecting the terminal or store.
func parseProviderKeyArgs(args []string) (providerID, providerCredentialAction, error) {
	if len(args) != 2 {
		return "", 0, errProviderKeyUsage
	}
	p, ok := findCredentialProvider(providerID(args[0]))
	if !ok {
		return "", 0, errProviderKeyUsage
	}
	switch args[1] {
	case "add":
		return p.id, credentialAdd, nil
	case "replace":
		return p.id, credentialReplace, nil
	case "remove":
		return p.id, credentialRemove, nil
	default:
		return "", 0, errProviderKeyUsage
	}
}

func runProviderKeyCommand(ctx context.Context, args []string, host enrolledProviderKeyHost, openBroker openProviderKeyBroker) (providerCredentialStatus, error) {
	id, action, err := parseProviderKeyArgs(args)
	if err != nil {
		return credentialUnknown, err
	}
	return runProviderKeySelection(ctx, id, action, host, openBroker)
}

func runProviderKeySelection(ctx context.Context, id providerID, action providerCredentialAction, host enrolledProviderKeyHost, openBroker openProviderKeyBroker) (providerCredentialStatus, error) {
	if ctx == nil || !validProviderScope(host.scope) || host.authorize == nil || !host.verifiedTTY ||
		host.confirm == nil || (action != credentialRemove && host.openHidden == nil) || openBroker == nil {
		return credentialUnknown, errProviderUnapproved
	}
	if ctx.Err() != nil {
		return credentialUnknown, errProviderCanceled
	}
	broker, err := openBroker(host.scope, host.authorize)
	if err != nil || broker == nil || broker.scope != host.scope {
		return credentialUnknown, errProviderUnapproved
	}
	purpose := "Triage"
	if host.scope.tier == providerTierDeep {
		purpose = "Deep analysis"
	}
	return changeProviderCredential(ctx, id, action, broker, providerCredentialPrompt{
		verifiedTTY: host.verifiedTTY,
		confirm: func(label string, action providerCredentialAction) (bool, error) {
			return host.confirm(label+" ("+purpose+" only)", action)
		},
		readHidden: func() ([]byte, error) { return readCredentialFromPTY(host.openHidden) },
	})
}
