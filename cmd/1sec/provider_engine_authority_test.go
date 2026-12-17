package main

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestProviderKeyCommandNativeRefusesPublicOrMissingAuthority(t *testing.T) {

	for _, grant := range []*core.LocalProviderKeyAuthority{nil, {}} {
		if got, err := runNativeProviderKeyCommand(t.Context(), []string{"openai", "add"}, grant); got != credentialUnknown || err != errProviderUnapproved {
			t.Fatal("a TTY or zero capability substituted for engine enrollment")
		}
	}
}

func TestProviderKeyCommandWholeDialogExcludesCompetingPrompts(t *testing.T) {
	first := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := withExclusiveProviderKeyDialog(func() (providerCredentialStatus, error) {
			close(first) // stand in for the gap after confirmation, before hidden input
			<-release
			return credentialStored, nil
		})
		done <- err
	}()
	select {
	case <-first:
	case <-done:
		t.Fatal("the initial protected dialogue could not acquire its lock")
	}
	got, err := withExclusiveProviderKeyDialog(func() (providerCredentialStatus, error) {
		return credentialStored, nil // success would indicate a concurrent reader
	})
	close(release)
	if firstErr := <-done; firstErr != nil || got != credentialUnknown || err != errProviderUnapproved {
		t.Fatal("a second native invocation reached the shared terminal")
	}
	if got, err := withExclusiveProviderKeyDialog(func() (providerCredentialStatus, error) {
		return credentialStored, nil
	}); got != credentialStored || err != nil {
		t.Fatal("completed dialogue left its terminal lock in use")
	}
}
