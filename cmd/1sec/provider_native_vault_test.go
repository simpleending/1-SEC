package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

type fakeProviderNativeVault struct {
	mu            sync.Mutex
	records       map[string][]byte
	reads, writes int
	busy          bool
}

func newFakeProviderNativeVault() *fakeProviderNativeVault {
	return &fakeProviderNativeVault{records: map[string][]byte{}}
}

func (f *fakeProviderNativeVault) exclusive(ctx context.Context, _ string, run func() error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy || ctx.Err() != nil {
		return errProviderStore
	}
	return run()
}

func (f *fakeProviderNativeVault) read(target string) ([]byte, bool, error) {
	f.reads++
	blob, exists := f.records[target]
	return bytes.Clone(blob), exists, nil
}

func (f *fakeProviderNativeVault) write(target string, blob []byte) error {
	f.writes++
	f.records[target] = bytes.Clone(blob)
	return nil
}

type fakeProviderVaultAuthority struct {
	mu           sync.Mutex
	wanted       providerVaultScope
	epoch        [16]byte
	retired      bool
	blockResolve bool
}

func (a *fakeProviderVaultAuthority) authorize(_ context.Context, s providerVaultScope, _ providerID,
	op providerCredentialAction) (providerAuthorityLease, error) {
	a.mu.Lock()
	if s != a.wanted || a.retired || (a.blockResolve && op == credentialResolve) {
		a.mu.Unlock()
		return providerAuthorityLease{}, errProviderUnapproved
	}
	return providerAuthorityLease{epoch: a.epoch, release: a.mu.Unlock}, nil
}

func fixtureBroker(t *testing.T, native localProviderVault, s providerVaultScope) (*scopedProviderBroker, *fakeProviderVaultAuthority) {
	t.Helper()
	authority := &fakeProviderVaultAuthority{wanted: s, epoch: [16]byte{2}}
	b, err := newScopedProviderBroker(s, authority.authorize, native)
	if err != nil {
		t.Fatal(err)
	}
	return b, authority
}

func fixtureSlot(t *testing.T, b *scopedProviderBroker, p providerID) providerSlot {
	t.Helper()
	slot, err := b.selectSlot(t.Context(), p, credentialInspect)
	if err != nil || slot.provider != p {
		t.Fatal("fixture could not load exact slot metadata")
	}
	return slot
}

func fixtureProviderScope() providerVaultScope {
	return providerVaultScope{tenant: "synthetic-tenant", instance: "synthetic-installation", operator: "synthetic-operator", tier: providerTierTriage}
}

func TestNativeProviderVaultSlotsDoNotCrossProviderOperatorTier(t *testing.T) {
	f := newFakeProviderNativeVault()
	s := fixtureProviderScope()
	original, _ := fixtureBroker(t, f, s)
	targets := map[string]struct{}{}
	variantScopes := []providerVaultScope{
		s,
		{tenant: "other-synthetic-tenant", instance: s.instance, operator: s.operator, tier: s.tier},
		{tenant: s.tenant, instance: "other-synthetic-installation", operator: s.operator, tier: s.tier},
		{tenant: s.tenant, instance: s.instance, operator: "other-synthetic-operator", tier: s.tier},
		{tenant: s.tenant, instance: s.instance, operator: s.operator, tier: providerTierDeep},
	}
	for _, scope := range variantScopes {
		b, _ := fixtureBroker(t, f, scope)
		for _, p := range credentialProviders {
			target := b.target(p.id)
			if _, collision := targets[target]; collision || !strings.HasSuffix(target, "/"+string(p.id)) ||
				strings.Contains(target, "synthetic") {
				t.Fatal("credential target crossed a namespace or exposed owner identifiers")
			}
			targets[target] = struct{}{}
		}
	}
	first := fixtureSlot(t, original, providerDeepSeek)
	swapped := first
	swapped.provider = providerOpenRouter
	if err := original.commitLocal(t.Context(), swapped, credentialAdd, []byte("fixture-wrong-route")); err != errProviderUnapproved {
		t.Fatalf("provider swap not refused: %v", err)
	}
	other, _ := fixtureBroker(t, f, variantScopes[len(variantScopes)-1])
	if err := other.commitLocal(t.Context(), first, credentialAdd, []byte("fixture-wrong-tier")); err != errProviderUnapproved || f.writes != 0 {
		t.Fatalf("tier swap reached the fake native API: %v", err)
	}
}

func TestNativeProviderVaultRotationAndKeyFreeRemoval(t *testing.T) {
	f := newFakeProviderNativeVault()
	b, auth := fixtureBroker(t, f, fixtureProviderScope())
	ctx := t.Context()
	absent := fixtureSlot(t, b, providerOpenRouter)
	if err := b.commitLocal(ctx, absent, credentialAdd, []byte("fixture-first-key")); err != nil {
		t.Fatal(err)
	}
	added := fixtureSlot(t, b, providerOpenRouter)
	if !added.present || added.revision == absent.revision {
		t.Fatal("store did not assign a distinct revision")
	}
	auth.blockResolve = true
	reads := f.reads
	if key, err := b.resolveLocalProviderKey(ctx, added); err != errProviderUnapproved || key != nil || f.reads != reads {
		t.Fatal("store exposed bytes without explicit resolver authority")
	}
	auth.blockResolve = false
	key, err := b.resolveLocalProviderKey(ctx, added)
	if err != nil || !bytes.Equal(key, []byte("fixture-first-key")) {
		t.Fatal("authorized broker failed to recover the fixture credential")
	}
	clear(key)

	if err := b.commitLocal(ctx, added, credentialReplace, []byte("fixture-replacement")); err != nil {
		t.Fatal(err)
	}
	if key, err := b.resolveLocalProviderKey(ctx, added); err != errProviderConflict || key != nil {
		t.Fatal("a replaced credential reference remained resolvable")
	}
	replaced := fixtureSlot(t, b, providerOpenRouter)
	if err := b.commitLocal(ctx, replaced, credentialRemove, nil); err != nil {
		t.Fatal(err)
	}
	removed := fixtureSlot(t, b, providerOpenRouter)
	if removed.present || removed.revision == absent.revision ||
		len(f.records[b.target(providerOpenRouter)]) != len(providerVaultHeader)+16 {
		t.Fatal("native tombstone contains a key or lost its new epoch")
	}
	for _, stale := range []providerSlot{added, replaced} {
		if key, err := b.resolveLocalProviderKey(ctx, stale); err != errProviderConflict || key != nil {
			t.Fatal("retired credential reference resolved after removal")
		}
	}
	if err := b.commitLocal(ctx, absent, credentialAdd, []byte("fixture-stale-abort")); err != errProviderConflict || f.writes != 3 {
		t.Fatal("old absent-state confirmation resurrected a removed key")
	}
}

func TestNativeProviderVaultConcurrentRotationAndAuthorityLoss(t *testing.T) {
	f := newFakeProviderNativeVault()
	s := fixtureProviderScope()
	left, auth := fixtureBroker(t, f, s)
	right, _ := fixtureBroker(t, f, s)
	a := fixtureSlot(t, left, providerAnthropic)
	b := fixtureSlot(t, right, providerAnthropic)
	var wg sync.WaitGroup
	ready := make(chan struct{})
	results := make(chan error, 2)
	for _, call := range []struct {
		b    *scopedProviderBroker
		slot providerSlot
		key  string
	}{
		{left, a, "fixture-left"},
		{right, b, "fixture-right"},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ready
			results <- call.b.commitLocal(t.Context(), call.slot, credentialAdd, []byte(call.key))
		}()
	}
	close(ready)
	wg.Wait()
	succeeded, conflicts := 0, 0
	for range 2 {
		switch err := <-results; err {
		case nil:
			succeeded++
		case errProviderConflict:
			conflicts++
		default:
			t.Fatalf("unexpected fixture commit: %v", err)
		}
	}
	if succeeded != 1 || conflicts != 1 || f.writes != 1 {
		t.Fatal("two broker instances overwrote the same confirmed revision")
	}

	current := fixtureSlot(t, left, providerAnthropic)
	reads := f.reads
	auth.epoch[0]++
	if err := left.commitLocal(t.Context(), current, credentialReplace, []byte("fixture-old-consent")); err != errProviderConflict ||
		f.reads != reads || f.writes != 1 {
		t.Fatal("stale authority epoch reached the native store")
	}
	auth.retired = true
	if _, err := left.selectSlot(t.Context(), providerAnthropic, credentialInspect); err != errProviderUnapproved || f.reads != reads {
		t.Fatal("a revoked operator could read provider state")
	}
}

func TestNativeProviderVaultCorruptionAndUnavailablePlatformFailClosed(t *testing.T) {
	scope := fixtureProviderScope()
	if b, err := newNativeProviderBroker(scope, nil); b != nil || err != errProviderUnapproved {
		t.Fatal("native store was exposed with no authority")
	}
	f := newFakeProviderNativeVault()
	b, _ := fixtureBroker(t, f, scope)
	slot := fixtureSlot(t, b, providerOpenAI)
	f.records[b.target(providerOpenAI)] = []byte("THIS IS AN UNRECOGNIZED TEST BLOB")
	if err := b.commitLocal(t.Context(), slot, credentialAdd, []byte("fixture-corrupt-key")); !errors.Is(err, errProviderStore) ||
		f.writes != 0 {
		t.Fatal("a malformed record was replaced")
	}
	f.busy = true
	reads := f.reads
	if _, err := b.selectSlot(t.Context(), providerOpenAI, credentialInspect); err != errProviderStore || f.reads != reads {
		t.Fatal("a missing native lock was ignored")
	}
}

func TestNativeProviderVaultIncompleteAuthorityLeaseNeverReads(t *testing.T) {
	scope := fixtureProviderScope()
	f := newFakeProviderNativeVault()
	released := 0
	for _, c := range []struct {
		epoch       [16]byte
		hasRelease  bool
		wantRelease int
	}{
		{[16]byte{}, true, 1},
		{[16]byte{3}, false, 1},
	} {
		b, err := newScopedProviderBroker(scope, func(context.Context, providerVaultScope, providerID, providerCredentialAction) (providerAuthorityLease, error) {
			lease := providerAuthorityLease{epoch: c.epoch}
			if c.hasRelease {
				lease.release = func() { released++ }
			}
			return lease, nil
		}, f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.selectSlot(t.Context(), providerAnthropic, credentialInspect); err != errProviderUnapproved ||
			f.reads != 0 || f.writes != 0 || released != c.wantRelease {
			t.Fatal("an incomplete authority lease reached the native API or leaked its release")
		}
	}
}
