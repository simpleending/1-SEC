package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
)

type providerCredentialTier string

const (
	providerTierTriage providerCredentialTier = "triage"
	providerTierDeep   providerCredentialTier = "deep_analysis"

	// Neither action is a user mutation.
	credentialInspect providerCredentialAction = 0
	credentialResolve providerCredentialAction = 4
)

type providerVaultScope struct {
	tenant, instance, operator string
	tier                       providerCredentialTier
}

type providerAuthorityLease struct {
	epoch   [16]byte
	release func()
}

// The trusted host returns a live named authority lease, then holds that
// authorization until release. It never runs the vault operation itself.
// In particular it cannot move a native read/write off the mutex's thread.
// It must not reenter this vault or do provider I/O while acquiring it.
type authorizeProviderVault func(context.Context, providerVaultScope, providerID, providerCredentialAction) (providerAuthorityLease, error)

type localProviderVault interface {
	exclusive(context.Context, string, func() error) error
	read(string) ([]byte, bool, error) // returns owned memory
	write(string, []byte) error
}

type scopedProviderBroker struct {
	scope       providerVaultScope
	scopeDigest [32]byte
	authorize   authorizeProviderVault
	storage     localProviderVault
}

func newScopedProviderBroker(scope providerVaultScope, auth authorizeProviderVault, storage localProviderVault) (*scopedProviderBroker, error) {
	if !validProviderScope(scope) || auth == nil || storage == nil {
		return nil, errProviderUnapproved
	}
	return &scopedProviderBroker{
		scope: scope, scopeDigest: providerScopeDigest(scope), authorize: auth, storage: storage,
	}, nil
}

func validProviderScope(s providerVaultScope) bool {
	if s.tier != providerTierTriage && s.tier != providerTierDeep {
		return false
	}
	for field, v := range []string{s.tenant, s.instance, s.operator} {
		if len(v) == 0 || len(v) > 128 {
			return false
		}
		for i := 0; i < len(v); i++ {
			c := v[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
				c == '_' || c == '-' || c == '.' || c == ':' || field == 2 && c == '@') {
				return false
			}
		}
	}
	return true
}

func providerScopeDigest(s providerVaultScope) [32]byte {
	return sha256.Sum256([]byte("1SEC provider vault v1\x00" + s.tenant + "\x00" + s.instance + "\x00" + s.operator + "\x00" + string(s.tier)))
}

func (b *scopedProviderBroker) providerScope(id providerID) [32]byte {
	return sha256.Sum256(append(b.scopeDigest[:], string(id)...))
}

func (b *scopedProviderBroker) target(id providerID) string {
	scope := b.providerScope(id)
	return "1sec/provider-vault/v1/" + hex.EncodeToString(scope[:]) + "/" + string(id)
}

func (b *scopedProviderBroker) transaction(ctx context.Context, id providerID, operation providerCredentialAction,
	do func(target string, epoch [16]byte) error) error {
	_, known := findCredentialProvider(id)
	if b == nil || b.authorize == nil || b.storage == nil || !known || ctx == nil || ctx.Err() != nil {
		return errProviderUnapproved
	}
	target := b.target(id)
	return b.storage.exclusive(ctx, target, func() error {
		lease, err := b.authorize(ctx, b.scope, id, operation)
		if lease.release != nil {
			defer lease.release()
		}
		if err != nil || lease.release == nil || lease.epoch == ([16]byte{}) || ctx.Err() != nil {
			return errProviderUnapproved
		}
		return do(target, lease.epoch)
	})
}

const providerVaultHeader = "1SECpk1:"
const providerVaultRecordMax = len(providerVaultHeader) + 16 + maxProviderKeyBytes

var initialProviderRevision = [16]byte{1}

type providerVaultRecord struct {
	revision [16]byte
	key      []byte // borrows from the input record; do not retain it
}

func decodeProviderVaultRecord(blob []byte, found bool) (providerVaultRecord, error) {
	if !found && len(blob) == 0 {
		return providerVaultRecord{revision: initialProviderRevision}, nil
	}
	if !found || len(blob) < len(providerVaultHeader)+16 || len(blob) > providerVaultRecordMax ||
		!bytes.HasPrefix(blob, []byte(providerVaultHeader)) {
		return providerVaultRecord{}, errProviderStore
	}
	rev := [16]byte(blob[len(providerVaultHeader) : len(providerVaultHeader)+16])
	key := blob[len(providerVaultHeader)+16:]
	if rev == ([16]byte{}) || rev == initialProviderRevision || (len(key) != 0 && !validPrivateProviderBytes(key)) {
		return providerVaultRecord{}, errProviderStore
	}
	return providerVaultRecord{revision: rev, key: key}, nil
}

func newProviderVaultRecord(payload []byte) ([]byte, error) {
	var rev [16]byte
	if _, err := rand.Read(rev[:]); err != nil || rev == ([16]byte{}) || rev == initialProviderRevision {
		return nil, errProviderStore
	}
	blob := make([]byte, 0, len(providerVaultHeader)+16+len(payload))
	blob = append(blob, providerVaultHeader...)
	blob = append(blob, rev[:]...)
	blob = append(blob, payload...)
	return blob, nil
}

func (b *scopedProviderBroker) selectSlot(ctx context.Context, id providerID, action providerCredentialAction) (providerSlot, error) {
	if action != credentialInspect && !providerIsMutation(action) {
		return providerSlot{}, errProviderUnapproved
	}
	var slot providerSlot
	err := b.transaction(ctx, id, action, func(target string, epoch [16]byte) error {
		blob, found, err := b.storage.read(target)
		defer clear(blob)
		if err != nil {
			return errProviderStore
		}
		record, err := decodeProviderVaultRecord(blob, found)
		if err != nil {
			return err
		}
		slot = providerSlot{provider: id, scope: b.providerScope(id), authority: epoch, revision: record.revision, present: len(record.key) != 0}
		return nil
	})
	if err != nil {
		return providerSlot{}, err
	}
	return slot, nil
}

func (b *scopedProviderBroker) withMatchingRecord(ctx context.Context, slot providerSlot, action providerCredentialAction,
	use func(string, providerVaultRecord) error) error {
	if b == nil || slot.scope != b.providerScope(slot.provider) || slot.authority == ([16]byte{}) || slot.revision == ([16]byte{}) {
		return errProviderUnapproved
	}
	return b.transaction(ctx, slot.provider, action, func(target string, epoch [16]byte) error {
		if epoch != slot.authority {
			return errProviderConflict
		}
		blob, found, err := b.storage.read(target)
		defer clear(blob)
		if err != nil {
			return errProviderStore
		}
		record, err := decodeProviderVaultRecord(blob, found)
		if err != nil {
			return err
		}
		if record.revision != slot.revision || (len(record.key) != 0) != slot.present {
			return errProviderConflict
		}
		if ctx.Err() != nil {
			return errProviderCanceled
		}
		return use(target, record)
	})
}

func (b *scopedProviderBroker) commitLocal(ctx context.Context, slot providerSlot, action providerCredentialAction, payload []byte) error {
	switch action {
	case credentialAdd:
		if slot.present || !validPrivateProviderBytes(payload) {
			return errProviderConflict
		}
	case credentialReplace:
		if !slot.present || !validPrivateProviderBytes(payload) {
			return errProviderConflict
		}
	case credentialRemove:
		if !slot.present || len(payload) != 0 {
			return errProviderConflict
		}
	default:
		return errProviderUnapproved
	}
	return b.withMatchingRecord(ctx, slot, action, func(target string, _ providerVaultRecord) error {
		// Removal is one atomic replacement with a revision-only tombstone.
		// An old "absent" selection cannot re-add a key after add/remove.
		blob, err := newProviderVaultRecord(payload)
		defer clear(blob)
		if err != nil {
			return err
		}
		if err := b.storage.write(target, blob); err != nil {
			return errProviderStore
		}
		return nil
	})
}

// Host-side seam only. Resolve the signed reference to its exact slot first.
// No command calls this function; an admitted engine must wipe its returned
// memory and must not hold either broker lock across a provider request.
func (b *scopedProviderBroker) resolveLocalProviderKey(ctx context.Context, slot providerSlot) ([]byte, error) {
	if !slot.present {
		return nil, errProviderUnapproved
	}
	var key []byte
	err := b.withMatchingRecord(ctx, slot, credentialResolve, func(_ string, r providerVaultRecord) error {
		key = bytes.Clone(r.key)
		return nil
	})
	if err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}
