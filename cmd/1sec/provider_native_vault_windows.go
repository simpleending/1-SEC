package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2
	providerMutexLimit      = 2 * time.Second
)

// Mirrors CREDENTIALW from wincred.h. The API uses a binary credential blob;
// neither the credential nor its revision is a command-line string.
type providerCREDENTIALW struct {
	flags, kind             uint32
	target, comment         *uint16
	lastWritten             windows.Filetime
	blobSize                uint32
	blob                    *byte
	persist, attributeCount uint32
	attributes              unsafe.Pointer
	targetAlias, userName   *uint16
}

var (
	providerAdvapi    = windows.NewLazySystemDLL("advapi32.dll")
	providerCredRead  = providerAdvapi.NewProc("CredReadW")
	providerCredWrite = providerAdvapi.NewProc("CredWriteW")
	providerCredFree  = providerAdvapi.NewProc("CredFree")
)

type windowsProviderVault struct{}

func newNativeProviderBroker(scope providerVaultScope, auth authorizeProviderVault) (*scopedProviderBroker, error) {
	return newScopedProviderBroker(scope, auth, windowsProviderVault{})
}

func (windowsProviderVault) exclusive(ctx context.Context, target string, fn func() error) (result error) {
	if ctx.Err() != nil {
		return errProviderCanceled
	}
	// Windows mutex ownership and the effective credential token both depend
	// on the thread. Never acquire on one and release on another.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !processCredentialToken() {
		return errProviderUnapproved
	}

	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user == nil || user.User.Sid == nil {
		return errProviderUnapproved
	}
	sid := user.User.Sid.String()
	if sid == "" {
		return errProviderUnapproved
	}
	digest := sha256.Sum256([]byte(sid + "\x00" + target))
	name, err := windows.UTF16PtrFromString("Global\\1SEC-provider-vault-v1-" + hex.EncodeToString(digest[:]))
	if err != nil {
		return errProviderStore
	}
	dacl, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;" + sid + ")")
	if err != nil {
		return errProviderStore
	}
	attributes := windows.SecurityAttributes{SecurityDescriptor: dacl}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	mutex, err := windows.CreateMutex(&attributes, false, name)
	if mutex == 0 {
		return errProviderStore
	}
	defer windows.CloseHandle(mutex)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return errProviderStore
	}

	until := time.Now().Add(providerMutexLimit)
	for time.Now().Before(until) {
		if ctx.Err() != nil {
			return errProviderCanceled
		}
		state, err := windows.WaitForSingleObject(mutex, 25)
		if err != nil {
			return errProviderStore
		}
		switch state {
		case windows.WAIT_OBJECT_0:
			defer func() {
				if windows.ReleaseMutex(mutex) != nil && result == nil {
					result = errProviderStore
				}
			}()
			if ctx.Err() != nil {
				return errProviderCanceled
			}
			if !time.Now().Before(until) {
				return errProviderStore
			}
			return fn()
		case windows.WAIT_ABANDONED:
			// The previous mutation may have reached Windows. Start no
			// automatic retry; require a new selection on a later attempt.
			_ = windows.ReleaseMutex(mutex)
			return errProviderStore
		case uint32(windows.WAIT_TIMEOUT):
			continue
		default:
			return errProviderStore
		}
	}
	return errProviderStore
}

func processCredentialToken() bool {
	var threadToken windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &threadToken)
	if err == nil {
		_ = threadToken.Close()
		return false
	}
	return errors.Is(err, windows.ERROR_NO_TOKEN)
}

func (windowsProviderVault) read(target string) ([]byte, bool, error) {
	if !processCredentialToken() || providerCredRead.Find() != nil || providerCredFree.Find() != nil {
		return nil, false, errProviderStore
	}
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, false, errProviderStore
	}
	var cred *providerCREDENTIALW
	ok, _, callErr := providerCredRead.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&cred)))
	runtime.KeepAlive(name)
	if ok == 0 {
		if errors.Is(callErr, windows.ERROR_NOT_FOUND) {
			return nil, false, nil
		}
		return nil, false, errProviderStore
	}
	if cred == nil {
		return nil, false, errProviderStore
	}
	defer providerCredFree.Call(uintptr(unsafe.Pointer(cred)))
	if cred.kind != credTypeGeneric || cred.persist != credPersistLocalMachine ||
		cred.blob == nil || cred.blobSize == 0 || cred.blobSize > uint32(providerVaultRecordMax) {
		return nil, false, errProviderStore
	}
	raw := unsafe.Slice(cred.blob, int(cred.blobSize))
	data := append([]byte(nil), raw...)
	clear(raw)
	return data, true, nil
}

func (windowsProviderVault) write(target string, blob []byte) error {
	if !processCredentialToken() || len(blob) == 0 || len(blob) > providerVaultRecordMax || providerCredWrite.Find() != nil {
		return errProviderStore
	}
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return errProviderStore
	}
	cred := providerCREDENTIALW{
		kind: credTypeGeneric, target: name, blobSize: uint32(len(blob)), blob: &blob[0],
		persist: credPersistLocalMachine,
	}
	ok, _, _ := providerCredWrite.Call(uintptr(unsafe.Pointer(&cred)), 0)
	runtime.KeepAlive(name)
	runtime.KeepAlive(blob)
	runtime.KeepAlive(cred)
	if ok == 0 {
		return errProviderStore
	}
	return nil
}
