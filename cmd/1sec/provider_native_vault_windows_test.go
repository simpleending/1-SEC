package main

import (
	"testing"
	"unsafe"
)

func TestNativeProviderVaultWindowsCredentialLayout(t *testing.T) {
	var credential providerCREDENTIALW
	size, payload, persistence := uintptr(80), uintptr(40), uintptr(48)
	if unsafe.Sizeof(uintptr(0)) == 4 {
		size, payload, persistence = 52, 28, 32
	}
	if unsafe.Sizeof(credential) != size || unsafe.Offsetof(credential.blob) != payload ||
		unsafe.Offsetof(credential.persist) != persistence {
		t.Fatal("CREDENTIALW ABI offsets do not match the Windows API")
	}
}
