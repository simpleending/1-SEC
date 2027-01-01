package runtime

// Asks Windows who signed a file. Files of Windows itself carry no signature of
// their own: a signed catalog lists them.

import (
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrust       = windows.NewLazySystemDLL("wintrust.dll")
	catalogOpen    = wintrust.NewProc("CryptCATAdminAcquireContext2")
	catalogClose   = wintrust.NewProc("CryptCATAdminReleaseContext")
	catalogHash    = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	catalogFind    = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	catalogName    = wintrust.NewProc("CryptCATCatalogInfoFromContext")
	catalogDone    = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	trustState     = wintrust.NewProc("WTHelperProvDataFromStateData")
	trustSigner    = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	trustFirstCert = wintrust.NewProc("WTHelperGetProvCertFromChain")
)

func fileOrigins(paths []string) map[string]fileOrigin {
	out := map[string]fileOrigin{}
	for _, path := range paths {
		if !strings.Contains(path, `\`) || strings.HasPrefix(path, "HK") {
			continue
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > maxReadFile {
			out[path] = fileOrigin{text: "too large to check"}
			continue
		}
		signer, valid := signedBy(path)
		if !valid {
			if catalog := catalogOf(path); catalog != "" {
				if name, good := signedBy(catalog); good {
					signer, valid = name, true
				}
			}
		}
		switch {
		case valid:
			out[path] = fileOrigin{text: "signed by " + signer, intact: true}
		case signer != "":
			out[path] = fileOrigin{text: "signed by " + signer + ", but the signature is not valid"}
		default:
			out[path] = fileOrigin{text: "not signed"}
		}
	}
	return out
}

// signedBy checks the signature inside a file. It asks no server.
func signedBy(path string) (signer string, valid bool) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", false
	}
	file := &windows.WinTrustFileInfo{FilePath: name}
	file.Size = uint32(unsafe.Sizeof(*file))
	data := &windows.WinTrustData{
		UIChoice: windows.WTD_UI_NONE, RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(file), StateAction: windows.WTD_STATEACTION_VERIFY, ProvFlags: windows.WTD_CACHE_ONLY_URL_RETRIEVAL, // #nosec G103 -- the field takes the address
	}
	data.Size = uint32(unsafe.Sizeof(*data))
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	valid = err == nil
	if state, _, _ := trustState.Call(uintptr(data.StateData)); state != 0 {
		if chain, _, _ := trustSigner.Call(state, 0, 0, 0); chain != 0 {
			if first, _, _ := trustFirstCert.Call(chain, 0); first != 0 {
				// CRYPT_PROVIDER_CERT starts with its size and the certificate.
				cert := *(**struct {
					size uint32
					cert *windows.CertContext
				})(unsafe.Pointer(&first)) // #nosec G103 -- memory of Windows, valid until the state is closed
				var text [256]uint16
				if cert.cert != nil && windows.CertGetNameString(cert.cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &text[0], uint32(len(text))) > 1 {
					signer = cleanProcessText(windows.UTF16ToString(text[:]), 200)
				}
			}
		}
	}
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	return signer, valid && signer != ""
}

// catalogOf returns the signed list that names this exact file, if there is one.
func catalogOf(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	algorithm, err := windows.UTF16PtrFromString("SHA256")
	if err != nil {
		return ""
	}
	var admin uintptr
	// #nosec G103 -- arguments of the calls below
	if ok, _, _ := catalogOpen.Call(uintptr(unsafe.Pointer(&admin)), 0, uintptr(unsafe.Pointer(algorithm)), 0, 0); ok == 0 {
		return ""
	}
	defer func() { _, _, _ = catalogClose.Call(admin, 0) }()
	var hash [64]byte
	size := uint32(len(hash))
	if ok, _, _ := catalogHash.Call(admin, f.Fd(), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&hash[0])), 0); ok == 0 {
		return ""
	}
	found, _, _ := catalogFind.Call(admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(size), 0, 0)
	if found == 0 {
		return ""
	}
	defer func() { _, _, _ = catalogDone.Call(admin, found, 0) }()
	var info struct {
		size uint32
		path [windows.MAX_PATH]uint16
	}
	info.size = uint32(unsafe.Sizeof(info))
	if ok, _, _ := catalogName.Call(found, uintptr(unsafe.Pointer(&info)), 0); ok == 0 {
		return ""
	}
	return windows.UTF16ToString(info.path[:])
}
