package cryptoscan

import (
	"crypto/x509"
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows can fetch more trusted roots from Microsoft when a program needs
// one. This check contacts only the named server, so it reads the local list.
const rootsIncomplete = true

// systemRoots copies the local list of trusted roots. Go's own verifier would
// let Windows contact other servers for missing certificates.
func systemRoots() (*x509.CertPool, error) {
	name, err := windows.UTF16PtrFromString("ROOT")
	if err != nil {
		return nil, err
	}
	store, err := windows.CertOpenSystemStore(0, name)
	if err != nil {
		return nil, err
	}
	defer windows.CertCloseStore(store, 0)
	pool := x509.NewCertPool()
	var c *windows.CertContext
	for {
		if c, err = windows.CertEnumCertificatesInStore(store, c); err != nil || c == nil {
			return pool, nil // the end of the list is an error here
		}
		if c.Length == 0 || c.Length > maxFileSize {
			continue
		}
		// AddCert keeps the certificate, so it needs its own copy.
		if parsed, err := x509.ParseCertificate(append([]byte(nil), unsafe.Slice(c.EncodedCert, c.Length)...)); err == nil {
			pool.AddCert(parsed)
		}
	}
}

// windowsCertificates hands over a copy of each certificate in the personal and
// web server stores of the computer and of this user. It opens them only for
// reading and does not touch the private keys. It returns the stores that could
// not be read.
func windowsCertificates(each func(where string, der []byte) bool) (missed []string) {
	for _, place := range []struct {
		flag uint32
		name string
	}{{windows.CERT_SYSTEM_STORE_LOCAL_MACHINE, "LocalMachine"}, {windows.CERT_SYSTEM_STORE_CURRENT_USER, "CurrentUser"}} {
		for _, name := range []string{"My", "WebHosting"} {
			where := "Windows certificate store " + place.name + `\` + name
			text, err := windows.UTF16PtrFromString(name)
			if err != nil {
				continue
			}
			store, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, place.flag|windows.CERT_STORE_READONLY_FLAG|windows.CERT_STORE_OPEN_EXISTING_FLAG, uintptr(unsafe.Pointer(text)))
			runtime.KeepAlive(text)
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
				continue // there is no such store here
			}
			if err != nil {
				missed = append(missed, where)
				continue
			}
			more := eachCertificate(store, func(der []byte) bool { return each(where, der) })
			_ = windows.CertCloseStore(store, 0)
			if !more {
				return append(missed, where+" (only a part)")
			}
		}
	}
	return missed
}

func eachCertificate(store windows.Handle, each func([]byte) bool) bool {
	var c *windows.CertContext
	for {
		var err error
		if c, err = windows.CertEnumCertificatesInStore(store, c); err != nil || c == nil {
			return true // the end of the list is an error here
		}
		if c.Length == 0 || c.Length > maxFileSize {
			continue
		}
		if !each(append([]byte(nil), unsafe.Slice(c.EncodedCert, c.Length)...)) {
			_ = windows.CertFreeCertificateContext(c)
			return false
		}
	}
}
