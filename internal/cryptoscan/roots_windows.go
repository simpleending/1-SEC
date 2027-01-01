package cryptoscan

import (
	"crypto/x509"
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
