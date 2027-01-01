package cryptoscan

import (
	"context"
	"crypto/x509"
	"errors"
	"os/exec"
	"time"
)

const rootsIncomplete = false

// systemRoots copies the local lists of trusted roots. Go's own verifier would
// let macOS contact other servers for missing certificates.
func systemRoots() (*x509.CertPool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool := x509.NewCertPool()
	found := false
	for _, list := range []string{"/System/Library/Keychains/SystemRootCertificates.keychain", "/Library/Keychains/System.keychain"} {
		out, err := exec.CommandContext(ctx, "/usr/bin/security", "find-certificate", "-a", "-p", list).Output() // #nosec G204 -- fixed program and arguments
		if err == nil && pool.AppendCertsFromPEM(out) {
			found = true
		}
	}
	if !found {
		return nil, errors.New("the list of trusted certificates of macOS could not be read")
	}
	return pool, nil
}

func windowsCertificates(func(string, []byte) bool) []string { return nil }
