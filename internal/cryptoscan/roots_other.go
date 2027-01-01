//go:build !windows && !darwin

package cryptoscan

import "crypto/x509"

const rootsIncomplete = false

func systemRoots() (*x509.CertPool, error) { return x509.SystemCertPool() }

func windowsCertificates(func(string, []byte) bool) []string { return nil }
