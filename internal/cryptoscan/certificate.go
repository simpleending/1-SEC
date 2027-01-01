package cryptoscan

import (
	"crypto/dsa" //nolint:staticcheck // read only to report its size
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// Names for the object identifiers that Go's library does not know (RFC 9881,
// RFC 9909, RFC 8410, RFC 3279, and the NIST object register).
var oidNames = map[string]string{
	"1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSASSA-PSS", "1.2.840.113549.1.1.2": "RSA-MD2", "1.2.840.113549.1.1.4": "RSA-MD5", "1.2.840.113549.1.1.5": "RSA-SHA1",
	"1.2.840.10045.2.1": "EC", "1.2.840.10045.4.1": "ECDSA-SHA1", "1.2.840.10040.4.1": "DSA", "1.2.840.10040.4.3": "DSA-SHA1", "2.16.840.1.101.3.4.3.2": "DSA-SHA256", "1.2.840.10046.2.1": "DH",
	"1.3.101.110": "X25519", "1.3.101.111": "X448", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f", "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f", "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

var curveBits = map[string]struct {
	name string
	bits int
}{
	"1.2.840.10045.3.1.1": {"P-192", 192}, "1.3.132.0.33": {"P-224", 224}, "1.2.840.10045.3.1.7": {"P-256", 256}, "1.3.132.0.34": {"P-384", 384}, "1.3.132.0.35": {"P-521", 521},
	"1.3.132.0.10": {"secp256k1", 256}, "1.3.36.3.3.2.8.1.1.7": {"brainpoolP256r1", 256}, "1.3.36.3.3.2.8.1.1.11": {"brainpoolP384r1", 384}, "1.3.36.3.3.2.8.1.1.13": {"brainpoolP512r1", 512},
}

func oidName(id asn1.ObjectIdentifier) string {
	if name := oidNames[id.String()]; name != "" {
		return name
	}
	return "OID " + id.String()
}

// publicKey names the key behind a SubjectPublicKeyInfo.
func publicKey(parsed any, spki []byte) (string, int) {
	switch k := parsed.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "EC " + k.Curve.Params().Name, k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *dsa.PublicKey:
		return "DSA", k.P.BitLen()
	}
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &info); err != nil {
		return "unknown", 0
	}
	return keyAlgorithm(info.Algorithm)
}

// keyAlgorithm names an algorithm identifier, with the curve when there is one.
func keyAlgorithm(a pkix.AlgorithmIdentifier) (string, int) {
	name := oidName(a.Algorithm)
	if name == "EC" {
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(a.Parameters.FullBytes, &curve); err == nil {
			if c, ok := curveBits[curve.String()]; ok {
				return "EC " + c.name, c.bits
			}
		}
	}
	if name == "Ed25519" || name == "X25519" {
		return name, 256
	}
	return name, 0
}

func describe(c *x509.Certificate, where string) Certificate {
	sum := sha256.Sum256(c.Raw)
	out := Certificate{
		Subject: clean(c.Subject.String()), Issuer: clean(c.Issuer.String()), Serial: fmt.Sprintf("%x", c.SerialNumber),
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(), SHA256: hex.EncodeToString(sum[:]), CA: c.IsCA, Where: where,
	}
	if out.Subject == "" && len(c.DNSNames) > 0 {
		out.Subject = clean(c.DNSNames[0])
	}
	out.KeyAlgorithm, out.KeyBits = publicKey(c.PublicKey, c.RawSubjectPublicKeyInfo)
	out.Signature = c.SignatureAlgorithm.String()
	if c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		var outer struct {
			TBS       asn1.RawValue
			Algorithm pkix.AlgorithmIdentifier
			Value     asn1.BitString
		}
		if _, err := asn1.Unmarshal(c.Raw, &outer); err == nil {
			out.Signature = oidName(outer.Algorithm.Algorithm)
		}
	}
	return out
}

func selfSigned(c Certificate) bool { return c.Subject == c.Issuer }

// Due says how urgent the end of a certificate is. Certificates that live for
// days or weeks are renewed by a program, usually with a third or half of their
// life left, so they are late only in the last quarter, and urgent in the last
// twelfth. soon and 7 days are the limits for those that live longer.
func Due(notBefore, notAfter, now time.Time, soon time.Duration) string {
	urgent, left := 7*24*time.Hour, notAfter.Sub(now)
	if whole := notAfter.Sub(notBefore); !notBefore.IsZero() && whole > 0 {
		soon, urgent = min(soon, whole/4), min(urgent, whole/12)
	}
	switch {
	case left < 0:
		return Critical
	case left <= urgent:
		return High
	case left <= soon:
		return Medium
	}
	return ""
}

func rank(severity string) int {
	return slices.Index([]string{"", Low, Medium, High, Critical}, severity)
}

// life says how a certificate stands at this moment.
func life(c Certificate, now time.Time, soon time.Duration) (severity, detail string) {
	end, left := c.NotAfter.Format(time.DateOnly), c.NotAfter.Sub(now)
	severity = Due(c.NotBefore, c.NotAfter, now, soon)
	switch {
	case left < 0:
		return severity, "ran out on " + end
	case now.Before(c.NotBefore):
		return High, fmt.Sprintf("is not valid before %s", c.NotBefore.Format(time.DateOnly))
	case severity == "":
		return "", "is valid until " + end
	case left < 48*time.Hour:
		return severity, fmt.Sprintf("runs out in %d hours, on %s", int(left.Hours()), end)
	}
	return severity, fmt.Sprintf("runs out in %d days, on %s", int(left.Hours()/24), end)
}

// weakKey explains what is wrong with the key of a certificate, or says nothing.
func weakKey(algorithm string, bits int) string {
	a := Read(algorithm)
	if a.WeakSize(bits) || a.Family == "RSA" && bits > 0 && bits < 2048 {
		return fmt.Sprintf("%s with %d bits is too small", algorithm, bits)
	}
	return ""
}

func weakSignature(c Certificate) string {
	if a := Read(c.Signature); a.Old != "" {
		return fmt.Sprintf("%q is signed with %s (%s)", c.Subject, c.Signature, a.Old)
	}
	return ""
}

func keyText(c Certificate) string {
	if c.KeyBits == 0 || strings.Contains(c.KeyAlgorithm, "-") && strings.HasPrefix(c.KeyAlgorithm, "EC") {
		return c.KeyAlgorithm
	}
	return fmt.Sprintf("%s with %d bits", c.KeyAlgorithm, c.KeyBits)
}

// ReadRoots reads the certificates of trusted issuers from a PEM file.
func ReadRoots(name string) (*x509.CertPool, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 8*maxFileSize {
		return nil, fmt.Errorf("%s is no file, or larger than %d MB", name, 8*maxFileSize>>20)
	}
	data, err := os.ReadFile(name) // #nosec G304 -- the user named the file
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s holds no certificate in PEM form", name)
	}
	return pool, nil
}
