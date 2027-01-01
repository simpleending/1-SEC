package quantumcrypto

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func usage(algorithm, purpose, component string, size int) *core.SecurityEvent {
	e := core.NewSecurityEvent("fixture", "crypto_usage", core.SeverityInfo, "Crypto usage")
	e.Details["algorithm"], e.Details["purpose"], e.Details["component"] = algorithm, purpose, component
	if size > 0 {
		e.Details["key_size"] = size
	}
	return e
}

func TestOldAlgorithms(t *testing.T) {
	for _, tt := range []struct {
		algorithm, purpose string
		severity           core.Severity
	}{
		{"DES-CBC", "encryption of card data", core.SeverityHigh},
		{"DESede/CBC/PKCS5Padding", "data encryption", core.SeverityMedium},
		{"RC4", "encryption", core.SeverityHigh},
		{"RC2-40-CBC", "encrypt backup", core.SeverityHigh},
		{"MD5", "password hashing", core.SeverityHigh},
		{"md5WithRSAEncryption", "certificate", core.SeverityHigh},
		{"SHA1withRSA", "code signing", core.SeverityMedium},
		{"SHA-1", "document signature", core.SeverityMedium},
		{"PBEWithMD5AndDES", "password based encryption", core.SeverityHigh},
	} {
		cp := makeCapturingPipeline()
		m := startedModuleWithPipeline(t, cp)
		for range 3 {
			_ = m.HandleEvent(usage(tt.algorithm, tt.purpose, "billing", 0))
		}
		got := cp.ofType("old_algorithm")
		if len(got) != 1 || got[0].Severity != tt.severity {
			t.Errorf("%s for %s: %d alerts %v", tt.algorithm, tt.purpose, len(got), cp.alertTitles())
		}
		_ = m.Stop()
	}
}

func TestOldAlgorithmQuietUses(t *testing.T) {
	for _, tt := range [][2]string{
		{"MD5", "file checksum"}, {"SHA-1", "git object id"}, {"MD5", "cache key"}, {"SHA1", "deduplication"}, {"MD5", "etag"},
		{"HMAC-SHA1", "request signing"}, {"HmacSHA1", "one-time password"}, {"HMAC-MD5", "encryption integrity"}, {"PBKDF2WithHmacSHA1", "password hashing"},
		{"TLS_RSA_WITH_AES_128_CBC_SHA", "encryption"}, {"AES-256-GCM", "encryption"}, {"bcrypt", "password hashing"}, {"argon2id", "password"},
		{"SHA-256", "code signing"}, {"MD5", "checksum of the signed download"}, {"MD5", ""},
	} {
		cp := makeCapturingPipeline()
		m := startedModuleWithPipeline(t, cp)
		_ = m.HandleEvent(usage(tt[0], tt[1], "billing", 0))
		if got := cp.ofType("old_algorithm"); len(got) != 0 {
			t.Errorf("%s for %q alerted: %s", tt[0], tt[1], got[0].Description)
		}
		_ = m.Stop()
	}
}

func TestNamesOfToolsAreRead(t *testing.T) {
	for name, want := range map[string]string{
		"id-ml-dsa-65": "safe", "MLKEM768": "safe", "mlkem768x25519-sha256@openssh.com": "safe", "AES-256-GCM": "safe",
		"ecPublicKey": "vulnerable", "prime256v1": "vulnerable", "curve25519-sha256@libssh.org": "vulnerable", "sha256WithRSAEncryption": "vulnerable",
		"diffie-hellman-group14-sha256": "vulnerable", "sntrup761x25519-sha512": "neither", "Kyber768": "neither", "3DES": "neither",
	} {
		v := classifyQuantumVulnerability(name, 0, "")
		got := "neither"
		if v.Vulnerable {
			got = "vulnerable"
		} else if v.KnownPQ || v.Resistant {
			got = "safe"
		}
		if got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	for _, name := range []string{"mlkem768x25519-sha256", "MLKEM768", "SecP384r1MLKEM1024"} {
		if !isPQKeyExchange(name) || isClassicalKeyExchange(name) {
			t.Errorf("%s is a quantum-safe exchange", name)
		}
	}
	for _, name := range []string{"prime256v1", "curve25519", "ffdhe2048", "secp224r1", "ECDHE-RSA"} {
		if !isClassicalKeyExchange(name) || isPQKeyExchange(name) {
			t.Errorf("%s is a classical exchange", name)
		}
	}
}

func TestWeakKeysOfEveryKind(t *testing.T) {
	for _, tt := range []struct {
		name string
		size int
		weak bool
	}{
		{"DSA", 1024, true}, {"DH", 1024, true}, {"id-ecPublicKey", 192, true}, {"secp192r1", 0, true}, {"rsaEncryption", 1024, true},
		{"X25519", 253, false}, {"Ed25519", 255, false}, {"ECDHE-RSA-AES128-GCM-SHA256", 128, false}, {"Embedded", 128, false}, {"prime256v1", 0, false},
	} {
		if got := isWeakKeySize(tt.name, tt.size); got != tt.weak {
			t.Errorf("%s %d: weak=%v", tt.name, tt.size, got)
		}
		cp := makeCapturingPipeline()
		m := startedModuleWithPipeline(t, cp)
		e := core.NewSecurityEvent("fixture", "certificate_event", core.SeverityInfo, "Certificate")
		e.Details["domain"], e.Details["key_algorithm"] = "shop.example", tt.name
		if tt.size > 0 {
			e.Details["key_size"] = tt.size
		}
		_ = m.HandleEvent(e)
		high := false
		for _, a := range cp.ofType("cert_quantum_vulnerable") {
			high = high || a.Severity == core.SeverityHigh
		}
		if high != tt.weak {
			t.Errorf("certificate with %s %d: high=%v", tt.name, tt.size, high)
		}
		_ = m.Stop()
	}
}
