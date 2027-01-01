package cryptoscan

import "testing"

// Names as they are printed by `openssl list`, `ssh -Q`, Java keytool, Go and
// cbomkit-theia.
func TestReadNames(t *testing.T) {
	for _, tt := range []struct {
		names []string
		class Class
		bits  int
		old   string
		weak  bool
	}{
		{[]string{"RSA", "rsaEncryption", "RSASSA-PSS", "rsa-sha2-256", "rsa-sha2-512", "SHA256withRSA", "sha256WithRSAEncryption", "SHA256-RSA",
			"RSA-SHA2-512/256", "id-rsassa-pkcs1-v1_5-with-sha3-256", "ssh-rsa", "RSA/ECB/PKCS1Padding", "RSASSA-PKCS1-v1_5"}, Classical, 0, "", false},
		{[]string{"RSA-2048", "RSA2048", "rsa_2048"}, Classical, 2048, "", false},
		{[]string{"RSA-1024", "rsa512"}, Classical, -1, "", true},
		{[]string{"EC", "id-ecPublicKey", "ecPublicKey", "ECDSA", "ecdsa-with-SHA256", "SHA384withECDSA", "ECDSA-SHA256", "ECDHE", "ecdh", "EdDSA",
			"ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ssh-ed25519-cert-v01@openssh.com", "ED25519", "ED448", "Ed25519ph", "X25519", "x448", "curve25519",
			"curve25519-sha256", "curve25519-sha256@libssh.org", "ECIES", "dsa_with_SHA256", "ElGamal", "ECDHE-RSA-AES128-GCM-SHA256",
			"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES256-SHA", "diffie-hellman-group-exchange-sha256", "DHE", "DiffieHellman"}, Classical, 0, "", false},
		{[]string{"prime256v1", "secp256r1", "P-256", "nist/P-256", "nistp256", "ecdsa-sha2-nistp256", "ecdh-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com",
			"webauthn-sk-ecdsa-sha2-nistp256@openssh.com", "brainpoolP256r1tls13", "secp256k1", "SM2", "group19"}, Classical, 256, "", false},
		{[]string{"secp192r1", "prime192v1", "secp160k1", "sect163r2"}, Classical, -1, "", true},
		{[]string{"diffie-hellman-group14-sha256", "ffdhe2048", "modp2048", "group14", "DH-2048"}, Classical, 2048, "", false},
		{[]string{"diffie-hellman-group16-sha512"}, Classical, 4096, "", false},
		{[]string{"DH-1024", "DHE-1024", "ffdhe1024", "group 2"}, Classical, 1024, "", true},
		{[]string{"diffie-hellman-group1-sha1"}, Classical, 1024, "SHA-1", true},
		{[]string{"diffie-hellman-group14-sha1"}, Classical, 2048, "SHA-1", false},
		{[]string{"sha1WithRSAEncryption", "SHA1withRSA", "RSA-SHA1", "ecdsa-with-SHA1", "SHA1-RSA", "ECDSA-SHA1", "diffie-hellman-group-exchange-sha1", "dsaWithSHA1"}, Classical, 0, "SHA-1", false},
		{[]string{"md5WithRSAEncryption", "MD5withRSA", "MD5-RSA", "RSA-MD5"}, Classical, 0, "MD5", false},
		{[]string{"ML-KEM", "id-ml-dsa-65", "id-alg-ml-kem-768", "ML-DSA-65", "MLDSA65", "mldsa65", "MLKEM768", "mlkem1024", "ml_kem_512", "SLH-DSA", "SLH-DSA-SHA2-128s",
			"id-slh-dsa-shake-256f", "id-alg-hss-lms-hashsig", "id-hash-ml-dsa-65-with-sha512", "XMSS", "LMS"}, PostQuantum, -1, "", false},
		{[]string{"X25519MLKEM768", "x25519mlkem768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X448MLKEM1024", "mlkem768x25519-sha256", "mlkem768nistp256-sha256",
			"mlkem1024nistp384-sha384", "id-MLDSA65-ECDSA-P256-SHA512", "ML-DSA-65-RSA3072-PSS-SHA512"}, Hybrid, -1, "", false},
		{[]string{"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}, OtherPQ, 0, "", false},
		{[]string{"Kyber", "X25519Kyber768", "X25519Kyber768Draft00", "Dilithium3", "SPHINCS+", "Falcon-512", "FN-DSA", "BIKE", "HQC", "frodo640aes"}, Draft, 0, "", false},
		{[]string{"AES-128", "aes128-ctr", "AES-128-GCM", "aes-128-cbc", "AES128"}, Symmetric, 128, "", false},
		{[]string{"AES-256-GCM", "aes256-gcm@openssh.com", "AES_256_GCM", "AES256", "id-aes256-wrap"}, Symmetric, 256, "", false},
		{[]string{"chacha20-poly1305@openssh.com", "ChaCha20", "ChaCha20-Poly1305"}, Symmetric, 0, "", false},
		{[]string{"SHA-256", "SHA384", "sha3-256", "sha512-224"}, Hash, 0, "", false},
		{[]string{"SHA-1", "SHA1", "sha"}, Hash, 0, "SHA-1", false},
		{[]string{"DES", "des-cbc", "DES/CBC/PKCS5Padding", "PBEWithMD5AndDES"}, Unknown, 0, "DES", false},
		{[]string{"3DES", "des-ede3-cbc", "DESede/CBC/PKCS5Padding", "3des-cbc", "TripleDES", "PBEWithSHA1AndDESede"}, Unknown, 0, "3DES", false},
		{[]string{"RC4", "arcfour256", "RC4-MD5"}, Unknown, 0, "RC4", false},
		{[]string{"MD5", "md5", "MD-5"}, Hash, 0, "MD5", false},
		// HMAC and key derivation do not need what MD5 and SHA-1 lost.
		{[]string{"HMAC-SHA1", "HmacSHA1", "hmac-sha1-etm@openssh.com", "HMAC-MD5", "PBKDF2WithHmacSHA1", "RSA-OAEP-MGF1-SHA1x"}, "", 0, "", false},
		{[]string{"TLS_AES_256_GCM_SHA384", "custom-magic", "", "SLDH-CUSTOM", "my-ml-kem-clone", "AES", "AES-banana-128", "quantumsafe"}, Unknown, 0, "", false},
	} {
		for _, name := range tt.names {
			a := Read(name)
			if tt.class != "" && a.Class != tt.class || tt.bits >= 0 && a.Bits != tt.bits || a.Old != tt.old || a.WeakSize(0) != tt.weak {
				t.Errorf("%q: %+v weak=%v, want %s %d old=%q weak=%v", name, a, a.WeakSize(0), tt.class, tt.bits, tt.old, tt.weak)
			}
		}
	}
}

func TestWeakSize(t *testing.T) {
	for _, tt := range []struct {
		name string
		size int
		weak bool
	}{
		{"RSA", 1024, true}, {"RSA", 2048, false}, {"RSA", 0, false}, {"RSA", -1, false},
		{"DSA", 1024, true}, {"DH", 1024, true}, {"DHE", 2048, false}, {"ssh-dss", 1024, true},
		{"ECDSA", 192, true}, {"ECDSA", 256, false}, {"AES", 64, true}, {"AES", 128, false},
		{"X25519", 253, false}, {"Ed25519", 255, false}, // the numbers openssl prints
		{"ECDHE-RSA-AES128-GCM-SHA256", 128, false}, {"TLS_RSA_WITH_AES_256_CBC_SHA", 256, false},
		{"TLS_RSA_WITH_AES_256_CBC_SHA", 1024, true},
		{"Needed", 128, false}, {"Secret sharing", 128, false}, // letters inside another word
	} {
		if got := Read(tt.name).WeakSize(tt.size); got != tt.weak {
			t.Errorf("%s with %d bits: weak=%v", tt.name, tt.size, got)
		}
	}
}
