package quantumcrypto

import (
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/cryptoscan"
)

// The importer must read our own export, with the same meaning.
func TestOwnCBOMIsRead(t *testing.T) {
	data, err := cryptoscan.Bill([]cryptoscan.Report{{Kind: "files", Target: "this computer",
		Algorithms: []cryptoscan.NamedAlgorithm{{Name: "mlkem768x25519-sha256", Use: "key exchange", Where: "a"}, {Name: "aes256-ctr", Use: "cipher", Where: "a"}},
		Protocols:  []cryptoscan.Protocol{{Type: "ssh", Version: "2.0"}},
		Certificates: []cryptoscan.Certificate{{Subject: "CN=old", KeyAlgorithm: "RSA", KeyBits: 2048, Signature: "SHA256-RSA", SHA256: "aa", Where: "b",
			NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour)}}}}, "0.7.2", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := parseCBOM(data)
	if err != nil {
		t.Fatal(err)
	}
	// RSA-2048 and SHA256-RSA on one side, the hybrid and AES on the other.
	if doc.vulnerable != 2 || doc.safe != 2 || doc.unknown != 0 || doc.conflicts != 0 || doc.unsupported != 0 || len(doc.certExpiries) != 1 || doc.assets["protocol"] != 1 {
		t.Errorf("%+v", doc)
	}
}
