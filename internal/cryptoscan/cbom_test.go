package cryptoscan

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// The names that the schema of CycloneDX 1.6 allows. The test on GitHub checks
// a real export against the schema itself.
var schemaWords = map[string][]string{
	"primitive": {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown"},
	"assetType": {"algorithm", "certificate", "protocol", "related-crypto-material"},
}

func TestBill(t *testing.T) {
	root := authority(t)
	cert, err := x509.ParseCertificate(issue(t, "shop.test", ecKey(t), root, nil).der)
	if err != nil {
		t.Fatal(err)
	}
	c := describe(cert, "/etc/ssl/shop.pem")
	reports := []Report{
		ScanSSH(context.Background(), sshServer(t, "SSH-2.0-OpenSSH_10.2\r\n", kexInit(newKex, newKeys, newCiphers, newCiphers, newMACs, newMACs, "none", "none", "", ""))),
		{Kind: "tls", Target: "shop.test:443", Protocols: []Protocol{{"tls", "1.3", []string{"TLS_AES_128_GCM_SHA256"}}, {"tls", "1.2", []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}}},
			Algorithms: []NamedAlgorithm{{"X25519MLKEM768", "key exchange", "shop.test:443"}}, Certificates: []Certificate{c}, Gaps: []string{"SSLv3"}},
		{Kind: "files", Target: "this computer", Certificates: []Certificate{c}, Keys: []Key{
			{Kind: "private", Format: "PEM", Algorithm: "RSA", Bits: 1024, Locked: "no", Rights: "0600", Where: "/a.key"},
			{Kind: "private", Format: "PEM", Algorithm: "RSA", Bits: 1024, Locked: "no", Rights: "0600", Where: "/a.key"},
			{Kind: "private", Format: "PEM", Algorithm: "unknown", Locked: "yes", Where: "/b.key"},
			{Kind: "parameters", Format: "PEM", Algorithm: "DH", Bits: 1024, Where: "/dh.pem"}}},
	}
	data, err := Bill(reports, "0.7.2", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Type, Name string
			Ref        string         `json:"bom-ref"`
			Crypto     map[string]any `json:"cryptoProperties"`
		}
		Metadata struct{ Properties []bomProperty }
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	refs, counts := map[string]bool{}, map[string]int{}
	levels := map[string]any{}
	for _, c := range doc.Components {
		if a, ok := c.Crypto["algorithmProperties"].(map[string]any); ok {
			levels[c.Name] = a["nistQuantumSecurityLevel"]
		}
		if c.Type != "cryptographic-asset" || c.Name == "" || refs[c.Ref] {
			t.Errorf("bad or repeated component %+v", c)
		}
		refs[c.Ref] = true
		counts[fmt.Sprint(c.Crypto["assetType"])]++
	}
	if counts["certificate"] != 1 || counts["protocol"] != 3 || counts["related-crypto-material"] != 5 {
		t.Errorf("counts %v", counts)
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			for k, x := range v {
				if words := schemaWords[k]; words != nil && !slices.Contains(words, fmt.Sprint(x)) {
					t.Errorf("%s: %v is not in the schema", k, x)
				}
				if s, ok := x.(string); ok && strings.HasSuffix(k, "Ref") && !refs[s] {
					t.Errorf("%s points to nothing: %s", k, s)
				}
				if k == "value" && v["name"] == nil {
					t.Error("a value of a key was written")
				}
				walk(x)
			}
		}
	}
	var all any
	_ = json.Unmarshal(data, &all)
	walk(all)
	for name, primitive := range map[string]string{
		"mlkem768x25519-sha256": "combiner", "curve25519-sha256": "key-agree", "aes256-ctr": "block-cipher", "aes128-gcm@openssh.com": "ae", "chacha20-poly1305@openssh.com": "ae",
		"hmac-sha1": "mac", "umac-64-etm@openssh.com": "mac", "ssh-ed25519": "signature", "RSA-1024": "pke", "TLS_AES_128_GCM_SHA256": "other",
	} {
		i := slices.IndexFunc(doc.Components, func(c struct {
			Type, Name string
			Ref        string         `json:"bom-ref"`
			Crypto     map[string]any `json:"cryptoProperties"`
		}) bool {
			return c.Name == name
		})
		if i < 0 {
			t.Errorf("%s is missing", name)
		} else if p := doc.Components[i].Crypto["algorithmProperties"].(map[string]any)["primitive"]; p != primitive {
			t.Errorf("%s: primitive %v", name, p)
		}
	}
	for name, want := range map[string]any{"aes256-ctr": 5.0, "RSA-1024": 0.0, "mlkem768x25519-sha256": 3.0, "TLS_AES_128_GCM_SHA256": nil, "sntrup761x25519-sha512": nil} {
		if levels[name] != want {
			t.Errorf("%s: level %v", name, levels[name])
		}
	}
	if !strings.Contains(fmt.Sprint(doc.Metadata.Properties), "SSLv3") {
		t.Error("what was not looked at is missing")
	}
}

func TestPlan(t *testing.T) {
	day := func(year int) time.Time { return time.Date(year, 6, 1, 0, 0, 0, 0, time.UTC) }
	steps := Plan([]Report{
		{Kind: "tls", Target: "a:443", Findings: []Finding{
			{ID: "tls-old-versions", Title: "No TLS 1.0", Status: Fail, Detail: "the server accepts TLS 1.0"},
			{ID: "tls-hybrid-exchange", Title: "Hybrid", Status: Fail},
			{ID: "cert-chain", Title: "Chain", Status: NotKnown, Detail: "no list"},
			{ID: "tls-untested", Status: NotKnown}, {ID: "x", Status: Pass}},
			Certificates: []Certificate{
				{Subject: "leaf", KeyAlgorithm: "RSA", KeyBits: 2048, NotAfter: day(2027), Where: "a:443"},
				{Subject: "root", KeyAlgorithm: "RSA", KeyBits: 4096, NotAfter: day(2040), Where: "a:443"},
				{Subject: "middle", KeyAlgorithm: "EC P-256", KeyBits: 256, NotAfter: day(2032), Where: "a:443"},
				{Subject: "new", KeyAlgorithm: "ML-DSA-65", NotAfter: day(2040), Where: "a:443"}}},
		{Kind: "ssh", Target: "b:22", Findings: []Finding{{ID: "ssh-hybrid-exchange", Title: "Hybrid", Status: Fail}}},
		{Kind: "files", Target: "this computer", Keys: []Key{{Kind: "private", Algorithm: "RSA", Bits: 2048, Where: "/k\x1b[31m"}, {Kind: "public", Algorithm: "RSA", Where: "/p"}}},
	})
	text := fmt.Sprintf("%+v", steps)
	if len(steps) != 5 || len(steps[0].Work) != 1 || len(steps[1].Work) != 1 || len(steps[1].Work[0].Places) != 2 || len(steps[2].Work) != 2 || len(steps[3].Work) != 2 || len(steps[4].Work) != 1 {
		t.Fatalf("%s", text)
	}
	if strings.Contains(text, "\x1b") {
		t.Error("a file name can write to the terminal")
	}
	if strings.Contains(text, "(new)") || strings.Contains(text, "/p") || !strings.Contains(text, "valid after 2035") || !strings.Contains(text, "valid after 2030") {
		t.Error(text)
	}
	if got := Plan(nil); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}
