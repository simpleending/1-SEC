package cryptoscan

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// fits checks a value against a part of the schema of CycloneDX 1.6.
func fits(parts map[string]any, rule map[string]any, v any, at string) (wrong []string) {
	if name, ok := rule["$ref"].(string); ok {
		rule = parts[name].(map[string]any)
	}
	no := func(format string, a ...any) { wrong = append(wrong, at+": "+fmt.Sprintf(format, a...)) }
	switch rule["type"] {
	case "object":
		object, ok := v.(map[string]any)
		if !ok {
			no("no object")
			return wrong
		}
		members := rule["properties"].(map[string]any)
		for name, x := range object {
			if member, known := members[name].(map[string]any); known {
				wrong = append(wrong, fits(parts, member, x, at+"/"+name)...)
			} else {
				no("%s is not in the schema", name)
			}
		}
		needed, _ := rule["required"].([]any)
		for _, name := range needed {
			if object[name.(string)] == nil {
				no("%s is missing", name)
			}
		}
	case "array":
		list, ok := v.([]any)
		if !ok {
			no("no list")
		}
		for i, x := range list {
			wrong = append(wrong, fits(parts, rule["items"].(map[string]any), x, fmt.Sprint(at, "/", i))...)
		}
	case "integer":
		n, ok := v.(float64)
		low, hasLow := rule["minimum"].(float64)
		high, hasHigh := rule["maximum"].(float64)
		if !ok || n != float64(int(n)) || hasLow && n < low || hasHigh && n > high {
			no("%v is out of range", v)
		}
	case "string":
		text, ok := v.(string)
		words, hasWords := rule["enum"].([]any)
		pattern, _ := rule["pattern"].(string)
		if !ok || hasWords && !slices.Contains(words, v) || rule["minLength"] != nil && text == "" || !regexp.MustCompile(pattern).MatchString(text) {
			no("%v is not allowed", v)
		}
		if rule["format"] == "date-time" {
			if _, err := time.Parse(time.RFC3339, text); err != nil {
				no("%v", err)
			}
		}
	}
	return wrong
}

func schemaParts(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile("testdata/cyclonedx-1.6-parts.json")
	if err != nil {
		t.Fatal(err)
	}
	var parts map[string]any
	if err := json.Unmarshal(data, &parts); err != nil {
		t.Fatal(err)
	}
	return parts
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
	parts := schemaParts(t)
	document := parts["document"].(map[string]any)
	for _, wrong := range fits(parts, document, all, "") {
		t.Error(wrong)
	}
	// The check itself can fail: each of these breaks one rule.
	for _, change := range [][2]string{{`"assetType": "algorithm"`, `"assetType": "cipher"`}, {`"primitive"`, `"primitives"`}, {`"location"`, `"place"`}, {`"notValidAfter": "`, `"notValidAfter": "on `},
		{`"nistQuantumSecurityLevel": 0`, `"nistQuantumSecurityLevel": 7`}, {`"version": 1`, `"version": 0`}, {"urn:uuid:", "uuid:"}, {`"type": "tls"`, `"type": "https"`}} {
		var broken any
		if err := json.Unmarshal([]byte(strings.Replace(string(data), change[0], change[1], 1)), &broken); err != nil {
			t.Fatal(err)
		}
		if len(fits(parts, document, broken, "")) == 0 {
			t.Errorf("%s in place of %s was not noticed", change[1], change[0])
		}
	}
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
	if !strings.Contains(PlanSource, "key size makes no difference") || !strings.Contains(PlanSource, "by the end of 2030") {
		t.Error(PlanSource)
	}
	if got := Plan(nil); len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestPlanCNSA(t *testing.T) {
	steps := PlanCNSA([]Report{
		{Kind: "tls", Target: "a:443", Findings: []Finding{{ID: "tls-hybrid-exchange", Title: "Hybrid", Status: Fail, Fix: "use X"}, {ID: "tls-old-versions", Status: Fail, Detail: "the server accepts TLS 1.0"}},
			Protocols:  []Protocol{{Type: "tls", Version: "1.3", Ciphers: []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"}}, {Type: "tls", Version: "1.2"}},
			Algorithms: []NamedAlgorithm{{"X25519MLKEM768", "key exchange", "a:443"}},
			Certificates: []Certificate{{Subject: "one", KeyAlgorithm: "RSA", KeyBits: 2048, Where: "a:443"}, {Subject: "two", KeyAlgorithm: "ML-DSA-65", Where: "a:443"},
				{Subject: "three", KeyAlgorithm: "ML-DSA-87", Where: "a:443"}, {Subject: "four", KeyAlgorithm: "RSA", KeyBits: 1024, Where: "a:443"}}},
		{Kind: "ssh", Target: "b:22", Protocols: []Protocol{{Type: "ssh", Version: "2.0", Ciphers: []string{"aes128-ctr"}}}, Algorithms: []NamedAlgorithm{
			{"mlkem768x25519-sha256", "key exchange", "b:22"}, {"aes128-ctr", "cipher", "b:22"}, {"aes256-gcm@openssh.com", "cipher", "b:22"}, {"ssh-ed25519", "host key", "b:22"}, {"hmac-sha2-256", "mac", "b:22"}}},
		{Kind: "files", Target: "this computer", Algorithms: []NamedAlgorithm{{"MLKEM1024", "key exchange", "/good.conf"}, {"X25519", "key exchange", "/good.conf"}, {"X25519", "key exchange", "/old.conf"}},
			Keys: []Key{{Kind: "private", Algorithm: "ML-DSA-87", Where: "/k1"}, {Kind: "private", Algorithm: "RSA", Bits: 4096, Where: "/k2"}}},
	})
	var got []string
	for _, s := range steps {
		for _, w := range s.Work {
			got = append(got, fmt.Sprint(s.Number, " ", w.What, " ", w.Places))
		}
	}
	want := []string{"1 the server accepts TLS 1.0 [a:443]",
		"2 TLS 1.2 [a:443]", "2 no ML-KEM-1024 [b:22 /old.conf]",
		"3 certificates with RSA with 2048 bits [a:443 (one)]", "3 certificates with ML-DSA-65 [a:443 (two)]", "3 host key ssh-ed25519 [b:22]", "3 private keys: RSA 4096 [/k2]",
		"4 cipher TLS_AES_128_GCM_SHA256 [a:443]", "4 cipher aes128-ctr [b:22]", "5 key exchange of TLS servers: seen X25519MLKEM768 [a:443]"}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if len(PlanCNSA(nil)) != 0 {
		t.Error("nothing was looked at, and there is work")
	}
}
