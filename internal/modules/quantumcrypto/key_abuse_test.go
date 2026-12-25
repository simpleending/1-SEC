package quantumcrypto

import (
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

func TestKeyExportPayoutsAndSwappedCertificates(t *testing.T) {
	type d = map[string]any
	type step struct {
		kind, from, to string
		times          int
		details        d
	}
	one := func(kind string, details d) []step { return []step{{kind: kind, from: "10.3.0.4", details: details}} }
	pay := func(times int, purpose string) []step {
		return []step{{kind: "encryption_operation", from: "10.3.0.5", times: times, details: d{"component": "signer-2", "purpose": purpose, "algorithm": "ECDSA"}}}
	}
	cert := func(times int, name string, details d) []step {
		details["domain"] = name
		return []step{{kind: "certificate_event", from: "10.6.1.{i}", to: "10.6.1.200", times: times, details: details}}
	}
	for _, c := range []struct {
		name  string
		steps []step
		want  []string // alerts from medium upwards
	}{
		{"authority key exported", one("key_generation", d{"component": "kms-2", "action": "ExportPrivateKey", "key_label": "Acme Root CA G2"}),
			[]string{"HIGH private_key_exported"}},
		{"authority key wrapped", one("encryption_operation", d{"component": "hsm-9", "purpose": "wrapping the private key of the intermediate certificate authority", "algorithm": "AES-KW"}),
			[]string{"HIGH private_key_exported"}},
		{"other private key", one("crypto_usage", d{"component": "web-3", "purpose": "extract private key from store"}),
			[]string{"MEDIUM private_key_exported"}},
		{"export refused", one("encryption_operation", d{"component": "hsm-9", "purpose": "export private key of Root CA: denied"}),
			[]string{"MEDIUM private_key_exported"}},
		{"public certificate exported", one("crypto_usage", d{"component": "pki", "purpose": "export Root CA public certificate to ca.crt"}), nil},
		{"key made so that it cannot leave", one("key_generation", d{"component": "hsm-9", "purpose": "create non-exportable private key for issuing CA", "algorithm": "AES"}), nil},
		{"data key wrapped", one("encryption_operation", d{"component": "kms", "purpose": "wrap data key for the archive"}), nil},

		{"large sums to new addresses", pay(6, "signing payout of 12 BTC to unknown wallet bc1q{i}zzzz"),
			[]string{"HIGH signing_burst"}},
		{"very many small ones to new addresses", pay(35, "sign transfer of 20 USDT, recipient not seen before, address T9x{i}"),
			[]string{"MEDIUM signing_burst"}},
		{"usual day of an exchange", pay(12, "sign withdrawal 0.4 ETH to new address 0x{i}ab"), nil},
		{"large sums to known addresses", pay(40, "sign withdrawal 900 ETH to cold wallet 0x{i}ab"), nil},
		{"one address again and again", pay(40, "sign payment 900 ETH to new address 0x7ab"), nil},

		{"sign-in name swapped, many users", cert(4, "login.acme.example", d{"issuer": "CN=login.acme.example", "fingerprint": "aa", "known_fingerprint": "bb"}),
			[]string{"MEDIUM certificate_swapped", "HIGH certificate_swapped"}},
		{"one rebuilt device", cert(1, "printer-4.acme.example", d{"issuer": "self-signed", "purpose": "fingerprint changed"}), nil},
		{"own self-signed certificate, as known", cert(9, "login.acme.example", d{"issuer": "self-signed", "purpose": "matches the known certificate, no change"}), nil},
		{"renewed by a real issuer", cert(9, "login.acme.example", d{"issuer": "Trusted CA R3", "purpose": "certificate differs from the known one"}), nil},

		{"log entry nobody asked for", one("cert_issued", d{"domain": "vpn.acme.example", "issuer": "Other CA", "purpose": "found in CT log, unknown requester"}),
			[]string{"HIGH unexpected_certificate"}},
		{"log entry that was ordered", one("cert_issued", d{"domain": "vpn.acme.example", "issuer": "Our CA", "purpose": "found in CT log, requester in inventory"}), nil},

		{"signing for no release", one("crypto_usage", d{"component": "hsm/code-signing", "purpose": "code signing: unknown binary", "algorithm": "RSA", "key_size": 4096}),
			[]string{"HIGH signing_key_misuse"}},
		{"signing from a laptop", one("crypto_usage", d{"component": "slot 1, client DESKTOP-77", "purpose": "codesign installer", "algorithm": "RSA", "key_size": 4096}),
			[]string{"MEDIUM signing_key_misuse"}},
		{"key made copyable", one("crypto_usage", d{"component": "slot 1", "purpose": "signing key 4: set CKA_EXTRACTABLE", "algorithm": "RSA", "key_size": 4096}),
			[]string{"MEDIUM signing_key_misuse"}},
		{"signing by the build", one("crypto_usage", d{"component": "hsm/code-signing, client build-runner-2", "purpose": "sign release 4.1 installer", "algorithm": "RSA", "key_size": 4096}), nil},
		{"many files signed by hand", []step{{kind: "crypto_usage", from: "10.3.0.9", times: 14, details: d{"component": "code-signing token", "purpose": "manual request: sign binary part{i}.dll", "algorithm": "RSA", "key_size": 4096}}},
			[]string{"HIGH signing_key_misuse"}},
		{"many files signed by the build", []step{{kind: "crypto_usage", from: "10.3.0.9", times: 40, details: d{"component": "code-signing token", "purpose": "non-interactive pipeline job: sign binary part{i}.dll", "algorithm": "RSA", "key_size": 4096}}}, nil},
		{"flag removed, then exported", one("crypto_usage", d{"component": "hsm-9", "purpose": "non-exportable flag cleared; export private key of Root CA"}),
			[]string{"HIGH private_key_exported"}},
		{"report signed with a private key", one("crypto_usage", d{"component": "reporting", "purpose": "sign the export with the private key"}), nil},
		{"key made to stay", one("crypto_usage", d{"component": "slot 1", "purpose": "signing key: set CKA_EXTRACTABLE to false", "algorithm": "RSA", "key_size": 4096}), nil},
		{"installer of a desktop program", one("crypto_usage", d{"component": "hsm/code-signing", "purpose": "sign release of the desktop-client installer", "algorithm": "RSA", "key_size": 4096}), nil},
		{"release signing with a classical key", one("encryption_operation", d{"component": "release-signer", "purpose": "sign the package", "algorithm": "RSA-PSS", "key_size": 4096}), nil},
		{"encryption with a classical key", one("encryption_operation", d{"component": "vault", "purpose": "key exchange encryption", "algorithm": "RSA", "key_size": 4096}),
			[]string{"HIGH quantum_vulnerable_crypto"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var got []string
			pipeline := core.NewAlertPipeline(zerolog.Nop(), 100)
			pipeline.AddHandler(func(a *core.Alert) {
				if a.Severity >= core.SeverityMedium {
					got = append(got, a.Severity.String()+" "+a.Type)
				}
			})
			m := New()
			if err := m.Start(t.Context(), nil, pipeline, core.DefaultConfig()); err != nil {
				t.Fatal(err)
			}
			defer m.Stop()
			for _, s := range c.steps {
				for i := range max(s.times, 1) {
					n := string(rune('1' + i%9))
					if i >= 9 {
						n = string(rune('a'+i%26)) + string(rune('1'+i/26))
					}
					e := core.NewSecurityEvent("test", s.kind, core.SeverityInfo, "x")
					e.SourceIP, e.DestIP = strings.Replace(s.from, "{i}", n, 1), s.to
					for key, value := range s.details {
						if text, ok := value.(string); ok {
							value = strings.Replace(text, "{i}", n, 1)
						}
						e.Details[key] = value
					}
					if err := m.HandleEvent(e); err != nil {
						t.Fatal(err)
					}
				}
			}
			slices.Sort(got)
			slices.Sort(c.want)
			if !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
