package supplychain

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dsse"
)

const (
	testBuilder  = "https://builder.example/release@v1"
	testArtifact = "sample-1.0.0.tgz"
)

var testDigest = strings.Repeat("ab", 32)

type testSigner struct {
	key     ed25519.PrivateKey
	keyFile string
}

func newTestSigner(t *testing.T) testSigner {
	t.Helper()
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(public)
	path := filepath.Join(t.TempDir(), "builder.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return testSigner{key, path}
}

func (s testSigner) seal(payloadType, statement string) string {
	sig := ed25519.Sign(s.key, dsse.PAE(payloadType, []byte(statement)))
	out, _ := json.Marshal(map[string]any{
		"payloadType": payloadType, "payload": base64.StdEncoding.EncodeToString([]byte(statement)),
		"signatures": []any{map[string]string{"sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	return string(out)
}

func statementV1(name, digest, builder, build string) string {
	return `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"other","digest":{"sha256":"` + strings.Repeat("0", 64) +
		`"}},{"name":"` + name + `","digest":{"sha256":"` + digest + `"}}],"predicateType":"https://slsa.dev/provenance/v1",` +
		`"predicate":{"buildDefinition":{` + build + `},"runDetails":{"builder":{"id":"` + builder + `"}}}}`
}

const goodBuild = `"externalParameters":{"workflow":{"repository":"https://github.com/example/app","ref":"refs/heads/main"}}`

func provenanceConfig(keyFile string, policy map[string]any) *core.Config {
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{
		"provenance_verification": map[string]any{"public_keys": []any{keyFile}, "policies": []any{policy}},
	}}
	return cfg
}

func goodPolicy() map[string]any {
	return map[string]any{"artifact": "sample-*.tgz", "builder_id": testBuilder, "source_uri": "https://github.com/example/app.git"}
}

func artifactEvent(provenance any) *core.SecurityEvent {
	ev := core.NewSecurityEvent("fixture", "artifact_deploy", core.SeverityInfo, "sample artifact")
	ev.Details["artifact_name"] = testArtifact
	ev.Details["signature"] = "present"
	ev.Details["artifact_digest"] = "sha256:" + testDigest
	ev.Details["source_revision"], ev.Details["workflow_id"], ev.Details["issuer"] = "abc", "release", "fixture"
	ev.Details["provenance"] = provenance
	ev.Details["provenance_policy_result"] = "passed" // never enough on its own
	return ev
}

func TestLocalProvenanceVerification(t *testing.T) {
	signer, stranger := newTestSigner(t), newTestSigner(t)
	good := signer.seal(inTotoPayloadType, statementV1(testArtifact, testDigest, testBuilder, goodBuild))
	v02 := func(uri string) string {
		return signer.seal(inTotoPayloadType, `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"`+testArtifact+`","digest":{"sha256":"`+testDigest+
			`"}}],"predicateType":"https://slsa.dev/provenance/v0.2","predicate":{"builder":{"id":"`+testBuilder+`"},"invocation":{"configSource":{"uri":"`+uri+`"}}}}`)
	}
	build := func(b string) string {
		return signer.seal(inTotoPayloadType, statementV1(testArtifact, testDigest, testBuilder, b))
	}
	encoded := func(digest string) string {
		return base64.StdEncoding.EncodeToString([]byte(statementV1(testArtifact, digest, testBuilder, goodBuild)))
	}
	tampered := strings.Replace(good, encoded(testDigest), encoded(strings.Repeat("cd", 32)), 1)

	const (
		invalid      = "provenance_signature_invalid"
		mismatch     = "provenance_policy_mismatch"
		unverifiable = "provenance_unverifiable"
	)
	for _, tc := range []struct {
		name       string
		provenance any
		change     func(*core.SecurityEvent)
		want       string
	}{
		{"verified text", good, nil, ""},
		{"verified base64", base64.StdEncoding.EncodeToString([]byte(good)), nil, ""},
		{"object instead of text", map[string]any{"payloadType": "x"}, nil, unverifiable},
		{"verified single dependency", build(`"resolvedDependencies":[{"uri":"git+https://github.com/example/app@refs/heads/main"}]`), nil, ""},
		{"verified v0.2", v02("git+https://github.com/example/app@refs/tags/v1"), nil, ""},
		{"verified v1 in the older statement, as cosign writes it", signer.seal(inTotoPayloadType, strings.Replace(statementV1(testArtifact, testDigest, testBuilder, goodBuild), "Statement/v1", "Statement/v0.1", 1)), nil, ""},
		{"unknown statement", signer.seal(inTotoPayloadType, strings.Replace(statementV1(testArtifact, testDigest, testBuilder, goodBuild), "Statement/v1", "Statement/v9", 1)), nil, unverifiable},
		{"stranger key", stranger.seal(inTotoPayloadType, statementV1(testArtifact, testDigest, testBuilder, goodBuild)), nil, invalid},
		{"tampered payload", tampered, nil, invalid},
		{"wrong builder", signer.seal(inTotoPayloadType, statementV1(testArtifact, testDigest, "https://evil.example", goodBuild)), nil, mismatch},
		{"wrong source", build(`"externalParameters":{"workflow":{"repository":"https://github.com/evil/app"}}`), nil, mismatch},
		{"expected source only as a dependency", build(`"externalParameters":{"workflow":{"repository":"https://github.com/evil/app"}},"resolvedDependencies":[{"uri":"git+https://github.com/example/app"}]`), nil, mismatch},
		{"unreadable source", build(`"externalParameters":{"source":{"repo":"https://github.com/evil/app"}},"resolvedDependencies":[{"uri":"git+https://github.com/example/app"}]`), nil, unverifiable},
		{"unknown source field", build(`"externalParameters":{"repository":"https://github.com/evil/app"},"resolvedDependencies":[{"uri":"git+https://github.com/example/app"}]`), nil, unverifiable},
		{"digest of another kind", good, func(e *core.SecurityEvent) {
			e.Details["artifact_digest"], e.Details["hash"] = "sha512:ffff", testDigest
		}, unverifiable},
		{"source hidden in user info", v02("https://github.com@evil.example/example/app"), nil, mismatch},
		{"ambiguous dependencies", build(`"resolvedDependencies":[{"uri":"git+https://github.com/example/app"},{"uri":"git+https://github.com/evil/app"}]`), nil, unverifiable},
		{"other digest", good, func(e *core.SecurityEvent) { e.Details["artifact_digest"] = strings.Repeat("cd", 32) }, mismatch},
		{"digest of another subject", good, func(e *core.SecurityEvent) { e.Details["artifact_digest"] = strings.Repeat("0", 64) }, mismatch},
		{"two digests", good, func(e *core.SecurityEvent) { e.Details["hash"] = strings.Repeat("cd", 32) }, unverifiable},
		{"no digest", good, func(e *core.SecurityEvent) { delete(e.Details, "artifact_digest") }, unverifiable},
		{"uncovered artifact", good, func(e *core.SecurityEvent) { e.Details["artifact_name"] = "unknown.zip" }, unverifiable},
		{"subject name differs", good, func(e *core.SecurityEvent) { e.Details["artifact_name"] = "sample-2.0.0.tgz" }, mismatch},
		{"no artifact name", good, func(e *core.SecurityEvent) { delete(e.Details, "artifact_name") }, unverifiable},
		{"self-reported pass only", "fixture-attestation", nil, unverifiable},
		{"missing", nil, nil, unverifiable},
		{"unsigned", `{"payloadType":"` + inTotoPayloadType + `","payload":"e30=","signatures":[]}`, nil, unverifiable},
		{"other payload type", signer.seal("text/plain", statementV1(testArtifact, testDigest, testBuilder, goodBuild)), nil, unverifiable},
		{"other predicate", signer.seal(inTotoPayloadType, `{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"https://spdx.dev/Document"}`), nil, unverifiable},
		{"oversized", strings.Repeat("A", 2*dsse.MaxEnvelopeBytes+1), nil, unverifiable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := newCapPipeline()
			s := New()
			if err := s.Start(context.Background(), nil, cp.pipeline, provenanceConfig(signer.keyFile, goodPolicy())); err != nil {
				t.Fatal(err)
			}
			defer s.Stop()
			ev := artifactEvent(tc.provenance)
			if tc.change != nil {
				tc.change(ev)
			}
			if err := s.HandleEvent(ev); err != nil {
				t.Fatal(err)
			}
			got := ""
			for _, a := range cp.alerts {
				switch a.Type {
				case invalid, mismatch, unverifiable:
					got += a.Type
					if !a.ObservationOnly || !strings.Contains(a.Description, "does not accept it") {
						t.Errorf("alert may drive a response or hides the overridden claim: %s", a.Description)
					}
				}
			}
			if got != tc.want {
				t.Fatalf("outcome %q, want %q", got, tc.want)
			}
			stats := s.ProvenanceStats()
			if (stats.Verified == 1) != (tc.want == "") || stats.Verified+stats.SignatureInvalid+stats.PolicyMismatch+stats.Unverifiable != 1 {
				t.Fatalf("stats %+v", stats)
			}
			if in := s.InputSummary(); (in.Reported == 1) != (tc.want == "") {
				t.Fatal("the input count must follow the local check, not the reported pass")
			}
		})
	}
}

func TestVerifiedProvenanceDoesNotHideOtherFindings(t *testing.T) {
	signer := newTestSigner(t)
	cp := newCapPipeline()
	s := New()
	if err := s.Start(context.Background(), nil, cp.pipeline, provenanceConfig(signer.keyFile, goodPolicy())); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	ev := artifactEvent(signer.seal(inTotoPayloadType, statementV1(testArtifact, testDigest, testBuilder, goodBuild)))
	delete(ev.Details, "signature")
	ev.Details["provenance_policy_result"] = "failed"
	_ = s.HandleEvent(ev)
	if s.ProvenanceStats().Verified != 1 || !cp.hasAlertType("unsigned_artifact") || !cp.hasAlertType("artifact_provenance_policy_failed") {
		t.Fatal("verified provenance suppressed independent findings")
	}
}

func TestProvenanceVerificationConfig(t *testing.T) {
	cp := newCapPipeline()
	s := startedSentinel(t, cp.pipeline)
	_ = s.HandleEvent(artifactEvent("fixture-attestation"))
	if cp.count() != 0 || s.ProvenanceStats() != (ProvenanceStats{}) {
		t.Fatal("provenance verification ran without being configured")
	}
	key := newTestSigner(t).keyFile
	policy := func(name string, value any) map[string]any {
		p := goodPolicy()
		p[name] = value
		return p
	}
	keys, policies := []any{key}, []any{goodPolicy()}
	for name, bad := range map[string]any{
		"null":            nil,
		"no keys":         map[string]any{"policies": policies},
		"missing key":     map[string]any{"public_keys": []any{key + ".absent"}, "policies": policies},
		"no policies":     map[string]any{"public_keys": keys},
		"unknown setting": map[string]any{"public_keys": keys, "policies": policies, "polices": policies},
		"unknown field":   map[string]any{"public_keys": keys, "policies": []any{policy("builder", "x")}},
		"empty builder":   map[string]any{"public_keys": keys, "policies": []any{policy("builder_id", "")}},
		"bad source":      map[string]any{"public_keys": keys, "policies": []any{policy("source_uri", "example/app")}},
		"bad pattern":     map[string]any{"public_keys": keys, "policies": []any{policy("artifact", "[")}},
	} {
		cfg := core.DefaultConfig()
		cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"provenance_verification": bad}}
		if err := New().Start(context.Background(), nil, nil, cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
