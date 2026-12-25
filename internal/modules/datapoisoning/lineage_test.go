package datapoisoning

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dsse"
)

type lineageFixture struct {
	t                  *testing.T
	key                *ecdsa.PrivateKey
	keyFile, dir, path string
}

func newLineageFixture(t *testing.T) *lineageFixture {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	f := &lineageFixture{t, key, filepath.Join(root, "publisher.pem"), filepath.Join(root, "manifests"), filepath.Join(root, "state", "lineage.json")}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err := os.WriteFile(f.keyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return f
}

func contentHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func manifest(version int64, parent, content string) LineageManifest {
	return LineageManifest{
		DatasetID: "reviews", Version: version, ParentSHA256: parent, Source: "publisher",
		CreatedAt: time.Date(2026, 1, int(version), 0, 0, 0, 0, time.UTC),
		Files:     []LineageFile{{Path: "train.csv", SHA256: contentHash(content)}},
	}
}

// publish signs m with key, stores it, and returns the hash its child must name.
func (f *lineageFixture) publish(file string, key *ecdsa.PrivateKey, m LineageManifest) string {
	f.t.Helper()
	payload, _ := json.Marshal(m)
	sum := sha256.Sum256(dsse.PAE(LineagePayloadType, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		f.t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]any{
		"payloadType": LineagePayloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []any{map[string]string{"sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err := os.WriteFile(filepath.Join(f.dir, file), data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return contentHash(string(payload))
}

func (f *lineageFixture) config(extra map[string]any) *core.Config {
	block := map[string]any{"public_keys": []any{f.keyFile}, "manifest_dir": f.dir, "state_file": f.path}
	for k, v := range extra {
		block[k] = v
	}
	cfg := core.DefaultConfig()
	cfg.Modules[ModuleName] = core.ModuleConfig{Enabled: true, Settings: map[string]any{"dataset_lineage": block}}
	return cfg
}

func (f *lineageFixture) start(extra map[string]any) (*Guard, *capturingPipeline) {
	f.t.Helper()
	cp := makeCapturingPipeline()
	g := New()
	if err := g.Start(context.Background(), nil, cp.pipeline, f.config(extra)); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = g.Stop() })
	return g, cp
}

func (f *lineageFixture) send(g *Guard, dataset, hash string) {
	f.t.Helper()
	ev := core.NewSecurityEvent("fixture", "dataset_update", core.SeverityInfo, "dataset")
	ev.Details["dataset_id"], ev.Details["source"], ev.Details["hash"] = dataset, "internal", hash
	if err := g.HandleEvent(ev); err != nil {
		f.t.Fatal(err)
	}
}

func (cp *capturingPipeline) lineageKinds() string {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	var kinds []string
	for _, a := range cp.alerts {
		if strings.HasPrefix(a.Type, "dataset_lineage_") {
			if !a.ObservationOnly {
				return "eligible for automatic response"
			}
			kinds = append(kinds, strings.TrimPrefix(a.Type, "dataset_lineage_"))
		}
	}
	return strings.Join(kinds, ",")
}

func TestSignedLineageComparesReportedHash(t *testing.T) {
	for _, tc := range []struct {
		name, dataset, hash, want string
		extra                     map[string]any
	}{
		{name: "current", dataset: "reviews", hash: "sha256:" + contentHash("two")},
		{name: "older version", dataset: "reviews", hash: contentHash("one"), want: "rollback"},
		{name: "unknown content", dataset: "reviews", hash: contentHash("poisoned"), want: "mismatch"},
		{name: "no usable hash", dataset: "reviews", hash: "v2", want: "unverifiable"},
		{name: "unsigned dataset", dataset: "other", hash: contentHash("two")},
		{name: "unsigned dataset when required", dataset: "other", hash: contentHash("two"), want: "unverifiable", extra: map[string]any{"require_signed": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLineageFixture(t)
			first := f.publish("1.json", f.key, manifest(1, "", "one"))
			f.publish("2.json", f.key, manifest(2, first, "two"))
			g, cp := f.start(tc.extra)
			f.send(g, tc.dataset, tc.hash)
			if got := cp.lineageKinds(); got != tc.want {
				t.Fatalf("findings %q, want %q", got, tc.want)
			}
			stats := g.LineageStats()
			if (stats.Verified == 1) != (tc.name == "current") || stats.Verified+stats.Mismatch+stats.Rollback+stats.Unverifiable != 1 || stats.TrustedDatasets != 1 {
				t.Fatalf("stats %+v", stats)
			}
		})
	}
}

func TestLineageChainProblems(t *testing.T) {
	stranger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, tc := range []struct {
		name   string
		build  func(f *lineageFixture, first string)
		want   string
		usable bool
	}{
		{"fork", func(f *lineageFixture, first string) {
			f.publish("2.json", f.key, manifest(2, first, "two"))
			f.publish("2b.json", f.key, manifest(3, first, "three"))
		}, "fork", false},
		{"second root", func(f *lineageFixture, _ string) { f.publish("2.json", f.key, manifest(2, "", "two")) }, "fork", false},
		{"missing parent", func(f *lineageFixture, _ string) {
			f.publish("3.json", f.key, manifest(3, contentHash("absent"), "three"))
		}, "broken", false},
		{"version goes backward", func(f *lineageFixture, first string) {
			second := f.publish("2.json", f.key, manifest(5, first, "two"))
			m := manifest(4, second, "three")
			m.CreatedAt = m.CreatedAt.AddDate(1, 0, 0)
			f.publish("3.json", f.key, m)
		}, "broken", false},
		{"time goes backward", func(f *lineageFixture, first string) {
			m := manifest(2, first, "two")
			m.CreatedAt = m.CreatedAt.AddDate(-1, 0, 0)
			f.publish("2.json", f.key, m)
		}, "broken", false},
		{"stranger cannot extend or discredit", func(f *lineageFixture, first string) {
			f.publish("2.json", stranger, manifest(2, first, "poisoned"))
		}, "signature_invalid", true},
		{"garbage file", func(f *lineageFixture, _ string) {
			_ = os.WriteFile(filepath.Join(f.dir, "x.json"), []byte("{"), 0o600)
		}, "unverifiable", true},
		{"signed but invalid", func(f *lineageFixture, first string) {
			m := manifest(2, first, "two")
			m.Files = append(m.Files, m.Files[0])
			f.publish("2.json", f.key, m)
		}, "unverifiable", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLineageFixture(t)
			tc.build(f, f.publish("1.json", f.key, manifest(1, "", "one")))
			g, cp := f.start(nil)
			if got := cp.lineageKinds(); got != tc.want {
				t.Fatalf("findings %q, want %q", got, tc.want)
			}
			if err := g.lineage.Load().update(); err != nil || cp.lineageKinds() != tc.want {
				t.Fatal("a lasting problem must be reported once")
			}
			f.send(g, "reviews", contentHash("one"))
			if (g.LineageStats().Verified == 1) != tc.usable {
				t.Fatalf("stats %+v", g.LineageStats())
			}
		})
	}
}

func TestLineageStateDetectsRollbackAcrossRestart(t *testing.T) {
	for _, tc := range []struct {
		name   string
		attack func(f *lineageFixture, first string)
		want   string
	}{
		{"unchanged", func(*lineageFixture, string) {}, ""},
		{"newer version", func(f *lineageFixture, _ string) {}, ""},
		{"newest removed", func(f *lineageFixture, _ string) { os.Remove(filepath.Join(f.dir, "2.json")) }, "rollback"},
		{"all removed", func(f *lineageFixture, _ string) {
			os.Remove(filepath.Join(f.dir, "1.json"))
			os.Remove(filepath.Join(f.dir, "2.json"))
		}, "rollback"},
		{"accepted version replaced", func(f *lineageFixture, first string) {
			f.publish("2.json", f.key, manifest(2, first, "other two"))
		}, "fork"},
		{"accepted version skipped", func(f *lineageFixture, first string) {
			f.publish("2.json", f.key, manifest(9, first, "nine"))
		}, "fork"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLineageFixture(t)
			first := f.publish("1.json", f.key, manifest(1, "", "one"))
			second := f.publish("2.json", f.key, manifest(2, first, "two"))
			g, cp := f.start(nil)
			if cp.lineageKinds() != "" {
				t.Fatal("good chain was reported")
			}
			_ = g.Stop()
			before, err := os.ReadFile(f.path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "newer version" {
				f.publish("3.json", f.key, manifest(3, second, "three"))
			}
			tc.attack(f, first)
			_, cp = f.start(nil)
			if got := cp.lineageKinds(); got != tc.want {
				t.Fatalf("findings %q, want %q", got, tc.want)
			}
			after, _ := os.ReadFile(f.path)
			if (string(before) != string(after)) != (tc.name == "newer version") {
				t.Fatalf("state changed from %s to %s", before, after)
			}
		})
	}
}

func TestLineagePicksUpNewVersionBeforeComparing(t *testing.T) {
	f := newLineageFixture(t)
	first := f.publish("1.json", f.key, manifest(1, "", "one"))
	g, cp := f.start(nil)
	f.publish("2.json", f.key, manifest(2, first, "two"))
	l := g.lineage.Load()
	l.mu.Lock()
	l.nextRefresh = time.Time{}
	l.mu.Unlock()
	f.send(g, "reviews", contentHash("two"))
	if cp.lineageKinds() != "" || g.LineageStats().Verified != 1 {
		t.Fatalf("findings %q, stats %+v", cp.lineageKinds(), g.LineageStats())
	}
}

func TestLineageDatasetHash(t *testing.T) {
	a, b := contentHash("a"), contentHash("b")
	m := LineageManifest{DatasetID: "d", Version: 1, CreatedAt: time.Now(), Source: "s", Files: []LineageFile{{"z", b}, {"a", "sha256:" + a}}}
	check := func(want string) {
		t.Helper()
		payload, _ := json.Marshal(m)
		v, err := parseLineageManifest(payload)
		if err != nil || v.dataset != want {
			t.Fatalf("dataset hash %q (%v), want %q", v.dataset, err, want)
		}
	}
	check(contentHash(fmt.Sprintf("%s  a\n%s  z\n", a, b))) // same as `sha256sum a z | sha256sum`
	m.DatasetSHA256 = strings.ToUpper(b)
	check(b)
}

func TestLineageConfigAndDefaultOff(t *testing.T) {
	cp := makeCapturingPipeline()
	g := startedModuleWithPipeline(t, cp)
	defer g.Stop()
	f := newLineageFixture(t)
	f.send(g, "reviews", contentHash("one"))
	if cp.lineageKinds() != "" || g.LineageStats() != (LineageStats{}) {
		t.Fatal("lineage ran without being configured")
	}
	write := func(name, content string) string {
		path := filepath.Join(filepath.Dir(f.dir), name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for name, extra := range map[string]map[string]any{
		"no keys":         {"public_keys": []any{}},
		"missing key":     {"public_keys": []any{f.keyFile + ".absent"}},
		"empty folder":    {"manifest_dir": ""},
		"unknown setting": {"manifests": f.dir},
		"bad interval":    {"check_seconds": 0},
		"broken state":    {"state_file": write("bad.json", "{")},
		"empty state":     {"state_file": write("null.json", "null")},
		"invalid state":   {"state_file": write("entry.json", `{"reviews":{"version":0,"sha256":""}}`)},
	} {
		if err := New().Start(context.Background(), nil, nil, f.config(extra)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
