package modelfile

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/dsse"
)

func put(t *testing.T, folder, name string, data []byte) {
	t.Helper()
	full := filepath.Join(folder, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func modelFolder(t *testing.T) string {
	dir := t.TempDir()
	put(t, dir, "model.safetensors", safetensors(`{"a":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`, 4))
	put(t, dir, "config.json", []byte(`{"model_type":"llama"}`))
	put(t, dir, "README.md", []byte("# A model\n"))
	put(t, dir, ".git/HEAD", []byte("ref"))
	return dir
}

func TestReadFolder(t *testing.T) {
	dir := modelFolder(t)
	f, err := ReadFolder(dir)
	if err != nil || f.Verdict != Clean || len(f.Files) != 2 || f.OtherFiles != 1 {
		t.Fatalf("%+v %v", f, err)
	}
	put(t, dir, "sub/weights.bin", torchZip(t, planted))
	put(t, dir, "sub/net.py", []byte("import os"))
	f, err = ReadFolder(dir)
	if err != nil || f.Verdict != Harmful || len(f.Files) != 3 || f.PythonFiles != 1 || f.Files[2].File != "sub/weights.bin" {
		t.Fatalf("%+v %v", f, err)
	}
	if f, err = ReadFolder(filepath.Join(dir, "README.md")); err != nil || f.Verdict != Partly {
		t.Fatalf("a file that was named is judged: %+v %v", f, err)
	}
	if f, err = ReadFolder(t.TempDir()); err != nil || f.Verdict != Partly {
		t.Fatalf("an empty folder is not clean: %+v %v", f, err)
	}
	if _, err = ReadFolder(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing folder is an error")
	}
}

func TestListOfHashes(t *testing.T) {
	dir := modelFolder(t)
	found, err := Hashes(dir)
	if err != nil || len(found) != 3 {
		t.Fatal(found, err)
	}
	var b bytes.Buffer
	if err := WriteList(&b, found); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(t.TempDir(), "list")
	put(t, filepath.Dir(list), "list", b.Bytes())
	approved, err := ReadList(list)
	if err != nil || !maps.Equal(approved, found) {
		t.Fatal(approved, err)
	}
	put(t, dir, "config.json", []byte(`{"model_type":"other"}`))
	put(t, dir, "new.bin", []byte("x"))
	_ = os.Remove(filepath.Join(dir, "README.md"))
	found, _ = Hashes(dir)
	c := Compare(approved, found)
	if c.Same() || !slices.Equal(c.Changed, []string{"config.json"}) || !slices.Equal(c.Extra, []string{"new.bin"}) || !slices.Equal(c.Missing, []string{"README.md"}) {
		t.Fatalf("%+v", c)
	}
	hash := strings.Repeat("ab", 32)
	for _, bad := range []string{"", "nothing here", hash, hash + "  a\n" + hash + "  a\n", hash[:10] + "  a\n"} {
		put(t, filepath.Dir(list), "list", []byte(bad))
		if got, err := ReadList(list); err == nil {
			t.Errorf("%q was read as %v", bad, got)
		}
	}
	put(t, filepath.Dir(list), "list", []byte(hash+" *./a/b\n"))
	if got, err := ReadList(list); err != nil || got["a/b"] != hash {
		t.Error("the binary form of sha256sum:", got, err)
	}
}

// signModel writes what the OpenSSF tool writes for a key on the curve P-256.
func signModel(t *testing.T, key *ecdsa.PrivateKey, files map[string]string, change func(statement map[string]any)) []byte {
	t.Helper()
	all := sha256.New()
	var resources []map[string]string
	for _, name := range slices.Sorted(maps.Keys(files)) {
		b, _ := hex.DecodeString(files[name])
		all.Write(b)
		resources = append(resources, map[string]string{"name": name, "algorithm": "sha256", "digest": files[name]})
	}
	statement := map[string]any{"_type": signedStatement, "predicateType": signedType,
		"subject":   []any{map[string]any{"name": "model", "digest": map[string]string{"sha256": hex.EncodeToString(all.Sum(nil))}}},
		"predicate": map[string]any{"resources": resources, "serialization": map[string]any{"method": "files", "hash_type": "sha256", "allow_symlinks": false, "ignore_paths": []string{"model.sig", "logs"}}}}
	if change != nil {
		change(statement)
	}
	payload, _ := json.Marshal(statement)
	sum := sha256.Sum256(dsse.PAE(signedPayload, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	out, _ := json.Marshal(map[string]any{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{"publicKey": map[string]string{"hint": "x"}, "tlogEntries": []any{}},
		"dsseEnvelope":         map[string]any{"payload": b64(payload), "payloadType": signedPayload, "signatures": []any{map[string]string{"sig": b64(sig), "keyid": ""}}}})
	return out
}

func TestModelSignature(t *testing.T) {
	dir := modelFolder(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stranger, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	put(t, dir, "../signer.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	keys, err := dsse.LoadKeys([]string{filepath.Join(dir, "../signer.pem")})
	if err != nil {
		t.Fatal(err)
	}
	files, _ := Hashes(dir)
	sig := filepath.Join(dir, "model.sig")
	check := func(data []byte) (Comparison, error) {
		put(t, dir, "model.sig", data)
		signed, ignore, err := SignedFiles(sig, keys)
		if err != nil {
			return Comparison{}, err
		}
		found, err := Hashes(dir, sig)
		if err != nil {
			t.Fatal(err)
		}
		Without(found, ignore)
		return Compare(signed, found), nil
	}
	good := signModel(t, key, files, nil)
	put(t, dir, "logs/run.txt", []byte("left out by the signer"))
	if c, err := check(good); err != nil || !c.Same() || c.Checked != 3 {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := check(signModel(t, stranger, files, nil)); !errors.Is(err, ErrSignature) {
		t.Error("the key of a stranger:", err)
	}
	other := base64.StdEncoding.EncodeToString([]byte(`{"_type":"x"}`))
	var bundle map[string]any
	_ = json.Unmarshal(good, &bundle)
	bundle["dsseEnvelope"].(map[string]any)["payload"] = other
	swapped, _ := json.Marshal(bundle)
	if _, err := check(swapped); !errors.Is(err, ErrSignature) {
		t.Error("a changed text:", err)
	}
	_ = json.Unmarshal(good, &bundle)
	bundle["verificationMaterial"] = map[string]any{"certificate": map[string]string{"rawBytes": "eA=="}}
	keyless, _ := json.Marshal(bundle)
	if _, err := check(keyless); !errors.Is(err, ErrNoKeyForIt) {
		t.Error("a signature without a key:", err)
	}
	for name, change := range map[string]func(map[string]any){
		"another kind of statement": func(s map[string]any) { s["predicateType"] = "https://slsa.dev/provenance/v1" },
		"parts of files": func(s map[string]any) {
			s["predicate"].(map[string]any)["serialization"] = map[string]any{"method": "shards", "hash_type": "sha256"}
		},
		"a wrong summary": func(s map[string]any) {
			s["subject"] = []any{map[string]any{"digest": map[string]string{"sha256": strings.Repeat("0", 64)}}}
		},
		"no files": func(s map[string]any) { s["predicate"].(map[string]any)["resources"] = []any{} },
	} {
		if _, err := check(signModel(t, key, files, change)); err == nil {
			t.Error(name, "was accepted")
		}
	}
	if _, err := check([]byte("signed by me")); err == nil {
		t.Error("words are no signature")
	}
	// One byte of the weights.
	weights, _ := os.ReadFile(filepath.Join(dir, "model.safetensors"))
	weights[len(weights)-1] ^= 1
	put(t, dir, "model.safetensors", weights)
	if c, err := check(good); err != nil || !slices.Equal(c.Changed, []string{"model.safetensors"}) {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestFormatList(t *testing.T) {
	if _, err := KnownFormats([]string{"safetensor"}); err == nil {
		t.Error("a typing mistake must be an error")
	}
	allowed, err := KnownFormats([]string{" Safetensors", "pytorch"})
	if err != nil || !Allowed("pytorch (before 1.6)", allowed) || !Allowed("json", allowed) || Allowed("pickle", allowed) || Allowed("unknown", allowed) {
		t.Error(allowed, err)
	}
}
