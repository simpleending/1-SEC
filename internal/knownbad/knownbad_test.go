package knownbad

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func put(t *testing.T, name, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestListsAndFiles(t *testing.T) {
	const a, b, c = "first harmless test file", "second harmless test file", "third harmless test file"
	list := put(t, "list.txt", "\ufeff# comment\r\n"+
		fmt.Sprintf("%X  Test.One\r\n", sha256.Sum256([]byte(a)))+
		fmt.Sprintf("%x:%d:Test.Two\n", md5.Sum([]byte(b)), len(b))+
		fmt.Sprintf("\"%x\"\n", sha1.Sum([]byte(c)))+"not a hash\n\n")
	k, err := Open(Config{Lists: []string{list}, MaxFile: 100})
	if err != nil || k.Entries != 3 || k.Ignored != 1 {
		t.Fatalf("%+v %v", k, err)
	}
	for text, want := range map[string]string{a: "Test.One", b: "Test.Two", c: "Listed file", "something else": ""} {
		r, err := k.File(context.Background(), put(t, "f", text))
		if err != nil || strings.Join(r.Names, "") != want || r.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(text))) || r.Rules {
			t.Errorf("%q: %+v %v", text, r, err)
		}
	}
	if name, found := k.Hash(fmt.Sprintf(" %x ", sha256.Sum256([]byte(a)))); !found || name != "Test.One" {
		t.Error("reported hash not found")
	}
	if _, found := k.Hash("abc"); found {
		t.Error("found a hash that is none")
	}
	for _, path := range []string{put(t, "big", strings.Repeat("x", 101)), put(t, "empty", ""), t.TempDir()} {
		if _, err := k.File(context.Background(), path); !errors.Is(err, ErrSkipped) {
			t.Errorf("%s: %v", path, err)
		}
	}
	if _, err := k.File(context.Background(), list+".none"); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
}

func TestWrongSettings(t *testing.T) {
	good := put(t, "l", strings.Repeat("a", 64))
	for name, cfg := range map[string]Config{
		"nothing": {}, "missing": {Lists: []string{good + "x"}}, "no hash": {Lists: []string{put(t, "l", "hello\n")}},
		"too large": {Lists: []string{good}, MaxFile: 2 << 30}, "rules only": {YaraRules: []string{good}},
		"program only": {Lists: []string{good}, YaraProgram: good}, "short path": {YaraProgram: "yara", YaraRules: []string{good}},
		"folder": {YaraProgram: good, YaraRules: []string{filepath.Dir(good)}},
	} {
		if _, err := Open(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// TestYara needs a real YARA program in ONESEC_TEST_YARA.
func TestYara(t *testing.T) {
	program := os.Getenv("ONESEC_TEST_YARA")
	if program == "" {
		t.Skip("ONESEC_TEST_YARA is not set")
	}
	broken := put(t, "bad.yar", "rule {")
	rules := put(t, "good.yar", `rule Harmless_Test { strings: $a = "one two three" condition: $a }`)
	k, err := Open(Config{YaraProgram: program, YaraRules: []string{broken, rules}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := k.File(context.Background(), put(t, "f", "zero one two three"))
	if err == nil || !r.Rules || strings.Join(r.Names, ",") != "Harmless_Test" {
		t.Fatalf("%+v %v", r, err) // the broken file is reported, the good one still works
	}
	if r, _ := k.File(context.Background(), put(t, "f", "nothing")); len(r.Names) != 0 {
		t.Fatalf("%+v", r)
	}
}
