package main

import (
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckPasswordsCommand(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	bad, good := fmt.Sprintf("%X", sha1.Sum([]byte("password"))), fmt.Sprintf("%x", sha1.Sum([]byte("a rare one")))
	list := write("list.txt", bad+":77\n")
	config := write("c.yaml", "modules:\n  auth_fortress:\n    settings:\n      leaked_passwords: {hash_file: '"+list+"'}\n")
	people := write("people.txt", "# staff\nana:"+strings.ToLower(bad)+"\nbo:"+good+"\n"+bad+"\ncy:secret words\n")

	out, _, code := runCommand(t, nil, "check", "--passwords", people, "--json", "--config", config)
	var got struct {
		Passwords []passwordRow
		Summary   map[string]int
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 1 || got.Summary["found"] != 2 || got.Summary["not_found"] != 1 || got.Summary["unknown"] != 1 ||
		got.Passwords[0].Name != "ana" || got.Passwords[0].Seen != 77 || got.Passwords[2].Name != "" {
		t.Fatalf("%d %s %v", code, out, err)
	}
	table, _, _ := runCommand(t, nil, "check", "--passwords", people, "--config", config)
	for _, secret := range []string{bad, strings.ToLower(bad), good, "secret words"} {
		if strings.Contains(out+table, secret) {
			t.Errorf("the output holds %q", secret)
		}
	}
	if !strings.Contains(table, "4 checked: 2 found, 1 not found, 1 unknown") {
		t.Error(table)
	}
	// A pair of LM and NTLM has no name. The first half opens with little work.
	lm := strings.Repeat("a1", 16)
	pairs := write("pairs.txt", lm+":"+bad+"\n"+strings.ToUpper(lm)+" : "+bad+"\nana:1001:"+lm+":"+bad+":::\n")
	table, _, _ = runCommand(t, nil, "check", "--passwords", pairs, "--config", config)
	if strings.Contains(strings.ToLower(table), lm) || !strings.Contains(table, "3 found") || !strings.Contains(table, "ana") {
		t.Error(table)
	}
	if _, _, code := runCommand(t, nil, "check", "--passwords", people, "--config", write("none.yaml", "modules: {}\n")); code == 0 {
		t.Error("the check ran without a list")
	}
}
