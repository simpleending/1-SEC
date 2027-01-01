package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSecretsAreTakenOut(t *testing.T) {
	random := "q7Zk" + "W9xTb3LmRv8NcYp2HsDf6JgAe4Uo"
	for _, text := range []string{
		"curl -H 'Authorization: Bearer abcdefgh" + random + "' https://x.example",
		"Authorization: Basic dXNlcjpwYXNzMTIzNDU2Nzg=" + "SECRET",
		"export GITHUB_TOKEN=ghp_SECRETSECRETSECRET1234",
		"postgres://app:SECRET@db.example/x",
		"mysql --password SECRET -h db", "tool --api-key=SECRET", `{"password": "SECRET with spaces"}`, "DB_PASSWORD='SECRET'",
		"curl -u bob:SECRET https://x.example", "https://x.example/?api_key=SECRET&a=1", "key " + "sk-ant-api03-SECRETSECRETSECRET",
		"-----BEGIN RSA PRIVATE KEY-----\nSECRET\n-----END RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----\nSECRET",
		"AKIASECRETSECRETSE", "https://mcp.example/s/SECRET" + random + "/mcp",
	} {
		got := Text(text)
		if strings.Contains(got, "SECRET") || strings.Contains(got, random) || !strings.Contains(got, Hidden) {
			t.Errorf("%q gives %q", text, got)
		}
		if !Secret(text) {
			t.Errorf("no secret seen in %q", text)
		}
	}
}

func TestOrdinaryTextStays(t *testing.T) {
	for _, text := range []string{
		"git commit -m 'explain the token refresh'", "max_tokens: 4096", "password: ${DB_PASSWORD}", "API_KEY=$KEY make", "https://example.com/a/b?page=2",
		"sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "/usr/local/share/SomeLongFolderName/AnotherLongFolder/file1.txt",
		"go test ./internal/modules/aicontainment -run TestSomethingVeryLongWithManyWords", "npx -y @modelcontextprotocol/server-filesystem@2.4.1 /srv",
		"The author: John, tokenizer = fast", "0190f3c4-7b1a-7c3e-9d2f-1a2b3c4d5e6f",
	} {
		if got := Text(text); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
}

func TestValue(t *testing.T) {
	var v any
	_ = json.Unmarshal([]byte(`{"path":"/srv/a","password":"SECRET","pin_token":1234,"headers":{"Authorization":"SECRET"},"list":["--token","ok","token=SECRET"],"env":{"API_KEY":"${KEY}"},"text":"`+strings.Repeat("a", 500)+`"}`), &v)
	got, _ := json.Marshal(Value(v, 100))
	s := string(got)
	if strings.Contains(s, "SECRET") || strings.Contains(s, "1234") || !strings.Contains(s, "/srv/a") || !strings.Contains(s, "${KEY}") || len(s) > 600 {
		t.Error(s)
	}
	deep := any("SECRET")
	for range 100 {
		deep = []any{deep}
	}
	if got, _ := json.Marshal(Value(deep, 10)); strings.Contains(string(got), "SECRET") {
		t.Error("too deep")
	}
	many := make([]any, 5000)
	if got := Value(many, 10).([]any); len(got) != maxItems+1 {
		t.Error(len(got))
	}
	if Cut("aé", 2) != "a..." {
		t.Error(Cut("aé", 2))
	}
}
