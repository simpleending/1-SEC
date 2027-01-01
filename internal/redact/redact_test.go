package redact

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/racetest"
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

// SECRET stands for the secret in the forms of programs and settings files.
func TestFormsOfSecrets(t *testing.T) {
	for _, text := range []string{
		`curl -H "Authorization: token SECRET" https://x.example`, `curl -H 'Authorization: Digest username="a", nonce="n", response="SECRET"' https://x.example`,
		`{"Authorization":"ApiKey SECRET"}`, `{\"Authorization\": \"token SECRET\"}`, "Authorization: AWS4-HMAC-SHA256 Credential=a/b, Signature=SECRET", "Proxy-Authorization: Custom a SECRET",
		"Cookie: theme=dark; session=SECRET", `curl -H "Cookie: theme=dark; session=SECRET" https://x.example`, "token=Bearer SECRET", `h.Set("Authorization", "token SECRET")`, "GET / HTTP/1.1\nauthorization: x SECRET\nHost: a",
		`'password' => 'SECRET'`, `$cfg['password'] = 'SECRET';`, `define('DB_PASSWORD', 'SECRET');`, `define( "AUTH_SECRET" , "SECRET" )`, `password := "SECRET"`, `api_key=>SECRET`,
		`{\"password\": \"SECRET\"}`, `password = "a\"SECRET"`, `mysql -u root -pSECRET shop`, `mysqldump --single-transaction -p'SECRET' shop`, `sshpass -p SECRET ssh a@b`, `sshpass -pSECRET ssh a@b`,
		`<password>SECRET</password>`, `<db:Password type="plain"><![CDATA[SECRET]]></db:Password>`, `<add key="SmtpPassword" value="SECRET"/>`, `<property name="db.password" value='SECRET' />`,
		"- name: DB_PASSWORD\n  value: SECRET", `{"name":"DB_PASSWORD","value":"SECRET"}`,
		`https://a.blob.core.windows.net/c?sv=1&sig=SECRET%2Bxyz%3D`, `https://a.example/c?sv=1&amp;sig=SECRET&amp;x=1`, `https://maps.example/?key=SECRET`, `["--password", "SECRET"]`, `["--api-key","SECRET","-v"]`,
	} {
		if got := Text(text); strings.Contains(got, "SECRET") && !strings.Contains(got, `"AUTH_SECRET"`) || !strings.Contains(got, Hidden) {
			t.Errorf("%s\n gives %s", text, got)
		}
	}
	for _, text := range []string{"password=12345678", "PGPASSWORD=4711 psql", "pin_secret: 0000", "--password 123456", "password => 99", "token=123456", `{"passphrase":"2024"}`} {
		if got := Text(text); !strings.Contains(got, Hidden) || strings.ContainsAny(got, "1234567890") {
			t.Errorf("%s gives %s", text, got)
		}
	}
	got, _ := json.Marshal(Value(map[string]any{
		"password": "12345678", "args": []any{"run", "--token", "SECRET", "--max-tokens", "4096"}, "env": []any{map[string]any{"name": "DB_PASSWORD", "value": "SECRET"}, map[string]any{"name": "HOME", "value": "/root"}},
		"auth": map[string]any{"password": map[string]any{"text": "SECRET"}},
	}, 100))
	if s := string(got); strings.Contains(s, "SECRET") || strings.Contains(s, "12345678") || !strings.Contains(s, "4096") || !strings.Contains(s, "/root") {
		t.Error(s)
	}
}

func TestOrdinaryTextStays(t *testing.T) {
	for _, text := range []string{
		"git commit -m 'explain the token refresh'", "max_tokens: 4096", "password: ${DB_PASSWORD}", "API_KEY=$KEY make", "https://example.com/a/b?page=2",
		"sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "/usr/local/share/SomeLongFolderName/AnotherLongFolder/file1.txt",
		"go test ./internal/modules/aicontainment -run TestSomethingVeryLongWithManyWords", "npx -y @modelcontextprotocol/server-filesystem@2.4.1 /srv",
		"The author: John, tokenizer = fast", "password_min_length=12", "PASSWORD_MAX_AGE: 90", "token_limit = 2000", "total tokens: 812", "maxTokens=4096", "secret_rotation_days => 30",
		`{"access_token_ttl": 3600}`, "password = null", "curl -H 'Authorization: Bearer ${TOKEN}' https://x.example", `Authorization: $AUTH`, `["--max-tokens", "4096"]`, "cp -p a b", "mkdir -p /srv/mysql/data", "mysql -p shop", "docker run -p 8080:80 mysql",
		"if a => b then c := d", `<name>password</name>`, `<item key="color" value="red"/>`, "define('WP_DEBUG', true)", "- name: HOME\n  value: /root", "https://example.com/?signal=2&design=3", "0190f3c4-7b1a-7c3e-9d2f-1a2b3c4d5e6f",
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

// Text that an attacker writes must not slow the gateway down, and hiding twice
// must change nothing.
func FuzzText(f *testing.F) {
	for _, s := range []string{"password=x", `{"Authorization":"a"}`, "-H 'Cookie: a=b'", `<password>x</password>`, `name: token value: x`, "mysql -px", "token=[hidden]]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, text string) {
		once := Text(text)
		if twice := Text(once); len(text) < 1000 && strings.Count(twice, Hidden) < strings.Count(once, Hidden) {
			t.Errorf("%q, then %q", once, twice)
		}
	})
}

func TestLongTextIsQuick(t *testing.T) {
	for _, part := range []string{"password", "<a key='", "mysql ", "authorization: ", "'authorization: ", "name: token ", "sshpass -a ", "\\\"", "password => ", "-----BEGIN PRIVATE KEY-----"} {
		start := time.Now()
		Text(strings.Repeat(part, maxText/len(part)))
		if took := time.Since(start); took > 3*time.Second*racetest.Slow {
			t.Errorf("%q takes %v", part, took)
		}
	}
}
