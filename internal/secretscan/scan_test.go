package secretscan

import (
	"encoding/base64"
	"encoding/json"
	"hash/crc32"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/1sec-project/1sec/internal/racetest"
)

// The keys here are made while the test runs. None of them ever worked, and no
// other scanner finds one in this file.
var source = rand.New(rand.NewPCG(7, 7))

func random(alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[source.IntN(len(alphabet))]
	}
	return string(b)
}

const (
	letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	word    = letters + "0123456789"
	hexa    = "0123456789abcdef"
)

func githubToken(prefix string) string {
	body := random(word, 30)
	return prefix + body + base62(crc32.ChecksumIEEE([]byte(body)))
}

func keyBlock(kind string) string {
	raw := make([]byte, 400)
	for i := range raw {
		raw[i] = byte(source.IntN(256))
	}
	text := base64.StdEncoding.EncodeToString(raw)
	var lines []string
	for len(text) > 64 {
		lines, text = append(lines, text[:64]), text[64:]
	}
	return "-----BEGIN " + kind + "-----\n" + strings.Join(append(lines, text), "\n") + "\n-----END " + kind + "-----\n"
}

func TestSecretsThatAreFound(t *testing.T) {
	awsID, awsKey := "AK"+"IA"+random("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16), random(word+"/+", 40)
	pass := "Tr4-" + random(word, 9)
	jsonKey, _ := json.Marshal(keyBlock("PRIVATE KEY"))
	for _, c := range []struct{ kind, severity, file, text string }{
		{"aws_access_key", "critical", "a.ini", "[default]\naws_access_key_id = " + awsID + "\naws_secret_access_key = " + awsKey + "\n"},
		{"aws_access_key", "critical", "a.py", `boto3.client("s3", aws_access_key_id="` + awsID + `", aws_secret_access_key="` + awsKey + `")`},
		{"aws_access_key", "critical", ".env", "AWS_ACCESS_KEY_ID=" + awsID + "\nAWS_SECRET_ACCESS_KEY=" + awsKey + "\n"},
		{"aws_access_key_id", "medium", "a.md", "key " + awsID},
		{"github_token", "critical", "a.sh", "curl -H 'Authorization: token " + githubToken("gh"+"p_") + "'"},
		{"github_token", "critical", "a.yml", "https://x-access-token:" + githubToken("gh"+"s_") + "@github.com/x/y"},
		{"github_token", "low", "a.sh", "token=gh" + "p_" + random(word, 36)}, // the checksum does not fit
		{"github_fine_grained_token", "critical", "a", "github" + "_pat_" + random(word, 22) + "_" + random(word, 59)},
		{"gitlab_token", "critical", "a", "glp" + "at-" + random(word, 20)},
		{"npm_token", "critical", ".npmrc", "//registry.npmjs.org/:_authToken=" + githubToken("npm"+"_")},
		{"pypi_token", "critical", ".pypirc", "password = pypi-" + "AgEIcHlwaS5vcmc" + random(word, 80)},
		{"slack_token", "high", "a", "xox" + "b-" + random("0123456789", 12) + "-" + random("0123456789", 12) + "-" + random(word, 24)},
		{"slack_webhook", "medium", "a", "https://hooks.slack" + ".com/services/T" + random("ABCDEF0123456789", 9) + "/B" + random("ABCDEF0123456789", 9) + "/" + random(word, 24)},
		{"stripe_live_key", "critical", "a.js", `stripe("sk_` + `live_` + random(word, 24) + `")`},
		{"stripe_test_key", "low", "a.js", `stripe("sk_` + `test_` + random(word, 24) + `")`},
		{"openai_key", "critical", "a", "sk-proj-" + random(word, 74) + "T3Blbk" + "FJ" + random(word, 74)},
		{"anthropic_key", "critical", "a", "sk-" + "ant-api03-" + random(word, 93) + "AA"},
		{"google_api_key", "medium", "a.js", `apiKey: "AI` + `za` + random(word, 35) + `"`},
		{"google_oauth_secret", "high", "a", "GOC" + "SPX-" + random(word, 28)},
		{"azure_storage_key", "critical", "a", "DefaultEndpointsProtocol=https;AccountName=x;Account" + "Key=" + random(word, 86) + "==;EndpointSuffix=core.windows.net"},
		{"sendgrid_key", "high", "a", "S" + "G." + random(word, 22) + "." + random(word, 43)},
		{"digitalocean_token", "critical", "a", "dop" + "_v1_" + random(hexa, 64)},
		{"huggingface_token", "high", "a", "h" + "f_" + random(letters, 34)},
		{"telegram_bot_token", "high", "a", random("123456789", 10) + ":A" + "A" + random(word, 33)},
		{"shopify_token", "critical", "a", "shp" + "at_" + random(hexa, 32)},
		{"databricks_token", "critical", "a", "dap" + "i" + random(hexa, 32)},
		{"vault_token", "critical", "a", "hv" + "s." + random(word, 24)},
		{"terraform_token", "critical", "a", random(word, 14) + ".atlas" + "v1." + random(word, 67)},
		{"docker_hub_token", "critical", "a", "dckr" + "_pat_" + random(word, 27)},
		{"atlassian_token", "critical", "a", "ATA" + "TT3" + random(word, 180)},
		{"age_secret_key", "critical", "a", "AGE-SECRET" + "-KEY-1" + random("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 58)},
		{"private_key", "critical", "id_rsa", keyBlock("OPENSSH PRIVATE KEY")},
		{"private_key", "critical", "windows.pem", strings.ReplaceAll(keyBlock("RSA PRIVATE KEY"), "\n", "\r\n")},
		{"private_key", "critical", "service.json", `{"type":"service_account","private_key":` + string(jsonKey) + `}`},
		{"private_key", "medium", "old.pem", strings.Replace(keyBlock("RSA PRIVATE KEY"), "-----\n", "-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011\n\n", 1)},
		{"encrypted_private_key", "medium", "new.pem", keyBlock("ENCRYPTED PRIVATE KEY")},
		{"database_password", "high", "a.py", "postgresql+psycopg2://app:" + pass + "@db.company.test:5432/x"},
		{"database_password", "high", ".env", "MONGO=mongodb+srv://app:" + pass + "@cluster0.abc.mongodb.net/x"},
		{"database_password", "high", ".env", "REDIS_URL=redis://:" + pass + "@cache:6379"},
		{"url_password", "medium", "a.sh", "git clone https://bot:" + pass + "@git.company.test/x.git"},
		{"assigned_secret", "medium", "a.go", `dbPassword := "` + pass + `"`},
		{"assigned_secret", "medium", "a.json", `{"client_secret": "` + pass + `"}`},
		{"assigned_secret", "medium", "a.rb", `config["api_key"] = '` + pass + `'`},
		{"assigned_secret", "low", "tests/a.go", `password = "` + pass + `"`},
		{"setting_secret", "medium", ".env", "export DB_PASSWORD=" + pass + "\n"},
		{"setting_secret", "medium", "deploy/.env.production", "A=1\r\nSMTP_PASSWORD=" + pass + "\r\n"},
		{"setting_secret", "medium", "app.yml", "db:\n  password: " + pass + "\n"},
	} {
		hits, _ := scanText(textOf([]byte(c.text)), c.file)
		if len(hits) != 1 || hits[0].rule.id != c.kind || hits[0].severity != c.severity {
			got := ""
			for _, h := range hits {
				got += h.rule.id + " " + h.severity + "; "
			}
			t.Errorf("%s in %s: got %q", c.kind, c.file, got)
		}
	}
}

func TestTextThatIsNoSecret(t *testing.T) {
	for _, c := range []struct{ file, text string }{
		{"README.md", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		{"README.md", "export GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"},
		{"README.md", "password = \"your-password-here-123\""},
		{".env.example", "DB_PASSWORD=change_me_123456\nAPI_KEY=\nSECRET=<generate-1-with-openssl>"},
		{"docker-compose.yml", "DATABASE_URL: postgres://postgres:postgres@db:5432/app"},
		{"docker-compose.yml", "DATABASE_URL: postgres://app:${DB_PASSWORD}@db:5432/app\n  password: ${DB_PASSWORD:-none1234567}"},
		{"ci.yml", "env:\n  NPM_TOKEN: ${{ secrets.NPM_TOKEN }}\n  api_key: ${{ secrets.API_KEY_2 }}"},
		{"main.tf", `password = var.database_password_2`},
		{"main.tf", `secret = "arn:aws:secretsmanager:eu-west-1:000000000000:secret:x1"`},
		{"app.py", `password = os.environ["DB_PASSWORD_2"]`},
		{"app.py", `api_key = get_secret("service/key2")`},
		{"messages.json", `{"password": "Passwort-vergessen", "secret_label": "Show secret 2"}`},
		{"form.ts", `passwordField: "password-input-field"`},
		{"form.ts", `const password = "user.settings.password2.label"`},
		{"i18n.yml", "password: Kennwort\nforgot_password: Reset-it"},
		{"openapi.yml", "password: string\napi_key: header"},
		{"cert.pem", "-----BEGIN CERTIFICATE-----\n" + random(word, 400) + "\n-----END CERTIFICATE-----"},
		{"parser.go", `if strings.HasPrefix(s, "-----BEGIN RSA PRIVATE KEY-----") {`},
		{"help.md", "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"},
		{"package-lock.json", `"integrity": "sha512-` + random(word, 86) + `=="`},
		{"go.sum", "golang.org/x/crypto v0.1.0 h1:" + random(word, 43) + "="},
		{"lock", "commit " + random(hexa, 40)},
		{"page.html", `<input type="password" name="password" autocomplete="current-password">`},
		{"pay.js", `Stripe("pk_live_` + random(word, 24) + `"); publishable_api_key = "pk_live_` + random(word, 24) + `"`},
		{"links.txt", "https://user@example.test/path and https://example.test:8443/a@b"},
		{"links.txt", "https://example.test/login?next=https://other.test/x:y@z"},
		{"mail.txt", "ssh://git@github.com:22/x/y.git"},
		{"k8s.yml", "secretKeyRef:\n  name: db1\n  key: password\nsecretName: my-tls-secret-1"},
		{"application.properties", "spring.datasource.password=${DB_PASS:abc12345678}"},
		{"users.sql", `password = "$2b$12$` + random(word, 53) + `"`},
	} {
		if hits, _ := scanText(textOf([]byte(c.text)), c.file); len(hits) > 0 {
			t.Errorf("%s: %s in %q", c.file, hits[0].rule.id, c.text)
		}
	}
}

func TestFingerprints(t *testing.T) {
	token, other := githubToken("gh"+"p_"), githubToken("gh"+"p_")
	one := func(text, file string) string {
		t.Helper()
		hits, _ := scanText([]byte(text), file)
		if len(hits) != 1 {
			t.Fatalf("%d hits", len(hits))
		}
		return hits[0].fingerprint
	}
	if one("a "+token, "x") != one("\n\nb="+token, "y") || one(token, "x") == one(other, "x") {
		t.Error("a token is not the same one in two files, or two tokens are the same")
	}
	// Whoever reads a list of fingerprints must not be able to guess a password.
	if one(`password = "Summer-2026-x"`, "a") != one(`password = "Winter-2027-y"`, "a") || one(`password = "Summer-2026-x"`, "a") == one(`password = "Summer-2026-x"`, "b") {
		t.Error("the fingerprint of a password depends on its value")
	}
}

func TestTextForms(t *testing.T) {
	token := githubToken("gh" + "p_")
	units := utf16.Encode([]rune("x = " + token))
	little, big := []byte{0xff, 0xfe}, []byte{0xfe, 0xff}
	for _, u := range units {
		little, big = append(little, byte(u), byte(u>>8)), append(big, byte(u>>8), byte(u))
	}
	for _, data := range [][]byte{little, big} {
		if hits, _ := scanText(textOf(data), "a"); len(hits) != 1 {
			t.Error("UTF-16 text is not read")
		}
	}
	if textOf([]byte("MZ\x00"+token)) != nil {
		t.Error("a program is read as text")
	}
}

// Long lines without spaces and many starts of a key must not take long.
func TestScanTimeIsBounded(t *testing.T) {
	for _, part := range []string{"password", "password = \"", "https://a:", "AKIA", "-----BEGIN PRIVATE KEY-----", "a", "secret_secret_", "://", "AKIA" + strings.Repeat("B", 16) + " "} {
		text := []byte(strings.Repeat(part, 4<<20/len(part)))
		start := time.Now()
		scanText(text, ".env")
		if d := time.Since(start); d > 15*time.Second*racetest.Slow {
			t.Errorf("%q took %v", part, d)
		} else {
			t.Logf("%q %v", part, d)
		}
	}
}

func TestChecksumExample(t *testing.T) {
	// A published example of the form, which GitHub made invalid long ago.
	if s := checksum(4)("gh" + "p_" + "zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ" + "0mLq17"); s != sameSeverity {
		t.Error(s)
	}
}

func FuzzScanText(f *testing.F) {
	f.Add([]byte("password = \"abc\""), "a")
	f.Fuzz(func(t *testing.T, data []byte, name string) {
		hits, _ := scanText(textOf(data), name)
		for _, h := range hits {
			if len(h.fingerprint) != 20 || h.line < 1 {
				t.Error(h)
			}
		}
	})
}
