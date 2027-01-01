package core

import (
	"encoding/base64"
	"math/rand/v2"
	"strings"
	"testing"
)

const (
	lettersDigits = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	hexLetters    = "0123456789abcdef"
)

// made builds a key that nobody owns. Written out, a code host would take it
// for a leaked one.
func made(n int, letters string) string {
	r := rand.New(rand.NewPCG(7, uint64(n)))
	var b strings.Builder
	for range n {
		b.WriteByte(letters[r.IntN(len(letters))])
	}
	return b.String()
}

func every(*SensitiveKind) bool { return true }

func pemText(kind string) string {
	return "-----BEGIN " + kind + "-----\n" + made(64, lettersDigits) + "\n" + made(40, lettersDigits) + "==\n-----END " + kind + "-----"
}

func sensitiveExamples() map[string][]string {
	upper, base64url := "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", lettersDigits+"-_"
	return map[string][]string{
		"private_key": {pemText("PRIVATE KEY"), pemText("RSA PRIVATE KEY"), pemText("EC PRIVATE KEY"), pemText("OPENSSH PRIVATE KEY"),
			pemText("ENCRYPTED PRIVATE KEY"), pemText("PGP PRIVATE KEY BLOCK"), strings.ReplaceAll(pemText("PRIVATE KEY"), "\n", `\n`),
			"PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: a\nPrivate-Lines: 1\n" + made(44, lettersDigits) + "\nPrivate-MAC: " + made(64, hexLetters),
			"AGE-SECRET-KEY-1" + made(58, upper), base64.StdEncoding.EncodeToString([]byte(pemText("RSA PRIVATE KEY")))},
		"aws_key":             {"AKIA" + made(16, upper), "ASIA" + made(16, upper)},
		"aws_secret_key":      {"aws_secret_access_key = " + made(40, lettersDigits+"/+")},
		"datadog_key":         {"DD_API_KEY=" + made(32, "0123456789abcdef"), `{"dd_app_key": "` + made(32, "0123456789abcdef") + `"}`},
		"stripe_key":          {"sk_live_" + made(24, lettersDigits), "rk_test_" + made(40, lettersDigits), "whsec_" + made(32, lettersDigits)},
		"github_token":        {"ghp_" + made(36, lettersDigits), "ghs_" + made(36, lettersDigits), "github_pat_" + made(22, lettersDigits) + "_" + made(59, lettersDigits)},
		"gitlab_token":        {"glpat-" + made(20, base64url)},
		"slack_token":         {"xoxb-" + made(12, "0123456789") + "-" + made(13, "0123456789") + "-" + made(24, lettersDigits), "xapp-1-A" + made(10, upper) + "-" + made(13, "0123456789") + "-" + made(64, hexLetters)},
		"google_key":          {"AIza" + made(35, lettersDigits)},
		"google_oauth_token":  {"ya29." + made(60, lettersDigits), "GOCSPX-" + made(28, lettersDigits)},
		"anthropic_key":       {"sk-ant-api03-" + made(95, base64url)},
		"openai_key":          {"sk-proj-" + made(120, base64url), "sk-svcacct-" + made(60, base64url), "sk-" + made(20, lettersDigits) + "T3BlbkFJ" + made(20, lettersDigits)},
		"openrouter_key":      {"sk-or-v1-" + made(64, hexLetters)},
		"huggingface_token":   {"hf_" + made(34, lettersDigits[:52])},
		"groq_key":            {"gsk_" + made(52, lettersDigits)},
		"xai_key":             {"xai-" + made(80, lettersDigits)},
		"vault_token":         {"hvs." + made(90, lettersDigits)},
		"telegram_token":      {made(10, "123456789") + ":AA" + made(33, lettersDigits)},
		"azure_key":           {"AccountKey=" + made(86, lettersDigits) + "=="},
		"azure_client_secret": {made(3, lettersDigits) + "8Q~" + made(34, lettersDigits)},
		"npm_token":           {"npm_" + made(36, lettersDigits)},
		"pypi_token":          {"pypi-AgEIcHlwaS5vcmc" + made(60, lettersDigits)},
		"jwt":                 {"eyJ" + made(20, lettersDigits) + ".eyJ" + made(40, lettersDigits) + "." + made(43, lettersDigits)},
		"login_address":       {"postgres://shop:k9-Vt4qLz@db.shop-backend.net:5432/orders", "https://bot:p7TqLr9Zk@git.shop-backend.net/app.git"},
		"password":            {"password: Blue7kettle!wing", `{"user":"kim","password":"Blue7kettle!wing"}`},
		"card":                {"4929117733215562", "4929 1177 3321 5562", "4929-1177-3321-5562", "4929\u00a01177\u00a03321\u00a05562", "Order 2026 4929 1177 3321 5562", "3400 000000 00009"},
		"iban":                {"NO93 8601 1117 947", "PL61109010140000071219812874", "IT60 X054 2811 1010 0000 0123 456"},
		"us_ssn":              {"SSN 219-09-9999"},
		"uk_nino":             {"National Insurance AB 12 34 56 C"},
		"uk_nhs":              {"NHS number 943 476 5919"},
		"es_dni":              {"DNI 12345678Z", "NIE X1234567L"},
		"it_codice_fiscale":   {"RSSMRA85T10A562S"},
		"nl_bsn":              {"BSN 111222333"},
		"de_tax_id":           {"Steuer-ID 86 095 742 719", "IdNr 47036892816"},
		"fr_nir":              {"1 84 12 76 451 089 46"},
		"pl_pesel":            {"PESEL 44051401359"},
		"br_cpf":              {"529.982.247-25", "CPF 11144477735"},
		"th_id":               {"1-2345-67890-12-1", "เลขบัตรประชาชน 1234567890121"},
		"in_aadhaar":          {"Aadhaar 4991 1866 5246"},
		"se_personnummer":     {"personnummer 811228-9874"},
		"cn_id":               {"11010519491231002X"},
		"ca_sin":              {"SIN: 046 454 286"},
		"au_tfn":              {"TFN 123 456 782"},
		"jp_my_number":        {"マイナンバー 1234 5678 9018"},
		"sg_nric":             {"S1234567D", "G1234567X"},
		"email":               {"marta@blue-harbour.net"},
		"phone":               {"+66 81 234 5678", "(415) 555-2671", "+49 (0)30 901820"},
	}
}

func TestSensitiveKindsAreFound(t *testing.T) {
	for kind, texts := range sensitiveExamples() {
		for _, text := range texts {
			found := FindSensitive("Please look at this: "+text+" Thank you.", every, 10)
			if len(found) != 1 || found[0].Kind.Name != kind || !found[0].Sure {
				got := []string{}
				for _, m := range found {
					got = append(got, m.Kind.Name)
				}
				t.Errorf("%s: %q gave %v", kind, text, got)
			}
		}
	}
}

// One wrong digit turns every number with a check digit into an ordinary one.
func TestSensitiveCheckDigits(t *testing.T) {
	for _, text := range []string{"4929 1177 3321 5563", "NO93 8601 1117 948", "NHS number 943 476 5918", "DNI 12345678A", "RSSMRA85T10A562T", "BSN 111222334",
		"IdNr 47036892817", "1 84 12 76 451 089 47", "PESEL 44051401358", "529.982.247-26", "1-2345-67890-12-2", "Aadhaar 4991 1866 5247",
		"personnummer 811228-9875", "110105194912310021", "SIN: 046 454 287", "TFN 123 456 789", "マイナンバー 1234 5678 9019", "S1234567E"} {
		quiet(t, text)
	}
}

func quiet(t *testing.T, text string) {
	t.Helper()
	for _, m := range FindSensitive(text, func(k *SensitiveKind) bool { return k.Name != "phone" && k.Name != "email" }, 10) {
		t.Errorf("%q: %s (sure: %v)", text, m.Kind.Name, m.Sure)
	}
}

func TestOrdinaryTextsAreNotSensitive(t *testing.T) {
	for _, text := range []string{
		"Order 4929117733215563 was shipped on 2026-12-30 at 14:05:22.",
		"Use the test card 4242 4242 4242 4242 with any date.",
		"Set OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx in your shell.",
		"Put your key here: sk-your-key-goes-here-and-nowhere-else",
		"export GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
		"AKIAIOSFODNN7EXAMPLE is the access key of the AWS manual.",
		"postgres://user:password@localhost:5432/db",
		"mongodb://admin:${DB_PASSWORD}@db.internal/app",
		"password: your-password-here",
		"password = os.environ['DB_PASSWORD']",
		"commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
		"id 550e8400-e29b-41d4-a716-446655440000",
		"The IBAN of the manual is GB82 WEST 1234 5698 7654 32.",
		"Call the number 123456789 in the queue, please.",
		"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"Unix time 1767225600000, build 20261231.1, version 10.0.26300",
		"The risk-assessment-for-the-new-warehouse-and-its-doors file is ready.",
		"ISBN 978-3-16-148410-0", "EAN 4006381333931", "-----BEGIN CERTIFICATE-----\n" + made(64, lettersDigits) + "\n-----END CERTIFICATE-----",
		base64.StdEncoding.EncodeToString([]byte("-----BEGIN CERTIFICATE-----\n" + made(200, lettersDigits))),
		"Flight TG 910, seat 42A, gate 12.",
	} {
		quiet(t, text)
	}
}

func TestSensitiveIsSureOrNot(t *testing.T) {
	for _, text := range []string{"Look at 219-09-9999 again.", "-----BEGIN PRIVATE KEY-----", "Box AB123456C", "Ref 12345678Z"} {
		found := FindSensitive(text, every, 10)
		if len(found) != 1 || found[0].Sure {
			t.Errorf("%q: %+v", text, found)
		}
	}
}

func TestFindSensitiveIsBounded(t *testing.T) {
	text := strings.Repeat("RSSMRA85T10A562S ", 500)
	if n := len(FindSensitive(text, every, 20)); n != 20 {
		t.Errorf("got %d", n)
	}
	if n := len(FindSensitive(text, func(k *SensitiveKind) bool { return k.Name == "card" }, 20)); n != 0 {
		t.Errorf("unwanted kinds: %d", n)
	}
	for _, hard := range []string{strings.Repeat("4", 200000), strings.Repeat("4 ", 100000), strings.Repeat("-----BEGIN PRIVATE KEY-----", 8000), strings.Repeat("a@", 100000)} {
		FindSensitive(hard, every, 200)
	}
}

func BenchmarkFindSensitive(b *testing.B) {
	text := strings.Repeat("The delivery of 12 chairs is planned for 2026-12-30, and the driver calls half an hour before. ", 40)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		FindSensitive(text, every, 200)
	}
}
