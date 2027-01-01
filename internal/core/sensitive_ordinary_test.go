package core

import (
	"slices"
	"strings"
	"testing"
)

// how says what the list makes of a text: "", "maybe name" or "name".
func how(text string) string {
	var names []string
	for _, m := range FindSensitive(text, every, 20) {
		name := m.Kind.Name
		if !m.Sure {
			name = "maybe " + name
		}
		names = append(names, name)
	}
	return strings.Join(names, ", ")
}

func TestCodeIsNoPassword(t *testing.T) {
	for _, text := range []string{
		"PWD=/home/user/project", "pwd: /srv/www/site", `PWD=C:\Users\bob\work`, "pwd=~/work/project", "password: ./secrets/db.txt",
		"password: required", "Password: incorrect", "password: validation failed", "Password: minimum-length", "password: encrypted", "password: disabled",
		"password: undefined,", "password: required|min:8|confirmed", "password: true,//comment",
		"password: hashedPassword,", "password=user_password,", "pwd = workspace_dir", "password: DB_PASSWORD", "password = hash_value", "password = input_value;",
		"password = form.password.data", "password = self.password_field", "password = request.POST['password']", "password = credentials[1]", "password: *password,",
		"password: z.string().min(8)", "password := generatePassword()", "password = hash(password, 10)", "password = os.environ['DB_PASSWORD']",
		"password=$DB_PASSWORD", "password: ${DB_PASSWORD}", "password: {{ .Values.password }}", "password: <password>", "password: %DB_PASSWORD%", "password: ********", "password: ••••••••••",
		"password: [REDACTED]", "password: [PASSWORD_1]", "password: [hidden]", "password: secretKeyRef:", "Passwort password:\nusername: bob",
		"Reset your password: https://shop.test/reset/now", "password: ^(?=.*[a-z]).{8,}$",
	} {
		if got := how(text); got != "" {
			t.Errorf("%q: %s", text, got)
		}
	}
}

// What excuses code must not excuse a password that somebody uses.
func TestPasswordsAreStillFound(t *testing.T) {
	for _, text := range []string{
		"password: Blue7kettle!wing", "password: P@$$w0rd2024", "pwd=bluehorse7", "password: Tr0ub4dor&3", "passwd: hunter2hunter2", "password: NewPassword2024!", "password = 'k9-Vt4qLz'",
		"password: $unny9!Kettle", "password: Blue7(kettle", "password: Blue7kettle[1]", "password: /k9Vt4qLz7w", "password: /Blue7/kettle+9", "password: self.Blue7kettle!", "password: config.Blue7kettle!",
		"password: [Blue7kettle]", "password: {Blue7kettle}", "password: <Blue7kettle!", "password: required7Kettle", "password:\n  Blue7kettle!", "password: Blue7kettle:", "password: true,//Blue7kettle",
		"password: https://Blue7kettle!",
	} {
		if got := how(text); got != "password" {
			t.Errorf("%q: %q", text, got)
		}
	}
	for _, text := range []string{"postgres://shop:p4$$w0rd@db.shop-backend.net/x", "https://bot:{Blue7}@git.shop-backend.net/x"} {
		if got := how(text); got != "login_address" {
			t.Errorf("%q: %q", text, got)
		}
	}
	// Only letters: it can be a name in code or a weak password.
	for _, text := range []string{"password: sunshine", "password: correct-horse-battery-staple", "password=blue_horse", "password = MyDogRex", "password: $unshine", "password: john.smith.home", "password: /blue/horses"} {
		if got := how(text); got != "maybe password" {
			t.Errorf("%q: %q", text, got)
		}
	}
}

func TestOtherNumbersAreNoPhoneNumbers(t *testing.T) {
	for _, text := range []string{
		"uuid 12345678-0123-4567-8901-234567890123", "550e8400-e29b-41d4-a716-446655440000", "order 0012345678 shipped", "Order no. 0812345678", "invoice #0812345678", "x = 0123456789", "price 100 200 3000",
		"log 2026/01/02 0123 4567", "ticket: 0812345678", "version 10.0.26300.1234", "build 2026-01-02 03:04:05.678901", "ISBN 978-3-16-148410-0", "ts 1735689600123456789",
		"part 123-45-6789", "SKU 12345678Z", "item no 219-09-9999", "clone git@github.com:org/repo.git", "ssh://git@git.shop-backend.net/app.git",
	} {
		if got := how(text); got != "" {
			t.Errorf("%q: %s", text, got)
		}
	}
	for text, want := range map[string]string{
		"0812345678": "phone", "Call 081 234 5678 about the order": "phone", "order by phone 0812345678": "phone", "phone = 0812345678": "phone", "โทร 0812345678": "phone", "0800-1234-5678": "phone",
		"415 555 2671": "phone", "tel:0812345678": "phone", "ticket for Bob, 0812345678": "phone", "555-123-4567": "phone", "+66812345678": "phone", "order +66 81 234 5678": "phone",
		"219-09-9999": "maybe us_ssn", "ID 219-09-9999": "maybe us_ssn", "SSN for order 219-09-9999": "us_ssn", "12345678Z": "maybe es_dni",
		"bob@shop-backend.net:hello": "email", "git@shop-backend.net": "email",
	} {
		if got := how(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// A word behind a number can make it a national number, so a text that grows
// may change up to there.
func TestUnsettledFrom(t *testing.T) {
	for text, want := range map[string]string{
		"Here: 046 454 286 is":                                 "046 454 286 is",
		"Here: 046 454 287 is":                                 "",
		"SIN number 046 454 286":                               "",
		"Here: 046 454 286 " + strings.Repeat("and more ", 12): "",
		"nothing": "",
	} {
		if got := text[UnsettledFrom(text, every):]; got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	text := "Here: 046 454 286 is"
	if UnsettledFrom(text, func(k *SensitiveKind) bool { return !slices.Contains([]string{"ca_sin"}, k.Name) }) != len(text) {
		t.Error("a kind that nobody wants counts")
	}
}
