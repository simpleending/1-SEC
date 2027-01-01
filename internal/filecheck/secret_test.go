package filecheck

import "testing"

func TestWrittenSecret(t *testing.T) {
	for _, s := range []struct {
		name, text string
		want       answer
	}{
		{"DB_PASS", "hunter2", yes}, {"MYSQL_PWD", "hunter2", yes}, {"dbPass", "hunter2", yes}, {"DB_PASSWORD_2", "x1y2", yes},
		{"POSTGRES_PASSWORD", "hunter2/secret", yes}, {"DB_PASSWORD", "my-secret-pw", yes}, {"APP_KEY", "base64:aGVsbG8gd29ybGQ=", yes},
		{"PASSWORD", "/hunter2", yes}, {"API_TOKEN", "abcdefgh", yes}, {"URL", "https://bob:hunter2@example.com/", yes},
		{"DB_SECRET", "prod-db-credentials", unclear}, {"DB_SECRET", "prod/db", unclear}, {"API_TOKEN", "hunter2/secret", unclear},
		{"IMAGE_PULL_SECRET", "regcred", no}, {"TLS_SECRET", "my-tls", no}, {"MAX_TOKEN", "4096", no},
		{"PWD", "/app", no}, {"OLDPWD", "hunter2", no}, {"BYPASS", "hunter2", no}, {"COMPASS", "north", no}, {"APP_PWD", "/srv/app", no},
		{"DB_PASSWORD", "${DB_PASSWORD}", no}, {"DB_PASSWORD", "secret/data/db", no}, {"DB_PASSWORD_FILE", "abc", no},
		{"IMAGE_PULL_SECRET", "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789", yes},
	} {
		if got := writtenSecret(s.name, s.text); got != s.want {
			t.Errorf("%s=%s: %v, want %v", s.name, s.text, got, s.want)
		}
	}
}

func TestSecretInCommand(t *testing.T) {
	token := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	for _, text := range []string{
		"git clone https://bob:" + token + "@github.com/o/r", "curl -H 'Authorization: Bearer " + token + "' https://a.example",
		"export AWS_SECRET_ACCESS_KEY=abcd1234EFGH5678ijkl/mnop9012QRST && make", `echo "API_TOKEN=k3J9sd8fJ2kd9fj3Lsd" > .env`,
		"git clone https://bob:hunter2@git.corp.example/r",
	} {
		if secretIn(text) == "" {
			t.Errorf("missed in %s", text)
		}
	}
	for _, text := range []string{
		"SECRET_KEY_BASE=dummy rails assets:precompile", "SECRET_KEY_BASE=1234567890dummy12345 rails x", "DATABASE_URL=postgres://postgres:postgres@localhost/db npx prisma generate",
		"git clone https://x-access-token:$TOKEN@github.com/o/r", "TOKEN=$(cat /run/secrets/token) make", "npm config set //registry.npmjs.org/:_authToken=${NPM_TOKEN}",
		"curl https://a.example:8443/x@1.2.3", "sed -i 's/PASSWORD=.*/PASSWORD=secret/' a.conf",
	} {
		if what := secretIn(text); what != "" {
			t.Errorf("found %s in %s", what, text)
		}
	}
}
