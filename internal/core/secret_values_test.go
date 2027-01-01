package core

import (
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/racetest"
)

func TestSecretValuesAreHidden(t *testing.T) {
	never := func(string) bool { return false }
	const multi = "multipart/form-data; boundary=x"
	for _, c := range [][2]string{
		{"user=kim&password=SECRET&a=1", ""}, {"user%5Bpassword%5D=SECRET&user=kim", ""}, {"client_secret=SECRET&user=kim", ""}, {"passwd=SECRET;x&user=kim", ""}, {"card_number=SECRET&cvv=SECRET&user=kim", ""},
		{`{"user":"kim","password":"SECRET"}`, "application/json"}, {`{"newPassword" : "a\"SECRET\\", "user":"kim"}`, ""}, {`{"user":"kim","apiKey":SECRET}`, ""}, {`{"user":"kim","tokens":["a","SECRET"]}`, ""}, {`[{"user":"kim","userPin":"SECRET`, ""},
		{`{"query":"mutation { login(user:\"kim\", password: \"SECRET\") { id } }"}`, ""}, {`{"user":"kim","variables":"{\"password\":\"SECRET\"}"}`, ""}, {`mutation { login(user:"kim", password: "SECRET") { id } }`, "application/graphql"},
		{"user=kim&variables=%7B%22password%22%3A%22SECRET%22%7D", ""},
		{"<a user=\"kim\"><wsse:Password Type=\"b\">SECRET</wsse:Password></a>", "text/xml"}, {"<a user='kim' password='SECRET'/>", ""}, {"<user>kim</user><pwd><![CDATA[SECRET<b>SECRET]]></pwd>", ""},
		{"--x\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nkim\r\n--x\r\nContent-Disposition: form-data; name=\"pwd\"\r\n\r\nSECRET\r\n--x--", multi},
		{"--x\nContent-Disposition: form-data; name=pass\n\nSECRET\n--x\nContent-Disposition: form-data; name=\"operations\"\n\n{\"user\":\"kim\",\"token\":\"SECRET\"}\n--x--", multi},
	} {
		got := HideSecretValues(c[0], c[1], never)
		if strings.Contains(got, "SECRET") || !strings.Contains(got, "kim") || !strings.Contains(got, hiddenValue) {
			t.Errorf("%s\n%s", c[0], got)
		}
		if all := HideSecretValues(c[0], c[1], func(string) bool { return true }); all != c[0] {
			t.Errorf("changed: %s\n%s", c[0], all)
		}
	}
	for _, text := range []string{"a=1&b=2&country=de&page=3", `{"a":{"b":[1,2]},"author":"kim","passenger":"kim","compass":"n"}`, "<a b=\"c\">d</a>", "token", "a&&=&b", `{"a":"\"b\": c"}`, "", "{", "--x"} {
		if got := HideSecretValues(text, "", never); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
	for in, want := range map[string]string{
		"/a;jsessionid=b/c?access_token=d&e=f": "/a;jsessionid=REDACTED/c?access_token=REDACTED&e=f", "/a?b=c": "/a?b=c", "https://a.example/b?code=c": "https://a.example/b?code=REDACTED", "/a?to%6ben=b": "/a?to%6ben=REDACTED", "/token=5?a": "/token=5?a",
	} {
		if got := HideSecretsInAddress(in, never); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	start := time.Now()
	for _, piece := range []string{`\"`, `"a":"\\`, "<a b='", `a:[`, `{"a":"\"`, "&a=%7B"} {
		HideSecretValues("{"+strings.Repeat(piece, 64<<10/len(piece)), "", never)
		HideSecretValues("<"+strings.Repeat(piece, 64<<10/len(piece)), "", never)
		HideSecretValues(strings.Repeat(piece, 64<<10/len(piece)), "", never)
	}
	if took := time.Since(start); took > 5*time.Second*racetest.Slow {
		t.Errorf("took %v", took)
	}
}
