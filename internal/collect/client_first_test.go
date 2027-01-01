package collect

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// A web server can write other things in front of the visitor's address.
func TestWebLogFindsTheVisitor(t *testing.T) {
	const request = ` [01/Jan/2027:10:00:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "curl/8"`
	for line, want := range map[string][3]string{ // address, user, other name of the visitor
		"203.0.113.1 - ana" + request:                         {"203.0.113.1", "ana", ""},
		"2001:db8::7 - -" + request:                           {"2001:db8::7", "", ""},
		"www.example.com:443 203.0.113.1 - -" + request:       {"203.0.113.1", "", ""},
		"www.example.com 203.0.113.1 - ana" + request:         {"203.0.113.1", "ana", ""},
		"203.0.113.1, 10.0.0.2 - -" + request:                 {"", "", ""}, // the visitor can write the first part
		"203.0.113.1, 198.51.100.2, 10.0.0.2 - ana" + request: {"", "ana", ""},
		"pc7.example.net - -" + request:                       {"", "", "pc7.example.net"},
		"unix: - -" + request:                                 {"", "", "unix:"},
		"203.0.113.1:54321 - -" + request:                     {"203.0.113.1", "", ""},
		"[2001:db8::7]:443 - -" + request:                     {"2001:db8::7", "", ""},
		"- - -" + request:                                     {"", "", ""},
		// The website has an address in place of a name, so the visitor is second.
		"203.0.113.10:443 198.51.100.7 - -" + request:            {"198.51.100.7", "", ""},
		"203.0.113.10 198.51.100.7 - ana" + request:              {"198.51.100.7", "ana", ""},
		"[2001:db8::10]:443 2001:db8::7 - -" + request:           {"2001:db8::7", "", ""},
		"[2001:db8::10] 198.51.100.7 - -" + request:              {"198.51.100.7", "", ""},
		"2001:db8::10 2001:db8::7 - -" + request:                 {"2001:db8::7", "", ""},
		"203.0.113.10:443 198.51.100.7, 10.0.0.2 - -" + request:  {"", "", ""},
		"www.example.com 198.51.100.7, 10.0.0.2 - ana" + request: {"", "ana", ""},
		"198.51.100.7,10.0.0.2 - -" + request:                    {"", "", ""},
		"203.0.113.1 198.51.100.7 ana" + request:                 {"203.0.113.1", "ana", ""}, // what the visitor's computer says about itself
		"203.0.113.1 - 198.51.100.2 - - [x" + request:            {"203.0.113.1", "198.51.100.2 - -", ""},
	} {
		var got [3]string
		n := 0
		c := NewNginxCollector("x", "")
		c.publish(line, func(e *core.SecurityEvent) error {
			n++
			text := func(key string) string { s, _ := e.Details[key].(string); return s }
			got = [3]string{e.SourceIP, text("user_id"), text("client_host")}
			if text("path") != "/a" {
				t.Errorf("%s: path %q", line, text("path"))
			}
			return nil
		}, zerolog.Nop())
		if n != 1 || got != want {
			t.Errorf("%s: %d events, %q, want %q", line, n, got, want)
		}
	}
}

// Behind a proxy the text log and the JSON log must name the same visitor, and
// never the proxy.
func TestTextLogBehindAProxy(t *testing.T) {
	c := NewNginxCollector("x", "")
	c.proxies, _ = core.ReadTrustedProxies([]string{"10.0.0.0/8"})
	address := func(line string) string {
		found := "no event"
		c.publish(line, func(e *core.SecurityEvent) error { found = e.SourceIP; return nil }, zerolog.Nop())
		return found
	}
	const request = ` - - [01/Jan/2027:10:00:00 +0000] "GET /a HTTP/1.1" 200 5 "-" "curl/8"`
	for line, want := range map[string]string{
		"10.0.0.5" + request + ` "203.0.113.9"`: "203.0.113.9", "10.0.0.5" + request + ` "8.8.8.8, 203.0.113.9, 10.0.0.7"`: "203.0.113.9", "10.0.0.5" + request + ` "-"`: "",
		"10.0.0.5" + request: "", "10.0.0.5" + request + ` "203.0.113.9" 0.005`: "", "10.0.0.5" + request + ` "rubbish"`: "",
		"198.51.100.7" + request + ` "203.0.113.9"`: "198.51.100.7", "198.51.100.7" + request: "198.51.100.7", // no proxy of ours, so its word does not count
		`{"remote_addr":"10.0.0.5","status":"200","request":"GET /a HTTP/1.1"}`: "", `{"remote_addr":"10.0.0.5","status":"200","request":"GET /a HTTP/1.1","http_x_forwarded_for":"203.0.113.9"}`: "203.0.113.9",
	} {
		if got := address(line); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

// A visitor who can write into the line must not choose who is blamed.
func TestFieldWrittenTwiceInEverySpelling(t *testing.T) {
	line := `{"remote_addr":"203.0.113.9","status":"200","request":"GET /x HTTP/1.1","http_user_agent":"%s","x":{"status":1}}`
	for agent, forged := range map[string]bool{
		`a","remote_addr":"8.8.8.8`: true, `a","remote_addr" :"8.8.8.8`: true, `a","remote\u005faddr":"8.8.8.8`: true, `a","remote\x5faddr":"8.8.8.8`: true, `\x22","remote_addr"  : "8.8.8.8`: true, `a","x_forwarded_for":"8.8.8.8","x_forwarded_for":"8.8.4.4`: true,
		`curl/8`: false, `\"remote_addr\":\"8.8.8.8`: false, `\x22remote_addr\x22:`: false, `a","note":"1","note":"2`: false,
	} {
		r, ok := jsonWebRequest(strings.Replace(line, "%s", agent, 1), nil, nil)
		want := "203.0.113.9"
		if forged {
			want = ""
		}
		if !ok || r.twice != forged || r.address != want {
			t.Errorf("%s: %v %v %q", agent, ok, r.twice, r.address)
		}
	}
}

// What somebody types as a name cannot turn a refusal into a sign-in.
func TestNamesCannotLookLikeASignIn(t *testing.T) {
	for line, want := range map[string]string{
		"Jan  1 10:00:00 web vsftpd[88]: pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=x sshd: Accepted password for root rhost=203.0.113.1  user=ftp": "auth_failure",
		"Jan  1 10:00:00 web vsftpd[88]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ftp ruser=bob rhost=203.0.113.1  user=bob":                                           "auth_failure",
		"Jan  1 10:00:00 web sudo:      ana : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash /tmp/evil.sh sshd: Accepted x":                                                              "privilege_change",
		"Jan  1 10:00:00 web sudo:      ana : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls sshd: Accepted x":                                             "auth_failure",
		"Jan  1 10:00:00 web sshd[7]: Accepted keyboard-interactive/pam for ana from 203.0.113.1 port 50 ssh2":                                                                              "auth_success",
	} {
		event := NewAuthLogCollector("x", "").parseLine(line)
		if event == nil || event.Type != want {
			t.Errorf("got %+v, want %s: %s", event, want, line)
		}
	}
}
