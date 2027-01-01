package auth

import (
	"fmt"
	"slices"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

// The lines of other servers must raise the same alerts as those of SSH.
func TestGuessingAtOtherServers(t *testing.T) {
	for name, c := range map[string]struct{ refused, accepted string }{
		"dovecot": {`imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<%s>, method=PLAIN, rip=%s, lip=198.51.100.1, session=<abc>`,
			`imap-login: Login: user=<%s>, method=PLAIN, rip=%s, lip=198.51.100.1, mpid=1, session=<abc>`},
		"vsftpd": {`[%s] FAIL LOGIN: Client "%s"`, `[%s] OK LOGIN: Client "%s"`},
	} {
		send := func(f *Fortress, line, user, ip string) {
			var l core.SignInLog
			s, ok, _ := l.Read("", name, "1", fmt.Sprintf(line, user, ip))
			if !ok {
				t.Fatalf("not read: "+line, user, ip)
			}
			e := core.NewSecurityEvent("authlog", "", core.SeverityInfo, "")
			s.Fill(e)
			if err := f.HandleEvent(e); err != nil {
				t.Fatal(err)
			}
		}
		for story, want := range map[string]string{"guessing": "brute_force", "success": "post_bruteforce_login", "spraying": "password_spray", "ordinary": ""} {
			cp := makeCapturingPipeline()
			f := startedModuleWithPipeline(t, cp)
			switch story {
			case "guessing", "success":
				for range 15 {
					send(f, c.refused, "bob", "203.0.113.7")
				}
				if story == "success" {
					send(f, c.accepted, "bob", "203.0.113.7")
				}
			case "spraying":
				for i := range 30 {
					send(f, c.refused, fmt.Sprint("person", i), "203.0.113.7")
				}
			case "ordinary": // a mail program that signs in all day, and one wrong password
				send(f, c.refused, "bob", "203.0.113.7")
				for range 200 {
					send(f, c.accepted, "bob", "203.0.113.7")
				}
			}
			var got []string
			for _, a := range cp.pipeline.GetAlerts(core.SeverityInfo, 100) {
				got = append(got, a.Type)
			}
			if want == "" && len(got) > 0 || want != "" && !slices.Contains(got, want) {
				t.Errorf("%s, %s: alerts %v, want %q", name, story, got, want)
			}
			_ = f.Stop()
		}
	}
}
