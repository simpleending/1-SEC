package core

import "testing"

func TestReadPAMAuth(t *testing.T) {
	const failed = "pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser="
	for message, want := range map[string]PAMAuth{
		failed + "mia rhost=203.0.113.1  user=mia":                                                            {"vsftpd", "mia", "203.0.113.1", false},
		failed + "mia rhost=203.0.113.1":                                                                      {"vsftpd", "mia", "203.0.113.1", false},
		failed + " rhost=::ffff:203.0.113.1  user=root":                                                       {"vsftpd", "root", "203.0.113.1", false},
		failed + " rhost=2001:db8::7  user=root":                                                              {"vsftpd", "root", "2001:db8::7", false},
		failed + " rhost=pc7.example.org  user=root":                                                          {"vsftpd", "root", "", false},
		failed + " rhost=  user=root":                                                                         {"vsftpd", "root", "", false},
		failed + "x rhost=198.51.100.9 rhost=203.0.113.1  user=root":                                          {"vsftpd", "", "", false}, // the client wrote the first one
		failed + "x rhost=203.0.113.1  user=root user=eve":                                                    {"vsftpd", "", "", false},
		"pam_sss(sshd:auth): authentication failure; tty=ssh ruser= rhost=192.0.2.4 user=a":                   {"sshd", "a", "192.0.2.4", true},
		"PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.4  user=root": {"sshd", "root", "192.0.2.4", true},
		"pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)":                        {"su", "root", "", false},
		"pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)":                              {"cron", "root", "", true},
		"pam_unix(sudo:session): session closed for user root":                                                {"sudo", "root", "", false},
	} {
		if got, ok := ReadPAMAuth(message); !ok || got != want {
			t.Errorf("%s:\n got %+v\nwant %+v", message, got, want)
		}
	}
	for _, message := range []string{"", "Failed password for invalid user pam_unix(su:auth): x from 192.0.2.1 port 22 ssh2", "New session 4 of user root."} {
		if got, ok := ReadPAMAuth(message); ok {
			t.Errorf("%q read as %+v", message, got)
		}
	}
}
