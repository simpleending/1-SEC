package core

import "testing"

func TestSSHAuthPeerUsesValidatedProducerFields(t *testing.T) {
	for _, tc := range []struct{ message, want string }{
		{"Failed password for invalid user from 192.0.2.99 from 198.51.100.8 port 50000 ssh2", "198.51.100.8"},
		{"Failed password for invalid user src 192.0.2.99 from 2001:db8::8 port 50000 ssh2 [preauth]", "2001:db8::8"},
		{"Accepted publickey for alice from 2001:db8::8 port 22 ssh2: RSA SHA256:abc", "2001:db8::8"},
		{"Invalid user alice from 198.51.100.8 port 12345 [preauth]", "198.51.100.8"},
		{"Failed password for root from ::ffff:198.51.100.8 port 22", "198.51.100.8"},
		{"Failed password for from 192.0.2.99 port 22 ssh2 from 198.51.100.8 port 55 ssh2", ""},
		{"Accepted publickey for alice from 198.51.100.8 port 22 ssh2: certificate ID from 192.0.2.99 port 33 ssh2", ""},
		{"Failed password for from 192.0.2.99 from not-an-ip port 22 ssh2", ""},
		{"Failed password for root from 999.1.2.3 port 22 ssh2", ""},
		{"Failed password for root from 198.51.100.8 port 65536 ssh2", ""},
		{"Failed password for root from 198.51.100.8 port 0 ssh2", ""},
		{"Failed password for root from fe80::1%eth0 port 22 ssh2", ""},
		{"Failed password for root from 198.51.100.8 port 22 unexpected suffix", ""},
		{"arbitrary user from 198.51.100.8 port 22", ""},
	} {
		got, ok := SSHAuthPeer(tc.message)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%q: got %q/%v, want %q", tc.message, got, ok, tc.want)
		}
	}
	for message, want := range map[string]string{
		"Failed password for root from 198.51.100.8 port 22 ssh2":             "root",
		"Failed password for user from 198.51.100.8 port 22 ssh2":             "user",
		"Failed password for invalid user bob from 198.51.100.8 port 22 ssh2": "bob",
		"Invalid user bob from 198.51.100.8 port 22":                          "bob",
		"Failed password for x user root from 198.51.100.8 port 22 ssh2":      "", // typed by the visitor
		"Connection closed by 198.51.100.8":                                   "",
	} {
		if got := SSHAuthUser(message); got != want {
			t.Errorf("%q: %q, want %q", message, got, want)
		}
	}
	for message, want := range map[string]bool{
		"Connection closed by invalid user bob 198.51.100.8 port 22 [preauth]":                                true,
		"Connection reset by invalid user bob 198.51.100.8 port 22 [preauth]":                                 true,
		"Disconnected from invalid user bob 198.51.100.8 port 22 [preauth]":                                   true,
		"Disconnecting invalid user bob 198.51.100.8 port 22: Too many authentication failures [preauth]":     true,
		"Invalid user bob from 198.51.100.8 port 22":                                                          false,
		"Failed password for invalid user Connection closed by invalid user x from 198.51.100.8 port 22 ssh2": false,
		"Invalid user Connection closed by invalid user from 198.51.100.8 port 22":                            false,
	} {
		if SSHGoodbye(message) != want {
			t.Errorf("%q: not %v", message, want)
		}
	}
	for message, want := range map[string]string{
		"User root from 198.51.100.8 not allowed because not listed in AllowUsers":    "root 198.51.100.8",
		"User bob from 2001:db8::8 not allowed because listed in DenyUsers":           "bob 2001:db8::8",
		"User bob from host.example not allowed because listed in DenyUsers":          "bob ",
		"User bob not allowed because account is locked":                              "bob ",
		"User bob not allowed because shell from 198.51.100.8 port 22 does not exist": "bob ",
	} {
		peer, _ := SSHAuthPeer(message)
		if got := SSHAuthUser(message) + " " + peer; got != want || !IsSSHAuthMessage(message) {
			t.Errorf("%q: %q, want %q", message, got, want)
		}
	}
	for _, daemon := range []string{"sshd", "sshd-session", "sshd-auth"} {
		body, ok := SSHLogMessage("Nov  5 00:00:00 host " + daemon + "[42]: Accepted password for root from 198.51.100.8 port 22 ssh2")
		if !ok {
			t.Fatal("lost daemon", daemon)
		}
		if peer, ok := SSHAuthPeer(body); !ok || peer != "198.51.100.8" {
			t.Fatal("lost ordinary peer")
		}
	}
}
