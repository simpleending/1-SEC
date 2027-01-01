package hostcheck

import (
	"strings"
	"testing"
)

func TestSSHAlgorithmsThatAreNotKnown(t *testing.T) {
	// Debian 12: OpenSSH 9.2 offers sntrup761 only. An old OpenSSH has nothing.
	for name, tt := range map[string]struct {
		change  func(*fake)
		id      string
		status  string
		details string
	}{
		"old OpenSSH is an update, no wrong setting": {func(f *fake) {
			sshd(f, "mlkem768x25519-sha256,", "")
			f.metas["/usr/bin/ssh"] = root(0o755)
			f.runs["/usr/bin/ssh -Q kex"] = answer{out: "curve25519-sha256\n"}
		}, "ssh-quantum-safe", Unknown, "9.9"},
		"no ssh program": {func(f *fake) { sshd(f, "mlkem768x25519-sha256,", "") }, "ssh-quantum-safe", Unknown, "not known"},
		"sntrup761":      {func(f *fake) { sshd(f, "mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com") }, "ssh-quantum-safe", Pass, "no NIST standard"},
		"SHA-1 host key": {func(f *fake) { sshd(f, "rsa-sha2-256", "rsa-sha2-256,ssh-rsa") }, "ssh-old-algorithms", Fail, "ssh-rsa"},
		"files without lists": {func(f *fake) {
			delete(f.runs, "/usr/sbin/sshd -T")
		}, "ssh-old-algorithms", Unknown, "kexalgorithms"},
		"a list that changes the default": {func(f *fake) {
			delete(f.runs, "/usr/sbin/sshd -T")
			f.files["/etc/ssh/sshd_config"] = "KexAlgorithms +diffie-hellman-group1-sha1\n"
		}, "ssh-quantum-safe", Unknown, "not known"},
	} {
		f := linuxGood()
		tt.change(f)
		if r := results(f)[tt.id]; r.Status != tt.status || !strings.Contains(r.Detail, tt.details) {
			t.Errorf("%s: %+v", name, r)
		}
	}
}
