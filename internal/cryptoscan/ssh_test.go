package cryptoscan

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func kexInit(lists ...string) []byte {
	body := append([]byte{20}, make([]byte, 16)...)
	for _, l := range lists {
		body = binary.BigEndian.AppendUint32(body, uint32(len(l)))
		body = append(body, l...)
	}
	body = append(body, make([]byte, 5)...)
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(body)+6))
	packet = append(append(packet, 6), body...)
	return append(packet, make([]byte, 6)...)
}

func sshServer(t *testing.T, greeting string, packet []byte) Target {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(c, greeting)
			_, _ = c.Write(packet)
			_, _ = readLine(c)
			_ = c.Close()
		}
	}()
	return Target{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
}

const (
	newKex     = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ext-info-s,kex-strict-s-v00@openssh.com"
	newKeys    = "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519"
	newCiphers = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr"
	newMACs    = "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha1-etm@openssh.com,hmac-sha1"
)

func TestSSHServers(t *testing.T) {
	for _, tt := range []struct {
		name, banner string
		lists        []string
		want         map[string]string
		old          string
	}{
		{"OpenSSH 10", "SSH-2.0-OpenSSH_10.2\r\n", []string{newKex, newKeys, newCiphers, newCiphers, newMACs, newMACs, "none", "none", "", ""},
			map[string]string{"ssh-version-1": Pass, "ssh-old-algorithms": Pass, "ssh-hybrid-exchange": Pass}, ""},
		{"OpenSSH 8.4", "SSH-2.0-OpenSSH_8.4p1 Debian-5\r\n", []string{"curve25519-sha256,diffie-hellman-group14-sha256", "rsa-sha2-512,rsa-sha2-256,ssh-rsa,ssh-ed25519", newCiphers, newCiphers, newMACs, newMACs, "none", "none", "", ""},
			map[string]string{"ssh-old-algorithms": "fail low", "ssh-hybrid-exchange": "fail low"}, "ssh-rsa"},
		{"only sntrup", "SSH-2.0-OpenSSH_9.6\r\n", []string{"sntrup761x25519-sha512@openssh.com,curve25519-sha256", newKeys, newCiphers, newCiphers, newMACs, newMACs, "none", "none", "", ""},
			map[string]string{"ssh-hybrid-exchange": Pass}, ""},
		{"a switch", "hello\r\nSSH-1.99-Cisco-1.25\r\n", []string{"diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1", "ssh-dss", "aes128-cbc,3des-cbc", "arcfour", "hmac-md5", "hmac-sha1", "none", "none", "", ""},
			map[string]string{"ssh-version-1": "fail high", "ssh-old-algorithms": "fail medium", "ssh-hybrid-exchange": "fail low"},
			"diffie-hellman-group1-sha1, diffie-hellman-group-exchange-sha1, ssh-dss, 3des-cbc, arcfour, hmac-md5"},
	} {
		r := ScanSSH(context.Background(), sshServer(t, tt.banner, kexInit(tt.lists...)))
		want(t, r, tt.want)
		if d := status(r, "ssh-old-algorithms").Detail; tt.old != "" && !strings.HasSuffix(d, "offers "+tt.old) {
			t.Errorf("%s: %s", tt.name, d)
		}
		for _, a := range r.Algorithms {
			if strings.HasPrefix(a.Name, "kex-strict") {
				t.Error("a marker was listed as an algorithm")
			}
		}
	}
}

func TestSSHBadAnswers(t *testing.T) {
	good := kexInit(newKex, newKeys, newCiphers, newCiphers, newMACs, newMACs, "none", "none", "", "")
	long := append([]byte{}, good...)
	binary.BigEndian.PutUint32(long, 1<<30)
	lying := append([]byte{}, good...)
	binary.BigEndian.PutUint32(lying[22:], 1<<31) // length of the first list
	other := append([]byte{}, good...)
	other[5] = 1 // a disconnect message
	for name, server := range map[string]Target{
		"no ssh":       sshServer(t, strings.Repeat("HTTP/1.1 400 no\r\n", 40), nil),
		"cut off":      sshServer(t, "SSH-2.0-x\r\n", good[:40]),
		"too long":     sshServer(t, "SSH-2.0-x\r\n", long),
		"lying length": sshServer(t, "SSH-2.0-x\r\n", lying),
		"other":        sshServer(t, "SSH-2.0-x\r\n", other),
		"tiny":         sshServer(t, "SSH-2.0-x\r\n", []byte{0, 0, 0, 1, 200, 20}),
	} {
		r := ScanSSH(context.Background(), server)
		if p, f, u := r.Count(); p != 0 || f != 0 || u != 1 {
			t.Errorf("%s: %+v", name, r.Findings)
		}
	}
	r := ScanSSH(context.Background(), sshServer(t, "SSH-1.5-old\r\n", nil))
	want(t, r, map[string]string{"ssh-version-1": "fail high"})
}

func FuzzSSHOffer(f *testing.F) {
	f.Add([]byte("SSH-2.0-x\r\n"), kexInit(newKex, newKeys, newCiphers, newCiphers, newMACs, newMACs))
	f.Fuzz(func(t *testing.T, greeting, packet []byte) {
		_, _ = readSSHOffer(struct {
			io.Reader
			io.Writer
		}{io.MultiReader(strings.NewReader(string(greeting)), strings.NewReader(string(packet))), io.Discard})
	})
}
