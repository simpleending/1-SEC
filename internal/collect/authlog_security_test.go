package collect

import (
	"fmt"
	"testing"
)

func TestRefusedAccountCountsOncePerTry(t *testing.T) {
	c := NewAuthLogCollector("", "")
	count := func(pid int, messages ...string) (n int) {
		for _, message := range messages {
			if e := c.parseLine(fmt.Sprintf("Nov  5 00:00:00 host sshd[%d]: %s", pid, message)); e != nil && e.Type == "auth_failure" {
				n++
			}
		}
		return n
	}
	const refused, password = "User bob from 198.51.100.8 not allowed because listed in DenyUsers", "Failed password for invalid user bob from 198.51.100.8 port 50000 ssh2"
	for name, got := range map[string][2]int{
		"without a password":         {count(1, refused), 1},
		"one password":               {count(2, refused, password), 1},
		"three passwords":            {count(3, refused, password, password, password), 3},
		"another connection":         {count(4, refused) + count(5, password), 2},
		"the address is only a name": {count(6, "User bob from host.example not allowed because listed in DenyUsers", password), 2},
		"an unknown account":         {count(7, password), 1},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: %d failures, want %d", name, got[0], got[1])
		}
	}
}

func TestAuthLogPeerCannotComeFromUsername(t *testing.T) {
	c := NewAuthLogCollector("", "")
	for _, peer := range []string{"198.51.100.8", "2001:db8::8"} {
		for _, username := range []string{"from 192.0.2.99", "src 192.0.2.99"} {
			line := "Nov  5 00:00:00 host sshd[42]: Failed password for invalid user " + username + " from " + peer + " port 50000 ssh2"
			e := c.parseLine(line)
			if e == nil || e.SourceIP != peer {
				t.Fatalf("username changed peer in %q: %+v", line, e)
			}
		}
	}
	if e := c.parseLine("Nov  5 00:00:00 host sshd[42]: Connection closed by invalid user bob 198.51.100.8 port 50000 [preauth]"); e != nil {
		t.Errorf("the end of a connection is no second try: %+v", e)
	}
	if e := c.parseLine("Nov  5 00:00:00 host sshd[42]: User bob from 198.51.100.8 not allowed because listed in DenyUsers"); e == nil || e.Type != "auth_failure" || e.SourceIP != "198.51.100.8" || e.Details["username"] != "bob" {
		t.Errorf("a refused account: %+v", e)
	}
	e := c.parseLine("sshd[42]: Failed password for invalid user from 192.0.2.99 port 22 ssh2 from 2001:db8::8 port 50000 ssh2")
	if e == nil || e.SourceIP != "" {
		t.Fatalf("ambiguous peer was assigned: %+v", e)
	}
}
