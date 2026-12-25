package core

import (
	"context"
	"slices"
	"testing"

	"github.com/rs/zerolog"
)

func TestDisabledLinuxAccountAlsoRefusesKeys(t *testing.T) {
	const shadow = "root:*:19000:0:99999:7:::\n" +
		"eve:$6$x:19000:0:99999:7:::\n" +
		"temp:$6$x:19000:0:99999:7::20500:\n" +
		"ours:!$6$x:19000:0:99999:7::2:\n" +
		"keys:!:19000:0:99999:7:::\n" +
		"keysoff:!:19000:0:99999:7::3:\n" +
		"locked:!$6$x:19000:0:99999:7::1:\n"
	for _, c := range []struct {
		user    string
		disable bool
		args    []string
		whole   bool
	}{
		{"eve", true, []string{"-L", "-e", "2", "eve"}, true},
		{"eve", false, []string{"-U", "eve"}, true},
		{"temp", true, []string{"-L", "temp"}, false}, // the owner's date stays
		{"temp", false, []string{"-U", "temp"}, true},
		{"ours", true, []string{"-L", "ours"}, true}, // a second alert
		{"ours", false, []string{"-U", "-e", "", "ours"}, true},
		{"keys", true, []string{"-e", "3", "keys"}, true}, // signs in with keys only
		{"keysoff", true, []string{"-e", "3", "keysoff"}, true},
		{"keysoff", false, []string{"-e", "", "keysoff"}, true}, // the password stays locked
		{"locked", true, nil, false},                            // by the owner; there is nothing to roll back
		{"nobody-here", true, []string{"-L", "nobody-here"}, false},
	} {
		if args, whole := usermodArgs(shadow, c.user, c.disable); !slices.Equal(args, c.args) || whole != c.whole {
			t.Errorf("%s, disable %v: %q, whole %v", c.user, c.disable, args, whole)
		}
	}
	if args, whole := usermodArgs("", "eve", true); whole || !slices.Equal(args, []string{"-L", "eve"}) {
		t.Error("without the account data the message must not promise more than a locked password:", args, whole)
	}
}

func TestDropReportsOnlyClosedConnections(t *testing.T) {
	header := "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	for output, want := range map[string]int{"": 0, header: 0, header + "tcp ESTAB 0 0 10.0.0.1:22 203.0.113.9:50000\ntcp ESTAB 0 0 10.0.0.1:22 203.0.113.9:50002\n": 2} {
		if got := closedConnections(output); got != want {
			t.Errorf("%q: %d, want %d", output, got, want)
		}
	}
}

func TestLinuxBlockCoversContainersAndEndsCompletely(t *testing.T) {
	const ip, inside = "198.51.100.7", "198.51.100.7 for containers"
	fw := &countingFirewall{rules: map[string]int{}}
	e := &BlockIPExecutor{goos: "linux", run: fw.run}
	for range 2 { // the second one must not stack rules
		if err := blockFor(e, ip, "1h"); err != nil {
			t.Fatal(err)
		}
	}
	if fw.count(ip) != 1 || fw.count(inside) != 1 {
		t.Fatalf("rules: %v", fw.rules)
	}
	if err := removeBlock("linux", fw.run, ip, zerolog.Nop()); err != nil || fw.count(ip) != 0 || fw.count(inside) != 0 {
		t.Fatalf("err %v, rules left: %v", err, fw.rules)
	}
	fw.rules[inside] = 1 // only one of the two is left
	if err := removeBlock("linux", fw.run, ip, zerolog.Nop()); err != nil || fw.count(inside) != 0 {
		t.Fatalf("err %v, rules left: %v", err, fw.rules)
	}
	stuck := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "-D" && args[1] == "FORWARD" {
			return nil, exitStatus(4)
		}
		return fw.run(ctx, name, args...)
	}
	fw.rules[inside] = 1
	if err := removeBlock("linux", stuck, ip, zerolog.Nop()); err == nil {
		t.Error("a rule that stays must be reported")
	}
}
