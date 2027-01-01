package hostcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/1sec-project/1sec/internal/accounts"
)

func testAdminGroup(name string) bool { return name == "sudo" || name == "docker" }

func questions(t *testing.T, list []accounts.Account) string {
	t.Helper()
	accounts.Review(list, nil, time.Now())
	var lines []string
	for _, a := range list {
		lines = append(lines, a.Name+": "+strings.Join(a.Questions, " "))
	}
	return strings.Join(lines, "\n")
}

func TestLinuxAccounts(t *testing.T) {
	days := func(ago int) string { return fmt.Sprint(time.Now().AddDate(0, 0, -ago).Unix() / 86400) }
	stamp := func(ago int) string { return time.Now().AddDate(0, 0, -ago).Format("Mon Jan _2 15:04:05 -0700 2006") }
	f := &fake{os: "linux", files: map[string]string{
		"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/usr/sbin/nologin\npostgres:x:113:120::/var/lib/postgresql:/bin/bash\n" +
			"ana:x:1000:1000:Ana:/home/ana:/bin/bash\nbo:x:1001:1001::/home/bo:/bin/zsh\ncy:x:1002:1002::/home/cy:/bin/bash\ndee:x:1003:1003::/home/dee:/bin/bash\n" +
			"eve:x:1004:1004::/home/eve:/usr/sbin/nologin\nfay:x:1005:998::/home/fay:/bin/bash\nnew:x:1006:1006::/home/new:/bin/bash\nnobody:x:65534:65534::/:/usr/sbin/nologin\n",
		"/etc/group": "root:x:0:\nsudo:x:27:ana\ndocker:x:998:\nana:x:1000:\n",
		"/etc/shadow": "root:*:19000:0:99999:7:::\nana:$y$a:" + days(500) + ":0:99999:7:::\nbo:$y$b:" + days(40) + ":0:90:7:::\ncy:!$y$c:" + days(900) + ":0:99999:7:::\n" +
			"dee:$y$d:" + days(60) + ":0:99999:7::" + days(3) + ":\nfay:$y$f:" + days(50) + ":0:99999:7:::\nnew:$y$n:" + days(1) + ":0:99999:7:::\n",
		"/etc/sudoers":            "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n",
		"/etc/sudoers.d/90-cloud": "# made by the installer\nbo ALL=(ALL) NOPASSWD:ALL\n",
		"/usr/bin/lastlog":        "",
	}, runs: map[string]answer{"/usr/bin/lastlog": {out: "Username         Port     From             Latest\n" +
		"root                                       **Never logged in**\n" +
		"ana              pts/0    192.0.2.9        " + stamp(2) + "\n" +
		"bo               pts/0    2001:db8::1      " + stamp(200) + "\n" +
		"cy                                         **Never logged in**\ndee                                        **Never logged in**\n" +
		"fay                                        **Never logged in**\nnew                                        **Never logged in**\n"}}}
	list, notes, err := Accounts(context.Background(), f.env(), testAdminGroup)
	if err != nil || len(notes) != 0 {
		t.Fatal(notes, err)
	}
	want := `ana: administrator password_older_than_a_year administrator_password_never_expires
fay: administrator never_used administrator_password_never_expires
bo: administrator unused_90_days
root: administrator never_used
cy: never_used
dee: 
eve: 
new: 
postgres: `
	if got := questions(t, list); got != want {
		t.Errorf("got\n%s", got)
	}

	// Without rights, nothing may look clean.
	poor := f.clone()
	for _, name := range []string{"/etc/shadow", "/usr/bin/lastlog"} {
		delete(poor.files, name)
	}
	list, notes, err = Accounts(context.Background(), poor.env(), testAdminGroup)
	if err != nil || len(notes) != 2 {
		t.Fatal(notes, err)
	}
	for _, a := range list {
		if a.Name == "bo" && (a.Enabled != nil || a.PasswordChanged != nil || a.Used != nil || a.SecondFactor != nil) {
			t.Errorf("unknown facts are told: %+v", a)
		}
	}

	// A record in which nobody ever signed in records nothing.
	empty := f.clone()
	empty.runs["/usr/bin/lastlog"] = answer{out: "Username Port From Latest\nana **Never logged in**\n"}
	list, notes, _ = Accounts(context.Background(), empty.env(), testAdminGroup)
	if len(notes) != 1 || strings.Contains(questions(t, list), "never_used") {
		t.Errorf("%v %s", notes, questions(t, list))
	}
}

func TestMacAccounts(t *testing.T) {
	f := &fake{os: "darwin", files: map[string]string{"/usr/bin/dscl": ""}, runs: map[string]answer{
		"/usr/bin/dscl . -list /Users UniqueID":               {out: "_www      70\nana   501\nbo  502\nnobody -2\nroot 0\n"},
		"/usr/bin/dscl . -read /Groups/admin GroupMembership": {out: "GroupMembership: root ana\n"},
	}}
	list, _, err := Accounts(context.Background(), f.env(), testAdminGroup)
	if got := questions(t, list); err != nil || got != "ana: administrator\nroot: administrator\nbo: " {
		t.Errorf("%s %v", got, err)
	}
}

func TestWindowsAccounts(t *testing.T) {
	f := &fake{os: "windows"}
	env := f.env()
	env.AccountDetails = func() ([]AccountDetail, error) {
		return []AccountDetail{
			{Account: Account{Name: "Administrator", RID: 500, Disabled: true}, Admin: true, NeverExpires: true},
			{Account: Account{Name: "ana"}, Admin: true, NeverExpires: true, PasswordAge: 400 * 24 * time.Hour, LastLogon: time.Now(), Logons: 7},
			{Account: Account{Name: "old"}, PasswordAge: 50 * 24 * time.Hour, LastLogon: time.Now().AddDate(0, 0, -100), Logons: 2},
			{Account: Account{Name: "svc"}, PasswordAge: 50 * 24 * time.Hour},
			{Account: Account{Name: "unsure"}, Logons: ^uint32(0)},
		}, nil
	}
	list, _, err := Accounts(context.Background(), env, testAdminGroup)
	want := `ana: administrator password_older_than_a_year administrator_password_never_expires
old: unused_90_days
svc: never_used
Administrator: 
unsure: `
	if got := questions(t, list); err != nil || got != want {
		t.Errorf("%s %v", got, err)
	}
}

// The real list of this computer, read only.
func TestAccountsOfThisComputer(t *testing.T) {
	if !Supported(runtime.GOOS) {
		t.Skip()
	}
	list, notes, err := Accounts(context.Background(), System(), testAdminGroup)
	if err != nil || len(list) == 0 {
		t.Fatal(list, notes, err)
	}
	if _, err := json.Marshal(list); err != nil {
		t.Fatal(err)
	}
}
