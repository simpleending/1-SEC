package collect

import (
	"regexp"
	"slices"

	"github.com/1sec-project/1sec/internal/core"
)

// The programs that change accounts on Linux write each change to the same log
// as the sign-ins. They come from the "shadow" package, which every common
// distribution uses. Names and folders in the lines cannot hold a quote sign,
// a colon or a line break, so the patterns take the whole line.

// A line that changes nothing here, such as a copy for the "shadow" files, has
// no entry and is not read.
type accountLine struct {
	programs []string
	line     *regexp.Regexp // group names become details
	kind     string
	summary  string
	details  map[string]any
}

var accountLines = []accountLine{
	{[]string{"useradd"}, regexp.MustCompile(`^new user: name=(?P<username>[^,]+), UID=(?P<uid>\d+), GID=\d+, home=[^,]*, shell=(?P<shell>[^,]*)(?:, from=.*)?$`),
		"user_created", "account created", nil},
	{[]string{"useradd", "usermod"}, regexp.MustCompile(`^add '(?P<username>[^']+)' to group '(?P<new_role>[^']+)'$`),
		"role_change", "account added to a group", map[string]any{"role_kind": "linux_group"}},
	{[]string{"gpasswd"}, regexp.MustCompile(`^user (?P<username>\S+) added by (?P<by>\S+) to group (?P<new_role>\S+)$`),
		"role_change", "account added to a group", map[string]any{"role_kind": "linux_group"}},
	{[]string{"usermod", "userdel"}, regexp.MustCompile(`^delete '(?P<username>[^']+)' from group '(?P<old_role>[^']+)'$`),
		"role_change", "account removed from a group", map[string]any{"role_kind": "linux_group", "new_role": "none"}},
	{[]string{"gpasswd"}, regexp.MustCompile(`^user (?P<username>\S+) removed by (?P<by>\S+) from group (?P<old_role>\S+)$`),
		"role_change", "account removed from a group", map[string]any{"role_kind": "linux_group", "new_role": "none"}},
	{[]string{"usermod"}, regexp.MustCompile(`^change user '(?P<username>[^']+)' UID from '(?P<old_uid>\d+)' to '(?P<uid>\d+)'$`),
		"user_updated", "account number changed", map[string]any{"action": "uid"}},
	{[]string{"usermod"}, regexp.MustCompile(`^change user '(?P<username>[^']+)' shell from '(?P<old_shell>[^']*)' to '(?P<shell>[^']*)'$`),
		"user_updated", "account shell changed", map[string]any{"action": "shell"}},
	{[]string{"chsh"}, regexp.MustCompile(`^changed user '(?P<username>[^']+)' shell to '(?P<shell>[^']*)'$`),
		"user_updated", "account shell changed", map[string]any{"action": "shell"}},
	{[]string{"usermod"}, regexp.MustCompile(`^change user name '(?P<old_username>[^']+)' to '(?P<username>[^']+)'$`),
		"user_updated", "account renamed", map[string]any{"action": "rename"}},
	// Without a password a person can still sign in with a key, so this is not
	// the same as a disabled account.
	{[]string{"usermod"}, regexp.MustCompile(`^lock user '(?P<username>[^']+)' password$`),
		"user_updated", "password locked", map[string]any{"action": "lock"}},
	{[]string{"usermod"}, regexp.MustCompile(`^unlock user '(?P<username>[^']+)' password$`),
		"user_updated", "password unlocked", map[string]any{"action": "unlock"}},
	{[]string{"userdel"}, regexp.MustCompile(`^delete user '(?P<username>[^']+)'$`),
		"user_updated", "account deleted", map[string]any{"action": "deleted"}},
	{[]string{"usermod"}, regexp.MustCompile(`^change user '(?P<username>[^']+)' password$`),
		"password_changed", "password changed", nil},
	{[]string{"passwd", "chpasswd"}, regexp.MustCompile(`^pam_unix\((?:passwd|chpasswd):chauthtok\): password changed for (?P<username>\S+)$`),
		"password_changed", "password changed", nil},
}

var accountPrograms = []string{"useradd", "usermod", "userdel", "gpasswd", "passwd", "chpasswd", "chsh"}

// accountEvent reads a line that one of these programs wrote, or returns nil.
func (c *AuthLogCollector) accountEvent(program, message, line string) *core.SecurityEvent {
	for _, known := range accountLines {
		if !slices.Contains(known.programs, program) {
			continue
		}
		found := known.line.FindStringSubmatch(message)
		if found == nil {
			continue
		}
		event := core.NewSecurityEvent(c.tag, known.kind, core.SeverityInfo, known.summary)
		event.Source = "collector:" + c.tag
		event.RawData = []byte(line)
		event.Details[core.LogKind] = "auth"
		event.Details["account_kind"] = "linux"
		for key, value := range known.details {
			event.Details[key] = value
		}
		for i, key := range known.line.SubexpNames() {
			switch {
			case key == "":
			case key == "by": // root is who these programs run as, which names nobody
				if found[i] != "root" {
					event.Details["granted_by"] = found[i]
				}
			case len(found[i]) <= 256:
				event.Details[key] = found[i]
			default:
				return nil
			}
		}
		event.Details["user_id"] = event.Details["username"] // a name is all that the log has
		event.Summary += " user=" + found[known.line.SubexpIndex("username")]
		return event
	}
	return nil
}
