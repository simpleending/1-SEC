package collect

import (
	"encoding/json"
	"os/user"
	"path"
	"regexp"
	"slices"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// journalServer is a server whose sign-ins the journal can hold.
type journalServer struct {
	programs []string       // names of its program file, which are also the names in _COMM
	folders  *regexp.Regexp // the folder of the file, which only an administrator can write to
	accounts []string       // who it runs as, besides root
	says     *regexp.Regexp // the name it gives to syslog
}

var (
	journalServerDirs = regexp.MustCompile(`^(?:/usr(?:/local)?)?/s?bin$|^/usr/libexec$`)
	// The keys are core.JournalPrograms.
	journalServers = map[string]journalServer{
		"postfix": {programs: []string{"smtpd"}, accounts: []string{"postfix"}, says: regexp.MustCompile(`^postfix`),
			folders: regexp.MustCompile(`^/usr/(?:lib|lib64|libexec)/postfix(?:/s?bin)?$`)},
		"dovecot": {programs: []string{"log"}, says: regexp.MustCompile(`^dovecot$`),
			folders: regexp.MustCompile(`^/usr/(?:lib|lib64|libexec)/dovecot$`)},
		"postgresql": {programs: []string{"postgres"}, accounts: []string{"postgres"}, says: regexp.MustCompile(`^postgres`),
			folders: regexp.MustCompile(`^/usr/bin$|^/usr/(?:lib|lib64)/postgresql/?[0-9.]*/bin$|^/usr/pgsql-[0-9.]+/bin$`)},
		"mysql": {programs: []string{"mariadbd", "mysqld"}, accounts: []string{"mysql"}, folders: journalServerDirs,
			says: regexp.MustCompile(`^(?:mysql|mariadb)d?$`)},
		"openvpn": {programs: []string{"openvpn"}, accounts: []string{"openvpn", "nobody"}, folders: journalServerDirs,
			says: regexp.MustCompile(`^(?:openvpn|ovpn-.*)$`)},
		"vsftpd":  {programs: []string{"vsftpd"}, folders: journalServerDirs, says: regexp.MustCompile(`^vsftpd$`)},
		"proftpd": {programs: []string{"proftpd"}, folders: journalServerDirs, says: regexp.MustCompile(`^proftpd$`)},
	}
)

// readServers adds servers that do not write their sign-ins for auth.log.
func (c *JournalCollector) readServers(names []string) {
	byComm := map[string]journalServer{}
	var wanted []string
	for _, name := range names {
		for _, program := range journalServers[name].programs {
			byComm[program] = journalServers[name]
			wanted = append(wanted, "_COMM="+program)
		}
	}
	if len(wanted) == 0 {
		return
	}
	c.matches = append(append(slices.Clone(c.matches), "+"), wanted...)
	accounts, signIns := map[string]string{}, c.read
	runsAs := func(server journalServer, uid string) bool {
		return uid == "0" || uid != "" && slices.ContainsFunc(server.accounts, func(name string) bool {
			if accounts[name] == "" { // asked again until the account is there
				if account, err := user.Lookup(name); err == nil {
					accounts[name] = account.Uid
				}
			}
			return accounts[name] == uid
		})
	}
	c.read = func(fields map[string]json.RawMessage) (*core.SecurityEvent, time.Time, string) {
		comm := journalText(fields, "_COMM")
		server, known := byComm[comm]
		if !known {
			return signIns(fields)
		}
		says, exe := journalText(fields, "SYSLOG_IDENTIFIER"), journalExe(fields)
		if path.Base(exe) != comm || !server.folders.MatchString(path.Dir(exe)) || !runsAs(server, journalText(fields, "_UID")) {
			if server.says.MatchString(says) {
				return nil, time.Time{}, says
			}
			return nil, time.Time{}, ""
		}
		message, whole := journalMessage(fields)
		if !whole {
			return nil, time.Time{}, says
		}
		c.nothing = true
		unit, at := journalText(fields, "_SYSTEMD_UNIT"), journalTime(fields)
		var signIn core.LoggedSignIn
		var found bool
		if journalText(fields, "_TRANSPORT") == "stdout" { // as in the log file of the server
			signIn, found, known = c.parser.servers.ReadLine(unit, message)
		} else {
			known = false
		}
		if !known {
			signIn, found, _ = c.parser.servers.Read(unit, says, journalText(fields, "_PID"), message)
		}
		if !found {
			return nil, at, ""
		}
		return c.parser.serverEvent(signIn, true, journalLine(fields, says, message, at)), at, ""
	}
}
