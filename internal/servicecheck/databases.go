package servicecheck

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ── PostgreSQL ───────────────────────────────────────────────────────────────

func checkPostgres(v *server) {
	settings := map[string]string{}
	v.postgresFile(v.main, settings, 0)
	// ALTER SYSTEM writes here, and this file wins.
	folder := settings["data_directory"]
	if folder == "" {
		folder = path.Dir(v.main)
	}
	if auto := path.Join(folder, "postgresql.auto.conf"); v.exists(auto) {
		v.postgresFile(auto, settings, 0)
	}
	hba := settings["hba_file"]
	if hba == "" {
		hba = path.Join(path.Dir(v.main), "pg_hba.conf")
	}
	rules := v.hbaFile(full(path.Dir(v.main), hba), 0)

	outside := false
	for address := range strings.SplitSeq(settings["listen_addresses"], ",") { // not set: localhost
		outside = outside || strings.TrimSpace(address) != "" && !onlyHere(address)
	}
	var open, wide, weak, plain []string
	form := ""                  // why the form of new passwords is not known
	closed := map[string]bool{} // kinds of connection that a rule before refuses completely
	for _, r := range rules {
		local := r.kind == "local"
		if closed[r.kind] || closed["host"] && !local || r.reach == reachSome && !outside {
			continue
		}
		where := fmt.Sprintf("%s line %d", r.file, r.line)
		if r.method == "reject" {
			if r.everybody && (local || r.reach == reachAll) {
				closed[r.kind] = true
			}
			continue
		}
		far := !local && r.reach != reachHere && outside
		switch {
		case r.method == "trust":
			open = append(open, where+" lets "+r.who+" in without a password")
		case r.method == "ident" && far:
			open = append(open, where+" believes the name that the other computer says (ident)")
		}
		if far && r.method == "password" && r.kind != "hostssl" {
			weak = append(weak, where+" takes the password unencrypted")
		}
		if far && r.reach == reachAll {
			wide = append(wide, where+" lets every address try")
		}
		if far && r.kind != "hostssl" && r.kind != "hostgssenc" {
			plain = append(plain, where+" also takes connections without TLS")
		}
	}
	switch strings.ToLower(settings["password_encryption"]) {
	case "md5", "on", "true", "yes", "1":
		weak = append(weak, "password_encryption is "+settings["password_encryption"]+", so new passwords are kept in the weak MD5 form")
	case "":
		if version, err := v.postgresVersion(folder); err != nil {
			form = "password_encryption is not set. PostgreSQL before 14 then keeps new passwords as MD5, and its version is not known: " + path.Join(folder, "PG_VERSION") + ": " + reason(err)
		} else if version < 14 {
			weak = append(weak, v.absent(fmt.Sprintf("password_encryption is not set, and PostgreSQL %d then keeps new passwords in the weak MD5 form", version))...)
		}
	}
	const reload = " Then reload PostgreSQL."
	const keptTitle = "Passwords are sent and kept in a safe form"
	if len(rules) == 0 {
		v.unknown("postgres_sign_in", "Everybody needs a password or certificate", "no rule for connections was read: "+list(v.blind))
	} else {
		v.judge("postgres_sign_in", "Everybody needs a password or certificate", "Use scram-sha-256 in pg_hba.conf, or peer for local connections."+reload, open, "no rule lets somebody in without proof")
		if form != "" && len(weak)+len(v.blind) == 0 {
			v.unknown("postgres_passwords", keptTitle, form)
		} else {
			v.judge("postgres_passwords", keptTitle, "Use scram-sha-256 in pg_hba.conf and for password_encryption, and set the passwords again."+reload, weak, "no rule sends a password openly")
		}
	}
	const reachTitle, tlsTitle = "Not every address may try to sign in", "Connections from other computers are encrypted"
	if !outside {
		v.judge("postgres_addresses", reachTitle, "", nil, "it takes connections from this computer only")
		v.judge("postgres_tls", tlsTitle, "", nil, "it takes connections from this computer only")
	} else if len(rules) > 0 {
		v.judge("postgres_addresses", reachTitle, "In pg_hba.conf, name the networks of your programs in place of all or 0.0.0.0/0."+reload, wide, "the rules name the addresses")
		if !isOn(settings["ssl"]) {
			plain = v.absent("ssl is off")
		}
		v.judge("postgres_tls", tlsTitle, "Set ssl = on with a certificate, and write hostssl in place of host in pg_hba.conf."+reload, plain, "all rules for other computers ask for it")
	}
	var silent []string
	if value := strings.ToLower(settings["log_connections"]); value == "" || value == "off" || value == "false" || value == "no" || value == "0" {
		silent = v.absent("log_connections is off, so nobody sees who signed in")
	}
	v.judge("postgres_log", "Sign-ins are written to the log", "Set log_connections = on."+reload, silent, "log_connections is on")
}

func (v *server) postgresVersion(folder string) (int, error) {
	text, err := v.open(path.Join(folder, "PG_VERSION"))
	if err != nil {
		return 0, err
	}
	major, _, _ := strings.Cut(strings.TrimSpace(text), ".")
	return strconv.Atoi(major)
}

func (v *server) exists(name string) bool {
	_, err := v.disk.resolve(name)
	return err == nil || !errors.Is(err, fs.ErrNotExist)
}

// postgresFile reads name = value. The last value of a name wins.
func (v *server) postgresFile(name string, settings map[string]string, depth int) {
	text, err := v.open(name)
	if err != nil || depth > maxDepth {
		v.miss(name, orDepth(err))
		return
	}
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		end := strings.IndexFunc(line, func(r rune) bool { return r == '=' || r == ' ' || r == '\t' || r == '#' })
		if end < 1 {
			continue
		}
		key := strings.ToLower(line[:end])
		value := postgresValue(strings.TrimPrefix(strings.TrimLeft(line[end:], " \t"), "="))
		switch key {
		case "include", "include_if_exists":
			file := full(path.Dir(name), value)
			if key == "include" || v.exists(file) {
				v.postgresFile(file, settings, depth+1)
			}
		case "include_dir":
			folder := full(path.Dir(name), value)
			files, err := v.disk.glob(path.Join(folder, "*.conf"))
			if err != nil {
				v.miss(folder, err)
			}
			for _, file := range files {
				v.postgresFile(file, settings, depth+1)
			}
		default:
			settings[key] = value
		}
	}
}

func orDepth(err error) error {
	if err == nil {
		return errors.New("too many files that name other files")
	}
	return err
}

func postgresValue(text string) string {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "'") {
		if cut := strings.IndexAny(text, "# \t"); cut >= 0 {
			text = text[:cut]
		}
		return text
	}
	var out strings.Builder
	for i := 1; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\'' && i+1 < len(text) && text[i+1] == '\'', c == '\\' && i+1 < len(text):
			i++
			out.WriteByte(text[i])
		case c == '\'':
			return out.String()
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}

const (
	reachHere = iota // this computer
	reachSome
	reachAll
)

// hbaRule is one line of pg_hba.conf that lets connections in or refuses them.
type hbaRule struct {
	file, kind, who, method string
	line, reach             int
	everybody               bool // all databases and all users
}

func (v *server) hbaFile(name string, depth int) (rules []hbaRule) {
	text, err := v.open(name)
	if err != nil || depth > maxDepth {
		v.miss(name, orDepth(err))
		return nil
	}
	number, start := 0, 0
	var whole strings.Builder
	for line := range strings.Lines(text) {
		number++
		if whole.Len() == 0 {
			start = number
		}
		line = strings.TrimRight(line, "\r\n")
		if before, ok := strings.CutSuffix(line, `\`); ok { // goes on in the next line
			whole.WriteString(before + " ")
			continue
		}
		fields := hbaFields(whole.String() + line)
		whole.Reset()
		if len(fields) == 0 {
			continue
		}
		folder := path.Dir(name)
		switch kind := strings.ToLower(fields[0]); kind {
		case "include", "include_if_exists", "include_dir":
			if len(fields) < 2 {
				continue
			}
			target := full(folder, fields[1])
			files := []string{target}
			if kind == "include_dir" {
				if files, err = v.disk.glob(path.Join(target, "*.conf")); err != nil {
					v.miss(target, err)
				}
			} else if kind == "include_if_exists" && !v.exists(target) {
				files = nil
			}
			for _, file := range files {
				rules = append(rules, v.hbaFile(file, depth+1)...)
			}
		case "local", "host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc":
			r := hbaRule{file: path.Base(name), line: start, kind: kind}
			method := 3
			if kind != "local" {
				if method = 4; len(fields) > 5 && !strings.Contains(fields[3], "/") {
					if _, err := netip.ParseAddr(fields[4]); err == nil {
						method = 5 // the mask stands in its own column
						r.reach = hbaReach(fields[3], fields[4])
					}
				}
				if method == 4 && len(fields) > 4 {
					r.reach = hbaReach(fields[3], "")
				}
			}
			if len(fields) <= method {
				continue // PostgreSQL refuses to start with such a line
			}
			r.method = strings.ToLower(fields[method])
			r.everybody = fields[1] == "all" && fields[2] == "all"
			r.who = "the user " + fields[2]
			if fields[2] == "all" {
				r.who = "every user"
			}
			rules = append(rules, r)
		}
	}
	return rules
}

func hbaReach(address, mask string) int {
	switch strings.ToLower(address) {
	case "all":
		return reachAll
	case "samehost", "localhost":
		return reachHere
	}
	if network, err := netip.ParsePrefix(address); err == nil {
		switch {
		case network.Bits() == 0:
			return reachAll
		case network.Addr().IsLoopback():
			return reachHere
		}
	} else if addr, err := netip.ParseAddr(address); err == nil {
		if m, err := netip.ParseAddr(mask); err == nil && m.IsUnspecified() {
			return reachAll
		}
		if addr.IsLoopback() {
			return reachHere
		}
	}
	return reachSome
}

// hbaFields splits a line at spaces. Quotes keep a name together, and a comma
// joins the names before and after it.
func hbaFields(line string) (fields []string) {
	var field strings.Builder
	quoted, begun, ended := false, false, false
	for _, r := range line {
		if (r == ' ' || r == '\t') && !quoted {
			ended = begun && !strings.HasSuffix(field.String(), ",")
			continue
		}
		if ended && r != ',' && r != '#' {
			fields = append(fields, field.String())
			field.Reset()
			begun = false
		}
		ended = false
		switch {
		case r == '"':
			quoted, begun = !quoted, true
		case r == '#' && !quoted:
			if begun {
				fields = append(fields, field.String())
			}
			return fields
		default:
			field.WriteRune(r)
			begun = true
		}
	}
	if begun {
		fields = append(fields, field.String())
	}
	return fields
}

// ── MySQL and MariaDB ────────────────────────────────────────────────────────

func checkMySQL(v *server) {
	settings := map[string]string{}
	// One server reads both files, in this order.
	const before, after = "/etc/my.cnf", "/etc/mysql/my.cnf"
	if v.main == after && v.exists(before) {
		return
	}
	found := v.mysqlFile(v.main, settings, 0)
	// The MariaDB of Red Hat and Fedora does not read the second one.
	if _, err := v.disk.resolve("/usr/libexec/mariadbd"); v.main == before && v.exists(after) && err != nil {
		found = v.mysqlFile(after, settings, 0) || found
	}
	if !found && len(v.blind) == 0 {
		return // settings of client programs only
	}
	maker := v.mysqlMaker()
	if maker != "MariaDB" && !isOff(settings["persisted_globals_load"]) {
		v.mysqlPersisted(path.Join(cmp.Or(settings["datadir"], "/var/lib/mysql"), "mysqld-auto.cnf"), settings)
	}
	var open, files []string
	if value, set := settings["skip_grant_tables"]; set && (value == "" || isOn(value)) {
		open = append(open, "skip_grant_tables lets everybody in with all rights")
	}
	if value, set := settings["local_infile"]; set && (value == "" || isOn(value)) {
		files = append(files, "local_infile lets a statement read files of the client")
	}
	if value, set := settings["secure_file_priv"]; set && value == "" {
		files = append(files, "secure_file_priv is empty, so an account with the right FILE can read and write everywhere")
	}
	_, localSet := settings["local_infile"]
	_, folderSet := settings["secure_file_priv"]
	if maker == "MariaDB" && !localSet {
		files = append(files, v.absent("local_infile is not set, and MariaDB then lets a statement read files of the client")...)
	}
	if maker == "MariaDB" && !folderSet {
		files = append(files, v.absent("secure_file_priv is not set, and MariaDB then lets an account with the right FILE read and write everywhere")...)
	}
	// MySQL 8 keeps its own tables in mysql.ibd, and 5.7 does not.
	data := cmp.Or(settings["datadir"], "/var/lib/mysql")
	old := v.exists(path.Join(data, "ibdata1")) && !v.exists(path.Join(data, "mysql.ibd"))
	alone, second := false, false
	if value, set := settings["skip_networking"]; set && (value == "" || isOn(value)) {
		alone = true
	} else if addresses := settings["bind_address"]; addresses != "" {
		alone = true
		for address := range strings.SplitSeq(addresses, ",") {
			alone = alone && onlyHere(address)
		}
		// MySQL 8 has a second door, and bind_address does not count for it.
		if x := settings["mysqlx_bind_address"]; alone && maker == "MySQL" && !old && !isOff(settings["mysqlx"]) && settings["skip_mysqlx"] == "" {
			for address := range strings.SplitSeq(cmp.Or(x, "*"), ",") {
				second = second || !onlyHere(address)
			}
			alone = !second
		}
	}
	if len(open) > 0 && maker == "MySQL" && !old {
		alone = true // MySQL 8 then takes no connection from the network
	}
	const restart = " Then restart the server."
	v.judge("mysql_sign_in", "The sign-in is not switched off", "Remove skip_grant_tables."+restart, open, "skip_grant_tables is not set. An account without a password is not seen here")
	const tlsTitle = "Connections from other computers are encrypted"
	switch value, set := settings["require_secure_transport"]; {
	case alone:
		v.judge("mysql_tls", tlsTitle, "", nil, "it takes connections from this computer only")
	case set && (value == "" || isOn(value)):
		v.judge("mysql_tls", tlsTitle, "", nil, "require_secure_transport is on")
	case second:
		v.judge("mysql_tls", tlsTitle, "Set mysqlx_bind_address = 127.0.0.1 or mysqlx = OFF. When other computers need it, set require_secure_transport = ON."+restart,
			v.absent("bind_address does not count for the X protocol of MySQL 8, so other computers can connect to port 33060 without TLS"), "")
	default:
		v.judge("mysql_tls", tlsTitle, "Set require_secure_transport = ON, or bind_address = 127.0.0.1 when only this computer needs the database."+restart,
			v.absent("other computers can connect without TLS, because require_secure_transport is not on"), "")
	}
	const filesTitle = "Statements cannot read or write any file"
	if maker == "" && len(files)+len(v.blind) == 0 && !(localSet && folderSet) {
		v.unknown("mysql_files", filesTitle, "local_infile and secure_file_priv are not both set. MariaDB then allows this and MySQL does not, and neither program was found")
		return
	}
	v.judge("mysql_files", filesTitle, "Set local_infile = 0, and secure_file_priv to NULL or one folder."+restart, files, "the settings name no such way")
}

// mysqlMaker tells MariaDB from MySQL by the program, because their defaults
// differ. It is empty when none is there, as in a folder with settings only.
func (v *server) mysqlMaker() string {
	found := func(names ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool { _, err := v.disk.resolve(name); return err == nil })
	}
	switch {
	case found("/usr/sbin/mariadbd", "/usr/libexec/mariadbd", "/usr/bin/mariadbd", "/usr/share/mariadb", "/opt/homebrew/opt/mariadb", "/usr/local/opt/mariadb"):
		return "MariaDB"
	case found("/usr/sbin/mysqld", "/usr/libexec/mysqld", "/usr/bin/mysqld", "/opt/homebrew/opt/mysql", "/usr/local/opt/mysql"):
		return "MySQL"
	}
	return ""
}

// mysqlPersisted reads what SET PERSIST wrote. It wins over the other files.
func (v *server) mysqlPersisted(name string, settings map[string]string) {
	if !v.exists(name) {
		return
	}
	text, err := v.open(name)
	var doc map[string]any
	if err == nil && json.Unmarshal([]byte(text), &doc) != nil {
		err = errors.New("it is not written in JSON")
	}
	if err != nil {
		v.miss(name, err)
		return
	}
	// The groups around the settings have other names in each version.
	var walk func(map[string]any)
	walk = func(group map[string]any) {
		for key, item := range group {
			inner, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if value, ok := inner["Value"].(string); ok {
				settings[strings.ToLower(key)] = value
			} else {
				walk(inner)
			}
		}
	}
	walk(doc)
}

// mysqlServerPart names the parts that a server reads. Those of the client
// programs, such as [mariadb-dump], look alike.
var mysqlServerPart = regexp.MustCompile(`^(?:server|client-server|galera|(?:mysqld|mariadbd?)(?:-?[0-9][0-9.]*)?)$`)

// mysqlFile reads the parts for the server, and says if there is one.
func (v *server) mysqlFile(name string, settings map[string]string, depth int) (found bool) {
	text, err := v.open(name)
	if err != nil || depth > maxDepth {
		v.miss(name, orDepth(err))
		return false
	}
	ours := false
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '!' {
			word, target, _ := strings.Cut(line, " ")
			target = full(path.Dir(name), strings.TrimSpace(target))
			files := []string{target}
			if word == "!includedir" {
				if files, err = v.disk.glob(path.Join(target, "*.cnf")); err != nil {
					v.miss(target, err)
				}
			}
			for _, file := range files {
				found = v.mysqlFile(file, settings, depth+1) || found
			}
			continue
		}
		if line[0] == '[' {
			part, _, _ := strings.Cut(line[1:], "]") // a comment can follow
			part = strings.ToLower(strings.TrimSpace(part))
			ours = mysqlServerPart.MatchString(part)
			found = found || ours && part != "client-server" && part != "galera"
			continue
		}
		if !ours {
			continue
		}
		key, value, _ := strings.Cut(withoutComment(line), "=")
		key = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key)), "-", "_")
		key = strings.TrimPrefix(key, "loose_")
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if short, ok := strings.CutPrefix(key, "enable_"); ok {
			key, value = short, "on"
		} else if short, ok := strings.CutPrefix(key, "disable_"); ok {
			key, value = short, "off"
		}
		settings[key] = value
	}
	return found
}

// withoutComment cuts a line at the first # outside quotes, as MySQL does.
func withoutComment(line string) string {
	quote, escaped := byte(0), false
	for i := range len(line) {
		c := line[i]
		switch {
		case c == '#' && quote == 0:
			return line[:i]
		case escaped || c != '"' && c != '\'':
		case quote == 0:
			quote = c
		case quote == c:
			quote = 0
		}
		escaped = quote != 0 && c == '\\' && !escaped
	}
	return line
}

// ── Redis and Valkey ─────────────────────────────────────────────────────────

func checkRedis(v *server) {
	settings := map[string][]string{}
	v.redisFile(v.main, settings, 0)
	if settings["sentinel"] != nil || len(settings) == 0 && len(v.blind) == 0 {
		return // a watcher of other servers, or an empty file
	}
	last := func(name, otherwise string) string {
		if words := settings[name]; len(words) > 0 {
			return words[0]
		}
		return otherwise
	}
	guarded := last("requirepass", "") != ""
	for _, rule := range v.redisUsers(settings) {
		if len(rule) < 2 || rule[0] != "default" {
			continue
		}
		guarded = true // a rule starts anew, and then no password fits
		// The words apply one after the other.
		for _, word := range rule[1:] {
			switch {
			case word == "off", word == "reset", word == "resetpass", strings.HasPrefix(word, ">"), strings.HasPrefix(word, "#"):
				guarded = true
			case word == "nopass":
				guarded = false
			}
		}
	}
	bind, bound := settings["bind"]
	outside := !bound
	for _, address := range bind {
		outside = outside || address != "" && !onlyHere(strings.TrimPrefix(address, "-"))
	}
	port, tlsPort := last("port", "6379"), last("tls-port", "0")
	if port == "0" && tlsPort == "0" {
		outside = false // a socket on this computer
	}
	usual := "yes"
	if v.exists("/usr/local/bin/docker-entrypoint.sh") {
		usual = "no" // the official images are built that way
	}
	protected := !strings.EqualFold(last("protected-mode", usual), "no")

	const title = "Everybody needs a password"
	const fix = "Set requirepass to a long random password, or make users with ACL rules. Then restart the server"
	var open []string
	if !guarded {
		switch {
		case !outside, protected && !bound:
			open = v.absent("every program on this computer can read and change everything")
		case protected:
			open = v.absent("every program on this computer can read and change everything. A Redis before version 7 also lets every other computer in that reaches it, because bind is set")
		default:
			open = v.absent("every computer that reaches it can read and change everything, because protected-mode is off")
		}
	}
	v.judge("redis_sign_in", title, fix, open, "the user default has a password or is off")
	var plain []string
	if outside && port != "0" && (guarded || !protected || bound) {
		plain = v.absent("port " + port + " is open for other computers without TLS")
	}
	v.judge("redis_tls", "Connections from other computers are encrypted", "Use tls-port and port 0, or bind 127.0.0.1 -::1 when only this computer needs it", plain, "no port without TLS is open for other computers")
	var risky []string
	for _, name := range []string{"enable-debug-command", "enable-module-command", "enable-protected-configs"} {
		if value := last(name, "no"); strings.EqualFold(value, "yes") {
			risky = append(risky, name+" is on")
		}
	}
	v.judge("redis_commands", "Commands that can take over the computer are off", "Set these to no, or to local", risky, "debug, module and protected settings are off or for this computer only")
}

// redisFile reads name value value. The last line of a name wins, except for users.
func (v *server) redisFile(name string, settings map[string][]string, depth int) {
	text, err := v.open(name)
	if err != nil || depth > maxDepth {
		v.miss(name, orDepth(err))
		return
	}
	for line := range strings.Lines(text) {
		words := redisWords(line)
		if len(words) == 0 {
			continue
		}
		switch key := strings.ToLower(words[0]); key {
		case "include":
			if len(words) < 2 {
				continue
			}
			files, err := v.disk.include(full(path.Dir(name), words[1]))
			if err != nil {
				v.miss(words[1], err)
			}
			for _, file := range files {
				v.redisFile(file, settings, depth+1)
			}
		case "user":
			settings[key] = append(settings[key], strings.Join(words[1:], "\x00"))
		default:
			settings[key] = append([]string{}, words[1:]...)
		}
	}
}

// redisUsers returns the rules for users, also those of the file for them.
func (v *server) redisUsers(settings map[string][]string) (rules [][]string) {
	for _, rule := range settings["user"] {
		rules = append(rules, strings.Split(rule, "\x00"))
	}
	if file := settings["aclfile"]; len(file) > 0 && file[0] != "" {
		name := full(path.Dir(v.main), file[0])
		text, err := v.open(name)
		if err != nil {
			v.miss(name, err)
		}
		if err == nil { // requirepass does not count any more
			rules = append(rules, []string{"default", "nopass"})
		}
		for line := range strings.Lines(text) {
			if words := strings.Fields(line); len(words) > 1 && strings.EqualFold(words[0], "user") {
				rules = append(rules, words[1:])
			}
		}
	}
	return rules
}

func redisWords(line string) (words []string) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "#") {
		return nil
	}
	for line != "" {
		if quote := line[0]; quote == '"' || quote == '\'' {
			end := 1
			for end < len(line) && line[end] != quote {
				if line[end] == '\\' {
					end++
				}
				end++
			}
			words = append(words, line[1:min(end, len(line))])
			line = strings.TrimSpace(line[min(end+1, len(line)):])
			continue
		}
		end := strings.IndexAny(line, " \t")
		if end < 0 {
			end = len(line)
		}
		words = append(words, line[:end])
		line = strings.TrimSpace(line[end:])
	}
	return words
}

// ── MongoDB ──────────────────────────────────────────────────────────────────

func checkMongo(v *server) {
	const signIn, tls = "Everybody needs to sign in", "Connections from other computers are encrypted"
	text, err := v.open(v.main)
	settings := map[string]string{}
	if err == nil {
		var doc map[string]any
		if yaml.Unmarshal([]byte(text), &doc) != nil {
			err = errors.New("it is not written in YAML, or the old form name = value")
		} else if !mongoSettings(doc, "", settings) {
			err = errors.New("a program or an address fills in a part of it")
		}
	}
	if err != nil {
		v.miss(v.main, err)
		v.unknown("mongodb_sign_in", signIn, list(v.blind))
		v.unknown("mongodb_tls", tls, list(v.blind))
		return
	}
	outside := settings["net.bindIpAll"] == "true"
	for address := range strings.SplitSeq(settings["net.bindIp"], ",") { // not set: localhost
		outside = outside || strings.TrimSpace(address) != "" && !onlyHere(address)
	}
	var open, plain []string
	if !strings.EqualFold(settings["security.authorization"], "enabled") && settings["security.keyFile"] == "" && settings["security.clusterAuthMode"] == "" {
		who := "every program on this computer"
		if outside {
			who = "every computer that reaches it"
		}
		open = []string{who + " can read and change everything, because security.authorization is not enabled"}
	}
	v.judge("mongodb_sign_in", signIn, "Make an administrator, set security.authorization: enabled, and restart the server", open, "authorization is enabled")
	mode := settings["net.tls.mode"] + settings["net.ssl.mode"]
	if outside && !slices.Contains([]string{"requiretls", "requiressl"}, strings.ToLower(mode)) {
		plain = []string{"other computers can connect without TLS, because net.tls.mode is not requireTLS"}
	}
	v.judge("mongodb_tls", tls, "Set net.tls.mode: requireTLS with a certificate, or net.bindIp: 127.0.0.1 when only this computer needs it", plain,
		"other computers cannot connect without it")
}

// mongoSettings writes each setting as net.tls.mode, because the file may use
// that form too. It is false when a value is not written in the file.
func mongoSettings(part map[string]any, before string, settings map[string]string) bool {
	known := true
	for name, item := range part {
		if name == "__exec" || name == "__rest" {
			return false
		}
		if len(before)+len(name) > 200 {
			continue // no setting has such a long name
		}
		if inner, ok := item.(map[string]any); ok {
			known = mongoSettings(inner, before+name+".", settings) && known
		} else if item != nil {
			settings[before+name] = fmt.Sprint(item)
		}
	}
	return known
}
