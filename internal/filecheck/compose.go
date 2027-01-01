package filecheck

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// onCompose is one service of a Docker Compose file.
var onCompose = []string{"compose"}

// composeChecks follow the Docker security documentation and the OWASP Docker guide.
var composeChecks = []check{
	{"compose-privileged", High, "", "Service runs privileged",
		"The container has the rights of root on the computer and can take it over.",
		"Remove privileged: true. Give the one capability or device that the program needs.", onCompose, composePrivileged},
	{"compose-docker-socket", High, "", "Service can control Docker",
		"Who reaches the socket can start a container with every right on the computer. Mounting it read-only does not change that.",
		"Remove the volume. If the program must see containers, put a proxy between that only passes the calls it needs.", onCompose, composeSocket},
	{"compose-host-path", High, "", "Service can use folders of the host system",
		"The folder holds settings, keys or programs of the computer.",
		"Mount only the folder that the program needs, or use a named volume.", onCompose, composeHostPath},
	{"compose-capabilities-added", High, "", "Service gets strong extra rights",
		"Such a capability gives a part of the rights of root on the computer.",
		"Remove the capability from cap_add.", onCompose, composeCapabilities},
	{"compose-host-namespace", Medium, "", "Service shares the network or the processes of the host",
		"With the network of the host the container reaches services that listen only on this computer. With its processes it can read and stop other programs.",
		"Remove network_mode, pid, ipc or userns_mode with the value host, and publish the ports that are needed.", onCompose, composeNamespaces},
	{"compose-protection-off", Medium, "", "Protection of the container is turned off",
		"Seccomp, AppArmor and SELinux stop a broken-in program from reaching the kernel or files of the host.",
		"Remove the entry with unconfined or disable from security_opt.", onCompose, composeProtection},
	{"compose-secret-value", High, "", "Password or key written in the Compose file",
		"Everybody who can read the file, its history or the settings of the container can read it.",
		"Use secrets, or ${NAME} with a file that stays out of the repository. Replace the value, because it is known now.", onCompose, composeSecret},
	{"compose-open-database", Medium, "", "Database or control port is open to the network",
		"A published port listens on every address of the computer. Docker opens it past a firewall such as ufw.",
		"Remove the port, as services of the same file reach each other without it, or publish it as 127.0.0.1:5432:5432.", onCompose, composePorts},
	{"compose-no-password", Medium, "", "Service works without a password",
		"Everybody who reaches the service can use it.",
		"Remove the setting and set a password with a secret.", onCompose, composeNoPassword},
	{"compose-root-user", Medium, "", "Service is set to run as root",
		"A break-in starts with root rights in the container, which makes it far easier to get out.",
		"Remove user: root, or name a user without rights.", onCompose, composeUser},
	{"compose-image-latest", Low, "", "Image without a fixed version",
		"The same file can start a different image tomorrow. A changed or replaced image comes in unseen.",
		"Name a version, or better a digest: name:1.2.3@sha256:...", onCompose, composeImage},
}

// isCompose says if the document is a Compose file. Other programs also have a part
// that is named services.
func isCompose(name string, v *value) bool {
	services := v.fields["services"]
	if services == nil || services.kind != dict {
		return false
	}
	if strings.Contains(strings.ToLower(path.Base(name)), "compose") {
		return true
	}
	return slices.ContainsFunc(services.keys, func(key string) bool {
		s := services.fields[key]
		return s.kind == dict && (s.get("image") != nil || s.get("build") != nil)
	})
}

func (s *scan) compose(src *source, v *value) {
	if v.get("include") != nil {
		s.note(src.name, v.line, false, "this Compose file includes other files. Each is checked on its own, if it is in the checked folder")
	}
	services := v.fields["services"]
	var volumes *value
	if named := v.fields["volumes"]; named != nil {
		volumes = named.change(composeValue)
	}
	for i, name := range services.keys {
		part := services.fields[name].change(composeValue)
		block := &value{line: services.lines[i], end: max(services.lines[i], part.end)}
		switch {
		case part.kind == null:
			continue
		case part.kind != dict:
			s.note(src.name, block.line, true, "the service %s is not a list of settings, so it is not checked", name)
			continue
		case part.get("extends") != nil:
			s.note(src.name, block.line, false, "the service %s takes settings from another one with extends. Only what is written here is checked", name)
		}
		s.run(&target{level: "compose", name: "service " + name, v: part, volumes: volumes, block: block, src: src})
	}
}

var composeVariableRX = regexp.MustCompile(`\$(?:\$|[A-Za-z_]\w*|\{[A-Za-z_]\w*(?:(:?[-?+])([^{}]*))?\})`)

// composeValue fills in the defaults of variables, because Compose uses them where
// nothing else is set. A variable without one is filled in later. Its whole text stays
// in sample.
func composeValue(v *value) *value {
	if v.tagged && len(v.keys) == 1 {
		switch v.keys[0] {
		case "Fn::override":
			return v.fields[v.keys[0]]
		case "Fn::reset":
			return &value{line: v.line, end: v.end}
		}
		return unsure(v.line)
	}
	if v.kind != scalar || !strings.Contains(v.text, "$") {
		return v
	}
	first, last := -1, 0
	var b strings.Builder
	at := 0
	for _, m := range composeVariableRX.FindAllStringSubmatchIndex(v.text, -1) {
		b.WriteString(v.text[at:m[0]])
		at = m[1]
		whole := v.text[m[0]:m[1]]
		switch {
		case whole == "$$":
			b.WriteByte('$')
			continue
		case m[2] >= 0 && strings.HasSuffix(v.text[m[2]:m[3]], "-"):
			b.WriteString(v.text[m[4]:m[5]])
			continue
		}
		if first < 0 {
			first = b.Len()
		}
		b.WriteString(whole)
		last = b.Len()
	}
	b.WriteString(v.text[at:])
	text := b.String()
	if first < 0 && strings.Contains(v.text, "${") && strings.Contains(text, "${") {
		first, last = strings.Index(text, "${"), len(text) // a form that is not known here
	}
	if first < 0 {
		return &value{kind: scalar, line: v.line, end: v.end, text: text, sample: v.text}
	}
	return &value{kind: later, line: v.line, end: v.end, text: text[:first], suffix: text[last:], sample: text}
}

// written is the text in the file, also of a value with a variable in it.
func (v *value) written() string {
	if v != nil && v.kind == later {
		return v.sample
	}
	return v.str()
}

func composePrivileged(t *target) outcome {
	v := t.v.get("privileged")
	switch v.truth() {
	case yes:
		return fail(v, "privileged: true")
	case unclear:
		return unknown(v, "privileged is filled in later")
	}
	return pass()
}

type bind struct {
	source string
	at     *value
	known  bool
	read   bool // only
}

// binds are the folders and files of the host that the service gets. known is false
// when there can be more.
func (t *target) binds() (out []bind, known bool) {
	items, known := t.v.get("volumes").each()
	for _, v := range items {
		b := bind{at: v, known: true}
		if v.kind == dict {
			kind := v.get("type")
			from := v.get("source")
			if from == nil {
				from = v.get("src")
			}
			if kind.is("bind", "npipe") == no {
				if b, ok := t.namedBind(from.str(), v); ok && kind.is("volume") == yes {
					out = append(out, b)
				}
				continue
			}
			b.source, b.known = from.written(), from != nil && from.kind == scalar
			ro := v.get("read_only")
			if ro == nil {
				ro = v.get("readonly")
			}
			b.read = ro.truth() == yes
			if kind == nil && b.known && !hostFolder(b.source) {
				continue
			}
		} else {
			parts := splitOutside(v.written())
			if len(parts) < 2 {
				if v.kind == later && !strings.HasPrefix(v.sample, "/") {
					known = false
				}
				continue // a folder of the container with a volume without a name
			}
			b.source = parts[0]
			b.known = !strings.Contains(b.source, "$")
			b.read = len(parts) > 2 && slices.Contains(strings.Split(parts[2], ","), "ro")
			if b.known && !hostFolder(b.source) {
				if b, ok := t.namedBind(b.source, v); ok {
					out = append(out, b)
				}
				continue // the name of a volume
			}
		}
		out = append(out, b.atHome())
	}
	return out, known
}

// namedBind is the folder of the host that a named volume stands for.
func (t *target) namedBind(name string, at *value) (bind, bool) {
	if name == "" {
		return bind{}, false
	}
	options := t.volumes.get(name, "driver_opts")
	how := strings.Split(options.get("o").written(), ",")
	source := options.get("device").written()
	if source == "" || !slices.Contains(how, "bind") && !slices.Contains(how, "rbind") {
		return bind{}, false
	}
	return bind{source: source, at: at, known: !strings.Contains(source, "$"), read: slices.Contains(how, "ro")}.atHome(), true
}

// atHome writes the home folder of the person who starts Compose as ~.
func (b bind) atHome() bind {
	for _, home := range []string{"${HOME}", "$HOME", "${USERPROFILE}", "$USERPROFILE"} {
		if rest, ok := strings.CutPrefix(b.source, home); ok && (rest == "" || rest[0] == '/' || rest[0] == '\\') {
			b.source, b.known = "~"+rest, !strings.Contains(rest, "$")
			break
		}
	}
	return b
}

func hostFolder(s string) bool {
	return s != "" && strings.ContainsAny(s[:1], "/.~\\") || driveRX.MatchString(s)
}

var driveRX = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

// splitOutside splits at each colon that is not in a variable, in [ ] or after the
// letter of a drive.
func splitOutside(s string) (parts []string) {
	depth, from := 0, 0
	for i, c := range s {
		switch c {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		case ':':
			if depth > 0 || i == from+1 && driveRX.MatchString(s[from:]) {
				continue
			}
			parts = append(parts, s[from:i])
			from = i + 1
		}
	}
	return append(parts, s[from:])
}

var socketRX = regexp.MustCompile(`(?i)(?:^|[\\/])(?:docker|podman|containerd|crio|docker_engine)(?:\.sock)?$`)

func controlsDocker(source string) bool {
	s := strings.ReplaceAll(source, "\\", "/")
	switch path.Clean(s) {
	case "/run", "/var/run", "/var":
		return true
	}
	return socketRX.MatchString(s) && (strings.HasSuffix(strings.ToLower(s), ".sock") || strings.Contains(s, "/pipe/"))
}

func composeSocket(t *target) outcome {
	var r tally
	list, known := t.binds()
	for _, b := range list {
		if controlsDocker(b.source) {
			r.fail(b.at, "mounts %s", b.source)
		}
	}
	if !known {
		r.unknown(t.v.get("volumes"), "a volume is filled in later")
	}
	return r.result()
}

var homeRX = regexp.MustCompile(`^(?:~|/root|/home/[^/]+|/users/[^/]+|/[a-z]:/users/[^/]+)(/.*)?$`)
var homeSecretRX = regexp.MustCompile(`^/\.(?:ssh|aws|kube|gnupg|docker|azure|config|netrc|git-credentials)(?:/|$)`)

// sensitiveFolder is stricter with the folders of the system than with those of a
// person, where people keep the data of their services.
func sensitiveFolder(b bind) bool {
	s := strings.ReplaceAll(b.source, "\\", "/")
	if driveRX.MatchString(s) {
		s = "/" + s
	}
	if !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "~") {
		return false // beside the Compose file
	}
	s = path.Clean(s)
	if m := homeRX.FindStringSubmatch(strings.ToLower(s)); m != nil {
		return m[1] == "" || homeSecretRX.MatchString(m[1])
	}
	if b.read && (under(s, []string{"/proc", "/sys"}) || strings.HasPrefix(s, "/dev/disk")) {
		return false // numbers about the computer, as a monitor reads them
	}
	lower := strings.ToLower(s)
	return sensitivePath(s) || lower == "/c:" || under(lower, []string{"/c:/windows", "/c:/program files", "/c:/programdata"}) || lower == "/c:/users"
}

func composeHostPath(t *target) outcome {
	var r tally
	list, known := t.binds()
	for _, b := range list {
		switch {
		case controlsDocker(b.source): // has its own check
		case b.known && sensitiveFolder(b):
			r.fail(b.at, "mounts %s", b.source)
		case !b.known && b.source != "" && !strings.HasPrefix(b.source, "$") && sensitiveFolder(b):
			r.fail(b.at, "mounts %s", b.source)
		case !b.known:
			r.unknown(b.at, "the folder of a volume is filled in later")
		}
	}
	if !known {
		r.unknown(t.v.get("volumes"), "a volume is filled in later")
	}
	return r.result()
}

func composeCapabilities(t *target) outcome {
	var r tally
	v := t.v.get("cap_add")
	items, known := v.each()
	for _, c := range items {
		if c.kind != scalar {
			known = false
			continue
		}
		name := strings.TrimPrefix(strings.ToUpper(c.text), "CAP_")
		// Docker gives NET_RAW to every container that does not drop it.
		if !slices.Contains(safeCapabilities, name) && name != "SYS_NICE" && name != "IPC_LOCK" && name != "NET_RAW" {
			r.fail(c, "adds %s", c.text)
		}
	}
	if !known {
		r.unknown(v, "a capability is filled in later")
	}
	return r.result()
}

func composeNamespaces(t *target) outcome {
	var r tally
	for _, key := range []string{"network_mode", "pid", "ipc", "userns_mode", "cgroup", "uts"} {
		switch v := t.v.get(key); v.is("host") {
		case yes:
			r.fail(v, "%s: host", key)
		case unclear:
			r.unknown(v, "%s is filled in later", key)
		}
	}
	return r.result()
}

var protectionOffRX = regexp.MustCompile(`(?i)^(?:(?:seccomp|apparmor|systempaths)[:=]\s*unconfined|label[:=]\s*disable|no-new-privileges[:=]\s*false)$`)

func composeProtection(t *target) outcome {
	var r tally
	v := t.v.get("security_opt")
	items, known := v.each()
	for _, o := range items {
		switch {
		case o.kind != scalar:
			known = false
		case protectionOffRX.MatchString(strings.TrimSpace(o.text)):
			r.fail(o, "security_opt has %s", o.text)
		}
	}
	if !known {
		r.unknown(v, "security_opt is filled in later")
	}
	return r.result()
}

// pairs calls f for each setting that is written as a map or as a list of NAME=value.
func pairs(v *value, f func(name string, at *value, text string)) {
	if v == nil {
		return
	}
	if v.kind == dict {
		for _, key := range v.keys {
			if item := v.fields[key]; item.kind == scalar || item.kind == later {
				f(key, item, item.written())
			}
		}
		return
	}
	items, _ := v.each()
	for _, item := range items {
		if name, text, ok := strings.Cut(item.written(), "="); ok {
			f(strings.TrimSpace(name), item, text)
		}
	}
}

// commandText is a command that is written as a text or as a list.
func commandText(v *value) string {
	items, _ := v.each()
	var words []string
	for _, item := range items {
		words = append(words, item.written())
	}
	return strings.Join(words, " ")
}

var commandSecretRX = regexp.MustCompile(`(?i)(?:^|\s)--?(?:requirepass|masterauth|[\w.-]*(?:password|passwd|secret|token|api-?key))[\s=]+["']?([^\s"']+)`)

// variableRX is the name of a variable that the program in the container fills in.
var variableRX = regexp.MustCompile(`^\$(?:[A-Z_][A-Z0-9_]*$|[({])`)

func composeSecret(t *target) outcome {
	var r tally
	for _, v := range []*value{t.v.get("environment"), t.v.get("labels"), t.v.get("build", "args"), t.v.get("build", "labels")} {
		pairs(v, func(name string, at *value, text string) {
			if at.kind == scalar && strings.Contains(at.sample, "$$") && !variableRX.MatchString(text) {
				text = strings.TrimPrefix(text, "$") // Compose makes one sign of two, and nobody fills it in later
			}
			r.secret(at, name, writtenSecret(name, text), false)
		})
	}
	for _, key := range []string{"command", "entrypoint"} {
		v := t.v.get(key)
		text := commandText(v)
		if what := secretIn(text); what != "" {
			r.fail(v, "%s is written in %s", what, key)
			continue
		}
		for _, m := range commandSecretRX.FindAllStringSubmatch(text, -1) {
			if option := strings.ToLower(strings.TrimLeft(m[0], " \t\r\n-")); strings.HasPrefix(option, "no-") || strings.HasPrefix(option, "skip-") {
				continue // it turns the password off and has no value
			}
			if !strings.HasPrefix(m[1], "-") && writtenSecret("PASSWORD", m[1]) == yes {
				r.fail(v, "a password or key is written in %s", key)
			}
		}
	}
	return r.result()
}

// closedPorts are ports of databases and of programs that control others. They belong
// into the network of the services.
var closedPorts = map[string]string{
	"1433": "SQL Server", "1521": "Oracle", "2375": "Docker", "2379": "etcd", "3306": "MySQL", "5432": "PostgreSQL", "5984": "CouchDB",
	"6379": "Redis", "7474": "Neo4j", "7687": "Neo4j", "8086": "InfluxDB", "9042": "Cassandra", "9200": "Elasticsearch", "9300": "Elasticsearch",
	"11211": "Memcached", "26257": "CockroachDB", "27017": "MongoDB", "6333": "Qdrant", "19530": "Milvus", "11434": "Ollama",
}

// closedProgram finds the program behind a port, or behind the first known one of a
// range such as 27017-27019.
func closedProgram(port string) string {
	low, high, isRange := strings.Cut(port, "-")
	if program := closedPorts[low]; program != "" || !isRange {
		return program
	}
	from, err := strconv.Atoi(low)
	to, err2 := strconv.Atoi(high)
	if err != nil || err2 != nil {
		return ""
	}
	for _, known := range slices.Sorted(maps.Keys(closedPorts)) {
		if n, _ := strconv.Atoi(known); n >= from && n <= to {
			return closedPorts[known]
		}
	}
	return ""
}

func composePorts(t *target) outcome {
	if t.v.get("network_mode").is("host", "none") == yes {
		return outcome{}
	}
	var r tally
	v := t.v.get("ports")
	items, known := v.each()
	for _, p := range items {
		var address, port string
		if p.kind == dict {
			address, port = p.get("host_ip").written(), p.get("target").written()
		} else {
			parts := splitOutside(p.written())
			port = parts[len(parts)-1]
			if len(parts) > 2 {
				address = strings.Join(parts[:len(parts)-2], ":")
			}
		}
		port, _, _ = strings.Cut(port, "/")
		if strings.Contains(port, "$") {
			known = false
			continue
		}
		program := closedProgram(port)
		if program == "" {
			continue
		}
		switch address = strings.Trim(address, "[]"); {
		case strings.Contains(address, "$"):
			r.unknown(p, "the address of port %s (%s) is filled in later", port, program)
		case address == "", address == "0.0.0.0", strings.Trim(address, ":0") == "":
			r.fail(p, "port %s (%s) is published on every address", port, program)
		}
	}
	if !known {
		r.unknown(v, "a port is filled in later")
	}
	return r.result()
}

// withoutPassword are settings of common images that turn the sign-in off.
var withoutPassword = map[string]*regexp.Regexp{
	"POSTGRES_HOST_AUTH_METHOD":         regexp.MustCompile(`(?i)^trust$`),
	"MYSQL_ALLOW_EMPTY_PASSWORD":        regexp.MustCompile(`(?i)^(?:1|yes|true|on)$`),
	"MARIADB_ALLOW_EMPTY_ROOT_PASSWORD": regexp.MustCompile(`(?i)^(?:1|yes|true|on)$`),
	"MARIADB_ALLOW_EMPTY_PASSWORD":      regexp.MustCompile(`(?i)^(?:1|yes|true|on)$`),
	"ALLOW_EMPTY_PASSWORD":              regexp.MustCompile(`(?i)^(?:1|yes|true|on)$`),
	"XPACK.SECURITY.ENABLED":            regexp.MustCompile(`(?i)^false$`),
	"DISABLE_SECURITY_PLUGIN":           regexp.MustCompile(`(?i)^true$`),
	"PLUGINS.SECURITY.DISABLED":         regexp.MustCompile(`(?i)^true$`),
	"NEO4J_AUTH":                        regexp.MustCompile(`(?i)^none$`),
}

var commandOpenRX = regexp.MustCompile(`(?i)--api\.insecure(?:=true)?(?:\s|$)|--protected-mode[\s=]+no\b|--noauth\b|--NotebookApp\.token=(?:''|"")?(?:\s|$)`)

func composeNoPassword(t *target) outcome {
	var r tally
	pairs(t.v.get("environment"), func(name string, at *value, text string) {
		rx := withoutPassword[strings.ToUpper(name)]
		switch {
		case rx == nil:
		case rx.MatchString(strings.TrimSpace(text)):
			r.fail(at, "%s is %s", name, text)
		case at.kind == later:
			r.unknown(at, "%s is filled in later", name)
		}
	})
	for _, key := range []string{"command", "entrypoint"} {
		v := t.v.get(key)
		if m := commandOpenRX.FindString(commandText(v)); m != "" {
			r.fail(v, "%s has %s", key, strings.TrimSpace(m))
		}
	}
	return r.result()
}

func composeUser(t *target) outcome {
	v := t.v.get("user")
	if v == nil {
		return outcome{} // the image decides
	}
	name, _, _ := strings.Cut(strings.TrimSpace(v.written()), ":")
	switch {
	case strings.EqualFold(name, "root"), name != "" && strings.Trim(name, "0") == "":
		return fail(v, "user: %s", v.written())
	case v.kind == later && strings.Contains(name, "$"), v.kind != later && v.kind != scalar:
		return unknown(v, "the user is filled in later")
	}
	return pass()
}

func composeImage(t *target) outcome {
	v := t.v.get("image")
	if v == nil || t.v.get("build") != nil {
		return outcome{} // with a build, image is the name that it gives
	}
	return imageTag(v)
}
