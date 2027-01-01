package filecheck

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const maxInstructions = 5000

// instruction is one step of a Dockerfile, with its continued lines joined.
type instruction struct {
	name      string // in capitals
	args      string // without the flags
	flags     []string
	body      string // of a here-document
	line, end int
	stage     int // -1 before the first FROM
}

type stage struct {
	base, name string // the base with the variables filled in where possible
	known      bool
	from       *instruction
}

type dockerfile struct {
	ins    []*instruction
	stages []stage
}

type variable struct {
	text  string
	known bool
}

var (
	escapeRX  = regexp.MustCompile("(?i)^#\\s*escape\\s*=\\s*([\\\\`])\\s*$")
	pragmaRX  = regexp.MustCompile(`^#\s*[A-Za-z]+\s*=`)
	hereDocRX = regexp.MustCompile(`<<(-?)["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)
	varRX     = regexp.MustCompile(`\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?:(:?[-+?])([^}]*))?\}|\{)`)
)

// parseDockerfile never fails: an unknown line is kept as an unknown instruction.
func parseDockerfile(lines []string) []*instruction {
	var out []*instruction
	escape := `\`
	top := true
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if top {
			if m := escapeRX.FindStringSubmatch(line); m != nil {
				escape = m[1]
			}
			top = pragmaRX.MatchString(line)
		}
		if line == "" || line[0] == '#' {
			continue
		}
		start := i
		var text strings.Builder
		for {
			rest, more := strings.CutSuffix(line, escape)
			text.WriteString(rest)
			if !more {
				break
			}
			text.WriteByte(' ')
			// Empty lines and comments do not end a continued line.
			for i++; i < len(lines); i++ {
				if line = strings.TrimSpace(lines[i]); line != "" && line[0] != '#' {
					break
				}
			}
			if i >= len(lines) {
				break
			}
		}
		name, args, _ := strings.Cut(strings.ReplaceAll(text.String(), "\t", " "), " ")
		in := &instruction{name: strings.ToUpper(name), args: strings.TrimSpace(args), line: start + 1}
		if in.name == "ONBUILD" {
			name, args, _ = strings.Cut(in.args, " ")
			in.name, in.args = strings.ToUpper(name), strings.TrimSpace(args)
		}
		if slices.Contains([]string{"RUN", "COPY", "ADD"}, in.name) {
			var body strings.Builder
			for _, m := range hereDocRX.FindAllStringSubmatch(in.args, -1) {
				for i++; i < len(lines); i++ {
					l := strings.TrimRight(lines[i], "\r")
					if m[1] == "-" {
						l = strings.TrimLeft(l, "\t")
					}
					if l == m[2] {
						break
					}
					if in.name == "RUN" {
						body.WriteString(l + "\n")
					}
				}
			}
			in.body = body.String()
		}
		for strings.HasPrefix(in.args, "--") {
			flag, rest, _ := strings.Cut(in.args, " ")
			in.flags, in.args = append(in.flags, flag), strings.TrimSpace(rest)
		}
		in.end = min(i+1, len(lines))
		out = append(out, in)
	}
	return out
}

// fill puts the variables in. The value written in the file counts, as in a plain
// docker build. known is false when a variable has none.
func fill(s string, vars map[string]variable) (string, bool) {
	known := true
	s = varRX.ReplaceAllStringFunc(s, func(m string) string {
		p := varRX.FindStringSubmatch(m)
		v, set := vars[p[1]+p[2]]
		switch {
		case p[1]+p[2] == "":
			known = false
			return m
		case strings.HasSuffix(p[3], "+"):
			if set {
				return p[4]
			}
			return ""
		case strings.HasSuffix(p[3], "-") && (!set || !v.known || v.text == ""):
			return p[4]
		case !set || !v.known:
			known = false
			return m
		}
		return v.text
	})
	return s, known
}

// words splits a line as a shell would, without the quotes.
func words(s string) []string {
	var out []string
	var word strings.Builder
	var quote rune
	started := false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(r)
		case r == '"' || r == '\'':
			quote, started = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if started {
				out = append(out, word.String())
				word.Reset()
				started = false
			}
		default:
			word.WriteRune(r)
			started = true
		}
	}
	if started {
		out = append(out, word.String())
	}
	return out
}

// pairs reads NAME=value words, and the old form "NAME the value".
func (in *instruction) pairs() [][2]string {
	list := words(in.args)
	if len(list) == 0 {
		return nil
	}
	if in.name == "ENV" && !strings.Contains(list[0], "=") {
		return [][2]string{{list[0], strings.Join(list[1:], " ")}}
	}
	var out [][2]string
	for _, w := range list {
		name, text, _ := strings.Cut(w, "=")
		out = append(out, [2]string{name, text})
	}
	return out
}

func (s *scan) dockerfile(src *source, certain bool) bool {
	d := &dockerfile{ins: parseDockerfile(src.lines)}
	if len(d.ins) > maxInstructions {
		s.note(src.name, 0, true, "not read: more than %d instructions", maxInstructions)
		return true
	}
	global := map[string]variable{}
	vars := map[string]variable{}
	for _, in := range d.ins {
		in.stage = len(d.stages) - 1
		switch in.name {
		case "FROM":
			w := words(in.args)
			if len(w) == 0 {
				in.name = "" // broken; no check looks at it
				continue
			}
			st := stage{from: in}
			st.base, st.known = fill(w[0], global)
			if len(w) >= 3 && strings.EqualFold(w[1], "AS") {
				st.name = strings.ToLower(w[2])
			}
			d.stages = append(d.stages, st)
			in.stage = len(d.stages) - 1
			vars = map[string]variable{}
		case "ARG":
			for _, p := range in.pairs() {
				v := variable{}
				v.text, v.known = fill(p[1], vars)
				if in.stage < 0 {
					v.text, v.known = fill(p[1], global)
				}
				if !strings.Contains(in.args, "=") {
					v = variable{}
					if g, ok := global[p[0]]; ok && in.stage >= 0 {
						v = g
					}
				}
				if in.stage < 0 {
					global[p[0]] = v
				}
				vars[p[0]] = v
			}
		case "ENV":
			for _, p := range in.pairs() {
				text, known := fill(p[1], vars)
				vars[p[0]] = variable{text, known}
			}
		case "USER":
			text, known := fill(in.args, vars)
			if in.args = text; !known {
				in.flags = append(in.flags, "unknown")
			}
		}
	}
	if len(d.stages) == 0 {
		if certain {
			s.note(src.name, 0, true, "not read: there is no FROM line")
		}
		return certain
	}
	s.read("dockerfile", src)
	src.readSkips(0, len(src.lines))
	for i := range src.skips { // a skip belongs to one instruction
		for _, in := range d.ins {
			if k := &src.skips[i]; k.at >= in.line && k.at <= in.end {
				k.at = in.line
			}
		}
	}
	for _, in := range d.ins {
		v := &value{line: in.line, end: in.end}
		s.run(&target{level: "instruction", kind: in.name, name: in.name, v: v, block: v, src: src, ins: in, docker: d})
	}
	from := d.stages[len(d.stages)-1].from
	v := &value{line: from.line, end: from.end}
	s.run(&target{level: "image", name: "the final image", v: v, block: v, src: src, ins: from, docker: d})
	s.checkSkips(src)
	return true
}

// dockerChecks follow the Docker build documentation and the NSA and CISA guide.
var dockerChecks = []check{
	{"docker-root-user", Medium, "", "Image runs as root",
		"A break-in starts with root rights in the container, which makes it far easier to get out.",
		"Make a user and add a USER line with it near the end.", []string{"image"}, dockerUser},
	{"docker-image-latest", Low, "", "Base image without a fixed version",
		"The same file can build on a different image tomorrow. A changed or replaced image comes in unseen.",
		"Name a version, or better a digest: FROM name:1.2.3@sha256:...", []string{"FROM"}, dockerBase},
	{"docker-secret-value", High, "", "Password or key written in the Dockerfile",
		"ENV and ARG values stay in the image. Everybody who can pull it or read this file can read them.",
		"Use RUN --mount=type=secret while building, and give secrets to the container when it starts. Replace the value, because it is known now.", []string{"ENV", "ARG", "LABEL"}, dockerSecret},
	{"docker-secret-argument", Medium, "", "Secret is passed as a build argument",
		"The value of a build argument is kept in the history of the image.",
		"Use RUN --mount=type=secret instead of ARG.", []string{"ARG"}, dockerSecretArgument},
	{"docker-secret-file", High, "", "File with keys is copied into the image",
		"The file stays in a layer of the image, even when a later step deletes it.",
		"Use RUN --mount=type=secret or --mount=type=ssh, and add the file to .dockerignore.", []string{"COPY", "ADD"}, dockerSecretFile},
	{"docker-add-url", Medium, "", "ADD loads a file without checking it",
		"If the server or the connection is attacked, a changed file goes into the image.",
		"Add --checksum=sha256:... to the ADD line.", []string{"ADD"}, dockerAdd},
	{"docker-run-download", Medium, "", "Downloaded script is run at once",
		"If the server or the connection is attacked, its script runs in your build, and nobody sees a difference.",
		"Save the file, compare its checksum with a known one, then run it. Better use a package.", []string{"RUN"}, runMatch("a download goes straight into a program", downloadRunRX)},
	{"docker-tls-off", High, "", "Certificate check is turned off",
		"Anybody on the way can answer in the name of the server and change what is downloaded.",
		"Remove the option. If the server has its own certificate authority, add its certificate.", []string{"RUN", "ENV"}, runMatch("the certificate of the server is not checked", tlsOffRX)},
	{"docker-unsigned-packages", High, "", "Packages are installed without a signature check",
		"A changed package from a mirror or from the network is installed without a warning.",
		"Remove the option and add the signing key of the repository.", []string{"RUN"}, runMatch("the signature of packages is not checked", unsignedRX)},
	{"docker-world-writable", Medium, "", "Files that every user can change",
		"A program with few rights can replace files that a stronger one uses.",
		"Give the rights to one user: COPY --chown=user, or chmod 750.", []string{"RUN", "COPY", "ADD"}, dockerWritable},
	{"docker-setuid", Medium, "", "Program that runs with the rights of its owner",
		"A setuid program of root is a common way from a normal user to root.",
		"Remove the setuid bit.", []string{"RUN"}, dockerSetuid},
	{"docker-sudo", Low, "", "Image has sudo",
		"Sudo gives a way from the normal user of the image to root.",
		"Do the steps that need root before the USER line and leave sudo out.", []string{"RUN"}, runMatch("installs sudo or allows it without a password", sudoRX)},
	{"docker-set-password", High, "", "Password of an account is set in the build",
		"The password is in the history of the image and the same in every container.",
		"Leave the account without a password, and use keys from outside if somebody must sign in.", []string{"RUN"}, runMatch("sets or removes a password", passwordRX)},
	{"docker-ssh-server", Low, "", "Image has an SSH server",
		"It is one more way in, with keys and passwords to look after.",
		"Remove it and use docker exec or kubectl exec.", []string{"RUN", "EXPOSE"}, dockerSSH},
	{"docker-build-rights", Medium, "", "Build step gets the rights or the network of the build computer",
		"A broken-in package can then reach the computer that builds.",
		"Remove --security=insecure and --network=host.", []string{"RUN"}, dockerBuildRights},
}

func dockerUser(t *target) outcome {
	d := t.docker
	for n := len(d.stages) - 1; ; {
		st := d.stages[n]
		var user *instruction
		for _, in := range d.ins {
			if in.name == "USER" && in.stage == n {
				user = in
			}
		}
		if user != nil {
			at := &value{line: user.line}
			if slices.Contains(user.flags, "unknown") {
				return unknown(at, "the user is given at build time")
			}
			name, _, _ := strings.Cut(strings.Trim(user.args, `"' `), ":")
			if id, err := strconv.Atoi(name); err == nil && id == 0 || strings.EqualFold(name, "root") || strings.EqualFold(name, "ContainerAdministrator") {
				return fail(at, "the last USER line is %s", name)
			}
			return pass()
		}
		// Without a USER line the user comes from the base, which can be an earlier stage.
		earlier := slices.IndexFunc(d.stages[:n], func(s stage) bool { return s.name != "" && s.name == strings.ToLower(st.base) })
		switch {
		case earlier >= 0:
			n = earlier
			continue
		case !st.known:
			return unknown(t.v, "there is no USER line, and the base image is given at build time")
		case rootlessRX.MatchString(st.base):
			return unknown(t.v, "there is no USER line. The name of the base image says that it does not use root, which is not checked")
		}
		return fail(t.v, "there is no USER line, so the user of %s is used. For most images that is root", st.base)
	}
}

var rootlessRX = regexp.MustCompile(`(?i)nonroot|non-root|rootless|unprivileged`)

func dockerBase(t *target) outcome {
	st := t.docker.stages[t.ins.stage]
	if strings.EqualFold(st.base, "scratch") || slices.ContainsFunc(t.docker.stages[:t.ins.stage], func(s stage) bool { return s.name != "" && s.name == strings.ToLower(st.base) }) {
		return outcome{}
	}
	v := &value{kind: scalar, text: st.base, line: t.ins.line}
	if !st.known {
		v = template(v, "$")
		if i := strings.LastIndex(st.base, "}"); i < 0 {
			v.suffix = "" // $NAME has no clear end
		}
	}
	return imageTag(v)
}

func dockerSecret(t *target) outcome {
	var r tally
	for _, p := range t.ins.pairs() {
		if writtenSecret(p[0], p[1]) {
			r.fail(t.v, "the value of %s is written here", p[0])
		}
	}
	return r.result()
}

func dockerSecretArgument(t *target) outcome {
	var r tally
	for _, p := range t.ins.pairs() {
		if p[1] == "" && secretNameRX.MatchString(p[0]) {
			r.fail(t.v, "the build argument %s looks like a secret", p[0])
		}
	}
	return r.result()
}

var secretFileRX = regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.(?:local|prod|production|live))?|id_(?:rsa|dsa|ecdsa|ed25519)|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.aws(?:/credentials)?|\.ssh|\.kube(?:/config)?|\.docker/config\.json|[^/]*(?:private|privkey|server|tls)[^/]*\.key|[^/]*\.(?:pfx|p12|jks|keystore|kdbx))/?$`)

func dockerSecretFile(t *target) outcome {
	files := words(t.ins.args)
	if strings.HasPrefix(t.ins.args, "[") {
		files = nil
		if json.Unmarshal([]byte(t.ins.args), &files) != nil {
			return unknown(t.v, "the list of files could not be read")
		}
	}
	var r tally
	for i, f := range files {
		if i < len(files)-1 && secretFileRX.MatchString(f) {
			r.fail(t.v, "copies %s", f)
		}
	}
	return r.result()
}

func dockerAdd(t *target) outcome {
	if slices.ContainsFunc(t.ins.flags, func(f string) bool { return strings.HasPrefix(f, "--checksum=") }) {
		return pass()
	}
	for _, f := range words(strings.Trim(t.ins.args, "[]")) {
		f = strings.ToLower(strings.Trim(f, `",`))
		if (strings.HasPrefix(f, "http://") || strings.HasPrefix(f, "https://")) && !strings.HasSuffix(f, ".git") && !strings.Contains(f, ".git#") {
			return fail(t.v, "a file from the internet has no checksum")
		}
	}
	return pass()
}

// A shell, or another language that reads its program from the pipe. With -c or -m
// the download is only data.
const (
	before   = `(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:\S+=\S*\s+)*)?(?:\S*/)?`
	shell    = before + `(?:ba|da|z|a|k)?sh\b`
	language = before + `(?:python[0-9.]*|perl|ruby|node|php)(?:\s+-)?\s*(?:[;&|)\n]|$|-\s)`
	rest     = `(?:[^;&]|&[^&\s])*` // up to the end of the command; an address can have a single &
	quoted   = "(?:[\"']?\\$\\(|<\\(|[\"']?`)\\s*(?:curl|wget)\\s"
)

var (
	downloadRunRX = regexp.MustCompile(`\b(?:curl|wget)\s` + rest + `\|\s*(?:` + shell + `|` + language + `)|\b(?:` + shell + `|python[0-9.]*|perl|ruby|node|php|source|eval)\s+(?:-\S+\s+)*` + quoted)
	tlsOffRX      = regexp.MustCompile(`\bcurl\b(?:\s[^;&|]*)?\s(?:--insecure|-[a-zA-Z]*k[a-zA-Z]*)(?:\s|$)|(?i:\s--no-check-certificate|\bpip[0-9.]*\b[^;&|]*\s--trusted-host|strict-ssl[\s=]+["']?false|http\.sslverify[\s=]+["']?(?:false|0)|NODE_TLS_REJECT_UNAUTHORIZED[\s=]+["']?0|GIT_SSL_NO_VERIFY[\s=]+["']?(?:1|true)|PYTHONHTTPSVERIFY[\s=]+["']?0|Verify-Peer[\s=]+["']?false)`)
	unsignedRX    = regexp.MustCompile(`(?i)\bapt(?:-get)?\b[^;&|]*\s(?:--allow-unauthenticated|--force-yes)|AllowUnauthenticated[\s=]+["']?(?:true|1|yes)|\bapk\b[^;&|]*\s--allow-untrusted|\b(?:yum|dnf|microdnf|zypper|tdnf)\b[^;&|]*\s--no-?gpg-?checks?|\brpm\b[^;&|]*\s--(?:nosignature|nogpg)|\[\s*trusted\s*=\s*yes|[^a-z]gpgcheck\s*=\s*0`)
	sudoRX        = regexp.MustCompile(`\b(?:apt-get|apt|apk|dnf|yum|microdnf|tdnf|zypper)\b[^;&|]*\s(?:install|add)\s[^;&|]*\bsudo(?:\s|$)|\bNOPASSWD\b`)
	sshRX         = regexp.MustCompile(`\b(?:apt-get|apt|apk|dnf|yum|microdnf|tdnf|zypper)\b[^;&|]*\s(?:install|add)\s[^;&|]*\b(?:openssh-server|dropbear)\b`)
	passwordRX    = regexp.MustCompile(`\becho\s+(?:-\S+\s+)*["']?[\w.-]+:[^$\s"'][^\s"']*["']?\s*\|\s*(?:sudo\s+)?chpasswd|\bpasswd\s+(?:\S+\s+)*(?:-d|--delete)\b|\b(?:useradd|usermod)\b[^;&|]*\s(?:-p|--password)[\s=]+["']?[^$\s"']`)
	chmodRX       = regexp.MustCompile(`\bchmod\s+((?:--?[A-Za-z-]+\s+)*)([0-7]{3,4}|[ugoa]*[-+=][rwxXst]*(?:,[ugoa]*[-+=][rwxXst]*)*)(?:\s|$)`)
)

// script is what a RUN line gives to the shell. The JSON form has no shell, but it
// can start one. An "or" is no pipe.
func (in *instruction) script() string {
	text := in.args
	if strings.HasPrefix(text, "[") {
		var list []string
		if json.Unmarshal([]byte(text), &list) == nil {
			text = strings.Join(list, " ")
		}
	}
	return strings.ReplaceAll(text+"\n"+strings.ReplaceAll(in.body, "\n", " ;\n"), "||", ";")
}

func runMatch(what string, rx *regexp.Regexp) func(*target) outcome {
	return func(t *target) outcome {
		if rx.MatchString(t.ins.script()) {
			return fail(t.v, "%s", what)
		}
		return pass()
	}
}

// modes returns the rights that are set in this step.
func (in *instruction) modes() []string {
	var out []string
	for _, m := range chmodRX.FindAllStringSubmatch(in.script(), -1) {
		out = append(out, m[2])
	}
	for _, f := range in.flags {
		if mode, ok := strings.CutPrefix(f, "--chmod="); ok {
			out = append(out, mode)
		}
	}
	return out
}

func dockerWritable(t *target) outcome {
	for _, mode := range t.ins.modes() {
		if n, err := strconv.ParseUint(mode, 8, 16); err == nil {
			if n&0o002 != 0 && n&0o1000 == 0 { // the sticky bit of /tmp makes it safe
				return fail(t.v, "sets the rights %s", mode)
			}
			continue
		}
		for _, part := range strings.Split(mode, ",") {
			who, rights, ok := strings.Cut(strings.Replace(part, "=", "+", 1), "+")
			if ok && strings.ContainsAny(who, "oa") && strings.Contains(rights, "w") && !strings.Contains(mode, "t") {
				return fail(t.v, "sets the rights %s", mode)
			}
		}
	}
	return pass()
}

func dockerSetuid(t *target) outcome {
	for _, mode := range t.ins.modes() {
		if n, err := strconv.ParseUint(mode, 8, 16); err == nil {
			if n&0o4000 != 0 {
				return fail(t.v, "sets the rights %s", mode)
			}
			continue
		}
		for _, part := range strings.Split(mode, ",") {
			who, rights, ok := strings.Cut(strings.Replace(part, "=", "+", 1), "+")
			if ok && who != "g" && who != "o" && strings.Contains(rights, "s") {
				return fail(t.v, "sets the rights %s", mode)
			}
		}
	}
	return pass()
}

func dockerSSH(t *target) outcome {
	if t.ins.name == "EXPOSE" {
		for _, p := range words(t.ins.args) {
			if p == "22" || p == "22/tcp" {
				return fail(t.v, "opens port 22")
			}
		}
		return pass()
	}
	return runMatch("installs an SSH server", sshRX)(t)
}

func dockerBuildRights(t *target) outcome {
	for _, f := range t.ins.flags {
		if f == "--security=insecure" || f == "--network=host" {
			return fail(t.v, "%s", f)
		}
	}
	return pass()
}
