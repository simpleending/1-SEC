package filecheck

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// dockerChecks follow the Docker build documentation and the NSA and CISA guide.
var dockerChecks = []check{
	{"docker-root-user", Medium, "", "Image runs as root",
		"A break-in starts with root rights in the container, which makes it far easier to get out.",
		"Make a user and add a USER line with it near the end.", []string{"image"}, dockerUser},
	{"docker-image-latest", Low, "", "Base image without a fixed version",
		"The same file can build on a different image tomorrow. A changed or replaced image comes in unseen.",
		"Name a version, or better a digest: FROM name:1.2.3@sha256:...", []string{"FROM"}, dockerBase},
	{"docker-secret-value", High, "", "Password or key written in the Dockerfile",
		"ENV and ARG values and RUN lines stay in the image. Everybody who can pull it or read this file can read them.",
		"Use RUN --mount=type=secret while building, and give secrets to the container when it starts. Replace the value, because it is known now.", []string{"ENV", "ARG", "LABEL", "RUN", "COPY", "ADD", "CMD", "ENTRYPOINT", "HEALTHCHECK"}, dockerSecret},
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
		"Save the file, compare its checksum with a known one, then run it. Better use a package.", []string{"RUN"}, dockerDownload},
	{"docker-tls-off", High, "", "Certificate check is turned off",
		"Anybody on the way can answer in the name of the server and change what is downloaded.",
		"Remove the option. If the server has its own certificate authority, add its certificate.", []string{"RUN", "ENV", "ARG"}, runMatch("the certificate of the server is not checked", tlsOffRX)},
	{"docker-unsigned-packages", High, "", "Packages are installed without a signature check",
		"A changed package from a mirror or from the network is installed without a warning.",
		"Remove the option and add the signing key of the repository.", []string{"RUN"}, runMatch("the signature of packages is not checked", unsignedRX)},
	{"docker-world-writable", Medium, "", "Files that every user can change",
		"A program with few rights can replace files that a stronger one uses.",
		"Give the rights to one user: COPY --chown=user, or chmod 750.", []string{"RUN", "COPY", "ADD"}, dockerWritable},
	{"docker-setuid", Medium, "", "Program that runs with the rights of its owner",
		"A setuid program of root is a common way from a normal user to root.",
		"Remove the setuid bit.", []string{"RUN", "COPY", "ADD"}, dockerSetuid},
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
	last := func(n int, onbuild bool) (user *instruction) {
		for _, in := range d.ins {
			if in.name == "USER" && in.stage == n && in.onbuild == onbuild {
				user = in
			}
		}
		return user
	}
	for n := len(d.stages) - 1; ; {
		st := d.stages[n]
		// Without a USER line the user comes from the base, which can be an earlier
		// stage. Its ONBUILD lines run before everything in this one.
		earlier := d.stageOf(st.base, n)
		user := last(n, false)
		if user == nil && earlier >= 0 {
			user = last(earlier, true)
		}
		if user != nil {
			at := &value{line: user.line}
			if !user.words[0].known {
				return unknown(at, "the user is given at build time")
			}
			name, _, _ := strings.Cut(strings.TrimSpace(user.words[0].text), ":")
			if name, _, _ = strings.Cut(name, " "); name == "" {
				return fail(at, "the last USER line is empty, which means root")
			}
			if id, err := strconv.Atoi(name); err == nil && id == 0 || strings.EqualFold(name, "root") || strings.EqualFold(name, "ContainerAdministrator") {
				return fail(at, "the last USER line is %s", name)
			}
			if d.secondRoot(name) {
				return fail(at, "the last USER line is %s, and this account gets the number 0 of root", name)
			}
			if d.faulty {
				return unknown(at, "the file could not be read to its end")
			}
			return pass()
		}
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

// secondRoot says if the account is made with the number of root.
func (d *dockerfile) secondRoot(name string) bool {
	rx := regexp.MustCompile(`\b(?:useradd|adduser|usermod)\b[^;&|\n]*\s(?:-[a-zA-Z]*u|--uid)[\s=]*0+\s(?:[^;&|\n]*\s)?` + regexp.QuoteMeta(name) + `(?:\s|$)|(?:^|[\s"'])` + regexp.QuoteMeta(name) + `:[^:\s]*:0+:`)
	return slices.ContainsFunc(d.ins, func(in *instruction) bool {
		return in.name == "RUN" && !in.onbuild && rx.MatchString(in.script())
	})
}

var rootlessRX = regexp.MustCompile(`(?i)nonroot|non-root|rootless|unprivileged`)

func dockerBase(t *target) outcome {
	st := t.docker.stages[t.ins.stage]
	if strings.EqualFold(st.base, "scratch") || t.docker.stageOf(st.base, t.ins.stage) >= 0 {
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
	for _, p := range t.ins.settings {
		r.secret(t.v, p.name, writtenSecret(p.name, p.value.text), p.repeated)
	}
	if t.ins.settings == nil {
		if what := secretIn(t.ins.script() + "\n" + t.ins.body); what != "" {
			r.fail(t.v, "%s is written here", what)
		}
	}
	return r.result()
}

func dockerSecretArgument(t *target) outcome {
	var r tally
	for _, p := range t.ins.settings {
		if p.value.text == "" && secretName(p.name) {
			r.fail(t.v, "the build argument %s looks like a secret", p.name)
		}
	}
	return r.result()
}

var secretFileRX = regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.(?:local|prod|production|live))?|id_(?:rsa|dsa|ecdsa|ed25519)|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.htpasswd|\.vault-token|\.aws(?:/credentials)?|\.ssh|\.kube(?:/config)?|\.docker/config\.json|[^/]*(?:service[-_]?account|credentials)[^/]*\.json|terraform\.tfstate|[^/]*(?:private|privkey|server|tls)[^/]*\.key|[^/]*(?:private|privkey)[^/]*\.pem|[^/]*\.(?:pfx|p12|jks|keystore|kdbx))[*?]*/?$`)

var secretFolderRX = regexp.MustCompile(`(?:^|/)\.(?:aws|ssh|kube)/?$`)

func dockerSecretFile(t *target) outcome {
	var r tally
	built := slices.ContainsFunc(t.ins.flags, func(f string) bool { return strings.HasPrefix(f, "--from=") })
	for i, f := range t.ins.words {
		switch {
		case i == len(t.ins.words)-1: // the target
		case built && secretFolderRX.MatchString(f.text):
			r.unknown(t.v, "copies the folder %s of an earlier step. What is in it is not known here", f.text)
		case secretFileRX.MatchString(f.text):
			r.fail(t.v, "copies %s", f.text)
		case !f.known && strings.Contains(lastPart(f.text), "$"):
			r.unknown(t.v, "the name of a file is given at build time")
		}
	}
	return r.result()
}

func dockerAdd(t *target) outcome {
	if slices.ContainsFunc(t.ins.flags, func(f string) bool { return strings.HasPrefix(f, "--checksum=") && f != "--checksum=" }) {
		return pass()
	}
	var r tally
	for i, w := range t.ins.words {
		f := strings.ToLower(w.text)
		switch {
		case i == len(t.ins.words)-1:
		case (strings.HasPrefix(f, "http://") || strings.HasPrefix(f, "https://")) && !gitRX.MatchString(f):
			r.fail(t.v, "a file from the internet has no checksum")
		case !w.known && strings.HasPrefix(f, "$"):
			r.unknown(t.v, "what is added is given at build time")
		}
	}
	return r.result()
}

// An address of a git repository, which has its own check of the content.
var gitRX = regexp.MustCompile(`^https?://[^?#]*\.git(?:#|\?|$)`)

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
	downloadRunRX = regexp.MustCompile(`\b(?:curl|wget)\s` + rest + `\|&?\s*(?:` + shell + `|` + language + `)|\b(?:` + shell + `|python[0-9.]*|perl|ruby|node|php|source|eval)\s+(?:-\S+\s+)*` + quoted + `|(?:^|[\s;&|])\.\s+<\(\s*(?:curl|wget)\s` +
		`|(?i:\b(?:iex|invoke-expression)\b[^;\n]*(?:\b(?:iwr|irm|curl|wget|invoke-webrequest|invoke-restmethod)\b|\.downloadstring\b)|(?:\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b|\.downloadstring\b)[^;\n]*\|\s*(?:iex|invoke-expression)\b)`)
	tlsOffRX   = regexp.MustCompile(`\bcurl\b(?:\s[^;&|]*)?\s(?:--insecure|-[a-zA-Z]*k[a-zA-Z]*)(?:\s|$)|(?i:\s--no-check-certificate|\bpip[0-9.]*\b[^;&|]*\s--trusted-host|strict-ssl[\s=]+["']?false|http\.sslverify[\s=]+["']?(?:false|0)|NODE_TLS_REJECT_UNAUTHORIZED[\s=]+["']?0|GIT_SSL_NO_VERIFY[\s=]+["']?(?:1|true)|PYTHONHTTPSVERIFY[\s=]+["']?0|Verify-Peer[\s=]+["']?false)|\binsecure\b[^;&|\n]*>\s*\S*\.curlrc\b`)
	unsignedRX = regexp.MustCompile(`(?i)\bapt(?:-get)?\b[^;&|]*\s(?:--allow-unauthenticated|--force-yes)|AllowUnauthenticated[\s=]+["']?(?:true|1|yes)|\bapk\b[^;&|]*\s--allow-untrusted|\b(?:yum|dnf|microdnf|zypper|tdnf)\b[^;&|]*\s--no-?gpg-?checks?|\brpm\b[^;&|]*\s--(?:nosignature|nogpg)|\[\s*trusted\s*=\s*yes|[^a-z]gpgcheck\s*=\s*0`)
	sudoRX     = regexp.MustCompile(`\b(?:apt-get|apt|apk|dnf|yum|microdnf|tdnf|zypper)\b[^;&|]*\s(?:install|add)\s[^;&|]*\bsudo(?:\s|$)|\bNOPASSWD\b`)
	sshRX      = regexp.MustCompile(`\b(?:apt-get|apt|apk|dnf|yum|microdnf|tdnf|zypper)\b[^;&|]*\s(?:install|add)\s[^;&|]*\b(?:openssh-server|dropbear)\b`)
	// passwd must be a command here, not the file /etc/passwd.
	passwordRX = regexp.MustCompile(`\b(?:echo|printf)\s+(?:-\S+\s+)*["']?[\w.-]+:[^$\s"'][^\s"']*["']?\s*\|\s*(?:sudo\s+)?(?:/\S*/)?chpasswd|\bchpasswd\b[^;&|\n]*<<<\s*["']?[\w.-]+:[^$\s"']|(?:^|[;&|({\n]|\b(?:sudo|then|do|else))\s*(?:/\S*/)?passwd\s+(?:[^\s;&|]+\s+)*(?:-[a-z]*d|--delete|--stdin)\b|\b(?:useradd|usermod)\b[^;&|]*\s(?:-[a-zA-Z]*p|--password)[\s=]+["']?[^$\s"'!*]`)
	makeRX     = regexp.MustCompile(`\b(?:install|mkdir)\s(?:[^;&|\n]*\s)?(?:-m\s*|--mode[=\s]\s*)["']?([0-7]{3,4})\b`)
	chmodRX    = regexp.MustCompile(`\bchmod\s+((?:--?[A-Za-z-]+\s+)*)["']?([0-7]{3,4}|[ugoa]*[-+=][rwxXst]*(?:,[ugoa]*[-+=][rwxXst]*)*)["']?(?:\s|$)`)
)

var (
	savedRX   = regexp.MustCompile(`\b(?:curl|wget)(?:\s[^;&|\n]*?)?(?:\s-[a-zA-Z]*[oO]\s*|\s--(?:output|output-document|remote-name)[=\s]\s*|>\s*|\s(?:https?:/))["']?([\w./:~$\{}-]*[\w-])`)
	comparesX = regexp.MustCompile(`(?i)\b(?:sha\d+sum|shasum|md5sum|b2sum|gpgv?|cosign|minisign|openssl\s+dgst|get-filehash|rpm\s+-K)\b`)
)

// dockerDownload looks for a download that is run without a look at its checksum: from
// a pipe, or from a file in the same step.
func dockerDownload(t *target) outcome {
	script := t.ins.script()
	if downloadRunRX.MatchString(script) {
		return fail(t.v, "a download goes straight into a program")
	}
	if comparesX.MatchString(script) {
		return pass()
	}
	const most = 20
	for _, m := range savedRX.FindAllStringSubmatchIndex(script, most) {
		name := script[m[2]:m[3]]
		if len(name) < 2 || len(name) > 200 {
			continue
		}
		name = regexp.QuoteMeta(path.Base(name))
		run := regexp.MustCompile(`(?:^|[;&|\n]|\s(?:then|do|exec|sudo))\s*(?:(?:` + shell + `|source|\.|python[0-9.]*|perl|ruby|node|php)\s+(?:-\S+\s+)*["']?\S*/?|["']?(?:\./|/\S*/))` + name + `["']?(?:[\s;&|]|$)`)
		if run.MatchString(script[m[3]:]) {
			return fail(t.v, "a downloaded file is run, and its checksum is not compared")
		}
	}
	return pass()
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
	for _, m := range makeRX.FindAllStringSubmatch(in.script(), -1) {
		out = append(out, m[1])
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
		if strings.Contains(mode, "$") {
			return unknown(t.v, "the rights are given at build time")
		}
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
		var r tally
		for _, p := range t.ins.words {
			port, kind, _ := strings.Cut(p.text, "/")
			from, to, ok := strings.Cut(port, "-")
			if !ok {
				to = from
			}
			a, err1 := strconv.Atoi(from)
			b, err2 := strconv.Atoi(to)
			switch {
			case !p.known:
				r.unknown(t.v, "a port is given at build time")
			case err1 == nil && err2 == nil && a <= 22 && b >= 22 && !strings.EqualFold(kind, "udp"):
				r.fail(t.v, "opens port 22")
			}
		}
		return r.result()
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
