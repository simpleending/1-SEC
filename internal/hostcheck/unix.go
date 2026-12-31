package hostcheck

// Checks that Linux and macOS share: the SSH server, sudo, file permissions
// and the PATH.

import (
	"bufio"
	"bytes"
	"cmp"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

var sshdPaths = []string{"/usr/sbin/sshd", "/sbin/sshd"}

const (
	sshConfig = "/etc/ssh/sshd_config"
	sshDir    = "/etc/ssh"
)

type sshSettings struct {
	values map[string]string // from sshd -T, or the first value in the files
	match  map[string][]string
	source string
	broken *outcome // why nothing can be said
}

// The values that sshd uses when no file sets them.
var sshDefaults = map[string]string{
	"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
	"permitemptypasswords": "no", "maxauthtries": "6", "x11forwarding": "no", "logingracetime": "120",
	"kbdinteractiveauthentication": "yes", "usepam": "no", "authenticationmethods": "any",
}

// sshKey gives a setting its present name.
func sshKey(name string) string {
	if name = strings.ToLower(name); name == "challengeresponseauthentication" {
		return "kbdinteractiveauthentication"
	}
	return name
}

func (h *host) sshSettings() *sshSettings {
	if h.ssh != nil {
		return h.ssh
	}
	s := &sshSettings{values: map[string]string{}, match: map[string][]string{}}
	h.ssh = s
	daemon := h.program(sshdPaths...)
	if daemon == "" && !h.exists(sshConfig) {
		o := unknown("not installed: there is no SSH server here")
		s.broken = &o
		return s
	}
	files := map[string]string{}
	count := 0
	_, fileErr := h.sshFile(sshConfig, false, 0, &count, files, s.match)
	if daemon != "" {
		out, exit, err := h.Run(h.ctx, daemon, "-T")
		if err == nil && exit == 0 {
			for _, line := range strings.Split(out, "\n") {
				if key, value, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
					key = sshKey(key)
					if _, seen := s.values[key]; !seen {
						s.values[key] = value
					}
				}
			}
			if s.values["permitrootlogin"] != "" {
				s.source = "sshd -T"
				if fileErr != nil {
					s.source += "; files not readable, Match blocks not seen"
				}
				return s
			}
			s.values = map[string]string{}
		}
	}
	if fileErr != nil {
		o := why(fileErr, "the SSH server configuration")
		s.broken = &o
		return s
	}
	s.values, s.source = files, "configuration files; sshd -T not available"
	return s
}

// sshFile reads one configuration file in the order sshd does: the first value
// of a setting wins. A Match block applies only to some connections, so its
// settings are kept apart. In an included file it ends with that file.
func (h *host) sshFile(name string, inMatch bool, depth int, count *int, values map[string]string, match map[string][]string) (bool, error) {
	if *count++; depth > 8 || *count > maxFiles {
		return inMatch, errors.New("too many included files")
	}
	data, err := h.Read(name)
	if err != nil {
		return inMatch, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		i := strings.IndexAny(line, " \t=")
		if i < 0 {
			continue
		}
		key := sshKey(line[:i])
		value := strings.Trim(strings.TrimLeft(line[i:], " \t="), `"`)
		if j := strings.Index(value, " #"); j >= 0 {
			value = strings.TrimSpace(value[:j])
		}
		switch key {
		case "match":
			inMatch = !strings.EqualFold(value, "all")
		case "include":
			for _, pattern := range strings.Fields(value) {
				if !path.IsAbs(pattern) {
					pattern = path.Join(sshDir, pattern)
				}
				found, err := h.Glob(pattern)
				if err != nil {
					return inMatch, err
				}
				slices.Sort(found)
				for _, file := range found {
					if _, err := h.sshFile(file, inMatch, depth+1, count, values, match); err != nil {
						return inMatch, err
					}
				}
			}
		default:
			if inMatch {
				match[key] = append(match[key], value)
			} else if _, seen := values[key]; !seen {
				values[key] = value
			}
		}
	}
	return inMatch, nil
}

func sshCheck(key string, good func(string) bool) func(*host) outcome {
	return func(h *host) outcome {
		s := h.sshSettings()
		if s.broken != nil {
			return *s.broken
		}
		value, set := s.values[key]
		if !set {
			value = sshDefaults[key]
		}
		if !good(strings.ToLower(value)) {
			return fail("%s is %s (%s)", key, value, s.source)
		}
		for _, other := range s.match[key] {
			if !good(strings.ToLower(other)) {
				return unknown("%s is %s, but a Match block sets %s for some connections; check it by hand", key, value, other)
			}
		}
		return pass("%s is %s (%s)", key, value, s.source)
	}
}

func isNo(v string) bool { return v == "no" }

// sshPasswords also looks at the keyboard-interactive way, through which PAM
// takes the same password.
func sshPasswords(h *host) outcome {
	s := h.sshSettings()
	if methods := strings.Fields(s.values["authenticationmethods"]); s.broken == nil && len(methods) > 0 && len(s.match["authenticationmethods"]) == 0 &&
		!slices.ContainsFunc(methods, func(way string) bool { return !strings.Contains(way, "publickey") }) {
		return pass("every sign-in needs a key: authenticationmethods is %s (%s)", s.values["authenticationmethods"], s.source)
	}
	o := sshCheck("passwordauthentication", isNo)(h)
	if o.status != Pass || !strings.EqualFold(cmp.Or(s.values["usepam"], sshDefaults["usepam"]), "yes") {
		return o
	}
	if other := sshCheck("kbdinteractiveauthentication", isNo)(h); other.status != Pass {
		other.detail += "; with UsePAM yes this also takes passwords"
		return other
	}
	return o
}

// seconds reads an sshd time such as 120, 2m or 1h30m.
func seconds(v string) int {
	total, n := 0, 0
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			n = n*10 + int(r-'0')
		case r == 's':
			total, n = total+n, 0
		case r == 'm':
			total, n = total+n*60, 0
		case r == 'h':
			total, n = total+n*3600, 0
		case r == 'd':
			total, n = total+n*86400, 0
		case r == 'w':
			total, n = total+n*604800, 0
		default:
			return -1
		}
		if n > 1e9 || total > 1e9 {
			return -1
		}
	}
	return total + n
}

var (
	sshRootCheck = check{"ssh-root-login", "SSH: no root sign-in with a password", "Set PermitRootLogin no (or prohibit-password) in the SSH server configuration.",
		sshCheck("permitrootlogin", func(v string) bool { return v != "yes" })}
	sshPasswordCheck = check{"ssh-password-auth", "SSH: keys instead of passwords", "Set PasswordAuthentication no and KbdInteractiveAuthentication no after every user has a working SSH key.",
		sshPasswords}
	sshEmptyCheck = check{"ssh-empty-passwords", "SSH: no empty passwords", "Set PermitEmptyPasswords no in the SSH server configuration.",
		sshCheck("permitemptypasswords", isNo)}
)

// permissions fails when the file has any of the forbidden bits or another owner.
func permissions(name string, forbidden fs.FileMode) func(*host) outcome {
	return func(h *host) outcome {
		m, err := h.Stat(name)
		if err != nil {
			return why(err, name)
		}
		if !m.OwnerSet {
			return unknown("the owner of %s cannot be read", name)
		}
		if m.UID != 0 {
			return fail("%s belongs to user ID %d, not root", name, m.UID)
		}
		if extra := m.Mode.Perm() & forbidden; extra != 0 {
			return fail("%s has mode %04o", name, m.Mode.Perm())
		}
		return pass("%s has mode %04o", name, m.Mode.Perm())
	}
}

var (
	passwdCheck = check{"passwd-permissions", "Only root can change /etc/passwd", "Run chown root and chmod 644 on /etc/passwd.",
		permissions("/etc/passwd", 0o022)}
	sudoersCheck  = check{"sudoers-permissions", "Only root can change the sudo rules", "Run chown root and chmod 440 on /etc/sudoers and the files in /etc/sudoers.d.", sudoersPermissions}
	nopasswdCheck = check{"sudo-nopasswd", "sudo always asks for a password", "Remove NOPASSWD and !authenticate from the sudo rules with visudo.", sudoNoPassword}
	pathCheck     = check{"path-writable", "No folder in the program search path is writable by everyone", "Remove write access for others from the folder, and remove relative entries from PATH.", writablePath}
)

func sudoersPermissions(h *host) outcome {
	o := permissions("/etc/sudoers", 0o022)(h)
	if o.status != Pass {
		return o
	}
	found, err := h.Glob("/etc/sudoers.d/*")
	if err != nil {
		return why(err, "/etc/sudoers.d")
	}
	for _, name := range found[:min(len(found), maxFiles)] {
		if each := permissions(name, 0o022)(h); each.status != Pass {
			return each
		}
	}
	if len(found) > maxFiles {
		return unknown("more than %d files in /etc/sudoers.d", maxFiles)
	}
	return o
}

func sudoNoPassword(h *host) outcome {
	if !h.exists("/etc/sudoers") {
		return unknown("not installed: there is no /etc/sudoers")
	}
	queue, seen := []string{"/etc/sudoers"}, map[string]bool{}
	var found []string
	for i := 0; i < len(queue); i++ {
		name := queue[i]
		if seen[name] {
			continue
		}
		if seen[name] = true; len(seen) > maxFiles {
			return unknown("more than %d sudo rule files", maxFiles)
		}
		data, err := h.Read(name)
		if err != nil {
			return why(err, name)
		}
		lines := bufio.NewScanner(bytes.NewReader(bytes.ReplaceAll(data, []byte("\\\n"), []byte(" "))))
		lines.Buffer(nil, maxRead+1)
		for lines.Scan() {
			fields := strings.Fields(lines.Text())
			if len(fields) == 0 {
				continue
			}
			switch first := fields[0]; {
			case (first == "@include" || first == "#include") && len(fields) > 1:
				queue = append(queue, sudoPath(name, fields[1]))
			case (first == "@includedir" || first == "#includedir") && len(fields) > 1:
				inside, err := h.Glob(sudoPath(name, fields[1]) + "/*")
				if err != nil {
					return why(err, fields[1])
				}
				slices.Sort(inside)
				for _, file := range inside { // sudo skips these names
					if base := path.Base(file); !strings.Contains(base, ".") && !strings.HasSuffix(base, "~") {
						queue = append(queue, file)
					}
				}
			case strings.HasPrefix(first, "#") && (len(first) < 2 || first[1] < '0' || first[1] > '9'):
			default:
				rule := lines.Text()
				if i := strings.Index(rule, " #"); i >= 0 {
					rule = rule[:i]
				}
				if strings.Contains(rule, "NOPASSWD") || strings.Contains(rule, "!authenticate") {
					found = append(found, first+" in "+name)
				}
			}
		}
		if err := lines.Err(); err != nil {
			return why(err, name)
		}
	}
	if len(found) > 0 {
		return fail("rules without a password: %s", list(found))
	}
	return pass("no rule in %d file(s) skips the password", len(seen))
}

func sudoPath(from, name string) string {
	name = strings.Trim(name, `"`)
	if path.IsAbs(name) {
		return path.Clean(name)
	}
	return path.Join(path.Dir(from), name)
}

var standardPath = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

func writablePath(h *host) outcome {
	dirs := slices.Clone(standardPath)
	var bad []string
	if h.Path != "" {
		for _, d := range strings.Split(h.Path, ":") {
			if !path.IsAbs(d) {
				bad = append(bad, "relative entry "+strconv.Quote(d))
				continue
			}
			dirs = append(dirs, path.Clean(d))
		}
	}
	slices.Sort(dirs)
	dirs = slices.Compact(dirs)
	checked := 0
	var unread error
	for _, d := range dirs[:min(len(dirs), maxFiles)] {
		m, err := h.Stat(d)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			unread = err
			continue
		}
		checked++
		if m.Mode.Perm()&0o002 != 0 {
			bad = append(bad, d)
		}
	}
	switch {
	case len(bad) > 0:
		return fail("in the PATH of this process: %s", list(bad))
	case unread != nil:
		return why(unread, "a PATH folder")
	case len(dirs) > maxFiles:
		return unknown("more than %d PATH folders", maxFiles)
	case checked == 0:
		return unknown("no PATH folder could be read")
	}
	return pass("%d folders checked, none is writable by everyone", checked)
}
