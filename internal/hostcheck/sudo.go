package hostcheck

import (
	"bufio"
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"
)

// sudoRules calls each for every line of the sudo rules that is not a comment,
// in the files that sudo itself reads. problem says why a part is missing.
func (h *host) sudoRules(each func(file, rule string)) (files int, problem *outcome) {
	stop := func(o outcome) (int, *outcome) { return files, &o }
	queue, seen := []string{"/etc/sudoers"}, map[string]bool{}
	for i := 0; i < len(queue); i++ {
		name := queue[i]
		if seen[name] {
			continue
		}
		if seen[name] = true; len(seen) > maxFiles {
			return stop(unknown("more than %d sudo rule files", maxFiles))
		}
		files = len(seen)
		data, err := h.Read(name)
		if err != nil {
			return stop(why(err, name))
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
					return stop(why(err, fields[1]))
				}
				slices.Sort(inside)
				for _, file := range inside { // sudo skips these names
					if base := path.Base(file); !strings.Contains(base, ".") && !strings.HasSuffix(base, "~") {
						queue = append(queue, file)
					}
				}
			default:
				rule := lines.Text()
				if cut := sudoComment.FindStringIndex(rule); cut != nil {
					rule = rule[:cut[0]]
				}
				if strings.TrimSpace(rule) != "" {
					each(name, rule)
				}
			}
		}
		if err := lines.Err(); err != nil {
			return stop(why(err, name))
		}
	}
	return files, nil
}

// "#1000" is a user ID and no comment.
var sudoComment = regexp.MustCompile(`(^|\s)#([^0-9]|$)`)

func sudoPath(from, name string) string {
	name = strings.Trim(name, `"`)
	if path.IsAbs(name) {
		return path.Clean(name)
	}
	return path.Join(path.Dir(from), name)
}

func sudoNoPassword(h *host) outcome {
	if !h.exists("/etc/sudoers") {
		return unknown("not installed: there is no /etc/sudoers")
	}
	var found []string
	files, problem := h.sudoRules(func(file, rule string) {
		if strings.Contains(rule, "NOPASSWD") || strings.Contains(rule, "!authenticate") {
			found = append(found, strings.Fields(rule)[0]+" in "+file)
		}
	})
	if problem != nil {
		return *problem
	}
	if len(found) > 0 {
		return fail("rules without a password: %s", list(found))
	}
	return pass("no rule in %d file(s) skips the password", files)
}

var (
	sudoItem  = regexp.MustCompile(`^(%?)(#?)([A-Za-z0-9_][A-Za-z0-9_.@$-]*)$`)
	sudoAlias = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	// everything, as root
	sudoAll = regexp.MustCompile(`^\s*(\((ALL|root)\b[^)]*\))?\s*([A-Z_]+\s*:\s*)*ALL\s*$`)
	// the password of somebody else is asked, so the rule alone gives nothing
	sudoOtherPassword = regexp.MustCompile(`(^|[\s,])(targetpw|rootpw)\b`)
)

// sudoUsers finds the accounts that a sudo rule names, by name, by number or by
// group. missing says which rules were not read or not understood.
func (h *host) sudoUsers(passwd, groups [][]string) (users map[string]bool, missing []string) {
	users = map[string]bool{}
	if !h.exists("/etc/sudoers") {
		return users, nil
	}
	miss := func(what string) {
		if !slices.Contains(missing, what) {
			missing = append(missing, what)
		}
	}
	otherPassword := false
	var everybody []string
	_, problem := h.sudoRules(func(_, rule string) {
		first := strings.Fields(rule)[0]
		who, what, isRule := strings.Cut(rule, "=")
		switch {
		case strings.HasPrefix(first, "Defaults"):
			otherPassword = otherPassword || sudoOtherPassword.MatchString(rule)
			return
		case first == "User_Alias":
			miss("the sudo rules use names for lists of people (User_Alias), which are not worked out here")
			return
		case first == "Host_Alias" || first == "Runas_Alias" || first == "Cmnd_Alias" || first == "Cmd_Alias":
			return
		case !isRule:
			return
		}
		list := sudoList(who)
		if slices.ContainsFunc(list, func(item string) bool { return strings.HasPrefix(item, "!") }) {
			miss("a sudo rule is for everybody except some people")
			return
		}
		for _, item := range list {
			part := sudoItem.FindStringSubmatch(item)
			switch {
			case item == "ALL":
				everybody = append(everybody, what)
			case part == nil || part[1] == "" && sudoAlias.MatchString(item):
				miss("a sudo rule names people in a way that is not worked out here")
			case part[1] == "": // ana or #1000
				for _, f := range passwd {
					if len(f) > 2 && (part[2] == "" && f[0] == part[3] || part[2] != "" && f[2] == part[3]) {
						users[f[0]] = true
					}
				}
			default: // %wheel or %#27
				for _, g := range groups {
					if part[2] == "" && g[0] != part[3] || part[2] != "" && g[2] != part[3] {
						continue
					}
					if len(g) > 3 {
						for _, name := range strings.Split(g[3], ",") {
							users[name] = true
						}
					}
					for _, f := range passwd {
						if len(f) > 3 && f[3] == g[2] {
							users[f[0]] = true
						}
					}
				}
			}
		}
	})
	if problem != nil {
		miss(problem.detail)
	}
	for _, what := range everybody {
		switch {
		case !sudoAll.MatchString(what):
			miss("a sudo rule lets everybody run some programs")
		case !otherPassword || strings.Contains(what, "NOPASSWD"):
			for _, f := range passwd {
				users[f[0]] = true
			}
		}
	}
	return users, missing
}

// sudoList splits the people of a rule from the computers that follow them:
// "ana, bo ALL" gives ana and bo.
func sudoList(text string) (items []string) {
	text = strings.TrimSpace(text)
	for {
		end := strings.IndexAny(text, ", \t")
		if strings.ContainsAny(text[:max(end, 0)], `"\`) { // a name with spaces
			return append(items, `"`)
		}
		if end < 0 {
			return append(items, text)
		}
		items = append(items, text[:end])
		rest := strings.TrimLeft(text[end:], " \t")
		if !strings.HasPrefix(rest, ",") {
			return items
		}
		text = strings.TrimLeft(rest[1:], " \t")
	}
}
