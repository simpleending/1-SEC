package runtime

// Tells which package a file on Linux belongs to, and whether it is still the
// file that the package brought. Only the content counts: a name or a writer
// alone proves nothing.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"  // #nosec G501 -- the package list of Debian holds MD5 sums
	"crypto/sha1" // #nosec G505 -- the package list of Alpine holds SHA-1 sums
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type packageLists struct {
	root string
	rpm  func(paths []string) []byte // nil when the system has no RPM packages
}

// origins answers for all paths at once, because each list has to be read from
// start to end.
func (l packageLists) origins(paths []string) map[string]fileOrigin {
	out := map[string]fileOrigin{}
	want := map[string]string{} // as the list writes it: as it was asked
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") {
			continue
		}
		want[p] = p
		for _, top := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} { // one folder with two names
			if rest, ok := strings.CutPrefix(p, "/usr"+top); ok {
				want[top+rest] = p
			} else if strings.HasPrefix(p, top) {
				want["/usr"+p] = p
			}
		}
	}
	if len(want) == 0 {
		return out
	}
	found := func(listed, name, sum string, h func() hash.Hash, encode func([]byte) string) {
		asked, ok := want[listed]
		if !ok || out[asked].intact {
			return
		}
		intact := false
		if sum != "" {
			if f, err := os.Open(filepath.Join(l.root, filepath.FromSlash(asked))); err == nil {
				digest := h()
				if _, err := io.Copy(digest, f); err == nil {
					intact = encode(digest.Sum(nil)) == sum
				}
				_ = f.Close()
			}
		}
		text := "package " + name
		if !intact {
			text += ", but changed since"
		}
		out[asked] = fileOrigin{text: text, intact: intact}
	}
	l.debian(want, found)
	l.alpine(want, found)
	l.redHat(paths, found)
	return out
}

type foundFile func(listed, name, sum string, h func() hash.Hash, encode func([]byte) string)

func eachLine(path string, line func(string)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	scan.Buffer(nil, 1<<20)
	for scan.Scan() {
		line(scan.Text())
	}
}

func (l packageLists) debian(want map[string]string, found foundFile) {
	folder := filepath.Join(l.root, "/var/lib/dpkg")
	lists, _ := filepath.Glob(filepath.Join(folder, "info", "*.list"))
	owners := map[string]map[string]bool{}
	for _, list := range lists {
		name := strings.TrimSuffix(filepath.Base(list), ".list")
		eachLine(list, func(path string) {
			if _, ok := want[path]; ok {
				if owners[name] == nil {
					owners[name] = map[string]bool{}
				}
				owners[name][path] = true
			}
		})
	}
	if len(owners) == 0 {
		return
	}
	// The list of settings files is in the status file.
	settings, current, inside := map[string]string{}, "", false
	eachLine(filepath.Join(folder, "status"), func(line string) {
		switch {
		case strings.HasPrefix(line, "Package: "):
			current, inside = strings.TrimPrefix(line, "Package: "), false
		case strings.HasPrefix(line, "Conffiles:"):
			inside = true
		case inside && strings.HasPrefix(line, " "):
			if f := strings.Fields(line); len(f) >= 2 {
				settings[current+"\x00"+f[0]] = f[1]
			}
		default:
			inside = false
		}
	})
	for owner, paths := range owners {
		name, _, _ := strings.Cut(owner, ":")
		sums := map[string]string{}
		eachLine(filepath.Join(folder, "info", owner+".md5sums"), func(line string) {
			if sum, path, ok := strings.Cut(line, "  "); ok && paths["/"+path] {
				sums["/"+path] = sum
			}
		})
		for path := range paths {
			sum := sums[path]
			if sum == "" {
				sum = settings[name+"\x00"+path]
			}
			found(path, name, sum, md5.New, hex.EncodeToString) // #nosec G401 -- see above
		}
	}
}

func (l packageLists) alpine(want map[string]string, found foundFile) {
	name, folder, path := "", "", ""
	for _, list := range []string{"/lib/apk/db/installed", "/usr/lib/apk/db/installed"} {
		eachLine(filepath.Join(l.root, list), func(line string) {
			kind, value, _ := strings.Cut(line, ":")
			switch kind {
			case "P":
				name = value
			case "F":
				folder = value
			case "R":
				path = "/" + folder + "/" + value
			case "Z":
				if sum, ok := strings.CutPrefix(value, "Q1"); ok && want[path] != "" {
					found(path, name, sum, sha1.New, base64.StdEncoding.EncodeToString) // #nosec G401 -- see above
				}
			}
		})
	}
}

func (l packageLists) redHat(paths []string, found foundFile) {
	if l.rpm == nil {
		return
	}
	for start := 0; start < len(paths); start += 100 {
		var ask []string
		for _, p := range paths[start:min(len(paths), start+100)] {
			if strings.HasPrefix(p, "/") {
				ask = append(ask, p)
			}
		}
		if len(ask) == 0 {
			continue
		}
		for _, line := range strings.Split(string(l.rpm(ask)), "\n") {
			name, rest, ok := strings.Cut(line, " ")
			at := strings.LastIndexByte(rest, ' ')
			if !ok || at < 0 || !strings.HasPrefix(rest, "/") {
				continue
			}
			if path, sum := rest[:at], rest[at+1:]; len(sum) == 2*sha256.Size || sum == "" {
				found(path, name, sum, sha256.New, hex.EncodeToString)
			}
		}
	}
}

// askRPM asks the system's own rpm program, because its database has no simple form.
func askRPM(paths []string) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G204 -- a fixed program; each path starts with a slash, so none is an option.
	command := exec.CommandContext(ctx, "/usr/bin/rpm", append([]string{"-qf", "--qf", `[%{=NAME} %{FILENAMES} %{FILEDIGESTS}\n]`}, paths...)...)
	command.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	var out bytes.Buffer
	command.Stdout = &limitedBuffer{&out, 64 << 20}
	_ = command.Run() // it fails when one of the files belongs to no package
	return out.Bytes()
}

type limitedBuffer struct {
	to   *bytes.Buffer
	left int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := min(len(p), b.left)
	b.left -= n
	b.to.Write(p[:n])
	return len(p), nil
}

// brewFormula is the part of a Homebrew path that names the package.
var brewFormula = regexp.MustCompile(`^(/opt/homebrew|/usr/local|/home/linuxbrew/\.linuxbrew)/(?:Cellar|opt|Caskroom)/([^/]+)/`)
