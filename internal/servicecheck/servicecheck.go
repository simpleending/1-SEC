// Package servicecheck reads the settings files of database and web servers and
// names settings that help an attacker. It changes nothing, starts no program
// and opens no connection. What cannot be read is unknown, never a pass.
package servicecheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/hostcheck"
)

const (
	maxFile    = 4 << 20
	maxFiles   = 1000 // of one server
	maxDepth   = 10   // files that name files
	maxLinks   = 40
	maxServers = 200
	maxBytes   = 64 << 20 // of one server
	shownNames = 8
	maxListed  = 10_000 // folders that are listed in one run
)

var maxNames = 10_000 // files of one folder, fewer in a test

// Result is one check of one server.
type Result struct {
	hostcheck.Result
	Service string `json:"service"`
	File    string `json:"file"` // where its settings begin
}

type service struct {
	name  string
	files []string // patterns of the file where the settings begin
	check func(*server)
}

var services = []service{
	{"PostgreSQL", []string{
		"/etc/postgresql/*/*/postgresql.conf", "/var/lib/pgsql/data/postgresql.conf", "/var/lib/pgsql/*/data/postgresql.conf",
		"/var/lib/postgresql/data/postgresql.conf", "/var/lib/postgresql/*/docker/postgresql.conf", "/var/lib/postgres/data/postgresql.conf",
		"/usr/local/var/postgres*/postgresql.conf", "/opt/homebrew/var/postgres*/postgresql.conf",
	}, checkPostgres},
	{"MySQL or MariaDB", []string{"/etc/my.cnf", "/etc/mysql/my.cnf", "/usr/local/etc/my.cnf", "/opt/homebrew/etc/my.cnf"}, checkMySQL},
	{"Redis or Valkey", []string{
		"/etc/redis/redis*.conf", "/etc/redis/[0-9]*.conf", "/etc/redis.conf", "/etc/valkey/valkey*.conf", "/etc/valkey/[0-9]*.conf",
		"/usr/local/etc/redis.conf", "/usr/local/etc/redis/redis*.conf", "/opt/homebrew/etc/redis.conf",
		"/usr/local/etc/valkey.conf", "/usr/local/etc/valkey/valkey*.conf", "/opt/homebrew/etc/valkey.conf",
	}, checkRedis},
	{"MongoDB", []string{"/etc/mongod.conf", "/etc/mongodb.conf", "/etc/mongo/mongod.conf", "/usr/local/etc/mongod.conf", "/opt/homebrew/etc/mongod.conf"}, checkMongo},
	{"nginx", []string{"/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/etc/nginx/nginx.conf", "/opt/homebrew/etc/nginx/nginx.conf"}, checkNginx},
	{"Apache", []string{
		"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/usr/local/apache2/conf/httpd.conf", "/etc/apache2/httpd.conf",
		"/usr/local/etc/httpd/httpd.conf", "/opt/homebrew/etc/httpd/httpd.conf",
	}, checkApache},
}

// Names lists the servers that Run knows.
func Names() []string {
	names := make([]string, len(services))
	for i, s := range services {
		names[i] = s.name
	}
	return names
}

// Run looks for the servers in the folder that is the root of a system: "/", or
// the files of an image. notes say what was left out.
func Run(ctx context.Context, folder string) (results []Result, notes []string, err error) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	d := &disk{root: root}
	for _, s := range services {
		var mains []string
		seen := map[string]bool{}
		for _, pattern := range s.files {
			found, err := d.glob(pattern)
			if err != nil {
				notes = append(notes, fmt.Sprintf("%s: %s cannot be read: %s", s.name, pattern, reason(err)))
			}
			for _, name := range found {
				if actual, err := d.resolve(name); err == nil && !seen[actual] {
					seen[actual] = true
					mains = append(mains, name)
				}
			}
		}
		if len(mains) > maxServers {
			notes = append(notes, fmt.Sprintf("%s: only the first %d of %d were looked at", s.name, maxServers, len(mains)))
			mains = mains[:maxServers]
		}
		for _, main := range mains {
			if ctx.Err() != nil {
				return results, notes, ctx.Err()
			}
			v := &server{disk: d, name: s.name, main: main}
			s.check(v)
			results = append(results, v.results...)
		}
	}
	return results, notes, nil
}

// server is one server on its way through the checks.
type server struct {
	disk    *disk
	name    string
	main    string
	read    int
	bytes   int
	blind   []string // what could not be read, so that nothing can pass
	results []Result
}

func (v *server) add(id, title, status, detail, fix string) {
	r := Result{Service: v.name, File: v.main}
	r.ID, r.Title, r.Status, r.Detail = id, title, status, core.PlainText(detail, 600)
	if status == hostcheck.Fail {
		r.Fix = fix
	}
	v.results = append(v.results, r)
}

// judge fails with what is bad. Without it, good is a pass only when all
// settings were read.
func (v *server) judge(id, title, fix string, bad []string, good string) {
	switch {
	case len(bad) > 0:
		v.add(id, title, hostcheck.Fail, list(bad), fix)
	case len(v.blind) > 0:
		v.unknown(id, title, "not all settings were read: "+list(v.blind))
	default:
		v.add(id, title, hostcheck.Pass, good, "")
	}
}

// absent keeps a finding that something is not set only when all was read: it
// could stand in the part that is missing.
func (v *server) absent(what ...string) []string {
	if len(v.blind) > 0 {
		return nil
	}
	return what
}

func (v *server) unknown(id, title, detail string) { v.add(id, title, hostcheck.Unknown, detail, "") }

func (v *server) miss(name string, err error) {
	text := name + ": " + reason(err)
	if len(v.blind) < 100 && !slices.Contains(v.blind, text) {
		v.blind = append(v.blind, text)
	}
}

// open reads one file of the settings.
func (v *server) open(name string) (string, error) {
	if v.read++; v.read > maxFiles {
		return "", fmt.Errorf("more than %d files", maxFiles)
	}
	data, err := v.disk.readFile(name)
	if v.bytes += len(data); v.bytes > maxBytes {
		return "", fmt.Errorf("more than %d MiB of settings", maxBytes>>20)
	}
	return strings.TrimPrefix(string(data), "\ufeff"), err
}

func list(names []string) string {
	var once []string
	seen := map[string]bool{}
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			once = append(once, n)
		}
	}
	if len(once) <= shownNames {
		return strings.Join(once, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(once[:shownNames], "; "), len(once)-shownNames)
}

func reason(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "not enough rights, run as root"
	case errors.Is(err, fs.ErrNotExist):
		return "not found"
	}
	var place *fs.PathError
	if errors.As(err, &place) {
		err = place.Err
	}
	return err.Error()
}

// disk reads files below one folder. Links are followed as the system in that
// folder would do it, so a link of an image cannot lead out of it.
type disk struct {
	root   *os.Root
	listed int // folders so far
}

// inside turns /etc/x into the form that os.Root wants.
func inside(name string) string {
	if name = strings.TrimPrefix(path.Clean("/"+name), "/"); name == "" {
		return "."
	}
	return name
}

// resolve follows all links and returns a path without any.
func (d *disk) resolve(name string) (string, error) {
	todo := strings.Split(inside(name), "/")
	at, links := "/", 0
	for len(todo) > 0 {
		part := todo[0]
		todo = todo[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			at = path.Dir(at)
			continue
		}
		next := path.Join(at, part)
		info, err := d.root.Lstat(inside(next))
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			at = next
			continue
		}
		if links++; links > maxLinks {
			return "", errors.New("too many links")
		}
		target, err := d.root.Readlink(inside(next))
		if err != nil {
			return "", err
		}
		target = strings.ReplaceAll(target, `\`, "/")
		if path.IsAbs(target) {
			at = "/"
		}
		todo = append(strings.Split(target, "/"), todo...)
	}
	return at, nil
}

func (d *disk) readFile(name string) ([]byte, error) {
	actual, err := d.resolve(name)
	if err != nil {
		return nil, err
	}
	// Look before opening: a named pipe would wait for a writer.
	info, err := d.root.Lstat(inside(actual))
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("no ordinary file")
	}
	f, err := d.root.Open(inside(actual))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(data) > maxFile {
		err = fmt.Errorf("larger than %d MiB", maxFile>>20)
	}
	return data, err
}

func (d *disk) isFolder(name string) bool {
	actual, err := d.resolve(name)
	if err != nil {
		return false
	}
	info, err := d.root.Lstat(inside(actual))
	return err == nil && info.IsDir()
}

// names lists a folder in the order of the alphabet. When a limit leaves
// something out, it is an error, with the names up to there.
func (d *disk) names(folder string) ([]string, error) {
	actual, err := d.resolve(folder)
	if err != nil {
		return nil, err
	}
	if d.listed++; d.listed > maxListed {
		return nil, fmt.Errorf("more than %d folders were listed", maxListed)
	}
	f, err := d.root.Open(inside(actual))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(maxNames + 1)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if len(names) > maxNames {
		names, err = names[:maxNames], fmt.Errorf("the folder holds more than %d files, and the rest was left out", maxNames)
	}
	slices.Sort(names)
	return names, err
}

// glob finds what fits the pattern of a full path. A folder that does not exist
// gives nothing; one that cannot be read is an error.
func (d *disk) glob(pattern string) ([]string, error) {
	found := []string{"/"}
	var problem error
	for part := range strings.SplitSeq(strings.Trim(path.Clean(pattern), "/"), "/") {
		var next []string
		for _, at := range found {
			if !strings.ContainsAny(part, `*?[`) {
				name := path.Join(at, part)
				_, err := d.resolve(name)
				if err == nil {
					next = append(next, name)
				} else if !errors.Is(err, fs.ErrNotExist) {
					problem = err
				}
				continue
			}
			names, err := d.names(at)
			if err != nil && !errors.Is(err, fs.ErrNotExist) && d.isFolder(at) {
				problem = err
			}
			for _, name := range names {
				// Like a shell, a star does not take a file that starts with a dot.
				if name[0] == '.' && part[0] != '.' {
					continue
				}
				if fits, err := path.Match(part, name); err == nil && fits {
					next = append(next, path.Join(at, name))
				}
			}
		}
		if found = next; len(found) > maxFiles {
			return found[:maxFiles], fmt.Errorf("more than %d files", maxFiles)
		}
	}
	return found, problem
}

// include returns the files that a setting names, for a path or a pattern. A
// plain name that is missing is an error.
func (d *disk) include(name string) ([]string, error) {
	found, err := d.glob(name)
	if err == nil && len(found) == 0 && !strings.ContainsAny(name, `*?[`) {
		err = fs.ErrNotExist
	}
	return found, err
}

// full makes a path that a settings file names relative to its folder.
func full(folder, name string) string {
	if path.IsAbs(name) {
		return path.Clean(name)
	}
	return path.Join(folder, name)
}

// onlyHere reports whether an address reaches this computer alone.
func onlyHere(address string) bool {
	address = strings.ToLower(strings.Trim(strings.TrimSpace(address), "[]"))
	return address == "localhost" || address == "::1" || strings.HasPrefix(address, "127.") || strings.HasPrefix(address, "/") || strings.HasPrefix(address, "unix:")
}

// isOn reads the usual words for yes.
func isOn(value string) bool {
	return slices.Contains([]string{"on", "yes", "true", "1"}, strings.ToLower(strings.TrimSpace(value)))
}

// isOff reads the usual words for no. Nothing is not one of them.
func isOff(value string) bool {
	return slices.Contains([]string{"off", "no", "false", "0"}, strings.ToLower(strings.TrimSpace(value)))
}
