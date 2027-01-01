package cryptoscan

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- only for names
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

// FileLimits bound a scan of files. Zero values take the defaults.
type FileLimits struct {
	Files        int           // 100,000
	Time         time.Duration // 60 seconds
	ExpiringDays int           // 30
}

const (
	maxObjects = 20000 // certificates and keys kept in one report
	maxEach    = 50    // failed results of one check that are listed one by one
)

// DefaultPaths are the usual folders for certificates, keys and server settings.
func DefaultPaths() []string {
	home, _ := os.UserHomeDir()
	paths := []string{"/etc/ssl", "/etc/pki", "/etc/letsencrypt", "/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/ssh",
		"/usr/local/etc/nginx", "/usr/local/etc/httpd", "/opt/homebrew/etc/nginx", "/opt/homebrew/etc/httpd"}
	if runtime.GOOS == "windows" {
		paths = nil
		if data := os.Getenv("ProgramData"); data != "" {
			paths = append(paths, filepath.Join(data, "ssh"))
		}
	}
	if home != "" {
		paths = append(paths, filepath.Join(home, ".ssh"))
	}
	paths = slices.DeleteFunc(paths, func(p string) bool { _, err := os.Stat(p); return err != nil })
	if runtime.GOOS == "windows" {
		paths = append(paths, SystemStore)
	}
	return paths
}

// SystemStore stands for the personal and web server certificates that Windows
// keeps, among the paths of ScanFiles.
const SystemStore = "windows-certificate-store"

type fileScan struct {
	r         *Report
	end       time.Time
	limit     FileLimits
	seen      map[string]bool
	files     int
	failed    map[string][]Finding
	checked   map[string]int
	openIDs   map[string]string
	noRights  int
	tooBig    int
	stores    int      // key stores that were read, at least in part
	storeKeys int      // private keys in them
	missed    []string // key stores, or parts of them, that were not read
	system    bool     // the certificate store of Windows was read
	roots     int
	stopped   string
}

var errStop = errors.New("limit reached")

// Titles of the checks on files, and what a pass counts.
var fileChecks = []struct{ id, title, things string }{
	{"cert-dates", "Certificates on this computer are valid", "certificates"},
	{"cert-key", "Certificates have keys that are large enough", "certificates"},
	{"cert-signature", "Certificates are signed with a current method", "certificates"},
	{"key-size", "Keys are large enough", "keys"},
	{"key-rights", "Only the owner can read private keys", "private keys"},
	{"config-tls-versions", "Server settings allow no old TLS version", "settings"},
	{"config-ciphers", "Server settings allow no broken cipher", "settings"},
	{"config-hybrid-exchange", "Server settings allow key exchange that resists a quantum computer", "settings"},
}

// ScanFiles looks for certificates, keys and TLS settings below these paths. It
// keeps the kind, the size and the rights of a private key, and nothing else.
func ScanFiles(ctx context.Context, paths []string, limit FileLimits) Report {
	if limit.Files <= 0 {
		limit.Files = 100_000
	}
	if limit.Time <= 0 {
		limit.Time = 60 * time.Second
	}
	if limit.ExpiringDays <= 0 {
		limit.ExpiringDays = 30
	}
	r := Report{Kind: "files", Target: "this computer", Time: time.Now().UTC(), Gaps: []string{
		"Keys inside programs, databases, container images and hardware keys, the certificate store of macOS, and private keys in the one of Windows.",
		"Whether a program uses a file that was found.",
	}}
	s := &fileScan{r: &r, end: time.Now().Add(limit.Time), limit: limit, seen: map[string]bool{}, failed: map[string][]Finding{}, checked: map[string]int{}, openIDs: map[string]string{}}
	var missing []string
	for _, p := range paths {
		if p == SystemStore && runtime.GOOS == "windows" {
			s.systemStore()
			continue
		}
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			missing = append(missing, p)
			continue
		}
		err = filepath.WalkDir(real, func(name string, d fs.DirEntry, err error) error {
			switch {
			case ctx.Err() != nil:
				s.stopped = "the scan was stopped"
				return errStop
			case time.Now().After(s.end):
				s.stopped = fmt.Sprintf("the scan stopped after %s", limit.Time)
				return errStop
			case s.files >= limit.Files:
				s.stopped = fmt.Sprintf("the scan stopped after %d files", limit.Files)
				return errStop
			case len(r.Keys)+len(r.Certificates) >= maxObjects:
				s.stopped = fmt.Sprintf("the scan stopped after %d certificates and keys", maxObjects)
				return errStop
			case err != nil:
				s.noRights++
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			case d.IsDir():
				if name != real && skipFolder(name) {
					return fs.SkipDir
				}
				return nil
			}
			s.file(name, d)
			return nil
		})
		if err != nil {
			break
		}
	}
	s.finish(missing, len(paths))
	return r
}

// skipFolder leaves out folders whose files are kept but not in use: old
// certificates of certbot, and settings that are not turned on.
func skipFolder(name string) bool {
	base, parent := filepath.Base(name), filepath.Base(filepath.Dir(name))
	switch base {
	case "archive", "csr", "keys":
		return parent == "letsencrypt"
	case "sites-available", "conf-available", "mods-available", "modules-available":
		return true
	}
	return false
}

func (s *fileScan) file(name string, d fs.DirEntry) {
	info, err := os.Stat(name) // follows a link, as in /etc/letsencrypt/live
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			s.noRights++
		}
		return
	}
	if !info.Mode().IsRegular() {
		return
	}
	real := name
	if d.Type()&fs.ModeSymlink != 0 {
		if real, err = filepath.EvalSymlinks(name); err != nil {
			return
		}
	}
	if s.seen[real] {
		return
	}
	s.seen[real] = true
	s.files++
	if info.Size() > maxFileSize {
		if !systemFolder(name) {
			s.tooBig++
		}
		return
	}
	f, err := os.Open(name) // #nosec G304 -- the user named the folder; nothing of a private key is kept
	if err != nil {
		s.noRights++
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize))
	if err != nil {
		s.noRights++
		return
	}
	defer clear(data)
	if isKeyStore(name, data) {
		s.store(name, info, data)
		return
	}
	s.content(name, info, data)
}

func (s *fileScan) content(name string, info fs.FileInfo, data []byte) {
	base := strings.ToLower(filepath.Base(name))
	var certs []Certificate
	blocks := 0
	for rest := data; bytes.Contains(rest, []byte("-----BEGIN ")) && blocks < 2000; blocks++ {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE":
			if c, err := x509.ParseCertificate(trimTrust(block)); err == nil {
				certs = append(certs, describe(c, name))
			}
		default:
			if k, ok := keyBlock(block); ok {
				s.key(k, name, info)
			}
			clear(block.Bytes)
		}
	}
	if blocks == 0 && len(data) > 2 && data[0] == 0x30 {
		if c, err := x509.ParseCertificate(data); err == nil {
			certs = append(certs, describe(c, name))
		} else if algorithm, bits, ok := pkcs8(data); ok {
			s.key(Key{Kind: "private", Format: "DER", Algorithm: algorithm, Bits: bits, Locked: "no"}, name, info)
		}
	}
	if strings.HasSuffix(base, ".pub") || strings.HasPrefix(base, "authorized_keys") {
		for _, k := range sshPublicLines(data) {
			s.key(k, name, info)
		}
	}
	s.certificates(certs, name)
	if strings.HasSuffix(base, ".conf") || strings.HasSuffix(base, ".cnf") || strings.HasSuffix(filepath.Dir(name), "-enabled") {
		for _, set := range readSettings(data) {
			s.setting(set, name)
		}
	}
}

func (s *fileScan) certificates(certs []Certificate, name string) {
	for _, c := range certs {
		// A list of trusted roots is for others to keep current. Everything else
		// in such a file is the user's own.
		if c.CA && selfSigned(c) && (len(certs) > 20 || systemFolder(name)) {
			s.roots++
			continue
		}
		s.certificate(c)
	}
}

// systemStore reads the personal and web server certificates of Windows, and
// no private key. The lists of trusted issuers are for Windows to keep current.
func (s *fileScan) systemStore() {
	s.system = true
	missed := windowsCertificates(func(where string, der []byte) bool {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			s.missed = append(s.missed, where+" (a certificate in it cannot be read)")
			return true
		}
		sum := sha1.Sum(der) // #nosec G401 -- only the name under which Windows shows it
		where += ", thumbprint " + hex.EncodeToString(sum[:])
		// Windows makes a new one of these every day for sign-ins between
		// computers of a company, and leaves the old ones behind.
		if found := describe(c, where); strings.Contains(found.Issuer, "MS-Organization-P2P-Access") {
			s.r.Certificates = append(s.r.Certificates, found)
		} else {
			s.certificate(found)
		}
		return len(s.r.Certificates) < maxObjects
	})
	s.missed = append(s.missed, missed...)
}

// trimTrust returns the certificate at the start of a block. OpenSSL's own form
// has trust settings behind it.
func trimTrust(block *pem.Block) []byte {
	if block.Type != "TRUSTED CERTIFICATE" {
		return block.Bytes
	}
	if _, _, rest, ok := derNext(block.Bytes); ok {
		return block.Bytes[:len(block.Bytes)-len(rest)]
	}
	return block.Bytes
}

func systemFolder(name string) bool {
	name = filepath.ToSlash(name)
	return strings.Contains(name, "/ssl/certs/") || strings.Contains(name, "/ca-trust/") || strings.Contains(name, "/pki/tls/certs/") || strings.Contains(name, "/ca-certificates/")
}

func (s *fileScan) note(id, severity, object, fix, format string, a ...any) {
	s.checked[id]++
	if severity == "" {
		return
	}
	s.failed[id] = append(s.failed[id], Finding{ID: id, Object: clean(object), Status: Fail, Severity: severity, Fix: fix, Detail: clean(fmt.Sprintf(format, a...))})
}

func (s *fileScan) certificate(c Certificate) {
	if s.seen[c.SHA256] {
		return // the same certificate in cert.pem and fullchain.pem
	}
	s.seen[c.SHA256] = true
	s.r.Certificates = append(s.r.Certificates, c)
	severity, detail := life(c, time.Now(), time.Duration(s.limit.ExpiringDays)*24*time.Hour)
	if severity == Critical {
		severity = Medium // the file may be left over
	}
	s.note("cert-dates", severity, c.Where, "Renew it if a program uses it. Otherwise remove it.", "%s: the certificate for %q %s", c.Where, c.Subject, detail)
	why, severity := weakKey(c.KeyAlgorithm, c.KeyBits), ""
	if why != "" {
		severity = High
	}
	s.note("cert-key", severity, c.Where, "Make a new key, RSA with 3072 bits or EC P-256, and get a new certificate for it.", "%s: %s", c.Where, why)
	why, severity = weakSignature(c), ""
	if why != "" && !(c.CA && selfSigned(c)) {
		severity = High
	}
	s.note("cert-signature", severity, c.Where, "Get a new certificate that is signed with SHA-256 or stronger.", "%s: %s", c.Where, why)
}

func (s *fileScan) key(k Key, name string, info fs.FileInfo) {
	k.Where = name
	if k.Kind == "private" {
		if runtime.GOOS == "windows" {
			s.openIDs["key-rights"] = "the rights of files are not read on Windows"
		} else {
			k.Rights = fmt.Sprintf("%04o", info.Mode().Perm())
			severity := ""
			if info.Mode().Perm()&0o006 != 0 && reachable(name) {
				severity = High
			} else if info.Mode().Perm()&0o020 != 0 {
				severity = Medium
			}
			if said := s.failed["key-rights"]; len(said) > 0 && said[len(said)-1].Object == clean(name) {
				severity = "" // the other key of the same file
			}
			s.note("key-rights", severity, name, "Run chmod 600 on the file. If others used this computer, make a new key.", "%s has the rights %s", name, k.Rights)
		}
	}
	s.r.Keys = append(s.r.Keys, k)
	if private, ok := strings.CutSuffix(name, ".pub"); ok {
		if _, err := os.Stat(private); err == nil {
			return // the other half of a key that is judged itself
		}
	}
	why, severity := weakKey(k.Algorithm, k.Bits), ""
	if why != "" {
		severity = High
		if k.Kind == "parameters" {
			severity = Medium
		}
	}
	if k.Bits > 0 || Read(k.Algorithm).Class != Unknown {
		s.note("key-size", severity, name, "Make a new key, for example with ssh-keygen -t ed25519 or openssl genpkey, and replace the old one everywhere.", "%s: %s (%s)", name, why, k.Kind)
	}
}

// reachable is false when a folder on the way keeps everybody else out.
func reachable(name string) bool {
	for dir := filepath.Dir(name); ; dir = filepath.Dir(dir) {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm()&0o001 == 0 {
			return false
		}
		if dir == filepath.Dir(dir) {
			return true
		}
	}
}

func (s *fileScan) setting(set setting, name string) {
	id, severity, reason, open := set.judge()
	if open {
		s.openIDs[id] = fmt.Sprintf("%s in %s is %q, and its meaning depends on other files or on the installed version", set.name, name, clean(set.value))
		return
	}
	fix := map[string]string{
		"config-tls-versions":    "Allow only TLS 1.2 and 1.3.",
		"config-ciphers":         "Remove the named ciphers, for example with HIGH:!aNULL:!MD5:!3DES.",
		"config-hybrid-exchange": "Put X25519MLKEM768 first in the list. It needs OpenSSL 3.5 or later.",
	}[id]
	s.note(id, severity, name+" "+set.name, fix, "%s, %s: %s", name, set.name, reason)
	if id == "config-hybrid-exchange" {
		for _, g := range groupNames(set.value) {
			if Read(g).Exchange {
				s.r.Algorithms = append(s.r.Algorithms, NamedAlgorithm{Name: clipNames(g), Use: "key exchange", Where: name})
			}
		}
	}
}

func (s *fileScan) finish(missing []string, asked int) {
	r := s.r
	r.Stopped = s.stopped != ""
	const id, title = "files-read", "Files that were looked at"
	summary := fmt.Sprintf("%d files, %d certificates, %d keys; %d trusted root certificates left out", s.files, len(r.Certificates), len(r.Keys), s.roots)
	switch {
	case s.files == 0 && !s.system:
		r.unknown(id, title, "Name the folder with your certificates: 1sec check crypto PATH", "nothing was read in %d folder(s)", asked)
	case s.stopped != "" || s.noRights > 0 || s.tooBig > 0 || len(missing) > 0:
		problem := []string{summary}
		if s.stopped != "" {
			problem = append(problem, s.stopped)
		}
		if s.noRights > 0 {
			problem = append(problem, fmt.Sprintf("%d could not be read", s.noRights))
		}
		if s.tooBig > 0 {
			problem = append(problem, fmt.Sprintf("%d larger than 1 MB were left out", s.tooBig))
		}
		if len(missing) > 0 {
			problem = append(problem, "not found: "+some(missing))
		}
		r.unknown(id, title, "Run as root or administrator, or name fewer folders.", "%s", strings.Join(problem, "; "))
	default:
		r.pass(id, title, "%s", summary)
	}
	for _, c := range fileChecks {
		failed := s.failed[c.id]
		for _, f := range failed[:min(len(failed), maxEach)] {
			f.Title = c.title
			r.Findings = append(r.Findings, f)
		}
		if len(failed) > maxEach {
			r.fail(c.id, c.title, failed[maxEach].Severity, failed[maxEach].Fix, "%d more", len(failed)-maxEach)
		}
		if open := s.openIDs[c.id]; open != "" {
			r.unknown(c.id, c.title, "", "%s", open)
		} else if len(failed) == 0 && s.checked[c.id] > 0 {
			r.pass(c.id, c.title, "%d %s", s.checked[c.id], c.things)
		}
	}
	summary = fmt.Sprintf("%d read, with %d private keys that were counted and not opened", s.stores, s.storeKeys)
	if len(s.missed) > 0 {
		r.unknown("key-stores", "Key stores", "List their certificates with keytool -list or openssl pkcs12 -info. 1-SEC tries no password.", "%s. Not read, or not all of it: %s", summary, some(s.missed))
	} else if s.stores > 0 {
		r.pass("key-stores", "Key stores", "%s", summary)
	}
}
