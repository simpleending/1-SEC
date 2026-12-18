package supplychain

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/textproto"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Wheel admission is a caller-selected local build boundary, not an actuator
// for telemetry. The lock and output parent must be supplied by the trusted
// build owner, never by the package source or an observed event.
type lockedWheel struct{ file, name, version, metadata, hash string }

var (
	wheelFile = regexp.MustCompile(`^([a-zA-Z0-9]+(?:[_.][a-zA-Z0-9]+)*)-([a-zA-Z0-9_.!+]+)-(?:[0-9][a-zA-Z0-9_.]*-)?[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)*-[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)*-[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)*\.whl$`)
	// Require normalized public version spelling. Noncanonical input fails
	// closed instead of delegating a second interpretation to the installer.
	wheelVersion = regexp.MustCompile(`^([1-9][0-9]*!)?(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*((a|b|rc)(0|[1-9][0-9]*))?(\.post(0|[1-9][0-9]*))?(\.dev(0|[1-9][0-9]*))?(\+[a-z0-9]+(\.[a-z0-9]+)*)?$`)
	projectName  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]*[A-Za-z0-9])?$`)
)

func normalizeProject(s string) string {
	return pypiNameSeparators.ReplaceAllString(strings.ToLower(s), "-")
}

func readWheelLock(path string) ([]lockedWheel, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open approved lock: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("approved lock is not a regular file")
	}
	sc := bufio.NewScanner(f)
	names := make(map[string]bool)
	var wheels []lockedWheel
	for line := 1; sc.Scan(); line++ {
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) != 2 || len(fields[0]) != sha256.Size*2 {
			return nil, fmt.Errorf("lock line %d: need SHA-256 and one wheel filename", line)
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			return nil, fmt.Errorf("lock line %d: invalid SHA-256", line)
		}
		fn := fields[1]
		m := wheelFile.FindStringSubmatch(fn)
		if len(fn) > 255 || m == nil {
			return nil, fmt.Errorf("lock line %d: invalid wheel filename", line)
		}
		name, version := normalizeProject(m[1]), m[2]
		if !wheelVersion.MatchString(version) {
			return nil, fmt.Errorf("lock line %d: noncanonical wheel version", line)
		}
		if names[name] {
			return nil, fmt.Errorf("lock line %d: duplicate project %s (use one target-specific lock)", line, name)
		}
		names[name] = true
		if advisory := wheelAdvisory(name, version); advisory != "" {
			return nil, fmt.Errorf("lock line %d: refused %s %s; listed base release: %s", line, name, version, advisory)
		}
		wheels = append(wheels, lockedWheel{fn, name, version, m[1] + "-" + version + ".dist-info/METADATA", strings.ToLower(fields[0])})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read approved lock: %w", err)
	}
	if len(wheels) == 0 {
		return nil, errors.New("empty approved lock")
	}
	sort.Slice(wheels, func(i, j int) bool { return wheels[i].name < wheels[j].name })
	return wheels, nil
}

func wheelAdvisory(name, version string) string {
	// For this preventive path, also deny a local build of a listed public
	// version and equivalent trailing-zero release spellings. Telemetry
	// matching remains exact and observation-only.
	v, _, _ := strings.Cut(version, "+")
	for {
		if a := reportedReleaseAdvisories[releaseCoordinate{"pypi", name, v}]; a != "" {
			return a
		}
		if !strings.HasSuffix(v, ".0") {
			return ""
		}
		v = strings.TrimSuffix(v, ".0")
	}
}

func verifyWheelMetadata(f *os.File, size int64, w lockedWheel) error {
	z, err := zip.NewReader(f, size)
	if err != nil {
		return fmt.Errorf("invalid wheel zip: %w", err)
	}
	var meta *zip.File
	for _, entry := range z.File {
		p := entry.Name
		if strings.ContainsAny(p, "\\:\x00") || !fs.ValidPath(strings.TrimSuffix(p, "/")) {
			return errors.New("invalid wheel zip member path")
		}
		if strings.HasSuffix(strings.ToLower(p), ".dist-info/metadata") {
			if meta != nil || p != w.metadata || !entry.Mode().IsRegular() {
				return errors.New("ambiguous or unexpected wheel metadata")
			}
			meta = entry
		}
	}
	if meta == nil {
		return errors.New("missing wheel metadata")
	}
	r, err := meta.Open()
	if err != nil {
		return fmt.Errorf("open metadata: %w", err)
	}
	defer r.Close()
	// Only headers carry the identity. Do not inflate an unbounded package
	// description just to verify two fields. ZIP checksum isn't authority:
	// the complete outer artifact already matched the operator's digest.
	h, err := textproto.NewReader(bufio.NewReader(io.LimitReader(r, 1<<20))).ReadMIMEHeader()
	if err != nil {
		return fmt.Errorf("invalid or oversize wheel metadata headers: %w", err)
	}
	n, v := h.Values("Name"), h.Values("Version")
	if len(n) != 1 || len(v) != 1 || !projectName.MatchString(n[0]) || normalizeProject(n[0]) != w.name || v[0] != w.version {
		return errors.New("wheel metadata identity does not match approved filename")
	}
	return nil
}

func stageOneWheel(root *os.Root, stage string, w lockedWheel) error {
	before, err := root.Lstat(w.file)
	if err != nil {
		return fmt.Errorf("missing input wheel %q: %w", w.file, err)
	}
	if !before.Mode().IsRegular() {
		return fmt.Errorf("input wheel %q is not a regular file", w.file)
	}
	f, err := root.Open(w.file)
	if err != nil {
		return err
	}
	defer f.Close()
	seen, err := f.Stat()
	if err != nil {
		return err
	}
	if !seen.Mode().IsRegular() || !os.SameFile(before, seen) {
		return errors.New("input wheel changed during opening")
	}
	dest, err := os.OpenFile(filepath.Join(stage, w.file), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(dest, h), io.LimitReader(f, seen.Size()))
	if err == nil && size != seen.Size() {
		err = errors.New("input wheel changed size while copying")
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != w.hash {
		err = errors.New("wheel digest differs from approved lock")
	}
	if err == nil {
		err = verifyWheelMetadata(dest, size, w)
	}
	return errors.Join(err, dest.Close())
}

// StageLockedWheelhouse returns a freshly created private directory only on
// success. It never runs wheel contents, contacts a registry, or writes to an
// existing installation. Use the returned directory exclusively downstream.
func StageLockedWheelhouse(lockPath, inputDir, stagingParent string) (path string, err error) {
	if lockPath == "" || inputDir == "" || stagingParent == "" {
		return "", errors.New("supply --lock, --input and --staging-parent")
	}
	wheels, err := readWheelLock(lockPath)
	if err != nil {
		return "", err
	}
	root, err := os.OpenRoot(inputDir)
	if err != nil {
		return "", fmt.Errorf("open wheel input: %w", err)
	}
	defer root.Close()
	in, err := root.Stat(".")
	if err != nil {
		return "", err
	}
	out, err := os.Stat(stagingParent)
	if err != nil {
		return "", err
	}
	if !out.IsDir() || os.SameFile(in, out) {
		return "", errors.New("staging parent must be a separate, trusted directory")
	}
	allowed := make(map[string]bool, len(wheels))
	for _, w := range wheels {
		allowed[w.file] = true
	}
	dir, err := root.Open(".")
	if err != nil {
		return "", err
	}
	defer dir.Close()
	for {
		rows, e := dir.ReadDir(128)
		for _, row := range rows {
			if !allowed[row.Name()] {
				return "", fmt.Errorf("input entry %q not in lock", row.Name())
			}
		}
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", e
		}
	}
	abs, err := filepath.Abs(stagingParent)
	if err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(abs, "1sec-wheelhouse-")
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			if clean := os.RemoveAll(stage); clean != nil {
				err = errors.Join(err, fmt.Errorf("discard private staging directory %q: %w", stage, clean))
			}
		}
	}()
	var req strings.Builder
	for _, w := range wheels {
		if err = stageOneWheel(root, stage, w); err != nil {
			return "", fmt.Errorf("%s: %w", w.file, err)
		}
		fmt.Fprintf(&req, "%s==%s --hash=sha256:%s\n", w.name, w.version, w.hash)
	}
	if err = os.WriteFile(filepath.Join(stage, "requirements.txt"), []byte(req.String()), 0600); err != nil {
		return "", err
	}
	return stage, nil
}
