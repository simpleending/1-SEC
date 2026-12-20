package collect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

// A checkpoint is a boundary of an opt-in NGINX reader, never a request to
// resume into the live bus. A missing stop receipt leaves coverage unknown.
const maxReceiptPrefix int64 = 64 << 20

type fileBoundary struct {
	Version  int       `json:"version"`
	Session  string    `json:"session"`
	Previous string    `json:"previous_session,omitempty"`
	Kind     string    `json:"kind"`
	At       time.Time `json:"at"`
	Source   string    `json:"source"`
	Device   uint64    `json:"device"`
	Inode    uint64    `json:"inode"`
	Offset   int64     `json:"offset"`
	Prefix   string    `json:"prefix_sha256"`
}

type fileSession struct {
	dir      string
	logger   zerolog.Logger
	boundary fileBoundary
	digest   hash.Hash
}

// Open the selected directory once. Keep receipt names and temporary files
// relative to the checked handle for the duration of each operation.
func openPrivateDir(dir string) (*os.Root, error) {
	invalid := errors.New("expected an owner-only checkpoint directory")
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, invalid
	}
	parent, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return nil, invalid
	}
	defer parent.Close()
	name := filepath.Base(dir)
	info, err := parent.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || !ownedByReader(info) {
		return nil, invalid
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, invalid
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0077 != 0 || !ownedByReader(opened) {
		root.Close()
		return nil, invalid
	}
	return root, nil
}

func readPrivateFile(root *os.Root, name string, limit int64) ([]byte, error) {
	invalid := errors.New("missing or invalid private file")
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || !ownedByReader(info) || info.Mode().Perm()&0077 != 0 || info.Size() > limit {
		return nil, invalid
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !ownedByReader(opened) || opened.Mode().Perm()&0077 != 0 || opened.Size() != info.Size() {
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != opened.Size() {
		return nil, invalid
	}
	return data, nil
}

func writePrivateCopy(name string, data []byte) error {
	root, err := openPrivateDir(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer root.Close()
	return publishPrivateFile(root, filepath.Base(name), data)
}

func publishPrivateFile(root *os.Root, name string, data []byte) error {
	tmp := ".pending-" + uuid.NewString()
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = root.Link(tmp, name); err != nil {
		return err
	}
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *fileSession) unknown() {
	if s == nil {
		return
	}
	s.digest = nil
	s.logger.Warn().Msg("file checkpoint unavailable; interval coverage unknown, retain source logs")
}

// advanceSession consumes the last reader identity before any line checks.
// Even an interrupted or incomplete reader must break the chain. A successor
// can only cite a stop that already existed when it began. Losing this small
// index loses recovery eligibility, never the source log or a live event.
func (s *fileSession) advanceSession(path, tag string) bool {
	root, err := openPrivateDir(s.dir)
	if err != nil {
		return false
	}
	defer root.Close()
	ref := sha256.Sum256([]byte(path + "\x00" + tag))
	source := hex.EncodeToString(ref[:])
	id := uuid.NewString()
	s.boundary = fileBoundary{Version: 1, Session: id, Source: source}
	head := "." + source + ".reader"
	claimed := "." + id + ".previous"
	if err := root.Rename(head, claimed); err == nil {
		defer root.Remove(claimed)
		if raw, err := readPrivateFile(root, claimed, 36); err == nil && len(raw) == 36 && uuid.Validate(string(raw)) == nil {
			if prev, err := readBoundaryAt(root, string(raw)+"-stop.json", "stop"); err == nil && prev.Source == source {
				s.boundary.Previous = prev.Session
			}
		}
	} else if !os.IsNotExist(err) {
		return false
	}
	return publishPrivateFile(root, head, []byte(id)) == nil
}

func (s *fileSession) start(f *os.File, path, tag string, offset int64) {
	if s == nil {
		return
	}
	if !s.advanceSession(path, tag) {
		s.unknown()
		return
	}
	fi, err := f.Stat()
	if err != nil || offset < 0 || offset > maxReceiptPrefix || fi.Size() < offset {
		s.unknown()
		return
	}
	dev, ino, ok := fileIdentity(fi)
	if !ok {
		s.unknown()
		return
	}
	if offset > 0 {
		var last [1]byte
		if _, err := f.ReadAt(last[:], offset-1); err != nil || last[0] != '\n' {
			s.unknown()
			return
		}
	}
	s.digest = sha256.New()
	if n, err := io.Copy(s.digest, io.NewSectionReader(f, 0, offset)); err != nil || n != offset {
		s.unknown()
		return
	}
	s.boundary.Device, s.boundary.Inode, s.boundary.Offset = dev, ino, offset
	s.save("start")
}

func (s *fileSession) consumed(line []byte, acked bool) {
	if s == nil || s.digest == nil {
		return
	}
	if !acked || s.boundary.Offset+int64(len(line)) > maxReceiptPrefix {
		s.unknown()
		return
	}
	s.digest.Write(line)
	s.boundary.Offset += int64(len(line))
}

func (s *fileSession) save(kind string) {
	if s == nil || s.digest == nil {
		return
	}
	b := s.boundary
	b.Kind = kind
	b.At = time.Now().UTC()
	b.Prefix = hex.EncodeToString(s.digest.Sum(nil))
	raw, err := json.Marshal(b)
	if err != nil || writePrivateCopy(filepath.Join(s.dir, b.Session+"-"+kind+".json"), append(raw, '\n')) != nil {
		s.unknown()
		return
	}
	s.logger.Info().Str("checkpoint_session", b.Session).Str("boundary", kind).Msg("file collection checkpoint recorded")
	if kind == "stop" {
		s.digest = nil
	}
}

func readBoundary(path, kind string) (fileBoundary, error) {
	root, err := openPrivateDir(filepath.Dir(path))
	if err != nil {
		return fileBoundary{}, errors.New("missing or invalid private checkpoint")
	}
	defer root.Close()
	return readBoundaryAt(root, filepath.Base(path), kind)
}

func readBoundaryAt(root *os.Root, name, kind string) (fileBoundary, error) {
	var b fileBoundary
	invalid := errors.New("missing or invalid private checkpoint")
	suffix := "-" + kind + ".json"
	id := strings.TrimSuffix(name, suffix)
	if name != id+suffix || len(id) != 36 || uuid.Validate(id) != nil {
		return b, invalid
	}
	data, err := readPrivateFile(root, name, 4096)
	if err != nil || json.Unmarshal(data, &b) != nil {
		return b, invalid
	}
	canonical, err := json.Marshal(b)
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) || b.Version != 1 || b.Kind != kind || b.At.IsZero() {
		return b, invalid
	}
	if b.Offset < 0 || b.Offset > maxReceiptPrefix || len(b.Source) != 64 || len(b.Prefix) != 64 {
		return b, invalid
	}
	if id != b.Session {
		return b, invalid
	}
	return b, nil
}

// RecoverFileGap copies a caller-selected interval from a retained source
// into a new private offline file. It has no engine, publisher or HTTP client.
func RecoverFileGap(source, before, after, output string) (int64, int, error) {
	a, err := readBoundary(before, "stop")
	if err != nil {
		return 0, 0, err
	}
	b, err := readBoundary(after, "start")
	if err != nil {
		return 0, 0, err
	}
	unknown := errors.New("unverified file interval; preserve original logs for independent review")
	if b.Previous != a.Session || a.Source != b.Source || a.Session == b.Session || a.Device != b.Device || a.Inode != b.Inode || b.At.Before(a.At) || a.Offset > b.Offset {
		return 0, 0, unknown
	}
	st, err := os.Lstat(source)
	if err != nil || !st.Mode().IsRegular() {
		return 0, 0, unknown
	}
	f, err := os.Open(source)
	if err != nil {
		return 0, 0, unknown
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(st, fi) || fi.Size() < b.Offset {
		return 0, 0, unknown
	}
	dev, ino, ok := fileIdentity(fi)
	if !ok || dev != a.Device || ino != a.Inode {
		return 0, 0, unknown
	}
	digest := sha256.New()
	if _, err := io.CopyN(digest, f, a.Offset); err != nil || hex.EncodeToString(digest.Sum(nil)) != a.Prefix {
		return 0, 0, unknown
	}
	data := make([]byte, b.Offset-a.Offset)
	if _, err := io.ReadFull(f, data); err != nil {
		return 0, 0, unknown
	}
	digest.Write(data)
	if hex.EncodeToString(digest.Sum(nil)) != b.Prefix || len(data) > 0 && data[len(data)-1] != '\n' {
		return 0, 0, unknown
	}
	if len(data) == 0 {
		return 0, 0, nil
	}
	if !strings.HasSuffix(output, ".offline") || strings.HasPrefix(filepath.Base(output), "1sec-archive-") {
		return 0, 0, errors.New("choose a new .offline file outside ingestion and archive directories")
	}
	if err := writePrivateCopy(output, data); err != nil {
		return 0, 0, errors.New("cannot confirm private offline copy; inspect destination before retrying")
	}
	return int64(len(data)), bytes.Count(data, []byte{'\n'}), nil
}
