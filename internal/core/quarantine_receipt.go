package core

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
)

// Only valid while this process retains the corresponding record. Never derive
// restore authority from display text, a serialized record or a directory listing.
type moveReceiptKey struct{}
type moveReceipt struct {
	original, stored string
	identity         os.FileInfo
	digest           [sha256.Size]byte
	measured         bool
	limit            int64       // of bytes to measure, when it is more than usual
	copied           bool        // it came from another volume
	owner            os.FileInfo // the file before it was copied
}

func stableLocation(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.HasPrefix(path, "\\\\") || strings.HasPrefix(path, "//") {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == path
}

func observedRegular(path string) (os.FileInfo, error) {
	if !stableLocation(path) {
		return nil, errors.New("expected a stable local path without links")
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	// File.Stat captures file identity before a rename, including on Windows.
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(fi, info) {
		return nil, errors.New("file changed during inspection")
	}
	return info, nil
}

func (m *moveReceipt) matches(path string) bool {
	fi, err := observedRegular(path)
	return err == nil && os.SameFile(m.identity, fi) && fi.Size() == m.identity.Size() && fi.ModTime().Equal(m.identity.ModTime()) && fi.Mode() == m.identity.Mode()
}

func (m *moveReceipt) measure(ctx context.Context, path string) (sum [sha256.Size]byte, ok bool) {
	maxBytes := max(32<<20, m.limit)
	if m.identity.Size() > maxBytes || !m.matches(path) {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(fi, m.identity) {
		return
	}
	h := sha256.New()
	buf := make([]byte, 32<<10)
	limited := io.LimitReader(f, m.identity.Size()+1)
	for ctx.Err() == nil {
		n, err := limited.Read(buf)
		h.Write(buf[:n])
		if err == io.EOF {
			if !m.matches(path) {
				return
			}
			copy(sum[:], h.Sum(nil))
			return sum, true
		}
		if err != nil {
			return
		}
	}
	return
}

func privateQuarantine(dir string) bool {
	if !stableLocation(dir) {
		return false
	}
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	return err == nil && info.IsDir() && privateStateOwner(f, info, true)
}

func quarantineLocalFile(ctx context.Context, path, dir string) (string, string, error) {
	info, err := observedRegular(path)
	if err != nil {
		return path, "", err
	}
	if !localFolder(dir) {
		return path, "", errors.New("expected an absolute local quarantine directory")
	}
	if err := prepareQuarantine(dir); err != nil {
		return path, "", err
	}
	if !privateQuarantine(dir) {
		return path, "", errors.New("quarantine requires a private, stable directory")
	}
	m := &moveReceipt{original: path, stored: filepath.Join(dir, uuid.NewString()), identity: info}
	if err := ctx.Err(); err != nil {
		return path, "", err
	}
	if err := os.Rename(path, m.stored); err != nil {
		return path, "", fmt.Errorf("quarantining file: %w", err)
	}
	details := fmt.Sprintf("quarantined %s → %s", path, m.stored)
	if _, err := os.Lstat(path); !os.IsNotExist(err) || !m.matches(m.stored) {
		return path, details, errors.New("move returned but state is uncertain, reconcile both locations")
	}
	m.digest, m.measured = m.measure(ctx, m.stored)
	if out, ok := ctx.Value(moveReceiptKey{}).(**moveReceipt); ok {
		*out = m
	}
	if !m.measured {
		details += " (manual recovery only)"
	}
	return path, details, nil
}

func (m *moveReceipt) intact(path string) bool {
	if m == nil || !m.measured {
		return false
	}
	sum, ok := m.measure(context.Background(), path)
	return ok && sum == m.digest
}

// The quarantine is private, but the original folder can belong to anybody, who
// could put a link in its place while the checksum is made. So the folder is held
// open without following a link, and the file is made in that one. Hard linking is
// exclusive, even when another file has appeared at the original name. Never fall
// back to overwriting rename or cross-volume copy.
func (m *moveReceipt) restore() error {
	if m == nil || !stableLocation(filepath.Dir(m.original)) || !privateQuarantine(filepath.Dir(m.stored)) || !m.intact(m.stored) {
		return errors.New("manual reconciliation required")
	}
	to, err := holdPlace(m.original)
	if err != nil {
		return fmt.Errorf("the original folder: %w", err)
	}
	defer to.close()
	if m.copied {
		return m.copyBack(to)
	}
	if err := to.link(m.stored); err != nil {
		return err
	}
	if !m.intact(m.original) || !m.matches(m.stored) {
		return errors.Join(errors.New("the folder or the file changed while the file was returned, so it stays in quarantine"), to.remove())
	}
	return os.Remove(m.stored)
}

func (m *moveReceipt) restored() bool {
	if m == nil || !m.intact(m.original) {
		return false
	}
	_, err := os.Lstat(m.stored)
	return os.IsNotExist(err)
}
