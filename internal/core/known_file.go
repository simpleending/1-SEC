package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/google/uuid"
)

// KnownBadFile is a file that this engine read by itself and found on the
// operator's list of malicious files, or that the operator's YARA program named.
type KnownBadFile struct {
	Path   string
	Info   os.FileInfo // of the opened file that was read
	SHA256 string
	Keep   string // why the file must stay, such as a package that owns it
}

// NameKnownBadFile lets a quarantine policy move exactly this file. A path in
// the metadata of an alert never does that for the runtime watcher.
func (a *Alert) NameKnownBadFile(f KnownBadFile) { a.badFile = &f }

var (
	errOtherVolume = errors.New("the quarantine folder is on another volume")
	errNotTheFile  = errors.New("this is not the file that was checked any more")
)

// keepFreeBytes stays free on the volume of the quarantine after a copy.
const keepFreeBytes = 512 << 20

// neverMoved adds folders that hold settings, where a missing file can stop the
// computer, to those of programs.
var neverMoved = map[string][]string{
	"linux":  {"/etc/", "/boot/", "/proc/", "/sys/", "/snap/"},
	"darwin": {"/private/etc/", "/private/var/db/"},
}

// Kept explains why this file stays where it is, or returns "".
func (f KnownBadFile) Kept() string { return keepFile(&f, runtime.GOOS) }

// keepFile explains why a file stays where it is, or returns "".
func keepFile(f *KnownBadFile, goos string) string {
	if f.Keep != "" {
		return f.Keep
	}
	if f.Info == nil || len(f.SHA256) != 2*sha256.Size {
		return "the file was not read by this engine"
	}
	if own, err := os.Executable(); err == nil {
		if info, err := os.Stat(own); err == nil && os.SameFile(info, f.Info) {
			return "the file is this engine"
		}
	}
	if stepsBack(f.Path) {
		return "the path holds .. and can mean another folder"
	}
	if inFolders(f.Path, goos, systemFolders[goos]) || inFolders(f.Path, goos, neverMoved[goos]) {
		return inSystemFolder
	}
	return ""
}

const inSystemFolder = "the file is in a folder of the system and is never moved"

// MayStop says if a policy may end a program that runs from this file. An exact
// copy of a listed file is malicious in a folder of the system too. A rule that
// fits a file there is more likely wrong.
func (f KnownBadFile) MayStop(listed bool) bool {
	why := f.Kept()
	return why == "" || listed && why == inSystemFolder
}

// quarantineKnownBad moves the file only while it is still the checked one.
// The file is opened once, and the check and the move are about that handle.
func quarantineKnownBad(ctx context.Context, known *KnownBadFile, dir string) (string, string, error) {
	path := known.Path
	if why := keepFile(known, runtime.GOOS); why != "" {
		return path, "", errors.New(why)
	}
	if !localFolder(dir) {
		return path, "", errors.New("expected an absolute local quarantine directory")
	}
	if folder := filepath.Dir(path); folder == dir || runtime.GOOS == "windows" && strings.EqualFold(folder, dir) {
		return path, "", errors.New("the file is in the quarantine folder already")
	}
	h, err := holdFile(path)
	if err != nil {
		return path, "", err
	}
	defer h.close()
	info, err := h.file.Stat()
	if err != nil {
		return path, "", err
	}
	if !info.Mode().IsRegular() || !os.SameFile(info, known.Info) || info.Size() != known.Info.Size() {
		return path, "", errNotTheFile
	}
	if same, err := h.holds(ctx, info.Size(), known.SHA256); err != nil {
		return path, "", err
	} else if !same {
		return path, "", errNotTheFile
	}
	if err := prepareQuarantine(dir); err != nil {
		return path, "", err
	}
	if !privateQuarantine(dir) {
		return path, "", errors.New("quarantine requires a private, stable directory")
	}
	m := &moveReceipt{original: h.path(), stored: filepath.Join(dir, uuid.NewString()), identity: info, limit: info.Size()}
	err = h.moveTo(m.stored)
	if errors.Is(err, errOtherVolume) {
		m.copied = true
		err = h.copyAway(ctx, m, known.SHA256)
	}
	if err != nil {
		return path, "", fmt.Errorf("quarantining file: %w", err)
	}
	details := fmt.Sprintf("quarantined %s → %s", path, m.stored)
	// A program that had the file open could still write to it.
	m.digest, m.measured = m.measure(ctx, m.stored)
	if hex.EncodeToString(m.digest[:]) != strings.ToLower(known.SHA256) {
		m.measured = false
		return path, details, errors.New("the file changed while it was moved; look at both places")
	}
	if out, ok := ctx.Value(moveReceiptKey{}).(**moveReceipt); ok {
		*out = m
	}
	return path, details, nil
}

func localFolder(dir string) bool {
	return filepath.IsAbs(dir) && filepath.Clean(dir) == dir && !strings.HasPrefix(dir, `\\`) && !strings.HasPrefix(dir, "//")
}

// holds reads the open file and compares its checksum.
func (h *heldFile) holds(ctx context.Context, size int64, sum string) (bool, error) {
	got, err := sumOf(ctx, io.Discard, io.NewSectionReader(h.file, 0, size+1))
	return got == strings.ToLower(sum), err
}

// sumOf copies and returns the checksum of what it copied.
func sumOf(ctx context.Context, to io.Writer, from io.Reader) (string, error) {
	digest := sha256.New()
	if _, err := io.Copy(io.MultiWriter(to, digest), &untilDone{ctx, from}); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

type untilDone struct {
	ctx  context.Context
	from io.Reader
}

func (u *untilDone) Read(p []byte) (int, error) {
	if err := u.ctx.Err(); err != nil {
		return 0, err
	}
	return u.from.Read(p)
}

// copyAway is for a quarantine folder on another volume: it writes a checked
// copy first and then removes exactly the file that it read.
func (h *heldFile) copyAway(ctx context.Context, m *moveReceipt, sum string) error {
	free, err := freeDiskBytes(filepath.Dir(m.stored))
	if err != nil {
		return err
	}
	if free < uint64(m.identity.Size())+keepFreeBytes { // #nosec G115 -- a size is never negative
		return errors.New("too little free space beside the quarantine folder")
	}
	to, err := os.OpenFile(m.stored, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a new file
	if err != nil {
		return err
	}
	if err := writeChecked(ctx, to, io.NewSectionReader(h.file, 0, m.identity.Size()+1), sum, nil); err != nil {
		return errors.Join(err, os.Remove(m.stored))
	}
	stored, err := observedRegular(m.stored)
	if err == nil {
		err = h.remove()
	}
	if err != nil {
		return errors.Join(err, os.Remove(m.stored))
	}
	m.owner, m.identity = m.identity, stored
	return nil
}

// writeChecked fills a new private file, closes it and fails with another
// checksum. The file gets the owner and rights of an earlier one, if there is one.
func writeChecked(ctx context.Context, f *os.File, from io.Reader, sum string, like os.FileInfo) error {
	got, err := sumOf(ctx, f, from)
	if err == nil && got != strings.ToLower(sum) {
		err = errNotTheFile
	}
	if err == nil && like != nil {
		err = errors.Join(ownedLike(f, like), f.Chmod(like.Mode().Perm()))
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// copyBack returns a file from another volume. It never replaces a file.
func (m *moveReceipt) copyBack(to *place) error {
	from, err := os.Open(m.stored)
	if err != nil {
		return err
	}
	defer from.Close()
	f, err := to.create()
	if err != nil {
		return err
	}
	if err := writeChecked(context.Background(), f, io.LimitReader(from, m.identity.Size()+1), hex.EncodeToString(m.digest[:]), m.owner); err != nil {
		return errors.Join(err, to.remove())
	}
	stored := m.identity
	if m.identity, err = observedRegular(m.original); err != nil || !m.intact(m.original) {
		m.identity = stored
		return errors.Join(errors.New("the folder changed while the file was returned, so it stays in quarantine"), to.remove())
	}
	_ = from.Close() // Windows removes no open file
	return os.Remove(m.stored)
}
