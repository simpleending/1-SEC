// Package releaseupdate prepares the signed standalone release for
// an explicitly confirmed update. It never runs an archive or installer.
package releaseupdate

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	repo       = "https://github.com/simpleending/1-SEC"
	manifest   = "checksums.txt"
	bundle     = manifest + ".sigstore.json"
	maxArchive = 160 << 20
	maxProgram = 320 << 20
)

var (
	stable        = regexp.MustCompile(`^v(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$`)
	cosignVersion = regexp.MustCompile(`^v?([23])\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$`)
)

// Match the stable-version floors enforced by install.sh.
func supportedCosign(info string) bool {
	seen := false
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		v, found := strings.CutPrefix(line, "GitVersion:")
		if !found {
			continue
		}
		v = strings.TrimSpace(v)
		if seen || !cosignVersion.MatchString(v) {
			return false
		}
		var major, minor, patch int
		if _, err := fmt.Sscanf(strings.TrimPrefix(v, "v"), "%d.%d.%d", &major, &minor, &patch); err != nil {
			return false
		}
		if major == 2 && (minor < 6 || minor == 6 && patch < 5) || major == 3 && (minor < 1 || minor == 1 && patch < 3) {
			return false
		}
		seen = true
	}
	return seen
}

func redirect(r *http.Request, via []*http.Request) error {
	u := r.URL
	if len(via) >= 4 || u.Scheme != "https" || u.User != nil || (u.Host != "github.com" && u.Host != "release-assets.githubusercontent.com" && u.Host != "objects.githubusercontent.com") {
		return errors.New("unexpected release redirect")
	}
	return nil
}

func download(ctx context.Context, client *http.Client, address string, limit int64, dst io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := client.Do(req)
	if err != nil {
		// A redirected URL can contain a temporary query string.
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("release server returned %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return errors.New("release asset too large")
	}
	n, err := io.Copy(dst, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if n == 0 || n > limit {
		return errors.New("empty or oversized release asset")
	}
	return nil
}

func digestFor(data []byte, name string) (string, error) {
	var digest string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.TrimPrefix(fields[len(fields)-1], "*") != name {
			continue
		}
		sum, err := hex.DecodeString(fields[0])
		if digest != "" || len(fields) != 2 || err != nil || len(sum) != sha256.Size {
			return "", errors.New("invalid or duplicate release checksum")
		}
		digest = hex.EncodeToString(sum)
	}
	if digest == "" {
		return "", errors.New("release checksum missing")
	}
	return digest, nil
}

// Read the fixed regular member only. No archive path becomes a local path.
func unpack(r io.Reader, program io.Writer) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	raw := &io.LimitedReader{R: gz, N: maxProgram + (32 << 20)}
	tr := tar.NewReader(raw)
	found := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if h.Name != "1sec" {
			continue
		}
		if found || h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > maxProgram {
			return errors.New("invalid or duplicate release program")
		}
		if _, err = io.CopyN(program, tr, h.Size); err != nil {
			return err
		}
		found = true
	}
	if _, err = io.Copy(io.Discard, raw); err != nil {
		return err
	}
	if !found || raw.N <= 0 {
		return errors.New("missing program or excessive archive size")
	}
	return nil
}

// The Windows package contains a single root 1sec.exe. Do not extract
// ancillary paths. Read through EOF so the ZIP reader also checks the CRC.
func unpackWindows(archive *os.File, program io.Writer) error {
	st, err := archive.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(archive, st.Size())
	if err != nil {
		return err
	}
	var main *zip.File
	for _, f := range zr.File {
		if !strings.EqualFold(f.Name, "1sec.exe") {
			continue
		}
		if main != nil || f.Name != "1sec.exe" || !f.Mode().IsRegular() || f.UncompressedSize64 == 0 || f.UncompressedSize64 > maxProgram {
			return errors.New("invalid or duplicate Windows program")
		}
		main = f
	}
	if main == nil {
		return errors.New("missing Windows program")
	}
	f, err := main.Open()
	if err != nil {
		return err
	}
	n, err := io.Copy(program, io.LimitReader(f, maxProgram+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if n < 0 || uint64(n) != main.UncompressedSize64 {
		return errors.New("incorrect Windows program size")
	}
	return nil
}

// WithProgram keeps the verified file private until the caller has finished.
func WithProgram(ctx context.Context, tag, arch string, apply func(io.Reader) error) error {
	path, err := exec.LookPath("cosign")
	if err != nil || !filepath.IsAbs(path) {
		return errors.New("install Cosign 2.6.5+ (v2) or 3.1.3+ (v3) to verify updates")
	}
	run := func(args ...string) ([]byte, error) {
		cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		return exec.CommandContext(cctx, path, args...).Output()
	}
	client := &http.Client{Timeout: 2 * time.Minute, CheckRedirect: redirect}
	return prepare(ctx, tag, runtime.GOOS, arch, client, run, apply)
}

func prepare(ctx context.Context, tag, target, arch string, client *http.Client, run func(...string) ([]byte, error), apply func(io.Reader) error) error {
	if !stable.MatchString(tag) || (target != "windows" && target != "linux" && target != "darwin") || arch != "amd64" && arch != "arm64" {
		return errors.New("unsupported release or platform")
	}
	info, err := run("version")
	if err != nil || !supportedCosign(string(info)) {
		return errors.New("use stable Cosign 2.6.5+ (v2) or 3.1.3+ (v3)")
	}
	dir, err := os.MkdirTemp("", "1sec-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	base := repo + "/releases/download/" + tag + "/"
	for _, name := range []string{manifest, bundle} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		err = errors.Join(download(ctx, client, base+name, 1<<20, f), f.Close())
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	signed := filepath.Join(dir, manifest)
	if _, err = run("verify-blob", "--bundle", filepath.Join(dir, bundle),
		"--certificate-identity", repo+"/.github/workflows/release.yml@refs/tags/"+tag,
		"--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", signed); err != nil {
		return errors.New("Cosign could not verify the release manifest for " + tag)
	}
	data, err := os.ReadFile(signed)
	if err != nil {
		return err
	}
	ext := ".tar.gz"
	if target == "windows" {
		ext = ".zip"
	}
	name := "1sec_" + strings.TrimPrefix(tag, "v") + "_" + target + "_" + arch + ext
	want, err := digestFor(data, name)
	if err != nil {
		return err
	}
	archive, err := os.CreateTemp(dir, "archive-")
	if err != nil {
		return err
	}
	defer archive.Close()
	h := sha256.New()
	if err = download(ctx, client, base+name, maxArchive, io.MultiWriter(archive, h)); err != nil {
		return fmt.Errorf("download %s: %w", name, err)
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("download does not match the signed release checksum")
	}
	if _, err = archive.Seek(0, io.SeekStart); err != nil {
		return err
	}
	program, err := os.CreateTemp(dir, "program-")
	if err != nil {
		return err
	}
	defer program.Close()
	if target == "windows" {
		err = unpackWindows(archive, program)
	} else {
		err = unpack(archive, program)
	}
	if err != nil {
		return fmt.Errorf("reading release: %w", err)
	}
	if _, err = program.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return apply(program)
}
