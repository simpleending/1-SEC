package releaseupdate

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeTransport func(*http.Request) (*http.Response, error)

func (f fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fixture(t *testing.T, names ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, name := range names {
		h := tar.Header{Name: name, Size: 7, Mode: 0755, Typeflag: tar.TypeReg}
		if name == "link" {
			h.Name = "1sec"
			h.Typeflag = tar.TypeSymlink
			h.Size = 0
			h.Linkname = "other"
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size != 0 {
			if _, err := io.WriteString(tw, "fixture"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestV071VerifiedRelease(t *testing.T) {
	for _, scenario := range []string{"ok", "arm64", "darwin-amd64", "darwin-arm64", "windows-amd64", "windows-arm64", "unsupported-os", "bad-zip", "duplicate-exe", "linked-exe", "nested-exe", "case-collision", "wrong-arch", "bad-tag", "old-cosign", "bad-signature", "bad-digest", "duplicate", "wrong-name", "oversize", "not-found", "interrupted", "truncated", "duplicate-program", "link", "nested", "apply-error", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			target, arch, tag := "linux", "amd64", "v1.2.4"
			if osName, cpu, ok := strings.Cut(scenario, "-"); ok && (osName == "darwin" || osName == "windows") {
				target, arch = osName, cpu
			}
			switch scenario {
			case "arm64":
				arch = "arm64"
			case "unsupported-os":
				target = "unknown"
			case "wrong-arch":
				arch = "x86"
			case "bad-tag":
				tag = "v1.2.4/extra"
			}
			data := fixture(t, "LICENSE", "1sec")
			switch scenario {
			case "windows-amd64", "windows-arm64":
				data = zipSample(t, "LICENSE", "1sec.exe")
			case "bad-zip":
				target = "windows"
			case "nested-exe":
				target = "windows"
				data = zipSample(t, "subdir/1sec.exe")
			case "duplicate-exe":
				target = "windows"
				data = zipSample(t, "1sec.exe", "1sec.exe")
			case "linked-exe":
				target = "windows"
				data = zipSample(t, "link")
			case "case-collision":
				target = "windows"
				data = zipSample(t, "1sec.exe", "1SEC.EXE")
			}
			name := "1sec_1.2.4_" + target + "_" + arch + ".tar.gz"
			if target == "windows" {
				name = "1sec_1.2.4_windows_" + arch + ".zip"
			}
			switch scenario {
			case "truncated":
				data = data[:len(data)-5]
			case "duplicate-program":
				data = fixture(t, "1sec", "1sec")
			case "link":
				data = fixture(t, "link")
			case "nested":
				data = fixture(t, "folder/1sec")
			}
			sum := fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name)
			switch scenario {
			case "duplicate":
				sum += sum
			case "wrong-name":
				sum += " "
				sum = strings.ReplaceAll(sum, name, "other")
			case "bad-digest":
				sum = strings.Repeat("a", 64) + "  " + name + "\n"
			}
			calls, applied := 0, 0
			verified := false
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client := &http.Client{Transport: fakeTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "GET" || r.URL.Scheme != "https" || r.URL.Host != "github.com" || r.URL.RawQuery != "" || !strings.HasPrefix(r.URL.Path, "/simpleending/1-SEC/releases/download/v1.2.4/") {
					t.Fatal(r.URL)
				}
				status := http.StatusOK
				body := []byte("inert signature fixture")
				switch filepath.Base(r.URL.Path) {
				case manifest:
					body = []byte(sum)
				case bundle:
					if scenario == "oversize" {
						body = make([]byte, (1<<20)+1)
					}
				case name:
					if !verified {
						t.Fatal("archive requested before verification")
					}
					body = data
					if scenario == "not-found" {
						status = 404
					}
					if scenario == "interrupted" {
						return nil, io.ErrUnexpectedEOF
					}
					if scenario == "canceled" {
						cancel()
					}
				default:
					t.Fatal("unexpected URL", r.URL)
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
			})}
			run := func(args ...string) ([]byte, error) {
				if args[0] == "version" {
					if scenario == "old-cosign" {
						return []byte("GitVersion: v3.1.2"), nil
					}
					return []byte("GitVersion: v2.6.5"), nil
				}
				if len(args) != 8 || args[0] != "verify-blob" || args[1] != "--bundle" || filepath.Base(args[2]) != bundle || args[3] != "--certificate-identity" || args[4] != "https://github.com/simpleending/1-SEC/.github/workflows/release.yml@refs/tags/v1.2.4" || args[5] != "--certificate-oidc-issuer" || args[6] != "https://token.actions.githubusercontent.com" || filepath.Base(args[7]) != manifest {
					t.Fatal(args)
				}
				if scenario == "bad-signature" {
					return nil, errors.New("fixture rejected")
				}
				verified = true
				return nil, nil
			}
			err := prepare(ctx, tag, target, arch, client, run, func(r io.Reader) error {
				applied++
				got, err := io.ReadAll(r)
				if err != nil || string(got) != "fixture" {
					t.Fatalf("program: %q %v", got, err)
				}
				if scenario == "apply-error" {
					return errors.New("fixture busy")
				}
				return nil
			})
			success := scenario == "ok" || scenario == "arm64" || strings.HasPrefix(scenario, "darwin-") || strings.HasPrefix(scenario, "windows-")
			if (err == nil) != success || (applied == 1) != (success || scenario == "apply-error") || applied > 1 {
				t.Fatal(calls, applied, err)
			}
			if (scenario == "unsupported-os" || scenario == "bad-tag" || scenario == "wrong-arch" || scenario == "old-cosign") && calls != 0 {
				t.Fatal(calls)
			}
			if scenario == "bad-signature" && calls != 2 {
				t.Fatal(calls)
			}
		})
	}
}

func TestV071ReleaseTrustBounds(t *testing.T) {
	for _, tag := range []string{"v2.6.5", "2.7.0", "3.1.3", "v3.2.0"} {
		if !supportedCosign("GitVersion: " + tag + "\n") {
			t.Error(tag)
		}
	}
	for _, tag := range []string{"2.6.4", "v3.1.2", "v3.0.12", "v4.0.0", "v3.2.0-rc", "v2.07.0", "v3.2.0\nGitVersion: v3.2.0"} {
		if supportedCosign("GitVersion: " + tag) {
			t.Error(tag)
		}
	}
	for _, address := range []string{"https://release-assets.githubusercontent.com/ok", "http://github.com/path", "https://github.com.example.org/asset", "https://user@github.com", "https://github.com:8443/asset"} {
		u, err := url.Parse(address)
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{URL: u}
		if (redirect(r, nil) == nil) != strings.HasSuffix(address, "/ok") || redirect(r, make([]*http.Request, 4)) == nil {
			t.Error(address)
		}
	}
}

func zipSample(t *testing.T, names ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, n := range names {
		h := &zip.FileHeader{Name: n, Method: zip.Deflate}
		h.SetMode(0755)
		if n == "link" {
			h.Name = "1sec.exe"
			h.SetMode(os.ModeSymlink | 0777)
		}
		w, err := z.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte("fixture")); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
