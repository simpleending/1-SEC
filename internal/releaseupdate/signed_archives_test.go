//go:build signedarchives

package releaseupdate

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Test the actual signed releases from a local cache. Never execute archive contents.
func TestSignedArchives(t *testing.T) {
	dir, verifier := os.Getenv("ONESEC_RELEASE_FIXTURES"), os.Getenv("ONESEC_TEST_COSIGN")
	if !filepath.IsAbs(dir) || !filepath.IsAbs(verifier) {
		t.Fatal("set ONESEC_RELEASE_FIXTURES and ONESEC_TEST_COSIGN to absolute paths")
	}
	run := func(args ...string) ([]byte, error) {
		return exec.CommandContext(t.Context(), verifier, args...).Output()
	}
	tags := []string{"v0.6.9", "v0.7.0"}
	if candidate := os.Getenv("ONESEC_TEST_RELEASE"); candidate != "" {
		if !stable.MatchString(candidate) {
			t.Fatal("ONESEC_TEST_RELEASE must name an exact stable tag")
		}
		tags = []string{candidate}
	}
	for _, tag := range tags {
		for _, target := range []string{"windows", "darwin", "linux"} {
			for _, arch := range []string{"amd64", "arm64"} {
				t.Run(tag+"/"+target+"/"+arch, func(t *testing.T) {
					tamper := false
					client := &http.Client{Transport: fakeTransport(func(req *http.Request) (*http.Response, error) {
						name := filepath.Base(req.URL.Path)
						if req.URL.String() != repo+"/releases/download/"+tag+"/"+name {
							t.Fatal("unexpected URL", req.URL)
						}
						b, err := os.ReadFile(filepath.Join(dir, tag, name))
						if err != nil {
							return nil, err
						}
						if tamper && name != manifest && name != bundle {
							b[len(b)/2] ^= 1
						}
						return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(b)), Body: io.NopCloser(bytes.NewReader(b))}, nil
					})}
					calls := 0
					check := func(r io.Reader) error {
						calls++
						b, err := io.ReadAll(r)
						if err != nil {
							return err
						}
						info, err := buildinfo.Read(bytes.NewReader(b))
						if err != nil {
							return err
						}
						settings := map[string]string{}
						for _, s := range info.Settings {
							settings[s.Key] = s.Value
						}
						if settings["GOOS"] != target || settings["GOARCH"] != arch || settings["CGO_ENABLED"] != "0" {
							return fmt.Errorf("unexpected build target %s/%s", settings["GOOS"], settings["GOARCH"])
						}
						t.Logf("program %x, %s, %s/%s", sha256.Sum256(b), info.GoVersion, target, arch)
						return nil
					}
					if err := prepare(t.Context(), tag, target, arch, client, run, check); err != nil || calls != 1 {
						t.Fatal("original", calls, err)
					}
					tamper = true
					if err := prepare(t.Context(), tag, target, arch, client, run, check); err == nil || !strings.Contains(err.Error(), "signed release checksum") || calls != 1 {
						t.Fatal("changed archive", calls, err)
					}
				})
			}
		}
	}
}
