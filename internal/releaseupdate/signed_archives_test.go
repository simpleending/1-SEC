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
	"regexp"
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
	revisions := map[string]string{"v0.6.9": "05a46aaec0b7b86fe8272af91d0db9389f674f33", "v0.7.0": "67d9a60ceebd4f47a8712f026689538b333aa9a7"}
	// Both published reference sets were built with this exact toolchain.
	compiler := "go1.26.12"
	tags := []string{"v0.6.9", "v0.7.0"}
	tag, revision := os.Getenv("ONESEC_TEST_RELEASE"), os.Getenv("ONESEC_TEST_REVISION")
	if tag != "" || revision != "" {
		if !stable.MatchString(tag) || !regexp.MustCompile("^[0-9a-f]{40}$").MatchString(revision) {
			t.Fatal("set ONESEC_TEST_RELEASE and ONESEC_TEST_REVISION to the exact stable tag and full source commit")
		}
		mod, err := os.ReadFile("../../go.mod")
		if err != nil {
			t.Fatal(err)
		}
		versions := regexp.MustCompile("(?m)^go ([0-9]+[.][0-9]+[.][0-9]+)\\r?$").FindAllSubmatch(mod, -1)
		if len(versions) != 1 {
			t.Fatal("expected one exact compiler in go.mod")
		}
		compiler = "go" + string(versions[0][1])
		revisions[tag] = revision
		tags = []string{tag}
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
						if err := checkProgramIdentity(info, revisions[tag], target, arch, compiler); err != nil {
							return err
						}
						if checkProgramIdentity(info, strings.Repeat("0", 40), target, arch, compiler) == nil {
							return fmt.Errorf("incorrect revision accepted")
						}
						t.Logf("program %x, %s, %s/%s, source %s", sha256.Sum256(b), info.GoVersion, target, arch, revisions[tag])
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

// Apply the draft's build identity rules to each target, without running it.
func checkProgramIdentity(info *buildinfo.BuildInfo, revision, target, arch, compiler string) error {
	if info.Path != "github.com/1sec-project/1sec/cmd/1sec" || info.GoVersion != compiler {
		return fmt.Errorf("wrong program or compiler: %s %s", info.Path, info.GoVersion)
	}
	want := map[string]string{
		"GOOS": target, "GOARCH": arch, "CGO_ENABLED": "0", "-trimpath": "true",
		"vcs": "git", "vcs.revision": revision, "vcs.modified": "false",
	}
	got := map[string]string{}
	for _, s := range info.Settings {
		if _, ok := got[s.Key]; ok {
			return fmt.Errorf("duplicate build setting %q", s.Key)
		}
		got[s.Key] = s.Value
	}
	for k, v := range want {
		if got[k] != v {
			return fmt.Errorf("unexpected %s: %q, want %q", k, got[k], v)
		}
	}
	return nil
}
