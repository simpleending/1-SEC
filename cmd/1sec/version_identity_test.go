package main

import (
	"bytes"
	"errors"
	"testing"
)

func TestVersionJSONRequested(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"plain", nil, false},
		{"exact flag", []string{"--json"}, true},
		{"unknown flag", []string{"--other"}, false},
		{"extra argument", []string{"--json", "extra"}, false},
		{"alternate syntax", []string{"--json=true"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := versionJSONRequested(tc.args); got != tc.want {
				t.Fatalf("opt-in = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestVersionIdentityJSON(t *testing.T) {
	for _, tc := range []struct {
		name string
		data [6]string
		want string
	}{
		{"known build", [6]string{"0.0.0-fixture", "abcdef012345", "2026-01-01", "go1.fixture", "windows", "amd64"}, `{"schema":"1sec-version-v1","version":"0.0.0-fixture","commit":"abcdef0","build_date":"2026-01-01","go_version":"go1.fixture","os":"windows","arch":"amd64"}`},
		{"unknown optional metadata", [6]string{"0.0.0-fixture", "dev", "unknown", "", "darwin", "arm64"}, `{"schema":"1sec-version-v1","version":"0.0.0-fixture","commit":null,"build_date":null,"go_version":null,"os":"darwin","arch":"arm64"}`},
		{"short commit", [6]string{"fixture", "abc", "", "unknown", "linux", "amd64"}, `{"schema":"1sec-version-v1","version":"fixture","commit":"abc","build_date":null,"go_version":null,"os":"linux","arch":"amd64"}`},
		{"empty build metadata", [6]string{}, `{"schema":"1sec-version-v1","version":null,"commit":null,"build_date":null,"go_version":null,"os":null,"arch":null}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 2; i++ {
				var out bytes.Buffer
				v := tc.data
				if err := writeVersionIdentity(&out, v[0], v[1], v[2], v[3], v[4], v[5]); err != nil {
					t.Fatal(err)
				}
				if got := out.String(); got != tc.want+"\n" {
					t.Fatalf("identity = %q, want %q", got, tc.want+"\n")
				}
			}
		})
	}
}

type failingVersionWriter struct{}

func (failingVersionWriter) Write([]byte) (int, error) {
	return 0, errors.New("fictional write failure")
}

func TestVersionIdentityWriteError(t *testing.T) {
	if err := writeVersionIdentity(failingVersionWriter{}, "", "", "", "", "", ""); err == nil {
		t.Fatal("expected output failure")
	}
}
