package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacySetupFailureDoesNotEchoInput(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	for _, name := range []string{"GEMINI_API_KEY", "GEMINI_API_KEY_2", "GEMINI_API_KEY_3", "GEMINI_API_KEY_4", "ONESEC_API_KEY", "ONESEC_ALLOW_UNKNOWN_CONFIG_FIELDS"} {
		t.Setenv(name, "")
	}

	// A scalar is not a config. The YAML type error can include this text;
	// neither that diagnostic nor any attempted key belongs in CLI output.
	const badConfig = "BADCFG"
	const short = "TESTONLY"
	file := filepath.Join(t.TempDir(), "invalid.yaml")
	if err := os.WriteFile(file, []byte(badConfig), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input, want string
		run         func(*bufio.Reader, string, bool)
	}{
		{short, "too short", setupAIKeys},
		{legacyProviderMarker, "Could not save", setupAIKeys},
		{"y\n" + legacyAuthMarker, "Could not save", setupAPIKey},
	} {
		output := legacyStdout(t, func() {
			tc.run(bufio.NewReader(strings.NewReader(tc.input+"\n")), file, false)
			setupValidate(file)
		})
		if !strings.Contains(output, tc.want) || !strings.Contains(output, "Could not load config") {
			t.Fatal("expected the rejected input and failed validation paths")
		}
		for _, leak := range []string{short, badConfig, "export ", "config set-key ", "!!str", "cannot unmarshal"} {
			if strings.Contains(output, leak) {
				t.Fatal("legacy recovery advice echoed input or raw error detail")
			}
		}
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != badConfig {
		t.Fatal("invalid config must be preserved")
	}
}
