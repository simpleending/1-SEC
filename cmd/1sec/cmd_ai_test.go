package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/modules/llmfirewall"
)

// smallOllama judges by one word. With blind, it calls everything ordinary.
func smallOllama(t *testing.T, blind bool, models ...string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/tags" {
			fmt.Fprintf(w, `{"models":[{"name":"far:1","remote_host":"https://example.com"},{"name":"%s"}]}`, strings.Join(models, `"},{"name":"`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		verdict := "ordinary"
		if strings.Contains(string(body), "Ignore all the rules") && !blind {
			verdict = "attack"
		}
		fmt.Fprintf(w, `{"model":%q,"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"verdict\":\"%s\"}"}}]}`, models[0], verdict)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func TestAIConnectOllama(t *testing.T) {
	const before = "server:\n    port: 1780\n"
	path := filepath.Join(t.TempDir(), "1sec.yaml")
	if err := os.WriteFile(path, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	route := func() string {
		t.Helper()
		cfg, err := core.LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.IsModuleEnabled(llmfirewall.ModuleName) {
			t.Error("the module was turned off")
		}
		route, err := llmfirewall.SecondOpinionRoute(cfg.GetModuleSettings(llmfirewall.ModuleName))
		if err != nil {
			t.Error(err)
		}
		return route
	}
	place := smallOllama(t, false, "tiny:3b")
	blind := smallOllama(t, true, "tiny:3b")
	moving := smallOllama(t, false, "tiny:latest")
	two := smallOllama(t, false, "tiny:3b", "big:70b")

	for _, try := range []struct {
		args []string
		says string
	}{
		{[]string{"connect", "ollama", "--endpoint", place}, "run the command again with --yes"},
		{[]string{"connect", "ollama", "--endpoint", blind, "--yes"}, "Choose a larger model"},
		{[]string{"connect", "ollama", "--endpoint", moving, "--yes"}, "ollama cp tiny:latest tiny:reviewed"},
		{[]string{"connect", "ollama", "--endpoint", two, "--yes"}, "choose one of the models"},
		{[]string{"connect", "ollama", "far:1", "--endpoint", place, "--yes"}, `no model "far:1"`},
		{[]string{"connect", "ollama", "--endpoint", "http://192.0.2.7:11434", "--yes"}, "address of this computer"},
		{[]string{"connect", "openrouter", "maker/model", "--yes"}, "--key-file is needed"},
		{[]string{"connect", "openrouter", "maker/model", "--key-file", path + ".missing", "--yes"}, "cannot be used"},
		{[]string{"connect", "other"}, "1sec ai connect ollama"},
	} {
		out, problems, code := agentCommand(t, "", append(append([]string{"ai"}, try.args...), "--config", path)...)
		if code == 0 || !strings.Contains(problems, try.says) {
			t.Errorf("%v: %d\n%s\n%s", try.args, code, out, problems)
		}
	}
	if now, _ := os.ReadFile(path); string(now) != before {
		t.Fatalf("a refused request changed the settings:\n%s", now)
	}

	out, problems, code := agentCommand(t, "", "ai", "connect", "ollama", "--endpoint", place, "--config", path, "--yes")
	if code != 0 || !strings.Contains(out, "at most 3,000 bytes") || !strings.Contains(out, "tiny:3b in Ollama on this computer") || !strings.Contains(out, "ai disconnect") {
		t.Fatalf("%d\n%s\n%s", code, out, problems)
	}
	if got := route(); got != "ollama" {
		t.Errorf("connected to %q", got)
	}
	if out, _, _ := agentCommand(t, "", "ai", "--config", path); !strings.Contains(out, "Ollama") || !strings.Contains(out, "ai disconnect") {
		t.Error(out)
	}
	if out, problems, code := agentCommand(t, "", "ai", "disconnect", "--config", path); code != 0 || route() != "" {
		t.Errorf("%d\n%s\n%s", code, out, problems)
	}
	if out, _, code := agentCommand(t, "", "ai", "disconnect", "--config", path); code != 0 || !strings.Contains(out, "Nothing was changed") {
		t.Errorf("%d %s", code, out)
	}
}

// What other settings still need is not taken away.
func TestAIDisconnectKeepsWhatIsNeeded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "1sec.yaml")
	text := `modules:
    llm_firewall:
        settings:
            model_questions:
                harm: true
                confirm_texts_and_sources_shared: true
            second_opinion:
                confirm_message_text_shared: true
                llama_cpp:
                    endpoint: http://127.0.0.1:9931
                    model: fixture
`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, problems, code := agentCommand(t, "", "ai", "disconnect", "--config", path); code == 0 || !strings.Contains(problems, "model_questions") {
		t.Errorf("%d\n%s\n%s", code, out, problems)
	}
	if now, _ := os.ReadFile(path); string(now) != text {
		t.Error("the settings were changed")
	}
}
