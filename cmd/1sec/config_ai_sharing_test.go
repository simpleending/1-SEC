package main

import (
	"strings"
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

type aiPrivateValue struct{}

func (aiPrivateValue) String() string { panic("preview formatted a private value") }

func TestAISharingOptions(t *testing.T) {
	for bits := 0; bits < 32; bits++ {
		format, output := "table", ""
		if bits&8 != 0 {
			format = "json"
		}
		if bits&16 != 0 {
			output = "fictional"
		}
		ok := aiSharingOptionsOK(bits&1 != 0, bits&2 != 0, bits&4 != 0, format, output)
		if ok != (bits == 1) {
			t.Fatalf("unexpected flag combination %d", bits)
		}
	}
}

func TestAISharingPairs(t *testing.T) {
	type fields = map[string]any
	type choice struct{ group, provider, label string }
	const local = "local_advisory_purposes"
	const direct = "direct_advisory"
	const router = "openrouter_purposes"
	choices := []choice{
		{"", "", "No route declared"},
		{local, "llama_cpp", "Loopback / llama.cpp"},
		{local, "ollama", "Loopback / Ollama"},
		{local, "lm_studio", "Loopback / LM Studio"},
		{local, "mlx_lm", "Loopback / MLX LM"},
		{direct, "openai", "External / OpenAI"},
		{direct, "anthropic", "External / Anthropic"},
		{direct, "gemini", "External / Google Gemini"},
		{direct, "deepseek", "External / DeepSeek"},
		{router, "", "External / OpenRouter"},
	}
	for _, a := range choices {
		for _, b := range choices {
			s := fields{"legacy_gemini": false, "unrelated": aiPrivateValue{}}
			add := func(purpose string, c choice) {
				if c.group == "" {
					return
				}
				if s[c.group] == nil {
					s[c.group] = fields{}
				}
				group := s[c.group].(fields)
				block := fields{"model": "unprinted-model", "endpoint": "https://unprinted.invalid", "extra": aiPrivateValue{}}
				switch c.group {
				case direct:
					group["confirm_sanitized_external_advisory"] = false
					block["provider"] = c.provider
				case local:
					block = fields{c.provider: block}
				}
				group[purpose] = block
			}
			add("triage", a)
			add("deep_analysis", b)
			got := explainAISharing(true, s)
			has := func(want string, yes bool) {
				t.Helper()
				if strings.Contains(got, want) != yes {
					t.Fatalf("triage %s, deep %s: %q presence should be %t\n%s", a.label, b.label, want, yes, got)
				}
			}
			empty := a.group == "" && b.group == ""
			external := a.group == router || b.group == router || a.group == direct || b.group == direct
			has("No recognized advisory route", empty)
			has("Triage           "+a.label+"\n", !empty)
			has("Deep analysis    "+b.label+"\n", !empty)
			has("One registered signal", a.group != "")
			has("15 minutes", b.group != "")
			has("type, category and severity", !empty)
			has("first hop", a.group == local || b.group == local)
			has("connection address", external)
			has("identify the purpose", external)
			has("another provider", a.group == router || b.group == router)
			has("unverified", true)
			has("cannot confirm operator approval", true)
			has("outside this preview", true)
			has("unprinted", false)
			has("PANIC", false)
			for _, line := range strings.Split(got, "\n") {
				if len(line) > 78 {
					t.Fatalf("wide line %q", line)
				}
			}
			if explainAISharing(true, s) != got {
				t.Fatal("preview changed across reads")
			}
		}
	}
}

func TestAISharingSingleAndDisabled(t *testing.T) {
	for key, label := range map[string]string{
		"llama_cpp": "Loopback / llama.cpp", "ollama": "Loopback / Ollama", "lm_studio": "Loopback / LM Studio",
		"mlx_lm": "Loopback / MLX LM", "openrouter": "External / OpenRouter", "legacy_gemini": "External / Google Gemini (legacy)",
	} {
		s := map[string]any{key: map[string]any{"model": "unprinted"}}
		if key == "legacy_gemini" {
			s[key] = true
		}
		got := explainAISharing(true, s)
		if !strings.Contains(got, label) || strings.Contains(got, "unprinted") || strings.Contains(got, "Triage") ||
			strings.Contains(got, "first hop") != strings.HasPrefix(label, "Loopback") ||
			strings.Contains(got, "type, category") != (key != "legacy_gemini") ||
			strings.Contains(got, "another provider") != (key == "openrouter") {
			t.Errorf("wrong single route for %s\n%s", key, got)
		}
		off := explainAISharing(false, s)
		if !strings.Contains(off, "disabled") || off != explainAISharing(false, nil) {
			t.Error("disabled module showed a route")
		}
	}
	for _, settings := range []map[string]any{nil, {"legacy_gemini": false}, {"triage_model": "unprinted"}} {
		if !strings.Contains(explainAISharing(true, settings), "No recognized advisory route") {
			t.Error("inferred a route")
		}
	}
}

func TestAISharingUnclear(t *testing.T) {
	type fields = map[string]any
	p := fields{"model": "unprinted"}
	d := fields{"triage": fields{"provider": "openai"}}
	for i, s := range []fields{
		{"openrouter": p, "legacy_gemini": true}, {"ollama": p, "mlx_lm": p},
		{"direct_advisory": d, "llama_cpp": p}, {"legacy_gemini": true, "direct_advisory": d},
		{"direct_advisory": d, "openrouter_purposes": fields{"triage": p}},
		{"legacy_gemini": "true"}, {"ollama": nil}, {"direct_advisory": []any{}}, {"openrouter": fields{}},
		{"direct_advisory": fields{"confirm_sanitized_external_advisory": true}},
		{"openrouter_purposes": fields{"unprinted": p}}, {"openrouter_purposes": fields{"deep_analysis": nil}},
		{"direct_advisory": fields{"triage": fields{"provider": "unprinted\n"}}},
		{"direct_advisory": fields{"triage": fields{"provider": p}}},
		{"local_advisory_purposes": fields{"triage": fields{"unprinted": p}}},
		{"local_advisory_purposes": fields{"triage": fields{"ollama": nil}}},
		{"local_advisory_purposes": fields{"triage": fields{"ollama": p, "mlx_lm": p}}},
	} {
		got := explainAISharing(true, s)
		if !strings.Contains(got, "Unclear or conflicting") || strings.Contains(got, " / ") || strings.Contains(got, "unprinted") {
			t.Errorf("case %d guessed a destination\n%s", i, got)
		}
	}
}

func TestAISharingHelp(t *testing.T) {
	for _, q := range []string{"ai privacy", "AI-sharing", "--explain-ai", "deep_analysis", "triage", "local ai", "ai advisory"} {
		got := finderHelp(q, nil, []string{"ai_analysis_engine"})
		flat := strings.Join(strings.Fields(got), " ")
		if !strings.Contains(flat, "separate local or external routes") || !strings.Contains(flat, "1sec config --validate --explain-ai") || strings.Contains(flat, "Gemini") {
			t.Fatalf("wrong help for %q\n%s", q, got)
		}
		if !strings.Contains(finderHelp(q, nil, nil), "No matches.") {
			t.Fatal("absent module advertised")
		}
		for _, line := range strings.Split(got, "\n") {
			if len(line) > 23 {
				t.Fatalf("wide help line %q", line)
			}
		}
	}
}

func TestSecondOpinionPreview(t *testing.T) {
	if got := explainSecondOpinion(map[string]any{}); got != "" {
		t.Errorf("not configured, but shows %q", got)
	}
	local := map[string]any{"second_opinion": map[string]any{"confirm_message_text_shared": true,
		"llama_cpp": map[string]any{"endpoint": "http://127.0.0.1:9931", "model": "unprinted"}}}
	if got := explainSecondOpinion(local); !strings.Contains(got, "Loopback / llama.cpp") || !strings.Contains(got, "text of unclear chat messages is sent") ||
		strings.Contains(got, "unprinted") || strings.Contains(got, "9931") {
		t.Errorf("wrong preview\n%s", got)
	}
	bad := map[string]any{"second_opinion": map[string]any{"llama_cpp": "unprinted"}}
	if got := explainSecondOpinion(bad); !strings.Contains(got, "Unclear declaration") || strings.Contains(got, "unprinted") {
		t.Errorf("wrong preview\n%s", got)
	}
	cfg := &core.Config{Modules: map[string]core.ModuleConfig{"llm_firewall": {Enabled: true, Settings: bad}}}
	if _, issues := checkModuleValues(cfg); len(issues) != 1 || !strings.Contains(issues[0], "second_opinion") {
		t.Errorf("issues %q", issues)
	}
	cfg.Modules["llm_firewall"] = core.ModuleConfig{Enabled: true, Settings: local}
	if _, issues := checkModuleValues(cfg); len(issues) != 0 {
		t.Errorf("issues %q", issues)
	}
}
