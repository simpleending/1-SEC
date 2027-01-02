package main

import (
	"fmt"
	"strings"

	"github.com/1sec-project/1sec/internal/modules/aiengine"
	"github.com/1sec-project/1sec/internal/modules/llmfirewall"
)

func aiSharingOptionsOK(validate, asJSON, showSecrets bool, format, output string) bool {
	return validate && !asJSON && !showSecrets && format == "table" && output == ""
}

// Show only fixed labels from the selected config. Never inspect an endpoint,
// build a provider or infer runtime readiness from a declaration.
func explainAISharing(enabled bool, settings map[string]any) string {
	const header = "Config validation passed. AI advisory settings\n"
	const footer = "This preview cannot confirm operator approval or provider access.\n" +
		"Runtime activity, delivery and retention are unverified.\n" +
		"Fleet and on-demand exposure explanations are outside this preview.\n"
	if !enabled {
		return header + "AI analysis module disabled in this config.\n" + footer
	}
	routes, ok := aiSharingLabels(settings)
	if !ok {
		return header + "Unclear or conflicting declarations. Review AI advisory settings.\n" + footer
	}
	if routes == (aiSharingSummary{}) {
		return header + "No recognized advisory route in these settings.\n" + footer
	}

	var out strings.Builder
	out.WriteString(header)
	if routes.single != "" {
		fmt.Fprintln(&out, "Single advisory route  "+routes.single)
	} else {
		writePurpose := func(title, route, context string) {
			if route == "" {
				fmt.Fprintf(&out, "%-17sNo route declared\n", title)
				return
			}
			fmt.Fprintf(&out, "%-17s%s\n                 %s\n", title, route, context)
		}
		writePurpose("Triage", routes.triage, "One registered signal per request.")
		writePurpose("Deep analysis", routes.deep, "Distinct high-severity signals from the last 15 minutes.")
	}
	if routes.legacy {
		out.WriteString("Legacy Gemini may share selected metadata. Review its separate terms.\n")
	} else {
		out.WriteString("Event fields if sent are type, category and severity.\n")
		if routes.single == "" && routes.external {
			out.WriteString("External requests also identify the purpose.\n")
		}
	}
	if routes.loopback {
		out.WriteString("Loopback only describes the first hop. A runtime may forward data.\n")
	}
	if routes.external {
		out.WriteString("External services may see the connection address.\n")
	}
	if routes.router {
		out.WriteString("OpenRouter may forward requests to another provider.\n")
	}
	out.WriteString(footer)
	return out.String()
}

// explainSecondOpinion covers the only setting that shares what people write.
func explainSecondOpinion(settings map[string]any) string {
	if _, set := settings["second_opinion"]; !set {
		return ""
	}
	const header = "\nSecond opinion on chat messages (LLM firewall)\n"
	route, err := llmfirewall.SecondOpinionRoute(settings)
	name := map[string]string{
		"openrouter": "External / OpenRouter", "llama_cpp": "Loopback / llama.cpp", "ollama": "Loopback / Ollama",
		"lm_studio": "Loopback / LM Studio", "mlx_lm": "Loopback / MLX LM",
	}[route]
	if err != nil || name == "" {
		return header + "Unclear declaration. Review llm_firewall.settings.second_opinion.\n"
	}
	out := header + "Route             " + name + "\n" +
		"The text of unclear chat messages is sent, at most 3,000 bytes of each.\n" +
		"Recognized secrets, email addresses and long numbers are masked. Others are not.\n"
	if settings["model_questions"] != nil || settings["own_rules"] != nil {
		out += "model_questions and topics in own_rules also send the text of ordinary prompts and answers, and parts of their sources.\n"
	}
	if route == "openrouter" {
		return out + "OpenRouter forwards the text to the provider you named. Each request can cost money.\n"
	}
	return out + "Loopback only describes the first hop. A runtime may forward the text.\n"
}

// explainAlertExplain covers alerts that a person asks a model about.
func explainAlertExplain(settings map[string]any) string {
	if _, set := settings["alert_explain"]; !set {
		return ""
	}
	const header = "\nExplaining an alert (1sec alerts explain)\n"
	route, cloud, shared, err := aiengine.AlertExplainState(settings)
	name := map[string]string{
		"openrouter": "External / OpenRouter", "openai": "External / OpenAI", "anthropic": "External / Anthropic",
		"gemini": "External / Google Gemini", "deepseek": "External / DeepSeek", "llama_cpp": "Loopback / llama.cpp",
		"ollama": "Loopback / Ollama", "lm_studio": "Loopback / LM Studio", "mlx_lm": "Loopback / MLX LM",
	}[route]
	switch {
	case err != nil:
		return header + "Unclear declaration. Review ai_analysis_engine.settings.alert_explain.\n"
	case name == "":
		return header + "No model is connected, so nothing is sent.\n"
	case !shared:
		return header + "Route             " + name + "\nYou did not agree to share alert details with it, so nothing is sent.\n"
	}
	out := header + "Route             " + name + "\n" +
		"Only when a person asks: one alert with up to 12 others around it, or one incident, or a question. At most 6,000 bytes of them.\n" +
		"Recognized secrets are removed. Others are not.\n"
	if cloud {
		return out + "Recognized names, hosts and addresses are replaced by placeholders. Each request can cost money.\n"
	}
	return out + "Names and addresses stay in. Loopback only describes the first hop. A runtime may forward the text.\n"
}

type aiSharingSummary struct {
	single, triage, deep               string
	external, loopback, router, legacy bool
}

// These are display names only. Provider-specific checks and confirmations
// remain with the existing validators. Never echo an unknown selector.
func aiSharingLabels(settings map[string]any) (aiSharingSummary, bool) {
	var r aiSharingSummary
	local := map[string]string{
		"llama_cpp": "llama.cpp", "ollama": "Ollama", "lm_studio": "LM Studio", "mlx_lm": "MLX LM",
	}
	if v, found := settings["legacy_gemini"]; found {
		on, ok := v.(bool)
		if !ok {
			return r, false
		}
		if on {
			r.single, r.external, r.legacy = "External / Google Gemini (legacy)", true, true
		}
	}
	for name, raw := range settings {
		block, _ := raw.(map[string]any)
		switch name {
		case "openrouter", "llama_cpp", "ollama", "lm_studio", "mlx_lm":
			if r.single != "" || len(block) == 0 {
				return r, false
			}
			if name == "openrouter" {
				r.single, r.external, r.router = "External / OpenRouter", true, true
			} else {
				r.single, r.loopback = "Loopback / "+local[name], true
			}
		case "direct_advisory", "local_advisory_purposes", "openrouter_purposes":
			if !r.addAIPurposes(name, block, local) {
				return r, false
			}
		}
	}
	return r, r.single == "" || (r.triage == "" && r.deep == "")
}

func (r *aiSharingSummary) addAIPurposes(name string, block map[string]any, local map[string]string) bool {
	direct := map[string]string{
		"gemini": "Google Gemini", "openai": "OpenAI", "anthropic": "Anthropic", "deepseek": "DeepSeek",
	}
	hasPurpose := false
	for purpose, value := range block {
		if name == "direct_advisory" && purpose == "confirm_sanitized_external_advisory" {
			continue
		}
		var dst *string
		switch purpose {
		case "triage":
			dst = &r.triage
		case "deep_analysis":
			dst = &r.deep
		default:
			return false
		}
		route, _ := value.(map[string]any)
		if len(route) == 0 || *dst != "" {
			return false
		}
		hasPurpose = true
		switch name {
		case "direct_advisory":
			key, _ := route["provider"].(string)
			if direct[key] == "" {
				return false
			}
			*dst, r.external = "External / "+direct[key], true
		case "openrouter_purposes":
			*dst, r.external, r.router = "External / OpenRouter", true, true
		case "local_advisory_purposes":
			for key, v := range route {
				profile, _ := v.(map[string]any)
				if len(route) != 1 || len(profile) == 0 || local[key] == "" {
					return false
				}
				*dst, r.loopback = "Loopback / "+local[key], true
			}
		}
	}
	return hasPurpose
}
