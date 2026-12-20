package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/modules/aiengine"
	"gopkg.in/yaml.v3"
)

const systemdOpenRouterSettingsArg = "--openrouter-settings"
const systemdOpenRouterPurposeSettingsArg = "--openrouter-purpose-settings"

func isSystemdOpenRouterSettings(args []string) bool {
	return len(args) == 1 && args[0] == systemdOpenRouterSettingsArg
}

func runSystemdOpenRouterSettings() error {
	return runOpenRouterSettings(aiengine.NewSystemdOpenRouterCatalog(), os.Stdout, runInteractiveConsole)
}

func runScopedOpenRouterSettings(args []string) (bool, error) {
	matched, purpose, err := parseOpenRouterPurposeSettings(args)
	if !matched || err != nil {
		return matched, err
	}
	return true, runOpenRouterSettingsForPurpose(aiengine.NewSystemdOpenRouterPurposeCatalog(purpose), purpose, os.Stdout, runInteractiveConsole)
}

func parseOpenRouterPurposeSettings(args []string) (bool, aiengine.DirectAdvisoryPurpose, error) {
	for _, v := range args {
		if v != systemdOpenRouterPurposeSettingsArg {
			continue
		}
		if len(args) != 2 || args[0] != systemdOpenRouterPurposeSettingsArg {
			return true, "", errors.New("use --openrouter-purpose-settings <triage|deep_analysis> inside the dedicated settings service")
		}
		p := aiengine.DirectAdvisoryPurpose(args[1])
		if p != aiengine.DirectAdvisoryTriage && p != aiengine.DirectAdvisoryDeep {
			return true, "", errors.New("choose triage or deep_analysis")
		}
		return true, p, nil
	}
	return false, "", nil
}

func runOpenRouterSettings(catalog *aiengine.OpenRouterCatalog, out io.Writer, run func(func(int, int) string, func(context.Context, string) bool) error) error {
	return runOpenRouterSettingsForPurpose(catalog, "", out, run)
}

func runOpenRouterSettingsForPurpose(catalog *aiengine.OpenRouterCatalog, purpose aiengine.DirectAdvisoryPurpose, out io.Writer, run func(func(int, int) string, func(context.Context, string) bool) error) error {
	if catalog == nil {
		return errors.New("OpenRouter settings require the dedicated Linux systemd settings session with a managed key; ask the service administrator")
	}
	return serveOpenRouterSettingsForPurpose(bindOpenRouterDraftCatalog(catalog), purpose, out, run)
}

func serveOpenRouterSettings(backend openRouterDraftBackend, out io.Writer, run func(func(int, int) string, func(context.Context, string) bool) error) error {
	return serveOpenRouterSettingsForPurpose(backend, "", out, run)
}

func serveOpenRouterSettingsForPurpose(backend openRouterDraftBackend, purpose aiengine.DirectAdvisoryPurpose, out io.Writer, run func(func(int, int) string, func(context.Context, string) bool) error) error {
	session := newOpenRouterDraftSession(backend)
	session.purpose = purpose
	if err := run(session.frame, session.key); err != nil {
		return err
	}
	if session.export {
		// The normal terminal receives only the explicitly approved, inactive
		// settings text after the alternate screen and raw input are closed.
		_, err := io.WriteString(out, "# Inactive OpenRouter settings. Nothing was saved.\n"+session.draft)
		return err
	}
	return nil
}

type openRouterDraftRoute struct {
	label        string
	selectConfig func(int64) (aiengine.OpenRouterAdvisoryConfig, error)
	check        func(context.Context, int64) (aiengine.OpenRouterAdvisoryStatus, error)
}

type openRouterDraftModels struct {
	ids    []string
	routes func(context.Context, string) ([]openRouterDraftRoute, error)
}

type openRouterDraftBackend struct {
	models func(context.Context) (openRouterDraftModels, error)
}

func bindOpenRouterDraftCatalog(c *aiengine.OpenRouterCatalog) openRouterDraftBackend {
	return openRouterDraftBackend{
		models: func(ctx context.Context) (openRouterDraftModels, error) {
			snapshot, err := c.Models(ctx)
			if err != nil {
				return openRouterDraftModels{}, err
			}
			return openRouterDraftModels{ids: snapshot.ModelIDs(), routes: func(ctx context.Context, model string) ([]openRouterDraftRoute, error) {
				routes, err := c.Routes(ctx, snapshot, model)
				if err != nil {
					return nil, err
				}
				out := make([]openRouterDraftRoute, 0, len(routes))
				for _, r := range routes {
					out = append(out, openRouterDraftRoute{
						label: r.ProviderName() + " [" + r.ProviderSlug() + "]",
						selectConfig: func(limit int64) (aiengine.OpenRouterAdvisoryConfig, error) {
							return c.Select(r, limit)
						},
						check: func(ctx context.Context, limit int64) (aiengine.OpenRouterAdvisoryStatus, error) {
							return c.CheckRoute(ctx, r, limit)
						},
					})
				}
				return out, nil
			}}, nil
		},
	}
}

type openRouterDraftStep uint8

const (
	openRouterDraftStart openRouterDraftStep = iota
	openRouterDraftModel
	openRouterDraftEndpoint
	openRouterDraftBudget
	openRouterDraftCheck
	openRouterDraftView
)

type openRouterDraftSession struct {
	backend                      openRouterDraftBackend
	purpose                      aiengine.DirectAdvisoryPurpose
	step                         openRouterDraftStep
	models                       openRouterDraftModels
	routes                       []openRouterDraftRoute
	model, cents, message, draft string
	query                        string
	index, scroll                int
	route                        openRouterDraftRoute
	candidate                    aiengine.OpenRouterAdvisoryConfig
	verified, export             bool
	shown                        int
}

func newOpenRouterDraftSession(backend openRouterDraftBackend) *openRouterDraftSession {
	return &openRouterDraftSession{backend: backend, message: "Not checked. No request has been sent."}
}

func (s *openRouterDraftSession) key(ctx context.Context, key string) bool {
	if ctx.Err() != nil || key == "quit" {
		return true
	}
	if key == "escape" {
		if s.step == openRouterDraftStart {
			return true
		}
		s.step, s.index, s.scroll = openRouterDraftStart, 0, 0
		s.models, s.routes, s.route = openRouterDraftModels{}, nil, openRouterDraftRoute{}
		s.model, s.cents, s.draft, s.query, s.verified = "", "", "", "", false
		s.candidate = aiengine.OpenRouterAdvisoryConfig{}
		s.message = "Review cleared. Nothing was saved."
		return false
	}
	switch s.step {
	case openRouterDraftStart:
		if key == "m" || key == "M" {
			s.models, s.message = openRouterDraftModels{}, "No supported model IDs were returned for this credential."
			result, err := s.backend.models(ctx)
			if err != nil {
				s.message = openRouterDraftError(err)
			} else if len(result.ids) != 0 {
				s.models, s.step, s.index = result, openRouterDraftModel, 0
				s.message = "Model IDs allowed by this account. Exact route checks come next."
			}
		}
	case openRouterDraftModel:
		ids := s.matchingModelIDs()
		if key == "enter" && len(ids) > 0 {
			s.model = ids[s.index]
			routes, err := s.models.routes(ctx, s.model)
			switch {
			case err != nil:
				s.message = openRouterDraftError(err)
			case len(routes) == 0:
				s.message = "No eligible documented fixed route for this model. Try a different model."
			default:
				s.routes, s.step, s.index = routes, openRouterDraftEndpoint, 0
				s.message = "Fixed routes listed in public metadata. Neither retention policy nor inference is verified."
			}
		} else {
			switch {
			case key == "clear":
				s.query, s.index = "", 0
			case key == "backspace" && len(s.query) > 0:
				s.query, s.index = s.query[:len(s.query)-1], 0
			case len(key) == 1 && len(s.query) < 64 && strings.Contains("abcdefghijklmnopqrstuvwxyz0123456789-/_.", strings.ToLower(key)):
				s.query, s.index = s.query+strings.ToLower(key), 0
			default:
				s.move(key, len(ids))
			}
		}
	case openRouterDraftEndpoint:
		if key == "enter" {
			s.route, s.step = s.routes[s.index], openRouterDraftBudget
			s.message = "Enter the proposed spending cap as whole USD cents, then press Enter (example: 100 = $1.00)."
		} else {
			s.move(key, len(s.routes))
		}
	case openRouterDraftBudget:
		switch {
		case len(key) == 1 && key[0] >= '0' && key[0] <= '9' && len(s.cents) < 6:
			s.cents += key
		case key == "backspace" && len(s.cents) > 0:
			s.cents = s.cents[:len(s.cents)-1]
		case key == "clear":
			s.cents = ""
		case key == "enter":
			cents, err := strconv.ParseInt(s.cents, 10, 64)
			if err != nil || cents <= 0 {
				s.message = "Enter a positive amount in whole USD cents."
				break
			}
			cfg, err := s.route.selectConfig(cents * 10_000)
			if err != nil {
				s.message = "The draft cap does not cover this route or the catalog expired. Change the cap or press Esc to refresh."
				break
			}
			s.candidate, s.step = cfg, openRouterDraftCheck
			s.message = "Selected exact model and route. Press T to check current account and route metadata."
		}
	case openRouterDraftCheck:
		switch key {
		case "t", "T":
			s.verified = false
			status, err := s.route.check(ctx, s.candidate.KeyLimitMicros)
			switch {
			case err != nil:
				s.message = openRouterDraftError(err)
			case status.RuntimeVerified:
				s.message = "Unexpected evidence. No metadata result was accepted."
			case status.CredentialVerified && status.State == "unavailable" && status.Reason == "budget_exhausted":
				s.message = "Key metadata was verified, but the budget is exhausted for this route. Review the key limit before retrying."
			case status.CredentialVerified && status.State == "unavailable" && status.Reason == "model_no_longer_eligible":
				s.message = "This account no longer lists that model. Press Esc to choose again."
			case status.CredentialVerified && status.State == "unavailable" && status.Reason == "route_changed_or_expired":
				s.message = "The exact route or prices changed or expired. Press Esc to refresh the list."
			case status.CredentialVerified && status.State == "configured_unverified" && status.Reason == "inference_not_tested":
				s.message, s.verified = "Exact route, key metadata and budget checked. Inference and retention policy were not tested.", true
			default:
				s.message = "No credential verification evidence. Ask the service administrator to check the managed key."
			}
		case "a", "A":
			if s.verified {
				// Re-validate freshness and the exact scoped route, never save
				// and never assert that a human reviewed policy.
				cfg, err := s.route.selectConfig(s.candidate.KeyLimitMicros)
				if err != nil || cfg != s.candidate {
					s.verified = false
					s.message = "The selected route expired or changed. Press Esc to start again."
					break
				}
				s.draft = renderOpenRouterDraftForPurpose(cfg, s.purpose)
				if s.draft == "" {
					s.verified = false
					s.message = "The selected route could not be shown safely."
					break
				}
				s.step, s.scroll = openRouterDraftView, 0
			}
		}
	case openRouterDraftView:
		lines := strings.Count(strings.TrimSuffix(s.draft, "\n"), "\n") + 1
		switch key {
		case "e", "E":
			if cfg, err := s.route.selectConfig(s.candidate.KeyLimitMicros); err == nil && cfg == s.candidate {
				s.export = true
				return true
			}
			s.step, s.draft, s.verified = openRouterDraftCheck, "", false
			s.message = "The selected route expired. Press Esc to start again."
		case "up", "previous":
			s.scroll = max(0, s.scroll-1)
		case "down", "next":
			s.scroll = min(max(0, lines-s.shown), s.scroll+1)
		}
	}
	return false
}

func (s *openRouterDraftSession) matchingModelIDs() []string {
	if s.query == "" {
		return s.models.ids
	}
	var ids []string
	for _, model := range s.models.ids {
		if strings.Contains(model, s.query) {
			ids = append(ids, model)
		}
	}
	return ids
}

func (s *openRouterDraftSession) move(key string, count int) {
	delta := map[string]int{"up": -1, "down": 1, "previous": -s.shown, "next": s.shown}[key]
	s.index = max(0, min(count-1, s.index+delta))
}

func openRouterDraftError(err error) string {
	switch aiengine.OpenRouterCatalogErrorReason(err) {
	case "authorization_denied":
		return "Metadata access was denied. Ask the service administrator to check the managed key and account permissions."
	case "rate_limited":
		return "Metadata was rate limited. Wait, then retry explicitly."
	case "invalid_or_expired":
		return "Metadata was invalid or the selection expired. Press Esc to refresh before retrying."
	default:
		return "Metadata check unavailable. Check service connectivity and retry explicitly."
	}
}

func renderOpenRouterDraftForPurpose(c aiengine.OpenRouterAdvisoryConfig, purpose aiengine.DirectAdvisoryPurpose) string {
	// Build only known non-secret fields. Keep both activation switches off;
	// the administrator, not this screen, decides whether to enable them.
	fields := map[string]any{
		"confirm_external_advisory": false, "confirm_zdr_only_policy_reviewed": false,
		"model": c.Model, "provider_slug": c.ProviderSlug, "provider_name": c.ProviderName,
		"key_limit_micros": int(c.KeyLimitMicros), "prompt_micros_per_million": int(c.PromptMicrosPerMillion),
		"completion_micros_per_million": int(c.CompletionMicrosPerMillion), "request_micros": int(c.RequestMicros),
	}
	var moduleSettings = map[string]any{"openrouter": fields}
	if purpose == aiengine.DirectAdvisoryTriage || purpose == aiengine.DirectAdvisoryDeep {
		moduleSettings = map[string]any{"openrouter_purposes": map[string]any{string(purpose): fields}}
	} else if purpose != "" {
		return ""
	}
	data, err := yaml.Marshal(moduleSettings)
	if err != nil {
		return ""
	}
	return string(data)
}

func (s *openRouterDraftSession) frame(width, height int) string {
	var b strings.Builder
	b.WriteString("\x1b[H\x1b[2J")
	w := width - 1
	if w < 31 || height < 12 {
		b.WriteString(consoleFit("Resize to 32x12  |  Ctrl+C", w))
		return b.String()
	}
	line := func(v string) { b.WriteString(consoleFit(v, w)); b.WriteString("\r\n") }
	message := consoleWrap(s.message, w)
	s.shown = max(1, height-9-len(message))
	switch s.purpose {
	case aiengine.DirectAdvisoryTriage:
		line("OpenRouter triage / review only")
	case aiengine.DirectAdvisoryDeep:
		line("OpenRouter deep analysis / review only")
	default:
		line("OpenRouter advisory / review only")
	}
	line("Managed service key. No key entry, inference or local writes.")
	for _, v := range message {
		line(v)
	}
	line("")
	switch s.step {
	case openRouterDraftStart:
		line("M List account model IDs    Esc Quit")
		line("Exact routes only. :free variants and openrouter/free are excluded.")
	case openRouterDraftModel, openRouterDraftEndpoint:
		first := s.index / s.shown * s.shown
		ids := s.matchingModelIDs()
		n := len(ids)
		if s.step == openRouterDraftEndpoint {
			n = len(s.routes)
		} else {
			line("Filter models: " + s.query)
		}
		if n == 0 {
			line("No matching models. Backspace or Ctrl+U.")
			line("Esc Reset")
			break
		}
		for i := first; i < min(first+s.shown, n); i++ {
			marker := "  "
			if i == s.index {
				marker = "> "
			}
			if s.step == openRouterDraftModel {
				line(marker + ids[i])
			} else {
				line(marker + s.routes[i].label)
			}
		}
		line(fmt.Sprintf("%d/%d  Arrows Select | Tab Page", s.index+1, n))
		line("Enter Next  Esc Reset")
	case openRouterDraftBudget:
		line("USD cents: " + s.cents)
		line("Enter Review   Esc Reset")
	case openRouterDraftCheck:
		line(s.candidate.Model + " [" + s.candidate.ProviderSlug + "]")
		line("T Test Connection (metadata only)")
		line("Esc Reset")
		if s.verified {
			line("A Show inactive settings draft")
		}
	case openRouterDraftView:
		line("Inactive draft for AI Analysis Engine settings. No settings were saved.")
		for _, notice := range consoleWrap("Admin: review external sharing and enforce ZDR-only account policy; exclude Safety Retention before opt-in.", w) {
			line(notice)
		}
		line("E Print settings and exit")
		line("Arrows Scroll  Esc Clear review")
		lines := strings.Split(strings.TrimSuffix(s.draft, "\n"), "\n")
		first := min(s.scroll, max(0, len(lines)-s.shown))
		for _, v := range lines[first:min(first+s.shown, len(lines))] {
			line(v)
		}
	}
	return b.String()
}
