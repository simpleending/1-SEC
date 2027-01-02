package aiengine

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// CheapestRoute finds the provider for a second opinion that costs least and is
// listed as keeping no text. A provider name limits the search to that one. It
// sends no message and saves nothing.
func (c *OpenRouterCatalog) CheapestRoute(ctx context.Context, model, provider string, keyLimitMicros int64) (OpenRouterAdvisoryConfig, error) {
	var none OpenRouterAdvisoryConfig
	models, err := c.Models(ctx)
	switch {
	case errors.Is(err, errOpenRouterCatalogDenied):
		return none, errors.New("OpenRouter did not accept the key. It must be a key for inference with its own spending limit that does not reset, and with money left")
	case err != nil:
		return none, err
	case !slices.Contains(models.ModelIDs(), model):
		return none, fmt.Errorf("your OpenRouter account does not offer the model %q. See https://openrouter.ai/models", model)
	}
	routes, err := c.Routes(ctx, models, model)
	if err != nil {
		return none, err
	}
	about := func(r OpenRouterAdvisoryConfig) int64 { // one short message and its answer
		return 300*r.PromptMicrosPerMillion + 20*r.CompletionMicrosPerMillion + 1_000_000*r.RequestMicros
	}
	best := none
	for _, route := range routes {
		cfg, err := c.Select(route, keyLimitMicros)
		if err == nil && (provider == "" || provider == cfg.ProviderSlug) && (best.Model == "" || about(cfg) < about(best)) {
			best = cfg
		}
	}
	if best.Model == "" {
		return none, errors.New("no provider at OpenRouter offers this model as you asked: without keeping texts, with the answer format that 1-SEC needs, and within the limit of the key. Choose another model or provider")
	}
	return best, nil
}
