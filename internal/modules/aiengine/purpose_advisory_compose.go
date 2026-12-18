package aiengine

import (
	"errors"
	"strings"
	"time"
)

const localAdvisoryPurposesKey = "local_advisory_purposes"

var (
	errPurposeAdvisoryOverlap   = errors.New("each advisory purpose must have exactly one selected route or be omitted")
	errPurposeAdvisoryLegacyMix = errors.New("scoped advisory routes cannot be combined with an unscoped OpenRouter or local route")
	errPurposeLocalAdvisory     = errors.New("local advisory purposes require triage, deep_analysis or both, each with one documented runtime")
)

type purposeAdvisoryConfig struct {
	direct                                        directAdvisorySettings
	router                                        scopedOpenRouterSettings
	local                                         [2]*localAdvisorySettings
	directSelected, routerSelected, localSelected bool
}

func (c purposeAdvisoryConfig) selected() bool {
	return c.directSelected || c.routerSelected || c.localSelected
}

// ValidatePurposeAdvisorySettings validates the whole scoped plan without
// binding credentials, contacting services or entering the legacy runtime.
func ValidatePurposeAdvisorySettings(settings map[string]any) (bool, error) {
	c, err := parsePurposeAdvisorySettings(settings)
	return c.selected(), err
}

func parsePurposeAdvisorySettings(settings map[string]any) (purposeAdvisoryConfig, error) {
	router, direct, local := make(map[string]any), make(map[string]any), make(map[string]any)
	unscoped := false
	for name, value := range settings {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "openrouter_purposes":
			router[name] = value
		case "direct_advisory":
			direct[name] = value
		case localAdvisoryPurposesKey:
			local[name] = value
		case "openrouter", "llama_cpp", "ollama", "lm_studio", "mlx_lm":
			unscoped = true
		}
	}
	c := purposeAdvisoryConfig{
		directSelected: len(direct) != 0, routerSelected: len(router) != 0, localSelected: len(local) != 0,
	}
	if !c.selected() {
		return c, nil
	}
	if unscoped {
		return c, errPurposeAdvisoryLegacyMix
	}
	var err error
	if c.direct, _, err = ValidateDirectAdvisorySettings(direct); err != nil {
		return c, err
	}
	if c.router, _, err = ValidateOpenRouterPurposeSettings(router); err != nil {
		return c, err
	}
	if c.localSelected {
		raw, _ := local[localAdvisoryPurposesKey].(map[string]any)
		if len(local) != 1 || len(raw) == 0 || len(raw) > 2 {
			return c, errPurposeLocalAdvisory
		}
		for name, value := range raw {
			i := advisoryPurposeIndex(DirectAdvisoryPurpose(name))
			profile, _ := value.(map[string]any)
			if i < 0 || len(profile) != 1 {
				return c, errPurposeLocalAdvisory
			}
			cfg, selected, err := parseLocalAdvisorySettings(profile)
			if !selected || err != nil {
				return c, errPurposeLocalAdvisory
			}
			c.local[i] = &cfg
		}
	}
	if moreThanOne(c.direct.Triage != nil, c.router.triage != nil, c.local[0] != nil) ||
		moreThanOne(c.direct.Deep != nil, c.router.deep != nil, c.local[1] != nil) {
		return c, errPurposeAdvisoryOverlap
	}
	return c, nil
}

func moreThanOne(a, b, c bool) bool {
	return a && (b || c) || b && c
}

func advisoryPurposeIndex(p DirectAdvisoryPurpose) int {
	switch p {
	case DirectAdvisoryTriage:
		return 0
	case DirectAdvisoryDeep:
		return 1
	default:
		return -1
	}
}

type scopedAdvisoryDispatch func(time.Time, []localAdvisoryFact)

type purposeAdvisoryRuntime struct {
	ingress  *purposeAdvisoryIngress
	dispatch [2]scopedAdvisoryDispatch
}

func (e *Engine) startPurposeAdvisory(c purposeAdvisoryConfig) {
	r := &purposeAdvisoryRuntime{ingress: newPurposeAdvisoryIngress()}
	fence := new(purposeAdvisoryCredentialFence)
	sourceFor := func(p DirectAdvisoryPurpose, direct *directAdvisoryRouteConfig, router *OpenRouterAdvisoryConfig) purposeAdvisoryKey {
		if direct != nil {
			load := e.directBindings.source
			if load == nil {
				load = systemdDirectAdvisorySource
			}
			return purposeAdvisoryKey{load(p, direct.profile, false), direct.profile.acceptKey}
		}
		if router != nil {
			load := e.openRouterPurposeBindings.source
			if load == nil {
				load = systemdOpenRouterPurposeCredentialSource
			}
			return purposeAdvisoryKey{load(p, false), openRouterKeyShape.Match}
		}
		return purposeAdvisoryKey{}
	}
	triage := sourceFor(DirectAdvisoryTriage, c.direct.Triage, c.router.triage)
	deep := sourceFor(DirectAdvisoryDeep, c.direct.Deep, c.router.deep)
	sources := [2]OpenRouterCredentialSource{
		fence.bind(DirectAdvisoryTriage, triage, deep), fence.bind(DirectAdvisoryDeep, deep, triage),
	}
	if c.directSelected {
		e.direct = newDirectAdvisoryRuntime(e.ctx, c.direct, e.directBindings, sources, e.logger)
		if w := e.direct.triage; w != nil && w.reserve != nil {
			r.dispatch[0] = w.enqueue
		}
		if w := e.direct.deep; w != nil && w.reserve != nil {
			r.dispatch[1] = w.enqueue
		}
	}
	if c.routerSelected {
		e.openRouterPurposes = newScopedOpenRouterRuntime(e.ctx, c.router, e.openRouterPurposeBindings, sources, e.logger)
		if w := e.openRouterPurposes.triage; w != nil && w.advice != nil {
			r.dispatch[0] = w.enqueue
		}
		if w := e.openRouterPurposes.deep; w != nil && w.advice != nil {
			r.dispatch[1] = w.enqueue
		}
	}
	for i, p := range [...]DirectAdvisoryPurpose{DirectAdvisoryTriage, DirectAdvisoryDeep} {
		if cfg := c.local[i]; cfg != nil {
			w := newScopedLocalAdvisory(*cfg, p)
			e.localPurposes[i] = w
			r.dispatch[i] = w.enqueue
			go w.run(e.ctx, e.logger.With().Str("purpose", string(p)).
				Str("local_runtime", w.advice.profile.key).Bool("experimental", w.advice.profile.experimental).Logger())
		}
	}
	e.purposeAdvisory = r
}
