package aiengine

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"mime"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	openRouterUserModelsURL   = "https://" + openRouterSmokeOrigin + "/api/v1/models/user"
	openRouterZDREndpointsURL = "https://" + openRouterSmokeOrigin + "/api/v1/endpoints/zdr"
	openRouterCatalogLimit    = 8 * 1024 * 1024
	openRouterCatalogLifetime = 2 * time.Minute
	openRouterCatalogTimeout  = 7 * time.Second
)

var (
	errOpenRouterCatalogUnavailable = errors.New("OpenRouter catalog unavailable")
	errOpenRouterCatalogDenied      = errors.New("OpenRouter catalog authorization was rejected")
	errOpenRouterCatalogInvalid     = errors.New("OpenRouter catalog reply or selection was invalid")
	errOpenRouterCatalogRateLimited = errors.New("OpenRouter catalog is temporarily rate limited")
)

// OpenRouterCatalogErrorReason gives CLI callers fixed, nonsecret failure codes
// without passing through upstream response bodies or transport error strings.
func OpenRouterCatalogErrorReason(err error) string {
	switch err {
	case nil:
		return ""
	case errOpenRouterCatalogDenied:
		return "authorization_denied"
	case errOpenRouterCatalogRateLimited:
		return "rate_limited"
	case errOpenRouterCatalogInvalid:
		return "invalid_or_expired"
	default:
		return "unavailable"
	}
}

// OpenRouterCatalog can ask for metadata only. No method sends an inference
// prompt, manages credentials, saves config, or exercises response authority.
type OpenRouterCatalog struct {
	source OpenRouterCredentialSource
	client *http.Client
	now    func() time.Time
}

// NewSystemdOpenRouterCatalog admits only the separate standard Linux settings
// service, never the engine service or an ordinary shell. It does not read the
// credential contents, contact the provider or establish runtime readiness.
func NewSystemdOpenRouterCatalog() *OpenRouterCatalog {
	return NewOpenRouterCatalogWithCredentialSource(systemdOpenRouterCatalogCredentialSource())
}

// NewSystemdOpenRouterPurposeCatalog only admits the separate settings
// service and the exact purpose's managed credential.
func NewSystemdOpenRouterPurposeCatalog(purpose DirectAdvisoryPurpose) *OpenRouterCatalog {
	return NewOpenRouterCatalogWithCredentialSource(systemdOpenRouterPurposeCredentialSource(purpose, true))
}

// NewOpenRouterCatalogWithCredentialSource accepts the same purpose-limited
// host capability as the advisory engine, not a raw user-interface key.
func NewOpenRouterCatalogWithCredentialSource(source OpenRouterCredentialSource) *OpenRouterCatalog {
	return newOpenRouterCatalog(source, nil, time.Now)
}

func newOpenRouterCatalog(source OpenRouterCredentialSource, client *http.Client, now func() time.Time) *OpenRouterCatalog {
	if source == nil {
		return nil
	}
	if client == nil || client.Transport == nil {
		client = newOpenRouterSmoke().client
	}
	return &OpenRouterCatalog{source: source, now: now, client: &http.Client{
		Transport: client.Transport, Timeout: openRouterCatalogTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// OpenRouterCatalogModels is an opaque short-lived snapshot for the specific
// bound catalog. The caller receives only copies of validated model IDs.
type OpenRouterCatalogModels struct {
	owner *OpenRouterCatalog
	at    time.Time
	ids   []string
}

func (m OpenRouterCatalogModels) ModelIDs() []string {
	return append([]string(nil), m.ids...)
}

// OpenRouterCatalogRoute binds one exact model, ZDR endpoint tag, display
// provider, and the prices advertised together in the same response row.
type OpenRouterCatalogRoute struct {
	owner       *OpenRouterCatalog
	at, routeAt time.Time
	cfg         OpenRouterAdvisoryConfig
}

func (r OpenRouterCatalogRoute) Model() string        { return r.cfg.Model }
func (r OpenRouterCatalogRoute) ProviderSlug() string { return r.cfg.ProviderSlug }
func (r OpenRouterCatalogRoute) ProviderName() string { return r.cfg.ProviderName }

// Models queries the authorized account view, never falls back to a public
// list after denial, and never exposes provider descriptions or key metadata.
func (c *OpenRouterCatalog) Models(ctx context.Context) (OpenRouterCatalogModels, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return OpenRouterCatalogModels{}, errOpenRouterCatalogUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, openRouterCatalogTimeout)
	defer cancel()
	key, err := c.source(ctx)
	defer clear(key)
	if err != nil || !openRouterKeyShape.Match(key) {
		return OpenRouterCatalogModels{}, errOpenRouterCatalogDenied
	}
	keyData, err := c.get(ctx, openRouterAdvisoryKeyURL, key)
	if err != nil {
		return OpenRouterCatalogModels{}, err
	}
	verified, _ := openRouterAdvisoryKeyBudget(keyData, openRouterPriceMaxMicros, 1, c.now())
	clear(keyData)
	if !verified {
		return OpenRouterCatalogModels{}, errOpenRouterCatalogDenied
	}
	ids, err := c.accountModelIDs(ctx, key)
	if err != nil {
		return OpenRouterCatalogModels{}, err
	}
	return OpenRouterCatalogModels{owner: c, at: c.now(), ids: ids}, nil
}

// Routes queries public metadata with no Authorization header. A route is
// labelled catalog-listed, never runtime-verified by this operation.
func (c *OpenRouterCatalog) Routes(ctx context.Context, models OpenRouterCatalogModels, model string) ([]OpenRouterCatalogRoute, error) {
	if c == nil || ctx == nil || ctx.Err() != nil {
		return nil, errOpenRouterCatalogUnavailable
	}
	if models.owner != c || !c.fresh(models.at) {
		return nil, errOpenRouterCatalogInvalid
	}
	i := sort.SearchStrings(models.ids, model)
	if i == len(models.ids) || models.ids[i] != model {
		return nil, errOpenRouterCatalogInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, openRouterCatalogTimeout)
	defer cancel()
	cfgs, observed, err := c.currentRoutes(ctx, model)
	if err != nil {
		return nil, err
	}
	if !c.fresh(models.at) {
		return nil, errOpenRouterCatalogInvalid
	}
	rows := make([]OpenRouterCatalogRoute, 0, len(cfgs))
	for _, cfg := range cfgs {
		rows = append(rows, OpenRouterCatalogRoute{owner: c, at: models.at, routeAt: observed, cfg: cfg})
	}
	return rows, nil
}

// Select returns exact reviewed settings but does not save or enable them.
func (c *OpenRouterCatalog) Select(route OpenRouterCatalogRoute, keyLimitMicros int64) (OpenRouterAdvisoryConfig, error) {
	if c == nil || route.owner != c || !c.fresh(route.at) || !c.routeFresh(route.routeAt) ||
		keyLimitMicros <= 0 || keyLimitMicros > openRouterPriceMaxMicros || route.cfg.reserveMicros() > keyLimitMicros {
		return OpenRouterAdvisoryConfig{}, errOpenRouterCatalogInvalid
	}
	cfg := route.cfg
	cfg.KeyLimitMicros = keyLimitMicros
	return cfg, nil
}

// CheckRoute uses the same minimum reservation as the advisory runtime.
// The same scoped credential must admit the selected model, and the exact
// advertised route and prices must still match the draft. No inference runs.
func (c *OpenRouterCatalog) CheckRoute(ctx context.Context, route OpenRouterCatalogRoute, keyLimitMicros int64) (OpenRouterAdvisoryStatus, error) {
	missing := OpenRouterAdvisoryStatus{State: "unavailable", Reason: "credential_not_verified"}
	if ctx == nil || ctx.Err() != nil {
		return missing, errOpenRouterCatalogUnavailable
	}
	cfg, err := c.Select(route, keyLimitMicros)
	if err != nil {
		return missing, err
	}
	ctx, cancel := context.WithTimeout(ctx, openRouterCatalogTimeout)
	defer cancel()
	key, err := c.source(ctx)
	defer clear(key)
	if err != nil || !openRouterKeyShape.Match(key) {
		return missing, errOpenRouterCatalogDenied
	}
	data, err := c.get(ctx, openRouterAdvisoryKeyURL, key)
	if err != nil {
		return missing, err
	}
	defer clear(data)
	verified, remaining := openRouterAdvisoryKeyBudget(data, keyLimitMicros, cfg.reserveMicros(), c.now())
	if !verified {
		return missing, errOpenRouterCatalogDenied
	}
	if !remaining {
		return OpenRouterAdvisoryStatus{State: "unavailable", Reason: "budget_exhausted", CredentialVerified: true}, nil
	}
	unavailable := func(reason string) OpenRouterAdvisoryStatus {
		return OpenRouterAdvisoryStatus{State: "unavailable", Reason: reason, CredentialVerified: true}
	}
	ids, err := c.accountModelIDs(ctx, key)
	if err != nil {
		return unavailable("model_catalog_unavailable"), err
	}
	if i := sort.SearchStrings(ids, cfg.Model); i == len(ids) || ids[i] != cfg.Model {
		return unavailable("model_no_longer_eligible"), nil
	}
	fresh, _, err := c.currentRoutes(ctx, cfg.Model)
	if err != nil {
		return unavailable("route_catalog_unavailable"), err
	}
	if !c.fresh(route.at) || !c.routeFresh(route.routeAt) {
		return unavailable("route_changed_or_expired"), nil
	}
	for _, r := range fresh {
		if r == route.cfg {
			return OpenRouterAdvisoryStatus{State: "configured_unverified", Reason: "inference_not_tested", CredentialVerified: true}, nil
		}
	}
	return unavailable("route_changed_or_expired"), nil
}

func (c *OpenRouterCatalog) accountModelIDs(ctx context.Context, key []byte) ([]string, error) {
	body, err := c.get(ctx, openRouterUserModelsURL, key)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	return openRouterUserCatalogIDs(body)
}

func (c *OpenRouterCatalog) currentRoutes(ctx context.Context, model string) ([]OpenRouterAdvisoryConfig, time.Time, error) {
	started := c.now()
	body, cachedAge, err := c.getMetadata(ctx, openRouterZDREndpointsURL, nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer clear(body)
	rows, err := openRouterPublicZDRRoutes(body, model)
	observed := started.Add(-cachedAge)
	if err != nil {
		return nil, time.Time{}, err
	}
	if !c.routeFresh(observed) || ctx.Err() != nil {
		return nil, time.Time{}, errOpenRouterCatalogInvalid
	}
	return rows, observed, nil
}

func (c *OpenRouterCatalog) routeFresh(at time.Time) bool {
	age := c.now().Sub(at)
	return !at.IsZero() && age >= 0 && age < openRouterAdvisoryRouteTTL
}

func (c *OpenRouterCatalog) fresh(at time.Time) bool {
	age := c.now().Sub(at)
	return !at.IsZero() && age >= 0 && age <= openRouterCatalogLifetime
}

func (c *OpenRouterCatalog) get(ctx context.Context, endpoint string, key []byte) ([]byte, error) {
	data, _, err := c.getMetadata(ctx, endpoint, key)
	return data, err
}

func (c *OpenRouterCatalog) getMetadata(ctx context.Context, endpoint string, key []byte) ([]byte, time.Duration, error) {
	switch {
	case (endpoint == openRouterUserModelsURL || endpoint == openRouterAdvisoryKeyURL) && openRouterKeyShape.Match(key),
		endpoint == openRouterZDREndpointsURL && len(key) == 0:
	default:
		return nil, 0, errOpenRouterCatalogDenied
	}
	if ctx.Err() != nil {
		return nil, 0, errOpenRouterCatalogUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, errOpenRouterCatalogUnavailable
	}
	req.Close = true
	req.Header.Set("Accept", "application/json")
	if endpoint == openRouterZDREndpointsURL {
		req.Header.Set("Cache-Control", "no-cache")
	}
	if len(key) != 0 {
		req.Header.Set("Authorization", "Bearer "+string(key))
		defer req.Header.Del("Authorization")
	}
	res, err := c.client.Do(req)
	if err != nil || res == nil || res.Body == nil {
		if res != nil && res.Body != nil {
			res.Body.Close()
		}
		return nil, 0, errOpenRouterCatalogUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return nil, 0, errOpenRouterCatalogDenied
	}
	if res.StatusCode == http.StatusTooManyRequests {
		return nil, 0, errOpenRouterCatalogRateLimited
	}
	if res.StatusCode != http.StatusOK {
		return nil, 0, errOpenRouterCatalogUnavailable
	}
	var responseAge time.Duration
	if endpoint == openRouterZDREndpointsURL {
		if head := res.Header.Values("Age"); len(head) != 0 {
			age, ageErr := strconv.ParseUint(head[0], 10, 32)
			if len(head) != 1 || ageErr != nil || age >= uint64(openRouterAdvisoryRouteTTL/time.Second) {
				return nil, 0, errOpenRouterCatalogInvalid
			}
			responseAge = time.Duration(age) * time.Second
		}
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || res.Header.Get("Content-Encoding") != "" {
		return nil, 0, errOpenRouterCatalogInvalid
	}
	limit := int64(openRouterCatalogLimit)
	if endpoint == openRouterAdvisoryKeyURL {
		limit = openRouterSmokeReplyLimit
	}
	data, err := core.ReadBoundedResponse(res.Body, limit)
	if err != nil || ctx.Err() != nil {
		clear(data)
		return nil, 0, errOpenRouterCatalogInvalid
	}
	return data, responseAge, nil
}

func openRouterUserCatalogIDs(body []byte) ([]string, error) {
	root := exactLocalObject(body, "data", "error")
	var rows []json.RawMessage
	if root == nil || !localFieldEmpty(root["error"], "") || json.Unmarshal(root["data"], &rows) != nil || rows == nil || len(rows) > 4096 {
		return nil, errOpenRouterCatalogInvalid
	}
	seen := make(map[string]bool)
	var ids []string
	for _, row := range rows {
		entry := exactLocalObject(row, "id")
		id := localJSONString(entry["id"])
		if id == "" || entry == nil {
			return nil, errOpenRouterCatalogInvalid
		}
		if !openRouterModelID.MatchString(id) || strings.HasPrefix(id, "openrouter/") || openRouterCredentialLike(id) {
			continue
		}
		if seen[id] {
			return nil, errOpenRouterCatalogInvalid
		}
		seen[id] = true
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func openRouterPublicZDRRoutes(body []byte, model string) ([]OpenRouterAdvisoryConfig, error) {
	root := exactLocalObject(body, "data", "error")
	var rows []json.RawMessage
	if root == nil || !localFieldEmpty(root["error"], "") || json.Unmarshal(root["data"], &rows) != nil || rows == nil || len(rows) > 16_384 {
		return nil, errOpenRouterCatalogInvalid
	}
	var result []OpenRouterAdvisoryConfig
	seen := make(map[string]bool)
	for _, row := range rows {
		entry := exactLocalObject(row, "model_id", "tag", "provider_name", "safety_retention", "status", "supported_parameters", "pricing")
		if entry == nil || localJSONString(entry["model_id"]) == "" {
			return nil, errOpenRouterCatalogInvalid
		}
		if localJSONString(entry["model_id"]) != model {
			continue
		}
		slug, name := localJSONString(entry["tag"]), localJSONString(entry["provider_name"])
		if !ValidOpenRouterAdvisorySelection(model, slug) ||
			!openRouterProviderTag.MatchString(name) || strings.TrimSpace(name) != name || openRouterCredentialLike(name) {
			continue
		}
		if seen[slug] {
			return nil, errOpenRouterCatalogInvalid
		}
		seen[slug] = true
		if string(entry["safety_retention"]) != "false" || string(entry["status"]) != "0" ||
			!openRouterSupportsAdvisory(entry["supported_parameters"]) {
			continue
		}
		price := exactLocalObject(entry["pricing"], "prompt", "completion", "request")
		prompt, promptOK := openRouterCatalogPrice(price["prompt"], 1_000_000_000_000)
		completion, completionOK := openRouterCatalogPrice(price["completion"], 1_000_000_000_000)
		request, requestOK := int64(0), true
		if price["request"] != nil {
			request, requestOK = openRouterCatalogPrice(price["request"], 1_000_000)
		}
		if !promptOK || !completionOK || !requestOK {
			continue
		}
		result = append(result, OpenRouterAdvisoryConfig{
			Model: model, ProviderSlug: slug, ProviderName: name,
			PromptMicrosPerMillion: prompt, CompletionMicrosPerMillion: completion, RequestMicros: request,
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ProviderSlug < result[j].ProviderSlug })
	return result, nil
}

func openRouterSupportsAdvisory(raw json.RawMessage) bool {
	var parameters []string
	if json.Unmarshal(raw, &parameters) != nil || len(parameters) > 64 {
		return false
	}
	flags := map[string]bool{}
	for _, value := range parameters {
		flags[value] = true
	}
	return flags["max_tokens"] && flags["response_format"] && flags["structured_outputs"] && flags["reasoning"]
}

func openRouterCatalogPrice(raw json.RawMessage, scale int64) (int64, bool) {
	value := localJSONString(raw)
	if len(value) > 48 || !openRouterCostNumber.MatchString(value) {
		return 0, false
	}
	number, ok := new(big.Rat).SetString(value)
	if !ok {
		return 0, false
	}
	number.Mul(number, big.NewRat(scale, 1))
	whole, rem := new(big.Int), new(big.Int)
	whole.QuoRem(number.Num(), number.Denom(), rem)
	if rem.Sign() != 0 {
		whole.Add(whole, big.NewInt(1))
	}
	if !whole.IsInt64() || whole.Int64() < 0 || whole.Int64() > openRouterPriceMaxMicros {
		return 0, false
	}
	return whole.Int64(), true
}
