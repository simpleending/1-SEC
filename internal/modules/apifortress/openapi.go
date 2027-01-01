package apifortress

// Opt-in request validation against a local OpenAPI 3 document. It reads one
// file, never fetches remote references and never copies request values into
// its findings. A keyword it cannot enforce is reported as unchecked, not passed.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	maxSpecBytes      = 4 << 20
	maxCheckedBody    = 1 << 20
	maxSchemaDepth    = 64
	maxSchemaSteps    = 100_000
	maxSchemaFindings = 5
)

var unsupportedKeywords = []string{
	"$dynamicRef",
}

// These keywords have JSON Schema 2020-12 semantics in OpenAPI 3.1.
// A 3.0 document that uses them must still be reported as partial.
var unsupported30 = append([]string{
	"unevaluatedItems", "unevaluatedProperties",
	"patternProperties", "propertyNames", "contains", "minContains", "maxContains",
	"dependentRequired", "prefixItems", "if", "then", "else", "dependentSchemas", "multipleOf",
}, unsupportedKeywords...)

// A resource can override the OpenAPI document's default dialect. Keep
// unsupported dialects partial rather than guessing the meaning of new rules.
func otherDialect(node map[string]any, key string, inherited bool) bool {
	raw, present := node[key]
	if !present {
		return inherited
	}
	uri, _ := raw.(string)
	switch strings.TrimSuffix(uri, "#") {
	case "https://spec.openapis.org/oas/3.1/dialect/base", "https://json-schema.org/draft/2020-12/schema":
		return false
	}
	return true
}

func (s *apiSchema) uncheckedKeywords(other bool) []string {
	if s.is31 && !other {
		return unsupportedKeywords
	}
	return unsupported30
}

var httpMethods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

type apiSchema struct {
	doc          map[string]any
	is31         bool
	otherDefault bool
	routes       []apiRoute
	patterns     map[string]*regexp.Regexp
	multiples    map[any]*big.Rat
	unsupported  []string
}

type apiRoute struct {
	template string
	segments []routeSegment
	literals int
	ops      map[string]*apiOperation
}

type routeSegment struct {
	literal string
	pattern *regexp.Regexp // nil for a literal segment
	names   []string
}

type apiOperation struct {
	params       []apiParam
	headerNames  map[string]bool
	bodyRequired bool
	content      map[string]any // media type -> schema (may be nil)
	signIn       signInRule
	answers      map[string]any // status -> schema of the JSON answer
}

type apiParam struct {
	name, in, style   string
	required, explode bool
	schema            any
}

// apiRequest is what a supplied event tells us. nil means "not supplied",
// which is never treated as empty.
type apiRequest struct {
	method, target   string
	query            *string
	headers          any
	partialHeaders   bool
	conflictingMedia bool
	contentType      string
	body             *string
}

type schemaResult struct {
	route      string // matched template, empty when undeclared
	violations []string
	unchecked  []string
}

func loadAPISchema(path string) (*apiSchema, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open API schema: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSpecBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read API schema: %w", err)
	}
	if len(data) > maxSpecBytes {
		return nil, fmt.Errorf("API schema is larger than %d bytes", maxSpecBytes)
	}
	return parseAPISchema(data)
}

func parseAPISchema(data []byte) (*apiSchema, error) {
	var raw any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse API schema: %w", err)
	}
	doc, ok := stringKeys(raw, 0).(map[string]any)
	if !ok {
		return nil, errors.New("API schema is not an object")
	}
	version, _ := doc["openapi"].(string)
	if !strings.HasPrefix(version, "3.") {
		return nil, errors.New("only OpenAPI 3.x documents are supported")
	}
	s := &apiSchema{doc: doc, is31: !strings.HasPrefix(version, "3.0"), patterns: map[string]*regexp.Regexp{}}

	s.otherDefault = s.is31 && otherDialect(doc, "jsonSchemaDialect", false)
	paths, _ := doc["paths"].(map[string]any)
	if len(paths) == 0 {
		return nil, errors.New("API schema declares no paths")
	}
	bases := serverBasePaths(doc["servers"])
	unsupported := map[string]bool{}
	seen := map[string]bool{}

	names := make([]string, 0, len(paths))
	for name := range paths {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		item, err := s.resolveObject(paths[name])
		if err != nil {
			return nil, fmt.Errorf("path %s: %w", name, err)
		}
		shared, err := s.parseParams(item["parameters"], unsupported, seen)
		if err != nil {
			return nil, fmt.Errorf("path %s: %w", name, err)
		}
		ops := map[string]*apiOperation{}
		for _, method := range httpMethods {
			node, declared := item[method].(map[string]any)
			if !declared {
				continue
			}
			op, err := s.parseOperation(node, shared, unsupported, seen)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", strings.ToUpper(method), name, err)
			}
			ops[strings.ToUpper(method)] = op
		}
		for _, base := range bases {
			route, err := compileRoute(base+name, ops)
			if err != nil {
				return nil, fmt.Errorf("path %s: %w", name, err)
			}
			s.routes = append(s.routes, route)
		}
	}
	// Literal segments win over templated ones, as OpenAPI requires.
	sort.SliceStable(s.routes, func(i, j int) bool { return s.routes[i].literals > s.routes[j].literals })

	for keyword := range unsupported {
		s.unsupported = append(s.unsupported, keyword)
	}
	sort.Strings(s.unsupported)
	return s, nil
}

// stringKeys normalizes YAML maps, whose keys may be numbers (status codes).
func stringKeys(v any, depth int) any {
	if depth > 200 {
		return nil
	}
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			t[k] = stringKeys(child, depth+1)
		}
		return t
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, child := range t {
			out[fmt.Sprint(k)] = stringKeys(child, depth+1)
		}
		return out
	case []any:
		for i, child := range t {
			t[i] = stringKeys(child, depth+1)
		}
		return t
	default:
		return v
	}
}

func serverBasePaths(servers any) []string {
	list, _ := servers.([]any)
	set := map[string]bool{}
	for _, entry := range list {
		server, _ := entry.(map[string]any)
		raw, _ := server["url"].(string)
		if i := strings.Index(raw, "://"); i >= 0 {
			rest := raw[i+3:]
			if slash := strings.Index(rest, "/"); slash >= 0 {
				raw = rest[slash:]
			} else {
				raw = ""
			}
		}
		set[strings.TrimSuffix(raw, "/")] = true
	}
	if len(set) == 0 {
		return []string{""}
	}
	bases := make([]string, 0, len(set))
	for base := range set {
		bases = append(bases, base)
	}
	sort.Strings(bases)
	return bases
}

var templateName = regexp.MustCompile(`\{([^{}/]+)\}`)

func splitPath(path string) []string {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

func compileRoute(template string, ops map[string]*apiOperation) (apiRoute, error) {
	route := apiRoute{template: "/" + strings.Trim(template, "/"), ops: ops}
	for _, part := range splitPath(template) {
		found := templateName.FindAllStringSubmatchIndex(part, -1)
		if len(found) == 0 {
			route.segments = append(route.segments, routeSegment{literal: part})
			route.literals++
			continue
		}
		var expr strings.Builder
		var names []string
		last := 0
		expr.WriteString("^")
		for _, m := range found {
			expr.WriteString(regexp.QuoteMeta(part[last:m[0]]))
			expr.WriteString("(.+?)")
			names = append(names, part[m[2]:m[3]])
			last = m[1]
		}
		expr.WriteString(regexp.QuoteMeta(part[last:]))
		expr.WriteString("$")
		pattern, err := regexp.Compile(expr.String())
		if err != nil {
			return apiRoute{}, fmt.Errorf("bad path template: %w", err)
		}
		route.segments = append(route.segments, routeSegment{pattern: pattern, names: names})
	}
	return route, nil
}

func (r apiRoute) match(parts []string) (map[string]string, bool) {
	if len(parts) != len(r.segments) {
		return nil, false
	}
	values := map[string]string{}
	for i, segment := range r.segments {
		decoded, err := url.PathUnescape(parts[i])
		if err != nil {
			return nil, false
		}
		if segment.pattern == nil {
			if decoded != segment.literal {
				return nil, false
			}
			continue
		}
		m := segment.pattern.FindStringSubmatch(decoded)
		if m == nil {
			return nil, false
		}
		for n, name := range segment.names {
			values[name] = m[n+1]
		}
	}
	return values, true
}

func (s *apiSchema) resolve(ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("only local $ref values are supported, got %q", ref)
	}
	var node any = s.doc
	for _, token := range strings.Split(ref[2:], "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		object, ok := node.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("unresolved $ref %q", ref)
		}
		if node, ok = object[token]; !ok {
			return nil, fmt.Errorf("unresolved $ref %q", ref)
		}
	}
	return node, nil
}

// resolveObject follows $ref chains for parameters, request bodies and paths.
func (s *apiSchema) resolveObject(v any) (map[string]any, error) {
	for i := 0; i < maxSchemaDepth; i++ {
		object, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("expected an object")
		}
		ref, isRef := object["$ref"].(string)
		if !isRef {
			return object, nil
		}
		next, err := s.resolve(ref)
		if err != nil {
			return nil, err
		}
		v = next
	}
	return nil, errors.New("$ref chain is too deep")
}

// Dependency lists are sets of property names. Validate them once at load time.
func checkDependencies(raw any) error {
	deps, ok := raw.(map[string]any)
	if !ok {
		return errors.New("dependentRequired must be an object")
	}
	for _, names := range deps {
		list, ok := names.([]any)
		if !ok {
			return errors.New("dependentRequired entries must be arrays")
		}
		seen := make(map[string]bool, len(list))
		for _, entry := range list {
			key, ok := entry.(string)
			if !ok || seen[key] {
				return errors.New("dependentRequired entries must contain unique strings")
			}
			seen[key] = true
		}
	}
	return nil
}

func isSubschema(v any) bool {
	switch v.(type) {
	case bool, map[string]any:
		return true
	}
	return false
}

// checkSchema verifies references and patterns once, at load time.
func (s *apiSchema) checkSchema(schema any, unsupported, seen map[string]bool, depth int, other bool) error {
	object, ok := schema.(map[string]any)
	if !ok || depth > maxSchemaDepth {
		return nil
	}
	other = s.is31 && otherDialect(object, "$schema", other)
	if other {
		unsupported["schema dialect"] = true
	}
	ref, isRef := object["$ref"].(string)
	memo := ref
	if other {
		memo = "other:" + ref
	}
	if isRef && !seen[memo] {
		seen[memo] = true
		target, err := s.resolve(ref)
		if err != nil {
			return err
		}
		if err := s.checkSchema(target, unsupported, seen, depth+1, other); err != nil {
			return err
		}
	}
	for _, keyword := range s.uncheckedKeywords(other) {
		if _, used := object[keyword]; used {
			unsupported[keyword] = true
		}
	}
	if pattern, has := object["pattern"].(string); has {
		s.compilePattern(pattern, unsupported)
	}
	var children []any
	if s.is31 && !other {
		collections, err := s.collectionSchemas(object, unsupported)
		if err != nil {
			return err
		}
		children = append(children, collections...)
		if raw, present := object["multipleOf"]; present {
			switch raw.(type) {
			case int, int64, uint64, float64, json.Number:
			default:
				return errors.New("multipleOf must be a positive number")
			}
			step, ok := schemaDecimal(fmt.Sprint(raw))
			if !ok || step.Sign() <= 0 {
				return errors.New("multipleOf must be a positive number within the validation limits")
			}
			if s.multiples == nil {
				s.multiples = make(map[any]*big.Rat)
			}
			s.multiples[raw] = step
		}
		if deps, ok := object["dependentRequired"]; ok {
			if err := checkDependencies(deps); err != nil {
				return err
			}
		}
		if raw, ok := object["prefixItems"]; ok {
			prefix, ok := raw.([]any)
			if !ok || len(prefix) == 0 {
				return errors.New("prefixItems must be a nonempty array of schemas")
			}
			for _, entry := range prefix {
				if !isSubschema(entry) {
					return errors.New("prefixItems entries must be schemas")
				}
				children = append(children, entry)
			}
		}
		for _, key := range []string{"if", "then", "else"} {
			if child, present := object[key]; present {
				if !isSubschema(child) {
					return fmt.Errorf("%s must be a schema", key)
				}
				children = append(children, child)
			}
		}
		if raw, present := object["dependentSchemas"]; present {
			deps, ok := raw.(map[string]any)
			if !ok {
				return errors.New("dependentSchemas must be an object")
			}
			for _, child := range deps {
				if !isSubschema(child) {
					return errors.New("dependentSchemas entries must be schemas")
				}
				children = append(children, child)
			}
		}
	}
	for _, key := range []string{"items", "additionalProperties", "not"} {
		children = append(children, object[key])
	}
	for _, key := range []string{"allOf", "anyOf", "oneOf"} {
		list, _ := object[key].([]any)
		children = append(children, list...)
	}
	properties, _ := object["properties"].(map[string]any)
	for _, child := range properties {
		children = append(children, child)
	}
	for _, child := range children {
		if err := s.checkSchema(child, unsupported, seen, depth+1, other); err != nil {
			return err
		}
	}
	return nil
}

func (s *apiSchema) parseParams(v any, unsupported, seen map[string]bool) ([]apiParam, error) {
	list, _ := v.([]any)
	params := make([]apiParam, 0, len(list))
	for _, entry := range list {
		object, err := s.resolveObject(entry)
		if err != nil {
			return nil, fmt.Errorf("parameter: %w", err)
		}
		p := apiParam{schema: object["schema"]}
		p.name, _ = object["name"].(string)
		p.in, _ = object["in"].(string)
		p.required, _ = object["required"].(bool)
		p.style, _ = object["style"].(string)
		if p.name == "" || p.in == "" {
			return nil, errors.New("parameter without name or location")
		}
		if explode, set := object["explode"].(bool); set {
			p.explode = explode
		} else {
			p.explode = p.in == "query" && (p.style == "" || p.style == "form")
		}
		if err := s.checkSchema(p.schema, unsupported, seen, 0, s.otherDefault); err != nil {
			return nil, fmt.Errorf("parameter %s: %w", p.name, err)
		}
		params = append(params, p)
	}
	return params, nil
}

func (s *apiSchema) parseOperation(node map[string]any, shared []apiParam, unsupported, seen map[string]bool) (*apiOperation, error) {
	own, err := s.parseParams(node["parameters"], unsupported, seen)
	if err != nil {
		return nil, err
	}
	op := &apiOperation{params: own, signIn: s.parseSignIn(node, unsupported), answers: s.answers(node, unsupported)}
	for _, inherited := range shared {
		overridden := false
		for _, p := range own {
			sameName := p.name == inherited.name || p.in == "header" && strings.EqualFold(p.name, inherited.name)
			if p.in == inherited.in && sameName {
				overridden = true
				break
			}
		}
		if !overridden {
			op.params = append(op.params, inherited)
		}
	}
	for _, p := range op.params {
		if p.in != "header" {
			continue
		}
		name := strings.ToLower(p.name)
		switch name {
		case "accept", "content-type", "authorization":
			continue // OpenAPI reserves these names.
		}
		if op.headerNames == nil {
			op.headerNames = map[string]bool{}
		}
		op.headerNames[name] = true
	}
	if node["requestBody"] == nil {
		return op, nil
	}
	body, err := s.resolveObject(node["requestBody"])
	if err != nil {
		return nil, fmt.Errorf("requestBody: %w", err)
	}
	op.bodyRequired, _ = body["required"].(bool)
	content, _ := body["content"].(map[string]any)
	op.content = map[string]any{}
	for mediaType, entry := range content {
		object, _ := entry.(map[string]any)
		if err := s.checkSchema(object["schema"], unsupported, seen, 0, s.otherDefault); err != nil {
			return nil, fmt.Errorf("requestBody %s: %w", mediaType, err)
		}
		op.content[strings.ToLower(mediaType)] = object["schema"]
	}
	return op, nil
}

// find gives the route of a path and the operation of a method, or nil.
func (s *apiSchema) find(method, path string) (route *apiRoute, op *apiOperation, values map[string]string) {
	path, _, _ = strings.Cut(path, "?")
	path, _, _ = strings.Cut(path, "#")
	parts := splitPath(path)
	for i := range s.routes {
		if found, ok := s.routes[i].match(parts); ok {
			route, values = &s.routes[i], found
			break
		}
	}
	if route == nil {
		return nil, nil, nil
	}
	op = route.ops[method]
	if op == nil && method == "HEAD" {
		op = route.ops["GET"]
	}
	return route, op, values
}

// check validates one supplied request.
func (s *apiSchema) check(req apiRequest) schemaResult {
	var result schemaResult
	_, rawQuery, hasQuery := strings.Cut(req.target, "?")
	rawQuery, _, _ = strings.Cut(rawQuery, "#")
	if !hasQuery && req.query != nil {
		rawQuery = strings.TrimPrefix(*req.query, "?")
	}
	method := strings.ToUpper(req.method)
	route, op, pathValues := s.find(method, req.target)
	if route == nil {
		result.violations = []string{"route is not declared"}
		return result
	}
	result.route = route.template
	if op == nil {
		if method != "OPTIONS" { // CORS preflight
			result.violations = []string{"method is not declared for this route"}
		}
		return result
	}

	check := &schemaCheck{schema: s, other: s.otherDefault}
	headers := req.headerParameters(op)
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		check.fail("query", "is not valid URL encoding")
	}
	for _, p := range op.params {
		var values []string
		switch p.in {
		case "path":
			if v, ok := pathValues[p.name]; ok {
				values = []string{v}
			}
		case "query":
			if p.style == "deepObject" {
				check.skip("query " + p.name + ": deepObject style")
				continue
			}
			values = query[p.name]
		case "header":
			name := strings.ToLower(p.name)
			if !op.headerNames[name] {
				continue
			}
			values = headers[name]
			if req.partialHeaders {
				check.skip("header parameters: incomplete input")
				if len(values) == 0 {
					continue
				}
			} else if headers == nil {
				check.skip("header parameters: headers not supplied")
				continue
			}
		default:
			check.skip(p.in + " parameters are not validated")
			continue
		}
		at := p.in + " " + p.name
		if len(values) == 0 {
			if p.required {
				check.fail(at, "is required")
			}
			continue
		}
		check.parameter(p, values, at, p.in == "header" && req.partialHeaders)
	}
	check.body(op, req)
	result.violations, result.unchecked = check.violations, check.unchecked
	return result
}

type schemaCheck struct {
	omissions  int  // also count duplicate and capped partial results
	other      bool // outside the supported 2020-12 dialect
	schema     *apiSchema
	violations []string
	unchecked  []string
	steps      int
}

func (c *schemaCheck) fail(at, rule string) {
	if len(c.violations) < maxSchemaFindings {
		c.violations = append(c.violations, at+": "+rule)
	}
}

func (c *schemaCheck) skip(why string) {
	c.omissions++
	for _, seen := range c.unchecked {
		if seen == why {
			return
		}
	}
	if len(c.unchecked) < maxSchemaFindings {
		c.unchecked = append(c.unchecked, why)
	}
}

// Each supplied simple header line contributes one item plus one per comma.
func simpleHeaderCount(lines []string) int {
	total := len(lines)
	for _, line := range lines {
		total += strings.Count(line, ",")
	}
	return total
}

func (c *schemaCheck) parameter(p apiParam, values []string, at string, partial bool) {
	if p.schema == nil {
		return
	}
	resolved, err := c.schema.resolveObject(p.schema)
	if err != nil {
		c.skip(at + ": schema cannot be read")
		return
	}
	types := schemaTypes(resolved)
	var value any
	switch {
	case types["array"]:
		if p.in == "header" && p.style != "" && p.style != "simple" {
			c.skip(at + ": unsupported header style")
			return
		}
		itemSchema, _ := c.schema.resolveObject(resolved["items"])
		itemTypes := schemaTypes(itemSchema)
		list := make([]any, 0, len(values))
		prefix, _ := resolved["prefixItems"].([]any)
		if !c.schema.is31 {
			prefix = nil
		} else if otherDialect(resolved, "$schema", c.other) {
			// Without the array dialect we cannot infer item positions or types.
			c.skip(at + ": unsupported array schema dialect")
			return
		}
		if partial && len(prefix) != 0 {
			// A partial header list may be missing earlier positions.
			// Its count is a lower bound, but its element types are unknown.
			c.bound(resolved, "maxItems", simpleHeaderCount(values), at, "has more than maxItems", false)
			c.skip(at + ": incomplete positional array")
			return
		}
		appendItem := func(raw string) {
			types := itemTypes
			if i := len(list); i < len(prefix) {
				item, _ := c.schema.resolveObject(prefix[i])
				types = schemaTypes(item)
			}
			list = append(list, coerce(raw, types))
		}
		if p.in == "header" {
			// Both forms of simple arrays use commas. Repeated lines
			// contribute in the order supplied by the header visitor.
			const maxHeaderItems = 4096
			for _, line := range values {
				for item := range strings.SplitSeq(line, ",") {
					if len(list) == maxHeaderItems {
						c.skip(at + ": header item limit")
						// The count is still known even if more items
						// cannot be individually checked.
						total := simpleHeaderCount(values)
						if !partial {
							c.bound(resolved, "minItems", total, at, "has fewer than minItems", true)
						}
						c.headerItems(resolved, list, total, at)
						return
					}
					appendItem(strings.Trim(item, " \t"))
				}
			}
			if partial {
				// More values may follow. Only check what is already known.
				c.headerItems(resolved, list, len(list), at)
				return
			}
		} else {
			if !p.explode {
				values = strings.Split(values[0], ",")
			}
			for _, item := range values {
				appendItem(item)
			}
		}
		value = list
	case types["object"]:
		c.skip(at + ": object parameters are not validated")
		return
	default:
		if len(values) > 1 {
			c.fail(at, "is repeated but declared as a single value")
			return
		}
		value = coerce(values[0], types)
	}
	c.validate(p.schema, value, at, 0)
}

var jsonNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// coerce turns a string parameter into the declared primitive. A value that
// cannot be read stays a string, so the type rule reports it.
func coerce(value string, types map[string]bool) any {
	if (types["integer"] || types["number"]) && jsonNumber.MatchString(value) {
		return json.Number(value)
	}
	if types["boolean"] && (value == "true" || value == "false") {
		return value == "true"
	}
	return value
}

func (c *schemaCheck) body(op *apiOperation, req apiRequest) {
	if req.body == nil {
		if op.bodyRequired {
			c.skip("body: not supplied")
		}
		return
	}
	body := *req.body
	if body == "" {
		if op.bodyRequired {
			c.fail("body", "is required")
		}
		return
	}
	if op.content == nil {
		c.fail("body", "is not declared for this operation")
		return
	}
	if req.partialHeaders {
		c.skip("body: incomplete request headers")
	}
	if req.conflictingMedia {
		c.skip("body: conflicting content types")
		return
	}
	mediaType := ""
	if req.contentType != "" {
		parsed, _, err := mime.ParseMediaType(req.contentType)
		if err != nil {
			c.fail("body", "has an unreadable content type")
			return
		}
		mediaType = parsed
	} else if len(op.content) == 1 {
		for only := range op.content {
			mediaType = only
		}
	} else {
		c.skip("body: content type not supplied")
		return
	}
	schema, declared := op.content[mediaType]
	if !declared {
		major, _, _ := strings.Cut(mediaType, "/")
		if schema, declared = op.content[major+"/*"]; !declared {
			schema, declared = op.content["*/*"]
		}
	}
	if !declared {
		c.fail("body", "content type is not declared for this operation")
		return
	}
	if schema == nil {
		return
	}
	if mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json") {
		c.skip("body: only JSON bodies are validated")
		return
	}
	if len(body) > maxCheckedBody {
		c.skip("body: larger than the validation limit")
		return
	}
	value, duplicate, err := decodeStrictJSON([]byte(body))
	if err != nil {
		c.fail("body", "is not one valid JSON document")
		return
	}
	if duplicate {
		c.fail("body", "repeats an object key")
	}
	c.validate(schema, value, "body", 0)
}

// decodeStrictJSON keeps numbers exact and reports repeated object keys, which
// different parsers resolve differently.
func decodeStrictJSON(data []byte) (value any, duplicate bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var read func(depth int) (any, error)
	read = func(depth int) (any, error) {
		if depth > maxSchemaDepth {
			return nil, errors.New("JSON is nested too deeply")
		}
		token, err := dec.Token()
		if err != nil {
			return nil, err
		}
		switch token {
		case json.Delim('{'):
			object := map[string]any{}
			for dec.More() {
				keyToken, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errors.New("bad object key")
				}
				child, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				if _, seen := object[key]; seen {
					duplicate = true
				}
				object[key] = child
			}
			_, err = dec.Token()
			return object, err
		case json.Delim('['):
			list := []any{}
			for dec.More() {
				child, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				list = append(list, child)
			}
			_, err = dec.Token()
			return list, err
		default:
			return token, nil
		}
	}
	if value, err = read(0); err != nil {
		return nil, false, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false, errors.New("data after the JSON document")
	}
	return value, duplicate, nil
}

func schemaTypes(schema map[string]any) map[string]bool {
	types := map[string]bool{}
	switch t := schema["type"].(type) {
	case string:
		types[t] = true
	case []any:
		for _, entry := range t {
			if name, ok := entry.(string); ok {
				types[name] = true
			}
		}
	}
	return types
}

func toBig(v any) (*big.Float, bool) {
	var text string
	switch t := v.(type) {
	case json.Number:
		text = t.String()
	case int, int64, uint64, float64:
		text = fmt.Sprint(t)
	default:
		return nil, false
	}
	n, _, err := big.ParseFloat(text, 10, 200, big.ToNearestEven)
	return n, err == nil
}

func matchesType(value any, types map[string]bool) bool {
	switch t := value.(type) {
	case nil:
		return types["null"]
	case bool:
		return types["boolean"]
	case string:
		return types["string"]
	case []any:
		return types["array"]
	case map[string]any:
		return types["object"]
	default:
		n, ok := toBig(t)
		if !ok {
			return false
		}
		return types["number"] || (types["integer"] && !n.IsInf() && n.IsInt())
	}
}

// sameSchemaLiteral compares the common scalar types directly. The request
// value in this branch is always comparable. Other types, including numbers
// with different YAML and JSON spellings, keep their canonical comparison.
func sameSchemaLiteral(expected, actual any) bool {
	switch actual.(type) {
	case nil, bool, string:
		return expected == actual
	default:
		return canonical(expected) == canonical(actual)
	}
}

// canonical compares schema literals (from YAML) with request values (from JSON).
func canonical(v any) string {
	if n, ok := toBig(v); ok {
		if n.Sign() == 0 {
			return "n:0" // -0 equals 0
		}
		// Binary exponent form: decimal digits of 1e600000000 would take minutes.
		return "n:" + n.Text('p', 0)
	}
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out strings.Builder
		out.WriteString("{")
		for _, k := range keys {
			fmt.Fprintf(&out, "%q=%s,", k, canonical(t[k]))
		}
		return out.String() + "}"
	case []any:
		var out strings.Builder
		out.WriteString("[")
		for _, child := range t {
			out.WriteString(canonical(child) + ",")
		}
		return out.String() + "]"
	default:
		return fmt.Sprintf("%T:%q", t, fmt.Sprint(t))
	}
}

// try evaluates a subschema without recording its findings.
func (c *schemaCheck) try(schema any, value any, at string, depth int, parent *evaluated) (failed, uncertain bool) {
	branch := &schemaCheck{schema: c.schema, steps: c.steps, other: c.other}
	branch.evaluate(schema, value, at, depth, parent)
	c.steps = branch.steps
	return len(branch.violations) > 0, len(branch.unchecked) > 0
}

func (c *schemaCheck) validate(schema any, value any, at string, depth int) {
	c.evaluate(schema, value, at, depth, nil)
}

func (c *schemaCheck) evaluate(schema any, value any, at string, depth int, parent *evaluated) {
	c.steps++
	if depth > maxSchemaDepth || c.steps > maxSchemaSteps {
		c.skip(at + ": schema is too deep to finish")
		return
	}
	if allowed, isBool := schema.(bool); isBool {
		if !allowed {
			c.fail(at, "is not allowed")
		}
		return
	}
	object, ok := schema.(map[string]any)
	if !ok {
		return
	}
	before, omitted := len(c.violations), c.omissions
	if c.schema.is31 {
		if next := otherDialect(object, "$schema", c.other); next != c.other {
			previous := c.other
			c.other = next
			defer func() { c.other = previous }()
		}
		if c.other {
			c.skip(at + ": unsupported schema dialect")
		}
	}
	seen := c.track(object, value, parent)
	for _, keyword := range c.schema.uncheckedKeywords(c.other) {
		if _, used := object[keyword]; used {
			c.skip(at + ": " + keyword + " is not enforced")
		}
	}
	if ref, isRef := object["$ref"].(string); isRef {
		target, err := c.schema.resolve(ref)
		if err != nil {
			c.skip(at + ": unresolved reference")
			return
		}
		c.evaluate(target, value, at, depth+1, seen)
		if !c.schema.is31 { // 3.0 ignores siblings of $ref
			return
		}
	}
	types := schemaTypes(object)
	// OpenAPI 3.0 nullable extends only the type on this schema. Enum and
	// composition rules still apply. OpenAPI 3.1 uses an explicit null type.
	if value == nil && !c.schema.is31 {
		nullable, _ := object["nullable"].(bool)
		if _, typed := object["type"].(string); typed && nullable {
			types["null"] = true
		}
	}
	if len(types) > 0 && !matchesType(value, types) {
		c.fail(at, "wrong type")
		return
	}
	if enum, has := object["enum"].([]any); has {
		found := false
		for _, allowed := range enum {
			if sameSchemaLiteral(allowed, value) {
				found = true
				break
			}
		}
		if !found {
			c.fail(at, "is not one of the allowed values")
		}
	}
	if constant, has := object["const"]; has && !sameSchemaLiteral(constant, value) {
		c.fail(at, "does not equal the required constant")
	}

	switch typed := value.(type) {
	case string:
		c.text(object, typed, at)
	case []any:
		c.array(object, typed, at, depth, seen)
	case map[string]any:
		c.object(object, typed, at, depth, seen)
	case json.Number:
		c.number(object, typed, at)
	}
	c.combinators(object, value, at, depth, seen)
	if seen != nil && len(c.violations) == before && c.omissions == omitted {
		c.remaining(object, value, at, depth, seen)
		if len(c.violations) == before && c.omissions == omitted {
			parent.merge(seen)
		}
	}
}

func (c *schemaCheck) bound(object map[string]any, key string, size int, at, rule string, below bool) {
	limit, ok := toBig(object[key])
	if !ok {
		return
	}
	got := new(big.Float).SetInt64(int64(size))
	if (below && got.Cmp(limit) < 0) || (!below && got.Cmp(limit) > 0) {
		c.fail(at, rule)
	}
}

func (c *schemaCheck) text(object map[string]any, value, at string) {
	length := utf8.RuneCountInString(value)
	c.bound(object, "minLength", length, at, "is shorter than minLength", true)
	c.bound(object, "maxLength", length, at, "is longer than maxLength", false)
	if pattern, has := object["pattern"].(string); has {
		if compiled := c.schema.patterns[pattern]; compiled == nil {
			c.skip(at + ": pattern cannot be enforced")
		} else if !compiled.MatchString(value) {
			c.fail(at, "does not match the pattern")
		}
	}
}

// Keep decimal division exact without expanding an unbounded power of ten.
// This covers ordinary prices, quantities and the full float64 exponent range.
func schemaDecimal(text string) (*big.Rat, bool) {
	if len(text) > 256 || !jsonNumber.MatchString(text) {
		return nil, false
	}
	if pos := strings.IndexAny(text, "eE"); pos >= 0 {
		exp, err := strconv.ParseInt(text[pos+1:], 10, 16)
		if err != nil || exp < -512 || exp > 512 {
			return nil, false
		}
	}
	return new(big.Rat).SetString(text)
}

func (c *schemaCheck) number(object map[string]any, value json.Number, at string) {
	if raw, has := object["multipleOf"]; has && c.schema.is31 && !c.other {
		step := c.schema.multiples[raw]
		amount, ok := schemaDecimal(value.String())
		if step == nil || !ok {
			c.skip(at + ": multipleOf exceeds validation limits")
		} else if !amount.Quo(amount, step).IsInt() {
			c.fail(at, "is not a multiple of the declared value")
		}
	}
	n, ok := toBig(value)
	if !ok {
		c.fail(at, "is not a usable number")
		return
	}
	for _, side := range []struct {
		inclusive, exclusive, rule string
		sign                       int // comparison result that breaks the bound
	}{
		{"minimum", "exclusiveMinimum", "is below the minimum", -1},
		{"maximum", "exclusiveMaximum", "is above the maximum", 1},
	} {
		if limit, ok := toBig(object[side.inclusive]); ok {
			cmp := n.Cmp(limit)
			strict, _ := object[side.exclusive].(bool) // 3.0 form
			if cmp == side.sign || (strict && cmp == 0) {
				c.fail(at, side.rule)
			}
		}
		if limit, ok := toBig(object[side.exclusive]); ok { // 3.1 form
			if cmp := n.Cmp(limit); cmp == side.sign || cmp == 0 {
				c.fail(at, side.rule)
			}
		}
	}
}

func (c *schemaCheck) array(object map[string]any, value []any, at string, depth int, seen *evaluated) {
	c.bound(object, "minItems", len(value), at, "has fewer than minItems", true)
	c.availableItems(object, value, len(value), at, depth, true, seen)
}

// A partial list can prove an excess, but missing items could still meet a
// minimum. The array dialect was checked by parameter before coercion.
func (c *schemaCheck) headerItems(object map[string]any, value []any, observed int, at string) {
	previous := c.other
	c.other = false
	c.availableItems(object, value, observed, at, 0, false, nil)
	c.other = previous
}

func (c *schemaCheck) availableItems(object map[string]any, value []any, observed int, at string, depth int, complete bool, seen *evaluated) {
	c.contains(object, value, at, depth, complete, seen)
	if c.steps > maxSchemaSteps {
		return
	}
	c.bound(object, "maxItems", observed, at, "has more than maxItems", false)
	if unique, _ := object["uniqueItems"].(bool); unique {
		seen := map[string]bool{}
		for _, item := range value {
			key := canonical(item)
			if seen[key] {
				c.fail(at, "repeats an item")
				break
			}
			seen[key] = true
		}
	}
	if _, prefixed := object["prefixItems"]; prefixed && (!c.schema.is31 || c.other) {
		return
	}
	prefix, _ := object["prefixItems"].([]any)
	items, hasItems := object["items"]
	for i, item := range value {
		// prefixItems does not require a minimum length. The adjacent
		// items schema applies only to positions beyond the prefix.
		rule := items
		if i < len(prefix) {
			rule = prefix[i]
		} else if !hasItems {
			break
		}
		seen.item(i)
		c.validate(rule, item, fmt.Sprintf("%s[%d]", at, i), depth+1)
		if len(c.violations) >= maxSchemaFindings || c.steps > maxSchemaSteps {
			return
		}
	}
}

func (c *schemaCheck) object(object map[string]any, value map[string]any, at string, depth int, seen *evaluated) {
	c.bound(object, "minProperties", len(value), at, "has fewer than minProperties", true)
	c.bound(object, "maxProperties", len(value), at, "has more than maxProperties", false)
	properties, _ := object["properties"].(map[string]any)

	required, _ := object["required"].([]any)
	for _, entry := range required {
		name, ok := entry.(string)
		if !ok {
			continue
		}
		if _, present := value[name]; present {
			continue
		}
		if property, err := c.schema.resolveObject(properties[name]); err == nil {
			if readOnly, _ := property["readOnly"].(bool); readOnly {
				continue // only required in responses
			}
		}
		c.fail(at+"."+safeName(name), "is required")
	}

	names := make([]string, 0, len(value))
	for name := range value {
		names = append(names, name)
	}
	sort.Strings(names)
	additional, restricted := object["additionalProperties"]
	var deps, schemas, patterns map[string]any
	var nameRule any
	if c.schema.is31 && !c.other {
		deps, _ = object["dependentRequired"].(map[string]any)
		schemas, _ = object["dependentSchemas"].(map[string]any)
		nameRule = object["propertyNames"]
		patterns, _ = object["patternProperties"].(map[string]any)
	} else if _, patterned := object["patternProperties"]; patterned {
		// Its effect on additionalProperties is unknown in this dialect.
		restricted = false
	}
	patternNames := orderedPatterns(patterns)
	for _, name := range names {
		if len(c.violations) >= maxSchemaFindings || c.steps > maxSchemaSteps {
			return
		}
		// Iterate the sorted present keys so that the same missing properties
		// are reported first. A false or null value still counts as present.
		if list, ok := deps[name].([]any); ok {
			for _, entry := range list {
				c.steps++
				if c.steps > maxSchemaSteps {
					c.skip(at + ": property dependency limit")
					return
				}
				key, _ := entry.(string)
				if _, present := value[key]; !present {
					c.fail(at+"."+safeName(key), "is required when "+safeName(name)+" is present")
					if len(c.violations) >= maxSchemaFindings {
						return
					}
				}
			}
		}
		// A dependent schema applies to the entire object, not the value
		// of the property that made it applicable.
		if sub, present := schemas[name]; present {
			c.evaluate(sub, value, at, depth+1, seen)
			if len(c.violations) >= maxSchemaFindings || c.steps > maxSchemaSteps {
				return
			}
		}
		where := at + "." + safeName(name)
		if nameRule != nil {
			c.validate(nameRule, name, where+" (name)", depth+1)
		}
		property, declared := properties[name]
		if declared {
			c.validate(property, value[name], where, depth+1)
		}
		matched := c.matchProperty(patternNames, patterns, name, value[name], where, depth)
		if declared || matched || restricted {
			seen.name(name)
		}
		if restricted && !declared && !matched {
			if allowed, isBool := additional.(bool); isBool && !allowed {
				c.fail(where, "is not a declared property")
			} else {
				c.validate(additional, value[name], where, depth+1)
			}
		}
	}
}

func (c *schemaCheck) combinators(object map[string]any, value any, at string, depth int, seen *evaluated) {
	if condition, ok := object["if"]; ok && c.schema.is31 && !c.other {
		// A failed predicate selects else. Its findings are never request
		// violations. An unchecked predicate cannot select either branch.
		_, hasThen := object["then"]
		_, hasElse := object["else"]
		if hasThen || hasElse || seen != nil {
			failed, uncertain := c.try(condition, value, at, depth+1, seen)
			switch {
			case uncertain:
				c.skip(at + ": condition could not be evaluated")
			case failed && hasElse:
				c.evaluate(object["else"], value, at, depth+1, seen)
			case !failed && hasThen:
				c.evaluate(object["then"], value, at, depth+1, seen)
			}
		}
	}
	all, _ := object["allOf"].([]any)
	for _, sub := range all {
		c.evaluate(sub, value, at, depth+1, seen)
	}
	for _, keyword := range []string{"anyOf", "oneOf"} {
		subs, _ := object[keyword].([]any)
		if len(subs) == 0 {
			continue
		}
		matched, unsure := 0, false
		for _, sub := range subs {
			failed, uncertain := c.try(sub, value, at, depth+1, seen)
			unsure = unsure || uncertain
			if !failed {
				matched++
			}
		}
		switch {
		case matched == 0:
			c.fail(at, "matches none of "+keyword)
		case keyword == "oneOf" && matched > 1 && !unsure:
			c.fail(at, "matches more than one of oneOf")
		}
		if unsure {
			c.skip(at + ": " + keyword + " uses a rule that is not enforced")
		}
	}
	if not, has := object["not"]; has {
		failed, uncertain := c.try(not, value, at, depth+1, nil)
		if uncertain {
			c.skip(at + ": not uses a rule that is not enforced")
		} else if !failed {
			c.fail(at, "matches a forbidden schema")
		}
	}
}

// safeName bounds and quotes a caller-chosen property name for a finding.
func safeName(name string) string {
	name = truncateStr(name, 40)
	// Printable ASCII needs no escaping except for quotation marks and backslashes.
	for i := 0; i < len(name); i++ {
		if ch := name[i]; ch < ' ' || ch > '~' || ch == '"' || ch == '\\' {
			quoted := strconv.Quote(name)
			return quoted[1 : len(quoted)-1]
		}
	}
	return name
}
