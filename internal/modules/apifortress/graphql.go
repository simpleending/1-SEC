package apifortress

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// graphqlLimits are generous: a large page of a shop or a code host stays far
// below them. The owner of a small API sets lower ones.
type graphqlLimits struct {
	depth, aliases, batch         int
	cost, fields, repeats, length float64
}

func readGraphQLLimits(settings map[string]any, g *GraphQLGuard) graphqlLimits {
	number := func(name string, start float64) float64 {
		if v, ok := core.PositiveSetting(settings, name); ok {
			return float64(v)
		}
		return start
	}
	return graphqlLimits{
		depth: g.maxDepth, aliases: g.maxAliases, batch: g.maxBatchSize,
		cost:    number("graphql_max_cost", 500_000),
		fields:  number("graphql_max_fields", 10_000),
		repeats: number("graphql_max_repeats", 50),
		length:  number("graphql_max_length", 100_000),
	}
}

// graphqlQuestion is one operation that a request sends.
type graphqlQuestion struct {
	query     string
	variables map[string]any
}

var (
	graphqlPath  = regexp.MustCompile(`(?i)(^|[/_-])(graphql|gql)([/_.-]|$)`)
	graphqlStart = regexp.MustCompile(`^(?:[\s,\x{feff}]|#[^\n]*\n)*(?:query|mutation|subscription|fragment)\b[^{]*\{`)
)

// graphqlQuestions finds GraphQL in an ordinary web request. batch is the number
// of operations that were sent together.
func graphqlQuestions(event *core.SecurityEvent) (list []graphqlQuestion, batch int) {
	known := graphqlPath.MatchString(plainPath(getStringDetail(event, "path")))
	add := func(query string, variables any) {
		if query == "" || !known && !graphqlStart.MatchString(query[:min(len(query), 4096)]) {
			return
		}
		batch++
		if len(list) >= 50 {
			return
		}
		named, _ := variables.(map[string]any)
		if text, ok := variables.(string); ok && len(text) <= core.LongText {
			_ = json.Unmarshal([]byte(text), &named)
		}
		list = append(list, graphqlQuestion{query, named})
	}
	_, asked, _ := strings.Cut(getStringDetail(event, "path"), "?")
	for _, text := range []string{asked, getStringDetail(event, "query")} {
		if strings.Contains(text, "query=") && len(text) <= core.LongText {
			if values, err := url.ParseQuery(text); err == nil {
				add(values.Get("query"), values.Get("variables"))
				break
			}
		}
	}
	body := strings.TrimSpace(getStringDetail(event, "body"))
	if len(body) > core.LongText || len(body) < 3 {
		return list, batch
	}
	type sent struct {
		Query     string `json:"query"`
		Variables any    `json:"variables"`
	}
	switch {
	case body[0] == '[':
		var many []sent
		if json.Unmarshal([]byte(body), &many) == nil {
			for _, one := range many {
				add(one.Query, one.Variables)
			}
		}
	case body[0] == '{':
		var one sent
		if json.Unmarshal([]byte(body), &one) == nil {
			add(one.Query, one.Variables)
		} else if strings.Contains(strings.ToLower(getStringDetail(event, "content_type")), "graphql") {
			add(body, nil)
		}
	case known && graphqlStart.MatchString(body[:min(len(body), 4096)]):
		add(body, nil)
	}
	return list, batch
}

// graphqlMeasure is what a query asks for. Fragments count where they are used.
type graphqlMeasure struct {
	depth, aliases, repeats int
	fields, entries         float64 // entries: list entries the sizes in the query add up to
	schema                  bool    // asks for the schema itself
	unknown                 int     // sizes in variables that nobody reported
	loop                    string  // a fragment that holds itself
	roots                   []string
	mutation                bool
}

type graphqlField struct {
	name, alias, arguments string
	directives             int
	sizes                  []float64
	unknown                int
	set                    *graphqlSet
}

type graphqlSet struct {
	fields    []graphqlField
	fragments []string
}

var errGraphQL = errors.New("no complete GraphQL document")

const (
	graphqlTokens  = 200_000
	graphqlNesting = 200
)

// graphqlReader reads just enough of the language to measure a query.
type graphqlReader struct {
	text      string
	at        int
	count     int
	token     string
	variables map[string]any
}

func (r *graphqlReader) next() error {
	if r.count++; r.count > graphqlTokens {
		return errGraphQL
	}
	for r.at < len(r.text) {
		switch c := r.text[r.at]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			r.at++
		case c == '#':
			end := strings.IndexAny(r.text[r.at:], "\r\n")
			if end < 0 {
				end = len(r.text) - r.at
			}
			r.at += end
		case strings.HasPrefix(r.text[r.at:], "\ufeff"):
			r.at += 3
		default:
			return r.take(c)
		}
	}
	r.token = ""
	return nil
}

func (r *graphqlReader) take(c byte) error {
	start := r.at
	word := func(c byte) bool {
		return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	switch {
	case strings.HasPrefix(r.text[r.at:], `"""`):
		end := r.at + 3
		for {
			i := strings.Index(r.text[end:], `"""`)
			if i < 0 {
				return errGraphQL
			}
			end += i + 3
			if r.text[end-4] != '\\' {
				break
			}
		}
		r.at, r.token = end, `"`
		return nil
	case c == '"':
		for r.at++; r.at < len(r.text) && r.text[r.at] != '"'; r.at++ {
			if r.text[r.at] == '\n' {
				return errGraphQL
			}
			if r.text[r.at] == '\\' {
				r.at++
			}
		}
		if r.at >= len(r.text) {
			return errGraphQL
		}
		r.at, r.token = r.at+1, `"`
		return nil
	case strings.HasPrefix(r.text[r.at:], "..."):
		r.at += 3
	case word(c) || c == '-':
		for r.at++; r.at < len(r.text) && (word(r.text[r.at]) || (c == '-' || c <= '9') && strings.IndexByte(".+-", r.text[r.at]) >= 0); r.at++ {
		}
	case strings.IndexByte("!$&()=:@[]{|}", c) >= 0:
		r.at++
	default:
		return errGraphQL
	}
	r.token = r.text[start:r.at]
	return nil
}

func (r *graphqlReader) is(token string) (bool, error) {
	if r.token != token {
		return false, nil
	}
	return true, r.next()
}

func (r *graphqlReader) want(token string) error {
	if ok, err := r.is(token); !ok {
		return errGraphQL
	} else {
		return err
	}
}

func (r *graphqlReader) name() (string, error) {
	name := r.token
	if name == "" || !(name[0] == '_' || name[0] >= 'A' && name[0] <= 'Z' || name[0] >= 'a' && name[0] <= 'z') {
		return "", errGraphQL
	}
	return name, r.next()
}

var graphqlSizes = map[string]bool{"first": true, "last": true, "limit": true, "take": true, "size": true, "pagesize": true, "page_size": true, "perpage": true, "per_page": true, "count": true, "top": true}

// value reads one argument. A size may also stand in {pagination: {first: 50}}.
func (r *graphqlReader) value(name string, nested int, f *graphqlField) error {
	if nested > graphqlNesting {
		return errGraphQL
	}
	size := graphqlSizes[strings.ToLower(name)]
	switch r.token {
	case "$":
		if err := r.next(); err != nil {
			return err
		}
		variable, err := r.name()
		if err != nil {
			return err
		}
		given, ok := r.variables[variable]
		if f == nil {
			return nil
		}
		if object, is := given.(map[string]any); is {
			sizesIn(object, f, 0)
		} else if n, is := given.(float64); size && is {
			f.sizes = append(f.sizes, n)
		} else if size && !ok {
			f.unknown++
		}
		return nil
	case "[":
		if err := r.next(); err != nil {
			return err
		}
		for r.token != "]" {
			if err := r.value("", nested+1, f); err != nil {
				return err
			}
		}
		return r.next()
	case "{":
		if err := r.next(); err != nil {
			return err
		}
		for r.token != "}" {
			inner, err := r.name()
			if err != nil {
				return err
			}
			if err := r.want(":"); err != nil {
				return err
			}
			if err := r.value(inner, nested+1, f); err != nil {
				return err
			}
		}
		return r.next()
	case "", ")", ":", "}", "]", "=", "@", "...", "(", "!", "|", "&":
		return errGraphQL
	}
	if n, err := strconv.ParseFloat(r.token, 64); size && err == nil && f != nil {
		f.sizes = append(f.sizes, n)
	}
	return r.next()
}

func sizesIn(object map[string]any, f *graphqlField, nested int) {
	for name, value := range object {
		if inner, ok := value.(map[string]any); ok && nested < 5 {
			sizesIn(inner, f, nested+1)
		} else if n, ok := value.(float64); ok && graphqlSizes[strings.ToLower(name)] {
			f.sizes = append(f.sizes, n)
		}
	}
}

func (r *graphqlReader) arguments(f *graphqlField) error {
	if ok, err := r.is("("); !ok || err != nil {
		return err
	}
	for r.token != ")" {
		name, err := r.name()
		if err != nil {
			return err
		}
		if err := r.want(":"); err != nil {
			return err
		}
		if err := r.value(name, 0, f); err != nil {
			return err
		}
	}
	return r.next()
}

func (r *graphqlReader) directives() (n int, err error) {
	for r.token == "@" {
		if err := r.next(); err != nil {
			return n, err
		}
		if _, err := r.name(); err != nil {
			return n, err
		}
		if err := r.arguments(nil); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// selection reads the part between { and }. Parts behind "... on X" belong to it.
func (r *graphqlReader) selection(nested int, set *graphqlSet) error {
	if nested > graphqlNesting {
		return errGraphQL
	}
	if err := r.want("{"); err != nil {
		return err
	}
	for r.token != "}" {
		if spread, err := r.is("..."); err != nil {
			return err
		} else if spread {
			if r.token != "on" && r.token != "@" && r.token != "{" {
				name, err := r.name()
				if err != nil {
					return err
				}
				if _, err := r.directives(); err != nil {
					return err
				}
				set.fragments = append(set.fragments, name)
				continue
			}
			if on, err := r.is("on"); err != nil {
				return err
			} else if on {
				if _, err := r.name(); err != nil {
					return err
				}
			}
			if _, err := r.directives(); err != nil {
				return err
			}
			if err := r.selection(nested+1, set); err != nil {
				return err
			}
			continue
		}
		f := graphqlField{}
		var err error
		if f.name, err = r.name(); err != nil {
			return err
		}
		if colon, err := r.is(":"); err != nil {
			return err
		} else if colon {
			f.alias = f.name
			if f.name, err = r.name(); err != nil {
				return err
			}
		}
		start := r.at
		if r.token == "(" {
			if err := r.arguments(&f); err != nil {
				return err
			}
			f.arguments = r.text[start:min(r.at, len(r.text))]
		}
		if f.directives, err = r.directives(); err != nil {
			return err
		}
		if r.token == "{" {
			f.set = &graphqlSet{}
			if err := r.selection(nested+1, f.set); err != nil {
				return err
			}
		}
		set.fields = append(set.fields, f)
	}
	return r.next()
}

// measureGraphQL reads a whole document, or says that it is none.
func measureGraphQL(q graphqlQuestion) (m graphqlMeasure, err error) {
	r := &graphqlReader{text: q.query, variables: maps.Clone(q.variables)}
	if r.variables == nil {
		r.variables = map[string]any{}
	}
	if err := r.next(); err != nil {
		return m, err
	}
	fragments := map[string]*graphqlSet{}
	var operations []*graphqlSet
	for r.token != "" {
		set := &graphqlSet{}
		switch r.token {
		case "fragment":
			if err := r.next(); err != nil {
				return m, err
			}
			name, err := r.name()
			if err != nil {
				return m, err
			}
			if err := r.want("on"); err != nil {
				return m, err
			}
			if _, err := r.name(); err != nil {
				return m, err
			}
			fragments[name] = set
		case "query", "mutation", "subscription":
			m.mutation = m.mutation || r.token == "mutation"
			if err := r.next(); err != nil {
				return m, err
			}
			if r.token != "(" && r.token != "{" && r.token != "@" {
				if _, err := r.name(); err != nil {
					return m, err
				}
			}
			if err := r.variableStarts(); err != nil {
				return m, err
			}
			operations = append(operations, set)
		case "{":
			operations = append(operations, set)
		default:
			return m, errGraphQL
		}
		if _, err := r.directives(); err != nil {
			return m, err
		}
		if err := r.selection(0, set); err != nil {
			return m, err
		}
	}
	if len(operations) == 0 {
		return m, errGraphQL
	}
	sum := graphqlSum{fragments: fragments, done: map[string]graphqlMeasure{}, open: map[string]bool{}}
	for _, set := range operations {
		one := sum.set(set)
		m.depth = max(m.depth, one.depth)
		m.aliases += one.aliases
		m.repeats = max(m.repeats, one.repeats)
		m.fields += one.fields
		m.entries += one.entries
		m.schema = m.schema || one.schema
		m.unknown += one.unknown
		m.loop = one.loop
		for _, f := range set.fields {
			m.roots = append(m.roots, f.name)
		}
	}
	// A loop between fragments that nobody uses still stops some servers.
	for _, name := range slices.Sorted(maps.Keys(fragments)) {
		if one := sum.fragment(name); m.loop == "" {
			m.loop = one.loop
		}
	}
	return m, nil
}

// variableStarts reads ($n: Int = 10) and keeps the start value of a variable
// that the request does not fill.
func (r *graphqlReader) variableStarts() error {
	if ok, err := r.is("("); !ok || err != nil {
		return err
	}
	for r.token != ")" {
		if err := r.want("$"); err != nil {
			return err
		}
		name, err := r.name()
		if err != nil {
			return err
		}
		if err := r.want(":"); err != nil {
			return err
		}
		for r.token == "[" || r.token == "]" || r.token == "!" || r.token != "" && r.token != "$" && r.token != "=" && r.token != ")" && r.token != "@" {
			if err := r.next(); err != nil {
				return err
			}
		}
		if set, err := r.is("="); err != nil {
			return err
		} else if set {
			start := graphqlField{}
			if err := r.value("first", 0, &start); err != nil {
				return err
			}
			if _, given := r.variables[name]; !given && len(start.sizes) == 1 {
				r.variables[name] = start.sizes[0]
			}
		}
		if _, err := r.directives(); err != nil {
			return err
		}
	}
	return r.next()
}

// graphqlSum adds up sets. Each fragment is measured once, so a query that
// unfolds to billions of fields is measured as fast as a short one.
type graphqlSum struct {
	fragments map[string]*graphqlSet
	done      map[string]graphqlMeasure
	open      map[string]bool
}

func (s *graphqlSum) fragment(name string) graphqlMeasure {
	if m, ok := s.done[name]; ok {
		return m
	}
	set := s.fragments[name]
	if set == nil {
		return graphqlMeasure{}
	}
	if s.open[name] {
		return graphqlMeasure{loop: name}
	}
	s.open[name] = true
	m := s.set(set)
	delete(s.open, name)
	s.done[name] = m
	return m
}

func (s *graphqlSum) set(set *graphqlSet) (m graphqlMeasure) {
	m.depth = 1
	merge := func(one graphqlMeasure, times float64, deeper int) {
		m.depth = max(m.depth, one.depth+deeper)
		m.aliases += one.aliases
		m.repeats = max(m.repeats, one.repeats)
		m.fields = min(m.fields+one.fields, math.MaxFloat64/4)
		m.entries = min(m.entries+one.entries*times, math.MaxFloat64/4)
		m.schema = m.schema || one.schema
		m.unknown += one.unknown
		if m.loop == "" {
			m.loop = one.loop
		}
	}
	same := map[string]int{}
	for _, f := range set.fields {
		key := f.alias + ":" + f.name + "(" + f.arguments
		same[key]++
		m.repeats = max(m.repeats, same[key]-1, f.directives)
		m.fields++
		if f.alias != "" {
			m.aliases++
		}
		m.schema = m.schema || f.name == "__schema" || f.name == "__type"
		m.unknown += f.unknown
		times := 1.0
		for _, n := range f.sizes {
			if n = math.Min(math.Abs(n), 1e12); n > times {
				times = n
			}
		}
		if len(f.sizes) > 0 && times > 1 {
			m.entries += times
		}
		if f.set != nil {
			merge(s.set(f.set), times, 1)
		}
	}
	for _, name := range set.fragments {
		merge(s.fragment(name), 1, 0)
	}
	return m
}

// findings compares a query with the limits.
func (l graphqlLimits) findings(q graphqlQuestion) (out []GraphQLFinding) {
	add := func(severity core.Severity, alertType, title, text string, args ...any) {
		out = append(out, GraphQLFinding{Title: title, Description: fmt.Sprintf(text, args...), Severity: severity, AlertType: alertType})
	}
	if float64(len(q.query)) > l.length {
		add(core.SeverityMedium, "graphql_length", "Very Long GraphQL Query", "The query has %d characters, and your limit is %.0f. Reading it alone costs the server time.", len(q.query), l.length)
	}
	m, err := measureGraphQL(q)
	if err != nil {
		return out
	}
	if m.loop != "" {
		add(core.SeverityHigh, "graphql_fragment_loop", "GraphQL Fragment That Holds Itself", "The fragment %q uses itself. The language forbids this, no program writes it, and a server that does not check it runs until it breaks.", core.PlainText(m.loop, 60))
	}
	if m.schema && !slices.ContainsFunc(m.roots, func(name string) bool { return !strings.HasPrefix(name, "__") }) {
		m.depth, m.entries = 0, 0 // the usual question for the schema is deep, and that is one cause
	}
	if m.depth > l.depth {
		add(core.SeverityHigh, "graphql_depth", "GraphQL Query Depth Exceeded", "The query is %d levels deep with its fragments, and your limit is %d. Deep queries can keep a server busy with little effort.", m.depth, l.depth)
	}
	if m.aliases > l.aliases {
		add(core.SeverityHigh, "graphql_alias_abuse", "GraphQL Alias Abuse", "The query gives %d fields another name, and your limit is %d. That way one request asks the same thing many times.", m.aliases, l.aliases)
	}
	if m.entries > l.cost {
		more := ""
		if m.unknown > 0 {
			more = " More sizes stand in variables that were not reported."
		}
		add(core.SeverityMedium, "graphql_cost", "Expensive GraphQL Query", "The list sizes in this query multiply to %.0f entries, and your limit is %.0f.%s", m.entries, l.cost, more)
	}
	if m.fields > l.fields {
		severity := core.SeverityMedium
		if m.fields > 1e6 && m.fields > 100*l.fields {
			severity = core.SeverityHigh // only fragments that use each other many times reach this
		}
		add(severity, "graphql_fields", "GraphQL Query With Very Many Fields", "The query unfolds to %.0f fields, and your limit is %.0f.", m.fields, l.fields)
	}
	if float64(m.repeats) > l.repeats {
		add(core.SeverityMedium, "graphql_repeats", "GraphQL Query Repeats The Same Field", "The same field or directive stands there %d times more than needed, and your limit is %.0f. Programs do not write this; it keeps the server busy.", m.repeats, l.repeats)
	}
	if m.schema {
		add(core.SeverityMedium, "graphql_introspection", "GraphQL Introspection Query", "The query asks for the whole description of the API. Switch that off in production.")
	}
	if m.mutation && slices.ContainsFunc(m.roots, wipesAll.MatchString) {
		add(core.SeverityMedium, "graphql_dangerous_mutation", "GraphQL Call That Deletes Everything", "The request calls a function whose name says that it deletes everything. Check that this person may do that.")
	}
	return out
}

var wipesAll = regexp.MustCompile(`(?i)^(deleteAll|dropDatabase|truncate|destroyAll|purgeAll|resetAll|wipeData)`)

// graphqlIn checks the GraphQL in an ordinary web request. It remembers nothing.
func (f *Fortress) graphqlIn(event *core.SecurityEvent) (out []GraphQLFinding) {
	questions, batch := graphqlQuestions(event)
	l := f.graphqlLimits
	if batch > l.batch {
		out = append(out, GraphQLFinding{Title: "GraphQL Batch Query Abuse", Severity: core.SeverityHigh, AlertType: "graphql_batch",
			Description: fmt.Sprintf("One request holds %d operations, and the limit is %d. A limit on the number of requests does not see this.", batch, l.batch)})
	}
	for _, q := range questions {
		found := l.findings(q)
		if n := len(f.graphqlGuard.guessPattern.FindAllString(q.query, 1000)); n >= 3 {
			found = append(found, GraphQLFinding{Title: "Many Guesses In One GraphQL Request", Severity: core.SeverityHigh, AlertType: "graphql_alias_abuse",
				Description: fmt.Sprintf("One request tries a code, password or voucher %d times, so a limit on the number of requests does not help. Count attempts for each account.", n)})
		}
		for _, one := range found {
			if !slices.ContainsFunc(out, func(o GraphQLFinding) bool { return o.AlertType == one.AlertType }) {
				out = append(out, one)
			}
		}
	}
	return out
}

// checkGraphQLInRequest reports each kind once in ten minutes for each address.
func (f *Fortress) checkGraphQLInRequest(event *core.SecurityEvent) {
	for _, finding := range f.graphqlIn(event) {
		severity := f.graphqlSeverity(event, finding)
		if f.excepted(event, finding.AlertType, severity) || !f.told.Add(finding.AlertType+" "+core.AddressKey(event.SourceIP), "x") {
			continue
		}
		f.raiseAlert(event, severity, finding.Title, fmt.Sprintf("GraphQL request from %s: %s", event.SourceIP, finding.Description), finding.AlertType)
	}
}

func (f *Fortress) graphqlSeverity(event *core.SecurityEvent, finding GraphQLFinding) core.Severity {
	if finding.AlertType == "graphql_introspection" && getStringDetail(event, "user_id") != "" &&
		(workRole.MatchString(getStringDetail(event, "user_role")) || testHost.MatchString(getStringDetail(event, "endpoint")) || core.InsideTestSystem(event)) {
		return core.SeverityLow // a developer's editor asks for the schema all day
	}
	return finding.Severity
}
