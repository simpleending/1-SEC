package apifortress

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"mime"
	"mime/multipart"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

// graphqlLimits are generous: in recorded visits to 106 public sites the deepest
// query has 23 levels, and one field gets 32 other names at most. The owner of a small API sets lower ones.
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
	variables graphqlGiven
	maybe     bool // only its form speaks for GraphQL
}

// graphqlGiven holds the largest size that any set of variables gives to a name.
// Measuring the query once for each set would cost as much as the attacker likes.
type graphqlGiven struct {
	sets  int
	named map[string]graphqlVariable
}

type graphqlVariable struct {
	sets         int     // how many sets name it
	size, inside float64 // itself, or within an object
}

func (g *graphqlGiven) add(named map[string]any) {
	if g.named == nil {
		g.named = map[string]graphqlVariable{}
	}
	g.sets++
	for name, value := range named {
		v, f := g.named[name], graphqlField{}
		v.sets++
		switch value := value.(type) {
		case float64:
			v.size = max(v.size, math.Abs(value))
		case map[string]any:
			sizesIn(value, &f, 0)
			for _, n := range f.sizes {
				v.inside = max(v.inside, math.Abs(n))
			}
		}
		g.named[name] = v
	}
}

// graphqlSent holds everything that one operation of a request may mean. Of a
// field that stands there twice one server takes the first, another the last,
// and some do not look at letter sizes, so each of them is checked.
type graphqlSent struct{ queries, variables []string }

var (
	graphqlPath  = regexp.MustCompile(`(?i)(^|[/_-])(graphql|gql)([/_.-]|$)`)
	graphqlStart = regexp.MustCompile(`^(?:[\s,\x{feff}]|#[^\n]*\n|"""(?s:.*?)"""|"[^"\n]*")*(?:(query|mutation|subscription|fragment)\b[^{]*)?\{`)
)

// graphqlQuestions finds GraphQL in an ordinary web request. batch is the number
// of operations that were sent together. partly means that a page for GraphQL
// got something that could not be read.
func graphqlQuestions(event *core.SecurityEvent) (list []graphqlQuestion, batch int, partly bool) {
	known := graphqlPath.MatchString(plainPath(getStringDetail(event, "path")))
	add := func(one graphqlSent) {
		given := graphqlGiven{}
		for _, text := range one.variables {
			var named map[string]any
			_ = json.Unmarshal([]byte(text), &named)
			given.add(named)
		}
		counted := false
		for _, query := range one.queries {
			start := graphqlStart.FindStringSubmatch(query)
			if query == "" || !known && start == nil {
				continue
			}
			if !counted {
				batch++
				counted = true
			}
			if len(list) >= 5000 {
				partly = true
				return
			}
			list = append(list, graphqlQuestion{query, given, !known && start[1] == ""})
		}
	}
	_, asked, _ := strings.Cut(getStringDetail(event, "path"), "?")
	query := getStringDetail(event, "query")
	if query == asked {
		query = ""
	}
	for _, text := range []string{asked, query} {
		if len(text) > core.LongText {
			partly = partly || known
			continue
		}
		add(graphqlForm(text))
	}
	body := strings.TrimSpace(strings.TrimPrefix(getStringDetail(event, "body"), "\ufeff"))
	if len(body) > core.LongText {
		return list, batch, partly || known
	}
	if body == "" {
		return list, batch, partly
	}
	media, params, _ := mime.ParseMediaType(bodyType(event, getStringDetail(event, "content_type")))
	read := true
	switch {
	case strings.HasPrefix(media, "multipart/"):
		var form graphqlSent
		var operations []string
		form, operations, read = graphqlParts(body, params["boundary"])
		add(form)
		for _, text := range operations {
			many, ok := graphqlJSON(text)
			read = read && ok
			for _, one := range many {
				add(one)
			}
		}
	case body[0] == '[' || body[0] == '{':
		var many []graphqlSent
		many, read = graphqlJSON(body)
		for _, one := range many {
			add(one)
		}
		if !read && (known || strings.Contains(media, "graphql")) {
			add(graphqlSent{queries: []string{body}})
			read = true // the reader of GraphQL says whether it is some
		}
	case media == "application/x-www-form-urlencoded" || known && !graphqlStart.MatchString(body):
		form := graphqlForm(body)
		add(form)
		read = media != "" || len(form.queries) > 0
	case known:
		add(graphqlSent{queries: []string{body}})
	}
	return list, batch, partly || known && !read
}

func graphqlForm(text string) (form graphqlSent) {
	for pair := range strings.SplitSeq(core.FixPercent(text), "&") {
		name, value, _ := strings.Cut(pair, "=")
		name, _ = url.QueryUnescape(name)
		value, _ = url.QueryUnescape(value)
		form.take(name, value)
	}
	return form
}

func (s *graphqlSent) take(name, value string) {
	switch strings.ToLower(name) {
	case "query":
		s.queries = append(s.queries, value)
	case "variables":
		s.variables = append(s.variables, value)
	}
}

// graphqlParts reads a form with files. The operations stand in one field as JSON.
func graphqlParts(body, boundary string) (form graphqlSent, operations []string, ok bool) {
	reader := multipart.NewReader(strings.NewReader(body), boundary)
	for range 64 {
		part, err := reader.NextRawPart()
		if err != nil {
			return form, operations, err == io.EOF
		}
		name := part.FormName()
		if name != "operations" && name != "query" && name != "variables" {
			continue
		}
		value, err := io.ReadAll(part)
		if err != nil {
			return form, operations, false
		}
		if name == "operations" {
			operations = append(operations, string(value))
		}
		form.take(name, string(value))
	}
	return form, operations, false
}

// graphqlJSON reads one operation or a list of them.
func graphqlJSON(body string) (list []graphqlSent, ok bool) {
	if strings.HasPrefix(strings.TrimSpace(body), "[") {
		var many []json.RawMessage
		if json.Unmarshal([]byte(body), &many) != nil {
			return nil, false
		}
		for _, text := range many {
			if len(text) > 0 && text[0] == '{' {
				one, _ := graphqlJSON(string(text))
				list = append(list, one...)
			}
		}
		return list, true
	}
	dec := json.NewDecoder(strings.NewReader(body))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return nil, false
	}
	var one graphqlSent
	for dec.More() {
		key, err := dec.Token()
		var value json.RawMessage
		if err != nil || dec.Decode(&value) != nil {
			return []graphqlSent{one}, false
		}
		name, _ := key.(string)
		var text string
		if json.Unmarshal(value, &text) != nil && !strings.EqualFold(name, "query") {
			text = string(value)
		}
		one.take(name, text)
	}
	_, err := dec.Token()
	return []graphqlSent{one}, err == nil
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
	cut                     bool // a part was nested too deep to measure all of it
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
	deeper    int // levels that were only counted
}

var (
	errGraphQL     = errors.New("no complete GraphQL document")
	errGraphQLLong = errors.New("a GraphQL document with too many parts to measure")
)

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
	variables graphqlGiven
	starts    map[string]graphqlVariable // the start values in the query
	cut       bool
	others    map[string]int // how often a field gets another name, anywhere in the text
}

func (r *graphqlReader) next() error {
	if r.count++; r.count > graphqlTokens {
		return errGraphQLLong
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
	if nested > graphqlNesting && (r.token == "[" || r.token == "{") {
		_, err := r.skip()
		return err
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
		if f == nil {
			return nil
		}
		given, known := r.variables.named[variable]
		if given.sets == 0 || given.sets < r.variables.sets {
			start, set := r.starts[variable]
			given.size, given.inside = max(given.size, start.size), max(given.inside, start.inside)
			known = known || set
		}
		if f.sizes = append(f.sizes, given.inside); size {
			f.sizes = append(f.sizes, given.size)
			if !known {
				f.unknown++
			}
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

// skip passes over a part that is nested deeper than we follow, and counts its
// levels. A program for a phone never gets there, so this is part of an attack,
// and it must not hide the rest of the query.
func (r *graphqlReader) skip() (levels int, err error) {
	r.cut = true
	for deep, inside := 0, 0; ; {
		switch r.token {
		case "":
			return levels, errGraphQL
		case "(":
			inside++
		case ")":
			inside--
		case "{", "[":
			if inside == 0 {
				deep++
				levels = max(levels, deep)
			}
		case "}", "]":
			if inside == 0 {
				deep--
			}
		}
		if err := r.next(); err != nil || deep <= 0 {
			return levels, err
		}
	}
}

// selection reads the part between { and }. Parts behind "... on X" belong to it.
func (r *graphqlReader) selection(nested int, set *graphqlSet) error {
	if nested > graphqlNesting && r.token == "{" {
		levels, err := r.skip()
		set.deeper = max(set.deeper, levels)
		return err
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
			r.others[f.name]++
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
	r := &graphqlReader{text: q.query, variables: q.variables, starts: map[string]graphqlVariable{}, others: map[string]int{}}
	if err := r.next(); err != nil {
		return m, err
	}
	fragments := map[string]*graphqlSet{}
	var operations []*graphqlSet
	for r.token != "" {
		if r.token == `"` { // a description of what follows
			if err := r.next(); err != nil {
				return m, err
			}
			continue
		}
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
	m.cut = r.cut
	for _, n := range r.others {
		m.aliases = max(m.aliases, n)
	}
	sum := graphqlSum{fragments: fragments, done: map[string]graphqlMeasure{}, open: map[string]bool{}}
	for _, set := range operations {
		one := sum.set(set)
		m.depth = max(m.depth, one.depth)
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

// variableStarts reads ($n: Int = 10) and keeps the largest start value.
func (r *graphqlReader) variableStarts() error {
	if ok, err := r.is("("); !ok || err != nil {
		return err
	}
	for r.token != ")" {
		if _, err := r.is(`"`); err != nil { // a description
			return err
		}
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
			f, object := graphqlField{}, r.token == "{"
			if err := r.value(map[bool]string{false: "first"}[object], 0, &f); err != nil {
				return err
			}
			start := r.starts[name]
			for _, n := range f.sizes {
				if object {
					start.inside = max(start.inside, math.Abs(n))
				} else {
					start.size = max(start.size, math.Abs(n))
				}
			}
			r.starts[name] = start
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
	m.depth = max(1, set.deeper)
	merge := func(one graphqlMeasure, times float64, deeper int) {
		m.depth = max(m.depth, one.depth+deeper)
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

// findings compares a query with the limits. partly means that the query, or a
// part of it, could not be measured.
func (l graphqlLimits) findings(q graphqlQuestion) (out []GraphQLFinding, partly bool) {
	m, err := measureGraphQL(q)
	if q.maybe && err == errGraphQL {
		return nil, false // another language that also begins with {
	}
	add := func(severity core.Severity, alertType, title, text string, args ...any) {
		out = append(out, GraphQLFinding{Title: title, Description: fmt.Sprintf(text, args...), Severity: severity, AlertType: alertType})
	}
	if float64(len(q.query)) > l.length {
		add(core.SeverityMedium, "graphql_length", "Very Long GraphQL Query", "The query has %d characters, and your limit is %.0f. Reading it alone costs the server time.", len(q.query), l.length)
	}
	if err != nil {
		return out, true
	}
	if m.loop != "" {
		add(core.SeverityHigh, "graphql_fragment_loop", "GraphQL Fragment That Holds Itself", "The fragment %q uses itself. The language forbids this, no program writes it, and a server that does not check it runs until it breaks.", core.PlainText(m.loop, 60))
	}
	if m.schema && !slices.ContainsFunc(m.roots, func(name string) bool { return !strings.HasPrefix(name, "__") }) {
		m.entries = 0
		if m.depth <= 50 { // the usual question for the schema is deep, and that is one cause
			m.depth = 0
		}
	}
	if m.depth > l.depth {
		add(core.SeverityHigh, "graphql_depth", "GraphQL Query Depth Exceeded", "The query is %d levels deep with its fragments, and your limit is %d. Deep queries can keep a server busy with little effort.", m.depth, l.depth)
	}
	if m.aliases > l.aliases {
		add(core.SeverityHigh, "graphql_alias_abuse", "GraphQL Alias Abuse", "The query asks for the same field %d times under other names, and your limit is %d. That way one request does the work of many.", m.aliases, l.aliases)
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
	return out, m.cut
}

var wipesAll = regexp.MustCompile(`(?i)^(deleteAll|dropDatabase|truncate|destroyAll|purgeAll|resetAll|wipeData)`)

// graphqlIn checks the GraphQL in an ordinary web request. It remembers nothing.
func (f *Fortress) graphqlIn(event *core.SecurityEvent) (out []GraphQLFinding, partly bool) {
	questions, batch, partly := graphqlQuestions(event)
	l := f.graphqlLimits
	if batch > l.batch {
		out = append(out, GraphQLFinding{Title: "GraphQL Batch Query Abuse", Severity: core.SeverityHigh, AlertType: "graphql_batch",
			Description: fmt.Sprintf("One request holds %d operations, and the limit is %d. A limit on the number of requests does not see this.", batch, l.batch)})
	}
	for _, q := range questions {
		found, cut := l.findings(q)
		partly = partly || cut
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
	return out, partly
}

// checkGraphQLInRequest reports each kind once in ten minutes for each address.
func (f *Fortress) checkGraphQLInRequest(event *core.SecurityEvent) {
	found, partly := f.graphqlIn(event)
	if partly {
		f.RecordInput(core.InputTruncated)
	}
	for _, finding := range found {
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
