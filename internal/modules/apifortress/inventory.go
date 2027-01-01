package apifortress

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	maxRoutes      = 5000
	maxRouteNames  = 50 // parameters or fields of one route
	maxRouteWords  = 50 // different words in one place of an address
	oftenUsed      = 20
	routesFile     = "api-routes.json"
	maxRoutesFile  = 32 << 20
	saveRoutesEach = 5 * time.Minute
)

var (
	routeFieldName = regexp.MustCompile(`^[\w.\-\[\]$]{1,60}$`)
	routeMethod    = regexp.MustCompile(`^[A-Z]{1,16}$`)
	routeAsset     = regexp.MustCompile(`(?i)\.(?:png|jpe?g|gif|webp|avif|svg|ico|bmp|css|m?js|map|woff2?|ttf|otf|eot|mp[34]|webm|ogg|m4[av]|wasm|m3u8|vtt|webmanifest|txt|xml|pdf)$`)
	longHex        = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
)

// inventory is the list of routes that answered. Attackers ask for many
// addresses, so a route is taken up only with an answer of 200 to 299, and a
// site that answers everything fills one line, not the list.
type inventory struct {
	mu     sync.Mutex
	path   string // empty: kept in memory only
	routes map[string]*savedRoute
	words  map[string]map[string]bool // method and folder -> the words below it
	file   map[string]bool            // routes of the OpenAPI file, which are never joined
	since  time.Time
	full   bool
	dirty  bool
}

type savedRoute struct {
	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Calls    int64     `json:"calls"`
	Errors   int64     `json:"errors,omitempty"`
	Sent     int64     `json:"signed_in,omitempty"`
	None     int64     `json:"not_signed_in,omitempty"`
	Queries  []string  `json:"parameters,omitempty"`
	Fields   []string  `json:"fields,omitempty"`
	Personal []string  `json:"personal_data,omitempty"`
	First    time.Time `json:"first_seen"`
	Last     time.Time `json:"last_seen"`
}

type savedRoutes struct {
	Version int           `json:"version"`
	Since   time.Time     `json:"since"`
	Full    bool          `json:"full"`
	Routes  []*savedRoute `json:"routes"`
}

// routeUse is one answered request.
type routeUse struct {
	method, path            string
	declared                bool // path is the template of the OpenAPI file
	status                  int
	signIn                  signIn
	queries, body, personal []string
}

func newInventory(folder string, file map[string]bool) (*inventory, error) {
	v := &inventory{file: file, routes: map[string]*savedRoute{}, words: map[string]map[string]bool{}, since: time.Now().UTC()}
	if info, err := os.Stat(folder); folder == "" || err != nil || !info.IsDir() {
		return v, nil
	}
	v.path = filepath.Join(folder, routesFile)
	info, err := os.Stat(v.path)
	if errors.Is(err, fs.ErrNotExist) {
		return v, nil
	}
	var saved savedRoutes
	var data []byte
	if err == nil && info.Size() > maxRoutesFile {
		err = errors.New("the file is too large")
	}
	if err == nil {
		data, err = os.ReadFile(v.path)
	}
	if err == nil {
		err = json.Unmarshal(data, &saved)
	}
	if err == nil && saved.Version != 1 {
		err = fmt.Errorf("version %d is unknown", saved.Version)
	}
	if err != nil {
		return v, fmt.Errorf("%s cannot be used, so the list of routes starts anew: %w", v.path, err)
	}
	for _, r := range saved.Routes[:min(len(saved.Routes), maxRoutes)] {
		if r == nil || !routeMethod.MatchString(r.Method) || !strings.HasPrefix(r.Path, "/") || core.PlainText(r.Path, 400) != r.Path {
			continue
		}
		for _, list := range []*[]string{&r.Queries, &r.Fields} {
			*list = joinNames(nil, *list)
		}
		v.add(r)
	}
	v.full = saved.Full
	if !saved.Since.IsZero() {
		v.since = saved.Since
	}
	return v, nil
}

func (v *inventory) add(r *savedRoute) {
	v.routes[r.Method+" "+r.Path] = r
	if v.file[r.Method+" "+r.Path] {
		return
	}
	parts := strings.Split(r.Path, "/")
	for i := 1; i < len(parts); i++ {
		folder := r.Method + " " + strings.Join(parts[:i], "/")
		if v.words[folder] == nil {
			v.words[folder] = map[string]bool{}
		}
		v.words[folder][parts[i]] = true
	}
}

// inventoryPath puts {id} in the place of numbers, keys and mail addresses.
func inventoryPath(raw string) (string, bool) {
	page, ok := core.PlainWebPath(raw)
	if !ok || len(page) > 400 || core.PlainText(page, 400) != page {
		return "", false
	}
	parts := strings.Split(page, "/")
	if len(parts) > 20 {
		return "", false
	}
	for i, part := range parts {
		if isNumericID(part) || isUUID(part) || longHex.MatchString(part) || strings.Contains(part, "@") || looksLikeKey(part) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/"), true
}

func looksLikeKey(part string) bool {
	digits := strings.ContainsAny(part, "0123456789")
	mixed := strings.ToLower(part) != part && strings.ToUpper(part) != part
	return len(part) >= 12 && digits && !strings.Contains(part, ".") || len(part) >= 20 && mixed || len(part) > 60
}

// resolve finds the line of an address. With create it joins words when one
// place of an address has too many of them.
func (v *inventory) resolve(method, path string, create bool) string {
	parts := strings.Split(path, "/")
	for i := 1; i < len(parts); i++ {
		folder := method + " " + strings.Join(parts[:i], "/")
		words := v.words[folder]
		if words[parts[i]] {
			continue
		}
		if !words["{name}"] && create && len(words) >= maxRouteWords {
			v.join(folder)
			words = v.words[folder]
		}
		if words["{name}"] {
			parts[i] = "{name}"
		}
	}
	return method + " " + strings.Join(parts, "/")
}

// join makes one line of all words below a folder that are seldom used.
func (v *inventory) join(folder string) {
	calls := map[string]int64{}
	word := func(key string) string {
		rest, below := strings.CutPrefix(key, folder+"/")
		if !below {
			return ""
		}
		first, _, _ := strings.Cut(rest, "/")
		return first
	}
	for key, r := range v.routes {
		if first := word(key); first != "" && !v.file[key] {
			calls[first] += r.Calls
		}
	}
	old := v.routes
	v.routes, v.words = make(map[string]*savedRoute, len(old)), map[string]map[string]bool{}
	for _, key := range sortedKeys(old) {
		r := old[key]
		if first := word(key); first != "" && first != "{id}" && !v.file[key] && calls[first] < oftenUsed {
			r.Path = strings.TrimPrefix(folder, r.Method+" ") + "/{name}" + strings.TrimPrefix(key, folder+"/"+first)
		}
		if same := v.routes[r.Method+" "+r.Path]; same != nil {
			same.take(r)
			continue
		}
		v.add(r)
	}
	if v.words[folder] == nil {
		v.words[folder] = map[string]bool{}
	}
	v.words[folder]["{name}"] = true
}

func sortedKeys(m map[string]*savedRoute) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func (r *savedRoute) take(other *savedRoute) {
	r.Calls += other.Calls
	r.Errors += other.Errors
	r.Sent += other.Sent
	r.None += other.None
	r.Queries, r.Fields = joinNames(r.Queries, other.Queries), joinNames(r.Fields, other.Fields)
	r.Personal = joinNames(r.Personal, other.Personal)
	if other.First.Before(r.First) {
		r.First = other.First
	}
	if other.Last.After(r.Last) {
		r.Last = other.Last
	}
}

// joinNames adds plain names to a sorted list with a limit.
func joinNames(list, more []string) []string {
	for _, name := range more {
		if len(list) >= maxRouteNames {
			break
		}
		if at, found := slices.BinarySearch(list, name); !found && (routeFieldName.MatchString(name) || slices.Contains(personalKinds, name)) {
			list = slices.Insert(list, at, name)
		}
	}
	return list
}

func (v *inventory) record(use routeUse) {
	v.mu.Lock()
	defer v.mu.Unlock()
	key := use.method + " " + use.path
	answered := use.status >= 200 && use.status <= 299
	if !use.declared {
		key = v.resolve(use.method, use.path, answered && v.routes[key] == nil && len(v.routes) < maxRoutes)
	}
	r := v.routes[key]
	now := time.Now().UTC()
	if r == nil {
		if !answered {
			return
		}
		if len(v.routes) >= maxRoutes {
			v.full = true
			return
		}
		r = &savedRoute{Method: use.method, Path: strings.TrimPrefix(key, use.method+" "), First: now}
		v.add(r)
	}
	v.dirty = true
	r.Calls++
	r.Last = now
	if use.status >= 500 {
		r.Errors++
	}
	switch use.signIn {
	case signInSent:
		r.Sent++
	case signInNone:
		r.None++
	}
	if answered {
		r.Queries, r.Fields = joinNames(r.Queries, use.queries), joinNames(r.Fields, use.body)
	}
	r.Personal = joinNames(r.Personal, use.personal)
}

// note adds what an answer held to a route that is already there.
func (v *inventory) note(method, path string, declared bool, personal []string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	key := method + " " + path
	if !declared {
		key = v.resolve(method, path, false)
	}
	if r := v.routes[key]; r != nil && len(personal) > 0 {
		r.Personal = joinNames(r.Personal, personal)
		v.dirty = true
	}
}

func (v *inventory) save() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.path == "" || !v.dirty {
		return nil
	}
	saved := savedRoutes{Version: 1, Since: v.since, Full: v.full}
	for _, key := range sortedKeys(v.routes) {
		saved.Routes = append(saved.Routes, v.routes[key])
	}
	data, err := json.Marshal(saved)
	if err == nil {
		err = core.WritePrivateFile(v.path, data)
	}
	if err == nil {
		v.dirty = false
	}
	return err
}

var personalKinds = []string{"bank accounts", "card numbers", "mail addresses", "phone numbers"}

// personalData names the kinds of personal data in an answer.
func (f *Fortress) personalData(body string) (kinds []string) {
	if body == "" {
		return nil
	}
	body, _ = core.ScanText(body, core.LongText)
	for shared, name := range map[string]string{"iban": "bank accounts", "card": "card numbers"} {
		if len(core.FindSensitive(body, func(k *core.SensitiveKind) bool { return k.Name == shared }, 1)) > 0 {
			kinds = append(kinds, name)
		}
	}
	slices.Sort(kinds)
	if strings.Contains(body, "@") && different(f.dataExposureDet.emailPattern, body, fileEnding) > 0 {
		kinds = append(kinds, "mail addresses")
	}
	if different(f.dataExposureDet.phonePattern, body, nil) > 0 {
		kinds = append(kinds, "phone numbers")
	}
	return kinds
}

// declared lists the routes of the OpenAPI file.
func (s *apiSchema) declared() map[string]bool {
	routes := map[string]bool{}
	if s != nil {
		for _, route := range s.routes {
			for method := range route.ops {
				routes[method+" "+route.template] = true
			}
		}
	}
	return routes
}

// place gives the line in the list for a request.
func (f *Fortress) place(method, path string) (name string, rule signInRule, declared, ok bool) {
	if f.contracts.schema != nil {
		if route, op, _ := f.contracts.schema.find(method, path); op != nil {
			return route.template, op.signIn, true, true
		}
	}
	name, ok = inventoryPath(path)
	return name, rule, false, ok && !routeAsset.MatchString(name)
}

// takeUp records a request in the list of routes. It tells whether the route is
// in the OpenAPI file.
func (f *Fortress) takeUp(event *core.SecurityEvent, method, path, body, contentType string, status int) (declared bool) {
	if method == "HEAD" {
		method = "GET"
	}
	if status == 0 || !routeMethod.MatchString(method) || method == "OPTIONS" {
		return false
	}
	name, rule, declared, ok := f.place(method, path)
	if !ok {
		return declared
	}
	use := routeUse{method: method, path: name, declared: declared, status: status, signIn: f.signInOf(event, rule)}
	_, query, _ := strings.Cut(path, "?")
	for pair := range strings.SplitSeq(cmp.Or(query, strings.TrimPrefix(getStringDetail(event, "query"), "?")), "&") {
		if key, _, _ := strings.Cut(pair, "="); key != "" && len(use.queries) < maxRouteNames {
			if plain, err := url.QueryUnescape(key); err == nil {
				use.queries = append(use.queries, plain)
			}
		}
	}
	if body != "" && len(body) <= core.LongText {
		use.body = bodyNames(body, bodyType(event, contentType))
	}
	use.personal = f.personalData(getStringDetail(event, "response_body"))
	f.inventory.record(use)
	return declared
}

// bodyNames lists the outer field names of a JSON object or a form.
func bodyNames(body, contentType string) (names []string) {
	if start := strings.TrimLeft(body, " \t\r\n"); strings.HasPrefix(start, "{") {
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(start), &fields) == nil {
			for name := range fields {
				names = append(names, name)
			}
		}
		slices.Sort(names)
	} else if strings.HasPrefix(strings.ToLower(contentType), "application/x-www-form-urlencoded") {
		values, _ := url.ParseQuery(body)
		for name := range values {
			names = append(names, name)
		}
		slices.Sort(names)
	}
	return names
}

// APIRoutes implements core.APIRouteReporter.
func (f *Fortress) APIRoutes() core.APIRouteList {
	v := f.inventory
	if v == nil {
		return core.APIRouteList{Routes: []core.APIRoute{}}
	}
	compared := f.contracts.schema != nil
	out := core.APIRouteList{Routes: []core.APIRoute{}, Compared: compared}
	declared := f.contracts.schema.declared()
	v.mu.Lock()
	out.Since, out.Full = v.since, v.full
	for _, key := range sortedKeys(v.routes) {
		r := v.routes[key]
		row := core.APIRoute{Method: r.Method, Path: r.Path, Group: "not compared", Calls: r.Calls, Errors: r.Errors, SignIn: "unknown",
			Parameters: slices.Clone(r.Queries), Fields: slices.Clone(r.Fields), PersonalData: slices.Clone(r.Personal), FirstSeen: r.First, LastSeen: r.Last}
		switch {
		case declared[key]:
			row.Group = "declared"
			delete(declared, key)
		case compared:
			row.Group = "not declared"
		}
		switch {
		case r.Sent > 0 && r.None > 0:
			row.SignIn = "mixed"
		case r.Sent > 0:
			row.SignIn = "always"
		case r.None > 0:
			row.SignIn = "none"
		}
		out.Routes = append(out.Routes, row)
	}
	v.mu.Unlock()
	for key := range declared {
		method, path, _ := strings.Cut(key, " ")
		out.Routes = append(out.Routes, core.APIRoute{Method: method, Path: path, Group: "declared, never used", SignIn: "unknown"})
	}
	slices.SortFunc(out.Routes, func(a, b core.APIRoute) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Method, b.Method))
	})
	return out
}

// keepRoutes writes the list from time to time, so that a crash costs little.
func (f *Fortress) keepRoutes() {
	tick := time.NewTicker(saveRoutesEach)
	defer tick.Stop()
	for {
		select {
		case <-f.ctx.Done():
			return
		case <-tick.C:
			f.saveRoutes()
		}
	}
}

func (f *Fortress) saveRoutes() {
	if f.inventory == nil {
		return
	}
	if err := f.inventory.save(); err != nil {
		f.logger.Warn().Err(err).Msg("the list of API routes could not be saved")
	}
}
