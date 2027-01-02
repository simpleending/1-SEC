package exposure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Registries asks the public registries when a release came out. Hostile releases
// are mostly found and taken down within days, so waiting a few days before using a
// release avoids most of them. The registries learn the names and versions, as they
// do when a package manager installs them. So only an option that is off by default
// may ask.
type Registries struct {
	npm, pypi, gems, crates, nuget, maven string
	now                                   func() time.Time
	client                                *http.Client
	pause                                 time.Duration // before a second request

	parents answers // descriptions that several Java packages share
}

// answers keeps small files, so that they are fetched once.
type answers struct {
	mu   sync.Mutex
	kept map[string][]byte
}

func (a *answers) load(key string, fetch func() ([]byte, error)) ([]byte, error) {
	a.mu.Lock()
	data, ok := a.kept[key]
	a.mu.Unlock()
	if ok {
		return data, nil
	}
	data, err := fetch()
	if err == nil && len(data) <= 256<<10 {
		a.mu.Lock()
		if a.kept == nil {
			a.kept = map[string][]byte{}
		}
		if len(a.kept) < 2000 {
			a.kept[key] = data
		}
		a.mu.Unlock()
	}
	return data, err
}

const (
	releaseWorkers  = 6
	maxReleaseText  = 256 << 20 // all versions of a large npm package with their descriptions
	maxReleaseShort = 16 << 20
	maxReleaseFails = 20 // in a row; then a registry is not asked any more
)

// NewRegistries asks nobody yet.
func NewRegistries() *Registries {
	return &Registries{npm: "https://registry.npmjs.org", pypi: "https://pypi.org", gems: "https://rubygems.org",
		crates: "https://static.crates.io", nuget: "https://api.nuget.org", maven: "https://repo1.maven.org", now: time.Now, pause: 5 * time.Second, client: &http.Client{
			Timeout: 2 * time.Minute,
			CheckRedirect: func(next *http.Request, before []*http.Request) error {
				if len(before) > 3 || next.URL.Scheme != "https" || next.URL.Host != before[0].URL.Host {
					return errors.New("the server sent the request somewhere else")
				}
				return nil
			},
		}}
}

// YoungRelease is a release that is younger than wanted.
type YoungRelease struct {
	Scope     string    `json:"ecosystem"`
	Name      string    `json:"package"`
	Version   string    `json:"version"`
	Published time.Time `json:"published_at"`
	Files     []string  `json:"files"`
	Dev       bool      `json:"dev,omitempty"`
}

var (
	npmName        = regexp.MustCompile(`^(?:@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~_-][A-Za-z0-9._~()'!*-]*$`)
	gemName        = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	releaseVersion = regexp.MustCompile(`^[0-9][0-9A-Za-z.+!_-]*$`)
	errNoRelease   = errors.New("is not in the public registry")
)

// YoungReleases lists the packages whose release is younger than age. What a
// registry does not answer, and what comes from elsewhere, is not checked.
func (p *Project) YoungReleases(ctx context.Context, r *Registries, age time.Duration) []YoungRelease {
	limit := r.now().Add(-age)
	ask := []int{}
	elsewhere, other := 0, map[string]bool{}
	for i := range p.Packages {
		switch pkg := &p.Packages[i]; {
		case osFamily(family(pkg.Scope)):
			// A distribution looks at its packages before it gives them out.
		case pkg.Scope != "npm" && pkg.Scope != "pypi" && pkg.Scope != "rubygems":
			other[EcosystemName(pkg.Scope)] = true
		case pkg.Registry != "":
			elsewhere++
		default:
			ask = append(ask, i)
		}
	}
	times, errs := eachRelease(p, ask, func(pkg *Package) (time.Time, error) { return r.published(ctx, pkg.Component, limit) })
	out := []YoungRelease{}
	for n, at := range times {
		if pkg := &p.Packages[ask[n]]; errs[n] == nil && at.After(limit) {
			out = append(out, YoungRelease{pkg.Scope, pkg.Name, pkg.Version, at.UTC(), pkg.Files, pkg.Dev})
		}
	}
	slices.SortStableFunc(out, func(a, b YoungRelease) int { return b.Published.Compare(a.Published) })
	p.noteFailures("the age", ask, errs)
	if elsewhere > 0 {
		p.unchecked("", "the age of %d releases is not known, because they come from a registry of your own, which is not asked", elsewhere)
	}
	if len(other) > 0 {
		p.unchecked("", "the age of packages is only looked up for npm, PyPI and RubyGems, not for %s", strings.Join(slices.Sorted(maps.Keys(other)), ", "))
	}
	return out
}

// eachRelease asks for several packages at the same time. A registry that gives no
// answer too often is not asked any more.
func eachRelease[T any](p *Project, ask []int, question func(*Package) (T, error)) ([]T, []error) {
	out, errs, fails := make([]T, len(ask)), make([]error, len(ask)), map[string]int{}
	var mu sync.Mutex
	var group sync.WaitGroup
	next := make(chan int)
	for range min(releaseWorkers, len(ask)) {
		group.Go(func() {
			for n := range next {
				pkg := &p.Packages[ask[n]]
				mu.Lock()
				down := fails[pkg.Scope] >= maxReleaseFails
				mu.Unlock()
				if down {
					errs[n] = errors.New("gave no answer too often")
					continue
				}
				out[n], errs[n] = question(pkg)
				mu.Lock()
				if errs[n] == nil || errors.Is(errs[n], errNoRelease) {
					fails[pkg.Scope] = 0
				} else {
					fails[pkg.Scope]++
				}
				mu.Unlock()
			}
		})
	}
	for n := range ask {
		next <- n
	}
	close(next)
	group.Wait()
	return out, errs
}

// noteFailures says for which packages a registry did not give what was asked.
func (p *Project) noteFailures(what string, ask []int, errs []error) {
	missing, failed := []string{}, map[string][]string{}
	for n, err := range errs {
		pkg := &p.Packages[ask[n]]
		name := EcosystemName(pkg.Scope) + " " + pkg.Name + " " + pkg.Version
		if errors.Is(err, errNoRelease) {
			missing = append(missing, name)
		} else if err != nil {
			failed[err.Error()] = append(failed[err.Error()], name)
		}
	}
	some := func(names []string) string {
		if len(names) > 5 {
			return fmt.Sprintf("%s and %d more", strings.Join(names[:5], ", "), len(names)-5)
		}
		return strings.Join(names, ", ")
	}
	if len(missing) > 0 {
		p.unchecked("", "%s of %d releases is not known, because the public registry does not have them. They are private, or they were taken down: %s", what, len(missing), some(missing))
	}
	for _, why := range slices.Sorted(maps.Keys(failed)) {
		p.unchecked("", "%s of %d releases is not known (%s): %s", what, len(failed[why]), why, some(failed[why]))
	}
}

// published gives the time of a release. For one that is older than limit, it
// can also be a later time that is still older than limit.
func (r *Registries) published(ctx context.Context, c Component, limit time.Time) (time.Time, error) {
	if !releaseVersion.MatchString(c.Version) || len(c.Name) > 214 || len(c.Version) > 256 {
		return time.Time{}, errors.New("its name or version is unusual")
	}
	version := url.PathEscape(c.Version)
	switch c.Scope {
	case "npm":
		if !npmName.MatchString(c.Name) {
			return time.Time{}, errors.New("its name or version is unusual")
		}
		return r.npmPublished(ctx, c, limit)
	case "pypi":
		if !gemName.MatchString(c.Name) {
			return time.Time{}, errors.New("its name or version is unusual")
		}
		var doc struct {
			Files []struct {
				At time.Time `json:"upload_time_iso_8601"`
			} `json:"urls"`
		}
		err := r.short(ctx, r.pypi+"/pypi/"+c.Name+"/"+version+"/json", &doc)
		var last time.Time
		for _, f := range doc.Files { // a file can be added to an old release
			if f.At.After(last) {
				last = f.At
			}
		}
		return known(last, err)
	}
	if !gemName.MatchString(c.Name) {
		return time.Time{}, errors.New("its name or version is unusual")
	}
	var doc struct {
		At time.Time `json:"created_at"`
	}
	err := r.short(ctx, r.gems+"/api/v2/rubygems/"+c.Name+"/versions/"+version+".json", &doc)
	return known(doc.At, err)
}

func known(at time.Time, err error) (time.Time, error) {
	if err == nil && at.IsZero() {
		err = errors.New("the registry names no time")
	}
	return at, err
}

// npmPublished first asks only for the date of the packed file, which takes a
// few bytes. It is never earlier than the release. npm names the exact time only
// in the list of all versions, which can have many megabytes.
func (r *Registries) npmPublished(ctx context.Context, c Component, limit time.Time) (time.Time, error) {
	_, base, scoped := strings.Cut(c.Name, "/")
	if !scoped {
		base = c.Name
	}
	version, _, _ := strings.Cut(c.Version, "+") // npm leaves the build part out
	answer, err := r.ask(ctx, http.MethodHead, r.npm+"/"+c.Name+"/-/"+url.PathEscape(base+"-"+version+".tgz"))
	if err != nil {
		if errors.Is(err, errNoRelease) || ctx.Err() != nil {
			return time.Time{}, err
		}
	} else {
		_ = answer.Body.Close()
		if at, err := http.ParseTime(answer.Header.Get("Last-Modified")); err == nil && !at.After(limit) {
			return at, nil
		}
	}
	answer, err = r.ask(ctx, http.MethodGet, r.npm+"/"+strings.Replace(c.Name, "/", "%2f", 1))
	if err != nil {
		return time.Time{}, err
	}
	defer answer.Body.Close()
	times, err := topLevel(io.LimitReader(answer.Body, maxReleaseText), "time")
	if err != nil {
		return time.Time{}, err
	}
	var at time.Time
	if raw, ok := times[version]; ok {
		_ = json.Unmarshal(raw, &at)
	}
	return known(at, nil)
}

// topLevel reads one object of a large JSON document without keeping the rest.
func topLevel(r io.Reader, key string) (map[string]json.RawMessage, error) {
	broken := errors.New("the answer of the registry cannot be read")
	d := json.NewDecoder(r)
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, broken
	}
	for d.More() {
		name, err := d.Token()
		if err != nil {
			return nil, broken
		}
		if name == key {
			var out map[string]json.RawMessage
			if d.Decode(&out) != nil {
				return nil, broken
			}
			return out, nil
		}
		for depth := 0; ; { // one value
			t, err := d.Token()
			if err != nil {
				return nil, broken
			}
			if t == json.Delim('{') || t == json.Delim('[') {
				depth++
			} else if t == json.Delim('}') || t == json.Delim(']') {
				depth--
			}
			if depth == 0 {
				break
			}
		}
	}
	return nil, errors.New("the registry names no time")
}

func (r *Registries) short(ctx context.Context, address string, into any) error {
	answer, err := r.ask(ctx, http.MethodGet, address)
	if err != nil {
		return err
	}
	defer answer.Body.Close()
	if json.NewDecoder(io.LimitReader(answer.Body, maxReleaseShort)).Decode(into) != nil {
		return errors.New("the answer of the registry cannot be read")
	}
	return nil
}

// ask sends one request, and a second one if the registry wants a pause or fails.
// The servers of NuGet sometimes answer "not modified" although nobody asked that.
func (r *Registries) ask(ctx context.Context, method, address string) (*http.Response, error) {
	for try := 0; ; try++ {
		request, err := http.NewRequestWithContext(ctx, method, address, nil)
		if err != nil {
			return nil, errors.New("its name or version is unusual")
		}
		request.Header.Set("User-Agent", "1sec")
		answer, err := r.client.Do(request)
		if ctx.Err() != nil {
			return nil, errors.New("the time was over")
		}
		if err != nil {
			return nil, errors.New("the registry gave no answer")
		}
		if answer.StatusCode == http.StatusOK {
			return answer, nil
		}
		_ = answer.Body.Close()
		switch {
		case answer.StatusCode == http.StatusNotFound || answer.StatusCode == http.StatusGone:
			return nil, errNoRelease
		case try == 0 && (answer.StatusCode == http.StatusTooManyRequests || answer.StatusCode == http.StatusNotModified || answer.StatusCode >= 500):
			select {
			case <-ctx.Done():
			case <-time.After(r.pause):
			}
		default:
			return nil, fmt.Errorf("the registry answered %d", answer.StatusCode)
		}
	}
}
