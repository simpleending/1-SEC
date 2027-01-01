// Package githubcheck reads the settings of one GitHub repository with a fixed
// list of GET calls and finds dangerous ones. It changes nothing. What the token
// may not see is unknown, never a pass.
package githubcheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/filecheck"
)

// PublicAPI is the address for github.com.
const PublicAPI = "https://api.github.com"

const (
	oldKey     = 365 * 24 * time.Hour
	pageSize   = 100
	maxPages   = 10
	maxAnswer  = 8 << 20
	maxRequest = 20 * time.Second
	maxTime    = 2 * time.Minute
)

// Options of one run.
type Options struct {
	Repository string // owner/name
	API        string // empty for github.com, or https://HOST/api/v3 of GitHub Enterprise Server
	Token      string // can be empty: then GitHub shows only what is public
	HTTP       *http.Client
	Now        time.Time
}

var (
	ownerName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,99}$`)
	repoName  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	tokenText = regexp.MustCompile(`^[\x21-\x7e]+$`)

	errSignIn       = errors.New("GitHub does not accept this token (401)")
	errNotFound     = errors.New("it does not exist, or this token may not see it (404)")
	errNotProtected = errors.New("the branch is not protected")
	errPlan         = errors.New("the plan of this account does not have it for private repositories")
	errMoved        = errors.New("GitHub sends the call to another address, which is not followed; use the new name of the repository")
)

// The checks. None is high: each setting can have a harmless reason.
var rules = map[string]filecheck.Rule{}

func rule(id, severity, title, why, fix string) string {
	rules[id] = filecheck.Rule{ID: id, Severity: severity, Title: title, Why: why, Fix: fix}
	return id
}

var (
	unprotected = rule("github-branch-unprotected", filecheck.Medium, "The default branch has no protection",
		"Everybody with write rights, and every stolen token of theirs, can change or delete the code without a review.",
		"Add a ruleset for the default branch: require a pull request with one approval, and block force pushes and deletion.")
	noReview = rule("github-no-review", filecheck.Medium, "No review is needed for the default branch",
		"One stolen account is enough to change the code.",
		"Require a pull request with at least one approval in the ruleset or the branch protection.")
	forcePush = rule("github-force-push", filecheck.Medium, "Force pushes to the default branch are allowed",
		"A force push can remove code and its history, or hide a change.",
		"Turn on \"Block force pushes\" in the ruleset, or turn off \"Allow force pushes\" in the branch protection.")
	workflowWrite = rule("github-workflow-write", filecheck.Medium, "Workflows get write rights by default",
		"Each action in a workflow that names no rights can then change the code and the releases.",
		"Settings, Actions, General, Workflow permissions: choose read. Give write rights only in the workflow that needs them.")
	workflowApprove = rule("github-workflow-approve", filecheck.Medium, "Workflows may approve pull requests",
		"A workflow can then be the reviewer of a change that it made itself.",
		"Settings, Actions, General, Workflow permissions: do not allow GitHub Actions to create and approve pull requests.")
	keyWrite = rule("github-deploy-key-write", filecheck.Medium, "A deploy key can change the repository",
		"The key belongs to a computer, not to a person, and has no second factor.",
		"Replace it with a read-only key, or remove it if nobody knows what it is for.")
	keyOld = rule("github-deploy-key-old", filecheck.Low, "A deploy key is older than a year",
		"An old key can be in backups and on computers that nobody remembers.",
		"Remove the key if it is not used. Otherwise replace it with a new one.")
	hookTLS = rule("github-webhook-tls", filecheck.Medium, "A webhook sends without checked encryption",
		"Somebody on the way can read and change what GitHub sends.",
		"Use an https address and turn on SSL verification.")
	hookSecret = rule("github-webhook-secret", filecheck.Low, "A webhook has no secret",
		"The receiver cannot tell whether a message comes from GitHub.",
		"Set a secret, and let the receiver check the signature of each message.")
	secretScan = rule("github-secret-scanning", filecheck.Medium, "Secret scanning is off",
		"Nobody is told when a key or token is in the code.",
		"Settings, Advanced Security: turn on Secret Protection and push protection. Private repositories can need a paid plan.")
	pushProtect = rule("github-push-protection", filecheck.Medium, "Push protection for secrets is off",
		"A key gets into the history first and is found after that.",
		"Settings, Advanced Security: turn on push protection.")
	secondFactor = rule("github-org-second-factor", filecheck.Medium, "The organization does not require a second factor",
		"A stolen password alone can be enough for an account of a member.",
		"Organization settings, Authentication security: require two-factor authentication.")
	outsideAdmin = rule("github-outside-admin", filecheck.Medium, "Somebody outside the organization is an administrator",
		"This person can change the protection and the rights, and the rules for members do not apply.",
		"Give a lower role, or make the person a member.")
)

// Rules lists every check.
func Rules() []filecheck.Rule {
	var out []filecheck.Rule
	for _, r := range rules {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b filecheck.Rule) int { return strings.Compare(a.ID, b.ID) })
	return out
}

type checker struct {
	base, token string
	http        *http.Client
	ctx         context.Context
	now         time.Time
	path        string // /repos/owner/name
	report      *filecheck.Report
	low         bool // a project where no finding is more than low
}

type repository struct {
	Owner struct {
		Login, Type string
	}
	Private       *bool
	Archived      bool
	DefaultBranch string                             `json:"default_branch"`
	Security      map[string]struct{ Status string } `json:"security_and_analysis"`
}

// Run reads the repository and checks it.
func Run(ctx context.Context, o Options) (*filecheck.Report, error) {
	owner, name, ok := strings.Cut(o.Repository, "/")
	if !ok || !ownerName.MatchString(owner) || !repoName.MatchString(name) || name == "." || name == ".." {
		return nil, errors.New("name the repository as owner/name")
	}
	if o.API == "" {
		o.API = PublicAPI
	}
	base, err := url.Parse(o.API)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("the address of the GitHub API must be https://HOST or https://HOST/api/v3")
	}
	if o.Token != "" && !tokenText.MatchString(o.Token) {
		return nil, errors.New("the token has a space, a line break or another sign that no token has")
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	calls := core.NewAuthenticatedHTTPClient(maxRequest)
	if o.HTTP != nil {
		copied := *o.HTTP
		calls = &copied
	}
	calls.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer calls.CloseIdleConnections()
	ctx, stop := context.WithTimeout(ctx, maxTime)
	defer stop()

	c := &checker{base: strings.TrimRight(base.String(), "/"), token: o.Token, http: calls, ctx: ctx, now: o.Now,
		path: "/repos/" + owner + "/" + name, report: filecheck.NewGitHubReport(o.Repository)}
	var repo repository
	if err := c.get(c.path, nil, &repo); err != nil {
		return nil, fmt.Errorf("the repository %s: %w", o.Repository, err)
	}
	if repo.DefaultBranch == "" || repo.Private == nil {
		return nil, errors.New("the answer is not about a repository")
	}
	c.report.Read["repository"]++
	if c.low = repo.Archived; *repo.Private && !c.low {
		people, err := c.list("/collaborators", url.Values{"affiliation": {"all"}})
		c.low = err == nil && len(people) == 1
	}
	c.branch(repo.DefaultBranch)
	c.workflows()
	c.keys()
	c.hooks()
	c.secrets(&repo)
	if repo.Owner.Type == "Organization" {
		c.organization(owner)
	}
	if ctx.Err() != nil {
		return nil, errors.New("GitHub did not answer in time")
	}
	c.report.Sort()
	return c.report, nil
}

func (c *checker) add(id, status, resource, format string, a ...any) {
	r := rules[id]
	if c.low {
		r.Severity = filecheck.Low
	}
	c.report.Add(r, status, resource, fmt.Sprintf(format, a...))
}

func (c *checker) pass(id string) { c.add(id, filecheck.Pass, "", "") }
func (c *checker) unknown(id, resource string, err error) {
	c.add(id, filecheck.Unknown, resource, "%v", err)
}

type protection struct {
	Reviews *struct {
		Count *int `json:"required_approving_review_count"`
	} `json:"required_pull_request_reviews"`
	ForcePushes struct{ Enabled bool } `json:"allow_force_pushes"`
	Locked      struct{ Enabled bool } `json:"lock_branch"`
}

type branchRule struct {
	Type       string
	Parameters struct {
		Count int `json:"required_approving_review_count"`
	}
}

// branch joins the two ways to protect a branch: the strictest rule counts.
func (c *checker) branch(name string) {
	at, where := "/branches/"+url.PathEscape(name), "branch "+name
	var state struct{ Protected *bool }
	var classic *protection
	classicErr := c.get(c.path+at, nil, &state)
	if classicErr == nil && state.Protected == nil {
		classicErr = errors.New("the answer does not say whether the branch is protected")
	}
	known := classicErr == nil
	if known && *state.Protected {
		var p protection
		switch classicErr = c.get(c.path+at+"/protection", nil, &p); {
		case classicErr == nil:
			classic = &p
		case errors.Is(classicErr, errNotProtected), errors.Is(classicErr, errPlan):
			classicErr = nil // only a ruleset protects it
		}
	}
	var active []branchRule
	rows, rulesErr := c.list("/rules"+at, nil)
	if errors.Is(rulesErr, errPlan) {
		rulesErr = nil
	}
	for _, row := range rows {
		var r branchRule
		if err := json.Unmarshal(row, &r); err != nil {
			rulesErr = errors.New("a rule cannot be read")
			continue
		}
		active = append(active, r)
		c.report.Read["branch rule"]++
	}
	has := func(types ...string) bool {
		return slices.ContainsFunc(active, func(r branchRule) bool { return slices.Contains(types, r.Type) })
	}
	closed := has("update") || classic != nil && classic.Locked.Enabled // nobody can push
	reviewed := closed || classic != nil && classic.Reviews != nil && classic.Reviews.Count != nil && *classic.Reviews.Count > 0 ||
		slices.ContainsFunc(active, func(r branchRule) bool { return r.Type == "pull_request" && r.Parameters.Count > 0 })
	kept := closed || has("non_fast_forward") || classic != nil && !classic.ForcePushes.Enabled
	guarded := closed || classic != nil || known && *state.Protected && classicErr != nil ||
		has("pull_request", "non_fast_forward", "required_status_checks", "merge_queue", "workflows")

	open := errors.Join(classicErr, rulesErr)
	if open != nil { // one line
		open = errors.New(strings.ReplaceAll(open.Error(), "\n", "; "))
	}
	if !guarded {
		if open != nil {
			c.unknown(unprotected, where, open)
			return
		}
		c.add(unprotected, filecheck.Fail, where, "no branch protection and no ruleset: no review is needed, and a force push is possible")
		return
	}
	c.pass(unprotected)
	for _, one := range []struct {
		id, detail string
		good       bool
	}{
		{noReview, "no rule asks for an approval", reviewed},
		{forcePush, "no rule blocks a force push", kept},
	} {
		switch {
		case one.good:
			c.pass(one.id)
		case open != nil:
			c.unknown(one.id, where, open)
		default:
			c.add(one.id, filecheck.Fail, where, "%s", one.detail)
		}
	}
}

func (c *checker) workflows() {
	var s struct {
		Default string `json:"default_workflow_permissions"`
		Approve *bool  `json:"can_approve_pull_request_reviews"`
	}
	err := c.get(c.path+"/actions/permissions/workflow", nil, &s)
	if err == nil && (s.Default != "read" && s.Default != "write" || s.Approve == nil) {
		err = errors.New("the answer does not say it")
	}
	const where = "workflow permissions"
	if err != nil {
		c.unknown(workflowWrite, where, err)
		c.unknown(workflowApprove, where, err)
		return
	}
	if s.Default == "write" {
		c.add(workflowWrite, filecheck.Fail, where, "the default is read and write")
	} else {
		c.pass(workflowWrite)
	}
	if *s.Approve {
		c.add(workflowApprove, filecheck.Fail, where, "workflows can create and approve pull requests")
	} else {
		c.pass(workflowApprove)
	}
}

func (c *checker) keys() {
	rows, err := c.list("/keys", nil)
	if err != nil {
		c.unknown(keyWrite, "deploy keys", err)
		c.unknown(keyOld, "deploy keys", err)
		return
	}
	for _, row := range rows {
		var k struct {
			ID       int64
			Title    string
			Created  time.Time  `json:"created_at"`
			Used     *time.Time `json:"last_used"`
			ReadOnly *bool      `json:"read_only"`
			Enabled  *bool
		}
		err := json.Unmarshal(row, &k)
		where := fmt.Sprintf("deploy key %d %q", k.ID, k.Title)
		if err != nil || k.ReadOnly == nil || k.Created.IsZero() {
			err = errors.New("the answer about this key cannot be read")
			c.unknown(keyWrite, where, err)
			c.unknown(keyOld, where, err)
			continue
		}
		c.report.Read["deploy key"]++
		if k.Enabled != nil && !*k.Enabled {
			continue
		}
		if *k.ReadOnly {
			c.pass(keyWrite)
		} else {
			c.add(keyWrite, filecheck.Fail, where, "it has write rights")
		}
		if c.now.Sub(k.Created) <= oldKey {
			c.pass(keyOld)
			continue
		}
		used := "GitHub names no use"
		if k.Used != nil {
			used = "last used " + k.Used.Format(time.DateOnly)
		}
		c.add(keyOld, filecheck.Fail, where, "added %s, %s", k.Created.Format(time.DateOnly), used)
	}
}

func (c *checker) hooks() {
	rows, err := c.list("/hooks", nil)
	if err != nil {
		c.unknown(hookTLS, "webhooks", err)
		c.unknown(hookSecret, "webhooks", err)
		return
	}
	for _, row := range rows {
		var h struct {
			ID     int64
			Active bool
			Config struct {
				URL      string
				Insecure any `json:"insecure_ssl"` // a text or a number
				Secret   string
			}
		}
		err := json.Unmarshal(row, &h)
		to, wrong := url.Parse(h.Config.URL)
		if err != nil || wrong != nil || to.Host == "" {
			err = errors.New("the answer about this webhook cannot be read")
			c.unknown(hookTLS, fmt.Sprintf("webhook %d", h.ID), err)
			c.unknown(hookSecret, fmt.Sprintf("webhook %d", h.ID), err)
			continue
		}
		c.report.Read["webhook"]++
		if !h.Active {
			continue
		}
		// The rest of the address can be a secret itself.
		where := fmt.Sprintf("webhook %d to %s", h.ID, to.Hostname())
		switch insecure := fmt.Sprint(h.Config.Insecure); {
		case !strings.EqualFold(to.Scheme, "https"):
			c.add(hookTLS, filecheck.Fail, where, "the address starts with %s", to.Scheme)
		case insecure != "0" && h.Config.Insecure != nil:
			c.add(hookTLS, filecheck.Fail, where, "the certificate of the receiver is not checked")
		default:
			c.pass(hookTLS)
		}
		if h.Config.Secret == "" {
			c.add(hookSecret, filecheck.Fail, where, "no secret is set")
		} else {
			c.pass(hookSecret)
		}
	}
}

func (c *checker) secrets(repo *repository) {
	hidden := errors.New("this token may not see the security settings")
	const where = "security settings"
	low := c.low
	defer func() { c.low = low }()
	c.low = c.low || *repo.Private // it can need a paid plan there
	switch repo.Security["secret_scanning"].Status {
	case "enabled":
		c.pass(secretScan)
	case "disabled":
		c.add(secretScan, filecheck.Fail, where, "secret scanning is off, so push protection is off too")
		return
	default:
		c.unknown(secretScan, where, hidden)
	}
	switch repo.Security["secret_scanning_push_protection"].Status {
	case "enabled":
		c.pass(pushProtect)
	case "disabled":
		c.add(pushProtect, filecheck.Fail, where, "push protection is off")
	default:
		c.unknown(pushProtect, where, hidden)
	}
}

func (c *checker) organization(name string) {
	where := "organization " + name
	var org struct {
		Required *bool `json:"two_factor_requirement_enabled"`
	}
	switch err := c.get("/orgs/"+name, nil, &org); {
	case err != nil:
		c.unknown(secondFactor, where, err)
	case org.Required == nil:
		c.unknown(secondFactor, where, errors.New("only a token of an owner of the organization can see it"))
	case *org.Required:
		c.pass(secondFactor)
	default:
		c.report.Add(rules[secondFactor], filecheck.Fail, where, "members can sign in with a password alone")
	}

	people, err := c.list("/collaborators", url.Values{"affiliation": {"outside"}})
	if err != nil {
		c.unknown(outsideAdmin, "outside collaborators", err)
		return
	}
	for _, row := range people {
		var p struct {
			Login       string
			Permissions *struct{ Admin bool }
		}
		if json.Unmarshal(row, &p) != nil || p.Permissions == nil {
			c.unknown(outsideAdmin, "outside collaborator "+p.Login, errors.New("the answer does not name the rights"))
			continue
		}
		c.report.Read["outside collaborator"]++
		if p.Permissions.Admin {
			c.add(outsideAdmin, filecheck.Fail, "outside collaborator "+p.Login, "has administrator rights")
		} else {
			c.pass(outsideAdmin)
		}
	}
}

// list reads all pages below the repository.
func (c *checker) list(path string, query url.Values) ([]json.RawMessage, error) {
	all := []json.RawMessage{}
	if query == nil {
		query = url.Values{}
	}
	query.Set("per_page", strconv.Itoa(pageSize))
	for page := 1; page <= maxPages; page++ {
		query.Set("page", strconv.Itoa(page))
		var rows []json.RawMessage
		if err := c.get(c.path+path, query, &rows); err != nil {
			return nil, err
		}
		if all = append(all, rows...); len(rows) < pageSize {
			return all, nil
		}
	}
	return nil, fmt.Errorf("there are more than %d, which is the limit", maxPages*pageSize)
}

// get makes one call. An error never has the token or the text that the server sent.
func (c *checker) get(path string, query url.Values, into any) error {
	address := c.base + path
	if query != nil {
		address += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, address, nil)
	if err != nil {
		return errors.New("the address cannot be used")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "1sec")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var out *url.Error
		if errors.As(err, &out) {
			err = out.Err
		}
		return fmt.Errorf("no answer from GitHub: %w", err)
	}
	defer resp.Body.Close()
	body, err := core.ReadBoundedResponse(resp.Body, maxAnswer)
	if err != nil {
		return fmt.Errorf("the answer broke off or is larger than %d MiB", maxAnswer>>20)
	}
	code := resp.StatusCode
	if code == http.StatusOK {
		if json.Unmarshal(body, into) != nil {
			return errors.New("the answer has another form than expected")
		}
		return nil
	}
	var refusal struct{ Message string }
	_ = json.Unmarshal(body, &refusal)
	switch {
	case code == http.StatusUnauthorized:
		return errSignIn
	case code == http.StatusTooManyRequests, code == http.StatusForbidden && (resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != ""):
		return fmt.Errorf("the limit of calls to GitHub is reached (%d); try again later", code)
	case code == http.StatusForbidden && strings.HasPrefix(refusal.Message, "Upgrade to GitHub"):
		return errPlan
	case code == http.StatusForbidden:
		return errors.New("this token may not read it (403)")
	case code == http.StatusNotFound && refusal.Message == "Branch not protected":
		return errNotProtected
	case code == http.StatusNotFound:
		return errNotFound
	case code >= 300 && code < 400:
		return errMoved
	}
	return fmt.Errorf("GitHub answers with %d", code)
}
