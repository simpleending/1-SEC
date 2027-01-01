package supplychain

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
	"gopkg.in/yaml.v3"
)

// WorkflowIssue is one weak place in a GitHub Actions file.
type WorkflowIssue struct {
	Kind     string        `json:"kind"`
	Severity core.Severity `json:"-"`
	Line     int           `json:"line"`
	Text     string        `json:"text"`
}

const (
	maxWorkflowBytes  = 1 << 20
	maxWorkflowNodes  = 50000
	maxWorkflowIssues = 200
)

var (
	errNotWorkflow  = errors.New("not a GitHub Actions file")
	actionUse       = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)/([A-Za-z0-9._-]+)((?:/[^@\s]+)?)@(\S+)$`)
	fullCommit      = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	versionTag      = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*([-+.][0-9A-Za-z.+-]+)?$`)
	imageDigestEnd  = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	ownPullRequests = regexp.MustCompile(`github\.event\.pull_request\.head\.repo\.(full_name\s*==\s*github\.repository\b|fork\s*==\s*false\b)|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name\b|!\s*github\.event\.pull_request\.head\.repo\.fork\b`)
	otherEvents     = regexp.MustCompile(`github\.event_name\s*(!=\s*'pull_request'|==\s*'(push|schedule|workflow_dispatch|merge_group)')\s*\|\|`)
	actionOwner     = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}[A-Za-z0-9])?$`)
)

// ReviewWorkflow reads one GitHub Actions file and lists what can change under
// the project or gives a build more rights than it needs. Actions of the
// trusted owners are not listed. An error means that the file was not checked.
func ReviewWorkflow(text string, trusted []string) ([]WorkflowIssue, error) {
	if len(text) > maxWorkflowBytes {
		return nil, errors.New("the workflow file is too large")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, errors.New("the workflow file is not valid YAML")
	}
	r := &workflowReview{trusted: trusted}
	root := r.resolve(&doc)
	if root != nil && root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = r.resolve(root.Content[0])
	}
	jobs, runs := r.field(root, "jobs"), r.field(root, "runs")
	if jobs == nil && runs == nil {
		return nil, errNotWorkflow
	}
	r.steps(r.field(runs, "steps")) // an action made of steps
	if image := r.field(runs, "image"); image != nil && strings.HasPrefix(image.Value, "docker://") {
		r.image(image)
	}
	if jobs != nil {
		r.jobs(root, jobs)
	}
	if r.nodes > maxWorkflowNodes {
		return nil, errors.New("the workflow file is too deeply repeated")
	}
	slices.SortStableFunc(r.issues, func(a, b WorkflowIssue) int {
		return cmp.Or(int(b.Severity)-int(a.Severity), a.Line-b.Line)
	})
	return slices.Compact(r.issues), nil
}

// ReviewBuildFile lists the weak places of a GitHub Actions file together with
// commands that strangers can change.
func ReviewBuildFile(text string, trusted []string) ([]WorkflowIssue, error) {
	issues, err := ReviewWorkflow(text, trusted)
	if err != nil {
		return nil, err
	}
	if severity, title, why, line := strangersInBuild(text); title != "" {
		at := 1
		if i := strings.Index(text, line); line != "" && i >= 0 {
			at += strings.Count(text[:i], "\n")
		}
		issues = append([]WorkflowIssue{{"workflow_script_injection", severity, at, "the file " + why}}, issues...)
	}
	return issues, nil
}

// IsWorkflowOwner says whether a text can be the name of a GitHub owner.
func IsWorkflowOwner(name string) bool { return actionOwner.MatchString(name) }

// ErrNotWorkflow marks a YAML file that no GitHub build reads.
var ErrNotWorkflow = errNotWorkflow

type workflowReview struct {
	trusted []string
	issues  []WorkflowIssue
	nodes   int
}

func (r *workflowReview) add(kind string, severity core.Severity, at *yaml.Node, format string, args ...any) {
	if len(r.issues) < maxWorkflowIssues {
		r.issues = append(r.issues, WorkflowIssue{kind, severity, at.Line, fmt.Sprintf(format, args...)})
	}
}

// resolve follows an alias. Every node is counted, so that aliases inside
// aliases cannot grow without end.
func (r *workflowReview) resolve(n *yaml.Node) *yaml.Node {
	r.nodes++
	if r.nodes > maxWorkflowNodes {
		return nil
	}
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

func (r *workflowReview) field(n *yaml.Node, name string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == name {
			return r.resolve(n.Content[i+1])
		}
	}
	return nil
}

// words returns the names in "a", "[a, b]" or "{a: ...}".
func (r *workflowReview) words(n *yaml.Node) (out []string) {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return []string{n.Value}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if item = r.resolve(item); item != nil {
				out = append(out, item.Value)
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			out = append(out, n.Content[i].Value)
		}
	}
	return out
}

func (r *workflowReview) jobs(root, jobs *yaml.Node) {
	outside := slices.Contains(r.words(r.field(root, "on")), "pull_request")
	top := r.field(root, "permissions")
	r.rights(top)
	if jobs.Kind != yaml.MappingNode {
		return
	}
	var unset *yaml.Node
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		job := r.resolve(jobs.Content[i+1])
		if job == nil || job.Kind != yaml.MappingNode {
			continue
		}
		own := r.field(job, "permissions")
		r.rights(own)
		if top == nil && own == nil && unset == nil {
			unset = jobs.Content[i]
		}
		if uses := r.field(job, "uses"); uses != nil {
			r.use(uses, true)
			if given := r.field(job, "secrets"); given != nil && given.Value == "inherit" && !strings.HasPrefix(uses.Value, "./") && !r.trusts(uses.Value) {
				r.add("secrets_inherit", core.SeverityMedium, given, "all secrets of this project are passed to %s", truncate(uses.Value, 120))
			}
		}
		runner := r.field(job, "runs-on")
		labels := r.words(runner)
		if runner != nil && runner.Kind == yaml.MappingNode {
			labels = r.words(r.field(runner, "labels"))
		}
		condition := r.field(job, "if")
		if outside && slices.ContainsFunc(labels, func(s string) bool { return strings.EqualFold(s, "self-hosted") }) &&
			!ownCodeOnly(condition) {
			r.add("own_runner_outside_code", core.SeverityMedium, runner, "pull requests run on your own computer (self-hosted). In a public project anybody can send one")
		}
		r.steps(r.field(job, "steps"))
	}
	if unset != nil {
		r.add("rights_not_set", core.SeverityLow, unset, "no permissions are set, so the token gets the rights that the project settings give. Add \"permissions: contents: read\"")
	}
}

// ownCodeOnly says that a job skips pull requests from copies of the project.
// Any other "or" in the condition could let them in again.
func ownCodeOnly(condition *yaml.Node) bool {
	if condition == nil {
		return false
	}
	text := otherEvents.ReplaceAllString(condition.Value, "")
	return ownPullRequests.MatchString(text) && !strings.Contains(text, "||")
}

func (r *workflowReview) rights(n *yaml.Node) {
	if n != nil && n.Kind == yaml.ScalarNode && n.Value == "write-all" {
		r.add("rights_write_all", core.SeverityMedium, n, "the token may write everywhere in the project (permissions: write-all)")
	}
}

func (r *workflowReview) steps(list *yaml.Node) {
	if list == nil || list.Kind != yaml.SequenceNode {
		return
	}
	for _, step := range list.Content {
		if uses := r.field(r.resolve(step), "uses"); uses != nil {
			r.use(uses, false)
		}
	}
}

func (r *workflowReview) trusts(use string) bool {
	owner, _, _ := strings.Cut(use, "/")
	return slices.ContainsFunc(r.trusted, func(t string) bool { return strings.EqualFold(t, owner) })
}

func (r *workflowReview) use(n *yaml.Node, workflow bool) {
	name := strings.TrimSpace(n.Value)
	switch {
	case name == "", strings.HasPrefix(name, "./"):
		return // the project's own files
	case strings.HasPrefix(name, "docker://"):
		r.image(n)
		return
	}
	m := actionUse.FindStringSubmatch(name)
	if m == nil {
		r.add("action_unreadable", core.SeverityLow, n, "%q is not a usual action name, so it was not checked", truncate(name, 120))
		return
	}
	if r.trusts(name) || fullCommit.MatchString(m[4]) {
		return
	}
	// GitHub runs its own actions with every build, so their tags are no extra
	// party to trust.
	maker := strings.EqualFold(m[1], "actions") || strings.EqualFold(m[1], "github")
	what := "action"
	if workflow {
		what = "workflow"
	}
	switch tag := versionTag.MatchString(m[4]); {
	case tag && maker:
	case tag:
		r.add("action_by_tag", core.SeverityLow, n, "%s %s is fixed by a tag, which its owner can move. Use the full commit", what, truncate(name, 120))
	case maker:
		r.add("action_by_branch", core.SeverityLow, n, "%s %s follows a branch. Use the full commit", what, truncate(name, 120))
	default:
		r.add("action_by_branch", core.SeverityMedium, n, "%s %s follows a branch or a moving name: every change there runs in your build at once. Use the full commit", what, truncate(name, 120))
	}
}

func (r *workflowReview) image(n *yaml.Node) {
	name := strings.TrimPrefix(strings.TrimSpace(n.Value), "docker://")
	if !imageDigestEnd.MatchString(name) {
		r.add("image_by_tag", core.SeverityLow, n, "container image %s has no digest, so it can change. Add @sha256:...", truncate(name, 120))
	}
}

// checkWorkflowRights raises one alert for one file with a list of its weak
// places. The same list again raises nothing.
func (s *Sentinel) checkWorkflowRights(event *core.SecurityEvent, pipeline, config string) {
	issues, err := ReviewWorkflow(config, s.trustedActions)
	if err != nil || len(issues) == 0 {
		return // other build systems have other files
	}
	var list []string
	for _, issue := range issues {
		list = append(list, fmt.Sprintf("line %d: %s", issue.Line, issue.Text))
	}
	key := fmt.Sprintf("%s\x00%x", pipeline, sha256.Sum256([]byte(strings.Join(list, "\n"))))
	if known, _ := s.reviewed.ContainsOrAdd(key, true); known {
		return
	}
	more := ""
	if len(list) > 8 {
		more = fmt.Sprintf(" And %d more.", len(list)-8)
		list = list[:8]
	}
	s.raiseAlert(event, issues[0].Severity, "Build File Gives Away More Than It Needs",
		fmt.Sprintf("Pipeline %q: %s.%s Nothing here shows an attack. MITRE ATT&CK T1195.002.", pipeline, strings.Join(list, "; "), more),
		"workflow_weak_settings")
}
