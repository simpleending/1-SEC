package filecheck

// NewGitHubReport starts the report about the settings of a GitHub repository.
// Another package does the checks.
func NewGitHubReport(repository string) *Report {
	r := newScan().report
	r.GitHub = repository
	return r
}

// Add counts one result, and keeps it unless it is a pass.
func (r *Report) Add(rule Rule, status, resource, detail string) {
	counts := r.Checks[rule.ID]
	for _, c := range []*Counts{&counts, &r.Summary} {
		switch status {
		case Pass:
			c.Pass++
		case Fail:
			c.Fail++
		default:
			c.Unknown++
		}
	}
	r.Checks[rule.ID] = counts
	switch {
	case status == Pass:
	case len(r.Findings) >= maxFindings:
		r.Dropped++
	default:
		r.Findings = append(r.Findings, Finding{Check: rule.ID, Status: status, Severity: rule.Severity, Title: rule.Title,
			Resource: clip(resource, 200), Detail: clip(detail, 400), Why: rule.Why, Fix: rule.Fix})
	}
}

// Sort puts the worst first.
func (r *Report) Sort() { sortFindings(r.Findings) }
