package injection

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestStatementsAndSentences(t *testing.T) {
	s := New()
	s.patterns = compilePatterns()
	for text, want := range map[string]core.Severity{
		"id=1 union select a,b from c":              core.SeverityHigh,
		"x' union/**/select 1":                      core.SeverityHigh,
		"abc union all select secret from t":        core.SeverityHigh,
		"abc union select password from users":      core.SeverityHigh,
		"abc union select null,null":                core.SeverityHigh,
		"abc union select":                          core.SeverityHigh,
		"id=(1)UNION%20SELECT%20@@version":          core.SeverityHigh,
		"id=1%20union%20distinct%20select%20a":      core.SeverityHigh,
		"q=credit+union+select+committee+report":    core.SeverityInfo,
		"credit union select committee, march 2024": core.SeverityInfo,
		`O%27Brien+%22drop+table%22+furniture`:      core.SeverityInfo,
		`<script src="a.js">`:                       core.SeverityHigh,
		`&lt;script src="a.js"&gt;&lt;/script&gt;`:  core.SeverityLow,
		`&lt;b&gt; %3Cscript%3E`:                    core.SeverityHigh,
	} {
		worst := core.SeverityInfo
		for _, d := range s.AnalyzeInput(text, "query") {
			worst = max(worst, d.Severity)
		}
		if worst != want {
			t.Errorf("%q: got %v, want %v", text, worst, want)
		}
	}
}
