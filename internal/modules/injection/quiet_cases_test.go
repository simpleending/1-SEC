package injection

import (
	"testing"

	"github.com/1sec-project/1sec/internal/core"
)

func TestShownAsCodeInAnArticle(t *testing.T) {
	s := New()
	s.patterns = compilePatterns()
	save := func(body, role, path string) bool {
		e := core.NewSecurityEvent("test", "http_request", core.SeverityInfo, "")
		e.Details["method"], e.Details["path"], e.Details["status_code"] = "POST", path, 201
		e.Details["user_id"], e.Details["user_role"] = "writer-1", role
		return s.shownAsCode(e, "body", body, map[string]bool{"sqli": true})
	}
	const sample = `{"content":"<p>Test input: <code>' OR 1=1 --</code></p>"}`
	if !save(sample, "editor", "/wp-json/wp/v2/posts") {
		t.Error("a tutorial was not recognised")
	}
	for name, got := range map[string]bool{
		"a visitor":          save(sample, "customer", "/wp-json/wp/v2/posts"),
		"a login form":       save(sample, "editor", "/api/login"),
		"outside the sample": save(`{"content":"<code>x</code>' OR 1=1 --"}`, "editor", "/api/articles"),
		"a tag in the block": save(`{"content":"<code><script>alert(1)</script></code>"}`, "editor", "/api/articles"),
	} {
		if got {
			t.Errorf("%s was treated as a code sample", name)
		}
	}
}
