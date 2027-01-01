package filecheck

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// slow is higher with the race detector. Then the files are smaller, and the test
// without it has to find the work that grows too fast.
var slow = 1

// Small files must not keep a build busy. The bound is wide, so that a slow
// computer passes. Work that grows with the square of the size takes minutes here.
func TestSmallFilesAreFast(t *testing.T) {
	many := func(n int, format string) string {
		var s strings.Builder
		for i := range n {
			fmt.Fprintf(&s, format, i)
		}
		return s.String()
	}
	pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n"
	skips := many(1000/slow, "# 1sec:skip k8s-privileged accepted for now %d\n")
	for name, f := range map[string][2]string{
		"volumes":       {"a.yaml", pod + "  containers: [{name: a, image: 'a:1'}]\n  volumes:\n" + many(20_000/slow, "  - {name: a, hostPath: {path: /data/%d}}\n")},
		"capabilities":  {"a.yaml", pod + "  containers:\n  - name: a\n    securityContext: {capabilities: {add: [" + many(25_000/slow, "C%d, ") + "]}}\n"},
		"skips":         {"a.yaml", skips + pod + "  containers:\n" + many(10_000/slow, "  - {name: a%d, image: 'a:1'}\n")},
		"documents":     {"a.yaml", strings.Repeat("---\n", 100_000/slow)},
		"broken":        {"a.yaml", strings.Repeat("---\na: {\n", 100_000/slow)},
		"roles":         {"a.yaml", "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: r}\nrules:\n" + many(10_000/slow, "- {apiGroups: [''], resources: [a%d], verbs: [get]}\n")},
		"bound names":   {"a.yaml", "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: r}\nrules:\n- {apiGroups: ['*'], resources: [clusterroles], verbs: [bind], resourceNames: [" + many(25_000/slow, "a%d, ") + "]}\n"},
		"actions":       {"a.template", "AWSTemplateFormatVersion: x\nResources:\n  R:\n    Type: AWS::IAM::ManagedPolicy\n    Properties:\n      PolicyDocument:\n        Statement:\n        - {Effect: Allow, Resource: '*', Action: [" + many(25_000/slow, "'s3:*a%d*', ") + "]}\n"},
		"downloads":     {"Dockerfile", "FROM a:1\nRUN " + strings.Repeat("curl x ", 100_000/slow)},
		"rights":        {"Dockerfile", "FROM a:1\nRUN " + strings.Repeat("chmod -R -x ", 75_000/slow)},
		"here-docs":     {"Dockerfile", "FROM a:1\nRUN " + strings.Repeat("<<A ", 100_000/slow)},
		"here-doc ends": {"Dockerfile", "FROM a:1\n" + strings.Repeat("RUN <<A <<B\nA\nB\n", 4000/slow)},
		"growth":        {"Dockerfile", "FROM a:1\nARG A0=aaaaaaaaaa\n" + many(4000/slow, "ARG A%[1]d=$A0$A%[1]d$A%[1]d${A0}${A%[1]d}\n") + strings.Repeat("ENV B=$B$B$B$A0$A0\n", 900/slow)},
		"variables":     {"Dockerfile", "FROM a:1\nARG A=abc\nENV B=" + strings.Repeat("$A", 300_000/slow)},
		"open braces":   {"Dockerfile", "FROM a:1\nENV B=" + strings.Repeat("${A:-", 150_000/slow)},
		"closed braces": {"Dockerfile", "FROM a:1\nENV B=" + strings.Repeat("${A:-", 75_000/slow) + strings.Repeat("}", 75_000/slow)},
		"stages":        {"Dockerfile", strings.Repeat("FROM a AS a\n", 4900/slow)},
		"settings":      {"Dockerfile", "FROM a:1\nENV " + many(50_000/slow, "A%d=b ")},
		"assignments":   {"Dockerfile", "FROM a:1\nRUN " + strings.Repeat("A_TOKEN=", 100_000/slow)},
	} {
		start := time.Now()
		r, err := Stream(strings.NewReader(f[1]), f[0])
		took := time.Since(start)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		t.Logf("%-14s %8d bytes %8v, %d findings, incomplete %v", name, len(f[1]), took.Round(time.Millisecond), len(r.Findings), r.Incomplete())
		if took > 20*time.Second {
			t.Errorf("%s: %v", name, took)
		}
	}
}

func TestTimeLimit(t *testing.T) {
	defer func(old time.Duration) { maxTime = old }(maxTime)
	maxTime = -time.Second
	for name, text := range map[string]string{"a.yaml": podWith("hostPID: true"), "Dockerfile": "FROM a\n", "a.json": `{"apiVersion":"v1","kind":"Pod"}`} {
		r, err := Stream(strings.NewReader(text), name)
		if err != nil || !r.Incomplete() || r.Summary.Pass != 0 || len(r.Notes) == 0 || !strings.Contains(r.Notes[0].Text, "limit") {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
}

func TestPartsAreCounted(t *testing.T) {
	var few, many tally
	for i := range 8 {
		few.fail(nil, "part %d", i)
		few.fail(nil, "part %d", i)
	}
	for i := range maxParts + 5 {
		many.unknown(nil, "part %d", i)
	}
	if got := few.result(); got.status != Fail || !strings.HasSuffix(got.detail, "part 5; and 2 more") {
		t.Error(got.detail)
	}
	if got := many.result(); got.status != Unknown || !strings.HasSuffix(got.detail, "and more than 994 more") {
		t.Error(got.detail)
	}
}
