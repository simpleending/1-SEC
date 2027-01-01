package filecheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func folder(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func check1(t *testing.T, files map[string]string) *Report {
	t.Helper()
	r, err := Files(context.Background(), folder(t, files))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func find(r *Report, id, file string) *Finding {
	for i := range r.Findings {
		if f := &r.Findings[i]; f.Check == id && f.File == file {
			return f
		}
	}
	return nil
}

func noted(r *Report, file, text string) bool {
	return slices.ContainsFunc(r.Notes, func(n Note) bool { return n.File == file && strings.Contains(n.Text, text) })
}

const badPod = `apiVersion: v1
kind: Pod
metadata:
  name: a
spec:
  containers:
  - name: one
    image: a:1
    securityContext:
      privileged: true
`

func TestEveryWorkloadAndList(t *testing.T) {
	spec := "{containers: [{name: c, image: 'a:1', securityContext: {privileged: true}}]}"
	for kind, text := range map[string]string{
		"Pod": "spec: " + spec, "PodTemplate": "template: {spec: " + spec + "}", "CronJob": "spec: {jobTemplate: {spec: {template: {spec: " + spec + "}}}}",
		"Deployment": "", "ReplicaSet": "", "ReplicationController": "", "DaemonSet": "", "StatefulSet": "", "Job": "", "Rollout": "",
	} {
		if text == "" {
			text = "spec: {template: {spec: " + spec + "}}"
		}
		one := objectWith("x/v1", kind, "metadata: {name: n}\n"+text)
		if got := status(t, "a.yml", one, "k8s-privileged"); got != Fail {
			t.Errorf("%s: %s", kind, got)
		}
		in := "apiVersion: v1\nkind: List\nitems:\n- " + strings.ReplaceAll(strings.TrimSpace(one), "\n", "\n  ") + "\n"
		if got := status(t, "a.yml", in, "k8s-privileged"); got != Fail {
			t.Errorf("%s in a list: %s", kind, got)
		}
	}
}

func TestPlaceOfAFinding(t *testing.T) {
	dir := folder(t, map[string]string{"k8s/app.yaml": "# first\n---\n" + badPod + "---\n" + strings.Replace(badPod, "name: a", "name: b", 1)})
	t.Chdir(filepath.Dir(dir))
	r, err := Files(context.Background(), filepath.Base(dir))
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, f := range r.Findings {
		if f.Check == "k8s-privileged" {
			lines = append(lines, f.Line)
			if f.File != filepath.Base(dir)+"/k8s/app.yaml" || f.Why == "" || f.Fix == "" || f.Standard != "baseline" {
				t.Errorf("%+v", f)
			}
		}
	}
	if !slices.Equal(lines, []int{12, 23}) {
		t.Errorf("lines %v", lines)
	}
	if r.Findings[0].Resource != "Pod a, container one" {
		t.Errorf("%+v", r.Findings[0])
	}

	r, err = Stream(strings.NewReader("{\n \"format_version\": \"1.0\",\n \"resource_changes\": [\n  {\"address\": \"aws_cloudtrail.r\", \"type\": \"aws_cloudtrail\",\n   \"change\": {\"actions\": [\"update\"],\n    \"after\": {\n     \"enable_logging\": false}}}]}"), "plan.json")
	if err != nil {
		t.Fatal(err)
	}
	if f := find(r, "aws-trail-off", "plan.json"); f == nil || f.Line != 7 || f.Resource != "aws_cloudtrail.r" {
		t.Errorf("%+v", f)
	}
}

func TestSkipComment(t *testing.T) {
	two := badPod + "  - name: two\n    image: a:1\n    securityContext:\n      privileged: true%s\n"
	for name, c := range map[string]struct {
		text          string
		fail, skipped int
	}{
		"at the top":         {"# 1sec:skip k8s-privileged node agent needs it\n" + fmt.Sprintf(two, ""), 0, 2},
		"before the line":    {strings.Replace(fmt.Sprintf(two, ""), "  - name: two", "  # 1sec:skip k8s-privileged: node agent needs it\n\n  - name: two", 1), 1, 1},
		"on the line":        {fmt.Sprintf(two, " # 1sec:skip k8s-privileged node agent needs it"), 1, 1},
		"no reason":          {"# 1sec:skip k8s-privileged\n" + fmt.Sprintf(two, ""), 2, 0},
		"no real reason":     {"# 1sec:skip k8s-privileged: --\n" + fmt.Sprintf(two, ""), 2, 0},
		"another check":      {"# 1sec:skip k8s-host-pid node agent needs it\n" + fmt.Sprintf(two, ""), 2, 0},
		"all is no check":    {"# 1sec:skip * node agent needs it\n" + fmt.Sprintf(two, ""), 2, 0},
		"in another file":    {"# 1sec:skip k8s-privileged node agent needs it\n" + objectWith("v1", "Service", "metadata: {name: s}") + "---\n" + fmt.Sprintf(two, ""), 2, 0},
		"in the metadata":    {strings.Replace(fmt.Sprintf(two, ""), "  name: a", "  name: a # 1sec:skip k8s-privileged node agent needs it", 1), 2, 0},
		"windows line ends":  {strings.ReplaceAll("# 1sec:skip k8s-privileged node agent needs it\n"+fmt.Sprintf(two, ""), "\n", "\r\n"), 0, 2},
		"before the divider": {"# 1sec:skip k8s-privileged node agent needs it\n---\n" + fmt.Sprintf(two, ""), 2, 0},
	} {
		r, err := Stream(strings.NewReader(c.text), "a.yaml")
		if err != nil {
			t.Fatal(err)
		}
		if got := r.Checks["k8s-privileged"]; got.Fail != c.fail || got.Skipped != c.skipped {
			t.Errorf("%s: %+v", name, got)
		}
		if f := find(r, "k8s-privileged", "a.yaml"); c.fail == 0 && (f.Status != Skipped || f.Reason != "node agent needs it") {
			t.Errorf("%s: %+v", name, f)
		}
		if strings.HasPrefix(name, "no ") && !noted(r, "a.yaml", "no reason") || name == "all is no check" && !noted(r, "a.yaml", "names no check") {
			t.Errorf("%s: no note in %+v", name, r.Notes)
		}
	}

	text := "FROM a:1\nUSER app\n# 1sec:skip docker-add-url checked in the next step\nADD https://a.example/a /a\nADD https://a.example/b /b\n"
	r, _ := Stream(strings.NewReader(text), "Dockerfile")
	if got := r.Checks["docker-add-url"]; got.Fail != 1 || got.Skipped != 1 {
		t.Errorf("Dockerfile: %+v", got)
	}
	text = stack("Type: AWS::EFS::FileSystem") + "  # 1sec:skip aws-efs-encryption only public files\n  S:\n    Type: AWS::EFS::FileSystem\n"
	r, _ = Stream(strings.NewReader(text), "a.yaml")
	if got := r.Checks["aws-efs-encryption"]; got.Fail != 1 || got.Skipped != 1 {
		t.Errorf("CloudFormation: %+v", got)
	}
}

func TestFilesThatAreNotRead(t *testing.T) {
	r := check1(t, map[string]string{
		"infra/main.tf": `resource "aws_s3_bucket" "b" {}`, "infra/vars.tf": "", "infra/x.tf.json": "{}",
		"chart/Chart.yaml":                "apiVersion: v2\nname: c\nversion: 1.0.0\n",
		"chart/templates/deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\n{{- if .Values.x }}\nspec: {}\n{{- end }}\n",
		"broken.yaml":                     "apiVersion: v1\nkind: Pod\nspec: [\n",
		"broken.json":                     `{"apiVersion": "v1", "kind": "Pod", "spec": {`,
		"other.yaml":                      "a: [\n",
		"list.json":                       "[1, 2]",
		"notes.txt":                       "apiVersion: v1",
		"docker-compose.yml":              "include: [other.yml]\nservices: {a: {extends: {service: b}}}",
		"overlay/kustomization.yaml":      "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n",
		".git/config.yaml":                badPod,
		"node_modules/a/a.yaml":           badPod,
		"Dockerfile":                      "# nothing\n",
		"Dockerfile.md":                   "How to build\n",
		"Dockerfile.dockerignore":         "a\n",
		"serverless.yaml":                 "Transform: AWS::Serverless-2016-10-31\nResources: {F: {Type: 'AWS::Serverless::Function'}}\n",
	})
	shown := func() string { b, _ := json.MarshalIndent(r.Notes, "", " "); return string(b) }
	for file, text := range map[string]string{
		"infra": "3 Terraform source file(s) are not read", "chart/Chart.yaml": "helm template", "chart/templates/deployment.yaml": "helm template",
		"broken.yaml": "not read", "broken.json": "not read", "docker-compose.yml": "includes other files", "overlay/kustomization.yaml": "kubectl kustomize",
		".git": "passed over", "node_modules": "passed over", "Dockerfile": "no FROM", "serverless.yaml": "Transform",
	} {
		if !noted(r, file, text) {
			t.Errorf("no note about %s in %s", file, shown())
		}
	}
	if len(r.Findings) != 0 || r.Other != 5 {
		t.Errorf("%d other files, findings %+v, notes %s", r.Other, r.Findings, shown())
	}
	if !r.Incomplete() {
		t.Error("broken files must make the result incomplete")
	}
	if r := check1(t, map[string]string{"main.tf": "", "a.yaml": "a: 1"}); r.Incomplete() || len(r.Read) != 0 {
		t.Errorf("%+v", r)
	}
}

func TestLimits(t *testing.T) {
	bomb := "a: &a [x,x,x,x,x,x,x,x,x,x]\n"
	for i := 'b'; i < 'k'; i++ {
		bomb += fmt.Sprintf("%c: &%c [*%c,*%c,*%c,*%c,*%c,*%c,*%c,*%c,*%c,*%c]\n", i, i, i-1, i-1, i-1, i-1, i-1, i-1, i-1, i-1, i-1, i-1)
	}
	deep := "apiVersion: v1\nkind: Pod\nspec: " + strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
	start := time.Now()
	r := check1(t, map[string]string{
		"bomb.yaml":    "apiVersion: v1\nkind: Pod\n" + bomb,
		"loop.yaml":    "apiVersion: v1\nkind: Pod\nspec: &a {containers: [*a]}\n",
		"deep.yaml":    deep,
		"deep.json":    `{"apiVersion":"v1","kind":"Pod","spec":` + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + "}",
		"big.yaml":     "apiVersion: v1\nkind: Pod\nx: " + strings.Repeat("y", maxFile),
		"data.json":    `{"rows": "` + strings.Repeat("y", maxFile) + `"}`,
		"good.yaml":    badPod,
		"long.yaml":    "apiVersion: v1\nkind: Pod\nx: " + strings.Repeat("y", maxYAML),
		"skip.yaml":    badPod + strings.Repeat("# 1sec:skip k8s-host-pid some reason\n", 100_000),
		"a/Dockerfile": strings.Repeat("FROM a\n", 100_000),
		"b/Dockerfile": "FROM a:1\nRUN " + strings.Repeat("a \\\n", 500_000/slow),
	})
	if took := time.Since(start); took > time.Duration(slow)*20*time.Second {
		t.Errorf("took %s", took)
	}
	for _, name := range []string{"bomb.yaml", "loop.yaml", "deep.yaml", "deep.json", "big.yaml", "long.yaml", "skip.yaml", "a/Dockerfile"} {
		if !slices.ContainsFunc(r.Notes, func(n Note) bool { return n.File == name && n.Incomplete }) {
			t.Errorf("no note about %s in %+v", name, r.Notes)
		}
	}
	if find(r, "k8s-privileged", "good.yaml") == nil {
		t.Error("the other files must still be read")
	}
	if slices.ContainsFunc(r.Notes, func(n Note) bool { return n.File == "data.json" && n.Incomplete }) {
		t.Error("a large data file is no deployment file")
	}
}

func TestLinks(t *testing.T) {
	outside := folder(t, map[string]string{"secret.yaml": badPod, "sub/a.yaml": badPod})
	dir := folder(t, map[string]string{"real/app.yaml": badPod, "real/prod.txt": "FROM alpine\n"})
	for link, to := range map[string]string{
		"out.yaml": filepath.Join(outside, "secret.yaml"), "outdir": outside, "up.yaml": filepath.Join("..", filepath.Base(outside), "secret.yaml"),
		"again.yaml": filepath.Join("real", "app.yaml"), "Dockerfile": filepath.Join("real", "prod.txt"), "round": ".",
	} {
		if err := os.Symlink(to, filepath.Join(dir, link)); err != nil {
			if runtime.GOOS == "windows" {
				t.Skip("this account may not make links:", err)
			}
			t.Fatal(err)
		}
	}
	r, err := Files(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Checks["k8s-privileged"].Fail; got != 1 {
		t.Errorf("%d privileged pods, want the one inside, once", got)
	}
	if find(r, "docker-image-latest", "Dockerfile") == nil {
		t.Error("a link inside the folder can give a file its name")
	}
	for _, name := range []string{"out.yaml", "outdir", "up.yaml"} {
		if !noted(r, name, "leaves the folder") {
			t.Errorf("no note about %s in %+v", name, r.Notes)
		}
	}
}

// Windows lets every user make a junction, which leads to another folder.
func TestJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("only on Windows")
	}
	outside, dir := folder(t, map[string]string{"a.yaml": badPod}), t.TempDir()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(dir, "out"), outside).CombinedOutput(); err != nil {
		t.Skip(string(out))
	}
	r, err := Files(context.Background(), dir)
	if err != nil || len(r.Findings) != 0 || !noted(r, "out", "leaves the folder") {
		t.Errorf("%v %+v", err, r)
	}
}

func TestTextForms(t *testing.T) {
	wide := []byte("\xff\xfe")
	for _, u := range utf16.Encode([]rune(badPod)) {
		wide = append(wide, byte(u), byte(u>>8))
	}
	for name, data := range map[string][]byte{"utf16": wide, "mark": []byte("\xef\xbb\xbf" + badPod), "windows": bytes.ReplaceAll([]byte(badPod), []byte("\n"), []byte("\r\n")),
		"directive": []byte("%YAML 1.1\n---\n" + badPod + "...\n"), "json": []byte(`{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"a","securityContext":{"privileged":true}}]}}`)} {
		r, err := Stream(bytes.NewReader(data), "-")
		if err != nil || r.Checks["k8s-privileged"].Fail != 1 || r.Incomplete() {
			t.Errorf("%s: %v %+v", name, err, r)
		}
	}
	if r, _ := Stream(strings.NewReader("apiVersion: v1\x00"), "-"); !r.Incomplete() {
		t.Error("a binary file must be reported")
	}
	// A broken document does not hide the next one.
	r, _ := Stream(strings.NewReader("a: [\n---\n"+badPod), "-")
	if r.Checks["k8s-privileged"].Fail != 1 || !r.Incomplete() {
		t.Errorf("%+v", r)
	}
	merged := "x: &base {privileged: true}\n" + strings.Replace(badPod, "      privileged: true", "      <<: *base\n      runAsUser: 1", 1)
	if got := status(t, "a.yaml", merged, "k8s-privileged"); got != Fail {
		t.Errorf("merge key: %s", got)
	}
}

// A plan as Terraform writes it: unknown values, a count, a module, a removed
// resource and settings that the provider fills in.
const realPlan = `{"format_version":"1.2","complete":true,"resource_changes":[
 {"address":"aws_sqs_queue.q","mode":"managed","type":"aws_sqs_queue","change":{"actions":["create"],"after":{"name":"q"},"after_unknown":{"policy":true,"arn":true}}},
 {"address":"aws_sns_topic.t","mode":"managed","type":"aws_sns_topic","change":{"actions":["create"],"after":{"name":"t"},"after_unknown":{"policy":true}}},
 {"address":"module.db[\"a\"].aws_db_instance.d[0]","mode":"managed","type":"aws_db_instance","change":{"actions":["delete","create"],"after":{"publicly_accessible":true,"storage_encrypted":null},"after_unknown":{}}},
 {"address":"aws_db_instance.old","mode":"managed","type":"aws_db_instance","change":{"actions":["delete"],"before":{"publicly_accessible":true},"after":null,"after_unknown":{}}},
 {"address":"data.aws_iam_policy_document.p","mode":"data","type":"aws_iam_policy","change":{"actions":["read"],"after":{},"after_unknown":{"policy":true}}}],
 "configuration":{"root_module":{"resources":[
  {"address":"aws_sqs_queue.q","expressions":{"name":{"constant_value":"q"}}},
  {"address":"aws_sns_topic.t","expressions":{"name":{"constant_value":"t"},"policy":{"references":["data.x.y.json"]}}}]}}}`

func TestTerraform(t *testing.T) {
	r, err := Stream(strings.NewReader(realPlan), "plan.json")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range r.Findings {
		got[f.Check+" "+f.Resource] = f.Status
	}
	want := map[string]string{
		"aws-policy-public aws_sns_topic.t":                             Unknown,
		"cloud-database-public module.db[\"a\"].aws_db_instance.d[0]":   Fail,
		"aws-database-encryption module.db[\"a\"].aws_db_instance.d[0]": Fail,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	state := `{"format_version":"1.0","values":{"root_module":{"child_modules":[{"resources":[{"address":"module.a.aws_cloudtrail.r","mode":"managed","type":"aws_cloudtrail","values":{"enable_logging":false}}]}]}}}`
	if got := status(t, "state.json", state, "aws-trail-off"); got != Fail {
		t.Errorf("state: %s", got)
	}
	r, _ = Stream(strings.NewReader(`{"format_version":"1.0","errored":true,"resource_changes":[]}`), "plan.json")
	if !r.Incomplete() {
		t.Error("a broken plan is not complete")
	}
	if r, _ := Stream(strings.NewReader(`{"format_version":"1.0","planned_values":{}}`), "plan.json"); !r.Incomplete() {
		t.Error("a cut plan is not complete")
	}
}

func TestKeepNew(t *testing.T) {
	old := check1(t, map[string]string{"a.yaml": badPod})
	saved, _ := json.Marshal(old)
	again := check1(t, map[string]string{"a.yaml": "# moved\n\n" + badPod})
	if err := again.KeepNew(bytes.NewReader(saved)); err != nil || len(again.Findings) != 0 || again.Summary.Fail != 0 || again.Failed(Low) != 0 {
		t.Errorf("%v %+v", err, again)
	}
	more := check1(t, map[string]string{"a.yaml": badPod + "  hostPID: true\n---\n" + badPod})
	if err := more.KeepNew(bytes.NewReader(saved)); err != nil {
		t.Fatal(err)
	}
	if find(more, "k8s-host-pid", "a.yaml") == nil || find(more, "k8s-privileged", "a.yaml") == nil {
		t.Errorf("a new fault and a second copy of an old one are both new: %+v", more.Findings)
	}
	filtered, _ := json.Marshal(more)
	for _, bad := range []string{"", "{}", "[]", string(filtered), `{"format":"other"}`} {
		if err := check1(t, nil).KeepNew(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %.40q as a saved result", bad)
		}
	}
}

// Values from the files must not get into the report.
func TestNoSecretInReport(t *testing.T) {
	const secret = "correct-horse-battery"
	r := check1(t, map[string]string{
		"a.yaml":     containerWith("env: [{name: DB_PASSWORD, value: "+secret+"}, {name: URL, value: 'https://app:"+secret+"@a.example'}]") + "---\n" + objectWith("v1", "Secret", "metadata: {name: s}\nstringData: {password: "+secret+"}"),
		"Dockerfile": "FROM a:1\nENV DB_PASSWORD=" + secret + "\nRUN echo root:" + secret + " | chpasswd\n",
		"c.yaml":     stack("Type: AWS::RDS::DBInstance\nProperties: {MasterUserPassword: " + secret + "}"),
	})
	data, _ := json.Marshal(r)
	if r.Summary.Fail < 6 || bytes.Contains(data, []byte(secret)) {
		t.Errorf("%d failed: %s", r.Summary.Fail, data)
	}
}

// Broken input of any kind must never stop the program.
func FuzzStream(f *testing.F) {
	for _, s := range slices.Concat(kubeSamples[:8], dockerSamples[:8], cloudSamples[:8]) {
		f.Add(s.text)
	}
	f.Add(realPlan)
	f.Add("FROM\nFROM 0")
	f.Add("FROM 0\nUSER \xbd") // not UTF-8
	f.Fuzz(func(t *testing.T, text string) {
		for _, name := range []string{"a.yaml", "a.json", "Dockerfile"} {
			_, _ = Stream(strings.NewReader(text), name)
		}
	})
}

func TestNamesAreCleaned(t *testing.T) {
	bad := "a\x1b[31m\n\u202e##[add-mask]b.yaml"
	check := func(r *Report) {
		t.Helper()
		if len(r.Findings) == 0 || len(r.Notes) == 0 {
			t.Fatalf("%+v", r)
		}
		for _, name := range []string{r.Findings[0].File, r.Notes[0].File, r.Findings[0].Resource, r.Notes[0].Text} {
			if strings.ContainsAny(name, "\x1b\n\u202e") || strings.Contains(name, "##[") {
				t.Errorf("%q", name)
			}
		}
	}
	text := "apiVersion: v1\nkind: Pod\nmetadata: {name: \"x\\e[31m\\n##[debug]\"}\nspec: {hostPID: true}\n---\napiVersion: v1\nkind: [\"##[debug]\n"
	r, err := Stream(strings.NewReader(text), bad)
	if err != nil {
		t.Fatal(err)
	}
	check(r)
	if runtime.GOOS == "windows" {
		return // it has no such names
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, bad), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err = Files(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	check(r)
}
