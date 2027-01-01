package filecheck

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// results are the findings of a folder as "check resource" with the status.
func results(r *Report) map[string]string {
	got := map[string]string{}
	for _, f := range r.Findings {
		got[f.Check+" "+f.Resource] = f.Status
	}
	return got
}

// sourceStatus is the worst result of one check on one main.tf.
func sourceStatus(t *testing.T, text, id string) string {
	t.Helper()
	r := check1(t, map[string]string{"main.tf": text})
	c, ok := r.Checks[id]
	switch {
	case !ok:
		return "none"
	case c.Fail > 0:
		return Fail
	case c.Unknown > 0:
		return Unknown
	}
	return Pass
}

func ingress(rule string) string {
	return "resource \"aws_security_group\" \"a\" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = \"tcp\"\n    " + rule + "\n  }\n}\n"
}

func TestTerraformSourceValues(t *testing.T) {
	const admin = "cloud-network-open-admin"
	for name, c := range map[string]struct{ want, text, check string }{
		"fixed":                {Fail, ingress(`cidr_blocks = ["0.0.0.0/0"]`), admin},
		"fixed and narrow":     {Pass, ingress(`cidr_blocks = ["192.0.2.0/24"]`), admin},
		"halves of everything": {Fail, ingress(`cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"]`), admin},
		"as an attribute":      {Fail, `resource "aws_security_group" "a" { ingress = [{ from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = ["0.0.0.0/0"] }] }`, admin},
		"with comments":        {Fail, "// one\n/* two\n lines */ " + ingress("cidr_blocks = [ # three\n \"0.0.0.0/0\", // four\n ]"), admin},
		"default":              {Fail, "variable \"from\" { default = \"0.0.0.0/0\" }\n" + ingress(`cidr_blocks = [var.from]`), admin},
		"default in a text":    {Fail, "variable \"bits\" {\n type = number\n default = 0\n}\n" + ingress(`cidr_blocks = ["0.0.0.0/${var.bits}"]`), admin},
		"no default":           {Unknown, "variable \"from\" {}\n" + ingress(`cidr_blocks = [var.from]`), admin},
		"no such variable":     {Unknown, ingress(`cidr_blocks = [var.from]`), admin},
		"defined twice":        {Unknown, "variable \"from\" { default = \"192.0.2.0/24\" }\nvariable \"from\" { default = \"0.0.0.0/0\" }\n" + ingress(`cidr_blocks = [var.from]`), admin},
		"locals":               {Fail, "locals {\n nets = { all = [\"0.0.0.0/0\"], office = [\"192.0.2.0/24\"] }\n use = local.nets\n}\n" + ingress(`cidr_blocks = local.use["all"]`), admin},
		"locals, other key":    {Pass, "locals {\n nets = { all = [\"0.0.0.0/0\"], office = [\"192.0.2.0/24\"] }\n}\n" + ingress(`cidr_blocks = local.nets.office`), admin},
		"locals in a circle":   {Unknown, "locals {\n a = local.b\n b = local.a\n}\n" + ingress(`cidr_blocks = local.a`), admin},
		"index":                {Fail, "locals { nets = [\"192.0.2.0/24\", \"0.0.0.0/0\"] }\n" + ingress(`cidr_blocks = [local.nets[1]]`), admin},
		"index outside":        {Unknown, "locals { nets = [\"192.0.2.0/24\"] }\n" + ingress(`cidr_blocks = [local.nets[7]]`), admin},
		"function":             {Unknown, ingress(`cidr_blocks = concat(["0.0.0.0/0"], [])`), admin},
		"operator":             {Unknown, ingress(`cidr_blocks = [1 + 2 == 3 ? "0.0.0.0/0" : "192.0.2.0/24"]`), admin},
		"known condition":      {Fail, "variable \"open\" { default = true }\n" + ingress(`cidr_blocks = var.open ? ["0.0.0.0/0"] : ["192.0.2.0/24"]`), admin},
		"opposite condition":   {Pass, "variable \"open\" { default = true }\n" + ingress(`cidr_blocks = !var.open ? ["0.0.0.0/0"] : ["192.0.2.0/24"]`), admin},
		"for expression":       {Unknown, ingress(`cidr_blocks = [for n in ["0.0.0.0/0"] : n if n != ""]`), admin},
		"splat":                {Unknown, ingress(`cidr_blocks = aws_eip.a[*].public_ip`), admin},
		"another resource":     {Fail, "resource \"aws_vpc\" \"v\" { cidr_block = \"0.0.0.0/0\" }\n" + ingress(`cidr_blocks = [aws_vpc.v.cidr_block]`), admin},
		"dynamic":              {Unknown, "resource \"aws_security_group\" \"a\" {\n dynamic \"ingress\" {\n  for_each = var.x\n  content { from_port = 22 }\n }\n}", admin},
		"every port":           {Fail, strings.ReplaceAll(strings.Replace(ingress(`cidr_blocks = ["0.0.0.0/0"]`), `"tcp"`, `-1`, 1), "22", "0"), "cloud-network-open-all"},
		"none made":            {"none", strings.Replace(ingress(`cidr_blocks = ["0.0.0.0/0"]`), "{\n", "{\n  count = 0\n", 1), admin},
		"two made":             {Fail, strings.Replace(ingress(`cidr_blocks = ["0.0.0.0/0"]`), "{\n", "{\n  count = 2\n", 1), admin},
		"perhaps made":         {Unknown, strings.Replace(ingress(`cidr_blocks = ["0.0.0.0/0"]`), "{\n", "{\n  count = var.x ? 1 : 0\n", 1), admin},
		"made for each":        {Fail, strings.Replace(ingress(`cidr_blocks = ["0.0.0.0/0"]`), "{\n", "{\n  for_each = toset([\"a\"])\n", 1), admin},
		"value of each":        {Unknown, strings.Replace(ingress(`cidr_blocks = [each.value]`), "{\n", "{\n  for_each = toset([\"0.0.0.0/0\"])\n", 1), admin},

		"not set, off":              {Fail, `resource "aws_db_instance" "d" { engine = "mysql" }`, "aws-database-encryption"},
		"cluster of Aurora":         {"none", `resource "aws_rds_cluster" "d" { cluster_identifier = "a" }`, "aws-database-encryption"},
		"cluster of MySQL":          {Fail, `resource "aws_rds_cluster" "d" { engine = "mysql" }`, "aws-database-encryption"},
		"cluster, engine later":     {Unknown, `resource "aws_rds_cluster" "d" { engine = var.engine }`, "aws-database-encryption"},
		"null is not set":           {Fail, `resource "aws_db_instance" "d" { storage_encrypted = null }`, "aws-database-encryption"},
		"set":                       {Pass, `resource "aws_db_instance" "d" { storage_encrypted = true }`, "aws-database-encryption"},
		"block switches it on":      {Pass, "resource \"aws_opensearch_domain\" \"d\" {\n domain_endpoint_options {\n  tls_security_policy = \"x\"\n }\n}", "aws-search-no-tls"},
		"block switches it off":     {Fail, "resource \"aws_opensearch_domain\" \"d\" {\n domain_endpoint_options {\n  enforce_https = false\n }\n}", "aws-search-no-tls"},
		"provider version":          {Unknown, `resource "aws_redshift_cluster" "d" {}`, "cloud-database-public"},
		"default of azure":          {Unknown, `resource "azurerm_storage_account" "d" {}`, "azure-storage-public"},
		"only read":                 {"none", `data "aws_ebs_volume" "d" { encrypted = false }`, "aws-volume-encryption"},
		"policy as JSON":            {Fail, `resource "aws_iam_policy" "p" { policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] }) }`, "aws-iam-admin"},
		"policy, narrow":            {Pass, `resource "aws_iam_policy" "p" { policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] }) }`, "aws-iam-admin"},
		"policy, later action":      {Unknown, `resource "aws_iam_policy" "p" { policy = jsonencode({ Statement = [{ Effect = "Allow", Action = var.x, Resource = "*" }] }) }`, "aws-iam-admin"},
		"policy from a file":        {Unknown, `resource "aws_iam_policy" "p" { policy = file("p.json") }`, "aws-iam-admin"},
		"policy as here-document":   {Fail, "resource \"aws_iam_policy\" \"p\" {\n  policy = <<-EOT\n    {\"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"*\", \"Resource\": \"*\"}]}\n    EOT\n}\n", "aws-iam-admin"},
		"here-document with a name": {Fail, "resource \"aws_sns_topic\" \"t\" {}\nresource \"aws_sns_topic_policy\" \"p\" {\n  policy = <<EOT\n{\"Statement\": [{\"Effect\": \"Allow\", \"Principal\": \"*\", \"Action\": \"sns:Publish\", \"Resource\": \"${aws_sns_topic.t.arn}\"}]}\nEOT\n}\n", "aws-policy-public"},
		"admin attached":            {Fail, "data \"aws_partition\" \"p\" {}\nresource \"aws_iam_role_policy_attachment\" \"p\" { policy_arn = \"arn:${data.aws_partition.p.partition}:iam::aws:policy/AdministratorAccess\" }", "aws-iam-admin"},
		"own policy attached":       {Pass, "resource \"aws_iam_policy\" \"own\" {}\nresource \"aws_iam_role_policy_attachment\" \"p\" { policy_arn = aws_iam_policy.own.arn }", "aws-iam-admin"},
		"any policy attached":       {Unknown, `resource "aws_iam_role_policy_attachment" "p" { policy_arn = var.x }`, "aws-iam-admin"},
		"privileged container":      {Fail, `resource "aws_ecs_task_definition" "t" { container_definitions = jsonencode([{ name = "a", privileged = true }]) }`, "aws-ecs-privileged"},
	} {
		if got := sourceStatus(t, c.text, c.check); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestPolicyDocument(t *testing.T) {
	document := func(inside string) string {
		return "resource \"aws_sns_topic\" \"t\" {}\nresource \"aws_sns_topic_policy\" \"p\" {\n  policy = data.aws_iam_policy_document.d.json\n}\ndata \"aws_iam_policy_document\" \"d\" {\n" + inside + "\n}\n"
	}
	statement := func(more string) string {
		return "  statement {\n    actions = [\"sns:Publish\"]\n    resources = [aws_sns_topic.t.arn]\n" + more + "\n  }\n"
	}
	all := "principals {\n type = \"*\"\n identifiers = [\"*\"]\n}\n"
	condition := func(values string) string {
		return "condition {\n test = \"StringEquals\"\n variable = \"aws:PrincipalOrgID\"\n values = " + values + "\n}\n"
	}
	for name, c := range map[string]struct{ want, text string }{
		"everybody":             {Fail, document(statement(all))},
		"every account":         {Fail, document(statement("principals {\n type = \"AWS\"\n identifiers = [\"*\"]\n}"))},
		"one account":           {Pass, document(statement("principals {\n type = \"AWS\"\n identifiers = [\"arn:aws:iam::123456789012:root\"]\n}"))},
		"a service":             {Pass, document(statement("principals {\n type = \"Service\"\n identifiers = [\"s3.amazonaws.com\"]\n}"))},
		"second of two":         {Fail, document(statement("principals {\n type = \"AWS\"\n identifiers = [\"123456789012\"]\n}\n" + strings.Replace(all, `"*"`, `"AWS"`, 1)))},
		"later principal":       {Unknown, document(statement("principals {\n type = \"AWS\"\n identifiers = var.who\n}"))},
		"denied":                {Pass, document(statement("effect = \"Deny\"\n" + all))},
		"own organization":      {Pass, document(statement(all + condition(`["o-a1b2c3d4e5"]`)))},
		"later organization":    {Unknown, document(statement(all + condition(`[var.org]`)))},
		"dynamic statement":     {Unknown, document("dynamic \"statement\" {\n for_each = var.x\n content {}\n}")},
		"another document":      {Unknown, document("source_policy_documents = [var.x]\n")},
		"changed by another":    {Unknown, document("override_policy_documents = [var.x]\n" + statement(all))},
		"document is not there": {Unknown, "resource \"aws_sns_topic_policy\" \"p\" { policy = data.aws_iam_policy_document.d.json }"},
	} {
		if got := sourceStatus(t, c.text, "aws-policy-public"); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestTerraformFolder(t *testing.T) {
	variable := "variable \"from\" {\n  default = \"192.0.2.0/24\"\n}\n"
	rule := ingress(`cidr_blocks = [var.from]`)
	r := check1(t, map[string]string{
		"a/main.tf": rule, "a/variables.tf": variable, // the default
		"b/main.tf": rule, "b/variables.tf": variable, "b/terraform.tfvars": "from = \"198.51.100.0/24\"\n", "b/x.auto.tfvars": "from = \"0.0.0.0/0\" # last\n",
		"c/main.tf": rule, "c/variables.tf": variable, "c/prod.tfvars": "from = \"0.0.0.0/0\"\n", // Terraform does not read it by itself
		"d/main.tf": rule, "d/variables.tf": strings.Replace(variable, "192.0.2.0/24", "0.0.0.0/0", 1), // the caller decides
		"e/main.tf": "module \"d\" {\n  source = \"../d\"\n  from = \"192.0.2.0/24\"\n}\nmodule \"far\" {\n  source = \"git::https://example.com/x\"\n}\nmodule \"gone\" {\n  source = \"./gone\"\n}\n",
		"f/main.tf": rule, "f/variables.tf": strings.Replace(variable, "192.0.2.0/24", "0.0.0.0/0", 1), "f/broken.auto.tfvars": "from = [\n",
		"g/main.tf.json":          `{"//": "note", "variable": {"from": {"default": "0.0.0.0/0"}}, "resource": {"aws_security_group": {"a": {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["${var.from}"]}]}}}}`,
		"g/terraform.tfvars.json": `{"other": 1}`,
		"h/main.tf":               ingress(`cidr_blocks = ["0.0.0.0/0"]`), "h/override.tf": "resource \"aws_security_group\" \"a\" {\n  ingress {}\n}\n",
		"i/one.tofu": ingress(`cidr_blocks = ["0.0.0.0/0"]`),
	})
	got := map[string]string{}
	for _, f := range r.Findings {
		got[f.File] = f.Status
	}
	want := map[string]string{"b/main.tf": Fail, "d/main.tf": Unknown, "f/main.tf": Unknown, "g/main.tf.json": Fail, "h/main.tf": Unknown, "i/one.tofu": Fail}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	for file, text := range map[string]string{"e/main.tf": "module far comes from elsewhere", "f/broken.auto.tfvars": "not read to the end"} {
		if !noted(r, file, text) {
			t.Errorf("no note about %s in %+v", file, r.Notes)
		}
	}
	if !noted(r, "e/main.tf", "module gone is not part") || noted(r, "e/main.tf", "example.com") {
		t.Errorf("%+v", r.Notes)
	}
}

// The line must be one of the file that the finding names.
func TestTerraformSourceLines(t *testing.T) {
	r := check1(t, map[string]string{
		"main.tf":      "# top\n\n" + ingress(`cidr_blocks = [var.from]`) + "resource \"aws_ebs_volume\" \"v\" {\n  encrypted = var.off\n}\n",
		"variables.tf": strings.Repeat("\n", 40) + "variable \"from\" { default = \"0.0.0.0/0\" }\nvariable \"off\" { default = false }\n",
	})
	if f := find(r, "cloud-network-open-admin", "main.tf"); f == nil || f.Line != 4 || f.Resource != "aws_security_group.a" {
		t.Errorf("%+v", f)
	}
	if f := find(r, "aws-volume-encryption", "main.tf"); f == nil || f.Line != 12 {
		t.Errorf("%+v", f)
	}
	if r.Read["terraform"] != 2 {
		t.Errorf("%+v", r.Read)
	}
}

func TestTerraformSkipComment(t *testing.T) {
	r := check1(t, map[string]string{"main.tf": "locals {}\n\n# 1sec:skip cloud-network-open-admin the address is a honeypot\n" + ingress(`cidr_blocks = ["0.0.0.0/0"]`) +
		strings.Replace(ingress(`cidr_blocks = ["0.0.0.0/0"]`), `"a"`, `"b"`, 1)})
	got := results(r)
	if got["cloud-network-open-admin aws_security_group.a"] != Skipped || got["cloud-network-open-admin aws_security_group.b"] != Fail {
		t.Errorf("%v", got)
	}
}

func TestBrokenTerraformSource(t *testing.T) {
	good := ingress(`cidr_blocks = ["0.0.0.0/0"]`)
	for name, text := range map[string]string{
		"no end":            "resource \"a\" \"b\" {\n",
		"no value":          "resource \"a\" \"b\" {\n x =\n}\n",
		"text without end":  "resource \"a\" \"b\" {\n x = \"abc\n}\n",
		"here without end":  "resource \"a\" \"b\" {\n x = <<EOT\nabc\n}\n",
		"comment":           "/* abc",
		"wrong escape":      "resource \"a\" \"b\" {\n x = \"\\q\"\n}\n",
		"escape at the end": "resource \"a\" \"b\" {\n x = \"\\u12",
		"two on a line":     "resource \"a\" \"b\" {\n x = 1 y = 2\n}\n",
		"deep list":         "locals { x = " + strings.Repeat("[", 100_000) + "}",
		"deep blocks":       strings.Repeat("a {\n", 100_000),
		"deep not":          "locals { x = " + strings.Repeat("!", 100_000) + "1 }",
		"deep text":         "locals { x = " + strings.Repeat("\"${", 100_000) + " }",
		"open step":         "locals { x = a[",
		"dot":               "locals { x = a. }",
		"for":               "locals { x = [for a, b in c d] }",
		"not text":          "a = \"\x00\"",
		"too large":         "# " + strings.Repeat("x", maxTerraform),
	} {
		r := check1(t, map[string]string{"a.tf": good, "b.tf": text})
		if !r.Incomplete() {
			t.Errorf("%s: no note", name)
		}
		if find(r, "cloud-network-open-admin", "a.tf") == nil {
			t.Errorf("%s: the other file must still be read", name)
		}
	}
	for _, text := range []string{"", "[1]", `{"resource": 1}`, `{"resource": {"aws_ebs_volume": [1, {"a": null}]}}`, `{"locals": "${"}`} {
		check1(t, map[string]string{"a.tf.json": text, "terraform.tfvars.json": text})
	}
}

// Short files that lead to endless work must end soon and say so.
func TestTerraformSourceBombs(t *testing.T) {
	lists, texts := "locals {\n a0 = [1, 1]\n", "locals {\n b0 = \""+strings.Repeat("x", 1000)+"\"\n"
	for i := 1; i < 60; i++ {
		lists += fmt.Sprintf(" a%d = [local.a%d, local.a%d]\n", i, i-1, i-1)
		texts += fmt.Sprintf(" b%d = \"${local.b%d}${local.b%d}\"\n", i, i-1, i-1)
	}
	chain := "locals {\n c0 = true\n"
	for i := 1; i < 100_000/slow; i++ {
		chain += fmt.Sprintf(" c%d = local.c%d\n", i, i-1)
	}
	use := "resource \"aws_ebs_volume\" \"%s\" {\n encrypted = local.%s\n}\n"
	start := time.Now()
	r := check1(t, map[string]string{
		"a/main.tf": lists + "}\n" + fmt.Sprintf(use, "v", "a59"),
		"b/main.tf": texts + "}\n" + fmt.Sprintf(use, "v", "b59"),
		"c/main.tf": chain + "}\n" + fmt.Sprintf(use, "v", fmt.Sprintf("c%d", 100_000/slow-1)),
		"d/main.tf": "locals {\n x = [" + strings.Repeat("1,", maxValues) + "]\n}\n",
	})
	if took := time.Since(start); took > time.Duration(slow)*20*time.Second {
		t.Errorf("took %s", took)
	}
	for _, file := range []string{"a/main.tf", "b/main.tf", "c/main.tf"} {
		if f := find(r, "aws-volume-encryption", file); f == nil || f.Status != Unknown {
			t.Errorf("%s: %+v", file, f)
		}
	}
	for _, name := range []string{"a", "d/main.tf"} {
		if !slices.ContainsFunc(r.Notes, func(n Note) bool { return n.File == name && n.Incomplete }) {
			t.Errorf("no note about %s in %+v", name, r.Notes)
		}
	}
}

func TestReadHCL(t *testing.T) {
	body, _, err := parseHCL([]byte("a \"b\" c {\n  x = \"1 ${y} \\\"z\\\" \\u00e9 $${no}\"\n  n = -1.5e3\n  f = provider::a::b(1, [2]...)\n  o = { a = 1, \"b\" : 2\n (c) = 3 }\n  t = a.0.b[\"c\"].d\n  one { two = 2 }\n}\r\nlast = <<E\nx\n  E\n"))
	if err != nil {
		t.Fatal(err)
	}
	b := body.blocks[0]
	if b.kind != "a" || !slices.Equal(b.labels, []string{"b", "c"}) || b.line != 1 || b.end != 9 || len(b.body.blocks) != 1 || b.body.blocks[0].label(3) != "" {
		t.Errorf("%+v", b)
	}
	x := b.body.attribute("x")
	if len(x.args) != 3 || x.args[0].text != "1 " || x.args[2].text != " \"z\" \u00e9 ${no}" {
		t.Errorf("%+v", x)
	}
	if n := b.body.attribute("n"); n.text != "-1.5e3" {
		t.Errorf("%+v", n)
	}
	if o := b.body.attribute("o"); len(o.args) != 6 || o.args[4].kind != exprName {
		t.Errorf("%+v", o)
	}
	if p := b.body.attribute("t"); len(p.steps) != 4 || p.steps[0].key.text != "0" || p.steps[3].name != "d" {
		t.Errorf("%+v", p)
	}
	if last := body.attribute("last"); last.text != "x\n" {
		t.Errorf("%q", last.text)
	}
}

// Broken input of any kind must never stop the program.
func FuzzTerraformSource(f *testing.F) {
	f.Add(ingress(`cidr_blocks = ["${var.a}/0", local.b[0], x ? <<E : 1]`))
	f.Add("locals { a = { for k, v in b : k => v... if c }\n d = \"%{ if x }y%{ endif ~}\" }")
	f.Add(`{"resource": {"a": {"b": {"count": "${1}"}}}}`)
	f.Fuzz(func(t *testing.T, text string) {
		for _, name := range []string{"a.tf", "a.tf.json", "x.auto.tfvars"} {
			s := newScan()
			s.terraformFile(".", name, []byte(text))
			s.terraformFile(".", "b.tf", []byte(ingress(`cidr_blocks = [var.a, local.a]`)))
			s.finish()
		}
	})
}
