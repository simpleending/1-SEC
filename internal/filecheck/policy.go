package filecheck

import (
	"regexp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/awspolicy"
)

// Where each kind of resource keeps its policy.
var policyPlaces = map[string]string{
	"AWS::S3::BucketPolicy": "PolicyDocument", "AWS::SQS::QueuePolicy": "PolicyDocument", "AWS::SNS::TopicPolicy": "PolicyDocument",
	"AWS::SQS::QueueInlinePolicy": "PolicyDocument", "AWS::SNS::TopicInlinePolicy": "PolicyDocument",
	"AWS::KMS::Key": "KeyPolicy", "AWS::SecretsManager::ResourcePolicy": "ResourcePolicy", "AWS::ECR::Repository": "RepositoryPolicyText",
	"AWS::OpenSearchService::Domain": "AccessPolicies", "AWS::Elasticsearch::Domain": "AccessPolicies", "AWS::Lambda::Permission": "",
	"AWS::EFS::FileSystem": "FileSystemPolicy", "aws_efs_file_system_policy": "policy",
	"AWS::S3::AccessPoint": "Policy", "aws_s3_access_point": "policy", "aws_s3control_access_point_policy": "policy", "aws_glacier_vault": "access_policy",
	"aws_cloudwatch_event_bus_policy": "policy", "aws_codeartifact_domain_permissions_policy": "policy_document", "aws_codeartifact_repository_permissions_policy": "policy_document",
	"AWS::ECR::RegistryPolicy": "PolicyText", "AWS::Kinesis::ResourcePolicy": "ResourcePolicy",
	"aws_s3_bucket_policy": "policy", "aws_s3_bucket": "policy", "aws_sqs_queue_policy": "policy", "aws_sqs_queue": "policy", "aws_sns_topic_policy": "policy", "aws_sns_topic": "policy",
	"aws_kms_key": "policy", "aws_kms_key_policy": "policy", "aws_secretsmanager_secret_policy": "policy", "aws_secretsmanager_secret": "policy", "aws_ecr_repository_policy": "policy",
	"aws_ecr_registry_policy": "policy", "aws_backup_vault_policy": "policy", "aws_kinesis_resource_policy": "policy", "aws_dynamodb_resource_policy": "policy",
	"aws_opensearch_domain": "access_policies", "aws_opensearch_domain_policy": "access_policies", "aws_elasticsearch_domain": "access_policies",
	"aws_elasticsearch_domain_policy": "access_policies", "aws_lambda_permission": "",
}

var policyTypes = func() (out []string) {
	for kind := range policyPlaces {
		out = append(out, kind)
	}
	slices.Sort(out)
	return out
}()

// policy reads an IAM policy, which Terraform keeps as a JSON text.
func policy(v *value) *value {
	if v == nil {
		return v
	}
	text := v.text
	if v.kind == later && strings.HasPrefix(strings.TrimSpace(v.sample), "{") {
		text = v.sample // only names of resources are filled in later
	} else if v.kind != scalar {
		return v
	}
	docs, err := (&reader{}).readJSON([]byte(text))
	if err != nil || len(docs) != 1 {
		return unsure(v.line)
	}
	return docs[0].change(func(d *value) *value { d.line = v.line; return d })
}

// key finds a setting whatever its letter case is, as IAM does.
func (v *value) key(name string) *value {
	if v == nil || v.kind != dict {
		return v
	}
	if found := v.get(name); found != nil {
		return found
	}
	for _, key := range v.keys {
		if strings.EqualFold(key, name) {
			return v.get(key)
		}
	}
	return nil
}

// statements calls f for each part that allows something.
func statements(p *value, r *tally, f func(*value)) {
	if p == nil {
		return
	}
	list := p.key("Statement")
	items, known := list.each()
	for _, s := range items {
		switch a := s.key("Effect").is("Allow"); {
		case s.kind == later || a == unclear:
			known = false
		case a == yes:
			f(s)
		}
	}
	if !known {
		r.unknown(p, "a part of the policy is filled in later")
	}
}

// contains says if one of the entries is this text.
func contains(v *value, texts ...string) answer {
	items, known := v.each()
	out := no
	if !known {
		out = v.is(texts...)
		if out == absent {
			out = unclear
		}
	}
	for _, item := range items {
		switch item.is(texts...) {
		case yes:
			return yes
		case unclear:
			out = unclear
		}
	}
	return out
}

func everybody(s *value) answer {
	p := s.key("Principal")
	switch {
	case s.key("NotPrincipal") != nil:
		return yes
	case p == nil:
		return no
	case p.kind == dict:
		a := contains(p.key("AWS"), "*")
		if p.key("AWS") == nil && p.open {
			return unclear
		}
		if p.get("*") != nil {
			return yes
		}
		return a
	}
	return contains(p, "*")
}

// entries returns the values of a condition or a pattern list. A value that is
// filled in later gives its fixed part with the text of fill in between.
func entries(v *value, fill string) (out []string, known bool) {
	items, known := v.each()
	if !known {
		items = []*value{v}
	}
	for _, item := range items {
		switch {
		case item.kind == scalar:
			out = append(out, item.text)
		case item.sample != "":
			out = append(out, item.sample)
			known = false
		default:
			out = append(out, item.text+fill+item.suffix)
			known = false
		}
	}
	return out, known
}

// references says that each entry is fixed or is a whole reference to a resource.
func references(v *value) bool {
	items, known := v.each()
	if !known {
		items = []*value{v}
	}
	return !slices.ContainsFunc(items, func(v *value) bool { return v.kind != scalar && !v.ref })
}

var (
	// Keys that say nothing about who it is.
	harmless = []string{"aws:securetransport", "s3:tlsversion", "s3:x-amz-acl", "s3:x-amz-server-side-encryption", "aws:useragent", "aws:referer",
		"aws:currenttime", "aws:epochtime", "s3:prefix", "s3:delimiter", "s3:max-keys"}
	// Keys with the same form as one that package awspolicy knows.
	sameForm = map[string]string{"kms:calleraccount": "aws:sourceaccount", "aws:sourceowner": "aws:sourceaccount", "s3:dataaccesspointaccount": "aws:sourceaccount",
		"s3:dataaccesspointarn": "aws:sourcearn", "ec2:sourceinstancearn": "aws:sourcearn", "lambda:sourcefunctionarn": "aws:sourcearn", "aws:ec2instancesourcevpc": "aws:sourcevpc"}
	judged = []string{"aws:sourcearn", "aws:sourceaccount", "aws:sourceorgid", "aws:sourceorgpaths", "aws:principalarn", "aws:principalaccount",
		"aws:principalorgid", "aws:principalorgpaths", "aws:sourcevpc", "aws:sourcevpce", "aws:vpcsourceip", "aws:sourceip", "sts:externalid"}
	// What a later value can turn out to be.
	fillings = []string{"123456789012", "o-aaaaaaaaaa", "vpc-1", "192.0.2.1/32", "arn:aws:iam::123456789012:root"}
	userIDRX = regexp.MustCompile(`^(?:A[A-Z0-9]{15,}|[0-9]{12})(?::|$)`)
)

// limit says if one condition keeps strangers out.
func limit(operator, key string, v *value) answer {
	key, _, _ = strings.Cut(strings.ToLower(key), "/")
	if same := sameForm[key]; same != "" {
		key = same
	}
	if key == "aws:userid" {
		if texts, known := entries(v, "*"); known && len(texts) > 0 {
			if slices.ContainsFunc(texts, func(s string) bool { return !userIDRX.MatchString(s) }) {
				return no
			}
			key, v = "aws:sourceaccount", &value{kind: scalar, text: "123456789012"} // one role or user; the operator still counts
		}
	}
	switch {
	case key == "elasticfilesystem:accessedviamounttarget" && strings.EqualFold(operator, "Bool") && v.is("true") == yes:
		return yes // only from inside the network
	case slices.Contains(harmless, key):
		return no
	case !slices.Contains(judged, key):
		return unclear
	}
	named := func(operator string, values []string) bool {
		return awspolicy.Condition{operator: {key: values}}.Limits().Named()
	}
	widest, known := entries(v, "*")
	if len(widest) == 0 {
		return no
	}
	if named(operator, widest) {
		return yes
	}
	if plain, ok := strings.CutSuffix(strings.ToLower(operator), "ifexists"); ok && key == "aws:sourceip" && named(plain, widest) {
		return unclear // the address is only missing for calls inside AWS
	}
	if known {
		return no
	}
	for _, fill := range fillings {
		if values, _ := entries(v, fill); named(operator, values) {
			return unclear
		}
	}
	if references(v) && named("StringEquals", []string{"123456789012"}) == named(operator, []string{"123456789012"}) {
		return unclear // it is the name of something in this file
	}
	return no
}

// conditions calls f for each condition of a statement. It is false when a part of
// them is filled in later.
func conditions(s *value, f func(operator, key string, v *value)) bool {
	c := s.key("Condition")
	if c == nil {
		return true
	}
	if c.kind != dict {
		return false
	}
	known := !c.open
	for _, operator := range c.keys {
		test := c.fields[operator]
		if test.kind != dict {
			known = false
			continue
		}
		known = known && !test.open
		for _, key := range test.keys {
			f(operator, key, test.fields[key])
		}
	}
	return known
}

// limited says if the conditions of a statement keep strangers out.
func limited(s *value) answer {
	out := no
	known := conditions(s, func(operator, key string, v *value) {
		switch a := limit(operator, key, v); {
		case a == yes, out == yes:
			out = yes
		case a == unclear:
			out = unclear
		}
	})
	if !known && out == no {
		return unclear
	}
	return out
}

func publicPolicy(t *target) outcome {
	place := policyPlaces[t.kind]
	if place == "" {
		return lambdaPermission(t)
	}
	var r tally
	statements(policy(t.v.get(place)), &r, func(s *value) {
		who, limit := everybody(s), limited(s)
		switch {
		case who == no || limit == yes:
		case who == yes && limit == no:
			r.fail(s, "a statement allows everybody, without a condition that limits it")
		default:
			r.unknown(s, "who a statement allows depends on a later value or on a condition that is not judged here")
		}
	})
	return r.result()
}

func lambdaPermission(t *target) outcome {
	v := t.prop("Principal", "principal")
	who := v.is("*")
	if who == no || who == absent {
		return pass()
	}
	out := no
	for _, l := range [][3]string{{"SourceArn", "source_arn", "aws:SourceArn"}, {"SourceAccount", "source_account", "aws:SourceAccount"}, {"PrincipalOrgID", "principal_org_id", "aws:PrincipalOrgID"}} {
		if item := t.prop(l[0], l[1]); item != nil {
			if a := limit("ArnLike", l[2], item); a == yes || a == unclear && out == no {
				out = a
			}
		}
	}
	kind := t.prop("FunctionUrlAuthType", "function_url_auth_type")
	switch {
	case out == yes, kind.is("NONE") == yes: // a public function address has its own check
		return pass()
	case who == unclear:
		return unknown(v, "the principal is filled in later")
	case out == unclear || kind.is("NONE") == unclear:
		return unknown(v, "everybody may call the function, and what limits this is filled in later")
	}
	return fail(v, "everybody may call the function")
}

var rightsTypes = []string{"AWS::IAM::Policy", "AWS::IAM::ManagedPolicy", "AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group", "AWS::IAM::RolePolicy", "AWS::IAM::UserPolicy", "AWS::IAM::GroupPolicy",
	"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy", "aws_iam_role", "aws_iam_*_policy_attachment", "aws_iam_policy_attachment", "aws_iam_*_policy_attachments_exclusive"}

// rights calls f for each statement of each policy in the resource.
func rights(t *target, r *tally, f func(*value)) {
	statements(policy(t.prop("PolicyDocument", "policy")), r, f)
	list := t.prop("Policies", "inline_policy")
	items, known := list.each()
	for _, p := range items {
		if t.terraform {
			statements(policy(p.get("policy")), r, f)
		} else {
			statements(policy(p.get("PolicyDocument")), r, f)
		}
	}
	if !known {
		r.unknown(list, "a policy is filled in later")
	}
}

// matching looks for an entry whose pattern passes the test. The answer is unclear
// when one that is filled in later could pass it.
func matching(v *value, test func(pattern string) bool) (hit string, a answer) {
	items, known := v.each()
	if !known {
		items = []*value{v}
	}
	a = no
	for _, item := range items {
		one := []*value{item}
		text, fixed := entries(&value{kind: list, items: one}, "*")
		switch {
		case !test(text[0]):
		case fixed, item.sample != "", test(item.text + "zz" + item.suffix):
			return shown(item), yes
		default:
			a = unclear
		}
	}
	return hit, a
}

func matchesAll(texts ...string) func(string) bool {
	return func(pattern string) bool {
		return !slices.ContainsFunc(texts, func(text string) bool { return !awspolicy.Match(pattern, text) })
	}
}

var (
	everyAction   = matchesAll("iam:CreateUser", "s3:GetObject", "ec2:RunInstances", "zz:zz")
	everyResource = matchesAll("arn:aws:iam::123456789012:role/zz", "arn:aws:s3:::zz/zz")
	partitionRX   = regexp.MustCompile(`(?i)^arn:aws[a-z-]*:`)

	// Each of these leads to all rights when it is allowed on every resource.
	strongActions = []string{"iam:PassRole", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:AttachGroupPolicy",
		"iam:PutUserPolicy", "iam:PutRolePolicy", "iam:PutGroupPolicy", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:UpdateAssumeRolePolicy", "iam:AddUserToGroup"}
	adminPolicies = []string{"AdministratorAccess", "IAMFullAccess"}
)

func strong(pattern string) bool {
	return slices.ContainsFunc(strongActions, func(action string) bool { return awspolicy.Match(pattern, action) })
}

// everyIdentity says if the pattern covers all roles, users, groups or policies of
// an account.
func everyIdentity(pattern string) bool {
	pattern = partitionRX.ReplaceAllString(pattern, "arn:aws:")
	account := awspolicy.AccountOf(pattern)
	if account == "" {
		account = "123456789012"
	}
	return slices.ContainsFunc([]string{"role", "user", "group", "policy"}, func(kind string) bool {
		return awspolicy.Match(pattern, "arn:aws:iam::"+account+":"+kind+"/zz")
	})
}

// reach says how much of a kind of resource a statement covers.
func reach(s *value, test func(string) bool) answer {
	if s.key("Resource") == nil && s.key("NotResource") != nil {
		return unclear // all except some
	}
	_, a := matching(s.key("Resource"), test)
	return a
}

// conditional says if a condition that is not judged here can narrow the rights.
func conditional(s *value) bool {
	narrow := false
	known := conditions(s, func(_, key string, _ *value) {
		narrow = narrow || !slices.Contains([]string{"aws:securetransport", "s3:tlsversion"}, strings.ToLower(key))
	})
	return narrow || !known
}

func adminRights(t *target) outcome {
	var r tally
	rights(t, &r, func(s *value) {
		if s.key("Action") == nil && s.key("NotAction") != nil {
			if reach(s, everyResource) != no && leftOver(s) == "" {
				r.unknown(s, "a statement allows everything except some actions")
			}
			return
		}
		_, action := matching(s.key("Action"), everyAction)
		resource := reach(s, everyResource)
		switch {
		case action == no || resource == no:
		case action == yes && resource == yes && !conditional(s):
			r.fail(s, "a statement allows every action on every resource")
		default:
			r.unknown(s, "a statement can allow every action; a later value or a condition decides")
		}
	})
	attached := t.prop("ManagedPolicyArns", "managed_policy_arns")
	if t.terraform && attached == nil {
		if attached = t.v.get("policy_arns"); attached == nil {
			if one := t.v.get("policy_arn"); one != nil { // one name, also when part of it is filled in later
				attached = &value{kind: list, line: one.line, items: []*value{one}}
			}
		}
	}
	items, known := attached.each()
	for _, a := range items {
		for _, name := range adminPolicies {
			switch a.endsWith(":policy/" + name) {
			case yes:
				r.fail(a, "the policy %s is attached", name)
			case unclear:
				if !a.ref {
					known = false
				}
			}
		}
	}
	if !known {
		r.unknown(attached, "an attached policy is filled in later")
	}
	return r.result()
}

// leftOver is a strong action that a statement with NotAction still allows.
func leftOver(s *value) string {
	except, known := s.key("NotAction").texts()
	if !known {
		return ""
	}
	for _, action := range strongActions {
		if !slices.ContainsFunc(except, func(pattern string) bool { return awspolicy.Match(pattern, action) }) {
			return action
		}
	}
	return ""
}

func escalationRights(t *target) outcome {
	var r tally
	rights(t, &r, func(s *value) {
		what, action := "", no
		if s.key("Action") == nil {
			if what = leftOver(s); what != "" {
				what, action = "everything except some actions, so also "+what+",", yes
			}
		} else if what, action = matching(s.key("Action"), strong); action == yes {
			if _, all := matching(s.key("Action"), everyAction); all != no && reach(s, everyResource) != no {
				return // the check of all rights tells it
			}
		}
		resource := reach(s, everyIdentity)
		switch {
		case action == no || resource == no:
		case action == yes && resource == yes && !conditional(s):
			r.fail(s, "%s is allowed on every resource", what)
		case action == yes:
			r.unknown(s, "%s is allowed, and a later value or a condition decides on what", what)
		default:
			r.unknown(s, "an action is filled in later")
		}
	})
	return r.result()
}

func roleTrust(t *target) outcome {
	var r tally
	statements(policy(t.prop("AssumeRolePolicyDocument", "assume_role_policy")), &r, func(s *value) {
		who, limit := everybody(s), limited(s)
		external := false
		conditions(s, func(_, key string, v *value) { external = external || strings.EqualFold(key, "sts:ExternalId") })
		switch {
		case who == no || limit == yes:
		case who == yes && limit == no && external:
			r.fail(s, "every account that knows the external ID can use the role")
		case who == yes && limit == no:
			r.fail(s, "every AWS account can use the role")
		default:
			r.unknown(s, "who can use the role depends on a later value or on a condition that is not judged here")
		}
	})
	return r.result()
}

// Sign-in services that are open to the public.
var publicSignIn = []string{awspolicy.GitHub, "gitlab.com", "app.terraform.io", "oidc.circleci.com", "accounts.google.com", "cognito-identity.amazonaws.com", "agent.buildkite.com"}

func roleSubject(t *target) outcome {
	var r tally
	found := false
	statements(policy(t.prop("AssumeRolePolicyDocument", "assume_role_policy")), &r, func(s *value) {
		p := s.key("Principal")
		if p != nil && p.kind != dict {
			return // every AWS account, which has its own check
		}
		federated := p.key("Federated")
		names, known := federated.each()
		if !known {
			names = []*value{federated}
		}
		for _, n := range names {
			// An address with a path, such as HOST/NAME, belongs to one organization.
			text := strings.TrimRight(strings.ToLower(n.text+n.suffix), "/")
			i := slices.IndexFunc(publicSignIn, func(host string) bool { return strings.HasSuffix(text, host) })
			if i < 0 {
				if n.kind != scalar && !n.ref && n.sample == "" {
					r.unknown(s, "the sign-in service is filled in later")
				}
				continue
			}
			found = true
			switch subject(s, publicSignIn[i]) {
			case no:
				r.fail(s, "no condition names whose projects of %s can use the role", publicSignIn[i])
			case unclear:
				r.unknown(s, "a part of the condition is filled in later or is not judged here")
			}
		}
	})
	if !found && r.open.seen == nil {
		return outcome{}
	}
	return r.result()
}

// subject says if a condition names the allowed callers of the sign-in service.
func subject(s *value, host string) answer {
	out := no
	known := conditions(s, func(operator, key string, v *value) {
		names := func(operator, fill string) bool {
			values, _ := entries(v, fill)
			return awspolicy.Condition{operator: {key: values}}.NamesSource(host)
		}
		plain, exists := strings.CutSuffix(strings.ToLower(operator), "ifexists")
		switch _, fixed := entries(v, "*"); {
		case out == yes:
		case names(operator, "*"):
			out = yes
		case exists && names(plain, "*"), !fixed && (names(operator, "a/b") || names(operator, "repo:a/b") || names(operator, "a")):
			out = unclear
		}
	})
	if !known && out == no {
		return unclear
	}
	return out
}
