package collect

import (
	"cmp"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/awspolicy"
	"github.com/1sec-project/1sec/internal/core"
)

// Small rights that lead to full rights. Every right is judged for the very
// user, role or policy that the step needs, so a right over nobody important
// is no finding.

// awsPassed are services that run something with a role that they are given.
// Of each list in needs, one action is enough.
var awsPassed = []struct {
	service, does string
	needs         [][]string
}{
	{"ec2.amazonaws.com", "start a machine with", [][]string{{"ec2:RunInstances"}}},
	{"lambda.amazonaws.com", "make a function with", [][]string{{"lambda:CreateFunction"}, {"lambda:InvokeFunction", "lambda:AddPermission", "lambda:CreateEventSourceMapping"}}},
	{"ecs-tasks.amazonaws.com", "start a container with", [][]string{{"ecs:RegisterTaskDefinition"}, {"ecs:RunTask", "ecs:StartTask", "ecs:CreateService"}}},
	{"cloudformation.amazonaws.com", "make a CloudFormation stack with", [][]string{{"cloudformation:CreateStack"}}},
	{"glue.amazonaws.com", "run a Glue job with", [][]string{{"glue:CreateJob"}, {"glue:StartJobRun", "glue:CreateTrigger"}}},
	{"codebuild.amazonaws.com", "run a build with", [][]string{{"codebuild:CreateProject"}, {"codebuild:StartBuild", "codebuild:StartBuildBatch"}}},
	{"sagemaker.amazonaws.com", "open a notebook with", [][]string{{"sagemaker:CreateNotebookInstance"}, {"sagemaker:CreatePresignedNotebookInstanceUrl"}}},
}

var awsClimbActions = func() []string {
	all := []string{"iam:CreatePolicyVersion", "iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:AttachGroupPolicy", "iam:PutGroupPolicy",
		"iam:AddUserToGroup", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:UpdateAssumeRolePolicy", "iam:PassRole", "sts:AssumeRole"}
	for _, p := range awsPassed {
		all = append(all, slices.Concat(p.needs...)...)
	}
	return all
}()

// climbing keeps the statements that name one of the actions, also refusals.
func climbing(statements []awsStatement) []awsStatement {
	var kept []awsStatement
	for _, s := range statements {
		if slices.ContainsFunc(awsClimbActions, s.names) {
			kept = append(kept, s)
		}
	}
	return kept
}

// managedRights gives what the common policies of AWS allow. Their text is not
// in the answer of AWS.
func managedRights(arn string) []awsStatement {
	name, ours := strings.CutPrefix(arn, "arn:aws:iam::aws:policy/")
	service := awsManagedWide[name]
	if !ours || service == "" {
		return nil
	}
	if service == awsEverything {
		return []awsStatement{{Effect: "Allow", NotAction: awsTexts{"iam:*", "organizations:*", "account:*"}, Resource: awsTexts{"*"}}}
	}
	rights := []awsStatement{{Effect: "Allow", Action: awsTexts{service + ":*"}, Resource: awsTexts{"*"}}}
	if service == "lambda" {
		rights = append(rights, awsStatement{Effect: "Allow", Action: awsTexts{"iam:PassRole"}, Resource: awsTexts{"*"},
			Condition: awspolicy.Condition{"StringEquals": {"iam:PassedToService": {"lambda.amazonaws.com"}}}})
	}
	return rights
}

// awsActor is a user, group or role with everything that it may do.
type awsActor struct {
	awsIdentity
	all      []awsStatement
	policies []string // ARNs of own policies of the account
	teams    []*awsActor
	full     bool // has full rights already
}

// may judges one action on one resource. An empty target stands for a thing
// that does not exist yet, whose name can be chosen to fit.
func (a *awsActor) may(action, target, service string) bool {
	allowed := false
	for _, s := range a.all {
		if !s.names(action) {
			continue
		}
		if strings.EqualFold(s.Effect, "Deny") {
			if len(s.Condition) == 0 && (slices.Contains(s.Resource, "*") || target != "" && s.covers(target)) {
				return false
			}
			continue
		}
		if s.permits(action) && s.covers(target) && (len(s.Condition) == 0 || passesTo(s.Condition, service)) {
			allowed = true
		}
	}
	return allowed
}

func (s awsStatement) covers(target string) bool {
	matches := func(patterns awsTexts) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool { return awspolicy.Match(pattern, target) })
	}
	switch {
	case target == "":
		return len(s.Resource)+len(s.NotResource) > 0
	case len(s.NotResource) > 0:
		return !matches(s.NotResource)
	}
	return matches(s.Resource)
}

// passesTo is true for a condition that only says which service may get a role,
// and names this one.
func passesTo(c awspolicy.Condition, service string) bool {
	if service == "" || len(c) != 1 {
		return false
	}
	for operator, keys := range c {
		operator = strings.TrimSuffix(strings.ToLower(operator), "ifexists")
		if operator != "stringequals" && operator != "stringlike" && operator != "stringequalsignorecase" || len(keys) != 1 {
			return false
		}
		for key, values := range keys {
			return strings.EqualFold(key, "iam:PassedToService") &&
				slices.ContainsFunc(values, func(value string) bool { return awspolicy.Match(value, service) })
		}
	}
	return false
}

// admits is true when the trust policy of a role lets a user or role of the
// same account in.
func (role *awsActor) admits(a *awsActor, account string) bool {
	return slices.ContainsFunc(role.trust, func(s awsStatement) bool {
		return s.permits("sts:AssumeRole") && len(s.Condition) == 0 && slices.ContainsFunc(s.Principal["AWS"], func(name string) bool {
			if name == a.arn { // named itself, so it needs no right of its own
				return true
			}
			everybody := name == "*" || name == account || strings.HasSuffix(name, ":iam::"+account+":root")
			return everybody && a.may("sts:AssumeRole", role.arn, "")
		})
	})
}

// actors puts the rights of users, groups and roles together. What a boundary
// limits, and what AWS keeps itself, is left out.
func (f *awsFacts) actors() []*awsActor {
	rights, own := map[string][]awsStatement{}, map[string]bool{}
	for _, p := range f.policies {
		rights[p.arn], own[p.arn] = p.rights, true
	}
	groups := map[string]*awsActor{}
	var out []*awsActor
	for _, who := range f.people {
		if who.bounded || who.serviceRole || strings.Contains(who.arn, ":role/aws-reserved/") {
			continue
		}
		who.arn = cmp.Or(who.arn, "arn:aws:iam::"+f.account+":"+who.kind+"/"+who.name)
		a := &awsActor{awsIdentity: who, all: slices.Clone(who.rights)}
		for _, arn := range who.managed {
			if own[arn] {
				a.policies = append(a.policies, arn)
				a.all = append(a.all, rights[arn]...)
			} else {
				a.all = append(a.all, managedRights(arn)...)
			}
		}
		if who.kind == "group" {
			groups[who.name] = a
		}
		out = append(out, a)
	}
	full := map[string]map[string]string{"user": f.admins("user"), "group": f.admins("group"), "role": f.admins("role")}
	for _, a := range out {
		a.full = full[a.kind][a.name] != ""
		if a.kind != "user" {
			continue
		}
		for _, name := range a.groups {
			if team := groups[name]; team != nil {
				a.teams = append(a.teams, team)
				a.policies = append(a.policies, team.policies...)
				a.all = append(a.all, team.all...)
			}
		}
		for i, s := range a.all { // the only variable that says who it is
			s.Resource, s.NotResource = slices.Clone(s.Resource), slices.Clone(s.NotResource)
			for _, list := range []awsTexts{s.Resource, s.NotResource} {
				for j := range list {
					list[j] = strings.ReplaceAll(list[j], "${aws:username}", a.name)
				}
			}
			a.all[i] = s
		}
	}
	return out
}

func shortARN(arn string) string { return arn[strings.LastIndexByte(arn, '/')+1:] }

// stepAlone is a way up that needs nobody else.
func (a *awsActor) stepAlone() string {
	for _, arn := range a.policies {
		if a.may("iam:CreatePolicyVersion", arn, "") {
			return "It may change its own policy " + shortARN(arn) + "."
		}
	}
	either := func(kind, arn string) bool {
		return a.may("iam:Attach"+kind+"Policy", arn, "") || a.may("iam:Put"+kind+"Policy", arn, "")
	}
	if a.kind == "user" && either("User", a.arn) || a.kind == "role" && either("Role", a.arn) {
		return "It may give itself another policy."
	}
	for _, team := range a.teams {
		if either("Group", team.arn) {
			return "It may give another policy to its group " + team.name + "."
		}
	}
	return ""
}

// stepTo is a way up over somebody who has full rights or can get them.
func (a *awsActor) stepTo(to *awsActor, account string) string {
	switch to.kind {
	case "group":
		if a.kind == "user" && a.may("iam:AddUserToGroup", to.arn, "") {
			return "It may join the group " + to.name + "."
		}
	case "user":
		if a.may("iam:CreateAccessKey", to.arn, "") {
			return "It may make an access key for the user " + to.name + "."
		}
		if a.may("iam:CreateLoginProfile", to.arn, "") || a.may("iam:UpdateLoginProfile", to.arn, "") {
			return "It may set the password of the user " + to.name + "."
		}
	case "role":
		if to.admits(a, account) {
			return "It may use the role " + to.name + "."
		}
		if a.may("iam:UpdateAssumeRolePolicy", to.arn, "") {
			return "It may change who can use the role " + to.name + "."
		}
		for _, p := range awsPassed {
			trusted := slices.ContainsFunc(to.trust, func(s awsStatement) bool {
				return s.permits("sts:AssumeRole") && slices.Contains(s.Principal["Service"], p.service)
			})
			if !trusted || !a.may("iam:PassRole", to.arn, p.service) {
				continue
			}
			missing := slices.ContainsFunc(p.needs, func(oneOf []string) bool {
				return !slices.ContainsFunc(oneOf, func(action string) bool { return a.may(action, "", "") })
			})
			if !missing {
				return "It may " + p.does + " the role " + to.name + "."
			}
		}
	}
	return ""
}

func findWaysUp(f *awsFacts) []awsFinding {
	var found []awsFinding
	var reached, rest []*awsActor
	report := func(a *awsActor, way string) {
		name := a.kind + "/" + a.name
		found = append(found, awsFinding{region: awsGlobal, resource: name, name: name, severity: core.SeverityMedium, detail: way, group: way})
	}
	for _, a := range f.actors() {
		switch way := a.stepAlone(); {
		case a.full:
			reached = append(reached, a)
		case a.kind == "group": // its members are judged
		case way != "":
			report(a, way)
			reached = append(reached, a)
		default:
			rest = append(rest, a)
		}
	}
	// Each round looks only at those that the round before it added.
	for len(reached) > 0 {
		var next, left []*awsActor
		for _, a := range rest {
			way := ""
			for _, to := range reached {
				if way = a.stepTo(to, f.account); way != "" {
					if !to.full {
						way += " From there it is a step to full rights."
					}
					break
				}
			}
			if way == "" {
				left = append(left, a)
				continue
			}
			report(a, way)
			next = append(next, a)
		}
		reached, rest = next, left
	}
	return found
}
