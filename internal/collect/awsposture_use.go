package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// The check for rights that nobody uses asks IAM for a report about each user
// and role with broad rights. It runs only with unused_rights: true.

const (
	awsUnusedRights = "unused_rights"
	awsMaxReports   = 200 // users and roles in one scan
	awsReportsAhead = 20  // reports that AWS works on at a time
	awsReportLimit  = 10 * time.Minute
	awsEverything   = "*" // stands for every service
)

// awsServiceUse is one service that a user or role may use. last is zero when
// AWS knows of no use; it looks back at least 400 days.
type awsServiceUse struct {
	name string
	last time.Time
}

// awsManagedWide gives the services that common policies of AWS open in full.
// The text of these policies is not in the answer.
var awsManagedWide = map[string]string{
	"AdministratorAccess": awsEverything, "PowerUserAccess": awsEverything, "IAMFullAccess": "iam",
	"AmazonS3FullAccess": "s3", "AmazonEC2FullAccess": "ec2", "AmazonRDSFullAccess": "rds", "AmazonDynamoDBFullAccess": "dynamodb",
	"AWSLambda_FullAccess": "lambda", "AmazonSQSFullAccess": "sqs", "AmazonSNSFullAccess": "sns", "AmazonSSMFullAccess": "ssm",
	"CloudWatchLogsFullAccess": "logs",
}

// wideServices names the services that a policy opens in full, on every
// resource and without a condition.
func wideServices(statements []awsStatement) []string {
	var wide []string
	for _, s := range statements {
		if !strings.EqualFold(s.Effect, "Allow") || len(s.Condition) > 0 || !slices.Contains(s.Resource, "*") {
			continue
		}
		if len(s.NotAction) > 0 { // everything except the named ones
			wide = append(wide, awsEverything)
		}
		for _, action := range s.Action {
			service, rest, _ := strings.Cut(strings.ToLower(action), ":")
			switch {
			case action != "" && strings.Trim(action, "*:") == "":
				wide = append(wide, awsEverything)
			case rest == "*" && awsPlainRX.MatchString(service):
				wide = append(wide, service)
			}
		}
	}
	return wide
}

// wideRights names the services that a user or role may use in full, through
// its own policies and its groups.
func (f *awsFacts) wideRights() map[string][]string {
	policies, groups := map[string][]string{}, map[string][]string{}
	for name, service := range awsManagedWide {
		policies["arn:aws:iam::aws:policy/"+name] = []string{service}
	}
	for _, p := range f.policies {
		policies[p.arn] = p.wide
	}
	own := func(who awsIdentity) []string {
		wide := slices.Clone(who.wide)
		for _, arn := range who.managed {
			wide = append(wide, policies[arn]...)
		}
		return wide
	}
	for _, who := range f.people {
		if who.kind == "group" {
			groups[who.name] = own(who)
		}
	}
	rights := map[string][]string{}
	for _, who := range f.people {
		// A boundary can take the rights away again, and roles under these paths
		// are kept by AWS and by IAM Identity Center.
		if who.kind == "group" || who.bounded || who.serviceRole || strings.Contains(who.arn, ":role/aws-reserved/") {
			continue
		}
		wide := own(who)
		for _, group := range who.groups {
			wide = append(wide, groups[group]...)
		}
		slices.Sort(wide)
		if wide = slices.Compact(wide); slices.Contains(wide, awsEverything) {
			wide = []string{awsEverything}
		}
		if len(wide) > 0 {
			rights[who.kind+"/"+who.name] = wide
		}
	}
	return rights
}

// readUse asks when the users and roles with broad rights last used each
// service. It needs the facts of readRights.
func (c *AWSPostureCollector) readUse(ctx context.Context, f *awsFacts) {
	ctx, cancel := context.WithTimeout(ctx, awsReportLimit)
	defer cancel()
	defer func() {
		if ctx.Err() != nil { // the rest was not read
			f.note(callUse, awsGlobal, ctx.Err())
		}
	}()
	rights := f.wideRights()
	var wanted []*awsIdentity
	for i := range f.people {
		who := &f.people[i]
		if who.wide = rights[who.kind+"/"+who.name]; len(who.wide) == 0 {
			continue
		}
		if who.created.IsZero() || !strings.HasPrefix(who.arn, "arn:aws:iam::"+f.account+":"+who.kind+"/") {
			f.note(callUse, awsGlobal, awsMissing(callAuthorization, "a user or role has no valid name or date"))
			continue
		}
		if f.now.Sub(who.created) > awsKeyAge { // a new one had no time to use its rights
			wanted = append(wanted, who)
		}
	}
	// The widest first, and every time the same ones.
	slices.SortStableFunc(wanted, func(a, b *awsIdentity) int {
		return cmp.Or(cmp.Compare(a.wide[0], b.wide[0]), cmp.Compare(a.arn, b.arn))
	})
	if len(wanted) > awsMaxReports {
		f.note(callUse, awsGlobal, awsMissing(callUse, fmt.Sprintf("more users and roles with broad rights than the limit of %d", awsMaxReports)))
		wanted = wanted[:awsMaxReports]
	}
	for group := range slices.Chunk(wanted, awsReportsAhead) {
		jobs := make([]string, len(group))
		for i, who := range group {
			var made struct {
				Job string `xml:"GenerateServiceLastAccessedDetailsResult>JobId"`
			}
			err := c.get(ctx, callMakeUse, awsGlobal, "", url.Values{"Arn": {who.arn}}, &made)
			if awsNotFound(err, awsNoSuchEntity) {
				continue // it was deleted since the list was made
			}
			if err == nil && (made.Job == "" || len(made.Job) > 128) {
				err = awsMissing(callMakeUse, "the answer has no job")
			}
			f.note(callMakeUse, awsGlobal, err)
			if hopeless(ctx, err) {
				return
			}
			if err == nil {
				jobs[i] = made.Job
			}
		}
		for i, who := range group {
			if jobs[i] == "" {
				continue
			}
			use, err := c.serviceUse(ctx, jobs[i])
			f.note(callUse, awsGlobal, err)
			if hopeless(ctx, err) {
				return
			}
			who.use, who.useKnown = use, err == nil
		}
	}
}

// hopeless is true when the next call would fail in the same way.
func hopeless(ctx context.Context, err error) bool {
	var callErr *awsCallError
	return ctx.Err() != nil || errors.As(err, &callErr) && callErr.denied()
}

var errAWSNotReady = errors.New("the report is not ready")

func (c *AWSPostureCollector) serviceUse(ctx context.Context, job string) ([]awsServiceUse, error) {
	var use []awsServiceUse
	page := func(data []byte) (string, error) {
		var out struct {
			Result *struct {
				Status   string `xml:"JobStatus"`
				Services []struct {
					Name string `xml:"ServiceNamespace"`
					Last string `xml:"LastAuthenticated"`
				} `xml:"ServicesLastAccessed>member"`
				More bool   `xml:"IsTruncated"`
				Next string `xml:"Marker"`
			} `xml:"GetServiceLastAccessedDetailsResult"`
		}
		if err := callUse.decode(data, &out); err != nil {
			return "", err
		}
		switch {
		case out.Result != nil && out.Result.Status == "IN_PROGRESS":
			return "", errAWSNotReady
		case out.Result == nil || out.Result.Status != "COMPLETED":
			return "", awsMissing(callUse, "AWS could not make the report")
		case out.Result.More && out.Result.Next == "":
			return "", awsMissing(callUse, "the next page has no name")
		}
		for _, s := range out.Result.Services {
			one := awsServiceUse{name: s.Name}
			if !awsNameRX.MatchString(s.Name) {
				return "", awsMissing(callUse, "a service has no valid name")
			}
			if s.Last != "" {
				at, err := time.Parse(time.RFC3339, s.Last)
				if err != nil {
					return "", awsMissing(callUse, "a date cannot be read")
				}
				one.last = at
			}
			use = append(use, one)
		}
		return out.Result.Next, nil
	}
	for try := 0; ; try++ {
		use = nil
		err := c.pages(ctx, callUse, awsGlobal, "", url.Values{"JobId": {job}}, page)
		if !errors.Is(err, errAWSNotReady) || try == 30 {
			return use, err
		}
		if err := c.pause(ctx, 2*time.Second); err != nil {
			return nil, err
		}
	}
}

func findUnusedRights(f *awsFacts) []awsFinding {
	// A full-rights finding of the same user or role already alerts.
	told := map[string]bool{}
	for _, finding := range slices.Concat(findAdminPolicy(f), findAdminCompute(f)) {
		told[finding.name], told["role/"+finding.name] = true, true
	}
	for _, finding := range findAdminKey(f) {
		told["user/"+finding.name] = true
	}
	var found []awsFinding
	for _, who := range f.people {
		if !who.useKnown {
			continue
		}
		everything := slices.Contains(who.wide, awsEverything)
		var used, unused []string
		for _, service := range who.use {
			switch {
			case !everything && !slices.Contains(who.wide, service.name):
			case f.now.Sub(service.last) > awsKeyAge: // also without a date
				unused = append(unused, service.name)
			default:
				used = append(used, service.name)
			}
		}
		if len(unused) == 0 {
			continue
		}
		name := who.kind + "/" + who.name
		finding := awsFinding{region: awsGlobal, resource: name, name: name, severity: core.SeverityLow, quiet: told[name]}
		switch {
		case !everything:
			finding.detail = "It may do everything in these services, but did not use them in the last 90 days: " + someServices(unused) + "."
		case len(used) > 0:
			finding.detail = fmt.Sprintf("It has broad rights to all services, but used only %d of %d in the last 90 days: %s.", len(used), len(used)+len(unused), someServices(used))
		default:
			finding.severity, finding.quiet = core.SeverityMedium, false
			finding.detail = "It has broad rights to all services, but used none of them in the last 90 days."
		}
		found = append(found, finding)
	}
	return found
}

func someServices(names []string) string {
	slices.Sort(names)
	text := strings.Join(names[:min(len(names), awsMaxNamed)], ", ")
	if more := len(names) - awsMaxNamed; more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	return text
}
