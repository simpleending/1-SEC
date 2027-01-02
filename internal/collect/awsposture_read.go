package collect

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/awspolicy"
)

// awsFacts is what one round of reading learned. The checks look at nothing else.
type awsFacts struct {
	account string
	regions []string
	now     time.Time
	calls   map[awsPlace]*awsOutcome
	counts  map[awsPlace]int // resources; here the call holds the resource type
	noted   map[string]any   // extra facts for the bucket snapshots

	unusedRights   bool // the setting; without it, that check is left out
	summary        map[string]int
	accountBlock   *awsBlock // nil when it could not be read
	passwordLength int       // shortest allowed; 0 when it could not be read
	users          []awsUser
	people         []awsIdentity // users, groups and roles with their rights
	policies       []awsPolicy
	buckets        []awsBucket
	databases      []awsDatabase
	openSnapshots  []awsShared // shared with everybody
	groups         []awsGroup
	groupUse       map[string]awsGroupUse
	trails         []awsTrail
	detectors      map[string]awsDetector
	instances      []awsInstance
	diskEncryption map[string]bool
	functions      []awsFunction
	clusters       []awsCluster
}

type awsPlace struct {
	what   awsCall
	region string
}

type awsOutcome struct{ ok, denied, failed bool }

const awsGlobal = "global"

func (f *awsFacts) note(call awsCall, region string, err error) {
	place := awsPlace{call, region}
	o := f.calls[place]
	if o == nil {
		o = &awsOutcome{}
		f.calls[place] = o
	}
	var callErr *awsCallError
	switch {
	case err == nil:
		o.ok = true
	case errors.As(err, &callErr) && callErr.denied():
		o.denied = true
	default:
		o.failed = true
	}
}

func (f *awsFacts) count(kind, region string, n int) { f.counts[awsPlace{awsCall(kind), region}] += n }

func newAWSFacts(account string, regions []string, now time.Time) *awsFacts {
	return &awsFacts{
		account: account, regions: regions, now: now,
		calls: map[awsPlace]*awsOutcome{}, counts: map[awsPlace]int{}, noted: map[string]any{},
		groupUse: map[string]awsGroupUse{}, detectors: map[string]awsDetector{}, diskEncryption: map[string]bool{},
	}
}

// add takes over what another reader learned.
func (f *awsFacts) add(o *awsFacts) {
	for place, outcome := range o.calls {
		f.calls[place] = outcome
	}
	for place, n := range o.counts {
		f.counts[place] += n
	}
	for key, value := range o.noted {
		f.noted[key] = value
	}
	if o.summary != nil {
		f.summary = o.summary
	}
	if o.accountBlock != nil {
		f.accountBlock = o.accountBlock
	}
	f.passwordLength = max(f.passwordLength, o.passwordLength)
	f.users = append(f.users, o.users...)
	f.people = append(f.people, o.people...)
	f.policies = append(f.policies, o.policies...)
	f.buckets = append(f.buckets, o.buckets...)
	f.databases = append(f.databases, o.databases...)
	f.openSnapshots = append(f.openSnapshots, o.openSnapshots...)
	f.groups = append(f.groups, o.groups...)
	for id, use := range o.groupUse {
		f.groupUse[id] = use
	}
	f.trails = append(f.trails, o.trails...)
	for region, detector := range o.detectors {
		f.detectors[region] = detector
	}
	f.instances = append(f.instances, o.instances...)
	for region, on := range o.diskEncryption {
		f.diskEncryption[region] = on
	}
	f.functions = append(f.functions, o.functions...)
	f.clusters = append(f.clusters, o.clusters...)
}

// awsList takes the children of a list element, whatever they are called.
type awsList[T any] struct {
	Items []T `xml:",any"`
}

var errAWSNoList = errors.New("the answer has no list")

func awsMissing(call awsCall, what string) error { return fmt.Errorf("%s: %s", call, what) }

// account

func (c *AWSPostureCollector) identity(ctx context.Context) (string, error) {
	var out struct {
		Account string `xml:"GetCallerIdentityResult>Account"`
	}
	if err := c.get(ctx, callIdentity, c.regions[0], "", nil, &out); err != nil {
		return "", err
	}
	if !awsAccountRX.MatchString(out.Account) {
		return "", awsMissing(callIdentity, "the answer has no valid account ID")
	}
	if c.role.ARN != "" && out.Account != c.role.Account() {
		return "", awsMissing(callIdentity, "the keys of the role belong to another account")
	}
	return out.Account, nil
}

func (c *AWSPostureCollector) readAccount(ctx context.Context, f *awsFacts) {
	var summary struct {
		Entries []struct {
			Key   string `xml:"key"`
			Value string `xml:"value"`
		} `xml:"GetAccountSummaryResult>SummaryMap>entry"`
	}
	err := c.get(ctx, callAccount, awsGlobal, "", nil, &summary)
	values := map[string]int{}
	for _, entry := range summary.Entries {
		if n, convErr := strconv.Atoi(entry.Value); convErr == nil && n >= 0 {
			values[entry.Key] = n
		}
	}
	if err == nil {
		_, mfa := values["AccountMFAEnabled"]
		_, keys := values["AccountAccessKeysPresent"]
		if !mfa || !keys {
			err = awsMissing(callAccount, "expected values are missing")
		} else {
			f.summary = values
			f.count("account", awsGlobal, 1)
		}
	}
	f.note(callAccount, awsGlobal, err)

	var policy struct {
		Length int `xml:"GetAccountPasswordPolicyResult>PasswordPolicy>MinimumPasswordLength"`
	}
	err = c.get(ctx, callPasswordPolicy, awsGlobal, "", nil, &policy)
	if awsNotFound(err, awsNoSuchEntity) {
		policy.Length, err = 8, nil // without a policy the default of AWS applies
	}
	if err == nil && policy.Length <= 0 {
		err = awsMissing(callPasswordPolicy, "the answer has no length")
	}
	if err == nil {
		f.passwordLength = policy.Length
	}
	f.note(callPasswordPolicy, awsGlobal, err)
}

type awsUser struct {
	name            string
	password, mfa   bool
	passwordUsed    time.Time // zero when unknown or never
	passwordChanged time.Time
	keys            []awsKey // active ones only
	moreKeys        bool     // more than the report can show
}

type awsKey struct {
	label         string
	created, used time.Time
}

func (c *AWSPostureCollector) readUsers(ctx context.Context, f *awsFacts) {
	// AWS makes the report in the background and keeps it for four hours.
	err := errors.New("the report is not ready")
	for range 20 {
		var made struct {
			State string `xml:"GenerateCredentialReportResult>State"`
		}
		if err = c.get(ctx, callMakeReport, awsGlobal, "", nil, &made); err != nil || made.State == awsReportStateComplete {
			break
		}
		if err = c.pause(ctx, 3*time.Second); err != nil {
			break
		}
		err = awsMissing(callMakeReport, "the report is not ready")
	}
	f.note(callMakeReport, awsGlobal, err)
	if err != nil {
		return
	}
	var report struct {
		Content string `xml:"GetCredentialReportResult>Content"`
	}
	err = c.get(ctx, callReport, awsGlobal, "", nil, &report)
	if err == nil {
		f.users, err = parseCredentialReport(report.Content)
	}
	f.count("iam_user", awsGlobal, len(f.users))
	f.note(callReport, awsGlobal, err)
}

func parseCredentialReport(content string) ([]awsUser, error) {
	unreadable := awsMissing(callReport, "unreadable report")
	data, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(content), ""))
	if err != nil {
		return nil, unreadable
	}
	rows, err := csv.NewReader(strings.NewReader(string(data))).ReadAll()
	if err != nil || len(rows) == 0 {
		return nil, unreadable
	}
	column := map[string]int{}
	for i, name := range rows[0] {
		column[name] = i
	}
	for _, name := range []string{"user", "password_enabled", "password_last_used", "password_last_changed", "mfa_active",
		"access_key_1_active", "access_key_1_last_rotated", "access_key_1_last_used_date",
		"access_key_2_active", "access_key_2_last_rotated", "access_key_2_last_used_date"} {
		if _, ok := column[name]; !ok {
			return nil, unreadable
		}
	}
	more, hasMore := column["additional_credentials_info"]
	var users []awsUser
	var problem error
	for _, row := range rows[1:] {
		if row[column["user"]] == "<root_account>" { // the account summary covers the root user
			continue
		}
		on := func(name string) bool { return strings.EqualFold(row[column[name]], "true") }
		at := func(name string) time.Time {
			switch text := row[column[name]]; text {
			case "N/A", "no_information", "not_supported", "":
				return time.Time{}
			default:
				t, err := time.Parse(time.RFC3339, text)
				if err != nil {
					problem = unreadable
				}
				return t
			}
		}
		u := awsUser{
			name: row[column["user"]], password: on("password_enabled"), mfa: on("mfa_active"),
			passwordUsed: at("password_last_used"), passwordChanged: at("password_last_changed"),
		}
		for _, n := range []string{"1", "2"} {
			if !on("access_key_" + n + "_active") {
				continue
			}
			key := awsKey{"key-" + n, at("access_key_" + n + "_last_rotated"), at("access_key_" + n + "_last_used_date")}
			if !key.created.IsZero() { // the place changes when a key is deleted, its age does not
				key.label = "key-" + key.created.UTC().Format("20060102T150405Z")
			}
			u.keys = append(u.keys, key)
		}
		if hasMore {
			switch row[more] {
			case "", "N/A", "no_information", "not_supported":
			default:
				u.moreKeys = true
			}
		}
		if u.moreKeys {
			problem = awsMissing(callReport, "a user has more keys than the report shows")
		}
		users = append(users, u)
	}
	return users, problem
}

// awsIdentity is a user, group or role. Rights are only what the checks ask for.
type awsIdentity struct {
	kind, name  string
	groups      []string
	managed     []string // ARNs of attached policies
	openInline  []string // names of inline policies that allow everything
	bounded     bool     // a permissions boundary limits it
	serviceRole bool     // made and kept by AWS
	trust       []awsStatement

	arn      string
	created  time.Time
	rights   []awsStatement  // those of its own policies that could lead to more
	wide     []string        // services that it may use in full; "*" for all
	use      []awsServiceUse // read only with unused_rights
	useKnown bool
}

// awsTime gives the zero time for a date that cannot be read.
func awsTime(text string) time.Time {
	at, _ := time.Parse(time.RFC3339, text)
	return at
}

type awsPolicy struct {
	arn      string
	open     bool // allows everything
	attached int
	wide     []string
	rights   []awsStatement
}

type awsAttached struct {
	ARN string `xml:"PolicyArn"`
}

type awsInline struct {
	Name     string `xml:"PolicyName"`
	Document string `xml:"PolicyDocument"`
}

func (c *AWSPostureCollector) readRights(ctx context.Context, f *awsFacts) {
	var problem error
	open := func(document string) (everything bool, wide []string, rights []awsStatement) {
		statements, err := parseAWSPolicy(document)
		if err != nil {
			problem = awsMissing(callAuthorization, "a policy could not be read")
		}
		return allowsEverything(statements), wideServices(statements), climbing(statements)
	}
	identity := func(kind, name string, inline []awsInline, attached []awsAttached) awsIdentity {
		who := awsIdentity{kind: kind, name: name}
		for _, policy := range inline {
			everything, wide, rights := open(policy.Document)
			if everything {
				who.openInline = append(who.openInline, policy.Name)
			}
			who.wide = append(who.wide, wide...)
			who.rights = append(who.rights, rights...)
		}
		for _, policy := range attached {
			who.managed = append(who.managed, policy.ARN)
		}
		return who
	}
	params := url.Values{"Filter.member.1": {"User"}, "Filter.member.2": {"Group"}, "Filter.member.3": {"Role"}, "Filter.member.4": {"LocalManagedPolicy"}}
	err := c.pages(ctx, callAuthorization, awsGlobal, "", params, func(data []byte) (string, error) {
		var out struct {
			Result *struct {
				Users []struct {
					Name     string        `xml:"UserName"`
					ARN      string        `xml:"Arn"`
					Created  string        `xml:"CreateDate"`
					Groups   []string      `xml:"GroupList>member"`
					Inline   []awsInline   `xml:"UserPolicyList>member"`
					Attached []awsAttached `xml:"AttachedManagedPolicies>member"`
					Boundary string        `xml:"PermissionsBoundary>PermissionsBoundaryArn"`
				} `xml:"UserDetailList>member"`
				Groups []struct {
					Name     string        `xml:"GroupName"`
					ARN      string        `xml:"Arn"`
					Inline   []awsInline   `xml:"GroupPolicyList>member"`
					Attached []awsAttached `xml:"AttachedManagedPolicies>member"`
				} `xml:"GroupDetailList>member"`
				Roles []struct {
					Name     string        `xml:"RoleName"`
					ARN      string        `xml:"Arn"`
					Created  string        `xml:"CreateDate"`
					Path     string        `xml:"Path"`
					Trust    string        `xml:"AssumeRolePolicyDocument"`
					Inline   []awsInline   `xml:"RolePolicyList>member"`
					Attached []awsAttached `xml:"AttachedManagedPolicies>member"`
					Boundary string        `xml:"PermissionsBoundary>PermissionsBoundaryArn"`
				} `xml:"RoleDetailList>member"`
				Policies []struct {
					ARN      string `xml:"Arn"`
					Attached int    `xml:"AttachmentCount"`
					Versions []struct {
						Document string `xml:"Document"`
						Default  bool   `xml:"IsDefaultVersion"`
					} `xml:"PolicyVersionList>member"`
				} `xml:"Policies>member"`
				Next string `xml:"Marker"`
			} `xml:"GetAccountAuthorizationDetailsResult"`
		}
		if err := callAuthorization.decode(data, &out); err != nil {
			return "", err
		}
		if out.Result == nil {
			return "", awsMissing(callAuthorization, errAWSNoList.Error())
		}
		for _, u := range out.Result.Users {
			who := identity("user", u.Name, u.Inline, u.Attached)
			who.groups, who.bounded = u.Groups, u.Boundary != ""
			who.arn, who.created = u.ARN, awsTime(u.Created)
			f.people = append(f.people, who)
		}
		for _, g := range out.Result.Groups {
			who := identity("group", g.Name, g.Inline, g.Attached)
			who.arn = g.ARN
			f.people = append(f.people, who)
		}
		for _, r := range out.Result.Roles {
			who := identity("role", r.Name, r.Inline, r.Attached)
			who.bounded = r.Boundary != ""
			who.arn, who.created = r.ARN, awsTime(r.Created)
			// AWS lets nobody else make a role under this path.
			who.serviceRole = strings.HasPrefix(r.Path, "/aws-service-role/")
			statements, err := parseAWSPolicy(r.Trust)
			if err != nil {
				problem = awsMissing(callAuthorization, "a trust policy could not be read")
			}
			who.trust = statements
			f.people = append(f.people, who)
		}
		for _, p := range out.Result.Policies {
			policy := awsPolicy{arn: p.ARN, attached: p.Attached}
			for _, version := range p.Versions {
				if version.Default {
					policy.open, policy.wide, policy.rights = open(version.Document)
				}
			}
			f.policies = append(f.policies, policy)
		}
		return out.Result.Next, nil
	})
	f.count("iam_rights", awsGlobal, len(f.people)+len(f.policies))
	f.note(callAuthorization, awsGlobal, errors.Join(err, problem))
}

// storage

// awsBlock holds the four settings of a public access block.
type awsBlock struct{ blockACLs, ignoreACLs, blockPolicy, restrict bool }

func (b awsBlock) full() bool { return b.blockACLs && b.ignoreACLs && b.blockPolicy && b.restrict }

// with joins two levels: AWS uses the stricter setting of account and bucket.
func (b awsBlock) with(o *awsBlock) awsBlock {
	if o == nil {
		return b
	}
	return awsBlock{b.blockACLs || o.blockACLs, b.ignoreACLs || o.ignoreACLs, b.blockPolicy || o.blockPolicy, b.restrict || o.restrict}
}

type awsBucket struct {
	name, region string
	block        *awsBlock // nil when it could not be read
	policyPublic bool
	everybodyMay []string // rights that the access list gives to everybody
}

// publicBlock reads the four settings. AWS answers 404 with one exact code when
// there are none; any other error is unknown.
func (c *AWSPostureCollector) publicBlock(ctx context.Context, call awsCall, region, name string) (*awsBlock, error) {
	var out struct {
		A string `xml:"BlockPublicAcls"`
		B string `xml:"IgnorePublicAcls"`
		C string `xml:"BlockPublicPolicy"`
		D string `xml:"RestrictPublicBuckets"`
	}
	err := c.get(ctx, call, region, name, nil, &out)
	if awsNotFound(err, awsNoPublicBlock) {
		return &awsBlock{}, nil
	}
	if err != nil {
		return nil, err
	}
	var on [4]bool
	for i, value := range []string{out.A, out.B, out.C, out.D} {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true":
			on[i] = true
		case "false":
		default:
			return nil, awsMissing(call, "a setting is missing")
		}
	}
	return &awsBlock{on[0], on[1], on[2], on[3]}, nil
}

const (
	awsEverybody   = "http://acs.amazonaws.com/groups/global/AllUsers"
	awsAnySignedIn = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
	awsMaxEach     = 1000 // resources that need a call of their own, for each kind
)

var awsBucketRX = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

func (c *AWSPostureCollector) readBuckets(ctx context.Context, f *awsFacts) {
	block, err := c.publicBlock(ctx, callAccountBlock, c.regions[0], "")
	f.accountBlock = block
	f.note(callAccountBlock, awsGlobal, err)

	type bucket struct {
		Name   string `xml:"Name"`
		Region string `xml:"BucketRegion"`
	}
	var all []bucket
	err = c.pages(ctx, callBuckets, "us-east-1", "", nil, func(data []byte) (string, error) {
		var out struct {
			Buckets *struct {
				Bucket []bucket `xml:"Bucket"`
			} `xml:"Buckets"`
			Next string `xml:"ContinuationToken"`
		}
		if err := callBuckets.decode(data, &out); err != nil {
			return "", err
		}
		if out.Buckets == nil {
			return "", awsMissing(callBuckets, errAWSNoList.Error())
		}
		all = append(all, out.Buckets.Bucket...)
		return out.Next, nil
	})
	for _, region := range c.regions {
		f.note(callBuckets, region, err)
	}
	unplaced, outside, checked := 0, 0, 0
	for _, b := range all {
		if !awsRegionRX.MatchString(b.Region) || !awsBucketRX.MatchString(b.Name) {
			unplaced++
			continue
		}
		if !slices.Contains(c.regions, b.Region) {
			outside++
			continue
		}
		f.count("storage_bucket", b.Region, 1)
		if checked++; checked > awsMaxEach {
			f.note(callBuckets, b.Region, awsMissing(callBuckets, "more buckets than can be checked one by one"))
			continue
		}
		found := awsBucket{name: b.Name, region: b.Region}
		found.block, err = c.publicBlock(ctx, callBucketBlock, b.Region, b.Name)
		f.note(callBucketBlock, b.Region, err)

		var status struct {
			Public string `xml:"IsPublic"`
		}
		err = c.get(ctx, callBucketPolicy, b.Region, b.Name, nil, &status)
		if awsNotFound(err, awsNoBucketPolicy) {
			status.Public, err = "false", nil
		}
		if status.Public = strings.ToLower(status.Public); err == nil && status.Public != "true" && status.Public != "false" {
			err = awsMissing(callBucketPolicy, "the answer is missing")
		}
		f.note(callBucketPolicy, b.Region, err)
		found.policyPublic = err == nil && status.Public == "true"

		var acl struct {
			Grants *struct {
				Grant []struct {
					URI   string `xml:"Grantee>URI"`
					Right string `xml:"Permission"`
				} `xml:"Grant"`
			} `xml:"AccessControlList"`
		}
		err = c.get(ctx, callBucketACL, b.Region, b.Name, nil, &acl)
		if err == nil && acl.Grants == nil {
			err = awsMissing(callBucketACL, errAWSNoList.Error())
		}
		f.note(callBucketACL, b.Region, err)
		if err == nil {
			for _, grant := range acl.Grants.Grant {
				if (grant.URI == awsEverybody || grant.URI == awsAnySignedIn) && !slices.Contains(found.everybodyMay, grant.Right) {
					found.everybodyMay = append(found.everybodyMay, grant.Right)
				}
			}
		}
		f.buckets = append(f.buckets, found)
	}
	f.noted["buckets_outside_selected_regions"], f.noted["buckets_without_known_region"] = outside, unplaced
	if unplaced > 0 { // they could be in any region, so no region is complete
		for _, region := range c.regions {
			f.note(callBuckets, region, awsMissing(callBuckets, "a bucket without a known region"))
		}
	}
}

// databases

type awsDatabase struct {
	region, name, cluster string
	public, encrypted     bool
}

// awsShared is a copy of data that everybody may use.
type awsShared struct{ finding, kind, region, name string }

func (c *AWSPostureCollector) readDatabases(ctx context.Context, f *awsFacts, region string) {
	err := c.pages(ctx, callDatabases, region, "", nil, func(data []byte) (string, error) {
		var out struct {
			List *awsList[struct {
				Name      string `xml:"DBInstanceIdentifier"`
				Cluster   string `xml:"DBClusterIdentifier"`
				Public    string `xml:"PubliclyAccessible"`
				Encrypted string `xml:"StorageEncrypted"`
			}] `xml:"DescribeDBInstancesResult>DBInstances"`
			Next string `xml:"DescribeDBInstancesResult>Marker"`
		}
		if err := callDatabases.decode(data, &out); err != nil {
			return "", err
		}
		if out.List == nil {
			return "", awsMissing(callDatabases, errAWSNoList.Error())
		}
		f.count("database", region, len(out.List.Items))
		for _, db := range out.List.Items {
			if db.Name == "" || db.Public == "" || db.Encrypted == "" {
				return "", awsMissing(callDatabases, "a database without its settings")
			}
			f.databases = append(f.databases, awsDatabase{region, db.Name, db.Cluster, strings.EqualFold(db.Public, "true"), strings.EqualFold(db.Encrypted, "true")})
		}
		return out.Next, nil
	})
	f.note(callDatabases, region, err)

	manual := url.Values{"SnapshotType": {"manual"}}
	type attribute struct {
		Name   string          `xml:"AttributeName"`
		Values awsList[string] `xml:"AttributeValues"`
	}
	open := func(list *awsList[attribute]) bool {
		return slices.ContainsFunc(list.Items, func(a attribute) bool { return a.Name == "restore" && slices.Contains(a.Values.Items, "all") })
	}

	// AWS does not let anybody share an encrypted snapshot with everybody.
	var names []string
	err = c.pages(ctx, callDBSnapshots, region, "", manual, func(data []byte) (string, error) {
		var out struct {
			List *awsList[struct {
				Name      string `xml:"DBSnapshotIdentifier"`
				Encrypted string `xml:"Encrypted"`
			}] `xml:"DescribeDBSnapshotsResult>DBSnapshots"`
			Next string `xml:"DescribeDBSnapshotsResult>Marker"`
		}
		if err := callDBSnapshots.decode(data, &out); err != nil {
			return "", err
		}
		if out.List == nil {
			return "", awsMissing(callDBSnapshots, errAWSNoList.Error())
		}
		f.count("database_snapshot", region, len(out.List.Items))
		for _, s := range out.List.Items {
			if !strings.EqualFold(s.Encrypted, "true") {
				names = append(names, s.Name)
			}
		}
		return out.Next, nil
	})
	f.note(callDBSnapshots, region, err)
	for i, name := range names {
		if i == awsMaxEach {
			f.note(callDBSnapshot, region, awsMissing(callDBSnapshot, "more snapshots than can be checked one by one"))
			break
		}
		var out struct {
			List *awsList[attribute] `xml:"DescribeDBSnapshotAttributesResult>DBSnapshotAttributesResult>DBSnapshotAttributes"`
		}
		err := c.get(ctx, callDBSnapshot, region, "", url.Values{"DBSnapshotIdentifier": {name}}, &out)
		if err == nil && out.List == nil {
			err = awsMissing(callDBSnapshot, errAWSNoList.Error())
		}
		f.note(callDBSnapshot, region, err)
		if err == nil && open(out.List) {
			f.openSnapshots = append(f.openSnapshots, awsShared{"public_db_snapshot", "database_snapshot", region, name})
		}
	}

	names = nil
	err = c.pages(ctx, callClusterSnapshots, region, "", manual, func(data []byte) (string, error) {
		var out struct {
			List *awsList[struct {
				Name      string `xml:"DBClusterSnapshotIdentifier"`
				Encrypted string `xml:"StorageEncrypted"`
			}] `xml:"DescribeDBClusterSnapshotsResult>DBClusterSnapshots"`
			Next string `xml:"DescribeDBClusterSnapshotsResult>Marker"`
		}
		if err := callClusterSnapshots.decode(data, &out); err != nil {
			return "", err
		}
		if out.List == nil {
			return "", awsMissing(callClusterSnapshots, errAWSNoList.Error())
		}
		f.count("database_snapshot", region, len(out.List.Items))
		for _, s := range out.List.Items {
			if !strings.EqualFold(s.Encrypted, "true") {
				names = append(names, s.Name)
			}
		}
		return out.Next, nil
	})
	f.note(callClusterSnapshots, region, err)
	for i, name := range names {
		if i == awsMaxEach {
			f.note(callClusterSnapshot, region, awsMissing(callClusterSnapshot, "more snapshots than can be checked one by one"))
			break
		}
		var out struct {
			List *awsList[attribute] `xml:"DescribeDBClusterSnapshotAttributesResult>DBClusterSnapshotAttributesResult>DBClusterSnapshotAttributes"`
		}
		err := c.get(ctx, callClusterSnapshot, region, "", url.Values{"DBClusterSnapshotIdentifier": {name}}, &out)
		if err == nil && out.List == nil {
			err = awsMissing(callClusterSnapshot, errAWSNoList.Error())
		}
		f.note(callClusterSnapshot, region, err)
		if err == nil && open(out.List) {
			f.openSnapshots = append(f.openSnapshots, awsShared{"public_db_cluster_snapshot", "database_snapshot", region, name})
		}
	}
}

// machines and networks

type awsRule struct {
	protocol   string
	from, to   int // -1 when the rule has no ports
	all4, all6 bool
}

type awsGroup struct {
	region, id string
	rules      []awsRule
}

type awsGroupUse struct{ used, public4, public6 bool }

type awsInstance struct {
	region, id  string
	oldMetadata bool
}

func (c *AWSPostureCollector) readNetwork(ctx context.Context, f *awsFacts, region string) {
	err := c.pages(ctx, callGroups, region, "", nil, func(data []byte) (string, error) {
		var out struct {
			List *awsList[struct {
				ID    string `xml:"groupId"`
				Rules []struct {
					Protocol string `xml:"ipProtocol"`
					From     *int   `xml:"fromPort"`
					To       *int   `xml:"toPort"`
					IPv4     []struct {
						CIDR string `xml:"cidrIp"`
					} `xml:"ipRanges>item"`
					IPv6 []struct {
						CIDR string `xml:"cidrIpv6"`
					} `xml:"ipv6Ranges>item"`
				} `xml:"ipPermissions>item"`
			}] `xml:"securityGroupInfo"`
			Next string `xml:"nextToken"`
		}
		if err := callGroups.decode(data, &out); err != nil {
			return "", err
		}
		if out.List == nil {
			return "", awsMissing(callGroups, errAWSNoList.Error())
		}
		f.count("security_group", region, len(out.List.Items))
		for _, group := range out.List.Items {
			if !strings.HasPrefix(group.ID, "sg-") || !awsNameRX.MatchString(group.ID) {
				return "", awsMissing(callGroups, "a group without a valid ID")
			}
			found := awsGroup{region: region, id: group.ID}
			for _, rule := range group.Rules {
				r := awsRule{protocol: rule.Protocol, from: -1, to: -1}
				if rule.From != nil && rule.To != nil {
					r.from, r.to = *rule.From, *rule.To
				}
				for _, source := range rule.IPv4 {
					v4, _ := awspolicy.OpensToAll(source.CIDR)
					r.all4 = r.all4 || v4
				}
				for _, source := range rule.IPv6 {
					_, v6 := awspolicy.OpensToAll(source.CIDR)
					r.all6 = r.all6 || v6
				}
				if r.all4 || r.all6 {
					found.rules = append(found.rules, r)
				}
			}
			if len(found.rules) > 0 {
				f.groups = append(f.groups, found)
			}
		}
		return out.Next, nil
	})
	f.note(callGroups, region, err)

	err = c.pages(ctx, callInterfaces, region, "", nil, func(data []byte) (string, error) {
		var out struct {
			List *awsList[struct {
				Groups []struct {
					ID string `xml:"groupId"`
				} `xml:"groupSet>item"`
				Public string `xml:"association>publicIp"`
				IPv6   []struct {
					Address string `xml:"ipv6Address"`
				} `xml:"ipv6AddressesSet>item"`
			}] `xml:"networkInterfaceSet"`
			Next string `xml:"nextToken"`
		}
		if err := callInterfaces.decode(data, &out); err != nil {
			return "", err
		}
		if out.List == nil {
			return "", awsMissing(callInterfaces, errAWSNoList.Error())
		}
		for _, card := range out.List.Items {
			for _, group := range card.Groups {
				use := f.groupUse[group.ID]
				f.groupUse[group.ID] = awsGroupUse{true, use.public4 || card.Public != "", use.public6 || len(card.IPv6) > 0}
			}
		}
		return out.Next, nil
	})
	f.note(callInterfaces, region, err)
}

func (c *AWSPostureCollector) readMachines(ctx context.Context, f *awsFacts, region string) {
	err := c.pages(ctx, callInstances, region, "", nil, func(data []byte) (string, error) {
		var out struct {
			List *awsList[struct {
				Instances []struct {
					ID       string `xml:"instanceId"`
					State    string `xml:"instanceState>name"`
					Tokens   string `xml:"metadataOptions>httpTokens"`
					Endpoint string `xml:"metadataOptions>httpEndpoint"`
				} `xml:"instancesSet>item"`
			}] `xml:"reservationSet"`
			Next string `xml:"nextToken"`
		}
		if err := callInstances.decode(data, &out); err != nil {
			return "", err
		}
		if out.List == nil {
			return "", awsMissing(callInstances, errAWSNoList.Error())
		}
		for _, reservation := range out.List.Items {
			for _, machine := range reservation.Instances {
				if machine.State == "terminated" || machine.State == "shutting-down" {
					continue
				}
				f.count("instance", region, 1)
				if machine.ID == "" || machine.Tokens == "" {
					return "", awsMissing(callInstances, "a machine without metadata settings")
				}
				f.instances = append(f.instances, awsInstance{region, machine.ID, machine.Tokens != "required" && machine.Endpoint != "disabled"})
			}
		}
		return out.Next, nil
	})
	f.note(callInstances, region, err)

	var encryption struct {
		On string `xml:"ebsEncryptionByDefault"`
	}
	err = c.get(ctx, callDiskEncryption, region, "", nil, &encryption)
	if encryption.On = strings.ToLower(encryption.On); err == nil && encryption.On != "true" && encryption.On != "false" {
		err = awsMissing(callDiskEncryption, "the answer is missing")
	}
	if err == nil {
		f.diskEncryption[region] = encryption.On == "true"
		f.count("disk_encryption", region, 1)
	}
	f.note(callDiskEncryption, region, err)

	params := url.Values{"Owner.1": {"self"}, "RestorableBy.1": {"all"}}
	err = c.pages(ctx, callDiskSnapshots, region, "", params, func(data []byte) (string, error) {
		var out struct {
			List *awsList[struct {
				ID string `xml:"snapshotId"`
			}] `xml:"snapshotSet"`
			Next string `xml:"nextToken"`
		}
		if err := callDiskSnapshots.decode(data, &out); err != nil {
			return "", err
		}
		if out.List == nil {
			return "", awsMissing(callDiskSnapshots, errAWSNoList.Error())
		}
		f.count("disk_snapshot", region, len(out.List.Items))
		for _, s := range out.List.Items {
			f.openSnapshots = append(f.openSnapshots, awsShared{"public_disk_snapshot", "disk_snapshot", region, s.ID})
		}
		return out.Next, nil
	})
	f.note(callDiskSnapshots, region, err)

	params = url.Values{"Owner.1": {"self"}, "Filter.1.Name": {"is-public"}, "Filter.1.Value.1": {"true"}}
	err = c.pages(ctx, callImages, region, "", params, func(data []byte) (string, error) {
		var out struct {
			List *awsList[struct {
				ID     string `xml:"imageId"`
				Public string `xml:"isPublic"`
			}] `xml:"imagesSet"`
			Next string `xml:"nextToken"`
		}
		if err := callImages.decode(data, &out); err != nil {
			return "", err
		}
		if out.List == nil {
			return "", awsMissing(callImages, errAWSNoList.Error())
		}
		f.count("machine_image", region, len(out.List.Items))
		for _, image := range out.List.Items {
			if !strings.EqualFold(image.Public, "false") {
				f.openSnapshots = append(f.openSnapshots, awsShared{"public_image", "machine_image", region, image.ID})
			}
		}
		return out.Next, nil
	})
	f.note(callImages, region, err)
}

// records and watching

type awsTrail struct {
	arn, home, bucket string
	regions           []string // selected regions that it covers
	validated, own    bool
	logging           *bool // nil when it could not be read
	deliveryFails     bool
	records           *bool // account changes; nil when it could not be read
}

func (c *AWSPostureCollector) readTrails(ctx context.Context, f *awsFacts) {
	index := map[string]int{}
	for _, region := range c.regions {
		var out struct {
			Trails *[]struct {
				ARN       string `json:"TrailARN"`
				Home      string `json:"HomeRegion"`
				Bucket    string `json:"S3BucketName"`
				Validated bool   `json:"LogFileValidationEnabled"`
			} `json:"trailList"`
		}
		err := c.get(ctx, callTrails, region, "", nil, &out)
		if err == nil && out.Trails == nil {
			err = awsMissing(callTrails, errAWSNoList.Error())
		}
		f.note(callTrails, region, err)
		if err != nil {
			continue
		}
		f.count("cloudtrail", region, len(*out.Trails))
		for _, trail := range *out.Trails {
			at, known := index[trail.ARN]
			if !known {
				at = len(f.trails)
				index[trail.ARN] = at
				home := trail.Home
				if !awsRegionRX.MatchString(home) {
					home = region
				}
				f.trails = append(f.trails, awsTrail{arn: trail.ARN, home: home, bucket: trail.Bucket, validated: trail.Validated, own: awspolicy.AccountOf(trail.ARN) == c.account})
			}
			f.trails[at].regions = append(f.trails[at].regions, region)
		}
	}
	for i := range f.trails {
		c.readTrail(ctx, f, &f.trails[i])
	}
}

func (c *AWSPostureCollector) readTrail(ctx context.Context, f *awsFacts, trail *awsTrail) {
	note := func(call awsCall, err error) {
		for _, region := range trail.regions {
			f.note(call, region, err)
		}
	}
	var status struct {
		Logging  *bool  `json:"IsLogging"`
		Delivery string `json:"LatestDeliveryError"`
	}
	err := c.get(ctx, callTrailStatus, trail.home, "", url.Values{"Name": {trail.arn}}, &status)
	if err == nil && status.Logging == nil {
		err = awsMissing(callTrailStatus, "the answer is missing")
	}
	note(callTrailStatus, err)
	if err == nil {
		trail.logging, trail.deliveryFails = status.Logging, status.Delivery != ""
	}

	var selectors struct {
		Classic []struct {
			Management *bool  `json:"IncludeManagementEvents"`
			Kind       string `json:"ReadWriteType"`
		} `json:"EventSelectors"`
		Advanced []struct {
			Fields []struct {
				Field  string   `json:"Field"`
				Equals []string `json:"Equals"`
			} `json:"FieldSelectors"`
		} `json:"AdvancedEventSelectors"`
	}
	err = c.get(ctx, callTrailSelectors, trail.home, "", url.Values{"TrailName": {trail.arn}}, &selectors)
	if err == nil && len(selectors.Classic)+len(selectors.Advanced) == 0 {
		err = awsMissing(callTrailSelectors, errAWSNoList.Error())
	}
	note(callTrailSelectors, err)
	if err != nil {
		return
	}
	records := false
	for _, s := range selectors.Classic { // both values default to everything
		records = records || (s.Management == nil || *s.Management) && s.Kind != "ReadOnly"
	}
	for _, s := range selectors.Advanced {
		management, readOnly := false, false
		for _, field := range s.Fields {
			management = management || field.Field == "eventCategory" && slices.Contains(field.Equals, "Management")
			readOnly = readOnly || field.Field == "readOnly" && slices.Equal(field.Equals, []string{"true"})
		}
		records = records || management && !readOnly
	}
	trail.records = &records
}

type awsDetector struct {
	id string // empty when the region has none
	on bool
}

func (c *AWSPostureCollector) readWatch(ctx context.Context, f *awsFacts, region string) {
	var ids []string
	err := c.pages(ctx, callDetectors, region, "", nil, func(data []byte) (string, error) {
		var out struct {
			IDs  *[]string `json:"detectorIds"`
			Next string    `json:"nextToken"`
		}
		if err := callDetectors.decode(data, &out); err != nil {
			return "", err
		}
		if out.IDs == nil {
			return "", awsMissing(callDetectors, errAWSNoList.Error())
		}
		ids = append(ids, *out.IDs...)
		return out.Next, nil
	})
	f.note(callDetectors, region, err)
	if err != nil {
		return
	}
	f.count("guardduty", region, len(ids))
	detector := awsDetector{}
	for _, id := range ids[:min(len(ids), 5)] { // AWS allows one for each region
		var out struct {
			Status string `json:"status"`
		}
		err := c.get(ctx, callDetector, region, id, nil, &out)
		if err == nil && out.Status != "ENABLED" && out.Status != "DISABLED" {
			err = awsMissing(callDetector, "the answer is missing")
		}
		f.note(callDetector, region, err)
		if err != nil {
			return
		}
		detector = awsDetector{id, detector.on || out.Status == "ENABLED"}
	}
	f.detectors[region] = detector
}

// functions and clusters

type awsFunction struct {
	region, name string
	openURLs     []string // aliases of addresses that need no sign-in; "" is the function itself
	openTo       []awsOpenRule
}

// awsOpenRule is a statement that lets everybody run a function. Each alias and
// each version can have a policy of its own; an empty qualifier is the function.
type awsOpenRule struct{ qualifier, statement string }

// awsMaxQualified limits the aliases and versions of one region, because each
// needs a call and AWS answers only some of these calls in a second.
const awsMaxQualified = 3000

var awsQualifierRX = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func (c *AWSPostureCollector) readFunctions(ctx context.Context, f *awsFacts, region string) {
	var names []string
	err := c.pages(ctx, callFunctions, region, "", nil, func(data []byte) (string, error) {
		// The answer also holds environment variables, which can be secrets.
		// Only the names are taken from it.
		var out struct {
			Functions *[]struct {
				Name string `json:"FunctionName"`
			} `json:"Functions"`
			Next string `json:"NextMarker"`
		}
		if err := callFunctions.decode(data, &out); err != nil {
			return "", err
		}
		if out.Functions == nil {
			return "", awsMissing(callFunctions, errAWSNoList.Error())
		}
		for _, function := range *out.Functions {
			names = append(names, function.Name)
		}
		return out.Next, nil
	})
	f.note(callFunctions, region, err)
	f.count("function", region, len(names))
	if len(names) > awsMaxEach {
		f.note(callFunctions, region, awsMissing(callFunctions, "more functions than can be checked one by one"))
		names = names[:awsMaxEach]
	}
	policy := func(found *awsFunction, qualifier string) []awsStatement {
		statements, err := c.functionPolicy(ctx, region, found.name, qualifier)
		f.note(callFunctionPolicy, region, err)
		for n, s := range statements {
			if s.opensFunction("lambda:InvokeFunction") {
				found.openTo = append(found.openTo, awsOpenRule{qualifier, cmp.Or(s.Sid, fmt.Sprintf("statement-%d", n+1))})
			}
		}
		return statements
	}
	left := awsMaxQualified
	within := func(call awsCall, qualifiers []string) []string {
		if len(qualifiers) > left {
			f.note(call, region, awsMissing(call, "more aliases and versions than can be checked one by one"))
			qualifiers = qualifiers[:left]
		}
		left -= len(qualifiers)
		return qualifiers
	}
	for _, name := range names {
		found := awsFunction{region: region, name: name}
		rulesOf := map[string][]awsStatement{"": policy(&found, "")}
		aliases, err := c.qualifiers(ctx, callAliases, region, name)
		f.note(callAliases, region, err)
		for _, alias := range within(callAliases, aliases) {
			rulesOf[alias] = policy(&found, alias)
		}
		var open []string
		err = c.pages(ctx, callFunctionURLs, region, name, nil, func(data []byte) (string, error) {
			var out struct {
				URLs *[]struct {
					Auth string `json:"AuthType"`
					ARN  string `json:"FunctionArn"`
				} `json:"FunctionUrlConfigs"`
				Next string `json:"NextMarker"`
			}
			if err := callFunctionURLs.decode(data, &out); err != nil {
				return "", err
			}
			if out.URLs == nil {
				return "", awsMissing(callFunctionURLs, errAWSNoList.Error())
			}
			for _, address := range *out.URLs {
				if address.Auth != "AWS_IAM" {
					// arn:aws:lambda:REGION:ACCOUNT:function:NAME, then the alias
					parts := strings.SplitN(address.ARN, ":", 8)
					open = append(open, append(parts, "", "", "", "", "", "", "", "")[7])
				}
			}
			return out.Next, nil
		})
		f.note(callFunctionURLs, region, err)
		for _, alias := range open {
			rules, read := rulesOf[alias]
			if !read { // the list of aliases was refused or too long
				rules = policy(&found, alias)
			}
			// An address without sign-in still refuses everybody until the policy lets them in.
			if slices.ContainsFunc(rules, func(s awsStatement) bool { return s.opensFunction("lambda:InvokeFunctionUrl") }) {
				found.openURLs = append(found.openURLs, alias)
			}
		}
		if len(found.openURLs)+len(found.openTo) > 0 {
			f.functions = append(f.functions, found)
		}
	}
	// Versions come last: there can be very many, and few have a policy.
	for _, name := range names {
		found := awsFunction{region: region, name: name}
		versions, err := c.qualifiers(ctx, callVersions, region, name)
		f.note(callVersions, region, err)
		slices.Reverse(versions) // the newest first
		for _, version := range within(callVersions, versions) {
			policy(&found, version)
		}
		if len(found.openTo) > 0 {
			f.functions = append(f.functions, found)
		}
	}
}

// qualifiers lists the aliases or the published versions of a function. What
// was read before an error is returned too.
func (c *AWSPostureCollector) qualifiers(ctx context.Context, call awsCall, region, name string) ([]string, error) {
	type item struct {
		Name    string `json:"Name"`
		Version string `json:"Version"`
	}
	var all []string
	err := c.pages(ctx, call, region, name, nil, func(data []byte) (string, error) {
		// A version also brings its environment variables; they are left out here.
		var out struct {
			Aliases  *[]item `json:"Aliases"`
			Versions *[]item `json:"Versions"`
			Next     string  `json:"NextMarker"`
		}
		if err := call.decode(data, &out); err != nil {
			return "", err
		}
		list := out.Versions
		if call == callAliases {
			list = out.Aliases
		}
		if list == nil {
			return "", awsMissing(call, errAWSNoList.Error())
		}
		for _, entry := range *list {
			qualifier := entry.Version
			if call == callAliases {
				qualifier = entry.Name
			}
			if call == callVersions && strings.HasPrefix(qualifier, "$LATEST") { // the function itself
				continue
			}
			if !awsQualifierRX.MatchString(qualifier) {
				return "", awsMissing(call, "a name has characters that are not expected")
			}
			all = append(all, qualifier)
		}
		return out.Next, nil
	})
	return all, err
}

func (c *AWSPostureCollector) functionPolicy(ctx context.Context, region, name, alias string) ([]awsStatement, error) {
	var params url.Values
	if alias != "" {
		params = url.Values{"Qualifier": {alias}}
	}
	var out struct {
		Policy string `json:"Policy"`
	}
	err := c.get(ctx, callFunctionPolicy, region, name, params, &out)
	if awsNotFound(err, awsNoFunctionPolicy) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	statements, err := parseAWSPolicy(out.Policy)
	if err != nil {
		return nil, awsMissing(callFunctionPolicy, "the policy could not be read")
	}
	return statements, nil
}

// opensFunction is true when the statement lets everybody do this action. What
// it allows only through the function's address is a matter of that address.
func (s awsStatement) opensFunction(action string) bool {
	if !slices.Contains(s.Principal["AWS"], "*") || !s.permits(action) || s.Condition.Limits().Named() {
		return false
	}
	if action == "lambda:InvokeFunction" {
		for _, keys := range s.Condition {
			for key := range keys {
				if strings.EqualFold(key, "lambda:InvokedViaFunctionUrl") || strings.EqualFold(key, "lambda:FunctionUrlAuthType") {
					return false
				}
			}
		}
	}
	return true
}

type awsCluster struct {
	region, name string
	open         bool
}

func (c *AWSPostureCollector) readClusters(ctx context.Context, f *awsFacts, region string) {
	var names []string
	err := c.pages(ctx, callClusters, region, "", nil, func(data []byte) (string, error) {
		var out struct {
			Clusters *[]string `json:"clusters"`
			Next     string    `json:"nextToken"`
		}
		if err := callClusters.decode(data, &out); err != nil {
			return "", err
		}
		if out.Clusters == nil {
			return "", awsMissing(callClusters, errAWSNoList.Error())
		}
		names = append(names, *out.Clusters...)
		return out.Next, nil
	})
	f.note(callClusters, region, err)
	f.count("kubernetes_cluster", region, len(names))
	for i, name := range names {
		if i == awsMaxEach {
			f.note(callClusters, region, awsMissing(callClusters, "more clusters than can be checked one by one"))
			break
		}
		var out struct {
			Cluster struct {
				Network struct {
					Public *bool    `json:"endpointPublicAccess"`
					CIDRs  []string `json:"publicAccessCidrs"`
				} `json:"resourcesVpcConfig"`
			} `json:"cluster"`
		}
		err := c.get(ctx, callCluster, region, name, nil, &out)
		network := out.Cluster.Network
		if err == nil && network.Public == nil {
			err = awsMissing(callCluster, "the answer is missing")
		}
		f.note(callCluster, region, err)
		if err != nil {
			continue
		}
		// Without a list AWS lets every address in.
		open := len(network.CIDRs) == 0 || slices.ContainsFunc(network.CIDRs, func(cidr string) bool { v4, v6 := awspolicy.OpensToAll(cidr); return v4 || v6 })
		f.clusters = append(f.clusters, awsCluster{region, name, *network.Public && open})
	}
}
