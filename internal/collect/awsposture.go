package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// AWSPostureCollector reads a small, fixed set of AWS configuration facts and
// emits config_scan and posture_check events for the cloud posture module. It
// can only make the calls in awsCalls, all read-only. A snapshot says which
// calls failed or were denied and is marked incomplete, never clean.
//
// Config:
//
//	type: aws_posture
//	log_path: "us-east-1,eu-west-1"  (commercial regions to read)
//	tag: "aws"
//
// Environment:
//
//	AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and, for temporary credentials,
//	AWS_SESSION_TOKEN
type AWSPostureCollector struct {
	target   string
	tag      string
	regions  []string
	creds    awsCredentials
	interval time.Duration
	cancel   context.CancelFunc
	done     chan struct{}
	client   *http.Client
	endpoint string // tests only; the signed Host stays the real one

	reportPause time.Duration // between two looks at a report in the making

	reported map[string]bool // findings already sent, so a standing fault is not repeated
	lastPoll atomic.Pointer[remotePollReceipt]
}

const (
	awsMaxRegions   = 32
	awsMaxPages     = 10
	awsPageSize     = 1000
	awsMaxBuckets   = 1000 // checked one by one
	awsMaxFindings  = 200  // reported one by one for each region and kind; counts stay exact
	awsMaxBodyBytes = 8 << 20
	awsPollLimit    = 20 * time.Minute
)

var (
	awsRegionRX  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,2}-[0-9]{1,2}$`)
	awsAccountRX = regexp.MustCompile(`^[0-9]{12}$`)
	awsBucketRX  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	awsGroupRX   = regexp.MustCompile(`^sg-[0-9a-f]{1,40}$`)
	awsErrorRX   = regexp.MustCompile(`^[A-Za-z0-9.]{1,80}$`)
)

type awsCall string

const (
	callIdentity      awsCall = "sts:GetCallerIdentity"
	callAccount       awsCall = "iam:GetAccountSummary"
	callBuckets       awsCall = "s3:ListBuckets"
	callPublicBlock   awsCall = "s3:GetPublicAccessBlock"
	callGroups        awsCall = "ec2:DescribeSecurityGroups"
	callTrails        awsCall = "cloudtrail:DescribeTrails"
	callMakeReport    awsCall = "iam:GenerateCredentialReport"
	callReadReport    awsCall = "iam:GetCredentialReport"
	awsNoPublicBlock          = "NoSuchPublicAccessBlockConfiguration"
	awsCloudTrailName         = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DescribeTrails"
)

// awsCalls is the whole allowlist. A query service gets its action name from
// here and nowhere else.
var awsCalls = map[awsCall]struct{ service, method, action, version string }{
	callIdentity: {"sts", http.MethodPost, "GetCallerIdentity", "2011-06-15"},
	callAccount:  {"iam", http.MethodPost, "GetAccountSummary", "2010-05-08"},
	callGroups:   {"ec2", http.MethodPost, "DescribeSecurityGroups", "2016-11-15"},
	callTrails:   {"cloudtrail", http.MethodPost, "", ""},
	// Only 1sec check --accounts asks these two.
	callMakeReport:  {"iam", http.MethodPost, "GenerateCredentialReport", "2010-05-08"},
	callReadReport:  {"iam", http.MethodPost, "GetCredentialReport", "2010-05-08"},
	callBuckets:     {"s3", http.MethodGet, "", ""},
	callPublicBlock: {"s3", http.MethodGet, "", ""},
}

// Ports that the cloud posture module already treats as sensitive.
var awsSensitivePorts = []int{22, 3306, 3389, 5432, 27017}

func NewAWSPostureCollector(target, tag string) *AWSPostureCollector {
	if tag == "" {
		tag = "aws"
	}
	client := core.NewAuthenticatedHTTPClient(30 * time.Second)
	// A signature is valid for one request only, so no redirect can be right.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &AWSPostureCollector{
		target:   target,
		tag:      tag,
		interval: 6 * time.Hour,
		client:   client,
		reported: map[string]bool{},

		reportPause: 2 * time.Second,
	}
}

func (c *AWSPostureCollector) Name() string { return "aws_posture:" + c.target }

// pollState is one of unknown, current, overdue, partial, fetch_failed,
// publish_failed or stopped.
func (c *AWSPostureCollector) pollState(now time.Time) string {
	return remotePollState(c.lastPoll.Load(), c.interval, now)
}

func parseAWSRegions(target string) ([]string, error) {
	var regions []string
	for _, region := range strings.Split(target, ",") {
		region = strings.TrimSpace(region)
		if !awsRegionRX.MatchString(region) {
			return nil, errors.New("AWS posture target must be a comma-separated list of regions, such as us-east-1,eu-west-1")
		}
		if strings.HasPrefix(region, "cn-") || strings.HasPrefix(region, "us-gov-") || strings.HasPrefix(region, "us-iso") || strings.HasPrefix(region, "eu-isoe-") {
			return nil, fmt.Errorf("AWS region %s is in a separate partition that is not supported", region)
		}
		if !slices.Contains(regions, region) {
			regions = append(regions, region)
		}
	}
	if len(regions) > awsMaxRegions {
		return nil, fmt.Errorf("AWS posture is limited to %d regions", awsMaxRegions)
	}
	return regions, nil
}

func (c *AWSPostureCollector) useKeys() error {
	var err error
	if c.regions, err = parseAWSRegions(c.target); err != nil {
		return err
	}
	c.creds = awsCredentials{os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), os.Getenv("AWS_SESSION_TOKEN")}
	if c.creds.accessKey == "" || c.creds.secretKey == "" {
		return errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY environment variables are required for the AWS posture collector")
	}
	if strings.ContainsFunc(c.creds.accessKey+c.creds.sessionToken, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errors.New("AWS credentials in the environment contain spaces or invalid characters")
	}
	return nil
}

func (c *AWSPostureCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if err := c.useKeys(); err != nil {
		return err
	}
	ctx, c.cancel = context.WithCancel(ctx)
	c.done = make(chan struct{})
	c.lastPoll.Store(nil)
	go func() {
		defer close(c.done)
		defer func() { c.lastPoll.Store(&remotePollReceipt{time.Now(), "stopped"}) }()
		ticker := time.NewTicker(c.interval)
		defer ticker.Stop()
		for {
			c.poll(ctx, bus.PublishEvent, logger)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return nil
}

func (c *AWSPostureCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
		<-c.done
	}
	return nil
}

// awsCallError keeps the provider's error code but never its message, which
// can name accounts, roles and policies.
type awsCallError struct {
	call   awsCall
	status int
	code   string
}

func (e *awsCallError) Error() string {
	return fmt.Sprintf("%s returned %d %s", e.call, e.status, e.code)
}

func (e *awsCallError) denied() bool {
	switch e.code {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthFailure":
		return true
	}
	return e.status == http.StatusForbidden || e.status == http.StatusUnauthorized
}

// do makes one allowlisted call. params is the query or form; path is only for S3.
func (c *AWSPostureCollector) do(ctx context.Context, call awsCall, region, path string, params url.Values) ([]byte, error) {
	spec, ok := awsCalls[call]
	if !ok {
		return nil, fmt.Errorf("AWS call %q is not allowed", call)
	}
	host := spec.service + "." + region + ".amazonaws.com"
	if spec.service == "iam" {
		host, region = "iam.amazonaws.com", "us-east-1" // one global endpoint
	}
	base := "https://" + host
	if c.endpoint != "" {
		base = c.endpoint
	}
	if params == nil {
		params = url.Values{}
	}
	var body []byte
	contentType, target := "", base+"/"+path
	switch {
	case spec.service == "s3":
		// SigV4 needs %20, and url.Values writes a space as +.
		target += "?" + strings.ReplaceAll(params.Encode(), "+", "%20")
	case spec.service == "cloudtrail":
		body, contentType = []byte(`{"includeShadowTrails":true}`), "application/x-amz-json-1.1"
	default:
		params.Set("Action", spec.action)
		params.Set("Version", spec.version)
		body, contentType = []byte(params.Encode()), "application/x-www-form-urlencoded; charset=utf-8"
	}
	req, err := http.NewRequestWithContext(ctx, spec.method, target, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%s: invalid request", call)
	}
	req.Host = host
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if spec.service == "cloudtrail" {
		req.Header.Set("X-Amz-Target", awsCloudTrailName)
	}
	signAWS(req, body, c.creds, region, spec.service, time.Now())
	resp, err := c.client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("%s: %w", call, err)
	}
	defer resp.Body.Close()
	data, err := core.ReadBoundedResponse(resp.Body, awsMaxBodyBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: reading response: %w", call, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &awsCallError{call, resp.StatusCode, awsErrorCode(data)}
	}
	return data, nil
}

func awsErrorCode(data []byte) string {
	code := ""
	var body struct {
		Type string `json:"__type"`
	}
	if json.Unmarshal(data, &body) == nil {
		code = body.Type[strings.LastIndexByte(body.Type, '#')+1:]
	} else {
		decoder := xml.NewDecoder(bytes.NewReader(data))
		for code == "" {
			token, err := decoder.Token()
			if err != nil {
				break
			}
			if start, ok := token.(xml.StartElement); ok && start.Name.Local == "Code" {
				if decoder.DecodeElement(&code, &start) != nil {
					code = ""
					break
				}
			}
		}
	}
	if !awsErrorRX.MatchString(code) {
		return "unreadable_error"
	}
	return code
}

// decodeXML accepts one whole document only, so a cut or padded answer is an
// error and never an empty list.
func decodeXML(call awsCall, data []byte, into any) error {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(into); err != nil {
		return fmt.Errorf("%s: unreadable response", call)
	}
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		text, blank := token.(xml.CharData)
		if err != nil || !blank || len(bytes.TrimSpace(text)) > 0 {
			return fmt.Errorf("%s: unreadable response", call)
		}
	}
}

type awsFinding struct {
	resource, finding, port string
	severity                core.Severity
}

// awsSnapshot is what one poll learned about one kind of resource in one region.
type awsSnapshot struct {
	resourceType, region string
	complete             bool
	resources            int
	findings             []awsFinding
	ok, denied, failed   []string // call names
	facts                map[string]interface{}
}

func (s *awsSnapshot) note(call awsCall, err error) {
	list := &s.ok
	var callErr *awsCallError
	switch {
	case errors.As(err, &callErr) && callErr.denied():
		list = &s.denied
	case err != nil:
		list = &s.failed
	}
	if err != nil {
		s.complete = false
	}
	if !slices.Contains(*list, string(call)) {
		*list = append(*list, string(call))
	}
}

func (c *AWSPostureCollector) poll(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) {
	state := "fetch_failed"
	defer func() {
		if ctx.Err() != nil {
			state = "stopped"
		}
		c.lastPoll.Store(&remotePollReceipt{time.Now(), state})
	}()
	limited, cancel := context.WithTimeout(ctx, awsPollLimit)
	defer cancel()
	// The start time is the honest age of the oldest fact in the snapshot.
	observed := time.Now().UTC()

	account, err := c.identity(limited)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		logger.Error().Err(err).Msg("AWS posture could not confirm the account; nothing was read")
		snapshot := &awsSnapshot{resourceType: "account", region: "global"}
		snapshot.note(callIdentity, err)
		if err := publish(c.snapshotEvent("", snapshot, observed)); err != nil {
			state = "publish_failed"
		}
		return
	}

	snapshots := []*awsSnapshot{c.accountSummary(limited, account)}
	snapshots = append(snapshots, c.buckets(limited)...)
	for _, region := range c.regions {
		snapshots = append(snapshots, c.securityGroups(limited, region), c.trails(limited, region))
	}
	if ctx.Err() != nil {
		return
	}

	state = "current"
	current := map[string]bool{}
	for _, snapshot := range snapshots {
		if !snapshot.complete {
			state = "partial"
			logger.Warn().Str("resource_type", snapshot.resourceType).Str("region", snapshot.region).
				Strs("denied", snapshot.denied).Strs("failed", snapshot.failed).Msg("AWS posture snapshot is incomplete")
		}
		if err := publish(c.snapshotEvent(account, snapshot, observed)); err != nil {
			state = "publish_failed"
			logger.Error().Err(err).Msg("failed to publish AWS posture snapshot; the next poll sends a new one")
			return
		}
		for i, finding := range snapshot.findings {
			if i >= awsMaxFindings {
				break
			}
			key := strings.Join([]string{account, snapshot.region, snapshot.resourceType, finding.finding, finding.resource, finding.port}, "\x00")
			if !c.reported[key] {
				if err := publish(c.findingEvent(account, snapshot, finding, observed)); err != nil {
					state = "publish_failed"
					logger.Error().Err(err).Msg("failed to publish AWS posture finding; the next poll retries it")
					return
				}
			}
			c.reported[key], current[key] = true, true
		}
		if !snapshot.complete { // not seeing a finding now does not show that it was fixed
			prefix := strings.Join([]string{account, snapshot.region, snapshot.resourceType, ""}, "\x00")
			for key := range c.reported {
				if strings.HasPrefix(key, prefix) && len(current) < 100000 {
					current[key] = true
				}
			}
		}
	}
	c.reported = current
}

func (c *AWSPostureCollector) newEvent(account, eventType, region string, observed time.Time, summary string) *core.SecurityEvent {
	event := core.NewSecurityEvent(c.tag, eventType, core.SeverityInfo, summary)
	event.Source = "collector:" + c.tag
	event.ObservationOnly = true
	event.Details["provider"] = "aws"
	event.Details["region"] = region
	event.Details["observed_at"] = observed.Format(time.RFC3339)
	if account != "" { // an unconfirmed account stays absent, not guessed
		event.Details["scope_id"] = account
		event.Details["account_id"] = account
	}
	return event
}

func (c *AWSPostureCollector) snapshotEvent(account string, s *awsSnapshot, observed time.Time) *core.SecurityEvent {
	summary := fmt.Sprintf("AWS %s snapshot for %s", s.resourceType, s.region)
	if !s.complete {
		summary += " is incomplete"
	}
	event := c.newEvent(account, "config_scan", s.region, observed, summary)
	critical, high := 0, 0
	kinds := map[string]int{}
	for _, f := range s.findings {
		kinds[f.finding]++
		switch f.severity {
		case core.SeverityCritical:
			critical++
		case core.SeverityHigh:
			high++
		}
	}
	var findings []string
	for kind, count := range kinds {
		findings = append(findings, fmt.Sprintf("%s: %d", kind, count))
	}
	slices.Sort(findings)
	d := event.Details
	for key, value := range s.facts {
		d[key] = value
	}
	d["resource_type"] = "aws_" + s.resourceType
	d["scan_complete"] = s.complete
	d["resource_count"], d["critical_count"], d["high_count"] = s.resources, critical, high
	d["findings"] = strings.Join(findings, "; ")
	d["calls_ok"], d["calls_denied"], d["calls_failed"] = strings.Join(s.ok, ","), strings.Join(s.denied, ","), strings.Join(s.failed, ",")
	return event
}

func (c *AWSPostureCollector) findingEvent(account string, s *awsSnapshot, f awsFinding, observed time.Time) *core.SecurityEvent {
	event := c.newEvent(account, "posture_check", s.region, observed, "AWS "+f.finding+" on "+f.resource)
	event.Severity = f.severity
	event.Details["resource_finding"] = true
	event.Details["resource_type"] = "aws_" + s.resourceType
	event.Details["resource"] = f.resource
	event.Details["finding"] = f.finding
	if f.port != "" {
		event.Details["port"] = f.port
	}
	return event
}

func (c *AWSPostureCollector) identity(ctx context.Context) (string, error) {
	data, err := c.do(ctx, callIdentity, c.regions[0], "", nil)
	if err != nil {
		return "", err
	}
	var out struct {
		XMLName xml.Name `xml:"GetCallerIdentityResponse"`
		Account string   `xml:"GetCallerIdentityResult>Account"`
	}
	if err := decodeXML(callIdentity, data, &out); err != nil {
		return "", err
	}
	if !awsAccountRX.MatchString(out.Account) {
		return "", fmt.Errorf("%s: response has no valid account ID", callIdentity)
	}
	return out.Account, nil
}

func (c *AWSPostureCollector) accountSummary(ctx context.Context, account string) *awsSnapshot {
	s := &awsSnapshot{resourceType: "account", region: "global", complete: true}
	var out struct {
		XMLName xml.Name `xml:"GetAccountSummaryResponse"`
		Entries []struct {
			Key   string `xml:"key"`
			Value string `xml:"value"`
		} `xml:"GetAccountSummaryResult>SummaryMap>entry"`
	}
	data, err := c.do(ctx, callAccount, "us-east-1", "", nil)
	if err == nil {
		err = decodeXML(callAccount, data, &out)
	}
	values := map[string]int{}
	if err == nil {
		for _, entry := range out.Entries {
			if n, convErr := strconv.Atoi(entry.Value); convErr == nil && n >= 0 {
				values[entry.Key] = n
			}
		}
		_, mfa := values["AccountMFAEnabled"]
		_, keys := values["AccountAccessKeysPresent"]
		if !mfa || !keys {
			err = fmt.Errorf("%s: expected values are missing", callAccount)
		}
	}
	s.note(callAccount, err)
	if mfa, ok := values["AccountMFAEnabled"]; ok {
		s.resources = 1
		if mfa == 0 {
			s.findings = append(s.findings, awsFinding{account, "root_without_mfa", "", core.SeverityCritical})
		}
	}
	if values["AccountAccessKeysPresent"] > 0 {
		s.resources = 1
		s.findings = append(s.findings, awsFinding{account, "root_access_key", "", core.SeverityHigh})
	}
	return s
}

func (c *AWSPostureCollector) buckets(ctx context.Context) []*awsSnapshot {
	type bucket struct {
		Name   string `xml:"Name"`
		Region string `xml:"BucketRegion"`
	}
	var all []bucket
	token := ""
	var listErr error
	for page := 0; ; page++ {
		if page == awsMaxPages {
			listErr = fmt.Errorf("%s: more pages than the limit of %d", callBuckets, awsMaxPages)
			break
		}
		params := url.Values{"max-buckets": {strconv.Itoa(awsPageSize)}}
		if token != "" {
			params.Set("continuation-token", token)
		}
		var out struct {
			XMLName xml.Name `xml:"ListAllMyBucketsResult"`
			Buckets *struct {
				Bucket []bucket `xml:"Bucket"`
			} `xml:"Buckets"`
			Next string `xml:"ContinuationToken"`
		}
		var data []byte
		if data, listErr = c.do(ctx, callBuckets, "us-east-1", "", params); listErr == nil {
			listErr = decodeXML(callBuckets, data, &out)
		}
		if listErr == nil && out.Buckets == nil {
			listErr = fmt.Errorf("%s: response has no bucket list", callBuckets)
		}
		if listErr != nil {
			break
		}
		all = append(all, out.Buckets.Bucket...)
		if out.Next == "" {
			break
		}
		if out.Next == token {
			listErr = fmt.Errorf("%s: paging did not advance", callBuckets)
			break
		}
		token = out.Next
	}

	byRegion := map[string]*awsSnapshot{}
	var snapshots []*awsSnapshot
	for _, region := range c.regions {
		s := &awsSnapshot{resourceType: "storage_bucket", region: region, complete: true, facts: map[string]interface{}{}}
		s.note(callBuckets, listErr)
		byRegion[region] = s
		snapshots = append(snapshots, s)
	}
	unplaced, outside, checked := 0, 0, 0
	for _, b := range all {
		if !awsRegionRX.MatchString(b.Region) || !awsBucketRX.MatchString(b.Name) {
			unplaced++ // it could be in any region, so no region is complete
			continue
		}
		s := byRegion[b.Region]
		if s == nil {
			outside++
			continue
		}
		s.resources++
		if checked++; checked > awsMaxBuckets {
			s.note(callPublicBlock, fmt.Errorf("more buckets than the limit of %d", awsMaxBuckets))
			continue
		}
		full, err := c.publicBlock(ctx, b.Name, b.Region)
		s.note(callPublicBlock, err)
		if err == nil && !full {
			s.findings = append(s.findings, awsFinding{b.Name, "public_access_block_incomplete", "", core.SeverityMedium})
		}
	}
	for _, s := range snapshots {
		s.facts["buckets_outside_selected_regions"] = outside
		s.facts["buckets_without_known_region"] = unplaced
		if unplaced > 0 {
			s.complete = false
		}
	}
	return snapshots
}

// publicBlock reports whether all four settings are on. AWS answers 404 with
// one exact code when a bucket has no settings; any other error is unknown.
func (c *AWSPostureCollector) publicBlock(ctx context.Context, bucket, region string) (bool, error) {
	data, err := c.do(ctx, callPublicBlock, region, bucket, url.Values{"publicAccessBlock": {""}})
	var callErr *awsCallError
	if errors.As(err, &callErr) && callErr.status == http.StatusNotFound && callErr.code == awsNoPublicBlock {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var out struct {
		XMLName xml.Name `xml:"PublicAccessBlockConfiguration"`
		A       string   `xml:"BlockPublicAcls"`
		B       string   `xml:"IgnorePublicAcls"`
		C       string   `xml:"BlockPublicPolicy"`
		D       string   `xml:"RestrictPublicBuckets"`
	}
	if err := decodeXML(callPublicBlock, data, &out); err != nil {
		return false, err
	}
	on := true
	for _, value := range []string{out.A, out.B, out.C, out.D} {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "true":
		case "false":
			on = false
		default:
			return false, fmt.Errorf("%s: a setting is missing", callPublicBlock)
		}
	}
	return on, nil
}

type awsPermission struct {
	Protocol string `xml:"ipProtocol"`
	From     *int   `xml:"fromPort"`
	To       *int   `xml:"toPort"`
	IPv4     []struct {
		CIDR string `xml:"cidrIp"`
	} `xml:"ipRanges>item"`
	IPv6 []struct {
		CIDR string `xml:"cidrIpv6"`
	} `xml:"ipv6Ranges>item"`
}

// openPorts lists the sensitive TCP ports that a rule opens to every address.
func (p awsPermission) openPorts() []int {
	open := false
	for _, r := range p.IPv4 {
		open = open || r.CIDR == "0.0.0.0/0"
	}
	for _, r := range p.IPv6 {
		open = open || r.CIDR == "::/0"
	}
	if !open {
		return nil
	}
	if p.Protocol == "-1" {
		return awsSensitivePorts
	}
	if p.Protocol != "tcp" && p.Protocol != "6" || p.From == nil || p.To == nil {
		return nil
	}
	var ports []int
	for _, port := range awsSensitivePorts {
		if *p.From <= port && port <= *p.To {
			ports = append(ports, port)
		}
	}
	return ports
}

func (c *AWSPostureCollector) securityGroups(ctx context.Context, region string) *awsSnapshot {
	s := &awsSnapshot{resourceType: "security_group", region: region, complete: true}
	token := ""
	for page := 0; ; page++ {
		if page == awsMaxPages {
			s.note(callGroups, fmt.Errorf("more pages than the limit of %d", awsMaxPages))
			return s
		}
		params := url.Values{"MaxResults": {strconv.Itoa(awsPageSize)}}
		if token != "" {
			params.Set("NextToken", token)
		}
		var out struct {
			XMLName xml.Name `xml:"DescribeSecurityGroupsResponse"`
			Groups  *struct {
				Items []struct {
					ID      string          `xml:"groupId"`
					Ingress []awsPermission `xml:"ipPermissions>item"`
				} `xml:"item"`
			} `xml:"securityGroupInfo"`
			Next string `xml:"nextToken"`
		}
		data, err := c.do(ctx, callGroups, region, "", params)
		if err == nil {
			err = decodeXML(callGroups, data, &out)
		}
		if err == nil && out.Groups == nil {
			err = fmt.Errorf("%s: response has no group list", callGroups)
		}
		s.note(callGroups, err)
		if err != nil {
			return s
		}
		for _, group := range out.Groups.Items {
			s.resources++
			if !awsGroupRX.MatchString(group.ID) {
				s.note(callGroups, errors.New("group without a valid ID"))
				continue
			}
			var ports []int
			for _, rule := range group.Ingress {
				ports = append(ports, rule.openPorts()...)
			}
			if len(ports) == 0 {
				continue
			}
			slices.Sort(ports)
			var labels []string
			for _, port := range slices.Compact(ports) {
				labels = append(labels, strconv.Itoa(port))
			}
			s.findings = append(s.findings, awsFinding{group.ID, "open_ingress", strings.Join(labels, ","), core.SeverityCritical})
		}
		if out.Next == "" {
			return s
		}
		if out.Next == token {
			s.note(callGroups, errors.New("paging did not advance"))
			return s
		}
		token = out.Next
	}
}

// trails lists trails only. Whether a trail is logging needs a call that is not
// on the allowlist, so the snapshot says that it was not checked.
func (c *AWSPostureCollector) trails(ctx context.Context, region string) *awsSnapshot {
	s := &awsSnapshot{resourceType: "cloudtrail", region: region, complete: true, facts: map[string]interface{}{"trail_logging_status": "not_checked"}}
	var out struct {
		Trails *[]struct {
			ARN         string `json:"TrailARN"`
			MultiRegion bool   `json:"IsMultiRegionTrail"`
		} `json:"trailList"`
	}
	data, err := c.do(ctx, callTrails, region, "", nil)
	if err == nil && json.Unmarshal(data, &out) != nil {
		err = fmt.Errorf("%s: unreadable response", callTrails)
	}
	if err == nil && out.Trails == nil {
		err = fmt.Errorf("%s: response has no trail list", callTrails)
	}
	s.note(callTrails, err)
	if err != nil {
		return s
	}
	multi := 0
	for _, trail := range *out.Trails {
		if trail.MultiRegion {
			multi++
		}
	}
	s.resources = len(*out.Trails)
	s.facts["multi_region_trails"] = multi
	if s.resources == 0 {
		s.findings = append(s.findings, awsFinding{"cloudtrail", "no_trail", "", core.SeverityHigh})
	}
	return s
}
