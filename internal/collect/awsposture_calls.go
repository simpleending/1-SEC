package collect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// awsCall is the IAM permission that the call needs, so a refused call can be
// shown by the name that an administrator has to add.
type awsCall string

const (
	callIdentity           awsCall = "sts:GetCallerIdentity"
	callAccount            awsCall = "iam:GetAccountSummary"
	callMakeReport         awsCall = "iam:GenerateCredentialReport"
	callReport             awsCall = "iam:GetCredentialReport"
	callAuthorization      awsCall = "iam:GetAccountAuthorizationDetails"
	callPasswordPolicy     awsCall = "iam:GetAccountPasswordPolicy"
	callMakeUse            awsCall = "iam:GenerateServiceLastAccessedDetails"
	callUse                awsCall = "iam:GetServiceLastAccessedDetails"
	callAccountBlock       awsCall = "s3:GetAccountPublicAccessBlock"
	callBuckets            awsCall = "s3:ListAllMyBuckets"
	callBucketBlock        awsCall = "s3:GetBucketPublicAccessBlock"
	callBucketPolicy       awsCall = "s3:GetBucketPolicyStatus"
	callBucketACL          awsCall = "s3:GetBucketAcl"
	callGroups             awsCall = "ec2:DescribeSecurityGroups"
	callInterfaces         awsCall = "ec2:DescribeNetworkInterfaces"
	callDiskSnapshots      awsCall = "ec2:DescribeSnapshots"
	callImages             awsCall = "ec2:DescribeImages"
	callInstances          awsCall = "ec2:DescribeInstances"
	callDiskEncryption     awsCall = "ec2:GetEbsEncryptionByDefault"
	callDatabases          awsCall = "rds:DescribeDBInstances"
	callDBSnapshots        awsCall = "rds:DescribeDBSnapshots"
	callDBSnapshot         awsCall = "rds:DescribeDBSnapshotAttributes"
	callClusterSnapshots   awsCall = "rds:DescribeDBClusterSnapshots"
	callClusterSnapshot    awsCall = "rds:DescribeDBClusterSnapshotAttributes"
	callTrails             awsCall = "cloudtrail:DescribeTrails"
	callTrailStatus        awsCall = "cloudtrail:GetTrailStatus"
	callTrailSelectors     awsCall = "cloudtrail:GetEventSelectors"
	callDetectors          awsCall = "guardduty:ListDetectors"
	callDetector           awsCall = "guardduty:GetDetector"
	callFunctions          awsCall = "lambda:ListFunctions"
	callFunctionURLs       awsCall = "lambda:ListFunctionUrlConfigs"
	callFunctionPolicy     awsCall = "lambda:GetPolicy"
	callAliases            awsCall = "lambda:ListAliases"
	callVersions           awsCall = "lambda:ListVersionsByFunction"
	callClusters           awsCall = "eks:ListClusters"
	callCluster            awsCall = "eks:DescribeCluster"
	awsCloudTrailTarget            = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."
	awsNoSuchEntity                = "NoSuchEntity"
	awsNoPublicBlock               = "NoSuchPublicAccessBlockConfiguration"
	awsNoBucketPolicy              = "NoSuchBucketPolicy"
	awsNoFunctionPolicy            = "ResourceNotFoundException"
	awsReportStateComplete         = "COMPLETE"
)

// awsRequest is the fixed shape of one call. A version makes it a query call
// (POST form, XML answer), a target a JSON call, and a path a REST call. The one
// open place in a path takes a name that awsNameRX accepts.
type awsRequest struct {
	version, target, path, query string
	root                         string // XML answer only: its outermost element
	page, size                   string // paging: the token field, and the page size as field=number
}

// awsCalls is the whole allowlist, all read-only. The two policies in
// docs/optional-checks.md must list the same names; a test compares them.
var awsCalls = map[awsCall]awsRequest{
	callIdentity: {version: "2011-06-15"},

	callAccount:        {version: "2010-05-08"},
	callMakeReport:     {version: "2010-05-08"}, // AWS counts this as reading: it only refreshes the report
	callReport:         {version: "2010-05-08"},
	callAuthorization:  {version: "2010-05-08", page: "Marker", size: "MaxItems=100"},
	callPasswordPolicy: {version: "2010-05-08"},
	callMakeUse:        {version: "2010-05-08"}, // also counts as reading; only with unused_rights
	callUse:            {version: "2010-05-08", page: "Marker", size: "MaxItems=1000"},

	callAccountBlock: {path: "/v20180820/configuration/publicAccessBlock", root: "PublicAccessBlockConfiguration"},
	callBuckets:      {path: "/", root: "ListAllMyBucketsResult", page: "continuation-token", size: "max-buckets=1000"},
	callBucketBlock:  {path: "/%s", query: "publicAccessBlock", root: "PublicAccessBlockConfiguration"},
	callBucketPolicy: {path: "/%s", query: "policyStatus", root: "PolicyStatus"},
	callBucketACL:    {path: "/%s", query: "acl", root: "AccessControlPolicy"},

	callGroups:         {version: "2016-11-15", page: "NextToken", size: "MaxResults=1000"},
	callInterfaces:     {version: "2016-11-15", page: "NextToken", size: "MaxResults=500"},
	callDiskSnapshots:  {version: "2016-11-15", page: "NextToken", size: "MaxResults=1000"},
	callImages:         {version: "2016-11-15", page: "NextToken", size: "MaxResults=500"},
	callInstances:      {version: "2016-11-15", page: "NextToken", size: "MaxResults=200"},
	callDiskEncryption: {version: "2016-11-15"},

	callDatabases:        {version: "2014-10-31", page: "Marker", size: "MaxRecords=100"},
	callDBSnapshots:      {version: "2014-10-31", page: "Marker", size: "MaxRecords=100"},
	callDBSnapshot:       {version: "2014-10-31"},
	callClusterSnapshots: {version: "2014-10-31", page: "Marker", size: "MaxRecords=100"},
	callClusterSnapshot:  {version: "2014-10-31"},

	callTrails:         {target: awsCloudTrailTarget},
	callTrailStatus:    {target: awsCloudTrailTarget},
	callTrailSelectors: {target: awsCloudTrailTarget},

	callDetectors: {path: "/detector", page: "nextToken", size: "maxResults=50"},
	callDetector:  {path: "/detector/%s"},

	callFunctions:      {path: "/2015-03-31/functions", page: "Marker", size: "MaxItems=50"},
	callFunctionURLs:   {path: "/2021-10-31/functions/%s/urls", page: "Marker", size: "MaxItems=50"},
	callFunctionPolicy: {path: "/2015-03-31/functions/%s/policy"},
	callAliases:        {path: "/2015-03-31/functions/%s/aliases", page: "Marker", size: "MaxItems=50"},
	callVersions:       {path: "/2015-03-31/functions/%s/versions", page: "Marker", size: "MaxItems=50"},

	callClusters: {path: "/clusters", page: "nextToken", size: "maxResults=100"},
	callCluster:  {path: "/clusters/%s"},
}

func (c awsCall) split() (service, action string) {
	service, action, _ = strings.Cut(string(c), ":")
	return service, action
}

var (
	awsNameRX  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)
	awsErrorRX = regexp.MustCompile(`^[A-Za-z0-9.]{1,80}$`)
)

const (
	awsMaxPages     = 100
	awsMaxBodyBytes = 8 << 20
	awsAttempts     = 5
	awsMaxPause     = 30 * time.Second
)

// awsCallError keeps the provider's error code but never its message, which
// can name accounts, roles and policies.
type awsCallError struct {
	call       awsCall
	status     int
	code       string
	retryAfter time.Duration
}

func (e *awsCallError) Error() string {
	return fmt.Sprintf("%s returned %d %s", e.call, e.status, e.code)
}

func (e *awsCallError) denied() bool {
	switch e.code {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthFailure":
		return true
	}
	return !e.passing() && (e.status == http.StatusForbidden || e.status == http.StatusUnauthorized)
}

// ended is true when the keys of a role ran out or were taken back.
func (e *awsCallError) ended() bool {
	return e.code == "ExpiredToken" || e.code == "ExpiredTokenException" || e.code == "RequestExpired" || e.code == "InvalidClientTokenId" || e.code == "InvalidAccessKeyId" || e.code == "UnrecognizedClientException"
}

// passing is true when AWS asks to slow down or is broken for a moment.
func (e *awsCallError) passing() bool {
	switch e.code {
	case "Throttling", "ThrottlingException", "ThrottledException", "RequestThrottled", "RequestThrottledException",
		"RequestLimitExceeded", "TooManyRequestsException", "SlowDown", "BandwidthLimitExceeded", "PriorRequestNotComplete":
		return true
	}
	return e.status == http.StatusTooManyRequests || e.status >= 500
}

func awsNotFound(err error, code string) bool {
	var callErr *awsCallError
	return errors.As(err, &callErr) && callErr.status == http.StatusNotFound && callErr.code == code
}

// do makes one allowlisted call and repeats it a few times when AWS is busy.
// name fills the open place in the path.
func (c *AWSPostureCollector) do(ctx context.Context, call awsCall, region, name string, params url.Values) ([]byte, error) {
	wait := time.Second
	for attempt := 1; ; attempt++ {
		data, err := c.once(ctx, call, region, name, params)
		var callErr *awsCallError
		if attempt == awsAttempts || !errors.As(err, &callErr) || !callErr.passing() {
			return data, err
		}
		// A random share keeps several regions from coming back together.
		pause := min(max(wait+rand.N(wait), callErr.retryAfter), awsMaxPause) // #nosec G404 -- only a pause
		if c.pause(ctx, pause) != nil {
			return nil, err
		}
		wait *= 2
	}
}

func pauseFor(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *AWSPostureCollector) once(ctx context.Context, call awsCall, region, name string, params url.Values) ([]byte, error) {
	spec, ok := awsCalls[call]
	if !ok {
		return nil, fmt.Errorf("AWS call %q is not allowed", call)
	}
	service, action := call.split()
	host := service + "." + region + ".amazonaws.com"
	switch {
	case service == "iam":
		host, region = "iam.amazonaws.com", "us-east-1" // one global endpoint
	case call == callAccountBlock:
		host = c.account + ".s3-control." + region + ".amazonaws.com"
	}
	path := cmp.Or(spec.path, "/")
	if strings.Contains(path, "%s") {
		if !awsNameRX.MatchString(name) {
			return nil, fmt.Errorf("%s: a name has characters that are not expected", call)
		}
		path = strings.Replace(path, "%s", name, 1)
	}
	base := "https://" + host
	if c.endpoint != "" {
		base = c.endpoint
	}
	form := url.Values{}
	for key, values := range params {
		form[key] = values
	}
	method, contentType := http.MethodPost, ""
	var body []byte
	switch {
	case spec.version != "":
		form.Set("Action", action)
		form.Set("Version", spec.version)
		body, contentType = []byte(form.Encode()), "application/x-www-form-urlencoded; charset=utf-8"
	case spec.target != "":
		fields := map[string]string{}
		for key := range form {
			fields[key] = form.Get(key)
		}
		body, _ = json.Marshal(fields)
		contentType = "application/x-amz-json-1.1"
	default:
		method = http.MethodGet
		if spec.query != "" {
			form.Set(spec.query, "")
		}
		if len(form) > 0 {
			// SigV4 needs %20, and url.Values writes a space as +.
			path += "?" + strings.ReplaceAll(form.Encode(), "+", "%20")
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%s: invalid request", call)
	}
	req.Host = host
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if spec.target != "" {
		req.Header.Set("X-Amz-Target", spec.target+action)
	}
	if call == callAccountBlock {
		req.Header.Set("X-Amz-Account-Id", c.account)
	}
	creds, err := c.signIn.keys(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", call, err)
	}
	signAWS(req, body, creds, region, service, time.Now())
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
		seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		refused := &awsCallError{call, resp.StatusCode, awsErrorCode(resp.Header, data), time.Duration(min(max(seconds, 0), 3600)) * time.Second}
		if refused.ended() {
			c.signIn.forget(creds)
		}
		return nil, refused
	}
	return data, nil
}

func awsErrorCode(header http.Header, data []byte) string {
	code := ""
	var body struct {
		Type string `json:"__type"`
	}
	if json.Unmarshal(data, &body) == nil {
		code = body.Type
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
	if code == "" { // the REST services send the code in a header
		code = header.Get("X-Amzn-Errortype")
	}
	code = code[strings.LastIndexByte(code, '#')+1:]
	code, _, _ = strings.Cut(code, ":")
	if !awsErrorRX.MatchString(code) {
		return "unreadable_error"
	}
	return code
}

// decode reads one whole answer. A cut or padded one, or one of another kind,
// is an error and never an empty list.
func (c awsCall) decode(data []byte, into any) error {
	spec := awsCalls[c]
	unreadable := fmt.Errorf("%s: unreadable response", c)
	root := spec.root
	if spec.version != "" {
		_, action := c.split()
		root = action + "Response"
	}
	if root == "" {
		if json.Unmarshal(data, into) != nil {
			return unreadable
		}
		return nil
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	opened := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) && opened {
			return nil
		}
		if err != nil {
			return unreadable
		}
		switch token := token.(type) {
		case xml.StartElement:
			if opened || token.Name.Local != root || decoder.DecodeElement(into, &token) != nil {
				return unreadable
			}
			opened = true
		case xml.CharData:
			if len(bytes.TrimSpace(token)) > 0 {
				return unreadable
			}
		}
	}
}

// pages reads a list to its end. read takes one answer and returns the token of
// the next page.
func (c *AWSPostureCollector) pages(ctx context.Context, call awsCall, region, name string, params url.Values, read func([]byte) (string, error)) error {
	spec := awsCalls[call]
	form := url.Values{}
	for key, values := range params {
		form[key] = values
	}
	if field, size, ok := strings.Cut(spec.size, "="); ok {
		form.Set(field, size)
	}
	for page := 0; page < awsMaxPages; page++ {
		data, err := c.do(ctx, call, region, name, form)
		if err != nil {
			return err
		}
		next, err := read(data)
		if err != nil || next == "" {
			return err
		}
		if next == form.Get(spec.page) {
			return fmt.Errorf("%s: paging did not advance", call)
		}
		form.Set(spec.page, next)
	}
	return fmt.Errorf("%s: more pages than the limit of %d", call, awsMaxPages)
}

// get makes one call and decodes its answer.
func (c *AWSPostureCollector) get(ctx context.Context, call awsCall, region, name string, params url.Values, into any) error {
	data, err := c.do(ctx, call, region, name, params)
	if err == nil {
		err = call.decode(data, into)
	}
	return err
}
