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
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
)

// awsSignIn finds the keys for AWS in the same places and order as the tools of AWS:
// environment, a token file for a role, a profile with fixed keys, the address that a
// container gets, and the instance service. The last place is asked only when nothing
// else is set up. Keys of a role end after some hours and are renewed before that.
//
// A place that is set up and fails is an error. Going on to the next place would sign
// in as somebody else.
type awsSignIn struct {
	mu     sync.Mutex
	creds  awsCredentials
	until  time.Time // zero for keys that do not end
	kind   string
	failed error
	tried  time.Time

	now    func() time.Time
	client *http.Client // for the addresses on this computer: no proxy
	sts    *http.Client
	region string // of the source; the environment comes first
	// With a role, base signs in first and then asks for the keys of the role.
	role core.AWSRole
	base *awsSignIn
	// Tests only.
	stsAddress, instanceAddress, taskAddress string
}

// The kinds are shown in the status.
const (
	awsFromEnvironment = "keys in the environment"
	awsFromTokenFile   = "role with a token file"
	awsFromContainer   = "role of the container"
	awsFromInstance    = "role of the instance"
	awsFromProfile     = "keys in a profile"
	awsFromRole        = "role from the list, asked for with the " // and the way of the base
)

const (
	awsRenewBefore  = 5 * time.Minute
	awsRetryKeys    = 30 * time.Second
	awsProfileAgain = 5 * time.Minute // the file is read again, because somebody can change the keys
	awsMaxKeyAnswer = 64 << 10
	awsMaxKeyFile   = 1 << 20
)

var (
	errNoAWSKeys   = errors.New("no keys for AWS were found: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or give this computer or container a role")
	errNoAWSAnswer = errors.New("no keys for AWS were found yet: none are set, and the service inside an EC2 machine does not answer. On another computer, set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY")
	errHalfAWSKey  = errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY belong together, and one of them is missing")
	awsRoleRX      = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$`)
	awsSessionRX   = regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)
	awsInstRX      = regexp.MustCompile(`^[\w+=,.@-]{1,128}$`)
)

func newAWSSignIn(region string) *awsSignIn {
	refuse := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	direct := &http.Transport{DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, DisableKeepAlives: true}
	return &awsSignIn{
		now: time.Now, region: region,
		client:          &http.Client{Timeout: 5 * time.Second, Transport: direct, CheckRedirect: refuse},
		sts:             &http.Client{Timeout: 20 * time.Second, CheckRedirect: refuse},
		instanceAddress: "http://169.254.169.254", taskAddress: "http://169.254.170.2",
	}
}

// as gives a sign-in that takes on the role with the keys of this one.
func (s *awsSignIn) as(role core.AWSRole) *awsSignIn {
	return &awsSignIn{now: s.now, sts: s.sts, region: s.region, stsAddress: s.stsAddress, base: s, role: role}
}

// ofAccount names the account of a role in the name of a collector.
func ofAccount(role core.AWSRole) string {
	if role.ARN == "" {
		return ""
	}
	return " (account " + role.Account() + ")"
}

// keys gives keys that are still good for a while.
func (s *awsSignIn) keys(ctx context.Context) (awsCredentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.kind != "" && (s.until.IsZero() || now.Before(s.until.Add(-awsRenewBefore))) {
		return s.creds, nil
	}
	good := s.kind != "" && now.Before(s.until)
	if now.Sub(s.tried) < awsRetryKeys && !now.Before(s.tried) {
		if good {
			return s.creds, nil
		}
		if s.failed != nil {
			return awsCredentials{}, s.failed
		}
	}
	creds, until, kind, err := s.find(ctx)
	if err == nil {
		err = creds.check()
	}
	if err == nil && !until.IsZero() && !until.After(now) {
		err = errors.New("the keys for AWS have already ended; is the clock right?")
	}
	// A caller repeats what can pass in a moment, so it is not remembered.
	var refused *awsCallError
	if ctx.Err() == nil && (good || !errors.As(err, &refused) || !refused.passing()) {
		s.failed, s.tried = err, now
	}
	if err != nil {
		if good {
			return s.creds, nil
		}
		return awsCredentials{}, err
	}
	// Keys that end soon are still used, and asked for again at the next call.
	s.creds, s.until, s.kind = creds, until, kind
	return creds, nil
}

// start looks for keys when a source starts. Only what cannot get better by itself
// is an error; the rest is tried again in each round.
func (s *awsSignIn) start() error {
	if s.base != nil {
		return s.base.start() // one account that refuses must not stop the others
	}
	_, err := s.keys(context.Background())
	if errors.Is(err, errNoAWSKeys) || errors.Is(err, errHalfAWSKey) {
		return err
	}
	return nil
}

// Tests shorten it.
var awsAskAgain = time.Minute

// waitForKeys waits while the service inside an EC2 machine does not answer. It is
// false when the engine stops.
func (s *awsSignIn) waitForKeys(ctx context.Context, waiting func(error)) bool {
	s = cmp.Or(s.base, s)
	for {
		_, err := s.keys(ctx)
		if !errors.Is(err, errNoAWSAnswer) {
			return ctx.Err() == nil
		}
		if ctx.Err() == nil {
			waiting(err)
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(awsAskAgain):
		}
	}
}

// forget makes the next call look for new keys, after AWS refused the old ones.
func (s *awsSignIn) forget(used awsCredentials) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.creds == used && !s.until.IsZero() {
		s.until = s.now()
	}
}

// used says how the last sign-in worked, or gives "".
func (s *awsSignIn) used() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.kind
}

func (c awsCredentials) check() error {
	if c.accessKey == "" || c.secretKey == "" {
		return errors.New("the keys for AWS are not complete")
	}
	if strings.ContainsFunc(c.accessKey+c.sessionToken, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return errors.New("the keys for AWS contain spaces or invalid characters")
	}
	return nil
}

func (s *awsSignIn) find(ctx context.Context) (creds awsCredentials, until time.Time, kind string, err error) {
	if s.base != nil {
		creds, until, err = s.withRole(ctx)
		return creds, until, awsFromRole + s.base.used(), err
	}
	creds = awsCredentials{os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), os.Getenv("AWS_SESSION_TOKEN")}
	if creds.accessKey != "" || creds.secretKey != "" {
		if creds.accessKey == "" || creds.secretKey == "" {
			err = errHalfAWSKey
		}
		return creds, until, awsFromEnvironment, err
	}
	if file := os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE"); file != "" {
		creds, until, err = s.withToken(ctx, file)
		return creds, until, awsFromTokenFile, err
	}
	creds, found, err := profileKeys()
	if found || err != nil {
		return creds, s.now().Add(awsProfileAgain + awsRenewBefore), awsFromProfile, err
	}
	if address := cmp.Or(os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"), os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")); address != "" {
		creds, until, err = s.ofContainer(ctx)
		return creds, until, awsFromContainer, err
	}
	if strings.EqualFold(os.Getenv("AWS_EC2_METADATA_DISABLED"), "true") {
		return creds, until, "", errNoAWSKeys
	}
	creds, until, err = s.ofInstance(ctx)
	return creds, until, awsFromInstance, err
}

// readKeyFile reads a small file with a secret. Its contents are in no error.
func readKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G703 -- the administrator names the file in the environment of the engine
	if err != nil {
		return nil, errors.New("it cannot be opened")
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("it is no ordinary file")
	}
	data, err := io.ReadAll(io.LimitReader(f, awsMaxKeyFile+1))
	if err != nil || len(data) > awsMaxKeyFile {
		return nil, errors.New("it cannot be read or is too large")
	}
	return data, nil
}

// withToken changes the token of a cluster or a build into keys of a role. EKS
// writes such a token into the pod.
func (s *awsSignIn) withToken(ctx context.Context, file string) (awsCredentials, time.Time, error) {
	none := time.Time{}
	role, session := os.Getenv("AWS_ROLE_ARN"), cmp.Or(os.Getenv("AWS_ROLE_SESSION_NAME"), "1sec")
	if !awsRoleRX.MatchString(role) || !awsSessionRX.MatchString(session) {
		return awsCredentials{}, none, errors.New("AWS_WEB_IDENTITY_TOKEN_FILE needs the ARN of a role in AWS_ROLE_ARN")
	}
	token, err := readKeyFile(file)
	if err != nil {
		return awsCredentials{}, none, fmt.Errorf("the file of AWS_WEB_IDENTITY_TOKEN_FILE: %w", err)
	}
	form := url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"}, "RoleArn": {role}, "RoleSessionName": {session}, "WebIdentityToken": {strings.TrimSpace(string(token))}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.stsURL(s.stsRegion()), strings.NewReader(form.Encode()))
	if err != nil {
		return awsCredentials{}, none, err
	}
	return s.roleKeys(request, "sts:AssumeRoleWithWebIdentity")
}

func (s *awsSignIn) stsRegion() string {
	for _, name := range []string{os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"), s.region} {
		if list, err := parseAWSRegions(name); err == nil && len(list) == 1 {
			return list[0]
		}
	}
	return "us-east-1"
}

func (s *awsSignIn) stsURL(region string) string {
	return cmp.Or(s.stsAddress, "https://sts."+region+".amazonaws.com") + "/"
}

// roleKeys sends the question for the keys of a role and reads the answer.
func (s *awsSignIn) roleKeys(request *http.Request, call awsCall) (awsCredentials, time.Time, error) {
	none := time.Time{}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	data, status, header, err := s.answer(s.sts, request)
	if err != nil {
		return awsCredentials{}, none, fmt.Errorf("%s: %w", call, err)
	}
	if status != http.StatusOK {
		return awsCredentials{}, none, &awsCallError{call: call, status: status, code: awsErrorCode(header, data)}
	}
	type keys struct {
		Key    string    `xml:"Credentials>AccessKeyId"`
		Secret string    `xml:"Credentials>SecretAccessKey"`
		Token  string    `xml:"Credentials>SessionToken"`
		Until  time.Time `xml:"Credentials>Expiration"`
	}
	var body struct {
		Role keys `xml:"AssumeRoleResult"`
		Web  keys `xml:"AssumeRoleWithWebIdentityResult"`
	}
	err = xml.Unmarshal(data, &body)
	if call == callAssumeRole {
		body.Web = body.Role
	}
	if k := body.Web; err == nil && k.Token != "" && !k.Until.IsZero() {
		return awsCredentials{k.Key, k.Secret, k.Token}, k.Until, nil
	}
	return awsCredentials{}, none, fmt.Errorf("%s: unreadable response", call)
}

// callAssumeRole asks for the keys of a role in the list. It is no reading call,
// so it does not stand in awsCalls.
const callAssumeRole awsCall = "sts:AssumeRole"

func (s *awsSignIn) withRole(ctx context.Context) (awsCredentials, time.Time, error) {
	none := time.Time{}
	form := url.Values{"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {s.role.ARN}, "RoleSessionName": {"1sec"}, "DurationSeconds": {"3600"}}
	if s.role.ExternalID != "" {
		form.Set("ExternalId", s.role.ExternalID)
	}
	text, region := form.Encode(), s.stsRegion()
	for again := false; ; again = true {
		base, err := s.base.keys(ctx)
		if err != nil {
			return awsCredentials{}, none, err
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.stsURL(region), strings.NewReader(text))
		if err != nil {
			return awsCredentials{}, none, err
		}
		request.Host = "sts." + region + ".amazonaws.com"
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		signAWS(request, []byte(text), base, region, "sts", time.Now())
		creds, until, err := s.roleKeys(request, callAssumeRole)
		var refused *awsCallError
		if !errors.As(err, &refused) || !refused.ended() {
			return creds, until, err
		}
		s.base.forget(base)
		if next, keyErr := s.base.keys(ctx); again || keyErr != nil || next == base {
			return creds, until, err
		}
	}
}

// roleRefused is true when AWS did not let the sign-in take on its role.
func roleRefused(err error) bool {
	var refused *awsCallError
	return errors.As(err, &refused) && refused.call == callAssumeRole && refused.denied()
}

const roleRefusedHint = "the role of this account did not accept 1-SEC; compare its trust policy, the external ID, and the right sts:AssumeRole of the sign-in"

func (s *awsSignIn) answer(client *http.Client, request *http.Request) ([]byte, int, http.Header, error) {
	response, err := client.Do(request) // #nosec G704 -- AWS, the instance service, or a checked address on this computer
	if err != nil {
		var about *url.Error
		if errors.As(err, &about) {
			err = about.Err // without the address
		}
		return nil, 0, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, awsMaxKeyAnswer+1))
	if err != nil || len(data) > awsMaxKeyAnswer {
		return nil, 0, nil, errors.New("the answer is not complete or too large")
	}
	return data, response.StatusCode, response.Header, nil
}

// keyAnswer is what the container address and the instance service send.
type keyAnswer struct {
	Code   string
	Key    string    `json:"AccessKeyId"`
	Secret string    `json:"SecretAccessKey"`
	Token  string    `json:"Token"`
	Until  time.Time `json:"Expiration"`
}

func readKeyAnswer(data []byte) (awsCredentials, time.Time, error) {
	var a keyAnswer
	if json.Unmarshal(data, &a) != nil || a.Key == "" || a.Token == "" || a.Until.IsZero() || a.Code != "" && a.Code != "Success" {
		return awsCredentials{}, time.Time{}, errors.New("its answer holds no keys")
	}
	return awsCredentials{a.Key, a.Secret, a.Token}, a.Until, nil
}

// ofContainer asks the address that ECS and EKS give to a container. It can only be
// on this computer, so that nobody can send the token elsewhere.
func (s *awsSignIn) ofContainer(ctx context.Context) (awsCredentials, time.Time, error) {
	none := time.Time{}
	fail := func(err error) (awsCredentials, time.Time, error) {
		return awsCredentials{}, none, fmt.Errorf("the address for the role of this container: %w", err)
	}
	address := os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")
	if part := os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); part != "" {
		if !strings.HasPrefix(part, "/") || strings.HasPrefix(part, "//") {
			return fail(errors.New("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI has to begin with /"))
		}
		address = s.taskAddress + part
	}
	at, err := url.Parse(address)
	if err != nil || at.Scheme != "http" && at.Scheme != "https" || at.User != nil || !ownAWSAddress(at.Hostname()) {
		return fail(errors.New("only 127.0.0.1, 169.254.170.2, 169.254.170.23 and fd00:ec2::23 are allowed"))
	}
	token := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN")
	if file := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); file != "" {
		data, err := readKeyFile(file)
		if err != nil {
			return fail(fmt.Errorf("the file with its token: %w", err))
		}
		token = strings.TrimSpace(string(data))
	}
	if strings.ContainsFunc(token, func(r rune) bool { return r < ' ' || r > '~' }) {
		return fail(errors.New("its token has invalid characters"))
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil) // #nosec G704 -- only an address on this computer passes the check above
	if err != nil {
		return fail(errors.New("it is not valid"))
	}
	if token != "" {
		request.Header.Set("Authorization", token)
	}
	data, status, _, err := s.answer(s.client, request)
	if err != nil {
		return fail(err)
	}
	if status != http.StatusOK {
		return fail(fmt.Errorf("it answered %d", status))
	}
	creds, until, err := readKeyAnswer(data)
	if err != nil {
		return fail(err)
	}
	return creds, until, nil
}

func ownAWSAddress(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.Equal(net.IPv4(169, 254, 170, 2)) || ip.Equal(net.IPv4(169, 254, 170, 23)) || ip.Equal(net.ParseIP("fd00:ec2::23")))
}

// ofInstance asks the service inside an EC2 machine, only with a session token
// (IMDSv2). The older way without one is never used.
func (s *awsSignIn) ofInstance(ctx context.Context) (awsCredentials, time.Time, error) {
	ask := func(method, path string, head, value string) ([]byte, int, error) {
		request, err := http.NewRequestWithContext(ctx, method, s.instanceAddress+path, nil)
		if err != nil {
			return nil, 0, err
		}
		request.Header.Set(head, value)
		data, status, _, err := s.answer(s.client, request)
		return data, status, err
	}
	none := time.Time{}
	session, status, err := ask(http.MethodPut, "/latest/api/token", "X-aws-ec2-metadata-token-ttl-seconds", "300")
	if err != nil || status >= http.StatusInternalServerError {
		return awsCredentials{}, none, errNoAWSAnswer // at the start of a machine the network can come later
	}
	if session = bytes.TrimSpace(session); status != http.StatusOK || len(session) == 0 || len(session) > 1024 || bytes.ContainsFunc(session, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return awsCredentials{}, none, errNoAWSKeys // the service is switched off
	}
	const roles, head = "/latest/meta-data/iam/security-credentials/", "X-aws-ec2-metadata-token"
	name, status, err := ask(http.MethodGet, roles, head, string(session))
	if status == http.StatusNotFound {
		return awsCredentials{}, none, errNoAWSKeys // the machine has no role
	}
	role, _, _ := strings.Cut(strings.TrimSpace(string(name)), "\n")
	if err != nil || status != http.StatusOK || !awsInstRX.MatchString(role) {
		return awsCredentials{}, none, errors.New("the instance service does not say which role this machine has")
	}
	data, status, err := ask(http.MethodGet, roles+role, head, string(session))
	if err != nil || status != http.StatusOK {
		return awsCredentials{}, none, errors.New("the instance service does not give the keys of the role")
	}
	creds, until, err := readKeyAnswer(data)
	if err != nil {
		return awsCredentials{}, none, fmt.Errorf("the instance service: %w", err)
	}
	return creds, until, nil
}

// profileKeys reads fixed keys from the file of the AWS tools. found is false when
// there is no such file or no such profile and nobody asked for one.
func profileKeys() (creds awsCredentials, found bool, err error) {
	file, asked := os.Getenv("AWS_SHARED_CREDENTIALS_FILE"), os.Getenv("AWS_PROFILE")
	if file == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			if asked != "" {
				return creds, false, errors.New("AWS_PROFILE is set, and the home folder with .aws/credentials is not known. Set AWS_SHARED_CREDENTIALS_FILE")
			}
			return creds, false, nil
		}
		file = filepath.Join(home, ".aws", "credentials")
	}
	// #nosec G703 -- the administrator names the file in the environment of the engine.
	if _, err := os.Stat(file); asked == "" && (err != nil || file == os.DevNull) {
		return creds, false, nil
	}
	data, err := readKeyFile(file)
	if err != nil {
		return creds, false, fmt.Errorf("the file with the profiles for AWS: %w", err)
	}
	here := false
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			name, _, _ := strings.Cut(line[1:], "]")
			here = strings.TrimSpace(name) == cmp.Or(asked, "default")
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !here || !ok || line[0] == '#' || line[0] == ';' {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "aws_access_key_id":
			creds.accessKey = value
		case "aws_secret_access_key":
			creds.secretKey = value
		case "aws_session_token":
			creds.sessionToken = value
		}
	}
	if creds.accessKey == "" && creds.secretKey == "" {
		if asked != "" {
			return creds, false, errors.New("the profile of AWS_PROFILE has no fixed keys. Profiles that sign in through a browser, a program or another profile are not read here")
		}
		return creds, false, nil
	}
	return creds, true, nil
}
