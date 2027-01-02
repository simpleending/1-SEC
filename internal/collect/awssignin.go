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
)

const (
	awsRenewBefore  = 5 * time.Minute
	awsRetryKeys    = 30 * time.Second
	awsProfileAgain = 5 * time.Minute // the file is read again, because somebody can change the keys
	awsMaxKeyAnswer = 64 << 10
	awsMaxKeyFile   = 1 << 20
)

var (
	errNoAWSKeys  = errors.New("no keys for AWS were found: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or give this computer or container a role")
	errHalfAWSKey = errors.New("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY belong together, and one of them is missing")
	awsRoleRX     = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$`)
	awsSessionRX  = regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)
	awsInstRX     = regexp.MustCompile(`^[\w+=,.@-]{1,128}$`)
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
	if ctx.Err() == nil {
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
	_, err := s.keys(context.Background())
	if errors.Is(err, errNoAWSKeys) || errors.Is(err, errHalfAWSKey) {
		return err
	}
	return nil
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
	region := "us-east-1"
	for _, name := range []string{os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"), s.region} {
		if list, err := parseAWSRegions(name); err == nil && len(list) == 1 {
			region = list[0]
			break
		}
	}
	form := url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"}, "RoleArn": {role}, "RoleSessionName": {session}, "WebIdentityToken": {strings.TrimSpace(string(token))}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, cmp.Or(s.stsAddress, "https://sts."+region+".amazonaws.com")+"/", strings.NewReader(form.Encode()))
	if err != nil {
		return awsCredentials{}, none, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	data, status, header, err := s.answer(s.sts, request)
	if err != nil {
		return awsCredentials{}, none, fmt.Errorf("sts:AssumeRoleWithWebIdentity: %w", err)
	}
	if status != http.StatusOK {
		return awsCredentials{}, none, &awsCallError{call: "sts:AssumeRoleWithWebIdentity", status: status, code: awsErrorCode(header, data)}
	}
	var body struct {
		XMLName xml.Name  `xml:"AssumeRoleWithWebIdentityResponse"`
		Key     string    `xml:"AssumeRoleWithWebIdentityResult>Credentials>AccessKeyId"`
		Secret  string    `xml:"AssumeRoleWithWebIdentityResult>Credentials>SecretAccessKey"`
		Token   string    `xml:"AssumeRoleWithWebIdentityResult>Credentials>SessionToken"`
		Until   time.Time `xml:"AssumeRoleWithWebIdentityResult>Credentials>Expiration"`
	}
	if xml.Unmarshal(data, &body) != nil || body.Token == "" || body.Until.IsZero() {
		return awsCredentials{}, none, errors.New("sts:AssumeRoleWithWebIdentity: unreadable response")
	}
	return awsCredentials{body.Key, body.Secret, body.Token}, body.Until, nil
}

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
	if session = bytes.TrimSpace(session); err != nil || status != http.StatusOK || len(session) == 0 || len(session) > 1024 || bytes.ContainsFunc(session, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return awsCredentials{}, none, errNoAWSKeys // no EC2 machine, or the service is switched off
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
