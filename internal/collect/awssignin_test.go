package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// awsNoKeys takes every way to sign in out of the environment.
func awsNoKeys(t *testing.T) {
	t.Helper()
	for _, name := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME",
		"AWS_PROFILE", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
		"AWS_REGION", "AWS_DEFAULT_REGION"} {
		t.Setenv(name, "")
	}
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

func keyFile(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAWSSignInOrder(t *testing.T) {
	awsNoKeys(t)
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		asked = append(asked, r.Method+" "+r.URL.Path)
		until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		keys := func(name string) {
			fmt.Fprintf(w, `{"Code":"Success","AccessKeyId":%q,"SecretAccessKey":"s","Token":"t","Expiration":%q}`, name, until)
		}
		switch {
		case r.URL.Path == "/": // STS
			if r.Header.Get("Authorization") != "" || string(body) != "Action=AssumeRoleWithWebIdentity&RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fshop%2Freader&RoleSessionName=1sec&Version=2011-06-15&WebIdentityToken=a.b.c" {
				t.Errorf("STS got %q %s", r.Header, body)
			}
			fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>web</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, until)
		case r.URL.Path == "/task" && r.Header.Get("Authorization") == "pass":
			keys("task")
		case r.URL.Path == "/latest/api/token" && r.Method == http.MethodPut && r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") != "":
			fmt.Fprint(w, "session")
		case r.Header.Get("X-aws-ec2-metadata-token") != "session":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			fmt.Fprint(w, "shop-role\n")
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/shop-role":
			keys("instance")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	want := func(key, kind string, calls int) {
		t.Helper()
		asked = nil
		s := newAWSSignIn("eu-west-1")
		s.stsAddress, s.instanceAddress, s.taskAddress = server.URL, server.URL, server.URL
		creds, err := s.keys(t.Context())
		if err != nil || creds.accessKey != key || s.used() != kind || len(asked) != calls {
			t.Errorf("%q %q %v %q, want %s from %s with %d calls", creds.accessKey, s.used(), err, asked, key, kind, calls)
		}
		if _, err := s.keys(t.Context()); err != nil || len(asked) != calls {
			t.Errorf("good keys were asked for again: %v %q", err, asked)
		}
	}
	// Each step adds a place that comes before the last one.
	t.Setenv("AWS_EC2_METADATA_DISABLED", "")
	want("instance", awsFromInstance, 3)
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/task")
	t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", keyFile(t, "pass\n"))
	want("task", awsFromContainer, 1)
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", server.URL+"/task")
	want("task", awsFromContainer, 1)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", keyFile(t, "[default]\naws_access_key_id = first\naws_secret_access_key=s\n\n# x = y\n[profile]\n[ shop ]\r\naws_access_key_id=second\r\naws_secret_access_key = s=/+\r\n"))
	want("first", awsFromProfile, 0)
	t.Setenv("AWS_PROFILE", "shop")
	want("second", awsFromProfile, 0)
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", keyFile(t, "a.b.c\n"))
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/shop/reader")
	want("web", awsFromTokenFile, 1)
	t.Setenv("AWS_ACCESS_KEY_ID", "environment")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "s")
	want("environment", awsFromEnvironment, 0)
}

// A place that is set up and fails is an error, and the next one is not asked.
func TestAWSSignInFails(t *testing.T) {
	const secret = "never-show-this"
	asked := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		switch r.URL.Path {
		case "/long":
			fmt.Fprint(w, strings.Repeat(secret, awsMaxKeyAnswer))
		case "/moved":
			http.Redirect(w, r, "/keys", http.StatusTemporaryRedirect)
		case "/keys", "/old", "/endless":
			until := map[string]string{"/keys": `"2999-01-01T00:00:00Z"`, "/old": `"2020-01-01T00:00:00Z"`, "/endless": `null`}[r.URL.Path]
			fmt.Fprintf(w, `{"AccessKeyId":"k","SecretAccessKey":%q,"Token":"t","Expiration":%s}`, secret, until)
		default:
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>%s</Message></Error></ErrorResponse>`, secret)
		}
	}))
	defer server.Close()
	const container, role = "AWS_CONTAINER_CREDENTIALS_FULL_URI", "arn:aws:iam::123456789012:role/reader"
	for _, c := range []struct {
		text  string
		calls int
		env   map[string]string
	}{
		{"no keys for AWS were found", 0, nil},
		{"one of them is missing", 0, map[string]string{"AWS_ACCESS_KEY_ID": secret}},
		{"one of them is missing", 0, map[string]string{"AWS_SECRET_ACCESS_KEY": secret}},
		{"invalid characters", 0, map[string]string{"AWS_ACCESS_KEY_ID": "a b" + secret, "AWS_SECRET_ACCESS_KEY": secret}},
		{"needs the ARN of a role", 0, map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": keyFile(t, secret)}},
		{"cannot be opened", 0, map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": filepath.Join(t.TempDir(), "x"), "AWS_ROLE_ARN": role}},
		{"no ordinary file", 0, map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": t.TempDir(), "AWS_ROLE_ARN": role}},
		{"403 AccessDenied", 1, map[string]string{"AWS_WEB_IDENTITY_TOKEN_FILE": keyFile(t, secret), "AWS_ROLE_ARN": role, container: server.URL + "/keys"}},
		{"has no fixed keys", 0, map[string]string{"AWS_PROFILE": "shop", "AWS_SHARED_CREDENTIALS_FILE": keyFile(t, "[shop]\nrole_arn = "+secret+"\n[other]\naws_access_key_id=k\naws_secret_access_key=k\n"), container: server.URL + "/keys"}},
		{"cannot be opened", 0, map[string]string{"AWS_PROFILE": "shop"}},
		{"not complete", 0, map[string]string{"AWS_SHARED_CREDENTIALS_FILE": keyFile(t, "[default]\naws_secret_access_key="+secret)}},
		{"only 127.0.0.1", 0, map[string]string{container: "http://192.0.2.1/keys"}},
		{"only 127.0.0.1", 0, map[string]string{container: "http://127.0.0.1.example/keys"}},
		{"only 127.0.0.1", 0, map[string]string{container: "file://127.0.0.1/keys"}},
		{"begin with /", 0, map[string]string{"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "@example.test/keys"}},
		{"it answered 403", 1, map[string]string{container: server.URL + "/no"}},
		{"it answered 307", 1, map[string]string{container: server.URL + "/moved"}},
		{"too large", 1, map[string]string{container: server.URL + "/long"}},
		{"holds no keys", 1, map[string]string{container: server.URL + "/endless"}},
		{"already ended", 1, map[string]string{container: server.URL + "/old"}},
		{"invalid characters", 0, map[string]string{container: server.URL + "/keys", "AWS_CONTAINER_AUTHORIZATION_TOKEN": "a\nb"}},
		// Without a session token nothing is read: a service that only knows the old way is not used.
		{"no keys for AWS were found", 1, map[string]string{"AWS_EC2_METADATA_DISABLED": "false"}},
	} {
		t.Run(c.text, func(t *testing.T) {
			awsNoKeys(t)
			for name, value := range c.env {
				t.Setenv(name, value)
			}
			asked = 0
			s := newAWSSignIn("")
			s.stsAddress, s.instanceAddress = server.URL, server.URL
			creds, err := s.keys(t.Context())
			if err == nil || creds != (awsCredentials{}) || !strings.Contains(err.Error(), c.text) || strings.Contains(err.Error(), secret) || asked != c.calls {
				t.Errorf("%v with %d calls", err, asked)
			}
			if _, again := s.keys(t.Context()); again == nil || again.Error() != err.Error() || asked != c.calls {
				t.Errorf("asked again at once: %v, %d calls", again, asked)
			}
			if start := NewAWSPostureCollector("us-east-1", ""); errors.Is(err, errNoAWSKeys) && c.calls == 0 && start.useKeys() == nil {
				t.Error("started without any way to sign in")
			}
		})
	}
}

// At the start of a machine the network can come later. That is no reason to stop
// the engine, but a machine without a role is.
func TestAWSSignInWaitsForTheInstanceService(t *testing.T) {
	again := awsAskAgain
	awsAskAgain = time.Millisecond
	t.Cleanup(func() { awsAskAgain = again })
	awsNoKeys(t)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "")
	var asked atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if asked.Add(1) <= 3 {
			panic(http.ErrAbortHandler) // the connection ends without an answer
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	now := time.Now()
	s := newAWSSignIn("")
	s.instanceAddress = server.URL
	s.now = func() time.Time { now = now.Add(time.Minute); return now } // a failed try is remembered for a while
	if err := s.start(); err != nil {
		t.Fatal("the engine would end:", err)
	}
	waited := 0
	if !s.waitForKeys(t.Context(), func(err error) {
		if waited++; !errors.Is(err, errNoAWSAnswer) {
			t.Error(err)
		}
	}) || waited != 2 || asked.Load() != 4 {
		t.Errorf("waited %d times, asked %d times", waited, asked.Load())
	}
	if err := s.start(); !errors.Is(err, errNoAWSKeys) {
		t.Errorf("a machine without a role: %v", err)
	}
	asked.Store(0)
	stopped, stop := context.WithCancel(t.Context())
	if s.waitForKeys(stopped, func(error) { stop() }) {
		t.Error("it went on after the stop")
	}
}

func TestAWSSignInRenews(t *testing.T) {
	awsNoKeys(t)
	now, life, down, asked := time.Now(), time.Hour, false, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if asked++; down {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, `{"AccessKeyId":"k%d","SecretAccessKey":"s","Token":"t","Expiration":%q}`, asked, now.Add(life).UTC().Format(time.RFC3339))
	}))
	defer server.Close()
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", server.URL)
	s := newAWSSignIn("")
	s.now = func() time.Time { return now }
	want := func(what, key string, calls int) {
		t.Helper()
		creds, err := s.keys(t.Context())
		if creds.accessKey != key || (err == nil) != (key != "") || asked != calls {
			t.Errorf("%s: %q %v after %d calls, want %q after %d", what, creds.accessKey, err, asked, key, calls)
		}
	}
	want("first", "k1", 1)
	now = now.Add(54 * time.Minute)
	want("long enough", "k1", 1)
	now = now.Add(2 * time.Minute)
	down = true
	want("no new keys, and the old ones are still good", "k1", 2)
	now = now.Add(10 * time.Second)
	want("not asked again at once", "k1", 2)
	now = now.Add(time.Minute)
	down = false
	want("new keys", "k3", 3)
	s.forget(awsCredentials{accessKey: "k1", secretKey: "s", sessionToken: "t"})
	want("other keys were refused", "k3", 3)
	now = now.Add(time.Minute)
	s.forget(awsCredentials{accessKey: "k3", secretKey: "s", sessionToken: "t"})
	want("these keys were refused", "k4", 4)
	down, now = true, now.Add(2*time.Hour)
	want("ended, and no new ones", "", 5)
	now = now.Add(time.Minute)
	down, life = false, 2*time.Minute
	want("keys with a short life are used", "k6", 6)
	want("and not asked for all the time", "k6", 6)
}

// A role that loses its keys during a scan gets new ones at the next call.
func TestAWSPostureAfterExpiredKeys(t *testing.T) {
	awsNoKeys(t)
	asked := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		fmt.Fprintf(w, `{"AccessKeyId":"k%d","SecretAccessKey":"s","Token":"t","Expiration":"2999-01-01T00:00:00Z"}`, asked)
	}))
	defer server.Close()
	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", server.URL)
	aws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Authorization"), "=k2/") {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `<ErrorResponse><Error><Code>ExpiredToken</Code></Error></ErrorResponse>`)
			return
		}
		if body, _ := io.ReadAll(r.Body); !strings.Contains(string(body), "GetCallerIdentity") {
			w.WriteHeader(http.StatusForbidden) // the rest does not matter here
			return
		}
		fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	}))
	defer aws.Close()
	c := NewAWSPostureCollector("us-east-1", "")
	c.endpoint, c.signIn, c.regions = aws.URL, newAWSSignIn(""), []string{"us-east-1"}
	pollAWS(c)
	if state := c.pollState(time.Now()); state != "fetch_failed" || asked != 1 {
		t.Fatalf("%s after %d calls", state, asked)
	}
	pollAWS(c)
	if report := c.postureReport(time.Now()); report == nil || report.Account != "123456789012" || report.SignIn != awsFromContainer || asked != 2 {
		t.Fatalf("%+v after %d calls", report, asked)
	}
}
