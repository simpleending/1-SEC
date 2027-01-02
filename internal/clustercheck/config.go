package clustercheck

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// inPod is where Kubernetes puts the key of a pod's service account.
const inPod = "/var/run/secrets/kubernetes.io/serviceaccount"

const maxConfig = 4 << 20

// Options say which cluster to read and with which key.
type Options struct {
	Kubeconfig string // one file; else KUBECONFIG, ~/.kube/config, or the account of this pod
	Context    string // else the current one
	Pod        bool   // only the account of this pod

	podFolder string // for tests
}

// kubeconfig has the fields that this program knows. Those that it must refuse
// are here too.
type kubeconfig struct {
	Current  string `yaml:"current-context"`
	Contexts []struct {
		Name    string
		Context struct{ Cluster, User string }
	}
	Clusters []struct {
		Name    string
		Cluster clusterEntry
	}
	Users []struct {
		Name string
		User userEntry
	}
}

type clusterEntry struct {
	Server   string
	CA       string `yaml:"certificate-authority"`
	CAData   string `yaml:"certificate-authority-data"`
	Insecure bool   `yaml:"insecure-skip-tls-verify"`
	TLSName  string `yaml:"tls-server-name"`
	Proxy    string `yaml:"proxy-url"`
	folder   string
}

type userEntry struct {
	Token     string
	TokenFile string `yaml:"tokenFile"`
	Cert      string `yaml:"client-certificate"`
	CertData  string `yaml:"client-certificate-data"`
	Key       string `yaml:"client-key"`
	KeyData   string `yaml:"client-key-data"`
	Username  string
	As        string
	Exec      yaml.Node
	Provider  yaml.Node `yaml:"auth-provider"`
	folder    string
}

// client is a signed-in connection to one cluster.
type client struct {
	name, base, token string
	http              *http.Client
}

func connect(o Options) (*client, error) {
	if o.podFolder == "" {
		o.podFolder = inPod
	}
	files := []string{o.Kubeconfig}
	if o.Pod {
		files = nil
	} else if o.Kubeconfig == "" {
		files = nil
		for _, f := range filepath.SplitList(os.Getenv("KUBECONFIG")) {
			// #nosec G703 -- the person names these files
			if _, err := os.Stat(f); err == nil {
				files = append(files, f) // kubectl also passes over missing files of this list
			}
		}
		if home, err := os.UserHomeDir(); err == nil && os.Getenv("KUBECONFIG") == "" {
			if f := filepath.Join(home, ".kube", "config"); exists(f) {
				files = append(files, f)
			}
		}
	}
	if len(files) == 0 {
		if o.Context == "" && os.Getenv("KUBERNETES_SERVICE_HOST") != "" && exists(filepath.Join(o.podFolder, "token")) {
			return newClient("the cluster of this pod", clusterEntry{
				Server: "https://" + net.JoinHostPort(os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")),
				CA:     filepath.Join(o.podFolder, "ca.crt"),
			}, userEntry{TokenFile: filepath.Join(o.podFolder, "token")})
		}
		if o.Pod {
			return nil, errors.New("this program does not run in a pod that has the key of a service account")
		}
		return nil, errors.New("no kubeconfig was found. Name one with --kubeconfig")
	}
	return fromFiles(files, o.Context)
}

func exists(file string) bool {
	_, err := os.Stat(file)
	return err == nil
}

// fromFiles joins the files as kubectl does: the first entry with a name counts.
func fromFiles(files []string, want string) (*client, error) {
	var all kubeconfig
	for _, file := range files {
		data, err := readSmall(file)
		if err != nil {
			return nil, fmt.Errorf("reading the kubeconfig: %w", err)
		}
		var one kubeconfig
		if err := yaml.Unmarshal(data, &one); err != nil {
			return nil, fmt.Errorf("%s is no readable kubeconfig", file) // the error of the reader can show a part of a key
		}
		for i := range one.Clusters {
			one.Clusters[i].Cluster.folder = filepath.Dir(file)
		}
		for i := range one.Users {
			one.Users[i].User.folder = filepath.Dir(file)
		}
		if all.Current == "" {
			all.Current = one.Current
		}
		all.Contexts = append(all.Contexts, one.Contexts...)
		all.Clusters = append(all.Clusters, one.Clusters...)
		all.Users = append(all.Users, one.Users...)
	}
	if want == "" {
		want = all.Current
	}
	if want == "" {
		return nil, errors.New("the kubeconfig has no current context. Name one with --context")
	}
	for _, c := range all.Contexts {
		if c.Name != want {
			continue
		}
		var cluster *clusterEntry
		var user *userEntry
		for i := range all.Clusters {
			if all.Clusters[i].Name == c.Context.Cluster {
				cluster = &all.Clusters[i].Cluster
				break
			}
		}
		for i := range all.Users {
			if all.Users[i].Name == c.Context.User {
				user = &all.Users[i].User
				break
			}
		}
		if cluster == nil || user == nil {
			return nil, fmt.Errorf("the cluster or the user of context %q is missing in the kubeconfig", want)
		}
		return newClient(want, *cluster, *user)
	}
	return nil, fmt.Errorf("the kubeconfig has no context %q", want)
}

func readSmall(file string) ([]byte, error) {
	f, err := os.Open(file) // #nosec G703 -- the person names this file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err == nil && len(data) > maxConfig {
		err = fmt.Errorf("%s is larger than %d MiB", file, maxConfig>>20)
	}
	return data, err
}

// part reads a value that stands in the kubeconfig itself or in a file of its own.
func part(folder, inline, file string) ([]byte, error) {
	if inline != "" {
		data, err := base64.StdEncoding.DecodeString(inline)
		if err != nil {
			return nil, errors.New("a certificate or key in the kubeconfig is no base64")
		}
		return data, nil
	}
	if file == "" {
		return nil, nil
	}
	if !filepath.IsAbs(file) {
		file = filepath.Join(folder, file)
	}
	return readSmall(file)
}

func newClient(name string, c clusterEntry, u userEntry) (*client, error) {
	switch {
	case c.Insecure:
		return nil, errors.New("the kubeconfig turns off the check of the server certificate (insecure-skip-tls-verify). Use certificate-authority-data instead")
	case !u.Exec.IsZero() || !u.Provider.IsZero():
		return nil, errors.New("this kubeconfig starts another program to sign in, and 1sec does not do that. Make a read-only service account, and put its token from \"kubectl create token NAME\" in a kubeconfig of its own. docs/deployment-check.md shows how")
	case u.Username != "":
		return nil, errors.New("signing in with a name and password is not supported. Use a token or a client certificate")
	case u.As != "":
		return nil, errors.New("acting as another user (as) is not supported")
	}
	server, err := url.Parse(c.Server)
	if err != nil || server.Scheme != "https" || server.Hostname() == "" || server.User != nil || server.RawQuery != "" || server.Fragment != "" {
		return nil, errors.New("the server address in the kubeconfig must be a plain https address")
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: c.TLSName}
	ca, err := part(c.folder, c.CAData, c.CA)
	if err != nil {
		return nil, err
	}
	if ca != nil {
		conf.RootCAs = x509.NewCertPool()
		if !conf.RootCAs.AppendCertsFromPEM(ca) {
			return nil, errors.New("the certificate authority of the cluster is no readable certificate")
		}
	}
	token := strings.TrimSpace(u.Token)
	if u.TokenFile != "" {
		data, err := part(u.folder, "", u.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("reading the token: %w", err)
		}
		token = strings.TrimSpace(string(data))
	}
	if strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return nil, errors.New("the token has characters that no token has")
	}
	cert, err := part(u.folder, u.CertData, u.Cert)
	if err != nil {
		return nil, err
	}
	key, err := part(u.folder, u.KeyData, u.Key)
	if err != nil {
		return nil, err
	}
	if cert != nil || key != nil {
		pair, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return nil, errors.New("the client certificate and its key do not fit or cannot be read")
		}
		conf.Certificates = []tls.Certificate{pair}
	} else if token == "" {
		return nil, errors.New("the user in the kubeconfig has no token and no client certificate")
	}
	proxy := http.ProxyFromEnvironment
	if c.Proxy != "" {
		p, err := url.Parse(c.Proxy)
		if err != nil || p.Host == "" {
			return nil, errors.New("proxy-url in the kubeconfig is no address")
		}
		proxy = http.ProxyURL(p)
	}
	return &client{name: name, base: strings.TrimRight(server.String(), "/"), token: token, http: &http.Client{
		Timeout:       time.Minute,
		Transport:     &http.Transport{Proxy: proxy, TLSClientConfig: conf, TLSHandshakeTimeout: 15 * time.Second, IdleConnTimeout: 30 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}
