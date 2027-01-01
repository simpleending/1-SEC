// Package clustercheck reads the settings of a running Kubernetes cluster with a
// fixed list of GET calls, and gives them to the checks of package filecheck. It
// never asks for Secrets or ConfigMaps.
package clustercheck

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/filecheck"
)

const groupsPath = "/apis"

// lists are all other calls that this package makes.
var lists = []struct{ kind, what, path string }{
	{"Namespace", "namespaces", "/api/v1/namespaces"},
	{"ServiceAccount", "service accounts", "/api/v1/serviceaccounts"},
	{"Service", "services", "/api/v1/services"},
	{"Ingress", "ingresses", "/apis/networking.k8s.io/v1/ingresses"},
	{"NetworkPolicy", "network policies", "/apis/networking.k8s.io/v1/networkpolicies"},
	{"ClusterRole", "cluster roles", "/apis/rbac.authorization.k8s.io/v1/clusterroles"},
	{"ClusterRoleBinding", "cluster role bindings", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"},
	{"Role", "roles", "/apis/rbac.authorization.k8s.io/v1/roles"},
	{"RoleBinding", "role bindings", "/apis/rbac.authorization.k8s.io/v1/rolebindings"},
	{"Deployment", "deployments", "/apis/apps/v1/deployments"},
	{"DaemonSet", "daemon sets", "/apis/apps/v1/daemonsets"},
	{"StatefulSet", "stateful sets", "/apis/apps/v1/statefulsets"},
	{"CronJob", "cron jobs", "/apis/batch/v1/cronjobs"},
	{"Job", "jobs", "/apis/batch/v1/jobs"},
	{"ReplicationController", "replication controllers", "/api/v1/replicationcontrollers"},
	{"ReplicaSet", "replica sets", "/apis/apps/v1/replicasets"},
	{"Pod", "pods", "/api/v1/pods"},
}

// Limits of one run. They are variables only for tests.
var (
	maxPage  int64 = 32 << 20
	maxTotal int64 = 512 << 20
	maxTime        = 10 * time.Minute
	pause          = time.Second // before another try, when the cluster is busy
)

const pageSize = 200

var errSignIn = errors.New("the cluster does not accept this key (401)")

// Run reads the cluster and checks it. The name is that of the context.
func Run(ctx context.Context, o Options) (report *filecheck.Report, name string, err error) {
	c, err := connect(o)
	if err != nil {
		return nil, "", err
	}
	defer c.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()

	found := filecheck.NewCluster()
	left := maxTotal
	data, err := c.get(ctx, groupsPath, nil, &left)
	if err == nil {
		err = found.AddGroups(data)
	}
	if errors.Is(err, errSignIn) {
		return nil, c.name, err
	}
	reached := err == nil
	if err != nil {
		found.Unread("APIGroup", "the list of API groups", err.Error())
	}
	first := err
	for _, l := range lists {
		next := ""
		for {
			query := url.Values{"limit": {strconv.Itoa(pageSize)}}
			if next != "" {
				query.Set("continue", next)
			}
			var data []byte
			if data, err = c.get(ctx, l.path, query, &left); err != nil {
				break
			}
			before := next
			if next, err = found.Add(l.kind, data); err != nil || next == "" {
				break
			}
			if next == before {
				err = errors.New("the cluster gives the same page again")
				break
			}
		}
		if errors.Is(err, errSignIn) {
			return nil, c.name, err
		}
		if err != nil {
			found.Unread(l.kind, l.what, err.Error())
			var offline *noAnswer
			if !reached && errors.As(err, &offline) {
				return nil, c.name, first // nobody is there, so do not wait for each list
			}
		}
		reached = true
	}
	return found.Report(), c.name, nil
}

// noAnswer is a failure before the cluster answered.
type noAnswer struct{ error }

// get makes one call. An error never has the address, the key or the text that the
// server sent.
func (c *client) get(ctx context.Context, path string, query url.Values, left *int64) ([]byte, error) {
	address := c.base + path
	if query != nil {
		address += "?" + query.Encode()
	}
	for try := 0; ; try++ {
		if *left <= 0 {
			return nil, fmt.Errorf("the limit of %d MiB for one run is reached", maxTotal>>20)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, errors.New("the server address cannot be used")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "1sec")
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, &noAnswer{plain(err)}
		}
		if resp.StatusCode == http.StatusOK {
			data, err := core.ReadBoundedResponse(resp.Body, maxPage)
			_ = resp.Body.Close()
			if err != nil {
				return nil, fmt.Errorf("the answer broke off or is larger than %d MiB", maxPage>>20)
			}
			*left -= int64(len(data))
			return data, nil
		}
		_ = resp.Body.Close()
		switch code := resp.StatusCode; {
		case code == http.StatusUnauthorized:
			return nil, errSignIn
		case code == http.StatusForbidden:
			return nil, errors.New("this account may not read it (403)")
		case (code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable) && try < 2:
			select {
			case <-ctx.Done():
				return nil, errors.New("the time for one run is over")
			case <-time.After(pause << try):
			}
		case code == http.StatusGone:
			return nil, errors.New("the list changed too much while it was read (410)")
		case code >= 300 && code < 400:
			return nil, fmt.Errorf("the server sends the call to another address (%d), which is not followed", code)
		default:
			return nil, fmt.Errorf("the cluster answers with %d", code)
		}
	}
}

// plain keeps the reason of a failed call without its address.
func plain(err error) error {
	var wrong *tls.CertificateVerificationError
	var out *url.Error
	switch {
	case errors.As(err, &wrong):
		return errors.New("the certificate of the server is not valid for this cluster")
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("no answer in time")
	case errors.As(err, &out):
		return fmt.Errorf("no answer from the server: %w", out.Err)
	}
	return err
}
