package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// The blocked addresses of a CrowdSec that the operator runs, read from its
// local API as its own firewall programs read them. This tells it nothing.

const (
	crowdSecPath = "/v1/decisions/stream"
	crowdSecMark = "# 1sec: blocked by CrowdSec"
	// One decision is a few hundred bytes, and only its address is kept.
	maxDecisionBytes = 128 << 20
)

var errNoCrowdSec = errors.New("the answer is not a list of decisions; the address must be the one of the local API of CrowdSec")

// mayUseHTTP is true for the local API of CrowdSec on this computer, which has
// no certificate unless the operator sets one up.
func mayUseHTTP(kind string, u *url.URL) bool {
	ip := net.ParseIP(u.Hostname())
	return kind == "crowdsec" && u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())
}

func (d *feedDownload) fromCrowdSec(ctx context.Context, client *http.Client) ([]byte, error) {
	address, err := url.Parse(d.address)
	if err != nil {
		return nil, errors.New("the address cannot be used")
	}
	if address.Path = strings.TrimRight(address.Path, "/"); !strings.HasSuffix(address.Path, crowdSecPath) {
		address.Path += crowdSecPath
	}
	question := address.Query() // can hold origins=
	question.Set("startup", "true")
	address.RawQuery = question.Encode()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return nil, errors.New("the address cannot be used")
	}
	r.Header.Set("Accept", "application/json")
	answer, err := d.do(client, r)
	if err != nil {
		return nil, err
	}
	defer answer.Body.Close()
	return readDecisions(io.LimitReader(answer.Body, maxDecisionBytes))
}

type crowdSecDecision struct {
	Type      string `json:"type"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Simulated bool   `json:"simulated"`
}

// blocks says which address or range a decision blocks.
func (c crowdSecDecision) blocks() (string, bool) {
	if c.Simulated || !strings.EqualFold(c.Type, "ban") && !strings.EqualFold(c.Type, "captcha") {
		return "", false
	}
	if !strings.EqualFold(c.Scope, "ip") && !strings.EqualFold(c.Scope, "range") { // a country, a provider or a user
		return "", false
	}
	if _, err := netip.ParseAddr(c.Value); err != nil {
		if _, err := netip.ParsePrefix(c.Value); err != nil {
			return "", false
		}
	}
	return c.Value, true
}

// readDecisions writes {"new":[...],"deleted":[...]} as a plain list. It reads
// one decision after the other, because a list can have a hundred thousand.
func readDecisions(body io.Reader) ([]byte, error) {
	in := json.NewDecoder(body)
	if t, err := in.Token(); err != nil || t != json.Delim('{') {
		return nil, errNoCrowdSec
	}
	var list bytes.Buffer
	list.WriteString(crowdSecMark + "\n")
	seen, found := map[string]bool{}, false
	for in.More() {
		name, err := in.Token()
		if err != nil {
			return nil, brokeOff(err)
		}
		if name != "new" && name != "deleted" {
			return nil, errNoCrowdSec
		}
		found = found || name == "new"
		switch t, err := in.Token(); {
		case err != nil:
			return nil, brokeOff(err)
		case t == nil: // null means that there is none
			continue
		case t != json.Delim('['):
			return nil, errNoCrowdSec
		}
		for in.More() {
			var one crowdSecDecision
			if err := in.Decode(&one); err != nil {
				return nil, brokeOff(err)
			}
			address, blocked := one.blocks()
			if name == "deleted" || !blocked || seen[address] {
				continue
			}
			if len(seen) == maxFeedIndicators {
				return nil, errTooManyIndicators
			}
			seen[address] = true
			list.WriteString(address + "\n")
		}
		if _, err := in.Token(); err != nil { // the closing bracket
			return nil, brokeOff(err)
		}
	}
	if _, err := in.Token(); err != nil || !found {
		return nil, errNoCrowdSec
	}
	return list.Bytes(), nil
}

func brokeOff(err error) error { return fmt.Errorf("the download broke off: %w", err) }
