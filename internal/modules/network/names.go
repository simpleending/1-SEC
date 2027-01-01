package network

import (
	"fmt"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	failedNames  = 100              // different names that do not exist, from one computer
	failedWindow = 10 * time.Minute // within this time
)

// nameFailures counts lookups of names that do not exist. Malware that makes its
// server names out of words does not look random, but nearly all its tries fail.
type nameFailures struct {
	mu        sync.Mutex
	computers *lru.Cache[string, *failedLookups]
}

type failedLookups struct {
	since    time.Time
	asked    int
	failed   int
	names    map[string]bool // at most failedNames
	reported bool
}

func newNameFailures() *nameFailures {
	computers, _ := lru.New[string, *failedLookups](4096)
	return &nameFailures{computers: computers}
}

// add returns the number of different names once, when they are too many and
// most lookups of this computer failed.
func (n *nameFailures) add(who, name string, asked, failed bool) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, ok := n.computers.Get(who)
	if !ok || time.Since(c.since) > failedWindow {
		c = &failedLookups{since: time.Now(), names: map[string]bool{}}
		n.computers.Add(who, c)
	}
	if asked {
		c.asked++
	}
	if failed {
		c.failed++
		if len(c.names) < failedNames {
			c.names[name] = true
		}
	}
	if c.reported || len(c.names) < failedNames || c.failed*2 <= max(c.asked, c.failed) {
		return 0
	}
	c.reported = true
	return len(c.names)
}

// asker names the computer that asked. Programs on the computer itself know its
// name and no address.
func asker(event *core.SecurityEvent) string {
	if event.SourceIP != "" {
		return event.SourceIP
	}
	if host := getStringDetail(event, "host_id"); host != "" && len(host) <= 253 {
		return "computer " + host
	}
	return ""
}

// nameMissing reports the answer that a name does not exist. Each tool has its
// own word for it; 9003 is the one of Windows.
func nameMissing(event *core.SecurityEvent) bool {
	switch strings.ToUpper(firstDetail(event, "response_code", "rcode", "rcode_name", "query_status")) {
	case "NXDOMAIN", "3", "9003":
		return true
	}
	return false
}

// ownedName is the part of a name that somebody registered, such as
// "example.co.uk". Reverse lookups and names of one word have none.
func ownedName(domain string) string {
	parts := strings.Split(strings.Trim(strings.ToLower(domain), "."), ".")
	name := registeredName(parts)
	if name == "" || parts[len(parts)-1] == "arpa" {
		return ""
	}
	for i := len(parts) - 2; i >= 0; i-- {
		if parts[i] == name {
			return strings.Join(parts[i:], ".")
		}
	}
	return ""
}

// checkFailedNames gets every lookup. Mail servers ask block lists for names
// that do not exist, and browsers try random words; both stay below one
// registered name.
func (g *Guardian) checkFailedNames(event *core.SecurityEvent, who, domain string) {
	failed := nameMissing(event)
	owned := ownedName(domain)
	n := g.failed.add(who, owned, event.Type != "dns_response", failed && owned != "")
	if n == 0 || !g.once("generated "+who, failedWindow) {
		return // random names were reported already
	}
	g.raiseAlert(event, core.SeverityMedium,
		"Many Lookups Of Names That Do Not Exist",
		fmt.Sprintf("%s asked for at least %d different domains that do not exist within ten minutes, the last one %s. Most of its lookups failed. Malware tries generated names until one answers. Check which program does this. MITRE ATT&CK T1568.002.", who, n, domain),
		"dga_domain")
}
