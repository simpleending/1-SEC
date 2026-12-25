package network

import (
	"net/netip"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

const slowScanPorts = 25

// slowScan finds a scan spread over hours. Ports from 32768 up do not count:
// file transfers and Windows services pick those at random.
type slowScan struct {
	mu    sync.Mutex
	pairs *lru.Cache[[2]string, *slowPair]
}

type slowPair struct {
	since time.Time
	ports map[int]bool
}

func newSlowScan() *slowScan {
	pairs, _ := lru.New[[2]string, *slowPair](8192)
	return &slowScan{pairs: pairs}
}

// record is true once a day, when one address has tried enough services of another.
func (s *slowScan) record(source, dest string, port int) bool {
	if dest == "" || port <= 0 || port >= 32768 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pairs.Get([2]string{source, dest})
	if !ok || time.Since(p.since) > 24*time.Hour {
		p = &slowPair{since: time.Now(), ports: map[int]bool{}}
		s.pairs.Add([2]string{source, dest}, p)
	}
	if p.ports[port] || len(p.ports) >= slowScanPorts {
		return false
	}
	p.ports[port] = true
	return len(p.ports) == slowScanPorts
}

// onInternet reports an address that anyone can reach. False for a bad address.
func onInternet(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.Unmap().IsGlobalUnicast() && !a.Unmap().IsPrivate()
}

// webTraffic is a connection to a public service that every computer uses all day.
func webTraffic(dest string, port int) bool {
	return (port == 443 || port == 80 || port == 53 || port == 123) && onInternet(dest)
}
