package aiengine

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"sync"
)

const (
	openRouterTicketHeader  = "1SEC-OPENROUTER-SMOKE-V1\n"
	openRouterTicketPending = byte('0')
	openRouterTicketSpent   = byte('1')
	openRouterTicketSize    = len(openRouterTicketHeader) + sha256.Size + 1
)

// Prevent same-process ticket races as well as the platform's interprocess
// file lock. The separate host budget is held throughout the exchange.
var openRouterTicketMu sync.Mutex

// Provisioning is intentionally separate. The actual owner-approved ticket
// must already exist in the single protected local state root, with its
// creation made durable before offering an activation path.
func openRouterTicketBytes(a openRouterSmokeApproval) []byte {
	binding, err := json.Marshal(a)
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(binding)
	return append(append([]byte(openRouterTicketHeader), digest[:]...), openRouterTicketPending)
}

func lockOpenRouterState(root *os.Root, name string, size int64) (*os.File, func(), bool) {
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() != size {
		return nil, nil, false
	}
	file, err := root.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, false
	}
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) || !privateOpenRouterTicket(file, info) {
		file.Close()
		return nil, nil, false
	}
	unlock, err := lockOpenRouterTicket(file, size)
	if err != nil {
		file.Close()
		return nil, nil, false
	}
	closeState := func() { unlock(); file.Close() }
	after, err := root.Lstat(name)
	if err != nil || !after.Mode().IsRegular() || after.Size() != size || !os.SameFile(info, after) {
		closeState()
		return nil, nil, false
	}
	return file, closeState, true
}

func (s *openRouterSmoke) consumeTicket(root *os.Root, a openRouterSmokeApproval) bool {
	if !openRouterTicketID.MatchString(a.ID) || !openRouterTicketMu.TryLock() {
		return false
	}
	defer openRouterTicketMu.Unlock()
	file, closeState, ok := lockOpenRouterState(root, a.ID+".ticket", int64(openRouterTicketSize))
	if !ok {
		return false
	}
	defer closeState()
	if _, ok := a.reserveMicros(s.now()); !ok {
		return false
	}
	var state [openRouterTicketSize]byte
	if _, err := file.ReadAt(state[:], 0); err != nil || !bytes.Equal(state[:], openRouterTicketBytes(a)) {
		return false
	}
	// Consume the existing slot in-place: no create/replace/truncate or flush
	// of directory metadata at call time. Any partial, invalid, or used state
	// is never reset here. No credential lookup or egress before Sync succeeds.
	if n, err := file.WriteAt([]byte{openRouterTicketSpent}, int64(openRouterTicketSize-1)); n != 1 || err != nil {
		return false
	}
	if s.syncTicket != nil {
		return s.syncTicket(file) == nil
	}
	return file.Sync() == nil
}
