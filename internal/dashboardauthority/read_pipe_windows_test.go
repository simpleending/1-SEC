package dashboardauthority

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const pinnedReadPipeNode = "C:/Program Files/nodejs/node.exe"
const pinnedReadPipeNodeSHA = "63c259c81e5d472b5f11c8d506070130cb04a1ecf84b80377a34ed6ec9048088"

//go:embed testdata/protected-reader.mjs
var protectedReaderChild string

type readPipeSwitchBroker struct {
	*fixtureBroker
	running    atomic.Bool
	fleetReads atomic.Int32
}

func (b *readPipeSwitchBroker) WithCurrent(ctx context.Context, claim AccountClaim, mark func(AccountClaim) bool) bool {
	return b.fixtureBroker.WithCurrent(ctx, claim, func(current AccountClaim) bool {
		if b.running.Load() && claim.Permission == FleetRead && b.fleetReads.Add(1) > 1 {
			current.Revision = [16]byte{0x71}
		}
		return mark(current)
	})
}

// The opt-in future Windows harness uses a known, package-pinned installed
// runtime under an operator-verified read-only Program Files path. No PATH
// search or user override, shell, downloaded code, port, or child env inheritance.
func pinnedNodeForReadPipe() bool {
	p := filepath.Clean(pinnedReadPipeNode)
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil || !strings.EqualFold(resolved, p) {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != 91380224 {
		return false
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, info.Size()+1))
	return err == nil && n == info.Size() && hex.EncodeToString(digest.Sum(nil)) == pinnedReadPipeNodeSHA
}

func TestDashboardReadPipeNativeNode(t *testing.T) {
	if os.Getenv("ONESEC_TEST_PROTECTED_PIPE") != "1" {
		t.Skip("separate approved Windows child-process lease required")
	}
	if !pinnedNodeForReadPipe() {
		t.Fatal("approved installed Node binary not verified")
	}
	engine, plan, fixture := parentFixture(t)
	plan.Now = func() time.Time { return time.Now().UTC() }
	broker := &readPipeSwitchBroker{fixtureBroker: fixture}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	parent, err := New(ctx, engine, plan, broker)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Retire()
	broker.running.Store(true)
	// The source is compiled into this test harness. The argument below is
	// public code only, never auth metadata supplied at runtime.
	child := exec.CommandContext(ctx, filepath.Clean(pinnedReadPipeNode), "--permission", "--input-type=module", "--eval", protectedReaderChild+readPipeNodeProbe)
	child.Dir = filepath.Dir(filepath.Clean(pinnedReadPipeNode))
	child.Env = []string{"SYSTEMROOT=C:\\Windows"}
	child.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	child.WaitDelay = time.Second
	toChild, err := child.StdinPipe()
	if err != nil {
		t.Fatal("private pipe unavailable")
	}
	defer toChild.Close()
	fromChild, err := child.StdoutPipe()
	if err != nil {
		t.Fatal("private pipe unavailable")
	}
	defer fromChild.Close()
	if err := child.Start(); err != nil {
		t.Fatal("isolated child failed to start")
	}
	// Serve finishes reading the stream before the standard library closes
	// inherited pipe handles in Wait. A timeout kills only this owned process.
	serve := parent.ServeReadPipe(ctx, fromChild, toChild)
	if serve != nil {
		cancel()
	}
	wait := child.Wait()
	if serve != nil || wait != nil || broker.fleetReads.Load() != 2 {
		t.Fatal("isolated read authorization did not settle as expected")
	}
}

const readPipeNodeProbe = `
import process from 'node:process';
import {randomBytes} from 'node:crypto';
const peer = openProtectedReader(process.stdin,process.stdout);
const request = (permission,phase) => ({requestId:randomBytes(32).toString('hex'),permission,phase});
let success=false;
try {
  if (!process.permission ||
      Object.keys(process.env).some(k=>k.toLowerCase()!=='systemroot')) throw Error('isolation');
  const fleetRequest=request(2,'read'), statusRequest=request(3,'read');
  const fleet=await peer.authorize(fleetRequest);
  const status=await peer.authorize(statusRequest);
  if (!fleet || !status || !peer.isFresh(status) ||
      fleet.requestId!==fleetRequest.requestId || status.requestId!==statusRequest.requestId ||
      fleet.permission!==2 || status.permission!==3 ||
      fleet.phase!=='read' || status.phase!=='read' || fleet.namedOperator!=='fixture-local-viewer' ||
      fleet.dataset.epoch!==2 || fleet.dataset.tenant!=='a'.repeat(64) ||
      fleet.dataset.instance!=='b'.repeat(64) || JSON.stringify(fleet.dataset)!==JSON.stringify(status.dataset) ||
      Object.keys(fleet.dataset).sort().join(',')!=='epoch,instance,tenant,writerGrant') throw Error('scope');
  if (await peer.authorize(request(2,'reply'))!==null) throw Error('stale lease');
  const reply=await peer.authorize(request(3,'reply'));
  if (!reply || !peer.isFresh(reply) || reply.phase!=='reply') throw Error('different reader');
  peer.close();
  if (peer.isFresh(reply)) throw Error('closed channel');
  success=true;
} finally {
  peer.close();
  process.exitCode=success?0:71;
}
`
