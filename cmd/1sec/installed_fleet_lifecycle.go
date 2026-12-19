package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/dashboardauthority"
)

var (
	errInstalledFleetNotAdmitted = errors.New("protected Fleet installation is not admitted")
	errInstalledFleetStop        = errors.New("protected Fleet installation did not shut down cleanly")
)

// installedFleetLaunch is supplied in-process by an approved installer. It is
// not constructed from flags, configuration, a dashboard key, or a checkpoint.
type installedFleetLaunch struct {
	parent *dashboardauthority.Parent
	actor  core.OperatorInfo
	// attach must use the guarded native constructor and its writer and
	// receiver checks. This lifecycle does not grant or restore authority.
	attach func(context.Context, *core.Engine, *dashboardauthority.Parent, core.OperatorInfo) (func() error, error)
}

func (l *installedFleetLaunch) start(ctx context.Context, engine *core.Engine) (func() error, error) {
	if l == nil {
		return nil, nil
	}
	if ctx == nil || ctx.Err() != nil || engine == nil || l.parent == nil || l.attach == nil {
		return nil, errInstalledFleetNotAdmitted
	}
	lease := l.parent.Lease(dashboardauthority.FleetWrite)
	binding := lease.Binding()
	if binding.Permission != dashboardauthority.FleetWrite || !lease.EngineMatches(engine) || !lease.ActorMatches(l.actor) {
		return nil, errInstalledFleetNotAdmitted
	}
	// This pin comes from the existing, independently verified native broker,
	// not a child message, a new enrollment, or an old checkpoint.
	pin, ok := l.parent.CurrentOwnerWriterPin(ctx)
	if !ok || pin.Binding != binding.FleetBinding() || pin.Epoch != binding.Epoch {
		return nil, errInstalledFleetNotAdmitted
	}
	local, account, retired := lease.Losses()
	engineCtx := engine.Context()
	if engineCtx == nil || engineCtx.Err() != nil || !installedFleetOwnerCurrent(local, account, retired) {
		return nil, errInstalledFleetNotAdmitted
	}

	// Use the original verified pin, not an installation or transport default.
	// A clock jump or a restored connection cannot extend this worker lifetime.
	cutoff := time.UnixMilli(pin.ExpiresMS)
	remaining := cutoff.Sub(lease.Clock())
	if remaining <= 0 || remaining > 5*time.Minute {
		return nil, errInstalledFleetNotAdmitted
	}
	leaseCtx, cancelLease := context.WithTimeout(ctx, remaining)
	workerCtx, stopWorker := installedFleetContext(leaseCtx, engineCtx, local, account, retired)
	stopLifetime := func() {
		cancelLease()
		stopWorker()
	}
	if workerCtx.Err() != nil || !installedFleetOwnerCurrent(local, account, retired) {
		stopLifetime()
		return nil, errInstalledFleetNotAdmitted
	}
	// No authority lock is held over attach or cleanup. The guarded native
	// constructor still has to check consent at its actual commit boundary.
	stop, err := l.attach(workerCtx, engine, l.parent, l.actor)
	valid := false
	if err == nil && stop != nil && workerCtx.Err() == nil {
		current, ok := l.parent.CurrentOwnerWriterPin(workerCtx)
		valid = ok && current == pin
	}
	if !valid || workerCtx.Err() != nil ||
		!lease.Clock().Before(cutoff) || !installedFleetOwnerCurrent(local, account, retired) {
		stopLifetime()
		if stop != nil {
			_ = stop()
		}
		return nil, errInstalledFleetNotAdmitted
	}
	finish := ownInstalledFleetStop(stopLifetime, stop)
	// Lifetime cancellation must clean up even when the local engine stays up.
	// Explicit shutdown uses the same once-only cleanup and sees its result.
	go func() {
		<-workerCtx.Done()
		_ = finish()
	}()
	return finish, nil
}

func installedFleetOwnerCurrent(local, account, retired <-chan struct{}) bool {
	for _, loss := range [...]<-chan struct{}{local, account, retired} {
		if loss == nil {
			return false
		}
		select {
		case <-loss:
			return false
		default:
		}
	}
	return true
}

func installedFleetContext(ctx, engine context.Context, local, account, retired <-chan struct{}) (context.Context, func()) {
	worker, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-worker.Done():
		case <-engine.Done():
		case <-local:
		case <-account:
		case <-retired:
		}
		cancel()
	}()
	return worker, func() {
		cancel()
		<-done
	}
}

func ownInstalledFleetStop(stopLifetime func(), stop func() error) func() error {
	var once sync.Once
	var result error
	return func() error {
		once.Do(func() {
			stopLifetime()
			if stop() != nil {
				result = errInstalledFleetStop
			}
		})
		return result
	}
}
