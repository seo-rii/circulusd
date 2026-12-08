//go:build linux

package main

import (
	"context"
	"errors"
	"github.com/hancomac/circulusd/internal/executor/kata"
	"github.com/hancomac/circulusd/internal/privatefile"
	"github.com/hancomac/circulusd/internal/strictjson"
	"time"

	"github.com/hancomac/circulusd/internal/sandboxd"
)

// The pinned Kata image provides util-linux setpriv. The supervisor runs as
// root in the Pod. Every manifest command starts with a separate guest UID.
type kataRunner struct {
	sandboxd.Runner
	stopGeneration context.CancelFunc
}

func (r kataRunner) Start(ctx context.Context, spec sandboxd.RunSpec) (sandboxd.RunningProcess, error) {
	spec.Arguments = append([]string{"--reuid=1000", "--regid=1000", "--clear-groups", "--no-new-privs", "--", spec.ExecutablePath}, spec.Arguments...)
	spec.ExecutablePath = "/usr/bin/setpriv"
	process, err := r.Runner.Start(ctx, spec)
	if err != nil {
		return nil, err
	}
	return kataProcess{process, r.stopGeneration}, nil
}

// A kill or cancellation fences all tools by ending sandboxd, PID 1 of the
// private container. A detached descendant shares its kernel PID namespace.
type kataProcess struct {
	sandboxd.RunningProcess
	stopGeneration context.CancelFunc
}

func (p kataProcess) SignalGroup(signal sandboxd.ProcessSignal) error {
	if signal == sandboxd.SignalKill || signal == sandboxd.SignalCancel {
		defer p.stopGeneration()
	}
	return p.RunningProcess.SignalGroup(signal)
}

func (r kataRunner) ProcessContainment() sandboxd.ProcessContainment {
	if reporter, ok := r.Runner.(interface {
		ProcessContainment() sandboxd.ProcessContainment
	}); ok {
		return reporter.ProcessContainment()
	}
	return ""
}

// The launcher writes this root-owned file over a separate private channel
// before unblocking the nonce FIFO. Tool requests cannot choose this binding.
func readKataWorkspaceGrant(path string) (kata.GuestWorkspaceGrant, error) {
	var scope kata.GuestWorkspaceGrant
	data, err := privatefile.ReadOwned(path, 16<<10)
	if err != nil {
		return scope, err
	}
	if err = strictjson.Decode(data, &scope); err != nil {
		return scope, err
	}
	if !scope.Scope.Valid() || scope.DeadlineUnixMS <= time.Now().UnixMilli() {
		return scope, errors.New("invalid workspace binding")
	}
	return scope, nil
}
