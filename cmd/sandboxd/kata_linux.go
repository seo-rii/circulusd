//go:build linux

package main

import (
	"context"

	"github.com/hancomac/circulusd/internal/sandboxd"
)

// The pinned Kata image provides util-linux setpriv. The supervisor runs as
// root in the Pod. Every manifest command starts with a separate guest UID.
type kataRunner struct{ sandboxd.Runner }

func (r kataRunner) Start(ctx context.Context, spec sandboxd.RunSpec) (sandboxd.RunningProcess, error) {
	spec.Arguments = append([]string{"--reuid=1000", "--regid=1000", "--clear-groups", "--no-new-privs", "--", spec.ExecutablePath}, spec.Arguments...)
	spec.ExecutablePath = "/usr/bin/setpriv"
	return r.Runner.Start(ctx, spec)
}

func (r kataRunner) ProcessContainment() sandboxd.ProcessContainment {
	if reporter, ok := r.Runner.(interface {
		ProcessContainment() sandboxd.ProcessContainment
	}); ok {
		return reporter.ProcessContainment()
	}
	return ""
}
