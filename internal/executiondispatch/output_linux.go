//go:build linux

package executiondispatch

import (
	"context"
	"errors"
	"time"

	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
)

// Output is collected on the authenticated process stream and belongs to the
// workspace result writer. It is never retained in the broker observation log.
type Output struct {
	Stdout []byte
	Stderr []byte
	Exit   *v1.ProcessResult
}

func (Output) String() string   { return "execution-output<redacted>" }
func (Output) GoString() string { return "execution-output<redacted>" }

const settlementGrace = 5 * time.Second
const maximumStartTime = 5 * time.Minute

// The guest must be able to finish under its admitted timeout and still leave
// a finite window for process observation and the Workspace's commit.
func fitsStartBudget(ctx context.Context, now time.Time, timeoutMs uint64) error {
	end, ok := ctx.Deadline()
	if !ok || timeoutMs == 0 || timeoutMs > uint64(maximumStartTime/time.Millisecond) ||
		end.Sub(now) < time.Duration(timeoutMs)*time.Millisecond+settlementGrace {
		return errors.New("execution dispatch: command timeout exceeds remaining dispatch start budget")
	}
	return ctx.Err()
}

type processEvents interface {
	Receive() bool
	Msg() *v1.ProcessEvent
	Err() error
}

func readOutput(events processEvents, limit uint64) (Output, error) {
	var out Output
	remaining := limit
	for events.Receive() {
		event := events.Msg()
		switch body := event.GetEvent().(type) {
		case *v1.ProcessEvent_Stdout, *v1.ProcessEvent_Stderr:
			data := event.GetStdout().GetData()
			dst := &out.Stdout
			if event.GetStderr() != nil {
				data = event.GetStderr().GetData()
				dst = &out.Stderr
			}
			if uint64(len(data)) > remaining {
				return Output{}, errors.New("execution dispatch: process stream exceeded output limit")
			}
			remaining -= uint64(len(data))
			*dst = append(*dst, data...)
		case *v1.ProcessEvent_Exit:
			out.Exit = body.Exit
		case *v1.ProcessEvent_Error:
			return Output{}, errors.New("execution dispatch: sandbox reported a process stream error")
		}
	}
	if err := events.Err(); err != nil {
		return Output{}, err
	}
	if out.Exit == nil {
		return Output{}, errors.New("execution dispatch: process stream ended without exit")
	}
	return out, nil
}
