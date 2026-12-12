//go:build linux

package executiondispatch

import (
	"context"
	"encoding/hex"
	"errors"
	v1 "github.com/hancomac/circulusd/api/generated/circulus/v1alpha"
	"strings"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/broker"
	"github.com/hancomac/circulusd/internal/config"
	"github.com/hancomac/circulusd/internal/executor"
)

func TestCommandDigestsMatchSessionAndBindActualInvocation(t *testing.T) {
	d := broker.DispatchPermit{Service: broker.ServiceExecutor, Operation: "executor.run", ReplayPolicy: broker.ReplayNever,
		ProviderRouteDigest: broker.Digest{1}, ParentOperation: "agent:extension", Ordinal: 2}
	cmd := Command{Executable: "printf", Arguments: []string{"a", "b"}, TimeoutMs: 1000, OutputLimitBytes: 65536}
	req, start, err := CommandDigests(d, cmd)
	if err != nil {
		t.Fatal(err)
	}
	// Cross-language vector produced by protocol-types.digestStructuredValue.
	if got := hex.EncodeToString(req[:]); got != "5ff267a7f712d62dc9b9754da77d28ad33a985d49fed7822a434ff42a6d3a7ab" {
		t.Fatalf("request digest %s", got)
	}
	for _, mutate := range []func(*Command){
		func(c *Command) { c.Executable = "echo" }, func(c *Command) { c.Arguments = []string{"a b"} }, func(c *Command) { c.WorkingDirectory = "work" },
		func(c *Command) { c.OutputLimitBytes++ }, func(c *Command) { c.TimeoutMs++ },
	} {
		value := cmd
		mutate(&value)
		nextReq, nextStart, err := CommandDigests(d, value)
		if err != nil || nextReq == req || nextStart == start {
			t.Fatalf("changed command accepted under original digest: %v", err)
		}
	}
	d.ProviderRouteDigest[0]++
	nextReq, nextStart, err := CommandDigests(d, cmd)
	if err != nil || nextReq != req || nextStart == start {
		t.Fatalf("incorrect route binding: %v", err)
	}
	cmd.Arguments = []string{"e\u0301"}
	if _, _, err := CommandDigests(d, cmd); err == nil {
		t.Fatal("normalized digest would authorize different argument bytes")
	}
}

func TestIndependentProfilePinsAndSealedClaim(t *testing.T) {
	makeDigest := func(ch string) string { return "sha256:" + strings.Repeat(ch, 64) }
	spec := executor.SandboxSpec{ResourceDigest: makeDigest("a"), NetworkDigest: makeDigest("b"), EffectivePolicyDigest: makeDigest("c")}
	local := config.UnkernelConfiguration{MemoryMiB: 256}
	profile := Profile{ResourceDigest: spec.ResourceDigest, NetworkDigest: spec.NetworkDigest, EffectivePolicyDigest: spec.EffectivePolicyDigest, MemoryMiB: local.MemoryMiB}
	if !profile.accepts(spec, local) {
		t.Fatal("matching profile rejected")
	}
	for _, mutate := range []func(*Profile){
		func(p *Profile) { p.ResourceDigest = makeDigest("d") }, func(p *Profile) { p.NetworkDigest = makeDigest("e") },
		func(p *Profile) { p.EffectivePolicyDigest = makeDigest("f") }, func(p *Profile) { p.MemoryMiB++ },
	} {
		changed := profile
		mutate(&changed)
		if changed.accepts(spec, local) {
			t.Fatal("unqualified launch policy accepted")
		}
	}
	if err := new(Starter).Start(context.Background(), broker.ClaimedDispatchStart{}); !errors.Is(err, ErrBinding) {
		t.Fatalf("unsealed claim: %v", err)
	}
}

type orderedEvents struct {
	events []*v1.ProcessEvent
	index  int
}

func (s *orderedEvents) Receive() bool {
	if s.index >= len(s.events) {
		return false
	}
	s.index++
	return true
}
func (s *orderedEvents) Msg() *v1.ProcessEvent { return s.events[s.index-1] }
func (s *orderedEvents) Err() error            { return nil }

func TestCaptureVerifiedProcessOutputAndBudget(t *testing.T) {
	stdout := &v1.ProcessEvent{Event: &v1.ProcessEvent_Stdout{Stdout: &v1.ProcessOutput{Data: []byte("written")}}}
	stderr := &v1.ProcessEvent{Event: &v1.ProcessEvent_Stderr{Stderr: &v1.ProcessOutput{Data: []byte("error")}}}
	done := &v1.ProcessEvent{Event: &v1.ProcessEvent_Exit{Exit: &v1.ProcessResult{
		State: v1.ProcessLifecycleState_PROCESS_LIFECYCLE_STATE_FAILED, Failure: v1.ProcessResult_FAILURE_OUTPUT_LIMIT,
		ExitCode: 17, OutputTruncated: true,
	}}}
	output, err := readOutput(&orderedEvents{events: []*v1.ProcessEvent{stdout, stderr, done}}, 12)
	if err != nil || string(output.Stdout) != "written" || string(output.Stderr) != "error" || output.Exit.GetExitCode() != 17 || !output.Exit.GetOutputTruncated() {
		t.Fatalf("invalid observation: %s", err)
	}
	if _, err := readOutput(&orderedEvents{events: []*v1.ProcessEvent{stdout, stderr, done}}, 11); err == nil {
		t.Fatal("accepted output over combined limit")
	}
	if _, err := readOutput(&orderedEvents{events: []*v1.ProcessEvent{stdout}}, 7); err == nil {
		t.Fatal("incomplete stream settled")
	}
	for _, failure := range []v1.ProcessResult_Failure{v1.ProcessResult_FAILURE_RUNNER, v1.ProcessResult_FAILURE_FENCED} {
		exit := &v1.ProcessResult{State: v1.ProcessLifecycleState_PROCESS_LIFECYCLE_STATE_FAILED, Failure: failure}
		event := &v1.ProcessEvent{Event: &v1.ProcessEvent_Exit{Exit: exit}}
		got, err := readOutput(&orderedEvents{events: []*v1.ProcessEvent{event}}, 7)
		if err == nil || got.Exit != exit {
			t.Fatalf("lost terminal failure %v or allowed settlement: %v", failure, err)
		}
	}
	now := time.Now()
	ctx, cancel := context.WithDeadline(context.Background(), now.Add(11*time.Second))
	defer cancel()
	if err := fitsStartBudget(ctx, now, 6000); err != nil {
		t.Fatal(err)
	}
	if err := fitsStartBudget(ctx, now, 6001); err == nil {
		t.Fatal("admitted process beyond settlement deadline")
	}
	if err := fitsStartBudget(context.Background(), now, 1000); err == nil {
		t.Fatal("dispatch with unbounded context accepted")
	}
}
