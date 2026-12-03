//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// Review 2026-12-02, P-16: the signal handler stayed installed after the first
// SIGTERM, so a second SIGTERM could not end a shutdown that hangs.
func TestSecondSignalEndsAHungShutdown(t *testing.T) {
	if os.Getenv("PLATFORMD_DEV_SIGNAL_HELPER") == "1" {
		ctx, stop := shutdownContext()
		defer stop()
		fmt.Println("ready")
		<-ctx.Done()
		fmt.Println("stopping")
		time.Sleep(time.Minute) // a shutdown that hangs
		os.Exit(3)
	}
	command := exec.Command(os.Args[0], "-test.run=^TestSecondSignalEndsAHungShutdown$")
	command.Env = append(os.Environ(), "PLATFORMD_DEV_SIGNAL_HELPER=1")
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(stdout)
	expect := func(want string) {
		t.Helper()
		for lines.Scan() {
			if lines.Text() == want {
				return
			}
		}
		_ = command.Process.Kill()
		t.Fatalf("helper did not print %q", want)
	}
	expect("ready")
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	expect("stopping")
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	deadline := time.After(10 * time.Second)
	for {
		// The handler is removed just after the first signal is handled, so
		// repeat the second signal until it takes its default effect.
		_ = command.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-exited:
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Fatalf("helper exit = %v", err)
			}
			status, ok := exit.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGTERM {
				t.Fatalf("helper exit = %v, want termination by SIGTERM", err)
			}
			return
		case <-time.After(100 * time.Millisecond):
		case <-deadline:
			_ = command.Process.Kill()
			<-exited
			t.Fatal("a second SIGTERM did not end the hung shutdown")
		}
	}
}
