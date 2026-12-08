//go:build linux

// unkernel-qualify boots one disposable guest and tests the provider using
// a fixed workspace and command. Run it on an explicitly configured host.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	guestprobe "github.com/hancomac/circulusd/internal/conformance/unkernel"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: unkernel-qualify <private-profile.json>")
		os.Exit(2)
	}
	profile, err := guestprobe.LoadProfile(os.Args[1])
	if err == nil {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err = guestprobe.Check(ctx, profile)
		stop()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "unkernel.execution FAIL:", err)
		os.Exit(1)
	}
	fmt.Println("unkernel.execution PASS")
}
