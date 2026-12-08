//go:build linux

// kata-launch owns one Kubernetes-backed sandboxd generation for executord.
// The trusted caller retains the nonce for its ordinary sandboxrpc client.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hancomac/circulusd/internal/config"
	"github.com/hancomac/circulusd/internal/executor/kata"
	"github.com/hancomac/circulusd/internal/privatefile"
	"github.com/hancomac/circulusd/internal/strictjson"
	"golang.org/x/sys/unix"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("kata-launch", flag.ContinueOnError)
	profile := f.String("profile", "", "private absolute Kata launch profile JSON")
	platform := f.String("config", "", "platform YAML selecting an enabled Kata profile")
	var req kata.Request
	f.StringVar(&req.SandboxID, "sandbox-id", "", "broker-issued sandbox identity")
	f.Uint64Var(&req.Generation, "generation", 0, "broker-issued sandbox generation")
	f.StringVar(&req.SocketPath, "control-socket", "", "private executord socket path")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || (*platform == "") == (*profile == "") {
		return errors.New("kata-launch: select exactly one of --profile and --config")
	}
	if *platform != "" {
		file, err := os.Open(*platform)
		if err != nil {
			return err
		}
		conf, err := config.Parse(file)
		file.Close()
		if err != nil {
			return err
		}
		if !conf.Executors.Kata.Enabled {
			return errors.New("kata-launch: Kata executor disabled")
		}
		*profile = conf.Executors.Kata.ProfilePath
	}
	encoded, err := privatefile.ReadOwned(*profile, 32<<10)
	if err != nil {
		return err
	}
	var policy kata.Profile
	if err = strictjson.Decode(encoded, &policy); err != nil {
		return err
	}
	if err = policy.Validate(); err != nil {
		return err
	}
	// Inherited blocking pipes need nonblocking mode before os.NewFile
	// registers them with the Go poller for a bounded nonce read.
	if err = unix.SetNonblock(3, true); err != nil {
		return errors.New("kata-launch: missing nonce descriptor")
	}
	file := os.NewFile(3, "launch-nonce")
	if file == nil {
		return errors.New("kata-launch: missing nonce pipe on descriptor 3")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return errors.New("kata-launch: expected nonce pipe on descriptor 3")
	}
	if err = file.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	nonce, err := io.ReadAll(io.LimitReader(file, 33))
	defer clear(nonce)
	if err != nil || len(nonce) != 32 {
		return errors.New("kata-launch: nonce pipe requires 32 bytes and EOF")
	}
	req.Nonce = nonce
	err = kata.Run(ctx, policy, req, func() { fmt.Fprintln(os.Stdout, "READY") })
	if err == context.Canceled && ctx.Err() == context.Canceled {
		return nil
	}
	return err
}
