//go:build linux

// gvisor-pins emits an offline environment revision of the locally installed
// sandboxd, runsc, its sidecars, guest rootfs tar and command allowlist.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/hancomac/circulusd/internal/executor/gvisor"
	"github.com/hancomac/circulusd/internal/identity"
	"github.com/hancomac/circulusd/internal/sandboxd"
)

func main() {
	runsc := flag.String("runsc", "", "absolute path to runsc")
	image := flag.String("rootfs-tar", "", "absolute path to uncompressed native rootfs tar")
	daemon := flag.String("sandboxd", "", "path to the installed sandboxd")
	manifest := flag.String("command-manifest", "", "absolute path to the sealed command manifest")
	envID := flag.String("environment-id", "", "environment revision identifier")
	flag.Parse()
	id, err := identity.Parse(identity.EnvironmentRevision, *envID)
	if err != nil || flag.NArg() != 0 || *daemon == "" || *runsc == "" || *image == "" || *manifest == "" {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	commands, err := sandboxd.LoadCommandManifest(*manifest, uint32(os.Geteuid()))
	if err == nil {
		revision, err := gvisor.PrepareRevision(ctx, id, *runsc, *image, *daemon, commands)
		if err == nil {
			out := json.NewEncoder(os.Stdout)
			out.SetIndent("", "  ")
			err = out.Encode(revision)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
