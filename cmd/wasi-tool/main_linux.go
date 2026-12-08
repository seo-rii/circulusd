//go:build linux

// wasi-tool runs registered WASI commands directly or using a sandboxd
// executable link named wasi-command-<registered name>.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hancomac/circulusd/internal/wasitool"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := execute(ctx, os.Args)
	stop()
	os.Exit(code)
}

type invocation struct {
	registry, workspace, tool string
	installed                 bool
	arguments                 []string
}

func parse(argv []string, diagnostic io.Writer) (invocation, error) {
	c := invocation{registry: wasitool.InstalledRegistry, workspace: "/workspace"}
	base := filepath.Base(argv[0])
	c.tool, c.installed = strings.CutPrefix(base, "wasi-command-")
	c.arguments = argv[1:]
	if c.installed {
		if c.tool == "" {
			return c, errors.New("installed WASI command is missing its tool name")
		}
		return c, nil
	}
	if base != "wasi-tool" {
		return c, errors.New("expected an installed wasi-command-<name> entry point")
	}
	flags := flag.NewFlagSet("wasi-tool", flag.ContinueOnError)
	flags.SetOutput(diagnostic)
	flags.StringVar(&c.registry, "registry", c.registry, "absolute path to an operator-owned or root-owned WASI registry")
	flags.StringVar(&c.workspace, "workspace", c.workspace, "workspace containing the registered input/output files")
	flags.Usage = func() {
		fmt.Fprintln(diagnostic, "usage: wasi-tool [-registry PATH] [-workspace PATH] TOOL [GUEST_ARG ...]")
		flags.PrintDefaults()
	}
	if err := flags.Parse(c.arguments); err != nil {
		return c, err
	}
	if flags.NArg() < 1 {
		return c, errors.New("expected a registered tool name (see -help)")
	}
	c.tool, c.arguments = flags.Arg(0), flags.Args()[1:]
	return c, nil
}

func execute(ctx context.Context, argv []string) int {
	c, err := parse(argv, os.Stderr)
	if err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		fmt.Fprintln(os.Stderr, "wasi-tool:", err)
		return 2
	}
	code, err := wasitool.Run(ctx, c.registry, c.tool, c.workspace, c.installed, c.arguments, os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		// The diagnostic pipe may itself be the stalled stream that caused
		// the invocation deadline. Do not keep this one-shot process alive.
		done := make(chan struct{})
		go func() { fmt.Fprintln(os.Stderr, "wasi-tool:", err); close(done) }()
		select {
		case <-done:
		case <-time.After(250 * time.Millisecond):
		}
	}
	return code
}
