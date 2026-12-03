//go:build linux

package main

import "testing"

// The container's memory limit must not be extended by swap: Docker allows
// as much swap again as --memory unless --memory-swap says otherwise.
func TestDockerRunArgumentsDisableSwap(t *testing.T) {
	t.Parallel()
	args := dockerRunArguments("circulusd-test-g1", "1000", "256m", "/state/control", "/state/sandboxd", "/state/commands.json", "python:3.14-slim", []string{sandboxdInside})
	flags := map[string]string{}
	for index := 0; index+1 < len(args); index++ {
		if args[index] == "--memory" || args[index] == "--memory-swap" {
			if _, repeated := flags[args[index]]; repeated {
				t.Fatalf("%s is given twice: %q", args[index], args)
			}
			flags[args[index]] = args[index+1]
		}
	}
	if flags["--memory"] == "" || flags["--memory-swap"] != flags["--memory"] {
		t.Fatalf("--memory %q, --memory-swap %q; want swap equal to the memory limit", flags["--memory"], flags["--memory-swap"])
	}
	if last := args[len(args)-1]; last != sandboxdInside {
		t.Fatalf("command line ends with %q, want the sandboxd command", last)
	}
}
