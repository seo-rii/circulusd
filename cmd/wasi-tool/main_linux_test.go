//go:build linux

package main

import (
	"io"
	"slices"
	"testing"

	"github.com/hancomac/circulusd/internal/wasitool"
)

func TestInstalledCommandNeverParsesGuestArgumentsAsHostOptions(t *testing.T) {
	args := []string{"-registry", "/workspace/untrusted", "-workspace", "/", "second-tool"}
	command, err := parse(append([]string{"/usr/libexec/circulusd/wasi-command-format"}, args...), io.Discard)
	if err != nil || !command.installed || command.tool != "format" || command.registry != wasitool.InstalledRegistry || command.workspace != "/workspace" || !slices.Equal(command.arguments, args) {
		t.Fatalf("installed dispatch changed authority: %+v, %v", command, err)
	}
	if _, err = parse([]string{"/usr/libexec/circulusd/misnamed"}, io.Discard); err == nil {
		t.Fatal("unrecognized installed name enabled operator mode")
	}
}
