//go:build linux

package gvisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"runtime"

	"github.com/hancomac/circulusd/internal/canonical"
	"github.com/hancomac/circulusd/internal/environment"
	"github.com/hancomac/circulusd/internal/identity"
)

func nativeArchitecture() environment.Architecture {
	switch runtime.GOARCH {
	case "amd64":
		return environment.ArchitectureX8664
	case "arm64":
		return environment.ArchitectureAArch64
	}
	return ""
}

func binaryDigest(ctx context.Context, file string) (string, error) {
	in, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maximumRuntimeBytes {
		return "", errors.New("gvisor: invalid sandboxd executable")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(checkedReader{ctx, in}, info.Size()+1))
	if err != nil || n != info.Size() {
		return "", errors.Join(err, errors.New("gvisor: sandboxd executable changed while reading"))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func policyPins(runtimeDigest string) (string, string, error) {
	filter, err := canonical.StructuredDigest("circulusd.gvisor.seccomp", 1, canonical.Map{"runtimeDigest": runtimeDigest, "platform": "systrap", "sandbox": "rootless"})
	if err != nil {
		return "", "", err
	}
	fs, err := canonical.StructuredDigest("circulusd.gvisor.filesystem", 1, canonical.Map{"root": "read-only", "directfs": false, "workspace": "/workspace", "workspaceExecute": false, "tmpBytes": int64(16 << 20), "hostUDS": "none", "hostFIFO": "none"})
	return filter, fs, err
}

// PrepareRevision measures a local runsc install, guest image, command set and
// sandboxd for an offline environment catalog. The issuer separately approves
// the emitted digest and authorizes its use.
func PrepareRevision(ctx context.Context, id identity.ID, runsc, rootfs, daemon string, commands map[string]string) (environment.Revision, error) {
	rt, fs, manifest, err := Pins(ctx, runsc, rootfs, commands)
	if err != nil {
		return environment.Revision{}, err
	}
	sd, err := binaryDigest(ctx, daemon)
	if err != nil {
		return environment.Revision{}, err
	}
	seccomp, filesystem, err := policyPins(rt)
	if err != nil {
		return environment.Revision{}, err
	}
	revision := environment.Revision{ID: id, Architecture: nativeArchitecture(), SandboxdDigest: sd, SeccompProfileDigest: seccomp, FilesystemPolicyDigest: filesystem, Artifacts: environment.BackendArtifacts{GVisor: &environment.GVisorArtifact{RuntimeDigest: rt, RootfsDigest: fs, CommandManifestDigest: manifest}}}
	revision.Digest, err = environment.DigestRevision(revision)
	return revision, err
}
