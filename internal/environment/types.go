// Package environment resolves extension native-package requirements to one
// immutable, curated Execution Environment Revision. It never composes images
// online and never substitutes a backend or architecture requested by policy.
package environment

import (
	"errors"

	"github.com/hancomac/circulusd/internal/identity"
)

var (
	ErrInvalidRequest  = errors.New("environment: invalid resolution request")
	ErrInvalidRevision = errors.New("environment: invalid revision")
	ErrNoEnvironment   = errors.New("environment: no curated revision satisfies the request")
)

type Architecture string

const (
	ArchitectureX8664   Architecture = "x86_64"
	ArchitectureAArch64 Architecture = "aarch64"
)

type Backend string

const (
	BackendNsJail      Backend = "nsjail"
	BackendKata        Backend = "kata"
	BackendDocker      Backend = "docker"
	BackendFirecracker Backend = "firecracker"
	BackendUnkernel    Backend = "unkernel"
	BackendGVisor      Backend = "gvisor"
)

type Package struct {
	ID      string
	Version string
	Digest  string
}

type NsJailArtifact struct {
	RootfsDigest string
}

type DockerArtifact struct {
	ImageDigest string
}

type FirecrackerArtifact struct {
	KernelDigest string
	RootfsDigest string
}

// UnkernelArtifact identifies an offline aarch64 guest and the commands its
// sandboxd may start. The sandboxd binary is pinned by Revision.SandboxdDigest.
type UnkernelArtifact struct {
	KernelDigest          string
	RootfsDigest          string
	CommandManifestDigest string
}
type KataArtifact struct{ ImageDigest string }

// GVisorArtifact pins the runsc installation, guest rootfs and command manifest.
type GVisorArtifact struct {
	RuntimeDigest         string
	RootfsDigest          string
	CommandManifestDigest string
}

type BackendArtifacts struct {
	Kata        *KataArtifact
	NsJail      *NsJailArtifact
	Docker      *DockerArtifact
	Firecracker *FirecrackerArtifact
	Unkernel    *UnkernelArtifact
	GVisor      *GVisorArtifact
}

type Revision struct {
	ID                     identity.ID
	Digest                 string
	Architecture           Architecture
	Packages               []Package
	SandboxdDigest         string
	SeccompProfileDigest   string
	FilesystemPolicyDigest string
	Artifacts              BackendArtifacts
}

type Requirement struct {
	PackageID  string
	Constraint string
}

type Request struct {
	Architecture     Architecture
	RequiredBackends []Backend
	Requirements     []Requirement
}

type Resolver struct {
	revisions []Revision
}
