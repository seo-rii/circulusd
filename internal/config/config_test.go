package config_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hancomac/circulusd/internal/config"
	"github.com/hancomac/circulusd/internal/objectstore"
)

const validConfiguration = `
server:
  publicAddress: 127.0.0.1:8443
  dataDirectory: /var/lib/pi-platform
deployment:
  mode: single-node
strictInstall: true
state:
  provider: celld
  endpoint: http://127.0.0.1:8080
  readKeyId: state-read-current-1
  readRootKeyFile: /run/credentials/pi-platform/state-read.key
  dispatchStartKeyId: state-dispatch-current-1
  dispatchStartRootKeyFile: /run/credentials/pi-platform/state-dispatch-start.key
  admissionKeyId: state-admission-current-1
  admissionRootKeyFile: /run/credentials/pi-platform/state-admission.key
  brokerKeyId: state-broker-current-1
  brokerRootKeyFile: /run/credentials/pi-platform/state-broker.key
  httpTimeout: 5s
  dispatchStartTimeout: 30s
  instanceId: state-node-1
  transactionDomainId: state-domain-1
  minimumProbeEpoch: 1
  maximumEvidenceAge: 1h
  productionEvidenceFile: /etc/pi-platform/state/celld-evidence.json
  conformanceRootsFile: /etc/pi-platform/state/conformance-roots.json
  runtimeRootsFile: /etc/pi-platform/state/runtime-roots.json
objectStore:
  endpoint: http://127.0.0.1:8333
  stateBucket: pi-celld-state
  workspaceBlobBucket: pi-workspace-blobs
  artifactBucket: pi-artifacts
agent:
  runtime: workerd
  perSessionIsolate: true
  defaultIsolation:
    processScope: shared
    outerIsolation: none
  shard:
    cpu: 4
    maxResidentSessions: 200
    maximumLifetime: 6h
    memoryLimit: 4GiB
    memoryAdmissionHighWatermark: 80%
    recycleOnOom: true
    recycleOnHeapPressure: true
execution:
  allowUserSelection: true
  allowedBackends: [nsjail, docker, firecracker]
  defaultBackend: docker
  sandboxScope: auto
  workspaceProjection: materialized-manifest
  fallback:
    mode: disabled
executors:
  nsjail:
    enabled: true
    binary: /usr/lib/pi-platform/nsjail
    environmentRoot: /var/lib/pi-platform/environments
    cgroupRoot: /sys/fs/cgroup/pi-platform
    uniqueUidPerSandbox: true
    allowPasta: false
  docker:
    enabled: true
    mode: system
    socket: unix:///var/run/docker.sock
  firecracker:
    enabled: true
    firecrackerBinary: /usr/lib/pi-platform/firecracker
    jailerBinary: /usr/lib/pi-platform/jailer
    kernelDirectory: /var/lib/pi-platform/firecracker/kernels
    rootfsDirectory: /var/lib/pi-platform/firecracker/rootfs
workspace:
  projectionMode: materialized-manifest
  manifestVerification: full-scan
  diffStrategy: auto
  treeManifestThreshold: 50000
  leaseWaitPolicy: queue
  leaseAcquireTimeout: 120s
  blobHash: sha256
network:
  defaultMode: none
  productionPolicyAuthority: host
models:
  default: local/primary
  endpoints:
    local/primary:
      protocol: openai-compatible
      endpoint: http://127.0.0.1:8000/v1
security:
  turnAuthorityTtl: 5m
  turnAuthorityRenewal: lease-bound
  maxTurnWallClock: 2h
  rotatePlacementGenerationOnShardFailure: true
  exposeRawSecretsToExtensions: false
  unreviewedExtensionMinimumOuterIsolation: firecracker
api:
  requireIdempotencyKeyForMutations: true
  durableEventRetention: 7d
retention:
  workspaceBlobGcGrace: 24h
  artifactDefault: 30d
  runtimeRollbackWindow: 24h
resourceProfiles:
  light:
    cpu: 1
    memory: 1GiB
    swap: 0
    pids: 128
    scratchDisk: 2GiB
    commandTimeout: 60s
    openFiles: 256
  standard:
    cpu: 2
    memory: 2GiB
    swap: 0
    pids: 256
    scratchDisk: 8GiB
    commandTimeout: 300s
    openFiles: 1024
  heavy:
    cpu: 4
    memory: 8GiB
    swap: 0
    pids: 512
    scratchDisk: 32GiB
    commandTimeout: 1800s
    openFiles: 4096
agentShardProfiles:
  standard:
    cpu: 4
    memory: 4GiB
    maxResidentSessions: 200
    maxLifetime: 6h
policy:
  users:
    defaultMaximumResourceProfile: standard
  extensions:
    official/libreoffice:
      minimumResourceProfile: standard
`

func TestParseAcceptsReferenceConfiguration(t *testing.T) {
	configuration, err := config.Parse(strings.NewReader(validConfiguration))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if configuration.Deployment.Mode != config.DeploymentSingleNode ||
		configuration.Execution.DefaultBackend != config.BackendDocker ||
		configuration.Agent.Shard.CPU != 4 ||
		configuration.Agent.Shard.MaximumLifetime.Duration() != 6*time.Hour ||
		configuration.Agent.Shard.MemoryLimit.Bytes() != 4<<30 ||
		configuration.Agent.Shard.MemoryAdmissionHighWatermark != 80 {
		t.Fatalf("Parse() = %#v", configuration)
	}
	if configuration.Models.Endpoints["local/primary"].Endpoint.String() != "http://127.0.0.1:8000/v1" {
		t.Fatalf("model endpoint = %q", configuration.Models.Endpoints["local/primary"].Endpoint.String())
	}
	if configuration.State.ReadKeyID != "state-read-current-1" ||
		configuration.State.ReadRootKeyFile != "/run/credentials/pi-platform/state-read.key" ||
		configuration.State.DispatchStartKeyID != "state-dispatch-current-1" ||
		configuration.State.DispatchStartRootKeyFile != "/run/credentials/pi-platform/state-dispatch-start.key" ||
		configuration.State.AdmissionKeyID != "state-admission-current-1" ||
		configuration.State.AdmissionRootKeyFile != "/run/credentials/pi-platform/state-admission.key" ||
		configuration.State.HTTPTimeout.Duration() != 5*time.Second ||
		configuration.State.DispatchStartTimeout.Duration() != 30*time.Second ||
		configuration.State.InstanceID != "state-node-1" ||
		configuration.State.TransactionDomainID != "state-domain-1" ||
		configuration.State.MinimumProbeEpoch != 1 ||
		configuration.State.MaximumEvidenceAge.Duration() != time.Hour ||
		configuration.State.ProductionEvidenceFile != "/etc/pi-platform/state/celld-evidence.json" ||
		configuration.State.ConformanceRootsFile != "/etc/pi-platform/state/conformance-roots.json" ||
		configuration.State.RuntimeRootsFile != "/etc/pi-platform/state/runtime-roots.json" {
		t.Fatalf("state production configuration = %#v", configuration.State)
	}
	if configuration.API.DurableEventRetention.Duration() != 7*24*time.Hour ||
		configuration.Retention.ArtifactDefault.Duration() != 30*24*time.Hour ||
		configuration.Network.DefaultMode != "none" ||
		configuration.Network.ProductionPolicyAuthority != "host" {
		t.Fatalf("reference policy = %#v", configuration)
	}
	light := configuration.ResourceProfiles["light"]
	if light.CPU != 1 || light.Memory.Bytes() != 1<<30 || light.Swap.Bytes() != 0 ||
		light.PIDs != 128 || light.ScratchDisk.Bytes() != 2<<30 ||
		light.CommandTimeout.Duration() != time.Minute || light.OpenFiles != 256 {
		t.Fatalf("light resource profile = %#v", light)
	}
	if configuration.AgentShardProfiles["standard"].CPU != 4 ||
		configuration.Policy.Users.DefaultMaximumResourceProfile != "standard" ||
		configuration.Policy.Extensions["official/libreoffice"].MinimumResourceProfile != "standard" {
		t.Fatalf("profile policy = %#v", configuration.Policy)
	}
	if !configuration.StrictInstall {
		t.Fatal("strictInstall = false, want true")
	}
	if err := configuration.ValidateForProfile(config.InstallProfileFull); err != nil {
		t.Fatalf("ValidateForProfile(full) error = %v", err)
	}
}

func TestParseAcceptsPinnedCelldLoopbackTCPEndpoint(t *testing.T) {
	for _, endpoint := range []string{"http://127.0.0.1:8080", "http://[::1]:8080"} {
		t.Run(endpoint, func(t *testing.T) {
			configurationText := strings.Replace(validConfiguration, "http://127.0.0.1:8080", endpoint, 1)
			configuration, err := config.Parse(strings.NewReader(configurationText))
			if err != nil {
				t.Fatalf("Parse(celld TCP endpoint) error = %v", err)
			}
			if got := configuration.State.Endpoint.String(); got != endpoint {
				t.Fatalf("state endpoint = %q, want %q", got, endpoint)
			}
		})
	}
}

func TestParseRequiresEveryStateProductionField(t *testing.T) {
	requiredLines := []string{
		"  readKeyId: state-read-current-1\n",
		"  readRootKeyFile: /run/credentials/pi-platform/state-read.key\n",
		"  dispatchStartKeyId: state-dispatch-current-1\n",
		"  dispatchStartRootKeyFile: /run/credentials/pi-platform/state-dispatch-start.key\n",
		"  admissionKeyId: state-admission-current-1\n",
		"  admissionRootKeyFile: /run/credentials/pi-platform/state-admission.key\n",
		"  brokerKeyId: state-broker-current-1\n",
		"  brokerRootKeyFile: /run/credentials/pi-platform/state-broker.key\n",
		"  httpTimeout: 5s\n",
		"  dispatchStartTimeout: 30s\n",
		"  instanceId: state-node-1\n",
		"  transactionDomainId: state-domain-1\n",
		"  minimumProbeEpoch: 1\n",
		"  maximumEvidenceAge: 1h\n",
		"  productionEvidenceFile: /etc/pi-platform/state/celld-evidence.json\n",
		"  conformanceRootsFile: /etc/pi-platform/state/conformance-roots.json\n",
		"  runtimeRootsFile: /etc/pi-platform/state/runtime-roots.json\n",
	}
	for _, line := range requiredLines {
		t.Run(strings.TrimSpace(line), func(t *testing.T) {
			misconfigured := strings.Replace(validConfiguration, line, "", 1)
			if misconfigured == validConfiguration {
				t.Fatalf("required fixture line %q was not found", line)
			}
			_, err := config.Parse(strings.NewReader(misconfigured))
			if !errors.Is(err, config.ErrInvalidConfiguration) {
				t.Fatalf("Parse() error = %v, want ErrInvalidConfiguration", err)
			}
		})
	}
}

func TestParseAcceptsBoundedStateProductionTimeouts(t *testing.T) {
	bounded := strings.Replace(validConfiguration, "httpTimeout: 5s", "httpTimeout: 30s", 1)
	bounded = strings.Replace(bounded, "dispatchStartTimeout: 30s", "dispatchStartTimeout: 5m", 1)
	bounded = strings.Replace(bounded, "maximumEvidenceAge: 1h", "maximumEvidenceAge: 24h", 1)
	configuration, err := config.Parse(strings.NewReader(bounded))
	if err != nil {
		t.Fatalf("Parse(bounded state production config) error = %v", err)
	}
	if configuration.State.HTTPTimeout.Duration() != 30*time.Second ||
		configuration.State.DispatchStartTimeout.Duration() != 5*time.Minute ||
		configuration.State.MaximumEvidenceAge.Duration() != 24*time.Hour {
		t.Fatalf("bounded state production config = %#v", configuration.State)
	}
}

func TestParseRejectsUnsafeStateProductionConfiguration(t *testing.T) {
	tests := []struct {
		name string
		old  string
		new  string
	}{
		{name: "uppercase read key ID", old: "readKeyId: state-read-current-1", new: "readKeyId: State-Read-Current-1"},
		{name: "oversized read key ID", old: "readKeyId: state-read-current-1", new: "readKeyId: " + strings.Repeat("a", 65)},
		{name: "shared operation key ID", old: "dispatchStartKeyId: state-dispatch-current-1", new: "dispatchStartKeyId: state-read-current-1"},
		{name: "admission shares read key ID", old: "admissionKeyId: state-admission-current-1", new: "admissionKeyId: state-read-current-1"},
		{name: "admission shares dispatch key ID", old: "admissionKeyId: state-admission-current-1", new: "admissionKeyId: state-dispatch-current-1"},
		{name: "invalid admission key ID", old: "admissionKeyId: state-admission-current-1", new: "admissionKeyId: INVALID"},
		{name: "broker shares read key ID", old: "brokerKeyId: state-broker-current-1", new: "brokerKeyId: state-read-current-1"},
		{name: "broker shares dispatch key ID", old: "brokerKeyId: state-broker-current-1", new: "brokerKeyId: state-dispatch-current-1"},
		{name: "broker shares admission key ID", old: "brokerKeyId: state-broker-current-1", new: "brokerKeyId: state-admission-current-1"},
		{name: "broker shares admission file", old: "brokerRootKeyFile: /run/credentials/pi-platform/state-broker.key", new: "brokerRootKeyFile: /run/credentials/pi-platform/state-admission.key"},
		{name: "invalid broker key ID", old: "brokerKeyId: state-broker-current-1", new: "brokerKeyId: INVALID"},
		{name: "admission shares read file", old: "admissionRootKeyFile: /run/credentials/pi-platform/state-admission.key", new: "admissionRootKeyFile: /run/credentials/pi-platform/state-read.key"},
		{name: "admission shares dispatch file", old: "admissionRootKeyFile: /run/credentials/pi-platform/state-admission.key", new: "admissionRootKeyFile: /run/credentials/pi-platform/state-dispatch-start.key"},
		{name: "admission shares proof file", old: "admissionRootKeyFile: /run/credentials/pi-platform/state-admission.key", new: "admissionRootKeyFile: /etc/pi-platform/state/celld-evidence.json"},
		{name: "relative admission file", old: "admissionRootKeyFile: /run/credentials/pi-platform/state-admission.key", new: "admissionRootKeyFile: credentials/state-admission.key"},
		{name: "relative read key file", old: "readRootKeyFile: /run/credentials/pi-platform/state-read.key", new: "readRootKeyFile: credentials/state-read.key"},
		{name: "noncanonical dispatch key file", old: "dispatchStartRootKeyFile: /run/credentials/pi-platform/state-dispatch-start.key", new: "dispatchStartRootKeyFile: /run/credentials/../state-dispatch-start.key"},
		{name: "root credential path", old: "readRootKeyFile: /run/credentials/pi-platform/state-read.key", new: "readRootKeyFile: /"},
		{name: "credential path control", old: "readRootKeyFile: /run/credentials/pi-platform/state-read.key", new: "readRootKeyFile: \"/run/credentials/pi-platform/state-read\\0.key\""},
		{name: "shared operation key file", old: "dispatchStartRootKeyFile: /run/credentials/pi-platform/state-dispatch-start.key", new: "dispatchStartRootKeyFile: /run/credentials/pi-platform/state-read.key"},
		{name: "zero HTTP timeout", old: "httpTimeout: 5s", new: "httpTimeout: 0s"},
		{name: "negative HTTP timeout", old: "httpTimeout: 5s", new: "httpTimeout: -1s"},
		{name: "excessive HTTP timeout", old: "httpTimeout: 5s", new: "httpTimeout: 30s1ms"},
		{name: "zero dispatch start timeout", old: "dispatchStartTimeout: 30s", new: "dispatchStartTimeout: 0s"},
		{name: "excessive dispatch start timeout", old: "dispatchStartTimeout: 30s", new: "dispatchStartTimeout: 5m1ms"},
		{name: "invalid instance ID", old: "instanceId: state-node-1", new: "instanceId: state node 1"},
		{name: "oversized transaction domain ID", old: "transactionDomainId: state-domain-1", new: "transactionDomainId: " + strings.Repeat("d", 257)},
		{name: "zero minimum probe epoch", old: "minimumProbeEpoch: 1", new: "minimumProbeEpoch: 0"},
		{name: "zero evidence age", old: "maximumEvidenceAge: 1h", new: "maximumEvidenceAge: 0s"},
		{name: "excessive evidence age", old: "maximumEvidenceAge: 1h", new: "maximumEvidenceAge: 24h1ms"},
		{name: "relative evidence file", old: "productionEvidenceFile: /etc/pi-platform/state/celld-evidence.json", new: "productionEvidenceFile: state/celld-evidence.json"},
		{name: "root conformance path", old: "conformanceRootsFile: /etc/pi-platform/state/conformance-roots.json", new: "conformanceRootsFile: /"},
		{name: "shared evidence and runtime roots file", old: "runtimeRootsFile: /etc/pi-platform/state/runtime-roots.json", new: "runtimeRootsFile: /etc/pi-platform/state/celld-evidence.json"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			misconfigured := strings.Replace(validConfiguration, test.old, test.new, 1)
			if misconfigured == validConfiguration {
				t.Fatalf("fixture marker %q was not found", test.old)
			}
			_, err := config.Parse(strings.NewReader(misconfigured))
			if !errors.Is(err, config.ErrInvalidConfiguration) {
				t.Fatalf("Parse() error = %v, want ErrInvalidConfiguration", err)
			}
		})
	}
}

func TestParseRejectsInlineStateRootSecrets(t *testing.T) {
	for _, rawSecret := range []string{
		"  readRootKey: 00112233\n",
		"  dispatchStartRootKeyHex: 00112233\n",
	} {
		t.Run(strings.TrimSpace(rawSecret), func(t *testing.T) {
			misconfigured := strings.Replace(
				validConfiguration,
				"  readRootKeyFile: /run/credentials/pi-platform/state-read.key\n",
				"  readRootKeyFile: /run/credentials/pi-platform/state-read.key\n"+rawSecret,
				1,
			)
			_, err := config.Parse(strings.NewReader(misconfigured))
			if !errors.Is(err, config.ErrInvalidSyntax) {
				t.Fatalf("Parse() error = %v, want ErrInvalidSyntax", err)
			}
		})
	}
}

func TestParseRequiresSharedAndTenantShardCPUAndPressureRecycle(t *testing.T) {
	tests := []struct {
		name    string
		replace func(string) string
	}{
		{name: "shared without CPU quota", replace: func(value string) string {
			return strings.Replace(value, "cpu: 4\n    maxResidentSessions", "cpu: 0\n    maxResidentSessions", 1)
		}},
		{name: "tenant without heap pressure recycle", replace: func(value string) string {
			value = strings.Replace(value, "processScope: shared", "processScope: tenant", 1)
			return strings.Replace(value, "recycleOnHeapPressure: true", "recycleOnHeapPressure: false", 1)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Parse(strings.NewReader(test.replace(validConfiguration)))
			if !errors.Is(err, config.ErrInvalidConfiguration) {
				t.Fatalf("Parse() error = %v, want ErrInvalidConfiguration", err)
			}
		})
	}
}

func TestValidateForProfileEnforcesInstallMatrix(t *testing.T) {
	tests := []struct {
		name      string
		profile   config.InstallProfile
		configure func(string) string
		wantErr   error
	}{
		{name: "lightweight", profile: config.InstallProfileLightweight, configure: func(value string) string {
			value = strings.Replace(value, "allowedBackends: [nsjail, docker, firecracker]", "allowedBackends: [nsjail]", 1)
			value = strings.Replace(value, "defaultBackend: docker", "defaultBackend: nsjail", 1)
			value = strings.Replace(value, "docker:\n    enabled: true", "docker:\n    enabled: false", 1)
			return strings.Replace(value, "firecracker:\n    enabled: true", "firecracker:\n    enabled: false", 1)
		}},
		{name: "docker", profile: config.InstallProfileDocker, configure: func(value string) string {
			value = strings.Replace(value, "allowedBackends: [nsjail, docker, firecracker]", "allowedBackends: [docker]", 1)
			value = strings.Replace(value, "nsjail:\n    enabled: true", "nsjail:\n    enabled: false", 1)
			return strings.Replace(value, "firecracker:\n    enabled: true", "firecracker:\n    enabled: false", 1)
		}},
		{name: "firecracker", profile: config.InstallProfileFirecracker, configure: func(value string) string {
			value = strings.Replace(value, "allowedBackends: [nsjail, docker, firecracker]", "allowedBackends: [firecracker]", 1)
			value = strings.Replace(value, "defaultBackend: docker", "defaultBackend: firecracker", 1)
			value = strings.Replace(value, "nsjail:\n    enabled: true", "nsjail:\n    enabled: false", 1)
			return strings.Replace(value, "docker:\n    enabled: true", "docker:\n    enabled: false", 1)
		}},
		{name: "gvisor", profile: config.InstallProfileGVisor, configure: func(value string) string {
			value = strings.Replace(value, "allowedBackends: [nsjail, docker, firecracker]", "allowedBackends: [gvisor]", 1)
			value = strings.Replace(value, "defaultBackend: docker", "defaultBackend: gvisor", 1)
			for _, name := range []string{"nsjail", "docker", "firecracker"} {
				value = strings.Replace(value, name+":\n    enabled: true", name+":\n    enabled: false", 1)
			}
			return strings.Replace(value, "executors:\n", "executors:\n  gvisor:\n    enabled: true\n", 1)
		}},
		{name: "full", profile: config.InstallProfileFull, configure: func(value string) string { return value }},
		{name: "development nsjail and docker", profile: config.InstallProfileDevelopment, configure: func(value string) string {
			value = strings.Replace(value, "allowedBackends: [nsjail, docker, firecracker]", "allowedBackends: [nsjail, docker]", 1)
			return strings.Replace(value, "firecracker:\n    enabled: true", "firecracker:\n    enabled: false", 1)
		}},
		{name: "strict full requires every backend", profile: config.InstallProfileFull, configure: func(value string) string {
			value = strings.Replace(value, "allowedBackends: [nsjail, docker, firecracker]", "allowedBackends: [nsjail, docker]", 1)
			return strings.Replace(value, "firecracker:\n    enabled: true", "firecracker:\n    enabled: false", 1)
		}, wantErr: config.ErrInstallProfileMismatch},
		{name: "non-strict full permits unavailable optional backend", profile: config.InstallProfileFull, configure: func(value string) string {
			value = strings.Replace(value, "strictInstall: true", "strictInstall: false", 1)
			value = strings.Replace(value, "allowedBackends: [nsjail, docker, firecracker]", "allowedBackends: [nsjail, docker]", 1)
			return strings.Replace(value, "firecracker:\n    enabled: true", "firecracker:\n    enabled: false", 1)
		}},
		{name: "full cannot default to firecracker", profile: config.InstallProfileFull, configure: func(value string) string {
			return strings.Replace(value, "defaultBackend: docker", "defaultBackend: firecracker", 1)
		}, wantErr: config.ErrInstallProfileMismatch},
		{name: "development excludes firecracker", profile: config.InstallProfileDevelopment, configure: func(value string) string {
			return value
		}, wantErr: config.ErrInstallProfileMismatch},
		{name: "unknown profile", profile: config.InstallProfile("future"), configure: func(value string) string {
			return value
		}, wantErr: config.ErrInstallProfileMismatch},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			configuration, err := config.Parse(strings.NewReader(test.configure(validConfiguration)))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			err = configuration.ValidateForProfile(test.profile)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("ValidateForProfile(%q) error = %v, want %v", test.profile, err, test.wantErr)
			}
		})
	}
}

func TestParseRejectsEnabledButDisallowedBackend(t *testing.T) {
	misconfigured := strings.Replace(validConfiguration,
		"allowedBackends: [nsjail, docker, firecracker]", "allowedBackends: [nsjail, docker]", 1)
	_, err := config.Parse(strings.NewReader(misconfigured))
	if !errors.Is(err, config.ErrInvalidConfiguration) {
		t.Fatalf("Parse() error = %v, want ErrInvalidConfiguration", err)
	}
}

func TestParseRejectsInvalidResourceProfilesAndPolicyClamps(t *testing.T) {
	tests := []struct {
		name    string
		replace func(string) string
	}{
		{name: "zero CPU", replace: func(value string) string {
			return strings.Replace(value, "cpu: 1\n    memory: 1GiB", "cpu: 0\n    memory: 1GiB", 1)
		}},
		{name: "zero memory", replace: func(value string) string {
			return strings.Replace(value, "memory: 1GiB", "memory: 0", 1)
		}},
		{name: "zero pids", replace: func(value string) string {
			return strings.Replace(value, "pids: 128", "pids: 0", 1)
		}},
		{name: "zero scratch", replace: func(value string) string {
			return strings.Replace(value, "scratchDisk: 2GiB", "scratchDisk: 0", 1)
		}},
		{name: "zero command timeout", replace: func(value string) string {
			return strings.Replace(value, "commandTimeout: 60s", "commandTimeout: 0s", 1)
		}},
		{name: "zero open files", replace: func(value string) string {
			return strings.Replace(value, "openFiles: 256", "openFiles: 0", 1)
		}},
		{name: "missing maximum profile", replace: func(value string) string {
			return strings.Replace(value, "defaultMaximumResourceProfile: standard", "defaultMaximumResourceProfile: absent", 1)
		}},
		{name: "missing minimum profile", replace: func(value string) string {
			return strings.Replace(value, "minimumResourceProfile: standard", "minimumResourceProfile: absent", 1)
		}},
		{name: "empty extension identifier", replace: func(value string) string {
			return strings.Replace(value, "official/libreoffice:\n      minimumResourceProfile", "\"\":\n      minimumResourceProfile", 1)
		}},
		{name: "empty extension publisher", replace: func(value string) string {
			return strings.Replace(value, "official/libreoffice:\n      minimumResourceProfile", "/libreoffice:\n      minimumResourceProfile", 1)
		}},
		{name: "minimum exceeds default maximum", replace: func(value string) string {
			return strings.Replace(value, "minimumResourceProfile: standard", "minimumResourceProfile: heavy", 1)
		}},
		{name: "invalid network default", replace: func(value string) string {
			return strings.Replace(value, "defaultMode: none", "defaultMode: proxy", 1)
		}},
		{name: "non-host production authority", replace: func(value string) string {
			return strings.Replace(value, "productionPolicyAuthority: host", "productionPolicyAuthority: sandbox", 1)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Parse(strings.NewReader(test.replace(validConfiguration)))
			if !errors.Is(err, config.ErrInvalidConfiguration) {
				t.Fatalf("Parse() error = %v, want ErrInvalidConfiguration", err)
			}
		})
	}
}

func TestParseAcceptsSandboxedWorkerdPlacementProfile(t *testing.T) {
	sandboxed := strings.Replace(validConfiguration,
		"processScope: shared\n    outerIsolation: none",
		"processScope: session\n    outerIsolation: firecracker", 1)
	configuration, err := config.Parse(strings.NewReader(sandboxed))
	if err != nil {
		t.Fatalf("Parse(sandboxed-workerd) error = %v", err)
	}
	if configuration.Agent.DefaultIsolation.ProcessScope != "session" ||
		configuration.Agent.DefaultIsolation.OuterIsolation != "firecracker" {
		t.Fatalf("sandboxed isolation = %#v", configuration.Agent.DefaultIsolation)
	}
}

func TestParseRejectsMultiNodeUntilAuthenticatedTransportIsConfigured(t *testing.T) {
	multiNode := strings.Replace(validConfiguration, "mode: single-node", "mode: multi-node", 1)
	_, err := config.Parse(strings.NewReader(multiNode))
	if !errors.Is(err, config.ErrUnsupportedDeployment) {
		t.Fatalf("Parse(multi-node) error = %v, want ErrUnsupportedDeployment", err)
	}
}

func TestParseRejectsAmbiguousOrExpandableYAML(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		marker error
	}{
		{name: "unknown field", input: validConfiguration + "futureOption: true\n", marker: config.ErrInvalidSyntax},
		{name: "second document", input: validConfiguration + "---\n{}\n", marker: config.ErrInvalidSyntax},
		{name: "alias", input: strings.Replace(validConfiguration,
			"allowedBackends: [nsjail, docker, firecracker]",
			"allowedBackends: &backends [nsjail, docker, firecracker]\n  mirroredBackends: *backends", 1), marker: config.ErrInvalidSyntax},
		{name: "explicit tag", input: strings.Replace(validConfiguration,
			"mode: single-node", "mode: !deployment single-node", 1), marker: config.ErrInvalidSyntax},
		{name: "oversized", input: strings.Repeat("#", config.MaximumDocumentBytes+1), marker: config.ErrDocumentTooLarge},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Parse(strings.NewReader(test.input))
			if !errors.Is(err, test.marker) {
				t.Fatalf("Parse() error = %v, want %v", err, test.marker)
			}
		})
	}
}

func TestParseRejectsUnsafePathsAndEndpointForms(t *testing.T) {
	tests := []struct {
		name    string
		replace func(string) string
		marker  error
	}{
		{name: "NUL in data directory", replace: func(value string) string {
			return strings.Replace(value, "dataDirectory: /var/lib/pi-platform", "dataDirectory: \"/var/lib/pi-platform\\0data\"", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "control character in binary path", replace: func(value string) string {
			return strings.Replace(value, "binary: /usr/lib/pi-platform/nsjail", "binary: \"/usr/lib/pi-platform/\\tnsjail\"", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "state endpoint encoded path", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "http://127.0.0.1:8080/%2e", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "state endpoint noncanonical port", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "http://127.0.0.1:08080", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "state endpoint Unix transport", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "unix:///run/pi-platform/celld.sock", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "state endpoint non-loopback", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "http://192.0.2.1:8080", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "state endpoint noncanonical mapped IPv6 loopback", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "\"http://[::ffff:7f00:1]:8080\"", 1)
		}, marker: config.ErrInvalidSyntax},
		{name: "state endpoint hostname", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "http://localhost:8080", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "state endpoint uppercase scheme", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "HTTP://127.0.0.1:8080", 1)
		}, marker: config.ErrInvalidSyntax},
		{name: "state endpoint TLS", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "https://127.0.0.1:8080", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "state endpoint missing port", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "http://127.0.0.1", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "state endpoint path", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "http://127.0.0.1:8080/base", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "state endpoint empty fragment", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8080", "http://127.0.0.1:8080#", 1)
		}, marker: config.ErrInvalidSyntax},
		{name: "object store endpoint query", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8333", "http://127.0.0.1:8333?credential=raw", 1)
		}, marker: config.ErrInvalidSyntax},
		{name: "model endpoint query", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8000/v1", "http://127.0.0.1:8000/v1?token=raw", 1)
		}, marker: config.ErrInvalidSyntax},
		{name: "network endpoint zero port", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8333", "http://127.0.0.1:0", 1)
		}, marker: config.ErrInvalidSyntax},
		{name: "object store endpoint path", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8333", "http://127.0.0.1:8333/prefix", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "model endpoint bidi control", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8000/v1", "\"http://127.0.0.1:8000/v1\u202e\"", 1)
		}, marker: config.ErrInvalidSyntax},
		{name: "model endpoint zero-width character", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8000/v1", "\"http://127.0.0.1:8000/\u200bv1\"", 1)
		}, marker: config.ErrInvalidSyntax},
		{name: "single-node object store is not loopback", replace: func(value string) string {
			return strings.Replace(value, "http://127.0.0.1:8333", "https://object-store.internal:8333", 1)
		}, marker: config.ErrInvalidConfiguration},
		{name: "public address whitespace host", replace: func(value string) string {
			return strings.Replace(value, "127.0.0.1:8443", "bad host:8443", 1)
		}, marker: config.ErrInvalidConfiguration},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Parse(strings.NewReader(test.replace(validConfiguration)))
			if !errors.Is(err, test.marker) {
				t.Fatalf("Parse() error = %v, want %v", err, test.marker)
			}
		})
	}
}

// TestObjectStoreEndpointsAcceptedByConfigurationOpenAnS3Store checks that the
// configuration never accepts an object store endpoint that the S3 client
// would reject at startup.
func TestObjectStoreEndpointsAcceptedByConfigurationOpenAnS3Store(t *testing.T) {
	accepted := 0
	for _, endpoint := range []string{
		"http://127.0.0.1:8333",
		"http://127.0.0.1:8333/",
		"http://127.0.0.1:8333/prefix",
		"https://127.0.0.1:8333",
		"\"http://[::1]:8333\"",
		"http://127.0.0.1:08333",
		"http://127.0.0.1",
		"http://localhost:8333",
		"http://127.0.0.1:8333/%2e",
	} {
		configuration, err := config.Parse(strings.NewReader(strings.Replace(validConfiguration, "http://127.0.0.1:8333", endpoint, 1)))
		if err != nil {
			continue
		}
		accepted++
		store, err := objectstore.NewS3Store(objectstore.S3StoreOptions{
			Endpoint: configuration.ObjectStore.Endpoint.String(), Region: "us-east-1", Bucket: configuration.ObjectStore.StateBucket,
			AccessKeyID: "fixture-access", SecretAccessKey: "fixture-secret",
		})
		if err != nil {
			t.Errorf("configuration accepted object store endpoint %s, but NewS3Store() error = %v", endpoint, err)
			continue
		}
		_ = store.Close()
	}
	if accepted == 0 {
		t.Fatal("no candidate endpoint was accepted by the configuration")
	}
}

func TestValidateFailsClosedOnBackendAndSecurityMisconfiguration(t *testing.T) {
	tests := []struct {
		name    string
		replace func(string) string
	}{
		{name: "fallback enabled", replace: func(value string) string {
			return strings.Replace(value, "mode: disabled", "mode: automatic", 1)
		}},
		{name: "default not allowed", replace: func(value string) string {
			return strings.Replace(value, "defaultBackend: docker", "defaultBackend: future", 1)
		}},
		{name: "allowed provider disabled", replace: func(value string) string {
			return strings.Replace(value, "docker:\n    enabled: true", "docker:\n    enabled: false", 1)
		}},
		{name: "relative privileged binary", replace: func(value string) string {
			return strings.Replace(value, "/usr/lib/pi-platform/nsjail", "bin/nsjail", 1)
		}},
		{name: "shared object buckets", replace: func(value string) string {
			return strings.Replace(value, "artifactBucket: pi-artifacts", "artifactBucket: pi-workspace-blobs", 1)
		}},
		{name: "raw extension secrets", replace: func(value string) string {
			return strings.Replace(value, "exposeRawSecretsToExtensions: false", "exposeRawSecretsToExtensions: true", 1)
		}},
		{name: "non-isolated sessions", replace: func(value string) string {
			return strings.Replace(value, "perSessionIsolate: true", "perSessionIsolate: false", 1)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := config.Parse(strings.NewReader(test.replace(validConfiguration)))
			if !errors.Is(err, config.ErrInvalidConfiguration) {
				t.Fatalf("Parse() error = %v, want ErrInvalidConfiguration", err)
			}
		})
	}
}

func TestParseRejectsContradictoryCrossFieldSettings(t *testing.T) {
	withoutFirecracker := func(value string) string {
		value = strings.Replace(value, "allowedBackends: [nsjail, docker, firecracker]", "allowedBackends: [nsjail, docker]", 1)
		return strings.Replace(value, "firecracker:\n    enabled: true", "firecracker:\n    enabled: false", 1)
	}
	tests := []struct {
		name    string
		replace func(string) string
	}{
		{name: "turn authority TTL above the state app's 5 minute lease cap", replace: func(value string) string {
			return strings.Replace(value, "turnAuthorityTtl: 5m", "turnAuthorityTtl: 30m", 1)
		}},
		{name: "turn authority TTL below 1 ms", replace: func(value string) string {
			return strings.Replace(value, "turnAuthorityTtl: 5m", "turnAuthorityTtl: 500us", 1)
		}},
		{name: "turn authority TTL not in whole milliseconds", replace: func(value string) string {
			return strings.Replace(value, "turnAuthorityTtl: 5m", "turnAuthorityTtl: 1500us", 1)
		}},
		{name: "turn wall clock above 24 hours", replace: func(value string) string {
			return strings.Replace(value, "maxTurnWallClock: 2h", "maxTurnWallClock: 48h", 1)
		}},
		{name: "turn wall clock not in whole milliseconds", replace: func(value string) string {
			return strings.Replace(value, "maxTurnWallClock: 2h", "maxTurnWallClock: 2h0.5ms", 1)
		}},
		{name: "command timeout outlives the turn", replace: func(value string) string {
			return strings.Replace(value, "maxTurnWallClock: 2h", "maxTurnWallClock: 10m", 1)
		}},
		{name: "firecracker outer isolation with the firecracker executor disabled", replace: func(value string) string {
			value = withoutFirecracker(value)
			return strings.Replace(value, "processScope: shared\n    outerIsolation: none", "processScope: session\n    outerIsolation: firecracker", 1)
		}},
		{name: "nsjail outer isolation with the nsjail executor disabled", replace: func(value string) string {
			value = strings.Replace(value, "allowedBackends: [nsjail, docker, firecracker]", "allowedBackends: [docker, firecracker]", 1)
			value = strings.Replace(value, "nsjail:\n    enabled: true", "nsjail:\n    enabled: false", 1)
			return strings.Replace(value, "outerIsolation: none", "outerIsolation: nsjail", 1)
		}},
		{name: "nsjail binary is the filesystem root", replace: func(value string) string {
			return strings.Replace(value, "binary: /usr/lib/pi-platform/nsjail", "binary: /", 1)
		}},
		{name: "nsjail cgroup root is the filesystem root", replace: func(value string) string {
			return strings.Replace(value, "cgroupRoot: /sys/fs/cgroup/pi-platform", "cgroupRoot: /", 1)
		}},
		{name: "firecracker rootfs directory is the filesystem root", replace: func(value string) string {
			return strings.Replace(value, "rootfsDirectory: /var/lib/pi-platform/firecracker/rootfs", "rootfsDirectory: /", 1)
		}},
		{name: "state credential inside the data directory", replace: func(value string) string {
			return strings.Replace(value, "readRootKeyFile: /run/credentials/pi-platform/state-read.key",
				"readRootKeyFile: /var/lib/pi-platform/credentials/state-read.key", 1)
		}},
		{name: "state trust roots inside the data directory", replace: func(value string) string {
			return strings.Replace(value, "runtimeRootsFile: /etc/pi-platform/state/runtime-roots.json",
				"runtimeRootsFile: /var/lib/pi-platform/runtime-roots.json", 1)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document := test.replace(validConfiguration)
			if document == validConfiguration {
				t.Fatal("replacement did not change the configuration")
			}
			_, err := config.Parse(strings.NewReader(document))
			if !errors.Is(err, config.ErrInvalidConfiguration) {
				t.Fatalf("Parse() error = %v, want ErrInvalidConfiguration", err)
			}
		})
	}
}

func TestParseAcceptsCrossFieldBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		replace func(string) string
	}{
		{name: "1 ms turn authority TTL", replace: func(value string) string {
			return strings.Replace(value, "turnAuthorityTtl: 5m", "turnAuthorityTtl: 1ms", 1)
		}},
		{name: "24 hour turn wall clock", replace: func(value string) string {
			return strings.Replace(value, "maxTurnWallClock: 2h", "maxTurnWallClock: 24h", 1)
		}},
		{name: "command timeout equal to the turn wall clock", replace: func(value string) string {
			return strings.Replace(value, "maxTurnWallClock: 2h", "maxTurnWallClock: 30m", 1)
		}},
		{name: "firecracker outer isolation with the firecracker executor enabled", replace: func(value string) string {
			return strings.Replace(value, "outerIsolation: none", "outerIsolation: firecracker", 1)
		}},
		{name: "state file in a sibling of the data directory", replace: func(value string) string {
			return strings.Replace(value, "readRootKeyFile: /run/credentials/pi-platform/state-read.key",
				"readRootKeyFile: /var/lib/pi-platform-credentials/state-read.key", 1)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document := test.replace(validConfiguration)
			if document == validConfiguration {
				t.Fatal("replacement did not change the configuration")
			}
			if _, err := config.Parse(strings.NewReader(document)); err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
		})
	}
}

func TestUnkernelOnlyProfile(t *testing.T) {
	configuration, err := config.Parse(strings.NewReader(validConfiguration))
	if err != nil {
		t.Fatal(err)
	}
	configuration.Execution.AllowedBackends = []config.Backend{config.BackendUnkernel}
	configuration.Execution.DefaultBackend = config.BackendUnkernel
	configuration.Executors.NsJail.Enabled = false
	configuration.Executors.Docker.Enabled = false
	configuration.Executors.Firecracker.Enabled = false
	configuration.Executors.Unkernel = config.UnkernelConfiguration{
		Enabled: true, NodeBinary: "/usr/bin/node", LauncherPath: "/opt/unkernel/launch.mjs", RuntimeDirectory: "/run/unkernel",
		KernelPath: "/opt/images/kernel.wasm", RootfsPath: "/opt/images/guest.erofs", SandboxdPath: "/opt/images/sandboxd",
		CommandManifestPath: "/opt/images/commands.json", MemoryMiB: 256,
	}
	if err := configuration.ValidateForProfile(config.InstallProfileUnkernel); err != nil {
		t.Fatal(err)
	}
	if err := configuration.ValidateForProfile(config.InstallProfileLightweight); !errors.Is(err, config.ErrInstallProfileMismatch) {
		t.Fatalf("lightweight profile: %v", err)
	}
	for _, mutate := range []func(*config.UnkernelConfiguration){
		func(c *config.UnkernelConfiguration) { c.Enabled = false },
		func(c *config.UnkernelConfiguration) { c.KernelPath = "relative" },
		func(c *config.UnkernelConfiguration) { c.CommandManifestPath = "" },
		func(c *config.UnkernelConfiguration) { c.MemoryMiB = 513 },
	} {
		bad := configuration
		mutate(&bad.Executors.Unkernel)
		if err := bad.Validate(); !errors.Is(err, config.ErrInvalidConfiguration) {
			t.Fatalf("configuration %+v accepted: %v", bad.Executors.Unkernel, err)
		}
	}
}
