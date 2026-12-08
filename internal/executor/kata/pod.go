package kata

import (
	"errors"
	"reflect"
	"strconv"
)

type object = map[string]any

const (
	containerName = "sandboxd"
	controlMount  = "/run/circulusd/kata"
	privateDir    = controlMount + "/private"
	guestSocket   = privateDir + "/control.sock"
	guestFIFO     = privateDir + "/launch"
	// GuestWorkspaceBindingPath is outside the tool's accessible filesystem.
	GuestWorkspaceBindingPath = privateDir + "/workspace.json"
)

const bootstrap = `set -eu
umask 077
test "$(stat -c %u /run/circulusd/kata)" = 0
chmod 0700 /run/circulusd/kata
mkdir /run/circulusd/kata/private
mkfifo /run/circulusd/kata/private/launch
exec /usr/local/bin/sandboxd "$@" 3</run/circulusd/kata/private/launch`

// Only the launcher's authenticated exec transport can create this file. The
// peer sends its nonce separately after the complete binding is in place.
const provisionWorkspaceBinding = `set -eu
test "$CIRCULUSD_POD_UID" = "$1"
while ! test -p /run/circulusd/kata/private/launch; do sleep .1; done
umask 077
set -C
cat >` + GuestWorkspaceBindingPath

const initialize = `set -eu
test "$CIRCULUSD_POD_UID" = "$1"
while ! test -p /run/circulusd/kata/private/launch; do sleep .1; done
cat >/run/circulusd/kata/private/launch
rm /run/circulusd/kata/private/launch
while ! test -S /run/circulusd/kata/private/control.sock; do sleep .1; done`

const relay = `set -eu
test "$CIRCULUSD_POD_UID" = "$1"
exec /usr/bin/socat STDIO UNIX-CONNECT:/run/circulusd/kata/private/control.sock`

func pod(p Profile, request Request, name, owner string) object {
	workspace := object{"name": "workspace", "emptyDir": object{"medium": "Memory", "sizeLimit": "64Mi"}}
	securityContext := object{"seccompProfile": object{"type": "RuntimeDefault"}}
	if p.WorkspaceClaim == "" {
		securityContext["fsGroup"] = 1000
	}
	if p.WorkspaceClaim != "" {
		workspace = object{"name": "workspace", "persistentVolumeClaim": object{"claimName": p.WorkspaceClaim, "readOnly": p.ReadOnly}}
	}
	nodeSelector := object{nodeLabel: p.NodePool}
	if p.NodeArchitecture != "" {
		nodeSelector["kubernetes.io/arch"] = p.NodeArchitecture
	}
	resources := object{"cpu": "1", "memory": "512Mi", "ephemeral-storage": "64Mi"}
	return object{"apiVersion": "v1", "kind": "Pod", "metadata": object{"name": name, "namespace": p.Namespace, "labels": object{"app.kubernetes.io/name": "circulusd-kata", "circulusd.io/launch": owner}}, "spec": object{
		"runtimeClassName": p.RuntimeClass, "nodeSelector": nodeSelector, "automountServiceAccountToken": false, "enableServiceLinks": false,
		"restartPolicy": "Never", "activeDeadlineSeconds": p.MaxSeconds, "terminationGracePeriodSeconds": 1,
		"securityContext": securityContext,
		"containers": []object{{
			"name": containerName, "image": p.Image, "imagePullPolicy": "Never", "command": []string{"/bin/sh", "-ec", bootstrap, "kata"},
			"args":            []string{"--backend", "kata", "--sandbox-id", request.SandboxID, "--generation", strconv.FormatUint(request.Generation, 10), "--execution-environment-digest", p.EnvironmentDigest, "--protocol-version", "1", "--allow-client-uid", "0", "--control-socket", guestSocket, "--command-manifest", "/etc/circulusd/commands.json", "--command-manifest-owner-uid", "1001"},
			"securityContext": object{"runAsUser": 0, "runAsGroup": 0, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": object{"drop": []string{"ALL"}, "add": []string{"SETUID", "SETGID", "KILL"}}},
			"env":             []object{{"name": "CIRCULUSD_POD_UID", "valueFrom": object{"fieldRef": object{"apiVersion": "v1", "fieldPath": "metadata.uid"}}}},
			"resources":       object{"limits": resources, "requests": resources},
			"volumeMounts":    []object{{"name": "control", "mountPath": controlMount}, {"name": "workspace", "mountPath": "/workspace", "readOnly": p.ReadOnly}},
		}},
		"volumes": []object{{"name": "control", "emptyDir": object{"medium": "Memory", "sizeLimit": "1Mi"}}, workspace},
	}}
}

// verifyPod checks the admitted API object before any capability is sent. The
// cluster may apply ordinary API defaults, RuntimeClass scheduling or overhead,
// but cannot introduce host namespaces, sidecars, mounts, or alter sandboxd.
func verifyPod(actual, expected object) error {
	am, _ := actual["metadata"].(object)
	em, _ := expected["metadata"].(object)
	al, _ := am["labels"].(object)
	el, _ := em["labels"].(object)
	if am["name"] != em["name"] || am["namespace"] != em["namespace"] || al["circulusd.io/launch"] != el["circulusd.io/launch"] || am["deletionTimestamp"] != nil {
		return errors.New("kata: admitted Pod identity mismatch")
	}
	// Kata itself accepts configuration annotations. Only CNI status
	// annotations expected on this dedicated Pod are accepted.
	annotations, _ := am["annotations"].(object)
	for k := range annotations {
		switch k {
		case "k8s.v1.cni.cncf.io/network-status", "cni.projectcalico.org/containerID", "cni.projectcalico.org/podIP", "cni.projectcalico.org/podIPs":
		default:
			return errors.New("kata: unexpected Pod annotation")
		}
	}
	a, _ := actual["spec"].(object)
	e, _ := expected["spec"].(object)
	if account := a["serviceAccountName"]; account != nil && account != "default" {
		return errors.New("kata: unexpected service account")
	}
	if account := a["serviceAccount"]; account != nil && account != "default" {
		return errors.New("kata: unexpected service account")
	}
	for _, k := range []string{"runtimeClassName", "automountServiceAccountToken", "enableServiceLinks", "restartPolicy", "activeDeadlineSeconds", "terminationGracePeriodSeconds", "securityContext"} {
		if !reflect.DeepEqual(a[k], e[k]) {
			return errors.New("kata: admitted Pod changed " + k)
		}
	}
	ns, _ := a["nodeSelector"].(object)
	es, _ := e["nodeSelector"].(object)
	if ns[nodeLabel] != es[nodeLabel] || ns["kubernetes.io/arch"] != es["kubernetes.io/arch"] {
		return errors.New("kata: protected node pool selector missing")
	}
	for _, k := range []string{"hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"} {
		if a[k] != nil && a[k] != false {
			return errors.New("kata: unexpected Pod namespace sharing")
		}
	}
	for _, k := range []string{"initContainers", "ephemeralContainers", "resourceClaims", "hostAliases"} {
		if a[k] != nil {
			return errors.New("kata: unexpected Pod feature " + k)
		}
	}
	containers, _ := a["containers"].([]any)
	want, _ := e["containers"].([]any)
	if len(containers) != 1 || len(want) != 1 {
		return errors.New("kata: expected one container")
	}
	c, _ := containers[0].(object)
	wc, _ := want[0].(object)
	// Kubernetes defaults these non-execution fields during API admission.
	delete(c, "terminationMessagePath")
	delete(c, "terminationMessagePolicy")
	// API JSON omits readOnly when false. Normalize only this default.
	for _, m := range []object{c, wc} {
		mounts, _ := m["volumeMounts"].([]any)
		for _, v := range mounts {
			mount, _ := v.(object)
			if mount["readOnly"] == false {
				delete(mount, "readOnly")
			}
		}
	}
	if !reflect.DeepEqual(c, wc) {
		return errors.New("kata: admitted container differs from its approved execution profile")
	}
	for _, m := range []object{a, e} {
		volumes, _ := m["volumes"].([]any)
		for _, v := range volumes {
			vol, _ := v.(object)
			pvc, _ := vol["persistentVolumeClaim"].(object)
			if pvc["readOnly"] == false {
				delete(pvc, "readOnly")
			}
		}
	}
	if !reflect.DeepEqual(a["volumes"], e["volumes"]) {
		return errors.New("kata: admitted volumes differ from the approved workspace")
	}
	return nil
}
