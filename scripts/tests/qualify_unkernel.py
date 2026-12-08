#!/usr/bin/env python3
"""Run the real guest smoke test with an installed SDK and a local, pinned Alpine image."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


REPO = Path(__file__).resolve().parents[2]
RUNTIME = REPO / "packages" / "unkernel-runtime"
ALPINE_SHA256 = "2826402c876e22d1ac0fa07d9324eb66273234aaaf8e81b8b8521db517e3c395"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("alpine_image", type=Path)
    args = parser.parse_args()
    image = args.alpine_image.resolve(strict=True)
    if digest(image.read_bytes()) != "sha256:" + ALPINE_SHA256:
        parser.exit(1, "Alpine image does not match the pinned unkernel release\n")
    kernel = (RUNTIME / "node_modules/unkernel/dist/unkernel.wasm").resolve(strict=True)
    node = shutil.which("node")
    if node is None:
        parser.exit(1, "node is required\n")

    # Keep Unix socket names below sockaddr_un.sun_path even on long CI workspaces.
    with tempfile.TemporaryDirectory(prefix="circ-uk-", dir="/tmp") as tmp:
        directory = Path(tmp)
        run_dir = directory / "run"
        run_dir.mkdir(mode=0o700)
        sandboxd = directory / "sandboxd"
        build_env = dict(os.environ, GOPROXY="off")
        subprocess.run(
            ["go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath", "-ldflags=-s -w",
             "-o", str(sandboxd), "./cmd/sandboxd"], check=True, cwd=REPO,
            env=dict(build_env, CGO_ENABLED="0", GOOS="linux", GOARCH="arm64"),
        )
        manifest = directory / "commands.json"
        manifest.write_text(json.dumps({"schemaVersion": 1, "commands": [{"name": "sh", "path": "/bin/sh"}]}))
        artifacts = {"kernel": kernel, "rootfs": image, "sandboxd": sandboxd, "commandManifest": manifest}
        identities = {name + "Digest": digest(path.read_bytes()) for name, path in artifacts.items() if name != "rootfs"}
        identities["rootfsDigest"] = "sha256:" + ALPINE_SHA256
        profile = {
            "nodeBinary": str(Path(node).resolve()), "launcherPath": str(RUNTIME / "launch.mjs"),
            "runDir": str(run_dir), "memoryMiB": 256,
            "environmentDigest": digest(json.dumps(identities, sort_keys=True).encode()),
            "networkDigest": digest(b"qualification: no network"),
            "resourceDigest": digest(b"qualification: 1 cpu, 256 MiB"),
            "effectivePolicyDigest": digest(b"qualification: invocation-scoped sh"),
            **identities, **{name + "Path": str(path) for name, path in artifacts.items()},
        }
        config = directory / "profile.json"
        with config.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(profile, stream)
        subprocess.run(
            ["go", "run", "-mod=readonly", "-buildvcs=false", "./cmd/unkernel-qualify", str(config)],
            check=True, cwd=REPO, env=build_env,
        )


if __name__ == "__main__":
    main()
