#!/usr/bin/env python3
"""Build the selected native fork with private persistent logs and a RAM bound."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib

COMMIT = "89e4ffc53a14ecb496d2ca5014ff9d19b0061ad9"
# The only inherited variables Cargo sees, besides any named with --pass-environment. Toolchain
# selection, compiler and linker flags, and download locations for prebuilt libraries are not
# inherited: they would change the binary without changing its provenance.
INHERITED_ENVIRONMENT = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "TZ", "TMPDIR", "TERM", "RUSTUP_HOME",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "all_proxy",
})
INHERITED_ENVIRONMENT_PREFIXES = ("LC_", "CARGO_NET_", "CARGO_HTTP_")


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            value.update(block)
    return "sha256:" + value.hexdigest()


def git(source, *arguments):
    # The checkout's own Git state is not reviewed input. Inherited GIT_* variables, replace
    # objects, a configured work tree, an fsmonitor hook, an external diff driver or a textconv
    # filter could each make Git describe a tree other than the one Cargo compiles.
    environment = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    environment["GIT_NO_REPLACE_OBJECTS"] = "1"
    return subprocess.check_output([
        "git", "-C", str(source), "--work-tree=" + str(source), "-c", "core.fsmonitor=false",
        "-c", "core.untrackedCache=false", *arguments,
    ], env=environment)


def validate_source(source):
    actual = git(source, "rev-parse", "HEAD").decode().strip()
    if actual != COMMIT:
        raise ValueError("not the pinned source commit")
    package = Path(__file__).resolve().parent
    payload = source / "crates/circulusd-native-proof/src/lib.rs"
    if digest(payload) != digest(package / "src/lib.rs"):
        raise ValueError("native proof payload differs from reviewed source")
    manifest = (package / "Cargo.toml").read_text().replace("\n[workspace]\n", "\n")
    if (source / "crates/circulusd-native-proof/Cargo.toml").read_text() != manifest:
        raise ValueError("native proof manifest differs from reviewed source")
    fixture = "fixtures/state-production-probe-v1alpha1.json"
    if digest(source / "crates/circulusd-native-proof" / fixture) != digest(package / fixture):
        raise ValueError("native proof fixture differs from reviewed source")
    # `git diff` trusts the index for entries marked assume-unchanged or skip-worktree and so
    # reports no edit to them. `ls-files -v` tags an ordinary tracked file "H".
    flagged = [line for line in git(source, "ls-files", "-v").decode().splitlines() if not line.startswith("H ")]
    if flagged:
        raise ValueError("tracked source files are hidden from comparison")
    patch = git(
        source, "diff", "--no-ext-diff", "--no-textconv", COMMIT, "--", "crates/celld/Cargo.toml",
        "crates/celld/lib.rs", "crates/celld/fleet.rs", "crates/celld/main.rs",
        "crates/celld/control_plane.rs", "crates/celld/js/harness.js",
    )
    if patch != (package / "celld-native.patch").read_bytes():
        raise ValueError("native source patch differs from reviewed patch")
    changed = set(git(source, "diff", "--no-ext-diff", "--no-textconv", COMMIT, "--name-only").decode().splitlines())
    allowed = {"Cargo.lock", "crates/celld/Cargo.toml", "crates/celld/lib.rs", "crates/celld/fleet.rs", "crates/celld/main.rs", "crates/celld/control_plane.rs", "crates/celld/js/harness.js"}
    if not changed <= allowed:
        raise ValueError("unexpected source edits")
    # `git diff` ignores untracked files, yet Cargo builds any new module, build script or
    # .cargo/config it finds. Only the copied proof crate and apply.py's record may be new.
    # Ignored files are listed too: .git/info/exclude and a user's global excludes are not
    # reviewed input, and Cargo reads a file whether or not Git ignores it.
    untracked = set(git(source, "ls-files", "--others").decode().splitlines())
    expected = {"circulusd-native-source.json", "crates/circulusd-native-proof/Cargo.toml", "crates/circulusd-native-proof/src/lib.rs", "crates/circulusd-native-proof/" + fixture}
    if not untracked <= expected:
        raise ValueError("unexpected untracked source files")
    # Cargo merges .cargo/config.toml from every directory above the one it runs in. Those
    # directories are outside the checkout, so neither comparison above can see them.
    for directory in source.parents:
        if any((directory / ".cargo" / name).exists() for name in ("config", "config.toml")):
            raise ValueError("Cargo configuration above the source checkout")
    return {"patchDigest": digest(package / "celld-native.patch"), "nativeProofSourceDigest": digest(payload), "cargoLockDigest": digest(source / "Cargo.lock")}


def build(source, output, build_root, status, remove_build_root=False, pass_environment=()):
    result = {"pid": os.getpid(), "exitCode": 1, "buildRoot": str(build_root)}
    process = None
    try:
        expected = validate_source(source)
        os.nice(10)
        affinity = sorted(os.sched_getaffinity(0))
        os.sched_setaffinity(0, set(affinity[:1]))
        # Inherited settings (RUSTFLAGS, CARGO_PROFILE_*, wrappers, CC, CFLAGS, RUSTY_V8_ARCHIVE)
        # would change the binary without changing its provenance. Only the listed variables
        # and the ones the operator named pass; the names that passed are recorded.
        environment = {
            name: value for name, value in os.environ.items()
            if name in INHERITED_ENVIRONMENT or name.startswith(INHERITED_ENVIRONMENT_PREFIXES)
            or name in pass_environment
        }
        inherited = sorted(environment)
        environment.update({
            "CARGO_HOME": str(build_root / "cargo"),
            "CARGO_TARGET_DIR": str(build_root / "target"),
            "CARGO_INCREMENTAL": "0", "CARGO_BUILD_JOBS": "1",
            "CARGO_PROFILE_RELEASE_DEBUG": "0", "CARGO_PROFILE_RELEASE_LTO": "false",
            "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1",
            "RUSTY_V8_CACHE": str(build_root / "v8cache"),
        })
        # A reused build root is CARGO_HOME; a configuration left in it would apply as well.
        if any((build_root / "cargo" / name).exists() for name in ("config", "config.toml")):
            raise ValueError("Cargo configuration in the build root")
        compiler = subprocess.check_output(["rustc", "+1.97.0", "--version"], text=True).strip()
        command = ["cargo", "+1.97.0", "build", "--locked", "--release", "--package", "celld", "--jobs", "1"]
        print("compiler", compiler, flush=True)
        process = subprocess.Popen(command, cwd=source, env=environment, start_new_session=True)
        result["cargoPid"] = process.pid
        while process.poll() is None:
            time.sleep(5)
            memory = {row.split(":")[0]: int(row.split()[1]) * 1024
                      for row in Path("/proc/meminfo").read_text().splitlines()
                      if row.startswith("MemAvailable:")}
            free = os.statvfs(build_root).f_bavail * os.statvfs(build_root).f_frsize
            if memory["MemAvailable"] < 1536 * 1024 * 1024 or free < 6 * 1024**3:
                result["reason"] = "resource-budget-exhausted"
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                break
        result["exitCode"] = process.wait()
        if result["exitCode"]:
            return result["exitCode"]
        # Freeze validation is repeated after compilation. A concurrent source
        # edit produces no publishable artifact even if Cargo exits successfully.
        if validate_source(source) != expected:
            raise ValueError("source changed during build")
        binary = build_root / "target/release/celld"
        available = os.statvfs(output).f_bavail * os.statvfs(output).f_frsize
        if available < 256 * 1024 * 1024 + binary.stat().st_size:
            raise ValueError("insufficient artifact publication space")
        candidate = output / "celld-native"
        with binary.open("rb") as source_file:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
            with os.fdopen(fd, "wb") as destination:
                shutil.copyfileobj(source_file, destination)
                destination.flush()
                os.fsync(destination.fileno())
        version = subprocess.check_output([str(candidate), "--version"], text=True).strip()
        provenance = {
            "schemaVersion": 1, "kind": "circulusd.native-celld-fork-build.v1",
            "celldCommit": COMMIT, **expected, "compiler": compiler,
            "artifactRecipe": "raw-executable-v1", "buildDigest": digest(candidate),
            "executableDigest": digest(candidate), "artifactBytes": candidate.stat().st_size,
            "cargoLockDigest": digest(source / "Cargo.lock"), "version": version,
            "profile": {"release": True, "lto": False, "debug": 0, "codegenUnits": 1, "jobs": 1},
            "inheritedEnvironment": inherited,
            "qualification": "not-run", "admissionReady": False,
        }
        fd = os.open(output / "provenance.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(provenance, handle, sort_keys=True)
            handle.write("\n")
        result["artifact"] = str(candidate)
        result["provenance"] = str(output / "provenance.json")
        print(json.dumps(provenance, sort_keys=True), flush=True)
    except Exception as error:
        result["exitCode"] = 1
        result["reason"] = type(error).__name__
        print("native build failed:", type(error).__name__, flush=True)
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait()
    finally:
        if remove_build_root:
            # The default tmpfs cache belongs to this build alone; keeping it would pin
            # gigabytes of RAM. The status is written last, so it reports the cleanup too.
            try:
                shutil.rmtree(build_root)
                result["buildRootRemoved"] = True
            except OSError as error:
                result["buildRootRemoved"] = False
                result["buildRootCleanupError"] = type(error).__name__
        fd = os.open(status, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump(result, handle, sort_keys=True)
            handle.write("\n")
    return result["exitCode"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--build-root", type=Path)
    parser.add_argument("--pass-environment", action="append", default=[], metavar="NAME",
                        help="also let this inherited variable reach Cargo; recorded in the provenance")
    parser.add_argument("--status", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--remove-build-root", action="store_true", help=argparse.SUPPRESS)
    arguments = parser.parse_args()
    source = arguments.source.resolve(strict=True)
    for name in arguments.pass_environment:
        # The build pins its own Cargo and rustc settings; those can never be passed through.
        if not name.isidentifier() or not name.isascii() or (
                name.startswith(("CARGO_", "RUSTC", "RUSTDOC", "RUSTFLAGS", "RUSTY_V8_"))
                and not name.startswith(("CARGO_NET_", "CARGO_HTTP_"))):
            raise SystemExit("--pass-environment cannot name this variable")
    if arguments.status:
        if arguments.remove_build_root and arguments.build_root.parent != Path("/dev/shm"):
            raise SystemExit("only a default tmpfs build root is removed")
        code = build(source, arguments.output, arguments.build_root, arguments.status, arguments.remove_build_root,
                     frozenset(arguments.pass_environment))
        sys.exit(code if code >= 0 else 128-code)
    validate_source(source)
    output = arguments.output.absolute()
    output.mkdir(mode=0o700)
    created_build_root = None
    try:
        build_root = arguments.build_root
        remove_build_root = build_root is None
        if remove_build_root:
            build_root = created_build_root = Path(tempfile.mkdtemp(prefix="circulusd-native-celld-build-", dir="/dev/shm"))
            build_root.chmod(0o700)
            home = build_root / "cargo"
            cache = home / "registry/cache/index.crates.io-1949cf8c6b5b557f"
            cache.mkdir(parents=True)
            original = Path.home() / ".cargo/registry/cache/index.crates.io-1949cf8c6b5b557f"
            for package in tomllib.loads((source / "Cargo.lock").read_text())["package"]:
                if package.get("source", "").startswith("registry+"):
                    name = package["name"] + "-" + package["version"] + ".crate"
                    if (original / name).exists():
                        shutil.copyfile(original / name, cache / name)
            shutil.copytree(Path.home() / ".cargo/registry/index", home / "registry/index")
        else:
            build_root = build_root.resolve(strict=True)
            metadata = build_root.stat()
            allowed_parents = {Path("/dev/shm"), source.parent}
            if build_root.parent not in allowed_parents or not build_root.name.startswith("circulusd-native-celld-build-") or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o777 != 0o700:
                raise SystemExit("build root must be an owned private native build cache")
        logs = Path.home() / "logs"
        logs.mkdir(mode=0o700, exist_ok=True)
        logs.chmod(0o700)
        fd, log = tempfile.mkstemp(prefix="circulusd-native-celld-build-", suffix=".log", dir=logs)
        os.fchmod(fd, 0o600)
        status = log + ".status.json"
        process = subprocess.Popen([
            sys.executable, str(Path(__file__).resolve()), "--source", str(source),
            "--output", str(output), "--build-root", str(build_root), "--status", status,
            *(["--remove-build-root"] if remove_build_root else []),
            *(argument for name in arguments.pass_environment for argument in ("--pass-environment", name)),
        ], stdout=fd, stderr=subprocess.STDOUT, start_new_session=True)
    except BaseException:
        # Nothing has been built yet. Leave neither the new output directory nor a
        # tmpfs cache behind, so the same command can be run again once fixed.
        if created_build_root is not None:
            shutil.rmtree(created_build_root, ignore_errors=True)
        with contextlib.suppress(OSError):
            output.rmdir()
        raise
    os.close(fd)
    print(json.dumps({"pid": process.pid, "log": log, "status": status,
                      "buildRoot": str(build_root), "output": str(output)}, sort_keys=True))


if __name__ == "__main__":
    main()
