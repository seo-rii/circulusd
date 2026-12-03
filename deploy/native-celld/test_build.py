"""Exercise reviewed fork validation against real staged/unstaged Git edits."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


def load_build_module():
    spec = importlib.util.spec_from_file_location("native_build_fixture", Path(__file__).with_name("build.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ReviewedSourceTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="circulusd-native-build-validation-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.package = self.root / "package"
        self.package.mkdir()
        self.module = load_build_module()
        self.module.__file__ = str(self.package / "build.py")
        originals = {
            "crates/celld/Cargo.toml": "[package]\nname = 'celld'\n",
            "crates/celld/lib.rs": "pub fn original() {}\n",
            "crates/celld/fleet.rs": "pub fn fleet() {}\n",
            "crates/celld/main.rs": "fn main() {}\n",
            "crates/celld/control_plane.rs": "pub fn control() {}\n",
            "crates/celld/js/harness.js": "async function rpc() { return await invoke(); }\n",
            "crates/celld/js/other.js": "const untouched = true;\n",
            "Cargo.lock": "version = 4\n",
        }
        self.git("init", "--quiet")
        for filename, content in originals.items():
            target = self.source / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        self.git("add", ".")
        self.git("-c", "user.name=Native validation fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "fixture")
        self.module.COMMIT = self.git("rev-parse", "HEAD").decode().strip()
        harness = self.source / "crates/celld/js/harness.js"
        harness.write_text("async function rpc() { const reply = await invoke(); await gate(); return reply; }\n")
        for name, content in {
            "src/lib.rs": "pub fn reviewed_proof() {}\n",
            "Cargo.toml": "[package]\nname = 'fixture-proof'\n\n[workspace]\n",
            "fixtures/state-production-probe-v1alpha1.json": "{}\n",
        }.items():
            file = self.package / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(content)
        payload = self.source / "crates/circulusd-native-proof"
        shutil.copytree(self.package, payload)
        (payload / "Cargo.toml").write_text((self.package / "Cargo.toml").read_text().replace("\n[workspace]\n", "\n"))
        (self.package / "celld-native.patch").write_bytes(self.git("diff", self.module.COMMIT))

    def git(self, *arguments):
        return subprocess.check_output(["git", "-C", str(self.source), *arguments], stderr=subprocess.PIPE)

    def test_reviewed_harness_is_pinned_even_when_staged(self):
        expected = self.module.validate_source(self.source)
        self.assertEqual(expected["patchDigest"], self.module.digest(self.package / "celld-native.patch"))
        self.git("add", "crates/celld/js/harness.js")
        self.assertEqual(self.module.validate_source(self.source), expected)

    def test_changed_harness_cannot_use_the_previous_reviewed_patch(self):
        file = self.source / "crates/celld/js/harness.js"
        file.write_text(file.read_text() + "const injected = true;\n")
        with self.assertRaisesRegex(ValueError, "source patch differs"):
            self.module.validate_source(self.source)
        self.git("add", "crates/celld/js/harness.js")
        with self.assertRaisesRegex(ValueError, "source patch differs"):
            self.module.validate_source(self.source)

    def test_other_tracked_javascript_edits_are_rejected_even_when_staged(self):
        file = self.source / "crates/celld/js/other.js"
        file.write_text("const unauthorized = true;\n")
        with self.assertRaisesRegex(ValueError, "unexpected source edits"):
            self.module.validate_source(self.source)
        self.git("add", "crates/celld/js/other.js")
        with self.assertRaisesRegex(ValueError, "unexpected source edits"):
            self.module.validate_source(self.source)

    def test_proof_payload_and_exact_commit_remain_required(self):
        file = self.source / "crates/circulusd-native-proof/src/lib.rs"
        file.write_text("pub fn optimistic_proof() {}\n")
        with self.assertRaisesRegex(ValueError, "payload differs"):
            self.module.validate_source(self.source)
        file.write_text((self.package / "src/lib.rs").read_text())
        self.module.COMMIT = "0" * 40
        with self.assertRaisesRegex(ValueError, "not the pinned source commit"):
            self.module.validate_source(self.source)

    def test_untracked_source_files_are_rejected(self):
        (self.source / "circulusd-native-source.json").write_text("{}\n")
        expected = self.module.validate_source(self.source)
        for name in ("crates/celld/build.rs", ".cargo/config.toml", "crates/circulusd-native-proof/src/extra.rs"):
            file = self.source / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("// untracked\n")
            with self.assertRaisesRegex(ValueError, "unexpected untracked source files"):
                self.module.validate_source(self.source)
            file.unlink()
        self.assertEqual(self.module.validate_source(self.source), expected)

    def test_untracked_files_hidden_by_local_ignore_rules_are_rejected(self):
        expected = self.module.validate_source(self.source)
        with (self.source / ".git/info/exclude").open("a") as handle:
            handle.write(".cargo/\nbuild.rs\n")
        for name in (".cargo/config.toml", "build.rs"):
            file = self.source / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("# ignored by .git/info/exclude\n")
            with self.assertRaisesRegex(ValueError, "unexpected untracked source files"):
                self.module.validate_source(self.source)
            file.unlink()
        self.assertEqual(self.module.validate_source(self.source), expected)

    def test_tracked_edits_hidden_by_index_flags_are_rejected(self):
        expected = self.module.validate_source(self.source)
        file = self.source / "crates/celld/js/other.js"
        original = file.read_text()
        for flag in ("assume-unchanged", "skip-worktree"):
            self.git("update-index", "--" + flag, "crates/celld/js/other.js")
            file.write_text("const injected = true;\n")
            with self.assertRaisesRegex(ValueError, "hidden from comparison"):
                self.module.validate_source(self.source)
            file.write_text(original)
            self.git("update-index", "--no-" + flag, "crates/celld/js/other.js")
        self.assertEqual(self.module.validate_source(self.source), expected)

    def test_cargo_configuration_above_the_checkout_is_rejected(self):
        expected = self.module.validate_source(self.source)
        for name in ("config.toml", "config"):
            file = self.root / ".cargo" / name
            file.parent.mkdir(exist_ok=True)
            file.write_text("[build]\nrustflags = ['--cfg', 'injected']\n")
            with self.assertRaisesRegex(ValueError, "Cargo configuration above the source checkout"):
                self.module.validate_source(self.source)
            file.unlink()
        self.assertEqual(self.module.validate_source(self.source), expected)

    def test_inherited_git_environment_and_work_tree_do_not_redirect_validation(self):
        expected = self.module.validate_source(self.source)
        decoy = self.root / "decoy"
        shutil.copytree(self.source, decoy, ignore=shutil.ignore_patterns(".git"))
        (self.source / "crates/celld/js/other.js").write_text("const injected = true;\n")
        self.git("config", "core.worktree", str(decoy))
        with mock.patch.dict(os.environ, {"GIT_WORK_TREE": str(decoy)}):
            with self.assertRaisesRegex(ValueError, "unexpected source edits"):
                self.module.validate_source(self.source)
        self.git("config", "--unset", "core.worktree")
        self.git("checkout", "--", "crates/celld/js/other.js")
        self.assertEqual(self.module.validate_source(self.source), expected)


class BuildEnvironmentTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="circulusd-native-build-environment-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.module = load_build_module()

    def test_inherited_cargo_and_rustc_settings_do_not_reach_cargo(self):
        captured = {}

        class FailedCargo:
            pid = 0

            def poll(self):
                return 1

            def wait(self, timeout=None):
                return 1

        def popen(command, **options):
            captured.update(options["env"])
            return FailedCargo()

        build_settings = {
            "RUSTFLAGS": "-C opt-level=0",
            "RUSTDOCFLAGS": "--cfg inherited",
            "RUSTC": "/inherited/rustc",
            "RUSTC_WRAPPER": "/inherited/wrapper",
            "RUSTC_BOOTSTRAP": "1",
            "CARGO_ENCODED_RUSTFLAGS": "-Cdebuginfo=2",
            "CARGO_BUILD_RUSTFLAGS": "-Ctarget-cpu=native",
            "CARGO_PROFILE_RELEASE_OPT_LEVEL": "0",
            "CARGO_BUILD_TARGET": "x86_64-unknown-linux-musl",
        }
        network_settings = {"CARGO_NET_OFFLINE": "true", "CARGO_HTTP_TIMEOUT": "60"}
        inherited = {**build_settings, **network_settings, "CARGO_TARGET_DIR": "/inherited/target"}
        with mock.patch.dict(os.environ, inherited), \
                mock.patch.object(self.module, "validate_source", return_value={}), \
                mock.patch.object(self.module.os, "nice"), \
                mock.patch.object(self.module.os, "sched_setaffinity"), \
                mock.patch.object(self.module.subprocess, "check_output", return_value="rustc 1.97.0\n"), \
                mock.patch.object(self.module.subprocess, "Popen", side_effect=popen), \
                contextlib.redirect_stdout(io.StringIO()):
            code = self.module.build(self.root, self.root, self.root / "build", self.root / "status.json")
        self.assertEqual(code, 1)
        # Compare names only so a failure never prints the inherited environment.
        self.assertEqual(sorted(build_settings.keys() & captured.keys()), [])
        self.assertEqual({name: captured.get(name) for name in network_settings}, network_settings)
        self.assertEqual(captured["CARGO_TARGET_DIR"], str(self.root / "build/target"))
        self.assertEqual(captured["CARGO_PROFILE_RELEASE_LTO"], "false")
        self.assertTrue(captured.get("PATH") == os.environ["PATH"], "PATH must still be inherited")

    def run_failed_cargo(self, inherited, pass_environment=()):
        captured = {}

        class FailedCargo:
            pid = 0

            def poll(self):
                return 1

            def wait(self, timeout=None):
                return 1

        def popen(command, **options):
            captured.update(options["env"])
            return FailedCargo()

        with mock.patch.dict(os.environ, inherited), \
                mock.patch.object(self.module, "validate_source", return_value={}), \
                mock.patch.object(self.module.os, "nice"), \
                mock.patch.object(self.module.os, "sched_setaffinity"), \
                mock.patch.object(self.module.subprocess, "check_output", return_value="rustc 1.97.0\n"), \
                mock.patch.object(self.module.subprocess, "Popen", side_effect=popen), \
                contextlib.redirect_stdout(io.StringIO()):
            code = self.module.build(self.root, self.root, self.root / "build", self.root / "status.json",
                                     pass_environment=frozenset(pass_environment))
        self.assertEqual(code, 1)
        return captured

    def test_only_listed_variables_are_inherited(self):
        toolchain_settings = {
            "CC": "/inherited/cc", "CXX": "/inherited/c++", "AR": "/inherited/ar",
            "CFLAGS": "-O0", "CXXFLAGS": "-O0", "LDFLAGS": "-L/inherited",
            "RUSTY_V8_ARCHIVE": "/inherited/librusty_v8.a", "RUSTY_V8_MIRROR": "https://mirror.invalid",
            "V8_FROM_SOURCE": "1", "RUSTUP_TOOLCHAIN": "nightly", "LD_PRELOAD": "/inherited/preload.so",
            "PKG_CONFIG_PATH": "/inherited/pkgconfig", "CIRCULUSD_UNRELATED_SETTING": "1",
        }
        kept = {"LC_ALL": "C.UTF-8", "HTTPS_PROXY": "http://proxy.invalid:3128", "RUSTUP_HOME": "/inherited/rustup"}
        captured = self.run_failed_cargo({**toolchain_settings, **kept})
        # Compare names only so a failure never prints the inherited environment.
        self.assertEqual(sorted(toolchain_settings.keys() & captured.keys()), [])
        self.assertEqual({name: captured.get(name) for name in kept}, kept)
        self.assertEqual(captured["RUSTY_V8_CACHE"], str(self.root / "build/v8cache"))

    def test_an_operator_named_variable_is_inherited(self):
        inherited = {"LIBCLANG_PATH": "/opt/llvm/lib", "CC": "/inherited/cc"}
        captured = self.run_failed_cargo(inherited, pass_environment=["LIBCLANG_PATH"])
        self.assertEqual(captured.get("LIBCLANG_PATH"), "/opt/llvm/lib")
        self.assertNotIn("CC", captured)

    def test_pinned_build_settings_cannot_be_passed_through(self):
        for name in ("RUSTFLAGS", "CARGO_BUILD_TARGET", "RUSTC_WRAPPER", "RUSTY_V8_ARCHIVE", "not a name", "A=B"):
            with mock.patch.object(sys, "argv", ["build.py", "--source", str(self.root), "--output",
                                                 str(self.root / "output"), "--pass-environment", name]), \
                    self.assertRaisesRegex(SystemExit, "cannot name this variable"):
                self.module.main()
        self.assertFalse((self.root / "output").exists())


class BuildRootCleanupTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="circulusd-native-build-cleanup-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.module = load_build_module()
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "Cargo.lock").write_text("version = 4\n")
        self.output = self.root / "output"
        self.output.mkdir(mode=0o700)
        self.build_root = self.root / "circulusd-native-celld-build-fixture"
        (self.build_root / "target/release").mkdir(parents=True)
        (self.build_root / "cargo/registry").mkdir(parents=True)
        (self.build_root / "cargo/registry/large.crate").write_bytes(b"\0" * 4096)

    def run_build(self, exit_code, remove_build_root):
        build_root = self.build_root

        class Cargo:
            pid = 0

            def __init__(self, command, **options):
                if exit_code == 0:
                    (build_root / "target/release/celld").write_bytes(b"native celld fixture\n")

            def poll(self):
                return exit_code

            def wait(self, timeout=None):
                return exit_code

        def check_output(command, **options):
            return "rustc 1.97.0\n" if command[0] == "rustc" else "celld 0.3.0\n"

        space = mock.Mock(f_bavail=1 << 40, f_frsize=1)
        status = self.root / "status.json"
        with mock.patch.object(self.module, "validate_source", return_value={"patchDigest": "fixture"}), \
                mock.patch.object(self.module.os, "nice"), \
                mock.patch.object(self.module.os, "sched_setaffinity"), \
                mock.patch.object(self.module.os, "statvfs", return_value=space), \
                mock.patch.object(self.module.subprocess, "check_output", side_effect=check_output), \
                mock.patch.object(self.module.subprocess, "Popen", side_effect=Cargo), \
                contextlib.redirect_stdout(io.StringIO()):
            code = self.module.build(self.source, self.output, self.build_root, status, remove_build_root)
        return code, json.loads(status.read_text())

    def test_default_build_root_is_removed_after_publication(self):
        code, status = self.run_build(0, remove_build_root=True)
        self.assertEqual((code, status["exitCode"]), (0, 0))
        self.assertTrue((self.output / "celld-native").is_file())
        self.assertTrue((self.output / "provenance.json").is_file())
        provenance = json.loads((self.output / "provenance.json").read_text())
        self.assertIn("PATH", provenance["inheritedEnvironment"])
        self.assertEqual(provenance["inheritedEnvironment"], sorted(provenance["inheritedEnvironment"]))
        self.assertNotIn("CARGO_HOME", provenance["inheritedEnvironment"])
        self.assertFalse(self.build_root.exists())
        self.assertIs(status["buildRootRemoved"], True)

    def test_default_build_root_is_removed_after_a_failed_build(self):
        code, status = self.run_build(101, remove_build_root=True)
        self.assertEqual((code, status["exitCode"]), (101, 101))
        self.assertFalse(self.build_root.exists())
        self.assertIs(status["buildRootRemoved"], True)

    def test_explicit_build_root_is_kept_for_reuse(self):
        code, status = self.run_build(0, remove_build_root=False)
        self.assertEqual(code, 0)
        self.assertTrue((self.build_root / "cargo/registry/large.crate").is_file())
        self.assertNotIn("buildRootRemoved", status)


class LaunchFailureCleanupTests(unittest.TestCase):
    """A failure before the builder starts leaves nothing that blocks a rerun."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="circulusd-native-build-launch-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.module = load_build_module()
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "Cargo.lock").write_text(
            'version = 4\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n')
        # A home with no ~/.cargo/registry/index: the tmpfs cache cannot be seeded.
        self.home = self.root / "home"
        self.home.mkdir()
        self.output = self.root / "output"
        self.tmpfs = self.root / "tmpfs"
        self.tmpfs.mkdir()

    def run_main(self, *extra):
        create = tempfile.mkdtemp

        def mkdtemp(prefix, dir):
            return create(prefix=prefix, dir=self.tmpfs)

        argv = ["build.py", "--source", str(self.source), "--output", str(self.output), *extra]
        with mock.patch.object(self.module.sys, "argv", argv), \
                mock.patch.object(self.module, "validate_source", return_value={}), \
                mock.patch.object(self.module.Path, "home", return_value=self.home), \
                mock.patch.object(self.module.tempfile, "mkdtemp", side_effect=mkdtemp), \
                mock.patch.object(self.module.subprocess, "Popen") as popen, \
                contextlib.redirect_stdout(io.StringIO()):
            try:
                self.module.main()
            finally:
                self.assertEqual(popen.call_count, 0)

    def test_missing_registry_index_removes_the_output_and_tmpfs_cache(self):
        with self.assertRaises(FileNotFoundError):
            self.run_main()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.tmpfs.iterdir()), [])

    def test_rejected_build_root_removes_the_output(self):
        build_root = self.root / "circulusd-native-celld-build-public"
        build_root.mkdir(mode=0o755)
        build_root.chmod(0o755)
        with self.assertRaises(SystemExit):
            self.run_main("--build-root", str(build_root))
        self.assertFalse(self.output.exists())
        self.assertTrue(build_root.is_dir(), "a caller's build root is never removed")


if __name__ == "__main__":
    unittest.main()
