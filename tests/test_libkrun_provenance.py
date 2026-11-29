"""Regression coverage for the standalone distribution's library inputs."""

import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
TOOLS = ("as", "ld", "readelf", "file", "git")
SUPPORTED = platform.system() == "Linux" and platform.machine() == "x86_64"
GIT_ENV = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}


@unittest.skipUnless(SUPPORTED and all(shutil.which(tool) for tool in TOOLS), "Linux x86-64 binutils required")
class LibkrunProvenanceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.scripts = self.repo / "scripts"
        self.scripts.mkdir()
        for name in ("libkrun-provenance.py", "check-libkrun-provenance.sh", "stamp-libkrun-provenance.sh",
                     "build-dist.sh", "build-dist-windows.sh"):
            shutil.copy2(ROOT / "scripts" / name, self.scripts)

        self.git(self.repo, "init", "-q")
        self.pins = {}
        for name in ("libkrun", "libkrunfw"):
            checkout = self.repo / name
            checkout.mkdir()
            self.git(checkout, "init", "-q")
            (checkout / "source").write_text(name, encoding="utf-8")
            self.git(checkout, "add", "source")
            self.git(checkout, "commit", "-qm", "fixture library source")
            commit = self.git(checkout, "rev-parse", "HEAD").stdout.strip()
            self.pins[name] = commit
            self.git(self.repo, "update-index", "--add", "--cacheinfo", f"160000,{commit},{name}")
        self.git(self.repo, "commit", "-qm", "fixture pinned library inputs")

        (self.repo / "Cargo.toml").write_text('[package]\nversion = "1.0.0"\n', encoding="utf-8")
        self.libraries = self.repo / "custom libraries"
        self.libraries.mkdir()
        self.stamp_file = self.libraries / "libkrun.provenance"
        self.krun = self.libraries / "libkrun.so"
        self.firmware = self.libraries / "libkrunfw.so.5.5.0"
        source = self.repo / "library.s"
        source.write_text(
            '.section .rodata\n.asciz "Linux version 6.18.60 (builder) (gcc (GCC) 12.0) #1"\n'
            '.section .note.GNU-stack,"",@progbits\n',
            encoding="utf-8",
        )
        obj = self.repo / "fixture.o"
        subprocess.run(["as", "-o", obj, source], check=True)
        for target, soname in ((self.krun, "libkrun.so.2"), (self.firmware, "libkrunfw.so.5")):
            subprocess.run(["ld", "-shared", "-soname", soname, "-o", target, obj], check=True)
            (self.libraries / soname).symlink_to(target.name)
        (self.libraries / "libkrunfw.so").symlink_to("libkrunfw.so.5")

    def git(self, directory, *args):
        return subprocess.run(
            ["git", "-C", directory, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "core.hooksPath=/dev/null", *args],
            check=True, text=True, capture_output=True, env=GIT_ENV,
        )

    def script(self, name, *args, **extra_env):
        return subprocess.run(
            [self.scripts / name, *args], cwd=self.repo, env={**GIT_ENV, **extra_env},
            check=False, text=True, capture_output=True,
        )

    def stamp(self, *args):
        return self.script("stamp-libkrun-provenance.sh", self.libraries, "--platform", "linux-x86_64", *args)

    def check(self, *args):
        return self.script("check-libkrun-provenance.sh", "--platform", "linux-x86_64",
                           "--lib-dir", self.libraries, *args)

    def assert_failed(self, result, phrase):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(phrase, result.stderr)

    def assert_passed(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_stamp_matches_pinned_sources_and_artifact_bytes(self):
        self.assert_passed(self.stamp())
        recorded = dict(
            line.split("=", 1)
            for line in self.stamp_file.read_text(encoding="utf-8").splitlines()
            if not line.startswith("#")
        )
        self.assertEqual(recorded["libkrun"], self.pins["libkrun"])
        self.assertEqual(recorded["libkrunfw"], self.pins["libkrunfw"])
        self.assertEqual(recorded["libkrun_sha256"], hashlib.sha256(self.krun.read_bytes()).hexdigest())
        self.assertEqual(recorded["libkrunfw_sha256"], hashlib.sha256(self.firmware.read_bytes()).hexdigest())
        self.assert_passed(self.check())

    def test_pin_text_alone_does_not_verify_old_libraries(self):
        self.stamp_file.write_text(
            "".join(f"{name}={commit}\n" for name, commit in self.pins.items()), encoding="utf-8"
        )
        self.assert_failed(self.check(), "no byte-bound provenance")
        self.assert_failed(self.stamp("--skip-libkrunfw"), "no byte-bound provenance")

    def test_binary_substitution_is_rejected_and_firmware_reuse_is_scoped(self):
        self.assert_passed(self.stamp())
        with self.krun.open("ab") as library:
            library.write(b"different VMM bytes")
        self.assert_failed(self.check(), "libkrun bytes differ")
        self.assert_passed(self.check("--firmware-only"))
        self.assert_passed(self.stamp("--skip-libkrunfw"))
        self.assert_passed(self.check())
        with self.firmware.open("ab") as library:
            library.write(b"different firmware bytes")
        old_record = self.stamp_file.read_bytes()
        self.assert_failed(self.stamp("--skip-libkrunfw"), "libkrunfw bytes differ")
        self.assertEqual(self.stamp_file.read_bytes(), old_record)

    def test_wrong_pins_and_dirty_source_cannot_be_stamped(self):
        self.assert_passed(self.stamp())
        old_record = self.stamp_file.read_bytes()
        (self.repo / "libkrun" / "source").write_text("changed", encoding="utf-8")
        self.assert_failed(self.stamp(), "tracked source changes")
        self.git(self.repo / "libkrun", "commit", "-qam", "another source")
        self.assert_failed(self.stamp(), "expected Runtime gitlink")
        self.assertEqual(self.stamp_file.read_bytes(), old_record)

    def test_stale_firmware_pin_cannot_be_reused(self):
        self.assert_passed(self.stamp())
        (self.repo / "libkrunfw" / "source").write_text("firmware patch", encoding="utf-8")
        self.git(self.repo / "libkrunfw", "commit", "-qam", "new firmware patch")
        self.git(self.repo, "add", "libkrunfw")
        self.git(self.repo, "commit", "-qm", "pin the patch")
        self.assert_failed(self.stamp("--skip-libkrunfw"), "libkrunfw recorded")
        self.assert_failed(self.check("--firmware-only"), "libkrunfw recorded")

    def test_pointer_and_broken_alias_fail_closed(self):
        self.assert_passed(self.stamp())
        soname = self.libraries / "libkrun.so.2"
        soname.unlink()
        soname.symlink_to(self.firmware.name)
        self.assert_failed(self.check(), "SONAME must resolve to the same library file")
        self.krun.write_text(
            "version https://git-lfs.github.com/spec/v1\noid sha256:" + "a" * 64 + "\nsize 32000\n",
            encoding="utf-8",
        )
        self.assert_failed(self.check(), "Git LFS pointer")

    def test_dist_entrypoints_require_selected_provenance_before_compiling(self):
        result = self.script("build-dist.sh", LIB_DIR=str(self.libraries))
        self.assert_failed(result, "libkrun.provenance")
        self.assertNotIn("Building release binaries", result.stdout)
        self.assert_passed(self.stamp())
        result = self.script("build-dist.sh", LIB_DIR=str(self.libraries))
        self.assertIn("target/agent-rootfs not found", result.stdout)
        self.assertIn("OK    ", result.stdout)

        result = self.script("build-dist-windows.sh", LIB_DIR=str(self.libraries))
        self.assert_failed(result, "no byte-bound provenance for windows-x86_64")
        self.assertNotIn("Cross-compiling", result.stdout)


if __name__ == "__main__":
    unittest.main()
