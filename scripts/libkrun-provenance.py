#!/usr/bin/env python3
"""Record and verify the exact host-library bytes produced from Runtime gitlinks."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent
LIBRARIES = ("libkrun", "libkrunfw")
RECORD = "libkrun.provenance"
TARGETS = {
    "darwin-arm64": ("lib", "libkrun.dylib", "libkrunfw.5.dylib"),
    "linux-x86_64": ("lib/linux-x86_64", "libkrun.so", "libkrunfw.so"),
    "linux-aarch64": ("lib/linux-aarch64", "libkrun.so", "libkrunfw.so"),
    "windows-x86_64": ("lib/windows-x86_64", "krun.dll", "libkrunfw.dll"),
}
GCC_BANNER = re.compile(rb"Linux version [^\x00\r\n#]{0,512}\((?:[A-Za-z0-9_.]+-)*gcc\s")
SHA256 = re.compile(r"[0-9a-f]{64}")


class ProvenanceError(Exception):
    pass


def command(*args, directory=None):
    result = subprocess.run(args, cwd=directory, text=True, capture_output=True, check=False)
    if result.returncode:
        raise ProvenanceError(f"{args[0]} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout.strip()


def pins():
    result = {}
    for line in command("git", "ls-tree", "HEAD", "--", *LIBRARIES, directory=ROOT).splitlines():
        metadata, name = line.split("\t")
        mode, kind, commit = metadata.split()
        if mode != "160000" or kind != "commit":
            raise ProvenanceError(f"{name} is not a Runtime gitlink")
        result[name] = commit
    if set(result) != set(LIBRARIES):
        raise ProvenanceError("Runtime HEAD does not pin both library submodules")
    return result


def require_checkout(name, expected):
    directory = ROOT / name
    if Path(command("git", "rev-parse", "--show-toplevel", directory=directory)).resolve() != directory:
        raise ProvenanceError(f"{name} is not an initialized submodule")
    commit = command("git", "rev-parse", "HEAD", directory=directory)
    if commit != expected:
        raise ProvenanceError(f"{name} checkout is {commit}, expected Runtime gitlink {expected}")
    if command("git", "status", "--porcelain", "--untracked-files=no", directory=directory):
        raise ProvenanceError(f"{name} has tracked source changes; use a clean pinned checkout")


def directory_for(target, override):
    directory = (override or ROOT / TARGETS[target][0]).resolve()
    if not directory.is_dir():
        raise ProvenanceError(f"missing library directory {directory}")
    return directory


def verify_format(file, target):
    description = command("file", "-b", "--", str(file))
    if target.startswith("linux-"):
        arch = {"linux-x86_64": "x86-64", "linux-aarch64": "aarch64"}[target]
        valid = description.startswith("ELF 64-bit LSB shared object, ") and arch in description
    elif target == "darwin-arm64":
        valid = description.startswith("Mach-O 64-bit ") and all(
            text in description for text in ("arm64", "dynamically linked shared library")
        )
    else:
        valid = description.startswith("PE32+ executable (DLL)") and "x86-64" in description
    if not valid:
        raise ProvenanceError(f"{file}: expected a {target} shared library, found {description}")


def artifact_digest(directory, target, name):
    file = directory / TARGETS[target][1 + LIBRARIES.index(name)]
    try:
        resolved = file.resolve(strict=True)
    except (FileNotFoundError, RuntimeError) as error:
        raise ProvenanceError(f"{file}: missing library or broken alias") from error
    if resolved.parent != directory or not resolved.is_file():
        raise ProvenanceError(f"{file}: library must resolve to a regular file in {directory}")
    with resolved.open("rb") as library:
        prefix = library.read(128)
        if prefix.startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise ProvenanceError(f"{file}: Git LFS pointer; hydrate the library bytes")
        verify_format(resolved, target)
        digest = hashlib.sha256(prefix)
        banner = prefix
        has_gcc = name != "libkrunfw" or GCC_BANNER.search(prefix) is not None
        for chunk in iter(lambda: library.read(1024 * 1024), b""):
            digest.update(chunk)
            if not has_gcc:
                has_gcc = GCC_BANNER.search(banner + chunk) is not None
                banner = chunk[-1024:]
        if not has_gcc:
            raise ProvenanceError(f"{file}: no GCC-built guest kernel banner")
    if target.startswith("linux-"):
        dynamic = command("readelf", "-W", "-d", str(resolved))
        soname = re.search(r"\(SONAME\).*\[([^/\]]+)\]", dynamic)
        if not soname or (directory / soname[1]).resolve() != resolved:
            raise ProvenanceError(f"{file}: SONAME must resolve to the same library file")
        if name == "libkrun" and re.search(r"\(NEEDED\).*\[libvirglrenderer\.so(?:[.\w]*)\]", dynamic):
            raise ProvenanceError(f"{file}: hard libvirglrenderer dependency")
    return digest.hexdigest()


def read_record(directory):
    values = {}
    path = directory / RECORD
    if path.is_symlink() or not path.is_file():
        raise ProvenanceError(f"{path}: missing or non-regular provenance file")
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not value or key in values:
            raise ProvenanceError(f"{path}: invalid provenance record")
        values[key] = value
    return values


def verify(directory, target, expected, names):
    values = read_record(directory)
    for name in names:
        if values.get(name) != expected[name]:
            raise ProvenanceError(
                f"{directory}: {name} recorded {values.get(name, 'no commit')}, "
                f"but Runtime pins {expected[name]}"
            )
    fields = {"platform", *LIBRARIES, *(name + "_sha256" for name in LIBRARIES)}
    if values.keys() != fields or values.get("platform") != target:
        raise ProvenanceError(f"{directory}: no byte-bound provenance for {target}")
    for name in names:
        value = values[f"{name}_sha256"]
        if not SHA256.fullmatch(value) or value != artifact_digest(directory, target, name):
            raise ProvenanceError(f"{directory}: {name} bytes differ from recorded SHA-256")
    print(f"OK    {directory} ({target})")
    return values


def stamp(directory, target, expected, skip_firmware):
    require_checkout("libkrun", expected["libkrun"])
    if skip_firmware:
        firmware = verify(directory, target, expected, ("libkrunfw",))["libkrunfw_sha256"]
    else:
        require_checkout("libkrunfw", expected["libkrunfw"])
        firmware = artifact_digest(directory, target, "libkrunfw")
    krun = artifact_digest(directory, target, "libkrun")
    output = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False)
    path = Path(output.name)
    try:
        with output:
            output.write(
                "# Generated by scripts/stamp-libkrun-provenance.sh\n"
                f"platform={target}\nlibkrun={expected['libkrun']}\n"
                f"libkrunfw={expected['libkrunfw']}\n"
                f"libkrun_sha256={krun}\nlibkrunfw_sha256={firmware}\n"
            )
        os.chmod(path, 0o644)
        path.replace(directory / RECORD)
    finally:
        path.unlink(missing_ok=True)
    print(f"stamped {directory / RECORD} ({target})")


def infer_target(library_dir):
    path = library_dir.resolve()
    for target, (default_dir, _, _) in TARGETS.items():
        if path == ROOT / default_dir:
            return target
    raise ProvenanceError("--platform is required for a nondefault library directory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check_parser = commands.add_parser("check")
    check_parser.add_argument("--platform", choices=TARGETS)
    check_parser.add_argument("--lib-dir", type=Path)
    check_parser.add_argument("--firmware-only", action="store_true")
    stamp_parser = commands.add_parser("stamp")
    stamp_parser.add_argument("lib_dir", type=Path)
    stamp_parser.add_argument("--platform", choices=TARGETS)
    stamp_parser.add_argument("--skip-libkrunfw", action="store_true")
    args = parser.parse_args()

    try:
        expected = pins()
        if args.command == "stamp":
            target = args.platform or infer_target(args.lib_dir)
            stamp(directory_for(target, args.lib_dir), target, expected, args.skip_libkrunfw)
            return 0
        if not args.platform and (args.lib_dir is not None or args.firmware_only):
            parser.error("--lib-dir and --firmware-only require --platform")
        failed = False
        names = ("libkrunfw",) if args.firmware_only else LIBRARIES
        for target in (args.platform,) if args.platform else TARGETS:
            try:
                verify(directory_for(target, args.lib_dir), target, expected, names)
            except (OSError, UnicodeError, ProvenanceError) as error:
                failed = True
                print(f"FAIL  {target}: {error}", file=sys.stderr)
        if not failed:
            return 0
    except (OSError, UnicodeError, ProvenanceError) as error:
        print(f"FAIL  {error}", file=sys.stderr)

    print("Rebuild the libraries from the pinned sources. See scripts/build-libkrun-linux.sh"
          " or .github/workflows/build-libkrun.yml.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
