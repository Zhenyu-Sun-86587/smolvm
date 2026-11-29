# Development

## Prerequisites

- Rust toolchain
- [git-lfs](https://git-lfs.com) (required for library binaries)
- smolvm itself (for cross-compiling the agent — builds inside a `rust:alpine` VM)
- e2fsprogs (for storage template creation; `mkfs.ext4`; on macOS: `brew install e2fsprogs`)
- LLVM (macOS only, for building libkrun: `brew install llvm`)
- [cargo-make](https://github.com/sagiegurari/cargo-make): `cargo install cargo-make`

## Quick Start

We use [`cargo-make`](https://github.com/sagiegurari/cargo-make) to orchestrate build tasks:

```bash
# View all available tasks
cargo make --list-all-steps

# Build and codesign with the hypervisor entitlement (macOS) - binary ready at ./target/release/smolvm
cargo make dev

# Run smolvm with environment variables set up automatically
cargo make smolvm --version
cargo make smolvm machine run --net --image alpine:latest -- echo hello
cargo make smolvm machine ls

# Or run the binary directly with environment variables:
DYLD_LIBRARY_PATH="./lib" SMOLVM_AGENT_ROOTFS="./target/agent-rootfs" ./target/release/smolvm <command>
```

## Building Distribution Packages

```bash
# Build distribution package
cargo make dist

# Build a development package with local libkrun changes from ../libkrun
./scripts/build-dist.sh --with-local-libkrun
```

## Running Tests

```bash
# Run all tests
cargo make test

# Run specific test suites
cargo make test-cli        # CLI tests only
cargo make test-sandbox    # Sandbox tests only
cargo make test-machine    # MicroVM tests only
cargo make test-pack       # Pack tests only
cargo make test-lib        # Unit tests (no VM required)
```

## Agent Rootfs

The agent rootfs resolution order is:
1. `SMOLVM_AGENT_ROOTFS` env var (explicit override)
2. `./target/agent-rootfs` (local development)
3. Platform data directory (`~/.local/share/smolvm/` on Linux, `~/Library/Application Support/smolvm/` on macOS)

```bash
# Build agent for Linux (size-optimized)
cargo make build-agent

# Build agent rootfs
cargo make agent-rootfs

# Rebuild agent and update rootfs
cargo make agent-rebuild
```

## Code Quality

```bash
# Run clippy and fmt checks
cargo make lint

# Auto-fix linting issues
cargo make fix-lints
```

## Other Tasks

```bash
# Install locally from dist package
cargo make install
```

The `cargo make dist` task wraps `scripts/build-dist.sh`; the other scripts are
`scripts/build-agent-rootfs.sh` and `scripts/install-local.sh`.

## Rebuilding Libraries

Standalone distributions check the selected library pair against Runtime's
`libkrun` and `libkrunfw` gitlinks and the SHA-256 digests in
`libkrun.provenance`. The same checks apply to a custom `LIB_DIR`. Development
packages from `--with-local-libkrun` verify the firmware they reuse and can
include work in progress from a local VMM checkout.

- Linux hosts can refresh their own pair with
  [`scripts/build-libkrun-linux.sh`](../scripts/build-libkrun-linux.sh).
- The [Build libkrun workflow](../.github/workflows/build-libkrun.yml) rebuilds
  the pairs for Linux x86-64, Linux ARM64, macOS ARM64 and Windows x86-64.
  It builds fresh firmware by default and checks the host ABI and embedded
  guest init. Extract the Linux artifacts at the checkout root to preserve
  the ELF aliases. Update the bundled library files and their generated
  provenance together. Use `./scripts/check-libkrun-provenance.sh` to check all
  four targets before committing.
- `cargo make build-libkrun` copies a development build into `lib/`. Use the
  pinned source build above to produce a verified full pair for packaging.

The standalone package includes the input provenance and final package
checksums. macOS linking and signing can change the shipped dylib bytes.
Managed Deep Bundles record their verified library bytes in their existing
build record.

## Troubleshooting

**Database lock errors** ("Database already open"):
```bash
pkill -f "smolvm serve"
pkill -f "smolvm-bin machine start"
```

**Hung tests**: Check for stuck VM processes:
```bash
ps aux | grep smolvm
```
