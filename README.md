# Aaru Worker

Standalone Rust worker for Aaru. The current implementation supports pairing,
reconnection and private stdio transport. Check negotiated capabilities before
assigning work.

## Build

Install Rust with rustup. The pinned toolchain and lockfile are part of the repository.

```sh
cargo test --locked
cargo build --release --locked
```

GitHub Actions builds x64 and arm64 binaries for Linux, macOS and Windows.
The Intel Mac job also cross-compiles the Apple Silicon binary and tests.
Only the native test binaries run.
Download the artifact for your platform from the matching commit. After extracting
on Linux or macOS, run `chmod +x aaru-worker`.

## Connect

Run `aaru-worker --server https://your-server.example` and follow the pairing
instructions. Use a private state directory. Never run two workers with the same
identity at once. The `--stdio` interface is reserved for the server launcher.
