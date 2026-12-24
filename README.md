# Aaru Worker

Standalone Rust worker for Aaru. Windows and Linux support opt-in session execution over
WebSocket and private stdio. Other platforms remain connect-only.

## Build

Install Rust with rustup. The pinned toolchain and lockfile are part of the repository.

```sh
cargo test --locked
cargo build --release --locked
```

GitHub Actions builds x64 and arm64 binaries for Linux, macOS and Windows.
Both macOS targets are cross-compiled on Linux with cargo-zigbuild.
CI only builds binaries. Run tests locally with the command above.
Download the artifact for your platform from the matching commit. After extracting
on Linux or macOS, run `chmod +x aaru-worker`.

## Connect

Run `aaru-worker --server https://your-server.example` and follow the pairing
instructions. Use a private state directory. Never run two workers with the same
identity at once. The `--stdio` interface is reserved for the server launcher.

## Enable session execution

Create a private policy file outside the workspace. For example, to allow
project `p` to use a locally installed OMP executable on Linux, use

```json
{
  "projectIds": ["p"],
  "taskIds": [],
  "profileIds": [],
  "allowedRoots": ["/srv/aaru-work"],
  "pinnedRunners": {"omp": "/opt/bin/omp"}
}
```

Start with `aaru-worker --server https://your-server.example --policy /etc/aaru/worker.json`.
For the private launcher set `AARU_WORKER_POLICY` to the file path and use
`aaru-worker --stdio`. Restart after changing policy. Without an explicit pin,
execution stays disabled. The policy and resolved runner paths are reported
to the paired server. Use a dedicated unprivileged account, private
`AARU_HOME` and trusted binaries and parent directories outside all allowed
roots. The runner inherits the Worker account and environment. Only authorize
trusted projects for write access, especially when using OMP with its tools.

* Pin native executables named `omp`, `codex` or `claude` (with `.exe` on
  Windows). A supplied command must equal the pin. The Worker constructs
  arguments and writes prompt data to stdin without invoking a shell.
* Provision the existing directory under an allowed root, ending in
  `tasks/<taskId>` or `.aaru/triage/<projectId>` for read-only triage.
  The policy must allow the project, task or profile, or explicitly use
  `scopeMode: "agent_bound"`. No checkout, reset or vendor resume occurs.
  OMP uses RPC with fresh storage in
  `logs/omp-sessions/<sessionId>/<launch UUID>`. The initial metadata request
  never gates prompt delivery. Read-only OMP gets only the read tool with
  extensions, LSP and PTY disabled.
* Use `probe`, `probe.adapter`, `task.stat`, legacy `session.run` and
  `session.cancel` (request ID). Reassemble `session.line` fragments with
  `more: true` through the next complete line, up to 16 MiB. `session.done`
  reports process exit. Up to eight requests run concurrently.
* No managed turn receipts, OMP recovery store, quota, Git hooks, repository
  provisioning, additional bindings or file transfers are advertised. Jobs
  requiring these extensions, including writes to bound repositories, need a
  Worker supporting them. Do not strip bindings to force legacy dispatch.

Session records live in `$AARU_HOME/workers/<origin hash>.sessions` (default
home `~/.aaru`, separate namespace for stdio). Each project/task hash and
session UUID has a stable lock and a transient JSON PID file. Before launch
the Worker silently checks unlocked records for that task. Windows closes a
kill-on-close Job Object on exit. Linux uses process groups and a parent-death
signal. Crash recovery requires Linux pidfd support and readable procfs.
Only members of the recorded group with the original launch token are
signalled through pidfds. Detached or unidentifiable processes are outside
this recovery mechanism. Never remove lock files while Workers are active.
