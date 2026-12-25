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
`aaru-worker --stdio`. Restart after changing policy. Explicit policies require pins unless they use
`scopeMode: "agent_bound"`. Alternatively use `--home <workspace-root>` to
allow profile-bound tasks with trusted executable discovery. Setting an
explicit pin table disables discovery even for missing entries. The policy and resolved runner paths are reported
to the paired server. Use a dedicated unprivileged account, private
`AARU_HOME` and trusted binaries and parent directories outside all allowed
roots. The runner inherits the Worker account and environment. Only authorize
trusted projects for write access, especially when using OMP with its tools.

* Pin native executables named `omp`, `codex` or `claude` (with `.exe` on
  Windows). A supplied command must equal the pin. The Worker constructs
  arguments and writes prompt data to stdin without invoking a shell.
* Use a workspace directory under an allowed root, ending in
  `tasks/<taskId>` or `.aaru/triage/<projectId>` for read-only triage.
  The policy must allow the project, task or profile, or explicitly use
  `scopeMode: "agent_bound"`. New task checkouts use the task branch.
  Existing checkouts must match the source and branch. The Worker does not
  reset the worktree or resume vendor sessions.
  OMP uses RPC with fresh storage in
  `logs/omp-sessions/<sessionId>/<launch UUID>`. The initial metadata request
  never gates prompt delivery. Read-only OMP gets only the read tool with
  extensions, LSP and PTY disabled.
* Use `probe`, `probe.adapter`, `task.stat`, legacy `session.run` and
  `session.cancel` (request ID). Reassemble `session.line` fragments with
  `more: true` through the next complete line, up to 16 MiB. `session.done`
  reports process exit. Up to eight requests run concurrently.
* With an owner policy, probe for managed turns v1. A launch reservation is
  persisted by turn ID. A duplicate is refused even after reconnect. Never
  retry a turn with uncertain dispatch using a different ID. The Worker
  reports dispatch, lines and exit separately. OMP quota probes use a
  bounded read of the redacted usage report.
* File transfers support scratch and artifact paths, scoped repository
  reads and upload replay with identical bytes. Repository preparation
  supports existing local sources, task worktrees and detached read snapshots.
  Remote refresh, additional bindings, supervised merge, cleanup and ACP
  execution remain unavailable. Do not remove fields to bypass a denial.

Session records live in `$AARU_HOME/workers/<origin hash>.sessions` (default
home `~/.aaru`, separate namespace for stdio). Each project/task hash and
session UUID has a stable lock and a transient JSON PID file. Before launch
the Worker silently checks unlocked records for that task. Windows closes a
kill-on-close Job Object on exit. Linux uses process groups and a parent-death
signal. Crash recovery requires Linux pidfd support and readable procfs.
Only members of the recorded group with the original launch token are
signalled through pidfds. Detached or unidentifiable processes are outside
this recovery mechanism. Never remove lock files while Workers are active.
