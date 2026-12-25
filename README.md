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
  Remote refresh, additional bindings, supervised merge and ACP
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
## Isolated v2 executions

Offer `executionVersions: [2]` with `readViewVersions: [1]` and
`fileEditVersions: [1]`. Require the corresponding response versions, a
node coordinator and verified isolation before dispatch. The optional
`edit` object names one existing file by `repoSlug` and `path`. It must
be visible in the matching input, in a writable registered worktree.
Snapshots stay read-only. Edits remain private until successful exit and
process-tree cleanup. A changed baseline prevents publication. Keep the
original request ID for reconciliation after disconnect.

### Isolated ACP sessions

When both parties negotiate `acpPipeVersions: [1]` and read views, a new
read-only work turn can launch the fixed `agy acp` command. Pin the
executable as `antigravity` in pinned policies. The Server runs the same
ACP adapter over stdio and WebSocket, using the private working directory
reported at startup. This capability does not authorize triage, writes,
session restoration, or additional command arguments.

### Owner-managed terminals

The Worker accepts a separate `terminalVersions: [1]` offer. The probe
reports platform support for a working ConPTY or Linux PTY within an
isolated process tree with protected writes and resource coordination.
Starting a terminal also requires an owner grant in `<state>/workers/terminal.json`.
A missing or mismatched grant returns 403 RUNNER_NOT_AUTHORIZED. An
authorized request without platform support returns 409 WORKER_CAPABILITY_UNAVAILABLE.
The state directory is the configured stdio state or the remote Worker's
Aaru home. Keep the file outside task roots with owner-only permissions
(mode 0600 on Linux). It contains an array of objects with these fields.

| Field | Meaning |
| --- | --- |
| `id` | Unique template name chosen by the owner |
| `nodeId` | Paired node UUID or `stdio` for local execution |
| `projectId`, `taskId`, `profileId` | Exact scope for this template |
| `repoSlug`, `path` | Single authorized edit relative to the selected repository |
| `binary`, `sha256` | Absolute trusted executable and lowercase SHA-256 of its bytes |
| `args` | Fixed array of literal arguments, at most 64, without credentials |

Only the known interactive program names codex, claude, omp, agy, qoder
and qodercli are recognized. On Windows use the .exe suffix. The private
runtime copies the executable, so it must work independently of its source
directory. The Worker supplies a fixed isolated environment. The panel
sends only `templateId`, `writeMode: "write"`, `cols` and `rows` in the
turn descriptor, with `mode: "pty"`. Sizes range from 1 through 500.
Resize and input share the same sequence. Output is a merged byte stream
and may contain partial UTF-8 characters and ANSI codes. Treat it as data.
Changing the owner file revokes running terminal grants. Re-probe after
an owner configuration change.

The offline checks `--self-test-file-view` and `--self-test-pty` exercise
the platform backend using temporary files and the Worker itself.
