use super::*;
use crate::identity::{absolute_node_path, canonical, contains};
use std::path::Path;

fn read_only(req: &Value) -> bool {
    req["turn"]["writeMode"] != "write"
}

#[test]
fn task_drafts_do_not_require_a_repository_edit() {
    for adapter in ["omp", "codex", "claude", "qoder", "antigravity"] {
        let mut req =
            serde_json::json!({"mode":"pipe","turn":{"adapterKind":adapter,"writeMode":"write"}});
        assert!(!read_only(&req));
        req["turn"]["writeMode"] = "readonly".into();
        assert!(read_only(&req));
    }
}

impl Config {
    pub(crate) fn authorize_scope(&self, plan: &Value) -> Option<()> {
        let scope = &plan["scope"];
        let policy = &self.policy;
        let task = scope["taskId"].as_str()?;
        let project = scope["projectId"].as_str()?;
        let profile = scope["profileId"].as_str()?;
        if policy.scope_mode.as_deref() != Some("agent_bound")
            && !policy.task_ids.iter().any(|s| s == task)
            && !policy.project_ids.iter().any(|s| s == project)
            && !policy.profile_ids.iter().any(|s| s == profile)
        {
            return None;
        }
        Some(())
    }

    pub fn directory(&self, plan: &Value) -> Option<PathBuf> {
        self.authorize_scope(plan)?;
        let policy = &self.policy;
        let scope = &plan["scope"];
        let task = scope["taskId"].as_str()?;
        let project = scope["projectId"].as_str()?;
        let dir = plan["workspaceDir"].as_str()?;
        let path = Path::new(dir);
        let suffix = if plan["kind"] == "triage" {
            Path::new(".aaru").join("triage").join(project)
        } else {
            Path::new("tasks").join(task)
        };
        if !absolute_node_path(dir)
            || !path.is_absolute()
            || !path.ends_with(suffix)
            || !policy
                .allowed_roots
                .iter()
                .any(|r| contains(Path::new(r), path))
        {
            return None;
        }
        Some(path.into())
    }

    pub fn status(&self, plan: &Value) -> &'static str {
        let Some(path) = self.directory(plan) else {
            return "denied";
        };
        match identity::workspace(&path, &mut Command::new("")) {
            Ok(_) => "exists",
            Err(e) if e.kind() == io::ErrorKind::NotFound => "missing",
            Err(_) => "denied",
        }
    }

    // The private Server binds an existing checkout, not permission to prepare
    // a new one outside policy. checkout() verifies its common Git dir and branch.
    pub(super) fn local_worktree(&self, plan: &Value, repo: &Value) -> bool {
        if !self.local_worktrees
            || plan["kind"] == "triage"
            || repo["read"] == true
            || repo.get("standalone").is_some()
        {
            return false;
        }
        let (Some(work), Some(slug)) = (self.directory(plan), repo["repoSlug"].as_str()) else {
            return false;
        };
        let tree = work.join("repos").join(slug);
        tree.is_dir() && canonical(&tree).is_ok_and(|real| real == tree)
    }

    pub(super) fn authorize_turn_sources(&self, plan: &Value) -> Option<()> {
        for repo in plan["repos"].as_array()? {
            let source = Path::new(repo["sourceDir"].as_str()?);
            let allowed = self
                .policy
                .allowed_roots
                .iter()
                .any(|root| source.starts_with(root));
            if !source.is_absolute()
                || (!allowed && !self.local_worktree(plan, repo))
                || canonical(source).ok()? != source
            {
                return None;
            }
        }
        Some(())
    }

    pub(super) fn invocation(&self, req: &Value) -> Option<(Command, String, PathBuf)> {
        let plan = &req["plan"];
        let turn = &req["turn"];
        let dir = self.directory(plan)?;
        let acp = turn["adapterKind"] == "antigravity"
            && req["mode"] == "pipe"
            && req["type"] == "exec.start"
            && plan["kind"] != "triage";
        let qoder = turn["adapterKind"] == "qoder"
            && self.node_id == "stdio"
            && req["type"] == "exec.start"
            && req["mode"] == "pipe"
            && plan["kind"] != "triage";
        if !acp
            && !qoder
            && !matches!(
                turn["adapterKind"].as_str(),
                Some("omp" | "codex" | "claude")
            )
        {
            return None;
        }
        let bin = self.runner(turn, &req["runnerExclusions"])?;
        // A repository edit describes checkout preparation, not access to task drafts.
        let readonly = read_only(req);
        if (!readonly && plan["kind"] == "triage")
            || (req.get("additional").is_some() && (readonly || plan["kind"] == "triage"))
        {
            return None;
        }
        self.authorize_turn_sources(plan)?;
        let mut cmd = Command::new(bin);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        aaru_worker::strip_management_env(&mut cmd);
        if qoder {
            let tools = if readonly {
                "Read,Glob,Grep"
            } else {
                "Read,Glob,Grep,Edit,Write"
            };
            cmd.args([
                "-p",
                "-o",
                "stream-json",
                "-w",
                ".",
                "--include-partial-messages",
                "--tools",
                tools,
                "--allowed-tools",
                tools,
                "--permission-mode",
                "dont_ask",
                "--strict-mcp-config",
                "--settings",
                r#"{"disableAllHooks":true}"#,
            ]);
            if let Some(model) = turn["model"].as_str() {
                cmd.args(["--model", model]);
            }
            return Some((cmd, String::new(), dir));
        }
        if acp {
            cmd.args([
                "acp",
                "--disable-telemetry",
                "--include-default-customizations=false",
            ]);
            return Some((cmd, String::new(), dir));
        }
        let prompt = req["prompt"].as_str()?;
        let speed = turn["speed"].as_str();
        // Work turns always start from the current workspace. Triage IDs are checked before spawn.
        let input = if turn["adapterKind"] == "codex" {
            cmd.args(["exec", "--json", "--skip-git-repo-check", "--ignore-rules"]);
            for feature in [
                "hooks",
                "plugins",
                "shell_tool",
                "unified_exec",
                "apps",
                "computer_use",
                "browser_use",
                "remote_plugin",
                "multi_agent",
                "code_mode",
            ] {
                if readonly || !matches!(feature, "shell_tool" | "unified_exec") {
                    cmd.args(["--disable", feature]);
                }
            }
            for setting in [
                "mcp_servers={}",
                r#"web_search="disabled""#,
                if readonly {
                    r#"sandbox_mode="read-only""#
                } else {
                    r#"sandbox_mode="danger-full-access""#
                },
                r#"approval_policy="never""#,
            ] {
                cmd.args(["-c", setting]);
            }
            if let Some(tier) = speed {
                let tier = if tier == "standard" { "default" } else { tier };
                cmd.arg("-c").arg(format!(r#"service_tier="{tier}""#));
            }
            prompt.to_owned()
        } else if turn["adapterKind"] == "omp" {
            cmd.args(["--mode", "rpc"]);
            if let Some(tier) = speed {
                cmd.args([
                    "--service-tier",
                    match tier {
                        "standard" => "default",
                        "fast" => "priority",
                        other => other,
                    },
                ]);
            }
            if readonly {
                cmd.args(["--tools", "read", "--no-extensions", "--no-lsp", "--no-pty"]);
            }
            // Legacy RPC metadata and prompt are pipelined. Never wait for a
            // snapshot or inspect history before submitting the new prompt.
            format!(
                "{}\n{}\n",
                json!({"id":"get_state","type":"get_state"}),
                json!({"id":"prompt","type":"prompt","message":prompt})
            )
        } else {
            let tools = if readonly {
                "Read,Glob,Grep"
            } else {
                "Read,Glob,Grep,Edit,Write"
            };
            let mut settings = json!({"disableAllHooks":true});
            if let Some(speed) = speed {
                settings["fastMode"] = json!(speed == "fast");
            }
            cmd.args([
                "-p",
                "--verbose",
                "--output-format",
                "stream-json",
                "--input-format",
                "stream-json",
                "--include-partial-messages",
                "--tools",
                tools,
                "--allowedTools",
                tools,
                "--permission-mode",
                "dontAsk",
                "--strict-mcp-config",
                "--mcp-config",
                r#"{"mcpServers":{}}"#,
                "--disable-slash-commands",
                "--settings",
            ])
            .arg(settings.to_string());
            format!(
                "{}\n",
                json!({"type":"user","message":{"role":"user","content":[{"type":"text","text":prompt}]}})
            )
        };
        if let Some(model) = turn["model"].as_str() {
            cmd.args(["--model", model]);
        }
        if turn["adapterKind"] == "codex" {
            cmd.arg("-C").arg(&dir);
            if plan["kind"] == "triage"
                && self.history.is_some()
                && let Some(id) = turn["vendorSessionId"].as_str()
            {
                cmd.args(["resume", id]);
            }
            cmd.arg("-");
        }
        Some((cmd, input, dir))
    }
}
