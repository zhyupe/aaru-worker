use super::*;
use crate::identity::{absolute_node_path, canonical, contains};
use std::{env, path::Path};

#[cfg(any(windows, target_os = "linux"))]
impl Executor {
    // Existing pipes hold their own verified executable and endpoints. A new
    // proof must not renegotiate the socket or revoke another turn's bindings.
    pub(crate) fn probe_runner(&mut self, id: &str, context: Value) -> Result<(), u16> {
        let config = self.config.clone().ok_or(4008u16)?;
        let kind = context["adapterKind"].as_str().ok_or(4008u16)?.to_owned();
        let key = runner_key(&context, &context["runnerExclusions"]);
        self.tool_proofs.remove(&kind);
        self.tool_proofs.remove(&key);
        let tx = self.tx.clone();
        let mut reply = json!({"type":"probe.runner.result","id":id,"mode":null});
        self.pending_check = Some(
            thread::Builder::new()
                .spawn(move || {
                    let proof = if kind == "codex" {
                        config.codex_proof(context, &mut json!({}))
                    } else {
                        config.adapter_tools(
                            &kind,
                            Some(&context),
                            std::time::Instant::now() + Duration::from_secs(8),
                        )
                    };
                    let mut verified = HashMap::new();
                    if let Some(p) = proof {
                        reply["mode"] = json!(if p.cli { "cli" } else { "mcp" });
                        verified.insert(key, p);
                    }
                    let _ = tx.blocking_send(Event(
                        reply.to_string().into_bytes(),
                        Some("probe.runner.result".into()),
                    ));
                    verified
                })
                .map_err(|_| 4011u16)?,
        );
        Ok(())
    }

    pub(crate) fn local_version(
        &mut self,
        id: &str,
        req: Value,
        binary: String,
    ) -> Result<(), u16> {
        let config = self.config.clone().ok_or(4008u16)?;
        if self.task_slots_full() || self.jobs.contains_key(id) {
            return Err(4008);
        }
        let tx = self.tx.clone();
        let key = id.to_owned();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let thread = thread::Builder::new()
            .spawn(move || {
                let current = || {
                    !stop.load(Ordering::Acquire)
                        && config.current()
                        && config.runner(&req, &req["runnerExclusions"]).as_ref() == Some(&binary)
                };
                let mut reply = json!({"type":"probe.adapter.result","id":key,"available":false});
                if req.get("models").is_some() {
                    let usage =
                        format!("{}-usage", req["adapterKind"].as_str().unwrap_or_default());
                    if current()
                        && let Ok(raw) = crate::native::query(
                            &config.records,
                            Path::new(&binary),
                            std::time::Instant::now() + Duration::from_secs(8),
                            if req["models"] == "usage" {
                                Some(&usage)
                            } else {
                                req["adapterKind"].as_str()
                            },
                            &stop,
                        )
                        && current()
                    {
                        reply["available"] = json!(true);
                        reply["output"] = json!(raw);
                    }
                } else if current()
                    && let Ok(version) = crate::native::version(
                        &config.records,
                        Path::new(&binary),
                        std::time::Instant::now() + Duration::from_secs(5),
                    )
                    && current()
                    && diagnostic(version.as_bytes(), false)
                        .as_deref()
                        .is_ok_and(|s| s == version)
                {
                    reply["available"] = json!(true);
                    reply["version"] = json!(version);
                    reply["resolvedPath"] = json!(binary);
                }
                let _ = tx.blocking_send(Event(reply.to_string().into_bytes(), Some(key)));
            })
            .map_err(|_| 4008u16)?;
        self.jobs.insert(id.to_owned(), Job { cancel, thread });
        Ok(())
    }

    pub(crate) fn legacy_versions(&mut self, mut response: Value) -> Result<(), u16> {
        let config = self.config.clone().ok_or(4008u16)?;
        let tx = self.tx.clone();
        self.pending_check = Some(
            thread::Builder::new()
                .spawn(move || {
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    for kind in ["codex", "claude", "omp"] {
                        if response["inventory"]["capabilities"][kind] != "discovered"
                            || std::time::Instant::now() >= deadline
                            || !config.current()
                        {
                            continue;
                        }
                        let turn = json!({"adapterKind":kind});
                        let Some(binary) = config.runner(&turn, &Value::Null) else {
                            continue;
                        };
                        if let Ok(version) =
                            crate::native::version(&config.records, Path::new(&binary), deadline)
                            && config.current()
                            && config.runner(&turn, &Value::Null).as_ref() == Some(&binary)
                            && diagnostic(version.as_bytes(), false)
                                .as_deref()
                                .is_ok_and(|s| s == version)
                        {
                            response["inventory"]["capabilities"][kind] = json!(version);
                        }
                    }
                    let _ = tx.blocking_send(Event(
                        response.to_string().into_bytes(),
                        Some("probe.result".into()),
                    ));
                    HashMap::new()
                })
                .map_err(|_| 4011u16)?,
        );
        Ok(())
    }
}

fn executable(kind: &str) -> Option<String> {
    let stem = match kind {
        "codex" | "claude" | "omp" => kind,
        "antigravity" => "agy",
        _ => return None,
    };
    Some(format!("{}{}", stem, env::consts::EXE_SUFFIX))
}

fn directories() -> Vec<PathBuf> {
    #[cfg(windows)]
    let mut roots: Vec<_> = ["ProgramFiles", "ProgramFiles(x86)"]
        .iter()
        .filter_map(env::var_os)
        .map(PathBuf::from)
        .collect();
    #[cfg(windows)]
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        roots.push(PathBuf::from(local).join("Programs"))
    }
    #[cfg(unix)]
    let mut roots: Vec<_> = [
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/opt/homebrew/bin",
        "/opt/aaru/bin",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if let Some(home) = env::home_dir() {
        for dir in [".local/bin", ".volta/bin", ".bun/bin"] {
            roots.push(home.join(dir))
        }
        #[cfg(unix)]
        roots.push(home.join(".npm-global/bin"));
    }
    if let Some(path) = env::var_os("PATH") {
        roots.extend(env::split_paths(&path));
    }
    roots.retain(|p| p.is_absolute());
    roots
}

fn matches_name(s: &str, name: &str) -> bool {
    if cfg!(windows) {
        s.eq_ignore_ascii_case(name)
            || name
                .strip_suffix(".exe")
                .is_some_and(|n| n.eq_ignore_ascii_case(s))
    } else {
        s == name
    }
}

fn trusted(path: &Path, name: &str, blocked: &[PathBuf]) -> Option<String> {
    let value = path.to_str()?;
    if !absolute_node_path(value)
        || !path.is_absolute()
        || !matches_name(path.file_name()?.to_str()?, name)
        || (cfg!(windows) && !value.to_ascii_lowercase().ends_with(".exe"))
    {
        return None;
    }
    let real = canonical(path).ok()?;
    if !contains(path, &real)
        || !contains(&real, path)
        || blocked
            .iter()
            .any(|root| contains(root, path) || canonical(root).is_ok_and(|p| contains(&p, &real)))
    {
        return None;
    }
    for ancestor in path.ancestors() {
        let m = ancestor.symlink_metadata().ok()?;
        if m.is_symlink()
            || (if ancestor == path {
                !m.is_file()
            } else {
                !m.is_dir()
            })
        {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if m.uid() != 0 && m.uid() != rustix::process::geteuid().as_raw()
                || m.mode() & 0o022 != 0
            {
                return None;
            }
            if ancestor == path
                && (m.nlink() != 1
                    || rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_err())
            {
                return None;
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if m.file_attributes() & 0x400 != 0 {
                return None;
            }
        }
    }
    #[cfg(windows)]
    if !crate::identity::single_executable(path) {
        return None;
    }
    Some(value.to_owned())
}

impl Config {
    #[cfg(any(windows, target_os = "linux"))]
    pub(super) fn check_codex_tools(
        &self,
        inventory: &mut Value,
        local: Option<Value>,
    ) -> Option<RunnerProof> {
        if (inventory["capabilities"]["codex"] != "discovered"
            && !(self.node_id == "stdio" && local.is_some()))
            || inventory["discovery"]["codex"]["sessionTools"]["managedMcpStdio"] != "unknown"
            || !self.current()
        {
            return None;
        }
        self.codex_proof(
            local.unwrap_or_else(|| json!({"adapterKind":"codex"})),
            &mut inventory["discovery"]["codex"],
        )
    }

    #[cfg(any(windows, target_os = "linux"))]
    fn codex_proof(&self, turn: Value, row: &mut Value) -> Option<RunnerProof> {
        if !self.current() {
            return None;
        }
        let exclusions = &turn["runnerExclusions"];
        let path = self.runner(&turn, exclusions)?;
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return None;
        };
        let result = rt.block_on(crate::native::tool::codex_catalog(Path::new(&path)));
        rt.shutdown_background();
        if self.current() && self.runner(&turn, exclusions).as_ref() == Some(&path) {
            match result {
                Ok(digest) => {
                    row["sessionTools"]["managedMcpStdio"] = Value::from("supported");
                    return Some(RunnerProof {
                        cli: false,
                        binary: path.into(),
                        digest,
                        when: std::time::Instant::now(),
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                    row["sessionTools"]["managedMcpStdio"] = Value::from("unsupported")
                }
                Err(_) => {}
            }
        }
        None
    }
    #[cfg(any(windows, target_os = "linux"))]
    pub(super) fn adapter_tools(
        &self,
        kind: &str,
        local: Option<&Value>,
        deadline: std::time::Instant,
    ) -> Option<RunnerProof> {
        use crate::native::{Stage, query_stage};
        let default = json!({"adapterKind":kind});
        let turn = local.unwrap_or(&default);
        let resolve = || {
            self.runner(turn, &turn["runnerExclusions"])
                .map(PathBuf::from)
        };
        if !self.current() || std::time::Instant::now() >= deadline {
            return None;
        }
        let binary = resolve()?;
        let stage = Stage::new(&self.records, &binary).ok()?;
        let digest = stage.runner_digest().ok()?;
        let help = query_stage(
            stage,
            &self.records,
            &binary,
            deadline.min(std::time::Instant::now() + Duration::from_secs(3)),
            Some(if kind == "antigravity" {
                "acp-init"
            } else {
                "runner-help"
            }),
            &std::sync::atomic::AtomicBool::new(false),
        )
        .ok()?;
        let has = |flag: &str| {
            help.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                .any(|word| word == flag)
        };
        let cli = match kind {
            "claude" | "qoder"
                if has("--strict-mcp-config")
                    && has("--mcp-config")
                    && has("--tools")
                    && has(if kind == "claude" {
                        "--allowedTools"
                    } else {
                        "--allowed-tools"
                    }) =>
            {
                false
            }
            "antigravity"
                if help
                    .lines()
                    .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                    .any(|v| {
                        v["id"] == 1
                            && v["result"]["protocolVersion"] == 1
                            && v["result"]["agentCapabilities"].is_object()
                    }) =>
            {
                false
            }

            "omp" if has("--only-mcp") && has("--mode") => false,
            "omp"
                if cfg!(target_os = "linux")
                    && has("--mode")
                    && has("--tools")
                    && has("bash")
                    && has("--no-mcp") =>
            {
                true
            }
            _ => return None,
        };
        if !self.current() || resolve()? != binary {
            return None;
        }
        Some(RunnerProof {
            binary,
            digest,
            cli,
            when: std::time::Instant::now(),
        })
    }
    pub fn runner(&self, turn: &Value, exclusions: &Value) -> Option<String> {
        if self.policy.allowed_roots.is_empty() {
            return None;
        }
        let kind = turn["adapterKind"].as_str()?;
        let name = if kind == "qoder" && self.node_id == "stdio" {
            format!("qodercli{}", env::consts::EXE_SUFFIX)
        } else {
            executable(kind)?
        };
        let command = turn.get("command").and_then(Value::as_str);
        let blocked = self.exclusions(exclusions)?;
        let resolve = |p: &Path| trusted(p, &name, &blocked);
        if let Some(cmd) = command.filter(|c| !matches_name(c, &name)) {
            return resolve(Path::new(cmd));
        }
        directories().iter().find_map(|d| resolve(&d.join(&name)))
    }

    fn exclusions(&self, exclusions: &Value) -> Option<Vec<PathBuf>> {
        let mut blocked: Vec<PathBuf> = self
            .policy
            .allowed_roots
            .iter()
            .map(PathBuf::from)
            .collect();
        blocked.push(self.records.parent()?.to_owned());
        for raw in exclusions.as_array().into_iter().flatten() {
            let path = PathBuf::from(raw.as_str()?);
            if !path.is_absolute() {
                return None;
            }
            blocked.push(path)
        }
        blocked.push(env::temp_dir());
        for key in ["TMP", "TEMP", "TMPDIR"] {
            if let Some(raw) = env::var_os(key)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
            {
                blocked.push(raw)
            }
        }
        #[cfg(unix)]
        blocked.extend([PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]);
        Some(blocked)
    }
    pub(crate) fn local_terminal(&self, req: &Value, command: &str) -> Option<String> {
        if self.node_id != "stdio"
            || self.policy.scope_mode.as_deref() != Some("agent_bound")
            || self.policy.allowed_roots.is_empty()
        {
            return None;
        }
        let mut blocked = self.exclusions(&req["runnerExclusions"])?;
        for repo in req["plan"]["repos"].as_array().into_iter().flatten() {
            blocked.push(PathBuf::from(repo["sourceDir"].as_str()?));
        }
        let path = Path::new(command);
        if path.is_absolute() {
            return trusted(path, path.file_name()?.to_str()?, &blocked);
        }
        if command.is_empty()
            || !command
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        {
            return None;
        }
        let name = if cfg!(windows) && !command.to_ascii_lowercase().ends_with(".exe") {
            format!("{command}.exe")
        } else {
            command.to_owned()
        };
        directories()
            .iter()
            .find_map(|d| trusted(&d.join(&name), &name, &blocked))
    }

    pub(super) fn interactive(&self, path: &Path, req: &Value) -> Option<String> {
        let mut blocked = self.exclusions(&req["runnerExclusions"])?;
        for repo in req["plan"]["repos"].as_array()? {
            blocked.push(PathBuf::from(repo["sourceDir"].as_str()?));
        }
        let name = path.file_name()?.to_str()?;
        let stem = path.file_stem()?.to_str()?.to_ascii_lowercase();
        if !matches!(
            stem.as_str(),
            "codex" | "claude" | "omp" | "agy" | "qoder" | "qodercli"
        ) {
            return None;
        }
        trusted(path, name, &blocked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runner_names_are_not_shell_commands() {
        assert_eq!(
            executable("antigravity").unwrap(),
            format!("agy{}", env::consts::EXE_SUFFIX)
        );
        assert_eq!(executable("agy"), None);
        assert_eq!(executable("pty"), None);
        assert!(!matches_name("codex --model", "codex"));
        assert!(trusted(Path::new("./codex"), "codex", &[]).is_none());
    }
    #[test]
    fn named_runner_respects_exclusions() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(executable("codex").unwrap());
        std::fs::write(&path, "test").unwrap();
        assert!(
            trusted(
                &path,
                path.file_name().unwrap().to_str().unwrap(),
                &[d.path().to_owned()]
            )
            .is_none()
        );
    }
}
