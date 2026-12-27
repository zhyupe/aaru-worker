use super::*;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

const LIMIT: usize = 32 * 1024 * 1024;
fn check(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}
fn roots(kind: &str) -> &'static [&'static str] {
    match kind {
        "codex" => &["sessions", ".codex/sessions"],
        "claude" => &[".claude/projects"],
        "omp" => &["logs/omp-sessions"],
        "qoder" => &[
            ".qoder/projects",
            ".qoder/sessions",
            ".qodercli/sessions",
            ".qodercli/projects",
        ],
        "antigravity" => &[
            ".gemini/antigravity/conversations",
            ".gemini/antigravity-cli/conversations",
            ".agy/conversations",
        ],
        _ => &[],
    }
}
fn allowed(kind: &str, path: &str) -> bool {
    path.len() <= 1024
        && path.split('/').count() <= 14
        && roots(kind)
            .iter()
            .any(|root| path.strip_prefix(root).is_some_and(|p| p.starts_with('/')))
        && path.split('/').all(|p| {
            !p.is_empty()
                && p != "."
                && p != ".."
                && !p.ends_with([' ', '.'])
                && !p.contains(['\\', ':'])
                && !p.chars().any(char::is_control)
        })
        && (path.ends_with(".jsonl") || path.ends_with(".json"))
        && !matches!(
            path.rsplit('/').next(),
            Some("settings.json" | "auth.json" | "config.json" | "credentials.json" | "mcp.json")
        )
}
// Never accept a caller-selected archive or scan arbitrary directories.
// Old local CLIs wrote JSON transcripts under the service account. Require
// both the native conversation id and the original task cwd in the header.
fn verify_native(req: &Value, kind: &str, vendor: &str) -> io::Result<()> {
    let cwd = PathBuf::from(
        req["plan"]["workspaceDir"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?,
    );
    let sid = req["sessionId"]
        .as_str()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let user = std::env::home_dir().ok_or(io::ErrorKind::NotFound)?;
    let mut pending = Vec::new();
    if kind == "omp" {
        pending.push((
            cwd.join("logs").join(format!("{sid}.omp-session")),
            "logs/omp-sessions".to_owned(),
            0,
        ));
    } else {
        for root in roots(kind) {
            if *root != "sessions" {
                let path = if kind == "codex" {
                    std::env::var_os("CODEX_HOME")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| user.join(".codex"))
                        .join("sessions")
                } else {
                    user.join(root)
                };
                pending.push((path, root.to_string(), 0));
            }
        }
    }
    let mut budget = 50000;
    let mut found = false;

    while let Some((dir, rel, depth)) = pending.pop() {
        if !dir.try_exists()? {
            continue;
        }
        check(depth < 12 && identity::canonical(&dir)? == dir && dir.symlink_metadata()?.is_dir())?;
        for entry in fs::read_dir(dir)? {
            check(budget > 0)?;
            budget -= 1;
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| io::ErrorKind::InvalidData)?;
            let path = entry.path();
            let relative = format!("{rel}/{name}");
            if entry.file_type()?.is_dir() {
                pending.push((path, relative, depth + 1));
                continue;
            }
            if !entry.file_type()?.is_file() || !allowed(kind, &relative) || !name.contains(vendor)
            {
                continue;
            }
            check(identity::canonical(&path)? == path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                check(path.symlink_metadata()?.uid() == rustix::process::geteuid().as_raw())?;
            }
            let text = identity::read_transcript(&path, LIMIT as u64)?;
            let header: Value = if name.ends_with(".jsonl") {
                let mut lines = text.lines();
                let first: Value = serde_json::from_str(lines.next().unwrap_or(""))?;
                // OMP can reserve the first line for a mutable title. Only the
                // immediately following session header can establish identity.
                if kind == "omp" && first["type"] == "title" {
                    let session: Value = serde_json::from_str(lines.next().unwrap_or(""))?;
                    check(session["type"] == "session")?;
                    session
                } else {
                    first
                }
            } else {
                serde_json::from_str(&text)?
            };
            let meta = if kind == "codex" {
                check(header["type"] == "session_meta")?;
                &header["payload"]
            } else {
                &header
            };
            let id = meta["sessionId"]
                .as_str()
                .or_else(|| meta["conversationId"].as_str())
                .or_else(|| meta["id"].as_str())
                .ok_or(io::ErrorKind::InvalidData)?;
            check(
                meta["cwd"].as_str().is_some_and(|p| Path::new(p) == cwd) && id == vendor && !found,
            )?;
            found = true;
        }
    }
    if found {
        Ok(())
    } else {
        Err(io::ErrorKind::NotFound.into())
    }
}

pub(super) struct History {
    pub fresh: bool,
    pub scope: String,
    pub task: String,
}
impl History {
    pub fn open(
        cfg: &Config,
        req: &Value,
        stage: &crate::native::Stage,
        args: &mut Vec<String>,
    ) -> io::Result<Option<Self>> {
        let Some(history) = req.get("history") else {
            return Ok(None);
        };
        let plan = &req["plan"];
        let kind = req["turn"]["adapterKind"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidData)?;
        check(!roots(kind).is_empty() && req["turn"].get("vendorSessionId").is_none())?;

        let scope = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&(
                &plan["scope"],
                &plan["workspaceDir"],
                &req["sessionId"],
                kind,
                &history["profile"],
                stage.runner_digest()?
            ))?)
        );
        let task = plan["scope"]["taskId"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidData)?
            .to_owned();
        if let Some(vendor) = history["vendor"].as_str() {
            let bytes = cfg.coordinator()?.native_snapshot(
                &cfg.records,
                &cfg.node_id,
                req["sessionId"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidInput)?,
                history["previous"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidInput)?,
                &scope,
            )?;
            // Old disposable archives never establish a native conversation.
            if bytes != b"native-v1" || verify_native(req, kind, vendor).is_err() {
                return Ok(Some(Self {
                    scope,
                    task,
                    fresh: true,
                }));
            }
            if matches!(kind, "codex" | "omp" | "claude") {
                check(Uuid::try_parse(vendor).is_ok())?;
            }
            match kind {
                "codex" => {
                    let at = args
                        .len()
                        .checked_sub(1)
                        .ok_or(io::ErrorKind::InvalidInput)?;
                    args.splice(at..at, ["resume".to_owned(), vendor.to_owned()]);
                }
                "omp" => args.extend(["--session".to_owned(), vendor.to_owned()]),
                "qoder" | "claude" => args.extend(["--resume".to_owned(), vendor.to_owned()]),
                "antigravity" => {} // ACP session/load is sent by the Server adapter.
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            }
        }
        Ok(Some(Self {
            scope,
            task,
            fresh: false,
        }))
    }
}

#[test]
fn omp_history_requires_matching_task_directory_and_id() {
    let root = tempfile::tempdir().unwrap();
    let cwd = identity::canonical(root.path()).unwrap();
    let sid = Uuid::new_v4().to_string();
    let vendor = Uuid::new_v4().to_string();
    let req = json!({"sessionId":sid,"plan":{"workspaceDir":cwd}});
    let dir = cwd.join("logs").join(format!("{sid}.omp-session"));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("session-{vendor}.jsonl"));
    assert!(verify_native(&req, "omp", &vendor).is_err());
    fs::write(&path, json!({"id":vendor,"cwd":cwd}).to_string()).unwrap();
    verify_native(&req, "omp", &vendor).unwrap();
    let title = json!({"type":"title","v":1,"title":"test","pad":"   "});
    let session = json!({"type":"session","version":3,"id":vendor,"cwd":cwd});
    fs::write(
        &path,
        format!("{title}\n{session}\n{{\"type\":\"message\"}}\n"),
    )
    .unwrap();
    verify_native(&req, "omp", &vendor).unwrap();
    for other in [
        json!({"type":"session","id":vendor,"cwd":dir}),
        json!({"type":"session","id":sid,"cwd":cwd}),
        json!({"type":"message","id":vendor,"cwd":cwd}),
        title.clone(),
    ] {
        fs::write(&path, format!("{title}\n{other}\n{session}\n")).unwrap();
        assert!(verify_native(&req, "omp", &vendor).is_err());
    }
    fs::write(&path, title.to_string()).unwrap();
    assert!(verify_native(&req, "omp", &vendor).is_err());
    fs::write(&path, json!({"id":vendor,"cwd":dir}).to_string()).unwrap();
    assert!(verify_native(&req, "omp", &vendor).is_err());
}
