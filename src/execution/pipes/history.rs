//! Only native conversation data survives the disposable view. Never persist
//! the whole home, credentials, launch settings, extensions, or shell files.
use super::*;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::{collections::BTreeMap, fs};

type Archive = BTreeMap<String, String>;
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
fn import_local(req: &Value, kind: &str, vendor: &str) -> io::Result<(Archive, String)> {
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
                pending.push((user.join(root), root.to_string(), 0));
            }
        }
    }
    let mut budget = 50000;
    let mut found = None;
    let requested = PathBuf::from(vendor);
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
            if !entry.file_type()?.is_file()
                || !allowed(kind, &relative)
                || !(if kind == "omp" && requested.is_absolute() {
                    path == requested
                } else {
                    name.contains(vendor)
                })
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
            let header: Value = serde_json::from_str(if name.ends_with(".jsonl") {
                text.lines().next().unwrap_or("")
            } else {
                &text
            })?;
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
                meta["cwd"].as_str().is_some_and(|p| Path::new(p) == cwd)
                    && (id == vendor
                        || (kind == "omp"
                            && path == requested
                            && name.ends_with(&format!("{id}.jsonl"))))
                    && found.is_none(),
            )?;
            let id = id.to_owned();
            let relative = if cfg!(windows) && kind == "codex" {
                relative
                    .strip_prefix(".codex/")
                    .ok_or(io::ErrorKind::InvalidData)?
                    .to_owned()
            } else {
                relative
            };
            found = Some((BTreeMap::from([(relative, text)]), id));
        }
    }
    found.ok_or(io::ErrorKind::NotFound.into())
}

pub(super) struct History {
    pub scope: String,
    pub task: String,
    home: PathBuf,
    kind: String,
}
impl History {
    pub fn open(
        cfg: &Config,
        req: &Value,
        stage: &crate::isolation::Stage,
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
        let home = identity::canonical(&stage.history_home()?)?;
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
            let (archive, vendor) = if history["importLocal"] == true {
                check(cfg.node_id == "stdio" && history.get("previous").is_none())?;
                import_local(req, kind, vendor)?
            } else {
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
                (
                    serde_json::from_slice::<Archive>(&bytes)?,
                    vendor.to_owned(),
                )
            };
            let vendor = vendor.as_str();
            if matches!(kind, "codex" | "omp" | "claude") {
                check(Uuid::try_parse(vendor).is_ok())?;
            }
            check(!archive.is_empty() && archive.len() <= 512)?;
            for (path, contents) in archive {
                check(allowed(kind, &path))?;
                let dest = home.join(path);
                fs::create_dir_all(dest.parent().ok_or(io::ErrorKind::InvalidData)?)?;
                let mut file = fs::File::create_new(dest)?;
                std::io::Write::write_all(&mut file, contents.as_bytes())?;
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
            home,
            kind: kind.to_owned(),
        }))
    }
    pub fn capture(&self) -> io::Result<Vec<u8>> {
        let mut archive = Archive::new();
        let mut remaining = LIMIT;
        let mut pending: Vec<_> = roots(&self.kind)
            .iter()
            .map(|s| self.home.join(s))
            .collect();
        let mut visited = 0;
        while let Some(dir) = pending.pop() {
            if !dir.try_exists()? {
                continue;
            }
            check(identity::canonical(&dir)? == dir)?;
            let _pin = identity::workspace(&dir, &mut std::process::Command::new(""))?;
            for entry in fs::read_dir(&dir)? {
                visited += 1;
                check(visited <= 2048)?;
                let entry = entry?;
                let target = entry.path();
                let relative = target
                    .strip_prefix(&self.home)
                    .map_err(io::Error::other)?
                    .to_str()
                    .ok_or(io::ErrorKind::InvalidData)?
                    .replace('\\', "/");
                let ty = entry.file_type()?;
                check(ty.is_file() || ty.is_dir())?;
                if ty.is_dir() {
                    check(relative.len() <= 1024 && relative.split('/').count() < 14)?;
                    pending.push(target);
                } else if allowed(&self.kind, &relative) {
                    check(archive.len() < 512 && identity::canonical(&target)? == target)?;
                    let content = identity::read_transcript(&target, remaining as u64)?;
                    remaining = remaining
                        .checked_sub(content.len())
                        .ok_or(io::ErrorKind::InvalidData)?;
                    archive.insert(relative, content);
                }
            }
        }
        let bytes = serde_json::to_vec(&archive)?;
        check(bytes.len() <= LIMIT)?;
        Ok(bytes)
    }
}
