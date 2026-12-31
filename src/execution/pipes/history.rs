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
// agy stores the workspace association in its index, not in the transcript.
fn agy_sqlite(home: &Path, cwd: &Path, vendor: &str) -> io::Result<()> {
    use rusqlite::{Connection, OpenFlags};
    use url::Url;
    let id = Uuid::try_parse(vendor).map_err(|_| io::ErrorKind::InvalidInput)?;
    check(id.to_string() == vendor)?;
    let root = home.join(".gemini/antigravity-cli");
    let index = root.join("conversation_summaries.db");
    let transcript = root.join("conversations").join(format!("{id}.db"));
    for path in [&index, &transcript] {
        let meta = path.symlink_metadata()?;
        check(meta.is_file() && meta.len() > 0 && identity::canonical(path)? == *path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            check(
                meta.uid() == rustix::process::geteuid().as_raw()
                    && meta.nlink() == 1
                    && meta.mode() & 0o022 == 0,
            )?;
        }
    }
    let mut header = [0; 16];
    std::io::Read::read_exact(&mut fs::File::open(&transcript)?, &mut header)?;
    check(&header == b"SQLite format 3\0")?;
    // No sidecars or locks on the CLI's live store. A pending journal could
    // contain a newer binding, so fall back to a fresh conversation.
    let clean = || -> io::Result<()> {
        for ext in ["db-wal", "db-journal"] {
            check(!index.with_extension(ext).try_exists()?)?;
        }
        Ok(())
    };
    clean()?;
    let mut uri = Url::from_file_path(&index).map_err(|_| io::ErrorKind::InvalidInput)?;
    uri.set_query(Some("immutable=1"));
    let db = Connection::open_with_flags(
        uri.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(io::Error::other)?;
    let workspaces: String = db
        .query_row(
            "SELECT workspace_uris FROM conversation_summaries WHERE conversation_id=?1
         AND nesting_depth=0 AND parent_conversation_id='' AND non_top_level=0
         AND killed=0 AND status='CASCADE_RUN_STATUS_IDLE' AND length(workspace_uris)<=8192",
            [vendor],
            |row| row.get(0),
        )
        .map_err(io::Error::other)?;
    let paths: Vec<String> = serde_json::from_str(&workspaces)?;
    let expected = Url::from_file_path(cwd).map_err(|_| io::ErrorKind::InvalidInput)?;
    check(paths.len() == 1 && paths[0] == expected.as_str())?;
    clean()
}

// Read only the bounded identity header, not an entire conversation.
fn jsonl_header(path: &Path, kind: &str) -> io::Result<Value> {
    use std::io::{BufRead, BufReader, Read};
    const HEADER_LIMIT: u64 = 64 * 1024;
    identity::read_transcript_header(path, |file| {
        let mut input = BufReader::new(file).take(HEADER_LIMIT + 1);
        let mut line = || -> io::Result<Value> {
            let mut text = String::new();
            input.read_line(&mut text)?;
            check(input.limit() > 0)?;
            Ok(serde_json::from_str(&text)?)
        };
        let first = line()?;
        if kind == "qoder" {
            return Ok(first);
        }
        // OMP may prefix its fixed header with a mutable title. Never scan later records.
        if first["type"] == "title" {
            let session = line()?;
            check(session["type"] == "session")?;
            Ok(session)
        } else {
            // Older files have no type discriminator.
            check(first.get("type").is_none() || first["type"] == "session")?;
            Ok(first)
        }
    })
}

// Never accept a caller-selected archive or scan arbitrary directories.
// Old local CLIs wrote JSON transcripts under the service account. Require
// both the native conversation id and the original task cwd in the header.
fn verify_native(req: &Value, kind: &str, vendor: &str) -> io::Result<()> {
    let user = std::env::home_dir().ok_or(io::ErrorKind::NotFound)?;
    verify_native_in(req, kind, vendor, &user)
}

fn verify_native_in(req: &Value, kind: &str, vendor: &str, user: &Path) -> io::Result<()> {
    let cwd = PathBuf::from(
        req["plan"]["workspaceDir"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?,
    );
    let sid = req["sessionId"]
        .as_str()
        .ok_or(io::ErrorKind::InvalidInput)?;
    if kind == "antigravity"
        && Uuid::try_parse(vendor).is_ok()
        && user
            .join(".gemini/antigravity-cli/conversations")
            .join(format!("{vendor}.db"))
            .try_exists()?
    {
        return agy_sqlite(user, &cwd, vendor);
    }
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
            let header: Value = if matches!(kind, "omp" | "qoder") && name.ends_with(".jsonl") {
                jsonl_header(&path, kind)?
            } else {
                let text = identity::read_transcript(&path, LIMIT as u64)?;
                if name.ends_with(".jsonl") {
                    serde_json::from_str(text.lines().next().unwrap_or(""))?
                } else {
                    serde_json::from_str(&text)?
                }
            };
            // Qoder 1.2 writes the workspace binding before any message with a cwd.
            if kind == "qoder" && header["type"] == "workspace-directories" {
                let dirs = header["directories"]
                    .as_array()
                    .ok_or(io::ErrorKind::InvalidData)?;
                check(
                    !found
                        && header["sessionId"] == vendor
                        && dirs.len() == 1
                        && dirs[0].as_str().is_some_and(|p| Path::new(p) == cwd)
                        && header.get("cwd").is_none_or(|p| p == &dirs[0]),
                )?;
                found = true;
                continue;
            }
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
fn qoder_history_requires_a_unique_session_and_one_matching_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let home = identity::canonical(tmp.path()).unwrap();
    let cwd = home.join("tasks/t");
    let sid = Uuid::new_v4().to_string();
    let vendor = Uuid::new_v4().to_string();
    let req = json!({"sessionId":sid,"plan":{"workspaceDir":cwd}});
    let dir = home.join(".qoder/projects/task");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{vendor}.jsonl"));
    let verify = || verify_native_in(&req, "qoder", &vendor, &home);
    let header = json!({"type":"workspace-directories","sessionId":vendor,"directories":[cwd]});
    let legacy = json!({"sessionId":vendor,"cwd":cwd});
    fs::write(&path, format!("{header}\n{legacy}\n")).unwrap();
    verify().unwrap();
    let alias = dir.join(format!("copy-{vendor}.jsonl"));
    fs::copy(&path, &alias).unwrap();
    assert!(verify().is_err());
    fs::remove_file(alias).unwrap();
    for bad in [
        json!({"type":"workspace-directories","sessionId":sid,"directories":[cwd]}),
        json!({"type":"workspace-directories","sessionId":vendor,"directories":[home]}),
        json!({"type":"workspace-directories","sessionId":vendor,"directories":[cwd,home]}),
        json!({"type":"workspace-directories","sessionId":vendor,"directories":[cwd],"cwd":home}),
        json!({"type":"user","sessionId":vendor,"directories":[cwd]}),
    ] {
        fs::write(&path, format!("{bad}\n{legacy}\n")).unwrap();
        assert!(verify().is_err());
    }
    fs::write(&path, legacy.to_string()).unwrap();
    verify().unwrap();
}

#[test]
fn agy_history_is_bound_to_the_exact_top_level_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let home = identity::canonical(tmp.path()).unwrap();
    let cwd = home.join("a task");
    let root = home.join(".gemini/antigravity-cli");
    fs::create_dir_all(root.join("conversations")).unwrap();
    let id = Uuid::new_v4().to_string();
    let uri = url::Url::from_file_path(&cwd).unwrap();
    let index = root.join("conversation_summaries.db");
    let db = rusqlite::Connection::open(&index).unwrap();
    db.execute_batch("CREATE TABLE conversation_summaries(conversation_id TEXT PRIMARY KEY,workspace_uris TEXT,nesting_depth INTEGER,parent_conversation_id TEXT,non_top_level INTEGER,killed INTEGER,status TEXT)").unwrap();
    db.execute(
        "INSERT INTO conversation_summaries VALUES (?, ?, 0, '', 0, 0,'CASCADE_RUN_STATUS_IDLE')",
        [&id, &json!([uri.as_str()]).to_string()],
    )
    .unwrap();
    let test = || agy_sqlite(&home, &cwd, &id);
    assert!(test().is_err());
    let file = root.join("conversations").join(format!("{id}.db"));
    fs::write(&file, b"data").unwrap();
    #[cfg(unix)]
    for p in [&file, &index] {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(test().is_err());
    fs::write(&file, b"SQLite format 3\0").unwrap();
    test().unwrap();
    fs::write(index.with_extension("db-wal"), b"unsettled").unwrap();
    assert!(test().is_err());
    fs::remove_file(index.with_extension("db-wal")).unwrap();
    assert!(agy_sqlite(&home, &home, &id).is_err());
    assert!(agy_sqlite(&home, &cwd, "../wrong").is_err());
    for stmt in ["nested", "running", "multi", "wrong"] {
        let (depth, status, paths) = match stmt {
            "nested" => (1, "IDLE", json!([uri.as_str()])),
            "running" => (0, "RUNNING", json!([uri.as_str()])),
            "multi" => (0, "IDLE", json!([uri.as_str(), uri.as_str()])),
            _ => (0, "IDLE", json!(["file:///other"])),
        };
        db.execute(
            "UPDATE conversation_summaries SET nesting_depth=?,status=?,workspace_uris=?",
            rusqlite::params![
                depth,
                format!("CASCADE_RUN_STATUS_{status}"),
                paths.to_string()
            ],
        )
        .unwrap();
        assert!(test().is_err());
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
    // A long conversation must not turn a verified header into lost history.
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(LIMIT as u64 + 1)
        .unwrap();
    verify_native(&req, "omp", &vendor).unwrap();
    fs::write(&path, format!("{title}\n{session}\n")).unwrap();
    let alias = dir.join(format!("copy-{vendor}.jsonl"));
    fs::copy(&path, &alias).unwrap();
    assert!(verify_native(&req, "omp", &vendor).is_err());
    fs::remove_file(alias).unwrap();
    fs::write(&path, format!("{}{}\n", " ".repeat(65536), session)).unwrap();
    assert!(verify_native(&req, "omp", &vendor).is_err());
    fs::write(
        &path,
        format!("{}\n", json!({"type":"message","id":vendor,"cwd":cwd})),
    )
    .unwrap();
    assert!(verify_native(&req, "omp", &vendor).is_err());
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
