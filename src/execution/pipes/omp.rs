//! OMP discovers both names in the task's .omp directory. Each turn selects
//! only its own random server names. File locks expire even on Worker crash.
use super::*;
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
};

pub(super) struct ProjectConfig {
    dir: PathBuf,
    logs: PathBuf,
    lease: tempfile::NamedTempFile,
}

impl ProjectConfig {
    pub(super) fn install(work: &Path, config: &Value) -> io::Result<Self> {
        let dir = work.join(".omp");
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        if !dir.symlink_metadata()?.is_dir()
            || !super::super::workspace::same(&identity::canonical(&dir)?, &dir)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let logs = work.join("logs");
        let lease = tempfile::Builder::new()
            .prefix(".aaru-turn-")
            .tempfile_in(&logs)?;
        lease.as_file().lock()?;
        let guard = Self { dir, logs, lease };
        guard.update(Some(config))?;
        Ok(guard)
    }
    fn update(&self, config: Option<&Value>) -> io::Result<()> {
        let lock = File::options()
            .create(true)
            .write(true)
            .truncate(false)
            .open(self.logs.join(".aaru-mcp.lock"))?;
        lock.lock()?;
        let own = self.lease.path().file_name().unwrap().to_str().unwrap();
        for name in ["mcp.json", ".mcp.json"] {
            let path = self.dir.join(name);
            let mut data = json!({"aaruVersion":1,"aaruTurns":{},"mcpServers":{}});
            let exists = path.try_exists()?;
            if exists {
                if !path.symlink_metadata()?.is_file() {
                    continue;
                }
                let Ok(saved) = serde_json::from_slice::<Value>(&fs::read(&path)?) else {
                    continue;
                };
                if saved["aaruVersion"] != 1
                    || !saved["aaruTurns"].is_object()
                    || !saved["mcpServers"].is_object()
                    || saved.as_object().unwrap().len() != 3
                {
                    continue;
                }
                data = saved;
            } else if config.is_none() {
                continue;
            }
            let mut servers = data["mcpServers"].take().as_object().unwrap().clone();
            let turns = data["aaruTurns"].as_object_mut().unwrap();
            for id in turns.keys().cloned().collect::<Vec<_>>() {
                if !id.starts_with(".aaru-turn-") || id.contains(['/', '\\', ':']) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let stale = if id == own {
                    true
                } else {
                    match File::options()
                        .read(true)
                        .write(true)
                        .open(self.logs.join(&id))
                    {
                        Ok(f) => f.try_lock().is_ok(),
                        Err(e) => e.kind() == io::ErrorKind::NotFound,
                    }
                };
                if stale {
                    let names = turns.remove(&id).unwrap();
                    for key in names.as_array().ok_or(io::ErrorKind::InvalidData)? {
                        servers.remove(key.as_str().ok_or(io::ErrorKind::InvalidData)?);
                    }
                }
            }
            if let Some(config) = config {
                let entries = config["mcpServers"].as_object().unwrap();
                turns.insert(own.into(), json!(entries.keys().collect::<Vec<_>>()));
                servers.extend(entries.clone());
            }
            if servers.is_empty() {
                fs::remove_file(path)?;
            } else {
                data["mcpServers"] = Value::Object(servers);
                let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)?;
                tmp.write_all(&serde_json::to_vec(&data)?)?;
                if exists {
                    tmp.persist(path)?;
                } else {
                    tmp.persist_noclobber(path)?;
                }
            }
            if config.is_some() {
                return Ok(());
            }
        }
        if config.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(())
    }
}
impl Drop for ProjectConfig {
    fn drop(&mut self) {
        let _ = self.update(None);
    }
}
#[test]
fn concurrent_turns_reclaim_crashed_entries_and_leave_user_config() {
    let root = tempfile::tempdir().unwrap();
    let work = identity::canonical(root.path()).unwrap();
    let dir = work.join(".omp");
    fs::create_dir(&dir).unwrap();
    fs::create_dir(work.join("logs")).unwrap();
    fs::write(dir.join("mcp.json"), "user").unwrap();
    let path = dir.join(".mcp.json");
    fs::write(
        &path,
        json!({"aaruVersion":1,"aaruTurns":{".aaru-turn-old":["old"]},"mcpServers":{"old":{}}})
            .to_string(),
    )
    .unwrap();
    let add =
        |name: &str| ProjectConfig::install(&work, &json!({"mcpServers":{(name):{}}})).unwrap();
    let a = add("a");
    let b = add("b");
    let read = || {
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap()["mcpServers"].clone()
    };
    assert_eq!(read(), json!({"a":{},"b":{}}));
    drop(a);
    assert_eq!(read(), json!({"b":{}}));
    drop(b);
    assert!(!path.exists());
    assert_eq!(fs::read(dir.join("mcp.json")).unwrap(), b"user");
}
