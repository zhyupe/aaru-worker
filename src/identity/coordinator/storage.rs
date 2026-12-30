//! Conditional cleanup shares the coordinator's conflict set, process lock and
//! durable receipt files. Never execute a callback when looking up an old step.
use super::*;

const KIND: &str = "storage-v1:";

// The coordinator owns the installation lock and is loading an older
// generation. No old callback can run again. A durable *between steps* record
// proves the prefix exactly; a started but unconfirmed step stays unknown.
pub(super) fn recover(root: &Path, key: &str, mut row: Receipt) -> io::Result<Receipt> {
    if row.phase != Phase::Started || !row.intent.digest.starts_with(KIND) {
        return Ok(row);
    }
    let result = row.result.as_mut().ok_or(io::ErrorKind::InvalidData)?;
    require(
        result["state"] == "unknown"
            && result["stepId"]
                .as_str()
                .is_some_and(|id| id.eq_ignore_ascii_case(key)),
    )?;
    let repos = result["repos"]
        .as_array()
        .ok_or(io::ErrorKind::InvalidData)?;
    let done = repos.iter().take_while(|s| **s == "done").count();
    if result["workspace"] == "pending" && repos[done..].iter().all(|s| s == "pending") {
        row.phase = Phase::Published;
        result["state"] = "failed".into();
        result["reason"] = if done == 0 {
            "interrupted"
        } else {
            "partial_removal"
        }
        .into();
    } else if row.intent.paths.len() == 1 {
        return Ok(row);
    }
    // Keep a quarantine on this workspace, not on every other task using
    // the same source. The request digest still binds the complete plan.
    row.intent.paths.truncate(1);
    store(root, &format!("{key}.receipt"), &row)?;
    #[cfg(unix)]
    File::open(root)?.sync_all()?;
    Ok(row)
}

fn available(state: &State, intent: &Intent) -> io::Result<()> {
    require(!state.poisoned)?;
    if !ready(state, intent, Uuid::new_v4())
        || state
            .receipts
            .values()
            .any(|r| r.phase == Phase::Unknown && overlaps(&r.intent, intent))
    {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(())
}

impl Coordinator {
    // Do not create a .use file, receipt or journal during inspection. An
    // existing active pin or unresolved write protects the task at preflight.
    pub(crate) fn storage_inspect<T>(
        &self,
        work: &Path,
        paths: Vec<PathBuf>,
        read: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let intent = Intent {
            paths,
            scope: String::new(),
            digest: String::new(),
        };
        let ticket = Uuid::new_v4();
        let mut state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
        available(&state, &intent)?;
        state.readers.insert(ticket, intent);
        drop(state);
        let _guard = ReadGuard(self, ticket);
        let path = target(&self.root, &Self::pin_name(work)?)?;
        let pin = path
            .id
            .map(|_| FileLock::acquire(path.open()?, true))
            .transpose()?;
        if pin.is_some() {
            path.verify()?;
        }
        read()
    }

    pub(crate) fn storage_lookup(
        &self,
        key: &str,
        scope: &str,
        plan: Option<&str>,
    ) -> io::Result<Option<Value>> {
        let state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
        require(!state.poisoned)?;
        let Some(row) = state.receipts.get(key) else {
            return Ok(None);
        };
        if row.intent.scope != scope
            || !row
                .intent
                .digest
                .strip_prefix(KIND)
                .is_some_and(|hash| plan.is_none_or(|p| p == hash))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // A cached reply is not evidence if private storage was lost or changed.
        let stored = target(&self.root, &format!("{key}.receipt"))?.read(128 * 1024)?;
        require(&serde_json::from_str::<Receipt>(&stored)? == row)?;
        let result = row.result.as_ref().ok_or(io::ErrorKind::InvalidData)?;
        require(match row.phase {
            Phase::Started | Phase::Unknown => result["state"] == "unknown",
            Phase::Published => matches!(result["state"].as_str(), Some("done" | "failed")),
            Phase::Conflict | Phase::Aborted => false,
        })?;
        Ok(Some(result.clone()))
    }

    // Always called with an exclusive workspace pin. Unlike legacy queued
    // writes, admission and receipt reservation must not wait behind a writer.
    pub(crate) fn storage_start(
        &self,
        key: &str,
        scope: String,
        plan: &str,
        paths: Vec<PathBuf>,
        pending: &Value,
    ) -> io::Result<()> {
        require(!paths.is_empty() && paths.iter().all(|p| p.is_absolute()))?;
        let intent = Intent {
            paths,
            scope,
            digest: format!("{KIND}{plan}"),
        };
        let mut state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
        available(&state, &intent)?;
        if state.receipts.contains_key(key) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        require(state.receipts.len() < 65536)?;
        self.persist(
            &mut state,
            key,
            Receipt {
                generation: self.generation,
                intent,
                phase: Phase::Started,
                result: Some(pending.clone()),
            },
        )?;
        self.sync_storage()
    }

    // A terminated ref update leaves this task unresolved. Other workspaces
    // may use the source once the subprocess has exited.
    pub(crate) fn storage_quarantine(&self, key: &str) -> io::Result<()> {
        let mut state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
        let mut row = state
            .receipts
            .get(key)
            .ok_or(io::ErrorKind::NotFound)?
            .clone();
        require(row.phase == Phase::Started && row.intent.digest.starts_with(KIND))?;
        // The writer has stopped. Reject overlapping writes instead of
        // queueing them behind a callback that can never wake them.
        row.phase = Phase::Unknown;
        row.intent.paths.truncate(1);
        self.persist(&mut state, key, row)?;
        self.sync_storage()
    }

    pub(crate) fn storage_save(&self, key: &str, result: &Value) -> io::Result<()> {
        let phase = if result["state"] == "unknown" {
            Phase::Started
        } else {
            Phase::Published
        };
        self.complete(key, phase, Some(result.clone()))?;
        self.sync_storage()
    }

    fn sync_storage(&self) -> io::Result<()> {
        #[cfg(unix)]
        File::open(&self.root)?.sync_all()?;
        Ok(())
    }
}
