//! One writer for each private state domain. The OS lock lives as long as any grant.
//! Only pending operations block paths after restart. Never repeat an uncertain write.
use super::*;
mod ledger;
mod slots;
pub(crate) use ledger::{Recovery, Turn};
pub(crate) use slots::{Permit, Slots};
#[cfg(any(windows, target_os = "linux"))]
mod storage;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Deserialize, Serialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
struct Intent {
    scope: String,
    paths: Vec<PathBuf>,
    digest: String,
}

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Debug)]
enum Phase {
    Started,
    Published,
    Conflict,
    Unknown,
    Aborted,
}

#[derive(Deserialize, Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
struct Receipt {
    generation: u64,
    intent: Intent,
    phase: Phase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
}

#[derive(Default)]
struct State {
    receipts: BTreeMap<String, Receipt>,
    waiting: VecDeque<(Uuid, Intent)>,
    readers: BTreeMap<Uuid, Intent>,
    poisoned: bool,
}

pub(crate) struct FileLock(File);

impl FileLock {
    fn acquire(file: File, exclusive: bool) -> io::Result<Self> {
        if exclusive {
            file.try_lock()?;
        } else {
            file.try_lock_shared()?;
        }
        Ok(Self(file))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // A concurrent fork can keep a copy until exec. Release our lock
        // explicitly so that copy cannot stall a restart or workspace cleanup.
        let _ = self.0.unlock();
    }
}

pub(crate) struct Coordinator {
    _owner: FileLock,
    ledger: std::sync::OnceLock<io::Result<ledger::Ledger>>,
    pub(crate) slots: std::sync::OnceLock<std::sync::Arc<Slots>>,
    domain: String,
    root: PathBuf,
    generation: u64,
    state: Mutex<State>,
    wake: Condvar,
}

fn target(root: &Path, name: &str) -> io::Result<CheckedPath> {
    CheckedPath::inspect(Directory::open(root.to_owned(), false)?, name.into(), true)
}

fn store(root: &Path, name: &str, value: &impl Serialize) -> io::Result<()> {
    let dest = target(root, name)?;
    let previous = dest.id.map(|_| dest.open()).transpose()?;
    Transaction::begin(dest, previous)?.publish_bytes(|out| {
        serde_json::to_writer(out, value)?;
        Ok(())
    })
}

fn overlaps(a: &Intent, b: &Intent) -> bool {
    a.paths.iter().any(|left| {
        b.paths
            .iter()
            .any(|right| contains(left, right) || contains(right, left))
    })
}

fn ready(state: &State, intent: &Intent, ticket: Uuid) -> bool {
    !state.readers.values().any(|read| overlaps(read, intent))
        && !state
            .receipts
            .values()
            .any(|entry| entry.phase == Phase::Started && overlaps(intent, &entry.intent))
        && !state
            .waiting
            .iter()
            .take_while(|(id, _)| *id != ticket)
            .any(|(_, earlier)| overlaps(intent, earlier))
}

struct ReadGuard<'a>(&'a Coordinator, Uuid);
impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.readers.remove(&self.1);
            self.0.wake.notify_all();
        }
    }
}

impl Coordinator {
    // Consistent inspection has no durable side effects. Readers share a grant,
    // and yield to earlier writers. Unknown receipts must remain inspectable.
    pub(crate) fn inspect<T>(
        &self,
        cancel: &AtomicBool,
        resolve: impl Fn() -> io::Result<Vec<PathBuf>>,
        read: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let resources = || {
            let mut paths = resolve()?;
            paths.sort();
            paths.dedup();
            require(!paths.is_empty() && paths.iter().all(|p| p.is_absolute()))?;
            Ok::<_, io::Error>(paths)
        };
        let paths = resources()?;
        let intent = Intent {
            scope: String::new(),
            paths: paths.clone(),
            digest: String::new(),
        };
        let ticket = Uuid::new_v4();
        let mut state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
        loop {
            if cancel.load(Ordering::Acquire) || state.poisoned {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if !state.receipts.values().any(|r| {
                r.generation == self.generation
                    && r.phase == Phase::Started
                    && overlaps(&intent, &r.intent)
            }) && !state.waiting.iter().any(|(_, w)| overlaps(&intent, w))
            {
                break;
            }
            state = self
                .wake
                .wait_timeout(state, Duration::from_millis(25))
                .map_err(|_| io::ErrorKind::Other)?
                .0;
        }
        state.readers.insert(ticket, intent);
        drop(state);
        let _guard = ReadGuard(self, ticket);
        require(!cancel.load(Ordering::Acquire) && resources()? == paths)?;
        let result = read()?;
        require(!cancel.load(Ordering::Acquire) && resources()? == paths)?;
        Ok(result)
    }

    pub(crate) fn domain(&self) -> &str {
        &self.domain
    }
    // Pins protect removal only. Ordinary readers and writers share these locks;
    // content publication still uses the separate conflict queue.
    fn pin_name(path: &Path) -> io::Result<String> {
        require(path.is_absolute())?;
        let mut key = path.to_str().ok_or(io::ErrorKind::InvalidInput)?.to_owned();
        if cfg!(windows) {
            key = key.replace('/', "\\").to_lowercase();
        }
        Ok(format!("{:x}.use", Sha256::digest(key.as_bytes())))
    }
    pub(crate) fn pin(&self, path: &Path, remove: bool) -> io::Result<FileLock> {
        let name = Self::pin_name(path)?;
        let directory = Directory::open(self.root.clone(), false)?;
        match directory.create(OsStr::new(&name)) {
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        let path = CheckedPath::inspect(directory, name.into(), true)?;
        let file = FileLock::acquire(path.open()?, remove)?;
        path.verify()?;
        Ok(file)
    }
    pub(crate) fn open(root: PathBuf) -> io::Result<Self> {
        let dir = Directory::open(root.clone(), true)?;
        match dir.create(OsStr::new("owner.lock")) {
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        let lock = target(&root, "owner.lock")?;
        let owner = FileLock::acquire(lock.open()?, true)?;
        lock.verify()?;
        let domain_file = target(&root, "domain")?;
        let domain = if domain_file.id.is_some() {
            let key: String = serde_json::from_str(&domain_file.read(64)?)?;
            require(Uuid::try_parse(&key).is_ok())?;
            key
        } else {
            let key = Uuid::new_v4().to_string();
            store(&root, "domain", &key)?;
            key
        };
        let counter = target(&root, "generation")?;
        let previous = if counter.id.is_some() {
            serde_json::from_str::<u64>(&counter.read(32)?)?
        } else {
            0
        };
        let generation = previous.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
        let mut state = State::default();
        for entry in std::fs::read_dir(&root)? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| io::ErrorKind::InvalidData)?;
            let Some(key) = name.strip_suffix(".receipt") else {
                continue;
            };
            require(Uuid::try_parse(key).is_ok_and(|id| id.to_string() == key))?;
            let row: Receipt = serde_json::from_str(&target(&root, &name)?.read(128 * 1024)?)?;
            require(
                row.generation <= previous
                    && !row.intent.paths.is_empty()
                    && row.intent.paths.iter().all(|p| p.is_absolute()),
            )?;
            #[cfg(any(windows, target_os = "linux"))]
            let row = storage::recover(&root, key, row)?;
            require(state.receipts.len() < 65536)?;
            state.receipts.insert(key.to_owned(), row);
        }
        store(&root, "generation", &generation)?;
        Ok(Self {
            _owner: owner,
            ledger: Default::default(),
            slots: Default::default(),
            domain,
            root,
            generation,
            state: Mutex::new(state),
            wake: Condvar::new(),
        })
    }

    fn persist(&self, state: &mut State, id: &str, row: Receipt) -> io::Result<()> {
        require(serde_json::to_vec(&row)?.len() <= 128 * 1024)?;
        if let Err(error) = store(&self.root, &format!("{id}.receipt"), &row) {
            state.poisoned = true;
            self.wake.notify_all();
            return Err(error);
        }
        state.receipts.insert(id.to_owned(), row);
        self.wake.notify_all();
        Ok(())
    }

    fn begin(&self, id: &str, intent: Intent, cancel: &AtomicBool) -> io::Result<Option<Phase>> {
        let ticket = Uuid::new_v4();
        let mut state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
        state.waiting.push_back((ticket, intent.clone()));
        let outcome = loop {
            if state.poisoned || cancel.load(Ordering::Acquire) {
                break Err(io::ErrorKind::Interrupted.into());
            }
            if let Some(row) = state.receipts.get(id) {
                break if row.intent == intent {
                    Ok(Some(row.phase))
                } else {
                    Err(io::ErrorKind::InvalidInput.into())
                };
            }
            if state.receipts.len() >= 65536 {
                break Err(io::ErrorKind::StorageFull.into());
            }
            if state.receipts.values().any(|row| {
                (row.phase == Phase::Unknown
                    || row.generation != self.generation && row.phase == Phase::Started)
                    && overlaps(&intent, &row.intent)
            }) {
                break Err(io::ErrorKind::WouldBlock.into());
            }
            if ready(&state, &intent, ticket) {
                let row = Receipt {
                    generation: self.generation,
                    intent,
                    phase: Phase::Started,
                    result: None,
                };
                break self.persist(&mut state, id, row).map(|_| None);
            }
            state = self
                .wake
                .wait_timeout(state, Duration::from_millis(25))
                .map_err(|_| io::ErrorKind::Other)?
                .0;
        };
        state.waiting.retain(|(id, _)| *id != ticket);
        self.wake.notify_all();
        outcome
    }

    fn finish(&self, id: &str, phase: Phase) -> io::Result<()> {
        self.complete(id, phase, None)
    }

    fn complete(&self, id: &str, phase: Phase, result: Option<Value>) -> io::Result<()> {
        let mut state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
        let mut row = state
            .receipts
            .get(id)
            .ok_or(io::ErrorKind::InvalidInput)?
            .clone();
        require(matches!(row.phase, Phase::Started | Phase::Unknown))?;
        row.phase = phase;
        row.result = result;
        self.persist(&mut state, id, row)
    }

    // A legacy archive callback could return an I/O error after deleting
    // the checkout but before discarding history. Only an exact new archive
    // request for the absent workspace can identify that old failure.
    pub(crate) fn settle_interrupted_archive(
        &self,
        current: Uuid,
        workspace: &Path,
        scope_for: impl Fn(&str) -> io::Result<String>,
    ) -> io::Result<()> {
        let failures = {
            let state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
            if state.poisoned || state.receipts.contains_key(&current.to_string()) {
                return Ok(());
            }
            let mut ids = Vec::new();
            for (id, row) in &state.receipts {
                if row.generation < self.generation
                    && row.phase == Phase::Unknown
                    && row.result.is_none()
                    && row.intent.digest == "workspace"
                    && row.intent.paths == [workspace]
                    && row.intent.scope == scope_for(id)?
                {
                    ids.push(id.clone());
                }
            }
            ids
        };
        for id in failures {
            let reply = serde_json::json!({"type":"task.error","id":id,"status":502,
                "code":"WORKER_RESULT_UNKNOWN","message":"上一次工作区归档没有完整的清理回执"});
            self.complete(&id, Phase::Published, Some(reply))?;
        }
        Ok(())
    }

    // Never persist a command, prompt, process output, or an unfiltered request.
    // Only the bounded preparation reply is eligible for a receipt.
    pub(crate) fn workspace(
        &self,
        id: Uuid,
        scope: String,
        cancel: &AtomicBool,
        resolve: impl Fn() -> io::Result<Vec<PathBuf>>,
        run: impl FnOnce() -> io::Result<Value>,
    ) -> io::Result<Value> {
        self.workspace_with_kind("workspace", id, scope, cancel, resolve, run)
    }

    pub(crate) fn workspace_with_kind(
        &self,
        kind: &str,
        id: Uuid,
        scope: String,
        cancel: &AtomicBool,
        resolve: impl Fn() -> io::Result<Vec<PathBuf>>,
        run: impl FnOnce() -> io::Result<Value>,
    ) -> io::Result<Value> {
        let key = id.to_string();
        let canonical_set = || -> io::Result<Vec<PathBuf>> {
            let mut paths = resolve()?;
            paths.sort();
            paths.dedup();
            require(!paths.is_empty() && paths.iter().all(|p| p.is_absolute()))?;
            Ok(paths)
        };
        let paths = canonical_set()?;
        let replay = |row: &Receipt| -> io::Result<Value> {
            if row.intent.scope != scope || row.intent.digest != kind {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            match row.phase {
                Phase::Published => row.result.clone().ok_or(io::ErrorKind::InvalidData.into()),
                Phase::Conflict | Phase::Aborted => Err(io::ErrorKind::PermissionDenied.into()),
                _ => Err(io::ErrorKind::WouldBlock.into()),
            }
        };
        {
            let state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
            if let Some(row) = state.receipts.get(&key) {
                return replay(row);
            }
        }
        let intent = Intent {
            scope: scope.clone(),
            paths: paths.clone(),
            digest: kind.to_string(),
        };
        if self.begin(&key, intent, cancel)?.is_some() {
            let state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
            return replay(&state.receipts[&key]);
        }
        if cancel.load(Ordering::Acquire) || !canonical_set().is_ok_and(|current| current == paths)
        {
            self.finish(&key, Phase::Aborted)?;
            return Err(io::ErrorKind::Interrupted.into());
        }
        match run() {
            Ok(result) => {
                self.complete(&key, Phase::Published, Some(result.clone()))?;
                Ok(result)
            }
            Err(error) => {
                let phase = if error.kind() == io::ErrorKind::PermissionDenied {
                    Phase::Conflict
                } else {
                    Phase::Unknown
                };
                self.finish(&key, phase)?;
                Err(error)
            }
        }
    }

    pub(crate) fn publish(
        &self,
        id: Uuid,
        scope: String,
        path: &Path,
        bytes: &[u8],
        cancel: &AtomicBool,
        authorized: impl Fn() -> bool,
    ) -> io::Result<()> {
        require(path.is_absolute() && authorized())?;
        require(path.as_os_str().len() < 8192)?;
        let key = id.to_string();
        let intent = Intent {
            scope,
            paths: vec![path.to_path_buf()],
            digest: format!("{:x}", Sha256::digest(bytes)),
        };
        match self.begin(&key, intent, cancel)? {
            Some(Phase::Published) => return Ok(()),
            Some(Phase::Conflict) => return Err(io::ErrorKind::AlreadyExists.into()),
            Some(Phase::Aborted) => return Err(io::ErrorKind::Interrupted.into()),
            Some(Phase::Started | Phase::Unknown) => {
                let previous = {
                    let state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
                    state.receipts[&key].generation < self.generation
                        || state.receipts[&key].phase == Phase::Unknown
                };
                if previous
                    && authorized()
                    && attachment(path, None).is_ok_and(|actual| actual == bytes)
                {
                    return self.finish(&key, Phase::Published);
                }
                return Err(io::ErrorKind::WouldBlock.into());
            }
            None => (),
        }
        if cancel.load(Ordering::Acquire) || !authorized() {
            self.finish(&key, Phase::Aborted)?;
            return Err(io::ErrorKind::Interrupted.into());
        }
        match attachment(path, Some(bytes)) {
            Ok(_) => self.finish(&key, Phase::Published),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                self.finish(&key, Phase::Conflict)?;
                Err(e)
            }
            Err(e) => {
                self.finish(&key, Phase::Unknown)?;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn intent(paths: &[&str]) -> Intent {
        Intent {
            scope: "test".into(),
            paths: paths.iter().map(PathBuf::from).collect(),
            digest: "test".into(),
        }
    }
    #[test]
    fn atomic_sets_preserve_only_conflicting_wait_order() {
        let mut state = State::default();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        state
            .waiting
            .push_back((first, intent(&["src/a", "out/b"])));
        assert!(!ready(&state, &intent(&["out/b/c"]), second));
        assert!(!ready(&state, &intent(&["src"]), second));
        assert!(ready(&state, &intent(&["src/ab", "out/c"]), second));
        assert!(ready(&state, &intent(&["out/b"]), first));
    }

    #[test]
    fn queued_checkout_does_not_block_siblings_and_cancel_releases_waiters() {
        let temp = tempfile::tempdir().unwrap();
        let root = canonical(temp.path()).unwrap();
        let owner = Coordinator::open(root.join("state")).unwrap();
        let running = Uuid::new_v4().to_string();
        let mut current = intent(&[]);
        current.paths.push(root.join("repos/a"));
        let stop = AtomicBool::new(false);
        owner.begin(&running, current, &stop).unwrap();
        std::thread::scope(|threads| {
            let waiter = threads.spawn(|| {
                owner.workspace(
                    Uuid::new_v4(),
                    "op".into(),
                    &stop,
                    || Ok(vec![root.join("repos/a/src"), root.join("refs/a")]),
                    || panic!("cancelled waiter ran"),
                )
            });
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while owner.state.lock().unwrap().waiting.is_empty() {
                assert!(std::time::Instant::now() < deadline);
                std::thread::yield_now()
            }
            let next = Uuid::new_v4();
            let other = || Ok(vec![root.join("repos/ab")]);
            let receipt = owner
                .workspace(next, "sibling".into(), &stop, other, || {
                    Ok(Value::Bool(true))
                })
                .unwrap();
            assert_eq!(
                owner
                    .workspace(next, "sibling".into(), &stop, other, || panic!("duplicate"))
                    .unwrap(),
                receipt
            );
            stop.store(true, Ordering::Release);
            assert_eq!(
                waiter.join().unwrap().unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );
            assert!(owner.state.lock().unwrap().waiting.is_empty());
        });
        owner.finish(&running, Phase::Published).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn an_inherited_file_descriptor_does_not_extend_a_dropped_owner() {
        let dir = tempfile::tempdir().unwrap();
        let root = canonical(dir.path()).unwrap().join("state");
        let owner = Coordinator::open(root.clone()).unwrap();
        let inherited = owner._owner.0.try_clone().unwrap();
        assert!(Coordinator::open(root.clone()).is_err());
        drop(owner);
        let next = Coordinator::open(root.clone()).unwrap();
        drop(inherited);
        assert!(Coordinator::open(root.clone()).is_err());
        let work = root.join("workspace");
        let pin = next.pin(&work, false).unwrap();
        let inherited = pin.0.try_clone().unwrap();
        let other = next.pin(&work, false).unwrap();
        drop(pin);
        assert!(next.pin(&work, true).is_err());
        drop(other);
        let removal = next.pin(&work, true).unwrap();
        drop(inherited);
        assert!(next.pin(&work, false).is_err());
        drop(removal);
        drop(next);
        Coordinator::open(root).unwrap();
    }

    #[test]
    fn exclusive_owner_recovery_and_no_replay() {
        let dir = tempfile::tempdir().unwrap();
        let parent = canonical(dir.path()).unwrap();
        let root = parent.join("state");
        let path = parent.join("output").join("data");
        let cancel = AtomicBool::new(false);
        let id = Uuid::new_v4();
        let owner = Coordinator::open(root.clone()).unwrap();
        assert!(Coordinator::open(root.clone()).is_err());
        let scope = "first".to_string();
        let intent = Intent {
            scope: scope.clone(),
            paths: vec![path.clone()],
            digest: format!("{:x}", Sha256::digest(b"ok")),
        };
        owner.begin(&id.to_string(), intent, &cancel).unwrap();
        drop(owner);
        let owner = Coordinator::open(root).unwrap();
        let publish =
            |id, bytes: &[u8]| owner.publish(id, scope.clone(), &path, bytes, &cancel, || true);
        assert_eq!(
            publish(id, b"ok").unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(!path.exists());
        assert_eq!(
            publish(Uuid::new_v4(), b"new").unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        attachment(&path, Some(b"ok")).unwrap();
        publish(id, b"ok").unwrap();
        assert!(publish(id, b"different").is_err());
        std::fs::remove_file(&path).unwrap();
        publish(id, b"ok").unwrap();
        assert!(!path.exists());
        publish(Uuid::new_v4(), b"new").unwrap();
        assert_eq!(attachment(&path, None).unwrap(), b"new");
    }
}
