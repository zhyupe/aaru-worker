//! One store per installation/pairing and node. The coordinator's OS lock
//! serializes initialization. A missing established DB is never recreated.
use super::*;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

const SCHEMA: &str = "
CREATE TABLE identity(owner TEXT PRIMARY KEY, instance TEXT NOT NULL) STRICT;
CREATE TABLE turns(
 owner TEXT NOT NULL, turn TEXT NOT NULL, digest TEXT NOT NULL,
 session TEXT NOT NULL, input_digest TEXT NOT NULL DEFAULT '',
 generation INTEGER NOT NULL, supervisor TEXT NOT NULL,
 seq INTEGER NOT NULL DEFAULT 0, cancelled INTEGER NOT NULL DEFAULT 0,
 result BLOB, result_digest TEXT, reaped TEXT, acknowledged INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(owner,turn), FOREIGN KEY(owner) REFERENCES identity(owner)
) STRICT;
CREATE UNIQUE INDEX active_session ON turns(owner,session) WHERE result_digest IS NULL;
CREATE TABLE events(
 owner TEXT NOT NULL, turn TEXT NOT NULL, seq INTEGER NOT NULL, body BLOB NOT NULL,
 PRIMARY KEY(owner,turn,seq), FOREIGN KEY(owner,turn) REFERENCES turns(owner,turn)
) STRICT;
PRAGMA user_version=1;";

pub(super) struct Ledger {
    dir: PathBuf,
    owner: String,
    instance: String,
    file: CheckedPath,
    anchor: CheckedPath,
    connection: Mutex<Option<Connection>>,
}
pub(crate) struct Turn<'a> {
    ledger: &'a Ledger,
    key: String,
    generation: u64,
}

fn hash(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn decode(raw: &[u8]) -> rusqlite::Result<Value> {
    serde_json::from_slice(raw).map_err(|_| rusqlite::Error::InvalidQuery)
}
fn db_err(error: rusqlite::Error) -> io::Error {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy) => io::Error::new(io::ErrorKind::WouldBlock, error),
        Some(rusqlite::ErrorCode::DiskFull) => io::Error::new(io::ErrorKind::StorageFull, error),
        _ => io::ErrorKind::InvalidData.into(),
    }
}

fn private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(dir)?;
        require(
            meta.is_dir()
                && meta.mode() & 0o777 == 0o700
                && meta.uid() == rustix::process::geteuid().as_raw(),
        )?;
    }
    #[cfg(windows)]
    require(dir.is_dir())?;
    Ok(())
}
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(windows)]
    private_dir(dir)?;
    Ok(())
}

impl Ledger {
    fn open(root: &Path, owner: String) -> io::Result<Self> {
        let base = root
            .parent()
            .ok_or(io::ErrorKind::InvalidData)?
            .join("ledger");
        let dir = base.join(&owner);
        let marker = format!("ledger-{owner}");
        let prior = target(root, &marker)?;
        let fresh = prior.id.is_none();
        if fresh {
            let base_guard = Directory::open(base.clone(), true)?;
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.recursive(false).create(&dir)?;
            base_guard.verify()?;
            #[cfg(windows)]
            aaru_worker::windows_process::protect_state_directory(&dir)?;
        }
        let guard = Directory::open(dir.clone(), false)?;
        private_dir(&dir)?;
        let instance = if fresh {
            Uuid::new_v4().to_string()
        } else {
            serde_json::from_str::<String>(&prior.read(64)?)?
        };
        require(Uuid::try_parse(&instance).is_ok())?;
        if fresh {
            guard.create(OsStr::new("turns.sqlite"))?.sync_all()?;
        }
        let file = target(&dir, "turns.sqlite")?;
        require(file.id.is_some())?;
        let journal = target(&dir, "turns.sqlite-journal")?;
        for extra in ["turns.sqlite-wal", "turns.sqlite-shm"] {
            require(target(&dir, extra)?.id.is_none())?;
        }
        journal.verify()?;
        let mut db = Connection::open_with_flags(
            dir.join("turns.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(db_err)?;
        // A short reader can outlast a commit under load. Stay below the
        // server's 10 s receipt deadline without retrying a recorded frame.
        db.busy_timeout(Duration::from_secs(8)).map_err(db_err)?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY;").map_err(db_err)?;
        let mode: String = db
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .map_err(db_err)?;
        require(mode == "delete")?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(db_err)?;
        if fresh {
            tx.execute_batch(SCHEMA).map_err(db_err)?;
            tx.execute(
                "INSERT INTO identity VALUES(?1,?2)",
                params![owner, instance],
            )
            .map_err(db_err)?;
        }
        let version: u32 = tx
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(db_err)?;
        require(matches!(version, 1 | 2))?;
        if version == 1 {
            tx.execute_batch(
                "CREATE TABLE native_history(
              owner TEXT NOT NULL, session TEXT NOT NULL, turn TEXT NOT NULL, scope TEXT NOT NULL,
              task TEXT NOT NULL, checksum TEXT NOT NULL, body BLOB NOT NULL,
              PRIMARY KEY(owner,session),FOREIGN KEY(owner,turn) REFERENCES turns(owner,turn)
            ) STRICT; PRAGMA user_version=2;",
            )
            .map_err(db_err)?;
        }
        let valid: bool = tx
            .query_row(
                "SELECT count(*)=1 AND min(owner)=?1 AND min(instance)=?2 FROM identity",
                params![owner, instance],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        let integrity: String = tx
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(db_err)?;
        require(valid && integrity == "ok")?;
        tx.commit().map_err(db_err)?;
        file.verify()?;
        guard.verify()?;
        if fresh {
            sync_dir(&dir)?;
            sync_dir(&base)?;
            #[cfg(unix)]
            sync_dir(base.parent().unwrap())?;
            store(root, &marker, &instance)?;
            sync_dir(root)?;
        }
        Ok(Self {
            dir,
            owner,
            instance,
            file,
            anchor: target(root, &marker)?,
            connection: Mutex::new(Some(db)),
        })
    }
    fn transaction<T>(
        &self,
        run: impl FnOnce(&rusqlite::Transaction<'_>) -> rusqlite::Result<T>,
    ) -> io::Result<T> {
        let mut locked = self.connection.lock().map_err(|_| io::ErrorKind::Other)?;
        let outcome: io::Result<T> = (|| {
            self.file.verify()?;
            self.anchor.verify()?;
            let db = locked.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let ok: bool = tx
                .query_row(
                    "SELECT instance=?2 FROM identity WHERE owner=?1",
                    params![self.owner, self.instance],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            require(ok)?;
            let value = run(&tx).map_err(db_err)?;
            tx.commit().map_err(db_err)?;
            self.file.verify()?;
            self.anchor.verify()?;
            Ok(value)
        })();
        if let Err(error) = &outcome {
            // SQLITE_FULL can roll back the transaction automatically. Keep the
            // connection only after verifying that rollback and both identities.
            // The failed input or output itself is never retried.
            let rolled_back = matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::StorageFull
            ) && error.get_ref().is_some_and(|e| e.is::<rusqlite::Error>())
                && locked.as_ref().is_some_and(Connection::is_autocommit)
                && self.file.verify().is_ok()
                && self.anchor.verify().is_ok();
            if !rolled_back {
                *locked = None;
            }
        }
        outcome
    }
}

impl Coordinator {
    // Read the journal on the background negotiation thread, not on the socket.
    pub(crate) fn pipe_slots(
        &self,
        records: &Path,
        node: &str,
        limit: usize,
    ) -> io::Result<&Slots> {
        if let Some(slots) = self.slots.get() {
            return Ok(slots);
        }
        let ledger = self.store_for(records, node)?;
        let prior = ledger.transaction(|tx| {
            let mut stmt = tx.prepare_cached(
                "SELECT turn,session,generation FROM turns WHERE owner=? AND result_digest IS NULL",
            )?;
            stmt.query_map([&ledger.owner], |r| {
                let id = |i: usize| {
                    Uuid::try_parse(&r.get::<_, String>(i)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)
                };
                Ok((id(0)?, id(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })?;
        Ok(self
            .slots
            .get_or_init(|| std::sync::Arc::new(Slots::new(self.generation, limit, prior))))
    }

    // Reserve real blocks on the ledger filesystem before admitting a new pipe.
    // Releasing them after close leaves room for the SQLite rollback journal
    // and the small failure receipt even if the last output filled the disk.
    pub(crate) fn prepare_turns(&self, records: &Path, node: &str) -> io::Result<File> {
        let ledger = self.store_for(records, node)?;
        ledger.file.verify()?;
        let mut reserve = tempfile::tempfile_in(&ledger.dir)?;
        for _ in 0..16 {
            reserve.write_all(&[0; 8192])?;
        }
        reserve.sync_data()?;
        Ok(reserve)
    }

    fn store_for(&self, records: &Path, node: &str) -> io::Result<&Ledger> {
        let origin = records
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or(io::ErrorKind::InvalidData)?;
        let owner = hash(serde_json::to_vec(&(&self.domain, origin, node))?);
        let ledger = self
            .ledger
            .get_or_init(|| {
                let ledger = Ledger::open(&self.root, owner.clone())?;
                self.publish_reaped_failures(records, &ledger)?;
                Ok(ledger)
            })
            .as_ref()
            .map_err(|error| error.kind())?;
        require(ledger.owner == owner)?;
        Ok(ledger)
    }
    // Older pipes returned WouldBlock after durably recording an unknown
    // result and reaping the process. Publish that same failure, never a
    // success. An unfinished writer or a different resource stays fenced.
    fn publish_reaped_failures(&self, records: &Path, ledger: &Ledger) -> io::Result<()> {
        let pending: BTreeMap<_, _> = {
            let state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
            state
                .receipts
                .iter()
                .filter(|(id, row)| {
                    row.phase == Phase::Unknown
                        && row.generation < self.generation
                        && row.intent.digest == "workspace-write"
                        && row.result.is_none()
                        && row.intent.paths.len() > 1
                        && row
                            .intent
                            .paths
                            .contains(&records.join("executions").join(id))
                })
                .map(|(id, row)| (id.clone(), row.generation))
                .collect()
        };
        if pending.is_empty() {
            return Ok(());
        }
        let failures = ledger.transaction(|tx| {
            let mut stmt = tx.prepare(
                "SELECT turn, session, generation, result, result_digest, supervisor
                 FROM turns WHERE owner=? AND generation<? AND seq>0 AND cancelled=0
                 AND acknowledged=0 AND reaped=supervisor AND result_digest IS NOT NULL
                 AND length(result) BETWEEN 1 AND 512",
            )?;
            let mut rows = stmt.query(params![ledger.owner, self.generation])?;
            let mut verified = BTreeMap::new();
            while let Some(row) = rows.next()? {
                let body: Vec<u8> = row.get(3)?;
                let Ok(reply) = decode(&body) else { continue };
                let Some(id) = reply["id"].as_str() else {
                    continue;
                };
                if pending.get(id) != Some(&row.get::<_, u64>(2)?) {
                    continue;
                }
                let turn: String = row.get(0)?;
                let session: String = row.get(1)?;
                let (status, code) = match reply["code"].as_str() {
                    Some("WORKER_RESULT_UNKNOWN") => (409, "WORKER_RESULT_UNKNOWN"),
                    Some("WORKER_DISK_FULL") => (507, "WORKER_DISK_FULL"),
                    _ => continue,
                };
                let expected = serde_json::json!({
                    "id": id, "turnId": turn, "sessionId": session, "type": "exec.error",
                    "code": code, "status": status, "message": "Worker execution failed"
                });
                if reply != expected
                    || Uuid::try_parse(&row.get::<_, String>(5)?).is_err()
                    || hash(&body) != row.get::<_, String>(4)?
                {
                    continue;
                }
                // Request IDs are distinct from turn IDs. Verify both ends.
                let first: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT body FROM events WHERE owner=? AND turn=? AND seq=1",
                        params![ledger.owner, turn],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(start) = first.and_then(|bytes| decode(&bytes).ok())
                    && start["type"] == "exec.started"
                    && start["turnId"] == turn
                    && start["sessionId"] == session
                    && start["id"] == id
                {
                    verified.insert(id.to_owned(), reply);
                }
            }
            Ok(verified)
        })?;
        for (id, reply) in failures {
            self.complete(&id, Phase::Published, Some(reply))?;
        }
        Ok(())
    }
    // A lost terminal frame alone proves nothing. A post-close disk error
    // published by this workspace can supply the missing ledger result.
    // The older read-only fallback still requires a prior generation and
    // only the initial input acknowledgements. Neither path replays input.
    fn recover_interrupted(
        &self,
        records: &Path,
        ledger: &Ledger,
        session: &str,
        turn: &str,
    ) -> io::Result<()> {
        let candidate = ledger.transaction(|tx| {
            tx.query_row(
                "SELECT t.generation,t.seq,t.cancelled,e.body FROM turns t JOIN events e
                 ON e.owner=t.owner AND e.turn=t.turn AND e.seq=1
                 WHERE t.owner=? AND t.session=? AND t.turn=? AND t.seq>0
                 AND t.result IS NULL AND t.result_digest IS NULL
                 AND t.reaped IS NULL AND t.acknowledged=0",
                params![ledger.owner, session, turn],
                |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, u64>(1)?,
                        r.get::<_, bool>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()
        })?;
        let Some((generation, seq, cancelled, first)) = candidate else {
            return Ok(());
        };
        let start: Value = serde_json::from_slice(&first)?;
        let Some(id) = start["id"].as_str() else {
            return Ok(());
        };
        if Uuid::try_parse(id).is_err()
            || start["sessionId"] != session
            || start["turnId"] != turn
            || start["type"] != "exec.started"
        {
            return Ok(());
        }
        let path = records.join("executions").join(id);
        let failure = {
            let state = self.state.lock().map_err(|_| io::ErrorKind::Other)?;
            let Some(row) = state.receipts.get(id) else {
                return Ok(());
            };
            if state.poisoned || row.generation != generation {
                return Ok(());
            }
            match row.phase {
                Phase::Published
                    if matches!(row.intent.digest.as_str(), "workspace" | "workspace-write")
                        && row.intent.paths.contains(&path) =>
                {
                    let expected = serde_json::json!({
                        "type":"exec.error", "id":id, "turnId":turn, "sessionId":session,
                        "code":"WORKER_DISK_FULL", "status":507, "message":"Worker execution failed"
                    });
                    if row.result.as_ref() != Some(&expected) {
                        return Ok(());
                    }
                    let stored = target(&self.root, &format!("{id}.receipt"))?.read(128 * 1024)?;
                    require(serde_json::from_str::<Receipt>(&stored)? == *row)?;
                    expected
                }
                Phase::Unknown
                    if generation < self.generation
                        && seq <= 3
                        && !cancelled
                        && row.intent.digest == "workspace"
                        && row.intent.paths == [path] =>
                {
                    serde_json::json!({"type":"exec.error","id":id,"turnId":turn,"sessionId":session,
                        "code":"WORKER_RESULT_UNKNOWN","status":409,"message":"Prior read supervisor exited without a terminal result"})
                }
                _ => return Ok(()),
            }
        };
        let bytes = serde_json::to_vec(&failure)?;
        ledger.transaction(|tx| {
            if failure["code"] == "WORKER_RESULT_UNKNOWN" {
                for n in 2..=seq {
                    let raw: Vec<u8> = tx.query_row(
                        "SELECT body FROM events WHERE owner=? AND turn=? AND seq=?",
                        params![ledger.owner, turn, n],
                        |r| r.get(0),
                    )?;
                    let ack = decode(&raw)?;
                    if ack["id"] != id
                        || ack["sessionId"] != session
                        || ack["turnId"] != turn
                        || ack["type"] != "exec.ack"
                        || ack["direction"] != "input"
                        || ack["seq"] != n - 2
                    {
                        return Ok(());
                    }
                }
            }
            tx.execute(
                "UPDATE turns SET result=?,result_digest=?,reaped=supervisor
                 WHERE owner=? AND session=? AND turn=? AND generation=? AND seq=? AND cancelled=?
                 AND result IS NULL AND result_digest IS NULL AND reaped IS NULL AND acknowledged=0
                 AND EXISTS(SELECT 1 FROM events WHERE owner=? AND turn=? AND seq=1 AND body=?)",
                params![
                    bytes,
                    hash(&bytes),
                    ledger.owner,
                    session,
                    turn,
                    generation,
                    seq,
                    cancelled,
                    ledger.owner,
                    turn,
                    first
                ],
            )?;
            Ok(())
        })
    }

    // An empty lookup is never evidence. Under the generation lock, reserve
    // both identities before returning an explicit pre-launch cancellation.
    fn cancel_unstarted(
        &self,
        records: &Path,
        node: &str,
        ledger: &Ledger,
        session: &str,
        turn: &str,
        cancel: &CancelUnstarted,
    ) -> io::Result<()> {
        if cancel.instance != ledger.instance
            || cancel.generation == 0
            || cancel.generation >= self.generation
        {
            return Ok(());
        }
        let id = Uuid::try_parse(&cancel.request_id).map_err(|_| io::ErrorKind::InvalidInput)?;
        let vacant = ledger.transaction(|tx| {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM turns WHERE owner=?1 AND session=?2 AND generation<=?3
                     AND seq>0 AND reaped=supervisor AND result_digest IS NOT NULL)
                  AND NOT EXISTS(SELECT 1 FROM turns WHERE owner=?1
                     AND (turn=?4 OR (session=?2 AND result_digest IS NULL)))",
                params![ledger.owner, session, cancel.generation, turn],
                |r| r.get::<_, bool>(0),
            )
        })?;
        if !vacant {
            return Ok(());
        }
        if self
            .state
            .lock()
            .map_err(|_| io::ErrorKind::Other)?
            .receipts
            .contains_key(&id.to_string())
        {
            return Ok(());
        }
        // The workspace reservation also rejects a late exec.start using
        // this request ID. A fresh wire ID cannot reuse the cancelled turn.
        self.workspace_with_kind(
            "cancel-unstarted",
            id,
            format!("{session}:{turn}"),
            &AtomicBool::new(false),
            || Ok(vec![records.join("executions").join(id.to_string())]),
            || {
                let request = serde_json::json!({
                    "type": "cancel-unstarted", "id": cancel.request_id,
                    "sessionId": session, "turnId": turn
                });
                let row = self.begin_turn(records, node, &request)?;
                let reply = serde_json::json!({
                    "type": "exec.error", "id": cancel.request_id,
                    "sessionId": session, "turnId": turn, "status": 409,
                    "code": "WORKER_TURN_CANCELLED", "message": "Unstarted dispatch cancelled"
                });
                row.finish(&reply, true)?;
                Ok(reply)
            },
        )?;
        Ok(())
    }

    /// Query one durable event at a time. The new wire id never enters the lookup.
    pub(crate) fn recover(
        &self,
        records: &Path,
        node: &str,
        lookup: &Recovery,
    ) -> io::Result<Option<Value>> {
        let ledger = self.store_for(records, node)?;
        let owner = &ledger.owner;
        let turn = lookup.turn_id.to_ascii_lowercase();
        let session = lookup.session_id.to_ascii_lowercase();
        if lookup.ack.is_none() && lookup.after == Some(0) {
            if let Some(cancel) = &lookup.cancel_unstarted {
                self.cancel_unstarted(records, node, ledger, &session, &turn, cancel)?;
            } else {
                self.recover_interrupted(records, ledger, &session, &turn)?;
            }
        }
        ledger.transaction(|tx| {
            let mut stmt=tx.prepare_cached(
                "SELECT generation,seq,digest,input_digest,cancelled,result_digest,reaped,acknowledged,result
                 FROM turns WHERE owner=? AND turn=? AND session=?")?;
            let mut rows=stmt.query(params![owner,turn,session])?;
            let Some(row)=rows.next()? else {return Ok(None)};
            let generation:u64=row.get(0)?;
            let seq:u64=row.get(1)?;
            let digest:String=row.get(2)?;
            let input:String=row.get(3)?;
            let cancelled:bool=row.get(4)?;
            let result_digest:Option<String>=row.get(5)?;
            let reaped:Option<String>=row.get(6)?;
            let mut acked:bool=row.get(7)?;
            let bytes:Option<Vec<u8>>=row.get(8)?;
            drop(rows);
            if !acked && (bytes.as_ref().map(hash)!=result_digest || reaped.is_some()!=result_digest.is_some()) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            let result=bytes.as_deref().map(decode).transpose()?;
            let summary=result.as_ref().map(|v|if acked{v.clone()}else{
                serde_json::json!({"type":v["type"],"code":v["code"],"exitCode":v["result"]["exitCode"],"signal":v["result"]["signal"]})
            });
            if let Some(ack)=&lookup.ack {
                if ack.instance!=ledger.instance || ack.generation!=generation || ack.last_seq!=seq
                    || Some(&ack.result_digest)!=result_digest.as_ref() || Some(&ack.reaped)!=reaped.as_ref() {
                    return Ok(None);
                }
                if !acked {
                    let count=tx.execute("DELETE FROM events WHERE owner=? AND turn=?",params![owner,turn])?;
                    if count as u64!=seq {return Err(rusqlite::Error::InvalidQuery);}
                    let compact=serde_json::to_vec(&summary).map_err(|_|rusqlite::Error::InvalidQuery)?;
                    tx.execute("UPDATE turns SET acknowledged=1,result=? WHERE owner=? AND turn=?",params![compact,owner,turn])?;
                    acked=true;
                }
            }
            let mut status=serde_json::json!({
                "instance":ledger.instance, "generation":generation,"lastSeq":seq,
                "digest":digest,"inputDigest":input,"cancelled":cancelled,
                "resultDigest":result_digest,"reaped":reaped,"acknowledged":acked,"summary":summary
            });
            if !acked {
                if let Some(after)=lookup.after {
                    if after>seq{return Ok(None);}
                    if after<seq{
                        let raw:Vec<u8>=tx.query_row(
                            "SELECT body FROM events WHERE owner=? AND turn=? AND seq=?",
                            params![owner,turn,after+1],|r|r.get(0))?;
                        status["event"]=decode(&raw)?;
                        status["seq"]=Value::from(after+1);
                    }
                }
                if let Some(value)=result {status["result"]=value;}
            }
            Ok(Some(status))
        })
    }
    pub(crate) fn discard_native(&self, records: &Path, node: &str, task: &str) -> io::Result<()> {
        let ledger = self.store_for(records, node)?;
        ledger.transaction(|tx| {
            tx.execute(
                "DELETE FROM native_history WHERE owner=? AND task=?",
                params![ledger.owner, task],
            )
            .map(|_| ())
        })
    }
    pub(crate) fn native_snapshot(
        &self,
        records: &Path,
        node: &str,
        session: &str,
        previous: &str,
        scope: &str,
    ) -> io::Result<Vec<u8>> {
        let ledger = self.store_for(records, node)?;
        let row = ledger.transaction(|tx| {
            tx.query_row(
                "SELECT h.checksum,h.body FROM native_history h
          JOIN turns t ON t.owner=h.owner AND t.turn=h.turn AND t.session=h.session
          WHERE h.owner=? AND h.session=? AND h.turn=? AND h.scope=? AND t.reaped IS NOT NULL
          AND t.cancelled=0 AND length(h.body)<=33554432",
                params![ledger.owner, session, previous, scope],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
        })?;
        let (checksum, bytes) = row.ok_or(io::ErrorKind::PermissionDenied)?;
        require(hash(&bytes) == checksum)?;
        Ok(bytes)
    }
    pub(crate) fn begin_turn(
        &self,
        records: &Path,
        node: &str,
        req: &Value,
    ) -> io::Result<Turn<'_>> {
        let ledger = self.store_for(records, node)?;
        let owner = &ledger.owner;
        let key = Uuid::try_parse(req["turnId"].as_str().ok_or(io::ErrorKind::InvalidData)?)
            .map_err(|_| io::ErrorKind::InvalidInput)?
            .to_string();
        let session = Uuid::try_parse(
            req["sessionId"]
                .as_str()
                .ok_or(io::ErrorKind::InvalidInput)?,
        )
        .map_err(|_| io::ErrorKind::InvalidInput)?
        .to_string();
        let mut stable = req.clone();
        let fields = stable.as_object_mut().ok_or(io::ErrorKind::InvalidInput)?;
        fields.remove("id");
        fields.insert("sessionId".into(), Value::String(session.clone()));
        fields.insert("turnId".into(), Value::String(key.clone()));
        if let Some(list) = fields.get_mut("toolBindings").and_then(Value::as_array_mut) {
            for binding in list {
                if let Some(row) = binding.as_object_mut() {
                    row.remove("binding");
                }
            }
        }
        let digest = hash(serde_json::to_vec(&stable)?);
        let existing = ledger.transaction(|tx| {
            let current: Option<String> = tx
                .query_row(
                    "SELECT digest FROM turns WHERE owner=? AND turn=?",
                    params![owner, key],
                    |row| row.get(0),
                )
                .optional()?;
            if current.is_none() {
                if let Some(history)=req.get("history"){
                    // A profile change may replace history, but must still name the
                    // latest receipt on this task. A missing anchor is not a reset.
                    let last:Option<(String,String)>=tx.query_row(
                        "SELECT turn,task FROM native_history WHERE owner=? AND session=?",
                        params![owner,session],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
                    let matches=match last {
                        None=>history.get("previous").is_none(),
                        Some((turn,task))=>history["previous"]==turn && req["plan"]["scope"]["taskId"]==task,
                    };
                    if !matches {return Ok(Err(io::ErrorKind::InvalidInput));}
                }
                let busy:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM turns WHERE owner=? AND session=? AND result_digest IS NULL)",params![owner,session],|r|r.get(0))?;
                if busy{return Ok(Err(io::ErrorKind::WouldBlock));}
                tx.execute(
                    "INSERT INTO turns(owner,turn,digest,generation,supervisor,session) VALUES(?,?,?,?,?,?)",
                    params![
                        owner,
                        key,
                        digest,
                        self.generation,
                        Uuid::new_v4().to_string(), session
                    ],
                )?;
            }
            Ok(Ok(current))
        })??;
        if let Some(previous) = existing {
            return Err(if previous == digest {
                io::ErrorKind::AlreadyExists
            } else {
                io::ErrorKind::InvalidInput
            }
            .into());
        }
        Ok(Turn {
            ledger,
            key,
            generation: self.generation,
        })
    }
}
impl Turn<'_> {
    pub(crate) fn tool_journal(
        &self,
        node: &str,
        req: &Value,
        namespace: &str,
    ) -> io::Result<aaru_worker::recovery::Journal> {
        use aaru_worker::recovery::{Journal, Scope};
        require(
            req["mode"] == "pipe"
                && matches!(
                    req["turn"]["adapterKind"].as_str(),
                    Some("codex" | "claude" | "omp" | "antigravity" | "qoder")
                ),
        )?;
        let uuid = |v: &Value| {
            Uuid::try_parse(v.as_str().unwrap_or_default()).map_err(|_| io::ErrorKind::InvalidInput)
        };
        let scope = Scope {
            node,
            project: req["plan"]["scope"]["projectId"]
                .as_str()
                .ok_or(io::ErrorKind::InvalidInput)?,
            task: req["plan"]["scope"]["taskId"]
                .as_str()
                .ok_or(io::ErrorKind::InvalidInput)?,
            session: uuid(&req["sessionId"])?,
            turn: uuid(&req["turnId"])?,
            execution: uuid(&req["id"])?,
            generation: self.generation,
            namespace,
        };
        require(self.key == scope.turn.to_string())?;
        let dir = &self.ledger.dir;
        self.ledger.file.verify()?;
        self.ledger.anchor.verify()?;
        private_dir(dir)?;
        let name = format!("tool-{}-{}", self.key, hash(namespace));
        let file = self
            .ledger
            .file
            .directory
            .create_journal(OsStr::new(&name))?;
        file.sync_all()?;
        sync_dir(dir)?;
        self.ledger.file.verify()?;
        Journal::open(file, scope)
    }
    /// Duplex input arrives after exec.start. Keep the ordered digest, never the prompt.
    pub(crate) fn input(&self, frame: &Value) -> io::Result<()> {
        let payload = serde_json::to_vec(&(
            &frame["type"],
            &frame["seq"],
            &frame["data"],
            &frame["cols"],
            &frame["rows"],
        ))?;
        self.ledger.transaction(|tx|{
            let previous:String=tx.query_row("SELECT input_digest FROM turns WHERE owner=? AND turn=? AND generation=? AND result_digest IS NULL", params![self.ledger.owner,self.key,self.generation],|r|r.get(0))?;
            let digest=hash([previous.as_bytes(),&payload].concat());
            tx.execute("UPDATE turns SET input_digest=? WHERE owner=? AND turn=?",params![digest,self.ledger.owner,self.key])?;
            Ok(())
        })
    }
    pub(crate) fn cancel(&self) -> io::Result<()> {
        self.ledger.transaction(|tx|{
            tx.query_row("UPDATE turns SET cancelled=1 WHERE owner=? AND turn=? AND generation=? AND result_digest IS NULL RETURNING seq",params![self.ledger.owner,self.key,self.generation],|_|Ok(()))
        })
    }
    pub(crate) fn event(&self, frame: &Value) -> io::Result<()> {
        let body = serde_json::to_vec(frame)?;
        self.ledger.transaction(|tx|{
            let seq:i64=tx.query_row("UPDATE turns SET seq=seq+1 WHERE owner=? AND turn=? AND generation=? AND result_digest IS NULL RETURNING seq",params![self.ledger.owner,self.key,self.generation],|row|row.get(0))?;
            tx.execute("INSERT INTO events VALUES(?,?,?,?)",params![self.ledger.owner,self.key,seq,body])?;
            Ok(())
        })
    }
    pub(crate) fn finish(&self, result: &Value, cancelled: bool) -> io::Result<()> {
        self.finish_native(result, cancelled, None)
    }
    pub(crate) fn finish_native(
        &self,
        result: &Value,
        cancelled: bool,
        snapshot: Option<(&str, &str, &[u8])>,
    ) -> io::Result<()> {
        let body = serde_json::to_vec(result)?;
        let digest = hash(&body);
        self.ledger.transaction(|tx|{
            tx.query_row("UPDATE turns SET result=?,result_digest=?,cancelled=max(cancelled,?),reaped=supervisor WHERE owner=? AND turn=? AND generation=? AND result_digest IS NULL RETURNING seq",params![body,digest,cancelled,self.ledger.owner,self.key,self.generation],|_|Ok(()))?;
            if let Some((scope,task,bytes))=snapshot && !cancelled && result["type"]=="exec.done" && result["result"]["exitCode"]==0 && result["result"]["signal"].is_null(){
                tx.execute("INSERT OR REPLACE INTO native_history(owner,session,turn,scope,task,checksum,body) SELECT owner,session,turn,?,?,?,? FROM turns WHERE owner=? AND turn=? AND cancelled=0",params![scope,task,hash(bytes),bytes,self.ledger.owner,self.key])?;
            }
            Ok(())
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf, Value) {
        let base = tempfile::tempdir().unwrap();
        let root = canonical(base.path()).unwrap();
        let coord = root.join("node-coordinator");
        let records = root.join("example.sessions");
        let req = json!({"id":Uuid::new_v4().to_string(),"turnId":Uuid::new_v4().to_string(),"sessionId":Uuid::new_v4().to_string(),"turn":{"command":"private-command-marker"}});
        (base, coord, records, req)
    }
    #[test]
    fn sqlite_full_rolls_back_only_the_unwritten_frame() {
        let (_tmp, root, records, mut req) = fixture();
        let c = Coordinator::open(root).unwrap();
        let reserve = c.prepare_turns(&records, "node").unwrap();
        let turn = c.begin_turn(&records, "node", &req).unwrap();
        let start = json!({"type":"exec.started", "id":req["id"], "turnId":req["turnId"],"sessionId":req["sessionId"]});
        turn.event(&start).unwrap();
        // Exercise real SQLITE_FULL without saturating the host filesystem.
        {
            let guard = turn.ledger.connection.lock().unwrap();
            let conn = guard.as_ref().unwrap();
            let used: i64 = conn
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .unwrap();
            conn.pragma_update(None, "max_page_count", used).unwrap();
        }
        let big = json!({"type":"exec.output","data":"x".repeat(128*1024)});
        assert_eq!(
            turn.event(&big).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        drop(reserve);
        let failure = json!({"type":"exec.error","id":req["id"],"turnId":req["turnId"],
            "sessionId":req["sessionId"],"code":"WORKER_DISK_FULL","status":507,"message":"Worker execution failed"});
        turn.finish(&failure, false).unwrap();
        let lookup = serde_json::from_value(
            json!({"turnId":req["turnId"],"sessionId":req["sessionId"],"after":0}),
        )
        .unwrap();
        let page = c.recover(&records, "node", &lookup).unwrap().unwrap();
        assert_eq!(page["lastSeq"], 1);
        assert_eq!(page["event"], start);
        assert_eq!(page["result"], failure);
        assert!(page["reaped"].is_string());
        req["turnId"] = json!(Uuid::new_v4().to_string());
        assert!(c.begin_turn(&records, "node", &req).is_ok());
    }

    #[test]
    fn disk_exit_requires_the_exact_published_failure_after_restart() {
        for case in [
            "match",
            "other_id",
            "stale",
            "unconfirmed",
            "different_code",
            "foreign_session",
        ] {
            let (_tmp, root, records, mut req) = fixture();
            let id = req["id"].as_str().unwrap().to_owned();
            let path = records.join("executions").join(&id);
            let lookup = serde_json::from_value(
                json!({"turnId":req["turnId"],"sessionId":req["sessionId"],"after":0}),
            )
            .unwrap();
            let failure = json!({"type":"exec.error","id":id,"turnId":req["turnId"],
                "sessionId":req["sessionId"],"code":"WORKER_DISK_FULL","status":507,"message":"Worker execution failed"});
            {
                let c = Coordinator::open(root.clone()).unwrap();
                let result = c.workspace_with_kind(
                    "workspace-write",
                    Uuid::parse_str(&id).unwrap(),
                    "scope".into(),
                    &AtomicBool::new(false),
                    || Ok(vec![path.clone()]),
                    || {
                        let t = c.begin_turn(&records, "node", &req)?;
                        let mut start = json!({
                            "type":"exec.started", "id":id,
                            "turnId":req["turnId"], "sessionId":req["sessionId"]
                        });
                        if case == "other_id" {
                            start["id"] = json!(Uuid::new_v4().to_string());
                        }
                        t.event(&start)?;
                        // Include real output, outside the interrupted-reader exception.
                        for _ in 0..4 {
                            t.event(&json!({"type":"exec.output","data":"YQo="}))?;
                        }
                        let mut reply = failure.clone();
                        match case {
                            "stale" => {
                                t.ledger.transaction(|tx| {
                                    tx.execute("UPDATE turns SET generation=generation+1", [])
                                })?;
                            }
                            "unconfirmed" => return Err(io::ErrorKind::WouldBlock.into()),
                            "different_code" => reply["code"] = json!("WORKER_RESULT_UNKNOWN"),
                            "foreign_session" => {
                                reply["sessionId"] = json!(Uuid::new_v4().to_string())
                            }
                            _ => (),
                        }
                        // There is intentionally no terminal row in SQLite.
                        Ok(reply)
                    },
                );
                assert_eq!(result.is_ok(), case != "unconfirmed");
            }
            let c = Coordinator::open(root).unwrap();
            let page = c.recover(&records, "node", &lookup).unwrap().unwrap();
            assert_eq!(page["reaped"].is_string(), case == "match", "{case}");
            if case == "match" {
                assert_eq!(page["result"], failure);
                assert_eq!(c.recover(&records, "node", &lookup).unwrap(), Some(page));
            }
            req["turnId"] = json!(Uuid::new_v4().to_string());
            assert_eq!(
                c.begin_turn(&records, "node", &req).is_ok(),
                case == "match"
            );
        }
    }

    #[test]
    fn restart_does_not_release_an_unverified_turn() {
        let (_tmp, root, records, req) = fixture();
        {
            let owner = Coordinator::open(root.clone()).unwrap();
            owner.begin_turn(&records, "node", &req).unwrap();
        }
        let owner = Coordinator::open(root).unwrap();
        let snapshot = owner
            .pipe_slots(&records, "node", 8)
            .unwrap()
            .snapshot(None)
            .unwrap();
        assert_eq!(snapshot["used"], 1);
        assert_eq!(snapshot["uncertain"], 1);
        assert_eq!(snapshot["generation"], 2);
    }

    #[test]
    fn fresh_history_requires_the_latest_turn_on_the_same_task() {
        let (_tmp, root, records, mut req) = fixture();
        let owner = Coordinator::open(root).unwrap();
        let task = "task-1";
        let previous = req["turnId"].clone();
        req["plan"] = json!({"scope":{"taskId":task}});
        req["history"] = json!({"profile":"a".repeat(64)});
        let done = json!({"type":"exec.done","result":{"exitCode":0,"signal":null}});
        let finish = |req: &Value| {
            owner
                .begin_turn(&records, "node", req)
                .unwrap()
                .finish_native(&done, false, Some(("test-scope", task, b"native-v1")))
                .unwrap();
        };
        let rejected = |req: &Value| {
            assert_eq!(
                owner
                    .begin_turn(&records, "node", req)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        };
        finish(&req);
        req["turnId"] = json!(Uuid::new_v4().to_string());
        req["history"] = json!({"profile":"b".repeat(64)});
        rejected(&req);
        req["history"]["previous"] = previous;
        req["plan"]["scope"]["taskId"] = json!("task-2");
        rejected(&req);
        req["plan"]["scope"]["taskId"] = json!(task);
        finish(&req);
        req["turnId"] = json!(Uuid::new_v4().to_string());
        rejected(&req);
    }

    #[test]
    fn restart_rejects_new_wire_id_and_changed_request() {
        let (_tmp, root, records, mut req) = fixture();
        let first = Coordinator::open(root.clone()).unwrap();
        let t = first.begin_turn(&records, "node", &req).unwrap();
        t.event(&json!({"type":"exec.started"})).unwrap();
        t.event(&json!({"type":"exec.output","seq":1})).unwrap();
        t.finish(&json!({"type":"exec.done","exitCode":0}), false)
            .unwrap();
        let file = root
            .parent()
            .unwrap()
            .join("ledger")
            .join(&t.ledger.owner)
            .join("turns.sqlite");
        drop(first);
        assert!(
            !String::from_utf8_lossy(&std::fs::read(&file).unwrap())
                .contains("private-command-marker")
        );
        req["id"] = json!(Uuid::new_v4().to_string());
        let next = Coordinator::open(root).unwrap();
        assert_eq!(
            next.begin_turn(&records, "node", &req)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        req["turn"]["command"] = json!("another");
        assert_eq!(
            next.begin_turn(&records, "node", &req)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let db = Connection::open(file).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT seq,generation,reaped=supervisor,(SELECT count(*) FROM events) FROM turns",
                [],
                |r| Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, i64>(3)?
                ))
            )
            .unwrap(),
            (2, 1, true, 2)
        );
    }
    #[test]
    fn missing_or_newer_store_never_reinitialized() {
        for missing in [true, false] {
            let (_tmp, root, records, mut req) = fixture();
            let first = Coordinator::open(root.clone()).unwrap();
            let t = first.begin_turn(&records, "node", &req).unwrap();
            let file = root
                .parent()
                .unwrap()
                .join("ledger")
                .join(&t.ledger.owner)
                .join("turns.sqlite");
            drop(first);
            if missing {
                std::fs::remove_file(&file).unwrap()
            } else {
                Connection::open(&file)
                    .unwrap()
                    .execute_batch("PRAGMA user_version=99")
                    .unwrap();
            }
            req["turnId"] = json!(Uuid::new_v4().to_string());
            let next = Coordinator::open(root).unwrap();
            assert!(next.begin_turn(&records, "node", &req).is_err());
            assert_eq!(file.exists(), !missing);
        }
    }
    #[test]
    fn previous_reader_releases_session_without_replaying_unknown_input() {
        for writable in [false, true] {
            let (_tmp, root, records, mut req) = fixture();
            let c = Coordinator::open(root.clone()).unwrap();
            let id = req["id"].as_str().unwrap().to_owned();
            let turn = req["turnId"].as_str().unwrap().to_owned();
            let session = req["sessionId"].as_str().unwrap().to_owned();
            let mut paths = vec![records.join("executions").join(&id)];
            if writable {
                paths.push(records.join("repo"));
            }
            let cancel = AtomicBool::new(false);
            let run = c.workspace(Uuid::try_parse(&id).unwrap(),"scope".to_owned(),&cancel,||Ok(paths.clone()),||{
                let t=c.begin_turn(&records,"node",&req).unwrap();
                for event in [json!({"type":"exec.started","id":id,"turnId":turn,"sessionId":session}),
                  json!({"type":"exec.ack","direction":"input","seq":0,"id":id,"turnId":turn,"sessionId":session})] {t.event(&event).unwrap();}
                Err(io::ErrorKind::Other.into())
            });
            assert!(run.is_err());
            let lookup = Recovery {
                session_id: session,
                turn_id: turn,
                after: Some(0),
                ack: None,
                cancel_unstarted: None,
            };
            assert!(
                c.recover(&records, "node", &lookup).unwrap().unwrap()["resultDigest"].is_null()
            );
            drop(c);
            let c = Coordinator::open(root).unwrap();
            let result = c.recover(&records, "node", &lookup).unwrap().unwrap();
            assert_eq!(result["resultDigest"].is_null(), writable);
            if !writable {
                assert_eq!(result["result"]["code"], "WORKER_RESULT_UNKNOWN");
            }
            assert!(c.begin_turn(&records, "node", &req).is_err());
            req["turnId"] = json!(Uuid::new_v4().to_string());
            assert_eq!(c.begin_turn(&records, "node", &req).is_ok(), !writable);
        }
    }
    #[test]
    fn pending_quarantines_only_one_session_across_restart() {
        let (_tmp, root, records, mut req) = fixture();
        let c = Coordinator::open(root.clone()).unwrap();
        let t = c.begin_turn(&records, "node", &req).unwrap();
        t.input(&json!({"type":"exec.input","seq":1,"data":"private-input-marker"}))
            .unwrap();
        t.cancel().unwrap();
        let file = root
            .parent()
            .unwrap()
            .join("ledger")
            .join(&t.ledger.owner)
            .join("turns.sqlite");
        drop(c);
        let db = Connection::open(&file).unwrap();
        let row = db
            .query_row(
                "SELECT cancelled,length(input_digest) FROM turns",
                [],
                |r| Ok((r.get::<_, bool>(0)?, r.get::<_, i64>(1)?)),
            )
            .unwrap();
        assert_eq!(row, (true, 64));
        drop(db);
        assert!(
            !String::from_utf8_lossy(&std::fs::read(file).unwrap())
                .contains("private-input-marker")
        );
        let c = Coordinator::open(root).unwrap();
        req["turnId"] = json!(Uuid::new_v4().to_string());
        assert_eq!(
            c.begin_turn(&records, "node", &req).err().unwrap().kind(),
            io::ErrorKind::WouldBlock
        );
        req["sessionId"] = json!(Uuid::new_v4().to_string());
        assert!(c.begin_turn(&records, "node", &req).is_ok());
    }

    #[test]
    fn cancel_only_unreserved_dispatches_from_an_earlier_instance_generation() {
        for scenario in [
            "clean",
            "reserved",
            "wrong-instance",
            "current",
            "admitted",
            "new-session",
            "different-turn",
        ] {
            let (_tmp, root, records, req) = fixture();
            let prior = Coordinator::open(root.clone()).unwrap();
            let mut old = req.clone();
            old["turnId"] = json!(Uuid::new_v4().to_string());
            old["id"] = json!(Uuid::new_v4().to_string());
            if scenario == "new-session" {
                old["sessionId"] = json!(Uuid::new_v4().to_string());
            }
            let t = prior.begin_turn(&records, "node", &old).unwrap();
            t.event(&json!({"type":"exec.started"})).unwrap();
            t.finish(&json!({"type":"exec.done"}), false).unwrap();
            let instance = t.ledger.instance.clone();
            if scenario == "reserved" {
                let id = Uuid::parse_str(req["id"].as_str().unwrap()).unwrap();
                let run = prior.workspace(
                    id,
                    "scope".into(),
                    &AtomicBool::new(false),
                    || Ok(vec![records.join("executions").join(id.to_string())]),
                    || Err(io::ErrorKind::WouldBlock.into()),
                );
                assert!(run.is_err());
            }
            if scenario == "admitted" || scenario == "different-turn" {
                let mut active = req.clone();
                if scenario == "different-turn" {
                    active["turnId"] = json!(Uuid::new_v4().to_string());
                }
                prior.begin_turn(&records, "node", &active).unwrap();
            }
            drop(prior);
            let c = Coordinator::open(root.clone()).unwrap();
            let mut lookup = json!({"turnId":req["turnId"],"sessionId":req["sessionId"],"after":0});
            let query = |value: Value| {
                c.recover(&records, "node", &serde_json::from_value(value).unwrap())
                    .unwrap()
            };
            let before = query(lookup.clone());
            lookup["cancelUnstarted"] = json!({
                "requestId":req["id"],"instance":if scenario=="wrong-instance"{Uuid::new_v4().to_string()}else{instance},
                "generation":if scenario=="current"{2}else{1},
            });
            let after = query(lookup.clone());
            if scenario != "clean" {
                assert_eq!(before, after, "{scenario}");
                assert_eq!(
                    query(json!({"turnId":req["turnId"],"sessionId":req["sessionId"],"after":0})),
                    before
                );
                continue;
            }
            assert!(before.is_none());
            let page = after.unwrap();
            assert_eq!(page["result"]["code"], "WORKER_TURN_CANCELLED");
            assert_eq!(page["result"]["id"], req["id"]);
            assert_eq!(page["generation"], 2);
            assert_eq!(page["lastSeq"], 0);
            assert_eq!(page["cancelled"], true);
            assert_eq!(page["inputDigest"], "");
            assert!(page["reaped"].is_string());
            assert_eq!(query(lookup.clone()), Some(page.clone()));
            assert!(c.begin_turn(&records, "node", &req).is_err());
            let id = Uuid::parse_str(req["id"].as_str().unwrap()).unwrap();
            assert!(
                c.workspace(
                    id,
                    "scope".into(),
                    &AtomicBool::new(false),
                    || Ok(vec![records.join("executions").join(id.to_string())]),
                    || panic!("late dispatch")
                )
                .is_err()
            );
            drop(c);
            let restarted = Coordinator::open(root).unwrap();
            let mut retry = req.clone();
            retry["id"] = json!(Uuid::new_v4().to_string());
            assert!(restarted.begin_turn(&records, "node", &retry).is_err());
            lookup.as_object_mut().unwrap().remove("cancelUnstarted");
            assert_eq!(
                restarted
                    .recover(&records, "node", &serde_json::from_value(lookup).unwrap())
                    .unwrap(),
                Some(page)
            );
        }
    }
    #[test]
    fn only_a_matching_reaped_writer_releases_paths_without_replaying() {
        for case in [
            "reaped",
            "pending",
            "reader",
            "foreign",
            "altered",
            "supervisor",
            "unstarted",
            "generation",
            "cancelled",
            "other_error",
        ] {
            let (_tmp, root, records, req) = fixture();
            let c = Coordinator::open(root.clone()).unwrap();
            let id = req["id"].as_str().unwrap();
            let key = Uuid::parse_str(id).unwrap();
            let path = records.join("repository");
            let paths = || Ok(vec![records.join("executions").join(id), path.clone()]);
            let stop = AtomicBool::new(false);
            let kind = if case == "reader" {
                "workspace"
            } else {
                "workspace-write"
            };
            let error = json!({
                "id":id,"type":"exec.error","turnId":req["turnId"],"sessionId":req["sessionId"],
                "code":"WORKER_RESULT_UNKNOWN","status":409,"message":"Worker execution failed"
            });
            // A previous Worker persisted the final failure but returned WouldBlock
            // to its workspace coordinator even after closing the supervisor.
            c.workspace_with_kind(kind, key, "scope".into(), &stop, paths, || {
                let t = c.begin_turn(&records, "node", &req)?;
                if case != "unstarted" {
                    let mut start = json!({
                        "id":id, "type":"exec.started", "turnId":req["turnId"], "sessionId":req["sessionId"]
                    });
                    if case == "foreign" {
                        start["turnId"] = json!(Uuid::new_v4().to_string());
                    }
                    t.event(&start)?;
                }
                if case != "pending" {
                    let mut result = error.clone();
                    if case == "other_error" {
                        result["code"] = json!("WORKER_TIMEOUT");
                    }
                    t.finish(&result, case == "cancelled")?;
                }
                let sql = match case {
                    "altered" => Some("UPDATE turns SET result_digest='changed'"),
                    "supervisor" => Some("UPDATE turns SET reaped='other'"),
                    "generation" => Some("UPDATE turns SET generation=generation+1"),
                    _ => None,
                };
                if let Some(sql) = sql {
                    t.ledger.transaction(|tx| tx.execute(sql, []))?;
                }
                Err(io::ErrorKind::WouldBlock.into())
            }).unwrap_err();
            drop(c);
            let c = Coordinator::open(root).unwrap();
            c.prepare_turns(&records, "node").unwrap();
            let replay = c.workspace_with_kind(kind, key, "scope".into(), &stop, paths, || {
                panic!("replayed previous write")
            });
            let next = c.workspace(
                Uuid::new_v4(),
                "new".into(),
                &stop,
                || Ok(vec![path.clone()]),
                || Ok(json!("next")),
            );
            if case == "reaped" {
                assert_eq!(replay.unwrap(), error);
                assert_eq!(next.unwrap(), "next");
                assert!(c.begin_turn(&records, "node", &req).is_err());
            } else {
                assert_eq!(
                    replay.unwrap_err().kind(),
                    io::ErrorKind::WouldBlock,
                    "{case}"
                );
                assert_eq!(
                    next.unwrap_err().kind(),
                    io::ErrorKind::WouldBlock,
                    "{case}"
                );
            }
        }
    }
    #[test]
    fn transient_reader_does_not_drop_or_duplicate_a_frame() {
        let (_tmp, root, records, req) = fixture();
        let c = Coordinator::open(root).unwrap();
        let turn = c.begin_turn(&records, "node", &req).unwrap();
        let reader = Connection::open(turn.ledger.dir.join("turns.sqlite")).unwrap();
        reader
            .execute_batch("BEGIN; SELECT seq FROM turns;")
            .unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(2100));
            reader.execute_batch("ROLLBACK").unwrap();
            reader
        });
        let frame = turn.event(&json!({"type":"exec.output","seq":0}));
        let db = release.join().unwrap();
        frame.unwrap();
        let state: (i64, i64) = db
            .query_row(
                "SELECT seq,(SELECT count(*) FROM events) FROM turns",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, (1, 1));
    }
    #[test]
    fn busy_rollback_preserves_exit_journal_and_other_sessions() {
        let (_tmp, root, records, mut req) = fixture();
        let c = Coordinator::open(root).unwrap();
        let first = c.begin_turn(&records, "node", &req).unwrap();
        first
            .ledger
            .connection
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .busy_timeout(Duration::from_millis(5))
            .unwrap();
        let reader = Connection::open(first.ledger.dir.join("turns.sqlite")).unwrap();
        reader
            .execute_batch("BEGIN; SELECT seq FROM turns;")
            .unwrap();
        let failure = first
            .event(&json!({"type":"exec.output","seq":1}))
            .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::WouldBlock);
        reader.execute_batch("ROLLBACK").unwrap();
        first
            .finish(
                &json!({"type":"exec.error","code":"WORKER_RESULT_UNKNOWN"}),
                false,
            )
            .unwrap();
        let state: (i64, bool, i64) = reader
            .query_row(
                "SELECT seq,reaped=supervisor,(SELECT count(*) FROM events) FROM turns",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(state, (0, true, 0));
        req["sessionId"] = json!(Uuid::new_v4().to_string());
        req["turnId"] = json!(Uuid::new_v4().to_string());
        assert!(c.begin_turn(&records, "node", &req).is_ok());
    }
    #[test]
    fn failed_event_write_freezes_admission_and_never_returns_success() {
        let (_tmp, root, records, mut req) = fixture();
        let c = Coordinator::open(root).unwrap();
        let t = c.begin_turn(&records, "node", &req).unwrap();
        t.ledger
            .connection
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .execute_batch("PRAGMA query_only=ON")
            .unwrap();
        assert!(t.event(&json!({"type":"exec.started"})).is_err());
        assert!(t.finish(&json!({"type":"exec.done"}), false).is_err());
        req["turnId"] = json!(Uuid::new_v4().to_string());
        req["sessionId"] = json!(Uuid::new_v4().to_string());
        assert!(c.begin_turn(&records, "node", &req).is_err());
    }
    #[test]
    fn recover_original_generation_and_only_compact_on_exact_ack() {
        let (_tmp, root, records, req) = fixture();
        let c = Coordinator::open(root.clone()).unwrap();
        let t = c.begin_turn(&records, "node", &req).unwrap();
        t.event(&json!({"type":"exec.started"})).unwrap();
        t.event(&json!({"type":"exec.output","data":"sample"}))
            .unwrap();
        t.finish(&json!({"type":"exec.done","result":{"exitCode":0}}), false)
            .unwrap();
        drop(c);
        let c = Coordinator::open(root.clone()).unwrap();
        let mut lookup = Recovery {
            session_id: req["sessionId"].as_str().unwrap().into(),
            turn_id: req["turnId"].as_str().unwrap().into(),
            ack: None,
            cancel_unstarted: None,
            after: Some(1),
        };
        let query = |c: &Coordinator, q: &Recovery| c.recover(&records, "node", q).unwrap();
        let before = query(&c, &lookup).unwrap();
        assert_eq!(before["generation"], 1);
        assert_eq!(before["event"]["data"], "sample");
        assert_eq!(before["seq"], 2);
        assert_eq!(before["result"]["result"]["exitCode"], 0);
        let mut proof = json!({"instance":before["instance"],"generation":1,"lastSeq":2,"resultDigest":before["resultDigest"],"reaped":before["reaped"]});
        lookup.after = None;
        for (key, value) in [
            ("instance", json!("foreign")),
            ("generation", json!(2)),
            ("lastSeq", json!(1)),
            ("resultDigest", json!("wrong")),
            ("reaped", json!("stale")),
        ] {
            let old = proof[key].take();
            proof[key] = value;
            lookup.ack = Some(serde_json::from_value(proof.clone()).unwrap());
            assert!(query(&c, &lookup).is_none());
            proof[key] = old;
        }
        lookup.ack = None;
        lookup.after = Some(1);
        assert_eq!(query(&c, &lookup).unwrap(), before);
        lookup.ack = Some(serde_json::from_value(proof).unwrap());
        lookup.after = None;
        let summary = query(&c, &lookup).unwrap();
        assert_eq!(summary["acknowledged"], true);
        assert_eq!(summary["summary"]["exitCode"], 0);
        assert!(summary.get("result").is_none());
        drop(c);
        let next = Coordinator::open(root).unwrap();
        assert_eq!(query(&next, &lookup).unwrap(), summary);
        lookup.ack = None;
        lookup.after = Some(0);
        assert_eq!(query(&next, &lookup).unwrap(), summary);
        assert!(next.begin_turn(&records, "node", &req).is_err());
    }
    #[test]
    fn parallel_reservations_start_only_once() {
        let (_tmp, root, records, req) = fixture();
        let c = Coordinator::open(root).unwrap();
        std::thread::scope(|s| {
            let threads: Vec<_> = (0..8)
                .map(|_| s.spawn(|| c.begin_turn(&records, "node", &req).is_ok()))
                .collect();
            assert_eq!(
                threads
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .filter(|v| *v)
                    .count(),
                1
            );
        });
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Recovery {
    pub turn_id: String,
    pub session_id: String,
    pub after: Option<u64>,
    pub ack: Option<ReceiptAck>,
    pub cancel_unstarted: Option<CancelUnstarted>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CancelUnstarted {
    pub request_id: String,
    pub instance: String,
    pub generation: u64,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReceiptAck {
    instance: String,
    generation: u64,
    last_seq: u64,
    result_digest: String,
    reaped: String,
}
