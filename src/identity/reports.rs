use super::*;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX: usize = 512;
const WEEK: u64 = 7 * 24 * 3600;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    at: u64,
    identity: Value,
    outcome: Option<Value>,
}

fn valid_row(row: &Row) -> bool {
    let id = &row.identity;
    let scope = &id["scope"];
    let bounded = |value: &Value| {
        value
            .as_u64()
            .is_some_and(|n| (1..=9_007_199_254_740_991).contains(&n))
    };
    id.as_object().is_some_and(|o| o.len() == 9)
        && id["version"] == 2
        && ["nodeId", "sessionId", "requestId", "turnId", "connectionId"]
            .iter()
            .all(|k| {
                id[*k]
                    .as_str()
                    .is_some_and(|s| s.len() == 36 && uuid::Uuid::try_parse(s).is_ok())
            })
        && bounded(&id["dispatchSeq"])
        && bounded(&id["attempt"])
        && scope.as_object().is_some_and(|o| o.len() == 3)
        && ["projectId", "taskId", "profileId"].iter().all(|k| {
            scope[*k].as_str().is_some_and(|s| {
                (1..=128).contains(&s.len())
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
            })
        })
        && row.outcome.as_ref().is_none_or(|v| {
            if v == &json!({"kind":"not_started"}) {
                return true;
            }
            v.as_object().is_some_and(|o| {
                o.len() == 3 && o.contains_key("exitCode") && o.contains_key("signal")
            }) && matches!(
                v["kind"].as_str(),
                Some("cancelled" | "terminated" | "exited")
            ) && ((v["exitCode"]
                .as_i64()
                .is_some_and(|n| i32::try_from(n).is_ok())
                && v["signal"].is_null())
                || (v["exitCode"].is_null()
                    && matches!(
                        v["signal"].as_str(),
                        Some(
                            "SIGHUP"
                                | "SIGINT"
                                | "SIGQUIT"
                                | "SIGABRT"
                                | "SIGKILL"
                                | "SIGSEGV"
                                | "SIGPIPE"
                                | "SIGTERM"
                        )
                    )))
        })
}

impl crate::execution::Config {
    // The parent is namespaced by the current pairing. No prompt or output
    // belongs in the report file. Old pairings are never enumerated.
    fn reports<T>(
        &self,
        update: impl FnOnce(&mut Vec<Row>, u64) -> io::Result<T>,
    ) -> io::Result<T> {
        let path = self
            .history
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let dir = Directory::open(path.clone(), true)?;
        let key = OsString::from("reports.lock");
        match dir.create(&key) {
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        let lock = CheckedPath::inspect(dir, key, true)?;
        let guard = lock.open()?;
        let until = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            match guard.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < until => {
                    std::thread::sleep(std::time::Duration::from_millis(5))
                }
                Err(e) => return Err(e.into()),
            }
        }
        lock.verify()?;
        let file = CheckedPath::inspect(lock.directory, "reports.json".into(), true)?;
        let mut rows: Vec<Row> = if file.id.is_some() {
            serde_json::from_str(&file.read(4 * 1024 * 1024)?)?
        } else {
            Vec::new()
        };
        require(rows.len() <= MAX && rows.iter().all(valid_row))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        rows.retain(|r| now.saturating_sub(r.at) <= WEEK);
        let result = update(&mut rows, now)?;
        require(rows.iter().all(valid_row))?;
        require(serde_json::to_vec(&rows)?.len() <= 4 * 1024 * 1024)?;
        while rows.len() > MAX {
            let pos = rows
                .iter()
                .position(|r| r.outcome.is_some())
                .ok_or(io::ErrorKind::WouldBlock)?;
            rows.remove(pos);
        }
        let old = file.id.map(|_| file.open()).transpose()?;
        Transaction::begin(file, old)?.publish_bytes(|w| Ok(serde_json::to_writer(w, &rows)?))?;
        Ok(result)
    }
    pub(crate) fn recent_reports(&self, connection: &str) -> io::Result<Vec<Value>> {
        self.reports(|rows,_|{
            let allowed=|scope:&Value|self.policy.scope_mode.as_deref()==Some("agent_bound") ||
                self.policy.project_ids.iter().any(|x|scope["projectId"]==*x)||
                self.policy.task_ids.iter().any(|x|scope["taskId"]==*x)||
                self.policy.profile_ids.iter().any(|x|scope["profileId"]==*x);
            Ok(rows.iter().filter_map(|r|{
                let id=&r.identity;
                let observation=r.outcome.as_ref()?;
                (id["connectionId"]!=connection && id["nodeId"]==self.node_id&&allowed(&id["scope"])).then(||json!({
                    "type":"session.evidence.v2","id":id["requestId"],"identity":id,"connectionId":connection,"observation":observation
                }))
            }).collect())
        })
    }
    pub(crate) fn reserve_report(&self, id: &Value) -> io::Result<()> {
        self.reports(|rows, at| {
            require(
                !rows
                    .iter()
                    .any(|r| r.identity["requestId"] == id["requestId"]),
            )?;
            rows.push(Row {
                at,
                identity: id.clone(),
                outcome: None,
            });
            Ok(())
        })
    }
    pub(crate) fn complete_report(&self, id: &Value, observation: &Value) -> io::Result<()> {
        self.reports(|rows, at| {
            let entry = rows
                .iter_mut()
                .find(|r| r.identity == *id && r.outcome.is_none())
                .ok_or(io::ErrorKind::InvalidData)?;
            entry.outcome = Some(observation.clone());
            entry.at = at;
            Ok(())
        })
    }
}
