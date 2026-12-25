use super::*;
use std::collections::VecDeque;
const INVALID: u16 = 4008;

#[derive(Default)]
pub struct Reports {
    connection: Option<String>,
    last: u64,
    pending: Option<Value>,
    queued: VecDeque<Value>,
    active: bool,
    synced: bool,
    refusal: Option<Vec<u8>>,
    reply: Option<Vec<u8>>,
}

fn uuid(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() == 36 && uuid::Uuid::try_parse(s).is_ok())
}
impl Reports {
    pub fn negotiate(
        &mut self,
        config: Option<&Config>,
        probe: &Value,
    ) -> Result<Option<Value>, u16> {
        self.active = false;
        self.pending = None;
        self.queued.clear();
        let Some(cfg) =
            config.filter(|c| c.history.is_some() && !c.policy.allowed_roots.is_empty())
        else {
            return Ok(None);
        };
        let Some(challenge) = probe.get("turnEvidence") else {
            return Ok(None);
        };
        if challenge["version"] != 2
            || challenge["nodeId"] != cfg.node_id
            || !uuid(&challenge["nodeId"])
            || !uuid(&challenge["connectionId"])
            || challenge.as_object().is_none_or(|o| o.len() != 3)
        {
            return Err(INVALID);
        }
        let key = challenge["connectionId"].as_str().unwrap();
        if self.connection.as_deref().is_some_and(|k| k != key) {
            return Err(INVALID);
        }
        self.connection = Some(key.into());
        let Ok(rows) = cfg.recent_reports(key) else {
            return Ok(None);
        };
        if !self.synced {
            self.queued = rows.into();
        }
        self.pending = Some(challenge.clone());
        Ok(self.pending.clone())
    }
    pub fn sent(&mut self, bytes: &[u8]) {
        if self.pending.is_none() || !bytes.windows(12).any(|s| s == b"probe.result") {
            return;
        }
        if let Ok(reply) = serde_json::from_slice::<Value>(bytes)
            && reply["type"] == "probe.result"
            && reply.get("turnEvidence") == self.pending.as_ref()
        {
            self.active = true;
            self.pending = None;
        }
    }
    // Send an admission refusal only after its matching not_started report.
    pub fn ordered(&mut self, reply: Vec<u8>) -> Vec<u8> {
        if let Some(report) = self.refusal.take() {
            self.reply = Some(reply);
            return report;
        }
        reply
    }
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        if let Some(reply) = self.reply.take() {
            return Some(reply);
        }
        if !self.active {
            return None;
        }
        let frame = self.queued.pop_front();
        if self.queued.is_empty() {
            self.synced = true;
        }
        frame.map(|v| v.to_string().into_bytes())
    }
    pub fn reserve(&mut self, cfg: &Config, req: &Value) -> Result<(), u16> {
        let Some(id) = req.get("evidence") else {
            return Ok(());
        };
        if !self.active
            || id["version"] != 2
            || id["nodeId"] != cfg.node_id
            || id["connectionId"].as_str() != self.connection.as_deref()
            || id["scope"] != req["plan"]["scope"]
            || id["sessionId"] != req["sessionId"]
            || id["requestId"] != req["id"]
            || !uuid(&id["turnId"])
            || !uuid(&id["requestId"])
            || req
                .get("executionBinding")
                .is_some_and(|b| b["turnId"] != id["turnId"])
            || !["attempt", "dispatchSeq"].iter().all(|k| {
                id[*k]
                    .as_u64()
                    .is_some_and(|n| (1..=9_007_199_254_740_991).contains(&n))
            })
        {
            return Err(INVALID);
        }
        let seq = id["dispatchSeq"].as_u64().unwrap();
        if seq <= self.last {
            return Err(INVALID);
        }
        self.last = seq;
        cfg.reserve_report(id).map_err(|_| INVALID)
    }
}

fn report(id: &Value, observation: &Value) -> Event {
    Event(json!({"type":"session.evidence.v2","id":id["requestId"],"connectionId":id["connectionId"],"identity":id,"observation":observation}).to_string().into_bytes(),None)
}
impl Wire {
    pub(super) fn started(&self, tx: &Sender<Event>) -> io::Result<()> {
        if let Some(id) = &self.evidence {
            tx.blocking_send(report(id, &json!({"kind":"started"})))
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Ok(())
    }
    pub(super) fn finish_report(
        &self,
        cfg: &Config,
        tx: &Sender<Event>,
        outcome: &io::Result<Value>,
        cancelled: bool,
    ) {
        let Some(id) = &self.evidence else { return };
        let observation = if !self.spawned {
            json!({"kind":"not_started"})
        } else if let Some(status) = &self.stopped {
            json!({"kind":if cancelled{"cancelled"}else if outcome.is_ok(){"exited"}else{"terminated"},"exitCode":status["exitCode"],"signal":status["signal"]})
        } else {
            return;
        };
        if cfg.complete_report(id, &observation).is_ok() {
            let _ = tx.blocking_send(report(id, &observation));
        }
    }
}

impl Executor {
    pub fn admit(&mut self, id: &str, req: Value) -> Result<Result<(), u16>, u16> {
        let proof = req.get("evidence").cloned();
        let Some(cfg) = self.config.clone() else {
            return Ok(Err(403));
        };
        self.reports.reserve(&cfg, &req)?;
        let result = self.start(id, req);
        if result.is_err()
            && let Some(identity) = proof
        {
            let observation = json!({"kind":"not_started"});
            cfg.complete_report(&identity, &observation)
                .map_err(|_| 4011u16)?;
            self.reports.refusal = Some(report(&identity, &observation).0);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn report_requires_same_scope_new_sequence_and_original_pair() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let work = dir.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let node = Uuid::new_v4().to_string();
        let mut cfg = identity::execution_in(None, Some(&work), "test", &state).unwrap();
        cfg.history = Some(state.join("workers/history/pair"));
        cfg.node_id = node.clone();
        let probe = || json!({"turnEvidence":{"version":2,"nodeId":node,"connectionId":Uuid::new_v4().to_string()}});
        let first = probe();
        let id = Uuid::new_v4().to_string();
        let session = Uuid::new_v4().to_string();
        let turn = Uuid::new_v4().to_string();
        let scope = json!({"projectId":"p","taskId":"t","profileId":"a"});
        let req = json!({"id":id,"sessionId":session,"executionBinding":{"turnId":turn},"plan":{"scope":scope},
            "evidence":{"version":2,"nodeId":node,"connectionId":first["turnEvidence"]["connectionId"],"requestId":id,
                "attempt":1,"dispatchSeq":1,"turnId":turn,"sessionId":session,"scope":scope}});
        let mut reports = Reports::default();
        let activate = |reports: &mut Reports, probe: &Value, cfg: &Config| {
            let granted = reports.negotiate(Some(cfg), probe).unwrap().unwrap();
            reports.sent(
                json!({"type":"probe.result","turnEvidence":granted})
                    .to_string()
                    .as_bytes(),
            );
        };
        assert!(reports.reserve(&cfg, &req).is_err());
        activate(&mut reports, &first, &cfg);
        let mut wrong = req.clone();
        wrong["plan"]["scope"]["taskId"] = json!("other");
        assert!(reports.reserve(&cfg, &wrong).is_err());
        reports.reserve(&cfg, &req).unwrap();
        assert!(reports.reserve(&cfg, &req).is_err());
        let second = probe();
        assert!(reports.negotiate(Some(&cfg), &second).is_err());
        assert!(cfg.recent_reports("later").unwrap().is_empty());
        cfg.complete_report(&req["evidence"], &json!({"kind":"not_started"}))
            .unwrap();
        assert!(
            cfg.complete_report(&req["evidence"], &json!({"kind":"not_started"}))
                .is_err()
        );
        let path = cfg.history.as_ref().unwrap().join("reports.json");
        let bytes = std::fs::read(&path).unwrap();
        for field in ["identity", "outcome"] {
            let mut stored: Value = serde_json::from_slice(&bytes).unwrap();
            stored[0][field]["prompt"] = json!("not report data");
            std::fs::write(&path, stored.to_string()).unwrap();
            assert!(cfg.recent_reports("later").is_err());
        }
        std::fs::write(&path, bytes).unwrap();
        let mut resumed = Reports::default();
        activate(&mut resumed, &second, &cfg);
        let row: Value = serde_json::from_slice(&resumed.pop().unwrap()).unwrap();
        assert_eq!(row["identity"], req["evidence"]);
        assert_eq!(row["connectionId"], second["turnEvidence"]["connectionId"]);
        assert!(resumed.pop().is_none());
        cfg.history = Some(state.join("workers/history/other"));
        assert!(cfg.recent_reports("later").unwrap().is_empty());
    }
}
