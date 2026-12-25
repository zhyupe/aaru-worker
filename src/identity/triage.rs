use super::*;
use serde_json::json;

// Only triage keeps a native conversation. Work turns always use the worktree.
#[derive(Clone)]
pub(crate) struct TriageHistory {
    root: PathBuf,
    key: OsString,
    adapter: String,
}

impl TriageHistory {
    pub(crate) fn bind(root: &Path, req: &Value) -> io::Result<Self> {
        let plan = &req["plan"];
        let scope = &plan["scope"];
        let adapter = &req["turn"]["adapterKind"];
        let raw = serde_json::to_vec(&json!([
            scope["projectId"],
            scope["taskId"],
            scope["profileId"],
            plan["workspaceDir"],
            req["sessionId"],
            adapter
        ]))?;
        let record = Self {
            root: root.to_owned(),
            key: format!("{:x}", Sha256::digest(raw)).into(),
            adapter: adapter
                .as_str()
                .ok_or(io::ErrorKind::InvalidInput)?
                .to_owned(),
        };
        if let Some(id) = req["turn"]["vendorSessionId"].as_str() {
            let target = record.file(false)?;
            require(target.read(36)? == id)?;
        }
        Ok(record)
    }

    fn file(&self, create: bool) -> io::Result<CheckedPath> {
        CheckedPath::inspect(
            Directory::open(self.root.clone(), create)?,
            self.key.clone(),
            true,
        )
    }

    pub(crate) fn observe(&self, line: &str, v2: bool) -> io::Result<bool> {
        let Ok(e) = serde_json::from_str::<Value>(line) else {
            return Ok(false);
        };
        let id = match self.adapter.as_str() {
            "codex" if e["type"] == "thread.started" => {
                if e["thread_id"].is_null() {
                    &e["session_id"]
                } else {
                    &e["thread_id"]
                }
            }
            "claude" if e["type"] == "system" && e["subtype"] == "init" => &e["session_id"],
            "omp"
                if e["type"] == "response"
                    && e["command"] == "get_state"
                    && (e["success"] == true || (!v2 && e.get("success").is_none()))
                    && e["error"].is_null()
                    && e["errorMessage"].is_null()
                    && (e.get("status").is_none() || e["status"] == "success")
                    && e["data"]["error"].is_null() =>
            {
                &e["data"]["sessionId"]
            }
            _ => return Ok(false),
        };
        let Some(id) = id
            .as_str()
            .filter(|s| s.len() == 36 && Uuid::try_parse(s).is_ok())
        else {
            return Ok(false);
        };
        let target = self.file(true)?;
        let old = target.id.map(|_| target.open()).transpose()?;
        Transaction::begin(target, old)?.publish_bytes(|out| out.write_all(id.as_bytes()))?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_matching_native_init_authorizes_triage_resume() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("history");
        let id = Uuid::new_v4().to_string();
        let mut req = json!({"plan":{"scope":{"projectId":"p","taskId":"t","profileId":"a"},"workspaceDir":"w"},"sessionId":"s","turn":{"adapterKind":"omp"}});
        let record = TriageHistory::bind(&root, &req).unwrap();
        let mut state = json!({"type":"response","command":"get_state","data":{"sessionId":id}});
        assert!(!record.observe(&state.to_string(), true).unwrap());
        req["turn"]["vendorSessionId"] = json!(id);
        assert!(TriageHistory::bind(&root, &req).is_err());
        assert!(!root.exists());
        state["success"] = json!(true);
        assert!(record.observe(&state.to_string(), true).unwrap());
        TriageHistory::bind(&root, &req).unwrap();
        for ptr in [
            "/sessionId",
            "/plan/workspaceDir",
            "/plan/scope/taskId",
            "/plan/scope/profileId",
            "/plan/scope/projectId",
            "/turn/adapterKind",
            "/turn/vendorSessionId",
        ] {
            let mut other = req.clone();
            *other.pointer_mut(ptr).unwrap() = json!("changed");
            assert!(TriageHistory::bind(&root, &other).is_err());
        }
        assert!(TriageHistory::bind(d.path(), &req).is_err());
    }
}
