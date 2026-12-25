use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use regex::Regex;
use std::sync::LazyLock;

fn valid(file: &str) -> bool {
    static RESERVED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(?:\.git$|git~[1-9]\d*$|(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³]) *(?:\.|$))").unwrap()
    });
    file.len() <= 4096
        && file.split('/').all(|part| {
            !part.is_empty()
                && part.len() <= 255
                && !part.ends_with(['.', ' '])
                && !part.contains(['<', '>', ':', '"', '|', '?', '*', '\\'])
                && !part.chars().any(char::is_control)
                && !RESERVED.is_match(part)
        })
}

impl Config {
    fn transfer(&self, req: &Value, cancel: &AtomicBool) -> Option<Value> {
        if !self.current() || cancel.load(Ordering::Acquire) {
            return None;
        }
        let plan = &req["plan"];
        let dir = self.directory(plan)?;
        let file = req["file"].as_str()?;
        let id = &req["id"];
        let read = req["type"] == "handoff.read";
        let upload = req["type"] == "task.upload";
        if upload {
            if !valid(file) || file.strip_prefix("scratch/uploads/")?.contains('/') {
                return None;
            }
        } else {
            if !read {
                self.runner(req, &req["runnerExclusions"])?;
            }
            let files = req["files"].as_array()?;
            if !files.contains(&req["file"]) {
                return None;
            }
            let mut names = Vec::new();
            for name in files {
                let raw = name.as_str()?;
                if !valid(raw) {
                    return None;
                }
                let mut parts = raw.split('/');
                match (parts.next()?, parts.next()?) {
                    ("scratch" | "artifacts", _) => {}
                    ("repos", slug)
                        if read && plan["kind"] != "triage" && parts.next().is_some() =>
                    {
                        let repo = plan["repos"]
                            .as_array()?
                            .iter()
                            .find(|r| r["repoSlug"] == slug && r["read"] != true)?;
                        let source = std::path::Path::new(repo["sourceDir"].as_str()?);
                        if !self
                            .policy
                            .allowed_roots
                            .iter()
                            .any(|root| identity::contains(root.as_ref(), source))
                            || identity::canonical(source).ok()? != source
                        {
                            return None;
                        }
                    }
                    _ => return None,
                }
                names.push(format!("{}/", raw.to_uppercase()));
            }
            names.sort();
            if names.windows(2).any(|pair| pair[1].starts_with(&pair[0])) {
                return None;
            }
        }
        let path = dir.join(file);
        if read {
            let data = identity::attachment(&path, None).ok()?;
            Some(json!({"type":"handoff.data","id":id,"data":STANDARD.encode(data)}))
        } else {
            let bytes = STANDARD.decode(req["data"].as_str()?).ok()?;
            if upload && bytes.is_empty() {
                return None;
            }
            let key = uuid::Uuid::try_parse(id.as_str()?).ok()?;
            let root = self.records.parent()?.join("node-coordinator");
            let coordinator = self
                .coordinator
                .get_or_init(|| identity::Coordinator::open(root));
            use sha2::{Digest, Sha256};
            let scope = format!(
                "{:x}",
                Sha256::digest(serde_json::to_vec(&(&self.node_id, &self.records, req)).ok()?)
            );
            let outcome = coordinator
                .as_ref()
                .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))
                .and_then(|service| {
                    service.publish(key, scope, &path, &bytes, cancel, || {
                        self.current() && self.directory(plan).as_ref() == Some(&dir)
                    })
                });
            match outcome {
                Ok(_) => {
                    Some(json!({"type":if upload{"task.uploaded"}else{"handoff.written"},"id":id}))
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Some(
                    json!({"type":"task.error","id":id,"status":409,"code":"HANDOFF_CONFLICT","message":"File already exists with different content"}),
                ),
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => Some(
                    json!({"type":"task.error","id":id,"status":409,"code":"IDEMPOTENCY_CONFLICT","message":"Operation identity mismatch"}),
                ),
                Err(_) => Some(
                    json!({"type":"task.error","id":id,"status":502,"code":"WORKER_TASK_FAILED","message":"Check original operation before retrying"}),
                ),
            }
        }
    }
}
impl Executor {
    pub(crate) fn transfer(&mut self, id: &str, input: Value) -> bool {
        let Some(config) = self.config.clone() else {
            return false;
        };
        if self.jobs.len() >= 8 || self.jobs.contains_key(id) {
            return false;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let tx = self.tx.clone();
        let key = id.to_owned();
        let Ok(thread)=thread::Builder::new().spawn(move||{
            let reply=config.transfer(&input,&stop).unwrap_or_else(||json!({"type":"task.error","id":key,"status":403,"code":"WORKER_SCOPE_FORBIDDEN","message":"Worker file access denied"}));
            let _=tx.blocking_send(Event(reply.to_string().into_bytes(),Some(key)));
        })else{return false};
        self.jobs.insert(id.to_owned(), Job { cancel, thread });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn portable_paths_and_replay() {
        for bad in [
            "../x",
            "scratch/.git/x",
            "artifacts/NUL.txt",
            "scratch/a:b",
            "scratch/a\\b",
            "scratch//x",
        ] {
            assert!(!valid(bad));
        }
        let dir = tempfile::tempdir().unwrap();
        let file = identity::canonical(dir.path())
            .unwrap()
            .join("scratch/uploads/a");
        for _ in 0..2 {
            identity::attachment(&file, Some(b"one")).unwrap();
        }
        assert!(identity::attachment(&file, Some(b"two")).is_err());
        assert_eq!(identity::attachment(&file, None).unwrap(), b"one");
        std::fs::hard_link(&file, file.with_extension("alias")).unwrap();
        assert!(identity::attachment(&file, None).is_err());
    }
}
