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
        self.authorize_scope(plan)?;
        let file = req["file"].as_str()?;
        let id = &req["id"];
        let path_denied = || {
            Some(
                json!({"type":"task.error","id":id,"status":403,"code":"NODE_PATH_FORBIDDEN","message":"Attachment destination rejected"}),
            )
        };
        let Some(dir) = self.directory(plan) else {
            return path_denied();
        };
        let read = req["type"] == "handoff.read";
        let upload = req["type"] == "task.upload";
        if upload {
            if !valid(file)
                || !file
                    .strip_prefix("scratch/uploads/")
                    .is_some_and(|name| !name.contains('/'))
            {
                return path_denied();
            }
        } else {
            if !read {
                self.runner(req, &req["runnerExclusions"])?;
            }
            let files = req["files"].as_array()?;
            let declared = files.contains(&req["file"]);
            let mut names = Vec::new();
            for name in files.iter().chain((!declared).then_some(&req["file"])) {
                let raw = name.as_str()?;
                if !valid(raw) {
                    return path_denied();
                }
                let mut parts = raw.split('/');
                match (parts.next()?, parts.next()?) {
                    ("scratch" | "artifacts", _) => {}
                    ("repos", slug)
                        if read && plan["kind"] != "triage" && parts.next().is_some() =>
                    {
                        let Some(repo) = plan["repos"]
                            .as_array()?
                            .iter()
                            .find(|r| r["repoSlug"] == slug && r["read"] != true)
                        else {
                            return path_denied();
                        };
                        let source = std::path::Path::new(repo["sourceDir"].as_str()?);
                        if !self
                            .policy
                            .allowed_roots
                            .iter()
                            .any(|root| identity::contains(root.as_ref(), source))
                            || identity::canonical(source).as_deref().ok() != Some(source)
                        {
                            return path_denied();
                        }
                    }
                    _ => return path_denied(),
                }
                if !read {
                    let nfc = icu_normalizer::ComposingNormalizer::new_nfc().normalize(raw);
                    names.push(format!("{}/", nfc.to_uppercase()));
                }
            }
            if !declared {
                return Some(
                    json!({"type":"task.error","id":id,"status":403,"code":"HANDOFF_FILE_UNDECLARED","message":"File not declared"}),
                );
            }
            names.sort();
            if names.windows(2).any(|pair| pair[1].starts_with(&pair[0])) {
                return Some(
                    json!({"type":"task.error","id":id,"status":409,"code":"HANDOFF_FILE_CONFLICT","message":"Conflicting handoff destinations"}),
                );
            }
        }
        let path = dir.join(file);
        if read {
            let _pins = self.pin_work(&dir, plan).ok()?;
            let data = match identity::attachment(&path, None) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::FileTooLarge => {
                    return Some(
                        json!({"type":"task.error","id":id,"status":413,"code":"HANDOFF_FILE_TOO_LARGE","message":"Handoff file exceeds 10 MiB"}),
                    );
                }
                Err(_) => return None,
            };
            Some(json!({"type":"handoff.data","id":id,"data":STANDARD.encode(data)}))
        } else {
            let bytes = STANDARD.decode(req["data"].as_str()?).ok()?;
            if bytes.len() > 10 * 1024 * 1024 {
                return Some(
                    json!({"type":"task.error","id":id,"status":413,"code":"HANDOFF_FILE_TOO_LARGE","message":"Attachment exceeds 10 MiB"}),
                );
            }
            if upload && bytes.is_empty() {
                return Some(
                    json!({"type":"task.error","id":id,"status":400,"code":"INVALID_REQUEST","message":"Empty upload"}),
                );
            }
            if identity::check_attachment_path(&path).is_err() {
                return path_denied();
            }
            let key = uuid::Uuid::try_parse(id.as_str()?).ok()?;
            let scope = self.operation_scope(req).ok()?;
            let outcome = self.coordinator().and_then(|service| {
                service.publish(key, scope, &path, &bytes, cancel, || {
                    self.current() && self.directory(plan).as_ref() == Some(&dir)
                })
            });
            match outcome {
                Ok(_) => {
                    Some(json!({"type":if upload{"task.uploaded"}else{"handoff.written"},"id":id}))
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Some(
                    json!({"type":"task.error","id":id,"status":409,"code":"HANDOFF_FILE_CONFLICT","message":"File already exists with different content"}),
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
        if self.task_slots_full() || self.jobs.contains_key(id) {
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
