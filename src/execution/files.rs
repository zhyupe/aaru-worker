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
    pub(crate) fn transfer(&self, req: &Value) -> Option<Value> {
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
            match identity::attachment(&path, Some(&bytes)) {
                Ok(_) => {
                    Some(json!({"type":if upload{"task.uploaded"}else{"handoff.written"},"id":id}))
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Some(
                    json!({"type":"task.error","id":id,"status":409,"code":"HANDOFF_CONFLICT","message":"File already exists with different content"}),
                ),
                Err(_) => None,
            }
        }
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
