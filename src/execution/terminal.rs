use super::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};

// Owner-only file. The panel selects a name, never executable, argv or env.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Template {
    id: String,
    node_id: String,
    project_id: String,
    task_id: String,
    profile_id: String,
    repo_slug: String,
    path: String,
    pub binary: PathBuf,
    pub sha256: String,
    pub args: Vec<String>,
}
impl Config {
    pub(super) fn template(&self, req: &Value) -> Option<Template> {
        for repo in req["plan"]["repos"].as_array()? {
            let source = std::path::Path::new(repo["sourceDir"].as_str()?);
            if !source.is_absolute()
                || !self
                    .policy
                    .allowed_roots
                    .iter()
                    .any(|root| source.starts_with(root))
                || identity::canonical(source).ok()? != source
            {
                return None;
            }
        }
        let raw = self.terminal_file().ok()?;
        if req
            .get("_terminal")
            .is_some_and(|v| v != &format!("{:x}", Sha256::digest(raw.as_bytes())))
        {
            return None;
        }
        let templates: Vec<Template> = serde_json::from_str(&raw).ok()?;
        let mut matches = templates
            .into_iter()
            .filter(|t| req["turn"]["templateId"] == t.id);
        let t = matches.next()?;
        let scope = &req["plan"]["scope"];
        if matches.next().is_some()
            || t.node_id != self.node_id
            || scope["projectId"] != t.project_id
            || scope["taskId"] != t.task_id
            || scope["profileId"] != t.profile_id
            || req["edit"]["repoSlug"] != t.repo_slug
            || req["edit"]["path"] != t.path
            || req["plan"]["kind"] == "triage"
            || req["turn"]["writeMode"] != "write"
            || t.args.len() > 64
            || t.args
                .iter()
                .any(|a| a.len() > 4096 || a.chars().any(char::is_control))
            || t.sha256.len() != 64
            || !t.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        self.interactive(&t.binary, req)?;
        Some(t)
    }
    pub(crate) fn authorize_start(&self, req: &mut Value) -> bool {
        if req["mode"] == "pty" {
            let Ok(raw) = self.terminal_file() else {
                return false;
            };
            req["_terminal"] = json!(format!("{:x}", Sha256::digest(raw.as_bytes())));
        }
        self.execution_runner(req).is_some()
    }
    pub(super) fn execution_runner(&self, req: &Value) -> Option<PathBuf> {
        if req["mode"] == "pty" {
            return Some(self.template(req)?.binary);
        }
        self.runner(&req["turn"], &req["runnerExclusions"])
            .map(PathBuf::from)
    }
    pub(super) fn live(&self, req: &Value) -> bool {
        self.current() && (req["mode"] != "pty" || self.template(req).is_some())
    }
}
