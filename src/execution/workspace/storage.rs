//! Manual storage operations. A usage request never prepares a checkout. A
//! conditional request owns the workspace pin and a single durable intent from
//! the first verification through publication of the final receipt.
use super::*;
use crate::identity::storage::Tree as Inventory;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, sync::Mutex, time::Instant};
use uuid::Uuid;

mod checkout;
#[cfg(test)]
mod tests;

fn text(v: &Value) -> io::Result<&str> {
    v.as_str().ok_or(io::ErrorKind::InvalidInput.into())
}

fn repos(plan: &Value) -> &[Value] {
    plan["repos"].as_array().map_or(&[], Vec::as_slice)
}

// Retain only multiply-linked identities, never names or file contents. A new
// scan has its own accounting, independent of cleanup's snapshot comparison.
type FileId = (u64, u64);
#[derive(Default)]
pub(in crate::execution) struct Scans {
    links: HashMap<Uuid, (Instant, HashMap<FileId, FileId>)>,
}

impl Scans {
    fn account(&mut self, scan: Uuid, tree: &Inventory) -> io::Result<Value> {
        self.links
            .retain(|_, (at, _)| at.elapsed() < Duration::from_secs(600));
        let mut files = 0u64;
        let mut bytes = [0u128; 5];
        let mut local = HashSet::new();
        for (name, entry) in &tree.entries {
            if entry.dir {
                continue;
            }
            if entry.links > 1 {
                if !local.insert(entry.id) {
                    continue;
                }
                let workspace = tree.entries[Path::new("")].id;
                let (at, seen) = self
                    .links
                    .entry(scan)
                    .or_insert_with(|| (Instant::now(), HashMap::new()));
                *at = Instant::now();
                if *seen.entry(entry.id).or_insert(workspace) != workspace {
                    continue;
                }
            }
            let part = match name.iter().next().and_then(|s| s.to_str()) {
                Some("repos" | "snapshots" | "additional") => 0,
                Some("scratch" | "uploads") => 1,
                Some("artifacts") => 2,
                Some("logs") => 3,
                _ => 4,
            };
            files += 1;
            bytes[part] += u128::from(entry.len);
        }
        let total: u128 = bytes.iter().sum();
        let [repos, scratch, artifacts, logs, other] = bytes.map(|n| n.to_string());
        Ok(json!({"bytes":total.to_string(),"files":files,
            "parts":{"repos":repos,"scratch":scratch,"artifacts":artifacts,"logs":logs,"other":other},
            "latestNs":tree.latest().map(|n|n.to_string()),"missing":tree.missing,"complete":tree.complete}))
    }
}

struct Request<'a> {
    cfg: &'a Config,
    input: &'a Value,
    plan: &'a Value,
    work: PathBuf,
    root: &'a Path,
    stop: &'a AtomicBool,
    deadline: Instant,
}

fn normalized(path: &Path) -> bool {
    let canonical: PathBuf = path.components().collect();
    #[cfg(windows)]
    let normalized = path.to_string_lossy().replace('/', "\\");
    #[cfg(windows)]
    let path = Path::new(&normalized);
    path.is_absolute() && canonical.as_os_str() == path.as_os_str()
}

impl<'a> Request<'a> {
    fn new(cfg: &'a Config, input: &'a Value, stop: &'a AtomicBool) -> io::Result<Self> {
        let deadline = Instant::now() + Duration::from_secs(59);
        let usage = input["type"] == "task.usage";
        let target = input.get("plan").unwrap_or(input);
        let plan = if usage { &input["preflight"] } else { target };
        let scope = &input["scope"];
        if !usage {
            require(target["nodeId"] == cfg.node_id && target["taskId"] == scope["taskId"])?;
        }
        let mut binding =
            json!({"kind":input["kind"],"scope":scope,"workspaceDir":target["workspaceDir"]});
        let work = cfg
            .directory(&binding)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        require(normalized(&work) && cfg.node_id != "stdio")?;
        let root = cfg
            .policy
            .allowed_roots
            .iter()
            .map(Path::new)
            .filter(|p| contains(p, &work) && !same(p, &work))
            .max_by_key(|p| p.components().count())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if cfg.policy.scope_mode.as_deref() == Some("agent_bound") {
            let expected = if input["kind"] == "triage" {
                root.join(".aaru/triage").join(text(&scope["projectId"])?)
            } else {
                root.join("tasks").join(text(&scope["taskId"])?)
            };
            require(same(&expected, &work))?;
        }
        for item in input["history"].as_array().into_iter().flatten() {
            binding["scope"]["profileId"] = item["profileId"].clone();
            require(cfg.authorize_scope(&binding).is_some())?;
        }
        for repo in repos(plan) {
            let source = Path::new(text(&repo["sourceDir"])?);
            require(
                normalized(source)
                    && !contains(&work, source)
                    && !contains(source, &work)
                    && cfg
                        .policy
                        .allowed_roots
                        .iter()
                        .any(|p| contains(Path::new(p), source)),
            )?;
        }
        Ok(Self {
            cfg,
            input,
            plan,
            work,
            root,
            stop,
            deadline,
        })
    }

    fn check(&self) -> io::Result<()> {
        if self.stop.load(Ordering::Acquire) || Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
    fn authorized(&self) -> io::Result<()> {
        self.check()?;
        require(self.cfg.current())
    }
    fn paths(&self) -> io::Result<Vec<PathBuf>> {
        let mut paths = vec![self.work.clone()];
        let mut sources = HashSet::new();
        for repo in repos(self.plan) {
            let source = Path::new(text(&repo["sourceDir"])?);
            require(sources.insert(source))?;
            paths.push(source.to_owned());
        }
        // The private journal has a stricter bound than the control channel.
        // Leave room for all 128 step states and the fixed-size intent fields.
        require(serde_json::to_vec(&paths)?.len() <= 124 * 1024)?;
        Ok(paths)
    }
    fn scan(&self) -> io::Result<Inventory> {
        Inventory::scan(self.root, &self.work, &|| self.check())
    }
    fn snapshot(&self, tree: &Inventory, proofs: &[checkout::Proof]) -> io::Result<String> {
        let mut hash = Sha256::new();
        tree.hash(&mut hash);
        // scanId and RPC ids are deliberately not part of the reusable proof.
        hash.update(serde_json::to_vec(&(
            &self.cfg.node_id,
            &self.cfg.policy,
            &self.input["scope"],
            &self.work,
            &self.plan["logicalBranch"],
            &self.plan["repos"],
            &self.plan["copies"],
            proofs,
        ))?);
        Ok(format!("{:x}", hash.finalize()))
    }
    fn preflight(&self, tree: &Inventory) -> io::Result<Vec<checkout::Proof>> {
        self.authorized()?;
        require(tree.complete)?;
        // A crashed session may have lost its pin while leaving an unreaped
        // process record. Inspection must never acquire (and clean) its lease.
        let scope = &self.input["scope"];
        let task = format!("{}/{}", text(&scope["projectId"])?, text(&scope["taskId"])?);
        let prefix = format!("{:x}-", Sha256::digest(task.as_bytes()));
        for entry in std::fs::read_dir(&self.cfg.records)? {
            let name = entry?.file_name();
            if name
                .to_str()
                .is_some_and(|s| s.starts_with(&prefix) && s.ends_with(".pid"))
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        checkout::layout(self, tree)?;
        let mut proofs = Vec::with_capacity(repos(self.plan).len());
        for repo in repos(self.plan) {
            self.check()?;
            proofs.push(checkout::inspect(self, repo, tree)?);
        }
        checkout::copies(self, tree)?;
        require(self.scan()? == *tree)?;
        self.authorized()?;
        Ok(proofs)
    }
    fn usage(&self, scans: &Mutex<Scans>) -> io::Result<Value> {
        let mut scans = scans.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
        let scan = Uuid::try_parse(text(&self.input["scanId"])?)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let tree = self.scan()?;
        let mut proofs = Vec::new();
        let mut reason = (!tree.complete).then_some("incomplete");
        if self.plan.is_object() && reason.is_none() {
            let result = self.paths().and_then(|paths| {
                self.cfg
                    .coordinator()?
                    .storage_inspect(&self.work, paths, || self.preflight(&tree))
            });
            match result {
                Ok(checked) => proofs = checked,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => reason = Some("workspace_busy"),
                Err(_) => reason = Some("workspace_unverified"),
            }
        }
        self.authorized()?;
        let mut usage = scans.account(scan, &tree)?;
        usage["snapshot"] = json!(self.snapshot(&tree, &proofs)?);
        usage["heads"] = if reason.is_none() {
            heads(&proofs)
        } else {
            json!(vec![Value::Null; repos(self.plan).len()])
        };
        if let Some(code) = reason {
            usage["reason"] = json!(code);
        }
        Ok(
            json!({"type":"task.usage.result","id":self.input["id"],"taskId":self.input["scope"]["taskId"],"usage":usage}),
        )
    }
    fn receipt(&self) -> io::Result<Value> {
        let owner = self.cfg.coordinator()?;
        let plan = self.plan;
        let key = Uuid::try_parse(text(&plan["stepId"])?)
            .map_err(|_| io::ErrorKind::InvalidInput)?
            .to_string();
        let scope = self.cfg.operation_scope(&json!([
            self.input["scope"],
            plan["workspaceDir"],
            plan["stepId"],
            plan["planDigest"]
        ]))?;
        let lookup = self.input["type"] == "task.cleanup.status";
        let digest = if lookup {
            None
        } else {
            Some(
                self.cfg
                    .operation_scope(&json!([plan, self.input["history"]]))?,
            )
        };
        if let Some(previous) = owner.storage_lookup(&key, &scope, digest.as_deref())? {
            return Ok(previous);
        }
        let digest = digest.ok_or(io::ErrorKind::NotFound)?;
        let _pin = owner.pin(&self.work, true)?;
        if let Some(previous) = owner.storage_lookup(&key, &scope, Some(&digest))? {
            return Ok(previous);
        }
        self.authorized()?;
        let mut receipt = json!({"stepId":plan["stepId"],"planDigest":plan["planDigest"],
            "state":"unknown","repos":vec!["pending";repos(plan).len()],"workspace":"pending"});
        owner.storage_start(&key, scope, &digest, self.paths()?, &receipt)?;
        let save = |value: &Value| owner.storage_save(&key, value).map_err(io::Error::other);
        let mut mutated = false;
        let mut updating_ref = checkout::RefUpdate::Idle;
        let mut index = 0;
        let mut execute = || -> io::Result<()> {
            let cutoff = i128::from(
                plan["cutoffMs"]
                    .as_i64()
                    .ok_or(io::ErrorKind::InvalidInput)?,
            ) * 1_000_000;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?;
            let mut tree = self.scan()?;
            require(cutoff <= now.as_nanos() as i128 && tree.latest().is_none_or(|n| n < cutoff))?;
            let proofs = self.preflight(&tree)?;
            require(
                plan["snapshot"] == self.snapshot(&tree, &proofs)?
                    && plan["heads"] == heads(&proofs),
            )?;
            for (repo, proof) in repos(plan).iter().zip(proofs) {
                self.authorized()?;
                require(checkout::inspect(self, repo, &tree)? == proof && self.scan()? == tree)?;
                receipt["repos"][index] = json!("unknown");
                save(&receipt)?;
                checkout::remove(
                    self,
                    repo,
                    proof,
                    &mut tree,
                    &mut mutated,
                    &mut updating_ref,
                )?;
                receipt["repos"][index] = json!("done");
                index += 1;
                save(&receipt)?;
            }
            self.authorized()?;
            checkout::copies(self, &tree)?;
            require(self.scan()? == tree)?;
            receipt["workspace"] = json!("unknown");
            save(&receipt)?;
            self.authorized()?;
            if !tree.missing {
                tree.remove(&self.work, Path::new(""), &|| self.check(), &mut mutated)?;
            }
            require(self.scan()?.missing)?;
            // The private turn journal is not part of workspace storage.
            receipt["workspace"] = json!("done");
            receipt["state"] = json!("done");
            Ok(())
        };
        if execute().is_err() {
            match updating_ref {
                // Without a confirmed exit, retain the durable Started intent
                // with *all* source paths until coordinator recovery.
                checkout::RefUpdate::InFlight => return Ok(receipt),
                checkout::RefUpdate::Interrupted => {
                    owner.storage_quarantine(&key)?;
                    return Ok(receipt);
                }
                checkout::RefUpdate::Idle => {}
            }
            receipt["state"] = json!("failed");
            receipt["reason"] = json!(if mutated {
                "partial_removal"
            } else {
                "workspace_changed"
            });
            // Validation belongs to the current step even if it prevented
            // dispatch. Only subsequent steps remain pending.
            if index < repos(plan).len() {
                receipt["repos"][index] = json!("failed");
            } else {
                receipt["workspace"] = json!("failed");
            }
        }
        save(&receipt)?;
        Ok(receipt)
    }
    fn run(&self, scans: &Mutex<Scans>) -> io::Result<Value> {
        self.authorized()?;
        if self.input["type"] == "task.usage" {
            return self.usage(scans);
        }
        let result = self.receipt()?;
        self.authorized()?;
        Ok(
            json!({"type":"task.cleaned","id":self.input["id"],"nodeId":self.cfg.node_id,
            "taskId":self.input["scope"]["taskId"],"receipt":result}),
        )
    }
}

fn heads(proofs: &[checkout::Proof]) -> Value {
    json!(proofs.iter().map(|p| &p.head).collect::<Vec<_>>())
}

impl Executor {
    pub(crate) fn storage(&mut self, id: &str, input: Value) -> Result<(), (u16, &'static str)> {
        if self.task_slots_full() || self.jobs.contains_key(id) {
            return Err((429, "WORKER_BUSY"));
        }
        let denied = (403, "WORKER_SCOPE_FORBIDDEN");
        if !self.workspace_usage
            || (!self.conditional_cleanup
                && (input["type"] != "task.usage" || input.get("preflight").is_some()))
        {
            return Err(denied);
        }
        let cfg = self.config.clone().ok_or(denied)?;
        let scans = self.storage_scans.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let key = id.to_owned();
        let tx = self.tx.clone();
        let thread = thread::Builder::new().spawn(move || {
            let result = Request::new(&cfg, &input, &stop).and_then(|r| r.run(&scans)).unwrap_or_else(|err| {
                let (status, code) = match err.kind() {
                    io::ErrorKind::WouldBlock => (429,"WORKER_BUSY"),
                    io::ErrorKind::PermissionDenied => denied,
                    io::ErrorKind::TimedOut => (504,"WORKER_TIMEOUT"),
                    io::ErrorKind::InvalidInput => (409,"WORKER_PLAN_CONFLICT"),
                    _ => (502,"WORKER_TASK_FAILED"),
                };
                json!({"type":"task.error","id":key,"status":status,"code":code,"message":"Storage request could not be verified"})
            });
            let _ = tx.blocking_send(Event(result.to_string().into_bytes(), Some(key)));
        }).map_err(|_| (500,"WORKER_START_FAILED"))?;
        self.jobs.insert(id.to_owned(), Job { thread, cancel });
        Ok(())
    }
}
