//! Paired repository recovery. Publication is a two-phase operation: the server
//! must durably accept the proof before the private checkout becomes visible.
use super::*;
use review::candidate::directory_id;
use sha2::{Digest, Sha256};
use std::{
    fs,
    sync::mpsc as channel,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

fn hash(b: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn text(v: &Value) -> io::Result<&str> {
    v.as_str().ok_or(io::ErrorKind::InvalidData.into())
}
#[derive(Default)]
pub(crate) struct Recovery {
    challenge: Option<Value>,
    pending: HashMap<String, (String, channel::Sender<bool>)>,
}
impl Recovery {
    pub(crate) fn negotiate(&mut self, cfg: Option<&Config>, probe: &Value) -> Option<Value> {
        let v = &probe["repositoryRecovery"];
        let valid = cfg
            .is_some_and(|c| v["nodeId"] == c.node_id && Uuid::try_parse(&c.node_id).is_ok())
            && v["version"] == 2
            && v.as_object().is_some_and(|m| m.len() == 3)
            && v["connectionId"]
                .as_str()
                .is_some_and(|s| Uuid::try_parse(s).is_ok());
        let next = valid.then(|| v.clone());
        if next != self.challenge {
            self.pending.clear();
        }
        self.challenge = next.clone();
        next
    }
    pub(crate) fn checked(&mut self, id: &str, v: &Value) {
        if self.pending.get(id).is_some_and(|(n, _)| v["nonce"] == *n)
            && let Some((_, tx)) = self.pending.remove(id)
        {
            let _ = tx.send(v["approved"] == true);
        }
    }
    pub(crate) fn finish(&mut self, id: &str) {
        self.pending.remove(id);
    }
}
const DENY: &str = "WORKER_SCOPE_FORBIDDEN";
const CHANGED: &str = "TASK_REPOSITORY_CHANGED";
impl Executor {
    pub(crate) fn repository(
        &mut self,
        id: &str,
        input: Value,
        raw: &[u8],
    ) -> Result<(), (u16, &'static str)> {
        if self.task_slots_full() {
            return Err((429, "WORKER_BUSY"));
        }
        let cfg = self.config.clone().ok_or((403, DENY))?;
        let plan = &input["plan"];
        let work = cfg.directory(plan).ok_or((403, DENY))?;
        if plan["kind"] == "triage" {
            return Err((403, DENY));
        }
        if let Some(auth) = input.get("authority") {
            let proof = self.repositories.challenge.as_ref().ok_or((403, DENY))?;
            if !plan["repos"].as_array().is_some_and(Vec::is_empty)
                || auth["connectionId"] != proof["connectionId"]
                || auth["nodeId"] != proof["nodeId"]
                || auth["ownerVersion"]
                    != hash(serde_json::to_vec(&cfg.policy).map_err(|_| (403, DENY))?)
            {
                return Err((403, DENY));
            }
            if !auth["allowedRoots"].as_array().is_some_and(|roots| {
                roots
                    .iter()
                    .any(|r| r.as_str().is_some_and(|s| contains(Path::new(s), &work)))
            }) {
                return Err((403, "NODE_PATH_FORBIDDEN"));
            }
        }
        let key = id.to_owned();
        let nonce = Uuid::new_v4().to_string();
        let (confirm, rx) = channel::channel();
        let tx = self.tx.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let digest = hash(raw);
        let challenge = nonce.clone();
        let thread=thread::Builder::new().spawn(move||{
 let job=Checkout{input:&input,cfg:&cfg,work:&work,stop:&stop};
 let ack=|sha:Option<&str>,proof:&str|->io::Result<()>{
 job.live()?;
 let msg=json!({"type":"task.repository_check","id":key,"nonce":challenge,"requestDigest":digest,"checkout":{"sha":sha,"digest":proof}});
 tx.blocking_send(Event(msg.to_string().into_bytes(),None)).map_err(|_|io::ErrorKind::BrokenPipe)?;
 let started=Instant::now();
 loop{job.live()?;require(started.elapsed()<Duration::from_secs(60))?;
 match rx.recv_timeout(Duration::from_millis(100)){
 Ok(ok)=>return require(ok),
 Err(channel::RecvTimeoutError::Timeout)=>continue,
 Err(_)=>return Err(io::ErrorKind::BrokenPipe.into())
 }}
 };
 let response=job.run(ack).unwrap_or_else(|e|{
 let code=match e.to_string().as_str(){
 "WORKER_SCOPE_FORBIDDEN"=>DENY,"REPOSITORY_GRANT_EXPIRED"=>"REPOSITORY_GRANT_EXPIRED",
 "REPOSITORY_FETCH_FAILED"=>"REPOSITORY_FETCH_FAILED","REPOSITORY_URL_CHANGED"=>"REPOSITORY_URL_CHANGED",_=>CHANGED};
 json!({"type":"task.error","id":key,"status":if code==DENY||code=="REPOSITORY_GRANT_EXPIRED"{403}else{409},"code":code,"message":"Repository operation failed"})
 });
 let _=tx.blocking_send(Event(response.to_string().into_bytes(),Some(key)));
 }).map_err(|_|(500,"WORKER_TASK_FAILED"))?;
        self.repositories
            .pending
            .insert(id.to_owned(), (nonce, confirm));
        self.jobs.insert(id.to_owned(), Job { cancel, thread });
        Ok(())
    }
}

pub(super) fn failure(out: &std::process::Output) -> io::Error {
    let msg = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    let has = |keys: &[&str]| keys.iter().any(|k| msg.contains(k));
    let reason = if has(&[
        "permission denied",
        "authentication failed",
        "could not read username",
        "repository not found",
        "returned error: 401",
        "returned error: 403",
        "access denied",
    ]) {
        "ACCESS_DENIED"
    } else if has(&[
        "could not resolve",
        "failed to connect",
        "connection reset",
        "connection refused",
        "timed out",
        "ssl certificate",
        "host key verification",
        "network is unreachable",
        "no route to host",
    ]) {
        "CONNECTION_FAILED"
    } else {
        "UNKNOWN"
    };
    io::Error::other(json!({"reason":reason,"exitCode":out.status.code().unwrap_or(1)}).to_string())
}
fn diagnostic(stage: &str, reason: &str) -> Value {
    json!({"sha":null,"diagnostic":{"stage":stage,"reason":reason}})
}
fn transport_error(stage: &str, e: io::Error) -> Value {
    let mut result = diagnostic(stage, "LOCAL_FAILED");
    if let Ok(mut info) = serde_json::from_str::<Value>(&e.to_string()) {
        info["stage"] = stage.into();
        result["diagnostic"] = info;
    }
    result
}
fn observe(dir: &Path, url: &str, base: &str, stage: &str) -> io::Result<Value> {
    require(git_output(dir, &["ls-remote", "--get-url", "--", url], true)?.trim_end() == url)?;
    let raw = match git_output(dir, &["ls-remote", "--", url], true) {
        Ok(v) => v,
        Err(e) => return Ok(transport_error(stage, e)),
    };
    if raw.is_empty() {
        return Ok(diagnostic(stage, "EMPTY_REMOTE"));
    }
    let mut refs = HashMap::new();
    let mut width = None;
    for line in raw.lines() {
        let (sha, name) = line.split_once('\t').ok_or(io::ErrorKind::InvalidData)?;
        require(
            matches!(sha.len(), 40 | 64)
                && sha.bytes().all(|b| b.is_ascii_hexdigit())
                && sha.bytes().any(|c| c != b'0')
                && *width.get_or_insert(sha.len()) == sha.len()
                && (name == "HEAD" || name.starts_with("refs/"))
                && refs.insert(name, sha).is_none(),
        )?;
    }
    let reference = format!("refs/heads/{base}");
    if let Some(sha) = refs.get(reference.as_str()) {
        let mut result = json!({"sha":sha});
        if refs
            .iter()
            .any(|(r, s)| *r != reference && (*r != "HEAD" || s != sha))
        {
            result["concurrent"] = true.into()
        }
        Ok(result)
    } else {
        Ok(diagnostic(
            stage,
            if refs.keys().any(|r| r.starts_with("refs/heads/")) {
                "BASE_MISSING"
            } else {
                "NO_HEADS"
            },
        ))
    }
}
struct Checkout<'a> {
    input: &'a Value,
    cfg: &'a Config,
    work: &'a Path,
    stop: &'a AtomicBool,
}
impl Checkout<'_> {
    fn live(&self) -> io::Result<()> {
        if self.stop.load(Ordering::Acquire) || !self.cfg.current() {
            return Err(io::Error::other(DENY));
        }
        if self.input["command"]["authorization"]["expiresAt"]
            .as_u64()
            .is_some_and(|t| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
                    >= t as u128
            })
        {
            return Err(io::Error::other("REPOSITORY_GRANT_EXPIRED"));
        }
        Ok(())
    }
    fn run(&self, ack: impl FnOnce(Option<&str>, &str) -> io::Result<()>) -> io::Result<Value> {
        self.live()?;
        let cmd = &self.input["command"];
        let plan = &self.input["plan"];
        let id = text(&self.input["id"])?;
        let repo = text(&cmd["action"]["repo"])?;
        let registered = plan["repos"]
            .as_array()
            .and_then(|rs| rs.iter().find(|r| r["repoSlug"] == repo));
        let dir = self
            .work
            .join(if registered.is_some() {
                "repos"
            } else {
                "additional"
            })
            .join(repo);
        let _pins = self.cfg.pin_work(self.work, plan)?;
        let coordinator = self.cfg.coordinator()?;
        let _pin = coordinator.pin(&dir, false)?;
        let key = Uuid::try_parse(id).map_err(io::Error::other)?;
        coordinator.workspace(
            key,
            self.cfg.operation_scope(self.input)?,
            self.stop,
            || {
                self.live()?;
                Ok(vec![dir.clone()])
            },
            || {
                self.live()?;
                let mut reply = json!({"type":"task.repository_result","id":id});
                if let Some(clone) = cmd.get("clone") {
                    let _guard = identity::session_directory(self.work)?;
                    let op = text(&clone["op"])?;
                    let mut result = match self.clone_or_probe(&dir, cmd, op, ack) {
                        Ok(result) => result,
                        Err(e)
                            if e.to_string() == DENY
                                || e.to_string() == "REPOSITORY_GRANT_EXPIRED" =>
                        {
                            return Err(e);
                        }
                        Err(_) => diagnostic("checkout", "LOCAL_FAILED"),
                    };
                    result["attempt"] = clone["attempt"].clone();
                    reply["op"] = op.into();
                    reply["result"] = result;
                } else {
                    reply["result"] = self.bound(&dir, cmd, registered)?
                }
                self.live()?;
                Ok(reply)
            },
        )
    }

    fn clone_or_probe(
        &self,
        dir: &Path,
        cmd: &Value,
        op: &str,
        ack: impl FnOnce(Option<&str>, &str) -> io::Result<()>,
    ) -> io::Result<Value> {
        let action = &cmd["action"];
        let url = text(&action["url"])?;
        let base = text(&action["operation"]["baseBranch"])?;
        let branch = text(&self.input["plan"]["branch"])?;
        let owner = &cmd["clone"]["owner"];
        let tmp = tempfile::Builder::new()
            .prefix(".clone-")
            .tempdir_in(self.work)?;
        let cwd = tmp.path();
        git(cwd, &["init", "--bare", "--template=", "."])?;
        if branch == base
            || [branch, base]
                .iter()
                .any(|r| git(cwd, &["check-ref-format", "--branch", r]).is_err())
        {
            return Ok(diagnostic("branch", "LOCAL_FAILED"));
        }
        self.live()?;
        if op != "clone" {
            return observe(cwd, url, base, op);
        }
        let proof = &cmd["clone"]["checkout"];
        let parent = dir.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let _guard = identity::session_directory(parent)?;
        if dir.try_exists()? {
            let expected = text(&proof["digest"])?;
            verify(dir, branch, url)?;
            if proof["sha"].is_null() {
                return initial(dir, dir, branch, base, url, owner, Some(expected));
            }
            let sha = text(&proof["sha"])?;
            require(receipt(dir, dir, owner, branch, base, url, sha)? == expected)?;
            return Ok(json!({"sha":sha,"checkoutIdentity":identity_of(dir)?}));
        }
        require(proof["published"] != true)?;
        let seen = observe(cwd, url, base, "observe")?;
        let path = cwd.join("checkout");
        let sha = seen["sha"].as_str();
        self.live()?;
        let digest = if let Some(head) = sha {
            if let Err(e) = git_output(
                cwd,
                &[
                    "clone",
                    "--template=",
                    "--no-checkout",
                    "--no-tags",
                    "--single-branch",
                    "--branch",
                    base,
                    "--",
                    url,
                    "checkout",
                ],
                true,
            ) {
                return Ok(transport_error("transfer", e));
            }
            if commit(&path, "HEAD")? != head {
                return Ok(diagnostic("transfer", "REMOTE_CHANGED"));
            }
            self.live()?;
            git(&path, &["read-tree", "--reset", "-u", head])?;
            git(&path, &["switch", "--no-track", "-c", branch, head])?;
            verify(&path, branch, url)?;
            receipt(&path, dir, owner, branch, base, url, head)?
        } else {
            if seen["diagnostic"]["reason"] != "EMPTY_REMOTE" {
                return Ok(seen);
            }
            git(
                cwd,
                &[
                    "init",
                    "--template=",
                    "--initial-branch",
                    branch,
                    "checkout",
                ],
            )?;
            git(&path, &["remote", "add", "origin", url])?;
            let result = initial(&path, dir, branch, base, url, owner, None)?;
            text(&result["checkoutIdentity"])?.to_owned()
        };
        self.live()?;
        ack(sha, &digest).map_err(|_| io::Error::other(DENY))?;
        let check = |path: &Path| -> io::Result<Value> {
            verify(path, branch, url)?;
            if let Some(head) = sha {
                require(receipt(path, dir, owner, branch, base, url, head)? == digest)?;
                Ok(json!({"sha":head,"checkoutIdentity":identity_of(path)?}))
            } else {
                let result = initial(path, dir, branch, base, url, owner, Some(&digest))?;
                require(result["kind"] == "unborn")?;
                Ok(result)
            }
        };
        check(&path)?;
        require(same(&canonical(parent)?, parent) && !dir.try_exists()?)?;
        self.live()?;
        publish(&path, dir)?;
        check(dir)
    }
    fn bound(&self, dir: &Path, cmd: &Value, registered: Option<&Value>) -> io::Result<Value> {
        let action = &cmd["action"];
        let binding = &cmd["binding"];
        let url = text(&action["url"])?;
        let branch = text(&self.input["plan"]["branch"])?;
        let clone = action["operation"]["kind"] == "clone";
        let _guard = identity::workspace(dir, &mut Command::new(""))?;
        if let Some(repo) = registered {
            require(!clone && binding.is_null() && repo["read"] != true)?;
            let source = Path::new(text(&repo["sourceDir"])?);
            require(
                self.cfg
                    .policy
                    .allowed_roots
                    .iter()
                    .any(|root| contains(Path::new(root), source))
                    && same(source, &canonical(source)?),
            )?;
            verify_checkout(
                source,
                &common(source)?,
                dir,
                &format!("refs/heads/{branch}"),
            )?;
        } else {
            require(binding["repo"] == action["repo"] && binding["operation"]["kind"] == "clone")?;
            let origin = text(&binding["url"])?;
            let base = text(&binding["operation"]["baseBranch"])?;
            verify(dir, branch, origin)?;
            if clone {
                require(
                    action["operation"]["baseBranch"] == base
                        && review::display_endpoint(url)? == review::display_endpoint(origin)?,
                )?
            }
            if let Some(restore) = cmd.get("restore") {
                let r = initial(
                    dir,
                    dir,
                    branch,
                    base,
                    origin,
                    &restore["bindingId"],
                    Some(text(&restore["checkoutIdentity"])?),
                )?;
                if clone {
                    return Ok(r);
                }
            }
            let identity = identity_of(dir)?;
            require(cmd.get("checkoutIdentity").is_none_or(|id| id == &identity))?;
            if clone {
                return Ok(json!({"sha":commit(dir,"HEAD")?,"checkoutIdentity":identity}));
            }
        }
        let name = text(&action["operation"]["name"])?;
        let existing = git(dir, &["remote"])?.lines().any(|r| r == name);
        if (existing && review::literal_remote(dir, name).as_deref().ok() != Some(url))
            || git_output(dir, &["ls-remote", "--get-url", "--", url], true)?.trim_end() != url
        {
            return Err(io::Error::other("REPOSITORY_URL_CHANGED"));
        }
        let dest = if registered.is_some() {
            "refs/worktree/aaru-remotes"
        } else {
            "refs/remotes"
        };
        self.live()?;
        git_output(
            dir,
            &[
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--no-write-fetch-head",
                "--",
                url,
                &format!("refs/heads/*:{dest}/{name}/*"),
            ],
            true,
        )
        .map_err(|_| io::Error::other("REPOSITORY_FETCH_FAILED"))?;
        if !existing && registered.is_none() {
            self.live()?;
            git(dir, &["remote", "add", "--no-tags", name, url])?;
            require(review::literal_remote(dir, name)? == url)?
        }
        Ok(json!({"sha":null}))
    }
}
fn verify(path: &Path, branch: &str, url: &str) -> io::Result<()> {
    let admin = path.join(".git");
    let _pin = identity::workspace(&admin, &mut Command::new(""))?;
    require(
        same(&common(path)?, &admin)
            && git(path, &["symbolic-ref", "--no-recurse", "HEAD"])?.trim_end()
                == format!("refs/heads/{branch}")
            && review::literal_remote(path, "origin")? == url,
    )
}
pub(in crate::execution) fn verify_input(
    dir: &Path,
    plan: &Value,
    extra: &Value,
) -> io::Result<()> {
    let branch = text(&plan["branch"])?;
    let url = text(&extra["url"])?;
    if let Some(id) = extra.get("checkoutIdentity") {
        initial(
            dir,
            dir,
            branch,
            text(&extra["baseBranch"])?,
            url,
            &extra["bindingId"],
            Some(text(id)?),
        )?;
    } else {
        verify(dir, branch, url)?;
        if let Some(id) = extra.get("cloneIdentity") {
            require(text(id)? == identity_of(dir)?)?;
        }
    }
    Ok(())
}
pub(super) fn identity_of(dir: &Path) -> io::Result<String> {
    let admin = dir.join(".git");
    Ok(hash(format!(
        "{}\0{}\0{}",
        admin.to_str().ok_or(io::ErrorKind::InvalidData)?,
        directory_id(dir)?,
        directory_id(&admin)?
    )))
}
#[test]
fn pipe_reopens_additional_checkout_without_adopting_replacements() {
    let temp = tempfile::tempdir().unwrap();
    let work = canonical(temp.path()).unwrap();
    let dir = work.join("additional/tools");
    let url = "https://example.invalid/tools.git";
    let create = || {
        fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "--template=", "-b", "test"]).unwrap();
        git(&dir, &["remote", "add", "origin", url]).unwrap();
    };
    create();
    let plan = json!({"branch":"test", "repos":[]});
    let extra = json!({"bindingId":Uuid::new_v4().to_string(),"url":url,"baseBranch":"main","cloneIdentity":identity_of(&dir).unwrap()});
    let mut request = json!({"plan":plan,"inputs":[{"repoSlug":"tools","additional":extra,"paths":["src"]}],"edit":{"repoSlug":"tools","path":"src/app.rs"}});
    assert_eq!(
        FileEdit::targets(&request, &work).unwrap(),
        vec![dir.join("src/app.rs")]
    );
    request["edit"]["path"] = json!("outside");
    assert!(FileEdit::targets(&request, &work).is_err());
    verify_input(&dir, &plan, &extra).unwrap();
    fs::rename(&dir, work.join("original")).unwrap();
    create();
    assert!(verify_input(&dir, &plan, &extra).is_err());
}
fn receipt(
    path: &Path,
    target: &Path,
    owner: &Value,
    branch: &str,
    base: &str,
    url: &str,
    sha: &str,
) -> io::Result<String> {
    require(commit(path, "HEAD")? == sha)?;
    let admin = path.join(".git");
    let config = admin.join("config");
    require(fs::symlink_metadata(&config)?.is_file())?;
    Ok(hash(serde_json::to_vec(&(
        owner,
        target,
        branch,
        base,
        url,
        sha,
        directory_id(path)?,
        directory_id(&admin)?,
        hash(fs::read(config)?),
    ))?))
}
pub(super) fn initial(
    path: &Path,
    target: &Path,
    branch: &str,
    base: &str,
    url: &str,
    owner: &Value,
    expected: Option<&str>,
) -> io::Result<Value> {
    verify(path, branch, url)?;
    let format = git(path, &["rev-parse", "--show-object-format"])?;
    let endpoint = hash(review::display_endpoint(url)?);
    let ids = [directory_id(path)?, directory_id(&path.join(".git"))?];
    let identity = hash(serde_json::to_vec(&(
        owner,
        target,
        branch,
        base,
        &endpoint,
        format.trim_end(),
        ids,
    ))?);
    require(expected.is_none_or(|id| id == identity))?;
    let refs = git(path, &["for-each-ref", "--format=%(refname)"])?;
    let head = if refs.is_empty() {
        None
    } else {
        Some(commit(path, "HEAD")?)
    };
    Ok(
        json!({"sha":head,"head":head,"kind":if head.is_none(){"unborn"}else{"initial"},"baseSha":null,"bindingId":owner,"endpointId":endpoint,"checkoutIdentity":identity}),
    )
}

fn origin(options: &Value) -> Option<&str> {
    options["remotes"]
        .as_array()?
        .iter()
        .find(|r| r["name"] == "origin")?["url"]
        .as_str()
}
pub(super) fn cache(req: &Value, work: &Path, source: &Path) -> bool {
    let opts = &req["options"];
    let Some(url) = origin(opts) else {
        return false;
    };
    let Ok(key) = review::canonical_url(url) else {
        return false;
    };
    work.parent()
        .is_some_and(|p| same(&p.join(".aaru-repositories").join(hash(key)), source))
        && opts["cloneDir"]
            .as_str()
            .is_some_and(|d| same(Path::new(d), source))
}
pub(super) fn project(plan: &Value, work: &Path, opts: &Value) -> io::Result<Option<Value>> {
    let repo = &plan["repos"][0];
    let source = Path::new(text(&repo["sourceDir"])?);
    let slug = text(&repo["repoSlug"])?;
    let base = text(&repo["baseBranch"])?;
    let branch = text(&plan["branch"])?;
    let parent = work.join("repos");
    let target = parent.join(slug);
    let standalone = |url: &str, expected: &str| -> io::Result<Option<Value>> {
        let mut r = initial(
            &target,
            &target,
            branch,
            base,
            url,
            &opts["bindingId"],
            Some(expected),
        )?;
        check_paths(&target, opts)?;
        r["ownership"] = "worktree".into();
        r["sourceDir"] = json!(target);
        r["path"] = format!("repos/{slug}").into();
        Ok(Some(r))
    };
    if let Some(identity) = opts.get("checkoutIdentity") {
        let url = origin(opts).ok_or(io::ErrorKind::InvalidData)?;
        require(
            opts["bound"] == true
                && opts["bindingId"].is_string()
                && same(&target, source)
                && repo["read"] != true
                && repo.get("standalone").is_none_or(|s| {
                    s["bindingId"] == opts["bindingId"]
                        && s["url"] == url
                        && s["checkoutIdentity"] == *identity
                }),
        )?;
        return standalone(url, text(identity)?);
    }
    if source.try_exists()? {
        return Ok(None);
    }
    let url = origin(opts).ok_or(io::ErrorKind::InvalidData)?;
    require(
        opts["bound"] == false
            && branch != base
            && !target.try_exists()?
            && cache(&json!({"options":opts}), work, source),
    )?;
    let cache_root = source.parent().ok_or(io::ErrorKind::InvalidData)?;
    let _pin = identity::session_directory(cache_root)?;
    let staging = tempfile::tempdir_in(cache_root)?;
    let cwd = staging.path();
    let seen = observe(cwd, url, base, "observe")?;
    if seen["diagnostic"]["reason"] == "EMPTY_REMOTE" {
        require(
            repo["read"] != true
                && opts["bindingId"].is_string()
                && opts
                    .get("ref")
                    .is_none_or(|r| r == base || *r == format!("refs/heads/{base}")),
        )?;
        let _pin = identity::session_directory(&parent)?;
        git(
            cwd,
            &[
                "init",
                "--template=",
                "--initial-branch",
                branch,
                "checkout",
            ],
        )?;
        let path = cwd.join("checkout");
        git(&path, &["remote", "add", "origin", url])?;
        let r = initial(&path, &target, branch, base, url, &opts["bindingId"], None)?;
        publish(&path, &target)?;
        return standalone(url, text(&r["checkoutIdentity"])?);
    }
    let head = text(&seen["sha"])?;
    git_output(
        cwd,
        &[
            "clone",
            "--template=",
            "--no-checkout",
            "--branch",
            base,
            "--",
            url,
            "checkout",
        ],
        true,
    )?;
    let path = cwd.join("checkout");
    require(commit(&path, "HEAD")? == head && review::literal_remote(&path, "origin")? == url)?;
    git(&path, &["read-tree", "--reset", "-u", head])?;
    publish(&path, source)?;
    Ok(None)
}
fn publish(path: &Path, dir: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        path,
        rustix::fs::CWD,
        dir,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    #[cfg(not(target_os = "linux"))]
    fs::rename(path, dir)?;
    Ok(())
}
