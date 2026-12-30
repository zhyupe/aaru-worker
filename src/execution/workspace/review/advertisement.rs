//! Read a single snapshot of refs at the bound push endpoint. Never pass a
//! requested ref to Git as a pattern or return unrequested objects.
use super::*;
use crate::protocol::repository::full_ref;

fn oid(s: &str, width: usize) -> bool {
    matches!(width, 40 | 64)
        && s.len() == width
        && s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
        && s.bytes().any(|c| c != b'0')
}

fn selected(raw: &str, selection: &Value) -> io::Result<Value> {
    let width = selection["width"]
        .as_u64()
        .ok_or(io::ErrorKind::InvalidInput)? as usize;
    let mut found = HashMap::new();
    require(raw.is_empty() || raw.ends_with('\n'))?;
    for line in raw.lines() {
        let (sha, name) = line.split_once('\t').ok_or(io::ErrorKind::InvalidData)?;
        require(oid(sha, width) && full_ref(name) && found.insert(name, sha).is_none())?;
    }
    let mut values = vec![];
    for entry in selection["refs"]
        .as_array()
        .ok_or(io::ErrorKind::InvalidInput)?
    {
        let name = entry.as_str().ok_or(io::ErrorKind::InvalidInput)?;
        values.push(json!([name, found.get(name)]));
    }
    Ok(json!({"kind":"refs","values":values}))
}

fn default_ref(raw: &str) -> Option<&str> {
    let mut lines = raw.lines();
    let name = lines
        .next()?
        .strip_prefix("ref: ")?
        .strip_suffix("\tHEAD")?;
    let sha = lines.next()?.strip_suffix("\tHEAD")?;
    (name.starts_with("refs/heads/")
        && full_ref(name)
        && oid(sha, sha.len())
        && lines.next().is_none()
        && raw.ends_with('\n'))
    .then_some(name)
}

fn endpoint(dir: &Path, expected: &Value) -> io::Result<String> {
    for remote in git(dir, &["remote"])?.lines() {
        let Ok(raw) = literal_remote(dir, remote) else {
            continue;
        };
        if !crate::protocol::repository::valid_url(&raw) {
            continue;
        }
        let key = display_endpoint(&raw)?;
        if expected == &format!("{:x}", Sha256::digest(key.as_bytes())) {
            return Ok(key);
        }
    }
    Err(io::ErrorKind::PermissionDenied.into())
}

fn additional(work: &Path, slug: &str) -> io::Result<PathBuf> {
    let dir = work.join("additional").join(slug);
    let admin = dir.join(".git");
    let _pin = identity::workspace(&admin, &mut Command::new(""))?;
    require(
        same(&canonical(&dir)?, &dir)
            && same(&canonical(&admin)?, &admin)
            && same(&common(&dir)?, &admin),
    )?;
    Ok(dir)
}

pub(super) fn read(
    work: &Path,
    repo: Option<&Value>,
    branch: &str,
    req: &Value,
    stop: &AtomicBool,
) -> io::Result<Value> {
    let validate = || {
        require(!stop.load(Ordering::Acquire))?;
        let dir = match repo {
            Some(repo) => checkout(work, repo, branch)?,
            None => additional(
                work,
                req["repo"].as_str().ok_or(io::ErrorKind::InvalidInput)?,
            )?,
        };
        endpoint(&dir, &req["endpointId"])
    };
    let url = validate()?;
    let facts = if let Some(selection) = req.get("selection") {
        selected(&delivery::advertise(&url, Some("--refs"), &[])?, selection)?
    } else {
        let raw = delivery::advertise(&url, Some("--symref"), &["HEAD"])?;
        let head = default_ref(&raw);
        let empty = if head.is_none() {
            require(validate()? == url)?;
            delivery::advertise(&url, None, &[])?.is_empty()
        } else {
            false
        };
        json!({"kind":"default","head":head,"empty":empty})
    };
    require(validate()? == url)?;
    Ok(
        json!({"op":"advertisement","endpointId":req["endpointId"],"scopeDigest":req["scopeDigest"],"facts":facts}),
    )
}

#[test]
fn exact_order_and_missing_refs() {
    let sha = "a".repeat(40);
    let query = json!({"width":40,"refs":["refs/heads/main","refs/heads/one"]});
    let line = format!("{sha}\trefs/heads/one\n");
    assert_eq!(
        selected(&format!("{sha}\trefs/tags/main\n{line}"), &query).unwrap()["values"],
        json!([["refs/heads/main", null], ["refs/heads/one", sha]])
    );
    for invalid in [
        format!("{line}{line}"),
        line.trim_end().to_owned(),
        line.replace("one", "../x"),
        line.replace('a', "0").replace("he0ds", "heads"),
        format!("{}\trefs/tags/t\n", "a".repeat(64)),
    ] {
        assert!(selected(&invalid, &query).is_err());
    }
    assert_eq!(
        default_ref(&format!("ref: refs/heads/main\tHEAD\r\n{sha}\tHEAD\r\n")),
        Some("refs/heads/main")
    );
    assert_eq!(
        default_ref(&format!("ref: refs/tags/main\tHEAD\n{sha}\tHEAD\n")),
        None
    );
}

#[test]
fn additional_requires_own_git_directory_and_matching_endpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let work = canonical(tmp.path()).unwrap();
    let dir = work.join("additional").join("extra");
    fs::create_dir_all(&dir).unwrap();
    assert!(additional(&work, "extra").is_err());
    git(&dir, &["init", "-b", "main"]).unwrap();
    assert_eq!(additional(&work, "extra").unwrap(), dir);
    let url = "https://example.invalid/team/repo.git";
    let digest = json!(format!("{:x}", Sha256::digest(url.as_bytes())));
    git(&dir, &["remote", "add", "origin", url]).unwrap();
    assert_eq!(endpoint(&dir, &digest).unwrap(), url);
    git(
        &dir,
        &[
            "remote",
            "set-url",
            "--push",
            "origin",
            "https://other.invalid/team/repo.git",
        ],
    )
    .unwrap();
    assert!(endpoint(&dir, &digest).is_err());
}

fn candidate_ref(raw: &str, target: &str) -> io::Result<Option<String>> {
    require(raw.is_empty() || raw.ends_with('\n'))?;
    let mut names = HashSet::new();
    let mut tip = None;
    for line in raw.lines() {
        let (sha, name) = line.split_once('\t').ok_or(io::ErrorKind::InvalidData)?;
        let base = name.strip_suffix("^{}").unwrap_or(name);
        require(oid(sha, sha.len()) && (name == "HEAD" || full_ref(base)) && names.insert(name))?;
        if name == target {
            tip = Some(sha.to_owned());
        }
    }
    Ok(tip)
}

pub(super) fn candidate(
    work: &Path,
    repo: &Value,
    branch: &str,
    req: &Value,
    stop: &AtomicBool,
    current: impl Fn() -> bool,
) -> io::Result<Value> {
    let observe = |url: &str| {
        let remote = delivery::advertise(url, None, &[])?;
        if !current() {
            return Err(io::Error::other("WORKER_SCOPE_FORBIDDEN"));
        }
        Ok(remote)
    };
    let result = inspect_candidate(work, repo, branch, req, stop, observe)?;
    if req.get("approval").is_some() && req["approval"]["base"] != result["remoteSha"] {
        require(!stop.load(Ordering::Acquire))?;
        let second = inspect_candidate(work, repo, branch, req, stop, observe)?;
        require(second == result)?;
    }
    Ok(result)
}

pub(crate) fn inspect_candidate(
    work: &Path,
    repo: &Value,
    branch: &str,
    req: &Value,
    stop: &AtomicBool,
    observe: impl FnOnce(&str) -> io::Result<String>,
) -> io::Result<Value> {
    let target = format!(
        "refs/heads/{}",
        req["targetBranch"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?
    );
    require(full_ref(&target))?;
    let validate = || {
        require(!stop.load(Ordering::Acquire))?;
        let (dir, sha) = candidate::checkout_head(work, repo, branch, req)?;
        git(&dir, &["check-ref-format", &target])?;
        let url = literal_remote(&dir, "origin")?;
        require(crate::protocol::repository::valid_url(&url))?;
        let key = display_endpoint(&url)?;
        let endpoint = format!("{:x}", Sha256::digest(key.as_bytes()));
        require(
            req["endpointIds"]
                .as_array()
                .is_some_and(|ids| ids.iter().any(|id| id == &endpoint)),
        )?;
        require(
            git(
                &dir,
                &[
                    "status",
                    "--porcelain=v1",
                    "-z",
                    "--untracked-files=all",
                    "--ignore-submodules=none",
                ],
            )?
            .is_empty(),
        )?;
        require(commit(&dir, "HEAD")? == sha && !stop.load(Ordering::Acquire))?;
        Ok::<_, io::Error>((url, endpoint, dir))
    };
    let (url, endpoint, dir) = validate()?;
    let raw = observe(&url)?;
    let tip = candidate_ref(&raw, &target)?;
    let mut result = json!({"op":"candidate","head":req["head"],"endpointId":endpoint,"remoteSha":tip,"empty":raw.is_empty()});
    if req.get("approval").is_some() || req["joint"] == true {
        require(!stop.load(Ordering::Acquire))?;
        candidate::evidence(
            work,
            repo,
            req,
            &dir,
            &url,
            tip.as_deref().ok_or(io::ErrorKind::InvalidData)?,
            &mut result,
        )?;
    }
    require(validate()? == (url, endpoint, dir))?;
    Ok(result)
}

#[test]
fn candidate_requires_one_exact_remote_target() {
    let target = "refs/heads/main";
    let sha = "a".repeat(40);
    let ad = format!("{sha}\tHEAD\n{sha}\trefs/tags/main^{{}}\n");
    assert_eq!(candidate_ref(&ad, target).unwrap(), None);
    let line = format!("{sha}\t{target}\n");
    assert_eq!(
        candidate_ref(&format!("{ad}{line}"), target).unwrap(),
        Some(sha)
    );
    assert!(candidate_ref(&format!("{line}{line}"), target).is_err());
    assert!(candidate_ref("bad\trefs/heads/main\n", target).is_err());
}
