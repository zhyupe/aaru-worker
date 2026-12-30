//! Observe a registered delivery ref without fetching into the task checkout.
use super::*;

pub(super) fn read(
    work: &Path,
    repo: &Value,
    branch: &str,
    command: &Value,
    stop: &AtomicBool,
) -> io::Result<Value> {
    let item = &command["item"];
    let target = format!("refs/heads/{branch}");
    let remote = item["remoteName"]
        .as_str()
        .ok_or(io::ErrorKind::InvalidInput)?;
    require(
        item["repoSlug"] == command["repo"]
            && item["branch"] == branch
            && item["targetRef"] == target
            && remote
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && remote
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
    )?;
    let validate = || {
        require(!stop.load(Ordering::Acquire))?;
        // A historical receipt remains queryable after the branch has moved.
        let dir = checkout(work, repo, branch)?;
        git(&dir, &["check-ref-format", &target])?;
        let url = literal_remote(&dir, remote)?;
        require(
            crate::protocol::repository::valid_url(&url)
                && item["remoteUrlDigest"] == format!("{:x}", Sha256::digest(url.as_bytes())),
        )?;
        Ok::<_, io::Error>(url)
    };
    let url = validate()?;
    let observed = observe(&url, &target)?;
    require(validate()? == url)?;
    Ok(observed)
}

pub(in crate::execution::workspace) fn observe(url: &str, target: &str) -> io::Result<Value> {
    parse(
        &advertise(url, Some("--symref"), &["HEAD", target])?,
        target,
    )
}

pub(super) fn advertise(url: &str, mode: Option<&str>, refs: &[&str]) -> io::Result<String> {
    // Keep repository-specific transport settings out of the network invocation.
    // The one-use alias pins this exact URL against shorter insteadOf rewrites.
    let dir = tempfile::tempdir()?;
    let cwd = canonical(dir.path())?;
    remote(&cwd, url, None, mode, refs)
}

// Fetch a single advertised object into a fresh repository. Never write
// FETCH_HEAD, objects or tracking refs in the task checkout.
pub(super) fn isolated_graph(url: &str, tip: &str, store: &Path) -> io::Result<tempfile::TempDir> {
    let tmp = tempfile::tempdir()?;
    let dir = canonical(tmp.path())?;
    let format = match tip.len() {
        40 => "sha1",
        64 => "sha256",
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    git(
        &dir,
        &["init", "--template=", &format!("--object-format={format}")],
    )?;
    remote(&dir, url, Some(tip), None, &[])?;
    let objects = canonical(&store.join("objects"))?;
    require(same(&objects, &store.join("objects")))?;
    let name = objects.to_str().ok_or(io::ErrorKind::InvalidData)?;
    require(!name.contains(['\r', '\n']))?;
    fs::write(
        dir.join(".git/objects/info/alternates"),
        format!("{name}\n"),
    )?;
    Ok(tmp)
}

pub(in crate::execution::workspace) fn fetch(
    cwd: &Path,
    url: &str,
    reference: &str,
) -> io::Result<()> {
    remote(cwd, url, Some(reference), None, &[]).map(|_| ())
}

fn remote(
    cwd: &Path,
    url: &str,
    tip: Option<&str>,
    mode: Option<&str>,
    refs: &[&str],
) -> io::Result<String> {
    let name = format!("aaru-delivery-{}", uuid::Uuid::new_v4());
    let config = format!("remote.{name}.url={name}:");
    let pin = format!("url.{url}.insteadOf={name}:");
    let mut args = vec![
        "-c",
        "http.followRedirects=false",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "protocol.ssh.allow=always",
        "-c",
        &config,
        "-c",
        &pin,
    ];
    #[cfg(test)]
    if Path::new(url).is_absolute()
        && Path::new(url).starts_with(&canonical(&std::env::temp_dir())?)
    {
        args.extend(["-c", "protocol.file.allow=always"]);
    }
    if let Some(tip) = tip {
        args.extend([
            "-c",
            "fetch.fsckObjects=true",
            "fetch",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--no-auto-maintenance",
            "--no-write-commit-graph",
            "--keep",
            "--no-prune",
            "--no-prune-tags",
            "--refmap=",
            "--",
            &name,
            tip,
        ]);
        return git_output(cwd, &args, !cfg!(test));
    }
    args.push("ls-remote");
    args.extend(mode);
    args.extend(["--", &name]);
    args.extend_from_slice(refs);
    git_output(cwd, &args, !cfg!(test))
}

pub(super) fn parse(raw: &str, target: &str) -> io::Result<Value> {
    let mut sha = None;
    let mut default = None;
    for line in raw.lines() {
        let (value, key) = line.split_once('\t').ok_or(io::ErrorKind::InvalidData)?;
        if key == target {
            require(
                matches!(value.len(), 40 | 64)
                    && value.bytes().all(|b| b.is_ascii_hexdigit())
                    && sha.replace(value).is_none(),
            )?;
        } else if key == "HEAD"
            && let Some(reference) = value.strip_prefix("ref: ")
        {
            require(
                reference.starts_with("refs/heads/")
                    && reference.len() > 11
                    && !reference.contains(char::is_whitespace)
                    && default.replace(reference).is_none(),
            )?;
        }
    }
    Ok(json!({"op":"read","sha":sha,"defaultRef":default}))
}

#[test]
fn exact_ref_only() {
    let target = "refs/heads/task";
    let sha = "a".repeat(40);
    let deceptive = format!("ref: refs/heads/bad\trefs/heads/HEAD\n{sha}\trefs/heads/x/{target}\n");
    assert_eq!(
        parse(&deceptive, target).unwrap(),
        json!({"op":"read","sha":null,"defaultRef":null})
    );
    assert!(parse(&format!("{sha}\t{target}\n{sha}\t{target}"), target).is_err());
    assert!(parse(&format!("bad\t{target}"), target).is_err());
}

#[test]
fn observes_bare_without_tracking_or_fetch() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = canonical(tmp.path()).unwrap();
    git(&dir, &["init", "--bare", "-b", "main"]).unwrap();
    let tree = git(&dir, &["mktree"]).unwrap();
    let commit = git(
        &dir,
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit-tree",
            tree.trim(),
            "-m",
            "test",
        ],
    )
    .unwrap();
    let sha = commit.trim();
    git(&dir, &["update-ref", "refs/heads/main", sha]).unwrap();
    let url = dir.to_str().unwrap();
    let target = "refs/heads/task";
    assert_eq!(
        observe(url, target).unwrap(),
        json!({"op":"read","sha":null,"defaultRef":"refs/heads/main"})
    );
    git(&dir, &["update-ref", target, sha]).unwrap();
    let before = git(&dir, &["show-ref"]).unwrap();
    assert_eq!(
        observe(url, target).unwrap(),
        json!({"op":"read","sha":sha,"defaultRef":"refs/heads/main"})
    );
    let snapshot = advertise(url, Some("--refs"), &[]).unwrap();
    assert!(
        snapshot
            .lines()
            .any(|line| line == format!("{sha}\t{target}"))
    );
    assert_eq!(git(&dir, &["show-ref"]).unwrap(), before);
    assert!(!dir.join("FETCH_HEAD").exists());
}
