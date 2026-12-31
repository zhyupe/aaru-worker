//! Read-only checks of previously captured candidates. Do not refresh refs or
//! change the index, worktree or publication policy while inspecting a commit.
mod advertisement;
pub(super) mod candidate;
#[cfg(test)]
pub(super) use advertisement::inspect_candidate;
pub(super) mod delivery;
mod graph;
use super::*;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn canonical_url(raw: &str) -> io::Result<String> {
    require(crate::protocol::repository::valid_url(raw))?;
    let value = raw.strip_suffix('/').unwrap_or(raw);
    let normalized = if let Some(s) = value.strip_prefix("git@") {
        format!("ssh://git@{}", s.replacen(':', "/", 1))
    } else {
        value.to_owned()
    };
    let mut url = url::Url::parse(&normalized).map_err(|_| io::ErrorKind::InvalidData)?;
    if url.scheme() == "ssh" && url.port() == Some(22) {
        url.set_port(None).map_err(|_| io::ErrorKind::InvalidData)?;
    }
    let host = url
        .host_str()
        .ok_or(io::ErrorKind::InvalidData)?
        .to_ascii_lowercase();
    url.set_host(Some(&host))
        .map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(url.into())
}

fn remote_url(dir: &Path, item: &Value, remote: &str) -> io::Result<Option<String>> {
    let mut registered = item["remotes"]
        .as_array()
        .ok_or(io::ErrorKind::InvalidData)?
        .iter()
        .filter(|r| r["name"] == remote);
    let expected = registered.next();
    require(registered.next().is_none() && (expected.is_some() || remote == "origin"))?;
    let names = git(dir, &["remote"])?;
    if remote == "origin" && expected.is_none() && !names.lines().any(|n| n == remote) {
        return Ok(None);
    }
    // A review reads the fetch baseline, never publishes to the push endpoint.
    let actual = fetch_remote(dir, remote)?;
    if let Some(expected) = expected {
        require(
            canonical_url(&actual)?
                == canonical_url(expected["url"].as_str().ok_or(io::ErrorKind::InvalidData)?)?,
        )?;
    }
    Ok(Some(actual))
}

pub(super) fn literal_remote(dir: &Path, remote: &str) -> io::Result<String> {
    let fetch = fetch_remote(dir, remote)?;
    let push = git(dir, &["remote", "get-url", "--push", "--all", "--", remote])?;
    let mut lines = push.lines();
    let target = lines.next().ok_or(io::ErrorKind::InvalidData)?;
    require(
        lines.next().is_none()
            && (target == fetch
                || fetch
                    .strip_prefix("https://github.com/")
                    .is_some_and(|path| {
                        !path.is_empty()
                            && !path.contains(['?', '#', '@'])
                            && target.strip_prefix("git@github.com:") == Some(path)
                    })),
    )?;
    Ok(fetch)
}

pub(super) fn fetch_remote(dir: &Path, remote: &str) -> io::Result<String> {
    let fetch = git(dir, &["remote", "get-url", "--all", "--", remote])?;
    let actual = fetch.lines().next().ok_or(io::ErrorKind::InvalidData)?;
    require(
        !actual.is_empty()
            && fetch.lines().count() == 1
            && git(
                dir,
                &[
                    "config",
                    "--null",
                    "--get-all",
                    &format!("remote.{remote}.url"),
                ],
            )? == format!("{actual}\0"),
    )?;
    Ok(actual.to_owned())
}

// This display key is never passed to Git. Keep SCP relative paths distinct
// from absolute SSH paths and remove HTTPS userinfo before serialization.
pub(super) fn display_endpoint(raw: &str) -> io::Result<String> {
    require(
        !raw.chars().any(|c| c.is_control() || c.is_whitespace())
            && !raw.contains(['?', '#', '\\']),
    )?;
    let stripped = if let Some(rest) = raw.strip_prefix("https://") {
        let (authority, path) = rest.split_once('/').ok_or(io::ErrorKind::InvalidInput)?;
        let host = if let Some((login, host)) = authority.split_once('@') {
            require(!login.is_empty() && !host.contains('@'))?;
            host
        } else {
            authority
        };
        format!("https://{host}/{path}")
    } else {
        raw.to_owned()
    };
    require(crate::protocol::repository::valid_url(&stripped))?;
    if let Some(rest) = stripped.strip_prefix("git@") {
        let (host, path) = rest.split_once(':').ok_or(io::ErrorKind::InvalidInput)?;
        return Ok(format!("git@{}:{path}", host.to_ascii_lowercase()));
    }
    let mut value = canonical_url(&stripped)?;
    if stripped.ends_with('/') {
        value.push('/');
    }
    Ok(value)
}
#[test]
fn display_never_returns_userinfo_or_reinterprets_scp() {
    assert_eq!(
        display_endpoint("https://user:private@GIT.example:443/Team/App.git").unwrap(),
        "https://git.example/Team/App.git"
    );
    assert_eq!(
        display_endpoint("git@Host:repo.git").unwrap(),
        "git@host:repo.git"
    );
    for invalid in [
        "https://a@b@c/r",
        "https://host/a/../b",
        "https://host/a?token=bad",
        "file:///private",
        "ssh://user:private@host/r",
    ] {
        assert!(display_endpoint(invalid).is_err());
    }
}

fn checkout(work: &Path, repo: &Value, branch: &str) -> io::Result<PathBuf> {
    require(repo["read"] != true && repo["baseBranch"] != branch)?;
    let dir = work.join("repos").join(
        repo["repoSlug"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?,
    );
    let source = Path::new(
        repo["sourceDir"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?,
    );
    let store = common(source)?;
    let reference = format!("refs/heads/{branch}");
    verify_checkout(source, &store, &dir, &reference)?;
    let admin = canonical(Path::new(
        git(&dir, &["rev-parse", "--absolute-git-dir"])?.trim_end(),
    ))?;
    require(contains(&store, &admin))?;
    for marker in [
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "rebase-merge",
        "rebase-apply",
        "sequencer",
        "MERGE_HEAD",
    ] {
        require(
            matches!(fs::symlink_metadata(admin.join(marker)),Err(e) if e.kind()==io::ErrorKind::NotFound),
        )?;
    }
    Ok(dir)
}

fn task_head(work: &Path, repo: &Value, branch: &str) -> io::Result<(PathBuf, String)> {
    let dir = checkout(work, repo, branch)?;
    let sha = commit(&dir, "HEAD")?;
    require(commit(&dir, &format!("refs/heads/{branch}"))? == sha)?;
    Ok((dir, sha))
}

fn head(
    work: &Path,
    repo: &Value,
    branch: &str,
    expected: &Value,
) -> io::Result<(PathBuf, String)> {
    let (dir, sha) = task_head(work, repo, branch)?;
    require(expected.as_str() == Some(sha.as_str()))?;
    Ok((dir, sha))
}

pub(super) fn inspect(
    plan: &Value,
    work: &Path,
    request: &Value,
    stop: &AtomicBool,
    current: impl Fn() -> bool + Copy,
) -> io::Result<Value> {
    let branch = plan["branch"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
    require(request["branch"] == branch && !stop.load(Ordering::Acquire))?;
    let mut repos = HashMap::new();
    for repo in plan["repos"]
        .as_array()
        .ok_or(io::ErrorKind::InvalidInput)?
    {
        let slug = repo["repoSlug"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?;
        require(repo["read"] != true && repos.insert(slug, repo).is_none())?;
    }
    let get = |key: &Value| {
        repos
            .get(key.as_str().unwrap_or(""))
            .copied()
            .ok_or(io::ErrorKind::InvalidInput)
    };
    if request["op"] == "advertisement" {
        let repo = if request.get("additionalBase").is_some() {
            require(repos.is_empty() && request["additionalBase"] != branch)?;
            None
        } else {
            Some(get(&request["repo"])?)
        };
        return advertisement::read(work, repo, branch, request, stop);
    }
    if request["op"] == "candidate" {
        let repo = if request.get("additionalBase").is_some() {
            require(repos.is_empty() && request["additionalBase"] != branch)?;
            &Value::Null
        } else {
            require(repos.len() == 1)?;
            get(&request["repo"])?
        };
        return advertisement::candidate(work, repo, branch, request, stop, current);
    }
    if request["op"] == "endpoint" {
        require(repos.len() == 1)?;
        let (dir, sha) = head(work, get(&request["repo"])?, branch, &request["head"])?;
        let name = request["remoteName"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let raw = literal_remote(&dir, name)?;
        let endpoint = display_endpoint(&raw)?;
        let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
        return Ok(
            json!({"op":"endpoint","sha":sha,"remoteName":name,"endpoint":endpoint,"remoteUrlDigest":digest}),
        );
    }
    if request["op"] == "read" {
        return delivery::read(work, get(&request["repo"])?, branch, request, stop);
    }
    if request["op"] == "head" {
        require(repos.len() == 1)?;
        let (_, sha) = task_head(work, get(&request["repo"])?, branch)?;
        return Ok(json!({"op":"head","sha":sha}));
    }
    if request["op"] == "verify" {
        let (_, sha) = head(work, get(&request["repo"])?, branch, &request["head"])?;
        return Ok(json!({"op":"verify","sha":sha}));
    }
    if request["op"] == "check" {
        let item = &request["item"];
        let repo = get(&request["repo"])?;
        let (dir, _) = head(work, repo, branch, &item["candidateSha"])?;
        let observed = delivery::read(work, repo, branch, request, stop)?;
        require(
            observed["sha"] == item["expectedRemoteSha"]
                && observed["defaultRef"] != item["targetRef"],
        )?;
        for link in item["submoduleLinks"]
            .as_array()
            .ok_or(io::ErrorKind::InvalidInput)?
        {
            let candidate = request["candidates"]
                .as_array()
                .and_then(|v| v.iter().find(|pair| pair[0] == link["repoSlug"]))
                .ok_or(io::ErrorKind::InvalidInput)?;
            let path = link["path"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
            let oid = git(
                &dir,
                &[
                    "--no-replace-objects",
                    "rev-parse",
                    "--verify",
                    &format!("HEAD:{path}"),
                ],
            )?;
            require(candidate[1] == oid.trim_end())?;
        }
        return Ok(json!({"op":"check","defaultRef":observed["defaultRef"]}));
    }
    let prepare = request["op"] == "prepare";
    let capture = prepare || request["capture"] == true;
    require(
        (request["op"] == "review" || prepare) && request["items"][0]["repo"] == request["repo"],
    )?;
    let mut items = vec![];
    let mut locations = vec![];
    let mut seen = HashSet::new();
    for item in request["items"]
        .as_array()
        .ok_or(io::ErrorKind::InvalidInput)?
    {
        require(!stop.load(Ordering::Acquire) && seen.insert(&item["repo"]))?;
        let (dir, sha, repo) = if let Some(extra) = item.get("additional") {
            let slug = item["repo"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
            require(
                !prepare
                    && !repos.contains_key(slug)
                    && item["remote"] == "origin"
                    && extra["baseBranch"] != branch
                    && extra.get("read").is_none()
                    && (extra.get("cloneIdentity").is_some()
                        != extra.get("checkoutIdentity").is_some()),
            )?;
            let dir = work.join("additional").join(slug);
            require(same(&canonical(&dir)?, &dir))?;
            repository::verify_input(&dir, plan, extra)?;
            let sha = commit(&dir, "HEAD")?;
            require(
                item["candidateSha"] == sha
                    && commit(&dir, &format!("refs/heads/{branch}"))? == sha,
            )?;
            (dir, sha, extra)
        } else {
            let repo = get(&item["repo"])?;
            let (dir, sha) = head(work, repo, branch, &item["candidateSha"])?;
            (dir, sha, repo)
        };
        let base = repo["baseBranch"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let remote = item["remote"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
        require(
            !remote.is_empty()
                && !remote.starts_with('-')
                && remote
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        )?;
        let base_ref = format!("refs/heads/{base}");
        let remote_ref = format!("refs/remotes/{remote}/{base}");
        git(&dir, &["check-ref-format", &base_ref])?;
        git(&dir, &["check-ref-format", &remote_ref])?;
        let url = remote_url(&dir, item, remote)?;
        if capture {
            let origin = url
                .as_deref()
                .or_else(|| repo["sourceDir"].as_str())
                .ok_or(io::ErrorKind::InvalidInput)?;
            locations.push((graph::Location::parse(origin, &dir, None)?, dir.clone()));
        }
        let digest = format!(
            "{:x}",
            Sha256::digest(url.as_deref().unwrap_or_default().as_bytes())
        );
        let mut row = json!({"repo":item["repo"],"head":sha,"baseBranch":base,"baseHead":commit(&dir,&base_ref)?,
            "dependsOnRepos":item["dependsOnRepos"],"remoteUrlDigest":digest});
        if git(&dir, &["for-each-ref", "--format=%(refname)", &remote_ref])?
            .lines()
            .any(|r| r == remote_ref)
        {
            row["remoteBaseHead"] = json!(commit(&dir, &remote_ref)?);
            row["remoteBaseRef"] = json!(remote_ref);
        }
        if prepare {
            require(item.get("branch").is_none_or(|b| b == branch))?;
            let endpoint = literal_remote(&dir, remote)?;
            require(
                url.as_deref() == Some(endpoint.as_str())
                    && crate::protocol::repository::valid_url(&endpoint),
            )?;
            let target = format!("refs/heads/{branch}");
            let state = delivery::observe(&endpoint, &target)?;
            require(state["defaultRef"] != target)?;
            if let Some(previous) = state["sha"].as_str() {
                git(
                    &dir,
                    &[
                        "--no-replace-objects",
                        "merge-base",
                        "--is-ancestor",
                        previous,
                        &sha,
                    ],
                )?;
            }
            row["expectedRemoteSha"] = state["sha"].clone();
            row["remoteName"] = json!(remote);
            row["submoduleLinks"] = json!([]);
        }
        items.push(row);
    }
    if capture {
        graph::capture(&mut items, locations, stop)?;
    }
    if prepare {
        let prepared=items.iter().enumerate().map(|(idx,i)|json!({
            "seq":idx,"repoSlug":i["repo"],"branch":branch,"remoteName":i["remoteName"],
            "targetRef":format!("refs/heads/{branch}"),"remoteUrlDigest":i["remoteUrlDigest"],
            "candidateSha":i["head"],"expectedRemoteSha":i["expectedRemoteSha"],
            "dependsOnRepos":i["dependsOnRepos"],"submoduleLinks":i["submoduleLinks"]
        })).collect::<Vec<_>>();
        return Ok(json!({"op":"prepare","items":prepared}));
    }
    Ok(json!({"op":"review","items":items}))
}

pub(super) fn check(
    plan: &Value,
    work: &Path,
    request: &Value,
    stop: &AtomicBool,
    current: impl Fn() -> bool + Copy,
) -> io::Result<Value> {
    let mut result = inspect(plan, work, request, stop, current)?;
    if request["op"] != "read" && request["op"] != "advertisement" && request["op"] != "candidate" {
        require(result == inspect(plan, work, request, stop, current)?)?;
    }
    if request["op"] == "review" && request["capture"] == true {
        let branch = plan["branch"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
        for row in result["items"]
            .as_array_mut()
            .ok_or(io::ErrorKind::InvalidData)?
        {
            let item = request["items"]
                .as_array()
                .and_then(|a| a.iter().find(|i| i["repo"] == row["repo"]))
                .ok_or(io::ErrorKind::InvalidInput)?;
            let dir = work
                .join(if item.get("additional").is_some() {
                    "additional"
                } else {
                    "repos"
                })
                .join(row["repo"].as_str().ok_or(io::ErrorKind::InvalidInput)?);
            let url = remote_url(
                &dir,
                item,
                item["remote"].as_str().ok_or(io::ErrorKind::InvalidInput)?,
            )?
            .ok_or(io::ErrorKind::NotFound)?;
            require(
                crate::protocol::repository::valid_url(&url)
                    && row["remoteUrlDigest"] == format!("{:x}", Sha256::digest(url.as_bytes())),
            )?;
            let target = format!("refs/heads/{branch}");
            let base = format!(
                "refs/heads/{}",
                row["baseBranch"]
                    .as_str()
                    .ok_or(io::ErrorKind::InvalidInput)?
            );
            let raw = delivery::advertise(&url, Some("--heads"), &[&target, &base])?;
            row["publishedHead"] = delivery::parse(&raw, &target)?["sha"].clone();
            row["liveBase"] = delivery::parse(&raw, &base)?["sha"].clone();
        }
    }
    if request["op"] != "review" {
        return Ok(result);
    }
    if let Some(items) = result.get_mut("items").and_then(Value::as_array_mut) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis();
        for item in items {
            item["capturedAt"] = json!(now);
        }
    }
    Ok(result)
}
#[test]
fn registered_url_canonicalization() {
    assert_eq!(
        canonical_url("git@Example.com:owner/repo").unwrap(),
        canonical_url("ssh://git@example.com:22/owner/repo/").unwrap()
    );
    assert_eq!(
        canonical_url("https://Example.com:443/owner/repo/").unwrap(),
        "https://example.com/owner/repo"
    );
    assert!(canonical_url("https://example.com/owner/../repo").is_err());
}
