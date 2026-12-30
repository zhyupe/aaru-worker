//! Resolve committed gitlinks without opening a submodule checkout or contacting a remote.
use super::*;
use std::collections::{BTreeMap, VecDeque};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn text(v: &Value) -> io::Result<&str> {
    v.as_str().ok_or_else(invalid)
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub(super) struct Location(String, String);
impl Location {
    pub(super) fn parse(raw: &str, dir: &Path, parent: Option<&Self>) -> io::Result<Self> {
        if let Some(parent) = parent
            && (raw.starts_with("../") || raw.starts_with("./"))
        {
            let mut parts: Vec<_> = parent.1.split('/').collect();
            for part in raw.split('/') {
                match part {
                    "" | "." => {}
                    ".." => {
                        require(parts.len() > 1)?;
                        parts.pop();
                    }
                    p => parts.push(p),
                }
            }
            return Ok(Self(parent.0.clone(), parts.join("/")));
        }
        if raw.starts_with("git@") || raw.starts_with("https://") || raw.starts_with("ssh://") {
            let url = url::Url::parse(&canonical_url(raw)?).map_err(|_| invalid())?;
            let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
            return Ok(Self(
                host.to_owned(),
                url.path().trim_start_matches('/').to_owned(),
            ));
        }
        require(!raw.contains("://") && (!raw.contains(':') || Path::new(raw).is_absolute()))?;
        let mut path = PathBuf::new();
        for part in dir.join(raw).components() {
            match part {
                std::path::Component::ParentDir => require(path.pop())?,
                std::path::Component::CurDir => {}
                _ => path.push(part.as_os_str()),
            }
        }
        Ok(Self(
            String::new(),
            path.to_str().ok_or_else(invalid)?.replace('\\', "/"),
        ))
    }
    fn key(&self) -> Self {
        let path = self.1.trim_end_matches('/');
        Self(
            self.0.clone(),
            path.strip_suffix(".git").unwrap_or(path).to_owned(),
        )
    }
}

type Links = BTreeMap<String, (String, Option<Location>)>;
fn links(dir: &Path, rev: &str, parent: &Location) -> io::Result<Links> {
    let listing = git(
        dir,
        &["--no-replace-objects", "ls-tree", "-r", "-z", rev, "--"],
    )?;
    let mut out = Links::new();
    let mut modules = false;
    for row in listing.split_terminator('\0') {
        let (info, path) = row.split_once('\t').ok_or_else(invalid)?;
        if path == ".gitmodules" {
            require(info.starts_with("100644 blob "))?;
            modules = true;
        }
        if let Some(sha) = info.strip_prefix("160000 commit ") {
            require(
                out.insert(path.to_owned(), (sha.to_owned(), None))
                    .is_none(),
            )?;
        }
    }
    if modules {
        let config = git(
            dir,
            &[
                "--no-replace-objects",
                "config",
                "--no-includes",
                "--null",
                "--blob",
                &format!("{rev}:.gitmodules"),
                "--list",
            ],
        )?;
        let mut sections = HashMap::new();
        for row in config.split_terminator('\0') {
            let (key, value) = row.split_once('\n').ok_or_else(invalid)?;
            let Some((name, field)) = key
                .strip_prefix("submodule.")
                .and_then(|s| s.rsplit_once('.'))
            else {
                continue;
            };
            if !matches!(field, "path" | "url") {
                continue;
            }
            let values = sections.entry(name).or_insert_with(HashMap::new);
            require(!value.is_empty() && values.insert(field, value).is_none())?;
        }
        for values in sections.values() {
            let path = *values.get("path").ok_or_else(invalid)?;
            let url = *values.get("url").ok_or_else(invalid)?;
            if let Some((_, target)) = out.get_mut(path) {
                require(target.is_none())?;
                *target = Some(Location::parse(url, dir, Some(parent))?.key());
            }
        }
    }
    Ok(out)
}

fn location_digest(location: &Location) -> io::Result<String> {
    let Location(host, path) = location.key();
    require(!host.is_empty() && !path.is_empty())?;
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(host, path, ""))?)
    ))
}

pub(super) fn dependencies(dir: &Path, url: &str, head: &str, base: &str) -> io::Result<Value> {
    let location = Location::parse(url, dir, None)?;
    let fork = git(
        dir,
        &[
            "--no-replace-objects",
            "-c",
            "core.commitGraph=false",
            "merge-base",
            "--all",
            base,
            head,
        ],
    )?;
    require(fork.lines().count() == 1)?;
    let mut changed = Vec::new();
    if fork.trim_end() != head {
        let prior = links(dir, fork.trim_end(), &location)?;
        for (name, (sha, child)) in links(dir, head, &location)? {
            if prior.get(&name).is_some_and(|(old, _)| old == &sha) {
                continue;
            }
            changed
                .push(json!({"location":location_digest(&child.ok_or_else(invalid)?)?,"head":sha}));
        }
    }
    Ok(json!({"location":location_digest(&location)?,"links":changed}))
}

pub(super) fn capture(
    rows: &mut Vec<Value>,
    locations: Vec<(Location, PathBuf)>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut by_location = HashMap::new();
    let mut heads = HashMap::new();
    require(rows.len() == locations.len())?;
    for (row, (location, _)) in rows.iter().zip(&locations) {
        let name = text(&row["repo"])?.to_owned();
        heads.insert(name.clone(), text(&row["head"])?.to_owned());
        by_location
            .entry(location.key())
            .and_modify(|v| *v = None)
            .or_insert(Some(name));
    }
    for (row, (location, dir)) in rows.iter_mut().zip(&locations) {
        require(!stop.load(Ordering::Acquire))?;
        let head = text(&row["head"])?;
        let local = text(&row["baseHead"])?;
        let mut base = local;
        if let Some(remote) = row["remoteBaseHead"].as_str() {
            let common = git(
                dir,
                &["--no-replace-objects", "merge-base", "--all", local, remote],
            )?;
            if common.trim_end() != remote {
                base = remote;
            }
        }
        let fork = git(
            dir,
            &["--no-replace-objects", "merge-base", "--all", base, head],
        )?;
        let prior = if fork.lines().count() == 1 {
            links(dir, fork.trim_end(), location)?
        } else {
            Links::new()
        };
        let current = links(dir, head, location)?;
        let mut deps = Vec::new();
        for name in row["dependsOnRepos"].as_array().ok_or_else(invalid)? {
            let value = text(name)?.to_owned();
            if !deps.contains(&value) {
                deps.push(value);
            }
        }
        let mut links = Vec::new();
        for (path, (sha, url)) in &current {
            if let Some(matched) = url.as_ref().and_then(|key| by_location.get(key)) {
                let name = matched.as_ref().ok_or_else(invalid)?;
                require(heads.get(name) == Some(sha))?;
                links.push(json!({"path":path,"repoSlug":name}));
                if !deps.contains(name) {
                    deps.push(name.clone());
                }
            } else {
                require(prior.get(path) == current.get(path))?;
            }
        }
        git(
            dir,
            &[
                "--no-replace-objects",
                "merge-tree",
                "--write-tree",
                "--name-only",
                "-z",
                base,
                head,
            ],
        )?;
        row["dependsOnRepos"] = json!(deps);
        if row.get("submoduleLinks").is_some() {
            row["submoduleLinks"] = json!(links);
        }
    }
    order(rows)
}

fn order(rows: &mut Vec<Value>) -> io::Result<()> {
    let mut queue = VecDeque::new();
    let mut counts = Vec::new();
    let mut children = HashMap::<String, Vec<usize>>::new();
    for (i, row) in rows.iter().enumerate() {
        let deps = row["dependsOnRepos"].as_array().ok_or_else(invalid)?;
        counts.push(deps.len());
        if deps.is_empty() {
            queue.push_back(i);
        }
        for name in deps {
            children.entry(text(name)?.to_owned()).or_default().push(i);
        }
    }
    let mut sorted = vec![];
    while let Some(i) = queue.pop_front() {
        if let Some(nodes) = children.get(text(&rows[i]["repo"])?) {
            for &child in nodes {
                counts[child] -= 1;
                if counts[child] == 0 {
                    queue.push_back(child);
                }
            }
        }
        sorted.push(rows[i].take());
    }
    require(sorted.len() == rows.len())?;
    *rows = sorted;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn save(dir: &Path, msg: &str) -> String {
        git(
            dir,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-m",
                msg,
            ],
        )
        .unwrap();
        commit(dir, "HEAD").unwrap()
    }
    fn repository(work: &Path, name: &str) -> (PathBuf, String) {
        let dir = work.join("repos").join(name);
        fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-b", "main"]).unwrap();
        fs::write(dir.join("base"), name).unwrap();
        git(&dir, &["add", "base"]).unwrap();
        let head = save(&dir, "base");
        (dir, head)
    }
    #[test]
    fn review_checks_the_bound_additional_checkout_and_live_head() {
        let temp = tempfile::tempdir().unwrap();
        let root = canonical(temp.path()).unwrap();
        let (child, base) = repository(&root, "worker");
        let dir = root.join("additional/worker");
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        fs::rename(child, &dir).unwrap();
        let url = "https://example.invalid/org/worker.git";
        git(&dir, &["remote", "add", "origin", url]).unwrap();
        git(&dir, &["checkout", "-b", "task/test"]).unwrap();
        fs::write(dir.join("base"), "revision").unwrap();
        git(&dir, &["add", "base"]).unwrap();
        let head = save(&dir, "revision");
        let plan = json!({"branch":"task/test","repos":[]});
        let mut command = json!({"op":"review","branch":"task/test","repo":"worker","capture":false,
            "items":[{"repo":"worker","candidateSha":head,"remote":"origin","remotes":[{"name":"origin","url":url}],"dependsOnRepos":[],
                "additional":{"bindingId":uuid::Uuid::new_v4().to_string(),"url":url,"baseBranch":"main","cloneIdentity":repository::identity_of(&dir).unwrap()}}]});
        let check = |request: &Value| {
            super::super::check(&plan, &root, request, &AtomicBool::new(false), || true)
        };
        let result = check(&command).unwrap();
        assert_eq!(result["items"][0]["baseHead"], base);
        assert_eq!(result["items"][0]["head"], head);
        command["items"][0]["candidateSha"] = json!(base);
        assert!(check(&command).is_err());
        command["items"][0]["candidateSha"] = json!(head);
        command["items"][0]["additional"]["cloneIdentity"] = json!("0".repeat(64));
        assert!(check(&command).is_err());
    }
    #[test]
    fn captured_graph_checks_actual_gitlinks_and_keeps_the_index() {
        let temp = tempfile::tempdir().unwrap();
        let root = canonical(temp.path()).unwrap();
        let (parent, base) = repository(&root, "app");
        let (child, pinned) = repository(&root, "worker");
        let extra = root.join("additional/worker");
        fs::create_dir_all(extra.parent().unwrap()).unwrap();
        fs::rename(child, &extra).unwrap();
        fs::write(
            parent.join(".gitmodules"),
            "[submodule \"child\"]\n path = crates/worker\n url = ../worker.git\n",
        )
        .unwrap();
        git(&parent, &["add", ".gitmodules"]).unwrap();
        git(
            &parent,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{pinned},crates/worker"),
            ],
        )
        .unwrap();
        let app = save(&parent, "pin");
        let index = fs::read(parent.join(".git/index")).unwrap();
        let locations = vec![
            (
                Location::parse("https://example.invalid/org/app.git", &parent, None).unwrap(),
                parent.clone(),
            ),
            (
                Location::parse("git@example.invalid:org/worker", &extra, None).unwrap(),
                extra,
            ),
        ];
        let rows = vec![
            json!({"repo":"app","baseHead":base,"head":app,"dependsOnRepos":[]}),
            json!({"repo":"worker","head":pinned,"baseHead":pinned,"dependsOnRepos":[]}),
        ];
        let stop = AtomicBool::new(false);
        let mut sorted = rows.clone();
        capture(&mut sorted, locations.clone(), &stop).unwrap();
        assert_eq!(sorted[0]["repo"], "worker");
        assert_eq!(sorted[1]["dependsOnRepos"], json!(["worker"]));
        let mut mismatch = rows.clone();
        mismatch[1]["head"] = json!(base);
        assert!(capture(&mut mismatch, locations.clone(), &stop).is_err());
        assert!(
            capture(
                &mut vec![rows[0].clone()],
                vec![locations[0].clone()],
                &stop
            )
            .is_err()
        );
        assert_eq!(index, fs::read(parent.join(".git/index")).unwrap());
        assert_eq!(commit(&parent, "HEAD").unwrap(), app);
    }
    #[test]
    fn conflict_does_not_advance_head_or_create_repository_objects() {
        let temp = tempfile::tempdir().unwrap();
        let root = canonical(temp.path()).unwrap();
        let (dir, _) = repository(&root, "app");
        git(&dir, &["switch", "-c", "topic"]).unwrap();
        fs::write(dir.join("base"), "topic").unwrap();
        git(&dir, &["add", "base"]).unwrap();
        let topic = save(&dir, "topic");
        git(&dir, &["switch", "main"]).unwrap();
        fs::write(dir.join("base"), "main").unwrap();
        git(&dir, &["add", "base"]).unwrap();
        let main = save(&dir, "main");
        let objects = git(&dir, &["count-objects", "-v"]).unwrap();
        let mut rows = vec![json!({"repo":"app","head":topic,"baseHead":main,"dependsOnRepos":[]})];
        let location = Location::parse("https://example.invalid/org/app.git", &dir, None).unwrap();
        assert!(
            capture(
                &mut rows,
                vec![(location, dir.clone())],
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert_eq!(git(&dir, &["count-objects", "-v"]).unwrap(), objects);
        assert_eq!(commit(&dir, "HEAD").unwrap(), main);
        assert_eq!(fs::read(dir.join("base")).unwrap(), b"main");
    }
    #[test]
    fn rejects_cycles_and_missing_dependencies() {
        let mut rows = vec![
            json!({"repo":"a","dependsOnRepos":["b"]}),
            json!({"repo":"b","dependsOnRepos":["a"]}),
        ];
        assert!(order(&mut rows).is_err());
        rows.pop();
        assert!(order(&mut rows).is_err());
    }
}
