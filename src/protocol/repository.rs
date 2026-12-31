//! Repository requests in the server's workerRequest union. Only the input
//! templates are relevant here; no repository, ref or checkout is resolved.
use super::json::{Json, array, boolean, bounded, loose, strict, text};
use super::requests::{absolute, uuid};
use regex::Regex;
use std::sync::LazyLock;
use url::Host;

fn integer(v: &Json, min: f64) -> bool {
    serde_json::from_str::<f64>(v.get())
        .is_ok_and(|n| (min..=9_007_199_254_740_991.0).contains(&n) && n.fract() == 0.0)
}

fn positive(v: &Json) -> bool {
    integer(v, 1.0)
}

fn repo(v: &Json) -> bool {
    text(v).is_some_and(|s| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

pub(super) fn sha(v: &Json) -> bool {
    text(v).is_some_and(|s| {
        matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn digest(v: &Json) -> bool {
    text(v)
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn nullable_sha(v: &Json) -> bool {
    v.get() == "null" || sha(v)
}

fn reference(v: &Json) -> bool {
    static REF: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_][a-zA-Z0-9_./-]{0,199}$").unwrap());
    text(v).is_some_and(|s| REF.is_match(&s) && !s.contains(".."))
}

fn remote_name(s: &str) -> bool {
    static NAME: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$").unwrap());
    NAME.is_match(s)
}

// shared/repository-url.ts validates the *original* spelling, before URL
// parsing can fold dot segments, escapes, or non-canonical IPv4 addresses.
fn repository_url(v: &Json) -> bool {
    text(v).is_some_and(|value| valid_url(&value))
}
pub(crate) fn valid_url(raw: &str) -> bool {
    static URL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^(?:(?:https://|ssh://(?:git@)?)([a-zA-Z0-9.-]+)(?::([0-9]{1,5}))?/",
            r"|git@([a-zA-Z0-9.-]+):)([a-zA-Z0-9_][a-zA-Z0-9_./-]*)$"
        ))
        .unwrap()
    });
    if raw.len() > 1024 {
        return false;
    }
    let Some(parts) = URL.captures(raw.strip_suffix('/').unwrap_or(raw)) else {
        return false;
    };
    let host = parts.get(1).or_else(|| parts.get(3)).unwrap().as_str();
    let path = &parts[4];
    if parts
        .get(2)
        .is_some_and(|s| !s.as_str().parse::<u16>().is_ok_and(|port| port != 0))
    {
        return false;
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
        })
        && Host::parse(host).is_ok_and(|parsed| match parsed {
            Host::Domain(name) => name.eq_ignore_ascii_case(host),
            Host::Ipv4(addr) => addr.to_string() == host,
            Host::Ipv6(_) => false,
        })
        && !path.contains("..")
        && path.split('/').all(|part| !part.is_empty() && part != ".")
}

fn remote(v: &Json, preparation: bool) -> bool {
    let Some([Some(name), Some(url)]) = strict(v, ["name", "url"]) else {
        return false;
    };
    let valid_name = if preparation {
        text(name).is_some_and(|s| remote_name(&s))
    } else {
        bounded::<1024>(name)
    };
    valid_name && repository_url(url)
}

pub(super) fn resource_path(v: &Json) -> bool {
    text(v).is_some_and(|s| {
        s.encode_utf16().nth(1024).is_none()
            && !s.chars().any(|c| c.is_control() || matches!(c, '\\' | ':'))
            && s.split('/').all(|part| {
                !part.is_empty()
                    && !part.eq_ignore_ascii_case(".git")
                    && !part.ends_with(['.', ' '])
            })
    })
}

pub(super) fn preparation(v: &Json) -> bool {
    let Some(
        [
            reference_id,
            paths,
            Some(remotes),
            dir,
            Some(idle),
            Some(bound),
            binding,
            identity,
        ],
    ) = strict(
        v,
        [
            "ref",
            "paths",
            "remotes",
            "cloneDir",
            "idle",
            "bound",
            "bindingId",
            "checkoutIdentity",
        ],
    )
    else {
        return false;
    };
    reference_id.is_none_or(reference)
        && paths.is_none_or(|a| array(a, 0, 250, resource_path))
        && array(remotes, 0, 64, |r| remote(r, true))
        && dir.is_none_or(absolute)
        && boolean(idle)
        && boolean(bound)
        && identity.is_none_or(digest)
        && binding.is_none_or(|v| text(v).is_some_and(|s| uuid(&s)))
}

fn operation(v: &Json) -> bool {
    let Some([Some(kind), branch, name]) = strict(v, ["kind", "baseBranch", "name"]) else {
        return false;
    };
    match text(kind).as_deref() {
        Some("clone") => name.is_none() && branch.is_some_and(reference),
        Some("add_remote") => {
            branch.is_none()
                && name
                    .and_then(text)
                    .is_some_and(|s| remote_name(&s) && !s.eq_ignore_ascii_case("origin"))
        }
        _ => false,
    }
}

pub(super) fn repository_slug(v: &Json) -> bool {
    static SLUG: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[a-z0-9]+(?:-[a-z0-9]+)*$").unwrap());
    text(v).is_some_and(|s| s.len() <= 80 && SLUG.is_match(&s))
}

fn repository_request(v: &Json) -> bool {
    let Some([Some(kind), Some(slug), Some(url), Some(op)]) =
        strict(v, ["type", "repo", "url", "operation"])
    else {
        return false;
    };
    text(kind).as_deref() == Some("request_repository")
        && repository_slug(slug)
        && repository_url(url)
        && operation(op)
}

// Recognize only the discriminators of retired requests. In particular, never
// decode a legacy commit's paths, message, receipt or initialization candidate.
pub(super) fn retired(kind: &str, command: &Json) -> bool {
    let Some([op, action, clone]) = loose(command, ["op", "action", "clone"]) else {
        return false;
    };
    match kind {
        "task.git" => matches!(op.and_then(text).as_deref(), Some("commit" | "push")),
        "task.merge" => matches!(
            op.and_then(text).as_deref(),
            Some("prepare" | "advance_base" | "merge" | "push_base" | "push")
        ),
        "task.repository" => {
            matches!(
                action
                    .and_then(|a| loose(a, ["type"]))
                    .and_then(|[t]| t.and_then(text))
                    .as_deref(),
                Some("git_commit" | "publish_repository")
            ) || matches!(
                clone
                    .and_then(|c| loose(c, ["op"]))
                    .and_then(|[op]| op.and_then(text))
                    .as_deref(),
                Some("candidate" | "initialize")
            )
        }
        _ => false,
    }
}

fn authorization(v: &Json) -> bool {
    let Some([Some(version), expires]) = strict(v, ["version", "expiresAt"]) else {
        return false;
    };
    text(version).is_some_and(|s| !s.is_empty()) && expires.is_none_or(positive)
}

fn id(v: &Json) -> bool {
    text(v).is_some_and(|s| uuid(&s))
}
fn proof(v: &Json) -> bool {
    matches!(strict(v,["sha","digest","published"]),Some([Some(s),Some(d),Some(b)]) if nullable_sha(s)&&digest(d)&&boolean(b))
}
fn attempt(v: &Json) -> bool {
    let Some([Some(op), Some(a), Some(o), check]) =
        strict(v, ["op", "attempt", "owner", "checkout"])
    else {
        return false;
    };
    id(a)
        && id(o)
        && match text(op).as_deref() {
            Some("observe" | "verify") => check.is_none(),
            Some("clone") => check.is_none_or(proof),
            _ => false,
        }
}
fn authority(v: &Json) -> bool {
    matches!(strict(v,["version","nodeId","connectionId","sessionId","writeMode","allowedRoots","ownerVersion"]),Some([Some(version),Some(n),Some(c),Some(s),Some(m),Some(roots),Some(d)]) if version.get()=="2"&&id(n)&&id(c)&&id(s)&&text(m).as_deref()==Some("write")&&array(roots,1,256,absolute)&&digest(d))
}
fn clone_action(v: &Json) -> bool {
    matches!(loose(v,["operation"]),Some([Some(op)]) if matches!(loose(op,["kind"]),Some([Some(k)]) if text(k).as_deref()==Some("clone")))
}
pub(super) fn command(v: &Json, auth: &Option<&Json>) -> bool {
    let Some([Some(input), binding, grant, restore, identity, clone]) = strict(
        v,
        [
            "action",
            "binding",
            "authorization",
            "restore",
            "checkoutIdentity",
            "clone",
        ],
    ) else {
        return false;
    };
    repository_request(input)&&binding.is_none_or(repository_request)&&grant.is_none_or(authorization)
&& auth.is_some()==clone.is_some() && auth.is_none_or(authority)
&&clone.is_none_or(|c|attempt(c)&&binding.is_none()&&clone_action(input))
&&restore.is_none_or(|v|binding.is_some_and(clone_action)&&matches!(strict(v,["bindingId","checkoutIdentity"]),Some([Some(b),Some(d)]) if id(b)&&digest(d)))
&&identity.is_none_or(|v|restore.is_none()&&binding.is_some_and(clone_action)&&digest(v))
}

fn origin(v: &Json) -> bool {
    if v.get() == "null" {
        return true;
    }
    let Some([Some(protocol), Some(host), Some(port), Some(path)]) =
        strict(v, ["protocol", "hostname", "port", "path"])
    else {
        return false;
    };
    matches!(text(protocol).as_deref(), Some("https" | "ssh"))
        && bounded::<1024>(host)
        && text(port).is_some()
        && bounded::<1024>(path)
}

fn submodule(v: &Json) -> bool {
    let Some([Some(path), Some(slug)]) = strict(v, ["path", "repoSlug"]) else {
        return false;
    };
    text(path).is_some() && repo(slug)
}

// remote-git.ts uses z.object for the delivery item, not z.strictObject.
fn item(v: &Json) -> bool {
    let Some(
        [
            Some(seq),
            Some(slug),
            Some(branch),
            Some(remote),
            Some(target),
            Some(endpoint),
            source,
            Some(candidate),
            Some(expected),
            Some(dependencies),
            Some(links),
        ],
    ) = loose(
        v,
        [
            "seq",
            "repoSlug",
            "branch",
            "remoteName",
            "targetRef",
            "remoteUrlDigest",
            "origin",
            "candidateSha",
            "expectedRemoteSha",
            "dependsOnRepos",
            "submoduleLinks",
        ],
    )
    else {
        return false;
    };
    integer(seq, 0.0)
        && repo(slug)
        && bounded::<1024>(branch)
        && bounded::<1024>(remote)
        && bounded::<1024>(target)
        && digest(endpoint)
        && source.is_none_or(origin)
        && sha(candidate)
        && nullable_sha(expected)
        && array(dependencies, 0, usize::MAX, repo)
        && array(links, 0, usize::MAX, submodule)
}

fn remotes(v: &Json) -> bool {
    array(v, 0, usize::MAX, |r| remote(r, false))
}

fn candidate(v: &Json, review: bool) -> bool {
    let Some(
        [
            Some(slug),
            branch,
            Some(head),
            Some(name),
            force,
            Some(dependencies),
            Some(urls),
            additional,
        ],
    ) = strict(
        v,
        [
            "repo",
            "branch",
            "candidateSha",
            "remote",
            "forcePush",
            "dependsOnRepos",
            "remotes",
            "additional",
        ],
    )
    else {
        return false;
    };
    additional.is_none_or(|v| review && additional_input(v))
        && (!review || (branch.is_none() && force.is_none()))
        && repo(slug)
        && branch.is_none_or(bounded::<1024>)
        && sha(head)
        && bounded::<1024>(name)
        && force.is_none_or(boolean)
        && array(dependencies, 0, usize::MAX, repo)
        && remotes(urls)
}

pub(super) fn additional_input(v: &Json) -> bool {
    let Some([Some(binding), Some(url), Some(base), checkout, clone, read]) = strict(
        v,
        [
            "bindingId",
            "url",
            "baseBranch",
            "checkoutIdentity",
            "cloneIdentity",
            "read",
        ],
    ) else {
        return false;
    };
    id(binding)
        && repository_url(url)
        && reference(base)
        && checkout.is_none_or(digest)
        && clone.is_none_or(digest)
        && !(checkout.is_some() && clone.is_some())
        && read.is_none_or(|v| v.get() == "true")
}
pub(super) fn standalone(v: &Json) -> bool {
    let Some([Some(binding), Some(identity), Some(url)]) =
        strict(v, ["bindingId", "checkoutIdentity", "url"])
    else {
        return false;
    };
    text(binding).is_some_and(|s| uuid(&s)) && digest(identity) && repository_url(url)
}

fn pair(v: &Json) -> bool {
    serde_json::from_str::<[&Json; 2]>(v.get()).is_ok_and(|[slug, head]| repo(slug) && sha(head))
}

pub(crate) fn full_ref(name: &str) -> bool {
    name.starts_with("refs/")
        && name.encode_utf16().count() <= 1024
        && !name.contains("..")
        && !name.contains("@{")
        && !name.ends_with('.')
        && !name
            .chars()
            .any(|c| c.is_control() || " ~^:?*[\\".contains(c))
        && name
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

fn selection(v: &Json) -> bool {
    let Some([Some(width), Some(refs)]) = strict(v, ["width", "refs"]) else {
        return false;
    };
    let mut seen = std::collections::HashSet::new();
    matches!(width.get(), "40" | "64")
        && array(refs, 1, 4096, |r| {
            text(r).is_some_and(|s| full_ref(&s) && seen.insert(s))
        })
}

pub(super) fn git(v: &Json) -> bool {
    let Some([Some(op), Some(slug), Some(branch)]) = loose(v, ["op", "repo", "branch"]) else {
        return false;
    };
    if !repo(slug) || !bounded::<1024>(branch) {
        return false;
    }
    match text(op).as_deref() {
        Some("advertisement") => {
            let Some([_, _, _, Some(scope), Some(endpoint), base, refs]) = strict(
                v,
                [
                    "op",
                    "repo",
                    "branch",
                    "scopeDigest",
                    "endpointId",
                    "additionalBase",
                    "selection",
                ],
            ) else {
                return false;
            };
            digest(scope)
                && digest(endpoint)
                && base.is_none_or(reference)
                && refs.is_none_or(selection)
        }
        Some("candidate") => {
            let Some(
                [
                    _,
                    _,
                    _,
                    Some(head),
                    Some(target),
                    Some(endpoints),
                    base,
                    checkout,
                    joint,
                    approval,
                    initial,
                    clone,
                ],
            ) = strict(
                v,
                [
                    "op",
                    "repo",
                    "branch",
                    "head",
                    "targetBranch",
                    "endpointIds",
                    "additionalBase",
                    "standalone",
                    "joint",
                    "approval",
                    "initializedHead",
                    "clone",
                ],
            )
            else {
                return false;
            };
            sha(head)
                && bounded::<1024>(target)
                && array(endpoints, 1, 64, digest)
                && base.is_none_or(bounded::<1024>)
                && checkout.is_none_or(standalone)
                && joint.is_none_or(|v|v.get()=="true")
                && initial.is_none_or(sha)
                && initial.is_some()==(joint.is_some() && base.is_some() && checkout.is_some())
                && approval.is_none_or(|a|matches!(strict(a,["base","endpointId","scopeDigest","mergeResult"]),Some([Some(b),Some(e),Some(d),merge]) if sha(b)&&digest(e)&&digest(d)&&merge.is_none_or(|v| v.get()=="true")))
                && clone.is_none_or(|c| base.is_some() && checkout.is_none() && matches!(strict(c,["identity","digest"]),Some([Some(i),Some(d)]) if digest(i)&&digest(d)))
        }
        Some("review") => {
            let Some([_, _, _, Some(capture), Some(items)]) =
                strict(v, ["op", "repo", "branch", "capture", "items"])
            else {
                return false;
            };
            boolean(capture) && array(items, 1, usize::MAX, |item| candidate(item, true))
        }
        Some("endpoint") => {
            strict(v, ["op", "repo", "branch", "head", "remoteName"]).is_some_and(|f| {
                f[3].is_some_and(sha) && f[4].and_then(text).is_some_and(|s| remote_name(&s))
            })
        }
        Some("head") => strict(v, ["op", "repo", "branch"]).is_some(),
        Some("verify") => {
            strict(v, ["op", "repo", "branch", "head"]).is_some_and(|f| f[3].is_some_and(sha))
        }
        Some("prepare") => {
            let Some([_, _, _, Some(items)]) = strict(v, ["op", "repo", "branch", "items"]) else {
                return false;
            };
            array(items, 1, usize::MAX, |item| candidate(item, false))
        }
        Some("read") => {
            strict(v, ["op", "repo", "branch", "item"]).is_some_and(|f| f[3].is_some_and(item))
        }
        Some("check") => {
            let Some([_, _, _, Some(input), Some(candidates), force]) = strict(
                v,
                ["op", "repo", "branch", "item", "candidates", "forcePush"],
            ) else {
                return false;
            };
            item(input)
                && array(candidates, 0, usize::MAX, pair)
                && force.is_none_or(|v| v.get() == "false")
        }
        _ => false,
    }
}
