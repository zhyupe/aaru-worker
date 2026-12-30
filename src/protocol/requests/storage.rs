//! Manual cleanup is disjoint from both legacy templates. In particular neither
//! `read`, `standalone`, nor a fallback source is valid in a conditional plan.
use super::*;
use crate::protocol::json::unique;
use std::collections::HashSet;

fn hex(value: &Json, lengths: &[usize]) -> bool {
    text(value).is_some_and(|s| {
        lengths.contains(&s.len()) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}
fn binding(value: &Json) -> bool {
    unique(value, ["projectId", "taskId", "profileId"]).is_some() && scope(value)
}
fn copies(value: &Json) -> bool {
    let Some([Some(snapshots), Some(additional)]) = unique(value, ["snapshots", "additional"])
    else {
        return false;
    };
    array(snapshots, 0, 128, |item| {
        matches!(unique(item, ["repoSlug", "sha"]),
        Some([Some(name), Some(sha)]) if repo_slug(name) && hex(sha, &[40,64]))
    }) && additional_clones(additional)
}
pub(super) fn additional_clones(additional: &Json) -> bool {
    array(additional, 0, 128, |item| {
        matches!(unique(item, ["repoSlug", "cloneIdentity"]),
            Some([Some(name), Some(id)]) if repo_slug(name) && hex(id, &[64]))
    })
}
pub(super) fn repositories(value: &Json) -> Option<usize> {
    let mut slugs = HashSet::new();
    array(value, 0, 128, |r| {
        let Some([Some(slug), Some(_), Some(_)]) =
            unique(r, ["repoSlug", "sourceDir", "baseBranch"])
        else {
            return false;
        };
        repo(r) && text(slug).is_some_and(|name| slugs.insert(name))
    })
    .then_some(slugs.len())
}
fn usage(value: &Json) -> bool {
    let Some(
        [
            _,
            _,
            Some(task),
            Some(kind),
            Some(dir),
            Some(scan),
            preflight,
        ],
    ) = unique(
        value,
        [
            "type",
            "id",
            "scope",
            "kind",
            "workspaceDir",
            "scanId",
            "preflight",
        ],
    )
    else {
        return false;
    };
    binding(task)
        && absolute(dir)
        && uuid_field(scan)
        && match (text(kind).as_deref(), preflight) {
            (Some("triage" | "work"), None) => true,
            (Some("work"), Some(plan)) => {
                matches!(unique(plan, ["logicalBranch", "repos", "copies"]),
            Some([Some(name), Some(repos), extra]) if branch(name) && repositories(repos).is_some() && extra.is_none_or(copies))
            }
            _ => false,
        }
}
fn cleanup(value: &Json) -> bool {
    let Some([_, _, Some(task), Some(plan), Some(history)]) =
        unique(value, ["type", "id", "scope", "plan", "history"])
    else {
        return false;
    };
    let Some(
        [
            Some(kind),
            Some(task_id),
            Some(dir),
            Some(name),
            Some(repos),
            Some(heads),
            Some(snapshot),
            Some(cutoff),
            Some(batch),
            Some(step),
            Some(node),
            Some(auth),
            Some(digest),
            extra,
        ],
    ) = unique(
        plan,
        [
            "kind",
            "taskId",
            "workspaceDir",
            "logicalBranch",
            "repos",
            "heads",
            "snapshot",
            "cutoffMs",
            "batchId",
            "stepId",
            "nodeId",
            "authorization",
            "planDigest",
            "copies",
        ],
    )
    else {
        return false;
    };
    let Some(count) = repositories(repos) else {
        return false;
    };
    let mut sessions = HashSet::new();
    text(kind).as_deref() == Some("conditional")
        && binding(task)
        && scope_id(task_id)
        && absolute(dir)
        && branch(name)
        && array(heads, count, count, |h| {
            h.get() == "null" || hex(h, &[40, 64])
        })
        && [snapshot, digest, auth].into_iter().all(|v| hex(v, &[64]))
        && extra.is_none_or(copies)
        && cutoff
            .get()
            .parse::<i64>()
            .is_ok_and(|n| n.unsigned_abs() <= 8_640_000_000_000_000)
        && uuid_field(batch)
        && uuid_field(step)
        && scope_id(node)
        && array(history, 0, usize::MAX, |entry| {
            let Some([Some(session), Some(profile)]) = unique(entry, ["sessionId", "profileId"])
            else {
                return false;
            };
            scope_id(profile)
                && uuid_field(session)
                && text(session)
                    .and_then(|s| Uuid::try_parse(&s).ok())
                    .is_some_and(|id| sessions.insert(id))
        })
}
fn status(value: &Json) -> bool {
    let Some(
        [
            _,
            _,
            Some(task),
            Some(step),
            Some(digest),
            Some(task_id),
            Some(node),
            Some(dir),
        ],
    ) = unique(
        value,
        [
            "type",
            "id",
            "scope",
            "stepId",
            "planDigest",
            "taskId",
            "nodeId",
            "workspaceDir",
        ],
    )
    else {
        return false;
    };
    binding(task)
        && uuid_field(step)
        && hex(digest, &[64])
        && scope_id(task_id)
        && scope_id(node)
        && absolute(dir)
}
pub(super) fn validate(kind: &str, value: &Json) -> Option<bool> {
    match kind {
        "task.usage" => Some(usage(value)),
        "task.cleanup.status" => Some(status(value)),
        "task.cleanup" => {
            let [Some(plan)] = loose(value, ["plan"])? else {
                return None;
            };
            let [Some(mode)] = loose(plan, ["kind"])? else {
                return None;
            };
            (text(mode)?.as_ref() == "conditional").then(|| cleanup(value))
        }
        _ => None,
    }
}
