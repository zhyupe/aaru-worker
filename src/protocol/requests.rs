use super::json::{Json, array, bounded, literal_true, loose, request, strict, text};
use super::{MAX_ENCODED_FILE, MIB, repository};
use crate::identity::absolute_node_path;
use regex::Regex;
use std::sync::LazyLock;
use uuid::Uuid;

mod storage;

fn guid(s: &str) -> bool {
    s.len() == 36 && Uuid::try_parse(s).is_ok()
}

// z.uuid() is stricter than the vendor session GUID in pinnedTurn. Keep the
// original spelling on the wire rather than serializing a normalized Uuid.
pub(super) fn uuid(s: &str) -> bool {
    guid(s)
        && ((matches!(s.as_bytes()[14], b'1'..=b'8')
            && matches!(s.as_bytes()[19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B'))
            || s == "00000000-0000-0000-0000-000000000000"
            || s == "ffffffff-ffff-ffff-ffff-ffffffffffff")
}

fn uuid_field(v: &Json) -> bool {
    text(v).is_some_and(|s| uuid(&s))
}

pub(super) fn absolute(v: &Json) -> bool {
    text(v).is_some_and(|s| absolute_node_path(&s))
}

fn exclusions(v: &Json) -> bool {
    array(v, 0, 129, absolute)
}

pub(super) fn local_discovery(v: &Json) -> bool {
    let Some(fields) = super::json::loose(v, ["localDiscovery", "localToolContext"]) else {
        return false;
    };
    let (context, legacy) = match fields {
        [Some(c), None] => (c, true),
        [None, Some(c)] => (c, false),
        _ => return false,
    };
    let Some([Some(kind), command, Some(paths)]) =
        super::json::unique(context, ["adapterKind", "command", "runnerExclusions"])
    else {
        return false;
    };
    array(paths, 1, 129, absolute)
        && if legacy {
            text(kind).as_deref() == Some("codex") && command.is_some_and(absolute)
        } else {
            matches!(
                text(kind).as_deref(),
                Some("omp" | "claude" | "antigravity" | "qoder")
            ) && command.is_none_or(|c| text(c).is_some())
        }
}

fn adapter(v: &Json) -> bool {
    matches!(text(v).as_deref(), Some("codex" | "claude" | "omp"))
}

pub(super) fn adapter_probe(v: &Json) -> bool {
    let Some([Some(kind), command, paths, quota, models]) = request(
        v,
        [
            "adapterKind",
            "command",
            "runnerExclusions",
            "ompQuota",
            "models",
        ],
    ) else {
        return false;
    };
    (adapter(kind) || matches!(text(kind).as_deref(), Some("antigravity" | "qoder" | "pty")))
        && command.is_none_or(bounded::<4096>)
        && paths.is_none_or(exclusions)
        && models.is_none_or(|v| {
            ((literal_true(v)
                && matches!(text(kind).as_deref(), Some("omp" | "qoder"))
                && command.is_none())
                || (text(v).as_deref() == Some("usage")
                    && matches!(text(kind).as_deref(), Some("omp" | "qoder" | "antigravity"))))
                && quota.is_none()
                && paths.is_none()
        })
        && quota.is_none_or(|q| literal_true(q) && text(kind).as_deref() == Some("omp"))
}

pub(super) fn remote_context(v: &Json) -> bool {
    let Some([Some(ctx), None, None]) = super::json::loose(
        v,
        ["remoteToolContext", "localDiscovery", "localToolContext"],
    ) else {
        return false;
    };
    let Some([Some(kind), command, Some(paths), Some(binding), model]) = strict(
        ctx,
        [
            "adapterKind",
            "command",
            "runnerExclusions",
            "scope",
            "model",
        ],
    ) else {
        return false;
    };
    scope(binding)
        && array(paths, 0, 129, absolute)
        && matches!(
            text(kind).as_deref(),
            Some("codex" | "omp" | "claude" | "antigravity")
        )
        && command.is_none_or(bounded::<4096>)
        && model.is_none_or(bounded::<512>)
}

fn scope_id(v: &Json) -> bool {
    text(v).is_some_and(|s| {
        (1..=128).contains(&s.len())
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    })
}

fn scope(v: &Json) -> bool {
    strict(v, ["projectId", "taskId", "profileId"])
        .is_some_and(|ids| ids.into_iter().all(|id| id.is_some_and(scope_id)))
}

pub(super) fn stat(v: &Json) -> bool {
    let Some([Some(task), Some(dir), Some(kind)]) = request(v, ["scope", "workspaceDir", "kind"])
    else {
        return false;
    };
    scope(task) && bounded::<4096>(dir) && matches!(text(kind).as_deref(), Some("work" | "triage"))
}

fn branch(v: &Json) -> bool {
    static BRANCH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._/-]*$").unwrap());
    text(v).is_some_and(|s| {
        s.len() <= 255
            && BRANCH.is_match(&s)
            && !s.contains("..")
            && s.split('/').all(|part| {
                !part.is_empty()
                    && !part.starts_with('.')
                    && !part.ends_with('.')
                    && !part.ends_with(".lock")
            })
    })
}

fn repo_slug(v: &Json) -> bool {
    static SLUG: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9-]{0,127}$").unwrap());
    text(v).is_some_and(|s| SLUG.is_match(&s))
}

fn repo(v: &Json) -> bool {
    let Some([Some(slug), Some(dir), Some(base), read, standalone]) = strict(
        v,
        ["repoSlug", "sourceDir", "baseBranch", "read", "standalone"],
    ) else {
        return false;
    };
    repo_slug(slug)
        && absolute(dir)
        && branch(base)
        && read.is_none_or(literal_true)
        && standalone.is_none_or(repository::standalone)
}

fn plan(v: &Json) -> bool {
    let Some([Some(task), Some(dir), Some(repos), kind, name]) =
        strict(v, ["scope", "workspaceDir", "repos", "kind", "branch"])
    else {
        return false;
    };
    let valid_kind = if kind.is_none_or(|k| text(k).as_deref() == Some("work")) {
        name.is_some_and(branch)
    } else {
        kind.and_then(text).as_deref() == Some("triage") && name.is_none()
    };
    valid_kind && scope(task) && absolute(dir) && array(repos, 0, 128, repo)
}

fn qoder_pipe(v: &Json) -> bool {
    let Some([Some(kind), Some(mode), command, model]) =
        strict(v, ["adapterKind", "writeMode", "command", "model"])
    else {
        return false;
    };
    text(kind).as_deref() == Some("qoder")
        && matches!(text(mode).as_deref(), Some("readonly" | "write"))
        && command.is_none_or(bounded::<4096>)
        && model.is_none_or(|m| {
            text(m).is_some_and(|v| {
                (1..=128).contains(&v.len())
                    && v.as_bytes()[0].is_ascii_alphanumeric()
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
        })
}

fn acp_pipe(v: &Json) -> bool {
    let Some([Some(kind), Some(mode), command]) =
        strict(v, ["adapterKind", "writeMode", "command"])
    else {
        return false;
    };
    text(kind).as_deref() == Some("antigravity")
        && matches!(text(mode).as_deref(), Some("readonly" | "write"))
        && command.is_none_or(bounded::<4096>)
}

fn turn(v: &Json) -> bool {
    static MODEL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9._-]+)*$").unwrap());
    let Some([Some(kind), Some(mode), command, model, speed, vendor]) = strict(
        v,
        [
            "adapterKind",
            "writeMode",
            "command",
            "model",
            "speed",
            "vendorSessionId",
        ],
    ) else {
        return false;
    };
    adapter(kind)
        && matches!(text(mode).as_deref(), Some("readonly" | "write"))
        && command.is_none_or(bounded::<4096>)
        && model.is_none_or(|m| {
            text(m).is_some_and(|s| {
                s.len() <= 128 && MODEL.is_match(&s) && !s.split('/').any(|part| part == "..")
            })
        })
        && speed.is_none_or(|s| match text(s).as_deref() {
            Some("standard" | "fast") => true,
            Some("ultrafast") => text(kind).as_deref() != Some("claude"),
            _ => false,
        })
        && vendor.is_none_or(|id| text(id).is_some_and(|s| guid(&s)))
}

pub(super) enum Refusal {
    Invalid,
    Forbidden,
    Retired,
    Storage,
}

fn additional_repo(v: &Json) -> bool {
    let Some([Some(slug), Some(binding)]) = strict(v, ["repo", "bindingId"]) else {
        return false;
    };
    repository::repository_slug(slug) && uuid_field(binding)
}

fn binding(v: &Json, session: &Json) -> bool {
    let Some([Some(version), Some(op), Some(turn), Some(sid), Some(seq)]) = strict(
        v,
        ["version", "operationId", "turnId", "sessionId", "queueSeq"],
    ) else {
        return false;
    };
    version.get() == "1"
        && uuid_field(op)
        && uuid_field(turn)
        && text(sid) == text(session)
        && (seq.get() == "null"
            || seq
                .get()
                .parse::<u64>()
                .is_ok_and(|v| (1..=9007199254740991).contains(&v)))
}

fn view_input(v: &Json) -> bool {
    let Some([Some(slug), snapshot, paths, additional]) =
        strict(v, ["repoSlug", "snapshot", "paths", "additional"])
    else {
        return false;
    };
    repository::repository_slug(slug)
        && snapshot.is_none_or(repository::sha)
        && additional.is_none_or(|a| snapshot.is_none() && repository::additional_input(a))
        && paths.is_none_or(|a| array(a, 0, 250, repository::resource_path))
}

pub(super) fn exec_start(v: &Json) -> bool {
    let Some(
        [
            Some(workspace),
            Some(session),
            Some(id),
            Some(mode),
            Some(settings),
            paths,
            inputs,
            edit,
            bindings,
            history,
            reservation,
        ],
    ) = request(
        v,
        [
            "plan",
            "sessionId",
            "turnId",
            "mode",
            "turn",
            "runnerExclusions",
            "inputs",
            "edit",
            "toolBindings",
            "history",
            "reservation",
        ],
    )
    else {
        return false;
    };
    plan(workspace)
        && uuid_field(session)
        && uuid_field(id)
        && reservation.is_none_or(uuid_field)
        && history.is_none_or(|h|matches!(strict(h,["profile","previous","vendor"]),Some([Some(profile),prior,vendor])
             if text(profile).is_some_and(|p|p.len()==64&&p.bytes().all(|c|c.is_ascii_hexdigit()))
             && (vendor.is_none() || prior.is_some()) && prior.is_none_or(uuid_field) && vendor.is_none_or(|id|text(id).is_some_and(|v| !v.is_empty() && v.len()<=512 && !v.starts_with('-') && !v.chars().any(char::is_control)))))
        && bindings.is_none_or(|items| array(items,1,16,|v| matches!(strict(v,["namespace","binding"]),Some([Some(ns),Some(handle)]) if text(ns).is_some() && uuid_field(handle))))
        && edit.is_none_or(|edit| {
            let valid=|e:&Json|strict(e,["repoSlug","path"]).is_some_and(|pair|matches!(pair,[Some(slug),Some(path)] if repository::repository_slug(slug)&&repository::resource_path(path)));
            valid(edit) || array(edit,1,32,|e|valid(e)||matches!(strict(e,["repoSlug","tree"]), Some([Some(slug),Some(tree)]) if repository::repository_slug(slug)&&tree.get()=="true"))
        })
        && inputs.is_none_or(|a| array(a, 0, 128, view_input))
        && match text(mode).as_deref() {
            Some("pipe") => turn(settings) || acp_pipe(settings) || qoder_pipe(settings),
            Some("pty") => {
                let Some([template, Some(write), Some(cols), Some(rows),command,args]) =
                    strict(settings, ["templateId", "writeMode", "cols", "rows","localCommand","argv"])
                else {
                    return false;
                };
                (match (template,command,args) {
                  (Some(id),None,None)=>bounded::<128>(id),
                  (None,Some(cmd),Some(argv))=> bounded::<4096>(cmd)&&array(argv,0,64,|a|text(a).is_some_and(|s| s.len()<=4096 && !s.chars().any(char::is_control))),
                  _=>false
                })
                    && text(write).as_deref() == Some("write")
                    && [cols, rows]
                        .iter()
                        .all(|d| d.get().parse::<u16>().is_ok_and(|n| (1..=500).contains(&n)))
            }
            _ => false,
        }
        && paths.is_none_or(exclusions)
}

fn run(v: &Json, managed: bool) -> bool {
    let Some(
        [
            Some(workspace),
            Some(session),
            paths,
            Some(settings),
            Some(prompt),
            additional,
            envelope,
            evidence,
        ],
    ) = request(
        v,
        [
            "plan",
            "sessionId",
            "runnerExclusions",
            "turn",
            "prompt",
            "additional",
            "executionBinding",
            "evidence",
        ],
    )
    else {
        return false;
    };
    plan(workspace) && match envelope {Some(b)=>managed && binding(b,session),None=>!managed}
        && uuid_field(session)
        && paths.is_none_or(exclusions)
        && turn(settings)
        && evidence.is_none_or(|id|strict(id,["version","nodeId","connectionId","scope","sessionId","turnId","requestId","attempt","dispatchSeq"]).is_some_and(|fields|fields.iter().all(Option::is_some)))
        && additional.is_none_or(|a| array(a, 1, 128, additional_repo))
        // For a Rust string, the UTF-8 byte limit also bounds its UTF-16 length.
        && text(prompt).is_some_and(|s| s.len() <= MIB)
}

// z.base64() checks the padded form, not the decoded size or unused low bits.
// Authorization comes before decoding a file or checking its contents.
fn encoded(v: &Json) -> bool {
    text(v).is_some_and(|s| {
        if s.len() > MAX_ENCODED_FILE || !s.len().is_multiple_of(4) {
            return false;
        }
        let data = s.trim_end_matches('=');
        s.len() - data.len() <= 2
            && data
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'))
    })
}

fn handoff(v: &Json, write: bool) -> bool {
    let Some(
        [
            Some(workspace),
            Some(id),
            Some(files),
            Some(file),
            kind,
            command,
            paths,
            data,
        ],
    ) = request(
        v,
        [
            "plan",
            "handoffId",
            "files",
            "file",
            "adapterKind",
            "command",
            "runnerExclusions",
            "data",
        ],
    )
    else {
        return false;
    };
    plan(workspace)
        && uuid_field(id)
        && array(files, 1, 32, bounded::<4096>)
        && bounded::<4096>(file)
        && if write {
            kind.is_some_and(|v| adapter(v) || text(v).as_deref() == Some("antigravity"))
                && command.is_none_or(bounded::<4096>)
                && paths.is_none_or(exclusions)
                && data.is_some_and(encoded)
        } else {
            kind.is_none() && command.is_none() && paths.is_none() && data.is_none()
        }
}

fn cleanup_plan(v: &Json) -> bool {
    let Some(
        [
            Some(task),
            Some(dir),
            Some(name),
            Some(kind),
            target,
            alternatives,
            sessions,
            delivered_head,
            repos,
            additional,
        ],
    ) = super::json::unique(
        v,
        [
            "taskId",
            "workspaceDir",
            "logicalBranch",
            "kind",
            "repo",
            "alternatives",
            "sessionIds",
            "deliveredHead",
            "repos",
            "additional",
        ],
    )
    else {
        return false;
    };
    scope_id(task)
        && absolute(dir)
        && branch(name)
        && additional.is_none_or(storage::additional_clones)
        && match text(kind).as_deref() {
            Some("cache") => {
                target.is_none()
                    && alternatives.is_none()
                    && delivered_head.is_none()
                    && sessions.is_none()
                    && repos.is_some_and(|items| storage::repositories(items).is_some())
            }
            Some("repo") => {
                repos.is_none()
                    && sessions.is_none()
                    && delivered_head.is_none_or(|v| {
                        text(v).is_some_and(|s| {
                            (40..=64).contains(&s.len())
                                && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
                        })
                    })
                    && target.is_some_and(repo)
                    && alternatives.is_some_and(|a| array(a, 0, usize::MAX, repo))
            }
            Some("workspace") => {
                repos.is_none()
                    && target.is_none()
                    && alternatives.is_none()
                    && delivered_head.is_none()
                    && sessions.is_some_and(|s| array(s, 0, usize::MAX, uuid_field))
            }
            _ => false,
        }
}

fn history_entry(v: &Json) -> bool {
    let Some([Some(session), Some(profile)]) = strict(v, ["sessionId", "profileId"]) else {
        return false;
    };
    uuid_field(session) && scope_id(profile)
}

fn operation(v: &Json, key: &str, valid: fn(&Json) -> bool) -> bool {
    let Some([Some(workspace), Some(input)]) = request(v, ["plan", key]) else {
        return false;
    };
    plan(workspace) && valid(input)
}

pub(super) fn task(kind: &str, v: &Json) -> Option<Refusal> {
    if let Some(valid) = storage::validate(kind, v) {
        return Some(if valid {
            Refusal::Storage
        } else {
            Refusal::Invalid
        });
    }
    if matches!(kind, "task.git" | "task.repository" | "task.merge")
        && let Some([Some(command)]) = loose(v, ["command"])
        && repository::retired(kind, command)
    {
        return Some(Refusal::Retired);
    }
    let valid = match kind {
        "session.run" | "session.run.v1" => run(v, kind == "session.run.v1"),
        "handoff.read" => handoff(v, false),
        "handoff.write" => handoff(v, true),
        "task.upload" => match request(v, ["plan", "file", "data"]) {
            Some([Some(workspace), Some(file), Some(data)]) => {
                plan(workspace) && bounded::<4096>(file) && encoded(data)
            }
            _ => false,
        },
        "task.cleanup" => match request(v, ["plan", "scope", "history"]) {
            Some([Some(target), Some(task), Some(history)]) => {
                cleanup_plan(target) && scope(task) && array(history, 0, usize::MAX, history_entry)
            }
            _ => false,
        },
        "task.repository" => {
            matches!(request(v,["plan","command","authority"]),Some([Some(ws),Some(cmd),auth]) if plan(ws)&&repository::command(cmd,&auth))
        }
        "task.prepare" => operation(v, "options", repository::preparation),
        "task.git" => operation(v, "command", repository::git),
        _ => return None,
    };
    Some(if valid {
        Refusal::Forbidden
    } else {
        Refusal::Invalid
    })
}
