//! Only a successful transport write advances a round. Select the isolated
//! process capabilities as a pair, after a successful per-connection probe.
use super::json::{Json, array, text, unique};
use super::{INVALID_MESSAGE, MAX_FRAME, Reply, requests};
use crate::IO_LIMIT;
use serde::Serialize;
use std::borrow::Cow;
use std::collections::HashSet;
use std::time::{Duration, Instant};

type Id = [u8; 36];

struct Round {
    id: Id,
    selected: Vec<&'static str>,
    max_bytes: usize,
}

enum Step {
    Sending(Option<Round>),
    AwaitingConfirm(Round),
}

#[derive(Default)]
pub(crate) struct Negotiation {
    rounds: HashSet<Id>,
    step: Option<(Instant, Step)>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Pong<'a> {
    id: Cow<'a, str>,
    phase: &'static str,
    version: u8,
    capabilities: Vec<&'static str>,
    max_bytes: usize,
}

// Match z.int().positive(), including integer-valued JSON exponents.
fn positive(value: &Json) -> Option<u64> {
    let n = value.get().parse::<f64>().ok()?;
    (n.fract() == 0.0 && (1.0..=9_007_199_254_740_991.0).contains(&n)).then_some(n as u64)
}

fn offer(versions: &Json, capabilities: &Json, ready: bool) -> Option<(bool, Vec<&'static str>)> {
    const PAIR: [&str; 2] = ["process.duplex.v1", "workspace.isolation.v1"];
    let mut selected = Vec::new();
    let mut numbers = HashSet::new();
    let mut names = HashSet::new();
    if !array(versions, 1, 16, |v| {
        positive(v).is_some_and(|n| numbers.insert(n))
    }) || !array(capabilities, 0, 64, |v| {
        text(v).is_some_and(|s| {
            if let Some(&name) = PAIR.iter().find(|name| **name == s.as_ref()) {
                selected.push(name);
            }
            (1..=128).contains(&s.len()) && s.is_ascii() && names.insert(s)
        })
    }) {
        return None;
    }
    if !ready || selected.len() != PAIR.len() {
        selected.clear();
    }
    Some((numbers.contains(&1), selected))
}

impl Negotiation {
    // The endpoint is inclusive. Also wake a silent socket or partial pipe read
    // immediately after it, independently of the normal heartbeat watchdog.
    pub(crate) fn limit(&self, fallback: Instant) -> Instant {
        self.step.as_ref().map_or(fallback, |(start, _)| {
            fallback.min(*start + IO_LIMIT + Duration::from_nanos(1))
        })
    }

    pub(crate) fn check(&self, now: Instant) -> Result<(), u16> {
        if let Some((start, _)) = &self.step {
            if now < *start {
                return Err(INVALID_MESSAGE);
            }
            // Silence is a liveness failure, not a terminal protocol violation.
            // Both transports discard the session; Remote retries on 1001.
            if now > *start + IO_LIMIT {
                return Err(1001);
            }
        }
        Ok(())
    }

    pub(crate) fn sent(&mut self, now: Instant) -> Result<(), u16> {
        self.check(now)?;
        if let Some((_, Step::Sending(next))) = &mut self.step {
            self.step = next.take().map(|round| (now, Step::AwaitingConfirm(round)));
        }
        Ok(())
    }

    pub(super) fn ping<'a>(
        &mut self,
        data: Option<&'a Json>,
        now: Instant,
        ready: bool,
    ) -> Option<Reply<'a>> {
        let Some(data) = data else {
            return self
                .step
                .is_none()
                .then_some(Reply::Pong { negotiation: None });
        };
        let [
            Some(id),
            Some(phase),
            Some(caps),
            Some(limit),
            versions,
            version,
        ] = unique(
            data,
            [
                "id",
                "phase",
                "capabilities",
                "maxBytes",
                "versions",
                "version",
            ],
        )?
        else {
            return None;
        };
        let id = text(id).filter(|s| requests::uuid(s))?;
        let key: Id = id.as_bytes().try_into().ok()?;
        let limit = usize::try_from(positive(limit)?)
            .ok()
            .filter(|n| *n <= MAX_FRAME)?;
        let (phase, max_bytes, next, capabilities) =
            match (text(phase)?.as_ref(), versions, version) {
                ("offer", Some(versions), None) => {
                    let (supported, selected) = offer(versions, caps, ready)?;
                    if !self.rounds.insert(key) {
                        return None;
                    }
                    // A fresh offer supersedes any previous round, even on fallback.
                    if !supported {
                        self.step = Some((now, Step::Sending(None)));
                        return Some(Reply::Pong { negotiation: None });
                    }
                    // The validated offer is at most our advertised MAX_FRAME.
                    let round = Round {
                        id: key,
                        selected: selected.clone(),
                        max_bytes: limit,
                    };
                    ("answer", MAX_FRAME, Some(round), selected)
                }
                ("confirm", None, Some(version)) => {
                    let (_, Step::AwaitingConfirm(round)) = self.step.as_ref()? else {
                        return None;
                    };
                    let mut remaining = round.selected.iter();
                    if key != round.id
                        || positive(version)? != 1
                        || limit != round.max_bytes
                        || (!ready && !round.selected.is_empty())
                        || !array(caps, round.selected.len(), round.selected.len(), |v| {
                            text(v).as_deref() == remaining.next().copied()
                        })
                    {
                        return None;
                    }
                    ("confirm", limit, None, round.selected.clone())
                }
                _ => return None,
            };
        self.step = Some((now, Step::Sending(next)));
        Some(Reply::Pong {
            negotiation: Some(Pong {
                id,
                phase,
                version: 1,
                capabilities,
                max_bytes,
            }),
        })
    }
}
