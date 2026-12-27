//! Process slots belong to the node owner, not to a socket or a tool binding.
use super::*;
use std::sync::Arc;

struct Occupant {
    session: Uuid,
    generation: u64,
    uncertain: bool,
}
#[derive(Default)]
struct Occupancy {
    revision: u64,
    turns: BTreeMap<Uuid, Occupant>,
}
pub(crate) struct Slots {
    generation: u64,
    limit: usize,
    state: Mutex<Occupancy>,
}
pub(crate) struct Permit {
    slots: Arc<Slots>,
    turn: Uuid,
    pub(crate) live: Arc<AtomicBool>,
}
impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = self.slots.state.lock().unwrap();
        if self.live.load(Ordering::Acquire) {
            state.turns.get_mut(&self.turn).unwrap().uncertain = true;
        } else {
            state.turns.remove(&self.turn);
        }
        state.revision += 1;
    }
}
impl Slots {
    pub(super) fn new(generation: u64, limit: usize, prior: Vec<(Uuid, Uuid, u64)>) -> Self {
        let mut state = Occupancy::default();
        for (turn, session, generation) in prior {
            state.turns.insert(
                turn,
                Occupant {
                    session,
                    generation,
                    uncertain: true,
                },
            );
        }
        Self {
            generation,
            limit,
            state: Mutex::new(state),
        }
    }
    pub(crate) fn reserve(self: &Arc<Self>, session: Uuid, turn: Uuid) -> Result<Permit, u16> {
        let mut state = self.state.lock().unwrap();
        if state.turns.contains_key(&turn) {
            return Err(409);
        }
        if state.turns.len() >= self.limit {
            return Err(429);
        }
        state.turns.insert(
            turn,
            Occupant {
                session,
                generation: self.generation,
                uncertain: false,
            },
        );
        state.revision += 1;
        Ok(Permit {
            slots: self.clone(),
            turn,
            live: Arc::new(AtomicBool::new(false)),
        })
    }
    pub(crate) fn reconcile(&self, session: Uuid, turn: Uuid, generation: u64) {
        let mut state = self.state.lock().unwrap();
        if state.turns.get(&turn).is_some_and(|row| {
            row.uncertain && row.session == session && row.generation == generation
        }) {
            state.turns.remove(&turn);
            state.revision += 1;
        }
    }
    pub(crate) fn snapshot(&self, after: Option<u64>) -> Option<Value> {
        let state = self.state.lock().unwrap();
        if Some(state.revision) == after {
            return None;
        }
        Some(
            serde_json::json!({"version":1, "generation":self.generation,"revision":state.revision,
            "used":state.turns.len(),"limit":self.limit,"uncertain":state.turns.values().filter(|v|v.uncertain).count()}),
        )
    }
}

#[test]
fn last_slot_requires_exact_exit_evidence() {
    let session = Uuid::new_v4();
    let turn = Uuid::new_v4();
    let slots = Arc::new(Slots::new(5, 1, vec![(turn, session, 4)]));
    slots.reconcile(session, turn, 5);
    slots.reconcile(Uuid::new_v4(), turn, 4);
    assert_eq!(slots.reserve(session, Uuid::new_v4()).err(), Some(429));
    slots.reconcile(session, turn, 4);
    let permit = slots.reserve(session, turn).unwrap();
    assert_eq!(slots.reserve(session, turn).err(), Some(409));
    assert_eq!(slots.reserve(session, Uuid::new_v4()).err(), Some(429));
    permit.live.store(true, Ordering::Release);
    drop(permit);
    slots.reconcile(session, turn, 4);
    assert_eq!(slots.snapshot(None).unwrap()["uncertain"], 1);
    slots.reconcile(session, turn, 5);
    slots.reconcile(session, turn, 5);
    let next = slots.reserve(session, Uuid::new_v4()).unwrap();
    assert_eq!(slots.snapshot(None).unwrap()["used"], 1);
    drop(next);
    assert_eq!(slots.snapshot(None).unwrap()["used"], 0);
}
