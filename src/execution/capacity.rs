use super::*;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    request: Uuid,
    session: Uuid,
    turn: Uuid,
}
impl Key {
    fn parse(frame: &Value) -> Option<Self> {
        let id = |field: &str| Uuid::try_parse(frame[field].as_str()?).ok();
        Some(Self {
            request: id("id")?,
            session: id("sessionId")?,
            turn: id("turnId")?,
        })
    }
}
struct Reservation {
    key: Key,
    token: Uuid,
    permit: identity::Permit,
}
#[derive(Default)]
pub(crate) struct Capacity {
    slots: Option<Arc<identity::Slots>>,
    pub(super) enabled: bool,
    revision: Option<u64>,
    pending: HashMap<Uuid, Reservation>,
}
impl Capacity {
    pub(super) fn configure(&mut self, config: Option<&Config>, snapshot: &Value) {
        self.slots = config.and_then(|c| c.coordinator.get()?.as_ref().ok()?.slots.get().cloned());
        self.enabled = snapshot["version"] == 1 && self.slots.is_some();
        self.revision = snapshot["revision"].as_u64();
        if !self.enabled {
            self.pending.clear();
        }
    }
    pub(crate) fn claim(&mut self, frame: &mut Value) -> Result<Option<identity::Permit>, u16> {
        let token = frame.as_object_mut().and_then(|v| v.remove("reservation"));
        if self.enabled && frame["mode"] == "pipe" {
            let key = Key::parse(frame).ok_or(400u16)?;
            let grant = self.pending.get(&key.request).ok_or(409u16)?;
            if grant.key != key
                || token
                    .as_ref()
                    .and_then(Value::as_str)
                    .and_then(|s| Uuid::try_parse(s).ok())
                    != Some(grant.token)
            {
                return Err(409);
            }
            return Ok(Some(self.pending.remove(&key.request).unwrap().permit));
        }
        if token.is_some() {
            return Err(409);
        }
        let Some(slots) = &self.slots else {
            return Ok(None);
        };
        let key = Key::parse(frame).ok_or(400u16)?;
        slots.reserve(key.session, key.turn).map(Some)
    }
}
impl Executor {
    pub(crate) fn capacity_update(&mut self) -> Option<Vec<u8>> {
        let c = &mut self.capacity;
        if !c.enabled {
            return None;
        }
        let capacity = c.slots.as_ref()?.snapshot(c.revision)?;
        c.revision = capacity["revision"].as_u64();
        Some(
            json!({"type":"pipe.capacity", "capacity":capacity})
                .to_string()
                .into_bytes(),
        )
    }
    pub(crate) fn reservation(&mut self, frame: &Value) -> Option<Value> {
        let key = Key::parse(frame)?;
        let id = frame["id"].as_str()?;
        let active = self.active(id);
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        let active = active || self.has_pipe(id);
        let c = &mut self.capacity;
        if !self.execution_v2 || !c.enabled {
            return None;
        }
        let slots = c.slots.as_ref()?;
        let mut status = "absent";
        let mut token = None;
        let kind = frame["type"].as_str()?;
        if let Some(grant) = c.pending.get(&key.request) {
            if grant.key != key {
                status = "conflict";
            } else if kind == "pipe.release" {
                c.pending.remove(&key.request);
            } else {
                status = "reserved";
                token = Some(grant.token.to_string());
            }
        } else if active {
            status = "conflict";
        } else if kind == "pipe.reserve" {
            match slots.reserve(key.session, key.turn) {
                Ok(permit) => {
                    let id = Uuid::new_v4();
                    c.pending.insert(
                        key.request,
                        Reservation {
                            key,
                            token: id,
                            permit,
                        },
                    );
                    token = Some(id.to_string());
                    status = "reserved";
                }
                Err(429) => status = "full",
                Err(_) => status = "conflict",
            }
        }
        let capacity = slots.snapshot(None)?;
        c.revision = capacity["revision"].as_u64();
        Some(
            json!({"type":"pipe.reservation","id":frame["id"],"turnId":frame["turnId"],"sessionId":frame["sessionId"],"status":status,"reservation":token,"capacity":capacity}),
        )
    }
}
