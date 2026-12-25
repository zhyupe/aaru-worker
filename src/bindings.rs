//! Session-tool bindings are scoped to one authenticated transport generation.
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Deserialize, Debug, Copy, Clone, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Read,
    Write,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Tool {
    name: String,
    access: Access,
}

#[derive(Deserialize, Debug, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Mcp,
    Cli,
    Reconcile,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Bind {
    #[serde(rename = "type")]
    kind: String,
    version: u8,
    request_id: String,
    execution_request_id: String,
    binding: String,
    mode: Mode,
    max_bytes: usize,
    #[serde(default, deserialize_with = "present")]
    namespace: Option<String>,
    #[serde(default, deserialize_with = "present")]
    tools: Option<Vec<Tool>>,
}

fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn uuid(text: &str) -> Result<Uuid, Error> {
    let id = Uuid::try_parse(text).map_err(|_| Error::Invalid)?;
    if id.is_nil() || id.to_string() != text.to_ascii_lowercase() {
        return Err(Error::Invalid);
    }
    Ok(id)
}
fn name(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text.as_bytes()[0].is_ascii_alphanumeric()
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && !text.contains("..")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    NotNegotiated,
    Invalid,
    Conflict,
    Full,
    Forbidden,
    Expired,
    MissingRecovery,
    TooLarge,
}

#[derive(Debug)]
pub struct Endpoint {
    pub handle: Uuid,
    pub mode: Mode,
    pub max_bytes: usize,
    tools: BTreeMap<String, Access>,
}
impl Endpoint {
    pub fn authorize(&self, tool: &str, readonly: bool) -> Result<Access, Error> {
        let access = *self.tools.get(tool).ok_or(Error::Forbidden)?;
        if self.mode == Mode::Reconcile || (readonly && access == Access::Write) {
            return Err(Error::Forbidden);
        }
        Ok(access)
    }
    pub fn tools(&self) -> impl Iterator<Item = (&str, Access)> {
        self.tools.iter().map(|(k, v)| (k.as_str(), *v))
    }
}

pub type Endpoints = BTreeMap<String, Endpoint>;
struct Pending {
    created: Instant,
    multiple: bool,
    endpoints: Endpoints,
}

pub struct Bindings {
    namespaces: bool,
    max_bytes: usize,
    pending: BTreeMap<Uuid, Pending>,
    spent: BTreeSet<Uuid>,
    handles: BTreeSet<Uuid>,
    requests: BTreeSet<Uuid>,
    active: BTreeMap<Uuid, Endpoints>,
    recovery: BTreeMap<Uuid, BTreeSet<Uuid>>,
}

impl Bindings {
    /// Created anew after the authenticated offer/answer/confirm exchange.
    pub fn negotiated(version: u8, confirmed: &[&str], max_bytes: usize) -> Result<Self, Error> {
        if version != 2
            || max_bytes < 1024
            || ![
                "process.duplex.v1",
                "workspace.isolation.v1",
                "session.tools.v1",
                "session.tools.manifest.v1",
            ]
            .iter()
            .all(|c| confirmed.contains(c))
        {
            return Err(Error::NotNegotiated);
        }
        Ok(Self {
            namespaces: confirmed.contains(&"session.tools.namespaces.v1"),
            max_bytes: max_bytes.min(1 << 20),
            pending: BTreeMap::new(),
            spent: BTreeSet::new(),
            handles: BTreeSet::new(),
            requests: BTreeSet::new(),
            active: BTreeMap::new(),
            recovery: BTreeMap::new(),
        })
    }
    pub fn expire(&mut self, now: Instant) {
        self.pending.retain(|id, group| {
            if now.saturating_duration_since(group.created) >= Duration::from_secs(10) {
                self.spent.insert(*id);
                false
            } else {
                true
            }
        });
    }
    pub fn bind(
        &mut self,
        raw: &[u8],
        now: Instant,
        recover: impl FnOnce(Uuid) -> Option<BTreeSet<Uuid>>,
    ) -> Result<(), Error> {
        self.expire(now);
        if raw.len() > self.max_bytes {
            return Err(Error::TooLarge);
        }
        let frame: Bind = serde_json::from_slice(raw).map_err(|_| Error::Invalid)?;
        let execution = uuid(&frame.execution_request_id)?;
        let result = self.insert(frame, execution, raw.len(), now, recover);
        if result.is_err() {
            self.pending.remove(&execution);
            self.spent.insert(execution);
        }
        result
    }
    fn insert(
        &mut self,
        frame: Bind,
        id: Uuid,
        size: usize,
        now: Instant,
        recover: impl FnOnce(Uuid) -> Option<BTreeSet<Uuid>>,
    ) -> Result<(), Error> {
        if frame.kind != "session.tools.bind"
            || frame.version != 1
            || !(1024..=16 * 1024 * 1024).contains(&frame.max_bytes)
        {
            return Err(Error::Invalid);
        }
        if size > frame.max_bytes {
            return Err(Error::TooLarge);
        }
        if self.spent.len() >= 4096 || self.handles.len() >= 4096 {
            return Err(Error::Full);
        }
        let handle = uuid(&frame.binding)?;
        if !self.requests.insert(uuid(&frame.request_id)?) || !self.handles.insert(handle) {
            return Err(Error::Conflict);
        }
        if frame.mode == Mode::Reconcile {
            if frame.tools.is_some()
                || frame.namespace.is_some()
                || self.pending.contains_key(&id)
                || self.active.contains_key(&id)
            {
                return Err(Error::Invalid);
            }
            self.spent.insert(id);
            let ids = recover(id)
                .filter(|ids| !ids.is_empty())
                .ok_or(Error::MissingRecovery)?;
            self.recovery.insert(handle, ids);
            return Ok(());
        }
        if self.spent.contains(&id) {
            return Err(Error::Expired);
        }
        let multiple = frame.namespace.is_some();
        if multiple && !self.namespaces {
            return Err(Error::Forbidden);
        }
        let namespace = frame.namespace.unwrap_or_else(|| "aaru".into());
        if !name(&namespace) || namespace != namespace.to_ascii_lowercase() {
            return Err(Error::Invalid);
        }
        let mut tools = BTreeMap::new();
        for tool in frame.tools.ok_or(Error::Invalid)? {
            if !name(&tool.name) || tools.insert(tool.name, tool.access).is_some() {
                return Err(Error::Invalid);
            }
        }
        if tools.is_empty() {
            return Err(Error::Invalid);
        }
        if self.pending.len() >= 8 && !self.pending.contains_key(&id) {
            return Err(Error::Full);
        }
        let group = self.pending.entry(id).or_insert_with(|| Pending {
            created: now,
            multiple,
            endpoints: BTreeMap::new(),
        });
        if group.multiple != multiple
            || group.endpoints.len() >= 16
            || group.endpoints.contains_key(&namespace)
        {
            return Err(Error::Conflict);
        }
        group.endpoints.insert(
            namespace,
            Endpoint {
                handle,
                mode: frame.mode,
                max_bytes: frame.max_bytes.min(self.max_bytes),
                tools,
            },
        );
        Ok(())
    }
    pub fn start(
        &mut self,
        id: Uuid,
        manifest: Option<&[(String, Uuid)]>,
        readonly: bool,
        now: Instant,
    ) -> Result<(), Error> {
        self.expire(now);
        if self.spent.len() >= 4096 {
            return Err(Error::Full);
        }
        if !self.spent.insert(id) {
            return Err(Error::Expired);
        }
        let group = self.pending.remove(&id).ok_or(Error::Conflict)?;
        if group.multiple != manifest.is_some() {
            return Err(Error::Conflict);
        }
        if let Some(list) = manifest {
            let mut seen = BTreeSet::new();
            if list.len() != group.endpoints.len()
                || list.iter().any(|(k, v)| {
                    !seen.insert(k) || group.endpoints.get(k).is_none_or(|e| e.handle != *v)
                })
            {
                return Err(Error::Conflict);
            }
        }
        if readonly
            && group
                .endpoints
                .values()
                .any(|e| e.tools.values().any(|a| *a == Access::Write))
        {
            return Err(Error::Forbidden);
        }
        self.active.insert(id, group.endpoints);
        Ok(())
    }
    pub fn set_limit(&mut self, limit: usize) {
        self.max_bytes = limit.min(1 << 20);
    }
    /// A new grant invalidates pending launches without forgetting spent ids.
    pub fn withdraw(&mut self) {
        self.spent.extend(self.pending.keys().copied());
        self.pending.clear();
        self.active.clear();
        self.recovery.clear();
    }
    pub fn claim_read(
        &mut self,
        id: Uuid,
        manifest: Option<&[(String, Uuid)]>,
        now: Instant,
    ) -> Result<Option<Endpoints>, Error> {
        self.claim_pipe(id, manifest, true, now)
    }
    pub fn claim_pipe(
        &mut self,
        id: Uuid,
        manifest: Option<&[(String, Uuid)]>,
        readonly: bool,
        now: Instant,
    ) -> Result<Option<Endpoints>, Error> {
        self.expire(now);
        if self.spent.contains(&id) {
            return Err(Error::Expired);
        }
        if manifest.is_none() && !self.pending.contains_key(&id) {
            return Ok(None);
        }
        self.start(id, manifest, readonly, now)?;
        let group = self.active.remove(&id).ok_or(Error::Conflict)?;
        if group.values().any(|e| {
            e.mode == Mode::Reconcile
                || group.get("aaru").is_none_or(|core| core.mode != e.mode)
                || (readonly && e.mode == Mode::Cli)
        }) {
            return Err(Error::Forbidden);
        }
        Ok(Some(group))
    }
    pub fn endpoint(&self, id: Uuid, namespace: &str) -> Option<&Endpoint> {
        self.active.get(&id)?.get(namespace)
    }
    pub fn permitted_status(&self, handle: Uuid, operation: Uuid) -> bool {
        self.recovery
            .get(&handle)
            .is_some_and(|ids| ids.contains(&operation))
    }
    pub fn revoke(&mut self, handle: Uuid) -> Result<(), Error> {
        if !self.handles.contains(&handle) && self.handles.len() >= 4096 {
            return Err(Error::Full);
        }
        self.handles.insert(handle);
        self.recovery.remove(&handle);
        self.pending.retain(|id, g| {
            if g.endpoints.values().any(|e| e.handle == handle) {
                self.spent.insert(*id);
                false
            } else {
                true
            }
        });
        for group in self.active.values_mut() {
            group.retain(|_, e| e.handle != handle)
        }
        Ok(())
    }
    pub fn cancel_pending(&mut self, id: Uuid) {
        if self.pending.remove(&id).is_some() {
            self.spent.insert(id);
        }
    }
    pub fn close(&mut self, id: Uuid) {
        self.pending.remove(&id);
        self.active.remove(&id);
        self.spent.insert(id);
    }
}
