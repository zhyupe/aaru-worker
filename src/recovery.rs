//! Worker-side write registration. Never give this handle to a bridge or an
//! agent. The supervisor must supply an exclusively owned, durable private file
//! (including ACLs and durable directory entry) for the turn, also on restart.
use crate::Request;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read, Seek, Write},
};
use uuid::Uuid;

const VERSION: &[u8] = b"aaru.session.tools.recovery.v2";
// Client UUID, operation UUID, request digest, checksum bound to the trusted turn.
const RECORD: usize = 16 + 16 + 32 + 32;
const MAX_RECORDS: usize = 4096;

pub struct Journal {
    file: File,
    scope: [u8; 32],
    entries: HashMap<Uuid, (Uuid, [u8; 32])>,
    poisoned: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Registration {
    /// Only this outcome permits an initial send, subject to current authority.
    New(Uuid),
    /// This call was already recorded. Query its receipt; do not replay it.
    Existing(Uuid),
    Conflict,
}

/// Supplied by the supervisor, never by the runner or an MCP argument.
#[derive(Clone, Copy)]
pub struct Scope<'a> {
    pub node: &'a str,
    pub project: &'a str,
    pub task: &'a str,
    pub session: Uuid,
    pub generation: u64,
    pub turn: Uuid,
    pub execution: Uuid,
    pub namespace: &'a str,
}

fn checksum(scope: [u8; 32], payload: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(VERSION)
        .chain_update(scope)
        .chain_update(payload)
        .finalize()
        .into()
}

impl Journal {
    /// Torn, corrupt or foreign records block further writes; never truncate the
    /// file or assume a missing response means that a write did not happen.
    pub fn open(mut file: File, owner: Scope<'_>) -> io::Result<Self> {
        if [owner.node, owner.project, owner.task, owner.namespace]
            .iter()
            .any(|s| s.is_empty() || s.len() > 128)
            || owner.session.is_nil()
            || owner.execution.is_nil()
            || owner.turn.is_nil()
            || owner.generation == 0
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut hash = Sha256::new();
        serde_json::to_writer(
            &mut hash,
            &(
                owner.node,
                owner.project,
                owner.task,
                owner.session.as_bytes(),
                owner.generation,
                owner.turn.as_bytes(),
                owner.execution.as_bytes(),
                owner.namespace,
            ),
        )?;
        let scope = hash.finalize().into();
        file.try_lock()?;
        let metadata = file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o077 != 0
                || metadata.uid() != rustix::process::geteuid().as_raw()
                || metadata.nlink() != 1
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        let length = metadata.len();
        if !metadata.is_file()
            || length > (MAX_RECORDS * RECORD) as u64
            || !length.is_multiple_of(RECORD as u64)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        file.rewind()?;
        let mut entries = HashMap::new();
        for _ in 0..length as usize / RECORD {
            let mut record = [0; RECORD];
            file.read_exact(&mut record)?;
            let call = Uuid::from_bytes(record[..16].try_into().unwrap());
            let operation = Uuid::from_bytes(record[16..32].try_into().unwrap());
            let digest = record[32..64].try_into().unwrap();
            if call.is_nil()
                || operation.is_nil()
                || record[64..] != checksum(scope, &record[..64])
                || entries.insert(call, (operation, digest)).is_some()
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(Self {
            file,
            scope,
            entries,
            poisoned: false,
        })
    }

    /// For receipt reconciliation after a restart, without the original body.
    pub fn operation_ids(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.entries.values().map(|(operation, _)| *operation)
    }

    /// Call on the worker's blocking IO path before forwarding a write. Only
    /// the digest is persisted. Server-side semantic deduplication remains
    /// necessary for equivalent requests made with different client IDs.
    pub fn register(&mut self, call: Uuid, request: &Request) -> io::Result<Registration> {
        if self.poisoned {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let Request::Call { name, arguments } = request else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        if call.is_nil() || arguments.contains_key("operationId") {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut hash = Sha256::new();
        serde_json::to_writer(&mut hash, &(name, arguments))?;
        let digest: [u8; 32] = hash.finalize().into();
        if let Some((operation, previous)) = self.entries.get(&call) {
            return Ok(if *previous == digest {
                Registration::Existing(*operation)
            } else {
                Registration::Conflict
            });
        }
        if self.entries.len() >= MAX_RECORDS {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let operation = Uuid::new_v4();
        let mut record = [0; RECORD];
        record[..16].copy_from_slice(call.as_bytes());
        record[16..32].copy_from_slice(operation.as_bytes());
        record[32..64].copy_from_slice(&digest);
        let check = checksum(self.scope, &record[..64]);
        record[64..].copy_from_slice(&check);
        self.poisoned = true;
        self.file.write_all(&record)?;
        self.file.sync_all()?;
        self.entries.insert(call, (operation, digest));
        self.poisoned = false;
        Ok(Registration::New(operation))
    }
}
