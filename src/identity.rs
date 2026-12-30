use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

mod reports;
#[cfg(any(windows, target_os = "linux"))]
pub(crate) mod storage;
mod triage;

pub(crate) use triage::TriageHistory;
mod coordinator;
pub(crate) use coordinator::{Coordinator, FileLock, Permit, Recovery, Slots, Turn};
mod leases;
mod policy;
pub(crate) use leases::Lease;
pub(crate) use policy::Policy;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

pub(crate) use policy::absolute_node_path;
#[cfg(unix)]
use unix::Directory;
#[cfg(windows)]
use windows::Directory;

const POLICY: &str =
    "Invalid worker policy or home; check the file, roots and private directory separation";
const STATE: &str = "Worker state directory is missing, inaccessible or unsafe";
const UNSAFE: &str = "Unsafe or inaccessible worker credentials; verify their source and owner, restrict access and rotate the same node's credentials if exposed";
const INVALID: &str = "Worker credentials are missing or invalid";
const PREFLIGHT: &str = "Cannot prepare private worker credential storage";
const SAVE: &str = "Cannot save worker credentials; check the panel and reissue a token for the same node if needed";

pub fn secret(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

// A JSON object is required (not Serde's positional struct representation).
// Older workers may have left additional fields; never write them back.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "Map<String, Value>")]
pub struct Credentials {
    pub node_id: String,
    pub credential: String,
}

impl TryFrom<Map<String, Value>> for Credentials {
    type Error = &'static str;

    fn try_from(mut fields: Map<String, Value>) -> Result<Self, Self::Error> {
        match (fields.remove("nodeId"), fields.remove("credential")) {
            (Some(Value::String(node_id)), Some(Value::String(credential)))
                if !node_id.is_empty() && secret(&credential) =>
            {
                Ok(Self {
                    node_id,
                    credential,
                })
            }
            _ => Err(INVALID),
        }
    }
}

pub enum Prepared {
    Saved(Credentials),
    Pair(Transaction),
}

pub fn prepare(
    origin: &str,
    policy: Option<&Path>,
    home: Option<&Path>,
    pair: bool,
) -> Result<Prepared, &'static str> {
    prepare_in(&state_dir()?, origin, policy, home, pair)
}

fn state_dir() -> Result<PathBuf, &'static str> {
    Ok(match env::var_os("AARU_HOME") {
        Some(path) => PathBuf::from(path),
        None => env::home_dir().ok_or(STATE)?.join(".aaru"),
    })
}

pub(crate) fn execution(
    file: Option<&Path>,
    home: Option<&Path>,
    origin: &str,
) -> Result<crate::execution::Config, &'static str> {
    execution_in(file, home, origin, &state_dir()?)
}

pub(crate) fn execution_in(
    file: Option<&Path>,
    home: Option<&Path>,
    origin: &str,
    state: &Path,
) -> Result<crate::execution::Config, &'static str> {
    let private = absolute(&state.join("workers")).map_err(|_| STATE)?;
    let policy = policy::check(file, home, &private)
        .map_err(|_| POLICY)?
        .ok_or(POLICY)?;
    let records = private.join(format!("{:x}.sessions", Sha256::digest(origin.as_bytes())));
    Directory::open(records.clone(), true).map_err(|_| STATE)?;
    Ok(crate::execution::Config {
        policy,
        records,
        history: None,
        node_id: origin.to_owned(),
        local_worktrees: origin == "stdio" && home.is_some() && file.is_none(),
        coordinator: Default::default(),
        file: file.map(Path::to_owned),
        home: home.map(Path::to_owned),
    })
}

impl crate::execution::Config {
    pub(crate) fn terminal_file(&self) -> io::Result<String> {
        let dir = Directory::open(
            self.records
                .parent()
                .ok_or(io::ErrorKind::InvalidInput)?
                .into(),
            false,
        )?;
        CheckedPath::inspect(dir, "terminal.json".into(), true)?.read(65536)
    }
    pub(crate) fn discard_history(&self, key: &str) -> io::Result<()> {
        require(key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()))?;
        let Some(root) = &self.history else {
            return Ok(());
        };
        let dir = match Directory::open(root.clone(), false) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        };
        let target = CheckedPath::inspect(dir, key.into(), true)?;
        if let Some(id) = target.id {
            target.verify()?;
            target.directory.discard(&target.name, id)?;
        }
        Ok(())
    }
    pub(crate) fn current(&self) -> bool {
        let Some(private) = self.records.parent() else {
            return false;
        };
        policy::check(self.file.as_deref(), self.home.as_deref(), private)
            .is_ok_and(|loaded| loaded.as_ref() == Some(&self.policy))
    }
    // Never infer permission to repeat a managed turn from process exit or a lost connection.
    pub(crate) fn reserve_turn(&self, binding: &Value) -> io::Result<()> {
        let turn = binding["turnId"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidInput)?
            .to_ascii_lowercase();
        let dir = Directory::open(self.records.join("turns"), true)?;
        let name = format!("{:x}.dispatch", Sha256::digest(turn.as_bytes()));
        let mut file = dir.create(OsStr::new(&name))?;
        file.write_all(b"reserved\n")?;
        file.sync_all()?;
        dir.verify()
    }
}
pub(crate) fn session_directory(path: &Path) -> io::Result<impl Sized + use<>> {
    Directory::open(path.to_owned(), true)
}

pub(crate) fn workspace(
    path: &Path,
    cmd: &mut std::process::Command,
) -> io::Result<impl Sized + use<>> {
    let dir = Directory::open(path.to_owned(), false)?;
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let fd = dir.handle.try_clone()?;
        // SAFETY: fchdir is async-signal-safe. Pin the checked directory through exec.
        unsafe {
            cmd.pre_exec(move || Ok(rustix::process::fchdir(&fd)?));
        }
    }
    #[cfg(windows)]
    cmd.current_dir(path);
    Ok(dir)
}

fn prepare_in(
    state: &Path,
    origin: &str,
    policy: Option<&Path>,
    home: Option<&Path>,
    pair: bool,
) -> Result<Prepared, &'static str> {
    let path = absolute(&state.join("workers")).map_err(|_| STATE)?;
    policy::check(policy, home, &path).map_err(|_| POLICY)?;
    let directory = Directory::open(path, pair).map_err(|_| STATE)?;
    let name = format!("{:x}.json", Sha256::digest(origin.as_bytes()));
    let target = CheckedPath::inspect(directory, name.into(), true).map_err(|_| UNSAFE)?;
    if pair {
        let previous = target
            .id
            .map(|_| target.open())
            .transpose()
            .map_err(|_| UNSAFE)?;
        let tx = Transaction::begin(target, previous).map_err(|_| PREFLIGHT)?;
        Ok(Prepared::Pair(tx))
    } else {
        if target.id.is_none() {
            return Err(INVALID);
        }
        let data = target.read(u64::MAX).map_err(|_| UNSAFE)?;
        serde_json::from_str(&data)
            .map(Prepared::Saved)
            .map_err(|_| INVALID)
    }
}

fn require(condition: bool) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

// Normalize like path.resolve without following redirects to choose a state directory.
fn absolute(path: &Path) -> io::Result<PathBuf> {
    let mut normalized = PathBuf::new();
    for part in std::path::absolute(path)?.components() {
        match part {
            Component::CurDir => (),
            Component::ParentDir => {
                normalized.pop();
            }
            #[cfg(windows)]
            Component::Prefix(prefix) => normalized = windows::prefix(prefix.kind())?,
            #[cfg(windows)]
            Component::Normal(name) => {
                let text = name.to_str().ok_or(io::ErrorKind::InvalidInput)?;
                require(!text.contains([':', '/']) && !text.ends_with(['.', ' ']))?;
                normalized.push(name);
            }
            _ => normalized.push(part),
        }
    }
    Ok(normalized)
}

pub(crate) fn canonical(path: &Path) -> io::Result<PathBuf> {
    let real = path.canonicalize()?;
    #[cfg(windows)]
    let real = absolute(&real)?;
    Ok(real)
}

pub(crate) fn contains(parent: &Path, child: &Path) -> bool {
    #[cfg(windows)]
    {
        if child.starts_with(parent) {
            return true;
        }
        let parent = parent.to_string_lossy().to_lowercase();
        let child = child.to_string_lossy().to_lowercase();
        Path::new(&child).starts_with(parent)
    }
    #[cfg(unix)]
    child.starts_with(parent)
}

type FileId = (u64, u64);

struct Entry {
    id: FileId,
    directory: bool,
    single_file: bool,
    private: bool,
}

impl Entry {
    fn checked(self, private: bool) -> io::Result<FileId> {
        require(self.single_file && (!private || self.private))?;
        Ok(self.id)
    }
}

fn transcript(path: &Path) -> io::Result<CheckedPath> {
    let dir = Directory::open(
        path.parent().ok_or(io::ErrorKind::InvalidInput)?.to_owned(),
        false,
    )?;
    CheckedPath::inspect(
        dir,
        path.file_name()
            .ok_or(io::ErrorKind::InvalidInput)?
            .to_owned(),
        false,
    )
}

pub(crate) fn read_transcript(path: &Path, limit: u64) -> io::Result<String> {
    transcript(path)?.read(limit)
}

pub(crate) fn read_transcript_header<T>(
    path: &Path,
    parse: impl FnOnce(&File) -> io::Result<T>,
) -> io::Result<T> {
    let path = transcript(path)?;
    let file = path.open()?;
    let result = parse(&file)?;
    path.verify()?;
    Ok(result)
}

#[cfg(windows)]
pub(crate) fn single_executable(path: &Path) -> bool {
    File::open(path)
        .and_then(|file| Entry::opened(&file)?.checked(false))
        .is_ok()
}

fn inspect(directory: &Directory, name: &OsStr, private: bool) -> io::Result<Option<FileId>> {
    match directory.entry(name) {
        Ok(entry) => entry.checked(private).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

// Check the opened handle against the inspected name *before* reading any bytes.
// The name and the directory chain must also still refer to those same objects.
struct CheckedPath {
    directory: Directory,
    name: OsString,
    private: bool,
    id: Option<FileId>,
}

impl CheckedPath {
    fn inspect(directory: Directory, name: OsString, private: bool) -> io::Result<Self> {
        let id = inspect(&directory, &name, private)?;
        Ok(Self {
            directory,
            name,
            private,
            id,
        })
    }

    fn verify(&self) -> io::Result<()> {
        self.directory.verify()?;
        require(inspect(&self.directory, &self.name, self.private)? == self.id)
    }

    fn open(&self) -> io::Result<File> {
        let file = self.directory.read(&self.name)?;
        require(Some(Entry::opened(&file)?.checked(self.private)?) == self.id)?;
        self.verify()?;
        Ok(file)
    }

    fn read(&self, limit: u64) -> io::Result<String> {
        let file = self.open()?;
        require(file.metadata()?.len() <= limit)?;
        let mut data = String::new();
        (&file)
            .take(limit.saturating_add(1))
            .read_to_string(&mut data)?;
        require(data.len() as u64 <= limit)?;
        self.verify()?;
        Ok(data)
    }
}

pub struct Transaction {
    target: CheckedPath,
    // Pin the old file across the HTTP request so a recycled file ID cannot pass verification.
    previous: Option<File>,
    temporary: OsString,
    output: Option<File>,
    temporary_id: Option<FileId>,
}

impl Transaction {
    fn begin(target: CheckedPath, previous: Option<File>) -> io::Result<Self> {
        let temporary = OsString::from(format!(".{}.tmp", Uuid::new_v4()));
        let output = target.directory.create(&temporary)?;
        let entry = Entry::opened(&output)?;
        let tx = Self {
            target,
            previous,
            temporary,
            output: Some(output),
            temporary_id: Some(entry.id),
        };
        entry.checked(true)?;
        tx.verify()?;
        Ok(tx)
    }

    fn verify(&self) -> io::Result<()> {
        require(inspect(&self.target.directory, &self.temporary, true)? == self.temporary_id)?;
        self.target.verify()
    }

    pub fn commit(mut self, credentials: &Credentials) -> Result<(), &'static str> {
        self.persist(credentials).map_err(|_| SAVE)
    }

    fn persist(&mut self, credentials: &Credentials) -> io::Result<()> {
        self.publish_bytes(|writer| {
            serde_json::to_writer(writer, credentials)?;
            Ok(())
        })
    }
    fn publish_bytes(
        &mut self,
        write: impl FnOnce(&mut BufWriter<File>) -> io::Result<()>,
    ) -> io::Result<()> {
        self.publish_checked(write, |_| Ok(()), None)
    }
    fn publish_checked(
        &mut self,
        write: impl FnOnce(&mut BufWriter<File>) -> io::Result<()>,
        check: impl FnOnce(&CheckedPath) -> io::Result<()>,
        permissions: Option<std::fs::Permissions>,
    ) -> io::Result<()> {
        self.verify()?;
        {
            let mut writer = BufWriter::new(self.output.take().unwrap());
            write(&mut writer)?;
            writer.flush()?;
            writer.get_ref().sync_all()?;
            require(Some(Entry::opened(writer.get_ref())?.checked(true)?) == self.temporary_id)?;
            if let Some(mode) = &permissions {
                writer.get_ref().set_permissions(mode.clone())?;
                writer.get_ref().sync_all()?;
            }
        }
        check(&self.target)?;
        require(
            inspect(
                &self.target.directory,
                &self.temporary,
                permissions.is_none(),
            )? == self.temporary_id,
        )?;
        self.target.verify()?;
        let replacing = self.previous.is_some();
        #[cfg(windows)]
        drop(self.previous.take());
        self.target
            .directory
            .publish(&self.temporary, &self.target.name, replacing)?;
        self.temporary_id = None;
        Ok(())
    }
}

// Reject an existing unsafe destination before reserving a write. Missing
// parents are created only under the coordinator, which rechecks the chain.
pub(crate) fn check_attachment_path(path: &Path) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let dir = match Directory::open(parent.to_owned(), false) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    CheckedPath::inspect(dir, name.to_owned(), false).map(|_| ())
}

pub(crate) fn attachment(path: &Path, data: Option<&[u8]>) -> io::Result<Vec<u8>> {
    const LIMIT: u64 = 10 * 1024 * 1024;
    let dir = Directory::open(
        path.parent().ok_or(io::ErrorKind::InvalidInput)?.to_owned(),
        data.is_some(),
    )?;
    let name = path
        .file_name()
        .ok_or(io::ErrorKind::InvalidInput)?
        .to_owned();
    let target = CheckedPath::inspect(dir, name, false)?;
    if let Some(bytes) = data {
        require(bytes.len() <= LIMIT as usize)?;
        if target.id.is_none() {
            let mut tx = Transaction::begin(target, None)?;
            tx.publish_bytes(|out| out.write_all(bytes))?;
            return Ok(Vec::new());
        }
    }
    let mut bytes = Vec::new();
    target.open()?.take(LIMIT + 1).read_to_end(&mut bytes)?;
    target.verify()?;
    if bytes.len() > LIMIT as usize {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    if data.is_some_and(|d| d != bytes) {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    Ok(bytes)
}

impl Drop for Transaction {
    fn drop(&mut self) {
        if let Some(id) = self.temporary_id {
            #[cfg(windows)]
            drop(self.output.take());
            let _ = self.target.directory.discard(&self.temporary, id);
        }
    }
}

#[cfg(test)]
mod tests;
