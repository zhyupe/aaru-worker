use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize};

use super::{CheckedPath, Directory, absolute, canonical, contains, require};

const LIMIT: u64 = 1024 * 1024;

// Match the string lengths and path grammar of node-authorization.ts, including
// the non-native platform's runner paths. Only allowedRoots must be local.
fn bounded(text: &str, max: usize) -> bool {
    !text.is_empty() && text.encode_utf16().take(max + 1).count() <= max
}

pub(crate) fn absolute_node_path(value: &str) -> bool {
    if !bounded(value, 4096) || value.chars().any(char::is_control) {
        return false;
    }
    let mut parts = value.split(['/', '\\']);
    if value.starts_with('/') {
        return !value.starts_with("//")
            && !value.contains('\\')
            && !parts.any(|part| matches!(part, "." | ".."));
    }
    let bytes = value.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'/' | b'\\')
    {
        return false;
    }
    parts.skip(1).all(|part| {
        !part.contains(['<', '>', ':', '"', '|', '?', '*'])
            && !part.ends_with(['.', ' '])
            && !device_name(part.split('.').next().unwrap())
    })
}

fn device_name(stem: &str) -> bool {
    match stem.as_bytes() {
        [_, _, _] => ["con", "prn", "aux", "nul"]
            .iter()
            .any(|s| stem.eq_ignore_ascii_case(s)),
        [prefix @ .., b'1'..=b'9'] if prefix.len() == 3 => {
            prefix.eq_ignore_ascii_case(b"com") || prefix.eq_ignore_ascii_case(b"lpt")
        }
        _ => false,
    }
}

fn runner(adapter: &str, path: &str) -> bool {
    let adapter = match adapter {
        "antigravity" => "agy",
        "codex" | "claude" | "omp" => adapter,
        _ => return false,
    };
    if !absolute_node_path(path) {
        return false;
    }
    let name = path.rsplit(['/', '\\']).next().unwrap();
    if path.starts_with('/') {
        name == adapter
    } else {
        name.rsplit_once('.').is_some_and(|(base, ext)| {
            base.eq_ignore_ascii_case(adapter) && ext.eq_ignore_ascii_case("exe")
        })
    }
}

// Optional means absent, not JSON null. Do not add an implicit scopeMode when
// measuring the canonical form of an older, implicitly explicit policy.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Policy {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) scope_mode: Option<String>,
    pub(crate) project_ids: Vec<String>,
    pub(crate) task_ids: Vec<String>,
    pub(crate) profile_ids: Vec<String>,
    pub(crate) allowed_roots: Vec<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) pinned_runners: Option<BTreeMap<String, String>>,
}

impl Policy {
    fn load(path: &Path) -> io::Result<Self> {
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let directory = Directory::open(parent.to_owned(), false)?;
        let data = CheckedPath::inspect(directory, name.to_owned(), false)?.read(LIMIT)?;
        require(data.trim_start().starts_with('{'))?;
        let policy: Self = serde_json::from_str(&data)?;
        require(matches!(
            policy.scope_mode.as_deref(),
            None | Some("explicit" | "agent_bound")
        ))?;
        for group in [&policy.project_ids, &policy.task_ids, &policy.profile_ids] {
            require(group.len() <= 512 && group.iter().all(|id| bounded(id, 128)))?;
        }
        require(policy.allowed_roots.len() <= 128)?;
        if let Some(pins) = &policy.pinned_runners {
            require(pins.iter().all(|(adapter, path)| runner(adapter, path)))?;
        }
        Ok(policy)
    }

    fn home(path: &Path) -> io::Result<Self> {
        Ok(Self {
            scope_mode: Some("agent_bound".into()),
            project_ids: Vec::new(),
            task_ids: Vec::new(),
            profile_ids: Vec::new(),
            allowed_roots: vec![root(path)?],
            pinned_runners: None,
        })
    }
}

fn root(path: &Path) -> io::Result<String> {
    let real = canonical(path)?;
    require(real.is_dir())?;
    let value = real
        .into_os_string()
        .into_string()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    require(absolute_node_path(&value))?;
    Ok(value)
}

// Count UTF-8 bytes without retaining a second copy of the normalized JSON.
struct Remaining(u64);

impl Write for Remaining {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(data.len() as u64)
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn check(
    file: Option<&Path>,
    home: Option<&Path>,
    private: &Path,
) -> io::Result<Option<Policy>> {
    let (policy, config) = if let Some(file) = file {
        let path = absolute(file)?;
        let real = canonical(file)?;
        require(contains(&path, &real) && contains(&real, &path))?;
        let mut policy = Policy::load(&path)?;
        let mut roots = Vec::with_capacity(policy.allowed_roots.len());
        for raw in policy.allowed_roots {
            let path = Path::new(&raw);
            require(absolute_node_path(&raw) && path.is_absolute())?;
            let canonical = root(path)?;
            if !roots.contains(&canonical) {
                roots.push(canonical);
            }
        }
        policy.allowed_roots = roots;
        (policy, Some(real))
    } else if let Some(home) = home {
        (Policy::home(home)?, None)
    } else {
        return Ok(None);
    };
    for allowed in &policy.allowed_roots {
        let root = Path::new(allowed);
        require(!contains(root, private) && !contains(private, root))?;
        if let Some(file) = config.as_deref() {
            require(!contains(root, file))?;
        }
    }
    serde_json::to_writer(Remaining(LIMIT), &policy)?;
    Ok(Some(policy))
}
