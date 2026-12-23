use std::fs::{self, OpenOptions};

use serde_json::json;
use tempfile::TempDir;

use super::*;

const ORIGIN: &str = "https://worker.example:8443";

fn fixture() -> (TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = canonical(temp.path()).unwrap();
    (temp, root)
}

fn credentials() -> Credentials {
    Credentials {
        node_id: "node".into(),
        credential: "a-_".to_owned() + &"b".repeat(40),
    }
}

fn pair(state: &Path) -> Transaction {
    let Prepared::Pair(transaction) = prepare_in(state, ORIGIN, None, None, true).unwrap() else {
        panic!("expected an explicit pairing transaction");
    };
    transaction
}

fn seed(state: &Path) -> PathBuf {
    let transaction = pair(state);
    let path = state.join("workers").join(&transaction.target.name);
    transaction.commit(&credentials()).unwrap();
    path
}

fn exclusive(path: &Path, data: &[u8]) {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap()
        .write_all(data)
        .unwrap();
}

fn rejected(state: &Path) {
    for pair in [false, true] {
        assert!(prepare_in(state, ORIGIN, None, None, pair).is_err());
    }
}

#[test]
fn saved_credentials_are_read_only_and_pairing_does_not_copy_extra_fields() {
    let (_temp, root) = fixture();
    let state = root.join("state");
    assert!(prepare_in(&state, ORIGIN, None, None, false).is_err());
    assert!(!state.exists());
    let path = seed(&state);
    let expected = json!({"nodeId":"node", "credential": credentials().credential});
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        expected
    );
    let mut legacy = expected.clone();
    legacy["extra"] = json!({"nested": true});
    let bytes = serde_json::to_vec_pretty(&legacy).unwrap();
    fs::write(&path, &bytes).unwrap();
    let Prepared::Saved(saved) = prepare_in(&state, ORIGIN, None, None, false).unwrap() else {
        panic!("unexpected pairing");
    };
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert!(prepare_in(&state, "https://worker.example", None, None, false).is_err());
    pair(&state).commit(&saved).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        expected
    );
    assert_eq!(fs::read_dir(state.join("workers")).unwrap().count(), 1);
}

#[test]
fn credential_schema_requires_an_object_a_nonempty_id_and_a_base64url_secret() {
    let valid = credentials().credential;
    for invalid in [
        json!(["node", valid]),
        json!({"nodeId":"", "credential": valid}),
        json!({"nodeId":false, "credential": valid}),
        json!({"nodeId":"node", "credential": "x".repeat(42)}),
        json!({"nodeId":"node", "credential": "x".repeat(44)}),
        json!({"nodeId":"node", "credential": "x".repeat(42) + "/"}),
        json!({"nodeId":"node", "credential": "x".repeat(41) + "é"}),
    ] {
        assert!(serde_json::from_value::<Credentials>(invalid).is_err());
    }
}

#[test]
fn cancel_and_concurrent_first_pairing_preserve_the_winner_and_history() {
    let (_temp, state) = fixture();
    let first = pair(&state);
    let second = pair(&state);
    let directory = state.join("workers");
    let file = directory.join(&first.target.name);
    let history = directory.join("history");
    fs::create_dir(&history).unwrap();
    fs::write(history.join("sentinel"), b"keep").unwrap();
    first.commit(&credentials()).unwrap();
    let original = fs::read(&file).unwrap();
    let mut other = credentials();
    other.node_id = "other".into();
    assert!(second.commit(&other).is_err());
    drop(pair(&state));
    assert_eq!(fs::read(file).unwrap(), original);
    assert_eq!(fs::read(history.join("sentinel")).unwrap(), b"keep");
    assert_eq!(fs::read_dir(directory).unwrap().count(), 2);
}

#[test]
fn replacement_after_inspection_is_rejected_before_read_and_before_commit() {
    let (_temp, state) = fixture();
    let file = seed(&state);
    let directory = file.parent().unwrap();
    let checked = CheckedPath::inspect(
        Directory::open(directory.to_owned(), false).unwrap(),
        file.file_name().unwrap().to_owned(),
        true,
    )
    .unwrap();
    let pending = pair(&state);
    let old = state.join("old");
    fs::rename(&file, &old).unwrap();
    exclusive(&file, b"different owner's file");
    assert!(checked.open().is_err());
    assert!(pending.commit(&credentials()).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"different owner's file");
    assert_eq!(fs::read_dir(directory).unwrap().count(), 1);
}

#[test]
fn neither_hardlinks_nor_non_files_are_read_or_replaced() {
    let (_temp, state) = fixture();
    let file = seed(&state);
    let copy = state.join("copy");
    let old = fs::read(&file).unwrap();
    fs::hard_link(&file, &copy).unwrap();
    rejected(&state);
    assert_eq!(fs::read(&copy).unwrap(), old);
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    rejected(&state);
    assert!(file.is_dir());
}

#[test]
fn policy_precedence_root_boundaries_and_strict_schema() {
    let (_temp, state) = fixture();
    let root = state.join("workers-other");
    let policy = state.join("owner.json");
    let missing = state.join("absent");
    fs::create_dir(&root).unwrap();
    let valid = json!({
        "projectIds": ["é".repeat(128)], "taskIds": [], "profileIds": [],
        "allowedRoots": [root, root],
        "pinnedRunners": {"omp": "d:/Bin/OMP.EXE", "codex":"/bin/codex"}
    });
    let write = |data: &Value| fs::write(&policy, serde_json::to_vec(data).unwrap()).unwrap();
    write(&valid);
    drop(prepare_in(&state, ORIGIN, Some(&policy), Some(&missing), true).unwrap());
    drop(prepare_in(&state, ORIGIN, None, Some(&root), true).unwrap());
    let nested = state.join("workers").join("nested");
    fs::create_dir(&nested).unwrap();
    for forbidden in [&state, &state.join("workers"), &nested] {
        assert!(prepare_in(&state, ORIGIN, None, Some(forbidden), true).is_err());
    }
    for (field, invalid) in [
        ("scopeMode", json!(null)),
        ("scopeMode", json!("all")),
        ("scopeMode", json!({"explicit":null})),
        ("other", json!(true)),
        ("projectIds", json!(["\u{10000}".repeat(65)])),
        ("taskIds", json!(vec!["id"; 513])),
        ("profileIds", json!([""])),
        ("allowedRoots", json!(vec![&root; 129])),
        ("allowedRoots", json!(["relative"])),
        ("allowedRoots", json!([missing])),
        ("allowedRoots", json!([policy])),
        ("pinnedRunners", json!(null)),
        ("pinnedRunners", json!({"omp":null})),
        ("pinnedRunners", json!({"other":"/bin/other"})),
        ("pinnedRunners", json!({"codex":"/bin/Codex"})),
        ("pinnedRunners", json!({"claude":"C:/Bin/claude"})),
    ] {
        let mut data = valid.clone();
        data[field] = invalid;
        write(&data);
        assert!(prepare_in(&state, ORIGIN, Some(&policy), Some(&root), true).is_err());
    }
    let mut incomplete = valid.clone();
    incomplete.as_object_mut().unwrap().remove("projectIds");
    write(&incomplete);
    assert!(prepare_in(&state, ORIGIN, Some(&policy), None, true).is_err());
    write(&valid);
    let alias = root.join("policy");
    fs::rename(&policy, &alias).unwrap();
    assert!(prepare_in(&state, ORIGIN, Some(&alias), None, true).is_err());
    fs::hard_link(&alias, &policy).unwrap();
    assert!(prepare_in(&state, ORIGIN, Some(&policy), None, true).is_err());
}

#[test]
fn node_path_grammar_excludes_redirects_controls_and_dos_device_names() {
    for path in ["/", "/bin/aux", "D:/workspace", r"c:\bin\codex.exe"] {
        assert!(absolute_node_path(path));
    }
    for path in [
        "//server/share",
        r"/mixed\path",
        "../work",
        "C:/part/./test",
        "/test/..",
        "C:/file:stream",
        "d:/null /ok",
        "c:/file.",
        "d:/nUl.ini",
        "C:/Com9/file",
        "D:\\LPT1.0",
        "D:/bad?name",
        "/a\u{85}b",
    ] {
        assert!(!absolute_node_path(path));
    }
    assert!(absolute_node_path(&format!("/{}", "a".repeat(4095))));
    assert!(!absolute_node_path(&format!("/{}", "a".repeat(4096))));
}

#[test]
fn policy_limit_applies_to_raw_utf8_including_whitespace() {
    let (_temp, state) = fixture();
    let policy = state.join("policy.json");
    let mut data = br#"{"scopeMode":"explicit","allowedRoots":[],"taskIds":[],"profileIds":[],"projectIds":[]}"#.to_vec();
    data.resize(1024 * 1024, b' ');
    fs::write(&policy, &data).unwrap();
    drop(prepare_in(&state, ORIGIN, Some(&policy), None, true).unwrap());
    data.push(b' ');
    fs::write(&policy, &data).unwrap();
    assert!(prepare_in(&state, ORIGIN, Some(&policy), None, true).is_err());
}

#[cfg(windows)]
#[test]
fn replacement_denied_by_sharing_keeps_the_old_file_and_cleans_the_temporary() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

    let (_temp, state) = fixture();
    let file = seed(&state);
    let original = fs::read(&file).unwrap();
    let transaction = pair(&state);
    let _reader = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&file)
        .unwrap();
    let mut replacement = credentials();
    replacement.node_id = "changed".into();
    assert!(transaction.commit(&replacement).is_err());
    assert_eq!(fs::read(&file).unwrap(), original);
    assert_eq!(fs::read_dir(file.parent().unwrap()).unwrap().count(), 1);
}

#[cfg(windows)]
#[test]
fn ancestors_cannot_be_renamed_during_pairing_and_are_released_on_cancel() {
    let (_temp, root) = fixture();
    let state = root.join("state");
    let moved = root.join("moved");
    let pending = pair(&state);
    assert!(fs::rename(&state, &moved).is_err());
    drop(pending);
    fs::rename(&state, &moved).unwrap();
    assert_eq!(fs::read_dir(moved.join("workers")).unwrap().count(), 0);
}

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o777
    }

    #[test]
    fn private_modes_are_checked_without_repair_and_rechecked_at_commit() {
        let (_temp, base) = fixture();
        let state = base.join("state");
        let path = seed(&state);
        let directory = path.parent().unwrap();
        let original = fs::read(&path).unwrap();
        assert_eq!(mode(&state), 0o700);
        assert_eq!(mode(directory), 0o700);
        assert_eq!(mode(&path), 0o600);
        for bits in [0o400, 0o600] {
            fs::set_permissions(&path, fs::Permissions::from_mode(bits)).unwrap();
            assert!(matches!(
                prepare_in(&state, ORIGIN, None, None, false),
                Ok(Prepared::Saved(_))
            ));
            drop(pair(&state));
            assert_eq!(mode(&path), bits);
        }
        let pending = pair(&state);
        for bits in [0o640, 0o604, 0o644, 0o620, 0o610, 0o601] {
            fs::set_permissions(&path, fs::Permissions::from_mode(bits)).unwrap();
            rejected(&state);
            assert_eq!(mode(&path), bits);
            assert_eq!(fs::read(&path).unwrap(), original);
        }
        assert!(pending.commit(&credentials()).is_err());
        assert_eq!(mode(&path), 0o601);
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(fs::read_dir(directory).unwrap().count(), 1);
        if rustix::process::geteuid().is_root() {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            chown(&path, Some(65534), None).unwrap();
            rejected(&state);
            assert_eq!(fs::metadata(&path).unwrap().uid(), 65534);
            assert_eq!(mode(&path), 0o600);
            assert_eq!(fs::read(&path).unwrap(), original);
        }
    }

    #[test]
    fn redirected_ancestor_cannot_receive_credentials_or_cleanup() {
        let (_temp, root) = fixture();
        let state = root.join("state");
        let moved = root.join("old");
        let unrelated = root.join("unrelated");
        let file = seed(&state);
        let original = fs::read(&file).unwrap();
        let pending = pair(&state);
        let victim = unrelated.join("workers").join(&pending.temporary);
        fs::create_dir_all(victim.parent().unwrap()).unwrap();
        fs::write(&victim, b"keep").unwrap();
        fs::rename(&state, &moved).unwrap();
        symlink(&unrelated, &state).unwrap();
        assert!(pending.commit(&credentials()).is_err());
        rejected(&state);
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(!file.exists());
        let directory = moved.join("workers");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        assert_eq!(
            fs::read(directory.join(file.file_name().unwrap())).unwrap(),
            original
        );
    }

    #[test]
    fn swapped_temporary_is_not_written_deleted_or_published() {
        let (_temp, state) = fixture();
        let file = seed(&state);
        let pending = pair(&state);
        let temporary = file.parent().unwrap().join(&pending.temporary);
        let moved = state.join("moved");
        fs::rename(&temporary, &moved).unwrap();
        exclusive(&temporary, b"not ours");
        assert!(pending.commit(&credentials()).is_err());
        assert_eq!(fs::read(&temporary).unwrap(), b"not ours");
        assert!(fs::read(&moved).unwrap().is_empty());
        fs::remove_file(&file).unwrap();
        symlink(&temporary, &file).unwrap();
        rejected(&state);
        assert_eq!(fs::read(&temporary).unwrap(), b"not ours");
    }

    #[test]
    fn policy_limit_is_rechecked_after_realpath_expansion() {
        let (_temp, state) = fixture();
        let path = state.join("policy");
        let short = state.join("a");
        let long = state.join("b".repeat(160));
        fs::create_dir(&short).unwrap();
        let id = "\u{0}".repeat(128);
        let mut policy = json!({
            "projectIds":vec![&id;512], "taskIds":vec![&id;512],
            "profileIds":vec![&id;330], "allowedRoots":[short]
        });
        let remaining = 1024 * 1024 - serde_json::to_vec(&policy).unwrap().len();
        let ids = policy["profileIds"].as_array_mut().unwrap();
        for _ in 0..remaining / 131 {
            ids.push(json!("x".repeat(128)));
        }
        fs::write(&path, serde_json::to_vec(&policy).unwrap()).unwrap();
        drop(prepare_in(&state, ORIGIN, Some(&path), None, true).unwrap());
        fs::rename(&short, &long).unwrap();
        symlink(&long, &short).unwrap();
        assert!(prepare_in(&state, ORIGIN, Some(&path), None, true).is_err());
    }
}
