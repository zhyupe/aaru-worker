use super::*;
use std::time::Instant;

fn identifier(s: &str) -> Option<&str> {
    (s.len() <= 48
        && s.as_bytes().first()?.is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)))
    .then_some(s)
}

fn positive(v: &Value) -> Option<f64> {
    v.as_f64()
        .filter(|n| n.fract() == 0. && (1.0..=9_007_199_254_740_991.).contains(n))
}

fn limits(report: &Value) -> Option<Vec<Value>> {
    positive(&report["generatedAt"])?;
    let mut result = Vec::new();
    for (provider, windows) in report["capacity"].as_object()? {
        let provider = identifier(provider)?;
        for item in windows.as_array()? {
            let window = identifier(item["window"].as_str()?)?;
            if let Some(duration) = item.get("durationMs") {
                positive(duration)?;
            }
            let label = match item.get("meter") {
                Some(m) => format!("{provider} / {} / {window}", identifier(m.as_str()?)?),
                None => format!("{provider} / {window}"),
            };
            let accounts = positive(&item["accounts"])?;
            let left = item["remainingAccounts"].as_f64()?;
            if !(0.0..=accounts).contains(&left)
                || result.len() >= 32
                || result.iter().any(|entry: &Value| entry["label"] == label)
            {
                return None;
            }
            result.push(json!({"label":label,"remainingPercent":left/accounts*100.}));
        }
    }
    (!result.is_empty()).then_some(result)
}

fn query(config: &Config, path: &str, cancel: &AtomicBool) -> io::Result<Vec<Value>> {
    let mut cmd = Command::new(path);
    cmd.args(["usage", "--json", "--redact", "--no-extensions"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_remove("AARU_HOME")
        .env_remove("AARU_WORKER_POLICY");
    let cwd = config.records.join("quota");
    let _pin = identity::session_directory(&cwd)?;
    let _dir = identity::workspace(&cwd, &mut cmd)?;
    let mut lease = Lease::acquire(
        &config.records,
        "quota/omp",
        "00000000-0000-0000-0000-000000000000",
    )?;
    let mut record = lease.record();
    let tree = Tree::prepare(&mut cmd, &record)?;
    let mut child = cmd.spawn()?;
    record.pid = child.id();
    let output = child.stdout.take().unwrap();
    let run = (|| -> io::Result<_> {
        tree.start(&child, &mut lease, &record)?;
        let reader = thread::Builder::new().spawn(move || {
            let mut bytes = Vec::new();
            output.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
            Ok::<_, io::Error>(bytes)
        })?;
        let start = Instant::now();
        while !tree.finished(&mut child)? {
            if cancel.load(Ordering::Acquire) || start.elapsed() > Duration::from_secs(5) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(25));
        }
        Ok(reader)
    })();
    let stopped = tree.stop(&child);
    if stopped.is_err() || run.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    stopped?;
    lease.clear()?;
    let bytes = run?.join().map_err(|_| io::ErrorKind::Other)??;
    if !status.success() || bytes.len() > 1024 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    limits(&serde_json::from_slice(&bytes)?).ok_or(io::ErrorKind::InvalidData.into())
}

impl Executor {
    pub(crate) fn quota(&mut self, id: &str, path: String) -> bool {
        let Some(config) = self.config.clone() else {
            return false;
        };
        if self.jobs.len() >= 8 || self.jobs.contains_key(id) {
            return false;
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let tx = self.tx.clone();
        let key = id.to_owned();
        let Ok(thread) = thread::Builder::new().spawn(move || {
            let mut reply = json!({
                "type":"probe.adapter.result","id":key,"available":true,"resolvedPath":path
            });
            if config.current()
                && let Ok(data) = query(&config, &path, &stop)
            {
                reply["limits"] = json!(data);
            }
            let _ = tx.blocking_send(Event(reply.to_string().into_bytes(), Some(key)));
        }) else {
            return false;
        };
        self.jobs.insert(id.to_owned(), Job { cancel, thread });
        true
    }
}

#[test]
fn only_project_verified_capacity_windows() {
    let mut report = json!({"generatedAt":1800000000000_i64,"reports":[{"token":"private"}],
    "capacity":{"openai-codex":[
        {"window":"5h","meter":"chat","accounts":2,"remainingAccounts":0.5,"usedAccounts":0},
        {"window":"7d","meter":"chat","accounts":1,"remainingAccounts":0}
    ]}});
    assert_eq!(
        limits(&report).unwrap(),
        vec![
            json!({"label":"openai-codex / chat / 5h","remainingPercent":25.}),
            json!({"label":"openai-codex / chat / 7d","remainingPercent":0.})
        ]
    );
    for bad in [json!(-1), json!(3), json!("0"), Value::Null] {
        report["capacity"]["openai-codex"][0]["remainingAccounts"] = bad;
        assert!(limits(&report).is_none());
    }
    assert!(limits(&json!({"reports":[]})).is_none());
}
