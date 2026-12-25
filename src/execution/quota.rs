use super::*;
use std::time::Instant;

fn quantity(v: &Value) -> Option<f64> {
    v.as_f64().filter(|n| n.is_finite() && *n >= 0.)
}
fn label(v: &Value, default: &str, max: usize) -> String {
    let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return default.to_string();
    };
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

fn limits(report: &Value) -> Option<Vec<Value>> {
    let mut result = Vec::new();
    for provider in report["reports"].as_array()? {
        let name = label(&provider["provider"], "OMP", 32);
        for item in provider["limits"].as_array().into_iter().flatten() {
            let amount = &item["amount"];
            let unit = label(&amount["unit"], "", 16);
            let total = quantity(&amount["limit"])
                .filter(|t| *t > 0.)
                .or_else(|| (unit == "percent").then_some(100.));
            let left = quantity(&amount["remaining"])
                .or_else(|| Some((total? - quantity(&amount["used"])?).max(0.)));
            let fraction = quantity(&amount["remainingFraction"])
                .or_else(|| Some(1. - quantity(&amount["usedFraction"])?))
                .or_else(|| Some(left? / total?));
            if fraction.is_none() && left.is_none() {
                continue;
            }
            let window = label(&item["label"], "额度", 44);
            let mut limit = json!({"label":format!("{name} · {window}")});
            if let Some(f) = fraction {
                limit["remainingPercent"] = json!(f.clamp(0., 1.) * 100.);
            }
            if unit != "percent"
                && let Some(n) = left
            {
                limit["remaining"] = json!(n);
                if let Some(t) = total {
                    limit["total"] = json!(t);
                }
                if !unit.is_empty() {
                    limit["unit"] = json!(unit);
                }
            }
            if let Some(t) = item["window"]["resetsAt"]
                .as_u64()
                .filter(|t| (1..=8640000000000000).contains(t))
            {
                limit["resetsAt"] = json!(t);
            }
            result.push(limit);
            if result.len() == 32 {
                return Some(result);
            }
        }
    }
    Some(result)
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
            if cancel.load(Ordering::Acquire) || start.elapsed() > Duration::from_secs(10) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(25));
        }
        Ok(reader)
    })();
    tree.stop(&child);
    if run.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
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
fn quota_does_not_invent_zero_or_copy_raw_reports() {
    let reports = json!({"reports":[{"provider":"example","token":"private","limits":[{"amount":{"limit":40,"used":10}},{"amount":{"remainingFraction":0}},{"amount":{}}]}]});
    let data = limits(&reports).unwrap();
    assert_eq!(data.len(), 2);
    assert_eq!(data[0]["remainingPercent"], 75.);
    assert_eq!(data[1]["remainingPercent"], 0.);
    assert!(!json!(data).to_string().contains("private"));
    assert!(limits(&json!({})).is_none());
}
