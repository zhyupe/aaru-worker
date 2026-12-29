use super::{ID, SESSION, run};
use crate::Session;
use crate::protocol::{MAX_CONTROL, MAX_FRAME, Negotiation, respond};
use serde_json::{Value, json, to_vec};
use std::time::{Duration, Instant};

fn offer(id: &str) -> Value {
    json!({"type":"ping", "negotiation":{
        "id":id, "phase":"offer", "versions":[2,1],
        "capabilities":["process.duplex.v1", "unknown.v1"], "maxBytes":1
    }})
}

fn confirm(id: &str) -> Value {
    json!({"type":"ping", "negotiation":{
        "id":id, "phase":"confirm", "version":1, "capabilities":[], "maxBytes":1
    }})
}

fn answer(id: &str) -> Value {
    json!({"type":"pong", "negotiation":{
        "id":id, "phase":"answer", "version":1, "capabilities":[], "maxBytes":16_078_168
    }})
}

fn exchange(session: &mut Session, frame: &Value) -> Value {
    let bytes = session.receive(&to_vec(frame).unwrap()).unwrap().unwrap();
    session.negotiation.sent(Instant::now()).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn pending() -> Session {
    let mut session = Session::new();
    assert_eq!(exchange(&mut session, &offer(ID)), answer(ID));
    session
}

#[test]
fn native_process_selection_requires_both_names_and_a_live_proof() {
    use crate::protocol::json::Json;
    let now = Instant::now();
    let mut request = offer(ID);
    let pair = json!(["workspace.native.v1", "process.duplex.v1"]);
    request["negotiation"]["capabilities"] =
        json!(["workspace.native.v1", "unknown", "process.duplex.v1"]);
    let raw = to_vec(&request["negotiation"]).unwrap();
    let value: &Json = serde_json::from_slice(&raw).unwrap();
    for ready in [false, true] {
        let mut n = Negotiation::default();
        let answer = serde_json::to_value(n.ping(Some(value), now, ready).unwrap()).unwrap();
        assert_eq!(
            answer["negotiation"]["capabilities"],
            if ready { pair.clone() } else { json!([]) }
        );
        n.sent(now).unwrap();
        let mut expected = confirm(ID);
        expected["negotiation"]["capabilities"] = pair.clone();
        let echo = to_vec(&expected["negotiation"]).unwrap();
        assert_eq!(
            n.ping(Some(serde_json::from_slice(&echo).unwrap()), now, true)
                .is_some(),
            ready
        );
    }
}
#[test]
fn tool_grant_requires_manifest_live_proof_and_successful_final_send() {
    use crate::protocol::json::Json;
    let now = Instant::now();
    for (proof, manifest, limit, grant) in [
        (true, true, 4096, true),
        (false, true, 4096, false),
        (true, false, 4096, false),
        (true, true, 1023, false),
    ] {
        let mut n = Negotiation::default();
        n.tool_proof = proof;
        let mut request = offer(ID);
        let mut caps = vec![
            "session.tools.v1",
            "workspace.native.v1",
            "process.duplex.v1",
        ];
        if manifest {
            caps.push("session.tools.manifest.v1");
            caps.push("session.tools.full.v1");
        }
        request["negotiation"]["capabilities"] = json!(caps);
        request["negotiation"]["maxBytes"] = json!(limit);
        let raw = to_vec(&request["negotiation"]).unwrap();
        let value: &Json = serde_json::from_slice(&raw).unwrap();
        let answer = serde_json::to_value(n.ping(Some(value), now, true).unwrap()).unwrap();
        let selected = &answer["negotiation"]["capabilities"];
        assert_eq!(
            *selected,
            if grant {
                json!(caps)
            } else {
                json!(["workspace.native.v1", "process.duplex.v1"])
            }
        );
        n.sent(now).unwrap();
        assert_eq!(n.tool_limit(), None);
        let mut reply = confirm(ID);
        reply["negotiation"]["capabilities"] = selected.clone();
        reply["negotiation"]["maxBytes"] = json!(limit);
        let raw = to_vec(&reply["negotiation"]).unwrap();
        n.ping(Some(serde_json::from_slice(&raw).unwrap()), now, true)
            .unwrap();
        assert_eq!(n.tool_limit(), None);
        n.sent(now).unwrap();
        assert_eq!(n.tool_limit(), grant.then_some(limit));
        n.invalidate();
        assert_eq!(n.tool_limit(), None);
    }
}

#[test]
fn empty_intersection_still_confirms_the_minimum_and_never_authorizes() {
    let mut session = pending();
    assert_eq!(
        exchange(&mut session, &run())["code"],
        "WORKER_SCOPE_FORBIDDEN"
    );
    let mut echo = confirm(ID);
    echo["type"] = json!("pong");
    assert_eq!(exchange(&mut session, &confirm(ID)), echo);
    assert_eq!(
        exchange(&mut session, &run())["code"],
        "WORKER_SCOPE_FORBIDDEN"
    );
    let probe = exchange(&mut session, &json!({"type":"probe"}));
    assert_eq!(probe["inventory"]["capabilities"], json!({}));
    assert!(probe.get("negotiation").is_none());
    assert!(probe.get("ownerPolicy").is_none());
    assert_eq!(
        exchange(&mut session, &json!({"type":"ping", "extra":null})),
        json!({"type":"pong"})
    );
    assert_eq!(session.receive(&to_vec(&confirm(ID)).unwrap()), Err(4008));
}

#[test]
fn incompatible_offers_fall_back_but_consume_the_round_id() {
    let mut legacy = offer(ID);
    legacy["negotiation"]["versions"] = json!([2, 9_007_199_254_740_991_u64]);
    for invalid in [&legacy, &offer(ID), &confirm(ID)] {
        let mut session = Session::new();
        assert_eq!(exchange(&mut session, &legacy), json!({"type":"pong"}));
        assert_eq!(
            exchange(&mut session, &json!({"type":"ping"})),
            json!({"type":"pong"})
        );
        assert_eq!(session.receive(&to_vec(invalid).unwrap()), Err(4008));
    }
    let mut session = Session::new();
    exchange(&mut session, &legacy);
    assert_eq!(exchange(&mut session, &offer(SESSION)), answer(SESSION));
}

#[test]
fn fresh_offers_withdraw_the_old_round_and_reconnect_drops_all_state() {
    let mut withdrawal = offer(SESSION);
    withdrawal["negotiation"]["capabilities"] = json!([]);
    let mut session = pending();
    assert_eq!(exchange(&mut session, &withdrawal), answer(SESSION));
    assert_eq!(session.receive(&to_vec(&confirm(ID)).unwrap()), Err(4008));

    let mut session = pending();
    exchange(&mut session, &confirm(ID));
    assert_eq!(exchange(&mut session, &withdrawal), answer(SESSION));
    assert_eq!(exchange(&mut session, &confirm(SESSION))["type"], "pong");
    assert_eq!(session.receive(&to_vec(&offer(ID)).unwrap()), Err(4008));
    let mut fresh = Session::new();
    assert_eq!(
        fresh.receive(&to_vec(&confirm(SESSION)).unwrap()),
        Err(4008)
    );
    assert_eq!(exchange(&mut Session::new(), &offer(ID)), answer(ID));
}

#[test]
fn every_step_has_its_own_inclusive_monotonic_deadline() {
    let mut executor = crate::execution::Executor::new(None);
    let first = Instant::now();
    let step = Duration::from_millis(5000);
    let late = Duration::from_nanos(1);
    let ping = to_vec(&offer(ID)).unwrap();
    let confirmation = to_vec(&confirm(ID)).unwrap();
    for fail in 1..=4 {
        let mut state = Negotiation::default();
        respond(&ping, &mut state, first, &mut executor).unwrap();
        if fail == 1 {
            assert_eq!(state.sent(first + step + late), Err(1001));
            continue;
        }
        state.sent(first + step).unwrap();
        let deadline = first + 2 * step;
        assert_eq!(state.limit(first + 3 * step), deadline + late);
        if fail == 2 {
            // An unrelated reply cannot refresh the pending step.
            respond(br#"{"type":"probe"}"#, &mut state, deadline, &mut executor).unwrap();
            state.sent(deadline).unwrap();
            assert_eq!(
                respond(&confirmation, &mut state, deadline + late, &mut executor),
                Err(1001)
            );
            continue;
        }
        let reply = respond(&confirmation, &mut state, deadline, &mut executor)
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&reply).unwrap()["type"],
            "pong"
        );
        if fail == 3 {
            assert_eq!(state.sent(deadline + step + late), Err(1001));
        } else {
            state.sent(deadline + step).unwrap();
            assert_eq!(state.check(first + 5 * step), Ok(()));
        }
    }
    let mut state = Negotiation::default();
    respond(&ping, &mut state, first + step, &mut executor).unwrap();
    assert_eq!(state.sent(first), Err(4008));
}

#[test]
fn strict_carrier_fields_phases_and_association() {
    for (input, new_session) in [
        (offer(ID), Session::new as fn() -> Session),
        (confirm(ID), pending),
    ] {
        let reject = |bad: &Value| {
            assert_eq!(new_session().receive(&to_vec(bad).unwrap()), Err(4008));
        };
        for field in input["negotiation"].as_object().unwrap().keys() {
            let mut bad = input.clone();
            bad["negotiation"].as_object_mut().unwrap().remove(field);
            reject(&bad);
            bad["negotiation"][field] = Value::Null;
            reject(&bad);
        }
        for (field, value) in [
            ("id", json!("not-a-uuid")),
            ("phase", json!("answer")),
            ("extra", json!(true)),
            ("maxBytes", json!(0)),
            ("maxBytes", json!(1.5)),
            ("maxBytes", json!(MAX_FRAME + 1)),
            ("capabilities", json!(["a", "a"])),
            ("capabilities", json!([""])),
            ("capabilities", json!(["界"])),
            ("capabilities", json!(["a".repeat(129)])),
        ] {
            let mut bad = input.clone();
            bad["negotiation"][field] = value;
            reject(&bad);
        }
        for (field, value) in [
            ("id", json!(ID)),
            ("type", json!("probe")),
            ("type", json!("pong")),
            ("negotiation", Value::Null),
        ] {
            let mut bad = input.clone();
            bad[field] = value;
            reject(&bad);
        }
    }
    for (field, value) in [
        ("id", json!(SESSION)),
        ("id", json!(ID.to_ascii_lowercase())),
        ("capabilities", json!(["process.duplex.v1"])),
        ("capabilities", json!(["gitHooks.v1"])),
        ("maxBytes", json!(MAX_FRAME)),
        ("version", json!(2)),
        ("versions", json!([1])),
    ] {
        let mut bad = confirm(ID);
        bad["negotiation"][field] = value;
        assert_eq!(pending().receive(&to_vec(&bad).unwrap()), Err(4008));
    }
    assert_eq!(pending().receive(br#"{"type":"ping"}"#), Err(4008));
    assert_eq!(pending().receive(&to_vec(&offer(ID)).unwrap()), Err(4008));
    let ping = offer(ID).to_string();
    for raw in [
        ping.replacen('{', r#"{"type":"ping","#, 1),
        ping.replace(r#""maxBytes":1"#, r#""maxBytes":2,"maxBytes":1"#),
    ] {
        assert_eq!(Session::new().receive(raw.as_bytes()), Err(4008));
    }
}

#[test]
fn version_name_and_raw_control_limits_are_inclusive() {
    let mut frame = offer(ID);
    frame["negotiation"]["maxBytes"] = json!(MAX_FRAME);
    frame["negotiation"]["versions"] = json!((1..=16).collect::<Vec<_>>());
    frame["negotiation"]["capabilities"] =
        json!((0..64).map(|i| format!("{i:0128}")).collect::<Vec<_>>());
    let mut raw = to_vec(&frame).unwrap();
    raw.resize(MAX_CONTROL, b' ');
    let answer_bytes = Session::new().receive(&raw).unwrap().unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&answer_bytes).unwrap(),
        answer(ID)
    );
    raw.push(b' ');
    assert_eq!(Session::new().receive(&raw), Err(4008));
    let mut raw = to_vec(&confirm(ID)).unwrap();
    raw.resize(MAX_CONTROL, b' ');
    assert!(pending().receive(&raw).unwrap().is_some());
    raw.push(b' ');
    assert_eq!(pending().receive(&raw), Err(4008));
    frame["negotiation"]["capabilities"]
        .as_array_mut()
        .unwrap()
        .push(json!("extra"));
    assert_eq!(Session::new().receive(&to_vec(&frame).unwrap()), Err(4008));
    for versions in [
        json!([]),
        json!([0]),
        json!([1, 1]),
        json!([1.5]),
        json!(["1"]),
        json!([9_007_199_254_740_992_u64]),
        json!((1..=17).collect::<Vec<_>>()),
    ] {
        let mut bad = offer(ID);
        bad["negotiation"]["versions"] = versions;
        assert_eq!(Session::new().receive(&to_vec(&bad).unwrap()), Err(4008));
    }
}
