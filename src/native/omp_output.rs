//! Bound repeated OMP RPC snapshots without losing deltas, tool output or diagnostics.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Read};

const FRAME_LIMIT: usize = 512 * 1024;
const SNAPSHOT_LIMIT: usize = 16 * 1024 * 1024;

// OMP writes the event type first, or the request ID for an RPC reply.
// Only read past the transport limit for known redundant snapshots.
fn has_snapshot(line: &[u8]) -> bool {
    line.starts_with(br#"{"id":"get_state","type":"response","command":"get_state""#)
        || matches!(
            line.strip_prefix(br#"{"type":""#)
                .and_then(|rest| rest.split(|&b| b == b'"').next()),
            Some(
                b"agent_end"
                    | b"tool_stream_update"
                    | b"tool_execution_update"
                    | b"tool_execution_end"
                    | b"message_update"
                    | b"message_start"
                    | b"message_end"
                    | b"turn_end"
            )
        )
}

// OMP keeps the actual image in its conversation. The Server's safeToolValue
// clips each string at 4,000 characters, leaving unusable base64 in the timeline.
fn trim_result(result: &mut Value, oversized: bool) -> bool {
    let mut changed = false;
    if let Some(Value::Array(parts)) = result.get_mut("content") {
        for part in parts {
            if part["type"] == "image"
                && part["mimeType"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("image/"))
                && part["data"].as_str().is_some_and(|s| s.len() > 4000)
                && let Some(image) = part.as_object_mut()
            {
                image.remove("data");
                image.insert("dataOmitted".into(), Value::Bool(true));
                changed = true;
            }
        }
    }
    if !oversized {
        return changed;
    }
    if let Some(Value::Object(details)) = result.get_mut("details") {
        details.remove("trace");
        // OMP also embeds a diff preview per changed file in bash results.
        // Keep paths, operations and diagnostics; the native history is intact.
        if let Some(Value::Array(changes)) = details.get_mut("changes") {
            for change in changes {
                // Git checkouts can include the full contents of every
                // materialized file in the shell tool's change previews.
                if change["tool"] == "write"
                    && let Some(Value::Object(args)) = change.get_mut("args")
                    && args.get("content").is_some_and(Value::is_string)
                {
                    args.insert("content".into(), Value::String(String::new()));
                    args.insert("contentOmitted".into(), Value::Bool(true));
                }
                if change["tool"] == "edit"
                    && let Some(Value::Object(inner)) = change.get_mut("inner")
                    && inner.get("diff").is_some_and(Value::is_string)
                {
                    inner.insert("diff".into(), Value::String(String::new()));
                    inner.insert("diffOmitted".into(), Value::Bool(true));
                }
            }
        }
    }
    true
}

// OMP repeats tool output in both message events and again in turn_end.
// Only elide content already sent by this stream, with the same call ID.
fn result_key(id: &Value, result: &Value) -> Option<[u8; 32]> {
    let id = id.as_str().filter(|s| !s.is_empty())?;
    let mut hash = Sha256::new();
    serde_json::to_writer(
        &mut hash,
        &(id, result.get("content")?, result.get("details")),
    )
    .ok()?;
    Some(hash.finalize().into())
}

fn trim_message(message: &mut Value, results: &VecDeque<[u8; 32]>, oversized: bool) {
    if message["role"] == "assistant" {
        if let Some(obj) = message.as_object_mut() {
            obj.remove("providerPayload");
            obj.remove("inputTransformations");
        }
    } else if message["role"] == "toolResult" {
        if result_key(&message["toolCallId"], message).is_some_and(|key| results.contains(&key)) {
            if let Some(obj) = message.as_object_mut() {
                obj.remove("content");
                obj.remove("details");
            }
        } else {
            trim_result(message, oversized);
        }
    }
}

struct OmpOutput<R> {
    results: VecDeque<[u8; 32]>,
    input: BufReader<R>,
    pending: io::Cursor<Vec<u8>>,
}

pub(super) fn compact(source: impl Read) -> impl Read {
    OmpOutput {
        results: VecDeque::new(),
        input: BufReader::new(source),
        pending: io::Cursor::default(),
    }
}

impl<R: Read> Read for OmpOutput<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pending.position() as usize == self.pending.get_ref().len() {
            self.pending.set_position(0);
            let line = self.pending.get_mut();
            line.clear();
            self.input
                .by_ref()
                .take((FRAME_LIMIT + 2) as u64)
                .read_until(b'\n', line)?;
            if !line.ends_with(b"\n") && has_snapshot(line) {
                self.input
                    .by_ref()
                    .take((SNAPSHOT_LIMIT - line.len()) as u64)
                    .read_until(b'\n', line)?;
            }
            if line.ends_with(b"\n")
                && let Ok(mut frame) = serde_json::from_slice::<Value>(line)
            {
                let oversized = line.len() > FRAME_LIMIT + 1;
                if frame["type"] == "agent_end" {
                    if let Some(Value::Array(messages)) = frame.get_mut("messages") {
                        let last = messages
                            .iter_mut()
                            .rev()
                            .find(|m| m.is_object())
                            .map(Value::take);
                        messages.clear();
                        if let Some(mut last) = last {
                            trim_message(&mut last, &self.results, oversized);
                            if let Some(obj) = last.as_object_mut() {
                                obj.remove("content");
                            }
                            messages.push(last);
                        }
                    }
                } else if matches!(
                    frame["type"].as_str(),
                    Some("tool_stream_update" | "tool_execution_update")
                ) {
                    // OMP repeats cumulative tool snapshots. The adapter only
                    // consumes the start/end payloads, but keep progress frames
                    // for liveness and correlation.
                    if let Some(obj) = frame.as_object_mut() {
                        obj.remove("update");
                        obj.remove("partialResult");
                        obj.remove("args");
                    }
                } else if frame["type"] == "message_update"
                    && matches!(
                        frame["assistantMessageEvent"]["type"].as_str(),
                        Some(
                            "text_delta"
                                | "text_start"
                                | "text_end"
                                | "thinking_delta"
                                | "thinking_start"
                                | "thinking_end"
                                | "toolcall_delta"
                                | "toolcall_start"
                                | "toolcall_end"
                        )
                    )
                {
                    let mut changed = false;
                    for path in ["/message", "/assistantMessageEvent/partial"] {
                        if let Some(Value::Object(snapshot)) = frame.pointer_mut(path) {
                            // The final assistant message carries model and usage.
                            for field in [
                                "content",
                                "usage",
                                "model",
                                "provider",
                                "api",
                                "timestamp",
                                "credentialId",
                                "providerPayload",
                                "inputTransformations",
                            ] {
                                changed |= snapshot.remove(field).is_some();
                            }
                        }
                    }
                    if !changed {
                        return self.pending.read(buf);
                    }
                } else if frame["type"] == "response" && frame["command"] == "get_state" {
                    if let Some(Value::Object(state)) = frame.get_mut("data") {
                        state.remove("dumpTools");
                        state.remove("systemPrompt");
                    }
                } else if frame["type"] == "tool_execution_end" {
                    if let Some(key) = result_key(&frame["toolCallId"], &frame["result"]) {
                        if self.results.len() == 128 {
                            self.results.pop_front();
                        }
                        self.results.push_back(key);
                    }
                    if !frame
                        .get_mut("result")
                        .is_some_and(|result| trim_result(result, oversized))
                    {
                        return self.pending.read(buf);
                    }
                } else if matches!(
                    frame["type"].as_str(),
                    Some("message_start" | "message_end" | "turn_end")
                ) {
                    if let Some(message) = frame.get_mut("message") {
                        trim_message(message, &self.results, oversized);
                    }
                    if let Some(Value::Array(results)) = frame.get_mut("toolResults") {
                        for result in results {
                            trim_message(result, &self.results, oversized);
                        }
                    }
                } else {
                    return self.pending.read(buf);
                }
                let mut bytes = serde_json::to_vec(&frame)?;
                if bytes.len() + 1 < line.len() {
                    bytes.push(b'\n');
                    *line = bytes;
                }
            }
        }
        self.pending.read(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aaru_worker::duplex::{Duplex, Event, Fault};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    use std::time::Instant;

    #[test]
    fn large_terminal_history_keeps_actual_error_and_usage() {
        let input = format!(
            "{{\"type\":\"agent_end\",\"messages\":[{{\"content\":\"{}\"}},{{\"role\":\"assistant\",\"stopReason\":\"error\",\"errorMessage\":\"bad\",\"usage\":{{\"total\":3}}}}],\"isTerminal\":true}}\n",
            "x".repeat(900_000)
        );
        let result: Value = serde_json::from_str(&drain(input).unwrap()).unwrap();
        assert_eq!(result["messages"].as_array().unwrap().len(), 1);
        assert_eq!(result["messages"][0]["errorMessage"], "bad");
        assert_eq!(result["messages"][0]["usage"]["total"], 3);
        assert_eq!(result["isTerminal"], true);
    }

    fn drain(stream: String) -> Result<String, Fault> {
        let mut channel =
            Duplex::connect(io::sink(), compact(io::Cursor::new(stream)), io::empty()).unwrap();
        let mut output = Vec::new();
        loop {
            match channel.next_event(Instant::now())? {
                Some(Event::Output { data, seq, .. }) => {
                    output.extend(STANDARD.decode(data).unwrap());
                    channel.acknowledge(seq, Instant::now())?;
                }
                Some(Event::Drained) => return Ok(String::from_utf8(output).unwrap()),
                _ => std::thread::yield_now(),
            }
        }
    }

    #[test]
    fn cumulative_tool_progress_stays_bounded_without_losing_results() {
        let snapshot = "x".repeat(32000);
        let progress = format!(
            "{}\n{}\n",
            json!({"type":"tool_stream_update","toolCallId":"a","update":snapshot}),
            json!({"type":"tool_execution_update","toolCallId":"a","partialResult":snapshot,"args":snapshot})
        );
        let end =
            json!({"type":"tool_execution_end","toolCallId":"a","isError":true,"result":"failure"});
        let output = drain(format!("{}{end}\n", progress.repeat(200))).unwrap();
        let events: Vec<Value> = output
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events.len(), 401);
        assert!(events.iter().all(|e| e["toolCallId"] == "a"));
        assert_eq!(events.last(), Some(&end));
        assert!(output.len() < 32000);
    }

    #[test]
    fn long_turn_sends_each_tool_result_once_and_keeps_receipts() {
        let mut input = String::new();
        for n in 0..128 {
            let result = json!({"content":[{"text":"x".repeat(32_768)}],"details":{"exitCode":2}});
            let id = format!("tool-{n}");
            let message = json!({"role":"toolResult","toolCallId":id,"isError":true,
                "content":result["content"],"details":result["details"]});
            for frame in [
                json!({"type":"tool_execution_end","toolCallId":id,"isError":true,"result":result}),
                json!({"type":"message_start","message":message}),
                json!({"type":"message_end","message":message}),
                json!({"type":"turn_end","toolResults":[message]}),
            ] {
                input.push_str(&format!("{frame}\n"));
            }
        }
        assert!(input.len() > SNAPSHOT_LIMIT);
        let output = drain(input).unwrap();
        assert!(output.len() < 5 * 1024 * 1024);
        assert_eq!(output.lines().count(), 512);
        for (n, line) in output.lines().enumerate() {
            let frame: Value = serde_json::from_str(line).unwrap();
            let record = match n % 4 {
                0 => {
                    assert_eq!(
                        frame["result"]["content"][0]["text"]
                            .as_str()
                            .unwrap()
                            .len(),
                        32_768
                    );
                    assert_eq!(frame["result"]["details"]["exitCode"], 2);
                    &frame
                }
                3 => &frame["toolResults"][0],
                _ => &frame["message"],
            };
            assert_eq!(record["toolCallId"], format!("tool-{}", n / 4));
            assert_eq!(record["isError"], true);
            assert!(record.get("content").is_none() && record.get("details").is_none());
        }
    }

    #[test]
    fn unpaired_or_changed_tool_results_are_preserved() {
        let message =
            json!({"role":"toolResult","toolCallId":"a","content":"out","details":{"exitCode":1}});
        let end = json!({"type":"tool_execution_end","toolCallId":"a","result":{"content":"out","details":{"exitCode":1}}});
        let mut input = format!(
            "{}\n{end}\n",
            json!({"type":"message_end","message":message})
        );
        for (field, change) in [
            ("toolCallId", json!("b")),
            ("content", json!("more")),
            ("details", json!({"exitCode":2})),
        ] {
            let mut different = message.clone();
            different[field] = change;
            input.push_str(&format!(
                "{}\n",
                json!({"type":"message_start","message":different})
            ));
        }
        assert_eq!(drain(input.clone()).unwrap(), input);
    }

    #[test]
    fn oversized_state_compacts_known_snapshots_only() {
        let data = "x".repeat(FRAME_LIMIT + 2);
        let state = format!(
            r#"{{"id":"get_state","type":"response","command":"get_state","success":true,"data":{{"sessionId":"s","dumpTools":"{data}","tokensPerSecond":1.2345678901234567}}}}"#
        );
        let output = drain(format!("{state}\n")).unwrap();
        assert!(output.contains("1.2345678901234567"));
        assert_eq!(
            serde_json::from_str::<Value>(&output).unwrap()["data"]["sessionId"],
            "s"
        );
        for input in [
            state.replace("get_state", "unknown"),
            state.replace("dumpTools", "errorMessage"),
        ] {
            assert_eq!(drain(format!("{input}\n")), Err(Fault::LineLimit));
        }
    }

    #[test]
    fn state_and_deltas_keep_session_identity_and_actual_errors() {
        let metadata = "x".repeat(24000);
        let state = json!({"type":"response","id":"get_state","command":"get_state","success":true,
            "data":{"sessionId":"s","sessionFile":"path","isSettled":true,"messageCount":4,
              "dumpTools":metadata,"systemPrompt":metadata,"model":{"id":"model"},"error":"test"}});
        let msg = json!({"role":"assistant","model":"model","provider":"p","stopReason":"error",
            "errorMessage":"failed","content":"answer","usage":{"total":11},"providerPayload":metadata,"inputTransformations":metadata});
        let delta = json!({"type":"message_update","message":msg,
            "assistantMessageEvent":{"type":"toolcall_delta","partial":msg,"delta":"arg"}});
        let end = json!({"type":"message_end","message":msg});
        let mut stream = format!("{state}\n{delta}\n").repeat(122);
        stream.push_str(&format!("{end}\n"));
        assert!(stream.len() > SNAPSHOT_LIMIT);
        let output = drain(stream).unwrap();
        assert!(output.len() < 100_000);
        let events: Vec<Value> = output
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(events.len(), 245);
        assert_eq!(
            events[0]["data"],
            json!({"sessionId":"s","sessionFile":"path","isSettled":true,
            "messageCount":4,"model":{"id":"model"},"error":"test"})
        );
        assert_eq!(events[1]["assistantMessageEvent"]["delta"], "arg");
        assert_eq!(events[1]["message"]["stopReason"], "error");
        assert_eq!(events[1]["message"]["errorMessage"], "failed");
        assert!(events[1]["message"].get("usage").is_none());
        let last = &events.last().unwrap()["message"];
        assert_eq!(last["model"], "model");
        assert_eq!(last["provider"], "p");
        assert_eq!(last["content"], "answer");
        assert_eq!(last["usage"]["total"], 11);
        assert_eq!(last["errorMessage"], "failed");
    }

    #[test]
    fn oversized_bash_snapshots_keep_results_and_errors() {
        let trace = "x".repeat(660_000);
        let mut result = json!({"role":"toolResult","content":[{"text":"failed"}],
            "isError":true,"details":{"exitCode":2,"trace":trace}});
        let mut input = String::new();
        for (kind, field) in [
            ("tool_execution_update", "partialResult"),
            ("tool_stream_update", "update"),
            ("tool_execution_end", "result"),
            ("message_start", "message"),
            ("message_end", "message"),
        ] {
            input.push_str(&format!(
                "{{\"type\":\"{kind}\",\"toolCallId\":\"a\",\"{field}\":{result}}}\n"
            ));
        }
        input.push_str(&format!(
            "{{\"type\":\"turn_end\",\"toolResults\":[{result}]}}\n"
        ));
        let output = drain(input).unwrap();
        let events: Vec<Value> = output
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(events.len(), 6);
        assert!(output.len() < 1024);
        assert!(events[..5].iter().all(|e| e["toolCallId"] == "a"));
        result["details"].as_object_mut().unwrap().remove("trace");
        assert_eq!(events[2]["result"], result);
        assert_eq!(events[3]["message"], result);
        assert_eq!(events[4]["message"], result);
        assert_eq!(events[5]["toolResults"][0], result);
    }

    #[test]
    fn oversized_edit_previews_keep_paths_and_command_receipts() {
        let change = json!({"tool":"edit","mode":"execute","inner":{
            "path":"vendor/tools/config.ts","op":"delete","diff":"- line\n".repeat(520)
        }});
        let mut result = json!({"role":"toolResult","content":[{"text":"worktree is dirty"}],
            "isError":true,"details":{"exitCode":128,"changes":[change.clone()]}});
        let small = format!("{{\"type\":\"tool_execution_end\",\"result\":{result}}}\n");
        assert_eq!(drain(small.clone()).unwrap(), small);
        result["details"]["changes"] = Value::Array(vec![change; 179]);
        let input = format!(
            "{{\"type\":\"tool_execution_end\",\"toolCallId\":\"a\",\"result\":{result}}}\n\
             {{\"type\":\"message_end\",\"message\":{result}}}\n\
             {{\"type\":\"turn_end\",\"toolResults\":[{result}]}}\n"
        );
        assert!(input.lines().all(|line| line.len() > FRAME_LIMIT));
        let output = drain(input).unwrap();
        for change in result["details"]["changes"].as_array_mut().unwrap() {
            change["inner"]["diff"] = json!("");
            change["inner"]["diffOmitted"] = json!(true);
        }
        let frames: Vec<Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(frames[0]["result"], result);
        assert_eq!(frames[1]["message"], result);
        assert_eq!(frames[2]["toolResults"][0], result);
    }

    #[test]
    fn submodule_checkout_omits_oversized_write_previews_only() {
        let changes: Vec<_> = (0..171)
            .map(|n| {
                json!({
                    "tool":"write","mode":"replace","exitCode":0,
                    "args":{"path":format!("vendor/{n}.ts"),"content":"x".repeat(6100)},
                    "inner":{"resolvedPath":format!("vendor/{n}.ts")}
                })
            })
            .collect();
        let result = json!({"role":"toolResult","isError":false,"content":[{"text":"checkout complete"}],
            "details":{"changes":changes, "exitCode":0}});
        let input = format!(
            "{{\"type\":\"tool_execution_end\",\"toolCallId\":\"a\",\"result\":{result}}}\n\
             {{\"type\":\"message_end\",\"message\":{result}}}\n\
             {{\"type\":\"turn_end\",\"toolResults\":[{result}]}}\n"
        );
        let output = drain(input).unwrap();
        assert_eq!(output.lines().count(), 3);
        for (line, pointer) in output
            .lines()
            .zip(["/result", "/message", "/toolResults/0"])
        {
            let frame: Value = serde_json::from_str(line).unwrap();
            let compact = frame.pointer(pointer).unwrap();
            assert_eq!(compact["content"], result["content"]);
            assert_eq!(compact["details"]["exitCode"], 0);
            let entries = compact["details"]["changes"].as_array().unwrap();
            assert_eq!(entries.len(), 171);
            assert_eq!(entries[0]["args"]["contentOmitted"], true);
            assert_eq!(entries[0]["args"]["content"], "");
            assert_eq!(entries[170]["args"]["path"], "vendor/170.ts");
        }
    }

    #[test]
    fn image_reads_keep_measurements_without_relaying_large_inline_previews() {
        let image = json!({"type":"image","mimeType":"image/webp","data":STANDARD.encode(vec![1; 410_000])});
        let result = json!({"role":"toolResult","toolCallId":"shot","isError":true,
            "content":[{"type":"text","text":"comparison failed"},image],
            "details":{"fileSize":604831,"width":1420}});
        let stream = format!(
            "{{\"type\":\"tool_execution_end\",\"toolCallId\":\"shot\",\"result\":{result}}}\n\
             {{\"type\":\"message_end\",\"message\":{result}}}\n\
             {{\"type\":\"turn_end\",\"toolResults\":[{result}]}}\n"
        );
        assert!(stream.lines().all(|line| line.len() > FRAME_LIMIT));
        let output = drain(stream).unwrap();
        let frames: Vec<Value> = output
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        let first = &frames[0]["result"];
        assert_eq!(first["content"][0], result["content"][0]);
        assert_eq!(
            first["content"][1],
            json!({"type":"image","mimeType":"image/webp","dataOmitted":true})
        );
        assert_eq!(first["details"], result["details"]);
        assert_eq!(first["isError"], true);
        for repeated in [&frames[1]["message"], &frames[2]["toolResults"][0]] {
            assert_eq!(repeated["toolCallId"], "shot");
            assert!(repeated.get("content").is_none());
        }
    }

    #[test]
    fn image_batches_fit_the_turn_budget_even_with_unpaired_results() {
        let data = STANDARD.encode(vec![2; 105_000]);
        let result = json!({"role":"toolResult","content":[{"type":"image","mimeType":"image/png","data":data}]});
        let read = format!("{{\"type\":\"tool_execution_end\",\"result\":{result}}}\n");
        let group = format!(
            "{{\"type\":\"turn_end\",\"toolResults\":[{result},{result},{result},{result}]}}\n"
        );
        assert!(read.len() < FRAME_LIMIT && group.len() > FRAME_LIMIT);
        let mut input = read.repeat(120);
        assert!(input.len() > SNAPSHOT_LIMIT);
        input.push_str(&group);
        let output = drain(input).unwrap();
        assert_eq!(output.matches("dataOmitted").count(), 124);
        assert_eq!(output.lines().count(), 121);
    }

    #[test]
    fn small_images_and_unrelated_data_are_preserved() {
        let data = "a".repeat(4001);
        let result = json!({"content":[
          {"type":"image","mimeType":"image/png","data":"a".repeat(4000)},
          {"type":"text","mimeType":"image/png","data":data},
          {"type":"image","mimeType":"text/plain","data":data},
          {"type":"image","data":data}
        ]});
        let frame = format!("{{\"type\":\"tool_execution_end\",\"result\":{result}}}\n");
        assert_eq!(drain(frame.clone()).unwrap(), frame);
    }

    #[test]
    fn oversized_content_invalid_or_unbounded_snapshots_still_fail() {
        let data = "x".repeat(FRAME_LIMIT + 1);
        for input in [
            format!("{{\"type\":\"tool_execution_end\",\"result\":{{\"content\":\"{data}\"}}}}\n"),
            format!("{{\"type\":\"tool_execution_update\",\"partialResult\":\"{data}"),
            format!("{{\"type\":\"tool_execution_update\",\"partialResult\":\"{data}\"BROKEN}}\n"),
            format!(
                "{{\"type\":\"tool_stream_update\",\"update\":\"{}\"}}\n",
                "x".repeat(SNAPSHOT_LIMIT)
            ),
        ] {
            assert_eq!(drain(input), Err(Fault::LineLimit));
        }
    }

    #[test]
    fn oversized_line_still_fails() {
        assert_eq!(drain("x".repeat(512 * 1024 + 1)), Err(Fault::LineLimit));
    }

    #[test]
    fn text_and_thinking_snapshots_do_not_exhaust_the_turn_budget() {
        let snapshot = json!({"role":"assistant","content":[{"text":"x".repeat(64000)}]});
        for kind in ["text_delta", "thinking_delta", "toolcall_end"] {
            let frame = json!({"type":"message_update","message":snapshot,
                "assistantMessageEvent":{"type":kind,"delta":"答","partial":snapshot}});
            let input = format!("{frame}\n").repeat(140);
            assert!(input.len() > 16 * 1024 * 1024);
            let result = drain(input).unwrap();
            assert_eq!(result.matches("答").count(), 140);
            assert!(result.len() < 32000);
        }
    }

    #[test]
    fn large_tool_stream_preserves_calls_text_errors_and_terminal() {
        let snapshot = json!({"role":"assistant","content":[{"partialJson":"x".repeat(12000)}]});
        let update = json!({"type":"message_update","message":snapshot,
            "assistantMessageEvent":{"type":"toolcall_delta","delta":"字","partial":snapshot}});
        let tail = concat!(
            "{\"type\":\"tool_execution_start\",\"args\":{\"value\":1}}\n",
            "{\"type\":\"tool_execution_end\",\"isError\":true}\n",
            "{\"type\":\"message_update\",\"assistantMessageEvent\":{\"type\":\"text_delta\",\"delta\":\"ok\"}}\r\n",
            "{\"type\":\"message_end\",\"message\":{\"stopReason\":\"error\"}}\n",
            "{\"type\":\"agent_end\"}\n",
            "unterminated"
        );
        let stream = format!("{update}\n").repeat(828) + tail;
        assert!(stream.len() > 16 * 1024 * 1024);
        let result = drain(stream).unwrap();
        assert!(result.len() < 256 * 1024);
        assert_eq!(result.matches("toolcall_delta").count(), 828);
        assert_eq!(result.matches("字").count(), 828);
        assert!(result.ends_with(tail));
    }
}
