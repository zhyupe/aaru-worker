//! OMP RPC repeats the entire in-progress tool arguments twice per delta.
//! Keep the delta and metadata, including any diagnostics, for the adapter.
use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read};

struct OmpOutput<R> {
    input: BufReader<R>,
    pending: io::Cursor<Vec<u8>>,
}

pub(super) fn compact(source: impl Read) -> impl Read {
    OmpOutput {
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
            // Keep the transport limit for ordinary frames. OMP repeats the
            // entire transcript in agent_end, but the adapter consumes only
            // the final message metadata. Bound the extra read to this frame.
            self.input
                .by_ref()
                .take(512 * 1024 + 2)
                .read_until(b'\n', line)?;
            if !line.ends_with(b"\n") && line.starts_with(br#"{"type":"agent_end","#) {
                self.input
                    .by_ref()
                    .take(16 * 1024 * 1024 - line.len() as u64)
                    .read_until(b'\n', line)?;
            }
            if line.ends_with(b"\n")
                && let Ok(mut frame) = serde_json::from_slice::<Value>(line)
            {
                if frame["type"] == "agent_end" {
                    if let Some(Value::Array(messages)) = frame.get_mut("messages") {
                        let last = messages
                            .iter_mut()
                            .rev()
                            .find(|m| m.is_object())
                            .map(Value::take);
                        messages.clear();
                        if let Some(mut last) = last {
                            if let Some(obj) = last.as_object_mut() {
                                obj.remove("content");
                            }
                            messages.push(last);
                        }
                    }
                } else if frame["type"] == "message_update"
                    && frame["assistantMessageEvent"]["type"] == "toolcall_delta"
                {
                    for path in ["/message", "/assistantMessageEvent/partial"] {
                        if let Some(Value::Object(snapshot)) = frame.pointer_mut(path) {
                            snapshot.remove("content");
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
    fn oversized_line_still_fails() {
        assert_eq!(drain("x".repeat(512 * 1024 + 1)), Err(Fault::OutputLimit));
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
