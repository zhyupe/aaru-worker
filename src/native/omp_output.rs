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
            // Include CRLF. A longer line reaches Duplex unchanged and trips
            // its existing line limit, even without a newline or EOF.
            self.input
                .by_ref()
                .take(512 * 1024 + 2)
                .read_until(b'\n', line)?;
            if line.ends_with(b"\n")
                && line.len() <= 512 * 1024 + 1 + usize::from(line.ends_with(b"\r\n"))
                && let Ok(mut frame) = serde_json::from_slice::<Value>(line)
                && frame["type"] == "message_update"
                && frame["assistantMessageEvent"]["type"] == "toolcall_delta"
            {
                for path in ["/message", "/assistantMessageEvent/partial"] {
                    if let Some(Value::Object(snapshot)) = frame.pointer_mut(path) {
                        snapshot.remove("content");
                    }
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
