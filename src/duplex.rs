//! Byte credit is charged before enqueue. Only delivered frames can be acknowledged.
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel},
    thread,
    time::{Duration, Instant},
};

pub const MAX_CHUNK: usize = 64 * 1024;
pub const MAX_FRAMES: usize = 16;
const MAX_BYTES: usize = 256 * 1024;
const LIMIT: usize = 16 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
pub enum Fault {
    Invalid,
    State,
    TooLarge,
    InputLimit,
    LineLimit,
    OutputLimit(Stream),
    Timeout,
    Broken,
}
#[derive(Default)]
struct Credit {
    outstanding: VecDeque<usize>,
    bytes: usize,
    sent: u64,
    since: Option<Instant>,
}
impl Credit {
    fn permits(&self, len: usize) -> bool {
        self.outstanding.len() < MAX_FRAMES && self.bytes + len <= MAX_BYTES
    }
    fn charge(&mut self, len: usize, now: Instant) -> Result<u64, Fault> {
        if !self.permits(len) {
            return Err(Fault::State);
        }
        let seq = self.sent;
        self.sent += 1;
        self.bytes += len;
        self.outstanding.push_back(len);
        self.since.get_or_insert(now);
        Ok(seq)
    }
    fn overdue(&self, now: Instant) -> bool {
        self.since
            .is_some_and(|since| now.saturating_duration_since(since) >= TIMEOUT)
    }
    fn ack(&mut self, seq: u64, now: Instant) -> Result<bool, Fault> {
        if seq >= self.sent {
            return Err(Fault::Invalid);
        }
        let first = self.sent - self.outstanding.len() as u64;
        if seq < first {
            return Ok(false);
        }
        for _ in first..=seq {
            self.bytes -= self.outstanding.pop_front().unwrap();
        }
        self.since = (!self.outstanding.is_empty()).then_some(now);
        Ok(true)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Ack(u64),
    Output {
        stream: Stream,
        seq: u64,
        data: String,
    },
    Drained,
}

struct Packet {
    stream: Stream,
    data: Vec<u8>,
}
enum Operation {
    Data(Vec<u8>),
    Resize(Box<dyn FnOnce() -> io::Result<()> + Send>),
    End,
}
type Input = (u64, Operation);
pub struct Duplex {
    input: Option<SyncSender<Input>>,
    consumed: Receiver<Result<u64, Fault>>,
    output: Receiver<Result<Packet, Fault>>,
    pending: Option<Packet>,
    inbound: Credit,
    outbound: Credit,
    total: usize,
}

fn reader(mut source: impl Read, stream: Stream, tx: SyncSender<Result<Packet, Fault>>) {
    let mut total = 0;
    let mut line = 0;
    let mut previous_cr = false;
    let mut buf = [0u8; 8192];
    loop {
        let size = match source.read(&mut buf) {
            Ok(0) => {
                if stream == Stream::Stdout && line != 0 {
                    if line > 512 * 1024 {
                        let _ = tx.send(Err(Fault::LineLimit));
                    } else if total == LIMIT {
                        let _ = tx.send(Err(Fault::OutputLimit(stream)));
                    }
                }
                break;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = tx.send(Err(Fault::Broken));
                break;
            }
        };
        if stream == Stream::Stderr {
            total += size
        } else {
            for &byte in &buf[..size] {
                if byte == b'\n' {
                    if previous_cr {
                        total -= 1;
                    }
                    line = 0;
                } else {
                    line += 1;
                }
                previous_cr = byte == b'\r';
                total += 1;
                if line > 512 * 1024 + usize::from(previous_cr) {
                    let _ = tx.send(Err(Fault::LineLimit));
                    return;
                }
            }
        }
        if total > LIMIT {
            let _ = tx.send(Err(Fault::OutputLimit(stream)));
            break;
        }
        if tx
            .send(Ok(Packet {
                stream,
                data: buf[..size].to_vec(),
            }))
            .is_err()
        {
            break;
        }
    }
}

impl Duplex {
    pub fn connect(
        mut writer: impl Write + Send + 'static,
        stdout: impl Read + Send + 'static,
        stderr: impl Read + Send + 'static,
    ) -> io::Result<Self> {
        let (input, rx) = sync_channel::<Input>(MAX_FRAMES);
        let (ack, consumed) = sync_channel(MAX_FRAMES);
        let (out, output) = sync_channel(2);
        let err = out.clone();
        thread::Builder::new().spawn(move || reader(stdout, Stream::Stdout, out))?;
        thread::Builder::new().spawn(move || reader(stderr, Stream::Stderr, err))?;
        thread::Builder::new().spawn(move || {
            while let Ok((seq, data)) = rx.recv() {
                let written = match data {
                    Operation::End => {
                        drop(writer);
                        let _ = ack.send(Ok(seq));
                        return;
                    }
                    Operation::Data(data) => writer.write_all(&data).and_then(|()| writer.flush()),
                    Operation::Resize(change) => change(),
                };
                if written.is_err() {
                    let _ = ack.send(Err(Fault::Broken));
                    return;
                }
                if ack.send(Ok(seq)).is_err() {
                    return;
                }
            }
        })?;
        Ok(Self {
            input: Some(input),
            consumed,
            output,
            pending: None,
            inbound: Credit::default(),
            outbound: Credit::default(),
            total: 0,
        })
    }
    pub fn push(&mut self, seq: u64, payload: Option<&str>, now: Instant) -> Result<(), Fault> {
        if seq != self.inbound.sent || self.input.is_none() {
            return Err(Fault::State);
        }
        let data = if let Some(text) = payload {
            if text.len() > MAX_CHUNK.div_ceil(3) * 4 {
                return Err(Fault::TooLarge);
            }
            let bytes = STANDARD.decode(text).map_err(|_| Fault::Invalid)?;
            if bytes.is_empty() {
                return Err(Fault::Invalid);
            }
            if bytes.len() > MAX_CHUNK {
                return Err(Fault::TooLarge);
            }
            Some(bytes)
        } else {
            None
        };
        self.enqueue(seq, data.map_or(Operation::End, Operation::Data), now)
    }
    pub fn resize(
        &mut self,
        seq: u64,
        change: impl FnOnce() -> io::Result<()> + Send + 'static,
        now: Instant,
    ) -> Result<(), Fault> {
        self.enqueue(seq, Operation::Resize(Box::new(change)), now)
    }
    fn enqueue(&mut self, seq: u64, data: Operation, now: Instant) -> Result<(), Fault> {
        if seq != self.inbound.sent || self.input.is_none() {
            return Err(Fault::State);
        }
        let end = matches!(data, Operation::End);
        let len = if let Operation::Data(bytes) = &data {
            bytes.len()
        } else {
            0
        };
        if !self.inbound.permits(len) {
            return Err(Fault::State);
        }
        if self.total + len > LIMIT {
            return Err(Fault::InputLimit);
        }
        self.input
            .as_ref()
            .unwrap()
            .try_send((seq, data))
            .map_err(|_| Fault::Broken)?;
        self.inbound.charge(len, now)?;
        self.total += len;
        if end {
            self.input.take();
        }
        Ok(())
    }
    pub fn acknowledge(&mut self, seq: u64, now: Instant) -> Result<bool, Fault> {
        self.outbound.ack(seq, now)
    }
    /// Poll only when the caller has reserved a slot to deliver the returned event.
    pub fn next_event(&mut self, now: Instant) -> Result<Option<Event>, Fault> {
        if let Ok(result) = self.consumed.try_recv() {
            let seq = result?;
            self.inbound.ack(seq, now)?;
            return Ok(Some(Event::Ack(seq)));
        }
        if self.outbound.overdue(now) || self.inbound.overdue(now) {
            return Err(Fault::Timeout);
        }
        let packet = if let Some(packet) = self.pending.take() {
            packet
        } else {
            match self.output.try_recv() {
                Ok(packet) => packet?,
                Err(TryRecvError::Empty) => return Ok(None),
                Err(TryRecvError::Disconnected) => {
                    return Ok((self.outbound.outstanding.is_empty()
                        && self.inbound.outstanding.is_empty())
                    .then_some(Event::Drained));
                }
            }
        };
        if !self.outbound.permits(packet.data.len()) {
            self.pending = Some(packet);
            return Ok(None);
        }
        let seq = self.outbound.charge(packet.data.len(), now)?;
        Ok(Some(Event::Output {
            stream: packet.stream,
            seq,
            data: STANDARD.encode(packet.data),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dangling_cr_counts_at_eof() {
        let (tx, rx) = sync_channel(70);
        let mut bytes = vec![b'x'; 512 * 1024];
        bytes.push(b'\r');
        reader(bytes.as_slice(), Stream::Stdout, tx);
        assert!(matches!(rx.into_iter().last(), Some(Err(Fault::LineLimit))));
        bytes.push(b'\n');
        let (tx, rx) = sync_channel(70);
        reader(bytes.as_slice(), Stream::Stdout, tx);
        assert!(rx.into_iter().all(|r| r.is_ok()));
    }
    #[test]
    fn accumulated_output_identifies_the_stream() {
        for stream in [Stream::Stdout, Stream::Stderr] {
            let (tx, rx) = sync_channel(4);
            let producer =
                thread::spawn(move || reader(io::repeat(b'\n').take(LIMIT as u64 + 1), stream, tx));
            assert!(
                matches!(rx.into_iter().last(), Some(Err(Fault::OutputLimit(s))) if s == stream)
            );
            producer.join().unwrap();
        }
    }
    #[test]
    fn exact_credit_and_deadline() {
        let t = Instant::now();
        let mut window = Credit::default();
        for i in 0..4 {
            assert_eq!(window.charge(MAX_CHUNK, t), Ok(i));
        }
        assert_eq!(window.charge(1, t), Err(Fault::State));
        assert_eq!(window.ack(4, t), Err(Fault::Invalid));
        assert_eq!(window.ack(0, t), Ok(true));
        assert_eq!(window.ack(0, t + Duration::from_secs(9)), Ok(false));
        assert!(!window.overdue(t + Duration::from_secs(29)));
        assert!(window.overdue(t + Duration::from_secs(30)));
        assert_eq!(window.bytes, 3 * MAX_CHUNK);
        assert_eq!(window.ack(3, t), Ok(true));
        assert!(!window.overdue(t + TIMEOUT));
        for _ in 0..16 {
            window.charge(1, t).unwrap();
        }
        assert_eq!(window.charge(0, t), Err(Fault::State));
    }
    #[test]
    fn invalid_input_never_consumes_a_sequence() {
        let t = Instant::now();
        let mut io = Duplex::connect(io::sink(), io::empty(), io::empty()).unwrap();
        assert_eq!(io.push(1, None, t), Err(Fault::State));
        assert_eq!(io.push(0, Some("!"), t), Err(Fault::Invalid));
        assert_eq!(io.push(0, Some(""), t), Err(Fault::Invalid));
        assert_eq!(
            io.push(0, Some(&STANDARD.encode(vec![0; MAX_CHUNK + 1])), t),
            Err(Fault::TooLarge)
        );
        io.push(0, Some(&STANDARD.encode(vec![1; MAX_CHUNK])), t)
            .unwrap();
        io.push(1, None, t).unwrap();
        assert_eq!(io.push(2, None, t), Err(Fault::State));
        let mut acks = vec![];
        loop {
            assert!(t.elapsed() < Duration::from_secs(2));
            match io.next_event(Instant::now()).unwrap() {
                Some(Event::Ack(seq)) => acks.push(seq),
                Some(Event::Drained) => break,
                None => thread::yield_now(),
                _ => panic!(),
            }
        }
        assert_eq!(acks, [0, 1]);
    }
}
