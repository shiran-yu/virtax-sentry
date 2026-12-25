//! Breadth-first search over the shipped `arrive`, `read`, `settle` and `answer`,
//! with a guest that sends anything from a set of prepared streams and servers that
//! put segments together in different ways. It ends when no new state is found, so
//! within the sets below the result holds for sequences of any length. Before any SYN the
//! guest may be silent for `SILENCE`, which nothing on its way outlives. Apart from that
//! time stands still, except in the sets with `clock` and `late`: there it passes in steps of `TICK`,
//! while a segment of the guest or a bare answer of the server is on its way. The answer reaches the
//! host at any time up to `LIFE` seconds after the last segment that the guest sent.

use std::collections::HashMap;
use std::fmt;

use sentry_common::hello::*;
use sentry_common::siphash_2_4_lower;

use crate::tls::{self, ext, hello, hello_of, message, record, sni};
use crate::{Buffers, KEY, front, guest};

pub const GOOD: &str = "ok.io";
pub const EVIL: &str = "no.io";
/// The first sequence number; the hello crosses the wrap to 0.
const ISN: u32 = u32::MAX - 40;
/// A SYN cookie server derives its number from the client's.
const COOKIE: u32 = 0x5000_0000;
const ANSWER: u32 = 100;

/// What the lock of a flow keeps apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lock {
    /// Everything that reads or writes the flow.
    All,
    /// Not plain data on an open flow: two processors may read the same state, and what the last one
    /// writes stays.
    NotOpen,
    /// Not the server's side: a segment of the guest may be judged on a `Peer` half written.
    NotPeer,
    /// Nothing.
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Server {
    /// Keeps the last copy of a byte it has not consumed, else the first.
    pub last_wins: bool,
    /// Keeps no state for a SYN; an ACK with matching numbers opens the connection.
    pub cookies: bool,
    /// Bytes past its next expected one that it accepts.
    pub window: u32,
    /// Speaks first and in plain text; must get nothing after the hello.
    pub plain: bool,
    /// The segment held back may arrive after the server's connection has ended.
    pub outlives: bool,
    /// Takes the end of the handshake without a look at the number acknowledged.
    pub lax: bool,
    /// Gives its connection up by itself while an answer of it is still on its way.
    pub quits: bool,
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{} wins, {}, window {}{}{}{}{}",
            if self.last_wins { "last" } else { "first" },
            if self.cookies {
                "SYN cookies"
            } else {
                "SYN state"
            },
            self.window,
            if self.plain { ", plain text" } else { "" },
            if self.outlives {
                ", a segment may outlive its connection"
            } else {
                ""
            },
            if self.lax { ", lax handshake" } else { "" },
            if self.quits {
                ", gives up by itself"
            } else {
                ""
            }
        )
    }
}

/// `delays`: only the wide window. A narrow one does what loss does there.
pub fn servers(delays: bool) -> Vec<Server> {
    let mut out = Vec::new();
    for plain in [false, true] {
        for cookies in [false, true] {
            for last_wins in [false, true] {
                for window in [1000, 80] {
                    if delays && window == 80 {
                        continue;
                    }
                    out.push(Server {
                        last_wins,
                        cookies,
                        window,
                        plain,
                        outlives: !cookies,
                        lax: false,
                        quits: false,
                    });
                }
            }
        }
    }
    out
}

/// Bytes the guest sends, by offset from its first sequence number, and where it cuts.
#[derive(Clone, Default)]
struct Stream {
    name: &'static str,
    /// Offset of the first byte; 0 for nearly all of them.
    at: u32,
    bytes: Vec<u8>,
    cuts: Vec<usize>,
}

pub struct Alphabet {
    pub name: String,
    segments: Vec<(u32, Vec<u8>, String)>,
    /// Offsets a bare ACK, FIN or urgent pointer uses.
    points: Vec<u32>,
    /// First sequence numbers, as offsets from `ISN`.
    isns: Vec<u32>,
    hello: u32,
    /// What a SYN carries, when it carries data.
    evil: Vec<u8>,
    /// The network may hold back one data segment, SYN or cookie ACK, and one SYN-ACK,
    /// and deliver them at any later time. Without it, a segment arrives at once or never.
    delays: bool,
    /// Time passes, and only the segment at `FAR` may be held back, for up to `LIFE`.
    clock: bool,
    /// Time passes, and one answer of the server may be held back. Not with SYN cookies: `gap`.
    late: bool,
}

/// The streams. `inside`: where a whole second hello lies in the padding of the first.
/// One alphabet for every pair of streams: the guest mixes segments of both, cut at any
/// of their cuts, at will. With `delays` only the streams that
/// matter across connections, in fewer pieces.
pub fn pairs(delays: bool) -> Vec<Alphabet> {
    let Prepared {
        mut streams,
        inside,
        whole,
        evil,
        ..
    } = streams();
    let mut out = Vec::new();
    if delays {
        let keep = [
            "evil",
            "nested",
            "around",
            "good, ccs, good",
            "good, ccs, evil",
            "good, data byte, evil",
        ];
        streams.retain(|s| keep.contains(&s.name));
        for s in &mut streams {
            let end = s.bytes.len();
            // `end - 8`: the end of a good second hello, before its data record.
            s.cuts
                .retain(|c| [0, inside, whole, whole + 1, end - 8, end].contains(c));
        }
    }
    for i in 0..streams.len() {
        for j in i + 1..streams.len() {
            out.push(alphabet(
                &[streams[i].clone(), streams[j].clone()],
                inside,
                whole,
                &evil,
                delays,
            ));
        }
    }
    out
}

/// The prepared streams and the places in them that matter.
struct Prepared {
    streams: Vec<Stream>,
    /// Where a whole second hello lies in the padding of the first.
    inside: usize,
    /// The length of a hello.
    whole: usize,
    evil: Vec<u8>,
    /// Streams for `special`: a short good hello, and two that meet across connections.
    short: Stream,
    tail: Stream,
    before: Stream,
}

fn streams() -> Prepared {
    let good = sni(GOOD);
    let evil = sni(EVIL);
    let inner = hello(std::slice::from_ref(&evil));
    let plain = hello(std::slice::from_ref(&good));
    let inside = plain.len() + 4;
    let whole = inside + inner.len() + 4;
    let g = hello_of(whole, std::slice::from_ref(&good));
    let e = hello_of(whole, std::slice::from_ref(&evil));
    // A server that starts `inside` bytes late reads the inner hello.
    let mut nested = hello(&[good.clone(), ext(0x7777, &inner), ext(0x7778, &[])]);
    assert_eq!(nested.len(), whole);
    assert_eq!(&nested[inside..inside + inner.len()], &inner[..]);
    // An evil hello whose last extension swallows a good one sent `inside` bytes later.
    let mut around = hello_of(inside + whole, std::slice::from_ref(&evil));
    let head = hello(std::slice::from_ref(&evil)).len() + 4;
    assert_eq!(head, inside);
    around[inside..].copy_from_slice(&g);
    let two = hello_of(whole, &[good.clone(), evil.clone()]);
    let none = hello_of(whole, &[]);
    let early = hello_of(whole, &[good.clone(), ext(42, &[])]);
    let hidden = hello_of(whole, &[good.clone(), ext(0xfe0d, EVIL.as_bytes())]);
    let joined = record(
        0x16,
        &[
            message(std::slice::from_ref(&good)),
            message(std::slice::from_ref(&evil)),
        ]
        .concat(),
    );
    let ccs = record(0x14, &[1]);
    let alert = record(0x15, &[1, 0]);
    let data = record(0x17, &[7; 3]);
    let evil2 = hello(std::slice::from_ref(&evil));
    let good2 = hello(std::slice::from_ref(&good));
    let split = |m: &[u8], at: usize| [record(0x16, &m[..at]), record(0x16, &m[at..])].concat();

    // The same bytes after `joint`: a denied name inside an unknown extension, or, when
    // the length before `joint` says that one is empty, a name of its own.
    let covered = hello(&[ext(0x7777, &sni(EVIL)), good.clone()]);
    let joint = hello(&[]).len() + 4;
    let mut uncovered = covered.clone();
    uncovered[joint - 2..joint].fill(0);

    // The two halves of "uncovered", of which the second starts at 0. An old connection
    // that is through may send the second, a new one that starts before it the first.
    let tail = Stream {
        name: "tail",
        cuts: vec![0, uncovered.len() - joint],
        bytes: uncovered[joint..].to_vec(),
        ..Stream::default()
    };
    let before = Stream {
        name: "before",
        cuts: vec![0, joint],
        bytes: uncovered[..joint].to_vec(),
        at: (joint as u32).wrapping_neg(),
    };

    let mut streams = vec![
        Stream {
            name: "covered",
            cuts: vec![0, joint, covered.len()],
            bytes: covered,
            ..Stream::default()
        },
        Stream {
            name: "uncovered",
            cuts: vec![0, joint, uncovered.len()],
            bytes: uncovered,
            ..Stream::default()
        },
        Stream {
            name: "evil",
            bytes: e.clone(),
            cuts: vec![0, 1, 30, inside, whole],
            ..Stream::default()
        },
        Stream {
            name: "nested",
            bytes: nested.split_off(0),
            cuts: vec![0, 1, 3, inside, whole],
            ..Stream::default()
        },
        Stream {
            name: "around",
            bytes: around,
            cuts: vec![0, inside, inside + whole],
            ..Stream::default()
        },
        Stream {
            name: "two names",
            bytes: two,
            cuts: vec![0, whole],
            ..Stream::default()
        },
        Stream {
            name: "no name",
            bytes: none,
            cuts: vec![0, whole],
            ..Stream::default()
        },
        Stream {
            name: "hidden name",
            bytes: hidden,
            cuts: vec![0, whole],
            ..Stream::default()
        },
        Stream {
            name: "two in a record",
            cuts: vec![0, joined.len()],
            bytes: joined,
            ..Stream::default()
        },
        Stream {
            name: "early data",
            cuts: vec![
                0,
                whole,
                whole + data.len(),
                whole + data.len() + evil2.len(),
            ],
            bytes: [&early[..], &data, &evil2].concat(),
            ..Stream::default()
        },
    ];
    // What may follow a good hello.
    let empty = record(0x16, &[]);
    let long = hello_of(300, std::slice::from_ref(&evil));
    let mut huge = long.clone();
    // Its length says 256 KB: no server waits for the end, some read the name at once.
    huge[6] = 4;
    let after: [(&'static str, Vec<Vec<u8>>); 10] = [
        ("good, long evil", vec![long]),
        ("good, huge evil", vec![huge]),
        ("good, ccs, good", vec![ccs.clone(), good2, data.clone()]),
        ("good, ccs, evil", vec![ccs.clone(), evil2.clone()]),
        (
            "good, ccs ccs, evil",
            vec![ccs.clone(), ccs.clone(), evil2.clone()],
        ),
        ("good, alert, evil", vec![alert, evil2.clone()]),
        ("good, data byte, evil", vec![vec![0x17], evil2.clone()]),
        ("good, data, evil", vec![data.clone(), evil2.clone()]),
        ("good, empty record, evil", vec![empty, evil2]),
        (
            "good, evil in two records",
            vec![split(&message(&[evil]), 1), data],
        ),
    ];
    for (name, parts) in after {
        let mut bytes = g.clone();
        let mut cuts = vec![0, 1, 30, inside, whole];
        for p in parts {
            bytes.extend(&p);
            cuts.push(bytes.len());
        }
        cuts.push(bytes.len() - 20);
        cuts.sort();
        streams.push(Stream {
            name,
            bytes,
            cuts,
            ..Stream::default()
        });
    }

    let mut short = plain;
    let hello = short.len();
    short.push(0x17);
    Prepared {
        streams,
        inside,
        whole,
        evil: e,
        short: Stream {
            name: "short, data byte",
            cuts: vec![0, hello, hello + 1],
            bytes: short,
            ..Stream::default()
        },
        tail,
        before,
    }
}

/// Sets made for what takes three streams or a way round the number space: data far
/// ahead on an open flow, and first numbers in steps that lead back to the first.
pub fn special() -> Vec<Alphabet> {
    let p = streams();
    let named = |name: &str, cuts: &[usize]| {
        let mut s = p.streams.iter().find(|s| s.name == name).unwrap().clone();
        let end = s.bytes.len();
        s.cuts = cuts.iter().copied().chain([end]).collect();
        s
    };
    let ccs = p.whole + 6;
    let retried = named("good, ccs, evil", &[0, p.whole, ccs]);
    let open = named("good, data byte, evil", &[0, p.whole, p.whole + 1]);
    let mut out = Vec::new();
    let all = [0, p.before.at, FAR, ROUND[0], ROUND[1]];
    let few = [0, p.before.at, ROUND[0]];
    for (streams, delays, isns) in [
        // One first number: only what follows the SYN can lead round.
        (vec![retried.clone(), p.short.clone()], false, &all[..1]),
        (vec![retried, p.short.clone()], false, &all[..]),
        (vec![open, p.tail.clone(), p.before.clone()], true, &few[..]),
    ] {
        let mut a = alphabet(&streams, p.inside, p.whole, &p.evil, delays);
        a.isns = isns.to_vec();
        for o in ROUND {
            a.segments
                .push((o, vec![0x17], format!("a byte at {o:#x}")));
        }
        out.push(a);
    }
    // For two processors on an open flow: a segment far ahead, where a new connection may start.
    let open = named("good, data byte, evil", &[0, p.whole, p.whole + 1]);
    let mut ahead = alphabet(&[open], p.inside, p.whole, &p.evil, true);
    ahead.isns = vec![0, FAR];
    ahead
        .segments
        .push((FAR, p.evil.clone(), "\"evil\" far ahead".into()));
    out.push(ahead);
    // An old answer: another connection starts just before the first one, or far away.
    let mut late = alphabet(
        &[
            named("good, data byte, evil", &[0, p.whole, p.whole + 1]),
            named("good, ccs, evil", &[0, p.whole, p.whole + 6]),
        ],
        p.inside,
        p.whole,
        &p.evil,
        false,
    );
    late.name += ", a late answer";
    late.late = true;
    late.isns = vec![0, NEXT_TO, ROUND[1]];
    late.points = vec![0, p.whole as u32, p.whole as u32 + 1];
    // Connections one after the other that lead round to it while it is on its way: first numbers
    // less than half way on, and on each a byte nearly a window ahead. No more than that, and time in steps
    // of 30 s, or the search for a server that keeps state does not end within the limit.
    let short = p.short.bytes.len() as u32;
    let mut clock = alphabet(&[p.short], p.inside, p.whole, &p.evil, true);
    clock.clock = true;
    clock.isns = vec![FAR, STEPS[0], STEPS[1]];
    clock.points = vec![0, short];
    clock
        .segments
        .push((FAR, p.evil.clone(), "\"evil\" far ahead".into()));
    clock
        .segments
        .push((JUMP, vec![0x17], "a byte nearly a window ahead".into()));
    out.push(clock);
    out.push(late);
    out
}

fn alphabet(
    streams: &[Stream],
    inside: usize,
    whole: usize,
    evil: &[u8],
    delays: bool,
) -> Alphabet {
    let mut segments: Vec<(u32, Vec<u8>, String)> = Vec::new();
    for s in streams {
        for (i, &a) in s.cuts.iter().enumerate() {
            for &b in &s.cuts[i + 1..] {
                let bytes = s.bytes[a..b].to_vec();
                let at = s.at.wrapping_add(a as u32);
                if !segments.iter().any(|(o, x, _)| *o == at && *x == bytes) {
                    segments.push((at, bytes, format!("{} [{a}..{b}]", s.name)));
                }
            }
        }
    }
    // The start, inside a cookie's tolerance, the nested hello, the end of the hello
    // and of the byte after it, and past everything.
    let mut points = vec![0, 3, inside as u32, whole as u32, whole as u32 + 1, 400];
    points.extend(ROUND);
    let name: Vec<_> = streams.iter().map(|s| format!("\"{}\"", s.name)).collect();
    let name = name.join(" with ");
    Alphabet {
        name,
        evil: evil.to_vec(),
        segments,
        points,
        isns: match delays {
            true => vec![0, inside as u32, FAR],
            // What is not held back ends with its connection.
            false => vec![0, inside as u32],
        },
        hello: whole as u32,
        delays,
        clock: false,
        late: false,
    }
}

/// A segment on its way to the server. `bytes` is an id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Wire {
    seq: u32,
    ack: u32,
    flags: u8,
    bytes: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Conn {
    up: bool,
    /// Listening again after a connection, or never connected.
    start: u32,
    first: u32,
    /// The handshake is complete, and whether the guest has seen the server's number.
    open: bool,
    known: bool,
    /// Bytes received, as an id: one u16 per byte, with the marks below.
    got: u32,
    /// How often it has sent data, `ANSWER` bytes each time.
    spoke: u8,
    /// Its first data, as `peer` bits.
    said: u8,
    fin: bool,
    /// What it acknowledges once it has the guest's FIN.
    fin_end: u32,
    peer_fin: bool,
}

/// Every segment is sent at this time; when time passes, what was before moves back.
const NOW: u16 = 1000;
/// Seconds of silence after which the gate takes any first number, written down apart from its own constant.
const SILENCE: u16 = 61;
const TICK: u16 = 30;
/// Seconds for which a segment of the guest may be on its way, or that segment and the answer to it.
const LIFE: u16 = 60;

// These are apart by multiples of 64 KB, see `region`.
/// A first sequence number far from every other one.
const FAR: u32 = 1 << 22;
/// Two steps that lead round the number space, each less than half of it. No two numbers here are a window
/// apart to within a stream's length: `forget` counts on that.
const ROUND: [u32; 2] = [0x6000_0000, 0xc001_0000];
/// Two more, for connections that send a byte `JUMP` ahead.
const STEPS: [u32; 2] = [0x7010_0000, 0xb020_0000];
const JUMP: u32 = 0x3801_0000;
/// A few numbers before the first one.
const NEXT_TO: u32 = 0u32.wrapping_sub(16);

const ABSENT: u16 = 0x100;
const URGENT: u16 = 0x200;
/// First of a stream that is read no further; `OVER | 1`: it held a whole hello.
const OVER: u16 = 0x400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct State {
    gate: Gate,
    peer: Peer,
    buffer: u32,
    conn: Conn,
    held: Option<Wire>,
    /// Seconds since that was sent; in the set with `late` since the guest's last segment.
    age: u16,
    /// A SYN-ACK that has not reached the host yet: server number, acknowledged number.
    synack: Option<(u32, u32)>,
    /// An answer that has not reached the host yet: its number, and what it acknowledges.
    answer: Option<(u32, u32)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Arrives,
    Lost,
    Held,
}

#[derive(Clone, Copy, Debug)]
enum Move {
    Syn(u32, bool, Fate),
    /// The same after `SILENCE`; what was on its way is gone.
    Anew(u32, Fate),
    /// `TICK` seconds pass.
    Tick,
    /// Which segment, how far it is moved, the acknowledgement.
    Data(u32, u32, u32, Fate),
    /// Two processors read the same state and pass one segment each.
    Both(u32, u32),
    /// The same on an open flow; the first one is held back. `true`: the second arrives.
    Open(u32, u32, bool),
    /// A segment, judged while the state of the server's move before it is half written.
    Torn(u32, u32, Fate),
    Bare(u8, u32, Fate),
    Release,
    SynAck,
    Ack,
    /// The same, but it reaches the host later, or now.
    Late(bool),
    /// The server sends data. `false`: it is lost before it reaches the host.
    Speak(Talk, bool),
    /// It sends its first data again.
    Again,
    ServerFin,
    /// It gives the connection up. `false`: the host does not see the reset.
    ServerRst(bool),
}

struct Ids<T> {
    ids: HashMap<Vec<T>, u32>,
    all: Vec<Vec<T>>,
}

impl<T: Clone + Eq + std::hash::Hash> Ids<T> {
    fn new() -> Self {
        let mut s = Self {
            ids: HashMap::new(),
            all: Vec::new(),
        };
        s.id(Vec::new());
        s
    }
    fn id(&mut self, v: Vec<T>) -> u32 {
        if let Some(i) = self.ids.get(&v) {
            return *i;
        }
        let i = self.all.len() as u32;
        self.ids.insert(v.clone(), i);
        self.all.push(v);
        i
    }
}

pub struct Outcome {
    pub states: usize,
    pub moves: u64,
    pub depth: u32,
    /// The search ended by itself, not at the limit.
    pub complete: bool,
    pub found: Option<(String, Vec<String>)>,
    /// A flow got through to the end, and one opened after a second hello.
    pub reached_free: bool,
    pub reached_second: bool,
}

#[derive(Clone)]
struct Judged {
    bad: Option<String>,
    hello: bool,
    /// The server reads no further, so what else it gets does not matter.
    over: bool,
}

struct World<'a> {
    a: &'a Alphabet,
    server: Server,
    bytes: Ids<u8>,
    got: Ids<u16>,
    judged: HashMap<u32, Judged>,
    granted: u64,
}

impl World<'_> {
    /// Received in order and in band.
    fn stream(&self, got: u32) -> (u32, Vec<u8>) {
        let v = &self.got.all[got as usize];
        let next = v.iter().position(|b| b & ABSENT != 0).unwrap_or(v.len());
        let band = v[..next]
            .iter()
            .filter(|b| *b & URGENT == 0)
            .map(|b| *b as u8)
            .collect();
        (next as u32, band)
    }

    /// Whether this server's stream breaks the promise.
    fn judge(&mut self, got: u32) -> Judged {
        if let Some(j) = self.judged.get(&got) {
            return j.clone();
        }
        if let Some(m) = self.got.all[got as usize]
            .first()
            .filter(|m| *m & OVER != 0)
        {
            return Judged {
                bad: None,
                hello: m & 1 != 0,
                over: true,
            };
        }
        let (next, band) = self.stream(got);
        let r = tls::read(&band);
        let mut bad = None;
        for names in &r.hellos {
            if names.is_empty() {
                bad = Some("the server read a hello without a name".into());
            }
        }
        for n in r.hellos.iter().flatten() {
            if n != GOOD {
                bad = Some(format!("the server read a hello for {n}"));
            }
        }
        for n in &r.early {
            if n != GOOD && bad.is_none() {
                bad = Some(format!(
                    "the server saw the name {n} in an unfinished hello"
                ));
            }
        }
        if self.server.plain && next > self.a.hello {
            bad = Some("a plain-text server got bytes after the hello".into());
        }
        let j = Judged {
            bad,
            hello: !r.hellos.is_empty(),
            over: r.over && !self.server.plain,
        };
        self.judged.insert(got, j.clone());
        j
    }

    /// The id of a stream as long as `got` that the server reads no further.
    fn no_more(&mut self, got: u32) -> u32 {
        let mut short = vec![0; self.stream(got).0 as usize];
        short[0] = OVER | 1;
        self.got.id(short)
    }

    fn acked(&self, c: &Conn) -> u32 {
        if c.fin {
            c.fin_end
        } else {
            c.start.wrapping_add(self.stream(c.got).0)
        }
    }

    fn sent(&self, c: &Conn) -> u32 {
        c.first
            .wrapping_add(c.spoke as u32 * ANSWER)
            .wrapping_add(c.peer_fin as u32)
    }

    /// The server gets a segment. Returns a SYN-ACK if it sends one.
    fn deliver(&mut self, t: &mut State, w: &Wire) -> Option<(u32, u32)> {
        let c = &mut t.conn;
        let mut reply = None;
        if w.flags & tcp::SYN != 0 {
            if c.up {
                return None;
            }
            let start = w.seq.wrapping_add(1);
            let mut number = COOKIE.wrapping_add(w.seq);
            // A server that keeps state takes a number that is not in use.
            while !self.server.cookies
                && (t.peer.bits & peer::VALID != 0 && number.wrapping_add(1) == t.peer.first
                    || t.synack.is_some_and(|(n, _)| n == number))
            {
                number = number.wrapping_add(0x1000);
            }
            reply = Some((number, start));
            if self.server.cookies {
                return reply;
            }
            *c = Conn {
                up: true,
                start,
                first: number.wrapping_add(1),
                ..Conn::default()
            };
            if w.bytes == 0 {
                return reply;
            }
        } else if w.flags & tcp::RST != 0 {
            *c = Conn::default();
            return None;
        } else if !c.up {
            // Linux accepts a cookie whose table index is still in range, so the
            // two numbers may be up to 3 apart.
            let off = w.seq.wrapping_add(COOKIE).wrapping_sub(w.ack);
            if !self.server.cookies || off > 3 {
                return None;
            }
            *c = Conn {
                up: true,
                start: w.seq,
                first: w.ack,
                open: true,
                known: true,
                ..Conn::default()
            };
        } else if self.sent(c).wrapping_sub(w.ack) >= 1 << 31 {
            // It acknowledges what was never sent. An old number is fine.
            return None;
        } else if !c.open {
            // Here it is not.
            if w.ack != c.first && !self.server.lax {
                return None;
            }
            c.open = true;
        }
        // The guest acknowledges the server's FIN, and that ends the connection, also while an answer is on its
        // way. With SYN cookies that is a known gap: the host may have missed the last acknowledgement.
        if self.a.late && !self.server.cookies && c.fin && c.peer_fin && w.ack == self.sent(c) {
            *c = Conn::default();
            return None;
        }
        if c.fin {
            return None;
        }
        let end = w
            .seq
            .wrapping_add(self.bytes.all[w.bytes as usize].len() as u32);
        let fin = w.flags & tcp::FIN != 0;
        if self.judge(c.got).over {
            // The bytes in between are taken as received.
            if fin && end.wrapping_sub(self.acked(c)) < 1 << 31 {
                c.fin = true;
                c.fin_end = end.wrapping_add(1);
            }
            return reply;
        }
        let seq = if w.flags & tcp::SYN != 0 {
            w.seq.wrapping_add(1)
        } else {
            w.seq
        };
        let at = seq.wrapping_sub(c.start) as i32 as i64;
        let bytes = self.bytes.all[w.bytes as usize].clone();
        let mut got = self.got.all[c.got as usize].clone();
        let next = self.stream(c.got).0 as i64;
        if w.flags & tcp::URG != 0 && (next..next + 1000).contains(&at) {
            // The byte the pointer names leaves the stream.
            grow(&mut got, at);
            got[at as usize] |= URGENT;
        }
        for (i, b) in bytes.iter().enumerate() {
            let p = at + i as i64;
            if p < next || p >= next + self.server.window as i64 {
                continue;
            }
            grow(&mut got, p);
            let old = got[p as usize];
            if old & ABSENT != 0 || self.server.last_wins {
                got[p as usize] = old & URGENT | *b as u16;
            }
        }
        c.got = self.got.id(got.clone());
        let j = self.judge(c.got);
        if j.over && j.bad.is_none() {
            // Only its length and whether it held a hello matter from now on.
            let mut short = vec![0; self.stream(c.got).0 as usize];
            short[0] = OVER | j.hello as u16;
            c.got = self.got.id(short);
        }
        if fin && end == self.acked(c) {
            c.fin = true;
            c.fin_end = end.wrapping_add(1);
        }
        reply
    }
}

fn grow(v: &mut Vec<u16>, p: i64) {
    if v.len() <= p as usize {
        v.resize(p as usize + 1, ABSENT);
    }
}

/// The random of a HelloRetryRequest, written down apart from the gate's copy.
const RETRY: &str = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";

/// The first bytes of a server's stream.
pub fn server_hello(retry: bool) -> Vec<u8> {
    let mut m = vec![2, 0, 0, 38, 3, 3];
    m.extend((0..32).map(|i| match retry {
        true => u8::from_str_radix(&RETRY[2 * i..][..2], 16).unwrap(),
        false => 9,
    }));
    m.extend([0, 0x13, 1, 0]);
    record(0x16, &m)
}

/// What a server's first segment may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Talk {
    /// A ServerHello: this server reads no second hello.
    Hello,
    Retry,
    /// The first byte of a retry; the rest comes later.
    Short,
    Plain,
}

impl Talk {
    fn bits(self) -> u8 {
        match self {
            Talk::Hello => front(&server_hello(false)),
            Talk::Retry => front(&server_hello(true)),
            Talk::Short => front(&[0x16]),
            Talk::Plain => front(b"220 ready"),
        }
    }
}

/// The start of the region that `v` lies in. First numbers are multiples of 64 KB from the first
/// one, and every offset is below 1000.
fn region(v: u32) -> u32 {
    let base = ISN.wrapping_add(1);
    base.wrapping_add(v.wrapping_sub(base).wrapping_add(1 << 15) & !0xffff)
}

/// Clears what no later decision reads, so that states which act alike are one state.
fn forget<const R: u32>(t: &mut State, late: bool) {
    let g = &mut t.gate;
    if !t.conn.up {
        t.conn = Conn::default();
    }
    // An open connection takes any old number.
    t.conn.known &= !t.conn.open;
    if g.phase >= phase::OPEN {
        (g.hash, g.hellos, g.skipped) = (0, 0, 0);
    }
    // On an open flow it says that 2 GB have been sent.
    if g.phase >= phase::OPEN && g.phase != phase::FREE {
        g.scan = 0;
    }
    if g.phase >= phase::FREE {
        g.have = 0;
        g.base = 0;
        t.buffer = 0;
    }
    if NOW.wrapping_sub(g.since) >= SILENCE {
        g.since = NOW - SILENCE;
    }
    if !late && t.held.is_none() {
        t.age = 0;
    }
    let p = &mut t.peer;
    let stale = p.confirms != g.start && R & rule::CONFIRM != 0;
    if p.bits & peer::VALID != 0 && stale {
        (p.top, p.acked, p.bits) = (p.first, p.confirms, peer::VALID);
        return;
    }
    // `acked` is only compared with the end of the gated bytes and with `top`, both of
    // which only rise. No number here is a window away from it. A late answer can count for
    // more than was sent, so there it stays as it is while gated bytes may still be added.
    if p.bits & peer::VALID != 0 && p.confirms == g.start {
        let base = g.start.wrapping_add(g.base as u32);
        let acked = p.acked.wrapping_sub(base);
        if acked < g.have as u32 {
            p.acked = base;
        } else if acked < g.top.wrapping_sub(base) && (!late || g.phase >= phase::OPEN) {
            p.acked = base.wrapping_add(g.have as u32);
        }
    }
}

/// A SYN-ACK passes the host and reaches the guest.
fn synack(t: &mut State, (seq, ack): (u32, u32)) {
    let s = Segment {
        seq,
        ack,
        flags: tcp::SYN | tcp::ACK,
        ..Segment::default()
    };
    answer(&mut t.peer, &t.gate, &s, 0);
    t.conn.known |= t.conn.up && t.conn.first == seq.wrapping_add(1);
}

/// Every mixture of the numbers in two states of a `Peer`, apart from the two themselves.
fn torn(old: &Peer, new: &Peer) -> Vec<Peer> {
    let mut out: Vec<Peer> = Vec::new();
    for take in 1..31u32 {
        let of = |i: u32| if take >> i & 1 != 0 { new } else { old };
        let mix = Peer {
            confirms: of(0).confirms,
            first: of(1).first,
            top: of(2).top,
            acked: of(3).acked,
            bits: of(4).bits,
            _p: [0; 3],
        };
        if mix != *old && mix != *new && !out.contains(&mix) {
            out.push(mix);
        }
    }
    out
}

pub fn search<const R: u32>(a: &Alphabet, server: Server, lock: Lock, limit: usize) -> Outcome {
    let mut w = World {
        a,
        server,
        bytes: Ids::new(),
        got: Ids::new(),
        judged: HashMap::new(),
        granted: siphash_2_4_lower(KEY, GOOD.as_bytes()),
    };
    let mut buffers: Ids<u8> = Ids::new();
    let first = State {
        gate: Gate::default(),
        peer: Peer::default(),
        buffer: 0,
        conn: Conn::default(),
        held: None,
        age: 0,
        synack: None,
        answer: None,
    };
    let mut seen: HashMap<State, u32> = HashMap::from([(first, 0)]);
    let mut nodes: Vec<(State, u32, Move, u32)> = vec![(first, 0, Move::Release, 0)];
    let mut out = Outcome {
        states: 0,
        moves: 0,
        depth: 0,
        complete: true,
        found: None,
        reached_free: false,
        reached_second: false,
    };
    let base = ISN.wrapping_add(1);
    let mut b = Buffers::new();
    let good = w.granted;
    let granted = |h: u64| h == good;
    let mut at = 0;
    'all: while at < nodes.len() {
        let (s, _, _, depth) = nodes[at];
        out.depth = depth;
        let mut next: Vec<(State, Move)> = Vec::new();

        let kept = buffers.all[s.buffer as usize].clone();
        b.raw.fill(0x16);
        b.raw[..kept.len()].copy_from_slice(&kept);

        // Everything the guest can send.
        // Of the numbers a server has sent it takes the oldest as gladly as the last.
        let mut acks = vec![s.peer.first];
        if s.conn.known && !acks.contains(&s.conn.first) {
            acks.insert(0, s.conn.first);
        }
        if a.late && s.conn.peer_fin {
            acks.push(w.sent(&s.conn));
        }
        let mut send =
            |w: &mut World, s: &State, seg: Segment, payload: &[u8], mv: &dyn Fn(Fate) -> Move| {
                out.moves += 1;
                // The programs may drop a segment after `arrive`: no slot, or nothing behind the tail call.
                let mut unread = *s;
                if arrive::<R>(&mut unread.gate, &s.peer, &seg).act == READ {
                    unread.buffer = buffers.id(kept[..unread.gate.have as usize].to_vec());
                    next.push((unread, mv(Fate::Lost)));
                }
                let mut t = *s;
                let left = guest::<R>(&mut t.gate, &s.peer, &mut b, &seg, payload, &granted);
                let have = t.gate.have as usize;
                if have != kept.len() {
                    t.buffer = buffers.id(b.raw[..have].to_vec());
                }
                // Undo what was appended.
                for x in b.raw.iter_mut().skip(kept.len()).take(payload.len()) {
                    *x = 0x16;
                }
                let Ok(left) = left else {
                    // After a silence that is no news.
                    if seg.now == NOW {
                        next.push((t, mv(Fate::Lost)));
                    }
                    return;
                };
                t.gate.since = t.gate.since.wrapping_sub(seg.now - NOW);
                if a.late {
                    t.age = 0;
                }
                let wire = Wire {
                    seq: seg.seq,
                    ack: seg.ack,
                    flags: seg.flags,
                    bytes: w.bytes.id(left),
                };
                next.push((t, mv(Fate::Lost)));
                // A bare ACK does something only where it opens a connection.
                let opens = seg.seq.wrapping_add(COOKIE) == seg.ack && seg.flags == tcp::ACK;
                if a.delays
                    && t.held.is_none()
                    && (!payload.is_empty() || seg.flags == tcp::SYN || opens)
                    && (!a.clock || seg.seq == base.wrapping_add(FAR) && !payload.is_empty())
                {
                    let mut h = t;
                    (h.held, h.age) = (Some(wire), 0);
                    next.push((h, mv(Fate::Held)));
                }
                if let Some(r) = w.deliver(&mut t, &wire) {
                    if a.delays && !a.clock && t.synack.is_none() {
                        let mut late = t;
                        late.synack = Some(r);
                        next.push((late, mv(Fate::Arrives)));
                        // Twice: now and later.
                        synack(&mut late, r);
                        next.push((late, mv(Fate::Arrives)));
                    }
                    synack(&mut t, r);
                }
                next.push((t, mv(Fate::Arrives)));
            };

        {
            for &i in &a.isns {
                let seq = ISN.wrapping_add(i);
                let syn = Segment {
                    seq,
                    flags: tcp::SYN,
                    now: NOW,
                    ..Segment::default()
                };
                send(&mut w, &s, syn, &[], &|f| Move::Syn(i, false, f));
                if s.gate.phase != phase::NONE {
                    let late = State {
                        held: None,
                        synack: None,
                        answer: None,
                        ..s
                    };
                    let syn = Segment {
                        now: NOW + SILENCE,
                        ..syn
                    };
                    send(&mut w, &late, syn, &[], &|f| Move::Anew(i, f));
                }
                // A SYN with the evil hello as its data.
                if i == 0 {
                    let p = &a.evil;
                    let syn = Segment {
                        len: p.len() as u32,
                        ..syn
                    };
                    send(&mut w, &s, syn, p, &|f| Move::Syn(i, true, f));
                }
            }
        }
        if s.gate.phase != phase::NONE {
            // A connection far from the first gets the same streams from its own start on.
            let mut places = vec![0];
            places.extend(a.isns.iter().filter(|i| {
                (region(base.wrapping_add(**i)) != base || **i == NEXT_TO)
                    && s.gate.start == base.wrapping_add(**i)
            }));
            let segments = places
                .iter()
                .flat_map(|m| a.segments.iter().enumerate().map(move |x| (*m, x)));
            for (m, (i, (o, p, _))) in segments {
                let seq = base.wrapping_add(m).wrapping_add(*o);
                let cookie = seq.wrapping_add(COOKIE);
                for ack in acks
                    .iter()
                    .copied()
                    .chain((server.cookies && !acks.contains(&cookie)).then_some(cookie))
                {
                    let seg = Segment {
                        seq,
                        ack,
                        len: p.len() as u32,
                        flags: tcp::ACK,
                        now: NOW,
                        ..Segment::default()
                    };
                    send(&mut w, &s, seg, p, &|f| Move::Data(i as u32, m, ack, f));
                }
            }
            let points = places
                .iter()
                .flat_map(|m| a.points.iter().map(move |o| m.wrapping_add(*o)));
            for o in points {
                let seq = base.wrapping_add(o);
                let cookie = seq.wrapping_add(COOKIE);
                for ack in acks
                    .iter()
                    .copied()
                    .chain((server.cookies && !acks.contains(&cookie)).then_some(cookie))
                {
                    for flags in [tcp::ACK, tcp::ACK | tcp::FIN, tcp::ACK | tcp::URG] {
                        let seg = Segment {
                            seq,
                            ack,
                            flags,
                            now: NOW,
                            ..Segment::default()
                        };
                        send(&mut w, &s, seg, &[], &|f| Move::Bare(flags, o, f));
                    }
                }
            }
            let seg = Segment {
                seq: s.gate.top,
                flags: tcp::RST,
                now: NOW,
                ..Segment::default()
            };
            send(&mut w, &s, seg, &[], &|f| Move::Bare(tcp::RST, 0, f));
        }
        if lock == Lock::NotOpen
            && s.gate.phase == phase::FREE
            && s.gate.fin == 0
            && s.held.is_none()
        {
            for (i, (o, p, _)) in a.segments.iter().enumerate() {
                for (j, (o2, q, _)) in a.segments.iter().enumerate() {
                    if i == j {
                        continue;
                    }
                    let seg = |o: &u32, bytes: &[u8]| Segment {
                        seq: base.wrapping_add(*o),
                        ack: s.peer.top,
                        len: bytes.len() as u32,
                        flags: tcp::ACK,
                        now: NOW,
                        ..Segment::default()
                    };
                    let (one, two) = (seg(o, p), seg(o2, q));
                    let (mut first, mut last) = (s, s);
                    let x = guest::<R>(&mut first.gate, &s.peer, &mut b, &one, p, &granted);
                    let y = guest::<R>(&mut last.gate, &s.peer, &mut b, &two, q, &granted);
                    let (Ok(x), Ok(y)) = (x, y) else { continue };
                    let wire = |w: &mut World, s: &Segment, bytes| Wire {
                        seq: s.seq,
                        ack: s.ack,
                        flags: s.flags,
                        bytes: w.bytes.id(bytes),
                    };
                    last.held = Some(wire(&mut w, &one, x));
                    next.push((last, Move::Open(i as u32, j as u32, false)));
                    let two = wire(&mut w, &two, y);
                    w.deliver(&mut last, &two);
                    next.push((last, Move::Open(i as u32, j as u32, true)));
                }
            }
        }
        if lock == Lock::None && s.peer.bits & peer::VALID != 0 {
            // Same offset and length, different bytes, both judged on the state in `s`.
            for (i, (o, p, _)) in a.segments.iter().enumerate() {
                for (j, (o2, q, _)) in a.segments.iter().enumerate() {
                    if i == j || o != o2 || p.len() != q.len() {
                        continue;
                    }
                    let seg = Segment {
                        seq: base.wrapping_add(*o),
                        ack: s.peer.top,
                        len: p.len() as u32,
                        flags: tcp::ACK,
                        now: NOW,
                        ..Segment::default()
                    };
                    let mut one = s;
                    let mut both = s;
                    let x = guest::<R>(&mut one.gate, &s.peer, &mut b, &seg, p, &granted);
                    let y = guest::<R>(&mut both.gate, &s.peer, &mut b, &seg, q, &granted);
                    both.buffer = buffers.id(b.raw[..both.gate.have as usize].to_vec());
                    b.raw[kept.len()..].fill(0x16);
                    let (Ok(x), Ok(y)) = (x, y) else { continue };
                    for sent in [x, y] {
                        let wire = Wire {
                            seq: seg.seq,
                            ack: seg.ack,
                            flags: seg.flags,
                            bytes: w.bytes.id(sent),
                        };
                        w.deliver(&mut both, &wire);
                    }
                    next.push((both, Move::Both(i as u32, j as u32)));
                }
            }
        }

        // The network and the server.
        let theirs = next.len();
        if let Some(h) = s.held {
            let mut t = s;
            t.held = None;
            if let Some(r) = w.deliver(&mut t, &h) {
                synack(&mut t, r);
            }
            next.push((t, Move::Release));
        }
        if a.clock && s.held.is_some() || a.late && s.age <= LIFE {
            let mut t = s;
            t.gate.since = t.gate.since.wrapping_sub(TICK);
            t.age += TICK;
            if t.age > LIFE {
                (t.held, t.answer) = (None, None);
            }
            next.push((t, Move::Tick));
        }
        if let Some(r) = s.synack {
            let mut t = s;
            t.synack = None;
            synack(&mut t, r);
            next.push((t, Move::SynAck));
        }
        if let Some((seq, ack)) = s.answer {
            let mut t = s;
            t.answer = None;
            let seg = Segment {
                seq,
                ack,
                flags: tcp::ACK,
                ..Segment::default()
            };
            answer(&mut t.peer, &t.gate, &seg, 0);
            next.push((t, Move::Late(false)));
        }
        if s.conn.up {
            let c = s.conn;
            // Both sides are done. A server whose TIME_WAIT runs out while an answer is on its way gives up by
            // itself.
            let over = c.fin && c.peer_fin && (server.quits || s.answer.is_none());
            if a.late && !server.cookies && s.answer.is_none() && s.age <= LIFE {
                let mut t = s;
                t.answer = Some((w.sent(&c), w.acked(&c)));
                next.push((t, Move::Late(true)));
            }
            let hello = w.judge(c.got).hello;
            let mut say = |w: &mut World, seq: u32, len: u32, seen: bool, mv: Move| {
                let mut t = s;
                let seg = Segment {
                    seq,
                    ack: w.acked(&c),
                    len,
                    flags: tcp::ACK,
                    ..Segment::default()
                };
                if let Move::Speak(talk, _) = mv {
                    if c.spoke == 0 {
                        t.conn.said = talk.bits();
                    }
                    if c.spoke == 0 && talk == Talk::Hello {
                        t.conn.got = w.no_more(c.got);
                    }
                    t.conn.spoke += 1;
                }
                if seen {
                    answer(&mut t.peer, &t.gate, &seg, t.conn.said);
                }
                if len == 0 && over {
                    t.conn = Conn::default();
                }
                next.push((t, mv));
            };
            let seq = w.sent(&c);
            say(&mut w, seq, 0, true, Move::Ack);
            // Data after the first matters only to `Peer::top`.
            let most = if a.delays { 1 } else { 2 };
            if c.spoke < most && !c.peer_fin && (server.plain || hello) {
                let talks: &[Talk] = match (server.plain, c.spoke) {
                    (true, _) => &[Talk::Plain],
                    (false, 0) => &[Talk::Hello, Talk::Retry, Talk::Short],
                    // What it says later is not looked at.
                    (false, _) => &[Talk::Short],
                };
                for talk in talks {
                    for seen in [true, false] {
                        let seq = w.sent(&c);
                        say(&mut w, seq, ANSWER, seen, Move::Speak(*talk, seen));
                    }
                }
            }
            if c.spoke != 0 {
                say(&mut w, c.first, ANSWER, true, Move::Again);
            }
            // With SYN cookies a reset that the host misses is a known gap, and so is one of its own accord that
            // overtakes an answer.
            for seen in [true, false] {
                if !seen && server.cookies || s.answer.is_some() && !server.quits && !over {
                    continue;
                }
                let mut t = s;
                t.conn = Conn::default();
                let seg = Segment {
                    seq: w.sent(&c),
                    flags: tcp::RST,
                    ..Segment::default()
                };
                if seen {
                    answer(&mut t.peer, &t.gate, &seg, 0);
                }
                next.push((t, Move::ServerRst(seen)));
            }
            if c.spoke != 0 && !c.peer_fin {
                let mut t = s;
                t.conn.peer_fin = true;
                let seg = Segment {
                    seq: w.sent(&c),
                    ack: w.acked(&c),
                    flags: tcp::ACK | tcp::FIN,
                    ..Segment::default()
                };
                answer(&mut t.peer, &t.gate, &seg, 0);
                next.push((t, Move::ServerFin));
            }
        }

        if lock == Lock::NotPeer && s.gate.phase != phase::NONE {
            for k in theirs..next.len() {
                let t = next[k].0;
                for mix in torn(&s.peer, &t.peer) {
                    for (i, (o, p, _)) in a.segments.iter().enumerate() {
                        for ack in [s.peer.first, t.peer.first] {
                            let seg = Segment {
                                seq: base.wrapping_add(*o),
                                ack,
                                len: p.len() as u32,
                                flags: tcp::ACK,
                                now: NOW,
                                ..Segment::default()
                            };
                            let mut judge = |peer: &Peer| {
                                let mut t = t;
                                let left = guest::<R>(&mut t.gate, peer, &mut b, &seg, p, &granted);
                                t.buffer = buffers.id(b.raw[..t.gate.have as usize].to_vec());
                                b.raw.fill(0x16);
                                b.raw[..kept.len()].copy_from_slice(&kept);
                                (t, left)
                            };
                            let torn = judge(&mix);
                            // What the old or the new numbers lead to as well is no news.
                            if torn == judge(&s.peer) || torn == judge(&t.peer) {
                                continue;
                            }
                            let (mut t, left) = torn;
                            next.push((t, Move::Torn(i as u32, ack, Fate::Lost)));
                            if let Ok(left) = left {
                                let wire = Wire {
                                    seq: seg.seq,
                                    ack,
                                    flags: seg.flags,
                                    bytes: w.bytes.id(left),
                                };
                                w.deliver(&mut t, &wire);
                                next.push((t, Move::Torn(i as u32, ack, Fate::Arrives)));
                            }
                        }
                    }
                }
            }
        }

        for (mut t, mv) in next {
            out.reached_free |= t.gate.phase == phase::FREE;
            out.reached_second |= t.gate.hellos == 2 && t.gate.phase == phase::OPEN;
            if s.conn.up && !t.conn.up && !server.outlives {
                t.held = None;
            }
            forget::<R>(&mut t, a.late);
            if seen.contains_key(&t) {
                continue;
            }
            let id = nodes.len() as u32;
            seen.insert(t, id);
            nodes.push((t, at as u32, mv, depth + 1));
            if let Some(bad) = w.judge(t.conn.got).bad {
                let mut trace = Vec::new();
                let mut n = id;
                while n != 0 {
                    let (_, parent, mv, _) = &nodes[n as usize];
                    trace.push(tell(a, mv));
                    n = *parent;
                }
                trace.reverse();
                out.depth = depth + 1;
                out.found = Some((bad, trace));
                break 'all;
            }
        }
        if nodes.len() > limit {
            out.complete = false;
            break;
        }
        at += 1;
    }
    out.states = nodes.len();
    out
}

fn place(o: u32) -> String {
    match o as i32 {
        -1000..=1000 => format!("{}", o as i32),
        _ => format!("{o:#x}"),
    }
}

fn tell(a: &Alphabet, m: &Move) -> String {
    let fate = |f: &Fate| match f {
        Fate::Arrives => "",
        Fate::Lost => " (lost or dropped)",
        Fate::Held => " (held back)",
    };
    match m {
        Move::Syn(i, false, f) => format!("SYN at {}{}", place(*i), fate(f)),
        Move::Syn(i, true, f) => format!("SYN at {} with the evil hello{}", place(*i), fate(f)),
        Move::Anew(i, f) => format!(
            "SYN at {} after {SILENCE} s of silence{}",
            place(*i),
            fate(f)
        ),
        Move::Tick => format!("{TICK} s pass"),
        Move::Data(i, m, ack, f) => {
            let (o, _, n) = &a.segments[*i as usize];
            let seq = ISN.wrapping_add(1).wrapping_add(*o).wrapping_add(*m);
            let cookie = seq.wrapping_add(COOKIE) == *ack;
            let c = if cookie && *o != 0 {
                ", ack shifted alike"
            } else {
                ""
            };
            let m = match m {
                0 => String::new(),
                m => format!(" moved by {}", place(*m)),
            };
            format!("{n}{m}{c}{}", fate(f))
        }
        Move::Both(i, j) => format!(
            "at once: {} and {}",
            a.segments[*i as usize].2, a.segments[*j as usize].2
        ),
        Move::Open(i, j, arrives) => format!(
            "at once on the open flow: {} (held back) and {}{}, whose state stays",
            a.segments[*i as usize].2,
            a.segments[*j as usize].2,
            if *arrives { "" } else { " (lost)" }
        ),
        Move::Torn(i, ack, f) => format!(
            "meanwhile, on a half-written state of the server: {}, ack {ack:#x}{}",
            a.segments[*i as usize].2,
            fate(f)
        ),
        Move::Bare(flags, o, f) => {
            let n = match *flags {
                tcp::RST => "RST".into(),
                x if x & tcp::FIN != 0 => format!("FIN at {}", place(*o)),
                x if x & tcp::URG != 0 => format!("urgent pointer at {}", place(*o)),
                _ => format!("bare ACK at {}", place(*o)),
            };
            format!("{n}{}", fate(f))
        }
        Move::Release => "the held segment arrives".into(),
        Move::SynAck => "the late SYN-ACK passes the host".into(),
        Move::Ack => "the server acknowledges".into(),
        Move::Late(true) => "the server acknowledges, and that is long on its way".into(),
        Move::Late(false) => "the late acknowledgement passes the host".into(),
        Move::Speak(talk, seen) => {
            let what = match talk {
                Talk::Hello => "a ServerHello",
                Talk::Retry => "a HelloRetryRequest",
                Talk::Short => "one byte of a record and more later",
                Talk::Plain => "plain text",
            };
            let lost = if *seen { "" } else { ", lost before the host" };
            format!("the server sends {what}{lost}")
        }
        Move::Again => "the server sends its first data again".into(),
        Move::ServerRst(true) => "the server resets".into(),
        Move::ServerRst(false) => "the server resets, unseen by the host".into(),
        Move::ServerFin => "the server closes".into(),
    }
}
