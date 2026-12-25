//! Random traffic and what user space decides on it, for `ebpf/run/replay.py`.
//!
//! F GRANT: a new flow. G SEQ ACK FLAGS PAYLOAD WHY OUT GATE NOW OPTIONS: a guest segment,
//! the verdict, the bytes that leave (`=`: unchanged), the state after it, the clock and the
//! TCP options. S SEQ ACK FLAGS PAYLOAD PEER OPTIONS: a server segment and the state after it.

use sentry_common::hello::*;
use sentry_common::siphash_2_4_lower;
use sentry_model::recorded::{Dice, Event, recorded};
use sentry_model::search::server_hello;
use sentry_model::{Buffers, KEY, front, guest, tls};

fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".into();
    }
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn raw<T>(v: &T) -> &[u8] {
    // Both structs are repr(C) without padding.
    unsafe { std::slice::from_raw_parts((v as *const T).cast(), size_of::<T>()) }
}

/// What Linux puts into a SYN: MSS, SACK permitted, timestamps, window scale.
const SYN: [u8; 20] = [
    2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
];
/// And into every other segment.
const STAMPS: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];

fn options(d: &mut Dice, syn: bool) -> Vec<u8> {
    let mut o = if syn { SYN.to_vec() } else { STAMPS.to_vec() };
    match d.below(10) {
        0 => o.clear(),
        // Multipath TCP, at the end of all the room there is and at its start.
        1 => {
            o.resize(28, 1);
            o.extend([30, 12, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        }
        2 => {
            o.splice(..0, [30, 4, 0, 0]);
        }
        // One that ends behind the header.
        3 => o.extend([8, 10, 0, 0]),
        _ => {}
    }
    o
}

fn main() {
    let mut d = Dice(17);
    let all = recorded();
    for round in 0..500 {
        let (_, name, events) = &all[round % all.len()];
        let mut stream = Vec::new();
        for e in events {
            if let Event::Client(b) = e {
                stream.extend(b);
            }
        }
        if round % 5 == 4 {
            // The hello again, its handshake message cut into records.
            let end = 5 + ((stream[3] as usize) << 8 | stream[4] as usize);
            let m = stream[5..end].to_vec();
            let n = 100 + d.below(900);
            stream = m.chunks(n).flat_map(|c| tls::record(0x16, c)).collect();
        }
        let grant = siphash_2_4_lower(
            KEY,
            if round % 7 == 6 {
                b"other"
            } else {
                name.as_bytes()
            },
        );
        println!("F {grant}");
        let (mut g, mut p, mut b) = (Gate::default(), Peer::default(), Buffers::new());
        let base = d.roll() as u32 | 0xffff_f800;
        let mut server = 9001u32;
        let mut from_guest = |g: &mut Gate, p: &Peer, mut seg: Segment, bytes: &[u8], o: &[u8]| {
            let mut room = [0; 64];
            room[..o.len()].copy_from_slice(o);
            seg.multipath = seg.flags & tcp::SYN != 0 && multipath(&room, o.len() as u32);
            let r = guest::<{ rule::ALL }>(g, p, &mut b, &seg, bytes, &|h| h == grant);
            let (why, out) = match &r {
                Ok(o) if o == bytes => (0, "=".into()),
                Ok(o) => (0, hex(o)),
                Err(w) => (*w, "=".into()),
            };
            println!(
                "G {} {} {} {} {why} {out} {} {} {}",
                seg.seq,
                seg.ack,
                seg.flags,
                hex(bytes),
                hex(raw(g)),
                seg.now,
                hex(o)
            );
        };
        let from_server = |p: &mut Peer, g: &Gate, seq: u32, ack: u32, flags: u8, bytes: &[u8]| {
            let seg = Segment {
                seq,
                ack,
                flags,
                len: bytes.len() as u32,
                ..Segment::default()
            };
            answer(p, g, &seg, front(bytes));
            // Every other one with timestamps.
            let o: &[u8] = if seq.is_multiple_of(2) { &STAMPS } else { &[] };
            println!(
                "S {seq} {ack} {flags} {} {} {}",
                hex(bytes),
                hex(raw(p)),
                hex(o)
            );
        };
        let syn = Segment {
            seq: base.wrapping_sub(1),
            flags: tcp::SYN,
            ..Segment::default()
        };
        // A SYN that is refused leaves no flow.
        while g.phase == phase::NONE {
            from_guest(&mut g, &p, syn, &[], &options(&mut d, true));
        }
        from_server(&mut p, &g, 9000, base, tcp::SYN | tcp::ACK, &[]);
        let mut spoke = false;
        let mut now = 0;
        for _ in 0..30 {
            let have = g.have as usize;
            let at = if d.below(4) == 0 {
                d.below(have + 40)
            } else {
                have.saturating_sub((d.below(3) / 2) * d.below(200))
            };
            let len = d.below(1460);
            let mut bytes: Vec<u8> = (at..at + len)
                .map(|i| stream.get(i).copied().unwrap_or(0x17))
                .collect();
            if d.below(4) == 0 && len > 0 {
                let i = d.below(len);
                bytes[i] ^= 1 << d.below(8);
            }
            // A flow keeps its slot for 30 s, which user space knows nothing of.
            if !(phase::HELLO..=phase::OPEN).contains(&g.phase) {
                now += [0, 7, 14, 14, 130][d.below(5)];
            }
            let odd = [tcp::URG, tcp::FIN, tcp::RST, tcp::SYN];
            let extra = if d.below(40) == 0 { odd[d.below(4)] } else { 0 };
            if extra == tcp::SYN && d.below(4) != 0 {
                bytes.clear();
            }
            let far = [0, 0, 0, 1 << 22, 0x4000_0000, 0x6000_0000, 0xc000_0000];
            let far = if d.below(30) == 0 { far[d.below(7)] } else { 0 };
            let seg = Segment {
                seq: base.wrapping_add(at as u32).wrapping_add(far),
                ack: if d.below(30) == 0 {
                    d.roll() as u32
                } else {
                    p.top
                },
                len: bytes.len() as u32,
                now,
                flags: if extra & (tcp::RST | tcp::SYN) != 0 {
                    extra
                } else {
                    tcp::ACK | extra
                },
                ..Segment::default()
            };
            let o = options(&mut d, extra == tcp::SYN);
            from_guest(&mut g, &p, seg, &bytes, &o);
            if g.hellos > 0 && d.below(2) == 0 {
                let acked = base.wrapping_add(d.below(g.have as usize + 1) as u32);
                let said = match d.below(8) {
                    _ if spoke => vec![0x16; d.below(50)],
                    0 => b"220 ready".to_vec(),
                    1 => vec![0x15; 1 + d.below(50)],
                    2..5 => server_hello(true),
                    _ => server_hello(false),
                };
                // Now and then it comes after a gap, or once more.
                let gap = if d.below(10) == 0 { 77 } else { 0 };
                from_server(&mut p, &g, server + gap, acked, tcp::ACK, &said);
                if d.below(10) == 0 {
                    from_server(&mut p, &g, 9001, acked, tcp::ACK, &server_hello(false));
                }
                server += gap + said.len() as u32;
                spoke = true;
            }
            match d.below(150) {
                0 => from_server(&mut p, &g, server + 5, 0, tcp::RST, &[]),
                1 => from_server(&mut p, &g, server - 5, 0, tcp::RST, &[]),
                2 => from_server(
                    &mut p,
                    &g,
                    77,
                    base.wrapping_add(4),
                    tcp::SYN | tcp::ACK,
                    &[],
                ),
                3 => from_server(&mut p, &g, 9000, g.start, tcp::SYN | tcp::ACK, &[]),
                4 => from_server(&mut p, &g, server, g.top, tcp::ACK | tcp::FIN, &[]),
                _ => {}
            }
        }
    }
}
