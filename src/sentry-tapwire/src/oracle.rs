//! What a server would read. Shares no code with sentry: the record layer is written here for the most
//! forgiving server we know of, the ClientHello is parsed by the tls-parser crate, and rustls' own server
//! side is asked the same question.
use crate::frame::{Arrived, SYN, URG};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use tls_parser::{
    TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_client_hello_extensions,
    parse_tls_message_handshake,
};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Read {
    Name(String),
    /// A ClientHello without server_name.
    NoName,
    /// A ClientHello the parser refuses.
    Broken,
    /// Payload that does not lead to a ClientHello.
    NotTls,
}

/// How a TCP stack joins the segments. Consumed bytes never change; the two answers to overlapping bytes
/// that still wait for a gap, and to data on a SYN, are both in use.
#[derive(Clone)]
struct Join {
    newest_wins: bool,
    syn_data: bool,
    bytes: Vec<Option<u8>>,
    next: usize,
    urgent: Vec<usize>,
}

const WINDOW: usize = 1 << 18;

impl Join {
    fn add(&mut self, s: &Arrived) {
        if s.flags & SYN != 0 && !self.syn_data {
            return;
        }
        if s.flags & URG != 0 {
            // RFC 793 and BSD count the pointer differently by one
            self.urgent
                .push((s.at + i64::from(s.urg) - 1).max(0) as usize);
            self.urgent.push((s.at + i64::from(s.urg)).max(0) as usize);
        }
        for (i, b) in s.data.iter().enumerate() {
            let at = s.at + i as i64;
            if at < self.next as i64 || at as usize >= self.next + WINDOW {
                continue;
            }
            let at = at as usize;
            if at >= self.bytes.len() {
                self.bytes.resize(at + 1, None);
            }
            if self.newest_wins || self.bytes[at].is_none() {
                self.bytes[at] = Some(*b);
            }
        }
        while self.bytes.get(self.next).is_some_and(|b| b.is_some()) {
            self.next += 1;
        }
    }
    fn stream(&self) -> Vec<u8> {
        self.bytes[..self.next].iter().map(|b| b.unwrap()).collect()
    }
}

/// A Linux socket: the bytes in order, and the segments that wait behind a gap, by their start.
type Linux = (Vec<u8>, Vec<(usize, Vec<u8>)>);

/// tcp_data_queue() and tcp_data_queue_ofo(). Where two segments overlap, the lower-starting one counts. A
/// segment may be merged with a waiting one that ends where it starts; that depends on the buffers and on
/// the shape of the tree, so this returns what comes of either.
fn linux((read, wait): &Linux, s: &Arrived) -> Vec<Linux> {
    let (next, end) = (read.len(), s.at + s.data.len() as i64);
    let (mut read, mut wait) = (read.clone(), wait.clone());
    if end <= next as i64 || s.at >= (next + WINDOW) as i64 {
        return vec![(read, wait)];
    }
    if s.at <= next as i64 {
        read.extend(&s.data[(next as i64 - s.at) as usize..]);
        while wait.first().is_some_and(|w| w.0 <= read.len()) {
            let (at, data) = wait.remove(0);
            read.extend(data.iter().skip(read.len() - at));
        }
        return vec![(read, wait)];
    }
    let (at, end) = (s.at as usize, end as usize);
    let stop = |w: &(usize, Vec<u8>)| w.0 + w.1.len();
    let mut out = vec![];
    for i in 0..wait.len() {
        if stop(&wait[i]) == at {
            let mut merged = wait.clone();
            merged[i].1.extend(&s.data);
            out.push((read.clone(), merged));
        }
    }
    let mut i = wait.partition_point(|w| w.0 <= at);
    if i == 0 || stop(&wait[i - 1]) < end {
        if i > 0 && wait[i - 1].0 == at {
            i -= 1;
            wait.remove(i);
        }
        wait.insert(i, (at, s.data.clone()));
        while wait.get(i + 1).is_some_and(|w| stop(w) <= end) {
            wait.remove(i + 1);
        }
    }
    out.push((read, wait));
    out
}

pub struct Server {
    joins: Vec<Join>,
    seen: Vec<Arrived>,
}

impl Server {
    pub fn new() -> Self {
        let j = |newest_wins, syn_data| Join {
            newest_wins,
            syn_data,
            bytes: vec![],
            next: 0,
            urgent: vec![],
        };
        Server {
            joins: vec![
                j(true, false),
                j(false, false),
                j(true, true),
                j(false, true),
            ],
            seen: vec![],
        }
    }
    pub fn add(&mut self, s: &Arrived) {
        self.joins.iter_mut().for_each(|j| j.add(s));
        if !s.data.is_empty() {
            self.seen.push(s.clone());
        }
    }
    /// What the server has acknowledged.
    pub fn next(&self) -> usize {
        self.joins[0].next
    }
    /// The bytes up to `end` that a server with SACK asks for.
    pub fn missing(&self, end: usize) -> Vec<Range<usize>> {
        let mut out: Vec<Range<usize>> = vec![];
        for at in self.next()..end {
            if self.joins[0].bytes.get(at).is_some_and(|b| b.is_some()) {
                continue;
            }
            match out.last_mut() {
                Some(r) if r.end == at => r.end += 1,
                _ => out.push(at..at + 1),
            }
        }
        out
    }
    /// What an honest guest's server reads: without two versions of a byte all of them agree.
    pub fn stream(&self) -> Vec<u8> {
        self.joins[0].stream()
    }
    /// Some byte of the stream came with two different values.
    pub fn two_versions(&self) -> bool {
        let mut bytes = BTreeMap::new();
        self.seen.iter().any(|s| {
            (s.at..)
                .zip(&s.data)
                .any(|(at, b)| at >= 0 && *bytes.entry(at).or_insert(b) != b)
        })
    }
    /// The streams of a Linux server, with TCP Fast Open or without.
    fn linux(&self, syn_data: bool) -> BTreeSet<Vec<u8>> {
        let mut all = BTreeSet::from([Linux::default()]);
        for s in &self.seen {
            if s.flags & SYN == 0 || syn_data {
                all = all.iter().flat_map(|l| linux(l, s)).collect();
                assert!(all.len() < 1 << 14, "too many ways to merge the segments");
            }
        }
        all.into_iter().map(|l| l.0).collect()
    }
    /// The streams a server could hand to its TLS library if its TCP is Linux's or follows one rule, newest
    /// or oldest wins, for all overlaps.
    pub fn streams(&self) -> Vec<Vec<u8>> {
        let mixed = self.two_versions();
        let mut all = BTreeSet::new();
        for j in &self.joins {
            let mut streams = BTreeSet::from([j.stream()]);
            if mixed {
                streams.extend(self.linux(j.syn_data));
            }
            for s in streams {
                for u in &j.urgent {
                    if *u < s.len() {
                        let mut cut = s.clone();
                        cut.remove(*u);
                        all.insert(cut);
                    }
                }
                all.insert(s);
            }
        }
        all.into_iter().filter(|s| !s.is_empty()).collect()
    }
}

fn hello(message: &[u8]) -> Read {
    let Ok((_, TlsMessage::Handshake(TlsMessageHandshake::ClientHello(h)))) =
        parse_tls_message_handshake(message)
    else {
        return Read::Broken;
    };
    let Some(ext) = h.ext else {
        return Read::NoName;
    };
    let Ok((_, list)) = parse_tls_client_hello_extensions(ext) else {
        return Read::Broken;
    };
    for e in list {
        if let TlsExtension::SNI(names) = e {
            return match names.first() {
                Some((_, n)) => Read::Name(String::from_utf8_lossy(n).to_ascii_lowercase()),
                None => Read::NoName,
            };
        }
    }
    Read::NoName
}

/// Whether a server may skip application data in front of the second hello. If the client offered none it has
/// to give up (RFC 8446, 4.2.10 and 5); OpenSSL does, see `evidence/tapwire/data-after-retry.txt`.
/// Not counted: wolfSSL built with early data skips it even if none was offered.
fn offers_early_data(message: &[u8]) -> bool {
    let Ok((_, TlsMessage::Handshake(TlsMessageHandshake::ClientHello(h)))) =
        parse_tls_message_handshake(message)
    else {
        return false;
    };
    let list = h.ext.map(parse_tls_client_hello_extensions);
    let early = |e: &TlsExtension| matches!(e, TlsExtension::EarlyData(_));
    list.is_some_and(|l| l.is_ok_and(|(_, l)| l.iter().any(early)))
}

/// Every hello the server acts on. After a HelloRetryRequest it reads a second one and skips early data.
pub fn read(stream: &[u8], retry: bool) -> Vec<Read> {
    let (mut out, mut rest, mut hand) = (vec![], stream, vec![]);
    let mut offered = false;
    while let Some(&kind) = rest.first() {
        let early = kind == 0x17 && offered && retry;
        // no server takes a full CCS in front of the first hello (RFC 8446, 5; seen with OpenSSL and Go)
        let ccs = kind == 0x14 && out.is_empty() && rest.get(3..5).is_some_and(|n| n != [0, 0]);
        // Go takes any major version below 0x10 on the first record
        if ccs
            || !(early || (0x14..=0x16).contains(&kind))
            || rest.get(1).is_some_and(|v| *v >= 0x10)
        {
            if out.is_empty() {
                out.push(Read::NotTls);
            }
            break;
        }
        if rest.len() < 5 {
            break;
        }
        let n = 5 + u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if rest.len() < n {
            break;
        }
        // an alert, an empty CCS and an empty record before the hello are skipped by one library or another
        if kind == 0x16 {
            hand.extend(&rest[5..n]);
        }
        rest = &rest[n..];
        if hand.len() >= 4 {
            let len = 4 + u32::from_be_bytes([0, hand[1], hand[2], hand[3]]) as usize;
            if hand[0] != 1 {
                break;
            }
            if hand.len() >= len {
                offered |= offers_early_data(&hand[..len]);
                out.push(hello(&hand[..len]));
                hand.drain(..len);
                if !retry || out.len() == 2 {
                    break;
                }
            }
        }
    }
    out
}

/// The name rustls' server side takes from the same bytes.
pub fn rustls_name(stream: &[u8]) -> Option<String> {
    let mut a = rustls::server::Acceptor::default();
    let mut from = stream;
    while !from.is_empty() {
        a.read_tls(&mut from).ok()?;
        match a.accept() {
            Ok(Some(ok)) => return ok.client_hello().server_name().map(str::to_ascii_lowercase),
            Ok(None) => {}
            Err(_) => return None,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(at: i64, data: &[u8]) -> Arrived {
        Arrived {
            at,
            flags: 16,
            urg: 0,
            data: data.to_vec(),
        }
    }

    #[test]
    fn overlap_gives_both_streams() {
        let mut s = Server::new();
        s.add(&seg(1, b"bc"));
        s.add(&seg(0, b"aXYd"));
        assert_eq!(s.streams(), vec![b"aXYd".to_vec(), b"abcd".to_vec()]);
        s.add(&seg(-1, b"zzzzze"));
        assert_eq!(s.streams(), vec![b"aXYde".to_vec(), b"abcde".to_vec()]);
    }

    /// hellos/linux_tcp.py recorded what recv() gave on a real kernel.
    #[test]
    fn joins_overlaps_like_linux() {
        #[derive(serde::Deserialize)]
        struct Mix {
            segments: Vec<(i64, String)>,
            stream: String,
        }
        let all: Vec<Mix> = serde_json::from_str(include_str!("../hellos/overlaps.json")).unwrap();
        let missed = all.iter().filter(|m| {
            let mut s = Server::new();
            for (at, data) in &m.segments {
                s.add(&seg(*at, data.as_bytes()));
            }
            !s.streams().contains(&m.stream.clone().into_bytes())
        });
        assert_eq!(missed.count(), 0, "of {}", all.len());
    }

    #[test]
    fn changed_hellos_keep_their_name() {
        use crate::hello::{carrying, grown, small};
        for h in crate::hello::load() {
            let nested = carrying(&h.hello, b"tail");
            assert!(nested.ends_with(b"tail"));
            let large = grown(&h.hello, 3900);
            assert_eq!(large.len(), 3900);
            let name = vec![Read::Name(h.name.clone())];
            for s in [nested, large] {
                assert_eq!(read(&s, false), name);
                assert_eq!(rustls_name(&s).as_deref(), Some(h.name.as_str()));
            }
            // rustls wants signature_algorithms too; no server ever reads this one
            assert_eq!(read(&small(&h.hello), false), name);
            // Go refuses the first version once it has answered (RFC 8446, 5.1)
            if let Some(second) = &h.second {
                assert_eq!(second[7..9], [3, 3]);
                assert_eq!(grown(&second[6..], 3900)[1..3], [3, 3]);
            }
        }
    }

    #[test]
    fn early_data_is_skipped_only_if_it_was_offered() {
        let hello = |ext: &[u8]| {
            let mut m = [&[3, 3][..], &[9; 32], &[0, 0, 2, 0x13, 1, 1, 0]].concat();
            m.extend([&(ext.len() as u16).to_be_bytes()[..], ext].concat());
            let m = [&[1, 0, 0, m.len() as u8][..], &m].concat();
            [&[0x16, 3, 3, 0, m.len() as u8][..], &m].concat()
        };
        let name = [0, 0, 0, 6, 0, 4, 0, 0, 1, b'a'];
        for (offer, hellos) in [(&[][..], 1), (&[0, 42, 0, 0][..], 2)] {
            let first = hello(&[&name[..], offer].concat());
            let both = [&first[..], &[0x17, 3, 3, 0, 1, 7], &hello(&name)].concat();
            assert_eq!(read(&both, true).len(), hellos);
        }
    }

    #[test]
    fn reads_captured_hellos_like_rustls() {
        for h in crate::hello::load() {
            let want = vec![Read::Name(h.name.clone())];
            assert_eq!(read(&h.hello, false), want, "{}", h.client);
            assert_eq!(
                rustls_name(&h.hello).as_deref(),
                Some(h.name.as_str()),
                "{}",
                h.client
            );
            assert!(read(&h.hello[..h.hello.len() - 1], false).is_empty());
            if let Some(second) = &h.second {
                let both = [&h.hello[..], second].concat();
                assert_eq!(read(&both, true).len(), 2);
                assert_eq!(read(&both, false), want);
                // Data between the two: no client here offers any.
                let data = [&h.hello[..], &[0x17, 3, 3, 0, 1, 7], second].concat();
                assert_eq!(read(&data, true), want);
            }
        }
    }
}
