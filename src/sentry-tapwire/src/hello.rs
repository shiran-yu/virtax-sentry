//! The captured hellos (hellos/capture.py) and the changes made to them.
use serde::Deserialize;

#[derive(Deserialize)]
struct Raw {
    client: String,
    turn: u32,
    name: String,
    hello: String,
    retry: Option<String>,
    second: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Hello {
    pub client: String,
    pub name: String,
    pub hello: Vec<u8>,
    /// The server's HelloRetryRequest and the client's second flight.
    pub retry: Option<Vec<u8>>,
    pub second: Option<Vec<u8>>,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn load() -> Vec<Hello> {
    let raw: Vec<Raw> = serde_json::from_str(include_str!("../hellos/hellos.json")).unwrap();
    raw.into_iter()
        .map(|r| Hello {
            client: if r.turn > 0 {
                format!("{}#{}", r.client, r.turn)
            } else {
                r.client
            },
            name: r.name,
            hello: hex(&r.hello),
            retry: r.retry.as_deref().map(hex),
            second: r.second.as_deref().map(hex),
        })
        .collect()
}

impl Hello {
    /// Offset of the server name in the record.
    pub fn name_at(&self) -> usize {
        self.hello
            .windows(self.name.len())
            .position(|w| w == self.name.as_bytes())
            .unwrap()
    }
}

pub fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut r = vec![kind, 3, 1];
    r.extend((body.len() as u16).to_be_bytes());
    r.extend(body);
    r
}

/// Offers early data.
pub fn offering(h: &[u8]) -> Vec<u8> {
    rebuild(h, &[&[0, 42, 0, 0][..], &h[ext_at(h) + 2..]].concat())
}

/// The first record of a server that takes the hello.
pub fn server_hello() -> Vec<u8> {
    let message = [&[2, 0, 0, 38, 3, 3][..], &[9; 32], &[0, 0x13, 1, 0]];
    record(0x16, &message.concat())
}

/// The same handshake message in several records.
pub fn cut_records(hello: &[u8], cuts: &[usize]) -> Vec<u8> {
    let (body, mut out, mut from) = (&hello[5..], vec![], 0);
    for c in cuts.iter().copied().chain([body.len()]) {
        out.extend(record(0x16, &body[from..c]));
        from = c;
    }
    out
}

fn ext_at(h: &[u8]) -> usize {
    let sid = 44 + h[43] as usize;
    let cs = sid + 2 + u16::from_be_bytes([h[sid], h[sid + 1]]) as usize;
    cs + 1 + h[cs] as usize
}

fn rebuild(h: &[u8], ext: &[u8]) -> Vec<u8> {
    let mut m = h[5..ext_at(h)].to_vec();
    m.extend((ext.len() as u16).to_be_bytes());
    m.extend(ext);
    let n = (m.len() - 4) as u32;
    m[1..4].copy_from_slice(&n.to_be_bytes()[1..]);
    let mut r = record(0x16, &m);
    r[1..3].copy_from_slice(&h[1..3]);
    r
}

/// Without server_name.
pub fn without_name(h: &[u8]) -> Vec<u8> {
    let mut e = &h[ext_at(h) + 2..];
    let mut out = vec![];
    while e.len() >= 4 {
        let n = 4 + u16::from_be_bytes([e[2], e[3]]) as usize;
        if e[..2] != [0, 0] {
            out.extend(&e[..n]);
        }
        e = &e[n..];
    }
    rebuild(h, &out)
}

/// With `n` empty reserved (GREASE-like) extensions in front.
pub fn padded(h: &[u8], n: u16) -> Vec<u8> {
    let mut e = vec![];
    for i in 0..n {
        e.extend((0x7a00 + i).to_be_bytes());
        e.extend([0, 0]);
    }
    e.extend(&h[ext_at(h) + 2..]);
    rebuild(h, &e)
}

/// With one more extension at the end, whose contents are the last bytes of the record.
pub fn carrying(h: &[u8], body: &[u8]) -> Vec<u8> {
    let mut e = h[ext_at(h) + 2..].to_vec();
    e.extend([0x7a, 0x7f]);
    e.extend((body.len() as u16).to_be_bytes());
    e.extend(body);
    rebuild(h, &e)
}

/// `size` bytes long, as a session ticket or more key shares would make it.
pub fn grown(h: &[u8], size: usize) -> Vec<u8> {
    carrying(h, &vec![0; size - h.len() - 4])
}

/// Only server_name: the smallest hello that names `h`'s server.
pub fn small(h: &[u8]) -> Vec<u8> {
    let mut e = &h[ext_at(h) + 2..];
    while e[..2] != [0, 0] {
        e = &e[4 + u16::from_be_bytes([e[2], e[3]]) as usize..];
    }
    let n = 4 + u16::from_be_bytes([e[2], e[3]]) as usize;
    // version, random, no session id, one cipher suite, no compression, the extension
    let mut m = vec![1, 0, 0, 0, 3, 3];
    m.extend(&h[11..43]);
    m.extend([0, 0, 2, 0x13, 1, 1, 0]);
    m.extend((n as u16).to_be_bytes());
    m.extend(&e[..n]);
    m[3] = (m.len() - 4) as u8;
    record(0x16, &m)
}
