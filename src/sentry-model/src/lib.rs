pub mod frames;
pub mod recorded;
pub mod search;
pub mod tls;

use sentry_common::SipHashKey;
use sentry_common::hello::*;

pub const KEY: SipHashKey = SipHashKey { k0: 7, k1: 9 };

pub struct Buffers {
    pub raw: Box<Raw>,
    pub scratch: Box<Scratch>,
}

impl Buffers {
    /// Filled with a byte that starts a record, so that reading past the end shows.
    pub fn new() -> Self {
        Self {
            raw: Box::new([0x16; size_of::<Raw>()]),
            scratch: Box::new(Scratch([0x16; SPACE])),
        }
    }
}

impl Default for Buffers {
    fn default() -> Self {
        Self::new()
    }
}

fn copy(to: &mut Scratch, to_at: u64, from: &Raw, from_at: u64, len: u64) -> bool {
    let (t, f, n) = (to_at as usize, from_at as usize, len as usize);
    to.0[t..t + n].copy_from_slice(&from[f..f + n]);
    true
}

/// What `sentry_egress` reads off the front of a server's segment.
pub fn front(bytes: &[u8]) -> u8 {
    let mut head = [0; HEAD];
    if bytes.len() < HEAD {
        head[0] = bytes.first().copied().unwrap_or(0);
    } else {
        head.copy_from_slice(&bytes[..HEAD]);
    }
    says(&head, bytes.len() as u32)
}

/// Everything `sentry_ingress` does with one segment: the bytes that leave, or why none do.
pub fn guest<const R: u32>(
    g: &mut Gate,
    p: &Peer,
    b: &mut Buffers,
    seg: &Segment,
    payload: &[u8],
    granted: &dyn Fn(u64) -> bool,
) -> Result<Vec<u8>, u8> {
    let mut fast = *g;
    let through = through(&mut fast, p, seg);
    let step = arrive::<R>(g, p, seg);
    // The short way must decide what `arrive` decides.
    assert!(!through || step == Step::default() && fast == *g);
    if step.act == DROP {
        return Err(step.why);
    }
    let mut out = payload.to_vec();
    let (n, from) = (step.store as usize, step.from as usize);
    out[..n].copy_from_slice(&b.raw[from..from + n]);
    if step.act == READ {
        let (at, from, n) = (g.have as usize, step.load_at as usize, step.load as usize);
        b.raw[at..at + n].copy_from_slice(&out[from..from + n]);
        let seen = read::<R>(g, &b.raw, (at + n) as u32, &mut b.scratch, KEY, copy);
        let ok = seen.hash != 0 && granted(seen.hash);
        match settle::<R>(g, seg, &step, &seen, ok, false) {
            why::OK => {}
            why => return Err(why),
        }
    }
    Ok(out)
}
