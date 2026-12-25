//! The userspace side: the v1 packet rules run natively over the frame the kernel program got.
//! `sni_v1.rs` is sentry-ebpf's parser as of commit c333499; only its `use` line differs.
#[path = "sni_v1.rs"]
#[allow(dead_code)]
mod sni;

use sni::{SniResult, TLS_BUF_LEN, parse_client_hello_sni};

#[derive(Clone, Copy)]
pub struct SipHashKey {
    pub k0: u64,
    pub k1: u64,
}

fn ascii_lower(b: u8) -> u8 {
    b.to_ascii_lowercase()
}

#[derive(Clone, Copy)]
struct SipHash24([u64; 4]);

impl SipHash24 {
    fn new(k0: u64, k1: u64) -> Self {
        SipHash24([
            k0 ^ 0x736f6d6570736575,
            k1 ^ 0x646f72616e646f6d,
            k0 ^ 0x6c7967656e657261,
            k1 ^ 0x7465646279746573,
        ])
    }
    fn round(&mut self) {
        let [a, b, c, d] = &mut self.0;
        *a = a.wrapping_add(*b);
        *c = c.wrapping_add(*d);
        *b = b.rotate_left(13) ^ *a;
        *d = d.rotate_left(16) ^ *c;
        *a = a.rotate_left(32);
        *c = c.wrapping_add(*b);
        *a = a.wrapping_add(*d);
        *b = b.rotate_left(17) ^ *c;
        *d = d.rotate_left(21) ^ *a;
        *c = c.rotate_left(32);
    }
    fn compress_block(&mut self, m: u64) {
        self.0[3] ^= m;
        self.round();
        self.round();
        self.0[0] ^= m;
    }
    fn finish(mut self, last: u64) -> u64 {
        self.compress_block(last);
        self.0[2] ^= 0xff;
        (0..4).for_each(|_| self.round());
        self.0.iter().fold(0, |x, v| x ^ v)
    }
}

/// Keyed SipHash-2-4 of a lower-case name, 0 mapped to 1: how the maps store names.
pub fn name_hash(key: SipHashKey, name: &str) -> u64 {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    match raw(key, n.as_bytes()) {
        0 => 1,
        h => h,
    }
}

fn raw(key: SipHashKey, bytes: &[u8]) -> u64 {
    let mut h = SipHash24::new(key.k0, key.k1);
    let (words, rest) = bytes.as_chunks::<8>();
    words
        .iter()
        .for_each(|w| h.compress_block(u64::from_le_bytes(*w)));
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    last[7] = bytes.len() as u8;
    h.finish(u64::from_le_bytes(last))
}

/// Does the v1 program let this frame through? `granted` holds the hashes for its destination.
pub fn passes(eth: &[u8], granted: Option<&[u64]>, key: SipHashKey) -> bool {
    let ihl = (eth[14] & 15) as usize * 4;
    if u16::from_be_bytes([eth[20], eth[21]]) & 0x1fff != 0 {
        return false;
    }
    let Some(granted) = granted else { return false };
    let l4 = 14 + ihl;
    let (Some(&off), Some(&flags)) = (eth.get(l4 + 12), eth.get(l4 + 13)) else {
        return true;
    };
    if flags & 0x20 != 0 {
        return false;
    }
    let hlen = (off >> 4) as usize * 4;
    if hlen < 20 || l4 + hlen >= eth.len() {
        return true;
    }
    let payload = &eth[l4 + hlen..];
    if !(0x14..=0x16).contains(&payload[0]) {
        return true;
    }
    let n = payload.len().min(TLS_BUF_LEN);
    let mut buf = [0u8; TLS_BUF_LEN];
    buf[..n].copy_from_slice(&payload[..n]);
    match parse_client_hello_sni(&buf, n, key) {
        SniResult::NotClientHello => true,
        SniResult::MissingOrMalformed => false,
        SniResult::Found(h) => granted.contains(&h),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siphash_paper_vector() {
        let key = SipHashKey {
            k0: 0x0706050403020100,
            k1: 0x0f0e0d0c0b0a0908,
        };
        let msg: Vec<u8> = (0..15).collect();
        assert_eq!(raw(key, &msg), 0xa129ca6149be45e5);
    }
}
