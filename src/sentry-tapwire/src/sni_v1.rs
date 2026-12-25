use super::{SipHash24, SipHashKey, ascii_lower};

pub const TLS_BUF_LEN: usize = 512;
const MAX_EXTENSIONS: usize = 16;
const MAX_SNI_LEN: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SniResult {
    /// Not a TLS ClientHello packet (e.g. non-handshake record or server data).
    NotClientHello,
    /// Valid ClientHello with SNI hashed via keyed SipHash-2-4 (`siphash_2_4_lower`).
    Found(u64),
    /// ClientHello present, but SNI extension was absent, truncated, or malformed.
    MissingOrMalformed,
}

#[inline(always)]
fn mask512(off: usize) -> usize {
    core::hint::black_box(off) & 0x1ff
}

#[inline(always)]
fn read_u16_be(buf: &[u8; TLS_BUF_LEN], off: usize) -> u16 {
    let hi = buf[mask512(off)];
    let lo = buf[mask512(off + 1)];
    u16::from_be_bytes([hi, lo])
}

/// Verifier-safe, zero-stack-buffer TLS ClientHello SNI extractor with keyed SipHash-2-4.
/// Separates extension scanning (max 16 iters) from block-wise SipHash-2-4 hashing (max 16 blocks + 7 tail)
/// so BPF verifier state count stays O(16 + 16 + 7).
#[inline(always)]
pub fn parse_client_hello_sni(
    buf: &[u8; TLS_BUF_LEN],
    raw_cap: usize,
    key: SipHashKey,
) -> SniResult {
    let cap = if raw_cap > TLS_BUF_LEN {
        TLS_BUF_LEN
    } else {
        raw_cap
    };
    if cap == 0 || buf[0] < 0x14 || buf[0] > 0x16 {
        return SniResult::NotClientHello;
    }
    // Go's crypto/tls accepts any first-record major version below 0x10, not only 0x03.
    if cap > 1 && buf[1] >= 0x10 {
        return SniResult::NotClientHello;
    }
    // Fail closed on TCP-split record headers so small first writes cannot evade inspection.
    if cap < 5 {
        return SniResult::MissingOrMalformed;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf[0] != 0x16 {
        // Servers skip an empty CCS (OpenSSL) or a plaintext alert (Go, BoringSSL) before a ClientHello.
        let skippable = if buf[0] == 0x14 { 0 } else { 2 };
        return if rec_len <= skippable && cap != 5 + rec_len {
            SniResult::MissingOrMalformed
        } else {
            SniResult::NotClientHello
        };
    }
    // OpenSSL and BoringSSL skip empty handshake records, so byte 5 may be the next record's header.
    if cap < 6 || rec_len == 0 {
        return SniResult::MissingOrMalformed;
    }
    // Short non-ClientHello records stay allowed: a TLS 1.2 X25519 ClientKeyExchange is 37 bytes.
    if buf[5] != 0x01 {
        return SniResult::NotClientHello;
    }
    // Odd major version: require a ClientHello-sized length byte to spare random mid-stream data.
    if buf[1] != 0x03 && cap > 6 && rec_len > 1 && buf[6] > 1 {
        return SniResult::NotClientHello;
    }
    // Fail closed on TCP-split ClientHello segments shorter than the 44-byte fixed prefix.
    if cap < 44 {
        return SniResult::MissingOrMalformed;
    }
    // Enforce TLS record boundary: clamp parsing strictly to the first TLS record's payload
    // (`5 + rec_len`) so a TLS-record-fragmented ClientHello cannot smuggle an evil SNI in a
    // second TLS record while exposing a fake SNI past the first record boundary.
    if rec_len < 39 {
        return SniResult::MissingOrMalformed;
    }
    let rec_end = 5 + rec_len;
    let cap = if rec_end < cap { rec_end } else { cap };

    // Offset 43: Session ID length (5B record + 4B handshake + 2B version + 32B random).
    let sid_len = buf[43] as usize;
    let mut pos = 44 + sid_len;
    if pos + 2 > cap {
        return SniResult::MissingOrMalformed;
    }

    // Cipher Suites length (2 bytes) + body.
    let cs_len = read_u16_be(buf, pos) as usize;
    pos += 2 + cs_len;
    if pos + 1 > cap {
        return SniResult::MissingOrMalformed;
    }

    // Compression Methods length (1 byte) + body.
    let cm_len = buf[mask512(pos)] as usize;
    pos += 1 + cm_len;
    if pos + 2 > cap {
        return SniResult::MissingOrMalformed;
    }

    // Extensions total length (2 bytes).
    let ext_total = read_u16_be(buf, pos) as usize;
    pos += 2;
    let ext_end = if pos + ext_total < cap {
        pos + ext_total
    } else {
        cap
    };

    // Pass 1: locate SNI extension (max 16 extensions) without nested hashing loop.
    let mut name_start: usize = 0;
    let mut name_len: usize = 0;

    for _ in 0..MAX_EXTENSIONS {
        if pos + 4 > ext_end {
            break;
        }
        let ext_type = read_u16_be(buf, pos);
        let ext_len = read_u16_be(buf, pos + 2) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return SniResult::MissingOrMalformed;
        }
        if ext_type == 0x0000 {
            if ext_len < 5 || pos + 5 > ext_end {
                return SniResult::MissingOrMalformed;
            }
            let name_type = buf[mask512(pos + 2)];
            if name_type != 0x00 {
                return SniResult::MissingOrMalformed;
            }
            let nlen = read_u16_be(buf, pos + 3) as usize;
            let nstart = pos + 5;
            if nlen == 0 || nlen > MAX_SNI_LEN || nstart + nlen > ext_end {
                return SniResult::MissingOrMalformed;
            }
            name_start = nstart;
            name_len = nlen;
            break;
        }
        pos += ext_len;
    }

    if name_len == 0 {
        return SniResult::MissingOrMalformed;
    }

    // Pass 2: keyed SipHash-2-4 over the canonical lowercased SNI hostname (strip single trailing dot).
    let eff_len = if name_len > 0 && buf[mask512(name_start + name_len - 1)] == b'.' {
        name_len - 1
    } else {
        name_len
    };
    let mut state = SipHash24::new(key.k0, key.k1);
    let full_blocks = eff_len >> 3;
    for blk in 0..16usize {
        if blk >= full_blocks {
            break;
        }
        let base = name_start + (blk << 3);
        let m = u64::from_le_bytes([
            ascii_lower(buf[mask512(base)]),
            ascii_lower(buf[mask512(base + 1)]),
            ascii_lower(buf[mask512(base + 2)]),
            ascii_lower(buf[mask512(base + 3)]),
            ascii_lower(buf[mask512(base + 4)]),
            ascii_lower(buf[mask512(base + 5)]),
            ascii_lower(buf[mask512(base + 6)]),
            ascii_lower(buf[mask512(base + 7)]),
        ]);
        state.compress_block(m);
    }
    let rem = eff_len & 7;
    let rem_base = name_start + (full_blocks << 3);
    let mut last = ((eff_len as u64) & 0xff) << 56;
    for j in 0..7usize {
        if j >= rem {
            break;
        }
        last |= (ascii_lower(buf[mask512(rem_base + j)]) as u64) << (j * 8);
    }
    let h = state.finish(last);
    SniResult::Found(if h == 0 { 1 } else { h })
}
