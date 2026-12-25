//! The few DNS messages the bench needs: one question, A records.

use std::net::Ipv4Addr;

pub const A: u16 = 1;

/// The name (lower case, no dot at the end), the type and the end of a message's only question.
pub fn question(message: &[u8]) -> Option<(String, u16, usize)> {
    if message.get(4..6)? != [0, 1] {
        return None;
    }
    let (mut at, mut name) = (12, String::new());
    loop {
        let length = usize::from(*message.get(at)?);
        at += 1;
        match length {
            0 => break,
            1..64 => {
                let label = message.get(at..at + length)?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&std::str::from_utf8(label).ok()?.to_ascii_lowercase());
                at += length;
            }
            _ => return None,
        }
    }
    let kind = u16::from_be_bytes(message.get(at..at + 2)?.try_into().ok()?);
    message.get(at + 2..at + 4)?;
    Some((name, kind, at + 4))
}

pub fn ask(id: u16, name: &str) -> Vec<u8> {
    let mut message = id.to_be_bytes().to_vec();
    message.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend(label.as_bytes());
    }
    message.extend([0, 0, 1, 0, 1]);
    message
}

/// An answer to `asked`: `code` 0 with an address or without, or an error.
#[allow(dead_code)]
pub fn answer(asked: &[u8], end: usize, code: u8, address: Option<Ipv4Addr>, ttl: u32) -> Vec<u8> {
    let mut message = asked[..2].to_vec();
    message.extend([
        0x81,
        0x80 | code,
        0,
        1,
        0,
        u8::from(address.is_some()),
        0,
        0,
        0,
        0,
    ]);
    message.extend(&asked[12..end]);
    if let Some(address) = address {
        message.extend([0xc0, 12, 0, 1, 0, 1]);
        message.extend(ttl.to_be_bytes());
        message.extend([0, 4]);
        message.extend(address.octets());
    }
    message
}

/// The addresses in the answer to question `id` and the shortest time they may be kept.
pub fn addresses(message: &[u8], id: u16) -> Option<(Vec<Ipv4Addr>, u32)> {
    if message.get(..2)? != id.to_be_bytes() || message.get(3)? & 15 != 0 {
        return None;
    }
    let (_, _, mut at) = question(message)?;
    let (mut found, mut ttl) = (Vec::new(), u32::MAX);
    for _ in 0..u16::from_be_bytes(message.get(6..8)?.try_into().ok()?) {
        while !matches!(*message.get(at)?, 0 | 0xc0..) {
            at += 1 + usize::from(message[at]);
        }
        at += if message[at] == 0 { 1 } else { 2 };
        let head = message.get(at..at + 10)?;
        let length = usize::from(u16::from_be_bytes([head[8], head[9]]));
        let data = message.get(at + 10..at + 10 + length)?;
        if head[..4] == [0, 1, 0, 1] {
            found.push(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?));
            ttl = ttl.min(u32::from_be_bytes([head[4], head[5], head[6], head[7]]));
        }
        at += 10 + length;
    }
    (!found.is_empty()).then_some((found, ttl))
}
