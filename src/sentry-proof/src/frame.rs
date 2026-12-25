//! Frames as a guest or its peer sends them, with right checksums, and TLS hellos.

use std::net::Ipv4Addr;

pub const SYN: u8 = 0x02;
pub const ACK: u8 = 0x10;
pub const PSH: u8 = 0x08;

/// RFC 1071, not yet inverted.
fn sum(parts: &[&[u8]]) -> u16 {
    let mut s = 0u32;
    for part in parts {
        for two in part.chunks(2) {
            s += u32::from(two[0]) << 8 | u32::from(*two.get(1).unwrap_or(&0));
        }
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

fn l4_sum(src: &[u8], dst: &[u8], proto: u8, l4: &[u8]) -> u16 {
    let len = (l4.len() as u16).to_be_bytes();
    sum(&[src, dst, &[0, proto], &len, l4])
}

pub fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, fragment: u16, l4: &[u8]) -> Vec<u8> {
    let mut f = vec![2, 0, 10, 64, 0, 1, 2, 0, 10, 64, 0, 2, 8, 0];
    let mut ip = vec![0x45, 0];
    ip.extend((20 + l4.len() as u16).to_be_bytes());
    ip.extend([0x12, 0x34]);
    ip.extend(fragment.to_be_bytes());
    ip.extend([64, proto, 0, 0]);
    ip.extend(src.octets());
    ip.extend(dst.octets());
    let check = !sum(&[&ip]);
    ip[10..12].copy_from_slice(&check.to_be_bytes());
    f.extend(ip);
    f.extend(l4);
    f
}

pub fn udp(src: Ipv4Addr, dst: Ipv4Addr, ports: (u16, u16), data: &[u8]) -> Vec<u8> {
    let mut l4 = [ports.0.to_be_bytes(), ports.1.to_be_bytes()].concat();
    l4.extend((8 + data.len() as u16).to_be_bytes());
    l4.extend([0, 0]);
    l4.extend(data);
    let check = !l4_sum(&src.octets(), &dst.octets(), 17, &l4);
    l4[6..8].copy_from_slice(&if check == 0 { 0xffff } else { check }.to_be_bytes());
    ipv4(src, dst, 17, 0x4000, &l4)
}

pub struct Tcp {
    pub ports: (u16, u16),
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
}

pub fn tcp(src: Ipv4Addr, dst: Ipv4Addr, h: &Tcp, data: &[u8]) -> Vec<u8> {
    let mut l4 = [h.ports.0.to_be_bytes(), h.ports.1.to_be_bytes()].concat();
    l4.extend(h.seq.to_be_bytes());
    l4.extend(h.ack.to_be_bytes());
    l4.extend([0x50, h.flags, 0xfa, 0xf0, 0, 0, 0, 0]);
    l4.extend(data);
    let check = !l4_sum(&src.octets(), &dst.octets(), 6, &l4);
    l4[16..18].copy_from_slice(&check.to_be_bytes());
    ipv4(src, dst, 6, 0x4000, &l4)
}

/// Both checksums of a TCP or UDP frame are right. A UDP checksum of 0 counts as wrong: nobody sent none.
pub fn checksums_right(f: &[u8]) -> bool {
    let (ip, l4) = (&f[14..34], &f[34..]);
    let none = ip[9] == 17 && l4[6..8] == [0, 0];
    !none && sum(&[ip]) == 0xffff && l4_sum(&ip[12..16], &ip[16..20], ip[9], l4) == 0xffff
}

pub fn src_dst(f: &[u8]) -> (Ipv4Addr, Ipv4Addr) {
    let at = |i: usize| Ipv4Addr::new(f[i], f[i + 1], f[i + 2], f[i + 3]);
    (at(26), at(30))
}

pub fn dns_query(name: &str) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    q
}

fn with_len(bytes: Vec<u8>) -> Vec<u8> {
    [&(bytes.len() as u16).to_be_bytes()[..], &bytes].concat()
}

/// A TLS 1.3 ClientHello in one record. `key_share` bytes make it as long as a post-quantum one.
pub fn hello(name: Option<&str>, key_share: usize) -> Vec<u8> {
    let mut exts = vec![0, 0x2b, 0, 3, 2, 3, 4];
    if key_share > 0 {
        let share = [&[0x11, 0xec][..], &with_len(vec![7; key_share])].concat();
        exts.extend([0, 0x33]);
        exts.extend(with_len(with_len(share)));
    }
    if let Some(name) = name {
        let entry = [&[0][..], &with_len(name.as_bytes().to_vec())].concat();
        exts.extend([0, 0]);
        exts.extend(with_len(with_len(entry)));
    }
    let mut body = vec![3, 3];
    body.extend([0x42; 32]);
    body.push(32);
    body.extend([0x11; 32]);
    body.extend([0, 4, 0x13, 1, 0x13, 2, 1, 0]);
    body.extend(with_len(exts));
    let len = (body.len() as u32).to_be_bytes();
    let message = [&[1, len[1], len[2], len[3]][..], &body].concat();
    [&[0x16, 3, 1][..], &with_len(message)].concat()
}
