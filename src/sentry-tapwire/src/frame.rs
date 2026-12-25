//! Guest frames with their virtio header, and the way back from a captured frame to TCP bytes.
use std::net::Ipv4Addr;

pub const VM_MAC: [u8; 6] = [2, 0, 10, 64, 0, 2];
pub const GW_MAC: [u8; 6] = [2, 0, 10, 64, 0, 1];
/// Largest TCP payload of one frame on the wire: virtax's guest MTU of 1450 less 40.
pub const MSS: usize = 1410;
/// The model server sits behind hops that a frame with a smaller TTL does not survive.
pub const HOPS: u8 = 8;

pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const PSH: u8 = 8;
pub const ACK: u8 = 16;
pub const URG: u8 = 32;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Csum {
    /// The guest computed it.
    Full,
    /// Left to the device, as every Linux guest does.
    Partial,
    /// The guest computed one the peer will refuse.
    Bad,
    /// Partial, but start and offset (counted from the TCP payload) point into the payload.
    Aimed(u16, u16),
}

#[derive(Clone, Debug)]
pub struct Seg {
    /// Offset in the stream; -1 is the SYN.
    pub at: i64,
    pub flags: u8,
    pub urg: u16,
    pub ttl: u8,
    pub csum: Csum,
    pub ip_opts: u8,
    pub tcp_opts: u8,
    pub data: Vec<u8>,
    /// Bytes behind the end that the IP header states.
    pub tail: Vec<u8>,
    /// Cut the IP packet into two fragments, the first with this many bytes behind the IP header.
    pub fragment: Option<usize>,
}

impl Seg {
    pub fn new(at: i64, data: &[u8]) -> Self {
        let csum = if data.len() > MSS {
            Csum::Partial
        } else {
            Csum::Full
        };
        Seg {
            at,
            flags: ACK | PSH,
            urg: 0,
            ttl: 64,
            csum,
            ip_opts: 0,
            tcp_opts: 0,
            data: data.to_vec(),
            tail: vec![],
            fragment: None,
        }
    }
    pub fn csum(mut self, c: Csum) -> Self {
        // the tun driver takes a GSO frame only with a partial checksum over the TCP header
        if self.data.len() <= MSS {
            self.csum = c;
        }
        self
    }
    pub fn ttl(mut self, ttl: u8) -> Self {
        self.ttl = ttl;
        self
    }
}

#[derive(Clone, Copy)]
pub struct Flow {
    pub vm: Ipv4Addr,
    pub peer: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
    pub isn: u32,
}

pub fn sum(data: &[u8], start: u32) -> u32 {
    let mut s = start;
    for w in data.chunks(2) {
        s += u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0));
        s = (s & 0xffff) + (s >> 16);
    }
    s
}

fn pseudo(src: Ipv4Addr, dst: Ipv4Addr, len: usize) -> u32 {
    sum(&dst.octets(), sum(&src.octets(), 6 + len as u32))
}

fn ip_header(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    opts: u8,
    ttl: u8,
    id: u16,
    frag: u16,
    body: usize,
) -> Vec<u8> {
    let ihl = 20 + opts as usize;
    let mut h = vec![0x40 | (ihl / 4) as u8, 0];
    h.extend(((ihl + body) as u16).to_be_bytes());
    h.extend(id.to_be_bytes());
    h.extend(frag.to_be_bytes());
    h.extend([ttl, 6, 0, 0]);
    h.extend(src.octets());
    h.extend(dst.octets());
    h.resize(ihl, 1); // NOP options
    let c = !(sum(&h, 0) as u16);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h
}

fn tcp(src: Ipv4Addr, dst: Ipv4Addr, ports: (u16, u16), seq: u32, ack: u32, s: &Seg) -> Vec<u8> {
    let hlen = 20 + s.tcp_opts as usize;
    let mut t = Vec::with_capacity(hlen + s.data.len());
    t.extend(ports.0.to_be_bytes());
    t.extend(ports.1.to_be_bytes());
    t.extend(seq.to_be_bytes());
    t.extend(ack.to_be_bytes());
    t.extend([((hlen / 4) as u8) << 4, s.flags, 0xff, 0xff, 0, 0]);
    t.extend(s.urg.to_be_bytes());
    t.resize(hlen, 1);
    t.extend(&s.data);
    let p = pseudo(src, dst, t.len());
    let c = match s.csum {
        Csum::Partial => p as u16,
        Csum::Full => !(sum(&t, p) as u16),
        Csum::Bad => !(sum(&t, p) as u16) ^ 0x5555,
        Csum::Aimed(start, off) => {
            // the checksum has to fit what the device leaves behind
            let (a, z) = (hlen + start as usize, hlen + (start + off) as usize);
            let left = !(sum(&t[a..], 0) as u16);
            let mut after = t.clone();
            after[z..z + 2].copy_from_slice(&left.to_be_bytes());
            !(sum(&after, p) as u16)
        }
    };
    t[16..18].copy_from_slice(&c.to_be_bytes());
    t
}

/// The frames of one guest segment, each behind the 12-byte virtio header upstream's VMM uses.
pub fn guest(f: &Flow, s: &Seg, ack: u32, id: u16) -> Vec<Vec<u8>> {
    let seq = f.isn.wrapping_add(1).wrapping_add(s.at as u32);
    let ack = if s.flags & ACK != 0 { ack } else { 0 };
    let t = tcp(f.vm, f.peer, (f.sport, f.dport), seq, ack, s);
    let l4 = 34 + u16::from(s.ip_opts);
    let hdr = t.len() - s.data.len();
    let mut v = [0u8; 12];
    match s.csum {
        Csum::Partial => {
            v[0] = 1;
            v[6..8].copy_from_slice(&l4.to_le_bytes());
            v[8..10].copy_from_slice(&16u16.to_le_bytes());
        }
        Csum::Aimed(start, off) => {
            v[0] = 1;
            v[6..8].copy_from_slice(&(l4 + hdr as u16 + start).to_le_bytes());
            v[8..10].copy_from_slice(&off.to_le_bytes());
        }
        _ => {}
    }
    if s.data.len() > MSS {
        v[1] = 1; // VIRTIO_NET_HDR_GSO_TCPV4
        v[2..4].copy_from_slice(&(l4 + hdr as u16).to_le_bytes());
        v[4..6].copy_from_slice(&(MSS as u16).to_le_bytes());
    }
    let whole = |frag: u16, body: &[u8]| {
        let mut o = v.to_vec();
        o.extend(GW_MAC);
        o.extend(VM_MAC);
        o.extend([8, 0]);
        o.extend(ip_header(
            f.vm,
            f.peer,
            s.ip_opts,
            s.ttl,
            id,
            frag,
            body.len(),
        ));
        o.extend(body);
        o.extend(&s.tail);
        o
    };
    match s.fragment {
        Some(n) => vec![whole(0x2000, &t[..n]), whole((n / 8) as u16, &t[n..])],
        None => vec![whole(0x4000, &t)],
    }
}

/// A frame of the server, for the far end of the wire.
pub fn server(f: &Flow, flags: u8, seq: u32, ack: u32, data: &[u8]) -> Vec<u8> {
    let mut s = Seg::new(0, data);
    s.flags = flags;
    let t = tcp(f.peer, f.vm, (f.dport, f.sport), seq, ack, &s);
    let mut o = [VM_MAC, GW_MAC].concat();
    o.extend([8, 0]);
    o.extend(ip_header(f.peer, f.vm, 0, 60, 7, 0x4000, t.len()));
    o.extend(t);
    o
}

/// One TCP segment as the server's stack accepts it.
#[derive(Debug, Clone)]
pub struct Arrived {
    pub at: i64,
    pub flags: u8,
    pub urg: u16,
    pub data: Vec<u8>,
}

/// Joins IP fragments and drops what a server would drop: bad header or checksum, TTL spent on the way.
#[derive(Default)]
pub struct Receiver {
    parts: Vec<(u16, usize, bool, Vec<u8>)>,
}

impl Receiver {
    pub fn take(&mut self, f: &Flow, eth: &[u8]) -> Option<Arrived> {
        let ip = eth.get(14..)?;
        if eth[12..14] != [8, 0] || ip.len() < 20 || ip[0] >> 4 != 4 {
            return None;
        }
        let ihl = (ip[0] & 15) as usize * 4;
        let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        if ihl < 20 || total < ihl || ip.len() < total || sum(&ip[..ihl], 0) != 0xffff {
            return None;
        }
        if ip[8] <= HOPS
            || ip[9] != 6
            || ip[12..16] != f.vm.octets()
            || ip[16..20] != f.peer.octets()
        {
            return None;
        }
        let frag = u16::from_be_bytes([ip[6], ip[7]]);
        let (at, more) = ((frag & 0x1fff) as usize * 8, frag & 0x2000 != 0);
        if at == 0 && !more {
            return Self::segment(f, &ip[ihl..total]);
        }
        let id = u16::from_be_bytes([ip[4], ip[5]]);
        self.parts.push((id, at, more, ip[ihl..total].to_vec()));
        let mut mine: Vec<_> = self.parts.iter().filter(|p| p.0 == id).collect();
        mine.sort_by_key(|p| p.1);
        let mut t = vec![];
        for p in &mine {
            if p.1 != t.len() {
                return None;
            }
            t.extend(&p.3);
        }
        if mine.last()?.2 {
            None
        } else {
            Self::segment(f, &t)
        }
    }

    fn segment(f: &Flow, t: &[u8]) -> Option<Arrived> {
        if t.len() < 20 || sum(t, pseudo(f.vm, f.peer, t.len())) != 0xffff {
            return None;
        }
        let hlen = (t[12] >> 4) as usize * 4;
        if hlen < 20
            || hlen > t.len()
            || t[..2] != f.sport.to_be_bytes()
            || t[2..4] != f.dport.to_be_bytes()
        {
            return None;
        }
        let seq = u32::from_be_bytes(t[4..8].try_into().unwrap());
        let mut at = i64::from(seq.wrapping_sub(f.isn.wrapping_add(1)) as i32);
        if t[13] & SYN != 0 {
            at += 1; // the SYN takes one number, its data starts behind it
        }
        Some(Arrived {
            at,
            flags: t[13],
            urg: u16::from_be_bytes([t[18], t[19]]),
            data: t[hlen..].to_vec(),
        })
    }
}
