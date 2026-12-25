//! What the gateway needs of the DNS wire format (RFC 1035, 6891). Pure functions.

use std::net::Ipv4Addr;

use anyhow::{Result, bail, ensure};

const HEADER: usize = 12;
const MAX_NAME: usize = 253;
const MAX_JUMPS: usize = 64;
const MAX_ALIASES: usize = 16;
/// A hostile zone could else fill a machine's grants with one answer.
const MAX_ADDRESSES: usize = 16;
/// Largest answer over UDP: a bigger one could arrive in fragments, which carry no port.
pub const MOST_UDP: u16 = 1232;
const PLAIN_UDP: u16 = 512;

pub const NOERROR: u8 = 0;
pub const FORMERR: u8 = 1;
pub const SERVFAIL: u8 = 2;
pub const NXDOMAIN: u8 = 3;
pub const NOTIMP: u8 = 4;
pub const REFUSED: u8 = 5;
/// Its upper bits are in the OPT record.
pub const BADVERS: u8 = 16;

pub const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_OPT: u16 = 41;
pub const CLASS_IN: u16 = 1;

const QR: u8 = 0x80;
const TC: u8 = 0x02;
const RD: u8 = 0x01;
const RA: u8 = 0x80;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// Lower case, without the last dot.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Where the question section ends. As the name is not compressed, a question for the same name
    /// written by `ask` has the same length.
    end: usize,
    /// The asker's datagram size, if it sent an OPT record.
    udp_size: Option<u16>,
    /// The version of EDNS it speaks; we know 0.
    pub edns: u8,
}

struct Record {
    owner: String,
    rtype: u16,
    class: u16,
    ttl: u32,
    /// Offset of the data; type, class, TTL and length are the 10 bytes before it.
    data: usize,
    end: usize,
}

fn word(packet: &[u8], at: usize) -> Result<u16> {
    match packet.get(at..at + 2) {
        Some(b) => Ok(u16::from_be_bytes([b[0], b[1]])),
        None => bail!("cut off at byte {at}"),
    }
}

/// The name at `at` in lower case, and the offset behind it. Only letters, digits, `-` and `_`: a dot
/// inside a label would make two names look the same, and names end up in logs.
fn read_name(packet: &[u8], mut at: usize) -> Result<(String, usize)> {
    let (mut name, mut end, mut jumps) = (String::new(), None, 0);
    loop {
        let Some(&len) = packet.get(at) else {
            bail!("name cut off at byte {at}")
        };
        match len {
            0 => return Ok((name, end.unwrap_or(at + 1))),
            1..=63 => {
                let Some(label) = packet.get(at + 1..at + 1 + usize::from(len)) else {
                    bail!("label cut off at byte {at}")
                };
                if !name.is_empty() {
                    name.push('.');
                }
                ensure!(name.len() + label.len() <= MAX_NAME, "name too long");
                for &b in label {
                    ensure!(
                        b.is_ascii_alphanumeric() || b == b'-' || b == b'_',
                        "byte {b:#04x} in a name"
                    );
                    name.push(char::from(b.to_ascii_lowercase()));
                }
                at += 1 + label.len();
            }
            0xC0.. => {
                jumps += 1;
                ensure!(jumps <= MAX_JUMPS, "compression loop");
                end.get_or_insert(at + 2);
                at = usize::from(word(packet, at)? & 0x3FFF);
            }
            _ => bail!("unknown label type {len:#04x}"),
        }
    }
}

fn read_record(packet: &[u8], at: usize) -> Result<Record> {
    let (owner, at) = read_name(packet, at)?;
    let data = at + 10;
    let end = data + usize::from(word(packet, at + 8)?);
    ensure!(end <= packet.len(), "record cut off");
    Ok(Record {
        owner,
        rtype: word(packet, at)?,
        class: word(packet, at + 2)?,
        ttl: u32::from(word(packet, at + 4)?) << 16 | u32::from(word(packet, at + 6)?),
        data,
        end,
    })
}

/// Whether `packet` is a question at all; anything else gets no answer, or two servers could keep
/// each other busy.
pub fn is_query(packet: &[u8]) -> bool {
    packet.len() >= HEADER && packet[2] & QR == 0
}

pub fn opcode(packet: &[u8]) -> u8 {
    packet[2] >> 3 & 0xF
}

/// The question of a packet that `is_query`.
pub fn read_question(packet: &[u8]) -> Result<Question> {
    ensure!(word(packet, 4)? == 1, "not exactly one question");
    let (name, at) = read_name(packet, HEADER)?;
    let plain = if name.is_empty() { 1 } else { name.len() + 2 };
    ensure!(at == HEADER + plain, "compressed question");
    let mut question = Question {
        name,
        qtype: word(packet, at)?,
        qclass: word(packet, at + 2)?,
        end: at + 4,
        udp_size: None,
        edns: 0,
    };
    let mut at = question.end;
    let records = usize::from(word(packet, 6)?)
        + usize::from(word(packet, 8)?)
        + usize::from(word(packet, 10)?);
    for _ in 0..records {
        let record = read_record(packet, at)?;
        if record.rtype == TYPE_OPT {
            question.udp_size = Some(record.class);
            question.edns = (record.ttl >> 16) as u8;
        }
        at = record.end;
    }
    Ok(question)
}

/// Our own question to the resolver, nothing of the guest's packet in it but name and type.
pub fn ask(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    out.extend_from_slice(&[RD, 0, 0, 1, 0, 0, 0, 0, 0, 1]);
    for label in name.split('.').filter(|label| !label.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    put_opt(&mut out, 0);
    out
}

fn put_opt(out: &mut Vec<u8>, rcode: u8) {
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&MOST_UDP.to_be_bytes());
    out.extend_from_slice(&[rcode >> 4, 0, 0, 0, 0, 0]);
}

/// Whether `reply` answers exactly `query`, one of ours.
pub fn answers(reply: &[u8], query: &[u8], question: &Question) -> bool {
    reply.len() >= question.end
        && reply[..2] == query[..2]
        && reply[2] & QR != 0
        && opcode(reply) == 0
        && reply[4..6] == [0, 1]
        && reply[HEADER..question.end].eq_ignore_ascii_case(&query[HEADER..question.end])
}

/// Some servers, virtax's own too, leave the question out of an error. There is nothing in it to grant.
pub fn is_bare_error(reply: &[u8], query: &[u8]) -> bool {
    reply.len() >= HEADER
        && reply[..2] == query[..2]
        && reply[2] & QR != 0
        && reply[4..6] == [0, 0]
        && rcode(reply) != 0
}

pub fn is_cut(reply: &[u8]) -> bool {
    reply[2] & TC != 0
}

pub fn rcode(reply: &[u8]) -> u8 {
    reply[3] & 0xF
}

fn read_answers(reply: &[u8], question: &Question) -> Result<Vec<Record>> {
    let mut at = question.end;
    let mut out = Vec::new();
    for _ in 0..word(reply, 6)? {
        let record = read_record(reply, at)?;
        at = record.end;
        out.push(record);
    }
    Ok(out)
}

/// The others are never a server elsewhere. Which of the rest is forbidden (private ranges, machines, nodes) sentryd
/// decides: only it knows the exceptions of the policy.
pub fn usable(ip: &Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    first != 0 && first < 224 && !ip.is_loopback() && !ip.is_link_local()
}

/// The addresses of the asked name, over its aliases, and the shortest TTL on the way.
pub fn addresses(reply: &[u8], question: &Question) -> Result<(Vec<Ipv4Addr>, u32)> {
    let mut records = read_answers(reply, question)?;
    records.retain(|r| r.class == CLASS_IN);
    let (mut name, mut ttl) = (question.name.clone(), u32::MAX);
    for _ in 0..=MAX_ALIASES {
        let of_name = |rtype| {
            let name = &name;
            records
                .iter()
                .filter(move |r| r.rtype == rtype && r.owner == *name)
        };
        if let Some(alias) = of_name(TYPE_CNAME).next() {
            ttl = ttl.min(alias.ttl);
            let (target, end) = read_name(reply, alias.data)?;
            ensure!(end == alias.end, "an alias that is not one name");
            name = target;
            continue;
        }
        let mut ips = Vec::new();
        for record in of_name(TYPE_A) {
            let Ok(octets) = <[u8; 4]>::try_from(&reply[record.data..record.end]) else {
                bail!("address of {} bytes", record.end - record.data)
            };
            ttl = ttl.min(record.ttl);
            let ip = Ipv4Addr::from(octets);
            if ips.len() < MAX_ADDRESSES && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        return Ok((ips, ttl));
    }
    bail!("too many aliases")
}

pub fn address_records(ips: &[Ipv4Addr], ttl: u32) -> (u16, Vec<u8>) {
    let mut out = Vec::new();
    for ip in ips {
        out.extend_from_slice(&[0xC0, HEADER as u8]);
        out.extend_from_slice(&TYPE_A.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&[0, 4]);
        out.extend_from_slice(&ip.octets());
    }
    (ips.len() as u16, out)
}

/// The answer to the guest's `packet`; `question` is None if it could not be read. An answer that does
/// not fit goes out empty and marked as cut, so that the guest asks again over TCP.
pub fn reply(
    packet: &[u8],
    question: Option<&Question>,
    rcode: u8,
    (count, records): (u16, &[u8]),
    tcp: bool,
) -> Vec<u8> {
    let mut out = packet[..2].to_vec();
    out.push(QR | packet[2] & (0x78 | RD));
    out.push(RA | (rcode & 0xF));
    let opt = question.is_some_and(|q| q.udp_size.is_some());
    out.extend_from_slice(&[0, u8::from(question.is_some())]);
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, u8::from(opt)]);
    let Some(question) = question else { return out };
    out.extend_from_slice(&packet[HEADER..question.end]);
    let limit = match (tcp, question.udp_size) {
        (true, _) => u16::MAX,
        (false, None) => PLAIN_UDP,
        (false, Some(size)) => size.clamp(PLAIN_UDP, MOST_UDP),
    };
    if out.len() + records.len() + 11 * usize::from(opt) > usize::from(limit) {
        out[2] |= TC;
        out[6..8].fill(0);
    } else {
        out.extend_from_slice(records);
    }
    if opt {
        put_opt(&mut out, rcode);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(name: &str, qtype: u16) -> (Vec<u8>, Question) {
        let packet = ask(7, name, qtype);
        let question = read_question(&packet).unwrap();
        (packet, question)
    }

    /// An answer to `query` with these records: owner as wire bytes, type, TTL, data.
    fn answer(query: &[u8], question: &Question, found: &[(&[u8], u16, u32, &[u8])]) -> Vec<u8> {
        let mut out = query[..question.end].to_vec();
        out[2] |= QR;
        out[6..8].copy_from_slice(&(found.len() as u16).to_be_bytes());
        out[10..12].fill(0);
        for (owner, rtype, ttl, data) in found {
            out.extend_from_slice(owner);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    const SELF: &[u8] = &[0xC0, 12];

    #[test]
    fn a_question_is_read_back() {
        let (packet, question) = asked("API.GitHub.com", TYPE_A);
        assert_eq!(question.name, "api.github.com");
        assert_eq!((question.qtype, question.qclass), (TYPE_A, CLASS_IN));
        assert_eq!(question.udp_size, Some(MOST_UDP));
        assert!(is_query(&packet));
        for cut in 0..packet.len() {
            assert!(
                !is_query(&packet[..cut]) || read_question(&packet[..cut]).is_err(),
                "{cut}"
            );
        }
    }

    #[test]
    fn names_with_other_bytes_or_loops_are_refused() {
        for bad in [
            "a b.example",
            "a\nb.example",
            "a\u{1b}b.example",
            "é.example",
        ] {
            assert!(read_question(&ask(1, bad, TYPE_A)).is_err(), "{bad:?}");
        }
        let (mut dotted, _) = asked("api-github.com", TYPE_A);
        dotted[16] = b'.';
        assert!(read_question(&dotted).is_err());
        let mut own = ask(1, "a", TYPE_A);
        own[12..14].copy_from_slice(SELF);
        assert!(read_question(&own).is_err());
        assert!(read_question(&ask(1, &["a"; 128].join("."), TYPE_A)).is_err());
        assert!(read_question(&ask(1, &["a"; 127].join("."), TYPE_A)).is_ok());
    }

    #[test]
    fn addresses_follow_the_aliases_of_the_asked_name_only() {
        let (query, question) = asked("api.github.com", TYPE_A);
        // "lb" and a pointer to github.com inside the question.
        let lb: &[u8] = &[2, b'l', b'b', 0xC0, 16];
        let reply = answer(
            &query,
            &question,
            &[
                (lb, TYPE_A, 90, &[140, 82, 121, 6]),
                (SELF, TYPE_CNAME, 30, lb),
                (lb, TYPE_A, 600, &[140, 82, 121, 5]),
                (&[0xC0, 16], TYPE_A, 1, &[6, 6, 6, 6]),
            ],
        );
        assert!(answers(&reply, &query, &question));
        let (ips, ttl) = addresses(&reply, &question).unwrap();
        assert_eq!(
            ips,
            [
                Ipv4Addr::new(140, 82, 121, 6),
                Ipv4Addr::new(140, 82, 121, 5)
            ]
        );
        assert_eq!(ttl, 30);
        let round = answer(&query, &question, &[(SELF, TYPE_CNAME, 30, SELF)]);
        assert!(addresses(&round, &question).is_err());
    }

    #[test]
    fn one_answer_brings_sixteen_addresses_at_most() {
        let (query, question) = asked("many.example", TYPE_A);
        let data: Vec<[u8; 4]> = (0..200).map(|i| [9, 9, 9, i]).collect();
        let found: Vec<_> = data.iter().map(|ip| (SELF, TYPE_A, 60, &ip[..])).collect();
        let reply = answer(&query, &question, &found);
        assert_eq!(addresses(&reply, &question).unwrap().0.len(), 16);
    }

    #[test]
    fn an_alias_is_one_name_and_nothing_more() {
        let (query, question) = asked("api.github.com", TYPE_A);
        let lb: &[u8] = &[2, b'l', b'b', 0xC0, 16];
        // The first lacks its end: read on, it would take in the next record.
        for data in [&[1, b'x'][..], &[lb, &[0]].concat()] {
            let found = [
                (SELF, TYPE_CNAME, 30, data),
                (lb, TYPE_A, 60, &[9, 9, 9, 9][..]),
            ];
            let reply = answer(&query, &question, &found);
            assert!(addresses(&reply, &question).is_err(), "{data:?}");
        }
    }

    #[test]
    fn no_input_panics() {
        let (query, question) = asked("api.github.com", TYPE_A);
        let good = answer(&query, &question, &[(SELF, TYPE_A, 60, &[1, 2, 3, 4])]);
        let (mut seed, mut deep) = (1u32, 0);
        for _ in 0..200_000 {
            let mut packet = good.clone();
            for _ in 0..1 + seed % 4 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let at = (seed >> 8) as usize % packet.len();
                packet[at] = seed as u8;
            }
            if seed & 0x300 == 0 {
                packet.truncate(1 + (seed >> 16) as usize % packet.len());
            }
            if is_query(&packet) {
                let read = read_question(&packet).ok();
                reply(&packet, read.as_ref(), FORMERR, (0, &[]), false);
            }
            if answers(&packet, &query, &question) {
                deep += u32::from(addresses(&packet, &question).is_err());
            }
        }
        assert!(
            deep > 1000,
            "only {deep} broken answers got as far as their records"
        );
    }
}
