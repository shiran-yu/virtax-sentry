//! Where the running kernel keeps the checksum fields of `struct sk_buff`: `__sk_buff` does not have them.

use anyhow::{Context, Result, ensure};
use sentry_common::v2::SkbAt;

const STRUCT: u32 = 4;
const UNION: u32 = 5;

struct Btf<'a> {
    /// Start of each type, by id; id 0 is void.
    types: Vec<usize>,
    raw: &'a [u8],
    strings: usize,
}

impl<'a> Btf<'a> {
    fn u32(&self, at: usize) -> Option<u32> {
        Some(u32::from_ne_bytes(
            self.raw.get(at..at + 4)?.try_into().ok()?,
        ))
    }

    fn parse(raw: &'a [u8]) -> Option<Self> {
        let mut btf = Self {
            types: vec![0],
            raw,
            strings: 0,
        };
        let field = |i: usize| btf.u32(4 * i).map(|v| v as usize);
        (raw.get(..2)? == 0xeb9f_u16.to_ne_bytes()).then_some(())?;
        let head = field(1)?;
        let (mut at, end) = (head + field(2)?, head + field(2)? + field(3)?);
        let strings = head + field(4)?;
        while at < end {
            btf.types.push(at);
            let info = btf.u32(at + 4)?;
            let many = (info & 0xffff) as usize;
            // What follows the 12 bytes that every kind has.
            at += 12
                + match info >> 24 & 0x1f {
                    1 | 14 | 17 => 4,
                    3 => 12,
                    STRUCT | UNION | 15 | 19 => 12 * many,
                    6 | 13 => 8 * many,
                    2 | 7..=12 | 16 | 18 => 0,
                    _ => return None,
                };
        }
        btf.strings = strings;
        Some(btf)
    }

    fn name(&self, at: usize) -> Option<&'a [u8]> {
        let name = self.raw.get(self.strings + self.u32(at)? as usize..)?;
        name.split(|b| *b == 0).next()
    }

    /// Bit offset of a member, also of one inside unnamed structs and unions.
    fn member(&self, at: usize, name: &[u8]) -> Option<u32> {
        let info = self.u32(at + 4)?;
        if !matches!(info >> 24 & 0x1f, STRUCT | UNION) {
            return None;
        }
        (0..info as usize & 0xffff).find_map(|i| {
            let member = at + 12 + 12 * i;
            // With the kind flag the upper 8 bits are the width of a bit field.
            let mask = if info >> 31 == 1 { 0xff_ffff } else { u32::MAX };
            let bits = self.u32(member + 8)? & mask;
            match self.name(member)? {
                found if found == name => Some(bits),
                b"" => {
                    let inner = *self.types.get(self.u32(member + 4)? as usize)?;
                    Some(bits + self.member(inner, name)?)
                }
                _ => None,
            }
        })
    }
}

fn find(raw: &[u8]) -> Result<SkbAt> {
    let btf = Btf::parse(raw).context("not a BTF file")?;
    let skb = btf.types.iter().skip(1).copied().find(|&at| {
        btf.name(at) == Some(b"sk_buff")
            && btf.u32(at + 4).is_some_and(|i| i >> 24 & 0x1f == STRUCT)
    });
    let skb = skb.context("no struct sk_buff")?;
    let bits = |name: &str| {
        let bits = btf.member(skb, name.as_bytes());
        bits.with_context(|| format!("sk_buff has no {name}"))
    };
    let byte = |name: &str| -> Result<u16> {
        let bits = bits(name)?;
        ensure!(bits % 8 == 0, "sk_buff.{name} is a bit field");
        Ok(u16::try_from(bits / 8)?)
    };
    let summed = bits("ip_summed")?;
    Ok(SkbAt {
        head_at: byte("head")?,
        data_at: byte("data")?,
        csum_start_at: byte("csum_start")?,
        csum_offset_at: byte("csum_offset")?,
        ip_summed_at: u16::try_from(summed / 8)?,
        ip_summed_shift: (summed % 8) as u8,
        _p: 0,
    })
}

pub fn skb_offsets() -> Result<SkbAt> {
    let path = "/sys/kernel/btf/vmlinux";
    find(&std::fs::read(path).with_context(|| format!("read {path}"))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_are_found_inside_unnamed_unions_and_bit_fields() {
        let strings = b"\0int\0sk_buff\0head\0data\0csum_start\0csum_offset\0ip_summed\0other\0";
        let name = |of: &str| {
            let of = [b"\0", of.as_bytes(), b"\0"].concat();
            1 + strings.windows(of.len()).position(|w| w == of).unwrap() as u32
        };
        let mut types: Vec<u32> = vec![];
        types.extend([name("int"), 1 << 24, 4, 32]); // 1
        // 2: struct { csum_start: int at 0, csum_offset: int at 16 }
        types.extend([0, STRUCT << 24 | 2, 4]);
        types.extend([name("csum_start"), 1, 0, name("csum_offset"), 1, 16]);
        // 3: union { other: int, struct 2 }
        types.extend([0, UNION << 24 | 2, 4, name("other"), 1, 0, 0, 2, 0]);
        // 4: sk_buff, with the kind flag
        types.extend([name("sk_buff"), 1 << 31 | STRUCT << 24 | 4, 64]);
        types.extend([name("ip_summed"), 1, 2 << 24 | 133, 0, 3, 64]);
        types.extend([name("head"), 1, 192, name("data"), 1, 256]);
        let length = 4 * types.len() as u32;
        let head = [
            u32::from_ne_bytes([0x9f, 0xeb, 1, 0]),
            24,
            0,
            length,
            length,
        ];
        let mut raw: Vec<u8> = head.iter().flat_map(|v| v.to_ne_bytes()).collect();
        raw.extend((strings.len() as u32).to_ne_bytes());
        raw.extend(types.iter().flat_map(|v| v.to_ne_bytes()));
        raw.extend(strings);
        let want = SkbAt {
            head_at: 24,
            data_at: 32,
            csum_start_at: 8,
            csum_offset_at: 10,
            ip_summed_at: 16,
            ip_summed_shift: 5,
            _p: 0,
        };
        assert_eq!(find(&raw).unwrap(), want);
        assert!(find(&raw[..100]).is_err() && find(b"").is_err());
    }

    #[test]
    fn the_running_kernel_has_them() {
        if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            return println!("SKIPPED: this kernel has no BTF");
        }
        let at = skb_offsets().unwrap();
        println!("{at:?}");
        assert_eq!(at.csum_offset_at, at.csum_start_at + 2);
        assert_eq!(at.data_at, at.head_at + 8);
        assert!(at.ip_summed_shift <= 6);
    }
}
