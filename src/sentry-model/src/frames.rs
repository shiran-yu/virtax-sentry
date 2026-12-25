//! `classify` against what the host and a receiver make of the same frame.

use sentry_common::hello::{Frame, classify};

/// Payload range the receiver ends up with, or `None` if none arrives.
/// `Err`: something else than this one frame decides what it reads.
fn received(f: &Frame) -> Result<Option<(u32, u32)>, &'static str> {
    let ihl = (f.version_ihl & 15) as u32 * 4;
    if f.version_ihl >> 4 != 4 || ihl < 20 {
        return Ok(None);
    }
    if ihl > 20 {
        return Err("IP options may route it elsewhere");
    }
    let end = if f.gso_size != 0 {
        // The host cuts the frame by its real length and writes new IP lengths.
        f.len
    } else {
        if f.total == 0 || 14 + f.total as u32 > f.len {
            return Ok(None);
        }
        14 + f.total as u32
    };
    if f.fragment & 0x3fff != 0 {
        return Err("a fragment is put together with others");
    }
    // Ethernet pads up to 60 bytes. More behind the packet would leave the host unread.
    if f.gso_size == 0 && end != f.len && f.len > 60 {
        return Err("bytes follow the IP packet");
    }
    let at = 14 + ihl + (f.offset >> 4) as u32 * 4;
    if f.offset >> 4 < 5 || at > end {
        return Ok(None);
    }
    Ok(Some((at, end - at)))
}

/// Every frame of a small grid. Returns the number checked, or a frame that
/// `classify` reads differently from its receiver.
pub fn check<const R: u32>() -> Result<u64, String> {
    let mut n = 0;
    // The large ones are GSO frames that have no room for their length, and just not so.
    for len in (34..=130u32).chain([65548, 65549, 65550, 70000, 200_000]) {
        for total in (0..=130u16).chain([(len - 14) as u16, 0xffff]) {
            for gso_size in [0, 20] {
                for version_ihl in [0x44, 0x45, 0x46, 0x4f, 0x55, 0x65] {
                    for offset in (0..=15u8).map(|v| v << 4) {
                        for fragment in [0, 0x4000, 0x2000, 1, 0x3fff] {
                            let f = Frame {
                                len,
                                gso_size,
                                version_ihl,
                                total,
                                fragment,
                                offset,
                                ..Frame::default()
                            };
                            n += 1;
                            let Ok(s) = classify::<R>(&f) else { continue };
                            match received(&f) {
                                Ok(None) => {
                                    return Err(format!("{f:?}: passes, but nobody reads it"));
                                }
                                Ok(Some(r)) if r == (s.at, s.len) => {}
                                Ok(Some(r)) => {
                                    return Err(format!(
                                        "{f:?}: classify {:?}, receiver {r:?}",
                                        (s.at, s.len)
                                    ));
                                }
                                Err(e) => return Err(format!("{f:?}: passes, but {e}")),
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(n)
}
