//! RTM_NEWLINK listener that reports a new device at once.

use std::collections::HashSet;
use std::ffi::c_void;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use tokio::sync::mpsc;
use tracing::warn;

const AF_NETLINK: i32 = 16;
const SOCK_RAW_CLOEXEC: i32 = 3 | 0o2_000_000;
const NETLINK_ROUTE: i32 = 0;
const RTMGRP_LINK: u32 = 1;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
/// `nlmsghdr`, and `ifinfomsg` behind it.
const HEADER: usize = 16;
const INFO: usize = 16;

/// A device came or went: a machine's TAP, or one the exit gate has to know. Upstream's VIRTAX_TAPS entry
/// follows a new TAP 5 to 28 ms later, behind its last message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkChange {
    New { ifindex: u32 },
    Gone { ifindex: u32 },
}

/// Reports changes until the receiver is gone. What is lost here the sweep's timer finds.
pub fn spawn(changes: mpsc::Sender<LinkChange>) {
    let socket = match subscribe() {
        Ok(socket) => socket,
        Err(error) => {
            warn!(%error, "no link messages: new devices are found by the timer alone");
            return;
        }
    };
    std::thread::spawn(move || {
        let mut known = HashSet::new();
        let mut buf = [0u8; 32 << 10];
        while !changes.is_closed() {
            // SAFETY: the buffer is valid for its length.
            let n = unsafe { recv(socket.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            let Ok(n) = usize::try_from(n) else {
                // ENOBUFS: messages were lost. Forget the known ones, so that the next message of each reports it.
                known.clear();
                warn!(error = %io::Error::last_os_error(), "link messages were lost");
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            };
            for change in link_changes(&buf[..n]) {
                // Each new device sends several messages; one is enough.
                let report = match change {
                    LinkChange::New { ifindex } => known.insert(ifindex),
                    LinkChange::Gone { ifindex } => {
                        known.remove(&ifindex);
                        true
                    }
                };
                if report {
                    let _ = changes.try_send(change);
                }
            }
        }
    });
}

fn subscribe() -> io::Result<OwnedFd> {
    // SAFETY: plain system calls; the descriptor is owned right after the check.
    unsafe {
        let fd = socket(AF_NETLINK, SOCK_RAW_CLOEXEC, NETLINK_ROUTE);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let address = SockaddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups: RTMGRP_LINK,
        };
        if bind(fd.as_raw_fd(), &address, size_of::<SockaddrNl>() as u32) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }
}

/// What the link messages of one datagram say.
fn link_changes(mut buf: &[u8]) -> Vec<LinkChange> {
    let mut out = Vec::new();
    while let Some((kind, body, rest)) = message(buf) {
        buf = rest;
        if !(kind == RTM_NEWLINK || kind == RTM_DELLINK) || body.len() < INFO {
            continue;
        }
        // An AF_BRIDGE message (7) tells of a bridge port, and its DELLINK leaves the device alive.
        if body[0] != 0 {
            continue;
        }
        let ifindex = u32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
        out.push(if kind == RTM_NEWLINK {
            LinkChange::New { ifindex }
        } else {
            LinkChange::Gone { ifindex }
        });
    }
    out
}

/// The first message: its type, what follows its header, and the messages behind it.
fn message(buf: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let len = u32::from_ne_bytes(buf.get(..4)?.try_into().ok()?) as usize;
    let kind = u16::from_ne_bytes(buf.get(4..6)?.try_into().ok()?);
    let body = buf.get(HEADER..len)?;
    let next = len.next_multiple_of(4).min(buf.len());
    Some((kind, body, &buf[next..]))
}

#[repr(C)]
struct SockaddrNl {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

unsafe extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn bind(fd: i32, address: *const SockaddrNl, len: u32) -> i32;
    fn recv(fd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(kind: u16, family: u8, ifindex: u32) -> Vec<u8> {
        // IFLA_IFNAME "a"
        let attributes = [6, 0, 3, 0, b'a', 0, 0, 0];
        let mut out = Vec::new();
        out.extend(((HEADER + INFO + attributes.len()) as u32).to_ne_bytes());
        out.extend(kind.to_ne_bytes());
        out.extend([0; 10]);
        out.extend([family, 0, 1, 0]);
        out.extend(ifindex.to_ne_bytes());
        out.extend([0; 8]);
        out.extend(attributes);
        out
    }

    #[test]
    fn devices_are_found_among_other_messages() {
        let mut buf = link(RTM_NEWLINK, 0, 7);
        buf.extend(link(20, 0, 9));
        buf.extend(link(RTM_DELLINK, 7, 10));
        buf.extend(link(RTM_DELLINK, 0, 11));
        assert_eq!(
            link_changes(&buf),
            [
                LinkChange::New { ifindex: 7 },
                LinkChange::Gone { ifindex: 11 }
            ]
        );
    }

    #[test]
    fn cut_messages_end_the_walk() {
        let whole = link(RTM_NEWLINK, 0, 7);
        for n in 0..whole.len() {
            assert!(link_changes(&whole[..n]).is_empty(), "{n} bytes");
        }
        // Lengths of 0 must not loop.
        assert!(link_changes(&[0; 64]).is_empty());
    }
}
