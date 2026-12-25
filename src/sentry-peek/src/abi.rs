//! The two read-only calls of /dev/virtax-control, after worker/kernel/zig/abi.zig (GPL-2.0-only OR MIT), ABI 2.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

pub const PAGE: usize = 4096;
const ABI: &str = "/sys/module/virtax_host/parameters/abi";
const KNOWN: &str = "2";

type Name = [u8; 64];

#[repr(C)]
struct Read {
    region: Name,
    from: u64,
    size: u64,
    buffer: u64,
    zeros: u64,
    capacity: u64,
    count: u64,
    failure: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Listed {
    region: Name,
    own: Name,
    memory: Name,
    size: u64,
    held: u64,
    away: u64,
    taken: u32,
    mapped: u32,
}

#[repr(C)]
struct Regions {
    entries: u64,
    capacity: u64,
    from: u64,
    count: u64,
    total: u64,
}

const fn read_write(number: u64, size: usize) -> u64 {
    3 << 30 | (size as u64) << 16 | (b'x' as u64) << 8 | number
}

const READ: u64 = read_write(14, size_of::<Read>());
const REGIONS: u64 = read_write(16, size_of::<Regions>());

#[derive(Debug, Clone)]
pub struct Region {
    pub name: String,
    pub memory: String,
    pub size: u64,
    pub taken: bool,
}

fn text(name: &Name) -> String {
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    String::from_utf8_lossy(&name[..end]).into_owned()
}

/// The host module's control device, opened without write access.
pub struct Control(File);

impl Control {
    pub fn open() -> io::Result<Self> {
        let speaks = std::fs::read_to_string(ABI)?;
        if speaks.trim() != KNOWN {
            return Err(io::Error::other(format!(
                "the host module speaks ABI {}, not {KNOWN}",
                speaks.trim()
            )));
        }
        File::open("/dev/virtax-control").map(Self)
    }

    fn call<T>(&self, command: u64, argument: &mut T) -> io::Result<()> {
        // SAFETY: both callers pass the struct the command takes, and what it points at lives through the call.
        match unsafe { libc::ioctl(self.0.as_raw_fd(), command as _, argument as *mut T) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn regions(&self) -> io::Result<Vec<Region>> {
        const AT_ONCE: usize = 256;
        let mut all = Vec::new();
        loop {
            let none = Listed {
                region: [0; 64],
                own: [0; 64],
                memory: [0; 64],
                size: 0,
                held: 0,
                away: 0,
                taken: 0,
                mapped: 0,
            };
            let mut entries = vec![none; AT_ONCE];
            let mut asked = Regions {
                entries: entries.as_mut_ptr() as u64,
                capacity: AT_ONCE as u64,
                from: all.len() as u64,
                count: 0,
                total: 0,
            };
            self.call(REGIONS, &mut asked)?;
            let count = (asked.count as usize).min(AT_ONCE);
            all.extend(entries[..count].iter().map(|e| Region {
                name: text(&e.region),
                memory: text(&e.memory),
                size: e.size,
                taken: e.taken != 0,
            }));
            if count == 0 || all.len() as u64 >= asked.total {
                return Ok(all);
            }
        }
    }

    /// One page of a region as its machine sees it now. Pages put away are read, not brought back.
    pub fn read(&self, region: &str, from: u64, into: &mut [u8; PAGE]) -> io::Result<()> {
        // A page of zeros is only named, never copied.
        into.fill(0);
        let mut zeros = [0u64; 4];
        let mut name = [0; 64];
        name.get_mut(..region.len())
            .filter(|_| region.len() < 64)
            .ok_or(io::ErrorKind::InvalidInput)?
            .copy_from_slice(region.as_bytes());
        let mut asked = Read {
            region: name,
            from,
            size: PAGE as u64,
            buffer: into.as_mut_ptr() as u64,
            zeros: zeros.as_mut_ptr() as u64,
            capacity: 2,
            count: 0,
            failure: 0,
            reserved: 0,
        };
        self.call(READ, &mut asked)?;
        match asked.failure {
            0 => Ok(()),
            2 => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the region is gone",
            )),
            other => Err(io::Error::other(format!(
                "the host module failed with {other}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_structs_have_the_sizes_the_module_reads() {
        assert_eq!(
            (size_of::<Read>(), size_of::<Listed>(), size_of::<Regions>()),
            (120, 224, 40)
        );
        assert_eq!((READ, REGIONS), (0xc078_780e, 0xc028_7810));
    }
}
