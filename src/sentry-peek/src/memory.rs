//! Guest memory by physical and by kernel virtual address. Every byte read here is the guest's to forge.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::abi::{Control, PAGE};

/// Why no answer is given. Never replaced by a guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unknown {
    /// The memory could not be read.
    Host(String),
    /// Not the kernel the offset table is for.
    Kernel(&'static str),
    /// A pointer led nowhere, or a structure did not fit together: the guest moved, or lies.
    Torn(&'static str),
    /// More than this reader is willing to walk.
    TooMuch(&'static str),
}

pub type Known<T> = Result<T, Unknown>;
pub type Page = [u8; PAGE];

/// Where guest memory comes from: a machine's region, or a file in tests.
pub trait Source {
    fn size(&self) -> u64;
    fn page(&self, offset: u64, into: &mut Page) -> Known<()>;
    /// Asked at every step, as work on pages that are read already takes time too.
    fn in_time(&self) -> Known<()> {
        Ok(())
    }
}

pub struct Machine<'a> {
    pub control: &'a Control,
    pub region: String,
    pub size: u64,
}

impl Source for Machine<'_> {
    fn size(&self) -> u64 {
        self.size
    }

    fn page(&self, offset: u64, into: &mut Page) -> Known<()> {
        self.control
            .read(&self.region, offset, into)
            .map_err(|e| Unknown::Host(e.to_string()))
    }
}

/// The memory file of a machine under QEMU, which places memory the same way up to 2 GiB: for tests without virtax.
pub struct Raw {
    pub file: std::fs::File,
    pub size: u64,
}

impl Source for Raw {
    fn size(&self) -> u64 {
        self.size
    }

    fn page(&self, offset: u64, into: &mut Page) -> Known<()> {
        std::os::unix::fs::FileExt::read_exact_at(&self.file, into, offset)
            .map_err(|e| Unknown::Host(e.to_string()))
    }
}

// worker/vmm/src/vm/arch/x86_64/layout.rs: memory above 3 GiB continues at 4 GiB.
const LOW_END: u64 = 0xc000_0000;
const HIGH: u64 = 1 << 32;
const PRESENT: u64 = 1;
const LARGE: u64 = 1 << 7;
pub const ADDRESS: u64 = 0x000f_ffff_ffff_f000;

/// One look at the guest: each page is read once and kept, so a second look must be a new view.
pub struct View<'a> {
    source: &'a dyn Source,
    pages: RefCell<HashMap<u64, Rc<Page>>>,
    pub reads: Cell<u64>,
    steps: Cell<u64>,
    pub root: Cell<Option<Root>>,
    pub until: Cell<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Root {
    pub table: u64,
    pub levels: u32,
}

/// A walk that wants more pages than this is given up: 256 MiB of guest memory.
const MOST_PAGES: u64 = 65_536;
/// For all looks of one question together. An ordinary user of the guest can make each of them long.
pub const MOST_TIME: Duration = Duration::from_secs(1);
/// The same few pages can be made to lead round for ever, so the work on them is bounded too.
const MOST_STEPS: u64 = 4_000_000;

impl<'a> View<'a> {
    pub fn new(source: &'a dyn Source, root: Option<Root>) -> Self {
        Self {
            source,
            pages: RefCell::default(),
            reads: Cell::new(0),
            steps: Cell::new(0),
            root: Cell::new(root),
            until: Cell::new(Instant::now() + MOST_TIME),
        }
    }

    /// Where physical addresses end.
    pub fn top(&self) -> u64 {
        match self.source.size() {
            size @ 0..=LOW_END => size,
            size => size - LOW_END + HIGH,
        }
    }

    fn page(&self, physical: u64, keep: bool) -> Known<Rc<Page>> {
        let offset = match physical {
            0..LOW_END => physical,
            HIGH.. => physical - HIGH + LOW_END,
            _ => return Err(Unknown::Torn("an address in the device hole")),
        } & !(PAGE as u64 - 1);
        if offset >= self.source.size() {
            return Err(Unknown::Torn("an address outside the machine's memory"));
        }
        if let Some(page) = self.pages.borrow().get(&offset) {
            return Ok(page.clone());
        }
        if self.reads.get() >= MOST_PAGES {
            return Err(Unknown::TooMuch("pages"));
        }
        self.in_time()?;
        self.reads.set(self.reads.get() + 1);
        let mut page = [0; PAGE];
        self.source.page(offset, &mut page)?;
        let page = Rc::new(page);
        if keep {
            self.pages.borrow_mut().insert(offset, page.clone());
        }
        Ok(page)
    }

    fn in_time(&self) -> Known<()> {
        if Instant::now() < self.until.get() {
            Ok(())
        } else {
            Err(Unknown::TooMuch("time"))
        }
    }

    pub fn physical(&self, at: u64, into: &mut [u8]) -> Known<()> {
        self.copy(at, into, true)
    }

    fn copy(&self, mut at: u64, mut into: &mut [u8], keep: bool) -> Known<()> {
        while !into.is_empty() {
            let start = at as usize % PAGE;
            let (now, rest) = into.split_at_mut(into.len().min(PAGE - start));
            now.copy_from_slice(&self.page(at, keep)?[start..start + now.len()]);
            at += now.len() as u64;
            into = rest;
        }
        Ok(())
    }

    pub fn physical_u64(&self, at: u64) -> Known<u64> {
        let mut bytes = [0; 8];
        self.physical(at, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// The physical address behind a kernel virtual one, by the guest's own page tables.
    pub fn translate(&self, at: u64) -> Known<u64> {
        let root = self
            .root
            .get()
            .ok_or(Unknown::Kernel("no page table yet"))?;
        let bits = 12 + 9 * root.levels;
        // Kernel half only: a pointer to user memory is never followed.
        if at >> (bits - 1) != u64::MAX >> (bits - 1) {
            return Err(Unknown::Torn("a pointer that is not the kernel's"));
        }
        let mut table = root.table;
        for level in (0..root.levels).rev() {
            let shift = 12 + 9 * level;
            let entry = self.physical_u64(table + (at >> shift & 511) * 8)?;
            if entry & PRESENT == 0 {
                return Err(Unknown::Torn("a pointer to nothing mapped"));
            }
            let within = (1u64 << shift) - 1;
            if level == 0 || (level <= 2 && entry & LARGE != 0) {
                return Ok(entry & ADDRESS & !within | at & within);
            }
            table = entry & ADDRESS;
        }
        unreachable!("level 0 returns")
    }

    pub fn read(&self, base: u64, offset: u64, into: &mut [u8]) -> Known<()> {
        self.walk(base, offset, into, true)
    }

    /// `read` for tables that a guest's user can make as long as he likes: their pages are not kept.
    pub fn pass(&self, base: u64, offset: u64, into: &mut [u8]) -> Known<()> {
        self.walk(base, offset, into, false)
    }

    fn walk(&self, base: u64, offset: u64, mut into: &mut [u8], keep: bool) -> Known<()> {
        self.source.in_time()?;
        self.steps
            .set(self.steps.get() + 1 + into.len() as u64 / 64);
        if self.steps.get() > MOST_STEPS {
            return Err(Unknown::TooMuch("steps"));
        }
        self.in_time()?;
        let mut at = base
            .checked_add(offset)
            .ok_or(Unknown::Torn("past the end of memory"))?;
        while !into.is_empty() {
            let (now, rest) = into.split_at_mut(into.len().min(PAGE - at as usize % PAGE));
            self.copy(self.translate(at)?, now, keep)?;
            at = at.wrapping_add(now.len() as u64);
            into = rest;
        }
        Ok(())
    }

    fn bytes<const N: usize>(&self, base: u64, offset: u64) -> Known<[u8; N]> {
        let mut bytes = [0; N];
        self.read(base, offset, &mut bytes)?;
        Ok(bytes)
    }

    pub fn u64(&self, base: u64, offset: u64) -> Known<u64> {
        self.bytes(base, offset).map(u64::from_le_bytes)
    }

    pub fn u32(&self, base: u64, offset: u64) -> Known<u32> {
        self.bytes(base, offset).map(u32::from_le_bytes)
    }

    pub fn u16(&self, base: u64, offset: u64) -> Known<u16> {
        self.bytes(base, offset).map(u16::from_le_bytes)
    }

    pub fn u8(&self, base: u64, offset: u64) -> Known<u8> {
        self.bytes::<1>(base, offset).map(|b| b[0])
    }

    /// An address kept in network order, as `Ipv4Addr` takes it.
    pub fn four(&self, base: u64, offset: u64) -> Known<[u8; 4]> {
        self.bytes(base, offset)
    }
}
