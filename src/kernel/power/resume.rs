//! Resuming from a state that boots the node again (`resume = "reboot"`).
//!
//! Such a state powers the switched core off. Only the memory banks it
//! retains keep their contents, and the node comes back through its boot
//! ROM. What the kernel needs to continue lies in two places:
//!
//! - **The scratch words** ([`Scratch`]): eight always-on registers that
//!   every reboot state keeps, the one that retains nothing included. They
//!   hold the resume epoch, the state entered, the microsecond clock and the
//!   always-on count at entry, and the deadline the alarm was armed for.
//! - **The record** ([`Record`]): in retained memory the startup code does
//!   not zero, beside the crash record. It holds what a warm boot checks
//!   before it trusts the memory it finds (the image's digest, the
//!   parameter store's and the key vault's generations) and the platform's
//!   words: the entering core's context, which the warm boot restores so
//!   the platform's `enter` returns as from any other state.
//!
//! Both are written by the entry and are valid only for it: every boot reads
//! them once and clears them, and an entry the hardware refused clears them
//! before it returns. A warm boot continues only when the record's marker,
//! length and CRC hold and the flash still holds what the record names
//! ([`verdict`]); anything else boots cold.
//!
//! After a warm boot the modules of every **cold** residency group start
//! again from nothing, in `resume_after` order ([`restart_order`]), and a
//! group that names others in `resume_after` steps only once their modules
//! are ready ([`waits_on`]).
//!
//! The codecs and the decisions are free of hardware and checked on a host;
//! the platform's entry and warm path use them.

use crate::kernel::workload::bitmask::ModuleMask;

// ── The scratch words ────────────────────────────────────────────────────

/// Always-on scratch words a platform keeps for a reboot state.
pub const SCRATCH_WORDS: usize = 8;

/// The tag in the first scratch word's top half.
pub const SCRATCH_TAG: u32 = 0x4658 << 16;
const SCRATCH_TAG_MASK: u32 = 0xFFFF << 16;

/// [`Scratch::flags`]: the state retains nothing the kernel needs, so the
/// boot after it is cold and only the resume epoch carries over.
pub const SCRATCH_COLD: u8 = 1 << 0;

/// [`Scratch::flags`] bits 4..8: why a warm boot was refused
/// ([`Cold::code`]), written by the warm path before it hands the boot back.
const SCRATCH_WHY_SHIFT: u8 = 4;

/// What the scratch words hold across a reboot state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scratch {
    /// The ladder state entered.
    pub state: u8,
    /// [`SCRATCH_COLD`], and why a warm boot was refused
    /// ([`Scratch::refused`]).
    pub flags: u8,
    /// The resume epoch at entry.
    pub resume_epoch: u32,
    /// The kernel's microsecond clock at entry, on an edge of the always-on
    /// count.
    pub anchor_us: u64,
    /// The always-on count at that edge, ms.
    pub aon_ms: u64,
    /// The kernel time the wake was owed by; `u64::MAX` for none.
    pub deadline_us: u64,
}

impl Scratch {
    /// The eight words, as they are written.
    ///
    /// Words 3 and 7 carry the high halves of two microsecond counts, whose
    /// top byte is zero for any count a node reaches, and of
    /// `deadline_us = u64::MAX`, whose top byte is 0xFF; a reader that keeps
    /// another record in the same words keys it on a tag in those words that
    /// is neither.
    pub const fn encode(&self) -> [u32; SCRATCH_WORDS] {
        [
            SCRATCH_TAG | (self.flags as u32) << 8 | self.state as u32,
            self.resume_epoch,
            self.anchor_us as u32,
            (self.anchor_us >> 32) as u32,
            self.aon_ms as u32,
            (self.aon_ms >> 32) as u32,
            self.deadline_us as u32,
            (self.deadline_us >> 32) as u32,
        ]
    }

    /// The words read back; none without the tag.
    pub const fn decode(w: &[u32; SCRATCH_WORDS]) -> Option<Scratch> {
        if w[0] & SCRATCH_TAG_MASK != SCRATCH_TAG {
            return None;
        }
        Some(Scratch {
            state: w[0] as u8,
            flags: (w[0] >> 8) as u8,
            resume_epoch: w[1],
            anchor_us: (w[3] as u64) << 32 | w[2] as u64,
            aon_ms: (w[5] as u64) << 32 | w[4] as u64,
            deadline_us: (w[7] as u64) << 32 | w[6] as u64,
        })
    }

    /// Whether the boot after it is cold.
    pub const fn cold(&self) -> bool {
        self.flags & SCRATCH_COLD != 0
    }

    /// `self`, saying the warm boot was refused for `why`.
    pub const fn refusing(mut self, why: Cold) -> Scratch {
        self.flags = (self.flags & !(0xF << SCRATCH_WHY_SHIFT)) | why.code() << SCRATCH_WHY_SHIFT;
        self
    }

    /// Why the warm boot was refused, if it was.
    pub const fn refused(&self) -> Option<Cold> {
        Cold::of_code(self.flags >> SCRATCH_WHY_SHIFT)
    }
}

// ── The record ───────────────────────────────────────────────────────────

/// `"FXRS"`: the marker of a resume record, written last.
pub const RECORD_MAGIC: u32 = 0x5352_5846;

/// Words of a record the platform lays out as it needs: the entering
/// core's context (what its warm path restores so that the entry returns)
/// and whatever of its interrupt controller it keeps. The kernel neither
/// reads nor writes them.
pub const PLATFORM_WORDS: usize = 40;

/// The resume record, as it lies in retained memory: the marker, the length
/// of what follows it up to the CRC, the body, and the CRC-32 of the length
/// and the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Record {
    pub magic: u32,
    pub len: u32,
    /// The first eight bytes of the booted image's payload digest,
    /// big-endian, as its header states it.
    pub image_digest: u64,
    /// Where the booted image's header lies.
    pub image_at: u32,
    /// The parameter store's generation at entry.
    pub param_generation: u32,
    /// The key vault's generation at entry.
    pub vault_generation: u32,
    /// The ladder state entered.
    pub state: u8,
    pub _pad: [u8; 3],
    /// The platform's words ([`PLATFORM_WORDS`]).
    pub platform: [u32; PLATFORM_WORDS],
    pub crc: u32,
    pub _tail: u32,
}

/// Bytes the CRC covers: from `len` to `crc`.
pub const RECORD_CRC_BYTES: usize = core::mem::offset_of!(Record, crc) - 4;
/// Where the platform's words lie in a record.
pub const RECORD_PLATFORM_OFFSET: usize = core::mem::offset_of!(Record, platform);
/// Where the CRC lies in a record.
pub const RECORD_CRC_OFFSET: usize = core::mem::offset_of!(Record, crc);
const _: () = assert!(core::mem::offset_of!(Record, len) == 4);
const _: () = assert!(core::mem::size_of::<Record>().is_multiple_of(8));

/// What the flash holds at a warm boot, read before the record is trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flash {
    pub image_digest: u64,
    pub param_generation: u32,
    pub vault_generation: u32,
}

impl Record {
    /// An empty record: every field zero.
    pub const EMPTY: Record = Record {
        magic: 0,
        len: 0,
        image_digest: 0,
        image_at: 0,
        param_generation: 0,
        vault_generation: 0,
        state: 0,
        _pad: [0; 3],
        platform: [0; PLATFORM_WORDS],
        crc: 0,
        _tail: 0,
    };

    /// Set the length and CRC, then the marker: the record as stored.
    pub fn seal(&mut self) {
        self.magic = 0;
        self.len = RECORD_CRC_BYTES as u32;
        self.crc = self.checksum();
        self._tail = 0;
        self.magic = RECORD_MAGIC;
    }

    /// Whether the marker, the length and the CRC all hold: what a boot
    /// reads in a block nothing it knows of wrote is anything else.
    pub fn holds(&self) -> bool {
        self.magic == RECORD_MAGIC
            && self.len as usize == RECORD_CRC_BYTES
            && self.crc == self.checksum()
    }

    /// The CRC-32 of the length and the body.
    pub fn checksum(&self) -> u32 {
        crc32_of(self)
    }
}

/// The record's CRC over its bytes from `len` to `crc`.
fn crc32_of(r: &Record) -> u32 {
    // SAFETY: `Record` is `repr(C)` of integers and byte arrays laid out
    // with no padding (each field at its natural alignment, in order), so
    // every byte of it is initialised; the range lies inside it.
    let bytes = unsafe {
        core::slice::from_raw_parts((r as *const Record).cast::<u8>().add(4), RECORD_CRC_BYTES)
    };
    fluxor_contracts::checksum::crc32(bytes)
}

/// Why a boot after a reboot state is cold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cold {
    /// No record holds: none was written, or not whole.
    NoRecord,
    /// The flash holds another image than the one the record ran.
    Image,
    /// The parameter store was written while the node slept.
    ParamStore,
    /// The key vault was written while the node slept.
    Vault,
}

impl Cold {
    /// Its code in the scratch words: never 0.
    pub const fn code(self) -> u8 {
        match self {
            Cold::NoRecord => 1,
            Cold::Image => 2,
            Cold::ParamStore => 3,
            Cold::Vault => 4,
        }
    }

    /// The reason coded `code`; none for 0 or a code it does not know.
    pub const fn of_code(code: u8) -> Option<Cold> {
        match code {
            1 => Some(Cold::NoRecord),
            2 => Some(Cold::Image),
            3 => Some(Cold::ParamStore),
            4 => Some(Cold::Vault),
            _ => None,
        }
    }

    /// What a log line calls it.
    pub const fn name(self) -> &'static str {
        match self {
            Cold::NoRecord => "no record",
            Cold::Image => "image changed",
            Cold::ParamStore => "parameter store changed",
            Cold::Vault => "key vault changed",
        }
    }
}

/// Whether a boot finding `record` and `flash` continues warm: only a
/// record that holds, naming the image, the parameter store and the key
/// vault the flash holds now.
pub fn verdict(record: &Record, flash: &Flash) -> Result<(), Cold> {
    if !record.holds() {
        return Err(Cold::NoRecord);
    }
    if record.image_digest != flash.image_digest {
        return Err(Cold::Image);
    }
    if record.param_generation != flash.param_generation {
        return Err(Cold::ParamStore);
    }
    if record.vault_generation != flash.vault_generation {
        return Err(Cold::Vault);
    }
    Ok(())
}

/// The generation of a block of flash: the CRC-32 of its contents. A write
/// that changes what it holds moves it.
pub fn generation(bytes: &[u8]) -> u32 {
    fluxor_contracts::checksum::crc32(bytes)
}

// ── Residency groups ─────────────────────────────────────────────────────

/// The residency groups a graph names (`graph::MAX_GROUPS`).
pub const MAX_GROUPS: usize = fluxor_contracts::graph::MAX_GROUPS;

/// What a module's record says of its residency group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Member {
    /// Its group starts again from nothing after a reboot state.
    pub cold: bool,
    /// Its group.
    pub group: u8,
    /// The groups its group waits for after a reboot state, one bit each.
    pub resume_after: u8,
}

/// The order of the groups after a reboot state: each after every group it
/// names in `resume_after`, the lowest-numbered first among those free to
/// go. A group named only in a cycle (which the composer refuses) goes last,
/// in number order.
pub fn group_order(members: &[Member]) -> ([u8; MAX_GROUPS], usize) {
    let mut after = [0u8; MAX_GROUPS];
    let mut present = 0u8;
    for m in members {
        let g = usize::from(m.group);
        if g < MAX_GROUPS {
            present |= 1 << g;
            after[g] |= m.resume_after & !(1 << g);
        }
    }
    let mut order = [0u8; MAX_GROUPS];
    let mut n = 0;
    let mut done = 0u8;
    while done != present {
        let next = (0..MAX_GROUPS).find(|&g| {
            present & (1 << g) != 0 && done & (1 << g) == 0 && after[g] & present & !done == 0
        });
        let g = match next {
            Some(g) => g,
            None => match (0..MAX_GROUPS).find(|&g| present & !done & (1 << g) != 0) {
                Some(g) => g,
                None => break,
            },
        };
        done |= 1 << g;
        order[n] = g as u8;
        n += 1;
    }
    (order, n)
}

/// The cold modules of `members` in the order they start again after a
/// reboot state: group by group in [`group_order`], each group's modules in
/// slot order. Writes their slots into `out`; how many.
pub fn restart_order(members: &[Member], out: &mut [u16]) -> usize {
    let (order, groups) = group_order(members);
    let mut n = 0;
    for &g in &order[..groups] {
        for (slot, m) in members.iter().enumerate() {
            if m.cold && m.group == g && n < out.len() {
                out[n] = slot as u16;
                n += 1;
            }
        }
    }
    n
}

/// The modules module `slot` waits on after a reboot state: every module of
/// each group its group names in `resume_after`. It steps once they are all
/// ready.
pub fn waits_on(members: &[Member], slot: usize) -> ModuleMask {
    let mut mask = ModuleMask::new();
    let Some(me) = members.get(slot) else {
        return mask;
    };
    let named = me.resume_after & !(1u8.checked_shl(u32::from(me.group)).unwrap_or(0));
    if named == 0 {
        return mask;
    }
    for (i, m) in members.iter().enumerate() {
        if usize::from(m.group) < MAX_GROUPS && named & (1 << m.group) != 0 {
            mask.set(i);
        }
    }
    mask
}
