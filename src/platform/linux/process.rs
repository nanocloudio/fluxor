//! What the kernel asks of the host it runs on as a process (`[kernel]
//! process = true` in the target TOML, `cfg(fluxor_process)`), reached as
//! `crate::platform::process`. Every process host provides the same items;
//! this is Linux's.

use crate::arch::atomic::{AtomicUsize, Ordering};

/// The host-process backend's index ranges, the target TOML's `[kernel]
/// sandbox_range` and `terminal_session_range`: the sandbox and
/// terminal-session pools' tables are held within them
/// (`resource_ledger::pool_domain`).
pub use super::chip::{MAX_SANDBOXES, MAX_TTY_SESSIONS};

/// Map `bytes` of fresh private memory for the kernel's zone at a multiple
/// of `align` (a power of two), backed by the host only as it is written,
/// and return its base; `None` when the host refuses. Called once, by the
/// first plan. The host aligns a mapping only to its page, so this maps
/// `align` more and returns the pages either side of the aligned range.
pub fn map_zone(bytes: usize, align: usize) -> Option<usize> {
    let page = page_size();
    let align = align.max(page);
    let len = bytes.next_multiple_of(page);
    let span = len.checked_add(align - page)?;
    // SAFETY: a fresh private anonymous mapping; nothing else refers to it.
    let p = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            span,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return None;
    }
    let at = p as usize;
    let lo = at.next_multiple_of(align);
    let head = lo - at;
    let tail = span - head - len;
    // SAFETY: `[at, lo)` and `[lo + len, at + span)` are whole pages of the
    // mapping just made, outside the zone, which nothing refers to.
    unsafe {
        if head != 0 {
            libc::munmap(at as *mut libc::c_void, head);
        }
        if tail != 0 {
            libc::munmap((lo + len) as *mut libc::c_void, tail);
        }
    }
    Some(lo)
}

/// The host page size, read once.
fn page_size() -> usize {
    static PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);
    let p = PAGE_SIZE.load(Ordering::Relaxed);
    if p != 0 {
        return p;
    }
    // SAFETY: `sysconf` reads a constant of the running kernel.
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let n = if n > 0 { n as usize } else { 4096 };
    PAGE_SIZE.store(n, Ordering::Relaxed);
    n
}

/// Return `[ptr, ptr + len)` of the zone to zero: every byte of it reads
/// zero once this returns. Whole pages go back to the host by
/// `madvise(MADV_DONTNEED)` (the zone is private anonymous memory, whose
/// released pages refault as zero), the partial pages at either edge by a
/// memset, so a free costs a system call, not a sweep. A refused release is
/// a memset.
///
/// # Safety
/// The range lies inside the zone [`map_zone`] mapped and nothing references
/// it.
pub unsafe fn release_to_zero(ptr: *mut u8, len: usize) {
    if len == 0 {
        return;
    }
    let page = page_size();
    let start = ptr as usize;
    let end = start + len;
    let first = start.next_multiple_of(page);
    let last = end & !(page - 1);
    if first < last {
        // SAFETY: both edges lie inside the caller's range.
        unsafe {
            core::ptr::write_bytes(ptr, 0, first - start);
            core::ptr::write_bytes(last as *mut u8, 0, end - last);
        }
        // SAFETY: `[first, last)` is whole pages inside the caller's range,
        // which nothing references.
        let rc = unsafe {
            libc::madvise(
                first as *mut libc::c_void,
                last - first,
                libc::MADV_DONTNEED,
            )
        };
        if rc != 0 {
            // SAFETY: as above.
            unsafe { core::ptr::write_bytes(first as *mut u8, 0, last - first) };
        }
    } else {
        // SAFETY: the caller's range.
        unsafe { core::ptr::write_bytes(ptr, 0, len) };
    }
}
