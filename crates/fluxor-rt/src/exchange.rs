// Placing exchange records on a port without losing one.
//
// A response cannot be un-built, and `channel_write` on an edge with no room
// places nothing and says so. Letting that drop the record answers a request
// with silence: the caller waits out its own timeout and the only evidence is a
// connection that went quiet, indistinguishable from a hung provider. A full
// port is therefore a reason to HOLD, and the step loop retries before it reads
// anything else — which is what makes the listener's back-pressure reach the
// place that governs the exchange instead of being absorbed as a lost answer.
//
// A record that can never land is not held: one larger than the channel, a
// handle that is not open, any refusal but "full now". Holding it would retry
// forever with no wake to end the wait, so it is answered `Err` and the step
// fails, where the monitor shows it.

use crate::*;

/// One outbound record staged and not yet placed on its port.
///
/// The bytes live in the caller's own buffer; this holds only how many of them
/// are owed. A second record offered while one is held would overwrite it, so
/// it is refused (`BUSY`).
#[derive(Clone, Copy, Default)]
pub struct ExchangeOutbox {
    pub len: usize,
}

/// Place `len` bytes of `buf` on `chan`: `Ok(true)` when away, `Ok(false)`
/// when the port is full now (`RETRY`, which arms the drain wake), `Err` with
/// the answer when the record can never land.
///
/// # Safety
///
/// `sys` must be a valid syscall table per the module ABI, and `len` must be
/// within `buf`.
unsafe fn place(sys: &SyscallTable, chan: i32, buf: &[u8], len: usize) -> Result<bool, i32> {
    let rc = (sys.channel_write)(chan, buf.as_ptr(), len);
    if rc > 0 {
        Ok(true)
    } else if rc == answer::RETRY {
        Ok(false)
    } else if rc == 0 {
        Err(answer::FAILED)
    } else {
        Err(rc)
    }
}

impl ExchangeOutbox {
    pub const fn new() -> Self {
        Self { len: 0 }
    }

    /// Whether a record is held.
    pub const fn holding(&self) -> bool {
        self.len != 0
    }

    /// Place `len` bytes of `buf` now, or hold them for the step loop to retry.
    /// `Ok(true)` when the record is away, `Ok(false)` when it is held because
    /// the port is full now. `Err` with the answer when it can never land —
    /// larger than the channel (`INVALID`), a handle that is not open
    /// (`BAD_HANDLE`), any other refusal — or the call is wrong: a record
    /// already held (`BUSY`), `len` zero or past `buf` (`INVALID`). A refused
    /// record is not held: fail the step.
    ///
    /// # Safety
    ///
    /// `sys` must be a valid syscall table per the module ABI, and `buf` must
    /// keep holding the record until [`ExchangeOutbox::flush`] reports clear.
    pub unsafe fn send(
        &mut self,
        sys: &SyscallTable,
        chan: i32,
        buf: &[u8],
        len: usize,
    ) -> Result<bool, i32> {
        if self.len != 0 {
            return Err(answer::BUSY);
        }
        if len == 0 || len > buf.len() {
            return Err(answer::INVALID);
        }
        let away = place(sys, chan, buf, len)?;
        if !away {
            self.len = len;
        }
        Ok(away)
    }

    /// Hold `len` bytes of the caller's buffer without trying to place them —
    /// for a record that must wait behind another on the same port. The next
    /// [`ExchangeOutbox::flush`] places it. `Err(BUSY)` when a record is
    /// already held, `Err(INVALID)` when `len` is zero.
    pub fn hold(&mut self, len: usize) -> Result<(), i32> {
        if self.len != 0 {
            return Err(answer::BUSY);
        }
        if len == 0 {
            return Err(answer::INVALID);
        }
        self.len = len;
        Ok(())
    }

    /// Try to place what is held. `Ok(true)` when the slot is clear,
    /// `Ok(false)` while the record is still held (the port is full now).
    /// `Err` with the answer when the held record can never land; the slot is
    /// cleared.
    ///
    /// # Safety
    ///
    /// `sys` must be a valid syscall table per the module ABI, and `buf` must
    /// still hold the record that was staged.
    pub unsafe fn flush(&mut self, sys: &SyscallTable, chan: i32, buf: &[u8]) -> Result<bool, i32> {
        if self.len == 0 {
            return Ok(true);
        }
        if self.len > buf.len() {
            self.len = 0;
            return Err(answer::INVALID);
        }
        match place(sys, chan, buf, self.len) {
            Ok(true) => {
                self.len = 0;
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(rc) => {
                self.len = 0;
                Err(rc)
            }
        }
    }
}
