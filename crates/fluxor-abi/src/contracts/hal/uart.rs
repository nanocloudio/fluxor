// HAL contract: UART.
//
// Layer: contracts/hal (public, stable).
//
// The provider keeps a transmit and a receive ring per bus and moves bytes
// between them and the wire on its own; every op copies, so no caller memory
// is held between calls.

pub use super::super::super::registry::uart::CLOSE;
/// arg in = `[baud u32 LE]`.
pub use super::super::super::registry::uart::CONFIGURE;
/// arg in = `[bus u8]`. Returns the handle.
pub use super::super::super::registry::uart::OPEN;
/// Bytes in the handle's bus's transmit ring not yet handed to the UART;
/// 0 once all have been. No `arg`.
pub use super::super::super::registry::uart::POLL;
/// Take received bytes: `data` out receives up to its length, from the
/// front of the receive ring. Argument form and answer: [`io`].
pub use super::super::super::registry::uart::READ;
/// Queue bytes to send: `data` in = the bytes; the transmit ring takes a
/// prefix of them. Argument form and answer: [`io`].
pub use super::super::super::registry::uart::WRITE;

/// The one form `READ` and `WRITE` share. The bytes travel in `data` and
/// nothing in `arg` ([`io::ARG_LEN`]); a provider refuses a call that
/// carries one (`INVALID`), so a caller on another form fails at its first
/// call rather than moving bytes it did not mean to. The answer is a byte
/// count: how many of `data` the op moved, from its front — a `WRITE`
/// queues a prefix of `data` and answers its length, a `READ` fills a
/// prefix of `data` and answers its length. An op that can move nothing (a
/// full transmit ring, nothing arrived) answers `RETRY`, and the provider
/// wakes the caller once bytes move on the bus. Nothing waits: a caller
/// resumes from the count. Any other negative answer is a refused call (bad
/// handle, an `arg`) that moved nothing; [`io::taken`] reads every answer as
/// the count.
/// `POLL` is the transmit side's drain, not an `io` op: bytes queued and not
/// yet on the wire.
pub mod io {
    /// Exact `arg` length of `READ` and `WRITE`: there is none.
    pub const ARG_LEN: usize = 0;

    /// The bytes a `READ` or `WRITE` moved, from its answer.
    pub const fn taken(answer: i32) -> usize {
        if answer > 0 {
            answer as usize
        } else {
            0
        }
    }
}
