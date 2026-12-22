//! The kernel's log facade: `crate::{error,warn,info,debug,trace}!`.
//!
//! A record is formatted once and handed to the sink. The default sink is
//! the kernel log ring ([`super::log_ring`]): the record's text and `\r\n`,
//! pushed whole, which every drain (`log_net`, the console drains, panic
//! dumps) reads. A hosted platform installs its own sink at boot (a process
//! host: the run-time filter, stderr and the owner rings; wasm: the host's log
//! import), and a host test installs one to watch the kernel's records.
//!
//! [`MAX_LEVEL`] is the target's `[kernel] log_level`: a record below it is
//! a test of two constants, so its format string never reaches the image.
//! [`set_level`] lowers the level further at run time.

use crate::atomic::{AtomicU8, AtomicUsize, Ordering};

/// A record's level, numbered as the `LOG_WRITE` syscall numbers them.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

impl Level {
    /// The level `LOG_WRITE` names by number; any other number is `Trace`.
    pub const fn from_number(n: u8) -> Level {
        match n {
            1 => Level::Error,
            2 => Level::Warn,
            3 => Level::Info,
            4 => Level::Debug,
            _ => Level::Trace,
        }
    }

    /// The level's name in capitals, as a log line prints it.
    pub const fn name(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }

    /// The level a filter names (`error`, `warn`, `info`, `debug`, `trace`,
    /// any case).
    pub fn parse(s: &str) -> Option<Level> {
        [
            Level::Error,
            Level::Warn,
            Level::Info,
            Level::Debug,
            Level::Trace,
        ]
        .into_iter()
        .find(|l| l.name().eq_ignore_ascii_case(s))
    }
}

/// The target's compile-time floor (`[kernel] log_level`).
pub const MAX_LEVEL: Level = include!(concat!(env!("OUT_DIR"), "/log_level.rs"));

/// The run-time level, at most [`MAX_LEVEL`].
static LEVEL: AtomicU8 = AtomicU8::new(MAX_LEVEL as u8);

/// Where a record goes: its level, the module path that emitted it, and its
/// text.
pub type Sink = fn(Level, &str, core::fmt::Arguments<'_>);

/// The installed [`Sink`] as an address; 0 is the log ring.
static SINK: AtomicUsize = AtomicUsize::new(0);

/// Route every record to `sink` from now on.
pub fn set_sink(sink: Sink) {
    SINK.store(sink as usize, Ordering::Release);
}

/// Whether a platform sink takes every record (a hosted node's console):
/// the records go somewhere whether or not the ring has a reader.
pub fn has_sink() -> bool {
    SINK.load(Ordering::Acquire) != 0
}

/// The core a record is logged from, where several cores log to one ring.
pub type CoreOf = fn() -> usize;

/// The installed [`CoreOf`] as an address; 0 leaves records untagged.
static CORE_OF: AtomicUsize = AtomicUsize::new(0);

/// Tag every ring record with the core that logged it, read by `core_of`,
/// from now on. A platform whose cores share the ring installs it at entry,
/// before its first record.
pub fn set_core_tag(core_of: CoreOf) {
    CORE_OF.store(core_of as usize, Ordering::Release);
}

/// Admit records at `level` and above from now on (never past
/// [`MAX_LEVEL`]).
pub fn set_level(level: Level) {
    LEVEL.store(level.min(MAX_LEVEL) as u8, Ordering::Relaxed);
}

/// Whether a record at `level` is admitted now.
#[inline]
pub fn enabled(level: Level) -> bool {
    level as u8 <= MAX_LEVEL as u8 && level as u8 <= LEVEL.load(Ordering::Relaxed)
}

/// Emit one record. The macros call this once [`enabled`] holds.
pub fn write(level: Level, target: &str, args: core::fmt::Arguments<'_>) {
    match SINK.load(Ordering::Acquire) {
        0 => ring_sink(args),
        addr => {
            // SAFETY: a non-zero `SINK` was stored by `set_sink` from a
            // `Sink`, and a fn pointer round-trips through usize.
            let sink: Sink = unsafe { core::mem::transmute::<usize, Sink>(addr) };
            sink(level, target, args);
        }
    }
}

/// Emit `msg` as one record from `target`: the `LOG_WRITE` path, with no
/// formatting of its own.
///
/// On the log ring the record is held to [`log_ring::try_push_record`]'s
/// room rule, and the answer is how the ring took it; `None` when the record
/// went nowhere that can say (a level below the filter, an installed sink).
///
/// [`log_ring::try_push_record`]: super::log_ring::try_push_record
pub fn write_str(level: Level, target: &str, msg: &str) -> Option<super::ring::Pushed> {
    if !enabled(level) {
        return None;
    }
    if SINK.load(Ordering::Acquire) == 0 {
        let line = ring_line(format_args!("{msg}"));
        return Some(super::log_ring::try_push_record(line.as_bytes()));
    }
    write(level, target, format_args!("{msg}"));
    None
}

/// A record's text in a fixed buffer, truncated at its end.
pub struct Line<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Line<N> {
    /// `args` formatted, truncated to leave `reserve` bytes free.
    pub fn format(args: core::fmt::Arguments<'_>, reserve: usize) -> Self {
        struct W<'a, const N: usize> {
            line: &'a mut Line<N>,
            end: usize,
        }
        impl<const N: usize> core::fmt::Write for W<'_, N> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let take = s.len().min(self.end.saturating_sub(self.line.len));
                self.line.buf[self.line.len..self.line.len + take]
                    .copy_from_slice(&s.as_bytes()[..take]);
                self.line.len += take;
                Ok(())
            }
        }
        let mut line = Line {
            buf: [0; N],
            len: 0,
        };
        let end = N.saturating_sub(reserve);
        let _ = core::fmt::write(
            &mut W {
                line: &mut line,
                end,
            },
            args,
        );
        line
    }

    /// Append `bytes`, which the reserve left room for.
    pub fn push(&mut self, bytes: &[u8]) {
        let take = bytes.len().min(N - self.len);
        self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// The default sink: the record's text and `\r\n`, pushed whole into the
/// kernel log ring. Where the platform tags records with their core
/// ([`set_core_tag`]), the text is prefixed `c<n> `, the core that emitted it.
fn ring_sink(args: core::fmt::Arguments<'_>) {
    super::log_ring::push_record(ring_line(args).as_bytes());
}

/// A record as the ring holds it: the text (after the core, where records
/// are tagged), truncated, and `\r\n`.
fn ring_line(args: core::fmt::Arguments<'_>) -> Line<256> {
    let mut line = match CORE_OF.load(Ordering::Acquire) {
        0 => Line::<256>::format(args, 2),
        addr => {
            // SAFETY: a non-zero `CORE_OF` was stored by `set_core_tag` from a
            // `CoreOf`, and a fn pointer round-trips through usize.
            let core_of: CoreOf = unsafe { core::mem::transmute::<usize, CoreOf>(addr) };
            Line::<256>::format(format_args!("c{} {}", core_of(), args), 2)
        }
    };
    line.push(b"\r\n");
    line
}

/// Emit a record at a level chosen at run time.
#[macro_export]
macro_rules! log {
    ($lvl:expr, $($arg:tt)+) => {{
        let lvl: $crate::kernel::sys::log::Level = $lvl;
        if $crate::kernel::sys::log::enabled(lvl) {
            $crate::kernel::sys::log::write(lvl, module_path!(), format_args!($($arg)+));
        }
    }};
}

/// Emit a record at one level. The `as u8` test is of two constants, so a
/// level below the floor compiles to nothing.
#[macro_export]
macro_rules! log_at_level {
    ($lvl:ident, $($arg:tt)+) => {{
        if ($crate::kernel::sys::log::Level::$lvl as u8)
            <= ($crate::kernel::sys::log::MAX_LEVEL as u8)
            && $crate::kernel::sys::log::enabled($crate::kernel::sys::log::Level::$lvl)
        {
            $crate::kernel::sys::log::write(
                $crate::kernel::sys::log::Level::$lvl,
                module_path!(),
                format_args!($($arg)+),
            );
        }
    }};
}

/// Emit an error record.
#[macro_export]
macro_rules! error {
    ($($arg:tt)+) => { $crate::log_at_level!(Error, $($arg)+) };
}

/// Emit a warning record.
#[macro_export]
macro_rules! warn {
    ($($arg:tt)+) => { $crate::log_at_level!(Warn, $($arg)+) };
}

/// Emit an info record.
#[macro_export]
macro_rules! info {
    ($($arg:tt)+) => { $crate::log_at_level!(Info, $($arg)+) };
}

/// Emit a debug record.
#[macro_export]
macro_rules! debug {
    ($($arg:tt)+) => { $crate::log_at_level!(Debug, $($arg)+) };
}

/// Emit a trace record.
#[macro_export]
macro_rules! trace {
    ($($arg:tt)+) => { $crate::log_at_level!(Trace, $($arg)+) };
}
