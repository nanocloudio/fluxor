//! A provider's log lines, on its stderr, which is the runtime's.
//!
//! The runtime and every provider it started share one stderr, and a line
//! written in pieces can be split by another writer's. So a line is
//! formatted whole — `<provider>: <LEVEL> <message>\n` — and written with
//! one `write_all` on the locked stderr. This module is the only place a
//! provider writes to stderr; [`crate::error!`], [`crate::warn!`],
//! [`crate::info!`], [`crate::debug!`] and [`crate::trace!`] call it, and
//! with the `log` feature [`install_log`] makes it the `log` crate's sink.
//!
//! The provider is named by its binary (`fluxor-provider-<name>`). Its
//! level is `FLUXOR_LOG`'s, read as the runtime reads it: unset or empty,
//! `info`; a bare level is the default; `<target>=<level>` whose target is
//! a prefix of the provider's name sets its own, the longest such target
//! deciding; a target with no level admits everything; `off` admits
//! nothing; set, a spec with no bare level admits only what it names.

use std::fmt;
use std::io::Write;
use std::sync::OnceLock;

/// How much a line matters, most first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error = 1,
    Warn,
    Info,
    Debug,
    Trace,
}

impl Level {
    const ALL: [Level; 5] = [
        Level::Error,
        Level::Warn,
        Level::Info,
        Level::Debug,
        Level::Trace,
    ];

    /// The name a line carries, as the runtime's records do.
    pub const fn name(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }

    /// The level a filter names, in any case.
    pub fn parse(s: &str) -> Option<Level> {
        Level::ALL
            .into_iter()
            .find(|l| l.name().eq_ignore_ascii_case(s))
    }
}

/// The most verbose level `spec` (a `FLUXOR_LOG` value) admits for the
/// provider called `name`; `None` admits nothing.
pub fn filter(spec: &str, name: &str) -> Option<Level> {
    let spec = spec.trim();
    let mut default = if spec.is_empty() {
        Some(Level::Info)
    } else {
        None
    };
    // The longest target naming this provider, and its level.
    let mut own: Option<(usize, Option<Level>)> = None;
    let mut named = |target: &str, level: Option<Level>| {
        if name.starts_with(target) && own.is_none_or(|(len, _)| target.len() >= len) {
            own = Some((target.len(), level));
        }
    };
    let level = |s: &str| -> Option<Option<Level>> {
        if s.is_empty() {
            Some(Some(Level::Trace))
        } else if s.eq_ignore_ascii_case("off") {
            Some(None)
        } else {
            Level::parse(s).map(Some)
        }
    };
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part.split_once('=') {
            Some((target, l)) => {
                if let Some(l) = level(l.trim()) {
                    named(target.trim(), l);
                }
            }
            None => match level(part) {
                Some(l) => default = l,
                None => named(part, Some(Level::Trace)),
            },
        }
    }
    own.map_or(default, |(_, l)| l)
}

/// One line, whole: `<name>: <LEVEL> <message>\n`.
pub fn line(name: &str, level: Level, args: fmt::Arguments<'_>) -> String {
    format!("{name}: {} {args}\n", level.name())
}

/// Write `text` and the end of its line to `w` in one `write_all`: how the
/// runtime writes to the stderr it shares with its providers.
pub fn write_whole(w: &mut impl Write, text: fmt::Arguments<'_>) -> std::io::Result<()> {
    w.write_all(format!("{text}\n").as_bytes())
}

/// Write one line to `w` in one `write_all`.
pub fn write_line(
    w: &mut impl Write,
    name: &str,
    level: Level,
    args: fmt::Arguments<'_>,
) -> std::io::Result<()> {
    w.write_all(line(name, level, args).as_bytes())
}

/// This provider's name: its binary's file name.
pub fn name() -> &'static str {
    static NAME: OnceLock<String> = OnceLock::new();
    NAME.get_or_init(|| {
        std::env::args_os()
            .next()
            .and_then(|a| {
                std::path::Path::new(&a)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "fluxor-provider".to_string())
    })
}

/// The most verbose level this provider logs, from `FLUXOR_LOG`.
pub fn max_level() -> Option<Level> {
    static MAX: OnceLock<Option<Level>> = OnceLock::new();
    *MAX.get_or_init(|| filter(&std::env::var("FLUXOR_LOG").unwrap_or_default(), name()))
}

/// Whether a line at `level` is written.
pub fn enabled(level: Level) -> bool {
    max_level().is_some_and(|max| level <= max)
}

/// Write one line at `level` to stderr, when the filter admits it.
pub fn emit(level: Level, args: fmt::Arguments<'_>) {
    if enabled(level) {
        let _ = write_line(&mut std::io::stderr().lock(), name(), level, args);
    }
}

/// A line at `ERROR`: what the provider could not do.
#[macro_export]
macro_rules! error {
    ($($t:tt)*) => { $crate::log::emit($crate::log::Level::Error, format_args!($($t)*)) };
}

/// A line at `WARN`: what it did less of than it was asked.
#[macro_export]
macro_rules! warn {
    ($($t:tt)*) => { $crate::log::emit($crate::log::Level::Warn, format_args!($($t)*)) };
}

/// A line at `INFO`: its lifecycle.
#[macro_export]
macro_rules! info {
    ($($t:tt)*) => { $crate::log::emit($crate::log::Level::Info, format_args!($($t)*)) };
}

/// A line at `DEBUG`: detail for whoever is looking.
#[macro_export]
macro_rules! debug {
    ($($t:tt)*) => { $crate::log::emit($crate::log::Level::Debug, format_args!($($t)*)) };
}

/// A line at `TRACE`.
#[macro_export]
macro_rules! trace {
    ($($t:tt)*) => { $crate::log::emit($crate::log::Level::Trace, format_args!($($t)*)) };
}

#[cfg(feature = "log")]
mod log_crate {
    use super::{emit, max_level, Level};

    /// The `log` crate's sink: each record one line through [`emit`].
    struct Sink;

    fn level(l: log::Level) -> Level {
        match l {
            log::Level::Error => Level::Error,
            log::Level::Warn => Level::Warn,
            log::Level::Info => Level::Info,
            log::Level::Debug => Level::Debug,
            log::Level::Trace => Level::Trace,
        }
    }

    impl log::Log for Sink {
        fn enabled(&self, m: &log::Metadata<'_>) -> bool {
            super::enabled(level(m.level()))
        }
        fn log(&self, r: &log::Record<'_>) {
            emit(level(r.level()), *r.args());
        }
        fn flush(&self) {}
    }

    static SINK: Sink = Sink;

    /// Make this module the `log` crate's sink, at `FLUXOR_LOG`'s level.
    pub fn install_log() {
        let _ = log::set_logger(&SINK);
        log::set_max_level(match max_level() {
            None => log::LevelFilter::Off,
            Some(Level::Error) => log::LevelFilter::Error,
            Some(Level::Warn) => log::LevelFilter::Warn,
            Some(Level::Info) => log::LevelFilter::Info,
            Some(Level::Debug) => log::LevelFilter::Debug,
            Some(Level::Trace) => log::LevelFilter::Trace,
        });
    }
}

#[cfg(feature = "log")]
pub use log_crate::install_log;
