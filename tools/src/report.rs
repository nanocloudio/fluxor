//! The composer's report: what composing a graph found of its boot plan, its
//! arenas, its heaps and its image, line by line.
//!
//! A graph the user builds or runs reports in full. A graph composed on the
//! way to something else (a publish's check of every graph it ships, the
//! build step behind an asset) is held ([`held`]): its report is shown only
//! when that composition fails, or under `-v`, and a check says what it
//! checked in one line of its own.

use std::cell::RefCell;
use std::fmt::Arguments;

/// Which stream a report line goes to: the one it would have gone to
/// unheld.
#[derive(Clone, Copy)]
enum Stream {
    Out,
    Err,
}

thread_local! {
    /// The lines of the composition being held, when one is.
    static HELD: RefCell<Option<Vec<(Stream, String)>>> = const { RefCell::new(None) };
}

fn emit(stream: Stream, args: Arguments<'_>) {
    let line = args.to_string();
    let line = HELD.with(|h| match h.borrow_mut().as_mut() {
        Some(lines) => {
            lines.push((stream, line));
            None
        }
        None => Some(line),
    });
    if let Some(line) = line {
        show(stream, &line);
    }
}

fn show(stream: Stream, line: &str) {
    match stream {
        Stream::Out => println!("{line}"),
        Stream::Err => eprintln!("{line}"),
    }
}

/// A report line for standard output.
pub(crate) fn out(args: Arguments<'_>) {
    emit(Stream::Out, args);
}

/// A report line for standard error.
pub(crate) fn err(args: Arguments<'_>) {
    emit(Stream::Err, args);
}

/// Run `f`, a composition on the way to something else, holding its report:
/// dropped when `f` succeeds, shown when it fails (to the composition
/// holding this one, if any, which shows it if it fails in turn). `verbose`
/// holds nothing.
pub(crate) fn held<T, E>(verbose: bool, f: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
    if verbose {
        return f();
    }
    let outer = HELD.with(|h| h.replace(Some(Vec::new())));
    let r = f();
    let lines = HELD.with(|h| h.replace(outer)).unwrap_or_default();
    if r.is_err() {
        for (stream, line) in lines {
            emit(stream, format_args!("{line}"));
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `f` reports, as an outer hold sees it.
    fn seen<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
        let outer = HELD.with(|h| h.replace(Some(Vec::new())));
        let r = f();
        let lines = HELD.with(|h| h.replace(outer)).unwrap_or_default();
        (r, lines.into_iter().map(|(_, l)| l).collect())
    }

    #[test]
    fn a_held_composition_that_succeeds_reports_nothing() {
        let (r, lines) = seen(|| {
            held(false, || {
                out(format_args!("Boot plan (t): ok"));
                err(format_args!("  heap: 'm' cap 1 B"));
                Ok::<_, ()>(7)
            })
        });
        assert_eq!(r, Ok(7));
        assert!(lines.is_empty(), "{lines:?}");
    }

    #[test]
    fn a_held_composition_that_fails_shows_its_report() {
        let (r, lines) = seen(|| {
            held(false, || {
                out(format_args!("Buffer arena (t): 8 B"));
                held(false, || {
                    out(format_args!("State arena (t): 4 B"));
                    Err::<(), _>("over")
                })
            })
        });
        assert_eq!(r, Err("over"));
        assert_eq!(lines, ["Buffer arena (t): 8 B", "State arena (t): 4 B"]);
    }

    #[test]
    fn verbose_holds_nothing() {
        let (_, lines) = seen(|| {
            held(true, || {
                out(format_args!("Boot plan (t): ok"));
                Ok::<_, ()>(())
            })
        });
        assert_eq!(lines, ["Boot plan (t): ok"]);
    }
}
