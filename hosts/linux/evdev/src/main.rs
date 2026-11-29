//! `fluxor-provider-evdev`: serve a graph's evdev pointer, or its surface's
//! traits authority, on the lane the runtime started it with.

#![allow(
    unsafe_code,
    reason = "the device is read with open(2) and read(2) on a raw descriptor, which a FIFO \
              written by another process shares"
)]

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use fluxor_abi::errno;
use fluxor_host_lane::input_queue::RecordQueue;
use fluxor_host_lane::provider::{self, Call, Handler, Identity, Outbox, Poll, Provider, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_evdev::pointer::{EvdevPointer, EVENT_SIZE};
use fluxor_provider_evdev::surface::{self, ch, Authority};
use fluxor_provider_evdev::{Args, SurfaceArgs, PORTS};

/// How often a device at end of file (a FIFO whose writer closed it) is
/// read again: such a descriptor is always readable, so it is not woken on.
const EOF_BEAT: Duration = Duration::from_millis(100);

struct Pointer {
    fd: Option<OwnedFd>,
    /// The last read found end of file.
    at_eof: bool,
    pointer: EvdevPointer,
    /// Records decoded and not yet taken by the lane.
    pending: RecordQueue,
    /// Device bytes read and not yet decoded: a FIFO may split an event,
    /// and a full queue leaves whole events waiting.
    rbuf: Vec<u8>,
    rbuf_len: usize,
}

impl Pointer {
    /// Hand queued records to the lane while it takes them.
    fn relay(&mut self, out: &mut Outbox<'_>) {
        self.pending
            .relay(|r| !matches!(out.send(0, r), Err(Push::Full)));
    }

    /// One read: what the buffer has room for after the bytes it keeps.
    fn read(&mut self) -> bool {
        let Some(fd) = &self.fd else {
            return false;
        };
        if self.rbuf_len >= self.rbuf.len() {
            return false;
        }
        let want = self.rbuf.len() - self.rbuf_len;
        // SAFETY: writes at most `want` bytes into the tail of the buffer.
        let n = unsafe {
            libc::read(
                fd.as_raw_fd(),
                self.rbuf.as_mut_ptr().add(self.rbuf_len).cast(),
                want,
            )
        };
        if n > 0 {
            self.rbuf_len += n as usize;
            self.at_eof = false;
            true
        } else {
            // Nothing to read (`EAGAIN`), or the writer closed: neither is an
            // error; the end of file is read again on the beat.
            self.at_eof = n == 0;
            false
        }
    }

    fn decode(&mut self) -> bool {
        let used = self
            .pointer
            .feed(&self.rbuf[..self.rbuf_len], &mut self.pending);
        if used > 0 {
            self.rbuf.copy_within(used..self.rbuf_len, 0);
            self.rbuf_len -= used;
        }
        used > 0
    }
}

impl Handler for Pointer {
    fn call(&mut self, _call: &Call<'_>, _out: &mut [u8]) -> (i32, usize) {
        (errno::ENOSYS, 0)
    }

    fn wake(&self) -> Wake {
        match &self.fd {
            Some(fd) if !self.at_eof && self.pending.is_empty() => Wake {
                fd: Some(fd.as_raw_fd()),
                within: Duration::from_secs(1),
            },
            Some(_) => Wake {
                fd: None,
                within: EOF_BEAT,
            },
            None => Wake::BEAT,
        }
    }

    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        self.relay(out);
        if !self.pending.is_empty() {
            return Poll::Holding;
        }
        let read = self.read();
        let decoded = self.decode();
        self.relay(out);
        if !self.pending.is_empty() {
            Poll::Holding
        } else if read || decoded {
            Poll::Busy
        } else {
            Poll::Idle
        }
    }
}

/// Open the device read-only and non-blocking; `None`, reported, when it
/// cannot be: the instance then sends nothing this run.
fn open(path: &str) -> Option<OwnedFd> {
    let Ok(c) = std::ffi::CString::new(path) else {
        fluxor_host_lane::error!("[linux_pointer] `{path}` is not a path");
        return None;
    };
    // SAFETY: a NUL-terminated path, live for the call.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        fluxor_host_lane::error!(
            "[linux_pointer] open '{path}' failed ({}): no input this run (attach a \
             device or point `path` at an evdev node or a FIFO)",
            std::io::Error::last_os_error()
        );
        return None;
    }
    // SAFETY: a descriptor open(2) just returned, owned by nothing else.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The surface's traits authority, served on the lane.
struct Surface {
    authority: Authority,
    /// When the provider started: the first record waits from here.
    started: Instant,
    /// When the input devices were last enumerated.
    scanned: Option<Instant>,
}

impl Handler for Surface {
    fn call(&mut self, _call: &Call<'_>, _out: &mut [u8]) -> (i32, usize) {
        (errno::ENOSYS, 0)
    }

    /// The first record, when it waits for no wired input: the surface as
    /// it stands when the graph starts.
    fn start(&mut self, out: &mut Outbox<'_>) {
        let _ = self.poll(out);
    }

    fn record(&mut self, i: usize, rec: &[u8], _out: &mut Outbox<'_>) {
        match i {
            ch::DISPLAY => self.authority.display(rec),
            ch::AUDIO => self.authority.audio(rec),
            _ => {}
        }
    }

    fn wake(&self) -> Wake {
        Wake {
            fd: None,
            within: if self.authority.waiting() {
                surface::FIRST_WAIT.saturating_sub(self.started.elapsed())
            } else {
                surface::RESCAN
            },
        }
    }

    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        if self.scanned.is_none_or(|t| t.elapsed() >= surface::RESCAN) {
            let (m, pads) = surface::read_devices();
            self.authority.set_devices(m, pads);
            self.scanned = Some(Instant::now());
        }
        if self.authority.waiting() && self.started.elapsed() >= surface::FIRST_WAIT {
            self.authority.stop_waiting();
        }
        let Some(rec) = self.authority.owed() else {
            return Poll::Idle;
        };
        match out.send(ch::EVENTS, &rec) {
            Err(Push::Full) => Poll::Holding,
            _ => {
                self.authority.taken();
                Poll::Busy
            }
        }
    }
}

fn serve_surface() {
    let args = match SurfaceArgs::parse(&provider::args()) {
        Ok(a) => a,
        Err(why) => {
            let _ = provider::unable(&format!("argument refused: {why}"));
            std::process::exit(1);
        }
    };
    let ports = surface::ports();
    let id = Identity {
        contracts: &[],
        ports: &ports,
        requires: 0,
        wants: 0,
    };
    let mut lane = match Provider::connect(&id, fluxor_host_lane::ABI_SURFACE_DIGEST) {
        Ok(l) => l,
        Err(e) => {
            fluxor_host_lane::error!("{e}");
            std::process::exit(1);
        }
    };
    fluxor_host_lane::info!(
        "[linux_surface_traits] authority cfg {}x{} (geometry: the display's record when \
         `display` is wired, else config; modalities and gamepads from {} every {:?}; audio: \
         the sink's record on `audio`)",
        args.width,
        args.height,
        surface::DEVICES,
        surface::RESCAN
    );
    let mut s = Surface {
        authority: Authority::awaiting(args.width, args.height, args.display, args.audio),
        started: Instant::now(),
        scanned: None,
    };
    if let Err(e) = lane.serve(&mut s) {
        fluxor_host_lane::error!("{e}");
        std::process::exit(1);
    }
}

fn serve_pointer() {
    let args = match Args::parse(&provider::args()) {
        Ok(a) => a,
        Err(why) => {
            let _ = provider::unable(&format!("argument refused: {why}"));
            std::process::exit(1);
        }
    };
    let id = Identity {
        contracts: &[],
        ports: PORTS,
        requires: 0,
        wants: 0,
    };
    let mut lane = match Provider::connect(&id, fluxor_host_lane::ABI_SURFACE_DIGEST) {
        Ok(l) => l,
        Err(e) => {
            fluxor_host_lane::error!("{e}");
            std::process::exit(1);
        }
    };
    let mut p = Pointer {
        fd: open(&args.path),
        at_eof: false,
        pointer: EvdevPointer::new(args.width, args.height, args.x_max, args.y_max),
        pending: RecordQueue::default(),
        rbuf: vec![0u8; EVENT_SIZE * 64],
        rbuf_len: 0,
    };
    if let Err(e) = lane.serve(&mut p) {
        fluxor_host_lane::error!("{e}");
        std::process::exit(1);
    }
}

fn main() {
    match provider::module().as_deref() {
        Some("linux_pointer") => serve_pointer(),
        Some("linux_surface_traits") => serve_surface(),
        other => {
            let _ = provider::unable(&format!(
                "serves `linux_pointer` and `linux_surface_traits`; told {other:?}"
            ));
            std::process::exit(1);
        }
    }
}
