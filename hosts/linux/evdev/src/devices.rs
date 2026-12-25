//! The input devices a module reads: which there are, their events, and what
//! a device says when it is asked.
//!
//! WAKING. Nothing here is polled on a timer. One epoll descriptor holds
//! every open device and an inotify watch of the directory they appear in, so
//! the serve loop sleeps on that alone ([`Devices::fd`]). The devices are
//! watched edge-triggered: a device is read until it has nothing more, and a
//! FIFO whose writer has closed it stays quiet until another opens it.
//!
//! WHICH DEVICES. With no path, every event node under [`DIRECTORY`] the
//! module wants; with one, that node, or a FIFO that carries the same
//! events. Whatever the directory gains is looked at when the kernel says it
//! changed. A node is there before this process may read it, so its change of
//! permissions counts too. A directory that is not there yet is waited for in
//! the one above it.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use fluxor_host_lane::answer::last_host_errno;
use fluxor_provider_evdev::event::{Event, EVENT_SIZE, EV_ABS, EV_FF, EV_KEY};
use fluxor_provider_evdev::gamepad::{AxisInfo, Description};

/// Where the kernel's event nodes appear.
const DIRECTORY: &str = "/dev/input";

/// Events read from a device at once.
const EVENTS_A_READ: usize = 64;

/// The kernel's key codes and absolute axes, one bit each in what it says of
/// a device.
const KEYS: usize = 0x300;
const AXES: usize = 0x40;
/// Its force-feedback effects, and the one a pad's two motors play.
const EFFECTS: usize = 0x80;
const FF_RUMBLE: u16 = 0x50;
/// The longest effect the kernel times, in milliseconds.
const EFFECT_MS_MAX: u16 = 0x7fff;
/// No effect is uploaded: the kernel gives the next one a number.
const NO_EFFECT: i16 = -1;

/// The watch's key in the epoll set. Devices count from the one after it.
const WATCH: u32 = 0;

const READ: u32 = 2;
const WRITE: u32 = 1;

/// The number of an ioctl of the kernel's input devices, `linux/input.h`.
const fn request(direction: u32, number: u32, size: usize) -> u32 {
    (direction << 30) | ((size as u32) << 16) | ((b'E' as u32) << 8) | number
}

/// Ask the device at `fd` for `request`'s answer into `out`: whether it gave
/// one.
fn ask<T>(fd: &OwnedFd, number: u32, out: &mut [T]) -> bool {
    let size = size_of_val(out);
    // SAFETY: the request states `size` bytes to be written, which `out` has,
    // and any bytes are a value of the integer records asked for here.
    unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            request(READ, number, size) as _,
            out.as_mut_ptr(),
        ) >= 0
    }
}

/// The numbers of the bits set in `bits`, ascending.
fn numbers(bits: &[u8]) -> Vec<u16> {
    (0..bits.len() * 8)
        .filter(|n| bits[n / 8] & (1 << (n % 8)) != 0)
        .map(|n| n as u16)
        .collect()
}

/// The keys the device holds now.
fn held(fd: &OwnedFd) -> Option<Vec<u16>> {
    let mut keys = [0u8; KEYS / 8];
    ask(fd, 0x18, &mut keys).then(|| numbers(&keys))
}

/// The device's absolute axes, and where they are now.
fn axes(fd: &OwnedFd) -> Vec<AxisInfo> {
    let mut bits = [0u8; AXES / 8];
    if !ask(fd, 0x20 + u32::from(EV_ABS), &mut bits) {
        return Vec::new();
    }
    numbers(&bits)
        .into_iter()
        .filter_map(|code| {
            // Value, least, greatest, and three this module has no use for.
            let mut info = [0i32; 6];
            ask(fd, 0x40 + u32::from(code), &mut info).then_some(AxisInfo {
                code,
                min: info[1],
                max: info[2],
                value: info[0],
            })
        })
        .collect()
}

/// What the device says of itself; `None` for a file that is no input device.
fn describe(fd: &OwnedFd) -> Option<Description> {
    // Bus, vendor, product, version.
    let mut id = [0u16; 4];
    if !ask(fd, 0x02, &mut id) {
        return None;
    }
    let mut keys = [0u8; KEYS / 8];
    let keys = if ask(fd, 0x20 + u32::from(EV_KEY), &mut keys) {
        numbers(&keys)
    } else {
        Vec::new()
    };
    Some(Description {
        vendor: id[1],
        product: id[2],
        version: id[3],
        keys,
        axes: axes(fd),
        held: held(fd).unwrap_or_default(),
    })
}

/// Whether the device plays a rumble.
fn has_motors(fd: &OwnedFd) -> bool {
    let mut effects = [0u8; EFFECTS / 8];
    ask(fd, 0x20 + u32::from(EV_FF), &mut effects) && numbers(&effects).contains(&FF_RUMBLE)
}

/// One open device.
struct Device {
    id: u32,
    path: PathBuf,
    fd: OwnedFd,
    /// It is a FIFO: events and nothing else.
    stream: bool,
    /// It may have something to read.
    ready: bool,
    /// Bytes read and not yet decoded: a FIFO may split an event.
    buf: Vec<u8>,
    len: usize,
    /// It can be written to and plays a rumble.
    motors: bool,
    /// The rumble uploaded to it.
    effect: i16,
}

/// What a read of a device found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    /// Events, or a part of one; there may be more.
    Some,
    /// Nothing for now.
    Nothing,
    /// Events, and then the kernel's word that it dropped some: what was read
    /// after that is let go, and the device is to be asked how it stands
    /// ([`Devices::state`]).
    Dropped,
    /// The FIFO's writer has closed it. Another may open it.
    Ended,
    /// The device is gone, and closed here.
    Gone,
}

pub struct Devices {
    epoll: OwnedFd,
    watch: Watch,
    /// The one path to read, when the graph names it.
    named: Option<PathBuf>,
    /// Devices are opened to be written to as well, where they allow it.
    write: bool,
    open: Vec<Device>,
    next: u32,
    /// The directory is to be looked at.
    look: bool,
    /// It has been looked at: a device that cannot be opened later is most
    /// often one whose permissions are still to come.
    looked: bool,
    module: &'static str,
}

impl Devices {
    /// The devices for `module`: those at `path`, or every one when it is
    /// empty.
    pub fn new(module: &'static str, path: &str, write: bool) -> io::Result<Devices> {
        // SAFETY: takes no pointers; the answer is checked.
        let epoll = owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        let named = (!path.is_empty()).then(|| PathBuf::from(path));
        let directory = match &named {
            Some(path) => match path.parent() {
                Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
                _ => PathBuf::from("."),
            },
            None => PathBuf::from(DIRECTORY),
        };
        let watch = Watch::new(directory)?;
        attend(&epoll, &watch.fd, WATCH)?;
        Ok(Devices {
            epoll,
            watch,
            named,
            write,
            open: Vec::new(),
            next: WATCH + 1,
            look: true,
            looked: false,
            module,
        })
    }

    /// Readable when a device has something to read or the directory changed.
    pub fn fd(&self) -> RawFd {
        self.epoll.as_raw_fd()
    }

    /// Look at the directory again at the next [`Devices::found`], whether it
    /// changes or not.
    pub fn look_again(&mut self) {
        self.look = true;
    }

    /// Learn which devices have something to read, and whether the directory
    /// changed.
    pub fn gather(&mut self) {
        loop {
            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 16];
            // SAFETY: `events` is live and as long as is stated.
            let n = unsafe {
                libc::epoll_wait(
                    self.epoll.as_raw_fd(),
                    events.as_mut_ptr(),
                    events.len() as i32,
                    0,
                )
            };
            let n = usize::try_from(n).unwrap_or(0);
            for event in &events[..n] {
                let key = event.u64;
                if key == u64::from(WATCH) {
                    self.watch.settle();
                    self.look = true;
                } else if let Some(d) = self.open.iter_mut().find(|d| u64::from(d.id) == key) {
                    d.ready = true;
                }
            }
            if n < events.len() {
                return;
            }
        }
    }

    /// Open the devices that have appeared and that `wants` takes, when the
    /// directory is to be looked at. One the graph names is opened whatever
    /// it is.
    pub fn found(&mut self, wants: impl Fn(&Description) -> bool) -> Vec<(u32, Description)> {
        if !std::mem::take(&mut self.look) {
            return Vec::new();
        }
        let first = !std::mem::replace(&mut self.looked, true);
        let mut found = Vec::new();
        let mut refused = None;
        for path in self.candidates() {
            if self.open.iter().any(|d| d.path == path) {
                continue;
            }
            match self.try_open(&path) {
                Ok((mut device, description)) => {
                    if self.named.is_none() && !wants(&description) {
                        continue;
                    }
                    device.id = self.next;
                    if let Err(e) = attend(&self.epoll, &device.fd, device.id) {
                        refused = Some((path, e));
                        continue;
                    }
                    self.next += 1;
                    found.push((device.id, description));
                    self.open.push(device);
                }
                Err(e) => refused = Some((path, e)),
            }
        }
        if let Some((path, e)) = refused.filter(|_| first) {
            fluxor_host_lane::error!(
                "[{}] open '{}' failed ({e}): it is read once it can be",
                self.module,
                path.display()
            );
        }
        found
    }

    /// The paths to look at, event nodes in the order of their numbers.
    fn candidates(&self) -> Vec<PathBuf> {
        if let Some(path) = &self.named {
            return vec![path.clone()];
        }
        let Ok(entries) = std::fs::read_dir(DIRECTORY) else {
            return Vec::new();
        };
        let mut nodes: Vec<(u32, PathBuf)> = entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name();
                let number = name.to_str()?.strip_prefix("event")?.parse().ok()?;
                Some((number, entry.path()))
            })
            .collect();
        nodes.sort_unstable();
        nodes.into_iter().map(|(_, path)| path).collect()
    }

    fn try_open(&self, path: &Path) -> io::Result<(Device, Description)> {
        let stream = std::fs::metadata(path)?.file_type().is_fifo();
        // A FIFO opened to be written to would never end.
        let writable = (self.write && !stream).then(|| open(path, libc::O_RDWR));
        let (fd, writable) = match writable {
            Some(Ok(fd)) => (fd, true),
            _ => (open(path, libc::O_RDONLY)?, false),
        };
        let description = if stream {
            Description::of_stream()
        } else {
            describe(&fd).ok_or_else(|| io::Error::other("not an input device"))?
        };
        let device = Device {
            id: WATCH,
            path: path.to_path_buf(),
            motors: writable && has_motors(&fd),
            fd,
            stream,
            ready: true,
            buf: vec![0; EVENT_SIZE * EVENTS_A_READ],
            len: 0,
            effect: NO_EFFECT,
        };
        Ok((device, description))
    }

    /// The devices open, by number.
    pub fn ids(&self) -> Vec<u32> {
        self.open.iter().map(|d| d.id).collect()
    }

    /// Whether device `id` is a FIFO: it is there while something writes it.
    pub fn is_stream(&self, id: u32) -> bool {
        self.open.iter().any(|d| d.id == id && d.stream)
    }

    /// Close device `id`: the module has no use for it after all.
    pub fn close(&mut self, id: u32) {
        // Its descriptor leaves the epoll set as it closes.
        self.open.retain(|d| d.id != id);
    }

    /// Keep device `id` for this process alone.
    pub fn grab(&self, id: u32) {
        let Some(d) = self.open.iter().find(|d| d.id == id && !d.stream) else {
            return;
        };
        // SAFETY: EVIOCGRAB takes its argument by value.
        let rc = unsafe {
            libc::ioctl(
                d.fd.as_raw_fd(),
                request(WRITE, 0x90, size_of::<i32>()) as _,
                1,
            )
        };
        if rc < 0 {
            fluxor_host_lane::warn!(
                "[{}] '{}' is not grabbed ({}): others read it too",
                self.module,
                d.path.display(),
                io::Error::last_os_error()
            );
        }
    }

    /// Read device `id` once, adding its whole events to `events`.
    pub fn read(&mut self, id: u32, events: &mut Vec<Event>) -> Read {
        let Some(d) = self.open.iter_mut().find(|d| d.id == id && d.ready) else {
            return Read::Nothing;
        };
        let room = &mut d.buf[d.len..];
        // SAFETY: writes at most `room.len()` bytes into `room`.
        let n = unsafe { libc::read(d.fd.as_raw_fd(), room.as_mut_ptr().cast(), room.len()) };
        if n < 0 {
            match last_host_errno() {
                libc::EAGAIN => {
                    d.ready = false;
                    return Read::Nothing;
                }
                libc::EINTR => return Read::Some,
                _ => {
                    self.close(id);
                    // The node may already be another device's.
                    self.look = true;
                    return Read::Gone;
                }
            }
        }
        if n == 0 {
            d.ready = false;
            d.len = 0;
            return Read::Ended;
        }
        d.len += n as usize;
        let whole = d.len - d.len % EVENT_SIZE;
        for event in d.buf[..whole]
            .chunks_exact(EVENT_SIZE)
            .filter_map(Event::read)
        {
            if event.is_drop() {
                d.len = 0;
                return Read::Dropped;
            }
            events.push(event);
        }
        d.buf.copy_within(whole..d.len, 0);
        d.len -= whole;
        Read::Some
    }

    /// The keys device `id` holds and where its axes are; nothing for a FIFO,
    /// which cannot be asked.
    pub fn state(&self, id: u32) -> (Vec<u16>, Vec<AxisInfo>) {
        self.open
            .iter()
            .find(|d| d.id == id && !d.stream)
            .map(|d| (held(&d.fd).unwrap_or_default(), axes(&d.fd)))
            .unwrap_or_default()
    }

    /// Turn the motors of device `id`: `strong` the slow one, `weak` the fast
    /// one, for `ms` milliseconds, or until the next call for 0. A pad without
    /// motors, or one this process may only read, stays still.
    pub fn rumble(&mut self, id: u32, strong: u8, weak: u8, ms: u16) {
        let Some(d) = self.open.iter_mut().find(|d| d.id == id && d.motors) else {
            return;
        };
        if strong == 0 && weak == 0 {
            d.play(false);
            return;
        }
        // SAFETY: every field is an integer or an array of them.
        let mut effect: libc::ff_effect = unsafe { std::mem::zeroed() };
        effect.type_ = FF_RUMBLE;
        effect.id = d.effect;
        effect.replay.length = ms.min(EFFECT_MS_MAX);
        // `struct ff_rumble_effect`, the first of the union: the strong
        // motor's level and the weak one's, 0..=0xffff.
        let levels = [u16::from(strong) * 0x101, u16::from(weak) * 0x101];
        // SAFETY: the union is longer than the four bytes written to its
        // start, and takes any.
        unsafe {
            effect
                .u
                .as_mut_ptr()
                .cast::<[u16; 2]>()
                .write_unaligned(levels);
        }
        // SAFETY: EVIOCSFF reads and writes a `struct ff_effect`, live for the
        // call.
        let rc = unsafe {
            libc::ioctl(
                d.fd.as_raw_fd(),
                request(WRITE, 0x80, size_of::<libc::ff_effect>()) as _,
                &raw mut effect,
            )
        };
        if rc < 0 {
            return;
        }
        d.effect = effect.id;
        d.play(true);
    }

    /// Stop the motors of every device.
    pub fn still(&mut self) {
        for d in &mut self.open {
            d.play(false);
        }
    }
}

impl Device {
    /// Start the effect uploaded, or stop it.
    fn play(&mut self, on: bool) {
        let Ok(code) = u16::try_from(self.effect) else {
            return;
        };
        let event = Event {
            kind: EV_FF,
            code,
            value: i32::from(on),
        }
        .write();
        // SAFETY: reads `event`, live for the call. A pad that has gone
        // refuses it, and its motors with it.
        unsafe { libc::write(self.fd.as_raw_fd(), event.as_ptr().cast(), event.len()) };
    }
}

/// The inotify watch of the directory devices appear in.
struct Watch {
    fd: OwnedFd,
    directory: PathBuf,
    /// The watch set: of the directory, or of one above it.
    set: Option<i32>,
}

impl Watch {
    fn new(directory: PathBuf) -> io::Result<Watch> {
        // SAFETY: takes no pointers; the answer is checked.
        let fd = owned(unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) })?;
        let mut watch = Watch {
            fd,
            directory,
            set: None,
        };
        watch.arm();
        Ok(watch)
    }

    /// Watch the directory, or the nearest one above it that is there, and
    /// that one only. Watching one that is watched changes nothing.
    fn arm(&mut self) {
        // A directory that appears after it was looked for and before the one
        // above it is watched is found the second time.
        for _ in 0..2 {
            let Some((dir, watch)) = self
                .directory
                .ancestors()
                .find_map(|dir| Some((dir, self.add(dir)?)))
            else {
                return;
            };
            let whole = dir == self.directory;
            if let Some(old) = self.set.replace(watch).filter(|&old| old != watch) {
                // SAFETY: takes no pointers. One the kernel has already
                // removed, its directory gone, is refused.
                unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), old) };
            }
            if whole {
                return;
            }
        }
    }

    fn add(&self, dir: &Path) -> Option<i32> {
        let path = CString::new(dir.as_os_str().as_bytes()).ok()?;
        let mask = libc::IN_CREATE
            | libc::IN_ATTRIB
            | libc::IN_MOVED_TO
            | libc::IN_MOVE_SELF
            | libc::IN_DELETE_SELF;
        // SAFETY: a NUL-terminated path, live for the call.
        let watch = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), path.as_ptr(), mask) };
        (watch >= 0).then_some(watch)
    }

    /// Something changed. Take every notice, and watch the directory if it has
    /// only now appeared.
    fn settle(&mut self) {
        let mut notices = [0u8; 4096];
        // SAFETY: writes at most the buffer's length into it.
        while unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                notices.as_mut_ptr().cast(),
                notices.len(),
            )
        } > 0
        {}
        self.arm();
    }
}

fn owned(fd: RawFd) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor a system call just returned, owned by nothing else.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open(path: &Path, access: i32) -> io::Result<OwnedFd> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: a NUL-terminated path, live for the call.
    owned(unsafe { libc::open(path.as_ptr(), access | libc::O_NONBLOCK | libc::O_CLOEXEC) })
}

/// Have `epoll` say when `fd` has something new to read, under `key`.
fn attend(epoll: &OwnedFd, fd: &OwnedFd, key: u32) -> io::Result<()> {
    let mut event = libc::epoll_event {
        events: (libc::EPOLLIN | libc::EPOLLET) as u32,
        u64: u64::from(key),
    };
    // SAFETY: `event` is live for the call.
    let rc = unsafe {
        libc::epoll_ctl(
            epoll.as_raw_fd(),
            libc::EPOLL_CTL_ADD,
            fd.as_raw_fd(),
            &raw mut event,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
