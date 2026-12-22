//! The console the board presents over USB: the device stack's state, its
//! step from the core 0 loop, the log drain into the CDC ring and the UART,
//! and the host's reset-interface requests, which the board's
//! `[console] bootsel_reset` admits or refuses.

struct RpUsbSink;

impl crate::platform::debug::DebugTx for RpUsbSink {
    fn write(&mut self, bytes: &[u8]) -> usize {
        // Only what the CDC ring can hold; the drain keeps the rest pending
        // and offers it again next pass. Pushing everything and letting the
        // ring discard its oldest would lose exactly the lines a reader
        // opening the port is there for — the backlog is released all at
        // once, and it is larger than the ring.
        let accepted = {
            let cdc = usb().pump.cdc();
            let n = bytes.len().min(cdc.free());
            cdc.write(&bytes[..n]);
            n
        };
        // The UART takes what fits and no more — and only the bytes the CDC
        // side accepted, so a retry does not repeat them. Waiting for room
        // holds this loop for tens of milliseconds a chunk, and this loop is
        // also the one servicing the USB device stack; a host gives up on a
        // device that cannot answer within a frame or two, so a burst of
        // console output at boot would take the board off the bus before it
        // ever enumerates. The console must not be able to do that to the
        // thing it is reporting on.
        for b in &bytes[..accepted] {
            if !crate::platform::rp::uart::try_write_byte(*b) {
                break;
            }
        }
        accepted
    }
}

static mut DEBUG_DRAIN: crate::platform::debug::DebugDrain<320> =
    crate::platform::debug::DebugDrain::new();
static mut DEBUG_SINK: RpUsbSink = RpUsbSink;

/// Drain queued log bytes into the console sink. Called from the step loop only.
#[inline]
pub(crate) fn drain_log() {
    // SAFETY: single consumer of `log_ring`; the step loop is the only
    // caller (no ISR touches DEBUG_DRAIN).
    unsafe {
        let drain_p = &raw mut DEBUG_DRAIN;
        let sink_p = &raw mut DEBUG_SINK;
        let drain = &mut *drain_p;
        let sink = &mut *sink_p;
        drain.poll(sink);
    }
}

/// The chip's unique ID, which the serial string is rendered from. Written
/// once at boot before the device stack starts.
static USB_UNIQUE_ID: crate::arch::atomic::AtomicU64 = crate::arch::atomic::AtomicU64::new(0);

/// Record the chip's unique ID, before the device stack starts.
pub(crate) fn set_unique_id(id: u64) {
    USB_UNIQUE_ID.store(id, crate::arch::atomic::Ordering::Relaxed);
}

/// Queue bytes straight into the CDC ring, past the log: a fault report.
pub(crate) fn write(bytes: &[u8]) {
    usb().pump.cdc().write(bytes);
}

/// Answer a `GET_DESCRIPTOR`, or `None` for anything this device does not
/// have — which the control layer turns into a STALL.
///
/// Strings are built into a static scratch buffer rather than returned from
/// one, because a string descriptor is encoded on demand. That is sound here
/// for the reason the whole platform is single-threaded: exactly one
/// control transfer is in flight at a time, and the pump finishes streaming
/// the previous one before another SETUP can arrive.
fn descriptor_for(setup: &crate::platform::rp::usb::control::Setup) -> Option<&'static [u8]> {
    use crate::platform::rp::usb::cdc_descriptors as cdc_desc;
    use crate::platform::rp::usb::control::request;
    use crate::platform::rp::usb::descriptor::desc_type;

    if setup.request != request::GET_DESCRIPTOR || !setup.is_device_to_host() {
        return None;
    }

    // `wValue` is the descriptor type in the high byte and the index in the
    // low byte — not two independent fields, which is why they are split
    // here rather than passed around as one.
    let kind = (setup.value >> 8) as u8;
    let index = setup.value as u8;

    match kind {
        desc_type::DEVICE => Some(&cdc_desc::DEVICE),
        desc_type::CONFIGURATION => Some(&cdc_desc::CONFIGURATION),
        desc_type::STRING => {
            static mut STRING_BUF: [u8; cdc_desc::STRING_DESCRIPTOR_MAX] =
                [0; cdc_desc::STRING_DESCRIPTOR_MAX];
            let ptr = &raw mut STRING_BUF;
            let id = USB_UNIQUE_ID.load(crate::arch::atomic::Ordering::Relaxed);
            // SAFETY: single-threaded, and one control transfer at a time —
            // the pump finishes streaming the previous descriptor before
            // another SETUP can reach this function, so no second borrow of
            // this static can be live.
            let n = unsafe { cdc_desc::string_descriptor(index, id, &mut *ptr)? };
            // SAFETY: `n` bytes were just written through the same pointer,
            // and the static outlives every transfer that streams from it.
            Some(unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), n) })
        }
        _ => None,
    }
}

/// Step the device stack, and report how long the caller may idle before it
/// must be stepped again.
///
/// **The caller's own pacing is not a safe bound for this.** Enumeration is a
/// timed conversation: the host sends SETUP and expects the status stage
/// within milliseconds. This graph's pacer sleeps for its slowest sequence
/// step — half a second in the blink preset — and a device polled that
/// rarely is dropped by the host before it answers anything. Polled from the
/// domain loop rather than driven by its interrupt, the stack has to say what
/// it needs.
pub(crate) fn step(now: u64) -> u32 {
    use crate::platform::rp::usb::controller as dcd;

    let usb = usb();
    let (pump, controller) = (&mut usb.pump, &mut usb.controller);

    // Give the CDC function's endpoints buffers and enable bits.
    //
    // Idempotent, and called from here rather than once at init because a
    // host may reset the bus and re-enumerate at any point; the allocator
    // skips what it has already handed out, so the steady-state cost is
    // three bit tests. Without this the descriptors describe pipes that do
    // not exist — the device enumerates, the driver binds, and nothing the
    // host writes reaches us.
    controller.configure_endpoints(&crate::platform::rp::usb::cdc_descriptors::ENDPOINTS);

    // Collect events first, then hand them to the pump: the drain
    // acknowledges controller state as it goes, and interleaving that with
    // the pump's register writes would acknowledge events the pump has not
    // seen.
    let mut events = [None; 16];
    let mut n = 0;
    dcd::drain(events.len() as u32, |e| {
        usb_diag_count(&e);
        link().saw(&e);
        if n < events.len() {
            // EP0's transferred length is read at drain time, while the
            // buffer-control word still describes the completed transfer,
            // and from whichever direction the event says completed.
            let translated = dcd::translate(e, dcd::ep0_transferred);
            usb_diag_classify(&translated);
            events[n] = translated;
            n += 1;
        }
    });

    let mut i = 0;
    pump.step(
        controller,
        || {
            while i < n {
                let e = events[i].take();
                i += 1;
                if e.is_some() {
                    return e;
                }
            }
            None
        },
        descriptor_for,
    );

    /// Idle budget while the host is still enumerating us.
    ///
    /// USB 2.0 §9.2.6 gives a device 50 ms to return the first data packet
    /// of a control transfer and 5 s to complete `SET_ADDRESS`. A transfer
    /// is several transactions, each of which this stack must be polled to
    /// advance, so the budget is set an order of magnitude inside the
    /// tightest of those bounds rather than at it: one frame, which is also
    /// the rate the host is issuing them at.
    const ENUMERATING_US: u32 = 1_000;
    /// Idle budget once addressed.
    ///
    /// The conversation is over and the endpoints are configured. An IN
    /// endpoint with no buffer armed NAKs in hardware and an OUT endpoint
    /// with none armed does the same, so a host asking either of them is
    /// answered without this stack running at all: it has to be responsive,
    /// not immediate. Eight frames is short enough that a console keystroke
    /// is not perceptibly delayed.
    const ADDRESSED_US: u32 = 8_000;

    // The console has a reader exactly while a host program holds the port
    // open, which is what DTR says. The local log consumer follows it: on
    // open it starts from the oldest line the ring still holds, so a port
    // opened after boot shows the boot; on close it stops, so an unread
    // console does not hold the ring's producer back for nobody.
    {
        static mut PORT_OPEN: bool = false;
        let open = pump.cdc().dtr();
        // SAFETY: single-threaded runtime; this is the only reader/writer.
        let was_open = unsafe { core::ptr::replace(&raw mut PORT_OPEN, open) };
        if open && !was_open {
            crate::kernel::sys::log_ring::activate_local_from_backlog();
            // The backlog it replays carries this boot's report of a wedged
            // predecessor, so the report has now reached someone.
            crate::platform::rp::watchdog::wedge_reported();
        } else if !open && was_open {
            crate::kernel::sys::log_ring::disable_local();
        }
    }

    // A reboot the host asked for over the reset interface. Taken only
    // after the pump has acknowledged it, so the host's transfer completes
    // before the device disappears — picotool's own source notes that
    // rebooting inside the request makes libusb return unpredictable
    // errors. Both entries return only on failure.
    // The board's `[console] bootsel_reset` decides whether it is taken at
    // all.
    if let Some(req) = pump.take_reboot_request() {
        use crate::platform::rp::bootrom;
        use crate::platform::rp::usb::reset_interface::RebootRequest;
        if crate::platform::chip::CONSOLE_BOOTSEL_RESET {
            crate::info!("[usb] host asked for {req:?}");
            let Err(e) = match req {
                RebootRequest::Bootsel { disable_msd } => bootrom::enter_bootsel(disable_msd),
                RebootRequest::Flash => bootrom::reboot_to_flash(),
            };
            crate::error!("[usb] reboot refused: {e:?}");
        } else {
            crate::warn!("[usb] host asked for {req:?}; this board's console does not reboot");
        }
    }

    // Start the transmit chain if it is not already running: a completion
    // event can only continue it, never begin it.
    pump.service_cdc_tx(controller);

    usb_diag_report(pump);

    let live = pump.is_configured() || pump.address() != 0;
    if !link().keep(now, live) {
        return Link::RETRY_US;
    }
    if pump.address() == 0 {
        ENUMERATING_US
    } else {
        ADDRESSED_US
    }
}

/// The console's hold on the bus (`console.usb`): held while the pull-up is
/// raised and the bus is live (configured or being enumerated, and not
/// suspended). A bus that is suspended, or that no host enumerates within
/// [`Link::ENUMERATE_US`] of the pull-up, is let go: the pull-up drops (a
/// disconnect the host sees) and the hold ends, so the chip may stop the USB
/// clock. The pull-up is raised again [`Link::RETRY_US`] later, at the first
/// pass after it (a stay that stopped the bus ends in such a pass), and the
/// host enumerates the device afresh.
struct Link {
    /// The pull-up is raised.
    attached: bool,
    /// The host suspended the bus since the last reset or resume.
    suspended: bool,
    /// When the pull-up last went up or down.
    since: u64,
    /// The hold is taken.
    held: bool,
    /// The last step: a raised pull-up nobody pumped (boot, a long step)
    /// is not a host that failed to enumerate, and its wait starts again.
    stepped: u64,
}

impl Link {
    /// How long a raised pull-up waits for a host to enumerate it.
    const ENUMERATE_US: u64 = 1_000_000;
    /// How long a dropped pull-up stays down.
    const RETRY_US: u32 = 5_000_000;
    /// A gap between steps past which the device was not answering.
    const UNPUMPED_US: u64 = 50_000;

    /// Follow the controller's report of the bus.
    fn saw(&mut self, e: &crate::platform::rp::usb::controller::Event) {
        use crate::platform::rp::usb::controller::Event;
        match e {
            Event::Suspended => self.suspended = true,
            Event::Resumed | Event::BusReset => self.suspended = false,
            _ => {}
        }
    }

    /// The link at `now`, the bus `live` (addressed or configured): whether
    /// the pull-up is up after it, the hold following.
    fn keep(&mut self, now: u64, live: bool) -> bool {
        use crate::platform::rp::usb::controller as dcd;
        if now.saturating_sub(self.stepped) > Self::UNPUMPED_US {
            self.since = now;
        }
        self.stepped = now;
        let since = now.saturating_sub(self.since);
        if self.attached {
            let want = !self.suspended && (live || since < Self::ENUMERATE_US);
            if !want {
                dcd::detach();
                self.attached = false;
                self.since = now;
            }
        } else if since >= u64::from(Self::RETRY_US) {
            dcd::attach();
            self.attached = true;
            self.suspended = false;
            self.since = now;
        }
        if self.held != self.attached {
            self.held = self.attached;
            crate::kernel::power::holds::hold_service(
                crate::kernel::power::holds::service::CONSOLE_BUS,
                self.held,
            );
        }
        self.attached
    }
}

static mut LINK: Link = Link {
    attached: false,
    suspended: false,
    since: 0,
    held: false,
    stepped: 0,
};

/// The link state: the step loop is its only user.
fn link() -> &'static mut Link {
    let p: *mut Link = &raw mut LINK;
    // SAFETY: single-threaded runtime; only `step` and `attached` take it,
    // one after the other, never nested.
    unsafe { &mut *p }
}

/// The pull-up went up at boot, at `now`: the console holds the bus.
pub(crate) fn attached(now: u64) {
    let l = link();
    l.attached = true;
    l.suspended = false;
    l.since = now;
    l.stepped = now;
    l.held = true;
    crate::kernel::power::holds::hold_service(
        crate::kernel::power::holds::service::CONSOLE_BUS,
        true,
    );
}

/// The console after the switched core powered up again
/// (`providers::KERNEL_PROVIDERS`): the controller back in device mode with
/// its pull-up down, and the device stack from its start. A state that
/// powers the core off is entered only with the console's hold let go, so
/// the link is detached; it raises the pull-up at its next retry and the
/// host enumerates the device afresh.
#[cfg(not(feature = "chip-rp2040"))]
pub(crate) fn warm_restore() {
    if !crate::platform::rp::usb::controller::init() {
        crate::warn!("[usb] controller did not leave reset after power-up");
    }
    let u = usb();
    u.pump = crate::platform::rp::usb::device::DevicePump::new();
    u.controller = crate::platform::rp::usb::controller::RpDeviceController::new();
    let l = link();
    l.attached = false;
    l.suspended = false;
}

/// The device stack's state, as one object rather than two statics — they
/// are always used together and a single owner is one fewer thing that can
/// be taken separately.
struct Usb {
    pump: crate::platform::rp::usb::device::DevicePump,
    controller: crate::platform::rp::usb::controller::RpDeviceController,
}

// Not a lock: this is the only thread.
static mut USB: Usb = Usb {
    pump: crate::platform::rp::usb::device::DevicePump::new(),
    controller: crate::platform::rp::usb::controller::RpDeviceController::new(),
};

/// Borrow the device stack.
///
/// SAFETY: the platform is single-threaded, and the two callers — the
/// USB step and the console sink — run one after the other in that loop,
/// never nested. The sink writes into the CDC ring and does not log, so it
/// cannot re-enter through the logger.
fn usb() -> &'static mut Usb {
    let p: *mut Usb = &raw mut USB;
    // SAFETY: single-threaded runtime, and the two callers run one after the
    // other in that loop, never nested — see above. No other reference to
    // the static exists while this one is live.
    unsafe { &mut *p }
}

/// What the bus has done to us since boot.
///
/// Counted rather than logged as it happens: at full speed the host issues
/// a transaction every frame, and a line per event would outrun any sink
/// this board has.
#[derive(Default)]
struct UsbDiag {
    bus_resets: u32,
    setups: u32,
    buffers: u32,
    suspends: u32,
    resumes: u32,
    last_setup: [u8; 8],
    /// The last few buffer-completion bitmaps, newest last, and how many
    /// have been seen. Which endpoint-directions complete together is the
    /// thing a register snapshot cannot show: by the time anything reads
    /// `BUFF_STATUS` the drain has already cleared it.
    last_masks: [u32; 6],
    mask_count: u32,
    /// How each EP0 completion was interpreted.
    ep0_data: u32,
    ep0_status: u32,
    /// What was last reported: address, configured, stalled, bus resets.
    last_reported: (u8, bool, bool, u32),
}

static mut USB_DIAG: UsbDiag = UsbDiag {
    bus_resets: 0,
    setups: 0,
    buffers: 0,
    suspends: 0,
    resumes: 0,
    last_setup: [0; 8],
    last_masks: [0; 6],
    mask_count: 0,
    ep0_data: 0,
    ep0_status: 0,
    last_reported: (0, false, false, 0),
};

/// Borrow the diagnostic counters.
///
/// SAFETY: the platform is single-threaded and both callers run from
/// the same step, so no second `&mut` can exist while this one is live.
fn usb_diag() -> &'static mut UsbDiag {
    let p: *mut UsbDiag = &raw mut USB_DIAG;
    // SAFETY: single-threaded runtime; both callers run from the same step,
    // sequentially, so no second `&mut` exists while this one is live.
    unsafe { &mut *p }
}

/// Record one controller event.
fn usb_diag_count(event: &crate::platform::rp::usb::controller::Event) {
    use crate::platform::rp::usb::controller::Event;
    let d = usb_diag();
    match event {
        Event::BusReset => d.bus_resets += 1,
        Event::Setup(s) => {
            d.setups += 1;
            d.last_setup = [
                s.request_type,
                s.request,
                s.value as u8,
                (s.value >> 8) as u8,
                s.index as u8,
                (s.index >> 8) as u8,
                s.length as u8,
                (s.length >> 8) as u8,
            ];
        }
        Event::BuffersComplete(mask) => {
            d.buffers += 1;
            let slot = (d.mask_count as usize) % d.last_masks.len();
            d.last_masks[slot] = *mask;
            d.mask_count += 1;
        }
        Event::Suspended => d.suspends += 1,
        Event::Resumed => d.resumes += 1,
    }
}

/// A fixed buffer that can be `write!`-ed into, for text that must not go
/// through the log ring.
///
/// The ring has one consumer. When `log_net` is in the graph it drains every
/// line before the platform sink sees one, so anything written with `log::`
/// reaches the netconsole *or* the CDC console and never both. A message
/// that has to appear on the CDC pipe regardless is written straight into
/// the endpoint's ring instead.
pub(crate) struct FixedWriter {
    pub(crate) buf: [u8; 192],
    pub(crate) len: usize,
}

impl core::fmt::Write for FixedWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.as_bytes() {
            if self.len == self.buf.len() {
                // Truncate rather than fail: a clipped diagnostic is worth
                // more than none.
                break;
            }
            self.buf[self.len] = *b;
            self.len += 1;
        }
        Ok(())
    }
}

/// Record how an EP0 completion was interpreted.
fn usb_diag_classify(event: &Option<crate::platform::rp::usb::device::DeviceEvent>) {
    use crate::platform::rp::usb::device::DeviceEvent;
    let d = usb_diag();
    match event {
        Some(DeviceEvent::Ep0Data(_)) => d.ep0_data += 1,
        Some(DeviceEvent::Ep0Status) => d.ep0_status += 1,
        _ => {}
    }
}

/// Report the device stack's state when it changes.
///
/// One line per transition — address, configuration, a stall, a bus reset
/// — and the controller's registers only when the transition is a
/// regression, because that is when the two views disagree: a pump that
/// believes it is configured while `ADDR_ENDP` reads zero, or endpoint
/// control words left empty behind a configuration the host selected.
/// Enumeration that succeeds says so in two lines and is then silent.
fn usb_diag_report(pump: &crate::platform::rp::usb::device::DevicePump) {
    use crate::platform::rp::usb::control::Stage;

    let d = usb_diag();
    let stalled = pump.stage() == Stage::Stalled;
    let now = (pump.address(), pump.is_configured(), stalled, d.bus_resets);
    if now == d.last_reported {
        return;
    }
    // A stall is a regression unless it is the answer to a descriptor the
    // device does not have — a host probes for the device qualifier and
    // other optional descriptors and expects the STALL — so those are not
    // worth a register dump.
    let probe = d.last_setup[0] == 0x80
        && d.last_setup[1] == crate::platform::rp::usb::control::request::GET_DESCRIPTOR;
    let regressed = (stalled && !probe) || d.bus_resets != d.last_reported.3;
    d.last_reported = now;

    let s = d.last_setup;
    crate::info!(
        "[usb] img={} addr={} cfg={} stage={:?} rst={} setup={} buf={} last={:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        option_env!("FLUXOR_IMAGE_TAG").unwrap_or("dev"),
        pump.address(),
        u8::from(pump.is_configured()),
        pump.stage(),
        d.bus_resets,
        d.setups,
        d.buffers,
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    );
    if !regressed {
        return;
    }
    let r = crate::platform::rp::usb::controller::registers();
    crate::info!(
        "[usb] sie_st={:08x} sie_ct={:08x} addr_ep={:08x} buffst={:08x} stall={:08x} ints={:08x} masks={:02x},{:02x},{:02x},{:02x},{:02x},{:02x}",
        r.sie_status, r.sie_ctrl, r.addr_endp, r.buff_status, r.stall_nak, r.ints,
        d.last_masks[0], d.last_masks[1], d.last_masks[2],
        d.last_masks[3], d.last_masks[4], d.last_masks[5],
    );
    crate::info!(
        "[usb] epctl={:08x},{:08x},{:08x},{:08x} bufctl={:08x},{:08x},{:08x},{:08x},{:08x},{:08x}",
        r.ep_control[0],
        r.ep_control[1],
        r.ep_control[2],
        r.ep_control[3],
        r.buf_control[0],
        r.buf_control[1],
        r.buf_control[2],
        r.buf_control[3],
        r.buf_control[4],
        r.buf_control[5],
    );
}
