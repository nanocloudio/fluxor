//! The window: a thread of its own owns the window system's event loop and
//! the window. Each side wakes the other: the serve loop through the event
//! loop's proxy, the window thread through a descriptor the serve loop sleeps
//! on.
//!
//! Where a GPU provider is linked and a GPU can draw into the window, the
//! thread has the display's pictures too ([`Present`]). It opens them, puts
//! together what shows, puts it up and says what became of each, and the serve
//! loop only asks ([`WindowBackend::ask`]). Everywhere else the serve loop has
//! them, and hands the window each picture the processor has put together
//! ([`WindowBackend::submit`]).
//!
//! # When it draws
//!
//! What changes asks for a redraw, and the redraw takes a picture of the
//! window's, draws and puts it up. Under Wayland the redraw comes once the
//! compositor wants the next picture; under X11 it comes at once, and taking
//! the picture waits. A redraw asked for right after a picture was put up is
//! thereby at a refresh, and any other may be at none
//! ([`Present::refresh`]). A window that is hidden is not drawn.

use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fluxor_abi::contracts::accessibility as tree;
use fluxor_abi::contracts::input::{key, pointer};
use fluxor_host_lane::clock::monotonic_us;
use fluxor_host_lane::input_queue::RecordQueue;
use fluxor_host_lane::key_table;
use fluxor_provider_window::capture::{self, ActionNode, Mouse};
use fluxor_provider_window::display::{self, Args, Surface, Surfaces, Wired, MAX_EXTENT};
use fluxor_provider_window::display_surface::Picture;
use fluxor_provider_window::frames::Counts;
use fluxor_provider_window::ime_target::Area;
use fluxor_provider_window::present::{Ask, Asks, Present, Rest, Said};
use fluxor_provider_window::window_input::{
    self, key_code_for_char, key_codes, KeyInput, TextInput,
};
use winit::application::ApplicationHandler;
use winit::dpi::{PhysicalPosition, PhysicalSize};
use winit::event::{
    DeviceEvent, DeviceId, ElementState, Ime, KeyEvent, MouseButton, MouseScrollDelta, TouchPhase,
    WindowEvent,
};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{Key, KeyLocation, NamedKey};
use winit::platform::scancode::PhysicalKeyExtScancode;
use winit::platform::wayland::{ActiveEventLoopExtWayland, EventLoopBuilderExtWayland};
use winit::platform::x11::EventLoopBuilderExtX11;
use winit::window::{CursorGrabMode, Fullscreen, ImePurpose, Window, WindowAttributes, WindowId};

use crate::screen::{Screen, Taken};

/// How many things asked the window takes before it looks at its own events
/// and draws: under X11 winit hands over all that it is woken for first.
const ASKS_A_TURN: usize = 32;

/// How often a window that is hidden looks whether it still is. X11 tells that
/// a window is minimized and not always that it is no more.
const LOOK: Duration = Duration::from_millis(250);

/// The picture to show, as the serve loop last presented it.
#[derive(Default)]
struct Frame {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
    fresh: bool,
}

/// The window's input, queued for the serve loop.
#[derive(Default)]
pub struct Input {
    pub pointer: RecordQueue,
    pub keys: RecordQueue,
    pub text: RecordQueue,
    /// What the window shows and whether it is seen, not yet sent up.
    pub surfaces: Surfaces,
    /// The host actions now in force (`capture::held`), not yet sent up.
    pub held: Option<u8>,
    /// The user has closed the window, and that is not yet sent up.
    pub closed: bool,
}

/// What the window's thread says of what it was asked.
#[derive(Default)]
struct Back {
    said: Vec<Said>,
    counts: Counts,
    /// Why there is no window any more, or no GPU.
    failed: Option<String>,
}

/// Where the input method should stand, as the serve loop last decided.
#[derive(Default)]
struct ImeRequest {
    area: Option<Area>,
    fresh: bool,
}

/// What both threads hold.
struct Shared {
    frame: Mutex<Frame>,
    asks: Mutex<Asks>,
    back: Mutex<Back>,
    input: Mutex<Input>,
    ime: Mutex<ImeRequest>,
    /// The nodes with a host action, read when a button or a touch goes down
    /// or up.
    actions: Mutex<Vec<ActionNode>>,
    /// Readable while the window thread has queued something for the serve
    /// loop.
    ready: OwnedFd,
    /// The provider ends.
    stop: AtomicBool,
}

/// What `of` holds. No thread leaves it half changed, so one that ended with it
/// changes nothing.
fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// Wake the serve loop.
    fn signal(&self) {
        let one = 1u64;
        // SAFETY: an eventfd write of one 8-byte counter from a stack
        // value; a full counter is the only failure and still wakes.
        unsafe {
            libc::write(
                self.ready.as_raw_fd(),
                (&raw const one).cast(),
                core::mem::size_of::<u64>(),
            );
        }
    }

    fn lock_input(&self) -> MutexGuard<'_, Input> {
        lock(&self.input)
    }

    /// The provider cannot go on without the window, and `why` there is none.
    /// The first reason stays.
    fn fail(&self, why: &str) {
        lock(&self.back).failed.get_or_insert_with(|| why.into());
        self.signal();
    }
}

/// Dropped when the window's thread ends, however it does.
struct Ends(Arc<Shared>);

impl Drop for Ends {
    fn drop(&mut self) {
        if !self.0.stop.load(Ordering::Acquire) {
            self.0.fail("the window's thread has ended");
        }
    }
}

/// The window, from the serve loop's side. The thread ends when this is dropped,
/// and with it the window, its surface and the GPU.
pub struct WindowBackend {
    shared: Arc<Shared>,
    proxy: EventLoopProxy<()>,
    /// Says once whether the window's own GPU puts together what shows.
    opened: mpsc::Receiver<bool>,
    thread: Option<JoinHandle<()>>,
}

impl WindowBackend {
    /// Open the window `args` asks for, or say why there is none (no window
    /// system to open one on). `origin` is where the runtime's clock starts.
    pub fn open(args: &Args, origin: u64) -> Result<Self, String> {
        // SAFETY: eventfd takes no pointers; a negative answer is checked.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(format!("eventfd: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: `fd` is a fresh descriptor this process owns alone.
        let ready = unsafe { OwnedFd::from_raw_fd(fd) };
        let shared = Arc::new(Shared {
            frame: Mutex::default(),
            asks: Mutex::default(),
            back: Mutex::default(),
            input: Mutex::default(),
            ime: Mutex::default(),
            actions: Mutex::default(),
            ready,
            stop: AtomicBool::new(false),
        });
        let (proxy_tx, proxy_rx) = mpsc::channel::<Result<EventLoopProxy<()>, String>>();
        let (opened_tx, opened) = mpsc::channel();
        let (args, for_thread) = (args.clone(), Arc::clone(&shared));
        // The thread owns the event loop: the windowing library ties one to
        // the thread that created it.
        let thread = thread::Builder::new()
            .name("window".into())
            .spawn(move || {
                let _ends = Ends(Arc::clone(&for_thread));
                let mut builder = EventLoop::<()>::with_user_event();
                EventLoopBuilderExtX11::with_any_thread(&mut builder, true);
                EventLoopBuilderExtWayland::with_any_thread(&mut builder, true);
                let event_loop = match builder.build() {
                    Ok(event_loop) => event_loop,
                    Err(e) => {
                        let _ = proxy_tx.send(Err(format!("no window system: {e}")));
                        return;
                    }
                };
                event_loop.set_control_flow(ControlFlow::Wait);
                if proxy_tx.send(Ok(event_loop.create_proxy())).is_err() {
                    return;
                }
                let mut app = WindowApp::new(args, origin, for_thread, opened_tx);
                if let Err(e) = event_loop.run_app(&mut app) {
                    let why = format!("the window's event loop ended: {e}");
                    app.shared.fail(&why);
                }
            })
            .map_err(|e| format!("window thread: {e}"))?;
        let proxy = proxy_rx
            .recv()
            .map_err(|_| "the window thread ended before its event loop existed".to_string())??;
        Ok(Self {
            shared,
            proxy,
            opened,
            thread: Some(thread),
        })
    }

    /// Wait until the window is open. Whether its own thread puts together what
    /// shows, and is asked to; without a GPU that can, it is handed pictures. An
    /// error is why there is no window.
    pub fn composes(&self) -> Result<bool, String> {
        self.opened.recv().map_err(|_| {
            let why = self.failed();
            why.unwrap_or_else(|| "the window's thread has ended".into())
        })
    }

    /// Ask the window's thread `ask`.
    pub fn ask(&self, ask: Ask) {
        let first = {
            let mut asks = lock(&self.shared.asks);
            let first = asks.is_empty();
            asks.push(ask);
            first
        };
        // With others there it is awake, or about to be.
        if first {
            self.wake();
        }
    }

    /// What has become of what was asked since this was last called.
    pub fn said(&self) -> Vec<Said> {
        std::mem::take(&mut lock(&self.shared.back).said)
    }

    /// What the frames came to.
    pub fn counts(&self) -> Counts {
        lock(&self.shared.back).counts
    }

    /// Why the provider cannot go on.
    pub fn failed(&self) -> Option<String> {
        lock(&self.shared.back).failed.clone()
    }

    /// The descriptor that is readable while input waits ([`Self::take`]).
    pub fn ready_fd(&self) -> RawFd {
        self.shared.ready.as_raw_fd()
    }

    fn wake(&self) {
        // An error means the event loop has ended: nothing to wake.
        let _ = self.proxy.send_event(());
    }

    /// Show `picture`.
    pub fn submit(&self, picture: Picture<'_>) {
        if let Ok(mut frame) = self.shared.frame.lock() {
            frame.width = u32::from(picture.width);
            frame.height = u32::from(picture.height);
            frame.pixels.clear();
            frame.pixels.extend_from_slice(picture.pixels);
            frame.fresh = true;
        }
        self.wake();
    }

    /// Place the input method at `area`, or turn it off.
    pub fn set_ime(&self, area: Option<Area>) {
        if let Ok(mut ime) = self.shared.ime.lock() {
            ime.area = area;
            ime.fresh = true;
        }
        self.wake();
    }

    /// `nodes` are the nodes with a host action from here on.
    pub fn set_actions(&self, nodes: Vec<ActionNode>) {
        if let Ok(mut actions) = self.shared.actions.lock() {
            *actions = nodes;
        }
    }

    /// Run `f` over the queued input; clears the wake descriptor first, so
    /// input queued while `f` runs wakes the loop again.
    pub fn take(&self, f: impl FnOnce(&mut Input)) {
        let mut counter = 0u64;
        // SAFETY: an eventfd read of one 8-byte counter into a stack value;
        // EAGAIN (nothing signalled) leaves it untouched.
        unsafe {
            libc::read(
                self.shared.ready.as_raw_fd(),
                (&raw mut counter).cast(),
                core::mem::size_of::<u64>(),
            );
        }
        f(&mut self.shared.lock_input());
    }
}

impl Drop for WindowBackend {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        self.wake();
        if let Some(thread) = self.thread.take() {
            // An error is a panic, which the log has.
            let _ = thread.join();
        }
    }
}

struct WindowApp {
    /// The extent of the picture the window was last sized for, in surface
    /// pixels.
    width: u32,
    height: u32,
    scale: u32,
    resizable: bool,
    wired: Wired,
    /// The GPU input of each provider that is linked.
    peers: Vec<usize>,
    /// Where the runtime's clock starts.
    origin: u64,
    wayland: bool,
    opened: Option<mpsc::Sender<bool>>,
    window: Option<Arc<Window>>,
    /// The display's pictures, where this thread puts them together, or what
    /// the serve loop's picture is drawn into.
    present: Option<Present<Screen>>,
    surface: Option<softbuffer::Surface<Arc<Window>, Arc<Window>>>,
    /// A redraw is asked for, and that was right after a picture was put up.
    asked: bool,
    chained: bool,
    /// The window is to be drawn again, whether what shows has changed or not.
    stale: bool,
    /// Something was put up, black at first.
    up: bool,
    /// The window system says that no part of the window can be seen, and
    /// whether the window is hidden for that or for being minimized.
    occluded: bool,
    hidden: bool,
    /// When to look whether it is.
    look: Option<Instant>,
    /// What was last said of the surface.
    stated: Surface,
    shared: Arc<Shared>,
    mouse: Mouse,
    /// The touches that began in a node with a host action, and its id.
    touched: Vec<(u8, u32)>,
    /// The host actions in force, as last sent up.
    held: u8,
    modifiers: u8,
    text: TextInput,
}

fn button_bit(button: MouseButton) -> u8 {
    match button {
        MouseButton::Left => pointer::BTN_PRIMARY,
        MouseButton::Right => pointer::BTN_SECONDARY,
        MouseButton::Middle => pointer::BTN_TERTIARY,
        MouseButton::Back => pointer::BTN_BACK,
        MouseButton::Forward => pointer::BTN_FORWARD,
        MouseButton::Other(_) => 0,
    }
}

/// The kernel's code for the key of `event`; 0 for a key without one.
fn kernel_code(event: &KeyEvent) -> u16 {
    event
        .physical_key
        .to_scancode()
        .and_then(|code| u16::try_from(code).ok())
        .unwrap_or(0)
}

/// The key contract's `key_code` for a window's logical key.
fn key_code(key: &Key) -> u16 {
    match key {
        Key::Character(s) => s.chars().next().map_or(0, key_code_for_char),
        Key::Named(named) => match named {
            NamedKey::Backspace => key_codes::BACKSPACE,
            NamedKey::Tab => key_codes::TAB,
            NamedKey::Enter => key_codes::ENTER,
            NamedKey::Shift => key_codes::SHIFT,
            NamedKey::Control => key_codes::CONTROL,
            NamedKey::Alt | NamedKey::AltGraph => key_codes::ALT,
            NamedKey::Pause => key_codes::PAUSE,
            NamedKey::CapsLock => key_codes::CAPS_LOCK,
            NamedKey::Escape => key_codes::ESCAPE,
            NamedKey::Space => key_codes::SPACE,
            NamedKey::PageUp => key_codes::PAGE_UP,
            NamedKey::PageDown => key_codes::PAGE_DOWN,
            NamedKey::End => key_codes::END,
            NamedKey::Home => key_codes::HOME,
            NamedKey::ArrowLeft => key_codes::ARROW_LEFT,
            NamedKey::ArrowUp => key_codes::ARROW_UP,
            NamedKey::ArrowRight => key_codes::ARROW_RIGHT,
            NamedKey::ArrowDown => key_codes::ARROW_DOWN,
            NamedKey::PrintScreen => key_codes::PRINT_SCREEN,
            NamedKey::Insert => key_codes::INSERT,
            NamedKey::Delete => key_codes::DELETE,
            NamedKey::Super | NamedKey::Meta => key_codes::META,
            NamedKey::ContextMenu => key_codes::CONTEXT_MENU,
            NamedKey::NumLock => key_codes::NUM_LOCK,
            NamedKey::ScrollLock => key_codes::SCROLL_LOCK,
            NamedKey::F1 => key_codes::F1,
            NamedKey::F2 => key_codes::F1 + 1,
            NamedKey::F3 => key_codes::F1 + 2,
            NamedKey::F4 => key_codes::F1 + 3,
            NamedKey::F5 => key_codes::F1 + 4,
            NamedKey::F6 => key_codes::F1 + 5,
            NamedKey::F7 => key_codes::F1 + 6,
            NamedKey::F8 => key_codes::F1 + 7,
            NamedKey::F9 => key_codes::F1 + 8,
            NamedKey::F10 => key_codes::F1 + 9,
            NamedKey::F11 => key_codes::F1 + 10,
            NamedKey::F12 => key_codes::F1 + 11,
            _ => 0,
        },
        _ => 0,
    }
}

impl ApplicationHandler<()> for WindowApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.window.is_some() {
            return;
        }
        // Only the first time: a window that its user closed stays closed.
        let Some(opened) = self.opened.take() else {
            return;
        };
        self.wayland = event_loop.is_wayland();
        match self.open(event_loop) {
            Ok(composes) => {
                let _ = opened.send(composes);
            }
            Err(why) => self.shared.fail(&why),
        }
    }

    fn user_event(&mut self, _event_loop: &ActiveEventLoop, _wake: ()) {
        if self.window.is_none() {
            return;
        }
        let extent = {
            let mut frame = lock(&self.shared.frame);
            let fresh = std::mem::take(&mut frame.fresh);
            fresh.then_some((frame.width, frame.height))
        };
        if let Some((width, height)) = extent {
            self.fit(width, height);
            self.stale = true;
        }
        let Some(window) = self.window.as_ref() else {
            return;
        };
        let request = self.shared.ime.lock().ok().and_then(|mut ime| {
            let fresh = std::mem::take(&mut ime.fresh);
            fresh.then_some(ime.area)
        });
        if let Some(area) = request {
            match area {
                Some(area) => {
                    let scale = self.scale as i32;
                    window.set_ime_purpose(if area.secret {
                        ImePurpose::Password
                    } else {
                        ImePurpose::Normal
                    });
                    window.set_ime_allowed(true);
                    window.set_ime_cursor_area(
                        PhysicalPosition::new(area.x * scale, area.y * scale),
                        PhysicalSize::new(
                            (area.w * scale).max(1) as u32,
                            (area.h * scale).max(1) as u32,
                        ),
                    );
                }
                None => {
                    window.set_ime_allowed(false);
                    self.text.end(&mut self.shared.lock_input().text);
                    self.shared.signal();
                }
            }
        }
    }

    fn window_event(&mut self, _event_loop: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        match event {
            WindowEvent::CloseRequested => self.close(),
            WindowEvent::RedrawRequested => self.redraw(),
            WindowEvent::Occluded(occluded) => {
                self.occluded = occluded;
                self.note_hidden();
            }
            WindowEvent::ModifiersChanged(mods) => {
                // Key and pointer records share one modifier byte.
                let state = mods.state();
                let held = |down: bool, bit: u8| if down { bit } else { 0 };
                self.modifiers = held(state.shift_key(), key::MOD_SHIFT)
                    | held(state.control_key(), key::MOD_CTRL)
                    | held(state.alt_key(), key::MOD_ALT)
                    | held(state.super_key(), key::MOD_META);
            }
            WindowEvent::CursorMoved { position, .. } => {
                let at = window_input::surface_point(position.x, position.y, self.scale);
                self.mouse(|mouse, modifiers, out| mouse.moved(at, modifiers, out));
            }
            WindowEvent::CursorEntered { .. } => {
                self.mouse(|mouse, modifiers, out| {
                    mouse.crossed(pointer::KIND_ENTER, modifiers, out);
                });
            }
            WindowEvent::CursorLeft { .. } => {
                self.mouse(|mouse, modifiers, out| {
                    mouse.crossed(pointer::KIND_LEAVE, modifiers, out);
                });
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let bit = button_bit(button);
                let down = state == ElementState::Pressed;
                let nodes = self.actions();
                let asked = self
                    .mouse(|mouse, modifiers, out| mouse.button(bit, down, modifiers, &nodes, out));
                if let Some(action) = asked.flatten() {
                    self.act(action);
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let (unit, by) = match delta {
                    MouseScrollDelta::LineDelta(x, y) => {
                        (pointer::WHEEL_DETENTS, window_input::wheel_from_lines(x, y))
                    }
                    MouseScrollDelta::PixelDelta(by) => (
                        pointer::WHEEL_PIXELS,
                        window_input::wheel_from_pixels(by.x, by.y, self.scale),
                    ),
                };
                self.mouse(|mouse, modifiers, out| mouse.wheel(unit, by, modifiers, out));
            }
            WindowEvent::Touch(touch) => {
                // Pointer 0 is the mouse; contacts follow it.
                let id = (touch.id % 255) as u8 + 1;
                let at =
                    window_input::surface_point(touch.location.x, touch.location.y, self.scale);
                let (kind, buttons) = match touch.phase {
                    TouchPhase::Started => (pointer::KIND_DOWN, pointer::BTN_PRIMARY),
                    TouchPhase::Moved => (pointer::KIND_MOVE, pointer::BTN_PRIMARY),
                    TouchPhase::Ended => (pointer::KIND_UP, 0),
                    TouchPhase::Cancelled => (pointer::KIND_CANCEL, 0),
                };
                self.pointer(kind, id, buttons, at);
                self.touch(touch.phase, id, at);
            }
            WindowEvent::KeyboardInput {
                event,
                is_synthetic: false,
                ..
            } => {
                let pressed = event.state == ElementState::Pressed;
                // The Escape that lets the mouse go is the host's.
                if pressed && event.logical_key == Key::Named(NamedKey::Escape) && self.let_go() {
                    return;
                }
                let kernel = kernel_code(&event);
                // A keypad key that types has the keypad's own code, not that
                // of the main key with the same character.
                let keypad = event.location == KeyLocation::Numpad
                    && matches!(event.logical_key, Key::Character(_));
                {
                    let mut input = self.shared.lock_input();
                    let input = &mut *input;
                    let mut unwired = RecordQueue::default();
                    let keys = if self.wired.keys {
                        &mut input.keys
                    } else {
                        &mut unwired
                    };
                    self.text.key(
                        &KeyInput {
                            pressed,
                            repeat: event.repeat,
                            modifiers: self.modifiers,
                            key_code: if keypad {
                                key_table::key_code(kernel)
                            } else {
                                key_code(&event.logical_key)
                            },
                            scan_code: key_table::scan_code(kernel),
                            text: event.text.as_deref(),
                        },
                        self.wired.text,
                        keys,
                        &mut input.text,
                    );
                }
                self.shared.signal();
            }
            WindowEvent::Ime(ime) if self.wired.text => {
                {
                    let mut input = self.shared.lock_input();
                    match ime {
                        Ime::Preedit(preedit, cursor) => {
                            self.text.preedit(&preedit, cursor, &mut input.text);
                        }
                        Ime::Commit(committed) => {
                            self.text.commit(&committed, &mut input.text);
                        }
                        Ime::Disabled => self.text.end(&mut input.text),
                        Ime::Enabled => {}
                    }
                }
                self.shared.signal();
            }
            WindowEvent::Focused(focused) => {
                if !focused {
                    self.unheard();
                }
                // One that is minimized loses the focus first.
                if !self.wayland {
                    self.note_hidden();
                    self.look = Some(Instant::now() + LOOK);
                }
            }
            WindowEvent::Resized(size) => {
                let extent = |window: u32| (window / self.scale).clamp(1, u32::from(MAX_EXTENT));
                self.state(Surface {
                    width: extent(size.width),
                    height: extent(size.height),
                    ..self.stated
                });
                self.stale = true;
                // Shown fullscreen, or no more: by its action or by the
                // window system.
                self.note_held();
            }
            _ => {}
        }
    }

    /// The mouse's own motion, which alone says how a captured one moves: the
    /// window system reports no position that would.
    fn device_event(&mut self, _event_loop: &ActiveEventLoop, _id: DeviceId, event: DeviceEvent) {
        if let DeviceEvent::MouseMotion { delta } = event {
            if self.mouse.is_captured() {
                let scale = self.scale;
                self.mouse(|mouse, modifiers, out| mouse.motion(delta, scale, modifiers, out));
            }
        }
    }

    /// Everything the window system had is dealt with: take what the serve loop
    /// asks, ask for a redraw where one is due, and rest until something comes
    /// or is to be looked at.
    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        let more = self.take_asks();
        if self.look.is_some_and(|at| at <= Instant::now()) {
            self.look = None;
            self.note_hidden();
        }
        let mut until = self.look;
        let mut draw = self.stale;
        if let Some(present) = self.present.as_mut() {
            let now = monotonic_us().saturating_sub(self.origin);
            present.overtaken(now);
            let rest = present.rest(now);
            draw |= rest.draw;
            if let Some(at) = rest.at {
                let at = Instant::now() + Duration::from_micros(at.saturating_sub(now));
                until = Some(until.map_or(at, |other| other.min(at)));
            }
        }
        if draw && !self.hidden {
            self.ask_redraw(false);
        }
        self.hand_back();
        let failed = lock(&self.shared.back).failed.is_some();
        if failed || self.shared.stop.load(Ordering::Acquire) {
            event_loop.exit();
        }
        event_loop.set_control_flow(match until {
            _ if more => ControlFlow::Poll,
            Some(at) => ControlFlow::WaitUntil(at),
            None => ControlFlow::Wait,
        });
    }

    /// The connection to the window system may go with the loop, and what was
    /// made on it goes before.
    fn exiting(&mut self, _event_loop: &ActiveEventLoop) {
        self.let_go_of_window();
        self.present = None;
    }
}

impl WindowApp {
    fn new(args: Args, origin: u64, shared: Arc<Shared>, opened: mpsc::Sender<bool>) -> WindowApp {
        let Args {
            width,
            height,
            scale,
            resizable,
            wired,
            peers,
            ..
        } = args;
        WindowApp {
            width,
            height,
            scale: scale.max(1),
            resizable,
            wired,
            peers,
            origin,
            wayland: false,
            opened: Some(opened),
            window: None,
            present: None,
            surface: None,
            asked: false,
            chained: false,
            stale: true,
            up: false,
            occluded: false,
            hidden: false,
            look: None,
            // The serve loop says this one itself.
            stated: Surface {
                width,
                height,
                seen: false,
            },
            shared,
            mouse: Mouse::default(),
            touched: Vec::new(),
            held: 0,
            modifiers: 0,
            text: TextInput::default(),
        }
    }

    /// Open the window, and for the pictures of a GPU provider the GPU that is
    /// to draw into it. Whether one does.
    fn open(&mut self, event_loop: &ActiveEventLoop) -> Result<bool, String> {
        // Window pixels, not points: a surface pixel is exactly `scale` x
        // `scale` of them on a display of any density.
        let attrs = WindowAttributes::default()
            .with_title("fluxor display")
            .with_inner_size(PhysicalSize::new(
                self.width * self.scale,
                self.height * self.scale,
            ))
            .with_resizable(self.resizable);
        let window = event_loop
            .create_window(attrs)
            .map_err(|e| format!("the window does not open: {e}"))?;
        let window = Arc::new(window);
        window.set_ime_allowed(false);
        if !self.peers.is_empty() {
            match Screen::open(&window, self.scale, self.wayland) {
                Ok(screen) => {
                    let unshown = display::unshown(display::Mode::Window);
                    let sets = self.wired.placement;
                    let present = Present::new(Some(screen), sets, &self.peers, unshown);
                    self.present = Some(present);
                }
                Err(why) => {
                    fluxor_host_lane::warn!("no picture of a GPU provider can be opened: {why}");
                }
            }
        }
        if self.present.is_none() {
            let surface = softbuffer::Context::new(Arc::clone(&window))
                .and_then(|context| softbuffer::Surface::new(&context, Arc::clone(&window)))
                .map_err(|e| format!("the window's surface: {e}"))?;
            self.surface = Some(surface);
        }
        self.window = Some(window);
        Ok(self.present.is_some())
    }

    /// Take what the serve loop asks, as much as fits in one turn. Whether there
    /// is more.
    fn take_asks(&mut self) -> bool {
        let Some(present) = self.present.as_mut() else {
            return false;
        };
        for _ in 0..ASKS_A_TURN {
            let ask = lock(&self.shared.asks).pop();
            let Some(ask) = ask else {
                return false;
            };
            if let Err(why) = present.take(ask) {
                self.shared.fail(&why);
                return false;
            }
        }
        !lock(&self.shared.asks).is_empty()
    }

    /// Hand the serve loop what became of what it asked.
    fn hand_back(&mut self) {
        let Some(present) = self.present.as_mut() else {
            return;
        };
        let said = present.said();
        let news = !said.is_empty();
        {
            let mut back = lock(&self.shared.back);
            back.said.extend(said);
            back.counts = present.counts();
        }
        if let Some(why) = present.failed() {
            self.shared.fail(why);
        } else if news {
            self.shared.signal();
        }
    }

    /// Ask for a redraw, unless one is. `chained`: a picture was put up right
    /// before.
    fn ask_redraw(&mut self, chained: bool) {
        let Some(window) = self.window.as_ref().filter(|_| !self.asked) else {
            return;
        };
        (self.asked, self.chained) = (true, chained);
        window.request_redraw();
    }

    fn redraw(&mut self) {
        let asked = std::mem::take(&mut self.asked);
        let refresh = std::mem::take(&mut self.chained) && asked;
        // The window system wants it otherwise.
        self.stale |= !asked;
        if self.present.is_none() {
            self.blit();
        } else if !self.hidden {
            if let Err(why) = self.put_up(refresh) {
                self.shared.fail(&why);
            }
            self.hand_back();
        }
    }

    /// Put up what shows and what is due, at a `refresh` or not. An error is why
    /// the window shows nothing more.
    fn put_up(&mut self, refresh: bool) -> Result<(), String> {
        let origin = self.origin;
        let now = || monotonic_us().saturating_sub(origin);
        let Some(present) = self.present.as_mut() else {
            return Ok(());
        };
        let stale = std::mem::take(&mut self.stale);
        if !stale && !present.rest(now()).draw {
            return Ok(());
        }
        let taken = present.gpu_mut().map_or(Ok(Taken::No), Screen::take)?;
        match taken {
            Taken::Yes => {}
            Taken::Again => {
                self.stale = true;
                self.ask_redraw(false);
                return Ok(());
            }
            Taken::No => return Ok(()),
        }
        // Taking it may have waited for the refresh.
        let drawn = present.refresh(now(), refresh);
        let put_up = present.gpu_mut().map_or(Ok(false), |s| s.put_up(drawn));
        if let Some(why) = present.failed() {
            return Err(why.to_owned());
        }
        put_up?;
        let extent = present.extent();
        let Rest { draw, .. } = present.rest(now());
        // Under Wayland the redraw comes at the next refresh, and draws only if
        // something has come by then: a frame that has, is shown at it.
        if draw || self.wayland {
            self.ask_redraw(true);
        }
        self.up = true;
        self.note_seen();
        if let Some((width, height)) = extent {
            self.fit(width, height);
        }
        Ok(())
    }

    /// What shows is `width` x `height`: the window takes that size, unless its
    /// user gives it another.
    fn fit(&mut self, width: u32, height: u32) {
        if self.resizable || (width, height) == (self.width, self.height) {
            return;
        }
        (self.width, self.height) = (width, height);
        if let Some(window) = self.window.as_ref() {
            // The answer is the window system's; the picture is drawn into
            // whatever extent the window has.
            let _ = window
                .request_inner_size(PhysicalSize::new(width * self.scale, height * self.scale));
        }
        self.stale = true;
        self.state(Surface {
            width,
            height,
            ..self.stated
        });
    }

    /// Say what the window shows and whether it is seen, when that has changed.
    fn state(&mut self, surface: Surface) {
        if surface != self.stated {
            self.stated = surface;
            self.shared.lock_input().surfaces.say(surface);
            self.shared.signal();
        }
    }

    fn note_seen(&mut self) {
        let seen = self.up && !self.hidden;
        self.state(Surface {
            seen,
            ..self.stated
        });
    }

    /// Look whether the window is hidden.
    fn note_hidden(&mut self) {
        let Some(window) = self.window.as_ref() else {
            return;
        };
        let hidden = self.occluded || window.is_minimized() == Some(true);
        // Seen again, it may have lost what it showed.
        self.stale |= self.hidden && !hidden;
        self.hidden = hidden;
        if hidden && !self.wayland {
            self.look = Some(Instant::now() + LOOK);
        }
        self.note_seen();
    }

    /// The user closes the window. The display runs on: its GPU providers are
    /// answered, and a frame waits as it does while nobody sees it.
    fn close(&mut self) {
        self.unheard();
        self.let_go_of_window();
        self.note_held();
        (self.up, self.look) = (false, None);
        self.note_seen();
        self.shared.lock_input().closed = true;
        self.shared.signal();
    }

    fn let_go_of_window(&mut self) {
        if let Some(screen) = self.present.as_mut().and_then(Present::gpu_mut) {
            screen.close();
        }
        self.surface = None;
        self.window = None;
    }

    /// The keyboard is heard no more: nothing stays held, and the mouse is the
    /// user's again.
    fn unheard(&mut self) {
        self.modifiers = 0;
        self.let_go();
        {
            let mut input = self.shared.lock_input();
            self.text.end(&mut input.text);
            let mut unwired = RecordQueue::default();
            self.text.release_all(if self.wired.keys {
                &mut input.keys
            } else {
                &mut unwired
            });
        }
        self.shared.signal();
    }

    /// Put the mouse through `f`, its records queued for the serve loop.
    /// `None`, and nothing done, with `pointer` unwired.
    fn mouse<T>(&mut self, f: impl FnOnce(&mut Mouse, u8, &mut RecordQueue) -> T) -> Option<T> {
        if !self.wired.pointer {
            return None;
        }
        let done = f(
            &mut self.mouse,
            self.modifiers,
            &mut self.shared.lock_input().pointer,
        );
        self.shared.signal();
        Some(done)
    }

    /// Take the mouse for this window: locked in place where the window
    /// system can, else confined to the window. One that can do neither
    /// leaves the mouse as it is.
    fn capture(&mut self) {
        let Some(window) = self.window.as_ref() else {
            return;
        };
        let grabbed = window
            .set_cursor_grab(CursorGrabMode::Locked)
            .or_else(|_| window.set_cursor_grab(CursorGrabMode::Confined));
        if let Err(e) = grabbed {
            fluxor_host_lane::warn!("the window system does not capture the pointer: {e}");
            return;
        }
        window.set_cursor_visible(false);
        self.mouse(Mouse::capture);
        self.note_held();
    }

    /// The nodes with a host action now.
    fn actions(&self) -> Vec<ActionNode> {
        self.shared
            .actions
            .lock()
            .map(|nodes| nodes.clone())
            .unwrap_or_default()
    }

    /// Carry out the host action of a node just pressed.
    fn act(&mut self, action: u8) {
        match action {
            tree::HOST_ACTION_POINTER_CAPTURE => self.capture(),
            tree::HOST_ACTION_FULLSCREEN => {
                if let Some(window) = self.window.as_ref() {
                    let shown = window.fullscreen().is_some();
                    window.set_fullscreen((!shown).then_some(Fullscreen::Borderless(None)));
                }
                self.note_held();
            }
            _ => {}
        }
    }

    /// A touch that begins and ends in one node with a host action runs it;
    /// there is no mouse to capture in a touch.
    fn touch(&mut self, phase: TouchPhase, id: u8, at: (i16, i16)) {
        if phase == TouchPhase::Moved {
            return;
        }
        let began = self
            .touched
            .iter()
            .position(|&(touch, _)| touch == id)
            .map(|i| self.touched.swap_remove(i).1);
        if phase == TouchPhase::Cancelled {
            return;
        }
        let nodes = self.actions();
        let Some(node) = nodes.iter().find(|n| n.contains(at)) else {
            return;
        };
        if phase == TouchPhase::Started {
            self.touched.push((id, node.id));
        } else if began == Some(node.id) && node.action != tree::HOST_ACTION_POINTER_CAPTURE {
            self.act(node.action);
        }
    }

    /// Say which host actions are in force, when that has changed.
    fn note_held(&mut self) {
        let shown = self
            .window
            .as_ref()
            .is_some_and(|w| w.fullscreen().is_some());
        let held = capture::held(self.mouse.is_captured(), shown);
        if held != self.held {
            self.held = held;
            self.shared.lock_input().held = Some(held);
            self.shared.signal();
        }
    }

    /// Let a captured mouse go. Whether it was captured.
    fn let_go(&mut self) -> bool {
        if self.mouse(Mouse::let_go) != Some(true) {
            return false;
        }
        if let Some(window) = self.window.as_ref() {
            // The window system has ended the grab itself when this fails.
            let _ = window.set_cursor_grab(CursorGrabMode::None);
            window.set_cursor_visible(true);
        }
        self.note_held();
        true
    }

    fn pointer(&mut self, kind: u8, id: u8, buttons: u8, at: (i16, i16)) {
        if !self.wired.pointer {
            return;
        }
        self.shared
            .lock_input()
            .pointer
            .push(&window_input::pointer_record(
                kind,
                id,
                buttons,
                self.modifiers,
                at.0,
                at.1,
            ));
        self.shared.signal();
    }

    /// Draw the serve loop's picture into the window: each surface pixel as
    /// `scale` x `scale` window pixels from the top-left corner, black where the
    /// window reaches past the picture.
    fn blit(&mut self) {
        self.stale = false;
        let (Some(window), Some(surface)) = (self.window.as_ref(), self.surface.as_mut()) else {
            return;
        };
        let size = window.inner_size();
        let (Some(w), Some(h)) = (NonZeroU32::new(size.width), NonZeroU32::new(size.height)) else {
            return;
        };
        if surface.resize(w, h).is_err() {
            return;
        }
        let mut buffer = match surface.buffer_mut() {
            Ok(b) => b,
            Err(e) => {
                fluxor_host_lane::error!("surface.buffer_mut: {e}");
                return;
            }
        };
        let Ok(frame) = self.shared.frame.lock() else {
            return;
        };
        let scale = self.scale as usize;
        let (src_w, src_h) = (frame.width as usize, frame.height as usize);
        for (y, row) in buffer.chunks_exact_mut(size.width as usize).enumerate() {
            let src_row = (y / scale < src_h)
                .then(|| frame.pixels.get(y / scale * src_w..(y / scale + 1) * src_w))
                .flatten();
            match src_row {
                Some(src_row) => {
                    for (x, out) in row.iter_mut().enumerate() {
                        *out = src_row.get(x / scale).copied().unwrap_or(0);
                    }
                }
                None => row.fill(0),
            }
        }
        drop(frame);
        if let Err(e) = buffer.present() {
            fluxor_host_lane::error!("buffer.present: {e}");
            return;
        }
        self.up = true;
        self.note_seen();
    }
}
