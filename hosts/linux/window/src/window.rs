//! The window: a thread of its own owns the window system's event loop and
//! the window; the serve loop hands it pictures and the input method's
//! place, and takes its input queues and its extent. Each side wakes the
//! other: the serve loop through the event loop's proxy, the window thread
//! through a descriptor the serve loop sleeps on.

use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

use fluxor_abi::contracts::input::{key, pointer};
use fluxor_host_lane::input_queue::{RecordQueue, Wheel};
use fluxor_provider_window::display::Wired;
use fluxor_provider_window::display_surface::Picture;
use fluxor_provider_window::ime_target::Area;
use fluxor_provider_window::window_input::{
    self, key_code_for_char, key_codes, KeyInput, TextInput,
};
use winit::application::ApplicationHandler;
use winit::dpi::{PhysicalPosition, PhysicalSize};
use winit::event::{ElementState, Ime, MouseButton, MouseScrollDelta, TouchPhase, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{Key, NamedKey};
use winit::platform::scancode::PhysicalKeyExtScancode;
use winit::platform::wayland::EventLoopBuilderExtWayland;
use winit::platform::x11::EventLoopBuilderExtX11;
use winit::window::{ImePurpose, Window, WindowAttributes, WindowId};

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
    /// The surface extent the window now shows, not yet sent up.
    pub extent: Option<(u32, u32)>,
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
    input: Mutex<Input>,
    ime: Mutex<ImeRequest>,
    /// Readable while the window thread has queued something for the serve
    /// loop.
    ready: OwnedFd,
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

    fn lock_input(&self) -> std::sync::MutexGuard<'_, Input> {
        self.input
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The window, from the serve loop's side. Dropped with the provider; the
/// event loop's thread ends when the window closes or the process does.
pub struct WindowBackend {
    shared: Arc<Shared>,
    proxy: EventLoopProxy<()>,
}

impl WindowBackend {
    /// Open a window of `width` x `height` surface pixels at `scale`, or say
    /// why there is none (no window system to open one on).
    pub fn open(width: u32, height: u32, scale: u32, wired: Wired) -> Result<Self, String> {
        // SAFETY: eventfd takes no pointers; a negative answer is checked.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(format!("eventfd: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: `fd` is a fresh descriptor this process owns alone.
        let ready = unsafe { OwnedFd::from_raw_fd(fd) };
        let shared = Arc::new(Shared {
            frame: Mutex::default(),
            input: Mutex::default(),
            ime: Mutex::default(),
            ready,
        });
        let for_thread = Arc::clone(&shared);
        let (proxy_tx, proxy_rx) = mpsc::channel::<Result<EventLoopProxy<()>, String>>();
        // The thread owns the event loop: the windowing library ties one to
        // the thread that created it.
        thread::Builder::new()
            .name("window".into())
            .spawn(move || {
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
                let mut app = WindowApp {
                    width,
                    height,
                    scale: scale.max(1),
                    wired,
                    window: None,
                    surface: None,
                    shared: for_thread,
                    cursor: (0, 0),
                    buttons: 0,
                    modifiers: 0,
                    text: TextInput::default(),
                };
                if let Err(e) = event_loop.run_app(&mut app) {
                    fluxor_host_lane::error!("the window's event loop ended: {e}");
                }
            })
            .map_err(|e| format!("window thread: {e}"))?;
        let proxy = proxy_rx
            .recv()
            .map_err(|_| "the window thread ended before its event loop existed".to_string())??;
        Ok(Self { shared, proxy })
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

struct WindowApp {
    /// The extent of the surface shown, in surface pixels.
    width: u32,
    height: u32,
    scale: u32,
    wired: Wired,
    window: Option<Arc<Window>>,
    surface: Option<softbuffer::Surface<Arc<Window>, Arc<Window>>>,
    shared: Arc<Shared>,
    /// The pointer's last position, in surface pixels.
    cursor: (i16, i16),
    buttons: u8,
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
        // Window pixels, not points: a surface pixel is exactly `scale` x
        // `scale` of them on a display of any density.
        let attrs = WindowAttributes::default()
            .with_title("fluxor display")
            .with_inner_size(PhysicalSize::new(
                self.width * self.scale,
                self.height * self.scale,
            ))
            .with_resizable(false);
        let window = match event_loop.create_window(attrs) {
            Ok(w) => Arc::new(w),
            Err(e) => {
                fluxor_host_lane::error!("create_window failed: {e}");
                event_loop.exit();
                return;
            }
        };
        let surface = softbuffer::Context::new(Arc::clone(&window))
            .and_then(|context| softbuffer::Surface::new(&context, Arc::clone(&window)));
        let surface = match surface {
            Ok(s) => s,
            Err(e) => {
                fluxor_host_lane::error!("window surface: {e}");
                event_loop.exit();
                return;
            }
        };
        window.set_ime_allowed(false);
        self.window = Some(window);
        self.surface = Some(surface);
        self.extent(self.width, self.height);
    }

    fn user_event(&mut self, _event_loop: &ActiveEventLoop, _wake: ()) {
        let Some(window) = self.window.as_ref() else {
            return;
        };
        let extent = self.shared.frame.lock().ok().and_then(|mut frame| {
            let fresh = std::mem::take(&mut frame.fresh);
            fresh.then_some((frame.width, frame.height))
        });
        if let Some((width, height)) = extent {
            if (width, height) != (self.width, self.height) {
                self.width = width;
                self.height = height;
                // The answer is the window system's; the picture is drawn
                // into whatever extent the window has.
                let _ = window
                    .request_inner_size(PhysicalSize::new(width * self.scale, height * self.scale));
                self.extent(width, height);
            }
            window.request_redraw();
        }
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

    fn window_event(&mut self, event_loop: &ActiveEventLoop, _id: WindowId, event: WindowEvent) {
        match event {
            WindowEvent::CloseRequested => event_loop.exit(),
            WindowEvent::RedrawRequested => self.redraw(),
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
                self.cursor = window_input::surface_point(position.x, position.y, self.scale);
                self.pointer(pointer::KIND_MOVE, 0, self.buttons, self.cursor);
            }
            WindowEvent::CursorEntered { .. } => {
                self.pointer(pointer::KIND_ENTER, 0, self.buttons, self.cursor);
            }
            WindowEvent::CursorLeft { .. } => {
                self.pointer(pointer::KIND_LEAVE, 0, self.buttons, self.cursor);
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let bit = button_bit(button);
                let kind = if state == ElementState::Pressed {
                    self.buttons |= bit;
                    pointer::KIND_DOWN
                } else {
                    self.buttons &= !bit;
                    pointer::KIND_UP
                };
                self.pointer(kind, 0, self.buttons, self.cursor);
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let (unit, (dx, dy)) = match delta {
                    MouseScrollDelta::LineDelta(x, y) => {
                        (pointer::WHEEL_DETENTS, window_input::wheel_from_lines(x, y))
                    }
                    MouseScrollDelta::PixelDelta(by) => (
                        pointer::WHEEL_PIXELS,
                        window_input::wheel_from_pixels(by.x, by.y, self.scale),
                    ),
                };
                if self.wired.pointer {
                    self.shared.lock_input().pointer.push_wheel(&Wheel {
                        pointer_id: 0,
                        unit,
                        buttons: self.buttons,
                        modifiers: self.modifiers,
                        x: self.cursor.0,
                        y: self.cursor.1,
                        dx,
                        dy,
                    });
                    self.shared.signal();
                }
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
            }
            WindowEvent::KeyboardInput {
                event,
                is_synthetic: false,
                ..
            } => {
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
                            pressed: event.state == ElementState::Pressed,
                            repeat: event.repeat,
                            modifiers: self.modifiers,
                            key_code: key_code(&event.logical_key),
                            scan_code: event
                                .physical_key
                                .to_scancode()
                                .map_or(0, |code| code.min(u32::from(u16::MAX)) as u16),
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
            WindowEvent::Focused(false) => {
                self.text.end(&mut self.shared.lock_input().text);
                self.shared.signal();
            }
            WindowEvent::Resized(size) => {
                self.extent(size.width / self.scale, size.height / self.scale);
            }
            _ => {}
        }
    }
}

impl WindowApp {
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

    /// The window now shows `width` x `height` surface pixels.
    fn extent(&self, width: u32, height: u32) {
        self.shared.lock_input().extent = Some((width, height));
        self.shared.signal();
    }

    /// Draw the picture into the window: each surface pixel as `scale` x
    /// `scale` window pixels from the top-left corner, black where the
    /// window reaches past the picture.
    fn redraw(&mut self) {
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
        }
    }
}
