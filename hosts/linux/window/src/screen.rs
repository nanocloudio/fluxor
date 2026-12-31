//! A window that a GPU draws into: the display's GPU ([`Gpu`]), and the
//! window's surface on it.
//!
//! What shows is put together in one of the few pictures the window system has
//! for the window. One that was taken is always put up: none comes back
//! otherwise, and with all of them gone the window system has no more to give.

use std::os::fd::OwnedFd;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use fluxor_contracts::host_lane::link::Picture;
use fluxor_provider_window::frames::{self, Fault};
use fluxor_provider_window::stage::Scene;
use winit::window::Window;

use crate::gpu::{begin, checked, Gpu, Onto};

/// How many pictures in a row the window system may keep back, each for as
/// long as wgpu waits, until the surface is set up again.
const TIMEOUTS_MOST: u32 = 3;

/// The window's surface.
struct Shown {
    surface: wgpu::Surface<'static>,
    window: Arc<Window>,
    config: wgpu::SurfaceConfiguration,
    /// It is to be set up again before it gives another picture.
    stale: bool,
    /// The size it was last set up for because it said that it could be better.
    tuned: Option<(u32, u32)>,
    timeouts: u32,
    /// The picture that is taken and not put up.
    target: Option<wgpu::SurfaceTexture>,
}

/// The GPU a window's display is put together on, and the window.
pub struct Screen {
    gpu: Gpu,
    /// The last pass, onto the surface's format.
    onto: Onto,
    /// Window pixels for each of the display's, each way.
    scale: u32,
    /// `None` once the window is closed. What came from the GPU's providers
    /// stays open.
    shown: Option<Shown>,
}

/// Whether the window has a picture to draw into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    Yes,
    /// Not now: it is to be asked again.
    Again,
    /// Not until the window changes.
    No,
}

impl Screen {
    /// Open the GPU every Fluxor process of this host opens, for `window`. An
    /// error says why it opens no picture of another process or shows nothing
    /// in this window.
    pub fn open(window: &Arc<Window>, scale: u32, wayland: bool) -> Result<Screen, String> {
        let instance = fluxor_gpu_picture::instance()?;
        let adapter = fluxor_gpu_picture::choose(&instance)?;
        let gpu = Gpu::open_on(&adapter)?;
        let surface = instance
            .create_surface(Arc::clone(window))
            .map_err(|e| format!("the window's surface: {e}"))?;
        let info = adapter.get_info();
        let lacks = |what: &str| {
            let (name, driver) = (&info.name, &info.driver);
            Err(format!("{name} ({driver}) {what}"))
        };
        let can = surface.get_capabilities(&adapter);
        // None that turns the colours into others on the way.
        let plain = [
            wgpu::TextureFormat::Bgra8Unorm,
            wgpu::TextureFormat::Rgba8Unorm,
        ];
        let Some(format) = plain.into_iter().find(|f| can.formats.contains(f)) else {
            return lacks("has no format for this window");
        };
        // In the order they come, a hidden window on Wayland gives no picture
        // until it is seen. The compositor says there when it wants one. On X11
        // the surface is the pace.
        let present_mode = if wayland {
            wgpu::PresentMode::Mailbox
        } else {
            wgpu::PresentMode::Fifo
        };
        if !can.present_modes.contains(&present_mode) {
            return lacks("cannot show a picture without waiting for the one before");
        }
        let size = window.inner_size();
        let config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format,
            width: size.width.max(1),
            height: size.height.max(1),
            present_mode,
            desired_maximum_frame_latency: 2,
            alpha_mode: wgpu::CompositeAlphaMode::Auto,
            view_formats: Vec::new(),
        };
        let onto = checked(&gpu.device, || {
            surface.configure(&gpu.device, &config);
            Ok(gpu.passes.onto(&gpu.device, format))
        })
        .map_err(Fault::why)?;
        Ok(Screen {
            gpu,
            onto,
            scale,
            shown: Some(Shown {
                surface,
                window: Arc::clone(window),
                config,
                stale: false,
                tuned: None,
                timeouts: 0,
                target: None,
            }),
        })
    }

    /// Take the window's next picture, unless one is taken. Under X11 this waits
    /// until there is one, for up to a second. An error is why the window gives
    /// no more.
    pub fn take(&mut self) -> Result<Taken, String> {
        let Some(shown) = self.shown.as_mut() else {
            return Ok(Taken::No);
        };
        if shown.target.is_some() {
            return Ok(Taken::Yes);
        }
        let gpu = &self.gpu;
        let most = gpu.device.limits().max_texture_dimension_2d;
        let size = shown.window.inner_size();
        let size = (size.width.min(most), size.height.min(most));
        if size.0 == 0 || size.1 == 0 {
            return Ok(Taken::No);
        }
        let failed = |why: String| match gpu.lost() {
            Some(lost) => format!("the GPU device is lost: {lost}"),
            None => why,
        };
        if shown.stale || size != (shown.config.width, shown.config.height) {
            (shown.config.width, shown.config.height) = size;
            checked(&gpu.device, || {
                shown.surface.configure(&gpu.device, &shown.config);
                Ok(())
            })
            .map_err(|fault| failed(fault.why()))?;
            shown.stale = false;
        }
        let got = checked(&gpu.device, || Ok(shown.surface.get_current_texture()))
            .map_err(|fault| failed(fault.why()))?;
        match got {
            Ok(target) => {
                shown.timeouts = 0;
                if target.suboptimal && shown.tuned != Some(size) {
                    shown.tuned = Some(size);
                    shown.stale = true;
                }
                shown.target = Some(target);
                Ok(Taken::Yes)
            }
            Err(wgpu::SurfaceError::Timeout) => {
                shown.timeouts += 1;
                if shown.timeouts >= TIMEOUTS_MOST {
                    shown.timeouts = 0;
                    shown.stale = true;
                }
                Ok(Taken::Again)
            }
            Err(wgpu::SurfaceError::Outdated) => {
                shown.stale = true;
                Ok(Taken::Again)
            }
            Err(e) => Err(failed(format!("the window's surface: {e}"))),
        }
    }

    /// Put up the window's picture that is taken: what was `drawn` into it, and
    /// black when nothing was. Whether there was one.
    pub fn put_up(&mut self, drawn: bool) -> Result<bool, String> {
        let Some(shown) = self.shown.as_mut() else {
            return Ok(false);
        };
        let Some(target) = shown.target.take() else {
            return Ok(false);
        };
        let black = if drawn {
            Ok(())
        } else {
            let view = target.texture.create_view(&Default::default());
            self.gpu.run(|encoder| drop(begin(encoder, &view)))
        };
        if let Some(why) = self.gpu.lost() {
            let why = format!("the GPU device is lost: {why}");
            // wgpu panics at what becomes of it.
            std::mem::forget(target);
            return Err(why);
        }
        shown.window.pre_present_notify();
        catch_unwind(AssertUnwindSafe(|| target.present()))
            .map_err(|_| "the window's surface does not take a picture back".to_string())?;
        black.map_err(Fault::why)?;
        Ok(true)
    }

    /// The window is closed: let go of it.
    pub fn close(&mut self) {
        let Some(shown) = self.shown.take() else {
            return;
        };
        if self.gpu.lost().is_some() {
            if let Some(target) = shown.target {
                std::mem::forget(target);
            }
        }
    }
}

impl frames::Gpu for Screen {
    type Picture = wgpu::Texture;

    fn is(&self, device: &[u8; 16], driver: &[u8; 16]) -> bool {
        self.gpu.is(device, driver)
    }

    fn open(&self, said: &Picture, memory: OwnedFd) -> Result<wgpu::Texture, Fault> {
        self.gpu.open(said, memory)
    }

    fn read(&self, picture: &wgpu::Texture) -> Result<Vec<u8>, Fault> {
        self.gpu.read(picture)
    }

    /// Into the window's picture that is taken.
    fn compose(&mut self, scene: &Scene<'_, wgpu::Texture>) -> Result<u64, Fault> {
        let target = self.shown.as_ref().and_then(|s| s.target.as_ref());
        let none = || Fault::Asked("the window has no picture to draw into".into());
        let target = target.ok_or_else(none)?;
        let view = target.texture.create_view(&Default::default());
        let device = self.gpu.device.clone();
        let (gpu, onto, scale) = (&mut self.gpu, &self.onto, self.scale);
        let done = checked(&device, || {
            let (ready, bytes) = gpu.prepare(scene, scale);
            gpu.run(|encoder| gpu.draw(encoder, &ready, onto, &view))?;
            Ok(bytes)
        });
        if done.is_err() {
            self.gpu.forget();
        }
        done
    }

    fn composed(&self) -> Result<Vec<u8>, Fault> {
        Err(Fault::Asked("a window's pictures are not read back".into()))
    }
}
