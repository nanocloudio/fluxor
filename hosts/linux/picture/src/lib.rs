//! A picture in GPU memory that two processes of one host share: one makes
//! it and fills it, the other opens the same memory and shows it, and nothing
//! passes through the processor.
//!
//! What crosses between them is a handle of the memory, how many bytes it is,
//! the picture's [`Shape`], and the [`Identity`] of the GPU and driver that
//! made it. The handle is Vulkan's opaque one and the layout is the driver's
//! own, so both processes must be on the same GPU under the same driver: each
//! opens its GPU with [`instance`] and [`choose`], and whoever is handed a
//! picture compares the identity that came with it with its own before it
//! calls [`open`].
//!
//! # Who holds a picture
//!
//! One process at a time. The two agree on whose turn it is by messages of
//! their own, and three rules make a turn whole:
//!
//! - **A turn begins with [`take`] and ends with [`give`]**, recorded in the
//!   encoder that uses the picture, before the first use and after the last.
//! - **A process that has just opened a picture gives it first**, in an
//!   encoder with nothing else, before the maker fills it. Until wgpu has
//!   used a picture it takes it for empty, whatever is in its memory, and
//!   the first use may lose it. That [`give`] is the first use: it moves the
//!   picture to the state it rests in between turns, and nothing is drawn.
//!   What the maker puts there afterwards is kept. The maker's own first
//!   turn writes the whole picture, and needs no [`take`], which does no harm.
//! - **The other side is told only when the work is done.** Nothing here
//!   makes one GPU queue wait for another: the process that gives a picture
//!   away submits, waits for its own queue, and then says so.
//!
//! A picture that its process gave away stays right while the other holds
//! it, and the memory lasts until both have let go of it, so either may end
//! at any moment.
//!
//! `wgpu::CommandEncoder::clear_texture` refuses a picture made here, as any
//! texture wgpu did not allocate. A render pass that clears it does the same.

#![allow(
    unsafe_code,
    reason = "wgpu has no call that gives memory a handle, takes one in or changes who owns an \
              image, and none that opens Vulkan with less than all it knows: those are made \
              beneath wgpu"
)]

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fmt;
use std::fs::File;
use std::iter;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ash::khr::external_memory_fd;
use ash::vk::{self, Handle};
use wgpu::hal::{self, api::Vulkan};
use wgpu::wgc::global::Global;
use wgpu::{TextureFormat, TextureUsages, TextureUses};

/// The kind of handle a picture's memory goes by.
const HANDLE: vk::ExternalMemoryHandleTypeFlags = vk::ExternalMemoryHandleTypeFlags::OPAQUE_FD;

/// The formats a picture may have.
const FORMATS: [TextureFormat; 2] = [TextureFormat::Rgba8Unorm, TextureFormat::Bgra8Unorm];

/// The longest side a picture may have, in pixels.
const SIDE_MAX: u32 = 4096;

/// What a picture is used for, to wgpu, to the layer beneath it, and to
/// Vulkan: copied from and to, read by a shader, drawn into.
const USAGE: TextureUsages = TextureUsages::COPY_SRC
    .union(TextureUsages::COPY_DST)
    .union(TextureUsages::TEXTURE_BINDING)
    .union(TextureUsages::RENDER_ATTACHMENT);
const HAL_USAGE: TextureUses = TextureUses::COPY_SRC
    .union(TextureUses::COPY_DST)
    .union(TextureUses::RESOURCE)
    .union(TextureUses::COLOR_TARGET);
const VK_USAGE: vk::ImageUsageFlags = vk::ImageUsageFlags::from_raw(
    vk::ImageUsageFlags::TRANSFER_SRC.as_raw()
        | vk::ImageUsageFlags::TRANSFER_DST.as_raw()
        | vk::ImageUsageFlags::SAMPLED.as_raw()
        | vk::ImageUsageFlags::COLOR_ATTACHMENT.as_raw(),
);

/// The state wgpu holds a picture to be in between two turns, and the layout
/// that state is in Vulkan: wgpu gives two ways of reading at once `GENERAL`,
/// which is the layout a picture changes hands in.
const RESTING: TextureUses = TextureUses::COPY_SRC.union(TextureUses::RESOURCE);
const RESTING_LAYOUT: vk::ImageLayout = vk::ImageLayout::GENERAL;

/// Which GPU and which driver a process has open. Two processes can share a
/// picture only when both are equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub device: [u8; 16],
    pub driver: [u8; 16],
}

/// What a picture is, apart from its memory: `rgba8unorm` or `bgra8unorm`,
/// and from 1 to 4096 pixels a side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub width: u32,
    pub height: u32,
    pub format: TextureFormat,
}

/// Why there is no picture. Written out, it is the reason alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// It cannot be done: no picture has that shape, or what was handed over
    /// is not what was said of it. Asked again, the answer is the same;
    /// another picture may be had.
    Asked(String),
    /// The GPU cannot at this moment, whatever the picture: there is no memory
    /// or no descriptor to be had, or the device is lost.
    Gpu(String),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Fault::Asked(why) | Fault::Gpu(why)) = self;
        f.write_str(why)
    }
}

impl std::error::Error for Fault {}

fn asked(why: impl Into<String>) -> Fault {
    Fault::Asked(why.into())
}

/// The driver did not do `what`. It has one word for a handle that is not of
/// the memory it was said to be of, `VK_ERROR_INVALID_EXTERNAL_HANDLE`; every
/// other is about the GPU or this process.
fn refused(what: &str, word: vk::Result) -> Fault {
    let why = format!("{what}: {word}");
    match word {
        vk::Result::ERROR_INVALID_EXTERNAL_HANDLE => Fault::Asked(why),
        _ => Fault::Gpu(why),
    }
}

/// The Vulkan extensions that drive a monitor with no display server between.
const MONITOR: [&CStr; 4] = [
    ash::khr::display::NAME,
    ash::khr::get_display_properties2::NAME,
    ash::ext::direct_mode_display::NAME,
    ash::ext::acquire_drm_display::NAME,
];

/// Vulkan, as every Fluxor process of this host opens it, for [`choose`]. An
/// error says why there is none.
///
/// It is what `wgpu::Instance::new` opens, less two things:
///
/// - **The four extensions that drive a monitor directly**, `VK_KHR_display`
///   and those that build on it. wgpu enables all four wherever they exist.
///   Mesa 25.0's V3D driver then takes the display device only when a monitor is
///   connected to it, and it needs that device to make the pictures of any
///   window: on a Raspberry Pi with no monitor, a window's surface ends in
///   "Out of memory" and a lost device. Without the four it takes the device
///   either way. Fluxor shows pictures in the windows of a display server and
///   has no use for them; `wgpu::Instance::create_surface_unsafe` refuses a
///   DRM target here.
/// - **wgpu's check of indirect calls**, which rewrites each indirect record
///   with a compute dispatch recorded into the same command buffer as the
///   draw or dispatch that reads it. That is the in-buffer
///   compute-to-consumer ordering some drivers do not honour. The GPU
///   contract leaves out-of-range record contents to the hardware, and
///   Vulkan's robust buffer access, which wgpu enables wherever the adapter
///   has it, keeps the reads they drive in bounds.
///
/// A debug build has Vulkan's validation layer, where it is installed, and
/// its messages in the log, as with `wgpu::Instance::new`.
pub fn instance() -> Result<wgpu::Instance, String> {
    let flags = wgpu::InstanceFlags::from_build_config()
        .difference(wgpu::InstanceFlags::VALIDATION_INDIRECT_CALL);
    let descriptor = hal::InstanceDescriptor {
        name: "wgpu",
        flags,
        memory_budget_thresholds: wgpu::MemoryBudgetThresholds::default(),
        backend_options: wgpu::BackendOptions::default(),
    };
    // SAFETY: the callback adds nothing and changes nothing but the list of
    // extensions. wgpu-hal asks that nothing be taken from that list either,
    // for it holds an extension that exists to be enabled. For these four
    // that reaches one function of wgpu-hal 26.0.6, `create_surface_from_drm`
    // (`src/vulkan/drm.rs`): it looks for `VK_EXT_acquire_drm_display` in the
    // list of what is enabled before all else, and returns an error without
    // it. No extension that stays in the list requires one of the four.
    let opened = unsafe {
        hal::vulkan::Instance::init_with_callback(
            &descriptor,
            Some(Box::new(|creating| {
                creating.extensions.retain(|name| !MONITOR.contains(name));
            })),
        )
    }
    .map_err(|e| format!("no Vulkan: {e}"))?;
    // SAFETY: `opened` was just made by wgpu-hal, which owns the loader and
    // the Vulkan instance in it and lets go of them in the right order.
    let mut global = unsafe { Global::from_hal_instance::<Vulkan>("wgpu", opened) };
    // An instance handed to wgpu gets wgpu's own flags for the build, whatever
    // it was made with, and every device takes its flags from there.
    // `wgpu::Instance::from_hal` leaves no way to correct them.
    let mut instance = mem::take(&mut global.instance);
    instance.flags = flags;
    // SAFETY: the same instance, moved whole; `global` made nothing from it
    // and keeps an empty one.
    Ok(unsafe { wgpu::Instance::from_core(instance) })
}

/// The GPU every Fluxor process of this host opens: the fastest kind the
/// Vulkan loader finds, and of two alike the one it names first. Processes
/// that are to share a picture need the same driver settings in their
/// environment (`VK_DRIVER_FILES`, `VK_ICD_FILENAMES`), which the loader
/// reads. `instance` is [`instance`]'s.
pub fn choose(instance: &wgpu::Instance) -> Result<wgpu::Adapter, String> {
    // No surface is named: a graph runs where no display server exists, and a
    // process that has one must not come to another GPU by it.
    pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
        power_preference: wgpu::PowerPreference::HighPerformance,
        force_fallback_adapter: false,
        compatible_surface: None,
    }))
    .map_err(|e| format!("no Vulkan adapter: {e}"))
}

/// How every Fluxor process of this host has wgpu take GPU memory: in small
/// pieces. Several of them have the same GPU open, and by default each would
/// hold more than a hundred megabytes for its first buffer.
pub const MEMORY_HINTS: wgpu::MemoryHints = wgpu::MemoryHints::MemoryUsage;

/// Which GPU and driver `adapter` is, or `None` when its driver cannot share
/// pictures of both formats.
pub fn identity(adapter: &wgpu::Adapter) -> Option<Identity> {
    // SAFETY: nothing of the adapter is destroyed through the guard.
    let adapter = unsafe { adapter.as_hal::<Vulkan>() }?;
    let (instance, gpu) = (adapter.shared_instance(), adapter.raw_physical_device());
    if !has_vulkan_1_1(instance, gpu)
        || !adapter
            .physical_device_capabilities()
            .supports_extension(external_memory_fd::NAME)
    {
        return None;
    }
    let shares = |format| {
        vk_format(format)
            .and_then(|f| shareable(instance, gpu, f))
            .is_some()
    };
    if !FORMATS.into_iter().all(shares) {
        return None;
    }
    let mut id = vk::PhysicalDeviceIDProperties::default();
    let mut properties = vk::PhysicalDeviceProperties2::default().push_next(&mut id);
    // SAFETY: `gpu` is of this live instance, both are of Vulkan 1.1 or later
    // (checked above), which has the call and the structure it fills.
    unsafe {
        instance
            .raw_instance()
            .get_physical_device_properties2(gpu, &mut properties);
    }
    Some(Identity {
        device: id.device_uuid,
        driver: id.driver_uuid,
    })
}

/// A new picture on `device`, a handle of its memory, and that memory's size
/// in bytes. What is in it until it is first written is anything.
pub fn make(device: &wgpu::Device, shape: Shape) -> Result<(wgpu::Texture, OwnedFd, u64), Fault> {
    // SAFETY: nothing of the device is destroyed through the guard.
    let gpu = unsafe { device.as_hal::<Vulkan>() }
        .ok_or_else(|| asked("the device is not one of Vulkan's"))?;
    let (mut picture, needs) = Picture::new(&gpu, shape)?;
    let mut export = vk::ExportMemoryAllocateInfo::default().handle_types(HANDLE);
    // SAFETY: `export` names the one kind of handle that `Picture::new` found
    // this image's memory may be exported as.
    unsafe {
        picture.allocate(
            vk::MemoryAllocateInfo::default()
                .allocation_size(needs.bytes)
                .memory_type_index(needs.kind)
                .push_next(&mut export),
        )?;
    }
    picture.bind()?;
    let get = vk::MemoryGetFdInfoKHR::default()
        .memory(picture.memory)
        .handle_type(HANDLE);
    let calls =
        external_memory_fd::Device::new(gpu.shared_instance().raw_instance(), gpu.raw_device());
    // SAFETY: the memory is live, of this device, and was allocated to be
    // exported as this kind of handle; the device has the extension
    // (`Picture::new` checked).
    let handle = unsafe { calls.get_memory_fd(&get) }.map_err(|e| refused("no handle", e))?;
    // SAFETY: each call of `vkGetMemoryFdKHR` returns a new descriptor that
    // belongs to the caller.
    let handle = unsafe { OwnedFd::from_raw_fd(handle) };
    // llvmpipe's stays open in a program this process starts; a copy does not.
    let handle = handle
        .try_clone()
        .map_err(|e| Fault::Gpu(format!("no handle: {e}")))?;
    Ok((
        picture.into_texture(device, &gpu, shape)?,
        handle,
        needs.bytes,
    ))
}

/// Open the picture another process made and handed over, with what it said
/// of it. The caller has compared the maker's [`Identity`] with its own.
///
/// The maker's word is checked: the shape is one a picture may have, `bytes`
/// is what such a picture takes on this GPU, and the memory behind `handle`
/// is at least that long and stays so. Two things cannot be told from here:
/// that the two formats were exchanged, which exchanges red and blue, and that
/// the memory holds something other than a picture, which shows as noise.
///
/// Where that word is false the error is [`Fault::Asked`]. The handle is used
/// up, also by a failure. The first thing to do with the picture is to
/// [`give`] it; see the head of this crate.
pub fn open(
    device: &wgpu::Device,
    shape: Shape,
    bytes: u64,
    handle: OwnedFd,
) -> Result<wgpu::Texture, Fault> {
    // SAFETY: nothing of the device is destroyed through the guard.
    let gpu = unsafe { device.as_hal::<Vulkan>() }
        .ok_or_else(|| asked("the device is not one of Vulkan's"))?;
    let (mut picture, needs) = Picture::new(&gpu, shape)?;
    // Mesa's V3D and llvmpipe do not compare these: either takes in the memory
    // of a small picture as a larger one, and the GPU would read past its end.
    if bytes != needs.bytes {
        return Err(asked(format!(
            "{bytes} bytes stated, and such a picture takes {}",
            needs.bytes
        )));
    }
    // A driver may believe the size it is told, and reading past the end of
    // shorter memory would end this process. So would memory that is made
    // shorter after it was measured. The memory of a driver that draws on the
    // processor is a file in memory, and Mesa's llvmpipe seals its own against
    // that; a file without the seal is refused. A GPU's memory is no file and
    // keeps its length. A handle that is no file and states no length is left
    // to the driver to know.
    let handle = File::from(handle);
    let behind = handle
        .metadata()
        .map_err(|e| asked(format!("the handle cannot be asked its length: {e}")))?;
    if behind.is_file() && !never_shorter(&handle) {
        return Err(asked("the memory could be made shorter while it is read"));
    }
    if behind.len() < bytes && (behind.is_file() || behind.len() != 0) {
        return Err(asked(format!(
            "{bytes} bytes stated, and the memory is {}",
            behind.len()
        )));
    }
    let mut import = vk::ImportMemoryFdInfoKHR::default()
        .handle_type(HANDLE)
        .fd(handle.as_raw_fd());
    // SAFETY: the descriptor is open for the whole call. The size and the
    // kind of memory are those `make` chose: both follow from the image alone
    // on one GPU under one driver, which the caller compared, and the size
    // was compared above.
    unsafe {
        picture.allocate(
            vk::MemoryAllocateInfo::default()
                .allocation_size(needs.bytes)
                .memory_type_index(needs.kind)
                .push_next(&mut import),
        )?;
    }
    // The memory owns the descriptor once it was taken in, and only then: on
    // the way out above, `handle` closed it.
    let _ = handle.into_raw_fd();
    picture.bind()?;
    picture.into_texture(device, &gpu, shape)
}

/// End this process's turn: what follows in the queue leaves `picture` alone
/// until [`take`]. Recorded in `encoder` after the last use.
///
/// Also the first use of a picture that was just opened, which it moves out
/// of the state in which wgpu holds it to be empty.
///
/// `picture` is one of [`make`] or [`open`]; another is a mistake of the
/// caller's, and panics.
pub fn give(encoder: &mut wgpu::CommandEncoder, picture: &wgpu::Texture) {
    change_owner(encoder, picture, Turn::Ends);
}

/// Begin this process's turn, with what the other side left in `picture`.
/// Recorded in `encoder` before the first use. A picture that this process
/// neither used nor gave before has nothing in it that is sure to be kept.
///
/// `picture` is one of [`make`] or [`open`]; another is a mistake of the
/// caller's, and panics.
pub fn take(encoder: &mut wgpu::CommandEncoder, picture: &wgpu::Texture) {
    change_owner(encoder, picture, Turn::Begins);
}

/// The test picture, 64 x 64 in `rgba8unorm`: the pixel at `x`, `y`, each
/// below 64. Every pixel is unlike every other, and none is clear, so rows,
/// tiles and channels out of place all show, and so does a picture that was
/// only emptied.
pub fn test_pixel(x: u32, y: u32) -> [u8; 4] {
    [
        (x * 4 + y % 4) as u8,
        (y * 4 + x % 4) as u8,
        (x * 7 + y * 13) as u8,
        255 - (x ^ y) as u8,
    ]
}

/// Whether `file` is sealed against being made shorter. A seal is never taken
/// off again.
fn never_shorter(file: &File) -> bool {
    // SAFETY: the descriptor is open for the whole call, which takes no
    // argument and touches no memory of this process.
    let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
    // Below zero, the file is of a kind that has no seals.
    seals >= 0 && seals & libc::F_SEAL_SHRINK != 0
}

/// Whether both the instance and the GPU are of Vulkan 1.1 or later, which
/// has the calls and structures of external memory.
fn has_vulkan_1_1(instance: &hal::vulkan::InstanceShared, gpu: vk::PhysicalDevice) -> bool {
    // SAFETY: `gpu` is of this live instance.
    let properties = unsafe { instance.raw_instance().get_physical_device_properties(gpu) };
    instance.instance_api_version() >= vk::API_VERSION_1_1
        && properties.api_version >= vk::API_VERSION_1_1
}

/// The largest picture of `format` whose memory `gpu` can both give a handle
/// and take in by one; `None` when it cannot. The instance and the GPU are of
/// Vulkan 1.1 or later.
fn shareable(
    instance: &hal::vulkan::InstanceShared,
    gpu: vk::PhysicalDevice,
    format: vk::Format,
) -> Option<vk::Extent3D> {
    let mut by_handle = vk::PhysicalDeviceExternalImageFormatInfo::default().handle_type(HANDLE);
    let info = vk::PhysicalDeviceImageFormatInfo2::default()
        .format(format)
        .ty(vk::ImageType::TYPE_2D)
        .tiling(vk::ImageTiling::OPTIMAL)
        .usage(VK_USAGE)
        .push_next(&mut by_handle);
    let mut external = vk::ExternalImageFormatProperties::default();
    let mut found = vk::ImageFormatProperties2::default().push_next(&mut external);
    // SAFETY: `gpu` is of this live instance, and the call and all four
    // structures are of Vulkan 1.1, which the caller checked.
    unsafe {
        instance
            .raw_instance()
            .get_physical_device_image_format_properties2(gpu, &info, &mut found)
    }
    .ok()?;
    let largest = found.image_format_properties.max_extent;
    external
        .external_memory_properties
        .external_memory_features
        .contains(
            vk::ExternalMemoryFeatureFlags::EXPORTABLE | vk::ExternalMemoryFeatureFlags::IMPORTABLE,
        )
        .then_some(largest)
}

fn vk_format(format: TextureFormat) -> Option<vk::Format> {
    match format {
        TextureFormat::Rgba8Unorm => Some(vk::Format::R8G8B8A8_UNORM),
        TextureFormat::Bgra8Unorm => Some(vk::Format::B8G8R8A8_UNORM),
        _ => None,
    }
}

/// What the memory of a picture has to be.
struct Needs {
    bytes: u64,
    /// The index of the kind of memory, in the GPU's list.
    kind: u32,
}

/// The device a picture is on, for the calls wgpu has none for.
struct Owner {
    device: ash::Device,
    /// The family of the queue wgpu submits to.
    family: u32,
}

/// The pictures of this process, by the number of their image. A
/// `wgpu::Texture` does not lead back to its device, and a change of owner
/// needs it.
static PICTURES: Mutex<BTreeMap<u64, Arc<Owner>>> = Mutex::new(BTreeMap::new());

fn pictures() -> MutexGuard<'static, BTreeMap<u64, Arc<Owner>>> {
    // Every change of the list is one insert or one remove, so a panic
    // elsewhere leaves it whole.
    PICTURES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An image and its memory, which end together on every path: a failure half
/// way drops this, and a finished picture hands it to wgpu to drop.
struct Picture {
    owner: Arc<Owner>,
    image: vk::Image,
    /// Null until it is allocated.
    memory: vk::DeviceMemory,
    /// Whether `PICTURES` holds this image.
    listed: bool,
}

impl Picture {
    /// The image of `shape`, with no memory yet, and what memory it needs.
    /// Both processes come through here, so both make the same image and
    /// find the same needs.
    fn new(gpu: &hal::vulkan::Device, shape: Shape) -> Result<(Picture, Needs), Fault> {
        let (instance, physical) = (gpu.shared_instance(), gpu.raw_physical_device());
        let format = vk_format(shape.format)
            .ok_or_else(|| asked(format!("a picture cannot be {:?}", shape.format)))?;
        if !has_vulkan_1_1(instance, physical)
            || !gpu
                .enabled_device_extensions()
                .contains(&external_memory_fd::NAME)
        {
            return Err(asked("the driver cannot share pictures"));
        }
        let largest = shareable(instance, physical, format)
            .ok_or_else(|| asked("the driver cannot share pictures"))?;
        let (width, height) = (shape.width, shape.height);
        if !(1..=SIDE_MAX.min(largest.width)).contains(&width)
            || !(1..=SIDE_MAX.min(largest.height)).contains(&height)
        {
            return Err(asked(format!("a picture cannot be {width} x {height}")));
        }
        let owner = Arc::new(Owner {
            device: gpu.raw_device().clone(),
            family: gpu.queue_family_index(),
        });
        let mut external = vk::ExternalMemoryImageCreateInfo::default().handle_types(HANDLE);
        let info = vk::ImageCreateInfo::default()
            .image_type(vk::ImageType::TYPE_2D)
            .format(format)
            .extent(vk::Extent3D {
                width,
                height,
                depth: 1,
            })
            .mip_levels(1)
            .array_layers(1)
            .samples(vk::SampleCountFlags::TYPE_1)
            .tiling(vk::ImageTiling::OPTIMAL)
            .usage(VK_USAGE)
            .sharing_mode(vk::SharingMode::EXCLUSIVE)
            .initial_layout(vk::ImageLayout::UNDEFINED)
            .push_next(&mut external);
        // SAFETY: the device is live, and `shareable` has just found that it
        // makes images of this format, use and kind of handle up to an extent
        // that this one is within.
        let image = unsafe { owner.device.create_image(&info, None) }
            .map_err(|e| refused("no image", e))?;
        let mut picture = Picture {
            owner,
            image,
            memory: vk::DeviceMemory::null(),
            listed: false,
        };
        picture.list()?;
        // SAFETY: the image is live and of this device.
        let needs = unsafe { picture.owner.device.get_image_memory_requirements(image) };
        // SAFETY: `physical` is of this live instance.
        let kinds = unsafe {
            instance
                .raw_instance()
                .get_physical_device_memory_properties(physical)
        };
        // The first the image may have that is the GPU's own, or the first it
        // may have: the same one in both processes, as importing asks.
        let may = |i: &u32| needs.memory_type_bits >> i & 1 == 1;
        let kind = (0..kinds.memory_type_count)
            .filter(may)
            .find(|&i| {
                kinds.memory_types[i as usize]
                    .property_flags
                    .contains(vk::MemoryPropertyFlags::DEVICE_LOCAL)
            })
            .or_else(|| (0..kinds.memory_type_count).find(may))
            .ok_or_else(|| asked("no memory for a picture"))?;
        Ok((
            picture,
            Needs {
                bytes: needs.size,
                kind,
            },
        ))
    }

    /// Enter the image in `PICTURES`. Vulkan lets a driver give two live
    /// images one number; the second is refused, since the number could not
    /// say which is meant.
    fn list(&mut self) -> Result<(), Fault> {
        let mut all = pictures();
        let number = self.image.as_raw();
        if all.contains_key(&number) {
            return Err(asked("the driver gives two pictures one number"));
        }
        all.insert(number, Arc::clone(&self.owner));
        self.listed = true;
        Ok(())
    }

    /// Give the image memory of its own, once. A shared image's memory is
    /// always dedicated to it: a driver may ask for that, and both processes
    /// must do alike.
    ///
    /// # Safety
    /// `info` states the size and the kind of memory of this image's
    /// [`Needs`], and extends to nothing but one valid export or import of a
    /// [`HANDLE`].
    unsafe fn allocate(&mut self, info: vk::MemoryAllocateInfo<'_>) -> Result<(), Fault> {
        let mut dedicated = vk::MemoryDedicatedAllocateInfo::default().image(self.image);
        let info = info.push_next(&mut dedicated);
        // SAFETY: the device and the image are live; the rest is the
        // caller's contract.
        self.memory = unsafe { self.owner.device.allocate_memory(&info, None) }
            .map_err(|e| refused("no memory", e))?;
        Ok(())
    }

    fn bind(&self) -> Result<(), Fault> {
        // SAFETY: image and memory are live and of this device, the memory is
        // dedicated to this image and of its size and kind, and each picture
        // is bound once, right after its memory was allocated.
        unsafe {
            self.owner
                .device
                .bind_image_memory(self.image, self.memory, 0)
        }
        .map_err(|e| refused("the memory does not fit the image", e))
    }

    /// The picture as a texture of `device`, whose `gpu` it was made on. From
    /// here on it ends when wgpu has no more use for the texture.
    fn into_texture(
        self,
        device: &wgpu::Device,
        gpu: &hal::vulkan::Device,
        shape: Shape,
    ) -> Result<wgpu::Texture, Fault> {
        let size = wgpu::Extent3d {
            width: shape.width,
            height: shape.height,
            depth_or_array_layers: 1,
        };
        let image = self.image;
        // SAFETY: `image` was made with exactly what this descriptor says and
        // without the flag that other view formats need, and none is named.
        // It lives until the callback runs, which holds the picture.
        let texture = unsafe {
            gpu.texture_from_raw(
                image,
                &hal::TextureDescriptor {
                    label: None,
                    size,
                    mip_level_count: 1,
                    sample_count: 1,
                    dimension: wgpu::TextureDimension::D2,
                    format: shape.format,
                    usage: HAL_USAGE,
                    memory_flags: hal::MemoryFlags::empty(),
                    view_formats: Vec::new(),
                },
                Some(Box::new(move || drop(self))),
            )
        };
        // SAFETY: the texture is of `gpu`, which is `device`'s own, and was
        // made respecting this descriptor. It is bound to memory but holds no
        // pixels yet: they are bytes of any value, never read by this
        // process's own code, and `make` and `open` say to write them first.
        let texture = unsafe {
            device.create_texture_from_hal::<Vulkan>(
                texture,
                &wgpu::TextureDescriptor {
                    label: Some("shared picture"),
                    size,
                    mip_level_count: 1,
                    sample_count: 1,
                    dimension: wgpu::TextureDimension::D2,
                    format: shape.format,
                    usage: USAGE,
                    view_formats: &[],
                },
            )
        };
        // wgpu hands back a texture that is none when it refuses one.
        // SAFETY: nothing of the texture is destroyed through the guard.
        if unsafe { texture.as_hal::<Vulkan>() }.is_none() {
            return Err(asked("wgpu does not take the picture in"));
        }
        Ok(texture)
    }
}

impl Drop for Picture {
    fn drop(&mut self) {
        // Out of the list first: once the image is destroyed the driver may
        // give its number to the next one.
        if self.listed {
            pictures().remove(&self.image.as_raw());
        }
        // SAFETY: both are of this device, which outlives them: this runs
        // under the guard of a caller that holds the device, or from wgpu,
        // which drops a texture before its device and only once no submitted
        // work uses it. Nothing else destroys them, and freeing null memory
        // does nothing.
        unsafe {
            self.owner.device.destroy_image(self.image, None);
            self.owner.device.free_memory(self.memory, None);
        }
    }
}

enum Turn {
    Begins,
    Ends,
}

/// Record in `encoder` that `picture` passes between this device's queue and
/// whoever else has its memory open.
fn change_owner(encoder: &mut wgpu::CommandEncoder, picture: &wgpu::Texture, turn: Turn) {
    // Through wgpu first, so that its own record of the picture is in step
    // and this encoder keeps the picture alive. It also puts the picture's
    // first use in this encoder at this place: wgpu puts what a first use
    // needs ahead of the whole encoder, which would be ahead of a `take`.
    encoder.transition_resources(
        iter::empty(),
        iter::once(wgpu::TextureTransition {
            texture: picture,
            selector: None,
            state: RESTING,
        }),
    );
    // SAFETY: nothing of the texture is destroyed through the guard, which
    // ends with this statement.
    let image = unsafe { picture.as_hal::<Vulkan>().map(|t| t.raw_handle()) };
    let Some(image) = image else {
        // The picture was destroyed, and wgpu has reported its use above.
        return;
    };
    let owner = pictures().get(&image.as_raw()).map(Arc::clone);
    let owner = owner.expect("the picture is one of `make` or `open`");
    let barrier = vk::ImageMemoryBarrier::default()
        .image(image)
        .subresource_range(vk::ImageSubresourceRange {
            aspect_mask: vk::ImageAspectFlags::COLOR,
            base_mip_level: 0,
            level_count: 1,
            base_array_layer: 0,
            layer_count: 1,
        })
        .old_layout(RESTING_LAYOUT)
        .new_layout(RESTING_LAYOUT);
    let any = vk::AccessFlags::MEMORY_READ | vk::AccessFlags::MEMORY_WRITE;
    let barrier = match turn {
        Turn::Ends => barrier
            .src_queue_family_index(owner.family)
            .dst_queue_family_index(vk::QUEUE_FAMILY_EXTERNAL)
            .src_access_mask(any),
        Turn::Begins => barrier
            .src_queue_family_index(vk::QUEUE_FAMILY_EXTERNAL)
            .dst_queue_family_index(owner.family)
            .dst_access_mask(any),
    };
    // SAFETY: wgpu hands out an encoder that is recording, outside of any
    // pass, or none when it refused the use above, as it does for a picture
    // of another device. So command buffer, picture and `owner` are of one
    // device, the image is in `RESTING_LAYOUT` at this place in the queue
    // by the transition just recorded, and the buffer is not ended here.
    unsafe {
        encoder.as_hal_mut::<Vulkan, _, _>(|encoder| {
            let Some(encoder) = encoder else { return };
            owner.device.cmd_pipeline_barrier(
                encoder.raw_handle(),
                vk::PipelineStageFlags::ALL_COMMANDS,
                vk::PipelineStageFlags::ALL_COMMANDS,
                vk::DependencyFlags::empty(),
                &[],
                &[],
                &[barrier],
            );
        });
    }
}
