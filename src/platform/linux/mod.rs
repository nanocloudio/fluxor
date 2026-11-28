//! Linux hosted: Fluxor as a Linux userspace process. The `fluxor-linux`
//! binary is `entry::main`; the providers, host backends and native modules
//! it registers are this module's children, reachable by the host test
//! harness through `fluxor::platform::linux`.
//!
//! Host-only: they use `std`/`libc` and spawn real processes, so the whole tree
//! is gated on `host-linux`.

/// The command line, the boot sequence and the step loop.
mod entry;
pub use entry::main;
/// The HAL table: time, wake, entropy, code protection, provider bring-up.
mod hal;

/// `cli_in` / `cli_out`: a graph's standard input and output.
mod cli_io;
/// `host_asset_index`: a directory listing as a stream of names.
mod host_asset_index;
/// `host_asset_source`: files from the host as a byte stream.
mod host_asset_source;
/// `host_image_codec`: JPEG/PNG/BMP/GIF to RGB565.
mod host_image_codec;
/// `linux_alsa_midi`: ALSA sequencer MIDI in.
mod linux_alsa_midi;
/// `linux_audio`: PCM to a file or a playback device.
mod linux_audio;
/// `linux_display`: frames to a file, a window or nowhere.
mod linux_display;
/// `linux_eth`: a TAP device as a frame stream.
mod linux_eth;
/// `linux_gpu`: the native module over the GPU compute provider.
mod linux_gpu;
/// `linux_pointer`: evdev pointer records.
mod linux_pointer;
/// `linux_surface_traits`: the surface's traits as records.
mod linux_surface_traits;
/// `linux_surface_traits_probe`: one probe of the traits, logged.
mod linux_surface_traits_probe;
/// What a surface reports about the display it presents on: the scan.
pub mod linux_surface_traits_scan;
/// The per-owner log rings teed to files for the node agent.
mod owner_log_tee;
/// Runtime parameter overrides, file-backed.
pub mod param_store;
/// Stop signals and the terminal state restored on exit.
mod stop;
/// The `trust` contract's Linux provider: the system store, with the
/// platform's policy applied rather than reported.
#[cfg(feature = "trust-system")]
pub mod trust;

/// The chip facts generated from the host TOML.
pub mod chip;
/// The wall clock the operating system keeps, and whether it is synchronised.
pub mod clock;
/// The privilege and system-call surface of a host-process workload:
/// capability sets, `no_new_privs`, the system-call filter, parent death.
pub mod confine;
pub mod descriptors;
/// The picture a display sink holds: region rasters in, a retained surface
/// out, a frame presented whole.
pub mod display_surface;
/// evdev `input_event` records in, pointer records out.
pub mod evdev_pointer;
/// Whole-buffer reads and writes on a file descriptor that may be a pipe.
pub mod fd_stream;
/// Native GPU compute over wgpu/Vulkan, headless — the provider behind the
/// `linux_gpu` native module. In the library, not only the binary, so the host test
/// harness can drive it against a real adapter.
pub mod gpu;
pub mod host_backend;
/// A host provider process behind ports or contracts, through a host lane.
pub mod host_lane;
pub mod host_mount;
/// Where a window's input method stands: the focused editable node of an
/// accessibility tree.
pub mod ime_target;
/// The bounded record queue between a host input source and its step.
pub mod input_queue;
pub mod native_params;
/// Where the kernel's owner facts land for the node agent.
pub mod owner_facts;
pub mod owner_log;
pub mod owner_release;
/// External processes for externally hosted graph nodes.
pub mod proc_executor;
pub mod providers;
/// The runtime's own state directory, held exclusively.
pub mod state_dir;
/// Window events as pointer, key and text records.
pub mod window_input;
pub mod workload;
