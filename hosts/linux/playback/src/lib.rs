//! `fluxor-provider-playback` — a Linux audio sink as a host provider.
//!
//! A graph's `linux_audio` is realised by this process.
//! Its `audio` stream (interleaved signed 16-bit little-endian PCM) arrives
//! on the lane record by record, as the graph edge holds it, and goes where
//! `mode` says. A format record (`audio_sample::format`) in it is a rate,
//! never samples: stated before the first sample, the sink plays at it (a
//! WAV header, the device, the pacing and the clock take it); stated after,
//! the stream is resampled to the sink's rate; a rate no sink plays drops
//! the samples after it until the stream states one it does
//! (`sink::Intake`).
//!
//! - `playback`: the host's default output device, which pulls samples at
//!   its own rate; the provider takes no more than a quarter second ahead
//!   of it, so a producer that outruns the device is held back;
//! - `wav`: a RIFF/WAVE file, its header rewritten about once a second of
//!   audio;
//! - `raw`: the samples alone;
//! - `null`: nowhere, at the stream's rate.
//!
//! Every mode but `playback` is paced by the clock: a stream plays once it
//! has gathered its lead (`sink::LEAD_US`), as a device's buffer lets it,
//! and from the first stream's start the sink takes what is due; between
//! streams a file mode writes silence for what is due. So a file is real
//! time long from its first sample, a stream lands in it whole, and the
//! stream clock means the same in every mode: frames consumed at the
//! format's rate. A sink stopped while it holds samples writes them all
//! before it closes its file.
//!
//! It serves `stream_clock` for the graph: the frames consumed, at the
//! configured rate, from when the stream started in the runtime's time (0
//! before its first sample). And
//! it states the stream's format on `traits` once, as a `SurfaceTraits`
//! record for the surface's authority to report.

pub mod sink;
