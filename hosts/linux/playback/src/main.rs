//! `fluxor-provider-playback`: serve a graph's audio sink on the lane the
//! runtime started it with.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use fluxor_abi::errno;
use fluxor_host_lane::clock::monotonic_us;
use fluxor_host_lane::provider::{self, Call, Handler, Identity, Outbox, Poll, Provider, Wake};
use fluxor_host_lane::ring::Push;
use fluxor_provider_playback::sink::{self, ch, Args, Mode, Pacer, Piece};

/// The output device: its callback pulls from a shared queue and plays
/// silence where the queue runs dry.
struct Device {
    queue: Arc<Mutex<VecDeque<i16>>>,
    /// Frames the device has played.
    played: Arc<AtomicU64>,
    /// The most samples queued ahead of the device: a quarter second.
    cap: usize,
    // The stream must outlive its callback; held, never read.
    _stream: cpal::Stream,
}

impl Device {
    fn open(sample_rate: u32, channels: u16) -> Result<Device, String> {
        let host = cpal::default_host();
        let device = host
            .default_output_device()
            .ok_or_else(|| "no default audio output device".to_string())?;
        let config = cpal::StreamConfig {
            channels,
            sample_rate: cpal::SampleRate(sample_rate),
            buffer_size: cpal::BufferSize::Default,
        };
        let cap = (sample_rate as usize * channels as usize) / 4;
        let queue = Arc::new(Mutex::new(VecDeque::with_capacity(cap)));
        let played = Arc::new(AtomicU64::new(0));
        let (q, p) = (Arc::clone(&queue), Arc::clone(&played));
        let per_frame = u64::from(channels.max(1));
        let underruns = AtomicU64::new(0);
        let stream = device
            .build_output_stream(
                &config,
                move |out: &mut [i16], _: &cpal::OutputCallbackInfo| {
                    let mut q = q.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut filled = 0;
                    while filled < out.len() {
                        match q.pop_front() {
                            Some(s) => {
                                out[filled] = s;
                                filled += 1;
                            }
                            None => break,
                        }
                    }
                    p.fetch_add(filled as u64 / per_frame, Ordering::Relaxed);
                    if filled < out.len() {
                        out[filled..].fill(0);
                        let prior = underruns.fetch_add(1, Ordering::Relaxed);
                        if prior == 0 || prior.is_multiple_of(1000) {
                            fluxor_host_lane::warn!(
                                "underrun (silenced {} sample(s); \
                                 count={})",
                                out.len() - filled,
                                prior + 1
                            );
                        }
                    }
                },
                |e| fluxor_host_lane::error!("stream error: {e}"),
                None,
            )
            .map_err(|e| format!("the output stream: {e}"))?;
        stream
            .play()
            .map_err(|e| format!("starting playback: {e}"))?;
        Ok(Device {
            queue,
            played,
            cap,
            _stream: stream,
        })
    }

    fn queued(&self) -> usize {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

struct Sink {
    args: Args,
    /// The runtime's clock origin, on the shared monotonic clock.
    origin_us: u64,
    /// When the playback stream started, on the shared monotonic clock:
    /// its first sample's arrival (`stream_clock`'s `t0`), `None` before it.
    /// The paced modes keep theirs in `pacer`.
    start_us: Option<u64>,
    file: Option<File>,
    device: Option<Device>,
    /// The paced modes' clock and the samples they hold.
    pacer: Pacer,
    since_header: u64,
    /// A write failed: the file mode stops.
    failed: bool,
    /// The format record is owed on `traits`.
    format_owed: bool,
}

impl Sink {
    /// The modes the clock paces: the file modes and null, which drain at
    /// the stream's rate as a device would; playback is the device's.
    fn paced(&self) -> bool {
        matches!(self.args.mode, Mode::Wav | Mode::Raw | Mode::Null)
    }

    /// When the stream started, as `stream_clock` states it.
    fn stream_start_us(&self) -> Option<u64> {
        match self.args.mode {
            Mode::Playback => self.start_us,
            _ => self.pacer.start_us(),
        }
    }

    /// Frames consumed so far: played by the device, or written or drained
    /// at the stream's rate.
    fn consumed(&self) -> u64 {
        match &self.device {
            Some(d) => d.played.load(Ordering::Relaxed),
            None => self.pacer.written() / self.args.frame_bytes(),
        }
    }

    /// Write `bytes` to a file mode's file (null drains them).
    fn write(&mut self, bytes: &[u8]) {
        let Some(f) = self.file.as_mut() else {
            return;
        };
        if let Err(e) = f.write_all(bytes) {
            fluxor_host_lane::error!("write failed: {e}");
            self.failed = true;
            return;
        }
        self.since_header += bytes.len() as u64;
        if self.args.mode == Mode::Wav && self.since_header >= self.args.byte_rate() {
            let total = self.pacer.written().min(u64::from(u32::MAX - 36)) as u32;
            if let Err(e) =
                sink::write_wav_header(f, self.args.sample_rate, self.args.channels, total)
            {
                fluxor_host_lane::warn!("header refresh failed: {e}");
            }
            let _ = f.seek(SeekFrom::End(0));
            self.since_header = 0;
        }
    }

    /// A paced mode's due bytes: the playing stream's, else silence.
    fn pace(&mut self) -> bool {
        if self.failed {
            return false;
        }
        match self.pacer.next(&self.args, monotonic_us()) {
            Some(Piece::Samples(b)) => self.write(&b),
            Some(Piece::Silence(n)) => self.write(&vec![0u8; n]),
            None => return false,
        }
        true
    }

    /// State the format record on `traits` when it is owed. `false` while
    /// the ring holds it back.
    fn state_format(&mut self, out: &mut Outbox<'_>) -> bool {
        if self.format_owed {
            match out.send(ch::TRAITS, &sink::format_record(&self.args)) {
                Err(Push::Full) => return false,
                _ => self.format_owed = false,
            }
        }
        true
    }

    /// The stream is over: every sample taken is written, due or not, and
    /// a WAV file's header states its final length.
    fn finish(&mut self) {
        if !self.paced() || self.failed {
            return;
        }
        let rest = self.pacer.rest();
        self.write(&rest);
        if self.args.mode == Mode::Wav && !self.failed {
            if let Some(f) = self.file.as_mut() {
                let total = self.pacer.written().min(u64::from(u32::MAX - 36)) as u32;
                let _ = sink::write_wav_header(f, self.args.sample_rate, self.args.channels, total);
            }
        }
    }
}

impl Handler for Sink {
    fn call(&mut self, call: &Call<'_>, out: &mut [u8]) -> (i32, usize) {
        if call.contract != fluxor_abi::registry::stream_clock::ID
            || call.opcode != fluxor_abi::registry::stream_clock::QUERY
        {
            return (errno::ENOSYS, 0);
        }
        if call.handle >= 0 {
            return (errno::EINVAL, 0);
        }
        let Some(dst) = out.get_mut(..24) else {
            return (errno::EINVAL, 0);
        };
        let queued = self.device.as_ref().map_or(0, |d| {
            (d.queued() / usize::from(self.args.channels.max(1))) as u32
        });
        let t0 = self
            .stream_start_us()
            .map_or(0, |s| s.saturating_sub(self.origin_us).max(1));
        dst.copy_from_slice(&sink::clock_answer(
            self.consumed(),
            queued,
            self.args.sample_rate,
            t0,
        ));
        (0, 24)
    }

    fn takes(&self, i: usize) -> bool {
        if i != ch::AUDIO {
            return true;
        }
        match self.args.mode {
            Mode::Playback => self.device.as_ref().is_some_and(|d| d.queued() < d.cap),
            Mode::Wav | Mode::Raw | Mode::Null => !self.failed && self.pacer.takes(&self.args),
        }
    }

    fn record(&mut self, i: usize, rec: &[u8], _out: &mut Outbox<'_>) {
        if i != ch::AUDIO {
            return;
        }
        match self.args.mode {
            Mode::Playback => {
                if self.start_us.is_none() && !rec.is_empty() {
                    self.start_us = Some(monotonic_us());
                }
                if let Some(d) = &self.device {
                    let mut q = d
                        .queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    for pair in rec.chunks_exact(2) {
                        q.push_back(i16::from_le_bytes([pair[0], pair[1]]));
                    }
                }
            }
            Mode::Wav | Mode::Raw | Mode::Null => self.pacer.take(rec),
        }
    }

    fn wake(&self) -> Wake {
        Wake {
            fd: None,
            // The paced modes take on the clock; the device pulls on its own.
            within: if self.paced() {
                Duration::from_millis(5)
            } else {
                Duration::from_millis(20)
            },
        }
    }

    /// The stream's format, before the graph starts.
    fn start(&mut self, out: &mut Outbox<'_>) {
        self.state_format(out);
    }

    fn poll(&mut self, out: &mut Outbox<'_>) -> Poll {
        if !self.state_format(out) {
            return Poll::Holding;
        }
        if self.paced() && self.pace() {
            return Poll::Busy;
        }
        Poll::Idle
    }
}

fn open_file(args: &Args) -> Result<File, String> {
    if let Some(parent) = Path::new(&args.path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
        }
    }
    let mut f = File::create(&args.path).map_err(|e| format!("open '{}': {e}", args.path))?;
    if args.mode == Mode::Wav {
        sink::write_wav_header(&mut f, args.sample_rate, args.channels, 0)
            .map_err(|e| format!("the WAV header: {e}"))?;
    }
    Ok(f)
}

fn main() {
    let args = match Args::parse(&provider::args()) {
        Ok(a) => a,
        Err(why) => {
            let _ = provider::unable(&format!("argument refused: {why}"));
            std::process::exit(1);
        }
    };
    let origin_us = match provider::told().and_then(|t| provider::clock_origin_us(&t)) {
        Ok(o) => o,
        Err(why) => {
            let _ = provider::unable(&format!("what the runtime told it is refused: {why}"));
            std::process::exit(1);
        }
    };
    let mut file = None;
    let mut device = None;
    match args.mode {
        Mode::Wav | Mode::Raw => match open_file(&args) {
            Ok(f) => file = Some(f),
            Err(why) => {
                let _ = provider::unable(&why);
                std::process::exit(1);
            }
        },
        Mode::Playback => match Device::open(args.sample_rate, args.channels) {
            Ok(d) => device = Some(d),
            Err(why) => {
                let _ = provider::unable(&format!("playback: {why}"));
                std::process::exit(1);
            }
        },
        Mode::Null => {}
    }
    let contracts: &[u16] = if args.serves_clock {
        &[fluxor_abi::registry::stream_clock::ID]
    } else {
        &[]
    };
    let ports = sink::ports();
    let id = Identity {
        contracts,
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
    let mut s = Sink {
        format_owed: args.traits,
        args,
        origin_us,
        start_us: None,
        file,
        device,
        pacer: Pacer::new(),
        since_header: 0,
        failed: false,
    };
    // The lane has ended: what the runtime committed before it did reaches
    // the sink, and a file holds every sample taken before it is closed.
    let served = lane.serve(&mut s).and_then(|()| lane.drain_ports(&mut s));
    s.finish();
    if let Err(e) = served {
        fluxor_host_lane::error!("{e}");
        std::process::exit(1);
    }
}
