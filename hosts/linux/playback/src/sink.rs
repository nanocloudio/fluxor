//! What the sink is asked to be, the files it writes and how it is paced.

use std::collections::VecDeque;
use std::io::{Seek, SeekFrom, Write};

use fluxor_abi::contracts::audio_sample::format;
use fluxor_abi::contracts::input::surface_traits;

/// The lane channels, in table order (`linux_audio`'s `[host_provider]`
/// states the same table).
pub mod ch {
    /// `audio` in.
    pub const AUDIO: usize = 0;
    /// `traits` out: the stream's format.
    pub const TRAITS: usize = 1;
}

/// The most a file mode writes in one go, and the `audio` record bound
/// when no graph edge sizes it.
pub const AUDIO_PIECE: usize = 4096;

/// The channel table this provider states in its `HELLO`. `audio` is a
/// mailbox port: each lane record is one record of the graph edge, whole
/// (the runtime sizes it to the edge), so a format record never runs into
/// the samples beside it.
pub fn ports() -> String {
    format!(
        "AudioSample:mailbox:{AUDIO_PIECE};SurfaceTraits:bytes:{}",
        surface_traits::EVENT_SIZE
    )
}

/// Where the samples go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Wav,
    Raw,
    Null,
    Playback,
}

/// What paces a file mode (and `null`): the `pace` param.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pace {
    /// The clock: a stream gathers its lead, then what is due at the rate
    /// is written, and silence fills what is due between streams. A file
    /// is real time long.
    Clock,
    /// The input: every sample record is written whole as it arrives, with
    /// no lead, no fill and no gap between streams. A file is a pure
    /// function of the stream, and the stream clock counts the frames
    /// written. A producer that paces itself on this sink's `STREAM_TIME`
    /// waits for frames only its own writes advance: it deadlocks.
    Input,
}

/// The provider's argument, as the composer writes it from the instance's
/// params (`mode`, `path`, `sample_rate`, `channels`, `pace`), the
/// contracts it serves (`serves`) and the ports the graph wired (`wired`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub mode: Mode,
    pub path: String,
    pub sample_rate: u32,
    pub channels: u16,
    /// What paces the modes the device does not; `playback` ignores it.
    pub pace: Pace,
    /// Whether it serves `stream_clock`: not when another module of the
    /// graph does.
    pub serves_clock: bool,
    /// Whether `traits` is wired.
    pub traits: bool,
}

impl Args {
    pub fn parse(text: &str) -> Result<Args, String> {
        let mut a = Args {
            mode: Mode::Wav,
            path: String::new(),
            sample_rate: 48_000,
            channels: 2,
            pace: Pace::Clock,
            serves_clock: true,
            traits: false,
        };
        for (k, v) in fluxor_contracts::provider_args::parse(text)? {
            let num = |v: &str| {
                v.parse::<u32>()
                    .map_err(|_| format!("`{k}` is not a number: {v:?}"))
            };
            match k.as_str() {
                "mode" => {
                    a.mode = match v.as_str() {
                        "wav" => Mode::Wav,
                        "raw" => Mode::Raw,
                        "null" => Mode::Null,
                        "playback" => Mode::Playback,
                        other => {
                            return Err(format!("`mode` is {other:?}: wav, raw, null or playback"))
                        }
                    }
                }
                "path" => a.path = v,
                "pace" => {
                    a.pace = match v.as_str() {
                        "clock" => Pace::Clock,
                        "input" => Pace::Input,
                        other => return Err(format!("`pace` is {other:?}: clock or input")),
                    }
                }
                "sample_rate" => a.sample_rate = num(&v)?,
                "channels" => a.channels = num(&v)?.min(u32::from(u16::MAX)) as u16,
                "serves" => {
                    a.serves_clock = false;
                    for name in v.split(',').filter(|n| !n.is_empty()) {
                        if name != "stream_clock" {
                            return Err(format!(
                                "`serves` names {name:?}, which it does not serve"
                            ));
                        }
                        a.serves_clock = true;
                    }
                }
                "wired" => {
                    for port in v.split(',').filter(|p| !p.is_empty()) {
                        match port {
                            "audio" => {}
                            "traits" => a.traits = true,
                            other => return Err(format!("`wired` names {other:?}, no port")),
                        }
                    }
                }
                _ => return Err(format!("unknown argument `{k}`")),
            }
        }
        if !RATES.contains(&a.sample_rate) {
            return Err(format!("`sample_rate` is {}: 8000..=192000", a.sample_rate));
        }
        if !(1..=8).contains(&a.channels) {
            return Err(format!("`channels` is {}: 1..=8", a.channels));
        }
        if matches!(a.mode, Mode::Wav | Mode::Raw) && a.path.is_empty() {
            return Err("a file mode names no `path`".into());
        }
        Ok(a)
    }

    /// Bytes of one frame: a sample of every channel.
    pub fn frame_bytes(&self) -> u64 {
        u64::from(self.channels) * 2
    }

    /// Bytes of one second of audio.
    pub fn byte_rate(&self) -> u64 {
        u64::from(self.sample_rate) * self.frame_bytes()
    }
}

/// Write a RIFF/WAVE header for `data_len` bytes of 16-bit PCM at the
/// start of `f`.
pub fn write_wav_header(
    f: &mut (impl Write + Seek),
    sample_rate: u32,
    channels: u16,
    data_len: u32,
) -> std::io::Result<()> {
    f.seek(SeekFrom::Start(0))?;
    let bits_per_sample: u16 = 16;
    let byte_rate = sample_rate * u32::from(channels) * u32::from(bits_per_sample) / 8;
    let block_align = channels * bits_per_sample / 8;
    f.write_all(b"RIFF")?;
    f.write_all(&(36u32 + data_len).to_le_bytes())?;
    f.write_all(b"WAVE")?;
    f.write_all(b"fmt ")?;
    f.write_all(&16u32.to_le_bytes())?; // PCM fmt chunk size
    f.write_all(&1u16.to_le_bytes())?; // PCM format
    f.write_all(&channels.to_le_bytes())?;
    f.write_all(&sample_rate.to_le_bytes())?;
    f.write_all(&byte_rate.to_le_bytes())?;
    f.write_all(&block_align.to_le_bytes())?;
    f.write_all(&bits_per_sample.to_le_bytes())?;
    f.write_all(b"data")?;
    f.write_all(&data_len.to_le_bytes())?;
    Ok(())
}

/// How far ahead a paced mode gathers a stream before it plays it: a
/// stream starts once this much of it is waiting, or once its first sample
/// has waited this long. It is the lead a device's buffer gives, and what
/// lets a producer start in a short write and a pause, or the host hold up
/// either side for less than this, without a gap of silence inside its
/// stream.
pub const LEAD_US: u64 = 100_000;

/// Bytes of [`LEAD_US`] of audio, in whole frames.
pub fn lead_bytes(args: &Args) -> usize {
    let b = args.byte_rate() * LEAD_US / 1_000_000;
    (b - b % args.frame_bytes()) as usize
}

/// What a paced mode writes next ([`Pacer::next`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// Samples of the stream, in its order.
    Samples(Vec<u8>),
    /// Bytes of silence: what is due while no stream plays.
    Silence(usize),
}

impl Piece {
    pub fn len(&self) -> usize {
        match self {
            Piece::Samples(b) => b.len(),
            Piece::Silence(n) => *n,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The clock of the paced modes (file and null): what is due since the
/// first stream started, the samples taken and not yet due, and whether a
/// stream plays. Under [`Pace::Clock`] a stream plays from when it has
/// gathered its lead ([`LEAD_US`]) until it runs dry; silence fills what is
/// due between streams, so a file is real time long from its first sample
/// and a stream lands in it whole. Under [`Pace::Input`] every sample taken
/// is due at once: nothing gathers, nothing fills, and `written` counts the
/// samples alone.
///
/// A sink the host held up owes what fell due meanwhile. None of it is
/// charged to a stream that was gathering: the wait for its lead ends only
/// at a call after the one that found it over, the sink having looked for
/// more samples in between, and the silence owed goes ahead of the stream.
#[derive(Debug, Default)]
pub struct Pacer {
    /// When the first stream started playing, on the shared monotonic
    /// clock: the stream clock's `t0`.
    start_us: Option<u64>,
    /// Bytes handed out, silence included.
    written: u64,
    /// Samples taken and not yet handed out.
    pending: VecDeque<u8>,
    /// A stream plays.
    playing: bool,
    /// When the stream now gathering took its first sample.
    gathering_since: Option<u64>,
    /// The last call found that stream's wait over.
    waited: bool,
    /// Bytes of silence owed ahead of the stream that plays: what was due
    /// when it started.
    ahead: u64,
}

impl Pacer {
    pub fn new() -> Pacer {
        Pacer::default()
    }

    /// When the first stream started playing.
    pub fn start_us(&self) -> Option<u64> {
        self.start_us
    }

    /// Bytes handed out so far, silence included.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// Samples taken and not yet handed out.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Whether it takes more samples now: a stream's lead and two pieces.
    pub fn takes(&self, args: &Args) -> bool {
        self.pending.len() < lead_bytes(args) + 2 * AUDIO_PIECE
    }

    /// Samples arrived.
    pub fn take(&mut self, samples: &[u8]) {
        self.pending.extend(samples);
    }

    /// What is due at `now_us`: under [`Pace::Clock`], at most
    /// [`AUDIO_PIECE`] of the playing stream's next samples, or silence;
    /// under [`Pace::Input`], every sample taken. `None` when nothing is
    /// due.
    pub fn next(&mut self, args: &Args, now_us: u64) -> Option<Piece> {
        if args.pace == Pace::Input {
            if self.pending.is_empty() {
                return None;
            }
            self.start_us.get_or_insert(now_us);
            let samples: Vec<u8> = self.pending.drain(..).collect();
            self.written += samples.len() as u64;
            return Some(Piece::Samples(samples));
        }
        if !self.playing && !self.pending.is_empty() {
            let since = *self.gathering_since.get_or_insert(now_us);
            let over = now_us.saturating_sub(since) >= LEAD_US;
            if self.pending.len() >= lead_bytes(args) || (over && self.waited) {
                self.playing = true;
                self.gathering_since = None;
                self.waited = false;
                let start_us = *self.start_us.get_or_insert(now_us);
                self.ahead = owed_bytes(args, now_us.saturating_sub(start_us), self.written);
            } else {
                self.waited = over;
            }
        }
        let start_us = self.start_us?;
        let due = due_bytes(args, now_us.saturating_sub(start_us), self.written);
        if due == 0 {
            return None;
        }
        let piece = if self.ahead > 0 {
            let n = self.ahead.min(due as u64);
            self.ahead -= n;
            Piece::Silence(n as usize)
        } else if self.playing {
            let n = due.min(self.pending.len());
            let samples: Vec<u8> = self.pending.drain(..n).collect();
            if self.pending.is_empty() {
                // It ran dry: what follows gathers its lead again.
                self.playing = false;
            }
            Piece::Samples(samples)
        } else {
            Piece::Silence(due)
        };
        self.written += piece.len() as u64;
        Some(piece)
    }

    /// Every sample taken and not yet handed out, as the stream ends: they
    /// are handed out now, whatever is due.
    pub fn rest(&mut self) -> Vec<u8> {
        self.playing = false;
        self.gathering_since = None;
        self.waited = false;
        self.ahead = 0;
        let rest: Vec<u8> = self.pending.drain(..).collect();
        self.written += rest.len() as u64;
        rest
    }
}

/// Bytes a file mode owes `elapsed_us` after the stream started, having
/// written `written`: whole frames.
fn owed_bytes(args: &Args, elapsed_us: u64, written: u64) -> u64 {
    let target = elapsed_us.saturating_mul(args.byte_rate()) / 1_000_000;
    let owed = target.saturating_sub(written);
    owed - owed % args.frame_bytes()
}

/// What it writes of that in one go: at most [`AUDIO_PIECE`].
pub fn due_bytes(args: &Args, elapsed_us: u64, written: u64) -> usize {
    owed_bytes(args, elapsed_us, written).min(AUDIO_PIECE as u64) as usize
}

/// The rates a sink plays at, as the `sample_rate` argument admits them.
pub const RATES: core::ops::RangeInclusive<u32> = 8_000..=192_000;

/// What one `audio` record did ([`Intake::take`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Took {
    /// Samples, or a format record that changes nothing the sink holds.
    Samples,
    /// A format record stating a rate the sink can still take as its own:
    /// no sample has reached it yet. The sink retunes its file or device
    /// and says so ([`Intake::retuned`]); until it does, the stream is
    /// resampled to the sink's rate.
    Retune(u32),
    /// A format record stating a rate no sink plays: the samples after it
    /// are dropped until a format record the sink takes.
    Refused(u32),
    /// Samples dropped: the stream's rate was refused.
    Dropped(usize),
}

/// The `audio` stream as the sink takes it (`audio_sample`): a format
/// record states the rate of the frames after it and is never a sample.
/// The sink plays at one rate: before its first sample it may take the
/// stream's ([`Took::Retune`]); after it, a stream at another rate is
/// resampled to the sink's.
#[derive(Debug)]
pub struct Intake {
    /// The sink's rate: its file's, its device's, its clock's.
    rate: u32,
    /// The stream's rate as its last format record stated it (the sink's
    /// until one does); `None` while a refused rate stands.
    stream: Option<u32>,
    /// A sample has reached the sink: its rate is fixed.
    fixed: bool,
    resampler: Resampler,
}

impl Intake {
    pub fn new(args: &Args) -> Intake {
        Intake {
            rate: args.sample_rate,
            stream: Some(args.sample_rate),
            fixed: false,
            resampler: Resampler::new(usize::from(args.channels)),
        }
    }

    /// The stream's rate, `None` while a refused rate stands.
    pub fn stream_rate(&self) -> Option<u32> {
        self.stream
    }

    /// Take one record of the `audio` stream; samples at the sink's rate
    /// are appended to `out`.
    pub fn take(&mut self, rec: &[u8], out: &mut Vec<u8>) -> Took {
        if let Some(rate) = format::parse(rec) {
            if !RATES.contains(&rate) {
                self.resampler.flush(out);
                self.stream = None;
                return Took::Refused(rate);
            }
            if self.stream != Some(rate) {
                // The frames held for interpolation belong to the old rate.
                self.resampler.flush(out);
                self.stream = Some(rate);
            }
            if !self.fixed && rate != self.rate {
                return Took::Retune(rate);
            }
            return Took::Samples;
        }
        let Some(from) = self.stream else {
            return Took::Dropped(rec.len());
        };
        if rec.is_empty() {
            return Took::Samples;
        }
        self.fixed = true;
        if from == self.rate {
            out.extend_from_slice(rec);
        } else {
            self.resampler.run(from, self.rate, rec, out);
        }
        Took::Samples
    }

    /// The sink now plays at `rate`, as a [`Took::Retune`] asked.
    pub fn retuned(&mut self, rate: u32) {
        self.rate = rate;
    }

    /// The stream is over: the frames held for interpolation, at the
    /// sink's rate.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        self.resampler.flush(out);
    }
}

/// Linear interpolation of interleaved 16-bit frames from one rate to
/// another, across records. Position counts in `1/to` of an input frame:
/// an input frame spans `to`, an output frame steps `from`.
#[derive(Debug)]
struct Resampler {
    channels: usize,
    /// The input frame an output frame interpolates from.
    held: Option<Vec<i16>>,
    /// The next output frame's place past `held`, in `[0, to)` once
    /// a frame is held.
    pos: u64,
    /// The rates the position counts in.
    from: u64,
    to: u64,
    /// Bytes of a frame a record left unfinished.
    carry: Vec<u8>,
}

impl Resampler {
    fn new(channels: usize) -> Resampler {
        Resampler {
            channels: channels.max(1),
            held: None,
            pos: 0,
            from: 1,
            to: 1,
            carry: Vec::new(),
        }
    }

    fn emit(frame: &[i16], out: &mut Vec<u8>) {
        for s in frame {
            out.extend_from_slice(&s.to_le_bytes());
        }
    }

    /// `rec`'s frames at `from`, appended to `out` at `to`.
    fn run(&mut self, from: u32, to: u32, rec: &[u8], out: &mut Vec<u8>) {
        if self.held.is_some() && (u64::from(from), u64::from(to)) != (self.from, self.to) {
            self.flush(out);
        }
        self.from = u64::from(from);
        self.to = u64::from(to);
        let frame_bytes = 2 * self.channels;
        self.carry.extend_from_slice(rec);
        let whole = self.carry.len() - self.carry.len() % frame_bytes;
        for f in self.carry[..whole].chunks_exact(frame_bytes) {
            let cur: Vec<i16> = f
                .chunks_exact(2)
                .map(|b| i16::from_le_bytes([b[0], b[1]]))
                .collect();
            if let Some(prev) = &self.held {
                while self.pos < self.to {
                    for (p, c) in prev.iter().zip(&cur) {
                        let d = i64::from(*c) - i64::from(*p);
                        let v = i64::from(*p) + d * self.pos as i64 / self.to as i64;
                        out.extend_from_slice(&(v as i16).to_le_bytes());
                    }
                    self.pos += self.from;
                }
                self.pos -= self.to;
            }
            self.held = Some(cur);
        }
        self.carry.drain(..whole);
    }

    /// The held frame for the rest of its span, and nothing held after.
    fn flush(&mut self, out: &mut Vec<u8>) {
        if let Some(prev) = self.held.take() {
            while self.pos < self.to {
                Resampler::emit(&prev, out);
                self.pos += self.from;
            }
        }
        self.pos = 0;
        self.carry.clear();
    }
}

/// The 24-byte `stream_clock` QUERY answer: frames consumed, frames queued
/// ahead of the device, the rate in Q16.16 and the stream's start in the
/// runtime's microseconds.
pub fn clock_answer(consumed: u64, queued: u32, rate_hz: u32, t0_us: u64) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&consumed.to_le_bytes());
    out[8..12].copy_from_slice(&queued.to_le_bytes());
    out[12..16].copy_from_slice(&(rate_hz << 16).to_le_bytes());
    out[16..24].copy_from_slice(&t0_us.to_le_bytes());
    out
}

/// The record that states the stream's format: a `SurfaceTraits` record
/// carrying the channel count and rate, `epoch` counting from 1 as the
/// sink retunes. The surface's authority takes the audio fields from it;
/// the rest it leaves 0.
pub fn format_record(args: &Args, epoch: u32) -> [u8; surface_traits::EVENT_SIZE] {
    surface_traits::encode(&surface_traits::Traits {
        orientation: 0,
        size_class_w: 0,
        size_class_h: 0,
        viewport_w_px: 0,
        viewport_h_px: 0,
        modalities: 0,
        gamepad_count: 0,
        audio_channels: args.channels.min(255) as u8,
        audio_rate_hz: args.sample_rate,
        epoch,
        authority: surface_traits::AUTHORITY_HOST,
        display_count: 0,
        dpr_eighths: surface_traits::DPR_UNREPORTED,
        // No display: nothing to be seen or hidden.
        visibility: surface_traits::VIS_FOCUSED,
    })
}

/// The record that states whether the stream is heard: a `SurfaceTraits`
/// CONDITIONS record, `heard` while an output device is open and nothing
/// where one should be is `AUDIO_INTERRUPTED`.
pub fn sound_record(heard: bool, epoch: u32) -> [u8; surface_traits::EVENT_SIZE] {
    surface_traits::encode_conditions(&surface_traits::Conditions {
        audio_state: if heard {
            surface_traits::AUDIO_RUNNING
        } else {
            surface_traits::AUDIO_INTERRUPTED
        },
        epoch,
        ..surface_traits::Conditions::default()
    })
}
