//! The sink's `audio` intake: a format record (`audio_sample::format`) is a
//! rate, never samples.

use std::io::{Cursor, Seek, SeekFrom, Write};

use fluxor_abi::contracts::audio_sample::format;
use fluxor_contracts::channel_table::{self, framing, Entry};
use fluxor_provider_playback::sink::{self, Args, Intake, Took};

fn args(rate: u32) -> Args {
    Args::parse(&format!("mode=null sample_rate={rate} channels=2")).unwrap()
}

/// `frames` stereo frames, frame `n` the sample `start + n` on both channels.
fn ramp(start: i16, frames: usize) -> Vec<u8> {
    (0..frames)
        .flat_map(|n| {
            let b = (start + n as i16).to_le_bytes();
            [b[0], b[1], b[0], b[1]]
        })
        .collect()
}

/// A stream with format records yields a WAV with only the samples.
#[test]
fn a_stream_with_format_records_yields_a_wav_of_only_its_samples() {
    let a = args(48_000);
    let mut intake = Intake::new(&a);
    let stream = [
        format::encode(48_000).to_vec(),
        ramp(0, 100),
        format::encode(48_000).to_vec(),
        ramp(100, 100),
    ];
    let mut pcm = Vec::new();
    for rec in &stream {
        assert_eq!(intake.take(rec, &mut pcm), Took::Samples);
    }
    intake.finish(&mut pcm);

    let mut wav = Cursor::new(Vec::new());
    sink::write_wav_header(&mut wav, a.sample_rate, a.channels, 0).unwrap();
    wav.seek(SeekFrom::End(0)).unwrap();
    wav.write_all(&pcm).unwrap();
    sink::write_wav_header(&mut wav, a.sample_rate, a.channels, pcm.len() as u32).unwrap();
    let wav = wav.into_inner();
    assert_eq!(&wav[44..], &ramp(0, 200)[..]);
    assert!(!wav.windows(2).any(|w| w == format::MAGIC.to_le_bytes()));
}

/// Before its first sample the sink takes the stream's rate as its own;
/// once retuned, the samples pass unchanged.
#[test]
fn a_rate_stated_before_the_first_sample_retunes_the_sink() {
    let mut intake = Intake::new(&args(48_000));
    let mut pcm = Vec::new();
    assert_eq!(
        intake.take(&format::encode(44_100), &mut pcm),
        Took::Retune(44_100)
    );
    intake.retuned(44_100);
    assert_eq!(intake.take(&ramp(0, 64), &mut pcm), Took::Samples);
    intake.finish(&mut pcm);
    assert_eq!(pcm, ramp(0, 64));
}

/// A sink that cannot retune (or has already played) resamples the stream
/// to its own rate: twice the frames from half the rate, every value the
/// stream's or between two of its neighbours.
#[test]
fn a_stream_at_another_rate_is_resampled_to_the_sinks() {
    let mut intake = Intake::new(&args(48_000));
    let mut pcm = Vec::new();
    assert_eq!(intake.take(&ramp(0, 10), &mut pcm), Took::Samples);
    assert_eq!(
        intake.take(&format::encode(24_000), &mut pcm),
        Took::Samples,
        "a sink that has played keeps its rate"
    );
    let before = pcm.len();
    assert_eq!(before, 10 * 4);
    // Two records, so interpolation runs across their boundary.
    intake.take(&ramp(1000, 50), &mut pcm);
    intake.take(&ramp(1050, 50), &mut pcm);
    intake.finish(&mut pcm);
    let out: Vec<i16> = pcm[before..]
        .chunks_exact(2)
        .map(|b| i16::from_le_bytes([b[0], b[1]]))
        .collect();
    assert_eq!(out.len() / 2, 200);
    for (k, f) in out.chunks_exact(2).enumerate() {
        assert_eq!(f[0], f[1], "frame {k}: channels stay apart and in step");
        // Output frame k lands at input frame k/2: 1000 + k/2, interpolated.
        let want = 1000 + (k as i16 / 2).min(99);
        assert_eq!(f[0], want, "frame {k}");
    }
}

/// A rate no sink plays is refused: its samples are dropped, never played
/// at a wrong rate, until the stream states one the sink takes.
#[test]
fn a_refused_rate_drops_samples_until_a_rate_the_sink_plays() {
    let mut intake = Intake::new(&args(48_000));
    let mut pcm = Vec::new();
    assert_eq!(intake.take(&format::encode(0), &mut pcm), Took::Refused(0));
    assert_eq!(intake.stream_rate(), None);
    assert_eq!(intake.take(&ramp(0, 8), &mut pcm), Took::Dropped(32));
    assert!(pcm.is_empty());
    assert_eq!(
        intake.take(&format::encode(48_000), &mut pcm),
        Took::Samples
    );
    assert_eq!(intake.take(&ramp(8, 8), &mut pcm), Took::Samples);
    assert_eq!(pcm, ramp(8, 8));
}

/// The lane keeps the stream's records: `audio` is a mailbox port, one
/// graph-edge record per lane record, so a format record never runs into
/// the samples around it as a byte stream's pieces would.
#[test]
fn the_audio_port_keeps_record_boundaries() {
    let mut table = [Entry::EMPTY; 2];
    let n = channel_table::parse_into(sink::ports().as_bytes(), u32::MAX, &mut table).unwrap();
    assert_eq!(n, 2);
    assert_eq!(table[sink::ch::AUDIO].framing, framing::MAILBOX);
}
