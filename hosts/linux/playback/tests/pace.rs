//! What paces a file mode: under `pace=clock` what is due at the rate, with
//! silence between streams; under `pace=input` every sample taken, at once.

use fluxor_provider_playback::sink::{Args, Pace, Pacer, Piece, AUDIO_PIECE};

fn args(pace: &str) -> Args {
    Args::parse(&format!(
        "mode=null sample_rate=48000 channels=2 pace={pace}"
    ))
    .unwrap()
}

#[test]
fn the_pace_argument_is_clock_or_input() {
    assert_eq!(args("clock").pace, Pace::Clock);
    assert_eq!(args("input").pace, Pace::Input);
    assert_eq!(
        Args::parse("mode=null").unwrap().pace,
        Pace::Clock,
        "the default is the clock"
    );
    let e = Args::parse("mode=null pace=device").unwrap_err();
    assert!(e.contains("`pace`"), "{e}");
}

/// Under `input` a slow stream is handed out whole as it arrives, however
/// the clock stands: no lead gathers, no silence fills, and the bytes
/// written are the samples alone.
#[test]
fn input_pace_hands_out_every_sample_at_once_and_never_fills() {
    let a = args("input");
    let mut p = Pacer::new();
    assert_eq!(p.next(&a, 0), None, "nothing taken, nothing due");
    assert_eq!(p.start_us(), None);
    let mut written = Vec::new();
    // Three records, each a pause of a second apart, with more than a piece
    // in the last.
    let recs = [vec![1u8; 400], vec![2u8; 4], vec![3u8; 3 * AUDIO_PIECE]];
    for (i, rec) in recs.iter().enumerate() {
        let now = 1_000_000 * (i as u64 + 1);
        p.take(rec);
        match p.next(&a, now) {
            Some(Piece::Samples(b)) => written.extend(b),
            other => panic!("record {i}: {other:?}, not its samples"),
        }
        assert_eq!(p.next(&a, now + 999_000), None, "record {i}: a pause fills");
        assert_eq!(p.pending(), 0);
    }
    assert_eq!(written, recs.concat());
    assert_eq!(p.written(), written.len() as u64);
    assert_eq!(
        p.start_us(),
        Some(1_000_000),
        "the clock starts at the first sample"
    );
    assert!(p.rest().is_empty());
}

/// Under `clock` the same stream gathers its lead, then silence fills its
/// pauses.
#[test]
fn clock_pace_fills_a_pause_with_silence() {
    let a = args("clock");
    let mut p = Pacer::new();
    p.take(&[1u8; 400]);
    assert_eq!(p.next(&a, 0), None, "a short write gathers its lead");
    // Its lead has waited: it starts, its samples are due a moment later,
    // and what is due in the second afterwards is silence.
    assert_eq!(
        p.next(&a, 100_000),
        None,
        "it starts now; nothing is due yet"
    );
    assert!(matches!(p.next(&a, 110_000), Some(Piece::Samples(_))));
    assert!(matches!(p.next(&a, 1_100_000), Some(Piece::Silence(_))));
    assert!(p.written() > 400);
}
