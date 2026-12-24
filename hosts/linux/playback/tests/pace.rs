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
    // Its lead has waited, and a look for more finds none: it starts, its
    // samples are due a moment later, and what is due in the second
    // afterwards is silence.
    assert_eq!(p.next(&a, 100_000), None, "more is looked for first");
    assert_eq!(p.start_us(), None);
    assert_eq!(
        p.next(&a, 100_010),
        None,
        "it starts now; nothing is due yet"
    );
    assert_eq!(p.start_us(), Some(100_010));
    assert!(matches!(p.next(&a, 110_000), Some(Piece::Samples(_))));
    assert!(matches!(p.next(&a, 1_100_000), Some(Piece::Silence(_))));
    assert!(p.written() > 400);
}

/// A sink the host held up past a gathering stream's wait looks for more of
/// it before it plays, and the silence it owes goes ahead of the stream:
/// the stream follows whole, at its rate, from then.
#[test]
fn a_held_up_sink_charges_no_silence_to_the_stream_it_gathers() {
    let a = args("clock");
    let mut p = Pacer::new();
    // A first stream of one frame starts the clock and is over.
    p.take(&[1u8; 4]);
    assert_eq!(p.next(&a, 0), None);
    assert_eq!(p.next(&a, 100_000), None);
    assert_eq!(p.next(&a, 100_001), None);
    let mut t = 110_000;
    while p.next(&a, t).is_some() {}
    // The second's first write is taken, then the sink is not run for
    // 300 ms. What it takes next is one record more.
    p.take(&[2u8; 468]);
    assert_eq!(p.next(&a, t), None, "it gathers");
    t += 300_000;
    p.take(&[2u8; AUDIO_PIECE]);
    let mut out = Vec::new();
    let mut offered = 468 + AUDIO_PIECE;
    let drain = |p: &mut Pacer, t: u64, out: &mut Vec<u8>| match p.next(&a, t) {
        Some(Piece::Samples(b)) => out.extend(b),
        Some(Piece::Silence(n)) => out.resize(out.len() + n, 0),
        None => {}
    };
    // From here each call follows a look that finds a record more.
    while offered < 100_000 {
        drain(&mut p, t, &mut out);
        if p.takes(&a) {
            p.take(&[2u8; AUDIO_PIECE]);
            offered += AUDIO_PIECE;
        }
        t += 100;
    }
    while p.pending() > 0 {
        t += 5_000;
        drain(&mut p, t, &mut out);
    }
    let first = out.iter().position(|&b| b == 2).unwrap();
    // 192 bytes a millisecond: the 300 it was not run for, and less than
    // one it looked for more in.
    assert!(
        (300 * 192..301 * 192).contains(&first),
        "{first} bytes of silence go ahead of the stream"
    );
    assert!(
        out[first..first + offered].iter().all(|&b| b == 2),
        "silence inside the stream"
    );
}
