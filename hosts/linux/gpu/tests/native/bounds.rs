//! What the provider keeps is bounded, and what it says it gave back is gone:
//! the outcomes a caller leaves lying, the budget one request may ask for,
//! the object of a resource destroyed while the device still uses it, and what
//! the provider keeps beside the textures of a caller's.

use super::*;
use fluxor_provider_gpu::OUTCOME_PIECE;

/// More than a step leaves in a caller's hands: it adds nothing to two pieces,
/// and to less it adds runs of a record's length at most.
const HELD: usize = 2 * OUTCOME_PIECE + MAX_RECORD;

#[test]
fn outcomes_nobody_takes_hold_the_requests_back() {
    // Several times what the command buffer, the outcome ring and the
    // caller's own pieces take together.
    const MOST: u64 = 200_000;
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let mut owed = Vec::new();
    let mut asked = 0;
    // A query is answered where it is admitted, with its facts or, once every
    // fence is held, with a refusal: nothing here waits for the device.
    for _ in 0..100 {
        while asked < MOST {
            let n = req_query_caps(&mut rec, asked + 1).unwrap();
            if p.inner.command_space() < n {
                break;
            }
            assert_eq!(p.inner.feed(&rec[..n]), n);
            asked += 1;
        }
        p.inner.step(&mut owed);
        assert!(
            owed.len() < HELD,
            "{} bytes pile up unread after {asked} requests",
            owed.len()
        );
    }
    assert!(asked < MOST, "every request was taken, and no answer read");
    assert!(p.inner.holds_outcomes(), "the ring holds the rest");

    // Held back is not lost: each request taken is answered, in its turn.
    let mut next = 1;
    for _ in 0..1000 {
        let mut off = 0;
        while let Some((outcome, used)) = decode_outcome(&owed[off..]).expect("decodes") {
            off += used;
            if let Rec::Caps(corr, _) | Rec::Rejected(corr, _) = Rec::from(outcome) {
                assert_eq!(corr, next, "the next request's answer");
                next += 1;
            }
        }
        assert_eq!(off, owed.len(), "whole records only");
        owed.clear();
        if next > asked {
            break;
        }
        p.inner.step(&mut owed);
    }
    assert_eq!(next, asked + 1, "an answer for every request");
    assert!(!p.inner.holds_outcomes(), "nothing is left behind");
}

/// Ask for a buffer of `size` bytes, answering the reason it is refused with.
fn refusal(p: &mut Provider, corr: u64, size: u64) -> Option<u16> {
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_create_buffer(
        &mut rec,
        corr,
        size,
        USAGE_STORAGE,
        RIGHT_ALL,
        RESIDENCY_RESIDENT,
    )
    .unwrap();
    p.send(&rec[..n]);
    let recs = p.drain();
    let reason = recs.iter().find_map(|r| match r {
        Rec::Rejected(c, reason) if *c == corr => Some(*reason),
        _ => None,
    });
    assert!(reason.is_some() || completed(&recs, corr), "{recs:?}");
    reason
}

#[test]
fn more_than_the_whole_budget_is_oversize_and_more_than_is_left_is_exhausted() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let caps = caps(&mut p);
    // Vulkan has every adapter take a storage buffer of 128 MiB, twice the
    // budget here, so the budget is what bounds one allocation.
    for at in [CAPS_MAX_ALLOC_BYTES, CAPS_MAX_RESIDENT_BYTES] {
        assert_eq!(le::u64_at(&caps, at), Some(RESIDENT), "the fact at {at}");
    }
    let mut ids = Ids(100);
    assert_eq!(
        refusal(&mut p, ids.next(), RESIDENT + 4),
        Some(REASON_OVERSIZE),
        "it never fits"
    );
    let half = RESIDENT / 2 + 4096;
    let held = buffer(&mut p, ids.next(), half, USAGE_STORAGE);
    assert_eq!(
        refusal(&mut p, ids.next(), half),
        Some(REASON_RESOURCE_EXHAUSTED),
        "it does not fit beside the first"
    );
    release(&mut p, ids.next(), OP_DESTROY_RESOURCE, held);
    assert_eq!(refusal(&mut p, ids.next(), half), None, "it fits now");
}

#[test]
fn a_texture_destroyed_while_it_is_read_goes_once_when_the_read_ends() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let usage = USAGE_COPY_SRC | USAGE_COPY_DST | USAGE_MAP_READ;
    let rights = RIGHT_READ | RIGHT_WRITE | RIGHT_MAP;
    let desc = tex2d(16, 16, FORMAT_RGBA8_UNORM, usage);
    let size = bytes_of(&desc);
    let texture = texture_of(&mut p, ids.next(), &desc);
    let texels = view(&mut p, ids.next(), texture, size, usage, rights);
    let picture: Vec<u8> = (0..size as usize).map(|i| (i * 7 + 3) as u8).collect();
    upload_all(&mut p, ids.next(), texels, &picture);

    // One step admits both, and the device's answers are applied before a
    // step admits anything: the read is in flight when the destruction is
    // asked for, however fast the device is.
    let (read, destroyed) = (ids.next(), ids.next());
    let mut rec = [0u8; MAX_FIXED_REQUEST];
    let n = req_readback(&mut rec, read, texels, 0, size as u32).unwrap();
    let mut both = rec[..n].to_vec();
    let n = req_handle_op(&mut rec, destroyed, OP_DESTROY_RESOURCE, texture).unwrap();
    both.extend_from_slice(&rec[..n]);
    assert_eq!(p.inner.feed(&both), both.len());
    p.pump(1);
    let recs = p.drain();
    assert_ok(&recs, destroyed, "the destruction, answered at once,");
    assert!(!completed(&recs, read), "the read has yet to end: {recs:?}");
    assert_eq!(
        result_of(&mut p, recs, read, size as usize),
        picture,
        "the texture stays until the read has ended"
    );

    // The slot is given out again. A texture left behind in it would take the
    // new buffer's uploads and answer its reads, and it is too small for them.
    const LEN: usize = 4096;
    let next = buffer(&mut p, ids.next(), LEN as u64, usage);
    assert_eq!(handle_index(next), handle_index(texture), "the same slot");
    let bytes = view(&mut p, ids.next(), next, LEN as u64, usage, rights);
    let words: Vec<u8> = (0..LEN).map(|i| (i * 5 + 1) as u8).collect();
    upload_all(&mut p, ids.next(), bytes, &words);
    assert_eq!(read_all(&mut p, ids.next(), bytes, LEN), words);
    // Destroying the slot's object a second time would take the buffer.
    p.pump(50);
    assert_eq!(
        read_all(&mut p, ids.next(), bytes, LEN),
        words,
        "the buffer outlives the texture before it"
    );
}

/// Clear `target` to blue and draw three of `vertices` in it, `first` on, in a
/// pass with a depth attachment: whether they are seen in its middle. The
/// correlations are `corr` and the two after it.
fn seen(
    p: &mut Provider,
    corr: u64,
    pipe: u64,
    vertices: u64,
    first: u32,
    target: u64,
    clear_depth: u32,
) -> bool {
    let mut items = [0u8; 512];
    let flags = PASS_CLEAR_COLOUR | PASS_DEPTH | clear_depth;
    let mut at = item_begin_pass(&mut items, target, flags, CLEAR_BLUE).unwrap();
    let draw = DrawGeometry {
        vertex: vertices,
        index: HANDLE_NONE,
        first,
        count: 3,
        instances: 1,
    };
    at += item_draw(&mut items[at..], pipe, &[], &draw).unwrap();
    at += item_end_pass(&mut items[at..]).unwrap();
    submit(p, corr, QUEUE_RASTER, &[], &items[..at]);
    let middle = texel(&read_target(p, corr + 1, target), SIDE / 2, SIDE / 2);
    assert!(middle == RED || middle == BLUE, "{middle:?}");
    middle == RED
}

/// A pass's depth attachment is the provider's and in no client's budget, so
/// a client whose target changes size could leave one behind at each. It shows
/// in a pass that does not clear depth: the attachment an earlier pass drew
/// in lets what is nearer through, and a fresh one, which is zero throughout,
/// lets nothing through.
#[test]
fn a_depth_attachment_goes_with_the_last_texture_of_its_extent() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let pipe = raster_pipeline(&mut p, &triangle_state(true), ids.next());
    // Three triangles over the whole target, each nearer than the last.
    let mut verts = Vec::new();
    for depth in [0.75, 0.5, 0.25] {
        for [x, y] in [[-3.0, -1.0], [3.0, -1.0], [0.0, 3.0]] {
            verts.extend_from_slice(&[x, y, depth, 1.0, 0.0, 0.0]);
        }
    }
    let (_buffer, verts) = geometry(&mut p, ids.next(), &verts);
    let first = render_target(&mut p, ids.next());
    let second = render_target(&mut p, ids.next());

    let far = PASS_CLEAR_DEPTH;
    assert!(
        seen(&mut p, ids.next(), pipe, verts, 0, first, far),
        "in front of the far plane"
    );
    release(&mut p, ids.next(), OP_DESTROY_RESOURCE, first);
    assert!(
        seen(&mut p, ids.next(), pipe, verts, 3, second, 0),
        "another texture of the extent is there, and so is the attachment"
    );
    release(&mut p, ids.next(), OP_DESTROY_RESOURCE, second);
    let third = render_target(&mut p, ids.next());
    assert!(
        !seen(&mut p, ids.next(), pipe, verts, 6, third, 0),
        "the attachment outlived every texture of its extent"
    );
}

#[test]
fn an_upload_of_some_rows_leaves_the_rest_of_the_texture() {
    let Some(mut p) = open() else {
        eprintln!("no Vulkan adapter on this machine — skipping");
        return;
    };
    let mut ids = Ids(100);
    let usage = USAGE_COPY_SRC | USAGE_COPY_DST | USAGE_MAP_READ;
    let rights = RIGHT_READ | RIGHT_WRITE | RIGHT_MAP;
    // Rows of 20 bytes, then of 8: 5 by 3 texels, and a level of 2 by 1.
    let desc = TextureDesc {
        mip_levels: 2,
        ..tex2d(5, 3, FORMAT_RGBA8_UNORM, usage)
    };
    let size = bytes_of(&desc) as usize;
    assert_eq!(size, 3 * 20 + 8);
    let texture = texture_of(&mut p, ids.next(), &desc);
    let texels = view(&mut p, ids.next(), texture, size as u64, usage, rights);
    let mut held: Vec<u8> = (0..size).map(|i| (i * 7 + 3) as u8).collect();
    upload_all(&mut p, ids.next(), texels, &held);

    let mut rec = [0u8; 256];
    // The middle row, then the last of the level with the next level's.
    for (at, len, fill) in [(20, 20, 0xA5), (40, 28, 0x5A)] {
        let some = vec![fill; len];
        let corr = ids.next();
        let n = req_upload(&mut rec, corr, texels, at as u64, &some).unwrap();
        p.send(&rec[..n]);
        assert_ok(&p.drain(), corr, "an upload of whole rows");
        held[at..at + len].copy_from_slice(&some);
        assert_eq!(
            read_all(&mut p, ids.next(), texels, size),
            held,
            "{len} bytes at {at}"
        );
    }
    // Part of a row is no upload, and changes nothing.
    let corr = ids.next();
    let n = req_upload(&mut rec, corr, texels, 24, &[0; 16]).unwrap();
    p.send(&rec[..n]);
    assert!(p
        .drain()
        .contains(&Rec::Rejected(corr, REASON_BAD_ALIGNMENT)));
    assert_eq!(read_all(&mut p, ids.next(), texels, size), held);
}
