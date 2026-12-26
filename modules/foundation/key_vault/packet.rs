// ── Packets ─────────────────────────────────────────────────────────────
//
// `SEAL_PACKET` and `OPEN_PACKET`: one packet in place under a packet key,
// answered whole by the call that asks. What a packet costs is known from
// its lengths, so one the call's share cannot hold is refused before a byte
// of it is touched.
//
// `DERIVE_KEYSTREAM`: a packet key made from a secret, priced and answered
// the same way.
//
// A key's expansion is a third of a short packet on a core without AES
// instructions, so `packet_keys` of them are kept expanded, each from the
// moment its key is stored until its slot is zeroised. A key past that
// number is expanded by every call.

use fluxor_sdk::crypto::packet as pkt;

/// The packet cipher of `suite`; `None` for every other suite.
const fn packet_suite(suite: u16) -> Option<pkt::Suite> {
    match suite {
        kv::suite::AES128_CTR_HMAC_SHA1_80 => Some(pkt::Suite::Aes128CtrHmacSha1),
        kv::suite::AES128_GCM_SALTED => Some(pkt::Suite::Aes128Gcm),
        kv::suite::AES256_GCM_SALTED => Some(pkt::Suite::Aes256Gcm),
        _ => None,
    }
}

/// A packet key kept expanded.
struct KeptKey {
    taken: bool,
    key: pkt::PacketKey,
}

/// The heap one takes (`[capacities] heap_per_param`, tag 11).
const _: () = assert!(core::mem::size_of::<KeptKey>() <= 376);

/// The kept keys; none without `packet_keys`.
fn kept_keys(s: &mut State) -> &mut [KeptKey] {
    if s.packet_keys.is_null() {
        return &mut [];
    }
    // SAFETY: as `slots`: `n_packet_keys` entries of this instance's heap,
    // each written at construction.
    unsafe { core::slice::from_raw_parts_mut(s.packet_keys, usize::from(s.n_packet_keys)) }
}

/// Every place empty.
fn kept_init(s: &mut State) {
    for i in 0..usize::from(s.n_packet_keys) {
        let empty = KeptKey {
            taken: false,
            key: pkt::PacketKey::zeroed(),
        };
        // SAFETY: `i` is inside the table `construct` just took.
        unsafe { s.packet_keys.add(i).write(empty) };
    }
}

/// Keep slot `i`'s key expanded, if it is a packet key and there is room.
fn kept_add(s: &mut State, i: usize) {
    let sl = slots(s)[i];
    let Some(suite) = packet_suite(sl.suite) else {
        return;
    };
    let Some(at) = kept_keys(s).iter().position(|k| !k.taken) else {
        return;
    };
    let k = &mut kept_keys(s)[at];
    if k.key.expand(suite, &sl.data[..usize::from(sl.key_len)]) {
        k.taken = true;
        slots(s)[i].kept = at as u16 + 1;
    }
}

/// Wipe slot `i`'s expanded key, if one is kept.
fn kept_drop(s: &mut State, i: usize) {
    let at = usize::from(core::mem::take(&mut slots(s)[i].kept));
    if let Some(k) = at.checked_sub(1).and_then(|at| kept_keys(s).get_mut(at)) {
        k.key.wipe();
        k.taken = false;
    }
}

/// Seal or open slot `idx`'s packet `data`: what the contract says of
/// `SEAL_PACKET` and `OPEN_PACKET`.
fn packet_op(s: &mut State, idx: usize, seal: bool, arg: &mut [u8], data: &mut [u8]) -> i32 {
    use kv::packet as p;
    let sl = slots(s)[idx];
    let Some(suite) = packet_suite(sl.suite) else {
        return INVALID;
    };
    if !sl.permits(if seal {
        kv::usage::SEAL
    } else {
        kv::usage::OPEN
    }) {
        return DENIED;
    }
    let Some(req) = p::parse(arg) else {
        return INVALID;
    };
    if data.len() > p::MAX_LEN || req.head_len > data.len() {
        return INVALID;
    }
    let mut work = pkt::cost::packet(suite, req.head_len, data.len(), req.tail.len());
    if sl.kept == 0 {
        work = work.saturating_add(pkt::cost::expand(suite));
    }
    if !call_meter(s, fluxor_sdk::crypto::pace::VAULT_CALL_OVERHEAD).holds(pkt::cost::price(work)) {
        return TIMED_OUT;
    }
    let kept = usize::from(sl.kept)
        .checked_sub(1)
        .and_then(|at| kept_keys(s).get(at));
    if let Some(k) = kept {
        return packet_run(&k.key, suite, seal, arg, data);
    }
    let Some(mut key) = pkt::PacketKey::new(suite, &sl.data[..usize::from(sl.key_len)]) else {
        return FAILED;
    };
    let answer = packet_run(&key, suite, seal, arg, data);
    key.wipe();
    answer
}

/// [`packet_op`]'s work under the expanded `key`.
fn packet_run(
    key: &pkt::PacketKey,
    suite: pkt::Suite,
    seal: bool,
    arg: &mut [u8],
    data: &mut [u8],
) -> i32 {
    use kv::packet as p;
    let Some(req) = p::parse(arg) else {
        return INVALID;
    };
    if seal {
        match key.seal(&req.nonce, req.head_len, req.tail, data) {
            Some(tag) => {
                p::set_tag(arg, &tag);
                suite.tag_len() as i32
            }
            None => INVALID,
        }
    } else if key.open(&req.nonce, req.head_len, req.tail, data, &req.tag) {
        0
    } else {
        INVALID
    }
}

/// The bytes of a slot's key that `(offset, length)` names, `None` past
/// its end.
fn key_range(sl: &Slot, (off, len): (u8, u8)) -> Option<&[u8]> {
    let off = usize::from(off);
    sl.data
        .get(..usize::from(sl.key_len))?
        .get(off..off + usize::from(len))
}

/// `DERIVE_KEYSTREAM` from slot `idx`, by a call that may spend `share`.
fn derive_keystream(s: &mut State, idx: usize, arg: &[u8], share: &Meter) -> i32 {
    let sl = &slots(s)[idx];
    if sl.suite != kv::suite::SECRET {
        return INVALID;
    }
    if !sl.permits(kv::usage::DERIVE) {
        return DENIED;
    }
    let Some(req) = kv::derive_keystream::parse(arg) else {
        return INVALID;
    };
    if key_range(sl, req.key).is_none() || key_range(sl, req.salt).is_none() {
        return INVALID;
    }
    let Some(suite) = packet_suite(req.suite) else {
        return INVALID;
    };
    let len = suite.key_len();
    if req.len() != len || req.usage == 0 || req.usage & !suite_usage(req.suite) != 0 {
        return INVALID;
    }
    let mut work = pkt::cost::keystream_key(
        usize::from(req.key.1),
        req.parts().map(|p| usize::from(p.len)),
    );
    if kept_keys(s).iter().any(|k| !k.taken) {
        work = work.saturating_add(pkt::cost::expand(suite));
    }
    if !share.holds(pkt::cost::price(work)) {
        return TIMED_OUT;
    }
    let Some((c, scope)) = caller_scope(s) else {
        return INVALID;
    };
    let Some(new) = alloc_slot(s) else {
        return NO_MEMORY;
    };
    let mut key = [0u8; record::MAX_KEY];
    let sl = &slots(s)[idx];
    let made = match (key_range(sl, req.key), key_range(sl, req.salt)) {
        (Some(k), Some(salt)) => pkt::keystream_key(
            k,
            salt,
            req.parts().map(|p| (p.nonce, usize::from(p.len))),
            &mut key[..len],
        ),
        _ => false,
    };
    if !made {
        zeroize(&mut key);
        return FAILED;
    }
    fill_slot(s, new, req.suite, req.usage, &key[..len], FLAG_IN_USE);
    zeroize(&mut key);
    mint(s, new, c, scope)
}
