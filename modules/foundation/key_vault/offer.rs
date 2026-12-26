// ── Handing a key over ──────────────────────────────────────────────────
//
// `OFFER` puts a key up under sixteen random bytes for a while; `TAKE`
// makes it the key of whoever presents them. The slot stays where it is and
// changes hands: its owner is written anew and its turn moves on, so the
// giver's handle, which carries the turn it was minted under, names nothing
// from then on, whoever holds the slot next.

/// `OFFER` of slot `idx`.
fn offer(s: &mut State, idx: usize, arg: &mut [u8]) -> i32 {
    let Some(limit_ms) = kv::offer::parse(arg) else {
        return INVALID;
    };
    // A label hands its key to whoever of its type opens it next.
    if slots(s)[idx].label_len != 0 {
        return INVALID;
    }
    let mut token = [0u8; kv::offer::TOKEN_LEN];
    if !random(s, &mut token) {
        return FAILED;
    }
    let until = now_ms(s).saturating_add(u64::from(limit_ms));
    // Work the giver left on the key ends with its hold on it.
    drop_jobs_of(s, idx);
    let sl = &mut slots(s)[idx];
    sl.offer = token;
    sl.offer_until = until;
    sl.flags |= FLAG_OFFERED;
    s.offers = s.offers.saturating_add(1);
    arg.copy_from_slice(&token);
    kv::offer::TOKEN_LEN as i32
}

/// Take slot `i` off offer.
fn offer_end(s: &mut State, i: usize) {
    let sl = &mut slots(s)[i];
    if sl.flags & FLAG_OFFERED != 0 {
        sl.flags &= !FLAG_OFFERED;
        sl.offer = [0; kv::offer::TOKEN_LEN];
        sl.offer_until = 0;
        s.offers = s.offers.saturating_sub(1);
    }
}

/// `TAKE`.
fn take(s: &mut State, arg: &[u8]) -> i32 {
    let Some(token) = kv::offer::token(arg) else {
        return INVALID;
    };
    let Some((who, scope)) = caller_scope(s) else {
        return INVALID;
    };
    offers_expire(s);
    // Every slot is compared, and each in constant time: how long a wrong
    // token takes says nothing about a right one.
    let mut found = None;
    for (i, sl) in slots(s).iter().enumerate() {
        let mut diff = 0u8;
        for (a, b) in sl.offer.iter().zip(&token) {
            diff |= a ^ b;
        }
        if diff == 0 && sl.in_use() && sl.flags & FLAG_OFFERED != 0 {
            found = Some(i);
        }
    }
    let Some(i) = found else {
        return NOT_FOUND;
    };
    if caller_owner(s) != slots(s)[i].owner {
        return DENIED;
    }
    offer_end(s, i);
    let sl = &mut slots(s)[i];
    sl.turn = (sl.turn + 1) & MAX_TURN;
    mint(s, i, who, scope)
}

/// Zeroise every key on offer whose time is up or whose giver is gone.
fn offers_expire(s: &mut State) {
    if s.offers == 0 {
        return;
    }
    let now = now_ms(s);
    for i in 0..usize::from(s.n_slots) {
        let sl = slots(s)[i];
        if sl.flags & FLAG_OFFERED != 0
            && (now >= sl.offer_until || !occupancy_live(s, &sl.occupancy))
        {
            zeroise_slot(s, i);
        }
    }
}

/// Milliseconds until the next key on offer is due to go, `None` with none.
fn offers_due_ms(s: &State) -> Option<u32> {
    if s.offers == 0 {
        return None;
    }
    let now = now_ms(s);
    slots_ro(s)
        .iter()
        .filter(|sl| sl.flags & FLAG_OFFERED != 0)
        .map(|sl| sl.offer_until.saturating_sub(now).min(u64::from(u32::MAX)) as u32)
        .min()
}
