// A ClientHello that arrives in fragments (RFC 9147 §5.5) before any
// session exists to hold it. A stateless server owes such a peer nothing,
// so what it lends is fixed: a few buffers for the whole instance, each
// given up a second after its first fragment. A hello that arrives in one
// fragment never comes here.
//
// Which bytes have arrived is kept a bit each, so fragments of any size
// may come repeated, overlapping and in any order.

/// Longest ClientHello body taken in fragments.
const HELLO_BODY_MAX: usize = 2048;
/// Fragmented hellos an instance reassembles at once.
const HELLO_SLOTS: usize = if cfg!(target_arch = "aarch64") { 4 } else { 2 };
/// A hello still incomplete this long after its first fragment is given up:
/// its fragments leave the peer in one burst.
const HELLO_GIVE_UP_MS: u64 = 1000;

/// One hello under reassembly. Zeroed memory is a free one.
struct HelloSlot {
    live: bool,
    ip: [u8; 4],
    port: u16,
    message_seq: u16,
    len: u16,
    /// Body bytes that have arrived.
    have: u16,
    due_ms: u64,
    seen: [u32; HELLO_BODY_MAX / 32],
    body: [u8; HELLO_BODY_MAX],
}

impl HelloSlot {
    fn of(&self, ip: &[u8; 4], port: u16) -> bool {
        self.live && self.ip == *ip && self.port == port
    }

    fn open(&mut self, ip: &[u8; 4], port: u16, f: &HsFrag, now: u64) {
        self.live = true;
        self.ip = *ip;
        self.port = port;
        self.message_seq = f.message_seq;
        self.len = f.msg_len as u16;
        self.have = 0;
        self.due_ms = now.saturating_add(HELLO_GIVE_UP_MS);
        self.seen = [0; HELLO_BODY_MAX / 32];
    }

    /// Whether `part` at `off` agrees with every byte of it already held: a
    /// peer that starts another hello from the same port sends one that
    /// does not.
    fn agrees(&self, off: usize, part: &[u8]) -> bool {
        let mut i = 0;
        while i < part.len() {
            let at = off + i;
            if at >= HELLO_BODY_MAX
                || (self.seen[at / 32] & (1 << (at % 32)) != 0 && self.body[at] != part[i])
            {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Take `part` at `off`; whether the hello is whole.
    fn add(&mut self, off: usize, part: &[u8]) -> bool {
        let mut i = 0;
        while i < part.len() && off + i < HELLO_BODY_MAX {
            let at = off + i;
            let bit = 1u32 << (at % 32);
            if self.seen[at / 32] & bit == 0 {
                self.seen[at / 32] |= bit;
                self.body[at] = part[i];
                self.have += 1;
            }
            i += 1;
        }
        self.have == self.len
    }
}

/// Take one fragment of a hello from `(ip, port)` that did not arrive
/// whole: the slot that now holds all of it, or `None`. The caller frees
/// the slot (`live`) once it has read the body. What is dropped is counted:
/// a hello longer than a slot holds, a fragment of a hello the peer has
/// moved on from, and a hello whose slot is taken for another.
fn hello_take(
    slots: &mut [HelloSlot],
    dropped: &mut u32,
    ip: &[u8; 4],
    port: u16,
    f: &HsFrag,
    part: &[u8],
    now: u64,
) -> Option<usize> {
    if f.msg_len > HELLO_BODY_MAX || f.frag_off + part.len() > f.msg_len || slots.is_empty() {
        *dropped = dropped.wrapping_add(1);
        return None;
    }
    let mut mine = None;
    // Where a new one goes: a free slot, else the one begun longest ago. A
    // hello's fragments arrive together, so the oldest is the least likely
    // to be completed.
    let mut place = 0;
    let mut i = 0;
    while i < slots.len() {
        if slots[i].of(ip, port) {
            mine = Some(i);
        }
        if slots[place].live && (!slots[i].live || slots[i].due_ms < slots[place].due_ms) {
            place = i;
        }
        i += 1;
    }
    let at = match mine {
        Some(i) if f.message_seq < slots[i].message_seq => {
            *dropped = dropped.wrapping_add(1);
            return None;
        }
        Some(i)
            if f.message_seq == slots[i].message_seq
                && f.msg_len == usize::from(slots[i].len)
                && now < slots[i].due_ms
                && slots[i].agrees(f.frag_off, part) =>
        {
            i
        }
        other => {
            let i = other.unwrap_or(place);
            if slots[i].live {
                *dropped = dropped.wrapping_add(1);
            }
            slots[i].open(ip, port, f, now);
            i
        }
    };
    slots[at].add(f.frag_off, part).then_some(at)
}

/// Give up every hello whose time has passed, counted.
fn hello_expire(slots: &mut [HelloSlot], dropped: &mut u32, now: u64) {
    for h in slots.iter_mut() {
        if h.live && now >= h.due_ms {
            h.live = false;
            *dropped = dropped.wrapping_add(1);
        }
    }
}

/// When the next unfinished hello is given up.
fn hello_next_due(slots: &[HelloSlot]) -> Option<u64> {
    slots.iter().filter(|h| h.live).map(|h| h.due_ms).min()
}
