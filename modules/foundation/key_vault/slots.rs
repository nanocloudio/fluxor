// ── Key slots and who holds them ────────────────────────────────────────
//
// A handle names one key for one owner. The vault answers a slot's index
// and the turn the slot is on; the kernel wraps it in a handle whose
// generation guards a caller's staleness. A turn ends when a key changes
// hands (`offer.rs`), so the handle its giver still holds names nothing.
// The slot records the module occupancy that created it, so a handle is
// useless to any other module, and every slot-bound op resolves its handle
// through `resolve`, which checks all of that before anything touches key
// material.

/// Most slots an instance may hold: the handle word's index field.
const MAX_HANDLE_SLOTS: usize = 1 << HANDLE_SLOT_BITS;
/// The handle word: the slot's index, and above it the turn the slot is on.
const HANDLE_SLOT_BITS: u32 = 12;
/// Highest turn, after which the first comes again: what is left of a
/// handle that is never negative.
const MAX_TURN: u32 = (1 << (31 - HANDLE_SLOT_BITS)) - 1;
/// Largest key a slot holds: a secret keys are derived from. What a record
/// keeps on the medium, or a wrapped key carries, is shorter
/// (`record::MAX_KEY`); an RSA key lives in the RSA scratch and its slot
/// names the entry.
const MAX_KEY_BYTES: usize = kv::secret::MAX_LEN;
const _: () = assert!(MAX_KEY_BYTES >= record::MAX_KEY);
/// Longest label.
const MAX_LABEL: usize = record::MAX_LABEL;

/// The slot holds a key.
const FLAG_IN_USE: u8 = 0x01;
/// The key is a durable record and survives a restart. Reported by
/// `DESCRIBE` beside the custody and separate from it: durability and
/// isolation are different properties.
const FLAG_PERSISTED: u8 = 0x02;
/// The key is persisted readable (`seal = none`): whoever holds the medium
/// holds the key.
const FLAG_CLEAR: u8 = 0x08;
/// The key is held by the `key_custody` provider; `data[..4]` is its token
/// handle.
const FLAG_TOKEN: u8 = 0x10;
/// A token key whose owner is gone, waiting for its token handle to be
/// released (`custody_step`).
const FLAG_TOKEN_RELEASE: u8 = 0x20;
/// The key is on offer to another module (`offer.rs`): its owner may only
/// withdraw it.
const FLAG_OFFERED: u8 = 0x40;

/// The realm of a key made by node code: every module the node runs itself.
const NODE_REALM: [u8; 16] = [0; 16];

/// Where a label lives: its owner's module type within its owner's realm.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Scope {
    namespace: u32,
    realm: [u8; 16],
}

impl Scope {
    fn is_node(&self) -> bool {
        self.realm == NODE_REALM
    }
}

/// The module occupancy calling: `[idx u16][0 u16][gen u32]`, as
/// `MODULE_LIVE` takes it, and its type.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Caller {
    occupancy: [u8; 8],
    namespace: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Slot {
    flags: u8,
    key_len: u8,
    /// The key's suite (`key_vault::suite`).
    suite: u16,
    /// Permitted uses, sealed at creation and checked per operation.
    usage: u32,
    label: [u8; MAX_LABEL],
    label_len: u8,
    _pad: [u8; 3],
    /// The owning module occupancy (`Caller::occupancy`).
    occupancy: [u8; 8],
    /// The owner record (`CALLER_OWNER`) of that module, for the owner
    /// release notice.
    owner: [u8; 8],
    namespace: u32,
    realm: [u8; 16],
    /// Under `FLAG_OFFERED`: what takes the key, and until when
    /// (milliseconds since boot).
    offer: [u8; kv::offer::TOKEN_LEN],
    offer_until: u64,
    /// The turn the slot is on; it outlives the keys.
    turn: u32,
    /// The place of its expanded packet key, plus one (`packet.rs`); 0 with
    /// none kept.
    kept: u16,
    _pad1: u16,
    data: [u8; MAX_KEY_BYTES],
}

/// The heap one takes (`[capacities] heap_per_param`, tag 1).
const _: () = assert!(core::mem::size_of::<Slot>() <= 232);

impl Slot {
    fn label_bytes(&self) -> &[u8] {
        &self.label[..usize::from(self.label_len)]
    }

    fn in_use(&self) -> bool {
        self.flags & FLAG_IN_USE != 0
    }

    /// Whether this slot is filed under `label` in `scope`.
    fn filed_as(&self, scope: Scope, label: &[u8]) -> bool {
        self.in_use()
            && self.namespace == scope.namespace
            && self.realm == scope.realm
            && self.label_bytes() == label
    }

    /// Whether this slot permits `want`. An empty mask permits nothing.
    const fn permits(&self, want: u32) -> bool {
        self.usage & want == want
    }
}

/// The slot table.
fn slots(s: &mut State) -> &mut [Slot] {
    // SAFETY: `slots` names `n_slots` entries of this instance's heap, taken
    // at construction; the provider runs one call at a time.
    unsafe { core::slice::from_raw_parts_mut(s.slots, usize::from(s.n_slots)) }
}

/// The calling module, `None` when nobody is calling.
fn caller(s: &State) -> Option<Caller> {
    let mut r = [0u8; 12];
    if query(s, abi::kernel_abi::query_key::CALLER_MODULE, &mut r) != 12 {
        return None;
    }
    let mut occupancy = [0u8; 8];
    occupancy.copy_from_slice(&r[..8]);
    Some(Caller {
        occupancy,
        namespace: u32::from_le_bytes([r[8], r[9], r[10], r[11]]),
    })
}

/// The node owner's record as `CALLER_AUTHORITY` answers it: slot 0,
/// generation 0.
const NODE_AUTHORITY: [u8; 8] = [0; 8];

/// The caller's realm: the node's for a module acting with the node's
/// authority (the node's own modules and every owner admitted to act with
/// it, however many are live at once), its owner's uid otherwise.
fn caller_realm(s: &State) -> Option<[u8; 16]> {
    let mut authority = [0u8; 8];
    if query(
        s,
        abi::kernel_abi::query_key::CALLER_AUTHORITY,
        &mut authority,
    ) != 8
    {
        return None;
    }
    if authority == NODE_AUTHORITY {
        return Some(NODE_REALM);
    }
    let mut r = [0u8; 16];
    (query(s, abi::kernel_abi::query_key::CALLER_OWNER_UID, &mut r) == 16).then_some(r)
}

/// The caller's owner record.
fn caller_owner(s: &State) -> [u8; 8] {
    let mut r = [0u8; 8];
    if query(s, abi::kernel_abi::query_key::CALLER_OWNER, &mut r) != 8 {
        r = [0xFF; 8];
    }
    r
}

/// The caller's scope.
fn caller_scope(s: &State) -> Option<(Caller, Scope)> {
    let c = caller(s)?;
    let realm = caller_realm(s)?;
    Some((
        c,
        Scope {
            namespace: c.namespace,
            realm,
        },
    ))
}

/// Whether a module occupancy still stands.
fn occupancy_live(s: &State, occupancy: &[u8; 8]) -> bool {
    let mut r = *occupancy;
    query(s, abi::kernel_abi::query_key::MODULE_LIVE, &mut r) == 1
}

/// Zeroise slot `i`: its key, its jobs and its filing. A token key is kept
/// (`FLAG_TOKEN_RELEASE`) until its token handle is released.
fn zeroise_slot(s: &mut State, i: usize) {
    if i >= usize::from(s.n_slots) {
        return;
    }
    drop_jobs_of(s, i);
    offer_end(s, i);
    kept_drop(s, i);
    #[cfg(feature = "rsa")]
    rsa_release(s, i);
    let sl = &mut slots(s)[i];
    if sl.flags & FLAG_TOKEN != 0 {
        sl.flags = FLAG_TOKEN_RELEASE;
        sl.label_len = 0;
        sl.occupancy = [0xFF; 8];
        return;
    }
    zeroize(&mut sl.data);
    let generation_free = Slot {
        flags: 0,
        key_len: 0,
        suite: 0,
        usage: 0,
        label: [0; MAX_LABEL],
        label_len: 0,
        _pad: [0; 3],
        occupancy: [0xFF; 8],
        owner: [0xFF; 8],
        namespace: 0,
        realm: NODE_REALM,
        offer: [0; kv::offer::TOKEN_LEN],
        offer_until: 0,
        turn: sl.turn,
        kept: 0,
        _pad1: 0,
        data: [0; MAX_KEY_BYTES],
    };
    *sl = generation_free;
}

/// Zeroise every key whose owning occupancy has ended: no one can use,
/// destroy or reopen it, and a labelled one would keep every later instance
/// of its type out with `BUSY`.
fn reap_orphans(s: &mut State) {
    for i in 0..usize::from(s.n_slots) {
        let sl = slots(s)[i];
        if sl.in_use() && !occupancy_live(s, &sl.occupancy) {
            zeroise_slot(s, i);
        }
    }
}

/// `OWNER_RELEASED`: every key the released owner's modules hold goes.
fn owner_released(s: &mut State, arg: &[u8]) {
    let Some(rec) = arg.get(..8) else { return };
    for i in 0..usize::from(s.n_slots) {
        let sl = slots(s)[i];
        if sl.in_use() && sl.owner[..] == *rec {
            zeroise_slot(s, i);
        }
    }
    share_owner_released(s);
}

/// First free slot, after reaping the keys of modules that are gone.
fn alloc_slot(s: &mut State) -> Option<usize> {
    reap_orphans(s);
    slots(s).iter().position(|sl| sl.flags == 0)
}

/// What the kernel mints a handle to slot `i` from: its index and turn.
fn slot_handle(s: &mut State, i: usize) -> i32 {
    ((slots(s)[i].turn << HANDLE_SLOT_BITS) | i as u32) as i32
}

/// Give slot `i` to `c` in `scope` and return its handle.
fn mint(s: &mut State, i: usize, c: Caller, scope: Scope) -> i32 {
    let owner = caller_owner(s);
    let sl = &mut slots(s)[i];
    sl.occupancy = c.occupancy;
    sl.owner = owner;
    sl.namespace = scope.namespace;
    sl.realm = scope.realm;
    slot_handle(s, i)
}

/// The slot `handle` names, if the caller may use its key: as [`held`], and
/// `DENIED` for a key on offer, which its giver may only withdraw.
fn resolve(s: &mut State, handle: i32) -> Result<usize, i32> {
    let i = held(s, handle)?;
    if slots(s)[i].flags & FLAG_OFFERED != 0 {
        return Err(DENIED);
    }
    Ok(i)
}

/// The slot `handle` names, if it is the caller's: `INVALID` for something
/// that is not a vault index, `NOT_FOUND` for a key that no longer exists or
/// has changed hands, `DENIED` for another module's key.
fn held(s: &mut State, handle: i32) -> Result<usize, i32> {
    if handle < 0 {
        return Err(INVALID);
    }
    let i = handle as usize & (MAX_HANDLE_SLOTS - 1);
    if i >= usize::from(s.n_slots) {
        return Err(INVALID);
    }
    let sl = slots(s)[i];
    if !sl.in_use() || sl.turn != handle as u32 >> HANDLE_SLOT_BITS {
        return Err(NOT_FOUND);
    }
    // A key whose owner is gone no longer exists, for anyone.
    if !occupancy_live(s, &sl.occupancy) {
        zeroise_slot(s, i);
        return Err(NOT_FOUND);
    }
    match caller(s) {
        Some(c) if c.occupancy == sl.occupancy => Ok(i),
        _ => Err(DENIED),
    }
}

/// Copy `key` into slot `i` and mark it in use last, so a partial fill is
/// never observed.
fn fill_slot(s: &mut State, i: usize, suite: u16, usage: u32, key: &[u8], flags: u8) {
    derive_drop_of(s, i);
    let sl = &mut slots(s)[i];
    sl.suite = suite;
    sl.usage = usage;
    sl.key_len = key.len() as u8;
    for (j, b) in key.iter().enumerate() {
        // SAFETY: `j` is within `data` (`key.len() <= MAX_KEY_BYTES`).
        unsafe { core::ptr::write_volatile(&raw mut sl.data[j], *b) };
    }
    sl.flags = flags;
    kept_add(s, i);
}

/// File slot `i` under `label`.
fn label_slot(s: &mut State, i: usize, label: &[u8]) {
    let sl = &mut slots(s)[i];
    sl.label[..label.len()].copy_from_slice(label);
    sl.label_len = label.len() as u8;
}
