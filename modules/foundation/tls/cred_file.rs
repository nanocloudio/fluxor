// Credentials named by path and read at runtime.
//
// `cert_file`, `key_file` and `trust` given as a plain path are read by the
// instance itself, through the `fs` contract (class `fs`: OPEN / READ /
// CLOSE), so an image carries no credential and no deployment's trust: the
// platform's file surface supplies them where the instance runs. On a
// process host that surface is the caller's — the host's paths for a node
// graph, and for a workload its owner root and the volumes lent to it (a
// lent credential volume). The build-time form, `${file:<path>}`, is the builder's
// to embed (extended tags 10/11/12) and never reaches this file.
//
// A file is PEM or DER. PEM takes the blocks its kind names (every
// CERTIFICATE for a certificate chain or a trust bundle, the first PRIVATE
// KEY / EC PRIVATE KEY / RSA PRIVATE KEY for a key) and skips every other
// block, as an `openssl ecparam -genkey` file's EC PARAMETERS; an encrypted
// key, a block that does not decode or a file with no block is malformed.
// A file whose first byte is a DER SEQUENCE tag is taken as it is.
//
// Readiness. Until every configured file has been read whole and adopted,
// the instance is not ready: a server refuses handshakes before presenting
// anything and a client answers a dial `RETRY`, exactly as an uncertified
// `identity_label` does. A file that cannot be opened or read (absent,
// unreadable, no `fs` provider) is retried every `CRED_RETRY_MS`; one that
// is malformed, or whose content the instance refuses, is retried as often
// and reported once per distinct content (its SHA-256), so a fixed file
// takes effect without a restart and a broken one does not flood the log.
//
// Rotation (targets with `CRED_ROTATE`): adopted files are re-read every
// `CRED_RECHECK_MS`. A changed set is adopted only when two consecutive
// reads of every file agree, which a volume swapping its files at once
// between two files' reads cannot satisfy; the instance then validates it and
// installs it between handshakes. A rotation that does not validate keeps
// the credentials in use and is reported. Where `CRED_ROTATE` is false the
// files are read once and decoded straight into the live buffers, which
// costs no staging memory; a change there takes a restart.

include!("cred_read.rs");

/// Raw file bytes a credential may take: a PEM bundle of `MAX_ANCHORS`
/// large certificates fits well inside.
const CRED_RAW_MAX: usize = 64 * 1024;
/// Between attempts while a file is unreadable or refused.
const CRED_RETRY_MS: u64 = 1000;
/// Between re-reads of adopted files.
const CRED_RECHECK_MS: u64 = 10_000;
/// How long a validated rotation may wait for in-flight handshakes before
/// it is installed regardless.
const CRED_DEFER_MAX_MS: u64 = 2000;
/// Whether adopted files are re-read and a change installed live. Needs
/// staging buffers beside the live ones, so it is the aarch64 targets'.
const CRED_ROTATE: bool = cfg!(target_arch = "aarch64");

/// The slots of a credential set, in the order they are read.
const CRED_CERT: usize = 0;
const CRED_KEY: usize = 1;
const CRED_TRUST: usize = 2;
const CRED_SLOTS: usize = 3;

/// What `CredSet::step` asks of its instance.
const CS_IDLE: u8 = 0;
/// Every configured file was read: validate `staged` and install it, then
/// answer `adopt` or `refuse`.
const CS_CANDIDATE: u8 = 1;

/// The credential files of one instance and where its reads stand.
struct CredSet {
    files: [CredFile; CRED_SLOTS],
    /// The slot being read; `CRED_SLOTS` between passes.
    cur: u8,
    /// A pass's files are all read and await the instance's answer.
    candidate: bool,
    /// Adopted at least once: the instance is ready.
    ready: bool,
    next_at: u64,
    /// Digests of the files in use.
    adopted: [[u8; 32]; CRED_SLOTS],
    /// Digests of the previous pass of a rotation, which the next must match.
    pass: [[u8; 32]; CRED_SLOTS],
    have_pass: bool,
    /// When a validated rotation first waited for in-flight handshakes.
    defer_since: u64,
    /// The last step spent its reads with a file still being read.
    slice: bool,
    /// What was last reported per slot, so a state is said once.
    said: [u8; CRED_SLOTS],
    said_digest: [[u8; 32]; CRED_SLOTS],
    said_answer: [i32; CRED_SLOTS],
}

impl CredSet {
    /// Initialise in place, so module state need not hold a second copy on
    /// the stack: zeroed, then the fields whose idle value is not zero.
    unsafe fn init(c: *mut CredSet) {
        core::ptr::write_bytes(c as *mut u8, 0, core::mem::size_of::<CredSet>());
        let c = &mut *c;
        let mut i = 0;
        while i < CRED_SLOTS {
            c.files[i].handle = -1;
            c.files[i].dec.key = i == CRED_KEY;
            c.files[i].hash = Sha256::new();
            i += 1;
        }
        c.cur = CRED_SLOTS as u8;
    }

    /// Any credential named by path.
    fn configured(&self) -> bool {
        self.files.iter().any(|f| f.configured())
    }

    fn bad_path(&self) -> bool {
        self.files.iter().any(|f| f.bad_path)
    }

    /// Ready to serve: nothing named by path, or every such file adopted.
    fn ready(&self) -> bool {
        self.ready || !self.configured()
    }

    /// The next configured slot at or after `from`, or `CRED_SLOTS`.
    fn next_slot(&self, from: usize) -> usize {
        let mut i = from;
        while i < CRED_SLOTS && !self.files[i].configured() {
            i += 1;
        }
        i
    }

    /// One step. `dest[i]` is where slot `i` decodes (pointer, capacity).
    /// `CS_CANDIDATE` when a pass is complete and awaits `adopt` / `refuse`
    /// (the decoded lengths are `files[i].len`); `CS_IDLE` otherwise.
    unsafe fn step(
        &mut self,
        sys: &SyscallTable,
        tag: &[u8],
        dest: &[(*mut u8, usize); CRED_SLOTS],
    ) -> u8 {
        self.slice = false;
        if !self.configured() {
            return CS_IDLE;
        }
        if self.candidate {
            return CS_CANDIDATE;
        }
        let now = dev_millis(sys);
        if self.cur as usize >= CRED_SLOTS {
            if now < self.next_at {
                return CS_IDLE;
            }
            self.cur = self.next_slot(0) as u8;
        }
        while (self.cur as usize) < CRED_SLOTS {
            let i = self.cur as usize;
            let (p, cap) = dest[i];
            match self.files[i].pump(sys, p, cap, CRED_RAW_MAX) {
                // The `fs` provider answered "not yet": it wakes the module.
                CF_PENDING => return CS_IDLE,
                CF_SLICE => {
                    self.slice = true;
                    return CS_IDLE;
                }
                CF_DONE => {
                    self.cur = self.next_slot(i + 1) as u8;
                }
                outcome => {
                    self.cur = CRED_SLOTS as u8;
                    self.have_pass = false;
                    self.next_at = now + CRED_RETRY_MS;
                    self.report(sys, tag, i, outcome);
                    return CS_IDLE;
                }
            }
        }
        // A whole pass.
        let mut digests = [[0u8; 32]; CRED_SLOTS];
        let mut i = 0;
        while i < CRED_SLOTS {
            digests[i] = self.files[i].digest;
            i += 1;
        }
        if self.ready {
            if digests == self.adopted {
                self.have_pass = false;
                self.next_at = now + CRED_RECHECK_MS;
                return CS_IDLE;
            }
            if !self.have_pass || digests != self.pass {
                // Read once more before believing a change: a set swapped
                // between two files' reads does not read the same twice.
                self.pass = digests;
                self.have_pass = true;
                self.next_at = now;
                return CS_IDLE;
            }
        }
        self.candidate = true;
        CS_CANDIDATE
    }

    /// The candidate was installed.
    unsafe fn adopt(&mut self, sys: &SyscallTable, tag: &[u8]) {
        let rotation = self.ready;
        let mut i = 0;
        while i < CRED_SLOTS {
            self.adopted[i] = self.files[i].digest;
            self.said[i] = CF_DONE;
            i += 1;
        }
        self.candidate = false;
        self.ready = true;
        self.have_pass = false;
        self.defer_since = 0;
        self.next_at = if CRED_ROTATE {
            dev_millis(sys) + CRED_RECHECK_MS
        } else {
            u64::MAX
        };
        let mut line = [0u8; 64];
        let mut w = cf_put(&mut line, 0, tag);
        w = cf_put(
            &mut line,
            w,
            if rotation {
                b" credentials rotated from their files"
            } else {
                b" credentials read from their files: ready"
            },
        );
        dev_log(sys, 3, line.as_ptr(), w);
    }

    /// The candidate was refused by the instance: `why` says what it found.
    /// Credentials in use stay in use; the files are read again later.
    unsafe fn refuse(&mut self, sys: &SyscallTable, tag: &[u8], slot: usize, why: &[u8]) {
        self.candidate = false;
        self.have_pass = false;
        self.defer_since = 0;
        self.next_at = dev_millis(sys) + CRED_RETRY_MS;
        let f = &self.files[slot];
        if self.said[slot] == CF_MALFORMED && self.said_digest[slot] == f.digest {
            return;
        }
        self.said[slot] = CF_MALFORMED;
        self.said_digest[slot] = f.digest;
        self.log_slot(sys, tag, slot, why, 0);
    }

    /// A validated rotation waits for in-flight handshakes. True when it
    /// has waited long enough to be installed regardless.
    /// What the set waits on: `Some(0)` when the next step reads on (a
    /// slice spent, a rotation waiting out in-flight handshakes, which they
    /// end or `CRED_DEFER_MAX_MS` does), `Some(at)` for the next pass's
    /// clock (`dev_millis`), `None` when only the `fs` provider or nothing
    /// at all wakes it.
    fn next_wake(&self) -> Option<u64> {
        if !self.configured() {
            return None;
        }
        if self.slice {
            return Some(0);
        }
        if self.candidate {
            return Some(if self.defer_since == 0 {
                0
            } else {
                self.defer_since.saturating_add(CRED_DEFER_MAX_MS)
            });
        }
        if self.cur as usize >= CRED_SLOTS {
            return Some(self.next_at);
        }
        None
    }

    unsafe fn deferred_long_enough(&mut self, sys: &SyscallTable) -> bool {
        let now = dev_millis(sys).max(1);
        if self.defer_since == 0 {
            self.defer_since = now;
        }
        now.saturating_sub(self.defer_since) >= CRED_DEFER_MAX_MS
    }

    unsafe fn report(&mut self, sys: &SyscallTable, tag: &[u8], slot: usize, outcome: u8) {
        let f = &self.files[slot];
        let repeat = self.said[slot] == outcome
            && match outcome {
                CF_UNREADABLE => self.said_answer[slot] == f.answer,
                _ => self.said_digest[slot] == f.digest,
            };
        if repeat {
            return;
        }
        self.said[slot] = outcome;
        self.said_answer[slot] = f.answer;
        self.said_digest[slot] = f.digest;
        let answer = f.answer;
        if outcome == CF_UNREADABLE {
            self.log_slot(sys, tag, slot, b"cannot be read, answer ", answer);
        } else {
            self.log_slot(sys, tag, slot, b"is malformed (PEM or DER expected)", 0);
        }
    }

    unsafe fn log_slot(
        &self,
        sys: &SyscallTable,
        tag: &[u8],
        slot: usize,
        why: &[u8],
        answer: i32,
    ) {
        let mut line = [0u8; 400];
        let mut w = cf_put(&mut line, 0, tag);
        w = cf_put(
            &mut line,
            w,
            match slot {
                CRED_CERT => b" cert_file ",
                CRED_KEY => b" key_file ",
                _ => b" trust ",
            },
        );
        w = cf_put(&mut line, w, self.files[slot].path());
        w = cf_put(&mut line, w, b" ");
        w = cf_put(&mut line, w, why);
        if answer < 0 {
            w = cf_put(&mut line, w, b"-");
            w += fmt_u32_raw(line.as_mut_ptr().add(w), answer.unsigned_abs());
        }
        if self.ready {
            w = cf_put(&mut line, w, b"; keeping the credentials in use");
        } else {
            w = cf_put(&mut line, w, b"; not ready, retrying");
        }
        dev_log(sys, 1, line.as_ptr(), w);
    }
}

fn cf_put(line: &mut [u8], at: usize, text: &[u8]) -> usize {
    let n = text.len().min(line.len().saturating_sub(at + 12));
    line[at..at + n].copy_from_slice(&text[..n]);
    at + n
}

/// The spans of the concatenated DER certificates at `src[..len]`, each a
/// SEQUENCE of at most `slot_len` bytes that is an admissible anchor under
/// `profile` ([`anchor_admissible`]), at most `max` (and `MAX_ANCHORS`) of
/// them. The count, or `None` when refused.
unsafe fn certificate_spans(
    src: *const u8,
    len: usize,
    slot_len: usize,
    max: usize,
    profile: u8,
    spans: &mut [(usize, usize); MAX_ANCHORS],
) -> Option<usize> {
    let bundle = core::slice::from_raw_parts(src, len);
    let (mut pos, mut n) = (0usize, 0usize);
    while pos < len {
        let (_, _, total) = der_tlv(bundle, pos)?;
        if total == 0
            || pos + total > len
            || bundle[pos] != 0x30
            || n >= max
            || n >= MAX_ANCHORS
            || total > slot_len
            || anchor_admissible(&bundle[pos..pos + total], profile) != CERT_OK
        {
            return None;
        }
        spans[n] = (pos, total);
        n += 1;
        pos += total;
    }
    if n == 0 {
        None
    } else {
        Some(n)
    }
}

/// How many certificates [`split_certificates`] would place, or `None`.
unsafe fn count_certificates(
    src: *const u8,
    len: usize,
    slot_len: usize,
    max: usize,
    profile: u8,
) -> Option<usize> {
    let mut spans = [(0usize, 0usize); MAX_ANCHORS];
    certificate_spans(src, len, slot_len, max, profile, &mut spans)
}

/// Split concatenated DER certificates at `src[..len]` into fixed slots of
/// `slot_len` bytes starting at `dst` (slot `k` at `dst + k * slot_len`),
/// as [`certificate_spans`] admits them, validated whole before anything
/// is written; `src` may be the slot region itself. Each placed length is
/// written to `lens`; the count, or `None` when refused.
unsafe fn split_certificates(
    src: *const u8,
    len: usize,
    dst: *mut u8,
    slot_len: usize,
    max: usize,
    profile: u8,
    lens: &mut [u16; MAX_ANCHORS],
) -> Option<usize> {
    let mut spans = [(0usize, 0usize); MAX_ANCHORS];
    let n = certificate_spans(src, len, slot_len, max, profile, &mut spans)?;
    // Last first: certificate `k` moves to an offset no lower than its own,
    // over no byte of one not yet moved.
    let mut k = n;
    while k > 0 {
        k -= 1;
        let (at, total) = spans[k];
        core::ptr::copy(src.add(at), dst.add(k * slot_len), total);
        lens[k] = total as u16;
    }
    Some(n)
}

/// Is `chain[..len]` one or more certificates, leaf first, each parsing?
fn chain_parses(chain: &[u8]) -> bool {
    let mut pos = 0;
    let mut n = 0;
    while pos < chain.len() {
        let Some((_, _, total)) = der_tlv(chain, pos) else {
            return false;
        };
        if total == 0
            || pos + total > chain.len()
            || chain[pos] != 0x30
            || n >= MAX_CHAIN_LEN
            || parse_certificate(&chain[pos..pos + total]).is_none()
        {
            return false;
        }
        n += 1;
        pos += total;
    }
    n > 0
}
