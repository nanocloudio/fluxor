// Reading one credential file: the `fs` OPEN / READ / CLOSE pump and the
// streaming PEM / DER decoder it feeds, shared by every module that reads a
// certificate, a key or a bundle at runtime. What a set of files means, and
// when they are re-read, is the includer's.

/// Longest path a credential parameter may name (a basic TLV string).
const CRED_PATH_MAX: usize = 255;
/// Bytes asked of one `READ`.
const CRED_CHUNK: usize = 256;
/// `READ`s one step may spend on credentials.
const CRED_READS_PER_STEP: usize = 16;

/// One read's outcome.
const CF_PENDING: u8 = 0;
const CF_DONE: u8 = 1;
const CF_UNREADABLE: u8 = 2;
const CF_MALFORMED: u8 = 3;

/// A streaming PEM / DER decoder writing into a caller's buffer.
#[derive(Clone, Copy)]
struct PemDec {
    /// Take one key block (`true`) or every certificate block.
    key: bool,
    /// 0 undecided, 1 DER, 2 PEM.
    mode: u8,
    /// 0 between blocks, 1 inside a block taken, 2 inside a block skipped.
    block: u8,
    line: [u8; 96],
    line_len: u8,
    quad: [u8; 4],
    quad_len: u8,
    /// '=' seen in the current block: no data may follow.
    padded: bool,
    blocks: u8,
    bad: bool,
}

impl PemDec {
    const fn new(key: bool) -> Self {
        Self {
            key,
            mode: 0,
            block: 0,
            line: [0; 96],
            line_len: 0,
            quad: [0; 4],
            quad_len: 0,
            padded: false,
            blocks: 0,
            bad: false,
        }
    }

    /// Feed `data`, writing decoded bytes at `out[*len..cap]`.
    unsafe fn feed(&mut self, data: &[u8], out: *mut u8, cap: usize, len: &mut usize) {
        for &b in data {
            if self.bad {
                return;
            }
            if self.mode == 0 {
                self.mode = if b == 0x30 { 1 } else { 2 };
            }
            if self.mode == 1 {
                if *len >= cap {
                    self.bad = true;
                    return;
                }
                *out.add(*len) = b;
                *len += 1;
                continue;
            }
            if b == b'\n' {
                self.end_line(out, cap, len);
                continue;
            }
            if b == b'\r' {
                continue;
            }
            if self.line_len as usize >= self.line.len() {
                // A long line inside a taken block is base64 of any line
                // length; anywhere else it is text that names no marker.
                if self.block == 1 && self.line[0] != b'-' {
                    self.data_line(out, cap, len);
                } else if self.line[0] == b'-' {
                    self.bad = true;
                    return;
                } else {
                    // Free text: keep only its start, which says it is
                    // not a marker.
                    self.line_len = 1;
                }
            }
            self.line[self.line_len as usize] = b;
            self.line_len += 1;
        }
    }

    /// The end of the file: the decision.
    unsafe fn finish(&mut self, out: *mut u8, cap: usize, len: &mut usize) -> bool {
        if self.mode == 2 && self.line_len > 0 {
            self.end_line(out, cap, len);
        }
        match self.mode {
            1 => !self.bad && *len > 0,
            2 => !self.bad && self.block == 0 && self.blocks > 0,
            _ => false,
        }
    }

    unsafe fn end_line(&mut self, out: *mut u8, cap: usize, len: &mut usize) {
        let n = self.line_len as usize;
        let mut a = 0;
        let mut z = n;
        while a < z && (self.line[a] == b' ' || self.line[a] == b'\t') {
            a += 1;
        }
        while z > a && (self.line[z - 1] == b' ' || self.line[z - 1] == b'\t') {
            z -= 1;
        }
        let line = self.line;
        let t = &line[a..z];
        if let Some(label) = marker(t, b"-----BEGIN ") {
            if self.block != 0 {
                self.bad = true;
            } else if self.key {
                if label == b"ENCRYPTED PRIVATE KEY" {
                    // Nothing here can decrypt it; serving without it
                    // would be serving a different identity.
                    self.bad = true;
                } else if self.blocks == 0
                    && (label == b"PRIVATE KEY"
                        || label == b"EC PRIVATE KEY"
                        || label == b"RSA PRIVATE KEY")
                {
                    self.block = 1;
                } else {
                    self.block = 2;
                }
            } else if label == b"CERTIFICATE" {
                self.block = 1;
            } else {
                self.block = 2;
            }
            self.quad_len = 0;
            self.padded = false;
        } else if marker(t, b"-----END ").is_some() {
            if self.block == 1 {
                if self.quad_len != 0 {
                    self.bad = true;
                }
                self.blocks = self.blocks.saturating_add(1);
            } else if self.block == 0 {
                self.bad = true;
            }
            self.block = 0;
        } else if self.block == 1 {
            // A header line (`Proc-Type: 4,ENCRYPTED`) is an encrypted or
            // legacy block this decoder cannot honour.
            if has_byte(t, b':') {
                self.bad = true;
            } else {
                self.line_len = n as u8;
                self.data_line(out, cap, len);
            }
        }
        self.line_len = 0;
    }

    /// Decode the line buffer as base64 data and empty it.
    unsafe fn data_line(&mut self, out: *mut u8, cap: usize, len: &mut usize) {
        let n = self.line_len as usize;
        let mut i = 0;
        while i < n && !self.bad {
            let c = self.line[i];
            i += 1;
            if c == b' ' || c == b'\t' {
                continue;
            }
            if c == b'=' {
                self.padded = true;
                self.quad[self.quad_len as usize] = 64;
                self.quad_len += 1;
            } else {
                let v = b64_value(c);
                if v > 63 || self.padded {
                    self.bad = true;
                    return;
                }
                self.quad[self.quad_len as usize] = v;
                self.quad_len += 1;
            }
            if self.quad_len == 4 {
                self.quad_len = 0;
                let q = self.quad;
                let take = if q[2] == 64 {
                    if q[3] != 64 {
                        self.bad = true;
                        return;
                    }
                    1
                } else if q[3] == 64 {
                    2
                } else {
                    3
                };
                if q[0] == 64 || q[1] == 64 || *len + take > cap {
                    self.bad = true;
                    return;
                }
                let bytes = [
                    (q[0] << 2) | (q[1] >> 4),
                    (q[1] << 4) | ((q[2] & 0x3F) >> 2),
                    ((q[2] & 0x3F) << 6) | (q[3] & 0x3F),
                ];
                let mut k = 0;
                while k < take {
                    *out.add(*len) = bytes[k];
                    *len += 1;
                    k += 1;
                }
            }
        }
        self.line_len = 0;
    }
}

/// The label of a PEM marker line `-----BEGIN <label>-----`.
fn marker<'a>(t: &'a [u8], head: &[u8]) -> Option<&'a [u8]> {
    if t.len() < head.len() + 5 || &t[..head.len()] != head || &t[t.len() - 5..] != b"-----" {
        return None;
    }
    Some(&t[head.len()..t.len() - 5])
}

/// Whether `b` occurs in `t`. A loop rather than `<[u8]>::contains`, whose
/// byte specialisation calls into `core`'s `memchr`, which a module image
/// does not link.
fn has_byte(t: &[u8], b: u8) -> bool {
    let mut i = 0;
    while i < t.len() {
        if t[i] == b {
            return true;
        }
        i += 1;
    }
    false
}

/// A base64 digit's value, or 255.
fn b64_value(c: u8) -> u8 {
    match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => 255,
    }
}

/// One credential file: its path, and the read in progress.
struct CredFile {
    path: [u8; CRED_PATH_MAX],
    path_len: u8,
    /// The path was longer than `CRED_PATH_MAX`, or not absolute.
    bad_path: bool,
    fd: i32,
    raw: usize,
    out_len: usize,
    dec: PemDec,
    hash: Sha256,
    /// The last whole read: its digest and decoded length.
    digest: [u8; 32],
    len: usize,
    /// The last unreadable answer.
    errno: i32,
}

impl CredFile {
    fn set_path(&mut self, d: &[u8]) {
        if d.is_empty() {
            return;
        }
        if d.len() > CRED_PATH_MAX || d[0] != b'/' || has_byte(d, 0) {
            self.bad_path = true;
            return;
        }
        self.path[..d.len()].copy_from_slice(d);
        self.path_len = d.len() as u8;
    }

    fn configured(&self) -> bool {
        self.path_len > 0
    }

    fn path(&self) -> &[u8] {
        &self.path[..self.path_len as usize]
    }

    /// Drop a read in progress.
    unsafe fn abandon(&mut self, sys: &SyscallTable) {
        if self.fd >= 0 {
            let _ = (sys.provider_call)(
                self.fd,
                abi::contracts::storage::fs::CLOSE,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            );
            self.fd = -1;
        }
    }

    /// One bounded slice of a whole read of the file into `out[..cap]`. A
    /// file of more than `raw_max` raw bytes is refused as malformed.
    unsafe fn pump(&mut self, sys: &SyscallTable, out: *mut u8, cap: usize, raw_max: usize) -> u8 {
        use abi::contracts::storage::fs;
        if self.fd < 0 {
            let mut p = [0u8; CRED_PATH_MAX + 1];
            let n = self.path_len as usize;
            p[..n].copy_from_slice(&self.path[..n]);
            let rc = (sys.provider_call)(-1, fs::OPEN, p.as_mut_ptr(), n, core::ptr::null_mut(), 0);
            if rc == abi::errno::EAGAIN || rc == abi::errno::EINPROGRESS {
                return CF_PENDING;
            }
            if rc < 0 {
                self.errno = rc;
                return CF_UNREADABLE;
            }
            self.fd = rc;
            self.raw = 0;
            self.out_len = 0;
            self.dec = PemDec::new(self.dec.key);
            self.hash = Sha256::new();
        }
        let mut reads = 0;
        let mut chunk = [0u8; CRED_CHUNK];
        while reads < CRED_READS_PER_STEP {
            reads += 1;
            let r = (sys.provider_call)(
                self.fd,
                fs::READ,
                core::ptr::null_mut(),
                0,
                chunk.as_mut_ptr(),
                CRED_CHUNK,
            );
            if r == abi::errno::EAGAIN {
                return CF_PENDING;
            }
            if r < 0 || r as usize > CRED_CHUNK {
                self.errno = if r < 0 { r } else { abi::errno::EINVAL };
                self.abandon(sys);
                return CF_UNREADABLE;
            }
            if r == 0 {
                self.abandon(sys);
                let mut len = self.out_len;
                let ok = self.dec.finish(out, cap, &mut len);
                let h = core::mem::take(&mut self.hash);
                self.digest = h.finalize();
                self.len = len;
                return if ok { CF_DONE } else { CF_MALFORMED };
            }
            let got = &chunk[..r as usize];
            self.raw += got.len();
            if self.raw > raw_max {
                self.abandon(sys);
                self.digest = [0xFF; 32];
                self.len = 0;
                return CF_MALFORMED;
            }
            self.hash.update(got);
            let mut len = self.out_len;
            self.dec.feed(got, out, cap, &mut len);
            self.out_len = len;
        }
        CF_PENDING
    }
}
