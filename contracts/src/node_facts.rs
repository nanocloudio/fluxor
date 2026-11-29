//! What a process node reports for its node agent: files the runtime and
//! its network provider write beside the plan, atomically replaced whenever
//! what they report changes, and read by the node agent from outside the
//! runtime.
//!
//! Every file opens with a **writer head**: its magic, then the host's
//! identifier of the process that wrote it and a stamp of that process's
//! start, which together name one process even after the host reuses its
//! identifier. A reader asks its host whether that process still runs and
//! started at that stamp, and reads a file whose writer is gone as nothing.
//! What the identifier and the stamp are is each host binding's; this
//! module fixes only where they sit.
//!
//! ```text
//! writer head: [magic:4][writer:u32][writer_start:u64]
//! ```
//!
//! Every integer is little-endian. Rendering, history and retention are the
//! reader's.

/// Bytes of the writer head.
pub const WRITER_HEAD_LEN: usize = 16;
/// Writer head: the host's identifier of the writing process, `u32`.
pub const WRITER: usize = 4;
/// Writer head: the stamp of that process's start, `u64`.
pub const WRITER_START: usize = 8;

/// The writer of a file: who wrote it, and when that process started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Writer {
    pub writer: u32,
    pub writer_start: u64,
}

impl Writer {
    /// Write the head with `magic` into `out` (at least
    /// [`WRITER_HEAD_LEN`] bytes).
    pub fn write_head(&self, magic: [u8; 4], out: &mut [u8]) {
        out[..WRITER_HEAD_LEN].fill(0);
        out[..4].copy_from_slice(&magic);
        out[WRITER..WRITER + 4].copy_from_slice(&self.writer.to_le_bytes());
        out[WRITER_START..WRITER_START + 8].copy_from_slice(&self.writer_start.to_le_bytes());
    }

    /// Read the head of `b` when its magic is `magic`.
    pub fn read_head(magic: [u8; 4], b: &[u8]) -> Option<Writer> {
        let h = b.get(..WRITER_HEAD_LEN)?;
        if h[..4] != magic {
            return None;
        }
        let mut w = [0u8; 4];
        w.copy_from_slice(&h[WRITER..WRITER + 4]);
        let mut s = [0u8; 8];
        s.copy_from_slice(&h[WRITER_START..WRITER_START + 8]);
        Some(Writer {
            writer: u32::from_le_bytes(w),
            writer_start: u64::from_le_bytes(s),
        })
    }
}

/// The runtime's owner facts: the kernel's `workload::OWNERS` answer
/// verbatim after the writer head, in [`FILE_NAME`](owner_facts::FILE_NAME)
/// beside the plan.
pub mod owner_facts {
    /// The file's name, beside the plan file.
    pub const FILE_NAME: &str = "owner_records";
    /// The head's magic.
    pub const MAGIC: [u8; 4] = *b"FXOW";
    /// Bytes of the head; the `OWNERS` answer follows.
    pub const HEAD_LEN: usize = super::WRITER_HEAD_LEN;
}

/// The network provider's bound endpoints: which listeners and datagram
/// endpoints it holds and for which owner, in
/// [`FILE_NAME`](bound_endpoints::FILE_NAME) in the directory the runtime
/// tells it (`facts_dir`).
///
/// ```text
/// head:   [writer head:16][count:u16][record_len:u16][_:u32]
/// record: [owner_slot:u16][port:u16][owner_generation:u32][protocol:u8][_:3]
/// ```
///
/// `protocol` is the IP protocol number (`net_proto::grant::PROTO_TCP`,
/// `PROTO_UDP`). A record is a live listener or datagram endpoint; the
/// node's own (owner slot 0, generation 0) are listed too. Readers take
/// `record_len` from the head. Joining a record to a workload (by owner slot
/// and generation) and to what it declared is the reader's.
pub mod bound_endpoints {
    use super::Writer;

    /// The file's name, in that directory.
    pub const FILE_NAME: &str = "bound_endpoints";
    /// The head's magic.
    pub const MAGIC: [u8; 4] = *b"FXBE";
    /// Bytes of the head.
    pub const HEAD_LEN: usize = 24;
    /// Head: the record count, `u16`.
    pub const COUNT: usize = 16;
    /// Head: the record length, `u16`.
    pub const H_RECORD_LEN: usize = 18;

    /// Bytes of one record.
    pub const RECORD_LEN: usize = 12;
    /// Record: the owner's slot, `u16`.
    pub const OWNER_SLOT: usize = 0;
    /// Record: the bound port, `u16`.
    pub const PORT: usize = 2;
    /// Record: the owner's generation, `u32`.
    pub const OWNER_GENERATION: usize = 4;
    /// Record: the IP protocol number, `u8`.
    pub const PROTOCOL: usize = 8;

    /// One bound endpoint.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Record {
        pub owner_slot: u16,
        pub owner_generation: u32,
        pub protocol: u8,
        pub port: u16,
    }

    impl Record {
        /// Write the record into `out` (at least [`RECORD_LEN`] bytes).
        pub fn write(&self, out: &mut [u8]) {
            out[..RECORD_LEN].fill(0);
            out[OWNER_SLOT..OWNER_SLOT + 2].copy_from_slice(&self.owner_slot.to_le_bytes());
            out[PORT..PORT + 2].copy_from_slice(&self.port.to_le_bytes());
            out[OWNER_GENERATION..OWNER_GENERATION + 4]
                .copy_from_slice(&self.owner_generation.to_le_bytes());
            out[PROTOCOL] = self.protocol;
        }

        /// Read a record from the start of `b`; `None` when it is short.
        pub fn read(b: &[u8]) -> Option<Record> {
            let b = b.get(..RECORD_LEN)?;
            Some(Record {
                owner_slot: u16::from_le_bytes([b[OWNER_SLOT], b[OWNER_SLOT + 1]]),
                port: u16::from_le_bytes([b[PORT], b[PORT + 1]]),
                owner_generation: u32::from_le_bytes([
                    b[OWNER_GENERATION],
                    b[OWNER_GENERATION + 1],
                    b[OWNER_GENERATION + 2],
                    b[OWNER_GENERATION + 3],
                ]),
                protocol: b[PROTOCOL],
            })
        }
    }

    /// Write the head for `count` records by `writer` into `out` (at least
    /// [`HEAD_LEN`] bytes).
    pub fn write_head(out: &mut [u8], writer: Writer, count: u16) {
        out[..HEAD_LEN].fill(0);
        writer.write_head(MAGIC, out);
        out[COUNT..COUNT + 2].copy_from_slice(&count.to_le_bytes());
        out[H_RECORD_LEN..H_RECORD_LEN + 2].copy_from_slice(&(RECORD_LEN as u16).to_le_bytes());
    }

    /// Read the head: `(writer, count, record_len)`. `None` for a wrong
    /// magic, a short head, a record length below [`RECORD_LEN`] or records
    /// past the end of `b`.
    pub fn read_head(b: &[u8]) -> Option<(Writer, usize, usize)> {
        let h = b.get(..HEAD_LEN)?;
        let writer = Writer::read_head(MAGIC, h)?;
        let count = usize::from(u16::from_le_bytes([h[COUNT], h[COUNT + 1]]));
        let len = usize::from(u16::from_le_bytes([h[H_RECORD_LEN], h[H_RECORD_LEN + 1]]));
        if len < RECORD_LEN || HEAD_LEN + count * len > b.len() {
            return None;
        }
        Some((writer, count, len))
    }
}
