// Contract: image_unpack — an image's cached layers unpacked into a tree.
//
// Layer: contracts/storage (public, stable).
//
// The channel protocol of the `image_unpack` module: a consumer writes
// FMP-framed requests to the module's `requests` input and reads verdicts
// from its `verdicts` output. Frame: `[type: u32 LE][len: u16 LE][payload]`
// (`contracts::net::net_proto` framing); types are FNV-1a hashes of the
// names below. One request is worked at a time, in order; every request
// taken is answered by exactly one verdict carrying its `cid`.
//
// `ASSEMBLE` names a tree and its layers, as the image's manifest lists
// them, by their SHA-256 digests. The module reads each layer's cached blob
// (`<blobs>/<lowercase hex digest>` on its `fs`), checks every digest
// before it writes anything, and unpacks the layers in order (gzip or
// uncompressed tar) into a `host_tree` build of that name, applying the
// layers' whiteouts, then publishes it. `REMOVE` removes a tree.

/// Unpack layers into a tree. Payload:
///
/// ```text
///   [cid: u32][name_len: u8][name][count: u8][digest: 32 bytes] × count
/// ```
///
/// `name` is the tree's name (one component, not beginning with `.`).
pub const REQ_ASSEMBLE: u32 = crate::wire::fnv1a32(b"iu.assemble");
/// Remove a tree. Payload: `[cid: u32][name_len: u8][name]`.
pub const REQ_REMOVE: u32 = crate::wire::fnv1a32(b"iu.remove");
/// A request's verdict. Payload: [`verdict`] record.
pub const RESP_VERDICT: u32 = crate::wire::fnv1a32(b"iu.verdict");

/// Frame header size (type + len fields).
pub const FRAME_HDR: usize = 6;
/// The longest tree name.
pub const NAME_MAX: usize = 255;
/// The most layers one request names (a channel record holds them whole).
pub const LAYERS_MAX: usize = 128;
/// The longest request payload.
pub const REQ_MAX_PAYLOAD: usize = 4 + 1 + NAME_MAX + 1 + 32 * LAYERS_MAX;

/// What a request came to.
pub mod verdict {
    /// The tree is published (`ASSEMBLE`) or gone (`REMOVE`).
    pub const READY: u8 = 0;
    /// A cached layer is missing or is not the bytes its digest names: the
    /// cache is wrong, the layers must be fetched again. Nothing was
    /// published.
    pub const CACHE_BAD: u8 = 1;
    /// A layer this node will not unpack, whatever the cache holds: not
    /// gzip or tar, corrupt, a path that climbs, ids past the sandbox's, an
    /// entry type it does not take, or past a declared limit. Nothing was
    /// published.
    pub const REFUSED: u8 = 2;
    /// The node failed (a provider's answer, a read of the cache): asking
    /// again later may succeed. Nothing was published.
    pub const FAILED: u8 = 3;

    /// Why, beside the verdict.
    pub mod reason {
        pub const NONE: u8 = 0;
        /// A layer's blob is not in the cache.
        pub const MISSING: u8 = 1;
        /// A layer's blob is not its digest.
        pub const DIGEST: u8 = 2;
        /// Neither gzip nor tar (zstd included).
        pub const FORMAT: u8 = 3;
        /// A gzip stream that does not decode.
        pub const GZIP: u8 = 4;
        /// A tar archive that does not read.
        pub const TAR: u8 = 5;
        /// An entry path that climbs or is not one the tree takes.
        pub const PATH: u8 = 6;
        /// An owner or group past the sandbox's ids.
        pub const IDS: u8 = 7;
        /// Past `max_expanded_mib`.
        pub const LIMIT_BYTES: u8 = 8;
        /// Past `max_entries`, or more layers than `max_layers`.
        pub const LIMIT_ENTRIES: u8 = 9;
        /// A name past the module's buffers.
        pub const LIMIT_PATH: u8 = 10;
        /// An entry type or tar form the module does not unpack.
        pub const UNSUPPORTED: u8 = 11;
        /// The tree's provider answered a failure (`answer` says which).
        pub const PROVIDER: u8 = 12;
        /// Reading a layer's blob failed (`answer` says how).
        pub const READ: u8 = 13;
        /// The request itself is malformed.
        pub const REQUEST: u8 = 14;
    }

    /// Payload length.
    pub const LEN: usize = 28;

    /// One verdict.
    ///
    /// ```text
    ///   [cid: u32][verdict: u8][layer: u8][reason: u8][0: u8]
    ///   [answer: i32][entries: u32][expanded: u64][skipped: u32]
    /// ```
    ///
    /// `layer` is the index of the layer it concerns (0 when none);
    /// `answer` the failing call's answer (0 when none); `entries` the
    /// entries written, `expanded` the decompressed bytes read, `skipped`
    /// what was left out on purpose (device nodes, xattrs, layer metadata).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Verdict {
        pub cid: u32,
        pub verdict: u8,
        pub layer: u8,
        pub reason: u8,
        pub answer: i32,
        pub entries: u32,
        pub expanded: u64,
        pub skipped: u32,
    }

    impl Verdict {
        pub fn encode(&self) -> [u8; LEN] {
            let mut o = [0u8; LEN];
            o[0..4].copy_from_slice(&self.cid.to_le_bytes());
            o[4] = self.verdict;
            o[5] = self.layer;
            o[6] = self.reason;
            o[8..12].copy_from_slice(&self.answer.to_le_bytes());
            o[12..16].copy_from_slice(&self.entries.to_le_bytes());
            o[16..24].copy_from_slice(&self.expanded.to_le_bytes());
            o[24..28].copy_from_slice(&self.skipped.to_le_bytes());
            o
        }

        pub fn decode(b: &[u8]) -> Option<Verdict> {
            if b.len() != LEN {
                return None;
            }
            let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
            let mut e = [0u8; 8];
            e.copy_from_slice(&b[16..24]);
            Some(Verdict {
                cid: u32_at(0),
                verdict: b[4],
                layer: b[5],
                reason: b[6],
                answer: u32_at(8) as i32,
                entries: u32_at(12),
                expanded: u64::from_le_bytes(e),
                skipped: u32_at(24),
            })
        }
    }
}
