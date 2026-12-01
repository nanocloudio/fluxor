// Wire-format constants — values that appear on disk (module headers,
// channel-hint blobs, packed manifest tables) or are consumed by
// name-hash lookup at boot. The kernel, the module SDK, and the host
// tools all import this file so every consumer agrees on these bytes
// without manual coordination.

/// ABI version byte stamped into every module header. The kernel's
/// loader rejects modules whose `header.abi_version` doesn't match
/// this exact value — there is no backwards-compatibility layer.
pub const ABI_VERSION: u8 = 1;

/// Bytes per port-capacity entry in the manifest's flag-bit-5
/// capacity section: `[buffer_size u32 LE][max_record u32 LE]`.
pub const CHANNEL_HINT_WIRE_BYTES: usize = 8;

// A module manifest's runtime mask (manifest bytes 10..12, u16 LE) holds one
// bit per runtime, each declared by its target TOML's `[target] runtime_bit`:
// the kernel admits modules by its own (`platform::chip::RUNTIME_BIT`) and the
// tools' runtime table is generated from the same keys.

/// FNV-1a 32-bit hash. Identifies modules and exports by name (string
/// → u32 lookup key) at both runtime and compile time. `const fn` so
/// module-name hash constants can be evaluated at build time without
/// a build script.
pub const fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0;
    while i < data.len() {
        h ^= data[i] as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

/// CRC-32 (IEEE 802.3, reflected, polynomial `0xEDB88320`) of `data`,
/// bitwise with no table.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.update(data);
    c.finish()
}

/// CRC-32 over data that arrives in pieces; `crc32` of the concatenation.
#[derive(Clone, Copy, Debug)]
#[repr(transparent)]
pub struct Crc32(u32);

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub const fn new() -> Self {
        Crc32(0xFFFF_FFFF)
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut crc = self.0;
        for &b in data {
            crc ^= b as u32;
            let mut i = 0;
            while i < 8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                i += 1;
            }
        }
        self.0 = crc;
    }

    pub const fn finish(&self) -> u32 {
        !self.0
    }
}

/// The `.fmod` container's signed region: manifest block layout and the
/// signing envelope shared by the signer and the loader.
pub mod fmod;
/// The generation store's on-disk records.
pub mod genstore_wire;
/// The GPU execution records a provider exchanges with its backend.
pub mod gpu_exec_wire;
/// Lowercase hexadecimal encoding and its decoding.
pub mod hex;
/// Little-endian integers at byte offsets of a record.
pub mod le;
/// The header every node image opens with, and its codec.
pub mod node_image;
/// A module's parameter schema: names, types, defaults and bounds.
pub mod param_schema;
/// UTF-8 text inside wire records: validation and scalar counts.
pub mod utf8_text;

/// The signing root item a kernel image carries, which the packager writes.
pub mod image_root;
/// LEB128 varints.
pub mod varint;
