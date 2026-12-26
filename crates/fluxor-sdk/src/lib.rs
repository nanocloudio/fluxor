//! Library code shared by modules, the kernel and the tools: crypto, DNSSEC
//! validation, the GPU device model and the cores more than one module
//! runs. `no_std`, no heap.
//!
//! Not ABI: nothing here is hashed into `ABI_SURFACE_DIGEST`, and a module
//! links only the functions it calls. The crate exports functions and
//! types, never data: a table a module read across the crate boundary
//! would be reached through a GOT entry, which no module may carry.

#![no_std]
#![allow(
    unsafe_code,
    reason = "the crypto reads and writes caller buffers by pointer and the cores parse records in place"
)]

pub mod crypto {
    //! Hashes, MACs, AEADs, signatures and key agreement.
    pub mod aead_job;
    pub mod aes_ct;
    pub mod aes_gcm;
    pub mod b64;
    pub mod chacha20;
    pub mod ed25519;
    pub mod hmac;
    pub mod hmac_job;
    pub mod hmac_sha1;
    pub mod ml_dsa;
    pub mod p256;
    pub mod p256_m0;
    pub mod p384;
    pub mod pace;
    pub mod packet;
    pub mod rfc6979;
    pub mod rsa;
    pub mod seal;
    pub mod sha1;
    pub mod sha256;
    pub mod sha3;
    pub mod sha384;
    pub mod siphash;
    pub mod zeroize;
}

pub mod archive {
    //! Archive formats a module unpacks: DEFLATE, gzip and tar as streams,
    //! each resumable at any byte; Brotli in one call. None allocates.
    pub mod brotli;
    pub mod gzip;
    pub mod inflate;
    pub mod tar;
}

/// DNSSEC record validation over the crypto above.
pub mod dnssec;

/// Open-addressed index over caller-owned slots.
pub mod hash_index;

pub mod gpu;

pub mod video;

/// Named controls: what several holders make of one, and what a device
/// prints on its buttons and keys.
pub mod input;

/// The whole-tree check of the accessibility contract.
pub mod accessibility;

pub mod cores {
    //! State machines more than one module runs.
    pub mod custody_wrap;
    pub mod key_share;
    pub mod nat;
    pub mod net_tables;
    pub mod nonce_reservation;
    pub mod session_handoff;
    pub mod table_consumer;
    pub mod transport_continuity;
    pub mod transport_continuity_record;
    pub mod vault_image;
    pub mod vault_record;
}

pub mod assets {
    //! Baked bitmaps.
    pub mod font5x7;
}
