// DTLS 1.3 record layer (RFC 9147): the pure wire codec. No session
// state lives here; the DTLS state machine owns epochs, windows and
// retransmission and calls in for every byte it puts on or takes off
// the wire.
//
// Two record shapes share one datagram (RFC 9147 §4):
//
//   DTLSPlaintext (epoch 0 only) — 13-byte header
//     type(1) legacy_record_version(2) epoch(2) sequence_number(6) length(2)
//   DTLSCiphertext — unified header, first byte 0 0 1 C S L E E
//     C = connection_id present (never negotiated here, refused on receipt)
//     S = 1: 16-bit sequence number, 0: 8-bit
//     L = 1: explicit 16-bit length follows, 0: the record fills the datagram
//     EE = low two bits of the epoch
//   This module sends S=1, L=1, C=0: a fixed 5-byte header
//   `0x2C | (epoch & 3)`, seq16, len16. It parses every S/L combination.
//
// Sequence numbers are 48 bits wide and the epoch is 16 bits (RFC 9147
// §4). The per-record AEAD nonce is `iv XOR seq` with the sequence number
// alone in the low 8 bytes (RFC 9147 §4.2.3: the epoch takes no part);
// `TrafficKeys::nonce()` computes it from `keys.seq`. AAD is the record
// header as transmitted BEFORE sequence-number encryption, i.e. with the
// plaintext sequence bytes (§4.2.3). The sequence bytes on the wire are
// XORed with the first bytes of a mask computed over the first 16 bytes
// of the ciphertext under a per-direction `sn_key` (§4.2.3); AES suites
// use AES-ECB of the sample, ChaCha20 suites a ChaCha20 block with
// counter = sample[0..4] (little-endian) and nonce = sample[4..16]. The
// receiver rebuilds the full 48-bit number as the value closest to its
// highest accepted one plus one (§4.2.2) and checks a sliding
// anti-replay window (§4.5.1); any record that fails to open is dropped
// without a reply (§4.5.2).
//
// Every HKDF derivation of DTLS 1.3 carries the label prefix `dtls13`
// instead of `tls13 ` (RFC 9147 §5.9); `LABEL_PREFIX_DTLS13` comes from
// the SDK and `derive_sn_key` is the one derivation the record layer adds.
//
// Handshake messages carry a 12-byte DTLS header (§5.2) so one message
// can span several records; `FragRanges` tracks which bytes of the
// message under reassembly have arrived. ACK records (§7) list record
// numbers as (epoch, seq) pairs. The stateless HelloRetryRequest cookie
// (§5.1) binds a hash of the first ClientHello and the chosen suite and
// group to the client's address under an HMAC key.

/// `legacy_version` in ClientHello and `legacy_record_version` in every
/// DTLSPlaintext header (RFC 9147 §5.3): DTLS 1.2's value.
pub const DTLS12_VERSION: u16 = 0xFEFD;
/// DTLSPlaintext header: type(1) version(2) epoch(2) seq48(6) len(2).
pub const DTLS_PLAINTEXT_HDR_LEN: usize = 13;
/// The unified header this module sends: 001|C=0|S=1|L=1|EE, seq16, len16.
pub const DTLS_UNIFIED_HDR_LEN: usize = 5;
/// DTLS handshake header: type(1) len(3) message_seq(2) frag_off(3)
/// frag_len(3).
pub const DTLS_HS_HEADER_LEN: usize = 12;
/// Record sequence numbers are 48 bits wide.
pub const DTLS_SEQ_MAX: u64 = (1 << 48) - 1;
/// The ciphertext sample that keys the sequence-number mask.
pub const DTLS_SN_SAMPLE_LEN: usize = 16;
/// Content type of an ACK record (RFC 9147 §7).
pub const CT_DTLS_ACK: u8 = 26;

/// The content types a DTLSPlaintext record may carry at epoch 0.
fn plaintext_type_ok(t: u8) -> bool {
    t == CT_ALERT || t == CT_HANDSHAKE || t == CT_DTLS_ACK
}

// ============================================================================
// DTLSPlaintext header (RFC 9147 §4, epoch 0)
// ============================================================================

/// Writes the 13-byte epoch-0 header. `seq <= DTLS_SEQ_MAX`; only the low
/// 48 bits are emitted.
pub fn build_plaintext_header(
    content_type: u8,
    epoch: u16,
    seq: u64,
    len: usize,
    out: &mut [u8; DTLS_PLAINTEXT_HDR_LEN],
) {
    out[0] = content_type;
    out[1] = (DTLS12_VERSION >> 8) as u8;
    out[2] = DTLS12_VERSION as u8;
    out[3] = (epoch >> 8) as u8;
    out[4] = epoch as u8;
    let s = seq.to_be_bytes();
    out[5] = s[2];
    out[6] = s[3];
    out[7] = s[4];
    out[8] = s[5];
    out[9] = s[6];
    out[10] = s[7];
    out[11] = (len >> 8) as u8;
    out[12] = len as u8;
}

/// A parsed DTLSPlaintext header.
pub struct PlaintextHdr {
    pub content_type: u8,
    pub epoch: u16,
    pub seq: u64,
    pub len: usize,
}

/// Parses the 13-byte header at the start of `d`. Accepts content types
/// 21 (alert), 22 (handshake) and 26 (ack) only; `len` must fit within
/// `d`. The legacy version field is ignored (RFC 9147 §4).
pub fn parse_plaintext_header(d: &[u8]) -> Option<PlaintextHdr> {
    if d.len() < DTLS_PLAINTEXT_HDR_LEN {
        return None;
    }
    let content_type = d[0];
    if !plaintext_type_ok(content_type) {
        return None;
    }
    let epoch = ((d[3] as u16) << 8) | (d[4] as u16);
    let mut seq: u64 = 0;
    let mut i = 5;
    while i < 11 {
        seq = (seq << 8) | (d[i] as u64);
        i += 1;
    }
    let len = ((d[11] as usize) << 8) | (d[12] as usize);
    if len > d.len() - DTLS_PLAINTEXT_HDR_LEN {
        return None;
    }
    Some(PlaintextHdr {
        content_type,
        epoch,
        seq,
        len,
    })
}

// ============================================================================
// DTLSCiphertext unified header (RFC 9147 §4)
// ============================================================================

/// Writes the protected header as sent: first byte `0x2C | (epoch & 3)`,
/// 16-bit sequence number, 16-bit length (low 16 bits of each).
pub fn build_unified_header(
    epoch: u16,
    seq: u64,
    len: usize,
    out: &mut [u8; DTLS_UNIFIED_HDR_LEN],
) {
    out[0] = 0x2C | ((epoch & 3) as u8);
    out[1] = (seq >> 8) as u8;
    out[2] = seq as u8;
    out[3] = (len >> 8) as u8;
    out[4] = len as u8;
}

/// A parsed unified header.
pub struct UnifiedHdr {
    /// Low two bits of the epoch (the EE bits).
    pub epoch_lo: u8,
    /// Wire width of the sequence number: 1 or 2 bytes.
    pub seq_len: usize,
    /// True when an explicit length field follows the sequence number.
    pub has_len: bool,
    /// Total header length: 1 + seq_len + (2 when has_len).
    pub hdr_len: usize,
    /// Length of the encrypted record; `d.len() - hdr_len` when `!has_len`.
    pub body_len: usize,
    /// True when the C bit is set; the caller refuses such records because
    /// no connection id is ever negotiated.
    pub cid: bool,
}

/// Parses a unified header at the start of `d`. The first byte must carry
/// the fixed 001 bits; S and L are honoured as received. `body_len` must
/// fit within `d`.
pub fn parse_unified_header(d: &[u8]) -> Option<UnifiedHdr> {
    if d.is_empty() {
        return None;
    }
    let first = d[0];
    if first & 0xE0 != 0x20 {
        return None;
    }
    let cid = first & 0x10 != 0;
    let seq_len = if first & 0x08 != 0 { 2 } else { 1 };
    let has_len = first & 0x04 != 0;
    let hdr_len = 1 + seq_len + if has_len { 2 } else { 0 };
    if d.len() < hdr_len {
        return None;
    }
    let body_len = if has_len {
        let off = 1 + seq_len;
        let l = ((d[off] as usize) << 8) | (d[off + 1] as usize);
        if l > d.len() - hdr_len {
            return None;
        }
        l
    } else {
        d.len() - hdr_len
    };
    Some(UnifiedHdr {
        epoch_lo: first & 3,
        seq_len,
        has_len,
        hdr_len,
        body_len,
        cid,
    })
}

/// Classifies the first byte of a record: `Some(true)` for DTLSPlaintext
/// (content types 21/22/26), `Some(false)` for DTLSCiphertext (001xxxxx),
/// `None` for anything else.
pub fn record_is_plaintext(first: u8) -> Option<bool> {
    if plaintext_type_ok(first) {
        Some(true)
    } else if first & 0xE0 == 0x20 {
        Some(false)
    } else {
        None
    }
}

// ============================================================================
// Record number encryption (RFC 9147 §4.2.3)
// ============================================================================

/// `sn_key = HKDF-Expand-Label(secret, "sn", "", key_len)` under the
/// `dtls13` prefix. Writes `out[..suite.key_len()]`.
pub fn derive_sn_key(suite: CipherSuite, secret: &[u8], out: &mut [u8; 32]) {
    let kl = suite.key_len();
    hkdf_expand_label_prefixed(
        suite.hash_alg(),
        LABEL_PREFIX_DTLS13,
        secret,
        b"sn",
        &[],
        &mut out[..kl],
    );
}

/// The mask over a 16-byte ciphertext sample: AES-ECB(sn_key, sample) for
/// the AES suites (128 or 256 by `suite.key_len()`), the first 16 bytes of
/// a ChaCha20 block with counter = sample[0..4] little-endian and nonce =
/// sample[4..16] for ChaCha20-Poly1305. Only the first two bytes of the
/// mask reach the wire. An `sn_key` shorter than the suite's key yields an
/// all-zero mask; `seal_dtls_record` and `open_dtls_record` refuse such a
/// key before calling.
pub fn sn_mask(
    suite: CipherSuite,
    sn_key: &[u8],
    sample: &[u8; DTLS_SN_SAMPLE_LEN],
) -> [u8; DTLS_SN_SAMPLE_LEN] {
    let mut mask = [0u8; DTLS_SN_SAMPLE_LEN];
    if sn_key.len() < suite.key_len() {
        return mask;
    }
    match suite {
        CipherSuite::Aes128Gcm => {
            let mut key = [0u8; 16];
            let mut i = 0;
            while i < 16 {
                key[i] = sn_key[i];
                i += 1;
            }
            mask = *sample;
            let mut aes = AesKey::expand_128(&key);
            aes.encrypt_block(&mut mask);
            aes.wipe();
            zeroize(&mut key);
        }
        CipherSuite::Aes256Gcm => {
            let mut key = [0u8; 32];
            let mut i = 0;
            while i < 32 {
                key[i] = sn_key[i];
                i += 1;
            }
            mask = *sample;
            let mut aes = AesKey::expand_256(&key);
            aes.encrypt_block(&mut mask);
            aes.wipe();
            zeroize(&mut key);
        }
        CipherSuite::ChaCha20Poly1305 => {
            let mut key = [0u8; 32];
            let mut i = 0;
            while i < 32 {
                key[i] = sn_key[i];
                i += 1;
            }
            let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
            let mut nonce = [0u8; 12];
            i = 0;
            while i < 12 {
                nonce[i] = sample[4 + i];
                i += 1;
            }
            let block = chacha20_block(&key, counter, &nonce);
            i = 0;
            while i < DTLS_SN_SAMPLE_LEN {
                mask[i] = block[i];
                i += 1;
            }
            zeroize(&mut key);
        }
    }
    mask
}

/// The 48-bit sequence number with the given low `bits` (8 or 16) that is
/// numerically closest to `recv_high + 1` (RFC 9147 §4.2.2). The result
/// never exceeds `DTLS_SEQ_MAX`.
pub fn reconstruct_seq(recv_high: u64, wire_bits: u64, bits: u32) -> u64 {
    let span: u64 = 1 << bits;
    let mask = span - 1;
    let wire = wire_bits & mask;
    let expected = recv_high.saturating_add(1);
    let base = (expected & !mask) | wire;
    // The three candidates sharing the wire bits around `expected`.
    let mut best = base;
    let mut best_dist = base.abs_diff(expected);
    if base >= span {
        let lo = base - span;
        let d = lo.abs_diff(expected);
        if d < best_dist {
            best = lo;
            best_dist = d;
        }
    }
    let hi = base.saturating_add(span);
    if hi.abs_diff(expected) < best_dist {
        best = hi;
    }
    if best > DTLS_SEQ_MAX {
        // Step back to the largest value with the same wire bits.
        best = (DTLS_SEQ_MAX & !mask) | wire;
    }
    best
}

/// True when `keys.key_len` is the suite's key length.
fn aead_key_ok(suite: CipherSuite, keys: &TrafficKeys) -> bool {
    keys.key_len == suite.key_len()
}

/// AEAD-seal `data` in place with `aad`, returning the tag.
fn aead_seal(suite: CipherSuite, keys: &mut TrafficKeys, aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    let nonce = keys.nonce();
    match suite {
        CipherSuite::ChaCha20Poly1305 => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&keys.key);
            let tag = chacha20_poly1305_encrypt(&key, &nonce, aad, data);
            zeroize(&mut key);
            tag
        }
        CipherSuite::Aes128Gcm => keys.aes128().encrypt(&nonce, aad, data),
        CipherSuite::Aes256Gcm => keys.aes256().encrypt(&nonce, aad, data),
    }
}

/// AEAD-open `data` in place against `aad` and `tag`.
fn aead_open(
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let nonce = keys.nonce();
    match suite {
        CipherSuite::ChaCha20Poly1305 => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&keys.key);
            let ok = chacha20_poly1305_decrypt(&key, &nonce, aad, data, tag);
            zeroize(&mut key);
            ok
        }
        CipherSuite::Aes128Gcm => keys.aes128().decrypt(&nonce, aad, data, tag),
        CipherSuite::Aes256Gcm => keys.aes256().decrypt(&nonce, aad, data, tag),
    }
}

/// Seals one protected record in place. On entry
/// `buf[DTLS_UNIFIED_HDR_LEN .. DTLS_UNIFIED_HDR_LEN + plaintext_len]`
/// holds the plaintext; on success `buf[..n]` is the whole record (header
/// with the encrypted sequence number, ciphertext of
/// plaintext || inner_ct || zero padding, 16-byte tag) and `n` is returned.
/// The encrypted content is padded with zeros to at least 16 bytes so the
/// sequence-number sample never reaches into the tag; `buf` must hold
/// `DTLS_UNIFIED_HDR_LEN + max(plaintext_len + 1, 16) + 16` bytes.
/// `keys.seq` is the record sequence number (nonce = iv ^ seq, no epoch)
/// and advances by one. `None` leaves `buf` and `keys.seq` untouched: the
/// buffer is too small, the record would exceed a 16-bit length,
/// `keys.seq > DTLS_SEQ_MAX`, or the keys do not match the suite.
pub fn seal_dtls_record(
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    sn_key: &[u8],
    epoch: u16,
    inner_ct: u8,
    plaintext_len: usize,
    buf: &mut [u8],
) -> Option<usize> {
    if keys.seq > DTLS_SEQ_MAX || !aead_key_ok(suite, keys) || sn_key.len() < suite.key_len() {
        return None;
    }
    let data_len = match plaintext_len.checked_add(1) {
        Some(n) if n >= DTLS_SN_SAMPLE_LEN => n,
        Some(_) => DTLS_SN_SAMPLE_LEN,
        None => return None,
    };
    let ct_len = data_len + 16;
    if ct_len > 0xFFFF {
        return None;
    }
    let total = DTLS_UNIFIED_HDR_LEN + ct_len;
    if buf.len() < total {
        return None;
    }
    let seq = keys.seq;
    let data_len = frame_dtls_record(epoch, seq, inner_ct, plaintext_len, data_len, buf);
    let body = DTLS_UNIFIED_HDR_LEN;
    let mut hdr = [0u8; DTLS_UNIFIED_HDR_LEN];
    hdr.copy_from_slice(&buf[..body]);
    let tag = aead_seal(suite, keys, &hdr, &mut buf[body..body + data_len]);
    finish_dtls_record(suite, sn_key, data_len, &tag, buf);
    keys.seq = seq + 1;
    Some(total)
}

/// A record's header and text framed in `buf` around the plaintext at
/// `buf[DTLS_UNIFIED_HDR_LEN ..]`: the header (number `seq`, unmasked),
/// the inner content type, the padding to `data_len`. Returns `data_len`.
fn frame_dtls_record(
    epoch: u16,
    seq: u64,
    inner_ct: u8,
    plaintext_len: usize,
    data_len: usize,
    buf: &mut [u8],
) -> usize {
    let mut hdr = [0u8; DTLS_UNIFIED_HDR_LEN];
    build_unified_header(epoch, seq, data_len + 16, &mut hdr);
    buf[..DTLS_UNIFIED_HDR_LEN].copy_from_slice(&hdr);
    // Inner content type, then zero padding up to the sample size.
    let body = DTLS_UNIFIED_HDR_LEN;
    buf[body + plaintext_len] = inner_ct;
    let mut i = body + plaintext_len + 1;
    while i < body + data_len {
        buf[i] = 0;
        i += 1;
    }
    data_len
}

/// A sealed record finished in `buf`: its tag behind the `data_len` bytes
/// of ciphertext, and its sequence number masked over the first 16 of them.
fn finish_dtls_record(
    suite: CipherSuite,
    sn_key: &[u8],
    data_len: usize,
    tag: &[u8; 16],
    buf: &mut [u8],
) {
    let body = DTLS_UNIFIED_HDR_LEN;
    buf[body + data_len..body + data_len + 16].copy_from_slice(tag);
    let mut sample = [0u8; DTLS_SN_SAMPLE_LEN];
    sample.copy_from_slice(&buf[body..body + DTLS_SN_SAMPLE_LEN]);
    let mask = sn_mask(suite, sn_key, &sample);
    buf[1] ^= mask[0];
    buf[2] ^= mask[1];
}

/// A record whose seal runs over steps (`ChaChaPolyJob`), framed in `buf`
/// as `seal_dtls_record` frames it, its sequence number taken now so the
/// records sealed meanwhile take later ones. Returns the AEAD's key and
/// nonce, the text's length and the record's; the header the job
/// authenticates is `buf[..DTLS_UNIFIED_HDR_LEN]`. `None` on the terms of
/// `seal_dtls_record`, the ChaCha20-Poly1305 suite alone.
pub fn begin_dtls_seal(
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    sn_key: &[u8],
    epoch: u16,
    inner_ct: u8,
    plaintext_len: usize,
    buf: &mut [u8],
) -> Option<([u8; 32], [u8; 12], usize, usize)> {
    if suite != CipherSuite::ChaCha20Poly1305
        || keys.seq > DTLS_SEQ_MAX
        || !aead_key_ok(suite, keys)
        || sn_key.len() < suite.key_len()
    {
        return None;
    }
    let data_len = plaintext_len.checked_add(1)?.max(DTLS_SN_SAMPLE_LEN);
    let total = DTLS_UNIFIED_HDR_LEN + data_len + 16;
    if data_len + 16 > 0xFFFF || buf.len() < total {
        return None;
    }
    let seq = keys.seq;
    frame_dtls_record(epoch, seq, inner_ct, plaintext_len, data_len, buf);
    let nonce = keys.nonce();
    let mut key = [0u8; 32];
    key.copy_from_slice(&keys.key);
    keys.seq = seq + 1;
    Some((key, nonce, data_len, total))
}

/// The end of a seal `begin_dtls_seal` began: its tag and mask in place.
pub fn end_dtls_seal(
    suite: CipherSuite,
    sn_key: &[u8],
    data_len: usize,
    tag: &[u8; 16],
    buf: &mut [u8],
) {
    finish_dtls_record(suite, sn_key, data_len, tag, buf);
}

/// What `open_dtls_record` recovers.
pub struct Opened {
    /// The reconstructed 48-bit record sequence number.
    pub seq: u64,
    /// The inner content type.
    pub inner_ct: u8,
    /// Plaintext length; the bytes sit at `rec[hdr.hdr_len ..
    /// hdr.hdr_len + pt_len]`.
    pub pt_len: usize,
}

/// Opens one protected record `rec` (header + body, `hdr` parsed from it).
/// Decrypts the sequence number with the mask over the first 16
/// ciphertext bytes (shorter bodies are rejected), reconstructs the 48-bit
/// sequence closest to `recv_high + 1` from the 8 or 16 wire bits, sets
/// `keys.seq` to it, authenticates with AAD = the header carrying the
/// decrypted sequence bytes, and strips trailing zero padding to find the
/// inner content type. `keys.seq` stays at the record's number: a DTLS
/// receiver takes its next sequence from the next record, not a counter.
/// `None` on any failure; the caller drops the record silently (RFC 9147
/// §4.5.2). The bytes of `rec` are undefined after a failure. No replay
/// window is consulted.
pub fn open_dtls_record(
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    sn_key: &[u8],
    recv_high: u64,
    hdr: &UnifiedHdr,
    rec: &mut [u8],
) -> Option<Opened> {
    let (seq, data_end) = unmask_dtls_record(suite, keys, sn_key, recv_high, hdr, rec)?;
    let body = hdr.hdr_len;
    let mut aad = [0u8; DTLS_UNIFIED_HDR_LEN];
    aad[..body].copy_from_slice(&rec[..body]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&rec[data_end..data_end + 16]);
    let ok = aead_open(suite, keys, &aad[..body], &mut rec[body..data_end], &tag);
    if !ok {
        return None;
    }
    let (inner_ct, pt_len) = dtls_inner(&rec[body..data_end])?;
    Some(Opened {
        seq,
        inner_ct,
        pt_len,
    })
}

/// The first half of `open_dtls_record`, before the AEAD: the record's
/// shape checked, its sequence number decrypted in place in `rec`'s header
/// and reconstructed, and `keys.seq` set to it. Returns the number and
/// where the text ends (the tag's 16 bytes follow).
pub fn unmask_dtls_record(
    suite: CipherSuite,
    keys: &mut TrafficKeys,
    sn_key: &[u8],
    recv_high: u64,
    hdr: &UnifiedHdr,
    rec: &mut [u8],
) -> Option<(u64, usize)> {
    if hdr.cid || !aead_key_ok(suite, keys) || sn_key.len() < suite.key_len() {
        return None;
    }
    if hdr.hdr_len > DTLS_UNIFIED_HDR_LEN || hdr.seq_len == 0 || hdr.seq_len > 2 {
        return None;
    }
    let body = hdr.hdr_len;
    let end = match body.checked_add(hdr.body_len) {
        Some(e) if e <= rec.len() => e,
        _ => return None,
    };
    // The tag plus at least 16 bytes of ciphertext for the sample (which
    // also covers the inner content-type byte).
    if hdr.body_len < DTLS_SN_SAMPLE_LEN + 16 {
        return None;
    }

    let mut sample = [0u8; DTLS_SN_SAMPLE_LEN];
    sample.copy_from_slice(&rec[body..body + DTLS_SN_SAMPLE_LEN]);
    let mask = sn_mask(suite, sn_key, &sample);
    rec[1] ^= mask[0];
    let (wire, bits) = if hdr.seq_len == 2 {
        rec[2] ^= mask[1];
        ((((rec[1] as u64) << 8) | (rec[2] as u64)), 16)
    } else {
        (rec[1] as u64, 8)
    };
    let seq = reconstruct_seq(recv_high, wire, bits);
    keys.seq = seq;
    Some((seq, end - 16))
}

/// An opened DTLS record's inner content type and plaintext length, from
/// its decrypted text behind the zero padding.
pub fn dtls_inner(data: &[u8]) -> Option<(u8, usize)> {
    let mut pt_len = data.len();
    while pt_len > 0 && data[pt_len - 1] == 0 {
        pt_len -= 1;
    }
    if pt_len == 0 {
        return None;
    }
    pt_len -= 1;
    Some((data[pt_len], pt_len))
}

// ============================================================================
// Anti-replay window (RFC 9147 §4.5.1, RFC 4303 §3.4.3 shape)
// ============================================================================

/// Per-epoch anti-replay window, 64 records wide. Bit `i` of `bits` marks
/// `high - i` as seen.
#[derive(Clone, Copy)]
pub struct ReplayWindow {
    pub high: u64,
    pub bits: u64,
    pub seen_any: bool,
}

impl ReplayWindow {
    pub const fn new() -> Self {
        Self {
            high: 0,
            bits: 0,
            seen_any: false,
        }
    }

    /// True when `seq` has not been accepted and is not older than the
    /// window. Mutates nothing.
    pub fn is_fresh(&self, seq: u64) -> bool {
        if !self.seen_any || seq > self.high {
            return true;
        }
        let back = self.high - seq;
        if back >= 64 {
            return false;
        }
        self.bits & (1u64 << back) == 0
    }

    /// Records `seq` as seen. Call only after the record opens.
    pub fn accept(&mut self, seq: u64) {
        if !self.seen_any {
            self.high = seq;
            self.bits = 1;
            self.seen_any = true;
            return;
        }
        if seq > self.high {
            let shift = seq - self.high;
            self.bits = if shift >= 64 {
                1
            } else {
                (self.bits << shift) | 1
            };
            self.high = seq;
            return;
        }
        let back = self.high - seq;
        if back < 64 {
            self.bits |= 1u64 << back;
        }
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Handshake fragment header (RFC 9147 §5.2)
// ============================================================================

/// A DTLS handshake header: the TLS 4-byte header plus message_seq,
/// fragment_offset and fragment_length.
pub struct HsFrag {
    pub msg_type: u8,
    pub msg_len: usize,
    pub message_seq: u16,
    pub frag_off: usize,
    pub frag_len: usize,
}

/// Writes the 12-byte header; the 24-bit fields take their low 24 bits.
pub fn build_hs_header(f: &HsFrag, out: &mut [u8; DTLS_HS_HEADER_LEN]) {
    out[0] = f.msg_type;
    out[1] = (f.msg_len >> 16) as u8;
    out[2] = (f.msg_len >> 8) as u8;
    out[3] = f.msg_len as u8;
    out[4] = (f.message_seq >> 8) as u8;
    out[5] = f.message_seq as u8;
    out[6] = (f.frag_off >> 16) as u8;
    out[7] = (f.frag_off >> 8) as u8;
    out[8] = f.frag_off as u8;
    out[9] = (f.frag_len >> 16) as u8;
    out[10] = (f.frag_len >> 8) as u8;
    out[11] = f.frag_len as u8;
}

fn be24(d: &[u8], off: usize) -> usize {
    ((d[off] as usize) << 16) | ((d[off + 1] as usize) << 8) | (d[off + 2] as usize)
}

/// Parses the 12-byte header at the start of `d`; requires
/// `frag_off + frag_len <= msg_len` and `DTLS_HS_HEADER_LEN + frag_len <=
/// d.len()`.
pub fn parse_hs_header(d: &[u8]) -> Option<HsFrag> {
    if d.len() < DTLS_HS_HEADER_LEN {
        return None;
    }
    let msg_len = be24(d, 1);
    let message_seq = ((d[4] as u16) << 8) | (d[5] as u16);
    let frag_off = be24(d, 6);
    let frag_len = be24(d, 9);
    if frag_off + frag_len > msg_len || frag_len > d.len() - DTLS_HS_HEADER_LEN {
        return None;
    }
    Some(HsFrag {
        msg_type: d[0],
        msg_len,
        message_seq,
        frag_off,
        frag_len,
    })
}

// ============================================================================
// Reassembly bookkeeping
// ============================================================================

/// Received byte ranges `[start, end)` of the handshake message under
/// reassembly: sorted, merged, at most 8 disjoint ranges.
#[derive(Clone, Copy)]
pub struct FragRanges {
    pub ranges: [(u32, u32); 8],
    pub count: u8,
}

impl FragRanges {
    pub const fn new() -> Self {
        Self {
            ranges: [(0, 0); 8],
            count: 0,
        }
    }

    pub fn clear(&mut self) {
        self.count = 0;
    }

    /// Merges `[start, end)` into the set. Returns false, leaving the set
    /// unchanged, when the result would need a ninth range.
    pub fn insert(&mut self, start: u32, end: u32) -> bool {
        if start >= end {
            return true;
        }
        let mut out = [(0u32, 0u32); 9];
        let mut n = 0;
        let mut lo = start;
        let mut hi = end;
        let mut placed = false;
        let count = self.count as usize;
        let mut i = 0;
        while i < count && i < 8 {
            let (s, e) = self.ranges[i];
            if e < lo {
                // Entirely before the new range.
                out[n] = (s, e);
                n += 1;
            } else if s > hi {
                // Entirely after: the merged range goes first.
                if !placed {
                    out[n] = (lo, hi);
                    n += 1;
                    placed = true;
                }
                out[n] = (s, e);
                n += 1;
            } else {
                // Overlapping or adjacent: absorb.
                if s < lo {
                    lo = s;
                }
                if e > hi {
                    hi = e;
                }
            }
            i += 1;
        }
        if !placed {
            out[n] = (lo, hi);
            n += 1;
        }
        if n > 8 {
            return false;
        }
        i = 0;
        while i < n {
            self.ranges[i] = out[i];
            i += 1;
        }
        self.count = n as u8;
        true
    }

    /// True when the set is exactly the single range `[0, len)`; an empty
    /// message (`len == 0`) is covered by an empty set.
    pub fn covers(&self, len: u32) -> bool {
        if len == 0 {
            return self.count == 0;
        }
        self.count == 1 && self.ranges[0] == (0, len)
    }
}

impl Default for FragRanges {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// ACK records (RFC 9147 §7)
// ============================================================================

/// Builds an ACK body: a 16-bit byte-length prefix followed by
/// `count * 16` bytes, each a (uint64 epoch || uint64 seq) pair in
/// network order. Returns the body length written, or 0 when `out` is too
/// small or the list exceeds the 16-bit length.
pub fn build_dtls_ack_body(record_numbers: &[(u64, u64)], out: &mut [u8]) -> usize {
    let count = record_numbers.len();
    let bytes_len = count * 16;
    let body_len = 2 + bytes_len;
    if out.len() < body_len || bytes_len > 0xFFFF {
        return 0;
    }
    out[0] = (bytes_len >> 8) as u8;
    out[1] = bytes_len as u8;
    let mut i = 0;
    while i < count {
        let off = 2 + i * 16;
        let (epoch, seq) = record_numbers[i];
        let eb = epoch.to_be_bytes();
        let sb = seq.to_be_bytes();
        let mut j = 0;
        while j < 8 {
            out[off + j] = eb[j];
            out[off + 8 + j] = sb[j];
            j += 1;
        }
        i += 1;
    }
    body_len
}

/// Parses an ACK body, writing up to `out.len()` record numbers into
/// `out`. Returns how many it wrote; pairs beyond the caller's room are not
/// reported. Framing is strict: the body length must equal
/// `2 + bytes_len` exactly, with no trailing bytes, and `bytes_len` must
/// be a multiple of 16 (RFC 9147 §7 leaves no room for padding inside an
/// ACK body; record padding sits outside it).
pub fn parse_dtls_ack_body(body: &[u8], out: &mut [(u64, u64)]) -> Option<usize> {
    if body.len() < 2 {
        return None;
    }
    let bytes_len = ((body[0] as usize) << 8) | (body[1] as usize);
    if body.len() != 2 + bytes_len || !bytes_len.is_multiple_of(16) {
        return None;
    }
    let count = bytes_len / 16;
    let max = if count < out.len() { count } else { out.len() };
    let mut i = 0;
    while i < max {
        let off = 2 + i * 16;
        let mut e = [0u8; 8];
        let mut s = [0u8; 8];
        let mut j = 0;
        while j < 8 {
            e[j] = body[off + j];
            s[j] = body[off + 8 + j];
            j += 1;
        }
        out[i] = (u64::from_be_bytes(e), u64::from_be_bytes(s));
        i += 1;
    }
    Some(max)
}

// ============================================================================
// Stateless HelloRetryRequest cookie (RFC 9147 §5.1)
// ============================================================================

/// Cookie layout: [version:1 = 1][suite_id:2 BE][group:2 BE, 0 = none
/// requested][hash_len:1][hash of ClientHello1 with its 4-byte header :
/// hash_len][tag:32] where tag = HMAC-SHA256(key, everything before the
/// tag || client_ip(4) || client_port(2 BE)). `hash_len` is 32 or 48.
/// `DTLS_COOKIE_MAX` (handshake.rs) is the longest such cookie.
const COOKIE_VERSION: u8 = 1;
const COOKIE_PREFIX_LEN: usize = 1 + 2 + 2 + 1;
const COOKIE_TAG_LEN: usize = 32;

/// What a cookie carries.
pub struct Cookie {
    pub suite_id: u16,
    pub group: u16,
    pub hash: [u8; 48],
    pub hash_len: usize,
}

fn cookie_hash_len_ok(n: usize) -> bool {
    n == 32 || n == 48
}

/// HMAC-SHA256 over the cookie bytes before the tag and the client
/// address.
fn cookie_tag(key: &[u8; 32], ip: &[u8; 4], port: u16, head: &[u8]) -> [u8; COOKIE_TAG_LEN] {
    let mut msg = [0u8; COOKIE_PREFIX_LEN + 48 + 4 + 2];
    let n = head.len();
    msg[..n].copy_from_slice(head);
    msg[n..n + 4].copy_from_slice(ip);
    msg[n + 4] = (port >> 8) as u8;
    msg[n + 5] = port as u8;
    let mut tag = [0u8; COOKIE_TAG_LEN];
    hmac(HashAlg::Sha256, key, &msg[..n + 6], &mut tag);
    tag
}

/// Writes the cookie into `out` and returns its length; 0 when `out` is
/// too small or `c.hash_len` is neither 32 nor 48.
pub fn cookie_seal(key: &[u8; 32], ip: &[u8; 4], port: u16, c: &Cookie, out: &mut [u8]) -> usize {
    if !cookie_hash_len_ok(c.hash_len) {
        return 0;
    }
    let head_len = COOKIE_PREFIX_LEN + c.hash_len;
    let total = head_len + COOKIE_TAG_LEN;
    if out.len() < total {
        return 0;
    }
    out[0] = COOKIE_VERSION;
    out[1] = (c.suite_id >> 8) as u8;
    out[2] = c.suite_id as u8;
    out[3] = (c.group >> 8) as u8;
    out[4] = c.group as u8;
    out[5] = c.hash_len as u8;
    out[COOKIE_PREFIX_LEN..head_len].copy_from_slice(&c.hash[..c.hash_len]);
    let tag = cookie_tag(key, ip, port, &out[..head_len]);
    out[head_len..total].copy_from_slice(&tag);
    total
}

/// The tag of a cookie as it stands on the wire, unverified: one per
/// handshake and address, so it names the hello that carried it.
pub fn cookie_tag_of(cookie: &[u8]) -> Option<[u8; COOKIE_TAG_LEN]> {
    cookie.last_chunk::<COOKIE_TAG_LEN>().copied()
}

/// Constant-time equality of two 32-byte tags.
fn tag_eq(a: &[u8; COOKIE_TAG_LEN], b: &[u8; COOKIE_TAG_LEN]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < COOKIE_TAG_LEN {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Opens a cookie under either key (the current and the previous
/// secret) for the given client address. Tag comparison is constant
/// time and both keys are always tried.
pub fn cookie_open(keys: &[[u8; 32]; 2], ip: &[u8; 4], port: u16, cookie: &[u8]) -> Option<Cookie> {
    if cookie.len() < COOKIE_PREFIX_LEN + COOKIE_TAG_LEN || cookie[0] != COOKIE_VERSION {
        return None;
    }
    let hash_len = cookie[5] as usize;
    if !cookie_hash_len_ok(hash_len) {
        return None;
    }
    let head_len = COOKIE_PREFIX_LEN + hash_len;
    if cookie.len() != head_len + COOKIE_TAG_LEN {
        return None;
    }
    let mut tag = [0u8; COOKIE_TAG_LEN];
    tag.copy_from_slice(&cookie[head_len..]);
    let head = &cookie[..head_len];
    let t0 = cookie_tag(&keys[0], ip, port, head);
    let t1 = cookie_tag(&keys[1], ip, port, head);
    let ok0 = tag_eq(&t0, &tag);
    let ok1 = tag_eq(&t1, &tag);
    if !(ok0 | ok1) {
        return None;
    }
    let mut c = Cookie {
        suite_id: ((cookie[1] as u16) << 8) | (cookie[2] as u16),
        group: ((cookie[3] as u16) << 8) | (cookie[4] as u16),
        hash: [0u8; 48],
        hash_len,
    };
    c.hash[..hash_len].copy_from_slice(&cookie[COOKIE_PREFIX_LEN..head_len]);
    Some(c)
}
