// X.509 DER parser and constrained-path certificate validator.
//
// The supported profile is deliberately narrow: ECDSA-with-SHA-256 over a
// P-256 subject key, DER only, one path built in the order the peer sent it,
// no revocation, no name constraints, no policy processing, one trust anchor.
// Anything outside the profile is refused rather than partially interpreted —
// a certificate that parses under looser rules than it was signed under is a
// certificate whose validated meaning differs from its signed meaning.
//
// Pure Rust, no_std, no heap.

/// DER tag types
const TAG_SEQUENCE: u8 = 0x30;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_BOOLEAN: u8 = 0x01;
const TAG_OID: u8 = 0x06;
/// ASN.1 NULL, the explicit `parameters` of an RSA AlgorithmIdentifier.
const TAG_NULL: u8 = 0x05;
const TAG_UTC_TIME: u8 = 0x17;
const TAG_GENERALIZED_TIME: u8 = 0x18;
const TAG_CONTEXT_0: u8 = 0xA0;
const TAG_CONTEXT_1: u8 = 0xA1;
const TAG_CONTEXT_2: u8 = 0xA2;
const TAG_CONTEXT_3: u8 = 0xA3;

/// dNSName inside a SAN GeneralName ([2] IMPLICIT IA5String).
const TAG_SAN_DNS: u8 = 0x82;

/// uniformResourceIdentifier inside a SAN GeneralName
/// ([6] IMPLICIT IA5String). This is where a SPIFFE ID lives.
const TAG_SAN_URI: u8 = 0x86;

/// iPAddress inside a SAN GeneralName ([7] IMPLICIT OCTET STRING): 4 bytes
/// for IPv4, 16 for IPv6, network order (RFC 5280 §4.2.1.6).
const TAG_SAN_IP: u8 = 0x87;

/// OID for SubjectAltName: 2.5.29.17
const OID_SAN: [u8; 3] = [0x55, 0x1D, 0x11];
/// OID for BasicConstraints: 2.5.29.19
const OID_BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1D, 0x13];
/// OID for KeyUsage: 2.5.29.15
const OID_KEY_USAGE: [u8; 3] = [0x55, 0x1D, 0x0F];
/// OID for ExtKeyUsage: 2.5.29.37
const OID_EXT_KEY_USAGE: [u8; 3] = [0x55, 0x1D, 0x25];
/// OID for NameConstraints: 2.5.29.30
const OID_NAME_CONSTRAINTS: [u8; 3] = [0x55, 0x1D, 0x1E];

/// OID for id-kp-serverAuth: 1.3.6.1.5.5.7.3.1
const OID_KP_SERVER_AUTH: [u8; 8] = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// OID for id-kp-clientAuth: 1.3.6.1.5.5.7.3.2
const OID_KP_CLIENT_AUTH: [u8; 8] = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// OID for ecPublicKey: 1.2.840.10045.2.1
const OID_EC_PUBKEY: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];

/// OID for prime256v1 (P-256): 1.2.840.10045.3.1.7
const OID_P256: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

/// OID for prime384v1 (P-384): 1.3.132.0.34
const OID_P384: [u8; 5] = [0x2B, 0x81, 0x04, 0x00, 0x22];

/// OID for ecdsa-with-SHA256: 1.2.840.10045.4.3.2
const OID_ECDSA_SHA256: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

/// OID for ecdsa-with-SHA384: 1.2.840.10045.4.3.3
const OID_ECDSA_SHA384: [u8; 8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];

/// OID for id-Ed25519: 1.3.101.112. Ed25519 names one OID for both the
/// key and the signature — there is no separate hash to name.
const OID_ED25519: [u8; 3] = [0x2B, 0x65, 0x70];

/// OID for rsaEncryption: 1.2.840.113549.1.1.1. An RSA key's
/// AlgorithmIdentifier carries an explicit NULL `parameters`.
const OID_RSA_ENCRYPTION: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// OID for sha256WithRSAEncryption: 1.2.840.113549.1.1.11.
const OID_SHA256_WITH_RSA: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
/// OID for sha384WithRSAEncryption: 1.2.840.113549.1.1.12.
const OID_SHA384_WITH_RSA: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
/// OID for id-RSASSA-PSS: 1.2.840.113549.1.1.10. Named so the log can say
/// what it met; not verified.
const OID_RSASSA_PSS: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];

/// OIDs for ML-DSA (FIPS 204), 2.16.840.1.101.3.4.3.17/18/19.
const OID_ML_DSA_44: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
const OID_ML_DSA_65: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_ML_DSA_87: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];

/// Certificate suites: a key type paired with the hash it signs under.
///
/// A suite id is what the rest of the stack carries instead of an OID, so
/// a size, a policy decision or a capability check is a lookup keyed by
/// algorithm: a P-256 signature is 64 bytes and its key 65, while an
/// ML-DSA-65 certificate is roughly 4 KB against P-256's few hundred bytes.
///
/// **Naming a suite is not implementing it.** [`is_implemented`] is the
/// only thing that says whether this build can verify one, and
/// `verify_chain` refuses anything else with
/// [`CERT_ERR_UNSUPPORTED_SUITE`].
pub mod suite {
    /// An algorithm this build could not resolve to a suite at all.
    ///
    /// Distinct from a suite that is known but not implemented: the first
    /// is "we do not know what this is", the second "we know and cannot
    /// check it". Both are refused, and the operator log tells them apart.
    pub const UNKNOWN: u16 = 0;
    pub const ECDSA_P256_SHA256: u16 = 1;
    pub const ECDSA_P384_SHA384: u16 = 2;
    pub const ED25519: u16 = 3;
    pub const ML_DSA_44: u16 = 4;
    pub const ML_DSA_65: u16 = 5;
    pub const ML_DSA_87: u16 = 6;
    /// RSA KEYS, by modulus width. A key suite rather than a signature
    /// suite: an RSA key signs under more than one hash, so the width is
    /// what the key says and the hash is what the signature says.
    pub const RSA_2048: u16 = 7;
    pub const RSA_3072: u16 = 8;
    pub const RSA_4096: u16 = 9;
    /// RSA SIGNATURES: RSASSA-PKCS1-v1_5 under the named hash, made by a
    /// key of any RSA width.
    pub const RSA_PKCS1_SHA256: u16 = 10;
    pub const RSA_PKCS1_SHA384: u16 = 11;
    /// RSASSA-PSS as a certificate signature. Named, refused: no public
    /// issuer signs certificates with it.
    pub const RSA_PSS: u16 = 12;

    /// Highest suite id this registry defines.
    pub const MAX_ID: u16 = RSA_PSS;

    /// Whether this build can actually verify a signature in `suite`.
    ///
    /// Both ECDSA curves, Ed25519, the three ML-DSA parameter sets and the
    /// RSA suites, on every target. RSA-PSS is named but not verified: its
    /// id lets the log and the policy say what was met, and `verify_chain`
    /// refuses anything this returns false for rather than treating an
    /// unrecognised algorithm as an unchecked one.
    #[must_use]
    pub const fn is_implemented(suite: u16) -> bool {
        matches!(
            suite,
            ED25519
                | ECDSA_P256_SHA256
                | ECDSA_P384_SHA384
                | ML_DSA_44
                | ML_DSA_65
                | ML_DSA_87
                | RSA_2048
                | RSA_3072
                | RSA_4096
                | RSA_PKCS1_SHA256
                | RSA_PKCS1_SHA384
        )
    }

    /// The algorithm family a suite belongs to, for the downgrade rule.
    ///
    /// A chain is only as strong as its weakest issuer, and within one
    /// family a weaker issuer vouching for a stronger key is refused. Across
    /// families the comparison is not made: the public web is built of
    /// RSA-2048 intermediates issuing P-256 leaves, every root program
    /// admits that shape, and the chain's strength is bounded by the anchor
    /// the operator chose in any case. A suite this build cannot place in a
    /// family compares against everything, so `UNKNOWN` stays the weaker
    /// side of every comparison.
    #[must_use]
    pub const fn family(suite: u16) -> u8 {
        match suite {
            ECDSA_P256_SHA256 | ECDSA_P384_SHA384 => 1,
            ED25519 => 2,
            ML_DSA_44 | ML_DSA_65 | ML_DSA_87 => 3,
            RSA_2048 | RSA_3072 | RSA_4096 | RSA_PKCS1_SHA256 | RSA_PKCS1_SHA384 | RSA_PSS => 4,
            _ => 0,
        }
    }

    /// Whether `issuer` vouching for `subject` is a downgrade: the issuer's
    /// key is weaker than the key it signs, within one family (see
    /// [`family`]).
    #[must_use]
    pub const fn is_downgrade(issuer: u16, subject: u16) -> bool {
        let same_family = family(issuer) == family(subject) || family(issuer) == 0;
        same_family && security_bits(issuer) < security_bits(subject)
    }

    /// Whether a key of `key_suite` is one that makes signatures of
    /// `sig_suite`. For every suite but RSA the two are the same id; an
    /// RSA key of any width signs PKCS#1 v1.5 under either hash.
    #[must_use]
    pub const fn key_signs(key_suite: u16, sig_suite: u16) -> bool {
        match key_suite {
            RSA_2048 | RSA_3072 | RSA_4096 => {
                matches!(sig_suite, RSA_PKCS1_SHA256 | RSA_PKCS1_SHA384)
            }
            _ => key_suite == sig_suite && key_suite != UNKNOWN,
        }
    }

    /// Classical-equivalent security level in bits. Used to detect a
    /// downgrade: an issuer weaker than the key it signs makes that key
    /// only as strong as the issuer.
    #[must_use]
    pub const fn security_bits(suite: u16) -> u16 {
        match suite {
            ECDSA_P256_SHA256 | ED25519 | ML_DSA_44 => 128,
            ECDSA_P384_SHA384 | ML_DSA_65 => 192,
            ML_DSA_87 => 256,
            // SP 800-57 Part 1 tabulates 2048 → 112 and 3072 → 128 and does
            // not list 4096; the conservative tabulated row is used rather
            // than an interpolation.
            RSA_2048 => 112,
            RSA_3072 | RSA_4096 => 128,
            // A signature suite's strength is its hash's; the key it was
            // made with is the bound that matters and is compared as a key.
            RSA_PKCS1_SHA256 | RSA_PSS => 128,
            RSA_PKCS1_SHA384 => 192,
            // An unresolvable suite is worth nothing, so it can never be
            // the stronger side of a comparison.
            _ => 0,
        }
    }

    /// Longest subject public key, in bytes.
    #[must_use]
    pub const fn max_public_key_len(suite: u16) -> usize {
        match suite {
            ECDSA_P256_SHA256 => 65, // uncompressed point: 0x04 || X || Y
            ECDSA_P384_SHA384 => 97,
            ED25519 => 32,
            ML_DSA_44 => 1312,
            ML_DSA_65 => 1952,
            ML_DSA_87 => 2592,
            // RSAPublicKey DER: SEQUENCE, INTEGER n with its sign octet,
            // INTEGER e of up to four bytes.
            RSA_2048 => 270,
            RSA_3072 => 398,
            RSA_4096 => 526,
            _ => 0,
        }
    }

    /// Longest signature, in bytes. DER-encoded for ECDSA, which is why
    /// these exceed the raw `r‖s` length.
    #[must_use]
    pub const fn max_signature_len(suite: u16) -> usize {
        match suite {
            ECDSA_P256_SHA256 => 72,
            ECDSA_P384_SHA384 => 104,
            ED25519 => 64,
            ML_DSA_44 => 2420,
            ML_DSA_65 => 3309,
            ML_DSA_87 => 4627,
            RSA_2048 => 256,
            RSA_3072 => 384,
            // A PKCS#1 signature is the modulus width, so a signature suite
            // is bounded by the widest key that may make one.
            RSA_4096 | RSA_PKCS1_SHA256 | RSA_PKCS1_SHA384 | RSA_PSS => 512,
            _ => 0,
        }
    }

    /// Buffer a single certificate in this suite must fit in.
    ///
    /// The names, extensions and DER framing around the key and signature
    /// are bounded generously and identically across suites; what varies
    /// is the two variable-length fields, so the bound is derived from
    /// them rather than picked.
    #[must_use]
    pub const fn max_certificate_len(suite: u16) -> usize {
        /// Names, validity, extensions and DER framing.
        const ENVELOPE: usize = 1024;
        if suite == UNKNOWN {
            return 0;
        }
        ENVELOPE + max_public_key_len(suite) + max_signature_len(suite)
    }

    /// Buffer a whole chain in this suite must fit in.
    #[must_use]
    pub const fn max_chain_len_bytes(suite: u16) -> usize {
        max_certificate_len(suite) * super::MAX_CHAIN_LEN
    }

    /// This suite's bit in an `allowed_suites` mask. `UNKNOWN` and any id
    /// past [`MAX_ID`] have no bit, so they can never be allowed.
    #[must_use]
    pub const fn mask(suite: u16) -> u32 {
        if suite == UNKNOWN || suite > MAX_ID {
            0
        } else {
            1u32 << suite
        }
    }

    /// Every suite this build can verify. The sane default for a policy.
    ///
    /// Derived from [`is_implemented`] rather than listed again, so a
    /// suite cannot become verifiable without becoming permissible by
    /// default — or, worse, the reverse.
    pub const IMPLEMENTED: u32 = {
        let mut allowed = 0u32;
        let mut suite = 1u16;
        while suite <= MAX_ID {
            if is_implemented(suite) {
                allowed |= mask(suite);
            }
            suite += 1;
        }
        allowed
    };
}

/// The key suite an RSA modulus of `bits` belongs to, or `UNKNOWN` for a
/// width this registry does not name. Widths between the named ones are
/// keys no issuer mints and no size here is derived for.
#[must_use]
const fn rsa_key_suite_for_bits(bits: usize) -> u16 {
    match bits {
        2048 => suite::RSA_2048,
        3072 => suite::RSA_3072,
        4096 => suite::RSA_4096,
        _ => suite::UNKNOWN,
    }
}

/// Resolve a `signatureAlgorithm` OID to a suite id.
///
/// Returns [`suite::UNKNOWN`] rather than failing: an algorithm nobody
/// here recognises is a policy answer, not a parse error, and reporting it
/// as malformed DER would send an operator looking for a corrupt file.
#[must_use]
fn suite_from_signature_oid(oid: &[u8]) -> u16 {
    if oid == OID_ECDSA_SHA256 {
        suite::ECDSA_P256_SHA256
    } else if oid == OID_ECDSA_SHA384 {
        suite::ECDSA_P384_SHA384
    } else if oid == OID_ED25519 {
        suite::ED25519
    } else if oid == OID_ML_DSA_44 {
        suite::ML_DSA_44
    } else if oid == OID_ML_DSA_65 {
        suite::ML_DSA_65
    } else if oid == OID_ML_DSA_87 {
        suite::ML_DSA_87
    } else if oid == OID_SHA256_WITH_RSA {
        suite::RSA_PKCS1_SHA256
    } else if oid == OID_SHA384_WITH_RSA {
        suite::RSA_PKCS1_SHA384
    } else if oid == OID_RSASSA_PSS {
        suite::RSA_PSS
    } else {
        suite::UNKNOWN
    }
}

/// KeyUsage bit positions (RFC 5280 §4.2.1.3), numbered from the most
/// significant bit of the first content octet.
const KU_DIGITAL_SIGNATURE: u16 = 1 << 0;
const KU_KEY_CERT_SIGN: u16 = 1 << 5;

/// Parse a DER length field. Returns (length, bytes_consumed).
///
/// DER (X.690 §10.1) admits exactly one encoding per length: the short
/// form below 128, and otherwise the shortest long form with no
/// leading zero octet. The indefinite form (0x80) is BER only. A
/// parser that accepts the redundant encodings gives every certificate
/// several byte representations, which breaks the assumption that
/// signing the bytes signs the structure.
fn der_length(data: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos >= data.len() {
        return None;
    }
    let first = data[pos];
    if first < 0x80 {
        Some((first as usize, 1))
    } else if first == 0x81 {
        if pos + 1 >= data.len() {
            return None;
        }
        let len = data[pos + 1] as usize;
        if len < 0x80 {
            return None;
        } // must have used the short form
        Some((len, 2))
    } else if first == 0x82 {
        if pos + 2 >= data.len() {
            return None;
        }
        if data[pos + 1] == 0 {
            return None;
        } // non-minimal
        let len = ((data[pos + 1] as usize) << 8) | (data[pos + 2] as usize);
        Some((len, 3))
    } else if first == 0x83 {
        if pos + 3 >= data.len() {
            return None;
        }
        if data[pos + 1] == 0 {
            return None;
        } // non-minimal
        let len = ((data[pos + 1] as usize) << 16)
            | ((data[pos + 2] as usize) << 8)
            | (data[pos + 3] as usize);
        Some((len, 4))
    } else {
        None
    }
}

/// Parse DER tag+length, return (content_start, content_length, total_consumed)
fn der_tlv(data: &[u8], pos: usize) -> Option<(usize, usize, usize)> {
    if pos >= data.len() {
        return None;
    }
    let _tag = data[pos];
    let (len, len_bytes) = der_length(data, pos + 1)?;
    let content_start = pos + 1 + len_bytes;
    if content_start + len > data.len() {
        return None;
    }
    Some((content_start, len, 1 + len_bytes + len))
}

// ======================================================================
// Validation reason codes
//
// One code per distinguishable cause. An operator must be able to tell
// wrong-authority from wrong-name from expired from malformed; a gate that
// fails closed for the wrong reason is a gate that will open again when that
// reason is fixed, so tests assert the code, not merely the refusal.
// ======================================================================

pub const CERT_OK: u32 = 0;
/// The Certificate message itself did not parse.
pub const CERT_ERR_MSG_MALFORMED: u32 = 1;
/// The Certificate message carried no certificate.
pub const CERT_ERR_EMPTY_CHAIN: u32 = 2;
/// A certificate in the path is outside the supported profile.
pub const CERT_ERR_MALFORMED: u32 = 3;
/// The configured trust anchor did not parse.
pub const CERT_ERR_ANCHOR_MALFORMED: u32 = 4;
/// More certificates than [`MAX_CHAIN_LEN`].
pub const CERT_ERR_CHAIN_TOO_LONG: u32 = 5;
/// Issuer and subject names do not chain in the order the peer sent them.
pub const CERT_ERR_ISSUER_MISMATCH: u32 = 6;
/// A certificate's signature did not verify under its stated issuer's key.
pub const CERT_ERR_SIGNATURE: u32 = 7;
/// The path reaches no configured trust anchor.
pub const CERT_ERR_NO_ANCHOR: u32 = 8;
/// An issuing certificate lacks `basicConstraints cA = TRUE`.
pub const CERT_ERR_NOT_CA: u32 = 9;
/// An issuing certificate lacks `keyUsage keyCertSign`.
pub const CERT_ERR_NO_KEY_CERT_SIGN: u32 = 10;
/// `pathLenConstraint` exceeded.
pub const CERT_ERR_PATH_LEN: u32 = 11;
/// The end entity asserts `cA = TRUE`.
pub const CERT_ERR_LEAF_IS_CA: u32 = 12;
/// The end entity's `keyUsage` excludes `digitalSignature`.
pub const CERT_ERR_LEAF_KEY_USAGE: u32 = 13;
/// The end entity's extended key usage is absent or names another purpose.
pub const CERT_ERR_LEAF_EKU: u32 = 14;
/// The end entity's names do not include the expected name.
pub const CERT_ERR_NAME_MISMATCH: u32 = 15;
/// The end entity carries no `dNSName` SAN at all.
pub const CERT_ERR_NAME_ABSENT: u32 = 16;
/// A critical extension the profile does not understand.
pub const CERT_ERR_CRITICAL_EXT: u32 = 17;
/// `now > notAfter`.
pub const CERT_ERR_EXPIRED: u32 = 18;
/// `now < notBefore`.
pub const CERT_ERR_NOT_YET_VALID: u32 = 19;
/// Validity is enforced but the platform has no synchronised wall clock.
pub const CERT_ERR_NO_CLOCK: u32 = 20;
/// The pinned profile's leaf key is not the pinned key.
pub const CERT_ERR_PIN_MISMATCH: u32 = 21;
/// A subject public key is not a valid P-256 point.
pub const CERT_ERR_BAD_KEY: u32 = 22;
/// No peer-authentication profile was selected.
pub const CERT_ERR_NO_PROFILE: u32 = 23;
/// A certificate in the chain uses a suite the policy does not allow, or
/// that this build cannot verify at all.
///
/// Distinct from [`CERT_ERR_MALFORMED`]: the DER was fine and the
/// algorithm was legible. Answering "malformed" for an unsupported
/// algorithm is how a deployment ends up hunting a corrupt file that is
/// not corrupt.
pub const CERT_ERR_UNSUPPORTED_SUITE: u32 = 24;
/// An issuer's suite is weaker than the key it signed.
///
/// A signature is worth the weaker of the two: a P-256 key vouched for by
/// a CA whose own signature is 80-bit is an 80-bit key with a 128-bit key
/// inside it. Refused rather than reported, because the whole point of
/// deploying the stronger key was not to have this happen.
pub const CERT_ERR_DOWNGRADE: u32 = 25;

fluxor_rt::name_table!(
    CERT_ERROR_NAMES = [
        b"ok",
        b"message-malformed",
        b"empty-chain",
        b"malformed",
        b"anchor-malformed",
        b"chain-too-long",
        b"issuer-mismatch",
        b"signature",
        b"unknown-ca",
        b"not-ca",
        b"no-key-cert-sign",
        b"path-len",
        b"leaf-is-ca",
        b"leaf-key-usage",
        b"leaf-eku",
        b"name-mismatch",
        b"name-absent",
        b"critical-ext",
        b"expired",
        b"not-yet-valid",
        b"no-clock",
        b"pin-mismatch",
        b"bad-key",
        b"no-profile",
        b"unsupported-suite",
        b"downgrade",
    ]
);

/// Short stable token for a reason code (`CERT_*`, indexed by code), for the
/// operator-facing log line.
pub fn cert_error_text(code: u32) -> &'static [u8] {
    let name = CERT_ERROR_NAMES.get(code as usize);
    if name.is_empty() {
        b"unknown"
    } else {
        name
    }
}

/// TLS alert (RFC 8446 §6.2) that tells the peer as much as it may know.
pub fn cert_error_alert(code: u32) -> u8 {
    match code {
        CERT_ERR_NO_ANCHOR | CERT_ERR_PIN_MISMATCH | CERT_ERR_SIGNATURE => 48, // unknown_ca
        CERT_ERR_EXPIRED | CERT_ERR_NOT_YET_VALID | CERT_ERR_NO_CLOCK => 45, // certificate_expired
        CERT_ERR_NAME_MISMATCH | CERT_ERR_NAME_ABSENT => 49,                 // access_denied
        _ => 42,                                                             // bad_certificate
    }
}

// ======================================================================
// Certificate parsing
// ======================================================================

/// X.509 certificate parsed fields
pub struct X509Cert<'a> {
    /// Raw TBSCertificate (for signature verification)
    pub tbs_raw: &'a [u8],
    /// The suite this certificate's own signature is in — how its issuer
    /// signed it. [`suite::UNKNOWN`] when the algorithm OID resolved to
    /// nothing this build knows.
    ///
    /// Separate from `key_suite` because they are separate facts: a P-256
    /// key signed by a P-384 CA is an ordinary, correct certificate. A
    /// single `suite` field would have to pick one and silently lose the
    /// other, and the one it lost is the one a downgrade check needs.
    pub suite: u16,
    /// The suite of the subject public key — what this certificate is
    /// *about*, as opposed to who vouched for it.
    pub key_suite: u16,
    /// Subject public key. Its encoding is `key_suite`'s: an uncompressed
    /// point for EC, the raw key for everything else. Never interpret it
    /// without reading `key_suite` first.
    pub public_key: &'a [u8],
    /// Signature algorithm OID bytes
    pub sig_alg: &'a [u8],
    /// Signature value bytes (DER-encoded for ECDSA)
    pub signature: &'a [u8],
    /// Raw DER of the issuer Name, for path construction. Names are
    /// compared as bytes: the profile admits no normalisation, so two
    /// encodings of "the same" name are two names.
    pub issuer_raw: &'a [u8],
    /// Raw DER of the subject Name.
    pub subject_raw: &'a [u8],
    /// `notBefore` / `notAfter` as seconds since the Unix epoch.
    pub not_before: u64,
    pub not_after: u64,
    /// Offset and length of the extensions `[3]` SEQUENCE content, within
    /// the certificate DER. Length 0 when the certificate has none. An
    /// offset rather than a slice so an extension's own offsets stay
    /// comparable with the buffer the signature covered.
    pub ext_off: usize,
    pub ext_len: usize,
}

/// Parse X.509 DER certificate.
///
/// The supported profile is a single shape: an ECDSA-with-SHA-256
/// signature over a certificate whose subject key is a P-256 point.
/// Everything the profile fixes is checked here rather than at the
/// call sites, so no caller can consume a certificate that only
/// partly matches:
///
///   - the outer SEQUENCE spans the whole input, with no trailing
///     bytes to carry a second structure a different parser might see;
///   - `Certificate.signatureAlgorithm` equals
///     `tbsCertificate.signature`, so the algorithm covered by the
///     signature is the algorithm used to check it (RFC 5280 §4.1.1.2);
///   - both are `ecdsa-with-SHA256`;
///   - the signatureValue BIT STRING is whole-octet;
///   - every TBSCertificate field is at its ASN.1 position, so no field
///     is located by guessing an index.
pub fn parse_certificate(cert: &[u8]) -> Option<X509Cert<'_>> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    if cert.len() < 10 {
        return None;
    }
    if cert[0] != TAG_SEQUENCE {
        return None;
    }
    let (cert_start, cert_len, cert_total) = der_tlv(cert, 0)?;
    if cert_total != cert.len() {
        return None;
    } // trailing bytes
    let cert_end = cert_start + cert_len;

    // Parse TBSCertificate
    let tbs_tag_pos = cert_start;
    if cert[tbs_tag_pos] != TAG_SEQUENCE {
        return None;
    }
    let (tbs_start, tbs_len, tbs_total) = der_tlv(cert, tbs_tag_pos)?;
    let tbs_raw = &cert[tbs_tag_pos..tbs_tag_pos + tbs_total];

    // Parse signatureAlgorithm
    let sig_alg_pos = tbs_tag_pos + tbs_total;
    if sig_alg_pos >= cert_end {
        return None;
    }
    if cert[sig_alg_pos] != TAG_SEQUENCE {
        return None;
    }
    let (_sa_start, _sa_len, sa_total) = der_tlv(cert, sig_alg_pos)?;
    let sig_alg = extract_oid(cert, sig_alg_pos)?;
    if !alg_id_params_admitted(cert, sig_alg_pos, sig_alg) {
        return None;
    }
    let sig_suite = suite_from_signature_oid(sig_alg);

    // Parse signatureValue (BIT STRING)
    let sig_pos = sig_alg_pos + sa_total;
    if sig_pos >= cert_end || cert[sig_pos] != TAG_BIT_STRING {
        return None;
    }
    let (sig_start, sig_len, sig_total) = der_tlv(cert, sig_pos)?;
    if sig_pos + sig_total != cert_end {
        return None;
    } // trailing bytes
    if sig_len < 2 || cert[sig_start] != 0 {
        return None;
    } // unused-bits must be 0
    let signature = &cert[sig_start + 1..sig_start + sig_len];

    let tbs = parse_tbs(cert, tbs_start, tbs_len)?;

    // The inner `tbsCertificate.signature` must name the same
    // algorithm; a mismatch means the signature covers a claim the
    // outer field contradicts.
    if tbs.inner_sig_alg != sig_alg {
        return None;
    }

    // A signature longer than its suite allows is not that suite's
    // signature. Refused here so no verifier is handed a length its
    // suite says cannot exist. An ECDSA algorithm identifier names the
    // hash and not the curve, so its bound is the larger curve's: the
    // key-pairing rule, not the parser, refuses a curve signed under the
    // other curve's hash.
    let sig_bound = match sig_suite {
        suite::ECDSA_P256_SHA256 | suite::ECDSA_P384_SHA384 => {
            suite::max_signature_len(suite::ECDSA_P384_SHA384)
        }
        other => suite::max_signature_len(other),
    };
    if sig_suite != suite::UNKNOWN && signature.len() > sig_bound {
        return None;
    }

    Some(X509Cert {
        tbs_raw,
        suite: sig_suite,
        key_suite: tbs.key_suite,
        public_key: tbs.public_key,
        sig_alg,
        signature,
        issuer_raw: tbs.issuer_raw,
        subject_raw: tbs.subject_raw,
        not_before: tbs.not_before,
        not_after: tbs.not_after,
        ext_off: tbs.ext_off,
        ext_len: tbs.ext_len,
    })
}

struct Tbs<'a> {
    /// Suite of the subject public key, resolved from the SPKI
    /// AlgorithmIdentifier.
    key_suite: u16,
    inner_sig_alg: &'a [u8],
    issuer_raw: &'a [u8],
    subject_raw: &'a [u8],
    not_before: u64,
    not_after: u64,
    public_key: &'a [u8],
    ext_off: usize,
    ext_len: usize,
}

/// Walk TBSCertificate positionally (RFC 5280 §4.1.2). Every field is read
/// at its ASN.1 position; nothing is located by scanning for a tag, because a
/// scan finds whichever copy an attacker placed first.
fn parse_tbs(cert: &[u8], start: usize, len: usize) -> Option<Tbs<'_>> {
    let end = start + len;
    let mut pos = start;

    // version [0] EXPLICIT, optional
    if pos < end && cert[pos] == TAG_CONTEXT_0 {
        let (_, _, total) = der_tlv(cert, pos)?;
        pos += total;
    }
    // serialNumber
    if pos >= end || cert[pos] != TAG_INTEGER {
        return None;
    }
    let (_, _, total) = der_tlv(cert, pos)?;
    pos += total;
    // signature AlgorithmIdentifier
    if pos >= end || cert[pos] != TAG_SEQUENCE {
        return None;
    }
    let inner_sig_alg = extract_oid(cert, pos)?;
    if !alg_id_params_admitted(cert, pos, inner_sig_alg) {
        return None;
    }
    let (_, _, total) = der_tlv(cert, pos)?;
    pos += total;
    // issuer Name
    if pos >= end || cert[pos] != TAG_SEQUENCE {
        return None;
    }
    let (_, _, total) = der_tlv(cert, pos)?;
    let issuer_raw = &cert[pos..pos + total];
    pos += total;
    // validity SEQUENCE { notBefore, notAfter }
    if pos >= end || cert[pos] != TAG_SEQUENCE {
        return None;
    }
    let (v_start, v_len, total) = der_tlv(cert, pos)?;
    let (not_before, nb_total) = parse_time(cert, v_start)?;
    let (not_after, na_total) = parse_time(cert, v_start + nb_total)?;
    if nb_total + na_total != v_len {
        return None;
    } // exactly two times
    pos += total;
    // subject Name
    if pos >= end || cert[pos] != TAG_SEQUENCE {
        return None;
    }
    let (_, _, total) = der_tlv(cert, pos)?;
    let subject_raw = &cert[pos..pos + total];
    pos += total;
    // subjectPublicKeyInfo
    if pos >= end || cert[pos] != TAG_SEQUENCE {
        return None;
    }
    let (spki_start, spki_len, total) = der_tlv(cert, pos)?;
    let (key_suite, public_key) = extract_pubkey(cert, spki_start, spki_len)?;
    pos += total;
    // issuerUniqueID [1] / subjectUniqueID [2], both optional and unused
    if pos < end && cert[pos] == TAG_CONTEXT_1 {
        let (_, _, total) = der_tlv(cert, pos)?;
        pos += total;
    }
    if pos < end && cert[pos] == TAG_CONTEXT_2 {
        let (_, _, total) = der_tlv(cert, pos)?;
        pos += total;
    }
    // extensions [3] EXPLICIT SEQUENCE OF Extension, optional
    let mut ext_off = 0usize;
    let mut ext_len = 0usize;
    if pos < end && cert[pos] == TAG_CONTEXT_3 {
        let (e_start, e_len, total) = der_tlv(cert, pos)?;
        if e_start >= cert.len() || cert[e_start] != TAG_SEQUENCE {
            return None;
        }
        let (s_start, s_len, s_total) = der_tlv(cert, e_start)?;
        if s_total != e_len {
            return None;
        } // one SEQUENCE, no trailing bytes
        ext_off = s_start;
        ext_len = s_len;
        pos += total;
    }
    if pos != end {
        return None;
    } // no unexpected trailing TBS members

    Some(Tbs {
        inner_sig_alg,
        issuer_raw,
        subject_raw,
        not_before,
        not_after,
        key_suite,
        public_key,
        ext_off,
        ext_len,
    })
}

/// Parse an ASN.1 `Time` into seconds since the Unix epoch, returning
/// (seconds, bytes_consumed).
///
/// Only the UTC form is accepted for either encoding — RFC 5280 §4.1.2.5
/// requires `Z`, and a local-time offset would make a certificate's lifetime
/// depend on where it is read.
fn parse_time(data: &[u8], pos: usize) -> Option<(u64, usize)> {
    if pos >= data.len() {
        return None;
    }
    let tag = data[pos];
    let (start, len, total) = der_tlv(data, pos)?;
    let body = &data[start..start + len];
    let (year, rest) = match tag {
        TAG_UTC_TIME => {
            // YYMMDDHHMMSSZ
            if body.len() != 13 || body[12] != b'Z' {
                return None;
            }
            let yy = two_digits(body, 0)? as u32;
            // RFC 5280 §4.1.2.5.1: 00..49 is 2000..2049, 50..99 is 1950..1999.
            let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
            (year, &body[2..12])
        }
        TAG_GENERALIZED_TIME => {
            // YYYYMMDDHHMMSSZ
            if body.len() != 15 || body[14] != b'Z' {
                return None;
            }
            let year = (two_digits(body, 0)? as u32) * 100 + two_digits(body, 2)? as u32;
            (year, &body[4..14])
        }
        _ => return None,
    };
    let month = two_digits(rest, 0)? as u32;
    let day = two_digits(rest, 2)? as u32;
    let hour = two_digits(rest, 4)? as u32;
    let minute = two_digits(rest, 6)? as u32;
    let second = two_digits(rest, 8)? as u32;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        // A leap second is a legal ASN.1 time; it is one second, not a
        // reason to refuse a certificate.
        || second > 60
    {
        return None;
    }
    Some((unix_seconds(year, month, day, hour, minute, second), total))
}

fn two_digits(b: &[u8], at: usize) -> Option<u8> {
    if at + 1 >= b.len() {
        return None;
    }
    let hi = b[at];
    let lo = b[at + 1];
    if !hi.is_ascii_digit() || !lo.is_ascii_digit() {
        return None;
    }
    Some((hi - b'0') * 10 + (lo - b'0'))
}

/// Days from 1970-01-01 to the given civil date, then seconds. Uses the
/// days-from-civil algorithm (era arithmetic) so no lookup table lands in
/// `.rodata` — absolute addresses there are not relocated in a PIC module.
/// The civil-date arithmetic is deliberately 32-bit: a four-digit year and a
/// day count both fit in `u32`, and a 64-bit divide would need the compiler's
/// `__aeabi_uldivmod`, which is not linked into a PIC module on a 32-bit
/// target. Only the final second count is widened.
fn unix_seconds(year: u32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> u64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe;
    // 719_468 = days from 0000-03-01 to 1970-01-01.
    let unix_days = days - 719_468;
    (unix_days as u64) * 86_400 + (hour as u64) * 3600 + (minute as u64) * 60 + second as u64
}

/// Divide a 64-bit value by a small divisor without the compiler's 64-bit
/// division helper, which a PIC module cannot link on a 32-bit target. Bitwise
/// long division: shifts, compares and subtraction only.
pub fn div_u64(n: u64, d: u32) -> u64 {
    let d = d as u64;
    if d == 0 {
        return 0;
    }
    let mut rem: u64 = 0;
    let mut quo: u64 = 0;
    let mut i: i32 = 63;
    while i >= 0 {
        rem = (rem << 1) | ((n >> i) & 1);
        if rem >= d {
            rem -= d;
            quo |= 1u64 << i;
        }
        i -= 1;
    }
    quo
}

/// Extract first OID from a SEQUENCE
fn extract_oid(data: &[u8], seq_pos: usize) -> Option<&[u8]> {
    let (seq_start, seq_len, _) = der_tlv(data, seq_pos)?;
    let mut pos = seq_start;
    let end = seq_start + seq_len;
    while pos < end {
        if data[pos] == TAG_OID {
            let (oid_start, oid_len, _) = der_tlv(data, pos)?;
            return Some(&data[oid_start..oid_start + oid_len]);
        }
        let (_, _, tlv_total) = der_tlv(data, pos)?;
        pos += tlv_total;
    }
    None
}

/// Whether the signature AlgorithmIdentifier at `seq_pos`, naming `oid`,
/// carries the parameters its algorithm admits. ECDSA (RFC 5758 §3.2),
/// Ed25519 (RFC 8410 §3) and ML-DSA take none: for them the SEQUENCE must
/// hold the OID alone, as the subject key's AlgorithmIdentifier already
/// must. Any other algorithm is not judged here — the PKCS#1 v1.5 ones
/// carry their NULL, and one this build does not verify still parses, so
/// that the refusal names it rather than calling the certificate malformed.
fn alg_id_params_admitted(data: &[u8], seq_pos: usize, oid: &[u8]) -> bool {
    let takes_none = oid == OID_ECDSA_SHA256
        || oid == OID_ECDSA_SHA384
        || oid == OID_ED25519
        || oid == OID_ML_DSA_44
        || oid == OID_ML_DSA_65
        || oid == OID_ML_DSA_87;
    if !takes_none {
        return true;
    }
    let Some((seq_start, seq_len, _)) = der_tlv(data, seq_pos) else {
        return false;
    };
    match der_tlv(data, seq_start) {
        Some((_, _, oid_total)) => oid_total == seq_len,
        None => false,
    }
}

/// Extract the EC public key bytes from SubjectPublicKeyInfo.
///
/// The AlgorithmIdentifier is read, not assumed: the curve or algorithm it
/// names decides the key's suite, and the key bytes travel with that suite
/// from here on. Without that binding a key encoded for a different curve
/// (or a different algorithm entirely) would be handed to the P-256 code as
/// a bare point, and its wire bytes would be reinterpreted rather than
/// rejected.
///
/// An algorithm this build does not recognise yields
/// [`suite::UNKNOWN`] and the raw key bytes. That is deliberately not a
/// parse failure: `verify_chain` refuses it with
/// [`CERT_ERR_UNSUPPORTED_SUITE`], which tells an operator what is actually
/// wrong. Reporting it as malformed DER — which is what this did when the
/// profile was one shape — sent them looking for a corrupt file.
///
/// Shape rules still hold for every suite: an EC AlgorithmIdentifier is
/// exactly two OIDs, a non-EC one is exactly one OID with no parameters,
/// the BIT STRING is whole-octet, and the SPKI has no third member.
fn extract_pubkey(cert: &[u8], spki_start: usize, spki_len: usize) -> Option<(u16, &[u8])> {
    let mut pos = spki_start;
    let end = spki_start + spki_len;

    // AlgorithmIdentifier SEQUENCE { algorithm OID [, parameters OID] }
    if pos >= end || cert[pos] != TAG_SEQUENCE {
        return None;
    }
    let (alg_start, alg_len, alg_total) = der_tlv(cert, pos)?;
    let alg_end = alg_start + alg_len;

    let mut ap = alg_start;
    if ap >= alg_end || cert[ap] != TAG_OID {
        return None;
    }
    let (a_start, a_len, a_total) = der_tlv(cert, ap)?;
    let alg_oid = &cert[a_start..a_start + a_len];
    ap += a_total;

    let key_suite = if alg_oid == OID_EC_PUBKEY {
        // EC keys name their curve in `parameters`, and the curve is what
        // decides the suite — `ecPublicKey` alone says nothing about size.
        if ap >= alg_end || cert[ap] != TAG_OID {
            return None;
        }
        let (c_start, c_len, c_total) = der_tlv(cert, ap)?;
        let curve = &cert[c_start..c_start + c_len];
        ap += c_total;
        if curve == OID_P256 {
            suite::ECDSA_P256_SHA256
        } else if curve == OID_P384 {
            suite::ECDSA_P384_SHA384
        } else {
            suite::UNKNOWN
        }
    } else if alg_oid == OID_RSA_ENCRYPTION {
        // An RSA key's `parameters` is an explicit NULL (RFC 3279 §2.3.1):
        // exactly `05 00`, and nothing else is admitted.
        if ap + 2 > alg_end || cert[ap] != TAG_NULL || cert[ap + 1] != 0 {
            return None;
        }
        ap += 2;
        // The width is read from the key itself, below; the suite is
        // settled once the BIT STRING is in hand.
        suite::RSA_2048
    } else {
        // Everything else names the algorithm in one OID and takes no
        // parameters. An absent `parameters` is the point: a present one
        // would mean this is a shape we have not been taught to read.
        if alg_oid == OID_ED25519 {
            suite::ED25519
        } else if alg_oid == OID_ML_DSA_44 {
            suite::ML_DSA_44
        } else if alg_oid == OID_ML_DSA_65 {
            suite::ML_DSA_65
        } else if alg_oid == OID_ML_DSA_87 {
            suite::ML_DSA_87
        } else {
            suite::UNKNOWN
        }
    };
    if ap != alg_end {
        return None;
    } // no extra AlgorithmIdentifier members

    pos += alg_total;

    // subjectPublicKey BIT STRING
    if pos >= end || cert[pos] != TAG_BIT_STRING {
        return None;
    }
    let (bs_start, bs_len, bs_total) = der_tlv(cert, pos)?;
    if bs_len < 2 || cert[bs_start] != 0 {
        return None;
    } // whole-octet only
    if pos + bs_total != end {
        return None;
    } // SPKI has exactly two members
    let key_bytes = &cert[bs_start + 1..bs_start + bs_len];

    // An RSA key's suite is its modulus width, which the RSAPublicKey
    // inside the BIT STRING says. A width this registry does not name is
    // an unknown suite, which the log names as such, not a corrupt file.
    let key_suite = if alg_oid == OID_RSA_ENCRYPTION {
        match rsa_public_key_parse(key_bytes) {
            Some(k) => rsa_key_suite_for_bits(rsa_public_key_bits(&k)),
            None => suite::UNKNOWN,
        }
    } else {
        key_suite
    };

    // A key longer than its suite can hold is not that suite's key. Checked
    // here so no downstream buffer is sized from a suite the bytes contradict.
    if key_suite != suite::UNKNOWN && key_bytes.len() > suite::max_public_key_len(key_suite) {
        return None;
    }
    Some((key_suite, key_bytes))
}

// ======================================================================
// Extensions
// ======================================================================

/// What the profile understands about one certificate's extensions.
/// Every field is a decision input; an extension outside this set that is
/// marked critical sets `unknown_critical`, which is fatal.
struct CertExts {
    unknown_critical: bool,
    /// Offset/length of the `nameConstraints` value within the
    /// certificate, and whether it was marked critical. Recorded rather
    /// than judged: a walk that applies name constraints reads them here,
    /// and one that does not must refuse a CA that made them critical.
    name_constraints: Option<(usize, usize, bool)>,
    /// `basicConstraints` present, and its `cA` value.
    bc_present: bool,
    bc_is_ca: bool,
    /// `pathLenConstraint`, when the extension carried one.
    bc_path_len: Option<u32>,
    ku_present: bool,
    ku_bits: u16,
    eku_present: bool,
    eku_server_auth: bool,
    eku_client_auth: bool,
    /// Offset/length of the SAN extension value within the certificate, so
    /// name matching reads the extension the path validation saw.
    san: Option<(usize, usize)>,
    /// Malformed extension encoding.
    malformed: bool,
}

impl CertExts {
    fn empty() -> Self {
        Self {
            unknown_critical: false,
            name_constraints: None,
            bc_present: false,
            bc_is_ca: false,
            bc_path_len: None,
            ku_present: false,
            ku_bits: 0,
            eku_present: false,
            eku_server_auth: false,
            eku_client_auth: false,
            san: None,
            malformed: false,
        }
    }
}

/// Walk one certificate's extension list. `cert` is the whole certificate
/// DER, so the returned SAN offsets index it directly.
fn parse_extensions(cert: &[u8], ext_off: usize, ext_len: usize) -> CertExts {
    let mut out = CertExts::empty();
    if ext_len == 0 {
        return out;
    }
    let mut pos = ext_off;
    let end = ext_off + ext_len;
    if end > cert.len() {
        out.malformed = true;
        return out;
    }
    let mut seen = 0u8;
    while pos < end {
        if cert[pos] != TAG_SEQUENCE {
            out.malformed = true;
            return out;
        }
        let (e_start, e_len, e_total) = match der_tlv(cert, pos) {
            Some(v) => v,
            None => {
                out.malformed = true;
                return out;
            }
        };
        let e_end = e_start + e_len;
        let mut ip = e_start;
        if ip >= e_end || cert[ip] != TAG_OID {
            out.malformed = true;
            return out;
        }
        let (oid_start, oid_len, oid_total) = match der_tlv(cert, ip) {
            Some(v) => v,
            None => {
                out.malformed = true;
                return out;
            }
        };
        let oid = &cert[oid_start..oid_start + oid_len];
        ip += oid_total;
        let mut critical = false;
        if ip < e_end && cert[ip] == TAG_BOOLEAN {
            let (b_start, b_len, b_total) = match der_tlv(cert, ip) {
                Some(v) => v,
                None => {
                    out.malformed = true;
                    return out;
                }
            };
            // DER: a BOOLEAN is one octet, TRUE is 0xFF exactly.
            if b_len != 1 || (cert[b_start] != 0x00 && cert[b_start] != 0xFF) {
                out.malformed = true;
                return out;
            }
            critical = cert[b_start] == 0xFF;
            ip += b_total;
        }
        if ip >= e_end || cert[ip] != TAG_OCTET_STRING {
            out.malformed = true;
            return out;
        }
        let (v_start, v_len, v_total) = match der_tlv(cert, ip) {
            Some(v) => v,
            None => {
                out.malformed = true;
                return out;
            }
        };
        if ip + v_total != e_end {
            out.malformed = true;
            return out;
        }

        // An extension the profile reads appears once (RFC 5280 §4.2): a
        // second copy would let two readers of one certificate act on
        // different values.
        let known = if oid == OID_BASIC_CONSTRAINTS {
            1u8
        } else if oid == OID_KEY_USAGE {
            2
        } else if oid == OID_EXT_KEY_USAGE {
            4
        } else if oid == OID_SAN {
            8
        } else if oid == OID_NAME_CONSTRAINTS {
            16
        } else {
            0
        };
        if seen & known != 0 {
            out.malformed = true;
            return out;
        }
        seen |= known;

        if oid == OID_BASIC_CONSTRAINTS {
            out.bc_present = true;
            if !parse_basic_constraints(cert, v_start, v_len, &mut out) {
                out.malformed = true;
                return out;
            }
        } else if oid == OID_KEY_USAGE {
            out.ku_present = true;
            match parse_key_usage(cert, v_start, v_len) {
                Some(bits) => out.ku_bits = bits,
                None => {
                    out.malformed = true;
                    return out;
                }
            }
        } else if oid == OID_EXT_KEY_USAGE {
            out.eku_present = true;
            if !parse_eku(cert, v_start, v_len, &mut out) {
                out.malformed = true;
                return out;
            }
        } else if oid == OID_SAN {
            out.san = Some((v_start, v_len));
        } else if oid == OID_NAME_CONSTRAINTS {
            out.name_constraints = Some((v_start, v_len, critical));
        } else if critical {
            // An extension the profile cannot interpret, which the issuer
            // marked as one the relying party must interpret.
            out.unknown_critical = true;
        }

        pos += e_total;
    }
    out
}

/// BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE,
///                                 pathLenConstraint INTEGER (0..MAX) OPTIONAL }
fn parse_basic_constraints(cert: &[u8], start: usize, len: usize, out: &mut CertExts) -> bool {
    if len == 0 || cert[start] != TAG_SEQUENCE {
        return false;
    }
    let (s_start, s_len, s_total) = match der_tlv(cert, start) {
        Some(v) => v,
        None => return false,
    };
    if s_total != len {
        return false;
    }
    let end = s_start + s_len;
    let mut pos = s_start;
    if pos < end && cert[pos] == TAG_BOOLEAN {
        let (b_start, b_len, b_total) = match der_tlv(cert, pos) {
            Some(v) => v,
            None => return false,
        };
        if b_len != 1 {
            return false;
        }
        // DER omits the DEFAULT FALSE encoding, so an explicit FALSE is not
        // a legal encoding of "not a CA" — but treating it as malformed
        // would refuse certificates OpenSSL emits, so it is read as FALSE.
        out.bc_is_ca = cert[b_start] == 0xFF;
        pos += b_total;
    }
    if pos < end && cert[pos] == TAG_INTEGER {
        let (i_start, i_len, i_total) = match der_tlv(cert, pos) {
            Some(v) => v,
            None => return false,
        };
        // A path length longer than the chain limit is not a constraint the
        // profile can exceed; clamp rather than overflow.
        if i_len == 0 || i_len > 4 {
            return false;
        }
        let mut v: u32 = 0;
        let mut i = 0;
        while i < i_len {
            v = (v << 8) | cert[i_start + i] as u32;
            i += 1;
        }
        out.bc_path_len = Some(v);
        pos += i_total;
    }
    pos == end
}

/// KeyUsage ::= BIT STRING, bit 0 the most significant bit of the first
/// content octet (RFC 5280 §4.2.1.3).
fn parse_key_usage(cert: &[u8], start: usize, len: usize) -> Option<u16> {
    if len == 0 || cert[start] != TAG_BIT_STRING {
        return None;
    }
    let (b_start, b_len, b_total) = der_tlv(cert, start)?;
    if b_total != len || b_len < 1 {
        return None;
    }
    let unused = cert[b_start] as usize;
    if unused > 7 {
        return None;
    }
    let mut bits: u16 = 0;
    let mut byte = 0;
    while byte < b_len - 1 && byte < 2 {
        let v = cert[b_start + 1 + byte];
        let mut bit = 0;
        while bit < 8 {
            if v & (0x80 >> bit) != 0 {
                bits |= 1u16 << (byte * 8 + bit);
            }
            bit += 1;
        }
        byte += 1;
    }
    Some(bits)
}

/// ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId
fn parse_eku(cert: &[u8], start: usize, len: usize, out: &mut CertExts) -> bool {
    if len == 0 || cert[start] != TAG_SEQUENCE {
        return false;
    }
    let (s_start, s_len, s_total) = match der_tlv(cert, start) {
        Some(v) => v,
        None => return false,
    };
    if s_total != len {
        return false;
    }
    let end = s_start + s_len;
    let mut pos = s_start;
    while pos < end {
        if cert[pos] != TAG_OID {
            return false;
        }
        let (o_start, o_len, o_total) = match der_tlv(cert, pos) {
            Some(v) => v,
            None => return false,
        };
        let oid = &cert[o_start..o_start + o_len];
        if oid == OID_KP_SERVER_AUTH {
            out.eku_server_auth = true;
        } else if oid == OID_KP_CLIENT_AUTH {
            out.eku_client_auth = true;
        }
        pos += o_total;
    }
    pos == end
}

// ======================================================================
// Names
// ======================================================================

/// Walk a SAN extension value yielding each `dNSName`. `callback` returning
/// true stops the walk. Returns true if at least one `dNSName` was present.
fn walk_san_dns(
    cert: &[u8],
    start: usize,
    len: usize,
    callback: &mut impl FnMut(&[u8]) -> bool,
) -> bool {
    if len == 0 || cert[start] != TAG_SEQUENCE {
        return false;
    }
    let (s_start, s_len, _) = match der_tlv(cert, start) {
        Some(v) => v,
        None => return false,
    };
    let end = s_start + s_len;
    let mut pos = s_start;
    let mut any = false;
    while pos < end {
        let tag = cert[pos];
        let (c_start, c_len, total) = match der_tlv(cert, pos) {
            Some(v) => v,
            None => break,
        };
        if tag == TAG_SAN_DNS {
            any = true;
            if callback(&cert[c_start..c_start + c_len]) {
                return true;
            }
        }
        pos += total;
    }
    any
}

/// Whether `b` may appear in a URI a peer is named by: RFC 3986 unreserved
/// characters, sub-delims, `:`, `@` and `/`. A percent-encoded octet, a
/// query and a fragment are outside the set: the first gives one name a
/// second spelling, and the other two carry something that is not part of
/// the name at all.
fn uri_byte_admitted(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'/'
        )
}

/// Whether `uri` is a URI a peer can be named by, and so a well-formed
/// `verify_uri`: at most `peer_identity::MAX_PRINCIPAL` bytes (the longest principal
/// a session reports), every byte admitted by [`uri_byte_admitted`], and the
/// shape `scheme://authority/path` — a scheme of RFC 3986 scheme characters
/// starting with a letter, a non-empty authority, and a path starting `/`.
/// A bare `spiffe://` names no authority and is refused rather than read as
/// "every URI of the scheme".
pub fn uri_well_formed(uri: &[u8]) -> bool {
    if uri.is_empty() || uri.len() > abi::contracts::net::peer_identity::MAX_PRINCIPAL {
        return false;
    }
    if !uri.iter().all(|&b| uri_byte_admitted(b)) {
        return false;
    }
    let Some(colon) = uri.iter().position(|&b| b == b':') else {
        return false;
    };
    let scheme = &uri[..colon];
    let scheme_ok = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !scheme_ok || !uri[colon..].starts_with(b"://") {
        return false;
    }
    let rest = &uri[colon + 3..];
    match rest.iter().position(|&b| b == b'/') {
        Some(slash) => slash > 0,
        None => false,
    }
}

/// Does `uri` satisfy `expected`? Both must be [`uri_well_formed`]; then
/// byte for byte — or, when `expected` ends in `/`, any URI strictly under
/// that path: a trust domain whose replicas are each their own name,
/// accepted by one listener. A path segment that is `.`, `..` or empty is
/// under nothing and never matches.
pub fn uri_matches(expected: &[u8], uri: &[u8]) -> bool {
    if !uri_well_formed(expected) || !uri_well_formed(uri) {
        return false;
    }
    if uri == expected {
        return true;
    }
    if expected.last() != Some(&b'/') || uri.len() <= expected.len() || !uri.starts_with(expected) {
        return false;
    }
    uri[expected.len()..]
        .split(|&b| b == b'/')
        .all(|segment| !matches!(segment, b"" | b"." | b".."))
}

/// The `PROFILE_CA_URI` name rule on a leaf whose SAN extension value is at
/// `san` within `leaf_der`: some URI SAN must satisfy `expected_uri` under
/// [`uri_matches`]. An empty expectation cannot be satisfied and is refused
/// rather than treated as "match anything" — under this profile the name IS
/// the authorisation.
fn uri_rule(leaf_der: &[u8], san: Option<(usize, usize)>, expected_uri: &[u8]) -> u32 {
    if expected_uri.is_empty() {
        return CERT_ERR_NAME_ABSENT;
    }
    let Some((san_start, san_len)) = san else {
        return CERT_ERR_NAME_ABSENT;
    };
    let mut matched = false;
    let any = walk_san_uri(leaf_der, san_start, san_len, &mut |uri| {
        if uri_matches(expected_uri, uri) {
            matched = true;
            return true;
        }
        false
    });
    if !any {
        return CERT_ERR_NAME_ABSENT;
    }
    if !matched {
        return CERT_ERR_NAME_MISMATCH;
    }
    CERT_OK
}

/// Walk a SAN extension value yielding each `uniformResourceIdentifier`.
/// `callback` returning true stops the walk. Returns true if at least one
/// URI was present.
fn walk_san_uri(
    cert: &[u8],
    start: usize,
    len: usize,
    callback: &mut impl FnMut(&[u8]) -> bool,
) -> bool {
    if len == 0 || cert[start] != TAG_SEQUENCE {
        return false;
    }
    let (s_start, s_len, _) = match der_tlv(cert, start) {
        Some(v) => v,
        None => return false,
    };
    let end = s_start + s_len;
    let mut pos = s_start;
    let mut any = false;
    while pos < end {
        let tag = cert[pos];
        let (c_start, c_len, total) = match der_tlv(cert, pos) {
            Some(v) => v,
            None => break,
        };
        if tag == TAG_SAN_URI {
            any = true;
            if callback(&cert[c_start..c_start + c_len]) {
                return true;
            }
        }
        pos += total;
    }
    any
}

/// Walk a SAN extension value yielding each `iPAddress` (4 or 16 bytes,
/// network order). `callback` returning true stops the walk. Returns true
/// if at least one `iPAddress` was present. An entry of any other length is
/// not an address and is skipped.
fn walk_san_ip(
    cert: &[u8],
    start: usize,
    len: usize,
    callback: &mut impl FnMut(&[u8]) -> bool,
) -> bool {
    if len == 0 || cert[start] != TAG_SEQUENCE {
        return false;
    }
    let (s_start, s_len, _) = match der_tlv(cert, start) {
        Some(v) => v,
        None => return false,
    };
    let end = s_start + s_len;
    let mut pos = s_start;
    let mut any = false;
    while pos < end {
        let tag = cert[pos];
        let (c_start, c_len, total) = match der_tlv(cert, pos) {
            Some(v) => v,
            None => break,
        };
        if tag == TAG_SAN_IP && (c_len == 4 || c_len == 16) {
            any = true;
            if callback(&cert[c_start..c_start + c_len]) {
                return true;
            }
        }
        pos += total;
    }
    any
}

impl X509Cert<'_> {
    /// Yield each `uniformResourceIdentifier` SAN in this certificate.
    ///
    /// `callback` returning true stops the walk. Returns true if at least one
    /// URI SAN was present.
    ///
    /// A method on the PARSED certificate, deliberately, and not a free
    /// function over raw DER. The identity in a SPIFFE leaf is only worth
    /// anything once the chain and profile have been validated, and a
    /// `extract_san_uris(cert_der, ..)` shape invites exactly the mistake of
    /// reading a name out of bytes nobody has verified. To get one of these
    /// you must already hold a `X509Cert`, and to trust what it says you must
    /// have put it through `verify_chain`.
    ///
    /// The `cert` argument is the same DER the certificate was parsed from.
    /// Extensions are held as offsets into it rather than as copies, because
    /// a module has no allocator to copy into — and because an extension's
    /// offsets must stay comparable with the buffer the signature covered.
    pub fn san_uris(&self, cert: &[u8], callback: &mut impl FnMut(&[u8]) -> bool) -> bool {
        if self.ext_len == 0 {
            return false;
        }
        match parse_extensions(cert, self.ext_off, self.ext_len).san {
            Some((start, len)) => walk_san_uri(cert, start, len, callback),
            None => false,
        }
    }
}

/// RFC 6125 §6.4.1 — case-insensitive ASCII match with optional
/// leftmost-label wildcard (`*.example.com`). Returns true on match.
pub fn dns_name_matches(presented: &[u8], expected: &[u8]) -> bool {
    if presented.is_empty() || expected.is_empty() {
        return false;
    }
    if presented[0] == b'*' && presented.len() >= 2 && presented[1] == b'.' {
        // Wildcard — match the rightmost portion of expected.
        let suffix = &presented[1..]; // ".example.com"
        if expected.len() <= suffix.len() {
            return false;
        }
        // Find first dot in expected; the leftmost label of expected
        // must be entirely covered by '*' (no partial wildcards).
        let mut dot = 0;
        while dot < expected.len() && expected[dot] != b'.' {
            dot += 1;
        }
        if dot == expected.len() {
            return false;
        }
        let exp_suffix = &expected[dot..];
        if exp_suffix.len() != suffix.len() {
            return false;
        }
        let mut i = 0;
        while i < suffix.len() {
            if ascii_lower(suffix[i]) != ascii_lower(exp_suffix[i]) {
                return false;
            }
            i += 1;
        }
        return true;
    }
    if presented.len() != expected.len() {
        return false;
    }
    let mut i = 0;
    while i < presented.len() {
        if ascii_lower(presented[i]) != ascii_lower(expected[i]) {
            return false;
        }
        i += 1;
    }
    true
}

fn ascii_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() {
        b + 32
    } else {
        b
    }
}

/// True when `name` is a dotted-quad IPv4 literal. RFC 6066 §3 forbids one
/// in SNI, and an address is not a DNS identity.
pub fn is_ip_literal(name: &[u8]) -> bool {
    let mut labels = 0;
    let mut digits = 0;
    let mut value: u32 = 0;
    let mut i = 0;
    while i < name.len() {
        let b = name[i];
        if b.is_ascii_digit() {
            digits += 1;
            if digits > 3 {
                return false;
            }
            value = value * 10 + (b - b'0') as u32;
            if value > 255 {
                return false;
            }
        } else if b == b'.' {
            if digits == 0 {
                return false;
            }
            labels += 1;
            digits = 0;
            value = 0;
        } else {
            return false;
        }
        i += 1;
    }
    labels == 3 && digits > 0
}

// ======================================================================
// Signature verification
// ======================================================================

/// The ML-DSA parameter set a CERTIFICATE suite names.
///
/// The crossing between this module's suite registry and the primitive's
/// own naming is this one function, so certificate ids can be renumbered
/// without the assumption leaking into every call site.
#[must_use]
fn ml_dsa_set_for(cert_suite: u16) -> Option<MlDsaSet> {
    match cert_suite {
        suite::ML_DSA_44 => Some(MlDsaSet::MlDsa44),
        suite::ML_DSA_65 => Some(MlDsaSet::MlDsa65),
        suite::ML_DSA_87 => Some(MlDsaSet::MlDsa87),
        _ => None,
    }
}

/// Whether `key` is a well-formed public key for `suite`.
///
/// Suite-aware because what the key bytes MEAN depends on the suite: the
/// P-256 check is a curve-membership test, and running it over a lattice
/// key would be reinterpreting bytes — the exact confusion the suite
/// field exists to prevent.
#[must_use]
pub fn key_is_valid(suite: u16, key: &[u8]) -> bool {
    match suite {
        suite::ECDSA_P256_SHA256 => public_point_is_valid(key),
        suite::ECDSA_P384_SHA384 => p384_public_point_is_valid(key),
        suite::RSA_2048 | suite::RSA_3072 | suite::RSA_4096 => match rsa_public_key_parse(key) {
            Some(k) => rsa_key_suite_for_bits(rsa_public_key_bits(&k)) == suite,
            None => false,
        },
        // An Ed25519 key is a point encoding; whether it decodes, and to a
        // point of prime order, is what `ed25519_verify` checks strictly.
        suite::ED25519 => key.len() == suite::max_public_key_len(suite::ED25519),
        suite::ML_DSA_44 | suite::ML_DSA_65 | suite::ML_DSA_87 => {
            // A lattice public key has no structure to check beyond its
            // length: every byte string of the right size decodes, and
            // whether it decodes to a key anyone holds is what the
            // signature check answers.
            key.len() == suite::max_public_key_len(suite)
        }
        _ => false,
    }
}

/// Verify a certificate's signature under its issuer's public key.
///
/// `issuer_key_suite` is what the issuer's OWN certificate said its key
/// is, and it must match the algorithm this certificate claims to be
/// signed with. Without that check an ML-DSA-87 signature could be
/// offered against a key its issuer published as ML-DSA-44 — the
/// signature would fail, but only by accident of length, and a suite
/// whose sizes happened to line up would not fail at all.
pub fn verify_cert_signature(
    cert_bytes: &[u8],
    issuer_key_suite: u16,
    issuer_pubkey: &[u8],
) -> bool {
    let cert = match parse_certificate(cert_bytes) {
        Some(c) => c,
        None => return false,
    };
    if !suite::key_signs(issuer_key_suite, cert.suite)
        || !key_is_valid(issuer_key_suite, issuer_pubkey)
    {
        return false;
    }
    // One function per signature family, never inlined: their working sets
    // differ by kilobytes (an ML-DSA workspace, an RSA job), and a frame
    // holding all of them charges every certificate for the largest.
    // `X509_RSA` / `X509_ML_DSA` are the includer's: a family a build does
    // not verify is a signature it cannot accept.
    match cert.suite {
        suite::ECDSA_P256_SHA256 => verify_ecdsa_p256(&cert, issuer_pubkey),
        suite::ECDSA_P384_SHA384 => verify_ecdsa_p384(&cert, issuer_pubkey),
        suite::RSA_PKCS1_SHA256 | suite::RSA_PKCS1_SHA384 if X509_RSA => {
            verify_rsa(&cert, issuer_pubkey)
        }
        suite::ED25519 => verify_ed25519(&cert, issuer_pubkey),
        suite::ML_DSA_44 | suite::ML_DSA_65 | suite::ML_DSA_87 if X509_ML_DSA => {
            verify_ml_dsa(&cert, issuer_pubkey)
        }
        _ => false,
    }
}

#[inline(never)]
fn verify_ecdsa_p256(cert: &X509Cert<'_>, issuer_pubkey: &[u8]) -> bool {
    if cert.sig_alg != OID_ECDSA_SHA256 {
        return false;
    }
    let tbs_hash = sha256(cert.tbs_raw);
    let raw_sig = match parse_der_signature(cert.signature) {
        Some(s) => s,
        None => return false,
    };
    ecdsa_verify(issuer_pubkey, &tbs_hash, &raw_sig)
}

#[inline(never)]
fn verify_ecdsa_p384(cert: &X509Cert<'_>, issuer_pubkey: &[u8]) -> bool {
    if cert.sig_alg != OID_ECDSA_SHA384 {
        return false;
    }
    let tbs_hash = sha384(cert.tbs_raw);
    let raw_sig = match parse_der_signature384(cert.signature) {
        Some(s) => s,
        None => return false,
    };
    ecdsa384_verify(issuer_pubkey, &tbs_hash, &raw_sig)
}

#[inline(never)]
fn verify_rsa(cert: &X509Cert<'_>, issuer_pubkey: &[u8]) -> bool {
    // The signature is the BIT STRING contents, the modulus width
    // exactly; the digest is of tbsCertificate under the hash the
    // signature suite names. The exponentiation runs whole here:
    // this is the host's and the vault's path, and the handshake on
    // a budgeted target verifies through its stepped job instead.
    let Some(key) = rsa_public_key_parse(issuer_pubkey) else {
        return false;
    };
    let mut job = RsaVerifyJob::new();
    if cert.suite == suite::RSA_PKCS1_SHA256 {
        let tbs_hash = sha256(cert.tbs_raw);
        rsa_pkcs1_v15_verify(&mut job, &key, RsaHash::Sha256, &tbs_hash, cert.signature)
    } else {
        let tbs_hash = sha384(cert.tbs_raw);
        rsa_pkcs1_v15_verify(&mut job, &key, RsaHash::Sha384, &tbs_hash, cert.signature)
    }
}

#[inline(never)]
fn verify_ed25519(cert: &X509Cert<'_>, issuer_pubkey: &[u8]) -> bool {
    // RFC 8410: id-Ed25519 names the algorithm with no parameters, and the
    // signature is the BIT STRING contents — R ‖ S, 64 bytes — over the
    // tbsCertificate bytes themselves. Pure Ed25519 hashes inside the
    // algorithm, so there is no digest step here. Verified whole, for a
    // link the walk does not defer (`LinkMode::signature`); a deferred link
    // is stepped as an `Ed25519VerifyJob`.
    if cert.sig_alg != OID_ED25519 {
        return false;
    }
    let (Ok(key), Ok(signature)) = (
        <&[u8; 32]>::try_from(issuer_pubkey),
        <&[u8; 64]>::try_from(cert.signature),
    ) else {
        return false;
    };
    ed25519_verify(key, cert.tbs_raw, signature)
}

#[inline(never)]
fn verify_ml_dsa(cert: &X509Cert<'_>, issuer_pubkey: &[u8]) -> bool {
    // The signature is the BIT STRING contents as they stand: no
    // DER wrapper, no digest step. FIPS 204's pure variant signs
    // the tbsCertificate bytes themselves, under the empty
    // context — a certificate is already domain-separated by
    // everything inside it.
    let Some(set) = ml_dsa_set_for(cert.suite) else {
        return false;
    };
    if cert.signature.len() != set.params().sig_len {
        return false;
    }
    // The workspace is a LOCAL: a position-independent module has
    // no `.bss` — its state arrives as a pointer from the kernel —
    // so a static is not available here at all. One workspace at
    // the widest dimensions rather than one per set, because a
    // chain may mix sets and a frame whose size does not depend on
    // which certificate arrived is the one the build can measure into
    // the module's stack: 13 KB of it, in the builds that verify ML-DSA.
    let mut ws: VerifyWorkspace<L_MAX> = VerifyWorkspace::new();
    ml_dsa_verify(
        set,
        issuer_pubkey,
        &[],
        cert.tbs_raw,
        cert.signature,
        &mut ws,
    )
}

fn pubkey_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

fn der_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    pubkey_eq(a, b)
}

// ======================================================================
// Constrained-path validation
// ======================================================================

/// The most certificates one Certificate message may carry.
pub const MAX_CHAIN_LEN: usize = 4;

/// Peer-authentication profiles. `PROFILE_NONE` is not a profile: it is
/// the absence of one, and every entry point refuses it.
pub const PROFILE_NONE: u8 = 0;
pub const PROFILE_PINNED: u8 = 1;
pub const PROFILE_CA_DNS: u8 = 2;
/// Chain to a CA, then match a URI SAN under [`uri_matches`].
///
/// The SPIFFE case. A SPIFFE ID is a URI and its comparison is byte
/// equality, or a path prefix ending in `/` — none of `PROFILE_CA_DNS`'s
/// wildcard or label rules apply, and applying them to a URI would make
/// `spiffe://a.b/x` match things it must not. A separate profile rather than a flag, so a policy cannot be
/// written that asks for both name rules and gets whichever the code
/// checks first.
pub const PROFILE_CA_URI: u8 = 3;
/// The peer's certificate is named elsewhere: the signalling that set the
/// session up carries its fingerprint (RFC 8122), and whoever read it says
/// so once the handshake is done. Here the peer must present a certificate
/// that parses, whatever its issuer, names and dates, and prove its key.
pub const PROFILE_SIGNALLED: u8 = 4;
pub const PROFILE_INSECURE_NO_VERIFY: u8 = 255;

/// Most anchors one policy carries. A private PKI has one; a rotation
/// has two. The bound is what keeps the anchor table a fixed-size field of
/// module state, and it is mirrored by the build tool, which refuses a
/// larger bundle before it reaches a module.
pub const MAX_ANCHORS: usize = 8;

/// The anchors a policy verifies against: up to [`MAX_ANCHORS`] DER
/// certificates, in configured order. Held by value so a policy can be
/// built from module state without a second borrow to keep alive.
#[derive(Clone, Copy)]
pub struct AnchorSet<'a> {
    ders: [&'a [u8]; MAX_ANCHORS],
    len: usize,
}

impl<'a> AnchorSet<'a> {
    pub const fn empty() -> Self {
        Self {
            ders: [&[]; MAX_ANCHORS],
            len: 0,
        }
    }

    /// A set of exactly one anchor.
    pub fn one(der: &'a [u8]) -> Self {
        let mut set = Self::empty();
        set.ders[0] = der;
        set.len = 1;
        set
    }

    /// Append an anchor; `false` when the set is full.
    pub fn push(&mut self, der: &'a [u8]) -> bool {
        if self.len >= MAX_ANCHORS {
            return false;
        }
        self.ders[self.len] = der;
        self.len += 1;
        true
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The anchor at `i`; empty past the end.
    pub fn get(&self, i: usize) -> &'a [u8] {
        if i < self.len {
            self.ders[i]
        } else {
            &[]
        }
    }
}

/// Required extended key usage on the end entity.
pub const EKU_SERVER_AUTH: u8 = 0;
pub const EKU_CLIENT_AUTH: u8 = 1;

/// Everything the validator is allowed to consult. Held by value so the
/// caller cannot leave half of a policy behind: a policy with an anchor but
/// no name is refused, not silently downgraded.
pub struct ChainPolicy<'a> {
    pub profile: u8,
    /// The configured anchors, DER. Under `PROFILE_PINNED` each is a
    /// certificate whose subject public key is pinned; under the CA
    /// profiles each is a certificate authority. Tried in order under one
    /// match rule; see [`verify_chain_with`].
    pub anchors: AnchorSet<'a>,
    /// Expected DNS name, for `PROFILE_CA_DNS`. Empty means "no name rule",
    /// which is the mTLS server case — unless `expected_ip` names one.
    pub expected_dns: &'a [u8],
    /// Expected `iPAddress` SAN, for `PROFILE_CA_DNS` when the peer was
    /// reached by address rather than by name (RFC 6125 §1.7.2): 4 or 16
    /// bytes, network order, compared byte-for-byte — no wildcard, no
    /// dNSName fallback. Empty means the DNS rule applies instead. A
    /// policy naming both is refused: a connection is to one authority.
    pub expected_ip: &'a [u8],
    /// Expected URI SAN, for `PROFILE_CA_URI`, matched under [`uri_matches`]:
    /// as bytes, or as a path prefix when it ends in `/`. A URI is not a
    /// hostname and admits no wildcard, no case folding and no trailing-dot
    /// equivalence.
    ///
    /// Empty under `PROFILE_CA_URI` is a refusal, not "no name rule". A
    /// profile whose entire purpose is to match a name cannot be satisfied
    /// by a policy that names none.
    pub expected_uri: &'a [u8],
    /// Bitmask of permitted suites — `1 << suite_id`, see [`suite::mask`].
    ///
    /// Every certificate in the chain, the anchor included, must be in it.
    /// [`suite::IMPLEMENTED`] is the sane default; `0` permits nothing and
    /// is a valid, fail-closed way to say "not configured yet".
    pub allowed_suites: u32,
    /// Wall clock in seconds since the Unix epoch; 0 means the platform has
    /// no synchronised clock.
    pub now_unix_secs: u64,
    /// When true, a certificate is only acceptable inside its validity
    /// window and the absence of a clock is itself a failure.
    pub require_clock: bool,
    pub require_eku: u8,
}

/// Whether `cert`'s two suites are both permitted by `policy` and both
/// verifiable by this build.
///
/// Applied to every certificate including the anchor. An anchor exempted
/// from the suite rule would be a trust root the policy never examined,
/// which is the one certificate it least makes sense to skip.
fn check_suites(cert: &X509Cert<'_>, policy: &ChainPolicy<'_>) -> u32 {
    for s in [cert.suite, cert.key_suite] {
        if !suite::is_implemented(s) {
            return CERT_ERR_UNSUPPORTED_SUITE;
        }
        if policy.allowed_suites & suite::mask(s) == 0 {
            return CERT_ERR_UNSUPPORTED_SUITE;
        }
    }
    CERT_OK
}

/// Where the issuer key of a deferred link lives: in the Certificate
/// message the peer sent, or in the configured anchor.
pub const LINK_IN_MESSAGE: u8 = 0;
pub const LINK_IN_ANCHOR: u8 = 1;

/// One signature the chain walk left for a stepped job — RSA PKCS#1 with
/// SHA-256 or SHA-384, ECDSA P-256 / P-384, or Ed25519, the five suites the
/// stepped verifier drives: the certificate it is over, the key that made
/// it, and the suite. Offsets rather than slices, because the job outlives the call
/// that found them and the message buffer is the only place the bytes are.
#[derive(Clone, Copy)]
pub struct DeferredLink {
    /// `LINK_IN_MESSAGE` for the subject certificate (always) and
    /// where the issuer key is read from.
    pub issuer_source: u8,
    /// The signature suite: `RSA_PKCS1_SHA256`, `RSA_PKCS1_SHA384`,
    /// `ECDSA_P256_SHA256`, `ECDSA_P384_SHA384` or `ED25519`.
    pub sig_suite: u16,
    /// `tbsCertificate` of the subject, within the message.
    pub tbs_off: u16,
    pub tbs_len: u16,
    /// The signature's BIT STRING body, within the message.
    pub sig_off: u16,
    pub sig_len: u16,
    /// The issuer's `subjectPublicKey` body, within `issuer_source`.
    pub key_off: u16,
    pub key_len: u16,
}

impl DeferredLink {
    pub const EMPTY: DeferredLink = DeferredLink {
        issuer_source: LINK_IN_MESSAGE,
        sig_suite: 0,
        tbs_off: 0,
        tbs_len: 0,
        sig_off: 0,
        sig_len: 0,
        key_off: 0,
        key_len: 0,
    };
}

/// How many verified links a session slot remembers: two chains of three.
pub const VERIFIED_LINKS: usize = 6;

/// Links whose signatures verified, named by `link_digest`, remembered
/// across the handshakes of one session slot so a static intermediate is
/// not re-verified on every connection. Only the signature is remembered:
/// names, constraints and lifetimes are judged again on every walk.
/// Replaced oldest first.
pub struct VerifiedLinks {
    pub digests: [[u8; 32]; VERIFIED_LINKS],
    pub len: u8,
    pub next: u8,
}

impl VerifiedLinks {
    pub const fn empty() -> Self {
        Self {
            digests: [[0; 32]; VERIFIED_LINKS],
            len: 0,
            next: 0,
        }
    }

    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        let mut i = 0;
        while i < self.len as usize {
            if self.digests[i] == *digest {
                return true;
            }
            i += 1;
        }
        false
    }

    pub fn insert(&mut self, digest: [u8; 32]) {
        if self.contains(&digest) {
            return;
        }
        let i = self.next as usize;
        self.digests[i] = digest;
        self.next = ((i + 1) % VERIFIED_LINKS) as u8;
        if (self.len as usize) < VERIFIED_LINKS {
            self.len += 1;
        }
    }
}

/// The name of a link: SHA-256 over the subject's `tbsCertificate`, its
/// signature and the issuer's `subjectPublicKey`, each preceded by its
/// length as two big-endian bytes so no two triples share an encoding.
/// Equal digests mean the same signature over the same bytes under the
/// same key, so one verdict serves both.
pub fn link_digest(tbs: &[u8], sig: &[u8], key: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    let parts: [&[u8]; 3] = [tbs, sig, key];
    let mut i = 0;
    while i < 3 {
        h.update(&(parts[i].len() as u16).to_be_bytes());
        h.update(parts[i]);
        i += 1;
    }
    h.finalize()
}

/// `link_digest` of a deferred link, from the bytes it names.
pub fn deferred_link_digest(
    link: &DeferredLink,
    message: &[u8],
    anchor: &[u8],
) -> Option<[u8; 32]> {
    let (tbs, sig, key) = deferred_link_bytes(link, message, anchor)?;
    Some(link_digest(tbs, sig, key))
}

/// The links a walk deferred, in chain order.
///
/// While [`pending`](Self::pending) is true the chain is accepted only
/// conditionally: the walk decided everything but these signatures, and
/// nothing the chain asserts holds until the last of them verifies. A
/// caller that stops stepping, or that treats a stepped failure as
/// anything but a refusal, has accepted an unverified chain.
pub struct DeferredLinks {
    pub links: [DeferredLink; MAX_CHAIN_LEN],
    pub len: u8,
    /// The next link to verify.
    pub next: u8,
    /// Index into the policy's [`AnchorSet`] of the anchor the chain was
    /// accepted under. A link whose issuer is `LINK_IN_ANCHOR` reads its
    /// key from that anchor and no other, so the choice is made once, when
    /// the chain is walked, and held here for as long as the links are
    /// stepped.
    pub anchor: u8,
    /// The generation of the anchor at `anchor` when the walk chose it, as
    /// the caller that owns the anchor table counts replacements of that
    /// slot. A link stepped after the slot was replaced reads no key and
    /// fails as a signature failure, rather than verifying against an
    /// anchor the walk never judged. Left 0 by a caller whose anchors are
    /// never replaced.
    pub generation: u32,
    /// Links verified by earlier walks and jobs of this slot; a link the
    /// walk finds here is neither verified nor recorded. Kept across
    /// `clear`.
    pub verified: VerifiedLinks,
    /// The last link recorded must verify before a probing walk goes on
    /// (`CERT_LINK_DUE`): the link into an anchor that shares its subject
    /// with another, which decides whether that anchor or the next is the
    /// candidate.
    pub probe: bool,
}

impl DeferredLinks {
    pub const fn empty() -> Self {
        Self {
            links: [DeferredLink::EMPTY; MAX_CHAIN_LEN],
            len: 0,
            next: 0,
            anchor: 0,
            generation: 0,
            verified: VerifiedLinks::empty(),
            probe: false,
        }
    }

    /// Forget the links of the last walk, not the verdicts remembered.
    pub fn clear(&mut self) {
        self.len = 0;
        self.next = 0;
        self.anchor = 0;
        self.generation = 0;
        self.probe = false;
    }

    pub fn pending(&self) -> bool {
        self.next < self.len
    }
}

/// Offset of `inner` within `outer`, both borrowed from the same buffer.
fn span_of(outer: &[u8], inner: &[u8]) -> Option<(u16, u16)> {
    let base = outer.as_ptr() as usize;
    let at = inner.as_ptr() as usize;
    if at < base || at + inner.len() > base + outer.len() {
        return None;
    }
    let off = at - base;
    if off > u16::MAX as usize || inner.len() > u16::MAX as usize {
        return None;
    }
    Some((off as u16, inner.len() as u16))
}

/// What a link check may do with an RSA, ECDSA or Ed25519 signature:
/// verify it now, or record it for a stepped job. ML-DSA is verified now
/// either way.
struct LinkMode<'a> {
    message: &'a [u8],
    anchor: &'a [u8],
    deferred: Option<&'a mut DeferredLinks>,
    /// Whether the link INTO the anchor may be deferred. It may not when
    /// another anchor shares this one's subject: a deferred signature is
    /// recorded against one key and verified later, so the walk could not
    /// tell the two apart and would pick one blindly. Verifying that link
    /// before the walk goes on is what lets the next candidate be tried:
    /// now, or, under `probe`, on the caller's stepped job (`CERT_LINK_DUE`).
    defer_anchor_link: bool,
    probe: bool,
}

impl LinkMode<'_> {
    /// Check `subject`'s signature under `issuer`, deferring a steppable
    /// one when the mode asks for it. `issuer_source` says where the
    /// issuer's bytes live.
    fn signature(
        &mut self,
        subject: &X509Cert<'_>,
        subject_der: &[u8],
        issuer: &X509Cert<'_>,
        issuer_source: u8,
    ) -> u32 {
        let steppable = matches!(
            subject.suite,
            suite::ECDSA_P256_SHA256 | suite::ECDSA_P384_SHA384 | suite::ED25519
        ) || (X509_RSA
            && matches!(
                subject.suite,
                suite::RSA_PKCS1_SHA256 | suite::RSA_PKCS1_SHA384
            ));
        let must_verify = issuer_source == LINK_IN_ANCHOR && !self.defer_anchor_link;
        let defer = steppable && self.deferred.is_some() && (!must_verify || self.probe);
        // A link this slot verified before, under exactly these bytes, is
        // accepted without a second verification.
        let digest = link_digest(subject.tbs_raw, subject.signature, issuer.public_key);
        if let Some(d) = self.deferred.as_deref() {
            if d.verified.contains(&digest) {
                return CERT_OK;
            }
        }
        if !defer {
            if !verify_cert_signature(subject_der, issuer.key_suite, issuer.public_key) {
                return CERT_ERR_SIGNATURE;
            }
            if let Some(d) = self.deferred.as_deref_mut() {
                d.verified.insert(digest);
            }
            return CERT_OK;
        }
        // What the job does not re-derive is checked here: the key is one
        // that makes this signature, and is well formed. The signature's
        // own shape (its width, its DER) is checked when its job begins.
        // An issuer the peer sent had its key checked when its own link
        // was; the anchor's is checked here.
        if !suite::key_signs(issuer.key_suite, subject.suite)
            || (issuer_source == LINK_IN_ANCHOR
                && !key_is_valid(issuer.key_suite, issuer.public_key))
        {
            return CERT_ERR_SIGNATURE;
        }
        let issuer_bytes = if issuer_source == LINK_IN_ANCHOR {
            self.anchor
        } else {
            self.message
        };
        let (Some((tbs_off, tbs_len)), Some((sig_off, sig_len)), Some((key_off, key_len))) = (
            span_of(self.message, subject.tbs_raw),
            span_of(self.message, subject.signature),
            span_of(issuer_bytes, issuer.public_key),
        ) else {
            return CERT_ERR_MALFORMED;
        };
        let Some(d) = self.deferred.as_deref_mut() else {
            return CERT_ERR_SIGNATURE;
        };
        if d.len as usize >= MAX_CHAIN_LEN {
            return CERT_ERR_CHAIN_TOO_LONG;
        }
        d.links[d.len as usize] = DeferredLink {
            issuer_source,
            sig_suite: subject.suite,
            tbs_off,
            tbs_len,
            sig_off,
            sig_len,
            key_off,
            key_len,
        };
        d.len += 1;
        d.probe = must_verify;
        CERT_OK
    }
}

/// The bytes a deferred link names: `(tbs, signature, issuer key)`.
pub fn deferred_link_bytes<'a>(
    link: &DeferredLink,
    message: &'a [u8],
    anchor: &'a [u8],
) -> Option<(&'a [u8], &'a [u8], &'a [u8])> {
    let issuer_bytes = if link.issuer_source == LINK_IN_ANCHOR {
        anchor
    } else {
        message
    };
    Some((
        message.get(link.tbs_off as usize..(link.tbs_off + link.tbs_len) as usize)?,
        message.get(link.sig_off as usize..(link.sig_off + link.sig_len) as usize)?,
        issuer_bytes.get(link.key_off as usize..(link.key_off + link.key_len) as usize)?,
    ))
}

/// Verify one deferred link in full: the whole-call counterpart of the
/// stepped jobs `rsa_verify_pump_core` drives.
pub fn verify_deferred_link(link: &DeferredLink, message: &[u8], anchor: &[u8]) -> bool {
    let Some((tbs, sig, key)) = deferred_link_bytes(link, message, anchor) else {
        return false;
    };
    match link.sig_suite {
        suite::ECDSA_P256_SHA256 => match parse_der_signature(sig) {
            Some(raw) => ecdsa_verify(key, &sha256(tbs), &raw),
            None => false,
        },
        suite::ECDSA_P384_SHA384 => match parse_der_signature384(sig) {
            Some(raw) => ecdsa384_verify(key, &sha384(tbs), &raw),
            None => false,
        },
        suite::ED25519 => match (<&[u8; 32]>::try_from(key), <&[u8; 64]>::try_from(sig)) {
            (Ok(key), Ok(signature)) => ed25519_verify(key, tbs, signature),
            _ => false,
        },
        suite::RSA_PKCS1_SHA256 | suite::RSA_PKCS1_SHA384 if X509_RSA => {
            let Some(key) = rsa_public_key_parse(key) else {
                return false;
            };
            let mut job = RsaVerifyJob::new();
            if link.sig_suite == suite::RSA_PKCS1_SHA256 {
                rsa_pkcs1_v15_verify(&mut job, &key, RsaHash::Sha256, &sha256(tbs), sig)
            } else {
                rsa_pkcs1_v15_verify(&mut job, &key, RsaHash::Sha384, &sha384(tbs), sig)
            }
        }
        _ => false,
    }
}

/// Whether a deferred link's recovered encoded message is the encoding of
/// its subject's digest: the check a stepped job ends with.
pub fn deferred_link_rsa_check(link: &DeferredLink, message: &[u8], em: &[u8]) -> bool {
    let Some(tbs) = message.get(link.tbs_off as usize..(link.tbs_off + link.tbs_len) as usize)
    else {
        return false;
    };
    let mut digest = [0u8; 48];
    match link.sig_suite {
        suite::RSA_PKCS1_SHA256 => digest[..32].copy_from_slice(&sha256(tbs)),
        suite::RSA_PKCS1_SHA384 => digest = sha384(tbs),
        _ => return false,
    }
    deferred_link_rsa_digest_check(link, &digest, em)
}

/// As [`deferred_link_rsa_check`], given the tbsCertificate's digest (its
/// first 32 bytes under SHA-256).
pub fn deferred_link_rsa_digest_check(link: &DeferredLink, digest: &[u8; 48], em: &[u8]) -> bool {
    match link.sig_suite {
        suite::RSA_PKCS1_SHA256 => rsa_pkcs1_v15_check(RsaHash::Sha256, &digest[..32], em),
        suite::RSA_PKCS1_SHA384 => rsa_pkcs1_v15_check(RsaHash::Sha384, &digest[..48], em),
        _ => false,
    }
}

/// Validate a peer's Certificate message under `policy`. Returns
/// [`CERT_OK`] or the reason code the failure is classified as.
///
/// This is the only certificate-acceptance path. The chain is built exactly
/// once, leaf first, from the list the peer sent, in the order it sent it:
/// no alternative path is searched, so a peer cannot make the validator try
/// again with a different arrangement of the same certificates.
pub fn verify_chain(cert_msg_body: &[u8], policy: &ChainPolicy<'_>) -> u32 {
    verify_chain_with(cert_msg_body, policy, None)
}

/// As [`verify_chain`], but with `deferred` given, every RSA-, ECDSA- or
/// Ed25519-signed link is recorded there instead of verified (save the link
/// into an anchor that shares its subject with another, verified here so
/// the walk can try the next candidate), and [`CERT_OK`] means "accepted
/// once every deferred link verifies". Everything else — shape, names,
/// policy, lifetimes, and every ML-DSA signature — is decided here, so a
/// caller stepping the deferred links has nothing left to check but them.
///
/// Every anchor in the policy is tried under one rule, in configured
/// order: the chain is anchored where a certificate the peer sent matches
/// an anchor by public key AND subject, or else the top-most certificate
/// it sent must name the anchor's subject as its issuer. An anchor the
/// chain never reaches is not a candidate: it is skipped unjudged and
/// decides no reason. A candidate the chain fails under decides the
/// reason, unless a later candidate accepts it; with no candidate the
/// reason is `unknown-ca`. That is what lets two anchors with one subject
/// name — a key rollover, a cross-signed root — both work: the chain is
/// accepted under whichever key signed it. On acceptance the index of the
/// deciding anchor is recorded in `deferred`, so a stepped verifier reads
/// the anchor the walk chose.
#[inline(never)]
pub fn verify_chain_with(
    cert_msg_body: &[u8],
    policy: &ChainPolicy<'_>,
    mut deferred: Option<&mut DeferredLinks>,
) -> u32 {
    let mut walk = ChainWalk::new();
    loop {
        if let Some(rc) = verify_chain_stepped(
            cert_msg_body,
            policy,
            deferred.as_deref_mut(),
            &mut walk,
            &mut || true,
        ) {
            return rc;
        }
    }
}

/// Where a stepped walk of [`verify_chain_stepped`] stands between calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainWalk {
    started: bool,
    /// The anchor being tried, by index into the policy's set.
    anchor: u8,
    stage: u8,
    /// The index of the first certificate at and above which the
    /// certificates sent are the anchor's own (the chain's length when the
    /// peer did not send the anchor).
    top: u8,
    /// The path's next link is the one into certificate `link - 1`; 0 once
    /// every link is checked.
    link: u8,
    defer_anchor_link: bool,
    /// The link into an anchor that shares its subject with another is
    /// handed to the caller to verify (`CERT_LINK_DUE`) rather than
    /// verified in the walk.
    probe: bool,
    /// The reason the last candidate refused the chain.
    reason: u32,
}

/// What a probing walk (`ChainWalk::probing`) answers when the link it just
/// recorded must verify before it goes on (`DeferredLinks::probe`): the
/// caller verifies it, then tells the walk (`probe_verified`,
/// `probe_failed`) and carries on. Outside the `CERT_ERR_*` codes.
pub const CERT_LINK_DUE: u32 = u32::MAX - 1;

const WALK_SELECT: u8 = 0;
const WALK_LEAF: u8 = 1;
const WALK_TOP: u8 = 2;
const WALK_LINK: u8 = 3;
const WALK_NAME: u8 = 4;

impl Default for ChainWalk {
    fn default() -> Self {
        Self::new()
    }
}

impl ChainWalk {
    pub const fn new() -> Self {
        Self {
            started: false,
            anchor: 0,
            stage: WALK_SELECT,
            top: 0,
            link: 0,
            defer_anchor_link: false,
            probe: false,
            reason: CERT_ERR_NO_ANCHOR,
        }
    }

    /// A walk that hands the caller the link into a shared-subject anchor
    /// to verify on its own stepped job.
    pub const fn probing() -> Self {
        let mut w = Self::new();
        w.probe = true;
        w
    }

    /// The probed link verified: the walk goes on under this anchor.
    pub fn probe_verified(&mut self, deferred: &mut DeferredLinks) {
        deferred.probe = false;
    }

    /// The probed link failed: this anchor refuses the chain for its
    /// signature, and the walk goes on at the next.
    pub fn probe_failed(&mut self, deferred: &mut DeferredLinks) {
        deferred.probe = false;
        self.refuse(CERT_ERR_SIGNATURE);
    }

    /// Whether no stage of the walk has run.
    pub const fn is_fresh(&self) -> bool {
        !self.started
    }

    /// The candidate refused the chain for `rc`: on to the next anchor.
    fn refuse(&mut self, rc: u32) {
        self.reason = rc;
        self.anchor = self.anchor.wrapping_add(1);
        self.stage = WALK_SELECT;
    }
}

/// [`verify_chain_with`] in stages: a candidate anchor's match, the leaf's
/// rules, the path's top, each link of the path, the name rule. One stage
/// runs, then another for as long as `more` answers true; `None` means the
/// walk stopped between stages, and the next call with the same message,
/// policy, `deferred` and `walk` carries on where it stopped. The verdict
/// and every link deferred are those of `verify_chain_with`, however the
/// stages fall across calls. `more` is a generic, never a trait object:
/// a trait object is a vtable of absolute addresses, which a module,
/// loaded with no relocation applied, cannot call through.
pub fn verify_chain_stepped(
    cert_msg_body: &[u8],
    policy: &ChainPolicy<'_>,
    mut deferred: Option<&mut DeferredLinks>,
    walk: &mut ChainWalk,
    more: &mut impl FnMut() -> bool,
) -> Option<u32> {
    if !walk.started {
        walk.started = true;
        if let Some(d) = deferred.as_deref_mut() {
            d.clear();
        }
        if policy.profile == PROFILE_NONE {
            return Some(CERT_ERR_NO_PROFILE);
        }
        if policy.profile == PROFILE_INSECURE_NO_VERIFY {
            return Some(CERT_OK);
        }
        if policy.profile == PROFILE_SIGNALLED {
            let mut chain: [&[u8]; MAX_CHAIN_LEN] = [&[]; MAX_CHAIN_LEN];
            return Some(match parse_cert_chain(cert_msg_body, &mut chain) {
                Err(rc) => rc,
                Ok(0) => CERT_ERR_MSG_MALFORMED,
                Ok(_) if parse_certificate(chain[0]).is_none() => CERT_ERR_MALFORMED,
                Ok(_) => CERT_OK,
            });
        }
    }
    let mut first = true;
    loop {
        if !first && !more() {
            return None;
        }
        first = false;
        let i = walk.anchor as usize;
        // Only a MATCHING anchor is a candidate, and only a candidate
        // decides the reason. An anchor the chain never reaches is skipped
        // before anything about it is judged: were it judged, an anchor of
        // a suite this build cannot verify would report `unsupported-suite`
        // for every refusal of a chain that was never its to refuse, a
        // missing EKU and a wrong name included. With no candidate at all
        // the reason is `unknown-ca`.
        if walk.stage == WALK_SELECT {
            if i >= policy.anchors.len() {
                return Some(walk.reason);
            }
            if !anchor_matches(cert_msg_body, policy.anchors.get(i), policy.profile) {
                walk.anchor = walk.anchor.wrapping_add(1);
                continue;
            }
            if let Some(d) = deferred.as_deref_mut() {
                d.clear();
            }
            // The link into an anchor that shares its subject with another
            // is verified now rather than deferred: deferred, it would be
            // recorded against this key and fail later, after the walk had
            // already committed to it.
            walk.defer_anchor_link = same_subject_count(&policy.anchors, i) < 2;
            walk.stage = WALK_LEAF;
            continue;
        }
        let anchor_der = policy.anchors.get(i);
        let outcome = match walk.stage {
            WALK_LEAF => match walk_leaf(cert_msg_body, policy, anchor_der) {
                Ok(true) => Ok(true),
                Ok(false) => {
                    walk.stage = WALK_TOP;
                    Ok(false)
                }
                Err(rc) => Err(rc),
            },
            WALK_TOP => match walk_top(cert_msg_body, policy, anchor_der) {
                Ok(top) => {
                    walk.top = top as u8;
                    walk.link = top as u8;
                    walk.stage = WALK_LINK;
                    Ok(false)
                }
                Err(rc) => Err(rc),
            },
            WALK_LINK => {
                if walk.link == 0 {
                    walk.stage = WALK_NAME;
                    Ok(false)
                } else {
                    let mut mode = LinkMode {
                        message: cert_msg_body,
                        anchor: anchor_der,
                        deferred: deferred.as_deref_mut(),
                        defer_anchor_link: walk.defer_anchor_link,
                        probe: walk.probe,
                    };
                    let at = walk.link as usize - 1;
                    match walk_link(
                        cert_msg_body,
                        policy,
                        anchor_der,
                        at,
                        walk.top as usize,
                        &mut mode,
                    ) {
                        Ok(()) => {
                            walk.link -= 1;
                            if let Some(d) = deferred.as_deref_mut().filter(|d| d.probe) {
                                d.anchor = i as u8;
                                return Some(CERT_LINK_DUE);
                            }
                            Ok(false)
                        }
                        Err(rc) => Err(rc),
                    }
                }
            }
            _ => walk_name(cert_msg_body, policy).map(|()| true),
        };
        match outcome {
            Ok(true) => {
                if let Some(d) = deferred.as_deref_mut() {
                    d.anchor = i as u8;
                }
                return Some(CERT_OK);
            }
            Ok(false) => {}
            Err(rc) => walk.refuse(rc),
        }
    }
}

/// Whether `anchor_der` is a candidate for the chain in `cert_msg_body`:
/// the match rule of the walk, asked before the walk. Under a CA profile
/// the peer either sent the anchor itself — a certificate whose DER is
/// the anchor's — or the top-most certificate it sent names the anchor's
/// subject as its issuer. A sent certificate that carries the anchor's
/// key and subject under other bytes is not the anchor: it is a
/// certificate the anchor must have issued, and the walk holds it to
/// that. Under `PROFILE_PINNED` every anchor is a candidate: the pin
/// comparison IS the verdict, and a key that matches no pin is refused
/// as `pin-mismatch`, not as an unknown authority. A chain or an anchor
/// that does not parse is left to the walk, which refuses it for what it
/// is.
fn anchor_matches(cert_msg_body: &[u8], anchor_der: &[u8], profile: u8) -> bool {
    if profile == PROFILE_PINNED {
        return true;
    }
    let mut chain: [&[u8]; MAX_CHAIN_LEN] = [&[]; MAX_CHAIN_LEN];
    let n = match parse_cert_chain(cert_msg_body, &mut chain) {
        Ok(n) if n > 0 => n,
        _ => return true,
    };
    let Some(anchor) = parse_certificate(anchor_der) else {
        return true;
    };
    let mut i = 0;
    while i < n {
        if der_bytes_eq(chain[i], anchor_der) {
            return true;
        }
        if i + 1 == n {
            let Some(top) = parse_certificate(chain[i]) else {
                return true;
            };
            return der_bytes_eq(top.issuer_raw, anchor.subject_raw);
        }
        i += 1;
    }
    false
}

/// Whether `der` may serve as a trust anchor under `profile`, judged once,
/// when the anchor is installed: it parses, and under a CA profile it is
/// a CA — `cA` set, `keyCertSign` present, no critical extension outside
/// the profile — whose lifetime is well formed. Its lifetime against the
/// clock is the walk's to judge, under the clock policy, at every
/// handshake: an anchor expires while the instance runs. Under
/// `PROFILE_PINNED` an anchor is a pin and need only parse. The reason
/// code names what disqualifies it.
pub fn anchor_admissible(der: &[u8], profile: u8) -> u32 {
    let Some(cert) = parse_certificate(der) else {
        return CERT_ERR_ANCHOR_MALFORMED;
    };
    if matches!(
        profile,
        PROFILE_PINNED | PROFILE_SIGNALLED | PROFILE_INSECURE_NO_VERIFY
    ) {
        return CERT_OK;
    }
    if cert.not_before > cert.not_after {
        return CERT_ERR_ANCHOR_MALFORMED;
    }
    check_ca_shape(&cert, der, 0)
}

/// How many anchors in `set` carry the subject name of the one at `i`,
/// itself included. An anchor that does not parse counts as itself only;
/// the walk refuses it for that.
fn same_subject_count(set: &AnchorSet<'_>, i: usize) -> usize {
    let Some(this) = parse_certificate(set.get(i)) else {
        return 1;
    };
    let mut n = 0;
    let mut k = 0;
    while k < set.len() {
        if let Some(other) = parse_certificate(set.get(k)) {
            if der_bytes_eq(other.subject_raw, this.subject_raw) {
                n += 1;
            }
        }
        k += 1;
    }
    n
}

/// The walk's leaf stage against `anchor_der`: the chain's shape, the
/// suites, the leaf's key and rules. `Ok(true)` when the pin decides
/// (`PROFILE_PINNED`), `Ok(false)` when the path is next.
fn walk_leaf(
    cert_msg_body: &[u8],
    policy: &ChainPolicy<'_>,
    anchor_der: &[u8],
) -> Result<bool, u32> {
    let mut chain: [&[u8]; MAX_CHAIN_LEN] = [&[]; MAX_CHAIN_LEN];
    let n = parse_cert_chain(cert_msg_body, &mut chain)?;
    if n == 0 {
        return Err(CERT_ERR_EMPTY_CHAIN);
    }

    let anchor = match parse_certificate(anchor_der) {
        Some(c) => c,
        None => return Err(CERT_ERR_ANCHOR_MALFORMED),
    };
    let leaf_der = chain[0];
    let leaf = match parse_certificate(leaf_der) {
        Some(c) => c,
        None => return Err(CERT_ERR_MALFORMED),
    };
    // The suite gate runs before anything reads the key, because what the
    // key bytes MEAN depends on the suite. `key_is_valid` dispatches on
    // it for that reason: the P-256 branch is a curve-membership test,
    // and running it over a lattice key would be reinterpreting bytes,
    // which is the thing the suite field exists to stop.
    let rc = check_suites(&leaf, policy);
    if rc != CERT_OK {
        return Err(rc);
    }
    let rc = check_suites(&anchor, policy);
    if rc != CERT_OK {
        return Err(rc);
    }
    if !key_is_valid(leaf.key_suite, leaf.public_key) {
        return Err(CERT_ERR_BAD_KEY);
    }

    if policy.profile == PROFILE_PINNED {
        // The pin is the whole policy: no chain, no name, no lifetime.
        if !pubkey_eq(leaf.public_key, anchor.public_key) {
            return Err(CERT_ERR_PIN_MISMATCH);
        }
        return Ok(true);
    }

    // --- leaf rules -----------------------------------------------------
    let leaf_exts = parse_extensions(leaf_der, leaf.ext_off, leaf.ext_len);
    if leaf_exts.malformed {
        return Err(CERT_ERR_MALFORMED);
    }
    if leaf_exts.unknown_critical || applies_no_critical_constraints(&leaf_exts) {
        return Err(CERT_ERR_CRITICAL_EXT);
    }
    if leaf_exts.bc_present && leaf_exts.bc_is_ca {
        return Err(CERT_ERR_LEAF_IS_CA);
    }
    if leaf_exts.ku_present && leaf_exts.ku_bits & KU_DIGITAL_SIGNATURE == 0 {
        return Err(CERT_ERR_LEAF_KEY_USAGE);
    }
    // Absent extended key usage is a refusal, not a permission: a
    // certificate that does not say what it is for is not authorised for
    // this purpose.
    let eku_ok = match policy.require_eku {
        EKU_CLIENT_AUTH => leaf_exts.eku_client_auth,
        _ => leaf_exts.eku_server_auth,
    };
    if !leaf_exts.eku_present || !eku_ok {
        return Err(CERT_ERR_LEAF_EKU);
    }
    let rc = check_validity(&leaf, policy);
    if rc != CERT_OK {
        return Err(rc);
    }

    Ok(false)
}

/// The walk's path stage against `anchor_der`, before its links: where
/// the anchor stands in what the peer sent and the anchor's own rules.
/// The index of the top, below which each certificate's link is checked.
fn walk_top(
    cert_msg_body: &[u8],
    policy: &ChainPolicy<'_>,
    anchor_der: &[u8],
) -> Result<usize, u32> {
    // --- path -----------------------------------------------------------
    // The walk runs from the anchor down. The peer may have sent the
    // anchor itself — a certificate whose DER is the anchor's — in which
    // case the certificates at and above it are the anchor's and are not
    // read; otherwise the top-most certificate sent must have been issued
    // by it. Either way the configured anchor is judged first, from its
    // own bytes, then each certificate beneath it in turn: no signature is
    // verified before the link into a trusted key has been, so an
    // unauthenticated peer buys at most one signature check with a chain
    // the anchor did not sign, and a sent copy of the anchor never speaks
    // for the anchor's own constraints.
    let mut chain: [&[u8]; MAX_CHAIN_LEN] = [&[]; MAX_CHAIN_LEN];
    let n = parse_cert_chain(cert_msg_body, &mut chain)?;
    if n == 0 {
        return Err(CERT_ERR_EMPTY_CHAIN);
    }
    let anchor = match parse_certificate(anchor_der) {
        Some(c) => c,
        None => return Err(CERT_ERR_ANCHOR_MALFORMED),
    };
    let mut top = n;
    let mut i = 0;
    while i < n {
        if der_bytes_eq(chain[i], anchor_der) {
            top = i;
            break;
        }
        i += 1;
    }
    if top > 0 {
        let below = match parse_certificate(chain[top - 1]) {
            Some(c) => c,
            None => return Err(CERT_ERR_MALFORMED),
        };
        if !der_bytes_eq(below.issuer_raw, anchor.subject_raw) {
            return Err(if top == n {
                CERT_ERR_NO_ANCHOR
            } else {
                CERT_ERR_ISSUER_MISMATCH
            });
        }
        // Certificates between the anchor and the leaf.
        let intermediates = top - 1;
        let rc = check_ca_shape(&anchor, anchor_der, intermediates);
        if rc != CERT_OK {
            return Err(rc);
        }
        let rc = check_validity(&anchor, policy);
        if rc != CERT_OK {
            return Err(rc);
        }
    }
    Ok(top)
}

/// The walk's stage for the link into certificate `i` (below `top`): its
/// issuer is the anchor for the topmost link and the certificate above it
/// otherwise.
fn walk_link(
    cert_msg_body: &[u8],
    policy: &ChainPolicy<'_>,
    anchor_der: &[u8],
    i: usize,
    top: usize,
    mode: &mut LinkMode<'_>,
) -> Result<(), u32> {
    let mut chain: [&[u8]; MAX_CHAIN_LEN] = [&[]; MAX_CHAIN_LEN];
    let n = parse_cert_chain(cert_msg_body, &mut chain)?;
    if n == 0 {
        return Err(CERT_ERR_EMPTY_CHAIN);
    }
    let (issuer, issuer_source) = if i + 1 == top {
        match parse_certificate(anchor_der) {
            Some(c) => (c, LINK_IN_ANCHOR),
            None => return Err(CERT_ERR_ANCHOR_MALFORMED),
        }
    } else {
        match chain.get(i + 1).copied().and_then(parse_certificate) {
            Some(c) => (c, LINK_IN_MESSAGE),
            None => return Err(CERT_ERR_MALFORMED),
        }
    };
    let cur_der = chain[i];
    let cur = match parse_certificate(cur_der) {
        Some(c) => c,
        None => return Err(CERT_ERR_MALFORMED),
    };
    if i > 0 {
        let rc = check_suites(&cur, policy);
        if rc != CERT_OK {
            return Err(rc);
        }
        if !key_is_valid(cur.key_suite, cur.public_key) {
            return Err(CERT_ERR_BAD_KEY);
        }
        if !der_bytes_eq(cur.issuer_raw, issuer.subject_raw) {
            return Err(CERT_ERR_ISSUER_MISMATCH);
        }
        // `cur` issues the `i` certificates beneath it: `i - 1`
        // intermediates lie between it and the leaf.
        let rc = check_ca_shape(&cur, cur_der, i - 1);
        if rc != CERT_OK {
            return Err(rc);
        }
        let rc = check_validity(&cur, policy);
        if rc != CERT_OK {
            return Err(rc);
        }
    }
    // The issuer's KEY is what verifies `cur`'s signature, so the
    // strength of `cur` is capped by it. Compared against the key
    // being vouched for, not against `cur`'s own signature suite —
    // those are the same value here, but they will not be once a
    // chain can mix suites, and the key is the one that matters.
    if suite::is_downgrade(issuer.key_suite, cur.key_suite) {
        return Err(CERT_ERR_DOWNGRADE);
    }
    let rc = mode.signature(&cur, cur_der, &issuer, issuer_source);
    if rc != CERT_OK {
        return Err(rc);
    }
    Ok(())
}

/// The walk's name stage: the leaf's identity against the policy's.
fn walk_name(cert_msg_body: &[u8], policy: &ChainPolicy<'_>) -> Result<(), u32> {
    let mut chain: [&[u8]; MAX_CHAIN_LEN] = [&[]; MAX_CHAIN_LEN];
    let n = parse_cert_chain(cert_msg_body, &mut chain)?;
    if n == 0 {
        return Err(CERT_ERR_EMPTY_CHAIN);
    }
    let leaf_der = chain[0];
    let leaf = match parse_certificate(leaf_der) {
        Some(c) => c,
        None => return Err(CERT_ERR_MALFORMED),
    };
    let leaf_exts = parse_extensions(leaf_der, leaf.ext_off, leaf.ext_len);
    if leaf_exts.malformed {
        return Err(CERT_ERR_MALFORMED);
    }
    // --- name rule ------------------------------------------------------
    if policy.profile == PROFILE_CA_URI {
        // A URI SAN satisfying `expected_uri` under `uri_matches`: the name
        // itself, or one strictly under an expectation ending in `/`.
        let rc = uri_rule(leaf_der, leaf_exts.san, policy.expected_uri);
        if rc != CERT_OK {
            return Err(rc);
        }
    } else if !policy.expected_ip.is_empty() {
        // Reached by address: only an `iPAddress` SAN equal to the address
        // dialled satisfies the rule. A leaf carrying addresses but not this
        // one is a name mismatch; a leaf carrying none — however many hosts
        // it names — has no identity of this kind at all, and is absent.
        if !policy.expected_dns.is_empty()
            || (policy.expected_ip.len() != 4 && policy.expected_ip.len() != 16)
        {
            return Err(CERT_ERR_NAME_ABSENT);
        }
        let (san_start, san_len) = match leaf_exts.san {
            Some(v) => v,
            None => return Err(CERT_ERR_NAME_ABSENT),
        };
        let mut matched = false;
        let any = walk_san_ip(leaf_der, san_start, san_len, &mut |ip| {
            if ip == policy.expected_ip {
                matched = true;
                return true;
            }
            false
        });
        if !any {
            return Err(CERT_ERR_NAME_ABSENT);
        }
        if !matched {
            return Err(CERT_ERR_NAME_MISMATCH);
        }
    } else if !policy.expected_dns.is_empty() {
        let (san_start, san_len) = match leaf_exts.san {
            Some(v) => v,
            None => return Err(CERT_ERR_NAME_ABSENT),
        };
        let mut matched = false;
        let any = walk_san_dns(leaf_der, san_start, san_len, &mut |dns| {
            if dns_name_matches(dns, policy.expected_dns) {
                matched = true;
                return true;
            }
            false
        });
        if !any {
            return Err(CERT_ERR_NAME_ABSENT);
        }
        if !matched {
            return Err(CERT_ERR_NAME_MISMATCH);
        }
    }

    Ok(())
}

/// This walk applies no name constraints, so a certificate that marks them
/// critical asks for an interpretation it cannot give: refused, as any
/// critical extension outside the profile is.
fn applies_no_critical_constraints(exts: &CertExts) -> bool {
    matches!(exts.name_constraints, Some((_, _, true)))
}

/// A certificate used as an issuer must say it is one, must be permitted to
/// sign certificates, and must not have constrained the path shorter than
/// the one being built.
fn check_ca_shape(cert: &X509Cert<'_>, der: &[u8], depth: usize) -> u32 {
    let exts = parse_extensions(der, cert.ext_off, cert.ext_len);
    if exts.malformed {
        return CERT_ERR_MALFORMED;
    }
    if exts.unknown_critical || applies_no_critical_constraints(&exts) {
        return CERT_ERR_CRITICAL_EXT;
    }
    if !exts.bc_present || !exts.bc_is_ca {
        return CERT_ERR_NOT_CA;
    }
    // Absent keyUsage on a CA is a refusal, not a permission.
    if !exts.ku_present || exts.ku_bits & KU_KEY_CERT_SIGN == 0 {
        return CERT_ERR_NO_KEY_CERT_SIGN;
    }
    if let Some(limit) = exts.bc_path_len {
        if depth as u32 > limit {
            return CERT_ERR_PATH_LEN;
        }
    }
    CERT_OK
}

/// Lifetime, per the configured clock posture.
fn check_validity(cert: &X509Cert<'_>, policy: &ChainPolicy<'_>) -> u32 {
    if !policy.require_clock {
        return CERT_OK;
    }
    if policy.now_unix_secs == 0 {
        return CERT_ERR_NO_CLOCK;
    }
    if policy.now_unix_secs < cert.not_before {
        return CERT_ERR_NOT_YET_VALID;
    }
    if policy.now_unix_secs > cert.not_after {
        return CERT_ERR_EXPIRED;
    }
    CERT_OK
}

/// Parse a Certificate handshake message body (RFC 8446 §4.4.2) into raw
/// certificate DER slices, leaf first. Returns the count, or a reason code.
pub fn parse_cert_chain<'a>(
    body: &'a [u8],
    out: &mut [&'a [u8]; MAX_CHAIN_LEN],
) -> Result<usize, u32> {
    if body.len() < 4 {
        return Err(CERT_ERR_MSG_MALFORMED);
    }
    let ctx_len = body[0] as usize;
    if 1 + ctx_len + 3 > body.len() {
        return Err(CERT_ERR_MSG_MALFORMED);
    }
    let mut pos = 1 + ctx_len;
    let list_len =
        ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | (body[pos + 2] as usize);
    pos += 3;
    let list_end = pos + list_len;
    if list_end > body.len() {
        return Err(CERT_ERR_MSG_MALFORMED);
    }
    let mut n = 0;
    while pos + 3 <= list_end {
        let cert_len = ((body[pos] as usize) << 16)
            | ((body[pos + 1] as usize) << 8)
            | (body[pos + 2] as usize);
        pos += 3;
        if pos + cert_len + 2 > list_end {
            return Err(CERT_ERR_MSG_MALFORMED);
        }
        if n == MAX_CHAIN_LEN {
            return Err(CERT_ERR_CHAIN_TOO_LONG);
        }
        out[n] = &body[pos..pos + cert_len];
        n += 1;
        pos += cert_len;
        let ext_len = ((body[pos] as usize) << 8) | (body[pos + 1] as usize);
        pos += 2 + ext_len;
        if pos > list_end {
            return Err(CERT_ERR_MSG_MALFORMED);
        }
    }
    if pos != list_end {
        return Err(CERT_ERR_MSG_MALFORMED);
    }
    Ok(n)
}

/// Validate a server chain against a CA anchor and an expected hostname.
/// Callers holding no clock policy of their own get the `ca_dns` profile
/// with validity unchecked.
pub fn verify_cert_chain(
    cert_msg_body: &[u8],
    anchors: &AnchorSet<'_>,
    expected_hostname: &[u8],
) -> u32 {
    verify_cert_chain_with(cert_msg_body, anchors, expected_hostname, &[], None)
}

/// As [`verify_cert_chain`], deferring steppable links (see
/// [`verify_chain_with`]).
/// `expected_hostname` is a DNS name; a peer reached by address passes the
/// address bytes as `expected_ip` and an empty hostname.
pub fn verify_cert_chain_with(
    cert_msg_body: &[u8],
    anchors: &AnchorSet<'_>,
    expected_hostname: &[u8],
    expected_ip: &[u8],
    deferred: Option<&mut DeferredLinks>,
) -> u32 {
    verify_chain_with(
        cert_msg_body,
        &ChainPolicy {
            profile: PROFILE_CA_DNS,
            anchors: *anchors,
            expected_dns: expected_hostname,
            expected_ip,
            expected_uri: &[],
            allowed_suites: suite::IMPLEMENTED,
            now_unix_secs: 0,
            require_clock: false,
            require_eku: EKU_SERVER_AUTH,
        },
        deferred,
    )
}

/// Extract a 32-byte P-256 scalar from a DER-encoded ECPrivateKey
/// (SEC1 §C.4) or PKCS#8 PrivateKeyInfo wrapping it. Writes the scalar
/// bytes into `out`; on parse failure, or a key of another width, leaves
/// `out` untouched.
///
/// # Safety
/// `der` is a kernel-owned blob; the body bounds-checks every read
/// against `der.len()` before indexing.
pub unsafe fn extract_ec_private_key(der: &[u8], out: &mut [u8; 32]) {
    let mut wide = [0u8; 48];
    if extract_ec_private_key_len(der, &mut wide) == 32 {
        out.copy_from_slice(&wide[..32]);
    }
}

/// The identity's EC scalar, whatever form the key came in: a raw 32- or
/// 48-byte scalar, or a SEC1 / PKCS#8 DER holding one. Returns the
/// scalar's length — 32 for P-256, 48 for P-384 — written at the front of
/// `out`, or 0 when the key is none of these.
///
/// # Safety
/// `key` is a kernel-owned blob, read within its bounds.
pub unsafe fn identity_ec_scalar(key: &[u8], out: &mut [u8; 48]) -> usize {
    if key.len() == 32 || key.len() == 48 {
        out[..key.len()].copy_from_slice(key);
        return key.len();
    }
    extract_ec_private_key_len(key, out)
}

/// The scalar of a SEC1 ECPrivateKey or a PKCS#8 PrivateKeyInfo wrapping
/// one, at the front of `out`; its length, 32 or 48, or 0 when the DER is
/// neither or the scalar another width.
///
/// # Safety
/// `der` is a kernel-owned blob; the body bounds-checks every read
/// against `der.len()` before indexing.
pub unsafe fn extract_ec_private_key_len(der: &[u8], out: &mut [u8; 48]) -> usize {
    if der.len() < 4 {
        return 0;
    }
    if der[0] != 0x30 {
        return 0;
    }
    let (seq_start, _seq_len, _) = match der_tlv(der, 0) {
        Some(v) => v,
        None => return 0,
    };

    let mut pos = seq_start;
    if pos >= der.len() || der[pos] != 0x02 {
        return 0;
    }
    let (int_start, int_len, int_total) = match der_tlv(der, pos) {
        Some(v) => v,
        None => return 0,
    };
    let version = if int_len == 1 { der[int_start] } else { 0xFF };
    pos += int_total;

    if version == 1 {
        // SEC1 ECPrivateKey: OCTET STRING with the private key.
        if pos < der.len() && der[pos] == 0x04 {
            let (os_start, os_len, _) = match der_tlv(der, pos) {
                Some(v) => v,
                None => return 0,
            };
            if (os_len == 32 || os_len == 48) && os_start + os_len <= der.len() {
                core::ptr::copy_nonoverlapping(
                    der.as_ptr().add(os_start),
                    out.as_mut_ptr(),
                    os_len,
                );
                return os_len;
            }
        }
    } else if version == 0 {
        // PKCS#8: skip AlgorithmIdentifier, then OCTET STRING with
        // the SEC1 ECPrivateKey nested inside.
        if pos < der.len() && der[pos] == 0x30 {
            let (_, _, alg_total) = match der_tlv(der, pos) {
                Some(v) => v,
                None => return 0,
            };
            pos += alg_total;
        }
        if pos < der.len() && der[pos] == 0x04 {
            let (inner_start, inner_len, _) = match der_tlv(der, pos) {
                Some(v) => v,
                None => return 0,
            };
            let inner = &der[inner_start..inner_start + inner_len];
            return extract_ec_private_key_len(inner, out);
        }
    }
    0
}
