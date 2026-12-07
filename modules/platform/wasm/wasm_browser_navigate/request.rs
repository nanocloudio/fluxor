//! The check a `navigate` request passes before the page sees it.
//!
//! Payload `[target: u8][url: UTF-8]`: target [`TARGET_SAME`] or
//! [`TARGET_NEW`], a URL of 1 to [`MAX_URL`] bytes. Which URLs are followed
//! (http or https once resolved against the document) is the page's
//! decision, made where the document's URL is known.

/// The FMP message type of a navigation request.
pub const NAVIGATE: u32 = fluxor_abi::wire::fnv1a32(b"navigate");
/// Open the URL in this tab.
pub const TARGET_SAME: u8 = 0;
/// Open the URL in a new tab.
pub const TARGET_NEW: u8 = 1;
/// The longest URL followed, in bytes.
pub const MAX_URL: usize = 2048;
/// The target byte and the longest URL.
pub const PAYLOAD_CAP: usize = 1 + MAX_URL;

/// Why a request is dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The payload is longer than [`PAYLOAD_CAP`].
    TooLong,
    /// The payload is empty: no target byte.
    NoTarget,
    /// The target byte is neither [`TARGET_SAME`] nor [`TARGET_NEW`].
    BadTarget,
    /// The target byte has no URL after it.
    NoUrl,
    /// The URL is not UTF-8.
    NotUtf8,
}

impl Refusal {
    /// The line logged for a dropped request.
    pub fn line(self) -> &'static [u8] {
        match self {
            Self::TooLong => b"wasm_browser_navigate: dropped a URL past 2048 bytes",
            Self::NoTarget => b"wasm_browser_navigate: dropped a request with no target byte",
            Self::BadTarget => {
                b"wasm_browser_navigate: dropped a request whose target is not 0 or 1"
            }
            Self::NoUrl => b"wasm_browser_navigate: dropped a request with no URL",
            Self::NotUtf8 => b"wasm_browser_navigate: dropped a URL that is not UTF-8",
        }
    }
}

/// Check a request whose payload was `len` bytes, of which `held` (at most
/// [`PAYLOAD_CAP`]) are in hand: `Ok((target, url))`, or why it is dropped.
pub fn check(held: &[u8], len: usize) -> Result<(u8, &[u8]), Refusal> {
    if len > PAYLOAD_CAP || held.len() < len {
        return Err(Refusal::TooLong);
    }
    let Some((&target, url)) = held[..len].split_first() else {
        return Err(Refusal::NoTarget);
    };
    if target != TARGET_SAME && target != TARGET_NEW {
        return Err(Refusal::BadTarget);
    }
    if url.is_empty() {
        return Err(Refusal::NoUrl);
    }
    if core::str::from_utf8(url).is_err() {
        return Err(Refusal::NotUtf8);
    }
    Ok((target, url))
}
