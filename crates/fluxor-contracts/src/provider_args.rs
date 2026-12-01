//! A host provider's arguments: what the composer writes into a
//! host-provider module's implementation record (`crate::host_provider`)
//! from the instance's params, and what the runtime
//! tells a provider of its own, as space-separated `key=value` words.
//!
//! A value is any text: `%`, space and control characters in it are written
//! `%XX` (exactly two hex digits), so a path with a space in it is one word.
//! A key is a param name; the words the composer and the runtime add of
//! their own ([`RESERVED`]) are no param's.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The words the composer and the runtime write of their own: no param a
/// provider's argument states may take one of these names.
pub const RESERVED: &[&str] = &[
    "serves",
    "wired",
    "told",
    "clock_origin_us",
    "module_type",
    "argv",
];

/// The word the composer writes naming the module a provider stands
/// behind (its type name), for a provider that serves several.
pub const MODULE: &str = "module_type";

/// `pairs` as one argument.
pub fn encode<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(k);
        out.push('=');
        for c in v.chars() {
            if c == '%' || c == ' ' || c.is_control() {
                let mut b = [0u8; 4];
                for byte in c.encode_utf8(&mut b).bytes() {
                    out.push_str(&format!("%{byte:02X}"));
                }
            } else {
                out.push(c);
            }
        }
    }
    out
}

/// The `(key, value)` words of `text`, values decoded; an error names the
/// word that is not `key=value` or holds a malformed escape.
pub fn parse(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for word in text.split(' ').filter(|w| !w.is_empty()) {
        let (k, v) = word
            .split_once('=')
            .ok_or_else(|| format!("`{word}` is not key=value"))?;
        if k.is_empty() {
            return Err(format!("`{word}` names no key"));
        }
        let raw = v.as_bytes();
        let mut bytes = Vec::with_capacity(raw.len());
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == b'%' {
                let hex = raw
                    .get(i + 1..i + 3)
                    .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                    .and_then(|h| core::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or_else(|| format!("`{k}` holds a malformed escape"))?;
                bytes.push(hex);
                i += 3;
            } else {
                bytes.push(raw[i]);
                i += 1;
            }
        }
        let v = String::from_utf8(bytes).map_err(|_| format!("`{k}` is not UTF-8"))?;
        out.push((k.to_string(), v));
    }
    Ok(out)
}
