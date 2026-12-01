// ============================================================================
// Byte search
// ============================================================================

/// Whether `b` occurs in `t`. Answers what `<[u8]>::contains` answers; the
/// byte specialisation of that calls `core`'s `memchr`, which a PIC module
/// cannot link, so modules search bytes here.
pub fn has_byte(t: &[u8], b: u8) -> bool {
    let mut i = 0;
    while i < t.len() {
        if t[i] == b {
            return true;
        }
        i += 1;
    }
    false
}
