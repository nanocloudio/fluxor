//! The text of a label, for an application that draws one.

use fluxor_abi::contracts::input::binding::{LABEL_F1, LABEL_F24, LABEL_FIRST};

/// The longest text, in bytes.
pub const LABEL_TEXT_MAX: usize = 16;

/// The labels from `LABEL_FIRST` in order, one a line.
const WORDS: &[u8] = b"L1\nR1\nL2\nR2\nL3\nR3\nLB\nRB\nLT\nRT\nLS\nRS\nL\nR\nZL\nZR\n\
Select\nStart\nView\nMenu\nShare\nOptions\nHome\n\
D-pad up\nD-pad down\nD-pad left\nD-pad right\nLeft stick\nRight stick\n\
South\nEast\nWest\nNorth\n\
Enter\nEscape\nBackspace\nTab\nSpace\nCaps Lock\nShift\nCtrl\nAlt\nMeta\n\
Insert\nDelete\nHome\nEnd\nPage Up\nPage Down\nMouse\nWheel\n\
Left button\nRight button\nMiddle button\n";

/// Write the text of `label` into `out` and give its length: the character
/// itself, or the name of a `LABEL_*` code point. 0 for no label.
pub fn label_text(label: u16, out: &mut [u8; LABEL_TEXT_MAX]) -> usize {
    let mut len = 0;
    let mut put = |b: u8| {
        if let Some(at) = out.get_mut(len) {
            *at = b;
            len += 1;
        }
    };
    if (LABEL_F1..=LABEL_F24).contains(&label) {
        let n = (label - LABEL_F1 + 1) as u8;
        put(b'F');
        if n >= 10 {
            put(b'0' + n / 10);
        }
        put(b'0' + n % 10);
    } else if label >= LABEL_FIRST {
        let mut left = label - LABEL_FIRST;
        for b in WORDS {
            if *b == b'\n' {
                if left == 0 {
                    break;
                }
                left -= 1;
            } else if left == 0 {
                put(*b);
            }
        }
    } else if label != 0 {
        if let Some(c) = char::from_u32(u32::from(label)) {
            let mut utf8 = [0u8; 4];
            for b in c.encode_utf8(&mut utf8).bytes() {
                put(b);
            }
        }
    }
    len
}
