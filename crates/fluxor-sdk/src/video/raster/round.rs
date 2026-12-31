//! The rounding rules: every division the rasteriser makes on a colour or a
//! coverage value. A conforming rasteriser reproduces each bit for bit.

use super::rules::{self, rgb565};
pub use super::rules::{div255, quantise};

/// `rules::unpremultiplied` of a channel and an alpha that are bytes.
#[inline]
pub fn unpremultiplied(p: u8, a: u8) -> u8 {
    rules::unpremultiplied(u32::from(p), u32::from(a)) as u8
}

/// Euclidean division that cannot panic: every divisor the rasteriser
/// divides by is one its caller has checked to be non-zero, and a zero (or
/// `MIN / -1`) gives 0. Written on `checked_div` and `checked_rem`, whose
/// division is unchecked, so no panic path is left for a module to link.
pub trait Euclid: Sized {
    /// `self` divided by `d`, the remainder in `0..|d|`.
    fn div_by(self, d: Self) -> Self;
    /// The remainder of [`Euclid::div_by`], in `0..|d|`.
    fn rem_by(self, d: Self) -> Self;
}

macro_rules! euclid {
    ($($t:ty),*) => {$(
        impl Euclid for $t {
            #[inline(always)]
            fn div_by(self, d: Self) -> Self {
                let (Some(q), Some(r)) = (self.checked_div(d), self.checked_rem(d)) else {
                    return 0;
                };
                if r >= 0 {
                    q
                } else if d > 0 {
                    q.wrapping_sub(1)
                } else {
                    q.wrapping_add(1)
                }
            }

            #[inline(always)]
            fn rem_by(self, d: Self) -> Self {
                match self.checked_rem(d) {
                    Some(r) if r < 0 => r.wrapping_add(d.wrapping_abs()),
                    Some(r) => r,
                    None => 0,
                }
            }
        }
    )*};
}

euclid!(i32, i64, i128);

/// `floor((x × y + add) / d)` in 128 bits, for `d > 0`; 0 for any other
/// `d`. The rasteriser's one wide division (a conical gradient's roots, the
/// point of a dash boundary), out of line so every caller shares one copy:
/// on a core without a 64 × 64 multiply or a 128-bit divide it is most of
/// the code of each.
#[inline(never)]
pub fn mul_add_div(x: i64, y: i64, add: i64, d: i64) -> i128 {
    if d <= 0 {
        return 0;
    }
    (i128::from(x) * i128::from(y) + i128::from(add)).div_by(i128::from(d))
}

/// One 8-bit colour as RGB565: each channel rounded to nearest, no dither.
/// `r5 = (r × 31 + 127) / 255` and `g6 = (g × 63 + 127) / 255`, computed
/// as `(r × 249 + 1014) >> 11` and `(g × 253 + 505) >> 10`, which give the
/// same value for every 8-bit input. Red and blue share one multiply, each
/// in its own half of a word: `v × 249 + 1014` is below 65,536.
#[inline(always)]
pub fn to_rgb565(r: u8, g: u8, b: u8) -> u16 {
    let both = (u32::from(r) | u32::from(b) << 16) * 249 + 0x03F6_03F6;
    let g6 = (u32::from(g) * 253 + 505) >> 10;
    ((both & 0xF800) | (g6 << 5) | (both >> 27)) as u16
}

/// One RGB565 pixel as 8-bit red, green and blue.
#[inline(always)]
pub fn from_rgb565(p: u16) -> [u8; 3] {
    let [r, g, b, _] = rgb565(u32::from(p));
    [r as u8, g as u8, b as u8]
}

/// The 4 × 4 Bayer matrix of the RGB565 ordered dither, row `y & 3` then
/// column `x & 3`: `B(x, y) = BAYER[y & 3][x & 3]`.
pub const BAYER: [[u8; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];

/// One 8-bit colour as RGB565 under the ordered dither, at device pixel
/// `(x, y)`: `d = 16 B(x, y) + 8` (8..=248), then `r5 = (r × 31 + d) /
/// 255`, `g6 = (g × 63 + d) / 255`, `b5 = (b × 31 + d) / 255`, each
/// rounded down. `to_rgb565` is the same with `d = 127` for every pixel.
#[inline]
pub fn to_rgb565_dithered(r: u8, g: u8, b: u8, x: i32, y: i32) -> u16 {
    let d = 16 * u32::from(BAYER[(y & 3) as usize][(x & 3) as usize]) + 8;
    let r5 = (u32::from(r) * 31 + d) / 255;
    let g6 = (u32::from(g) * 63 + d) / 255;
    let b5 = (u32::from(b) * 31 + d) / 255;
    ((r5 << 11) | (g6 << 5) | b5) as u16
}
