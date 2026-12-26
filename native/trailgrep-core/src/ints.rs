//! Integers as the aux area holds them: byte planes, and the zigzag coding of signed ones.

use crate::error::{room, Result};

/// The widths an `ints` entry may name, in bytes per number.
pub fn width_ok(width: u64) -> bool {
    matches!(width, 1 | 2 | 4 | 8)
}

/// `count` little-endian numbers of `width` bytes, stored as planes: the low byte of
/// every number, then the next byte of every number, and so on. `planes` holds exactly
/// `count * width` bytes.
pub fn unplane(planes: &[u8], count: usize, width: usize) -> Result<Vec<u64>> {
    debug_assert_eq!(planes.len(), count * width);
    let mut out: Vec<u64> = room(count)?;
    match width {
        1 => out.extend(planes.iter().map(|&byte| byte as u64)),
        2 => {
            let (low, high) = planes.split_at(count);
            out.extend(low.iter().zip(high).map(|(&a, &b)| a as u64 | (b as u64) << 8));
        }
        _ => {
            out.resize(count, 0);
            for (plane, bytes) in planes.chunks_exact(count.max(1)).enumerate().take(width) {
                let shift = 8 * plane as u32;
                for (value, &byte) in out.iter_mut().zip(bytes) {
                    *value |= (byte as u64) << shift;
                }
            }
        }
    }
    Ok(out)
}

/// A signed integer (within 63 bits) as a non-negative one, small ones staying small.
#[inline]
pub fn zigzag(value: i64) -> u64 {
    ((value << 1) ^ (value >> 63)) as u64
}

#[inline]
pub fn unzigzag(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plane(values: &[u64], width: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for at in 0..width {
            out.extend(values.iter().map(|value| (value >> (8 * at)) as u8));
        }
        out
    }

    #[test]
    fn planes_of_every_width_come_back() {
        let values: Vec<u64> = vec![0, 1, 255, 256, 65535, 65536, 0xdead_beef, u64::MAX, 7];
        for width in [1usize, 2, 4, 8] {
            let mask = if width == 8 { u64::MAX } else { (1u64 << (8 * width)) - 1 };
            let cut: Vec<u64> = values.iter().map(|value| value & mask).collect();
            let got = unplane(&plane(&cut, width), cut.len(), width).unwrap();
            assert_eq!(got, cut, "width {}", width);
        }
        assert_eq!(unplane(&[], 0, 4).unwrap(), Vec::<u64>::new());
    }

    #[test]
    fn zigzag_is_undone() {
        for value in [0i64, 1, -1, 2, -2, 1 << 40, -(1 << 40), (1 << 62) - 1, -(1 << 62),
                      i64::MAX, i64::MIN] {
            assert_eq!(unzigzag(zigzag(value)), value);
        }
        assert_eq!(zigzag(0), 0);
        assert_eq!(zigzag(-1), 1);
        assert_eq!(zigzag(1), 2);
        assert_eq!(zigzag(-2), 3);
        assert_eq!(unzigzag(u64::MAX), i64::MIN);
        assert_eq!(unzigzag(u64::MAX - 1), i64::MAX);
    }
}
