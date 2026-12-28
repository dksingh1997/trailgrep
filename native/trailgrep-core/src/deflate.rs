//! Deflate for the writer, as Python's `zlib` module calls it.
//!
//! The writer weighs the forms of a column by what zlib makes of them, and writes its
//! streams as raw deflate with the most memory zlib takes. The safe wrapper crate
//! fixes that setting, so the C functions are called as `libz-sys` declares them:
//! this is the third module that holds `unsafe` (with `ffi` and `lzma`).

use std::mem::MaybeUninit;
use std::os::raw::{c_int, c_uint};

use libz_sys as z;

use crate::error::{corrupt, Result};

/// How much input zlib is handed at once: its counters are 32 bits wide.
const PIECE: usize = 1 << 30;

/// An open deflate stream. zlib keeps a pointer to the structure, so it stays in its
/// box, and it is only ever touched through a raw pointer: all zero is what zlib
/// wants to start from (no allocator of its own), and no value of the Rust type.
struct Deflate(Box<MaybeUninit<z::z_stream>>);

impl Deflate {
    fn new(level: c_int, window: c_int, memory: c_int) -> Result<Deflate> {
        let mut stream: Box<MaybeUninit<z::z_stream>> = Box::new(MaybeUninit::zeroed());
        // SAFETY: the structure is zeroed, which is how zlib is told to use its own
        // allocator, and stays where it is until `deflateEnd`.
        let ret = unsafe {
            z::deflateInit2_(stream.as_mut_ptr(), level, z::Z_DEFLATED, window, memory,
                             z::Z_DEFAULT_STRATEGY, z::zlibVersion(),
                             std::mem::size_of::<z::z_stream>() as c_int)
        };
        if ret != z::Z_OK {
            return Err(corrupt("zlib cannot start a deflate stream"));
        }
        Ok(Deflate(stream))
    }

    /// Compress `data`; with `finish` it is the last of the input. `sink` is given
    /// every piece of output as it is made.
    fn feed(&mut self, data: &[u8], finish: bool, scratch: &mut [u8],
            sink: &mut dyn FnMut(&[u8])) -> Result<()> {
        let stream = self.0.as_mut_ptr();
        let mut rest = data;
        loop {
            let piece = rest.len().min(PIECE);
            let last = piece == rest.len();
            let flush = if finish && last { z::Z_FINISH } else { z::Z_NO_FLUSH };
            if piece > 0 || flush == z::Z_FINISH {
                // SAFETY: the pointer is to `piece` bytes that zlib only reads.
                unsafe {
                    (*stream).next_in = rest.as_ptr() as *mut u8;
                    (*stream).avail_in = piece as c_uint;
                }
                loop {
                    // SAFETY: the output pointer is to `scratch`, which zlib fills
                    // with at most its length; the stream was set up by `new`.
                    let (ret, left) = unsafe {
                        (*stream).next_out = scratch.as_mut_ptr();
                        (*stream).avail_out = scratch.len() as c_uint;
                        let ret = z::deflate(stream, flush);
                        (ret, (*stream).avail_out as usize)
                    };
                    let made = scratch.len() - left;
                    sink(&scratch[..made]);
                    if ret == z::Z_STREAM_END {
                        break;
                    }
                    if ret != z::Z_OK && !(ret == z::Z_BUF_ERROR && made > 0) {
                        return Err(corrupt("zlib failed to deflate"));
                    }
                    // SAFETY: a field of the stream is read.
                    if flush == z::Z_NO_FLUSH && left > 0 && unsafe { (*stream).avail_in } == 0 {
                        break;
                    }
                }
            }
            rest = &rest[piece..];
            if last {
                return Ok(());
            }
        }
    }
}

impl Drop for Deflate {
    fn drop(&mut self) {
        // SAFETY: the stream was set up by `deflateInit2_` and is ended once.
        unsafe { z::deflateEnd(self.0.as_mut_ptr()) };
    }
}

/// `len(zlib.compress(b"".join(parts), 6))`: what the writer weighs a form by.
pub fn zlib_size(parts: &[&[u8]]) -> Result<usize> {
    let mut deflate = Deflate::new(6, 15, 8)?;
    let mut scratch = [0u8; 1 << 14];
    let mut total = 0usize;
    let mut count = |piece: &[u8]| total += piece.len();
    let last = parts.len().saturating_sub(1);
    for (at, part) in parts.iter().enumerate() {
        deflate.feed(part, at == last, &mut scratch, &mut count)?;
    }
    if parts.is_empty() {
        deflate.feed(&[], true, &mut scratch, &mut count)?;
    }
    Ok(total)
}

/// `data` as a raw deflate stream (no header and no checksum of its own), as
/// `zlib.compressobj(level, zlib.DEFLATED, -15, 9)` writes it.
pub fn raw_deflate(data: &[u8], level: i32) -> Result<Vec<u8>> {
    let mut deflate = Deflate::new(level as c_int, -15, 9)?;
    let mut out: Vec<u8> = Vec::new();
    if out.try_reserve(data.len() / 4 + 64).is_err() {
        return Err(corrupt("not enough memory to deflate a stream"));
    }
    let mut scratch = [0u8; 1 << 15];
    let mut short = false;
    let mut keep = |piece: &[u8]| {
        if out.try_reserve(piece.len()).is_err() {
            short = true;
        } else {
            out.extend_from_slice(piece);
        }
    };
    deflate.feed(data, true, &mut scratch, &mut keep)?;
    if short {
        return Err(corrupt("not enough memory to deflate a stream"));
    }
    Ok(out)
}

/// The version of the zlib this library is linked with, as zlib says it.
pub fn zlib_version() -> String {
    // SAFETY: zlib returns a pointer to a constant C string.
    unsafe { std::ffi::CStr::from_ptr(z::zlibVersion()) }.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::streams::{unpack, RAW_DEFLATE};

    #[test]
    fn what_is_deflated_comes_back() {
        let mut data = Vec::new();
        for number in 0..5000u32 {
            data.extend_from_slice(format!("line {} of some text\n", number % 97).as_bytes());
        }
        for level in [1, 6, 9] {
            let packed = raw_deflate(&data, level).unwrap();
            assert!(packed.len() < data.len() / 4, "level {}", level);
            assert_eq!(unpack(RAW_DEFLATE, 0, &packed, data.len()).unwrap(), data);
        }
        assert_eq!(unpack(RAW_DEFLATE, 0, &raw_deflate(b"", 6).unwrap(), 0).unwrap(), b"");
    }

    #[test]
    fn a_size_does_not_depend_on_how_the_bytes_are_handed_over() {
        // In 64 bits: the square of 65,536 does not fit in 32, which stops a build
        // that checks its arithmetic (the profile `cargo test` has by default).
        let data: Vec<u8> = (0..200_000u64).map(|at| (at * at % 251) as u8).collect();
        let whole = zlib_size(&[&data]).unwrap();
        assert_eq!(zlib_size(&[&data[..7], &data[7..90_000], &data[90_000..]]).unwrap(), whole);
        assert_eq!(zlib_size(&[&data, &[]]).unwrap(), whole);
        assert_eq!(zlib_size(&[&[], &data]).unwrap(), whole);
        // What zlib writes for nothing: a header, an empty block and a checksum.
        assert_eq!(zlib_size(&[]).unwrap(), 8);
        assert_eq!(zlib_size(&[&[], &[]]).unwrap(), 8);
        assert!(!zlib_version().is_empty());
    }
}
