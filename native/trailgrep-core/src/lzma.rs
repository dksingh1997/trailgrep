//! Raw LZMA2 with liblzma, which the `liblzma-sys` crate builds and links statically.
//!
//! This is the second of the two modules that hold `unsafe` (the C ABI of this
//! library is the other): the safe wrapper crate over liblzma has no raw decoder to
//! offer here, so the C functions are called as `liblzma-sys` declares them.

use liblzma_sys as sys;

/// The total that the chunks of a raw LZMA2 stream say they decompress to, read from
/// their headers alone, and stopped at `limit`. A stream that ends early or has a
/// header that is none gives what its chunks say up to there; the decoder cannot
/// produce more than that before it fails.
pub fn framed_size(data: &[u8], limit: u64) -> u64 {
    let mut total: u64 = 0;
    let mut at = 0usize;
    while at < data.len() && total < limit {
        let control = data[at];
        if control == 0 {
            break;
        }
        if control >= 0x80 {
            // An LZMA chunk: 5 bits and two bytes of its size, two bytes of what it
            // is compressed to, a byte of properties when it resets them.
            if at + 5 > data.len() {
                total += ((control as u64 & 0x1f) << 16) + 0x10000;
                break;
            }
            let size = ((control as u64 & 0x1f) << 16) + ((data[at + 1] as u64) << 8)
                + data[at + 2] as u64 + 1;
            let packed = ((data[at + 3] as usize) << 8) + data[at + 4] as usize + 1;
            total += size;
            at += 5 + usize::from(control >= 0xc0) + packed;
        } else if control <= 2 {
            // A chunk that is stored: two bytes of its size, then the bytes.
            if at + 3 > data.len() {
                total += 0x10000;
                break;
            }
            let size = ((data[at + 1] as usize) << 8) + data[at + 2] as usize + 1;
            total += size as u64;
            at += 3 + size;
        } else {
            break;
        }
    }
    total.min(limit)
}

/// What `lzma.LZMADecompressor(FORMAT_RAW, [LZMA2 with this dictionary]).decompress(
/// data, limit)` gives: the bytes the stream decompresses to, at most `limit` of them.
/// As there, a stream that is cut short gives what it has, and bytes after the end of
/// the stream are not looked at. `most` is how much the stream can decompress to
/// (`framed_size`): the output starts with that much room and grows from there.
pub fn raw_lzma2(dict_size: u32, data: &[u8], limit: usize, most: usize)
                 -> Result<Vec<u8>, String> {
    let short = || "not enough memory to decompress a stream".to_string();
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(limit.min(most.max(1 << 12))).map_err(|_| short())?;

    // Zeroed is how liblzma wants both structures to start (LZMA_STREAM_INIT).
    // SAFETY: both are plain C structures of numbers and pointers; all zero is valid.
    let mut options: sys::lzma_options_lzma = unsafe { std::mem::zeroed() };
    options.dict_size = dict_size;
    options.lc = 3;
    options.pb = 2;
    let filters = [
        sys::lzma_filter {
            id: sys::LZMA_FILTER_LZMA2,
            options: &mut options as *mut sys::lzma_options_lzma as *mut _,
        },
        sys::lzma_filter { id: sys::LZMA_VLI_UNKNOWN, options: std::ptr::null_mut() },
    ];
    // SAFETY: as above.
    let mut guard = Ended(unsafe { std::mem::zeroed() }, false);
    // SAFETY: the stream is zeroed, `filters` ends with LZMA_VLI_UNKNOWN and outlives
    // the call, which copies what it needs of the options.
    let ret = unsafe { sys::lzma_raw_decoder(&mut guard.0, filters.as_ptr()) };
    if ret != sys::LZMA_OK {
        return Err(format!("the LZMA decoder cannot start (code {})", ret));
    }
    guard.1 = true;
    let stream = &mut guard.0;
    stream.next_in = data.as_ptr();
    stream.avail_in = data.len();
    loop {
        if out.len() >= limit {
            break;
        }
        if out.len() == out.capacity() {
            let more = out.len().max(1 << 15).min(limit - out.len());
            out.try_reserve_exact(more).map_err(|_| short())?;
        }
        let room = (out.capacity() - out.len()).min(limit - out.len());
        // SAFETY: the pointer is the end of the initialized part of `out` and `room`
        // bytes of its capacity follow it; the input pointer lies in `data`.
        stream.next_out = unsafe { out.as_mut_ptr().add(out.len()) };
        stream.avail_out = room;
        // SAFETY: the stream was set up by `lzma_raw_decoder` above.
        let ret = unsafe { sys::lzma_code(stream, sys::LZMA_RUN) };
        let made = room - stream.avail_out;
        // SAFETY: liblzma wrote `made` bytes, within the room it was given.
        unsafe { out.set_len(out.len() + made) };
        let ret = if ret == sys::LZMA_BUF_ERROR && stream.avail_in == 0 && stream.avail_out > 0 {
            sys::LZMA_OK                        // the input is used up: no error
        } else {
            ret
        };
        if ret == sys::LZMA_STREAM_END {
            break;
        }
        if ret != sys::LZMA_OK {
            return Err(format!("a damaged LZMA stream (code {})", ret));
        }
        if stream.avail_out == 0 {
            continue;                           // no room: grow, or stop at the limit
        }
        if stream.avail_in == 0 {
            break;
        }
    }
    Ok(out)
}

/// Frees what liblzma allocated for a stream (when the decoder was set up: the flag)
/// as it goes out of scope.
struct Ended(sys::lzma_stream, bool);

impl Drop for Ended {
    fn drop(&mut self) {
        if self.1 {
            // SAFETY: the stream was set up by `lzma_raw_decoder` and is ended once.
            unsafe { sys::lzma_end(&mut self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // "hello hello hello hello" as raw LZMA2 (preset 6, dictionary 4096), written by
    // Python's lzma module.
    const HELLO: [u8; 19] = [
        0xe0, 0x00, 0x16, 0x00, 0x0b, 0x03, 0x00, 0x34, 0x1a, 0x15, 0x41, 0x18, 0xb8, 0xa0,
        0xac, 0x6e, 0x40, 0x00, 0x00,
    ];

    #[test]
    fn the_framing_says_how_much_there_is() {
        // A stored chunk of three bytes, then the end.
        let stored = [0x01, 0x00, 0x02, b'a', b'b', b'c', 0x00];
        assert_eq!(framed_size(&stored, 1 << 40), 3);
        assert_eq!(raw_lzma2(4096, &stored, 100, 3).unwrap(), b"abc");
        assert_eq!(raw_lzma2(4096, &stored, 2, 3).unwrap(), b"ab");
        assert_eq!(framed_size(&HELLO, 1 << 40), 23);
        assert_eq!(raw_lzma2(4096, &HELLO, 100, 23).unwrap(), b"hello hello hello hello");
        assert_eq!(raw_lzma2(4096, &HELLO, 23, 0).unwrap(), b"hello hello hello hello");
        assert_eq!(raw_lzma2(4096, &HELLO, 7, 23).unwrap(), b"hello h");
        assert_eq!(raw_lzma2(4096, &HELLO[..12], 100, 23).unwrap().len() < 23, true);
        assert_eq!(framed_size(&HELLO, 10), 10);
        assert_eq!(framed_size(&[], 10), 0);
        assert_eq!(framed_size(&[0x03], 10), 0);
    }

    #[test]
    fn damage_is_an_error_and_a_cut_is_not() {
        assert!(raw_lzma2(4096, &[0x03, 0x00], 100, 0).is_err());
        let stored = [0x01, 0x00, 0x02, b'a', b'b'];
        assert_eq!(raw_lzma2(4096, &stored, 100, 3).unwrap(), b"ab");
        assert_eq!(raw_lzma2(4096, &[], 100, 0).unwrap(), b"");
    }
}
