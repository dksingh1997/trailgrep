//! The C ABI that `trailgrep/engine/chunk/native.py` calls through `ctypes`. Apart
//! from the calls into liblzma and zlib, this is the only module with `unsafe` in
//! it: it turns pointers into slices and back, and nothing else.
//!
//! Every call that can fail returns a status and fills a `TgBuf`:
//!
//! * `0`  the buffer holds the answer;
//! * `1`  the bytes are no chunk or a damaged one; the buffer holds the message;
//! * `2`  the chunk is beyond what this reader takes on (see `error::Fail::Declined`):
//!        the caller reads it with the Python reader; the buffer says why;
//! * `3`  the reader failed (a panic, which is caught here): the caller does the same.
//!
//! A buffer that was filled is given back with `tg_buf_free`. A chunk is one handle,
//! with a lock in it: calls on one chunk wait for each other, calls on different
//! chunks do not. The bytes given to `tg_open` must stay where they are, unchanged,
//! until `tg_close`: a version 2 chunk is read from them stream by stream.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::chunk::Chunk;
use crate::error::{corrupt, declined, Fail, Out, Result};
use crate::json::{parse, Value};
use crate::spell::{spell, Form};
use crate::streams::unpack;
use crate::deflate::zlib_version;
use crate::write::{encode, Options, OPTIONS};

/// What `native.py` must expect; it treats a library with another number as absent.
pub const ABI_VERSION: u32 = 1;

pub const OK: i32 = 0;
pub const CORRUPT: i32 = 1;
pub const DECLINED: i32 = 2;
pub const FAILED: i32 = 3;

static PANICS: AtomicU64 = AtomicU64::new(0);

/// Bytes handed to the caller: a `Vec<u8>` taken apart.
#[repr(C)]
pub struct TgBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

/// An open chunk.
pub struct Handle {
    chunk: Mutex<Chunk<'static>>,
}

fn give(out: *mut TgBuf, bytes: Vec<u8>) {
    if out.is_null() {
        return;
    }
    let mut bytes = std::mem::ManuallyDrop::new(bytes);
    // SAFETY: `out` is not null and the caller says it points to a `TgBuf`.
    unsafe {
        *out = TgBuf { ptr: bytes.as_mut_ptr(), len: bytes.len(), cap: bytes.capacity() };
    }
}

/// The bytes at `ptr`, or none for a null pointer or a length of zero.
///
/// SAFETY: the caller of the C function says that `ptr` points to `len` bytes that
/// stay unchanged for as long as the slice is used.
unsafe fn bytes_at<'x>(ptr: *const u8, len: usize) -> &'x [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    }
}

/// Run `work`, fill `out` with its answer or with what went wrong, and say which.
fn answer(out: *mut TgBuf, work: impl FnOnce() -> Result<Vec<u8>>) -> i32 {
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(Ok(bytes)) => {
            give(out, bytes);
            OK
        }
        Ok(Err(Fail::Corrupt(text))) => {
            give(out, text.into_bytes());
            CORRUPT
        }
        Ok(Err(Fail::Declined(text))) => {
            give(out, text.into_bytes());
            DECLINED
        }
        Err(_) => {
            PANICS.fetch_add(1, Ordering::Relaxed);
            give(out, b"the native chunk reader failed".to_vec());
            FAILED
        }
    }
}

/// Run `work` on the chunk of a handle, with its lock held.
fn on_chunk(handle: *const Handle, out: *mut TgBuf,
            work: impl FnOnce(&Chunk<'static>, &mut Out) -> Result<()>) -> i32 {
    answer(out, || {
        // SAFETY: the caller says `handle` came from `tg_open` and was not closed.
        let Some(handle) = (unsafe { handle.as_ref() }) else {
            return Err(corrupt("no chunk"));
        };
        let Ok(chunk) = handle.chunk.lock() else {
            return Err(Fail::Declined("the native reader failed on this chunk before".into()));
        };
        chunk.begin();
        let mut out = Out::new();
        work(&chunk, &mut out)?;
        Ok(out.bytes)
    })
}

#[no_mangle]
pub extern "C" fn tg_abi_version() -> u32 {
    ABI_VERSION
}

/// How often a call ended in a panic since the library was loaded (for tests).
#[no_mangle]
pub extern "C" fn tg_panic_count() -> u64 {
    PANICS.load(Ordering::Relaxed)
}

/// Open a chunk. On `0`, `*handle` is the chunk, `*count` its rows and `*streams`
/// how many streams it has, and `err` is empty. Else `err` holds the message.
///
/// # Safety
/// `data` points to `len` bytes that stay unchanged until `tg_close`; the other
/// pointers are null or point to what their types say.
#[no_mangle]
pub unsafe extern "C" fn tg_open(data: *const u8, len: usize, handle: *mut *mut Handle,
                                 count: *mut u64, streams: *mut u32, err: *mut TgBuf) -> i32 {
    let mut opened: Option<Box<Handle>> = None;
    let status = {
        let opened = &mut opened;
        answer(err, move || {
            // SAFETY: see above; the handle keeps the slice no longer than the caller
            // keeps the bytes.
            let data: &'static [u8] = unsafe { bytes_at(data, len) };
            let chunk = Chunk::open(data)?;
            *opened = Some(Box::new(Handle { chunk: Mutex::new(chunk) }));
            Ok(Vec::new())
        })
    };
    let Some(made) = opened else {
        return status;
    };
    if status != OK || handle.is_null() {
        return if status == OK { FAILED } else { status };
    }
    if let Ok(chunk) = made.chunk.lock() {
        if !count.is_null() {
            *count = chunk.count as u64;
        }
        if !streams.is_null() {
            *streams = chunk.streams() as u32;
        }
    }
    *handle = Box::into_raw(made);
    OK
}

/// Close a chunk. The handle must not be used again.
///
/// # Safety
/// `handle` is null or came from `tg_open` and was not closed before.
#[no_mangle]
pub unsafe extern "C" fn tg_close(handle: *mut Handle) {
    if !handle.is_null() {
        let handle = Box::from_raw(handle);
        if catch_unwind(AssertUnwindSafe(move || drop(handle))).is_err() {
            PANICS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Give back a buffer that a call filled. It is emptied, so a second call is safe.
///
/// # Safety
/// `buf` is null or points to a `TgBuf` that a call of this library filled, or
/// that is all zeros.
#[no_mangle]
pub unsafe extern "C" fn tg_buf_free(buf: *mut TgBuf) {
    if buf.is_null() || (*buf).ptr.is_null() {
        return;
    }
    let taken = std::ptr::replace(buf, TgBuf { ptr: std::ptr::null_mut(), len: 0, cap: 0 });
    drop(Vec::from_raw_parts(taken.ptr, taken.len, taken.cap));
}

/// The streams that were decompressed so far, in that order: 32-bit numbers.
///
/// # Safety
/// As `tg_rows`.
#[no_mangle]
pub unsafe extern "C" fn tg_opened(handle: *const Handle, out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| chunk.opened(out))
}

/// The rows with the `count` ordinals at `ordinals` (32-bit numbers, little-endian) in
/// that order: the text of a JSON list.
///
/// # Safety
/// `handle` came from `tg_open` and was not closed; `ordinals` points to
/// `4 * count` bytes; `out` points to a `TgBuf`.
#[no_mangle]
pub unsafe extern "C" fn tg_rows(handle: *const Handle, ordinals: *const u8, count: usize,
                                 out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| {
        let Some(size) = count.checked_mul(4) else {
            return Err(corrupt("more ordinals than can be counted"));
        };
        // SAFETY: see above.
        let packed = unsafe { bytes_at(ordinals, size) };
        let mut wanted: Vec<u32> = crate::error::room(count)?;
        wanted.extend(packed.chunks_exact(4)
                      .map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]])));
        chunk.rows(&wanted, out)
    })
}

/// All rows by column, for the caller to put together: the form is described in
/// `rows`.
///
/// # Safety
/// As `tg_opened`.
#[no_mangle]
pub unsafe extern "C" fn tg_all_rows(handle: *const Handle, out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| chunk.all_rows(out))
}

/// The ordinals (ascending, each once) of the rows that hold the needle in a leaf:
/// 32-bit numbers.
///
/// # Safety
/// As `tg_rows`; `needle` points to `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn tg_find(handle: *const Handle, needle: *const u8, len: usize,
                                 out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| {
        // SAFETY: see above.
        chunk.find(unsafe { bytes_at(needle, len) }, out)
    })
}

/// Ask every group for the needle and keep what they say, as a search does before
/// it looks at anything else. The answer is empty.
///
/// # Safety
/// As `tg_find`.
#[no_mangle]
pub unsafe extern "C" fn tg_group_hits(handle: *const Handle, needle: *const u8, len: usize,
                                       out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, _| {
        // SAFETY: see above.
        chunk.hits_of(unsafe { bytes_at(needle, len) }).map(|_| ())
    })
}

/// The leaves that hold every one of the needles (see `Chunk::holders` for the
/// answer). The needles are packed: `u32 count | u32 length of each | the needles`,
/// in the order in which they are asked.
///
/// # Safety
/// As `tg_rows`; `needles` points to `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn tg_holders(handle: *const Handle, needles: *const u8, len: usize,
                                    out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| {
        // SAFETY: see above.
        let packed = unsafe { bytes_at(needles, len) };
        let word = |at: usize| -> Result<usize> {
            match packed.get(at..at + 4) {
                Some(word) => Ok(u32::from_le_bytes([word[0], word[1], word[2], word[3]]) as usize),
                None => Err(corrupt("needles that are cut short")),
            }
        };
        let count = word(0)?;
        let mut needles: Vec<&[u8]> = Vec::new();
        let mut at = count.saturating_mul(4).saturating_add(4);
        for number in 0..count {
            let size = word(4 + 4 * number)?;
            match packed.get(at..at.saturating_add(size)) {
                Some(needle) => needles.push(needle),
                None => return Err(corrupt("needles that are cut short")),
            }
            at += size;
        }
        chunk.holders(&needles, out)
    })
}

/// Some byte strings in their packed form, `u32 count | u32 length of each | the
/// strings`, as slices of it.
fn unpacked(packed: &[u8]) -> Result<Vec<&[u8]>> {
    let word = |at: usize| -> Result<usize> {
        match packed.get(at..at + 4) {
            Some(word) => Ok(u32::from_le_bytes([word[0], word[1], word[2], word[3]]) as usize),
            None => Err(corrupt("names that are cut short")),
        }
    };
    let count = word(0)?;
    let mut found: Vec<&[u8]> = Vec::new();
    let mut at = count.saturating_mul(4).saturating_add(4);
    for number in 0..count {
        let size = word(4 + 4 * number)?;
        match packed.get(at..at.saturating_add(size)) {
            Some(one) => found.push(one),
            None => return Err(corrupt("names that are cut short")),
        }
        at += size;
    }
    Ok(found)
}

/// For every row which combination of leaves it has in some fields, and the distinct
/// combinations: see `Chunk::keys` for the answer. The dotted paths of the fields
/// (UTF-8) are packed: `u32 count | u32 length of each | the paths`.
///
/// # Safety
/// As `tg_rows`; `paths` points to `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn tg_keys(handle: *const Handle, paths: *const u8, len: usize,
                                 out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| {
        // SAFETY: see above.
        let paths = unpacked(unsafe { bytes_at(paths, len) })?;
        chunk.keys(&paths, out)
    })
}

/// The nanoseconds of a field of timestamps: see `Chunk::times` for the answer.
///
/// # Safety
/// As `tg_leaves`.
#[no_mangle]
pub unsafe extern "C" fn tg_times(handle: *const Handle, path: *const u8, len: usize,
                                  out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| {
        // SAFETY: see above.
        chunk.times(unsafe { bytes_at(path, len) }, out)
    })
}

/// For every row, in order, the leaves of the field with this dotted path (UTF-8):
/// see `leaves.rs` for the answer.
///
/// # Safety
/// As `tg_rows`; `path` points to `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn tg_leaves(handle: *const Handle, path: *const u8, len: usize,
                                   out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| {
        // SAFETY: see above.
        chunk.leaves(unsafe { bytes_at(path, len) }, out)
    })
}

/// The whole numbers of a timestamp field: see `Chunk::stamps` for the answer.
///
/// # Safety
/// As `tg_leaves`.
#[no_mangle]
pub unsafe extern "C" fn tg_stamps(handle: *const Handle, path: *const u8, len: usize,
                                   out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| {
        // SAFETY: see above.
        chunk.stamps(unsafe { bytes_at(path, len) }, out)
    })
}

/// What the rows kept by column have under a top-level key: see
/// `Chunk::top_values` for the answer. `named` is 0 for a name that no key has
/// (one that is no string).
///
/// # Safety
/// As `tg_rows`; `name` points to `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn tg_top_values(handle: *const Handle, name: *const u8, len: usize,
                                       named: i32, out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| {
        // SAFETY: see above.
        let name = unsafe { bytes_at(name, len) };
        chunk.top_values(if named != 0 { Some(name) } else { None }, out)
    })
}

/// The top-level keys of the rows kept by column: the text of a JSON list.
///
/// # Safety
/// As `tg_rows`.
#[no_mangle]
pub unsafe extern "C" fn tg_top_keys(handle: *const Handle, out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| chunk.top_keys(out))
}

/// The dotted paths of the fields of the rows kept by column: the text of a JSON list.
///
/// # Safety
/// As `tg_rows`.
#[no_mangle]
pub unsafe extern "C" fn tg_fields(handle: *const Handle, out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| chunk.field_names(out))
}

/// The rows that are not kept by column: 32-bit numbers.
///
/// # Safety
/// As `tg_rows`.
#[no_mangle]
pub unsafe extern "C" fn tg_loose_rows(handle: *const Handle, out: *mut TgBuf) -> i32 {
    on_chunk(handle, out, |chunk, out| chunk.loose_rows(out))
}

/// The literals of `count` integers (64-bit, little-endian, at `numbers`) in the
/// number form that the JSON list at `form` names, one per line. For tests of the
/// spelling against the Python reader.
///
/// # Safety
/// `form` points to `len` bytes, `numbers` to `8 * count` bytes, `out` to a `TgBuf`.
#[no_mangle]
pub unsafe extern "C" fn tg_spell(form: *const u8, len: usize, numbers: *const u8, count: usize,
                                  out: *mut TgBuf) -> i32 {
    answer(out, || {
        // SAFETY: see above.
        let (form, packed) = unsafe {
            (bytes_at(form, len), bytes_at(numbers, count.saturating_mul(8)))
        };
        let form = match parse(form)? {
            Value::List(form) if !form.is_empty() => Form::read(&form),
            _ => return Err(corrupt("bad number form")),
        };
        let mut numbers: Vec<i64> = crate::error::room(count)?;
        for word in packed.chunks_exact(8) {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(word);
            numbers.push(i64::from_le_bytes(bytes));
        }
        Ok(spell(&form, &numbers)?.0)
    })
}

/// The bytes of one stream, decompressed with its method, when they are exactly
/// `raw` bytes. For tests of the decompression against the Python reader.
///
/// # Safety
/// `data` points to `len` bytes, `out` to a `TgBuf`.
#[no_mangle]
pub unsafe extern "C" fn tg_unpack(method: u32, parameter: u32, data: *const u8, len: usize,
                                   raw: u64, out: *mut TgBuf) -> i32 {
    answer(out, || {
        let (Ok(method), Ok(parameter), Ok(raw)) =
            (u8::try_from(method), u8::try_from(parameter), usize::try_from(raw)) else {
            return Err(corrupt("a stream that no chunk has"));
        };
        // SAFETY: see above.
        unpack(method, parameter, unsafe { bytes_at(data, len) }, raw)
    })
}

/// The bytes of one chunk for the rows at `rows`: the text of one JSON list of
/// objects, as `json.dumps` writes it without spaces and with every character
/// outside ASCII as it is. `options` points to the `count` numbers that
/// `write::Options::read` takes. On `2` or `3` the caller encodes the rows itself.
///
/// # Safety
/// `rows` points to `len` bytes, `options` to `count` doubles, `out` to a `TgBuf`.
#[no_mangle]
pub unsafe extern "C" fn tg_encode(rows: *const u8, len: usize, options: *const f64,
                                   count: usize, out: *mut TgBuf) -> i32 {
    answer(out, || {
        // Before anything is read: a count that is not the one this build takes, or
        // a length no slice can have, is a caller that was built for another library.
        if count != OPTIONS || options.is_null() {
            return Err(declined("the writer was given another number of options"));
        }
        if len > isize::MAX as usize || (rows.is_null() && len != 0) {
            return Err(declined("rows of a length that cannot be read"));
        }
        // SAFETY: see above.
        let (rows, options) = unsafe {
            (bytes_at(rows, len), std::slice::from_raw_parts(options, count))
        };
        encode(rows, &Options::read(options)?)
    })
}

/// The version of the zlib this library compresses with, as text. The writer
/// chooses between forms by what zlib makes of them, so two writers give the same
/// chunk when their zlib gives the same sizes.
///
/// # Safety
/// `out` points to a `TgBuf`.
#[no_mangle]
pub unsafe extern "C" fn tg_zlib_version(out: *mut TgBuf) -> i32 {
    answer(out, || Ok(zlib_version().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_send<T: Send>() {}

    #[test]
    fn a_chunk_can_go_to_another_thread() {
        is_send::<Chunk<'static>>();
        is_send::<Handle>();
    }

    #[test]
    fn rows_are_encoded_only_with_the_options_this_build_takes() {
        let rows = br#"[{"a":1},{"a":2}]"#;
        let options = [1.0, 0.0, 0.30, 6.0, 64.0, 65536.0, 0.5, 512.0, 256.0, 2.0, 64.0, 32.0, 32.0,
                       16.0, 0.75, 256.0, 512.0, 1.0, 4.0, 262144.0];
        let call = |rows: *const u8, len: usize, given: *const f64, count: usize| {
            let mut out = TgBuf { ptr: std::ptr::null_mut(), len: 0, cap: 0 };
            // SAFETY: the pointers are null or to locals that outlive the call, and
            // the lengths are theirs or are refused before anything is read.
            let status = unsafe { tg_encode(rows, len, given, count, &mut out) };
            // SAFETY: `out` was filled by `tg_encode`.
            let bytes = unsafe { bytes_at(out.ptr, out.len) }.to_vec();
            // SAFETY: as above.
            unsafe { tg_buf_free(&mut out) };
            (status, bytes)
        };
        let (status, chunk) = call(rows.as_ptr(), rows.len(), options.as_ptr(), options.len());
        assert_eq!(status, OK);
        assert!(chunk.starts_with(b"TGCK"));
        // The eighteen numbers of a caller built for an older library, none at all,
        // and a length that no slice has: declined before a byte is read.
        for (rows, len, given, count) in [
            (rows.as_ptr(), rows.len(), options.as_ptr(), 18),
            (rows.as_ptr(), rows.len(), options.as_ptr(), 21),
            (rows.as_ptr(), rows.len(), std::ptr::null(), options.len()),
            (rows.as_ptr(), rows.len(), std::ptr::null(), 0),
            (rows.as_ptr(), usize::MAX, options.as_ptr(), options.len()),
            (std::ptr::null(), 5, options.as_ptr(), options.len()),
        ] {
            let (status, said) = call(rows, len, given, count);
            assert_eq!(status, DECLINED, "{}", String::from_utf8_lossy(&said));
        }
    }

    #[test]
    fn bytes_that_are_no_chunk_are_refused_and_nothing_leaks() {
        let mut handle: *mut Handle = std::ptr::null_mut();
        let mut err = TgBuf { ptr: std::ptr::null_mut(), len: 0, cap: 0 };
        let (mut count, mut streams) = (0u64, 0u32);
        let data = b"TGCK\x02 not a chunk at all, only its magic";
        // SAFETY: every pointer is to a local that outlives the call.
        let status = unsafe {
            tg_open(data.as_ptr(), data.len(), &mut handle, &mut count, &mut streams, &mut err)
        };
        assert_eq!(status, CORRUPT);
        assert!(handle.is_null());
        // SAFETY: `err` was filled by `tg_open`.
        let message = unsafe { std::slice::from_raw_parts(err.ptr, err.len) }.to_vec();
        assert_eq!(message, b"corrupt chunk: the checksum does not match");
        // SAFETY: as above; the second call sees an emptied buffer.
        unsafe {
            tg_buf_free(&mut err);
            tg_buf_free(&mut err);
            tg_close(std::ptr::null_mut());
        }
        assert!(err.ptr.is_null());
        assert_eq!(tg_abi_version(), ABI_VERSION);
    }
}

/// Unique CRC-32 token keys as little-endian u32s for NUL-separated ASCII leaves.
///
/// # Safety
/// The caller owns a readable input of `len` bytes and a writable output buffer,
/// released with `tg_buf_free`.
#[no_mangle]
pub unsafe extern "C" fn tg_ascii_hashes(data: *const u8, len: usize, out: *mut TgBuf) -> i32 {
    answer(out, || {
        // SAFETY: the Python caller holds the immutable bytes for the whole call.
        let values = unsafe { bytes_at(data, len) };
        if !values.is_ascii() {
            return Err(corrupt("non-ASCII input to token hashing"));
        }
        Ok(crate::tokens::hashes(values))
    })
}
