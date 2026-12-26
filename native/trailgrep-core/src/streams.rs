//! The streams of a chunk: where their bytes are, and their decompression, which
//! happens when an area of a stream is first read.

use std::borrow::Cow;
use std::cell::{OnceCell, RefCell};
use std::sync::Arc;

use flate2::{Decompress, FlushDecompress, Status};

use crate::bad;
use crate::error::{corrupt, declined, Fail, Result};
use crate::lzma;

pub const STORED: u8 = 0;
pub const DEFLATE: u8 = 1;
pub const LZMA: u8 = 2;
pub const RAW_DEFLATE: u8 = 3;

/// Deflate never gives more than this many bytes for one byte of input.
const DEFLATE_RATIO: usize = 1032;

fn reserve(out: &mut Vec<u8>, more: usize) -> Result<()> {
    out.try_reserve_exact(more).map_err(|_| corrupt("not enough memory to decompress a stream"))
}

/// What `zlib.decompressobj(wbits).decompress(data, limit)` gives: at most `limit`
/// bytes; a stream that is cut short gives what it has, and what follows the end of
/// the stream is not looked at. `most` is the most that `data` can decompress to.
fn inflate(data: &[u8], limit: usize, header: bool) -> Result<Vec<u8>> {
    let most = data.len().saturating_mul(DEFLATE_RATIO).saturating_add(1 << 10);
    let mut out: Vec<u8> = Vec::new();
    reserve(&mut out, limit.min(most))?;
    let mut engine = Decompress::new(header);
    let mut used = 0usize;
    loop {
        if out.len() >= limit {
            break;
        }
        if out.len() == out.capacity() {
            let more = out.len().max(1 << 15).min(limit - out.len());
            reserve(&mut out, more)?;
        }
        let before = engine.total_in();
        let status = engine
            .decompress_vec(&data[used..], &mut out, FlushDecompress::Sync)
            .map_err(|error| Fail::Corrupt(format!("corrupt chunk: a damaged deflate stream: {}",
                                                   error)))?;
        used += (engine.total_in() - before) as usize;
        match status {
            Status::StreamEnd => break,
            Status::Ok | Status::BufError => {
                if out.len() < out.capacity() {
                    break;                      // room is left: the input is used up
                }
            }
        }
    }
    Ok(out)
}

/// The bytes of one stream, decompressed with its method; an error unless they are
/// exactly `raw` bytes. The output is never sized by `raw` alone: it is bounded by
/// what the stored bytes can decompress to, and grows from there.
pub fn unpack(method: u8, parameter: u8, data: &[u8], raw: usize) -> Result<Vec<u8>> {
    let limit = raw.saturating_add(1);
    let out = match method {
        STORED => {
            if data.len() != raw {
                bad!("a stream of {} bytes, expected {}", data.len(), raw);
            }
            let mut out = Vec::new();
            reserve(&mut out, data.len())?;
            out.extend_from_slice(data);
            out
        }
        DEFLATE => inflate(data, limit, true)?,
        RAW_DEFLATE => inflate(data, limit, false)?,
        LZMA => {
            if !(12..=32).contains(&parameter) {
                bad!("an LZMA dictionary of 2**{} bytes", parameter);
            }
            let named = (1u64 << parameter).min(u32::MAX as u64);
            // The dictionary never has to be larger than what the stream decompresses
            // to, which its chunk headers say: liblzma allocates all of it at once.
            let framed = lzma::framed_size(data, limit as u64);
            let dictionary = named.min(framed).max(4096) as u32;
            lzma::raw_lzma2(dictionary, data, limit, framed as usize)
                .map_err(|error| Fail::Corrupt(format!("corrupt chunk: {}", error)))?
        }
        _ => bad!("unknown compression method {}", method),
    };
    if out.len() != raw {
        bad!("a stream of {} bytes, expected {}", out.len(), raw);
    }
    Ok(out)
}

/// One stream: an aux area followed by a text area, once it is decompressed.
pub struct Stream<'a> {
    /// The method and its parameter; None when the directory names them with
    /// something that is no small number.
    pub method: Option<u8>,
    pub parameter: Option<u8>,
    pub stored: &'a [u8],
    /// The sizes of the two areas as the directory gives them.
    pub aux: usize,
    pub text: usize,
    raw: OnceCell<Arc<Vec<u8>>>,
    low: OnceCell<Vec<u8>>,
}

impl<'a> Stream<'a> {
    pub fn new(method: Option<u8>, parameter: Option<u8>, stored: &'a [u8], aux: usize,
               text: usize) -> Stream<'a> {
        Stream { method, parameter, stored, aux, text, raw: OnceCell::new(), low: OnceCell::new() }
    }

    /// A stream whose bytes are there already (`raw` is the aux area, then the text).
    pub fn filled(raw: Vec<u8>, aux: usize) -> Stream<'a> {
        let text = raw.len() - aux;
        let stream = Stream::new(Some(STORED), Some(0), &[], aux, text);
        let _ = stream.raw.set(Arc::new(raw));
        stream
    }
}

/// The streams of a chunk and its side area. `opened` lists the streams that were
/// decompressed, in that order.
pub struct Store<'a> {
    pub streams: Vec<Stream<'a>>,
    pub side: Cow<'a, [u8]>,
    opened: RefCell<Vec<u32>>,
}

impl<'a> Store<'a> {
    pub fn new(streams: Vec<Stream<'a>>, side: Cow<'a, [u8]>) -> Store<'a> {
        Store { streams, side, opened: RefCell::new(vec![0]) }
    }

    pub fn opened(&self) -> Vec<u32> {
        self.opened.borrow().clone()
    }

    fn stream(&self, number: usize) -> Result<&Stream<'a>> {
        match self.streams.get(number) {
            Some(stream) => Ok(stream),
            None => bad!("stream {} of {}", number, self.streams.len()),
        }
    }

    /// The sizes of the text and the aux area of a stream, as the directory gives them.
    pub fn sizes(&self, number: usize) -> Result<(usize, usize)> {
        let stream = self.stream(number)?;
        Ok((stream.text, stream.aux))
    }

    /// The decompressed bytes of a stream: its aux area, then its text area.
    pub fn raw(&self, number: usize) -> Result<&Arc<Vec<u8>>> {
        let stream = self.stream(number)?;
        if let Some(raw) = stream.raw.get() {
            return Ok(raw);
        }
        // As in Python, a stream counts as opened when its decompression starts.
        self.opened.borrow_mut().push(number as u32);
        let Some(method) = stream.method else {
            bad!("unknown compression method of stream {}", number);
        };
        // Only LZMA looks at the parameter; one that is no small number fits no method.
        let parameter = stream.parameter.unwrap_or(u8::MAX);
        let Some(size) = stream.aux.checked_add(stream.text) else {
            bad!("a stream of more bytes than there are");
        };
        let raw = unpack(method, parameter, stream.stored, size)?;
        if raw.len() > u32::MAX as usize {
            return Err(declined("a stream of more than 4 GiB"));
        }
        Ok(stream.raw.get_or_init(|| Arc::new(raw)))
    }

    pub fn text(&self, number: usize) -> Result<&[u8]> {
        let aux = self.stream(number)?.aux;
        Ok(&self.raw(number)?[aux..])
    }

    pub fn aux(&self, number: usize) -> Result<&[u8]> {
        let aux = self.stream(number)?.aux;
        Ok(&self.raw(number)?[..aux])
    }

    /// The text area with ASCII letters lowercased; other bytes are untouched.
    pub fn low(&self, number: usize) -> Result<&[u8]> {
        let stream = self.stream(number)?;
        if let Some(low) = stream.low.get() {
            return Ok(low);
        }
        let text = self.text(number)?;
        let mut low = Vec::new();
        low.try_reserve_exact(text.len())
            .map_err(|_| corrupt("not enough memory to search a stream"))?;
        low.extend_from_slice(text);
        low.make_ascii_lowercase();
        Ok(stream.low.get_or_init(|| low))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &[u8] = b"hello hello hello hello";
    // TEXT as Python's zlib writes it: raw deflate (level 6), and with the zlib header.
    const RAW: [u8; 10] = [0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0x01];
    const ZLIB: [u8; 16] = [0x78, 0x01, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27,
                            0x01, 0x68, 0x03, 0x08, 0xb1];
    const LZMA2: [u8; 19] = [0xe0, 0x00, 0x16, 0x00, 0x0b, 0x03, 0x00, 0x34, 0x1a, 0x15, 0x41,
                             0x18, 0xb8, 0xa0, 0xac, 0x6e, 0x40, 0x00, 0x00];

    #[test]
    fn every_method_gives_the_bytes_back() {
        assert_eq!(unpack(STORED, 0, TEXT, TEXT.len()).unwrap(), TEXT);
        assert_eq!(unpack(RAW_DEFLATE, 0, &RAW, TEXT.len()).unwrap(), TEXT);
        assert_eq!(unpack(DEFLATE, 0, &ZLIB, TEXT.len()).unwrap(), TEXT);
        assert_eq!(unpack(LZMA, 12, &LZMA2, TEXT.len()).unwrap(), TEXT);
        assert_eq!(unpack(LZMA, 30, &LZMA2, TEXT.len()).unwrap(), TEXT);
        assert_eq!(unpack(STORED, 0, b"", 0).unwrap(), b"");
    }

    #[test]
    fn a_wrong_length_or_method_is_refused() {
        for raw in [0, 1, TEXT.len() - 1, TEXT.len() + 1, 1 << 31, usize::MAX] {
            assert!(unpack(STORED, 0, TEXT, raw).is_err());
            assert!(unpack(RAW_DEFLATE, 0, &RAW, raw).is_err());
            assert!(unpack(DEFLATE, 0, &ZLIB, raw).is_err());
            assert!(unpack(LZMA, 12, &LZMA2, raw).is_err());
        }
        assert!(unpack(7, 0, TEXT, TEXT.len()).is_err());
        assert!(unpack(LZMA, 11, &LZMA2, TEXT.len()).is_err());
        assert!(unpack(LZMA, 33, &LZMA2, TEXT.len()).is_err());
        // The same bytes under another method.
        assert!(unpack(DEFLATE, 0, &RAW, TEXT.len()).is_err());
        assert!(unpack(RAW_DEFLATE, 0, TEXT, TEXT.len()).is_err());
        assert!(unpack(LZMA, 12, TEXT, TEXT.len()).is_err());
        // A wrong checksum at the end of a zlib stream.
        let mut wrong = ZLIB;
        wrong[15] ^= 1;
        assert!(unpack(DEFLATE, 0, &wrong, TEXT.len()).is_err());
    }

    #[test]
    fn a_stream_is_opened_once_and_when_it_is_read() {
        let streams = vec![Stream::filled(b"\x01\x02Head".to_vec(), 2),
                           Stream::new(Some(RAW_DEFLATE), Some(0), &RAW, 6, TEXT.len() - 6),
                           Stream::new(Some(RAW_DEFLATE), Some(0), &RAW, 0, 5)];
        let store = Store::new(streams, Cow::Borrowed(&b"side"[..]));
        assert_eq!(store.opened(), vec![0]);
        assert_eq!(store.aux(0).unwrap(), b"\x01\x02");
        assert_eq!(store.text(0).unwrap(), b"Head");
        assert_eq!(store.low(0).unwrap(), b"head");
        assert_eq!(store.opened(), vec![0]);
        assert_eq!(store.text(1).unwrap(), b"hello hello hello");
        assert_eq!(store.aux(1).unwrap(), b"hello ");
        assert_eq!(store.opened(), vec![0, 1]);
        // A stream that does not have the size the directory says: every try counts.
        assert!(store.text(2).is_err());
        assert!(store.aux(2).is_err());
        assert_eq!(store.opened(), vec![0, 1, 2, 2]);
        assert!(store.text(3).is_err());
    }
}
