//! Searching text for a needle, and asking a literal or a whole row whether it holds
//! the needle in a leaf. Bytes in, answers out: nothing here knows a chunk.

use std::collections::HashSet;
use std::hash::{BuildHasherDefault, Hasher};

use memchr::{memchr, memchr_iter, memmem, memrchr};

use crate::bad;
use crate::error::{declined, Result};
use crate::json::{check_utf8, unescape, Kind, Token, Walker};
use crate::spell::push_float;

/// A fast hash for small keys that are numbers already (not safe against chosen keys;
/// used where a collision costs time or a hand-over, never a wrong answer).
#[derive(Default, Clone, Copy)]
pub struct Fx(u64);

impl Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(byte as u64);
        }
    }

    fn write_u32(&mut self, value: u32) {
        self.write_u64(value as u64);
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = (self.0.rotate_left(5) ^ value).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    fn write_usize(&mut self, value: usize) {
        self.write_u64(value as u64);
    }
}

pub type FxBuild = BuildHasherDefault<Fx>;

/// Stir the bits of a number so that each of them depends on all of them (the last
/// step of SplitMix64, which is one to one).
fn stir(mut word: u64) -> u64 {
    word ^= word >> 30;
    word = word.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    word ^= word >> 27;
    word = word.wrapping_mul(0x94d0_49bb_1331_11eb);
    word ^ (word >> 31)
}

/// A hash of some bytes, eight at a time. Short texts that differ get hashes that
/// differ, as far as 64 bits allow: the length is stirred in before the bytes.
pub fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut state = stir(0x9e37_79b9_7f4a_7c15 ^ bytes.len() as u64);
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let mut word = [0u8; 8];
        word.copy_from_slice(chunk);
        state = stir(state ^ u64::from_le_bytes(word));
    }
    let mut last = [0u8; 8];
    let rest = chunks.remainder();
    last[..rest.len()].copy_from_slice(rest);
    stir(state ^ u64::from_le_bytes(last))
}

/// What `find` looks for: lowercase ASCII letters and digits, at least one.
pub struct Needle {
    pub bytes: Vec<u8>,
    finder: memmem::Finder<'static>,
}

impl Needle {
    /// None unless the bytes are a needle (`[a-z0-9]+`).
    pub fn new(bytes: &[u8]) -> Option<Needle> {
        if bytes.is_empty()
            || !bytes.iter().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        {
            return None;
        }
        Some(Needle { bytes: bytes.to_vec(), finder: memmem::Finder::new(bytes).into_owned() })
    }

    #[inline]
    pub fn find(&self, hay: &[u8]) -> Option<usize> {
        self.finder.find(hay)
    }

    #[inline]
    pub fn is_in(&self, hay: &[u8]) -> bool {
        self.finder.find(hay).is_some()
    }
}

/// Does a string literal hold the needle in its value, with A-Z lowercased?
fn string_holds(literal: &[u8], needle: &Needle, scratch: &mut Vec<u8>) -> Result<bool> {
    scratch.clear();
    if memchr(b'\\', literal).is_none() {
        scratch.extend_from_slice(literal);     // the quotes are no part of any needle
    } else {
        check_utf8(literal)?;
        unescape(literal, scratch)?;
    }
    scratch.make_ascii_lowercase();
    Ok(needle.is_in(scratch))
}

/// Does the literal in `text[first..stop]`, whose lowercased form holds the needle,
/// hold it in its value? (`_holds` of the Python reader.) It can only be wrong where
/// the literal is not the value: `null`, and a string with an escape in it.
fn holds(text: &[u8], low: &[u8], first: usize, stop: usize, needle: &Needle,
         scratch: &mut Vec<u8>) -> Result<bool> {
    let literal = &text[first..stop];
    if literal.first() == Some(&b'"') {
        if memchr(b'\\', &low[first..stop]).is_none() {
            return Ok(true);
        }
        return string_holds(literal, needle, scratch);
    }
    Ok(literal != b"null")
}

/// Does a scalar hold the needle as `find` reads "hold": a string in its value with
/// A-Z lowercased, a number or a boolean in the text `json.dumps` gives for it,
/// lowercased, and `null` never. (`_leaf_holds` of the Python reader, for one leaf.)
pub fn leaf_holds(literal: &[u8], needle: &Needle, scratch: &mut Vec<u8>) -> Result<bool> {
    match literal.first() {
        Some(b'"') => string_holds(literal, needle, scratch),
        Some(b'n') => Ok(false),
        Some(b't') => Ok(needle.is_in(b"true")),
        Some(b'f') => Ok(needle.is_in(b"false")),
        Some(b'N') => Ok(needle.is_in(b"nan")),
        Some(b'I') => Ok(needle.is_in(b"infinity")),
        Some(_) => {
            if literal.starts_with(b"-I") {
                return Ok(needle.is_in(b"-infinity"));
            }
            if !literal.iter().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
                // A whole number is written as it is read, but for a zero with a sign.
                return Ok(needle.is_in(if literal == b"-0" { &b"0"[..] } else { literal }));
            }
            let value = std::str::from_utf8(literal).ok().and_then(|text| text.parse::<f64>().ok());
            let Some(value) = value else {
                bad!("a number that is none");
            };
            scratch.clear();
            push_float(scratch, value);
            scratch.make_ascii_lowercase();
            Ok(needle.is_in(scratch))
        }
        None => bad!("an empty literal"),
    }
}

/// Tells when an object of a document has one key twice. Python keeps the last value
/// of such a key; this reader walks a row as it is written, so it leaves a row like
/// that (which no writer makes) to the Python reader.
#[derive(Default)]
pub struct Twice {
    seen: HashSet<(u32, u64), FxBuild>,
    open: Vec<u32>,
    next: u32,
    scratch: Vec<u8>,
}

impl Twice {
    pub fn start(&mut self) {
        self.seen.clear();
        self.open.clear();
        self.next = 0;
    }

    pub fn open(&mut self) {
        self.open.push(self.next);
        self.next = self.next.wrapping_add(1);
    }

    pub fn close(&mut self) {
        self.open.pop();
    }

    /// Take the key of the innermost open object, given as its literal.
    pub fn key(&mut self, literal: &[u8]) -> Result<()> {
        let Some(&object) = self.open.last() else {
            return Ok(());
        };
        let inner = &literal[1..literal.len() - 1];
        let hash = if memchr(b'\\', inner).is_none() {
            hash_bytes(inner)
        } else {
            self.scratch.clear();
            unescape(literal, &mut self.scratch)?;
            hash_bytes(&self.scratch)
        };
        if !self.seen.insert((object, hash)) {
            return Err(declined("a row that is kept whole has a key twice"));
        }
        Ok(())
    }
}

/// What a search through text needs besides the text: buffers that are used again.
#[derive(Default)]
pub struct Scratch {
    pub bytes: Vec<u8>,
    pub twice: Twice,
}

/// Does the row on one line hold the needle in a leaf? The whole line is read, so a
/// line that is no JSON document is an error. (`_row_holds` of the Python reader.)
pub fn row_holds(line: &[u8], needle: &Needle, scratch: &mut Scratch) -> Result<bool> {
    check_utf8(line)?;
    let mut walker = Walker::new(line);
    let mut found = false;
    scratch.twice.start();
    while let Some(token) = walker.next()? {
        match token {
            Token::OpenDict => scratch.twice.open(),
            Token::CloseDict => scratch.twice.close(),
            Token::Key(key) => scratch.twice.key(key)?,
            Token::Scalar(literal, kind) => {
                if !found && kind != Kind::Null {
                    found = leaf_holds(literal, needle, &mut scratch.bytes)?;
                }
            }
            Token::OpenList | Token::CloseList => {}
        }
    }
    Ok(found)
}

/// The lines of `text[start..end]` (0-based, ascending) that hold the needle in a
/// leaf. `low` is the same text with A-Z lowercased. With `rows` every line is a whole
/// row, with keys in it; else it is one literal. (`_hit_lines` of the Python reader.)
pub fn hit_lines(text: &[u8], low: &[u8], start: usize, end: usize, needle: &Needle, rows: bool,
                 scratch: &mut Scratch) -> Result<Vec<u32>> {
    let mut hits = Vec::new();
    if start > end || end > low.len() || low.len() != text.len() {
        bad!("lines outside their text");
    }
    let Some(found) = needle.find(&low[start..end]) else {
        return Ok(hits);
    };
    let mut at = start + found;
    let mut line = 0usize;
    let mut mark = start;
    loop {
        line += memchr_iter(b'\n', &low[mark..at]).count();
        mark = at;
        let stop = memchr(b'\n', &low[at..end]).map_or(end, |found| at + found);
        let first = memrchr(b'\n', &low[start..at]).map_or(start, |found| start + found + 1);
        let held = if rows {
            row_holds(&text[first..stop], needle, scratch)?
        } else {
            holds(text, low, first, stop, needle, &mut scratch.bytes)?
        };
        if held {
            if line > u32::MAX as usize {
                return Err(declined("more than 2**32 lines in one column"));
            }
            hits.push(line as u32);
        }
        match needle.find(&low[stop..end]) {
            Some(found) => at = stop + found,
            None => break,
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &[u8], needle: &[u8], rows: bool) -> Result<Vec<u32>> {
        let low = text.to_ascii_lowercase();
        let needle = Needle::new(needle).unwrap();
        hit_lines(text, &low, 0, text.len(), &needle, rows, &mut Scratch::default())
    }

    #[test]
    fn short_keys_that_differ_hash_apart() {
        let mut seen = HashSet::new();
        assert!(seen.insert(hash_bytes(b"")));
        for first in 0..=255u8 {
            assert!(seen.insert(hash_bytes(&[first])), "{}", first);
            for second in 0..=255u8 {
                assert!(seen.insert(hash_bytes(&[first, second])), "{} {}", first, second);
            }
        }
        for size in 3..40usize {
            assert!(seen.insert(hash_bytes(&vec![0u8; size])), "{} zeros", size);
            assert!(seen.insert(hash_bytes(&vec![b' '; size])), "{} spaces", size);
        }
    }

    #[test]
    fn a_needle_is_lowercase_letters_and_digits() {
        assert!(Needle::new(b"abc123").is_some());
        for bad in [&b""[..], b"Abc", b"a b", b"a-b", b"\xc3\xa9", b"a\n"] {
            assert!(Needle::new(bad).is_none(), "{:?}", bad);
        }
    }

    #[test]
    fn lines_that_hold_the_needle_in_their_value() {
        let text = b"\"Alpha\"\n\"beta\"\nnull\n\"al\\u0070ha\"\n12\n\"x\\nalpha\"\ntrue\n\"alphaalpha\"";
        // The text is searched as it is written: an escaped letter hides the word.
        assert_eq!(lines(text, b"alpha", false).unwrap(), vec![0, 5, 7]);
        assert_eq!(lines(text, b"ha", false).unwrap(), vec![0, 3, 5, 7]);
        assert_eq!(lines(text, b"null", false).unwrap(), Vec::<u32>::new());
        assert_eq!(lines(text, b"nul", false).unwrap(), Vec::<u32>::new());
        assert_eq!(lines(text, b"u0070", false).unwrap(), Vec::<u32>::new());
        assert_eq!(lines(text, b"n", false).unwrap(), Vec::<u32>::new());
        assert_eq!(lines(text, b"2", false).unwrap(), vec![4]);
        assert_eq!(lines(text, b"true", false).unwrap(), vec![6]);
        assert_eq!(lines(text, b"a", false).unwrap(), vec![0, 1, 3, 5, 7]);
        assert_eq!(lines(b"", b"a", false).unwrap(), Vec::<u32>::new());
        assert!(lines(b"\"a\\x\"", b"a", false).is_err());
    }

    #[test]
    fn rows_hold_a_needle_in_their_leaves_only() {
        let text = b"{\"key\":\"Value\",\"n\":[1.50,true,null]}\n{\"value\":{\"k\":\"x\"}}\n{\"a\":-0,\"b\":1E2}";
        assert_eq!(lines(text, b"value", true).unwrap(), vec![0]);
        assert_eq!(lines(text, b"key", true).unwrap(), Vec::<u32>::new());
        assert_eq!(lines(text, b"null", true).unwrap(), Vec::<u32>::new());
        assert_eq!(lines(text, b"true", true).unwrap(), vec![0]);
        // Numbers are searched as Python writes them: 1.5, 0, 100.0.
        assert_eq!(lines(text, b"50", true).unwrap(), Vec::<u32>::new());
        assert_eq!(lines(text, b"5", true).unwrap(), vec![0]);
        assert_eq!(lines(text, b"e2", true).unwrap(), Vec::<u32>::new());
        // The text is asked first, and it does not have "100" in it.
        assert_eq!(lines(text, b"100", true).unwrap(), Vec::<u32>::new());
        assert_eq!(lines(text, b"0", true).unwrap(), vec![2]);
        assert!(lines(b"{\"a\":\"x\"", b"x", true).is_err());
        assert!(matches!(lines(b"{\"a\":\"x\",\"a\":\"y\"}", b"x", true),
                         Err(crate::error::Fail::Declined(_))));
        assert!(matches!(lines(b"{\"a\":\"x\",\"\\u0061\":\"y\"}", b"x", true),
                         Err(crate::error::Fail::Declined(_))));
        assert_eq!(lines(b"{\"a\":{\"k\":\"x\"},\"b\":{\"k\":\"y\"}}", b"x", true).unwrap(), vec![0]);
    }

    #[test]
    fn leaves_are_asked_as_python_writes_them() {
        let mut scratch = Vec::new();
        let mut ask = |literal: &[u8], needle: &[u8]| {
            leaf_holds(literal, &Needle::new(needle).unwrap(), &mut scratch).unwrap()
        };
        assert!(ask(b"\"A\\tBc\"", b"bc"));
        assert!(!ask(b"\"A\\tBc\"", b"tb"));
        assert!(!ask(b"null", b"null"));
        assert!(ask(b"false", b"als"));
        assert!(ask(b"NaN", b"nan"));
        assert!(ask(b"-Infinity", b"infinity"));
        assert!(ask(b"1e+16", b"e"));
        assert!(ask(b"1E16", b"1e"));
        assert!(!ask(b"1.0e2", b"e"));
        assert!(ask(b"1.0e2", b"100"));
        assert!(ask(b"123456789012345678901234567890", b"8901234567890"));
        assert!(ask(b"1e999", b"infinity"));
    }
}
