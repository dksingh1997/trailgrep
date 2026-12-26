//! What the reader can say instead of an answer, and the limits it keeps.

use std::fmt;

/// A row count above this is left to the Python reader (see `Fail::Declined`).
pub const MAX_ROWS: usize = 1 << 24;
/// How many values a chunk may keep decoded at once, and how many one call may make
/// on the way to its answer, before the chunk is left to the Python reader.
pub const VALUE_BUDGET: u64 = 1 << 28;
/// The largest answer, in bytes, that is handed back in one buffer.
pub const MAX_OUTPUT: usize = (1 << 31) - 1;
/// How many bytes of text a chunk may keep written out from packed forms (numbers,
/// strings of one shape) before it is left to the Python reader.
pub const TEXT_BUDGET: u64 = 1 << 31;
/// A shape with more containers inside each other than this has its rows built by the
/// Python reader: `json.loads`, which turns the rows into objects, reads recursively.
pub const DEEP: usize = 200;
/// Column nodes nest a few levels (a dictionary of a partition of packed strings).
pub const NODE_DEPTH: usize = 32;
/// The directory and the skeletons are lists of lists; nothing in them nests deeper.
pub const JSON_DEPTH: usize = 64;

#[derive(Debug)]
pub enum Fail {
    /// The bytes are not a chunk, or a damaged one. Python raises ValueError for it.
    Corrupt(String),
    /// A valid chunk that is beyond the limits above: the Python reader takes it.
    Declined(String),
}

pub type Result<T> = std::result::Result<T, Fail>;

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fail::Corrupt(text) | Fail::Declined(text) => f.write_str(text),
        }
    }
}

/// Return `Err(Fail::Corrupt("corrupt chunk: ..."))` from the function.
#[macro_export]
macro_rules! bad {
    ($($arg:tt)*) => {
        return Err($crate::error::Fail::Corrupt(format!("corrupt chunk: {}", format!($($arg)*))))
    };
}

pub fn corrupt(text: &str) -> Fail {
    Fail::Corrupt(format!("corrupt chunk: {}", text))
}

pub fn declined(text: &str) -> Fail {
    Fail::Declined(text.to_string())
}

/// An empty vector with room for `count` items, or an error when there is no memory
/// for it. Used wherever the size comes from the chunk.
pub fn room<T>(count: usize) -> Result<Vec<T>> {
    let mut out = Vec::new();
    if out.try_reserve_exact(count).is_err() {
        return Err(corrupt("not enough memory for what the chunk says it holds"));
    }
    Ok(out)
}

/// `count` copies of one value, with the same care.
pub fn filled<T: Clone>(value: T, count: usize) -> Result<Vec<T>> {
    let mut out = room(count)?;
    out.resize(count, value);
    Ok(out)
}

/// A buffer for an answer: it grows as it is written and stops at `MAX_OUTPUT`.
pub struct Out {
    pub bytes: Vec<u8>,
}

impl Default for Out {
    fn default() -> Self {
        Out::new()
    }
}

impl Out {
    pub fn new() -> Out {
        Out { bytes: Vec::new() }
    }

    #[inline]
    pub fn put(&mut self, data: &[u8]) -> Result<()> {
        if data.len() > self.bytes.capacity() - self.bytes.len() {
            self.grow(data.len())?;
        }
        self.bytes.extend_from_slice(data);
        Ok(())
    }

    #[inline]
    pub fn byte(&mut self, value: u8) -> Result<()> {
        if self.bytes.len() == self.bytes.capacity() {
            self.grow(1)?;
        }
        self.bytes.push(value);
        Ok(())
    }

    #[cold]
    fn grow(&mut self, more: usize) -> Result<()> {
        let wanted = self.bytes.len().checked_add(more).unwrap_or(usize::MAX);
        if wanted > MAX_OUTPUT {
            return Err(declined("an answer of more than 2 GiB"));
        }
        // Double, so that the cost of copying stays linear, but never past the limit.
        let target = wanted.max(self.bytes.len().saturating_mul(2)).min(MAX_OUTPUT);
        if self.bytes.try_reserve_exact(target - self.bytes.len()).is_err()
            && self.bytes.try_reserve_exact(more).is_err()
        {
            return Err(corrupt("not enough memory for the answer"));
        }
        Ok(())
    }

    pub fn u32(&mut self, value: u32) -> Result<()> {
        self.put(&value.to_le_bytes())
    }

    pub fn u64(&mut self, value: u64) -> Result<()> {
        self.put(&value.to_le_bytes())
    }

    pub fn i64(&mut self, value: i64) -> Result<()> {
        self.put(&value.to_le_bytes())
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}
