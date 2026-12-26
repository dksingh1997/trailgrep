//! The readers of column nodes: how the values of a group, or of a part of one, are
//! stored, and how they are read, picked and searched.
//!
//! A value is the bytes of its JSON literal; `Values` is a list of them in one
//! buffer. A node is made from its directory entry without reading a stream: only
//! positions are taken. Bytes are read, and so a stream decompressed, when values,
//! a pick or a search first need them, in the order the Python reader reads them.

use std::cell::{Cell, OnceCell};
use std::sync::Arc;

use memchr::memchr_iter;

use crate::bad;
use crate::chunk::Chunk;
use crate::error::{corrupt, declined, filled, room, Result, NODE_DEPTH};
use crate::ints::{unplane, unzigzag, width_ok};
use crate::json::{check_utf8, scan_scalar, Value};
use crate::search::{hit_lines, Needle};
use crate::spell::{spell, Form};

/// A list of JSON literals: byte ranges of one buffer.
pub struct Values {
    pub buf: Arc<Vec<u8>>,
    pub spans: Vec<(u32, u32)>,
}

impl Values {
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// The literal at an index that is known to be there.
    #[inline]
    pub fn at(&self, index: usize) -> &[u8] {
        let (start, end) = self.spans[index];
        &self.buf[start as usize..end as usize]
    }

    pub fn get(&self, index: usize) -> Result<&[u8]> {
        match self.spans.get(index) {
            Some(&(start, end)) => Ok(&self.buf[start as usize..end as usize]),
            None => bad!("no value {} in a column of {}", index, self.spans.len()),
        }
    }

    fn pick(&self, indices: &[usize]) -> Result<Values> {
        let mut spans = room(indices.len())?;
        for &index in indices {
            match self.spans.get(index) {
                Some(&span) => spans.push(span),
                None => bad!("no value {} in a column of {}", index, self.spans.len()),
            }
        }
        Ok(Values { buf: self.buf.clone(), spans })
    }
}

/// Is the text UTF-8 as Python reads it with `surrogatepass`?
fn check_text(text: &[u8]) -> Result<()> {
    if std::str::from_utf8(text).is_ok() {
        return Ok(());
    }
    check_utf8(text)
}

/// Is the line exactly one scalar literal?
fn check_literal(line: &[u8]) -> Result<()> {
    let (end, _) = scan_scalar(line, 0)?;
    if end != line.len() {
        bad!("a line that is not one literal");
    }
    Ok(())
}

/// May the byte stand in a string literal as it is? (Printable ASCII but for the
/// quote and the backslash.)
#[inline]
fn plain(byte: u8) -> bool {
    (0x20..0x80).contains(&byte) && byte != b'"' && byte != b'\\'
}

fn narrow(value: usize) -> Result<u32> {
    u32::try_from(value).map_err(|_| declined("a column of more than 2**32 values or bytes"))
}

pub const TEXT: usize = 0;
pub const AUX: usize = 1;
pub const SIDE: usize = 2;
const AREAS: [&str; 3] = ["text", "aux", "side"];

/// Read positions in the three areas of a stream while a directory is walked.
pub struct Cursor {
    pub stream: u32,
    at: [usize; 3],
    sizes: [usize; 3],
}

impl Cursor {
    /// `sizes` and `at` are those of the text, the aux and the side area.
    pub fn new(stream: u32, sizes: [usize; 3], at: [usize; 3]) -> Cursor {
        Cursor { stream, at, sizes }
    }

    pub fn take(&mut self, area: usize, size: usize) -> Result<usize> {
        let start = self.at[area];
        match start.checked_add(size) {
            Some(end) if end <= self.sizes[area] => {
                self.at[area] = end;
                Ok(start)
            }
            _ => bad!("the {} area is too short", AREAS[area]),
        }
    }

    /// An error when a group starts beyond one of its areas.
    pub fn inside(&self, group: usize) -> Result<()> {
        for area in 0..3 {
            if self.at[area] > self.sizes[area] {
                bad!("group {} starts beyond the {} area", group, AREAS[area]);
            }
        }
        Ok(())
    }

    pub fn finish(&self) -> Result<()> {
        for area in 0..3 {
            if self.at[area] != self.sizes[area] {
                bad!("{} unused bytes in the {} area", self.sizes[area] - self.at[area],
                     AREAS[area]);
            }
        }
        Ok(())
    }
}

fn item(items: &[Value], at: usize) -> Result<&Value> {
    items.get(at).ok_or_else(|| corrupt("a column node that is cut short"))
}

fn size_of(value: &Value) -> Result<usize> {
    value.index().ok_or_else(|| corrupt("a number in the directory that is no size"))
}

/// One of the small numbers a node names its mode with. Python lets `true` and
/// `false` through as 1 and 0.
fn small(value: &Value, most: u8) -> Option<u8> {
    match value {
        Value::Int(number) if *number >= 0 && *number <= most as i128 => Some(*number as u8),
        Value::Bool(flag) => Some(*flag as u8),
        _ => None,
    }
}

/// A list of integers in the aux area, read when it is first needed.
pub struct Ints {
    pub count: usize,
    width: usize,
    same: u64,
    stream: u32,
    start: usize,
    values: OnceCell<Arc<Vec<u64>>>,
}

impl Ints {
    pub fn read(entry: &Value, count: usize, cursor: &mut Cursor) -> Result<Ints> {
        let items = match entry.list() {
            Some(items) if !items.is_empty() => items,
            _ => bad!("bad integer entry"),
        };
        let Some(width) = items[0].size() else {
            bad!("integers of a width that is no size");
        };
        let mut same = 0;
        if width == 0 {
            same = match items.get(1).and_then(Value::size) {
                Some(same) => same,
                None => bad!("bad integer entry"),
            };
        } else if !width_ok(width) {
            bad!("integers of {} bytes", width);
        }
        let width = width as usize;
        let Some(size) = width.checked_mul(count) else {
            bad!("the aux area is too short");
        };
        let start = cursor.take(AUX, size)?;
        Ok(Ints { count, width, same, stream: cursor.stream, start, values: OnceCell::new() })
    }

    pub fn values(&self, chunk: &Chunk) -> Result<Arc<Vec<u64>>> {
        if let Some(found) = self.values.get() {
            return Ok(found.clone());
        }
        let values = if self.width == 0 {
            chunk.keep(self.count)?;
            filled(self.same, self.count)?
        } else {
            let aux = chunk.store.aux(self.stream as usize)?;
            let Some(planes) = aux.get(self.start..self.start + self.width * self.count) else {
                bad!("the aux area is too short");
            };
            chunk.keep(self.count)?;
            unplane(planes, self.count, self.width)?
        };
        Ok(self.values.get_or_init(|| Arc::new(values)).clone())
    }
}

/// Lines of the text area.
pub struct TextNode {
    pub count: usize,
    stream: u32,
    start: usize,
    end: usize,
    values: OnceCell<Arc<Values>>,
    lines: OnceCell<Vec<(u32, u32)>>,
}

impl TextNode {
    /// The bytes of the stream, and where in them the lines of this node are.
    fn area<'c>(&self, chunk: &'c Chunk) -> Result<(&'c Arc<Vec<u8>>, usize, usize)> {
        let stream = self.stream as usize;
        let raw = chunk.store.raw(stream)?;
        let (_, aux) = chunk.store.sizes(stream)?;
        let (start, end) = (aux + self.start, aux + self.end);
        if end > raw.len() || raw.len() > u32::MAX as usize {
            bad!("the text area is too short");
        }
        Ok((raw, start, end))
    }

    fn values(&self, chunk: &Chunk) -> Result<Arc<Values>> {
        if let Some(found) = self.values.get() {
            return Ok(found.clone());
        }
        let (raw, start, end) = self.area(chunk)?;
        let text = &raw[start..end];
        check_text(text)?;
        let mut spans: Vec<(u32, u32)> = room(self.count.min(text.len() / 2 + 1))?;
        if !text.is_empty() {
            let mut first = 0;
            for stop in memchr_iter(b'\n', text).chain(std::iter::once(text.len())) {
                if spans.len() == self.count {
                    bad!("a column of more than {} values", self.count);
                }
                check_literal(&text[first..stop])?;
                spans.push(((start + first) as u32, (start + stop) as u32));
                first = stop + 1;
            }
        }
        if spans.len() != self.count {
            bad!("a column of {} values, expected {}", spans.len(), self.count);
        }
        chunk.keep(spans.len())?;
        let values = Arc::new(Values { buf: raw.clone(), spans });
        Ok(self.values.get_or_init(|| values).clone())
    }

    fn pick(&self, chunk: &Chunk, indices: &[usize]) -> Result<Values> {
        if self.values.get().is_some() || indices.len().saturating_mul(4) > self.count {
            return self.values(chunk)?.pick(indices);
        }
        let (raw, start, end) = self.area(chunk)?;
        let lines = match self.lines.get() {
            Some(lines) => lines,
            None => {
                let text = &raw[start..end];
                let mut lines: Vec<(u32, u32)> = room(self.count.min(text.len() + 1))?;
                if self.count > 0 {
                    let mut first = 0;
                    for stop in memchr_iter(b'\n', text).chain(std::iter::once(text.len())) {
                        if lines.len() == self.count {
                            bad!("a column of more than {} lines", self.count);
                        }
                        lines.push(((start + first) as u32, (start + stop) as u32));
                        first = stop + 1;
                    }
                }
                if lines.len() != self.count {
                    bad!("a column of {} lines, expected {}", lines.len(), self.count);
                }
                chunk.keep(lines.len())?;
                self.lines.get_or_init(|| lines)
            }
        };
        let mut spans = room(indices.len())?;
        for &index in indices {
            let Some(&(first, stop)) = lines.get(index) else {
                bad!("no value {} in a column of {}", index, lines.len());
            };
            let line = &raw[first as usize..stop as usize];
            check_text(line)?;
            check_literal(line)?;
            spans.push((first, stop));
        }
        Ok(Values { buf: raw.clone(), spans })
    }

    fn find(&self, chunk: &Chunk, needle: &Needle) -> Result<Vec<u32>> {
        let stream = self.stream as usize;
        let text = chunk.store.text(stream)?;
        let low = chunk.store.low(stream)?;
        hit_lines(text, low, self.start, self.end, needle, false, &mut chunk.scratch.borrow_mut())
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";
const WORD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Strings of one length that differ only at some character positions. The mask is
/// the string with a mark at each such position; the three marks say where the
/// characters of the position are kept, for all strings together: hex digits (4 bits
/// each) and characters of `A-Z a-z 0-9 - _` (6 bits each) in the side area, any
/// other character as it is in the aux area.
pub struct FixedNode {
    pub count: usize,
    stream: u32,
    marks: [Option<u8>; 3],
    mask: Box<[u8]>,
    side: usize,
    aux: usize,
    built: OnceCell<Arc<Vec<u8>>>,
    low: OnceCell<Vec<u8>>,
    values: OnceCell<Arc<Values>>,
}

impl FixedNode {
    fn read(items: &[Value], count: usize, cursor: &mut Cursor) -> Result<FixedNode> {
        let (Some(marks), Some(mask)) = (items.get(1).and_then(Value::text),
                                         items.get(2).and_then(Value::text)) else {
            bad!("bad mask");
        };
        let (marks, mask) = (marks.value(), mask.value());
        // Three characters, of which only an ASCII one can stand in the mask.
        let mut found: Vec<Option<u8>> = Vec::new();
        for &byte in marks {
            if byte & 0xc0 != 0x80 {
                found.push(if byte < 0x80 { Some(byte) } else { None });
            }
        }
        if found.len() != 3 || !mask.is_ascii() {
            bad!("bad mask");
        }
        let marks = [found[0], found[1], found[2]];
        let node = FixedNode {
            count,
            stream: cursor.stream,
            marks,
            mask: mask.into(),
            side: 0,
            aux: 0,
            built: OnceCell::new(),
            low: OnceCell::new(),
            values: OnceCell::new(),
        };
        let (hexes, words) = node.sizes()?;
        let Some(both) = hexes.checked_add(words) else {
            bad!("the side area is too short");
        };
        let side = cursor.take(SIDE, both)?;
        let Some(kept) = node.marked(2).checked_mul(count) else {
            bad!("the aux area is too short");
        };
        let aux = cursor.take(AUX, kept)?;
        Ok(FixedNode { side, aux, ..node })
    }

    /// How many positions of the mask have this mark.
    fn marked(&self, which: usize) -> usize {
        match self.marks[which] {
            Some(mark) => self.mask.iter().filter(|&&byte| byte == mark).count(),
            None => 0,
        }
    }

    /// Bytes of the side area that hold the hex digits and the 6-bit characters.
    fn sizes(&self) -> Result<(usize, usize)> {
        let hexes = self.marked(0).checked_mul(self.count).and_then(|all| all.checked_add(1));
        let words = self.marked(1).checked_mul(self.count).and_then(|all| all.checked_add(3));
        match (hexes, words.and_then(|all| (all / 4).checked_mul(3))) {
            (Some(hexes), Some(words)) => Ok((hexes / 2, words)),
            _ => bad!("the side area is too short"),
        }
    }

    /// The literals written out, one per line: every line is `width` bytes.
    fn built<'c>(&'c self, chunk: &Chunk) -> Result<&'c Arc<Vec<u8>>> {
        if let Some(found) = self.built.get() {
            return Ok(found);
        }
        let count = self.count;
        let mut text: Vec<u8> = Vec::new();
        if count > 0 {
            let width = self.mask.len() + 3;        // quote, the string, quote, newline
            let Some(size) = width.checked_mul(count) else {
                return Err(declined("packed strings of more text than can be counted"));
            };
            if size > u32::MAX as usize {
                return Err(declined("packed strings of more than 4 GiB of text"));
            }
            chunk.keep_text(size)?;
            text = filled(0u8, size)?;
            let (hexes, words) = self.sizes()?;
            let side: &[u8] = &chunk.store.side;
            let (Some(digits), Some(letters)) = (
                side.get(self.side..self.side + hexes),
                side.get(self.side + hexes..self.side + hexes + words)) else {
                bad!("the side area is too short");
            };
            for line in text.chunks_exact_mut(width) {
                line[0] = b'"';
                line[width - 2] = b'"';
                line[width - 1] = b'\n';
            }
            let (mut digit, mut letter, mut aux) = (0usize, 0usize, self.aux);
            for (at, &byte) in self.mask.iter().enumerate() {
                let position = at + 1;
                let mark = Some(byte);
                if mark == self.marks[0] {
                    for (row, line) in text.chunks_exact_mut(width).enumerate() {
                        let which = digit + row;
                        let pair = digits[which / 2];
                        line[position] = HEX[(if which % 2 == 0 { pair >> 4 } else { pair & 15 })
                                             as usize];
                    }
                    digit += count;
                } else if mark == self.marks[1] {
                    for (row, line) in text.chunks_exact_mut(width).enumerate() {
                        let which = letter + row;
                        let three = &letters[which / 4 * 3..which / 4 * 3 + 3];
                        let bits = match which % 4 {
                            0 => three[0] >> 2,
                            1 => (three[0] & 3) << 4 | three[1] >> 4,
                            2 => (three[1] & 15) << 2 | three[2] >> 6,
                            _ => three[2] & 63,
                        };
                        line[position] = WORD[bits as usize];
                    }
                    letter += count;
                } else if mark == self.marks[2] {
                    let area = chunk.store.aux(self.stream as usize)?;
                    let Some(kept) = area.get(aux..aux + count) else {
                        bad!("the aux area is too short");
                    };
                    for (line, &kept) in text.chunks_exact_mut(width).zip(kept) {
                        if !plain(kept) {
                            bad!("a packed string with a character that needs an escape");
                        }
                        line[position] = kept;
                    }
                    aux += count;
                } else {
                    if !plain(byte) {
                        bad!("a mask with a character that needs an escape");
                    }
                    for line in text.chunks_exact_mut(width) {
                        line[position] = byte;
                    }
                }
            }
            text.pop();
        }
        Ok(self.built.get_or_init(|| Arc::new(text)))
    }

    fn span(&self, index: usize) -> (u32, u32) {
        let width = self.mask.len() + 3;
        ((index * width) as u32, (index * width + width - 1) as u32)
    }

    fn values(&self, chunk: &Chunk) -> Result<Arc<Values>> {
        if let Some(found) = self.values.get() {
            return Ok(found.clone());
        }
        let buf = self.built(chunk)?.clone();
        chunk.keep(self.count)?;
        let mut spans = room(self.count)?;
        spans.extend((0..self.count).map(|index| self.span(index)));
        Ok(self.values.get_or_init(|| Arc::new(Values { buf, spans })).clone())
    }

    fn pick(&self, chunk: &Chunk, indices: &[usize]) -> Result<Values> {
        let buf = self.built(chunk)?.clone();
        let mut spans = room(indices.len())?;
        for &index in indices {
            if index >= self.count {
                bad!("no value {} in a column of {}", index, self.count);
            }
            spans.push(self.span(index));
        }
        Ok(Values { buf, spans })
    }

    fn find(&self, chunk: &Chunk, needle: &Needle) -> Result<Vec<u32>> {
        let text = self.built(chunk)?;
        let low = match self.low.get() {
            Some(low) => low,
            None => {
                let mut low: Vec<u8> = room(text.len())?;
                low.extend_from_slice(text);
                low.make_ascii_lowercase();
                self.low.get_or_init(|| low)
            }
        };
        hit_lines(text, low, 0, text.len(), needle, false, &mut chunk.scratch.borrow_mut())
    }
}

/// Numbers kept as integers (see `spell`), stored as they are (0), as the difference
/// to the number before (1), or as the difference to the numbers of another group
/// divided by a power of ten (2).
pub struct SeqNode {
    pub count: usize,
    pub form: Form,
    /// The form names timestamps (whether or not it can be spelled).
    pub stamp: bool,
    /// What a literal of this form can hold besides digits, lowercased; None when
    /// the form does not say.
    letters: Option<Vec<u8>>,
    how: u8,
    stored: Ints,
    pub base: Option<usize>,
    divisor: u64,
    bound: Cell<bool>,
    numbers: OnceCell<Arc<Vec<i64>>>,
    built: OnceCell<(Arc<Vec<u8>>, Vec<u32>)>,
    low: OnceCell<Vec<u8>>,
    values: OnceCell<Arc<Values>>,
}

impl SeqNode {
    fn read(items: &[Value], count: usize, cursor: &mut Cursor) -> Result<SeqNode> {
        let form = match items.get(1).and_then(Value::list) {
            Some(form) if !form.is_empty() => form,
            _ => bad!("bad number node"),
        };
        let Some(how) = items.get(2).and_then(|how| small(how, 2)) else {
            bad!("bad number node");
        };
        let stored = Ints::read(item(items, 3)?, count, cursor)?;
        let (mut base, mut divisor) = (None, 1);
        if how == 2 {
            base = Some(size_of(item(items, 4)?)?);
            divisor = match item(items, 5)?.size() {
                Some(0) => bad!("a division by zero"),
                Some(divisor) => divisor,
                None => bad!("a divisor that is no size"),
            };
        }
        let kind = form[0].text().map(|text| text.value());
        let stamp = kind == Some(&b"t"[..]);
        let letters = if stamp {
            match (form.get(2).and_then(Value::text), form.get(3).and_then(Value::text)) {
                (Some(mark), Some(tail)) => {
                    let mut letters = mark.value().to_vec();
                    letters.extend_from_slice(tail.value());
                    letters.make_ascii_lowercase();
                    Some(letters)
                }
                _ => None,
            }
        } else if kind == Some(&b"i"[..]) {
            Some(Vec::new())
        } else {
            Some(b"einfaty".to_vec())
        };
        Ok(SeqNode {
            count,
            form: Form::read(form),
            stamp,
            letters,
            how,
            stored,
            base,
            divisor,
            bound: Cell::new(false),
            numbers: OnceCell::new(),
            built: OnceCell::new(),
            low: OnceCell::new(),
            values: OnceCell::new(),
        })
    }

    /// The group whose numbers this one leans on.
    fn other<'c>(&self, chunk: &'c Chunk) -> Result<&'c SeqNode> {
        let (true, Some(base)) = (self.bound.get(), self.base) else {
            bad!("numbers that lean on a group that has none");
        };
        match chunk.node(base)? {
            Node::Seq(other) => Ok(other),
            _ => bad!("numbers that lean on a group that has none"),
        }
    }

    /// The integers. A group can lean on one that leans on another: the groups are
    /// read one after the other, each before the one it leans on, as Python reads
    /// them, and no deeper than one call.
    pub fn numbers<'c>(&'c self, chunk: &'c Chunk) -> Result<Arc<Vec<i64>>> {
        if let Some(found) = self.numbers.get() {
            return Ok(found.clone());
        }
        let mut chain: Vec<&'c SeqNode> = vec![self];
        loop {
            let last = chain[chain.len() - 1];
            last.stored.values(chunk)?;
            if last.how != 2 {
                break;
            }
            let other = last.other(chunk)?;
            if other.numbers.get().is_some() {
                break;
            }
            if chain.iter().any(|seen| std::ptr::eq(*seen, other)) {
                bad!("numbers that lean on themselves");
            }
            chain.push(other);
        }
        while let Some(last) = chain.pop() {
            last.count_up(chunk)?;
        }
        match self.numbers.get() {
            Some(found) => Ok(found.clone()),
            None => bad!("numbers that lean on themselves"),
        }
    }

    /// Make the integers from what is stored; a group this one leans on has its own.
    fn count_up(&self, chunk: &Chunk) -> Result<()> {
        if self.numbers.get().is_some() {
            return Ok(());
        }
        let stored = self.stored.values(chunk)?;
        let mut numbers: Vec<i64> = room(stored.len())?;
        match self.how {
            0 => numbers.extend(stored.iter().map(|&value| unzigzag(value))),
            1 => {
                let mut sum = 0i64;
                for &value in stored.iter() {
                    sum = match sum.checked_add(unzigzag(value)) {
                        Some(sum) => sum,
                        None => bad!("numbers beyond 64 bits"),
                    };
                    numbers.push(sum);
                }
            }
            _ => {
                let other = self.other(chunk)?;
                let there = match other.numbers.get() {
                    Some(there) if there.len() == stored.len() => there,
                    _ => bad!("numbers that lean on a group that has none"),
                };
                let divisor = self.divisor as i128;
                for (&theirs, &own) in there.iter().zip(stored.iter()) {
                    let value = (theirs as i128).div_euclid(divisor) + unzigzag(own) as i128;
                    match i64::try_from(value) {
                        Ok(value) => numbers.push(value),
                        Err(_) => bad!("numbers beyond 64 bits"),
                    }
                }
            }
        }
        chunk.keep(numbers.len())?;
        let _ = self.numbers.set(Arc::new(numbers));
        Ok(())
    }

    /// The form, refused when its mark or its tail would not stand in a literal as
    /// they are (the writer takes them from a literal, where they do).
    pub fn spellable(&self) -> Result<&Form> {
        if let Form::Stamp { mark, tail, .. } = &self.form {
            if !mark.iter().chain(tail.iter()).all(|&byte| byte >= 0x20 && byte != b'"'
                                                   && byte != b'\\') {
                bad!("a timestamp form with a character that needs an escape");
            }
        }
        Ok(&self.form)
    }

    /// The literals written out, one per line, and where each ends.
    fn built<'c>(&'c self, chunk: &'c Chunk) -> Result<&'c (Arc<Vec<u8>>, Vec<u32>)> {
        if let Some(found) = self.built.get() {
            return Ok(found);
        }
        let numbers = self.numbers(chunk)?;
        let form = self.spellable()?;
        // No literal is longer than this: digits, a date of any year, the tail.
        let longest = match form {
            Form::Stamp { mark, tail, .. } => 64 + mark.len() + tail.len(),
            _ => 32,
        };
        chunk.text_room(numbers.len().saturating_mul(longest))?;
        let (text, ends) = spell(form, &numbers)?;
        chunk.keep_text(text.len())?;
        chunk.keep(ends.len())?;
        Ok(self.built.get_or_init(|| (Arc::new(text), ends)))
    }

    fn values<'c>(&'c self, chunk: &'c Chunk) -> Result<Arc<Values>> {
        if let Some(found) = self.values.get() {
            return Ok(found.clone());
        }
        let (text, ends) = self.built(chunk)?;
        chunk.keep(ends.len())?;
        let values = Arc::new(Values { buf: text.clone(), spans: spans_of(ends)? });
        Ok(self.values.get_or_init(|| values).clone())
    }

    fn pick<'c>(&'c self, chunk: &'c Chunk, indices: &[usize]) -> Result<Values> {
        if self.values.get().is_some() || indices.len().saturating_mul(4) > self.count {
            return self.values(chunk)?.pick(indices);
        }
        // A few values are spelled on their own; the whole column is not written out.
        let numbers = self.numbers(chunk)?;
        let mut picked: Vec<i64> = room(indices.len())?;
        for &index in indices {
            match numbers.get(index) {
                Some(&number) => picked.push(number),
                None => bad!("no value {} in a column of {}", index, numbers.len()),
            }
        }
        let (text, ends) = spell(self.spellable()?, &picked)?;
        Ok(Values { buf: Arc::new(text), spans: spans_of(&ends)? })
    }

    fn find<'c>(&'c self, chunk: &'c Chunk, needle: &Needle) -> Result<Vec<u32>> {
        // Nothing is written out for a needle with a letter that no literal of this
        // form has.
        let Some(letters) = &self.letters else {
            bad!("a timestamp form without its mark and its tail");
        };
        if !needle.bytes.iter().all(|byte| byte.is_ascii_digit() || letters.contains(byte)) {
            return Ok(Vec::new());
        }
        let (text, _) = self.built(chunk)?;
        let low: &[u8] = if text.iter().any(u8::is_ascii_uppercase) {
            match self.low.get() {
                Some(low) => low,
                None => {
                    let mut low: Vec<u8> = room(text.len())?;
                    low.extend_from_slice(text);
                    low.make_ascii_lowercase();
                    self.low.get_or_init(|| low)
                }
            }
        } else {
            text
        };
        hit_lines(text, low, 0, text.len(), needle, false, &mut chunk.scratch.borrow_mut())
    }
}

/// The byte ranges of lines that end at `ends` (each followed by one newline).
fn spans_of(ends: &[u32]) -> Result<Vec<(u32, u32)>> {
    let mut spans = room(ends.len())?;
    let mut start = 0u32;
    for &end in ends {
        spans.push((start, end));
        start = end.saturating_add(1);
    }
    Ok(spans)
}

/// Every value is the same one.
pub struct ConstNode {
    pub count: usize,
    one: Box<Node>,
    values: OnceCell<Arc<Values>>,
}

impl ConstNode {
    /// The one value, as a list of one.
    fn one(&self, chunk: &Chunk) -> Result<Arc<Values>> {
        let one = self.one.values(chunk)?;
        if one.len() != 1 {
            bad!("a column of {} values, expected 1", one.len());
        }
        Ok(one)
    }

    fn values(&self, chunk: &Chunk) -> Result<Arc<Values>> {
        if let Some(found) = self.values.get() {
            return Ok(found.clone());
        }
        let one = self.one(chunk)?;
        chunk.keep(self.count)?;
        let values = Values { buf: one.buf.clone(), spans: filled(one.spans[0], self.count)? };
        Ok(self.values.get_or_init(|| Arc::new(values)).clone())
    }

    fn pick(&self, chunk: &Chunk, indices: &[usize]) -> Result<Values> {
        let one = self.one(chunk)?;
        Ok(Values { buf: one.buf.clone(), spans: filled(one.spans[0], indices.len())? })
    }

    fn find(&self, chunk: &Chunk, needle: &Needle) -> Result<Vec<u32>> {
        if self.one.find(chunk, needle)?.is_empty() {
            return Ok(Vec::new());
        }
        chunk.spend(self.count)?;
        let count = narrow(self.count)?;
        let mut hits = room(self.count)?;
        hits.extend(0..count);
        Ok(hits)
    }
}

/// Where the codes of a dictionary come from.
enum Codes {
    /// Its own: the number of the distinct value (mode 0), or how many values back
    /// the same value last was, 0 for a new one (mode 1).
    Own { mode: u8, stored: Ints },
    /// Those of another group, a dictionary: where that group repeats a value, this
    /// one repeats its own. `spans` say where that group holds the tables of this one;
    /// they are there once the node is bound.
    Mapped { base: usize, spans: OnceCell<Vec<(usize, usize)>> },
}

/// A code per value and the distinct values, numbered as they first occur.
pub struct DictNode {
    pub count: usize,
    size: usize,
    codes: Codes,
    distinct: Box<Node>,
    decoded: OnceCell<Arc<Vec<u32>>>,
    values: OnceCell<Arc<Values>>,
}

impl DictNode {
    fn codes(&self, chunk: &Chunk) -> Result<Arc<Vec<u32>>> {
        if let Some(found) = self.decoded.get() {
            return Ok(found.clone());
        }
        let codes: Arc<Vec<u32>> = match &self.codes {
            Codes::Own { mode, stored } => {
                let stored = stored.values(chunk)?;
                let mut codes: Vec<u32> = room(stored.len())?;
                if *mode == 1 {
                    let mut new = 0u32;
                    for (at, &back) in stored.iter().enumerate() {
                        if back == 0 {
                            codes.push(new);
                            new = new.wrapping_add(1);
                        } else if back > at as u64 {
                            bad!("a value before the first one");
                        } else {
                            let code = codes[at - back as usize];
                            codes.push(code);
                        }
                    }
                    if new as usize > self.size {
                        bad!("a code outside its dictionary");
                    }
                } else {
                    for &code in stored.iter() {
                        if code >= self.size as u64 {
                            bad!("a code outside its dictionary");
                        }
                        codes.push(narrow(code as usize)?);
                    }
                }
                chunk.keep(codes.len())?;
                Arc::new(codes)
            }
            Codes::Mapped { base, spans } => {
                let Some(spans) = spans.get() else {
                    bad!("a group follows one that is no dictionary");
                };
                let other = match chunk.node(*base)? {
                    Node::Dict(other) if matches!(other.codes, Codes::Own { .. }) => other,
                    _ => bad!("a group follows one that is no dictionary"),
                };
                let theirs = other.codes(chunk)?;
                let mut size = other.size;
                let codes = if theirs.len() != self.count {
                    // The other group has more tables: number its values anew.
                    let most = theirs.iter().max().map_or(0, |&most| most as usize + 1);
                    let mut number: Vec<u32> = filled(u32::MAX, most)?;
                    let mut codes: Vec<u32> = room(self.count.min(theirs.len()))?;
                    let mut new = 0u32;
                    for &(start, length) in spans {
                        let Some(slice) = start.checked_add(length)
                            .and_then(|end| theirs.get(start..end)) else {
                            bad!("a group follows values that are not there");
                        };
                        for &code in slice {
                            let Some(mine) = number.get_mut(code as usize) else {
                                bad!("a code outside its dictionary");
                            };
                            if *mine == u32::MAX {
                                *mine = new;
                                new += 1;
                            }
                            codes.push(*mine);
                        }
                    }
                    size = new as usize;
                    chunk.keep(codes.len())?;
                    Arc::new(codes)
                } else {
                    theirs
                };
                if size != self.size {
                    bad!("{} values for {} distinct ones", self.size, size);
                }
                codes
            }
        };
        Ok(self.decoded.get_or_init(|| codes).clone())
    }

    fn values(&self, chunk: &Chunk) -> Result<Arc<Values>> {
        if let Some(found) = self.values.get() {
            return Ok(found.clone());
        }
        let distinct = self.distinct.values(chunk)?;
        let codes = self.codes(chunk)?;
        chunk.keep(codes.len())?;
        let mut spans = room(codes.len())?;
        for &code in codes.iter() {
            match distinct.spans.get(code as usize) {
                Some(&span) => spans.push(span),
                None => bad!("a code outside its dictionary"),
            }
        }
        let values = Arc::new(Values { buf: distinct.buf.clone(), spans });
        Ok(self.values.get_or_init(|| values).clone())
    }

    fn pick(&self, chunk: &Chunk, indices: &[usize]) -> Result<Values> {
        let codes = self.codes(chunk)?;
        let mut wanted = room(indices.len())?;
        for &index in indices {
            match codes.get(index) {
                Some(&code) => wanted.push(code as usize),
                None => bad!("no value {} in a column of {}", index, codes.len()),
            }
        }
        self.distinct.pick(chunk, &wanted)
    }

    fn find(&self, chunk: &Chunk, needle: &Needle) -> Result<Vec<u32>> {
        let hits = self.distinct.find(chunk, needle)?;
        let Some(&last) = hits.iter().max() else {
            return Ok(Vec::new());
        };
        let mut wanted = filled(false, last as usize + 1)?;
        for &hit in &hits {
            wanted[hit as usize] = true;
        }
        let codes = self.codes(chunk)?;
        let mut out = Vec::new();
        for (index, &code) in codes.iter().enumerate() {
            if wanted.get(code as usize) == Some(&true) {
                out.push(narrow(index)?);
            }
        }
        Ok(out)
    }
}

/// Per value of a partition: its index in its part; per part: the indexes of its
/// values.
struct Dealt {
    places: Vec<u32>,
    rows: Vec<Vec<u32>>,
}

/// Values dealt out to several nodes; a selector names the node of each value.
pub struct PartNode {
    pub count: usize,
    selector: Ints,
    parts: Vec<Node>,
    dealt: OnceCell<Dealt>,
    values: OnceCell<Arc<Values>>,
}

impl PartNode {
    fn deal<'c>(&'c self, chunk: &Chunk) -> Result<(Arc<Vec<u64>>, &'c Dealt)> {
        let selector = self.selector.values(chunk)?;
        if let Some(dealt) = self.dealt.get() {
            return Ok((selector, dealt));
        }
        let mut rows: Vec<Vec<u32>> = self.parts.iter().map(|_| Vec::new()).collect();
        let mut places: Vec<u32> = room(selector.len())?;
        for (index, &which) in selector.iter().enumerate() {
            let Some(mine) = usize::try_from(which).ok().and_then(|which| rows.get_mut(which))
            else {
                bad!("a selector that names no part");
            };
            places.push(narrow(mine.len())?);
            mine.push(narrow(index)?);
        }
        if rows.iter().zip(&self.parts).any(|(mine, part)| mine.len() != part.count()) {
            bad!("a selector that does not fit its parts");
        }
        chunk.keep(selector.len().saturating_mul(2))?;
        Ok((selector, self.dealt.get_or_init(|| Dealt { places, rows })))
    }

    fn values(&self, chunk: &Chunk) -> Result<Arc<Values>> {
        if let Some(found) = self.values.get() {
            return Ok(found.clone());
        }
        let (selector, dealt) = self.deal(chunk)?;
        let mut feeds: Vec<Arc<Values>> = Vec::with_capacity(self.parts.len());
        for part in &self.parts {
            let feed = part.values(chunk)?;
            if feed.len() != part.count() {
                bad!("a column of {} values, expected {}", feed.len(), part.count());
            }
            feeds.push(feed);
        }
        chunk.keep(selector.len())?;
        let feeds: Vec<&Values> = feeds.iter().map(|feed| &**feed).collect();
        let order = selector.iter().zip(&dealt.places)
            .map(|(&which, &place)| (which as usize, place as usize));
        let values = Arc::new(gathered(chunk, &feeds, selector.len(), order, true)?);
        Ok(self.values.get_or_init(|| values).clone())
    }

    fn pick(&self, chunk: &Chunk, indices: &[usize]) -> Result<Values> {
        let (selector, dealt) = self.deal(chunk)?;
        // Per part that is asked, in the order in which the parts are first asked:
        // the places wanted in it.
        let mut slot_of: Vec<usize> = filled(usize::MAX, self.parts.len())?;
        let mut asked: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut order: Vec<(usize, usize)> = room(indices.len())?;
        for &index in indices {
            let (Some(&which), Some(&place)) = (selector.get(index), dealt.places.get(index))
            else {
                bad!("no value {} in a column of {}", index, selector.len());
            };
            let which = which as usize;
            if slot_of[which] == usize::MAX {
                slot_of[which] = asked.len();
                asked.push((which, Vec::new()));
            }
            let slot = slot_of[which];
            order.push((slot, asked[slot].1.len()));
            asked[slot].1.push(place as usize);
        }
        let mut feeds: Vec<Values> = Vec::with_capacity(asked.len());
        for (which, wanted) in &asked {
            let feed = self.parts[*which].pick(chunk, wanted)?;
            if feed.len() != wanted.len() {
                bad!("a column of {} values, expected {}", feed.len(), wanted.len());
            }
            feeds.push(feed);
        }
        let feeds: Vec<&Values> = feeds.iter().collect();
        gathered(chunk, &feeds, indices.len(), order.into_iter(), false)
    }

    fn find(&self, chunk: &Chunk, needle: &Needle) -> Result<Vec<u32>> {
        let mut out: Vec<u32> = Vec::new();
        for (which, part) in self.parts.iter().enumerate() {
            let hits = part.find(chunk, needle)?;
            if !hits.is_empty() {
                let (_, dealt) = self.deal(chunk)?;
                let mine = &dealt.rows[which];
                for &hit in &hits {
                    match mine.get(hit as usize) {
                        Some(&index) => out.push(index),
                        None => bad!("no value {} in a part of {}", hit, mine.len()),
                    }
                }
            }
        }
        out.sort_unstable();
        Ok(out)
    }
}

/// `count` values, each taken from one of several lists: `order` names the list and
/// the index in it. The lists are in one buffer, mostly, and then nothing is copied;
/// else the literals are written into a new one. `kept` says that the chunk keeps
/// the result.
fn gathered(chunk: &Chunk, feeds: &[&Values], count: usize,
            order: impl Iterator<Item = (usize, usize)> + Clone, kept: bool) -> Result<Values> {
    let mut shared: Option<&Arc<Vec<u8>>> = None;
    let mut one = true;
    for feed in feeds {
        if feed.is_empty() {
            continue;
        }
        match shared {
            None => shared = Some(&feed.buf),
            Some(buf) if Arc::ptr_eq(buf, &feed.buf) => {}
            Some(_) => {
                one = false;
                break;
            }
        }
    }
    let mut spans: Vec<(u32, u32)> = room(count)?;
    if one {
        for (which, index) in order {
            spans.push(feeds[which].spans[index]);
        }
        return Ok(Values { buf: shared.cloned().unwrap_or_default(), spans });
    }
    let mut size = 0usize;
    for (which, index) in order.clone() {
        let (start, end) = feeds[which].spans[index];
        size = size.saturating_add((end - start) as usize + 1);
    }
    if size > u32::MAX as usize {
        return Err(declined("a column of more than 4 GiB of text"));
    }
    if kept {
        chunk.keep_text(size)?;
    } else {
        chunk.text_room(size)?;
    }
    let mut buf: Vec<u8> = room(size)?;
    for (which, index) in order {
        let start = buf.len() as u32;
        buf.extend_from_slice(feeds[which].at(index));
        spans.push((start, buf.len() as u32));
        buf.push(b'\n');
    }
    Ok(Values { buf: Arc::new(buf), spans })
}

/// The values another group has in the tables of this one. `spans` are (start in the
/// other group, length), one per table, in order; `starts` where each begins here.
pub struct SameNode {
    pub count: usize,
    pub base: usize,
    bound: OnceCell<(Vec<(usize, usize)>, Vec<usize>)>,
    values: OnceCell<Arc<Values>>,
}

impl SameNode {
    fn bound(&self) -> Result<&(Vec<(usize, usize)>, Vec<usize>)> {
        match self.bound.get() {
            Some(bound) => Ok(bound),
            None => bad!("a node that repeats a group inside another node"),
        }
    }

    fn values(&self, chunk: &Chunk) -> Result<Arc<Values>> {
        if let Some(found) = self.values.get() {
            return Ok(found.clone());
        }
        let (spans, _) = self.bound()?;
        let mut values = chunk.node(self.base)?.values(chunk)?;
        if self.count != values.len() {
            chunk.keep(self.count)?;
            let mut out: Vec<(u32, u32)> = room(self.count)?;
            for &(start, size) in spans {
                match start.checked_add(size).and_then(|end| values.spans.get(start..end)) {
                    Some(slice) => out.extend_from_slice(slice),
                    None => bad!("a group repeats values that are not there"),
                }
            }
            values = Arc::new(Values { buf: values.buf.clone(), spans: out });
        }
        Ok(self.values.get_or_init(|| values).clone())
    }

    fn pick(&self, chunk: &Chunk, indices: &[usize]) -> Result<Values> {
        let (spans, starts) = self.bound()?;
        let mut there = room(indices.len())?;
        for &index in indices {
            let span = starts.partition_point(|&start| start <= index).wrapping_sub(1);
            match spans.get(span) {
                Some(&(start, _)) => there.push(start + index - starts[span]),
                None => bad!("no value {} in a column of {}", index, self.count),
            }
        }
        chunk.node(self.base)?.pick(chunk, &there)
    }

    /// Indexes into the other group (ascending) as indexes into this one.
    pub fn translate(&self, hits: &[u32]) -> Result<Vec<u32>> {
        let (spans, starts) = self.bound()?;
        let mut out = Vec::new();
        if hits.is_empty() {
            return Ok(out);
        }
        for (&(start, size), &mine) in spans.iter().zip(starts) {
            let first = hits.partition_point(|&hit| (hit as usize) < start);
            let last = hits.partition_point(|&hit| (hit as usize) < start.saturating_add(size));
            for &hit in &hits[first..last] {
                out.push(narrow(hit as usize - start + mine)?);
            }
        }
        Ok(out)
    }
}

/// The reader of one directory node.
pub enum Node {
    Text(TextNode),
    Fixed(FixedNode),
    Seq(SeqNode),
    Const(ConstNode),
    Dict(DictNode),
    Part(PartNode),
    Same(SameNode),
}

impl Node {
    /// The reader of a directory node that holds `count` values. `depth` counts the
    /// nodes this one is inside of.
    pub fn read(entry: &Value, count: usize, cursor: &mut Cursor, depth: usize) -> Result<Node> {
        if depth > NODE_DEPTH {
            bad!("column nodes inside each other beyond {} levels", NODE_DEPTH);
        }
        let items = match entry.list() {
            Some(items) if !items.is_empty() => items,
            _ => bad!("unknown column node"),
        };
        let Some(kind) = items[0].text() else {
            bad!("unknown column node");
        };
        Ok(match kind.value() {
            b"t" => {
                let size = size_of(item(items, 1)?)?;
                let start = cursor.take(TEXT, size)?;
                Node::Text(TextNode {
                    count,
                    stream: cursor.stream,
                    start,
                    end: start + size,
                    values: OnceCell::new(),
                    lines: OnceCell::new(),
                })
            }
            b"c" => Node::Const(ConstNode {
                count,
                one: Box::new(Node::read(item(items, 1)?, 1, cursor, depth + 1)?),
                values: OnceCell::new(),
            }),
            b"d" => {
                let size = size_of(item(items, 1)?)?;
                let Some(mode) = items.get(2).and_then(|mode| small(mode, 1)) else {
                    bad!("a dictionary mode that is none");
                };
                let stored = Ints::read(item(items, 3)?, count, cursor)?;
                let distinct = Node::read(item(items, 4)?, size, cursor, depth + 1)?;
                Node::Dict(DictNode {
                    count,
                    size,
                    codes: Codes::Own { mode, stored },
                    distinct: Box::new(distinct),
                    decoded: OnceCell::new(),
                    values: OnceCell::new(),
                })
            }
            b"m" => {
                let base = size_of(item(items, 1)?)?;
                let size = size_of(item(items, 2)?)?;
                let distinct = Node::read(item(items, 3)?, size, cursor, depth + 1)?;
                Node::Dict(DictNode {
                    count,
                    size,
                    codes: Codes::Mapped { base, spans: OnceCell::new() },
                    distinct: Box::new(distinct),
                    decoded: OnceCell::new(),
                    values: OnceCell::new(),
                })
            }
            b"p" => {
                let selector = Ints::read(item(items, 1)?, count, cursor)?;
                let Some(entries) = item(items, 2)?.list() else {
                    bad!("a partition without its parts");
                };
                let mut parts = Vec::with_capacity(entries.len());
                let mut total = 0usize;
                for entry in entries {
                    let pair = match entry.list() {
                        Some(pair) if pair.len() == 2 => pair,
                        _ => bad!("a part that is no pair"),
                    };
                    let part = Node::read(&pair[1], size_of(&pair[0])?, cursor, depth + 1)?;
                    total = total.saturating_add(part.count());
                    parts.push(part);
                }
                if total != count {
                    bad!("parts that do not add up");
                }
                Node::Part(PartNode {
                    count,
                    selector,
                    parts,
                    dealt: OnceCell::new(),
                    values: OnceCell::new(),
                })
            }
            b"h" => Node::Fixed(FixedNode::read(items, count, cursor)?),
            b"n" => Node::Seq(SeqNode::read(items, count, cursor)?),
            b"e" => Node::Same(SameNode {
                count,
                base: size_of(item(items, 1)?)?,
                bound: OnceCell::new(),
                values: OnceCell::new(),
            }),
            _ => bad!("unknown column node"),
        })
    }

    pub fn count(&self) -> usize {
        match self {
            Node::Text(node) => node.count,
            Node::Fixed(node) => node.count,
            Node::Seq(node) => node.count,
            Node::Const(node) => node.count,
            Node::Dict(node) => node.count,
            Node::Part(node) => node.count,
            Node::Same(node) => node.count,
        }
    }

    /// The group this node takes its values from, when it names one.
    pub fn base(&self) -> Option<usize> {
        match self {
            Node::Same(node) => Some(node.base),
            Node::Dict(DictNode { codes: Codes::Mapped { base, .. }, .. }) => Some(*base),
            Node::Seq(node) => node.base,
            _ => None,
        }
    }

    pub fn is_same(&self) -> bool {
        matches!(self, Node::Same(_))
    }

    /// Tell a node that names another group what that group is: `other` is its node
    /// and `spans` where it holds the tables of this one (None for numbers that lean,
    /// which have the same cells). Only a node that stands for a whole group is bound.
    pub fn bind(&self, other: &Node, spans: Option<Vec<(usize, usize)>>) -> Result<()> {
        match (self, spans) {
            (Node::Same(node), Some(spans)) => {
                let mut starts = Vec::with_capacity(spans.len() + 1);
                let mut total = 0usize;
                starts.push(0);
                for &(_, size) in &spans {
                    total = total.saturating_add(size);
                    starts.push(total);
                }
                if total != node.count {
                    bad!("a group repeats {} values, expected {}", total, node.count);
                }
                let _ = node.bound.set((spans, starts));
            }
            (Node::Dict(DictNode { codes: Codes::Mapped { spans: kept, .. }, .. }), Some(spans)) => {
                if !matches!(other, Node::Dict(DictNode { codes: Codes::Own { .. }, .. })) {
                    bad!("a group follows one that is no dictionary");
                }
                let _ = kept.set(spans);
            }
            (Node::Seq(node), None) => {
                match other {
                    Node::Seq(other) if other.count == node.count => node.bound.set(true),
                    _ => bad!("numbers that lean on a group that has none"),
                }
            }
            _ => bad!("a group that names another one in a way it cannot"),
        }
        Ok(())
    }

    /// All values, in order. Kept once they are made.
    pub fn values(&self, chunk: &Chunk) -> Result<Arc<Values>> {
        match self {
            Node::Text(node) => node.values(chunk),
            Node::Fixed(node) => node.values(chunk),
            Node::Seq(node) => node.values(chunk),
            Node::Const(node) => node.values(chunk),
            Node::Dict(node) => node.values(chunk),
            Node::Part(node) => node.values(chunk),
            Node::Same(node) => node.values(chunk),
        }
    }

    /// The values at some indexes, in the order asked.
    pub fn pick(&self, chunk: &Chunk, indices: &[usize]) -> Result<Values> {
        match self {
            Node::Text(node) => node.pick(chunk, indices),
            Node::Fixed(node) => node.pick(chunk, indices),
            Node::Seq(node) => node.pick(chunk, indices),
            Node::Const(node) => node.pick(chunk, indices),
            Node::Dict(node) => node.pick(chunk, indices),
            Node::Part(node) => node.pick(chunk, indices),
            Node::Same(node) => node.pick(chunk, indices),
        }
    }

    /// The indexes (ascending) of the values that hold the needle.
    pub fn find(&self, chunk: &Chunk, needle: &Needle) -> Result<Vec<u32>> {
        match self {
            Node::Text(node) => node.find(chunk, needle),
            Node::Fixed(node) => node.find(chunk, needle),
            Node::Seq(node) => node.find(chunk, needle),
            Node::Const(node) => node.find(chunk, needle),
            Node::Dict(node) => node.find(chunk, needle),
            Node::Part(node) => node.find(chunk, needle),
            Node::Same(_) => bad!("a search in a group that repeats another one"),
        }
    }
}
