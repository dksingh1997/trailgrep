//! The form of one group: what the Python writer chooses in `_pack_group`, with the
//! same steps in the same order, so that the same literals get the same node.
//!
//! A group is its text, one JSON literal per line. It is stored as that text, as one
//! value, as a dictionary, as strings of one shape with their random characters
//! packed, or as numbers; of the forms that are tried, the lightest by what zlib
//! makes of it. A form that does not hold the literals themselves is only taken
//! after the reader of this crate has given exactly the text back from it.

use std::cell::Cell;
use std::collections::hash_map::Entry;
use std::collections::HashMap;

use memchr::{memchr, memchr_iter};

use crate::chunk::Chunk;
use crate::deflate::zlib_size;
use crate::error::{declined, Result};
use crate::ints::zigzag;
use crate::json::parse;
use crate::layout::{spans, Cells};
use crate::nodes::{Cursor, Node};
use crate::search::{hash_bytes, FxBuild};
use crate::spell::{days_of, Form};
use crate::write::Options;

const NONE: u32 = u32::MAX;
const WORD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const MARKS: &[u8; 16] = b"xyzwvu#*?!XYZWVU";

/// What one node adds to a chunk: its directory entry (the text of a JSON list) and
/// its bytes per area. A node that the directory lists inside another one has its
/// bytes after those of that node.
pub struct Pack {
    pub entry: Vec<u8>,
    pub text: Vec<u8>,
    pub aux: Vec<u8>,
    pub side: Vec<u8>,
    /// The first item of the entry: t c d p h n m.
    pub kind: u8,
    /// A dictionary: how many distinct values it has.
    pub distinct: usize,
    /// Numbers that lean on another group: that group.
    pub base: Option<usize>,
    /// How many distinct literals the group it was made for has, when that is known.
    pub group_distinct: Option<usize>,
    weight: Cell<Option<usize>>,
    /// The reader gave the text of the group back from this node.
    checked: bool,
}

impl Pack {
    fn new(kind: u8, entry: Vec<u8>) -> Pack {
        Pack {
            entry,
            text: Vec::new(),
            aux: Vec::new(),
            side: Vec::new(),
            kind,
            distinct: 0,
            base: None,
            group_distinct: None,
            weight: Cell::new(None),
            checked: false,
        }
    }

    /// Take the bytes of a node that the directory lists inside this one.
    fn then(&mut self, child: Pack) {
        self.text.extend_from_slice(&child.text);
        self.aux.extend_from_slice(&child.aux);
        self.side.extend_from_slice(&child.side);
        self.weight.set(None);
    }

    /// About how many bytes this will add to the chunk. Only used to choose between
    /// forms: what compresses is weighed with zlib, the side area counts in full.
    pub fn weight(&self) -> Result<usize> {
        if let Some(known) = self.weight.get() {
            return Ok(known);
        }
        let weight = zlib_size(&[&self.text[..], &self.aux[..]])? + self.side.len();
        self.weight.set(Some(weight));
        Ok(weight)
    }
}

/// The lines of a text (`text.split("\n")`: one line for an empty text).
pub fn split(text: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::with_capacity(text.len() / 16 + 1);
    let mut first = 0;
    for stop in memchr_iter(b'\n', text) {
        out.push(&text[first..stop]);
        first = stop + 1;
    }
    out.push(&text[first..]);
    out
}

fn join(lines: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(lines.iter().map(|line| line.len() + 1).sum());
    for (at, line) in lines.iter().enumerate() {
        if at > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(line);
    }
    out
}

/// Byte strings numbered by first occurrence.
pub struct Numbered<'a> {
    heads: HashMap<u64, u32, FxBuild>,
    next: Vec<u32>,
    pub keys: Vec<&'a [u8]>,
}

impl<'a> Numbered<'a> {
    pub fn new(room: usize) -> Numbered<'a> {
        Numbered {
            heads: HashMap::with_capacity_and_hasher(room, FxBuild::default()),
            next: Vec::new(),
            keys: Vec::new(),
        }
    }

    /// The number of `key`, and whether it is new.
    pub fn number(&mut self, key: &'a [u8]) -> (u32, bool) {
        let fresh = self.keys.len() as u32;
        match self.heads.entry(hash_bytes(key)) {
            Entry::Vacant(slot) => {
                slot.insert(fresh);
            }
            Entry::Occupied(slot) => {
                let mut at = *slot.get();
                loop {
                    if self.keys[at as usize] == key {
                        return (at, false);
                    }
                    if self.next[at as usize] == NONE {
                        break;
                    }
                    at = self.next[at as usize];
                }
                self.next[at as usize] = fresh;
            }
        }
        self.keys.push(key);
        self.next.push(NONE);
        (fresh, true)
    }

    pub fn find(&self, key: &[u8]) -> Option<u32> {
        let mut at = *self.heads.get(&hash_bytes(key))?;
        loop {
            if self.keys[at as usize] == key {
                return Some(at);
            }
            at = self.next[at as usize];
            if at == NONE {
                return None;
            }
        }
    }
}

/// The distinct lines in the order of their first occurrence, and for every line
/// the number of its distinct value.
fn number_lines<'a>(lines: &[&'a [u8]]) -> (Vec<&'a [u8]>, Vec<u32>) {
    let mut numbered = Numbered::new(lines.len().min(1 << 16));
    let codes = lines.iter().map(|line| numbered.number(line).0).collect();
    (numbered.keys, codes)
}

fn push_number(out: &mut Vec<u8>, number: u64) {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    let mut rest = number;
    loop {
        at -= 1;
        digits[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[at..]);
}

/// Non-negative integers as (ints entry, aux bytes): `[0, value]` and no bytes when
/// all are equal, else `[width]` and the numbers as byte planes.
pub fn ints_pack(values: &[u64]) -> Result<(Vec<u8>, Vec<u8>)> {
    let (Some(&high), Some(&low)) = (values.iter().max(), values.iter().min()) else {
        return Err(declined("no integers to write"));
    };
    let mut entry = Vec::with_capacity(24);
    if high == low {
        entry.extend_from_slice(b"[0,");
        push_number(&mut entry, high);
        entry.push(b']');
        return Ok((entry, Vec::new()));
    }
    let width = if high < 1 << 8 { 1 } else if high < 1 << 16 { 2 } else if high < 1 << 32 { 4 }
                else { 8 };
    entry.push(b'[');
    push_number(&mut entry, width as u64);
    entry.push(b']');
    let mut aux = Vec::with_capacity(width * values.len());
    for plane in 0..width {
        let shift = 8 * plane as u32;
        aux.extend(values.iter().map(|value| (value >> shift) as u8));
    }
    Ok((entry, aux))
}

fn pack_text(text: &[u8]) -> Pack {
    let mut entry = Vec::with_capacity(16);
    entry.extend_from_slice(b"[\"t\",");
    push_number(&mut entry, text.len() as u64);
    entry.push(b']');
    let mut pack = Pack::new(b't', entry);
    pack.text.extend_from_slice(text);
    pack
}

fn pack_const(line: &[u8]) -> Pack {
    let one = pack_text(line);
    let mut entry = Vec::with_capacity(one.entry.len() + 8);
    entry.extend_from_slice(b"[\"c\",");
    entry.extend_from_slice(&one.entry);
    entry.push(b']');
    let mut pack = Pack::new(b'c', entry);
    pack.then(one);
    pack
}

// --------------------------------------------------------------------------- numbers

/// The integers of a group whose literals are numbers of one spelling.
pub struct Numbers {
    pub form: Form,
    /// The form as the directory holds it: the text of a JSON list.
    pub entry: Vec<u8>,
    pub values: Vec<i64>,
}

const LIMIT: i128 = 1 << 62;
const DECIMAL_LIMIT: i128 = 1 << 53;

fn digits_at(line: &[u8], start: usize, count: usize) -> Option<i128> {
    let mut number: i128 = 0;
    for &byte in line.get(start..start + count)? {
        if !byte.is_ascii_digit() {
            return None;
        }
        number = number * 10 + (byte - b'0') as i128;
    }
    Some(number)
}

/// How the first literal of a group is spelled when it is a timestamp:
/// `"YYYY-MM-DD<mark>hh:mm:ss[.<digits>]<tail>"`, with one to nine digits and a tail
/// of at most twelve characters that starts with no digit and holds no quote and no
/// backslash. Gives (digits, mark, tail).
///
/// Python reads this with a pattern whose `\d` takes the digits of every script, in
/// the Unicode tables of that Python. Which characters those are is not decided
/// here. Of the characters outside ASCII, a tail may hold letters and what Python
/// keeps of text that is no Unicode (a surrogate), which are digits in no table. A
/// literal with any other character outside ASCII after its seconds is declined:
/// the Python writer then writes the chunk, and reads the literal as it always did.
fn stamp_form(first: &[u8]) -> Result<Option<(usize, u8, &[u8])>> {
    if first.len() < 21 || first[0] != b'"' || first[5] != b'-' || first[8] != b'-'
        || first[14] != b':' || first[17] != b':'
        || !matches!(first[11], b'T' | b't' | b' ') || first[first.len() - 1] != b'"'
    {
        return Ok(None);
    }
    for (start, count) in [(1, 4), (6, 2), (9, 2), (12, 2), (15, 2), (18, 2)] {
        if digits_at(first, start, count).is_none() {
            return Ok(None);
        }
    }
    let rest = &first[20..first.len() - 1];
    if rest.iter().any(|&byte| byte == b'"' || byte == b'\\') {
        return Ok(None);
    }
    if !rest.is_ascii() && !letters_outside_ascii(rest) {
        return Err(declined("a timestamp that is followed by more than letters outside ASCII"));
    }
    // Characters, as Python counts them: a surrogate is one, as it is three bytes here.
    let fits = |tail: &[u8]| tail.iter().filter(|&&byte| byte & 0xc0 != 0x80).count() <= 12;
    let run = match rest.first() {
        None => return Ok(Some((0, first[11], b""))),
        Some(b'.') => rest.iter().skip(1).take_while(|byte| byte.is_ascii_digit()).count(),
        Some(byte) if byte.is_ascii_digit() => return Ok(None),
        Some(_) => 0,
    };
    if (1..=9).contains(&run) && fits(&rest[1 + run..]) {
        return Ok(Some((run, first[11], &rest[1 + run..])));
    }
    // No fraction that is read as one: the point and what follows are the tail.
    Ok(if fits(rest) { Some((0, first[11], rest)) } else { None })
}

/// Is every character outside ASCII in this text a letter or a surrogate? The text
/// is UTF-8 that may hold surrogates, each as three bytes (`json::check_utf8`).
fn letters_outside_ascii(text: &[u8]) -> bool {
    let mut at = 0usize;
    while at < text.len() {
        let first = text[at];
        if first < 0x80 {
            at += 1;
            continue;
        }
        let (more, mut point) = match first {
            0xc2..=0xdf => (1, (first & 0x1f) as u32),
            0xe0..=0xef => (2, (first & 0x0f) as u32),
            0xf0..=0xf4 => (3, (first & 0x07) as u32),
            _ => return false,
        };
        let Some(rest) = text.get(at + 1..at + 1 + more) else {
            return false;
        };
        for &byte in rest {
            if byte & 0xc0 != 0x80 {
                return false;
            }
            point = point << 6 | (byte & 0x3f) as u32;
        }
        let surrogate = (0xd800..=0xdfff).contains(&point);
        if !surrogate && !char::from_u32(point).is_some_and(char::is_alphabetic) {
            return false;
        }
        at += 1 + more;
    }
    true
}

fn stamps(lines: &[&[u8]]) -> Result<Option<Numbers>> {
    let first = lines[0];
    let Some((digits, mark, tail)) = stamp_form(first)? else {
        return Ok(None);
    };
    Ok(stamps_as(lines, digits, mark, tail))
}

/// The integers of timestamps that are all spelled as the first one is.
fn stamps_as(lines: &[&[u8]], digits: usize, mark: u8, tail: &[u8]) -> Option<Numbers> {
    let first = lines[0];
    let scale = 10i128.pow(digits as u32);
    let tail_at = if digits > 0 { 21 + digits } else { 20 };
    let mut values = Vec::with_capacity(lines.len());
    // Timestamps come in runs of one second: the last head read is kept.
    let mut last: Option<(&[u8], i128)> = None;
    for &line in lines {
        if line.len() != first.len() || line[tail_at..] != first[tail_at..] {
            return None;
        }
        let head = &line[..20];
        let seconds = match last {
            Some((known, seconds)) if known == head => seconds,
            _ => {
                if head[0] != b'"' || head[5] != b'-' || head[8] != b'-' || head[11] != mark
                    || head[14] != b':' || head[17] != b':'
                {
                    return None;
                }
                // `%04d` writes the years before year 0 as a sign and three digits.
                let year = if head[1] == b'-' { -digits_at(head, 2, 3)? }
                           else { digits_at(head, 1, 4)? };
                let days = days_of(year as i64, digits_at(head, 6, 2)? as i64,
                                   digits_at(head, 9, 2)? as i64) as i128;
                let seconds = days * 86400 + digits_at(head, 12, 2)? * 3600
                    + digits_at(head, 15, 2)? * 60 + digits_at(head, 18, 2)?;
                last = Some((head, seconds));
                seconds
            }
        };
        let number = if digits > 0 {
            if line[20] != b'.' {
                return None;
            }
            seconds * scale + digits_at(line, 21, digits)?
        } else {
            seconds
        };
        if number <= -LIMIT || number >= LIMIT {
            return None;
        }
        values.push(number as i64);
    }
    let mut entry = Vec::with_capacity(tail.len() + 16);
    entry.extend_from_slice(b"[\"t\",");
    push_number(&mut entry, digits as u64);
    entry.extend_from_slice(b",\"");
    entry.push(mark);
    entry.extend_from_slice(b"\",\"");
    entry.extend_from_slice(tail);
    entry.extend_from_slice(b"\"]");
    Some(Numbers {
        form: Form::Stamp { digits: digits as u32, mark: vec![mark].into(), tail: tail.into() },
        entry,
        values,
    })
}

/// A literal `-?digits`: its sign and its digits.
fn signed(line: &[u8]) -> (bool, &[u8]) {
    match line.first() {
        Some(b'-') => (true, &line[1..]),
        _ => (false, line),
    }
}

fn decimals(lines: &[&[u8]]) -> Option<Numbers> {
    let mut parts = Vec::with_capacity(lines.len());
    let mut digits = 0usize;
    for &line in lines {
        let (negative, body) = signed(line);
        let point = memchr(b'.', body)?;
        let (whole, cut) = (&body[..point], &body[point + 1..]);
        if whole.is_empty() || whole.len() > 18 || cut.is_empty() || cut.len() > 9 {
            return None;
        }
        digits = digits.max(cut.len());
        parts.push((negative, digits_at(whole, 0, whole.len())?, digits_at(cut, 0, cut.len())?,
                    cut.len()));
    }
    let mut values = Vec::with_capacity(lines.len());
    for (negative, whole, cut, size) in parts {
        let number = whole * 10i128.pow(digits as u32) + cut * 10i128.pow((digits - size) as u32);
        let number = if negative { -number } else { number };
        if number <= -DECIMAL_LIMIT || number >= DECIMAL_LIMIT {
            return None;
        }
        values.push(number as i64);
    }
    let mut entry = Vec::with_capacity(12);
    entry.extend_from_slice(b"[\"f\",");
    push_number(&mut entry, digits as u64);
    entry.push(b']');
    Some(Numbers { form: Form::Decimal(digits as u32), entry, values })
}

fn wholes(lines: &[&[u8]]) -> Option<Numbers> {
    let mut values = Vec::with_capacity(lines.len());
    for &line in lines {
        let (negative, body) = signed(line);
        if body.is_empty() || body.len() > 19 {
            return None;
        }
        let number = digits_at(body, 0, body.len())?;
        let number = if negative { -number } else { number };
        if number <= -LIMIT || number >= LIMIT {
            return None;
        }
        values.push(number as i64);
    }
    Some(Numbers { form: Form::Whole, entry: b"[\"i\"]".to_vec(), values })
}

/// The form and the integers when every literal is a whole number, a short decimal
/// or a timestamp of one spelling. What is read here is only a guess: the caller
/// checks that the integers spell the same literals. This reads less than Python's
/// `int` does (no spaces, no signs after the first, ASCII digits only): what it
/// leaves out are literals that the integers would not spell.
///
/// Declined: timestamps that Python may read in another way (`stamp_form`).
fn read_numbers(lines: &[&[u8]]) -> Result<Option<Numbers>> {
    let Some(&first) = lines.first() else {
        return Ok(None);
    };
    if first.first() == Some(&b'"') {
        stamps(lines)
    } else if first.contains(&b'.') {
        Ok(decimals(lines))
    } else {
        Ok(wholes(lines))
    }
}

fn number_entry(form: &[u8], how: u8, ints: &[u8]) -> Vec<u8> {
    let mut entry = Vec::with_capacity(form.len() + ints.len() + 12);
    entry.extend_from_slice(b"[\"n\",");
    entry.extend_from_slice(form);
    entry.extend_from_slice(&[b',', b'0' + how, b',']);
    entry.extend_from_slice(ints);
    entry
}

/// A number node: the integers as they are or as differences, whichever is lighter.
fn pack_seq(numbers: &Numbers) -> Result<Pack> {
    let as_they_are: Vec<u64> = numbers.values.iter().map(|&value| zigzag(value)).collect();
    let mut before = 0i64;
    let differences: Vec<u64> = numbers.values.iter().map(|&value| {
        let step = zigzag(value.wrapping_sub(before));
        before = value;
        step
    }).collect();
    let mut made = Vec::with_capacity(2);
    for (how, values) in [(0u8, as_they_are), (1u8, differences)] {
        let (ints, aux) = ints_pack(&values)?;
        let mut entry = number_entry(&numbers.entry, how, &ints);
        entry.push(b']');
        let mut pack = Pack::new(b'n', entry);
        pack.aux = aux;
        made.push(pack);
    }
    let steps = made.pop().expect("two packs");
    let plain = made.pop().expect("two packs");
    Ok(if steps.weight()? < plain.weight()? { steps } else { plain })
}

// --------------------------------------------------------------------------- reading back

fn read_back(pack: &Pack, count: usize, text: &[u8]) -> Result<bool> {
    let entry = parse(&pack.entry)?;
    let mut main = Vec::with_capacity(pack.aux.len() + pack.text.len());
    main.extend_from_slice(&pack.aux);
    main.extend_from_slice(&pack.text);
    let chunk = Chunk::of_areas(main, pack.aux.len(), &pack.side);
    let mut cursor = Cursor::new(0, [pack.text.len(), pack.aux.len(), pack.side.len()],
                                 [0, 0, 0]);
    let node = Node::read(&entry, count, &mut cursor, 0)?;
    cursor.finish()?;
    let values = node.values(&chunk)?;
    if values.len() != count {
        return Ok(false);
    }
    let mut first = 0usize;
    let mut at = 0usize;
    for stop in memchr_iter(b'\n', text).chain(std::iter::once(text.len())) {
        if at >= count || values.at(at) != &text[first..stop] {
            return Ok(false);
        }
        at += 1;
        first = stop + 1;
    }
    Ok(at == count)
}

/// Does the reader give the literals `text` back from what was packed?
fn reads_back(pack: &mut Pack, count: usize, text: &[u8]) -> bool {
    if !pack.checked {
        pack.checked = read_back(pack, count, text).unwrap_or(false);
    }
    pack.checked
}

// --------------------------------------------------------------------------- strings of one shape

/// Do the distinct characters at one position of `rows` strings look like a uniform
/// choice from an alphabet of that size?
fn random(kinds: usize, alphabet: f64, rows: usize, o: &Options) -> bool {
    kinds as f64 >= o.random_share * alphabet * (1.0 - (1.0 - 1.0 / alphabet).powf(rows as f64))
}

fn word_index(byte: u8) -> u8 {
    match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'-' => 62,
        _ => 63,
    }
}

fn hex_value(byte: u8) -> u8 {
    if byte.is_ascii_digit() { byte - b'0' } else { byte - b'a' + 10 }
}

/// The node for strings of one shape (the literal with a NUL for every character
/// that is taken for random), or None when its random positions carry too few bits.
fn pack_shape(shape: &[u8], members: &[&[u8]], o: &Options) -> Option<Pack> {
    let (width, rows) = (shape.len(), members.len());
    // The mask: a character as it is, or 0, 1, 2 (as 0x80 and up) for a position
    // whose characters are kept as hex digits, as 6-bit characters, as bytes.
    let mut mask: Vec<u8> = Vec::with_capacity(width);
    let mut planes: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut counts = [0usize; 3];
    let mut plane: Vec<u8> = Vec::with_capacity(rows);
    for at in 1..width - 1 {
        if shape[at] != 0 {
            mask.push(shape[at]);
            continue;
        }
        plane.clear();
        plane.extend(members.iter().map(|member| member[at]));
        let mut seen = [false; 256];
        let mut kinds = 0usize;
        let mut hex = true;
        for &byte in &plane {
            if !seen[byte as usize] {
                seen[byte as usize] = true;
                kinds += 1;
                hex &= byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
            }
        }
        if kinds == 1 {
            mask.push(plane[0]);
            continue;
        }
        let kind = if hex {
            if random(kinds, 16.0, rows, o) { 0 } else { 2 }
        } else if random(kinds, 64.0, rows, o) {
            1
        } else {
            2
        };
        mask.push(0x80 + kind as u8);
        planes[kind].extend_from_slice(&plane);
        counts[kind] += 1;
    }
    let marks: Vec<u8> = MARKS.iter().copied().filter(|mark| !mask.contains(mark)).take(3)
        .collect();
    if 4 * counts[0] + 6 * counts[1] < o.fixed_bits || marks.len() < 3 {
        return None;
    }
    let (digits, letters) = (&planes[0], &planes[1]);
    let mut side = Vec::with_capacity(digits.len() / 2 + letters.len() / 4 * 3 + 4);
    for pair in digits.chunks(2) {
        side.push(hex_value(pair[0]) << 4 | pair.get(1).map_or(0, |&low| hex_value(low)));
    }
    for four in letters.chunks(4) {
        let mut bits = 0u32;
        for at in 0..4 {
            bits = bits << 6 | four.get(at).map_or(0, |&letter| word_index(letter)) as u32;
        }
        side.extend_from_slice(&[(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
    }
    let mut entry = Vec::with_capacity(mask.len() + 16);
    entry.extend_from_slice(b"[\"h\",\"");
    entry.extend_from_slice(&marks);
    entry.extend_from_slice(b"\",\"");
    entry.extend(mask.iter().map(|&item| if item >= 0x80 { marks[(item - 0x80) as usize] }
                                         else { item }));
    entry.extend_from_slice(b"\"]");
    let mut pack = Pack::new(b'h', entry);
    pack.aux = std::mem::take(&mut planes[2]);
    pack.side = side;
    Some(pack)
}

/// The shapes of some lines: for every line the number of its shape, and for every
/// shape its bytes and how many lines have it. Shapes are numbered by first
/// occurrence.
struct Shapes {
    of_line: Vec<u32>,
    rows: Vec<usize>,
    bytes: Vec<u8>,
    ends: Vec<usize>,
}

impl Shapes {
    fn shape(&self, number: usize) -> &[u8] {
        let start = if number == 0 { 0 } else { self.ends[number - 1] };
        &self.bytes[start..self.ends[number]]
    }

    fn read(lines: &[&[u8]], wide: bool) -> Shapes {
        let mut table = [0u8; 256];
        for (byte, slot) in table.iter_mut().enumerate() {
            *slot = byte as u8;
        }
        for &byte in &WORD[..if wide { 64 } else { 62 }] {
            table[byte as usize] = 0;
        }
        let mut shapes = Shapes {
            of_line: Vec::with_capacity(lines.len()),
            rows: Vec::new(),
            bytes: Vec::new(),
            ends: Vec::new(),
        };
        let mut heads: HashMap<u64, u32, FxBuild> = HashMap::default();
        let mut next: Vec<u32> = Vec::new();
        let mut scratch: Vec<u8> = Vec::new();
        for &line in lines {
            scratch.clear();
            scratch.extend(line.iter().map(|&byte| table[byte as usize]));
            let fresh = shapes.rows.len() as u32;
            let mut found = NONE;
            match heads.entry(hash_bytes(&scratch)) {
                Entry::Vacant(slot) => {
                    slot.insert(fresh);
                }
                Entry::Occupied(slot) => {
                    let mut at = *slot.get();
                    loop {
                        if shapes.shape(at as usize) == &scratch[..] {
                            found = at;
                            break;
                        }
                        if next[at as usize] == NONE {
                            next[at as usize] = fresh;
                            break;
                        }
                        at = next[at as usize];
                    }
                }
            }
            if found == NONE {
                found = fresh;
                shapes.bytes.extend_from_slice(&scratch);
                shapes.ends.push(shapes.bytes.len());
                shapes.rows.push(0);
                next.push(NONE);
            }
            shapes.rows[found as usize] += 1;
            shapes.of_line.push(found);
        }
        shapes
    }
}

/// Strings with random characters (hashes, UUIDs, tokens, ids with a prefix) with
/// those characters packed. Values are sorted by shape: the literal with a NUL for
/// every letter and digit, or, when `wide`, for `-` and `_` as well. Each frequent
/// shape gets a node; the other values are tried with the wide shapes and else stay
/// text. None when no shape qualifies.
fn pack_fixed(lines: &[&[u8]], wide: bool, o: &Options) -> Result<Option<Pack>> {
    if lines.len() < o.fixed_rows {
        return Ok(None);
    }
    let shapes = Shapes::read(lines, wide);
    // The most common shapes first; of two that are as common, the one seen first.
    let mut order: Vec<usize> = (0..shapes.rows.len()).collect();
    order.sort_by(|&one, &other| shapes.rows[other].cmp(&shapes.rows[one]));
    let mut number: Vec<u32> = vec![NONE; shapes.rows.len()];
    let mut packs: Vec<(usize, Pack)> = Vec::new();
    for &at in order.iter().take(o.fixed_shapes) {
        let rows = shapes.rows[at];
        if rows < o.fixed_rows {
            break;
        }
        let shape = shapes.shape(at);
        if shape.len() < 4 || shape[0] != b'"' || !shape.is_ascii()
            || shape.iter().filter(|&&byte| byte == b'"').count() != 2 || shape.contains(&b'\\')
        {
            continue;
        }
        let members: Vec<&[u8]> = lines.iter().zip(&shapes.of_line)
            .filter(|(_, &own)| own as usize == at).map(|(&line, _)| line).collect();
        if let Some(pack) = pack_shape(shape, &members, o) {
            number[at] = packs.len() as u32;
            packs.push((rows, pack));
        }
    }
    if packs.is_empty() {
        return if wide { Ok(None) } else { pack_fixed(lines, true, o) };
    }
    let others = packs.len() as u64;
    if lines.len() == packs[0].0 {
        return Ok(Some(packs.remove(0).1));
    }
    let rest: Vec<&[u8]> = lines.iter().zip(&shapes.of_line)
        .filter(|(_, &own)| number[own as usize] == NONE).map(|(&line, _)| line).collect();
    if !rest.is_empty() {
        let part = match if wide { None } else { pack_fixed(&rest, true, o)? } {
            Some(part) => part,
            None => pack_text(&join(&rest)),
        };
        packs.push((rest.len(), part));
    }
    let selector: Vec<u64> = shapes.of_line.iter()
        .map(|&own| if number[own as usize] == NONE { others } else { number[own as usize] as u64 })
        .collect();
    let (ints, aux) = ints_pack(&selector)?;
    let mut entry = Vec::with_capacity(64);
    entry.extend_from_slice(b"[\"p\",");
    entry.extend_from_slice(&ints);
    entry.extend_from_slice(b",[");
    for (at, (rows, part)) in packs.iter().enumerate() {
        if at > 0 {
            entry.push(b',');
        }
        entry.push(b'[');
        push_number(&mut entry, *rows as u64);
        entry.push(b',');
        entry.extend_from_slice(&part.entry);
        entry.push(b']');
    }
    entry.extend_from_slice(b"]]");
    let mut pack = Pack::new(b'p', entry);
    pack.aux = aux;
    for (_, part) in packs {
        pack.then(part);
    }
    Ok(Some(pack))
}

// --------------------------------------------------------------------------- one group

/// What is known of the number form of some lines before `pack_plain` is asked.
enum Guess {
    /// Nothing yet: `pack_plain` reads the numbers itself.
    Open,
    /// The numbers were read, and this is their node if it reads back.
    Known(Option<Pack>),
}

/// Values one by one: as numbers or with random characters packed where that is
/// lighter, as text otherwise.
fn pack_plain(lines: &[&[u8]], text: &[u8], guess: Guess, o: &Options) -> Result<Pack> {
    let mut best = match pack_fixed(lines, false, o)? {
        Some(pack) => pack,
        None => pack_text(text),
    };
    let other = match guess {
        Guess::Known(pack) => pack,
        Guess::Open => match read_numbers(lines)? {
            Some(numbers) => Some(pack_seq(&numbers)?),
            None => None,
        },
    };
    if let Some(mut other) = other {
        if other.weight()? < best.weight()? && reads_back(&mut other, lines.len(), text) {
            best = other;
        }
    }
    Ok(best)
}

/// A dictionary node; of the two ways to write the codes, the lighter one. With
/// `plain` the distinct values are kept as text without looking for a lighter form.
fn pack_dict(distinct: &[&[u8]], codes: &[u32], try_steps: bool, plain: bool, o: &Options)
             -> Result<Pack> {
    let numbers: Vec<u64> = codes.iter().map(|&code| code as u64).collect();
    let (mut ints, mut aux) = ints_pack(&numbers)?;
    let mut mode = b'0';
    if try_steps {
        let mut last: Vec<u32> = vec![NONE; distinct.len()];
        let steps: Vec<u64> = codes.iter().enumerate().map(|(at, &code)| {
            let before = std::mem::replace(&mut last[code as usize], at as u32);
            if before == NONE { 0 } else { (at as u32 - before) as u64 }
        }).collect();
        let (other_ints, other) = ints_pack(&steps)?;
        if zlib_size(&[&other[..]])? < zlib_size(&[&aux[..]])? {
            mode = b'1';
            ints = other_ints;
            aux = other;
        }
    }
    let text = join(distinct);
    let inner = if plain { pack_text(&text) } else { pack_plain(distinct, &text, Guess::Open, o)? };
    let mut entry = Vec::with_capacity(inner.entry.len() + ints.len() + 32);
    entry.extend_from_slice(b"[\"d\",");
    push_number(&mut entry, distinct.len() as u64);
    entry.extend_from_slice(&[b',', mode, b',']);
    entry.extend_from_slice(&ints);
    entry.push(b',');
    entry.extend_from_slice(&inner.entry);
    entry.push(b']');
    let mut pack = Pack::new(b'd', entry);
    pack.distinct = distinct.len();
    pack.aux = aux;
    pack.then(inner);
    Ok(pack)
}

/// A group of `count` literals in the lightest form that reads back exactly, and
/// its integers when it has a number form that reads back.
pub fn pack_group(text: &[u8], count: usize, o: &Options) -> Result<(Pack, Option<Numbers>)> {
    if count == 0 {
        return Ok((pack_text(b""), None));
    }
    let lines = split(text);
    let (distinct, codes) = number_lines(&lines);
    if distinct.len() == 1 {
        let mut pack = pack_const(distinct[0]);
        pack.group_distinct = Some(1);
        return Ok((pack, None));
    }
    let mut numbers = read_numbers(&lines)?;
    let mut seq = None;
    if let Some(found) = &numbers {
        let mut pack = pack_seq(found)?;
        if !reads_back(&mut pack, count, text) {
            numbers = None;
        } else if matches!(found.form, Form::Stamp { .. }) {
            // Timestamps: other groups may lean on them.
            pack.group_distinct = Some(distinct.len());
            return Ok((pack, numbers));
        } else {
            seq = Some(pack);
        }
    }
    let mut pack;
    if distinct.len() < o.small_dict && distinct.len() * 4 <= count {
        pack = pack_dict(&distinct, &codes, false, false, o)?;
    } else {
        pack = pack_plain(&lines, text, Guess::Known(seq), o)?;
        if distinct.len() < count {
            let other = pack_dict(&distinct, &codes, true, false, o)?;
            if other.weight()? < pack.weight()? {
                pack = other;
            }
        }
    }
    if pack.kind != b't' && !reads_back(&mut pack, count, text) {
        pack = pack_text(text);
    }
    pack.group_distinct = Some(distinct.len());
    Ok((pack, numbers))
}

/// A group of `count` literals in a form that costs next to nothing to find: one
/// value, a small dictionary, or text. These hold the literals themselves.
pub fn pack_quick(text: &[u8], count: usize, o: &Options) -> Result<Pack> {
    if count == 0 {
        return Ok(pack_text(text));
    }
    let lines = split(text);
    let (distinct, codes) = number_lines(&lines);
    if distinct.len() == 1 {
        return Ok(pack_const(distinct[0]));
    }
    if distinct.len() < o.small_dict && distinct.len() * 4 <= count {
        return pack_dict(&distinct, &codes, false, true, o);
    }
    Ok(pack_text(text))
}

// --------------------------------------------------------------------------- across groups

fn decimal_digits(value: i64) -> u32 {
    let mut rest = value.unsigned_abs();
    let mut digits = 1;
    while rest >= 10 {
        rest /= 10;
        digits += 1;
    }
    digits
}

/// (divisor, differences) to write `numbers` as `there` divided by a power of ten
/// plus a small difference, or None when `there` is the coarser of the two.
fn lean(numbers: &[i64], there: &[i64]) -> Option<(i64, Vec<u64>)> {
    let (own, other) = (*numbers.first()?, *there.first()?);
    let digits = decimal_digits(other).checked_sub(decimal_digits(own))?;
    let divisor = 10i64.checked_pow(digits)?;
    let mut steps = Vec::with_capacity(numbers.len());
    for (&own, &other) in numbers.iter().zip(there) {
        let step = own as i128 - other.div_euclid(divisor) as i128;
        if step <= -LIMIT || step >= LIMIT {
            return None;
        }
        steps.push(zigzag(step as i64));
    }
    Some((divisor, steps))
}

/// Rewrite number groups as differences to another number group where that is
/// lighter: a timestamp that is given twice, in two spellings, is then stored once.
/// A group leans only on a finer one, or on an earlier one of the same scale, so
/// that no two lean on each other.
pub fn lean_on(packs: &mut [Option<Pack>], numbers: &[Option<Numbers>], cells: &[Cells])
               -> Result<()> {
    for number in 0..numbers.len() {
        let Some(own) = &numbers[number] else {
            continue;
        };
        if packs[number].is_none() {
            continue;
        }
        let mut best: Option<Pack> = None;
        for other in 0..numbers.len() {
            let (Some(theirs), Some(there)) = (&numbers[other], &packs[other]) else {
                continue;
            };
            if other == number || there.kind != b'n' || cells[other].starts != cells[number].starts
                || cells[other].tables != cells[number].tables
                || cells[other].count != cells[number].count
            {
                continue;
            }
            let Some((divisor, steps)) = lean(&own.values, &theirs.values) else {
                continue;
            };
            if divisor == 1 && other > number {
                continue;
            }
            let (ints, aux) = ints_pack(&steps)?;
            let mut entry = number_entry(&own.entry, 2, &ints);
            entry.push(b',');
            push_number(&mut entry, other as u64);
            entry.push(b',');
            push_number(&mut entry, divisor as u64);
            entry.push(b']');
            let mut leaning = Pack::new(b'n', entry);
            leaning.base = Some(other);
            leaning.aux = aux;
            let lighter = match &best {
                Some(best) => leaning.weight()? < best.weight()?,
                None => true,
            };
            if lighter {
                best = Some(leaning);
            }
        }
        if let (Some(best), Some(pack)) = (best, &packs[number]) {
            if best.weight()? < pack.weight()? {
                packs[number] = Some(best);
            }
        }
    }
    Ok(())
}

/// The values in the spans, numbered by first occurrence: a number per value, and
/// how many distinct values there are.
fn first_codes(values: &[&[u8]], held: &[(usize, usize)]) -> (Vec<u32>, usize) {
    let mut numbered = Numbered::new(1 << 10);
    let mut codes = Vec::new();
    for &(start, size) in held {
        codes.extend(values[start..start + size].iter().map(|value| numbered.number(value).0));
    }
    (codes, numbered.keys.len())
}

/// The line that goes with each of the `size` codes when equal codes always have
/// equal lines, else None.
fn follows<'a>(codes: &[u32], size: usize, lines: &[&'a [u8]], o: &Options)
               -> Option<Vec<&'a [u8]>> {
    if codes.len() != lines.len() {
        return None;
    }
    let mut found: Vec<Option<&'a [u8]>> = vec![None; size];
    // First on a few values: most groups do not follow, and say so at once.
    for probe in [o.probe.min(codes.len()), codes.len()] {
        for (&code, &line) in codes[..probe].iter().zip(lines) {
            match found[code as usize] {
                Some(known) if known != line => return None,
                Some(_) => {}
                None => found[code as usize] = Some(line),
            }
        }
    }
    found.into_iter().collect()
}

/// Rewrite groups as maps of a dictionary group where that is lighter: a field that
/// is derived from another one, or that repeats whenever a request id does, is then
/// stored once per distinct value of that one. A group is tried on the dictionary
/// groups from the one with the fewest distinct values up and takes the first it
/// follows from. Maps are not chained, and groups that lean stay as they are.
pub fn map_on(packs: &mut [Option<Pack>], cells: &[Cells], texts: &[&[u8]], o: &Options)
              -> Result<()> {
    let groups = packs.len();
    let mut lines_of: Vec<Option<Vec<&[u8]>>> = (0..groups).map(|_| None).collect();
    // Groups that others need as they are.
    let mut fixed = vec![false; groups];
    for pack in packs.iter().flatten() {
        if let (b'n', Some(base)) = (pack.kind, pack.base) {
            fixed[base] = true;
        }
    }
    let mut bases: Vec<usize> = (0..groups)
        .filter(|&number| packs[number].as_ref().map_or(false, |pack| pack.kind == b'd'))
        .collect();
    bases.sort_by_key(|&number| packs[number].as_ref().map_or(0, |pack| pack.distinct));
    let mut coded: HashMap<(usize, Vec<(usize, usize)>), (Vec<u32>, usize)> = HashMap::new();
    let mut mapped = vec![false; groups];
    for number in 0..groups {
        let Some(pack) = &packs[number] else {
            continue;
        };
        if fixed[number] || cells[number].count == 0 || pack.kind == b'c'
            || (pack.kind == b'n' && pack.base.is_some())
        {
            continue;
        }
        if lines_of[number].is_none() {
            lines_of[number] = Some(split(texts[number]));
        }
        let size_of_own = lines_of[number].as_ref().map_or(0, Vec::len);
        let distinct = if pack.kind == b'd' {
            pack.distinct
        } else if let Some(known) = pack.group_distinct {
            known
        } else {
            number_lines(lines_of[number].as_ref().expect("the lines were made")).0.len()
        };
        if distinct == size_of_own {
            continue;
        }
        for &base in &bases {
            if base == number || mapped[base]
                || packs[base].as_ref().map_or(0, |pack| pack.distinct) < distinct
            {
                continue;
            }
            let Some(held) = spans(&cells[base], &cells[number]) else {
                continue;
            };
            if lines_of[base].is_none() {
                lines_of[base] = Some(split(texts[base]));
            }
            let key = (base, held);
            if !coded.contains_key(&key) {
                let theirs = lines_of[base].as_ref().expect("the lines were made");
                let made = first_codes(theirs, &key.1);
                coded.insert(key.clone(), made);
            }
            let (codes, size) = &coded[&key];
            let own = lines_of[number].as_ref().expect("the lines were made");
            let found = if distinct <= *size && *size < own.len() {
                follows(codes, *size, own, o)
            } else {
                None
            };
            let Some(found) = found else {
                continue;
            };
            let (inner, _) = pack_group(&join(&found), *size, o)?;
            let mut entry = Vec::with_capacity(inner.entry.len() + 32);
            entry.extend_from_slice(b"[\"m\",");
            push_number(&mut entry, base as u64);
            entry.push(b',');
            push_number(&mut entry, *size as u64);
            entry.push(b',');
            entry.extend_from_slice(&inner.entry);
            entry.push(b']');
            let mut other = Pack::new(b'm', entry);
            other.then(inner);
            if other.weight()? < packs[number].as_ref().map_or(Ok(0), Pack::weight)? {
                packs[number] = Some(other);
                mapped[number] = true;
                fixed[base] = true;
            }
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> Options {
        Options::default()
    }

    fn entry(pack: &Pack) -> String {
        String::from_utf8(pack.entry.clone()).unwrap()
    }

    fn group(lines: &[&str]) -> (Pack, Option<Numbers>) {
        let text = lines.join("\n");
        pack_group(text.as_bytes(), lines.len(), &options()).unwrap()
    }

    #[test]
    fn integers_are_packed_as_python_packs_them() {
        assert_eq!(ints_pack(&[7, 7, 7]).unwrap(), (b"[0,7]".to_vec(), vec![]));
        assert_eq!(ints_pack(&[1, 2, 255]).unwrap(), (b"[1]".to_vec(), vec![1, 2, 255]));
        assert_eq!(ints_pack(&[1, 256]).unwrap(), (b"[2]".to_vec(), vec![1, 0, 0, 1]));
        assert_eq!(ints_pack(&[1, 1 << 16]).unwrap().0, b"[4]".to_vec());
        assert_eq!(ints_pack(&[1, 1 << 32]).unwrap().0, b"[8]".to_vec());
        assert_eq!(ints_pack(&[0, u64::MAX]).unwrap().1.len(), 16);
        assert!(ints_pack(&[]).is_err());
    }

    #[test]
    fn a_group_of_nothing_or_of_one_value() {
        let (pack, numbers) = pack_group(b"", 0, &options()).unwrap();
        assert_eq!((entry(&pack), pack.text.len()), ("[\"t\",0]".to_string(), 0));
        assert!(numbers.is_none());
        let (pack, _) = group(&["\"same\"", "\"same\"", "\"same\""]);
        assert_eq!(entry(&pack), "[\"c\",[\"t\",6]]");
        assert_eq!(pack.text, b"\"same\"");
    }

    #[test]
    fn a_few_values_many_times_are_a_dictionary() {
        let lines: Vec<&str> = (0..40).map(|at| if at % 3 == 0 { "\"get\"" } else { "\"put\"" })
            .collect();
        let (pack, _) = group(&lines);
        assert_eq!(entry(&pack), "[\"d\",2,0,[1],[\"t\",11]]");
        assert_eq!(pack.text, b"\"get\"\n\"put\"");
        assert_eq!(pack.aux.len(), 40);
        assert_eq!(&pack.aux[..4], &[0, 1, 1, 0]);
    }

    #[test]
    fn numbers_are_read_in_their_three_spellings() {
        let read_numbers = |lines: &[&[u8]]| read_numbers(lines).unwrap();
        let whole = read_numbers(&[b"12", b"-7", b"0"]).unwrap();
        assert_eq!((whole.entry, whole.values), (b"[\"i\"]".to_vec(), vec![12, -7, 0]));
        let decimal = read_numbers(&[b"1.5", b"-0.25", b"10.0"]).unwrap();
        assert_eq!((decimal.entry, decimal.values), (b"[\"f\",2]".to_vec(), vec![150, -25, 1000]));
        let stamp = read_numbers(&[b"\"2026-12-20T10:00:00.250Z\"", b"\"1969-12-31T23:59:59.500Z\""])
            .unwrap();
        assert_eq!(stamp.entry, b"[\"t\",3,\"T\",\"Z\"]".to_vec());
        assert_eq!(stamp.values, vec![1_797_760_800_250, -500]);
        let plain = read_numbers(&[b"\"2026-12-20 10:00:00\""]).unwrap();
        assert_eq!((plain.entry, plain.values), (b"[\"t\",0,\" \",\"\"]".to_vec(), vec![1_797_760_800]));
        // More than nine digits after the point are no fraction: a tail, like any other.
        let long = read_numbers(&[b"\"2026-12-20T10:00:00.1234567890\""]).unwrap();
        assert_eq!(long.entry, b"[\"t\",0,\"T\",\".1234567890\"]".to_vec());
        // A tail may hold letters outside ASCII, and surrogates: three bytes each
        // here, one character each where Python counts the twelve of a tail.
        let tail = read_numbers(&["\"2026-12-20T10:00:00.5\u{e9}t\u{e9}\"".as_bytes()]).unwrap();
        assert_eq!(tail.entry, "[\"t\",1,\"T\",\"\u{e9}t\u{e9}\"]".as_bytes().to_vec());
        let lone = read_numbers(&[b"\"2025-01-01T00:00:07\xed\xa0\x80\"",
                                  b"\"2025-01-01T00:00:09\xed\xa0\x80\""]).unwrap();
        assert_eq!(lone.entry, b"[\"t\",0,\"T\",\"\xed\xa0\x80\"]".to_vec());
        assert_eq!(lone.values, vec![1_735_689_607, 1_735_689_609]);
        let twelve = b"\"2025-01-01T00:00:07\xed\xa0\x80\xed\xb0\x80abcdefghij\"";
        assert!(read_numbers(&[twelve]).is_some());
        let thirteen = b"\"2025-01-01T00:00:07\xed\xa0\x80\xed\xb0\x80abcdefghijk\"";
        assert!(read_numbers(&[thirteen]).is_none());
        let point = read_numbers(&[b"\"2026-12-20T10:00:00.Z\""]).unwrap();
        assert_eq!(point.entry, b"[\"t\",0,\"T\",\".Z\"]".to_vec());
        for bad in [&[&b"1"[..], b"x"][..], &[b"1.5", b"2"], &[b"1e5"], &[b"true"], &[b"\"text\""],
                    &[b"\"2026-12-20T10:00:00Z\"", b"\"2026-12-20T10:00:00+\""],
                    &[b"4611686018427387904"], &[b"9007199254740992.5"], &[b"1.0123456789"],
                    &[b"-"], &[b"1.", b"2.5"],
                    &[b"\"2026-12-20T10:00:00.5 and thirteen\""], &[b"\"2026-12-20T10:00:007\""],
                    &[b"\"2026-12-20T10:00:00\\n\""]] {
            assert!(read_numbers(bad).is_none(), "{:?}", bad);
        }
    }

    #[test]
    fn a_timestamp_followed_by_more_than_letters_outside_ascii_is_left_to_python() {
        // Which characters are digits for Python's pattern is in the tables of that
        // Python: a numeral, a sign or a space outside ASCII is not judged here.
        for tail in ["\u{663}", " \u{663}", ".5\u{663}", "\u{b2}", "\u{a0}UTC", "\u{2192}",
                     "\u{ff08}JST\u{ff09}", "\u{1d7ce}"] {
            let line = format!("\"2026-12-20T10:00:05{}\"", tail);
            match super::read_numbers(&[line.as_bytes(), line.as_bytes()]) {
                Err(crate::error::Fail::Declined(text)) => assert!(text.contains("outside ASCII")),
                _ => panic!("{} was read", line),
            }
            let lines = format!("{}\n{}\n\"2026-12-20T10:00:06{}\"", line, line, tail);
            assert!(pack_group(lines.as_bytes(), 3, &Options::default()).is_err(), "{}", line);
        }
        // Letters are, and so is whatever is no timestamp to begin with.
        for line in ["\"2026-12-20T10:00:05 \u{5348}\u{524d}\"", "\"2026-12-20T10:00:05\u{2167}\""] {
            assert!(super::read_numbers(&[line.as_bytes()]).unwrap().is_some(), "{}", line);
        }
        for line in ["\"\u{663} 2026-12-20T10:00:05\"", "\"2026-12-20 \u{663}\"", "\"\u{2192}\""] {
            assert!(super::read_numbers(&[line.as_bytes()]).unwrap().is_none(), "{}", line);
        }
    }

    #[test]
    fn numbers_that_do_not_spell_their_literals_stay_text() {
        // 1.50 is no literal that a float is written as; 007 is no whole number.
        let (pack, numbers) = group(&["1.50", "2.25", "3.75", "4.5"]);
        assert_eq!((pack.kind, numbers.is_none()), (b't', true));
        let (pack, numbers) = group(&["007", "008", "009", "010"]);
        assert_eq!((pack.kind, numbers.is_none()), (b't', true));
        let (pack, numbers) = group(&["\"2026-02-30T10:00:00Z\"", "\"2026-02-28T10:00:00Z\""]);
        assert_eq!((pack.kind, numbers.is_none()), (b't', true));
    }

    #[test]
    fn timestamps_are_numbers_and_are_given_back() {
        let lines: Vec<String> = (0..50)
            .map(|at| format!("\"2026-12-20T10:{:02}:{:02}.{:03}Z\"", at / 7, at, at * 13 % 1000))
            .collect();
        let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();
        let (pack, numbers) = group(&borrowed);
        assert_eq!(pack.kind, b'n');
        assert!(entry(&pack).starts_with("[\"n\",[\"t\",3,\"T\",\"Z\"],"));
        assert_eq!(numbers.unwrap().values.len(), 50);
        assert!(pack.text.is_empty());
    }

    #[test]
    fn random_strings_of_one_shape_are_packed() {
        let lines: Vec<String> = (0..64u64)
            .map(|at| {
                let stirred = at.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (at << 17);
                format!("\"req-{:016x}\"", stirred)
            })
            .collect();
        let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();
        let (pack, _) = group(&borrowed);
        assert_eq!(pack.kind, b'h');
        assert!(entry(&pack).starts_with("[\"h\",\"xyz\",\"req-"));
        // Sixteen hex digits a string, two to a byte.
        assert!(pack.side.len() <= 64 * 8 && pack.side.len() >= 64 * 6);
    }

    #[test]
    fn a_group_leans_on_a_finer_one() {
        assert_eq!(lean(&[10, 20], &[1005, 2007]), Some((100, vec![0, 0])));
        assert_eq!(lean(&[1005, 2007], &[10, 20]), None);
        assert_eq!(lean(&[-11], &[-1005]).unwrap().0, 100);
        assert_eq!(decimal_digits(0), 1);
        assert_eq!(decimal_digits(-999), 3);
        assert_eq!(decimal_digits(1000), 4);
    }

    #[test]
    fn lines_follow_codes_or_do_not() {
        let o = options();
        let lines: Vec<&[u8]> = vec![b"a", b"b", b"a", b"c"];
        assert_eq!(follows(&[0, 1, 0, 2], 3, &lines, &o).unwrap(),
                   vec![&b"a"[..], b"b", b"c"]);
        assert!(follows(&[0, 1, 1, 2], 3, &lines, &o).is_none());
        assert!(follows(&[0, 1, 0], 3, &lines, &o).is_none());
        let (codes, size) = first_codes(&lines, &[(2, 2), (0, 1)]);
        assert_eq!((codes, size), (vec![0, 1, 0], 2));
    }
}
