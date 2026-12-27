//! What a chunk says about one field without building rows: the leaves of a dotted
//! path for every row, the whole numbers of a timestamp field, what the rows have
//! under a top-level key, and the names of the fields and keys.
//!
//! Lists of leaves are handed out in a packed form, a block of
//!
//! ```text
//! u32 lists | u32 leaves | u32 distinct | u32 flags | u32 length of the text
//! u32 per list: its length           left out when flag 1 is set: every length is 1
//! u32 per leaf: its number           left out when flag 2 is set: the numbers count up
//! text: a JSON list of the distinct literals
//! ```
//!
//! where a leaf is the number of its literal. Leaves that are the same bytes of one
//! buffer (the values of a dictionary) share a number, so each is read once.
//!
//! Two answers go further, for a search that looks at every row of a chunk. `keys`
//! says for every row which of the distinct combinations of leaves of some fields it
//! has, so that the caller checks each combination once and not each row. `times`
//! gives a field of timestamps as nanoseconds.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use memchr::memchr;

use crate::bad;
use crate::chunk::{Chunk, Loose};
use crate::error::{room, Out, Result};
use crate::json::{unescape, Kind, Token, Walker};
use crate::layout::{Cells, ITEMS, LIST};
use crate::nodes::{Node, Values};
use crate::search::{FxBuild, Twice};
use crate::spell::spell;

/// Lists of leaves, list after list. A leaf is named by the values it is in and its
/// index there.
#[derive(Default)]
struct Filing {
    sources: Vec<Arc<Values>>,
    ends: Vec<u32>,
    refs: Vec<(u32, u32)>,
}

impl Filing {
    /// The number of some values among the sources.
    fn source(&mut self, values: &Arc<Values>) -> u32 {
        match self.sources.iter().position(|other| Arc::ptr_eq(other, values)) {
            Some(found) => found as u32,
            None => {
                self.sources.push(values.clone());
                self.sources.len() as u32 - 1
            }
        }
    }

    #[inline]
    fn leaf(&mut self, source: u32, index: usize) {
        self.refs.push((source, index as u32));
    }

    /// A leaf, unless it is `null`, which is no leaf.
    #[inline]
    fn leaf_if_any(&mut self, source: u32, values: &Values, index: usize) {
        if values.at(index) != b"null" {
            self.refs.push((source, index as u32));
        }
    }

    #[inline]
    fn end(&mut self) {
        self.ends.push(self.refs.len() as u32);
    }

    /// Where the leaves of one list are among `refs`.
    #[inline]
    fn span(&self, list: usize) -> (usize, usize) {
        (if list > 0 { self.ends[list - 1] as usize } else { 0 }, self.ends[list] as usize)
    }

    /// The literal of a leaf.
    #[inline]
    fn literal(&self, leaf: (u32, u32)) -> &[u8] {
        self.sources[leaf.0 as usize].at(leaf.1 as usize)
    }

    /// Write the block described at the top of this module. `order` gives, for
    /// every list that is written, its index among the lists filed.
    fn write(&self, order: Option<&[u32]>, out: &mut Out) -> Result<()> {
        let lists = order.map_or(self.ends.len(), |order| order.len());
        let span = |list: usize| -> (usize, usize) {
            (if list > 0 { self.ends[list - 1] as usize } else { 0 }, self.ends[list] as usize)
        };
        let mut numbers: HashMap<(u32, u32, u32), u32, FxBuild> = HashMap::default();
        let mut lengths: Vec<u32> = room(lists)?;
        let mut codes: Vec<u32> = room(self.refs.len())?;
        let mut text = Out::new();
        let (mut ones, mut counting) = (true, true);
        text.byte(b'[')?;
        for at in 0..lists {
            let list = order.map_or(at, |order| order[at] as usize);
            let (start, end) = span(list);
            ones &= end - start == 1;
            lengths.push((end - start) as u32);
            for &(source, index) in &self.refs[start..end] {
                let values = &self.sources[source as usize];
                let (first, stop) = values.spans[index as usize];
                let new = numbers.len() as u32;
                let number = *numbers.entry((source, first, stop)).or_insert(new);
                if number == new {
                    if new > 0 {
                        text.byte(b',')?;
                    }
                    text.put(&values.buf[first as usize..stop as usize])?;
                }
                counting &= number as usize == codes.len();
                codes.push(number);
            }
        }
        text.byte(b']')?;
        out.u32(lists as u32)?;
        out.u32(codes.len() as u32)?;
        out.u32(numbers.len() as u32)?;
        out.u32(ones as u32 | (counting as u32) << 1)?;
        out.u32(text.len() as u32)?;
        if !ones {
            put_numbers(out, &lengths)?;
        }
        if !counting {
            put_numbers(out, &codes)?;
        }
        out.put(&text.bytes)
    }
}

/// The nanoseconds since 1970 of a timestamp, given as its JSON literal, when it is
/// written as `"2026-12-20T10:00:00Z"` or with a fraction of a second after a point:
/// four digits of year, `T`, `t` or a space between the date and the time, `Z` or
/// `z` at the end, a date and a time that exist, and an instant that fits in 64 bits
/// of nanoseconds. A fraction of more than nine digits is cut to nine. None for
/// everything else, among it what `trailgrep.engine.fake._nanos` reads as well (an
/// offset, a leap second): this answers only where the two cannot differ.
pub fn strict_nanos(literal: &[u8]) -> Option<i64> {
    let size = literal.len();
    if size < 22 || literal[0] != b'"' || literal[size - 1] != b'"' {
        return None;
    }
    let text = &literal[1..size - 1];
    let number = |at: usize, digits: usize| -> Option<i64> {
        let mut value = 0i64;
        for &byte in &text[at..at + digits] {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value * 10 + (byte - b'0') as i64;
        }
        Some(value)
    };
    if text[4] != b'-' || text[7] != b'-' || text[13] != b':' || text[16] != b':'
        || !matches!(text[10], b'T' | b't' | b' ') {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 2)?, number(8, 2)?);
    let (hour, minute, second) = (number(11, 2)?, number(14, 2)?, number(17, 2)?);
    let mut at = 19;
    let mut nanos = 0i64;
    if text[at] == b'.' {
        at += 1;
        let mut digits = 0;
        while at < text.len() && text[at].is_ascii_digit() {
            if digits < 9 {
                nanos = nanos * 10 + (text[at] - b'0') as i64;
                digits += 1;
            }
            at += 1;
        }
        if at == 20 {
            return None;                        // a point and no digit
        }
        while digits < 9 {
            nanos *= 10;
            digits += 1;
        }
    }
    if at + 1 != text.len() || !matches!(text[at], b'Z' | b'z') {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_of = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59
        || day < 1 || day > days_of[month as usize - 1] {
        return None;
    }
    // Days from 1970-01-01 in the proleptic Gregorian calendar (`fake._civil_days`).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let days = era * 146097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719468;
    let seconds = days * 86400 + hour * 3600 + minute * 60 + second;
    // In 128 bits: the first instant that fits has seconds that do not, times 10**9.
    i64::try_from(seconds as i128 * 1_000_000_000 + nanos as i128).ok()
}

pub fn put_numbers(out: &mut Out, numbers: &[u32]) -> Result<()> {
    let mut packed: Vec<u8> = room(numbers.len().saturating_mul(4))?;
    for number in numbers {
        packed.extend_from_slice(&number.to_le_bytes());
    }
    out.put(&packed)
}

/// What a walk through rows that are kept whole uses again from row to row.
#[derive(Default)]
struct Walk {
    path: Vec<u8>,
    /// Per open container that is walked: the length of its path, and is it an object.
    levels: Vec<(usize, bool)>,
    key: Vec<u8>,
    twice: Twice,
}

/// Append where the leaves are that `trailgrep.core.flatten` files under `wanted` in
/// the row on `line`, which starts at `offset` of its buffer. None is no leaf, and
/// neither is anything under a top-level `_all` or with nothing but empty keys above
/// it. An object is only walked into under a key that can lead to `wanted`.
/// (`_leaves_at` of the Python reader.)
fn leaves_at(line: &[u8], offset: usize, wanted: &[u8], walk: &mut Walk,
             out: &mut Vec<(u32, u32)>) -> Result<()> {
    let mut walker = Walker::new(line);
    walk.path.clear();
    walk.levels.clear();
    walk.twice.start();
    let mut inside = 0usize;                    // containers open in a value that is passed
    let mut pass = false;                       // the next value is passed
    while let Some(token) = walker.next()? {
        if inside > 0 {
            match token {
                Token::OpenDict | Token::OpenList => inside += 1,
                Token::CloseDict | Token::CloseList => inside -= 1,
                _ => {}
            }
            continue;
        }
        match token {
            Token::Key(literal) => {
                walk.twice.key(literal)?;
                let base = walk.levels.last().map_or(0, |level| level.0);
                walk.path.truncate(base);
                let inner = &literal[1..literal.len() - 1];
                let key: &[u8] = if memchr(b'\\', inner).is_none() {
                    inner
                } else {
                    walk.key.clear();
                    unescape(literal, &mut walk.key)?;
                    &walk.key
                };
                if base > 0 {
                    walk.path.push(b'.');
                    walk.path.extend_from_slice(key);
                } else if key == b"_all" {
                    pass = true;
                    continue;
                } else {
                    walk.path.extend_from_slice(key);
                }
                let size = walk.path.len();
                pass = size > 0 && !(wanted.starts_with(&walk.path)
                                     && (wanted.len() == size || wanted[size] == b'.'));
            }
            Token::OpenDict | Token::OpenList => {
                if pass {
                    pass = false;
                    inside = 1;
                    continue;
                }
                let object = token == Token::OpenDict;
                if object {
                    walk.twice.open();
                }
                walk.levels.push((walk.path.len(), object));
            }
            Token::CloseDict | Token::CloseList => {
                if let Some((_, true)) = walk.levels.pop() {
                    walk.twice.close();
                }
                let base = walk.levels.last().map_or(0, |level| level.0);
                walk.path.truncate(base);
            }
            Token::Scalar(literal, kind) => {
                if pass {
                    pass = false;
                } else if kind != Kind::Null && !walk.path.is_empty() && walk.path == wanted {
                    let end = offset + walker.at();
                    out.push(((end - literal.len()) as u32, end as u32));
                }
            }
        }
    }
    Ok(())
}

impl Chunk<'_> {
    /// Per loose row: the leaves of one dotted field path.
    fn loose_leaves(&self, loose: &Loose, path: &[u8], filing: &mut Filing) -> Result<()> {
        let source = filing.sources.len() as u32;
        let mut spans: Vec<(u32, u32)> = Vec::new();
        let mut walk = Walk::default();
        if !loose.checked() {
            // The rows were not read through yet, and taking the leaves of a row
            // reads it through: one walk does both. If that walk refuses anything,
            // the rows are read as they were before, first all of them through and
            // then for their leaves, so that what is said is what that order says.
            // Bytes that cannot be had at all are refused here, once, as they were.
            loose.area(self)?;
            let mut ends: Vec<u32> = Vec::new();
            let read = loose.rows_read(self, |line, offset| {
                leaves_at(line, offset, path, &mut walk, &mut spans)?;
                ends.push(spans.len() as u32);
                Ok(())
            });
            if let Ok((raw, _)) = read {
                let mut index = 0;
                for &end in &ends {
                    while index < end as usize {
                        filing.leaf(source, index);
                        index += 1;
                    }
                    filing.end();
                }
                filing.sources.push(Arc::new(Values { buf: raw.clone(), spans }));
                return Ok(());
            }
            spans.clear();
        }
        let (raw, lines) = loose.rows(self)?;
        for &(start, end) in lines {
            let before = spans.len();
            leaves_at(&raw[start as usize..end as usize], start as usize, path, &mut walk,
                      &mut spans)?;
            for index in before..spans.len() {
                filing.leaf(source, index);
            }
            filing.end();
        }
        filing.sources.push(Arc::new(Values { buf: raw.clone(), spans }));
        Ok(())
    }

    /// The leaves of a field that is one scalar in each table that has it, table
    /// after table: the values of its one group as they stand, each in a list.
    fn scalars_of(&self, number: usize, cells: &Cells, path: &[u8], filing: &mut Filing)
                  -> Result<()> {
        let values = self.node(number)?.values(self)?;
        if values.len() != cells.count {
            bad!("a column of {} values, expected {}", values.len(), cells.count);
        }
        self.spend(self.count)?;
        let source = filing.source(&values);
        let tables = self.table_rows.len();
        if cells.tables.len() != tables {
            // Some tables do not have the field: their rows have no leaves.
            let mut held: Vec<Option<usize>> = vec![None; tables];
            for (&table, &start) in cells.tables.iter().zip(&cells.starts) {
                held[table as usize] = Some(start);
            }
            for (at, &rows) in self.table_rows.iter().enumerate() {
                match held[at] {
                    None => {
                        for _ in 0..rows {
                            filing.end();
                        }
                    }
                    Some(start) => {
                        if start.saturating_add(rows) > values.len() {
                            bad!("a column of {} values, the tables need more", values.len());
                        }
                        for index in start..start + rows {
                            filing.leaf_if_any(source, &values, index);
                            filing.end();
                        }
                    }
                }
            }
        } else {
            for index in 0..values.len() {
                filing.leaf_if_any(source, &values, index);
                filing.end();
            }
        }
        if let Some(loose) = &self.loose {
            self.loose_leaves(loose, path, filing)?;
        }
        Ok(())
    }

    /// Per row of a table: the leaves at some of its leaf positions, None left out.
    /// `slots` are (leaf position, group, cell of the group).
    fn field_of(&self, at: usize, slots: &mut [(u32, u32, u32)], filing: &mut Filing)
                -> Result<()> {
        let rows = self.table_rows[at];
        self.spend(rows)?;
        if slots.is_empty() {
            for _ in 0..rows {
                filing.end();
            }
            return Ok(());
        }
        slots.sort_unstable();
        struct Part {
            source: u32,
            values: Arc<Values>,
            offset: usize,
            ends: Option<Arc<Vec<u32>>>,
        }
        let mut parts: Vec<Part> = Vec::with_capacity(slots.len());
        for &(slot, number, cell) in slots.iter() {
            let (number, cell) = (number as usize, cell as usize);
            let cells = self.cells(number)?;
            let offset = cells.starts[cell];
            let values = self.node(number)?.values(self)?;
            let (ends, needed) = match cells.lengths[cell] {
                Some(beside) => {
                    let total = cells.size(cell);
                    (Some(self.item_ends(at, slot as usize, number + 1, beside, total)?), total)
                }
                None => (None, rows),
            };
            if offset.saturating_add(needed) > values.len() {
                bad!("a column of {} values, the table needs more", values.len());
            }
            parts.push(Part { source: filing.source(&values), values, offset, ends });
        }
        for row in 0..rows {
            for part in &parts {
                match &part.ends {
                    None => filing.leaf_if_any(part.source, &part.values, part.offset + row),
                    Some(ends) => {
                        let start = if row > 0 { ends[row - 1] as usize } else { 0 };
                        for item in start..ends[row] as usize {
                            filing.leaf_if_any(part.source, &part.values, part.offset + item);
                        }
                    }
                }
            }
            filing.end();
        }
        Ok(())
    }

    /// For every row, in order, the leaves of the field `path` (its dotted path, as
    /// UTF-8), in the packed form of this module. Only the groups of this path are
    /// decoded (and the loose rows read, if there are any).
    pub fn leaves(&self, path: &[u8], out: &mut Out) -> Result<()> {
        let filing = self.filed(path)?;
        let order = self.in_rows(filing.ends.len())?;
        filing.write(order, out)
    }

    /// The leaves of the field `path`, a list for every row, table after table and
    /// the loose rows last: `in_rows` puts the lists in the order of the rows.
    fn filed(&self, path: &[u8]) -> Result<Filing> {
        let numbers: Vec<u32> = self.fields().of(path).to_vec();
        let tables = self.table_rows.len();
        let mut filing = Filing::default();
        let mut plain = false;
        if numbers.len() == 1 {
            let cells = self.cells(numbers[0] as usize)?;
            if !cells.listed && cells.one_per_table() {
                self.scalars_of(numbers[0] as usize, cells, path, &mut filing)?;
                plain = true;
            }
        }
        if !plain {
            // Per table that has the field: (leaf position, group, cell of the group).
            let mut held: Vec<Vec<(u32, u32, u32)>> = vec![Vec::new(); tables];
            for &number in &numbers {
                let cells = self.cells(number as usize)?;
                for (cell, &at) in cells.tables.iter().enumerate() {
                    held[at as usize].push((cells.slots[cell], number, cell as u32));
                }
            }
            for (at, slots) in held.iter_mut().enumerate() {
                self.field_of(at, slots, &mut filing)?;
            }
            if let Some(loose) = &self.loose {
                self.loose_leaves(loose, path, &mut filing)?;
            }
        }
        Ok(filing)
    }

    /// For every row, in order, which combination of leaves it has in the fields
    /// `paths`, and the distinct combinations. Written as
    ///
    /// ```text
    /// u32 rows | u32 keys | u32 length of the text
    /// u32 per row: the number of its key
    /// text: a JSON list of the keys; a key is a list with, for each path in the
    ///       order given, the list of the leaves of a row as `leaves` has them
    /// ```
    ///
    /// The keys are numbered in the order in which the rows first have them. Two
    /// keys can spell the same leaves when one of them is written in another way
    /// (`1.0` and `1.00`); two rows with the same key have the same leaves.
    pub fn keys(&self, paths: &[&[u8]], out: &mut Out) -> Result<()> {
        let mut filings: Vec<Filing> = Vec::with_capacity(paths.len());
        let mut order = if paths.is_empty() { self.in_rows(self.count)? } else { None };
        for (number, path) in paths.iter().enumerate() {
            let filing = self.filed(path)?;
            if number == 0 {
                // The order of the rows is asked for where `leaves` asks for it,
                // after the first field: a damaged chunk is then refused for what
                // `leaves` of that field refuses it for.
                order = self.in_rows(filing.ends.len())?;
            } else if filing.ends.len() != self.count {
                bad!("{} rows by table, expected {}", filing.ends.len(), self.count);
            }
            filings.push(filing);
        }
        // A key is first known by where its leaves are, which costs nothing to ask
        // for the values of a dictionary, and then by its text.
        let mut by_place: HashMap<Box<[u32]>, u32, FxBuild> = HashMap::default();
        let mut by_text: HashMap<Vec<u8>, u32, FxBuild> = HashMap::default();
        let mut codes: Vec<u32> = room(self.count)?;
        let mut place: Vec<u32> = Vec::new();
        let mut key: Vec<u8> = Vec::new();
        let mut text = Out::new();
        text.byte(b'[')?;
        for at in 0..self.count {
            let list = order.map_or(at, |order| order[at] as usize);
            place.clear();
            for filing in &filings {
                let (start, end) = filing.span(list);
                place.push((end - start) as u32);
                for &(source, index) in &filing.refs[start..end] {
                    let (first, stop) = filing.sources[source as usize].spans[index as usize];
                    place.extend_from_slice(&[source, first, stop]);
                }
            }
            let number = match by_place.get(place.as_slice()) {
                Some(&number) => number,
                None => {
                    key.clear();
                    key.push(b'[');
                    for (position, filing) in filings.iter().enumerate() {
                        if position > 0 {
                            key.push(b',');
                        }
                        key.push(b'[');
                        let (start, end) = filing.span(list);
                        for (item, &leaf) in filing.refs[start..end].iter().enumerate() {
                            if item > 0 {
                                key.push(b',');
                            }
                            key.extend_from_slice(filing.literal(leaf));
                        }
                        key.push(b']');
                    }
                    key.push(b']');
                    let number = match by_text.get(key.as_slice()) {
                        Some(&number) => number,
                        None => {
                            let new = by_text.len() as u32;
                            if new > 0 {
                                text.byte(b',')?;
                            }
                            text.put(&key)?;
                            by_text.insert(key.clone(), new);
                            new
                        }
                    };
                    by_place.insert(place.clone().into_boxed_slice(), number);
                    number
                }
            };
            codes.push(number);
        }
        text.byte(b']')?;
        out.u32(self.count as u32)?;
        out.u32(by_text.len() as u32)?;
        out.u32(text.len() as u32)?;
        put_numbers(out, &codes)?;
        out.put(&text.bytes)
    }

    /// For a field that every row has as one timestamp in the form `strict_nanos`
    /// reads: the nanoseconds of each since 1970, in the order of the rows. Written
    /// as `u32 1 | i64 per row`; for every other field as `u32 0`, and the caller
    /// reads the timestamps from `leaves`.
    pub fn times(&self, path: &[u8], out: &mut Out) -> Result<()> {
        if self.count == 0 {
            return out.u32(0);
        }
        let filing = self.filed(path)?;
        let order = self.in_rows(filing.ends.len())?;
        let mut packed: Vec<u8> = room(self.count.saturating_mul(8))?;
        for at in 0..self.count {
            let list = order.map_or(at, |order| order[at] as usize);
            let (start, end) = filing.span(list);
            if end - start != 1 {
                return out.u32(0);
            }
            let Some(nanos) = strict_nanos(filing.literal(filing.refs[start])) else {
                return out.u32(0);
            };
            packed.extend_from_slice(&nanos.to_le_bytes());
        }
        out.u32(1)?;
        out.put(&packed)
    }

    /// For a field that every row has as one timestamp, all in one spelling: the
    /// whole number each is stored as, in the order of the rows, and the smallest
    /// and the largest of them, each with the timestamp it stands for. Written as
    /// `u32 1 | u32 length of the text | i64 low | i64 high | text | i64 per row`,
    /// the text a JSON list of the two timestamps; for every other field as `u32 0`.
    pub fn stamps(&self, path: &[u8], out: &mut Out) -> Result<()> {
        let numbers = self.fields().of(path);
        if numbers.len() != 1 || self.loose.is_some() || self.count == 0 {
            return out.u32(0);
        }
        let number = numbers[0] as usize;
        let cells = self.cells(number)?;
        if cells.listed || cells.tables.len() != self.table_rows.len() || !cells.one_per_table() {
            return out.u32(0);
        }
        let node = match self.node(number)? {
            Node::Seq(node) if node.stamp => node,
            _ => return out.u32(0),
        };
        let found = node.numbers(self)?;
        if found.len() != cells.count {
            bad!("a column of {} values, expected {}", found.len(), cells.count);
        }
        let (Some(&low), Some(&high)) = (found.iter().min(), found.iter().max()) else {
            bad!("a column without values");
        };
        let (mut text, ends) = spell(node.spellable()?, &[low, high])?;
        text[ends[0] as usize] = b',';
        let order = self.in_rows(found.len())?;
        out.u32(1)?;
        out.u32(text.len() as u32 + 2)?;
        out.i64(low)?;
        out.i64(high)?;
        out.byte(b'[')?;
        out.put(&text)?;
        out.byte(b']')?;
        let mut packed: Vec<u8> = room(found.len().saturating_mul(8))?;
        match order {
            None => {
                for number in found.iter() {
                    packed.extend_from_slice(&number.to_le_bytes());
                }
            }
            Some(order) => {
                for &filed in order {
                    packed.extend_from_slice(&found[filed as usize].to_le_bytes());
                }
            }
        }
        out.put(&packed)
    }

    /// What the rows kept by column have under the top-level key `name`, without
    /// building the rows: the rows where it is a list of scalars, with that list;
    /// the rows where it is a list with objects or lists inside; and the rows where
    /// it is anything else. `name` is None for a name that no key has. Written as
    /// `u32 nested | u32 other | u32 lists | the rows of each | the lists` (a block as
    /// at the top of this module).
    pub fn top_values(&self, name: Option<&[u8]>, out: &mut Out) -> Result<()> {
        let mut filing = Filing::default();
        let mut listed: Vec<u32> = Vec::new();
        let mut nested: Vec<u32> = Vec::new();
        let mut other: Vec<u32> = Vec::new();
        for at in 0..self.table_rows.len() {
            let table = self.table(at)?;
            let key = match name {
                Some(name) => self.paths.borrow().find_key(name),
                None => None,
            };
            let Some(&(kind, slot)) = key.and_then(|key| table.shape.tops.get(&key)) else {
                continue;
            };
            let rows = self.rows_of(at)?;
            self.spend(rows.len())?;
            if kind as i128 == LIST {
                nested.extend_from_slice(rows);
            } else if kind as i128 != ITEMS {
                other.extend_from_slice(rows);
            } else {
                let slot = slot as usize;
                let (Some(&(group, offset)), Some(&Some((beside, start)))) =
                    (table.values.get(slot), table.lengths.get(slot)) else {
                    bad!("a list without its lengths");
                };
                let total = table.sizes[slot];
                let ends = self.item_ends(at, slot, beside as usize, start, total)?;
                let values = self.node(group as usize)?.values(self)?;
                if offset.saturating_add(total) > values.len() || ends.len() != rows.len() {
                    bad!("a column of {} values, the table needs more", values.len());
                }
                let source = filing.source(&values);
                for (row, &ordinal) in rows.iter().enumerate() {
                    listed.push(ordinal);
                    let first = if row > 0 { ends[row - 1] as usize } else { 0 };
                    for item in first..ends[row] as usize {
                        filing.leaf(source, offset + item);
                    }
                    filing.end();
                }
            }
        }
        out.u32(nested.len() as u32)?;
        out.u32(other.len() as u32)?;
        out.u32(listed.len() as u32)?;
        put_numbers(out, &nested)?;
        put_numbers(out, &other)?;
        put_numbers(out, &listed)?;
        filing.write(None, out)
    }

    /// The top-level keys of the rows that are kept by column, as a JSON list.
    pub fn top_keys(&self, out: &mut Out) -> Result<()> {
        let paths = self.paths.borrow();
        let mut seen: HashSet<Option<u32>, FxBuild> = HashSet::default();
        out.byte(b'[')?;
        for group in &self.groups {
            let top = paths.top(group.path);
            if seen.contains(&top) {
                continue;
            }
            if !seen.is_empty() {
                out.byte(b',')?;
            }
            seen.insert(top);
            out.byte(b'"')?;
            if let Some(key) = top {
                out.put(paths.lit(key))?;
            }
            out.byte(b'"')?;
        }
        out.byte(b']')
    }

    /// The dotted paths of the fields that the rows kept by column have leaves
    /// under, in canonical order, as a JSON list.
    pub fn field_names(&self, out: &mut Out) -> Result<()> {
        out.byte(b'[')?;
        for (at, (_, written)) in self.fields().names.iter().enumerate() {
            if at > 0 {
                out.byte(b',')?;
            }
            out.byte(b'"')?;
            out.put(written)?;
            out.byte(b'"')?;
        }
        out.byte(b']')
    }

    /// The rows that are not kept by column, as packed 32-bit numbers.
    pub fn loose_rows(&self, out: &mut Out) -> Result<()> {
        if self.loose.is_some() {
            put_numbers(out, self.rows_of(self.table_rows.len())?)?;
        }
        Ok(())
    }

    /// The streams that were decompressed so far, in that order, as packed 32-bit
    /// numbers.
    pub fn opened(&self, out: &mut Out) -> Result<()> {
        put_numbers(out, &self.store.opened())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(row: &[u8], wanted: &[u8]) -> Result<Vec<String>> {
        let mut spans = Vec::new();
        leaves_at(row, 0, wanted, &mut Walk::default(), &mut spans)?;
        Ok(spans.iter().map(|&(start, end)| {
            String::from_utf8_lossy(&row[start as usize..end as usize]).to_string()
        }).collect())
    }

    #[test]
    fn a_timestamp_is_read_only_in_the_one_form() {
        let nanos = |text: &str| strict_nanos(format!("\"{}\"", text).as_bytes());
        assert_eq!(nanos("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(nanos("1970-01-01T00:00:01Z"), Some(1_000_000_000));
        assert_eq!(nanos("1969-12-31T23:59:59Z"), Some(-1_000_000_000));
        assert_eq!(nanos("2026-12-20T10:00:00Z"), Some(1_797_760_800_000_000_000));
        assert_eq!(nanos("2026-12-20t10:00:00z"), Some(1_797_760_800_000_000_000));
        assert_eq!(nanos("2026-12-20 10:00:00Z"), Some(1_797_760_800_000_000_000));
        assert_eq!(nanos("2026-12-20T10:00:00.5Z"), Some(1_797_760_800_500_000_000));
        assert_eq!(nanos("2026-12-20T10:00:00.123456789Z"), Some(1_797_760_800_123_456_789));
        assert_eq!(nanos("2026-12-20T10:00:00.1234567899Z"), Some(1_797_760_800_123_456_789));
        assert_eq!(nanos("2024-02-29T00:00:00Z"), Some(1_709_164_800_000_000_000));
        assert_eq!(nanos("2000-02-29T00:00:00Z"), Some(951_782_400_000_000_000));
        assert_eq!(nanos("1677-09-21T00:12:43.145224192Z"), Some(i64::MIN));
        assert_eq!(nanos("2262-04-11T23:47:16.854775807Z"), Some(i64::MAX));
        for other in ["2026-12-20T10:00:00", "2026-12-20T10:00:00+00:00", "2026-12-20T10:00:60Z",
                      "2026-12-20T10:00:00.Z", "2026-12-20X10:00:00Z", "2026-13-20T10:00:00Z",
                      "2026-02-29T10:00:00Z", "1900-02-29T10:00:00Z", "2026-12-00T10:00:00Z",
                      "2026-12-20T24:00:00Z", "2026-12-20T10:60:00Z", "2026-12-20T10:00:00Z ",
                      " 2026-12-20T10:00:00Z", "2026-12-20T10:00:00ZZ", "202a-12-20T10:00:00Z",
                      "2026-12-20T10:00:0\\u0030Z", "1677-09-21T00:12:43.145224191Z",
                      "2262-04-11T23:47:16.854775808Z", "9999-12-31T23:59:59Z",
                      "0000-01-01T00:00:00Z", "2026-12-20", ""] {
            assert_eq!(nanos(other), None, "{}", other);
        }
        assert_eq!(strict_nanos(b"1797760800"), None);
        assert_eq!(strict_nanos(b"\"2026-12-20T10:00:00Z"), None);
    }

    #[test]
    fn the_leaves_of_a_path_are_found_as_flatten_files_them() {
        let row = br#"{"a":1,"b":{"c":[2,null,{"d":3},[4]],"c.d":5,"":6},"_all":{"a":7},
            "":{"a":8,"":{"b":{"c":9}},"_all":10},"b.c":[11,{"d":12}],"n":null,"a.x":13,"ab":14}"#;
        assert_eq!(found(row, b"a").unwrap(), vec!["1", "8"]);
        assert_eq!(found(row, b"b.c").unwrap(), vec!["2", "4", "9", "11"]);
        assert_eq!(found(row, b"b.c.d").unwrap(), vec!["3", "5", "12"]);
        assert_eq!(found(row, b"b.").unwrap(), vec!["6"]);
        assert_eq!(found(row, b"b").unwrap(), Vec::<String>::new());
        assert_eq!(found(row, b"_all.a").unwrap(), Vec::<String>::new());
        assert_eq!(found(row, b"_all").unwrap(), Vec::<String>::new());
        assert_eq!(found(row, b"n").unwrap(), Vec::<String>::new());
        assert_eq!(found(row, b"").unwrap(), Vec::<String>::new());
        assert_eq!(found(row, b"a.x").unwrap(), vec!["13"]);
        assert_eq!(found(br#"{"k\u0065y":"v"}"#, b"key").unwrap(), vec!["\"v\""]);
        assert_eq!(found(br#"[{"a":1},2]"#, b"a").unwrap(), vec!["1"]);
        assert_eq!(found(b"7", b"a").unwrap(), Vec::<String>::new());
        assert!(found(br#"{"a":1"#, b"a").is_err());
        assert!(matches!(found(br#"{"a":1,"a":2}"#, b"a"), Err(crate::error::Fail::Declined(_))));
        // A key twice in an object that is passed over is nothing to tell apart.
        assert_eq!(found(br#"{"x":{"a":1,"a":2},"a":3}"#, b"a").unwrap(), vec!["3"]);
    }
}
