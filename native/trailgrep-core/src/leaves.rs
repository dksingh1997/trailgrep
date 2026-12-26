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
        let (raw, lines) = loose.rows(self)?;
        let source = filing.sources.len() as u32;
        let mut spans: Vec<(u32, u32)> = Vec::new();
        let mut walk = Walk::default();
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
        let order = self.in_rows(filing.ends.len())?;
        filing.write(order, out)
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
