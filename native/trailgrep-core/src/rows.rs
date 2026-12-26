//! Rows, handed out in two ways. Columns are read in the order the Python reader
//! reads them.
//!
//! The rows with given ordinals, in the given order, are written out as the text of
//! a JSON list: a row of a table is the text of its shape with the literal of every
//! leaf put in, a row that is kept whole is its line.
//!
//! All rows are handed out by column, for the caller to put together as the Python
//! reader does (one object for a value that a column repeats, containers made a
//! column at a time):
//!
//! ```text
//! u32 tables | u32 placed | u32 rows that are kept whole
//! per table:
//!     u32 rows | u32 leaf positions | u32 length of the steps
//!     the steps of its shape (see `layout::Shape::steps`)
//!     u32 per row: its ordinal                    only when `placed` is 1
//!     per leaf position: u32 listed, then a block of lists (see `leaves`) with one
//!         list for every row; where `listed` is 0 the leaf of a row is one value
//! u32 per row that is kept whole: its ordinal
//! the text of a JSON list of the rows that are kept whole (to the end)
//! ```
//!
//! `placed` is 0 for a chunk of one table and no row kept whole: its rows are the rows
//! of the chunk in order.

use std::collections::HashMap;
use std::sync::Arc;

use crate::bad;
use crate::chunk::Chunk;
use crate::error::{filled, room, Out, Result};
use crate::layout::{Piece, Shape, Table};
use crate::leaves::put_numbers;
use crate::nodes::Values;
use crate::search::FxBuild;

/// The leaves of one leaf position, for some rows of a table: row `r` has the value
/// at `offset + r`, or, with `ends`, the items from where row `r - 1` ends to where
/// row `r` ends.
struct Column {
    values: Arc<Values>,
    offset: usize,
    ends: Option<Arc<Vec<u32>>>,
}

fn write_row(out: &mut Out, shape: &Shape, columns: &[Column], row: usize) -> Result<()> {
    for piece in &shape.pieces {
        match *piece {
            Piece::Text(start, end) => out.put(&shape.text[start as usize..end as usize])?,
            Piece::Leaf(slot) => {
                let column = &columns[slot as usize];
                out.put(column.values.at(column.offset + row))?;
            }
            Piece::Items(slot) => {
                let column = &columns[slot as usize];
                let Some(ends) = &column.ends else {
                    bad!("a list without its lengths");
                };
                let start = if row > 0 { ends[row - 1] as usize } else { 0 };
                out.byte(b'[')?;
                for item in start..ends[row] as usize {
                    if item > start {
                        out.byte(b',')?;
                    }
                    out.put(column.values.at(column.offset + item))?;
                }
                out.byte(b']')?;
            }
        }
    }
    Ok(())
}

/// One column of all rows of a table: whether its cells are lists, then its leaves as
/// a block of lists. Leaves that are the same bytes of the buffer are named once.
fn write_column(out: &mut Out, column: &Column, rows: usize) -> Result<()> {
    let leaves = match &column.ends {
        None => rows,
        Some(ends) if ends.len() == rows => ends.last().map_or(0, |&end| end as usize),
        Some(_) => bad!("list lengths do not add up"),
    };
    let values = &column.values;
    let Some(spans) = column.offset.checked_add(leaves)
        .and_then(|end| values.spans.get(column.offset..end))
    else {
        bad!("a column of {} values, the table needs more", values.len());
    };
    let mut text = Out::new();
    let mut codes: Vec<u32> = Vec::new();
    let mut distinct = leaves;
    text.byte(b'[')?;
    // Values that follow each other in the buffer are all different leaves.
    if spans.windows(2).all(|pair| pair[0].0 < pair[1].0) {
        for (index, &(start, end)) in spans.iter().enumerate() {
            if index > 0 {
                text.byte(b',')?;
            }
            text.put(&values.buf[start as usize..end as usize])?;
        }
    } else {
        codes = room(leaves)?;
        let mut numbers: HashMap<(u32, u32), u32, FxBuild> = HashMap::default();
        for &(start, end) in spans {
            let new = numbers.len() as u32;
            let number = *numbers.entry((start, end)).or_insert(new);
            if number == new {
                if new > 0 {
                    text.byte(b',')?;
                }
                text.put(&values.buf[start as usize..end as usize])?;
            }
            codes.push(number);
        }
        distinct = numbers.len();
    }
    text.byte(b']')?;
    let counting = distinct == leaves;
    out.u32(column.ends.is_some() as u32)?;
    out.u32(rows as u32)?;
    out.u32(leaves as u32)?;
    out.u32(distinct as u32)?;
    out.u32(column.ends.is_none() as u32 | (counting as u32) << 1)?;
    out.u32(text.len() as u32)?;
    if let Some(ends) = &column.ends {
        let mut lengths: Vec<u32> = room(rows)?;
        let mut last = 0u32;
        for &end in ends.iter() {
            lengths.push(end - last);
            last = end;
        }
        put_numbers(out, &lengths)?;
    }
    if !counting {
        put_numbers(out, &codes)?;
    }
    out.put(&text.bytes)
}

impl Chunk<'_> {
    /// One list of leaves per leaf position of a table, for all its rows or for the
    /// rows `picked` (indexes into the table).
    fn columns(&self, at: usize, table: &Table, picked: Option<&[usize]>) -> Result<Vec<Column>> {
        let mut columns = Vec::with_capacity(table.values.len());
        for (slot, &(group, offset)) in table.values.iter().enumerate() {
            let node = self.node(group as usize)?;
            let Some((beside, start)) = table.lengths[slot] else {
                if table.shape.lists[slot] {
                    bad!("a list without its lengths");
                }
                let column = match picked {
                    None => {
                        let values = node.values(self)?;
                        if offset.saturating_add(table.rows) > values.len() {
                            bad!("a column of {} values, the table needs more", values.len());
                        }
                        Column { values, offset, ends: None }
                    }
                    Some(picked) => {
                        let mut wanted = room(picked.len())?;
                        wanted.extend(picked.iter().map(|&index| offset.saturating_add(index)));
                        let values = node.pick(self, &wanted)?;
                        if values.len() != picked.len() {
                            bad!("a column of {} values, expected {}", values.len(), picked.len());
                        }
                        Column { values: Arc::new(values), offset: 0, ends: None }
                    }
                };
                columns.push(column);
                continue;
            };
            if !table.shape.lists[slot] {
                bad!("list lengths for a leaf that is no list");
            }
            let total = table.sizes[slot];
            let ends = self.item_ends(at, slot, beside as usize, start, total)?;
            let column = match picked {
                None => {
                    let values = node.values(self)?;
                    if offset.saturating_add(total) > values.len() {
                        bad!("a column of {} values, the table needs more", values.len());
                    }
                    Column { values, offset, ends: Some(ends) }
                }
                Some(picked) => {
                    let mut wanted: Vec<usize> = Vec::new();
                    let mut sums: Vec<u32> = room(picked.len())?;
                    for &index in picked {
                        let Some(&end) = ends.get(index) else {
                            bad!("no row {} in a table of {}", index, ends.len());
                        };
                        let first = if index > 0 { ends[index - 1] } else { 0 };
                        self.spend((end - first) as usize)?;
                        wanted.extend((first as usize..end as usize)
                                      .map(|item| offset.saturating_add(item)));
                        if wanted.len() > u32::MAX as usize {
                            bad!("more list items than can be counted");
                        }
                        sums.push(wanted.len() as u32);
                    }
                    let values = node.pick(self, &wanted)?;
                    if values.len() != wanted.len() {
                        bad!("a column of {} values, expected {}", values.len(), wanted.len());
                    }
                    Column { values: Arc::new(values), offset: 0, ends: Some(Arc::new(sums)) }
                }
            };
            columns.push(column);
        }
        Ok(columns)
    }

    /// All rows by column, in the form described at the top of this module.
    pub fn all_rows(&self, out: &mut Out) -> Result<()> {
        let tables = self.table_rows.len();
        let placed = tables != 1 || self.loose.is_some();
        let mut built: Vec<(&Table, Vec<Column>)> = Vec::with_capacity(tables);
        for at in 0..tables {
            let table = self.flat_table(at)?;
            let columns = self.columns(at, table, None)?;
            if placed {
                self.rows_of(at)?;
            }
            built.push((table, columns));
        }
        let mut lines = None;
        if let Some(loose) = &self.loose {
            self.rows_of(tables)?;
            lines = Some(loose.rows(self)?);
        }
        out.u32(tables as u32)?;
        out.u32(placed as u32)?;
        out.u32(lines.as_ref().map_or(0, |(_, lines)| lines.len()) as u32)?;
        for (at, (table, columns)) in built.iter().enumerate() {
            out.u32(table.rows as u32)?;
            out.u32(columns.len() as u32)?;
            out.u32(table.shape.steps.len() as u32)?;
            out.put(&table.shape.steps)?;
            if placed {
                let ordinals = self.rows_of(at)?;
                if ordinals.len() != table.rows {
                    bad!("the rows do not add up to the tables");
                }
                put_numbers(out, ordinals)?;
            }
            for column in columns {
                write_column(out, column, table.rows)?;
            }
        }
        if let Some((raw, lines)) = lines {
            let ordinals = self.rows_of(tables)?;
            if ordinals.len() != lines.len() {
                bad!("the rows do not add up to the tables");
            }
            put_numbers(out, ordinals)?;
            out.byte(b'[')?;
            for (index, &(start, end)) in lines.iter().enumerate() {
                if index > 0 {
                    out.byte(b',')?;
                }
                out.put(&raw[start as usize..end as usize])?;
            }
            out.byte(b']')?;
        }
        Ok(())
    }

    /// The rows with the given ordinals in the given order, as the text of a JSON
    /// list.
    pub fn rows(&self, wanted: &[u32], out: &mut Out) -> Result<()> {
        self.some_rows(wanted, out)
    }

    fn some_rows(&self, wanted: &[u32], out: &mut Out) -> Result<()> {
        let map = self.row_map()?;
        let tables = self.table_rows.len();
        // Per table that is asked, in the order in which the tables are first asked:
        // the indexes of the wanted rows in it.
        let mut slot_of: Vec<u32> = filled(u32::MAX, tables + 1)?;
        let mut asked: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut order: Vec<(u32, u32)> = room(wanted.len())?;
        for &ordinal in wanted {
            let ordinal = ordinal as usize;
            if ordinal >= self.count {
                bad!("no row {} in a chunk of {} rows", ordinal, self.count);
            }
            let owner = map.owners[ordinal] as usize;
            if slot_of[owner] == u32::MAX {
                slot_of[owner] = asked.len() as u32;
                asked.push((owner, Vec::new()));
            }
            let slot = slot_of[owner] as usize;
            order.push((slot as u32, asked[slot].1.len() as u32));
            asked[slot].1.push(map.place(ordinal));
        }
        enum Built<'c> {
            Table(&'c Table, Vec<Column>),
            Lines(&'c Arc<Vec<u8>>, Vec<(u32, u32)>),
        }
        let mut built: Vec<Built> = Vec::with_capacity(asked.len());
        for (at, picked) in &asked {
            if *at == tables {
                let Some(loose) = &self.loose else {
                    bad!("the rows do not add up to the tables");
                };
                let (raw, lines) = loose.picked(self, picked)?;
                built.push(Built::Lines(raw, lines));
            } else {
                let table = self.flat_table(*at)?;
                built.push(Built::Table(table, self.columns(*at, table, Some(picked))?));
            }
        }
        out.byte(b'[')?;
        for (position, &(slot, row)) in order.iter().enumerate() {
            if position > 0 {
                out.byte(b',')?;
            }
            match &built[slot as usize] {
                Built::Table(table, columns) => write_row(out, &table.shape, columns, row as usize)?,
                Built::Lines(raw, lines) => {
                    let (start, end) = lines[row as usize];
                    out.put(&raw[start as usize..end as usize])?;
                }
            }
        }
        out.byte(b']')
    }
}
