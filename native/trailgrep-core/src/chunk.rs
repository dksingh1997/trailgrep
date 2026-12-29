//! A chunk that is open: its head read, and everything else made when it is first
//! asked for, as `Chunk` of the Python reader makes it. The layout of a group, the
//! reader of its column and a table are kept once made; a stream is decompressed
//! when one of its areas is first read.

use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use memchr::memchr_iter;

use crate::bad;
use crate::directory::{self, size};
use crate::error::{declined, filled, room, Fail, Result, DEEP, MAX_ROWS, TEXT_BUDGET,
                   VALUE_BUDGET};
use crate::json::{check_utf8, items, parse, plain_size, Value, Walker};
use crate::layout::{self, Cells, Paths, Shape, Table};
use crate::nodes::{Cursor, Ints, Node, TEXT};
use crate::search::{hit_lines, FxBuild, Needle, Scratch};
use crate::streams::{unpack, Store, Stream};

const HEAD: usize = 9;                  // magic, version, CRC-32 of the rest
const STREAM: usize = 10;               // method, parameter, raw length, stored length

/// What the directory says about one group: its path and whether it holds list
/// lengths instead of values of the events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group {
    pub path: u32,
    pub hidden: bool,
}

/// The table of every row and, table after table (the loose rows last), the rows of
/// each. `filed` is for each row its place in that order.
pub struct RowMap {
    pub owners: Vec<u32>,
    pub starts: Vec<usize>,
    pub flat: Vec<u32>,
    pub filed: Vec<u32>,
}

impl RowMap {
    /// The rows of one table, ascending (the number of tables names the loose rows).
    pub fn rows_of(&self, table: usize) -> &[u32] {
        &self.flat[self.starts[table]..self.starts[table + 1]]
    }

    /// The index of a row in its table.
    pub fn place(&self, ordinal: usize) -> usize {
        self.filed[ordinal] as usize - self.starts[self.owners[ordinal] as usize]
    }
}

/// The rows that are kept whole, one JSON document per line of the text area.
pub struct Loose {
    pub count: usize,
    stream: u32,
    start: usize,
    end: usize,
    checked: OnceCell<Vec<(u32, u32)>>,
    split: OnceCell<Vec<(u32, u32)>>,
}

impl Loose {
    /// The bytes the loose rows are in, and where their text starts and ends.
    pub(crate) fn area<'c>(&self, chunk: &'c Chunk)
                           -> Result<(&'c Arc<Vec<u8>>, usize, usize)> {
        let stream = self.stream as usize;
        let raw = chunk.store.raw(stream)?;
        let (_, aux) = chunk.store.sizes(stream)?;
        let (start, end) = (aux + self.start, aux + self.end);
        if end > raw.len() || raw.len() > u32::MAX as usize {
            bad!("the text area is too short");
        }
        Ok((raw, start, end))
    }

    /// Were the loose rows read through (`rows`)?
    pub fn checked(&self) -> bool {
        self.checked.get().is_some()
    }

    /// All loose rows: the bytes they are in and where each is, every one read
    /// through once to see that it is one JSON document.
    pub fn rows<'c>(&'c self, chunk: &'c Chunk) -> Result<(&'c Arc<Vec<u8>>, &'c [(u32, u32)])> {
        self.rows_read(chunk, |line, _| check_document(line))
    }

    /// `rows`, where the reading through is left to `read`: it is given every row
    /// and where the row starts in the bytes, and must refuse a row that is not one
    /// JSON document. For a reader that walks every row anyway. `read` is not called
    /// when the rows were read through before.
    pub fn rows_read<'c>(&'c self, chunk: &'c Chunk,
                         mut read: impl FnMut(&[u8], usize) -> Result<()>)
                         -> Result<(&'c Arc<Vec<u8>>, &'c [(u32, u32)])> {
        let (raw, start, end) = self.area(chunk)?;
        if let Some(lines) = self.checked.get() {
            return Ok((raw, lines));
        }
        let text = &raw[start..end];
        if std::str::from_utf8(text).is_err() {
            check_utf8(text)?;
        }
        let mut lines: Vec<(u32, u32)> = room(self.count.min(text.len() / 2 + 1))?;
        if !text.is_empty() {
            let mut first = 0;
            for stop in memchr_iter(b'\n', text).chain(std::iter::once(text.len())) {
                if lines.len() == self.count {
                    bad!("more than {} loose rows", self.count);
                }
                read(&text[first..stop], start + first)?;
                lines.push(((start + first) as u32, (start + stop) as u32));
                first = stop + 1;
            }
        }
        if lines.len() != self.count {
            bad!("{} loose rows, expected {}", lines.len(), self.count);
        }
        Ok((raw, self.checked.get_or_init(|| lines)))
    }

    /// The loose rows at the given indexes, each read through for this.
    pub fn picked<'c>(&'c self, chunk: &'c Chunk, picked: &[usize])
                      -> Result<(&'c Arc<Vec<u8>>, Vec<(u32, u32)>)> {
        let (raw, start, end) = self.area(chunk)?;
        let lines = match self.split.get() {
            Some(lines) => lines,
            None => {
                let text = &raw[start..end];
                let mut lines: Vec<(u32, u32)> = Vec::new();
                let mut first = 0;
                for stop in memchr_iter(b'\n', text).chain(std::iter::once(text.len())) {
                    lines.push(((start + first) as u32, (start + stop) as u32));
                    first = stop + 1;
                }
                self.split.get_or_init(|| lines)
            }
        };
        let mut out = room(picked.len())?;
        for &index in picked {
            let Some(&(first, stop)) = lines.get(index) else {
                bad!("no loose row {} of {}", index, lines.len());
            };
            let line = &raw[first as usize..stop as usize];
            check_utf8(line)?;
            check_document(line)?;
            out.push((first, stop));
        }
        Ok((raw, out))
    }

    /// The loose rows (0-based, ascending) that hold the needle in a leaf.
    pub fn find(&self, chunk: &Chunk, needle: &Needle) -> Result<Vec<u32>> {
        let stream = self.stream as usize;
        let text = chunk.store.text(stream)?;
        let low = chunk.store.low(stream)?;
        hit_lines(text, low, self.start, self.end, needle, true, &mut chunk.scratch.borrow_mut())
    }
}

/// Is the line exactly one JSON document?
fn check_document(line: &[u8]) -> Result<()> {
    let mut walker = Walker::new(line);
    let mut any = false;
    while walker.next()?.is_some() {
        any = true;
    }
    if !any {
        bad!("bad JSON: an empty line");
    }
    Ok(())
}

/// What the head of a version 2 chunk says about its groups and tables.
struct Head {
    /// Per group, its entry: `[keys, kind, value count, node, stream, text offset,
    /// aux offset, side offset (, list totals)]`.
    records: Vec<Vec<Value>>,
    /// Per table: its first leaf position, counted through all tables.
    firsts: Vec<usize>,
    /// Per leaf position: the group its slot names.
    entries: Vec<u32>,
    /// Per group: the leaf positions whose slot names it, ascending.
    places: OnceCell<(Vec<u32>, Vec<u32>)>,
    /// Per table: where its skeleton is in the text of stream 1, which was read
    /// through once. A skeleton is built when its table is first asked for: a
    /// reader of a few rows needs one or two of the hundreds a chunk can have.
    skeletons: OnceCell<Vec<(usize, usize)>>,
}

impl Head {
    fn table_of(&self, place: usize) -> usize {
        self.firsts.partition_point(|&first| first <= place) - 1
    }

    /// The leaf positions whose slot names the group `number`, ascending.
    fn places(&self, number: usize) -> Result<&[u32]> {
        let (starts, places) = match self.places.get() {
            Some(found) => found,
            None => {
                let groups = self.records.len();
                let mut starts: Vec<u32> = filled(0u32, groups + 1)?;
                for &entry in &self.entries {
                    if (entry as usize) < groups {
                        starts[entry as usize + 1] += 1;
                    }
                }
                for group in 0..groups {
                    starts[group + 1] += starts[group];
                }
                let mut next = starts.clone();
                let mut places: Vec<u32> = filled(0u32, self.entries.len())?;
                for (place, &entry) in self.entries.iter().enumerate() {
                    if (entry as usize) < groups {
                        places[next[entry as usize] as usize] = place as u32;
                        next[entry as usize] += 1;
                    }
                }
                self.places.get_or_init(|| (starts, places))
            }
        };
        Ok(&places[starts[number] as usize..starts[number + 1] as usize])
    }
}

/// The dotted field paths of the rows kept by column, and the groups of each.
pub struct Fields {
    /// Per field: its dotted path, as its value and as it is written in a literal.
    pub names: Vec<(Vec<u8>, Vec<u8>)>,
    pub groups: Vec<Vec<u32>>,
    by: HashMap<Vec<u8>, usize>,
}

impl Fields {
    /// The groups of values of a dotted path, in canonical order.
    pub fn of(&self, path: &[u8]) -> &[u32] {
        match self.by.get(path) {
            Some(&field) => &self.groups[field],
            None => &[],
        }
    }
}

/// For every group that holds values of its own: which of them hold a needle.
pub type GroupHits = Vec<Option<Arc<Vec<u32>>>>;

pub struct Chunk<'a> {
    pub count: usize,
    pub store: Store<'a>,
    pub paths: RefCell<Paths>,
    pub groups: Vec<Group>,
    pub table_rows: Vec<usize>,
    tables: Vec<OnceCell<Table>>,
    cells: Vec<OnceCell<Cells>>,
    nodes: Vec<OnceCell<Node>>,
    /// Per group: its node is made, and bound to the group it names if it names one.
    made: Vec<Cell<bool>>,
    head: Option<Head>,
    rowmap: Option<Ints>,
    pub loose: Option<Loose>,
    map: OnceCell<RowMap>,
    ends: RefCell<HashMap<(u32, u32), Arc<Vec<u32>>, FxBuild>>,
    fields: OnceCell<Fields>,
    pub(crate) hits: RefCell<Vec<(Vec<u8>, Arc<GroupHits>)>>,
    pub scratch: RefCell<Scratch>,
    kept: Cell<u64>,
    text: Cell<u64>,
    spent: Cell<u64>,
    /// How many values this chunk may have decoded, and how many bytes of text
    /// written out (see `budgets`).
    value_budget: u64,
    text_budget: u64,
}

/// How much a chunk of so many bytes may have decoded here: values, and bytes of
/// text written out from packed forms. A column can say that it holds any number of
/// values without a byte to show for them (one value for every row, numbers that
/// count up), so what a chunk claims is held against its size: 64 values and a
/// kilobyte of text for each of its bytes, never less than four million values and
/// 64 MiB, never more than the limits of `error`. A chunk that needs more is left to
/// the Python reader. (Eight thousand rows of five hundred leaves fit in the least.)
fn budgets(bytes: usize) -> (u64, u64) {
    let bytes = bytes as u64;
    (bytes.saturating_mul(64).clamp(1 << 22, VALUE_BUDGET),
     bytes.saturating_mul(1024).clamp(1 << 26, TEXT_BUDGET))
}

fn stream_header(data: &[u8], at: usize) -> (u8, u8, usize, usize) {
    let word = |at: usize| {
        u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]) as usize
    };
    (data[at], data[at + 1], word(at + 2), word(at + 6))
}

fn cells_of<T>(count: usize) -> Vec<OnceCell<T>> {
    (0..count).map(|_| OnceCell::new()).collect()
}

impl<'a> Chunk<'a> {
    /// Read the bytes `encode_chunk` wrote, in either format version. The checksum of
    /// the whole chunk is checked here. Of a version 2 chunk only the head is
    /// decompressed here.
    pub fn open(data: &'a [u8]) -> Result<Chunk<'a>> {
        if data.len() < HEAD + STREAM || &data[..4] != b"TGCK" {
            return Err(Fail::Corrupt("not a chunk: no b'TGCK' magic".to_string()));
        }
        let version = data[4];
        if version != 1 && version != 2 {
            return Err(Fail::Corrupt(format!(
                "a chunk of format version {}; this code reads versions 1 and 2", version)));
        }
        let checksum = u32::from_le_bytes([data[5], data[6], data[7], data[8]]);
        if crc32fast::hash(&data[HEAD..]) != checksum {
            bad!("the checksum does not match");
        }
        if version == 1 {
            Chunk::open_one(data)
        } else {
            Chunk::open_two(data)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new(bytes: usize, count: usize, store: Store<'a>, paths: Paths, groups: Vec<Group>,
           table_rows: Vec<usize>, head: Option<Head>, rowmap: Option<Ints>,
           loose: Option<Loose>) -> Chunk<'a> {
        let (value_budget, text_budget) = budgets(bytes);
        Chunk {
            count,
            store,
            paths: RefCell::new(paths),
            tables: cells_of(table_rows.len()),
            cells: cells_of(groups.len()),
            nodes: cells_of(groups.len()),
            made: (0..groups.len()).map(|_| Cell::new(false)).collect(),
            groups,
            table_rows,
            head,
            rowmap,
            loose,
            map: OnceCell::new(),
            ends: RefCell::new(HashMap::default()),
            fields: OnceCell::new(),
            hits: RefCell::new(Vec::new()),
            scratch: RefCell::new(Scratch::default()),
            kept: Cell::new(0),
            text: Cell::new(0),
            spent: Cell::new(0),
            value_budget,
            text_budget,
        }
    }

    /// A chunk that is nothing but the three areas of one stream (`main` is the aux
    /// area, then the text): what the writer reads a node back from before it keeps
    /// it. It has no groups, so a node that names another group is not read from it.
    pub fn of_areas(main: Vec<u8>, aux: usize, side: &'a [u8]) -> Chunk<'a> {
        let store = Store::new(vec![Stream::filled(main, aux)], Cow::Borrowed(side));
        let mut chunk = Chunk::new(0, 0, store, Paths::new(), Vec::new(), Vec::new(), None, None,
                                   None);
        // What is read back was just written from as many values.
        chunk.value_budget = VALUE_BUDGET;
        chunk.text_budget = TEXT_BUDGET;
        chunk
    }

    /// A version 1 chunk: both streams are decompressed and the whole layout is read.
    fn open_one(data: &'a [u8]) -> Result<Chunk<'a>> {
        let head = HEAD + 2 * STREAM;
        if data.len() < head {
            bad!("{} bytes are no version 1 chunk", data.len());
        }
        let (method, parameter, raw, stored) = stream_header(data, HEAD);
        let (side_method, side_parameter, side_raw, side_stored) =
            stream_header(data, HEAD + STREAM);
        if (head + stored) as u64 + side_stored as u64 != data.len() as u64 {
            bad!("{} bytes, the header says {}", data.len(),
                 (head + stored) as u64 + side_stored as u64);
        }
        let mut main = unpack(method, parameter, &data[head..head + stored], raw)?;
        let side = unpack(side_method, side_parameter, &data[head + stored..], side_raw)?;
        if main.len() < 4 {
            bad!("no directory");
        }
        let length = u32::from_le_bytes([main[0], main[1], main[2], main[3]]) as usize;
        let start = 4 + length;
        if start > main.len() {
            bad!("a directory of {} bytes", length);
        }
        let directory = directory::read_one(&main[4..start])?;
        if directory.aux_size > main.len() - start {
            bad!("an aux area of {} bytes", directory.aux_size);
        }
        let aux_size = directory.aux_size;
        let text_size = main.len() - start - aux_size;
        main.drain(..start);                    // what is left: the aux area, then the text
        let mut paths = Paths::new();
        let mut tables = Vec::with_capacity(directory.tables.len());
        let mut total = directory.loose_count;
        for (rows, tokens, totals) in &directory.tables {
            let shape = Shape::read(tokens, &mut paths)?;
            tables.push(Table::with_totals(shape, *rows, totals)?);
            total = total.saturating_add(*rows);
        }
        let count = directory.count;
        if total != count {
            bad!("the tables do not add up to {} rows", count);
        }
        let cells = layout::layout(&mut tables, &paths)?;
        if directory.nodes.len() != cells.len() {
            bad!("{} column groups, the skeletons need {}", directory.nodes.len(), cells.len());
        }
        let mut cursor = Cursor::new(0, [text_size, aux_size, side.len()], [0, 0, 0]);
        let rowmap = match &directory.rowmap {
            Some(entry) => Some(Ints::read(entry, count, &mut cursor)?),
            None => None,
        };
        let mut nodes = Vec::with_capacity(cells.len());
        for (entry, group) in directory.nodes.iter().zip(&cells) {
            nodes.push(Node::read(entry, group.count, &mut cursor, 0)?);
        }
        let mut loose = None;
        if directory.loose_count > 0 {
            let length = size(&directory.loose_size)?;
            let start = cursor.take(TEXT, length)?;
            loose = Some(Loose {
                count: directory.loose_count,
                stream: 0,
                start,
                end: start + length,
                checked: OnceCell::new(),
                split: OnceCell::new(),
            });
        }
        cursor.finish()?;
        if count > MAX_ROWS {
            return Err(declined("a chunk of more rows than the native reader takes"));
        }
        let store = Store::new(vec![Stream::filled(main, aux_size)], Cow::Owned(side));
        let groups = cells.iter().map(|group| Group { path: group.path, hidden: group.hidden })
            .collect();
        let table_rows = tables.iter().map(|table| table.rows).collect();
        let chunk = Chunk::new(data.len(), count, store, paths, groups, table_rows, None, rowmap,
                               loose);
        for (slot, table) in chunk.tables.iter().zip(tables) {
            let _ = slot.set(table);
        }
        for (slot, group) in chunk.cells.iter().zip(cells) {
            let _ = slot.set(group);
        }
        for (slot, node) in chunk.nodes.iter().zip(nodes) {
            let _ = slot.set(node);
        }
        for number in 0..chunk.nodes.len() {
            chunk.bind(number)?;
            chunk.made[number].set(true);
        }
        Ok(chunk)
    }

    /// A version 2 chunk: the head is decompressed and read; everything else waits.
    fn open_two(data: &'a [u8]) -> Result<Chunk<'a>> {
        let (method, parameter, raw, stored) = stream_header(data, HEAD);
        let start = HEAD + STREAM;
        if start + stored > data.len() {
            bad!("a head of {} bytes in {}", stored, data.len());
        }
        let main = unpack(method, parameter, &data[start..start + stored], raw)?;
        if main.len() < 4 {
            bad!("no directory");
        }
        let length = u32::from_le_bytes([main[0], main[1], main[2], main[3]]) as usize;
        let at = 4 + length;
        if at > main.len() {
            bad!("a directory of {} bytes", length);
        }
        let directory = directory::read_two(&main[4..at])?;
        let width = directory.width;
        let mut firsts = Vec::with_capacity(directory.widths.len() + 1);
        let mut slots = 0usize;
        firsts.push(0);
        for &positions in &directory.widths {
            slots = slots.saturating_add(positions);
            firsts.push(slots);
        }
        let aux_end = slots.checked_mul(width)
            .and_then(|bytes| bytes.checked_add(at))
            .and_then(|slots_end| slots_end.checked_add(directory.aux_size));
        let aux_end = match aux_end {
            Some(aux_end) if aux_end <= main.len() => aux_end,
            _ => bad!("a head of {} bytes, its areas need more", main.len()),
        };
        let slots_end = aux_end - directory.aux_size;
        // The streams follow the head, one after the other, and the side area follows
        // them.
        let mut offset = Some(start + stored);
        for entry in &directory.streams {
            offset = offset.and_then(|offset| offset.checked_add(entry.stored));
        }
        match offset.and_then(|offset| offset.checked_add(directory.side_size)) {
            Some(end) if end == data.len() => {}
            _ => bad!("{} bytes, the head says otherwise", data.len()),
        }
        if directory.streams.is_empty() {
            bad!("no stream of skeletons");
        }
        let mut streams = Vec::with_capacity(directory.streams.len() + 1);
        streams.push(Stream::filled(main[slots_end..].to_vec(), directory.aux_size));
        let mut offset = start + stored;
        for entry in &directory.streams {
            streams.push(Stream::new(entry.method, entry.parameter,
                                     &data[offset..offset + entry.stored], entry.aux, entry.text));
            offset += entry.stored;
        }
        let store = Store::new(streams, Cow::Borrowed(&data[offset..]));
        let mut entries: Vec<u32> = room(slots)?;
        for slot in main[at..slots_end].chunks_exact(width) {
            let mut word = [0u8; 4];
            word[..width].copy_from_slice(slot);
            entries.push(u32::from_le_bytes(word));
        }
        let mut paths = Paths::new();
        let mut groups = Vec::with_capacity(directory.records.len());
        let mut records = Vec::with_capacity(directory.records.len());
        for record in directory.records {
            let mut path = 0;
            for key in &record.keys {
                let key = paths.key(key.value(), &key.lit);
                path = paths.extend(path, key);
            }
            groups.push(Group { path, hidden: record.hidden });
            records.push(record.fields);
        }
        let count = directory.count;
        let side_size = store.side.len();
        let area = |stream: usize| -> Result<[usize; 3]> {
            let (text, aux) = store.sizes(stream)?;
            Ok([text, aux, side_size])
        };
        let rowmap = match &directory.rowmap {
            Some(entry) => {
                Some(Ints::read(entry, count, &mut Cursor::new(0, area(0)?, [0, 0, 0]))?)
            }
            None => None,
        };
        let mut loose = None;
        if directory.loose_count > 0 {
            let stream = directory.loose_stream;
            let mut cursor = Cursor::new(stream as u32, area(stream)?, [0, 0, 0]);
            let start = cursor.take(TEXT, directory.loose_size)?;
            loose = Some(Loose {
                count: directory.loose_count,
                stream: stream as u32,
                start,
                end: start + directory.loose_size,
                checked: OnceCell::new(),
                split: OnceCell::new(),
            });
        }
        if count > MAX_ROWS {
            return Err(declined("a chunk of more rows than the native reader takes"));
        }
        let head = Head {
            records,
            firsts,
            entries,
            places: OnceCell::new(),
            skeletons: OnceCell::new(),
        };
        Ok(Chunk::new(data.len(), count, store, paths, groups, directory.table_rows, Some(head),
                      rowmap, loose))
    }

    // ------------------------------------------------------------------ limits

    /// Count values that the chunk keeps decoded; beyond the budget the chunk is
    /// left to the Python reader.
    pub fn keep(&self, values: usize) -> Result<()> {
        let total = self.kept.get().saturating_add(values as u64);
        if total > self.value_budget {
            return Err(declined("more values than the native reader keeps decoded"));
        }
        self.kept.set(total);
        Ok(())
    }

    /// Is there room for so many more bytes of text written out from packed forms?
    pub fn text_room(&self, bytes: usize) -> Result<()> {
        if self.text.get().saturating_add(bytes as u64) > self.text_budget {
            return Err(declined("more text than the native reader keeps written out"));
        }
        Ok(())
    }

    /// Count bytes of text that the chunk keeps written out from packed forms.
    pub fn keep_text(&self, bytes: usize) -> Result<()> {
        self.text_room(bytes)?;
        self.text.set(self.text.get() + bytes as u64);
        Ok(())
    }

    /// Count values that one call makes on the way to its answer.
    pub fn spend(&self, values: usize) -> Result<()> {
        let total = self.spent.get().saturating_add(values as u64);
        if total > self.value_budget {
            return Err(declined("more values than the native reader makes for one answer"));
        }
        self.spent.set(total);
        Ok(())
    }

    /// A new call begins: what the last one spent is forgotten.
    pub fn begin(&self) {
        self.spent.set(0);
    }

    pub fn streams(&self) -> usize {
        self.store.streams.len()
    }

    // ------------------------------------------------------------------ what waits

    /// The layout of a group.
    pub fn cells(&self, number: usize) -> Result<&Cells> {
        let Some(slot) = self.cells.get(number) else {
            bad!("no group {} among {}", number, self.cells.len());
        };
        if let Some(found) = slot.get() {
            return Ok(found);
        }
        let cells = self.make_cells(number)?;
        Ok(slot.get_or_init(|| cells))
    }

    fn make_cells(&self, number: usize) -> Result<Cells> {
        let Some(head) = &self.head else {
            bad!("a group without its layout");
        };
        let group = self.groups[number];
        let mut cells = Cells::new(group.path, group.hidden);
        let rows = &self.table_rows;
        let own = head.places(number)?;
        let mut listed: &[u32] = &[];
        if !group.hidden && self.groups.get(number + 1)
            == Some(&Group { path: group.path, hidden: true })
        {
            listed = head.places(number + 1)?;
        }
        if listed.is_empty() {
            for &place in own {
                let table = head.table_of(place as usize);
                cells.add(table as u32, (place as usize - head.firsts[table]) as u32, rows[table],
                          None)?;
            }
            cells.places = own.to_vec();
        } else {
            // Scalars and lists of scalars under one path: the cells follow each other
            // by leaf position, and the lengths of a list cell are in the next group.
            let totals = match head.records[number + 1].get(8).and_then(Value::list) {
                Some(totals) if totals.len() == listed.len() => totals,
                _ => bad!("list totals that do not fit {} list columns", listed.len()),
            };
            let (mut mine, mut theirs, mut beside) = (0, 0, 0usize);
            while mine < own.len() || theirs < listed.len() {
                let scalar = theirs == listed.len()
                    || (mine < own.len() && own[mine] < listed[theirs]);
                let place = if scalar { own[mine] } else { listed[theirs] };
                let table = head.table_of(place as usize);
                let slot = (place as usize - head.firsts[table]) as u32;
                if scalar {
                    cells.add(table as u32, slot, rows[table], None)?;
                    mine += 1;
                } else {
                    cells.add(table as u32, slot, size(&totals[theirs])?, Some(beside))?;
                    beside = beside.saturating_add(rows[table]);
                    theirs += 1;
                }
                cells.places.push(place);
            }
        }
        if head.records[number].get(2) != Some(&Value::Int(cells.count as i128)) {
            bad!("group {} has {} values, the head says otherwise", number, cells.count);
        }
        Ok(cells)
    }

    /// A shape table.
    pub fn table(&self, at: usize) -> Result<&Table> {
        let Some(slot) = self.tables.get(at) else {
            bad!("no table {} among {}", at, self.tables.len());
        };
        if let Some(found) = slot.get() {
            return Ok(found);
        }
        let table = self.make_table(at)?;
        Ok(slot.get_or_init(|| table))
    }

    /// A table whose rows this reader may write out, which it leaves to the Python
    /// reader when the shape is nested deeper than `json.loads` reads.
    pub fn flat_table(&self, at: usize) -> Result<&Table> {
        let table = self.table(at)?;
        if table.shape.depth > DEEP {
            return Err(declined("a shape nested deeper than the native reader writes out"));
        }
        Ok(table)
    }

    fn make_table(&self, at: usize) -> Result<Table> {
        let Some(head) = &self.head else {
            bad!("a table without its skeleton");
        };
        let text = self.store.text(1)?;
        let skeletons = match head.skeletons.get() {
            Some(skeletons) => skeletons,
            None => {
                let skeletons = match items(text)? {
                    Some(skeletons) if skeletons.len() == self.table_rows.len() => skeletons,
                    _ => bad!("the skeletons do not fit the tables"),
                };
                head.skeletons.get_or_init(|| skeletons)
            }
        };
        let (start, end) = skeletons[at];
        let shape = Shape::read(&parse(&text[start..end])?, &mut self.paths.borrow_mut())?;
        let first = head.firsts[at];
        if shape.paths.len() != head.firsts[at + 1] - first {
            bad!("a skeleton with {} leaf positions, the head says {}", shape.paths.len(),
                 head.firsts[at + 1] - first);
        }
        let mut values = Vec::with_capacity(shape.paths.len());
        let mut sizes = Vec::with_capacity(shape.paths.len());
        let mut lengths = Vec::with_capacity(shape.paths.len());
        for (slot, &path) in shape.paths.iter().enumerate() {
            let place = first + slot;
            let listed = shape.lists[slot];
            let wrong = || Fail::Corrupt(format!(
                "corrupt chunk: leaf position {} of table {} is not in the group of its path",
                slot, at));
            let entry = head.entries[place] as usize;
            let number = if listed { entry.checked_sub(1).ok_or_else(wrong)? } else { entry };
            if self.groups.get(number) != Some(&Group { path, hidden: false })
                || (listed && self.groups.get(number + 1) != Some(&Group { path, hidden: true }))
            {
                return Err(wrong());
            }
            let cells = self.cells(number)?;
            let cell = cells.places.partition_point(|&other| (other as usize) < place);
            if cells.places.get(cell).map(|&other| other as usize) != Some(place)
                || listed != cells.lengths[cell].is_some()
            {
                return Err(wrong());
            }
            values.push((number as u32, cells.starts[cell]));
            sizes.push(cells.size(cell));
            lengths.push(cells.lengths[cell].map(|beside| (number as u32 + 1, beside)));
        }
        Ok(Table { shape, rows: self.table_rows[at], sizes, values, lengths })
    }

    /// The reader of a group's column, made from its entry and bound to the group
    /// it names, if it names one.
    pub fn node(&self, number: usize) -> Result<&Node> {
        let Some(slot) = self.nodes.get(number) else {
            bad!("no group {} among {}", number, self.nodes.len());
        };
        if !self.made[number].get() {
            self.make_node(number)?;
        }
        match slot.get() {
            Some(node) => Ok(node),
            None => bad!("a group without its column"),
        }
    }

    /// The node of a group as its entry gives it, not yet bound to another group.
    fn parsed(&self, number: usize) -> Result<&Node> {
        if let Some(found) = self.nodes[number].get() {
            return Ok(found);
        }
        let Some(head) = &self.head else {
            bad!("a group without its column");
        };
        let record = &head.records[number];
        let field = |at: usize| -> Result<usize> {
            match record.get(at) {
                Some(value) => size(value),
                None => bad!("bad group entry"),
            }
        };
        let stream = field(4)?;
        let (text, aux) = self.store.sizes(stream)?;
        let mut cursor = Cursor::new(stream as u32, [text, aux, self.store.side.len()],
                                     [field(5)?, field(6)?, field(7)?]);
        cursor.inside(number)?;
        let Some(entry) = record.get(3) else {
            bad!("bad group entry");
        };
        let node = Node::read(entry, field(2)?, &mut cursor, 0)?;
        Ok(self.nodes[number].get_or_init(|| node))
    }

    /// Make the node of a group, and before it the node of the group it names, and
    /// so on: one after the other, however long that chain is.
    fn make_node(&self, number: usize) -> Result<()> {
        let groups = self.nodes.len();
        let mut chain = vec![number];
        let mut seen: HashSet<usize, FxBuild> = HashSet::default();
        loop {
            let at = chain[chain.len() - 1];
            match self.parsed(at)?.base() {
                Some(base) if base < groups && base != at && !self.made[base].get() => {
                    if chain.len() == 1 {
                        seen.insert(at);
                    }
                    if !seen.insert(base) {
                        bad!("a group that is given by itself");
                    }
                    chain.push(base);
                }
                _ => break,
            }
        }
        while let Some(at) = chain.pop() {
            // The head says in two places how many values a group holds; they are
            // held against each other before anything of that size is made.
            self.cells(at)?;
            self.bind(at)?;
            self.made[at].set(true);
        }
        Ok(())
    }

    /// Tell a node that takes its values from another group where that group holds
    /// the tables of this one. The node of that group is made already.
    fn bind(&self, number: usize) -> Result<()> {
        let Some(node) = self.nodes[number].get() else {
            bad!("a group without its column");
        };
        let Some(base) = node.base() else {
            return Ok(());
        };
        let other = match self.nodes.get(base).and_then(OnceCell::get) {
            Some(other) if base != number => other,
            _ => bad!("group {} is given by group {}", number, base),
        };
        if matches!(node, Node::Seq(_)) {
            return node.bind(other, None);
        }
        if other.is_same() || (node.is_same() && self.groups[base].hidden
                               != self.groups[number].hidden) {
            bad!("group {} is given by group {}", number, base);
        }
        match layout::spans(self.cells(base)?, self.cells(number)?) {
            Some(spans) => node.bind(other, Some(spans)),
            None => bad!("group {} is given by a group without its tables", number),
        }
    }

    // ------------------------------------------------------------------ rows

    /// Which table every row is in, and the rows of every table.
    pub fn row_map(&self) -> Result<&RowMap> {
        if let Some(found) = self.map.get() {
            return Ok(found);
        }
        let tables = self.table_rows.len();
        let mut sizes: Vec<usize> = filled(0usize, tables + 1)?;
        let owners: Vec<u32> = match &self.rowmap {
            None => {
                sizes[0] = self.count;
                filled(0u32, self.count)?
            }
            Some(rowmap) => {
                let stored = rowmap.values(self)?;
                let mut owners = room(stored.len())?;
                for &owner in stored.iter() {
                    if owner > tables as u64 {
                        bad!("the rows do not add up to the tables");
                    }
                    sizes[owner as usize] += 1;
                    owners.push(owner as u32);
                }
                owners
            }
        };
        let loose = self.loose.as_ref().map_or(0, |loose| loose.count);
        if sizes[..tables] != self.table_rows[..] || sizes[tables] != loose {
            bad!("the rows do not add up to the tables");
        }
        let mut starts: Vec<usize> = Vec::with_capacity(tables + 2);
        let mut total = 0;
        starts.push(0);
        for &rows in &sizes {
            total += rows;
            starts.push(total);
        }
        let mut next = starts.clone();
        let mut flat: Vec<u32> = filled(0u32, owners.len())?;
        let mut filed: Vec<u32> = filled(0u32, owners.len())?;
        for (ordinal, &owner) in owners.iter().enumerate() {
            let place = next[owner as usize];
            flat[place] = ordinal as u32;
            filed[ordinal] = place as u32;
            next[owner as usize] += 1;
        }
        Ok(self.map.get_or_init(|| RowMap { owners, starts, flat, filed }))
    }

    /// The rows of one table (the number of tables names the loose rows).
    pub fn rows_of(&self, table: usize) -> Result<&[u32]> {
        Ok(self.row_map()?.rows_of(table))
    }

    /// For things that are listed table after table (the rows of table 0 in their
    /// order, then those of table 1, ..., the loose rows last): for every row of the
    /// chunk its place in that list, or None when the list is in the order of the
    /// rows. `filed` is how many things are listed.
    pub fn in_rows(&self, filed: usize) -> Result<Option<&[u32]>> {
        if filed != self.count {
            bad!("{} rows by table, expected {}", filed, self.count);
        }
        if self.rowmap.is_none() {
            if self.table_rows.len() + self.loose.is_some() as usize > 1 {
                bad!("the rows do not add up to the tables");
            }
            return Ok(None);                    // one table, or loose rows only
        }
        Ok(Some(&self.row_map()?.filed))
    }

    /// For the column of scalar lists at one leaf position of a table: where the
    /// items of each row end. `group` and `offset` say where its lengths are, `total`
    /// how many items it has.
    pub fn item_ends(&self, at: usize, slot: usize, group: usize, offset: usize, total: usize)
                     -> Result<Arc<Vec<u32>>> {
        let key = (at as u32, slot as u32);
        if let Some(found) = self.ends.borrow().get(&key) {
            return Ok(found.clone());
        }
        let rows = self.table_rows[at];
        let values = self.node(group)?.values(self)?;
        let Some(lengths) = offset.checked_add(rows).and_then(|end| values.spans.get(offset..end))
        else {
            bad!("list lengths that are not there");
        };
        let mut ends: Vec<u32> = room(rows)?;
        let mut sum = 0usize;
        for &(start, end) in lengths {
            let Some(length) = plain_size(&values.buf[start as usize..end as usize]) else {
                bad!("list lengths do not add up");
            };
            sum = sum.saturating_add(length);
            if sum > u32::MAX as usize {
                return Err(declined("a column of more than 2**32 list items"));
            }
            ends.push(sum as u32);
        }
        if sum != total {
            bad!("list lengths do not add up");
        }
        let ends = Arc::new(ends);
        self.ends.borrow_mut().insert(key, ends.clone());
        Ok(ends)
    }

    // ------------------------------------------------------------------ fields

    /// The groups of values of every dotted field path, in canonical order.
    pub fn fields(&self) -> &Fields {
        self.fields.get_or_init(|| {
            let paths = self.paths.borrow();
            let mut fields = Fields { names: Vec::new(), groups: Vec::new(), by: HashMap::new() };
            for (number, group) in self.groups.iter().enumerate() {
                if group.hidden {
                    continue;
                }
                // The dotted path as `trailgrep.core.flatten` names it: none under a
                // top-level `_all`, or with nothing but empty keys above.
                let mut dotted: Vec<u8> = Vec::new();
                let mut written: Vec<u8> = Vec::new();
                let mut named = true;
                for key in paths.keys(group.path) {
                    let value = paths.value(key);
                    if dotted.is_empty() {
                        if value == b"_all" {
                            named = false;
                            break;
                        }
                        dotted.extend_from_slice(value);
                        written.extend_from_slice(paths.lit(key));
                    } else {
                        dotted.push(b'.');
                        dotted.extend_from_slice(value);
                        written.push(b'.');
                        written.extend_from_slice(paths.lit(key));
                    }
                }
                if !named || dotted.is_empty() {
                    continue;
                }
                match fields.by.get(&dotted) {
                    Some(&field) => fields.groups[field].push(number as u32),
                    None => {
                        fields.by.insert(dotted.clone(), fields.names.len());
                        fields.names.push((dotted, written));
                        fields.groups.push(vec![number as u32]);
                    }
                }
            }
            fields
        })
    }
}
