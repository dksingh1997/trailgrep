//! The chunk writer: rows, handed over as the text of one JSON list of objects, into
//! the bytes of a version 2 chunk. It follows `codec._plan` and `codec._write_two`
//! step by step, so that the same rows give the same tables, the same groups, the
//! same form for every group and the same streams as the Python writer gives.
//!
//! The literals are not written again: a leaf, a key and a row that is kept whole
//! are the bytes they have in the text that came in, which `json.dumps` wrote with
//! `ensure_ascii=False` and the separators `,` and `:` (what the Python writer
//! itself writes them with).
//!
//! What this writer does not take on it declines, and the Python writer encodes the
//! rows: text that is no list of objects, events nested deeper than Python allows.
//!
//! The two parts that cost the most are done on several threads when a chunk is
//! large enough to pay for them: choosing the form of every group, and compressing
//! the streams. Both are made of pieces that do not depend on each other, and the
//! answers are put together in the order of the pieces, so the bytes of a chunk do
//! not depend on how many threads wrote it.

use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use memchr::memchr;

use crate::deflate::raw_deflate;
use crate::error::{declined, Result, MAX_OUTPUT};
use crate::json::{check_utf8, parse, Token, Walker};
use crate::layout::{layout, Cells, Paths, Shape, Table};
use crate::lzma::raw_lzma2_encode;
use crate::pack::{ints_pack, lean_on, map_on, pack_group, pack_quick, split, Numbered, Numbers,
                  Pack};
use crate::search::{hash_bytes, FxBuild};
use crate::streams::{LZMA, RAW_DEFLATE, STORED};

const NONE: u32 = u32::MAX;
const HEAD: usize = 9;                  // magic, version, CRC-32 of the rest
const STREAM: usize = 10;               // method, parameter, raw length, stored length

// Skeleton tokens as they are stored, and as a signature holds them.
const END: u8 = 0;
const DICT: u8 = 1;
const LIST: u8 = 2;
const LEAF: u8 = 3;
const ITEMS: u8 = 4;

/// An event nested deeper than this is refused by the Python writer.
const DEPTH_LIMIT: usize = 100_000;

/// How many numbers `Options::read` takes.
pub const OPTIONS: usize = 20;
/// The most threads one chunk is written on, whatever the caller asks for.
const MOST_THREADS: usize = 64;
/// What `Options::default` has for `auto_threads` and `thread_bytes`; the caller
/// hands over its own (`TRAILGREP_CHUNK_WRITE_THREADS_AUTO`,
/// `TRAILGREP_CHUNK_WRITE_THREAD_BYTES`).
const OWN_THREADS: usize = 4;
const THREAD_BYTES: usize = 1 << 18;

/// What the Python writer takes from its arguments and from the constants of
/// `codec.py`. They are handed over with every call, so that there is one place
/// where they are set.
#[derive(Debug, Clone, PartialEq)]
pub struct Options {
    /// The effort: "dense" (the lightest form of every group) or "fast".
    pub dense: bool,
    /// No LZMA2 on any stream.
    pub deflate_only: bool,
    /// A stream is deflated when that is at most this share larger than LZMA2.
    pub deflate_within: f64,
    pub deflate_level: i32,
    /// A group of at most this many bytes goes into the head.
    pub inline: usize,
    /// A group of at least this many bytes gets a stream of its own; smaller ones
    /// share streams of about this size.
    pub bundle: usize,
    /// A group goes to the stream that holds this share of its lines already.
    pub kin: f64,
    pub kin_bytes: usize,
    pub kin_lines: usize,
    /// A skeleton with fewer rows has them kept whole, unless it is deeper than
    /// `loose_depth`.
    pub table_rows: usize,
    pub loose_depth: usize,
    pub fixed_rows: usize,
    pub fixed_bits: usize,
    pub fixed_shapes: usize,
    pub random_share: f64,
    pub small_dict: usize,
    pub probe: usize,
    /// On how many threads a large chunk is written; 0 leaves it to the writer (as
    /// many as the process may use, `auto_threads` at most).
    pub threads: usize,
    /// The most threads the writer takes when the number is left to it.
    pub auto_threads: usize,
    /// A chunk with less text than this in its groups is written on one thread:
    /// starting threads would cost more than they save.
    pub thread_bytes: usize,
}

impl Default for Options {
    /// The values `codec.py` has.
    fn default() -> Options {
        Options {
            dense: true,
            deflate_only: false,
            deflate_within: 0.30,
            deflate_level: 6,
            inline: 64,
            bundle: 1 << 16,
            kin: 0.5,
            kin_bytes: 512,
            kin_lines: 256,
            table_rows: 2,
            loose_depth: 64,
            fixed_rows: 32,
            fixed_bits: 32,
            fixed_shapes: 16,
            random_share: 0.75,
            small_dict: 256,
            probe: 512,
            threads: 1,
            auto_threads: OWN_THREADS,
            thread_bytes: THREAD_BYTES,
        }
    }
}

impl Options {
    /// The options from the numbers `native.py` passes, in the order of the fields.
    /// Numbers that the Python writer would not take either are declined, so that
    /// it is the Python writer that says so.
    pub fn read(values: &[f64]) -> Result<Options> {
        if values.len() != OPTIONS {
            return Err(declined("the writer was given another number of options"));
        }
        let whole = |at: usize| -> Result<usize> {
            let value = values[at];
            if (0.0..=9e15).contains(&value) && value.fract() == 0.0 {
                Ok(value as usize)
            } else {
                Err(declined("a writer option that is no count"))
            }
        };
        let flag = |at: usize| -> Result<bool> { Ok(whole(at)? != 0) };
        let options = Options {
            dense: flag(0)?,
            deflate_only: flag(1)?,
            deflate_within: values[2],
            deflate_level: whole(3)? as i32,
            inline: whole(4)?,
            bundle: whole(5)?,
            kin: values[6],
            kin_bytes: whole(7)?,
            kin_lines: whole(8)?,
            table_rows: whole(9)?,
            loose_depth: whole(10)?,
            fixed_rows: whole(11)?,
            fixed_bits: whole(12)?,
            fixed_shapes: whole(13)?,
            random_share: values[14],
            small_dict: whole(15)?,
            probe: whole(16)?,
            threads: whole(17)?,
            auto_threads: whole(18)?,
            thread_bytes: whole(19)?,
        };
        if options.deflate_level > 9 || options.kin_lines == 0 || options.auto_threads == 0 {
            return Err(declined("a writer option that zlib or the writer does not take"));
        }
        Ok(options)
    }

    /// On how many threads a piece of work of so many bytes is done. Left to the
    /// writer, it is as many as the process may use (the processors it is bound to,
    /// and no more than the CPU quota of its container), `auto_threads` at most.
    fn threads_for(&self, bytes: usize) -> usize {
        if bytes < self.thread_bytes {
            1
        } else if self.threads == 0 {
            std::thread::available_parallelism().map_or(1, |found| found.get())
                .min(self.auto_threads).min(MOST_THREADS)
        } else {
            self.threads.min(MOST_THREADS)
        }
    }
}

fn push_number(out: &mut Vec<u8>, number: usize) {
    out.extend_from_slice(number.to_string().as_bytes());
}

/// `work(0)`, `work(1)`, ... up to `count`, on up to `threads` threads, and what
/// they gave in that order. The first error in that order is the error.
fn in_order<T: Send>(count: usize, threads: usize, work: impl Fn(usize) -> Result<T> + Sync)
                     -> Result<Vec<T>> {
    let threads = threads.min(count);
    if threads <= 1 {
        return (0..count).map(work).collect();
    }
    let next = AtomicUsize::new(0);
    let mut slots: Vec<Option<Result<T>>> = (0..count).map(|_| None).collect();
    std::thread::scope(|scope| {
        let (next, work) = (&next, &work);
        let workers: Vec<_> = (0..threads).map(|_| scope.spawn(move || {
            let mut done = Vec::new();
            loop {
                let at = next.fetch_add(1, Ordering::Relaxed);
                if at >= count {
                    return done;
                }
                done.push((at, work(at)));
            }
        })).collect();
        for worker in workers {
            match worker.join() {
                Ok(done) => {
                    for (at, answer) in done {
                        slots[at] = Some(answer);
                    }
                }
                // What a piece of work panicked with goes on to whoever called.
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
    });
    slots.into_iter()
        .map(|slot| slot.unwrap_or_else(|| Err(declined("a piece of the chunk was not written"))))
        .collect()
}

// --------------------------------------------------------------------------- rows apart

/// One row: where its text is, where its leaves start, and its skeleton.
struct Row {
    start: u32,
    end: u32,
    leaves: u32,
    skeleton: u32,
}

/// The rows taken apart: for every row its skeleton and its leaves in document
/// order. A leaf is the place of its literal in the text; a list of scalars is its
/// length (in the first number of a pair) followed by its items.
struct Split {
    rows: Vec<Row>,
    leaves: Vec<(u32, u32)>,
    /// The skeletons in the order they were first seen. A skeleton is its tokens:
    /// a key as its literal (quotes and all), the others as one byte each.
    skeletons: Vec<Box<[u8]>>,
    /// Per skeleton: its rows, ascending.
    filed: Vec<Vec<u32>>,
}

#[derive(Default)]
struct Skeletons {
    heads: HashMap<u64, u32, FxBuild>,
    next: Vec<u32>,
    kept: Vec<Box<[u8]>>,
}

impl Skeletons {
    fn number(&mut self, signature: &[u8]) -> u32 {
        let fresh = self.kept.len() as u32;
        match self.heads.entry(hash_bytes(signature)) {
            Entry::Vacant(slot) => {
                slot.insert(fresh);
            }
            Entry::Occupied(slot) => {
                let mut at = *slot.get();
                loop {
                    if &self.kept[at as usize][..] == signature {
                        return at;
                    }
                    if self.next[at as usize] == NONE {
                        break;
                    }
                    at = self.next[at as usize];
                }
                self.next[at as usize] = fresh;
            }
        }
        self.kept.push(signature.into());
        self.next.push(NONE);
        fresh
    }
}

// What is open while a row is walked: an object, a list with an object or a list in
// it, or a list that held nothing but scalars so far.
const IN_DICT: u8 = 0;
const IN_LIST: u8 = 1;
const PENDING: u8 = 2;

impl Split {
    /// As `codec._split` does it for every event: a key is a token; under it an
    /// object opens with DICT and a list that holds an object or a list with LIST,
    /// and both close with END; a list of scalars is ITEMS and one leaf; in a list,
    /// a scalar is LEAF. The object of the event itself only closes.
    fn read(text: &[u8]) -> Result<Split> {
        let mut walker = Walker::new(text);
        if walker.next()? != Some(Token::OpenList) {
            return Err(declined("rows that are no list"));
        }
        let mut out = Split {
            rows: Vec::new(),
            leaves: Vec::new(),
            skeletons: Vec::new(),
            filed: Vec::new(),
        };
        let mut skeletons = Skeletons::default();
        let mut signature: Vec<u8> = Vec::new();
        let mut open: Vec<u8> = Vec::new();
        // Where the length of the list that is PENDING goes: such a list is the
        // innermost thing that is open, so there is one at most.
        let mut pending = 0usize;
        let (mut start, mut first) = (0usize, 0usize);
        while let Some(token) = walker.next()? {
            let Some(&top) = open.last() else {
                match token {
                    Token::OpenDict => {
                        open.push(IN_DICT);
                        signature.clear();
                        start = walker.at() - 1;
                        first = out.leaves.len();
                    }
                    Token::CloseList => {}
                    _ => return Err(declined("a row that is no object")),
                }
                continue;
            };
            if top == PENDING && matches!(token, Token::OpenDict | Token::OpenList) {
                // Not a list of scalars after all: what it held are leaves of their own.
                let seen = out.leaves.len() - pending - 1;
                out.leaves.remove(pending);
                signature.push(LIST);
                signature.resize(signature.len() + seen, LEAF);
                if let Some(top) = open.last_mut() {
                    *top = IN_LIST;
                }
            }
            match token {
                Token::Key(literal) => signature.extend_from_slice(literal),
                Token::Scalar(literal, _) => {
                    if top == IN_LIST {
                        signature.push(LEAF);
                    }
                    let end = walker.at();
                    out.leaves.push(((end - literal.len()) as u32, end as u32));
                }
                Token::OpenDict => {
                    signature.push(DICT);
                    open.push(IN_DICT);
                }
                Token::OpenList => {
                    open.push(PENDING);
                    pending = out.leaves.len();
                    out.leaves.push((0, 0));
                }
                Token::CloseList => {
                    if top == PENDING {
                        signature.push(ITEMS);
                        out.leaves[pending] = ((out.leaves.len() - pending - 1) as u32, 0);
                    } else {
                        signature.push(END);
                    }
                    open.pop();
                }
                Token::CloseDict => {
                    signature.push(END);
                    open.pop();
                    if open.is_empty() {
                        let skeleton = skeletons.number(&signature);
                        if skeleton as usize == out.filed.len() {
                            if key_twice(&signature) {
                                return Err(declined("an object that has a key twice"));
                            }
                            out.filed.push(Vec::new());
                        }
                        out.filed[skeleton as usize].push(out.rows.len() as u32);
                        out.rows.push(Row {
                            start: start as u32,
                            end: walker.at() as u32,
                            leaves: first as u32,
                            skeleton,
                        });
                    }
                }
            }
            if open.len() > DEPTH_LIMIT {
                return Err(declined("an event that is nested deeper than the writer goes"));
            }
        }
        out.skeletons = skeletons.kept;
        Ok(out)
    }
}

/// Where the key literal that starts at `at` ends.
fn key_end(signature: &[u8], at: usize) -> usize {
    let mut end = at + 1;
    while end < signature.len() && signature[end] != b'"' {
        end += if signature[end] == b'\\' { 2 } else { 1 };
    }
    (end + 1).min(signature.len())
}

/// Does an object of a skeleton have a key twice? `json.dumps` writes the keys `1`
/// and `"1"` of one dict as the same text, and such a row would read back with one
/// of the two values. It is left to the Python writer, which refuses the dict.
fn key_twice(signature: &[u8]) -> bool {
    // The keys of everything that is open; a list has none.
    let mut open: Vec<Vec<&[u8]>> = vec![Vec::new()];
    let mut at = 0usize;
    while at < signature.len() {
        match signature[at] {
            b'"' => {
                let end = key_end(signature, at);
                if let Some(keys) = open.last_mut() {
                    keys.push(&signature[at..end]);
                }
                at = end;
                continue;
            }
            DICT | LIST => open.push(Vec::new()),
            END => {
                if let Some(mut keys) = open.pop() {
                    keys.sort_unstable();
                    if keys.windows(2).any(|pair| pair[0] == pair[1]) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        at += 1;
    }
    false
}

/// How many containers of a skeleton are open inside each other at its deepest.
fn depth_of(signature: &[u8]) -> usize {
    let (mut depth, mut deepest, mut at) = (1usize, 1usize, 0usize);
    while at < signature.len() {
        match signature[at] {
            b'"' => {
                at = key_end(signature, at);
                continue;
            }
            DICT | LIST => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            END => depth = depth.saturating_sub(1),
            _ => {}
        }
        at += 1;
    }
    deepest
}

/// The tokens of a skeleton as the directory holds them: the text of a JSON list.
fn tokens_of(signature: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(signature.len() * 2 + 2);
    out.push(b'[');
    let mut at = 0usize;
    while at < signature.len() {
        if out.len() > 1 {
            out.push(b',');
        }
        if signature[at] == b'"' {
            let end = key_end(signature, at);
            out.extend_from_slice(&signature[at..end]);
            at = end;
        } else {
            out.push(b'0' + signature[at]);
            at += 1;
        }
    }
    out.push(b']');
    out
}

// --------------------------------------------------------------------------- the plan

/// A chunk before it is written: the tables, the groups and the bytes of every
/// group in the form chosen for it.
struct Plan {
    count: usize,
    tables: Vec<Table>,
    paths: Paths,
    /// The skeleton tokens of every table: the text of a JSON list of lists.
    skeletons: Vec<u8>,
    cells: Vec<Cells>,
    /// Per group; None for one that repeats another.
    packs: Vec<Option<Pack>>,
    repeats: Vec<Option<usize>>,
    /// The table of every row as an ints entry and its bytes, when it is needed.
    rowmap: Option<(Vec<u8>, Vec<u8>)>,
    loose_count: usize,
    loose_text: Vec<u8>,
}

/// The columns of one table: per leaf position its literals, one per line, and for
/// a position that holds lists of scalars their lengths, one per line.
struct Columns {
    values: Vec<Vec<u8>>,
    lengths: Vec<Vec<u8>>,
}

fn columns_of(text: &[u8], split: &Split, rows: &[u32], lists: &[bool])
              -> (Columns, Vec<usize>) {
    let slots = lists.len();
    let mut values: Vec<Vec<u8>> = vec![Vec::new(); slots];
    let mut lengths: Vec<Vec<u8>> = vec![Vec::new(); slots];
    let mut totals = vec![0usize; slots];
    let put = |column: &mut Vec<u8>, place: (u32, u32)| {
        column.extend_from_slice(&text[place.0 as usize..place.1 as usize]);
        column.push(b'\n');
    };
    for &row in rows {
        let mut at = split.rows[row as usize].leaves as usize;
        for slot in 0..slots {
            if lists[slot] {
                let size = split.leaves[at].0 as usize;
                at += 1;
                push_number(&mut lengths[slot], size);
                lengths[slot].push(b'\n');
                for &place in &split.leaves[at..at + size] {
                    put(&mut values[slot], place);
                }
                at += size;
                totals[slot] += size;
            } else {
                put(&mut values[slot], split.leaves[at]);
                at += 1;
            }
        }
    }
    for column in values.iter_mut().chain(lengths.iter_mut()) {
        column.pop();                           // the newline after the last literal
    }
    let totals = totals.into_iter().zip(lists).filter(|(_, &listed)| listed)
        .map(|(total, _)| total).collect();
    (Columns { values, lengths }, totals)
}

/// What a group holds of one table: the table and which of the group's cells.
struct Run {
    table: u32,
    first: usize,
    size: usize,
}

/// A group as `_same_as` compares it: its text, where the text of each of its
/// cells is in it, and its cells table by table.
struct Held<'a> {
    text: &'a [u8],
    places: &'a [(usize, usize)],
    runs: Vec<Run>,
}

impl<'a> Held<'a> {
    fn new(cells: &Cells, text: &'a [u8], places: &'a [(usize, usize)]) -> Held<'a> {
        let mut runs: Vec<Run> = Vec::new();
        for (cell, &table) in cells.tables.iter().enumerate() {
            match runs.last_mut() {
                Some(run) if run.table == table => run.size += 1,
                _ => runs.push(Run { table, first: cell, size: 1 }),
            }
        }
        Held { text, places, runs }
    }

    fn cell(&self, at: usize) -> &'a [u8] {
        let (start, end) = self.places[at];
        &self.text[start..end]
    }

    fn mark(&self, run: &Run) -> u64 {
        let mut mark = (run.table as u64) << 32 | run.size as u64;
        for at in run.first..run.first + run.size {
            let cell = self.cell(at);
            mark = (mark.rotate_left(17) ^ hash_bytes(cell)).wrapping_mul(0x9e37_79b9_7f4a_7c15)
                ^ cell.len() as u64;
        }
        mark
    }

    /// Does this group hold, for the table of `run`, the same texts as `other` does
    /// in that run?
    fn has(&self, other: &Held, run: &Run) -> bool {
        let Ok(found) = self.runs.binary_search_by_key(&run.table, |own| own.table) else {
            return false;
        };
        let own = &self.runs[found];
        own.size == run.size
            && (0..run.size).all(|at| self.cell(own.first + at) == other.cell(run.first + at))
    }
}

/// For every group: the group it repeats, or None. A group repeats another when the
/// other has the same literals in every table of this one. The answer is never a
/// group that itself repeats one.
fn same_as(held: &[Held], hidden: &[bool]) -> Vec<Option<usize>> {
    let mut seen: HashMap<u64, Vec<u32>, FxBuild> = HashMap::default();
    for (number, group) in held.iter().enumerate() {
        for run in &group.runs {
            seen.entry(group.mark(run)).or_default().push(number as u32);
        }
    }
    let mut base: Vec<Option<usize>> = vec![None; held.len()];
    for (number, group) in held.iter().enumerate() {
        let Some(first) = group.runs.first() else {
            continue;
        };
        for &other in &seen[&group.mark(first)] {
            let other = other as usize;
            let there = &held[other];
            if other != number && hidden[other] == hidden[number]
                && (there.runs.len() > group.runs.len()
                    || (there.runs.len() == group.runs.len() && other < number))
                && group.runs.iter().all(|run| there.has(group, run))
            {
                base[number] = Some(other);
                break;
            }
        }
    }
    for number in 0..base.len() {
        let mut other = base[number];
        while let Some(next) = other.and_then(|other| base[other]) {
            other = Some(next);
        }
        base[number] = other;
    }
    base
}

impl Plan {
    /// Split the rows into tables and groups and choose the form of every group.
    fn make(text: &[u8], split: &Split, o: &Options) -> Result<Plan> {
        // Skeletons with enough rows become tables; the other rows are kept whole.
        let mut paths = Paths::new();
        let mut tables: Vec<Table> = Vec::new();
        let mut columns: Vec<Columns> = Vec::new();
        let mut skeletons = vec![b'['];
        let mut renumber: Vec<u32> = Vec::with_capacity(split.skeletons.len());
        for (signature, rows) in split.skeletons.iter().zip(&split.filed) {
            if rows.len() < o.table_rows && depth_of(signature) <= o.loose_depth {
                renumber.push(NONE);
                continue;
            }
            let tokens = tokens_of(signature);
            let shape = Shape::read(&parse(&tokens)?, &mut paths)?;
            let (held, totals) = columns_of(text, split, rows, &shape.lists);
            renumber.push(tables.len() as u32);
            if !tables.is_empty() {
                skeletons.push(b',');
            }
            skeletons.extend_from_slice(&tokens);
            tables.push(Table::with_totals(shape, rows.len(), &totals)?);
            columns.push(held);
        }
        skeletons.push(b']');
        let loose_at = tables.len() as u32;
        let owners: Vec<u64> = split.rows.iter()
            .map(|row| renumber[row.skeleton as usize].min(loose_at) as u64).collect();
        let mut loose_text: Vec<u8> = Vec::new();
        let mut loose_count = 0usize;
        for row in &split.rows {
            if renumber[row.skeleton as usize] != NONE {
                continue;
            }
            let line = &text[row.start as usize..row.end as usize];
            if memchr(b'\n', line).is_some() {
                return Err(declined("a row that is written over several lines"));
            }
            if loose_count > 0 {
                loose_text.push(b'\n');
            }
            loose_text.extend_from_slice(line);
            loose_count += 1;
        }
        // The text of every cell, filed under its group.
        let cells = layout(&mut tables, &paths)?;
        let mut texts: Vec<Vec<u8>> = vec![Vec::new(); cells.len()];
        let mut places: Vec<Vec<(usize, usize)>> = cells.iter()
            .map(|group| Vec::with_capacity(group.tables.len())).collect();
        let mut file = |group: u32, cell: &[u8]| {
            let (text, places) = (&mut texts[group as usize], &mut places[group as usize]);
            // A cell without values (lists that are all empty) adds no line.
            if !cell.is_empty() && !text.is_empty() {
                text.push(b'\n');
            }
            let start = text.len();
            text.extend_from_slice(cell);
            places.push((start, text.len()));
        };
        for (table, held) in tables.iter().zip(columns) {
            for slot in 0..table.shape.lists.len() {
                if let Some((beside, _)) = table.lengths[slot] {
                    file(beside, &held.lengths[slot]);
                }
                file(table.values[slot].0, &held.values[slot]);
            }
        }
        // Every group in its form: the lightest one, or for "fast" the first cheap one.
        let hidden: Vec<bool> = cells.iter().map(|group| group.hidden).collect();
        let repeats = {
            let held: Vec<Held> = cells.iter().zip(&texts).zip(&places)
                .map(|((group, text), places)| Held::new(group, text, places)).collect();
            same_as(&held, &hidden)
        };
        let rowmap = if !owners.is_empty()
            && (tables.len() > 1 || (loose_count > 0 && !tables.is_empty()))
        {
            Some(ints_pack(&owners)?)
        } else {
            None
        };
        let counts: Vec<usize> = cells.iter().map(|group| group.count).collect();
        let bytes: usize = texts.iter().map(Vec::len).sum();
        let made = in_order(cells.len(), o.threads_for(bytes), |number| {
            Ok(if repeats[number].is_some() {
                (None, None)                    // stored as ["e", that group]
            } else if o.dense {
                let (pack, found) = pack_group(&texts[number], counts[number], o)?;
                (Some(pack), found)
            } else {
                (Some(pack_quick(&texts[number], counts[number], o)?), None)
            })
        })?;
        let (mut packs, numbers): (Vec<Option<Pack>>, Vec<Option<Numbers>>) =
            made.into_iter().unzip();
        if o.dense {
            lean_on(&mut packs, &numbers, &cells)?;
            let texts: Vec<&[u8]> = texts.iter().map(Vec::as_slice).collect();
            map_on(&mut packs, &cells, &texts, o)?;
        }
        Ok(Plan {
            count: owners.len(),
            tables,
            paths,
            skeletons,
            cells,
            packs,
            repeats,
            rowmap,
            loose_count,
            loose_text,
        })
    }
}

// --------------------------------------------------------------------------- the bytes

/// (method, parameter, stored bytes) for every stream. "fast" deflates lightly.
/// "dense" takes the smaller of deflate and LZMA2, and deflate also when it is
/// larger by no more than the share `deflate_within`. A stream that is `quick` is
/// one that every reader needs: deflate, whatever LZMA2 would give. A stream that
/// does not get smaller is stored as it is.
fn squeeze(streams: Vec<(Vec<u8>, bool)>, o: &Options) -> Result<Vec<(u8, u8, Vec<u8>)>> {
    // Deflate and LZMA2 of one stream are two pieces of work.
    let mut jobs: Vec<(usize, bool)> = Vec::with_capacity(2 * streams.len());
    for (at, (data, quick)) in streams.iter().enumerate() {
        if !data.is_empty() {
            jobs.push((at, false));
            if o.dense && !*quick {
                jobs.push((at, true));
            }
        }
    }
    let bytes: usize = streams.iter().map(|(data, _)| data.len()).sum();
    let mut packed = in_order(jobs.len(), o.threads_for(bytes), |job| {
        let (at, lzma) = jobs[job];
        let data = &streams[at].0;
        if lzma {
            raw_lzma2_encode(data).map_err(|text| declined(&text))
        } else {
            Ok((0, raw_deflate(data, if o.dense { o.deflate_level } else { 1 })?))
        }
    })?.into_iter();
    let mut out = Vec::with_capacity(streams.len());
    let mut jobs = jobs.into_iter().peekable();
    for (at, (data, _)) in streams.into_iter().enumerate() {
        let mut chosen: Option<(u8, u8, Vec<u8>)> = None;
        while jobs.next_if(|job| job.0 == at).is_some() {
            let Some((exponent, bytes)) = packed.next() else {
                return Err(declined("a stream that was not compressed"));
            };
            chosen = match chosen {
                None => Some((RAW_DEFLATE, 0, bytes)),
                Some(deflated) if deflated.2.len() as f64
                    > bytes.len() as f64 * (1.0 + o.deflate_within) => Some((LZMA, exponent, bytes)),
                kept => kept,
            };
        }
        out.push(match chosen {
            Some(chosen) if chosen.2.len() < data.len() => chosen,
            _ => (STORED, 0, data),
        });
    }
    Ok(out)
}

/// The stream that holds most of these lines of text already, when it holds enough
/// of them (`kin`, by their bytes, on a sample of the lines); else 0.
fn kin(lines: &[&[u8]], homes: &Numbered, home_of: &[u32], o: &Options) -> usize {
    let mut votes: Vec<(u32, usize)> = Vec::new();
    let mut total = 0usize;
    for line in lines.iter().step_by((lines.len() / o.kin_lines).max(1)) {
        total += line.len();
        if let Some(found) = homes.find(line) {
            let home = home_of[found as usize];
            match votes.iter_mut().find(|vote| vote.0 == home) {
                Some(vote) => vote.1 += line.len(),
                None => votes.push((home, line.len())),
            }
        }
    }
    // Of the streams with the most bytes, the one that was voted for first.
    let mut best: Option<(u32, usize)> = None;
    for &vote in &votes {
        if best.map_or(true, |best| vote.1 > best.1) {
            best = Some(vote);
        }
    }
    match best {
        Some((home, bytes)) if bytes as f64 >= o.kin * total as f64 => home as usize,
        _ => 0,
    }
}

/// One stream while it is put together: its aux area and its text area.
#[derive(Default)]
struct Part {
    aux: Vec<u8>,
    text: Vec<u8>,
}

impl Part {
    fn size(&self) -> usize {
        self.aux.len() + self.text.len()
    }

    fn bytes(self) -> Vec<u8> {
        let mut out = self.aux;
        out.extend_from_slice(&self.text);
        out
    }
}

fn narrow(size: usize) -> Result<u32> {
    u32::try_from(size).map_err(|_| declined("a stream of more than 4 GiB"))
}

/// The bytes of a version 2 chunk: the head, the streams and the side area. A chunk
/// of more than `most` bytes is declined.
fn write_two(plan: &Plan, o: &Options, most: usize) -> Result<Vec<u8>> {
    // Stream 0 is the head, stream 1 the skeletons.
    let mut parts: Vec<Part> = vec![
        Part { aux: plan.rowmap.as_ref().map_or_else(Vec::new, |(_, aux)| aux.clone()),
               text: Vec::new() },
        Part { aux: Vec::new(), text: plan.skeletons.clone() },
    ];
    let mut side: Vec<u8> = Vec::new();
    let mut shared = 0usize;                // the stream that small groups are added to
    // A line of text -> the first stream that has it.
    let mut homes = Numbered::new(1 << 12);
    let mut home_of: Vec<u32> = Vec::new();
    let mut records: Vec<u8> = vec![b'['];
    for (number, (group, pack)) in plan.cells.iter().zip(&plan.packs).enumerate() {
        records.extend_from_slice(if number > 0 { b",[[" } else { b"[[" });
        for (at, &key) in plan.paths.keys(group.path).iter().enumerate() {
            if at > 0 {
                records.push(b',');
            }
            records.push(b'"');
            records.extend_from_slice(plan.paths.lit(key));
            records.push(b'"');
        }
        records.extend_from_slice(if group.hidden { b"],1," } else { b"],0," });
        push_number(&mut records, group.count);
        records.push(b',');
        match pack {
            None => {
                records.extend_from_slice(b"[\"e\",");
                push_number(&mut records, plan.repeats[number].unwrap_or(0));
                records.extend_from_slice(b"],0,0,0,0");
            }
            Some(pack) => {
                let weight = pack.text.len() + pack.aux.len();
                let lines = if pack.text.len() >= o.kin_bytes && o.kin <= 1.0 {
                    split(&pack.text)
                } else {
                    Vec::new()
                };
                let mut stream = if lines.is_empty() { 0 } else { kin(&lines, &homes, &home_of, o) };
                if stream != 0 {
                    // With the lines it shares.
                } else if weight <= o.inline {
                    stream = 0;
                } else if weight >= o.bundle {
                    stream = parts.len();
                    parts.push(Part::default());
                } else {
                    if shared == 0 || parts[shared].size() + weight > o.bundle {
                        shared = parts.len();
                        parts.push(Part::default());
                    }
                    stream = shared;
                }
                for line in lines {
                    if homes.number(line).1 {
                        home_of.push(stream as u32);
                    }
                }
                let part = &mut parts[stream];
                records.extend_from_slice(&pack.entry);
                for size in [stream, part.text.len(), part.aux.len(), side.len()] {
                    records.push(b',');
                    push_number(&mut records, size);
                }
                part.aux.extend_from_slice(&pack.aux);
                part.text.extend_from_slice(&pack.text);
                side.extend_from_slice(&pack.side);
            }
        }
        if group.hidden {
            // The item total of each of its list columns.
            records.extend_from_slice(b",[");
            for (at, (&table, &slot)) in group.tables.iter().zip(&group.slots).enumerate() {
                if at > 0 {
                    records.push(b',');
                }
                push_number(&mut records, plan.tables[table as usize].sizes[slot as usize]);
            }
            records.push(b']');
        }
        records.push(b']');
    }
    records.push(b']');
    let mut loose = [plan.loose_count, 0, 0];
    if plan.loose_count > 0 {
        loose = [plan.loose_count, parts.len(), plan.loose_text.len()];
        parts.push(Part { aux: Vec::new(), text: plan.loose_text.clone() });
    }
    // Every leaf position, table by table, names its group: the hidden one for a
    // position that holds lists of scalars, whose values are in the group before it.
    let width = if plan.cells.len() <= 1 << 8 { 1 } else if plan.cells.len() <= 1 << 16 { 2 }
                else { 4 };
    let mut entries: Vec<u8> = Vec::new();
    for table in &plan.tables {
        for (values, beside) in table.values.iter().zip(&table.lengths) {
            let group = beside.map_or(values.0, |beside| beside.0);
            entries.extend_from_slice(&group.to_le_bytes()[..width]);
        }
    }
    let head = parts.remove(0);
    // The loose rows are read by every `leaves`, like the head: deflate for both.
    let sizes: Vec<(usize, usize)> = parts.iter()
        .map(|part| (part.aux.len(), part.text.len())).collect();
    let streams: Vec<(Vec<u8>, bool)> = parts.into_iter().enumerate()
        .map(|(at, part)| {
            (part.bytes(), o.deflate_only || (plan.loose_count > 0 && at + 1 == loose[1]))
        })
        .collect();
    let squeezed = squeeze(streams, o)?;
    let mut packed: Vec<Vec<u8>> = Vec::with_capacity(squeezed.len());
    let mut directory: Vec<u8> = Vec::with_capacity(records.len() + 256);
    directory.push(b'[');
    push_number(&mut directory, plan.count);
    for sizes in [plan.tables.iter().map(|table| table.rows).collect::<Vec<usize>>(),
                  plan.tables.iter().map(|table| table.shape.paths.len()).collect()] {
        directory.extend_from_slice(b",[");
        for (at, &size) in sizes.iter().enumerate() {
            if at > 0 {
                directory.push(b',');
            }
            push_number(&mut directory, size);
        }
        directory.push(b']');
    }
    directory.push(b',');
    match &plan.rowmap {
        Some((entry, _)) => directory.extend_from_slice(entry),
        None => directory.extend_from_slice(b"null"),
    }
    directory.extend_from_slice(b",[");
    for (at, ((method, parameter, stored), (aux, text))) in
        squeezed.into_iter().zip(sizes).enumerate()
    {
        if at > 0 {
            directory.push(b',');
        }
        directory.push(b'[');
        for (place, size) in [method as usize, parameter as usize, stored.len(), aux, text]
            .into_iter().enumerate()
        {
            if place > 0 {
                directory.push(b',');
            }
            push_number(&mut directory, size);
        }
        directory.push(b']');
        packed.push(stored);
    }
    directory.extend_from_slice(b"],");
    directory.extend_from_slice(&records);
    directory.extend_from_slice(b",[");
    for (at, size) in loose.into_iter().enumerate() {
        if at > 0 {
            directory.push(b',');
        }
        push_number(&mut directory, size);
    }
    directory.push(b']');
    for size in [width, head.aux.len(), side.len()] {
        directory.push(b',');
        push_number(&mut directory, size);
    }
    directory.push(b']');
    let mut main: Vec<u8> = Vec::with_capacity(4 + directory.len() + entries.len() + head.size());
    main.extend_from_slice(&narrow(directory.len())?.to_le_bytes());
    main.extend_from_slice(&directory);
    main.extend_from_slice(&entries);
    main.extend_from_slice(&head.aux);
    main.extend_from_slice(&head.text);
    let raw = narrow(main.len())?;
    let Some((method, parameter, stored)) = squeeze(vec![(main, true)], o)?.pop() else {
        return Err(declined("a head that was not compressed"));
    };
    let rest: usize = packed.iter().map(Vec::len).sum::<usize>() + side.len();
    let size = HEAD + STREAM + stored.len() + rest;
    if size > most {
        return Err(declined("a chunk of more bytes than the library hands back"));
    }
    let mut out: Vec<u8> = Vec::with_capacity(size);
    out.extend_from_slice(b"TGCK\x02\0\0\0\0");
    out.extend_from_slice(&[method, parameter]);
    out.extend_from_slice(&raw.to_le_bytes());
    out.extend_from_slice(&narrow(stored.len())?.to_le_bytes());
    out.extend_from_slice(&stored);
    for stream in &packed {
        out.extend_from_slice(stream);
    }
    out.extend_from_slice(&side);
    let checksum = crc32fast::hash(&out[HEAD..]);
    out[5..HEAD].copy_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

/// The bytes of one chunk for the rows in `rows`: the text of one JSON list of
/// objects, written as `json.dumps` writes it without spaces and with every
/// character outside ASCII as it is. What `codec.encode_chunk` gives for them.
///
/// A chunk of more than `MAX_OUTPUT` bytes is declined, as every answer of this
/// library is: that is the most its callers copy out of a buffer.
pub fn encode(rows: &[u8], o: &Options) -> Result<Vec<u8>> {
    encode_within(rows, o, MAX_OUTPUT)
}

fn encode_within(rows: &[u8], o: &Options, most: usize) -> Result<Vec<u8>> {
    if rows.len() > u32::MAX as usize {
        return Err(declined("more than 4 GiB of rows"));
    }
    if std::str::from_utf8(rows).is_err() {
        check_utf8(rows)?;
    }
    let split = Split::read(rows)?;
    let plan = Plan::make(rows, &split, o)?;
    write_two(&plan, o, most)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunk::Chunk;
    use crate::error::Out;

    fn fast() -> Options {
        Options { dense: false, ..Options::default() }
    }

    /// The rows of a chunk as the reader gives them back.
    fn back(chunk: &[u8]) -> String {
        let opened = Chunk::open(chunk).unwrap();
        let wanted: Vec<u32> = (0..opened.count as u32).collect();
        let mut out = Out::new();
        opened.rows(&wanted, &mut out).unwrap();
        String::from_utf8(out.bytes).unwrap()
    }

    fn both(rows: &str) {
        for options in [Options::default(), fast(),
                        Options { deflate_only: true, ..Options::default() }] {
            let chunk = encode(rows.as_bytes(), &options).unwrap();
            assert_eq!(back(&chunk), rows, "{:?}", options);
        }
    }

    fn signature(row: &str) -> String {
        let text = format!("[{}]", row);
        let split = Split::read(text.as_bytes()).unwrap();
        String::from_utf8(tokens_of(&split.skeletons[0])).unwrap()
    }

    #[test]
    fn a_row_is_split_as_python_splits_it() {
        assert_eq!(signature(r#"{"a":1,"b":"x"}"#), r#"["a","b",0]"#);
        assert_eq!(signature("{}"), "[0]");
        assert_eq!(signature(r#"{"a":{"b":1,"c":{}},"d":[]}"#), r#"["a",1,"b","c",1,0,0,"d",4,0]"#);
        // A list of scalars is one leaf; a list with a container in it is not.
        assert_eq!(signature(r#"{"l":[1,2,3]}"#), r#"["l",4,0]"#);
        assert_eq!(signature(r#"{"l":[1,{"k":2},[3,4],[[5]],[]]}"#),
                   r#"["l",2,3,1,"k",0,4,2,4,0,4,0,0]"#);
        assert_eq!(signature(r#"{"l":[[1,2],3]}"#), r#"["l",2,4,3,0,0]"#);
        assert_eq!(signature(r#"{"q\"uote":null,"\u0000":true}"#), r#"["q\"uote","\u0000",0]"#);
        assert_eq!(depth_of(b"\"a\"\x01\"b\"\x02\x03\x00\x00\x00"), 3);
        assert_eq!(depth_of(b"\"a\\\"\x01\"\x00"), 1);
    }

    #[test]
    fn the_leaves_of_a_row_are_its_literals_in_order() {
        let text = br#"[{"a":1,"l":["x","y"],"m":[2,{"k":3}],"e":[]}]"#;
        let split = Split::read(text).unwrap();
        let literal = |at: usize| {
            let (start, end) = split.leaves[at];
            String::from_utf8_lossy(&text[start as usize..end as usize]).to_string()
        };
        assert_eq!(split.leaves.len(), 7);
        assert_eq!(literal(0), "1");
        assert_eq!(split.leaves[1], (2, 0));
        assert_eq!((literal(2), literal(3), literal(4), literal(5)),
                   ("\"x\"".to_string(), "\"y\"".to_string(), "2".to_string(), "3".to_string()));
        assert_eq!(split.leaves[6], (0, 0));
        assert_eq!((split.rows[0].start, split.rows[0].end as usize), (1, text.len() - 1));
    }

    #[test]
    fn rows_come_back_as_they_went_in() {
        both("[]");
        both("[{}]");
        both("[{},{}]");
        both(r#"[{"a":1}]"#);
        both(r#"[{"a":1,"b":"x"},{"a":2,"b":"y"},{"a":3,"b":"x"},{"c":null}]"#);
        both(r#"[{"a":[1,2],"b":{"c":[],"d":{}}},{"a":[],"b":{"c":["x"],"d":{}}},{"z":1.5}]"#);
        both(r#"[{"l":[1,{"k":2},[3,4]]},{"l":[5,{"k":6},[]]},{"l":[7,{"k":8},[9]]}]"#);
        both("[{\"t\":\"caf\u{e9}\",\"n\":NaN},{\"t\":\"\u{1f600}\",\"n\":-Infinity}]");
    }

    #[test]
    fn many_rows_take_every_form_and_come_back() {
        let mut rows = String::from("[");
        for at in 0..3000u64 {
            if at > 0 {
                rows.push(',');
            }
            let stirred = at.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            rows.push_str(&format!(
                concat!(r#"{{"time":"2026-12-20T10:{:02}:{:02}.{:03}Z","ms":{},"id":"req-{:016x}","#,
                        r#""verb":"{}","code":{},"ratio":{}.{},"user":{{"name":"user{}","#,
                        r#""groups":[{}]}},"note":"{}"}}"#),
                at / 60, at % 60, stirred % 1000,
                1_797_760_800_000u64 + at * 1000 + stirred % 1000, stirred,
                ["get", "list", "watch"][(at % 3) as usize], 200 + (at % 7) * 50, at % 9,
                at % 4 + 1, at % 20,
                if at % 5 == 0 { String::new() } else { format!("\"g{}\",\"all\"", at % 3) },
                if at % 2 == 0 { "ok" } else { "the same words over and over again" }));
            if at % 97 == 0 {
                rows.push_str(&format!(r#",{{"odd":{},"only":[{{"here":true}}]}}"#, at));
            }
        }
        rows.push_str(r#",{"alone":"a row of its own"}]"#);
        both(&rows);
        let chunk = encode(rows.as_bytes(), &Options::default()).unwrap();
        assert!(chunk.len() * 6 < rows.len(), "{} of {}", chunk.len(), rows.len());
        // The same rows always give the same bytes, on however many threads.
        assert_eq!(chunk, encode(rows.as_bytes(), &Options::default()).unwrap());
        for threads in [0, 2, 7] {
            let options = Options { threads, ..Options::default() };
            assert_eq!(options.threads_for(options.thread_bytes) >= 1, true);
            assert_eq!(chunk, encode(rows.as_bytes(), &options).unwrap(), "{} threads", threads);
        }
        // The time is given twice: the second leans on the first.
        let opened = Chunk::open(&chunk).unwrap();
        assert_eq!(opened.count, 3032);
        assert!(rows.len() > 2 * THREAD_BYTES);
    }

    #[test]
    fn what_is_no_list_of_objects_is_declined() {
        for bad in [&b"{}"[..], b"[1]", b"[[]]", b"[{},3]", b"\"rows\"", b"[{\"a\":1}\n,\n{\"b\":\n2}]"] {
            match encode(bad, &Options::default()) {
                Err(crate::error::Fail::Declined(_)) => {}
                other => panic!("{:?}: {:?}", String::from_utf8_lossy(bad), other.map(|_| ())),
            }
        }
        for bad in [&b""[..], b"[{]", b"[{\"a\":}]", b"[{}] x", b"[{\"a\":\"\xff\"}]"] {
            assert!(matches!(encode(bad, &Options::default()),
                             Err(crate::error::Fail::Corrupt(_))));
        }
    }

    #[test]
    fn rows_nested_deep_are_written_on_a_small_stack() {
        // Nothing in the writer calls itself once for every level: a thread with a
        // quarter of a megabyte of stack writes rows that are 60,000 containers deep.
        let written = std::sync::Mutex::new(Vec::new());
        let work = || {
            for depth in [150usize, 2_000, 60_000] {
                let mut rows = String::from("[");
                for row in 0..3 {
                    if row > 0 {
                        rows.push(',');
                    }
                    rows.push_str("{\"top\":");
                    rows.push_str(&"{\"d\":[".repeat(depth / 2));
                    rows.push_str(&row.to_string());
                    rows.push_str(&"]}".repeat(depth / 2));
                    rows.push('}');
                }
                rows.push(']');
                for options in [Options::default(), fast()] {
                    let chunk = encode(rows.as_bytes(), &options).unwrap();
                    assert!(chunk.starts_with(b"TGCK"));
                    written.lock().unwrap().push((depth, rows.clone(), chunk));
                }
            }
            let mut deeper = String::from("[{\"top\":");
            deeper.push_str(&"[".repeat(DEPTH_LIMIT + 1));
            deeper.push_str(&"]".repeat(DEPTH_LIMIT + 1));
            deeper.push_str("}]");
            assert!(matches!(encode(deeper.as_bytes(), &Options::default()),
                             Err(crate::error::Fail::Declined(_))));
        };
        std::thread::scope(|scope| {
            std::thread::Builder::new().stack_size(1 << 18).spawn_scoped(scope, work).unwrap()
                .join().unwrap();
        });
        // What was written holds the rows. Every chunk opens; the reader gives back
        // the rows that are not nested deeper than `DEEP`, and declines the others,
        // which the Python reader then builds.
        let written = written.into_inner().unwrap();
        assert_eq!(written.len(), 6);
        for (depth, rows, chunk) in written.iter() {
            let opened = Chunk::open(chunk).unwrap();
            assert_eq!(opened.count, 3);
            let mut out = Out::new();
            match opened.rows(&[0, 1, 2], &mut out) {
                Ok(()) => assert_eq!(std::str::from_utf8(&out.bytes).unwrap(), rows),
                Err(crate::error::Fail::Declined(_)) => {
                    assert!(*depth > crate::error::DEEP, "{} deep was declined", depth);
                }
                Err(other) => panic!("{:?}", other),
            }
        }
    }

    #[test]
    fn work_on_several_threads_is_given_back_in_order() {
        for threads in [1, 2, 5, 100] {
            let squares = in_order(37, threads, |at| Ok(at * at)).unwrap();
            assert_eq!(squares, (0..37).map(|at| at * at).collect::<Vec<usize>>());
            assert_eq!(in_order(0, threads, |at| Ok(at)).unwrap(), Vec::<usize>::new());
            let failed = in_order(37, threads, |at| {
                if at % 10 == 3 { Err(declined(&format!("piece {}", at))) } else { Ok(at) }
            });
            match failed {
                Err(crate::error::Fail::Declined(text)) => assert_eq!(text, "piece 3"),
                _ => panic!("no error"),
            }
        }
        assert_eq!(Options::default().threads_for(0), 1);
        assert_eq!(Options { threads: 9, ..Options::default() }.threads_for(THREAD_BYTES), 9);
        assert_eq!(Options { threads: 900, ..Options::default() }.threads_for(usize::MAX),
                   MOST_THREADS);
        let own = Options { threads: 0, ..Options::default() };
        assert!((1..=OWN_THREADS).contains(&own.threads_for(THREAD_BYTES)));
        // The two numbers the caller sets: the most threads the writer takes by
        // itself, and the bytes below which a chunk is written on one.
        assert_eq!(Options { auto_threads: 1, ..own.clone() }.threads_for(usize::MAX), 1);
        assert!(Options { auto_threads: 900, ..own.clone() }.threads_for(usize::MAX)
                <= MOST_THREADS);
        let late = Options { threads: 9, thread_bytes: 1 << 20, ..Options::default() };
        assert_eq!((late.threads_for((1 << 20) - 1), late.threads_for(1 << 20)), (1, 9));
        assert_eq!(Options { threads: 9, thread_bytes: 0, ..Options::default() }.threads_for(0), 9);
    }

    #[test]
    fn a_row_with_a_key_twice_is_left_to_python() {
        // `json.dumps` writes the keys 1 and "1" of a dict as one text.
        for rows in [r#"[{"a":{"1":"keep","1":"overwrite"}}]"#, r#"[{"a":1,"b":2,"a":3}]"#,
                     r#"[{"ok":1},{"list":[{"x":1},{"y":{"k":[1],"k":[2]}}]}]"#,
                     r#"[{"a":[{"b":1,"c":{"b":1}},{"b":2,"b":3}]}]"#] {
            for options in [Options::default(), fast()] {
                match encode(rows.as_bytes(), &options) {
                    Err(crate::error::Fail::Declined(text)) => assert!(text.contains("twice")),
                    _ => panic!("{} was written", rows),
                }
            }
        }
        // The same key in two objects is no key twice.
        both(r#"[{"a":{"k":1},"b":{"k":2},"c":[{"k":3},{"k":4}],"k":5},{"k":6}]"#);
        assert!(!key_twice(b"\"a\"\"b\"\x01\"a\"\x00\x00"));
        assert!(key_twice(b"\"a\"\"b\"\x01\"a\"\"a\"\x00\x00"));
    }

    #[test]
    fn a_chunk_larger_than_an_answer_may_be_is_left_to_python() {
        let rows = r#"[{"a":"one","n":1},{"a":"two","n":2},{"a":"three","n":3}]"#;
        for options in [Options::default(), fast()] {
            let chunk = encode(rows.as_bytes(), &options).unwrap();
            assert_eq!(encode_within(rows.as_bytes(), &options, chunk.len()).unwrap(), chunk);
            match encode_within(rows.as_bytes(), &options, chunk.len() - 1) {
                Err(crate::error::Fail::Declined(text)) => assert!(text.contains("more bytes")),
                _ => panic!("a chunk over the limit was handed back"),
            }
        }
    }

    #[test]
    fn options_are_read_in_the_order_of_the_fields() {
        let values = [1.0, 0.0, 0.30, 6.0, 64.0, 65536.0, 0.5, 512.0, 256.0, 2.0, 64.0, 32.0, 32.0,
                      16.0, 0.75, 256.0, 512.0, 1.0, 4.0, 262144.0];
        assert_eq!(Options::read(&values).unwrap(), Options::default());
        assert!(Options::read(&values[1..]).is_err());
        assert!(Options::read(&values[..18]).is_err());
        for (at, bad) in [(3, 10.0), (4, -1.0), (5, 0.5), (8, 0.0), (9, f64::NAN), (16, 1e16),
                          (18, 0.0), (18, 2.5), (19, -1.0)] {
            let mut values = values;
            values[at] = bad;
            assert!(Options::read(&values).is_err(), "{} {}", at, bad);
        }
    }
}
