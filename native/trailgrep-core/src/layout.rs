//! Skeletons, shape tables and the layout of groups: which cells (table, leaf
//! position) follow each other in the values of a group.

use std::cell::OnceCell;
use std::collections::HashMap;

use crate::bad;
use crate::error::{corrupt, Result};
use crate::json::Value;
use crate::search::FxBuild;

// Skeleton tokens as they are stored.
pub const END: i128 = 0;
pub const DICT: i128 = 1;
pub const LIST: i128 = 2;
pub const LEAF: i128 = 3;
pub const ITEMS: i128 = 4;

/// The keys and the field paths of a chunk, each kept once and named by a number, so
/// that a path of any depth is compared and copied as one number. Path 0 is the
/// empty path. A key is told apart by its value; the first spelling seen is kept for
/// writing it out again.
pub struct Paths {
    values: Vec<Box<[u8]>>,
    lits: Vec<Box<[u8]>>,
    key_of: HashMap<Box<[u8]>, u32>,
    nodes: Vec<(u32, u32)>,                 // per path: the path above it, its last key
    child: HashMap<(u32, u32), u32>,
}

impl Default for Paths {
    fn default() -> Self {
        Paths::new()
    }
}

impl Paths {
    pub fn new() -> Paths {
        Paths {
            values: Vec::new(),
            lits: Vec::new(),
            key_of: HashMap::new(),
            nodes: vec![(0, 0)],
            child: HashMap::new(),
        }
    }

    /// The number of a key, given its value and how it is written between quotes.
    pub fn key(&mut self, value: &[u8], lit: &[u8]) -> u32 {
        if let Some(&found) = self.key_of.get(value) {
            return found;
        }
        let number = self.values.len() as u32;
        self.values.push(value.into());
        self.lits.push(lit.into());
        self.key_of.insert(value.into(), number);
        number
    }

    pub fn find_key(&self, value: &[u8]) -> Option<u32> {
        self.key_of.get(value).copied()
    }

    pub fn value(&self, key: u32) -> &[u8] {
        &self.values[key as usize]
    }

    pub fn lit(&self, key: u32) -> &[u8] {
        &self.lits[key as usize]
    }

    /// The path that is `path` with one more key under it.
    pub fn extend(&mut self, path: u32, key: u32) -> u32 {
        if let Some(&found) = self.child.get(&(path, key)) {
            return found;
        }
        let number = self.nodes.len() as u32;
        self.nodes.push((path, key));
        self.child.insert((path, key), number);
        number
    }

    /// The keys of a path, from the top of the event down.
    pub fn keys(&self, mut path: u32) -> Vec<u32> {
        let mut out = Vec::new();
        while path != 0 {
            let (above, key) = self.nodes[path as usize];
            out.push(key);
            path = above;
        }
        out.reverse();
        out
    }

    /// The first key of a path, or None for the empty path.
    pub fn top(&self, mut path: u32) -> Option<u32> {
        let mut found = None;
        while path != 0 {
            let (above, key) = self.nodes[path as usize];
            found = Some(key);
            path = above;
        }
        found
    }
}

/// One part of the text of a row: bytes that every row of the shape has, or what a
/// leaf position holds in the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece {
    /// Bytes `[start, end)` of the shape's text.
    Text(u32, u32),
    /// The scalar at this leaf position.
    Leaf(u32),
    /// The list of scalars at this leaf position.
    Items(u32),
}

/// One skeleton: the path and kind of every leaf position, what its top-level keys
/// hold, and the text of a row with a gap for every leaf position.
pub struct Shape {
    pub paths: Vec<u32>,
    pub lists: Vec<bool>,
    /// Per top-level key: what is under it (LEAF, ITEMS, DICT or LIST) and, for the
    /// first two, its leaf position.
    pub tops: HashMap<u32, (u8, u32)>,
    pub text: Vec<u8>,
    pub pieces: Vec<Piece>,
    /// How rows are put together from one list of values per leaf position, from the
    /// innermost containers outwards: the text of a JSON list of `[0, leaf position]`,
    /// `[1, [the keys of an object]]` and `[2, the width of a list]`.
    pub steps: Vec<u8>,
    /// How many containers are open inside each other at the deepest point.
    pub depth: usize,
}

/// Add one step to the text of the steps of a shape.
fn step(steps: &mut Vec<u8>, kind: u8, what: &[u8]) {
    if steps.len() > 1 {
        steps.push(b',');
    }
    steps.extend_from_slice(&[b'[', b'0' + kind, b',']);
    steps.extend_from_slice(what);
    steps.push(b']');
}

impl Shape {
    pub fn read(tokens: &Value, paths: &mut Paths) -> Result<Shape> {
        let Some(tokens) = tokens.list() else {
            bad!("a skeleton that is no list");
        };
        let mut shape = Shape {
            paths: Vec::new(),
            lists: Vec::new(),
            tops: HashMap::new(),
            text: vec![b'{'],
            pieces: Vec::new(),
            steps: vec![b'['],
            depth: 1,
        };
        let mut flushed = 0usize;
        // The keys of the open object so far, as they are written in a JSON list, and
        // those of the objects and lists above it.
        let mut names: Vec<u8> = Vec::new();
        let mut above: Vec<Vec<u8>> = Vec::new();
        // Of the open containers above the current one: (keys so far or None in a
        // list, items so far, path).
        let mut frames: Vec<(Option<usize>, usize, u32)> = Vec::new();
        let mut keys: Option<usize> = Some(0);
        let mut width = 0usize;
        let mut path = 0u32;
        let mut at = 0usize;
        let mut closed = false;
        while at < tokens.len() {
            let token = &tokens[at];
            at += 1;
            let mut here = path;
            let kind = match token {
                Value::Str(key) => {
                    let Some(count) = keys.as_mut() else {
                        bad!("a key inside a list");
                    };
                    if *count > 0 {
                        shape.text.push(b',');
                        names.push(b',');
                    }
                    *count += 1;
                    shape.text.push(b'"');
                    shape.text.extend_from_slice(&key.lit);
                    shape.text.extend_from_slice(b"\":");
                    names.push(b'"');
                    names.extend_from_slice(&key.lit);
                    names.push(b'"');
                    let name = paths.key(key.value(), &key.lit);
                    here = paths.extend(path, name);
                    let kind = match tokens.get(at) {
                        Some(Value::Int(next)) if matches!(*next, DICT | LIST | ITEMS) => {
                            at += 1;
                            *next
                        }
                        _ => LEAF,
                    };
                    if frames.is_empty() {
                        shape.tops.insert(name, (kind as u8, shape.paths.len() as u32));
                    }
                    kind
                }
                Value::Int(number) => {
                    if keys.is_some() {
                        if *number != END {
                            bad!("bad skeleton token {}", number);
                        }
                    } else if *number != END && width > 0 {
                        shape.text.push(b',');
                    }
                    width += 1;
                    *number
                }
                _ => bad!("bad skeleton token"),
            };
            match kind {
                LEAF | ITEMS => {
                    if shape.text.len() > flushed {
                        shape.pieces.push(Piece::Text(flushed as u32, shape.text.len() as u32));
                        flushed = shape.text.len();
                    }
                    let slot = shape.paths.len() as u32;
                    shape.pieces.push(if kind == LEAF { Piece::Leaf(slot) } else {
                        Piece::Items(slot)
                    });
                    step(&mut shape.steps, 0, slot.to_string().as_bytes());
                    shape.paths.push(here);
                    shape.lists.push(kind == ITEMS);
                }
                DICT | LIST => {
                    frames.push((keys, width, path));
                    above.push(std::mem::take(&mut names));
                    keys = if kind == DICT { Some(0) } else { None };
                    width = 0;
                    path = here;
                    shape.text.push(if kind == DICT { b'{' } else { b'[' });
                    shape.depth = shape.depth.max(frames.len() + 1);
                }
                END => {
                    shape.text.push(if keys.is_some() { b'}' } else { b']' });
                    if keys.is_some() {
                        names.insert(0, b'[');
                        names.push(b']');
                        step(&mut shape.steps, 1, &names);
                    } else {
                        // The token that closes the list was counted with its items.
                        step(&mut shape.steps, 2, (width - 1).to_string().as_bytes());
                    }
                    names = above.pop().unwrap_or_default();
                    match frames.pop() {
                        Some(frame) => (keys, width, path) = frame,
                        None => {
                            closed = true;
                            break;
                        }
                    }
                }
                _ => bad!("bad skeleton token {}", kind),
            }
            if shape.text.len() > u32::MAX as usize || shape.steps.len() >= u32::MAX as usize {
                bad!("a skeleton of more than 4 GiB");
            }
        }
        if !closed || at != tokens.len() {
            bad!("a skeleton that does not close");
        }
        shape.steps.push(b']');
        if shape.text.len() > flushed {
            shape.pieces.push(Piece::Text(flushed as u32, shape.text.len() as u32));
        }
        Ok(shape)
    }
}

/// How deep the containers of a skeleton go, without checking it: the tokens that
/// open one (1, 2) and the token that closes one (0) are counted.
pub fn rough_depth(tokens: &Value) -> usize {
    let mut depth = 1usize;
    let mut deepest = 1usize;
    for token in tokens.list().unwrap_or(&[]) {
        match token {
            Value::Int(DICT) | Value::Int(LIST) => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            Value::Int(END) => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

/// A shape table: a skeleton, its row count, and where its columns are stored. Per
/// leaf position: the number of stored values, and (group, offset) of the values and
/// of the list lengths (None for a scalar position).
pub struct Table {
    pub shape: Shape,
    pub rows: usize,
    pub sizes: Vec<usize>,
    pub values: Vec<(u32, usize)>,
    pub lengths: Vec<Option<(u32, usize)>>,
}

impl Table {
    /// A table of a version 1 chunk, which keeps the item total of each of its
    /// columns of scalar lists with the table.
    pub fn with_totals(shape: Shape, rows: usize, totals: &[usize]) -> Result<Table> {
        let listed = shape.lists.iter().filter(|&&listed| listed).count();
        if totals.len() != listed {
            bad!("a table with {} list totals", totals.len());
        }
        let mut remaining = totals.iter();
        let sizes = shape.lists.iter()
            .map(|&listed| if listed { remaining.next().copied().unwrap_or(0) } else { rows })
            .collect();
        Ok(Table { shape, rows, sizes, values: Vec::new(), lengths: Vec::new() })
    }
}

/// The layout of one group: which cells (table, leaf position) follow each other.
pub struct Cells {
    pub path: u32,
    /// List lengths, not values of the events.
    pub hidden: bool,
    pub starts: Vec<usize>,
    pub tables: Vec<u32>,
    pub slots: Vec<u32>,
    /// Per cell: None for scalars; for a cell of scalar lists, where the lengths of
    /// its lists start in the next group (the hidden one of the same path).
    pub lengths: Vec<Option<usize>>,
    /// Some cell holds lists of scalars.
    pub listed: bool,
    /// Version 2 only, per cell: its leaf position counted through all tables.
    pub places: Vec<u32>,
    pub count: usize,
    held: OnceCell<Held>,
}

/// table -> (start, size) of the values a group has in it, in the order of the cells.
pub struct Held {
    pub spans: Vec<(u32, usize, usize)>,
    at: HashMap<u32, usize, FxBuild>,
}

impl Held {
    pub fn get(&self, table: u32) -> Option<(usize, usize)> {
        self.at.get(&table).map(|&index| (self.spans[index].1, self.spans[index].2))
    }
}

impl Cells {
    pub fn new(path: u32, hidden: bool) -> Cells {
        Cells {
            path,
            hidden,
            starts: Vec::new(),
            tables: Vec::new(),
            slots: Vec::new(),
            lengths: Vec::new(),
            listed: false,
            places: Vec::new(),
            count: 0,
            held: OnceCell::new(),
        }
    }

    pub fn add(&mut self, table: u32, slot: u32, size: usize, lengths: Option<usize>)
               -> Result<usize> {
        let start = self.count;
        self.starts.push(start);
        self.tables.push(table);
        self.slots.push(slot);
        self.lengths.push(lengths);
        if lengths.is_some() {
            self.listed = true;
        }
        self.count = start.checked_add(size)
            .ok_or_else(|| corrupt("a group of more values than can be counted"))?;
        Ok(start)
    }

    /// The number of values in one cell.
    pub fn size(&self, cell: usize) -> usize {
        let end = self.starts.get(cell + 1).copied().unwrap_or(self.count);
        end - self.starts[cell]
    }

    pub fn held(&self) -> &Held {
        self.held.get_or_init(|| {
            let mut spans: Vec<(u32, usize, usize)> = Vec::new();
            let mut at: HashMap<u32, usize, FxBuild> = HashMap::default();
            for (cell, (&table, &start)) in self.tables.iter().zip(&self.starts).enumerate() {
                let end = start + self.size(cell);
                match at.get(&table) {
                    Some(&index) => spans[index].2 = end - spans[index].1,
                    None => {
                        at.insert(table, spans.len());
                        spans.push((table, start, end - start));
                    }
                }
            }
            Held { spans, at }
        })
    }

    /// Do the cells lie in tables that are all different?
    pub fn one_per_table(&self) -> bool {
        // Cells follow each other by table, so a table twice is twice in a row.
        let mut seen = std::collections::HashSet::with_capacity(self.tables.len());
        self.tables.iter().all(|table| seen.insert(*table))
    }
}

/// Where `other` holds its values for the tables of `mine`: (start, size) per table.
/// None unless it has, in each of those tables, as many values as `mine`.
pub fn spans(other: &Cells, mine: &Cells) -> Option<Vec<(usize, usize)>> {
    let there = other.held();
    let mut out = Vec::new();
    for &(table, _, size) in &mine.held().spans {
        match there.get(table) {
            Some(span) if span.1 == size => out.push(span),
            _ => return None,
        }
    }
    Some(out)
}

/// The groups of a version 1 chunk in canonical order (the sorted order of path and
/// kind, values before lengths); fills in where each table's columns are.
pub fn layout(tables: &mut [Table], paths: &Paths) -> Result<Vec<Cells>> {
    let mut seen: HashMap<(u32, bool), u32> = HashMap::new();
    for table in tables.iter() {
        for (&path, &listed) in table.shape.paths.iter().zip(&table.shape.lists) {
            seen.entry((path, false)).or_insert(0);
            if listed {
                seen.entry((path, true)).or_insert(0);
            }
        }
    }
    // Python sorts tuples of strings: by code point, which is the order of the bytes.
    let mut order: Vec<(Vec<&[u8]>, bool, u32)> = seen.keys()
        .map(|&(path, hidden)| {
            (paths.keys(path).into_iter().map(|key| paths.value(key)).collect(), hidden, path)
        })
        .collect();
    order.sort();
    let mut groups: Vec<Cells> = Vec::with_capacity(order.len());
    for (number, (_, hidden, path)) in order.iter().enumerate() {
        seen.insert((*path, *hidden), number as u32);
        groups.push(Cells::new(*path, *hidden));
    }
    for (at, table) in tables.iter_mut().enumerate() {
        table.values.clear();
        table.lengths.clear();
        for slot in 0..table.shape.paths.len() {
            let path = table.shape.paths[slot];
            let group = seen[&(path, false)];
            if table.shape.lists[slot] {
                let beside = seen[&(path, true)];
                let lengths = groups[beside as usize].add(at as u32, slot as u32, table.rows,
                                                         None)?;
                table.lengths.push(Some((beside, lengths)));
                let start = groups[group as usize].add(at as u32, slot as u32, table.sizes[slot],
                                                       Some(lengths))?;
                table.values.push((group, start));
            } else {
                table.lengths.push(None);
                let start = groups[group as usize].add(at as u32, slot as u32, table.sizes[slot],
                                                       None)?;
                table.values.push((group, start));
            }
        }
    }
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn shape(text: &[u8], paths: &mut Paths) -> Result<Shape> {
        Shape::read(&parse(text).unwrap(), paths)
    }

    fn row(shape: &Shape) -> String {
        shape.pieces.iter().map(|piece| match piece {
            Piece::Text(start, end) => {
                String::from_utf8_lossy(&shape.text[*start as usize..*end as usize]).to_string()
            }
            Piece::Leaf(slot) => format!("<{}>", slot),
            Piece::Items(slot) => format!("<{}*>", slot),
        }).collect()
    }

    #[test]
    fn a_skeleton_gives_paths_and_the_text_of_a_row() {
        let mut paths = Paths::new();
        // {"a": 1, "b": {"c": [..], "d": {}}, "l": [1, {"k": 2}, [..], [[3]]], "e": []}
        let found = shape(br#"["a","b",1,"c",4,"d",1,0,0,"l",2,3,1,"k",0,4,2,2,3,0,0,0,"e",4,0]"#,
                          &mut paths).unwrap();
        assert_eq!(row(&found),
                   r#"{"a":<0>,"b":{"c":<1*>,"d":{}},"l":[<2>,{"k":<3>},<4*>,[[<5>]]],"e":<6*>}"#);
        assert_eq!(found.lists, vec![false, true, false, false, true, false, true]);
        let names: Vec<Vec<String>> = found.paths.iter().map(|&path| {
            paths.keys(path).iter()
                .map(|&key| String::from_utf8_lossy(paths.value(key)).to_string()).collect()
        }).collect();
        assert_eq!(names, vec![vec!["a"], vec!["b", "c"], vec!["l"], vec!["l", "k"], vec!["l"],
                               vec!["l"], vec!["e"]]);
        assert_eq!(found.depth, 4);
        assert_eq!(String::from_utf8_lossy(&found.steps),
                   concat!(r#"[[0,0],[0,1],[1,[]],[1,["c","d"]],[0,2],[0,3],[1,["k"]],[0,4],"#,
                           r#"[0,5],[2,1],[2,1],[2,4],[0,6],[1,["a","b","l","e"]]]"#));
        let top = |name: &[u8]| found.tops[&paths.find_key(name).unwrap()];
        assert_eq!(top(b"a"), (3, 0));
        assert_eq!(top(b"b"), (1, 1));
        assert_eq!(top(b"l"), (2, 2));
        assert_eq!(top(b"e"), (4, 6));
        assert!(!found.tops.contains_key(&paths.find_key(b"c").unwrap()));
        let empty = shape(b"[0]", &mut paths).unwrap();
        assert_eq!(row(&empty), "{}");
        assert_eq!(empty.steps, b"[[1,[]]]");
        assert_eq!(empty.depth, 1);
        assert_eq!(rough_depth(&parse(b"[\"a\",1,\"b\",2,2,3,0,0,0,0]").unwrap()), 4);
    }

    #[test]
    fn keys_keep_their_spelling() {
        let mut paths = Paths::new();
        let found = shape(br#"["q\"uote","\u0000x",4,"",0]"#, &mut paths).unwrap();
        assert_eq!(row(&found), r#"{"q\"uote":<0>,"\u0000x":<1*>,"":<2>}"#);
        assert_eq!(String::from_utf8_lossy(&found.steps),
                   r#"[[0,0],[0,1],[0,2],[1,["q\"uote","\u0000x",""]]]"#);
        assert_eq!(paths.value(paths.keys(found.paths[1])[0]), b"\x00x");
    }

    #[test]
    fn skeletons_that_are_none_are_refused() {
        let mut paths = Paths::new();
        for bad in [&b"[]"[..], b"[\"a\"]", b"[0,0]", b"[\"a\",3,0]", b"[\"a\",2,\"k\",0,0]",
                    b"[\"a\",2,5,0,0]", b"[\"a\",1,0]", b"[1,0,0]", b"[\"a\",true,0]",
                    b"[\"a\",2,-1,0,0]", b"[\"a\",1.0,0]", b"{}", b"[\"a\",[0],0]",
                    b"[\"a\",0,\"b\"]"] {
            assert!(shape(bad, &mut paths).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn groups_are_laid_out_in_sorted_order() {
        let mut paths = Paths::new();
        let first = shape(br#"["b","a",4,"a.b","\u00e9",0]"#, &mut paths).unwrap();
        let second = shape(br#"["a",4,"a",1,"b",0,"B",0]"#, &mut paths).unwrap();
        let mut tables = vec![Table::with_totals(first, 3, &[7]).unwrap(),
                              Table::with_totals(second, 2, &[1]).unwrap()];
        let groups = layout(&mut tables, &paths).unwrap();
        let names: Vec<(String, bool)> = groups.iter().map(|group| {
            let keys: Vec<String> = paths.keys(group.path).iter()
                .map(|&key| String::from_utf8_lossy(paths.value(key)).to_string()).collect();
            (keys.join("/"), group.hidden)
        }).collect();
        assert_eq!(names, vec![("B".to_string(), false), ("a".to_string(), false),
                               ("a".to_string(), true), ("a/b".to_string(), false),
                               ("a.b".to_string(), false), ("b".to_string(), false),
                               ("\u{e9}".to_string(), false)]);
        // The values of "a": 7 items of table 0, then 1 of table 1; its lengths: 3 and 2.
        assert_eq!(groups[1].starts, vec![0, 7]);
        assert_eq!(groups[1].count, 8);
        assert_eq!(groups[1].lengths, vec![Some(0), Some(3)]);
        assert!(groups[1].listed);
        assert_eq!(groups[2].starts, vec![0, 3]);
        assert_eq!(groups[2].count, 5);
        assert_eq!(tables[0].values, vec![(5, 0), (1, 0), (4, 0), (6, 0)]);
        assert_eq!(tables[0].lengths, vec![None, Some((2, 0)), None, None]);
        assert_eq!(tables[1].values, vec![(1, 7), (3, 0), (0, 0)]);
        assert_eq!(tables[1].lengths, vec![Some((2, 3)), None, None]);
        assert_eq!(spans(&groups[2], &groups[1]), None);
        assert_eq!(spans(&groups[1], &groups[5]), None);
        assert_eq!(spans(&groups[1], &groups[1]), Some(vec![(0, 7), (7, 1)]));
        assert!(groups[1].one_per_table());
    }
}
