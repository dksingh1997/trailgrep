//! The directory of a chunk: the JSON list at the start of its head, read into what
//! `decode_chunk` checks before it hands out a chunk. Everything the Python reader
//! refuses when it opens a chunk is refused here; what it reads later (the node of a
//! group, the counts of a group) is kept as it is written and read later, too.

use crate::bad;
use crate::error::{corrupt, Result};
use crate::json::{parse, Text, Value};

/// A count or a length read from a directory.
pub fn size(value: &Value) -> Result<usize> {
    value.index().ok_or_else(|| corrupt("a number in the directory that is no size"))
}

fn items(value: Value, what: &str) -> Result<Vec<Value>> {
    match value {
        Value::List(items) => Ok(items),
        _ => bad!("bad directory: {} is no list", what),
    }
}

fn sizes(value: Value, what: &str) -> Result<Vec<usize>> {
    items(value, what)?.iter().map(size).collect()
}

fn entry_or_none(value: Value) -> Option<Value> {
    match value {
        Value::Null => None,
        entry => Some(entry),
    }
}

/// A small number that names a compression method or its parameter. Whatever else
/// stands there is refused when the stream is read, as in Python.
fn byte(value: &Value) -> Option<u8> {
    match value {
        Value::Int(number) => u8::try_from(*number).ok(),
        Value::Bool(flag) => Some(*flag as u8),
        _ => None,
    }
}

/// One of the streams after the head.
pub struct StreamEntry {
    pub method: Option<u8>,
    pub parameter: Option<u8>,
    pub stored: usize,
    pub aux: usize,
    pub text: usize,
}

/// One group of a version 2 chunk: the keys of its path, whether it holds list
/// lengths, and its entry as it is written:
/// `[keys, kind, value count, node, stream, text offset, aux offset, side offset]`
/// and, for lengths, the item total of each of its list columns.
pub struct Record {
    pub keys: Vec<Text>,
    pub hidden: bool,
    pub fields: Vec<Value>,
}

/// The directory of a version 2 chunk.
pub struct Two {
    pub count: usize,
    pub table_rows: Vec<usize>,
    pub widths: Vec<usize>,
    pub rowmap: Option<Value>,
    pub streams: Vec<StreamEntry>,
    pub records: Vec<Record>,
    pub loose_count: usize,
    pub loose_stream: usize,
    pub loose_size: usize,
    pub width: usize,
    pub aux_size: usize,
    pub side_size: usize,
}

pub fn read_two(text: &[u8]) -> Result<Two> {
    let directory = match parse(text)? {
        Value::List(directory) if directory.len() == 10 => directory,
        _ => bad!("bad directory"),
    };
    let mut fields = directory.into_iter();
    let mut next = || fields.next().unwrap_or(Value::Null);
    let (count, table_rows, widths, rowmap, stream_entries) =
        (next(), next(), next(), next(), next());
    let (records, loose, width, aux_size, side_size) = (next(), next(), next(), next(), next());
    let table_rows = sizes(table_rows, "the rows of the tables")?;
    let widths = sizes(widths, "the leaf positions of the tables")?;
    let records = items(records, "the groups")?;
    let loose = sizes(loose, "the loose rows")?;
    let stream_entries = items(stream_entries, "the streams")?;
    let width = match width {
        Value::Int(width @ (1 | 2 | 4)) => width as usize,
        _ => bad!("bad directory: a slot width that is none"),
    };
    if widths.len() != table_rows.len() || loose.len() != 3
        || (width < 4 && records.len() > 1 << (8 * width))
        || records.len() as u64 > 1 << 32
    {
        bad!("bad directory");
    }
    let (count, aux_size, side_size) = (size(&count)?, size(&aux_size)?, size(&side_size)?);
    let mut total = loose[0];
    for &rows in &table_rows {
        total = total.saturating_add(rows);
    }
    if total != count {
        bad!("the tables do not add up to {} rows", count);
    }
    let mut streams = Vec::with_capacity(stream_entries.len());
    for entry in &stream_entries {
        let entry = match entry.list() {
            Some(entry) if entry.len() == 5 => entry,
            _ => bad!("bad stream entry"),
        };
        streams.push(StreamEntry {
            method: byte(&entry[0]),
            parameter: byte(&entry[1]),
            stored: size(&entry[2])?,
            aux: size(&entry[3])?,
            text: size(&entry[4])?,
        });
    }
    let mut groups = Vec::with_capacity(records.len());
    for record in records {
        let Value::List(mut fields) = record else {
            bad!("bad group entry");
        };
        let hidden = match fields.get(1) {
            Some(Value::Int(0)) => false,
            Some(Value::Int(1)) => true,
            _ => bad!("bad group entry"),
        };
        if fields.len() != if hidden { 9 } else { 8 } {
            bad!("bad group entry");
        }
        let Value::List(path) = std::mem::replace(&mut fields[0], Value::Null) else {
            bad!("bad group entry");
        };
        let mut keys = Vec::with_capacity(path.len());
        for key in path {
            match key {
                Value::Str(key) => keys.push(key),
                _ => bad!("a key that is no string"),
            }
        }
        groups.push(Record { keys, hidden, fields });
    }
    Ok(Two {
        count,
        table_rows,
        widths,
        rowmap: entry_or_none(rowmap),
        streams,
        records: groups,
        loose_count: loose[0],
        loose_stream: loose[1],
        loose_size: loose[2],
        width,
        aux_size,
        side_size,
    })
}

/// The directory of a version 1 chunk.
pub struct One {
    pub count: usize,
    /// Per table: its rows, its skeleton tokens, the item total of each of its
    /// scalar-list columns.
    pub tables: Vec<(usize, Value, Vec<usize>)>,
    pub loose_count: usize,
    pub rowmap: Option<Value>,
    pub nodes: Vec<Value>,
    pub loose_size: Value,
    pub aux_size: usize,
}

pub fn read_one(text: &[u8]) -> Result<One> {
    let directory = match parse(text)? {
        Value::List(directory) if directory.len() == 7 => directory,
        _ => bad!("bad directory"),
    };
    let mut fields = directory.into_iter();
    let mut next = || fields.next().unwrap_or(Value::Null);
    let (count, table_entries, loose_count, rowmap) = (next(), next(), next(), next());
    let (node_entries, loose_size, aux_size) = (next(), next(), next());
    let aux_size = size(&aux_size)?;
    let mut tables = Vec::new();
    for entry in items(table_entries, "the tables")? {
        let mut entry = match entry {
            Value::List(entry) if entry.len() == 3 => entry.into_iter(),
            _ => bad!("bad table entry"),
        };
        let mut next = || entry.next().unwrap_or(Value::Null);
        let (rows, tokens, totals) = (next(), next(), next());
        tables.push((size(&rows)?, tokens, sizes(totals, "the list totals of a table")?));
    }
    Ok(One {
        count: size(&count)?,
        tables,
        loose_count: size(&loose_count)?,
        rowmap: entry_or_none(rowmap),
        nodes: items(node_entries, "the groups")?,
        loose_size,
        aux_size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_two_directory_is_read() {
        let found = read_two(br#"[3,[2],[1],[1],[[3,0,10,0,20],[2,20,7,4,5]],
            [[["a","b"],0,2,["t",5],2,0,0,0],[["a","b"],1,2,["t",3],0,0,0,0,[4]]],
            [1,2,9],1,3,0]"#).unwrap();
        assert_eq!((found.count, found.width, found.aux_size, found.side_size), (3, 1, 3, 0));
        assert_eq!(found.table_rows, vec![2]);
        assert_eq!((found.loose_count, found.loose_stream, found.loose_size), (1, 2, 9));
        assert!(found.rowmap.is_some());
        assert_eq!(found.streams[1].method, Some(2));
        assert_eq!(found.streams[1].parameter, Some(20));
        assert_eq!((found.streams[1].stored, found.streams[1].aux, found.streams[1].text),
                   (7, 4, 5));
        assert_eq!(found.records.len(), 2);
        assert!(!found.records[0].hidden && found.records[1].hidden);
        assert_eq!(found.records[1].keys[1].value(), b"b");
        assert_eq!(found.records[1].fields.len(), 9);
    }

    #[test]
    fn a_directory_that_python_refuses_is_refused() {
        let good = br#"[1,[1],[0],null,[[3,0,2,0,5]],[],[0,0,0],1,0,0]"#;
        assert!(read_two(good).is_ok());
        let text = String::from_utf8(good.to_vec()).unwrap();
        for (old, new) in [("[1,[1]", "[2,[1]"), ("[1,[1]", "[1,[-1]"), ("[0],null", "[0,0],null"),
                           ("[0,0,0],1", "[0,0,0],3"), ("[0,0,0],1", "[0,0],1"),
                           ("[[3,0,2,0,5]]", "[[3,0,2,0]]"), ("[[3,0,2,0,5]]", "[[3,0,2,0,-5]]"),
                           ("[],[0,0,0]", "[[[],0,0]],[0,0,0]"), ("[],[0,0,0]", "[7],[0,0,0]"),
                           ("[1,[1]", "[true,[1]"), ("1,0,0]", "1,0,0.5]"), ("1,0,0]", "1,0]"),
                           ("[],[0,0,0]", "{},[0,0,0]"), ("[1,[1]", "{\"a\":[1,[1]")] {
            let bad = text.replacen(old, new, 1);
            assert_ne!(bad, text);
            assert!(read_two(bad.as_bytes()).is_err(), "{}", bad);
        }
    }

    #[test]
    fn a_version_one_directory_is_read() {
        let found = read_one(br#"[2,[[2,["a",0],[]]],0,null,[["t",3]],0,0]"#).unwrap();
        assert_eq!((found.count, found.loose_count, found.aux_size), (2, 0, 0));
        assert_eq!(found.tables.len(), 1);
        assert_eq!(found.tables[0].0, 2);
        assert!(found.rowmap.is_none());
        for bad in [&br#"[2,[[2,["a",0]]],0,null,[["t",3]],0,0]"#[..],
                    br#"[2,[[2,["a",0],[]]],0,null,[["t",3]],0]"#,
                    br#"[2,[[2,["a",0],[-1]]],0,null,[["t",3]],0,0]"#,
                    br#"[2,7,0,null,[["t",3]],0,0]"#, br#"[2,[[2,["a",0],[]]],0,null,7,0,0]"#,
                    br#"[2,[[2,["a",0],[]]],0,null,[["t",3]],0,null]"#, b"{}", b""] {
            assert!(read_one(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }
}
