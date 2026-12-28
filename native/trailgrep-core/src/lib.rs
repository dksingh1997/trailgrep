//! The native core of the Trailgrep chunk engine. Its first piece is the chunk
//! reader: what `trailgrep.engine.chunk.codec.decode_chunk` gives, read from the same
//! bytes with the same answers. Python stays above it (`chunk/native.py`).
//!
//! The reader, from the bytes up:
//!
//! * `streams`, `lzma`  where the streams of a chunk are, and their decompression;
//! * `json`, `ints`, `spell`, `search`  bytes in, answers out: JSON as Python reads
//!   it, integers of the aux area, the literals of packed numbers, needles in text;
//! * `directory`  the head of a chunk as `decode_chunk` checks it;
//! * `layout`  skeletons, tables and which cells of which table a group holds;
//! * `nodes`  the readers of column nodes: values, picks and searches;
//! * `chunk`  an open chunk, and what it makes when it is first asked for;
//! * `rows`, `find`, `leaves`  the answers: rows, searches, the leaves of a field;
//! * `ffi`  the C ABI.
//!
//! Its second piece is the chunk writer: what `codec.encode_chunk` gives for rows
//! that are handed over as JSON text, with the same tables, the same groups and the
//! same form for every group:
//!
//! * `deflate`  zlib as the Python writer calls it;
//! * `pack`  the form of one group: text, a dictionary, packed strings, numbers;
//! * `write`  rows into tables and groups, and the bytes of the chunk.
//!
//! `unsafe` is allowed in three modules only: `ffi`, the C ABI that Python calls,
//! and `lzma` and `deflate`, the calls into liblzma and zlib.

#![deny(unsafe_code)]

pub mod chunk;
#[allow(unsafe_code)]
pub mod deflate;
pub mod directory;
pub mod error;
#[allow(unsafe_code)]
pub mod ffi;
pub mod find;
pub mod ints;
pub mod json;
pub mod layout;
pub mod leaves;
#[allow(unsafe_code)]
pub mod lzma;
pub mod nodes;
pub mod pack;
pub mod rows;
pub mod search;
pub mod spell;
pub mod streams;
mod tokens;
pub mod write;
