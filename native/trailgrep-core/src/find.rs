//! Searching a chunk: the rows that hold a needle in a leaf, and the leaves that hold
//! every one of several needles. Each group is asked in its own form (text is
//! searched as bytes, a dictionary in its distinct values, packed forms after they
//! are written out), and a hit is turned into a row through the layout of the group.

use std::collections::HashMap;
use std::sync::Arc;

use crate::bad;
use crate::chunk::{Chunk, GroupHits};
use crate::error::{room, Fail, Out, Result};
use crate::nodes::{Node, Values};
use crate::search::{leaf_holds, FxBuild, Needle};

/// How many needles the hits of every group are kept for.
const KEPT_NEEDLES: usize = 8;

fn no_needle() -> Fail {
    Fail::Corrupt("a needle is lowercase ASCII letters and digits".to_string())
}

impl Chunk<'_> {
    /// For every group that holds values of its own: which of them hold the needle
    /// (ascending indexes into the group). Kept for the last few needles, because one
    /// search asks first for the rows and then for the values.
    pub fn group_hits(&self, needle: &Needle) -> Result<Arc<GroupHits>> {
        let kept = self.hits.borrow().iter()
            .find(|(bytes, _)| *bytes == needle.bytes)
            .map(|(_, found)| found.clone());
        if let Some(found) = kept {
            return Ok(found);
        }
        let mut found: GroupHits = vec![None; self.groups.len()];
        for number in 0..self.groups.len() {
            if self.groups[number].hidden {
                continue;
            }
            let base = match self.node(number)? {
                Node::Same(node) => node.base,
                _ => number,
            };
            if found[base].is_none() {
                found[base] = Some(Arc::new(self.node(base)?.find(self, needle)?));
            }
        }
        let found = Arc::new(found);
        let mut hits = self.hits.borrow_mut();
        if hits.len() >= KEPT_NEEDLES {
            hits.clear();
        }
        hits.push((needle.bytes.clone(), found.clone()));
        Ok(found)
    }

    /// The same for a needle given as bytes; an error when they are no needle.
    pub fn hits_of(&self, needle: &[u8]) -> Result<Arc<GroupHits>> {
        self.group_hits(&Needle::new(needle).ok_or_else(no_needle)?)
    }

    /// Give `add` the row of each of the values `hits` (ascending indexes into the
    /// group `number`), in that order.
    fn rows_hit(&self, number: usize, hits: &[u32], mut add: impl FnMut(u32)) -> Result<()> {
        let cells = self.cells(number)?;
        let starts = &cells.starts;
        let mut limit = 0usize;
        let mut start = 0usize;
        let mut rows: &[u32] = &[];
        let mut ends: Option<Arc<Vec<u32>>> = None;
        for &hit in hits {
            let hit = hit as usize;
            if hit >= limit {
                let after = starts.partition_point(|&start| start <= hit);
                if after == 0 {
                    bad!("a value in a group without cells");
                }
                let cell = after - 1;
                start = starts[cell];
                limit = if cell + 1 < starts.len() { starts[cell + 1] } else { cells.count };
                let at = cells.tables[cell] as usize;
                rows = self.rows_of(at)?;
                ends = match cells.lengths[cell] {
                    None => None,
                    Some(beside) => Some(self.item_ends(at, cells.slots[cell] as usize, number + 1,
                                                        beside, limit - start)?),
                };
            }
            if hit < start {
                bad!("values of group {} that are not in order", number);
            }
            let row = match &ends {
                None => hit - start,
                Some(ends) => ends.partition_point(|&end| end as usize <= hit - start),
            };
            match rows.get(row) {
                Some(&ordinal) => add(ordinal),
                None => bad!("value {} of group {} is in no row", hit, number),
            }
        }
        Ok(())
    }

    /// The ordinals (ascending, each once) of the rows that hold `needle` in a leaf,
    /// as packed 32-bit numbers.
    pub fn find(&self, needle: &[u8], out: &mut Out) -> Result<()> {
        let needle = Needle::new(needle).ok_or_else(no_needle)?;
        let hits_of = self.group_hits(&needle)?;
        let mut found: Vec<u32> = Vec::new();
        for number in 0..self.groups.len() {
            if self.groups[number].hidden {
                continue;
            }
            let hits = match self.node(number)? {
                // The same values, but maybe in other rows: lists can be cut differently.
                Node::Same(node) => match &hits_of[node.base] {
                    Some(hits) => Arc::new(node.translate(hits)?),
                    None => bad!("a group that repeats one that was not searched"),
                },
                _ => match &hits_of[number] {
                    Some(hits) => hits.clone(),
                    None => bad!("a group that was not searched"),
                },
            };
            if !hits.is_empty() {
                self.rows_hit(number, &hits, |row| found.push(row))?;
            }
        }
        if let Some(loose) = &self.loose {
            let rows = self.rows_of(self.table_rows.len())?;
            for line in loose.find(self, &needle)? {
                match rows.get(line as usize) {
                    Some(&ordinal) => found.push(ordinal),
                    None => bad!("loose row {} of {}", line, rows.len()),
                }
            }
        }
        found.sort_unstable();
        found.dedup();
        for ordinal in found {
            out.u32(ordinal)?;
        }
        Ok(())
    }

    /// The leaves that hold every one of the needles: for each group of values that
    /// has such leaves, the keys the leaves are under, the leaves, and for each of
    /// them the row it is in. `needles` are in the order in which they are asked: the
    /// columns are asked for the first one, the leaves they give for the others.
    ///
    /// Written as `u32 groups | u32 length of the text | text | rows`: the text is a
    /// JSON list with `[[keys], [leaves]]` per group, the rows are 32-bit numbers,
    /// one per leaf, group after group.
    pub fn holders(&self, needles: &[&[u8]], out: &mut Out) -> Result<()> {
        let mut asked = Vec::with_capacity(needles.len());
        for needle in needles {
            asked.push(Needle::new(needle).ok_or_else(no_needle)?);
        }
        let Some((longest, others)) = asked.split_first() else {
            return Err(Fail::Corrupt("no needle".to_string()));
        };
        let first = self.group_hits(longest)?;
        let mut every: Vec<Option<(Arc<Vec<u32>>, Arc<Values>)>> = vec![None; self.groups.len()];
        let mut text = Out::new();
        let mut rows: Vec<u32> = Vec::new();
        let mut groups = 0u32;
        text.byte(b'[')?;
        for number in 0..self.groups.len() {
            let group = self.groups[number];
            if group.hidden {
                continue;
            }
            let node = self.node(number)?;
            let base = match node {
                Node::Same(node) => node.base,
                _ => number,
            };
            if every[base].is_none() {
                let Some(mut hits) = first[base].clone() else {
                    bad!("a group that was not searched");
                };
                let mut leaves = if hits.is_empty() {
                    Values { buf: Arc::default(), spans: Vec::new() }
                } else {
                    let wanted: Vec<usize> = hits.iter().map(|&hit| hit as usize).collect();
                    self.node(base)?.pick(self, &wanted)?
                };
                if leaves.len() != hits.len() {
                    bad!("a column of {} values, expected {}", leaves.len(), hits.len());
                }
                if !others.is_empty() && !hits.is_empty() {
                    // Equal leaves are mostly the same bytes of one buffer (the values
                    // of a dictionary): each of those is asked once.
                    let mut held: HashMap<(u32, u32), bool, FxBuild> = HashMap::default();
                    let mut scratch = Vec::new();
                    let mut kept_hits: Vec<u32> = Vec::new();
                    let mut kept_spans: Vec<(u32, u32)> = Vec::new();
                    for (&hit, &span) in hits.iter().zip(&leaves.spans) {
                        let holds = match held.get(&span) {
                            Some(&holds) => holds,
                            None => {
                                let leaf = &leaves.buf[span.0 as usize..span.1 as usize];
                                let mut holds = true;
                                for needle in others {
                                    if !leaf_holds(leaf, needle, &mut scratch)? {
                                        holds = false;
                                        break;
                                    }
                                }
                                held.insert(span, holds);
                                holds
                            }
                        };
                        if holds {
                            kept_hits.push(hit);
                            kept_spans.push(span);
                        }
                    }
                    hits = Arc::new(kept_hits);
                    leaves.spans = kept_spans;
                }
                every[base] = Some((hits, Arc::new(leaves)));
            }
            let Some((mut hits, mut leaves)) = every[base].clone() else {
                bad!("a group that was not searched");
            };
            if hits.is_empty() {
                continue;
            }
            if let Node::Same(same) = node {
                // The same values in other places: the leaves are asked for again.
                hits = Arc::new(same.translate(&hits)?);
                if hits.is_empty() {
                    continue;
                }
                let wanted: Vec<usize> = hits.iter().map(|&hit| hit as usize).collect();
                leaves = Arc::new(node.pick(self, &wanted)?);
                if leaves.len() != hits.len() {
                    bad!("a column of {} values, expected {}", leaves.len(), hits.len());
                }
            }
            let before = rows.len();
            rows.try_reserve(hits.len())
                .map_err(|_| crate::error::corrupt("not enough memory for the rows of leaves"))?;
            self.rows_hit(number, &hits, |row| rows.push(row))?;
            if rows.len() - before != leaves.len() {
                bad!("{} rows for {} leaves", rows.len() - before, leaves.len());
            }
            if groups > 0 {
                text.byte(b',')?;
            }
            groups += 1;
            text.put(b"[[")?;
            {
                let paths = self.paths.borrow();
                for (at, key) in paths.keys(group.path).into_iter().enumerate() {
                    if at > 0 {
                        text.byte(b',')?;
                    }
                    text.byte(b'"')?;
                    text.put(paths.lit(key))?;
                    text.byte(b'"')?;
                }
            }
            text.put(b"],[")?;
            for at in 0..leaves.len() {
                if at > 0 {
                    text.byte(b',')?;
                }
                text.put(leaves.at(at))?;
            }
            text.put(b"]]")?;
        }
        text.byte(b']')?;
        out.u32(groups)?;
        out.u32(text.len() as u32)?;
        out.put(&text.bytes)?;
        let mut packed: Vec<u8> = room(rows.len().saturating_mul(4))?;
        for row in rows {
            packed.extend_from_slice(&row.to_le_bytes());
        }
        out.put(&packed)
    }
}
