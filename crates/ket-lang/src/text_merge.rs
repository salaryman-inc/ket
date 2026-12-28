//! Byte-preserving, bounded line operations shared by assets and source adapters.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const STRATEGY: &str = "ket-lines-v1";
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_LINES: usize = 100_000;
const MAX_CELLS: usize = 4_000_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Conflict {
    pub base_start: usize,
    pub base: String,
    pub first: String,
    pub second: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Merge {
    pub strategy: &'static str,
    pub clean: Vec<String>,
    pub conflicts: Vec<Conflict>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Choice {
    Take(u8),
    Manual(String),
}

impl Merge {
    pub fn resolve(&self, choices: &[Choice]) -> Result<String, String> {
        if self.strategy != STRATEGY
            || choices.len() != self.conflicts.len()
            || self.clean.len() != choices.len() + 1
        {
            return Err("Expected one choice per conflict using ket-lines-v1".into());
        }
        let mut out = self.clean[0].clone();
        for ((choice, conflict), tail) in choices.iter().zip(&self.conflicts).zip(&self.clean[1..])
        {
            let value = match choice {
                Choice::Take(1) => &conflict.first,
                Choice::Take(2) => &conflict.second,
                Choice::Manual(text) => text,
                Choice::Take(_) => return Err("Expected variant 1 or 2".into()),
            };
            if out.len() + value.len() + tail.len() > MAX_BYTES {
                return Err("Merged text exceeds byte budget".into());
            }
            out.push_str(value);
            out.push_str(tail);
        }
        validate(out.as_bytes())?;
        Ok(out)
    }
}

pub fn validate(bytes: &[u8]) -> Result<&str, String> {
    if bytes.len() > MAX_BYTES {
        return Err("Text byte budget exceeded".into());
    }
    if bytes.contains(&0) {
        return Err("Binary content contains NUL".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "Binary content is not UTF-8")?;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        if i >= MAX_LINES || line.len() > 256 * 1024 {
            return Err("Text line budget exceeded".into());
        }
    }
    Ok(text)
}

#[derive(Debug, PartialEq, Eq)]
struct Edit {
    start: usize,
    end: usize,
    text: String,
}

fn edits(base: &[&str], other: &[&str]) -> Result<Vec<Edit>, String> {
    let prefix = base.iter().zip(other).take_while(|(a, b)| a == b).count();
    let suffix = base[prefix..]
        .iter()
        .rev()
        .zip(other[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let a = &base[prefix..base.len() - suffix];
    let b = &other[prefix..other.len() - suffix];
    let width = b.len() + 1;
    let cells = (a.len() + 1)
        .checked_mul(width)
        .filter(|n| *n <= MAX_CELLS)
        .ok_or("Text comparison budget exceeded")?;
    let mut ids = BTreeMap::new();
    let tokens: Vec<_> = a
        .iter()
        .chain(b)
        .map(|line| {
            let id = ids.len();
            *ids.entry(line).or_insert(id)
        })
        .collect();
    let (left, right) = tokens.split_at(a.len());
    let mut lengths = vec![0u32; cells];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            let cell = i * width + j;
            lengths[cell] = if left[i] == right[j] {
                1 + lengths[cell + width + 1]
            } else {
                lengths[cell + width].max(lengths[cell + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut changes = Vec::new();
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && left[i] == right[j] {
            i += 1;
            j += 1;
            continue;
        }
        let (start, from) = (i, j);
        while i < a.len() || j < b.len() {
            if i < a.len() && j < b.len() && left[i] == right[j] {
                break;
            }
            let cell = i * width + j;
            if j == b.len() || (i < a.len() && lengths[cell + width] >= lengths[cell + 1]) {
                i += 1;
            } else {
                j += 1;
            }
        }
        if i - start == j - from && i - start > 1 {
            for (offset, line) in b[from..j].iter().enumerate() {
                let start = prefix + start + offset;
                changes.push(Edit {
                    start,
                    end: start + 1,
                    text: (*line).to_owned(),
                });
            }
            continue;
        }
        changes.push(Edit {
            start: prefix + start,
            end: prefix + i,
            text: b[from..j].concat(),
        });
    }
    widen_ambiguous(base, &mut changes);
    Ok(changes)
}

/// Keep moves together and include interchangeable equal lines in a deletion.
/// This prevents a choice from retaining both a moved copy and an edited original.
fn widen_ambiguous(base: &[&str], changes: &mut Vec<Edit>) {
    let mut origins = BTreeMap::new();
    let mut spans = Vec::new();
    for (i, e) in changes.iter().enumerate() {
        for line in &base[e.start..e.end] {
            origins.entry(*line).or_insert(i);
        }
    }
    for (i, e) in changes.iter().enumerate() {
        for line in e.text.split_inclusive('\n') {
            if let Some(&j) = origins.get(line) {
                spans.push((i.min(j), i.max(j)));
            }
        }
    }
    spans.sort_unstable();
    let mut runs: Vec<(usize, usize)> = vec![];
    for (i, j) in spans {
        if let Some(last) = runs.last_mut().filter(|last| last.1 >= i) {
            last.1 = last.1.max(j);
        } else {
            runs.push((i, j));
        }
    }
    let mut combined = Vec::new();
    let mut runs = runs.into_iter().peekable();
    let mut i = 0;
    while i < changes.len() {
        let j = runs.next_if(|r| r.0 == i).map_or(i, |r| r.1);
        let mut start = changes[i].start;
        let mut end = changes[j].end;
        if i == j && changes[i].text.is_empty() {
            let lower = combined.last().map_or(0, |e: &Edit| e.end);
            let upper = changes.get(j + 1).map_or(base.len(), |e| e.start);
            while start > lower && base[start - 1] == base[changes[i].end - 1] {
                start -= 1;
            }
            while end < upper && base[end] == base[changes[i].start] {
                end += 1;
            }
        }
        let group = changes[i..=j].iter().collect::<Vec<_>>();
        combined.push(Edit {
            start,
            end,
            text: apply(base, start, end, &group),
        });
        i = j + 1;
    }
    *changes = combined;
}

fn apply(base: &[&str], start: usize, end: usize, changes: &[&Edit]) -> String {
    let mut result = String::new();
    let mut at = start;
    for change in changes {
        result.extend(base[at..change.start].iter().copied());
        result.push_str(&change.text);
        at = change.end;
    }
    result.extend(base[at..end].iter().copied());
    result
}

/// Clean segments alternate with conflicts, beginning and ending with a clean segment.
/// Base line numbers are one-based. Inputs must come from the same verified ancestor.
pub fn merge(base: &[u8], first: &[u8], second: &[u8]) -> Result<Merge, String> {
    let lines = |bytes| validate(bytes).map(|s| s.split_inclusive('\n').collect::<Vec<_>>());
    let base = lines(base)?;
    let first = lines(first)?;
    let second = lines(second)?;
    let a = edits(&base, &first)?;
    let b = edits(&base, &second)?;
    let mut changes: Vec<_> = a
        .iter()
        .map(|e| (0, e))
        .chain(b.iter().map(|e| (1, e)))
        .collect();
    changes.sort_by_key(|(_, e)| (e.start, e.end));
    let mut result = Merge {
        strategy: STRATEGY,
        clean: vec![],
        conflicts: vec![],
    };
    let mut clean = String::new();
    let mut at = 0;
    let mut iter = changes.into_iter().peekable();
    while let Some((side, e)) = iter.next() {
        let mut group = [vec![], vec![]];
        group[side].push(e);
        let start = e.start;
        let mut end = e.end;
        while let Some((side, next)) = iter.next_if(|(_, n)| n.start < end || n.start == start) {
            end = end.max(next.end);
            group[side].push(next);
        }
        clean.extend(base[at..start].iter().copied());
        if group[0].is_empty() || group[1].is_empty() {
            clean.push_str(&apply(&base, start, end, &group[side]));
        } else {
            let first = apply(&base, start, end, &group[0]);
            let second = apply(&base, start, end, &group[1]);
            if first == second {
                clean.push_str(&first);
            } else {
                result.clean.push(std::mem::take(&mut clean));
                result.conflicts.push(Conflict {
                    base_start: start + 1,
                    base: base[start..end].concat(),
                    first,
                    second,
                });
            }
        }
        at = end;
    }
    clean.extend(base[at..].iter().copied());
    result.clean.push(clean);
    Ok(result)
}
