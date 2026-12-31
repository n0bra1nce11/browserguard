//! Bounded ZIP reader. It never writes files and never trusts a declared size.
//!
//! Every directory record is checked against its local header, because tools that read
//! only one of the two can be shown different contents.
use std::borrow::Cow;
use std::collections::HashMap;

use miniz_oxide::inflate::decompress_to_vec_with_limit;
use serde::Serialize;

use crate::evidence::EngineError;
use crate::limits::Limits;
use crate::text::clean;

const END_SIGNATURE: [u8; 4] = [0x50, 0x4b, 5, 6];
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
const END_SIZE: usize = 22;
const RATIO_FLOOR: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryIssue {
    PathTraversal,
    AbsolutePath,
    Backslash,
    ControlCharacters,
    NameTooLong,
    NameNotUtf8,
    DuplicateName,
    CaseCollision,
    CompressionRatio,
    TooLarge,
    Encrypted,
    UnsupportedCompression,
    Symlink,
    HeaderMismatch,
    Overlap,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub name: String,
    pub size: u32,
    pub compressed_size: u32,
    pub crc32: u32,
    pub directory: bool,
    pub issues: Vec<EntryIssue>,
    #[serde(skip)]
    method: u16,
    #[serde(skip)]
    data: Option<(usize, usize)>,
}

impl Entry {
    /// Only entries without any issue are ever decompressed.
    #[must_use]
    pub fn readable(&self) -> bool {
        self.issues.is_empty() && !self.directory && self.data.is_some()
    }
}

#[derive(Debug)]
pub struct Archive<'a> {
    bytes: Cow<'a, [u8]>,
    entries: Vec<Entry>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
fn damaged() -> EngineError {
    EngineError::new("archive_damaged", "The archive directory is damaged or incomplete.")
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut c = i;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
            k += 1;
        }
        #[allow(clippy::indexing_slicing)] // i < 256, evaluated at compile time
        {
            table[i as usize] = c;
        }
        i += 1;
    }
    table
}
static CRC_TABLE: [u32; 256] = crc_table();

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |c, b| {
        let index = ((c ^ u32::from(*b)) & 0xff) as usize;
        CRC_TABLE.get(index).copied().unwrap_or(0) ^ (c >> 8)
    })
}

fn name_issues(raw: &[u8], name: &str, limits: &Limits) -> Vec<EntryIssue> {
    let mut issues = Vec::new();
    if raw.len() > limits.max_name_bytes {
        issues.push(EntryIssue::NameTooLong);
    }
    if std::str::from_utf8(raw).is_err() {
        issues.push(EntryIssue::NameNotUtf8);
    }
    if name.contains('\\') {
        issues.push(EntryIssue::Backslash);
    }
    if name.chars().any(char::is_control) || name.is_empty() {
        issues.push(EntryIssue::ControlCharacters);
    }
    let drive = raw.get(1) == Some(&b':') && raw.first().is_some_and(u8::is_ascii_alphabetic);
    if name.starts_with(['/', '\\']) || drive {
        issues.push(EntryIssue::AbsolutePath);
    }
    if name.split(['/', '\\']).any(|part| part == ".." || part == ".") {
        issues.push(EntryIssue::PathTraversal);
    }
    issues
}

impl<'a> Archive<'a> {
    pub fn open(input: impl Into<Cow<'a, [u8]>>, limits: &Limits) -> Result<Self, EngineError> {
        let input = input.into();
        let entries = read_directory(&input, limits)?;
        Ok(Self { bytes: input, entries })
    }

    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Decompresses one entry in memory, up to `max` bytes, and checks size and checksum.
    pub fn read(&self, index: usize, max: usize) -> Result<Vec<u8>, EngineError> {
        let entry = self.entries.get(index).ok_or_else(|| EngineError::new("entry_missing", "No such entry."))?;
        let (true, Some((from, to))) = (entry.readable(), entry.data) else {
            return Err(EngineError::new("entry_not_readable", "The entry was not read because of its flagged issues."));
        };
        let size = entry.size as usize;
        if size > max {
            return Err(EngineError::new("entry_too_large", "The entry is larger than the remaining analysis limit."));
        }
        let packed = self.bytes.get(from..to).ok_or_else(damaged)?;
        let mismatch = || EngineError::new("entry_size_mismatch", "The entry's real size differs from its declared size.");
        let data = if entry.method == 0 {
            packed.to_vec()
        } else {
            decompress_to_vec_with_limit(packed, size).map_err(|e| match e.status {
                miniz_oxide::inflate::TINFLStatus::HasMoreOutput => mismatch(),
                _ => EngineError::new("entry_damaged", "The compressed data is damaged."),
            })?
        };
        if data.len() != size {
            return Err(mismatch());
        }
        if crc32(&data) != entry.crc32 {
            return Err(EngineError::new("entry_checksum_mismatch", "The entry does not match its checksum."));
        }
        Ok(data)
    }
}

fn read_directory(bytes: &[u8], limits: &Limits) -> Result<Vec<Entry>, EngineError> {
    if bytes.len() > limits.max_input_bytes {
        return Err(EngineError::new("input_too_large", format!("The file is larger than the {} byte limit.", limits.max_input_bytes)));
    }
    let end = find_end(bytes)?;
    let field16 = |o: usize| u16_at(bytes, end + o).ok_or_else(damaged);
    let field32 = |o: usize| u32_at(bytes, end + o).ok_or_else(damaged);
    let (disk, directory_disk, on_disk, total) = (field16(4)?, field16(6)?, field16(8)?, field16(10)?);
    let (size, start) = (field32(12)?, field32(16)?);
    if total == u16::MAX || size == u32::MAX || start == u32::MAX {
        return Err(EngineError::new("zip64_unsupported", "ZIP64 archives are not supported."));
    }
    if disk != 0 || directory_disk != 0 || on_disk != total {
        return Err(EngineError::new("multi_part_unsupported", "Archives split into parts are not supported."));
    }
    if usize::from(total) > limits.max_entries {
        return Err(EngineError::new(
            "too_many_entries",
            format!("The archive lists {total} entries. The limit is {}.", limits.max_entries),
        ));
    }
    let start = start as usize;
    // Some programs move every offset by such a gap and then read other files.
    if start.checked_add(size as usize) != Some(end) {
        return Err(damaged());
    }

    let mut entries = Vec::with_capacity(usize::from(total));
    let mut spans: Vec<(usize, usize, usize)> = Vec::new();
    let mut at = start;
    for index in 0..usize::from(total) {
        let (entry, next, span) = read_record(bytes, at, start, limits).ok_or_else(damaged)?;
        if next > end {
            return Err(damaged());
        }
        if let Some((from, to)) = span {
            spans.push((from, to, index));
        }
        entries.push(entry);
        at = next;
    }
    if at != end {
        return Err(damaged());
    }
    mark_duplicates(&mut entries);
    mark_overlaps(&mut entries, spans);
    Ok(entries)
}

/// Finds the one end record that every program agrees on, or refuses the file.
fn find_end(bytes: &[u8]) -> Result<usize, EngineError> {
    let missing = || EngineError::new("not_an_archive", "This file is not a ZIP-based package.");
    let last = bytes.len().checked_sub(END_SIZE).ok_or_else(missing)?;
    let first = last.saturating_sub(usize::from(u16::MAX));
    let starts = |at: &usize, signature: &[u8; 4]| bytes.get(*at..*at + 4) == Some(signature);
    let end = (first..=last).rev().find(|at| starts(at, &END_SIGNATURE)).ok_or_else(missing)?;
    let comment = usize::from(u16_at(bytes, end + 20).ok_or_else(damaged)?);
    if end + END_SIZE + comment != bytes.len() {
        return Err(EngineError::new(
            "archive_ambiguous",
            "The end of the archive can be read in more than one way, so the file was refused.",
        ));
    }
    if (first.saturating_sub(20)..end).any(|at| starts(&at, b"PK\x06\x07")) {
        return Err(EngineError::new("zip64_unsupported", "ZIP64 archives are not supported."));
    }
    Ok(end)
}

type Record = (Entry, usize, Option<(usize, usize)>);

fn read_record(bytes: &[u8], at: usize, directory: usize, limits: &Limits) -> Option<Record> {
    if u32_at(bytes, at)? != CENTRAL_SIGNATURE {
        return None;
    }
    let (made_by, flags, method) = (u16_at(bytes, at + 4)?, u16_at(bytes, at + 8)?, u16_at(bytes, at + 10)?);
    let (crc, packed, size) = (u32_at(bytes, at + 16)?, u32_at(bytes, at + 20)?, u32_at(bytes, at + 24)?);
    let (name_len, extra, comment) =
        (usize::from(u16_at(bytes, at + 28)?), usize::from(u16_at(bytes, at + 30)?), usize::from(u16_at(bytes, at + 32)?));
    let (attributes, offset) = (u32_at(bytes, at + 38)?, u32_at(bytes, at + 42)? as usize);
    let raw = bytes.get(at + 46..at + 46 + name_len)?;
    let name = String::from_utf8_lossy(raw);

    let mut issues = name_issues(raw, &name, limits);
    if flags & 0x41 != 0 {
        issues.push(EntryIssue::Encrypted);
    }
    if method != 0 && method != 8 {
        issues.push(EntryIssue::UnsupportedCompression);
    }
    if made_by >> 8 == 3 && (attributes >> 16) & 0o170_000 == 0o120_000 {
        issues.push(EntryIssue::Symlink);
    }
    if size as usize > limits.max_entry_bytes {
        issues.push(EntryIssue::TooLarge);
    }
    if size as usize > RATIO_FLOOR && size as usize / (packed as usize).max(1) > limits.max_ratio {
        issues.push(EntryIssue::CompressionRatio);
    }

    // Bit 3: sizes follow the data, so the local header legitimately holds zeros.
    let deferred = flags & 8 != 0;
    let local = (|| {
        if u32_at(bytes, offset)? != LOCAL_SIGNATURE {
            return None;
        }
        let local_name = usize::from(u16_at(bytes, offset + 26)?);
        let local_extra = usize::from(u16_at(bytes, offset + 28)?);
        let from = offset + 30 + local_name + local_extra;
        let to = from.checked_add(packed as usize)?;
        let same_sizes = deferred
            || (u32_at(bytes, offset + 14)? == crc && u32_at(bytes, offset + 18)? == packed && u32_at(bytes, offset + 22)? == size);
        let same = bytes.get(offset + 30..offset + 30 + local_name)? == raw && u16_at(bytes, offset + 8)? == method && same_sizes;
        (to <= directory && (method != 0 || packed == size)).then_some((from, to, same))
    })();
    let data = local.map(|(from, to, _)| (from, to));
    if !local.is_some_and(|(_, _, same)| same) {
        issues.push(EntryIssue::HeaderMismatch);
    }
    let entry = Entry {
        directory: name.ends_with('/'),
        name: clean(&name, limits.max_name_bytes),
        size,
        compressed_size: packed,
        crc32: crc,
        issues,
        method,
        data,
    };
    Some((entry, at + 46 + name_len + extra + comment, data.map(|(_, to)| (offset, to))))
}

fn mark_duplicates(entries: &mut [Entry]) {
    let mut exact: HashMap<String, usize> = HashMap::new();
    let mut folded: HashMap<String, usize> = HashMap::new();
    for e in entries.iter() {
        *exact.entry(e.name.clone()).or_default() += 1;
        *folded.entry(e.name.to_lowercase()).or_default() += 1;
    }
    for e in entries {
        let same = exact.get(&e.name).copied().unwrap_or(0);
        if same > 1 {
            e.issues.push(EntryIssue::DuplicateName);
        }
        if folded.get(&e.name.to_lowercase()).copied().unwrap_or(0) > same {
            e.issues.push(EntryIssue::CaseCollision);
        }
    }
}

fn mark_overlaps(entries: &mut [Entry], mut spans: Vec<(usize, usize, usize)>) {
    spans.sort_unstable();
    let mut furthest: Option<(usize, usize)> = None;
    for (from, to, index) in spans {
        if let Some((end, owner)) = furthest
            && from < end
        {
            for i in [index, owner] {
                if let Some(e) = entries.get_mut(i)
                    && !e.issues.contains(&EntryIssue::Overlap)
                {
                    e.issues.push(EntryIssue::Overlap);
                }
            }
        }
        if furthest.is_none_or(|(end, _)| to > end) {
            furthest = Some((to, index));
        }
    }
}
