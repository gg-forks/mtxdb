//! Durable proof that a collection's pack frames are authoritative and
//! complete enough to rebuild its derived runs.
//!
//! This lives beside `index.omitted` in the pool directory, outside `runs/`, so
//! a damaged or missing run manifest cannot be read as permission to replace
//! runs the packs do not hold. It is versioned and checksummed, and only two
//! callers may add an entry:
//!
//! - the first open of a provably empty pool, which proves the packs are
//!   complete at LSN 0 because there is nothing yet; and
//! - a checked migration after it has copied and synced the collection into
//!   packs.
//!
//! Ordinary opens only read it. A writable open never extends it to a new
//! collection on a pool that already holds data.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

const MAGIC: [u8; 8] = *b"MTXPBK01";
const VERSION: u32 = 1;
const HEADER_LEN: usize = 16;
const ENTRY_LEN: usize = 32;
const CRC_LEN: usize = 4;
const FILE_NAME: &str = "pack.backing";
const TEMP_NAME: &str = "pack.backing.tmp";

/// One collection the packs are trusted to rebuild.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    /// The collection whose packs are authoritative.
    pub(crate) collection_id: [u8; 16],
    /// The pack LSN through which a checked copy was durable when the entry was
    /// written. A rebuild may not scan below this.
    pub(crate) converted_through_lsn: u64,
}

/// The durable set of pack-backed collections.
#[derive(Debug, Clone, Default)]
pub(crate) struct PackBacking {
    entries: BTreeMap<[u8; 16], u64>,
}

impl PackBacking {
    /// The entry for `collection_id`, if the packs are trusted to rebuild it.
    pub(crate) fn get(&self, collection_id: &[u8; 16]) -> Option<Entry> {
        self.entries.get(collection_id).map(|converted| Entry {
            collection_id: *collection_id,
            converted_through_lsn: *converted,
        })
    }

    /// Add an entry. Only first-open and migration callers use this.
    pub(crate) fn insert(&mut self, collection_id: [u8; 16], converted_through_lsn: u64) {
        self.entries.insert(collection_id, converted_through_lsn);
    }
}

fn path(base_dir: &Path) -> std::path::PathBuf {
    base_dir.join(FILE_NAME)
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("four-byte field"))
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("eight-byte field"))
}

/// Read the record. `None` means it has never been written; a damaged file is
/// an error, never an empty set.
pub(crate) fn read(base_dir: &Path) -> io::Result<Option<PackBacking>> {
    let bytes = match fs::read(path(base_dir)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let damaged = |what: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is damaged: {what}", path(base_dir).display()),
        )
    };
    let body_len = bytes
        .len()
        .checked_sub(CRC_LEN)
        .filter(|len| *len >= HEADER_LEN)
        .ok_or_else(|| damaged("too short"))?;
    let (body, crc) = bytes.split_at(body_len);
    if crc32fast::hash(body) != le_u32(crc) {
        return Err(damaged("checksum"));
    }
    if body[0..8] != MAGIC || le_u32(&body[8..12]) != VERSION {
        return Err(damaged("magic or version"));
    }
    let count = le_u32(&body[12..16]) as usize;
    if count.checked_mul(ENTRY_LEN) != Some(body_len.saturating_sub(HEADER_LEN)) {
        return Err(damaged("entry count"));
    }
    let mut backing = PackBacking::default();
    for entry in body[HEADER_LEN..].as_chunks::<ENTRY_LEN>().0 {
        let collection_id: [u8; 16] = entry[..16].try_into().expect("fixed id width");
        if entry[24..32] != [0; 8] {
            return Err(damaged("reserved entry field"));
        }
        if backing
            .entries
            .insert(collection_id, le_u64(&entry[16..24]))
            .is_some()
        {
            return Err(damaged("duplicate collection"));
        }
    }
    Ok(Some(backing))
}

/// Publish the record with its checksum and directory entry durable.
pub(crate) fn write(base_dir: &Path, backing: &PackBacking) -> io::Result<()> {
    let count = u32::try_from(backing.entries.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "too many pack-backed collections",
        )
    })?;
    let mut bytes = Vec::with_capacity(
        HEADER_LEN
            .saturating_add(backing.entries.len().saturating_mul(ENTRY_LEN))
            .saturating_add(CRC_LEN),
    );
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&VERSION.to_le_bytes());
    bytes.extend_from_slice(&count.to_le_bytes());
    for (collection_id, converted) in &backing.entries {
        bytes.extend_from_slice(collection_id);
        bytes.extend_from_slice(&converted.to_le_bytes());
        bytes.extend_from_slice(&[0; 8]);
    }
    let crc = crc32fast::hash(&bytes);
    bytes.extend_from_slice(&crc.to_le_bytes());

    crate::shard::create_dir_all_durable(base_dir)?;
    let temp = base_dir.join(TEMP_NAME);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temp)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(&temp, path(base_dir))?;
    crate::shard::sync_directory(base_dir)
}
