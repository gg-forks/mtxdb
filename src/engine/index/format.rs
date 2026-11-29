//! Fixed-width, little-endian wire records for the persisted index cache.
//!
//! The cache is deliberately a separate, rebuildable acceleration structure:
//! packfiles remain authoritative.  Keeping these records fixed-width makes a
//! torn delta tail unambiguous and lets loaders bounds-check before allocating.

use crate::packfile::PackId;

#[cfg(not(target_endian = "little"))]
compile_error!("the persisted index cache is currently supported only on little-endian targets");

/// Bytes in one [`DeltaFrame`].
pub const DELTA_FRAME_LEN: usize = 36;
/// Bytes in the checkpoint header.
pub const CHECKPOINT_HEADER_LEN: usize = 104;
/// Bytes in one collection directory entry.
pub const COLLECTION_DIR_ENTRY_LEN: usize = 56;
/// Bytes in one [`PackTableEntry`]: `slot`(2) + reserved(2) + `PackId`(16).
pub const PACK_TABLE_ENTRY_LEN: usize = 20;
/// Bytes in one collection logical-version entry: collection id plus LSN.
pub const COLLECTION_VERSION_ENTRY_LEN: usize = 24;

/// Legacy physical-slot delta frame. The current bucket index cannot apply
/// these table-position writes; storage rejects them and rebuilds by scanning
/// the authoritative packs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaFrame {
    /// The collection whose index changed.
    pub collection_id: [u8; 16],
    /// The affected table bucket.
    pub bucket: u32,
    /// The collection-index generation this frame applies to.
    pub generation: u64,
    /// Opaque legacy slot value retained only for format decoding.
    pub slot: u64,
}

impl DeltaFrame {
    #[must_use]
    /// Encodes this frame in its fixed-width little-endian representation.
    pub fn encode(self) -> [u8; DELTA_FRAME_LEN] {
        let mut bytes = [0; DELTA_FRAME_LEN];
        bytes[..16].copy_from_slice(&self.collection_id);
        bytes[16..20].copy_from_slice(&self.bucket.to_le_bytes());
        bytes[20..28].copy_from_slice(&self.generation.to_le_bytes());
        bytes[28..36].copy_from_slice(&self.slot.to_le_bytes());
        bytes
    }

    #[must_use]
    /// Decodes exactly one fixed-width frame, rejecting any other length.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; DELTA_FRAME_LEN] = bytes.try_into().ok()?;
        Some(Self {
            collection_id: bytes[..16].try_into().ok()?,
            bucket: u32::from_le_bytes(bytes[16..20].try_into().ok()?),
            generation: u64::from_le_bytes(bytes[20..28].try_into().ok()?),
            slot: u64::from_le_bytes(bytes[28..36].try_into().ok()?),
        })
    }
}

/// Checkpoint envelope.  The directory immediately follows this header,
/// followed by the concatenated raw index slot arrays, logical versions, and
/// the omitted-collection ownership inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointHeader {
    /// Format-identifying magic bytes.
    pub magic: [u8; 8],
    /// Wire-format version.
    pub version: u32,
    /// Number of collection directory entries.
    pub collection_count: u32,
    /// Total byte length of the directory section.
    pub directory_bytes: u64,
    /// Total byte length of the raw-slot section.
    pub slots_bytes: u64,
    /// Fingerprint of the packfile set the checkpoint describes.
    pub pack_fingerprint: u64,
    /// CRC-32/IEEE (`crc32fast`, the same crate/polynomial already used for
    /// pack-frame checksums) of every byte after this header — the
    /// directory, raw slot, logical-version, and omitted-inventory sections
    /// combined. Verified
    /// once, in full, at read time.
    pub content_crc32: u32,
    /// Byte length of the sorted omitted-collection ID section (v3).
    pub omitted_covered_bytes: u64,
    /// Byte length of the sorted omitted-shard inventory section (v3). Each
    /// entry is 48 bytes: collection id, pack id, record count, physical bytes.
    pub omitted_shard_bytes: u64,
    /// Journal LSN whose mutations this checkpoint's index snapshot already
    /// incorporates. Written atomically with the checkpoint, so a reader can
    /// bind its overlay coverage to exactly the index it loaded rather than to
    /// a separately-read `journal.lsn` that may have advanced past it. Zero
    /// when the checkpoint was written without a journal.
    pub covered_lsn: u64,
    /// Number of [`PackTableEntry`] records in the pack table.
    pub pack_table_count: u32,
    /// Total byte length of the pack table section
    /// (`pack_table_count * PACK_TABLE_ENTRY_LEN`).
    pub pack_table_bytes: u64,
    /// The highest `delta_seq` (the per-pool redo ordering key) this checkpoint
    /// incorporates, so ordering survives a reopen and a delta-log rotation: the
    /// counter resumes above it, and replay rejects a log whose first record does
    /// not exceed it. Zero before any redo record has been assigned.
    pub base_delta_seq: u64,
    /// Number of `(collection_id, last_write_lsn)` entries after the pack table.
    pub logical_version_count: u32,
    /// Total byte length of the logical-version section.
    pub logical_version_bytes: u64,
}

impl CheckpointHeader {
    #[must_use]
    /// Encodes this header in its fixed-width little-endian representation.
    pub fn encode(self) -> [u8; CHECKPOINT_HEADER_LEN] {
        let mut bytes = [0; CHECKPOINT_HEADER_LEN];
        bytes[..8].copy_from_slice(&self.magic);
        bytes[8..12].copy_from_slice(&self.version.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.collection_count.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.directory_bytes.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.slots_bytes.to_le_bytes());
        bytes[32..40].copy_from_slice(&self.pack_fingerprint.to_le_bytes());
        bytes[40..44].copy_from_slice(&self.content_crc32.to_le_bytes());
        bytes[44..52].copy_from_slice(&self.omitted_covered_bytes.to_le_bytes());
        bytes[52..60].copy_from_slice(&self.omitted_shard_bytes.to_le_bytes());
        bytes[60..68].copy_from_slice(&self.covered_lsn.to_le_bytes());
        bytes[68..72].copy_from_slice(&self.pack_table_count.to_le_bytes());
        bytes[72..80].copy_from_slice(&self.pack_table_bytes.to_le_bytes());
        bytes[80..88].copy_from_slice(&self.base_delta_seq.to_le_bytes());
        bytes[88..92].copy_from_slice(&self.logical_version_count.to_le_bytes());
        bytes[96..104].copy_from_slice(&self.logical_version_bytes.to_le_bytes());
        bytes
    }

    #[must_use]
    /// Decodes exactly one fixed-width header, rejecting any other length.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; CHECKPOINT_HEADER_LEN] = bytes.try_into().ok()?;
        if bytes[92..96] != [0; 4] {
            return None;
        }
        Some(Self {
            magic: bytes[..8].try_into().ok()?,
            version: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
            collection_count: u32::from_le_bytes(bytes[12..16].try_into().ok()?),
            directory_bytes: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
            slots_bytes: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
            pack_fingerprint: u64::from_le_bytes(bytes[32..40].try_into().ok()?),
            content_crc32: u32::from_le_bytes(bytes[40..44].try_into().ok()?),
            omitted_covered_bytes: u64::from_le_bytes(bytes[44..52].try_into().ok()?),
            omitted_shard_bytes: u64::from_le_bytes(bytes[52..60].try_into().ok()?),
            covered_lsn: u64::from_le_bytes(bytes[60..68].try_into().ok()?),
            pack_table_count: u32::from_le_bytes(bytes[68..72].try_into().ok()?),
            pack_table_bytes: u64::from_le_bytes(bytes[72..80].try_into().ok()?),
            base_delta_seq: u64::from_le_bytes(bytes[80..88].try_into().ok()?),
            logical_version_count: u32::from_le_bytes(bytes[88..92].try_into().ok()?),
            logical_version_bytes: u64::from_le_bytes(bytes[96..104].try_into().ok()?),
        })
    }
}

/// A pool-checkpoint entry preserving the logical LSN of one collection,
/// including deleted collections whose version still rejects stale writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectionVersionEntry {
    /// The collection within this pool.
    pub collection_id: [u8; 16],
    /// Global LSN of the last published mutation touching the collection.
    pub last_write_lsn: u64,
}

impl CollectionVersionEntry {
    #[must_use]
    /// Encodes this entry in fixed-width little-endian form.
    pub fn encode(self) -> [u8; COLLECTION_VERSION_ENTRY_LEN] {
        let mut bytes = [0; COLLECTION_VERSION_ENTRY_LEN];
        bytes[..16].copy_from_slice(&self.collection_id);
        bytes[16..24].copy_from_slice(&self.last_write_lsn.to_le_bytes());
        bytes
    }

    #[must_use]
    /// Decodes exactly one collection-version entry.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; COLLECTION_VERSION_ENTRY_LEN] = bytes.try_into().ok()?;
        Some(Self {
            collection_id: bytes[..16].try_into().ok()?,
            last_write_lsn: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
        })
    }
}

/// One `(slot, pack_id)` binding in a checkpoint's pack table: the writer's
/// local `ShardPool` slot for a live pack at checkpoint-write time, and that
/// pack's stable, globally unique identity ([`PackId`]). A reader translates
/// every checkpoint-encoded `slot` through this table into its own local slot
/// for the same `pack_id`, rather than trusting the writer's raw slot number
/// directly — slot numbers are a process-local, ephemeral handle, not
/// identity, and drift after any shard retirement leaves a hole in the
/// writer's slot table that a fresh reader's `discover_shards` (first-free-slot
/// in `pack_id` order) does not reproduce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackTableEntry {
    /// The writer's local shard slot at checkpoint-write time.
    pub slot: u16,
    /// The pack's stable identity.
    pub pack_id: PackId,
}

impl PackTableEntry {
    #[must_use]
    /// Encodes this entry in its fixed-width little-endian representation.
    pub fn encode(self) -> [u8; PACK_TABLE_ENTRY_LEN] {
        let mut bytes = [0; PACK_TABLE_ENTRY_LEN];
        bytes[..2].copy_from_slice(&self.slot.to_le_bytes());
        bytes[4..20].copy_from_slice(self.pack_id.as_bytes());
        bytes
    }

    #[must_use]
    /// Decodes exactly one fixed-width pack table entry, rejecting other lengths.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; PACK_TABLE_ENTRY_LEN] = bytes.try_into().ok()?;
        let mut pack_id = [0u8; crate::packfile::PACK_ID_LEN];
        pack_id.copy_from_slice(&bytes[4..20]);
        Some(Self {
            slot: u16::from_le_bytes(bytes[..2].try_into().ok()?),
            pack_id: PackId(pack_id),
        })
    }
}

/// Locates one collection's raw slot, homes, and tails arrays in a checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectionDirEntry {
    /// The collection whose raw slots this entry locates.
    pub collection_id: [u8; 16],
    /// The checkpoint generation for this collection.
    pub generation: u64,
    /// Byte offset of the collection's slot data in the checkpoint.
    pub slots_offset: u64,
    /// Byte offset of the collection's homes data in the checkpoint.
    /// Zero when homes were not persisted.
    pub homes_offset: u64,
    /// Byte offset of the collection's tails data in the checkpoint.
    /// Zero when tails were not persisted.
    pub tails_offset: u64,
    /// Number of slots allocated by the collection's index.
    pub capacity: u32,
    /// Number of occupied slots.
    pub slot_count: u32,
}

impl CollectionDirEntry {
    #[must_use]
    /// Encodes this entry in its fixed-width little-endian representation.
    pub fn encode(self) -> [u8; COLLECTION_DIR_ENTRY_LEN] {
        let mut bytes = [0; COLLECTION_DIR_ENTRY_LEN];
        bytes[..16].copy_from_slice(&self.collection_id);
        bytes[16..24].copy_from_slice(&self.generation.to_le_bytes());
        bytes[24..32].copy_from_slice(&self.slots_offset.to_le_bytes());
        bytes[32..40].copy_from_slice(&self.homes_offset.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.tails_offset.to_le_bytes());
        bytes[48..52].copy_from_slice(&self.capacity.to_le_bytes());
        bytes[52..56].copy_from_slice(&self.slot_count.to_le_bytes());
        bytes
    }

    #[must_use]
    /// Decodes exactly one fixed-width directory entry, rejecting other lengths.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; COLLECTION_DIR_ENTRY_LEN] = bytes.try_into().ok()?;
        Some(Self {
            collection_id: bytes[..16].try_into().ok()?,
            generation: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
            slots_offset: u64::from_le_bytes(bytes[24..32].try_into().ok()?),
            homes_offset: u64::from_le_bytes(bytes[32..40].try_into().ok()?),
            tails_offset: u64::from_le_bytes(bytes[40..48].try_into().ok()?),
            capacity: u32::from_le_bytes(bytes[48..52].try_into().ok()?),
            slot_count: u32::from_le_bytes(bytes[52..56].try_into().ok()?),
        })
    }
}
