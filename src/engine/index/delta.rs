//! The incremental index delta log (`index.delta`).
//!
//! Packfiles stay authoritative and the checkpoint stays a rebuildable
//! acceleration structure; this log is a further acceleration on top of the
//! checkpoint. Between full checkpoint rewrites, a session's index changes are
//! recorded as collection-level operations in the v1 log, so `sync()` can append a small
//! batch instead of rewriting the whole checkpoint. A crash at
//! any point degrades to the fingerprint gates below and an ordinary rescan.
//!
//! # Trusted gates (all must pass, else the log is ignored and the opener
//! falls back to a full rescan / the next sync rewrites the checkpoint):
//!
//! - The log's `base_fingerprint` must equal the checkpoint it continues.
//! - The log's `tail_fingerprint` must equal the fingerprint of the packs
//!   currently on disk (the state the frames were written against).
//! - Incremental v1 frame generations must match the checkpoint's recorded
//!   generation. Collection snapshots rebase one collection at a new
//!   generation, after which incremental frames must match that generation in
//!   file order.
//!
//! # Layout (all little-endian):
//!
//! ```text
//!   [DeltaLogHeader 16B]       magic "MTXL" | version | reserved | base_fingerprint
//!   [DeltaBatchHeader 8B]      magic "MTXB" | frame_count
//!   [v1: framed collection operations] variable-width records
//!   [DeltaLogTrailer 16B]      magic "MTXT" | reserved | tail_fingerprint
//!   [DeltaBatchHeader ..]*     -- further batches, each count-framed and trailer-terminated
//! ```
//!
//! Framing is count-driven, not magic-sniffed: a reader consumes exactly the
//! number of records named by each batch header, then expects the trailer. A
//! collection ID that happens to spell a magic value can never misdirect the
//! parser. A torn suffix is ignored and only complete batches are trusted.

use std::collections::HashMap;
use std::fs;
use std::io::{Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::{fmt, io};

use super::format::{DeltaFrame, DELTA_FRAME_LEN};
use super::redo::{RedoOp, RedoRecord, REDO_RECORD_LEN};
use crate::packfile::PackId;

/// File name of the incremental index delta log inside a store's base dir.
pub const INDEX_DELTA_FILE: &str = "index.delta";

/// Discover fingerprint-named delta-log epochs in a store directory.
///
/// Epoch files are named `index.delta.<16 lowercase hex digits>`. The
/// fingerprinted name lets an interrupted checkpoint handoff leave old and
/// new epochs side by side without making either one ambiguous to a reader.
///
/// # Errors
///
/// Returns an I/O error when the directory cannot be read or an epoch filename
/// contains a hexadecimal fingerprint that cannot be parsed.
pub fn list_epochs(base_dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let prefix = format!("{INDEX_DELTA_FILE}.");
    let mut epochs = Vec::new();
    for entry in fs::read_dir(base_dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(hex) = name.strip_prefix(&prefix) else {
            continue;
        };
        if hex.len() != 16 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let fingerprint = u64::from_str_radix(hex, 16).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid delta epoch filename {name}: {error}"),
            )
        })?;
        epochs.push((fingerprint, path));
    }
    epochs.sort_unstable_by_key(|(fingerprint, _)| *fingerprint);
    Ok(epochs)
}
/// Bytes in one log header: magic(4) + version(1) + reserved(3) + base fingerprint(8).
pub const DELTA_LOG_HEADER_LEN: usize = 16;
/// Bytes in one batch header: magic(4) + `frame_count`(4). Determines the
/// number of following 36-byte frames arithmetically.
pub const DELTA_BATCH_HEADER_LEN: usize = 8;
/// Bytes in one batch trailer: magic(4) + reserved(4) + tail fingerprint(8).
pub const DELTA_LOG_TRAILER_LEN: usize = 16;

/// Hard ceiling on the delta log file size accepted by the readers. The
/// writer's cap is the same size, large enough for a whole-collection v1
/// snapshot while still bounding replay memory; it exists so a corrupted or maliciously oversized
/// `index.delta` (e.g. a truncated-looking length field, or the file
/// replaced wholesale) can't make an opener allocate an unbounded buffer
/// before any structural validation runs. Generous relative to the writer's
/// own cap so it never rejects a real log.
const MAX_DELTA_LOG_FILE_BYTES: u64 = 256 * 1024 * 1024;

const DELTA_LOG_MAGIC: &[u8; 4] = b"MTXL";
/// The sole delta-log format version, with variable-length collection
/// operations. A new frame kind carries the logical-version table; an older
/// reader rejects the unknown frame and therefore the whole log, so it cannot
/// accept a coverage claim while ignoring that table.
const DELTA_LOG_VERSION: u8 = 1;
const DELTA_BATCH_MAGIC: &[u8; 4] = b"MTXB";
const DELTA_LOG_TRAILER_MAGIC: &[u8; 4] = b"MTXT";

const BASE_FINGERPRINT_OFFSET: usize = 8;
const TRAILER_FINGERPRINT_OFFSET: usize = 8;
/// Offset of the batch's frame-bytes CRC32 within the trailer's reserved
/// field (bytes 4..8, between the magic and the tail fingerprint).
const TRAILER_CRC_OFFSET: usize = 4;

/// V1 frame kinds. The frame envelope is `kind:u8 | payload_len:u32 | payload | crc32:u32`.
const V1_INCREMENTAL: u8 = 0x01;
const V1_COLLECTION_SNAPSHOT: u8 = 0x02;
const V1_COLLECTION_TOMBSTONE: u8 = 0x03;
const V1_COVERAGE: u8 = 0x04;
const V1_REDO: u8 = 0x05;
const V1_VERSIONS: u8 = 0x06;
const V1_OMITTED_SHARD_BYTES: u8 = 0x07;
const V1_FRAME_HEADER_LEN: usize = 1 + 4;
const V1_FRAME_TRAILER_LEN: usize = 4;
const V1_SNAPSHOT_FIXED_LEN: usize = 16 + 8 + 8 + 4;
const V1_TOMBSTONE_LEN: usize = 16 + 8;
const V1_COVERAGE_LEN: usize = 8;
/// Revision of the version-table payload: `revision:u8 | covered_lsn:u64 |
/// entry_count:u32 | entries`, each entry `collection_id:[u8;16] | version:u64`.
const V1_VERSIONS_REVISION: u8 = 1;
const V1_VERSIONS_FIXED_LEN: usize = 1 + 8 + 4;
/// Widened in place when the frame count was added. The kind is undeployed and
/// the exact-length check rejects the older 40-byte payload, so a stale log can
/// only force a scan; it cannot be replayed with a different meaning.
const V1_OMITTED_SHARD_BYTES_LEN: usize = 16 + 16 + 8 + 8;
const V1_VERSION_ENTRY_LEN: usize = 16 + 8;
/// Most entries one version table may carry. A table is a complete snapshot of a
/// pool's collection versions, so this bounds a pool's collection count for
/// delta coverage; a pool above it takes the full checkpoint path instead.
pub const MAX_VERSION_TABLE_ENTRIES: usize = 1 << 20;

/// One v1 operation in a count-framed delta batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaOperation {
    /// Apply one fixed-shape insertion to a reconstructed collection index.
    Incremental(DeltaFrame),
    /// One logical redo record: a change named by content identity, not by table
    /// position, so it replays into a table of any capacity. See
    /// [`super::redo`].
    Redo(RedoRecord),
    /// Create or replace a collection from a complete serialized index.
    /// `order_key` preserves the store's durable collection order even when
    /// the inspection sidecar is unavailable or stale.
    CollectionSnapshot {
        /// Collection being replaced or created.
        collection_id: [u8; 16],
        /// Structural generation represented by `index_blob`.
        generation: u64,
        /// Stable position in `collection_order`.
        order_key: u64,
        /// `BucketIndex` snapshot bytes. The payload is self-describing by
        /// length and validated using the pool's index configuration.
        index_blob: Vec<u8>,
    },
    /// Remove a collection from the replayed checkpoint state.
    CollectionTombstone {
        /// Collection being deleted.
        collection_id: [u8; 16],
        /// Generation observed by the deletion operation.
        generation: u64,
    },
    /// The pool's packs durably hold every journal frame of this pool at or
    /// below `covered_lsn`, and the index operations that precede this one in
    /// the log describe them.
    ///
    /// Always the last operation of its batch, and only ever written after the
    /// packs were fsynced, so a batch that carries it and validates (framing
    /// and CRC) is a durable coverage claim. A batch that is torn, or fails its
    /// CRC, claims nothing.
    Coverage {
        /// Highest journal LSN of this pool the packs durably cover.
        covered_lsn: u64,
    },
    /// A complete snapshot of the pool's collection logical versions through
    /// `covered_lsn`, sorted by collection id with no duplicates. Once the WAL
    /// groups that carried a version are reclaimed, this is where it survives, so
    /// a coverage claim that lets the journal drop them must travel with it.
    ///
    /// Every coverage claim carries one, and only a claim does: the table is
    /// the operation immediately before the batch's [`Self::Coverage`], with the
    /// same `covered_lsn`. A table with no matching claim, a claim with no table,
    /// or a claim that disagrees with its table damages the batch and it claims
    /// nothing.
    Versions {
        /// The journal LSN these versions are complete through.
        covered_lsn: u64,
        /// `(collection_id, logical_version)`, strictly ascending by id.
        entries: Vec<([u8; 16], u64)>,
    },
    /// Replace one omitted collection's ownership entry for a pack in the
    /// checkpoint inventory. A zero record count removes the pair.
    OmittedShardBytes {
        /// Omitted collection.
        collection_id: [u8; 16],
        /// Pack shard containing its physical frames.
        pack_id: PackId,
        /// Current frame count, or zero to remove the pair.
        records: u64,
        /// Current physical bytes, or zero to remove the pair.
        disk_bytes: u64,
    },
}

/// Encode one self-describing v1 frame. The CRC covers the kind, payload
/// length, and payload, so corruption in either framing or contents is caught.
///
/// # Errors
/// Returns `InvalidInput` if the encoded payload length does not fit `u32`.
pub fn encode_frame(operation: &DeltaOperation) -> io::Result<Vec<u8>> {
    let (kind, payload) = match operation {
        DeltaOperation::Incremental(frame) => (V1_INCREMENTAL, frame.encode().to_vec()),
        DeltaOperation::Redo(record) => (
            V1_REDO,
            record
                .encode()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
                .to_vec(),
        ),
        DeltaOperation::CollectionSnapshot {
            collection_id,
            generation,
            order_key,
            index_blob,
        } => {
            let blob_len = u32::try_from(index_blob.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "snapshot blob exceeds u32")
            })?;
            let mut payload =
                Vec::with_capacity(V1_SNAPSHOT_FIXED_LEN.saturating_add(index_blob.len()));
            payload.extend_from_slice(collection_id);
            payload.extend_from_slice(&generation.to_le_bytes());
            payload.extend_from_slice(&order_key.to_le_bytes());
            payload.extend_from_slice(&blob_len.to_le_bytes());
            payload.extend_from_slice(index_blob);
            (V1_COLLECTION_SNAPSHOT, payload)
        }
        DeltaOperation::CollectionTombstone {
            collection_id,
            generation,
        } => {
            let mut payload = Vec::with_capacity(V1_TOMBSTONE_LEN);
            payload.extend_from_slice(collection_id);
            payload.extend_from_slice(&generation.to_le_bytes());
            (V1_COLLECTION_TOMBSTONE, payload)
        }
        DeltaOperation::Coverage { covered_lsn } => {
            (V1_COVERAGE, covered_lsn.to_le_bytes().to_vec())
        }
        DeltaOperation::Versions {
            covered_lsn,
            entries,
        } => {
            if entries.len() > MAX_VERSION_TABLE_ENTRIES
                || entries.windows(2).any(|pair| pair[0].0 >= pair[1].0)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "version table is too large, unsorted or has a duplicate id",
                ));
            }
            let count = u32::try_from(entries.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "version count"))?;
            let mut payload = Vec::with_capacity(
                V1_VERSIONS_FIXED_LEN
                    .saturating_add(entries.len().saturating_mul(V1_VERSION_ENTRY_LEN)),
            );
            payload.push(V1_VERSIONS_REVISION);
            payload.extend_from_slice(&covered_lsn.to_le_bytes());
            payload.extend_from_slice(&count.to_le_bytes());
            for (collection_id, version) in entries {
                payload.extend_from_slice(collection_id);
                payload.extend_from_slice(&version.to_le_bytes());
            }
            (V1_VERSIONS, payload)
        }
        DeltaOperation::OmittedShardBytes {
            collection_id,
            pack_id,
            records,
            disk_bytes,
        } => {
            let mut payload = Vec::with_capacity(V1_OMITTED_SHARD_BYTES_LEN);
            payload.extend_from_slice(collection_id);
            payload.extend_from_slice(&pack_id.0);
            payload.extend_from_slice(&records.to_le_bytes());
            payload.extend_from_slice(&disk_bytes.to_le_bytes());
            (V1_OMITTED_SHARD_BYTES, payload)
        }
    };
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "delta frame exceeds u32"))?;
    let frame_len = V1_FRAME_HEADER_LEN
        .checked_add(payload.len())
        .and_then(|length| length.checked_add(V1_FRAME_TRAILER_LEN))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "delta frame length overflow")
        })?;
    let mut encoded = Vec::with_capacity(frame_len);
    encoded.push(kind);
    encoded.extend_from_slice(&payload_len.to_le_bytes());
    encoded.extend_from_slice(&payload);
    encoded.extend_from_slice(&crc32fast::hash(&encoded).to_le_bytes());
    Ok(encoded)
}

/// Decode one v1 frame from the front of `bytes`, returning its operation and
/// consumed length. Extra bytes belong to subsequent frames in the same batch.
/// Unknown kinds, invalid lengths, or checksum failures return `None`.
#[must_use]
pub fn decode_frame(bytes: &[u8]) -> Option<(DeltaOperation, usize)> {
    let kind = *bytes.first()?;
    let payload_len_bytes: [u8; 4] = bytes.get(1..5)?.try_into().ok()?;
    let payload_len = usize::try_from(u32::from_le_bytes(payload_len_bytes)).ok()?;
    let payload_start = V1_FRAME_HEADER_LEN;
    let payload_end = payload_start.checked_add(payload_len)?;
    let frame_end = payload_end.checked_add(V1_FRAME_TRAILER_LEN)?;
    let payload = bytes.get(payload_start..payload_end)?;
    let stored_crc = u32::from_le_bytes(bytes.get(payload_end..frame_end)?.try_into().ok()?);
    if crc32fast::hash(bytes.get(..payload_end)?) != stored_crc {
        return None;
    }

    let operation = match kind {
        V1_INCREMENTAL => DeltaFrame::decode(payload).map(DeltaOperation::Incremental)?,
        V1_REDO => RedoRecord::decode(payload).ok().map(DeltaOperation::Redo)?,
        V1_COLLECTION_SNAPSHOT => {
            if payload.len() < V1_SNAPSHOT_FIXED_LEN {
                return None;
            }
            let collection_id = payload.get(..16)?.try_into().ok()?;
            let generation = u64::from_le_bytes(payload.get(16..24)?.try_into().ok()?);
            let order_key = u64::from_le_bytes(payload.get(24..32)?.try_into().ok()?);
            let blob_len =
                usize::try_from(u32::from_le_bytes(payload.get(32..36)?.try_into().ok()?)).ok()?;
            let blob_end = V1_SNAPSHOT_FIXED_LEN.checked_add(blob_len)?;
            if blob_end != payload.len() {
                return None;
            }
            DeltaOperation::CollectionSnapshot {
                collection_id,
                generation,
                order_key,
                index_blob: payload.get(V1_SNAPSHOT_FIXED_LEN..blob_end)?.to_vec(),
            }
        }
        V1_COLLECTION_TOMBSTONE => {
            if payload.len() != V1_TOMBSTONE_LEN {
                return None;
            }
            DeltaOperation::CollectionTombstone {
                collection_id: payload.get(..16)?.try_into().ok()?,
                generation: u64::from_le_bytes(payload.get(16..24)?.try_into().ok()?),
            }
        }
        V1_COVERAGE => {
            if payload.len() != V1_COVERAGE_LEN {
                return None;
            }
            DeltaOperation::Coverage {
                covered_lsn: u64::from_le_bytes(payload.try_into().ok()?),
            }
        }
        V1_VERSIONS => {
            let (covered_lsn, entries) = parse_versions_payload(payload)?;
            DeltaOperation::Versions {
                covered_lsn,
                entries,
            }
        }
        V1_OMITTED_SHARD_BYTES => {
            if payload.len() != V1_OMITTED_SHARD_BYTES_LEN {
                return None;
            }
            DeltaOperation::OmittedShardBytes {
                collection_id: payload.get(..16)?.try_into().ok()?,
                pack_id: PackId(payload.get(16..32)?.try_into().ok()?),
                records: u64::from_le_bytes(payload.get(32..40)?.try_into().ok()?),
                disk_bytes: u64::from_le_bytes(payload.get(40..48)?.try_into().ok()?),
            }
        }
        _ => return None,
    };
    Some((operation, frame_end))
}

/// Validate and decode a version-table payload: the revision, an exact length
/// for the stated count, a bounded count, and strictly ascending ids.
fn parse_versions_payload(payload: &[u8]) -> Option<(u64, VersionEntries)> {
    if *payload.first()? != V1_VERSIONS_REVISION {
        return None;
    }
    let covered_lsn = u64::from_le_bytes(payload.get(1..9)?.try_into().ok()?);
    let count = usize::try_from(u32::from_le_bytes(payload.get(9..13)?.try_into().ok()?)).ok()?;
    if count > MAX_VERSION_TABLE_ENTRIES {
        return None;
    }
    let expected = V1_VERSIONS_FIXED_LEN.checked_add(count.checked_mul(V1_VERSION_ENTRY_LEN)?)?;
    if payload.len() != expected {
        return None;
    }
    let mut entries: Vec<([u8; 16], u64)> = Vec::with_capacity(count);
    let body = payload.get(V1_VERSIONS_FIXED_LEN..)?;
    let (chunks, remainder) = body.as_chunks::<V1_VERSION_ENTRY_LEN>();
    if !remainder.is_empty() {
        return None;
    }
    for chunk in chunks {
        let id: [u8; 16] = chunk.get(..16)?.try_into().ok()?;
        let version = u64::from_le_bytes(chunk.get(16..24)?.try_into().ok()?);
        if entries.last().is_some_and(|(previous, _)| *previous >= id) {
            return None;
        }
        entries.push((id, version));
    }
    Some((covered_lsn, entries))
}

/// Encode the fixed-width log header for `base_fingerprint`.
#[must_use]
pub fn encode_header(base_fingerprint: u64) -> [u8; DELTA_LOG_HEADER_LEN] {
    let mut bytes = [0u8; DELTA_LOG_HEADER_LEN];
    bytes[..4].copy_from_slice(DELTA_LOG_MAGIC);
    bytes[4] = DELTA_LOG_VERSION;
    bytes[BASE_FINGERPRINT_OFFSET..16].copy_from_slice(&base_fingerprint.to_le_bytes());
    bytes
}

/// Encode the fixed-width batch header for `frame_count`.
#[must_use]
pub fn encode_batch_header(frame_count: u32) -> [u8; DELTA_BATCH_HEADER_LEN] {
    let mut bytes = [0u8; DELTA_BATCH_HEADER_LEN];
    bytes[..4].copy_from_slice(DELTA_BATCH_MAGIC);
    bytes[4..8].copy_from_slice(&frame_count.to_le_bytes());
    bytes
}

/// Encode the fixed-width batch trailer for `tail_fingerprint`, with `crc`
/// the CRC32 of the batch's frame bytes and `tail_fingerprint` together
/// (stored at byte offset 4 of the trailer's reserved field).
#[must_use]
pub fn encode_trailer(tail_fingerprint: u64, crc: u32) -> [u8; DELTA_LOG_TRAILER_LEN] {
    let mut bytes = [0u8; DELTA_LOG_TRAILER_LEN];
    bytes[..4].copy_from_slice(DELTA_LOG_TRAILER_MAGIC);
    bytes[TRAILER_CRC_OFFSET..8].copy_from_slice(&crc.to_le_bytes());
    bytes[TRAILER_FINGERPRINT_OFFSET..16].copy_from_slice(&tail_fingerprint.to_le_bytes());
    bytes
}

/// CRC32 covering one batch's frame bytes *and* its `tail_fingerprint`, as
/// stored in the trailer's reserved field. Folding the fingerprint into the
/// CRC means fingerprint-only corruption (the frame bytes untouched) is also
/// caught here, rather than relying solely on the fingerprint gate in
/// `storage.rs` matching it against the wrong thing.
#[must_use]
fn batch_crc(frames_bytes: &[u8], tail_fingerprint: u64) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(frames_bytes);
    hasher.update(&tail_fingerprint.to_le_bytes());
    hasher.finalize()
}

/// Validated result of a lightweight delta-log scan.
#[derive(Debug, Clone, Copy)]
pub struct DeltaTailFingerprint {
    /// The `base_fingerprint` from the log header (matches the checkpoint
    /// that this delta continues).
    pub base_fingerprint: u64,
    /// The last committed `tail_fingerprint` from the validated batches.
    pub tail_fingerprint: u64,
    /// Whether a torn tail was encountered after the last committed batch.
    /// `true` means the file ended mid-batch (expected if writer crashed);
    /// `false` means we read to EOF cleanly after a complete batch.
    pub torn_tail: bool,
    /// The newest journal coverage any committed batch claims (v1 logs only).
    pub coverage: Option<u64>,
}

/// Failure while inspecting a delta log's durable fingerprint.
#[derive(Debug)]
pub enum DeltaFingerprintError {
    /// The delta log could not be accessed or read.
    Io {
        /// Delta-log path involved in the operation.
        path: PathBuf,
        /// Operation being performed when the I/O error occurred.
        operation: &'static str,
        /// Underlying operating-system error.
        source: io::Error,
    },
    /// The delta log has an invalid or unsupported on-disk structure.
    Invalid {
        /// Delta-log path involved in the validation failure.
        path: PathBuf,
        /// Human-readable validation failure.
        reason: String,
    },
}

impl fmt::Display for DeltaFingerprintError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                path,
                operation,
                source,
            } => write!(formatter, "{} {}: {source}", operation, path.display()),
            Self::Invalid { path, reason } => {
                write!(
                    formatter,
                    "invalid delta fingerprint {}: {reason}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for DeltaFingerprintError {}

pub(crate) fn invalid(path: &Path, reason: impl Into<String>) -> DeltaFingerprintError {
    DeltaFingerprintError::Invalid {
        path: path.to_owned(),
        reason: reason.into(),
    }
}

pub(crate) fn io_error(
    path: &Path,
    operation: &'static str,
    source: io::Error,
) -> DeltaFingerprintError {
    DeltaFingerprintError::Io {
        path: path.to_owned(),
        operation,
        source,
    }
}

/// A sequential reader over a delta log that remembers its position, so the
/// tail scanners can walk every frame through one large buffer instead of a
/// `seek` and a `read` system call per frame. A seek to where the reader
/// already is costs nothing; any other seek discards the buffer.
struct TrackedReader {
    reader: io::BufReader<fs::File>,
    position: u64,
}

impl TrackedReader {
    /// Buffer size: large enough that a log scan is a few big sequential reads.
    const BUFFER_BYTES: usize = 1 << 20;

    /// Wrap `file`, whose read position is currently `position`.
    fn new(file: fs::File, position: u64) -> Self {
        Self {
            reader: io::BufReader::with_capacity(Self::BUFFER_BYTES, file),
            position,
        }
    }

    fn seek_to(&mut self, target: u64) -> io::Result<()> {
        if target != self.position {
            io::Seek::seek(&mut self.reader, io::SeekFrom::Start(target))?;
            self.position = target;
        }
        Ok(())
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        io::Read::read_exact(&mut self.reader, buf)?;
        self.position = self
            .position
            .saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        Ok(())
    }
}

fn read_v1_tail_fingerprint(
    file: &mut TrackedReader,
    path: &Path,
    len: u64,
    header: &[u8; DELTA_LOG_HEADER_LEN],
) -> Result<DeltaTailFingerprint, DeltaFingerprintError> {
    let base_fingerprint = u64::from_le_bytes(
        header[BASE_FINGERPRINT_OFFSET..DELTA_LOG_HEADER_LEN]
            .try_into()
            .map_err(|_| invalid(path, "invalid base fingerprint"))?,
    );
    let mut pos = u64::try_from(DELTA_LOG_HEADER_LEN)
        .map_err(|_| invalid(path, "log header length overflows u64"))?;
    let mut last_tail = None;
    let mut coverage: Option<u64> = None;

    while pos < len {
        let batch_header_end = pos
            .checked_add(u64::try_from(DELTA_BATCH_HEADER_LEN).unwrap_or(u64::MAX))
            .ok_or_else(|| invalid(path, "batch header offset overflow"))?;
        if batch_header_end > len {
            break;
        }
        file.seek_to(pos)
            .map_err(|error| io_error(path, "seek v1 batch header", error))?;
        let mut batch_header = [0u8; DELTA_BATCH_HEADER_LEN];
        if let Err(error) = file.read_exact(&mut batch_header) {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                break;
            }
            return Err(io_error(path, "read v1 batch header", error));
        }
        if &batch_header[..4] != DELTA_BATCH_MAGIC {
            break;
        }
        let operation_count = u32::from_le_bytes(
            batch_header[4..8]
                .try_into()
                .map_err(|_| invalid(path, "invalid v1 operation count"))?,
        );
        let Some((cursor, mut batch_crc, batch_coverage)) =
            scan_v1_frames(file, path, len, batch_header_end, operation_count)?
        else {
            break;
        };
        let trailer_end = cursor
            .checked_add(u64::try_from(DELTA_LOG_TRAILER_LEN).unwrap_or(u64::MAX))
            .ok_or_else(|| invalid(path, "v1 batch trailer boundary overflow"))?;
        if trailer_end > len {
            break;
        }
        file.seek_to(cursor)
            .map_err(|error| io_error(path, "seek v1 batch trailer", error))?;
        let mut trailer = [0u8; DELTA_LOG_TRAILER_LEN];
        file.read_exact(&mut trailer)
            .map_err(|error| io_error(path, "read v1 batch trailer", error))?;
        if &trailer[..4] != DELTA_LOG_TRAILER_MAGIC {
            break;
        }
        let tail_fingerprint = u64::from_le_bytes(trailer[8..16].try_into().unwrap());
        batch_crc.update(&trailer[8..16]);
        let stored_crc = u32::from_le_bytes(trailer[4..8].try_into().unwrap());
        if batch_crc.finalize() != stored_crc {
            break;
        }
        last_tail = Some(tail_fingerprint);
        // Only a batch that passed its CRC can claim coverage.
        if let Some(claimed) = batch_coverage {
            coverage = Some(coverage.map_or(claimed, |old: u64| old.max(claimed)));
        }
        pos = trailer_end;
    }

    let Some(tail_fingerprint) = last_tail else {
        return Err(invalid(path, "no committed v1 delta batch"));
    };
    Ok(DeltaTailFingerprint {
        base_fingerprint,
        tail_fingerprint,
        torn_tail: pos < len,
        coverage,
    })
}

fn scan_v1_frames(
    file: &mut TrackedReader,
    path: &Path,
    file_len: u64,
    mut cursor: u64,
    operation_count: u32,
) -> Result<Option<(u64, crc32fast::Hasher, Option<u64>)>, DeltaFingerprintError> {
    let mut batch_crc = crc32fast::Hasher::new();
    let mut claims = 0usize;
    let mut tables = 0usize;
    let mut last = FrameFact::Other;
    let mut before_last = FrameFact::Other;
    for _ in 0..operation_count {
        let Some((next, fact)) = scan_v1_frame(file, path, file_len, cursor, &mut batch_crc)?
        else {
            return Ok(None);
        };
        cursor = next;
        match fact {
            FrameFact::Coverage(_) => claims = claims.saturating_add(1),
            FrameFact::Versions(_) => tables = tables.saturating_add(1),
            FrameFact::Other => {}
        }
        before_last = last;
        last = fact;
    }
    // The same shape rule `read_delta_log` applies: a claim is last and directly
    // follows the one table that names the same LSN, and a table has a claim.
    let coverage = match (claims, tables) {
        (0, 0) => None,
        (1, 1) => match (before_last, last) {
            (FrameFact::Versions(table), FrameFact::Coverage(claimed)) if table == claimed => {
                Some(claimed)
            }
            _ => return Ok(None),
        },
        _ => return Ok(None),
    };
    Ok(Some((cursor, batch_crc, coverage)))
}

/// What a frame contributes to the batch shape check.
#[derive(Clone, Copy)]
enum FrameFact {
    Other,
    Coverage(u64),
    Versions(u64),
}

#[allow(
    clippy::too_many_lines,
    reason = "streams one frame's fixed header, payload and checksum in order"
)]
fn scan_v1_frame(
    file: &mut TrackedReader,
    path: &Path,
    file_len: u64,
    cursor: u64,
    batch_crc: &mut crc32fast::Hasher,
) -> Result<Option<(u64, FrameFact)>, DeltaFingerprintError> {
    let header_len = u64::try_from(V1_FRAME_HEADER_LEN)
        .map_err(|_| invalid(path, "v1 frame header length overflows u64"))?;
    let Some(header_end) = cursor
        .checked_add(header_len)
        .filter(|end| *end <= file_len)
    else {
        return Ok(None);
    };
    file.seek_to(cursor)
        .map_err(|error| io_error(path, "seek v1 frame header", error))?;
    let mut header = [0u8; V1_FRAME_HEADER_LEN];
    file.read_exact(&mut header)
        .map_err(|error| io_error(path, "read v1 frame header", error))?;
    let payload_len = u64::from(u32::from_le_bytes(
        header[1..5]
            .try_into()
            .map_err(|_| invalid(path, "invalid v1 frame length"))?,
    ));
    let payload_end = header_end
        .checked_add(payload_len)
        .ok_or_else(|| invalid(path, "v1 frame payload boundary overflow"))?;
    let checksum_end = payload_end
        .checked_add(u64::try_from(V1_FRAME_TRAILER_LEN).unwrap_or(u64::MAX))
        .ok_or_else(|| invalid(path, "v1 frame length overflow"))?;
    if checksum_end > file_len {
        return Ok(None);
    }
    let fixed_len = match header[0] {
        V1_INCREMENTAL if payload_len == u64::try_from(DELTA_FRAME_LEN).unwrap_or(u64::MAX) => 0,
        V1_REDO if payload_len == u64::try_from(REDO_RECORD_LEN).unwrap_or(u64::MAX) => 0,
        V1_COLLECTION_SNAPSHOT
            if payload_len >= u64::try_from(V1_SNAPSHOT_FIXED_LEN).unwrap_or(u64::MAX) =>
        {
            V1_SNAPSHOT_FIXED_LEN
        }
        V1_COLLECTION_TOMBSTONE
            if payload_len == u64::try_from(V1_TOMBSTONE_LEN).unwrap_or(u64::MAX) =>
        {
            0
        }
        V1_COVERAGE if payload_len == u64::try_from(V1_COVERAGE_LEN).unwrap_or(u64::MAX) => 0,
        V1_VERSIONS
            if payload_len >= u64::try_from(V1_VERSIONS_FIXED_LEN).unwrap_or(u64::MAX)
                && payload_len <= max_versions_payload_len() =>
        {
            0
        }
        _ => return Ok(None),
    };
    let is_coverage = header[0] == V1_COVERAGE;
    let is_versions = header[0] == V1_VERSIONS;
    let mut versions_payload: Vec<u8> = Vec::new();
    let mut coverage_bytes = [0u8; V1_COVERAGE_LEN];
    let mut frame_crc = crc32fast::Hasher::new();
    frame_crc.update(&header);
    batch_crc.update(&header);
    let mut remaining = payload_len;
    if fixed_len > 0 {
        let mut fixed = [0u8; V1_SNAPSHOT_FIXED_LEN];
        file.read_exact(&mut fixed)
            .map_err(|error| io_error(path, "read v1 snapshot header", error))?;
        let blob_len = u64::from(u32::from_le_bytes(
            fixed[32..36]
                .try_into()
                .map_err(|_| invalid(path, "invalid v1 snapshot length"))?,
        ));
        if u64::try_from(fixed_len)
            .unwrap_or(u64::MAX)
            .checked_add(blob_len)
            != Some(payload_len)
        {
            return Ok(None);
        }
        frame_crc.update(&fixed);
        batch_crc.update(&fixed);
        remaining = remaining.saturating_sub(u64::try_from(fixed_len).unwrap_or(u64::MAX));
    }
    let mut chunk = [0u8; 16 * 1024];
    while remaining > 0 {
        let chunk_size = usize::try_from(remaining.min(chunk.len() as u64)).unwrap_or(chunk.len());
        file.read_exact(&mut chunk[..chunk_size])
            .map_err(|error| io_error(path, "read v1 frame payload", error))?;
        if is_coverage {
            // A coverage payload is exactly eight bytes, read in one chunk.
            coverage_bytes.copy_from_slice(&chunk[..V1_COVERAGE_LEN]);
        }
        if is_versions {
            // A version table is validated whole, so keep its payload.
            versions_payload.extend_from_slice(&chunk[..chunk_size]);
        }
        frame_crc.update(&chunk[..chunk_size]);
        batch_crc.update(&chunk[..chunk_size]);
        remaining = remaining.saturating_sub(u64::try_from(chunk_size).unwrap_or(u64::MAX));
    }
    let mut stored_crc = [0u8; V1_FRAME_TRAILER_LEN];
    file.read_exact(&mut stored_crc)
        .map_err(|error| io_error(path, "read v1 frame checksum", error))?;
    if u32::from_le_bytes(stored_crc) != frame_crc.finalize() {
        return Ok(None);
    }
    batch_crc.update(&stored_crc);
    let fact = if is_coverage {
        FrameFact::Coverage(u64::from_le_bytes(coverage_bytes))
    } else if is_versions {
        let Some((covered_lsn, _)) = parse_versions_payload(&versions_payload) else {
            return Ok(None);
        };
        FrameFact::Versions(covered_lsn)
    } else {
        FrameFact::Other
    };
    Ok(Some((checksum_end, fact)))
}

/// Largest valid version-table payload.
fn max_versions_payload_len() -> u64 {
    u64::try_from(
        V1_VERSIONS_FIXED_LEN.saturating_add(MAX_VERSION_TABLE_ENTRIES * V1_VERSION_ENTRY_LEN),
    )
    .unwrap_or(u64::MAX)
}

/// Lightweight forward scan of the delta log's last committed
/// `tail_fingerprint`.
///
/// Walks each batch from the log header forward — reading batch headers,
/// computing frame/trailer boundaries with checked arithmetic, and
/// verifying CRC — retaining the last valid `tail_fingerprint`.  Stops at
/// the first torn or corrupt suffix.  This avoids decoding individual
/// [`DeltaFrame`] records while still validating every batch boundary.
///
/// When a torn trailing batch is encountered the function returns the
/// last _valid_ `tail_fingerprint` (from a prior committed batch), which
/// is the correct durable generation for the committed prefix.  Returns
/// `None` only when the file is missing, too short, has an unrecognized
/// magic/version, or has no committed batches at all. A missing file is
/// returned as `Ok(None)` so callers can fall back to the checkpoint.
///
/// # Errors
///
/// Returns [`DeltaFingerprintError`] when the file cannot be read or its
/// committed structure is invalid.
#[allow(
    clippy::too_many_lines,
    reason = "parses the fixed-width log format in one pass"
)]
pub fn read_delta_tail_fingerprint(
    path: &Path,
) -> Result<Option<DeltaTailFingerprint>, DeltaFingerprintError> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error(path, "open delta log", error)),
    };
    let len = file
        .metadata()
        .map_err(|error| io_error(path, "stat delta log", error))?
        .len();
    let log_header_len = u64::try_from(DELTA_LOG_HEADER_LEN)
        .map_err(|_| invalid(path, "log header length overflows u64"))?;
    let batch_header_len = u64::try_from(DELTA_BATCH_HEADER_LEN)
        .map_err(|_| invalid(path, "batch header length overflows u64"))?;
    let trailer_len = u64::try_from(DELTA_LOG_TRAILER_LEN)
        .map_err(|_| invalid(path, "trailer length overflows u64"))?;
    let delta_frame_len =
        u64::try_from(DELTA_FRAME_LEN).map_err(|_| invalid(path, "frame length overflows u64"))?;

    // Reject files that exceed the writer's own cap.
    if len > MAX_DELTA_LOG_FILE_BYTES {
        return Err(invalid(path, "file exceeds maximum delta-log size"));
    }

    // --- log header ---
    if len < log_header_len {
        return Err(invalid(path, "truncated log header"));
    }
    let mut log_hdr = [0u8; DELTA_LOG_HEADER_LEN];
    file.seek(std::io::SeekFrom::Start(0))
        .map_err(|error| io_error(path, "seek delta log header", error))?;
    file.read_exact(&mut log_hdr)
        .map_err(|error| io_error(path, "read delta log header", error))?;
    if &log_hdr[..4] != DELTA_LOG_MAGIC {
        return Err(invalid(path, "unrecognized magic"));
    }
    if log_hdr[4] == DELTA_LOG_VERSION {
        let mut reader = TrackedReader::new(file, log_header_len);
        return read_v1_tail_fingerprint(&mut reader, path, len, &log_hdr).map(Some);
    }
    if log_hdr[4] != DELTA_LOG_VERSION {
        return Err(invalid(path, "unrecognized version"));
    }
    let base_fp = u64::from_le_bytes(
        log_hdr[8..16]
            .try_into()
            .map_err(|_| invalid(path, "invalid base fingerprint"))?,
    );

    let mut pos = log_header_len;
    let mut tail_fingerprint: Option<u64> = None;

    loop {
        // Enough room for a batch header + trailer?
        let batch_header_end = pos
            .checked_add(batch_header_len)
            .ok_or_else(|| invalid(path, "batch header offset overflow"))?;
        if batch_header_end
            .checked_add(trailer_len)
            .ok_or_else(|| invalid(path, "batch trailer boundary overflow"))?
            > len
        {
            break;
        }
        // --- batch header ---
        let mut batch_hdr = [0u8; DELTA_BATCH_HEADER_LEN];
        file.seek(std::io::SeekFrom::Start(pos))
            .map_err(|error| io_error(path, "seek batch header", error))?;
        file.read_exact(&mut batch_hdr)
            .map_err(|error| io_error(path, "read batch header", error))?;
        if &batch_hdr[..4] != DELTA_BATCH_MAGIC {
            return match tail_fingerprint {
                Some(tail_fingerprint) => Ok(Some(DeltaTailFingerprint {
                    coverage: None,
                    base_fingerprint: base_fp,
                    tail_fingerprint,
                    torn_tail: pos < len,
                })),
                None => Err(invalid(
                    path,
                    format!("invalid batch header at offset {pos}"),
                )),
            };
        }
        let frame_count = u64::from(u32::from_le_bytes(
            batch_hdr[4..8]
                .try_into()
                .map_err(|_| invalid(path, "invalid frame count"))?,
        ));
        let frame_bytes_len = frame_count
            .checked_mul(delta_frame_len)
            .ok_or_else(|| invalid(path, "frame byte length overflow"))?;
        let trailer_start = batch_header_end
            .checked_add(frame_bytes_len)
            .ok_or_else(|| invalid(path, "trailer offset overflow"))?;
        if trailer_start
            .checked_add(trailer_len)
            .ok_or_else(|| invalid(path, "trailer boundary overflow"))?
            > len
        {
            // Torn tail: not enough bytes for complete batch + trailer
            break;
        }
        // --- trailer ---
        let mut trailer = [0u8; DELTA_LOG_TRAILER_LEN];
        file.seek(std::io::SeekFrom::Start(trailer_start))
            .map_err(|error| io_error(path, "seek delta trailer", error))?;
        file.read_exact(&mut trailer)
            .map_err(|error| io_error(path, "read delta trailer", error))?;
        if &trailer[..4] != DELTA_LOG_TRAILER_MAGIC {
            break;
        }
        let tfp = u64::from_le_bytes(
            trailer[TRAILER_FINGERPRINT_OFFSET..16]
                .try_into()
                .map_err(|_| invalid(path, "invalid trailer fingerprint"))?,
        );
        let stored_crc = u32::from_le_bytes(
            trailer[TRAILER_CRC_OFFSET..8]
                .try_into()
                .map_err(|_| invalid(path, "invalid trailer CRC"))?,
        );
        // --- frame bytes for CRC ---
        let frames_start = batch_header_end;
        let frames_len_usize = usize::try_from(frame_bytes_len)
            .map_err(|_| invalid(path, "frame bytes do not fit in memory"))?;
        let mut frames = vec![0u8; frames_len_usize];
        file.seek(std::io::SeekFrom::Start(frames_start))
            .map_err(|error| io_error(path, "seek delta frames", error))?;
        file.read_exact(&mut frames)
            .map_err(|error| io_error(path, "read delta frames", error))?;
        if batch_crc(&frames, tfp) != stored_crc {
            if tail_fingerprint.is_some() {
                break;
            }
            return Err(invalid(path, format!("invalid batch CRC at offset {pos}")));
        }
        tail_fingerprint = Some(tfp);
        pos = trailer_start
            .checked_add(trailer_len)
            .ok_or_else(|| invalid(path, "next batch offset overflow"))?;
    }
    // Determine if we stopped due to a torn tail (insufficient bytes for next batch)
    // or because we reached EOF cleanly after a complete batch.
    let torn_tail = pos < len;
    match tail_fingerprint {
        Some(tail_fingerprint) => Ok(Some(DeltaTailFingerprint {
            coverage: None,
            base_fingerprint: base_fp,
            tail_fingerprint,
            torn_tail,
        })),
        None => Err(invalid(path, "no committed delta batch")),
    }
}

/// Length in bytes of one fully framed batch carrying `frame_count` frames.
#[must_use]
pub fn batch_len(frame_count: usize) -> Option<usize> {
    DELTA_BATCH_HEADER_LEN
        .checked_add(frame_count.checked_mul(DELTA_FRAME_LEN)?)?
        .checked_add(DELTA_LOG_TRAILER_LEN)
}

/// Length in bytes of one v1 frame around a payload of `payload_len` bytes, or
/// `None` if the payload does not fit the frame's `u32` length.
#[must_use]
pub fn v1_frame_len(payload_len: usize) -> Option<usize> {
    u32::try_from(payload_len).ok()?;
    V1_FRAME_HEADER_LEN
        .checked_add(payload_len)?
        .checked_add(V1_FRAME_TRAILER_LEN)
}

/// Length of a batch with no operations: its header and trailer.
#[must_use]
pub const fn v1_empty_batch_len() -> usize {
    DELTA_BATCH_HEADER_LEN + DELTA_LOG_TRAILER_LEN
}

/// Length of one framed incremental slot operation.
#[must_use]
pub const fn v1_incremental_frame_len() -> usize {
    V1_FRAME_HEADER_LEN + DELTA_FRAME_LEN + V1_FRAME_TRAILER_LEN
}

/// Length of one framed logical redo record.
#[must_use]
pub const fn v1_redo_frame_len() -> usize {
    V1_FRAME_HEADER_LEN + REDO_RECORD_LEN + V1_FRAME_TRAILER_LEN
}

/// Length of one framed collection tombstone.
#[must_use]
pub const fn v1_tombstone_frame_len() -> usize {
    V1_FRAME_HEADER_LEN + V1_TOMBSTONE_LEN + V1_FRAME_TRAILER_LEN
}

/// Length of one framed coverage claim.
#[must_use]
pub const fn v1_coverage_frame_len() -> usize {
    V1_FRAME_HEADER_LEN + V1_COVERAGE_LEN + V1_FRAME_TRAILER_LEN
}

/// Encoded size of one omitted-shard byte-total frame.
#[must_use]
pub const fn v1_omitted_shard_bytes_frame_len() -> usize {
    V1_FRAME_HEADER_LEN + V1_OMITTED_SHARD_BYTES_LEN + V1_FRAME_TRAILER_LEN
}

/// Length of one framed version table with `entry_count` entries.
#[must_use]
pub fn v1_versions_frame_len(entry_count: usize) -> Option<usize> {
    v1_frame_len(V1_VERSIONS_FIXED_LEN.checked_add(entry_count.checked_mul(V1_VERSION_ENTRY_LEN)?)?)
}

/// Length of one framed collection snapshot whose index blob is `blob_len`
/// bytes, known without building the blob.
#[must_use]
pub fn v1_snapshot_frame_len(blob_len: usize) -> Option<usize> {
    v1_frame_len(V1_SNAPSHOT_FIXED_LEN.checked_add(blob_len)?)
}

/// Length in bytes of one framed v1 batch carrying `operations`, or `None` if a
/// payload does not fit the frame's `u32` length or the total overflows `usize`.
#[must_use]
pub fn v1_batch_len(operations: &[DeltaOperation]) -> Option<usize> {
    let mut total = v1_empty_batch_len();
    for operation in operations {
        let frame_len = match operation {
            DeltaOperation::Incremental(_) => v1_incremental_frame_len(),
            DeltaOperation::Redo(_) => v1_redo_frame_len(),
            DeltaOperation::CollectionSnapshot { index_blob, .. } => {
                v1_snapshot_frame_len(index_blob.len())?
            }
            DeltaOperation::CollectionTombstone { .. } => v1_tombstone_frame_len(),
            DeltaOperation::Coverage { .. } => v1_coverage_frame_len(),
            DeltaOperation::Versions { entries, .. } => v1_versions_frame_len(entries.len())?,
            DeltaOperation::OmittedShardBytes { .. } => v1_omitted_shard_bytes_frame_len(),
        };
        total = total.checked_add(frame_len)?;
    }
    Some(total)
}

/// A decoded v1 delta log that passed its structural gates.
#[derive(Debug)]
pub struct DeltaLog {
    /// The checkpoint fingerprint this log continues from.
    pub base_fingerprint: u64,
    /// The pack fingerprint the final committed batch was written against.
    pub tail_fingerprint: u64,
    /// Byte length of the committed region through the last committed trailer.
    pub file_len: u64,
    /// Whether a torn or unparsable tail was encountered after the last batch.
    pub torn_tail: bool,
    /// Every committed operation in file order (torn trailing batches absent).
    pub operations: Vec<DeltaOperation>,
    /// The newest journal coverage a committed batch claims, if any did.
    pub coverage: Option<u64>,
    /// How many of `operations` come up to and including the last coverage
    /// operation: the prefix whose index changes are exactly what that coverage
    /// describes. Zero when no batch carries coverage.
    pub coverage_prefix_ops: usize,
    /// The collection version table of the newest coverage claim (the one with
    /// the highest covered LSN; a later batch wins a tie). Each table is a
    /// complete snapshot, so this one supersedes the earlier ones.
    pub version_table: Option<VersionTable>,
}

/// `(collection_id, logical_version)`, strictly ascending by id.
pub type VersionEntries = Vec<([u8; 16], u64)>;

/// A complete snapshot of a pool's collection logical versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionTable {
    /// The journal LSN the versions are complete through.
    pub covered_lsn: u64,
    /// The versions, strictly ascending by collection id.
    pub entries: VersionEntries,
}

/// The writer appends its one coverage claim as the last operation of a batch,
/// directly after the version table that claim carries, which names the same
/// LSN. A batch with neither is an index-only batch.
fn coverage_claim_is_well_placed(operations: &[DeltaOperation]) -> bool {
    let claims = operations
        .iter()
        .filter(|operation| matches!(operation, DeltaOperation::Coverage { .. }))
        .count();
    let tables = operations
        .iter()
        .filter(|operation| matches!(operation, DeltaOperation::Versions { .. }))
        .count();
    match (claims, tables) {
        (0, 0) => true,
        (1, 1) => {
            let Some((
                DeltaOperation::Coverage {
                    covered_lsn: claimed,
                },
                before,
            )) = operations.split_last()
            else {
                return false;
            };
            matches!(
                before.last(),
                Some(DeltaOperation::Versions { covered_lsn, .. }) if covered_lsn == claimed
            )
        }
        _ => false,
    }
}

/// Read and structurally validate a v1 delta log.
///
/// The frame region is variable-length, so after the fixed batch header the
/// reader decodes exactly `frame_count` self-describing frames and
/// expects the trailer immediately after the last one — it never scans for
/// magic inside a payload. A frame that fails to decode, a short frame region,
/// or a bad batch CRC after at least one committed batch is treated as the end
/// of the trustworthy prefix; the fingerprint gates in storage reject a log
/// that has lost a later batch. Returns `None` for a missing file, a bad
/// header, the wrong version, or a log with no complete committed batch.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "decodes the batch framing, shape rules and coverage in one pass"
)]
pub fn read_delta_log(path: &Path) -> Option<DeltaLog> {
    use std::io::Read;
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len > MAX_DELTA_LOG_FILE_BYTES {
        return None;
    }
    let mut buf = vec![0u8; usize::try_from(len).ok()?];
    file.read_exact(&mut buf).ok()?;
    if buf.len() < DELTA_LOG_HEADER_LEN {
        return None;
    }
    if &buf[..4] != DELTA_LOG_MAGIC || buf[4] != DELTA_LOG_VERSION {
        return None;
    }
    let base_fingerprint = u64::from_le_bytes(buf[BASE_FINGERPRINT_OFFSET..16].try_into().ok()?);

    let mut operations: Vec<DeltaOperation> = Vec::new();
    let mut tail_fingerprint: Option<u64> = None;
    let mut coverage: Option<u64> = None;
    let mut coverage_prefix_ops = 0usize;
    let mut version_table: Option<VersionTable> = None;
    let mut offset = DELTA_LOG_HEADER_LEN;
    while offset < buf.len() {
        let Some(header_end) = offset.checked_add(DELTA_BATCH_HEADER_LEN) else {
            break;
        };
        let Some(header) = buf.get(offset..header_end) else {
            break;
        };
        if &header[..4] != DELTA_BATCH_MAGIC {
            break;
        }
        let frame_count = u32::from_le_bytes(header[4..8].try_into().ok()?) as usize;

        let mut cursor = header_end;
        let mut batch_operations: Vec<DeltaOperation> = Vec::new();
        let mut decoded_all = true;
        for _ in 0..frame_count {
            let Some(remaining) = buf.get(cursor..) else {
                decoded_all = false;
                break;
            };
            let Some((operation, consumed)) = decode_frame(remaining) else {
                decoded_all = false;
                break;
            };
            if consumed == 0 {
                decoded_all = false;
                break;
            }
            batch_operations.push(operation);
            let Some(next) = cursor.checked_add(consumed) else {
                decoded_all = false;
                break;
            };
            cursor = next;
        }
        if !decoded_all {
            break;
        }

        let Some(trailer_end) = cursor.checked_add(DELTA_LOG_TRAILER_LEN) else {
            break;
        };
        let Some(trailer) = buf.get(cursor..trailer_end) else {
            break;
        };
        if &trailer[..4] != DELTA_LOG_TRAILER_MAGIC {
            break;
        }
        let Some(frames) = buf.get(header_end..cursor) else {
            break;
        };
        let stored_crc = u32::from_le_bytes(trailer[TRAILER_CRC_OFFSET..8].try_into().ok()?);
        let batch_tail_fingerprint =
            u64::from_le_bytes(trailer[TRAILER_FINGERPRINT_OFFSET..16].try_into().ok()?);
        if batch_crc(frames, batch_tail_fingerprint) != stored_crc {
            break;
        }
        // A claim anywhere but last, or a second one, is not something a writer
        // produces: the batch is treated as damaged and claims nothing.
        if !coverage_claim_is_well_placed(&batch_operations) {
            break;
        }
        if let Some(DeltaOperation::Coverage { covered_lsn }) = batch_operations.last() {
            // Coverage only moves forward; a lower claim in a later batch
            // (it should not happen) cannot lower what was proven earlier.
            coverage = Some(coverage.map_or(*covered_lsn, |old: u64| old.max(*covered_lsn)));
            if let Some(DeltaOperation::Versions {
                covered_lsn: table_lsn,
                entries,
            }) = batch_operations
                .len()
                .checked_sub(2)
                .and_then(|index| batch_operations.get(index))
            {
                if version_table
                    .as_ref()
                    .is_none_or(|current| *table_lsn >= current.covered_lsn)
                {
                    version_table = Some(VersionTable {
                        covered_lsn: *table_lsn,
                        entries: entries.clone(),
                    });
                }
            }
        }
        operations.append(&mut batch_operations);
        if matches!(operations.last(), Some(DeltaOperation::Coverage { .. })) {
            coverage_prefix_ops = operations.len();
        }
        tail_fingerprint = Some(batch_tail_fingerprint);
        offset = trailer_end;
    }
    let torn_tail = offset < buf.len();
    Some(DeltaLog {
        base_fingerprint,
        tail_fingerprint: tail_fingerprint?,
        file_len: u64::try_from(offset).unwrap_or(u64::MAX),
        torn_tail,
        operations,
        coverage,
        coverage_prefix_ops,
        version_table,
    })
}

/// Identity used to discard superseded operations during delta compaction.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum CompactKey {
    /// One logical redo set, identified by its content hash.
    RedoSet([u8; 16], [u8; 16]),
    /// One physical slot overwrite, identified by its target bucket.
    Incremental([u8; 16], u32),
    /// One omitted collection's ownership total for a stable pack id.
    OmittedShardBytes([u8; 16], PackId),
}

/// Drop operations that a later operation in the same covered prefix supersedes.
///
/// The returned sequence preserves relative order and keeps the last coverage
/// claim last. A collection snapshot or tombstone is a hard cut: everything
/// earlier for that collection is dropped, and only the newest cut survives.
/// The caller must only pass a prefix ending at a coverage claim; compacting
/// past one would change what the claim proves.
#[must_use]
pub fn compact_operations(operations: &[DeltaOperation]) -> Vec<DeltaOperation> {
    let mut last_cut: HashMap<[u8; 16], usize> = HashMap::new();
    let mut last_dedup: HashMap<CompactKey, usize> = HashMap::new();
    let mut last_coverage = None;
    let mut last_versions = None;

    for (index, operation) in operations.iter().enumerate() {
        match operation {
            DeltaOperation::Redo(record) => match record.op {
                RedoOp::Set { full_hash, .. } => {
                    last_dedup.insert(CompactKey::RedoSet(record.collection_id, full_hash), index);
                }
                RedoOp::CollectionTombstone => {
                    last_cut.insert(record.collection_id, index);
                }
            },
            DeltaOperation::Incremental(frame) => {
                last_dedup.insert(
                    CompactKey::Incremental(frame.collection_id, frame.bucket),
                    index,
                );
            }
            DeltaOperation::CollectionSnapshot { collection_id, .. }
            | DeltaOperation::CollectionTombstone { collection_id, .. } => {
                last_cut.insert(*collection_id, index);
            }
            DeltaOperation::Coverage { .. } => last_coverage = Some(index),
            DeltaOperation::Versions { .. } => last_versions = Some(index),
            DeltaOperation::OmittedShardBytes {
                collection_id,
                pack_id,
                ..
            } => {
                last_dedup.insert(
                    CompactKey::OmittedShardBytes(*collection_id, *pack_id),
                    index,
                );
            }
        }
    }

    operations
        .iter()
        .enumerate()
        .filter_map(|(index, operation)| match operation {
            DeltaOperation::Coverage { .. } => {
                (last_coverage == Some(index)).then(|| operation.clone())
            }
            // Each table is a complete snapshot, so only the newest survives,
            // directly before the claim it belongs to.
            DeltaOperation::Versions { .. } => {
                (last_versions == Some(index)).then(|| operation.clone())
            }
            DeltaOperation::OmittedShardBytes {
                collection_id,
                pack_id,
                ..
            } => (last_dedup.get(&CompactKey::OmittedShardBytes(*collection_id, *pack_id))
                == Some(&index))
            .then(|| operation.clone()),
            DeltaOperation::Redo(record) => {
                if last_cut
                    .get(&record.collection_id)
                    .is_some_and(|cut| index < *cut)
                {
                    return None;
                }
                let keep = match record.op {
                    RedoOp::Set { full_hash, .. } => {
                        last_dedup.get(&CompactKey::RedoSet(record.collection_id, full_hash))
                            == Some(&index)
                    }
                    RedoOp::CollectionTombstone => {
                        last_cut.get(&record.collection_id) == Some(&index)
                    }
                };
                keep.then(|| operation.clone())
            }
            DeltaOperation::Incremental(frame) => {
                if last_cut
                    .get(&frame.collection_id)
                    .is_some_and(|cut| index < *cut)
                {
                    return None;
                }
                (last_dedup.get(&CompactKey::Incremental(frame.collection_id, frame.bucket))
                    == Some(&index))
                .then(|| operation.clone())
            }
            DeltaOperation::CollectionSnapshot { collection_id, .. }
            | DeltaOperation::CollectionTombstone { collection_id, .. } => {
                (last_cut.get(collection_id) == Some(&index)).then(|| operation.clone())
            }
        })
        .collect()
}

/// Minimum share of the log a compaction must release before it is worth the
/// rewrite. Below this, the ordinary checkpoint path is cheaper than repeatedly
/// compacting a working set that is genuinely growing.
pub const MIN_COMPACTION_SAVINGS_PERCENT: u64 = 25;

/// Rewrite a v1 delta log without the operations superseded inside its covered
/// prefix. Returns the new on-disk length when a compaction was written.
///
/// This is an *in-place rewrite of the same epoch*: it keeps the log name, the
/// base fingerprint, the tail fingerprint, and the final coverage claim, so all
/// existing trust gates are unchanged. The rewrite goes to a sibling temp file,
/// is fsynced, read back and compared, and only then renamed over the live log.
/// A crash before the rename leaves the old log untouched; a crash after it
/// leaves the new log, which is semantically identical for replay.
///
/// # Errors
/// Returns an I/O error if the log cannot be read or the replacement cannot be
/// written. A malformed or compacting-useless log returns `Ok(None)` and is
/// left alone.
pub fn compact_delta_log(path: &Path) -> io::Result<Option<u64>> {
    let Some(log) = read_delta_log(path) else {
        return Ok(None);
    };
    // Compaction is only safe over the prefix a coverage claim already proves.
    // Requiring the claim to be the final operation keeps the rewritten batch's
    // "coverage is last" rule intact.
    if log.coverage_prefix_ops == 0 || log.coverage_prefix_ops != log.operations.len() {
        return Ok(None);
    }
    let compacted = compact_operations(&log.operations);
    if compacted.len() == log.operations.len() {
        return Ok(None);
    }

    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("delta log path has no file name"))?;
    // Compaction is serialized by the caller's persist lock, so one fixed
    // temporary name is enough. Removing it first also reaps a file left by a
    // crash between the write and the rename.
    let temp = path.with_file_name(format!(".{name}.compact"));
    let _ = fs::remove_file(&temp);

    let result = (|| {
        append_batch_with_durability(
            &temp,
            true,
            log.base_fingerprint,
            &compacted,
            log.tail_fingerprint,
            true,
        )?;
        let check = read_delta_log(&temp)
            .ok_or_else(|| io::Error::other("compacted delta log does not read back"))?;
        if check.coverage != log.coverage || check.operations.len() != compacted.len() {
            return Err(io::Error::other(
                "compacted delta log failed its read-back check",
            ));
        }
        let len = fs::metadata(&temp)?.len();
        let original_len = fs::metadata(path)?.len();
        // Avoid a compaction treadmill: a log that is mostly live keys gains
        // little from a rewrite and would be back at the threshold after a few
        // batches. Only publish when the freed fraction justifies it.
        let required_max = original_len.saturating_mul(100 - MIN_COMPACTION_SAVINGS_PERCENT);
        if len.saturating_mul(100) > required_max {
            return Ok(None);
        }
        fs::rename(&temp, path)?;
        if let Some(parent) = path.parent() {
            crate::shard::sync_directory(parent)?;
        }
        Ok(Some(len))
    })();

    if !matches!(result.as_ref(), Ok(Some(_))) {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Append one batch (optional header, then a count-framed batch) to the delta
/// log. Returns the number of bytes appended. `write_header` must be `true`
/// when writing to a freshly created (or truncated) file that doesn't yet
/// carry the base header.
///
/// Deliberately does not fsync. The log is a rebuildable acceleration
/// structure: a crash may lose or tear its tail, which the framing + batch
/// CRC below detect, and the next open then rescans the packfiles. The pack
/// data the frames describe is synced *before* this append (`sync()` writes
/// shards first), so skipping this fsync cannot lose acknowledged data.
///
/// # Errors
/// Returns `io::Error` on any write failure.
/// Append one v1 batch of length-prefixed operations (optional header, then a
/// count-framed batch) to the delta log. Returns the number of bytes appended.
///
/// Mirrors [`append_batch`], but the frame region holds self-describing
/// [`DeltaOperation`] frames whose widths vary per operation, so the batch
/// header's operation count (not a fixed frame width) bounds the region. When
/// `write_header` is set, the file gets a v1 log header, starting a fresh v1
/// epoch — only legitimate once a full checkpoint established the new base.
/// Deliberately does not fsync: same rebuildable-acceleration contract as
/// [`append_batch`], so a crash may tear the tail the framing drops.
///
/// # Errors
/// Returns an error if the operation count exceeds `u32` or a frame fails to
/// encode (a payload length beyond `u32`).
pub fn append_batch(
    path: &Path,
    write_header: bool,
    base_fingerprint: u64,
    operations: &[DeltaOperation],
    tail_fingerprint: u64,
) -> std::io::Result<usize> {
    append_batch_with_durability(
        path,
        write_header,
        base_fingerprint,
        operations,
        tail_fingerprint,
        false,
    )
}

/// [`append_batch`] that, when `durable`, fsyncs the appended bytes before
/// returning (and the directory too when the file was just created), so the
/// batch survives a crash. A batch that carries a coverage claim must be
/// appended this way: the journal may be reclaimed on the strength of it.
///
/// # Errors
/// Returns an error if the operation count exceeds `u32`, a frame fails to
/// encode, or a write or fsync fails.
pub fn append_batch_with_durability(
    path: &Path,
    write_header: bool,
    base_fingerprint: u64,
    operations: &[DeltaOperation],
    tail_fingerprint: u64,
    durable: bool,
) -> std::io::Result<usize> {
    append_batch_with_durability_and_directory(
        path,
        write_header,
        base_fingerprint,
        operations,
        tail_fingerprint,
        durable,
        false,
    )
}

/// [`append_batch_with_durability`] with caller-held knowledge that the log's
/// current directory entry is already durable.
///
/// `directory_entry_durable` is the caller's assertion that a previous durable
/// batch already synced the parent directory for this exact path. A caller that
/// is not certain must pass `false`: the file name is then synced on every
/// durable append, as [`append_batch_with_durability`] always does. Passing
/// `true` only skips the parent-directory sync; the batch's own bytes are still
/// synced.
///
/// # Errors
/// Returns an error if the operation count exceeds `u32`, a frame fails to
/// encode, or a write, data sync, or required directory sync fails.
pub fn append_batch_with_durability_and_directory(
    path: &Path,
    write_header: bool,
    base_fingerprint: u64,
    operations: &[DeltaOperation],
    tail_fingerprint: u64,
    durable: bool,
    directory_entry_durable: bool,
) -> std::io::Result<usize> {
    let operation_count = u32::try_from(operations.len())
        .map_err(|_| std::io::Error::other("delta batch exceeds u32 operation count"))?;
    let mut appended = 0usize;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    if write_header {
        let mut header = encode_header(base_fingerprint);
        header[4] = DELTA_LOG_VERSION;
        file.write_all(&header)?;
        appended = appended.saturating_add(DELTA_LOG_HEADER_LEN);
    }
    file.write_all(&encode_batch_header(operation_count))?;
    appended = appended.saturating_add(DELTA_BATCH_HEADER_LEN);
    let mut frames_bytes = Vec::new();
    for operation in operations {
        frames_bytes.extend_from_slice(&encode_frame(operation)?);
    }
    file.write_all(&frames_bytes)?;
    appended = appended.saturating_add(frames_bytes.len());
    file.write_all(&encode_trailer(
        tail_fingerprint,
        batch_crc(&frames_bytes, tail_fingerprint),
    ))?;
    appended = appended.saturating_add(DELTA_LOG_TRAILER_LEN);
    if durable {
        file.sync_data()?;
        // An earlier non-durable batch may have created the file without
        // making its name durable, and this batch's claim rests on it
        // existing after a power loss. Skip the parent sync only when the
        // caller knows a previous durable batch synced this exact name.
        if !directory_entry_durable {
            if let Some(parent) = path.parent() {
                crate::shard::sync_directory(parent)?;
            }
        }
    }
    Ok(appended)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "test_delta.rs"]
mod tests;
