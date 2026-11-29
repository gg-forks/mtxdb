//! A run-backed collection: a memtable over immutable sorted runs, tracked by a
//! durable manifest.
//!
//! ```text
//! <dir>/manifest-<generation>   the live runs and the covered LSN
//! <dir>/run-<number>.run        one [`SortedRun`] each
//! ```
//!
//! The memtable is not durable. Its writes live in the shared write-ahead log
//! until [`RunStore::flush`] puts them in a published run, and
//! [`RunStore::coverage_lsn`] is the only LSN through which that log may be
//! reclaimed on this store's behalf. After a restart the caller replays the
//! surviving log into [`RunStore::apply`].
//!
//! Runs are authoritative, so damage fails the open. In particular there is no
//! fallback to an older manifest generation: a publication cannot leave a torn
//! file under a final name, and the log may already have been reclaimed on the
//! strength of the newest one.
//!
//! This type assumes one writer for its directory; it takes no lock of its own.
//! The engine does not use it yet.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use parking_lot::RwLock;

use super::sorted_run::{
    merge_runs_tracked, DeleteRetention, RunEntries, RunEntry, RunId, RunOp, RunRecord, SortedRun,
    SortedRunError, SortedRunWriter, MAX_VALUE_LEN,
};

const MANIFEST_MAGIC: [u8; 8] = *b"MTXRMAN1";
const MANIFEST_VERSION: u32 = 2;
const MANIFEST_HEADER_LEN: usize = 72;
const MANIFEST_ROW_LEN: usize = 40;
const CRC_LEN: usize = 4;
const MANIFEST_PREFIX: &str = "manifest-";
const RUN_PREFIX: &str = "run-";
const RUN_SUFFIX: &str = ".run";
const TEMP_SUFFIX: &str = ".tmp";
/// A staged merge. It carries no run number: the number is taken only when the
/// merged file is published, so a crash before publication cannot leave an
/// unlisted run ahead of the manifest's `next_run`.
const COMPACT_PREFIX: &str = "compact-";
const MIN_COMPACTION_RUNS: usize = 4;
const MAX_COMPACTION_RUNS: usize = 8;
const COMPACTION_SIZE_RATIO: u64 = 4;
const SMALL_STORE_ENTRIES: u64 = 4_096;

/// Where a rebuilt run and its manifest generation belong.
struct RunPublication {
    run_number: u64,
    generation: u64,
    delete_floor_lsn: u64,
    origin: RunOrigin,
}

/// What a run store's files are allowed to be replaced from.
///
/// The distinction is destructive-operation safety, not bookkeeping: only a
/// [`RunOrigin::PackDerived`] store has an authoritative copy in the packs, so
/// only that store may be rebuilt or wiped when its manifest cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOrigin {
    /// The runs are a rebuildable index over pack frames. Removing them cannot
    /// lose data the packs do not also hold.
    PackDerived,
    /// The runs are the only copy. Never rebuild or wipe them from packs.
    Authoritative,
}

/// Durable evidence, kept outside the run files, that a collection's packs are
/// complete enough to replace its runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PackDerivedProof {
    /// The collection the proof names.
    pub(crate) collection_id: [u8; 16],
    /// The pack LSN the checked copy reached when the proof was written.
    pub(crate) converted_through_lsn: u64,
}

/// Where a replacement's data comes from, and the proof that permits it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RunSource {
    origin: RunOrigin,
    proof: Option<PackDerivedProof>,
}

impl RunSource {
    /// A replacement backed by a durable proof outside the run files.
    pub(crate) fn pack_derived(proof: PackDerivedProof) -> Self {
        Self {
            origin: RunOrigin::PackDerived,
            proof: Some(proof),
        }
    }
}

impl RunOrigin {
    fn tag(self) -> u8 {
        match self {
            Self::PackDerived => 1,
            Self::Authoritative => 0,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, RunStoreError> {
        match tag {
            1 => Ok(Self::PackDerived),
            0 => Ok(Self::Authoritative),
            _ => Err(RunStoreError::Corrupt("manifest origin")),
        }
    }
}

/// Why a store operation failed.
#[derive(Debug)]
pub enum RunStoreError {
    /// An I/O operation failed.
    Io(io::Error),
    /// A run could not be written, read or merged.
    Run(SortedRunError),
    /// The directory holds no manifest, so it is not a store.
    NoManifest,
    /// A store can only be created in a missing or empty directory.
    NotEmpty,
    /// The manifest or the files it names are damaged or inconsistent.
    Corrupt(&'static str),
    /// The caller's collection id or value length differs from the store's.
    Mismatch(&'static str),
    /// A flush boundary is below what is already covered.
    CoverageBackwards {
        /// The requested boundary.
        through: u64,
        /// The current covered LSN.
        covered: u64,
    },
    /// A publication failed part-way. Reopen the store to learn its state.
    Poisoned,
    /// The operation needs a writable store, but this view is read-only.
    ReadOnly,
    /// The operation needs a read-only view, but this store is writable.
    NotReadOnly,
    /// A destructive operation would replace a store of another origin, or a
    /// store whose origin cannot be proven from its manifest.
    OriginMismatch {
        /// The origin the existing store records.
        stored: RunOrigin,
        /// The origin the caller asked to replace.
        requested: RunOrigin,
    },
    /// A pack-derived replacement has no usable proof outside the run files.
    UnprovenOrigin(&'static str),
}

impl fmt::Display for RunStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "run store I/O error: {error}"),
            Self::Run(error) => error.fmt(f),
            Self::NoManifest => f.write_str("run store has no manifest"),
            Self::NotEmpty => f.write_str("run store directory is not empty"),
            Self::Corrupt(what) => write!(f, "corrupt run store: {what}"),
            Self::Mismatch(what) => write!(f, "run store differs in {what}"),
            Self::CoverageBackwards { through, covered } => write!(
                f,
                "flush through LSN {through} is below the covered LSN {covered}"
            ),
            Self::Poisoned => f.write_str("run store must be reopened after a failed publication"),
            Self::ReadOnly => f.write_str("run store is read-only"),
            Self::NotReadOnly => f.write_str("run store reload needs a read-only view"),
            Self::OriginMismatch { stored, requested } => write!(
                f,
                "run store origin is {stored:?}, not {requested:?}; refusing to replace it"
            ),
            Self::UnprovenOrigin(what) => {
                write!(f, "run store cannot prove the packs may replace it: {what}")
            }
        }
    }
}

impl std::error::Error for RunStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Run(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for RunStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<SortedRunError> for RunStoreError {
    fn from(error: SortedRunError) -> Self {
        Self::Run(error)
    }
}

/// What [`RunStore::apply`] did with a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// The write is now the id's newest state.
    Stored,
    /// The write is at or below the covered LSN, as replayed writes can be. It
    /// is already reflected in the runs and was ignored.
    AlreadyCovered,
    /// The memtable holds a newer write for this id.
    Superseded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RunRow {
    number: u64,
    file_len: u64,
    entry_count: u64,
    max_lsn: u64,
    meta_crc: u32,
}

impl RunRow {
    fn describe(number: u64, run: &SortedRun) -> Self {
        Self {
            number,
            file_len: run.file_len(),
            entry_count: run.entry_count(),
            max_lsn: run.max_lsn(),
            meta_crc: run.meta_crc(),
        }
    }
}

#[derive(Debug, Clone)]
struct Manifest {
    collection_id: [u8; 16],
    value_len: u16,
    /// Whether the packs can replace these runs. Read before any destructive
    /// operation; a store that cannot state its origin is not rebuilt.
    origin: RunOrigin,
    generation: u64,
    covered_lsn: u64,
    /// Highest LSN whose delete this store has permanently forgotten: through
    /// a [`RunStore::clear`] or a compaction that dropped `RunOp::Delete`.
    /// Conditional writes must never resurrect a version at or below it.
    delete_floor_lsn: u64,
    next_run: u64,
    /// Oldest first.
    runs: Vec<RunRow>,
}

fn le_u32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("four-byte field"))
}

fn le_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("eight-byte field"))
}

impl Manifest {
    fn encode(&self) -> Result<Vec<u8>, RunStoreError> {
        let count =
            u32::try_from(self.runs.len()).map_err(|_| RunStoreError::Corrupt("too many runs"))?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MANIFEST_MAGIC);
        bytes.extend_from_slice(&MANIFEST_VERSION.to_le_bytes());
        bytes.extend_from_slice(&self.value_len.to_le_bytes());
        bytes.push(self.origin.tag());
        bytes.push(0);
        bytes.extend_from_slice(&self.collection_id);
        bytes.extend_from_slice(&self.delete_floor_lsn.to_le_bytes());
        bytes.extend_from_slice(&self.generation.to_le_bytes());
        bytes.extend_from_slice(&self.covered_lsn.to_le_bytes());
        bytes.extend_from_slice(&self.next_run.to_le_bytes());
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(&[0; 4]);
        for row in &self.runs {
            bytes.extend_from_slice(&row.number.to_le_bytes());
            bytes.extend_from_slice(&row.file_len.to_le_bytes());
            bytes.extend_from_slice(&row.entry_count.to_le_bytes());
            bytes.extend_from_slice(&row.max_lsn.to_le_bytes());
            bytes.extend_from_slice(&row.meta_crc.to_le_bytes());
            bytes.extend_from_slice(&[0; 4]);
        }
        let crc = crc32fast::hash(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, RunStoreError> {
        use RunStoreError::Corrupt;

        let body_len = bytes
            .len()
            .checked_sub(CRC_LEN)
            .filter(|len| *len >= MANIFEST_HEADER_LEN)
            .ok_or(Corrupt("manifest is too short"))?;
        let (body, crc) = bytes.split_at(body_len);
        if crc32fast::hash(body) != le_u32(crc) {
            return Err(Corrupt("manifest checksum"));
        }
        if body[0..8] != MANIFEST_MAGIC || le_u32(&body[8..12]) != MANIFEST_VERSION {
            return Err(Corrupt("manifest magic or version"));
        }
        if body[15] != 0 || body[68..72] != [0; 4] {
            return Err(Corrupt("manifest reserved field"));
        }
        let origin = RunOrigin::from_tag(body[14])?;
        let count = le_u32(&body[64..68]) as usize;
        if count.checked_mul(MANIFEST_ROW_LEN) != Some(body_len.saturating_sub(MANIFEST_HEADER_LEN))
        {
            return Err(Corrupt("manifest run count"));
        }
        let mut manifest = Self {
            value_len: u16::from_le_bytes([body[12], body[13]]),
            origin,
            collection_id: body[16..32].try_into().expect("collection id width"),
            generation: le_u64(&body[40..48]),
            covered_lsn: le_u64(&body[48..56]),
            delete_floor_lsn: le_u64(&body[32..40]),
            next_run: le_u64(&body[56..64]),
            runs: Vec::with_capacity(count),
        };
        if manifest.value_len == 0 || manifest.value_len > MAX_VALUE_LEN {
            return Err(Corrupt("manifest parameters"));
        }
        if manifest.delete_floor_lsn > manifest.covered_lsn {
            return Err(Corrupt("delete floor is newer than the covered LSN"));
        }
        for row in body[MANIFEST_HEADER_LEN..]
            .as_chunks::<MANIFEST_ROW_LEN>()
            .0
        {
            let row = RunRow {
                number: le_u64(&row[0..8]),
                file_len: le_u64(&row[8..16]),
                entry_count: le_u64(&row[16..24]),
                max_lsn: le_u64(&row[24..32]),
                meta_crc: le_u32(&row[32..36]),
            };
            // Position, not the number, defines age. A merge takes its number
            // when it publishes, so it can outrank runs flushed while it was
            // built while still sitting before them.
            if row.number >= manifest.next_run
                || manifest.runs.iter().any(|known| known.number == row.number)
            {
                return Err(Corrupt("manifest run numbers"));
            }
            if row.max_lsn > manifest.covered_lsn {
                return Err(Corrupt("a run is newer than the covered LSN"));
            }
            manifest.runs.push(row);
        }
        Ok(manifest)
    }
}

fn manifest_path(dir: &Path, generation: u64) -> PathBuf {
    dir.join(format!("{MANIFEST_PREFIX}{generation:020}"))
}

fn run_path(dir: &Path, number: u64) -> PathBuf {
    dir.join(format!("{RUN_PREFIX}{number:020}{RUN_SUFFIX}"))
}

/// The number in a name of exactly the form this module writes.
fn parse_numbered(name: &str, prefix: &str, suffix: &str) -> Option<u64> {
    let digits = name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if digits.len() != 20 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The highest published run number in `names`, or 0 when there is none.
fn highest_run_number(names: &[String]) -> u64 {
    names
        .iter()
        .filter_map(|name| parse_numbered(name, RUN_PREFIX, RUN_SUFFIX))
        .max()
        .unwrap_or(0)
}

/// Whether `name` is a temporary file this module could have left behind.
fn is_own_temp(name: &str) -> bool {
    if name.starts_with(COMPACT_PREFIX) {
        return true;
    }
    name.strip_suffix(TEMP_SUFFIX).is_some_and(|stem| {
        parse_numbered(stem, MANIFEST_PREFIX, "").is_some()
            || parse_numbered(stem, RUN_PREFIX, RUN_SUFFIX).is_some()
    })
}

/// Test-only pause after a merge is staged and before it is published, so a
/// test can flush or clear the collection while the merge is in flight.
#[cfg(test)]
struct CompactPause(Box<dyn FnOnce() + Send>);

#[cfg(test)]
impl fmt::Debug for CompactPause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CompactPause(..)")
    }
}

/// A process-unique staging name. It is not numbered, so nothing in the
/// directory can mistake it for a published run.
fn compact_path(dir: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    dir.join(format!(
        "{COMPACT_PREFIX}{}-{}.run",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// A staged merge that has not taken a run number yet.
struct StagedRun {
    path: PathBuf,
    run: Option<SortedRun>,
    dropped_delete_lsn: u64,
}

impl StagedRun {
    fn discard(self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// What a successful selective compaction did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CompactionOutcome {
    /// Number of runs replaced by the merge.
    pub(crate) merged_runs: usize,
    /// The store's new delete floor.
    pub(crate) delete_floor_lsn: u64,
    /// The floor that should be raised live, when this merge dropped deletes.
    pub(crate) raised_floor: Option<u64>,
}

/// Pick a suffix to merge, or `None` when the runs are already well tiered.
///
/// The comparison is against runs *newer* than the candidate, so a large base
/// is not rewritten to absorb a few small runs. A collection small enough to
/// collapse cheaply is merged whole, which also lets its deletes be dropped.
fn select_compaction_range(runs: &[Arc<SortedRun>]) -> Option<Range<usize>> {
    if runs.len() < MIN_COMPACTION_RUNS {
        return None;
    }
    let total = runs
        .iter()
        .map(|run| run.entry_count())
        .fold(0_u64, u64::saturating_add);
    if total <= SMALL_STORE_ENTRIES {
        return Some(0..runs.len());
    }
    let last = runs.len().saturating_sub(1);
    let mut start = last;
    let mut newer = runs[start].entry_count();
    for index in (0..last).rev() {
        let older = runs[index].entry_count();
        if older > newer.saturating_mul(COMPACTION_SIZE_RATIO) {
            break;
        }
        newer = newer.saturating_add(older);
        start = index;
    }
    if start.saturating_add(2) <= runs.len() {
        Some(start..runs.len())
    } else if runs.len() >= MAX_COMPACTION_RUNS {
        Some(runs.len().saturating_sub(2)..runs.len())
    } else {
        None
    }
}

fn file_names(dir: &Path) -> io::Result<Vec<String>> {
    fs::read_dir(dir)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect()
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    crate::shard::sync_directory(dir)
}

/// How many times a read-only view retries when a writer unlinks a file it
/// listed. Compaction and publication each remove at most a few older files,
/// so a handful of retries outlasts a normal writer burst.
const READ_VIEW_ATTEMPTS: u32 = 4;

fn newest_manifest(names: &[String]) -> Option<u64> {
    names
        .iter()
        .filter_map(|name| parse_numbered(name, MANIFEST_PREFIX, ""))
        .max()
}

/// Verify the newest manifest in `names` and open every run it names, without
/// writing anything. `reuse` supplies runs the caller already holds by number;
/// a row that still describes the same file keeps its mapping and populated
/// index.
fn read_view_from(
    dir: &Path,
    collection_id: [u8; 16],
    value_len: u16,
    names: &[String],
    reuse: &[(u64, Arc<SortedRun>)],
) -> Result<(Manifest, Vec<Arc<SortedRun>>), RunStoreError> {
    use RunStoreError::{Corrupt, Mismatch};

    let generation = newest_manifest(names).ok_or(RunStoreError::NoManifest)?;
    let manifest = Manifest::decode(&fs::read(manifest_path(dir, generation))?)?;
    if manifest.generation != generation {
        return Err(Corrupt("manifest generation differs from its name"));
    }
    if manifest.collection_id != collection_id {
        return Err(Mismatch("collection id"));
    }
    if manifest.value_len != value_len {
        return Err(Mismatch("value length"));
    }
    let mut runs = Vec::with_capacity(manifest.runs.len());
    for row in &manifest.runs {
        let reused = reuse
            .iter()
            .find(|(number, _)| *number == row.number)
            .filter(|(number, run)| RunRow::describe(*number, run) == *row)
            .map(|(_, run)| Arc::clone(run));
        let run = match reused {
            Some(run) => run,
            None => Arc::new(SortedRun::open(&run_path(dir, row.number))?),
        };
        if run.collection_id() != collection_id
            || run.value_len() != value_len
            || RunRow::describe(row.number, &run) != *row
        {
            return Err(Corrupt("a run differs from its manifest row"));
        }
        runs.push(run);
    }
    Ok((manifest, runs))
}

fn read_view_with_retry(
    dir: &Path,
    collection_id: [u8; 16],
    value_len: u16,
    reuse: &[(u64, Arc<SortedRun>)],
) -> Result<(Manifest, Vec<Arc<SortedRun>>), RunStoreError> {
    let mut attempt = 0;
    loop {
        let names = file_names(dir)?;
        match read_view_from(dir, collection_id, value_len, &names, reuse) {
            Ok(view) => return Ok(view),
            Err(RunStoreError::Io(error))
                if error.kind() == io::ErrorKind::NotFound && attempt < READ_VIEW_ATTEMPTS =>
            {
                attempt = attempt.saturating_add(1);
            }
            Err(error) => return Err(error),
        }
    }
}

/// Durably publish `manifest` under its generation without replacing anything.
fn write_manifest(dir: &Path, manifest: &Manifest) -> Result<(), RunStoreError> {
    let path = manifest_path(dir, manifest.generation);
    let mut temp = path.clone().into_os_string();
    temp.push(TEMP_SUFFIX);
    let temp = PathBuf::from(temp);
    let bytes = manifest.encode()?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::hard_link(&temp, &path)?;
    fs::remove_file(&temp)?;
    sync_dir(dir)?;
    Ok(())
}

/// Where a test makes a publication fail, as a crash there would.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrashAt {
    RunPublished,
    ManifestPublished,
}

/// A run-backed collection open for writing.
#[derive(Debug)]
pub struct RunStore {
    dir: PathBuf,
    manifest: Manifest,
    /// In manifest order, oldest first. Shared so a merge can snapshot a
    /// suffix without holding the write lock.
    runs: Vec<Arc<SortedRun>>,
    memtable: BTreeMap<RunId, RunRecord>,
    /// Prior memtable versions for ids overwritten before a flush, ascending
    /// by LSN. A flush below the newest write must publish the version that
    /// was durable at its boundary, not silently drop it.
    older: HashMap<RunId, Vec<RunRecord>>,
    /// Collection-delete LSNs applied in memory but not yet durable in a
    /// manifest. Reads hide older data, but nothing is unlinked until the
    /// delete's manifest is published.
    pending_clears: BTreeSet<u64>,
    poisoned: bool,
    /// Opened by [`RunStore::open_read_only`]. Its directory may be shared
    /// with a writer, so no mutating method may touch it, and only a view like
    /// this may [`RunStore::reload`].
    read_only: bool,
    #[cfg(test)]
    crash_at: Option<CrashAt>,
    #[cfg(test)]
    compact_pause: parking_lot::Mutex<Option<CompactPause>>,
    #[cfg(test)]
    compact_fail_after_merge: bool,
}

impl RunStore {
    /// Create an empty store, with its first manifest, in a missing or empty
    /// directory.
    ///
    /// # Errors
    /// Returns [`RunStoreError::NotEmpty`], [`RunStoreError::Corrupt`] for
    /// parameters outside the run format's limits, or an I/O error.
    pub fn create(
        dir: &Path,
        collection_id: [u8; 16],
        value_len: u16,
    ) -> Result<Self, RunStoreError> {
        if value_len == 0 || value_len > MAX_VALUE_LEN {
            return Err(RunStoreError::Corrupt("manifest parameters"));
        }
        fs::create_dir_all(dir)?;
        if !file_names(dir)?.is_empty() {
            return Err(RunStoreError::NotEmpty);
        }
        let manifest = Manifest {
            collection_id,
            value_len,
            origin: RunOrigin::Authoritative,
            generation: 1,
            covered_lsn: 0,
            delete_floor_lsn: 0,
            next_run: 1,
            runs: Vec::new(),
        };
        write_manifest(dir, &manifest)?;
        if let Some(parent) = dir.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            sync_dir(parent)?;
        }
        Ok(Self::assemble(dir, manifest, Vec::new(), false))
    }

    /// Replace every run with one rebuilt run, publishing a new manifest
    /// atomically.
    ///
    /// The new run is written under the current manifest's `next_run` number,
    /// then `manifest-(generation+1)` names only it. Until that manifest is
    /// durable the old one is authoritative; afterwards the old runs are
    /// orphaned and cleaned on the next open. A missing directory starts a new
    /// store instead.
    ///
    /// The existing store must record the same [`RunOrigin`]. A store whose
    /// manifest is unreadable is only replaced when the caller proves it is
    /// [`RunOrigin::PackDerived`]: the packs then hold the data this directory
    /// indexes, and the new run is built under fresh numbers before a new
    /// manifest is published. An authoritative store is never replaced on an
    /// unreadable manifest.
    ///
    /// # Errors
    /// Returns [`RunStoreError::OriginMismatch`], a collection/value mismatch,
    /// a run error from `push`, or an I/O error.
    pub(crate) fn replace_with_stream(
        dir: &Path,
        collection_id: [u8; 16],
        value_len: u16,
        covered_lsn: u64,
        source: RunSource,
        expected_entries: u64,
        push: impl FnOnce(&mut SortedRunWriter) -> Result<(), RunStoreError>,
    ) -> Result<Self, RunStoreError> {
        fs::create_dir_all(dir)?;
        let names = file_names(dir)?;
        let mut publication =
            Self::replacement_plan(dir, &names, collection_id, value_len, covered_lsn, source)?;
        publication.run_number = publication.run_number.max(1);
        Self::publish_single_run(
            dir,
            collection_id,
            value_len,
            covered_lsn,
            &publication,
            expected_entries,
            push,
        )
    }

    /// Validate the external proof for a replacement whose own manifest cannot
    /// establish the origin.
    fn require_proof(
        collection_id: [u8; 16],
        covered_lsn: u64,
        proof: Option<PackDerivedProof>,
        why: &'static str,
    ) -> Result<(), RunStoreError> {
        let proof = proof.ok_or(RunStoreError::UnprovenOrigin(why))?;
        if proof.collection_id != collection_id {
            return Err(RunStoreError::UnprovenOrigin(
                "the proof names another collection",
            ));
        }
        if proof.converted_through_lsn > covered_lsn {
            return Err(RunStoreError::UnprovenOrigin(
                "the proof is newer than the pack coverage",
            ));
        }
        Ok(())
    }

    /// Choose the run number and manifest generation that replace `dir`'s
    /// current state, after proving the replacement is allowed.
    fn replacement_plan(
        dir: &Path,
        names: &[String],
        collection_id: [u8; 16],
        value_len: u16,
        covered_lsn: u64,
        source: RunSource,
    ) -> Result<RunPublication, RunStoreError> {
        let origin = source.origin;
        let proof = source.proof;
        let highest_run = highest_run_number(names);
        let Some(generation) = newest_manifest(names) else {
            if origin == RunOrigin::Authoritative && highest_run > 0 {
                return Err(RunStoreError::NoManifest);
            }
            if origin == RunOrigin::PackDerived {
                Self::require_proof(collection_id, covered_lsn, proof, "the manifest is missing")?;
            }
            return Ok(RunPublication {
                run_number: highest_run.saturating_add(1),
                generation: 1,
                delete_floor_lsn: 0,
                origin,
            });
        };
        match fs::read(manifest_path(dir, generation))
            .map_err(RunStoreError::Io)
            .and_then(|bytes| Manifest::decode(&bytes))
        {
            Ok(old) => {
                if old.generation != generation {
                    return Err(RunStoreError::Corrupt(
                        "manifest generation differs from its name",
                    ));
                }
                if old.collection_id != collection_id {
                    return Err(RunStoreError::Mismatch("collection id"));
                }
                if old.value_len != value_len {
                    return Err(RunStoreError::Mismatch("value length"));
                }
                if old.origin != origin {
                    return Err(RunStoreError::OriginMismatch {
                        stored: old.origin,
                        requested: origin,
                    });
                }
                Ok(RunPublication {
                    run_number: old.next_run.max(highest_run.saturating_add(1)),
                    generation: generation.saturating_add(1),
                    delete_floor_lsn: old.delete_floor_lsn,
                    origin,
                })
            }
            Err(RunStoreError::Corrupt(_)) if origin == RunOrigin::PackDerived => {
                // The packs are the authoritative copy only when a proof
                // outside these files says so. A corrupt manifest loses the
                // in-file origin, so it cannot authorize its own replacement.
                // An I/O error still fails: it may be a transient read failure.
                Self::require_proof(
                    collection_id,
                    covered_lsn,
                    proof,
                    "the manifest is unreadable",
                )?;
                Ok(RunPublication {
                    run_number: highest_run.saturating_add(1),
                    generation: generation.saturating_add(1),
                    delete_floor_lsn: 0,
                    origin,
                })
            }
            Err(error) => Err(error),
        }
    }

    /// Replace every run in this open store with one rebuilt run, without
    /// dropping the handle.
    ///
    /// The new run is written under the current `next_run`, then the next
    /// manifest becomes durable before superseded runs are unlinked. The
    /// memtable, which the caller must have flushed or discarded, is cleared.
    /// Only a `PackDerived` store can be rebuilt from packs.
    ///
    /// # Errors
    /// Returns a read-only, poisoned, origin, coverage, or I/O error. A failed
    /// publication leaves the old manifest authoritative and the new run
    /// orphaned for the next open to remove.
    pub(crate) fn replace_from_stream(
        &mut self,
        covered_lsn: u64,
        origin: RunOrigin,
        expected_entries: u64,
        push: impl FnOnce(&mut SortedRunWriter) -> Result<(), RunStoreError>,
    ) -> Result<(), RunStoreError> {
        if self.read_only {
            return Err(RunStoreError::ReadOnly);
        }
        if self.poisoned {
            return Err(RunStoreError::Poisoned);
        }
        if self.manifest.origin != origin {
            return Err(RunStoreError::OriginMismatch {
                stored: self.manifest.origin,
                requested: origin,
            });
        }
        if covered_lsn < self.manifest.covered_lsn {
            return Err(RunStoreError::CoverageBackwards {
                through: covered_lsn,
                covered: self.manifest.covered_lsn,
            });
        }
        let run_number = self.manifest.next_run;
        let path = run_path(&self.dir, run_number);
        let mut writer = SortedRunWriter::create(
            &path,
            self.manifest.collection_id,
            self.manifest.value_len,
            expected_entries,
        )?;
        push(&mut writer)?;
        let summary = writer.finish()?;
        let mut next = Manifest {
            collection_id: self.manifest.collection_id,
            value_len: self.manifest.value_len,
            origin,
            generation: self.manifest.generation.saturating_add(1),
            covered_lsn,
            delete_floor_lsn: 0,
            next_run: run_number,
            runs: Vec::new(),
        };
        let mut runs = Vec::new();
        if let Some(summary) = summary {
            let run = Arc::new(SortedRun::open(&path)?);
            debug_assert_eq!(
                run.entry_count(),
                summary.entry_count,
                "the published run summary matches the reopened run"
            );
            next.runs.push(RunRow::describe(run_number, &run));
            next.next_run = run_number.saturating_add(1);
            runs.push(run);
        }
        let superseded: Vec<PathBuf> = self
            .manifest
            .runs
            .iter()
            .map(|row| run_path(&self.dir, row.number))
            .collect();
        sync_dir(&self.dir)?;
        write_manifest(&self.dir, &next)?;
        self.manifest = next;
        self.runs = runs;
        self.memtable.clear();
        self.older.clear();
        self.pending_clears.clear();
        for path in superseded {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }

    fn publish_single_run(
        dir: &Path,
        collection_id: [u8; 16],
        value_len: u16,
        covered_lsn: u64,
        publication: &RunPublication,
        expected_entries: u64,
        push: impl FnOnce(&mut SortedRunWriter) -> Result<(), RunStoreError>,
    ) -> Result<Self, RunStoreError> {
        let run_number = publication.run_number;
        let generation = publication.generation;
        let delete_floor_lsn = publication.delete_floor_lsn;
        let path = run_path(dir, run_number);
        let mut writer =
            SortedRunWriter::create(&path, collection_id, value_len, expected_entries)?;
        push(&mut writer)?;
        let summary = writer.finish()?;
        let mut runs = Vec::new();
        let mut manifest = Manifest {
            collection_id,
            value_len,
            origin: publication.origin,
            generation,
            covered_lsn,
            delete_floor_lsn,
            next_run: run_number,
            runs: Vec::new(),
        };
        if let Some(summary) = summary {
            let run = Arc::new(SortedRun::open(&path)?);
            debug_assert_eq!(
                run.entry_count(),
                summary.entry_count,
                "the published run summary matches the reopened run"
            );
            manifest.runs.push(RunRow::describe(run_number, &run));
            manifest.next_run = run_number.saturating_add(1);
            runs.push(run);
        }
        sync_dir(dir)?;
        write_manifest(dir, &manifest)?;
        Ok(Self::assemble(dir, manifest, runs, false))
    }

    fn assemble(
        dir: &Path,
        manifest: Manifest,
        runs: Vec<Arc<SortedRun>>,
        read_only: bool,
    ) -> Self {
        Self {
            dir: dir.to_path_buf(),
            manifest,
            runs,
            memtable: BTreeMap::new(),
            older: HashMap::new(),
            pending_clears: BTreeSet::new(),
            poisoned: false,
            read_only,
            #[cfg(test)]
            crash_at: None,
            #[cfg(test)]
            compact_pause: parking_lot::Mutex::new(None),
            #[cfg(test)]
            compact_fail_after_merge: false,
        }
    }

    /// Open a store from its newest manifest, then remove what an interrupted
    /// publication or compaction left behind. Nothing is removed unless the
    /// manifest and every run it names check out. The memtable starts empty:
    /// replay the log into [`Self::apply`].
    ///
    /// # Errors
    /// Returns [`RunStoreError::NoManifest`], [`RunStoreError::Corrupt`],
    /// [`RunStoreError::Mismatch`], a run error or an I/O error.
    ///
    /// Every run's tag order is checked here on purpose: a lookup narrows its
    /// search with the tag bounds, so unsorted tags could make an existing id
    /// look absent without reading any entry, and the metadata checksum cannot
    /// prove the tags were sorted when written.
    pub fn open(
        dir: &Path,
        collection_id: [u8; 16],
        value_len: u16,
    ) -> Result<Self, RunStoreError> {
        use RunStoreError::Corrupt;

        let names = file_names(dir)?;
        let (manifest, runs) = read_view_from(dir, collection_id, value_len, &names, &[])?;

        // An interrupted publication can leave only the next run number
        // unlisted. A higher one means this manifest is not the newest there
        // was, so nothing may be deleted on its authority.
        let mut stale = Vec::new();
        for name in &names {
            if let Some(number) = parse_numbered(name, RUN_PREFIX, RUN_SUFFIX) {
                if manifest.runs.iter().any(|row| row.number == number) {
                    continue;
                }
                if number > manifest.next_run {
                    return Err(Corrupt("a run is newer than the manifest"));
                }
                stale.push(name);
            } else if is_own_temp(name)
                || parse_numbered(name, MANIFEST_PREFIX, "")
                    .is_some_and(|older| older < manifest.generation)
            {
                stale.push(name);
            }
        }
        // The newest manifest may have been linked without its directory sync.
        // Make it durable before deleting what it replaced.
        sync_dir(dir)?;
        for name in stale {
            fs::remove_file(dir.join(name))?;
        }
        Ok(Self::assemble(dir, manifest, runs, false))
    }

    /// Open a non-mutating view of the newest manifest.
    ///
    /// Unlike [`Self::open`], this never syncs, unlinks, or publishes, so the
    /// directory may be shared with a writer. Unlisted runs, staging files and
    /// older manifests are ignored rather than removed. A writer may publish a
    /// new manifest and unlink a run this view is opening; those races retry
    /// against the newer manifest and then fail with the last error.
    ///
    /// The returned store has no memtable: its reads see only what the runs
    /// and their manifest hold.
    ///
    /// # Errors
    /// Returns [`RunStoreError::NoManifest`], [`RunStoreError::Corrupt`],
    /// [`RunStoreError::Mismatch`], a run error or an I/O error, including
    /// `NotFound` when the directory keeps changing through every retry.
    pub fn open_read_only(
        dir: &Path,
        collection_id: [u8; 16],
        value_len: u16,
    ) -> Result<Self, RunStoreError> {
        let (manifest, runs) = read_view_with_retry(dir, collection_id, value_len, &[])?;
        Ok(Self::assemble(dir, manifest, runs, true))
    }

    /// Adopt a newer manifest, reusing every run whose file is unchanged.
    /// Returns `false` when the directory still shows the manifest this view
    /// already holds.
    ///
    /// Only a [read-only](Self::open_read_only) view may reload: a writer's
    /// memtable and pending clears are not represented in a manifest, so
    /// replacing its runs underneath them would lose live state.
    ///
    /// # Errors
    /// Same as [`Self::open_read_only`].
    pub fn reload(&mut self) -> Result<bool, RunStoreError> {
        if !self.read_only {
            return Err(RunStoreError::NotReadOnly);
        }
        let names = file_names(&self.dir)?;
        let Some(generation) = newest_manifest(&names) else {
            return Err(RunStoreError::NoManifest);
        };
        if generation <= self.manifest.generation {
            return Ok(false);
        }
        let reuse: Vec<(u64, Arc<SortedRun>)> = self
            .manifest
            .runs
            .iter()
            .map(|row| row.number)
            .zip(self.runs.iter().cloned())
            .collect();
        let (manifest, runs) = read_view_with_retry(
            &self.dir,
            self.manifest.collection_id,
            self.manifest.value_len,
            &reuse,
        )?;
        if manifest.generation <= self.manifest.generation {
            return Ok(false);
        }
        self.manifest = manifest;
        self.runs = runs;
        Ok(true)
    }

    /// The LSN through which every write applied to this collection is in a
    /// durably published run. The shared log must not be reclaimed past this on
    /// the store's behalf.
    #[must_use]
    pub fn coverage_lsn(&self) -> u64 {
        self.manifest.covered_lsn
    }

    /// Whether the packs can rebuild this store.
    #[must_use]
    pub fn origin(&self) -> RunOrigin {
        self.manifest.origin
    }

    /// The highest LSN whose delete this store has forgotten. A version at or
    /// below this can never become live again, because the delete that killed
    /// it may no longer be in any run.
    #[must_use]
    pub fn delete_floor_lsn(&self) -> u64 {
        self.manifest.delete_floor_lsn
    }

    /// Number of live runs.
    #[must_use]
    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    #[cfg(test)]
    pub(crate) fn set_compact_fail_after_merge_for_test(&mut self, enabled: bool) {
        self.compact_fail_after_merge = enabled;
    }

    /// Entries in the memtable. The caller bounds it by flushing.
    #[must_use]
    pub fn memtable_len(&self) -> usize {
        self.memtable.len()
    }

    /// Private heap bytes held by every run's derived index.
    #[must_use]
    pub fn index_bytes(&self) -> u64 {
        self.runs.iter().map(|run| run.index_bytes()).sum()
    }

    /// Read-only metadata bytes mapped per run, shared through the page cache
    /// rather than copied into each process.
    #[must_use]
    pub fn mapped_bytes(&self) -> u64 {
        self.runs.iter().map(|run| run.mapped_bytes()).sum()
    }

    /// Entry reads issued against every run since this store was opened.
    #[must_use]
    pub fn reads(&self) -> u64 {
        self.runs.iter().map(|run| run.reads()).sum()
    }

    fn ensure_usable(&self) -> Result<(), RunStoreError> {
        if self.poisoned {
            return Err(RunStoreError::Poisoned);
        }
        Ok(())
    }

    fn ensure_writable(&self) -> Result<(), RunStoreError> {
        self.ensure_usable()?;
        if self.read_only {
            return Err(RunStoreError::ReadOnly);
        }
        Ok(())
    }

    /// Apply a committed write, live or replayed, to the memtable. Writes need
    /// not arrive in commit order: a newer version is retained so a flush below
    /// it can still publish the older durable version.
    ///
    /// # Errors
    /// Returns a value-length error, or [`RunStoreError::Poisoned`].
    pub fn apply(&mut self, id: RunId, record: RunRecord) -> Result<Applied, RunStoreError> {
        self.apply_record(id, record, false)
    }

    /// Apply one record from an authoritative rebuild scan.
    ///
    /// Unlike [`Self::apply`], a record at or below the current coverage is
    /// kept: a scan can return frames that carry no LSN (`0`) and the scan's
    /// coverage is recorded separately. The caller must pass each key at most
    /// once, already resolved to its newest frame; a duplicate is rejected.
    /// LSNs are not compared here because a frame without one sorts below every
    /// numbered frame, and the caller publishes the coverage the scan actually
    /// reached, which may be later than the newest record after deletes.
    ///
    /// # Errors
    /// Returns a value-length error, or [`RunStoreError::Poisoned`].
    #[cfg(test)]
    pub(crate) fn apply_rebuild(
        &mut self,
        id: RunId,
        record: RunRecord,
    ) -> Result<(), RunStoreError> {
        self.apply_record(id, record, true).map(|_| ())
    }

    fn apply_record(
        &mut self,
        id: RunId,
        record: RunRecord,
        rebuild: bool,
    ) -> Result<Applied, RunStoreError> {
        self.ensure_writable()?;
        if let RunOp::Put(value) = &record.op {
            let expected = usize::from(self.manifest.value_len);
            if value.len() != expected {
                return Err(SortedRunError::ValueLength {
                    expected,
                    actual: value.len(),
                }
                .into());
            }
        }
        if rebuild {
            // The scan supplies one framed state per key. LSN order cannot
            // choose a winner here: frames may all carry LSN 0, and an
            // unjournaled write can follow a numbered one. A repeated key
            // means the caller did not resolve the newest frame.
            if self.memtable.contains_key(&id) {
                return Err(RunStoreError::Corrupt("duplicate key in rebuild"));
            }
            self.memtable.insert(id, record);
            return Ok(Applied::Stored);
        }
        // A covered write must not come back: a compaction may already have
        // dropped the delete that replaced it.
        if record.lsn <= self.manifest.covered_lsn {
            return Ok(Applied::AlreadyCovered);
        }
        match self.memtable.get(&id) {
            None => {
                self.memtable.insert(id, record);
                Ok(Applied::Stored)
            }
            Some(current) if record.lsn > current.lsn => {
                self.older.entry(id).or_default().push(current.clone());
                self.memtable.insert(id, record);
                Ok(Applied::Stored)
            }
            Some(current) if record.lsn == current.lsn => {
                // Same group: the later mutation wins.
                self.memtable.insert(id, record);
                Ok(Applied::Stored)
            }
            Some(_) => {
                let history = self.older.entry(id).or_default();
                match history.iter().position(|old| old.lsn >= record.lsn) {
                    Some(position) if history[position].lsn == record.lsn => {
                        history[position] = record;
                    }
                    Some(position) => history.insert(position, record),
                    None => history.push(record),
                }
                Ok(Applied::Superseded)
            }
        }
    }

    /// The newest pending in-memory collection delete, or 0. While one is
    /// pending, reads ignore the runs and every memtable record below it. A
    /// record at its LSN was applied after it, so it stays visible.
    fn clear_floor(&self) -> u64 {
        self.pending_clears.last().copied().unwrap_or(0)
    }

    /// Record an in-memory collection delete at `lsn`. It forgets only the
    /// writes already applied at `lsn`, which precede it in its commit group.
    /// Older writes are hidden but kept, and no run is unlinked, until
    /// [`Self::flush`] publishes a manifest at or above it: a flush below the
    /// delete still needs them.
    ///
    /// # Errors
    /// Returns [`RunStoreError::Poisoned`].
    pub fn apply_clear(&mut self, lsn: u64) -> Result<Applied, RunStoreError> {
        self.ensure_writable()?;
        // Includes the covered LSN itself: replaying that delete would hide
        // the writes that followed it in its group and are already in a run.
        if lsn <= self.manifest.covered_lsn {
            return Ok(Applied::AlreadyCovered);
        }
        let older = &mut self.older;
        // A record at `lsn` can be in history below a newer latest write.
        for history in older.values_mut() {
            history.retain(|record| record.lsn != lsn);
        }
        self.memtable.retain(|id, latest| {
            if latest.lsn != lsn {
                return true;
            }
            match older.get_mut(id).and_then(Vec::pop) {
                Some(previous) => {
                    *latest = previous;
                    true
                }
                None => false,
            }
        });
        older.retain(|_, history| !history.is_empty());
        self.pending_clears.insert(lsn);
        Ok(Applied::Stored)
    }

    /// The newest state of `id`. `None` and [`RunOp::Delete`] both mean it has
    /// no value; a delete still carries its LSN until compaction drops it.
    ///
    /// # Errors
    /// Returns a run error; damage is never reported as absence.
    pub fn get(&self, id: &RunId) -> Result<Option<RunRecord>, RunStoreError> {
        self.ensure_usable()?;
        let clear_floor = self.clear_floor();
        if let Some(record) = self.memtable.get(id) {
            return Ok((record.lsn >= clear_floor).then(|| record.clone()));
        }
        if clear_floor > 0 {
            return Ok(None);
        }
        for run in self.runs.iter().rev() {
            if let Some(record) = run.get(id)? {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }

    /// [`Self::get`] for many ids, in request order, asking each run once for
    /// all the ids that newer sources did not answer.
    ///
    /// # Errors
    /// As [`Self::get`]; no partial result is returned.
    pub fn get_many(&self, ids: &[RunId]) -> Result<Vec<Option<RunRecord>>, RunStoreError> {
        self.ensure_usable()?;
        if let [id] = ids {
            return Ok(vec![self.get(id)?]);
        }
        let clear_floor = self.clear_floor();
        let mut results: Vec<Option<RunRecord>> = ids
            .iter()
            .map(|id| {
                self.memtable
                    .get(id)
                    .filter(|record| record.lsn >= clear_floor)
                    .cloned()
            })
            .collect();
        if clear_floor > 0 {
            return Ok(results);
        }
        for run in self.runs.iter().rev() {
            let open: Vec<usize> = (0..ids.len())
                .filter(|&position| results[position].is_none())
                .collect();
            if open.is_empty() {
                break;
            }
            let wanted: Vec<RunId> = open.iter().map(|&position| ids[position]).collect();
            for (position, found) in open.into_iter().zip(run.get_many(&wanted)?) {
                results[position] = found;
            }
        }
        Ok(results)
    }

    #[cfg(test)]
    fn crash_if(&self, point: CrashAt) -> Result<(), RunStoreError> {
        if self.crash_at == Some(point) {
            return Err(io::Error::other("injected crash").into());
        }
        Ok(())
    }

    fn write_next_manifest(&self, mut next: Manifest) -> Result<Manifest, RunStoreError> {
        next.generation = next
            .generation
            .checked_add(1)
            .ok_or(RunStoreError::Corrupt("manifest generation exhausted"))?;
        write_manifest(&self.dir, &next)?;
        #[cfg(test)]
        self.crash_if(CrashAt::ManifestPublished)?;
        // Open never falls back, so the replaced generation has no further use.
        // A failed removal is retried by the next open.
        let _ = fs::remove_file(manifest_path(&self.dir, self.manifest.generation));
        Ok(next)
    }

    fn take_run_number(manifest: &mut Manifest) -> Result<u64, RunStoreError> {
        let number = manifest.next_run;
        manifest.next_run = number
            .checked_add(1)
            .ok_or(RunStoreError::Corrupt("run numbers exhausted"))?;
        Ok(number)
    }

    /// Publish the exact state of every id at LSN `through` and advance
    /// coverage to it. For an id overwritten after the boundary, the newest
    /// version at or below it comes from history retained by
    /// [`Self::apply`], so a durable write
    /// is never dropped because a newer one is still only in the log. Entries
    /// newer than `through` stay live in the memtable.
    ///
    /// The caller guarantees that every write to this collection at or below
    /// `through` has been applied, and that the log is **durable** through
    /// `through`. Publishing beyond the durable log could keep a mapping from a
    /// commit group whose other writes are then lost.
    ///
    /// # Errors
    /// Returns [`RunStoreError::CoverageBackwards`] without changing anything.
    /// Any failure while publishing poisons the store.
    pub fn flush(&mut self, through: u64) -> Result<(), RunStoreError> {
        self.ensure_writable()?;
        let covered = self.manifest.covered_lsn;
        if through < covered {
            return Err(RunStoreError::CoverageBackwards { through, covered });
        }
        // A collection delete at or below the boundary makes every older
        // source irrelevant to this snapshot.
        let effective_clear = self.pending_clears.range(..=through).next_back().copied();
        let min_lsn = effective_clear.unwrap_or(0);
        // Move entries out rather than cloning the whole memtable: a flush is
        // often the largest allocation in the process, and it is supposed to
        // cap memory, not double it.
        let mut flushable = BTreeMap::new();
        let mut keep = BTreeMap::new();
        let mut discarded = Vec::new();
        for (id, latest) in std::mem::take(&mut self.memtable) {
            if latest.lsn <= through {
                if latest.lsn >= min_lsn {
                    flushable.insert(id, latest);
                } else {
                    // Hidden by a pending collection delete. Restore it only
                    // if the publication fails: the store is poisoned then and
                    // the log will replay it anyway.
                    discarded.push((id, latest));
                }
                continue;
            }
            // A newer write stays live; publish the version that was durable
            // at the boundary, if any. Only this rare overwritten case clones.
            if let Some(record) = self
                .older
                .get(&id)
                .and_then(|history| history.iter().rev().find(|record| record.lsn <= through))
            {
                if record.lsn >= min_lsn {
                    flushable.insert(id, record.clone());
                }
            }
            keep.insert(id, latest);
        }
        if effective_clear.is_none() && flushable.is_empty() && through == covered {
            self.memtable = keep;
            return Ok(());
        }
        let result = self.publish_flush(through, effective_clear, &flushable);
        match result {
            Ok(replaced) => {
                if effective_clear.is_some() {
                    for row in replaced {
                        // A failed removal is retried by the next open.
                        let _ = fs::remove_file(run_path(&self.dir, row.number));
                    }
                }
                self.memtable = keep;
                self.older.retain(|_, history| {
                    history.retain(|record| record.lsn > through);
                    !history.is_empty()
                });
                self.pending_clears.retain(|clear| *clear > through);
                Ok(())
            }
            Err(error) => {
                // The store is poisoned: `get`, `get_many`, `iter_live`,
                // `flush` and `apply` all refuse from here, and a reopen starts
                // from the last published manifest plus log replay. Restore the
                // moved entries only so the dropped `memtable` is not silently
                // lost, and never overwrite a newer in-memory version with the
                // older boundary version that was only staged for the run.
                for (id, record) in flushable {
                    keep.entry(id).or_insert(record);
                }
                for (id, record) in discarded {
                    keep.entry(id).or_insert(record);
                }
                self.memtable = keep;
                self.poisoned = true;
                Err(error)
            }
        }
    }

    /// Publish the manifest and any new run. Returns the replaced run rows,
    /// which the caller must unlink only after the manifest is durable.
    fn publish_flush(
        &mut self,
        through: u64,
        effective_clear: Option<u64>,
        entries: &BTreeMap<RunId, RunRecord>,
    ) -> Result<Vec<RunRow>, RunStoreError> {
        let mut next = self.manifest.clone();
        next.covered_lsn = through;
        let replaced = if let Some(clear) = effective_clear {
            next.delete_floor_lsn = next.delete_floor_lsn.max(clear);
            std::mem::take(&mut next.runs)
        } else {
            Vec::new()
        };
        let mut added = None;
        if !entries.is_empty() {
            let number = Self::take_run_number(&mut next)?;
            let path = run_path(&self.dir, number);
            let mut writer = SortedRunWriter::create(
                &path,
                next.collection_id,
                next.value_len,
                entries.len() as u64,
            )?;
            for (id, record) in entries {
                writer.push(&RunEntry {
                    id: *id,
                    record: record.clone(),
                })?;
            }
            writer.finish()?;
            #[cfg(test)]
            self.crash_if(CrashAt::RunPublished)?;
            let run = SortedRun::open(&path)?;
            next.runs.push(RunRow::describe(number, &run));
            added = Some(run);
        }
        self.manifest = self.write_next_manifest(next)?;
        if effective_clear.is_some() {
            self.runs.clear();
        }
        if let Some(run) = added {
            self.runs.push(Arc::new(run));
        }
        Ok(replaced)
    }

    /// [`Self::apply_clear`] followed by [`Self::flush`]. This publishes and
    /// unlinks at once, so, as for `flush`, the log must already be
    /// **durable** through `through`. A caller that has only materialized the
    /// delete must use `apply_clear`.
    ///
    /// # Errors
    /// Returns [`RunStoreError::CoverageBackwards`] without changing anything.
    /// Any failure while publishing poisons the store.
    pub fn clear(&mut self, through: u64) -> Result<(), RunStoreError> {
        self.apply_clear(through)?;
        self.flush(through)
    }

    /// Every live `(id, value)` in ascending id order, merging the memtable and
    /// all runs by highest LSN and suppressing `RunOp::Delete`. Damage and
    /// equal-LSN conflicts are reported as error items.
    ///
    /// # Errors
    /// Returns [`RunStoreError::Poisoned`] or a run error from the first read.
    pub fn iter_live(&self) -> Result<LiveEntries<'_>, RunStoreError> {
        self.ensure_usable()?;
        let clear_floor = self.clear_floor();
        let mut sources = Vec::with_capacity(self.runs.len());
        if clear_floor == 0 {
            for run in &self.runs {
                sources.push(run.entries());
            }
        }
        let mut heads = Vec::with_capacity(sources.len());
        for source in &mut sources {
            heads.push(source.next().transpose()?);
        }
        let mut memtable = self.memtable.iter();
        let mem_head = next_visible(&mut memtable, clear_floor);
        Ok(LiveEntries {
            sources,
            heads,
            memtable,
            mem_head,
            clear_floor,
            done: false,
        })
    }

    /// Merge every run into one, dropping deletes. That is safe because the
    /// merge includes every older source and the memtable holds only newer
    /// writes. The covered LSN does not change.
    ///
    /// # Errors
    /// Returns a run or I/O error. A failure before the merged file is
    /// published leaves the store usable; a failure after it poisons the
    /// store.
    pub fn compact(&mut self) -> Result<(), RunStoreError> {
        self.ensure_writable()?;
        // A pending delete makes the runs dead; the flush that publishes it
        // drops them.
        if self.runs.len() < 2 || !self.pending_clears.is_empty() {
            return Ok(());
        }
        let range = 0..self.runs.len();
        let numbers: Vec<u64> = self.manifest.runs.iter().map(|row| row.number).collect();
        let inputs: Vec<Arc<SortedRun>> = self.runs.clone();
        let staged = Self::stage_merge(
            &self.dir,
            self.manifest.collection_id,
            self.manifest.value_len,
            &inputs,
            DeleteRetention::Drop,
            false,
        )?;
        let result = self.publish_compaction(&range, &numbers, staged, u64::MAX, |_| {});
        if result.is_err() {
            self.poisoned = true;
        }
        result.map(|_| ())
    }

    /// Merge a selected suffix when the runs are poorly tiered.
    ///
    /// The merge runs without the write lock. At publication the selected run
    /// numbers must still be in place; runs flushed meanwhile stay after the
    /// merged one, because position, not number, defines age.
    ///
    /// `safe_floor` bounds the floor passed to `on_floor_raised`: raising it
    /// past a reader's boundary would make versioned reads wait forever.
    ///
    /// # Errors
    /// Returns an error when a stage or publish step fails. Pre-publication
    /// failures leave the store usable; publication failures poison it.
    pub(crate) fn compact_if_needed<F>(
        store: &RwLock<Self>,
        safe_floor: u64,
        on_floor_raised: F,
    ) -> Result<Option<CompactionOutcome>, RunStoreError>
    where
        F: FnOnce(u64),
    {
        let (dir, collection_id, value_len, range, numbers, inputs, retention, pause, fail_stage) = {
            let locked = store.read();
            locked.ensure_writable()?;
            if !locked.pending_clears.is_empty() {
                return Ok(None);
            }
            let Some(range) = select_compaction_range(&locked.runs) else {
                return Ok(None);
            };
            let numbers: Vec<u64> = locked.manifest.runs[range.clone()]
                .iter()
                .map(|row| row.number)
                .collect();
            let inputs: Vec<Arc<SortedRun>> = locked.runs[range.clone()].to_vec();
            let retention = if range.start == 0 {
                DeleteRetention::Drop
            } else {
                DeleteRetention::Keep
            };
            #[cfg(test)]
            let pause = locked.compact_pause.lock().take();
            #[cfg(not(test))]
            let pause = false;
            #[cfg(test)]
            let fail_stage = locked.compact_fail_after_merge;
            #[cfg(not(test))]
            let fail_stage = false;
            (
                locked.dir.clone(),
                locked.manifest.collection_id,
                locked.manifest.value_len,
                range,
                numbers,
                inputs,
                retention,
                pause,
                fail_stage,
            )
        };
        let staged = Self::stage_merge(
            &dir,
            collection_id,
            value_len,
            &inputs,
            retention,
            fail_stage,
        )?;
        drop(inputs);
        #[cfg(test)]
        if let Some(pause) = pause {
            (pause.0)();
        }
        #[cfg(not(test))]
        let _ = pause;

        let mut locked = store.write();
        if locked.poisoned {
            staged.discard();
            return Err(RunStoreError::Poisoned);
        }
        let unchanged = locked.pending_clears.is_empty()
            && locked.runs.len() >= range.end
            && locked.manifest.runs.len() >= range.end
            && locked.manifest.runs[range.clone()]
                .iter()
                .map(|row| row.number)
                .eq(numbers.iter().copied());
        if !unchanged {
            staged.discard();
            return Ok(None);
        }
        match locked.publish_compaction(&range, &numbers, staged, safe_floor, on_floor_raised) {
            Ok(outcome) => Ok(Some(outcome)),
            Err(error) => {
                locked.poisoned = true;
                Err(error)
            }
        }
    }

    /// Merge `inputs` into a temporary `compact-*` file. The file carries no
    /// run number, so a crash here can never leave a run ahead of the
    /// manifest's `next_run`.
    fn stage_merge(
        dir: &Path,
        collection_id: [u8; 16],
        value_len: u16,
        inputs: &[Arc<SortedRun>],
        retention: DeleteRetention,
        fail_after_merge: bool,
    ) -> Result<StagedRun, RunStoreError> {
        let path = compact_path(dir);
        let result = (|| {
            let writer = SortedRunWriter::create(
                &path,
                collection_id,
                value_len,
                // An upper bound: duplicates and deletes only lower the count.
                inputs.iter().map(|run| run.entry_count()).sum(),
            )?;
            let refs: Vec<&SortedRun> = inputs.iter().map(Arc::as_ref).collect();
            let (merged, dropped_delete_lsn) = merge_runs_tracked(&refs, writer, retention)?;
            #[cfg(test)]
            if fail_after_merge {
                return Err(io::Error::other("injected pre-publication compaction failure").into());
            }
            #[cfg(not(test))]
            let _ = fail_after_merge;
            let run = if merged.is_some() {
                Some(SortedRun::open(&path)?)
            } else {
                None
            };
            Ok(StagedRun {
                path: path.clone(),
                run,
                dropped_delete_lsn,
            })
        })();
        if result.is_err() {
            let _ = fs::remove_file(&path);
            let mut temp = path.into_os_string();
            temp.push(TEMP_SUFFIX);
            let _ = fs::remove_file(PathBuf::from(temp));
        }
        result
    }

    /// Publish a staged merge. Once the run number is taken, every failure is
    /// a publication failure and poisons the caller: the directory state is
    /// no longer known, and a reopen must resolve it.
    fn publish_compaction(
        &mut self,
        range: &Range<usize>,
        numbers: &[u64],
        mut staged: StagedRun,
        safe_floor: u64,
        on_floor_raised: impl FnOnce(u64),
    ) -> Result<CompactionOutcome, RunStoreError> {
        let mut next = self.manifest.clone();
        // An empty merge publishes no file, so it takes no number at all.
        let replacement = if let Some(run) = staged.run.take() {
            let number = Self::take_run_number(&mut next)?;
            let final_path = run_path(&self.dir, number);
            fs::hard_link(&staged.path, &final_path)?;
            let _ = fs::remove_file(&staged.path);
            sync_dir(&self.dir)?;
            // The staged descriptor already points at this inode and its tags
            // were checked when the merge finished.
            Some((number, Arc::new(run)))
        } else {
            let _ = fs::remove_file(&staged.path);
            None
        };
        #[cfg(test)]
        self.crash_if(CrashAt::RunPublished)?;
        let row = replacement
            .as_ref()
            .map(|(number, run)| RunRow::describe(*number, run));
        next.runs.splice(range.clone(), row);
        let old_floor = self.manifest.delete_floor_lsn;
        if range.start == 0 {
            // The merge dropped deletes, so their ids must never become
            // visible again. Record the highest one as the store's floor.
            next.delete_floor_lsn = old_floor.max(staged.dropped_delete_lsn);
        }
        let new_floor = next.delete_floor_lsn;
        self.manifest = self.write_next_manifest(next)?;
        let raised_floor = if range.start == 0 && new_floor > old_floor {
            let floor = new_floor.min(safe_floor);
            if floor > 0 {
                // Raise the write-check floor after the durable manifest is
                // published but before readers can observe the replacement
                // run list without its tombstones.
                on_floor_raised(floor);
                Some(floor)
            } else {
                None
            }
        } else {
            None
        };
        let replaced: Vec<Arc<SortedRun>> = self
            .runs
            .splice(range.clone(), replacement.map(|(_, run)| run))
            .collect();
        for number in numbers.iter().copied().take(replaced.len()) {
            // A failed removal is retried by the next open.
            let _ = fs::remove_file(run_path(&self.dir, number));
        }
        Ok(CompactionOutcome {
            merged_runs: numbers.len(),
            delete_floor_lsn: new_floor,
            raised_floor,
        })
    }
}

/// Iterator over the live contents of a [`RunStore`], in ascending id order.
///
/// Runs and the memtable are merged by highest LSN, so a delete in a newer
/// source suppresses an older value. `Delete` records are never yielded.
pub struct LiveEntries<'a> {
    sources: Vec<RunEntries<'a>>,
    heads: Vec<Option<RunEntry>>,
    memtable: std::collections::btree_map::Iter<'a, RunId, RunRecord>,
    mem_head: Option<(RunId, &'a RunRecord)>,
    clear_floor: u64,
    done: bool,
}

/// The next memtable record that a pending delete at `clear_floor` leaves
/// visible.
fn next_visible<'a>(
    memtable: &mut std::collections::btree_map::Iter<'a, RunId, RunRecord>,
    clear_floor: u64,
) -> Option<(RunId, &'a RunRecord)> {
    memtable
        .find(|(_, record)| record.lsn >= clear_floor)
        .map(|(id, record)| (*id, record))
}

impl LiveEntries<'_> {
    fn take_head(&mut self, index: usize) -> Result<Option<RunEntry>, RunStoreError> {
        let entry = self.heads[index].take();
        if entry.is_some() {
            self.heads[index] = self.sources[index].next().transpose()?;
        }
        Ok(entry)
    }
}

impl Iterator for LiveEntries<'_> {
    type Item = Result<(RunId, Vec<u8>), RunStoreError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            let mut id: Option<RunId> = self.mem_head.as_ref().map(|(id, _)| *id);
            for head in self.heads.iter().flatten() {
                id = Some(id.map_or(head.id, |current| current.min(head.id)));
            }
            let Some(id) = id else {
                self.done = true;
                return None;
            };
            let mut winner: Option<RunRecord> = None;
            for index in 0..self.heads.len() {
                if self.heads[index].as_ref().is_some_and(|head| head.id == id) {
                    match self.take_head(index) {
                        Ok(Some(entry)) => match winner.as_ref() {
                            Some(current)
                                if entry.record.lsn == current.lsn && entry.record != *current =>
                            {
                                self.done = true;
                                return Some(Err(SortedRunError::Conflict(id).into()));
                            }
                            Some(current) if entry.record.lsn <= current.lsn => {}
                            _ => winner = Some(entry.record),
                        },
                        Ok(None) => {}
                        Err(error) => {
                            self.done = true;
                            return Some(Err(error));
                        }
                    }
                }
            }
            if self
                .mem_head
                .as_ref()
                .is_some_and(|(mem_id, _)| *mem_id == id)
            {
                let (_, record) = self.mem_head.take().expect("checked above");
                if winner
                    .as_ref()
                    .is_none_or(|current| record.lsn > current.lsn)
                {
                    winner = Some(record.clone());
                }
                self.mem_head = next_visible(&mut self.memtable, self.clear_floor);
            }
            match winner.map(|record| record.op) {
                Some(RunOp::Put(value)) => return Some(Ok((id, value))),
                Some(RunOp::Delete) | None => {}
            }
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "test_run_store.rs"]
mod tests;
