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

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::sorted_run::{
    merge_runs, DeleteRetention, RunEntry, RunId, RunOp, RunRecord, SortedRun, SortedRunError,
    SortedRunWriter, MAX_VALUE_LEN,
};

const MANIFEST_MAGIC: [u8; 8] = *b"MTXRMAN1";
const MANIFEST_VERSION: u32 = 1;
const MANIFEST_HEADER_LEN: usize = 72;
const MANIFEST_ROW_LEN: usize = 40;
const CRC_LEN: usize = 4;
const MANIFEST_PREFIX: &str = "manifest-";
const RUN_PREFIX: &str = "run-";
const RUN_SUFFIX: &str = ".run";
const TEMP_SUFFIX: &str = ".tmp";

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
    /// A flush boundary is below a write still in the memtable.
    UnflushedAbove {
        /// The requested boundary.
        through: u64,
        /// The newest LSN in the memtable.
        newest: u64,
    },
    /// A flush boundary is below what is already covered.
    CoverageBackwards {
        /// The requested boundary.
        through: u64,
        /// The current covered LSN.
        covered: u64,
    },
    /// A publication failed part-way. Reopen the store to learn its state.
    Poisoned,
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
            Self::UnflushedAbove { through, newest } => write!(
                f,
                "flush through LSN {through} would leave a write at LSN {newest} behind"
            ),
            Self::CoverageBackwards { through, covered } => write!(
                f,
                "flush through LSN {through} is below the covered LSN {covered}"
            ),
            Self::Poisoned => f.write_str("run store must be reopened after a failed publication"),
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
    generation: u64,
    covered_lsn: u64,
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
        bytes.extend_from_slice(&[0; 2]);
        bytes.extend_from_slice(&self.collection_id);
        bytes.extend_from_slice(&[0; 8]);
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
        if body[14..16] != [0; 2] || body[32..40] != [0; 8] || body[68..72] != [0; 4] {
            return Err(Corrupt("manifest reserved field"));
        }
        let count = le_u32(&body[64..68]) as usize;
        if count.checked_mul(MANIFEST_ROW_LEN) != Some(body_len.saturating_sub(MANIFEST_HEADER_LEN))
        {
            return Err(Corrupt("manifest run count"));
        }
        let mut manifest = Self {
            value_len: u16::from_le_bytes([body[12], body[13]]),
            collection_id: body[16..32].try_into().expect("collection id width"),
            generation: le_u64(&body[40..48]),
            covered_lsn: le_u64(&body[48..56]),
            next_run: le_u64(&body[56..64]),
            runs: Vec::with_capacity(count),
        };
        if manifest.value_len == 0 || manifest.value_len > MAX_VALUE_LEN {
            return Err(Corrupt("manifest parameters"));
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
            if row.number >= manifest.next_run
                || manifest
                    .runs
                    .last()
                    .is_some_and(|previous| previous.number >= row.number)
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

/// Whether `name` is a temporary file this module could have left behind.
fn is_own_temp(name: &str) -> bool {
    name.strip_suffix(TEMP_SUFFIX).is_some_and(|stem| {
        parse_numbered(stem, MANIFEST_PREFIX, "").is_some()
            || parse_numbered(stem, RUN_PREFIX, RUN_SUFFIX).is_some()
    })
}

fn file_names(dir: &Path) -> io::Result<Vec<String>> {
    fs::read_dir(dir)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect()
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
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
    /// In manifest order, oldest first.
    runs: Vec<SortedRun>,
    memtable: BTreeMap<RunId, RunRecord>,
    poisoned: bool,
    #[cfg(test)]
    crash_at: Option<CrashAt>,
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
            generation: 1,
            covered_lsn: 0,
            next_run: 1,
            runs: Vec::new(),
        };
        write_manifest(dir, &manifest)?;
        if let Some(parent) = dir.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            sync_dir(parent)?;
        }
        Ok(Self::assemble(dir, manifest, Vec::new()))
    }

    fn assemble(dir: &Path, manifest: Manifest, runs: Vec<SortedRun>) -> Self {
        Self {
            dir: dir.to_path_buf(),
            manifest,
            runs,
            memtable: BTreeMap::new(),
            poisoned: false,
            #[cfg(test)]
            crash_at: None,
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
    pub fn open(
        dir: &Path,
        collection_id: [u8; 16],
        value_len: u16,
    ) -> Result<Self, RunStoreError> {
        use RunStoreError::{Corrupt, Mismatch};

        let names = file_names(dir)?;
        let generation = names
            .iter()
            .filter_map(|name| parse_numbered(name, MANIFEST_PREFIX, ""))
            .max()
            .ok_or(RunStoreError::NoManifest)?;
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
            let run = SortedRun::open(&run_path(dir, row.number))?;
            if run.collection_id() != collection_id
                || run.value_len() != value_len
                || RunRow::describe(row.number, &run) != *row
            {
                return Err(Corrupt("a run differs from its manifest row"));
            }
            runs.push(run);
        }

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
                || parse_numbered(name, MANIFEST_PREFIX, "").is_some_and(|older| older < generation)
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
        Ok(Self::assemble(dir, manifest, runs))
    }

    /// The LSN through which every write applied to this collection is in a
    /// durably published run. The shared log must not be reclaimed past this on
    /// the store's behalf.
    #[must_use]
    pub fn coverage_lsn(&self) -> u64 {
        self.manifest.covered_lsn
    }

    /// Number of live runs.
    #[must_use]
    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    /// Entries in the memtable. The caller bounds it by flushing.
    #[must_use]
    pub fn memtable_len(&self) -> usize {
        self.memtable.len()
    }

    fn ensure_usable(&self) -> Result<(), RunStoreError> {
        if self.poisoned {
            return Err(RunStoreError::Poisoned);
        }
        Ok(())
    }

    /// Apply a committed write, live or replayed, to the memtable. Writes must
    /// arrive in commit order; of two with one LSN the later call wins, as the
    /// later mutation of one group does.
    ///
    /// # Errors
    /// Returns a value-length error, or [`RunStoreError::Poisoned`].
    pub fn apply(&mut self, id: RunId, record: RunRecord) -> Result<Applied, RunStoreError> {
        self.ensure_usable()?;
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
        // A covered write must not come back: a compaction may already have
        // dropped the delete that replaced it.
        if record.lsn <= self.manifest.covered_lsn {
            return Ok(Applied::AlreadyCovered);
        }
        if self
            .memtable
            .get(&id)
            .is_some_and(|current| current.lsn > record.lsn)
        {
            return Ok(Applied::Superseded);
        }
        self.memtable.insert(id, record);
        Ok(Applied::Stored)
    }

    /// The newest state of `id`. `None` and [`RunOp::Delete`] both mean it has
    /// no value; a delete still carries its LSN until compaction drops it.
    ///
    /// # Errors
    /// Returns a run error; damage is never reported as absence.
    pub fn get(&self, id: &RunId) -> Result<Option<RunRecord>, RunStoreError> {
        self.ensure_usable()?;
        if let Some(record) = self.memtable.get(id) {
            return Ok(Some(record.clone()));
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
        let mut results: Vec<Option<RunRecord>> = ids
            .iter()
            .map(|id| self.memtable.get(id).cloned())
            .collect();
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

    /// Write the memtable to a new run and publish coverage through `through`.
    /// With an empty memtable only the coverage advances, so that an idle
    /// collection does not hold the log back.
    ///
    /// The caller guarantees that every write to this collection at or below
    /// `through` has been applied, and that the log is **durable** through
    /// `through`. Publishing beyond the durable log could keep a mapping from a
    /// commit group whose other writes are then lost.
    ///
    /// # Errors
    /// Returns [`RunStoreError::UnflushedAbove`] or
    /// [`RunStoreError::CoverageBackwards`] without changing anything. Any
    /// failure while publishing poisons the store.
    pub fn flush(&mut self, through: u64) -> Result<(), RunStoreError> {
        self.ensure_usable()?;
        let covered = self.manifest.covered_lsn;
        if through < covered {
            return Err(RunStoreError::CoverageBackwards { through, covered });
        }
        if let Some(newest) = self.memtable.values().map(|record| record.lsn).max() {
            if newest > through {
                return Err(RunStoreError::UnflushedAbove { through, newest });
            }
        } else if through == covered {
            return Ok(());
        }
        let result = self.publish_flush(through);
        self.poisoned = result.is_err();
        result
    }

    fn publish_flush(&mut self, through: u64) -> Result<(), RunStoreError> {
        let mut next = self.manifest.clone();
        next.covered_lsn = through;
        let mut added = None;
        if !self.memtable.is_empty() {
            let number = Self::take_run_number(&mut next)?;
            let path = run_path(&self.dir, number);
            let mut writer = SortedRunWriter::create(
                &path,
                next.collection_id,
                next.value_len,
                self.memtable.len() as u64,
            )?;
            for (id, record) in &self.memtable {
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
        self.runs.extend(added);
        self.memtable.clear();
        Ok(())
    }

    /// Merge every run into one, dropping deletes. That is safe because the
    /// merge includes every older source and the memtable holds only newer
    /// writes. The covered LSN does not change.
    ///
    /// # Errors
    /// Returns a run or I/O error and poisons the store.
    pub fn compact(&mut self) -> Result<(), RunStoreError> {
        self.ensure_usable()?;
        if self.runs.len() < 2 {
            return Ok(());
        }
        let result = self.publish_compaction();
        self.poisoned = result.is_err();
        result
    }

    fn publish_compaction(&mut self) -> Result<(), RunStoreError> {
        let mut next = self.manifest.clone();
        let number = Self::take_run_number(&mut next)?;
        let path = run_path(&self.dir, number);
        let writer = SortedRunWriter::create(
            &path,
            next.collection_id,
            next.value_len,
            // An upper bound: duplicates and deletes only lower the count.
            self.runs.iter().map(SortedRun::entry_count).sum(),
        )?;
        let inputs: Vec<&SortedRun> = self.runs.iter().collect();
        let merged = merge_runs(&inputs, writer, DeleteRetention::Drop)?;
        #[cfg(test)]
        self.crash_if(CrashAt::RunPublished)?;
        let output = match merged {
            Some(_) => Some(SortedRun::open(&path)?),
            None => None,
        };
        let replaced = std::mem::take(&mut next.runs);
        next.runs
            .extend(output.iter().map(|run| RunRow::describe(number, run)));
        self.manifest = self.write_next_manifest(next)?;
        self.runs = output.into_iter().collect();
        for row in replaced {
            // A failed removal is retried by the next open.
            let _ = fs::remove_file(run_path(&self.dir, row.number));
        }
        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "test_run_store.rs"]
mod tests;
