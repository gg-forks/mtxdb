//! A pool's run-backed collection: when an open must be refused, how journal
//! mutations reach the [`RunStore`], and how far the shared log may be
//! reclaimed on its behalf.
//!
//! A pool's own durable coverage keeps meaning *pack* coverage. What the pool
//! reports to the log is that value passed through [`RunBinding::clamp`], so
//! reclaim passes only what both the packs and the runs hold.
//!
//! The pool does not use this yet.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::RwLock;

use super::{packfile, PackfileStorage};
use crate::index::run_store::{
    CompactionOutcome, PackDerivedProof, RunOrigin, RunSource, RunStore, RunStoreError,
};
use crate::index::sorted_run::{RunOp, RunRecord};
use crate::journal::{JournalCoordinator, Mutation};
use crate::layout::ShardType;
use crate::storage::StorageError;

const RUNS_DIR: &str = "runs";

#[cfg(test)]
static FAIL_NEXT_RUN_APPLY: std::sync::Mutex<Option<[u8; 16]>> = std::sync::Mutex::new(None);

#[cfg(test)]
pub(crate) fn fail_next_run_apply_for_test(collection_id: [u8; 16]) {
    *FAIL_NEXT_RUN_APPLY
        .lock()
        .expect("run apply test hook mutex") = Some(collection_id);
}

#[cfg(test)]
pub(crate) fn run_apply_failure_pending_for_test() -> bool {
    FAIL_NEXT_RUN_APPLY
        .lock()
        .expect("run apply test hook mutex")
        .is_some()
}

/// A live record's id and value.
pub(crate) type LiveRecord = ([u8; 16], Vec<u8>);

/// The one collection of a pool whose values live in sorted runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunCollectionConfig {
    /// The collection kept out of the packs.
    pub collection_id: [u8; 16],
    /// The width of every value in it.
    pub value_len: u16,
}

/// What the pool and the shared log know at open, before any run store is
/// touched.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PoolFacts {
    /// The pool has packs, an index checkpoint or recorded journal coverage.
    pub(crate) has_pool_data: bool,
    /// The log has dropped this pool's history through this LSN.
    pub(crate) reclaimed_through: u64,
    /// A retained log group writes the configured collection.
    pub(crate) log_names_collection: bool,
    /// The pool's recorded pack coverage (`journal.lsn`).
    pub(crate) journal_lsn: u64,
    /// The shared log was missing and has just been created.
    pub(crate) log_recreated: bool,
}

fn refuse(message: String) -> StorageError {
    StorageError::Io(io::Error::new(io::ErrorKind::InvalidData, message))
}

fn store_error(error: RunStoreError) -> StorageError {
    match error {
        RunStoreError::Io(error) => StorageError::Io(error),
        other => refuse(other.to_string()),
    }
}

fn directory_name(collection_id: [u8; 16]) -> String {
    format!("{:032x}", u128::from_be_bytes(collection_id))
}

/// The directory a configured run collection lives in.
pub(crate) fn run_collection_dir(pool_dir: &Path, collection_id: [u8; 16]) -> PathBuf {
    pool_dir.join(RUNS_DIR).join(directory_name(collection_id))
}

/// What a pre-replay inspection found.
pub(crate) enum RunReadiness {
    /// The run manifest is readable and pack-derived. It either matches pack
    /// coverage or lags only across groups the WAL still holds. Attach it
    /// before replay so both stores see every group once.
    Attach(Box<RunBinding>),
    /// Rebuild after replay. `Some` is the readable manifest's coverage, so a
    /// post-replay rebuild can still reject a pack rollback; `None` means the
    /// manifest is missing or corrupt.
    Rebuild(Option<u64>),
}

/// Inspect `runs/<collection>/` before journal replay.
pub(crate) fn inspect_run_store(
    pool_dir: &Path,
    config: RunCollectionConfig,
    pack_coverage: u64,
    wal_floor_lsn: Option<u64>,
    wal_ceiling_lsn: Option<u64>,
) -> Result<RunReadiness, StorageError> {
    let dir = run_collection_dir(pool_dir, config.collection_id);
    let expected = directory_name(config.collection_id);
    if let Some(other) = run_directories(pool_dir)
        .map_err(StorageError::Io)?
        .into_iter()
        .find(|name| name != &expected)
    {
        return Err(refuse(format!(
            "pool {} has unconfigured run collection {other}",
            pool_dir.display()
        )));
    }
    match RunStore::open(&dir, config.collection_id, config.value_len) {
        Ok(store) => {
            if store.origin() != RunOrigin::PackDerived {
                return Err(refuse(format!(
                    "run collection {dir:?} is authoritative but the pool has a pack.backing proof; refusing to mix origins",
                    dir = dir.display()
                )));
            }
            let covered = store.coverage_lsn();
            // A lagging run can attach when every missing group is still in
            // the WAL. `wal_floor_lsn` is the newest history no longer
            // available there (including the segment's first retained LSN
            // minus one); `wal_ceiling_lsn` is the newest group the segment
            // actually holds. Both ends must span the gap: a WAL that lost its
            // latest frames cannot bring the run up to the pack checkpoint.
            let wal_covers_gap = covered == pack_coverage
                || (covered < pack_coverage
                    && wal_floor_lsn.is_some_and(|floor| covered >= floor)
                    && wal_ceiling_lsn.is_some_and(|ceiling| ceiling >= pack_coverage));
            if wal_covers_gap {
                Ok(RunReadiness::Attach(Box::new(RunBinding::from_store(
                    config.collection_id,
                    store,
                ))))
            } else {
                // Either the run lags the packs, or it was flushed ahead of the
                // last pack checkpoint because the WAL still holds the gap. The
                // post-replay pack sync resolves which; finish_run_rebuild fails
                // if the packs end up behind the run. Drop the open store before
                // the replacement so no mapping outlives its run files.
                drop(store);
                Ok(RunReadiness::Rebuild(Some(covered)))
            }
        }
        Err(RunStoreError::NoManifest | RunStoreError::Corrupt(_)) => {
            Ok(RunReadiness::Rebuild(None))
        }
        Err(RunStoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            Ok(RunReadiness::Rebuild(None))
        }
        Err(error) => Err(store_error(error)),
    }
}

/// Names under the pool's `runs/` directory; empty if there is none.
fn run_directories(pool_dir: &Path) -> io::Result<Vec<String>> {
    match fs::read_dir(pool_dir.join(RUNS_DIR)) {
        Ok(entries) => entries
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

/// Fail an open that configures no run collection over a pool that has one.
/// Without the configuration its writes would go to packs and its reads would
/// miss.
pub(crate) fn refuse_unconfigured(pool_dir: &Path) -> Result<(), StorageError> {
    let names = run_directories(pool_dir).map_err(StorageError::Io)?;
    match names.first() {
        None => Ok(()),
        Some(name) => Err(refuse(format!(
            "pool {} has run-backed collection {name} but this open does not configure it",
            pool_dir.display()
        ))),
    }
}

/// An open run-backed collection.
#[derive(Debug)]
pub(crate) struct RunBinding {
    collection_id: [u8; 16],
    store: RwLock<RunStore>,
    /// The store's published coverage, readable from the checkpoint tail
    /// without taking the store lock. Raised only after a flush succeeds.
    covered: AtomicU64,
    /// Set when a run write or flush failed after the packs accepted the
    /// mutation. Reads and version checks then fail instead of serving stale
    /// run state; the next open rebuilds from packs.
    degraded: AtomicBool,
    degraded_reason: parking_lot::Mutex<Option<String>>,
}

impl RunBinding {
    /// Open the configured collection, creating it only for a pool that
    /// provably never held it.
    ///
    /// # Errors
    /// Refuses a missing manifest over existing data, a run directory the
    /// configuration does not name, and a store the log can no longer bring up
    /// to date. Damage and I/O errors are returned as they are.
    pub(crate) fn open(
        pool_dir: &Path,
        config: RunCollectionConfig,
        facts: PoolFacts,
    ) -> Result<Self, StorageError> {
        let name = directory_name(config.collection_id);
        let names = run_directories(pool_dir).map_err(StorageError::Io)?;
        if let Some(other) = names.iter().find(|other| **other != name) {
            return Err(refuse(format!(
                "pool {} has unconfigured run collection {other}",
                pool_dir.display()
            )));
        }
        // A collection with an external pack-backing proof must never become
        // authoritative: the proof says packs hold its data, so creating
        // authoritative runs here would contradict it.
        if let Some(backing) = super::pack_backing::read(pool_dir).map_err(StorageError::Io)? {
            if backing.get(&config.collection_id).is_some() {
                return Err(refuse(format!(
                    "pool {} proves collection {name} is pack-backed; it cannot also be an \
                     authoritative run collection",
                    pool_dir.display()
                )));
            }
        }
        let dir: PathBuf = pool_dir.join(RUNS_DIR).join(&name);
        let store = if names.is_empty() {
            if facts.has_pool_data || facts.reclaimed_through > 0 || facts.log_names_collection {
                return Err(refuse(format!(
                    "pool {} holds data but has no run manifest for collection {name}; \
                     convert or reset the store",
                    pool_dir.display()
                )));
            }
            RunStore::create(&dir, config.collection_id, config.value_len).map_err(store_error)?
        } else {
            RunStore::open(&dir, config.collection_id, config.value_len).map_err(store_error)?
        };
        let covered = store.coverage_lsn();
        if facts.reclaimed_through > covered {
            return Err(refuse(format!(
                "the shared log reclaimed history through LSN {} but run collection {name} \
                 covers only {covered}",
                facts.reclaimed_through
            )));
        }
        // A new log says nothing about what the old one reclaimed. Packs ahead
        // of the runs then mean run writes may be gone.
        if facts.log_recreated && facts.journal_lsn > covered {
            return Err(refuse(format!(
                "the shared log is missing and the packs cover LSN {} but run collection \
                 {name} covers only {covered}",
                facts.journal_lsn
            )));
        }
        Ok(Self {
            collection_id: config.collection_id,
            store: RwLock::new(store),
            covered: AtomicU64::new(covered),
            degraded: AtomicBool::new(false),
            degraded_reason: parking_lot::Mutex::new(None),
        })
    }

    /// Wrap an already-opened (or freshly rebuilt) store.
    pub(crate) fn from_store(collection_id: [u8; 16], store: RunStore) -> Self {
        let covered = store.coverage_lsn();
        Self {
            collection_id,
            store: RwLock::new(store),
            covered: AtomicU64::new(covered),
            degraded: AtomicBool::new(false),
            degraded_reason: parking_lot::Mutex::new(None),
        }
    }

    /// Whether the packs can rebuild this binding.
    pub(crate) fn origin(&self) -> RunOrigin {
        self.store.read().origin()
    }

    pub(crate) fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::Acquire)
    }

    /// Record the first post-pack failure and stop serving this binding.
    pub(crate) fn mark_degraded(&self, error: &StorageError) {
        self.degraded.store(true, Ordering::Release);
        let mut reason = self.degraded_reason.lock();
        if reason.is_none() {
            *reason = Some(error.to_string());
        }
    }

    /// Fail a read or version check when the runs may no longer match packs.
    pub(crate) fn check_healthy(&self) -> Result<(), StorageError> {
        if !self.is_degraded() {
            return Ok(());
        }
        let reason = self
            .degraded_reason
            .lock()
            .clone()
            .unwrap_or_else(|| "unknown run failure".to_owned());
        Err(StorageError::Io(io::Error::other(format!(
            "run collection is degraded after a pack write succeeded: {reason}"
        ))))
    }

    /// The record's LSN from the runs, tombstones included. An absent record
    /// is `None`.
    pub(crate) fn record_version(&self, id: &[u8; 16]) -> Result<Option<u64>, StorageError> {
        self.check_healthy()?;
        Ok(self
            .store
            .read()
            .get(id)
            .map_err(store_error)?
            .map(|record| record.lsn))
    }

    /// The collection this binding stores.
    pub(crate) fn collection_id(&self) -> [u8; 16] {
        self.collection_id
    }

    /// The store, for reads.
    pub(crate) fn store(&self) -> &RwLock<RunStore> {
        &self.store
    }

    /// One record from the runs, mapped to a storage error.
    pub(crate) fn get(&self, id: &[u8; 16]) -> Result<Option<RunRecord>, StorageError> {
        self.check_healthy()?;
        self.store.read().get(id).map_err(store_error)
    }

    /// Many records from the runs, in request order.
    pub(crate) fn get_many(
        &self,
        ids: &[[u8; 16]],
    ) -> Result<Vec<Option<RunRecord>>, StorageError> {
        self.check_healthy()?;
        self.store.read().get_many(ids).map_err(store_error)
    }

    /// Every live record, flushed or not, from one view of the store. They are
    /// collected here so no scan holds the store lock while it is consumed.
    pub(crate) fn live_entries(&self) -> Result<(Vec<LiveRecord>, u64), StorageError> {
        self.check_healthy()?;
        let store = self.store.read();
        let covered = store.coverage_lsn();
        let entries = store
            .iter_live()
            .and_then(Iterator::collect)
            .map_err(store_error)?;
        Ok((entries, covered))
    }

    /// The LSN through which the runs durably hold this collection.
    pub(crate) fn covered_lsn(&self) -> u64 {
        self.covered.load(Ordering::Acquire)
    }

    /// The highest delete LSN that compaction has already dropped from the
    /// runs. A recorded version at or below it can no longer be proven absent
    /// by a run lookup alone.
    pub(crate) fn delete_floor_lsn(&self) -> u64 {
        self.store.read().delete_floor_lsn()
    }

    /// What the pool may report to the log when its packs cover `pack_lsn`.
    pub(crate) fn clamp(&self, pack_lsn: u64) -> u64 {
        pack_lsn.min(self.covered_lsn())
    }

    /// Apply `mutation` from the group whose **last** LSN is `group_lsn`, live
    /// or replayed. Returns `false`, doing nothing, for another collection.
    ///
    /// # Errors
    /// Returns a value-length or poisoned-store error.
    pub(crate) fn apply(&self, group_lsn: u64, mutation: &Mutation) -> Result<bool, StorageError> {
        let (collection_id, write) = match mutation {
            Mutation::Put {
                collection_id,
                node_id,
                payload,
            } => (collection_id, Some((node_id, RunOp::Put(payload.clone())))),
            Mutation::RemoveRecord {
                collection_id,
                node_id,
            } => (collection_id, Some((node_id, RunOp::Delete))),
            Mutation::DeleteCollection { collection_id } => (collection_id, None),
        };
        if *collection_id != self.collection_id {
            return Ok(false);
        }
        #[cfg(test)]
        {
            let mut fail = FAIL_NEXT_RUN_APPLY
                .lock()
                .expect("run apply test hook mutex");
            if fail.as_ref() == Some(collection_id) {
                *fail = None;
                return Err(StorageError::Internal(
                    "injected run apply failure".to_owned(),
                ));
            }
        }
        let mut store = self.store.write();
        match write {
            Some((id, op)) => store.apply(*id, RunRecord { lsn: group_lsn, op }),
            // Never `clear`: nothing says the log is durable through this group.
            None => store.apply_clear(group_lsn),
        }
        .map_err(store_error)?;
        Ok(true)
    }

    /// Merge a poorly tiered suffix. `safe_floor` bounds any live floor raise;
    /// a reader below the dropped delete keeps its version entry, so the
    /// delete still rejects stale writes until pruning covers it.
    pub(crate) fn compact_if_needed(
        &self,
        safe_floor: u64,
        journal: Option<(&JournalCoordinator, ShardType)>,
    ) -> Result<Option<CompactionOutcome>, StorageError> {
        let collection_id = self.collection_id;
        RunStore::compact_if_needed(&self.store, safe_floor, |floor| {
            if let Some((coordinator, pool)) = journal {
                coordinator.raise_version_floor(pool, collection_id, floor);
            }
        })
        .map_err(store_error)
    }

    /// Publish everything through `through`.
    ///
    /// The caller guarantees that the log is durable through `through` and that
    /// every group at or below it has been applied here, replayed ones
    /// included. A boundary below the coverage is not an error: after a restart
    /// the log's watermark can start below what the runs already hold.
    ///
    /// # Errors
    /// Returns a run or I/O error; the store is then unusable until reopened.
    pub(crate) fn flush(&self, through: u64) -> Result<(), StorageError> {
        self.check_healthy()?;
        let mut store = self.store.write();
        let through = through.max(store.coverage_lsn());
        store.flush(through).map_err(store_error)?;
        self.covered.store(store.coverage_lsn(), Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
#[path = "test_runs.rs"]
mod tests;

/// Hard memory budget for one in-memory rebuild chunk. Skew cannot grow a
/// chunk past this: it is flushed as a sorted, deduplicated temp run.
const REBUILD_CHUNK_BYTES: usize = 32 * 1024 * 1024;
/// Prefix of the sorted chunks a rebuild leaves in the run directory. The
/// store's open path treats these as its own stale temporary files.
const REBUILD_TEMP_PREFIX: &str = "compact-rebuild-";
const REBUILD_RECORD_HEADER: usize = 16 + 8 + 8 + 1;

#[derive(Clone)]
struct RebuildEntry {
    id: [u8; 16],
    seq: u64,
    lsn: u64,
    op: RunOp,
}

impl RebuildEntry {
    fn memory_bytes(&self) -> usize {
        let value = match &self.op {
            RunOp::Put(value) => value.len(),
            RunOp::Delete => 0,
        };
        std::mem::size_of::<Self>().saturating_add(value)
    }
}

fn read_exact_or_eof(reader: &mut impl std::io::Read, buf: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(read) => filled = filled.saturating_add(read),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

fn read_rebuild_record(
    reader: &mut impl std::io::Read,
    value_len: usize,
) -> io::Result<Option<RebuildEntry>> {
    let mut header = [0u8; REBUILD_RECORD_HEADER];
    if !read_exact_or_eof(reader, &mut header)? {
        return Ok(None);
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&header[..16]);
    let mut seq = [0u8; 8];
    seq.copy_from_slice(&header[16..24]);
    let mut lsn = [0u8; 8];
    lsn.copy_from_slice(&header[24..32]);
    let mut value = vec![0u8; value_len];
    reader.read_exact(&mut value)?;
    let op = match header[32] {
        0 => RunOp::Put(value),
        1 => RunOp::Delete,
        _ => return Err(io::Error::from(io::ErrorKind::InvalidData)),
    };
    Ok(Some(RebuildEntry {
        id,
        seq: u64::from_le_bytes(seq),
        lsn: u64::from_le_bytes(lsn),
        op,
    }))
}

fn write_rebuild_record(
    writer: &mut impl std::io::Write,
    entry: &RebuildEntry,
    value_len: usize,
) -> io::Result<()> {
    writer.write_all(&entry.id)?;
    writer.write_all(&entry.seq.to_le_bytes())?;
    writer.write_all(&entry.lsn.to_le_bytes())?;
    match &entry.op {
        RunOp::Put(value) => {
            writer.write_all(&[0])?;
            writer.write_all(value)?;
        }
        RunOp::Delete => {
            writer.write_all(&[1])?;
            let zeros = vec![0u8; value_len];
            writer.write_all(&zeros)?;
        }
    }
    Ok(())
}

/// Sort a chunk by physical scan order within each key and keep only the newest
/// frame per key. `seq` records that order independently of `lsn`, so an
/// unjournaled frame (`lsn == 0`) still wins when it was written later.
fn dedup_rebuild_chunk(entries: &mut Vec<RebuildEntry>) {
    entries.sort_unstable_by(|left, right| {
        left.id
            .cmp(&right.id)
            .then_with(|| left.seq.cmp(&right.seq))
    });
    let mut write = 0;
    for read in 1..entries.len() {
        if entries[write].id == entries[read].id {
            entries[write] = entries[read].clone();
        } else {
            write = write.saturating_add(1);
            if write != read {
                entries.swap(write, read);
            }
        }
    }
    if !entries.is_empty() {
        entries.truncate(write.saturating_add(1));
    }
}

fn write_rebuild_chunk(
    dest: &Path,
    number: u64,
    entries: &mut Vec<RebuildEntry>,
    value_len: usize,
) -> Result<PathBuf, StorageError> {
    dedup_rebuild_chunk(entries);
    let path = dest.join(format!("{REBUILD_TEMP_PREFIX}{number}.tmp"));
    let mut writer = std::io::BufWriter::new(fs::File::create(&path).map_err(StorageError::Io)?);
    for entry in entries.iter() {
        write_rebuild_record(&mut writer, entry, value_len).map_err(StorageError::Io)?;
    }
    writer.flush().map_err(StorageError::Io)?;
    drop(writer);
    entries.clear();
    Ok(path)
}

/// The spilled scan and the one run that replaces it.
struct RebuildPlan {
    boundary: u64,
    proof: PackDerivedProof,
    deleted: bool,
    chunk_paths: Vec<PathBuf>,
    chunk_entries: u64,
    entries: Vec<RebuildEntry>,
    value_len: usize,
}

impl RebuildPlan {
    fn expected(&self) -> u64 {
        if self.deleted {
            0
        } else if self.chunk_paths.is_empty() {
            self.entries.len() as u64
        } else {
            self.chunk_entries
        }
    }

    fn write_to(
        &self,
        run: &mut crate::index::sorted_run::SortedRunWriter,
    ) -> Result<(), RunStoreError> {
        if self.deleted {
            return Ok(());
        }
        if self.chunk_paths.is_empty() {
            for entry in &self.entries {
                push_rebuild_entry(run, entry)?;
            }
            return Ok(());
        }
        merge_rebuild_chunks(run, &self.chunk_paths, self.value_len)
    }
}

impl PackfileStorage {
    /// Rebuild a run store from the collection's authoritative pack frames
    /// under a hard memory ceiling.
    ///
    /// Frames are accumulated into a chunk with a fixed byte budget. A full
    /// chunk is sorted by `(id, physical scan order)`, deduplicated, and
    /// spilled; the final chunk either streams directly (one chunk) or feeds a
    /// k-way merge into one run. Skew affects chunk count, never peak memory.
    ///
    /// The run directory is replaced by publishing a new manifest: a crash
    /// leaves either the old manifest or the new one authoritative, and its
    /// temporary chunks are removed by the store's normal open cleanup.
    pub(crate) fn rebuild_run_store_from_packs(
        &self,
        collection_id: [u8; 16],
        value_len: u16,
        dest: &Path,
    ) -> Result<RunStore, StorageError> {
        self.rebuild_run_store_with_budget(collection_id, value_len, dest, REBUILD_CHUNK_BYTES)
    }

    pub(crate) fn rebuild_run_store_with_budget(
        &self,
        collection_id: [u8; 16],
        value_len: u16,
        dest: &Path,
        chunk_budget_bytes: usize,
    ) -> Result<RunStore, StorageError> {
        let plan = self.plan_rebuild(collection_id, value_len, dest, chunk_budget_bytes)?;
        let result = RunStore::replace_with_stream(
            dest,
            collection_id,
            value_len,
            plan.boundary,
            RunSource::pack_derived(plan.proof),
            plan.expected(),
            |run| plan.write_to(run),
        )
        .map_err(store_error);
        remove_rebuild_chunks(&plan.chunk_paths);
        result
    }

    /// Scan packs into a spill and describe the single run that replaces them.
    fn plan_rebuild(
        &self,
        collection_id: [u8; 16],
        value_len: u16,
        dest: &Path,
        chunk_budget_bytes: usize,
    ) -> Result<RebuildPlan, StorageError> {
        // The packs are the authority this rebuild reads, and only a
        // collection this handle opened without an index may be rebuilt from
        // them. `index.omitted` is the durable record that says so.
        if !self.omits_collection_index(&collection_id) {
            return Err(StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "collection {collection_id:?} is not opened as index-less; refusing to replace its runs from packs"
                ),
            )));
        }
        if !Self::persisted_omits_collection(&self.base_dir, &collection_id)
            .map_err(StorageError::Io)?
        {
            return Err(StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "index.omitted does not persist collection {collection_id:?}; refusing to rebuild its runs from packs"
                ),
            )));
        }
        // The proof lives outside the run files, so a damaged manifest cannot
        // authorize replacing runs the packs do not hold. Read it before
        // touching `dest`.
        let proof = self
            .pack_backing_entry(&collection_id)
            .map_err(StorageError::Io)?
            .ok_or_else(|| {
                StorageError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "no pack.backing proof for collection {collection_id:?}; refusing to rebuild its runs from packs"
                    ),
                ))
            })?;
        let value_len_usize = usize::from(value_len);
        // Use the pack position alone. `durable_coverage` is the smaller of
        // the packs and every attached run store, so a lagging run would make
        // valid pack frames look newer than the scan boundary and fail the
        // rebuild. Log reclamation still uses the combined minimum.
        let boundary = self.pack_durable_coverage();
        if proof.converted_through_lsn > boundary {
            return Err(StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "pack.backing proves collection {collection_id:?} only through LSN {}, but the packs cover {boundary}",
                    proof.converted_through_lsn
                ),
            )));
        }
        fs::create_dir_all(dest).map_err(StorageError::Io)?;

        if self.is_deleted_collection(&collection_id) {
            return Ok(RebuildPlan {
                boundary,
                proof,
                deleted: true,
                chunk_paths: Vec::new(),
                chunk_entries: 0,
                entries: Vec::new(),
                value_len: value_len_usize,
            });
        }

        let mut spill = RebuildSpill::new(dest, value_len_usize, chunk_budget_bytes);
        self.spill_rebuild_frames(&collection_id, value_len_usize, boundary, &mut spill)?;
        let (chunk_paths, chunk_entries, mut entries) = spill.finish()?;
        if chunk_paths.is_empty() {
            dedup_rebuild_chunk(&mut entries);
        }
        Ok(RebuildPlan {
            boundary,
            proof,
            deleted: false,
            chunk_paths,
            chunk_entries,
            entries,
            value_len: value_len_usize,
        })
    }

    /// Scan every live pack frame for `collection_id` into `spill`, in physical
    /// order. A frame newer than `boundary` fails the rebuild instead of
    /// publishing coverage the packs do not support.
    fn spill_rebuild_frames(
        &self,
        collection_id: &[u8; 16],
        value_len: usize,
        boundary: u64,
        spill: &mut RebuildSpill,
    ) -> Result<(), StorageError> {
        let floor = self.collection_generation_floor(collection_id);
        let verify = self.shards.checksum_policy().verifies_reads();
        let mut shards = self.shards.all_shards();
        shards.sort_by_key(|(slot, shard)| (shard.creation_seq, *slot));
        let mut seq = 0u64;
        for (_, shard) in shards {
            if !shard.is_current.load(Ordering::Acquire) {
                continue;
            }
            if floor.is_some_and(|floor| shard.creation_seq < floor) {
                continue;
            }
            let file = shard.open_data_file().map_err(StorageError::Io)?;
            let mut scanner =
                packfile::scan_packfile_iter_from_file(file, false).map_err(StorageError::Io)?;
            while let Some(entry) = scanner.next_with_removal() {
                let entry = entry.map_err(StorageError::Io)?;
                if entry.collection_id != *collection_id {
                    continue;
                }
                let record = self.read_at(&shard, entry.offset, verify)?;
                let lsn = record
                    .metadata
                    .as_ref()
                    .and_then(|metadata| metadata.last_write_lsn)
                    .unwrap_or(0);
                if lsn > boundary {
                    return Err(StorageError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "frame LSN {lsn} is above the pack scan boundary {boundary}; refusing to publish run coverage the packs cannot support"
                        ),
                    )));
                }
                let op = if entry.removed {
                    RunOp::Delete
                } else {
                    if record.data.len() != value_len {
                        return Err(store_error(RunStoreError::Run(
                            crate::index::sorted_run::SortedRunError::ValueLength {
                                expected: value_len,
                                actual: record.data.len(),
                            },
                        )));
                    }
                    RunOp::Put(record.data.to_vec())
                };
                seq = seq.saturating_add(1);
                spill.push(RebuildEntry {
                    id: entry.hash,
                    seq,
                    lsn,
                    op,
                })?;
            }
        }
        Ok(())
    }
}

/// Sorted, deduplicated chunks and the in-memory tail of one rebuild.
struct RebuildSpill {
    dest: PathBuf,
    value_len: usize,
    chunk_budget_bytes: usize,
    chunk_paths: Vec<PathBuf>,
    chunk_entries: u64,
    entries: Vec<RebuildEntry>,
    entries_bytes: usize,
    next_chunk: u64,
}

impl RebuildSpill {
    fn new(dest: &Path, value_len: usize, chunk_budget_bytes: usize) -> Self {
        Self {
            dest: dest.to_path_buf(),
            value_len,
            chunk_budget_bytes,
            chunk_paths: Vec::new(),
            chunk_entries: 0,
            entries: Vec::new(),
            entries_bytes: 0,
            next_chunk: 0,
        }
    }

    fn push(&mut self, entry: RebuildEntry) -> Result<(), StorageError> {
        self.entries_bytes = self.entries_bytes.saturating_add(entry.memory_bytes());
        self.entries.push(entry);
        if self.entries_bytes >= self.chunk_budget_bytes && !self.entries.is_empty() {
            self.flush_chunk()?;
        }
        Ok(())
    }

    fn flush_chunk(&mut self) -> Result<(), StorageError> {
        self.chunk_entries = self.chunk_entries.saturating_add(self.entries.len() as u64);
        self.chunk_paths.push(write_rebuild_chunk(
            &self.dest,
            self.next_chunk,
            &mut self.entries,
            self.value_len,
        )?);
        self.next_chunk = self.next_chunk.saturating_add(1);
        self.entries_bytes = 0;
        Ok(())
    }

    fn finish(mut self) -> Result<(Vec<PathBuf>, u64, Vec<RebuildEntry>), StorageError> {
        if self.chunk_paths.is_empty() {
            return Ok((self.chunk_paths, self.chunk_entries, self.entries));
        }
        if !self.entries.is_empty() {
            self.flush_chunk()?;
        }
        Ok((self.chunk_paths, self.chunk_entries, Vec::new()))
    }
}

fn merge_rebuild_chunks(
    run: &mut crate::index::sorted_run::SortedRunWriter,
    chunk_paths: &[PathBuf],
    value_len: usize,
) -> Result<(), RunStoreError> {
    let mut readers = chunk_paths
        .iter()
        .map(|path| {
            fs::File::open(path)
                .map(std::io::BufReader::new)
                .map_err(RunStoreError::Io)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut current: Vec<Option<RebuildEntry>> = vec![None; readers.len()];
    let mut heap = std::collections::BinaryHeap::new();
    for (index, reader) in readers.iter_mut().enumerate() {
        if let Some(entry) = read_rebuild_record(reader, value_len).map_err(RunStoreError::Io)? {
            heap.push(std::cmp::Reverse((entry.id, entry.seq, index)));
            current[index] = Some(entry);
        }
    }
    let mut pending: Option<RebuildEntry> = None;
    while let Some(std::cmp::Reverse((_, _, index))) = heap.pop() {
        let entry = current[index]
            .take()
            .expect("a heap key always names a loaded chunk entry");
        if let Some(next) =
            read_rebuild_record(&mut readers[index], value_len).map_err(RunStoreError::Io)?
        {
            heap.push(std::cmp::Reverse((next.id, next.seq, index)));
            current[index] = Some(next);
        }
        match &pending {
            Some(previous) if previous.id == entry.id => {
                pending = Some(entry);
            }
            Some(previous) => {
                push_rebuild_entry(run, previous)?;
                pending = Some(entry);
            }
            None => pending = Some(entry),
        }
    }
    if let Some(last) = pending {
        push_rebuild_entry(run, &last)?;
    }
    Ok(())
}

fn push_rebuild_entry(
    run: &mut crate::index::sorted_run::SortedRunWriter,
    entry: &RebuildEntry,
) -> Result<(), RunStoreError> {
    run.push(&crate::index::sorted_run::RunEntry {
        id: entry.id,
        record: RunRecord {
            lsn: entry.lsn,
            op: entry.op.clone(),
        },
    })
    .map_err(RunStoreError::from)
}

fn remove_rebuild_chunks(paths: &[PathBuf]) {
    for path in paths {
        let _ = fs::remove_file(path);
    }
}
