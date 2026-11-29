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
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::RwLock;

use crate::index::run_store::{CompactionOutcome, RunStore, RunStoreError};
use crate::index::sorted_run::{RunOp, RunRecord};
use crate::journal::{JournalCoordinator, Mutation};
use crate::layout::ShardType;
use crate::storage::StorageError;

const RUNS_DIR: &str = "runs";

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
}

impl RunBinding {
    /// Open an existing run-backed collection without mutating its directory.
    /// This is for read-only workers sharing the writer's run files.
    ///
    /// # Errors
    /// Refuses a missing manifest or any run directory this pool configuration
    /// does not name; propagates validation and I/O errors.
    pub(crate) fn open_read_only(
        pool_dir: &Path,
        config: RunCollectionConfig,
    ) -> Result<Self, StorageError> {
        let name = directory_name(config.collection_id);
        let names = run_directories(pool_dir).map_err(StorageError::Io)?;
        if !names.iter().any(|entry| entry == &name) {
            return Err(refuse(format!(
                "pool {} has no run store for configured collection {name}",
                pool_dir.display()
            )));
        }
        if let Some(other) = names.iter().find(|entry| **entry != name) {
            return Err(refuse(format!(
                "pool {} has unconfigured run collection {other}",
                pool_dir.display()
            )));
        }
        let dir = pool_dir.join(RUNS_DIR).join(&name);
        let store = RunStore::open_read_only(&dir, config.collection_id, config.value_len)
            .map_err(store_error)?;
        let covered = store.coverage_lsn();
        Ok(Self {
            collection_id: config.collection_id,
            store: RwLock::new(store),
            covered: AtomicU64::new(covered),
        })
    }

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
        })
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
        self.store.read().get(id).map_err(store_error)
    }

    /// Many records from the runs, in request order.
    pub(crate) fn get_many(
        &self,
        ids: &[[u8; 16]],
    ) -> Result<Vec<Option<RunRecord>>, StorageError> {
        self.store.read().get_many(ids).map_err(store_error)
    }

    /// Refresh this read-only binding from the writer's newest manifest.
    pub(crate) fn reload_read_only(&self) -> Result<bool, StorageError> {
        let mut store = self.store.write();
        let changed = store.reload().map_err(store_error)?;
        if changed {
            self.covered.store(store.coverage_lsn(), Ordering::Release);
        }
        Ok(changed)
    }

    /// Every live record, flushed or not, from one view of the store. They are
    /// collected here so no scan holds the store lock while it is consumed.
    pub(crate) fn live_entries(&self) -> Result<Vec<LiveRecord>, StorageError> {
        self.store
            .read()
            .iter_live()
            .and_then(Iterator::collect)
            .map_err(store_error)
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
