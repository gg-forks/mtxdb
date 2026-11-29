//! Root-level handle for a shared-WAL database.
//!
//! [`Database`] is the safe end-to-end entry point for the shared
//! durability fence: it opens a database root, acquires the single root writer
//! lock, opens the root's pool-tagged `wal.bin` as one
//! [`crate::journal::JournalCoordinator`], opens every named pool, attaches each to that one
//! coordinator, and replays recovered groups. It holds the root lock for its
//! whole lifetime, so exactly one writer process owns the database.
//!
//! If the root's WAL is missing, the fresh segment's LSN space is seeded above
//! every pool's `journal.lsn` so a pool's recorded coverage stays meaningful
//! and numbering can never restart beneath it; see `shared_wal_seed_lsn`.
//! Callers that need to drive a single pool directly can still use
//! [`crate::journal::SharedWalLock`] with
//! [`PackfileStorage::enable_shared_journal`](crate::PackfileStorage::enable_shared_journal).

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::RuntimeConfig;
use crate::journal::{
    CommitReceipt, Journal, JournalCoordinator, SharedWalLock, StagedLookup, TxnStage,
    TxnStageState,
};
use crate::layout::{DatabaseLayout, ShardType};
use crate::packfile::storage::{runs, OpenPath, PackfileStorage};
use crate::storage::{NodeId, StorageEngine, StorageError};

/// Write and verification policy for a single storage pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolPolicy {
    /// Whether new records written through this pool attempt zstd compression.
    pub compress: bool,
    /// How much CRC32 checksum verification this pool applies.
    pub checksum_policy: crate::packfile::ChecksumPolicy,
    /// Physical layout repack gives this pool's records. A topological
    /// policy writes each record after the records it depends on (events
    /// after their `prev_events`, state groups after their parents and HAMT
    /// root, HAMT nodes after their children); any other policy keeps id
    /// order. Logical ordering only: it never changes what is stored.
    pub ordering: crate::record_class::OrderingPolicy,
    /// Rotation threshold, in bytes, for this pool's active pack.
    ///
    /// `None` uses [`crate::shard::MAX_SHARD_BYTES`], the hard ceiling imposed
    /// by the 32-bit locator offset. A smaller threshold seals the active pack
    /// sooner, which is what produces per-pack index sidecars and lets a reader
    /// page locators instead of scanning one large pack. It changes only when
    /// rotation happens, never what a record means.
    pub max_shard_bytes: Option<u64>,
    /// When appended frames reach the pack file.
    ///
    /// The default [`crate::shard::AppendPolicy::Eager`] writes each frame as
    /// part of the mutation that produced it. [`crate::shard::AppendPolicy::Buffered`]
    /// accumulates frames per shard and writes them with one positioned write
    /// per flush, which is substantially faster for bulk load.
    ///
    /// Buffered changes the crash boundary: frames since the last flush live
    /// only in process memory. The shared WAL still makes a synced transaction
    /// recoverable, because `sync`/`sync_all` flush every shard before the WAL
    /// fsync, but an unsynced commit can be lost if this process exits. Opt in
    /// only for workloads whose own durability schedule already ends in a
    /// sync, such as a bulk import.
    pub append_policy: crate::shard::AppendPolicy,
    /// Keep one collection of this pool in sorted runs instead of packs.
    ///
    /// `None` (the default) writes every collection to packs. Setting it makes
    /// the pool authoritative from runs for that collection: open fails closed
    /// if the run store is missing over existing data, reads do not fall back
    /// to packs, and the shared log may only reclaim what the runs cover.
    pub run_collection: Option<crate::packfile::storage::RunCollectionConfig>,
}

impl Default for PoolPolicy {
    fn default() -> Self {
        Self {
            compress: true,
            checksum_policy: crate::packfile::ChecksumPolicy::Full,
            ordering: crate::record_class::OrderingPolicy::None,
            max_shard_bytes: None,
            append_policy: crate::shard::AppendPolicy::Eager,
            run_collection: None,
        }
    }
}

const POOL_COUNT: usize = ShardType::ALL.len();
type VersionedStagedRecords = (Vec<Option<crate::storage::NodeData>>, Vec<u64>, Vec<bool>);

/// Policies for every named pool in a database.
///
/// One slot per [`ShardType`], indexed by [`ShardType::index`], so adding a pool
/// adds a slot here without any other change. Start from the defaults and set
/// the pools that differ with [`Self::with`] or [`Self::for_shard_mut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolPolicies {
    policies: [PoolPolicy; POOL_COUNT],
}

impl PoolPolicies {
    /// Every pool set to `policy`.
    #[must_use]
    pub const fn uniform(policy: PoolPolicy) -> Self {
        Self {
            policies: [policy; POOL_COUNT],
        }
    }

    /// Return the policy associated with `shard`.
    #[must_use]
    pub fn for_shard(&self, shard: ShardType) -> &PoolPolicy {
        &self.policies[shard.index()]
    }

    /// Mutable access to the policy associated with `shard`.
    pub fn for_shard_mut(&mut self, shard: ShardType) -> &mut PoolPolicy {
        &mut self.policies[shard.index()]
    }

    /// These policies with `shard` set to `policy`.
    #[must_use]
    pub fn with(mut self, shard: ShardType, policy: PoolPolicy) -> Self {
        *self.for_shard_mut(shard) = policy;
        self
    }
}

/// A database root open for writing: every pool behind one write-ahead log,
/// with atomic cross-pool transactions and record-version compare-and-set.
///
/// Available in every build; no feature flag is needed to open or write a
/// database. Attaching *another process* to a live database as a read-committed
/// reader (`PackfileStorage::open_read_committed_shared`) needs the
/// `multi-reader` feature. Dropping the handle releases the root writer lock and
/// the pools it opened.
pub struct Database {
    layout: DatabaseLayout,
    coordinator: Arc<JournalCoordinator>,
    pools: [Arc<PackfileStorage>; POOL_COUNT],
    txn_stage_limit_bytes: usize,
    /// Published transactions whose materialization still needs to be
    /// completed. The queue owns the transaction stage, so dropping a caller's
    /// handle cannot orphan the visibility overlay.
    recovery_queue: parking_lot::Mutex<Vec<RecoveryItem>>,
    /// Serializes materialization across transaction handles and recovery
    /// workers. The stage's applied-bit check and mutation application must be
    /// one critical section.
    recovery_lifecycle: parking_lot::Mutex<()>,
    commit_phases: CommitPhases,
    /// Test-only pause between journal publication and materialization, so a
    /// test can run a sync while a group is still marked unmaterialized.
    #[cfg(test)]
    materialize_pause_hook: parking_lot::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only pause immediately after WAL publication, before the group
    /// waits for its materialization turn.
    #[cfg(test)]
    post_publish_hook: parking_lot::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only one-shot materialization fault used to leave a published
    /// stage queued for the next commit's recovery pass.
    #[cfg(test)]
    materialize_failure_hook: parking_lot::Mutex<Option<Arc<dyn Fn() -> bool + Send + Sync>>>,
    /// Held for the lifetime of the handle: one writer per database root.
    _lock: SharedWalLock,
}

/// Total time and call count for one commit phase.
#[derive(Default)]
struct PhaseTimer {
    nanos: AtomicU64,
    calls: AtomicU64,
}

impl PhaseTimer {
    fn add(&self, elapsed: Duration) {
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.nanos.fetch_add(nanos, Ordering::Relaxed);
        self.calls.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> PhaseTiming {
        PhaseTiming {
            total: Duration::from_nanos(self.nanos.load(Ordering::Relaxed)),
            calls: self.calls.load(Ordering::Relaxed),
        }
    }
}

#[derive(Default)]
struct CommitPhases {
    overlay: PhaseTimer,
    publish: PhaseTimer,
    register_wait: PhaseTimer,
    materialize_wait: PhaseTimer,
    materialize: PhaseTimer,
}

/// Accumulated time and call count of one commit phase.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PhaseTiming {
    /// Summed wall time across all calls.
    pub total: Duration,
    /// Number of times the phase ran.
    pub calls: u64,
}

/// Where transaction commits have spent their time since the database opened.
///
/// `*_wait` phases are time blocked acquiring the recovery lifecycle lock, so
/// a large value there is contention between commits, not work.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommitPhaseStats {
    /// Activating the read overlay on every pool.
    pub overlay: PhaseTiming,
    /// Appending the journal group (includes waiting for the journal lock).
    pub publish: PhaseTiming,
    /// Waiting for the recovery lifecycle lock before registering the stage.
    pub register_wait: PhaseTiming,
    /// Waiting for the recovery lifecycle lock before materializing.
    pub materialize_wait: PhaseTiming,
    /// Applying the staged writes to the pools.
    pub materialize: PhaseTiming,
}

struct RecoveryItem {
    receipt: CommitReceipt,
    stage: Arc<TxnStage>,
    overlay: TransactionOverlayGuard,
}

struct TransactionOverlayGuard {
    /// The pools whose overlay this guard holds: only those the transaction
    /// stages writes for.
    pools: Vec<Arc<PackfileStorage>>,
}

impl Drop for TransactionOverlayGuard {
    fn drop(&mut self) {
        for pool in &self.pools {
            pool.deactivate_transaction_overlay();
        }
    }
}

/// How a transaction reaches its database: borrowed for the common in-process
/// case, or owned so the transaction can outlive the caller's borrow (held
/// across an FFI boundary or moved between threads).
enum DatabaseRef<'a> {
    Borrowed(&'a Database),
    Owned(Arc<Database>),
}

impl std::ops::Deref for DatabaseRef<'_> {
    type Target = Database;

    fn deref(&self) -> &Database {
        match self {
            Self::Borrowed(database) => database,
            Self::Owned(database) => database,
        }
    }
}

/// Storage transaction whose mutations remain invisible to other readers until
/// commit. The transaction itself reads its own writes through [`Self::get`].
pub struct DatabaseTransaction<'a> {
    database: DatabaseRef<'a>,
    stage: Arc<TxnStage>,
    lifecycle: parking_lot::Mutex<()>,
}

impl DatabaseTransaction<'_> {
    /// Return the address identity of a pool used by this transaction.
    ///
    /// This is intended for adapters that also hold a direct engine reference
    /// and must ensure their transactional writes target that same engine.
    pub(crate) fn pool_identity(&self, pool: ShardType) -> usize {
        Arc::as_ptr(self.database.pool(pool)) as usize
    }

    /// Stage a record for `pool` without changing its live pack or index.
    ///
    /// # Errors
    /// Returns an error if the transaction's bounded staging budget is
    /// exhausted or it has already been committed/aborted.
    pub fn put(
        &self,
        pool: ShardType,
        collection_id: [u8; 16],
        node_id: [u8; 16],
        data: &crate::storage::NodeData,
    ) -> io::Result<()> {
        let _lifecycle = self.lifecycle.lock();
        if let Some(expected) = self.database.pool(pool).run_value_len(&collection_id) {
            if data.bytes.len() != usize::from(expected) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "run collection {collection_id:?} requires {expected}-byte values, got {}",
                        data.bytes.len()
                    ),
                ));
            }
        }
        self.stage
            .stage_put(pool, collection_id, node_id, data.bytes.to_vec())
    }

    /// Atomically increment signed 64-bit big-endian counters in this transaction.
    /// Missing or removed records are zero. Duplicate keys are applied in input
    /// order and the returned values correspond to each input delta.
    ///
    /// Each distinct key is read once. A record-version precondition is reused
    /// when already staged; otherwise the live record version is captured,
    /// including when the transaction has a blind staged put for the key.
    ///
    /// # Errors
    /// Returns [`StorageError::Corrupt`] for malformed counters or arithmetic
    /// overflow, and propagates storage or transaction-staging errors.
    pub fn increment_counters(
        &self,
        pool: ShardType,
        collection_id: [u8; 16],
        deltas: &[(NodeId, i64)],
    ) -> Result<Vec<i64>, StorageError> {
        let _lifecycle = self.lifecycle.lock();
        if deltas.is_empty() {
            return Ok(Vec::new());
        }

        let mut positions = std::collections::HashMap::with_capacity(deltas.len());
        let mut ids = Vec::new();
        for (id, _) in deltas {
            if !positions.contains_key(id) {
                positions.insert(*id, ids.len());
                ids.push(*id);
            }
        }

        // Read live values and versions even for staged keys: a blind put
        // still needs a live-version precondition before the counter write.
        let (live, versions) = self
            .database
            .pool(pool)
            .get_with_record_versions(&collection_id, &ids)?;
        let staged = self.stage.lookup_many(pool, &collection_id, &ids);

        let mut values = Vec::with_capacity(ids.len());
        let mut new_expectations = Vec::new();
        for (i, id) in ids.iter().enumerate() {
            let value = match &staged[i] {
                StagedLookup::Put(bytes) => Some(bytes.as_slice()),
                StagedLookup::Deleted => None,
                StagedLookup::Absent => live[i].as_ref().map(|v| v.bytes.as_ref()),
            };
            let value = match value {
                None | Some([]) => 0,
                Some(bytes) if bytes.len() == 8 => {
                    let mut encoded = [0u8; 8];
                    encoded.copy_from_slice(bytes);
                    i64::from_be_bytes(encoded)
                }
                Some(_) => {
                    return Err(StorageError::Corrupt(format!(
                        "counter {id:?} is not 8 bytes"
                    )))
                }
            };
            values.push(value);
            if !self.stage.has_record_expectation(pool, &collection_id, id) {
                new_expectations.push((*id, versions[i]));
            }
        }

        let mut results = Vec::with_capacity(deltas.len());
        for (id, delta) in deltas {
            let value = &mut values[positions[id]];
            *value = value
                .checked_add(*delta)
                .ok_or_else(|| StorageError::Corrupt("counter overflow".to_owned()))?;
            results.push(*value);
        }

        let writes: Vec<_> = ids
            .iter()
            .zip(&values)
            .map(|(id, value)| (*id, value.to_be_bytes().to_vec()))
            .collect();
        self.stage
            .stage_puts_with_record_expectations(pool, collection_id, &new_expectations, &writes)
            .map_err(StorageError::Io)?;
        Ok(results)
    }

    /// Stage removal of a collection.
    ///
    /// # Errors
    /// Returns an error if the transaction's staging budget is exhausted or
    /// it has already been committed/aborted.
    pub fn delete_collection(&self, pool: ShardType, collection_id: [u8; 16]) -> io::Result<()> {
        let _lifecycle = self.lifecycle.lock();
        self.stage.stage_delete_collection(pool, collection_id)
    }

    /// Stage removal of one record. An absent key is a no-op: its observed
    /// record version is still checked at commit, but it emits no WAL mutation
    /// and does not advance the collection version.
    ///
    /// # Errors
    /// Returns an error if the transaction is inactive, staging exceeds its
    /// configured limit, or the read needed to establish liveness fails.
    pub fn remove(
        &self,
        pool: ShardType,
        collection_id: [u8; 16],
        node_id: NodeId,
    ) -> io::Result<()> {
        self.remove_many(pool, collection_id, std::slice::from_ref(&node_id))
    }

    /// Stage removal of many records in one collection. Same semantics as
    /// [`Self::remove`] per key, but the liveness read, the staged-mutation
    /// scan and the budget accounting happen once for the whole batch instead
    /// of once per key, so a sweep removing N keys costs O(N) rather than
    /// O(N²). Duplicate keys are removed once.
    ///
    /// # Errors
    /// Returns an error if the transaction is inactive, staging exceeds its
    /// configured limit, or the read needed to establish liveness fails.
    /// Nothing is staged when the budget check fails.
    pub fn remove_many(
        &self,
        pool: ShardType,
        collection_id: [u8; 16],
        node_ids: &[NodeId],
    ) -> io::Result<()> {
        self.remove_many_inner(pool, collection_id, node_ids, None)
    }

    /// Stage removals for IDs obtained from a consistent metadata-only
    /// collection scan, guarded by the collection version sampled with that
    /// scan. Unlike [`Self::remove_many`], this does not fetch record payloads.
    /// The caller must not have staged other mutations for these IDs.
    ///
    /// # Errors
    /// Returns an error if the stage is inactive, its byte limit is exceeded,
    /// or the collection version precondition cannot be staged.
    pub(crate) fn remove_known_live_many(
        &self,
        pool: ShardType,
        collection_id: [u8; 16],
        node_ids: &[NodeId],
        expected_collection_version: u64,
    ) -> io::Result<()> {
        let _lifecycle = self.lifecycle.lock();
        if self.stage.state() != TxnStageState::Active {
            return Err(io::Error::other("transaction stage is not active"));
        }
        self.stage
            .stage_expectation(pool, collection_id, expected_collection_version)?;
        self.stage
            .stage_remove_records(pool, collection_id, node_ids)
    }

    /// Stage removals with versions observed alongside a transaction-view
    /// read. Synthetic version zero for a staged put is replaced by a live
    /// version read here, as staged writes have no published version.
    pub(crate) fn remove_many_with_record_versions(
        &self,
        pool: ShardType,
        collection_id: [u8; 16],
        node_ids: &[NodeId],
        observed_versions: &[u64],
    ) -> io::Result<()> {
        if node_ids.len() != observed_versions.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "record version count does not match removal key count",
            ));
        }
        self.remove_many_inner(pool, collection_id, node_ids, Some(observed_versions))
    }

    fn remove_many_inner(
        &self,
        pool: ShardType,
        collection_id: [u8; 16],
        node_ids: &[NodeId],
        observed_versions: Option<&[u64]>,
    ) -> io::Result<()> {
        let _lifecycle = self.lifecycle.lock();
        if self.stage.state() != TxnStageState::Active {
            return Err(io::Error::other("transaction stage is not active"));
        }
        let mut seen = std::collections::HashSet::with_capacity(node_ids.len());
        let unique: Vec<NodeId> = node_ids
            .iter()
            .copied()
            .filter(|node_id| seen.insert(*node_id))
            .collect();
        if unique.is_empty() {
            return Ok(());
        }

        // Keys this transaction already removed (or whose collection it
        // deleted) need no further work.
        let staged = self.stage.lookup_many(pool, &collection_id, &unique);
        // Keep only whether nothing is staged; a staged put's payload is not
        // needed here and would otherwise stay alive for the whole call.
        let pending: Vec<(NodeId, bool)> = unique
            .iter()
            .copied()
            .zip(staged)
            .filter(|(_, lookup)| !matches!(lookup, StagedLookup::Deleted))
            .map(|(node_id, lookup)| (node_id, matches!(lookup, StagedLookup::Absent)))
            .collect();
        if pending.is_empty() {
            return Ok(());
        }

        let observed_by_id: std::collections::HashMap<NodeId, u64> = observed_versions
            .map(|versions| {
                node_ids
                    .iter()
                    .copied()
                    .zip(versions.iter().copied())
                    .collect()
            })
            .unwrap_or_default();
        let pending_ids: Vec<NodeId> = pending.iter().map(|(node_id, _)| *node_id).collect();

        // Read the live values and their versions together. The version
        // preconditions close the race between this existence check and WAL
        // publication; a concurrent writer makes this transaction stale.
        let (live, versions) = self
            .database
            .pool(pool)
            .get_with_record_versions(&collection_id, &pending_ids)
            .map_err(|error| io::Error::other(error.to_string()))?;
        // Normalize any earlier staged put for these keys. A key that was
        // absent live becomes a genuine no-op after put-then-remove; a live
        // key gets the removal marker directly. The budget is checked before
        // anything changes, so a refused batch leaves the transaction as it was.
        let live_ids: Vec<NodeId> = pending_ids
            .iter()
            .zip(&live)
            .filter(|(_, value)| value.is_some())
            .map(|(node_id, _)| *node_id)
            .collect();
        let preconditions: Vec<(NodeId, u64)> = pending
            .iter()
            .zip(versions)
            .map(|((node_id, unstaged), live_version)| {
                let expected = match (observed_versions, unstaged) {
                    (Some(_), true) => observed_by_id.get(node_id).copied().unwrap_or(live_version),
                    _ => live_version,
                };
                (*node_id, expected)
            })
            .collect();
        self.stage
            .stage_removals_normalized(pool, collection_id, &preconditions, &live_ids)
    }

    /// Stage a collection-version precondition. [`Self::commit`] rejects the
    /// transaction with [`StorageError::StaleRead`] if the collection's logical
    /// version at publication differs from `expected`.
    ///
    /// The token is only a valid compare-and-swap safeguard when it is read
    /// together with the data it guards: a version read after the data can be
    /// newer than the data and let a stale update pass.
    ///
    /// # Errors
    /// Returns an error if the transaction has already been committed or
    /// aborted.
    pub fn expect_collection_version(
        &self,
        pool: ShardType,
        collection_id: [u8; 16],
        expected: u64,
    ) -> io::Result<()> {
        let _lifecycle = self.lifecycle.lock();
        self.database
            .pool(pool)
            .check_collection_healthy(&collection_id)
            .map_err(storage_error_to_io)?;
        self.stage.stage_expectation(pool, collection_id, expected)
    }

    /// Stage a per-record version precondition. [`Self::commit`] rejects the
    /// transaction with [`StorageError::StaleRead`] if the record's write token
    /// at publication differs from `expected`. `expected` is the token returned
    /// by [`Self::get_with_record_versions`] for the same record. For a
    /// run-backed collection that token is the effective write-check version
    /// (the remembered version, else the collection floor), not necessarily the
    /// record's last-write LSN.
    ///
    /// # Errors
    /// Returns an error if the transaction has already been committed or
    /// aborted.
    pub fn expect_record_version(
        &self,
        pool: ShardType,
        collection_id: [u8; 16],
        node_id: [u8; 16],
        expected: u64,
    ) -> io::Result<()> {
        let _lifecycle = self.lifecycle.lock();
        self.database
            .pool(pool)
            .check_collection_healthy(&collection_id)
            .map_err(storage_error_to_io)?;
        self.stage
            .stage_record_expectation(pool, collection_id, node_id, expected)
    }

    /// Read records through this transaction: its own staged writes first,
    /// then the live pool. Results are in the order of `node_ids`.
    ///
    /// The newest staged mutation for a record wins. A staged collection delete
    /// hides that collection's records, both staged and live, until a later
    /// staged put writes one back. Nothing here is visible to other readers.
    ///
    /// # Errors
    /// Returns an error if the live pool cannot be read.
    pub fn get(
        &self,
        pool: ShardType,
        collection_id: &[u8; 16],
        node_ids: &[NodeId],
    ) -> Result<Vec<Option<crate::storage::NodeData>>, StorageError> {
        // Resolve against the stage under the lifecycle lock, which is what
        // keeps that answer consistent with a concurrent commit or abort. The
        // live read below is only for records the stage says nothing about, so
        // it needs no lock and must not hold up a commit behind a large read.
        // Keep this transaction's stage fixed until the live records and
        // version token have been sampled; otherwise a concurrent commit on
        // this handle could make staged values pair with a post-commit token.
        let staged = {
            let _lifecycle = self.lifecycle.lock();
            self.stage.lookup_many(pool, collection_id, node_ids)
        };
        let mut results = Vec::with_capacity(node_ids.len());
        let mut live_slots = Vec::new();
        let mut live_ids = Vec::new();
        for (slot, (node_id, lookup)) in node_ids.iter().zip(staged).enumerate() {
            match lookup {
                StagedLookup::Put(payload) => results.push(Some(crate::storage::NodeData::new(
                    bytes::Bytes::from(payload),
                ))),
                StagedLookup::Deleted => results.push(None),
                StagedLookup::Absent => {
                    results.push(None);
                    live_slots.push(slot);
                    live_ids.push(*node_id);
                }
            }
        }
        if !live_ids.is_empty() {
            let live = self
                .database
                .pool(pool)
                .get_many(collection_id, &live_ids)?;
            for (slot, value) in live_slots.into_iter().zip(live) {
                results[slot] = value;
            }
        }
        Ok(results)
    }

    /// Read records through the transaction's own staged writes first, then the
    /// live store, returning the collection's logical version alongside them.
    ///
    /// The version is the live collection clock; this transaction's staged
    /// writes are uncommitted and do not advance it. Pass it to
    /// [`Self::expect_collection_version`] to make the commit conditional on
    /// the collection not having changed since this read.
    ///
    /// # Errors
    /// Returns an error if the live pool cannot be read.
    pub fn get_with_collection_version(
        &self,
        pool: ShardType,
        collection_id: &[u8; 16],
        node_ids: &[NodeId],
    ) -> Result<(Vec<Option<crate::storage::NodeData>>, u64), StorageError> {
        // Keep this handle's staged view fixed until the live versioned read
        // completes; otherwise this transaction could commit between stage
        // lookup and the live token sample.
        let _lifecycle = self.lifecycle.lock();
        let staged = self.stage.lookup_many(pool, collection_id, node_ids);
        let mut results = Vec::with_capacity(node_ids.len());
        let mut live_slots = Vec::new();
        let mut live_ids = Vec::new();
        for (slot, (node_id, lookup)) in node_ids.iter().zip(staged).enumerate() {
            match lookup {
                StagedLookup::Put(payload) => {
                    results.push(Some(crate::storage::NodeData::new(bytes::Bytes::from(
                        payload,
                    ))));
                }
                StagedLookup::Deleted => results.push(None),
                StagedLookup::Absent => {
                    results.push(None);
                    live_slots.push(slot);
                    live_ids.push(*node_id);
                }
            }
        }
        let (live, version) = self
            .database
            .pool(pool)
            .get_with_collection_version(collection_id, &live_ids)?;
        for (slot, value) in live_slots.into_iter().zip(live) {
            results[slot] = value;
        }
        Ok((results, version))
    }

    /// Read records through the transaction's own staged writes first, then
    /// the live store, returning each record's write LSN alongside them.
    ///
    /// Pass a token to [`Self::expect_record_version`] to make the commit
    /// conditional on that exact record not having changed since this read.
    /// This transaction's own staged writes are uncommitted and have no
    /// published version, so their token is `0`; read before staging writes
    /// when using the tokens as preconditions.
    ///
    /// # Errors
    /// Returns an error if the live pool cannot be read.
    pub fn get_with_record_versions(
        &self,
        pool: ShardType,
        collection_id: &[u8; 16],
        node_ids: &[NodeId],
    ) -> Result<(Vec<Option<crate::storage::NodeData>>, Vec<u64>), StorageError> {
        let (records, versions, _) =
            self.get_with_record_versions_and_staged(pool, collection_id, node_ids)?;
        Ok((records, versions))
    }

    /// As [`Self::get_with_record_versions`], also reporting which values came
    /// from this transaction's staged mutations rather than the live store.
    pub(crate) fn get_with_record_versions_and_staged(
        &self,
        pool: ShardType,
        collection_id: &[u8; 16],
        node_ids: &[NodeId],
    ) -> Result<VersionedStagedRecords, StorageError> {
        let _lifecycle = self.lifecycle.lock();
        let staged = self.stage.lookup_many(pool, collection_id, node_ids);
        let mut results = Vec::with_capacity(node_ids.len());
        let mut versions = vec![0u64; node_ids.len()];
        let mut is_staged = Vec::with_capacity(node_ids.len());
        let mut live_slots = Vec::new();
        let mut live_ids = Vec::new();
        for (slot, (node_id, lookup)) in node_ids.iter().zip(staged).enumerate() {
            match lookup {
                StagedLookup::Put(payload) => {
                    is_staged.push(true);
                    results.push(Some(crate::storage::NodeData::new(bytes::Bytes::from(
                        payload,
                    ))));
                }
                StagedLookup::Deleted => {
                    is_staged.push(true);
                    results.push(None);
                }
                StagedLookup::Absent => {
                    is_staged.push(false);
                    results.push(None);
                    live_slots.push(slot);
                    live_ids.push(*node_id);
                }
            }
        }
        if !live_ids.is_empty() {
            let (live, live_versions) = self
                .database
                .pool(pool)
                .get_with_record_versions(collection_id, &live_ids)?;
            for ((slot, value), version) in live_slots.into_iter().zip(live).zip(live_versions) {
                results[slot] = value;
                versions[slot] = version;
            }
        }
        Ok((results, versions, is_staged))
    }

    /// Read node payloads and the collection version without copying the
    /// payload bytes. The returned [`bytes::Bytes`] handles share the storage
    /// buffers owned by the underlying read; only the small result containers
    /// are newly allocated.
    ///
    /// # Errors
    ///
    /// Propagates storage errors from the versioned read.
    pub fn get_with_collection_version_bytes(
        &self,
        pool: ShardType,
        collection_id: &[u8; 16],
        node_ids: &[NodeId],
    ) -> Result<(Vec<Option<bytes::Bytes>>, u64), StorageError> {
        self.get_with_collection_version(pool, collection_id, node_ids)
            .map(|(records, version)| {
                (
                    records
                        .into_iter()
                        .map(|record| record.map(|data| data.bytes))
                        .collect(),
                    version,
                )
            })
    }

    /// Commit the transaction.
    ///
    /// # Errors
    /// Returns an error if validation or journal publication fails. If
    /// publication succeeds but materialization fails,
    /// returns [`StorageError::Internal`] with recovery guidance; the published
    /// transaction cannot be rolled back and recovery will retry it.
    pub fn commit(&self) -> Result<(), StorageError> {
        let _lifecycle = self.lifecycle.lock();
        if self.stage.state() == TxnStageState::Active && self.stage.is_empty() {
            return self.publish_empty_stage();
        }
        if matches!(
            self.stage.state(),
            TxnStageState::Published | TxnStageState::Discarded
        ) {
            return Ok(());
        }
        // Hold one lock from the recovery pass through this stage's
        // materialization. Releasing it between registration and applying the
        // stage would let a later commit recover this stage and mark it
        // finished while this thread is still between its state checks.
        let started = Instant::now();
        let _recovery_lifecycle = self.database.recovery_lifecycle.lock();
        self.database
            .commit_phases
            .register_wait
            .add(started.elapsed());
        // Drain older published work before allocating a newer journal
        // position. The lifecycle lock stays held through this stage's
        // materialization, so a later commit cannot publish while recovery is
        // incomplete. On a retry this also applies the stage itself if it is
        // still queued.
        if let Err(error) = self.database.recover_pending_transactions_locked() {
            return Err(self.published_apply_failure(&error));
        }
        if self.stage.state() == TxnStageState::Active {
            let started = Instant::now();
            let mut overlay = Some(
                self.database
                    .activate_transaction_overlay(self.stage.touched_pools())?,
            );
            self.database.commit_phases.overlay.add(started.elapsed());
            self.check_expectation_bindings(
                &self.stage.expectations(),
                &self.stage.record_expectations(),
            )?;
            let started = Instant::now();
            let published = self.database.publish_transaction(&self.stage);
            self.database.commit_phases.publish.add(started.elapsed());
            if let Err(error) = published {
                drop(overlay.take());
                return Err(stale_read_from_publish(error));
            }
            #[cfg(test)]
            if let Some(hook) = self.database.post_publish_hook.lock().clone() {
                hook();
            }
            let Some(receipt) = self.stage.published_receipt() else {
                // An empty transaction has no journal group to recover. The
                // stage is completed by publish() itself, so its overlay can
                // be released without entering the recovery queue.
                if self.stage.state() == TxnStageState::Published {
                    drop(overlay.take());
                    return Ok(());
                }
                drop(overlay.take());
                return Err(StorageError::Internal(
                    "published transaction has no journal receipt".to_owned(),
                ));
            };
            // Keep recovery from removing a duplicate queue entry between
            // registration and transferring ownership of this overlay.
            self.database.register_new_recovery_stage(
                Arc::clone(&self.stage),
                receipt,
                &mut overlay,
            )?;
        }
        self.materialize_published()?;
        Ok(())
    }

    /// Apply a published stage. The caller holds `recovery_lifecycle`, so the
    /// recovery queue cannot change between the state check and the apply.
    fn materialize_published(&self) -> Result<(), StorageError> {
        if matches!(
            self.stage.state(),
            TxnStageState::JournalPublished | TxnStageState::Materializing
        ) {
            self.database
                .commit_phases
                .materialize_wait
                .add(std::time::Duration::ZERO);
            match self.stage.state() {
                TxnStageState::JournalPublished => {
                    self.stage
                        .begin_materialization()
                        .map_err(StorageError::Io)?;
                }
                TxnStageState::Materializing => {
                    self.database
                        .ensure_recovery_stage_registered(&self.stage)?;
                }
                _ => return Ok(()),
            }
            #[cfg(test)]
            if let Some(hook) = self.database.materialize_pause_hook.lock().clone() {
                hook();
            }
            let started = Instant::now();
            let materialized = self.database.materialize_transaction(&self.stage);
            self.database
                .commit_phases
                .materialize
                .add(started.elapsed());
            materialized.map_err(|error| {
                self.database.note_materialization_failure(&error);
                self.published_apply_failure(&error)
            })?;
            self.stage.mark_published().map_err(StorageError::Io)?;
            self.database.finish_recovery_stage(&self.stage)?;
        }
        Ok(())
    }

    /// Describe an apply failure in terms of *this* stage's durability, which
    /// need not match whichever queued stage failed during recovery. A caller
    /// must not re-stage a published stage; recovery owns the remaining work.
    /// An unpublished stage has written nothing yet and remains active, so a
    /// later commit may still publish it.
    fn published_apply_failure(&self, error: &StorageError) -> StorageError {
        if self.stage.published_receipt().is_some() {
            StorageError::Internal(format!(
                "transaction is published but not yet materialized; do not rewrite it, \
                 recover_pending_transactions will finish it: {error}"
            ))
        } else {
            StorageError::Internal(format!(
                "transaction was not published; no changes were written: {error}"
            ))
        }
    }

    /// Publish a stage that carries only preconditions.
    fn publish_empty_stage(&self) -> Result<(), StorageError> {
        let expectations = self.stage.expectations();
        let record_expectations = self.stage.record_expectations();
        self.check_expectation_bindings(&expectations, &record_expectations)?;
        if !expectations.is_empty() || !record_expectations.is_empty() {
            self.database
                .coordinator
                .check_expectations(&expectations, &record_expectations)
                .map_err(stale_read_from_publish)?;
        }
        self.stage.mark_empty_published().map_err(StorageError::Io)
    }

    fn check_expectation_bindings(
        &self,
        expectations: &[crate::journal::CollectionExpectation],
        record_expectations: &[crate::journal::RecordExpectation],
    ) -> Result<(), StorageError> {
        for expectation in expectations {
            self.database
                .pool(expectation.pool)
                .check_collection_healthy(&expectation.collection_id)?;
        }
        for expectation in record_expectations {
            self.database
                .pool(expectation.pool)
                .check_collection_healthy(&expectation.collection_id)?;
        }
        Ok(())
    }

    /// Abort the transaction. Since staged mutations have not touched storage,
    /// abort is O(1) and leaves no revocation records behind.
    ///
    /// # Errors
    /// Returns [`StorageError::Internal`] if journal publication or
    /// materialization has already started. A published transaction cannot be
    /// rolled back through this API.
    pub fn abort(&self) -> Result<(), StorageError> {
        let _lifecycle = self.lifecycle.lock();
        if self.stage.state() != TxnStageState::Active {
            return Err(StorageError::Internal(
                "a published or materializing transaction cannot be aborted".to_owned(),
            ));
        }
        self.stage.discard();
        Ok(())
    }

    /// Current transaction lifecycle state.
    #[must_use]
    pub fn state(&self) -> TxnStageState {
        self.stage.state()
    }
}

impl Database {
    /// Open `root` for writing through one shared WAL using default pool policies.
    ///
    /// The root is initialized with the shared layout if it does not yet
    /// exist. This blocks with `WouldBlock` if another live process holds the
    /// root writer lock.
    ///
    /// # Errors
    /// Returns an error if the root lock is held, the shared segment cannot be
    /// opened, or any pool cannot be opened or attached.
    pub fn open(root: PathBuf) -> Result<Self, StorageError> {
        Self::open_with_config(root, RuntimeConfig::default())
    }

    /// Open `root` with explicit runtime settings.
    ///
    /// Callers that want environment defaults pass [`RuntimeConfig::from_env`]
    /// here. The config is validated before the root lock or WAL is touched, so
    /// an unsupported residency cannot modify on-disk state before failing.
    ///
    /// # Errors
    /// Returns an error for an invalid config, if the root lock is held, or if
    /// any pool cannot be opened or attached.
    pub fn open_with_config(root: PathBuf, config: RuntimeConfig) -> Result<Self, StorageError> {
        Self::open_with_policies_and_config(root, PoolPolicies::default(), config)
    }

    /// Open `root` for writing through one shared WAL with explicit per-pool policies.
    ///
    /// The root is initialized with the shared layout if it does not yet
    /// exist. This blocks with `WouldBlock` if another live process holds the
    /// root writer lock.
    ///
    /// Explicit policies are used as-is; environment defaults are not
    /// consulted. Use [`Self::open_with_config`] for environment-driven
    /// defaults.
    ///
    /// # Errors
    /// Returns an error if the root lock is held, the shared segment cannot be
    /// opened, or any pool cannot be opened or attached.
    pub fn open_with_policies(root: PathBuf, policies: PoolPolicies) -> Result<Self, StorageError> {
        Self::open_with_policies_and_config(root, policies, RuntimeConfig::default())
    }

    /// Open with explicit policies and runtime settings.
    ///
    /// # Errors
    /// Returns an error for an invalid config, if the root lock is held, or
    /// if any pool cannot be opened or attached.
    pub fn open_with_policies_and_config(
        root: PathBuf,
        policies: PoolPolicies,
        config: RuntimeConfig,
    ) -> Result<Self, StorageError> {
        config.validate_for_database()?;
        Self::open_with_policies_and_config_unchecked(root, policies, config)
    }

    #[cfg(test)]
    pub(crate) fn open_with_txn_stage_limit(
        root: PathBuf,
        limit_bytes: usize,
    ) -> Result<Self, StorageError> {
        let config = RuntimeConfig {
            txn_stage_limit_bytes: limit_bytes,
            ..RuntimeConfig::default()
        };
        Self::open_with_config(root, config)
    }

    fn open_with_policies_and_config_unchecked(
        root: PathBuf,
        policies: PoolPolicies,
        config: RuntimeConfig,
    ) -> Result<Self, StorageError> {
        let layout = DatabaseLayout::open(root)?;
        let wal_path = layout.shared_wal_path();
        let lock = SharedWalLock::acquire(layout.root())?;
        let seed_lsn = shared_wal_seed_lsn(&layout);
        let (journal, scan) = Journal::open_shared_with_base(&wal_path, seed_lsn)?;
        let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
        if let Some(bytes) = config.reclaim_trigger_bytes {
            coordinator.configure_reclaim_trigger_len(bytes)?;
        }
        coordinator.configure_replay_lease_cap(config.replay_lease_max_retained_bytes);

        // A readable WAL's newest retained group, or `None` when this open
        // created the segment. A lagging run may only catch up when the log
        // reaches the pack checkpoint.
        let wal_ceiling_lsn = (!scan.created).then(|| {
            scan.groups
                .last()
                .map_or(scan.base_lsn.saturating_sub(1), |group| group.last_lsn)
        });
        refuse_wal_below_pack_coverage(seed_lsn, wal_ceiling_lsn)?;
        let cache_budget = config
            .cache_bytes
            .map(|bytes| Arc::new(crate::cache::CacheBudget::new(bytes)));
        let mut pools = Vec::with_capacity(ShardType::ALL.len());
        for shard in ShardType::ALL {
            let dir = layout.pool_path(shard);
            let policy = policies.for_shard(shard);
            let mut omitted = std::collections::HashSet::new();
            if let Some(config) = policy.run_collection {
                omitted.insert(config.collection_id);
            }
            let store = PackfileStorage::open_shared_member(
                dir,
                config.cache_capacity,
                cache_budget.clone(),
                policy.max_shard_bytes,
                policy.compress,
                policy.checksum_policy,
                omitted,
            )?
            .with_append_policy(policy.append_policy);
            let pending_run = prepare_run_collection(
                &store,
                &coordinator,
                shard,
                policy,
                &layout,
                (!scan.created).then(|| {
                    coordinator
                        .reclaimed_history_through(shard)
                        .max(scan.base_lsn.saturating_sub(1))
                }),
                wal_ceiling_lsn,
            )?;
            store.set_stats_enabled(config.stats_enabled);
            store.set_point_random_mmap(config.point_random_mmap);
            store.set_point_random_mmap_index(config.ordered_index_point_random_mmap);
            // This process holds the exclusive WAL lock, so its in-memory
            // index is authoritative and a negative lookup is a true miss.
            // Left on, every miss after a sync (which moves the durable
            // fingerprint) rescans the whole collection and bumps its
            // generation, which in turn makes the next sync write a
            // whole-index snapshot: per-sync cost proportional to the store.
            store.set_refresh_on_miss(false);
            finish_open_pool(
                &store,
                &coordinator,
                shard,
                &layout,
                policy.run_collection,
                pending_run,
            )?;
            pools.push(Arc::new(store));
        }
        let pools: [Arc<PackfileStorage>; POOL_COUNT] = pools.try_into().map_err(|_| {
            StorageError::Internal(format!(
                "a shared database must open exactly {POOL_COUNT} pools"
            ))
        })?;

        // This process owns every pool, so it can make a lagging one checkpoint
        // when its silence has stalled WAL reclaim into the emergency zone. The
        // coordinator holds only weak references, so it does not keep the pools
        // alive.
        let weak_pools: Vec<std::sync::Weak<PackfileStorage>> =
            pools.iter().map(Arc::downgrade).collect();
        coordinator.set_blocker_remediation(move |pool| {
            let storage = weak_pools
                .get(pool.index())
                .and_then(std::sync::Weak::upgrade);
            if let Some(Err(error)) =
                storage.map(|storage| storage.force_index_checkpoint_detached())
            {
                eprintln!("warning: checkpointing {pool:?} to unblock WAL reclaim failed: {error}");
            }
        });

        Ok(Self {
            layout,
            coordinator,
            pools,
            txn_stage_limit_bytes: config.txn_stage_limit_bytes,
            recovery_queue: parking_lot::Mutex::new(Vec::new()),
            recovery_lifecycle: parking_lot::Mutex::new(()),
            commit_phases: CommitPhases::default(),
            #[cfg(test)]
            materialize_pause_hook: parking_lot::Mutex::new(None),
            #[cfg(test)]
            post_publish_hook: parking_lot::Mutex::new(None),
            #[cfg(test)]
            materialize_failure_hook: parking_lot::Mutex::new(None),
            _lock: lock,
        })
    }

    /// The validated database layout.
    #[must_use]
    pub fn layout(&self) -> &DatabaseLayout {
        &self.layout
    }

    /// Maximum charged payload one transaction may stage on this database.
    #[must_use]
    pub fn txn_stage_limit_bytes(&self) -> usize {
        self.txn_stage_limit_bytes
    }

    /// The one coordinator every pool publishes through.
    #[must_use]
    pub fn coordinator(&self) -> &Arc<JournalCoordinator> {
        &self.coordinator
    }

    /// The open store for `shard`.
    #[must_use]
    pub fn pool(&self, shard: ShardType) -> &Arc<PackfileStorage> {
        &self.pools[shard.index()]
    }

    /// The State store (`ShardType::State`).
    #[must_use]
    pub fn state(&self) -> &Arc<PackfileStorage> {
        self.pool(ShardType::State)
    }

    /// The Event DAG store (`ShardType::EventDag`).
    #[must_use]
    pub fn event_dag(&self) -> &Arc<PackfileStorage> {
        self.pool(ShardType::EventDag)
    }

    /// The server-info store (`ShardType::ServerInfo`).
    #[must_use]
    pub fn server_info(&self) -> &Arc<PackfileStorage> {
        self.pool(ShardType::ServerInfo)
    }

    /// Begin a storage transaction whose writes are invisible until commit.
    #[must_use]
    pub fn begin_transaction(&self) -> DatabaseTransaction<'_> {
        DatabaseTransaction {
            database: DatabaseRef::Borrowed(self),
            stage: Arc::new(TxnStage::with_limit(self.txn_stage_limit_bytes)),
            lifecycle: parking_lot::Mutex::new(()),
        }
    }

    /// Begin a transaction that owns a handle to this database, so it is not
    /// tied to a borrow and can be held across an FFI boundary or moved to
    /// another thread. It runs the same commit sequence as
    /// [`Self::begin_transaction`]: overlay activation, journal publication,
    /// recovery registration and materialization.
    #[must_use]
    pub fn begin_owned_transaction(self: &Arc<Self>) -> DatabaseTransaction<'static> {
        DatabaseTransaction {
            database: DatabaseRef::Owned(Arc::clone(self)),
            stage: Arc::new(TxnStage::with_limit(self.txn_stage_limit_bytes)),
            lifecycle: parking_lot::Mutex::new(()),
        }
    }

    /// Where transaction commits have spent their time so far.
    #[must_use]
    pub fn commit_phase_stats(&self) -> CommitPhaseStats {
        let phases = &self.commit_phases;
        CommitPhaseStats {
            overlay: phases.overlay.snapshot(),
            publish: phases.publish.snapshot(),
            register_wait: phases.register_wait.snapshot(),
            materialize_wait: phases.materialize_wait.snapshot(),
            materialize: phases.materialize.snapshot(),
        }
    }

    /// Activate the read overlay on each pool in `touched` (indexed like
    /// [`ShardType::ALL`]). A pool with no staged writes has nothing the
    /// overlay would need to show, so activating it would only rescan the
    /// journal for no reader.
    fn activate_transaction_overlay(
        &self,
        touched: [bool; ShardType::ALL.len()],
    ) -> Result<TransactionOverlayGuard, StorageError> {
        let wal_path = self.layout.shared_wal_path();
        let mut held: Vec<Arc<PackfileStorage>> = Vec::with_capacity(touched.len());
        for (index, pool) in ShardType::ALL.into_iter().enumerate() {
            if !touched.get(index).copied().unwrap_or(false) {
                continue;
            }
            let storage = Arc::clone(&self.pools[index]);
            if let Err(error) = storage.activate_transaction_overlay(&wal_path, pool) {
                for previous in &held {
                    previous.deactivate_transaction_overlay();
                }
                return Err(error);
            }
            held.push(storage);
        }
        Ok(TransactionOverlayGuard { pools: held })
    }

    fn register_new_recovery_stage(
        &self,
        stage: Arc<TxnStage>,
        receipt: CommitReceipt,
        overlay: &mut Option<TransactionOverlayGuard>,
    ) -> Result<(), StorageError> {
        if stage.published_receipt() != Some(receipt) {
            return Err(StorageError::Internal(
                "transaction recovery receipt does not match its stage".to_owned(),
            ));
        }
        let mut queue = self.recovery_queue.lock();
        if queue.iter().any(|candidate| {
            candidate.receipt.first_lsn == receipt.first_lsn
                && candidate.receipt.last_lsn == receipt.last_lsn
        }) {
            return Err(StorageError::Internal(
                "transaction recovery stage is already registered".to_owned(),
            ));
        }
        let overlay = overlay.take().ok_or_else(|| {
            StorageError::Internal("transaction overlay has already been transferred".to_owned())
        })?;
        queue.push(RecoveryItem {
            receipt,
            stage,
            overlay,
        });
        Ok(())
    }

    fn ensure_recovery_stage_registered(&self, stage: &TxnStage) -> Result<(), StorageError> {
        let Some(receipt) = stage.published_receipt() else {
            return Err(StorageError::Internal(
                "materializing transaction has no journal receipt".to_owned(),
            ));
        };
        if self.recovery_queue.lock().iter().any(|candidate| {
            candidate.receipt.first_lsn == receipt.first_lsn
                && candidate.receipt.last_lsn == receipt.last_lsn
        }) {
            Ok(())
        } else {
            Err(StorageError::Internal(
                "materializing transaction is not registered for recovery".to_owned(),
            ))
        }
    }

    fn finish_recovery_stage(&self, stage: &TxnStage) -> Result<(), StorageError> {
        let mut queue = self.recovery_queue.lock();
        if let Some(index) = queue
            .iter()
            .position(|candidate| std::ptr::eq(candidate.stage.as_ref(), stage))
        {
            let item = queue.swap_remove(index);
            // Its writes are all in the packs now, so pool coverage may pass it.
            let touched = item.stage.touched_pools();
            for (index, pool) in ShardType::ALL.into_iter().enumerate() {
                if touched[index] {
                    self.pool(pool).note_materialized_lsn(item.receipt.last_lsn);
                }
            }
            self.coordinator
                .transaction_materialized(item.receipt.first_lsn);
            drop(item.overlay);
            Ok(())
        } else {
            Err(StorageError::Internal(
                "published transaction is missing its recovery stage".to_owned(),
            ))
        }
    }

    /// Record a materialization failure that a retry cannot fix. A transient
    /// `WouldBlock` leaves the group queued for the existing retry path; any
    /// other error means this process's live index no longer matches the WAL,
    /// so later publications and versioned reads must fail until a reopen.
    fn note_materialization_failure(&self, error: &StorageError) {
        if !error.is_would_block() {
            self.coordinator
                .fail_apply(format!("transaction materialization failed: {error}"));
        }
    }

    fn materialize_transaction(&self, stage: &TxnStage) -> Result<(), StorageError> {
        #[cfg(test)]
        if self
            .materialize_failure_hook
            .lock()
            .clone()
            .is_some_and(|hook| hook())
        {
            return Err(StorageError::WouldBlock(
                "test injected a transient materialization failure".to_owned(),
            ));
        }
        // The published group's last LSN is stamped into each record it writes,
        // so a record's optimistic token survives reclaim of the group's WAL.
        let write_lsn = stage
            .published_receipt()
            .map_or(0, |receipt| receipt.last_lsn);
        let batches = stage.snapshot_mutations();
        for pool in ShardType::ALL {
            for (index, mutation) in batches[pool.index()].iter().enumerate() {
                if stage.mutation_applied(pool, index) {
                    continue;
                }
                self.pool(pool)
                    .apply_transaction_mutation(mutation, write_lsn)?;
                stage
                    .mark_mutation_applied(pool, index)
                    .map_err(StorageError::Io)?;
            }
        }
        Ok(())
    }

    /// Materialize published transactions retained by the database recovery
    /// queue. This is the explicit recovery/worker boundary; transaction
    /// destructors never perform storage I/O.
    ///
    /// # Errors
    /// Returns the first materialization error. The corresponding stage stays
    /// queued and its overlay remains active for a later retry.
    pub fn recover_pending_transactions(&self) -> Result<(), StorageError> {
        let _recovery_lifecycle = self.recovery_lifecycle.lock();
        self.recover_pending_transactions_locked()
    }

    /// Drain pending groups while `recovery_lifecycle` is held. New commits
    /// call this before publishing, so an older failed apply cannot be
    /// overtaken by a newer pack append.
    fn recover_pending_transactions_locked(&self) -> Result<(), StorageError> {
        let mut stages = self
            .recovery_queue
            .lock()
            .iter()
            .map(|item| (item.receipt, Arc::clone(&item.stage)))
            .collect::<Vec<_>>();
        stages.sort_unstable_by_key(|(receipt, _)| receipt.first_lsn);
        for (receipt, stage) in stages {
            debug_assert_eq!(
                stage.published_receipt(),
                Some(receipt),
                "recovery queue receipt must identify its stage"
            );
            if stage.state() == TxnStageState::JournalPublished {
                stage.begin_materialization().map_err(StorageError::Io)?;
            }
            if stage.state() != TxnStageState::Materializing {
                continue;
            }
            if let Err(error) = self.materialize_transaction(&stage) {
                self.note_materialization_failure(&error);
                return Err(error);
            }
            stage.mark_published().map_err(StorageError::Io)?;
            self.finish_recovery_stage(&stage)?;
        }
        Ok(())
    }

    /// Publish one transaction-owned mutation group through the shared WAL.
    ///
    /// All mutations staged for the four pools are appended as one tagged
    /// journal group. A later durability operation may fsync that group, but
    /// readers see either the complete group or none of it.
    ///
    /// # Errors
    /// Returns an error if staging is inactive, the coordinator is poisoned,
    /// or the journal group cannot be appended.
    pub(super) fn publish_transaction(&self, stage: &TxnStage) -> io::Result<()> {
        for expectation in stage.expectations() {
            self.pool(expectation.pool)
                .check_collection_healthy(&expectation.collection_id)
                .map_err(storage_error_to_io)?;
        }
        for expectation in stage.record_expectations() {
            self.pool(expectation.pool)
                .check_collection_healthy(&expectation.collection_id)
                .map_err(storage_error_to_io)?;
        }
        let batches = stage.snapshot_mutations();
        for shard in ShardType::ALL {
            for mutation in &batches[shard.index()] {
                if let crate::journal::Mutation::Put {
                    collection_id,
                    payload,
                    ..
                } = mutation
                {
                    if let Some(expected) = self.pool(shard).run_value_len(collection_id) {
                        if payload.len() != usize::from(expected) {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                format!(
                                    "run collection {collection_id:?} requires {expected}-byte values, got {}",
                                    payload.len()
                                ),
                            ));
                        }
                    }
                }
            }
        }
        for (shard, touched) in ShardType::ALL.into_iter().zip(stage.touched_pools()) {
            if touched {
                self.pool(shard).require_shared_journal()?;
            }
        }
        stage.publish([Some(self.coordinator.as_ref()); ShardType::ALL.len()])
    }
}

/// Replay recovered groups into the opened pool, then rebuild a derived run
/// collection from the packs if the pre-replay inspection required it.
/// Refuse an existing WAL segment whose newest LSN is below the coverage the
/// packs already hold. Allocating above it would reuse positions that packs
/// cover, so a later replay could discard a real mutation.
fn refuse_wal_below_pack_coverage(
    seed_lsn: u64,
    wal_ceiling_lsn: Option<u64>,
) -> Result<(), StorageError> {
    let required = seed_lsn.saturating_sub(1);
    if let Some(ceiling) = wal_ceiling_lsn.filter(|ceiling| *ceiling < required) {
        return Err(StorageError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "shared WAL ends at LSN {ceiling}, below the persisted pool coverage {required}; refusing to reuse an LSN already covered by packs"
            ),
        )));
    }
    Ok(())
}

fn finish_open_pool(
    store: &PackfileStorage,
    coordinator: &Arc<JournalCoordinator>,
    shard: ShardType,
    layout: &DatabaseLayout,
    configured_run: Option<crate::packfile::storage::RunCollectionConfig>,
    pending_run: Option<(crate::packfile::storage::RunCollectionConfig, Option<u64>)>,
) -> Result<(), StorageError> {
    store.enable_shared_journal(Arc::clone(coordinator), shard)?;
    store.replay_journal()?;
    let rebuild = pending_run.or_else(|| {
        configured_run.and_then(|run_config| {
            store
                .run_binding(&run_config.collection_id)
                .filter(|binding| binding.is_degraded())
                .and_then(|_| {
                    store
                        .detach_run_binding(&run_config.collection_id)
                        .map(|prior| (run_config, Some(prior)))
                })
        })
    });
    if let Some((run_config, prior_covered)) = rebuild {
        finish_run_rebuild(store, coordinator, shard, layout, run_config, prior_covered)?;
    } else if store
        .open_timings()
        .is_some_and(|t| t.path == OpenPath::FullScan)
        && !store.collection_summaries().is_empty()
    {
        if let Err(error) = store.sync_all() {
            eprintln!("warning: checkpointing {shard:?} after a full-scan open failed: {error}");
        }
    }
    Ok(())
}

/// Configure the pool's run collection and decide whether it can attach before
/// replay or must be rebuilt after the packs include every recovered group.
fn prepare_run_collection(
    store: &PackfileStorage,
    coordinator: &JournalCoordinator,
    shard: ShardType,
    policy: &PoolPolicy,
    layout: &DatabaseLayout,
    wal_floor_lsn: Option<u64>,
    wal_ceiling_lsn: Option<u64>,
) -> Result<Option<(crate::packfile::storage::RunCollectionConfig, Option<u64>)>, StorageError> {
    let Some(run_config) = policy.run_collection else {
        store.refuse_unconfigured_runs()?;
        return Ok(None);
    };
    store.configure_run_collection(run_config);
    store.validate_pack_backing_coverage(&run_config.collection_id)?;
    let pool_dir = layout.pool_path(shard);
    match runs::inspect_run_store(
        &pool_dir,
        run_config,
        store.pack_durable_coverage(),
        wal_floor_lsn,
        wal_ceiling_lsn,
    )? {
        runs::RunReadiness::Attach(binding) => {
            let floor = store.attach_run_binding(*binding);
            coordinator.raise_version_floor(shard, run_config.collection_id, floor);
            Ok(None)
        }
        runs::RunReadiness::Rebuild(prior_covered) => Ok(Some((run_config, prior_covered))),
    }
}

/// Materialize a run collection from the packs after replay and pack sync.
fn finish_run_rebuild(
    store: &PackfileStorage,
    coordinator: &JournalCoordinator,
    shard: ShardType,
    layout: &DatabaseLayout,
    config: crate::packfile::storage::RunCollectionConfig,
    prior_covered: Option<u64>,
) -> Result<(), StorageError> {
    // Packs must be durable through everything replay applied before a run
    // manifest may claim that coverage.
    store.sync_all()?;
    let pack_covered = store.pack_durable_coverage();
    if let Some(covered) = prior_covered {
        if covered > pack_covered {
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "run collection {:?} covers LSN {covered} but the packs cover only {pack_covered}; refusing a pack rollback",
                    config.collection_id
                ),
            )));
        }
    }
    let pool_dir = layout.pool_path(shard);
    let dir = runs::run_collection_dir(&pool_dir, config.collection_id);
    // `replace_with_stream` builds a higher-numbered run and publishes a new
    // manifest before old files become garbage. Keep a damaged or
    // missing-manifest directory intact until that replacement succeeds.
    let run = store.rebuild_run_store_from_packs(config.collection_id, config.value_len, &dir)?;
    let binding = runs::RunBinding::from_store(config.collection_id, run);
    let floor = store.attach_run_binding(binding);
    coordinator.raise_version_floor(shard, config.collection_id, floor);
    Ok(())
}

/// The base LSN a fresh shared WAL for `layout` must start above: one past the
/// highest per-pool `journal.lsn` recorded beside a pool's last checkpoint.
///
/// If the root's WAL is missing while a pool has recorded checkpoint coverage,
/// the segment that replaces it must begin above every one of those
/// watermarks, so each pool's coverage stays meaningful in the single shared
/// LSN space: a restarted writer can neither replay past a pool's coverage nor
/// reclaim beneath a fresh frame that only looks covered because numbering
/// restarted. Returns `1` for a root with no recorded coverage (a brand-new
/// database).
///
/// This is the seed `Journal::open_shared_with_base` consumes; it is kept
/// internal so a caller cannot create a shared segment with an arbitrary base
/// that disagrees with the pools' recorded coverage. Open a root through
/// [`Database::open`] instead.
///
pub(crate) fn shared_wal_seed_lsn(layout: &DatabaseLayout) -> u64 {
    let mut watermark = 0_u64;
    for shard in ShardType::ALL {
        let dir = layout.pool_path(shard);
        watermark = watermark.max(PackfileStorage::read_journal_lsn(&dir));
    }
    watermark.saturating_add(1)
}

/// Convert a publish-path error into a typed storage error, surfacing a
/// collection-version conflict as [`StorageError::StaleRead`].
fn stale_read_from_publish(error: std::io::Error) -> StorageError {
    if let Some(stale) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<crate::journal::StaleVersion>())
    {
        return StorageError::StaleRead {
            pool: stale.pool,
            collection_id: stale.collection_id,
            expected: stale.expected,
            actual: stale.actual,
        };
    }
    StorageError::Io(error)
}

fn storage_error_to_io(error: StorageError) -> io::Error {
    match error {
        StorageError::Io(error) => error,
        error => io::Error::other(error.to_string()),
    }
}

#[cfg(test)]
#[path = "test_database.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "test_removal.rs"]
mod removal_tests;
