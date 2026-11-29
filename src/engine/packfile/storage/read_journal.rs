//! Read-committed overlay over a journal segment. It serves two callers: a
//! `Database` transaction reading its own published-but-not-yet-materialized
//! writes (always available), and a separate OS process observing a live
//! writer's committed-but-not-yet-checkpointed data by scanning the segment
//! read-only. Only the API that attaches another process to a *shared* WAL
//! (`enable_read_journal_shared` / `open_read_committed_shared`) is gated behind
//! the `multi-reader` feature (see `Cargo.toml`); the overlay itself is not.

use std::collections::HashMap;
use std::fs::{self, File};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::journal::{Journal, Mutation as JournalMutation};
use crate::packfile::publish_signal::PublishSignal;
use crate::storage::{NodeData, NodeId, StorageError};

use super::{OpenTimings, PackId, PackfileStorage, ReloadMode};

/// How many bytes ending at the last consumed group the overlay remembers to
/// notice that the consumed prefix was rewritten.
const TAIL_WINDOW: u64 = crate::journal::CONSUMED_TAIL_LEN as u64;

/// A file's identity and change stamp: device, inode, length and change time.
/// Equal stamps on a quiet file mean nothing wrote to it in between, so the
/// consumed bytes need no re-read. The change time (ctime) is used because,
/// unlike the modification time, no caller can set it backwards.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    ctime_secs: i64,
    ctime_nanos: i64,
}

impl FileStamp {
    /// Whether two stamps name the same file, ignoring length and time.
    fn same_file(self, other: Self) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }

    /// Whether the last change is older than [`QUIET_AFTER`], so any later
    /// write gets a different change time, provided the filesystem's timestamp
    /// granularity is no coarser than [`QUIET_AFTER`]. A change inside that
    /// window could share a tick with a later write, so the stamp is not
    /// trusted yet.
    ///
    /// This reads the wall clock. A backwards step makes the age negative and
    /// the stamp counts as not quiet, which is the safe direction. A forward
    /// step could make a just-changed file look quiet; that would also need a
    /// same-tick rewrite to go unnoticed, so it is accepted rather than guarded.
    fn is_quiet(self) -> bool {
        let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
            return false;
        };
        let Ok(secs) = u64::try_from(self.ctime_secs) else {
            return false;
        };
        let changed = std::time::Duration::new(secs, u32::try_from(self.ctime_nanos).unwrap_or(0));
        now.checked_sub(changed)
            .is_some_and(|age| age > QUIET_AFTER)
    }
}

/// How long a file must have been unchanged before an equal [`FileStamp`] is
/// trusted to mean it was not rewritten in between.
///
/// This assumes the filesystem's change-time granularity is at most this long.
/// Two seconds covers the coarse cases (FAT-class mounts, NFS, FUSE), and the
/// fine ones (ext4, xfs, btrfs, tmpfs, NTFS) are far below it. The cost of
/// being generous is only that a read-mostly file takes this long after its
/// last write to reach the no-read fast path.
#[cfg(not(test))]
const QUIET_AFTER: std::time::Duration = std::time::Duration::from_secs(2);
// The shortened test window must not leak into a real build, and the window
// must stay above a one-second timestamp granularity.
#[cfg(not(test))]
const _: () = assert!(
    QUIET_AFTER.as_secs() >= 2,
    "the quiet window must stay above a one-second timestamp granularity"
);
/// Tests sleep past this window to reach the quiet fast path, and their files
/// live on filesystems with fine timestamps, so a short window keeps them fast
/// without changing what they check: an age above the window is quiet, below
/// it is not.
#[cfg(test)]
const QUIET_AFTER: std::time::Duration = std::time::Duration::from_millis(150);

/// The stamp of `meta`, when the platform exposes a reliable file identity.
/// Inode 0 is not a real identity (some filesystems report it for every file),
/// so it yields no stamp.
#[cfg(unix)]
fn file_stamp(meta: &fs::Metadata) -> Option<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    if meta.ino() == 0 {
        return None;
    }
    Some(FileStamp {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        ctime_secs: meta.ctime(),
        ctime_nanos: meta.ctime_nsec(),
    })
}

/// Without inode numbers and change times, the overlay compares the tail bytes
/// on every refresh instead of trusting a synthetic identity.
#[cfg(not(unix))]
fn file_stamp(_meta: &fs::Metadata) -> Option<FileStamp> {
    None
}

/// One committed value in the read-journal overlay: payload and its LSN.
type ReadJournalValue = (bytes::Bytes, u64);
/// Values for one collection, keyed by node ID.
type ReadJournalCollection = HashMap<[u8; 16], ReadJournalValue>;
/// Committed puts keyed `collection_id -> node_id`.
type ReadJournalPuts = HashMap<[u8; 16], ReadJournalCollection>;

/// Outcome of refreshing the overlay against the writer's segment.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadRefresh {
    /// The segment was scanned and applied; the overlay is current.
    Applied,
    /// The segment was reclaimed past the coverage this reader's index
    /// incorporated. The checkpoint-bound index must be reloaded before the
    /// overlay can be trusted again.
    NeedsReload,
}

/// In-memory overlay of committed journal groups, built by scanning a
/// writer's journal segment read-only. It is the read-committed source of
/// truth for [`PackfileStorage::get_read_committed`]: entries at or below
/// `observed_lsn` have a complete commit trailer, so they are committed even
/// though the writer may not have fsynced or advanced the durable index yet.
pub(super) struct ReadJournal {
    /// Pool whose tagged frames this overlay applies, or `None` for a per-pool
    /// (untagged, version-2) segment. A shared segment interleaves all pools'
    /// frames, so a pool's reader must apply only frames tagged for it.
    pool: Option<crate::layout::ShardType>,
    /// Segment file scanned for committed groups.
    path: PathBuf,
    /// The journal LSN covered by the durable index this reader actually
    /// loaded, fixed when the overlay was enabled.
    ///
    /// This is the *only* coverage entries may be filtered or pruned against.
    /// Reading a fresher `journal.lsn` from disk would prune a committed entry
    /// the reader's stale in-memory index does not yet contain, dropping the
    /// record from both places. It is deliberately not advanced by a live
    /// packfile rescan: only loading the corresponding checkpoint may advance
    /// the index/coverage pair.
    pub(super) covered: u64,
    /// Cross-process `(epoch, visible_lsn)` signal beside the segment. `None`
    /// for a writer's transaction overlay, for a store that never enabled one,
    /// or when the signal file is absent; every refresh then pays the stat.
    /// See [`PublishSignal`].
    publish_signal: Option<Arc<PublishSignal>>,
    /// Writer epoch and change revision sampled before the refresh that made
    /// the overlay current. A later sample equal to this pair proves no group
    /// was published, no reclaim replaced the segment, and no writer restart
    /// occurred since, so the stat can be skipped. Cleared whenever the overlay
    /// is reset, forcing a resync.
    last_epoch: Option<u64>,
    last_revision: Option<u64>,
    /// Raw file length at the last scan. Skips a rescan when unchanged, so an
    /// unchanged partial tail is not re-probed on every read.
    observed_len: u64,
    /// Absolute offset after the last complete group consumed. A partial tail
    /// is re-probed from here once more bytes land.
    observed_valid_len: u64,
    /// Highest applied LSN. Groups at or below this are already in the overlay.
    observed_lsn: u64,
    /// The last bytes consumed (up to [`TAIL_WINDOW`], ending at
    /// `observed_valid_len`), or `None` before any group was applied.
    ///
    /// File length cannot show that the bytes already consumed are still the
    /// ones on disk: after a writer restart that discarded a visible-but-
    /// undurable group and reissued its LSN, or after a reclaim followed by
    /// enough appends, the file can be the same length (or longer) while its
    /// content differs. Comparing this window against the bytes now ending at
    /// `observed_valid_len` catches that. It covers the most recently consumed
    /// records only: a rewrite that leaves the whole window byte-identical is
    /// not detected. The group trailer is not used because it is not a content
    /// fingerprint (see [`Journal::read_tail_ending_at`]).
    observed_tail: Option<Vec<u8>>,
    /// Descriptor the tail window is read through, opened when the window was
    /// recorded, so a refresh pays one positioned read instead of an open.
    tail_file: Option<File>,
    /// Stamp of the file when the tail window was recorded. The descriptor
    /// keeps pointing at an old inode after the writer renames a replacement
    /// into place (reclaim), so a path whose device or inode differs means the
    /// segment was replaced and the overlay must be rebuilt. An equal stamp on
    /// a file that was already quiet when recorded (`tail_quiet`) proves the
    /// consumed bytes were not rewritten, so the window is not re-read.
    tail_stamp: Option<FileStamp>,
    /// Whether the file was quiet, per [`FileStamp::is_quiet`], when
    /// `tail_stamp` was taken.
    tail_quiet: bool,
    /// Test-only count of window reads, to show the fingerprint skips them.
    #[cfg(test)]
    pub(super) tail_reads: u64,
    /// Test-only count of refreshes that reached `fs::metadata`, to show the
    /// publish-signal gate skips the stat when nothing was published.
    #[cfg(test)]
    pub(super) stat_checks: u64,
    /// Total segment bytes scanned across refreshes, counted into
    /// [`PackfileStorage::read_refresh_bytes`]. A retained overlay scans only
    /// what was appended.
    pub(super) scanned_bytes: u64,
    /// Test-only switch that makes every stamp absent, as on a platform without
    /// inode numbers, to exercise the no-identity path on unix.
    #[cfg(test)]
    pub(super) force_no_identity: bool,
    /// Test-only count of descriptors opened to record a tail. It does not
    /// count the fresh open a no-identity comparison makes (see
    /// `observed_tail_changed`), so `0` means "no descriptor is kept", not
    /// "the file is never opened".
    #[cfg(test)]
    pub(super) tail_opens: u64,
    /// Test-only count of overlay rebuilds forced by a changed tail.
    #[cfg(test)]
    pub(super) tail_resets: u64,
    /// Scratch buffer the window is read into, reused across refreshes.
    tail_scratch: Vec<u8>,
    /// Committed puts as `(payload, lsn)`, keyed `collection_id -> node_id`.
    pub(super) puts: ReadJournalPuts,
    /// Committed per-record removals, keyed `collection_id -> node_id`.
    pub(super) removes: HashMap<[u8; 16], HashMap<NodeId, u64>>,
    /// Highest committed delete LSN per collection. This is a persistent
    /// boundary: durable fallback stays suppressed for the collection until the
    /// checkpoint covers the delete, because the durable index may still hold
    /// pre-delete records. A later put does not clear it.
    pub(super) delete_lsn: HashMap<[u8; 16], u64>,
    /// Whether this is the writer's transaction overlay, which is parked when
    /// no transaction uses it, and not a read-only worker's overlay.
    pub(super) transaction: bool,
}

/// Marks the current thread as inside a read-committed fallback to the live
/// index for the guard's lifetime, restoring the previous value on drop.
struct FallbackReadGuard {
    previous: bool,
}

impl FallbackReadGuard {
    fn enter() -> Self {
        Self {
            previous: super::READ_COMMITTED_FALLBACK.with(|flag| flag.replace(true)),
        }
    }
}

impl Drop for FallbackReadGuard {
    fn drop(&mut self) {
        super::READ_COMMITTED_FALLBACK.with(|flag| flag.set(self.previous));
    }
}

impl ReadJournal {
    /// Whether this overlay has a mapped publish signal for refresh checks.
    pub(super) fn publish_signal_active(&self) -> bool {
        self.publish_signal.is_some()
    }

    /// The writer incarnation (publish-signal epoch) this overlay was built
    /// against, or `None` when no signal is mapped (a writer's in-process
    /// overlay, or a worker whose sidecar was unavailable). A restart installs
    /// a fresh epoch, so a change names a different writer incarnation.
    pub(super) fn publish_epoch(&self) -> Option<u64> {
        self.publish_token().map(|token| token.0)
    }

    /// The current writer incarnation and publication revision.
    pub(super) fn publish_token(&self) -> Option<(u64, u64)> {
        self.publish_signal.as_ref().map(|signal| signal.snapshot())
    }

    /// Create an unscanned overlay whose durable index covers LSNs through
    /// `covered`. `pool` filters shared-journal entries; `None` accepts all pools.
    pub(super) fn empty(
        path: PathBuf,
        covered: u64,
        pool: Option<crate::layout::ShardType>,
    ) -> Self {
        Self {
            pool,
            path,
            covered,
            publish_signal: None,
            last_epoch: None,
            last_revision: None,
            observed_len: 0,
            observed_valid_len: 0,
            observed_lsn: 0,
            observed_tail: None,
            tail_file: None,
            tail_stamp: None,
            tail_quiet: false,
            #[cfg(test)]
            tail_reads: 0,
            #[cfg(test)]
            stat_checks: 0,
            scanned_bytes: 0,
            #[cfg(test)]
            force_no_identity: false,
            #[cfg(test)]
            tail_opens: 0,
            #[cfg(test)]
            tail_resets: 0,
            tail_scratch: Vec::new(),
            puts: HashMap::new(),
            removes: HashMap::new(),
            delete_lsn: HashMap::new(),
            transaction: false,
        }
    }

    /// Drop all applied state so the next refresh rebuilds from the segment.
    pub(super) fn reset_overlay(&mut self) {
        self.puts.clear();
        self.removes.clear();
        self.delete_lsn.clear();
        self.observed_lsn = 0;
        self.observed_valid_len = 0;
        self.observed_tail = None;
        self.tail_file = None;
        self.tail_stamp = None;
        self.tail_quiet = false;
        // Zero the length too, so an equal-length segment after a reload still
        // forces a full rescan instead of short-circuiting on `len == observed_len`.
        self.observed_len = 0;
        // The generation described an overlay that no longer exists; the next
        // refresh must rescan rather than trust it.
        self.last_epoch = None;
        self.last_revision = None;
    }

    /// Discard overlay state the durable index this reader loaded now covers.
    ///
    /// Reclaim is best-effort, so a journal group can outlive the checkpoint
    /// that covers it. Without this, an old journal put or delete could shadow
    /// newer checkpointed state. The bound is [`Self::covered`] — the coverage
    /// of the loaded index, not a detached disk read — so an entry is only
    /// dropped once the fallback index is known to contain it.
    fn prune_covered(&mut self, covered: u64) {
        if covered == 0 {
            return;
        }
        self.puts.retain(|_, entries| {
            entries.retain(|_, (_, lsn)| *lsn > covered);
            !entries.is_empty()
        });
        self.removes.retain(|_, entries| {
            entries.retain(|_, lsn| *lsn > covered);
            !entries.is_empty()
        });
        self.delete_lsn.retain(|_, lsn| *lsn > covered);
    }

    /// Apply one journal mutation to the read overlay.
    fn apply_mutation(&mut self, mutation: &JournalMutation, lsn: u64) {
        match mutation {
            JournalMutation::Put {
                collection_id,
                node_id,
                payload,
            } => {
                self.puts
                    .entry(*collection_id)
                    .or_default()
                    .insert(*node_id, (bytes::Bytes::copy_from_slice(payload), lsn));
                if let Some(removes) = self.removes.get_mut(collection_id) {
                    removes.remove(node_id);
                    if removes.is_empty() {
                        self.removes.remove(collection_id);
                    }
                }
            }
            JournalMutation::RemoveRecord {
                collection_id,
                node_id,
            } => {
                if let Some(puts) = self.puts.get_mut(collection_id) {
                    puts.remove(node_id);
                    if puts.is_empty() {
                        self.puts.remove(collection_id);
                    }
                }
                self.removes
                    .entry(*collection_id)
                    .or_default()
                    .insert(*node_id, lsn);
            }
            JournalMutation::DeleteCollection { collection_id } => {
                self.puts.remove(collection_id);
                self.removes.remove(collection_id);
                self.delete_lsn
                    .entry(*collection_id)
                    .and_modify(|seen| *seen = (*seen).max(lsn))
                    .or_insert(lsn);
            }
        }
    }

    /// Whether the segment's base has advanced past the coverage this reader's
    /// index incorporated, so the prefix may hold frames this index lacks.
    ///
    /// The reclaimed prefix is already gone from disk, so its contents cannot
    /// be inferred from the surviving groups. A base jump is therefore treated
    /// as a possible gap unconditionally; whether it is a *real* gap for this
    /// pool is decided by the caller, which reloads the checkpoint-bound index
    /// and only accepts the jump once that index is known to be current (see
    /// [`PackfileStorage::refresh_read_journal`]). A `base_lsn` at or below
    /// `covered + 1` means nothing at or below `covered` was dropped.
    pub(super) fn reset_has_coverage_gap(&self, scan: &crate::journal::Scan) -> bool {
        scan.base_lsn > self.covered.saturating_add(1)
    }

    /// Whether the bytes that ended the consumed prefix are no longer the ones
    /// ending at `observed_valid_len` on disk. `stamp` is the segment path's
    /// stamp right now. A replaced file, or missing or unreadable bytes, count
    /// as changed: the consumed prefix is gone.
    fn observed_tail_changed(&mut self, stamp: Option<FileStamp>) -> bool {
        let Some(expected) = &self.observed_tail else {
            // Groups were applied but their tail could not be recorded (or the
            // recording was discarded), so nothing protects the overlay from a
            // rewritten prefix: rebuild it and try recording again.
            return self.observed_lsn > 0;
        };
        let mut unchanged_stamp = None;
        // With a real identity the descriptor held since recording still names
        // the file the overlay was built from. Without one (a platform that
        // reports no inode numbers) a replaced file cannot be told apart by
        // inode, so the path is opened afresh and what is there now is compared.
        let fresh;
        let file = match (stamp, self.tail_stamp) {
            (Some(now), Some(then)) => {
                if !now.same_file(then) {
                    return true;
                }
                // Nothing wrote to a file that was already quiet when the
                // window was recorded, so the consumed bytes are unchanged.
                if self.tail_quiet && now == then {
                    return false;
                }
                if now == then {
                    unchanged_stamp = Some(now);
                }
                let Some(held) = &self.tail_file else {
                    return true;
                };
                held
            }
            (None, None) => {
                let Ok(opened) = File::open(&self.path) else {
                    return true;
                };
                fresh = opened;
                &fresh
            }
            // An identity that appeared or vanished since recording means the
            // file is not the one the overlay was built from.
            _ => return true,
        };
        #[cfg(test)]
        {
            self.tail_reads = self.tail_reads.saturating_add(1);
        }
        match Journal::read_tail_ending_at(
            file,
            self.observed_valid_len,
            TAIL_WINDOW,
            &mut self.tail_scratch,
        ) {
            Ok(true) if &self.tail_scratch != expected => true,
            Ok(true) => {
                // The window matches and the stamp is unchanged. If the file
                // has by now been quiet longer than the timestamp granularity,
                // any later write is guaranteed a different change time, so
                // later refreshes can trust the stamp and skip this read. This
                // is what lets a file that was still warm when recorded reach
                // the fast path.
                if unchanged_stamp.is_some_and(FileStamp::is_quiet) {
                    self.tail_quiet = true;
                }
                false
            }
            Ok(false) | Err(_) => true,
        }
    }

    /// Remember the bytes that end the consumed prefix, and keep a descriptor
    /// for later refreshes to compare them through.
    ///
    /// The window is built from the bytes the scan actually consumed
    /// (`consumed`), appended to the window already remembered, never from a
    /// separate read of the file: a rewrite that lands after the scan can then
    /// never be folded into what is remembered, and a later comparison is
    /// always against what the overlay was built from. `scanned` is the
    /// segment path's stamp taken before the scan; a write after that stat
    /// changes the stamp, so the next refresh compares the window instead of
    /// trusting it.
    ///
    /// While the segment is still the same file the held descriptor is reused,
    /// so a refresh that only appended opens nothing. A new descriptor is
    /// opened only after a reset or a replaced file, and if it refers to a
    /// different file than `scanned` the segment was replaced mid-refresh and
    /// the recording is discarded. On any failure nothing is remembered, which
    /// [`Self::observed_tail_changed`] treats as untrusted, so the next refresh
    /// rescans from the start instead of trusting the prefix.
    fn record_observed_tail(&mut self, scanned: Option<FileStamp>, consumed: &[u8]) {
        let mut window = self.observed_tail.take().unwrap_or_default();
        // A stamp exists only where the platform reports a reliable file
        // identity, so a `Some` pair means the held descriptor can be trusted
        // to name the same file. With no identity there is no descriptor to
        // reuse and none is ever held.
        let reusable = match (scanned, self.tail_stamp) {
            (Some(now), Some(then)) => now.same_file(then),
            _ => false,
        };
        let held = if reusable {
            self.tail_file.take()
        } else {
            None
        };
        self.tail_file = None;
        self.tail_stamp = None;
        self.tail_quiet = false;
        if self.observed_valid_len == 0 {
            return;
        }
        window.extend_from_slice(consumed);
        if window.len() > crate::journal::CONSUMED_TAIL_LEN {
            let excess = window
                .len()
                .saturating_sub(crate::journal::CONSUMED_TAIL_LEN);
            window.drain(..excess);
        }
        // The remembered bytes must be exactly the window a later comparison
        // reads. If they are not (nothing consumed to build them from), leave
        // the overlay untrusted so it rebuilds.
        let expected_len = crate::journal::consumed_tail_len(self.observed_valid_len);
        // A segment with no group bytes yet (header only) has no window to
        // protect and none to compare, so nothing is recorded.
        if expected_len == 0 || window.len() != expected_len {
            return;
        }
        // Without an identity no descriptor is kept: later comparisons open the
        // path afresh (see `observed_tail_changed`).
        let file = if scanned.is_none() {
            None
        } else if let Some(file) = held {
            Some(file)
        } else {
            #[cfg(test)]
            {
                self.tail_opens = self.tail_opens.saturating_add(1);
            }
            let Ok(file) = File::open(&self.path) else {
                return;
            };
            let opened = file.metadata().ok().and_then(|meta| file_stamp(&meta));
            if let (Some(scanned), Some(opened)) = (scanned, opened) {
                if !scanned.same_file(opened) {
                    return;
                }
            }
            Some(file)
        };
        self.observed_tail = Some(window);
        self.tail_file = file;
        self.tail_quiet = scanned.is_some_and(FileStamp::is_quiet);
        self.tail_stamp = scanned;
    }

    /// Apply every committed group above `observed_lsn` to the overlay.
    ///
    /// A missing segment is treated as empty only before this reader has seen
    /// any journal bytes; if an observed segment disappears, the caller must
    /// reload the checkpoint. A segment that shrank since the last scan was
    /// reclaimed, so the overlay is rebuilt from scratch. Never repairs or
    /// creates the file, matching a read-only worker's constraints.
    ///
    /// `accept_reclaimed_prefix` is set by the caller once it has reloaded the
    /// checkpoint-bound index to the writer's latest durable coverage for this
    /// pool. On a shared segment a base jump beyond that coverage can only be
    /// other pools' reclaimed frames, which this pool does not need, so the
    /// jump is accepted instead of forcing another reload, provided the
    /// writer's durable LSN has not advanced past that coverage during scan.
    ///
    /// Returns [`ReadRefresh::NeedsReload`] when a reset reveals the writer
    /// reclaimed past this reader's incorporated coverage; the caller must
    /// reload the checkpoint-bound index and rebind `covered` before retrying.
    fn refresh(&mut self, accept_reclaimed_prefix: bool) -> Result<ReadRefresh, StorageError> {
        self.refresh_checked(accept_reclaimed_prefix, || true)
    }

    /// Refresh as in [`Self::refresh`], checking `still_covered` before accepting
    /// a reclaimed prefix beyond this reader's coverage. An incremental-scan
    /// error triggers a full scan; metadata and full-scan errors propagate.
    fn refresh_checked(
        &mut self,
        accept_reclaimed_prefix: bool,
        still_covered: impl FnOnce() -> bool,
    ) -> Result<ReadRefresh, StorageError> {
        // Coverage is fixed to the index this reader loaded. Reading
        // `journal.lsn` fresh would prune entries the reader's stale index has
        // not incorporated yet, dropping records from both sources.
        let covered = self.covered;
        #[cfg(test)]
        {
            self.stat_checks = self.stat_checks.saturating_add(1);
        }
        let (len, stamp) = match fs::metadata(&self.path) {
            Ok(meta) => (meta.len(), file_stamp(&meta)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if self.observed_len != 0 || self.observed_lsn > covered {
                    return Ok(ReadRefresh::NeedsReload);
                }
                (0, None)
            }
            Err(error) => return Err(StorageError::Io(error)),
        };
        #[cfg(test)]
        let stamp = if self.force_no_identity { None } else { stamp };
        // Length alone cannot show that the consumed prefix is unchanged, so
        // check the bytes that ended it first. On a change, drop everything and
        // rebuild: a full rescan is gap-checked like any other reset below.
        if self.observed_tail_changed(stamp) {
            #[cfg(test)]
            {
                self.tail_resets = self.tail_resets.saturating_add(1);
            }
            self.reset_overlay();
        }
        if len != self.observed_len {
            let mut reset = false;
            if len < self.observed_len {
                // The segment was reclaimed/rotated; re-derive from the start.
                self.reset_overlay();
                reset = true;
            }
            let full_scan = self.observed_valid_len == 0;
            let mut scan_from = if full_scan {
                0
            } else {
                self.observed_valid_len
            };
            let scan = if full_scan {
                Journal::scan_read_only(&self.path).map_err(StorageError::Io)?
            } else {
                // Read only the tail past the last complete group. A failure
                // here means the segment was replaced under us (or a rotation
                // changed its base), so fall back to a full rescan.
                if let Ok(scan) = Journal::scan_read_only_from(
                    &self.path,
                    self.observed_valid_len,
                    self.observed_lsn.saturating_add(1),
                ) {
                    scan
                } else {
                    self.reset_overlay();
                    reset = true;
                    scan_from = 0;
                    Journal::scan_read_only(&self.path).map_err(StorageError::Io)?
                }
            };
            // A full rescan has no continuity with the previous overlay, so it
            // must be gap-checked too — not only an explicit shrink. Without
            // this, a reload that rebinds `covered` below the segment base
            // would silently serve a hole.
            if (reset || full_scan)
                && self.reset_has_coverage_gap(&scan)
                && (!accept_reclaimed_prefix || !still_covered())
            {
                return Ok(ReadRefresh::NeedsReload);
            }
            for group in &scan.groups {
                for entry in &group.entries {
                    if entry.lsn <= self.observed_lsn || entry.lsn <= covered {
                        continue;
                    }
                    // A shared segment interleaves all pools' frames; apply
                    // only this pool's. `None` pool is a per-pool segment,
                    // whose frames are all this store's.
                    if self.pool.is_some_and(|pool| entry.pool != pool) {
                        continue;
                    }
                    self.apply_mutation(&entry.mutation, group.last_lsn);
                }
                self.observed_lsn = self.observed_lsn.max(group.last_lsn);
            }
            // Resume from the last complete group, not the raw file length, so
            // a partial tail is re-probed once its trailer lands.
            self.scanned_bytes = self
                .scanned_bytes
                .saturating_add(scan.valid_len.saturating_sub(scan_from));
            self.observed_valid_len = scan.valid_len;
            self.observed_len = len;
            self.record_observed_tail(stamp, &scan.consumed_tail);
        }
        // The checkpoint can advance without the segment changing (reclaim is
        // best-effort), so prune overlay state it now covers.
        self.prune_covered(covered);
        Ok(ReadRefresh::Applied)
    }
}

impl PackfileStorage {
    /// Refresh the worker overlay unless its publish generation is unchanged.
    /// Returns `NeedsReload` for a coverage gap and propagates refresh errors.
    fn refresh_worker_overlay(
        &self,
        overlay: &mut ReadJournal,
    ) -> Result<ReadRefresh, StorageError> {
        // Sample the writer's publish revision before scanning. If it equals
        // the pair recorded by the refresh that made this overlay current, no
        // group was published, no reclaim replaced the segment, and no writer
        // restart occurred since, so the overlay is still current and the stat
        // plus scan can be skipped entirely. The snapshot is taken *before* the
        // scan and only recorded when the epoch is unchanged after it, so an
        // event racing the scan is never folded into the revision it records.
        let snapshot = overlay
            .publish_signal
            .as_ref()
            .map(|signal| signal.snapshot());
        if let Some((epoch, revision)) = snapshot {
            if overlay.last_epoch == Some(epoch) && overlay.last_revision == Some(revision) {
                return Ok(ReadRefresh::Applied);
            }
            // Reclaim can replace the segment while retaining exactly the
            // same length (including an empty segment). The normal refresh
            // detects a gap while scanning a changed-length file, but that
            // path is skipped for an equal-length rewrite. The publish signal
            // tells us when to inspect the small header; if its base advanced
            // beyond this reader's durable coverage, reload the durable index
            // before trusting the now-shorter journal history.
            if overlay.observed_len != 0
                && Journal::read_base_lsn_read_only(&overlay.path)?
                    > overlay.covered.saturating_add(1)
            {
                return Ok(ReadRefresh::NeedsReload);
            }
        }
        let before = overlay.scanned_bytes;
        let result = overlay.refresh(false);
        self.read_refresh_bytes.fetch_add(
            overlay.scanned_bytes.saturating_sub(before),
            Ordering::Relaxed,
        );
        if matches!(result, Ok(ReadRefresh::Applied)) {
            if let Some((epoch, revision)) = snapshot {
                let stable = overlay
                    .publish_signal
                    .as_ref()
                    .is_some_and(|signal| signal.snapshot().0 == epoch);
                if stable {
                    overlay.last_epoch = Some(epoch);
                    overlay.last_revision = Some(revision);
                }
            }
        }
        result
    }

    /// Reload the durable index from the current on-disk checkpoint and rebind
    /// [`Self::read_covered_lsn`] to it.
    ///
    /// Returns `false` when no checkpoint matching the current packs is on
    /// disk, so the caller can fail closed instead of serving a stale index.
    /// Coverage is captured before the checkpoint is read, so the new bound can
    /// never be newer than the index loaded below.
    pub(super) fn reload_index_from_checkpoint(&self) -> bool {
        // A writer may have created new packs since this handle opened, and the
        // checkpoint it wrote names that new pack set. Rediscover before
        // building the fingerprint, or the reload can never match.
        if self.shards.discover_shards().is_err() {
            self.read_reload_failures.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        // Rebuild the fingerprint from files that still exist. This worker's
        // shard table can retain open handles to packs the writer retired and
        // unlinked during repack; including their cached lengths makes every
        // checkpoint fingerprint mismatch forever. New/grown live packs are
        // included at their current lengths, and the checkpoint delta log
        // validates the suffix from the checkpoint's original fingerprint.
        let mut open_shards: Vec<(u16, PackId, PathBuf, u64)> = Vec::new();
        for (id, shard) in self.shards.all_shards() {
            match fs::metadata(&shard.path) {
                Ok(metadata) => {
                    open_shards.push((id, shard.pack_id, shard.path.clone(), metadata.len()));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    self.read_reload_failures.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
            }
        }
        let deleted_collections = self.deleted_collections.lock().clone();
        let mut timings = OpenTimings::default();
        let Some((scan_out, collection_order, _delta_state, checkpoint_covered)) =
            Self::checkpoint_scan_out(
                &self.base_dir,
                self.cache_capacity,
                self.cache_budget.as_ref(),
                &self.shards,
                &open_shards,
                &deleted_collections,
                false,
                ReloadMode::JournalBound,
                self.index_config,
                &mut timings,
            )
        else {
            self.read_reload_failures.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let bindings: Vec<_> = self.run_bindings.read().values().cloned().collect();
        for binding in &bindings {
            if binding.reload_read_only().is_err() {
                self.read_reload_failures.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        }
        let read_covered = self
            .run_coverage_limit()
            .map_or(checkpoint_covered, |run_covered| {
                checkpoint_covered.min(run_covered)
            });
        {
            let mut tables = self.index_tables.write();
            tables.collections = scan_out.collections;
            tables.collection_order = collection_order;
            tables.shard_collections = scan_out.shard_collections;
            tables.collection_shards = scan_out.collection_shards;
        }
        // Bind coverage to the checkpoint actually loaded, not to a
        // separately-read `journal.lsn` that a concurrent checkpoint may
        // already have advanced past this index.
        self.read_covered_lsn.store(read_covered, Ordering::Release);
        // The checkpoint reload replaced this handle's index with the
        // checkpoint image, so its materialized watermark must advance with
        // the coverage. Otherwise read snapshots clamp the freshly reloaded
        // index back to the worker's open-time LSN.
        self.materialized_lsn
            .fetch_max(checkpoint_covered, Ordering::Release);
        self.read_reloads.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Refresh the read-committed overlay, reloading the checkpoint-bound index
    /// when the writer reclaimed past this reader's incorporated coverage.
    ///
    /// A reclaim that outruns the reader's index is the one case the overlay
    /// cannot resolve from the segment alone; reloading the checkpoint advances
    /// the index/coverage pair together, after which the retry is consistent.
    /// Without a usable checkpoint the read fails closed.
    ///
    /// On success the held overlay guard is returned so the caller can read the
    /// applied overlay without releasing and reacquiring the mutex, which could
    /// otherwise expose an empty or partially rebuilt overlay to another reader.
    /// Sleep for a refresh backoff and account for it, so a slow read can be
    /// attributed to retry sleeps rather than decoding or lock waits.
    fn note_refresh_sleep(&self, delay_ms: u64) {
        let started = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        self.read_refresh_sleeps.fetch_add(1, Ordering::Relaxed);
        self.read_refresh_sleep_micros.fetch_add(
            u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    pub(super) fn refresh_read_journal(
        &self,
    ) -> Result<parking_lot::ArcMutexGuard<parking_lot::RawMutex, Option<ReadJournal>>, StorageError>
    {
        const RELOAD_ATTEMPTS: usize = 8;
        const MAX_BACKOFF_MS: u64 = 64;
        self.read_refreshes.fetch_add(1, Ordering::Relaxed);
        // Capture coverage once, before the first attempt. Comparing the final
        // value against a per-iteration snapshot would only detect coverage that
        // advanced on the *last* attempt, misreporting a moving checkpoint as a
        // genuine gap. Reloads only ever advance `read_covered_lsn`, so a strict
        // increase across the whole loop is exactly the retryable signal.
        let coverage_before_attempts = self.read_covered_lsn.load(Ordering::Acquire);
        // A failed reload attempt makes the outcome retryable even if coverage
        // never advanced: a concurrent writer may simply not have written the
        // checkpoint yet, so the same gap can resolve on a later read.
        // Deliberately sticky: any failed reload makes the whole refresh
        // retryable, even if a later attempt's reload succeeds.
        let mut reload_failed = false;
        for attempt in 0..RELOAD_ATTEMPTS {
            // `lock_arc` hands back a guard that owns a clone of the overlay
            // mutex's `Arc`, so a caller can hold it past this borrow (a
            // `ReadSnapshot` pins the overlay across several reads).
            let lock_started = self
                .stats_enabled
                .load(Ordering::Relaxed)
                .then(std::time::Instant::now);
            let mut guard = self.read_journal.lock_arc();
            if let Some(started) = lock_started {
                self.operation_timings
                    .read_journal_lock_wait
                    .observe(started.elapsed());
            }
            let Some(overlay) = guard.as_mut() else {
                return Ok(guard);
            };
            if self.refresh_worker_overlay(overlay)? == ReadRefresh::Applied {
                return Ok(guard);
            }
            if !self.reload_index_from_checkpoint() {
                reload_failed = true;
                drop(guard);
                let delay_ms = 1_u64
                    .checked_shl(u32::try_from(attempt).unwrap_or(u32::MAX))
                    .unwrap_or(MAX_BACKOFF_MS)
                    .min(MAX_BACKOFF_MS);
                self.note_refresh_sleep(delay_ms);
                continue;
            }
            overlay.covered = self.read_covered_lsn.load(Ordering::Acquire);
            overlay.reset_overlay();
            // The reload bound this overlay to the newest checkpoint it could
            // load. On a shared segment a base jump beyond that checkpoint is
            // made up of other pools' reclaimed frames, which this pool never
            // needs, so accept it once the loaded checkpoint is at least this
            // pool's latest durable coverage. A per-pool segment holds only
            // this store's frames, so it stays fail-closed.
            let accept_reclaimed_prefix =
                overlay.pool.is_some() && overlay.covered >= Self::read_journal_lsn(&self.base_dir);
            // Rebuild immediately while still holding the guard: returning the
            // guard only once the overlay is applied keeps another reader from
            // observing the just-cleared state.
            let covered = overlay.covered;
            // Count the full rescan this reload triggers; it is usually the
            // most expensive one, and it bypasses `refresh_worker_overlay`.
            let scanned_before = overlay.scanned_bytes;
            let result = overlay.refresh_checked(accept_reclaimed_prefix, || {
                Self::read_journal_lsn(&self.base_dir) <= covered
            });
            self.read_refresh_bytes.fetch_add(
                overlay.scanned_bytes.saturating_sub(scanned_before),
                Ordering::Relaxed,
            );
            if result? == ReadRefresh::Applied {
                return Ok(guard);
            }
            drop(guard);
            if attempt.saturating_add(1) < RELOAD_ATTEMPTS {
                let delay_ms = 1_u64
                    .checked_shl(u32::try_from(attempt).unwrap_or(u32::MAX))
                    .unwrap_or(MAX_BACKOFF_MS)
                    .min(MAX_BACKOFF_MS);
                self.note_refresh_sleep(delay_ms);
            }
        }
        let advanced = self.read_covered_lsn.load(Ordering::Acquire) > coverage_before_attempts;
        if reload_failed || advanced {
            Err(StorageError::WouldBlock(
                "read-committed reload failed or checkpoint coverage advanced; retry the read"
                    .to_owned(),
            ))
        } else {
            Err(StorageError::Corrupt(
                "read-committed journal segment skips LSNs not covered by the loaded checkpoint"
                    .to_owned(),
            ))
        }
    }

    /// Enable a read-only journal overlay for the read-committed API.
    ///
    /// `path` is a writer's journal segment. The overlay is built with
    /// [`Journal::scan_read_only`], which never creates, repairs, or locks the
    /// segment, so this is safe from a read-only worker process. The durable
    /// read API ([`crate::storage::StorageEngine::get_many`], [`Self::get_many_with_refresh`])
    /// is unchanged and continues to hide unflushed writes; only
    /// [`Self::get_read_committed`] consults the overlay.
    ///
    /// # Errors
    /// Returns [`StorageError`] if the segment is unreadable, a committed
    /// group fails validation, or a coverage gap cannot be resolved by
    /// reloading the checkpoint.
    pub fn enable_read_journal(
        &self,
        path: impl AsRef<std::path::Path>,
    ) -> Result<(), StorageError> {
        self.enable_read_journal_inner(path, None)
    }

    /// Like [`Self::enable_read_journal`], but for a shared, pool-tagged
    /// segment: the overlay applies only frames tagged with `pool`, so a
    /// worker reading one pool of a shared WAL does not observe the other
    /// pools' mutations.
    ///
    /// # Errors
    /// Same as [`Self::enable_read_journal`].
    #[cfg(feature = "multi-reader")]
    pub fn enable_read_journal_shared(
        &self,
        path: impl AsRef<std::path::Path>,
        pool: crate::layout::ShardType,
    ) -> Result<(), StorageError> {
        self.enable_read_journal_inner(path, Some(pool))
    }

    /// Enable the in-process overlay a writer's own pool uses while a published
    /// transaction is being materialized.
    ///
    /// This is not the reader's setup. A read-only worker has an index loaded
    /// from a checkpoint, so a reclaimed journal prefix past that checkpoint is
    /// a gap it must reload to fill. A writer's live index already holds every
    /// mutation it has applied, so a reclaimed prefix can never hide data from
    /// it, and there is nothing to reload: its `read_covered_lsn` is never set
    /// and a reload from the checkpoint cannot succeed against its own open
    /// packs. Running the reader's gap check here made every commit fail with a
    /// retry-forever `WouldBlock` once a checkpoint had reclaimed the shared
    /// WAL past LSN 1.
    ///
    /// The overlay is bound to the pool's checkpoint coverage (`journal.lsn`):
    /// frames at or below it are in the durable index, and frames above it are
    /// served from the journal until the transaction is fully materialized.
    /// Normal commits scan only the suffix appended since the previous
    /// activation, because the previous overlay's position is kept; a full
    /// scan from the segment start happens only for the first activation, after
    /// a reclaim or replacement, or on recovery. Only `Database`, the
    /// segment's single writer, reaches this path; read-only workers use
    /// [`Self::enable_read_journal`].
    ///
    /// It is built directly and refreshed once with `accept_reclaimed_prefix`
    /// set, rather than going through `enable_read_journal_inner`, whose
    /// refresh-then-reload path is the reader's and cannot succeed here.
    ///
    /// # Errors
    /// Returns [`StorageError`] if the segment is unreadable or a committed
    /// group fails validation.
    pub(super) fn enable_transaction_read_journal(
        &self,
        path: &std::path::Path,
        pool: crate::layout::ShardType,
    ) -> Result<(), StorageError> {
        let covered = self.durable_coverage();
        // Keep the previous overlay's scan position and tail fingerprint, and
        // drop only its entries. Every earlier transaction is fully
        // materialized (no user held the overlay), so those entries are in the
        // writer's index and would only shadow newer direct writes; but the
        // position lets this refresh scan just the groups appended since, not
        // the whole segment from the checkpoint. A reclaimed or replaced
        // segment fails the length and fingerprint checks and rebuilds.
        let mut overlay = match self.parked_transaction_overlay.lock().take() {
            Some(mut previous)
                if previous.pool == Some(pool) && previous.path.as_path() == path =>
            {
                previous.puts.clear();
                previous.removes.clear();
                previous.delete_lsn.clear();
                previous.covered = covered;
                previous
            }
            _ => ReadJournal::empty(path.to_path_buf(), covered, Some(pool)),
        };
        // The writer's index already holds everything it applied, so accept a
        // reclaimed prefix instead of treating it as a gap. A fresh overlay has
        // observed nothing and accepts the prefix, so the only outcome besides
        // an error is `Applied`; anything else is a broken assumption and is
        // surfaced instead of installing an overlay that was never built.
        overlay.transaction = true;
        #[cfg(test)]
        let scanned_before = overlay.scanned_bytes;
        let refreshed = overlay.refresh(true)?;
        #[cfg(test)]
        self.transaction_overlay_scanned.fetch_add(
            overlay.scanned_bytes.saturating_sub(scanned_before),
            Ordering::Relaxed,
        );
        match refreshed {
            ReadRefresh::Applied => {}
            ReadRefresh::NeedsReload => {
                return Err(StorageError::Internal(
                    "the writer's transaction overlay unexpectedly needed a checkpoint reload"
                        .to_owned(),
                ));
            }
        }
        *self.read_journal.lock() = Some(overlay);
        Ok(())
    }

    /// Take the transaction overlay out of the read path once no transaction
    /// uses it. Its entries are materialized in the writer's index, so leaving
    /// it installed would make every read-committed read refresh and consult a
    /// journal that can only repeat what the index holds. Its scan position is
    /// kept for the next activation.
    pub(super) fn park_transaction_overlay(&self) {
        let mut installed = self.read_journal.lock();
        if installed
            .as_ref()
            .is_some_and(|overlay| overlay.transaction)
        {
            if let Some(mut overlay) = installed.take() {
                overlay.puts.clear();
                overlay.removes.clear();
                overlay.delete_lsn.clear();
                *self.parked_transaction_overlay.lock() = Some(overlay);
            }
        }
    }

    /// Install and refresh an overlay for the loaded index's durable coverage.
    ///
    /// `pool` selects shared-journal entries; `None` accepts all pools. Signal
    /// mapping failures fall back to metadata checks. A refresh failure removes
    /// the installed overlay and returns the error.
    fn enable_read_journal_inner(
        &self,
        path: impl AsRef<std::path::Path>,
        pool: Option<crate::layout::ShardType>,
    ) -> Result<(), StorageError> {
        // Bind the overlay to the coverage of the index this handle loaded, not
        // whatever `journal.lsn` says now: a concurrent checkpoint may already
        // have advanced past this handle's in-memory index.
        let covered = self.read_covered_lsn.load(Ordering::Acquire);
        let segment = path.as_ref().to_path_buf();
        // Best-effort: map the writer's publish signal beside the segment. Its
        // absence (an older store, or a worker opened before the writer) leaves
        // this overlay on the stat-based refresh, so correctness is unaffected.
        let publish_signal = PublishSignal::reader(&segment).ok().flatten().map(Arc::new);
        let mut overlay = ReadJournal::empty(segment, covered, pool);
        overlay.publish_signal = publish_signal;
        *self.read_journal.lock() = Some(overlay);
        if let Err(error) = self.refresh_read_journal() {
            *self.read_journal.lock() = None;
            return Err(error);
        }
        Ok(())
    }

    /// Read records at read-committed visibility: the durable index plus any
    /// committed-but-unflushed journal group.
    ///
    /// This is the cross-process freshness path for read-only workers, and it
    /// is deliberately separate from the durable API. A key absent from the
    /// durable index is filled from a complete journal group (commit trailer
    /// present) even before the writer fsyncs or advances the index
    /// checkpoint. A committed collection delete shadows durable records.
    ///
    /// Without [`Self::enable_read_journal`] this degrades to
    /// [`Self::get_many_with_refresh`].
    ///
    /// # Errors
    /// Propagates errors from the durable read or journal scan. An unresolved
    /// gap after journal reclamation returns [`StorageError::Corrupt`], or
    /// [`StorageError::Io`] with `WouldBlock` if checkpoint coverage advanced
    /// during the reload attempts.
    pub fn get_read_committed(
        &self,
        collection_id: &[u8; 16],
        ids: &[NodeId],
    ) -> Result<Vec<Option<NodeData>>, StorageError> {
        self.get_read_committed_bounded(collection_id, ids, false)
            .map(|(data, _)| data)
    }

    /// Like [`Self::get_read_committed`], also returning the visibility
    /// boundary of the returned data: the highest LSN whose groups are fully
    /// reflected in the result (from the overlay if unmaterialized, otherwise
    /// from the durable index). The boundary is the applied-overlay LSN,
    /// clamped to this handle's materialized watermark, because an overlay can
    /// run ahead of materialization and certify data the durable index has not
    /// absorbed yet.
    ///
    /// A caller pairing the data with a logical version should reject a token
    /// above the returned boundary and retry, because the write that established
    /// it may not yet be visible here. When `with_boundary` is false the
    /// boundary is not computed (and `0` is returned); the hot non-versioned
    /// read path uses this to skip the materialization bookkeeping.
    pub(super) fn get_read_committed_bounded(
        &self,
        collection_id: &[u8; 16],
        ids: &[NodeId],
        with_boundary: bool,
    ) -> Result<(Vec<Option<NodeData>>, u64), StorageError> {
        // Refresh outside the read lock: this may reload the checkpoint-bound
        // index if the writer reclaimed past this reader's coverage. The
        // returned guard keeps the applied overlay locked for the lookup below,
        // so another reader cannot reset it in between.
        let guard = self.refresh_read_journal()?;
        // The overlay's applied LSN certifies journal-sourced data, but a key
        // whose newest write was pruned as checkpoint-covered is served from
        // the durable index, and a transaction group publishes before it
        // materializes. So no read may be certified past this handle's
        // materialized watermark (bounded by the earliest pending group): an
        // overlay-ahead boundary would pair data that predates a publication
        // with the version that publication already advanced, and the reader's
        // conditional commit would then clobber the pending write.
        // A run's `covered_lsn` is deliberately not used here: it may filter a
        // stale overlay entry, but it is not an authority token and must not
        // advance the certified boundary.
        let boundary = if with_boundary {
            if let Some(overlay) = guard.as_ref() {
                overlay.observed_lsn.min(self.durable_read_boundary())
            } else {
                self.durable_read_boundary()
            }
        } else {
            0
        };

        // No overlay is installed (a writer with no transaction in flight):
        // the live index is the whole answer, so skip the per-id bookkeeping
        // below.
        let Some(overlay) = guard.as_ref() else {
            drop(guard);
            let _fallback = FallbackReadGuard::enter();
            return Ok((self.get_many_with_refresh(collection_id, ids)?, boundary));
        };

        let mut results: Vec<Option<NodeData>> = vec![None; ids.len()];
        // A delete the checkpoint does not yet cover means the durable index
        // may still hold pre-delete records, so falling back for missing keys
        // would resurrect them. Return the overlay's view (post-delete puts
        // only) until the delete is covered.
        let above_lsn = self
            .run_binding(collection_id)
            .map_or(0, |binding| binding.covered_lsn());
        let Some(unresolved) =
            Self::overlay_lookup(overlay, collection_id, ids, &mut results, above_lsn)
        else {
            return Ok((results, boundary));
        };
        drop(guard);

        if !unresolved.is_empty() {
            let durable_ids: Vec<NodeId> = unresolved.iter().map(|&index| ids[index]).collect();
            // Read the live index directly: `get_many` would redirect back here
            // while a transaction overlay is active.
            let _fallback = FallbackReadGuard::enter();
            let durable = self.get_many_with_refresh(collection_id, &durable_ids)?;
            for (index, value) in unresolved.into_iter().zip(durable) {
                results[index] = value;
            }
        }
        Ok((results, boundary))
    }

    /// Fill `results` from `overlay`'s committed puts for `collection_id`,
    /// returning the indices the overlay did not resolve. `None` means a
    /// committed collection delete shadows the durable index, so the overlay's
    /// post-delete view is final and the caller must not fall back.
    fn overlay_lookup(
        overlay: &ReadJournal,
        collection_id: &[u8; 16],
        ids: &[NodeId],
        results: &mut [Option<NodeData>],
        above_lsn: u64,
    ) -> Option<Vec<usize>> {
        // An overlay entry at or below `above_lsn` is already in the durable
        // source this collection reads. For a run-backed collection that
        // source is the runs, so letting an older overlay entry win would
        // shadow a newer run record.
        let put = |id: &NodeId| {
            overlay
                .puts
                .get(collection_id)
                .and_then(|committed| committed.get(id))
                .filter(|(_, lsn)| *lsn > above_lsn)
        };
        let removed = |id: &NodeId| {
            overlay
                .removes
                .get(collection_id)
                .and_then(|removed| removed.get(id))
                .is_some_and(|lsn| *lsn > above_lsn)
        };
        let mut unresolved = Vec::new();
        for (index, id) in ids.iter().enumerate() {
            match put(id) {
                Some((payload, _)) => results[index] = Some(NodeData::new(payload.clone())),
                None if removed(id) => {}
                None => unresolved.push(index),
            }
        }
        let deleted = overlay
            .delete_lsn
            .get(collection_id)
            .is_some_and(|lsn| *lsn > above_lsn);
        if deleted {
            None
        } else {
            Some(unresolved)
        }
    }

    /// Read `collection_id` through a snapshot's already-pinned overlay. Unlike
    /// [`Self::get_read_committed_bounded`], the caller keeps the overlay guard
    /// held across the durable fallback, so every read in the snapshot observes
    /// the same overlay state.
    fn read_snapshot_collection(
        &self,
        overlay: Option<&ReadJournal>,
        collection_id: &[u8; 16],
        ids: &[NodeId],
    ) -> Result<Vec<Option<NodeData>>, StorageError> {
        let Some(overlay) = overlay else {
            let _fallback = FallbackReadGuard::enter();
            return self.get_many_with_refresh(collection_id, ids);
        };
        let mut results: Vec<Option<NodeData>> = vec![None; ids.len()];
        let above_lsn = self
            .run_binding(collection_id)
            .map_or(0, |binding| binding.covered_lsn());
        let Some(unresolved) =
            Self::overlay_lookup(overlay, collection_id, ids, &mut results, above_lsn)
        else {
            return Ok(results);
        };
        if !unresolved.is_empty() {
            let durable_ids: Vec<NodeId> = unresolved.iter().map(|&index| ids[index]).collect();
            let _fallback = FallbackReadGuard::enter();
            let durable = self.get_many_with_refresh(collection_id, &durable_ids)?;
            for (index, value) in unresolved.into_iter().zip(durable) {
                results[index] = value;
            }
        }
        Ok(results)
    }

    /// The highest LSN this handle's live index is known to have applied: the
    /// materialized watermark, clamped by the earliest published-but-not-yet-
    /// materialized transaction (groups can materialize out of order, so the
    /// maximum alone could claim coverage ahead of a pending group). A durable
    /// fallback cannot be certified beyond this.
    fn durable_read_boundary(&self) -> u64 {
        let materialized = self.materialized_lsn.load(Ordering::Acquire);
        {
            materialized.min(
                self.journal()
                    .map_or(u64::MAX, |journal| journal.unmaterialized_floor()),
            )
        }
    }

    /// Read records with the logical collection version sampled at the same
    /// visibility boundary. Publication advances the version before packfile
    /// materialization, so a token newer than the overlay boundary forces a
    /// refresh/retry. A second version read rejects a publication that landed
    /// while the data was being assembled.
    ///
    /// # Errors
    /// Propagates read errors, including a fail-closed overlay gap, and returns
    /// [`StorageError::WouldBlock`] if the read boundary remains behind the
    /// sampled version after retries, including when no pending group can
    /// advance the boundary. Returns [`StorageError::Internal`] immediately
    /// when a read must wait for a published group that failed to apply.
    pub fn get_with_collection_version(
        &self,
        collection_id: &[u8; 16],
        ids: &[NodeId],
    ) -> Result<(Vec<Option<NodeData>>, u64), StorageError> {
        {
            const ATTEMPTS: usize = 64;
            let Some(pool) =
                crate::journal::pool_from_tag(self.journal_pool.load(Ordering::Acquire))
            else {
                return Ok((self.get_read_committed(collection_id, ids)?, 0));
            };
            let Some(journal) = self.journal() else {
                return Ok((self.get_read_committed(collection_id, ids)?, 0));
            };
            // Do not hold the collection's put_mutex across this wait: a
            // transaction's materialization applies its mutation through that
            // same mutex, so holding it would block the very materialization
            // that lifts the boundary. A direct put racing the read is still
            // caught by the version gate, which rejects a collection that has
            // moved on.
            // Sample the version once and wait for the read boundary to cover
            // it. `boundary` is a true lower bound on the data's coverage, so
            // `boundary >= version` proves the data reflects every write at or
            // below `version` and the token names exactly that state; the
            // caller's conditional commit still rejects a collection that has
            // moved on. Re-sampling the version inside the loop would chase a
            // goalpost that continuous publication always moves; holding it
            // fixed converges, because the group that advanced the collection
            // is published and its materialization is what lifts the boundary.
            let version = journal.collection_version(pool, collection_id);
            let mut boundary = 0u64;
            for attempt in 0..ATTEMPTS {
                let (data, read_boundary) =
                    self.get_read_committed_bounded(collection_id, ids, true)?;
                boundary = read_boundary;
                if boundary >= version {
                    debug_assert!(
                        boundary <= self.durable_read_boundary(),
                        "certified read boundary {boundary} exceeds the materialized coverage"
                    );
                    return Ok((data, version));
                }
                // The boundary lags by an in-flight group whose materialization
                // runs on another thread. Yield first, then block on the
                // materialization signal so the read wakes as soon as that
                // thread finishes instead of polling; the timeout bounds a
                // missed wake.
                // A published group that failed to apply never materializes, so
                // waiting for it would block until the caller times out.
                if let Some(error) = apply_failed_error(&journal) {
                    return Err(error);
                }
                if attempt < 2 {
                    std::thread::yield_now();
                } else {
                    journal.wait_for_materialized(std::time::Duration::from_micros(50));
                }
            }
            Err(StorageError::WouldBlock(stalled_boundary_message(
                &journal, version, boundary,
            )))
        }
    }

    /// Read records with the token a conditional write should expect, sampled
    /// so that the returned data covers it. A caller can stage a per-record
    /// precondition from the pair instead of the coarser collection version.
    ///
    /// For a run-backed collection the token is the same effective version the
    /// write check uses: the remembered version for a key this process changed,
    /// otherwise `max(version floor, collection delete LSN)`. It is a
    /// write-check token, not necessarily the record's last-write LSN, so an
    /// unchanged older record reports the floor and a write expecting its older
    /// LSN is rejected conservatively until the key is written again.
    ///
    /// For a pack-backed record, absence because its collection was deleted
    /// resolves to the delete LSN, and a frame with no `last_write_lsn` tag
    /// resolves to `0`. A cold pack record (written before this process, its
    /// group reclaimed) is seeded from its frame metadata the first time it is
    /// read.
    ///
    /// # Errors
    /// Propagates read errors, including a fail-closed overlay gap, and returns
    /// [`StorageError::WouldBlock`] if the read boundary remains behind the
    /// sampled versions after retries, including when no pending group can
    /// advance the boundary. Returns [`StorageError::Internal`] immediately
    /// when a read must wait for a published group that failed to apply.
    pub fn get_with_record_versions(
        &self,
        collection_id: &[u8; 16],
        ids: &[NodeId],
    ) -> Result<(Vec<Option<NodeData>>, Vec<u64>), StorageError> {
        {
            const ATTEMPTS: usize = 64;
            let Some(pool) =
                crate::journal::pool_from_tag(self.journal_pool.load(Ordering::Acquire))
            else {
                return Ok((
                    self.get_read_committed(collection_id, ids)?,
                    vec![0; ids.len()],
                ));
            };
            let Some(journal) = self.journal() else {
                return Ok((
                    self.get_read_committed(collection_id, ids)?,
                    vec![0; ids.len()],
                ));
            };
            let version = journal.collection_version(pool, collection_id);
            let mut boundary = 0u64;
            for attempt in 0..ATTEMPTS {
                let (data, read_boundary) =
                    self.get_read_committed_bounded(collection_id, ids, true)?;
                boundary = read_boundary;
                if boundary >= version {
                    if let Some(versions) = self.record_versions_for_read(
                        &journal,
                        pool,
                        collection_id,
                        ids,
                        &data,
                        boundary,
                    )? {
                        return Ok((data, versions));
                    }
                }
                // A published group that failed to apply never materializes, so
                // waiting for it would block until the caller times out.
                if let Some(error) = apply_failed_error(&journal) {
                    return Err(error);
                }
                if attempt < 2 {
                    std::thread::yield_now();
                } else {
                    journal.wait_for_materialized(std::time::Duration::from_micros(50));
                }
            }
            Err(StorageError::WouldBlock(stalled_boundary_message(
                &journal, version, boundary,
            )))
        }
    }

    /// Resolve each requested record's version against the coordinator map,
    /// cold-seeding a durable record from its frame metadata. Returns `None`
    /// when a version exceeds `boundary`, meaning the data that was read does
    /// not yet cover it and the caller must retry.
    fn record_versions_for_read(
        &self,
        journal: &crate::journal::JournalCoordinator,
        pool: crate::layout::ShardType,
        collection_id: &[u8; 16],
        ids: &[NodeId],
        data: &[Option<NodeData>],
        boundary: u64,
    ) -> Result<Option<Vec<u64>>, StorageError> {
        let run_backed = self.run_binding(collection_id).is_some();
        let mut versions = Vec::with_capacity(ids.len());
        for (index, id) in ids.iter().enumerate() {
            // For a run-backed collection the token is the same effective
            // value the write check will use: the remembered version for a
            // key this process changed, otherwise the floor. Never re-read the
            // run and never seed the version map from a read.
            let version = if run_backed {
                journal.effective_record_version(pool, collection_id, id)
            } else if let Some(version) = journal.node_record_version(pool, collection_id, id) {
                version
            } else {
                // An unlisted pack key resolves to the newer of the floor and
                // an old collection delete. A cold record may add its exact
                // frame LSN on top, but never below that floor.
                let floor = journal.effective_floor(pool, collection_id);
                if data[index].is_some() {
                    let lsn = self
                        .record_last_write_lsn(collection_id, id)?
                        .unwrap_or(0)
                        .max(floor);
                    journal
                        .seed_record_version(pool, *collection_id, *id, lsn)
                        .max(floor)
                } else {
                    floor
                }
            };
            if version > boundary {
                return Ok(None);
            }
            versions.push(version);
        }
        Ok(Some(versions))
    }

    /// Resolve the durable write token for each record of a snapshot read.
    ///
    /// The token is the LSN of the journal group that last wrote the record:
    /// the pinned overlay carries it directly, and a record served from the
    /// durable index is seeded from its frame's `last_write_lsn` tag. This is
    /// the ordered commit token a caller needs to make a record-versioned read
    /// authoritative without a second authority, and unlike the coordinator map
    /// it is available to a read-only worker. A record resolved absent by a
    /// collection delete reports the delete LSN; an absent or journal-less record
    /// reports `0`.
    fn snapshot_record_versions(
        &self,
        overlay: Option<&ReadJournal>,
        collection_id: &[u8; 16],
        ids: &[NodeId],
        data: &[Option<NodeData>],
    ) -> Result<Vec<u64>, StorageError> {
        let mut versions = vec![0u64; ids.len()];
        if let Some(overlay) = overlay {
            if let Some(committed) = overlay.puts.get(collection_id) {
                for (index, id) in ids.iter().enumerate() {
                    if let Some((_, lsn)) = committed.get(id) {
                        versions[index] = *lsn;
                    }
                }
            }
            if let Some(removed) = overlay.removes.get(collection_id) {
                for (index, id) in ids.iter().enumerate() {
                    if let Some(lsn) = removed.get(id) {
                        versions[index] = *lsn;
                    }
                }
            }
            if let Some(delete_lsn) = overlay.delete_lsn.get(collection_id) {
                for (index, _) in ids.iter().enumerate() {
                    if data[index].is_none() && versions[index] == 0 {
                        versions[index] = *delete_lsn;
                    }
                }
            }
        }
        for (index, id) in ids.iter().enumerate() {
            if versions[index] == 0 && data[index].is_some() {
                versions[index] = self.record_last_write_lsn(collection_id, id)?.unwrap_or(0);
            }
        }
        Ok(versions)
    }
}

/// A read-only view pinned to one journal boundary, taken by
/// [`PackfileStorage::read_snapshot`].
///
/// Every [`Self::get`] observes the same applied overlay, so a multi-collection
/// read — for example a room's forward-index metadata and the generation-scoped
/// collection that metadata names — cannot straddle a publication that lands
/// between the reads. This replaces the meta -> FWD -> meta seqlock with one
/// pinned boundary.
///
/// The pin is deliberately short-lived: it holds the overlay mutex, so another
/// read-committed reader blocks on [`PackfileStorage::get_read_committed`] for
/// the duration. Take it, perform the few point reads that must be mutually
/// consistent, and drop it.
pub struct ReadSnapshot {
    storage: Arc<PackfileStorage>,
    _snapshot_gate: parking_lot::ArcMutexGuard<parking_lot::RawMutex, ()>,
    overlay: parking_lot::ArcMutexGuard<parking_lot::RawMutex, Option<ReadJournal>>,
    boundary: u64,
    incarnation: Option<u64>,
    publish_token: Option<(u64, u64)>,
    captured_lsn: u64,
    /// Set only while timing is enabled; observed into
    /// `read_snapshot_pin_latency` on drop.
    pin_started: Option<std::time::Instant>,
}

impl Drop for ReadSnapshot {
    fn drop(&mut self) {
        if let Some(started) = self.pin_started {
            self.storage
                .operation_timings
                .read_snapshot_pin
                .observe(started.elapsed());
        }
    }
}

impl PackfileStorage {
    /// Capture one read-committed boundary for a multi-read snapshot.
    ///
    /// # Errors
    /// Propagates the same refresh/reload failures as
    /// [`Self::get_read_committed`].
    pub fn read_snapshot(self: &Arc<Self>) -> Result<ReadSnapshot, StorageError> {
        let snapshot_gate = self.read_snapshot_gate.lock_arc();
        let overlay = self.refresh_read_journal()?;
        let boundary = match overlay.as_ref() {
            Some(overlay) => overlay.observed_lsn.min(self.durable_read_boundary()),
            None => self.durable_read_boundary(),
        };
        let incarnation = overlay.as_ref().and_then(ReadJournal::publish_epoch);
        let publish_token = overlay.as_ref().and_then(ReadJournal::publish_token);
        let captured_lsn = overlay.as_ref().map_or_else(
            || Self::read_journal_lsn(&self.base_dir),
            |value| value.observed_lsn,
        );
        let pin_started = self
            .stats_enabled
            .load(Ordering::Relaxed)
            .then(std::time::Instant::now);
        Ok(ReadSnapshot {
            storage: Arc::clone(self),
            _snapshot_gate: snapshot_gate,
            overlay,
            boundary,
            incarnation,
            publish_token,
            captured_lsn,
            pin_started,
        })
    }

    /// Run `read` against a snapshot pinned for the whole callback.
    ///
    /// This is the Rust-only lexical form of [`Self::read_snapshot`]: the
    /// snapshot is passed by reference, so it cannot escape the closure and its
    /// boundary cannot be released early. Cross-call and Python-visible callers
    /// use the owned [`ReadSnapshot`] handle instead.
    ///
    /// # Errors
    /// Propagates snapshot-capture failures and whatever `read` returns.
    pub fn with_read_snapshot<R>(
        self: &Arc<Self>,
        read: impl FnOnce(&ReadSnapshot) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let snapshot = self.read_snapshot()?;
        read(&snapshot)
    }
}

impl ReadSnapshot {
    /// The highest LSN whose groups are fully reflected in this snapshot's
    /// reads: the same lower bound
    /// [`PackfileStorage::get_with_collection_version`] reports, so a caller
    /// pairing the data with a logical version can reject a token above it.
    #[must_use]
    pub fn boundary(&self) -> u64 {
        self.boundary
    }

    /// The writer incarnation this snapshot was captured against, or `None`
    /// when no publish signal is mapped. A changed value means the writer
    /// restarted and the pinned overlay may be stale.
    #[must_use]
    pub fn incarnation(&self) -> Option<u64> {
        self.incarnation
    }

    /// Fail closed if any publication or writer restart occurred since the
    /// snapshot was captured. The pinned overlay cannot observe the publication
    /// itself, so a changed signal must be surfaced rather than returning a
    /// mixed metadata/FWD view.
    fn check_publication(&self) -> Result<(), StorageError> {
        let Some(expected) = self.publish_token else {
            return Ok(());
        };
        let current = self.overlay.as_ref().and_then(ReadJournal::publish_token);
        if current != Some(expected) {
            return Err(StorageError::WouldBlock(format!(
                "publication changed during the snapshot (was {expected:?}, now {current:?}); \
                 retry the read"
            )));
        }
        Ok(())
    }

    fn check_journal_lsn(&self) -> Result<(), StorageError> {
        if self.publish_token.is_some() {
            return Ok(());
        }
        let current = PackfileStorage::read_journal_lsn(&self.storage.base_dir);
        if current <= self.captured_lsn {
            Ok(())
        } else {
            Err(StorageError::WouldBlock(format!(
                "journal advanced during the snapshot (was {}, now {current}); \
                 retry the read",
                self.captured_lsn
            )))
        }
    }

    /// Read one collection at this snapshot's boundary.
    ///
    /// # Errors
    /// Propagates storage errors; a fail-closed overlay gap is reported the
    /// same way as [`PackfileStorage::get_read_committed`], and a writer
    /// restart during the snapshot returns [`StorageError::WouldBlock`].
    pub fn get(
        &self,
        collection_id: &[u8; 16],
        ids: &[NodeId],
    ) -> Result<Vec<Option<NodeData>>, StorageError> {
        self.check_publication()?;
        self.check_journal_lsn()?;
        let result =
            self.storage
                .read_snapshot_collection(self.overlay.as_ref(), collection_id, ids);
        self.check_publication()?;
        self.check_journal_lsn()?;
        result
    }

    /// Read one collection at this snapshot's boundary, returning each record's
    /// durable write token alongside it.
    ///
    /// The token is the LSN of the journal group that last wrote the record (or
    /// the delete LSN for a record resolved absent by a collection delete, or
    /// `0` for a journal-less frame with none). Two records committed in the same
    /// group share a token, so a caller can pair a room's metadata with the
    /// generation-scoped FWD collection it names and compare one authoritative
    /// publication token instead of a separate SQL source version.
    ///
    /// # Errors
    /// As [`Self::get`].
    pub fn get_with_record_versions(
        &self,
        collection_id: &[u8; 16],
        ids: &[NodeId],
    ) -> Result<(Vec<Option<NodeData>>, Vec<u64>), StorageError> {
        self.check_publication()?;
        self.check_journal_lsn()?;
        let data =
            self.storage
                .read_snapshot_collection(self.overlay.as_ref(), collection_id, ids)?;
        let versions = self.storage.snapshot_record_versions(
            self.overlay.as_ref(),
            collection_id,
            ids,
            &data,
        )?;
        self.check_publication()?;
        self.check_journal_lsn()?;
        Ok((data, versions))
    }

    /// Read several collections at this snapshot's boundary, in order.
    ///
    /// # Errors
    /// As [`Self::get`].
    pub fn get_many(
        &self,
        reads: &[(&[u8; 16], &[NodeId])],
    ) -> Result<Vec<Vec<Option<NodeData>>>, StorageError> {
        reads
            .iter()
            .map(|(collection, ids)| self.get(collection, ids))
            .collect()
    }
}

#[cfg(test)]
#[path = "test_read_journal.rs"]
mod tests;

/// Describe a versioned read whose boundary never reached its sampled version.
/// The version is held fixed during the wait, so this means a published group
/// is not materialized yet, not that the collection kept moving.
fn stalled_boundary_message(
    journal: &crate::journal::JournalCoordinator,
    version: u64,
    boundary: u64,
) -> String {
    let floor = journal.unmaterialized_floor();
    if floor == u64::MAX {
        format!(
            "read boundary is behind the collection version \
             (version={version}, boundary={boundary}); retry"
        )
    } else {
        format!(
            "read boundary is behind a published but unmaterialized group \
             (version={version}, boundary={boundary}, pending_first_lsn={}); retry",
            floor.saturating_add(1)
        )
    }
}

/// The error a versioned read returns once a published group failed to apply,
/// instead of waiting for a boundary that can no longer advance.
fn apply_failed_error(journal: &crate::journal::JournalCoordinator) -> Option<StorageError> {
    journal.apply_failure().map(|cause| {
        StorageError::Internal(format!(
            "a published group failed to apply; reopen the database to replay \
             the WAL: {cause}"
        ))
    })
}
