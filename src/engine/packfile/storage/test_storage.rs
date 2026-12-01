use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const TEST_COLLECTION: [u8; 16] = [0x01; 16];
const SECOND_COLLECTION: [u8; 16] = [0x02; 16];

/// A node id distinct across both the bucket bytes (0..8) and tag bytes
/// (8..12) the lossy index actually reads — an id that only varies byte
/// 0 collapses every entry onto the same 24-bit tag, which is not a
/// realistic content hash and defeats the index in ways unrelated to
/// whatever a test using it is meant to check.
fn distinct_id(byte: u8) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[0] = byte;
    id[9] = byte.wrapping_mul(37).wrapping_add(11);
    id[15] = byte.wrapping_mul(7);
    id
}
const OTHER_COLLECTION: [u8; 16] = [0x02; 16];

fn test_dir(name: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    loop {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = crate::test_scratch::root().join(format!(
            "mdb_test_pfs_{name}_{}_{}_{}",
            std::process::id(),
            id,
            nonce
        ));
        match fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create test directory {}: {error}", dir.display()),
        }
    }
}

struct RemoveDirOnDrop(PathBuf);

impl Drop for RemoveDirOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn read_committed_overlay_sees_a_committed_but_unflushed_group() {
    let dir = test_dir("read_committed_unflushed");
    let wal = dir.join("wal.bin");
    let collection = [0x42u8; 16];
    let node = [0x07u8; 16];

    // A read-only open needs at least one shard on disk, so seed a
    // durable record first.
    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x99u8; 16],
        &[0x99u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    // A complete group (trailer present) with no fsync: committed, but
    // invisible to the durable fingerprint gate.
    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: node,
            payload: b"committed-unflushed".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();

    let read_committed = store.get_read_committed(&collection, &[node]).unwrap();
    assert_eq!(
        read_committed[0].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"committed-unflushed"[..])
    );

    // The durable API still hides the unflushed group.
    let durable = store.get_many_with_refresh(&collection, &[node]).unwrap();
    assert!(
        durable[0].is_none(),
        "durable read must not observe an unflushed journal group"
    );
}

/// Journal state for a writer-restart scenario: LSN 1 is durable and LSN 2
/// is visible but never reached the disk. Returns the segment length that
/// covers only LSN 1, so a test can cut the file back to what a crash would
/// have kept.
fn journal_with_a_visible_but_undurable_group(
    wal: &std::path::Path,
    collection: [u8; 16],
    stable: [u8; 16],
    reused: [u8; 16],
) -> u64 {
    let (mut journal, _) = Journal::open(wal).unwrap();
    journal
        .commit_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: stable,
            payload: b"stable".to_vec(),
        }])
        .unwrap();
    let durable_len = std::fs::metadata(wal).unwrap().len();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: reused,
            payload: b"stale-".to_vec(),
        }])
        .unwrap();
    durable_len
}

/// A read-only store with a live reader journal that has already applied a
/// visible-but-undurable group (`stale-` at the `reused` id, collection
/// `0x42`), for the restarted-writer tests. Returns the
/// journal path, the store and the journal's durable length.
fn reader_over_an_undurable_group(name: &str) -> (PathBuf, PackfileStorage, u64) {
    let dir = test_dir(name);
    let wal = dir.join("wal.bin");
    let collection = [0x42u8; 16];
    let stable = [0x01u8; 16];
    let reused = [0x02u8; 16];
    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x99u8; 16],
        &[0x99u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);
    let durable_len = journal_with_a_visible_but_undurable_group(&wal, collection, stable, reused);
    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();
    let before_restart = store.get_read_committed(&collection, &[reused]).unwrap();
    assert_eq!(
        before_restart[0].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"stale-"[..])
    );
    (wal, store, durable_len)
}

/// A writer that crashes loses its visible-but-undurable tail, and the
/// restarted writer reuses those LSNs. A live reader that already applied
/// the lost group must not keep serving it. The reissued group has the same
/// length, so the file is exactly as long as when the reader last scanned.
#[test]
fn read_committed_overlay_drops_a_group_the_restarted_writer_discarded() {
    let (wal, store, durable_len) =
        reader_over_an_undurable_group("read_committed_writer_restart_same_len");
    let collection = [0x42u8; 16];
    let reused = [0x02u8; 16];

    // The crash: LSN 2 never reached the disk. The restarted writer
    // recovers LSN 1 and publishes a different LSN 2 of the same length.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&wal)
        .unwrap()
        .set_len(durable_len)
        .unwrap();
    let (mut journal, scan) = Journal::open(&wal).unwrap();
    assert_eq!(scan.groups.len(), 1);
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: reused,
            payload: b"fresh-".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let after = store.get_read_committed(&collection, &[reused]).unwrap();
    assert_eq!(
        after[0].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"fresh-"[..]),
        "the reader must not keep the group the restarted writer discarded"
    );
}

/// Same restart, but the reissued LSN 2 is followed by an LSN 3, so the file
/// has grown and the reader takes its incremental-scan path.
#[test]
fn read_committed_overlay_drops_a_discarded_group_when_the_file_grew() {
    let (wal, store, durable_len) =
        reader_over_an_undurable_group("read_committed_writer_restart_grew");
    let collection = [0x42u8; 16];
    let reused = [0x02u8; 16];
    let later = [0x03u8; 16];

    std::fs::OpenOptions::new()
        .write(true)
        .open(&wal)
        .unwrap()
        .set_len(durable_len)
        .unwrap();
    let (mut journal, _) = Journal::open(&wal).unwrap();
    for (node, payload) in [(reused, &b"fresh-"[..]), (later, &b"after-"[..])] {
        journal
            .append_group(&[JournalMutation::Put {
                collection_id: collection,
                node_id: node,
                payload: payload.to_vec(),
            }])
            .unwrap();
    }
    drop(journal);

    let after = store
        .get_read_committed(&collection, &[reused, later])
        .unwrap();
    assert_eq!(
        after[0].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"fresh-"[..]),
        "the reissued LSN must replace the discarded group's content"
    );
    assert_eq!(
        after[1].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"after-"[..])
    );
}

#[test]
fn read_committed_overlay_shadows_durable_with_a_committed_delete() {
    let dir = test_dir("read_committed_delete");
    let wal = dir.join("wal.bin");
    let collection = [0x43u8; 16];
    let node = [0x08u8; 16];

    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer
        .put(
            &collection,
            &node,
            &NodeData::new(bytes::Bytes::from_static(b"live")),
        )
        .unwrap();
    writer.sync().unwrap();
    drop(writer);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::DeleteCollection {
            collection_id: collection,
        }])
        .unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();
    let read_committed = store.get_read_committed(&collection, &[node]).unwrap();
    assert!(
        read_committed[0].is_none(),
        "a committed delete must shadow the durable record"
    );
}

#[test]
fn read_committed_overlay_preserves_a_delete_boundary_across_recreate() {
    let dir = test_dir("read_committed_recreate");
    let wal = dir.join("wal.bin");
    let collection = [0x45u8; 16];
    let old = [0x0au8; 16];
    let new = [0x0bu8; 16];

    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer
        .put(
            &collection,
            &old,
            &NodeData::new(bytes::Bytes::from_static(b"old")),
        )
        .unwrap();
    writer.sync().unwrap();
    drop(writer);

    // Delete the collection, then recreate it with a different record. The
    // pre-delete record must not be resurrected by the durable fallback.
    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::DeleteCollection {
            collection_id: collection,
        }])
        .unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: new,
            payload: b"new".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();
    let read_committed = store.get_read_committed(&collection, &[old, new]).unwrap();
    assert!(
        read_committed[0].is_none(),
        "a pre-delete record must stay deleted after the collection is recreated"
    );
    assert_eq!(
        read_committed[1].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"new"[..])
    );
}

#[test]
fn read_committed_overlay_ignores_entries_the_checkpoint_covers() {
    let dir = test_dir("read_committed_covered");
    let wal = dir.join("wal.bin");
    let collection = [0x44u8; 16];
    let node = [0x09u8; 16];

    // A real writer with a journal: its sync checkpoints the put and embeds
    // the covered LSN atomically, so the node is both durable and covered
    // rather than the test merely claiming coverage the index never had.
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &collection,
            &node,
            &NodeData::new(bytes::Bytes::from_static(b"covered")),
        )
        .unwrap();
    writer.sync().unwrap();
    drop(writer);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();
    {
        let overlay = store.read_journal.lock();
        let overlay = overlay.as_ref().expect("journal overlay enabled");
        assert!(
            overlay.puts.is_empty(),
            "covered puts must not stay in the overlay"
        );
        assert!(
            overlay.delete_lsn.is_empty(),
            "covered deletes must not stay in the overlay"
        );
    }
    let read_committed = store.get_read_committed(&collection, &[node]).unwrap();
    assert_eq!(
        read_committed[0].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"covered"[..]),
        "an entry the checkpoint covers must be served from the durable index"
    );
}

#[test]
fn read_committed_overlay_keeps_entries_a_newer_checkpoint_covers() {
    let dir = test_dir("read_committed_stale_index");
    let wal = dir.join("wal.bin");
    let collection = [0x47u8; 16];
    let node = [0x0eu8; 16];

    // Durable value V0, loaded by the reader's index at open.
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer
        .put(
            &collection,
            &node,
            &NodeData::new(bytes::Bytes::from_static(b"v0")),
        )
        .unwrap();
    writer.sync().unwrap();
    drop(writer);

    // V1 committed to the journal but not checkpointed into the reader's
    // already-loaded index.
    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: node,
            payload: b"v1".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();
    assert_eq!(
        store.get_read_committed(&collection, &[node]).unwrap()[0]
            .as_ref()
            .map(|data| data.bytes.as_ref()),
        Some(&b"v1"[..])
    );

    // A concurrent checkpoint advances both the on-disk watermark and the
    // pack position past V1's LSN, but this handle's in-memory index still
    // holds only V0. Pruning against that detached coverage would drop V1
    // from the overlay and resurrect the stale V0 from the index. Only the
    // completed-checkpoint state is written: `read_covered_lsn` stays at 0,
    // because that is the coverage the loaded index actually reached.
    {
        let _journal_lsn_guard = store.journal_lsn_lock.lock();
        write_journal_lsn_file(&store.base_dir, &store.persisted_journal_lsn, 1).unwrap();
        store.durable_coverage.fetch_max(1, Ordering::AcqRel);
    }
    assert_eq!(
        store.get_read_committed(&collection, &[node]).unwrap()[0]
            .as_ref()
            .map(|data| data.bytes.as_ref()),
        Some(&b"v1"[..]),
        "a checkpoint this handle has not loaded must not evict overlay entries"
    );
}

#[test]
fn read_committed_overlay_fails_closed_when_reclaim_skips_its_covered_lsn() {
    let dir = test_dir("read_committed_reclaim_gap");
    let wal = dir.join("wal.bin");
    let collection = [0x48u8; 16];
    let node = [0x0fu8; 16];

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x95u8; 16],
        &[0x95u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: node,
            payload: b"first".to_vec(),
        }])
        .unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: [0x10u8; 16],
            payload: b"second".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();

    // Reclaim drops LSN 1, so the segment now begins at LSN 2 while the
    // reader's index only incorporated coverage 0. Those records are in
    // neither source, so the read must fail closed rather than serve a gap.
    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal.reclaim_through(1).unwrap();
    drop(journal);

    assert!(
        store.get_read_committed(&collection, &[node]).is_err(),
        "a reclaimed segment base beyond the reader's covered LSN must error"
    );
}

/// A genuine coverage gap that reloads cannot close — the checkpoint
/// exists and matches, but never covers the reclaimed LSNs — is a
/// persistent corruption, not a transient condition.
#[test]
fn read_committed_gap_with_matching_checkpoint_is_corrupt() {
    let dir = test_dir("read_committed_gap_corrupt");
    let wal = dir.join("wal.bin");
    let collection = [0x4Cu8; 16];
    let node = [0x0fu8; 16];

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x96u8; 16],
        &[0x96u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: node,
            payload: b"first".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal.reclaim_through(1).unwrap();
    drop(journal);

    let error = store
        .get_read_committed(&collection, &[node])
        .expect_err("the unrecoverable gap must fail");
    assert!(
        matches!(error, StorageError::Corrupt(_)),
        "a matching checkpoint that never covers the gap is corrupt, got {error:?}"
    );
}

/// The same gap, but with no usable checkpoint to reload: every reload
/// attempt fails, so the read is retryable once the writer publishes a
/// checkpoint instead of being reported as permanent corruption.
#[test]
fn read_committed_gap_without_checkpoint_is_retryable() {
    let dir = test_dir("read_committed_gap_retry");
    let wal = dir.join("wal.bin");
    let collection = [0x4Du8; 16];
    let node = [0x0fu8; 16];

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x97u8; 16],
        &[0x97u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: node,
            payload: b"first".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();

    // Remove the checkpoint the reader would reload, so the reload path
    // fails closed but retryably.
    fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal.reclaim_through(1).unwrap();
    drop(journal);

    let error = store
        .get_read_committed(&collection, &[node])
        .expect_err("the unrecoverable gap must fail");
    assert!(
        error.is_would_block(),
        "a missing checkpoint must be reported as retryable, got {error:?}"
    );
}

#[test]
fn read_committed_overlay_reloads_after_reclaim_advances_coverage() {
    let dir = test_dir("read_committed_reclaim_reload");
    let wal = dir.join("wal.bin");
    let collection = [0x49u8; 16];
    let first = [0x11u8; 16];
    let second = [0x12u8; 16];

    // Durable seed, then an empty journal segment the reader can attach to.
    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x94u8; 16],
        &[0x94u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);
    let (journal, _) = Journal::open(&wal).unwrap();
    drop(journal);

    // Reader attaches with the pre-advance index (coverage 0).
    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();

    // Remove the seed checkpoint so the writer's sync must write a full
    // checkpoint instead of appending to its existing delta log. A delta
    // append extends the loaded index but does not advance checkpoint
    // coverage; this test specifically needs a checkpoint that covers LSN 1.
    fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();

    // A real writer checkpoints `first` and reclaims through its LSN, so the
    // checkpoint embeds coverage 1 and its index contains `first`.
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &collection,
            &first,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    writer.sync().unwrap();

    let checkpoint =
        crate::index::checkpoint::read_checkpoint(&PackfileStorage::index_checkpoint_path(&dir))
            .unwrap();
    assert_eq!(checkpoint.covered_lsn, 1);
    let after_checkpoint = Journal::scan_read_only(&wal).unwrap();
    assert!(after_checkpoint.base_lsn > checkpoint.covered_lsn);

    // Append a new record after the checkpoint, then sync the writer. The
    // sync commits its journal group and extends the checkpoint's delta
    // log without rewriting the checkpoint. Reload must accept that delta
    // tail despite the live pack having grown.
    writer
        .put(
            &collection,
            &second,
            &NodeData::new(bytes::Bytes::from_static(b"second")),
        )
        .unwrap();
    writer.sync().unwrap();

    let read_committed = store
        .get_read_committed(&collection, &[first, second])
        .unwrap();
    assert_eq!(store.read_covered_lsn.load(Ordering::Acquire), 1);
    assert!(
        store.stats().read_reloads >= 1,
        "the reclaim must have driven at least one checkpoint-bound reload"
    );
    assert_eq!(
        read_committed[0].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"first"[..]),
        "the reloaded checkpoint index must serve the covered record, not a hole"
    );
    assert_eq!(
        read_committed[1].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"second"[..]),
        "the post-checkpoint group must be served from the overlay"
    );
}

/// Seeds a committed value, opens a read-only streaming reader and a writer,
/// drops the seed checkpoint so the writer's next sync takes the full
/// checkpoint path, and makes every sync reclaim.
struct ReclaimFixture {
    writer: PackfileStorage,
    reader: std::sync::Arc<PackfileStorage>,
    wal: PathBuf,
    collection: [u8; 16],
    seed_key: [u8; 16],
}

fn open_reclaim_fixture(label: &str) -> ReclaimFixture {
    let dir = test_dir(label);
    let wal = dir.join("wal.bin");
    let collection = [0x4Du8; 16];
    let seed_key = [0x01u8; 16];

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &collection,
        &seed_key,
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);
    let (journal, _) = Journal::open(&wal).unwrap();
    drop(journal);

    let reader = std::sync::Arc::new(PackfileStorage::open_read_only(dir.clone()).unwrap());
    reader.enable_read_journal(&wal).unwrap();

    // Drop the seed checkpoint so the writer's sync writes a full checkpoint
    // (which reclaims), instead of appending a delta that does not.
    fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    // Make every sync checkpoint and reclaim so each round is deterministic.
    writer.journal().unwrap().set_reclaim_trigger_len(1);

    ReclaimFixture {
        writer,
        reader,
        wal,
        collection,
        seed_key,
    }
}

/// Run 40 write/sync rounds and return how many times the journal base moved.
/// `after_sync` runs once per round after the checkpoint lands; the streaming
/// test uses it to publish the new value and demand reader progress.
fn run_reclaim_rounds(
    writer: &PackfileStorage,
    wal: &std::path::Path,
    collection: &[u8; 16],
    mut after_sync: impl FnMut(u8),
) -> usize {
    let mut last_base = Journal::scan_read_only(wal).unwrap().base_lsn;
    let mut advances: usize = 0;
    for i in 0u8..40 {
        let key = [0x80u8.wrapping_add(i); 16];
        writer
            .put(
                collection,
                &key,
                &NodeData::new(bytes::Bytes::from(vec![i; 8])),
            )
            .unwrap();
        writer.sync().unwrap();
        after_sync(i);
        let base = Journal::scan_read_only(wal).unwrap().base_lsn;
        if base > last_base {
            advances = advances.saturating_add(1);
            last_base = base;
        }
    }
    advances
}

/// A reader streaming `get_read_committed` must not stop the writer's sync from
/// advancing the checkpoint and reclaiming the journal. Transient `WouldBlock`
/// is allowed for the reader; a gap or wrong value is not. The reader starts
/// before the first reclaim and must acknowledge each round's newly committed
/// value before the writer continues. This coordinates interleaving between
/// rounds; it does not force a read to run inside a reclaim.
#[test]
fn streaming_read_committed_does_not_hold_back_reclaim() {
    use std::sync::atomic::{AtomicBool, AtomicU8};
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    struct StopOnDrop<'a>(&'a AtomicBool);
    impl Drop for StopOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let ReclaimFixture {
        writer,
        reader,
        wal,
        collection,
        seed_key,
    } = open_reclaim_fixture("read_committed_stream_vs_reclaim");

    let stop = Arc::new(AtomicBool::new(false));
    // A writer panic must still wake the reader before unwinding.
    let _stop_on_drop = StopOnDrop(stop.as_ref());
    let published = Arc::new(AtomicU8::new(0));
    let acknowledged = Arc::new(AtomicU8::new(0));
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let handle = {
        let reader = Arc::clone(&reader);
        let stop = Arc::clone(&stop);
        let published = Arc::clone(&published);
        let acknowledged = Arc::clone(&acknowledged);
        std::thread::spawn(move || {
            let mut announced = false;
            while !stop.load(Ordering::Acquire) {
                let newest = published.load(Ordering::Acquire);
                let mut keys = vec![seed_key];
                if newest > 0 {
                    keys.push([0x80u8.wrapping_add(newest - 1); 16]);
                }
                match reader.get_read_committed(&collection, &keys) {
                    Ok(values) => {
                        assert_eq!(
                            values[0].as_ref().map(|data| data.bytes.as_ref()),
                            Some(&b"seed"[..]),
                            "a streamed read must never observe a hole"
                        );
                        if newest > 0 {
                            let expected = [newest - 1; 8];
                            assert_eq!(
                                values[1].as_ref().map(|data| data.bytes.as_ref()),
                                Some(&expected[..]),
                                "a streamed reader must see the newly committed value"
                            );
                            // Acknowledge the exact round whose key was
                            // validated, so the writer cannot mistake an older
                            // in-flight read for progress on this round. The
                            // update is monotonic because rounds only advance.
                            acknowledged.fetch_max(newest, Ordering::Release);
                        }
                        if !announced {
                            let _ = started_tx.send(());
                            announced = true;
                        }
                    }
                    // Bounded-retry classification under a racing reclaim.
                    Err(StorageError::WouldBlock(_)) => {}
                    Err(err) => panic!("unexpected read error: {err}"),
                }
            }
        })
    };

    // The reader must be live before the first reclaim, not merely at some
    // point before the loop stops.
    started_rx
        .recv()
        .expect("reader must complete a read before the writer starts");

    let advances = run_reclaim_rounds(&writer, &wal, &collection, |i| {
        let target = i.wrapping_add(1);
        published.store(target, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(5);
        while acknowledged.load(Ordering::Acquire) < target {
            assert!(
                Instant::now() < deadline,
                "reader did not acknowledge the newly committed value in round {i}"
            );
            std::thread::yield_now();
        }
    });

    stop.store(true, Ordering::Release);
    handle.join().unwrap();

    assert_eq!(
        advances, 40,
        "reclaim must advance the journal base on every round while reads stream"
    );
}

/// The paired no-reader control for the streaming test: the same writer and
/// reclaim setup advances the base repeatedly without any reader attached.
#[test]
fn reclaim_advances_without_a_streaming_reader() {
    let dir = test_dir("read_committed_reclaim_without_reader");
    let wal = dir.join("wal.bin");
    let collection = [0x4Du8; 16];
    let seed_key = [0x01u8; 16];

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &collection,
        &seed_key,
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);
    let (journal, _) = Journal::open(&wal).unwrap();
    drop(journal);

    fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer.journal().unwrap().set_reclaim_trigger_len(1);

    let advances = run_reclaim_rounds(&writer, &wal, &collection, |_| {});
    assert_eq!(
        advances, 40,
        "reclaim must advance the journal base on every round without a reader"
    );
}

#[test]
fn read_committed_reload_skips_the_exact_pack_gate() {
    let dir = test_dir("read_committed_reload_skip_gate");
    let wal = dir.join("wal.bin");
    let collection = [0x4Bu8; 16];
    let first = [0x31u8; 16];
    let second = [0x32u8; 16];
    let third = [0x33u8; 16];

    // Durable seed, then an empty segment the reader can attach to.
    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x97u8; 16],
        &[0x97u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);
    let (journal, _) = Journal::open(&wal).unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();

    // Force the writer's next sync to write a full checkpoint so coverage
    // advances and the segment is reclaimed through it.
    fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &collection,
            &first,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    writer.sync().unwrap();
    let checkpoint =
        crate::index::checkpoint::read_checkpoint(&PackfileStorage::index_checkpoint_path(&dir))
            .unwrap();
    assert_eq!(checkpoint.covered_lsn, 1);

    // A synced second record extends the delta log.
    writer
        .put(
            &collection,
            &second,
            &NodeData::new(bytes::Bytes::from_static(b"second")),
        )
        .unwrap();
    writer.sync().unwrap();

    // A third record is appended (eagerly) but never synced, so the live
    // packs grow past the delta log's tail. An exact-pack gate would reject
    // the checkpoint here and fail the read closed; the read-journal reload
    // must skip that gate and let the overlay supply the suffix.
    writer
        .put(
            &collection,
            &third,
            &NodeData::new(bytes::Bytes::from_static(b"third")),
        )
        .unwrap();

    // The relaxation is scoped to the read-journal reload: a normal open
    // runs `ReloadMode::Strict` and must still reject the checkpoint the
    // eager append has outgrown, falling back to a full rescan rather than
    // trusting a stale fingerprint.
    let strict_reader = PackfileStorage::open_read_only(dir.clone()).unwrap();
    assert_eq!(
        strict_reader.open_timings().unwrap().path,
        OpenPath::FullScan,
        "a strict open must not accept a checkpoint the live packs have outgrown"
    );

    let read_committed = store
        .get_read_committed(&collection, &[first, second, third])
        .unwrap();
    assert!(
        store.stats().read_reloads >= 1,
        "the reclaim must have driven the read-journal reload path"
    );
    for (value, expected) in read_committed
        .iter()
        .zip([&b"first"[..], b"second", b"third"])
    {
        assert_eq!(
            value.as_ref().map(|data| data.bytes.as_ref()),
            Some(expected),
            "every committed record must be visible after a gated reload"
        );
    }
}

#[test]
fn repack_persists_checkpoint_so_read_journal_reload_survives_retirement() {
    // Repack moves a collection's records into a fresh destination shard
    // and retires the old one once nothing else references it. A reader
    // reloading from the checkpoint afterward must see the new shard
    // layout — otherwise it reloads a checkpoint whose index still names
    // a shard repack already unlinked, and the read fails closed.
    let dir = test_dir("repack_persists_checkpoint");
    let wal = dir.join("wal.bin");
    let collection = [0x51u8; 16];
    let node = [0x61u8; 16];

    // `collection` is the only collection in this store, so its shard is
    // never shared with anything else: repack's retirement of the
    // now-empty source shard actually unlinks the file, rather than
    // leaving it alive because another collection still references it.
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &collection,
            &node,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    writer.sync().unwrap();
    let before =
        crate::index::checkpoint::read_checkpoint(&PackfileStorage::index_checkpoint_path(&dir))
            .unwrap();
    assert_eq!(before.covered_lsn, 1);

    // Repack `collection`: it moves `node` into a fresh non-source shard
    // and, since no other collection references the old one, retires
    // (unlinks) it.
    writer
        .repack_collection_reachable(&collection, |_hash, _data| Vec::new())
        .unwrap();

    let after =
        crate::index::checkpoint::read_checkpoint(&PackfileStorage::index_checkpoint_path(&dir))
            .unwrap();
    assert_eq!(
        after.covered_lsn, before.covered_lsn,
        "repack must carry the checkpoint's covered_lsn forward unchanged, not reset it"
    );

    // Open a reader only now, after retirement already unlinked the
    // source shard: it must never hold an open handle to the retired
    // file, or the read would trivially keep succeeding through the
    // stale-but-still-open fd (Linux keeps an unlinked file's bytes
    // readable through any fd opened before the unlink) and the test
    // would not actually exercise the checkpoint staleness at all.
    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();

    // Drive the checkpoint reload directly rather than through
    // get_read_committed: the journal overlay can serve a still-covered
    // record straight from its segment without ever touching the index,
    // which would leave this test unable to distinguish a correct reload
    // from a mismatched one. reload_index_from_checkpoint is what
    // discovers the live shard set and must succeed against the
    // checkpoint repack just wrote.
    assert!(
        store.reload_index_from_checkpoint(),
        "reload must succeed against the checkpoint repack persisted, not a stale one \
         naming a shard repack already unlinked"
    );
}

#[test]
fn repack_persisted_checkpoint_reload_resolves_record_by_post_repack_offset() {
    let dir = test_dir("repack_persists_checkpoint_read");
    let wal = dir.join("wal.bin");
    let collection = [0x51u8; 16];
    let node = [0x61u8; 16];

    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &collection,
            &node,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    writer.sync().unwrap();
    writer
        .repack_collection_reachable(&collection, |_hash, _data| Vec::new())
        .unwrap();

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();
    assert!(store.reload_index_from_checkpoint());

    let got = store.get(&collection, &node).unwrap();
    assert_eq!(
        got.map(|data| data.bytes.to_vec()),
        Some(b"first".to_vec()),
        "the reloaded index must resolve the record through its post-repack shard offset"
    );
}

/// Coverage for a post-repack delta epoch over *existing* pack identities:
/// a delta written after repack's fresh checkpoint must replay for a cold
/// reader and resolve through the checkpoint's pack table, not the
/// reader's own shard numbering.
///
/// `repack_collection_reachable` persists a checkpoint (C1) naming the
/// post-retirement pack set, so the pre-retirement delta epoch is retired
/// with it. A later `sync_all` appends a fresh epoch continuing C1; this
/// test pins that a cold open *replays* that epoch (nonzero `delta_replay`,
/// not a checkpoint rewrite that already included `third`) and returns all
/// three records.
///
/// `third` must be durably synced, not merely shard-flushed: only a sync
/// persists the index. An uncommitted record is invisible to checkpoint
/// replay and recoverable only by a fallback full scan — a different
/// property, and the one the previous version of this test accidentally
/// measured.
///
/// Out of scope: a delta frame referencing a pack created *after* C1 (a
/// pack absent from C1's pack table), and any claim that a delta-side
/// `SlotBinding` is unnecessary.
#[test]
fn post_repack_delta_epoch_replays_for_a_cold_reader() {
    let dir = test_dir("delta_across_retirement");
    let wal = dir.join("wal.bin");
    let collection = [0x71u8; 16];
    let first = [0x81u8; 16];
    let second = [0x82u8; 16];
    let third = [0x83u8; 16];

    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();

    // Commit enough that a checkpoint lands and rotates the delta epoch.
    writer
        .put(
            &collection,
            &first,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    writer.sync().unwrap();

    // A post-checkpoint write leaves a delta epoch whose base is the
    // current checkpoint and whose tail names the current pack set.
    writer
        .put(
            &collection,
            &second,
            &NodeData::new(bytes::Bytes::from_static(b"second")),
        )
        .unwrap();
    writer.sync_all().unwrap();

    // Repack moves the collection's records into a fresh destination shard
    // and unlinks the source. The writer's slot table now has a hole, so a
    // fresh reader's `discover_shards` will not reproduce the writer's
    // numbering. Repack persists a checkpoint for the new layout.
    writer
        .repack_collection_reachable(&collection, |_hash, _data| Vec::new())
        .unwrap();

    // Commit `third` into the delta epoch continuing the post-repack
    // checkpoint. A shard flush alone would not persist the index.
    writer
        .put(
            &collection,
            &third,
            &NodeData::new(bytes::Bytes::from_static(b"third")),
        )
        .unwrap();
    writer.sync_all().unwrap();
    drop(writer);

    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();
    reader.enable_read_journal(&wal).unwrap();
    let timings = reader
        .stats()
        .last_open_timings
        .expect("open must record timings");
    // The post-repack checkpoint and its delta epoch must both validate, so
    // the cold open takes the checkpoint fast path rather than a full scan.
    assert_eq!(
        timings.path,
        OpenPath::Checkpoint,
        "the post-repack checkpoint and the epoch continuing it must be usable"
    );
    // Prove the records below come from a gated delta replay, not from a
    // checkpoint rewrite that already included `third`. This is a
    // deterministic count, unlike the `delta_replay` duration.
    assert!(
        timings.delta_replay_operations > 0,
        "cold open must have replayed the post-repack delta epoch: {timings:?}"
    );
    assert_eq!(
        timings.full_scan,
        Duration::ZERO,
        "cold open must not have fallen back to a full scan"
    );

    // All three records must resolve to their exact bytes through the
    // replayed delta — never to a wrong shard's bytes.
    for (id, expected) in [
        (first, &b"first"[..]),
        (second, &b"second"[..]),
        (third, &b"third"[..]),
    ] {
        let data = reader
            .get(&collection, &id)
            .unwrap()
            .expect("record must exist");
        assert_eq!(data.bytes.as_ref(), expected);
    }
}

#[test]
fn repack_persists_checkpoint_so_fresh_cold_open_survives_retirement() {
    // Same failure shape as the read-journal test above, but through the
    // *plain* open() path and no journal at all. After repack, the
    // checkpoint's pack set is exactly the live pack set (one pack), so
    // a fresh open's fingerprint matches exactly and the exact-pack gate
    // takes no action (replay_needed is false) — the checkpoint's raw
    // index slots are trusted directly. A brand-new reader's own
    // discover_shards, seeing only that one surviving pack from an
    // empty slot table, assigns it local slot 0; the checkpoint's index
    // still names the writer's slot 1 (assigned before the original
    // slot-0 shard was retired). Without the pack-table remap, get()
    // resolves against the wrong (nonexistent, for this reader) slot.
    let dir = test_dir("repack_persists_checkpoint_cold_open");
    let collection = [0x52u8; 16];
    let node = [0x62u8; 16];

    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer
        .put(
            &collection,
            &node,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    writer.sync().unwrap();

    writer
        .repack_collection_reachable(&collection, |_hash, _data| Vec::new())
        .unwrap();
    drop(writer);

    // Fresh process-equivalent open: no history, no shard ever open
    // before this point, so this reader's own discover_shards renumbers
    // from scratch.
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    let got = reopened.get(&collection, &node).unwrap();
    assert_eq!(
        got.map(|data| data.bytes.to_vec()),
        Some(b"first".to_vec()),
        "a fresh cold open after repack must resolve the record through \
         the checkpoint's pack table, not the writer's raw (unstable) slot number"
    );
}

#[test]
fn open_read_committed_serves_the_overlay_in_one_call() {
    let dir = test_dir("open_read_committed");
    let wal = dir.join("wal.bin");
    let collection = [0x4Au8; 16];
    let node = [0x21u8; 16];

    // A shard must exist before a read-only open will succeed.
    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x96u8; 16],
        &[0x96u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    // A committed group in the writer's segment that was never synced into
    // the packs: the durable API cannot see it, only the overlay can.
    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: node,
            payload: b"committed".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let plain = PackfileStorage::open_read_only(dir.clone()).unwrap();
    assert!(
        plain.get(&collection, &node).unwrap().is_none(),
        "a plain read-only handle must not see the unsynced committed group"
    );
    drop(plain);

    let store = PackfileStorage::open_read_committed(dir.clone(), &wal).unwrap();
    assert_eq!(
        store.get_read_committed(&collection, &[node]).unwrap()[0]
            .as_ref()
            .map(|data| data.bytes.as_ref()),
        Some(&b"committed"[..]),
        "the one-call handle must serve the committed group from the overlay"
    );
}

#[test]
fn a_read_only_store_cannot_force_a_checkpoint() {
    let dir = test_dir("read_only_force_checkpoint");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0x21),
            &NodeData::new(bytes::Bytes::from_static(b"x")),
        )
        .unwrap();
    store.sync_all().unwrap();
    drop(store);

    let checkpoint_path = PackfileStorage::index_checkpoint_path(&dir);
    let before = fs::read(&checkpoint_path).unwrap();
    let reader = PackfileStorage::open_read_only(dir).unwrap();
    for result in [
        reader.force_index_checkpoint(),
        reader.force_index_checkpoint_detached(),
    ] {
        let error = result.unwrap_err();
        assert!(
            matches!(error, StorageError::Unsupported(_)),
            "a read-only handle must refuse the write: {error:?}"
        );
    }
    drop(reader);
    assert_eq!(
        fs::read(&checkpoint_path).unwrap(),
        before,
        "a refused force must not rewrite the checkpoint"
    );
}

#[test]
fn force_index_checkpoint_rewrites_with_and_without_pending_delta() {
    let dir = test_dir("force_index_checkpoint");
    let wal = dir.join("wal.bin");
    let checkpoint_path = PackfileStorage::index_checkpoint_path(&dir);
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&wal).unwrap();

    // The pool creates its first pack lazily, so that first write changes the
    // pack set and takes a full checkpoint. Do it up front so the steps below
    // start from a steady state.
    store
        .put(
            &TEST_COLLECTION,
            &[0x10; 16],
            &NodeData::new(bytes::Bytes::from_static(b"w")),
        )
        .unwrap();
    assert!(
        !dir.join("journal.required").exists(),
        "a standalone journal must not mark the pool as requiring a shared WAL"
    );
    let journal = store.journal().expect("journal enabled");
    let target = journal.published_lsn();
    assert!(target > journal.committed_lsn());
    store.force_index_checkpoint().unwrap();
    assert!(journal.committed_lsn() >= target);

    // Empty delta log: no further mutations yet. A normal sync would be a
    // no-op; forcing still writes a checkpoint at the current coverage.
    let empty = crate::index::checkpoint::read_checkpoint(&checkpoint_path).unwrap();
    assert_eq!(empty.covered_lsn, target);

    // Non-empty delta: the put commits a journal group, and sync_all takes
    // the delta fast path, which does not advance checkpoint coverage.
    store
        .put(
            &TEST_COLLECTION,
            &[0x11; 16],
            &NodeData::new(bytes::Bytes::from_static(b"x")),
        )
        .unwrap();
    store.sync_all().unwrap();
    let after_sync = crate::index::checkpoint::read_checkpoint(&checkpoint_path).unwrap();
    assert_eq!(
        after_sync.covered_lsn, empty.covered_lsn,
        "a delta append must not advance checkpoint coverage"
    );

    // Forcing must take the full-rewrite path and record the committed
    // journal tail. Read the tail from the journal rather than hardcoding
    // an LSN, so this survives any change to how the first mutation is
    // numbered.
    let committed = store.journal().expect("journal enabled").committed_lsn();
    assert!(
        committed > after_sync.covered_lsn,
        "the put must have committed past the loaded coverage"
    );
    store.force_index_checkpoint().unwrap();
    let forced = crate::index::checkpoint::read_checkpoint(&checkpoint_path).unwrap();
    assert_eq!(
        forced.covered_lsn, committed,
        "force must advance coverage to the committed journal tail"
    );
}

#[test]
fn detached_force_checkpoint_counts_like_the_synchronous_fallback() {
    let dir = test_dir("detached_force_checkpoint_metric");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(dir.join("wal.bin")).unwrap();

    // Background off: the detached call falls back to the synchronous path,
    // which counts the write it performed.
    store
        .put(
            &TEST_COLLECTION,
            &[0x22; 16],
            &NodeData::new(bytes::Bytes::from_static(b"y")),
        )
        .unwrap();
    let before = store.stats().checkpoint_writes;
    store.force_index_checkpoint_detached().unwrap();
    assert_eq!(store.stats().checkpoint_writes - before, 1);

    // Background on: the tail runs detached, but the write must still be
    // counted so the reported total does not depend on that setting.
    store
        .put(
            &TEST_COLLECTION,
            &[0x23; 16],
            &NodeData::new(bytes::Bytes::from_static(b"z")),
        )
        .unwrap();
    store.set_background_checkpoint(true);
    let before = store.stats().checkpoint_writes;
    store.force_index_checkpoint_detached().unwrap();
    store.wait_for_checkpoint();
    assert_eq!(
        store.stats().checkpoint_writes - before,
        1,
        "a detached forced checkpoint must count like the synchronous one"
    );
}

#[test]
fn persist_index_checkpoint_reports_whether_it_wrote() {
    let dir = test_dir("persist_checkpoint_reports_write");
    let store = PackfileStorage::open(dir).unwrap();

    // A fresh store opens structurally invalidated, so the first checkpoint
    // writes; a second with nothing dirty must report that no write
    // happened (a concurrent sync may have consumed the dirty flag first).
    assert!(store.persist_index_checkpoint().unwrap());
    assert!(!store.persist_index_checkpoint().unwrap());

    store
        .put(
            &TEST_COLLECTION,
            &[0x24; 16],
            &NodeData::new(bytes::Bytes::from_static(b"w")),
        )
        .unwrap();
    assert!(store.persist_index_checkpoint().unwrap());
    assert!(!store.persist_index_checkpoint().unwrap());
}

#[test]
fn reset_has_coverage_gap_is_a_pure_base_jump() {
    // A fully reclaimed segment carries no groups, only a moved base LSN.
    // Keying the gap check off the first group would miss it entirely.
    let header_only = crate::journal::Scan {
        groups: Vec::new(),
        valid_len: 0,
        truncated_tail: false,
        base_lsn: 3,
        base_sequence: 1,
        consumed_tail: Vec::new(),
        group_ends: Vec::new(),
        created: false,
    };
    let per_pool = |covered: u64| ReadJournal::empty(std::path::PathBuf::new(), covered, None);
    let shared = |covered: u64| {
        ReadJournal::empty(
            std::path::PathBuf::new(),
            covered,
            Some(crate::layout::ShardType::State),
        )
    };
    // The base jumped from covered + 1 = 2 to 3, so the reclaimed prefix may
    // hold a frame this reader lacks. Both layouts must ask for a reload;
    // whether the jump is a real gap for this pool is decided after the
    // reload, not by inspecting the surviving groups. A previous check that
    // looked for this pool's frames in those groups both missed reclaimed
    // frames (silent staleness) and rejected valid frames when another pool
    // opened the gap.
    assert!(per_pool(1).reset_has_coverage_gap(&header_only));
    assert!(shared(1).reset_has_coverage_gap(&header_only));
    // covered + 1 reaches the base, so nothing at or below covered moved.
    assert!(!per_pool(2).reset_has_coverage_gap(&header_only));
    assert!(!shared(2).reset_has_coverage_gap(&header_only));
    assert!(
        !per_pool(0).reset_has_coverage_gap(&crate::journal::Scan::empty()),
        "a missing/short segment reports base 0 and is not a gap"
    );
}

#[test]
fn read_committed_overlay_picks_up_groups_appended_after_the_first_scan() {
    let dir = test_dir("read_committed_tail");
    let wal = dir.join("wal.bin");
    let collection = [0x46u8; 16];
    let first = [0x0cu8; 16];
    let second = [0x0du8; 16];

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x97u8; 16],
        &[0x97u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: first,
            payload: b"first".to_vec(),
        }])
        .unwrap();

    // Open the overlay now, so its first scan stops at the first group.
    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();
    assert!(store.get_read_committed(&collection, &[first]).unwrap()[0].is_some());

    // A later append must be picked up by the incremental tail scan.
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: second,
            payload: b"second".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let read_committed = store.get_read_committed(&collection, &[second]).unwrap();
    assert_eq!(
        read_committed[0].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"second"[..])
    );
}

/// The publish-signal gate: a worker whose writer published nothing since
/// the last refresh must skip the `fs::metadata` refresh entirely, and must
/// still observe the next published group. This is the zero-staleness fast
/// path that replaces the per-call stat.
#[test]
fn read_committed_publish_signal_skips_the_stat_until_a_group_is_published() {
    let dir = test_dir("read_committed_publish_signal");
    let wal = dir.join("wal.bin");
    let collection = [0x51u8; 16];
    let first = [0x11u8; 16];
    let second = [0x12u8; 16];

    // Seed a durable shard so the read-only handle can open.
    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x98u8; 16],
        &[0x98u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    // The writer opens the journal, which creates the publish signal, then
    // publishes one group through the coordinator (the real write path).
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &collection,
            &first,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();

    let store = PackfileStorage::open_read_committed(dir.clone(), &wal).unwrap();
    assert!(store.read_journal_publish_signal_active());
    assert!(store.get_read_committed(&collection, &[first]).unwrap()[0].is_some());
    let baseline = store.read_journal_stat_checks();

    // No publish since the last refresh: the gate must serve the overlay
    // without another stat.
    assert!(store.get_read_committed(&collection, &[first]).unwrap()[0].is_some());
    assert_eq!(
        store.read_journal_stat_checks(),
        baseline,
        "an unchanged publish generation must skip the stat"
    );

    // A new group advances the generation, so the next read must rescan and
    // observe it.
    writer
        .put(
            &collection,
            &second,
            &NodeData::new(bytes::Bytes::from_static(b"second")),
        )
        .unwrap();
    assert!(store.get_read_committed(&collection, &[second]).unwrap()[0].is_some());
    assert!(store.stats().read_refresh_bytes > 0);
    assert_eq!(
        store.read_journal_stat_checks(),
        baseline + 1,
        "a published group must force exactly one stat refresh"
    );
}

fn ten_record_fixture() -> Vec<(NodeId, NodeData)> {
    (0..10u8)
        .map(|i| {
            let mut id = [0u8; 16];
            id[0] = i;
            id[8..12].copy_from_slice(&u32::from(i).saturating_add(1).to_le_bytes());
            (id, NodeData::new(bytes::Bytes::from(format!("node {i}"))))
        })
        .collect()
}

#[test]
fn test_put_and_get() {
    let dir = test_dir("putget");
    let store = PackfileStorage::open(dir).unwrap();

    let id = [0x42u8; 16];
    let data = NodeData::new(bytes::Bytes::from_static(b"hello world"));

    store.put(&TEST_COLLECTION, &id, &data).unwrap();
    let got = store.get(&TEST_COLLECTION, &id).unwrap().unwrap();
    assert_eq!(got.bytes, data.bytes);
}

#[test]
fn reopened_index_keeps_distinct_same_tag_entries() {
    let dir = test_dir("reopen_same_tag");
    let mut first = [0u8; 16];
    first[8] = 0x42;
    first[15] = 1;
    let mut second = first;
    second[15] = 2;

    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &first,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    store.sync_all().unwrap();
    drop(store);

    // The checkpoint has only slots, no retained full identities. The
    // second write must hydrate the same-tag candidate and continue its
    // probe, rather than replacing the first record's only location.
    let reopened = PackfileStorage::open(dir).unwrap();
    reopened
        .put(
            &TEST_COLLECTION,
            &second,
            &NodeData::new(bytes::Bytes::from_static(b"second")),
        )
        .unwrap();
    assert!(reopened.get(&TEST_COLLECTION, &first).unwrap().is_some());
    assert!(reopened.get(&TEST_COLLECTION, &second).unwrap().is_some());
}

#[test]
fn checkpoint_index_growth_recovers_hashes_from_indexed_frames() {
    // A batch large enough to be a "real" collection. The checkpoint
    // this reopen loads stores locations but not home hashes, so
    // growing it (via the `put_many` call below) used to rescan every
    // pack for this collection instead of recovering hashes from the
    // indexed delta frames.
    const ENTRIES: usize = 3_072;
    let dir = test_dir("checkpoint_growth_recovery");
    let store = PackfileStorage::open(dir.clone())
        .unwrap()
        .with_append_policy(crate::shard::AppendPolicy::buffered());
    let entries: Vec<_> = (0..ENTRIES)
        .map(|i| {
            let mut id = [0u8; 16];
            let mixed = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            id[..8].copy_from_slice(&mixed.to_be_bytes());
            id[8] = u8::try_from((i >> 16) & 0xFF).unwrap();
            id[9] = u8::try_from((i >> 8) & 0xFF).unwrap();
            id[10] = u8::try_from(i & 0xFF).unwrap();
            (id, NodeData::new(bytes::Bytes::from_static(b"payload")))
        })
        .collect();
    store.put_many(&TEST_COLLECTION, &entries).unwrap();
    store.sync_all().unwrap();
    drop(store);

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    let checkpoint_index = reopened
        .generation(&TEST_COLLECTION)
        .expect("checkpoint collection exists");
    assert!(!checkpoint_index.index.is_mmap_backed());
    let grown = checkpoint_index.index.grow().expect("4K index can grow");
    assert_eq!(grown.len(), ENTRIES);
    for (id, _) in &entries {
        assert!(grown.lookup(id).is_some(), "recovered hash remains indexed");
    }
    drop(checkpoint_index);

    // Exercise the actual put_many growth path too. `insert_index` fails
    // closed once `len >= capacity * 3 / 4`; the decoded bucket snapshot
    // retains the fingerprints and locators needed for an in-memory grow.
    // Compute the threshold from the checkpoint's
    // actual on-disk capacity and add enough unique post-reopen entries
    // to be certain we cross it, instead of relying on one extra record
    // that may land comfortably under it.
    let checkpoint_capacity = u64::from(
        reopened
            .generation(&TEST_COLLECTION)
            .expect("checkpoint collection exists")
            .index
            .capacity(),
    );
    let threshold = checkpoint_capacity * 3 / 4;
    // Add enough unique entries to certainly cross the threshold,
    // regardless of exactly how much headroom the checkpoint's
    // persisted capacity happens to have.
    let needed = threshold.saturating_sub(u64::try_from(ENTRIES).unwrap_or(0)) + 64;
    let extra_entries: Vec<_> = (0..needed)
        .map(|i| {
            let mut id = [0xA5; 16];
            id[..8].copy_from_slice(&i.to_be_bytes());
            (id, NodeData::new(bytes::Bytes::from_static(b"extra")))
        })
        .collect();
    reopened.put_many(&TEST_COLLECTION, &extra_entries).unwrap();
    let grown_capacity = reopened
        .generation(&TEST_COLLECTION)
        .expect("collection still exists")
        .index
        .capacity();
    assert!(
        u64::from(grown_capacity) > checkpoint_capacity,
        "put_many must have grown the index past its checkpoint capacity"
    );
    for (id, _) in &extra_entries {
        assert!(reopened.get(&TEST_COLLECTION, id).unwrap().is_some());
    }
    assert!(reopened
        .get(&TEST_COLLECTION, &entries[0].0)
        .unwrap()
        .is_some());
}

/// A writable open must not silently skip a corrupt pack and publish a
/// partial index. The caller needs an error so it can repair or restore
/// the pack before accepting writes.
#[test]
fn test_writable_open_rejects_corrupt_pack_instead_of_skipping_it() {
    let dir = test_dir("open_corrupt_pack");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let id = distinct_id(0x42);
    store
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"payload")),
        )
        .unwrap();
    // Commit the buffered frame so the tamper below actually overwrites
    // on-disk bytes (the record is otherwise only in the append buffer).
    store.sync_all().unwrap();
    let path = store.shards.active_shard().path.clone();
    drop(store);

    let mut bytes = fs::read(&path).unwrap();
    let payload_byte = crate::packfile::HEADER_LEN + 4 + crate::packfile::FRAME_FIXED_LEN as usize;
    bytes[payload_byte] ^= 0xff;
    fs::write(path, bytes).unwrap();

    assert!(PackfileStorage::open(dir).is_err());
}

/// Full and `WriteOnly` keep writing real CRCs, so a reopen scan still
/// verifies them: a physically tampered pack must fail to reopen.
/// `Disabled` frames carry no checksum, so a tampered pack reopens and
/// the engine serves the corrupted bytes as data.
#[test]
fn test_checksum_policy_gates_verification_on_reopen_scan() {
    for (policy, expect_reopen_ok) in [
        (crate::packfile::ChecksumPolicy::Full, false),
        (crate::packfile::ChecksumPolicy::WriteOnly, false),
        (crate::packfile::ChecksumPolicy::Disabled, true),
    ] {
        let dir = test_dir(&format!("checksum_policy_reopen_{policy:?}"));
        {
            let store = PackfileStorage::open_with_policies(dir.clone(), true, policy).unwrap();
            let id = distinct_id(0x52);
            store
                .put(
                    &TEST_COLLECTION,
                    &id,
                    &NodeData::new(bytes::Bytes::from_static(b"tamper target")),
                )
                .unwrap();
            let (slot, offset) = store
                .generation(&TEST_COLLECTION)
                .unwrap()
                .index
                .lookup(&id)
                .expect("just-written record must be indexed");
            // Tampering happens on-disk: commit the buffered frame so the
            // tamper site computed from `offset` actually lands in the file.
            store.sync_all().unwrap();
            let path = store.shards.get_shard(slot).unwrap().path.clone();
            drop(store);

            let mut bytes = fs::read(&path).unwrap();
            let payload_byte = usize::try_from(offset)
                .expect("u64 offset fits usize on any supported host")
                .saturating_add(4)
                .saturating_add(crate::packfile::FRAME_FIXED_LEN as usize);
            assert!(payload_byte < bytes.len(), "tamper site must be in-file");
            bytes[payload_byte] ^= 0xff;
            bytes[payload_byte + 1] ^= 0x0f;
            fs::write(path, bytes).unwrap();
        }

        if expect_reopen_ok {
            let store = PackfileStorage::open_with_policies(dir, true, policy).unwrap();
            let got = store
                .get(&TEST_COLLECTION, &distinct_id(0x52))
                .unwrap()
                .expect("Disabled reopen must serve the record");
            assert_eq!(
                got.bytes.as_ref().len(),
                b"tamper target".len(),
                "payload frame must still decode"
            );
        } else {
            let reopened = PackfileStorage::open_with_policies(dir.clone(), true, policy);
            match reopened {
                Ok(_) => panic!("reopen scan must reject a tampered pack"),
                Err(err) => {
                    assert!(
                        matches!(err, std::io::Error { .. }),
                        "expected I/O error from scan_and_recover, got {err:?}"
                    );
                }
            }
            // Remove the trusted checkpoint to exercise the read-only
            // full-scan fallback. A valid checkpoint deliberately avoids
            // scanning frames and verifies them lazily on lookup.
            fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();
            let read_only = PackfileStorage::open_read_only_with_policies(dir, policy);
            assert!(
                read_only.is_err(),
                "read-only recovery must fail closed instead of omitting a corrupt shard"
            );
        }
    }
}

#[test]
fn test_read_survives_append_after_mmap_established() {
    let dir = test_dir("stale_mmap_regression");
    let store = PackfileStorage::open(dir).unwrap();

    let a = [0xAAu8; 16];
    let b = [0xBBu8; 16];
    let data_a = NodeData::new(bytes::Bytes::from_static(b"aaaa"));
    let data_b = NodeData::new(bytes::Bytes::from_static(b"bbbb"));

    store.put(&TEST_COLLECTION, &a, &data_a).unwrap();

    if let Some(gen) = store.generation(&TEST_COLLECTION) {
        gen.cache.clear();
    }
    let got_a = store.get(&TEST_COLLECTION, &a).unwrap();
    assert_eq!(got_a.unwrap().bytes, data_a.bytes);

    store.put(&TEST_COLLECTION, &b, &data_b).unwrap();

    if let Some(gen) = store.generation(&TEST_COLLECTION) {
        gen.cache.clear();
    }
    let got_b = store.get(&TEST_COLLECTION, &b).unwrap();
    assert_eq!(got_b.expect("B must be found").bytes, data_b.bytes);
}

#[test]
fn test_get_not_found() {
    let dir = test_dir("notfound");
    let store = PackfileStorage::open(dir).unwrap();
    assert!(store.get(&TEST_COLLECTION, &[0x00; 16]).unwrap().is_none());
}

#[test]
fn test_cache_hit() {
    let dir = test_dir("cachehit");
    let store = PackfileStorage::open(dir).unwrap();

    let id = [0x01u8; 16];
    let data = NodeData::new(bytes::Bytes::from_static(b"cached"));

    store.put(&TEST_COLLECTION, &id, &data).unwrap();

    // Writes populate the decoded cache under the shared byte budget, so a
    // repeated read is a hit.
    let gen = store.generation(&TEST_COLLECTION).unwrap();
    assert_eq!(gen.cache.len(), 1);

    let _ = store.get(&TEST_COLLECTION, &id).unwrap();
    assert_eq!(gen.cache.hits(), 1);

    let _ = store.get(&TEST_COLLECTION, &id).unwrap();
    assert_eq!(gen.cache.hits(), 2);
}

#[test]
fn test_cold_get_does_not_populate_lru() {
    let dir = test_dir("cold_get_no_lru_insert");
    let store = PackfileStorage::open(dir).unwrap();
    let id = [0x01u8; 16];
    store
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"mmap-backed")),
        )
        .unwrap();

    let gen = store.generation(&TEST_COLLECTION).unwrap();
    gen.cache.clear();
    assert!(store.get(&TEST_COLLECTION, &id).unwrap().is_some());
    assert_eq!(gen.cache.len(), 0);
}

#[test]
fn test_delete_collection() {
    let dir = test_dir("delete");
    let store = PackfileStorage::open(dir).unwrap();

    let id = [0x01u8; 16];
    let data = NodeData::new(bytes::Bytes::from_static(b"collection data"));

    store.put(&OTHER_COLLECTION, &id, &data).unwrap();
    assert!(store
        .index_tables
        .read()
        .collection_disk_bytes
        .values()
        .any(|collections| collections.contains_key(&OTHER_COLLECTION)));

    store.delete_collection(&OTHER_COLLECTION).unwrap();
    assert!(store.get(&OTHER_COLLECTION, &id).unwrap().is_none());
    assert!(store.generation(&OTHER_COLLECTION).is_none());
    assert!(!store
        .index_tables
        .read()
        .collection_disk_bytes
        .values()
        .any(|collections| collections.contains_key(&OTHER_COLLECTION)));
}

#[test]
fn test_delete_collection_does_not_resurrect_on_reopen() {
    let dir = test_dir("delete_no_resurrect");

    let id = [0x01u8; 16];
    let data = NodeData::new(bytes::Bytes::from_static(b"collection data"));

    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store.put(&OTHER_COLLECTION, &id, &data).unwrap();
        store.delete_collection(&OTHER_COLLECTION).unwrap();
        store.sync_all().unwrap();
    }

    // Reopen from scratch: the on-disk deleted.collections marker must make
    // the startup scan skip OTHER_COLLECTION's leftover packfile records,
    // rather than resurrecting them into a fresh index.
    let store = PackfileStorage::open(dir).unwrap();
    assert!(store.get(&OTHER_COLLECTION, &id).unwrap().is_none());
    assert!(store.generation(&OTHER_COLLECTION).is_none());
}

#[test]
fn test_delete_collection_clears_live_roots() {
    let dir = test_dir("delete_live_roots");
    let store = PackfileStorage::open(dir).unwrap();

    let id = [0x01u8; 16];
    store
        .put(
            &OTHER_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"x")),
        )
        .unwrap();
    store.set_live_roots(&OTHER_COLLECTION, vec![id]);
    assert!(store.live_roots.read().contains_key(&OTHER_COLLECTION));

    store.delete_collection(&OTHER_COLLECTION).unwrap();
    assert!(!store.live_roots.read().contains_key(&OTHER_COLLECTION));
}

#[test]
fn test_batch_put_get() {
    let dir = test_dir("batch");
    let store = PackfileStorage::open(dir).unwrap();

    let entries = ten_record_fixture();

    assert_eq!(
        store.put_many(&TEST_COLLECTION, &entries).unwrap(),
        10,
        "put_many reports every committed entry"
    );
    assert_eq!(
        store.put_many(&TEST_COLLECTION, &[]).unwrap(),
        0,
        "an empty batch commits nothing"
    );

    let ids: Vec<NodeId> = entries.iter().map(|(id, _)| *id).collect();
    let results = store.get_many(&TEST_COLLECTION, &ids).unwrap();
    assert_eq!(results.len(), 10);
    for (i, result) in results.iter().enumerate() {
        assert!(result.is_some());
        assert_eq!(result.as_ref().unwrap().bytes, entries[i].1.bytes);
    }
}

#[test]
fn test_get_many_preserves_caller_order_despite_sorted_reads() {
    let dir = test_dir("batch_order");
    let store = PackfileStorage::open(dir).unwrap();

    let entries = ten_record_fixture();
    store.put_many(&TEST_COLLECTION, &entries).unwrap();
    if let Some(gen) = store.generation(&TEST_COLLECTION) {
        gen.cache.clear();
    }

    let mut reversed_ids: Vec<NodeId> = entries.iter().map(|(id, _)| *id).collect();
    reversed_ids.reverse();

    let results = store.get_many(&TEST_COLLECTION, &reversed_ids).unwrap();
    assert_eq!(results.len(), 10);
    for (i, id) in reversed_ids.iter().enumerate() {
        let expected = &entries.iter().find(|(eid, _)| eid == id).unwrap().1;
        assert_eq!(
            results[i].as_ref().expect("record must be found").bytes,
            expected.bytes,
            "result at position {i} must match the id requested at that position"
        );
    }
}

#[test]
fn test_walk_ancestors_stops_at_boundary() {
    let dir = test_dir("walk_basic");
    let store = PackfileStorage::open(dir).unwrap();

    // A -> B -> C -> D -> E, linear chain, edges point to predecessors.
    let ids: Vec<NodeId> = (0..5u8).map(distinct_id).collect();
    for (i, id) in ids.iter().enumerate() {
        let byte = u8::try_from(i).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                id,
                &NodeData::new(bytes::Bytes::from(vec![b'A' + byte])),
            )
            .unwrap();
    }
    let edges = std::collections::HashMap::from([
        (ids[1], vec![ids[0]]),
        (ids[2], vec![ids[1]]),
        (ids[3], vec![ids[2]]),
        (ids[4], vec![ids[3]]),
    ]);
    let extract = |hash: &[u8; 16], _data: &[u8]| edges.get(hash).cloned().unwrap_or_default();

    // frontier=[D], stop_at=[B]: should yield C, D in ancestor-first
    // order — stopping at and excluding B, including the D frontier.
    let walked: Vec<(NodeId, NodeData)> = store
        .walk_ancestors(
            &TEST_COLLECTION,
            &[ids[3]],
            &[ids[1]],
            extract,
            WalkLimits::default(),
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let bytes: Vec<u8> = walked.iter().map(|(_, d)| d.bytes[0]).collect();
    assert_eq!(
        bytes,
        vec![b'C', b'D'],
        "walk must be ancestor-first, excluding the stop_at boundary"
    );

    // Empty stop_at: walks all the way back to the collection's true roots.
    let full: Vec<(NodeId, NodeData)> = store
        .walk_ancestors(
            &TEST_COLLECTION,
            &[ids[4]],
            &[],
            extract,
            WalkLimits::default(),
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let full_bytes: Vec<u8> = full.iter().map(|(_, d)| d.bytes[0]).collect();
    assert_eq!(full_bytes, vec![b'A', b'B', b'C', b'D', b'E']);
}

#[test]
fn test_walk_ancestors_of_an_unknown_collection_is_empty() {
    let dir = test_dir("walk_unknown_collection");
    let store = PackfileStorage::open(dir).unwrap();

    let mut walk = store
        .walk_ancestors(
            &[0x77; 16],
            &[distinct_id(1)],
            &[],
            |_, _| Vec::new(),
            WalkLimits::default(),
        )
        .unwrap();
    assert!(
        walk.next().is_none(),
        "a collection the store has never seen walks to nothing, not an error"
    );
}

#[test]
fn test_walk_ancestors_rejects_a_cyclic_graph() {
    let dir = test_dir("walk_cycle");
    let store = PackfileStorage::open(dir).unwrap();
    let a = distinct_id(1);
    let b = distinct_id(2);
    for id in [a, b] {
        store
            .put(
                &TEST_COLLECTION,
                &id,
                &NodeData::new(bytes::Bytes::from_static(b"cycle")),
            )
            .unwrap();
    }

    // Two nodes that name each other: an event graph must be acyclic, and a
    // corrupt edge set must fail closed instead of looping or ordering nodes
    // that have no valid replay order.
    let extract = |hash: &[u8; 16], _data: &[u8]| {
        if *hash == a {
            vec![b]
        } else {
            vec![a]
        }
    };
    let result = store.walk_ancestors(&TEST_COLLECTION, &[a], &[], extract, WalkLimits::default());
    let Err(error) = result else {
        panic!("a cyclic adjacency must be reported as corruption");
    };
    assert!(matches!(error, StorageError::Corrupt(_)));
}

#[test]
fn test_walk_ancestors_branching_dag() {
    let dir = test_dir("walk_branch");
    let store = PackfileStorage::open(dir).unwrap();

    //   A
    //  / \
    // B   C
    //  \ /
    //   D
    let ids: Vec<NodeId> = (0..4u8).map(distinct_id).collect();
    for (i, id) in ids.iter().enumerate() {
        let byte = u8::try_from(i).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                id,
                &NodeData::new(bytes::Bytes::from(vec![b'A' + byte])),
            )
            .unwrap();
    }
    let edges = std::collections::HashMap::from([
        (ids[1], vec![ids[0]]),
        (ids[2], vec![ids[0]]),
        (ids[3], vec![ids[1], ids[2]]),
    ]);
    let extract = |hash: &[u8; 16], _data: &[u8]| edges.get(hash).cloned().unwrap_or_default();

    // frontier=[D], stop_at=[A]: should yield exactly {B, C, D} — A
    // excluded as the boundary, both branches merge back in correctly.
    let walked: Vec<(NodeId, NodeData)> = store
        .walk_ancestors(
            &TEST_COLLECTION,
            &[ids[3]],
            &[ids[0]],
            extract,
            WalkLimits::default(),
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut bytes: Vec<u8> = walked.iter().map(|(_, d)| d.bytes[0]).collect();
    // D must come last (ancestor-first order); B/C order between them
    // is unconstrained since they're siblings.
    assert_eq!(*bytes.last().unwrap(), b'D');
    bytes.sort_unstable();
    assert_eq!(bytes, vec![b'B', b'C', b'D']);
}

#[test]
fn test_walk_ancestors_never_reaching_stop_at_walks_to_roots() {
    // A fork that never crosses the supplied stop_at boundary must not
    // be silently truncated there — it's an ancestor walk with stop
    // markers, not a from/to span, so it walks to the collection's true
    // roots instead.
    let dir = test_dir("walk_fork_misses_boundary");
    let store = PackfileStorage::open(dir).unwrap();

    //   ROOT
    //   /  \
    // MAIN  FORK
    //  |
    // TIP
    let root = distinct_id(0);
    let main = distinct_id(1);
    let fork = distinct_id(2);
    let tip = distinct_id(3);
    for (id, byte) in [(root, b'R'), (main, b'M'), (fork, b'F'), (tip, b'T')] {
        store
            .put(
                &TEST_COLLECTION,
                &id,
                &NodeData::new(bytes::Bytes::from(vec![byte])),
            )
            .unwrap();
    }
    let edges = std::collections::HashMap::from([
        (main, vec![root]),
        (fork, vec![root]),
        (tip, vec![main]),
    ]);
    let extract = |hash: &[u8; 16], _data: &[u8]| edges.get(hash).cloned().unwrap_or_default();

    // stop_at names `fork`, which TIP's history never crosses — the
    // walk from TIP must still reach ROOT rather than stopping short.
    let walked: Vec<(NodeId, NodeData)> = store
        .walk_ancestors(
            &TEST_COLLECTION,
            &[tip],
            &[fork],
            extract,
            WalkLimits::default(),
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut bytes: Vec<u8> = walked.iter().map(|(_, d)| d.bytes[0]).collect();
    bytes.sort_unstable();
    assert_eq!(bytes, vec![b'M', b'R', b'T']);
}

#[test]
fn test_walk_ancestors_max_nodes_bounds_a_runaway_walk() {
    let dir = test_dir("walk_max_nodes");
    let store = PackfileStorage::open(dir).unwrap();

    // A long chain with a stop_at that never gets hit — max_nodes is
    // the only thing that keeps this walk from covering the chain.
    let ids: Vec<NodeId> = (0..20u8).map(distinct_id).collect();
    for (i, id) in ids.iter().enumerate() {
        let byte = u8::try_from(i % 26).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                id,
                &NodeData::new(bytes::Bytes::from(vec![b'a' + byte])),
            )
            .unwrap();
    }
    let mut edges = std::collections::HashMap::new();
    for i in 1..ids.len() {
        edges.insert(ids[i], vec![ids[i - 1]]);
    }
    let extract = |hash: &[u8; 16], _data: &[u8]| edges.get(hash).cloned().unwrap_or_default();

    let walked: Vec<(NodeId, NodeData)> = store
        .walk_ancestors(
            &TEST_COLLECTION,
            &[ids[19]],
            &[],
            extract,
            WalkLimits { max_nodes: Some(5) },
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        walked.len() <= 5,
        "max_nodes must bound the walk even though stop_at was never reached"
    );
}

#[test]
fn test_walk_ancestors_survives_concurrent_repack_gc() {
    // Regression test for the exact concurrency bug flagged in review:
    // an earlier draft resolved each node lazily, at drain time,
    // against whatever generation happened to be live *then* — so a
    // repack that GC'd a node between building the walk and draining
    // it would silently drop that node from the results. Resolving
    // eagerly against one frozen generation snapshot up front (what
    // walk_ancestors does now) must not exhibit that.
    let dir = test_dir("walk_survives_repack");
    let store = PackfileStorage::open(dir).unwrap();

    let a = distinct_id(0);
    let b = distinct_id(1);
    store
        .put(
            &TEST_COLLECTION,
            &a,
            &NodeData::new(bytes::Bytes::from_static(b"A")),
        )
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &b,
            &NodeData::new(bytes::Bytes::from_static(b"B")),
        )
        .unwrap();
    let edges = std::collections::HashMap::from([(b, vec![a])]);
    let extract = |hash: &[u8; 16], _data: &[u8]| edges.get(hash).cloned().unwrap_or_default();

    // Build the walk (resolves and captures A and B eagerly)...
    let walk = store
        .walk_ancestors(&TEST_COLLECTION, &[b], &[], extract, WalkLimits::default())
        .unwrap();

    // ...then, before draining it, run a repack that only keeps B as
    // a live root — A becomes unreachable and gets GC'd out of the
    // collection's index/cache entirely.
    store.set_live_roots(&TEST_COLLECTION, vec![b]);
    let (kept, dropped) = store
        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();
    assert_eq!((kept, dropped), (1, 1), "repack must have GC'd A");

    // The already-built walk must still yield both A and B: it
    // captured its data before the repack ran, so it isn't affected
    // by the generation swap that just happened.
    let results: Vec<(NodeId, NodeData)> = walk.collect::<Result<_, _>>().unwrap();
    let mut bytes: Vec<u8> = results.iter().map(|(_, d)| d.bytes[0]).collect();
    bytes.sort_unstable();
    assert_eq!(
        bytes,
        vec![b'A', b'B'],
        "a walk built before a concurrent repack must not lose nodes that repack GC'd afterward"
    );
}

fn setup_repack_mid_lookup(
    test_name: &str,
    id: NodeId,
) -> (
    Arc<PackfileStorage>,
    u16,
    Arc<AtomicBool>,
    TestBeforePinGuard,
) {
    // Put the repack in the exact window between candidate collection and
    // shard pinning, and force its output onto a new shard so the original
    // candidate shard is actually retired.
    let dir = test_dir(test_name);
    let store = Arc::new(PackfileStorage::open(dir).unwrap());
    store
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"payload")),
        )
        .unwrap();
    store.sync().unwrap();
    store.generation(&TEST_COLLECTION).unwrap().cache.clear();
    let old_shard = store
        .generation(&TEST_COLLECTION)
        .unwrap()
        .index
        .lookup_all(&id)
        .next()
        .expect("id is indexed")
        .0;

    let fired = Arc::new(AtomicBool::new(false));
    let hook_fired = Arc::clone(&fired);
    let hook_store = Arc::clone(&store);
    let guard = PackfileStorage::install_test_before_pin(Box::new(move || {
        if !hook_fired.swap(true, Ordering::Relaxed) {
            hook_store.shards.active_shard().file_len.store(
                shard::MAX_SHARD_BYTES - 10,
                std::sync::atomic::Ordering::Release,
            );
            hook_store.set_live_roots(&TEST_COLLECTION, vec![id]);
            hook_store
                .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
                .unwrap();
        }
    }));
    (store, old_shard, fired, guard)
}

#[test]
fn test_get_retries_when_a_repack_retires_the_shard_mid_lookup() {
    let id = distinct_id(0x77);
    let (store, old_shard, fired, _guard) = setup_repack_mid_lookup("get_retry_mid_repack", id);
    let result = store.get(&TEST_COLLECTION, &id).unwrap();

    assert!(fired.load(Ordering::Relaxed), "the test hook must have run");
    assert!(
        store.shards.get_shard(old_shard).is_none(),
        "the repack must have retired the looked-up shard, or this test proves nothing"
    );
    assert!(
        result.is_some(),
        "get must retry and still find a record whose shard a repack retired mid-lookup"
    );
}

#[test]
fn test_get_many_retries_when_a_repack_retires_the_shard_mid_lookup() {
    let id = distinct_id(0x78);
    let (store, old_shard, fired, _guard) =
        setup_repack_mid_lookup("get_many_retry_mid_repack", id);
    let results = store.get_many(&TEST_COLLECTION, &[id]).unwrap();

    assert!(fired.load(Ordering::Relaxed), "the test hook must have run");
    assert!(
        store.shards.get_shard(old_shard).is_none(),
        "the repack must have retired the looked-up shard, or this test proves nothing"
    );
    assert!(
        results[0].is_some(),
        "get_many must retry and still find a record whose shard a repack retired mid-lookup"
    );
}

#[test]
fn test_get_location_returns_the_winning_frame() {
    let dir = test_dir("get_location_winner");
    let store = PackfileStorage::open(dir).unwrap();
    let id = distinct_id(0x60);
    let payload = bytes::Bytes::from_static(b"winner payload");
    store
        .put(&TEST_COLLECTION, &id, &NodeData::new(payload.clone()))
        .unwrap();
    store.sync().unwrap();

    let (pack_id, offset) = store
        .get_location(&TEST_COLLECTION, &id)
        .unwrap()
        .expect("a just-written record is live");
    let shard = store
        .shards
        .all_shards()
        .into_iter()
        .find_map(|(_, shard)| (shard.pack_id == pack_id).then_some(shard))
        .expect("the returned pack id is an open shard");
    let record = store
        .read_at(
            &shard,
            offset,
            store.shards.checksum_policy().verifies_reads(),
        )
        .unwrap();
    assert_eq!(record.hash, id);
    assert_eq!(record.data.as_ref(), payload.as_ref());

    assert_eq!(
        store
            .get_location(&TEST_COLLECTION, &distinct_id(0x61))
            .unwrap(),
        None,
        "an unknown id resolves to no location"
    );
}

#[test]
fn test_get_slot_location_agrees_with_get_location_and_orders_appends() {
    let dir = test_dir("get_slot_location_physical");
    let store = PackfileStorage::open(dir).unwrap();
    let mut written = Vec::new();
    for tag in 0x70u8..0x74 {
        let id = distinct_id(tag);
        store
            .put(
                &TEST_COLLECTION,
                &id,
                &NodeData::new(bytes::Bytes::from(vec![tag; 32])),
            )
            .unwrap();
        written.push(id);
    }
    store.sync().unwrap();

    let shards: std::collections::HashMap<u16, std::sync::Arc<crate::shard::Shard>> =
        store.shards.all_shards().into_iter().collect();
    let verifies = store.shards.checksum_policy().verifies_reads();
    let mut previous: Option<(u16, u64)> = None;
    for id in &written {
        let (slot, offset) = store
            .get_slot_location(&TEST_COLLECTION, id)
            .unwrap()
            .expect("a just-written record is live");
        let shard = shards.get(&slot).expect("the slot is an open shard");
        let record = store.read_at(shard, offset, verifies).unwrap();
        assert_eq!(record.hash, *id, "the slot location names this record");
        assert_eq!(
            store.get_location(&TEST_COLLECTION, id).unwrap(),
            Some((shard.pack_id, offset)),
            "slot and pack locations disagree"
        );
        if let Some(previous) = previous {
            assert!(
                (slot, offset) > previous,
                "appends must be ordered by (slot, offset)"
            );
        }
        previous = Some((slot, offset));
    }

    let physical = store
        .collection_live_record_locations(&TEST_COLLECTION)
        .unwrap()
        .expect("a known collection has physical record locations");
    assert_eq!(physical.len(), written.len());
    for (id, slot, offset, frame_len) in physical {
        assert!(written.contains(&id));
        assert!(frame_len > 0);
        assert_eq!(
            store.get_slot_location(&TEST_COLLECTION, &id).unwrap(),
            Some((slot, offset)),
            "metadata scan and live index must agree on physical location"
        );
    }

    assert_eq!(
        store
            .get_slot_location(&TEST_COLLECTION, &distinct_id(0x7f))
            .unwrap(),
        None,
        "an unknown id resolves to no slot location"
    );
}

#[test]
fn test_get_location_retries_when_a_repack_retires_the_shard_mid_lookup() {
    let id = distinct_id(0x62);
    let (store, old_shard, fired, _guard) =
        setup_repack_mid_lookup("get_location_retry_mid_repack", id);
    let result = store.get_location(&TEST_COLLECTION, &id).unwrap();

    assert!(fired.load(Ordering::Relaxed), "the test hook must have run");
    assert!(
        store.shards.get_shard(old_shard).is_none(),
        "the repack must have retired the looked-up shard, or this test proves nothing"
    );
    assert!(
        result.is_some(),
        "get_location must retry and still find a record whose shard a repack retired mid-lookup"
    );
}

#[test]
fn test_get_location_errors_on_a_corrupt_candidate_instead_of_reporting_missing() {
    let dir = test_dir("get_location_corrupt");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let id = distinct_id(0x63);
    store
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"corrupt me")),
        )
        .unwrap();
    let (slot, offset) = store
        .generation(&TEST_COLLECTION)
        .unwrap()
        .index
        .lookup(&id)
        .expect("just-written record is indexed");
    store.sync_all().unwrap();
    let path = store.shards.get_shard(slot).unwrap().path.clone();
    drop(store);

    // Tamper the on-disk payload while no handle holds the pack open, so
    // the mutation is seen identically on every platform.
    let mut bytes = fs::read(&path).unwrap();
    let payload_byte = usize::try_from(offset)
        .expect("u64 offset fits usize")
        .saturating_add(4)
        .saturating_add(crate::packfile::FRAME_FIXED_LEN as usize);
    assert!(payload_byte < bytes.len(), "tamper site must be in-file");
    bytes[payload_byte] ^= 0xff;
    bytes[payload_byte + 1] ^= 0x0f;
    fs::write(&path, bytes).unwrap();

    // A read-only open validates framing at scan time, but the read that
    // `get_location` performs is lazy, so it observes the tamper above.
    let store = PackfileStorage::open_read_only(dir).unwrap();
    let result = store.get_location(&TEST_COLLECTION, &id);
    assert!(
        result.is_err(),
        "a corrupt candidate must surface an error, not a silent None"
    );
}

#[test]
fn test_get_location_rejects_an_active_transaction_overlay() {
    let dir = test_dir("get_location_overlay");
    let store = PackfileStorage::open(dir).unwrap();
    let id = distinct_id(0x64);
    store
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"overlay")),
        )
        .unwrap();
    store.sync().unwrap();

    // Simulate an active transaction overlay: `get` would consult it, but
    // `get_location` can only speak about durable pack state and must say so
    // rather than silently reporting a stale location.
    store
        .transaction_overlay_users
        .fetch_add(1, Ordering::AcqRel);
    let result = store.get_location(&TEST_COLLECTION, &id);
    store
        .transaction_overlay_users
        .fetch_sub(1, Ordering::AcqRel);
    assert!(
        matches!(result, Err(StorageError::Internal(_))),
        "get_location must refuse to resolve while an overlay is active, got {result:?}"
    );
}

/// The shard→collection sidecar stamped with a different version byte
/// must be rejected by the version gate before attempting to parse records.
/// (Patching only the version byte is sufficient: the reader rejects the file
/// before looking at the body, so a real old-width body need not be constructed.)
/// The sidecar is a rebuildable acceleration, so rejection routes open to
/// scanning the collection directory, and a subsequent persist rewrites a
/// valid sidecar.
#[test]
fn previous_version_shard_collections_sidecar_is_rejected_and_rebuilt() {
    let dir = test_dir("shard_collections_prev_version");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let a = distinct_id(0xA0);
    store
        .put(
            &TEST_COLLECTION,
            &a,
            &NodeData::new(bytes::Bytes::from_static(b"data")),
        )
        .unwrap();
    store.sync_all().unwrap();
    store.persist_shard_collections().unwrap();
    drop(store);

    let sidecar_path = PackfileStorage::shard_collections_path(&dir);
    let mut buf = std::fs::read(&sidecar_path).unwrap();
    assert_eq!(&buf[0..4], SHARD_ROOMS_MAGIC);
    assert_eq!(buf[4], SHARD_ROOMS_VERSION);

    // Patch only the version byte to the previous version; the body stays
    // at the current width (the gate rejects before parsing it).
    buf[4] = SHARD_ROOMS_VERSION - 1;
    std::fs::write(&sidecar_path, &buf).unwrap();

    assert!(
        read_persisted_shard_collections(&dir).is_none(),
        "a v{} shard-collections sidecar must be rejected by the v{SHARD_ROOMS_VERSION} reader",
        SHARD_ROOMS_VERSION - 1
    );

    // Reopen: must fall back to scanning collections without error
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert!(reopened.collection_index_info(&TEST_COLLECTION).is_some());

    // Rebuilding sidecar:
    reopened.persist_shard_collections().unwrap();
    drop(reopened);

    let rebuilt = std::fs::read(&sidecar_path).unwrap();
    assert_eq!(&rebuilt[0..4], SHARD_ROOMS_MAGIC);
    assert_eq!(rebuilt[4], SHARD_ROOMS_VERSION);
}

/// Build a syntactically valid header-only v2 sidecar. A header-only file can
/// legitimately mean zero records; only a populated file truncated to this
/// length is damaged.
fn header_only_shard_collections() -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(SHARD_ROOMS_MAGIC);
    buf.push(SHARD_ROOMS_VERSION);
    buf.extend_from_slice(&0x1234_u64.to_le_bytes());
    buf.extend_from_slice(&1_u64.to_le_bytes());
    buf.extend_from_slice(&[0u8; 4]);
    let crc = crc32fast::hash(&buf);
    buf[SHARD_ROOMS_CRC_OFFSET..SHARD_COLLECTIONS_HEADER_LEN].copy_from_slice(&crc.to_le_bytes());
    buf
}

#[test]
fn shard_collections_checksum_rejects_damage_and_rebuilds_accounting() {
    let dir = test_dir("shard_collections_checksum");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    for i in 0..3u8 {
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(i),
                &NodeData::new(bytes::Bytes::from(vec![i])),
            )
            .unwrap();
    }
    for i in 0..2u8 {
        store
            .put(
                &OTHER_COLLECTION,
                &distinct_id(100 + i),
                &NodeData::new(bytes::Bytes::from(vec![i])),
            )
            .unwrap();
    }
    store.sync_all().unwrap();
    store.persist_shard_collections().unwrap();
    drop(store);

    let sidecar = PackfileStorage::shard_collections_path(&dir);
    let good = std::fs::read(&sidecar).unwrap();
    assert_eq!(good[4], SHARD_ROOMS_VERSION);

    // Damage each part of the complete contents independently: body, magic,
    // fingerprint, timestamp, CRC field, and truncations.
    let mut variants = Vec::new();
    let mut body = good.clone();
    let last = body.len() - 1;
    body[last] ^= 0xff;
    variants.push(("body", body));
    let mut magic = good.clone();
    magic[0] ^= 0xff;
    variants.push(("magic", magic));
    let mut fingerprint = good.clone();
    fingerprint[5] ^= 0xff;
    variants.push(("fingerprint", fingerprint));
    let mut timestamp = good.clone();
    timestamp[13] ^= 0xff;
    variants.push(("timestamp", timestamp));
    let mut crc = good.clone();
    crc[SHARD_ROOMS_CRC_OFFSET] ^= 0xff;
    variants.push(("crc", crc));
    variants.push((
        "truncated-header-1",
        good[..SHARD_COLLECTIONS_HEADER_LEN - 1].to_vec(),
    ));
    variants.push((
        "truncated-header",
        good[..SHARD_COLLECTIONS_HEADER_LEN].to_vec(),
    ));
    variants.push(("truncated-record", good[..good.len() - 1].to_vec()));

    for (name, bytes) in &variants {
        std::fs::write(&sidecar, bytes).unwrap();
        assert!(
            read_persisted_shard_collections(&dir).is_none(),
            "{name}: damaged sidecar must be rejected"
        );
        assert!(
            PackfileStorage::collection_directory_from_disk(&dir).is_empty(),
            "{name}: a rejected sidecar yields no directory"
        );
        assert!(
            PackfileStorage::collection_disk_bytes_from_disk(&dir).is_none(),
            "{name}: a rejected sidecar yields no byte totals"
        );
    }

    // Leave the body-corrupt file in place and recover through a reopen.
    std::fs::write(&sidecar, &variants[0].1).unwrap();
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    let mut summaries: Vec<([u8; 16], u64)> = reopened
        .collection_summaries()
        .into_iter()
        .map(|(id, count, _mem, _cap)| (id, count as u64))
        .collect();
    summaries.sort_unstable_by_key(|(id, _)| *id);
    assert!(summaries.contains(&(TEST_COLLECTION, 3)));
    assert!(summaries.contains(&(OTHER_COLLECTION, 2)));
    assert!(
        read_persisted_shard_collections(&dir).is_none(),
        "the reopen must not accept the damaged sidecar"
    );

    reopened.persist_shard_collections().unwrap();
    drop(reopened);

    let rebuilt = read_persisted_shard_collections(&dir).expect("rewritten v2 sidecar");
    assert_eq!(
        rebuilt.records.len(),
        (good.len() - SHARD_COLLECTIONS_HEADER_LEN) / SHARD_COLLECTIONS_RECORD_LEN
    );
    let mut from_disk = PackfileStorage::collection_directory_from_disk(&dir);
    from_disk.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!(
        from_disk, summaries,
        "rebuilt counts match the reopened store"
    );
    let bytes = PackfileStorage::collection_disk_bytes_from_disk(&dir).expect("byte totals");
    assert!(bytes.get(&TEST_COLLECTION).copied().unwrap_or(0) > 0);
    assert!(bytes.get(&OTHER_COLLECTION).copied().unwrap_or(0) > 0);
}

#[test]
fn header_only_shard_collections_is_valid_but_truncating_a_populated_one_is_not() {
    let dir = test_dir("shard_collections_header_only");
    let _store = PackfileStorage::open(dir.clone()).unwrap();
    let sidecar = PackfileStorage::shard_collections_path(&dir);

    // A header-only v2 file with a correct CRC is a valid empty directory.
    std::fs::write(&sidecar, header_only_shard_collections()).unwrap();
    assert!(
        read_persisted_shard_collections(&dir).is_some(),
        "a header-only zero-record sidecar is valid"
    );
    assert_eq!(
        PackfileStorage::collection_directory_from_disk(&dir),
        Vec::new(),
        "a header-only zero-record sidecar yields no directory entries"
    );

    // A populated file cut to the same header is damaged: its original CRC
    // covered the records that are now gone.
    let mut populated = header_only_shard_collections();
    populated.extend_from_slice(&[0xAB; SHARD_COLLECTIONS_RECORD_LEN]);
    let crc = crc32fast::hash(&populated);
    populated[SHARD_ROOMS_CRC_OFFSET..SHARD_COLLECTIONS_HEADER_LEN]
        .copy_from_slice(&crc.to_le_bytes());
    std::fs::write(&sidecar, &populated[..SHARD_COLLECTIONS_HEADER_LEN]).unwrap();
    assert!(
        read_persisted_shard_collections(&dir).is_none(),
        "truncating a populated sidecar must fail its CRC"
    );
}

#[test]
fn test_walk_ancestors_pins_shards_against_a_mid_walk_repack() {
    // The walk freezes one generation, but a concurrent repack can still
    // retire the shards that generation's index points at. `extract_edges`
    // runs between node resolutions, so triggering the repack from it
    // deterministically reproduces a mid-walk swap; every node must still
    // resolve.
    let dir = test_dir("walk_pins_mid_repack");
    let store = PackfileStorage::open(dir).unwrap();

    let a = distinct_id(0xA0);
    let b = distinct_id(0xA1);
    let c = distinct_id(0xA2);
    for (id, byte) in [(&a, b'A'), (&b, b'B'), (&c, b'C')] {
        store
            .put(
                &TEST_COLLECTION,
                id,
                &NodeData::new(bytes::Bytes::copy_from_slice(&[byte])),
            )
            .unwrap();
    }
    store.sync().unwrap();
    let old_shard = store
        .generation(&TEST_COLLECTION)
        .unwrap()
        .index
        .lookup_all(&c)
        .next()
        .expect("c is indexed")
        .0;

    let edges = std::collections::HashMap::from([(c, vec![b]), (b, vec![a])]);
    let fired = std::cell::Cell::new(false);
    let extract = |hash: &[u8; 16], _data: &[u8]| {
        if !fired.replace(true) {
            // Force the repack's output onto a new shard so the snapshot's
            // shard is retired rather than reused as the live write shard.
            store.shards.active_shard().file_len.store(
                shard::MAX_SHARD_BYTES - 10,
                std::sync::atomic::Ordering::Release,
            );
            store.set_live_roots(&TEST_COLLECTION, vec![c]);
            let (kept, dropped) = store
                .repack_collection_reachable(&TEST_COLLECTION, |h, _d| {
                    edges.get(h).cloned().unwrap_or_default()
                })
                .unwrap();
            assert_eq!((kept, dropped), (3, 0), "all three nodes stay reachable");
        }
        edges.get(hash).cloned().unwrap_or_default()
    };

    let walk = store
        .walk_ancestors(&TEST_COLLECTION, &[c], &[], extract, WalkLimits::default())
        .unwrap();
    let results: Vec<(NodeId, NodeData)> = walk.collect::<Result<_, _>>().unwrap();

    assert!(
        store.shards.get_shard(old_shard).is_none(),
        "the repack must have retired the snapshot's shard, or this test proves nothing"
    );
    assert_eq!(
        results.len(),
        3,
        "the walk must resolve every node even though a repack retired the snapshot's shards mid-walk"
    );
}

#[test]
fn test_multiple_records_same_collection() {
    let dir = test_dir("multi");
    let store = PackfileStorage::open(dir).unwrap();

    for i in 0..5u8 {
        let mut id = [0u8; 16];
        id[0] = i;
        let data = NodeData::new(bytes::Bytes::from(format!("record {i}")));
        store.put(&TEST_COLLECTION, &id, &data).unwrap();
    }

    for i in 0..5u8 {
        let mut id = [0u8; 16];
        id[0] = i;
        let got = store.get(&TEST_COLLECTION, &id).unwrap().unwrap();
        assert_eq!(got.bytes, bytes::Bytes::from(format!("record {i}")));
    }
}

#[test]
fn test_collection_isolation() {
    let dir = test_dir("isolation");
    let store = PackfileStorage::open(dir).unwrap();

    let id_a = [0x42u8; 16];
    let id_b = [0x43u8; 16];
    let data_a = NodeData::new(bytes::Bytes::from_static(b"collection A data"));
    let data_b = NodeData::new(bytes::Bytes::from_static(b"collection B data"));

    store.put(&TEST_COLLECTION, &id_a, &data_a).unwrap();
    store.put(&OTHER_COLLECTION, &id_b, &data_b).unwrap();

    let got_a = store.get(&TEST_COLLECTION, &id_a).unwrap().unwrap();
    let got_b = store.get(&OTHER_COLLECTION, &id_b).unwrap().unwrap();
    assert_eq!(got_a.bytes, data_a.bytes);
    assert_eq!(got_b.bytes, data_b.bytes);

    assert!(store.get(&OTHER_COLLECTION, &id_a).unwrap().is_none());
    assert!(store.get(&TEST_COLLECTION, &id_b).unwrap().is_none());

    store.delete_collection(&TEST_COLLECTION).unwrap();
    assert!(store.get(&TEST_COLLECTION, &id_a).unwrap().is_none());
    let got_b = store.get(&OTHER_COLLECTION, &id_b).unwrap().unwrap();
    assert_eq!(got_b.bytes, data_b.bytes);
}

#[test]
fn test_concurrent_federation_swarm() {
    use std::sync::Mutex;
    use std::thread;

    const NUM_WRITERS: usize = 8;
    const EVENTS_PER_WRITER: usize = 500;
    const NUM_READERS: usize = 8;
    const READS_PER_READER: usize = 2000;

    let dir = test_dir("concurrent_federation");
    let store = PackfileStorage::open(dir).unwrap();

    let collection = [0x77u8; 16];
    let written: Mutex<Vec<(NodeId, bytes::Bytes)>> = Mutex::new(Vec::new());
    let read_ok = std::sync::atomic::AtomicUsize::new(0);
    let read_not_found = std::sync::atomic::AtomicUsize::new(0);

    thread::scope(|scope| {
        for w in 0..NUM_WRITERS {
            let store = &store;
            let written = &written;
            scope.spawn(move || {
                for i in 0..EVENTS_PER_WRITER {
                    let mut id = [0u8; 16];
                    id[0] = u8::try_from(w).unwrap();
                    id[1..9].copy_from_slice(&(i as u64).to_le_bytes());
                    let bytes = bytes::Bytes::from(format!("writer {w} event {i}"));
                    let data = NodeData::new(bytes.clone());
                    store.put(&collection, &id, &data).unwrap();
                    written.lock().unwrap().push((id, bytes));
                }
            });
        }

        for _ in 0..NUM_READERS {
            let store = &store;
            let written = &written;
            let read_ok = &read_ok;
            let read_not_found = &read_not_found;
            scope.spawn(move || {
                for i in 0..READS_PER_READER {
                    let snapshot_len = written.lock().unwrap().len();
                    if snapshot_len == 0 {
                        continue;
                    }
                    let idx = i % snapshot_len;
                    let (id, expected_bytes) = written.lock().unwrap()[idx].clone();
                    match store.get(&collection, &id).unwrap() {
                        Some(data) => {
                            assert_eq!(data.bytes, expected_bytes);
                            read_ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        None => {
                            read_not_found.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });

    let written = written.into_inner().unwrap();
    assert_eq!(written.len(), NUM_WRITERS * EVENTS_PER_WRITER);

    let mut lost = Vec::new();
    for (id, expected_bytes) in &written {
        match store.get(&collection, id).unwrap() {
            Some(data) => assert_eq!(data.bytes, *expected_bytes),
            None => lost.push(*id),
        }
    }

    eprintln!(
        "concurrent federation swarm: {} writes, {} reads ok, {} reads not-found, {} lost",
        written.len(),
        read_ok.load(std::sync::atomic::Ordering::Relaxed),
        read_not_found.load(std::sync::atomic::Ordering::Relaxed),
        lost.len()
    );

    assert!(
        lost.is_empty(),
        "{} of {} records lost: {lost:?}",
        lost.len(),
        written.len()
    );
}

/// Regression for the epoch-handoff protocol in `persist_index_checkpoint`:
/// full checkpoint rewrites now hold every collection's `put_mutex` only
/// across the fingerprint/index snapshot and delta-epoch rotation, not
/// across the (unlocked) serialize + fsync + rename. Concurrent `put`s
/// landing in that unlocked window must all still be durable after the
/// next sync and a reopen — none may be silently dropped by the epoch
/// rotation, and none may be lost to a torn straddle between the pack
/// fingerprint and the index snapshot.
#[test]
fn test_concurrent_put_survives_checkpoint_rewrites() {
    use std::sync::Mutex;
    use std::thread;

    const NUM_WRITERS: usize = 6;
    const PUTS_PER_WRITER: usize = 300;
    // Force many full rewrites during the run: each rewrite thread
    // iteration invalidates the delta log (via a collection delete on an
    // otherwise-untouched collection) then rewrites, so persistence keeps
    // taking the epoch-rotation path instead of the cheap delta append.
    const REWRITES: usize = 40;

    let dir = test_dir("concurrent_put_checkpoint_rewrite");
    let store = PackfileStorage::open(dir.clone()).unwrap();

    // Seed one throwaway collection per rewrite so each rewrite iteration
    // has a fresh structural invalidation to force (deleting an
    // already-deleted collection is a no-op and wouldn't force a rewrite).
    for r in 0..REWRITES {
        let mut collection = [0u8; 16];
        collection[0] = 0xEE;
        collection[1..9].copy_from_slice(&(r as u64).to_le_bytes());
        let mut id = [0u8; 16];
        id[15] = 1;
        store
            .put(&collection, &id, &NodeData::new(bytes::Bytes::from("seed")))
            .unwrap();
    }
    store.sync_all().unwrap();

    let written: Mutex<Vec<([u8; 16], NodeId, bytes::Bytes)>> = Mutex::new(Vec::new());

    thread::scope(|scope| {
        for w in 0..NUM_WRITERS {
            let store = &store;
            let written = &written;
            scope.spawn(move || {
                let mut collection = [0u8; 16];
                collection[0] = 0xAA;
                collection[1] = u8::try_from(w).unwrap();
                for i in 0..PUTS_PER_WRITER {
                    let mut id = [0u8; 16];
                    id[0] = u8::try_from(w).unwrap();
                    id[1..9].copy_from_slice(&(i as u64).to_le_bytes());
                    let bytes = bytes::Bytes::from(format!("writer {w} put {i}"));
                    let data = NodeData::new(bytes.clone());
                    store.put(&collection, &id, &data).unwrap();
                    written.lock().unwrap().push((collection, id, bytes));
                }
            });
        }

        scope.spawn(|| {
            for r in 0..REWRITES {
                let mut throwaway = [0u8; 16];
                throwaway[0] = 0xEE;
                throwaway[1..9].copy_from_slice(&(r as u64).to_le_bytes());
                store.delete_collection(&throwaway).unwrap();
                store.persist_index_checkpoint_best_effort();
            }
        });
    });

    store.sync_all().unwrap();
    drop(store);

    let reopened = PackfileStorage::open(dir).unwrap();
    let written = written.into_inner().unwrap();
    assert_eq!(written.len(), NUM_WRITERS * PUTS_PER_WRITER);

    let mut lost = Vec::new();
    for (collection, id, expected_bytes) in &written {
        match reopened.get(collection, id).unwrap() {
            Some(data) => assert_eq!(data.bytes, *expected_bytes),
            None => lost.push(*id),
        }
    }
    assert!(
        lost.is_empty(),
        "{} of {} records lost to a concurrent checkpoint rewrite: {lost:?}",
        lost.len(),
        written.len()
    );
}

/// `put_many` publishes the new generation before recording its redo state;
/// that is safe only because a checkpoint holds every collection put mutex
/// while it captures index and delta state. Race batches against checkpoints
/// and require every record to survive a reopen.
#[test]
fn test_put_many_racing_checkpoints_survives_reopen() {
    const BATCHES: usize = 40;
    const PER_BATCH: usize = 64;
    let dir = test_dir("put_many_racing_checkpoints");
    let store = std::sync::Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    let entry = |batch: usize, i: usize| {
        let mut id = [0u8; 16];
        let mixed = ((batch * PER_BATCH + i) as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        id[..8].copy_from_slice(&mixed.to_be_bytes());
        id[8..12].copy_from_slice(&u32::try_from(batch * PER_BATCH + i).unwrap().to_be_bytes());
        (id, NodeData::new(bytes::Bytes::from_static(b"payload")))
    };

    let writer = {
        let store = std::sync::Arc::clone(&store);
        std::thread::spawn(move || {
            for batch in 0..BATCHES {
                let entries: Vec<_> = (0..PER_BATCH).map(|i| entry(batch, i)).collect();
                store.put_many(&TEST_COLLECTION, &entries).unwrap();
            }
        })
    };
    while !writer.is_finished() {
        store.sync_all().unwrap();
    }
    writer.join().unwrap();
    store.sync_all().unwrap();
    drop(store);

    let reopened = PackfileStorage::open(dir).unwrap();
    for batch in 0..BATCHES {
        for i in 0..PER_BATCH {
            let (id, _) = entry(batch, i);
            assert!(
                reopened.get(&TEST_COLLECTION, &id).unwrap().is_some(),
                "batch {batch} record {i} lost across checkpoint race"
            );
        }
    }
}

/// Deterministic, fast regression guard for the epoch-handoff protocol's
/// actual point: a concurrent `put()` must not block on the checkpoint
/// rewrite's serialize/write/rename, no matter how long that takes.
/// Rather than inferring "not blocked" from a wall-clock race against
/// real disk I/O (slow, and only as reliable as the dataset is large
/// enough to make a real rewrite slow relative to test-machine noise —
/// see the git history on this function for the timing-based version
/// this replaced), this injects an artificial, arbitrarily long delay
/// into the unlocked window via a test-only hook and asserts a `put()`
/// issued after the rewrite has entered that window returns in a small
/// fraction of it. A proper wall-clock benchmark of this same property
/// lives in `benches/storage.rs` (`cargo bench`), where it belongs.
#[test]
fn test_put_does_not_block_on_slow_checkpoint_rewrite() {
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::{Duration, Instant};

    const ARTIFICIAL_DELAY: Duration = Duration::from_millis(300);

    let dir = test_dir("put_not_blocked_by_slow_rewrite");
    let store = PackfileStorage::open(dir).unwrap();

    // Establish a first checkpoint so the forced rewrite below has
    // something real to serialize and rewrite.
    let cid = [0x33u8; 16];
    store
        .put(&cid, &[0u8; 16], &NodeData::new(bytes::Bytes::from("seed")))
        .unwrap();
    store.sync_all().unwrap();

    // Force the next rewrite via a structural invalidation.
    let throwaway = [0x44u8; 16];
    store
        .put(
            &throwaway,
            &[0u8; 16],
            &NodeData::new(bytes::Bytes::from("x")),
        )
        .unwrap();
    store.delete_collection(&throwaway).unwrap();

    let entered_unlocked_window = std::sync::Arc::new(AtomicBool::new(false));
    let put_elapsed = std::sync::Mutex::new(None::<Duration>);

    thread::scope(|scope| {
        {
            let store = &store;
            let hook_flag = std::sync::Arc::clone(&entered_unlocked_window);
            scope.spawn(move || {
                store
                    .test_persist_index_checkpoint_with_delay(ARTIFICIAL_DELAY, &hook_flag)
                    .unwrap();
            });
        }
        // Wait for the hook to confirm it has released every lock and is
        // now sleeping inside the artificial delay — a real signal from
        // the rewrite thread, not a fixed-sleep guess that depends on
        // test-machine timing. The put issued below then provably runs
        // concurrently with the unlocked rewrite window.
        while !entered_unlocked_window.load(Ordering::Acquire) {
            thread::yield_now();
        }

        let started = Instant::now();
        store
            .put(
                &cid,
                &[1u8; 16],
                &NodeData::new(bytes::Bytes::from("concurrent")),
            )
            .unwrap();
        *put_elapsed.lock().unwrap() = Some(started.elapsed());
    });

    let put_elapsed = put_elapsed.into_inner().unwrap().unwrap();
    assert!(
        put_elapsed < ARTIFICIAL_DELAY / 3,
        "a put() issued while a rewrite was sleeping in its unlocked window took \
         {put_elapsed:?} — it should return almost immediately, not wait anywhere near the \
         artificial {ARTIFICIAL_DELAY:?} delay; did the lock scope regress to holding \
         put_mutex across the serialize/write/rename again?"
    );
}

/// Crash-boundary: a crash between the D0→D1 epoch rotation and C1's
/// checkpoint rename. D1 exists only in the (now-lost) in-memory state;
/// nothing on disk names its fingerprint. The pack bytes for whatever
/// prompted the rotation are already physically flushed (rotation always
/// flushes first), so the reopen's local fingerprint has already moved
/// past D0's sealed tail — the trusted-log check fails and this must fall
/// back to a full rescan (packfiles stay authoritative), never silently
/// lose the data.
#[test]
fn test_crash_between_rotation_and_checkpoint_rename_falls_back_to_rescan() {
    let dir = test_dir("crash_between_rotation_and_rename");
    let store = PackfileStorage::open(dir.clone()).unwrap();

    let cid = [0x11u8; 16];
    let mut written = Vec::new();

    // Round 1: establish C0 via a full (first-ever) rewrite.
    for i in 0..50u64 {
        let mut id = [0u8; 16];
        id[1..9].copy_from_slice(&i.to_le_bytes());
        let bytes = bytes::Bytes::from(format!("round1 {i}"));
        store.put(&cid, &id, &NodeData::new(bytes.clone())).unwrap();
        written.push((id, bytes));
    }
    store.sync_all().unwrap();

    // Round 2: a plain write's sync appends a delta batch continuing C0
    // (D0), never rewriting the checkpoint.
    for i in 50..100u64 {
        let mut id = [0u8; 16];
        id[1..9].copy_from_slice(&i.to_le_bytes());
        let bytes = bytes::Bytes::from(format!("round2 {i}"));
        store.put(&cid, &id, &NodeData::new(bytes.clone())).unwrap();
        written.push((id, bytes));
    }
    store.sync_all().unwrap();

    // Round 3: more writes, then simulate a crash exactly between the
    // epoch rotation (which flushes these bytes and discards their
    // not-yet-appended delta frames) and the checkpoint that would have
    // validated the new epoch.
    for i in 100..150u64 {
        let mut id = [0u8; 16];
        id[1..9].copy_from_slice(&i.to_le_bytes());
        let bytes = bytes::Bytes::from(format!("round3 {i}"));
        store.put(&cid, &id, &NodeData::new(bytes.clone())).unwrap();
        written.push((id, bytes));
    }
    let _ = store.test_rotate_epoch_without_checkpoint();
    drop(store); // simulated crash: no checkpoint, no retirement.

    let reopened = PackfileStorage::open(dir).unwrap();
    let open = reopened.open_timings().expect("open must record timings");
    assert!(open.total > Duration::ZERO);
    assert!(open.packfile_recovery_calls >= 1);
    assert!(open.packfile_open_calls >= 1);
    assert!(open.packfile_recovery + open.packfile_open <= open.shard_open);
    assert_eq!(
        open.path,
        OpenPath::FullScan,
        "D0's sealed tail can no longer match the post-rotation pack state, so the \
         stale-but-still-present log must be rejected wholesale, not partially replayed"
    );
    for (id, expected_bytes) in &written {
        let got = reopened
            .get(&cid, id)
            .unwrap()
            .expect("every write, including the un-appended round 3, survives via the packs");
        assert_eq!(got.bytes.as_ref(), expected_bytes.as_ref());
    }
}

/// Crash-boundary: a crash between C1's checkpoint rename becoming
/// durable and D0's retirement. Both C1 (+ the fresh, still-empty D1) and
/// the now-stale D0 exist on disk at once; the reopen must select C1 and
/// ignore D0 (base fingerprint no longer matches), and the orphaned D0
/// file must be swept away by the sweep-on-open cleanup.
#[test]
fn test_crash_between_checkpoint_rename_and_retirement_uses_new_checkpoint() {
    let dir = test_dir("crash_between_rename_and_retire");
    let store = PackfileStorage::open(dir.clone()).unwrap();

    let cid = [0x22u8; 16];
    let mut written = Vec::new();

    // Stay well under `NEW_COLLECTION_INDEX_FLOOR`'s 75%-load grow
    // threshold (48 entries at the floor of 64): this test exercises
    // checkpoint/epoch continuity across a simulated crash, not the
    // index's grow() behavior, and a grow mid-round would invalidate
    // the delta log this test is asserting still exists on disk.
    for i in 0..10u64 {
        let mut id = [0u8; 16];
        id[1..9].copy_from_slice(&i.to_le_bytes());
        let bytes = bytes::Bytes::from(format!("round1 {i}"));
        store.put(&cid, &id, &NodeData::new(bytes.clone())).unwrap();
        written.push((id, bytes));
    }
    store.sync_all().unwrap(); // C0, D0 exists once round 2 appends below.

    for i in 10..20u64 {
        let mut id = [0u8; 16];
        id[1..9].copy_from_slice(&i.to_le_bytes());
        let bytes = bytes::Bytes::from(format!("round2 {i}"));
        store.put(&cid, &id, &NodeData::new(bytes.clone())).unwrap();
        written.push((id, bytes));
    }
    store.sync_all().unwrap(); // D0 now has a committed batch continuing C0.

    let old_d0_fingerprint = {
        let (_new_fingerprint, old_base_fingerprint) =
            store.test_write_checkpoint_without_retire().unwrap();
        old_base_fingerprint.expect("this session had a prior epoch (C0/D0) to retire")
    };
    let d0_path = PackfileStorage::delta_path(&dir, old_d0_fingerprint);
    assert!(
        d0_path.exists(),
        "D0 must still be on disk immediately after the simulated crash point"
    );
    drop(store); // simulated crash: retire_delta_epoch never ran.

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    let open = reopened.open_timings().expect("open must record timings");
    assert_eq!(
        open.path,
        OpenPath::Checkpoint,
        "C1 is durable and matches the current pack state exactly (no writes happened \
         after the snapshot), so the reopen must take the fast path"
    );
    assert!(
        !d0_path.exists(),
        "the orphaned, now-unreachable D0 must be swept away by the writable open's cleanup"
    );
    for (id, expected_bytes) in &written {
        let got = reopened
            .get(&cid, id)
            .unwrap()
            .expect("every write survives a reopen onto the new checkpoint");
        assert_eq!(got.bytes.as_ref(), expected_bytes.as_ref());
    }
}

/// Collection creation and growth become per-collection v1 snapshots, so
/// neither mutation requires a store-wide checkpoint rewrite.
#[test]
fn delta_invalidation_triggers_are_new_collections_and_growth() {
    const ROUNDS: u8 = 5;

    // Arm A: one new collection per barrier -- the Complement room-churn
    // shape. Each create adds a collection snapshot to the v1 log.
    let store_a = PackfileStorage::open(test_dir("delta_triggers_new_collections")).unwrap();
    let before_a = store_a.stats();
    for round in 0..ROUNDS {
        let mut cid = [0u8; 16];
        cid[0] = 0xA0;
        cid[1] = round;
        for i in 0..3u8 {
            store_a
                .put(
                    &cid,
                    &distinct_id(i),
                    &NodeData::new(bytes::Bytes::from(format!("round {round} node {i}"))),
                )
                .unwrap();
        }
        store_a.sync_all().unwrap();
    }
    let after_a = store_a.stats();
    assert_eq!(
        after_a.delta_invalidations - before_a.delta_invalidations,
        u64::from(ROUNDS),
        "one is_new invalidation per collection created between barriers"
    );
    assert_eq!(
        after_a.checkpoint_writes - before_a.checkpoint_writes,
        1,
        "only the initial empty-store baseline needs a checkpoint"
    );
    assert_eq!(
        after_a.delta_appends - before_a.delta_appends,
        u64::from(ROUNDS - 1),
        "new collections after the baseline append snapshots"
    );

    // Arm B: one collection that never grows. Its first sync establishes
    // the baseline; subsequent writes append incrementals.
    let store_b = PackfileStorage::open(test_dir("delta_triggers_single_collection")).unwrap();
    let before_b = store_b.stats();
    let mut next = 0u8;
    for _ in 0..ROUNDS {
        for _ in 0..3u8 {
            store_b
                .put(
                    &TEST_COLLECTION,
                    &distinct_id(next),
                    &NodeData::new(bytes::Bytes::from(format!("node {next}"))),
                )
                .unwrap();
            next = next.wrapping_add(1);
        }
        store_b.sync_all().unwrap();
    }
    let after_b = store_b.stats();
    assert_eq!(
        after_b.delta_invalidations - before_b.delta_invalidations,
        1,
        "only collection creation is structural"
    );
    assert_eq!(
        after_b.checkpoint_writes - before_b.checkpoint_writes,
        1,
        "one rewrite re-bases the log, then it is continuable"
    );
    assert_eq!(
        after_b.delta_appends - before_b.delta_appends,
        u64::from(ROUNDS - 1),
        "every barrier after the re-base appends the delta"
    );

    // Arm C: force that same collection past the index's 75%-load grow
    // threshold with a batch (`put_many` is the path that sizes and grows
    // an index; the single-record `put` grow path is not what
    // `index_grow_count` tracks). Growth is logical: it emits redo records,
    // not a replacement snapshot.
    let before_c = store_b.stats();
    let entries: Vec<(NodeId, NodeData)> = (next..80u8)
        .map(|i| {
            (
                distinct_id(i),
                NodeData::new(bytes::Bytes::from(format!("node {i}"))),
            )
        })
        .collect();
    store_b.put_many(&TEST_COLLECTION, &entries).unwrap();
    store_b.sync_all().unwrap();
    let after_c = store_b.stats();
    let grows = after_c.index_grow_count - before_c.index_grow_count;
    assert!(
        grows >= 1,
        "crossing the load threshold must grow the index"
    );
    assert_eq!(
        after_c.delta_invalidations - before_c.delta_invalidations,
        0,
        "growth does not invalidate the log: replay grows the table itself"
    );
    assert_eq!(
        after_c.delta_appends - before_c.delta_appends,
        1,
        "a growing collection appends its redo records in one batch"
    );
    assert_log_has_redo_and_no_snapshot(&store_b, entries.len());
    assert_eq!(
        after_c.checkpoint_writes - before_c.checkpoint_writes,
        0,
        "growth no longer rewrites the whole checkpoint"
    );
}

/// The store's current delta log holds at least `min_redo` redo records and
/// no whole-index snapshot.
fn assert_log_has_redo_and_no_snapshot(store: &PackfileStorage, min_redo: usize) {
    let base = store.delta_state.lock().base_fingerprint.unwrap();
    let log = delta::read_delta_log(&PackfileStorage::delta_path(&store.base_dir, base)).unwrap();
    assert!(
        log.operations
            .iter()
            .all(|operation| !matches!(operation, DeltaOperation::CollectionSnapshot { .. })),
        "no whole-index snapshot for a growth"
    );
    let redo_ops = log
        .operations
        .iter()
        .filter(|operation| matches!(operation, DeltaOperation::Redo(_)))
        .count();
    assert!(redo_ops >= min_redo, "the batch's records are logged");
}

fn batch_node(index: u32) -> NodeId {
    let mut id = [0u8; 16];
    id[..4].copy_from_slice(&index.to_le_bytes());
    id[15] = 0xB7;
    id
}

/// A batch that does not fit under the cap rotates the log, though the log is
/// still well below the rotation length: the batch (which can carry
/// whole-index snapshots) is bigger than the room left. The rotation is
/// planned and reported as such, and nothing is lost.
#[test]
fn a_batch_that_crosses_the_cap_below_the_rotation_length_rotates_the_log() {
    let dir = test_dir("v1_delta_cap_batch");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0xD3; 16];
    store
        .put(
            &collection,
            &distinct_id(90),
            &NodeData::from_slice(b"base"),
        )
        .unwrap();
    store.sync_all().unwrap();

    store.delta_log_cap_override.store(8192, Ordering::Relaxed);
    store.delta_state.lock().log_bytes = 100;
    assert!(
        100 < store.delta_log_rotate_bytes(),
        "below the rotation length"
    );
    // Enough frames that the batch alone is larger than the room under the
    // (test) cap.
    for id in 0..400u32 {
        store
            .put(&collection, &batch_node(id), &NodeData::from_slice(b"v"))
            .unwrap();
    }
    let before = store.stats();
    store.sync_all().unwrap();
    let after = store.stats();
    assert_eq!(after.delta_appends - before.delta_appends, 0);
    assert_eq!(after.checkpoint_writes - before.checkpoint_writes, 1);
    assert!(
        store.delta_state.lock().log_bytes < 100,
        "the rotation starts a fresh log"
    );
    drop(store);

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    for id in 0..400u32 {
        assert!(reopened
            .get(&collection, &batch_node(id))
            .unwrap()
            .is_some());
    }
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// A pending whole-index snapshot that cannot fit is refused from its
/// projected length while the batch is being built, before the index is
/// serialized, and the projection is the length the batch would have had.
#[test]
fn a_snapshot_that_cannot_fit_is_refused_before_it_is_serialized() {
    let dir = test_dir("v1_snapshot_preflight");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0xD6; 16];
    store
        .put(&collection, &batch_node(1), &NodeData::from_slice(b"one"))
        .unwrap();
    store.sync_all().unwrap();
    // A self-describing one-entry bucket snapshot is much smaller than the
    // former capacity-sized slot array. Keep the cap below that compact batch.
    store.delta_log_cap_override.store(64, Ordering::Relaxed);
    store.invalidate_delta_log(&collection);

    let state = store.delta_state.lock().clone();
    let Err(error) = store.build_v1_pending_batch(&state, false) else {
        panic!("the snapshot must not fit under a 64-byte cap");
    };
    let detail = PackfileStorage::delta_batch_too_large(&error).expect("a too-large batch");
    let blob_len = store
        .collections_read()
        .get(&collection)
        .map(|room| room.load_full().index.serialized_len())
        .unwrap();
    let expected = delta::v1_empty_batch_len() + delta::v1_snapshot_frame_len(blob_len).unwrap();
    assert_eq!(detail.batch_bytes, expected);
    assert_eq!(detail.cap, 64);

    // With the real cap the same pending snapshot builds.
    store.delta_log_cap_override.store(0, Ordering::Relaxed);
    assert!(store.build_v1_pending_batch(&state, false).is_ok());
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

/// A delta error that is not "does not fit" stays a failure, not a rotation.
#[test]
fn only_a_batch_that_does_not_fit_counts_as_a_planned_rotation() {
    let full = StorageError::Io(std::io::Error::other(DeltaBatchTooLarge {
        batch_bytes: 10,
        log_bytes: 5,
        cap: 12,
    }));
    let other = StorageError::Io(std::io::Error::other("disk on fire"));
    assert!(PackfileStorage::delta_batch_too_large(&full).is_some());
    assert!(PackfileStorage::delta_batch_too_large(&other).is_none());
}

/// A log that has grown to the rotation length is replaced by a checkpoint
/// at the next sync, on purpose and before the cap; below it, the append
/// path is untouched.
#[test]
fn a_delta_log_is_rotated_before_it_reaches_the_cap() {
    let dir = test_dir("delta_log_rotation");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0xD4; 16];
    store
        .put(&collection, &distinct_id(1), &NodeData::from_slice(b"base"))
        .unwrap();
    store.sync_all().unwrap();

    // Well under the rotation length: an ordinary append.
    store
        .put(
            &collection,
            &distinct_id(2),
            &NodeData::from_slice(b"below"),
        )
        .unwrap();
    let before = store.stats();
    store.sync_all().unwrap();
    let after = store.stats();
    assert_eq!(after.delta_appends - before.delta_appends, 1);
    assert_eq!(after.checkpoint_writes - before.checkpoint_writes, 0);

    // At the rotation length: a checkpoint, with no failed append first.
    let at = store.delta_log_rotate_bytes();
    store.delta_state.lock().log_bytes = at;
    store
        .put(&collection, &distinct_id(3), &NodeData::from_slice(b"at"))
        .unwrap();
    let before = store.stats();
    store.sync_all().unwrap();
    let after = store.stats();
    assert_eq!(after.delta_appends - before.delta_appends, 0);
    assert_eq!(after.checkpoint_writes - before.checkpoint_writes, 1);
    assert!(
        store.delta_state.lock().log_bytes < store.delta_log_rotate_bytes(),
        "the rotation starts a fresh log"
    );
    drop(store);
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    for id in 1..=3 {
        assert!(reopened
            .get(&collection, &distinct_id(id))
            .unwrap()
            .is_some());
    }
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// A full checkpoint records where its time went. The phases are disjoint
/// stretches of one call, so they never add up to more than it; what they do
/// not cover is reported by `unaccounted`.
#[test]
fn a_checkpoint_records_a_phase_breakdown() {
    let dir = test_dir("checkpoint_breakdown");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    assert!(store.checkpoint_breakdown().is_none());
    store
        .put(&[0xD5; 16], &distinct_id(1), &NodeData::from_slice(b"one"))
        .unwrap();
    store.sync_all().unwrap();
    let breakdown = store.checkpoint_breakdown().expect("a checkpoint ran");
    assert!(breakdown.total > Duration::ZERO);
    assert!(
        breakdown.unaccounted() <= breakdown.total,
        "the residual cannot exceed the whole"
    );
    assert!(breakdown.write > Duration::ZERO, "the write fsyncs");
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn concurrent_puts_during_sync_keep_using_the_v1_append_path() {
    let dir = test_dir("concurrent_put_sync_delta");
    let store = Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(1),
            &NodeData::new(bytes::Bytes::from_static(b"base")),
        )
        .unwrap();
    store.sync_all().unwrap();
    let before = store.stats();

    let writers: Vec<_> = (2..18u8)
        .map(|seed| {
            let store = Arc::clone(&store);
            std::thread::spawn(move || {
                store
                    .put(
                        &TEST_COLLECTION,
                        &distinct_id(seed),
                        &NodeData::new(bytes::Bytes::from(vec![seed; 128])),
                    )
                    .unwrap();
            })
        })
        .collect();
    for _ in 0..32 {
        store.sync_all().unwrap();
        std::thread::yield_now();
    }
    for writer in writers {
        writer.join().unwrap();
    }
    store.sync_all().unwrap();

    let after = store.stats();
    assert_eq!(
        after.checkpoint_writes - before.checkpoint_writes,
        0,
        "concurrent puts must not make the pre-lock fingerprint stale and force rewrites"
    );
    assert!(after.delta_appends - before.delta_appends > 0);
    drop(store);

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    for seed in 2..18u8 {
        assert!(reopened
            .get(&TEST_COLLECTION, &distinct_id(seed))
            .unwrap()
            .is_some());
    }
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn checkpoint_rewrite_budget_defers_invalidated_rewrites() {
    const ROUNDS: u8 = 5;
    let dir = test_dir("checkpoint_rewrite_budget");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    // Once a rewrite has run, defer the next for an hour; no size budget.
    store.set_checkpoint_rewrite_budget(Duration::from_secs(3600), 0);
    let before = store.stats();
    let mut written: Vec<([u8; 16], [u8; 16], Vec<u8>)> = Vec::new();
    for round in 0..ROUNDS {
        let mut cid = [0u8; 16];
        cid[0] = 0xB0;
        cid[1] = round;
        for i in 0..3u8 {
            let id = distinct_id(i);
            let value = format!("budget round {round} node {i}").into_bytes();
            store
                .put(&cid, &id, &NodeData::new(bytes::Bytes::from(value.clone())))
                .unwrap();
            written.push((cid, id, value));
        }
        store.sync_all().unwrap();
    }
    let after = store.stats();
    let checkpoints = after.checkpoint_writes - before.checkpoint_writes;
    let skips = after.checkpoint_skips - before.checkpoint_skips;
    eprintln!(
        "rewrite-budget impact over {ROUNDS} barriers: checkpoint_writes={checkpoints} \
         checkpoint_skips={skips} delta_appends={}",
        after.delta_appends - before.delta_appends
    );
    assert_eq!(
        checkpoints, 1,
        "one baseline rewrite, then the budget defers"
    );
    assert_eq!(
        skips, 0,
        "v1 snapshots avoid checkpoint skips for ordinary structural changes"
    );
    assert_eq!(
        after.delta_appends - before.delta_appends,
        u64::from(ROUNDS - 1)
    );
    drop(store);

    // The v1 log replays the collection snapshots on reopen.
    let reopened = PackfileStorage::open(dir).unwrap();
    assert_eq!(
        reopened
            .open_timings()
            .expect("open must record timings")
            .path,
        OpenPath::Checkpoint,
        "the checkpoint plus v1 log should avoid a full scan"
    );
    for (cid, id, expected) in &written {
        let got = reopened
            .get(cid, id)
            .unwrap()
            .expect("record survives the rescan");
        assert_eq!(got.bytes.as_ref(), expected.as_slice());
    }
}

/// With a journal enabled, `sync` makes the WAL group commit the
/// durability point rather than the per-shard pack fsyncs.
#[test]
fn journal_sync_routes_durability_through_wal() {
    let dir = test_dir("journal_sync_routing");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(dir.join("wal.bin")).unwrap();
    let id = distinct_id(7);
    store
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"wal")),
        )
        .unwrap();
    store.sync_all().unwrap();
    let timings = store.sync_timings().expect("sync must record timings");
    assert!(
        timings.wal > Duration::ZERO,
        "the journal group commit is the durability point"
    );
    assert_eq!(
        timings.pack_fsync,
        Duration::ZERO,
        "the barrier path must not fsync pack shards with a WAL"
    );
    assert_eq!(timings.journal_sync_calls, 1);
    assert!(timings.journal_records >= 1);
    assert!(timings.journal_fsync > Duration::ZERO);
    assert!(
        timings.journal_lock_wait + timings.journal_fsync <= timings.wal,
        "reported journal phases cannot exceed the WAL phase"
    );
    let stats = store.stats();
    assert_eq!(stats.publish_calls, 1);
    assert_eq!(stats.sync_diagnostics.worst_syncs.len(), 1);
    assert_eq!(stats.sync_diagnostics.peak_journal_in_flight, 1);
    assert_eq!(
        stats
            .sync_diagnostics
            .fsync_latency
            .buckets
            .iter()
            .sum::<u64>(),
        1
    );
    assert_eq!(
        stats
            .sync_diagnostics
            .lock_wait_latency
            .buckets
            .iter()
            .sum::<u64>(),
        1
    );
    let interval = store.take_sync_diagnostics();
    assert_eq!(interval.peak_journal_in_flight, 1);
    assert!(interval.max_journal_fsync > Duration::ZERO);
    assert_eq!(interval.max_journal_lock_wait, timings.journal_lock_wait);
    assert_eq!(interval.worst_syncs.len(), 1);
    assert_eq!(
        interval.fsync_latency.buckets.iter().sum::<u64>(),
        1,
        "taking diagnostics must return the completed interval"
    );
    assert_eq!(
        store.take_sync_diagnostics(),
        SyncDiagnosticsSnapshot::default(),
        "taking diagnostics must reset only the diagnostics interval"
    );
    assert_eq!(
        store.stats().sync_totals.calls,
        1,
        "taking diagnostics must preserve cumulative sync totals"
    );
    assert!(store.get(&TEST_COLLECTION, &id).unwrap().is_some());
    assert!(store.journal().expect("journal enabled").committed_lsn() >= 1);
}

/// A mutation committed to the journal after the last checkpoint is
/// re-applied by `replay_journal` on a fresh open.
#[test]
fn journal_replays_post_checkpoint_mutations_on_reopen() {
    let dir = test_dir("journal_replay");
    let journal_path = dir.join("wal.bin");
    let id = distinct_id(9);
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store.enable_journal(&journal_path).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(8),
                &NodeData::new(bytes::Bytes::from_static(b"checkpointed")),
            )
            .unwrap();
        store.sync_all().unwrap();
        // A second, non-structural put: the next sync's delta path does not
        // write a checkpoint, so this mutation stays journal-only.
        store
            .put(
                &TEST_COLLECTION,
                &id,
                &NodeData::new(bytes::Bytes::from_static(b"wal-only")),
            )
            .unwrap();
        store.sync_all().unwrap();
    }
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    reopened.enable_journal(&journal_path).unwrap();
    let replayed = reopened.replay_journal().unwrap();
    assert!(
        replayed >= 1,
        "the post-checkpoint mutation must be replayed"
    );
    assert!(reopened.get(&TEST_COLLECTION, &id).unwrap().is_some());
}

/// A single-pool journal may reclaim an older committed group while a
/// later group remains in the segment. Reopening that same store must
/// still replay the surviving suffix.
#[test]
fn single_pool_reclaim_then_replay_surviving_group() {
    let dir = test_dir("single_pool_reclaim_replay");
    let journal_path = dir.join("wal.bin");
    let reclaimed_id = distinct_id(10);
    let surviving_id = distinct_id(11);
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store.enable_journal(&journal_path).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(8),
                &NodeData::new(bytes::Bytes::from_static(b"checkpointed")),
            )
            .unwrap();
        store.sync_all().unwrap();

        store
            .put(
                &TEST_COLLECTION,
                &reclaimed_id,
                &NodeData::new(bytes::Bytes::from_static(b"reclaimed")),
            )
            .unwrap();
        let reclaimed_lsn = store.journal().unwrap().published_lsn();
        store.sync_all().unwrap();

        store
            .put(
                &TEST_COLLECTION,
                &surviving_id,
                &NodeData::new(bytes::Bytes::from_static(b"surviving")),
            )
            .unwrap();
        store.sync_all().unwrap();
        let journal = store.journal().unwrap();
        let surviving_lsn = journal.published_lsn();
        assert!(surviving_lsn > reclaimed_lsn);
        journal.reclaim_through(reclaimed_lsn).unwrap();
    }

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    reopened.enable_journal(&journal_path).unwrap();
    assert_eq!(reopened.replay_journal().unwrap(), 1);
    assert!(reopened
        .get(&TEST_COLLECTION, &surviving_id)
        .unwrap()
        .is_some());
    assert!(reopened
        .get(&TEST_COLLECTION, &reclaimed_id)
        .unwrap()
        .is_some());
}

/// A checkpoint must bound journal replay by the LSN that is actually
/// *committed*, never the published one. A concurrent put can publish
/// above the last WAL commit, and LSNs above `committed_lsn` are discarded
/// and reused after a crash -- recording one as covered would make a
/// reopen skip a future mutation that reuses it. Drive the full-checkpoint
/// path directly so a pending (published, uncommitted) put is live without
/// the barrier commit that a real `sync` would have done first.
#[test]
fn checkpoint_records_the_committed_journal_lsn() {
    let dir = test_dir("journal_checkpoint_committed_lsn");
    let journal_path = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&journal_path).unwrap();

    // Commit one mutation so the journal has a non-zero durable prefix.
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(41),
            &NodeData::new(bytes::Bytes::from_static(b"committed")),
        )
        .unwrap();
    store.sync_all().unwrap();
    let journal = store.journal().expect("journal enabled");
    let committed = journal.committed_lsn();
    assert_eq!(
        journal.published_lsn(),
        committed,
        "test setup: a completed sync leaves nothing published-but-uncommitted"
    );
    assert!(
        committed > 0,
        "test setup: the first sync must commit an LSN"
    );

    // Publish a second mutation into a new collection WITHOUT committing:
    // this is the state a concurrent `put` leaves behind after a barrier.
    store
        .put(
            &SECOND_COLLECTION,
            &distinct_id(42),
            &NodeData::new(bytes::Bytes::from_static(b"pending")),
        )
        .unwrap();
    let journal = store.journal().expect("journal enabled");
    let published = journal.published_lsn();
    assert!(
        published > journal.committed_lsn(),
        "test setup: the second put must be published but uncommitted"
    );

    // Run the full-checkpoint path as a sync would, but without the
    // barrier that would advance `committed_lsn` past the pending put.
    assert!(
        store
            .persist_index_checkpoint()
            .expect("checkpoint must succeed"),
        "a dirty store must write a checkpoint"
    );

    let covered = PackfileStorage::read_journal_lsn(&dir);
    assert_eq!(
        covered, committed,
        "the checkpoint must record the committed LSN, not a published-only one"
    );
    assert!(
        covered < published,
        "recording the published LSN would let a reopen skip a reused LSN"
    );
}

/// Hold the next background checkpoint tail until the returned sender is
/// used or dropped; with `fail` the tail then errors instead of installing.
fn hold_next_checkpoint_tail(store: &PackfileStorage, fail: bool) -> std::sync::mpsc::Sender<()> {
    store.hold_next_checkpoint_tail(fail)
}

fn put_bytes(store: &PackfileStorage, byte: u8) {
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(byte),
            &NodeData::new(bytes::Bytes::from(vec![byte; 8])),
        )
        .unwrap();
}

fn assert_all_present(store: &PackfileStorage, bytes: &[u8]) {
    for &byte in bytes {
        assert!(
            store
                .get(&TEST_COLLECTION, &distinct_id(byte))
                .unwrap()
                .is_some(),
            "record {byte} must be readable"
        );
    }
}

/// Copy every file of `from` into a fresh directory `name`, the disk a crash
/// at this instant would leave (files here are all fsynced or rebuildable).
fn copy_store_dir(from: &Path, name: &str) -> PathBuf {
    let to = test_dir(name);
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            // The live writer lock is not database state in a crash image.
            if entry.file_name() == ".mtxdb.lock" {
                continue;
            }
            fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
    to
}

/// The first sync of a store that opened without a checkpoint takes the full
/// path. While its tail is held the WAL is neither covered nor reclaimed, a
/// second sync starts no second checkpoint, everything synced in the window
/// survives a crash at that instant, and releasing the tail installs the
/// image and advances coverage.
#[test]
fn a_background_checkpoint_holds_the_wal_until_its_image_is_durable() {
    let dir = test_dir("bg_checkpoint_holds_wal");
    let journal_path = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&journal_path).unwrap();
    store.set_background_checkpoint(true);
    let covered_before = store.durable_coverage();
    put_bytes(&store, 1);
    let release = hold_next_checkpoint_tail(&store, false);
    store.sync().unwrap();
    assert!(store.checkpoint_in_flight(), "the tail runs on a worker");
    assert_eq!(store.durable_coverage(), covered_before);

    put_bytes(&store, 2);
    store.sync().unwrap();
    assert!(store.checkpoint_in_flight(), "one worker, not two");
    assert_eq!(
        store.durable_coverage(),
        covered_before,
        "no coverage before the image is durable"
    );

    // A crash now finds no new image, the old (absent) one, and the WAL.
    let crashed = copy_store_dir(&dir, "bg_checkpoint_holds_wal_crash");
    let after_crash = PackfileStorage::open(crashed.clone()).unwrap();
    after_crash.enable_journal(crashed.join("wal.bin")).unwrap();
    after_crash.replay_journal().unwrap();
    assert_all_present(&after_crash, &[1, 2]);
    drop(after_crash);

    drop(release);
    store.wait_for_checkpoint();
    assert!(!store.checkpoint_in_flight());
    assert!(
        store.durable_coverage() > covered_before,
        "the installed image advances coverage"
    );
    assert!(store.checkpoint_breakdown().is_some());
    drop(store);
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    reopened.enable_journal(&journal_path).unwrap();
    reopened.replay_journal().unwrap();
    assert_all_present(&reopened, &[1, 2]);
}

/// A collection created after the handoff, while the tail is held, is in
/// neither the captured image nor a log the image names. It must survive a
/// crash before the tail finishes and a reopen after it: the creation lock
/// is released at the handoff on the strength of this.
#[test]
fn a_collection_created_during_a_background_checkpoint_is_not_lost() {
    let dir = test_dir("bg_checkpoint_new_collection");
    let journal_path = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&journal_path).unwrap();
    store.set_background_checkpoint(true);
    put_bytes(&store, 1);
    let release = hold_next_checkpoint_tail(&store, false);
    store.sync().unwrap();
    assert!(store.checkpoint_in_flight());
    store
        .put(
            &SECOND_COLLECTION,
            &distinct_id(9),
            &NodeData::new(bytes::Bytes::from_static(b"late")),
        )
        .unwrap();
    store.sync().unwrap();
    let crashed = copy_store_dir(&dir, "bg_checkpoint_new_collection_crash");
    let after_crash = PackfileStorage::open(crashed.clone()).unwrap();
    after_crash.enable_journal(crashed.join("wal.bin")).unwrap();
    after_crash.replay_journal().unwrap();
    assert!(after_crash
        .get(&SECOND_COLLECTION, &distinct_id(9))
        .unwrap()
        .is_some());
    drop(after_crash);
    drop(release);
    store.wait_for_checkpoint();
    drop(store);
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    reopened.enable_journal(&journal_path).unwrap();
    reopened.replay_journal().unwrap();
    assert_all_present(&reopened, &[1]);
    assert!(reopened
        .get(&SECOND_COLLECTION, &distinct_id(9))
        .unwrap()
        .is_some());
}

/// A failed tail leaves the old state valid, reports, and the next sync
/// rewrites the checkpoint instead of appending to the orphaned epoch.
#[test]
fn a_failed_background_checkpoint_keeps_the_wal_and_is_retried() {
    let dir = test_dir("bg_checkpoint_fails");
    let journal_path = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&journal_path).unwrap();
    store.set_background_checkpoint(true);
    put_bytes(&store, 1);
    let release = hold_next_checkpoint_tail(&store, true);
    store.sync().unwrap();
    assert!(store.checkpoint_in_flight());
    drop(release);
    store.wait_for_checkpoint();
    assert!(!store.checkpoint_in_flight());
    assert_eq!(store.durable_coverage(), 0, "a failed tail claims nothing");
    assert!(
        store.delta_state.lock().base_fingerprint.is_none(),
        "the orphaned epoch is forgotten"
    );
    put_bytes(&store, 2);
    store.sync().unwrap();
    store.wait_for_checkpoint();
    assert!(store.durable_coverage() > 0, "the retry installed an image");
    drop(store);
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    reopened.enable_journal(&journal_path).unwrap();
    reopened.replay_journal().unwrap();
    assert_all_present(&reopened, &[1, 2]);
}

/// Near the WAL cap a sync waits for the tail instead of letting it run on
/// with reclaim suppressed.
#[test]
fn a_sync_in_the_wal_emergency_zone_waits_for_the_tail() {
    let dir = test_dir("bg_checkpoint_emergency");
    let journal_path = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&journal_path).unwrap();
    store.set_background_checkpoint(true);
    put_bytes(&store, 1);
    let release = hold_next_checkpoint_tail(&store, false);
    store.sync().unwrap();
    assert!(store.checkpoint_in_flight());
    let journal = store.journal().expect("journal enabled");
    journal.set_segment_cap(journal.segment_len() + journal.segment_len() / 4);
    assert!(journal.in_emergency_zone());
    put_bytes(&store, 2);
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(release);
    });
    store.sync().unwrap();
    releaser.join().unwrap();
    assert!(
        !store.checkpoint_in_flight(),
        "the sync had to wait for the tail"
    );
    assert!(store.durable_coverage() > 0);
}

#[test]
fn test_swizzle_callback() {
    static SWIZZLE_CALLS: AtomicU64 = AtomicU64::new(0);
    static CACHED_CHILDREN_FOUND: AtomicU64 = AtomicU64::new(0);

    fn test_swizzle(
        data: &NodeData,
        children: &[NodeId],
        cached: &[Option<Arc<NodeData>>],
    ) -> NodeData {
        SWIZZLE_CALLS.fetch_add(1, Ordering::Relaxed);
        assert_eq!(children.len(), 2);
        for entry in cached {
            if entry.is_some() {
                CACHED_CHILDREN_FOUND.fetch_add(1, Ordering::Relaxed);
            }
        }
        data.clone()
    }

    let dir = test_dir("swizzle");
    let store = PackfileStorage::open_with_swizzle(dir, 100, test_swizzle).unwrap();

    let parent_id = [0x10u8; 16];
    let child_a = [0x20u8; 16];
    let child_b = [0x30u8; 16];

    let data_a = NodeData::new(bytes::Bytes::from_static(b"child A"));
    let data_b = NodeData::new(bytes::Bytes::from_static(b"child B"));
    let parent_data = NodeData::new(bytes::Bytes::from_static(b"parent with children"));

    store.put(&TEST_COLLECTION, &child_a, &data_a).unwrap();
    store.put(&TEST_COLLECTION, &child_b, &data_b).unwrap();
    store
        .put(&TEST_COLLECTION, &parent_id, &parent_data)
        .unwrap();

    if let Some(gen) = store.generation(&TEST_COLLECTION) {
        gen.cache.clear();
    }
    store.put(&TEST_COLLECTION, &child_a, &data_a).unwrap();
    store.put(&TEST_COLLECTION, &child_b, &data_b).unwrap();

    let extract = |_data: &NodeData| -> Vec<NodeId> { vec![child_a, child_b] };

    let result = store
        .get_swizzled(&TEST_COLLECTION, &parent_id, extract)
        .unwrap();
    assert!(result.is_some());
    let node_ref = result.unwrap();
    assert!(node_ref.is_resolved());
    assert_eq!(node_ref.structural_hash(), &parent_id);

    assert_eq!(SWIZZLE_CALLS.load(Ordering::Relaxed), 1);
    assert_eq!(CACHED_CHILDREN_FOUND.load(Ordering::Relaxed), 2);
}

#[test]
fn test_sync() {
    let dir = test_dir("sync");
    let store = PackfileStorage::open(dir).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &[0xAA; 16],
            &NodeData::new(bytes::Bytes::from_static(b"hi")),
        )
        .unwrap();
    store.sync().unwrap();
}

#[test]
fn test_probe_reopen_first_append_sync_path_no_growth() {
    // Discriminates reopen-materialization cost from real capacity-growth
    // cost: build to a load well under the 75% grow threshold (so the
    // post-reopen append batch cannot trigger `index_grow_count`), then
    // reopen and append. Reopen should continue the v1 epoch directly.
    let dir = test_dir("probe_reopen_sync_no_growth");
    let total = 2000u32; // 2032 / 4096 is well under the 75% grow threshold.
    build_reopen_probe_checkpoint(&dir, total);
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        let before = store.stats();
        reopen_probe_put_range(&store, total..(total + 32), 32, |_| {
            NodeData::new(bytes::Bytes::from_static(b"y"))
        });
        let after_put = store.stats();
        let d = store.delta_state.lock();
        let room = store.generation(&REOPEN_PROBE_COLLECTION).unwrap();
        eprintln!(
            "AFTER REOPEN PUT: cap={} len={} load={:.3} clones+={} grows+={} invalids+={} | pending={:?}",
            room.index.capacity(),
            room.index.len(),
            reopen_probe_load_factor(&room),
            after_put.put_many_clone_path_calls - before.put_many_clone_path_calls,
            after_put.index_grow_count - before.index_grow_count,
            after_put.delta_invalidations - before.delta_invalidations,
            d.pending.keys().collect::<Vec<_>>(),
        );
        assert_eq!(
            after_put.index_grow_count - before.index_grow_count,
            0,
            "test setup invariant violated: this batch must not trigger real growth"
        );
        assert_eq!(
            after_put.delta_invalidations - before.delta_invalidations,
            0
        );
        assert!(matches!(
            d.pending.get(&REOPEN_PROBE_COLLECTION),
            Some(PendingDelta::Redo(_))
        ));
        drop(d);
        store.sync().unwrap();
        let st = store.stats();
        let ts = store.sync_timings().unwrap();
        eprintln!(
            "REOPEN SYNC TIMINGS (no growth): checkpoint={:?} delta={:?} total={:?}",
            ts.checkpoint, ts.delta_log, ts.total
        );
        eprintln!(
            "REOPEN SYNC STATS (no growth): ckpt_writes+={} delta_appends+={}",
            st.checkpoint_writes - before.checkpoint_writes,
            st.delta_appends - before.delta_appends,
        );
        assert_eq!(st.checkpoint_writes - before.checkpoint_writes, 0);
        assert_eq!(st.delta_appends - before.delta_appends, 1);
        assert_eq!(ts.checkpoint, std::time::Duration::ZERO);
        assert!(ts.delta_log > std::time::Duration::ZERO);
    }
}

const REOPEN_PROBE_COLLECTION: [u8; 16] = [0x11; 16];

fn reopen_probe_id(i: u32) -> NodeId {
    let mut id = [0u8; 16];
    id[0..4].copy_from_slice(&i.to_le_bytes());
    id[8..12].copy_from_slice(&(i ^ 0x9E37_79B9).to_le_bytes());
    id
}

fn reopen_probe_payload(i: u32) -> NodeData {
    let mut payload = vec![0u8; 1024];
    let seed = u64::from(i).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xDEAD_BEEF;
    payload[..2].copy_from_slice(&seed.to_le_bytes()[..2]);
    NodeData::new(bytes::Bytes::from(payload))
}

fn reopen_probe_put_range(
    store: &PackfileStorage,
    range: std::ops::Range<u32>,
    batch_size: usize,
    payload: impl Fn(u32) -> NodeData,
) {
    let mut batch = Vec::with_capacity(batch_size);
    for i in range {
        batch.push((reopen_probe_id(i), payload(i)));
        if batch.len() == batch_size {
            store.put_many(&REOPEN_PROBE_COLLECTION, &batch).unwrap();
            batch.clear();
        }
    }
    if !batch.is_empty() {
        store.put_many(&REOPEN_PROBE_COLLECTION, &batch).unwrap();
    }
}

fn reopen_probe_load_factor(room: &CollectionGeneration) -> f64 {
    f64::from(u32::try_from(room.index.len()).expect("probe index length fits in u32"))
        / f64::from(room.index.capacity())
}

fn build_reopen_probe_checkpoint(dir: &std::path::Path, total: u32) {
    let store = PackfileStorage::open_with_cache_and_policies(
        dir.to_path_buf(),
        0,
        true,
        packfile::ChecksumPolicy::Full,
    )
    .unwrap()
    .with_append_policy(shard::AppendPolicy::buffered());
    reopen_probe_put_range(&store, 0..total, 256, reopen_probe_payload);
    store.sync_all().unwrap();
    let stats = store.stats();
    let room = store.generation(&REOPEN_PROBE_COLLECTION).unwrap();
    eprintln!(
        "BUILD done: cap={} len={} load={:.3} gen={} | clones={} grows={} ckpt_writes={} delta_appends={}",
        room.index.capacity(), room.index.len(), reopen_probe_load_factor(&room), room.generation,
        stats.put_many_clone_path_calls, stats.index_grow_count, stats.checkpoint_writes,
        stats.delta_appends,
    );
}

#[test]
fn test_probe_reopen_first_append_sync_path() {
    let dir = test_dir("probe_reopen_sync");
    let total = 3051u32;
    build_reopen_probe_checkpoint(&dir, total);
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        let d = store.delta_state.lock();
        eprintln!(
            "REOPEN delta_state: base_fingerprint={:?} pending={} log_bytes={}",
            d.base_fingerprint,
            d.pending.len(),
            d.log_bytes
        );
        let room = store.generation(&REOPEN_PROBE_COLLECTION).unwrap();
        eprintln!(
            "REOPEN room: cap={} len={} load={:.3} gen={} base_gen={:?}",
            room.index.capacity(),
            room.index.len(),
            reopen_probe_load_factor(&room),
            room.generation,
            d.base_generations.get(&REOPEN_PROBE_COLLECTION),
        );
        drop(d);
        drop(room);

        let before = store.stats();
        reopen_probe_put_range(&store, total..(total + 32), 32, |_| {
            NodeData::new(bytes::Bytes::from_static(b"y"))
        });
        let after_put = store.stats();
        let d = store.delta_state.lock();
        eprintln!(
            "AFTER REOPEN PUT: clones+={} grows+={} invalids+={} | pending={:?}",
            after_put.put_many_clone_path_calls - before.put_many_clone_path_calls,
            after_put.index_grow_count - before.index_grow_count,
            after_put.delta_invalidations - before.delta_invalidations,
            d.pending.keys().collect::<Vec<_>>(),
        );
        assert_eq!(
            after_put.put_many_clone_path_calls - before.put_many_clone_path_calls,
            0,
            "bucket-backed writes do not use the former whole-index clone path"
        );
        assert_eq!(after_put.index_grow_count - before.index_grow_count, 1);
        assert_eq!(
            after_put.delta_invalidations - before.delta_invalidations,
            0,
            "growth of a reopened index is logical, not a snapshot"
        );
        assert!(matches!(
            d.pending.get(&REOPEN_PROBE_COLLECTION),
            Some(PendingDelta::Redo(_))
        ));
        drop(d);
        store.sync().unwrap();
        let st = store.stats();
        let ts = store.sync_timings().unwrap();
        eprintln!(
            "REOPEN SYNC TIMINGS: flush={:?} fsync={:?} checkpoint={:?} delta={:?} total={:?}",
            ts.pack_flush, ts.pack_fsync, ts.checkpoint, ts.delta_log, ts.total
        );
        eprintln!(
            "REOPEN SYNC STATS: ckpt_writes+={} delta_appends+={}",
            st.checkpoint_writes - before.checkpoint_writes,
            st.delta_appends - before.delta_appends,
        );
        assert_eq!(st.checkpoint_writes - before.checkpoint_writes, 0);
        assert_eq!(st.delta_appends - before.delta_appends, 1);
        assert_eq!(ts.checkpoint, std::time::Duration::ZERO);
        assert!(ts.delta_log > std::time::Duration::ZERO);

        reopen_probe_put_range(&store, (total + 32)..(total + 288), 256, |_| {
            NodeData::new(bytes::Bytes::from_static(b"z"))
        });
        store.sync().unwrap();
        let ts = store.sync_timings().unwrap();
        eprintln!(
            "SECOND SYNC TIMINGS: checkpoint={:?} delta={:?} total={:?}",
            ts.checkpoint, ts.delta_log, ts.total
        );
        assert_eq!(ts.checkpoint, std::time::Duration::ZERO);
        assert!(ts.delta_log > std::time::Duration::ZERO);
    }
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    for i in total..(total + 288) {
        let got = reopened
            .get(&REOPEN_PROBE_COLLECTION, &reopen_probe_id(i))
            .unwrap()
            .expect("snapshot and following incrementals survive reopen");
        assert_eq!(got.bytes.as_ref(), if i < total + 32 { b"y" } else { b"z" });
    }
}

#[test]
fn write_sync_write_sync_reopens_from_the_checkpoint() {
    let dir = test_dir("two_sync_checkpoint_reopen");
    let collection = [0x6D; 16];
    let first = batch_node(0xA1);
    let second = batch_node(0xA2);
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(&collection, &first, &NodeData::from_slice(b"first"))
        .unwrap();
    store.sync_all().unwrap();
    store
        .put(&collection, &second, &NodeData::from_slice(b"second"))
        .unwrap();
    store.sync_all().unwrap();
    drop(store);

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        reopened.open_timings().unwrap().path,
        OpenPath::Checkpoint,
        "the second sync must leave a checkpoint-usable index, not force a full scan"
    );
    assert_eq!(
        reopened.get(&collection, &first).unwrap().unwrap().bytes,
        bytes::Bytes::from_static(b"first")
    );
    assert_eq!(
        reopened.get(&collection, &second).unwrap().unwrap().bytes,
        bytes::Bytes::from_static(b"second")
    );
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_checkpoint_prepare_is_abandoned_and_the_next_sync_rewrites() {
    let dir = test_dir("checkpoint_prepare_failure_recovers");
    let collection = [0xB7; 16];
    let first = batch_node(0x51);
    let second = batch_node(0x52);
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(&collection, &first, &NodeData::from_slice(b"first"))
        .unwrap();
    store.sync_all().unwrap();

    store.fail_next_checkpoint_prepare();
    store
        .put(&collection, &second, &NodeData::from_slice(b"second"))
        .unwrap();
    let error = store
        .force_index_checkpoint()
        .expect_err("the injected prepare failure must surface");
    assert!(matches!(error, StorageError::Io(_)), "{error}");
    assert_eq!(
        store.delta_state.lock().base_fingerprint,
        None,
        "the failed image must be abandoned"
    );
    assert!(
        fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .all(|entry| !entry
                .file_name()
                .to_string_lossy()
                .starts_with("index.checkpoint.tmp.")),
        "failed preparation must remove its temporary checkpoint"
    );

    // The failed prepare must not leave the session's delta epoch pointing at
    // an image that was never written: the next sync reaches the rewrite path
    // instead of appending to an orphaned log.
    let third = batch_node(0x53);
    store
        .put(&collection, &third, &NodeData::from_slice(b"third"))
        .unwrap();
    store.sync_all().unwrap();
    drop(store);

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        reopened.open_timings().unwrap().path,
        OpenPath::Checkpoint,
        "the recovery sync must install a usable checkpoint"
    );
    assert_eq!(
        reopened.get(&collection, &first).unwrap().unwrap().bytes,
        bytes::Bytes::from_static(b"first")
    );
    assert_eq!(
        reopened.get(&collection, &second).unwrap().unwrap().bytes,
        bytes::Bytes::from_static(b"second")
    );
    assert_eq!(
        reopened.get(&collection, &third).unwrap().unwrap().bytes,
        bytes::Bytes::from_static(b"third")
    );
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_rebuild_index_triggers_on_full_table() {
    let dir = test_dir("rebuild_index_full");
    let store = PackfileStorage::open(dir).unwrap();

    let threshold = 3073u32;
    for i in 0..threshold {
        let mut id = [0u8; 16];
        id[0..4].copy_from_slice(&i.to_le_bytes());
        id[8..12].copy_from_slice(&(i + 1).to_le_bytes());
        store
            .put(
                &TEST_COLLECTION,
                &id,
                &NodeData::new(bytes::Bytes::from_static(b"x")),
            )
            .unwrap();
    }

    let mut extra = [0u8; 16];
    extra[0..4].copy_from_slice(&threshold.to_le_bytes());
    extra[8..12].copy_from_slice(&(threshold + 1).to_le_bytes());
    store
        .put(
            &TEST_COLLECTION,
            &extra,
            &NodeData::new(bytes::Bytes::from_static(b"y")),
        )
        .unwrap();

    let got = store.get(&TEST_COLLECTION, &extra).unwrap().unwrap();
    assert_eq!(got.bytes, bytes::Bytes::from_static(b"y"));
}

#[test]
fn full_scan_rebuild_keeps_latest_cross_shard_tombstone() {
    let dir = test_dir("streaming_rebuild_latest_tombstone");
    let collection = [0xA7; 16];
    let victim = distinct_id(251);
    {
        let store = PackfileStorage::open_with_max_shard_bytes(dir.clone(), 48 * 1024).unwrap();
        store
            .put(&collection, &victim, &NodeData::from_slice(b"old"))
            .unwrap();
        fill_incompressible(&store, &collection, 10_000, 120);
        store
            .put(&collection, &victim, &NodeData::from_slice(b"new"))
            .unwrap();
        fill_incompressible(&store, &collection, 20_000, 120);
        assert!(store.remove(&collection, &victim).unwrap());
        store.sync_all().unwrap();

        let versions: Vec<_> = store
            .scan_collection_records(&collection)
            .unwrap()
            .into_iter()
            .filter(|(_, id, _, _, _)| *id == victim)
            .collect();
        assert_eq!(versions.len(), 3, "old, overwrite, and tombstone frames");
        assert_eq!(
            versions
                .iter()
                .map(|record| record.0)
                .collect::<std::collections::HashSet<_>>()
                .len(),
            3,
            "each version should land in a different shard"
        );
    }

    // Removing both derived index files forces the next open to rebuild from
    // pack frames rather than trusting a checkpoint or shard-count sidecar.
    fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();
    fs::remove_file(PackfileStorage::shard_collections_path(&dir)).unwrap();
    let rebuilt = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(rebuilt.open_timings().unwrap().path, OpenPath::FullScan);
    assert!(
        rebuilt.get(&collection, &victim).unwrap().is_none(),
        "the newest tombstone must win over both older values"
    );
    assert!(
        !rebuilt.remove(&collection, &victim).unwrap(),
        "lookup_removed must report the key as already removed"
    );
    drop(rebuilt);
    fs::remove_dir_all(dir).ok();
}

/// Rebuild the compact run representation directly from pack frames, without
/// consulting `CollectionIndex`. This is deliberately test-only: it proves
/// the pack scan inputs before production open/materialization is changed.
fn rebuild_test_run_from_pack_frames(
    store: &PackfileStorage,
    collection: [u8; 16],
    run_dir: &std::path::Path,
) -> crate::index::run_store::RunStore {
    use crate::index::run_store::RunStore;
    use crate::index::sorted_run::{RunOp, RunRecord};

    let mut latest = std::collections::BTreeMap::new();
    let generation_floor = store.collection_generation_floor(&collection);
    if !store.is_deleted_collection(&collection) {
        let shards: HashMap<_, _> = store.shards.all_shards().into_iter().collect();
        let mut frames = store.scan_collection_records(&collection).unwrap();
        frames.sort_by_key(|(slot, _, offset, _, _)| {
            let shard = shards.get(slot).expect("scanned shard remains open");
            (shard.creation_seq, *offset)
        });
        for (slot, id, offset, _, removed) in frames {
            let shard = shards.get(&slot).expect("scanned shard remains open");
            if generation_floor.is_some_and(|floor| shard.creation_seq < floor) {
                continue;
            }
            let frame = store.shards.read_at(shard, offset, true).unwrap();
            let lsn = frame
                .metadata
                .as_ref()
                .and_then(|metadata| metadata.last_write_lsn)
                .unwrap_or(0);
            let op = if removed {
                RunOp::Delete
            } else {
                RunOp::Put(frame.data.to_vec())
            };
            latest.insert(id, RunRecord { lsn, op });
        }
    }

    // The durable position the scan is allowed to claim is the pool's pack
    // coverage, not the newest frame's LSN: one frame above the boundary does
    // not prove every earlier write reached the packs.
    let boundary = store.durable_coverage();
    let mut run =
        crate::index::run_store::test_util::create_pack_derived(run_dir, collection, 8).unwrap();
    for (id, record) in latest {
        assert!(
            record.lsn <= boundary,
            "frame LSN {} is above the scan boundary {boundary}",
            record.lsn
        );
        run.apply_rebuild(id, record).unwrap();
    }
    run.flush(boundary).unwrap();
    assert_eq!(
        run.memtable_len(),
        0,
        "the published run holds every record"
    );
    drop(run);
    // Reopen from disk so the assertions cannot pass from an unflushed
    // memtable.
    RunStore::open(run_dir, collection, 8).unwrap()
}

struct RebuildFixture {
    first: [u8; 16],
    overwritten: [u8; 16],
    current: [u8; 16],
    removed_after: [u8; 16],
    /// The LSN of the post-recreate removal of `removed_after`.
    removed_lsn: u64,
}

/// Write two generations into packs and return what a rebuild must reproduce.
///
/// Every write is published through `coordinator` and applied at the group's
/// last LSN, so the coordinator's collection versions and the persisted
/// version table are real. A rebuild must not depend on versions the fixture
/// only made up.
fn seed_rebuild_fixture(
    store: &PackfileStorage,
    coordinator: &JournalCoordinator,
    collection: [u8; 16],
) -> RebuildFixture {
    use crate::journal::Mutation;

    let first = distinct_id(31);
    let overwritten = distinct_id(32);
    let removed_before = distinct_id(33);
    let current = distinct_id(34);
    let removed_after = distinct_id(35);

    // Transactional applies stamp `last_write_lsn`; a direct put (the legacy
    // record below) leaves it absent, which a rebuild must keep as version 0.
    let apply = |mutation: Mutation| -> u64 {
        let receipt = coordinator
            .publish_group_tagged(
                crate::layout::ShardType::State,
                std::slice::from_ref(&mutation),
            )
            .unwrap();
        store
            .apply_transaction_mutation(&mutation, receipt.last_lsn)
            .unwrap();
        coordinator.transaction_materialized(receipt.first_lsn);
        receipt.last_lsn
    };
    let put = |id: [u8; 16], value: &'static [u8]| Mutation::Put {
        collection_id: collection,
        node_id: id,
        payload: value.to_vec(),
    };
    let remove = |id: [u8; 16]| Mutation::RemoveRecord {
        collection_id: collection,
        node_id: id,
    };

    // Generation 1: put, overwrite, remove, sync, reachable repack.
    apply(put(first, b"first!!!"));
    apply(put(overwritten, b"old-one!"));
    apply(put(removed_before, b"remove!!"));
    apply(put(overwritten, b"new-one!"));
    apply(remove(removed_before));
    store.sync_all().unwrap();
    store.set_live_roots(&collection, vec![first, overwritten]);
    store
        .repack_collection_reachable(&collection, |_id, _value| Vec::new())
        .unwrap_or_else(|error| panic!("generation-one repack failed: {error:?}"));
    store.sync_all().unwrap();

    // Delete the collection, then recreate it. The old generation is fenced.
    store.delete_collection(&collection).unwrap();
    apply(put(overwritten, b"new-gen!"));
    apply(put(current, b"current!"));
    apply(put(removed_after, b"gone!!!!"));
    let removed_lsn = apply(remove(removed_after));
    store.sync_all().unwrap();

    RebuildFixture {
        first,
        overwritten,
        current,
        removed_after,
        removed_lsn,
    }
}

#[test]
fn an_offline_checkpoint_preserves_the_persisted_version_floor() {
    use crate::journal::{JournalCoordinator, Mutation};

    let dir = test_dir("offline_checkpoint_versions");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let pack_dir = dir.join("packs");
    let wal = dir.join("wal.bin");
    let collection = [0xD4; 16];
    let key = distinct_id(41);

    let (written_lsn, before_versions, before_coverage) = {
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
        let store =
            PackfileStorage::open_with_max_shard_bytes(pack_dir.clone(), 16 * 1024).unwrap();
        store
            .enable_shared_journal(Arc::clone(&coordinator), crate::layout::ShardType::State)
            .unwrap();
        let mutation = Mutation::Put {
            collection_id: collection,
            node_id: key,
            payload: b"value!!!".to_vec(),
        };
        let receipt = coordinator
            .publish_group_tagged(
                crate::layout::ShardType::State,
                std::slice::from_ref(&mutation),
            )
            .unwrap();
        store
            .apply_transaction_mutation(&mutation, receipt.last_lsn)
            .unwrap();
        coordinator.transaction_materialized(receipt.first_lsn);
        store.sync_all().unwrap();
        let versions = crate::index::versions::read_versions(
            &pack_dir.join(crate::index::versions::INDEX_VERSIONS_FILE),
        )
        .unwrap();
        (
            receipt.last_lsn,
            versions,
            PackfileStorage::read_journal_lsn(&pack_dir),
        )
    };
    assert!(before_versions.covered_lsn >= written_lsn);

    // The log is gone. A maintenance open has no journal to snapshot versions
    // from, so it must keep the durable table rather than replace it.
    fs::remove_file(&wal).unwrap();
    let store = PackfileStorage::open(pack_dir.clone()).unwrap();

    // A damaged or missing versions file fails the checkpoint and stays as it
    // is, instead of being replaced by an empty table.
    let versions_path = pack_dir.join(crate::index::versions::INDEX_VERSIONS_FILE);
    let saved = fs::read(&versions_path).unwrap();
    fs::write(&versions_path, b"damaged").unwrap();
    assert!(store.force_index_checkpoint().is_err());
    assert_eq!(fs::read(&versions_path).unwrap(), b"damaged");
    fs::remove_file(&versions_path).unwrap();
    assert!(store.force_index_checkpoint().is_err());
    assert!(!versions_path.exists());
    fs::write(&versions_path, &saved).unwrap();

    // A valid but empty sidecar must not hide versions still present in the
    // checkpoint (for example after an interrupted two-file checkpoint tail).
    crate::index::versions::write_versions(&versions_path, &[], before_versions.covered_lsn)
        .unwrap();
    assert!(store.force_index_checkpoint().is_err());
    assert!(
        crate::index::versions::read_versions(&versions_path)
            .unwrap()
            .versions
            .is_empty(),
        "the conflicting sidecar remains untouched"
    );
    fs::write(&versions_path, saved).unwrap();

    store.force_index_checkpoint().unwrap();
    let after = crate::index::versions::read_versions(
        &pack_dir.join(crate::index::versions::INDEX_VERSIONS_FILE),
    )
    .unwrap();
    assert_eq!(
        after.covered_lsn, before_versions.covered_lsn,
        "offline checkpoint rewrote the versions coverage"
    );
    assert_eq!(
        after.versions, before_versions.versions,
        "offline checkpoint dropped the collection versions"
    );
    assert_eq!(
        PackfileStorage::read_journal_lsn(&pack_dir),
        before_coverage,
        "offline checkpoint lowered journal coverage"
    );

    // A crash after installing a newer checkpoint but before replacing its
    // versions file can leave a valid, older versions file. Maintenance must
    // select the checkpoint's newer snapshot instead of rolling it back.
    crate::index::versions::write_versions(
        &versions_path,
        &[],
        before_versions.covered_lsn.saturating_sub(1),
    )
    .unwrap();
    store.force_index_checkpoint().unwrap();
    drop(store);
    let recovered = crate::index::versions::read_versions(&versions_path).unwrap();
    assert_eq!(recovered, before_versions);
}

#[test]
fn an_unjournaled_store_without_saved_versions_still_allows_direct_writes() {
    let dir = test_dir("offline_unversioned_direct_write");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0x31),
            &NodeData::new(bytes::Bytes::from_static(b"x")),
        )
        .unwrap();
    store.sync_all().unwrap();
    drop(store);

    let versions =
        crate::index::versions::read_versions(&PackfileStorage::index_versions_path(&dir)).unwrap();
    assert!(
        versions.versions.is_empty() && versions.covered_lsn == 0,
        "the fixture has no collection versions"
    );

    // An unversioned, never-journaled pool must not be blocked: there is no
    // floor a direct write could fail to advance.
    let store = PackfileStorage::open(dir).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0x32),
            &NodeData::new(bytes::Bytes::from_static(b"y")),
        )
        .unwrap();
}

#[test]
fn a_missing_versions_file_with_a_versioned_checkpoint_refuses_direct_writes() {
    use crate::journal::{JournalCoordinator, Mutation};

    let dir = test_dir("offline_versioned_checkpoint_only");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let pack_dir = dir.join("packs");
    let wal = dir.join("wal.bin");
    let collection = [0xD5; 16];
    {
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
        let store = PackfileStorage::open(pack_dir.clone()).unwrap();
        store
            .enable_shared_journal(Arc::clone(&coordinator), crate::layout::ShardType::State)
            .unwrap();
        let mutation = Mutation::Put {
            collection_id: collection,
            node_id: distinct_id(0x33),
            payload: b"value!!!".to_vec(),
        };
        let receipt = coordinator
            .publish_group_tagged(
                crate::layout::ShardType::State,
                std::slice::from_ref(&mutation),
            )
            .unwrap();
        store
            .apply_transaction_mutation(&mutation, receipt.last_lsn)
            .unwrap();
        coordinator.transaction_materialized(receipt.first_lsn);
        store.sync_all().unwrap();
    }
    fs::remove_file(&wal).unwrap();
    fs::remove_file(PackfileStorage::index_versions_path(&pack_dir)).unwrap();

    // The checkpoint's header still records a version, so the pool counts as
    // versioned even though the versions file is gone.
    let store = PackfileStorage::open(pack_dir).unwrap();
    let error = store
        .put(
            &collection,
            &distinct_id(0x34),
            &NodeData::new(bytes::Bytes::from_static(b"z")),
        )
        .unwrap_err();
    assert!(
        matches!(error, StorageError::Unsupported(_)),
        "a versioned pool must refuse a direct write: {error:?}"
    );
    let error = store.force_index_checkpoint().unwrap_err();
    assert!(
        error.to_string().contains("saved collection versions"),
        "the error names the missing baseline, not a damaged checkpoint: {error}"
    );
}

#[test]
fn a_damaged_checkpoint_and_missing_versions_fails_closed() {
    let dir = test_dir("offline_damaged_checkpoint");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0x35),
            &NodeData::new(bytes::Bytes::from_static(b"x")),
        )
        .unwrap();
    store.sync_all().unwrap();

    fs::remove_file(PackfileStorage::index_versions_path(&dir)).unwrap();
    fs::write(PackfileStorage::index_checkpoint_path(&dir), b"damaged").unwrap();
    // The header is unreadable, so the store cannot prove it had no versions:
    // fail closed instead of replacing a possible floor with an empty table.
    let error = store.force_index_checkpoint().unwrap_err();
    assert!(
        error.to_string().contains("saved collection versions"),
        "the unreadable baseline is reported as missing history: {error}"
    );
}

#[test]
fn an_offline_open_promotes_a_newer_delta_version_table() {
    let shared = open_shared_wal_store("offline_delta_versions");
    shared.coordinator.set_reclaim_trigger_len(1);
    shared.put(&TEST_COLLECTION, 0..3);
    shared.sync_and_reclaim();
    shared.put(&TEST_COLLECTION, 3..6);
    shared.sync_and_reclaim();

    let table = PackfileStorage::delta_version_table(&shared.store_dir)
        .expect("the delta log carries a version table");
    let versions_path = PackfileStorage::index_versions_path(&shared.store_dir);
    let before = crate::index::versions::read_versions(&versions_path).unwrap();
    assert!(
        table.covered_lsn > before.covered_lsn,
        "the fixture needs a delta newer than index.versions ({} vs {})",
        table.covered_lsn,
        before.covered_lsn
    );

    let SharedWalStore {
        store_dir,
        store,
        coordinator,
        ..
    } = shared;
    drop(store);
    drop(coordinator);

    // Every writable open promotes the trusted delta table before a checkpoint
    // can run, so the offline handle never sees a newer baseline only in the
    // log.
    let reopened = PackfileStorage::open(store_dir).unwrap();
    let promoted = crate::index::versions::read_versions(&versions_path).unwrap();
    assert!(
        promoted.covered_lsn >= table.covered_lsn,
        "index.versions was not promoted to the delta's coverage"
    );
    for (collection, version) in &table.entries {
        assert!(
            promoted
                .versions
                .iter()
                .any(|(id, saved)| id == collection && saved >= version),
            "the delta's collection version was not promoted"
        );
    }
    drop(reopened);
}

#[test]
fn pack_frames_rebuild_inline_runs_after_remove_delete_recreate_and_repack() {
    use crate::index::sorted_run::RunOp;
    use crate::journal::JournalCoordinator;

    let dir = test_dir("derived_run_rebuild_proof");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let pack_dir = dir.join("packs");
    let run_dir = dir.join("derived-runs");
    let wal = dir.join("wal.bin");
    let collection = [0xD1; 16];

    let fixture = {
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
        let store =
            PackfileStorage::open_with_max_shard_bytes(pack_dir.clone(), 16 * 1024).unwrap();
        store
            .enable_shared_journal(Arc::clone(&coordinator), crate::layout::ShardType::State)
            .unwrap();
        let fixture = seed_rebuild_fixture(&store, &coordinator, collection);
        drop(store);
        fixture
    };

    // Reopen without the retained log, as after reclamation. The delete and
    // generation sidecars must still drive the rebuild.
    fs::remove_file(&wal).unwrap();
    let store = PackfileStorage::open(pack_dir).unwrap();
    // No journal is attached, so this is the only write whose frame has no
    // `last_write_lsn`: the rebuild must keep it at version 0. Public writes are
    // refused on a versioned store, so build the frame below that check.
    let legacy = distinct_id(36);
    store
        .put_internal(
            &collection,
            &legacy,
            &NodeData::from_slice(b"legacy!!"),
            None,
        )
        .unwrap();
    store.sync_all().unwrap();
    assert_eq!(
        store.record_last_write_lsn(&collection, &legacy).unwrap(),
        None
    );
    let overwritten_lsn = store
        .record_last_write_lsn(&collection, &fixture.overwritten)
        .unwrap()
        .expect("frame LSN");
    let current_lsn = store
        .record_last_write_lsn(&collection, &fixture.current)
        .unwrap()
        .expect("frame LSN");
    let removed_lsn = store
        .record_last_write_lsn(&collection, &fixture.removed_after)
        .unwrap()
        .expect("removal LSN");
    assert!(overwritten_lsn > 0 && current_lsn > 0 && removed_lsn > 0);

    let baseline: std::collections::BTreeMap<_, _> = store
        .scan_collection(&collection)
        .unwrap()
        .map(|entry| {
            let (id, value) = entry.unwrap();
            (id, value.bytes.to_vec())
        })
        .collect();
    assert_eq!(baseline.len(), 3, "current generation only");
    assert!(!baseline.contains_key(&fixture.first));
    assert!(!baseline.contains_key(&fixture.removed_after));
    assert_eq!(baseline[&legacy].as_slice(), b"legacy!!");

    // Prove the rebuild does not need the in-memory pack index.
    store.collections_write().remove(&collection);
    assert!(store.collections_read().get(&collection).is_none());
    let run = rebuild_test_run_from_pack_frames(&store, collection, &run_dir);

    let rebuilt: std::collections::BTreeMap<_, _> = run
        .iter_live()
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    assert_eq!(rebuilt, baseline, "rebuilt values match packs");
    assert_eq!(
        run.get(&fixture.overwritten).unwrap().unwrap().lsn,
        overwritten_lsn
    );
    assert_eq!(run.get(&fixture.current).unwrap().unwrap().lsn, current_lsn);
    assert_eq!(
        run.get(&legacy).unwrap().unwrap().lsn,
        0,
        "a frame without an LSN rebuilds at version 0"
    );
    assert!(
        !rebuilt.contains_key(&fixture.removed_after),
        "the live view suppresses the tombstone"
    );
    match run.get(&fixture.removed_after).unwrap() {
        Some(record) => {
            assert!(matches!(record.op, RunOp::Delete));
            assert_eq!(record.lsn, removed_lsn);
        }
        None => panic!("the current-generation tombstone must survive the rebuild"),
    }
    assert!(run.get(&fixture.first).unwrap().is_none(), "fenced gen 1");
    assert_eq!(run.coverage_lsn(), store.durable_coverage());
}

#[test]
fn slots_only_reopen_resolves_removed_state_from_the_frame() {
    let dir = test_dir("slots_only_lookup_removed");
    let collection = [0xA8; 16];
    let id = distinct_id(252);
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store
            .put(&collection, &id, &NodeData::from_slice(b"value"))
            .unwrap();
        assert!(store.remove(&collection, &id).unwrap());
        store.sync_all().unwrap();
    }

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        reopened.durable_removed(&collection, &id).unwrap(),
        Some(true),
        "the storage fallback verifies the full key and removal bit in the frame header"
    );
    drop(reopened);
    fs::remove_dir_all(dir).ok();
}

/// `durable_removed` resolves candidates from one generation, then pins the
/// shards those candidates point at. If a refresh or repack swaps the
/// generation in between, the pinned shards may be retired; the lookup must
/// retry against the new generation instead of reporting a stale answer.
#[test]
fn durable_removed_retries_when_generation_swaps_before_pin() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = test_dir("durable_removed_generation_retry");
    let collection = [0xAA; 16];
    let removed = distinct_id(0x71);
    let live = distinct_id(0x72);
    let store = Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    store
        .put(&collection, &removed, &NodeData::from_slice(b"old"))
        .unwrap();
    assert!(store.remove(&collection, &removed).unwrap());
    store
        .put(&collection, &live, &NodeData::from_slice(b"live"))
        .unwrap();
    store.sync_all().unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let swapped = Arc::new(AtomicBool::new(false));
    let weak = Arc::downgrade(&store);
    let hook = PackfileStorage::install_test_before_pin(Box::new({
        let calls = Arc::clone(&calls);
        let swapped = Arc::clone(&swapped);
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            if !swapped.swap(true, Ordering::SeqCst) {
                if let Some(store) = weak.upgrade() {
                    store.refresh_collection(&collection).unwrap();
                }
            }
        }
    }));

    assert_eq!(
        store.durable_removed(&collection, &removed).unwrap(),
        Some(true)
    );
    assert!(
        calls.load(Ordering::SeqCst) >= 2,
        "the lookup must retry after the generation swap"
    );
    assert_eq!(
        store.durable_removed(&collection, &live).unwrap(),
        Some(false)
    );
    drop(hook);
    drop(store);
    fs::remove_dir_all(dir).ok();
}

#[test]
fn durable_removed_keeps_full_checksum_verification() {
    use std::io::{Seek, SeekFrom, Write};

    let dir = test_dir("durable_removed_full_checksum");
    let collection = [0xAB; 16];
    let id = distinct_id(0x73);
    let store = PackfileStorage::open_with_policies(
        dir.clone(),
        true,
        crate::packfile::ChecksumPolicy::Full,
    )
    .unwrap();
    store
        .put(&collection, &id, &NodeData::from_slice(b"checksum target"))
        .unwrap();
    store.sync_all().unwrap();
    let (slot, offset) = store
        .generation(&collection)
        .unwrap()
        .index
        .lookup(&id)
        .unwrap();
    let shard = store.shards.get_shard(slot).unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&shard.path)
        .unwrap();
    let payload_byte = offset + 4 + u64::from(crate::packfile::FRAME_FIXED_LEN);
    file.seek(SeekFrom::Start(payload_byte)).unwrap();
    file.write_all(&[0xFF]).unwrap();
    file.sync_all().unwrap();

    let error = store.durable_removed(&collection, &id).unwrap_err();
    assert!(
        matches!(error, StorageError::Corrupt(_)),
        "full checksum policy must reject corruption during collection metadata lookup: {error}"
    );
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn durable_removed_checks_full_checksum_when_identity_header_mismatches() {
    use std::io::{Seek, SeekFrom, Write};

    let dir = test_dir("durable_removed_corrupt_identity_header");
    let collection = [0xAC; 16];
    let id = distinct_id(0x74);
    let store = PackfileStorage::open_with_policies(
        dir.clone(),
        true,
        crate::packfile::ChecksumPolicy::Full,
    )
    .unwrap();
    store
        .put(
            &collection,
            &id,
            &NodeData::from_slice(b"header checksum target"),
        )
        .unwrap();
    store.sync_all().unwrap();
    let (slot, offset) = store
        .generation(&collection)
        .unwrap()
        .index
        .lookup(&id)
        .unwrap();
    let shard = store.shards.get_shard(slot).unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&shard.path)
        .unwrap();
    // Frame layout: 4-byte frame length, flags, 4-byte uncompressed length,
    // then the 16-byte collection id covered by the frame CRC.
    file.seek(SeekFrom::Start(offset.saturating_add(9)))
        .unwrap();
    file.write_all(&[collection[0] ^ 1]).unwrap();
    file.sync_all().unwrap();

    let error = store.durable_removed(&collection, &id).unwrap_err();
    assert!(
        matches!(error, StorageError::Corrupt(_)),
        "full checksum policy must reject a corrupted live identity header: {error}"
    );
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn collection_len_overlay_handles_slots_only_tombstone_put_and_remove() {
    let dir = test_dir("collection_len_slots_only_overlay_tombstone");
    let wal = dir.join("wal.bin");
    let collection = [0xA9; 16];
    let tombstoned = distinct_id(250);
    let live = distinct_id(251);
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store
            .put(&collection, &tombstoned, &NodeData::from_slice(b"old"))
            .unwrap();
        assert!(store.remove(&collection, &tombstoned).unwrap());
        store
            .put(&collection, &live, &NodeData::from_slice(b"live"))
            .unwrap();
        store.sync_all().unwrap();
    }

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: tombstoned,
            payload: b"resurrected".to_vec(),
        }])
        .unwrap();
    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();
    reader.enable_read_journal(&wal).unwrap();
    assert_eq!(
        reader.durable_removed(&collection, &tombstoned).unwrap(),
        Some(true)
    );
    assert_eq!(
        reader.generation(&collection).unwrap().index.live_count(),
        1
    );
    assert_eq!(
        reader
            .get_read_committed(&collection, &[tombstoned])
            .unwrap()[0]
            .as_ref()
            .map(|data| data.bytes.as_ref()),
        Some(&b"resurrected"[..])
    );
    assert_eq!(reader.collection_len(&collection).unwrap(), Some(2));

    journal
        .append_group(&[JournalMutation::RemoveRecord {
            collection_id: collection,
            node_id: tombstoned,
        }])
        .unwrap();
    assert_eq!(
        reader.collection_len(&collection).unwrap(),
        Some(1),
        "overlay removal of an already-tombstoned durable key must not subtract twice"
    );

    drop(reader);
    drop(journal);
    fs::remove_dir_all(dir).ok();
}

#[test]
fn put_many_publishes_one_journal_group_for_the_whole_batch() {
    // A batch is one atomic publication, not one journal group per record.
    // This is the same visibility model DatabaseTransaction uses, and it keeps
    // the WAL framing and version bookkeeping proportional to batches rather
    // than records.
    let dir = test_dir("put_many_one_wal_group");
    let wal = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&wal).unwrap();

    let entries: Vec<_> = (0..64u8)
        .map(|byte| {
            (
                distinct_id(byte),
                NodeData::new(bytes::Bytes::from(format!("entry-{byte}"))),
            )
        })
        .collect();
    store.put_many(&TEST_COLLECTION, &entries).unwrap();
    store.flush_durable().unwrap();

    let scan = crate::journal::Journal::scan_read_only(&wal).unwrap();
    assert_eq!(
        scan.groups.len(),
        1,
        "put_many must publish one journal group, got {}",
        scan.groups.len()
    );
    assert_eq!(
        scan.groups[0]
            .last_lsn
            .saturating_sub(scan.groups[0].first_lsn)
            .saturating_add(1),
        entries.len() as u64
    );

    for (id, data) in &entries {
        assert_eq!(
            store.get(&TEST_COLLECTION, id).unwrap().unwrap().bytes,
            data.bytes
        );
    }

    drop(store);
    fs::remove_dir_all(dir).ok();
}

#[test]
fn test_put_many_publishes_successive_batches() {
    // Regression coverage for successful copy-on-write batch publication:
    // every record remains readable across several batches that need no
    // index growth.
    let dir = test_dir("put_many_successive_batches");
    let store = PackfileStorage::open(dir).unwrap();

    for batch in 0..8u32 {
        let entries: Vec<_> = (0..20u32)
            .map(|i| {
                let mut id = [0u8; 16];
                id[0..4].copy_from_slice(&batch.to_le_bytes());
                id[4..8].copy_from_slice(&i.to_le_bytes());
                (
                    id,
                    NodeData::new(bytes::Bytes::from(format!("v{batch}-{i}"))),
                )
            })
            .collect();
        store.put_many(&TEST_COLLECTION, &entries).unwrap();
    }

    for batch in 0..8u32 {
        for i in 0..20u32 {
            let mut id = [0u8; 16];
            id[0..4].copy_from_slice(&batch.to_le_bytes());
            id[4..8].copy_from_slice(&i.to_le_bytes());
            let got = store.get(&TEST_COLLECTION, &id).unwrap().unwrap();
            assert_eq!(got.bytes, bytes::Bytes::from(format!("v{batch}-{i}")));
        }
    }
}

#[test]
fn test_runtime_stats_counters_round_trip() {
    let dir = test_dir("runtime_stats_counters");
    let store = PackfileStorage::open(dir).unwrap();

    // Fresh store: every counter starts at zero (open_count counts the
    // one store assembled, not work).
    let snapshot = store.stats();
    assert_eq!(snapshot.open_count, 1);
    assert_eq!(snapshot.put_calls, 0);
    assert_eq!(snapshot.put_many_calls, 0);
    assert_eq!(snapshot.sync_calls, 0);
    assert_eq!(snapshot.get_calls, 0);

    // Read counters are opt-in: with stats disabled a get is invisible.
    store
        .put(
            &TEST_COLLECTION,
            &[0u8; 16],
            &NodeData::new(bytes::Bytes::from("solo")),
        )
        .unwrap();
    assert_eq!(store.stats().put_calls, 1);
    assert!(store.get(&TEST_COLLECTION, &[0u8; 16]).unwrap().is_some());
    assert_eq!(store.stats().get_calls, 0);
    assert_eq!(store.stats().get_misses, 0);

    // Enable read tracking, then a hit and a miss both count.
    store.set_stats_enabled(true);
    assert!(store.get(&TEST_COLLECTION, &[0u8; 16]).unwrap().is_some());
    assert!(store
        .get(&TEST_COLLECTION, &[0xFFu8; 16])
        .unwrap()
        .is_none());
    let snapshot = store.stats();
    assert_eq!(snapshot.get_calls, 2);
    assert_eq!(snapshot.get_misses, 1);
    assert_eq!(snapshot.get_latency.calls, 2);
    assert!(snapshot.get_latency.total > std::time::Duration::ZERO);
    assert!(snapshot.get_latency.max > std::time::Duration::ZERO);
    assert!(snapshot.get_latency.max >= snapshot.get_latency.total / 2);
    assert!(snapshot.get_latency.max <= snapshot.get_latency.total);
    assert_eq!(snapshot.get_latency.buckets.iter().sum::<u64>(), 2);

    // Batched writes against an already-materialized (non-mmap) index
    // mutate it in place and roll back via an undo log on failure,
    // rather than cloning -- so only the very first batch (which
    // creates the collection) pays the clone/materialize cost.
    let batches: Vec<Vec<(NodeId, NodeData)>> = (0..8u32)
        .map(|batch| {
            (0..8u32)
                .map(|i| {
                    let mut id = [2u8; 16];
                    id[0..4].copy_from_slice(&batch.to_le_bytes());
                    id[4..8].copy_from_slice(&i.to_le_bytes());
                    (
                        id,
                        NodeData::new(bytes::Bytes::from(format!("b{batch}-{i}"))),
                    )
                })
                .collect()
        })
        .collect();
    for entries in &batches {
        store.put_many(&SECOND_COLLECTION, entries).unwrap();
    }
    let snapshot = store.stats();
    assert_eq!(snapshot.put_many_calls, 8);
    assert_eq!(snapshot.put_many_records, 64);
    assert!(snapshot.put_many_bytes > 0);
    // Only the first batch creates `SECOND_COLLECTION` (the `None` arm,
    // which always materializes); every later batch finds an
    // already-owned, non-mmap index and takes the in-place fast path.
    assert_eq!(snapshot.put_many_clone_path_calls, 1);
    assert_eq!(snapshot.put_many_fast_path_calls, 7);
    assert_eq!(snapshot.put_many_latency.calls, 8);
    assert_eq!(snapshot.put_many_latency.buckets.iter().sum::<u64>(), 8);
    // 64 distinct records into a floor-sized 64-slot index must cross the
    // grow threshold at least once.
    assert!(snapshot.index_grow_count >= 1);
    assert!(snapshot.index_clone_time > std::time::Duration::ZERO);

    // Every put_many byte is the sum of entry payloads.
    let expected_bytes: u64 = batches
        .iter()
        .flatten()
        .map(|(_, data)| data.bytes.len() as u64)
        .sum();
    assert_eq!(snapshot.put_many_bytes, expected_bytes);

    // reset_stats zeroes the runtime counters but not open_count.
    store.read_refreshes.store(7, Ordering::Relaxed);
    store.read_refresh_bytes.store(123, Ordering::Relaxed);
    store.reset_stats();
    let snapshot = store.stats();
    assert_eq!(snapshot.open_count, 1);
    assert_eq!(snapshot.put_many_calls, 0);
    assert_eq!(snapshot.get_calls, 0);
    assert_eq!(snapshot.get_misses, 0);
    assert_eq!(snapshot.read_refreshes, 0);
    assert_eq!(snapshot.read_refresh_bytes, 0);
    assert_eq!(snapshot.get_latency.calls, 0);
    assert_eq!(snapshot.get_latency.max, std::time::Duration::ZERO);
    assert_eq!(snapshot.put_many_latency.calls, 0);

    // Sync accounting: the first (structurally invalidated) sync rewrites
    // the checkpoint; a later clean batch sync appends the delta log.
    store.sync().unwrap();
    assert_eq!(store.stats().sync_calls, 1);
    assert_eq!(store.stats().checkpoint_writes, 1);
    assert_eq!(store.stats().delta_appends, 0);
    store.put_many(&SECOND_COLLECTION, &batches[0]).unwrap();
    store.sync().unwrap();
    let snapshot = store.stats();
    assert_eq!(snapshot.sync_calls, 2);
    assert_eq!(snapshot.delta_appends, 1);
}

#[test]
fn stats_surfaces_max_index_probe_len_and_dirty_lock_wait() {
    let dir = test_dir("stats_probe_len_and_lock_wait");
    let store = PackfileStorage::open(dir).unwrap();

    // Fresh store, no writes: neither counter has anything to report.
    let snapshot = store.stats();
    assert_eq!(snapshot.max_index_probe_len, 0);
    assert_eq!(snapshot.dirty_lock_wait, std::time::Duration::ZERO);

    for i in 0..20u8 {
        let mut id = [0u8; 16];
        id[0] = i;
        store
            .put(
                &TEST_COLLECTION,
                &id,
                &NodeData::new(bytes::Bytes::from(vec![i])),
            )
            .unwrap();
    }
    // A real sync exercises the dirty-set lock at least once; the exact
    // wait duration is unmeasurable deterministically (uncontended in a
    // single-threaded test), but the field must be wired through from
    // `ShardPool::dirty_lock_wait` and never decrease.
    store.sync().unwrap();
    let after_sync = store.stats();
    assert!(after_sync.dirty_lock_wait >= snapshot.dirty_lock_wait);
    // 20 inserts into a real index will very likely walk at least one
    // non-trivial probe chain, but this is observability, not a
    // guarantee -- assert the field is wired through and sane
    // (bounded by the collection's own capacity) rather than a specific
    // value.
    assert!(after_sync.max_index_probe_len < 1000);
}

#[test]
fn test_read_amplification_counters_cover_batch_candidates() {
    let dir = test_dir("read_amplification_counters");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    let entries: Vec<_> = (0..4u8)
        .map(|value| {
            let mut id = [0u8; 16];
            id[0] = value;
            (id, NodeData::new(bytes::Bytes::from(vec![value; 8])))
        })
        .collect();
    writer.put_many(&TEST_COLLECTION, &entries).unwrap();
    writer.sync_all().unwrap();
    drop(writer);

    let reader = PackfileStorage::open_read_only(dir).unwrap();
    reader.set_stats_enabled(true);
    let ids: Vec<_> = entries.iter().map(|(id, _)| *id).collect();
    let results = reader.get_many(&TEST_COLLECTION, &ids).unwrap();
    assert_eq!(
        results.iter().filter(|value| value.is_some()).count(),
        ids.len()
    );

    let stats = reader.stats();
    assert_eq!(stats.get_many_calls, 1);
    assert_eq!(stats.get_many_records, ids.len() as u64);
    assert!(stats.index_candidates >= ids.len() as u64);
    assert!(stats.candidate_reads >= ids.len() as u64);
    assert!(stats.get_many_shards_touched >= 1);
}

#[test]
fn test_read_scatter_counters_track_runs_span_and_bytes() {
    let dir = test_dir("read_scatter_counters");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    let entries: Vec<_> = (0..8u8)
        .map(|value| {
            let mut id = [0u8; 16];
            id[0] = value;
            id[9] = value.wrapping_mul(37).wrapping_add(11);
            (id, NodeData::new(bytes::Bytes::from(vec![value; 16])))
        })
        .collect();
    writer.put_many(&TEST_COLLECTION, &entries).unwrap();
    writer.sync_all().unwrap();
    drop(writer);

    let reader = PackfileStorage::open_read_only(dir).unwrap();
    reader.set_stats_enabled(true);

    // One batch read of all eight records: the plan covers one shard,
    // its offsets are a single sequential run, and span/bytes record the
    // extent the batch drags in.
    let before = reader.stats();
    let ids: Vec<_> = entries.iter().map(|(id, _)| *id).collect();
    let results = reader.get_many(&TEST_COLLECTION, &ids).unwrap();
    assert_eq!(
        results.iter().filter(|value| value.is_some()).count(),
        entries.len()
    );
    let after = reader.stats();
    assert_eq!(
        after.get_many_shards_touched - before.get_many_shards_touched,
        1
    );
    assert_eq!(after.read_many_runs - before.read_many_runs, 1);
    assert!(after.read_many_span_bytes > before.read_many_span_bytes);
    assert!(after.candidate_frame_bytes > before.candidate_frame_bytes);

    // A single `get` adds candidate frame bytes but is not a batch, so
    // the batch-scatter shape counters (`runs`, `span`) must not move.
    let single_before = reader.stats();
    reader
        .get(&TEST_COLLECTION, &entries[0].0)
        .unwrap()
        .unwrap();
    let single_after = reader.stats();
    assert!(single_after.candidate_frame_bytes > single_before.candidate_frame_bytes);
    assert_eq!(single_after.read_many_runs, single_before.read_many_runs);
    assert_eq!(
        single_after.read_many_span_bytes,
        single_before.read_many_span_bytes
    );
}

#[test]
fn test_plan_read_extents_melds_gaps_and_splits_on_cap() {
    let mut per_shard: HashMap<u16, Vec<u64>> = HashMap::new();

    // Meld runs across gaps within the threshold, split across larger ones.
    per_shard.insert(3, vec![0, 50_000, 400_000, 450_000, 10_000_000]);
    let extents = plan_read_extents(
        &per_shard,
        ReadPlanPolicy {
            merge_gap_bytes: 100_000,
            max_extent_bytes: 10_000_000,
            min_batch_candidates: 1,
            random_advice: false,
            point_random_mmap: false,
            point_random_mmap_index: false,
        },
    );
    assert_eq!(
        extents,
        vec![
            ReadExtent {
                slot: 3,
                start: 0,
                end: 50_000 + MAX_FRAME_DISK_LEN,
            },
            ReadExtent {
                slot: 3,
                start: 400_000,
                end: 450_000 + MAX_FRAME_DISK_LEN,
            },
            ReadExtent {
                slot: 3,
                start: 10_000_000,
                end: 10_000_000 + MAX_FRAME_DISK_LEN,
            },
        ]
    );

    // A generous gap threshold still splits once the run would exceed the
    // cap: 0 and 100_000 fit under 200_000, but adding 150_000 would not.
    per_shard.clear();
    per_shard.insert(7, vec![0, 100_000, 150_000]);
    let capped = plan_read_extents(
        &per_shard,
        ReadPlanPolicy {
            merge_gap_bytes: 10_000_000,
            max_extent_bytes: 200_000,
            min_batch_candidates: 1,
            random_advice: false,
            point_random_mmap: false,
            point_random_mmap_index: false,
        },
    );
    assert_eq!(
        capped,
        vec![
            ReadExtent {
                slot: 7,
                start: 0,
                end: 100_000 + MAX_FRAME_DISK_LEN,
            },
            ReadExtent {
                slot: 7,
                start: 150_000,
                end: 150_000 + MAX_FRAME_DISK_LEN,
            },
        ]
    );
}

#[test]
fn test_plan_read_extents_orders_by_slot() {
    let mut per_shard: HashMap<u16, Vec<u64>> = HashMap::new();
    per_shard.insert(9, vec![0, 10]);
    per_shard.insert(2, vec![0, 10]);
    per_shard.insert(5, vec![0, 10]);
    let extents = plan_read_extents(
        &per_shard,
        ReadPlanPolicy {
            merge_gap_bytes: 100,
            max_extent_bytes: 8 * 1024 * 1024,
            min_batch_candidates: 1,
            random_advice: false,
            point_random_mmap: false,
            point_random_mmap_index: false,
        },
    );
    let slots: Vec<u16> = extents.iter().map(|extent| extent.slot).collect();
    assert_eq!(slots, vec![2, 5, 9]);
}

#[test]
fn test_read_plan_policy_wants_gates_on_batch_size_and_cap() {
    let policy = ReadPlanPolicy {
        merge_gap_bytes: 0,
        max_extent_bytes: 8 * 1024 * 1024,
        min_batch_candidates: 16,
        random_advice: false,
        point_random_mmap: false,
        point_random_mmap_index: false,
    };
    assert!(!policy.wants(15));
    assert!(policy.wants(16));
    assert!(!ReadPlanPolicy::disabled().wants(1_000_000));
}

#[test]
fn test_random_advice_preset_plans_nothing() {
    // The random-advice preset suppresses readahead but builds no
    // extents: it must never satisfy `wants`, whatever the batch size.
    let policy = ReadPlanPolicy::random_advice();
    assert!(policy.random_advice);
    assert!(!policy.wants(1_000_000));
    assert!(!ReadPlanPolicy::disabled().random_advice);
    assert!(!ReadPlanPolicy::prefetch().random_advice);
    assert!(ReadPlanPolicy::prefetch().wants(16));
}

#[test]
#[cfg(unix)]
fn test_get_many_prefetch_plan_counters() {
    let dir = test_dir("read_plan_counters");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    let entries: Vec<_> = (0..8u8)
        .map(|value| {
            let mut id = [0u8; 16];
            id[0] = value;
            id[9] = value.wrapping_mul(37).wrapping_add(11);
            (id, NodeData::new(bytes::Bytes::from(vec![value; 16])))
        })
        .collect();
    writer.put_many(&TEST_COLLECTION, &entries).unwrap();
    writer.sync_all().unwrap();
    drop(writer);

    let reader = PackfileStorage::open_read_only(dir).unwrap();
    reader.set_stats_enabled(true);
    reader.set_read_plan_policy(ReadPlanPolicy {
        merge_gap_bytes: 1024 * 1024,
        max_extent_bytes: 8 * 1024 * 1024,
        min_batch_candidates: 1,
        random_advice: false,
        point_random_mmap: false,
        point_random_mmap_index: false,
    });

    let ids: Vec<_> = entries.iter().map(|(id, _)| *id).collect();
    let before = reader.stats();
    let results = reader.get_many(&TEST_COLLECTION, &ids).unwrap();
    assert_eq!(
        results.iter().filter(|value| value.is_some()).count(),
        entries.len()
    );
    let after = reader.stats();
    assert!(after.read_plan_extents > before.read_plan_extents);
    assert!(after.read_plan_prefetch_bytes > before.read_plan_prefetch_bytes);
    // Every candidate is committed to disk, so every planned extent is
    // prefetchable and none is skipped.
    assert_eq!(after.read_plan_skipped_extents, 0);

    // A disabled policy prefetches nothing, even for the same batch.
    reader.set_read_plan_policy(ReadPlanPolicy::disabled());
    let disabled_before = reader.stats();
    reader.get_many(&TEST_COLLECTION, &ids).unwrap();
    let disabled_after = reader.stats();
    assert_eq!(
        disabled_after.read_plan_extents,
        disabled_before.read_plan_extents
    );
    assert_eq!(
        disabled_after.read_plan_prefetch_bytes,
        disabled_before.read_plan_prefetch_bytes
    );
}

#[test]
fn test_walk_ancestors_counts_candidate_probes_reads_and_frame_bytes() {
    let dir = test_dir("walk_counter_tracking");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    let ids: Vec<NodeId> = (0..3u8).map(distinct_id).collect();
    for (i, id) in ids.iter().enumerate() {
        let byte = b'A' + u8::try_from(i).unwrap();
        writer
            .put(
                &TEST_COLLECTION,
                id,
                &NodeData::new(bytes::Bytes::from(vec![byte])),
            )
            .unwrap();
    }
    writer.sync_all().unwrap();
    drop(writer);

    // A fresh read-only store has an empty decoded-node cache, so a walk
    // must resolve every hash through the lossy index and the packfiles —
    // and the counters for that traverse path (`resolve_pinned`, the
    // ancestor/frontier hook) must move, not just `get`/`get_many`.
    let reader = PackfileStorage::open_read_only(dir).unwrap();
    reader.set_stats_enabled(true);
    let edges = std::collections::HashMap::from([(ids[1], vec![ids[0]]), (ids[2], vec![ids[1]])]);
    let extract = |hash: &[u8; 16], _data: &[u8]| edges.get(hash).cloned().unwrap_or_default();
    let walked: Vec<(NodeId, NodeData)> = reader
        .walk_ancestors(
            &TEST_COLLECTION,
            &[ids[2]],
            &[],
            extract,
            WalkLimits::default(),
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(walked.len(), 3);

    let stats = reader.stats();
    assert!(stats.index_candidates >= 3);
    assert!(stats.candidate_reads >= 3);
    assert!(stats.candidate_frame_bytes >= stats.candidate_reads);
    assert!(stats.cache.misses >= 3);
    // `walk_ancestors` is a traversal, not a `get_many` batch: its
    // scatter-shape counters must not be the ones that moved.
    assert_eq!(stats.read_many_runs, 0);
}

#[test]
fn test_put_many_growth_mid_batch_keeps_records_inserted_before_the_grow() {
    // Exercises the fast path's trickiest transition: some records in
    // the batch insert via the live, shared index (no clone), then a
    // later record in the *same* batch forces a grow — which must
    // materialize an owned index that still contains everything the
    // live path already applied, not just what comes after the grow.
    let dir = test_dir("put_many_growth_mid_batch");
    let store = PackfileStorage::open(dir).unwrap();

    // Get the collection's live index past its NEW_COLLECTION_INDEX_FLOOR
    // starting capacity via ordinary put_many calls (fast path), then
    // issue one big batch that must cross the 75%-load grow threshold
    // partway through.
    let seed: Vec<_> = (0..40u32)
        .map(|i| {
            let mut id = [1u8; 16];
            id[4..8].copy_from_slice(&i.to_le_bytes());
            (id, NodeData::new(bytes::Bytes::from(format!("seed{i}"))))
        })
        .collect();
    store.put_many(&TEST_COLLECTION, &seed).unwrap();

    let growth_batch: Vec<_> = (0..200u32)
        .map(|i| {
            let mut id = [2u8; 16];
            id[4..8].copy_from_slice(&i.to_le_bytes());
            (id, NodeData::new(bytes::Bytes::from(format!("grow{i}"))))
        })
        .collect();
    store.put_many(&TEST_COLLECTION, &growth_batch).unwrap();

    for (id, data) in seed.iter().chain(&growth_batch) {
        let got = store.get(&TEST_COLLECTION, id).unwrap().unwrap();
        assert_eq!(
            &got.bytes, &data.bytes,
            "record must survive the mid-batch grow"
        );
    }
}

#[test]
fn test_index_offset_gate_rejects_unrepresentable_offsets() {
    let hash = [0x5A; 16];
    assert!(check_index_offset(0, &hash, PACK_INDEX_OFFSET_LIMIT).is_ok());
    assert!(check_index_offset(0, &hash, (1u64 << 28) + 1).is_ok());
    assert!(check_index_offset(0, &hash, PACK_INDEX_OFFSET_LIMIT + 1).is_err());
    assert!(check_index_offset(0, &hash, u64::MAX).is_err());
}

#[test]
fn test_get_many_with_refresh_coalesces_negative_lookups() {
    let dir = test_dir("get_many_with_refresh_negative");
    let store = PackfileStorage::open(dir).unwrap();
    // Use a collection that was NOT pre-seeded (not in collection_order)
    // so the first miss has no stored fingerprint → refresh required.
    let missing = [[0xF0u8; 16], [0xF1u8; 16]];

    assert!(store
        .get_many_with_refresh(&TEST_COLLECTION, &missing)
        .unwrap()
        .iter()
        .all(Option::is_none));
    assert!(store
        .get_many_with_refresh(&TEST_COLLECTION, &missing)
        .unwrap()
        .iter()
        .all(Option::is_none));

    let stats = store.stats();
    assert_eq!(stats.miss_refreshes, 0);
    assert_eq!(stats.miss_refresh_recovered, 0);
    assert_eq!(stats.miss_refresh_skips, 2);
    assert_eq!(stats.miss_refresh_retry_ids, 0);
}

#[test]
fn test_get_many_with_refresh_disabled_is_authoritative() {
    let dir = test_dir("refresh_disabled_authoritative");
    let store = Arc::new(PackfileStorage::open(dir).unwrap());
    // A single writer's in-memory index is authoritative for every key it
    // has written, so a negative lookup must bypass the refresh lock and
    // the durable-fingerprint probe entirely rather than paying either.
    store.set_refresh_on_miss(false);

    let missing = [[0xF0u8; 16], [0xF1u8; 16]];
    let refresh_lock = store.refresh_lock(&TEST_COLLECTION);
    let refresh_guard = refresh_lock.lock();
    let (sender, receiver) = std::sync::mpsc::channel();
    let reader_store = Arc::clone(&store);
    let reader = std::thread::spawn(move || {
        let result = reader_store
            .get_many_with_refresh(&TEST_COLLECTION, &missing)
            .unwrap()
            .iter()
            .all(Option::is_none);
        sender.send(result).unwrap();
    });

    // Keep the refresh lock held while the lookup runs. The writer path
    // must return from the in-memory index without waiting for it. This is
    // a deadlock guard, not a latency assertion: the timeout is generous
    // enough that a merely loaded CI worker cannot trip it. The
    // timing-independent proof that no durable fingerprint was probed is
    // the `miss_refreshes == 0` counter below.
    assert!(receiver
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap());
    drop(refresh_guard);
    reader.join().unwrap();

    let stats = store.stats();
    assert_eq!(stats.miss_refreshes, 0);
    assert_eq!(stats.miss_refresh_skips, 0);
    assert_eq!(stats.miss_refresh_retry_ids, 0);
}

#[test]
fn test_get_many_with_refresh_flag_gates_the_reader_path() {
    let dir = test_dir("refresh_flag_gates");
    let store = PackfileStorage::open(dir).unwrap();
    let missing = [[0xF2u8; 16]];

    store.set_refresh_on_miss(false);
    let _ = store
        .get_many_with_refresh(&TEST_COLLECTION, &missing)
        .unwrap();
    assert_eq!(store.stats().miss_refresh_skips, 0);

    // Re-enabling restores the multi-process-reader behavior: the miss is
    // rate-limited by the durable fingerprint rather than bypassed.
    store.set_refresh_on_miss(true);
    let _ = store
        .get_many_with_refresh(&TEST_COLLECTION, &missing)
        .unwrap();
    assert_eq!(store.stats().miss_refresh_skips, 1);
}

#[test]
fn test_get_many_with_refresh_all_hit_skips_refresh() {
    let dir = test_dir("refresh_all_hit");
    let store = PackfileStorage::open(dir).unwrap();

    let id_a = distinct_id(0xA0);
    let id_b = distinct_id(0xA1);
    let data = NodeData::new(bytes::Bytes::from_static(b"payload"));
    store.put(&TEST_COLLECTION, &id_a, &data).unwrap();
    store.put(&TEST_COLLECTION, &id_b, &data).unwrap();
    store.sync().unwrap();

    store.reset_stats();
    let result = store
        .get_many_with_refresh(&TEST_COLLECTION, &[id_a, id_b])
        .unwrap();
    assert!(result.iter().all(Option::is_some));

    let stats = store.stats();
    assert_eq!(stats.miss_refreshes, 0);
    assert_eq!(stats.miss_refresh_skips, 0);
}

#[test]
fn test_get_many_with_refresh_mixed_batch_retries_only_misses() {
    let dir = test_dir("refresh_mixed_batch");
    let store = PackfileStorage::open(dir).unwrap();

    let present = distinct_id(0xB0);
    let missing = distinct_id(0xBF);
    let data = NodeData::new(bytes::Bytes::from_static(b"here"));
    store.put(&TEST_COLLECTION, &present, &data).unwrap();
    store.sync().unwrap();

    store.reset_stats();
    let result = store
        .get_many_with_refresh(&TEST_COLLECTION, &[present, missing])
        .unwrap();
    assert!(result[0].is_some());
    assert!(result[1].is_none());

    let stats = store.stats();
    assert_eq!(stats.miss_refreshes, 1);
    assert_eq!(stats.miss_refresh_recovered, 0);
    // Exactly the 1 missing ID was retried.
    assert_eq!(stats.miss_refresh_retry_ids, 1);
}

#[test]
fn test_get_many_with_refresh_unsynced_append_invisible() {
    let dir = test_dir("refresh_unsynced");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();

    let id = distinct_id(0xC0);
    let data = NodeData::new(bytes::Bytes::from_static(b"unsynced"));

    // Writer appends but does NOT sync.
    writer.put(&TEST_COLLECTION, &id, &data).unwrap();

    // Reader sees durable fingerprint unchanged (writer didn't sync)
    // → dominated → confirmed negative, no refresh.
    reader.reset_stats();
    let result = reader
        .get_many_with_refresh(&TEST_COLLECTION, &[id])
        .unwrap();
    assert!(result[0].is_none(), "unsynced append must remain invisible");

    let stats = reader.stats();
    assert_eq!(
        stats.miss_refreshes, 0,
        "no refresh should occur for unsynced data"
    );
    assert_eq!(stats.miss_refresh_skips, 1);
}

#[test]
fn test_get_many_with_refresh_synced_append_detected() {
    let dir = test_dir("refresh_synced_append");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();

    let id = distinct_id(0xD0);
    let data = NodeData::new(bytes::Bytes::from_static(b"synced"));

    // Writer appends and syncs → durable fingerprint changes.
    writer.put(&TEST_COLLECTION, &id, &data).unwrap();
    writer.sync().unwrap();

    // Existing reader: stored fp != durable fp → refresh → recovered.
    reader.reset_stats();
    let result = reader
        .get_many_with_refresh(&TEST_COLLECTION, &[id])
        .unwrap();
    assert_eq!(
        result[0].as_ref().map(|d| &d.bytes),
        Some(&bytes::Bytes::from_static(b"synced")),
        "synced append must be recovered by the existing reader handle"
    );

    let stats = reader.stats();
    assert_eq!(stats.miss_refreshes, 1);
    assert_eq!(stats.miss_refresh_recovered, 1);
    assert_eq!(stats.miss_refresh_retry_ids, 1);
}

/// Regression for the deferred-checkpoint reader window.
///
/// A writer that owes a *structurally needed* full checkpoint rewrite
/// (`pending` is empty while the index is dirty — the shape a
/// `refresh_collection` that pulled in another process's appends leaves
/// behind) will skip that rewrite under
/// [`PackfileStorage::set_checkpoint_rewrite_budget`]. The packs are still
/// flushed and fsynced, so the record is durable; but with no checkpoint
/// rewrite and no delta frame, the durable fingerprint does not advance.
/// A reader handle that opened at the previous fingerprint therefore treats
/// its negative as confirmed and never refreshes: a *synced* record stays
/// invisible to [`PackfileStorage::get_many_with_refresh`] for as long as
/// the budget defers the rewrite.
///
/// Ignored because WAL-off cross-process reads are no longer a supported
/// shape. The journal's [`PackfileStorage::get_read_committed`] overlay is
/// the authoritative cross-process visibility path and serves the committed
/// record before the checkpoint advances, independent of the rewrite
/// budget. This pins the unsupported window so a future change that makes
/// WAL-off reads appear to work by accident (rather than by the overlay) is
/// noticed.
///
/// Known issue, not exercised here: `post_refresh_fingerprint` records the
/// *post*-refresh durable fingerprint as the collection's refresh baseline,
/// so a sync racing between `refresh_collection` and that read can store a
/// baseline the index never actually incorporated — over-claiming coverage
/// and suppressing a refresh that was needed. A fix must capture the
/// fingerprint the refresh itself observed rather than re-reading it.
#[test]
#[ignore = "WAL-off cross-process reads are unsupported; the journal overlay is authoritative (see test docs)"]
#[allow(clippy::too_many_lines)]
fn deferred_checkpoint_rewrite_leaves_synced_write_invisible() {
    let dir = test_dir("deferred_checkpoint_reader_window");
    let writer = PackfileStorage::open(dir.clone()).unwrap();

    // Baseline checkpoint, so the writer has a prior rewrite timestamp for
    // the budget's time headroom to measure against.
    let seed = distinct_id(0xC0);
    writer
        .put(
            &TEST_COLLECTION,
            &seed,
            &NodeData::new(bytes::Bytes::from_static(b"seed")),
        )
        .unwrap();
    writer.sync().unwrap();

    // Reader opens bound to the baseline checkpoint's fingerprint.
    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();

    // Once a rewrite has run, defer the next for an hour; no size budget.
    writer.set_checkpoint_rewrite_budget(Duration::from_secs(3600), 0);

    let id = distinct_id(0xC1);
    writer
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"deferred")),
        )
        .unwrap();
    // The record is eagerly in the pack, but leave no local delta frame:
    // this is the `pending.is_empty()` + dirty shape that makes the next
    // sync structurally need a full rewrite (as a refresh of external
    // appends does).
    writer.delta_state.lock().pending.clear();
    writer.index_checkpoint_dirty.store(true, Ordering::Relaxed);

    let before = writer.stats();
    writer.sync().unwrap();
    let after = writer.stats();
    assert_eq!(
        after.checkpoint_writes - before.checkpoint_writes,
        0,
        "the structurally-needed rewrite must be deferred, not written"
    );
    assert_eq!(
        after.checkpoint_skips - before.checkpoint_skips,
        1,
        "the sync must have taken the deferred branch"
    );

    // The pack bytes are durable, but the durable fingerprint is unchanged,
    // so the reader's gate confirms the negative without refreshing.
    reader.reset_stats();
    let result = reader
        .get_many_with_refresh(&TEST_COLLECTION, &[id])
        .unwrap();
    assert!(
        result[0].is_none(),
        "a synced record stays invisible while the checkpoint rewrite is deferred"
    );
    let reader_stats = reader.stats();
    assert_eq!(
        reader_stats.miss_refreshes, 0,
        "an unchanged durable fingerprint suppresses the refresh entirely"
    );
    assert_eq!(reader_stats.miss_refresh_skips, 1);
}

#[test]
fn test_get_many_with_refresh_repeated_negative_suppressed() {
    let dir = test_dir("refresh_repeated_negative");
    let store = PackfileStorage::open(dir).unwrap();

    let missing = [distinct_id(0xE0), distinct_id(0xE1)];

    // First call: no stored fingerprint matches durable fp (both 0),
    // so dominated = true → skip refresh.
    store.reset_stats();
    let _ = store
        .get_many_with_refresh(&TEST_COLLECTION, &missing)
        .unwrap();
    let stats = store.stats();
    assert_eq!(stats.miss_refreshes, 0);
    assert_eq!(stats.miss_refresh_skips, 1);

    // Second call: same durable fingerprint → still dominated.
    let _ = store
        .get_many_with_refresh(&TEST_COLLECTION, &missing)
        .unwrap();
    let stats = store.stats();
    assert_eq!(stats.miss_refreshes, 0);
    assert!(stats.miss_refresh_skips >= 2);
}

#[test]
fn test_get_many_with_refresh_preserves_result_order() {
    let dir = test_dir("refresh_ordering");
    let store = PackfileStorage::open(dir).unwrap();

    let present_a = distinct_id(0xF0);
    let present_b = distinct_id(0xF1);
    let missing = distinct_id(0xFF);
    let data = NodeData::new(bytes::Bytes::from_static(b"data"));

    store.put(&TEST_COLLECTION, &present_a, &data).unwrap();
    store.put(&TEST_COLLECTION, &present_b, &data).unwrap();
    store.sync().unwrap();

    let batch = [missing, present_a, present_b, missing];
    let result = store
        .get_many_with_refresh(&TEST_COLLECTION, &batch)
        .unwrap();

    assert!(result[0].is_none(), "first missing stays at index 0");
    assert!(result[1].is_some(), "present_a stays at index 1");
    assert!(result[2].is_some(), "present_b stays at index 2");
    assert!(result[3].is_none(), "second missing stays at index 3");

    let stats = store.stats();
    assert_eq!(stats.miss_refreshes, 1);
    // Exactly 2 missing IDs were retried.
    assert_eq!(stats.miss_refresh_retry_ids, 2);
}

#[test]
fn test_get_many_with_refresh_concurrent_misses_coalesce() {
    use std::sync::Arc;

    let dir = test_dir("refresh_concurrent");
    let store = Arc::new(PackfileStorage::open(dir).unwrap());

    // Seed a record so TEST_COLLECTION exists and has a shard on disk.
    let seed_id = distinct_id(0xC0);
    store
        .put(
            &TEST_COLLECTION,
            &seed_id,
            &NodeData::new(bytes::Bytes::from_static(b"seed")),
        )
        .unwrap();
    store.sync().unwrap();

    let missing = [distinct_id(0xC1), distinct_id(0xC2)];

    // Pre-seed: first call populates last_refresh_fingerprint for
    // TEST_COLLECTION. Durable fp is the same as stored → skip.
    store.reset_stats();
    let _ = store
        .get_many_with_refresh(&TEST_COLLECTION, &missing)
        .unwrap();

    // Append and sync to change the durable fingerprint.
    let id = distinct_id(0xC3);
    store
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"synced")),
        )
        .unwrap();
    store.sync().unwrap();

    // Stored fp is stale → refresh needed. Spawn concurrent readers.
    store.reset_stats();
    let mut handles = Vec::new();
    for _ in 0..4 {
        let store = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            let _ = store.get_many_with_refresh(&TEST_COLLECTION, &missing);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Only one refresh should have actually occurred (coalesced).
    let stats = store.stats();
    assert_eq!(
        stats.miss_refreshes, 1,
        "concurrent misses must coalesce into one refresh"
    );
}

#[test]
fn test_get_many_with_refresh_negative_then_recovered() {
    let dir = test_dir("refresh_negative_then_recovered");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();

    let missing_id = distinct_id(0xD1);

    // First call: reader sees no durable change → confirmed negative.
    reader.reset_stats();
    let result = reader
        .get_many_with_refresh(&TEST_COLLECTION, &[missing_id])
        .unwrap();
    assert!(result[0].is_none());
    let stats = reader.stats();
    assert_eq!(stats.miss_refreshes, 0);
    assert_eq!(stats.miss_refresh_skips, 1);

    // Writer appends and syncs → durable fingerprint changes.
    let data = NodeData::new(bytes::Bytes::from_static(b"now_here"));
    writer.put(&TEST_COLLECTION, &missing_id, &data).unwrap();
    writer.sync().unwrap();

    // Second call: stored fp != durable fp → refresh → recovered.
    let result = reader
        .get_many_with_refresh(&TEST_COLLECTION, &[missing_id])
        .unwrap();
    assert_eq!(
        result[0].as_ref().map(|d| &d.bytes),
        Some(&bytes::Bytes::from_static(b"now_here")),
        "record written after first negative must be recovered"
    );
    let stats = reader.stats();
    assert_eq!(stats.miss_refreshes, 1);
    assert_eq!(stats.miss_refresh_recovered, 1);
    assert_eq!(stats.miss_refresh_retry_ids, 1);
}

#[test]
fn test_refresh_collection_multi_worker_visibility() {
    let dir = test_dir("refresh_collection_multi_worker");
    let writer = PackfileStorage::open(dir.clone()).unwrap();

    // Open a read-only instance BEFORE the writer writes the data.
    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();

    let id = [0xAA; 16];
    writer
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"multi_worker_test")),
        )
        .unwrap();
    writer.sync().unwrap();

    // Reader's in-memory index should be completely unaware of the new write.
    assert!(reader.get(&TEST_COLLECTION, &id).unwrap().is_none());

    // Trigger the external refresh, simulating a cache invalidation signal.
    reader.refresh_collection(&TEST_COLLECTION).unwrap();

    // Reader should now have correctly loaded the delta and rebuilt its index.
    let got = reader.get(&TEST_COLLECTION, &id).unwrap().unwrap();
    assert_eq!(got.bytes, bytes::Bytes::from_static(b"multi_worker_test"));
    assert_eq!(
        reader
            .collection_index_info(&TEST_COLLECTION)
            .expect("refreshed collection exists")
            .2,
        u32::try_from(NEW_COLLECTION_INDEX_FLOOR).unwrap(),
        "a refresh rebuild keeps the same minimum capacity as a new collection"
    );
}

#[test]
fn test_scan_existing_skips_malformed_filenames() {
    let dir = test_dir("scan_existing_junk");
    std::fs::write(dir.join("nounderscore.pack"), b"").unwrap();
    std::fs::write(dir.join("aabb_00.pack"), b"").unwrap();
    std::fs::write(dir.join("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz_00.pack"), b"").unwrap();
    std::fs::write(dir.join("00000000000000000000000000000000_gg.pack"), b"").unwrap();
    // A filename that isn't valid UTF-8 is only creatable on filesystems
    // that accept arbitrary bytes (Linux/BSD). APFS on macOS rejects it
    // with EILSEQ (os error 92), and Windows has no `std::os::unix`; the
    // ASCII-only malformed names above still cover the skip path there.
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let path = dir.join(OsStr::from_bytes(b"\xff\xfe.pack"));
        std::fs::write(path, b"").unwrap();
    }

    let mut valid_bytes = [0u8; crate::packfile::PACK_ID_LEN];
    valid_bytes[crate::packfile::PACK_ID_LEN - 1] = 1;
    let pack_id = PackId(valid_bytes);
    let valid_path = dir.join(pack_id.filename());
    let mut buf = Vec::new();
    packfile::write_header_with_creation_seq(&mut buf, &pack_id, 1).unwrap();
    packfile::write_record(
        &mut buf,
        &packfile::Record {
            collection_id: [0x01; 16],
            hash: [0xAA; 16],
            data: bytes::Bytes::from_static(b"hello"),
            metadata: None,
        },
    )
    .unwrap();
    std::fs::write(&valid_path, &buf).unwrap();

    let store = PackfileStorage::open(dir).unwrap();
    let gen = store.generation(&[0x01u8; 16]).unwrap();
    assert_eq!(gen.index.len(), 1);
}

#[test]
fn test_delete_collection_preserves_other_collection_cache() {
    let dir = test_dir("delete_collection_cache");
    let store = PackfileStorage::open(dir.clone()).unwrap();

    let collection_a = TEST_COLLECTION;
    let collection_b = OTHER_COLLECTION;
    let id_a = [0x10u8; 16];
    let id_b = [0x20u8; 16];
    let data_a = NodeData::new(bytes::Bytes::from_static(b"collection A data"));
    let data_b = NodeData::new(bytes::Bytes::from_static(b"collection B data"));

    store.put(&collection_a, &id_a, &data_a).unwrap();
    store.put(&collection_b, &id_b, &data_b).unwrap();

    assert!(store.get(&collection_a, &id_a).unwrap().is_some());
    assert!(store.get(&collection_b, &id_b).unwrap().is_some());

    let gen_b_before = store.generation(&collection_b).unwrap();
    let hits_b_before = gen_b_before.cache.hits();

    store.delete_collection(&collection_a).unwrap();

    assert!(store.get(&collection_a, &id_a).unwrap().is_none());
    assert!(store.generation(&collection_a).is_none());
    assert!(store.generation(&collection_b).is_some());
    assert!(store.get(&collection_b, &id_b).unwrap().is_some());

    let gen_b_after = store.generation(&collection_b).unwrap();
    assert!(gen_b_after.cache.hits() > hits_b_before);
}

#[test]
fn test_repack_collection_reachable_no_roots_preserves_diamond_dag_in_topo_order() {
    let dir = test_dir("repack_topo");
    let store = PackfileStorage::open(dir).unwrap();

    let mut id_a = [0u8; 16];
    id_a[0] = 1;
    let mut id_b = [0u8; 16];
    id_b[0] = 2;
    let mut id_c = [0u8; 16];
    id_c[0] = 3;
    let mut id_d = [0u8; 16];
    id_d[0] = 4;

    store
        .put(
            &TEST_COLLECTION,
            &id_a,
            &NodeData::new(bytes::Bytes::from_static(b"A")),
        )
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &id_b,
            &NodeData::new(bytes::Bytes::from_static(b"B")),
        )
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &id_c,
            &NodeData::new(bytes::Bytes::from_static(b"C")),
        )
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &id_d,
            &NodeData::new(bytes::Bytes::from_static(b"D")),
        )
        .unwrap();

    let edges = std::collections::HashMap::from([
        (id_b, vec![id_a]),
        (id_c, vec![id_a]),
        (id_d, vec![id_b, id_c]),
    ]);

    // No live roots configured for TEST_COLLECTION: preserves everything,
    // still deduplicated and topologically ordered.
    let result = store.repack_collection_reachable(&TEST_COLLECTION, |hash, _data| {
        edges.get(hash).cloned().unwrap_or_default()
    });
    let (kept, dropped) = result.unwrap();
    assert_eq!(kept, 4);
    assert_eq!(dropped, 0);

    for (id, expected) in [
        (id_a, b"A".as_slice()),
        (id_b, b"B".as_slice()),
        (id_c, b"C".as_slice()),
        (id_d, b"D".as_slice()),
    ] {
        let got = store
            .get(&TEST_COLLECTION, &id)
            .unwrap()
            .expect("record missing after topo repack");
        assert_eq!(got.bytes.as_ref(), expected);
    }
}

#[test]
fn test_repack_collection_reachable_drops_unreachable_records() {
    let dir = test_dir("repack_reachable_gc");
    let store = PackfileStorage::open(dir).unwrap();

    // Live chain: root -> p1 -> p0 (p0 has no further dependencies).
    let root = distinct_id(1);
    let p1 = distinct_id(2);
    let p0 = distinct_id(3);

    // Garbage island, unreachable from root: garbage -> garbage_dep.
    let garbage = distinct_id(4);
    let garbage_dep = distinct_id(5);

    for (id, bytes) in [
        (root, b"root".as_slice()),
        (p1, b"p1".as_slice()),
        (p0, b"p0".as_slice()),
        (garbage, b"garbage".as_slice()),
        (garbage_dep, b"garbage_dep".as_slice()),
    ] {
        store
            .put(
                &TEST_COLLECTION,
                &id,
                &NodeData::new(bytes::Bytes::from_static(bytes)),
            )
            .unwrap();
    }

    let edges = std::collections::HashMap::from([
        (root, vec![p1]),
        (p1, vec![p0]),
        (garbage, vec![garbage_dep]),
    ]);

    store.set_live_roots(&TEST_COLLECTION, vec![root]);

    let (kept, dropped) = store
        .repack_collection_reachable(&TEST_COLLECTION, |hash, _data| {
            edges.get(hash).cloned().unwrap_or_default()
        })
        .unwrap();

    assert_eq!(kept, 3, "root, p1, p0 should survive");
    assert_eq!(dropped, 2, "garbage and garbage_dep should be collected");

    for id in [root, p1, p0] {
        assert!(
            store.get(&TEST_COLLECTION, &id).unwrap().is_some(),
            "live record missing after reachable repack"
        );
    }
    for id in [garbage, garbage_dep] {
        assert!(
            store.get(&TEST_COLLECTION, &id).unwrap().is_none(),
            "garbage record survived reachable repack"
        );
    }

    let stats = store.repack_stats();
    assert_eq!(stats.repack_count, 1);
    assert_eq!(stats.kept_total, 3);
    assert_eq!(stats.dropped_total, 2);
    assert_eq!(store.repack_count_for_collection(&TEST_COLLECTION), 1);

    // A second repack uses the incremental path: it clones the
    // previous live_map (3 entries from the first repack's output)
    // and scans only newly-appended bytes (none here).  The garbage
    // entries in the old shard are never re-scanned — the live_map
    // already excludes them, so dropped is 0.  This is the O(n)
    // behavior: each repack does bounded work proportional to new
    // bytes, not proportional to total shard size.
    let (kept2, dropped2) = store
        .repack_collection_reachable(&TEST_COLLECTION, |hash, _data| {
            edges.get(hash).cloned().unwrap_or_default()
        })
        .unwrap();
    assert_eq!((kept2, dropped2), (3, 0));

    let stats2 = store.repack_stats();
    assert_eq!(stats2.repack_count, 2);
    assert_eq!(stats2.kept_total, stats.kept_total + kept2 as u64);
    assert_eq!(stats2.dropped_total, stats.dropped_total + dropped2 as u64);
    assert_eq!(store.repack_count_for_collection(&TEST_COLLECTION), 2);
}

/// Verify the root-removal fallback: if a live root is removed between
/// repacks, nodes exclusively reachable through it must not stay in the
/// cached live set indefinitely. Without the fallback, the incremental
/// adjacency cache only grows and those nodes would never be collected.
#[test]
fn test_repack_incremental_root_removal_forces_full_sweep() {
    let dir = test_dir("repack_root_removal_fallback");
    let store = PackfileStorage::open(dir).unwrap();

    // Graph:
    //   root_a -> shared -> base
    //   root_b -> shared -> base
    //   orphan_a -> orphan_dep    (reachable only via root_a)
    //
    // First repack: both root_a and root_b are live. Everything survives.
    // Second repack: only root_b is live. orphan_a and orphan_dep must be
    // collected. Without the root-removal fallback they would remain in the
    // incremental live set permanently.
    let root_a = distinct_id(1);
    let root_b = distinct_id(2);
    let shared = distinct_id(3);
    let base = distinct_id(4);
    let orphan_a = distinct_id(5);
    let orphan_dep = distinct_id(6);

    for (id, bytes) in [
        (root_a, b"root_a".as_slice()),
        (root_b, b"root_b".as_slice()),
        (shared, b"shared".as_slice()),
        (base, b"base".as_slice()),
        (orphan_a, b"orphan_a".as_slice()),
        (orphan_dep, b"orphan_dep".as_slice()),
    ] {
        store
            .put(
                &TEST_COLLECTION,
                &id,
                &NodeData::new(bytes::Bytes::from_static(bytes)),
            )
            .unwrap();
    }

    let edges = std::collections::HashMap::from([
        (root_a, vec![shared, orphan_a]),
        (root_b, vec![shared]),
        (shared, vec![base]),
        (orphan_a, vec![orphan_dep]),
    ]);
    let extract = |hash: &[u8; 16], _data: &[u8]| -> Vec<[u8; 16]> {
        edges.get(hash).cloned().unwrap_or_default()
    };

    // First repack: both roots live — everything reachable from either root
    // survives and the incremental adjacency cache is populated.
    store.set_live_roots(&TEST_COLLECTION, vec![root_a, root_b]);
    let (kept1, dropped1) = store
        .repack_collection_reachable(&TEST_COLLECTION, extract)
        .unwrap();
    assert_eq!(kept1, 6, "all nodes should survive with both roots live");
    assert_eq!(dropped1, 0);

    // Now remove root_a — switch to root_b only.
    // orphan_a and orphan_dep are now exclusively reachable through root_a,
    // which was removed. The root-removal fallback must trigger a full BFS
    // sweep so they are actually collected, rather than remaining in the
    // stale incremental live set forever.
    store.set_live_roots(&TEST_COLLECTION, vec![root_b]);
    let (kept2, dropped2) = store
        .repack_collection_reachable(&TEST_COLLECTION, extract)
        .unwrap();
    assert_eq!(
        kept2, 3,
        "root_b, shared, base should survive; root_a, orphan_a, orphan_dep must be GC'd"
    );
    assert_eq!(
        dropped2, 3,
        "root_a, orphan_a, and orphan_dep must be collected once root_a is removed from live roots"
    );

    assert!(
        store.get(&TEST_COLLECTION, &orphan_a).unwrap().is_none(),
        "orphan_a must be gone after root_a was removed"
    );
    assert!(
        store.get(&TEST_COLLECTION, &orphan_dep).unwrap().is_none(),
        "orphan_dep must be gone after root_a was removed"
    );
    assert!(
        store.get(&TEST_COLLECTION, &root_a).unwrap().is_none(),
        "root_a itself has no incoming edges so it is unreachable from root_b"
    );
    assert!(
        store.get(&TEST_COLLECTION, &root_b).unwrap().is_some(),
        "root_b must still be present"
    );
    assert!(
        store.get(&TEST_COLLECTION, &shared).unwrap().is_some(),
        "shared must still be present"
    );
    assert!(
        store.get(&TEST_COLLECTION, &base).unwrap().is_some(),
        "base must still be present"
    );
}

/// Repack drops unreachable *records* from the index (`dropped` count),
/// but today nothing ever retires the *shard file* they lived in: no
/// code path sets `Shard::is_current` to `false` or clears the pool's
/// slot for it (see `Shard::drop`'s doc and
/// `test_drop_deletes_retired_shard_only_after_last_reference` in
/// shard.rs, which has to simulate retirement manually because nothing
/// production triggers it). `rotate()`'s error message says "repack to
/// reclaim", but repack currently reclaims nothing at the shard level.
///
/// This fills a small fixed number of pool slots (4), repacks away
/// everything in the non-active ones (100% garbage, nothing live left),
/// and then expects one more rotation to succeed by reusing a
/// now-empty slot.
#[test]
fn test_repack_reclaims_shard_slots_for_rotation() {
    // Use a fixed small count rather than MAX_SHARDS — with 4096 slots
    // and 256MB each that would be a 1TB test.
    const TEST_SHARDS: usize = 4;

    let dir = test_dir("repack_reclaims_slots");
    let store = PackfileStorage::open(dir.clone()).unwrap();

    let mut root = [0u8; 16];
    root[0] = 0xFF;
    store
        .put(
            &TEST_COLLECTION,
            &root,
            &NodeData::new(bytes::Bytes::from_static(b"root")),
        )
        .unwrap();

    // `root` already occupies the first slot; force rotation through
    // the remaining TEST_SHARDS - 1 slots, dumping garbage into each so
    // every shard but the last ends up fully unreachable once we
    // repack with `root` as the only live node.
    for i in 0..TEST_SHARDS - 1 {
        store.shards.active_shard().file_len.store(
            shard::MAX_SHARD_BYTES - 10,
            std::sync::atomic::Ordering::Release,
        );
        let mut garbage = [0u8; 16];
        garbage[0] = u8::try_from(i + 1).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                &garbage,
                &NodeData::new(bytes::Bytes::from_static(b"garbage")),
            )
            .unwrap();
    }

    // Every slot should now be occupied.
    let occupied = (0..u16::try_from(TEST_SHARDS).unwrap())
        .filter(|&id| store.shards.get_shard(id).is_some())
        .count();
    assert_eq!(
        occupied, TEST_SHARDS,
        "test setup should have filled every shard slot"
    );

    store.set_live_roots(&TEST_COLLECTION, vec![root]);
    let (kept, dropped) = store
        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();
    assert_eq!(kept, 1, "only root should survive");
    assert!(dropped > 0, "the garbage records should have been dropped");
    assert!(
        store.shards_retired() > 0,
        "retire_empty_shards should have retired at least one now-garbage-only shard"
    );

    // The collection occupied several packs, and repack retired the
    // garbage-only source packs. The persisted byte total must follow the
    // surviving physical layout rather than retaining bytes for retired
    // packs.
    store.sync_all().unwrap();
    let physical = crate::packfile::layout::physical_layout(&dir).unwrap();
    let expected = physical
        .collections
        .get(&TEST_COLLECTION)
        .expect("repacked collection remains on disk")
        .disk_bytes;
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "retired packs must not remain in collection byte accounting"
    );

    // Every shard except the current active one held nothing but
    // garbage, and that garbage is now unreachable -- those slots
    // should be reclaimable. Forcing one more rotation should reuse
    // one of them rather than failing.
    store.shards.active_shard().file_len.store(
        shard::MAX_SHARD_BYTES - 10,
        std::sync::atomic::Ordering::Release,
    );
    let mut one_more = [0u8; 16];
    one_more[0] = 0xEE;
    store
        .put(
            &TEST_COLLECTION,
            &one_more,
            &NodeData::new(bytes::Bytes::from_static(b"one more")),
        )
        .expect(
            "rotation should reclaim a garbage-only shard slot after repack, \
             not report the pool as permanently full",
        );
}

#[test]
fn test_repack_moves_live_data_out_of_its_source_shard() {
    let dir = test_dir("repack_moves_from_source");
    let store = PackfileStorage::open(dir).unwrap();
    let node = [0xA5; 16];
    store
        .put(
            &TEST_COLLECTION,
            &node,
            &NodeData::new(bytes::Bytes::from_static(b"live")),
        )
        .unwrap();

    let source = store
        .collection_referenced_shards(&TEST_COLLECTION)
        .into_iter()
        .next()
        .unwrap();
    let (kept, dropped) = store
        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();

    assert_eq!((kept, dropped), (1, 0));
    let destination = store
        .collection_referenced_shards(&TEST_COLLECTION)
        .into_iter()
        .next()
        .unwrap();
    assert_ne!(destination, source);
    assert!(store.shards.get_shard(source).is_none());
    assert_eq!(
        store
            .get(&TEST_COLLECTION, &node)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"live"
    );
}

/// Repack must not retire a shard that another collection's index still
/// references.  This test puts live records from two different collections
/// into the same shard, then repacks only collection A — the shared shard
/// must survive because collection B's index still points into it.
#[test]
fn test_repack_does_not_retire_shard_referenced_by_other_collection() {
    let dir = test_dir("repack_cross_collection_safety");
    let store = PackfileStorage::open(dir).unwrap();

    // Put a record for collection A — lands on shard 0.
    let mut root_a = [0u8; 16];
    root_a[0] = 0xAA;
    store
        .put(
            &TEST_COLLECTION,
            &root_a,
            &NodeData::new(bytes::Bytes::from_static(b"collection A root")),
        )
        .unwrap();

    // Force a rotation so the next write goes to a different shard.
    store.shards.active_shard().file_len.store(
        shard::MAX_SHARD_BYTES - 10,
        std::sync::atomic::Ordering::Release,
    );

    // Put a record for collection B — lands on shard 1.
    let mut root_b = [0u8; 16];
    root_b[0] = 0xBB;
    store
        .put(
            &OTHER_COLLECTION,
            &root_b,
            &NodeData::new(bytes::Bytes::from_static(b"collection B root")),
        )
        .unwrap();

    // Force another rotation and put more collection A garbage on shard 2.
    store.shards.active_shard().file_len.store(
        shard::MAX_SHARD_BYTES - 10,
        std::sync::atomic::Ordering::Release,
    );
    let mut garbage = [0u8; 16];
    garbage[0] = 0xCC;
    store
        .put(
            &TEST_COLLECTION,
            &garbage,
            &NodeData::new(bytes::Bytes::from_static(b"garbage")),
        )
        .unwrap();

    // Repack collection A with only root_a as live.  The garbage record
    // should be dropped, but shard 1 (which holds collection B's root)
    // must NOT be retired.
    store.set_live_roots(&TEST_COLLECTION, vec![root_a]);
    let (kept, dropped) = store
        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();
    assert_eq!(kept, 1);
    assert!(dropped > 0);

    // Collection B's root must still be retrievable — shard 1 was not retired.
    let got = store.get(&OTHER_COLLECTION, &root_b).unwrap();
    assert!(
        got.is_some(),
        "collection B root must survive repack of collection A — shared shard must not be retired",
    );
}

/// `open_read_only` must actually coexist with a live writer end to
/// end — not just take no lock, but also not touch/truncate the
/// writer's files via the collection-index rebuild scan (the real risk this
/// whole design exists to avoid). Also confirms it sees the writer's
/// already-durable data and that the writer is unaffected afterward.
#[test]
fn test_open_read_only_coexists_with_active_writer() {
    let dir = test_dir("open_read_only_coexist");
    let writer = PackfileStorage::open(dir.clone()).unwrap();

    let mut id = [0u8; 16];
    id[0] = 0xAA;
    writer
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"hello")),
        )
        .unwrap();
    // Reads through a second (read-only) process open against the same
    // directory only observe committed bytes, so make the write durable
    // before opening the reader — buffered bytes are RAM-only.
    writer.sync_all().unwrap();

    // Open read-only while the writer is still alive — must succeed
    // (no lock conflict) and see the write above.
    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();
    assert_eq!(
        reader.get(&TEST_COLLECTION, &id).unwrap().map(|d| d.bytes),
        Some(bytes::Bytes::from_static(b"hello"))
    );
    drop(reader);

    // The writer must be completely unaffected — still open, still
    // able to write more data afterward.
    let mut id2 = [0u8; 16];
    id2[0] = 0xBB;
    writer
        .put(
            &TEST_COLLECTION,
            &id2,
            &NodeData::new(bytes::Bytes::from_static(b"world")),
        )
        .unwrap();
    assert_eq!(
        writer.get(&TEST_COLLECTION, &id2).unwrap().map(|d| d.bytes),
        Some(bytes::Bytes::from_static(b"world"))
    );
}

/// `repack_shard` must find and repack every collection sharing a shard —
/// the targeted way to reclaim one shard without waiting for each
/// collection to independently cross its own repack threshold.
#[test]
fn test_repack_shard_repacks_every_referencing_collection() {
    let dir = test_dir("repack_shard");
    let store = PackfileStorage::open(dir).unwrap();

    let mut root_a = [0u8; 16];
    root_a[0] = 0xAA;
    let mut garbage_a = [0u8; 16];
    garbage_a[0] = 0xA1;
    store
        .put(
            &TEST_COLLECTION,
            &root_a,
            &NodeData::new(bytes::Bytes::from_static(b"collection A root")),
        )
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &garbage_a,
            &NodeData::new(bytes::Bytes::from_static(b"collection A garbage")),
        )
        .unwrap();
    store.set_live_roots(&TEST_COLLECTION, vec![root_a]);

    let mut root_b = [0u8; 16];
    root_b[0] = 0xBB;
    store
        .put(
            &OTHER_COLLECTION,
            &root_b,
            &NodeData::new(bytes::Bytes::from_static(b"collection B root")),
        )
        .unwrap();
    // No set_live_roots for collection B: everything must survive its repack.

    // Fresh pool, both collections' first writes land on shard 0 (shared).
    let referencing = store.collections_referencing_shard(0).unwrap();
    assert_eq!(referencing.len(), 2);
    assert!(referencing.contains(&TEST_COLLECTION));
    assert!(referencing.contains(&OTHER_COLLECTION));

    let mut results = store.repack_shard(0, |_hash, _data| Vec::new()).unwrap();
    results.sort_unstable_by_key(|(collection_id, _, _)| *collection_id);

    let mut expected = vec![
        (TEST_COLLECTION, 1usize, 1usize),
        (OTHER_COLLECTION, 1usize, 0usize),
    ];
    expected.sort_unstable_by_key(|(collection_id, _, _)| *collection_id);
    assert_eq!(
        results, expected,
        "repack_shard must repack both collections sharing shard 0"
    );

    assert!(store.get(&TEST_COLLECTION, &root_a).unwrap().is_some());
    assert!(store.get(&TEST_COLLECTION, &garbage_a).unwrap().is_none());
    assert!(store.get(&OTHER_COLLECTION, &root_b).unwrap().is_some());
}

/// `collections_referencing_shard` must filter the shard-scan's candidate
/// set against each collection's *current* index, not just report every collection
/// whose bytes ever physically touched the shard. A collection that has
/// since repacked its live data onto a different shard leaves its old
/// bytes sitting there untouched (shards are append-only, never
/// rewritten in place) — that collection must NOT show up as still
/// referencing the shard its data moved away from.
#[test]
fn test_collections_referencing_shard_excludes_collections_already_repacked_away() {
    let dir = test_dir("collections_referencing_shard_stale");
    let store = PackfileStorage::open(dir).unwrap();

    let mut root = [0u8; 16];
    root[0] = 0xAA;
    store
        .put(
            &TEST_COLLECTION,
            &root,
            &NodeData::new(bytes::Bytes::from_static(b"root")),
        )
        .unwrap();

    // OTHER_COLLECTION also lands on shard 0 (shared, still the pool's
    // active shard) and stays live there — this is what keeps shard 0
    // from being retired outright once TEST_COLLECTION moves off it, so the
    // "stale reference" case below is actually reachable to query.
    let mut other_root = [0u8; 16];
    other_root[0] = 0xBB;
    store
        .put(
            &OTHER_COLLECTION,
            &other_root,
            &NodeData::new(bytes::Bytes::from_static(b"other collection root")),
        )
        .unwrap();

    // Force TEST_COLLECTION's home (shard 0) to look full, so its next write
    // rotates *its own* home to shard 1 — root stays physically on
    // shard 0, but TEST_COLLECTION's home (and this next record, `garbage`)
    // moves to shard 1.
    store.shards.active_shard().file_len.store(
        shard::MAX_SHARD_BYTES - 10,
        std::sync::atomic::Ordering::Release,
    );
    let mut garbage = [0u8; 16];
    garbage[0] = 0xA1;
    store
        .put(
            &TEST_COLLECTION,
            &garbage,
            &NodeData::new(bytes::Bytes::from_static(b"garbage")),
        )
        .unwrap();

    // Repack with only root live: TEST_COLLECTION's records now span *two*
    // source shards (root on 0, garbage on 1), and a repack must never
    // rewrite live data back into one of its own sources (see
    // `ShardPool::prepare_collection_repack`'s doc) — so the kept copy lands
    // on a *third* shard (2), not shard 1. Shard 1, left holding only
    // the now-dropped `garbage` record with nothing live pointing at
    // it, gets retired and closed during this same repack.
    store.set_live_roots(&TEST_COLLECTION, vec![root]);
    store
        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();

    // Shard 0's raw bytes still physically contain TEST_COLLECTION's
    // original root record — a naive scan-only approach would still
    // report it. The current index must exclude it.
    assert!(
        !store.collections_referencing_shard(0).unwrap().contains(&TEST_COLLECTION),
        "a collection whose live data has moved off a shard must not be reported as still referencing it"
    );

    // The real invariant here isn't "the destination is shard 2" —
    // that's just where a deterministic, empty-pool allocator happens
    // to land today. What must hold is: exactly one destination, and
    // it's neither of the two source shards (0 and 1) a repack must
    // never write live data back into.
    let destinations = store.collection_referenced_shards(&TEST_COLLECTION);
    assert_eq!(
        destinations.len(),
        1,
        "TEST_COLLECTION's live data must land on exactly one shard after repack"
    );
    let destination = destinations[0];
    assert!(
        ![0, 1].contains(&destination),
        "the repack destination must not be one of its own source shards (0: root, 1: garbage)"
    );
    assert!(
        store
            .collections_referencing_shard(destination)
            .unwrap()
            .contains(&TEST_COLLECTION),
        "the collection's current shard must still be reported"
    );
}

#[test]
fn test_collection_directory_from_disk_matches_collection_summaries_after_sync() {
    let dir = test_dir("collection_directory_roundtrip");
    let store = PackfileStorage::open(dir.clone()).unwrap();

    for i in 0..5u8 {
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(i),
                &NodeData::new(bytes::Bytes::from(vec![i])),
            )
            .unwrap();
    }
    for i in 0..3u8 {
        store
            .put(
                &OTHER_COLLECTION,
                &distinct_id(100 + i),
                &NodeData::new(bytes::Bytes::from(vec![i])),
            )
            .unwrap();
    }
    store.sync_all().unwrap();

    let mut from_disk = PackfileStorage::collection_directory_from_disk(&dir);
    from_disk.sort_unstable_by_key(|(collection_id, _)| *collection_id);

    let mut expected: Vec<([u8; 16], u64)> = store
        .collection_summaries()
        .into_iter()
        .map(|(collection_id, count, _mem, _cap)| (collection_id, count as u64))
        .collect();
    expected.sort_unstable_by_key(|(collection_id, _)| *collection_id);

    assert_eq!(
        from_disk, expected,
        "the persisted directory's per-collection totals must match the live index's own counts"
    );
    let disk_bytes =
        PackfileStorage::collection_disk_bytes_from_disk(&dir).expect("sidecar physical metrics");
    assert!(disk_bytes.get(&TEST_COLLECTION).copied().unwrap_or(0) > 0);
    assert!(disk_bytes.get(&OTHER_COLLECTION).copied().unwrap_or(0) > 0);
    assert!(PackfileStorage::collection_directory_persisted_at(&dir).is_some());
}

#[test]
fn put_many_overwrites_keep_one_live_node_and_count_every_frame() {
    let dir = test_dir("put_many_overwrites_accounting");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let id = distinct_id(0);
    let entries = vec![
        (id, NodeData::new(bytes::Bytes::from_static(b"first"))),
        (id, NodeData::new(bytes::Bytes::from_static(b"second"))),
    ];
    assert_eq!(store.put_many(&TEST_COLLECTION, &entries).unwrap(), 2);
    store.sync_all().unwrap();

    assert_eq!(
        PackfileStorage::collection_directory_from_disk(&dir),
        vec![(TEST_COLLECTION, 1)],
        "an overwrite inside one batch must not inflate live-node counts"
    );
    let expected = crate::packfile::layout::physical_layout(&dir)
        .unwrap()
        .collections[&TEST_COLLECTION]
        .disk_bytes;
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "batch accounting must include both appended frames"
    );
}

#[test]
fn put_verified_and_empty_records_are_accounted_as_physical_frames() {
    let dir = test_dir("verified_and_empty_accounting");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let verified_id = distinct_id(0);
    let verified = bytes::Bytes::from_static(b"verified");
    let digest = DigestAlgorithm::Sha256.digest(&verified);
    store
        .put_verified(
            &TEST_COLLECTION,
            &verified_id,
            &NodeData::new(verified),
            &digest,
            DigestAlgorithm::Sha256,
            &digest,
            None,
        )
        .unwrap();
    let empty_id = distinct_id(1);
    store
        .put(
            &TEST_COLLECTION,
            &empty_id,
            &NodeData::new(bytes::Bytes::new()),
        )
        .unwrap();
    store.sync_all().unwrap();

    assert_eq!(
        PackfileStorage::collection_directory_from_disk(&dir),
        vec![(TEST_COLLECTION, 2)],
        "empty records still occupy live index slots"
    );
    let expected = crate::packfile::layout::physical_layout(&dir)
        .unwrap()
        .collections[&TEST_COLLECTION]
        .disk_bytes;
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "verified and empty records must use their encoded frame lengths"
    );
}

#[test]
fn failed_sidecar_recovery_is_retried_and_never_publishes_zero_metrics() {
    let dir = test_dir("sidecar_recovery_failure");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0),
            &NodeData::new(bytes::Bytes::from_static(b"data")),
        )
        .unwrap();
    store.sync_all().unwrap();
    let sidecar = PackfileStorage::shard_collections_path(&dir);
    let before = fs::read(&sidecar).unwrap();
    let expected = crate::packfile::layout::physical_layout(&dir)
        .unwrap()
        .collections[&TEST_COLLECTION]
        .disk_bytes;

    // Model an open whose recovery scan failed: byte totals unknown, flag set.
    store.index_tables.write().collection_disk_bytes.clear();
    store
        .shard_collections_recovery_failed
        .store(true, Ordering::Release);

    // While the scan still fails (an unreadable pack), nothing is written.
    let junk = dir.join("pack_00000000000000ff.pack");
    fs::write(&junk, b"not a packfile").unwrap();
    assert!(store.persist_shard_collections().is_err());
    assert!(store
        .shard_collections_recovery_failed
        .load(Ordering::Acquire));
    assert_eq!(fs::read(&sidecar).unwrap(), before, "no zero-byte sidecar");

    // Once the scan can succeed, the next persist retries it and recovers.
    fs::remove_file(&junk).unwrap();
    store.persist_shard_collections().unwrap();
    assert!(!store
        .shard_collections_recovery_failed
        .load(Ordering::Acquire));
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected)
    );
}

/// Deterministic version of the recovery/append race: hold recovery between
/// its scan and the swap of its totals and force a writer into that window.
/// The writer must be blocked by the collection mutexes; without them its
/// frame would be appended after the scan and then be lost by the swap.
#[test]
fn a_writer_cannot_slip_into_the_recovery_scan_to_swap_window() {
    use std::sync::mpsc::{channel, RecvTimeoutError};
    use std::time::Duration;

    let wait = Duration::from_secs(10);
    let dir = test_dir("sidecar_recovery_window");
    let store = Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0),
            &NodeData::new(bytes::Bytes::from_static(b"seed")),
        )
        .unwrap();
    store.sync_all().unwrap();
    store.index_tables.write().collection_disk_bytes.clear();
    store
        .shard_collections_recovery_failed
        .store(true, Ordering::Release);

    let (scanned_tx, scanned_rx) = channel::<()>();
    let (resume_tx, resume_rx) = channel::<()>();
    let resume_rx = parking_lot::Mutex::new(resume_rx);
    *store.recovery_pause_hook.lock() = Some(Arc::new(move || {
        scanned_tx.send(()).unwrap();
        resume_rx
            .lock()
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
    }));

    let recovery = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || store.persist_shard_collections().unwrap())
    };
    // Recovery has scanned and is paused, still holding its locks.
    scanned_rx.recv_timeout(wait).unwrap();

    let (started_tx, started_rx) = channel::<()>();
    let (done_tx, done_rx) = channel::<()>();
    let writer = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            store
                .put(
                    &TEST_COLLECTION,
                    &distinct_id(1),
                    &NodeData::new(bytes::Bytes::from_static(b"written during recovery")),
                )
                .unwrap();
            done_tx.send(()).unwrap();
        })
    };
    // Only start the clock once the writer is running, so the timeout
    // measures lock blocking rather than thread scheduling.
    started_rx.recv_timeout(wait).unwrap();
    assert_eq!(
        done_rx.recv_timeout(Duration::from_secs(1)),
        Err(RecvTimeoutError::Timeout),
        "a writer must be blocked while recovery holds the collection locks"
    );

    resume_tx.send(()).unwrap();
    recovery.join().unwrap();
    done_rx
        .recv_timeout(wait)
        .expect("writer must finish once recovery ends");
    writer.join().unwrap();

    // `sync_all` defers the sidecar on a delta-only barrier; flush it
    // explicitly so this checks the totals rather than the deferral.
    store.sync_all().unwrap();
    // The sidecar is rebuilt from the shards' in-memory lengths, while
    // `physical_layout` reads the pack files. Force the writer's frame out
    // of any staging buffer first so the two sources cannot disagree just
    // because the frame was appended after the recovery thread's own
    // `flush_all` — the very window this test drives.
    store.shards.flush_all().unwrap();
    store.persist_shard_collections().unwrap();
    let expected = crate::packfile::layout::physical_layout(&dir)
        .unwrap()
        .collections[&TEST_COLLECTION]
        .disk_bytes;
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "the frame written around recovery must be in the persisted totals"
    );
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// A put whose insert triggers index growth takes a different code path;
/// it must still account for its frame's bytes.
#[test]
fn puts_and_batches_that_grow_the_index_are_byte_accounted() {
    let dir = test_dir("growth_byte_accounting");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0x43u8; 16];
    for i in 0..200u8 {
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(i),
                &NodeData::new(bytes::Bytes::from(vec![b'x'; 64])),
            )
            .unwrap();
    }
    let batch: Vec<_> = (0..200u8)
        .map(|i| {
            (
                distinct_id(i),
                NodeData::new(bytes::Bytes::from(vec![b'y'; 64])),
            )
        })
        .collect();
    assert_eq!(store.put_many(&collection, &batch).unwrap(), 200);

    // A batch into an EXISTING small collection is what grows its index
    // mid-batch (a fresh collection is pre-sized for the batch).
    let grown_collection = [0x44u8; 16];
    store
        .put(
            &grown_collection,
            &distinct_id(0),
            &NodeData::new(bytes::Bytes::from_static(b"seed")),
        )
        .unwrap();
    let (_, _, capacity_before) = store.collection_index_info(&grown_collection).unwrap();
    let batch: Vec<_> = (1..250u8)
        .map(|i| {
            (
                distinct_id(i),
                NodeData::new(bytes::Bytes::from(vec![b'z'; 64])),
            )
        })
        .collect();
    assert_eq!(store.put_many(&grown_collection, &batch).unwrap(), 249);
    let (_, _, capacity_after) = store.collection_index_info(&grown_collection).unwrap();
    assert!(
        capacity_after > capacity_before,
        "the batch must grow the index ({capacity_before} -> {capacity_after})"
    );
    store.sync_all().unwrap();

    let physical = crate::packfile::layout::physical_layout(&dir).unwrap();
    let sidecar = PackfileStorage::collection_disk_bytes_from_disk(&dir).unwrap();
    for id in [TEST_COLLECTION, collection, grown_collection] {
        assert_eq!(
            sidecar.get(&id),
            Some(&physical.collections[&id].disk_bytes),
            "collection {id:02x?}: growth must not drop a frame's bytes"
        );
    }
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// Recovery must be atomic with appends: frames written while it runs may
/// not be left out of (or double counted in) the totals it publishes.
#[test]
fn sidecar_recovery_is_consistent_with_concurrent_appends() {
    let dir = test_dir("sidecar_recovery_concurrent");
    let store = Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0),
            &NodeData::new(bytes::Bytes::from_static(b"seed")),
        )
        .unwrap();
    store.sync_all().unwrap();

    store.index_tables.write().collection_disk_bytes.clear();
    store
        .shard_collections_recovery_failed
        .store(true, Ordering::Release);

    let writer = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            for i in 1..200u8 {
                store
                    .put(
                        &TEST_COLLECTION,
                        &distinct_id(i),
                        &NodeData::new(bytes::Bytes::from(vec![b'x'; 64])),
                    )
                    .unwrap();
            }
        })
    };
    // Recover while the writer is appending.
    while store
        .shard_collections_recovery_failed
        .load(Ordering::Acquire)
    {
        let _ = store.persist_shard_collections();
    }
    writer.join().unwrap();
    // `sync_all` now defers the sidecar on a delta-only barrier, so flush
    // it explicitly before checking the totals recovery published.
    store.sync_all().unwrap();
    store.persist_shard_collections().unwrap();

    let expected = crate::packfile::layout::physical_layout(&dir)
        .unwrap()
        .collections[&TEST_COLLECTION]
        .disk_bytes;
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "totals published by recovery must match the frames on disk"
    );
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// A checkpoint that survives without its shard→collection sidecar must not
/// leave the sidecar missing (no write dirties the store to regenerate it)
/// nor persist zero byte totals for data that is already on disk.
#[test]
fn missing_sidecar_is_rewritten_with_exact_bytes_when_the_checkpoint_survives() {
    let dir = test_dir("sidecar_missing_checkpoint_present");
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        let id = distinct_id(0);
        for payload in [&b"first"[..], &b"second!!"[..]] {
            store
                .put(
                    &TEST_COLLECTION,
                    &id,
                    &NodeData::new(bytes::Bytes::copy_from_slice(payload)),
                )
                .unwrap();
        }
        store.sync_all().unwrap();
    }
    let expected = crate::packfile::layout::physical_layout(&dir)
        .unwrap()
        .collections[&TEST_COLLECTION]
        .disk_bytes;
    let sidecar = PackfileStorage::shard_collections_path(&dir);
    fs::remove_file(&sidecar).unwrap();
    assert!(PackfileStorage::index_checkpoint_path(&dir).exists());

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    reopened.sync_all().unwrap();
    assert!(sidecar.exists(), "sync must regenerate the lost sidecar");
    assert_eq!(
        PackfileStorage::collection_directory_from_disk(&dir),
        vec![(TEST_COLLECTION, 1)]
    );
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "regenerated bytes must equal the physical layout, not zero"
    );
    drop(reopened);
    fs::remove_dir_all(&dir).ok();
}

/// A delta-only sync must not rewrite the sidecar: it records staleness and
/// waits for an explicit flush. The first sync (no checkpoint base) is a
/// full rewrite, so it is still an anchor.
#[test]
fn delta_barrier_defers_sidecar_until_an_explicit_flush() {
    let dir = test_dir("sidecar_deferred_delta_barrier");
    let store = PackfileStorage::open(dir.clone()).unwrap();

    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0),
            &NodeData::new(bytes::Bytes::from_static(b"seed")),
        )
        .unwrap();
    store.sync_all().unwrap();
    assert_eq!(
        store.stats().sidecar_writes,
        1,
        "the checkpoint anchor writes the sidecar"
    );
    let sidecar = PackfileStorage::shard_collections_path(&dir);
    let after_checkpoint = fs::read(&sidecar).unwrap();

    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(1),
            &NodeData::new(bytes::Bytes::from_static(b"more")),
        )
        .unwrap();
    store.sync_all().unwrap();
    assert_eq!(
        store.stats().sidecar_writes,
        1,
        "a delta-only barrier must not rewrite the sidecar"
    );
    assert!(store.shard_collections_stale.load(Ordering::Relaxed));
    assert_eq!(
        fs::read(&sidecar).unwrap(),
        after_checkpoint,
        "the on-disk sidecar is left stale, not rewritten"
    );

    // An explicit flush is the checkpoint/repack/shutdown anchor.
    store.persist_shard_collections().unwrap();
    assert_eq!(store.stats().sidecar_writes, 2);
    assert!(!store.shard_collections_stale.load(Ordering::Relaxed));
    assert_eq!(
        PackfileStorage::collection_directory_from_disk(&dir),
        vec![(TEST_COLLECTION, 2)]
    );

    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// A sidecar left stale by a deferred delta barrier must not be trusted: a
/// concurrent read-only open falls back to the slot walk. Dropping the
/// writer flushes it, so a later open trusts it again.
#[test]
fn stale_sidecar_forces_slot_scan_and_drop_repins_it() {
    let dir = test_dir("sidecar_stale_then_drop");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    for i in 0..3u8 {
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(i),
                &NodeData::new(bytes::Bytes::from(vec![i])),
            )
            .unwrap();
    }
    store.sync_all().unwrap(); // checkpoint anchor: sidecar written

    for i in 3..6u8 {
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(i),
                &NodeData::new(bytes::Bytes::from(vec![i])),
            )
            .unwrap();
    }
    store.sync_all().unwrap(); // delta barrier: sidecar deferred

    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();
    assert_eq!(
        reader.open_timings().unwrap().bookkeeping_source,
        BookkeepingSource::SlotScan,
        "a stale sidecar must not be trusted"
    );
    assert_eq!(
        reader
            .collection_summaries()
            .into_iter()
            .find(|(id, _, _, _)| *id == TEST_COLLECTION)
            .unwrap()
            .1,
        6,
        "the slot walk must still see every live record"
    );
    drop(reader);

    // Dropping the writer flushes the deferred sidecar, re-pinned to the
    // live pack set.
    drop(store);
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        reopened.open_timings().unwrap().bookkeeping_source,
        BookkeepingSource::Sidecar,
        "Drop must have re-pinned the sidecar to the live packs"
    );
    assert_eq!(
        PackfileStorage::collection_directory_from_disk(&dir),
        vec![(TEST_COLLECTION, 6)]
    );
    drop(reopened);
    fs::remove_dir_all(&dir).ok();
}

/// A torn (partially written) sidecar must be treated as absent: open
/// rebuilds from the slot walk, and the next clean barrier regenerates it
/// with exact byte totals.
#[test]
fn torn_sidecar_is_ignored_and_regenerated() {
    let dir = test_dir("sidecar_torn");
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(0),
                &NodeData::new(bytes::Bytes::from_static(b"x")),
            )
            .unwrap();
        store.sync_all().unwrap();
    }
    let sidecar = PackfileStorage::shard_collections_path(&dir);
    let full = fs::read(&sidecar).unwrap();
    assert!(full.len() > 20);
    fs::write(&sidecar, &full[..full.len() / 2]).unwrap();

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        reopened.open_timings().unwrap().bookkeeping_source,
        BookkeepingSource::SlotScan,
        "a torn sidecar must not be trusted"
    );
    // The open observed a missing sidecar, so the clean barrier regenerates
    // it without needing any write.
    reopened.sync_all().unwrap();
    assert!(reopened.stats().sidecar_writes >= 1);
    let expected = crate::packfile::layout::physical_layout(&dir)
        .unwrap()
        .collections[&TEST_COLLECTION]
        .disk_bytes;
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "regeneration must use exact byte totals, not zeros"
    );
    drop(reopened);
    fs::remove_dir_all(&dir).ok();
}

/// The rate-limited flush must stay consistent while writers append.
#[test]
fn maybe_persist_shard_collections_is_consistent_under_concurrent_writes() {
    let dir = test_dir("sidecar_maybe_persist_concurrent");
    let store = Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    let writer = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            for i in 0..500u32 {
                let mut id = [0u8; 16];
                id[..4].copy_from_slice(&i.to_le_bytes());
                id[9] = u8::try_from(i & 0xff).unwrap().wrapping_mul(37);
                store
                    .put(
                        &TEST_COLLECTION,
                        &id,
                        &NodeData::new(bytes::Bytes::from(vec![b'x'; 32])),
                    )
                    .unwrap();
            }
        })
    };
    while !writer.is_finished() {
        store.persist_shard_collections().unwrap();
    }
    writer.join().unwrap();
    store.sync_all().unwrap();
    store.persist_shard_collections().unwrap();

    let expected = crate::packfile::layout::physical_layout(&dir)
        .unwrap()
        .collections[&TEST_COLLECTION]
        .disk_bytes;
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "totals flushed under concurrent writes must match the frames on disk"
    );
    assert_eq!(
        PackfileStorage::collection_directory_from_disk(&dir),
        vec![(TEST_COLLECTION, 500)]
    );
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// A write that is never synced is deliberately not flushed at shutdown:
/// it already advances a pack past the checkpoint, so the next open cannot
/// take the checkpoint fast path and never consults the sidecar. Correctness
/// must hold anyway, because the full rescan rebuilds everything.
#[test]
fn unsynced_write_then_drop_reopens_by_full_scan_with_correct_data() {
    let dir = test_dir("sidecar_unsynced_drop");
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(0),
                &NodeData::new(bytes::Bytes::from_static(b"synced")),
            )
            .unwrap();
        store.sync_all().unwrap();
        // A later write with no sync must not mark the sidecar stale, and
        // `Drop` must not need to flush it.
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(1),
                &NodeData::new(bytes::Bytes::from_static(b"unsynced")),
            )
            .unwrap();
        assert!(!store.is_shard_collections_stale());
    }

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        reopened.open_timings().unwrap().path,
        OpenPath::FullScan,
        "an unsynced write invalidates the checkpoint fast path"
    );
    assert_eq!(
        reopened
            .collection_summaries()
            .into_iter()
            .find(|(id, _, _, _)| *id == TEST_COLLECTION)
            .unwrap()
            .1,
        2,
        "the full rescan must still recover every record"
    );
    drop(reopened);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_collection_disk_bytes_track_overwrite_reopen_and_repack() {
    let dir = test_dir("collection_disk_bytes_semantics");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let id = distinct_id(0);
    store
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"second")),
        )
        .unwrap();
    store.sync_all().unwrap();

    assert_eq!(
        PackfileStorage::collection_directory_from_disk(&dir),
        vec![(TEST_COLLECTION, 1)],
        "overwriting a key must not inflate the live-node count"
    );
    let physical = crate::packfile::layout::physical_layout(&dir).unwrap();
    let expected = physical
        .collections
        .get(&TEST_COLLECTION)
        .expect("collection in physical layout")
        .disk_bytes;
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "sidecar bytes must include both the original and overwrite frames"
    );

    drop(store);
    let checkpoint_reopened = PackfileStorage::open(dir.clone()).unwrap();
    checkpoint_reopened.sync_all().unwrap();
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "checkpoint-backed reopen must preserve physical byte accounting"
    );
    drop(checkpoint_reopened);
    fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();
    fs::remove_file(PackfileStorage::shard_collections_path(&dir)).unwrap();
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    reopened.sync_all().unwrap();
    assert_eq!(
        PackfileStorage::collection_directory_from_disk(&dir),
        vec![(TEST_COLLECTION, 1)],
        "a full rescan must preserve the live-node count"
    );
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&expected),
        "reopen must preserve physical byte accounting"
    );
    reopened
        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();
    reopened.sync_all().unwrap();
    let repacked_physical = crate::packfile::layout::physical_layout(&dir).unwrap();
    let repacked_expected = repacked_physical
        .collections
        .get(&TEST_COLLECTION)
        .expect("collection after repack")
        .disk_bytes;
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&repacked_expected),
        "repack must update physical byte accounting"
    );
}

#[test]
fn physical_only_collection_bytes_survive_reopen_without_live_shard_membership() {
    let dir = test_dir("physical_only_collection_bytes");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let target = distinct_id(0x41);
    let neighbor = distinct_id(0x42);
    store
        .put(&TEST_COLLECTION, &target, &NodeData::from_slice(b"target"))
        .unwrap();
    store
        .put(
            &SECOND_COLLECTION,
            &neighbor,
            &NodeData::from_slice(b"neighbor"),
        )
        .unwrap();
    store.sync_all().unwrap();

    let source_pack = *store
        .index_tables
        .read()
        .collection_shards
        .get(&TEST_COLLECTION)
        .and_then(|packs| packs.iter().next())
        .expect("target collection has a source pack");
    assert!(
        store
            .index_tables
            .read()
            .collection_shards
            .get(&SECOND_COLLECTION)
            .is_some_and(|packs| packs.contains(&source_pack)),
        "neighbor shares the target's source pack"
    );

    store
        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();
    store.sync_all().unwrap();

    let persisted = read_persisted_shard_collections(&dir).unwrap();
    assert!(persisted.records.iter().any(|record| {
        record.pack_id == source_pack
            && record.collection_id == TEST_COLLECTION
            && record.count == 0
            && record.disk_bytes > 0
    }));

    let physical_bytes = crate::packfile::layout::physical_layout(&dir)
        .unwrap()
        .collections[&TEST_COLLECTION]
        .disk_bytes;
    drop(store);
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        PackfileStorage::collection_disk_bytes_from_disk(&dir)
            .unwrap()
            .get(&TEST_COLLECTION),
        Some(&physical_bytes),
        "physical totals include old frames retained in the shared source pack"
    );
    assert!(!reopened
        .index_tables
        .read()
        .shard_collections
        .get(&source_pack)
        .is_some_and(|collections| collections.contains_key(&TEST_COLLECTION)));

    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_collection_summaries_from_disk_capacity_matches_new_collection_floor() {
    // A one-node collection's live index starts at
    // `NEW_COLLECTION_INDEX_FLOOR` (64), never `BucketIndex::new`'s own
    // generic 16-slot floor. The disk-only estimate (no packfiles
    // opened) must report the same capacity the live index actually
    // has, or a load-factor figure derived from it is wrong.
    let dir = test_dir("collection_summaries_from_disk_capacity_floor");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0),
            &NodeData::new(bytes::Bytes::from_static(b"x")),
        )
        .unwrap();
    store.sync_all().unwrap();

    let live_capacity = store
        .collection_index_info(&TEST_COLLECTION)
        .expect("collection exists")
        .2;
    assert_eq!(
        live_capacity, 64,
        "sanity check: a fresh one-node collection's live index capacity \
         is NEW_COLLECTION_INDEX_FLOOR"
    );

    // Force `open` down its packfile-scan path rather than letting it use
    // the serialized checkpoint, then ensure the reconstructed index has
    // the same floor as the original collection.
    drop(store);
    fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        reopened
            .collection_index_info(&TEST_COLLECTION)
            .expect("scanned collection exists")
            .2,
        u32::try_from(NEW_COLLECTION_INDEX_FLOOR).unwrap(),
        "an open-time scan keeps the new-collection index floor"
    );

    let from_disk = PackfileStorage::collection_summaries_from_disk(&dir)
        .expect("directory sidecar was persisted by sync_all");
    let (_, disk_nodes, _, disk_capacity) = from_disk
        .into_iter()
        .find(|(id, _, _, _)| *id == TEST_COLLECTION)
        .expect("collection present in disk summary");
    assert_eq!(disk_nodes, 1);
    assert_eq!(
        disk_capacity, live_capacity,
        "disk-only capacity estimate must match the live index, not undershoot it"
    );
}

#[test]
fn test_collection_directory_from_disk_empty_when_never_persisted() {
    let dir = test_dir("collection_directory_never_persisted");
    let _store = PackfileStorage::open(dir.clone()).unwrap();
    // No sync_all call: nothing has been persisted yet.
    assert_eq!(
        PackfileStorage::collection_directory_from_disk(&dir),
        Vec::new()
    );
    assert_eq!(
        PackfileStorage::collection_directory_persisted_at(&dir),
        None
    );
}

#[test]
fn test_collection_directory_reflects_delete_and_repack() {
    let dir = test_dir("collection_directory_delete_repack");
    let store = PackfileStorage::open(dir.clone()).unwrap();

    let a = distinct_id(0);
    let b = distinct_id(1);
    store
        .put(
            &TEST_COLLECTION,
            &a,
            &NodeData::new(bytes::Bytes::from_static(b"a")),
        )
        .unwrap();
    store
        .put(
            &OTHER_COLLECTION,
            &b,
            &NodeData::new(bytes::Bytes::from_static(b"b")),
        )
        .unwrap();
    store.sync_all().unwrap();

    let directory = PackfileStorage::collection_directory_from_disk(&dir);
    assert_eq!(
        directory.len(),
        2,
        "both collections must appear before deletion"
    );

    store.delete_collection(&TEST_COLLECTION).unwrap();
    // A delta-only sync defers the sidecar, so flush it to exercise the
    // persisted directory rather than the deferral.
    store.sync_all().unwrap();
    store.persist_shard_collections().unwrap();

    let directory = PackfileStorage::collection_directory_from_disk(&dir);
    assert_eq!(
        directory,
        vec![(OTHER_COLLECTION, 1)],
        "a deleted collection must not linger in the persisted directory"
    );
}

#[test]
fn test_plan_collection_repack_matches_real_repack_without_mutating() {
    let dir = test_dir("plan_matches_real");
    let store = PackfileStorage::open(dir).unwrap();

    for i in 0..5u8 {
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(i),
                &NodeData::new(bytes::Bytes::from(vec![i])),
            )
            .unwrap();
    }
    // Duplicate a hash's payload under a fresh id to create something
    // dedup would drop... actually BucketIndex already dedups by identity
    // on insert, so instead exercise the "no live roots: keep
    // everything" path, which is what --root-less usage always hits.
    let plan = store
        .plan_collection_repack(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();
    assert_eq!(plan.kept, 5);
    assert_eq!(plan.dropped, 0);
    assert!(plan.kept_bytes > 0);
    assert_eq!(plan.shards_touched, vec![0]);

    // The dry run must not have mutated anything: a real repack run
    // right after must see the exact same collection state and produce the
    // exact same result.
    let (kept, dropped) = store
        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();
    assert_eq!(kept, plan.kept);
    assert_eq!(dropped, plan.dropped);
}

#[test]
fn test_repack_closure_single_collection_single_shard() {
    let dir = test_dir("closure_trivial");
    let store = PackfileStorage::open(dir).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0),
            &NodeData::new(bytes::Bytes::from_static(b"x")),
        )
        .unwrap();

    let (collections, shards) = store.repack_closure(0).unwrap();
    assert_eq!(collections, vec![TEST_COLLECTION]);
    assert_eq!(shards, vec![0]);
}

#[test]
fn test_repack_closure_pulls_in_collections_second_shard_transitively() {
    // Collection A lives on shards {0, 1} (spans a rotation). Collection B lives
    // only on shard 1. Starting the closure from shard 0 must still
    // discover shard 1 (because collection A references it) and, through
    // shard 1, collection B — even though collection B never touched shard 0 at
    // all.
    let dir = test_dir("closure_transitive");
    let store = PackfileStorage::open(dir).unwrap();

    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0),
            &NodeData::new(bytes::Bytes::from_static(b"a-on-shard-0")),
        )
        .unwrap();

    // Force rotation so TEST_COLLECTION's next write lands on a new shard.
    store.shards.active_shard().file_len.store(
        shard::MAX_SHARD_BYTES - 10,
        std::sync::atomic::Ordering::Release,
    );
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(1),
            &NodeData::new(bytes::Bytes::from_static(b"a-on-shard-1")),
        )
        .unwrap();

    store
        .put(
            &OTHER_COLLECTION,
            &distinct_id(2),
            &NodeData::new(bytes::Bytes::from_static(b"b-on-shard-1")),
        )
        .unwrap();

    let (mut collections, mut shards) = store.repack_closure(0).unwrap();
    collections.sort_unstable();
    shards.sort_unstable();
    let mut expected_collections = vec![TEST_COLLECTION, OTHER_COLLECTION];
    expected_collections.sort_unstable();
    assert_eq!(collections, expected_collections);
    assert_eq!(shards, vec![0, 1]);
}

#[test]
fn test_collection_referenced_shards_empty_for_unknown_collection() {
    let dir = test_dir("referenced_shards_unknown");
    let store = PackfileStorage::open(dir).unwrap();
    assert_eq!(
        store.collection_referenced_shards(&TEST_COLLECTION),
        Vec::<u16>::new()
    );
}

#[test]
fn test_repack_collection_reachable_without_live_roots_preserves_everything() {
    let dir = test_dir("repack_reachable_no_roots");
    let store = PackfileStorage::open(dir).unwrap();

    let mut id_a = [0u8; 16];
    id_a[0] = 1;
    let mut id_b = [0u8; 16];
    id_b[0] = 2;

    store
        .put(
            &TEST_COLLECTION,
            &id_a,
            &NodeData::new(bytes::Bytes::from_static(b"A")),
        )
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &id_b,
            &NodeData::new(bytes::Bytes::from_static(b"B")),
        )
        .unwrap();

    // No set_live_roots call for this collection: nothing is known to be
    // garbage, so everything must survive.
    let (kept, dropped) = store
        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();

    assert_eq!(kept, 2);
    assert_eq!(dropped, 0);
    assert!(store.get(&TEST_COLLECTION, &id_a).unwrap().is_some());
    assert!(store.get(&TEST_COLLECTION, &id_b).unwrap().is_some());
}

/// `pin_shards` must return a distinct `Arc<Shard>` per unique id, and
/// the returned handle must still resolve real, previously-written
/// data — i.e. it's the live pool's own shard, not a stand-in.
/// The deeper guarantee (pinning survives a shard being retired and
/// its slot recycled) is `Shard::drop`'s contract, tested directly in
/// `shard.rs` where `is_current` and the pool's internals are
/// accessible without going through `ShardPool::rotate`, which no
/// longer has any path to actually recycle a slot (see its doc).
#[test]
fn test_pin_shards_returns_readable_deduped_handles() {
    let dir = test_dir("pin_shards_basic");
    let store = PackfileStorage::open(dir).unwrap();

    let id = [0x77u8; 16];
    store
        .put(
            &TEST_COLLECTION,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"pin me")),
        )
        .unwrap();
    let (slot, offset) = store
        .generation(&TEST_COLLECTION)
        .unwrap()
        .index
        .lookup(&id)
        .expect("just-written record must be indexed");

    // Duplicate ids in the input must collapse to one pinned entry.
    let pinned = store.pin_shards([slot, slot, slot].into_iter());
    assert_eq!(pinned.len(), 1);

    let record = store
        .read_at(&pinned[&slot], offset, true)
        .expect("pinned shard must resolve the real on-disk record");
    assert_eq!(record.data.as_ref(), b"pin me");
}

/// NOTE: this test asserts a stronger property than the concurrent
/// put+reachable-repack contract provides: every `put` that has returned
/// remains present in a later repack output. A failure implies no
/// data-loss or buffering bug — the durability/checkpoint machinery is
/// not exercised here.
///
/// An earlier revision of this comment documented a specific race (a put
/// landing between the repack's scan boundary and its generation swap)
/// and labelled the test KNOWN-FLAKY. That mechanism does not hold: both
/// `put` and `repack_collection_reachable` hold the same
/// `put_mutex(collection_id)` for their entire body, so a put cannot
/// observe an in-progress repack at all. Re-investigation (55 runs,
/// plain and under artificial CPU load) reproduced zero failures, and no
/// panic output survives from the original reports, so the flakiness
/// claim, its mechanism, and the "known-flaky" label are retracted as
/// unconfirmed. If this test ever fails, the cause is the unchecked
/// linearizability assumption above — investigate from that assertion,
/// not from a presumed put/repack interleaving.
#[test]
fn test_concurrent_put_repack_reachable_no_lost_writes() {
    use std::thread;

    let dir = test_dir("concurrent_put_repack_reachable");
    let store = PackfileStorage::open(dir).unwrap();

    let collection = [0x66u8; 16];
    let written_count = std::sync::atomic::AtomicU32::new(0);

    // No live roots configured, so the reachable repacker must fall
    // back to "preserve everything" — this proves that fallback holds
    // even when interleaved with concurrent writes.
    thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for i in 0..200u32 {
                let mut id = [0u8; 16];
                id[0..4].copy_from_slice(&i.to_le_bytes());
                let data = NodeData::new(bytes::Bytes::from(format!("entry {i}")));
                store.put(&collection, &id, &data).unwrap();
                written_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });

        let repacker = scope.spawn(|| {
            for _ in 0..5 {
                std::thread::sleep(std::time::Duration::from_micros(50));
                let _ = store.repack_collection_reachable(&collection, |_hash, _data| Vec::new());
            }
        });

        writer.join().unwrap();
        repacker.join().unwrap();
    });

    let total = written_count.load(std::sync::atomic::Ordering::Relaxed);
    let mut found = 0u32;
    for i in 0..total {
        let mut id = [0u8; 16];
        id[0..4].copy_from_slice(&i.to_le_bytes());
        if store.get(&collection, &id).unwrap().is_some() {
            found += 1;
        }
    }

    assert_eq!(
        found, total,
        "lost writes during concurrent put+reachable-repack"
    );
}

/// Collect the metadata of every record in every pack file under `dir`.
fn all_record_metadata(dir: &std::path::Path) -> Vec<FrameMetadata> {
    use std::io::{Seek, SeekFrom};

    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "pack") {
            let mut file = fs::File::open(&path).unwrap();
            file.seek(SeekFrom::Start(packfile::HEADER_LEN as u64))
                .unwrap();
            while let Some(record) = packfile::read_record_metadata(&mut file).unwrap() {
                if let Some(metadata) = record.metadata {
                    found.push(metadata);
                }
            }
        }
    }
    found
}

/// `put_verified` must reject a mismatched digest before writing anything,
/// and accept a matching digest while attaching the full logical id,
/// content digest, algorithm, and role to the on-disk frame.
#[test]
fn put_verified_checks_digest_and_attaches_metadata() {
    let dir = test_dir("put_verified_metadata");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0x31; 16];
    let id = [0x32; 16];
    let payload = b"canonical event bytes";
    let data = NodeData::new(bytes::Bytes::from_static(payload));
    let logical_id = [0x77; 32];
    let digest = crate::storage::content_digest(DigestAlgorithm::Sha256, payload);

    // A wrong expected digest is rejected and leaves no record behind.
    let mut wrong = digest;
    wrong[0] ^= 0xff;
    let error = store
        .put_verified(
            &collection,
            &id,
            &data,
            &logical_id,
            DigestAlgorithm::Sha256,
            &wrong,
            Some(b"event"),
        )
        .unwrap_err();
    assert!(matches!(error, StorageError::Corrupt(_)), "got {error:?}");
    assert!(store.get(&collection, &id).unwrap().is_none());
    assert_eq!(all_record_metadata(&dir), Vec::new());

    // The matching digest succeeds.
    store
        .put_verified(
            &collection,
            &id,
            &data,
            &logical_id,
            DigestAlgorithm::Sha256,
            &digest,
            Some(b"event"),
        )
        .unwrap();
    store.sync().unwrap();

    assert_eq!(
        store.get(&collection, &id).unwrap().map(|d| d.bytes),
        Some(bytes::Bytes::from_static(payload))
    );

    let metadatas = all_record_metadata(&dir);
    assert_eq!(metadatas.len(), 1);
    let metadata = &metadatas[0];
    assert_eq!(metadata.logical_id, Some(logical_id));
    assert_eq!(metadata.content_digest, Some(digest));
    assert_eq!(metadata.digest_algorithm, DigestAlgorithm::Sha256);
    assert_eq!(metadata.role.as_deref(), Some(&b"event"[..]));

    // Read path reconstructs metadata too (via `read_record_metadata`).
    drop(store);
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        reopened.get(&collection, &id).unwrap().map(|d| d.bytes),
        Some(bytes::Bytes::from_static(payload))
    );
    drop(reopened);
    fs::remove_dir_all(&dir).ok();
}

/// A generic `put` (metadata `None`) must not grow frames or set the
/// metadata flag, so existing workloads see byte-identical records.
#[test]
fn plain_put_writes_no_metadata() {
    let dir = test_dir("plain_put_no_metadata");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0x41; 16];
    let id = [0x42; 16];
    store
        .put(
            &collection,
            &id,
            &NodeData::new(bytes::Bytes::from_static(b"plain")),
        )
        .unwrap();
    store.sync().unwrap();

    assert_eq!(all_record_metadata(&dir), Vec::new());
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// A writer that opens without a usable checkpoint (e.g. after an aborted
/// import that never synced) must persist one on its next sync even though
/// it wrote nothing itself; otherwise every later open rescans every pack.
#[test]
fn rescan_open_persists_a_checkpoint_on_the_next_sync() {
    let dir = test_dir("rescan_open_checkpoint");
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                &[0x11u8; 16],
                &NodeData::new(bytes::Bytes::from_static(b"payload")),
            )
            .unwrap();
        store.sync_all().unwrap();
    }
    let checkpoint = PackfileStorage::index_checkpoint_path(&dir);
    fs::remove_file(&checkpoint).unwrap();

    let store = PackfileStorage::open(dir.clone()).unwrap();
    assert!(!checkpoint.exists(), "the rescan open alone writes none");
    store.sync_all().unwrap();
    assert!(
        checkpoint.exists(),
        "a sync after a rescan open must persist the checkpoint"
    );
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn collection_len_counts_genesis_and_distinct_ids() {
    let dir = test_dir("collection_len");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    crate::storage::assert_collection_len_counts_genesis_and_distinct_ids(&store);
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// An empty batch must be a no-op across every backend: no collection is
/// created, so `collection_exists`/`collection_len` report absence. This
/// mirrors the in-memory-backend test of the same name; the two backends
/// previously disagreed (`InMemoryStorage` left an empty entry behind).
#[test]
fn empty_put_many_is_a_noop_and_does_not_create_the_collection() {
    let dir = test_dir("empty_put_many_noop");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0x7Du8; 16];
    assert_eq!(store.put_many(&collection, &[]).unwrap(), 0);
    assert!(!store.collection_exists(&collection));
    assert_eq!(store.collection_len(&collection).unwrap(), None);
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// Concurrent genesis establishment on a real packfile-backed store must
/// serialize on the collection `put_mutex`: without it, two writers can
/// both observe an absent metadata record and append conflicting genesis
/// frames. `InMemoryStorage`'s equivalent is trivially serialized by its
/// single map write lock; this exercises the locking path that is not.
///
/// Scope: intra-process only. The `put_mutex` map is per-instance, so it
/// says nothing about writers in separate processes. Cross-process writers
/// are excluded by the shard pool's exclusive `.mtxdb.lock` writer lock
/// (`ShardPool::acquire_writer_lock`), which permits one writer process per
/// store; this test pins the thread-level race.
#[test]
fn ensure_collection_metadata_is_atomic_under_concurrency() {
    use crate::template::{
        derive_collection_id, CollectionMetadata, FrameIdPolicy, PayloadPolicy, RecordIdentityRule,
    };

    let dir = test_dir("ensure_metadata_concurrent");
    let store = Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    let metadata = Arc::new(CollectionMetadata {
        member_namespace: Some(*b"EVNT"),
        collection_canonical_id: b"!room:matrix.org".to_vec(),
        record_id_rule: RecordIdentityRule {
            policy: FrameIdPolicy::Pointer {
                pointer: "/event_id".into(),
            },
            digest_algorithm: DigestAlgorithm::Sha256,
        },
        payload: PayloadPolicy::Source,
        extension: None,
        role: None,
        schema: None,
    });
    let collection =
        derive_collection_id(metadata.member_namespace, &metadata.collection_canonical_id);

    // Release every thread at once so the lookup/append windows overlap.
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let store = Arc::clone(&store);
            let metadata = Arc::clone(&metadata);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                store
                    .ensure_collection_metadata(&collection, &metadata)
                    .expect("concurrent genesis establishment must be idempotent");
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(
        store.get_collection_metadata(&collection).unwrap(),
        Some((*metadata).clone())
    );
    assert_eq!(store.collection_len(&collection).unwrap(), Some(1));
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// Writers racing with *different* genesis metadata must not both win:
/// exactly one establishes the collection and every other writer sees the
/// mismatch. Without the collection's `put_mutex` held across the lookup
/// and append, several writers could each append their own genesis frame.
#[test]
fn ensure_collection_metadata_conflicting_writers_have_one_winner() {
    use crate::template::{
        derive_collection_id, CollectionMetadata, FrameIdPolicy, PayloadPolicy, RecordIdentityRule,
    };

    let dir = test_dir("ensure_metadata_conflict");
    let store = Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    let collection = derive_collection_id(Some(*b"EVNT"), b"!room:matrix.org");
    let candidates: Vec<CollectionMetadata> = (0..8)
        .map(|i| CollectionMetadata {
            member_namespace: Some(*b"EVNT"),
            collection_canonical_id: b"!room:matrix.org".to_vec(),
            record_id_rule: RecordIdentityRule {
                policy: FrameIdPolicy::Pointer {
                    pointer: "/event_id".into(),
                },
                digest_algorithm: DigestAlgorithm::Sha256,
            },
            payload: PayloadPolicy::Source,
            extension: None,
            role: Some(format!("role_{i}")),
            schema: None,
        })
        .collect();

    let barrier = Arc::new(std::sync::Barrier::new(candidates.len()));
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = candidates
            .iter()
            .map(|metadata| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    barrier.wait();
                    store.ensure_collection_metadata(&collection, metadata)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "exactly one conflicting genesis writer may succeed: {results:?}"
    );
    for result in results.iter().filter(|r| r.is_err()) {
        assert!(
            matches!(result, Err(StorageError::Internal(msg)) if msg.contains("mismatch")),
            "losers must report a metadata mismatch, got {result:?}"
        );
    }
    let stored = store
        .get_collection_metadata(&collection)
        .unwrap()
        .expect("the winner's genesis record is stored");
    assert!(candidates.contains(&stored));
    assert_eq!(store.collection_len(&collection).unwrap(), Some(1));
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// Checkpoint-backed hash recovery must handle frames that carry metadata
/// (as `put_verified` writes do). `record_identity_at` previously rejected
/// `FLAG_METADATA` frames, so index growth failed closed to a
/// full rescan instead of recovering their identity.
#[test]
fn checkpoint_growth_recovers_metadata_bearing_frames() {
    let dir = test_dir("checkpoint_growth_metadata");
    let collection = TEST_COLLECTION;
    let id = [0x33u8; 16];
    let payload = bytes::Bytes::from_static(b"metadata payload");
    let digest = DigestAlgorithm::Sha256.digest(&payload);

    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put_verified(
            &collection,
            &id,
            &NodeData::new(payload),
            &digest,
            DigestAlgorithm::Sha256,
            &digest,
            None,
        )
        .unwrap();
    store.sync_all().unwrap();
    drop(store);

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    let checkpoint_index = reopened
        .generation(&collection)
        .expect("checkpoint collection exists");
    assert!(!checkpoint_index.index.is_mmap_backed());
    let grown = checkpoint_index
        .index
        .grow()
        .expect("checkpoint index can grow");
    assert!(
        grown.lookup(&id).is_some(),
        "a metadata-bearing frame's identity must be recoverable"
    );
    drop(checkpoint_index);
    drop(reopened);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn shared_journal_fences_all_pools_and_routes_replay_by_pool() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let root = test_dir("shared_journal_root");
    let dir_a = test_dir("shared_journal_a");
    let dir_b = test_dir("shared_journal_b");
    let wal = root.join("wal.bin");

    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });

    let a = PackfileStorage::open(dir_a.clone()).unwrap();
    let b = PackfileStorage::open(dir_b.clone()).unwrap();
    a.enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    b.enable_shared_journal(Arc::clone(&coordinator), ShardType::EventDag)
        .unwrap();

    a.put(
        &TEST_COLLECTION,
        &distinct_id(0),
        &NodeData::new(bytes::Bytes::from_static(b"state")),
    )
    .unwrap();
    b.put(
        &OTHER_COLLECTION,
        &distinct_id(1),
        &NodeData::new(bytes::Bytes::from_static(b"event")),
    )
    .unwrap();

    // One durability barrier fences the other pool's published mutation
    // too, without checkpointing either pool and triggering reclaim.
    coordinator.sync().unwrap();
    assert_eq!(
        coordinator.committed_lsn(),
        coordinator.published_lsn(),
        "one barrier must commit every pool's published mutation"
    );
    // A fresh session over the shared segment: each autocommit write is
    // its own complete group; one fsync covered both.
    let (journal, scan) = Journal::open_shared(&wal).unwrap();
    assert_eq!(scan.groups.len(), 2, "one group per autocommit write");
    assert_eq!(scan.groups[0].entries.len(), 1);
    assert_eq!(scan.groups[1].entries.len(), 1);
    let recovered = Arc::new(JournalCoordinator::new(journal, &scan));

    let fresh_a = PackfileStorage::open(test_dir("shared_journal_fresh_a")).unwrap();
    fresh_a
        .enable_shared_journal(Arc::clone(&recovered), ShardType::State)
        .unwrap();
    assert_eq!(
        fresh_a.replay_journal().unwrap(),
        1,
        "the state store replays only its own pool's frame"
    );
    assert!(fresh_a
        .get(&TEST_COLLECTION, &distinct_id(0))
        .unwrap()
        .is_some());
    assert!(
        fresh_a
            .get(&OTHER_COLLECTION, &distinct_id(1))
            .unwrap()
            .is_none(),
        "a pool must not replay another pool's frames"
    );

    let fresh_b = PackfileStorage::open(test_dir("shared_journal_fresh_b")).unwrap();
    fresh_b
        .enable_shared_journal(Arc::clone(&recovered), ShardType::EventDag)
        .unwrap();
    assert_eq!(fresh_b.replay_journal().unwrap(), 1);
    assert!(fresh_b
        .get(&OTHER_COLLECTION, &distinct_id(1))
        .unwrap()
        .is_some());
    assert!(fresh_b
        .get(&TEST_COLLECTION, &distinct_id(0))
        .unwrap()
        .is_none());
    drop(fresh_a);
    drop(fresh_b);
    drop(a);
    drop(b);
}

/// A single-pool autocommit group can be reclaimed on its own once its
/// pool checkpoints: a reopen replays only the surviving frames, and LSNs
/// continue past the reclaimed prefix without being reused.
#[test]
fn shared_reclaim_of_a_single_pool_group_then_reopen_replays_the_rest() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let root = test_dir("shared_reclaim_replay_root");
    let wal = root.join("wal.bin");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let a_dir = test_dir("shared_reclaim_replay_a");
    let a = PackfileStorage::open(a_dir.clone()).unwrap();
    let b = PackfileStorage::open(test_dir("shared_reclaim_replay_b")).unwrap();
    a.enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    b.enable_shared_journal(Arc::clone(&coordinator), ShardType::EventDag)
        .unwrap();

    // LSN 1 is State's; LSNs 2 and 3 are EventDag's. Each autocommit
    // write is its own group.
    a.put(
        &TEST_COLLECTION,
        &distinct_id(0),
        &NodeData::new(bytes::Bytes::from_static(b"state")),
    )
    .unwrap();
    for id in [1u8, 2] {
        b.put(
            &OTHER_COLLECTION,
            &distinct_id(id),
            &NodeData::new(bytes::Bytes::from_static(b"event")),
        )
        .unwrap();
    }
    coordinator.sync().unwrap();
    assert_eq!(coordinator.committed_lsn(), 3);

    // State checkpoints through its own frame; EventDag has not. Only the
    // covered single-pool group may be reclaimed. The checkpoint is real, so
    // State's baseline covers the history the reclaim removes; coverage reported
    // with no baseline behind it is what a reopen now refuses.
    a.sync_all().unwrap();
    drop(a);
    drop(b);
    drop(coordinator);

    let (journal, scan) = Journal::open_shared(&wal).unwrap();
    assert_eq!(scan.base_lsn, 2, "the state group is reclaimed");
    assert_eq!(scan.groups.len(), 2, "both uncovered event groups survive");
    assert_eq!(scan.groups[0].first_lsn, 2);
    let recovered = Arc::new(JournalCoordinator::new(journal, &scan));

    // The reclaimed state frame is gone from the journal by design: its
    // pool's checkpoint owns it, so a state store has nothing to replay.
    let fresh_a = PackfileStorage::open(a_dir).unwrap();
    fresh_a
        .enable_shared_journal(Arc::clone(&recovered), ShardType::State)
        .unwrap();
    assert_eq!(fresh_a.replay_journal().unwrap(), 0);

    // The event store replays exactly the frames that survived.
    let fresh_b = PackfileStorage::open(test_dir("shared_reclaim_replay_fresh_b")).unwrap();
    fresh_b
        .enable_shared_journal(Arc::clone(&recovered), ShardType::EventDag)
        .unwrap();
    assert_eq!(fresh_b.replay_journal().unwrap(), 2);
    for id in [1u8, 2] {
        assert!(fresh_b
            .get(&OTHER_COLLECTION, &distinct_id(id))
            .unwrap()
            .is_some());
    }

    // Numbering continues past the reclaimed prefix: no LSN is reused.
    fresh_b
        .put(
            &OTHER_COLLECTION,
            &distinct_id(3),
            &NodeData::new(bytes::Bytes::from_static(b"event")),
        )
        .unwrap();
    assert_eq!(recovered.published_lsn(), 4);
    drop(fresh_a);
    drop(fresh_b);
}

/// Collection logical versions remain stable after their WAL group is covered,
/// reclaimed, and the writer is reopened from its pool checkpoint.
#[test]
fn shared_checkpoint_preserves_collection_versions_after_reclaim() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let wal_dir = test_dir("version_checkpoint_wal");
    let store_dir = test_dir("version_checkpoint_store");
    let wal = wal_dir.join("shared.wal");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let store = PackfileStorage::open(store_dir.clone()).unwrap();
    store
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(91),
            &NodeData::new(bytes::Bytes::from_static(b"versioned")),
        )
        .unwrap();
    coordinator.sync().unwrap();
    let expected = coordinator.collection_version(ShardType::State, &TEST_COLLECTION);
    store.sync_all().unwrap();

    let checkpoint = crate::index::checkpoint::read_checkpoint(
        &PackfileStorage::index_checkpoint_path(&store_dir),
    )
    .expect("sync_all writes a valid checkpoint");
    assert_eq!(
        checkpoint
            .logical_versions
            .iter()
            .find(|(id, _)| id == &TEST_COLLECTION)
            .map(|(_, version)| *version),
        Some(expected)
    );
    drop(store);
    drop(coordinator);

    let (journal, scan) = Journal::open_shared(&wal).unwrap();
    assert!(
        scan.groups.is_empty(),
        "checkpoint coverage reclaimed the WAL group"
    );
    let recovered = Arc::new(JournalCoordinator::new(journal, &scan));
    let reopened = PackfileStorage::open(store_dir.clone()).unwrap();
    reopened
        .enable_shared_journal(Arc::clone(&recovered), ShardType::State)
        .unwrap();
    assert_eq!(
        recovered.collection_version(ShardType::State, &TEST_COLLECTION),
        expected,
        "the checkpoint restores an idle collection's logical version"
    );
    drop(reopened);
}

/// A delta coverage batch is enough to reclaim a shared segment: the stores
/// keep a full checkpoint as their base, record later coverage and the complete
/// version table in the log, and a reopen restores the exact clocks from it.
/// The clocks include a deleted collection's delete LSN.
#[test]
fn delta_coverage_reclaim_restores_exact_collection_versions() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let shared = open_shared_wal_store("delta_versions_reclaim");
    shared.coordinator.set_reclaim_trigger_len(1);
    shared.put(&TEST_COLLECTION, 0..3);
    shared.sync_and_reclaim();
    let checkpoints_after_first = shared.store.stats().checkpoint_writes;

    // The second sync can continue the delta epoch, so it reclaims with a
    // coverage batch instead of rewriting the checkpoint.
    shared.put(&TEST_COLLECTION, 3..6);
    shared.sync_and_reclaim();
    assert!(
        Journal::scan_read_only(&shared.wal)
            .unwrap()
            .groups
            .is_empty(),
        "the delta coverage batch reclaimed the WAL group"
    );
    assert_eq!(
        shared.store.stats().checkpoint_writes,
        checkpoints_after_first,
        "reclaim must not force another full checkpoint"
    );
    assert!(
        shared.store.stats().delta_appends >= 1,
        "the sync appended a coverage batch"
    );
    let live_version = shared
        .coordinator
        .collection_version(ShardType::State, &TEST_COLLECTION);
    assert!(live_version > 0);

    // A deletion advances the collection's clock without leaving a record in
    // any pack, and the next coverage batch must carry it too.
    shared.store.delete_collection(&TEST_COLLECTION).unwrap();
    shared.sync_and_reclaim();
    let deleted_version = shared
        .coordinator
        .collection_version(ShardType::State, &TEST_COLLECTION);
    assert!(
        deleted_version > live_version,
        "the deletion must advance the clock"
    );
    let coverage = shared.store.durable_coverage();
    let wal = fs::read(&shared.wal).unwrap();
    let delta_dir = copy_store(&shared.store_dir, "delta_versions_reclaim_copy");
    // A later full checkpoint must anchor the delta-carried clocks and retire
    // the epoch; recovery then depends on the checkpoint alone.
    shared.store.force_index_checkpoint().unwrap();
    let checkpoints = crate::index::versions::read_versions(&PackfileStorage::index_versions_path(
        &shared.store_dir,
    ))
    .expect("the handoff writes the versions file");
    assert_eq!(checkpoints.covered_lsn, coverage);
    assert_eq!(
        checkpoints
            .versions
            .iter()
            .find(|(id, _)| id == &TEST_COLLECTION)
            .map(|(_, version)| *version),
        Some(deleted_version),
        "the checkpoint anchors the deleted collection's clock"
    );
    let checkpoint_dir = copy_store(&shared.store_dir, "delta_versions_reclaim_handoff");
    assert!(
        !fs::read_dir(&checkpoint_dir).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("index.delta.")),
        "the full checkpoint retires the delta epoch"
    );
    let SharedWalStore {
        store, coordinator, ..
    } = shared;
    drop(store);
    drop(coordinator);

    for (dir, what) in [
        (delta_dir, "the delta-carried table"),
        (checkpoint_dir, "the checkpoint handoff"),
    ] {
        let wal_path = test_dir("delta_versions_reclaim_wal").join("shared.wal");
        fs::write(&wal_path, &wal).unwrap();
        let (journal, scan) = Journal::open_shared(&wal_path).unwrap();
        let recovered = Arc::new(JournalCoordinator::new(journal, &scan));
        let reopened = PackfileStorage::open(dir).unwrap();
        reopened
            .enable_shared_journal(Arc::clone(&recovered), ShardType::State)
            .unwrap();
        assert_eq!(
            recovered.collection_version(ShardType::State, &TEST_COLLECTION),
            deleted_version,
            "{what} restores the deleted collection's clock"
        );
        assert_eq!(
            reopened.durable_coverage(),
            coverage,
            "{what} covers exactly the claimed LSN"
        );
        assert_eq!(
            recovered.reclaimed_history_through(ShardType::State),
            coverage,
            "{what}: the mark matches the reclaimed coverage"
        );
    }
}

/// A shared segment may only be reclaimed up to the minimum durable
/// coverage across every pool that has frames in it.
#[test]
fn shared_reclaim_waits_for_every_pool_then_truncates() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let root = test_dir("shared_reclaim_root");
    let dir_a = test_dir("shared_reclaim_a");
    let dir_b = test_dir("shared_reclaim_b");
    let wal = root.join("wal.bin");

    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });

    let a = PackfileStorage::open(dir_a.clone()).unwrap();
    let b = PackfileStorage::open(dir_b.clone()).unwrap();
    a.enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    b.enable_shared_journal(Arc::clone(&coordinator), ShardType::EventDag)
        .unwrap();

    a.put(
        &TEST_COLLECTION,
        &distinct_id(0),
        &NodeData::new(bytes::Bytes::from_static(b"a")),
    )
    .unwrap();
    b.put(
        &OTHER_COLLECTION,
        &distinct_id(1),
        &NodeData::new(bytes::Bytes::from_static(b"b")),
    )
    .unwrap();

    // Only A checkpoints; B still has an un-covered frame in the segment,
    // so the shared prefix must not be reclaimed yet.
    a.sync_all().unwrap();
    assert_eq!(
        Journal::scan_read_only(&wal).unwrap().groups.len(),
        1,
        "shared reclaim must wait for every pool's coverage"
    );

    // B checkpoints too; now the covered prefix can be dropped.
    b.sync_all().unwrap();
    let scan = Journal::scan_read_only(&wal).unwrap();
    assert_eq!(scan.groups.len(), 0, "every pool covered: prefix reclaimed");
    assert!(
        scan.base_lsn > 1,
        "the segment base advanced past the reclaimed group"
    );
}

#[test]
fn multi_collection_snapshot_uses_retained_floor_for_idle_pool() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let root = test_dir("shared_idle_snapshot_root");
    let active_dir = test_dir("shared_idle_snapshot_active");
    let idle_dir = test_dir("shared_idle_snapshot_idle");
    let wal = root.join("wal.bin");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });

    let active = PackfileStorage::open(active_dir.clone()).unwrap();
    let idle = PackfileStorage::open(idle_dir.clone()).unwrap();
    active
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    idle.enable_shared_journal(coordinator, ShardType::EventDag)
        .unwrap();

    active
        .put(
            &TEST_COLLECTION,
            &distinct_id(0xA1),
            &NodeData::new(bytes::Bytes::from_static(b"active")),
        )
        .unwrap();
    active.sync_all().unwrap();

    let retained = Journal::scan_read_only(&wal).unwrap();
    assert!(
        retained.base_lsn > 1,
        "active pool should reclaim its group"
    );
    let (scans, cursor, lease) = idle
        .scan_collections_at_snapshot(&[TEST_COLLECTION])
        .unwrap();
    assert_eq!(cursor.lsn().saturating_add(1), retained.base_lsn);
    assert_eq!(
        scans
            .into_iter()
            .map(|(_, scan)| scan.map(Result::unwrap).count())
            .sum::<usize>(),
        0
    );
    drop(lease);

    drop(idle);
    drop(active);
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(active_dir);
    let _ = fs::remove_dir_all(idle_dir);
}

#[cfg(feature = "multi-reader")]
/// End-to-end: three interleaved pool groups, independent per-pool
/// checkpoints, shared reclaim, then a read-only reopen. The state reader's
/// index boundary is state's own watermark, so a base advanced by the
/// event-DAG pool must not be mistaken for a lost state frame.
#[test]
fn shared_interleaved_checkpoints_reclaim_then_read_only_reopen() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let root = test_dir("shared_e2e_root");
    let dir_state = test_dir("shared_e2e_state");
    let dir_event = test_dir("shared_e2e_event");
    let wal = root.join("wal.bin");

    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });

    let state = PackfileStorage::open(dir_state.clone()).unwrap();
    let event = PackfileStorage::open(dir_event.clone()).unwrap();
    state
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    event
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::EventDag)
        .unwrap();

    // Interleaved commits: each sync checkpoints only its own pool.
    state
        .put(
            &TEST_COLLECTION,
            &distinct_id(0),
            &NodeData::new(bytes::Bytes::from_static(b"state-1")),
        )
        .unwrap();
    state.sync_all().unwrap();
    event
        .put(
            &OTHER_COLLECTION,
            &distinct_id(1),
            &NodeData::new(bytes::Bytes::from_static(b"event-1")),
        )
        .unwrap();
    event.sync_all().unwrap();
    state
        .put(
            &TEST_COLLECTION,
            &distinct_id(2),
            &NodeData::new(bytes::Bytes::from_static(b"state-2")),
        )
        .unwrap();
    state.sync_all().unwrap();
    // Force a full rewrite so this test exercises reclaim deterministically
    // (an ordinary sync may append a delta instead).
    state.force_index_checkpoint().unwrap();

    // The two pools have distinct watermarks. Each pool's group is
    // reclaimed as soon as that pool has checkpointed it: state's later
    // group does not wait on event-DAG, whose frames never reached it.
    let state_lsn = coordinator.committed_lsn_for_pool(ShardType::State);
    let event_lsn = coordinator.committed_lsn_for_pool(ShardType::EventDag);
    assert!(state_lsn > event_lsn, "state committed a later group");
    let scan = Journal::scan_read_only(&wal).unwrap();
    assert!(
        scan.groups.is_empty(),
        "each pool's own group is reclaimed once that pool covers it"
    );
    assert_eq!(
        scan.base_lsn,
        state_lsn + 1,
        "an idle pool must not pin a later group its frames never reached"
    );

    drop(state);
    drop(event);

    // Read-only reopen of the state pool: its checkpoint covered exactly
    // its own watermark, so the reclaimed prefix is not a coverage gap and
    // the durable records remain readable.
    let reader = PackfileStorage::open_read_only(dir_state.clone()).unwrap();
    reader
        .enable_read_journal_shared(&wal, ShardType::State)
        .unwrap();
    let got = reader
        .get_read_committed(&TEST_COLLECTION, &[distinct_id(0), distinct_id(2)])
        .unwrap();
    assert_eq!(
        got[0].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"state-1"[..])
    );
    assert_eq!(
        got[1].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"state-2"[..])
    );
}

#[cfg(feature = "multi-reader")]
/// A shared reader whose own frame was committed by another pool's sync
/// (so its checkpoint has not advanced) must tolerate a base LSN gap opened
/// entirely by the other pools and read its own frame, instead of failing
/// closed on the reclaim.
#[test]
fn shared_read_committed_accepts_another_pools_reclaimed_prefix() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let root = test_dir("shared_gap_root");
    let dir_state = test_dir("shared_gap_state");
    let dir_event = test_dir("shared_gap_event");
    let wal = root.join("wal.bin");

    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let state = PackfileStorage::open(dir_state.clone()).unwrap();
    let event = PackfileStorage::open(dir_event.clone()).unwrap();
    state
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    event
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::EventDag)
        .unwrap();

    // State checkpoints one frame, then the reader opens bound to it.
    state
        .put(
            &TEST_COLLECTION,
            &distinct_id(0),
            &NodeData::new(bytes::Bytes::from_static(b"state-1")),
        )
        .unwrap();
    state.sync_all().unwrap();
    state.force_index_checkpoint().unwrap();
    let reader = PackfileStorage::open_read_only(dir_state.clone()).unwrap();
    reader
        .enable_read_journal_shared(&wal, ShardType::State)
        .unwrap();

    // Event-DAG reclaims its own later groups, advancing the segment base
    // well past the reader's coverage without ever moving state's.
    for id in 1..4u8 {
        event
            .put(
                &OTHER_COLLECTION,
                &distinct_id(id),
                &NodeData::new(bytes::Bytes::from_static(b"event")),
            )
            .unwrap();
        event.sync_all().unwrap();
        event.force_index_checkpoint().unwrap();
    }

    // State publishes a second frame; event's sync commits it, but state
    // never checkpoints, so state's durable coverage stays at the first
    // frame while the frame now sits above the advanced base.
    state
        .put(
            &TEST_COLLECTION,
            &distinct_id(9),
            &NodeData::new(bytes::Bytes::from_static(b"state-2")),
        )
        .unwrap();
    event.sync_all().unwrap();

    let got = reader
        .get_read_committed(&TEST_COLLECTION, &[distinct_id(9)])
        .expect("a base gap made of other pools' frames must not fail closed");
    assert_eq!(
        got[0].as_ref().map(|data| data.bytes.as_ref()),
        Some(&b"state-2"[..])
    );
    assert_eq!(
        reader
            .get_read_committed(&TEST_COLLECTION, &[distinct_id(0)])
            .unwrap()[0]
            .as_ref()
            .map(|data| data.bytes.as_ref()),
        Some(&b"state-1"[..]),
        "the reader's own checkpointed frame must remain readable"
    );
}

#[cfg(feature = "multi-reader")]
/// A read-only worker on a shared WAL must observe only its own pool's
/// tagged frames, not the other pools' interleaved in the same segment.
#[test]
fn shared_read_committed_filters_by_pool() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let root = test_dir("shared_read_committed_root");
    let wal = root.join("wal.bin");
    let (journal, scan) = Journal::open_shared(&wal).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    coordinator
        .publish_group_tagged(
            ShardType::State,
            &[JournalMutation::Put {
                collection_id: TEST_COLLECTION,
                node_id: distinct_id(0),
                payload: b"state".to_vec(),
            }],
        )
        .unwrap();
    coordinator
        .publish_group_tagged(
            ShardType::EventDag,
            &[JournalMutation::Put {
                collection_id: OTHER_COLLECTION,
                node_id: distinct_id(1),
                payload: b"event".to_vec(),
            }],
        )
        .unwrap();
    coordinator.sync().unwrap();
    drop(coordinator);

    // A read-only open needs at least one shard, so seed each reader's own
    // pool directory with a durable record in an unrelated collection.
    let seed_dir = |name: &str| {
        let dir = test_dir(name);
        {
            let seed = PackfileStorage::open(dir.clone()).unwrap();
            seed.put(
                &[0x77; 16],
                &distinct_id(9),
                &NodeData::new(bytes::Bytes::from_static(b"seed")),
            )
            .unwrap();
            seed.sync_all().unwrap();
        }
        dir
    };

    let state_reader = PackfileStorage::open_read_committed_shared(
        seed_dir("shared_read_committed_state"),
        &wal,
        ShardType::State,
    )
    .unwrap();
    assert!(
        state_reader
            .get_read_committed(&TEST_COLLECTION, &[distinct_id(0)])
            .unwrap()[0]
            .is_some(),
        "the state worker must see its own pool's frame"
    );
    assert!(
        state_reader
            .get_read_committed(&OTHER_COLLECTION, &[distinct_id(1)])
            .unwrap()[0]
            .is_none(),
        "the state worker must not see the event-DAG pool's frame"
    );

    let event_reader = PackfileStorage::open_read_committed_shared(
        seed_dir("shared_read_committed_event"),
        &wal,
        ShardType::EventDag,
    )
    .unwrap();
    assert!(event_reader
        .get_read_committed(&OTHER_COLLECTION, &[distinct_id(1)])
        .unwrap()[0]
        .is_some());
    assert!(event_reader
        .get_read_committed(&TEST_COLLECTION, &[distinct_id(0)])
        .unwrap()[0]
        .is_none());
}

/// The root shared-WAL lock is exclusive while held and reacquirable after
/// the holder drops it.
#[test]
fn shared_wal_lock_is_exclusive() {
    let root = test_dir("shared_wal_lock_exclusive");
    // A shared-WAL lock is gated on a shared-layout database descriptor.
    let _layout = crate::layout::DatabaseLayout::open(root.clone()).unwrap();
    let first = crate::journal::SharedWalLock::acquire(&root).unwrap();
    let second = crate::journal::SharedWalLock::acquire(&root);
    assert!(
        matches!(second, Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "a second writer must be refused while the root lock is held"
    );
    drop(first);
    assert!(
        crate::journal::SharedWalLock::acquire(&root).is_ok(),
        "a released root lock must be reacquirable"
    );
}

/// Child-process half of `shared_wal_lock_is_exclusive_across_processes`.
#[test]
fn shared_wal_lock_child_cannot_acquire_held_lock() {
    let Ok(root) = std::env::var("MTXDB_SHARED_WAL_LOCK_CHILD_ROOT") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let result = crate::journal::SharedWalLock::acquire(&root);
    match result {
        Err(error) => assert_eq!(
            error.kind(),
            std::io::ErrorKind::WouldBlock,
            "child must fail with WouldBlock while the parent owns the root lock"
        ),
        Ok(_lock) => panic!("child acquired the root lock while the parent owns it"),
    }
    std::fs::write(root.join("child-checked-lock"), b"blocked").unwrap();
}

/// The OS-level root lock excludes a second writer process, not just another
/// lock attempt in the same process.
#[test]
fn shared_wal_lock_is_exclusive_across_processes() {
    let root = test_dir("shared_wal_lock_process_exclusive");
    let _cleanup = RemoveDirOnDrop(root.clone());
    let _layout = crate::layout::DatabaseLayout::open(root.clone()).unwrap();
    let lock = crate::journal::SharedWalLock::acquire(&root).unwrap();
    let output = std::process::Command::new(crate::io::test_binary_path())
        .args([
            "--exact",
            "packfile::storage::tests::shared_wal_lock_child_cannot_acquire_held_lock",
            "--test-threads=1",
        ])
        .env("MTXDB_SHARED_WAL_LOCK_CHILD_ROOT", &root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child lock assertion failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read(root.join("child-checked-lock")).unwrap(),
        b"blocked",
        "the re-executed test must actually perform the lock assertion"
    );
    drop(lock);
}

#[test]
#[allow(clippy::too_many_lines)]
fn packfile_storage_create_or_upsert_established_validated_contract() {
    use crate::template::{
        derive_collection_id, CollectionMetadata, FrameIdPolicy, PayloadPolicy, RecordIdentityRule,
        MEMBER_NAMESPACE_INTL,
    };

    let dir = test_dir("create_or_upsert_contract");
    let store = PackfileStorage::open(dir.clone()).unwrap();

    let canonical_id = b"sys:packfile-upsert";
    let col_id = derive_collection_id(Some(MEMBER_NAMESPACE_INTL), canonical_id);

    let valid_meta = CollectionMetadata {
        member_namespace: Some(MEMBER_NAMESPACE_INTL),
        collection_canonical_id: canonical_id.to_vec(),
        record_id_rule: RecordIdentityRule {
            policy: FrameIdPolicy::Key,
            digest_algorithm: DigestAlgorithm::Blake3,
        },
        payload: PayloadPolicy::Source,
        extension: None,
        role: Some("system_auxiliary".to_owned()),
        schema: None,
    };

    let node_id = [0x55; 16];
    let data1 = NodeData::new(bytes::Bytes::from_static(b"val1"));

    // 1. Validation failure on absent collection leaves collection absent
    let err = store
        .create_or_upsert_established_validated(&col_id, &valid_meta, &node_id, &data1, &mut |_| {
            Err(StorageError::Internal("pre-check failed".into()))
        })
        .unwrap_err();
    assert!(matches!(err, StorageError::Internal(_)));
    assert!(!store.collection_exists(&col_id));
    assert!(store.get_collection_metadata(&col_id).unwrap().is_none());
    assert!(store.get(&col_id, &node_id).unwrap().is_none());

    // 2. Successful establishment commits metadata and record atomically
    store
        .create_or_upsert_established_validated(
            &col_id,
            &valid_meta,
            &node_id,
            &data1,
            &mut |existing| {
                assert!(existing.is_none());
                Ok(())
            },
        )
        .unwrap();
    assert!(store.collection_exists(&col_id));
    assert_eq!(
        store.get_collection_metadata(&col_id).unwrap().unwrap(),
        valid_meta
    );
    assert_eq!(
        store.get(&col_id, &node_id).unwrap().unwrap().bytes,
        b"val1"[..]
    );

    // 3. Idempotent retry: same key + same payload -> Ok(())
    let mut ran = false;
    store
        .create_or_upsert_established_validated(
            &col_id,
            &valid_meta,
            &node_id,
            &data1,
            &mut |existing| {
                ran = true;
                assert_eq!(existing.unwrap().bytes, b"val1"[..]);
                Ok(())
            },
        )
        .unwrap();
    assert!(ran);

    // 4. Same key replacement succeeds with new value
    let data2 = NodeData::new(bytes::Bytes::from_static(b"val2_updated"));
    store
        .create_or_upsert_established_validated(
            &col_id,
            &valid_meta,
            &node_id,
            &data2,
            &mut |existing| {
                assert_eq!(existing.unwrap().bytes, b"val1"[..]);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(
        store.get(&col_id, &node_id).unwrap().unwrap().bytes,
        b"val2_updated"[..]
    );

    // 5. Collision detected by validator aborts without mutating
    let data3 = NodeData::new(bytes::Bytes::from_static(b"val3_conflict"));
    let err = store
        .create_or_upsert_established_validated(
            &col_id,
            &valid_meta,
            &node_id,
            &data3,
            &mut |existing| {
                assert_eq!(existing.unwrap().bytes, b"val2_updated"[..]);
                Err(StorageError::Collision("logical key collision".into()))
            },
        )
        .unwrap_err();
    assert!(matches!(err, StorageError::Collision(_)));
    assert_eq!(
        store.get(&col_id, &node_id).unwrap().unwrap().bytes,
        b"val2_updated"[..]
    );

    // 6. Persistence across reopen. A reopen observes only published packs, so
    // the records must cross a durability barrier first.
    store.sync_all().unwrap();
    drop(store);
    let reopened = PackfileStorage::open(dir).unwrap();
    assert_eq!(
        reopened.get_collection_metadata(&col_id).unwrap().unwrap(),
        valid_meta
    );
    assert_eq!(
        reopened.get(&col_id, &node_id).unwrap().unwrap().bytes,
        b"val2_updated"[..]
    );

    // 7. Corrupted stored metadata detection: stored canonical id does not reproduce collection id
    let meta_colliding = CollectionMetadata {
        collection_canonical_id: b"sys:packfile-other".to_vec(),
        ..valid_meta.clone()
    };
    let target_col_id = derive_collection_id(
        meta_colliding.member_namespace,
        &meta_colliding.collection_canonical_id,
    );
    let sim_dir = test_dir("create_or_upsert_collision");
    let sim_store = PackfileStorage::open(sim_dir).unwrap();
    let seed = [(
        COLLECTION_METADATA_RECORD_ID,
        NodeData::new(valid_meta.encode().into()),
    )];
    {
        // The locked entry point requires the caller to hold the put mutex.
        let put_mutex = sim_store.put_mutex(&target_col_id);
        let _guard = put_mutex.lock();
        sim_store
            .put_many_internal_locked(&target_col_id, &seed, None)
            .unwrap();
    }

    let err = sim_store
        .create_or_upsert_established_validated(
            &target_col_id,
            &meta_colliding,
            &node_id,
            &data1,
            &mut |_| Ok(()),
        )
        .unwrap_err();
    assert!(matches!(err, StorageError::Internal(_)));

    // 8. Unknown member namespace rejected on establishment
    let meta_unknown = CollectionMetadata {
        member_namespace: Some(*b"EDGE"),
        ..valid_meta.clone()
    };
    let err_unknown = sim_store
        .create_or_upsert_established_validated(
            &target_col_id,
            &meta_unknown,
            &node_id,
            &data1,
            &mut |_| Ok(()),
        )
        .unwrap_err();
    assert!(matches!(err_unknown, StorageError::Internal(_)));
}

#[test]
fn packfile_storage_create_or_upsert_concurrent_writers() {
    use crate::template::{
        derive_collection_id, CollectionMetadata, FrameIdPolicy, PayloadPolicy, RecordIdentityRule,
        MEMBER_NAMESPACE_INTL,
    };

    let dir = test_dir("create_or_upsert_concurrency");
    let store = Arc::new(PackfileStorage::open(dir).unwrap());

    let canonical_id = b"sys:concurrent-upsert";
    let col_id = derive_collection_id(Some(MEMBER_NAMESPACE_INTL), canonical_id);

    let meta = CollectionMetadata {
        member_namespace: Some(MEMBER_NAMESPACE_INTL),
        collection_canonical_id: canonical_id.to_vec(),
        record_id_rule: RecordIdentityRule {
            policy: FrameIdPolicy::Key,
            digest_algorithm: DigestAlgorithm::Blake3,
        },
        payload: PayloadPolicy::Source,
        extension: None,
        role: Some("system_auxiliary".to_owned()),
        schema: None,
    };

    let node_id = [0x77; 16];
    let barrier = Arc::new(std::sync::Barrier::new(2));

    // Two threads race to write distinct keys sharing the same physical node_id
    let t1 = {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let meta = meta.clone();
        std::thread::spawn(move || {
            barrier.wait();
            let key_tag = b"key_alpha:";
            let data = NodeData::new(bytes::Bytes::from_static(b"key_alpha:payload_alpha"));
            store.create_or_upsert_established_validated(
                &col_id,
                &meta,
                &node_id,
                &data,
                &mut |existing| {
                    if let Some(existing) = existing {
                        if !existing.bytes.starts_with(key_tag) {
                            return Err(StorageError::Collision("key mismatch".into()));
                        }
                    }
                    Ok(())
                },
            )
        })
    };

    let t2 = {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let meta = meta.clone();
        std::thread::spawn(move || {
            barrier.wait();
            let key_tag = b"key_beta:";
            let data = NodeData::new(bytes::Bytes::from_static(b"key_beta:payload_beta"));
            store.create_or_upsert_established_validated(
                &col_id,
                &meta,
                &node_id,
                &data,
                &mut |existing| {
                    if let Some(existing) = existing {
                        if !existing.bytes.starts_with(key_tag) {
                            return Err(StorageError::Collision("key mismatch".into()));
                        }
                    }
                    Ok(())
                },
            )
        })
    };

    let res1 = t1.join().unwrap();
    let res2 = t2.join().unwrap();

    // Exactly one thread must win, and the other must get Collision
    let (winner, _loser) = match (res1, res2) {
        (Ok(()), Err(StorageError::Collision(_))) => ("alpha", "beta"),
        (Err(StorageError::Collision(_)), Ok(())) => ("beta", "alpha"),
        (r1, r2) => panic!("unexpected outcome: r1={r1:?}, r2={r2:?}"),
    };

    let final_data = store.get(&col_id, &node_id).unwrap().unwrap();
    if winner == "alpha" {
        assert!(final_data.bytes.starts_with(b"key_alpha:"));
    } else {
        assert!(final_data.bytes.starts_with(b"key_beta:"));
    }
}
/// With a journal a sync only has to fsync the WAL, so pack data would pile
/// up until the checkpoint. Once enough is unsynced a sync also fsyncs the
/// packs, in slices; the budget can be turned off.
#[test]
fn a_journal_sync_fsyncs_packs_once_a_budget_of_them_is_unsynced() {
    for (budget, expect_fsync) in [(0_u64, false), (1024, true)] {
        let dir = test_dir(&format!("pack_budget_{budget}"));
        let wal = dir.join("budget.wal");
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store.enable_journal(&wal).unwrap();
        let collection = [0x11u8; 16];
        // The first sync is the store's first checkpoint, which fsyncs every
        // pack whatever the budget; take it before measuring the delta path.
        store
            .put(
                &collection,
                &[0xFE; 16],
                &NodeData::new(bytes::Bytes::from_static(b"base")),
            )
            .unwrap();
        store.sync().unwrap();
        store.set_pack_fsync_budget(budget);
        for index in 0..64u8 {
            store
                .put(
                    &collection,
                    &[index; 16],
                    &NodeData::new(bytes::Bytes::from(vec![index; 200])),
                )
                .unwrap();
        }
        store.sync().unwrap();
        let timings = store.sync_timings().unwrap();
        assert_eq!(
            store.shards.unsynced_bytes() == 0,
            expect_fsync,
            "budget {budget}: packs synced or not"
        );
        assert_eq!(
            !timings.pack_fsync.is_zero(),
            expect_fsync,
            "budget {budget}"
        );
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }
}

/// A checkpoint records journal coverage, so it must leave every pack byte
/// durable, whatever the incremental budget did before it.
#[test]
fn a_checkpoint_leaves_no_pack_bytes_unsynced_whatever_the_budget() {
    for budget in [0_u64, 1 << 30] {
        let dir = test_dir(&format!("checkpoint_syncs_packs_{budget}"));
        let wal = dir.join("checkpoint.wal");
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store.enable_journal(&wal).unwrap();
        store.set_pack_fsync_budget(budget);
        let collection = [0x12u8; 16];
        for index in 0..32u8 {
            store
                .put(
                    &collection,
                    &[index; 16],
                    &NodeData::new(bytes::Bytes::from(vec![index; 300])),
                )
                .unwrap();
        }
        store.force_index_checkpoint().unwrap();
        assert_eq!(store.shards.unsynced_bytes(), 0, "budget {budget}");
        drop(store);
        let _ = fs::remove_dir_all(&dir);
    }
}
/// After the writer reclaims its journal on the strength of a delta coverage
/// batch (no new checkpoint), a reader that attaches sees every record that
/// is now only covered there: the reader loads the checkpoint, applies the
/// delta operations the coverage claim describes, and binds its coverage to
/// the claim, so nothing falls into the gap the reclaim left.
#[test]
fn a_reader_sees_records_covered_only_by_a_delta_coverage_batch() {
    let dir = test_dir("reader_delta_coverage");
    let wal = dir.join("wal.bin");
    let collection = [0x4Au8; 16];
    let key = |index: u8| [index; 16];

    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    // Force the coverage step on every sync.
    writer.journal().unwrap().set_reclaim_trigger_len(1);
    writer
        .put(
            &collection,
            &key(1),
            &NodeData::new(bytes::Bytes::from_static(b"one")),
        )
        .unwrap();
    writer.sync().unwrap();
    let checkpoint =
        crate::index::checkpoint::read_checkpoint(&PackfileStorage::index_checkpoint_path(&dir))
            .unwrap();

    for index in 2..=6u8 {
        writer
            .put(
                &collection,
                &key(index),
                &NodeData::new(bytes::Bytes::from(vec![index; 8])),
            )
            .unwrap();
        writer.sync().unwrap();
        let timings = writer.sync_timings().unwrap();
        assert!(
            timings.checkpoint.is_zero(),
            "sync {index} rewrote the checkpoint"
        );
        assert!(
            !timings.delta_log.is_zero(),
            "sync {index} wrote no coverage batch"
        );
    }
    assert!(
        writer.durable_coverage() > checkpoint.covered_lsn,
        "coverage must have advanced past the checkpoint's"
    );
    let base_lsn = Journal::scan_read_only(&wal).unwrap().base_lsn;
    assert!(
        base_lsn > checkpoint.covered_lsn.saturating_add(1),
        "the journal was reclaimed past the checkpoint's coverage"
    );

    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();
    reader.enable_read_journal(&wal).unwrap();
    let ids: Vec<NodeId> = (1..=6u8).map(key).collect();
    let values = reader.get_read_committed(&collection, &ids).unwrap();
    for (index, value) in values.iter().enumerate() {
        assert!(
            value.is_some(),
            "record {} is invisible to the reader",
            index + 1
        );
    }
    drop(writer);
    let _ = fs::remove_dir_all(&dir);
}
/// A reader that attached before the writer advanced coverage by delta
/// batch must reload correctly when the reclaim moves the journal past its
/// index: the reload applies the delta operations up to the last coverage
/// claim, records after it still come from the overlay, and a record the
/// writer overwrote in a covered batch is served at its newest value.
#[test]
fn a_reader_attached_earlier_reloads_through_the_delta_coverage_prefix() {
    let dir = test_dir("reader_delta_coverage_reload");
    let wal = dir.join("wal.bin");
    let collection = [0x4Cu8; 16];
    let key = |index: u8| [index; 16];
    let value = |bytes: &'static [u8]| NodeData::new(bytes::Bytes::from_static(bytes));

    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer.journal().unwrap().set_reclaim_trigger_len(1);
    writer.put(&collection, &key(1), &value(b"one")).unwrap();
    writer.sync().unwrap();

    // The reader attaches now: its index is the first checkpoint.
    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();
    reader.enable_read_journal(&wal).unwrap();
    assert_eq!(reader.read_covered_lsn.load(Ordering::Acquire), 1);

    // Coverage moves ahead by delta batches, overwriting key 1 on the way.
    writer.put(&collection, &key(2), &value(b"two")).unwrap();
    writer
        .put(&collection, &key(1), &value(b"one-rewritten"))
        .unwrap();
    writer.sync().unwrap();
    writer.put(&collection, &key(3), &value(b"three")).unwrap();
    writer.sync().unwrap();
    assert!(writer.sync_timings().unwrap().checkpoint.is_zero());
    // A record after the last coverage batch, journalled and synced only in
    // the WAL: no coverage step is possible without new uncovered frames, so
    // stop the writer from taking one for it.
    writer.journal().unwrap().set_reclaim_trigger_len(u64::MAX);
    writer.put(&collection, &key(4), &value(b"four")).unwrap();
    writer.sync().unwrap();
    assert!(writer.sync_timings().unwrap().delta_log.as_nanos() > 0);

    let ids: Vec<NodeId> = (1..=4u8).map(key).collect();
    let values = reader.get_read_committed(&collection, &ids).unwrap();
    let payloads: Vec<Option<&[u8]>> = values
        .iter()
        .map(|value| value.as_ref().map(|data| data.bytes.as_ref()))
        .collect();
    assert_eq!(
        payloads,
        vec![
            Some(&b"one-rewritten"[..]),
            Some(&b"two"[..]),
            Some(&b"three"[..]),
            Some(&b"four"[..]),
        ]
    );
    assert!(
        reader.stats().read_reloads >= 1,
        "the reclaim must have forced a reload"
    );
    assert!(
        reader.read_covered_lsn.load(Ordering::Acquire) > 1,
        "the reload must have bound coverage to the delta claim"
    );
    drop(writer);
    let _ = fs::remove_dir_all(&dir);
}
/// A reader attached before a burst that grows the collection's table
/// several times reloads through the delta coverage prefix: it replays the
/// redo records with the same rules as an open, growing its own copy of the
/// table, and finds every record. The burst reaches the log as redo records
/// only, no snapshot.
#[test]
fn a_reader_reloads_through_a_burst_that_grows_the_table() {
    let dir = test_dir("reader_reload_growth");
    let wal = dir.join("wal.bin");
    let collection = [0x4D; 16];
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer.journal().unwrap().set_reclaim_trigger_len(1);
    writer
        .put(
            &collection,
            &batch_node(u32::MAX),
            &NodeData::from_slice(b"seed"),
        )
        .unwrap();
    writer.sync().unwrap();
    let capacity_before = writer.generation(&collection).unwrap().index.capacity();

    // The reader attaches now: its index is the small first checkpoint.
    let reader = PackfileStorage::open_read_only(dir.clone()).unwrap();
    reader.enable_read_journal(&wal).unwrap();

    let entries: Vec<(NodeId, NodeData)> = (0..700u32)
        .map(|i| (batch_node(i), NodeData::from_slice(&i.to_le_bytes())))
        .collect();
    writer.put_many(&collection, &entries).unwrap();
    writer.sync().unwrap();
    assert!(
        writer.generation(&collection).unwrap().index.capacity() > capacity_before * 4,
        "the burst must grow the table more than once"
    );
    assert!(
        writer.sync_timings().unwrap().checkpoint.is_zero(),
        "the burst is a delta step, not a checkpoint"
    );
    assert_log_has_redo_and_no_snapshot(&writer, entries.len());

    // One more record that stays only in the WAL (no coverage step for it):
    // the reader then sees a journal that starts past its index and must
    // reload through the delta prefix, so the burst's records are served
    // from a replayed (grown) table, not by refreshing on a miss.
    writer.journal().unwrap().set_reclaim_trigger_len(u64::MAX);
    writer
        .put(
            &collection,
            &batch_node(9_999),
            &NodeData::from_slice(b"tail"),
        )
        .unwrap();
    writer.sync().unwrap();
    let seed = reader
        .get_read_committed(&collection, &[batch_node(u32::MAX)])
        .unwrap();
    assert_eq!(seed[0].as_ref().unwrap().bytes.as_ref(), b"seed");
    let ids: Vec<NodeId> = entries.iter().map(|(id, _)| *id).collect();
    let found = reader.get_read_committed(&collection, &ids).unwrap();
    for (index, ((_, expected), value)) in entries.iter().zip(found.iter()).enumerate() {
        let data = value
            .as_ref()
            .unwrap_or_else(|| panic!("record {index} of the burst is missing for the reader"));
        assert_eq!(data.bytes, expected.bytes);
    }
    let tail = reader
        .get_read_committed(&collection, &[batch_node(9_999)])
        .unwrap();
    assert_eq!(tail[0].as_ref().unwrap().bytes.as_ref(), b"tail");
    assert!(
        reader.stats().read_reloads >= 1,
        "the reclaim must have forced a reload"
    );
    assert_eq!(reader.stats().read_reload_failures, 0);
    assert_eq!(
        reader.stats().miss_refreshes,
        0,
        "every record came from the replayed table, none by refreshing on a miss"
    );
    drop(writer);
    let _ = fs::remove_dir_all(&dir);
}

/// A writer with a journal that syncs under the size trigger: every sync
/// past the first is a delta coverage step. Returns the store and the keys.
fn writer_with_coverage_steps(
    dir: &std::path::Path,
    wal: &std::path::Path,
    records: u8,
) -> PackfileStorage {
    let writer = PackfileStorage::open(dir.to_path_buf()).unwrap();
    writer.enable_journal(wal).unwrap();
    writer.journal().unwrap().set_reclaim_trigger_len(1);
    for index in 1..=records {
        writer
            .put(
                &[0x4Du8; 16],
                &[index; 16],
                &NodeData::new(bytes::Bytes::from(vec![index; 16])),
            )
            .unwrap();
        writer.sync().unwrap();
    }
    writer
}

/// Reopen a store with a journal and check every record is served.
fn reopen_and_read_all(
    dir: &std::path::Path,
    wal: &std::path::Path,
    records: u8,
) -> PackfileStorage {
    let reopened = PackfileStorage::open(dir.to_path_buf()).unwrap();
    reopened.enable_journal(wal).unwrap();
    reopened.replay_journal().unwrap();
    for index in 1..=records {
        let value = reopened.get(&[0x4Du8; 16], &[index; 16]).unwrap();
        assert_eq!(
            value.map(|data| data.bytes.to_vec()),
            Some(vec![index; 16]),
            "record {index} lost across the reopen"
        );
    }
    reopened
}

/// Crash after coverage steps and a reclaim that went past the checkpoint:
/// the reopened writer takes its coverage from the delta claim, replays only
/// what is uncovered, and loses nothing.
#[test]
fn a_writer_recovers_from_a_reclaim_licensed_by_a_delta_coverage_batch() {
    let dir = test_dir("recover_delta_coverage");
    let wal = dir.join("wal.bin");
    let writer = writer_with_coverage_steps(&dir, &wal, 6);
    let checkpoint_coverage =
        crate::index::checkpoint::read_checkpoint(&PackfileStorage::index_checkpoint_path(&dir))
            .unwrap()
            .covered_lsn;
    let claimed = writer.durable_coverage();
    assert!(
        claimed > checkpoint_coverage,
        "the delta path must have advanced coverage"
    );
    assert!(
        Journal::scan_read_only(&wal).unwrap().base_lsn > checkpoint_coverage.saturating_add(1),
        "the journal must have been reclaimed past the checkpoint"
    );
    drop(writer); // no clean shutdown work is relied on: everything below is on disk

    assert_eq!(
        PackfileStorage::read_journal_lsn(&dir),
        claimed,
        "the disk must say what the writer claimed"
    );
    let reopened = reopen_and_read_all(&dir, &wal, 6);
    assert_eq!(reopened.durable_coverage(), claimed);
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

/// A coverage batch that is torn, or whose bytes are damaged, claims
/// nothing. The journal was reclaimed on the strength of it and cannot help,
/// but the packs it described are durable, so the reopen rebuilds the index
/// from them and every record is still there.
#[test]
fn a_torn_or_damaged_coverage_batch_loses_no_records() {
    let dir = test_dir("torn_delta_coverage");
    let wal = dir.join("wal.bin");
    let writer = writer_with_coverage_steps(&dir, &wal, 6);
    let checkpoint =
        crate::index::checkpoint::read_checkpoint(&PackfileStorage::index_checkpoint_path(&dir))
            .unwrap();
    drop(writer);
    let delta_path = PackfileStorage::delta_path(&dir, checkpoint.fingerprint);
    let intact = fs::read(&delta_path).unwrap();
    assert!(
        delta::read_delta_log(&delta_path)
            .unwrap()
            .coverage
            .is_some(),
        "the log must carry a coverage claim to lose"
    );

    // Cut the log inside its last batch, and separately flip a bit in it.
    let cut = intact.len() - 3;
    let mut damaged = intact.clone();
    let last = damaged.len() - 20;
    damaged[last] ^= 0x40;
    for (label, bytes) in [("torn", intact[..cut].to_vec()), ("bit flip", damaged)] {
        fs::write(&delta_path, &bytes).unwrap();
        let claimed = PackfileStorage::read_journal_lsn(&dir);
        let last_claim = delta::read_delta_log(&delta_path)
            .and_then(|log| log.coverage)
            .unwrap_or(0);
        assert!(
            claimed == checkpoint.covered_lsn.max(last_claim),
            "{label}: coverage must come only from what still validates"
        );
        let reopened = reopen_and_read_all(&dir, &wal, 6);
        drop(reopened);
        // A reopen must not have kept the damaged log going.
        fs::write(&delta_path, &intact).unwrap();
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Without a coverage step (the journal is not over its trigger) nothing is
/// claimed beyond the checkpoint, the journal keeps its groups, and a crash
/// replays them: the behaviour before coverage batches existed.
#[test]
fn a_sync_under_the_trigger_claims_no_coverage() {
    let dir = test_dir("no_coverage_under_trigger");
    let wal = dir.join("wal.bin");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &[0x4Du8; 16],
            &[1; 16],
            &NodeData::new(bytes::Bytes::from(vec![1; 16])),
        )
        .unwrap();
    writer.sync().unwrap();
    let after_checkpoint = writer.durable_coverage();
    for index in 2..=4u8 {
        writer
            .put(
                &[0x4Du8; 16],
                &[index; 16],
                &NodeData::new(bytes::Bytes::from(vec![index; 16])),
            )
            .unwrap();
        writer.sync().unwrap();
        let timings = writer.sync_timings().unwrap();
        assert!(timings.checkpoint.is_zero());
        assert!(!timings.delta_log.is_zero(), "an ordinary delta batch");
    }
    assert_eq!(writer.durable_coverage(), after_checkpoint);
    let groups = Journal::scan_read_only(&wal).unwrap().groups.len();
    assert!(
        groups >= 3,
        "the journal keeps the uncovered groups ({groups})"
    );
    drop(writer);
    drop(reopen_and_read_all(&dir, &wal, 4));
    let _ = fs::remove_dir_all(&dir);
}

/// The one-pass durable state gives what the two separate readers gave: the
/// coverage `read_journal_lsn` reports and the fingerprint
/// `read_durable_fingerprint` reports, with and without a coverage claim in
/// the delta log.
#[test]
fn the_one_pass_durable_state_matches_the_separate_readers() {
    let dir = test_dir("one_pass_durable_state");
    let wal = dir.join("wal.bin");
    let writer = writer_with_coverage_steps(&dir, &wal, 5);
    drop(writer);
    let state = PackfileStorage::durable_index_state(&dir);
    let fingerprint = crate::index::checkpoint::read_durable_fingerprint(&dir)
        .unwrap()
        .expect("a durable fingerprint")
        .fingerprint;
    assert_eq!(state.fingerprint, fingerprint);
    assert!(state.covered_lsn > 0, "the log must carry a claim");
    assert_eq!(
        PackfileStorage::read_journal_lsn(&dir),
        state
            .covered_lsn
            .max(PackfileStorage::journal_lsn_with(&dir, 0)),
    );
    // No log for the checkpoint: the fingerprint is the checkpoint's own.
    let checkpoint =
        crate::index::checkpoint::read_checkpoint(&PackfileStorage::index_checkpoint_path(&dir))
            .unwrap();
    fs::remove_file(PackfileStorage::delta_path(&dir, checkpoint.fingerprint)).unwrap();
    let bare = PackfileStorage::durable_index_state(&dir);
    assert_eq!(bare.fingerprint, checkpoint.fingerprint);
    assert_eq!(bare.covered_lsn, checkpoint.covered_lsn);
    let _ = fs::remove_dir_all(&dir);
}

/// The one-pass state also matches the separate readers when the log names
/// another checkpoint, and when its tail is torn.
#[test]
fn the_one_pass_durable_state_matches_for_a_foreign_or_torn_log() {
    let dir = test_dir("one_pass_foreign_torn");
    let wal = dir.join("wal.bin");
    let writer = writer_with_coverage_steps(&dir, &wal, 5);
    drop(writer);
    let checkpoint =
        crate::index::checkpoint::read_checkpoint(&PackfileStorage::index_checkpoint_path(&dir))
            .unwrap();
    let log_path = PackfileStorage::delta_path(&dir, checkpoint.fingerprint);
    let intact = fs::read(&log_path).unwrap();

    // Torn: cut inside the last batch. The fingerprint is whatever the last
    // intact batch ended at, exactly as `read_durable_fingerprint` says.
    fs::write(&log_path, &intact[..intact.len() - 3]).unwrap();
    let torn = PackfileStorage::durable_index_state(&dir);
    let reference = crate::index::checkpoint::read_durable_fingerprint(&dir)
        .unwrap()
        .expect("a fingerprint");
    assert!(reference.torn_tail);
    assert_eq!(torn.fingerprint, reference.fingerprint);
    let tail = delta::read_delta_tail_fingerprint(&log_path)
        .unwrap()
        .unwrap();
    assert_eq!(
        torn.covered_lsn,
        checkpoint.covered_lsn.max(tail.coverage.unwrap_or(0))
    );

    // Foreign: a log that continues a different checkpoint is inert.
    fs::remove_file(&log_path).unwrap();
    delta::append_batch_with_durability(
        &log_path,
        true,
        checkpoint.fingerprint ^ 1,
        &[
            delta::DeltaOperation::Versions {
                covered_lsn: u64::MAX,
                entries: Vec::new(),
            },
            delta::DeltaOperation::Coverage {
                covered_lsn: u64::MAX,
            },
        ],
        0x99,
        false,
    )
    .unwrap();
    let foreign = PackfileStorage::durable_index_state(&dir);
    assert_eq!(foreign.fingerprint, checkpoint.fingerprint);
    assert_eq!(foreign.covered_lsn, checkpoint.covered_lsn);
    let _ = fs::remove_dir_all(&dir);
}

/// The redo ordering key survives a checkpoint and a reopen: the counter
/// resumes at the base sequence the checkpoint recorded.
#[test]
fn the_delta_sequence_resumes_from_the_checkpoints_base_after_a_reopen() {
    let dir = test_dir("delta_seq_reopen");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(&[0xD7; 16], &batch_node(1), &NodeData::from_slice(b"one"))
        .unwrap();
    store.delta_state.lock().delta_seq_high = 17;
    store.sync_all().unwrap();
    drop(store);
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(reopened.delta_state.lock().delta_seq_high, 17);
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// Puts after a checkpoint are recorded as logical redo records with
/// increasing sequence numbers, and a reopen replays them in order: an
/// overwrite of an identity converges to its last locator, and the counter
/// resumes above the last sequence in the log.
#[test]
fn logical_redo_replays_in_order_and_the_counter_resumes_above_the_log() {
    let dir = test_dir("logical_redo_order");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0xD8; 16];
    store
        .put(&collection, &batch_node(1), &NodeData::from_slice(b"first"))
        .unwrap();
    store.sync_all().unwrap();
    store
        .put(
            &collection,
            &batch_node(1),
            &NodeData::from_slice(b"second"),
        )
        .unwrap();
    store
        .put(&collection, &batch_node(2), &NodeData::from_slice(b"other"))
        .unwrap();
    let seqs: Vec<u64> = match &store.delta_state.lock().pending[&collection] {
        PendingDelta::Redo(records) => records.iter().map(|record| record.delta_seq).collect(),
        _ => panic!("puts after a checkpoint are recorded as redo records"),
    };
    assert_eq!(seqs.len(), 2);
    assert!(seqs[0] < seqs[1], "sequence order is append order");
    store.sync_all().unwrap();
    drop(store);

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        reopened.open_timings().unwrap().path,
        OpenPath::Checkpoint,
        "open timings: {:?}",
        reopened.open_timings()
    );
    assert_eq!(
        reopened
            .get(&collection, &batch_node(1))
            .unwrap()
            .unwrap()
            .bytes,
        bytes::Bytes::from_static(b"second"),
        "the overwrite converges to its last locator"
    );
    assert!(reopened.get(&collection, &batch_node(2)).unwrap().is_some());
    assert!(reopened.delta_state.lock().delta_seq_high >= seqs[1]);
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// A redo log that names an unknown pack, a locator outside its pack, or a
/// sequence that does not increase is rejected, and the open falls back to a
/// rescan that still finds every record. The unmodified log is trusted.
#[test]
fn a_bad_redo_log_is_rejected_and_the_open_rescans() {
    fn open_after(mutate: impl Fn(&mut RedoRecord)) -> (OpenPath, Option<CheckpointReject>, usize) {
        let dir = test_dir("bad_redo_log");
        let collection = [0xD9; 16];
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store
            .put(&collection, &batch_node(0), &NodeData::from_slice(b"base"))
            .unwrap();
        store.sync_all().unwrap();
        for id in 1..=5 {
            store
                .put(&collection, &batch_node(id), &NodeData::from_slice(b"redo"))
                .unwrap();
        }
        store.sync_all().unwrap();
        let base = store.delta_state.lock().base_fingerprint.unwrap();
        drop(store);

        let path = PackfileStorage::delta_path(&dir, base);
        let log = delta::read_delta_log(&path).unwrap();
        let mut operations = log.operations;
        let mut mutated = 0;
        for operation in &mut operations {
            if let DeltaOperation::Redo(record) = operation {
                mutate(record);
                mutated += 1;
            }
        }
        assert!(mutated > 0, "the log must hold redo records");
        fs::remove_file(&path).unwrap();
        delta::append_batch_with_durability(
            &path,
            true,
            log.base_fingerprint,
            &operations,
            log.tail_fingerprint,
            false,
        )
        .unwrap();

        let reopened = PackfileStorage::open(dir.clone()).unwrap();
        let timings = reopened.open_timings().unwrap();
        let path_taken = timings.path;
        let reject = timings.checkpoint_reject;
        let found = (0..=5)
            .filter(|id| {
                reopened
                    .get(&collection, &batch_node(*id))
                    .unwrap()
                    .is_some()
            })
            .count();
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
        (path_taken, reject, found)
    }

    assert_eq!(
        open_after(|_| {}),
        (OpenPath::Checkpoint, None, 6),
        "control"
    );
    let unknown_pack = |record: &mut RedoRecord| {
        if let RedoOp::Set { pack_id, .. } = &mut record.op {
            *pack_id = PackId([0xEE; crate::packfile::PACK_ID_LEN]);
        }
    };
    let out_of_extent = |record: &mut RedoRecord| {
        if let RedoOp::Set { offset, .. } = &mut record.op {
            *offset = BucketIndex::MAX_RECORD_OFFSET;
        }
    };
    let flat_sequence = |record: &mut RedoRecord| record.delta_seq = 0;
    assert_eq!(
        open_after(unknown_pack),
        (
            OpenPath::FullScan,
            Some(CheckpointReject::DeltaGenerationMismatch),
            6
        )
    );
    assert_eq!(
        open_after(out_of_extent),
        (
            OpenPath::FullScan,
            Some(CheckpointReject::DeltaGenerationMismatch),
            6
        )
    );
    assert_eq!(
        open_after(flat_sequence),
        (
            OpenPath::FullScan,
            Some(CheckpointReject::DeltaOperationInvalid),
            6
        )
    );
}

/// A delta log holding an incremental frame stamped with a generation the
/// collection does not have is stale: it is rejected by name and the open
/// rescans without losing a record. Frames for a collection that was deleted
/// in the same log are skipped rather than rejected.
#[test]
fn a_stale_incremental_frame_is_rejected_and_the_open_rescans() {
    let dir = test_dir("stale_incremental_frame");
    let collection = [0xDA; 16];
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(&collection, &batch_node(0), &NodeData::from_slice(b"base"))
        .unwrap();
    store.sync_all().unwrap();
    for id in 1..=3 {
        store
            .put(&collection, &batch_node(id), &NodeData::from_slice(b"redo"))
            .unwrap();
    }
    store.sync_all().unwrap();
    let base = store.delta_state.lock().base_fingerprint.unwrap();
    drop(store);

    let path = PackfileStorage::delta_path(&dir, base);
    let log = delta::read_delta_log(&path).unwrap();
    let mut operations = log.operations;
    operations.push(DeltaOperation::Incremental(
        crate::index::format::DeltaFrame {
            collection_id: collection,
            bucket: 0,
            generation: u64::MAX,
            slot: 1,
        },
    ));
    fs::remove_file(&path).unwrap();
    delta::append_batch_with_durability(
        &path,
        true,
        log.base_fingerprint,
        &operations,
        log.tail_fingerprint,
        false,
    )
    .unwrap();

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    let timings = reopened.open_timings().unwrap();
    assert_eq!(timings.path, OpenPath::FullScan);
    assert_eq!(
        timings.checkpoint_reject,
        Some(CheckpointReject::DeltaGenerationMismatch)
    );
    for id in 0..=3 {
        assert!(
            reopened
                .get(&collection, &batch_node(id))
                .unwrap()
                .is_some(),
            "record {id} survives the rescan"
        );
    }
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// A checkpoint whose bridging delta log has vanished — the state a store is
/// left in when the background checkpoint worker fails to append the log, or
/// its append is interrupted — is rejected by name (`DeltaLogMissing`) and the
/// open falls back to a rescan that still finds every record. This is the gate
/// a reopen reports through `OpenTimings` after such a failure.
#[test]
fn a_missing_delta_log_is_named_on_the_full_scan_fallback() {
    let dir = test_dir("missing_delta_log");
    let collection = [0xDC; 16];
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(&collection, &batch_node(0), &NodeData::from_slice(b"base"))
        .unwrap();
    store.sync_all().unwrap();
    for id in 1..=5 {
        store
            .put(&collection, &batch_node(id), &NodeData::from_slice(b"redo"))
            .unwrap();
    }
    store.sync_all().unwrap();
    let base = store.delta_state.lock().base_fingerprint.unwrap();
    drop(store);

    fs::remove_file(PackfileStorage::delta_path(&dir, base)).unwrap();

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    let timings = reopened.open_timings().unwrap();
    assert_eq!(timings.path, OpenPath::FullScan);
    assert_eq!(
        timings.checkpoint_reject,
        Some(CheckpointReject::DeltaLogMissing)
    );
    for id in 0..=5 {
        assert!(reopened
            .get(&collection, &batch_node(id))
            .unwrap()
            .is_some());
    }
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// A store directory with no checkpoint at all is rejected by name
/// (`MissingOrMalformed`) and the open rescans.
#[test]
fn a_missing_checkpoint_is_named_on_the_full_scan_fallback() {
    let dir = test_dir("missing_checkpoint");
    let collection = [0xDD; 16];
    let store = PackfileStorage::open(dir.clone()).unwrap();
    for id in 0..=5 {
        store
            .put(&collection, &batch_node(id), &NodeData::from_slice(b"base"))
            .unwrap();
    }
    store.sync_all().unwrap();
    drop(store);

    fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    let timings = reopened.open_timings().unwrap();
    assert_eq!(timings.path, OpenPath::FullScan);
    assert_eq!(
        timings.checkpoint_reject,
        Some(CheckpointReject::MissingOrMalformed)
    );
    for id in 0..=5 {
        assert!(reopened
            .get(&collection, &batch_node(id))
            .unwrap()
            .is_some());
    }
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// Differential: a collection driven through many batches, overwrites and
/// several capacity growths after its checkpoint, synced only as deltas, must
/// reopen to exactly what the live session held: every identity at its last
/// value and the same number of entries. Growth is logical, so the log holds
/// redo records only. Repeated across two reopens so a log continues a log.
#[test]
fn logical_replay_across_growth_matches_the_live_index() {
    let dir = test_dir("logical_replay_differential");
    let collection = [0xDA; 16];
    let mut expected: HashMap<NodeId, Vec<u8>> = HashMap::new();
    let mut next = 0u32;
    let mut round_value = 0u8;
    let mut drive = |store: &PackfileStorage, expected: &mut HashMap<NodeId, Vec<u8>>| {
        round_value = round_value.wrapping_add(1);
        let mut batch = Vec::new();
        // New identities (enough over the rounds to cross several growths).
        for _ in 0..400 {
            batch.push((batch_node(next), vec![round_value; 8]));
            next += 1;
        }
        // Overwrites of earlier identities with a new value.
        for old in (0..next.saturating_sub(400)).step_by(37) {
            batch.push((batch_node(old), vec![round_value; 8]));
        }
        let entries: Vec<(NodeId, NodeData)> = batch
            .iter()
            .map(|(id, value)| (*id, NodeData::from_slice(value)))
            .collect();
        store.put_many(&collection, &entries).unwrap();
        for (id, value) in batch {
            expected.insert(id, value);
        }
        // A few single puts too (the other recording path).
        for _ in 0..5 {
            store
                .put(
                    &collection,
                    &batch_node(next),
                    &NodeData::from_slice(&[round_value; 8]),
                )
                .unwrap();
            expected.insert(batch_node(next), vec![round_value; 8]);
            next += 1;
        }
        store.sync_all().unwrap();
    };
    let verify = |store: &PackfileStorage, expected: &HashMap<NodeId, Vec<u8>>| {
        for (id, value) in expected {
            assert_eq!(
                store.get(&collection, id).unwrap().unwrap().bytes.as_ref(),
                value.as_slice(),
                "a record diverged from the live session"
            );
        }
        assert_eq!(
            store.generation(&collection).unwrap().index.len(),
            expected.len(),
            "the index holds a different number of entries"
        );
    };

    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &collection,
            &batch_node(u32::MAX),
            &NodeData::from_slice(b"seed"),
        )
        .unwrap();
    expected.insert(batch_node(u32::MAX), b"seed".to_vec());
    store.sync_all().unwrap(); // the checkpoint every later batch continues
    let grows_before = store.stats().index_grow_count;
    for _ in 0..8 {
        drive(&store, &mut expected);
    }
    assert!(
        store.stats().index_grow_count > grows_before,
        "the workload must cross capacity growths after the checkpoint"
    );
    drop(store);

    // Reopen 1: replays a log of redo records, then keeps appending to it.
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(reopened.open_timings().unwrap().path, OpenPath::Checkpoint);
    verify(&reopened, &expected);
    assert_log_has_redo_and_no_snapshot(&reopened, 1);
    for _ in 0..4 {
        drive(&reopened, &mut expected);
    }
    drop(reopened);

    // Reopen 2: a log that continued a replayed log.
    let again = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(again.open_timings().unwrap().path, OpenPath::Checkpoint);
    verify(&again, &expected);
    drop(again);
    fs::remove_dir_all(dir).unwrap();
}

/// Applying redo sets is idempotent and order-convergent: replaying the whole
/// sequence twice, or over an image that already holds a prefix of it, gives
/// the same identities and locators as applying it once, with the last write
/// of an identity winning.
#[test]
fn applying_redo_sets_is_idempotent_and_order_convergent() {
    let config = crate::index::IndexConfig {
        seed: 0x1D3A,
        ..crate::index::IndexConfig::default()
    };
    let pack_lookup: HashMap<PackId, (u16, u64)> =
        HashMap::from([(PackId([7; crate::packfile::PACK_ID_LEN]), (2, 1 << 20))]);
    let hash = |seq: u32| {
        let mut hash = [0u8; 16];
        hash[..4].copy_from_slice(&seq.to_le_bytes());
        hash[4..8].copy_from_slice(&seq.wrapping_mul(0x9E37_79B1).to_le_bytes());
        hash[8..12].copy_from_slice(&seq.wrapping_mul(0x85EB_CA6B).to_le_bytes());
        hash[12..].copy_from_slice(&seq.wrapping_mul(0xC2B2_AE35).to_le_bytes());
        hash
    };
    // 300 distinct identities, then overwrites of every third to new locators.
    let mut records = Vec::new();
    let mut seq = 0u64;
    for id in 0..300u32 {
        seq += 1;
        records.push(RedoRecord {
            collection_id: [1; 16],
            op: RedoOp::Set {
                full_hash: hash(id),
                pack_id: PackId([7; crate::packfile::PACK_ID_LEN]),
                offset: 1_000 + u64::from(id) * 64,
                record_len: 61,
                removed: false,
            },
            delta_seq: seq,
            base_generation: 1,
        });
    }
    for id in (0..300u32).step_by(3) {
        seq += 1;
        records.push(RedoRecord {
            collection_id: [1; 16],
            op: RedoOp::Set {
                full_hash: hash(id),
                pack_id: PackId([7; crate::packfile::PACK_ID_LEN]),
                offset: 500_000 + u64::from(id) * 64,
                record_len: 61,
                removed: false,
            },
            delta_seq: seq,
            base_generation: 1,
        });
    }
    let fresh = || BucketIndex::with_config(16, config);
    let identities: HashMap<(u16, u64), [u8; 16]> = records
        .iter()
        .filter_map(|record| match record.op {
            RedoOp::Set {
                full_hash, offset, ..
            } => Some(((2, offset), full_hash)),
            RedoOp::CollectionTombstone => None,
        })
        .collect();
    let identity_at = |slot, offset| identities.get(&(slot, offset)).map(|hash| ([1; 16], *hash));
    let once =
        PackfileStorage::apply_redo_sets(&[1; 16], fresh(), &records, &pack_lookup, identity_at)
            .unwrap();
    let twice = PackfileStorage::apply_redo_sets(
        &[1; 16],
        once.clone(),
        &records,
        &pack_lookup,
        identity_at,
    )
    .unwrap();
    let over_prefix = {
        let prefix = PackfileStorage::apply_redo_sets(
            &[1; 16],
            fresh(),
            &records[..350],
            &pack_lookup,
            identity_at,
        )
        .unwrap();
        PackfileStorage::apply_redo_sets(&[1; 16], prefix, &records, &pack_lookup, identity_at)
            .unwrap()
    };
    assert_eq!(once.len(), 300, "300 distinct identities");
    for candidate in [&twice, &over_prefix] {
        assert_eq!(candidate.len(), once.len());
        assert_eq!(candidate.slot_counts(), once.slot_counts());
    }
    for id in 0..300u32 {
        let expected_offset = if id % 3 == 0 {
            500_000 + u64::from(id) * 64
        } else {
            1_000 + u64::from(id) * 64
        };
        for index in [&once, &twice, &over_prefix] {
            assert_eq!(
                index.lookup(&hash(id)),
                Some((2, expected_offset)),
                "identity {id}: the last write wins"
            );
        }
    }
}

/// A replayed record whose locator is wrong but in bounds (it points at
/// another valid record of the same pack) would install and then read as a
/// missing key. Replay verifies each locator's frame, so the log is rejected
/// and the open rescans, finding every record.
#[test]
fn a_wrong_but_in_bounds_locator_rejects_the_log_and_the_open_rescans() {
    let dir = test_dir("wrong_locator");
    let collection = [0xDB; 16];
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(&collection, &batch_node(0), &NodeData::from_slice(b"base"))
        .unwrap();
    store.sync_all().unwrap();
    for id in 1..=5 {
        store
            .put(&collection, &batch_node(id), &NodeData::from_slice(&[7; 8]))
            .unwrap();
    }
    store.sync_all().unwrap();
    let base = store.delta_state.lock().base_fingerprint.unwrap();
    drop(store);
    let path = PackfileStorage::delta_path(&dir, base);
    let log = delta::read_delta_log(&path).unwrap();
    let mut operations = log.operations;
    let (donor_offset, donor_len) = operations
        .iter()
        .find_map(|operation| match operation {
            DeltaOperation::Redo(RedoRecord {
                op: RedoOp::Set {
                    offset, record_len, ..
                },
                ..
            }) => Some((*offset, *record_len)),
            _ => None,
        })
        .unwrap();
    // Point the last record (id 5) at the first record's frame.
    if let Some(DeltaOperation::Redo(record)) = operations
        .iter_mut()
        .rfind(|operation| matches!(operation, DeltaOperation::Redo(_)))
    {
        if let RedoOp::Set {
            offset, record_len, ..
        } = &mut record.op
        {
            *offset = donor_offset;
            *record_len = donor_len;
        }
    }
    fs::remove_file(&path).unwrap();
    delta::append_batch_with_durability(
        &path,
        true,
        log.base_fingerprint,
        &operations,
        log.tail_fingerprint,
        false,
    )
    .unwrap();
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        reopened.open_timings().unwrap().path,
        OpenPath::FullScan,
        "the wrong locator must be caught at open, not at the first read"
    );
    for id in 0..=5 {
        assert!(
            reopened
                .get(&collection, &batch_node(id))
                .unwrap()
                .is_some(),
            "record {id} must still be found after the rescan"
        );
    }
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// Counts and pack identity across several packs: with small packs, growth,
/// overwrites and new packs created after the checkpoint (which the redo log
/// names by pack id), a reopen holds exactly the live session's records and
/// per-collection entry counts, on the checkpoint path.
#[test]
fn logical_replay_across_several_packs_keeps_counts_and_records() {
    let dir = test_dir("logical_replay_packs");
    let collection = [0xDC; 16];
    let open = || PackfileStorage::open_with_max_shard_bytes(dir.clone(), 48 * 1024).unwrap();
    let store = open();
    store
        .put(
            &collection,
            &batch_node(u32::MAX),
            &NodeData::from_slice(b"seed"),
        )
        .unwrap();
    store.sync_all().unwrap();
    let mut expected: HashMap<NodeId, Vec<u8>> = HashMap::new();
    expected.insert(batch_node(u32::MAX), b"seed".to_vec());
    for round in 1..=6u8 {
        let entries: Vec<(NodeId, NodeData)> = (0..300u32)
            .map(|i| {
                let id = batch_node(u32::from(round) * 1000 + i);
                (id, NodeData::from_slice(&[round; 40]))
            })
            .chain((0..50u32).map(|i| (batch_node(i * 3), NodeData::from_slice(&[round; 40]))))
            .collect();
        for (id, data) in &entries {
            expected.insert(*id, data.bytes.to_vec());
        }
        store.put_many(&collection, &entries).unwrap();
        store.sync_all().unwrap();
    }
    let live_summary = store.collection_summaries();
    let live_packs = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "pack"))
        .count();
    assert!(
        live_packs > 2,
        "the workload must span several packs ({live_packs})"
    );
    drop(store);

    let reopened = open();
    assert_eq!(reopened.open_timings().unwrap().path, OpenPath::Checkpoint);
    assert_eq!(
        reopened
            .collection_summaries()
            .iter()
            .map(|summary| (summary.0, summary.1))
            .collect::<Vec<_>>(),
        live_summary
            .iter()
            .map(|summary| (summary.0, summary.1))
            .collect::<Vec<_>>(),
        "per-collection entry counts"
    );
    for (id, value) in &expected {
        assert_eq!(
            reopened
                .get(&collection, id)
                .unwrap()
                .unwrap()
                .bytes
                .as_ref(),
            value.as_slice()
        );
    }
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// The coverage step obeys the same rotation: with the log at the rotation
/// length, a sync over the trigger takes the checkpoint rather than a batch.
#[test]
fn a_coverage_step_is_replaced_by_a_checkpoint_at_the_rotation_length() {
    let dir = test_dir("coverage_rotation");
    let wal = dir.join("wal.bin");
    let writer = writer_with_coverage_steps(&dir, &wal, 3);
    assert!(!writer.sync_timings().unwrap().delta_log.is_zero());
    let at = writer.delta_log_rotate_bytes();
    writer.delta_state.lock().log_bytes = at;
    writer
        .put(
            &[0x4Du8; 16],
            &[9; 16],
            &NodeData::new(bytes::Bytes::from(vec![9; 16])),
        )
        .unwrap();
    writer.sync().unwrap();
    let timings = writer.sync_timings().unwrap();
    assert!(!timings.checkpoint.is_zero(), "a full checkpoint ran");
    assert!(timings.delta_log.is_zero(), "no batch was appended");
    drop(writer);
    let _ = fs::remove_dir_all(&dir);
}

/// The coverage step is only taken while every live pack is in the base
/// checkpoint's pack table, since a reader translates the delta operations'
/// slots through it. A pack created since forces a full checkpoint, which
/// records the new table and starts a new epoch.
#[test]
fn a_pack_missing_from_the_checkpoint_table_forces_a_full_checkpoint() {
    let dir = test_dir("coverage_pack_gate");
    let wal = dir.join("wal.bin");
    let writer = writer_with_coverage_steps(&dir, &wal, 3);
    // With the table intact the step is a delta batch.
    writer
        .put(
            &[0x4Du8; 16],
            &[9; 16],
            &NodeData::new(bytes::Bytes::from(vec![9; 16])),
        )
        .unwrap();
    writer.sync().unwrap();
    assert!(writer.sync_timings().unwrap().checkpoint.is_zero());
    assert!(writer.packs_match_checkpoint_table());
    writer.set_checkpoint_rewrite_budget(std::time::Duration::from_secs(3600), 0);
    // Forget the table, as if a pack had been created since the checkpoint.
    writer.delta_state.lock().base_pack_ids.clear();
    assert!(!writer.packs_match_checkpoint_table());
    writer
        .put(
            &[0x4Du8; 16],
            &[10; 16],
            &NodeData::new(bytes::Bytes::from(vec![10; 16])),
        )
        .unwrap();
    writer.sync().unwrap();
    let timings = writer.sync_timings().unwrap();
    assert!(
        !timings.checkpoint.is_zero(),
        "a full checkpoint re-bases the epoch"
    );
    assert!(
        writer.packs_match_checkpoint_table(),
        "and records the new table"
    );
    drop(writer);
    drop(reopen_and_read_all(&dir, &wal, 3));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_yields_each_live_key_once() {
    let dir = test_dir("scan_collection_basic");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0x5au8; 16];
    for value in 0..32u8 {
        store
            .put(
                &collection,
                &distinct_id(value),
                &NodeData::new(bytes::Bytes::from(vec![value])),
            )
            .unwrap();
    }
    store.sync().unwrap();

    let mut scanned: Vec<(NodeId, u8)> = store
        .scan_collection(&collection)
        .unwrap()
        .map(|entry| {
            let (id, data) = entry.unwrap();
            (id, data.bytes[0])
        })
        .collect();
    scanned.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!(scanned.len(), 32);
    for (position, (id, value)) in scanned.iter().enumerate() {
        let expected = u8::try_from(position).expect("32 records fit in u8");
        assert_eq!(*id, distinct_id(expected));
        assert_eq!(*value, expected);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_skips_superseded_versions() {
    let dir = test_dir("scan_collection_superseded");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0x6bu8; 16];
    let key = distinct_id(7);
    store
        .put(
            &collection,
            &key,
            &NodeData::new(bytes::Bytes::from_static(b"old")),
        )
        .unwrap();
    store.sync().unwrap();
    store
        .put(
            &collection,
            &key,
            &NodeData::new(bytes::Bytes::from_static(b"new")),
        )
        .unwrap();
    store.sync().unwrap();

    let scanned: Vec<(NodeId, bytes::Bytes)> = store
        .scan_collection(&collection)
        .unwrap()
        .map(|entry| {
            let (id, data) = entry.unwrap();
            (id, data.bytes)
        })
        .collect();
    assert_eq!(scanned.len(), 1, "each key is yielded once");
    assert_eq!(scanned[0].0, key);
    assert_eq!(scanned[0].1.as_ref(), b"new", "the live version wins");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_isolates_the_requested_collection() {
    let dir = test_dir("scan_collection_isolated");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let wanted = [0x81u8; 16];
    let other = [0x82u8; 16];
    store
        .put(
            &wanted,
            &distinct_id(1),
            &NodeData::new(bytes::Bytes::from_static(b"a")),
        )
        .unwrap();
    store
        .put(
            &other,
            &distinct_id(2),
            &NodeData::new(bytes::Bytes::from_static(b"b")),
        )
        .unwrap();
    store.sync().unwrap();

    let scanned: Vec<NodeId> = store
        .scan_collection(&wanted)
        .unwrap()
        .map(|entry| entry.unwrap().0)
        .collect();
    assert_eq!(scanned, vec![distinct_id(1)]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_is_empty_after_delete() {
    let dir = test_dir("scan_collection_deleted");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0x7cu8; 16];
    store
        .put(
            &collection,
            &distinct_id(1),
            &NodeData::new(bytes::Bytes::from_static(b"x")),
        )
        .unwrap();
    store.sync().unwrap();
    store.delete_collection(&collection).unwrap();
    store.sync().unwrap();

    assert_eq!(
        store.scan_collection(&collection).unwrap().count(),
        0,
        "a deleted collection scans empty"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_excludes_a_post_snapshot_append() {
    let dir = test_dir("scan_collection_boundary");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0x91u8; 16];
    let before = distinct_id(1);
    let after = distinct_id(2);
    store
        .put(
            &collection,
            &before,
            &NodeData::new(bytes::Bytes::from_static(b"before")),
        )
        .unwrap();
    store.sync().unwrap();

    // The boundary is fixed when `scan_collection` is called, so a record
    // appended and synced before the iterator is drained must not appear.
    let scan = store.scan_collection(&collection).unwrap();
    store
        .put(
            &collection,
            &after,
            &NodeData::new(bytes::Bytes::from_static(b"after")),
        )
        .unwrap();
    store.sync().unwrap();

    let scanned: Vec<NodeId> = scan.map(|entry| entry.unwrap().0).collect();
    assert_eq!(
        scanned,
        vec![before],
        "the post-boundary append is excluded"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_keeps_a_pre_snapshot_overwrite() {
    let dir = test_dir("scan_collection_overwrite_boundary");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0x94u8; 16];
    let key = distinct_id(1);
    store
        .put(
            &collection,
            &key,
            &NodeData::new(bytes::Bytes::from_static(b"before")),
        )
        .unwrap();
    store.sync().unwrap();

    // The index snapshot is captured while scan_collection holds the put
    // lock. An overwrite after it returns must not change the lazy result.
    let scan = store.scan_collection(&collection).unwrap();
    store
        .put(
            &collection,
            &key,
            &NodeData::new(bytes::Bytes::from_static(b"after")),
        )
        .unwrap();
    store.sync().unwrap();

    let scanned: Vec<(NodeId, bytes::Bytes)> = scan
        .map(|entry| {
            let (id, data) = entry.unwrap();
            (id, data.bytes)
        })
        .collect();
    assert_eq!(scanned.len(), 1);
    assert_eq!(scanned[0].0, key);
    assert_eq!(scanned[0].1.as_ref(), b"before");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_at_snapshot_replays_later_durable_groups() {
    let dir = test_dir("scan_collection_replay_boundary");
    let wal = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&wal).unwrap();
    let collection = [0x92u8; 16];
    let before = distinct_id(1);
    let after = distinct_id(2);

    store
        .put(
            &collection,
            &before,
            &NodeData::new(bytes::Bytes::from_static(b"before")),
        )
        .unwrap();
    let (scan, cursor, _lease) = store.scan_collection_at_snapshot(&collection).unwrap();

    store
        .put(
            &collection,
            &after,
            &NodeData::new(bytes::Bytes::from_static(b"after")),
        )
        .unwrap();
    let journal = store.journal().unwrap();
    journal.sync().unwrap();

    let scanned: Vec<NodeId> = scan.map(|entry| entry.unwrap().0).collect();
    assert_eq!(scanned, vec![before], "scan is fixed at its cursor");

    let changes = journal.changes_since(&cursor, 16).unwrap();
    let replayed: Vec<NodeId> = changes
        .groups
        .iter()
        .flat_map(|group| group.entries.iter())
        .filter_map(|entry| match &entry.mutation {
            JournalMutation::Put {
                collection_id,
                node_id,
                ..
            } if *collection_id == collection => Some(*node_id),
            _ => None,
        })
        .collect();
    assert_eq!(replayed, vec![after]);
    assert!(!changes.has_more);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn changes_since_includes_removals_and_pages_across_groups() {
    let dir = test_dir("changes_since_removal");
    let wal = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&wal).unwrap();

    let collection = [0x95u8; 16];
    let victim = distinct_id(0x51);
    let after = distinct_id(0x52);
    store
        .put(
            &collection,
            &victim,
            &NodeData::new(bytes::Bytes::from_static(b"to remove")),
        )
        .unwrap();
    let (_scan, cursor, _lease) = store.scan_collection_at_snapshot(&collection).unwrap();

    // Publish the removal as its own group, followed by a put group. This
    // checks that changes_since decodes kind 3 and advances over groups at
    // the normal page boundary.
    let removal = JournalMutation::RemoveRecord {
        collection_id: collection,
        node_id: victim,
    };
    let published = store
        .publish_mutation(|| removal.clone())
        .unwrap()
        .expect("journal is enabled");
    store
        .apply_transaction_mutation(&removal, published.last_lsn)
        .unwrap();
    store.note_published_materialized(Some(published));
    store
        .put(
            &collection,
            &after,
            &NodeData::new(bytes::Bytes::from_static(b"after removal")),
        )
        .unwrap();

    let journal = store.journal().unwrap();
    journal.sync().unwrap();

    let first = journal.changes_since(&cursor, 1).unwrap();
    assert_eq!(first.groups.len(), 1);
    assert!(first.has_more, "the following put group should remain");
    assert!(matches!(
        first.groups[0].entries[0].mutation,
        JournalMutation::RemoveRecord {
            collection_id,
            node_id,
        } if collection_id == collection && node_id == victim
    ));

    let second = journal.changes_since(&first.next_cursor, 1).unwrap();
    assert_eq!(second.groups.len(), 1);
    assert!(!second.has_more);
    assert!(matches!(
        &second.groups[0].entries[0].mutation,
        JournalMutation::Put {
            collection_id,
            node_id,
            payload,
        } if *collection_id == collection && *node_id == after && payload == b"after removal"
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_at_snapshot_requires_a_journal() {
    let dir = test_dir("scan_collection_replay_without_wal");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let Err(error) = store.scan_collection_at_snapshot(&[0x93u8; 16]) else {
        panic!("replayable scans require a journal");
    };
    assert!(error.is_unsupported(), "expected Unsupported, got {error}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collections_at_snapshot_binds_one_boundary() {
    let dir = test_dir("scan_collections_one_boundary");
    let wal = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&wal).unwrap();

    let collection_a = [0xa1u8; 16];
    let collection_b = [0xb2u8; 16];
    let a_before = distinct_id(0x11);
    let b_before = distinct_id(0x22);
    let a_after = distinct_id(0x33);
    let b_after = distinct_id(0x44);

    store
        .put(
            &collection_a,
            &a_before,
            &NodeData::new(bytes::Bytes::from_static(b"a-before")),
        )
        .unwrap();
    store
        .put(
            &collection_b,
            &b_before,
            &NodeData::new(bytes::Bytes::from_static(b"b-before")),
        )
        .unwrap();

    // Passed in reverse order: the result is ordered by collection id, and
    // each scan is paired with the collection it came from.
    let (scans, cursor, _lease) = store
        .scan_collections_at_snapshot(&[collection_b, collection_a])
        .unwrap();
    assert_eq!(scans.len(), 2);
    assert_eq!(scans[0].0, collection_a);
    assert_eq!(scans[1].0, collection_b);

    store
        .put(
            &collection_a,
            &a_after,
            &NodeData::new(bytes::Bytes::from_static(b"a-after")),
        )
        .unwrap();
    store
        .put(
            &collection_b,
            &b_after,
            &NodeData::new(bytes::Bytes::from_static(b"b-after")),
        )
        .unwrap();
    let journal = store.journal().unwrap();
    journal.sync().unwrap();

    let mut scans = scans.into_iter();
    let (_, scan_a) = scans.next().unwrap();
    let (_, scan_b) = scans.next().unwrap();
    let scanned_a: Vec<NodeId> = scan_a.map(|entry| entry.unwrap().0).collect();
    let scanned_b: Vec<NodeId> = scan_b.map(|entry| entry.unwrap().0).collect();
    assert_eq!(
        scanned_a,
        vec![a_before],
        "every scan is fixed at the one shared cursor"
    );
    assert_eq!(scanned_b, vec![b_before]);

    let changes = journal.changes_since(&cursor, 16).unwrap();
    let replayed: Vec<NodeId> = changes
        .groups
        .iter()
        .flat_map(|group| group.entries.iter())
        .filter_map(|entry| match &entry.mutation {
            JournalMutation::Put { node_id, .. } => Some(*node_id),
            JournalMutation::RemoveRecord { .. } | JournalMutation::DeleteCollection { .. } => None,
        })
        .collect();
    assert_eq!(replayed, vec![a_after, b_after]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collections_at_snapshot_deduplicates_collections() {
    let dir = test_dir("scan_collections_dedup");
    let wal = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&wal).unwrap();

    let collection = [0xc3u8; 16];
    let (scans, _cursor, _lease) = store
        .scan_collections_at_snapshot(&[collection, collection, collection])
        .unwrap();
    assert_eq!(scans.len(), 1, "duplicate ids collapse to one scan");
    assert_eq!(scans[0].0, collection);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collections_at_snapshot_requires_a_journal() {
    let dir = test_dir("scan_collections_without_wal");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let Err(error) = store.scan_collections_at_snapshot(&[[0x93u8; 16]]) else {
        panic!("replayable scans require a journal");
    };
    assert!(error.is_unsupported(), "expected Unsupported, got {error}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_at_snapshot_excludes_the_read_journal_overlay() {
    let dir = test_dir("scan_collection_replay_with_reader_overlay");
    let wal = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&wal).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0x96),
            &NodeData::new(bytes::Bytes::from_static(b"seed")),
        )
        .unwrap();
    store.sync().unwrap();

    // This is normally only installed on a read-only worker. The replayable
    // scan is pack-only, so an overlay mutation cannot be returned both here
    // and by changes_since.
    store.enable_read_journal(&wal).unwrap();
    let later = distinct_id(0x97);
    store
        .put(
            &TEST_COLLECTION,
            &later,
            &NodeData::new(bytes::Bytes::from_static(b"later")),
        )
        .unwrap();

    let (scan, cursor, _lease) = store.scan_collection_at_snapshot(&TEST_COLLECTION).unwrap();
    let scanned: Vec<NodeId> = scan.map(|entry| entry.unwrap().0).collect();
    assert_eq!(scanned, vec![distinct_id(0x96), later]);
    let changes = store.journal().unwrap().changes_since(&cursor, 8).unwrap();
    assert!(
        changes.groups.is_empty(),
        "scanned records are not replayed"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn replayable_scan_does_not_hold_transaction_lifecycle_lock_during_pack_walk() {
    use crate::layout::ShardType;
    use std::sync::mpsc;
    use std::sync::Arc;

    let dir = test_dir("scan_collection_lifecycle_window");
    let wal = dir.join("wal.bin");
    let store = Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    store.enable_journal(&wal).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0x98),
            &NodeData::new(bytes::Bytes::from_static(b"seed")),
        )
        .unwrap();

    let (parked_tx, parked_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = std::sync::Mutex::new(release_rx);
    *store.replay_snapshot_hook.lock() = Some(Arc::new(move || {
        parked_tx.send(()).ok();
        release_rx.lock().unwrap().recv().ok();
    }));

    let scan_store = Arc::clone(&store);
    let scanner = std::thread::spawn(move || {
        let (scan, cursor, lease) = scan_store
            .scan_collection_at_snapshot(&TEST_COLLECTION)
            .unwrap();
        (
            scan.map(|entry| entry.unwrap().0).collect::<Vec<_>>(),
            cursor,
            lease,
        )
    });
    parked_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("snapshot should reach WAL sync");

    let (activated_tx, activated_rx) = mpsc::channel();
    let activate_store = Arc::clone(&store);
    let post_boundary_id = distinct_id(0x99);
    let activator = std::thread::spawn(move || {
        if activate_store
            .activate_transaction_overlay(&wal, ShardType::State)
            .is_err()
        {
            activated_tx.send(false).unwrap();
            return;
        }
        activated_tx.send(true).unwrap();
        activate_store
            .put(
                &TEST_COLLECTION,
                &post_boundary_id,
                &NodeData::new(bytes::Bytes::from_static(b"after boundary")),
            )
            .unwrap();
        activate_store.deactivate_transaction_overlay();
    });
    let activated = activated_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or(false);

    release_tx.send(()).unwrap();
    let (scan_results, cursor, _lease) = scanner.join().unwrap();
    activator.join().unwrap();
    assert!(
        activated,
        "transaction activation must not wait for the pack walk"
    );
    assert_eq!(scan_results, vec![distinct_id(0x98)]);
    let journal = store.journal().unwrap();
    journal.sync().unwrap();
    let replay = journal.changes_since(&cursor, 8).unwrap();
    let replayed_ids: Vec<NodeId> = replay
        .groups
        .iter()
        .flat_map(|group| group.entries.iter())
        .filter_map(|entry| match &entry.mutation {
            JournalMutation::Put {
                collection_id,
                node_id,
                ..
            } if *collection_id == TEST_COLLECTION => Some(*node_id),
            _ => None,
        })
        .collect();
    assert_eq!(replayed_ids, vec![post_boundary_id]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_at_snapshot_rejects_an_active_transaction_overlay() {
    let dir = test_dir("scan_collection_replay_transaction");
    let wal = dir.join("wal.bin");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.enable_journal(&wal).unwrap();
    store
        .transaction_overlay_users
        .fetch_add(1, Ordering::AcqRel);

    let Err(error) = store.scan_collection_at_snapshot(&[0x94u8; 16]) else {
        panic!("snapshot cannot cross transaction materialization");
    };
    store
        .transaction_overlay_users
        .fetch_sub(1, Ordering::AcqRel);
    assert!(error.is_would_block(), "expected WouldBlock, got {error}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_only_handles_cannot_take_replayable_snapshots() {
    let dir = test_dir("scan_collection_replay_read_only");
    let wal = dir.join("wal.bin");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &TEST_COLLECTION,
            &distinct_id(0x95),
            &NodeData::new(bytes::Bytes::from_static(b"seed")),
        )
        .unwrap();
    writer.sync().unwrap();
    drop(writer);

    let reader = PackfileStorage::open_read_committed(dir.clone(), &wal).unwrap();
    let Err(error) = reader.scan_collection_at_snapshot(&TEST_COLLECTION) else {
        panic!("read-only handles cannot create replay snapshots");
    };
    assert!(error.is_unsupported(), "expected Unsupported, got {error}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_collection_merges_the_read_committed_overlay() {
    let dir = test_dir("scan_collection_overlay");
    let wal = dir.join("wal.bin");
    let collection = [0x42u8; 16];
    let durable_only = distinct_id(1);
    let superseded = distinct_id(2);
    let overlay_only = distinct_id(3);

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &collection,
        &durable_only,
        &NodeData::new(bytes::Bytes::from_static(b"d")),
    )
    .unwrap();
    seed.put(
        &collection,
        &superseded,
        &NodeData::new(bytes::Bytes::from_static(b"old")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[
            JournalMutation::Put {
                collection_id: collection,
                node_id: superseded,
                payload: b"overlay".to_vec(),
            },
            JournalMutation::Put {
                collection_id: collection,
                node_id: overlay_only,
                payload: b"new".to_vec(),
            },
        ])
        .unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();

    let mut scanned: Vec<(NodeId, bytes::Bytes)> = store
        .scan_collection(&collection)
        .unwrap()
        .map(|entry| {
            let (id, data) = entry.unwrap();
            (id, data.bytes)
        })
        .collect();
    scanned.sort_unstable_by_key(|(id, _)| *id);
    assert_eq!(scanned.len(), 3, "durable-only, superseded, overlay-only");
    let find = |id: NodeId| {
        scanned
            .iter()
            .find(|(entry_id, _)| *entry_id == id)
            .map(|(_, data)| data.clone())
    };
    assert_eq!(find(durable_only).as_deref(), Some(&b"d"[..]));
    assert_eq!(
        find(superseded).as_deref(),
        Some(&b"overlay"[..]),
        "the overlay value wins over the durable one"
    );
    assert_eq!(find(overlay_only).as_deref(), Some(&b"new"[..]));
    let _ = fs::remove_dir_all(&dir);
}

/// A snapshot pins one boundary across several collections: a publication
/// that lands after capture is invisible to it, and a fresh read sees it.
#[test]
fn read_snapshot_pins_a_boundary_across_collections() {
    let dir = test_dir("read_snapshot_pins");
    let wal = dir.join("wal.bin");
    let collection = [0x61u8; 16];
    let other = [0x62u8; 16];
    let key = distinct_id(0x01);
    let other_key = distinct_id(0x02);

    // Seed a durable shard so a read-only handle can open.
    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x97u8; 16],
        &[0x97u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[
            JournalMutation::Put {
                collection_id: collection,
                node_id: key,
                payload: b"old".to_vec(),
            },
            JournalMutation::Put {
                collection_id: other,
                node_id: other_key,
                payload: b"other-old".to_vec(),
            },
        ])
        .unwrap();

    let store = std::sync::Arc::new(PackfileStorage::open_read_only(dir.clone()).unwrap());
    store.enable_read_journal(&wal).unwrap();

    let snapshot = store.read_snapshot().unwrap();

    // A later publication to the same key must not be observed by the pinned
    // snapshot, even though it lands while the snapshot is held.
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: key,
            payload: b"new".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let read = snapshot
        .get_many(&[(&collection, &[key]), (&other, &[other_key])])
        .unwrap();
    assert_eq!(read[0][0].as_ref().unwrap().bytes.as_ref(), b"old");
    assert_eq!(read[1][0].as_ref().unwrap().bytes.as_ref(), b"other-old");
    drop(snapshot);

    // A fresh read refreshes and observes the new value.
    let after = store.get_read_committed(&collection, &[key]).unwrap();
    assert_eq!(after[0].as_ref().unwrap().bytes.as_ref(), b"new");
    let _ = fs::remove_dir_all(&dir);
}

/// A snapshot must not resurrect records a later collection delete removes.
#[test]
fn read_snapshot_does_not_resurrect_a_later_delete() {
    let dir = test_dir("read_snapshot_delete");
    let wal = dir.join("wal.bin");
    let collection = [0x63u8; 16];
    let key = distinct_id(0x03);

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x95u8; 16],
        &[0x95u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: key,
            payload: b"before".to_vec(),
        }])
        .unwrap();

    let store = std::sync::Arc::new(PackfileStorage::open_read_only(dir.clone()).unwrap());
    store.enable_read_journal(&wal).unwrap();

    let snapshot = store.read_snapshot().unwrap();
    assert_eq!(
        snapshot.get(&collection, &[key]).unwrap()[0]
            .as_ref()
            .unwrap()
            .bytes
            .as_ref(),
        b"before"
    );

    // Delete the whole collection after capture: the pinned snapshot keeps its
    // pre-delete view.
    journal
        .append_group(&[JournalMutation::DeleteCollection {
            collection_id: collection,
        }])
        .unwrap();
    drop(journal);

    assert_eq!(
        snapshot.get(&collection, &[key]).unwrap()[0]
            .as_ref()
            .unwrap()
            .bytes
            .as_ref(),
        b"before",
        "the pinned snapshot must not observe the later delete"
    );
    drop(snapshot);

    assert!(
        store.get_read_committed(&collection, &[key]).unwrap()[0].is_none(),
        "a fresh read observes the delete"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A writer restart changes the publish-signal epoch; a held snapshot must
/// fail closed rather than serve a stale view, and a fresh snapshot must
/// resync.
#[test]
fn read_snapshot_rejects_a_writer_restart() {
    let dir = test_dir("read_snapshot_incarnation");
    let wal = dir.join("wal.bin");
    let collection = [0x64u8; 16];
    let key = distinct_id(0x04);

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x94u8; 16],
        &[0x94u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &collection,
            &key,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();

    let store =
        std::sync::Arc::new(PackfileStorage::open_read_committed(dir.clone(), &wal).unwrap());
    let snapshot = store.read_snapshot().unwrap();
    assert!(
        snapshot.incarnation().is_some(),
        "the writer's publish signal must be mapped"
    );
    assert!(snapshot.get(&collection, &[key]).unwrap()[0].is_some());

    // Restart the writer while the snapshot is held: a fresh journal installs
    // a new epoch, so the pinned snapshot must fail closed rather than serve a
    // stale view.
    drop(writer);
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &collection,
            &key,
            &NodeData::new(bytes::Bytes::from_static(b"second")),
        )
        .unwrap();

    match snapshot.get(&collection, &[key]) {
        Err(crate::storage::StorageError::WouldBlock(_)) => {}
        other => panic!("expected WouldBlock after a writer restart, got {other:?}"),
    }
    drop(snapshot);

    // A fresh snapshot resyncs to the new incarnation and sees the new value.
    let fresh = store.read_snapshot().unwrap();
    assert_eq!(
        fresh.get(&collection, &[key]).unwrap()[0]
            .as_ref()
            .unwrap()
            .bytes
            .as_ref(),
        b"second"
    );
    drop(fresh);
    drop(writer);
    let _ = fs::remove_dir_all(&dir);
}

/// A snapshot taken on a writer handle with no read overlay reads the live
/// index.
#[test]
fn read_snapshot_reads_the_live_index_without_an_overlay() {
    let dir = test_dir("read_snapshot_no_overlay");
    let collection = [0x65u8; 16];
    let key = distinct_id(0x05);

    let store = std::sync::Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    store
        .put(
            &collection,
            &key,
            &NodeData::new(bytes::Bytes::from_static(b"live")),
        )
        .unwrap();

    let snapshot = store.read_snapshot().unwrap();
    assert!(snapshot.incarnation().is_none());
    assert_eq!(
        snapshot.get(&collection, &[key]).unwrap()[0]
            .as_ref()
            .unwrap()
            .bytes
            .as_ref(),
        b"live"
    );
    drop(snapshot);
    drop(store);
    let _ = fs::remove_dir_all(&dir);
}

/// A pinned snapshot survives reclamation of the journal groups it applied:
/// the overlay entry is in memory, so materializing and checkpointing the
/// group underneath it must not change what the snapshot reads.
#[test]
fn read_snapshot_survives_reclaiming_the_group_it_applied() {
    let dir = test_dir("read_snapshot_reclaim");
    let wal = dir.join("wal.bin");
    let collection = [0x66u8; 16];
    let key = distinct_id(0x06);

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x93u8; 16],
        &[0x93u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer
        .put(
            &collection,
            &key,
            &NodeData::new(bytes::Bytes::from_static(b"kept")),
        )
        .unwrap();

    let store =
        std::sync::Arc::new(PackfileStorage::open_read_committed(dir.clone(), &wal).unwrap());
    let snapshot = store.read_snapshot().unwrap();
    assert_eq!(
        snapshot.get(&collection, &[key]).unwrap()[0]
            .as_ref()
            .unwrap()
            .bytes
            .as_ref(),
        b"kept"
    );

    // Materialize and checkpoint the group underneath the held snapshot.
    writer.sync_all().unwrap();

    assert_eq!(
        snapshot.get(&collection, &[key]).unwrap()[0]
            .as_ref()
            .unwrap()
            .bytes
            .as_ref(),
        b"kept",
        "a pinned snapshot must survive reclamation of the groups it applied"
    );
    drop(snapshot);
    drop(writer);
    let _ = fs::remove_dir_all(&dir);
}

/// `with_read_snapshot` scopes the pin to the callback: reads inside see one
/// boundary, and the pin is released before the call returns.
#[test]
fn with_read_snapshot_scopes_the_pin_to_the_callback() {
    let dir = test_dir("with_read_snapshot");
    let wal = dir.join("wal.bin");
    let collection = [0x67u8; 16];
    let other = [0x68u8; 16];
    let key = distinct_id(0x07);
    let other_key = distinct_id(0x08);

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x92u8; 16],
        &[0x92u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[
            JournalMutation::Put {
                collection_id: collection,
                node_id: key,
                payload: b"scoped".to_vec(),
            },
            JournalMutation::Put {
                collection_id: other,
                node_id: other_key,
                payload: b"other".to_vec(),
            },
        ])
        .unwrap();
    drop(journal);

    let store = std::sync::Arc::new(PackfileStorage::open_read_only(dir.clone()).unwrap());
    store.enable_read_journal(&wal).unwrap();

    let entered = std::sync::Arc::new(std::sync::Barrier::new(2));
    let release = std::sync::Arc::new(std::sync::Barrier::new(2));
    let callback_store = std::sync::Arc::clone(&store);
    let callback_entered = std::sync::Arc::clone(&entered);
    let callback_release = std::sync::Arc::clone(&release);
    let callback = std::thread::spawn(move || {
        callback_store
            .with_read_snapshot(|snapshot| {
                let first = snapshot.get(&collection, &[key])?;
                callback_entered.wait();
                callback_release.wait();
                let second = snapshot.get(&collection, &[key])?;
                Ok((
                    first[0].as_ref().unwrap().bytes.clone(),
                    second[0].as_ref().unwrap().bytes.clone(),
                ))
            })
            .unwrap()
    });

    // Publish after the first read but before the second. The callback must
    // remain pinned to its original boundary and see the old value twice.
    entered.wait();
    let (mut writer, _) = Journal::open(&wal).unwrap();
    writer
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: key,
            payload: b"new".to_vec(),
        }])
        .unwrap();
    drop(writer);
    release.wait();

    let read = callback.join().unwrap();
    assert_eq!(read.0.as_ref(), b"scoped");
    assert_eq!(read.1.as_ref(), b"scoped");

    // The pin is released once the callback returns.
    let fresh = store.get_read_committed(&collection, &[key]).unwrap();
    assert_eq!(fresh[0].as_ref().unwrap().bytes.as_ref(), b"new");
    let _ = fs::remove_dir_all(&dir);
}

/// The snapshot pin-hold and overlay lock-wait histograms are opt-in and move
/// when a snapshot is taken and dropped.
#[test]
fn read_snapshot_pin_and_lock_wait_are_timed() {
    let dir = test_dir("read_snapshot_timings");
    let wal = dir.join("wal.bin");
    let collection = [0x6au8; 16];
    let key = distinct_id(0x0a);

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x90u8; 16],
        &[0x90u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: key,
            payload: b"v".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let store = std::sync::Arc::new(PackfileStorage::open_read_only(dir.clone()).unwrap());
    store.enable_read_journal(&wal).unwrap();
    store.set_stats_enabled(true);

    let snapshot = store.read_snapshot().unwrap();
    assert!(snapshot.get(&collection, &[key]).unwrap()[0].is_some());
    drop(snapshot);

    let stats = store.stats();
    assert!(
        stats.read_snapshot_pin_latency.calls >= 1,
        "a taken snapshot must record its pin hold time"
    );
    assert!(
        stats.read_journal_lock_wait.calls >= 1,
        "refresh must record the overlay lock wait"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A snapshot reports each record's durable group token: records written in the
/// same journal group share it, and a later group advances it.
#[test]
fn read_snapshot_reports_the_durable_group_token() {
    let dir = test_dir("read_snapshot_record_versions");
    let wal = dir.join("wal.bin");
    let collection = [0x6bu8; 16];
    let other = [0x6cu8; 16];
    let key = distinct_id(0x0b);
    let other_key = distinct_id(0x0c);

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x8fu8; 16],
        &[0x8fu8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[
            JournalMutation::Put {
                collection_id: collection,
                node_id: key,
                payload: b"v".to_vec(),
            },
            JournalMutation::Put {
                collection_id: other,
                node_id: other_key,
                payload: b"w".to_vec(),
            },
        ])
        .unwrap();
    drop(journal);

    let store = std::sync::Arc::new(PackfileStorage::open_read_only(dir.clone()).unwrap());
    store.enable_read_journal(&wal).unwrap();

    let snapshot = store.read_snapshot().unwrap();
    let (data, versions) = snapshot
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    let (other_data, other_versions) = snapshot
        .get_with_record_versions(&other, &[other_key])
        .unwrap();
    assert!(data[0].is_some() && other_data[0].is_some());
    assert!(
        versions[0] > 0,
        "a committed group must yield a durable token"
    );
    assert!(
        other_versions[0] > 0,
        "the second record's token must also be durable"
    );
    assert_eq!(
        versions[0], other_versions[0],
        "records in one journal group must share a token"
    );
    drop(snapshot);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: key,
            payload: b"rewritten".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let snapshot = store.read_snapshot().unwrap();
    let (_, later) = snapshot
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    assert!(
        later[0] > versions[0],
        "a later group must advance the token"
    );
    drop(snapshot);
    let _ = fs::remove_dir_all(&dir);
}

fn pack_files_bytes(dir: &std::path::Path) -> (usize, u64) {
    let mut count = 0;
    let mut bytes = 0;
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "pack") {
            count = usize::saturating_add(count, 1);
            bytes = u64::saturating_add(bytes, entry.metadata().unwrap().len());
        }
    }
    (count, bytes)
}

/// `delete_collection` drops the index and persists a tombstone; it does not
/// itself free pack bytes. The space comes back only when a later repack of
/// some collection retires the shard that nothing references any more.
#[test]
fn delete_collection_frees_pack_bytes_only_after_a_later_repack_retires_the_shard() {
    let dir = test_dir("delete_reclaim");
    let store = PackfileStorage::open(dir.clone()).unwrap();

    let doomed = distinct_id(1);
    let live = distinct_id(2);
    store
        .put(
            &TEST_COLLECTION,
            &doomed,
            &NodeData::new(bytes::Bytes::from(vec![0xAB; 64 * 1024])),
        )
        .unwrap();
    // Rotate so the survivor lands in a different shard from the doomed data.
    store.shards.active_shard().file_len.store(
        shard::MAX_SHARD_BYTES - 10,
        std::sync::atomic::Ordering::Release,
    );
    store
        .put(
            &OTHER_COLLECTION,
            &live,
            &NodeData::new(bytes::Bytes::from_static(b"survivor")),
        )
        .unwrap();
    store.sync_all().unwrap();
    let (packs_before, bytes_before) = pack_files_bytes(&dir);
    assert!(packs_before >= 2, "setup must span two shards");

    store.delete_collection(&TEST_COLLECTION).unwrap();
    store.sync_all().unwrap();
    assert!(store.get(&TEST_COLLECTION, &doomed).unwrap().is_none());
    assert_eq!(
        pack_files_bytes(&dir),
        (packs_before, bytes_before),
        "delete alone must not remove pack bytes"
    );
    assert_eq!(store.shards_retired(), 0);

    store.set_live_roots(&OTHER_COLLECTION, vec![live]);
    store
        .repack_collection_reachable(&OTHER_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();
    store.sync_all().unwrap();

    assert!(
        store.shards_retired() > 0,
        "the repack should retire the shard only the deleted collection used"
    );
    let (_, bytes_after) = pack_files_bytes(&dir);
    assert!(
        bytes_after < bytes_before,
        "retiring the shard must free its bytes ({bytes_after} >= {bytes_before})"
    );
    assert_eq!(
        store.get(&OTHER_COLLECTION, &live).unwrap().unwrap().bytes,
        bytes::Bytes::from_static(b"survivor")
    );
}

/// Repacking a surviving collection must not bring back a deleted one that
/// shared its shard.
#[test]
fn repacking_a_survivor_does_not_resurrect_a_deleted_collection_in_its_shard() {
    let dir = test_dir("delete_then_repack_same_shard");
    let store = PackfileStorage::open(dir).unwrap();
    let doomed = distinct_id(1);
    let live = distinct_id(2);
    store
        .put(
            &TEST_COLLECTION,
            &doomed,
            &NodeData::new(bytes::Bytes::from_static(b"doomed")),
        )
        .unwrap();
    store
        .put(
            &OTHER_COLLECTION,
            &live,
            &NodeData::new(bytes::Bytes::from_static(b"survivor")),
        )
        .unwrap();

    // No sync: the doomed record may still sit in the shard's append buffer.
    store.delete_collection(&TEST_COLLECTION).unwrap();
    assert!(store.get(&TEST_COLLECTION, &doomed).unwrap().is_none());

    store
        .repack_collection_reachable(&OTHER_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();
    store.sync_all().unwrap();
    // A collection with no records at all.
    store
        .repack_collection_reachable(&[0x5a; 16], |_hash, _data| Vec::new())
        .unwrap();
    store.sync_all().unwrap();

    assert!(
        store.get(&TEST_COLLECTION, &doomed).unwrap().is_none(),
        "the repack brought the deleted collection's record back"
    );
    assert_eq!(
        store.get(&OTHER_COLLECTION, &live).unwrap().unwrap().bytes,
        bytes::Bytes::from_static(b"survivor")
    );
}

#[test]
fn a_rebuild_insert_into_a_full_table_fails_instead_of_dropping_the_record() {
    // A table at its load threshold rejects new entries; the rebuild helpers
    // must surface that, not publish an index that silently lacks the record.
    let index = BucketIndex::with_config(16, crate::index::IndexConfig::default());
    let mut seq = 0u64;
    let rejected = loop {
        let mut hash = [0u8; 16];
        hash[..8].copy_from_slice(&seq.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
        hash[8..].copy_from_slice(&seq.to_be_bytes());
        match index
            .insert_with_identity(&hash, 0, 64 + seq, false, |_| Ok::<_, ()>([0; 16]))
            .unwrap()
        {
            Ok(_) => seq += 1,
            Err(error) => {
                break StorageError::Corrupt(format!("index insert failed: {error}"));
            }
        }
        assert!(
            seq < 1_000,
            "a 16-slot table must fill long before 1000 inserts"
        );
    };
    let message = rejected.to_string();
    assert!(
        message.contains("index insert failed") && message.contains("too full"),
        "unexpected error: {message}"
    );
    assert!(!index.is_empty(), "the table held entries before it filled");
}

#[test]
fn build_index_fails_closed_when_the_table_rejects_an_insert() {
    // `build_index` sizes its table at 2× the record count, so at the default
    // load factor it can never reject an insert. A load factor whose threshold
    // the sized table cannot satisfy makes the first insert fail; the build
    // must surface that as `Corrupt`, not return an index silently missing the
    // record (the pre-`insert_or_corrupt` code discarded the error).
    let offsets: Vec<([u8; 16], u16, u64, bool)> = (0..3u64)
        .map(|seq| {
            let mut hash = [0u8; 16];
            hash[..8].copy_from_slice(&seq.to_be_bytes());
            (hash, 0u16, 64 + seq * 64, false)
        })
        .collect();
    let starved = crate::index::IndexConfig {
        load_factor_percent: 1,
        ..crate::index::IndexConfig::default()
    };
    let error = PackfileStorage::build_index(&offsets, starved).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("index insert failed") && message.contains("too full"),
        "unexpected error: {message}"
    );

    // Control: the same offsets build completely at the default load factor.
    let index =
        PackfileStorage::build_index(&offsets, crate::index::IndexConfig::default()).unwrap();
    assert_eq!(index.len(), offsets.len());
}

// ---- Removal markers when runtime slot order disagrees with write order ----
//
// A live pool recycles shard slots, so after the allocator wraps a newer pack
// can sit in a lower slot than an older one. A fresh open assigns slots in
// creation order, so these tests reproduce the layout by swapping two slots.

fn incompressible_payload(seed: u32) -> Vec<u8> {
    let mut state = u64::from(seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn fill_incompressible(store: &PackfileStorage, collection: &[u8; 16], start: u32, count: u32) {
    let entries: Vec<(NodeId, NodeData)> = (start..start.saturating_add(count))
        .map(|index| {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&index.to_le_bytes());
            id[8..12].copy_from_slice(&index.wrapping_mul(2_654_435_761).to_le_bytes());
            (id, NodeData::from_slice(&incompressible_payload(index)))
        })
        .collect();
    store.put_many(collection, &entries).unwrap();
}

/// The two slots holding frames for `hash`, as `(older_pack_slot, newer_pack_slot)`
/// before any swap.
fn two_slots_for(store: &PackfileStorage, collection: &[u8; 16], hash: &NodeId) -> (u16, u16) {
    let mut slots: Vec<u16> = store
        .scan_collection_records(collection)
        .unwrap()
        .into_iter()
        .filter(|(_, entry, _, _, _)| entry == hash)
        .map(|(slot, _, _, _, _)| slot)
        .collect();
    slots.sort_unstable();
    assert!(slots.len() >= 2, "the key needs frames in two packs");
    (slots[0], *slots.last().unwrap())
}

fn frame_is_removed(store: &PackfileStorage, slot: u16, offset: u64) -> bool {
    let shard = store.shards.get_shard(slot).unwrap();
    store
        .read_at(&shard, offset, true)
        .unwrap()
        .metadata
        .is_some_and(|metadata| metadata.removed)
}

/// Older value in a low pack, removal marker in a later pack, then the two
/// packs' slots swapped so the marker's pack has the LOWER slot.
/// With `readd`, the key is written again after the marker.
fn marker_in_lower_slot(
    name: &str,
    readd: bool,
) -> (PathBuf, PackfileStorage, [u8; 16], NodeId, u16, u16) {
    let dir = test_dir(name);
    let store = PackfileStorage::open_with_max_shard_bytes(dir.clone(), 48 * 1024).unwrap();
    let collection = [0xA1u8; 16];
    let victim = distinct_id(250);
    store
        .put(&collection, &victim, &NodeData::from_slice(b"old"))
        .unwrap();
    fill_incompressible(&store, &collection, 0, 120);
    store
        .apply_transaction_mutation(
            &JournalMutation::RemoveRecord {
                collection_id: collection,
                node_id: victim,
            },
            1,
        )
        .unwrap();
    fill_incompressible(&store, &collection, 1000, 20);
    if readd {
        // Enough writes that the re-add lands in a third pack, after the marker's.
        fill_incompressible(&store, &collection, 2000, 120);
        store
            .put(&collection, &victim, &NodeData::from_slice(b"new"))
            .unwrap();
    }
    store.sync_all().unwrap();
    let (value_slot, marker_slot) = two_slots_for(&store, &collection, &victim);
    assert_ne!(value_slot, marker_slot);
    store
        .shards
        .swap_slots_for_test(value_slot, marker_slot)
        .unwrap();
    // After the swap the marker's pack is at `value_slot` (lower) and the
    // older value's pack is at `marker_slot` (higher).
    (dir, store, collection, victim, value_slot, marker_slot)
}

/// The open-time rebuild picks the newest physical frame per key, not the
/// frame in the highest slot.
#[test]
fn open_time_rebuild_picks_the_marker_when_it_sits_in_a_lower_slot() {
    let (dir, store, collection, victim, _marker_slot, _value_slot) =
        marker_in_lower_slot("lower_slot_rebuild", false);
    drop(store);

    // Remove persisted index state so open exercises the production streaming scan.
    for entry in fs::read_dir(&dir).unwrap().filter_map(Result::ok) {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(crate::index::checkpoint::INDEX_CHECKPOINT_FILE)
            || name.starts_with(INDEX_DELTA_FILE)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert!(reopened.get(&collection, &victim).unwrap().is_none());
    drop(reopened);
    fs::remove_dir_all(dir).unwrap();
}

/// Repack scanning resolves the same layout to "removed": the older live
/// value is not a candidate and the marker is carried.
#[test]
fn repack_scan_treats_a_marker_in_a_lower_slot_as_the_latest_version() {
    let (dir, store, collection, victim, _marker_slot, _value_slot) =
        marker_in_lower_slot("lower_slot_repack", false);
    let (live, removed, _) = store.repack_scan_incremental(&collection).unwrap();
    assert!(
        !live.contains_key(&victim),
        "the older value must not survive as a live candidate"
    );
    let (slot, offset) = removed[&victim];
    assert!(frame_is_removed(&store, slot, offset));
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

/// A key written again after its removal stays live in the same layout.
#[test]
fn repack_scan_keeps_a_re_added_key_live_in_a_misordered_layout() {
    let (dir, store, collection, victim, _marker_slot, _value_slot) =
        marker_in_lower_slot("lower_slot_readd", true);
    let (live, removed, _) = store.repack_scan_incremental(&collection).unwrap();
    let (slot, offset) = live[&victim];
    let shard = store.shards.get_shard(slot).unwrap();
    let frame = store.read_at(&shard, offset, true).unwrap();
    assert_eq!(
        frame.data.as_ref(),
        b"new",
        "the re-added value, not the older one in the highest slot, is the live candidate"
    );
    assert!(
        !removed.contains_key(&victim),
        "a marker older than the re-add is dropped"
    );
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

/// The repack scanner's removal flag must agree with a direct frame read and
/// with the raw on-disk flags byte for every frame in a pack that mixes
/// plain, compressed, metadata-bearing and removal-marker frames, under both
/// checksum modes.
#[cfg(feature = "zstd")]
#[test]
fn repack_scan_removal_flag_matches_a_direct_frame_read() {
    use std::io::{Read, Seek, SeekFrom};
    let dir = test_dir("scan_removal_flag_matches");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    let collection = [0x5Au8; 16];
    let plain = distinct_id(1);
    let compressed = distinct_id(2);
    let verified = distinct_id(3);
    let marker_only = distinct_id(4);

    store
        .put(&collection, &plain, &NodeData::from_slice(b"plain frame"))
        .unwrap();
    store
        .put(
            &collection,
            &compressed,
            &NodeData::from_slice(&[0u8; 4096]),
        )
        .unwrap();
    let payload = b"metadata bearing frame";
    store
        .put_verified(
            &collection,
            &verified,
            &NodeData::from_slice(payload),
            &[0x71u8; 32],
            DigestAlgorithm::Sha256,
            &crate::storage::content_digest(DigestAlgorithm::Sha256, payload),
            Some(b"event"),
        )
        .unwrap();
    store
        .apply_transaction_mutation(
            &JournalMutation::RemoveRecord {
                collection_id: collection,
                node_id: plain,
            },
            1,
        )
        .unwrap();
    store
        .apply_transaction_mutation(
            &JournalMutation::RemoveRecord {
                collection_id: collection,
                node_id: marker_only,
            },
            2,
        )
        .unwrap();
    store.sync_all().unwrap();

    let mut saw_removed = false;
    let mut saw_compressed = false;
    let mut saw_metadata = false;
    let mut saw_plain = false;
    for (slot, shard) in store.shards.all_shards() {
        let mut raw = fs::File::open(&shard.path).unwrap();
        for verify in [true, false] {
            let entries = packfile::scan_packfile_with_removal(&shard.path, verify).unwrap();
            assert!(!entries.is_empty(), "slot {slot} must hold frames");
            assert_eq!(
                entries,
                packfile::scan_packfile_from_with_removal(&shard.path, 0, verify).unwrap(),
                "the incremental entry point agrees at offset 0"
            );
            for entry in &entries {
                let record = store.read_at(&shard, entry.offset, true).unwrap();
                let read_removed = record
                    .metadata
                    .as_ref()
                    .is_some_and(|metadata| metadata.removed);
                assert_eq!(
                    entry.removed, read_removed,
                    "slot {slot} offset {}: scanner vs read_at",
                    entry.offset
                );

                raw.seek(SeekFrom::Start(entry.offset)).unwrap();
                let mut head = [0u8; 5];
                raw.read_exact(&mut head).unwrap();
                let flags = head[4];
                assert_eq!(
                    entry.removed,
                    flags & packfile::FLAG_REMOVED != 0,
                    "slot {slot} offset {}: scanner vs flags byte {flags:#04x}",
                    entry.offset
                );
                saw_removed |= flags & packfile::FLAG_REMOVED != 0;
                saw_compressed |= flags & packfile::FLAG_COMPRESSED != 0;
                saw_metadata |= flags & packfile::FLAG_METADATA != 0;
                saw_plain |= flags == 0;
            }
        }
    }
    assert!(saw_removed, "the pack must contain a removal marker");
    assert!(saw_compressed, "the pack must contain a compressed frame");
    assert!(
        saw_metadata,
        "the pack must contain a metadata-bearing frame"
    );
    assert!(saw_plain, "the pack must contain a plain frame");
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

/// A checkpoint that reports WAL coverage claims the journal can drop what the
/// packs and the checkpoint now hold. The checkpoint's rename is durable only
/// once its directory is synced, so a failed directory sync must stop the
/// claim: the WAL stays whole until a later checkpoint is durable.
#[test]
fn a_failed_checkpoint_directory_sync_does_not_reclaim_the_wal() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let wal_dir = test_dir("dirsync_wal");
    let store_dir = test_dir("dirsync_store");
    let wal = wal_dir.join("shared.wal");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let store = PackfileStorage::open(store_dir.clone()).unwrap();
    store
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(7),
            &NodeData::new(bytes::Bytes::from_static(b"acknowledged")),
        )
        .unwrap();
    coordinator.sync().unwrap();

    crate::shard::fail_directory_sync_after(&store_dir, 0);
    let _ = store.sync_all();
    assert_eq!(
        Journal::scan_read_only(&wal).unwrap().groups.len(),
        1,
        "the WAL group was reclaimed although the checkpoint's directory sync failed"
    );

    // Once the directory can be synced the next checkpoint covers and reclaims.
    crate::shard::clear_directory_sync_failure(&store_dir);
    store.sync_all().unwrap();
    assert_eq!(
        Journal::scan_read_only(&wal).unwrap().groups.len(),
        0,
        "a durable checkpoint reclaims the covered group"
    );
    drop(store);
    drop(coordinator);
}

/// The checkpoint is durable and the WAL rewrite's rename is lost in a crash,
/// so the old, longer WAL comes back beside the new checkpoint. The groups it
/// still holds are already in the packs: replaying them must neither lose nor
/// duplicate a record, and the collection version must not move backwards.
#[test]
fn a_lost_wal_rewrite_beside_a_durable_checkpoint_recovers_cleanly() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let wal_dir = test_dir("lost_rewrite_wal");
    let store_dir = test_dir("lost_rewrite_store");
    let wal = wal_dir.join("shared.wal");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let store = PackfileStorage::open(store_dir.clone()).unwrap();
    store
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    for i in 0..5_u8 {
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(i),
                &NodeData::new(bytes::Bytes::from(vec![i; 8])),
            )
            .unwrap();
    }
    coordinator.sync().unwrap();
    let expected_version = coordinator.collection_version(ShardType::State, &TEST_COLLECTION);
    let old_wal = std::fs::read(&wal).unwrap();

    // The checkpoint becomes durable and the journal is rewritten.
    store.sync_all().unwrap();
    assert!(
        Journal::scan_read_only(&wal).unwrap().groups.is_empty(),
        "the covered groups were reclaimed"
    );
    drop(store);
    drop(coordinator);

    // The crash: the checkpoint is on disk, the rewrite's rename is not.
    std::fs::write(&wal, &old_wal).unwrap();

    let (journal, scan) = Journal::open_shared(&wal).unwrap();
    assert!(
        !scan.groups.is_empty(),
        "the old segment still holds its groups"
    );
    let recovered = Arc::new(JournalCoordinator::new(journal, &scan));
    let reopened = PackfileStorage::open(store_dir.clone()).unwrap();
    reopened
        .enable_shared_journal(Arc::clone(&recovered), ShardType::State)
        .unwrap();
    for i in 0..5_u8 {
        assert_eq!(
            reopened
                .get(&TEST_COLLECTION, &distinct_id(i))
                .unwrap()
                .expect("acknowledged record survives")
                .bytes
                .as_ref(),
            vec![i; 8].as_slice(),
            "record {i}"
        );
    }
    assert_eq!(
        reopened.collection_len(&TEST_COLLECTION).unwrap(),
        Some(5),
        "replaying already-materialized groups must not duplicate records"
    );
    assert!(
        recovered.collection_version(ShardType::State, &TEST_COLLECTION) >= expected_version,
        "the collection version never moves backwards"
    );
    drop(reopened);
}

/// Copy a store directory, as a power cut would leave it if every file held
/// exactly what had been written so far. Lock files are process-lifetime
/// markers, not durable state, and Windows refuses to copy a file another
/// handle holds exclusively, so they are left behind.
fn copy_store(from: &std::path::Path, label: &str) -> PathBuf {
    let to = test_dir(label);
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if name == ".mtxdb.lock" || name == ".mtxdb.wal.lock" {
            continue;
        }
        fs::copy(entry.path(), to.join(name)).unwrap();
    }
    to
}

/// The file classes whose directory entry or contents move at a sync.
/// `index.versions` is published with `index.checkpoint` under one directory
/// barrier, so a crash can keep either, both or neither of the two renames.
const CRASH_CLASSES: [&str; 5] = [
    "wal.bin",
    "journal.lsn",
    "index.checkpoint",
    "index.versions",
    "index.delta.",
];

fn in_class(name: &str, class: &str) -> bool {
    if class.ends_with(['.', '_']) {
        name.starts_with(class)
    } else {
        name == class
    }
}

/// The files in one crash class, name and bytes, for deciding whether reverting
/// that class between two images can change anything.
fn class_snapshot(dir: &std::path::Path, class: &str) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| in_class(name, class))
        .map(|name| {
            let bytes = fs::read(dir.join(&name)).unwrap();
            (name, bytes)
        })
        .collect();
    files.sort();
    files
}

/// Power loss that keeps every fsynced byte but may lose any rename or file
/// creation not yet made durable by a directory sync: after each acknowledged
/// sync, every subset of {WAL, LSN sidecar, index checkpoint, versions file,
/// delta log} is put back to the version from one sync earlier (or removed, if it did not exist),
/// and the store must reopen and serve every acknowledged record. Combinations
/// that need the WAL to be newer than the checkpoint side are listed apart:
/// they are exactly what the checkpoint-before-WAL ordering rules out. A class
/// that is byte-identical in the two images is dropped from the subset, since
/// reverting it cannot change the candidate; every distinct image is still
/// tested.
#[test]
fn power_loss_images_lose_no_acknowledged_record() {
    let dir = test_dir("power_loss_live");
    let wal = dir.join("wal.bin");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer.journal().unwrap().set_reclaim_trigger_len(1);

    let mut images: Vec<PathBuf> = vec![copy_store(&dir, "power_loss_img0")];
    let records: u8 = 7;
    for index in 1..=records {
        writer
            .put(
                &[0x4Du8; 16],
                &[index; 16],
                &NodeData::new(bytes::Bytes::from(vec![index; 16])),
            )
            .unwrap();
        writer.sync().unwrap();
        images.push(copy_store(&dir, &format!("power_loss_img{index}")));
    }

    let mut failures = Vec::new();
    for step in 1..images.len() {
        // Reverting a class whose files are byte-identical in the two images
        // cannot change the candidate, so only the classes that differ need a
        // bit. This keeps the same exhaustive mask space while skipping the
        // copies and reopens that would test identical bytes again.
        let relevant: Vec<usize> = (0..CRASH_CLASSES.len())
            .filter(|&bit| {
                let class = CRASH_CLASSES[bit];
                class_snapshot(&images[step], class) != class_snapshot(&images[step - 1], class)
            })
            .collect();
        for subset in 0_u8..(1 << relevant.len()) {
            let mut mask = 0_u8;
            for (position, bit) in relevant.iter().enumerate() {
                if subset & (1 << position) != 0 {
                    mask |= 1 << bit;
                }
            }
            let candidate = copy_store(&images[step], "power_loss_try");
            for (bit, class) in CRASH_CLASSES.iter().enumerate() {
                if mask & (1 << bit) == 0 {
                    continue;
                }
                for entry in fs::read_dir(&candidate).unwrap() {
                    let name = entry.unwrap().file_name().into_string().unwrap();
                    if in_class(&name, class) {
                        fs::remove_file(candidate.join(&name)).unwrap();
                    }
                }
                for entry in fs::read_dir(&images[step - 1]).unwrap() {
                    let name = entry.unwrap().file_name().into_string().unwrap();
                    if in_class(&name, class) {
                        fs::copy(images[step - 1].join(&name), candidate.join(&name)).unwrap();
                    }
                }
            }
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || -> Result<bool, String> {
                    let reopened = PackfileStorage::open(candidate.clone())
                        .map_err(|error| error.to_string())?;
                    reopened
                        .enable_journal(candidate.join("wal.bin"))
                        .map_err(|error| error.to_string())?;
                    reopened
                        .replay_journal()
                        .map_err(|error| error.to_string())?;
                    Ok((1..=u8::try_from(step).unwrap()).all(|index| {
                        reopened
                            .get(&[0x4Du8; 16], &[index; 16])
                            .unwrap()
                            .map(|data| data.bytes.to_vec())
                            == Some(vec![index; 16])
                    }))
                },
            ));
            // One state may refuse to open instead of serving the records: the
            // checkpoint and the versions file both gone while `journal.lsn`
            // still claims coverage, which only exists at the first checkpoint,
            // where there is no earlier version of either to revert to. The
            // publication order (checkpoint and versions made durable by one
            // directory barrier, only then `journal.lsn`) never leaves it, and a
            // store that cannot restore its collection versions must not open
            // with an empty baseline. So the refusal must be that explicit
            // guard, and only when neither baseline file is left; any other
            // error, panic or lost record is a failure.
            let refused_without_a_baseline = matches!(
                &outcome,
                Ok(Err(message))
                    if message.contains("no readable version baseline")
                        && !candidate.join("index.versions").exists()
                        && !candidate.join("index.checkpoint").exists()
            );
            if !matches!(outcome, Ok(Ok(true))) && !refused_without_a_baseline {
                let lost: Vec<&str> = CRASH_CLASSES
                    .iter()
                    .enumerate()
                    .filter(|(bit, _)| mask & (1 << bit) != 0)
                    .map(|(_, class)| *class)
                    .collect();
                failures.push(format!("step {step}, reverted {lost:?}: {outcome:?}"));
            }
            let _ = fs::remove_dir_all(&candidate);
        }
    }
    drop(writer);
    for image in images {
        let _ = fs::remove_dir_all(image);
    }
    let _ = fs::remove_dir_all(&dir);
    assert!(
        failures.is_empty(),
        "{} images lost data:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Parse every byte cut of the unacknowledged WAL tail in memory, as a file the
/// scan can read: the tail's group may only appear whole, never half-applied.
/// This is the part that needs every cut; real store reopens can then sample
/// the interesting ones, because each pays a full copy and replay.
fn assert_every_torn_wal_cut_parses(image: &std::path::Path, synced_wal: u64, full_wal: u64) {
    let intact = Journal::scan_read_only(image.join("wal.bin")).unwrap();
    assert_eq!(
        intact.groups.len(),
        1,
        "reclaim left only the unacknowledged group"
    );
    let tail_lsn = intact.groups[0].last_lsn;
    let wal_bytes = fs::read(image.join("wal.bin")).unwrap();
    let scan_dir = test_dir("torn_tail_scan");
    let scan_path = scan_dir.join("wal.bin");
    for cut in synced_wal..=full_wal {
        let mut torn = wal_bytes[..usize::try_from(cut).unwrap().min(wal_bytes.len())].to_vec();
        torn.extend_from_slice(&[0xA5; 37]);
        fs::write(&scan_path, &torn).unwrap();
        let scan = Journal::scan_read_only(&scan_path).unwrap();
        assert!(
            scan.groups.len() <= 1,
            "wal cut at {cut}: a torn tail surfaced as a group"
        );
        if let Some(group) = scan.groups.first() {
            assert_eq!(
                group.last_lsn, tail_lsn,
                "wal cut at {cut}: a partial group surfaced"
            );
        }
    }
    let _ = fs::remove_dir_all(&scan_dir);
}

/// Power loss in the middle of an unacknowledged write: the WAL and the delta
/// log each keep their fsynced prefix and any prefix of the bytes after it,
/// with a garbage tail on top. Every acknowledged record must survive, and the
/// unacknowledged one is either whole or absent.
#[test]
fn a_torn_unacknowledged_tail_never_costs_an_acknowledged_record() {
    let dir = test_dir("torn_tail_live");
    let wal = dir.join("wal.bin");
    let writer = writer_with_coverage_steps(&dir, &wal, 4);
    let synced_wal = fs::metadata(&wal).unwrap().len();
    let delta_name = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .find(|n| n.starts_with("index.delta."))
        .expect("a coverage step leaves a delta log");
    let synced_delta = fs::metadata(dir.join(&delta_name)).unwrap().len();

    // The unacknowledged write reaches the WAL (and the pack) but is never synced.
    writer
        .put(
            &[0x4Du8; 16],
            &[5; 16],
            &NodeData::new(bytes::Bytes::from(vec![5; 16])),
        )
        .unwrap();
    let full_wal = fs::metadata(&wal).unwrap().len();
    let image = copy_store(&dir, "torn_tail_img");
    drop(writer);

    let check = |candidate: &std::path::Path, what: &str| {
        let reopened = PackfileStorage::open(candidate.to_path_buf()).unwrap();
        reopened.enable_journal(candidate.join("wal.bin")).unwrap();
        reopened.replay_journal().unwrap();
        for index in 1..=4_u8 {
            assert_eq!(
                reopened
                    .get(&[0x4Du8; 16], &[index; 16])
                    .unwrap()
                    .map(|d| d.bytes.to_vec()),
                Some(vec![index; 16]),
                "{what}: acknowledged record {index} lost"
            );
        }
        if let Some(extra) = reopened.get(&[0x4Du8; 16], &[5; 16]).unwrap() {
            assert_eq!(
                extra.bytes.to_vec(),
                vec![5; 16],
                "{what}: torn record surfaced"
            );
        }
    };

    // Exhaustively parse every byte cut; the real store reopens below sample
    // the interesting ones, because each pays a full copy and replay.
    assert_every_torn_wal_cut_parses(&image, synced_wal, full_wal);

    let torn_span = full_wal.saturating_sub(synced_wal);
    let offsets: std::collections::BTreeSet<u64> = [
        synced_wal,
        synced_wal.saturating_add(1),
        synced_wal.saturating_add(torn_span / 2),
        full_wal.saturating_sub(1),
        full_wal,
    ]
    .into_iter()
    .filter(|cut| (synced_wal..=full_wal).contains(cut))
    .collect();
    for cut in offsets {
        let candidate = copy_store(&image, "torn_tail_try");
        let bytes = fs::read(image.join("wal.bin")).unwrap();
        let mut torn = bytes[..usize::try_from(cut).unwrap().min(bytes.len())].to_vec();
        torn.extend_from_slice(&[0xA5; 37]);
        fs::write(candidate.join("wal.bin"), torn).unwrap();
        check(&candidate, &format!("wal cut at {cut}"));
        let _ = fs::remove_dir_all(&candidate);
    }
    for cut in 0..=8_u64 {
        let candidate = copy_store(&image, "torn_tail_delta");
        let path = candidate.join(&delta_name);
        let mut bytes = fs::read(&path).unwrap();
        bytes.truncate(
            usize::try_from(synced_delta.saturating_add(cut))
                .unwrap()
                .min(bytes.len()),
        );
        bytes.extend_from_slice(&[0xA5; 23]);
        fs::write(&path, bytes).unwrap();
        check(&candidate, &format!("delta garbage after +{cut}"));
        let _ = fs::remove_dir_all(&candidate);
    }
    let _ = fs::remove_dir_all(&image);
    let _ = fs::remove_dir_all(&dir);
}

/// Two pools share one WAL and keep their checkpoints in different
/// directories. Pool B's checkpoint directory cannot be synced, so its
/// checkpoint is not durable and the WAL must keep B's group even though A's
/// checkpoint is durable and covers A's. After a crash that loses B's
/// checkpoint, B's acknowledged record comes back from the WAL.
#[test]
fn one_pools_undurable_checkpoint_keeps_the_shared_wal_for_the_other_directory() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let wal_dir = test_dir("xdir_wal");
    let dir_a = test_dir("xdir_a");
    let dir_b = test_dir("xdir_b");
    let wal = wal_dir.join("shared.wal");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let store_a = PackfileStorage::open(dir_a.clone()).unwrap();
    store_a
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    let store_b = PackfileStorage::open(dir_b.clone()).unwrap();
    store_b
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::ServerInfo)
        .unwrap();
    for (store, tag) in [(&store_a, 1_u8), (&store_b, 2_u8)] {
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(tag),
                &NodeData::new(bytes::Bytes::from(vec![tag; 8])),
            )
            .unwrap();
    }
    coordinator.sync().unwrap();

    crate::shard::fail_directory_sync_after(&dir_b, 0);
    store_a.sync_all().unwrap();
    let _ = store_b.sync_all();
    let kept = Journal::scan_read_only(&wal).unwrap();
    assert!(
        !kept.groups.is_empty(),
        "the WAL was reclaimed although pool B's checkpoint is not durable"
    );

    // Power cut: B's checkpoint and sidecar never reached the disk.
    let image_b = copy_store(&dir_b, "xdir_b_img");
    for entry in fs::read_dir(&image_b).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if in_class(&name, "index.checkpoint") || in_class(&name, "journal.lsn") {
            fs::remove_file(image_b.join(name)).unwrap();
        }
    }
    drop(store_a);
    drop(store_b);
    drop(coordinator);

    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let reopened = PackfileStorage::open(image_b).unwrap();
    reopened
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::ServerInfo)
        .unwrap();
    reopened.replay_journal().unwrap();
    assert_eq!(
        reopened
            .get(&TEST_COLLECTION, &distinct_id(2))
            .unwrap()
            .map(|d| d.bytes.to_vec()),
        Some(vec![2; 8]),
        "pool B's acknowledged record was lost"
    );
    crate::shard::clear_directory_sync_failure(&dir_b);
}

/// A log created by an earlier non-durable batch is not durable as a directory
/// entry. A later coverage batch must sync the directory too, and if it cannot,
/// no claim is made.
#[test]
fn a_coverage_batch_syncs_the_directory_of_a_log_an_earlier_batch_created() {
    let dir = test_dir("delta_dirsync");
    let wal = dir.join("wal.bin");
    let writer = PackfileStorage::open(dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    let put = |i: u8| {
        writer
            .put(
                &[0x4Du8; 16],
                &[i; 16],
                &NodeData::new(bytes::Bytes::from(vec![i; 16])),
            )
            .unwrap();
    };
    put(1);
    writer.sync().unwrap();
    put(2);
    writer.sync().unwrap();
    assert!(fs::read_dir(&dir).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("index.delta.")
    }));
    let before = writer.durable_coverage();
    writer.journal().unwrap().set_reclaim_trigger_len(1);
    crate::shard::fail_directory_sync_after(&dir, 0);
    put(3);
    let _ = writer.sync();
    assert_eq!(
        writer.durable_coverage(),
        before,
        "claimed coverage without a durable log entry"
    );
    crate::shard::clear_directory_sync_failure(&dir);
}

/// Once a durable batch has synced the delta log's directory entry, later
/// coverage batches append to the same name and must not pay for another
/// parent sync. Injecting a directory-sync failure proves the skip: the claim
/// still advances, which it could not do if a sync were still attempted.
#[test]
fn a_coverage_batch_skips_the_directory_sync_once_the_log_entry_is_durable() {
    let store_dir = test_dir("delta_dirsync_once_store");
    // Keep the WAL outside the store directory: a reclaim rewrites the WAL and
    // syncs its own parent, which must not be confused with the log's entry.
    let wal = test_dir("delta_dirsync_once_wal").join("wal.bin");
    let writer = PackfileStorage::open(store_dir.clone()).unwrap();
    writer.enable_journal(&wal).unwrap();
    writer.journal().unwrap().set_reclaim_trigger_len(1);
    let put = |i: u8| {
        writer
            .put(
                &[0x4Eu8; 16],
                &[i; 16],
                &NodeData::new(bytes::Bytes::from(vec![i; 16])),
            )
            .unwrap();
    };
    // The first sync has no checkpoint base, so it rewrites one and rotates
    // onto a fresh delta epoch; the second writes the epoch's first durable
    // coverage batch and therefore syncs its directory entry.
    put(1);
    writer.sync().unwrap();
    put(2);
    writer.sync().unwrap();
    let before = writer.durable_coverage();
    let appends = writer.stats().delta_appends;
    assert!(before > 0, "the first durable coverage batch reported");

    crate::shard::fail_directory_sync_after(&store_dir, 0);
    put(3);
    writer
        .sync()
        .expect("the durable directory entry needs no second sync");
    assert!(
        writer.durable_coverage() > before,
        "the coverage batch advanced without a directory sync"
    );
    assert!(
        writer.stats().delta_appends > appends,
        "the advancing claim came from a delta coverage batch, not a checkpoint"
    );
    crate::shard::clear_directory_sync_failure(&store_dir);
}

#[test]
fn slots_only_reopen_counts_identity_reads_for_a_tag_collision() {
    let dir = test_dir("slots_only_identity_reads");
    let collection = [0x7Au8; 16];

    // Keep the first twelve bytes equal, as in the old lossy-index collision
    // regression. BucketIndex fingerprints the full hash, so these remain
    // separate keys without a frame identity read.
    let mut first = [0u8; 16];
    first[..8].copy_from_slice(&[0x11; 8]);
    first[8..12].copy_from_slice(&[0x22; 4]);
    first[12..].copy_from_slice(&[0x33; 4]);
    let mut second = first;
    second[12..].copy_from_slice(&[0x44; 4]);

    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &collection,
            &first,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    store.sync_all().unwrap();
    store.force_index_checkpoint().unwrap();
    drop(store);

    // A checkpoint contains the collection's persisted index slots.
    let checkpoint =
        crate::index::checkpoint::read_checkpoint(&PackfileStorage::index_checkpoint_path(&dir))
            .expect("forced checkpoint is readable");
    assert!(
        checkpoint
            .collections
            .iter()
            .any(|loaded| loaded.collection_id == collection),
        "the forced checkpoint must contain this collection"
    );

    let store = PackfileStorage::open(dir.clone()).unwrap();
    assert_eq!(
        store.stats().index_identity_reads,
        0,
        "opening does not read identities"
    );

    store
        .put(
            &collection,
            &second,
            &NodeData::new(bytes::Bytes::from_static(b"second")),
        )
        .unwrap();

    assert_eq!(
        store.stats().index_identity_reads,
        0,
        "different bucket fingerprints must not trigger an identity read"
    );
    assert_eq!(
        store
            .get(&collection, &first)
            .unwrap()
            .map(|node| node.bytes),
        Some(bytes::Bytes::from_static(b"first")),
        "the colliding predecessor must still resolve"
    );
    assert_eq!(
        store
            .get(&collection, &second)
            .unwrap()
            .map(|node| node.bytes),
        Some(bytes::Bytes::from_static(b"second"))
    );
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn slots_only_delta_snapshot_is_short_and_replays() {
    let dir = test_dir("slots_only_delta_snapshot");
    let collection = [0x6Du8; 16];
    let ids: Vec<[u8; 16]> = (0..200u8).map(distinct_id).collect();
    let entries: Vec<([u8; 16], NodeData)> = ids
        .iter()
        .map(|id| (*id, NodeData::from_slice(b"payload")))
        .collect();

    let store = PackfileStorage::open(dir.clone()).unwrap();
    store.put_many(&collection, &entries).unwrap();
    // Baseline slots-only checkpoint gives the delta log a continuable base.
    store.sync_all().unwrap();

    // Promote the collection to a whole-index snapshot in the delta log.
    store.invalidate_delta_log(&collection);
    // A write marks the checkpoint dirty so the next sync takes the delta
    // path; the snapshot serialized at sync time includes this record.
    let extra = distinct_id(0xFE);
    store
        .put(
            &collection,
            &extra,
            &NodeData::new(bytes::Bytes::from_static(b"extra")),
        )
        .unwrap();
    store.sync_all().unwrap();

    let (len, _memory, capacity) = store
        .collection_index_info(&collection)
        .expect("collection");
    assert_eq!(len, ids.len() + 1);
    let capacity_bytes = u64::from(capacity);
    let short_blob = 8 + capacity_bytes * 8;
    let full_blob = 8 + capacity_bytes * 24;
    let delta_bytes: u64 = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(crate::index::delta::INDEX_DELTA_FILE)
        })
        .map(|entry| entry.metadata().map_or(0, |m| m.len()))
        .sum();
    assert!(
        delta_bytes > short_blob,
        "the batch must carry the snapshot: {delta_bytes} bytes"
    );
    assert!(
        delta_bytes < full_blob,
        "the snapshot must use the short form: {delta_bytes} bytes, full form is {full_blob}"
    );
    drop(store);

    // Replay must accept the short snapshot and keep every record.
    let store = PackfileStorage::open(dir.clone()).unwrap();
    for id in ids.iter().chain(std::iter::once(&extra)) {
        assert!(
            store.get(&collection, id).unwrap().is_some(),
            "replayed snapshot lost a record"
        );
    }
    assert_eq!(
        store.stats().index_identity_reads,
        0,
        "opening must not read identities"
    );

    // The replayed collection is slots-only, so an overwrite hydrates from the
    // frame exactly as a short checkpoint does.
    let before = store.stats().index_identity_reads;
    store
        .put(
            &collection,
            &ids[0],
            &NodeData::new(bytes::Bytes::from_static(b"again")),
        )
        .unwrap();
    assert_eq!(
        store.stats().index_identity_reads,
        before + 1,
        "a replayed slots-only snapshot must hydrate on the first overwrite"
    );
    drop(store);
    fs::remove_dir_all(&dir).ok();
}

/// Resident recovery can fall back to a full pack scan when the checkpoint is
/// damaged or missing. That scan must also honor the fence.
#[test]
fn resident_full_scan_keeps_delete_recreate_fence() {
    let dir = test_dir("resident_full_scan_fence");
    let old = distinct_id(5);
    let new = distinct_id(6);

    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &old,
            &NodeData::new(bytes::Bytes::from_static(b"old generation")),
        )
        .unwrap();
    store
        .put(
            &OTHER_COLLECTION,
            &distinct_id(9),
            &NodeData::new(bytes::Bytes::from_static(b"survivor")),
        )
        .unwrap();
    store.sync_all().unwrap();
    store.delete_collection(&TEST_COLLECTION).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &new,
            &NodeData::new(bytes::Bytes::from_static(b"new generation")),
        )
        .unwrap();
    store.sync_all().unwrap();
    drop(store);

    fs::remove_file(PackfileStorage::index_checkpoint_path(&dir)).unwrap();
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert!(
        reopened.get(&TEST_COLLECTION, &old).unwrap().is_none(),
        "a resident full-scan recovery must not resurrect the deleted generation"
    );
    assert!(reopened.get(&TEST_COLLECTION, &new).unwrap().is_some());
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "multi-reader")]
/// Child half of [`a_second_process_reads_a_committed_record_before_its_pack_is_published`].
///
/// Opens the writer's store read-only and reads through the shared-WAL
/// read-committed overlay. It must observe the committed record even though the
/// writer's pack is still staged and no canonical pack exists yet.
#[test]
fn second_process_wal_reader_child() {
    use crate::layout::ShardType;

    let Ok(root) = std::env::var("MTXDB_STAGED_READER_ROOT") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let reader = PackfileStorage::open_read_committed_shared(
        root.join("state"),
        root.join("shared.wal"),
        ShardType::State,
    )
    .unwrap();
    let got = reader
        .get_read_committed(&TEST_COLLECTION, &[distinct_id(42)])
        .unwrap();
    let got = got[0]
        .as_ref()
        .expect("a committed record must be visible through the WAL overlay");
    assert_eq!(got.bytes.as_ref(), b"staged-visible");
    std::fs::write(root.join("child-read"), b"visible").unwrap();
}

#[cfg(feature = "multi-reader")]
/// A real second process sees a committed record through the shared-WAL overlay
/// while the writer's pack is still staged, then the record and its collection
/// version survive publication and WAL reclaim.
#[test]
fn a_second_process_reads_a_committed_record_before_its_pack_is_published() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let root = test_dir("staged_second_process_reader");
    let wal = root.join("shared.wal");
    let store_dir = root.join("state");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let store = PackfileStorage::open(store_dir.clone()).unwrap();
    store
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(42),
            &NodeData::new(bytes::Bytes::from_static(b"staged-visible")),
        )
        .unwrap();
    // Only the WAL group is durable; the first pack has no canonical name.
    coordinator.sync().unwrap();
    let canonical_packs = fs::read_dir(&store_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "pack"))
        .count();
    assert_eq!(canonical_packs, 0, "the pack must still be staged");
    let expected_version = coordinator.collection_version(ShardType::State, &TEST_COLLECTION);

    let output = std::process::Command::new(crate::io::test_binary_path())
        .args([
            "--exact",
            "packfile::storage::tests::second_process_wal_reader_child",
            "--test-threads=1",
        ])
        .env("MTXDB_STAGED_READER_ROOT", &root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "second-process reader failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(root.join("child-read")).unwrap(),
        b"visible",
        "the child must actually perform the overlay read"
    );

    // Publish the pack, then checkpoint so coverage reclaims the WAL group.
    store.sync_all().unwrap();
    drop(store);
    drop(coordinator);
    let (journal, scan) = Journal::open_shared(&wal).unwrap();
    assert!(
        scan.groups.is_empty(),
        "the checkpoint must reclaim the WAL group"
    );
    let recovered = Arc::new(JournalCoordinator::new(journal, &scan));
    let reopened = PackfileStorage::open(store_dir.clone()).unwrap();
    reopened
        .enable_shared_journal(Arc::clone(&recovered), ShardType::State)
        .unwrap();
    let got = reopened
        .get(&TEST_COLLECTION, &distinct_id(42))
        .unwrap()
        .expect("the published pack serves the record without the WAL");
    assert_eq!(got.bytes.as_ref(), b"staged-visible");
    assert_eq!(
        recovered.collection_version(ShardType::State, &TEST_COLLECTION),
        expected_version,
        "the exact collection version survives reclaim"
    );
}

#[test]
fn a_failed_publication_does_not_advance_coverage_until_retry() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let root = test_dir("failed_publication_coverage");
    let wal = root.join("shared.wal");
    let store_dir = root.join("state");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let store = PackfileStorage::open(store_dir.clone()).unwrap();
    store
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(7),
            &NodeData::new(bytes::Bytes::from_static(b"owed-publication")),
        )
        .unwrap();
    // The WAL group is acknowledged, but the pack is still staged.
    coordinator.sync().unwrap();
    assert_eq!(store.durable_coverage(), 0);

    // Fail the directory barrier that completes publication. The checkpoint
    // may report the failure best-effort, but no coverage may be claimed from
    // the unpublished name.
    crate::shard::fail_directory_sync_after(&store_dir, 0);
    store
        .sync_all()
        .expect("checkpoint persistence is best-effort; the WAL still holds the group");
    assert_eq!(
        store.durable_coverage(),
        0,
        "no coverage may advance while publication is incomplete"
    );

    crate::shard::clear_directory_sync_failure(&store_dir);
    store.sync_all().unwrap();
    assert!(
        store.durable_coverage() > 0,
        "the retry publishes the pack and records its coverage"
    );
    drop(store);
    drop(coordinator);

    let (_, scan) = Journal::open_shared(&wal).unwrap();
    assert!(
        scan.groups.is_empty(),
        "withheld coverage must keep the group; the retry then reclaims it"
    );
}

/// Child half of [`versions_fsync_precedes_wal_reclaim_crash_safe`]: write,
/// commit the WAL, then force a checkpoint and die after the versions fsync but
/// before `journal.lsn` and reclaim.
#[test]
fn versions_crash_child() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let Ok(root) = std::env::var("MTXDB_VERSIONS_CRASH_DIR") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let wal = root.join("shared.wal");
    let store_dir = root.join("store");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let store = PackfileStorage::open_with_max_shard_bytes(store_dir, 48 * 1024).unwrap();
    store
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    fill_incompressible(&store, &TEST_COLLECTION, 10_000, 120);
    coordinator.sync().unwrap();
    let (_, version) = store
        .get_with_collection_version(&TEST_COLLECTION, &[distinct_id(255)])
        .unwrap();
    let coverage = coordinator.committed_lsn_for_pool(ShardType::State);
    std::fs::write(root.join("expected.txt"), format!("{version} {coverage}")).unwrap();
    // The crash point fires inside the checkpoint tail.
    store.force_index_checkpoint().unwrap();
    unreachable!("the child must exit at the versions crash point");
}

#[test]
fn ordered_point_mapping_survives_growth_unmap_and_repack() {
    let dir = test_dir("ordered_point_mapping_lifecycle");
    let store = PackfileStorage::open(dir).unwrap();
    let first = distinct_id(71);
    let second = distinct_id(72);
    store.set_point_random_mmap(true);

    store
        .put(
            &TEST_COLLECTION,
            &first,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    store.generation(&TEST_COLLECTION).unwrap().cache.clear();
    assert_eq!(
        store
            .get(&TEST_COLLECTION, &first)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"first"
    );
    let shard = store.shards.all_shards().into_iter().next().unwrap().1;
    assert!(
        shard.mmap.read().is_none(),
        "point reads must not create the sequential mapping"
    );
    store.generation(&TEST_COLLECTION).unwrap().cache.clear();
    assert!(store
        .get_read_committed(&TEST_COLLECTION, &[first])
        .unwrap()[0]
        .is_some());
    assert!(
        shard.mmap.read().is_none(),
        "single-ID committed fallback must use the point mapping"
    );

    store
        .put(
            &TEST_COLLECTION,
            &second,
            &NodeData::new(bytes::Bytes::from_static(b"second")),
        )
        .unwrap();
    store.generation(&TEST_COLLECTION).unwrap().cache.clear();
    assert_eq!(
        store
            .get(&TEST_COLLECTION, &second)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"second"
    );
    assert!(
        shard.mmap.read().is_none(),
        "growth must not create the unused sequential mapping"
    );

    assert!(store.unmap_shards() > 0);
    store.generation(&TEST_COLLECTION).unwrap().cache.clear();
    assert!(store.get(&TEST_COLLECTION, &first).unwrap().is_some());

    store
        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
        .unwrap();
    store.generation(&TEST_COLLECTION).unwrap().cache.clear();
    for id in [first, second] {
        assert!(store.get(&TEST_COLLECTION, &id).unwrap().is_some());
    }
}

#[test]
fn ordered_index_point_mapping_leaves_event_bodies_sequential() {
    let dir = test_dir("ordered_index_point_mapping_scope");
    let store = PackfileStorage::open(dir).unwrap();
    let body_collection = [0x62; 16];
    let body_id = distinct_id(213);
    store
        .put(
            &body_collection,
            &body_id,
            &NodeData::new(bytes::Bytes::from_static(b"event body")),
        )
        .unwrap();

    let scope = [0x63; 16];
    let index = crate::ordered_index::OrderedIndex::<_, crate::ordered_index::ScopedSeqKey>::open(
        &store,
        "point_mapping_scope_test",
    );
    index
        .build(&[crate::ordered_index::ScopedSeqKey::new(
            scope,
            1,
            0,
            distinct_id(214),
            [0; 32],
        )])
        .unwrap();
    store.sync_all().unwrap();
    store
        .generation(&index.collection_id())
        .unwrap()
        .cache
        .clear();
    store.generation(&body_collection).unwrap().cache.clear();
    store.set_point_random_mmap_index(true);

    assert_eq!(index.page(&scope, None, true, 4).unwrap().entries.len(), 1);
    let shard = store.shards.all_shards().into_iter().next().unwrap().1;
    assert!(
        shard.mmap.read().is_none(),
        "ordered-index reads should use the point mapping only"
    );

    assert!(store.get(&body_collection, &body_id).unwrap().is_some());
    assert!(
        shard.mmap.read().is_some(),
        "body reads should retain the normal mapping in index-only mode"
    );

    let _ = store.unmap_shards();
    store.generation(&body_collection).unwrap().cache.clear();
    store.set_point_random_mmap(true);
    assert!(store.get(&body_collection, &body_id).unwrap().is_some());
    assert!(
        shard.mmap.read().is_none(),
        "the global point setting should still cover body reads"
    );
}

#[test]
fn ordered_point_reads_survive_concurrent_growth_and_repack() {
    let dir = test_dir("ordered_point_mapping_concurrent");
    let store = PackfileStorage::open(dir).unwrap();
    let fixed = distinct_id(91);
    store
        .put(
            &TEST_COLLECTION,
            &fixed,
            &NodeData::new(bytes::Bytes::from_static(b"fixed")),
        )
        .unwrap();
    store.generation(&TEST_COLLECTION).unwrap().cache.clear();
    store.set_point_random_mmap(true);
    let latest = std::sync::atomic::AtomicUsize::new(0);

    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            while latest.load(Ordering::Acquire) < 80 {
                let value = store.get(&TEST_COLLECTION, &fixed).unwrap().unwrap();
                assert_eq!(value.bytes.as_ref(), b"fixed");
                let published = latest.load(Ordering::Acquire);
                if published > 0 {
                    let id = distinct_id(u8::try_from(published - 1).unwrap());
                    assert_eq!(
                        store
                            .get(&TEST_COLLECTION, &id)
                            .unwrap()
                            .unwrap()
                            .bytes
                            .len(),
                        128
                    );
                }
                std::thread::yield_now();
            }
        });
        let writer = scope.spawn(|| {
            for number in 0..80u8 {
                let id = distinct_id(number);
                store
                    .put(
                        &TEST_COLLECTION,
                        &id,
                        &NodeData::new(bytes::Bytes::from(vec![number; 128])),
                    )
                    .unwrap();
                latest.store(usize::from(number) + 1, Ordering::Release);
                if number % 20 == 19 {
                    store
                        .repack_collection_reachable(&TEST_COLLECTION, |_hash, _data| Vec::new())
                        .unwrap();
                }
            }
        });
        reader.join().unwrap();
        writer.join().unwrap();
    });
}

fn rewrite_test_key(i: u8) -> [u8; 16] {
    [0x80u8.wrapping_add(i); 16]
}

fn rewrite_test_value(i: u8) -> Vec<u8> {
    vec![i; 8]
}

/// Read every committed key and record each successful read's nanosecond
/// interval, returning them for the rewrite-overlap check.
fn rewrite_test_reader(
    reader: &PackfileStorage,
    phase: &crate::journal::RewritePhase,
    committed: &AtomicU64,
    stop: &AtomicBool,
    verified: &AtomicUsize,
    collection: [u8; 16],
) -> Vec<(u64, u64)> {
    let mut intervals = Vec::new();
    while !stop.load(Ordering::Acquire) {
        let done = committed.load(Ordering::Acquire);
        if done == 0 {
            std::thread::yield_now();
            continue;
        }
        // Keys 0..done are committed and synced; read them all.
        let count = u8::try_from(done).unwrap();
        let keys: Vec<_> = (0..count).map(rewrite_test_key).collect();
        loop {
            let start = phase.now_ns();
            let got = reader.get_read_committed(&collection, &keys);
            let end = phase.now_ns();
            match got {
                Ok(values) => {
                    for (i, value) in values.iter().enumerate() {
                        let i = u8::try_from(i).unwrap();
                        assert_eq!(
                            value.as_ref().map(|d| d.bytes.to_vec()),
                            Some(rewrite_test_value(i)),
                            "key {i} must stay readable across a rewrite"
                        );
                    }
                    verified.fetch_add(1, Ordering::Relaxed);
                    intervals.push((start, end));
                    break;
                }
                Err(StorageError::WouldBlock(_)) => std::thread::yield_now(),
                Err(err) => panic!("unexpected read error: {err}"),
            }
        }
    }
    intervals
}

/// Readers verify every committed key while the writer reclaims repeatedly, so
/// each reclaim rewrites and renames the WAL segment under them. The reclaim is
/// driven deterministically rather than by the fixture's reclaim trigger: the
/// journal group is made durable, then a forced checkpoint makes the packs
/// durable and reclaims through the group. A test-only recorder timestamps each
/// rewrite window, and the test requires that at least one read's own time
/// interval intersects one of those windows, so the coverage is not vacuous. A
/// transient `WouldBlock` is retried.
#[test]
fn committed_reads_stay_correct_across_repeated_segment_rewrites() {
    const ROUNDS: u8 = 120;
    // A checkpoint and its reclaim cost a real fsync; batch a few rounds so
    // the test spends its time under readers instead of in barriers. Every
    // batch still commits and reclaims, so the segment is rewritten throughout.
    const ROUNDS_PER_BARRIER: u8 = 3;
    let ReclaimFixture {
        writer,
        reader,
        wal,
        collection,
        ..
    } = open_reclaim_fixture("reads_across_rewrites");
    let phase = writer.journal().unwrap().rewrite_phase();
    let committed = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let verified = AtomicUsize::new(0);

    let mut last_base = Journal::scan_read_only(&wal).unwrap().base_lsn;
    let mut base_moves = 0usize;
    let read_intervals: Vec<(u64, u64)> = std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for _ in 0..3 {
            let reader = Arc::clone(&reader);
            let phase = Arc::clone(&phase);
            let committed = &committed;
            let stop = &stop;
            let verified = &verified;
            workers.push(scope.spawn(move || {
                rewrite_test_reader(&reader, &phase, committed, stop, verified, collection)
            }));
        }
        for i in 0..ROUNDS {
            writer
                .put(
                    &collection,
                    &rewrite_test_key(i),
                    &NodeData::new(bytes::Bytes::from(rewrite_test_value(i))),
                )
                .unwrap();
            let round = i + 1;
            if round % ROUNDS_PER_BARRIER == 0 || round == ROUNDS {
                // The WAL group is durable now; the forced checkpoint makes the
                // packs durable and reclaims through it, rewriting the segment.
                writer.journal().unwrap().sync().unwrap();
                writer.force_index_checkpoint().unwrap();
                committed.store(u64::from(round), Ordering::Release);
                let base = Journal::scan_read_only(&wal).unwrap().base_lsn;
                if base != last_base {
                    base_moves += 1;
                    last_base = base;
                }
            }
        }
        stop.store(true, Ordering::Release);
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    });
    let windows = phase.windows();
    assert!(
        !windows.is_empty(),
        "the run must record at least one rewrite window"
    );
    let overlapped = read_intervals
        .iter()
        .filter(|(read_start, read_end)| {
            windows
                .iter()
                .any(|(start, end)| read_start <= end && start <= read_end)
        })
        .count();
    assert!(
        base_moves >= usize::from(ROUNDS) / 4,
        "the segment must be rewritten repeatedly, saw {base_moves} base moves"
    );
    assert!(
        verified.load(Ordering::Relaxed) > 0,
        "readers must verify reads"
    );
    assert!(
        overlapped > 0,
        "no read interval intersected a rewrite window ({} reads, {} windows)",
        read_intervals.len(),
        windows.len()
    );
}

/// A held `ReadSnapshot` delays writers on the same handle: `put` takes the
/// snapshot gate, so it completes only after the snapshot drops. This pins the
/// cost the type's doc warns about, so a change that removes the delay (or
/// makes it unbounded) shows up here. Reads on the pinned handle are not part
/// of this: they share the overlay and are covered by the reclaim tests. It
/// pins the blocking behavior, not its typical cost; `read_snapshot_pin_latency`
/// measures how long snapshots are actually held.
#[test]
fn a_held_read_snapshot_delays_a_put_until_it_drops() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::Duration;

    let dir = test_dir("snapshot_write_delay");
    let store = Arc::new(PackfileStorage::open(dir.clone()).unwrap());
    let collection = [0x4Du8; 16];
    store
        .put(
            &collection,
            &[1u8; 16],
            &NodeData::new(bytes::Bytes::from_static(b"seed")),
        )
        .unwrap();

    let snapshot = store.read_snapshot().unwrap();
    let put_finished = Arc::new(AtomicBool::new(false));
    let (attempting_tx, attempting_rx) = std::sync::mpsc::channel();
    let writer = {
        let store = Arc::clone(&store);
        let put_finished = Arc::clone(&put_finished);
        std::thread::spawn(move || {
            attempting_tx.send(()).unwrap();
            store
                .put(
                    &collection,
                    &[2u8; 16],
                    &NodeData::new(bytes::Bytes::from_static(b"next")),
                )
                .unwrap();
            put_finished.store(true, Ordering::Release);
        })
    };

    // The writer is about to call `put`; the hold below then gives it time to
    // reach the gate. This cannot prove arrival without a hook after the lock,
    // but it rules out the thread not having started before the snapshot drops.
    attempting_rx.recv().unwrap();
    let hold = Duration::from_millis(150);
    std::thread::sleep(hold);
    assert!(
        !put_finished.load(Ordering::Acquire),
        "a put must wait while a snapshot holds the gate"
    );
    drop(snapshot);
    writer.join().unwrap();
    assert!(
        put_finished.load(Ordering::Acquire),
        "the put completes once the snapshot drops"
    );
    drop(store);
    let _ = fs::remove_dir_all(&dir);
}

/// A read completes while a reclaim is paused inside its critical section
/// (sync and journal locks held, segment not yet rewritten), so ordinary
/// committed reads are not blocked by a reclaim in progress.
#[test]
fn read_committed_completes_inside_a_paused_reclaim() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    let ReclaimFixture {
        writer,
        reader,
        collection,
        seed_key,
        ..
    } = open_reclaim_fixture("read_committed_inside_reclaim");
    let journal = writer.journal().unwrap();

    let entered = Arc::new(AtomicUsize::new(0));
    let reads_inside = Arc::new(AtomicUsize::new(0));
    let hook = {
        let reader = Arc::clone(&reader);
        let entered = Arc::clone(&entered);
        let reads_inside = Arc::clone(&reads_inside);
        Arc::new(move || {
            entered.fetch_add(1, Ordering::SeqCst);
            // The reclaim thread holds the journal locks here. Run the reads
            // on another thread and require them to finish, not just start.
            let reader = Arc::clone(&reader);
            let done = std::thread::spawn(move || {
                let mut ok = 0;
                for _ in 0..50 {
                    match reader.get_read_committed(&collection, &[seed_key]) {
                        Ok(values) => {
                            assert_eq!(
                                values[0].as_ref().map(|d| d.bytes.as_ref()),
                                Some(&b"seed"[..])
                            );
                            ok += 1;
                        }
                        Err(StorageError::WouldBlock(_)) => {}
                        Err(err) => panic!("unexpected read error: {err}"),
                    }
                }
                ok
            });
            reads_inside.fetch_add(done.join().unwrap(), Ordering::SeqCst);
        })
    };
    journal.set_reclaim_hook(Some(hook));

    writer
        .put(
            &collection,
            &[0x80u8; 16],
            &NodeData::new(bytes::Bytes::from_static(&[0u8; 8])),
        )
        .unwrap();
    writer.sync().unwrap();

    assert!(
        entered.load(Ordering::SeqCst) >= 1,
        "the reclaim hook must run"
    );
    assert!(
        reads_inside.load(Ordering::SeqCst) > 0,
        "reads must complete while a reclaim holds its locks"
    );
}

/// Every combination of absent, previous and new for the three files a
/// checkpoint replaces (`index.checkpoint`, `index.versions`, `journal.lsn`):
/// the states a crash can leave when their directory entries are made durable
/// by fewer barriers than renames. Recovery must read coverage that is never
/// above what the surviving files back, and a valid `index.versions` must
/// decide it however `journal.lsn` looks: that is what lets the checkpoint and
/// versions renames share one directory sync and `journal.lsn` follow it.
#[test]
fn recovery_coverage_is_safe_for_every_combination_of_the_checkpoint_files() {
    const PREVIOUS: u64 = 100;
    const NEW: u64 = 200;
    // 0 = absent, 1 = the previous checkpoint's file, 2 = the new one's.
    let lsn_of = |state: usize| match state {
        1 => Some(PREVIOUS),
        2 => Some(NEW),
        _ => None,
    };
    for checkpoint in 0..3_usize {
        for versions in 0..3_usize {
            for journal_lsn in 0..3_usize {
                let dir = test_dir(&format!(
                    "coverage_matrix_{checkpoint}{versions}{journal_lsn}"
                ));
                if let Some(lsn) = lsn_of(checkpoint) {
                    crate::index::checkpoint::write_checkpoint(
                        &PackfileStorage::index_checkpoint_path(&dir),
                        0xfeed,
                        lsn,
                        0,
                        &[],
                        &[],
                        &[],
                    )
                    .unwrap();
                }
                if let Some(lsn) = lsn_of(versions) {
                    crate::index::versions::write_versions(
                        &PackfileStorage::index_versions_path(&dir),
                        &[],
                        lsn,
                    )
                    .unwrap();
                }
                if let Some(lsn) = lsn_of(journal_lsn) {
                    std::fs::write(PackfileStorage::journal_lsn_path(&dir), lsn.to_le_bytes())
                        .unwrap();
                }
                let got = PackfileStorage::read_journal_lsn(&dir);
                let checkpoint_coverage = lsn_of(checkpoint).unwrap_or(0);
                let journal_coverage = lsn_of(journal_lsn).unwrap_or(0);
                let expected = match lsn_of(versions) {
                    // A valid versions file decides; `journal.lsn` cannot raise it.
                    Some(versions_coverage) => versions_coverage.max(checkpoint_coverage),
                    // Without one, `journal.lsn` is trusted. A checkpoint writer
                    // makes the versions file durable before `journal.lsn`, so
                    // this row (a new `journal.lsn` with no versions and an older
                    // checkpoint) cannot be left by a crash while the versions
                    // and checkpoint renames are durable before it.
                    None => journal_coverage.max(checkpoint_coverage),
                };
                assert_eq!(
                    got, expected,
                    "checkpoint={checkpoint} versions={versions} journal.lsn={journal_lsn}"
                );
                // However the files are combined, nothing reads above the newest
                // coverage any of them was written with.
                assert!(got <= NEW);
                // A new `journal.lsn` beside a valid versions file never raises
                // the coverage past what the versions and checkpoint carry.
                if journal_lsn == 2 && versions != 0 {
                    assert_eq!(got, lsn_of(versions).unwrap().max(checkpoint_coverage));
                }
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }
}

/// Retiring the previous delta epoch must never unlink the epoch now in use. A
/// checkpoint taken with the packs unchanged has the same fingerprint as its
/// predecessor, so the previous epoch's file is the live one; a different
/// fingerprint is retired as before, and no previous epoch is a no-op.
#[test]
fn retiring_a_delta_epoch_never_unlinks_the_live_log() {
    let dir = test_dir("retire_live_epoch");
    let previous = PackfileStorage::delta_path(&dir, 1);
    let live = PackfileStorage::delta_path(&dir, 2);
    std::fs::write(&previous, b"previous epoch").unwrap();
    std::fs::write(&live, b"live epoch").unwrap();

    // Same fingerprint: the "old" epoch is the live one.
    super::retire_delta_epoch_file(&dir, Some(2), 2);
    assert!(live.exists(), "the live epoch's log was unlinked");
    assert!(previous.exists());

    // No previous epoch (opened by a rescan): nothing to retire.
    super::retire_delta_epoch_file(&dir, None, 2);
    assert!(live.exists() && previous.exists());

    // A different fingerprint is the superseded epoch and goes.
    super::retire_delta_epoch_file(&dir, Some(1), 2);
    assert!(!previous.exists(), "the superseded epoch was not retired");
    assert!(live.exists(), "the live epoch's log was unlinked");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn checkpoint_tail_sweeps_rejected_epochs_but_keeps_the_live_epoch() {
    let dir = test_dir("checkpoint_tail_delta_sweep");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let live_fingerprint = 0x22;
    let rejected_fingerprint = 0x11;
    let live_path = PackfileStorage::delta_path(&dir, live_fingerprint);
    let rejected_path = PackfileStorage::delta_path(&dir, rejected_fingerprint);
    fs::write(&rejected_path, b"rejected epoch").unwrap();

    let checkpoint_path = PackfileStorage::index_checkpoint_path(&dir);
    let prepared = PreparedCheckpoint::create(&checkpoint_path)
        .unwrap()
        .write_body(
            &CheckpointWrite {
                fingerprint: live_fingerprint,
                covered_lsn: 0,
                base_delta_seq: 0,
                collections: &[],
                pack_table: &[],
                logical_versions: &[],
                omitted_shards: &crate::index::checkpoint::OmittedShardInventory::default(),
            },
            |_, _| Ok(()),
        )
        .unwrap();
    let (release_tail, wait_for_tail) = std::sync::mpsc::channel();
    let tail = CheckpointTail {
        base_dir: dir.clone(),
        fingerprint: live_fingerprint,
        covered_lsn: None,
        logical_versions: Vec::new(),
        prepared,
        journal: None,
        pool_tag: 0,
        durable_coverage: Arc::new(AtomicU64::new(0)),
        persisted_journal_lsn: Arc::new(AtomicU64::new(0)),
        journal_lsn_lock: Arc::new(parking_lot::Mutex::new(())),
        run_bindings: Arc::new(parking_lot::RwLock::new(HashMap::new())),
        hook: Some(TailHook {
            gate: wait_for_tail,
            fail: false,
        }),
    };
    let worker = std::thread::spawn(move || tail.run());

    // A batch can be appended to the new epoch while the checkpoint tail is
    // waiting. Cleanup must preserve this live path even with no old base
    // fingerprint available to identify a predecessor.
    fs::write(&live_path, b"batch appended during tail").unwrap();
    release_tail.send(()).unwrap();
    worker.join().unwrap().unwrap();

    assert!(!rejected_path.exists());
    assert_eq!(fs::read(&live_path).unwrap(), b"batch appended during tail");
    let _ = fs::remove_dir_all(&dir);
}

/// What a shared-WAL store leaves after its first sync reclaimed the WAL groups
/// that carried its collection versions: the published store directory, the
/// reclaimed WAL, and each collection's record count and logical version.
struct ReclaimedVersions {
    store: PathBuf,
    wal: Vec<u8>,
    expected: [([u8; 16], u64, u64); 2],
}

const VERSIONS_SECOND_COLLECTION: [u8; 16] = [0x77; 16];
const VERSION_FILES: [&str; 3] = ["index.checkpoint", "index.versions", "journal.lsn"];

fn version_test_value(collection: &[u8; 16], i: u8) -> Vec<u8> {
    vec![i ^ collection[0]; 8]
}

/// Commit mutations to two collections, record their logical versions, sync,
/// and capture the published files and the reclaimed WAL.
fn reclaimed_versions_fixture() -> ReclaimedVersions {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let wal_dir = test_dir("versions_reclaim_wal");
    let store_dir = test_dir("versions_reclaim_store");
    let wal = wal_dir.join("shared.wal");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let store = PackfileStorage::open(store_dir.clone()).unwrap();
    store
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    for (collection, count) in [(TEST_COLLECTION, 5_u8), (VERSIONS_SECOND_COLLECTION, 3_u8)] {
        for i in 0..count {
            store
                .put(
                    &collection,
                    &distinct_id(i),
                    &NodeData::new(bytes::Bytes::from(version_test_value(&collection, i))),
                )
                .unwrap();
        }
    }
    coordinator.sync().unwrap();
    let expected = [
        (
            TEST_COLLECTION,
            5_u64,
            coordinator.collection_version(ShardType::State, &TEST_COLLECTION),
        ),
        (
            VERSIONS_SECOND_COLLECTION,
            3_u64,
            coordinator.collection_version(ShardType::State, &VERSIONS_SECOND_COLLECTION),
        ),
    ];
    assert!(
        expected.iter().all(|(_, _, version)| *version > 0),
        "the mutations must have produced versions: {expected:?}"
    );
    assert!(
        !Journal::scan_read_only(&wal).unwrap().groups.is_empty(),
        "before the sync the WAL still holds the groups"
    );
    store.sync_all().unwrap();
    assert!(
        Journal::scan_read_only(&wal).unwrap().groups.is_empty(),
        "the sync reclaimed the covered groups"
    );
    let reclaimed = fs::read(&wal).unwrap();
    let published = copy_store(&store_dir, "versions_reclaim_after");
    for file in VERSION_FILES {
        assert!(published.join(file).exists(), "{file} was not published");
    }
    drop(store);
    drop(coordinator);
    let _ = fs::remove_dir_all(&store_dir);
    let _ = fs::remove_dir_all(&wal_dir);
    ReclaimedVersions {
        store: published,
        wal: reclaimed,
        expected,
    }
}

/// Reopen the published store with only the files in `surviving` (bit 0 the
/// checkpoint, bit 1 the versions file, bit 2 `journal.lsn`) beside the
/// reclaimed WAL; every record and each collection's version, or the open's
/// error.
fn reopen_with_surviving_files(
    fixture: &ReclaimedVersions,
    surviving: u8,
) -> Result<Vec<u64>, String> {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let store = copy_store(&fixture.store, "versions_reclaim_try");
    for (bit, file) in VERSION_FILES.iter().enumerate() {
        if surviving & (1 << bit) == 0 {
            fs::remove_file(store.join(file)).unwrap();
        }
    }
    let wal_dir = test_dir("versions_reclaim_try_wal");
    let wal = wal_dir.join("shared.wal");
    fs::write(&wal, &fixture.wal).unwrap();
    let outcome = (|| -> Result<Vec<u64>, String> {
        let (journal, scan) = Journal::open_shared(&wal).map_err(|error| error.to_string())?;
        let recovered = Arc::new(JournalCoordinator::new(journal, &scan));
        let reopened = PackfileStorage::open(store.clone()).map_err(|error| error.to_string())?;
        reopened
            .enable_shared_journal(Arc::clone(&recovered), ShardType::State)
            .map_err(|error| error.to_string())?;
        for (collection, count, _) in &fixture.expected {
            for i in 0..u8::try_from(*count).unwrap() {
                let got = reopened
                    .get(collection, &distinct_id(i))
                    .map_err(|error| error.to_string())?;
                if got.map(|data| data.bytes.to_vec()) != Some(version_test_value(collection, i)) {
                    return Err(format!("record {i} of {:02x} lost", collection[0]));
                }
            }
        }
        Ok(fixture
            .expected
            .iter()
            .map(|(collection, _, _)| recovered.collection_version(ShardType::State, collection))
            .collect())
    })();
    let _ = fs::remove_dir_all(&store);
    let _ = fs::remove_dir_all(&wal_dir);
    outcome
}

/// Collection versions survive a reclaim: the WAL groups that carried them are
/// dropped once `index.checkpoint`, `index.versions` and `journal.lsn` are
/// published, so what is left on disk must restore every version exactly.
///
/// Every candidate keeps the reclaimed WAL, so the WAL cannot supply a version
/// the files lost, and every combination of which of the three files survive
/// is reopened (the empty combination has its own test below).
///
/// Which states a crash can leave follows from the publication order: the
/// checkpoint and the versions file are renamed and made durable by one
/// directory barrier, then `journal.lsn` is renamed and made durable, and only
/// after that does the WAL rewrite that drops the groups begin. A durable
/// reclaimed WAL therefore implies all three files are durable, so exactly one
/// state is reachable beside it: it must reopen with every record and the exact
/// versions. The others are not states the order leaves. Those that keep a
/// readable baseline (the checkpoint or the versions file) still restore the
/// exact versions; with no baseline left, a surviving `journal.lsn` makes the
/// open refuse with the explicit guard instead of starting from an empty
/// version baseline.
#[test]
fn collection_versions_survive_reclaim_for_every_surviving_file_combination() {
    let fixture = reclaimed_versions_fixture();
    let exact: Vec<u64> = fixture
        .expected
        .iter()
        .map(|(_, _, version)| *version)
        .collect();
    for mask in 1_u8..8 {
        let label = format!("surviving files mask={mask:03b} (checkpoint, versions, lsn)");
        let outcome = reopen_with_surviving_files(&fixture, mask);
        if mask & 0b011 != 0 {
            // The reachable state (all three) and every other combination that
            // keeps a readable baseline restore the exact versions.
            assert_eq!(outcome, Ok(exact.clone()), "{label}");
        } else {
            // Only `journal.lsn` left: coverage claimed, versions unrecoverable.
            let message = outcome.expect_err(&label);
            assert!(
                message.contains("no readable version baseline"),
                "{label}: refused for another reason: {message}"
            );
        }
    }
    let _ = fs::remove_dir_all(&fixture.store);
}

/// With the reclaimed WAL and no version baseline at all (no checkpoint, no
/// versions file, no `journal.lsn`), the store must not open and report every
/// collection at version zero: the WAL groups that carried the versions are
/// gone, so a silent open would turn versions `[5, 8]` into `[0, 0]`.
///
/// Not a state the publication order leaves, but losing the baseline must never
/// reset versions quietly. Nothing in the pool's files then says coverage was
/// ever claimed, so the evidence is the shared WAL's header: each reclaim
/// records, per pool, the newest LSN of history it removed, and a writable open
/// of the pool refuses unless its baseline covers that LSN.
///
/// What a pack-LSN check could not do: it cannot see every case (a collection
/// deletion advances a version without leaving a surviving record), and
/// versions must not be rebuilt from frame LSNs. The header marks are written
/// when the history is dropped, so they do not depend on what survives.
#[test]
fn losing_every_version_baseline_beside_a_reclaimed_wal_fails_closed() {
    let fixture = reclaimed_versions_fixture();
    let outcome = reopen_with_surviving_files(&fixture, 0);
    let _ = fs::remove_dir_all(&fixture.store);
    let message = outcome.expect_err("the open reported versions it could not restore");
    assert!(
        message.contains("no readable version baseline"),
        "refused for another reason: {message}"
    );
}

/// A shared-WAL store for the reclaimed-history tests.
struct SharedWalStore {
    store_dir: PathBuf,
    wal: PathBuf,
    coordinator: Arc<crate::journal::JournalCoordinator>,
    store: PackfileStorage,
}

fn open_shared_wal_store(label: &str) -> SharedWalStore {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let wal = test_dir(&format!("{label}_wal")).join("shared.wal");
    let store_dir = test_dir(&format!("{label}_store"));
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let store = PackfileStorage::open(store_dir.clone()).unwrap();
    store
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    SharedWalStore {
        store_dir,
        wal,
        coordinator,
        store,
    }
}

impl SharedWalStore {
    fn put(&self, collection: &[u8; 16], ids: std::ops::Range<u8>) {
        for i in ids {
            self.store
                .put(
                    collection,
                    &distinct_id(i),
                    &NodeData::new(bytes::Bytes::from(version_test_value(collection, i))),
                )
                .unwrap();
        }
    }

    /// Commit to the WAL, then sync the store: its checkpoint reclaims.
    fn sync_and_reclaim(&self) {
        self.coordinator.sync().unwrap();
        self.store.sync_all().unwrap();
    }
}

/// Reopen the State pool in `store` beside the WAL image `wal`.
fn reopen_state_pool(store: &Path, wal: &[u8]) -> Result<PackfileStorage, String> {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let wal_path = test_dir("reclaimed_history_reopen_wal").join("shared.wal");
    fs::write(&wal_path, wal).unwrap();
    let (journal, scan) = Journal::open_shared(&wal_path).map_err(|error| error.to_string())?;
    let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
    let reopened = PackfileStorage::open(store.to_path_buf()).map_err(|error| error.to_string())?;
    reopened
        .enable_shared_journal(coordinator, ShardType::State)
        .map_err(|error| error.to_string())?;
    Ok(reopened)
}

fn remove_baseline_files(store: &Path) {
    for file in VERSION_FILES {
        let _ = fs::remove_file(store.join(file));
    }
}

/// Remove every delta log, the third place collection versions can survive a
/// reclaim now that coverage batches carry a version table.
fn remove_delta_logs(store: &Path) {
    for entry in fs::read_dir(store).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.starts_with("index.delta.") {
            let _ = fs::remove_file(store.join(&name));
        }
    }
}

fn assert_refuses_without_a_baseline(outcome: &Result<PackfileStorage, String>, what: &str) {
    match outcome {
        Ok(_) => panic!("{what}: the store opened without a version baseline"),
        Err(message) => assert!(
            message.contains("no readable version baseline"),
            "{what}: refused for another reason: {message}"
        ),
    }
}

/// A readable but stale baseline loses versions too: after a second reclaim the
/// WAL has dropped history newer than the first checkpoint and versions file
/// cover, so putting those older files back must refuse, while the current ones
/// open.
#[test]
fn a_stale_version_baseline_beside_a_newer_reclaim_fails_closed() {
    use crate::journal::Journal;
    use crate::layout::ShardType;

    let shared = open_shared_wal_store("stale_baseline");
    // Every sync must reclaim, or the second one only appends a delta and the
    // first baseline is not stale.
    shared.coordinator.set_reclaim_trigger_len(1);
    shared.put(&TEST_COLLECTION, 0..3);
    shared.sync_and_reclaim();
    let first_files = copy_store(&shared.store_dir, "stale_baseline_first");
    let first_mark = shared
        .coordinator
        .reclaimed_history_through(ShardType::State);
    shared.put(&TEST_COLLECTION, 3..6);
    shared.sync_and_reclaim();
    assert!(
        Journal::scan_read_only(&shared.wal)
            .unwrap()
            .groups
            .is_empty(),
        "the second sync reclaimed"
    );
    assert!(
        shared
            .coordinator
            .reclaimed_history_through(ShardType::State)
            > first_mark,
        "the second reclaim removed newer history than the first baseline covers"
    );
    let wal = fs::read(&shared.wal).unwrap();
    let current = copy_store(&shared.store_dir, "stale_baseline_current");
    let SharedWalStore {
        store, coordinator, ..
    } = shared;
    drop(store);
    drop(coordinator);

    assert!(
        reopen_state_pool(&current, &wal).is_ok(),
        "the current baseline must open"
    );
    for file in VERSION_FILES {
        fs::copy(first_files.join(file), current.join(file)).unwrap();
    }
    // The delta log is version evidence now; drop it so the stale files are
    // all that is left to restore the newer reclaim.
    remove_delta_logs(&current);
    let stale = reopen_state_pool(&current, &wal);
    assert_refuses_without_a_baseline(&stale, "the first sync's baseline");
}

/// A writable open that has to rescan must keep a delta epoch that still
/// covers history the shared WAL has reclaimed.
///
/// `PackfileStorage::open` runs first and `enable_shared_journal` runs after
/// it, so at the moment the open chooses the `FullScan` path the delta epoch is
/// the only durable bridge between the checkpoint and the reclaimed LSN. If
/// the rescan sweeps it first, the baseline check has nothing left to accept
/// and the pool is permanently unopenable even though the epoch was valid.
#[test]
fn a_full_scan_open_keeps_the_reclaimed_version_baseline() {
    use crate::journal::Journal;
    use crate::layout::ShardType;

    let shared = open_shared_wal_store("full_scan_keeps_baseline");
    // Force the second sync to write a coverage delta and reclaim the WAL.
    shared.coordinator.set_reclaim_trigger_len(1);
    shared.put(&TEST_COLLECTION, 0..3);
    shared.sync_and_reclaim();
    shared.put(&TEST_COLLECTION, 3..6);
    shared.sync_and_reclaim();
    assert_eq!(
        Journal::scan_read_only(&shared.wal).unwrap().groups.len(),
        0,
        "the fixture needs a reclaimed WAL"
    );
    let reclaimed = shared
        .coordinator
        .reclaimed_history_through(ShardType::State);
    assert!(reclaimed > 0, "the WAL must have reclaimed state history");
    let has_delta = |dir: &std::path::Path| {
        fs::read_dir(dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("index.delta.")
        })
    };
    assert!(
        has_delta(&shared.store_dir),
        "the fixture needs a delta epoch carrying the reclaimed versions"
    );

    // An unsynced write moves the packs past the checkpoint, so the next
    // writable open rejects the persisted pack table and takes FullScan. The
    // delta epoch still matches the checkpoint.
    shared.put(&TEST_COLLECTION, 6..7);
    let wal = fs::read(&shared.wal).unwrap();
    let current = copy_store(&shared.store_dir, "full_scan_keeps_baseline_current");
    let SharedWalStore {
        store, coordinator, ..
    } = shared;
    drop(store);
    drop(coordinator);

    let wal_path = test_dir("full_scan_keeps_baseline_reopen_wal").join("shared.wal");
    fs::write(&wal_path, &wal).unwrap();
    let (journal, scan) = Journal::open_shared(&wal_path).unwrap();
    let recovered = Arc::new(crate::journal::JournalCoordinator::new(journal, &scan));
    let reopened = match PackfileStorage::open(current.clone()) {
        Ok(store) => store,
        Err(error) => panic!("the pool must open: {error}"),
    };
    assert!(
        has_delta(&current),
        "the rescan deleted the delta epoch before the shared-WAL baseline check"
    );
    reopened
        .enable_shared_journal(Arc::clone(&recovered), ShardType::State)
        .expect("the surviving delta must cover the reclaimed history");
    for i in 0..7_u8 {
        assert!(
            reopened
                .get(&TEST_COLLECTION, &distinct_id(i))
                .unwrap()
                .is_some(),
            "record {i} lost across the rescanned open"
        );
    }
    let version = recovered.collection_version(ShardType::State, &TEST_COLLECTION);
    assert!(
        version >= reclaimed,
        "the restored version {version} stops before the reclaimed LSN {reclaimed}"
    );
}

/// A pool stopped the way a killed or restarted writer leaves it: the WAL was
/// reclaimed past the checkpoint on the strength of a delta coverage batch, and
/// the pack then grew beyond that batch's tail before the process went away, so
/// the next writable open rejects the delta log into a rescan.
struct DeltaOnlyBaseline {
    /// The pool directory as the stopped writer left it.
    files: PathBuf,
    /// The shared WAL image beside it.
    wal: Vec<u8>,
    /// The collection's logical version the stopped writer held.
    version: u64,
    /// Records the pool held, which the reopen must still serve.
    records: u8,
}

fn delta_only_baseline(label: &str) -> DeltaOnlyBaseline {
    use crate::layout::ShardType;

    let shared = open_shared_wal_store(label);
    shared.coordinator.set_reclaim_trigger_len(1);
    shared.put(&TEST_COLLECTION, 0..3);
    shared.sync_and_reclaim();
    // The second sync appends a coverage batch to the delta log and reclaims
    // the WAL past the checkpoint's own coverage.
    shared.put(&TEST_COLLECTION, 3..6);
    shared.sync_and_reclaim();

    let checkpoint_covered = crate::index::checkpoint::read_checkpoint(
        &PackfileStorage::index_checkpoint_path(&shared.store_dir),
    )
    .expect("a checkpoint")
    .covered_lsn;
    let versions_covered = crate::index::versions::read_coverage(
        &PackfileStorage::index_versions_path(&shared.store_dir),
    )
    .unwrap_or(0);
    let reclaimed = shared
        .coordinator
        .reclaimed_history_through(ShardType::State);
    let delta_table = PackfileStorage::delta_version_table(&shared.store_dir)
        .expect("the delta log carries a version table");
    assert!(
        checkpoint_covered.max(versions_covered) < reclaimed,
        "the reclaim must have gone past the checkpoint and versions file \
         ({checkpoint_covered}/{versions_covered} vs {reclaimed}) or the delta is not the baseline"
    );
    assert!(
        delta_table.covered_lsn >= reclaimed,
        "the delta's table must cover the reclaimed history"
    );

    // The pack grows past the delta's tail: committed to the WAL and written
    // to the pack, but no delta batch or checkpoint follows.
    shared.put(&TEST_COLLECTION, 6..8);
    shared.coordinator.sync().unwrap();
    let version = shared
        .coordinator
        .collection_version(ShardType::State, &TEST_COLLECTION);
    let wal = fs::read(&shared.wal).unwrap();
    let files = copy_store(&shared.store_dir, &format!("{label}_stopped"));
    let SharedWalStore {
        store, coordinator, ..
    } = shared;
    drop(store);
    drop(coordinator);
    DeltaOnlyBaseline {
        files,
        wal,
        version,
        records: 8,
    }
}

fn delta_logs(store: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(store)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("index.delta."))
        .collect();
    names.sort();
    names
}

/// The incident this guards: the delta log was the only durable baseline for
/// the reclaimed WAL groups, and the writable open that follows a stop with the
/// pack ahead of the log deleted it (the rescan path) before the baseline check
/// that would have accepted it. Every retry then refused with "no readable
/// version baseline". The open must keep the baseline and serve every record at
/// the exact version.
#[test]
fn a_rescan_open_keeps_the_delta_baseline_beside_a_reclaimed_wal() {
    use crate::layout::ShardType;

    let fixture = delta_only_baseline("rescan_keeps_delta");
    assert!(
        !delta_logs(&fixture.files).is_empty(),
        "the fixture keeps a delta log"
    );

    let reopened = reopen_state_pool(&fixture.files, &fixture.wal)
        .expect("the delta's version table is a readable baseline");
    assert_eq!(
        reopened.open_timings().unwrap().path,
        OpenPath::FullScan,
        "the fixture must exercise the rescan path"
    );
    for i in 0..fixture.records {
        let got = reopened.get(&TEST_COLLECTION, &distinct_id(i)).unwrap();
        assert_eq!(
            got.map(|data| data.bytes.to_vec()),
            Some(version_test_value(&TEST_COLLECTION, i)),
            "record {i} lost"
        );
    }
    drop(reopened);

    // The baseline is durable beyond the delta log now: the file alone covers
    // the reclaimed history, so a later open does not depend on the log.
    let coordinator = {
        let wal = fixture.files.join("again.wal");
        fs::write(&wal, &fixture.wal).unwrap();
        let (journal, scan) = crate::journal::Journal::open_shared(&wal).unwrap();
        Arc::new(crate::journal::JournalCoordinator::new(journal, &scan))
    };
    let covered = crate::index::versions::read_coverage(&PackfileStorage::index_versions_path(
        &fixture.files,
    ))
    .expect("the open persisted index.versions");
    assert!(
        covered >= coordinator.reclaimed_history_through(ShardType::State),
        "index.versions ({covered}) must cover the reclaimed history"
    );
    remove_delta_logs(&fixture.files);
    let without_delta = reopen_state_pool(&fixture.files, &fixture.wal)
        .expect("index.versions alone is now a sufficient baseline");
    assert!(
        without_delta
            .get(&TEST_COLLECTION, &distinct_id(0))
            .unwrap()
            .is_some(),
        "records survive the second open"
    );
    let _ = fixture.version;
    drop(without_delta);
    let _ = fs::remove_dir_all(&fixture.files);
}

fn read_if_present(path: &Path) -> Option<Vec<u8>> {
    fs::read(path).ok()
}

/// Promotion moves the trusted delta table into `index.versions` and keeps the
/// newer coverage and every collection either side knows: a file that already
/// covers more is left alone, an older one is merged with `max`.
#[test]
fn promoting_a_delta_table_merges_and_never_lowers_coverage() {
    let fixture = delta_only_baseline("promote_merge");
    let versions_path = PackfileStorage::index_versions_path(&fixture.files);
    let table = PackfileStorage::delta_version_table(&fixture.files)
        .expect("the fixture's delta carries a table");
    let extra = [0xEE_u8; 16];

    // An older file that knows a collection the table does not, and a higher
    // version of the table's own collection.
    let table_version = table
        .entries
        .iter()
        .find(|(collection, _)| *collection == TEST_COLLECTION)
        .map(|(_, version)| *version)
        .expect("the table names the test collection");
    crate::index::versions::write_versions(
        &versions_path,
        &[(extra, 7), (TEST_COLLECTION, table_version + 100)],
        1,
    )
    .unwrap();
    PackfileStorage::promote_delta_versions(&fixture.files).unwrap();
    let merged = crate::index::versions::read_versions(&versions_path).unwrap();
    assert_eq!(merged.covered_lsn, table.covered_lsn, "coverage advances");
    let get = |collection: &[u8; 16]| {
        merged
            .versions
            .iter()
            .find(|(id, _)| id == collection)
            .map(|(_, version)| *version)
    };
    assert_eq!(
        get(&extra),
        Some(7),
        "a collection only the file knew stays"
    );
    assert_eq!(
        get(&TEST_COLLECTION),
        Some(table_version + 100),
        "the larger version wins"
    );

    // A file that already covers more than the table is left byte for byte.
    crate::index::versions::write_versions(&versions_path, &[(extra, 9)], table.covered_lsn + 10)
        .unwrap();
    let before = fs::read(&versions_path).unwrap();
    PackfileStorage::promote_delta_versions(&fixture.files).unwrap();
    assert_eq!(
        fs::read(&versions_path).unwrap(),
        before,
        "a newer file is never rewritten with an older table"
    );
    let _ = fs::remove_dir_all(&fixture.files);
}

/// A damaged `index.versions` is not an empty baseline: promotion must fail
/// without rewriting it, leaving the existing bytes for an operator or a later
/// repair instead of replacing them with the older delta table.
#[test]
fn promotion_refuses_to_overwrite_a_damaged_versions_file() {
    let fixture = delta_only_baseline("promote_damaged");
    let versions_path = PackfileStorage::index_versions_path(&fixture.files);
    fs::write(&versions_path, b"not a versions snapshot").unwrap();
    let before = fs::read(&versions_path).unwrap();

    let error = PackfileStorage::promote_delta_versions(&fixture.files)
        .expect_err("a damaged baseline must not be promoted over");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{error}");
    assert_eq!(
        fs::read(&versions_path).unwrap(),
        before,
        "the damaged baseline is preserved for repair"
    );
    fs::remove_file(&versions_path).unwrap();
    fs::create_dir(&versions_path).unwrap();
    let error = PackfileStorage::promote_delta_versions(&fixture.files)
        .expect_err("a read failure must not be treated as a missing baseline");
    assert_ne!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
    assert!(
        versions_path.is_dir(),
        "the unreadable baseline is preserved"
    );
    let _ = fs::remove_dir_all(&fixture.files);
}

/// Only a table the reader trusts is promoted: a delta log that does not name
/// the current checkpoint restores nothing, so it must not reach the file.
#[test]
fn promotion_ignores_a_delta_that_does_not_name_the_checkpoint() {
    let fixture = delta_only_baseline("promote_foreign");
    let versions_path = PackfileStorage::index_versions_path(&fixture.files);
    let delta = delta_logs(&fixture.files).pop().expect("a delta log");
    fs::rename(
        fixture.files.join(&delta),
        fixture.files.join("index.delta.00000000deadbeef"),
    )
    .unwrap();
    crate::index::versions::write_versions(&versions_path, &[([0xAA; 16], 1)], 1).unwrap();
    let before = fs::read(&versions_path).unwrap();
    PackfileStorage::promote_delta_versions(&fixture.files).unwrap();
    assert_eq!(fs::read(&versions_path).unwrap(), before);
    let _ = fs::remove_dir_all(&fixture.files);
}

/// A store with no journal, and so no table, is left exactly as it was.
#[test]
fn promotion_is_a_noop_without_a_version_table() {
    let dir = test_dir("promote_noop");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &distinct_id(0),
            &NodeData::from_slice(b"x"),
        )
        .unwrap();
    store.sync_all().unwrap();
    drop(store);
    let versions_path = PackfileStorage::index_versions_path(&dir);
    let before = read_if_present(&versions_path);
    PackfileStorage::promote_delta_versions(&dir).unwrap();
    assert_eq!(read_if_present(&versions_path), before);
    let _ = fs::remove_dir_all(&dir);
}

/// A read-only open writes nothing: it must not promote, and must leave the
/// delta log in place for the writer.
#[test]
fn a_read_only_open_leaves_the_baseline_files_alone() {
    let fixture = delta_only_baseline("promote_read_only");
    let files = ["index.checkpoint", "index.versions", "journal.lsn"];
    let before: Vec<Option<Vec<u8>>> = files
        .iter()
        .map(|file| read_if_present(&fixture.files.join(file)))
        .collect();
    let logs_before = delta_logs(&fixture.files);
    let reader = PackfileStorage::open_read_only(fixture.files.clone()).unwrap();
    drop(reader);
    for (file, expected) in files.iter().zip(&before) {
        assert_eq!(
            &read_if_present(&fixture.files.join(file)),
            expected,
            "a read-only open rewrote {file}"
        );
    }
    assert_eq!(delta_logs(&fixture.files), logs_before);
    let _ = fs::remove_dir_all(&fixture.files);
}

/// When there really is no baseline (the delta log is gone), the open refuses,
/// and the refusal destroys nothing further: the same files are on disk after,
/// so a repair or a retry starts from what the operator had.
#[test]
fn a_refused_open_leaves_every_baseline_file_untouched() {
    let fixture = delta_only_baseline("refused_destroys_nothing");
    remove_delta_logs(&fixture.files);
    let files = ["index.checkpoint", "index.versions", "journal.lsn"];
    let before: Vec<Option<Vec<u8>>> = files
        .iter()
        .map(|file| read_if_present(&fixture.files.join(file)))
        .collect();
    let outcome = reopen_state_pool(&fixture.files, &fixture.wal);
    assert_refuses_without_a_baseline(&outcome, "no delta, stale files");
    drop(outcome);
    for (file, expected) in files.iter().zip(&before) {
        assert_eq!(
            &read_if_present(&fixture.files.join(file)),
            expected,
            "the refused open rewrote {file}"
        );
    }
    let _ = fs::remove_dir_all(&fixture.files);
}

/// The evidence is the history the WAL dropped, not what survives in the packs:
/// a deleted collection leaves no record to find, and losing the baseline must
/// still refuse.
#[test]
fn losing_the_baseline_of_a_deleted_collection_fails_closed() {
    let shared = open_shared_wal_store("deleted_collection");
    shared.put(&TEST_COLLECTION, 0..3);
    shared.coordinator.sync().unwrap();
    shared.store.delete_collection(&TEST_COLLECTION).unwrap();
    shared.sync_and_reclaim();
    let wal = fs::read(&shared.wal).unwrap();
    let published = copy_store(&shared.store_dir, "deleted_collection_published");
    let SharedWalStore {
        store, coordinator, ..
    } = shared;
    drop(store);
    drop(coordinator);

    let intact = reopen_state_pool(&published, &wal).expect("the intact store opens");
    assert_eq!(
        intact.collection_len(&TEST_COLLECTION).unwrap(),
        None,
        "the collection stays deleted"
    );
    drop(intact);
    remove_baseline_files(&published);
    assert_refuses_without_a_baseline(&reopen_state_pool(&published, &wal), "deleted collection");
}

/// Groups newer than the reclaim that survive in the WAL do not show that older
/// history was kept: with the baseline lost they must not let the store open.
#[test]
fn surviving_newer_wal_groups_do_not_hide_a_lost_baseline() {
    let shared = open_shared_wal_store("newer_groups");
    shared.put(&TEST_COLLECTION, 0..3);
    shared.sync_and_reclaim();
    // Newer groups reach the WAL but are not reclaimed.
    shared.put(&TEST_COLLECTION, 3..5);
    shared.coordinator.sync().unwrap();
    let wal = fs::read(&shared.wal).unwrap();
    let files = copy_store(&shared.store_dir, "newer_groups_files");
    let SharedWalStore {
        store, coordinator, ..
    } = shared;
    drop(store);
    drop(coordinator);

    let intact = reopen_state_pool(&files, &wal).expect("the intact store opens");
    drop(intact);
    remove_baseline_files(&files);
    assert_refuses_without_a_baseline(&reopen_state_pool(&files, &wal), "newer groups survive");
}

/// A pool that took no part in the reclaimed history is not refused: one with
/// imported data that never reached the shared WAL, and one that is new and
/// quiet, both have nothing recorded and no baseline to lose.
#[test]
fn imported_and_quiet_pools_open_beside_a_reclaimed_wal() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let shared = open_shared_wal_store("quiet_pools");
    shared.put(&TEST_COLLECTION, 0..3);
    shared.sync_and_reclaim();
    let wal = fs::read(&shared.wal).unwrap();
    let SharedWalStore {
        store, coordinator, ..
    } = shared;
    drop(store);
    drop(coordinator);

    // Imported: data written and synced with no journal at all.
    let imported_dir = test_dir("quiet_pools_imported");
    {
        let imported = PackfileStorage::open(imported_dir.clone()).unwrap();
        for i in 0..3 {
            imported
                .put(
                    &SECOND_COLLECTION,
                    &distinct_id(i),
                    &NodeData::new(bytes::Bytes::from(vec![i; 8])),
                )
                .unwrap();
        }
        imported.sync_all().unwrap();
    }
    remove_baseline_files(&imported_dir);
    let quiet_dir = test_dir("quiet_pools_new");

    let wal_path = test_dir("quiet_pools_reopen_wal").join("shared.wal");
    fs::write(&wal_path, &wal).unwrap();
    let (journal, scan) = Journal::open_shared(&wal_path).unwrap();
    let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
    assert!(
        coordinator.reclaimed_history_through(ShardType::State) > 0,
        "the State pool's history was reclaimed"
    );
    assert_eq!(
        coordinator.reclaimed_history_through(ShardType::EventDag),
        0
    );
    for dir in [imported_dir, quiet_dir] {
        let pool = PackfileStorage::open(dir).unwrap();
        pool.enable_shared_journal(Arc::clone(&coordinator), ShardType::EventDag)
            .expect("a pool with nothing reclaimed opens without a baseline");
    }
}

const GENERATION_OLD: [u8; 16] = [0x61; 16];
const GENERATION_NEW: [u8; 16] = [0x62; 16];

fn put_synced(store: &PackfileStorage, id: &[u8; 16], bytes: &[u8]) {
    store
        .put(&TEST_COLLECTION, id, &NodeData::from_slice(bytes))
        .unwrap();
    store.sync_all().unwrap();
}

#[track_caller]
fn assert_only_new_generation(store: &PackfileStorage, when: &str) {
    assert!(
        store
            .get(&TEST_COLLECTION, &GENERATION_OLD)
            .unwrap()
            .is_none(),
        "{when}: a pre-delete record came back"
    );
    assert!(
        store
            .get(&TEST_COLLECTION, &GENERATION_NEW)
            .unwrap()
            .is_some(),
        "{when}: the recreated record is missing"
    );
}

fn no_edges(_: &[u8; 16], _: &[u8]) -> Vec<[u8; 16]> {
    Vec::new()
}

#[test]
fn resident_recreated_collection_survives_single_repack() {
    let open = |dir: &std::path::Path| {
        PackfileStorage::open_with_max_shard_bytes(dir.to_path_buf(), 8192).unwrap()
    };
    let dir = test_dir("resident_recreate_single_repack");
    let store = open(&dir);
    put_synced(&store, &GENERATION_OLD, b"old generation");
    store.delete_collection(&TEST_COLLECTION).unwrap();
    put_synced(&store, &GENERATION_NEW, b"new generation");
    assert_only_new_generation(&store, "before repack");
    store
        .repack_collection_reachable(&TEST_COLLECTION, no_edges)
        .unwrap();
    assert_only_new_generation(&store, "after repack");
    drop(store);
    assert_only_new_generation(&open(&dir), "after reopen");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn delete_recreate_fence_survives_reopen() {
    let dir = test_dir("delete_recreate_generation_fence");
    let old = distinct_id(3);
    let new = distinct_id(4);
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                &old,
                &NodeData::new(bytes::Bytes::from_static(b"old generation")),
            )
            .unwrap();
        store.sync_all().unwrap();
        store.delete_collection(&TEST_COLLECTION).unwrap();
        store
            .put(
                &TEST_COLLECTION,
                &new,
                &NodeData::new(bytes::Bytes::from_static(b"new generation")),
            )
            .unwrap();
        store.sync_all().unwrap();
    }

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert!(
        reopened.get(&TEST_COLLECTION, &old).unwrap().is_none(),
        "recovery must honor the durable generation fence"
    );
    assert!(reopened.get(&TEST_COLLECTION, &new).unwrap().is_some());
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn batch_repack_does_not_copy_pre_delete_records() {
    let dir = test_dir("batch_repack_delete_recreate_generation_fence");
    let old = distinct_id(5);
    let new = distinct_id(6);
    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &old,
            &NodeData::new(bytes::Bytes::from_static(b"old generation")),
        )
        .unwrap();
    store.sync_all().unwrap();
    store.delete_collection(&TEST_COLLECTION).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &new,
            &NodeData::new(bytes::Bytes::from_static(b"new generation")),
        )
        .unwrap();
    store.sync_all().unwrap();

    store
        .repack_collections_reachable(&[TEST_COLLECTION], |_hash, _data| Vec::new())
        .unwrap();
    assert!(
        store.get(&TEST_COLLECTION, &old).unwrap().is_none(),
        "batch repack must not copy pre-delete records"
    );
    drop(store);
    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert!(reopened.get(&TEST_COLLECTION, &old).unwrap().is_none());
    assert!(reopened.get(&TEST_COLLECTION, &new).unwrap().is_some());
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn writer_delete_recreate_is_not_resurrected_by_reopen() {
    let dir = test_dir("writer_delete_recreate_reopen");
    let old = distinct_id(3);
    let new = distinct_id(4);

    let store = PackfileStorage::open(dir.clone()).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &old,
            &NodeData::new(bytes::Bytes::from_static(b"old generation")),
        )
        .unwrap();
    store
        .put(
            &OTHER_COLLECTION,
            &distinct_id(8),
            &NodeData::new(bytes::Bytes::from_static(b"survivor")),
        )
        .unwrap();
    store.sync_all().unwrap();
    store.delete_collection(&TEST_COLLECTION).unwrap();
    store
        .put(
            &TEST_COLLECTION,
            &new,
            &NodeData::new(bytes::Bytes::from_static(b"new generation")),
        )
        .unwrap();
    store.sync_all().unwrap();
    drop(store);

    let reopened = PackfileStorage::open(dir.clone()).unwrap();
    assert!(
        reopened.get(&TEST_COLLECTION, &old).unwrap().is_none(),
        "a reopen must honor the writer's generation fence"
    );
    assert!(reopened.get(&TEST_COLLECTION, &new).unwrap().is_some());
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn recreate_discards_the_incremental_repack_cursor() {
    let dir = test_dir("recreate_incremental_repack");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    put_synced(&store, &GENERATION_OLD, b"old generation");
    store
        .repack_collection_reachable(&TEST_COLLECTION, no_edges)
        .unwrap();
    store.delete_collection(&TEST_COLLECTION).unwrap();
    put_synced(&store, &GENERATION_NEW, b"new generation");
    store
        .repack_collection_reachable(&TEST_COLLECTION, no_edges)
        .unwrap();
    assert_only_new_generation(&store, "after second repack");
    drop(store);
    assert_only_new_generation(&PackfileStorage::open(dir.clone()).unwrap(), "after reopen");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn batch_repack_does_not_revive_a_deleted_collection() {
    let dir = test_dir("deleted_batch_repack");
    let store = PackfileStorage::open(dir.clone()).unwrap();
    put_synced(&store, &GENERATION_OLD, b"old generation");
    store.delete_collection(&TEST_COLLECTION).unwrap();
    store
        .repack_collections_reachable(&[TEST_COLLECTION], no_edges)
        .unwrap();
    assert!(store
        .get(&TEST_COLLECTION, &GENERATION_OLD)
        .unwrap()
        .is_none());
    drop(store);
    assert!(PackfileStorage::open(dir.clone())
        .unwrap()
        .get(&TEST_COLLECTION, &GENERATION_OLD)
        .unwrap()
        .is_none());
    let _ = fs::remove_dir_all(&dir);
}

/// A store carrying a stale versions file must not keep a stale coverage cap
/// after a resident checkpoint advances coverage.
#[test]
fn resident_checkpoint_refreshes_a_stale_versions_file() {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;

    let wal_dir = test_dir("versions_resident_refresh_wal");
    let store_dir = test_dir("versions_resident_refresh_store");
    let wal = wal_dir.join("shared.wal");

    fs::create_dir_all(&store_dir).unwrap();
    crate::index::versions::write_versions(
        &PackfileStorage::index_versions_path(&store_dir),
        &[],
        0,
    )
    .unwrap();
    let stale =
        crate::index::versions::read_coverage(&PackfileStorage::index_versions_path(&store_dir))
            .expect("the seeded versions file must be readable");
    assert_eq!(stale, 0, "the seeded coverage is stale");

    let expected = {
        let coordinator = Arc::new({
            let (journal, scan) = Journal::open_shared(&wal).unwrap();
            JournalCoordinator::new(journal, &scan)
        });
        let store =
            PackfileStorage::open_with_max_shard_bytes(store_dir.clone(), 48 * 1024).unwrap();
        store
            .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
            .unwrap();
        store
            .put(
                &TEST_COLLECTION,
                &distinct_id(2),
                &NodeData::from_slice(b"resident"),
            )
            .unwrap();
        coordinator.sync().unwrap();
        store.sync_all().unwrap();
        store.force_index_checkpoint().unwrap();
        let expected = store.durable_coverage();
        assert!(expected > stale, "the checkpoint must advance coverage");
        let published = crate::index::versions::read_coverage(
            &PackfileStorage::index_versions_path(&store_dir),
        )
        .expect("the resident checkpoint must refresh index.versions");
        assert_eq!(
            published, expected,
            "index.versions must carry the coverage journal.lsn was written with"
        );
        expected
    };

    let reopened =
        PackfileStorage::open_with_max_shard_bytes(store_dir.clone(), 48 * 1024).unwrap();
    assert_eq!(
        reopened.durable_coverage(),
        expected,
        "a stale versions file capped coverage below the resident checkpoint"
    );
    drop(reopened);
    fs::remove_dir_all(&wal_dir).ok();
    fs::remove_dir_all(&store_dir).ok();
}

fn assert_versions_fsync_precedes_wal_reclaim_crash_safe(test_name: &str, coverage_message: &str) {
    use crate::journal::{Journal, JournalCoordinator};
    use crate::layout::ShardType;
    use std::process::Command;

    let root = test_dir(test_name);
    fs::create_dir_all(&root).unwrap();
    let output = Command::new(crate::io::test_binary_path())
        .args([
            "--exact",
            "packfile::storage::tests::versions_crash_child",
            "--test-threads=1",
        ])
        .env("MTXDB_VERSIONS_CRASH_DIR", &root)
        .env("MTXDB_CRASH_AT", "after-versions-fsync")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(super::VERSIONS_CRASH_EXIT_CODE),
        "child did not stop at the crash point\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let expected = fs::read_to_string(root.join("expected.txt")).unwrap();
    let mut fields = expected.split_whitespace();
    let version_before: u64 = fields.next().unwrap().parse().unwrap();
    let coverage_before: u64 = fields.next().unwrap().parse().unwrap();
    assert!(coverage_before >= version_before);

    let wal = root.join("shared.wal");
    let coordinator = Arc::new({
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        JournalCoordinator::new(journal, &scan)
    });
    let reopened =
        PackfileStorage::open_with_max_shard_bytes(root.join("store"), 48 * 1024).unwrap();
    reopened
        .enable_shared_journal(Arc::clone(&coordinator), ShardType::State)
        .unwrap();
    let (_, version_after) = reopened
        .get_with_collection_version(&TEST_COLLECTION, &[distinct_id(255)])
        .unwrap();
    assert!(
        version_after >= version_before,
        "version went backwards after the crash: before={version_before}, after={version_after}"
    );
    assert_eq!(
        reopened.durable_coverage(),
        coverage_before,
        "{coverage_message}"
    );
    drop(reopened);
    drop(coordinator);
    fs::remove_dir_all(&root).ok();
}

/// A crash between the versions fsync and the coverage claim leaves the
/// checkpoint unreclaimed and `journal.lsn` unwritten. A resident reopen
/// restores both the version and the coverage.
#[test]
fn versions_fsync_precedes_wal_reclaim_crash_safe_resident() {
    assert_versions_fsync_precedes_wal_reclaim_crash_safe(
        "versions_crash_resident",
        "coverage must survive a crash before journal.lsn was written",
    );
}

/// Pack coverage ahead of a lagging run store must never be published on its
/// own: reclaim could then drop run writes that exist only in the log.
#[test]
fn a_lagging_run_store_clamps_published_coverage() {
    let dir = test_dir("lagging_run_coverage");
    let wal = dir.join("wal.bin");
    let pool_dir = dir.join("pool");
    let (journal, scan) = crate::journal::Journal::open_shared(&wal).unwrap();
    let coordinator = Arc::new(crate::journal::JournalCoordinator::new(journal, &scan));
    let store = PackfileStorage::open(pool_dir.clone()).unwrap();
    install_test_run_binding(&store, &pool_dir, [0x66; 16]);
    store
        .enable_shared_journal(Arc::clone(&coordinator), crate::layout::ShardType::State)
        .unwrap();

    // Keep a real committed group outstanding in this run collection. The
    // test simulates a newer pack checkpoint, but the run manifest is still at
    // zero and none of its writes have been applied there.
    let mutation = crate::journal::Mutation::Put {
        collection_id: [0x66; 16],
        node_id: [0x77; 16],
        payload: b"value123".to_vec(),
    };
    let receipt = coordinator
        .publish_group_tagged(crate::layout::ShardType::State, &[mutation])
        .unwrap();
    coordinator.sync().unwrap();

    // Simulate a pack checkpoint that has advanced while the run store has
    // not been flushed yet.
    store.durable_coverage.store(10, Ordering::Release);
    {
        let _journal_lsn_guard = store.journal_lsn_lock.lock();
        write_journal_lsn_file(&pool_dir, &store.persisted_journal_lsn, 10).unwrap();
    }

    assert_eq!(
        store.durable_coverage(),
        0,
        "the run store still covers nothing"
    );
    assert_eq!(
        store.publish_effective_coverage().unwrap(),
        0,
        "publishing must clamp to the lagging run store"
    );
    assert_eq!(
        store.persisted_journal_lsn.load(Ordering::Acquire),
        0,
        "a previously recorded pack position must be corrected downward"
    );
    assert_eq!(
        PackfileStorage::read_journal_lsn_file(&pool_dir),
        0,
        "the on-disk watermark must not stay above the run store"
    );
    assert_eq!(
        coordinator.reclaimed_history_through(crate::layout::ShardType::State),
        0,
        "coverage clamped to the unflushed run must not reclaim its WAL group"
    );
    assert!(receipt.last_lsn > 0);
    drop(store);
    let _ = fs::remove_dir_all(&dir);
}

fn fill_run_binding(binding: &super::RunBinding, collection: [u8; 16], start: u8) {
    for offset in 0..4_u8 {
        let lsn = u64::from(offset).saturating_add(1);
        let id = [start.wrapping_add(offset); 16];
        binding
            .apply(
                lsn,
                &crate::journal::Mutation::Put {
                    collection_id: collection,
                    node_id: id,
                    payload: vec![start.wrapping_add(offset); 8],
                },
            )
            .unwrap();
        binding.flush(lsn).unwrap();
    }
}

fn install_test_run_binding(
    store: &PackfileStorage,
    pool_dir: &std::path::Path,
    collection: [u8; 16],
) -> Arc<super::RunBinding> {
    let config = super::runs::RunCollectionConfig {
        collection_id: collection,
        value_len: 8,
    };
    let dir = super::runs::run_collection_dir(pool_dir, collection);
    let proof = crate::index::run_store::PackDerivedProof {
        collection_id: collection,
        converted_through_lsn: 0,
    };
    let run = crate::index::run_store::RunStore::replace_with_stream(
        &dir,
        collection,
        config.value_len,
        0,
        crate::index::run_store::RunSource::pack_derived(proof),
        0,
        |_| Ok(()),
    )
    .unwrap();
    let binding = Arc::new(super::RunBinding::from_store(collection, run));
    store
        .run_bindings
        .write()
        .insert(collection, Arc::clone(&binding));
    binding
}

fn create_test_run_binding(pool_dir: &std::path::Path, collection: [u8; 16]) -> super::RunBinding {
    let config = super::runs::RunCollectionConfig {
        collection_id: collection,
        value_len: 8,
    };
    let dir = super::runs::run_collection_dir(pool_dir, collection);
    let proof = crate::index::run_store::PackDerivedProof {
        collection_id: collection,
        converted_through_lsn: 0,
    };
    let run = crate::index::run_store::RunStore::replace_with_stream(
        &dir,
        collection,
        config.value_len,
        0,
        crate::index::run_store::RunSource::pack_derived(proof),
        0,
        |_| Ok(()),
    )
    .unwrap();
    super::RunBinding::from_store(collection, run)
}

#[test]
fn compact_runs_continues_after_one_binding_fails() {
    let dir = test_dir("compact_runs_error_isolation");
    let pool_dir = dir.join("pool");
    let other_dir = dir.join("other");
    let failed_id = [0xa1; 16];
    let healthy_id = [0xb2; 16];
    let store = PackfileStorage::open(pool_dir.clone()).unwrap();
    install_test_run_binding(&store, &pool_dir, failed_id);
    fill_run_binding(&store.run_binding(&failed_id).unwrap(), failed_id, 0x11);

    let healthy = create_test_run_binding(&other_dir, healthy_id);
    fill_run_binding(&healthy, healthy_id, 0x11);
    store
        .run_bindings
        .write()
        .insert(healthy_id, Arc::new(healthy));

    // Choose the first collection in map iteration order to fail, so a
    // short-circuiting implementation cannot pass by compacting the healthy
    // binding first.
    let (first_id, second_id) = {
        let bindings = store.run_bindings.read();
        let mut ids = bindings.keys().copied();
        (ids.next().unwrap(), ids.next().unwrap())
    };
    store
        .run_binding(&first_id)
        .unwrap()
        .store()
        .write()
        .set_compact_fail_after_merge_for_test(true);

    assert!(
        store
            .compact_runs()
            .unwrap_err()
            .to_string()
            .contains("injected"),
        "the stage failure is returned"
    );
    assert_eq!(
        store
            .run_binding(&first_id)
            .unwrap()
            .store()
            .read()
            .run_count(),
        4,
        "the injected pre-publication failure leaves its runs intact"
    );
    let healthy = store.run_binding(&second_id).unwrap();
    assert_eq!(healthy.store().read().run_count(), 1);
    assert_eq!(healthy.get(&[0x11; 16]).unwrap().unwrap().lsn, 1);
    healthy
        .apply(
            5,
            &crate::journal::Mutation::Put {
                collection_id: second_id,
                node_id: [0x31; 16],
                payload: b"newvalue".to_vec(),
            },
        )
        .unwrap();
    healthy.flush(5).unwrap();
    assert_eq!(healthy.get(&[0x31; 16]).unwrap().unwrap().lsn, 5);
    drop(store);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compact_runs_handles_an_untagged_pool() {
    let dir = test_dir("compact_runs_untagged");
    let pool_dir = dir.join("pool");
    let collection = [0xc3; 16];
    let store = PackfileStorage::open(pool_dir.clone()).unwrap();
    let binding = install_test_run_binding(&store, &pool_dir, collection);
    fill_run_binding(&binding, collection, 0x41);
    assert_eq!(binding.store().read().run_count(), 4);

    store.compact_runs().unwrap();
    assert_eq!(binding.store().read().run_count(), 1);
    assert_eq!(binding.get(&[0x41; 16]).unwrap().unwrap().lsn, 1);
    drop(store);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scan_overlay_drops_entries_the_runs_already_cover() {
    let dir = test_dir("scan_overlay_run_coverage");
    let wal = dir.join("wal.bin");
    let collection = [0x56_u8; 16];

    // A read-only open needs a durable record to find a checkpoint.
    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x97_u8; 16],
        &[0x97_u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: [1; 16],
            payload: b"one".to_vec(),
        }])
        .unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: [2; 16],
            payload: b"two".to_vec(),
        }])
        .unwrap();
    journal
        .append_group(&[JournalMutation::RemoveRecord {
            collection_id: collection,
            node_id: [1; 16],
        }])
        .unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();

    let (puts, removes, deleted) = store.scan_overlay(&collection, 0).unwrap();
    assert_eq!(puts.len(), 1);
    assert!(puts.contains_key(&[2; 16]));
    assert_eq!(removes.len(), 1);
    assert!(removes.contains(&[1; 16]));
    assert!(!deleted);

    let (puts, removes, _) = store.scan_overlay(&collection, 2).unwrap();
    assert!(
        puts.is_empty(),
        "a put at the run coverage is already in the runs"
    );
    assert_eq!(removes.len(), 1, "the remove is newer than the coverage");

    let (puts, removes, _) = store.scan_overlay(&collection, 3).unwrap();
    assert!(puts.is_empty());
    assert!(removes.is_empty(), "the remove is exactly the coverage");
}

#[test]
fn scan_overlay_drops_a_collection_delete_the_runs_cover() {
    let dir = test_dir("scan_overlay_covered_delete");
    let wal = dir.join("wal.bin");
    let collection = [0x58_u8; 16];

    let seed = PackfileStorage::open(dir.clone()).unwrap();
    seed.put(
        &[0x96_u8; 16],
        &[0x96_u8; 16],
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.sync().unwrap();
    drop(seed);

    let (mut journal, _) = Journal::open(&wal).unwrap();
    journal
        .append_group(&[JournalMutation::DeleteCollection {
            collection_id: collection,
        }])
        .unwrap();
    journal
        .append_group(&[JournalMutation::Put {
            collection_id: collection,
            node_id: [4; 16],
            payload: b"four".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let store = PackfileStorage::open_read_only(dir.clone()).unwrap();
    store.enable_read_journal(&wal).unwrap();

    let (puts, _, deleted) = store.scan_overlay(&collection, 1).unwrap();
    assert!(
        !deleted,
        "a delete at the run coverage is already reflected in the runs"
    );
    assert!(puts.contains_key(&[4; 16]), "a later put still applies");

    let (_, _, deleted) = store.scan_overlay(&collection, 0).unwrap();
    assert!(deleted, "a delete above the coverage still hides the runs");
}

#[test]
#[allow(clippy::too_many_lines)]
fn repacking_retires_a_removal_marker_before_a_run_index_is_rebuilt() {
    use crate::journal::{JournalCoordinator, Mutation, RecordExpectation};

    let dir = test_dir("derived_run_rebuild_retired_marker");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let pack_dir = dir.join("packs");
    let wal = dir.join("wal.bin");
    let collection = [0xD2; 16];

    let fixture = {
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
        let store =
            PackfileStorage::open_with_max_shard_bytes(pack_dir.clone(), 16 * 1024).unwrap();
        store
            .enable_shared_journal(Arc::clone(&coordinator), crate::layout::ShardType::State)
            .unwrap();
        let fixture = seed_rebuild_fixture(&store, &coordinator, collection);
        store.sync_all().unwrap();
        drop(store);
        fixture
    };

    // Reopen over a fresh, empty log. The persisted version table is now the
    // only source of the retired marker's floor.
    fs::remove_file(&wal).unwrap();
    let persisted = crate::index::versions::read_versions(&pack_dir.join("index.versions"))
        .expect("the fixture persisted collection versions");
    assert!(
        persisted
            .versions
            .iter()
            .any(|(id, version)| *id == collection && *version >= fixture.removed_lsn),
        "the floor is on disk before the log and the marker are gone"
    );
    let (journal, scan) = Journal::open_shared(&wal).unwrap();
    let repack_coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
    let store = PackfileStorage::open(pack_dir.clone()).unwrap();
    store
        .enable_shared_journal(
            Arc::clone(&repack_coordinator),
            crate::layout::ShardType::State,
        )
        .unwrap();
    store.set_live_roots(&collection, vec![fixture.overwritten, fixture.current]);
    // Two passes: the first drops the overwritten frame the tombstone replaced,
    // the second can then retire the marker itself.
    for _ in 0..2 {
        store
            .repack_collection_reachable(&collection, |_id, _value| Vec::new())
            .unwrap();
        store.sync_all().unwrap();
    }
    let marker_frames = store
        .scan_collection_records(&collection)
        .unwrap()
        .into_iter()
        .filter(|(_, id, _, _, _)| *id == fixture.removed_after)
        .count();
    assert_eq!(marker_frames, 0, "the removal marker is retired");
    assert!(!store
        .scan_collection(&collection)
        .unwrap()
        .any(|entry| entry.unwrap().0 == fixture.removed_after));
    drop(store);
    drop(repack_coordinator);

    // Attach a fresh coordinator only now, after retirement, so the rebuild's
    // coverage comes from the current store, not the pre-retirement one.
    let store = PackfileStorage::open(pack_dir.clone()).unwrap();
    let (journal, scan) = Journal::open_shared(&wal).unwrap();
    let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
    store
        .enable_shared_journal(Arc::clone(&coordinator), crate::layout::ShardType::State)
        .unwrap();
    // A rebuild after retirement has no tombstone to copy; absence is the
    // answer, and the persisted collection version supplies the floor.
    store.collections_write().remove(&collection);
    let run = rebuild_test_run_from_pack_frames(&store, collection, &dir.join("retired-runs"));
    assert!(run.get(&fixture.removed_after).unwrap().is_none());
    let live: std::collections::BTreeMap<_, _> = run
        .iter_live()
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    assert_eq!(live.len(), 2);
    assert!(live.contains_key(&fixture.overwritten));
    assert!(live.contains_key(&fixture.current));
    drop(store);

    // Reopen after retirement so the coordinator restores the persisted floor
    // from disk rather than retaining the pre-repack in-memory version map.
    // The database-level regression separately proves `index.versions` works
    // without a checkpoint or delta files.
    let store = PackfileStorage::open(pack_dir).unwrap();
    let (journal, scan) = Journal::open_shared(&wal).unwrap();
    let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
    store
        .enable_shared_journal(Arc::clone(&coordinator), crate::layout::ShardType::State)
        .unwrap();

    // The floor survived the log and the marker. A conditional write that
    // still carries an older token must be rejected without publishing.
    let pool = crate::layout::ShardType::State;
    let restored = coordinator.effective_record_version(pool, &collection, &fixture.removed_after);
    assert!(
        restored >= fixture.removed_lsn,
        "the persisted collection version supplies a floor at or above {0}",
        fixture.removed_lsn
    );
    let mutations = [Mutation::Put {
        collection_id: collection,
        node_id: fixture.removed_after,
        payload: b"stale!!!!".to_vec(),
    }];
    let batches: [(crate::layout::ShardType, &[Mutation]); 1] = [(pool, &mutations)];
    for expected in [0, fixture.removed_lsn.saturating_sub(1)] {
        let stale = [RecordExpectation {
            pool,
            collection_id: collection,
            node_id: fixture.removed_after,
            expected,
        }];
        let error = coordinator
            .publish_tagged_groups_checked(&batches, &[], &stale)
            .expect_err("a stale record token must not commit");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::WouldBlock,
            "token {expected} is below the restored floor"
        );
    }
    let fresh = [RecordExpectation {
        pool,
        collection_id: collection,
        node_id: fixture.removed_after,
        expected: restored,
    }];
    coordinator
        .publish_tagged_groups_checked(&batches, &[], &fresh)
        .expect("the restored token commits");
}

#[derive(Clone, Copy)]
struct OmittedKeys {
    k1: NodeId,
    k2: NodeId,
    k3: NodeId,
    other_key: NodeId,
}

fn omitted_keys() -> OmittedKeys {
    OmittedKeys {
        k1: distinct_id(101),
        k2: distinct_id(102),
        k3: distinct_id(103),
        other_key: distinct_id(200),
    }
}

fn omitted_value(byte: u8) -> NodeData {
    NodeData::new(bytes::Bytes::from(vec![byte; 8]))
}

fn omitted_filler_key(byte: u32) -> NodeId {
    let mut key = [0u8; 16];
    key[0] = 0x40;
    key[8..12].copy_from_slice(&byte.to_le_bytes());
    key[15] = 0x5A;
    key
}

fn open_omitted(
    pack_dir: &std::path::Path,
    omitted: &HashSet<[u8; 16]>,
    max_shard_bytes: Option<u64>,
) -> PackfileStorage {
    PackfileStorage::open_with_omitted_index_collections(
        pack_dir.to_path_buf(),
        max_shard_bytes,
        omitted.clone(),
    )
    .unwrap()
}

fn seed_omitted_generations(store: &PackfileStorage, collection: [u8; 16], keys: OmittedKeys) {
    store.put(&collection, &keys.k1, &omitted_value(1)).unwrap();
    assert!(store.collections_read().get(&collection).is_none());
    assert!(store.collection_exists(&collection));

    // Delete, then start a new generation. The recreate fence must be written
    // once for k2; k3 must not advance it again.
    store.delete_collection(&collection).unwrap();
    assert!(!store.collection_exists(&collection));
    store.put(&collection, &keys.k2, &omitted_value(2)).unwrap();
    store.put(&collection, &keys.k3, &omitted_value(3)).unwrap();
    assert!(store.collections_read().get(&collection).is_none());
    assert!(store.get(&collection, &keys.k1).unwrap().is_none());
    assert_eq!(
        store
            .get(&collection, &keys.k2)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        omitted_value(2).bytes.as_ref()
    );
}

fn rotate_and_repack_omitted(
    store: &PackfileStorage,
    collection: [u8; 16],
    other: [u8; 16],
    keys: OmittedKeys,
) {
    // Rotate the index-less collection across multiple packs.
    for byte in 0..300u32 {
        store
            .put(&collection, &omitted_filler_key(byte), &omitted_value(0xAA))
            .unwrap();
    }
    assert!(store.collections_read().get(&collection).is_none());
    let packs: HashSet<PackId> = store
        .collection_shards_read()
        .get(&collection)
        .cloned()
        .unwrap_or_default();
    assert!(
        packs.len() >= 2,
        "the omitted collection must span multiple packs, got {packs:?}"
    );

    // A tombstone in the current generation. The first repack must carry it;
    // the second can retire it once its older live copy is gone.
    store.remove(&collection, &keys.k3).unwrap();

    // Repacking another, indexed collection asks shard retirement to run. It
    // must keep every pack the index-less collection still references.
    store
        .put(&other, &keys.other_key, &omitted_value(9))
        .unwrap();
    store
        .repack_collection_reachable(&other, |_, _| Vec::new())
        .unwrap();
    let surviving: HashSet<PackId> = store
        .shards
        .all_shards()
        .into_iter()
        .map(|(_, shard)| shard.pack_id)
        .collect();
    for pack in &packs {
        assert!(
            surviving.contains(pack),
            "shard retirement unlinked an index-less collection's pack {pack}"
        );
    }

    let removed_before = store
        .scan_collection_records(&collection)
        .unwrap()
        .into_iter()
        .filter(|(_, _, _, _, removed)| *removed)
        .count();
    assert_eq!(removed_before, 1, "the k3 tombstone is present");
    store
        .repack_collection_reachable(&collection, |_, _| Vec::new())
        .unwrap();
    store
        .repack_collection_reachable(&collection, |_, _| Vec::new())
        .unwrap();
    let removed_after = store
        .scan_collection_records(&collection)
        .unwrap()
        .into_iter()
        .filter(|(_, _, _, _, removed)| *removed)
        .count();
    assert_eq!(removed_after, 0, "the carried tombstone was retired");
    assert!(store.collections_read().get(&collection).is_none());
}

#[test]
fn omitted_index_collection_keeps_packs_fences_and_shard_retention() {
    use crate::journal::JournalCoordinator;

    let dir = test_dir("omitted_index_collection");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let pack_dir = dir.join("packs");
    let wal = dir.join("wal.bin");
    let collection = [0xD7; 16];
    let other = [0x71; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let keys = omitted_keys();
    let max_shard_bytes = Some(16 * 1024);

    let k2_lsn = {
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
        let store = open_omitted(&pack_dir, &omitted, max_shard_bytes);
        store
            .enable_shared_journal(Arc::clone(&coordinator), crate::layout::ShardType::State)
            .unwrap();
        seed_omitted_generations(&store, collection, keys);
        rotate_and_repack_omitted(&store, collection, other, keys);
        assert!(store.get(&collection, &keys.k3).unwrap().is_none());
        assert!(store.get(&collection, &keys.k1).unwrap().is_none());
        // Repack checkpoints run before the journal barrier and clear the dirty
        // flag. One final write makes the next sync persist coverage and the
        // version table for the index-less collection.
        store.put(&collection, &keys.k2, &omitted_value(2)).unwrap();
        let k2_lsn = store
            .record_last_write_lsn(&collection, &keys.k2)
            .unwrap()
            .expect("a journaled frame carries its LSN");
        store.sync_all().unwrap();
        k2_lsn
    };

    // Cold reopen with the index still omitted. The checkpoint/index paths must
    // not have published a generation for this collection.
    let store = open_omitted(&pack_dir, &omitted, max_shard_bytes);
    {
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
        store
            .enable_shared_journal(coordinator, crate::layout::ShardType::State)
            .unwrap();
    }
    assert!(store.collections_read().get(&collection).is_none());
    assert!(store.collection_exists(&collection));
    assert_eq!(
        store
            .get(&collection, &keys.k2)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        omitted_value(2).bytes.as_ref()
    );
    assert!(store.get(&collection, &keys.k1).unwrap().is_none());
    assert!(store.get(&collection, &keys.k3).unwrap().is_none());

    let snapshot: std::collections::BTreeMap<_, _> = store
        .scan_collection_at_snapshot(&collection)
        .unwrap()
        .0
        .map(|entry| {
            let (id, value) = entry.unwrap();
            (id, value.bytes.to_vec())
        })
        .collect();
    assert_eq!(snapshot.len(), 301, "k2 plus 300 filler records");
    assert_eq!(
        snapshot[&keys.k2].as_slice(),
        omitted_value(2).bytes.as_ref()
    );
    assert!(!snapshot.contains_key(&keys.k1));
    assert!(!snapshot.contains_key(&keys.k3));

    let run_dir = dir.join("derived-runs");
    let run = rebuild_test_run_from_pack_frames(&store, collection, &run_dir);
    let rebuilt: std::collections::BTreeMap<_, _> = run
        .iter_live()
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    assert_eq!(
        rebuilt, snapshot,
        "the derived rebuild matches the pack scan"
    );
    assert_eq!(run.get(&keys.k2).unwrap().unwrap().lsn, k2_lsn);

    let saved = crate::index::versions::read_versions(&pack_dir.join("index.versions"))
        .expect("index.versions was written");
    let version = saved
        .versions
        .iter()
        .find_map(|(id, version)| (*id == collection).then_some(*version))
        .expect("the index-less collection's version floor was saved");
    assert!(
        version >= k2_lsn,
        "saved version {version} is below the committed LSN {k2_lsn}"
    );
}

/// The shard directory sidecar is best-effort. Losing it must not let shard
/// retirement delete the packs of a collection that has no index.
#[test]
fn an_omitted_collection_survives_retirement_without_the_shard_sidecar() {
    let dir = test_dir("omitted_retire_without_sidecar");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xD8; 16];
    let other = [0x72; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    {
        let store = open_omitted(&dir, &omitted, Some(16 * 1024));
        store
            .put(&other, &distinct_id(1), &omitted_value(9))
            .unwrap();
        for n in 0..300 {
            store
                .put(&collection, &omitted_filler_key(n), &omitted_value(7))
                .unwrap();
        }
        assert!(store.shards.all_shards().len() >= 2);
        store.sync_all().unwrap();
    }
    let _ = fs::remove_file(dir.join("shard_collections.bin"));

    let store = open_omitted(&dir, &omitted, Some(16 * 1024));
    assert_eq!(store.open_timings().unwrap().path, OpenPath::Checkpoint);
    assert!(store.collection_exists(&collection));
    store
        .put(&other, &distinct_id(2), &omitted_value(9))
        .unwrap();
    store
        .repack_collection_reachable(&other, |_, _| Vec::new())
        .unwrap();
    for n in 0..300 {
        assert!(
            store
                .get(&collection, &omitted_filler_key(n))
                .unwrap()
                .is_some(),
            "record {n} was lost to shard retirement"
        );
    }
}

/// An open that does not name the omitted collection would trust a checkpoint
/// that lacks it, so it is refused rather than reporting the data absent.
#[test]
fn reopening_without_the_omitted_setting_is_refused() {
    let dir = test_dir("omitted_setting_required");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xD9; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    {
        let store = open_omitted(&dir, &omitted, None);
        store
            .put(&collection, &distinct_id(5), &omitted_value(7))
            .unwrap();
        store.sync_all().unwrap();
    }
    for error in [
        PackfileStorage::open(dir.clone()).err(),
        PackfileStorage::open_read_only(dir.clone()).err(),
    ] {
        assert_eq!(
            error.expect("the open must be refused").kind(),
            std::io::ErrorKind::InvalidData
        );
    }
    let store = open_omitted(&dir, &omitted, None);
    assert!(store.get(&collection, &distinct_id(5)).unwrap().is_some());
}

#[test]
#[allow(clippy::too_many_lines)]
fn bounded_pack_rebuild_matches_an_independent_full_scan() {
    use crate::journal::JournalCoordinator;

    let dir = test_dir("bounded_pack_rebuild");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let pack_dir = dir.join("packs");
    let run_dir = dir.join("bounded-run");
    let expected_dir = dir.join("expected-run");
    let wal = dir.join("wal.bin");
    let collection = [0xC3; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let max_shard_bytes = Some(64 * 1024);

    let value = |byte: u8| NodeData::new(bytes::Bytes::from(vec![byte; 8]));
    let key = |index: u32| {
        let mut id = [0u8; 16];
        id[0] = 0x20;
        id[8..12].copy_from_slice(&index.to_le_bytes());
        id[15] = 0x9D;
        id
    };
    let resize = 5_000u32;

    {
        let (journal, scan) = Journal::open_shared(&wal).unwrap();
        let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
        let store = PackfileStorage::open_with_omitted_index_collections(
            pack_dir.clone(),
            max_shard_bytes,
            omitted.clone(),
        )
        .unwrap();
        store
            .enable_shared_journal(Arc::clone(&coordinator), crate::layout::ShardType::State)
            .unwrap();

        // A generation that the recreate below must fence out entirely.
        store
            .put(&collection, &key(u32::MAX), &value(0xEE))
            .unwrap();
        store.delete_collection(&collection).unwrap();

        for index in 0..resize {
            store.put(&collection, &key(index), &value(1)).unwrap();
        }
        for index in (0..resize).step_by(7) {
            store.put(&collection, &key(index), &value(2)).unwrap();
        }
        for index in (0..resize).step_by(11) {
            store.remove(&collection, &key(index)).unwrap();
        }
        assert!(store.collections_read().get(&collection).is_none());
        store
            .repack_collection_reachable(&collection, |_, _| Vec::new())
            .unwrap();
        // Repack cleared the dirty flag before the journal barrier advanced.
        // One final write makes the sync persist coverage and versions.
        store.put(&collection, &key(0), &value(2)).unwrap();
        store.sync_all().unwrap();
    }

    // Reopen without the retained log, as after reclamation, and add one
    // unjournaled frame whose LSN is 0.
    fs::remove_file(&wal).unwrap();
    let legacy = key(u32::MAX - 1);
    let store = PackfileStorage::open_with_omitted_index_collections(
        pack_dir.clone(),
        max_shard_bytes,
        omitted.clone(),
    )
    .unwrap();
    store
        .put_internal(&collection, &legacy, &value(3), None)
        .unwrap();
    store.sync_all().unwrap();

    let bounded = store
        .rebuild_run_store_with_budget(collection, 8, &run_dir, 32 * 1024)
        .unwrap();
    let expected = rebuild_test_run_from_pack_frames(&store, collection, &expected_dir);
    let reopened = crate::index::run_store::RunStore::open(&run_dir, collection, 8).unwrap();

    let bounded_live: std::collections::BTreeMap<_, _> = bounded
        .iter_live()
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    let expected_live: std::collections::BTreeMap<_, _> = expected
        .iter_live()
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    let reopened_live: std::collections::BTreeMap<_, _> = reopened
        .iter_live()
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    assert_eq!(bounded_live.len(), expected_live.len());
    assert_eq!(
        bounded_live, expected_live,
        "live values match the full scan"
    );
    assert_eq!(reopened_live, expected_live, "the run reopens from disk");

    let mut checked = 0usize;
    for id in expected_live.keys() {
        let bounded_record = bounded.get(id).unwrap().expect("live key");
        let expected_record = expected.get(id).unwrap().expect("live key");
        assert_eq!(bounded_record, expected_record, "record for {id:?}");
        checked = checked.saturating_add(1);
    }
    // Tombstones must keep the removal frame's real LSN, not fall back to 0.
    let mut tombstones = 0usize;
    for index in (0..resize).step_by(11) {
        let id = key(index);
        let bounded_record = bounded.get(&id).unwrap();
        let expected_record = expected.get(&id).unwrap();
        assert_eq!(
            bounded_record, expected_record,
            "record for removed {index}"
        );
        if index != 0 {
            let record = bounded_record.expect("removed key has a tombstone");
            assert!(
                matches!(record.op, crate::index::sorted_run::RunOp::Delete),
                "removed {index} is a delete"
            );
            assert!(
                record.lsn > 0,
                "removed {index} kept its removal LSN, got {}",
                record.lsn
            );
            tombstones = tombstones.saturating_add(1);
        }
    }
    assert!(tombstones > 100, "the fixture exercised many tombstones");
    assert_eq!(
        checked,
        resize as usize - 455 + 2,
        "5k minus removals, plus the re-added key and legacy frame"
    );
    assert!(
        bounded.get(&legacy).unwrap().unwrap().lsn == 0,
        "a frame without an LSN stays at version 0"
    );
    assert!(
        bounded.get(&key(u32::MAX)).unwrap().is_none(),
        "fenced generation"
    );
    assert_eq!(bounded.coverage_lsn(), store.durable_coverage());
    assert!(
        std::fs::read_dir(&run_dir).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("compact-rebuild-")),
        "the rebuild chunks are removed after a successful rebuild"
    );
}

#[test]
fn omitted_put_many_is_one_journal_group() {
    use crate::journal::JournalCoordinator;

    let dir = test_dir("omitted_put_many_group");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let pack_dir = dir.join("packs");
    let wal = dir.join("wal.bin");
    let collection = [0xB4; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let (journal, scan) = Journal::open_shared(&wal).unwrap();
    let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
    let store =
        PackfileStorage::open_with_omitted_index_collections(pack_dir, None, omitted.clone())
            .unwrap();
    store
        .enable_shared_journal(coordinator, crate::layout::ShardType::State)
        .unwrap();

    let entries: Vec<_> = (0..8u8)
        .map(|byte| {
            (
                distinct_id(byte.saturating_add(120)),
                NodeData::new(bytes::Bytes::from(vec![byte; 8])),
            )
        })
        .collect();
    assert_eq!(
        store.put_many(&collection, &entries).unwrap(),
        entries.len()
    );

    let lsns: Vec<u64> = entries
        .iter()
        .map(|(id, _)| {
            store
                .record_last_write_lsn(&collection, id)
                .unwrap()
                .expect("a journaled frame carries its group LSN")
        })
        .collect();
    assert!(
        lsns.windows(2).all(|pair| pair[0] == pair[1]),
        "one batch must share one published group: {lsns:?}"
    );
    assert!(lsns[0] > 0);
}

#[test]
fn omitted_reads_survive_concurrent_repack() {
    let dir = test_dir("omitted_read_repack_race");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let pack_dir = dir.join("packs");
    let collection = [0xA9; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let store = PackfileStorage::open_with_omitted_index_collections(
        pack_dir,
        Some(16 * 1024),
        omitted.clone(),
    )
    .unwrap();
    let keys: Vec<_> = (0..200u32)
        .map(|index| {
            let mut key = omitted_filler_key(index);
            key[15] = 0x11;
            key
        })
        .collect();
    for key in &keys {
        store.put(&collection, key, &omitted_value(0x77)).unwrap();
    }
    store.sync_all().unwrap();

    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            for _ in 0..20 {
                for key in &keys {
                    assert_eq!(
                        store.get(&collection, key).unwrap().unwrap().bytes.as_ref(),
                        omitted_value(0x77).bytes.as_ref(),
                        "a repack must not hide a live value"
                    );
                }
            }
        });
        for _ in 0..4 {
            store
                .repack_collection_reachable(&collection, |_, _| Vec::new())
                .unwrap();
        }
        reader.join().unwrap();
    });
}

#[test]
fn duplicate_index_omitted_entries_fail_closed() {
    let dir = test_dir("duplicate_index_omitted");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let first = [0x11; 16];
    let second = [0x22; 16];
    fs::write(dir.join("index.omitted"), [first, first].concat()).unwrap();
    let configured: HashSet<[u8; 16]> = [first, second].into_iter().collect();
    let error = PackfileStorage::open_with_omitted_index_collections(dir, None, configured)
        .err()
        .expect("a duplicate entry must not hide a newly omitted collection");
    assert!(
        error.to_string().contains("index.omitted"),
        "the damaged setting is named: {error}"
    );
}

/// A directory can match the pack fingerprint and still fail the checkpoint
/// loader's later checks. The loader then lists packs from loaded indexes only,
/// so an index-less collection must never depend on that path.
#[test]
fn a_matching_but_incomplete_shard_directory_cannot_lose_an_omitted_collection() {
    let dir = test_dir("omitted_incomplete_shard_directory");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xDA; 16];
    let other = [0x73; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    {
        let store = open_omitted(&dir, &omitted, Some(16 * 1024));
        store
            .put(&other, &distinct_id(1), &omitted_value(9))
            .unwrap();
        for n in 0..300 {
            store
                .put(&collection, &omitted_filler_key(n), &omitted_value(7))
                .unwrap();
        }
        assert!(store.shards.all_shards().len() >= 2);
        store.sync_all().unwrap();
        store.persist_shard_collections().unwrap();
    }
    // Keep the header's fingerprint, drop every record, and re-checksum.
    let path = dir.join("shard_collections.bin");
    let mut bytes = fs::read(&path).unwrap();
    bytes.truncate(SHARD_COLLECTIONS_HEADER_LEN);
    bytes[SHARD_ROOMS_CRC_OFFSET..].fill(0);
    let crc = crc32fast::hash(&bytes);
    bytes[SHARD_ROOMS_CRC_OFFSET..].copy_from_slice(&crc.to_le_bytes());
    fs::write(&path, bytes).unwrap();
    assert!(read_persisted_shard_collections(&dir).is_some());

    let store = open_omitted(&dir, &omitted, Some(16 * 1024));
    assert_eq!(store.open_timings().unwrap().path, OpenPath::Checkpoint);
    store
        .put(&other, &distinct_id(2), &omitted_value(9))
        .unwrap();
    store
        .repack_collection_reachable(&other, |_, _| Vec::new())
        .unwrap();
    let lost = (0..300)
        .filter(|n| {
            store
                .get(&collection, &omitted_filler_key(*n))
                .unwrap()
                .is_none()
        })
        .count();
    assert_eq!(lost, 0, "shard retirement deleted live records");
}

#[test]
fn omitted_shard_inventory_survives_delta_replay_without_the_sidecar() {
    let dir = test_dir("omitted_inventory_delta_replay");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xDB; 16];
    let other = [0x74; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    {
        let store = open_omitted(&dir, &omitted, Some(16 * 1024));
        store
            .put(&other, &distinct_id(1), &omitted_value(9))
            .unwrap();
        for n in 0..300 {
            store
                .put(&collection, &omitted_filler_key(n), &omitted_value(7))
                .unwrap();
        }
        assert!(store.shards.all_shards().len() >= 2);
        store.sync_all().unwrap();
        let checkpoint = PackfileStorage::index_checkpoint_path(&dir);
        assert!(checkpoint.exists());

        store
            .put(&other, &distinct_id(2), &omitted_value(9))
            .unwrap();
        store
            .put(&collection, &omitted_filler_key(300), &omitted_value(7))
            .unwrap();
        store.sync_all().unwrap();
        assert!(store
            .get(&collection, &omitted_filler_key(300))
            .unwrap()
            .is_some());
        let timings = store.sync_timings().expect("second sync timings");
        assert!(timings.delta_log > std::time::Duration::ZERO);
        assert_eq!(timings.checkpoint, std::time::Duration::ZERO);
        let base = store.delta_state.lock().base_fingerprint.unwrap();
        let log = delta::read_delta_log(&PackfileStorage::delta_path(&dir, base)).unwrap();
        assert!(log.operations.iter().any(|operation| matches!(
            operation,
            DeltaOperation::OmittedShardBytes { collection_id: id, .. } if *id == collection
        )));
    }
    let _ = fs::remove_file(dir.join("shard_collections.bin"));

    let store = open_omitted(&dir, &omitted, Some(16 * 1024));
    assert_eq!(store.open_timings().unwrap().path, OpenPath::Checkpoint);
    assert!(
        store
            .get(&collection, &omitted_filler_key(300))
            .unwrap()
            .is_some(),
        "delta replay did not retain the newest omitted record"
    );
    store
        .repack_collection_reachable(&other, |_, _| Vec::new())
        .unwrap();
    for n in 0..=300 {
        assert!(
            store
                .get(&collection, &omitted_filler_key(n))
                .unwrap()
                .is_some(),
            "record {n} was lost after delta replay and shard retirement"
        );
    }
}

#[test]
fn delta_snapshot_waits_for_omitted_append_ownership_recording() {
    use std::sync::mpsc::{channel, RecvTimeoutError};

    let dir = test_dir("omitted_inventory_append_delta_race");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xD9; 16];
    let sibling = [0x73; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let store = Arc::new(open_omitted(&dir, &omitted, Some(16 * 1024)));

    // Establish a checkpoint that covers the omitted collection, then leave a
    // sibling index mutation for the next sync's delta-only path.
    store
        .put(&sibling, &distinct_id(1), &omitted_value(1))
        .unwrap();
    store.sync_all().unwrap();
    store
        .put(&sibling, &distinct_id(2), &omitted_value(2))
        .unwrap();

    let appended = Arc::new(std::sync::Barrier::new(2));
    let resume = Arc::new(std::sync::Barrier::new(2));
    {
        let appended = Arc::clone(&appended);
        let resume = Arc::clone(&resume);
        *store.omitted_append_hook.lock() = Some(Arc::new(move || {
            appended.wait();
            resume.wait();
        }));
    }
    let writer_store = Arc::clone(&store);
    let writer = std::thread::spawn(move || {
        writer_store.put(&collection, &distinct_id(9), &omitted_value(9))
    });
    appended.wait(); // The pack frame exists; shard ownership is not recorded yet.

    let (lock_tx, lock_rx) = channel();
    *store.delta_snapshot_lock_hook.lock() = Some(Arc::new(move |acquired| {
        lock_tx.send(acquired).unwrap();
    }));
    let sync_store = Arc::clone(&store);
    let syncer = std::thread::spawn(move || sync_store.sync_all());
    lock_rx.recv_timeout(Duration::from_secs(5)).unwrap(); // Snapshot began.
    assert_eq!(
        lock_rx.recv_timeout(Duration::from_millis(100)),
        Err(RecvTimeoutError::Timeout),
        "delta snapshot passed the omitted collection's in-flight append"
    );

    resume.wait();
    writer.join().unwrap().unwrap();
    assert!(lock_rx.recv_timeout(Duration::from_secs(5)).unwrap());
    syncer.join().unwrap().unwrap();
    *store.omitted_append_hook.lock() = None;
    *store.delta_snapshot_lock_hook.lock() = None;

    let checkpoint = PackfileStorage::index_checkpoint_path(&dir);
    let base = store.delta_state.lock().base_fingerprint.unwrap();
    let log = delta::read_delta_log(&PackfileStorage::delta_path(&dir, base)).unwrap();
    assert!(log.operations.iter().any(|operation| matches!(
        operation,
        DeltaOperation::OmittedShardBytes {
            collection_id, records, ..
        } if *collection_id == collection && *records > 0
    )));
    assert!(checkpoint.exists());
    drop(store);
    fs::remove_file(dir.join("shard_collections.bin")).unwrap();

    let reopened = open_omitted(&dir, &omitted, Some(16 * 1024));
    assert_eq!(reopened.open_timings().unwrap().path, OpenPath::Checkpoint);
    assert!(reopened
        .get(&collection, &distinct_id(9))
        .unwrap()
        .is_some());
    reopened
        .repack_collection_reachable(&sibling, |_, _| Vec::new())
        .unwrap();
    assert!(reopened
        .get(&collection, &distinct_id(9))
        .unwrap()
        .is_some());
}

fn newest_manifest_file(dir: &std::path::Path) -> PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("manifest-"))
        })
        .max()
        .expect("a published manifest")
}

fn run_dir_files(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn rebuild_refuses_a_collection_that_is_not_index_less() {
    let dir = test_dir("rebuild_refuses_indexed");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let store = PackfileStorage::open(dir.join("packs")).unwrap();
    let collection = [0xD1; 16];
    store
        .put(&collection, &distinct_id(1), &omitted_value(1))
        .unwrap();
    let run_dir = dir.join("runs");
    let error = store
        .rebuild_run_store_from_packs(collection, 8, &run_dir)
        .expect_err("an indexed collection has no pack frames to rebuild from");
    assert!(
        error.to_string().contains("not opened as index-less"),
        "the refusal names the missing proof: {error}"
    );
    assert!(
        !run_dir.exists(),
        "the refused rebuild must not create the run directory"
    );
}

#[test]
fn rebuild_refuses_an_authoritative_run_store() {
    let dir = test_dir("rebuild_refuses_authoritative");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xD2; 16];
    let run_dir = dir.join("runs");
    {
        crate::index::run_store::test_util::create_legacy_authoritative_for_test(
            &run_dir, collection, 8,
        )
        .unwrap();
    }
    let before = run_dir_files(&run_dir);

    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let store =
        PackfileStorage::open_with_omitted_index_collections(dir.join("packs"), None, omitted)
            .unwrap();
    let error = store
        .rebuild_run_store_from_packs(collection, 8, &run_dir)
        .expect_err("runs that are the only copy must never be rebuilt from packs");
    assert!(
        error.to_string().contains("Authoritative"),
        "the refusal names the store's origin: {error}"
    );
    assert_eq!(
        run_dir_files(&run_dir),
        before,
        "a refused rebuild leaves every file untouched"
    );
}

#[test]
fn rebuild_replaces_a_damaged_derived_manifest() {
    let dir = test_dir("rebuild_damaged_derived");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xD3; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let run_dir = dir.join("runs");
    let key = distinct_id(9);
    let value = omitted_value(0x5A);
    let store =
        PackfileStorage::open_with_omitted_index_collections(dir.join("packs"), None, omitted)
            .unwrap();
    store.put(&collection, &key, &value).unwrap();
    store.sync_all().unwrap();

    let first = store
        .rebuild_run_store_from_packs(collection, 8, &run_dir)
        .unwrap();
    let covered = first.coverage_lsn();
    drop(first);

    let manifest = newest_manifest_file(&run_dir);
    let mut bytes = fs::read(&manifest).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    fs::write(&manifest, bytes).unwrap();

    let rebuilt = store
        .rebuild_run_store_from_packs(collection, 8, &run_dir)
        .expect("a proven pack-derived store may replace an unreadable manifest");
    assert_eq!(rebuilt.coverage_lsn(), covered);
    assert_eq!(
        rebuilt.get(&key).unwrap().unwrap().op,
        crate::index::sorted_run::RunOp::Put(value.bytes.to_vec())
    );
    drop(rebuilt);

    let reopened = crate::index::run_store::RunStore::open(&run_dir, collection, 8).unwrap();
    assert_eq!(
        reopened.get(&key).unwrap().unwrap().op,
        crate::index::sorted_run::RunOp::Put(value.bytes.to_vec())
    );
    assert_eq!(
        run_dir_files(&run_dir)
            .iter()
            .filter(|name| name.starts_with("manifest-"))
            .count(),
        1,
        "open removes the damaged and superseded manifests"
    );
}

#[test]
fn rebuild_uses_pack_coverage_not_a_lagging_run_limit() {
    let dir = test_dir("rebuild_pack_coverage");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xD4; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let store =
        PackfileStorage::open_with_omitted_index_collections(dir.join("packs"), None, omitted)
            .unwrap();
    install_test_run_binding(&store, &dir.join("packs"), [0xD5; 16]);
    store.durable_coverage.store(10, Ordering::Release);
    assert_eq!(
        store.durable_coverage(),
        0,
        "the attached run store still covers nothing"
    );
    assert_eq!(store.pack_durable_coverage(), 10);

    let rebuilt = store
        .rebuild_run_store_from_packs(collection, 8, &dir.join("runs"))
        .unwrap();
    assert_eq!(
        rebuilt.coverage_lsn(),
        10,
        "a lagging run store must not bound the pack scan"
    );
}

/// A lookup that never sees a stable shard set must fail, not answer from the
/// packs it happened to open. Removing every file under the open shards makes
/// every attempt report a missing pack, so the bounded retry is exhausted.
#[test]
fn omitted_lookup_errors_after_every_pack_file_keeps_disappearing() {
    let dir = test_dir("omitted_repeated_missing");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xE7; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let store = open_omitted(&dir, &omitted, None);
    let key = omitted_filler_key(1);
    store.put(&collection, &key, &omitted_value(3)).unwrap();
    store.sync_all().unwrap();

    let shards: Vec<_> = store.shards.all_shards();
    assert!(!shards.is_empty(), "the fixture wrote at least one pack");
    for (_, shard) in shards {
        let path = shard.data_path();
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("remove {}: {error}", path.display()),
        }
    }

    let error = store
        .get(&collection, &key)
        .expect_err("a lookup that keeps losing packs must report an error");
    assert!(
        error.to_string().contains("kept disappearing"),
        "the error names the unstable shard set: {error}"
    );
}

fn tree_bytes(root: &std::path::Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.push((
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    std::fs::read(&path).unwrap(),
                ));
            }
        }
    }
    let mut out = Vec::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out
}

fn authoritative_run_dir(pack_dir: &std::path::Path, collection: [u8; 16]) -> PathBuf {
    pack_dir
        .join("runs")
        .join(format!("{:032x}", u128::from_be_bytes(collection)))
}

#[test]
fn authoritative_runs_without_a_manifest_cannot_be_rebuilt_from_packs() {
    use crate::index::sorted_run::{RunOp, RunRecord};

    let dir = test_dir("authoritative_no_manifest");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let pack_dir = dir.join("packs");
    let collection = [0xE8; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let store = open_omitted(&pack_dir, &omitted, None);

    let run_dir = authoritative_run_dir(&pack_dir, collection);
    {
        let mut runs = crate::index::run_store::test_util::create_legacy_authoritative_for_test(
            &run_dir, collection, 8,
        )
        .unwrap();
        runs.apply_rebuild(
            [0x31; 16],
            RunRecord {
                lsn: 1,
                op: RunOp::Put(vec![7; 8]),
            },
        )
        .unwrap();
        runs.flush(1).unwrap();
    }
    for entry in fs::read_dir(&run_dir).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("manifest-"))
        {
            fs::remove_file(path).unwrap();
        }
    }
    // A legacy authoritative pool has no proof outside its run files.
    fs::remove_file(pack_dir.join("pack.backing")).unwrap();
    let before = tree_bytes(&run_dir);

    let error = store
        .rebuild_run_store_from_packs(collection, 8, &run_dir)
        .expect_err("the actual rebuild must not infer PackDerived from its own argument");
    assert!(
        error.to_string().contains("pack.backing"),
        "the refusal names the missing proof: {error}"
    );
    assert_eq!(
        tree_bytes(&run_dir),
        before,
        "the refused rebuild wrote nothing"
    );

    drop(store);
    let error =
        PackfileStorage::open_with_omitted_index_collections(pack_dir.clone(), None, omitted)
            .err()
            .expect("a non-empty pool without proof must not reopen as pack-backed");
    assert!(
        error.to_string().contains("pack.backing"),
        "the open names the missing proof: {error}"
    );
    assert_eq!(
        tree_bytes(&run_dir),
        before,
        "a failed open leaves the only copy untouched"
    );
}

#[test]
fn derived_rebuild_requires_pack_backing() {
    let dir = test_dir("derived_rebuild_no_backing");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xE9; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let store = open_omitted(&dir, &omitted, None);
    store
        .put(&collection, &omitted_filler_key(1), &omitted_value(3))
        .unwrap();
    store.sync_all().unwrap();
    fs::remove_file(dir.join("pack.backing")).unwrap();

    let run_dir = dir.join("runs");
    let error = store
        .rebuild_run_store_from_packs(collection, 8, &run_dir)
        .expect_err("the proof is what authorizes replacing runs");
    assert!(
        error.to_string().contains("pack.backing"),
        "the refusal names the missing proof: {error}"
    );
    assert!(
        !run_dir.exists(),
        "the refused rebuild must not create the run directory"
    );
}

#[test]
fn pack_backing_newer_than_the_packs_fails_the_rebuild() {
    let dir = test_dir("backing_ahead_of_packs");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xEA; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let store = open_omitted(&dir, &omitted, None);
    store
        .put(&collection, &omitted_filler_key(1), &omitted_value(3))
        .unwrap();
    store.sync_all().unwrap();
    let mut backing = super::pack_backing::PackBacking::default();
    backing.insert(collection, 10_000);
    super::pack_backing::write(&dir, &backing).unwrap();

    let run_dir = dir.join("runs");
    let error = store
        .rebuild_run_store_from_packs(collection, 8, &run_dir)
        .expect_err("packs behind the proof must not be scanned");
    assert!(
        error.to_string().contains("only through LSN 10000"),
        "the refusal names the proof boundary: {error}"
    );
    assert!(!run_dir.exists());
}

#[test]
fn damaged_pack_backing_fails_the_open() {
    let dir = test_dir("damaged_pack_backing");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xEB; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    {
        let _store = open_omitted(&dir, &omitted, None);
    }
    fs::write(dir.join("pack.backing"), b"not a proof").unwrap();
    let error = PackfileStorage::open_with_omitted_index_collections(dir.clone(), None, omitted)
        .err()
        .expect("a damaged proof must fail the open");
    assert!(
        error.to_string().contains("pack.backing") && error.to_string().contains("damaged"),
        "the error names the damaged proof: {error}"
    );
}

#[test]
fn a_pool_that_already_holds_data_needs_a_migration_before_omission() {
    let dir = test_dir("omitted_nonempty_no_proof");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xEC; 16];
    {
        let store = PackfileStorage::open(dir.clone()).unwrap();
        store
            .put(&collection, &distinct_id(1), &omitted_value(3))
            .unwrap();
        store.sync_all().unwrap();
    }
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let error = PackfileStorage::open_with_omitted_index_collections(dir, None, omitted)
        .err()
        .expect("an existing pool must not gain a proof from configuration alone");
    assert!(
        error.to_string().contains("already holds data"),
        "the error asks for a migration: {error}"
    );
}

/// The checkpoint's omitted inventory must carry the exact frame count, not a
/// placeholder of one per pack, and must agree with a from-scratch pack scan.
#[test]
fn checkpoint_restores_exact_omitted_record_counts() {
    let dir = test_dir("omitted_exact_counts");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xDD; 16];
    let other = [0x76; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    {
        let store = open_omitted(&dir, &omitted, Some(16 * 1024));
        store
            .put(&other, &distinct_id(1), &omitted_value(9))
            .unwrap();
        for n in 0..300 {
            store
                .put(&collection, &omitted_filler_key(n), &omitted_value(7))
                .unwrap();
        }
        store.sync_all().unwrap();
        // Rotate more writes through the delta path.
        for n in 300..305 {
            store
                .put(&collection, &omitted_filler_key(n), &omitted_value(7))
                .unwrap();
        }
        store.sync_all().unwrap();
        assert!(store.shards.all_shards().len() >= 2);
    }
    let _ = fs::remove_file(dir.join("shard_collections.bin"));

    let checkpoint_counts = {
        let store = open_omitted(&dir, &omitted, Some(16 * 1024));
        assert_eq!(store.open_timings().unwrap().path, OpenPath::Checkpoint);
        store.persist_shard_collections().unwrap();
        let counts = PackageCounts::read(&dir);
        assert_eq!(
            counts.for_collection(&collection),
            305,
            "checkpoint replay replaced the real count with one per pack"
        );
        counts
    };

    // Force the next open through a full pack scan and compare its counts.
    // Drop the sidecar too, or the scan would be gated through the very counts
    // it is meant to verify.
    let _ = fs::remove_file(dir.join("shard_collections.bin"));
    let _ = fs::remove_file(PackfileStorage::index_checkpoint_path(&dir));
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "index.delta" || name.starts_with("index.delta."))
        {
            let _ = fs::remove_file(path);
        }
    }
    let store = open_omitted(&dir, &omitted, Some(16 * 1024));
    assert_eq!(store.open_timings().unwrap().path, OpenPath::FullScan);
    store.persist_shard_collections().unwrap();
    let scanned = PackageCounts::read(&dir);
    assert_eq!(
        scanned.for_collection(&collection),
        checkpoint_counts.for_collection(&collection),
        "checkpoint counts disagree with the full pack scan"
    );
    assert_eq!(
        scanned.for_collection(&other),
        checkpoint_counts.for_collection(&other)
    );
}

/// Per-collection frame counts from the persisted shard directory.
struct PackageCounts(std::collections::HashMap<[u8; 16], u64>);

impl PackageCounts {
    fn read(dir: &std::path::Path) -> Self {
        let directory = read_persisted_shard_collections(dir).expect("a persisted shard directory");
        let mut counts = std::collections::HashMap::new();
        for record in directory.records {
            let count = counts.entry(record.collection_id).or_insert(0_u64);
            *count = count.saturating_add(record.count);
        }
        Self(counts)
    }

    fn for_collection(&self, collection: &[u8; 16]) -> u64 {
        self.0.get(collection).copied().unwrap_or(0)
    }
}

/// Deleting a collection must clear its byte totals too, not just its shard
/// list. A leftover `(zero records, non-zero bytes)` entry would make the
/// delta writer emit an `OmittedShardBytes` removal that replay rejects.
#[test]
fn deleting_an_omitted_collection_clears_its_disk_byte_totals() {
    let dir = test_dir("omitted_delete_clears_bytes");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xDE; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    let store = open_omitted(&dir, &omitted, Some(16 * 1024));
    store
        .put(&collection, &omitted_filler_key(1), &omitted_value(1))
        .unwrap();
    let has_bytes = |store: &PackfileStorage| {
        store
            .index_tables
            .read()
            .collection_disk_bytes
            .values()
            .any(|collections| collections.contains_key(&collection))
    };
    assert!(has_bytes(&store), "the write recorded physical bytes");
    store.delete_collection(&collection).unwrap();
    assert!(
        !has_bytes(&store),
        "the deleted collection still has disk byte totals"
    );
}

/// A deletion must save an `OmittedShardBytes` removal with both counts zero,
/// so a delta-only reopen accepts its own log instead of falling back to a scan.
#[test]
fn deleting_an_omitted_collection_saves_a_clean_delta_removal() {
    let dir = test_dir("omitted_delete_delta_reopen");
    let _cleanup = RemoveDirOnDrop(dir.clone());
    let collection = [0xDF; 16];
    let other = [0x78; 16];
    let omitted: HashSet<[u8; 16]> = std::iter::once(collection).collect();
    {
        let store = open_omitted(&dir, &omitted, None);
        store
            .put(&other, &distinct_id(1), &omitted_value(9))
            .unwrap();
        store.sync_all().unwrap();
        store
            .put(&collection, &omitted_filler_key(1), &omitted_value(1))
            .unwrap();
        store
            .put(&other, &distinct_id(2), &omitted_value(9))
            .unwrap();
        store.delete_collection(&collection).unwrap();
        store.sync_all().unwrap();

        let timings = store.sync_timings().expect("the delete sync timings");
        assert_eq!(
            timings.checkpoint,
            Duration::ZERO,
            "the delete should continue the delta log"
        );
        assert!(timings.delta_log > Duration::ZERO);
        let base = store.delta_state.lock().base_fingerprint.unwrap();
        let log = delta::read_delta_log(&PackfileStorage::delta_path(&dir, base)).unwrap();
        assert!(
            log.operations.iter().any(|operation| matches!(
                operation,
                DeltaOperation::OmittedShardBytes {
                    collection_id, records, disk_bytes, ..
                } if *collection_id == collection && *records == 0 && *disk_bytes == 0
            )),
            "the deletion did not emit a clean ownership removal"
        );
    }

    let _ = fs::remove_file(dir.join("shard_collections.bin"));
    let store = open_omitted(&dir, &omitted, None);
    assert_eq!(
        store.open_timings().unwrap().path,
        OpenPath::Checkpoint,
        "replay rejected the deletion's delta removal"
    );
    assert!(!store.collection_exists(&collection));
}
