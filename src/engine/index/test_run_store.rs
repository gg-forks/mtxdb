use super::*;
use crate::journal::{Journal, JournalCoordinator, Mutation};
use crate::layout::ShardType;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};

const COLLECTION: [u8; 16] = [7; 16];

/// A directory removed on drop. The store lives in `store/` below it.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "mtxdb-run-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    fn store(&self) -> PathBuf {
        self.0.join("store")
    }

    fn files(&self) -> Vec<String> {
        let mut names = file_names(&self.store()).expect("list store");
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id(n: u8) -> RunId {
    [n; 16]
}

fn value(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn put_record(lsn: u64, v: u64) -> RunRecord {
    RunRecord {
        lsn,
        op: RunOp::Put(value(v)),
    }
}

fn delete_record(lsn: u64) -> RunRecord {
    RunRecord {
        lsn,
        op: RunOp::Delete,
    }
}

fn create(dir: &TempDir) -> RunStore {
    super::test_util::create_pack_derived(&dir.store(), COLLECTION, 8).expect("create store")
}

fn reopen(dir: &TempDir) -> RunStore {
    RunStore::open(&dir.store(), COLLECTION, 8).expect("open store")
}

fn put(store: &mut RunStore, n: u8, lsn: u64, v: u64) {
    assert_eq!(
        store.apply(id(n), put_record(lsn, v)).expect("apply put"),
        Applied::Stored,
        "put stored"
    );
}

fn delete(store: &mut RunStore, n: u8, lsn: u64) {
    assert_eq!(
        store
            .apply(id(n), delete_record(lsn))
            .expect("apply delete"),
        Applied::Stored,
        "delete stored"
    );
}

/// The id's value, whether it is held by the memtable or a run.
fn read(store: &RunStore, n: u8) -> Option<u64> {
    match store.get(&id(n)).expect("get")?.op {
        RunOp::Put(bytes) => Some(u64::from_be_bytes(bytes.try_into().expect("width"))),
        RunOp::Delete => None,
    }
}

/// Replay every surviving journal mutation of the collection into `store`.
fn replay(store: &mut RunStore, journal: &Path) {
    let scan = Journal::scan_read_only(journal).expect("scan journal");
    for entry in scan.groups.iter().flat_map(|group| &group.entries) {
        let (node_id, op) = match &entry.mutation {
            Mutation::Put {
                collection_id,
                node_id,
                payload,
            } if *collection_id == COLLECTION => (*node_id, RunOp::Put(payload.clone())),
            Mutation::RemoveRecord {
                collection_id,
                node_id,
            } if *collection_id == COLLECTION => (*node_id, RunOp::Delete),
            _ => continue,
        };
        store
            .apply(node_id, RunRecord { lsn: entry.lsn, op })
            .expect("replay");
    }
}

/// Publish one durable group and apply it to the store, as the engine would.
fn commit(coordinator: &JournalCoordinator, store: &mut RunStore, mutation: Mutation) -> u64 {
    let receipt = coordinator
        .publish_group_tagged(ShardType::State, std::slice::from_ref(&mutation))
        .expect("publish");
    coordinator.transaction_materialized(receipt.first_lsn);
    coordinator.sync().expect("sync");
    let (node_id, op) = match mutation {
        Mutation::Put {
            node_id, payload, ..
        } => (node_id, RunOp::Put(payload)),
        Mutation::RemoveRecord { node_id, .. } => (node_id, RunOp::Delete),
        Mutation::DeleteCollection { .. } => panic!("not used here"),
    };
    store
        .apply(
            node_id,
            RunRecord {
                lsn: receipt.last_lsn,
                op,
            },
        )
        .expect("apply");
    receipt.last_lsn
}

fn journal_put(n: u8, v: u64) -> Mutation {
    Mutation::Put {
        collection_id: COLLECTION,
        node_id: id(n),
        payload: value(v),
    }
}

/// Real journal reclaim, driven only by what the store says it covers, then a
/// restart that loses the memtable.
#[test]
fn wal_reclaim_never_passes_the_published_coverage() {
    let dir = TempDir::new();
    let path = dir.0.join("journal");
    let (journal, scan) = Journal::open_shared(&path).expect("open journal");
    let coordinator = JournalCoordinator::new(journal, &scan);
    let mut store = create(&dir);

    commit(&coordinator, &mut store, journal_put(1, 10));
    let flushed = commit(&coordinator, &mut store, journal_put(2, 20));
    store.flush(flushed).expect("flush");

    // These two are only in the memtable and the journal.
    commit(&coordinator, &mut store, journal_put(3, 30));
    commit(
        &coordinator,
        &mut store,
        Mutation::RemoveRecord {
            collection_id: COLLECTION,
            node_id: id(1),
        },
    );

    coordinator.report_pool_coverage(ShardType::State, store.coverage_lsn());
    coordinator.reclaim_shared().expect("reclaim");
    drop(store);

    let mut store = reopen(&dir);
    replay(&mut store, &path);
    assert_eq!(read(&store, 1), None, "the unflushed delete survives");
    assert_eq!(read(&store, 2), Some(20), "the flushed put survives");
    assert_eq!(read(&store, 3), Some(30), "the unflushed put survives");

    let scan = Journal::scan_read_only(&path).expect("scan journal");
    assert_eq!(
        scan.base_lsn,
        flushed + 1,
        "reclaim removed exactly the covered groups"
    );
}

fn apply_all(store: &mut RunStore, writes: &[(u8, RunRecord)]) {
    for (n, record) in writes {
        store.apply(id(*n), record.clone()).expect("apply");
    }
}

#[test]
fn a_new_store_has_a_manifest_and_covers_nothing() {
    let dir = TempDir::new();
    let store = create(&dir);
    assert_eq!(store.coverage_lsn(), 0, "nothing covered");
    assert_eq!(store.run_count(), 0, "no runs");
    drop(store);
    assert_eq!(dir.files(), ["manifest-00000000000000000001"], "files");
    assert_eq!(reopen(&dir).coverage_lsn(), 0, "reopen");
    assert!(
        matches!(
            super::test_util::create_pack_derived(&dir.store(), COLLECTION, 8),
            Err(RunStoreError::NotEmpty)
        ),
        "create refuses an existing store"
    );
}

#[test]
fn open_refuses_a_directory_without_a_manifest() {
    let dir = TempDir::new();
    fs::create_dir_all(dir.store()).expect("create directory");
    assert!(
        matches!(
            RunStore::open(&dir.store(), COLLECTION, 8),
            Err(RunStoreError::NoManifest)
        ),
        "no repair at open"
    );
    assert!(dir.files().is_empty(), "open created nothing");
}

#[test]
fn writes_do_not_advance_coverage_until_flushed() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 5, 10);
    assert_eq!(store.coverage_lsn(), 0, "memtable is not coverage");
    // A newer write must not block a flush of an older boundary: the
    // coordinator may materialize a later group first.
    store.flush(4).expect("flush below a held write");
    assert_eq!(store.coverage_lsn(), 4, "older boundary covered");
    assert_eq!(store.memtable_len(), 1, "newer write still held");
    assert_eq!(store.get(&id(1)).expect("get"), Some(put_record(5, 10)));
    store.flush(7).expect("flush");
    assert_eq!(store.coverage_lsn(), 7, "covered");
    assert_eq!(store.memtable_len(), 0, "memtable emptied");
    assert!(
        matches!(
            store.flush(6),
            Err(RunStoreError::CoverageBackwards {
                through: 6,
                covered: 7
            })
        ),
        "coverage cannot move back"
    );
    // Other collections' writes move the log on; coverage must follow.
    store.flush(20).expect("advance with nothing to write");
    assert_eq!((store.coverage_lsn(), store.run_count()), (20, 1), "idle");
    drop(store);
    assert_eq!(reopen(&dir).coverage_lsn(), 20, "durable coverage");
}

#[test]
fn newer_sources_shadow_older_ones_and_deletes_hide_values() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    put(&mut store, 2, 2, 20);
    put(&mut store, 3, 3, 30);
    store.flush(3).expect("flush");
    put(&mut store, 1, 4, 11);
    delete(&mut store, 2, 5);
    store.flush(5).expect("flush");
    put(&mut store, 4, 6, 40);

    let ids: Vec<RunId> = [4, 3, 2, 1, 9, 3].map(id).to_vec();
    let expected = vec![
        Some(put_record(6, 40)),
        Some(put_record(3, 30)),
        Some(delete_record(5)),
        Some(put_record(4, 11)),
        None,
        Some(put_record(3, 30)),
    ];
    assert_eq!(store.get_many(&ids).expect("get many"), expected, "batch");
    for (wanted, expected) in ids.iter().zip(&expected) {
        assert_eq!(&store.get(wanted).expect("get"), expected, "point");
    }
}

#[test]
fn covered_and_older_writes_cannot_resurrect_values() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    delete(&mut store, 1, 2);
    store.flush(2).expect("flush");
    store.compact().expect("compact");
    assert_eq!(
        store.get(&id(1)).expect("get"),
        None,
        "compaction dropped the delete"
    );
    assert_eq!(
        store.apply(id(1), put_record(1, 10)).expect("replay"),
        Applied::AlreadyCovered,
        "replayed covered put"
    );
    assert_eq!(read(&store, 1), None, "not resurrected");

    put(&mut store, 2, 9, 90);
    assert_eq!(
        store.apply(id(2), put_record(8, 80)).expect("older write"),
        Applied::Superseded,
        "older than the memtable"
    );
    // The later mutation of one group has the same LSN and wins.
    put(&mut store, 2, 9, 91);
    assert_eq!(read(&store, 2), Some(91), "later call wins");
}

#[test]
fn compaction_keeps_values_and_coverage_and_can_empty_the_store() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    for round in 0..4_u8 {
        let lsn = u64::from(round) + 1;
        put(&mut store, round, lsn, lsn);
        store.flush(lsn).expect("flush");
    }
    put(&mut store, 9, 5, 99);
    store.compact().expect("compact");
    assert_eq!((store.run_count(), store.coverage_lsn()), (1, 4), "merged");
    assert_eq!(read(&store, 9), Some(99), "memtable untouched");
    assert_eq!(dir.files().len(), 2, "one run and one manifest");

    for round in 0..4_u8 {
        delete(&mut store, round, 10 + u64::from(round));
    }
    delete(&mut store, 9, 20);
    store.flush(20).expect("flush deletes");
    store.compact().expect("compact to nothing");
    assert_eq!((store.run_count(), store.coverage_lsn()), (0, 20), "empty");
    drop(store);
    assert_eq!(reopen(&dir).run_count(), 0, "reopen empty");
}

#[test]
fn a_crash_during_flush_loses_nothing_after_replay() {
    for point in [CrashAt::RunPublished, CrashAt::ManifestPublished] {
        let dir = TempDir::new();
        let mut store = create(&dir);
        put(&mut store, 1, 1, 10);
        store.flush(1).expect("flush");
        let uncovered = [(1, delete_record(2)), (2, put_record(3, 30))];
        apply_all(&mut store, &uncovered);
        store.crash_at = Some(point);
        assert!(store.flush(3).is_err(), "{point:?}: injected failure");
        assert!(
            matches!(store.get(&id(1)), Err(RunStoreError::Poisoned)),
            "{point:?}: poisoned"
        );
        // The failed store must not have told the log to forget anything.
        assert_eq!(store.coverage_lsn(), 1, "{point:?}: coverage unmoved");
        drop(store);

        let mut store = reopen(&dir);
        let published = point == CrashAt::ManifestPublished;
        assert_eq!(
            store.coverage_lsn(),
            if published { 3 } else { 1 },
            "{point:?}: coverage after restart"
        );
        // The whole log, covered writes included.
        apply_all(&mut store, &[(1, put_record(1, 10))]);
        apply_all(&mut store, &uncovered);
        assert_eq!(read(&store, 1), None, "{point:?}: delete holds");
        assert_eq!(read(&store, 2), Some(30), "{point:?}: put holds");
        store.flush(3).expect("flush after restart");
        assert_eq!(
            dir.files().len(),
            3,
            "{point:?}: two runs and one manifest: {:?}",
            dir.files()
        );
    }
}

#[test]
fn a_crash_during_compaction_changes_no_values() {
    for point in [CrashAt::RunPublished, CrashAt::ManifestPublished] {
        let dir = TempDir::new();
        let mut store = create(&dir);
        put(&mut store, 1, 1, 10);
        put(&mut store, 2, 2, 20);
        store.flush(2).expect("flush");
        delete(&mut store, 1, 3);
        store.flush(3).expect("flush");
        store.crash_at = Some(point);
        assert!(store.compact().is_err(), "{point:?}: injected failure");
        drop(store);

        let store = reopen(&dir);
        assert_eq!(store.coverage_lsn(), 3, "{point:?}: coverage");
        assert_eq!(read(&store, 1), None, "{point:?}: delete holds");
        assert_eq!(read(&store, 2), Some(20), "{point:?}: value holds");
        let runs = if point == CrashAt::ManifestPublished {
            1
        } else {
            2
        };
        assert_eq!(store.run_count(), runs, "{point:?}: run set");
        assert_eq!(dir.files().len(), runs + 1, "{point:?}: no leftovers");
    }
}

#[test]
fn open_removes_only_its_own_leftovers() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    drop(store);
    let kept = ["notes.tmp", "run-1.run", "manifest-old"];
    for name in kept.iter().copied().chain([
        "run-00000000000000000002.run.tmp",
        "manifest-00000000000000000003.tmp",
    ]) {
        fs::write(dir.store().join(name), b"x").expect("write file");
    }
    drop(reopen(&dir));
    let mut expected: Vec<String> = kept.iter().map(ToString::to_string).collect();
    expected.push("manifest-00000000000000000002".to_owned());
    expected.push("run-00000000000000000001.run".to_owned());
    expected.sort();
    assert_eq!(dir.files(), expected, "files");
}

/// A damaged store must fail to open and keep every file for inspection.
fn assert_open_fails_untouched(dir: &TempDir, what: &str) {
    let before = dir.files();
    let result = RunStore::open(&dir.store(), COLLECTION, 8);
    assert!(result.is_err(), "{what}: opened {result:?}");
    assert_eq!(dir.files(), before, "{what}: files changed");
}

/// Two published runs, plus a leftover temporary file that a successful open
/// would remove.
fn two_run_store() -> TempDir {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    put(&mut store, 2, 2, 20);
    store.flush(2).expect("flush");
    drop(store);
    fs::write(dir.store().join("run-00000000000000000003.run.tmp"), b"x").expect("leftover");
    dir
}

#[test]
fn every_damaged_manifest_byte_fails_the_open() {
    let dir = two_run_store();
    let path = dir.store().join("manifest-00000000000000000003");
    let original = fs::read(&path).expect("read manifest");
    for position in 0..original.len() {
        let mut damaged = original.clone();
        damaged[position] ^= 1;
        fs::write(&path, &damaged).expect("damage manifest");
        assert_open_fails_untouched(&dir, &format!("byte {position}"));
    }
    for len in 0..original.len() {
        fs::write(&path, &original[..len]).expect("truncate manifest");
        assert_open_fails_untouched(&dir, &format!("length {len}"));
    }
}

#[test]
fn a_damaged_newest_manifest_is_not_replaced_by_an_older_one() {
    let dir = two_run_store();
    let older = dir.store().join("manifest-00000000000000000002");
    // An older generation that survived because its removal failed.
    fs::write(&older, b"anything").expect("older manifest");
    fs::write(
        dir.store().join("manifest-00000000000000000003"),
        b"damaged",
    )
    .expect("damage newest");
    assert_open_fails_untouched(&dir, "damaged newest");
}

#[test]
fn missing_swapped_or_unexpected_runs_fail_the_open() {
    let first = "run-00000000000000000001.run";
    let second = "run-00000000000000000002.run";

    let dir = two_run_store();
    fs::remove_file(dir.store().join(first)).expect("remove run");
    assert_open_fails_untouched(&dir, "missing run");

    let dir = two_run_store();
    fs::copy(dir.store().join(second), dir.store().join(first)).expect("swap run");
    assert_open_fails_untouched(&dir, "another run under this name");

    let dir = two_run_store();
    fs::write(dir.store().join("run-00000000000000000004.run"), b"x").expect("future run");
    assert_open_fails_untouched(&dir, "a run newer than the manifest");

    let dir = two_run_store();
    assert!(
        matches!(
            RunStore::open(&dir.store(), [9; 16], 8),
            Err(RunStoreError::Mismatch("collection id"))
        ),
        "wrong collection"
    );
    assert!(
        matches!(
            RunStore::open(&dir.store(), COLLECTION, 4),
            Err(RunStoreError::Mismatch("value length"))
        ),
        "wrong value length"
    );
}

#[test]
fn a_damaged_run_block_is_an_error_not_a_miss_or_an_older_value() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    put(&mut store, 1, 2, 11);
    store.flush(2).expect("flush");
    drop(store);
    let newest = dir.store().join("run-00000000000000000002.run");
    let mut bytes = fs::read(&newest).expect("read run");
    bytes[64] ^= 1; // the first entry
    fs::write(&newest, &bytes).expect("damage block");

    let mut store = reopen(&dir);
    assert!(store.get(&id(1)).is_err(), "point read");
    assert!(store.get_many(&[id(1)]).is_err(), "batch read");
    assert!(store.compact().is_err(), "compaction");
}

/// Random writes, flushes, compactions and restarts, checked against a map.
#[test]
fn matches_a_map_through_flushes_compactions_and_restarts() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    let mut model: HashMap<u8, u64> = HashMap::new();
    let mut uncovered: Vec<(u8, RunRecord)> = Vec::new();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let (mut flushes, mut compactions, mut restarts) = (0, 0, 0);
    for lsn in 1..=3_000_u64 {
        let n = u8::try_from(next() % 24).expect("small id");
        let record = if next() % 4 == 0 {
            model.remove(&n);
            delete_record(lsn)
        } else {
            model.insert(n, lsn);
            put_record(lsn, lsn)
        };
        store.apply(id(n), record.clone()).expect("apply");
        uncovered.push((n, record));
        match next() % 20 {
            0 => {
                store.flush(lsn).expect("flush");
                uncovered.clear();
                flushes += 1;
            }
            1 => {
                store.compact().expect("compact");
                compactions += 1;
            }
            2 => {
                drop(store);
                store = reopen(&dir);
                apply_all(&mut store, &uncovered);
                restarts += 1;
            }
            _ => continue,
        }
        let ids: Vec<RunId> = (0..24).map(id).collect();
        let found = store.get_many(&ids).expect("get many");
        for (n, found) in (0..24_u8).zip(found) {
            let found = found.and_then(|record| match record.op {
                RunOp::Put(bytes) => Some(u64::from_be_bytes(bytes.try_into().expect("width"))),
                RunOp::Delete => None,
            });
            assert_eq!(found, model.get(&n).copied(), "id {n} after LSN {lsn}");
        }
    }
    assert!(
        flushes > 50 && compactions > 50 && restarts > 50,
        "each path ran: {flushes} {compactions} {restarts}"
    );
}

#[test]
fn a_dropped_delete_raises_the_delete_floor_durably() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    put(&mut store, 2, 2, 20);
    store.flush(2).expect("flush");
    delete(&mut store, 1, 3);
    store.flush(3).expect("flush");
    assert_eq!(store.delete_floor_lsn(), 0, "delete still in a run");
    store.compact().expect("compact drops the delete");
    assert_eq!(store.delete_floor_lsn(), 3, "dropped delete recorded");
    assert_eq!(store.get(&id(1)).expect("get"), None);
    assert_eq!(
        store.apply(id(1), put_record(1, 10)).expect("replay"),
        Applied::AlreadyCovered,
        "an old put cannot resurrect the id"
    );
    drop(store);
    let reopened = reopen(&dir);
    assert_eq!(reopened.delete_floor_lsn(), 3, "durable floor");
    assert_eq!(reopened.get(&id(1)).expect("get"), None);
}

#[test]
fn a_replacement_preserves_the_dropped_delete_floor() {
    let temp = TempDir::new();
    let dir = temp.store();
    let mut store = create(&temp);
    put(&mut store, 1, 1, 10);
    put(&mut store, 2, 2, 20);
    store.flush(2).expect("flush");
    delete(&mut store, 1, 3);
    store.flush(3).expect("flush");
    store.compact().expect("compact drops the delete");
    assert_eq!(store.delete_floor_lsn(), 3);
    let covered = store.coverage_lsn();
    drop(store);

    let replaced = RunStore::replace_with_stream(
        &dir,
        COLLECTION,
        8,
        covered + 1,
        RunSource::pack_derived(PackDerivedProof {
            collection_id: COLLECTION,
            converted_through_lsn: 0,
        }),
        0,
        |_| Ok(()),
    )
    .expect("replace");
    assert_eq!(
        replaced.delete_floor_lsn(),
        3,
        "a replacement keeps the floor that compaction raised"
    );
    assert_eq!(replaced.coverage_lsn(), covered + 1);
}

#[test]
fn a_replacement_rejects_coverage_below_the_manifest() {
    let temp = TempDir::new();
    let dir = temp.store();
    let mut store = create(&temp);
    put(&mut store, 1, 4, 10);
    store.flush(4).expect("flush");
    assert_eq!(store.coverage_lsn(), 4);
    drop(store);

    let error = RunStore::replace_with_stream(
        &dir,
        COLLECTION,
        8,
        3,
        RunSource::pack_derived(PackDerivedProof {
            collection_id: COLLECTION,
            converted_through_lsn: 0,
        }),
        1,
        |_| Ok(()),
    )
    .expect_err("a replacement may not go backwards");
    assert!(
        matches!(
            error,
            RunStoreError::CoverageBackwards {
                through: 3,
                covered: 4
            }
        ),
        "the refusal names the lower coverage: {error}"
    );
}

#[test]
fn clear_forgets_runs_and_keeps_writes_newer_than_the_boundary() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    put(&mut store, 2, 2, 20);
    store.flush(2).expect("flush");
    put(&mut store, 3, 4, 40); // committed after the collection delete
    store.clear(3).expect("clear");
    assert_eq!((store.run_count(), store.coverage_lsn()), (0, 3));
    assert_eq!(store.delete_floor_lsn(), 3, "floor follows the clear");
    assert_eq!(store.get(&id(1)).expect("get"), None);
    assert_eq!(store.get(&id(2)).expect("get"), None);
    assert_eq!(
        store.get(&id(3)).expect("get"),
        Some(put_record(4, 40)),
        "a newer write survives the clear"
    );
    store.flush(4).expect("flush the survivor");
    drop(store);
    let reopened = reopen(&dir);
    assert_eq!(reopened.get(&id(1)).expect("get"), None);
    assert_eq!(
        reopened.get(&id(3)).expect("get"),
        Some(put_record(4, 40)),
        "durable"
    );
}

#[test]
fn iter_live_merges_sources_and_hides_deletes() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    put(&mut store, 2, 2, 20);
    put(&mut store, 4, 3, 40);
    store.flush(3).expect("flush");
    put(&mut store, 1, 4, 11);
    delete(&mut store, 2, 5);
    put(&mut store, 3, 6, 30);
    // A second run, so the merge has to combine two on-disk sources.
    store.flush(6).expect("flush");
    put(&mut store, 5, 7, 50);

    let live: Vec<(RunId, Vec<u8>)> = store
        .iter_live()
        .expect("iter")
        .map(|item| item.expect("entry"))
        .collect();
    assert_eq!(
        live,
        vec![
            (id(1), value(11)),
            (id(3), value(30)),
            (id(4), value(40)),
            (id(5), value(50)),
        ],
        "ascending, newest wins, deletes hidden"
    );
}

#[test]
fn flush_preserves_older_version_when_key_is_overwritten_above_boundary() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 10, 100);
    put(&mut store, 1, 11, 200);
    store.flush(10).expect("flush the durable version");
    drop(store);

    // The log lost LSN 11 in the power cut, so replay offers only LSN 10.
    let mut reopened = reopen(&dir);
    assert_eq!(
        reopened.get(&id(1)).expect("get"),
        Some(put_record(10, 100)),
        "the version durable at the boundary survived"
    );
    assert_eq!(
        reopened.apply(id(1), put_record(10, 100)).expect("replay"),
        Applied::AlreadyCovered
    );
    assert_eq!(
        reopened.get(&id(1)).expect("get"),
        Some(put_record(10, 100)),
        "still present after replay"
    );
}

#[test]
fn pending_clear_above_flush_boundary_does_not_drop_older_durable_writes() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    put(&mut store, 2, 2, 20);
    assert_eq!(store.apply_clear(3).expect("clear"), Applied::Stored);
    assert_eq!(store.get(&id(1)).expect("get"), None);
    assert_eq!(store.get(&id(2)).expect("get"), None);

    // The clear at LSN 3 never became durable; only LSN 2 is synced.
    store.flush(2).expect("flush through the durable prefix");
    drop(store);
    let reopened = reopen(&dir);
    assert_eq!(
        reopened.get(&id(1)).expect("get"),
        Some(put_record(1, 10)),
        "the run the clear had shadowed is still there"
    );
    assert_eq!(reopened.get(&id(2)).expect("get"), Some(put_record(2, 20)));
}

#[test]
fn a_clear_can_be_reopened_and_does_not_revive_runs() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    store.clear(2).expect("clear");
    drop(store);
    let mut reopened = reopen(&dir);
    assert_eq!(reopened.coverage_lsn(), 2);
    assert_eq!(reopened.delete_floor_lsn(), 2);
    assert_eq!(reopened.get(&id(1)).expect("get"), None);
    assert_eq!(reopened.iter_live().expect("iter").count(), 0);
    put(&mut reopened, 2, 3, 20);
    assert_eq!(reopened.get(&id(2)).expect("get"), Some(put_record(3, 20)));
}

#[test]
fn a_recreate_in_the_same_group_as_a_clear_survives() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    put(&mut store, 2, 3, 20); // before the clear in group 3, so it dies
    store.apply_clear(3).expect("clear");
    put(&mut store, 1, 3, 30);
    assert_eq!((read(&store, 1), read(&store, 2)), (Some(30), None));
    store.flush(3).expect("flush");
    drop(store);
    let reopened = reopen(&dir);
    assert_eq!((read(&reopened, 1), read(&reopened, 2)), (Some(30), None));
}

#[test]
fn a_durable_write_applied_after_a_later_clear_is_flushed() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    store.apply_clear(3).expect("clear");
    put(&mut store, 1, 2, 20); // an older group, materialized late
    assert_eq!(read(&store, 1), None, "hidden by the later clear");
    store.flush(2).expect("flush");
    drop(store);
    assert_eq!(read(&reopen(&dir), 1), Some(20), "the clear was lost");
}

#[test]
fn replaying_a_covered_clear_does_not_hide_the_runs() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    store.apply_clear(3).expect("clear");
    put(&mut store, 1, 3, 30);
    store.flush(3).expect("flush");
    drop(store);
    let mut reopened = reopen(&dir);
    assert_eq!(
        reopened.apply_clear(3).expect("replay"),
        Applied::AlreadyCovered
    );
    assert_eq!(read(&reopened, 1), Some(30));
}

#[test]
fn iter_live_hides_every_cleared_memtable_entry() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 4, 10);
    put(&mut store, 2, 1, 20); // cleared, and not the first entry
    store.apply_clear(3).expect("clear");
    let live: Vec<(RunId, Vec<u8>)> = store
        .iter_live()
        .expect("iter")
        .map(|item| item.expect("entry"))
        .collect();
    assert_eq!(live, vec![(id(1), value(10))]);
}

#[test]
fn the_run_written_by_a_clearing_flush_stays_readable() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    store.apply_clear(2).expect("clear");
    put(&mut store, 2, 3, 20);
    store.flush(3).expect("flush");
    assert_eq!((read(&store, 1), read(&store, 2)), (None, Some(20)));
    assert_eq!(store.run_count(), 1);
}

/// One commit group: `None` clears the collection, `Some` writes one id.
type Group = Vec<Option<(u8, RunOp)>>;

fn model_through(log: &[Group], through: u64) -> BTreeMap<RunId, Vec<u8>> {
    let mut model = BTreeMap::new();
    for group in log.iter().take(usize::try_from(through).expect("small")) {
        for mutation in group {
            match mutation {
                None => model.clear(),
                Some((n, RunOp::Put(v))) => {
                    model.insert(id(*n), v.clone());
                }
                Some((n, RunOp::Delete)) => {
                    model.remove(&id(*n));
                }
            }
        }
    }
    model
}

/// Group `i` of `log` has LSN `i + 1`.
fn apply_group(store: &mut RunStore, log: &[Group], lsn: u64) {
    for mutation in &log[usize::try_from(lsn.saturating_sub(1)).expect("small")] {
        match mutation {
            None => {
                store.apply_clear(lsn).expect("apply clear");
            }
            Some((n, op)) => {
                let record = RunRecord {
                    lsn,
                    op: op.clone(),
                };
                store.apply(id(*n), record).expect("apply");
            }
        }
    }
}

fn assert_matches(store: &RunStore, model: &BTreeMap<RunId, Vec<u8>>, what: &str) {
    let live: BTreeMap<RunId, Vec<u8>> = store
        .iter_live()
        .expect("iter")
        .map(|item| item.expect("entry"))
        .collect();
    assert_eq!(&live, model, "iter_live {what}");
    let ids: Vec<RunId> = (0..6).map(id).collect();
    let many = store.get_many(&ids).expect("get_many");
    for (key, from_many) in ids.iter().zip(many) {
        let one = store.get(key).expect("get");
        assert_eq!(one, from_many, "get and get_many {what}");
        let seen = one.and_then(|record| match record.op {
            RunOp::Put(v) => Some(v),
            RunOp::Delete => None,
        });
        assert_eq!(seen.as_ref(), model.get(key), "get {what}");
    }
}

/// Groups are materialized out of order, flushed at arbitrary boundaries and
/// cut off at arbitrary durable LSNs; replay must restore exactly that prefix.
#[test]
fn out_of_order_applies_clears_and_power_cuts_keep_the_durable_prefix() {
    for seed in 1..=60u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut random = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        let dir = TempDir::new();
        let mut store = create(&dir);
        let mut log: Vec<Group> = Vec::new();
        for round in 0..12 {
            let what = format!("seed {seed} round {round}");
            let first = log.len() as u64 + 1;
            for _ in 0..=random(4) {
                let group = (0..=random(3))
                    .map(|n| {
                        let key = u8::try_from(random(6)).expect("small");
                        match random(8) {
                            0 => None,
                            1 => Some((key, RunOp::Delete)),
                            _ => Some((key, RunOp::Put(value(random(1000) + n)))),
                        }
                    })
                    .collect();
                log.push(group);
            }
            let last = log.len() as u64;
            let mut pending: Vec<u64> = (first..=last).collect();
            while !pending.is_empty() {
                let pick = random(pending.len() as u64);
                let lsn = pending.remove(usize::try_from(pick).expect("small"));
                apply_group(&mut store, &log, lsn);
                // Flush whenever everything at or below a boundary is applied.
                let applied_through = pending.iter().min().map_or(last, |min| min - 1);
                if applied_through > store.coverage_lsn() && random(3) == 0 {
                    store.flush(applied_through).expect("flush");
                }
            }
            assert_matches(&store, &model_through(&log, last), &what);
            if random(4) == 0 {
                store.compact().expect("compact");
                assert_matches(&store, &model_through(&log, last), &what);
            }
            if random(2) == 0 {
                // Power cut: the log survives through `durable` only.
                let covered = store.coverage_lsn();
                let durable = covered + random(last - covered + 1);
                drop(store);
                store = reopen(&dir);
                log.truncate(usize::try_from(durable).expect("small"));
                // Replay includes covered groups, which must change nothing.
                for lsn in 1..=durable {
                    apply_group(&mut store, &log, lsn);
                }
                assert_matches(&store, &model_through(&log, durable), &what);
            }
        }
    }
}

fn big_id(n: u32) -> RunId {
    let mut bytes = [0_u8; 16];
    bytes[..4].copy_from_slice(&n.to_le_bytes());
    bytes
}

fn fill(store: &mut RunStore, from: u32, count: u32, lsn: u64) {
    for offset in 0..count {
        let n = from.saturating_add(offset);
        store
            .apply(big_id(n), put_record(lsn, u64::from(n)))
            .expect("apply fill");
    }
}

#[test]
fn suffix_compaction_leaves_a_large_base_and_keeps_its_deletes() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    fill(&mut store, 1, 5_000, 1);
    store.flush(1).expect("base");
    assert!(matches!(
        store
            .get(&big_id(1))
            .expect("base lookup")
            .map(|record| record.op),
        Some(RunOp::Put(_))
    ));
    store
        .apply(big_id(1), delete_record(2))
        .expect("delete base key");
    store.flush(2).expect("delete run");
    for lsn in 3..=4 {
        store
            .apply(
                id(u8::try_from(lsn).expect("small lsn")),
                put_record(lsn, lsn),
            )
            .expect("small run");
        store.flush(lsn).expect("flush small");
    }
    assert_eq!(store.run_count(), 4, "four runs");

    let store = RwLock::new(store);
    let outcome = RunStore::compact_if_needed(&store, u64::MAX, |_| {})
        .expect("compact")
        .expect("a suffix was chosen");
    assert_eq!(outcome.merged_runs, 3, "only the newer runs merged");
    let store = store.into_inner();
    assert_eq!(store.run_count(), 2, "base plus merged");
    assert!(
        matches!(
            store
                .get(&big_id(1))
                .expect("lookup after merge")
                .map(|record| record.op),
            Some(RunOp::Delete)
        ),
        "the kept tombstone still hides the base value"
    );
}

#[test]
fn a_well_tiered_store_is_not_rewritten() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    for (lsn, count) in [(1_u64, 5_000_u32), (2, 2_000), (3, 500), (4, 10)] {
        fill(&mut store, 0, count, lsn);
        store.flush(lsn).expect("flush tier");
    }
    let before = dir.files();
    let store = RwLock::new(store);
    assert!(
        RunStore::compact_if_needed(&store, u64::MAX, |_| {})
            .expect("compact")
            .is_none(),
        "a well-tiered store is a no-op"
    );
    assert_eq!(store.read().run_count(), 4);
    assert_eq!(dir.files(), before, "nothing rewritten");
}

#[test]
fn an_empty_compaction_takes_no_run_number_and_reopens() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    store.apply(id(1), put_record(1, 10)).expect("put");
    store.flush(1).expect("flush put");
    store.apply(id(1), delete_record(2)).expect("delete");
    store.flush(2).expect("flush delete");
    store.apply(id(2), put_record(3, 20)).expect("put");
    store.flush(3).expect("flush put");
    store.apply(id(2), delete_record(4)).expect("delete");
    store.flush(4).expect("flush delete");
    let next_run = store.manifest.next_run;

    let mut raised = None;
    let store = RwLock::new(store);
    let outcome = RunStore::compact_if_needed(&store, u64::MAX, |floor| raised = Some(floor))
        .expect("compact")
        .expect("a full merge was chosen");
    assert_eq!(outcome.merged_runs, 4);
    assert_eq!(raised, Some(outcome.delete_floor_lsn));
    let store = store.into_inner();
    assert_eq!(store.run_count(), 0, "every entry was a delete");
    assert_eq!(
        store.manifest.next_run, next_run,
        "an empty merge links no run"
    );
    assert!(store.delete_floor_lsn() >= 4);
    drop(store);
    assert_eq!(reopen(&dir).run_count(), 0, "reopen empty");
}

#[test]
fn a_flush_during_a_merge_stays_newer_live_and_after_reopen() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    fill(&mut store, 1, 5_000, 1);
    store.flush(1).expect("base");
    store.apply(big_id(0), put_record(2, 999)).expect("update");
    store.flush(2).expect("flush");
    store.apply(id(1), put_record(3, 1)).expect("small");
    store.flush(3).expect("flush");
    store.apply(id(2), put_record(4, 2)).expect("small");
    store.flush(4).expect("flush");

    let store = Arc::new(RwLock::new(store));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (go_tx, go_rx) = std::sync::mpsc::channel();
    *store.read().compact_pause.lock() = Some(CompactPause(Box::new(move || {
        ready_tx.send(()).expect("signal ready");
        go_rx.recv().expect("wait to publish");
    })));
    let worker = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || RunStore::compact_if_needed(&store, u64::MAX, |_| {}))
    };
    ready_rx.recv().expect("merge staged");
    {
        let mut store = store.write();
        store
            .apply(big_id(0), put_record(5, 1_234))
            .expect("newer write");
        store.flush(5).expect("flush during merge");
    }
    go_tx.send(()).expect("let publish continue");
    let outcome = worker
        .join()
        .expect("worker")
        .expect("compact")
        .expect("suffix chosen");
    assert_eq!(outcome.merged_runs, 3);
    {
        let store = store.read();
        assert_eq!(read(&store, 0), Some(1_234), "newer flushed run wins");
        assert_eq!(store.run_count(), 3, "base, merged, flush");
    }
    drop(store);
    assert_eq!(read(&reopen(&dir), 0), Some(1_234), "order survives reopen");
}

#[test]
fn a_collection_delete_during_a_merge_discards_it() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    for lsn in 1..=4 {
        store
            .apply(
                id(u8::try_from(lsn).expect("small lsn")),
                put_record(lsn, lsn),
            )
            .expect("put");
        store.flush(lsn).expect("flush");
    }
    let store = Arc::new(RwLock::new(store));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (go_tx, go_rx) = std::sync::mpsc::channel();
    *store.read().compact_pause.lock() = Some(CompactPause(Box::new(move || {
        ready_tx.send(()).expect("signal ready");
        go_rx.recv().expect("wait to publish");
    })));
    let worker = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || RunStore::compact_if_needed(&store, u64::MAX, |_| {}))
    };
    ready_rx.recv().expect("merge staged");
    {
        let mut store = store.write();
        store.apply_clear(5).expect("clear");
        store.flush(5).expect("flush clear");
    }
    go_tx.send(()).expect("let publish continue");
    assert!(
        worker.join().expect("worker").expect("compact").is_none(),
        "the delete invalidated the selected runs"
    );
    let store = store.read();
    assert_eq!(store.run_count(), 0, "the clear removed the runs");
    assert_eq!(read(&store, 1), None);
    assert_eq!(
        dir.files()
            .iter()
            .filter(|name| name.starts_with("compact-"))
            .count(),
        0,
        "the staged file was discarded"
    );
}

#[test]
fn open_removes_a_compaction_stage_and_an_unlisted_flush_run() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    let next_run = store.manifest.next_run;
    drop(store);
    let staged = dir
        .store()
        .join(format!("{COMPACT_PREFIX}{}-0.run", std::process::id()));
    let unlisted = dir
        .store()
        .join(format!("{RUN_PREFIX}{next_run:020}{RUN_SUFFIX}"));
    fs::write(&staged, b"staged").expect("stage left");
    fs::write(&unlisted, b"flush left").expect("run left");
    let store = reopen(&dir);
    assert_eq!(store.run_count(), 1, "listed run only");
    assert!(!staged.exists(), "staged merge removed");
    assert!(!unlisted.exists(), "unlisted next run removed");
}

#[test]
fn a_full_merge_clamps_the_live_floor_to_the_read_limit() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    store.apply(id(1), put_record(1, 10)).expect("put");
    store.flush(1).expect("flush");
    store.apply(id(1), delete_record(2)).expect("delete");
    store.flush(2).expect("flush");
    store.apply(id(2), put_record(3, 20)).expect("put");
    store.flush(3).expect("flush");
    store.apply(id(3), put_record(4, 30)).expect("put");
    store.flush(4).expect("flush");

    let limit = 1;
    let mut raised = None;
    let store = RwLock::new(store);
    let outcome = RunStore::compact_if_needed(&store, limit, |floor| raised = Some(floor))
        .expect("compact")
        .expect("full merge");
    assert_eq!(raised, Some(limit), "the live floor is capped");
    assert_eq!(
        outcome.raised_floor,
        Some(limit),
        "the outcome reports the floor that was actually raised"
    );
    let store = store.into_inner();
    assert_eq!(
        store.delete_floor_lsn(),
        2,
        "the durable floor still covers the dropped delete"
    );
    assert_eq!(read(&store, 1), None);
}

#[test]
fn a_zero_safe_floor_does_not_report_a_floor_raise() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    store.apply(id(1), put_record(1, 10)).expect("put");
    store.flush(1).expect("flush");
    store.apply(id(1), delete_record(2)).expect("delete");
    store.flush(2).expect("flush");
    store.apply(id(2), put_record(3, 20)).expect("put");
    store.flush(3).expect("flush");
    store.apply(id(3), put_record(4, 30)).expect("put");
    store.flush(4).expect("flush");

    let store = RwLock::new(store);
    let mut callback_called = false;
    let outcome = RunStore::compact_if_needed(&store, 0, |_| callback_called = true)
        .expect("compact")
        .expect("full merge");
    assert!(!callback_called, "zero is not a useful live floor");
    assert_eq!(outcome.raised_floor, None);
    assert_eq!(store.read().delete_floor_lsn(), 2);
}

#[test]
fn a_pre_publication_merge_failure_leaves_the_store_usable() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    store.apply(id(1), put_record(1, 10)).expect("put");
    store.flush(1).expect("flush");
    store.apply(id(1), delete_record(2)).expect("delete");
    store.flush(2).expect("flush");
    store.apply(id(2), put_record(3, 20)).expect("put");
    store.flush(3).expect("flush");
    store.apply(id(3), put_record(4, 30)).expect("put");
    store.flush(4).expect("flush");
    store.set_compact_fail_after_merge_for_test(true);

    let store = RwLock::new(store);
    assert!(
        RunStore::compact_if_needed(&store, u64::MAX, |_| {})
            .expect_err("the injected failure must surface")
            .to_string()
            .contains("injected"),
        "the stage failure is reported"
    );
    {
        let mut store = store.write();
        assert!(!store.poisoned, "a staged failure does not poison");
        assert_eq!(read(&store, 1), None, "reads still work");
        assert_eq!(read(&store, 2), Some(20), "existing values survive");
        store.apply(id(4), put_record(5, 40)).expect("apply");
        store.flush(5).expect("flush");
        store.set_compact_fail_after_merge_for_test(false);
    }
    assert_eq!(
        dir.files()
            .iter()
            .filter(|name| name.starts_with(COMPACT_PREFIX))
            .count(),
        0,
        "the staged file is removed"
    );
    // A retry after the injected failure must make progress.
    let outcome = RunStore::compact_if_needed(&store, u64::MAX, |_| {})
        .expect("compact")
        .expect("the retry merges");
    assert!(outcome.merged_runs >= 2);
    drop(store);

    let store = reopen(&dir);
    assert_eq!(read(&store, 1), None, "the delete survives reopen");
    assert_eq!(read(&store, 2), Some(20), "an old value survives reopen");
    assert_eq!(read(&store, 4), Some(40), "the later write survives reopen");
}

/// File names and their bytes, to prove an open changed nothing.
fn snapshot(dir: &TempDir) -> Vec<(String, Vec<u8>)> {
    let mut files = dir
        .files()
        .into_iter()
        .map(|name| {
            let bytes = fs::read(dir.store().join(&name)).expect("read file");
            (name, bytes)
        })
        .collect::<Vec<_>>();
    files.sort();
    files
}

#[test]
fn open_read_only_ignores_leftovers_and_writes_nothing() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    put(&mut store, 2, 2, 20);
    store.flush(2).expect("flush");
    // Unflushed writes are not in any run, so a fresh view cannot see them.
    put(&mut store, 3, 3, 30);
    drop(store);

    // Leftovers a writer would delete, plus a run it would reject: none of
    // them may make a read-only view write or fail.
    let next = reopen(&dir).manifest.next_run;
    fs::write(dir.store().join("compact-1234-0.run"), b"staged").expect("stage");
    fs::write(
        dir.store()
            .join(format!("run-{:020}.run", next.saturating_add(5))),
        b"unlisted",
    )
    .expect("unlisted run");
    fs::write(dir.store().join("manifest-0000000000000000000"), b"old").expect("old manifest");
    let before = snapshot(&dir);

    let view = RunStore::open_read_only(&dir.store(), COLLECTION, 8).expect("read-only open");
    assert_eq!(read(&view, 1), Some(10));
    assert_eq!(read(&view, 2), Some(20));
    assert_eq!(read(&view, 3), None, "unflushed writes are invisible");
    assert_eq!(view.run_count(), 1);
    drop(view);

    assert_eq!(snapshot(&dir), before, "the view changed nothing on disk");
    // The same directory still fails a writer open, so the view's tolerance of
    // those files is not hiding damage a writer would accept.
    assert!(matches!(
        RunStore::open(&dir.store(), COLLECTION, 8),
        Err(RunStoreError::Corrupt("a run is newer than the manifest"))
    ));
}

#[test]
fn open_read_only_rejects_a_different_collection_or_width() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    drop(store);

    assert!(matches!(
        RunStore::open_read_only(&dir.store(), [8; 16], 8),
        Err(RunStoreError::Mismatch("collection id"))
    ));
    assert!(matches!(
        RunStore::open_read_only(&dir.store(), COLLECTION, 16),
        Err(RunStoreError::Mismatch("value length"))
    ));
}

#[test]
fn reload_adopts_a_new_manifest_and_reuses_unchanged_runs() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    drop(store);

    let mut view = RunStore::open_read_only(&dir.store(), COLLECTION, 8).expect("read-only open");
    let first = Arc::clone(&view.runs[0]);
    assert_eq!(read(&view, 1), Some(10));
    assert_eq!(view.coverage_lsn(), 1);
    assert!(!view.reload().expect("idle reload"), "no new manifest yet");

    let mut writer = reopen(&dir);
    put(&mut writer, 2, 2, 20);
    writer.flush(2).expect("flush");
    assert!(
        view.reload().expect("reload"),
        "the new manifest is adopted"
    );
    assert_eq!(read(&view, 1), Some(10), "the older run is still readable");
    assert_eq!(read(&view, 2), Some(20), "the new run is visible");
    assert_eq!(view.coverage_lsn(), 2);
    assert!(
        Arc::ptr_eq(&first, &view.runs[0]),
        "an unchanged run keeps its mapping and index"
    );
    assert!(!view.reload().expect("idle reload"), "the view is current");

    for (n, lsn) in [(3_u8, 3_u64), (4, 4)] {
        put(&mut writer, n, lsn, u64::from(n) * 10);
        writer.flush(lsn).expect("flush");
    }
    writer.compact().expect("compact");
    assert!(view.reload().expect("reload after compaction"));
    assert_eq!(view.run_count(), 1, "the merged run replaces the old ones");
    for n in 1..=4_u8 {
        assert_eq!(
            read(&view, n),
            Some(u64::from(n) * 10),
            "id {n} survives the merge"
        );
    }
    assert!(
        view.runs.iter().all(|run| !Arc::ptr_eq(run, &first)),
        "the merged run is reopened, not reused"
    );
    drop(writer);
}

/// A view opened without writing must refuse every mutating call, and a writer
/// must refuse a reload that would drop its memtable.
#[test]
fn only_a_read_only_view_may_reload_and_only_a_writer_may_write() {
    let dir = TempDir::new();
    let mut writer = create(&dir);
    put(&mut writer, 1, 1, 10);
    writer.flush(1).expect("flush");
    assert!(matches!(writer.reload(), Err(RunStoreError::NotReadOnly)));
    drop(writer);

    let mut view = RunStore::open_read_only(&dir.store(), COLLECTION, 8).expect("read-only open");
    assert!(matches!(
        view.apply(id(2), put_record(2, 20)),
        Err(RunStoreError::ReadOnly)
    ));
    assert!(matches!(view.apply_clear(2), Err(RunStoreError::ReadOnly)));
    assert!(matches!(view.flush(2), Err(RunStoreError::ReadOnly)));
    assert!(matches!(view.compact(), Err(RunStoreError::ReadOnly)));
    assert!(matches!(view.clear(2), Err(RunStoreError::ReadOnly)));
    assert_eq!(read(&view, 1), Some(10), "the view still reads");

    // The shared compaction entry point a writer's sync uses must refuse too.
    let locked = parking_lot::RwLock::new(view);
    assert!(matches!(
        RunStore::compact_if_needed(&locked, 0, |_| {}),
        Err(RunStoreError::ReadOnly)
    ));
}

/// A rebuild keeps a frame that carries no LSN, but requires the caller to
/// resolve each key once instead of relying on LSN order.
#[test]
fn a_rebuild_keeps_version_zero_and_rejects_a_repeated_key() {
    let dir = TempDir::new();
    let mut store = create(&dir);
    store
        .apply_rebuild(id(1), put_record(0, 20))
        .expect("a frame without an LSN is not covered");
    assert_eq!(read(&store, 1), Some(20));
    assert!(matches!(
        store.apply_rebuild(id(1), put_record(5, 50)),
        Err(RunStoreError::Corrupt("duplicate key in rebuild"))
    ));
    assert_eq!(read(&store, 1), Some(20), "the first state is unchanged");
}

#[test]
fn open_removes_interrupted_rebuild_chunks_and_orphan_runs() {
    let temp = TempDir::new();
    let dir = temp.store();
    let store = super::test_util::create_pack_derived(&dir, COLLECTION, 8).unwrap();
    drop(store);
    fs::write(dir.join("compact-rebuild-0.tmp"), b"partial chunk").unwrap();
    let orphan_run = run_path(&dir, 1);
    fs::write(&orphan_run, b"orphan run").unwrap();
    let temp_manifest = manifest_path(&dir, 1).with_extension("tmp");
    fs::write(&temp_manifest, b"partial manifest").unwrap();

    let reopened = RunStore::open(&dir, COLLECTION, 8).unwrap();
    assert_eq!(reopened.run_count(), 0);
    assert!(!dir.join("compact-rebuild-0.tmp").exists());
    assert!(!orphan_run.exists());
    assert!(!temp_manifest.exists());
}

#[test]
fn empty_stream_leaves_no_run_or_temp_file() {
    let temp = TempDir::new();
    let dir = temp.store();
    let proof = PackDerivedProof {
        collection_id: COLLECTION,
        converted_through_lsn: 0,
    };
    let store = RunStore::replace_with_stream(
        &dir,
        COLLECTION,
        8,
        9,
        RunSource::pack_derived(proof),
        0,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(store.run_count(), 0);
    assert_eq!(store.coverage_lsn(), 9);
    let names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().all(|name| !name.starts_with("run-")),
        "an empty rebuild must not leave a run file: {names:?}"
    );
    assert!(
        names.iter().all(|name| !std::path::Path::new(name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("tmp"))),
        "an empty rebuild must not leave a temp file: {names:?}"
    );
}

#[test]
fn a_pack_derived_replacement_needs_proof_when_the_manifest_is_gone() {
    let temp = TempDir::new();
    let dir = temp.store();
    let mut store = create(&temp);
    put(&mut store, 1, 1, 10);
    store.flush(1).expect("flush");
    drop(store);
    let before = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    for name in &before {
        if name.to_string_lossy().starts_with("manifest-") {
            fs::remove_file(dir.join(name)).unwrap();
        }
    }
    let after_manifest_removal = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();

    let error = RunStore::replace_with_stream(
        &dir,
        COLLECTION,
        8,
        1,
        RunSource {
            origin: RunOrigin::PackDerived,
            proof: None,
        },
        1,
        |_| Ok(()),
    )
    .expect_err("without external proof the only copy must not be replaced");
    assert!(
        matches!(error, RunStoreError::UnprovenOrigin(_)),
        "the refusal names the missing proof: {error}"
    );
    let after = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(
        after, after_manifest_removal,
        "the refused replace wrote nothing"
    );
}
