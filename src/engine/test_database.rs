use super::{Database, DatabaseTransaction, PoolPolicies, PoolPolicy, TransactionOverlayGuard};
use crate::config::RuntimeConfig;
use crate::journal::Journal;
use crate::layout::ShardType;
use crate::packfile::storage::PackfileStorage;
use crate::storage::{NodeData, NodeId, StorageEngine};
use std::path::PathBuf;
use std::sync::{Arc, Barrier};

fn test_root(name: &str) -> PathBuf {
    let path =
        crate::test_scratch::root().join(format!("mtxdb-shared-db-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn run_collection_policies(collection: [u8; 16]) -> PoolPolicies {
    PoolPolicies::default().with(
        ShardType::State,
        PoolPolicy {
            run_collection: Some(crate::packfile::storage::RunCollectionConfig {
                collection_id: collection,
                value_len: 8,
            }),
            ..PoolPolicy::default()
        },
    )
}

#[test]
fn point_mapping_config_reaches_database_and_standalone_pools() {
    for (point_enabled, index_enabled) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let root = test_root(&format!(
            "config-point-mapping-{point_enabled}-{index_enabled}"
        ));
        let config = RuntimeConfig {
            point_random_mmap: point_enabled,
            ordered_index_point_random_mmap: index_enabled,
            ..RuntimeConfig::default()
        };
        let database = Database::open_with_config(root.clone(), config).unwrap();
        for shard in ShardType::ALL {
            assert_eq!(
                database.pool(shard).read_plan_policy().point_random_mmap,
                point_enabled,
                "{shard:?}"
            );
            assert_eq!(
                database
                    .pool(shard)
                    .read_plan_policy()
                    .point_random_mmap_index,
                index_enabled,
                "{shard:?}"
            );
        }
        drop(database);

        let standalone = root.join("standalone");
        let writer = PackfileStorage::open_with_config(standalone.clone(), &config).unwrap();
        assert_eq!(writer.read_plan_policy().point_random_mmap, point_enabled);
        assert_eq!(
            writer.read_plan_policy().point_random_mmap_index,
            index_enabled
        );
        drop(writer);
        let reader = PackfileStorage::open_read_only_with_config(standalone, &config).unwrap();
        assert_eq!(reader.read_plan_policy().point_random_mmap, point_enabled);
        assert_eq!(
            reader.read_plan_policy().point_random_mmap_index,
            index_enabled
        );
        drop(reader);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn configured_transaction_stage_limit_is_visible_on_the_database() {
    let root = test_root("config-stage-limit");
    let config = RuntimeConfig {
        txn_stage_limit_bytes: 1 << 20,
        ..RuntimeConfig::default()
    };
    let db = Database::open_with_config(root, config).unwrap();
    assert_eq!(db.txn_stage_limit_bytes(), 1 << 20);
}

fn prepare_partial_materialization(
    database: &Database,
    transaction: &DatabaseTransaction<'_>,
    overlay: &mut Option<TransactionOverlayGuard>,
    state_collection: [u8; 16],
    event_collection: [u8; 16],
) {
    transaction
        .put(
            ShardType::State,
            state_collection,
            node(1),
            &NodeData::new(bytes::Bytes::from_static(b"state")),
        )
        .unwrap();
    transaction
        .put(
            ShardType::EventDag,
            event_collection,
            node(2),
            &NodeData::new(bytes::Bytes::from_static(b"event")),
        )
        .unwrap();
    *overlay = Some(activate_for(database, &transaction.stage));
    database.publish_transaction(&transaction.stage).unwrap();
    transaction.stage.begin_materialization().unwrap();
    let receipt = transaction.stage.published_receipt().unwrap();
    database
        .register_new_recovery_stage(Arc::clone(&transaction.stage), receipt, overlay)
        .unwrap();
    let mutation = transaction.stage.snapshot_mutations()[ShardType::State.index()][0].clone();
    database
        .pool(ShardType::State)
        .apply_transaction_mutation(&mutation, 0)
        .unwrap();
    transaction
        .stage
        .mark_mutation_applied(ShardType::State, 0)
        .unwrap();
}

fn payload_of(value: Option<&NodeData>) -> Option<Vec<u8>> {
    value.map(|data| data.bytes.to_vec())
}

fn data(bytes: &'static [u8]) -> NodeData {
    NodeData::new(bytes::Bytes::from_static(bytes))
}

fn live_get(
    database: &Database,
    pool: ShardType,
    collection: [u8; 16],
    id: NodeId,
) -> Option<Vec<u8>> {
    payload_of(database.pool(pool).get(&collection, &id).unwrap().as_ref())
}

/// Activate the overlay for exactly the pools `stage` has writes for, as
/// commit does.
fn activate_for(database: &Database, stage: &crate::journal::TxnStage) -> TransactionOverlayGuard {
    database
        .activate_transaction_overlay(stage.touched_pools())
        .unwrap()
}

fn own_get(
    transaction: &DatabaseTransaction<'_>,
    pool: ShardType,
    collection: [u8; 16],
    id: NodeId,
) -> Option<Vec<u8>> {
    let values = transaction.get(pool, &collection, &[id]).unwrap();
    payload_of(values[0].as_ref())
}

/// A transaction reads its own staged writes, while the live pool stays
/// untouched until commit. After commit the live pool sees the write.
#[test]
fn a_transaction_reads_its_own_writes_and_others_do_not() {
    let root = test_root("transaction_reads_own_writes");
    let database = Database::open(root.clone()).unwrap();
    let collection = [7u8; 16];
    let transaction = database.begin_transaction();
    transaction
        .put(ShardType::State, collection, node(1), &data(b"staged"))
        .unwrap();

    assert_eq!(
        own_get(&transaction, ShardType::State, collection, node(1)),
        Some(b"staged".to_vec())
    );
    assert_eq!(
        live_get(&database, ShardType::State, collection, node(1)),
        None,
        "no other reader may see an uncommitted write"
    );
    transaction.commit().unwrap();
    assert_eq!(
        live_get(&database, ShardType::State, collection, node(1)),
        Some(b"staged".to_vec()),
        "commit makes the write visible to everyone"
    );
    assert_eq!(
        own_get(&transaction, ShardType::State, collection, node(1)),
        Some(b"staged".to_vec()),
        "the committed transaction still reads it, now from the live pool"
    );
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(root);
}

/// The newest staged write wins, reads fall back to live data for records
/// the transaction has not touched, and results keep the request order.
#[test]
fn transaction_reads_prefer_the_newest_write_then_the_live_pool() {
    let root = test_root("transaction_reads_layering");
    let database = Database::open(root.clone()).unwrap();
    let collection = [7u8; 16];
    database
        .pool(ShardType::State)
        .put(&collection, &node(1), &data(b"live-1"))
        .unwrap();
    database
        .pool(ShardType::State)
        .put(&collection, &node(2), &data(b"live-2"))
        .unwrap();

    let transaction = database.begin_transaction();
    transaction
        .put(ShardType::State, collection, node(1), &data(b"first"))
        .unwrap();
    transaction
        .put(ShardType::State, collection, node(1), &data(b"second"))
        .unwrap();
    let got = transaction
        .get(ShardType::State, &collection, &[node(2), node(1), node(9)])
        .unwrap();
    assert_eq!(payload_of(got[0].as_ref()), Some(b"live-2".to_vec()));
    assert_eq!(payload_of(got[1].as_ref()), Some(b"second".to_vec()));
    assert_eq!(payload_of(got[2].as_ref()), None);
    assert_eq!(
        live_get(&database, ShardType::State, collection, node(1)),
        Some(b"live-1".to_vec()),
        "live data is untouched until commit"
    );
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(root);
}

/// A staged collection delete hides the collection's live records and the
/// transaction's own earlier puts; a put staged after it is newer and is
/// seen. Other collections are unaffected, and the live pool keeps
/// everything until commit.
#[test]
fn a_staged_collection_delete_hides_older_data_but_not_newer_puts() {
    let root = test_root("transaction_reads_delete");
    let database = Database::open(root.clone()).unwrap();
    let doomed = [7u8; 16];
    let other = [8u8; 16];
    for collection in [doomed, other] {
        database
            .pool(ShardType::State)
            .put(&collection, &node(1), &data(b"live"))
            .unwrap();
    }

    let transaction = database.begin_transaction();
    transaction
        .put(ShardType::State, doomed, node(2), &data(b"before-delete"))
        .unwrap();
    transaction
        .delete_collection(ShardType::State, doomed)
        .unwrap();
    transaction
        .put(ShardType::State, doomed, node(3), &data(b"after-delete"))
        .unwrap();

    let got = transaction
        .get(ShardType::State, &doomed, &[node(1), node(2), node(3)])
        .unwrap();
    assert_eq!(payload_of(got[0].as_ref()), None, "live record hidden");
    assert_eq!(payload_of(got[1].as_ref()), None, "earlier put hidden");
    assert_eq!(
        payload_of(got[2].as_ref()),
        Some(b"after-delete".to_vec()),
        "a later put is visible"
    );
    assert_eq!(
        own_get(&transaction, ShardType::State, other, node(1)),
        Some(b"live".to_vec()),
        "other collections are unaffected"
    );
    assert_eq!(
        live_get(&database, ShardType::State, doomed, node(1)),
        Some(b"live".to_vec()),
        "the delete is not applied to the live pool before commit"
    );
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(root);
}

/// An aborted transaction leaves nothing behind: its staged writes are gone
/// for the transaction and never reached the live pool.
#[test]
fn an_aborted_transaction_leaves_no_trace() {
    let root = test_root("transaction_reads_abort");
    let database = Database::open(root.clone()).unwrap();
    let collection = [7u8; 16];
    let transaction = database.begin_transaction();
    transaction
        .put(ShardType::State, collection, node(1), &data(b"rolled-back"))
        .unwrap();
    assert_eq!(
        own_get(&transaction, ShardType::State, collection, node(1)),
        Some(b"rolled-back".to_vec())
    );
    transaction.abort().unwrap();
    assert_eq!(
        own_get(&transaction, ShardType::State, collection, node(1)),
        None,
        "an aborted transaction no longer serves its staged writes"
    );
    assert_eq!(
        live_get(&database, ShardType::State, collection, node(1)),
        None
    );
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(root);
}

/// Two open transactions do not see each other's staged writes.
#[test]
fn open_transactions_are_isolated_from_each_other() {
    let root = test_root("transaction_isolation");
    let database = Database::open(root.clone()).unwrap();
    let collection = [7u8; 16];
    let first = database.begin_transaction();
    let second = database.begin_transaction();
    first
        .put(ShardType::State, collection, node(1), &data(b"first"))
        .unwrap();
    second
        .put(ShardType::State, collection, node(2), &data(b"second"))
        .unwrap();

    assert_eq!(
        own_get(&first, ShardType::State, collection, node(1)),
        Some(b"first".to_vec())
    );
    assert_eq!(own_get(&first, ShardType::State, collection, node(2)), None);
    assert_eq!(
        own_get(&second, ShardType::State, collection, node(2)),
        Some(b"second".to_vec())
    );
    assert_eq!(
        own_get(&second, ShardType::State, collection, node(1)),
        None
    );
    drop(first);
    drop(second);
    drop(database);
    let _ = std::fs::remove_dir_all(root);
}

/// While a commit is part-way (journal published, only some mutations
/// applied to the pools, as after a failed post-commit callback that will be
/// retried) the stage no longer answers, but the transaction must still read
/// its own writes. The live store serves the whole group through the
/// transaction overlay, including the mutation not yet applied.
#[test]
fn a_transaction_still_reads_its_writes_while_its_commit_is_part_way() {
    let root = test_root("transaction_reads_mid_commit");
    let database = Database::open(root.clone()).unwrap();
    let state_collection = [0x61; 16];
    let event_collection = [0x62; 16];
    let transaction = database.begin_transaction();
    let mut overlay = None;
    prepare_partial_materialization(
        &database,
        &transaction,
        &mut overlay,
        state_collection,
        event_collection,
    );

    assert_eq!(
        own_get(&transaction, ShardType::State, state_collection, node(1)),
        Some(b"state".to_vec()),
        "an applied mutation is read from the pool"
    );
    assert_eq!(
        own_get(&transaction, ShardType::EventDag, event_collection, node(2)),
        Some(b"event".to_vec()),
        "a published but not yet applied mutation is read through the overlay"
    );
    drop(overlay);
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(root);
}

/// A large batch of reads against a large stage preserves request order
/// and resolves every id. This is a correctness test for the batch
/// layering; the indexed lookup is implemented by `lookup_many`.
#[test]
fn a_large_batch_read_preserves_order_and_values() {
    const RECORDS: u16 = 4000;
    let root = test_root("transaction_reads_large_batch");
    let database = Database::open(root.clone()).unwrap();
    let collection = [7u8; 16];
    let id_of = |index: u16| -> NodeId {
        let mut id = [0u8; 16];
        id[..2].copy_from_slice(&index.to_le_bytes());
        id
    };
    let transaction = database.begin_transaction();
    for index in 0..RECORDS {
        transaction
            .put(
                ShardType::State,
                collection,
                id_of(index),
                &NodeData::new(bytes::Bytes::from(index.to_le_bytes().to_vec())),
            )
            .unwrap();
    }
    let ids: Vec<NodeId> = (0..RECORDS).map(id_of).collect();
    let values = transaction
        .get(ShardType::State, &collection, &ids)
        .unwrap();
    assert_eq!(
        transaction.stage.lookup_many_calls(),
        1,
        "the batch is resolved by one staged scan"
    );
    assert_eq!(values.len(), usize::from(RECORDS));
    for (index, value) in values.iter().enumerate() {
        let expected = u16::try_from(index).unwrap().to_le_bytes().to_vec();
        assert_eq!(payload_of(value.as_ref()), Some(expected));
    }
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(root);
}

/// An owned transaction is not tied to a borrow: it can move to another
/// thread and still runs the whole commit sequence, so the data reaches the
/// live pool.
#[test]
fn an_owned_transaction_moves_across_threads_and_commits() {
    let root = test_root("owned_transaction");
    let database = Arc::new(Database::open(root.clone()).unwrap());
    let collection = [7u8; 16];
    let transaction = database.begin_owned_transaction();
    transaction
        .put(ShardType::State, collection, node(1), &data(b"owned"))
        .unwrap();

    let handle = std::thread::spawn(move || {
        assert_eq!(
            own_get(&transaction, ShardType::State, collection, node(1)),
            Some(b"owned".to_vec())
        );
        transaction.commit().unwrap();
    });
    handle.join().unwrap();
    assert_eq!(
        live_get(&database, ShardType::State, collection, node(1)),
        Some(b"owned".to_vec())
    );
    drop(database);
    let _ = std::fs::remove_dir_all(root);
}

/// Staged records are scoped to their pool: the same collection and id in
/// another pool is a different record.
#[test]
fn staged_reads_are_scoped_to_their_pool() {
    let root = test_root("transaction_reads_pool_scope");
    let database = Database::open(root.clone()).unwrap();
    let collection = [7u8; 16];
    let transaction = database.begin_transaction();
    transaction
        .put(ShardType::State, collection, node(1), &data(b"state"))
        .unwrap();
    assert_eq!(
        own_get(&transaction, ShardType::EventDag, collection, node(1)),
        None
    );
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(root);
}

/// Regression: once a checkpoint had reclaimed the shared WAL, every
/// transaction commit failed with a `WouldBlock` that no retry cleared and
/// the staged data was never applied. The overlay setup ran a reader's gap
/// check against a writer that never sets its own read coverage. A plain
/// pool sync is enough to reclaim, so this is the ordinary case.
#[test]
fn a_transaction_commits_after_a_checkpoint_has_reclaimed_the_wal() {
    let root = test_root("commit_after_checkpoint");
    let database = Database::open(root.clone()).unwrap();
    let collection = [7u8; 16];
    database
        .pool(ShardType::State)
        .put(&[0x99; 16], &node(1), &data(b"seed"))
        .unwrap();
    database.pool(ShardType::State).sync().unwrap();
    let wal = crate::journal::Journal::scan_read_only(database.layout().shared_wal_path()).unwrap();
    assert!(
        wal.base_lsn > 1,
        "the sync must have reclaimed the WAL past LSN 1 for this to test anything"
    );

    let transaction = database.begin_transaction();
    transaction
        .put(
            ShardType::State,
            collection,
            node(1),
            &data(b"after-checkpoint"),
        )
        .unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        live_get(&database, ShardType::State, collection, node(1)),
        Some(b"after-checkpoint".to_vec())
    );
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(root);
}

/// The owned transaction is what crosses an FFI boundary, which needs it to
/// be both `Send` and `Sync`. This fails to compile if that stops holding.
#[test]
fn an_owned_transaction_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<DatabaseTransaction<'static>>();
}

fn node(id: u8) -> NodeId {
    let mut bytes = [0u8; 16];
    bytes[15] = id;
    bytes
}

#[test]
fn opens_a_root_with_all_pools_behind_one_coordinator() {
    let root = test_root("one_coordinator");
    let db = Database::open(root.clone()).unwrap();
    for shard in ShardType::ALL {
        let pool = db.pool(shard);
        assert!(
            Arc::ptr_eq(pool.journal().as_ref().unwrap(), db.coordinator()),
            "every pool must share the one coordinator"
        );
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn server_info_is_a_shared_wal_transaction_pool() {
    let root = test_root("server_info_shared_wal");
    let collection = [0x64; 16];
    let db = Database::open(root.clone()).unwrap();
    let transaction = db.begin_transaction();
    transaction
        .put(
            ShardType::ServerInfo,
            collection,
            node(4),
            &data(b"server-info"),
        )
        .unwrap();
    transaction
        .put(ShardType::State, collection, node(5), &data(b"state"))
        .unwrap();
    assert_eq!(transaction.stage.touched_pools(), [true, false, true]);

    transaction.commit().unwrap();
    let scan = Journal::scan_read_only(root.join("wal.bin")).unwrap();
    assert_eq!(scan.groups.len(), 1);
    let pools = scan.groups[0]
        .entries
        .iter()
        .map(|entry| entry.pool)
        .collect::<Vec<_>>();
    assert!(pools.contains(&ShardType::State));
    assert!(pools.contains(&ShardType::ServerInfo));

    drop(transaction);
    drop(db);
    let reopened = Database::open(root.clone()).unwrap();
    assert_eq!(
        reopened
            .pool(ShardType::ServerInfo)
            .get(&collection, &node(4))
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"server-info"
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn transaction_abort_keeps_staged_mutations_invisible() {
    let root = test_root("transaction_abort");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x51; 16];
    let node_id = node(1);
    let transaction = db.begin_transaction();
    transaction
        .put(
            ShardType::State,
            collection,
            node_id,
            &NodeData::new(bytes::Bytes::from_static(b"not committed")),
        )
        .unwrap();
    assert!(db
        .pool(ShardType::State)
        .get(&collection, &node_id)
        .unwrap()
        .is_none());
    transaction.abort().unwrap();
    drop(transaction);
    assert!(db
        .pool(ShardType::State)
        .get(&collection, &node_id)
        .unwrap()
        .is_none());
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn transaction_rejects_mutations_after_completion() {
    let root = test_root("transaction_terminal_mutations");
    let database = Database::open(root.clone()).unwrap();
    let collection = [0x5A; 16];
    let node_id = node(1);
    let data = NodeData::new(bytes::Bytes::from_static(b"late"));

    let published = database.begin_transaction();
    published.commit().unwrap();
    assert!(published
        .put(ShardType::State, collection, node_id, &data)
        .is_err());
    assert!(published
        .delete_collection(ShardType::State, collection)
        .is_err());

    let discarded = database.begin_transaction();
    discarded.abort().unwrap();
    assert!(discarded
        .put(ShardType::State, collection, node_id, &data)
        .is_err());
    assert!(discarded
        .delete_collection(ShardType::State, collection)
        .is_err());

    drop(database);
    let _ = std::fs::remove_dir_all(&root);
}

/// The overlay is reused across lone transactions to avoid rescanning the
/// WAL. A stale entry from an earlier transaction must never shadow a value
/// written directly to the pool afterwards.
#[test]
fn reused_overlay_does_not_shadow_a_later_direct_write() {
    let root = test_root("overlay_reuse_shadow");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x71; 16];
    let first = db.begin_transaction();
    first
        .put(ShardType::EventDag, collection, node(1), &data(b"old"))
        .unwrap();
    first.commit().unwrap();
    db.pool(ShardType::EventDag)
        .put(&collection, &node(1), &data(b"new"))
        .unwrap();
    let second = db.begin_transaction();
    second
        .put(ShardType::EventDag, collection, node(2), &data(b"other"))
        .unwrap();
    second.commit().unwrap();
    assert_eq!(
        live_get(&db, ShardType::EventDag, collection, node(1)),
        Some(b"new".to_vec())
    );
    assert_eq!(
        live_get(&db, ShardType::EventDag, collection, node(2)),
        Some(b"other".to_vec())
    );
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// A retained overlay is cleared with its delete boundary, so an earlier
/// transaction's collection delete must neither resurrect old records nor
/// hide records written after it.
#[test]
fn reused_overlay_keeps_a_collection_delete_from_resurrecting_records() {
    let root = test_root("overlay_reuse_delete");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x72; 16];
    let put = |id: u8, value: &'static [u8]| {
        let txn = db.begin_transaction();
        txn.put(ShardType::EventDag, collection, node(id), &data(value))
            .unwrap();
        txn.commit().unwrap();
    };
    put(1, b"before");
    let delete = db.begin_transaction();
    delete
        .delete_collection(ShardType::EventDag, collection)
        .unwrap();
    delete.commit().unwrap();
    put(2, b"after");
    assert_eq!(
        live_get(&db, ShardType::EventDag, collection, node(1)),
        None
    );
    assert_eq!(
        live_get(&db, ShardType::EventDag, collection, node(2)),
        Some(b"after".to_vec())
    );
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// Lone transactions alternate between two pools while a checkpoint
/// reclaims the WAL in between. The retained overlays must rebuild past the
/// replaced segment and keep applying only their own pool's frames.
#[test]
fn reused_overlay_survives_reclaim_with_interleaved_pools() {
    let root = test_root("overlay_reuse_reclaim");
    let db = Database::open(root.clone()).unwrap();
    let state = [0x73; 16];
    let events = [0x74; 16];
    let commit_pair = |round: u8| {
        for (pool, collection) in [(ShardType::State, state), (ShardType::EventDag, events)] {
            let txn = db.begin_transaction();
            txn.put(pool, collection, node(round), &data(b"value"))
                .unwrap();
            txn.commit().unwrap();
        }
    };
    for round in 1..=3 {
        commit_pair(round);
    }
    db.pool(ShardType::State).sync_all().unwrap();
    db.pool(ShardType::EventDag).sync_all().unwrap();
    for round in 4..=6 {
        commit_pair(round);
    }
    for round in 1..=6 {
        assert_eq!(
            live_get(&db, ShardType::State, state, node(round)),
            Some(b"value".to_vec())
        );
        assert_eq!(
            live_get(&db, ShardType::EventDag, events, node(round)),
            Some(b"value".to_vec())
        );
        // Each pool holds only its own collection.
        assert_eq!(live_get(&db, ShardType::State, events, node(round)), None);
        assert_eq!(live_get(&db, ShardType::EventDag, state, node(round)), None);
    }
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// Commit cost must not grow with the unreclaimed WAL: a lone commit
/// scans only the group it appended, however long the segment already is.
#[test]
fn lone_commits_scan_only_the_appended_suffix() {
    let root = test_root("overlay_scan_bounded");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x75; 16];
    let pool = db.pool(ShardType::EventDag);
    let commit = |seq: u16| {
        let before = pool.transaction_overlay_scanned_bytes();
        let txn = db.begin_transaction();
        for record in 0..4u8 {
            let mut id = [0u8; 16];
            id[..2].copy_from_slice(&seq.to_le_bytes());
            id[15] = record;
            txn.put(ShardType::EventDag, collection, id, &data(b"payload"))
                .unwrap();
        }
        txn.commit().unwrap();
        pool.transaction_overlay_scanned_bytes() - before
    };
    for seq in 0..50 {
        commit(seq);
    }
    let early = commit(50);
    for seq in 51..500 {
        commit(seq);
    }
    let late = commit(500);
    assert!(early > 0, "a commit must scan its own group");
    assert!(
        late <= early.saturating_mul(2),
        "commit scanned {late} bytes after 500 commits but {early} after 50: \
             the overlay is rescanning the WAL"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// On a shared WAL, one pool's checkpoint tail in flight holds only that
/// pool's coverage: the other pool checkpoints and reports as usual, the
/// shared segment keeps what the held pool has not covered (and names it as
/// the blocker), a crash at that instant loses nothing, and once the tail
/// installs its image the segment is reclaimed.
#[test]
fn a_pool_in_a_background_checkpoint_holds_only_its_own_coverage() {
    let root = test_root("shared_wal_background_checkpoint");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x5B; 16];
    let state = db.pool(ShardType::State);
    let events = db.pool(ShardType::EventDag);
    state.set_background_checkpoint(true);
    let commit = |seq: u8| {
        let txn = db.begin_transaction();
        for pool in [ShardType::State, ShardType::EventDag] {
            txn.put(pool, collection, node(seq), &data(b"payload"))
                .unwrap();
        }
        txn.commit().unwrap();
    };
    commit(1);
    let release = state.hold_next_checkpoint_tail(false);
    state.sync().unwrap();
    assert!(state.checkpoint_in_flight());
    let state_before = state.durable_coverage();

    commit(2);
    events.sync_all().unwrap();
    assert!(
        events.durable_coverage() > 0,
        "the other pool checkpoints and reports as usual"
    );
    assert_eq!(
        state.durable_coverage(),
        state_before,
        "the held pool claims nothing until its image is durable"
    );
    assert!(
        db.coordinator()
            .reclaim_blockers()
            .contains(&ShardType::State),
        "the held pool is what holds the shared segment back"
    );
    // Another sync of the held pool appends only; it starts no second tail.
    state.sync().unwrap();
    assert!(state.checkpoint_in_flight());

    // A crash now (packs cut to what an fsync covered): the copy reopens
    // with every committed record.
    let crashed = test_root("shared_wal_background_checkpoint_crash");
    crash_image(&db, &root, &crashed);
    let after_crash = Database::open(crashed.clone()).unwrap();
    for pool in [ShardType::State, ShardType::EventDag] {
        for seq in [1, 2] {
            assert!(
                live_get(&after_crash, pool, collection, node(seq)).is_some(),
                "{pool:?} record {seq} must survive a crash mid-tail"
            );
        }
    }
    drop(after_crash);
    let _ = std::fs::remove_dir_all(crashed);

    drop(release);
    state.wait_for_checkpoint();
    let covered_by_tail = state.durable_coverage();
    assert!(covered_by_tail > state_before);
    // The tail covered what was committed at its handoff. Commit 2 came
    // later, so State still holds the segment until a coverage step covers
    // it: force one by making the segment over its trigger.
    assert!(
        db.coordinator()
            .reclaim_blockers()
            .contains(&ShardType::State),
        "commit 2 is not covered by the tail's image"
    );
    db.coordinator().set_reclaim_trigger_len(1);
    state.sync_all().unwrap();
    state.wait_for_checkpoint();
    events.sync_all().unwrap();
    assert!(state.durable_coverage() > covered_by_tail);
    assert!(
        !db.coordinator()
            .reclaim_blockers()
            .contains(&ShardType::State),
        "once State covers commit 2 it no longer holds the segment"
    );
    drop(db);
    let reopened = Database::open(root.clone()).unwrap();
    for pool in [ShardType::State, ShardType::EventDag] {
        for seq in [1, 2] {
            assert!(live_get(&reopened, pool, collection, node(seq)).is_some());
        }
    }
    drop(reopened);
    let _ = std::fs::remove_dir_all(root);
}

/// Remediation of a pool whose checkpoint tail is already running starts no
/// second tail (it would rotate the epoch again and race the first tail on
/// the same checkpoint file); remediation of the other pool starts its own
/// and leaves the held pool's coverage alone. Every record survives.
#[test]
fn remediating_a_pool_with_a_tail_running_starts_no_second_tail() {
    let root = test_root("shared_wal_remediation_with_tail");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x5C; 16];
    let state = db.pool(ShardType::State);
    let events = db.pool(ShardType::EventDag);
    state.set_background_checkpoint(true);
    events.set_background_checkpoint(true);
    let commit = |seq: u8| {
        let txn = db.begin_transaction();
        for pool in [ShardType::State, ShardType::EventDag] {
            txn.put(pool, collection, node(seq), &data(b"payload"))
                .unwrap();
        }
        txn.commit().unwrap();
    };
    commit(1);
    let release = state.hold_next_checkpoint_tail(false);
    state.sync().unwrap();
    assert!(state.checkpoint_in_flight());
    assert_eq!(state.stats().checkpoint_tails_started, 1);
    let state_before = state.durable_coverage();

    commit(2);
    state.force_index_checkpoint_detached().unwrap();
    assert_eq!(
        state.stats().checkpoint_tails_started,
        1,
        "remediating a pool whose tail is running must not start another"
    );
    events.force_index_checkpoint_detached().unwrap();
    assert_eq!(events.stats().checkpoint_tails_started, 1);
    events.wait_for_checkpoint();
    assert!(events.durable_coverage() > 0);
    assert_eq!(
        state.durable_coverage(),
        state_before,
        "the other pool's remediation leaves the held pool's coverage alone"
    );

    // A crash at this instant — State's tail still held, EventDag's already
    // installed — must lose nothing: the copy reopens with every committed
    // record of both pools.
    let crashed = test_root("shared_wal_remediation_with_tail_crash");
    crash_image(&db, &root, &crashed);
    let after_crash = Database::open(crashed.clone()).unwrap();
    for pool in [ShardType::State, ShardType::EventDag] {
        for seq in [1, 2] {
            assert!(
                live_get(&after_crash, pool, collection, node(seq)).is_some(),
                "{pool:?} record {seq} must survive a crash with a tail held"
            );
        }
    }
    drop(after_crash);
    let _ = std::fs::remove_dir_all(crashed);

    drop(release);
    state.wait_for_checkpoint();
    assert!(state.durable_coverage() > state_before);
    drop(db);
    let reopened = Database::open(root.clone()).unwrap();
    for pool in [ShardType::State, ShardType::EventDag] {
        for seq in [1, 2] {
            assert!(
                live_get(&reopened, pool, collection, node(seq)).is_some(),
                "{pool:?} record {seq} must survive"
            );
        }
    }
    drop(reopened);
    let _ = std::fs::remove_dir_all(root);
}

/// While a transaction holds the overlay it is on the read path, so its
/// staged group is visible before materialization; once the last user
/// releases it, the overlay leaves the read path, and writer reads stop
/// refreshing a journal that only repeats the index.
#[test]
fn transaction_overlay_is_on_the_read_path_only_while_a_transaction_uses_it() {
    let root = test_root("overlay_read_path");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x76; 16];
    let pool = db.pool(ShardType::EventDag);
    assert!(!pool.read_journal_installed());
    let txn = db.begin_transaction();
    txn.put(ShardType::EventDag, collection, node(1), &data(b"staged"))
        .unwrap();
    let overlay = activate_for(&db, &txn.stage);
    db.publish_transaction(&txn.stage).unwrap();
    assert!(pool.read_journal_installed());
    let visible = pool.get_read_committed(&collection, &[node(1)]).unwrap();
    assert_eq!(payload_of(visible[0].as_ref()), Some(b"staged".to_vec()));
    drop(overlay);
    assert!(!pool.read_journal_installed());
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// After many lone commits and a checkpoint, a writer's read-committed reads
/// must not have a journal overlay installed, and must still return every
/// committed record.
#[test]
fn writer_reads_leave_the_overlay_off_after_commits_and_sync() {
    let root = test_root("overlay_writer_reads");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x77; 16];
    let pool = db.pool(ShardType::EventDag);
    for seq in 0..200u8 {
        let txn = db.begin_transaction();
        txn.put(ShardType::EventDag, collection, node(seq), &data(b"value"))
            .unwrap();
        txn.commit().unwrap();
        assert!(!pool.read_journal_installed());
    }
    pool.sync_all().unwrap();
    for seq in 0..200u8 {
        let read = pool.get_read_committed(&collection, &[node(seq)]).unwrap();
        assert!(read[0].is_some(), "record {seq} must stay readable");
    }
    assert!(!pool.read_journal_installed());
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn read_snapshot_after_sync_reads_database_pool_records() {
    let root = test_root("snapshot_after_sync");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x79; 16];
    let pool = db.pool(ShardType::State);
    let txn = db.begin_transaction();
    txn.put(ShardType::State, collection, node(1), &data(b"value"))
        .unwrap();
    txn.commit().unwrap();
    pool.sync_all().unwrap();

    let snapshot = pool.read_snapshot().unwrap();
    let records = snapshot.get(&collection, &[node(1)]).unwrap();
    assert_eq!(payload_of(records[0].as_ref()), Some(b"value".to_vec()));

    drop(snapshot);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// One thread commits while another reads: a reader must see every commit
/// the writer has finished, whether or not the overlay is installed at that
/// moment.
#[test]
fn concurrent_reads_see_every_finished_commit() {
    use std::sync::atomic::{AtomicU8, Ordering};
    let root = test_root("overlay_concurrent");
    let db = Arc::new(Database::open(root.clone()).unwrap());
    let collection = [0x78; 16];
    let finished = Arc::new(AtomicU8::new(0));
    let writer = {
        let db = Arc::clone(&db);
        let finished = Arc::clone(&finished);
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || {
                for seq in 1..=200u8 {
                    let txn = db.begin_transaction();
                    txn.put(ShardType::EventDag, collection, node(seq), &data(b"value"))
                        .unwrap();
                    txn.commit().unwrap();
                    finished.store(seq, Ordering::Release);
                }
            })
            .unwrap()
    };
    let pool = Arc::clone(db.pool(ShardType::EventDag));
    while finished.load(Ordering::Acquire) < 200 {
        let done = finished.load(Ordering::Acquire);
        if done > 0 {
            let read = pool.get_read_committed(&collection, &[node(done)]).unwrap();
            assert!(
                read[0].is_some(),
                "commit {done} finished but is unreadable"
            );
        }
    }
    writer.join().unwrap();
    drop(pool);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// One transaction writes nodes and the root that names them, across two
/// pools and two collections. A reader that observes a root must also observe
/// every node the root names: the root is never visible before its nodes, even
/// while the commit is part-way through materializing.
#[test]
fn a_reader_never_sees_a_root_before_its_nodes() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const ROUNDS: u8 = 200;
    let root = test_root("root_after_nodes");
    let db = Arc::new(Database::open(root.clone()).unwrap());
    let nodes_collection = [0x7a; 16];
    let sibling_collection = [0x7b; 16];
    let roots_collection = [0x7c; 16];
    let done = Arc::new(AtomicBool::new(false));
    let writer = {
        let db = Arc::clone(&db);
        let done = Arc::clone(&done);
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || {
                for seq in 1..=ROUNDS {
                    let txn = db.begin_transaction();
                    txn.put(
                        ShardType::State,
                        nodes_collection,
                        node(seq),
                        &data(b"node"),
                    )
                    .unwrap();
                    txn.put(
                        ShardType::State,
                        sibling_collection,
                        node(seq),
                        &data(b"sib"),
                    )
                    .unwrap();
                    txn.put(
                        ShardType::EventDag,
                        roots_collection,
                        node(0),
                        &NodeData::new(bytes::Bytes::copy_from_slice(&[seq])),
                    )
                    .unwrap();
                    txn.commit().unwrap();
                }
                done.store(true, Ordering::Release);
            })
            .unwrap()
    };
    let state = Arc::clone(db.pool(ShardType::State));
    let roots = Arc::clone(db.pool(ShardType::EventDag));
    let mut last_seen = 0u8;
    while !done.load(Ordering::Acquire) {
        let read = roots
            .get_read_committed(&roots_collection, &[node(0)])
            .unwrap();
        let Some(published) = read[0].as_ref() else {
            continue;
        };
        let seq = published.bytes[0];
        assert!(
            seq >= last_seen,
            "root went backwards: {seq} after {last_seen}"
        );
        last_seen = seq;
        for collection in [nodes_collection, sibling_collection] {
            let nodes = state.get_read_committed(&collection, &[node(seq)]).unwrap();
            assert!(
                nodes[0].is_some(),
                "root {seq} was visible before its node in collection {collection:?}"
            );
        }
    }
    writer.join().unwrap();
    drop(state);
    drop(roots);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// While a transaction overlay is active, a read of a key the overlay does
/// not hold must fall through to the live index once, not bounce between
/// the overlay path and the durable path until the stack overflows.
#[test]
fn reading_an_unstaged_key_during_an_active_overlay_reaches_the_index() {
    let root = test_root("overlay_unstaged_read");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x79; 16];
    let pool = db.pool(ShardType::EventDag);
    pool.put(&collection, &node(1), &data(b"durable")).unwrap();
    let txn = db.begin_transaction();
    txn.put(ShardType::EventDag, collection, node(2), &data(b"staged"))
        .unwrap();
    let overlay = activate_for(&db, &txn.stage);
    db.publish_transaction(&txn.stage).unwrap();
    let by_get = pool.get(&collection, &node(1)).unwrap();
    assert_eq!(payload_of(by_get.as_ref()), Some(b"durable".to_vec()));
    let by_many = pool.get_many(&collection, &[node(1), node(3)]).unwrap();
    assert_eq!(payload_of(by_many[0].as_ref()), Some(b"durable".to_vec()));
    assert!(by_many[1].is_none());
    drop(overlay);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// Small enough that a few hundred KiB of commits cross it.
const TEST_RECLAIM_TRIGGER_LEN: u64 = 256 << 10;

/// Write committed transactions that stage into each of the `active` pools
/// and sync every round, idle pools first while the segment is still
/// large. Returns the largest WAL seen after a round's syncs (past round
/// 0) and asserts that no idle pool ever rewrites its checkpoint or moves its
/// `journal.lsn` after its first checkpoint, while every active pool does
/// checkpoint once the segment is large. The segment can only be reclaimed
/// once all the active pools have reported coverage.
fn run_bounded_wal_rounds(name: &str, active: &[ShardType], defer_rewrites: bool) -> u64 {
    use crate::PackfileStorage;
    assert!(!active.is_empty(), "at least one pool must be active");
    for (index, pool) in active.iter().enumerate() {
        assert!(
            !active.iter().take(index).any(|earlier| earlier == pool),
            "duplicate active pool: {pool:?}"
        );
    }
    let root = test_root(name);
    let db = Database::open(root.clone()).unwrap();
    db.coordinator()
        .set_reclaim_trigger_len(TEST_RECLAIM_TRIGGER_LEN);
    if defer_rewrites {
        // A budget that would defer every structural rewrite for an hour must
        // not hold back the checkpoint the size trigger forces.
        for pool in ShardType::ALL {
            db.pool(pool)
                .set_checkpoint_rewrite_budget(std::time::Duration::from_secs(3600), 0);
        }
    }
    let collection = [0x7a; 16];
    let wal = db.layout().shared_wal_path();
    let mut order: Vec<ShardType> = ShardType::ALL
        .into_iter()
        .filter(|pool| !active.contains(pool))
        .collect();
    order.extend_from_slice(active);
    let lsn_of = |pool: ShardType| PackfileStorage::read_journal_lsn(&db.layout().pool_path(pool));
    let mut idle_lsn: Vec<Option<u64>> = vec![None; ShardType::ALL.len()];
    let mut active_advanced = vec![false; ShardType::ALL.len()];
    let mut next = 0u64;
    let mut largest_after_sync = 0u64;
    for round in 0..8 {
        for _ in 0..60 {
            let txn = db.begin_transaction();
            for _ in 0..20 {
                let mut id = [0u8; 16];
                id[..8].copy_from_slice(&next.to_le_bytes());
                next = next.saturating_add(1);
                for pool in active {
                    txn.put(*pool, collection, id, &NodeData::from_slice(&[0x5a; 256]))
                        .unwrap();
                }
            }
            txn.commit().unwrap();
        }
        for pool in &order {
            let before = db.pool(*pool).durable_coverage();
            db.pool(*pool).sync_all().unwrap();
            let advanced = db.pool(*pool).durable_coverage() > before;
            let index = ShardType::ALL
                .iter()
                .position(|known| known == pool)
                .unwrap();
            if active.contains(pool) {
                // Whether it took a full checkpoint or a delta coverage batch,
                // the size trigger must make it advance its coverage.
                active_advanced[index] |= round > 0 && advanced;
            } else if round == 0 {
                idle_lsn[index] = Some(lsn_of(*pool));
            } else {
                let timings = db.pool(*pool).sync_timings().unwrap();
                assert!(
                    !advanced && timings.checkpoint.is_zero() && timings.delta_log.is_zero(),
                    "round {round}: idle {pool:?} did index or coverage work"
                );
                assert_eq!(
                    Some(lsn_of(*pool)),
                    idle_lsn[index],
                    "round {round}: idle {pool:?} moved its coverage"
                );
            }
        }
        if round > 0 {
            largest_after_sync = largest_after_sync.max(std::fs::metadata(&wal).unwrap().len());
        }
    }
    for pool in active {
        let index = ShardType::ALL
            .iter()
            .position(|known| known == pool)
            .unwrap();
        assert!(
            active_advanced[index],
            "{pool:?} never advanced its coverage under the size trigger"
        );
    }
    drop(db);
    let _ = std::fs::remove_dir_all(root);
    largest_after_sync
}

/// The WAL must stay below the reclaim trigger after each round's syncs.
fn assert_wal_bounded(name: &str, active: &[ShardType]) {
    assert_wal_bounded_with(name, active, false);
}

fn assert_wal_bounded_with(name: &str, active: &[ShardType], defer_rewrites: bool) {
    let largest = run_bounded_wal_rounds(name, active, defer_rewrites);
    assert!(
        largest < TEST_RECLAIM_TRIGGER_LEN,
        "{active:?}: the WAL stayed at {largest} bytes after a round's syncs; it must be \
             reclaimed once past {TEST_RECLAIM_TRIGGER_LEN} bytes"
    );
}

/// `sync_all` after the first checkpoint only appends index deltas, which do
/// not record journal coverage, so the shared WAL was never reclaimed again
/// and grew until commits failed with "journal segment is full". A large
/// segment must force a full checkpoint so the WAL stays bounded, whichever
/// pool carries the frames: each pool must be compared with its own
/// committed LSN and its own `journal.lsn`.
#[test]
fn repeated_syncs_keep_the_shared_wal_bounded_with_only_state_active() {
    assert_wal_bounded("wal_bounded_state", &[ShardType::State]);
}

#[test]
fn repeated_syncs_keep_the_shared_wal_bounded_with_only_event_dag_active() {
    assert_wal_bounded("wal_bounded_event", &[ShardType::EventDag]);
}

#[test]
fn repeated_syncs_keep_the_shared_wal_bounded_with_only_edges_active() {
    assert_wal_bounded("wal_bounded_edges", &[ShardType::ServerInfo]);
}

/// With two contributing pools the segment is only reclaimable once both
/// have reported coverage, and the third stays idle throughout.
#[test]
fn repeated_syncs_keep_the_shared_wal_bounded_with_two_pools_active() {
    assert_wal_bounded("wal_bounded_two", &[ShardType::State, ShardType::EventDag]);
}

/// A configured checkpoint-rewrite deferral budget must not postpone the
/// checkpoint the size trigger forces: the segment would fill and commits
/// would fail.
#[test]
fn a_deferral_budget_does_not_hold_back_the_forced_reclaim() {
    assert_wal_bounded_with("wal_bounded_deferred", &[ShardType::EventDag], true);
}

/// A transaction that stages writes for one pool must not activate (and so
/// rescan the journal for) the overlay on the others.
#[test]
fn overlay_is_activated_only_on_the_pools_a_transaction_stages() {
    let root = test_root("overlay_touched_pools");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x7b; 16];
    let txn = db.begin_transaction();
    txn.put(ShardType::EventDag, collection, node(1), &data(b"staged"))
        .unwrap();
    assert_eq!(txn.stage.touched_pools(), [false, true, false]);
    let overlay = activate_for(&db, &txn.stage);
    assert!(db.pool(ShardType::EventDag).read_journal_installed());
    assert!(!db.pool(ShardType::State).read_journal_installed());
    assert!(!db.pool(ShardType::ServerInfo).read_journal_installed());
    drop(overlay);
    assert!(!db.pool(ShardType::EventDag).read_journal_installed());
    // A transaction that stages for two pools touches exactly those two.
    let mixed = db.begin_transaction();
    mixed
        .put(ShardType::State, collection, node(2), &data(b"state"))
        .unwrap();
    mixed
        .put(ShardType::ServerInfo, collection, node(3), &data(b"info"))
        .unwrap();
    assert_eq!(mixed.stage.touched_pools(), [true, false, true]);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// Commit `count` transactions, each staging 20 records into every pool in
/// `pools`. Stops at the first error.
fn commit_batch(
    db: &Database,
    pools: &[ShardType],
    next: &mut u64,
    count: usize,
) -> Result<(), crate::storage::StorageError> {
    use crate::storage::StorageError;
    let collection = [0x7c; 16];
    for _ in 0..count {
        let txn = db.begin_transaction();
        for _ in 0..20 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&next.to_le_bytes());
            *next = next.saturating_add(1);
            for pool in pools {
                txn.put(*pool, collection, id, &NodeData::from_slice(&[0x5a; 256]))
                    .map_err(StorageError::Io)?;
            }
        }
        txn.commit()?;
    }
    Ok(())
}

/// A small database whose segment cap is 1 MiB, so its trigger is 256 KiB
/// and its emergency line 768 KiB.
fn small_segment_database(name: &str) -> (Database, PathBuf) {
    let root = test_root(name);
    let db = Database::open(root.clone()).unwrap();
    db.coordinator().set_segment_cap(1 << 20);
    (db, root)
}

/// The real-stack counterpart of
/// `a_pool_that_never_reports_stalls_reclaim_visibly_and_without_thrashing` in
/// the journal tests, which runs the same policy at full scale without fsyncs.
/// Here a real `EventDag` sync must stop repeating a checkpoint that cannot
/// help while `State` stays silent, and the commit that finally hits the hard
/// limit must name the pool it waits on. A small cap reaches both the
/// back-off zone and the limit in a handful of real commits and syncs; the
/// proportions are unchanged.
#[test]
fn a_pool_that_never_reports_stalls_reclaim_visibly_and_without_thrashing() {
    let (db, root) = small_segment_database("lagging_no_remediation");
    db.coordinator().set_segment_cap(1 << 18);
    db.coordinator().set_blocker_remediation(|_| {});
    let pools = [ShardType::State, ShardType::EventDag];
    let coordinator = db.coordinator();
    let emergency = coordinator.segment_cap() - coordinator.segment_cap() / 4;
    let trigger = coordinator.reclaim_trigger_len();
    let mut next = 0u64;
    let collection = [0x7d; 16];
    // Each round must grow the segment by less than the retry growth (an
    // eighth of the trigger), or every sync is legitimately allowed to retry
    // and the back-off never has a chance to apply.
    let commit_small = |next: &mut u64| {
        let txn = db.begin_transaction();
        for _ in 0..8 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&next.to_le_bytes());
            *next = next.saturating_add(1);
            for pool in pools {
                txn.put(pool, collection, id, &NodeData::from_slice(&[0x5a; 256]))
                    .unwrap();
            }
        }
        txn.commit()
    };
    // Syncs and checkpoints taken while the segment is stalled but short of
    // the emergency line, where the back-off applies.
    let mut backed_off_syncs = 0usize;
    let mut backed_off_checkpoints = 0usize;
    let mut rounds = 0usize;
    let failure = loop {
        if let Err(error) = commit_small(&mut next) {
            break error;
        }
        let in_back_off_zone =
            coordinator.is_reclaim_stalled() && coordinator.segment_len() < emergency;
        db.pool(ShardType::EventDag).sync_all().unwrap();
        if in_back_off_zone {
            backed_off_syncs += 1;
            if !db
                .pool(ShardType::EventDag)
                .sync_timings()
                .unwrap()
                .checkpoint
                .is_zero()
            {
                backed_off_checkpoints += 1;
            }
        }
        rounds += 1;
        assert!(rounds < 100, "the segment never filled");
    };
    let message = failure.to_string();
    assert!(message.contains("segment is full"), "{message}");
    assert!(
        message.contains("waiting on pools") && message.contains("State"),
        "the error must name the lagging pool: {message}"
    );
    assert!(coordinator.is_reclaim_stalled());
    assert_eq!(coordinator.reclaim_stalls(), 1, "one stall, reported once");
    assert_eq!(coordinator.reclaim_blockers(), vec![ShardType::State]);
    // The segment may only retry after growing by an eighth of the trigger,
    // so the zone allows at most (emergency - trigger) / (trigger / 8)
    // retries however many syncs happen in it.
    let bound = usize::try_from((emergency - trigger) / (trigger / 8)).unwrap() + 2;
    assert!(
        backed_off_checkpoints <= bound,
        "{backed_off_checkpoints} forced checkpoints in the back-off zone; at most {bound}"
    );
    assert!(
        backed_off_checkpoints * 2 < backed_off_syncs,
        "EventDag checkpointed {backed_off_checkpoints} times in {backed_off_syncs} syncs"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// The real-stack counterpart of `a_healthy_sequential_pool_sync_is_not_a_stall`
/// in the journal tests, which runs 150 rounds at full scale without fsyncs.
/// Pools sync one after another, so the first to cross the trigger cannot yet
/// reclaim what the others have not reported. That is normal: it must neither be
/// counted nor logged as a stall, and the later pool's coverage clears the
/// pending state. A small trigger makes the crossing a few real commits and
/// syncs; the proportions are the same.
#[test]
fn a_healthy_sequential_sync_is_not_reported_as_a_stall() {
    let (db, root) = small_segment_database("healthy_sequential");
    db.coordinator().set_reclaim_trigger_len(16 << 10);
    let pools = [ShardType::State, ShardType::EventDag];
    let coordinator = db.coordinator();
    let mut next = 0u64;
    let mut saw_pending = false;
    for round in 0..6 {
        commit_batch(&db, &pools, &mut next, 1)
            .unwrap_or_else(|error| panic!("round {round}: {error}"));
        db.pool(ShardType::EventDag).sync_all().unwrap();
        saw_pending |= coordinator.is_reclaim_stalled();
        db.pool(ShardType::State).sync_all().unwrap();
        assert_eq!(
            coordinator.reclaim_stalls(),
            0,
            "round {round}: a healthy crossing was reported as a stall"
        );
    }
    assert!(
        saw_pending,
        "the first pool to cross must have seen a pending stall, or this proves nothing"
    );
    assert!(
        !coordinator.is_reclaim_stalled(),
        "the second pool's coverage must clear it"
    );
    assert!(coordinator.reclaim_trigger_len() > 0);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// The real-stack counterpart of `a_silent_pool_is_reported_only_after_the_grace_period`
/// in the journal tests, which proves the grace arithmetic at full scale without
/// fsyncs. This one proves a real `sync_all` reports the coverage that policy
/// consumes: a pool that stays silent is reported, but only after the segment
/// has grown by an eighth of the trigger past the first failed reclaim, and
/// once. The trigger is small so that grace (an eighth of it) is reached in a
/// few real commits and syncs instead of a hundred; the proportions are the
/// same.
#[test]
fn a_silent_contributor_is_reported_after_the_grace_period() {
    let (db, root) = small_segment_database("stall_grace");
    db.coordinator().set_blocker_remediation(|_| {});
    db.coordinator().set_reclaim_trigger_len(16 << 10);
    let pools = [ShardType::State, ShardType::EventDag];
    let coordinator = db.coordinator();
    let grace = coordinator.reclaim_trigger_len() / 8;
    let mut next = 0u64;
    let mut first_len = None;
    let mut reported_at = None;
    let mut rounds_after_report = 0;
    for _ in 0..60 {
        if commit_batch(&db, &pools, &mut next, 1).is_err() {
            break;
        }
        db.pool(ShardType::EventDag).sync_all().unwrap();
        if first_len.is_none() && coordinator.is_reclaim_stalled() {
            first_len = Some(coordinator.segment_len());
            assert_eq!(coordinator.reclaim_stalls(), 0, "reported with no grace");
        }
        if reported_at.is_none() && coordinator.reclaim_stalls() > 0 {
            reported_at = Some(coordinator.segment_len());
        }
        if reported_at.is_some() {
            // Keep going a little: a stall that repeats would show here.
            rounds_after_report += 1;
            if rounds_after_report >= 6 {
                break;
            }
        }
    }
    let first_len = first_len.expect("the pending stall was never seen");
    let reported_at = reported_at.expect("a silent pool was never reported");
    assert!(
        reported_at >= first_len + grace,
        "reported at {reported_at}, only {} past the first failure",
        reported_at - first_len
    );
    assert_eq!(coordinator.reclaim_stalls(), 1, "one stall, reported once");
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// Measurement, not policy: with a pool that never reports, count what the
/// emergency zone costs. Every sync there may force a checkpoint; this
/// records how many did, whether any reclaimed anything, and how much
/// headroom the commits had left.
#[test]
fn emergency_zone_cost_with_a_pool_that_never_reports() {
    let (db, root) = small_segment_database("emergency_cost");
    db.coordinator().set_blocker_remediation(|_| {});
    let pools = [ShardType::State, ShardType::EventDag];
    let coordinator = db.coordinator();
    let cap = coordinator.segment_cap();
    let emergency = cap - cap / 4;
    let mut next = 0u64;
    let mut syncs = 0usize;
    let mut checkpoints = 0usize;
    let mut no_progress = 0usize;
    let mut slowest = std::time::Duration::ZERO;
    let mut min_headroom = u64::MAX;
    let mut rounds = 0usize;
    loop {
        if commit_batch(&db, &pools, &mut next, 1).is_err() {
            break;
        }
        let before = coordinator.segment_len();
        if before >= emergency {
            let cover_before = db.pool(ShardType::EventDag).durable_coverage();
            let started = std::time::Instant::now();
            db.pool(ShardType::EventDag).sync_all().unwrap();
            slowest = slowest.max(started.elapsed());
            syncs += 1;
            let timings = db.pool(ShardType::EventDag).sync_timings().unwrap();
            let forced = !timings.checkpoint.is_zero()
                || db.pool(ShardType::EventDag).durable_coverage() > cover_before;
            if forced {
                checkpoints += 1;
                if coordinator.segment_len() >= before {
                    no_progress += 1;
                }
            }
            min_headroom = min_headroom.min(cap.saturating_sub(coordinator.segment_len()));
        } else {
            db.pool(ShardType::EventDag).sync_all().unwrap();
        }
        rounds += 1;
        assert!(rounds < 400, "the segment never filled");
    }
    eprintln!(
        "emergency zone: cap={cap} emergency={emergency} syncs={syncs} \
             checkpoints={checkpoints} no_progress={no_progress} slowest={slowest:?} \
             min_headroom={min_headroom}"
    );
    // Nothing can reclaim while `State` is silent, so a forced step may
    // only repeat after the segment has grown by an eighth of the trigger.
    let growth = coordinator.reclaim_trigger_len() / 8;
    let bound = usize::try_from((cap - emergency) / growth).unwrap() + 2;
    assert!(
        syncs > bound,
        "the zone must be crossed by more syncs than the bound"
    );
    assert!(
        checkpoints <= bound,
        "{checkpoints} forced steps in {syncs} syncs; at most {bound}"
    );
    assert!(min_headroom > 0, "a commit had no room left");
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// Copy `source` to `dest`, then cut every pool's packs in the copy back to
/// what an fsync had covered when the copy was taken.
pub(crate) fn crash_image(db: &Database, source: &std::path::Path, dest: &std::path::Path) {
    fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                // Writer lock files are live byte-range locked handles on
                // Windows and are not part of a crash image.
                if matches!(
                    entry.file_name().to_str(),
                    Some(".mtxdb.lock" | ".mtxdb.wal.lock")
                ) {
                    continue;
                }
                std::fs::copy(entry.path(), &target).unwrap();
            }
        }
    }
    let _ = std::fs::remove_dir_all(dest);
    copy_tree(source, dest);
    for pool in ShardType::ALL {
        let live = db.layout().pool_dir(pool).unwrap();
        let relative = live.strip_prefix(source).unwrap();
        db.pool(pool).test_cut_packs_to_synced(&dest.join(relative));
    }
}

/// Discriminating check for `checkpoint_covered_lsn`: after any mix of
/// writes and syncs, the disk image a power loss would leave (packs cut to
/// their fsynced length, WAL as it is) must still hold every record that was
/// acknowledged and made durable by a full sync of its pool.
//
// This is deliberately a crash-image test, not a claim about a physical
// device losing power. It models loss of dirty page-cache bytes by truncating
// packfiles to their last known synced length; filesystem/controller write
// reordering and lying hardware caches are outside what a portable Rust test
// can establish.
#[test]
fn a_power_cut_image_never_loses_a_record_a_claim_covered() {
    let root = test_root("cut_image_source");
    let image = test_root("cut_image_copy");
    let collection = [0x6e; 16];
    let pools = [ShardType::State, ShardType::EventDag];
    let db = Database::open(root.clone()).unwrap();
    db.coordinator().set_reclaim_trigger_len(1);
    let mut durable: Vec<(ShardType, [u8; 16])> = Vec::new();
    let mut pending: Vec<(ShardType, [u8; 16])> = Vec::new();
    let mut next = 0u64;
    for round in 0..40u32 {
        let mut fresh = Vec::new();
        for pool in pools {
            let mut node = [0u8; 16];
            node[..8].copy_from_slice(&next.to_le_bytes());
            next += 1;
            db.pool(pool)
                .put(&collection, &node, &NodeData::from_slice(&[0x11; 64]))
                .unwrap();
            fresh.push((pool, node));
        }
        let txn = db.begin_transaction();
        for pool in pools {
            let mut node = [0u8; 16];
            node[..8].copy_from_slice(&next.to_le_bytes());
            next += 1;
            txn.put(pool, collection, node, &NodeData::from_slice(&[0x22; 64]))
                .unwrap();
            fresh.push((pool, node));
        }
        txn.commit().unwrap();
        pending.extend(fresh);
        match round % 4 {
            0 => db.pool(ShardType::EventDag).sync().unwrap(),
            1 => db.pool(ShardType::State).sync().unwrap(),
            2 => {
                db.pool(ShardType::State).sync_all().unwrap();
                db.pool(ShardType::EventDag).sync_all().unwrap();
                durable.append(&mut pending);
            }
            _ => {}
        }
        crash_image(&db, &root, &image);
        let recovered = Database::open(image.clone()).unwrap();
        for (pool, node) in &durable {
            assert!(
                    recovered
                        .pool(*pool)
                        .get(&collection, node)
                        .unwrap()
                        .is_some(),
                    "round {round}: a durably synced record in {pool:?} is gone from the power-cut image"
                );
        }
        drop(recovered);
    }
    drop(db);
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(image);
}

/// The same lag, but the database can make the silent pool checkpoint. Once
/// the segment reaches the emergency zone it does, reclaim succeeds, and no
/// commit ever fails. The full-scale policy loop lives in
/// `a_lagging_pool_is_checkpointed_before_the_segment_fills` in the journal
/// tests; this keeps the production remediation wiring and a real checkpoint
/// in the loop, with a small cap so it reaches the emergency zone quickly.
#[test]
fn a_lagging_pool_is_checkpointed_for_the_caller_before_the_segment_fills() {
    use crate::PackfileStorage;
    let (db, root) = small_segment_database("lagging_remediated");
    db.coordinator().set_segment_cap(1 << 18);
    let pools = [ShardType::State, ShardType::EventDag];
    let state_lsn =
        || PackfileStorage::read_journal_lsn(&db.layout().pool_dir(ShardType::State).unwrap());
    let mut next = 0u64;
    let mut rounds = 0;
    // Keep going past the first stall: remediation runs once reclaim reaches
    // the emergency zone, and the detached checkpoint writes its LSN file a
    // little later.
    while state_lsn() == 0 {
        assert!(rounds < 60, "State was never made to checkpoint");
        commit_batch(&db, &pools, &mut next, 1)
            .unwrap_or_else(|error| panic!("round {rounds}: {error}"));
        db.pool(ShardType::EventDag).sync_all().unwrap();
        assert!(
            db.coordinator().segment_len() < db.coordinator().segment_cap(),
            "round {rounds}: the segment reached its cap"
        );
        rounds += 1;
    }
    assert!(
        db.coordinator().reclaim_stalls() >= 1,
        "a stall must have been seen"
    );
    // The delta coverage path carries the version table, so reclaiming the
    // shared segment no longer requires an EventDag checkpoint per sync.
    let stats = db.pool(ShardType::EventDag).stats();
    eprintln!(
        "lagging-pool measurement: eventdag_checkpoints={} delta_appends={}",
        stats.checkpoint_writes, stats.delta_appends
    );
    assert!(
        stats.checkpoint_writes <= 2,
        "reclaim must not force a full checkpoint on every sync ({} seen)",
        stats.checkpoint_writes
    );
    assert!(stats.delta_appends > 0, "the delta coverage path must run");
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// A burst of commits between syncs can outrun the headroom the trigger
/// leaves: the segment fills, commits are refused with a clear error, and
/// one sync reclaims enough that commits work again with nothing lost.
#[test]
fn a_commit_burst_that_fills_the_segment_is_refused_then_recovers_after_a_sync() {
    let (db, root) = small_segment_database("burst_fills_segment");
    let pools = [ShardType::EventDag];
    let mut next = 0u64;
    let mut committed = 0u64;
    let error = loop {
        match commit_batch(&db, &pools, &mut next, 1) {
            Ok(()) => committed = committed.saturating_add(1),
            Err(error) => break error,
        }
        assert!(committed < 1000, "the segment never filled");
    };
    let message = error.to_string();
    assert!(message.contains("segment is full"), "{message}");
    // Contract, taken at the refusal (a later reclaim would clear a stall
    // anyway): the only contributing pool is the one that synced, so nothing
    // was waiting on another pool. The refusal is the whole failure path;
    // there is no throttle, and no stall was recorded.
    assert!(!db.coordinator().is_reclaim_stalled());
    assert_eq!(db.coordinator().reclaim_stalls(), 0);
    assert!(db.coordinator().segment_len() > db.coordinator().reclaim_trigger_len());
    // No sync ran during the burst, so it went straight past the trigger.
    db.pool(ShardType::EventDag).sync_all().unwrap();
    assert!(db.coordinator().segment_len() < db.coordinator().reclaim_trigger_len());
    commit_batch(&db, &pools, &mut next, 1).unwrap();
    // Every commit that succeeded before the refusal is still readable.
    let collection = [0x7c; 16];
    let mut first = [0u8; 16];
    first[..8].copy_from_slice(&0u64.to_le_bytes());
    assert!(db
        .pool(ShardType::EventDag)
        .get_read_committed(&collection, &[first])
        .unwrap()[0]
        .is_some());
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// A transaction refused because the segment is full stays retryable: after a
/// sync reclaims space, committing the same transaction succeeds and its data
/// is readable.
#[test]
fn a_refused_transaction_retries_after_a_sync() {
    let (db, root) = small_segment_database("refused_txn_retry");
    let collection = [0x7e; 16];
    let mut next = 0u64;
    let (txn, error) = loop {
        let txn = db.begin_transaction();
        for _ in 0..20 {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&next.to_le_bytes());
            next = next.saturating_add(1);
            txn.put(
                ShardType::EventDag,
                collection,
                id,
                &NodeData::from_slice(&[0x5a; 256]),
            )
            .unwrap();
        }
        match txn.commit() {
            Ok(()) => {}
            Err(error) => break (txn, error),
        }
        assert!(next < 20_000, "the segment never filled");
    };
    assert!(
        error.is_would_block(),
        "expected a retryable refusal, got {error}"
    );

    db.pool(ShardType::EventDag).sync_all().unwrap();
    txn.commit().unwrap();

    let mut last = [0u8; 16];
    last[..8].copy_from_slice(&(next - 1).to_le_bytes());
    assert!(db
        .pool(ShardType::EventDag)
        .get_read_committed(&collection, &[last])
        .unwrap()[0]
        .is_some());
    drop(txn);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// A transaction group is published to the WAL before its writes are
/// materialized into the packs. A checkpoint in that window must not record
/// coverage of frames the packs do not hold yet, or the WAL could be
/// reclaimed past them and a crash would lose an acknowledged commit.
#[test]
fn a_checkpoint_does_not_claim_an_unmaterialized_transaction() {
    use crate::PackfileStorage;
    let root = test_root("checkpoint_unmaterialized");
    let db = Database::open(root.clone()).unwrap();
    let transaction = db.begin_transaction();
    transaction
        .put(ShardType::State, [0x91; 16], node(1), &data(b"state"))
        .unwrap();
    let mut overlay = Some(activate_for(&db, &transaction.stage));
    db.publish_transaction(&transaction.stage).unwrap();
    transaction.stage.begin_materialization().unwrap();
    let receipt = transaction.stage.published_receipt().unwrap();
    db.register_new_recovery_stage(Arc::clone(&transaction.stage), receipt, &mut overlay)
        .unwrap();
    // The group is published but nothing has been written to the State pack.
    for pool in ShardType::ALL {
        db.pool(pool).sync_all().unwrap();
    }
    let covered =
        PackfileStorage::read_journal_lsn(&db.layout().pool_dir(ShardType::State).unwrap());
    assert!(
        covered < receipt.first_lsn,
        "State claims coverage through {covered} but its frame at LSN {} is not in any pack",
        receipt.first_lsn
    );
    // The consequence a claim would have: the WAL group, the only copy of an
    // acknowledged commit, being reclaimed.
    let kept = crate::journal::Journal::scan_read_only(db.layout().shared_wal_path())
        .unwrap()
        .groups
        .len();
    assert_eq!(
        kept, 1,
        "the WAL must keep the group until its writes are in the packs"
    );
    drop((transaction, overlay));
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// Read this pool's current delta log. The test checks the version table the
/// coverage batch carries.
fn pool_delta_log(db: &Database, pool: ShardType) -> crate::index::delta::DeltaLog {
    let dir = db.layout().pool_dir(pool).unwrap();
    let name = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .find(|name| name.starts_with("index.delta."))
        .expect("a delta coverage batch writes a log");
    crate::index::delta::read_delta_log(&dir.join(name)).expect("the delta log reads")
}

/// Shared-WAL coverage advances only after each pool writes the checkpoint
/// version table. The shared segment is reclaimed only once both have
/// reported: after the first pool's step the second still holds it, and after
/// the second's the reclaimed segment holds no covered group.
#[test]
fn shared_reclaim_waits_for_every_pools_version_checkpoint() {
    let (db, root) = small_segment_database("shared_delta_coverage");
    let pools = [ShardType::State, ShardType::EventDag];
    let coordinator = db.coordinator();
    let mut next = 0u64;
    // A first sync of each pool takes its initial full checkpoint.
    commit_batch(&db, &pools, &mut next, 1).unwrap();
    for pool in pools {
        db.pool(pool).sync_all().unwrap();
    }
    // Grow the segment past the trigger with both pools' frames.
    while coordinator.segment_len() <= coordinator.reclaim_trigger_len() {
        commit_batch(&db, &pools, &mut next, 1).unwrap();
    }
    let before = coordinator.segment_len();
    db.pool(ShardType::EventDag).sync_all().unwrap();
    let timings = db.pool(ShardType::EventDag).sync_timings().unwrap();
    assert!(
        !timings.delta_log.is_zero(),
        "EventDag coverage travels in a delta batch"
    );
    assert!(
        pool_delta_log(&db, ShardType::EventDag)
            .version_table
            .is_some(),
        "the delta coverage batch carries EventDag's logical-version table"
    );
    assert_eq!(
        coordinator.segment_len(),
        before,
        "State has not reported, so nothing may be reclaimed"
    );
    assert_eq!(coordinator.reclaim_blockers(), vec![ShardType::State]);

    db.pool(ShardType::State).sync_all().unwrap();
    let timings = db.pool(ShardType::State).sync_timings().unwrap();
    assert!(
        !timings.delta_log.is_zero(),
        "State coverage travels in a delta batch"
    );
    assert!(
        pool_delta_log(&db, ShardType::State)
            .version_table
            .is_some(),
        "the delta coverage batch carries State's logical-version table"
    );
    assert!(
        coordinator.segment_len() < before,
        "both pools have reported, so the segment shrinks"
    );
    assert_eq!(coordinator.reclaim_blockers(), Vec::<ShardType>::new());
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn transaction_commit_applies_and_publishes_once() {
    let root = test_root("transaction_commit");
    let db = Database::open(root.clone()).unwrap();
    let state_collection = [0x61; 16];
    let event_collection = [0x62; 16];
    let transaction = db.begin_transaction();
    transaction
        .put(
            ShardType::State,
            state_collection,
            node(1),
            &NodeData::new(bytes::Bytes::from_static(b"state")),
        )
        .unwrap();
    transaction
        .put(
            ShardType::EventDag,
            event_collection,
            node(2),
            &NodeData::new(bytes::Bytes::from_static(b"event")),
        )
        .unwrap();
    assert!(db
        .pool(ShardType::State)
        .get(&state_collection, &node(1))
        .unwrap()
        .is_none());
    transaction.commit().unwrap();
    transaction.commit().unwrap();
    assert!(db
        .pool(ShardType::State)
        .get(&state_collection, &node(1))
        .unwrap()
        .is_some());
    assert!(db
        .pool(ShardType::EventDag)
        .get(&event_collection, &node(2))
        .unwrap()
        .is_some());
    assert_eq!(
        transaction.state(),
        crate::journal::TxnStageState::Published
    );
    let scan = crate::journal::Journal::scan_read_only(root.join("wal.bin")).unwrap();
    assert_eq!(
        scan.groups.len(),
        1,
        "one transaction must emit one journal group"
    );
    assert_eq!(scan.groups[0].entries.len(), 2);
    assert_eq!(
        scan.groups[0]
            .entries
            .iter()
            .map(|entry| entry.pool)
            .collect::<Vec<_>>(),
        vec![ShardType::EventDag, ShardType::State]
    );
    drop(transaction);
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn versioned_transaction_read_rejects_stale_commit_and_retries() {
    let root = test_root("versioned_transaction_read");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::ServerInfo;
    let collection = [0x73; 16];
    let key = node(1);
    let other_key = node(2);

    let seed = db.begin_transaction();
    seed.put(pool, collection, key, &data(b"seed")).unwrap();
    seed.commit().unwrap();

    let stale = db.begin_transaction();
    let (records, expected) = stale
        .get_with_collection_version(pool, &collection, &[key])
        .unwrap();
    assert_eq!(payload_of(records[0].as_ref()), Some(b"seed".to_vec()));
    stale
        .put(pool, collection, key, &data(b"stale-write"))
        .unwrap();

    let concurrent = db.begin_transaction();
    concurrent
        .put(pool, collection, other_key, &data(b"concurrent"))
        .unwrap();
    concurrent.commit().unwrap();

    stale
        .expect_collection_version(pool, collection, expected)
        .unwrap();
    match stale.commit() {
        Err(crate::storage::StorageError::StaleRead {
            pool: found_pool,
            collection_id,
            expected: found_expected,
            actual,
        }) => {
            assert_eq!(found_pool, pool);
            assert_eq!(collection_id, collection);
            assert_eq!(found_expected, expected);
            assert!(actual > expected);
        }
        other => panic!("expected stale-read rejection, got {other:?}"),
    }

    let retry = db.begin_transaction();
    let (records, version) = retry
        .get_with_collection_version(pool, &collection, &[key, other_key])
        .unwrap();
    assert_eq!(payload_of(records[0].as_ref()), Some(b"seed".to_vec()));
    assert_eq!(
        payload_of(records[1].as_ref()),
        Some(b"concurrent".to_vec())
    );
    retry
        .put(pool, collection, key, &data(b"retried-write"))
        .unwrap();
    retry
        .expect_collection_version(pool, collection, version)
        .unwrap();
    retry.commit().unwrap();
    assert_eq!(
        live_get(&db, pool, collection, key),
        Some(b"retried-write".to_vec())
    );

    let (_, scan_version) = db
        .pool(pool)
        .get_with_collection_version(&collection, &[key])
        .unwrap();
    let (scan, _cursor, lease) = db
        .pool(pool)
        .scan_collection_at_snapshot(&collection)
        .unwrap();
    let scanned = scan.collect::<Result<Vec<_>, _>>().unwrap();
    assert!(!scanned.is_empty(), "value should not be empty");
    assert!(db
        .pool(pool)
        .recheck_collection_version(&collection, scan_version)
        .unwrap());
    drop(lease);

    let later = db.begin_transaction();
    later
        .put(pool, collection, other_key, &data(b"after-scan"))
        .unwrap();
    later.commit().unwrap();
    assert!(!db
        .pool(pool)
        .recheck_collection_version(&collection, scan_version)
        .unwrap());

    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn versioned_transaction_byte_read_preserves_payload_without_reencoding() {
    let root = test_root("versioned_transaction_bytes");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::ServerInfo;
    let collection = [0x74; 16];
    let key = node(1);

    let writer = db.begin_transaction();
    writer
        .put(pool, collection, key, &data(b"zero-copy-payload"))
        .unwrap();
    writer.commit().unwrap();

    let reader = db.begin_transaction();
    let (records, _version) = reader
        .get_with_collection_version_bytes(pool, &collection, &[key])
        .unwrap();
    assert_eq!(records[0].as_deref(), Some(&b"zero-copy-payload"[..]));

    drop(reader);
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn versioned_read_retries_when_publication_is_not_materialized() {
    let root = test_root("versioned_read_unmaterialized");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::ServerInfo;
    let collection = [0x75; 16];
    let key = node(1);

    let transaction = db.begin_transaction();
    transaction
        .put(pool, collection, key, &data(b"published-not-materialized"))
        .unwrap();
    // Deliberately publish without installing an overlay or materializing the
    // transaction. A no-overlay read must not claim MAX coverage here.
    db.publish_transaction(&transaction.stage).unwrap();

    let error = db
        .pool(pool)
        .get_with_collection_version(&collection, &[key])
        .unwrap_err();
    assert!(
        matches!(error, crate::storage::StorageError::WouldBlock(_)),
        "expected a retryable read while materialization is pending, got {error:?}"
    );

    drop(transaction);
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn versioned_read_after_a_journaled_removal_is_not_left_pending() {
    let root = test_root("versioned_read_after_removal");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::ServerInfo;
    let collection = [0x76; 16];
    let key = node(1);

    let seed = db.begin_transaction();
    seed.put(pool, collection, key, &data(b"live")).unwrap();
    seed.commit().unwrap();

    assert!(db.pool(pool).remove_record(&collection, &key).unwrap());
    // The removal published an LSN and applied it; the read must see that LSN
    // as materialized instead of waiting for a later write to advance it.
    let (records, _) = db
        .pool(pool)
        .get_with_collection_version(&collection, &[key])
        .unwrap();
    assert!(records[0].is_none());

    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn versioned_point_reads_match_their_token_during_concurrent_publication() {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    let root = test_root("versioned_point_read_concurrent");
    let db = Arc::new(Database::open(root.clone()).unwrap());
    let pool = ShardType::ServerInfo;
    let collection = [0x74; 16];
    let key = node(3);

    let seed = db.begin_transaction();
    seed.put(
        pool,
        collection,
        key,
        &NodeData::new(0u64.to_le_bytes().to_vec().into()),
    )
    .unwrap();
    seed.commit().unwrap();
    let coordinator = db.coordinator();
    let seed_version = coordinator.collection_version(pool, &collection);
    let values = Arc::new(Mutex::new(HashMap::from([(seed_version, 0u64)])));
    let done = Arc::new(AtomicBool::new(false));
    let start = Arc::new(Barrier::new(2));

    let samples = std::thread::scope(|scope| {
        let writer_db = Arc::clone(&db);
        let writer_values = Arc::clone(&values);
        let writer_done = Arc::clone(&done);
        let writer_start = Arc::clone(&start);
        let writer = scope.spawn(move || {
            writer_start.wait();
            for value in 1u64..=96 {
                let transaction = writer_db.begin_transaction();
                transaction
                    .put(
                        pool,
                        collection,
                        key,
                        &NodeData::new(value.to_le_bytes().to_vec().into()),
                    )
                    .unwrap();
                transaction.commit().unwrap();
                let version = writer_db
                    .coordinator()
                    .collection_version(pool, &collection);
                writer_values.lock().unwrap().insert(version, value);
                std::thread::yield_now();
            }
            writer_done.store(true, Ordering::Release);
        });

        let reader_db = Arc::clone(&db);
        let reader_done = Arc::clone(&done);
        let reader_start = Arc::clone(&start);
        let reader = scope.spawn(move || {
            reader_start.wait();
            let mut samples = Vec::new();
            while !reader_done.load(Ordering::Acquire) {
                let (records, version) = match reader_db
                    .pool(pool)
                    .get_with_collection_version(&collection, &[key])
                {
                    Ok(records) => records,
                    Err(error) if error.is_would_block() => {
                        std::thread::yield_now();
                        continue;
                    }
                    Err(error) => panic!("versioned read failed: {error}"),
                };
                let value = records[0]
                    .as_ref()
                    .map(|record| u64::from_le_bytes(record.bytes[..].try_into().unwrap()));
                samples.push((version, value));
            }
            samples
        });

        writer.join().unwrap();
        reader.join().unwrap()
    });

    assert!(!samples.is_empty(), "reader must overlap writer activity");
    let values = values.lock().unwrap();
    let (mut last_version, mut last_value) = (0u64, 0u64);
    for (version, value) in samples {
        // A published group can become readable to the reader before the
        // writer's own clock sample observes the bump, so a token may lag the
        // newest write it covers. The guarantee is one-directional: the data
        // must reflect every write up to the token, never fewer. A token names
        // an already-recorded publish, and the value read must be at least that
        // publish's value.
        let recorded = values
            .get(&version)
            .copied()
            .expect("a returned token always corresponds to a recorded publish");
        let value = value.expect("the seeded key must always read back");
        assert!(
            value >= recorded,
            "value {value} read for token {version} predates its publish {recorded}"
        );
        assert!(
            version >= last_version && value >= last_value,
            "version and value must not go backwards"
        );
        last_version = version;
        last_value = value;
    }
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn retrying_commit_and_recovery_can_run_concurrently() {
    let root = test_root("transaction_concurrent_recovery");
    let database = Arc::new(Database::open(root.clone()).unwrap());
    let transaction = Arc::new(database.begin_transaction());
    let collection = [0x66; 16];
    let node_id = node(1);
    transaction
        .put(
            ShardType::State,
            collection,
            node_id,
            &NodeData::new(bytes::Bytes::from_static(b"concurrent")),
        )
        .unwrap();

    let mut overlay = Some(activate_for(&database, &transaction.stage));
    database.publish_transaction(&transaction.stage).unwrap();
    transaction.stage.begin_materialization().unwrap();
    let receipt = transaction.stage.published_receipt().unwrap();
    database
        .register_new_recovery_stage(Arc::clone(&transaction.stage), receipt, &mut overlay)
        .unwrap();

    let recovery_start = Arc::new(Barrier::new(2));
    let recovery_guard = database.recovery_lifecycle.lock();
    std::thread::scope(|scope| {
        let recovery_database = Arc::clone(&database);
        let recovery_start_thread = Arc::clone(&recovery_start);
        let recovery = scope.spawn(move || {
            recovery_start_thread.wait();
            recovery_database.recover_pending_transactions()
        });

        recovery_start.wait();
        let commit_transaction = Arc::clone(&transaction);
        let commit_started = Arc::new(Barrier::new(2));
        let commit_started_thread = Arc::clone(&commit_started);
        let commit = scope.spawn(move || {
            commit_started_thread.wait();
            commit_transaction.commit()
        });
        commit_started.wait();

        // Both calls have started while the recovery lifecycle is held;
        // releasing it makes them contend on the same published stage.
        drop(recovery_guard);
        recovery.join().unwrap().unwrap();
        commit.join().unwrap().unwrap();
    });

    assert_eq!(
        transaction.state(),
        crate::journal::TxnStageState::Published
    );
    assert!(database
        .pool(ShardType::State)
        .get(&collection, &node_id)
        .unwrap()
        .is_some());
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(&root);
}

/// A published root must not become visible before the nodes it references,
/// even while a cross-pool transaction is only partly materialized.
#[test]
fn published_root_never_precedes_its_nodes() {
    let root = test_root("published_root_node_visibility");
    let database = Database::open(root.clone()).unwrap();
    let state_collection = [0x67; 16];
    let root_collection = [0x68; 16];
    let node_id = node(1);
    let root_id = node(2);
    let transaction = database.begin_transaction();
    transaction
        .put(
            ShardType::State,
            state_collection,
            node_id,
            &NodeData::new(bytes::Bytes::from_static(b"hamt node")),
        )
        .unwrap();
    transaction
        .put(
            ShardType::EventDag,
            root_collection,
            root_id,
            &NodeData::new(bytes::Bytes::from_static(b"hamt root")),
        )
        .unwrap();

    // Publish, then materialize the root's pool first. This deliberately
    // reverses the database's normal pool order to exercise the dangerous
    // partial-materialization window.
    let mut overlay = Some(activate_for(&database, &transaction.stage));
    database.publish_transaction(&transaction.stage).unwrap();
    transaction.stage.begin_materialization().unwrap();
    let receipt = transaction.stage.published_receipt().unwrap();
    database
        .register_new_recovery_stage(Arc::clone(&transaction.stage), receipt, &mut overlay)
        .unwrap();
    let root_mutation =
        transaction.stage.snapshot_mutations()[ShardType::EventDag.index()][0].clone();
    database
        .pool(ShardType::EventDag)
        .apply_transaction_mutation(&root_mutation, receipt.last_lsn)
        .unwrap();
    transaction
        .stage
        .mark_mutation_applied(ShardType::EventDag, 0)
        .unwrap();

    let root_record = database
        .pool(ShardType::EventDag)
        .get_many(&root_collection, &[root_id])
        .unwrap();
    assert!(root_record[0].is_some());
    let node_record = database
        .pool(ShardType::State)
        .get_many(&state_collection, &[node_id])
        .unwrap();
    assert!(node_record[0].is_some(), "visible root has no visible node");

    // Finish the intentionally interrupted transaction and release its WAL
    // overlay through the normal retry path.
    transaction.commit().unwrap();
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(&root);
}

/// The unmaterialized floor is the only thing that keeps a versioned read from
/// certifying a published-but-unmaterialized group. It must be pinned while
/// such a group exists and released once the group reaches the packs, or every
/// versioned read wedges behind a phantom publication.
#[test]
fn unmaterialized_floor_pins_until_group_is_materialized() {
    use std::sync::Arc;

    let root = test_root("unmaterialized_floor");
    let database = Database::open(root.clone()).unwrap();
    let collection = [0x5au8; 16];
    let pool = ShardType::State;

    let settled = database.begin_transaction();
    settled
        .put(
            pool,
            collection,
            node(1),
            &NodeData::new(bytes::Bytes::from_static(b"settled")),
        )
        .unwrap();
    settled.commit().unwrap();
    assert_eq!(
        database.coordinator().unmaterialized_floor(),
        u64::MAX,
        "a fully materialized group must not hold the floor down"
    );

    let pending = database.begin_transaction();
    pending
        .put(
            pool,
            collection,
            node(2),
            &NodeData::new(bytes::Bytes::from_static(b"pending")),
        )
        .unwrap();
    let mut overlay = Some(activate_for(&database, &pending.stage));
    database.publish_transaction(&pending.stage).unwrap();
    let receipt = pending.stage.published_receipt().unwrap();
    assert!(
        database.coordinator().unmaterialized_floor() < receipt.first_lsn,
        "a published-but-unmaterialized group must pin the floor below its first frame"
    );

    pending.stage.begin_materialization().unwrap();
    database
        .register_new_recovery_stage(Arc::clone(&pending.stage), receipt, &mut overlay)
        .unwrap();
    drop(pending);
    database.recover_pending_transactions().unwrap();
    assert_eq!(
        database.coordinator().unmaterialized_floor(),
        u64::MAX,
        "materialization must release the floor"
    );

    drop(database);
    let _ = std::fs::remove_dir_all(&root);
}

/// `finish_recovery_stage` uses `swap_remove`, so finishing the first of three
/// queued groups moves the last one into its slot. The read floor must still
/// be pinned by the earliest unmaterialized group, whatever the queue order.
#[test]
fn recovery_queue_reorder_does_not_let_later_group_pass_earlier() {
    let root = test_root("recovery_queue_reorder");
    let database = Database::open(root.clone()).unwrap();
    let collection = [0x5bu8; 16];
    let pool = ShardType::State;

    let mut staged = Vec::new();
    for id in 1..=3u8 {
        let txn = database.begin_transaction();
        txn.put(
            pool,
            collection,
            node(id),
            &NodeData::new(bytes::Bytes::from_static(b"pending")),
        )
        .unwrap();
        let mut overlay = Some(activate_for(&database, &txn.stage));
        database.publish_transaction(&txn.stage).unwrap();
        let receipt = txn.stage.published_receipt().unwrap();
        txn.stage.begin_materialization().unwrap();
        database
            .register_new_recovery_stage(Arc::clone(&txn.stage), receipt, &mut overlay)
            .unwrap();
        staged.push((Arc::clone(&txn.stage), receipt));
        drop(txn);
    }
    let finish = |index: usize| {
        let (stage, _) = &staged[index];
        database.materialize_transaction(stage).unwrap();
        stage.mark_published().unwrap();
        database.finish_recovery_stage(stage).unwrap();
    };
    let second_first_lsn = staged[1].1.first_lsn;

    // Finish the first group; swap_remove moves the third into slot 0.
    finish(0);
    assert_eq!(
        database.coordinator().unmaterialized_floor(),
        second_first_lsn - 1,
        "the second group must still pin the floor"
    );
    // The third group materializes ahead of the second.
    finish(2);
    assert_eq!(
        database.coordinator().unmaterialized_floor(),
        second_first_lsn - 1,
        "a later group must not lift the floor past an earlier pending one"
    );

    database.recover_pending_transactions().unwrap();
    assert_eq!(database.coordinator().unmaterialized_floor(), u64::MAX);

    drop(staged);
    drop(database);
    let _ = std::fs::remove_dir_all(&root);
}

/// A cross-pool transaction is one journal group whose `last_lsn` is the last
/// pool's last entry. Versions are seeded from the group's `last_lsn`, so after
/// a restart each pool's read boundary must reach that LSN once its own entries
/// are replayed, even when the group's trailing entries belong to another pool.
/// The live path already does this (`finish_recovery_stage` notes the group's
/// `last_lsn` for every touched pool).
#[test]
fn replayed_cross_pool_group_lifts_every_touched_pools_boundary() {
    let root = test_root("replayed_cross_pool_boundary");
    let event_collection = [0x70u8; 16];
    let edge_collection = [0x71u8; 16];
    {
        let database = Database::open(root.clone()).unwrap();
        let transaction = database.begin_transaction();
        transaction
            .put(
                ShardType::EventDag,
                event_collection,
                node(1),
                &NodeData::new(bytes::Bytes::from_static(b"event")),
            )
            .unwrap();
        for id in 1..=2u8 {
            transaction
                .put(
                    ShardType::ServerInfo,
                    edge_collection,
                    node(id),
                    &NodeData::new(bytes::Bytes::from_static(b"edge")),
                )
                .unwrap();
        }
        transaction.commit().unwrap();
        drop(transaction);
        drop(database);
    }

    let database = Database::open(root.clone()).unwrap();
    for (pool, collection, id) in [
        (ShardType::EventDag, event_collection, node(1)),
        (ShardType::ServerInfo, edge_collection, node(2)),
    ] {
        let (records, _) = database
            .pool(pool)
            .get_with_collection_version(&collection, &[id])
            .expect("a replayed group must not leave the pool's boundary behind its version");
        assert!(records[0].is_some());
    }

    drop(database);
    let _ = std::fs::remove_dir_all(&root);
}

/// A published autocommit write whose apply never completes means the live
/// index no longer matches the journal. The database must fail fast with the
/// cause (no version left ahead of the data, nothing blocking forever), and a
/// reopen must replay the write from the WAL.
#[test]
fn failed_autocommit_apply_fails_fast_and_reopen_replays_it() {
    let root = test_root("autocommit_apply_failure");
    let collection = [0x5du8; 16];
    let pool = ShardType::State;
    {
        let database = Database::open(root.clone()).unwrap();
        let store = database.pool(pool);
        let published = store
            .publish_mutation(|| crate::journal::Mutation::Put {
                collection_id: collection,
                node_id: node(9),
                payload: b"published".to_vec(),
            })
            .unwrap();
        assert!(published.is_some());
        // The apply "fails": the guard is dropped without completing.
        drop(published);

        let error = store
            .get_with_collection_version(&collection, &[node(9)])
            .expect_err("a read must fail fast, not wait for a group that cannot apply");
        assert!(
            error.to_string().contains("failed to apply"),
            "unexpected error: {error}"
        );
        let error = store
            .put(
                &collection,
                &node(10),
                &NodeData::new(bytes::Bytes::from_static(b"later")),
            )
            .expect_err("new writes must be rejected until a reopen");
        assert!(error.to_string().contains("failed to apply"), "{error}");
    }

    let database = Database::open(root.clone()).unwrap();
    let store = database.pool(pool);
    let (records, _) = store
        .get_with_collection_version(&collection, &[node(9)])
        .unwrap();
    assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"published");
    store
        .put(
            &collection,
            &node(10),
            &NodeData::new(bytes::Bytes::from_static(b"later")),
        )
        .unwrap();

    drop(database);
    let _ = std::fs::remove_dir_all(&root);
}

/// Writers race while one publishes and fails to apply. Everything after the
/// failure must error promptly (no hang), and after a reopen every write that
/// did publish must be readable.
#[test]
fn concurrent_writers_see_a_failed_apply_promptly_and_reopen_keeps_published() {
    let root = test_root("concurrent_apply_failure");
    let collection = [0x5fu8; 16];
    let pool = ShardType::State;
    let published_ids = std::sync::Mutex::new(Vec::<u8>::new());
    {
        let database = Arc::new(Database::open(root.clone()).unwrap());
        std::thread::scope(|scope| {
            for writer in 0..4u8 {
                let database = Arc::clone(&database);
                let published_ids = &published_ids;
                scope.spawn(move || {
                    let store = database.pool(pool);
                    for index in 0..40u8 {
                        let id = writer * 40 + index;
                        let mutation = crate::journal::Mutation::Put {
                            collection_id: collection,
                            node_id: node(id),
                            payload: vec![id],
                        };
                        let published = match store.publish_mutation(|| mutation.clone()) {
                            Ok(published) => published,
                            Err(error) => {
                                assert!(
                                    error
                                        .to_string()
                                        .contains("published group failed to apply"),
                                    "unexpected publication failure after apply error: {error}"
                                );
                                continue;
                            }
                        };
                        published_ids.lock().unwrap().push(id);
                        if writer == 0 && index == 10 {
                            drop(published); // the apply fails
                        } else {
                            let lsn = published
                                .as_ref()
                                .map(|published| published.last_lsn)
                                .unwrap();
                            store.apply_transaction_mutation(&mutation, lsn).unwrap();
                            store.note_published_materialized(published);
                        }
                        let _ = store.get_with_collection_version(&collection, &[node(id)]);
                    }
                });
            }
        });
        assert!(database.coordinator().apply_failure().is_some());
    }

    let database = Database::open(root.clone()).unwrap();
    let store = database.pool(pool);
    for id in published_ids.into_inner().unwrap() {
        let (records, _) = store
            .get_with_collection_version(&collection, &[node(id)])
            .unwrap();
        assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), &[id]);
    }

    drop(database);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn published_transaction_is_visible_before_materialization() {
    let root = test_root("transaction_overlay");
    let state_collection = [0x61; 16];
    let event_collection = [0x62; 16];
    let state_node = node(1);
    let event_node = node(2);
    let database = Database::open(root.clone()).unwrap();
    let old_node = node(9);
    database
        .pool(ShardType::State)
        .put(
            &state_collection,
            &old_node,
            &NodeData::new(bytes::Bytes::from_static(b"old")),
        )
        .unwrap();
    let transaction = database.begin_transaction();
    transaction
        .put(
            ShardType::State,
            state_collection,
            state_node,
            &NodeData::new(bytes::Bytes::from_static(b"state")),
        )
        .unwrap();
    transaction
        .put(
            ShardType::EventDag,
            event_collection,
            event_node,
            &NodeData::new(bytes::Bytes::from_static(b"event")),
        )
        .unwrap();

    // Keep the database alive separately: the transaction borrows it and
    // its overlay must remain active while the published group is not yet
    // materialized into either live index.
    let mut overlay = Some(activate_for(&database, &transaction.stage));
    database.publish_transaction(&transaction.stage).unwrap();
    let receipt = transaction.stage.published_receipt().unwrap();

    assert_eq!(
        database
            .pool(ShardType::State)
            .get(&state_collection, &state_node)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"state"
    );
    assert_eq!(
        database
            .pool(ShardType::State)
            .get(&state_collection, &old_node)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"old",
        "overlay reads must fall back to pre-existing live records"
    );
    assert_eq!(
        database
            .pool(ShardType::EventDag)
            .get(&event_collection, &event_node)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"event"
    );
    let during_materialization = transaction
        .get(ShardType::EventDag, &event_collection, &[event_node])
        .unwrap();
    assert_eq!(
        during_materialization[0]
            .as_ref()
            .map(|data| data.bytes.as_ref()),
        Some(b"event".as_ref()),
        "a retrying transaction must keep read-your-writes through its overlay"
    );

    assert!(transaction.abort().is_err());
    transaction.stage.begin_materialization().unwrap();
    database
        .register_new_recovery_stage(Arc::clone(&transaction.stage), receipt, &mut overlay)
        .unwrap();
    drop(transaction);
    database.recover_pending_transactions().unwrap();
    drop(database);
    let reopened = Database::open(root.clone()).unwrap();
    assert!(reopened
        .pool(ShardType::State)
        .get(&state_collection, &state_node)
        .unwrap()
        .is_some());
    assert!(reopened
        .pool(ShardType::EventDag)
        .get(&event_collection, &event_node)
        .unwrap()
        .is_some());
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn partial_materialization_retries_through_overlay_and_drains_it() {
    let root = test_root("transaction_materialization_retry");
    let database = Database::open(root.clone()).unwrap();
    let state_collection = [0x71; 16];
    let event_collection = [0x72; 16];
    let state_node = node(1);
    let event_node = node(2);
    let transaction = database.begin_transaction();
    let mut overlay = None;
    prepare_partial_materialization(
        &database,
        &transaction,
        &mut overlay,
        state_collection,
        event_collection,
    );
    let state_mutation =
        transaction.stage.snapshot_mutations()[ShardType::State.index()][0].clone();
    database
        .pool(ShardType::State)
        .apply_transaction_mutation(&state_mutation, 0)
        .unwrap();
    transaction
        .stage
        .mark_mutation_applied(ShardType::State, 0)
        .unwrap();
    assert_eq!(
        transaction.state(),
        crate::journal::TxnStageState::Materializing
    );
    assert!(database
        .pool(ShardType::State)
        .get(&state_collection, &state_node)
        .unwrap()
        .is_some());
    assert!(database
        .pool(ShardType::EventDag)
        .get(&event_collection, &event_node)
        .unwrap()
        .is_some());

    transaction.commit().unwrap();
    assert_eq!(
        transaction.state(),
        crate::journal::TxnStageState::Published
    );
    assert_eq!(
        database
            .pool(ShardType::EventDag)
            .get(&event_collection, &event_node)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"event",
        "ordinary reads must work after the overlay is released"
    );
    assert_eq!(
        database
            .pool(ShardType::EventDag)
            .collection_len(&event_collection)
            .unwrap(),
        Some(1),
        "collection length must remain correct after the overlay is released"
    );
    drop(transaction);
    drop(database);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn dropped_partial_transaction_recovers_from_wal_and_drains_overlay() {
    let root = test_root("transaction_orphan_recovery");
    let database = Database::open(root.clone()).unwrap();
    let state_collection = [0x81; 16];
    let event_collection = [0x82; 16];
    let state_node = node(1);
    let event_node = node(2);
    let transaction = database.begin_transaction();
    let mut overlay = None;
    prepare_partial_materialization(
        &database,
        &transaction,
        &mut overlay,
        state_collection,
        event_collection,
    );
    let state_mutation =
        transaction.stage.snapshot_mutations()[ShardType::State.index()][0].clone();
    database
        .pool(ShardType::State)
        .apply_transaction_mutation(&state_mutation, 0)
        .unwrap();
    transaction
        .stage
        .mark_mutation_applied(ShardType::State, 0)
        .unwrap();
    drop(transaction);

    // Drop only leaves the published stage in the database-owned queue;
    // the explicit recovery boundary performs the materialization.
    database.recover_pending_transactions().unwrap();
    assert!(database
        .pool(ShardType::State)
        .get(&state_collection, &state_node)
        .unwrap()
        .is_some());
    assert!(database
        .pool(ShardType::EventDag)
        .get(&event_collection, &event_node)
        .unwrap()
        .is_some());
    assert_eq!(
        database
            .pool(ShardType::EventDag)
            .collection_len(&event_collection)
            .unwrap(),
        Some(1)
    );
    drop(database);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_written_pool_replays_on_reopen() {
    let root = test_root("replay");
    let collection = [0x11u8; 16];
    {
        let db = Database::open(root.clone()).unwrap();
        db.pool(ShardType::State)
            .put(
                &collection,
                &node(1),
                &NodeData::new(bytes::Bytes::from_static(b"x")),
            )
            .unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
    }
    let db = Database::open(root.clone()).unwrap();
    let got = db
        .pool(ShardType::State)
        .get(&collection, &node(1))
        .unwrap()
        .expect("replayed node must be readable after reopen");
    assert_eq!(got.bytes.as_ref(), b"x");
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn checkpoint_coverage_does_not_regress_to_zero_after_reclaim() {
    let root = test_root("coverage_no_regress");
    let state_collection = [0x33u8; 16];
    let event_collection = [0x44u8; 16];
    {
        let db = Database::open(root.clone()).unwrap();
        db.pool(ShardType::State)
            .put(
                &state_collection,
                &node(1),
                &NodeData::from_slice(b"state-1"),
            )
            .unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
        db.pool(ShardType::State).force_index_checkpoint().unwrap();
        assert!(db.coordinator().committed_lsn_for_pool(ShardType::State) > 0);

        // Event-DAG checkpoints a later group; prefix reclaim drops every
        // retained group, including state's, leaving state with no frames.
        db.pool(ShardType::EventDag)
            .put(
                &event_collection,
                &node(2),
                &NodeData::from_slice(b"event-1"),
            )
            .unwrap();
        db.pool(ShardType::EventDag).sync_all().unwrap();
        db.pool(ShardType::EventDag)
            .force_index_checkpoint()
            .unwrap();
        assert_eq!(
            Journal::scan_read_only(root.join("wal.bin"))
                .unwrap()
                .groups
                .len(),
            0,
            "every retained group must be reclaimed before the restart"
        );
    }

    let before = PackfileStorage::read_journal_lsn(&root.join("mtpl-state"));
    assert!(
        before > 0,
        "state's durable checkpoint coverage must survive the reclaim"
    );

    // Reopen: the fresh coordinator has no state frame to derive a
    // watermark from. A checkpoint must preserve the recorded coverage
    // rather than erase it, or the next replay would start from zero.
    let db = Database::open(root.clone()).unwrap();
    db.pool(ShardType::State).force_index_checkpoint().unwrap();
    assert_eq!(
        PackfileStorage::read_journal_lsn(&root.join("mtpl-state")),
        before,
        "a checkpoint must never regress its covered LSN to zero"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// If the root's WAL is missing while a pool has recorded checkpoint
/// coverage, the fresh segment must start above that coverage, so a pool's
/// recorded LSN stays meaningful in the one shared LSN space and numbering
/// can never restart beneath it.
#[test]
fn a_missing_wal_is_seeded_above_the_pools_recorded_coverage() {
    let root = test_root("seed_missing_wal");
    drop(crate::layout::DatabaseLayout::open(root.clone()).unwrap());
    std::fs::create_dir_all(root.join("mtpl-state")).unwrap();
    std::fs::write(root.join("mtpl-state/journal.lsn"), 7u64.to_le_bytes()).unwrap();
    assert!(!root.join("wal.bin").exists());

    let db = Database::open(root.clone()).unwrap();
    let scan = Journal::scan_read_only(root.join("wal.bin")).unwrap();
    assert!(
        scan.base_lsn > 7,
        "the fresh shared WAL must start above the recorded coverage"
    );
    db.pool(ShardType::State)
        .put(&[0x55u8; 16], &node(3), &NodeData::from_slice(b"live"))
        .unwrap();
    db.pool(ShardType::State).sync_all().unwrap();
    assert!(
        db.coordinator().committed_lsn_for_pool(ShardType::State) > 7,
        "a new shared frame must be numbered above the watermark"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_second_writer_on_one_root_is_refused() {
    let root = test_root("one_writer");
    let first = Database::open(root.clone()).unwrap();
    let second = Database::open(root.clone());
    assert!(
        second.is_err(),
        "a second writer must not open the same root"
    );
    drop(first);
    // Releasing the first handle frees the root for a new writer.
    Database::open(root.clone()).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_per_pool_journal_is_refused_inside_a_shared_root() {
    let root = test_root("per_pool_gate");
    let db = Database::open(root.clone()).unwrap();
    let err = db
        .pool(ShardType::State)
        .enable_journal(root.join("mtpl-state/wal.bin"))
        .unwrap_err();
    assert!(
        err.to_string().contains("inside database root"),
        "unexpected error: {err}"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn open_uses_default_pool_policies_enabling_compression() {
    let root = test_root("default_policies");
    let db = Database::open(root.clone()).unwrap();
    for shard in ShardType::ALL {
        assert!(
            db.pool(shard).is_compression_enabled(),
            "default policy must enable compression for {shard:?}"
        );
        assert_eq!(
            db.pool(shard).checksum_policy(),
            crate::packfile::ChecksumPolicy::Full
        );
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn existing_wal_behind_pack_coverage_fails_before_reusing_lsns() {
    let root = test_root("wal_behind_pack_coverage");
    let old_wal;
    {
        let db = Database::open(root.clone()).unwrap();
        let wal_path = db.layout().shared_wal_path();
        old_wal = std::fs::read(&wal_path).unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, [0xC1; 16], node(1), &data(b"durable!"))
            .unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
        assert!(
            PackfileStorage::read_journal_lsn(&db.layout().pool_path(ShardType::State)) > 0,
            "sync must persist pack coverage beyond the saved empty WAL image"
        );
    }

    // Model a valid but stale/replaced shared log: packs retain the committed
    // frame and its coverage, while the existing WAL has no group at that LSN.
    std::fs::write(root.join("wal.bin"), old_wal).unwrap();
    let error = match Database::open(root.clone()) {
        Ok(db) => {
            drop(db);
            panic!("an existing WAL behind persisted pack coverage must fail closed");
        }
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("existing journal ends before the requested LSN seed"),
        "unexpected open error: {error}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn open_with_policies_applies_per_pool_settings() {
    let root = test_root("explicit_policies");
    let mut policies = super::PoolPolicies::default();
    policies.for_shard_mut(ShardType::State).compress = false;
    policies
        .for_shard_mut(ShardType::ServerInfo)
        .checksum_policy = crate::packfile::ChecksumPolicy::WriteOnly;

    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    assert!(!db.state().is_compression_enabled());
    assert!(db.event_dag().is_compression_enabled());
    assert!(db.server_info().is_compression_enabled());
    assert_eq!(
        db.server_info().checksum_policy(),
        crate::packfile::ChecksumPolicy::WriteOnly
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// Append policy is per pool like every other policy field, and the default
/// stays the historical eager behavior.
#[test]
fn open_with_policies_applies_append_policy_per_pool() {
    let root = test_root("append_policy_policy");
    let mut policies = PoolPolicies::default();
    policies.for_shard_mut(ShardType::State).append_policy = crate::shard::AppendPolicy::buffered();

    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    assert_eq!(
        db.pool(ShardType::State).append_policy(),
        crate::shard::AppendPolicy::buffered()
    );
    for shard in ShardType::ALL {
        if shard != ShardType::State {
            assert_eq!(
                db.pool(shard).append_policy(),
                crate::shard::AppendPolicy::Eager,
                "{shard:?} must keep the eager default"
            );
        }
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A buffered pool must still lose nothing at a sync boundary: the sync
/// flushes buffered frames before it makes the WAL group durable, so a reopen
/// sees the committed transaction.
#[test]
fn buffered_append_policy_survives_sync_and_reopen() {
    let root = test_root("append_policy_reopen");
    let policies = PoolPolicies::uniform(PoolPolicy {
        append_policy: crate::shard::AppendPolicy::buffered(),
        ..PoolPolicy::default()
    });
    let collection = [0x5Au8; 16];
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let transaction = db.begin_transaction();
        transaction
            .put(
                ShardType::State,
                collection,
                node(1),
                &data(b"buffered-commit"),
            )
            .unwrap();
        transaction.commit().unwrap();
        for shard in ShardType::ALL {
            db.pool(shard).sync_all().unwrap();
        }
    }

    let reopened = Database::open_with_policies(root.clone(), policies).unwrap();
    assert_eq!(
        live_get(&reopened, ShardType::State, collection, node(1)),
        Some(b"buffered-commit".to_vec()),
        "a synced buffered write must be visible after reopen"
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}
/// token has to cover the data it is paired with: if a reader can observe a
/// just-published version alongside pre-publication data, its conditional
/// commit validates against that version and overwrites another writer's
/// update. A lost token means exactly that hole.
#[test]
fn concurrent_versioned_rmw_keeps_every_update() {
    use std::sync::Arc;

    const WORKERS: u8 = 16;

    let root = test_root("concurrent_versioned_rmw");
    let db = Arc::new(Database::open(root.clone()).unwrap());
    let pool = ShardType::ServerInfo;
    let collection = [0x7au8; 16];
    let key = node(1);

    let seed = db.begin_transaction();
    seed.put(pool, collection, key, &NodeData::new(bytes::Bytes::new()))
        .unwrap();
    seed.commit().unwrap();

    let barrier = Arc::new(Barrier::new(usize::from(WORKERS)));
    let handles: Vec<_> = (0..WORKERS)
        .map(|worker| {
            let db = Arc::clone(&db);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let token = worker + 1;
                loop {
                    let transaction = db.begin_transaction();
                    let (records, version) =
                        match transaction.get_with_collection_version(pool, &collection, &[key]) {
                            Ok(records) => records,
                            Err(error) if error.is_would_block() => continue,
                            Err(error) => panic!("versioned read failed: {error}"),
                        };
                    let mut list = records[0]
                        .as_ref()
                        .map_or_else(Vec::new, |record| record.bytes.to_vec());
                    if !list.contains(&token) {
                        list.push(token);
                    }
                    transaction
                        .expect_collection_version(pool, collection, version)
                        .unwrap();
                    transaction
                        .put(
                            pool,
                            collection,
                            key,
                            &NodeData::new(bytes::Bytes::from(list)),
                        )
                        .unwrap();
                    if let Err(error) = transaction.commit() {
                        if error.is_stale_read() {
                            continue;
                        }
                        panic!("commit failed: {error}");
                    }
                    break;
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }

    db.pool(pool).sync_all().unwrap();
    let mut final_list = db.pool(pool).get_many(&collection, &[key]).unwrap()[0]
        .as_ref()
        .map_or_else(Vec::new, |record| record.bytes.to_vec());
    final_list.sort_unstable();
    assert_eq!(final_list, (1..=WORKERS).collect::<Vec<u8>>());

    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A record's write token is stable across re-reads and across a reopen, where
/// it is seeded from the retained WAL plus, for reclaimed groups, the frame's
/// `last_write_lsn`.
#[test]
fn record_versions_are_stable_and_survive_reopen() {
    let root = test_root("record_version_reopen");
    let pool = ShardType::State;
    let collection = [0x74u8; 16];
    let key = node(1);
    let write_version;
    {
        let db = Database::open(root.clone()).unwrap();
        let txn = db.begin_transaction();
        txn.put(
            pool,
            collection,
            key,
            &NodeData::new(bytes::Bytes::from_static(b"one")),
        )
        .unwrap();
        txn.commit().unwrap();
        let reader = db.begin_transaction();
        let (records, versions) = reader
            .get_with_record_versions(pool, &collection, &[key])
            .unwrap();
        assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"one");
        write_version = versions[0];
        assert!(write_version > 0, "a written record has a non-zero token");
        let again = db.begin_transaction();
        let (_, versions2) = again
            .get_with_record_versions(pool, &collection, &[key])
            .unwrap();
        assert_eq!(versions2[0], write_version, "warm token is stable");
        db.pool(pool).sync_all().unwrap();
    }
    let db = Database::open(root.clone()).unwrap();
    let reader = db.begin_transaction();
    let (records, versions) = reader
        .get_with_record_versions(pool, &collection, &[key])
        .unwrap();
    assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"one");
    assert_eq!(
        versions[0], write_version,
        "reopened token must match the original write"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn transaction_counter_increment_batches_and_reads_its_staged_view() {
    let root = test_root("counter_increment_batch");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::State;
    let collection = [0x7au8; 16];
    let missing = node(1);
    let removed = node(2);
    let seed = db.begin_transaction();
    seed.put(
        pool,
        collection,
        removed,
        &NodeData::from_slice(&9i64.to_be_bytes()),
    )
    .unwrap();
    seed.commit().unwrap();

    let txn = db.begin_transaction();
    txn.remove(pool, collection, removed).unwrap();
    let values = txn
        .increment_counters(
            pool,
            collection,
            &[(missing, 1), (missing, 2), (removed, 4)],
        )
        .unwrap();
    assert_eq!(values, [1, 3, 4]);
    let own = txn.get(pool, &collection, &[missing, removed]).unwrap();
    assert_eq!(
        i64::from_be_bytes(own[0].as_ref().unwrap().bytes[..].try_into().unwrap()),
        3
    );
    assert_eq!(
        i64::from_be_bytes(own[1].as_ref().unwrap().bytes[..].try_into().unwrap()),
        4
    );
    txn.commit().unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn transaction_counter_reuses_an_existing_record_expectation() {
    let root = test_root("counter_reuse_expectation");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::State;
    let collection = [0x7bu8; 16];
    let key = node(1);
    let txn = db.begin_transaction();
    let (_, versions) = txn
        .get_with_record_versions(pool, &collection, &[key])
        .unwrap();
    txn.expect_record_version(pool, collection, key, versions[0])
        .unwrap();
    assert_eq!(txn.stage.record_expectations().len(), 1);
    assert_eq!(
        txn.increment_counters(pool, collection, &[(key, 1)])
            .unwrap(),
        [1]
    );
    assert_eq!(txn.stage.record_expectations().len(), 1);
    txn.commit().unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn transaction_counter_blind_put_detects_a_concurrent_writer() {
    let root = test_root("counter_blind_put_conflict");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::State;
    let collection = [0x7cu8; 16];
    let key = node(1);
    let blind = db.begin_transaction();
    blind
        .put(
            pool,
            collection,
            key,
            &NodeData::from_slice(&5i64.to_be_bytes()),
        )
        .unwrap();
    assert_eq!(
        blind
            .increment_counters(pool, collection, &[(key, 1)])
            .unwrap(),
        [6]
    );

    let writer = db.begin_transaction();
    writer
        .put(
            pool,
            collection,
            key,
            &NodeData::from_slice(&20i64.to_be_bytes()),
        )
        .unwrap();
    writer.commit().unwrap();
    assert!(blind.commit().unwrap_err().is_stale_read());
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn transaction_counter_rejects_corruption_and_overflow_without_partial_staging() {
    let root = test_root("counter_corrupt_overflow");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::State;
    let collection = [0x7du8; 16];
    let good = node(1);
    let corrupt = node(2);
    let overflow = node(3);
    let seed = db.begin_transaction();
    seed.put(pool, collection, corrupt, &NodeData::from_slice(b"bad"))
        .unwrap();
    seed.put(
        pool,
        collection,
        overflow,
        &NodeData::from_slice(&i64::MAX.to_be_bytes()),
    )
    .unwrap();
    seed.commit().unwrap();

    let txn = db.begin_transaction();
    assert!(matches!(
        txn.increment_counters(pool, collection, &[(good, 1), (corrupt, 1)]),
        Err(crate::storage::StorageError::Corrupt(_))
    ));
    assert_eq!(txn.stage.record_expectations(), []);
    assert!(txn.get(pool, &collection, &[good]).unwrap()[0].is_none());
    assert!(matches!(
        txn.increment_counters(pool, collection, &[(overflow, 1)]),
        Err(crate::storage::StorageError::Corrupt(_))
    ));
    assert_eq!(txn.stage.record_expectations(), []);
    assert_eq!(
        txn.get(pool, &collection, &[overflow]).unwrap()[0]
            .as_ref()
            .unwrap()
            .bytes
            .as_ref(),
        i64::MAX.to_be_bytes()
    );
    drop(txn);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// A record the live map does not know (its WAL group was reclaimed) is seeded
/// from its frame's own `last_write_lsn`.
#[test]
fn cold_record_token_seeds_from_frame_metadata() {
    let root = test_root("record_frame_seed");
    let pool = ShardType::State;
    let collection = [0x75u8; 16];
    let key = node(1);
    let write_version;
    {
        let db = Database::open(root.clone()).unwrap();
        let txn = db.begin_transaction();
        txn.put(
            pool,
            collection,
            key,
            &NodeData::new(bytes::Bytes::from_static(b"one")),
        )
        .unwrap();
        txn.commit().unwrap();
        let reader = db.begin_transaction();
        let (_, versions) = reader
            .get_with_record_versions(pool, &collection, &[key])
            .unwrap();
        write_version = versions[0];
        db.pool(pool).sync_all().unwrap();
    }
    // Drop the retained WAL so the reopen cannot seed the token from it; the
    // only remaining source is the record's frame metadata.
    let _ = std::fs::remove_file(root.join("wal.bin"));
    let db = Database::open(root.clone()).unwrap();
    let reader = db.begin_transaction();
    let (records, versions) = reader
        .get_with_record_versions(pool, &collection, &[key])
        .unwrap();
    assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"one");
    assert_eq!(
        versions[0], write_version,
        "cold token must seed from the frame's last_write_lsn"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A frame whose record token is `0` — a frame with no
/// `last_write_lsn` tag, or a write made without a journal — reads as version
/// `0`, not as a never-written sentinel.
#[test]
fn zero_token_frame_reads_version_zero() {
    let root = test_root("record_journal_less_zero");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::State;
    let collection = [0x76u8; 16];
    let key = node(1);
    // Apply directly with a zero token and no publication, modelling a journal-less
    // frame or a write made without a journal.
    let mutation = crate::journal::Mutation::Put {
        collection_id: collection,
        node_id: key,
        payload: b"journal-less".to_vec(),
    };
    db.pool(pool)
        .apply_transaction_mutation(&mutation, 0)
        .unwrap();

    let reader = db.begin_transaction();
    let (records, versions) = reader
        .get_with_record_versions(pool, &collection, &[key])
        .unwrap();
    assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"journal-less");
    assert_eq!(versions[0], 0, "a zero-token frame reads as version 0");
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A direct (autocommit) put stamps a non-zero token into its frame, so the
/// token survives reclamation of the WAL group and a reopen.
#[test]
fn direct_put_token_survives_reclaim_and_reopen() {
    let root = test_root("record_direct_reclaim");
    let pool = ShardType::State;
    let collection = [0x77u8; 16];
    let key = node(1);
    let write_version;
    {
        let db = Database::open(root.clone()).unwrap();
        db.pool(pool)
            .put(
                &collection,
                &key,
                &NodeData::new(bytes::Bytes::from_static(b"direct")),
            )
            .unwrap();
        let reader = db.begin_transaction();
        let (records, versions) = reader
            .get_with_record_versions(pool, &collection, &[key])
            .unwrap();
        assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"direct");
        write_version = versions[0];
        assert!(
            write_version > 0,
            "a direct put now stamps a non-zero token"
        );
        db.pool(pool).sync_all().unwrap();
    }
    // Reclaim the WAL group; the frame's own stamp must still name the token.
    let _ = std::fs::remove_file(root.join("wal.bin"));
    let db = Database::open(root.clone()).unwrap();
    let reader = db.begin_transaction();
    let (records, versions) = reader
        .get_with_record_versions(pool, &collection, &[key])
        .unwrap();
    assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"direct");
    assert_eq!(
        versions[0], write_version,
        "a direct-put token must survive reclaim and reopen"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A direct put that was published but not checkpointed is replayed on reopen,
/// and the replayed frame carries the group's token rather than a zero one.
#[test]
fn unsynced_direct_put_replays_with_its_token() {
    let root = test_root("record_direct_replay");
    let pool = ShardType::State;
    let collection = [0x78u8; 16];
    let key = node(1);
    let write_version;
    {
        let db = Database::open(root.clone()).unwrap();
        db.pool(pool)
            .put(
                &collection,
                &key,
                &NodeData::new(bytes::Bytes::from_static(b"direct")),
            )
            .unwrap();
        let reader = db.begin_transaction();
        let (_, versions) = reader
            .get_with_record_versions(pool, &collection, &[key])
            .unwrap();
        write_version = versions[0];
        assert!(write_version > 0);
        // Deliberately no sync: the group is durable in the WAL only and the
        // next open must replay it with the group's token.
    }
    let db = Database::open(root.clone()).unwrap();
    assert_eq!(
        db.pool(pool)
            .record_last_write_lsn(&collection, &key)
            .unwrap(),
        Some(write_version),
        "replay must stamp the recovered frame with the group token"
    );
    let reader = db.begin_transaction();
    let (records, versions) = reader
        .get_with_record_versions(pool, &collection, &[key])
        .unwrap();
    assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"direct");
    assert_eq!(versions[0], write_version);
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// Removing a collection leaves its records absent, but their token resolves to
/// the delete's LSN so a pre-delete token is stale and a delete token passes.
#[test]
fn absent_record_resolves_to_collection_delete_lsn() {
    let root = test_root("record_delete_token");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::State;
    let collection = [0x73u8; 16];
    let key = node(1);
    let seed = db.begin_transaction();
    seed.put(
        pool,
        collection,
        key,
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.commit().unwrap();
    let write_version = {
        let reader = db.begin_transaction();
        let (records, versions) = reader
            .get_with_record_versions(pool, &collection, &[key])
            .unwrap();
        assert!(records[0].is_some());
        assert!(versions[0] > 0);
        versions[0]
    };

    let deleter = db.begin_transaction();
    deleter.delete_collection(pool, collection).unwrap();
    deleter.commit().unwrap();

    let after = db.begin_transaction();
    let (records, versions) = after
        .get_with_record_versions(pool, &collection, &[key])
        .unwrap();
    assert!(records[0].is_none(), "the record is gone after the delete");
    let delete_version = versions[0];
    assert!(
        delete_version > write_version,
        "the absent token must advance to the delete LSN: {delete_version} vs {write_version}"
    );

    let stale = db.begin_transaction();
    stale
        .expect_record_version(pool, collection, key, write_version)
        .unwrap();
    let error = stale.commit().unwrap_err();
    assert!(
        error.is_stale_read(),
        "a pre-delete token must be rejected: {error}"
    );

    let fresh = db.begin_transaction();
    fresh
        .expect_record_version(pool, collection, key, delete_version)
        .unwrap();
    fresh.commit().unwrap();

    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// Per-record tokens only conflict for the same record: two writers touching
/// different records of one collection both commit.
#[test]
fn disjoint_record_writes_do_not_conflict() {
    use std::sync::{Arc, Barrier};

    let root = test_root("record_disjoint");
    let db = Arc::new(Database::open(root.clone()).unwrap());
    let pool = ShardType::State;
    let collection = [0x72u8; 16];
    let keys = [node(1), node(2)];
    let barrier = Arc::new(Barrier::new(keys.len()));
    let handles: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(index, key)| {
            let db = Arc::clone(&db);
            let barrier = Arc::clone(&barrier);
            let key = *key;
            std::thread::spawn(move || {
                barrier.wait();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let txn = loop {
                    let txn = db.begin_transaction();
                    match txn.get_with_record_versions(pool, &collection, &[key]) {
                        Ok((records, versions)) => {
                            assert!(records[0].is_none());
                            txn.expect_record_version(pool, collection, key, versions[0])
                                .unwrap();
                            break txn;
                        }
                        // A concurrent commit may publish a group whose
                        // materialization has not reached this reader yet.
                        Err(error) if error.is_would_block() => {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "versioned read kept blocking: {error}"
                            );
                        }
                        Err(error) => panic!("versioned read failed: {error}"),
                    }
                };
                txn.put(
                    pool,
                    collection,
                    key,
                    &NodeData::new(bytes::Bytes::from(vec![u8::try_from(index).unwrap() + 1])),
                )
                .unwrap();
                txn.commit()
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap().unwrap();
    }
    for key in keys {
        assert!(db.pool(pool).get(&collection, &key).unwrap().is_some());
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// Per-record tokens conflict for the same record: the second writer holding a
/// stale token is rejected.
#[test]
fn same_record_write_conflicts() {
    let root = test_root("record_same_key_conflict");
    let db = Database::open(root.clone()).unwrap();
    let pool = ShardType::State;
    let collection = [0x71u8; 16];
    let key = node(1);
    let seed = db.begin_transaction();
    seed.put(
        pool,
        collection,
        key,
        &NodeData::new(bytes::Bytes::from_static(b"seed")),
    )
    .unwrap();
    seed.commit().unwrap();

    let first = db.begin_transaction();
    let second = db.begin_transaction();
    let (_, first_versions) = first
        .get_with_record_versions(pool, &collection, &[key])
        .unwrap();
    let (_, second_versions) = second
        .get_with_record_versions(pool, &collection, &[key])
        .unwrap();
    assert_eq!(first_versions, second_versions);
    let version = first_versions[0];
    assert!(version > 0);

    first
        .expect_record_version(pool, collection, key, version)
        .unwrap();
    first
        .put(
            pool,
            collection,
            key,
            &NodeData::new(bytes::Bytes::from_static(b"first")),
        )
        .unwrap();
    first.commit().unwrap();

    second
        .expect_record_version(pool, collection, key, version)
        .unwrap();
    second
        .put(
            pool,
            collection,
            key,
            &NodeData::new(bytes::Bytes::from_static(b"second")),
        )
        .unwrap();
    let error = second.commit().unwrap_err();
    assert!(
        error.is_stale_read(),
        "a stale same-record token must be rejected: {error}"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

fn files_under(dir: &std::path::Path, out: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            files_under(&entry.path(), out);
        } else {
            out.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
}

/// A fresh shared database holds one root lock and descriptor: no per-pool
/// `.mtxdb.lock`, `pool.meta` or `store.meta`, and no pack until a pool is
/// written.
#[test]
fn a_fresh_shared_database_creates_only_the_files_it_needs() {
    let root = test_root("lean-layout");
    let database = Database::open(root.clone()).unwrap();
    let mut names = Vec::new();
    files_under(&root, &mut names);
    assert!(!names.iter().any(|n| n == ".mtxdb.lock"), "{names:?}");
    assert!(!names.iter().any(|n| n == "store.meta"), "{names:?}");
    assert!(
        !names.iter().any(|n| std::path::Path::new(n)
            .extension()
            .is_some_and(|e| e == "pack")),
        "{names:?}"
    );
    assert!(!names.iter().any(|n| n == "pool.meta"), "{names:?}");

    database
        .pool(ShardType::State)
        .put(&[1; 16], &node(1), &data(b"x"))
        .unwrap();
    // A new pack is physically created by the write but stays under its
    // non-discoverable staging name until its first durability barrier.
    let mut staged = Vec::new();
    files_under(&root, &mut staged);
    assert!(
        staged
            .iter()
            .any(|name| { name.starts_with("pack_") && name.contains(".tmp.") }),
        "the written pool's new pack must be staged before sync: {staged:?}"
    );
    assert_eq!(
        staged
            .iter()
            .filter(|name| std::path::Path::new(name)
                .extension()
                .is_some_and(|e| e == "pack"))
            .count(),
        0,
        "a staged pack must not be canonically discoverable: {staged:?}"
    );

    database.pool(ShardType::State).sync_all().unwrap();
    let mut after = Vec::new();
    files_under(&root, &mut after);
    assert_eq!(
        after
            .iter()
            .filter(|n| std::path::Path::new(n)
                .extension()
                .is_some_and(|e| e == "pack"))
            .count(),
        1,
        "the first barrier publishes only the written pool's pack: {after:?}"
    );
    assert!(
        !after
            .iter()
            .any(|name| { name.starts_with("pack_") && name.contains(".tmp.") }),
        "publication must consume the staging name: {after:?}"
    );
}

/// Every pool's data reads back through the read-only path workers use, with
/// the seed derived from `db.meta` and no `pool.meta` on disk.
#[test]
fn pools_written_through_a_shared_database_read_back_read_only() {
    let root = test_root("seed-read-back");
    let collection = [3u8; 16];
    {
        let database = Database::open(root.clone()).unwrap();
        for (index, shard) in ShardType::ALL.into_iter().enumerate() {
            let id = u8::try_from(index).unwrap().saturating_add(1);
            let payload = [id; 8];
            database
                .pool(shard)
                .put(
                    &collection,
                    &node(id),
                    &NodeData::new(bytes::Bytes::from(payload.to_vec())),
                )
                .unwrap();
        }
        database.coordinator().sync().unwrap();
        // The durable read-only path observes published packs only; publish
        // each pool's first pack before reopening it.
        for shard in ShardType::ALL {
            database.pool(shard).sync_all().unwrap();
        }
    }
    let mut names = Vec::new();
    files_under(&root, &mut names);
    assert!(!names.iter().any(|n| n == "pool.meta"), "{names:?}");

    let layout = crate::layout::DatabaseLayout::open_read_only(root.clone()).unwrap();
    for (index, shard) in ShardType::ALL.into_iter().enumerate() {
        let id = u8::try_from(index).unwrap().saturating_add(1);
        let reader =
            PackfileStorage::open_read_only(layout.pool_dir_read_only(shard).unwrap()).unwrap();
        assert_eq!(
            reader
                .get(&collection, &node(id))
                .unwrap()
                .map(|d| d.bytes.to_vec()),
            Some(vec![id; 8]),
            "{shard:?}"
        );
    }
}

fn pool_dirs(root: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .map(|entries| {
            entries
                .filter_map(|entry| {
                    let entry = entry.ok()?;
                    let name = entry.file_name().to_string_lossy().into_owned();
                    (entry.file_type().ok()?.is_dir() && name.starts_with("mtpl-")).then_some(name)
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// `init` creates only the root. A pool's directory and first pack appear with
/// its first write, and only for the pool that was written.
#[test]
fn pools_are_created_by_their_first_write() {
    let root = test_root("lazy-pools");
    let database = Database::open(root.clone()).unwrap();
    assert!(pool_dirs(&root).is_empty(), "{:?}", pool_dirs(&root));
    for shard in ShardType::ALL {
        assert!(database
            .pool(shard)
            .get(&[9; 16], &node(1))
            .unwrap()
            .is_none());
    }
    assert!(
        pool_dirs(&root).is_empty(),
        "reads must not create a pool: {:?}",
        pool_dirs(&root)
    );

    database
        .pool(ShardType::ServerInfo)
        .put(&[9; 16], &node(1), &data(b"info"))
        .unwrap();
    assert_eq!(pool_dirs(&root), vec!["mtpl-srvinfo".to_owned()]);
    database.coordinator().sync().unwrap();
    drop(database);

    let reopened = Database::open(root.clone()).unwrap();
    assert_eq!(pool_dirs(&root), vec!["mtpl-srvinfo".to_owned()]);
    assert_eq!(
        reopened
            .pool(ShardType::ServerInfo)
            .get(&[9; 16], &node(1))
            .unwrap()
            .map(|d| d.bytes.to_vec()),
        Some(b"info".to_vec())
    );
}

/// A read-only open of a pool that does not exist yet is an empty pool and
/// creates nothing.
#[test]
fn a_read_only_open_of_an_absent_pool_is_empty_and_creates_nothing() {
    let root = test_root("absent-pool-read-only");
    drop(Database::open(root.clone()).unwrap());
    let layout = crate::layout::DatabaseLayout::open_read_only(root.clone()).unwrap();
    for shard in ShardType::ALL {
        let reader = PackfileStorage::open_read_only(layout.pool_path(shard)).unwrap();
        assert!(reader.get(&[9; 16], &node(1)).unwrap().is_none());
    }
    assert!(pool_dirs(&root).is_empty(), "{:?}", pool_dirs(&root));
}

/// A read-committed reader opened while a pool does not exist yet must see the
/// pool's data once the writer creates it: first through the shared WAL, then
/// after the writer's sync has made packs and a checkpoint.
#[test]
#[cfg(feature = "multi-reader")]
fn a_reader_opened_before_a_pool_exists_sees_its_first_writes() {
    let root = test_root("reader-before-pool");
    let database = Database::open(root.clone()).unwrap();
    let pool_dir = database.layout().pool_path(ShardType::State);
    assert!(!pool_dir.exists());
    let reader = PackfileStorage::open_read_committed_shared(
        pool_dir.clone(),
        database.layout().shared_wal_path(),
        ShardType::State,
    )
    .unwrap();
    assert!(!pool_dir.exists(), "a reader must not create the pool");
    let collection = [4u8; 16];
    assert!(reader.get_read_committed(&collection, &[node(1)]).unwrap()[0].is_none());

    database
        .pool(ShardType::State)
        .put(&collection, &node(1), &data(b"first"))
        .unwrap();
    let seen = |label: &str| {
        let got = reader.get_read_committed(&collection, &[node(1)]).unwrap();
        assert_eq!(
            got[0].as_ref().map(|d| d.bytes.to_vec()),
            Some(b"first".to_vec()),
            "{label}"
        );
    };
    seen("after publish, before sync");
    database.coordinator().sync().unwrap();
    database.pool(ShardType::State).sync_all().unwrap();
    seen("after the writer synced and created the pool");
    database
        .pool(ShardType::State)
        .force_index_checkpoint()
        .unwrap();
    seen("after a full checkpoint");
    assert_eq!(
        reader
            .get(&collection, &node(1))
            .unwrap()
            .map(|d| d.bytes.to_vec()),
        Some(b"first".to_vec()),
        "the durable read path must also see the new pool"
    );
}

/// Setting one pool's policy changes that pool and no other, for every pool in
/// `ShardType::ALL`, so a new pool cannot silently share another's slot.
#[test]
fn every_pool_has_its_own_policy_slot() {
    use super::{PoolPolicies, PoolPolicy};
    let baseline = PoolPolicy::default();
    let changed = PoolPolicy {
        compress: !baseline.compress,
        ..baseline
    };
    for shard in ShardType::ALL {
        let policies = PoolPolicies::default().with(shard, changed);
        for other in ShardType::ALL {
            let expected = if other == shard { changed } else { baseline };
            assert_eq!(
                *policies.for_shard(other),
                expected,
                "{shard:?} -> {other:?}"
            );
        }
    }
    assert_eq!(
        *PoolPolicies::uniform(changed).for_shard(ShardType::ALL[0]),
        changed
    );
}

/// The worst case of a power loss: packs cut to their fsynced length and the
/// WAL cut to its durable mark, so every frame written since the last fsync is
/// lost. Whatever a full sync made durable must survive, and nothing
/// half-applied may appear: a transaction is whole or absent.
//
// Like the test above, this validates the database's recovery contract against
// a portable crash image. It does not simulate device-level cache reordering.
#[test]
fn a_worst_case_power_cut_keeps_what_was_synced_and_never_half_applies() {
    let root = test_root("worst_cut_source");
    let image = test_root("worst_cut_image");
    let collection = [0x6f; 16];
    let db = Database::open(root.clone()).unwrap();
    let pools = [ShardType::State, ShardType::EventDag];
    let mut durable: Vec<(ShardType, [u8; 16])> = Vec::new();
    let mut unsynced: Vec<Vec<(ShardType, [u8; 16])>> = Vec::new();
    let mut next = 0u64;
    for round in 0..30u32 {
        // One transaction touching two pools: both writes or neither.
        let txn = db.begin_transaction();
        let mut written = Vec::new();
        for pool in pools {
            let mut node = [0u8; 16];
            node[..8].copy_from_slice(&next.to_le_bytes());
            next += 1;
            txn.put(pool, collection, node, &NodeData::from_slice(&[0x33; 64]))
                .unwrap();
            written.push((pool, node));
        }
        txn.commit().unwrap();
        unsynced.push(written);
        if round % 4 == 0 {
            for pool in pools {
                db.pool(pool).sync_all().unwrap();
            }
            for batch in unsynced.drain(..) {
                durable.extend(batch);
            }
        }

        crash_image(&db, &root, &image);
        crate::journal::cut_segment_image_to_durable_mark(&image.join("wal.bin")).unwrap();
        let recovered = Database::open(image.clone()).unwrap();
        for (pool, node) in &durable {
            assert!(
                recovered
                    .pool(*pool)
                    .get(&collection, node)
                    .unwrap()
                    .is_some(),
                "round {round}: a durably synced record in {pool:?} is gone after a worst-case cut"
            );
        }
        for batch in &unsynced {
            let present: Vec<bool> = batch
                .iter()
                .map(|(pool, node)| {
                    recovered
                        .pool(*pool)
                        .get(&collection, node)
                        .unwrap()
                        .is_some()
                })
                .collect();
            assert!(
                present.iter().all(|p| *p) || present.iter().all(|p| !*p),
                "round {round}: a transaction was half applied: {present:?}"
            );
        }
        drop(recovered);
    }
    drop(db);
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(image);
}

/// A `Database` transaction's `delete_collection` must hide the collection's
/// records from reads in the same process, also when they were already synced
/// to the packs. A read miss used to rescan the packs, which still hold the
/// tombstoned records, and rebuild the collection from them.
#[test]
fn a_committed_delete_collection_hides_synced_records() {
    let root = test_root("delete_visible_after_sync");
    let db = Database::open(root.clone()).unwrap();
    let doomed = [0x71_u8; 16];
    let put = db.begin_transaction();
    put.put(ShardType::ServerInfo, doomed, node(1), &data(b"doomed"))
        .unwrap();
    put.commit().unwrap();
    db.pool(ShardType::ServerInfo).sync_all().unwrap();

    let delete = db.begin_transaction();
    delete
        .delete_collection(ShardType::ServerInfo, doomed)
        .unwrap();
    delete.commit().unwrap();

    let read = db.begin_transaction();
    let (records, _) = read
        .get_with_record_versions(ShardType::ServerInfo, &doomed, &[node(1)])
        .unwrap();
    assert!(records[0].is_none(), "the deleted record is still readable");
    drop(read);
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// Repacking a deleted collection must not bring its old records back.
#[test]
fn repacking_a_deleted_collection_does_not_resurrect_it() {
    let root = test_root("repack_empty_resurrects");
    let db = Database::open(root.clone()).unwrap();
    let doomed = [0x71_u8; 16];
    let put = db.begin_transaction();
    put.put(ShardType::ServerInfo, doomed, node(1), &data(b"doomed"))
        .unwrap();
    put.commit().unwrap();
    let delete = db.begin_transaction();
    delete
        .delete_collection(ShardType::ServerInfo, doomed)
        .unwrap();
    delete.commit().unwrap();
    let read = |db: &Database| {
        db.begin_transaction()
            .get_with_record_versions(ShardType::ServerInfo, &doomed, &[node(1)])
            .unwrap()
            .0[0]
            .is_some()
    };
    assert!(!read(&db), "the delete itself must take effect");
    db.pool(ShardType::ServerInfo)
        .repack_collection_reachable(&doomed, |_, _| Vec::new())
        .unwrap();
    assert!(!read(&db), "the repack brought the deleted record back");
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// The tombstone check must not block a collection that was deleted and then
/// written again: the first write clears the tombstone, and reads see the
/// new records.
#[test]
fn a_deleted_collection_can_be_recreated_and_read() {
    let root = test_root("delete_then_recreate");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x71_u8; 16];
    let write = |id: u8, payload: &'static [u8]| {
        let txn = db.begin_transaction();
        txn.put(ShardType::ServerInfo, collection, node(id), &data(payload))
            .unwrap();
        txn.commit().unwrap();
    };
    let read = |id: u8| {
        db.begin_transaction()
            .get_with_record_versions(ShardType::ServerInfo, &collection, &[node(id)])
            .unwrap()
            .0[0]
            .as_ref()
            .map(|record| record.bytes.to_vec())
    };
    write(1, b"old");
    db.pool(ShardType::ServerInfo).sync_all().unwrap();
    let delete = db.begin_transaction();
    delete
        .delete_collection(ShardType::ServerInfo, collection)
        .unwrap();
    delete.commit().unwrap();
    assert_eq!(read(1), None);
    write(2, b"new");
    assert_eq!(read(2), Some(b"new".to_vec()));
    assert_eq!(
        read(1),
        None,
        "the deleted record came back with the new one"
    );
    db.pool(ShardType::ServerInfo).sync_all().unwrap();
    drop(db);
    let db = Database::open(root.clone()).unwrap();
    let after = db
        .begin_transaction()
        .get_with_record_versions(ShardType::ServerInfo, &collection, &[node(1), node(2)])
        .unwrap()
        .0;
    assert!(after[0].is_none() && after[1].is_some());
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A miss in the single writer's own collection after a sync must not rescan
/// the collection: the durable fingerprint moved because this process wrote it.
#[test]
fn a_miss_after_a_sync_does_not_refresh_the_collection() {
    let root = test_root("no_refresh_after_sync");
    let db = Database::open(root.clone()).unwrap();
    let collection = [0x74_u8; 16];
    for round in 0..3_u8 {
        let txn = db.begin_transaction();
        txn.put(ShardType::ServerInfo, collection, node(round), &data(b"x"))
            .unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::ServerInfo).sync_all().unwrap();
        // A first-time key: absent, as every new event's forward record is.
        let missing = db
            .pool(ShardType::ServerInfo)
            .get_many_with_refresh(&collection, &[node(100 + round)])
            .unwrap();
        assert!(missing[0].is_none());
    }
    let stats = db.pool(ShardType::ServerInfo).stats();
    assert_eq!(stats.miss_refreshes, 0, "a miss rescanned the collection");
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// Only the single writer turns refresh-on-miss off. A read-only worker opened
/// beside it keeps it on, so a miss still finds what the writer has committed
/// and synced since the worker's last look.
#[test]
#[cfg(feature = "multi-reader")]
fn a_read_only_worker_still_refreshes_on_a_miss_while_the_writer_does_not() {
    let root = test_root("reader-refresh-on-miss");
    let database = Database::open(root.clone()).unwrap();
    let collection = [0x75_u8; 16];
    let pool = database.pool(ShardType::State);
    pool.put(&collection, &node(1), &data(b"one")).unwrap();
    pool.sync_all().unwrap();
    let reader = PackfileStorage::open_read_committed_shared(
        database.layout().pool_path(ShardType::State),
        database.layout().shared_wal_path(),
        ShardType::State,
    )
    .unwrap();
    assert!(reader.get(&collection, &node(1)).unwrap().is_some());

    pool.put(&collection, &node(2), &data(b"two")).unwrap();
    pool.sync_all().unwrap();
    pool.force_index_checkpoint().unwrap();

    let found = reader
        .get_many_with_refresh(&collection, &[node(2)])
        .unwrap();
    assert_eq!(
        found[0].as_ref().map(|record| record.bytes.to_vec()),
        Some(b"two".to_vec()),
        "the worker's miss did not find the writer's new record"
    );
    assert!(
        reader.stats().miss_refreshes >= 1,
        "the worker never refreshed"
    );
    // The writer misses a first-time key without rescanning.
    assert!(pool.get_many_with_refresh(&collection, &[node(9)]).unwrap()[0].is_none());
    assert_eq!(pool.stats().miss_refreshes, 0);
}

/// A removal batch that does not fit the stage's budget is refused whole: the
/// puts it would have normalized stay staged, and no precondition is left
/// behind to make an unrelated commit stale.
#[test]
fn rejected_remove_many_leaves_the_transaction_unchanged() {
    const LIMIT: usize = 4096;
    let root = test_root("remove-many-atomic");
    let db = Database::open_with_txn_stage_limit(root.clone(), LIMIT).unwrap();
    let collection = [7_u8; 16];
    let live: Vec<NodeId> = (1..=100).map(node).collect();

    for batch in live.chunks(20) {
        let setup = db.begin_transaction();
        for id in batch {
            setup
                .put(
                    ShardType::EventDag,
                    collection,
                    *id,
                    &NodeData::new(bytes::Bytes::from_static(b"live")),
                )
                .unwrap();
        }
        setup.commit().unwrap();
    }

    let txn = db.begin_transaction();
    let staged = bytes::Bytes::from_static(b"staged replacement");
    txn.put(
        ShardType::EventDag,
        collection,
        live[0],
        &NodeData::new(staged.clone()),
    )
    .unwrap();
    txn.remove_many(ShardType::EventDag, collection, &live)
        .expect_err("100 removals cost more than the stage allows");

    let read = txn
        .get(ShardType::EventDag, &collection, &[live[0]])
        .unwrap();
    assert_eq!(
        read[0].as_ref().map(|data| data.bytes.clone()),
        Some(staged),
        "the staged put survives a refused removal batch"
    );

    // A concurrent update to a key of the refused batch must not strand a
    // precondition that fails this transaction's commit.
    let writer = db.begin_transaction();
    writer
        .put(
            ShardType::EventDag,
            collection,
            live[1],
            &NodeData::new(bytes::Bytes::from_static(b"concurrent")),
        )
        .unwrap();
    writer.commit().unwrap();
    txn.commit().expect("no leftover record precondition");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_full_scan_open_leaves_a_checkpoint_for_the_next_open() {
    use crate::packfile::storage::OpenPath;

    let root = test_root("full-scan-write-back");
    let collection = [0x55u8; 16];
    {
        let db = Database::open(root.clone()).unwrap();
        db.pool(ShardType::State)
            .put(&collection, &node(1), &NodeData::from_slice(b"state-1"))
            .unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
    }
    // Simulate a store whose checkpoint went stale or was never written.
    let checkpoint = root
        .join("mtpl-state")
        .join(crate::index::checkpoint::INDEX_CHECKPOINT_FILE);
    std::fs::remove_file(&checkpoint).unwrap();

    {
        let db = Database::open(root.clone()).unwrap();
        assert_eq!(
            db.pool(ShardType::State).open_timings().unwrap().path,
            OpenPath::FullScan,
            "without a checkpoint the open must rescan"
        );
    }
    assert!(
        checkpoint.exists(),
        "the rescanning open must persist a checkpoint"
    );

    let db = Database::open(root.clone()).unwrap();
    assert_eq!(
        db.pool(ShardType::State).open_timings().unwrap().path,
        OpenPath::Checkpoint,
        "the next open must load the checkpoint instead of rescanning"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reclaim_trigger_config_reaches_the_journal_coordinator() {
    let root = test_root("config-reclaim-trigger");
    let default_db = Database::open(root.clone()).unwrap();
    let default_len = default_db.coordinator().reclaim_trigger_len();
    drop(default_db);

    let config = RuntimeConfig {
        reclaim_trigger_bytes: Some(default_len / 2),
        ..RuntimeConfig::default()
    };
    let db = Database::open_with_config(root.clone(), config).unwrap();
    assert_eq!(db.coordinator().reclaim_trigger_len(), default_len / 2);
    drop(db);

    let bad = RuntimeConfig {
        reclaim_trigger_bytes: Some(0),
        ..RuntimeConfig::default()
    };
    assert!(Database::open_with_config(root, bad).is_err());
}

fn counter_value(db: &Database, pool: ShardType, collection: [u8; 16], key: NodeId) -> Option<i64> {
    let txn = db.begin_transaction();
    let records = txn.get(pool, &collection, &[key]).unwrap();
    payload_of(records[0].as_ref()).map(|b| i64::from_be_bytes(b.try_into().unwrap()))
}

#[test]
fn increment_counters_applies_duplicates_in_order_from_zero() {
    let root = test_root("incr_dups");
    let db = Database::open(root.clone()).unwrap();
    let (pool, collection) = (ShardType::State, [0x91u8; 16]);
    let (a, b) = (node(1), node(2));

    let txn = db.begin_transaction();
    let out = txn
        .increment_counters(pool, collection, &[(a, 1), (b, 5), (a, 2), (b, -7)])
        .unwrap();
    assert_eq!(out, vec![1, 5, 3, -2]);
    assert_eq!(txn.increment_counters(pool, collection, &[]).unwrap(), []);
    txn.commit().unwrap();

    assert_eq!(counter_value(&db, pool, collection, a), Some(3));
    assert_eq!(counter_value(&db, pool, collection, b), Some(-2));
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn increment_counters_treats_removed_counter_as_zero_and_rejects_corrupt() {
    let root = test_root("incr_corrupt");
    let db = Database::open(root.clone()).unwrap();
    let (pool, collection) = (ShardType::State, [0x92u8; 16]);
    let (gone, bad, big) = (node(1), node(2), node(3));

    let seed = db.begin_transaction();
    seed.increment_counters(pool, collection, &[(gone, 4)])
        .unwrap();
    seed.put(pool, collection, bad, &data(b"abc")).unwrap();
    seed.put(
        pool,
        collection,
        big,
        &NodeData::new(bytes::Bytes::copy_from_slice(&i64::MAX.to_be_bytes())),
    )
    .unwrap();
    seed.commit().unwrap();

    let txn = db.begin_transaction();
    txn.delete_collection(pool, collection).unwrap();
    assert_eq!(
        txn.increment_counters(pool, collection, &[(gone, 2)])
            .unwrap(),
        vec![2],
        "a staged delete hides the live counter"
    );
    drop(txn);

    let txn = db.begin_transaction();
    let err = txn
        .increment_counters(pool, collection, &[(gone, 1), (bad, 1)])
        .unwrap_err();
    assert!(
        matches!(err, crate::storage::StorageError::Corrupt(_)),
        "{err:?}"
    );
    assert!(txn
        .increment_counters(pool, collection, &[(big, 1)])
        .is_err());
    txn.commit().unwrap();
    assert_eq!(
        counter_value(&db, pool, collection, gone),
        Some(4),
        "a failed batch must not leave partial staged writes"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn increment_counters_after_blind_put_still_conflicts_with_concurrent_writer() {
    let root = test_root("incr_blind");
    let db = Database::open(root.clone()).unwrap();
    let (pool, collection, key) = (ShardType::State, [0x93u8; 16], node(1));

    let seed = db.begin_transaction();
    seed.increment_counters(pool, collection, &[(key, 10)])
        .unwrap();
    seed.commit().unwrap();

    let stale = db.begin_transaction();
    stale
        .put(
            pool,
            collection,
            key,
            &NodeData::new(bytes::Bytes::copy_from_slice(&0i64.to_be_bytes())),
        )
        .unwrap();
    assert!(!stale.stage.has_record_expectation(pool, &collection, &key));
    stale
        .increment_counters(pool, collection, &[(key, 1)])
        .unwrap();
    assert!(stale.stage.has_record_expectation(pool, &collection, &key));

    let concurrent = db.begin_transaction();
    concurrent
        .increment_counters(pool, collection, &[(key, 5)])
        .unwrap();
    concurrent.commit().unwrap();

    assert!(stale.commit().unwrap_err().is_stale_read());
    assert_eq!(counter_value(&db, pool, collection, key), Some(15));
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn increment_counters_reuses_existing_expectation() {
    let root = test_root("incr_reuse");
    let db = Database::open(root.clone()).unwrap();
    let (pool, collection, key) = (ShardType::State, [0x94u8; 16], node(1));

    let seed = db.begin_transaction();
    seed.increment_counters(pool, collection, &[(key, 1)])
        .unwrap();
    seed.commit().unwrap();

    let txn = db.begin_transaction();
    let (_, versions) = txn
        .get_with_record_versions(pool, &collection, &[key])
        .unwrap();
    txn.expect_record_version(pool, collection, key, versions[0])
        .unwrap();
    txn.increment_counters(pool, collection, &[(key, 1)])
        .unwrap();
    txn.increment_counters(pool, collection, &[(key, 1)])
        .unwrap();
    assert_eq!(
        txn.stage
            .record_expectations()
            .iter()
            .filter(|e| e.node_id == key)
            .count(),
        1
    );
    txn.commit().unwrap();
    assert_eq!(counter_value(&db, pool, collection, key), Some(3));
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn increment_counters_overflow_errors_without_staging() {
    let root = test_root("incr_overflow");
    let db = Database::open(root.clone()).unwrap();
    let (pool, collection, key) = (ShardType::State, [0x95u8; 16], node(1));

    let seed = db.begin_transaction();
    seed.put(
        pool,
        collection,
        key,
        &NodeData::new(bytes::Bytes::copy_from_slice(&i64::MAX.to_be_bytes())),
    )
    .unwrap();
    seed.commit().unwrap();

    let txn = db.begin_transaction();
    assert!(txn
        .increment_counters(pool, collection, &[(key, 1)])
        .is_err());
    assert!(!txn.stage.has_record_expectation(pool, &collection, &key));
    txn.commit().unwrap();
    assert_eq!(counter_value(&db, pool, collection, key), Some(i64::MAX));
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_configured_run_collection_round_trips_through_the_database() {
    let root = test_root("run_collection_round_trip");
    let collection = [0x42; 16];
    let key = [0x11; 16];
    let value = 7_u64.to_be_bytes();
    let config = crate::packfile::storage::RunCollectionConfig {
        collection_id: collection,
        value_len: 8,
    };
    let policies = PoolPolicies::default().with(
        ShardType::State,
        PoolPolicy {
            run_collection: Some(config),
            ..PoolPolicy::default()
        },
    );
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let txn = db.begin_transaction();
        txn.put(
            ShardType::State,
            collection,
            key,
            &NodeData::new(bytes::Bytes::copy_from_slice(&value)),
        )
        .unwrap();
        txn.commit().unwrap();
    }
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let got = db.pool(ShardType::State).get(&collection, &key).unwrap();
        assert_eq!(
            got.map(|data| data.bytes.to_vec()),
            Some(value.to_vec()),
            "the reopened database must read the run, not a pack"
        );
        assert!(
            db.pool(ShardType::State)
                .get(&[0x43; 16], &key)
                .unwrap()
                .is_none(),
            "a collection with no runs and no packs is empty"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_pool_with_runs_but_no_configuration_refuses_to_open() {
    let root = test_root("run_collection_unconfigured");
    let collection = [0x42; 16];
    let policies = run_collection_policies(collection);
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        drop(db);
    }
    let refused = Database::open_with_policies(root.clone(), PoolPolicies::default());
    assert!(
        refused.is_err(),
        "an unconfigured open must not adopt an existing run store"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_run_backed_collection_rejects_direct_writes() {
    let root = test_root("run_collection_direct_write");
    let collection = [0x42; 16];
    let policies = run_collection_policies(collection);
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    let error = db
        .pool(ShardType::State)
        .put(
            &collection,
            &[0x11; 16],
            &NodeData::new(bytes::Bytes::from_static(b"12345678")),
        )
        .unwrap_err();
    assert!(matches!(
        error,
        crate::storage::StorageError::Unsupported(_)
    ));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_missing_run_key_does_not_rebuild_the_pack_index() {
    let root = test_root("run_collection_no_rebuild");
    let collection = [0x42; 16];
    let policies = run_collection_policies(collection);
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    // The database writer turns refresh-on-miss off; turn it back on so the
    // test would fail if a run miss still escalated to a pack rebuild.
    db.pool(ShardType::State).set_refresh_on_miss(true);
    // Advance the pool's durable fingerprint with a pack-backed collection, so
    // a missing run key is not skipped by the "nothing changed" shortcut.
    db.pool(ShardType::State)
        .put(
            &[0x55; 16],
            &[0x66; 16],
            &NodeData::new(bytes::Bytes::from_static(b"x")),
        )
        .unwrap();
    db.pool(ShardType::State).sync_all().unwrap();
    let before = db.pool(ShardType::State).stats().index_rebuild_count;
    let missing = db
        .pool(ShardType::State)
        .get_many_with_refresh(&collection, &[[0x11; 16]])
        .unwrap();
    assert!(missing[0].is_none());
    assert_eq!(
        db.pool(ShardType::State).stats().index_rebuild_count,
        before,
        "a run miss must not trigger a pack rescan"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_run_record_uses_the_effective_version_for_conditional_writes() {
    let root = test_root("run_effective_version");
    let collection = [0x42; 16];
    let key = [0x11; 16];
    let policies = run_collection_policies(collection);
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    let first = db.begin_transaction();
    first
        .put(
            ShardType::State,
            collection,
            key,
            &NodeData::new(bytes::Bytes::from_static(b"11111111")),
        )
        .unwrap();
    first.commit().unwrap();

    let pool = db.pool(ShardType::State);
    let (_, versions) = pool.get_with_record_versions(&collection, &[key]).unwrap();
    let written = versions[0];
    assert!(written > 0, "a written key reports its version");

    // Advance the log first: a floor above the materialized boundary would
    // make versioned reads wait for a write that cannot arrive.
    for n in 0..4_u8 {
        let txn = db.begin_transaction();
        txn.put(
            ShardType::State,
            collection,
            [0x30 + n; 16],
            &NodeData::new(bytes::Bytes::from_static(b"00000000")),
        )
        .unwrap();
        txn.commit().unwrap();
    }
    let floor = db.coordinator().committed_lsn();
    db.coordinator()
        .raise_version_floor(ShardType::State, collection, floor);
    let (_, versions) = pool.get_with_record_versions(&collection, &[key]).unwrap();
    assert_eq!(
        versions[0], written,
        "a key this process wrote keeps its exact version"
    );

    // A key never written resolves to the floor the write check uses.
    let absent = [0x22; 16];
    let (data, versions) = pool
        .get_with_record_versions(&collection, &[absent])
        .unwrap();
    assert!(data[0].is_none());
    assert_eq!(
        versions[0], floor,
        "an unlisted key reports the same floor the write check uses"
    );

    // The unchanged record is still updatable with the token the read returned.
    let current = db.begin_transaction();
    current
        .expect_record_version(ShardType::State, collection, key, written)
        .unwrap();
    current
        .put(
            ShardType::State,
            collection,
            key,
            &NodeData::new(bytes::Bytes::from_static(b"22222222")),
        )
        .unwrap();
    current.commit().unwrap();

    // The record's older LSN is now stale.
    let stale = db.begin_transaction();
    stale
        .expect_record_version(ShardType::State, collection, key, written)
        .unwrap();
    stale
        .put(
            ShardType::State,
            collection,
            key,
            &NodeData::new(bytes::Bytes::from_static(b"33333333")),
        )
        .unwrap();
    assert!(matches!(
        stale.commit(),
        Err(crate::storage::StorageError::StaleRead { .. })
    ));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_reopened_run_record_uses_retained_log_token() {
    let root = test_root("run_reopen_floor");
    let collection = [0x42; 16];
    let key = [0x11; 16];
    let policies = run_collection_policies(collection);
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let txn = db.begin_transaction();
        txn.put(
            ShardType::State,
            collection,
            key,
            &NodeData::new(bytes::Bytes::from_static(b"11111111")),
        )
        .unwrap();
        txn.commit().unwrap();
    }
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let (data, versions) = db
            .pool(ShardType::State)
            .get_with_record_versions(&collection, &[key])
            .unwrap();
        assert!(data[0].is_some(), "replay restores the run record");
        assert!(
            versions[0] > 0,
            "the retained log still supplies the exact token after reopen"
        );
        let txn = db.begin_transaction();
        txn.expect_record_version(ShardType::State, collection, key, versions[0])
            .unwrap();
        txn.put(
            ShardType::State,
            collection,
            key,
            &NodeData::new(bytes::Bytes::from_static(b"22222222")),
        )
        .unwrap();
        txn.commit().unwrap();
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_pack_collection_delete_version_tracks_a_newer_floor() {
    let root = test_root("pack_collection_delete_floor");
    let collection = [0x73; 16];
    let key = node(7);
    let db = Database::open(root.clone()).unwrap();

    let put = db.begin_transaction();
    put.put(ShardType::ServerInfo, collection, key, &data(b"old"))
        .unwrap();
    put.commit().unwrap();
    let delete = db.begin_transaction();
    delete
        .delete_collection(ShardType::ServerInfo, collection)
        .unwrap();
    delete.commit().unwrap();
    let (_, deleted_versions) = db
        .pool(ShardType::ServerInfo)
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    let deleted = deleted_versions[0];

    let advance = db.begin_transaction();
    advance
        .put(
            ShardType::ServerInfo,
            [0x74; 16],
            node(8),
            &data(b"advance"),
        )
        .unwrap();
    advance.commit().unwrap();
    db.pool(ShardType::ServerInfo).sync_all().unwrap();
    let floor = db.coordinator().committed_lsn();
    assert!(
        floor > deleted,
        "floor {floor} must exceed delete {deleted}"
    );
    db.coordinator()
        .raise_version_floor(ShardType::ServerInfo, collection, floor);

    let (records, versions) = db
        .pool(ShardType::ServerInfo)
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    assert!(records[0].is_none());
    assert_eq!(versions[0], floor);

    // Reject the stale token before `update` writes a live node entry: once it
    // commits, `nodes[key]` holds the new LSN and the rejection would no longer
    // prove that `max(floor, deleted)` beats the old delete LSN.
    let stale = db.begin_transaction();
    stale
        .expect_record_version(ShardType::ServerInfo, collection, key, deleted)
        .unwrap();
    stale
        .put(ShardType::ServerInfo, collection, key, &data(b"stale"))
        .unwrap();
    assert!(matches!(
        stale.commit(),
        Err(crate::storage::StorageError::StaleRead { .. })
    ));

    let update = db.begin_transaction();
    update
        .expect_record_version(ShardType::ServerInfo, collection, key, versions[0])
        .unwrap();
    update
        .put(ShardType::ServerInfo, collection, key, &data(b"new"))
        .unwrap();
    update.commit().unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A pool whose only writes are run-backed must still advance the pack side of
/// `min(pack, run)` when a sync flushes the runs, or reclaim never moves.
#[test]
fn a_run_only_collection_reclaims_its_log_history_after_sync() {
    let root = test_root("run_only_reclaim");
    let collection = [0x43; 16];
    let key_a = node(1);
    let key_b = node(2);
    let policies = run_collection_policies(collection);
    let flushed_lsn;
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, key_a, &data(b"aaaaaaaa"))
            .unwrap();
        txn.put(ShardType::State, collection, key_b, &data(b"bbbbbbbb"))
            .unwrap();
        txn.commit().unwrap();

        db.pool(ShardType::State).sync_all().unwrap();
        flushed_lsn = db.coordinator().committed_lsn();
        assert!(flushed_lsn > 0);
        assert!(
            db.pool(ShardType::State).durable_coverage() >= flushed_lsn,
            "a run-only sync must publish the run coverage"
        );
        assert_eq!(
            db.coordinator().reclaimed_history_through(ShardType::State),
            flushed_lsn,
            "a run-only sync must reclaim the log it flushed"
        );

        // A later derived-run batch must advance both the pack and run
        // coverage and keep reclaim moving.
        db.pool(ShardType::State).wait_for_checkpoint();
        let later = db.begin_transaction();
        later
            .put(ShardType::State, collection, key_b, &data(b"BBBBBBBB"))
            .unwrap();
        later.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
        let later_lsn = db.coordinator().committed_lsn();
        assert!(later_lsn > flushed_lsn);
        assert!(
            db.pool(ShardType::State).durable_coverage() >= later_lsn,
            "a second run-only sync must advance pack coverage without a pack write"
        );
        assert_eq!(
            db.coordinator().reclaimed_history_through(ShardType::State),
            later_lsn,
            "a second run-only sync must keep reclaim moving"
        );
    }
    {
        let db = Database::open_with_policies(root.clone(), policies)
            .expect("reopen after reclaim must find the run-only flush");
        let (records, versions) = db
            .pool(ShardType::State)
            .get_with_record_versions(&collection, &[key_a, key_b])
            .unwrap();
        assert_eq!(
            records[0].as_ref().map(|record| record.bytes.as_ref()),
            Some(&b"aaaaaaaa"[..])
        );
        assert_eq!(
            records[1].as_ref().map(|record| record.bytes.as_ref()),
            Some(&b"BBBBBBBB"[..])
        );
        let update = db.begin_transaction();
        update
            .expect_record_version(ShardType::State, collection, key_a, versions[0])
            .unwrap();
        update
            .put(ShardType::State, collection, key_a, &data(b"AAAAAAAA"))
            .unwrap();
        update.commit().unwrap();
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Pruning covered run versions must leave cold keys readable at the floor,
/// keep the map from being reseeded, and accept a token from that same read.
#[test]
fn pruned_run_versions_keep_cold_reads_small_and_updates_writable() {
    let root = test_root("run_prune_versions");
    let collection = [0x46; 16];
    let key_a = node(1);
    let key_b = node(2);
    let policies = run_collection_policies(collection);
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    for key in [key_a, key_b] {
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, key, &data(b"value!!!"))
            .unwrap();
        txn.commit().unwrap();
    }
    let (_, before) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key_a, key_b])
        .unwrap();
    db.pool(ShardType::State).sync_all().unwrap();
    let evicted = db
        .coordinator()
        .prune_record_versions(ShardType::State, collection, before[1]);
    assert!(evicted >= 1);
    assert_eq!(
        db.coordinator()
            .record_version_count(ShardType::State, collection),
        0
    );

    let (records, versions) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key_a])
        .unwrap();
    assert!(records[0].is_some());
    assert_eq!(
        db.coordinator()
            .record_version_count(ShardType::State, collection),
        0,
        "a cold read must not seed the version map"
    );
    let update = db.begin_transaction();
    update
        .expect_record_version(ShardType::State, collection, key_a, versions[0])
        .unwrap();
    update
        .put(ShardType::State, collection, key_a, &data(b"updated!"))
        .unwrap();
    update.commit().unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A delete and an older put must both stay rejectable after pruning clears
/// the delete metadata and raises the collection floor.
#[test]
fn pruned_run_versions_reject_stale_and_absent_tokens() {
    let root = test_root("run_prune_delete");
    let collection = [0x47; 16];
    let key = node(1);
    let policies = run_collection_policies(collection);
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    let put = db.begin_transaction();
    put.put(ShardType::State, collection, key, &data(b"present!"))
        .unwrap();
    put.commit().unwrap();
    let (_, put_versions) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    let delete = db.begin_transaction();
    delete
        .delete_collection(ShardType::State, collection)
        .unwrap();
    delete.commit().unwrap();
    db.pool(ShardType::State).sync_all().unwrap();
    let floor = db.coordinator().committed_lsn();
    db.coordinator()
        .prune_record_versions(ShardType::State, collection, floor);

    let (records, versions) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    assert!(records[0].is_none());
    assert_eq!(versions[0], floor);
    for stale in [put_versions[0], 0] {
        let txn = db.begin_transaction();
        txn.expect_record_version(ShardType::State, collection, key, stale)
            .unwrap();
        txn.put(ShardType::State, collection, key, &data(b"stale!!!"))
            .unwrap();
        assert!(matches!(
            txn.commit(),
            Err(crate::storage::StorageError::StaleRead { .. })
        ));
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A put after a collection delete must remain protected when pruning removes
/// both the old delete marker and the newer per-key version.
#[test]
fn pruned_run_versions_reject_pre_delete_token_after_new_put() {
    let root = test_root("run_prune_delete_then_put");
    let collection = [0x49; 16];
    let key = node(1);
    let policies = run_collection_policies(collection);
    let db = Database::open_with_policies(root.clone(), policies).unwrap();

    let initial = db.begin_transaction();
    initial
        .put(ShardType::State, collection, key, &data(b"initial!"))
        .unwrap();
    initial.commit().unwrap();
    let (_, before_delete) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key])
        .unwrap();

    let delete = db.begin_transaction();
    delete
        .delete_collection(ShardType::State, collection)
        .unwrap();
    delete.commit().unwrap();
    let (_, deleted) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key])
        .unwrap();

    let put = db.begin_transaction();
    put.put(ShardType::State, collection, key, &data(b"newvalue"))
        .unwrap();
    put.commit().unwrap();
    db.pool(ShardType::State).sync_all().unwrap();
    let written = db.coordinator().committed_lsn();
    db.coordinator()
        .prune_record_versions(ShardType::State, collection, written);

    for stale in [before_delete[0], deleted[0]] {
        let txn = db.begin_transaction();
        txn.expect_record_version(ShardType::State, collection, key, stale)
            .unwrap();
        txn.put(ShardType::State, collection, key, &data(b"stale!!!"))
            .unwrap();
        assert!(matches!(
            txn.commit(),
            Err(crate::storage::StorageError::StaleRead { .. })
        ));
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// Sync invokes the threshold-gated pruning hook without a direct coordinator
/// call once a run collection has accumulated enough per-key versions.
#[test]
fn sync_prunes_run_versions_above_the_threshold() {
    let root = test_root("run_prune_threshold");
    let collection = [0x4a; 16];
    let policies = run_collection_policies(collection);
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    let txn = db.begin_transaction();
    for index in 0..1_025_u32 {
        let mut key = [0; 16];
        key[..4].copy_from_slice(&index.to_le_bytes());
        txn.put(ShardType::State, collection, key, &data(b"thresh!!"))
            .unwrap();
    }
    txn.commit().unwrap();
    assert_eq!(
        db.coordinator()
            .record_version_count(ShardType::State, collection),
        1_025
    );

    db.pool(ShardType::State).sync_all().unwrap();
    assert_eq!(
        db.coordinator()
            .record_version_count(ShardType::State, collection),
        0,
        "sync should prune covered run versions above the threshold"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A reader holding the old floor must fail after a prune raises it, then
/// succeed after rereading the new token.
#[test]
fn pruned_run_versions_recover_on_reread() {
    let root = test_root("run_prune_reread");
    let collection = [0x48; 16];
    let key_a = node(1);
    let key_b = node(2);
    let policies = run_collection_policies(collection);
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    let first = db.begin_transaction();
    first
        .put(ShardType::State, collection, key_a, &data(b"first!!!"))
        .unwrap();
    first.commit().unwrap();
    db.pool(ShardType::State).sync_all().unwrap();
    let (_, old) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key_a])
        .unwrap();

    let later = db.begin_transaction();
    later
        .put(ShardType::State, collection, key_b, &data(b"later!!!"))
        .unwrap();
    later.commit().unwrap();
    db.pool(ShardType::State).sync_all().unwrap();
    let floor = db.pool(ShardType::State).durable_coverage();
    db.coordinator()
        .prune_record_versions(ShardType::State, collection, floor);

    let stale = db.begin_transaction();
    stale
        .expect_record_version(ShardType::State, collection, key_a, old[0])
        .unwrap();
    stale
        .put(ShardType::State, collection, key_a, &data(b"retry!!!"))
        .unwrap();
    assert!(matches!(
        stale.commit(),
        Err(crate::storage::StorageError::StaleRead { .. })
    ));

    let (_, fresh) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key_a])
        .unwrap();
    let retry = db.begin_transaction();
    retry
        .expect_record_version(ShardType::State, collection, key_a, fresh[0])
        .unwrap();
    retry
        .put(ShardType::State, collection, key_a, &data(b"retry!!!"))
        .unwrap();
    retry.commit().unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A sync that runs while a group is published but not yet applied must not
/// publish that group's LSN as run coverage: the run store does not hold it.
#[test]
fn a_sync_does_not_publish_a_waiting_run_write() {
    let root = test_root("run_waiting_sync");
    let collection = [0x45; 16];
    let key = node(1);
    let policies = run_collection_policies(collection);
    let db = Arc::new(Database::open_with_policies(root.clone(), policies).unwrap());
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = std::sync::Mutex::new(release_rx);
    *db.materialize_pause_hook.lock() = Some(Arc::new(move || {
        entered_tx.send(()).unwrap();
        release_rx.lock().unwrap().recv().unwrap();
    }));
    let writer = Arc::clone(&db);
    let handle = std::thread::spawn(move || {
        let txn = writer.begin_transaction();
        txn.put(ShardType::State, collection, key, &data(b"waiting!"))
            .unwrap();
        txn.commit().unwrap();
    });
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("commit must reach the materialization pause");

    // The group is durable after this sync, but it is still marked waiting, so
    // the run store must not claim it.
    db.pool(ShardType::State).sync_all().unwrap();
    let waiting_lsn = db.coordinator().committed_lsn();
    assert!(waiting_lsn > 0);
    assert_eq!(
        db.pool(ShardType::State).durable_coverage(),
        0,
        "the waiting group has not reached the run store"
    );
    assert_eq!(
        db.pool(ShardType::State).run_coverage_limit(),
        Some(0),
        "the waiting group has not reached the run binding"
    );
    assert!(
        db.coordinator().reclaimed_history_through(ShardType::State) < waiting_lsn,
        "reclaim must not pass a group the run store has not applied"
    );

    release_tx.send(()).unwrap();
    handle.join().unwrap();

    db.pool(ShardType::State).sync_all().unwrap();
    assert!(
        db.pool(ShardType::State).durable_coverage() >= waiting_lsn,
        "a later sync must checkpoint the run-only advance and publish it"
    );
    assert!(
        db.coordinator().reclaimed_history_through(ShardType::State) >= waiting_lsn,
        "the later sync must reclaim only after the waiting write is durable in runs"
    );
    let run_directory = db
        .layout()
        .pool_path(ShardType::State)
        .join("runs")
        .join(format!("{:032x}", u128::from_be_bytes(collection)));
    assert!(
        std::fs::read_dir(&run_directory)
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().starts_with("manifest-")),
        "the successful sync must leave a published run manifest"
    );
    drop(db);
    assert!(
        run_directory.exists(),
        "dropping the database keeps its runs"
    );
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    let (records, _) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    assert_eq!(
        records[0].as_ref().map(|record| record.bytes.as_ref()),
        Some(&b"waiting!"[..])
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A sync must publish the run store before it lets the log reclaim the groups
/// carrying those writes; after reopen, the run write must still be readable.
#[test]
fn a_sync_flushes_run_writes_before_reclaiming_their_log_history() {
    let root = test_root("run_unflushed_reclaim");
    let runs = [0x42; 16];
    let packed = [0x55; 16];
    let key = node(1);
    let policies = run_collection_policies(runs);
    let stale_token;
    let flushed_lsn;
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let first = db.begin_transaction();
        first
            .put(ShardType::State, runs, key, &data(b"11111111"))
            .unwrap();
        first.commit().unwrap();
        let (_, first_versions) = db
            .pool(ShardType::State)
            .get_with_record_versions(&runs, &[key])
            .unwrap();
        stale_token = first_versions[0];

        let second = db.begin_transaction();
        second
            .put(ShardType::State, runs, key, &data(b"22222222"))
            .unwrap();
        second
            .put(ShardType::State, packed, node(2), &data(b"packed"))
            .unwrap();
        second.commit().unwrap();

        db.pool(ShardType::State).sync_all().unwrap();
        flushed_lsn = db.coordinator().committed_lsn();
        assert!(flushed_lsn > 0);

        // The run store must cover the writes before the log may drop them, and
        // the reclaim must actually reach them so the reopen exercises cold
        // recovery rather than WAL replay.
        let covered = db.pool(ShardType::State).durable_coverage();
        assert!(
            covered >= flushed_lsn,
            "sync published coverage {covered} below the durable log {flushed_lsn}"
        );
        assert_eq!(
            db.coordinator().reclaimed_history_through(ShardType::State),
            flushed_lsn,
            "sync must reclaim the log it has both flushed and published"
        );
    }
    assert_reclaimed_run_tokens(&root, policies, runs, key, stale_token, flushed_lsn);
    let _ = std::fs::remove_dir_all(&root);
}

fn assert_reclaimed_run_tokens(
    root: &std::path::Path,
    policies: PoolPolicies,
    runs: [u8; 16],
    key: NodeId,
    stale_token: u64,
    flushed_lsn: u64,
) {
    let db = Database::open_with_policies(root.to_path_buf(), policies)
        .expect("reopen after reclaim must find the flush");
    let (records, versions) = db
        .pool(ShardType::State)
        .get_with_record_versions(&runs, &[key])
        .unwrap();
    assert_eq!(
        records[0].as_ref().map(|record| record.bytes.as_ref()),
        Some(&b"22222222"[..]),
        "the flushed run write survived reclaim"
    );
    assert!(
        versions[0] > stale_token && versions[0] <= flushed_lsn,
        "a cold run record must resolve newer than the pre-update token and at or \
         below its durable coverage, got {} for token {stale_token} and coverage \
         {flushed_lsn}",
        versions[0]
    );

    // The token from before the later write must remain stale after the
    // WAL history that carried that write has been reclaimed.
    let stale = db.begin_transaction();
    stale
        .expect_record_version(ShardType::State, runs, key, stale_token)
        .unwrap();
    stale
        .put(ShardType::State, runs, key, &data(b"stale!!!"))
        .unwrap();
    assert!(matches!(
        stale.commit(),
        Err(crate::storage::StorageError::StaleRead { .. })
    ));

    // A client that observed the key as absent must not overwrite the
    // record after its version was reclaimed.
    let absent = db.begin_transaction();
    absent
        .expect_record_version(ShardType::State, runs, key, 0)
        .unwrap();
    absent
        .put(ShardType::State, runs, key, &data(b"absent!!"))
        .unwrap();
    assert!(matches!(
        absent.commit(),
        Err(crate::storage::StorageError::StaleRead { .. })
    ));

    // The returned token must still pass the conditional-write check.
    let update = db.begin_transaction();
    update
        .expect_record_version(ShardType::State, runs, key, versions[0])
        .unwrap();
    update
        .put(ShardType::State, runs, key, &data(b"22222222"))
        .unwrap();
    update.commit().unwrap();
}

/// Compacting run 0 drops tombstones, so the live coordinator floor must move
/// with the manifest's delete floor, not only on the next reopen.
#[test]
fn run_compaction_raises_the_live_version_floor() {
    let root = test_root("run_compaction_floor");
    let collection = [0x4b; 16];
    let key = node(1);
    let other = node(2);
    let policies = run_collection_policies(collection);
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    for value in [b"first!!!", b"second!!"] {
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, key, &data(value))
            .unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
    }
    let (_, before_delete) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    let remove = db.begin_transaction();
    remove.remove(ShardType::State, collection, key).unwrap();
    remove.commit().unwrap();
    db.pool(ShardType::State).sync_all().unwrap();
    let delete_lsn = db.coordinator().committed_lsn();
    let last = db.begin_transaction();
    last.put(ShardType::State, collection, other, &data(b"other!!!"))
        .unwrap();
    last.commit().unwrap();
    db.pool(ShardType::State).sync_all().unwrap();

    db.pool(ShardType::State).compact_runs().unwrap();
    assert!(
        db.coordinator()
            .effective_floor(ShardType::State, &collection)
            >= delete_lsn,
        "the dropped delete must raise the live floor"
    );
    let stale = db.begin_transaction();
    stale
        .expect_record_version(ShardType::State, collection, key, before_delete[0])
        .unwrap();
    stale
        .put(ShardType::State, collection, key, &data(b"stale!!!"))
        .unwrap();
    assert!(matches!(
        stale.commit(),
        Err(crate::storage::StorageError::StaleRead { .. })
    ));
    let (records, _) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    assert!(records[0].is_none(), "the delete survives compaction");
    drop(db);
    let reopened =
        Database::open_with_policies(root.clone(), run_collection_policies(collection)).unwrap();
    let (records, _) = reopened
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    assert!(records[0].is_none(), "still deleted after reopen");
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

/// A scan as an id to value map. Scans promise no order, and no id twice.
fn scanned(db: &Database, collection: [u8; 16]) -> std::collections::BTreeMap<NodeId, Vec<u8>> {
    let mut live = std::collections::BTreeMap::new();
    for item in db
        .pool(ShardType::State)
        .scan_collection(&collection)
        .unwrap()
    {
        let (id, value) = item.unwrap();
        assert!(
            live.insert(id, value.bytes.to_vec()).is_none(),
            "a scan yields each id once"
        );
    }
    live
}

fn commit_run_puts(db: &Database, collection: [u8; 16], puts: &[(u8, &'static [u8])]) {
    let txn = db.begin_transaction();
    for &(id, value) in puts {
        txn.put(ShardType::State, collection, node(id), &data(value))
            .unwrap();
    }
    txn.commit().unwrap();
}

fn expected_scan(entries: &[(u8, &[u8])]) -> std::collections::BTreeMap<NodeId, Vec<u8>> {
    entries
        .iter()
        .map(|&(id, value)| (node(id), value.to_vec()))
        .collect()
}

#[test]
fn a_run_backed_scan_merges_runs_and_unflushed_writes() {
    let root = test_root("run_scan_merge");
    let collection = [0x4d; 16];
    let db =
        Database::open_with_policies(root.clone(), run_collection_policies(collection)).unwrap();
    commit_run_puts(
        &db,
        collection,
        &[(1, b"flushed!"), (2, b"old-two!"), (3, b"removed!")],
    );
    db.pool(ShardType::State).sync_all().unwrap();

    commit_run_puts(&db, collection, &[(2, b"new-two!"), (4, b"unflushd")]);
    let txn = db.begin_transaction();
    txn.remove(ShardType::State, collection, node(3)).unwrap();
    txn.commit().unwrap();

    let expected = expected_scan(&[(1, b"flushed!"), (2, b"new-two!"), (4, b"unflushd")]);
    assert_eq!(scanned(&db, collection), expected);
    db.pool(ShardType::State).sync_all().unwrap();
    assert_eq!(scanned(&db, collection), expected, "after the next flush");

    let txn = db.begin_transaction();
    txn.delete_collection(ShardType::State, collection).unwrap();
    txn.commit().unwrap();
    assert!(scanned(&db, collection).is_empty(), "a pending clear");
    commit_run_puts(&db, collection, &[(5, b"reborn!!")]);
    assert_eq!(scanned(&db, collection), expected_scan(&[(5, b"reborn!!")]));
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// Scan while the transaction `stage` builds is published but not yet applied,
/// then again once it is.
fn scan_around_a_waiting_commit(
    db: &Arc<Database>,
    collection: [u8; 16],
    stage: fn(&DatabaseTransaction<'_>, [u8; 16]),
) -> [std::collections::BTreeMap<NodeId, Vec<u8>>; 2] {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = std::sync::Mutex::new(release_rx);
    *db.materialize_pause_hook.lock() = Some(Arc::new(move || {
        entered_tx.send(()).unwrap();
        release_rx.lock().unwrap().recv().unwrap();
    }));
    let writer = Arc::clone(db);
    let handle = std::thread::spawn(move || {
        let txn = writer.begin_transaction();
        stage(&txn, collection);
        txn.commit().unwrap();
    });
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("commit must reach the materialization pause");
    let during = scanned(db, collection);
    release_tx.send(()).unwrap();
    handle.join().unwrap();
    *db.materialize_pause_hook.lock() = None;
    [during, scanned(db, collection)]
}

/// A published group that has not reached the runs is visible only through the
/// transaction overlay, so a scan must merge it with what the runs hold.
#[test]
fn a_run_backed_scan_includes_a_published_unapplied_group() {
    let root = test_root("run_scan_overlay");
    let collection = [0x4e; 16];
    let db = Arc::new(
        Database::open_with_policies(root.clone(), run_collection_policies(collection)).unwrap(),
    );
    commit_run_puts(
        &db,
        collection,
        &[(1, b"old-one!"), (2, b"removed!"), (4, b"kept!!!!")],
    );
    db.pool(ShardType::State).sync_all().unwrap();

    let [during, after] = scan_around_a_waiting_commit(&db, collection, |txn, collection| {
        txn.put(ShardType::State, collection, node(1), &data(b"new-one!"))
            .unwrap();
        txn.remove(ShardType::State, collection, node(2)).unwrap();
        txn.put(ShardType::State, collection, node(3), &data(b"three!!!"))
            .unwrap();
    });
    let expected = expected_scan(&[(1, b"new-one!"), (3, b"three!!!"), (4, b"kept!!!!")]);
    assert_eq!(during, expected, "while the group waits");
    assert_eq!(after, expected, "once applied");

    // A waiting bare collection delete hides everything the runs still hold.
    let [during, after] = scan_around_a_waiting_commit(&db, collection, |txn, collection| {
        txn.delete_collection(ShardType::State, collection).unwrap();
    });
    assert!(during.is_empty(), "while the bare delete waits");
    assert!(after.is_empty(), "once the bare delete is applied");

    // The same delete with a later put keeps only the put.
    let [during, after] = scan_around_a_waiting_commit(&db, collection, |txn, collection| {
        txn.delete_collection(ShardType::State, collection).unwrap();
        txn.put(ShardType::State, collection, node(5), &data(b"reborn!!"))
            .unwrap();
    });
    let expected = expected_scan(&[(5, b"reborn!!")]);
    assert_eq!(during, expected, "while the delete waits");
    assert_eq!(after, expected, "once the delete is applied");
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A replay cursor sits at pack coverage and the runs hold later writes, so
/// neither snapshot scan can serve a run-backed collection yet.
#[test]
fn snapshot_scans_refuse_a_run_backed_collection() {
    let root = test_root("run_scan_snapshot");
    let collection = [0x4f; 16];
    let packed = [0x50; 16];
    let db =
        Database::open_with_policies(root.clone(), run_collection_policies(collection)).unwrap();
    commit_run_puts(&db, collection, &[(1, b"in-runs!")]);
    commit_run_puts(&db, packed, &[(1, b"in-packs")]);
    let pool = db.pool(ShardType::State);
    assert!(matches!(
        pool.scan_collection_at_snapshot(&collection),
        Err(crate::storage::StorageError::Unsupported(_))
    ));
    assert!(matches!(
        pool.scan_collections_at_snapshot(&[packed, collection]),
        Err(crate::storage::StorageError::Unsupported(_))
    ));
    let (scan, _cursor, _lease) = pool.scan_collection_at_snapshot(&packed).unwrap();
    assert_eq!(scan.count(), 1, "a pack collection still scans");
    assert_eq!(scanned(&db, packed), expected_scan(&[(1, b"in-packs")]));
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A removal marker can be retired by repacks, but the collection version
/// persisted in `index.versions` must still reject an outdated write after a
/// cold reopen. This is the pack-only counterpart of
/// `a_writer_reopen_replays_up_to_a_compacted_delete_floor`.
#[test]
#[allow(clippy::too_many_lines)]
fn a_retired_removal_marker_leaves_the_persisted_version_floor() {
    let root = test_root("retired_marker_version_floor");
    let collection = [0xE1; 16];
    let removed = node(2);
    let keep = node(3);
    let removed_lsn;

    {
        let db = Database::open(root.clone()).unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, keep, &data(b"keep!!!!"))
            .unwrap();
        txn.put(ShardType::State, collection, removed, &data(b"gone!!!!"))
            .unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();

        let txn = db.begin_transaction();
        txn.remove(ShardType::State, collection, removed).unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
        let (records, versions) = db
            .begin_transaction()
            .get_with_record_versions(ShardType::State, &collection, &[removed])
            .unwrap();
        assert!(records[0].is_none());
        removed_lsn = versions[0];
        assert!(removed_lsn > 0, "the removal carries its group LSN");

        // Two passes retire the removal marker once no older live frame for
        // the key remains.
        db.pool(ShardType::State)
            .set_live_roots(&collection, vec![keep]);
        for _ in 0..2 {
            db.pool(ShardType::State)
                .repack_collection_reachable(&collection, |_, _| Vec::new())
                .unwrap();
            db.pool(ShardType::State).sync_all().unwrap();
        }
        assert_eq!(
            db.pool(ShardType::State)
                .record_last_write_lsn(&collection, &removed)
                .unwrap(),
            None,
            "the removal marker is retired"
        );
        let versions_path = db
            .layout()
            .pool_path(ShardType::State)
            .join("index.versions");
        let persisted = crate::index::versions::read_versions(&versions_path)
            .expect("the fixture persisted collection versions");
        assert!(
            persisted
                .versions
                .iter()
                .any(|(id, version)| *id == collection && *version >= removed_lsn),
            "the floor is on disk"
        );
    }

    // Drop every version source except index.versions, and the log.
    let layout = crate::layout::DatabaseLayout::open_read_only(root.clone()).unwrap();
    let pool_dir = layout.pool_path(ShardType::State);
    let checkpoint = pool_dir.join("index.checkpoint");
    if checkpoint.exists() {
        std::fs::remove_file(&checkpoint).unwrap();
    }
    assert!(!checkpoint.exists(), "the checkpoint is removed");
    for entry in std::fs::read_dir(&pool_dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if name.starts_with("index.delta") {
            std::fs::remove_file(path).unwrap();
        }
    }
    assert!(pool_dir.join("index.versions").is_file());
    assert!(std::fs::read_dir(&pool_dir).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("index.delta")
    }));
    let wal_path = layout.shared_wal_path();
    if wal_path.exists() {
        std::fs::remove_file(&wal_path).unwrap();
    }
    assert!(!wal_path.exists(), "the WAL is removed");

    let db = Database::open(root.clone()).unwrap();
    let (records, versions) = db
        .begin_transaction()
        .get_with_record_versions(ShardType::State, &collection, &[removed])
        .unwrap();
    assert!(records[0].is_none());
    assert!(
        versions[0] >= removed_lsn,
        "the restored floor covers the removal"
    );
    for stale in [0, removed_lsn.saturating_sub(1)] {
        let txn = db.begin_transaction();
        txn.expect_record_version(ShardType::State, collection, removed, stale)
            .unwrap();
        txn.put(ShardType::State, collection, removed, &data(b"stale!!!"))
            .unwrap();
        assert!(
            matches!(
                txn.commit(),
                Err(crate::storage::StorageError::StaleRead { .. })
            ),
            "token {stale} must not commit"
        );
    }
    let txn = db.begin_transaction();
    txn.expect_record_version(ShardType::State, collection, removed, versions[0])
        .unwrap();
    txn.put(ShardType::State, collection, removed, &data(b"fresh!!!"))
        .unwrap();
    txn.commit().unwrap();

    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A write made without the journal could not move the record's version, so a
/// conditional commit holding the old one would silently overwrite it.
#[test]
fn a_versioned_store_refuses_direct_writes_without_its_journal() {
    for remove_log in [false, true] {
        check_offline_open_keeps_versions(remove_log);
    }
}

fn check_offline_open_keeps_versions(remove_log: bool) {
    use crate::storage::{StorageEngine as _, StorageError};

    let root = test_root(if remove_log {
        "offline_write_refused_no_log"
    } else {
        "offline_write_refused"
    });
    let collection = [0xE7; 16];
    let key = node(2);
    let token = {
        let db = Database::open(root.clone()).unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, key, &data(b"first!!!"))
            .unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
        let (_, versions) = db
            .begin_transaction()
            .get_with_record_versions(ShardType::State, &collection, &[key])
            .unwrap();
        versions[0]
    };
    {
        let layout = crate::layout::DatabaseLayout::open_read_only(root.clone()).unwrap();
        let store = crate::PackfileStorage::open(layout.pool_path(ShardType::State)).unwrap();
        let refused = |result: Result<(), StorageError>| {
            assert!(
                matches!(result, Err(StorageError::Unsupported(_))),
                "{result:?}"
            );
        };
        refused(store.put(&collection, &key, &data(b"offline!")));
        refused(
            store
                .put_many(&collection, &[(key, data(b"offline!"))])
                .map(|_| ()),
        );
        refused(store.remove_record(&collection, &key).map(|_| ()));
        refused(store.delete_collection(&collection));
        // Maintenance that keeps the logical content is still allowed.
        store.force_index_checkpoint().unwrap();
    }
    if remove_log {
        let layout = crate::layout::DatabaseLayout::open_read_only(root.clone()).unwrap();
        std::fs::remove_file(layout.shared_wal_path()).unwrap();
    }
    let db = Database::open(root.clone()).unwrap();
    let (records, versions) = db
        .begin_transaction()
        .get_with_record_versions(ShardType::State, &collection, &[key])
        .unwrap();
    assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"first!!!");
    assert_eq!(versions[0], token);
    let stale = db.begin_transaction();
    stale
        .expect_record_version(ShardType::State, collection, key, 0)
        .unwrap();
    stale
        .put(ShardType::State, collection, key, &data(b"stale!!!"))
        .unwrap();
    assert!(matches!(
        stale.commit(),
        Err(StorageError::StaleRead { .. })
    ));
    let current = db.begin_transaction();
    current
        .expect_record_version(ShardType::State, collection, key, token)
        .unwrap();
    current
        .put(ShardType::State, collection, key, &data(b"fresh!!!"))
        .unwrap();
    current.commit().unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

/// A pool attached to the shared WAL must keep requiring it even before its
/// first checkpoint or version sidecar is written. Otherwise an offline pool
/// open can accept a write that later WAL replay silently overwrites.
#[test]
fn an_unsynced_shared_wal_commit_blocks_offline_pool_writes() {
    use crate::storage::{StorageEngine as _, StorageError};

    let root = test_root("offline_write_with_wal_only_history");
    let collection = [0xE9; 16];
    let key = node(2);
    let (pool_dir, wal_path, token) = {
        let db = Database::open(root.clone()).unwrap_or_else(|error| {
            panic!(
                "initial database open at {} failed: {error:?}",
                root.display()
            )
        });
        let pool_dir = db.layout().pool_path(ShardType::State);
        let wal_path = db.layout().shared_wal_path();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, key, &data(b"first!!!"))
            .unwrap();
        txn.commit().unwrap();
        let (_, versions) = db
            .begin_transaction()
            .get_with_record_versions(ShardType::State, &collection, &[key])
            .unwrap();
        assert!(wal_path.exists());
        assert!(!pool_dir.join("index.versions").exists());
        assert!(!pool_dir.join("index.checkpoint").exists());
        (pool_dir, wal_path, versions[0])
    };

    let offline = crate::PackfileStorage::open(pool_dir.clone()).unwrap();
    assert!(pool_dir.join("journal.required").exists());
    assert!(matches!(
        offline.put(&collection, &key, &data(b"offline!")),
        Err(StorageError::Unsupported(_))
    ));
    // This pool has no saved version baseline yet, so an offline checkpoint
    // must not replace the missing baseline while committed history exists
    // only in the shared WAL.
    let forced = offline.force_index_checkpoint();
    assert!(
        matches!(forced, Err(StorageError::Unsupported(_))),
        "an offline checkpoint must be refused: {forced:?}"
    );
    drop(offline);

    let db = Database::open(root.clone()).unwrap_or_else(|error| {
        panic!(
            "database reopen at {} failed (WAL exists: {}, pool files: {:?}): {error:?}",
            root.display(),
            wal_path.exists(),
            std::fs::read_dir(&pool_dir).map(|entries| entries
                .flatten()
                .map(|entry| entry.file_name())
                .collect::<Vec<_>>())
        )
    });
    let (records, versions) = db
        .begin_transaction()
        .get_with_record_versions(ShardType::State, &collection, &[key])
        .unwrap();
    assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"first!!!");
    assert_eq!(
        versions[0], token,
        "the reopen restores the committed token"
    );
    let stale = db.begin_transaction();
    stale
        .expect_record_version(ShardType::State, collection, key, 0)
        .unwrap();
    stale
        .put(ShardType::State, collection, key, &data(b"stale!!!"))
        .unwrap();
    assert!(matches!(
        stale.commit(),
        Err(StorageError::StaleRead { .. })
    ));
    drop(db);
    assert!(wal_path.exists());
    let _ = std::fs::remove_dir_all(&root);
}

/// A direct pool write publishes to the shared WAL without a
/// `DatabaseTransaction`, so it must mark the pool the same way.
#[test]
fn an_unsynced_autocommit_write_blocks_offline_pool_writes() {
    use crate::storage::{StorageEngine as _, StorageError};

    let root = test_root("offline_write_after_autocommit");
    let collection = [0xEA; 16];
    let key = node(2);
    let (pool_dir, token) = {
        let db = Database::open(root.clone()).unwrap();
        let pool = db.pool(ShardType::State);
        pool.put(&collection, &key, &data(b"first!!!")).unwrap();
        let (_, versions) = pool.get_with_record_versions(&collection, &[key]).unwrap();
        (db.layout().pool_path(ShardType::State), versions[0])
    };
    assert!(pool_dir.join("journal.required").exists());

    let offline = crate::PackfileStorage::open(pool_dir).unwrap();
    let refused = offline.put(&collection, &key, &data(b"offline!"));
    assert!(
        matches!(refused, Err(StorageError::Unsupported(_))),
        "{refused:?}"
    );
    drop(offline);

    let db = Database::open(root.clone()).unwrap();
    let (records, versions) = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key])
        .unwrap();
    assert_eq!(records[0].as_ref().unwrap().bytes.as_ref(), b"first!!!");
    assert_eq!(versions[0], token);
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn derived_run_collection_dual_writes_without_a_collection_index() {
    use crate::storage::StorageError;

    let root = test_root("derived_run_dual_write_lifecycle");
    let collection = [0xD1; 16];
    let k1 = node(1);
    let k2 = node(2);
    let k3 = node(3);
    let policies = run_collection_policies(collection);
    let old_token;
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let pool = db.pool(ShardType::State);
        assert!(!pool.has_collection_index_for_test(&collection));

        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, k1, &data(b"first001"))
            .unwrap();
        txn.commit().unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, k1, &data(b"update01"))
            .unwrap();
        txn.put(ShardType::State, collection, k2, &data(b"second02"))
            .unwrap();
        txn.commit().unwrap();
        let (_, versions) = pool.get_with_record_versions(&collection, &[k1]).unwrap();
        old_token = versions[0];

        let txn = db.begin_transaction();
        txn.remove(ShardType::State, collection, k1).unwrap();
        txn.commit().unwrap();
        let stale = db.begin_transaction();
        stale
            .put(ShardType::State, collection, k1, &data(b"stale001"))
            .unwrap();
        stale
            .expect_record_version(ShardType::State, collection, k1, old_token)
            .unwrap();
        assert!(matches!(
            stale.commit(),
            Err(StorageError::StaleRead { .. })
        ));

        let txn = db.begin_transaction();
        txn.delete_collection(ShardType::State, collection).unwrap();
        txn.commit().unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, k2, &data(b"newgen02"))
            .unwrap();
        txn.put(ShardType::State, collection, k3, &data(b"newgen03"))
            .unwrap();
        txn.commit().unwrap();
        pool.set_live_roots(&collection, vec![k2, k3]);
        pool.sync_all().unwrap();
        pool.repack_collection_reachable(&collection, |_id, _value| Vec::new())
            .unwrap();
        pool.repack_collection_reachable(&collection, |_id, _value| Vec::new())
            .unwrap();
        pool.sync_all().unwrap();
        assert!(!pool.has_collection_index_for_test(&collection));
        assert!(pool.get(&collection, &k1).unwrap().is_none());
        assert_eq!(
            pool.get(&collection, &k2).unwrap().unwrap().bytes.as_ref(),
            b"newgen02"
        );
        assert_eq!(
            pool.get(&collection, &k3).unwrap().unwrap().bytes.as_ref(),
            b"newgen03"
        );
    }
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let pool = db.pool(ShardType::State);
        assert!(!pool.has_collection_index_for_test(&collection));
        assert!(pool.get(&collection, &k1).unwrap().is_none());
        assert_eq!(
            pool.get(&collection, &k2).unwrap().unwrap().bytes.as_ref(),
            b"newgen02"
        );
        let stale = db.begin_transaction();
        stale
            .put(ShardType::State, collection, k1, &data(b"stale001"))
            .unwrap();
        stale
            .expect_record_version(ShardType::State, collection, k1, old_token)
            .unwrap();
        assert!(matches!(
            stale.commit(),
            Err(StorageError::StaleRead { .. })
        ));
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn derived_run_value_width_is_rejected_before_wal_publication() {
    let root = test_root("derived_run_width_before_wal");
    let collection = [0xD2; 16];
    let policies = run_collection_policies(collection);
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        for value in [b"1234567".as_slice(), b"123456789".as_slice()] {
            let txn = db.begin_transaction();
            let error = txn
                .put(
                    ShardType::State,
                    collection,
                    node(1),
                    &NodeData::new(bytes::Bytes::copy_from_slice(value)),
                )
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            txn.commit().unwrap();
        }
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, node(1), &data(b"valid008"))
            .unwrap();
        txn.commit().unwrap();
    }
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    assert_eq!(
        db.pool(ShardType::State)
            .get(&collection, &node(1))
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"valid008"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn degraded_derived_run_blocks_reads_but_packs_accept_writes_and_rebuild() {
    use crate::storage::StorageError;

    let root = test_root("derived_run_degraded_rebuild");
    let collection = [0xD3; 16];
    let policies = run_collection_policies(collection);
    let config = || RuntimeConfig {
        reclaim_trigger_bytes: Some(1),
        ..RuntimeConfig::default()
    };
    let key = node(3);
    {
        let db = Database::open_with_policies_and_config(root.clone(), policies, config()).unwrap();
        let pool = db.pool(ShardType::State);
        let binding = pool.run_binding(&collection).unwrap();
        binding.mark_degraded(&StorageError::Internal("injected failure".into()));
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, key, &data(b"packonly"))
            .unwrap();
        txn.commit().unwrap();
        assert!(pool.get(&collection, &key).is_err());
        assert!(pool.get_many(&collection, &[key]).is_err());
        assert!(pool.scan_collection(&collection).is_err());
        assert!(pool.get_with_record_versions(&collection, &[key]).is_err());
        assert!(pool.try_collection_exists(&collection).is_err());
        assert!(!pool.collection_exists(&collection));
        let txn = db.begin_transaction();
        assert!(txn
            .expect_record_version(ShardType::State, collection, key, 0)
            .is_err());
        pool.sync_all().unwrap();
        assert!(
            db.coordinator().reclaimed_history_through(ShardType::State) > 0,
            "a degraded binding must stop pinning the log so reclaim can pass it"
        );
    }
    let db = Database::open_with_policies_and_config(root.clone(), policies, config()).unwrap();
    assert!(
        db.pool(ShardType::State).run_coverage_limit().unwrap() > 0,
        "reopen must rebuild the run from packs instead of replaying a reclaimed log"
    );
    assert_eq!(
        db.pool(ShardType::State)
            .get(&collection, &key)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"packonly"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn derived_run_rebuilds_missing_damaged_and_lagging_manifests() {
    use crate::storage::StorageError;

    for recovery in ["missing", "damaged", "lagging"] {
        let root = test_root(&format!("derived_run_rebuild_{recovery}"));
        let collection = [0xD4; 16];
        let policies = run_collection_policies(collection);
        let k1 = node(4);
        let k2 = node(5);
        let (pool_dir, run_dir, old_token) = {
            let db = Database::open_with_policies(root.clone(), policies).unwrap();
            let pool = db.pool(ShardType::State);
            let txn = db.begin_transaction();
            txn.put(ShardType::State, collection, k1, &data(b"first004"))
                .unwrap();
            txn.commit().unwrap();
            pool.sync_all().unwrap();
            let (_, versions) = pool.get_with_record_versions(&collection, &[k1]).unwrap();
            let pool_dir = db.layout().pool_path(ShardType::State);
            let run_dir = pool_dir
                .join("runs")
                .join(format!("{:032x}", u128::from_be_bytes(collection)));
            (pool_dir, run_dir, versions[0])
        };
        let old_dir = root.join("old-run-store");
        if recovery == "lagging" {
            std::fs::rename(&run_dir, &old_dir).unwrap();
        }
        {
            let db = Database::open_with_policies(root.clone(), policies).unwrap();
            let txn = db.begin_transaction();
            txn.remove(ShardType::State, collection, k1).unwrap();
            txn.put(ShardType::State, collection, k2, &data(b"second05"))
                .unwrap();
            txn.commit().unwrap();
            db.pool(ShardType::State).sync_all().unwrap();
        }
        match recovery {
            "missing" => std::fs::remove_dir_all(&run_dir).unwrap(),
            "damaged" => {
                let manifest = std::fs::read_dir(&run_dir)
                    .unwrap()
                    .map(Result::unwrap)
                    .map(|entry| entry.path())
                    .find(|path| {
                        path.file_name()
                            .is_some_and(|name| name.to_string_lossy().starts_with("manifest-"))
                    })
                    .unwrap();
                std::fs::write(manifest, b"damaged manifest").unwrap();
            }
            "lagging" => {
                std::fs::remove_dir_all(&run_dir).unwrap();
                std::fs::rename(old_dir, &run_dir).unwrap();
                let old_run =
                    crate::index::run_store::RunStore::open(&run_dir, collection, 8).unwrap();
                assert!(
                    PackfileStorage::read_journal_lsn(&pool_dir) > old_run.coverage_lsn(),
                    "the restored manifest must lag beyond the reclaimed WAL floor"
                );
                std::fs::remove_file(root.join("wal.bin")).unwrap();
            }
            _ => unreachable!(),
        }

        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let pool = db.pool(ShardType::State);
        assert!(!pool.has_collection_index_for_test(&collection));
        assert!(pool.get(&collection, &k1).unwrap().is_none());
        assert_eq!(
            pool.get(&collection, &k2).unwrap().unwrap().bytes.as_ref(),
            b"second05"
        );
        let stale = db.begin_transaction();
        stale
            .put(ShardType::State, collection, k1, &data(b"stale004"))
            .unwrap();
        stale
            .expect_record_version(ShardType::State, collection, k1, old_token)
            .unwrap();
        assert!(matches!(
            stale.commit(),
            Err(StorageError::StaleRead { .. })
        ));
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&pool_dir);
    }
}

fn run_dir_for(db_root: &std::path::Path, collection: [u8; 16]) -> std::path::PathBuf {
    crate::packfile::storage::runs::run_collection_dir(
        &crate::layout::DatabaseLayout::open(db_root.to_path_buf())
            .unwrap()
            .pool_path(ShardType::State),
        collection,
    )
}

fn newest_run_manifest(dir: &std::path::Path) -> std::path::PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("manifest-"))
        })
        .max()
        .expect("a run manifest")
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

#[test]
fn lagging_derived_run_catches_up_from_retained_wal_without_rebuild() {
    let root = test_root("derived_run_retained_wal_catchup");
    let collection = [0xD6; 16];
    let sibling = [0xD7; 16];
    let k1 = node(1);
    let k2 = node(2);
    let sibling_key = node(3);
    let policies = run_collection_policies(collection);
    let run_dir = run_dir_for(&root, collection);
    let original_manifest;
    let original_run_file;
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, k1, &data(b"first006"))
            .unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
        original_manifest = newest_run_manifest(&run_dir);
        original_run_file = std::fs::read_dir(&run_dir)
            .unwrap()
            .map(Result::unwrap)
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|extension| extension == "run"))
            .unwrap();

        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, k2, &data(b"second06"))
            .unwrap();
        txn.put(ShardType::State, sibling, sibling_key, &data(b"sibling!"))
            .unwrap();
        txn.commit().unwrap();
        db.coordinator().sync().unwrap();
        // Advance the pack checkpoint without flushing the run manifest.
        db.pool(ShardType::State).force_index_checkpoint().unwrap();
        assert_eq!(newest_run_manifest(&run_dir), original_manifest);
        let old_run = crate::index::run_store::RunStore::open(&run_dir, collection, 8).unwrap();
        assert!(
            PackfileStorage::read_journal_lsn(&db.layout().pool_path(ShardType::State))
                > old_run.coverage_lsn(),
            "the checkpoint should advance packs beyond the run manifest"
        );
    }

    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    let pool = db.pool(ShardType::State);
    assert!(
        original_run_file.exists(),
        "WAL catch-up keeps the old run; a cold rebuild replaces it"
    );
    assert_eq!(
        pool.get(&collection, &k2).unwrap().unwrap().bytes.as_ref(),
        b"second06"
    );
    assert_eq!(
        pool.get(&sibling, &sibling_key)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"sibling!"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn startup_rebuilds_a_run_if_retained_wal_replay_degrades_it() {
    let root = test_root("derived_run_startup_replay_failure");
    let collection = [0xD8; 16];
    let key1 = node(1);
    let key2 = node(2);
    let policies = run_collection_policies(collection);
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, key1, &data(b"first008"))
            .unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
    }
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, key2, &data(b"second08"))
            .unwrap();
        txn.commit().unwrap();
    }

    crate::packfile::storage::runs::fail_next_run_apply_for_test(collection);
    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    assert!(
        !crate::packfile::storage::runs::run_apply_failure_pending_for_test(),
        "startup replay must exercise the injected run failure"
    );
    let pool = db.pool(ShardType::State);
    assert!(pool
        .run_binding(&collection)
        .is_some_and(|binding| !binding.is_degraded()));
    assert_eq!(
        pool.get(&collection, &key1)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"first008"
    );
    assert_eq!(
        pool.get(&collection, &key2)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"second08"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reopen_rebuilds_a_derived_run_after_missing_or_corrupt_state() {
    let collection = [0xD4; 16];
    let key1 = node(1);
    let key2 = node(2);
    let policies = run_collection_policies(collection);

    for case in ["missing", "corrupt"] {
        let root = test_root(&format!("derived_rebuild_{case}"));
        {
            let db = Database::open_with_policies(root.clone(), policies).unwrap();
            let txn = db.begin_transaction();
            txn.put(ShardType::State, collection, key1, &data(b"first001"))
                .unwrap();
            txn.put(ShardType::State, collection, key2, &data(b"second02"))
                .unwrap();
            txn.commit().unwrap();
            let txn = db.begin_transaction();
            txn.remove(ShardType::State, collection, key1).unwrap();
            txn.commit().unwrap();
            db.pool(ShardType::State).sync_all().unwrap();
        }
        let dir = run_dir_for(&root, collection);
        match case {
            "missing" => std::fs::remove_dir_all(&dir).unwrap(),
            "corrupt" => {
                let manifest = newest_run_manifest(&dir);
                let mut bytes = std::fs::read(&manifest).unwrap();
                let last = bytes.len() - 1;
                bytes[last] ^= 0xFF;
                std::fs::write(&manifest, bytes).unwrap();
            }
            _ => unreachable!(),
        }
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        assert!(db
            .pool(ShardType::State)
            .get(&collection, &key1)
            .unwrap()
            .is_none());
        assert_eq!(
            db.pool(ShardType::State)
                .get(&collection, &key2)
                .unwrap()
                .unwrap()
                .bytes
                .as_ref(),
            b"second02"
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn reopen_rebuilds_an_older_derived_run_from_newer_packs() {
    let root = test_root("derived_rebuild_lagging");
    let collection = [0xD5; 16];
    let key1 = node(1);
    let key2 = node(2);
    let key3 = node(3);
    let policies = run_collection_policies(collection);
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, key1, &data(b"first001"))
            .unwrap();
        txn.put(ShardType::State, collection, key2, &data(b"second02"))
            .unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
    }
    let dir = run_dir_for(&root, collection);
    let backup = root.join("older-run-backup");
    copy_tree(&dir, &backup);
    {
        let db = Database::open_with_policies(root.clone(), policies).unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, collection, key3, &data(b"third003"))
            .unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
    }
    // Restore the older, readable manifest: it lags the packs by one record.
    std::fs::remove_dir_all(&dir).unwrap();
    copy_tree(&backup, &dir);
    std::fs::remove_dir_all(&backup).unwrap();
    std::fs::remove_file(root.join("wal.bin")).unwrap();

    let db = Database::open_with_policies(root.clone(), policies).unwrap();
    let pool = db.pool(ShardType::State);
    assert_eq!(
        pool.get(&collection, &key1)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"first001"
    );
    assert_eq!(
        pool.get(&collection, &key2)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"second02"
    );
    assert_eq!(
        pool.get(&collection, &key3)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"third003"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reopen_refuses_to_replace_authoritative_runs_without_pack_backing() {
    use crate::index::sorted_run::{RunOp, RunRecord};

    let root = test_root("authoritative_no_pack_backing");
    let collection = [0xD6; 16];
    {
        let db = Database::open(root.clone()).unwrap();
        let txn = db.begin_transaction();
        txn.put(ShardType::State, [0xD7; 16], node(9), &data(b"packdata"))
            .unwrap();
        txn.commit().unwrap();
        db.pool(ShardType::State).sync_all().unwrap();
    }
    let dir = run_dir_for(&root, collection);
    {
        let mut run = crate::index::run_store::test_util::create_legacy_authoritative_for_test(
            &dir, collection, 8,
        )
        .unwrap();
        run.apply_rebuild(
            node(1),
            RunRecord {
                lsn: 1,
                op: RunOp::Put(b"onlycopy".to_vec()),
            },
        )
        .unwrap();
        run.flush(1).unwrap();
    }
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("manifest-"))
        {
            std::fs::remove_file(path).unwrap();
        }
    }
    let before: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    let error = Database::open_with_policies(root.clone(), run_collection_policies(collection))
        .err()
        .expect("a non-empty pool without pack.backing must fail closed");
    assert!(
        error.to_string().contains("pack.backing"),
        "the refusal names the missing proof: {error}"
    );
    let after: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        after, before,
        "a failed open leaves the only copy untouched"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Install a one-shot pause on the next commit's return from publication.
/// Returns the release sender and the entered receiver.
fn install_post_publish_pause(
    db: &Database,
) -> (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>) {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = std::sync::Mutex::new(release_rx);
    let pause_once = Arc::new(AtomicBool::new(true));
    *db.post_publish_hook.lock() = Some(Arc::new(move || {
        if pause_once.swap(false, Ordering::AcqRel) {
            entered_tx.send(()).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
        }
    }));
    (release_tx, entered_rx)
}

/// Pause a lower-LSN collection delete and let a later put try to overtake it.
/// Returns the put's record version.
fn race_delete_put_after_publication(
    db: &Arc<Database>,
    collection: [u8; 16],
    key: NodeId,
    winning_lsn: u64,
) -> u64 {
    use std::sync::mpsc;

    // A lower-LSN collection delete must not physically follow and hide a
    // later put. This uses the same post-publication pause to force the race.
    let (delete_release_tx, delete_entered_rx) = install_post_publish_pause(db);
    let delete_db = Arc::clone(db);
    let delete_handle = std::thread::spawn(move || {
        let txn = delete_db.begin_transaction();
        txn.delete_collection(ShardType::State, collection).unwrap();
        txn.commit().unwrap();
    });
    delete_entered_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the delete must publish before it pauses");
    let put_db = Arc::clone(db);
    let (put_started_tx, put_started_rx) = mpsc::channel();
    let (put_done_tx, put_done_rx) = mpsc::channel();
    let put_handle = std::thread::spawn(move || {
        let txn = put_db.begin_transaction();
        txn.put(ShardType::State, collection, node(2), &data(b"post_del"))
            .unwrap();
        put_started_tx.send(()).unwrap();
        put_done_tx.send(txn.commit()).unwrap();
    });
    put_started_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the later put must be staged");
    let put_finished_early = put_done_rx
        .recv_timeout(std::time::Duration::from_millis(200))
        .is_ok();
    delete_release_tx.send(()).unwrap();
    delete_handle.join().unwrap();
    if !put_finished_early {
        put_done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the later put must finish after the delete")
            .unwrap();
    }
    put_handle.join().unwrap();
    *db.post_publish_hook.lock() = None;
    assert!(
        !put_finished_early,
        "a later put must not publish while an earlier delete is paused"
    );

    let pool = db.pool(ShardType::State);
    assert!(pool.get(&collection, &key).unwrap().is_none());
    assert_eq!(
        pool.get(&collection, &node(2))
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"post_del"
    );
    let later_lsn = pool
        .get_with_record_versions(&collection, &[node(2)])
        .unwrap()
        .1[0];
    assert!(later_lsn > winning_lsn);
    pool.sync_all().unwrap();
    later_lsn
}

/// Journal order, not materialization arrival, must decide the live value.
#[test]
fn a_later_commit_cannot_apply_before_an_earlier_published_one() {
    use std::sync::mpsc;

    let root = test_root("commit_apply_order");
    let collection = [0x55; 16];
    let key = node(1);
    let policies = run_collection_policies(collection);
    let db = Arc::new(Database::open_with_policies(root.clone(), policies).unwrap());
    let (release_tx, entered_rx) = install_post_publish_pause(&db);

    let first = Arc::clone(&db);
    let first_handle = std::thread::spawn(move || {
        let txn = first.begin_transaction();
        txn.put(ShardType::State, collection, key, &data(b"first!!!"))
            .unwrap();
        txn.commit().unwrap();
    });
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the first commit must reach the ordering pause");

    // The first group is published and registered but not yet applied. A later
    // commit must not be allowed to apply before it.
    let second = Arc::clone(&db);
    let (second_started_tx, second_started_rx) = mpsc::channel();
    let (second_done_tx, second_done_rx) = mpsc::channel();
    let second_handle = std::thread::spawn(move || {
        let txn = second.begin_transaction();
        txn.put(ShardType::State, collection, key, &data(b"second!!"))
            .unwrap();
        second_started_tx.send(()).unwrap();
        second_done_tx.send(txn.commit()).unwrap();
    });
    second_started_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the second commit must start");
    let second_finished_early = second_done_rx
        .recv_timeout(std::time::Duration::from_millis(200))
        .is_ok();
    release_tx.send(()).unwrap();
    first_handle.join().unwrap();
    if !second_finished_early {
        second_done_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the later commit must finish after the first is released")
            .unwrap();
    }
    second_handle.join().unwrap();
    *db.post_publish_hook.lock() = None;
    assert!(
        !second_finished_early,
        "a later journal group must not materialize ahead of the earlier group"
    );
    let live = db
        .pool(ShardType::State)
        .get(&collection, &key)
        .unwrap()
        .unwrap();
    assert_eq!(
        live.bytes.as_ref(),
        b"second!!",
        "the later journal entry must be the live value"
    );
    let winning_lsn = db
        .pool(ShardType::State)
        .get_with_record_versions(&collection, &[key])
        .unwrap()
        .1[0];

    // Persist and rebuild now, before the collection-delete case can hide a
    // wrong winner from the first two writes.
    db.pool(ShardType::State).sync_all().unwrap();
    let first_run_dir = run_dir_for(&root, collection);
    drop(db);
    std::fs::remove_dir_all(&first_run_dir).unwrap();
    let db = Arc::new(Database::open_with_policies(root.clone(), policies).unwrap());
    assert_eq!(
        db.pool(ShardType::State)
            .get(&collection, &key)
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"second!!",
        "the pack rebuild must preserve the higher-LSN overwrite"
    );

    let later_lsn = race_delete_put_after_publication(&db, collection, key, winning_lsn);
    assert!(later_lsn > winning_lsn);

    let run_dir = run_dir_for(&root, collection);
    drop(db);
    // Force the next open to rebuild its derived run from authoritative packs.
    std::fs::remove_dir_all(&run_dir).unwrap();
    let reopened = Database::open_with_policies(root.clone(), policies).unwrap();
    let reopened_pool = reopened.pool(ShardType::State);
    assert!(reopened_pool.get(&collection, &key).unwrap().is_none());
    assert_eq!(
        reopened_pool
            .get(&collection, &node(2))
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"post_del"
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_new_commit_recovers_an_earlier_failed_group_before_publishing() {
    use crate::storage::StorageError;
    use std::sync::atomic::{AtomicBool, Ordering};

    let root = test_root("failed_commit_apply_order");
    let collection = [0x56; 16];
    let key = node(1);
    let policies = run_collection_policies(collection);
    let db = Arc::new(Database::open_with_policies(root.clone(), policies).unwrap());
    let fail_apply = Arc::new(AtomicBool::new(true));
    let hook_flag = Arc::clone(&fail_apply);
    *db.materialize_failure_hook.lock() = Some(Arc::new(move || hook_flag.load(Ordering::Acquire)));

    let first = Arc::clone(&db);
    let first = std::thread::spawn(move || {
        let txn = first.begin_transaction();
        txn.put(ShardType::State, collection, key, &data(b"first!!!"))
            .unwrap();
        txn.commit()
    });
    assert!(matches!(
        first.join().unwrap(),
        Err(StorageError::Internal(_))
    ));
    assert!(
        db.coordinator().unmaterialized_floor() < u64::MAX,
        "the failed publication must remain queued and hold the materialization floor"
    );

    let after_first = db.coordinator().published_lsn();
    let txn = db.begin_transaction();
    txn.put(ShardType::State, collection, key, &data(b"second!!"))
        .unwrap();
    let blocked = txn.commit();
    assert!(
        blocked.is_err(),
        "a later commit must fail before publishing while an older group cannot apply"
    );
    assert_eq!(
        db.coordinator().published_lsn(),
        after_first,
        "the blocked commit must not allocate a new journal group"
    );

    fail_apply.store(false, Ordering::Release);
    txn.commit().unwrap();
    *db.materialize_failure_hook.lock() = None;
    assert_eq!(
        db.coordinator().unmaterialized_floor(),
        u64::MAX,
        "the successful retry must leave no group pending, including the earlier one"
    );
    db.pool(ShardType::State).sync_all().unwrap();
    let live = db
        .pool(ShardType::State)
        .get(&collection, &key)
        .unwrap()
        .unwrap();
    assert_eq!(live.bytes.as_ref(), b"second!!");

    let run_dir = run_dir_for(&root, collection);
    drop(db);
    std::fs::remove_dir_all(&run_dir).unwrap();
    let reopened = Database::open_with_policies(root.clone(), policies).unwrap();
    let rebuilt = reopened
        .pool(ShardType::State)
        .get(&collection, &key)
        .unwrap()
        .unwrap();
    assert_eq!(
        rebuilt.bytes.as_ref(),
        b"second!!",
        "recovery must apply the older queued group before the newer commit"
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

/// Retrying a published transaction must report that recovery owns it, not
/// return the raw apply error as if the stage could be re-staged.
#[test]
fn a_retried_commit_reports_that_it_is_already_published() {
    use crate::storage::StorageError;
    use std::sync::atomic::{AtomicBool, Ordering};

    let root = test_root("retried_published_commit");
    let collection = [0x57; 16];
    let policies = run_collection_policies(collection);
    let db = Arc::new(Database::open_with_policies(root.clone(), policies).unwrap());
    let fail_apply = Arc::new(AtomicBool::new(true));
    let hook_flag = Arc::clone(&fail_apply);
    *db.materialize_failure_hook.lock() = Some(Arc::new(move || hook_flag.load(Ordering::Acquire)));

    let txn = db.begin_transaction();
    txn.put(ShardType::State, collection, node(1), &data(b"retry!!!"))
        .unwrap();
    assert!(matches!(txn.commit(), Err(StorageError::Internal(_))));

    match txn.commit() {
        Err(StorageError::Internal(message)) => assert!(
            message.contains("published but not yet materialized"),
            "{message}"
        ),
        other => panic!("expected a published-apply error, got {other:?}"),
    }

    fail_apply.store(false, Ordering::Release);
    txn.commit().unwrap();
    *db.materialize_failure_hook.lock() = None;
    assert_eq!(
        db.coordinator().unmaterialized_floor(),
        u64::MAX,
        "the retry must drain its own published group"
    );
    db.pool(ShardType::State).sync_all().unwrap();
    drop(db);

    let reopened = Database::open_with_policies(root.clone(), policies).unwrap();
    assert_eq!(
        reopened
            .pool(ShardType::State)
            .get(&collection, &node(1))
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"retry!!!"
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&root);
}

/// A stage that has not published must not borrow the published wording just
/// because a *different*, earlier stage failed during the recovery drain.
#[test]
fn an_unpublished_retry_reports_that_nothing_was_written() {
    use crate::storage::StorageError;
    use std::sync::atomic::{AtomicBool, Ordering};

    let root = test_root("retried_unpublished_commit");
    let collection = [0x58; 16];
    let policies = run_collection_policies(collection);
    let db = Arc::new(Database::open_with_policies(root.clone(), policies).unwrap());
    let fail_apply = Arc::new(AtomicBool::new(true));
    let hook_flag = Arc::clone(&fail_apply);
    *db.materialize_failure_hook.lock() = Some(Arc::new(move || hook_flag.load(Ordering::Acquire)));

    // The first stage publishes, then fails to materialize, and stays queued.
    let published = db.begin_transaction();
    published
        .put(ShardType::State, collection, node(1), &data(b"publish!"))
        .unwrap();
    assert!(matches!(published.commit(), Err(StorageError::Internal(_))));

    // The second stage never publishes: its commit retries the drain, which
    // fails again on the first stage.
    let unpublished = db.begin_transaction();
    unpublished
        .put(ShardType::State, collection, node(2), &data(b"discard!"))
        .unwrap();
    match unpublished.commit() {
        Err(StorageError::Internal(message)) => {
            assert!(
                message.contains("transaction was not published; no changes were written"),
                "{message}"
            );
            assert!(!message.contains("do not rewrite it"), "{message}");
        }
        other => panic!("expected an unpublished-stage error, got {other:?}"),
    }

    fail_apply.store(false, Ordering::Release);
    db.recover_pending_transactions().unwrap();
    *db.materialize_failure_hook.lock() = None;
    let pool = db.pool(ShardType::State);
    assert_eq!(
        pool.get(&collection, &node(1))
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"publish!"
    );
    assert!(
        pool.get(&collection, &node(2)).unwrap().is_none(),
        "recovery of the published stage must not publish the second stage"
    );

    // The second stage is still active and nothing of it was written, so a
    // retry is free to publish it once the older failure is gone.
    unpublished.commit().unwrap();
    assert_eq!(
        db.pool(ShardType::State)
            .get(&collection, &node(2))
            .unwrap()
            .unwrap()
            .bytes
            .as_ref(),
        b"discard!"
    );
    pool.sync_all().unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(&root);
}
