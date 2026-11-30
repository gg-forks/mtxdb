use super::{
    changes_since_full_scans, set_changes_since_before_read_hook,
    set_changes_since_force_untrusted, BackgroundFailure, BackgroundState, GroupCommitConfig,
    Journal, JournalCoordinator, Mutation, SegmentPosition, MAX_RECLAIM_TRIGGER_LEN,
};
use super::{TxnStage, TxnStageState};
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

static REPLAY_TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct ReplayTestDir(PathBuf);

impl ReplayTestDir {
    fn new(label: &str) -> Self {
        loop {
            let id = REPLAY_TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = crate::test_scratch::root().join(format!(
                "mtxdb_replay_{label}_{}_{}",
                std::process::id(),
                id
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create replay test directory: {error}"),
            }
        }
    }

    fn journal_path(&self) -> PathBuf {
        self.0.join("journal.wal")
    }
}

impl Drop for ReplayTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_path(label: &str) -> std::path::PathBuf {
    crate::test_scratch::root().join(format!(
        "mtxdb_journal_{label}_{}_{}",
        std::process::id(),
        std::thread::current()
            .name()
            .unwrap_or("test")
            .replace(':', "_")
    ))
}

#[test]
fn read_only_scan_treats_missing_and_short_segments_as_empty() {
    let missing = temp_path("read_only_missing");
    let _ = fs::remove_file(&missing);
    let scan = Journal::scan_read_only(&missing).unwrap();
    assert_eq!(scan.groups.len(), 0);
    assert_eq!(scan.valid_len, 0);
    assert!(!scan.truncated_tail);
    assert!(
        !missing.exists(),
        "read-only scan must not create a segment"
    );

    let short = temp_path("read_only_short");
    fs::write(&short, b"MTXWAL").unwrap();
    let before = fs::read(&short).unwrap();
    let scan = Journal::scan_read_only(&short).unwrap();
    assert_eq!(scan.groups.len(), 0);
    assert_eq!(scan.valid_len, 0);
    assert!(!scan.truncated_tail);
    assert_eq!(
        fs::read(&short).unwrap(),
        before,
        "scan must not repair bytes"
    );
    fs::remove_file(short).unwrap();
}

fn put(collection: u8, node: u8, payload: &[u8]) -> Mutation {
    Mutation::Put {
        collection_id: [collection; 16],
        node_id: [node; 16],
        payload: payload.to_vec(),
    }
}

#[test]
fn shared_segment_round_trips_pool_tags() {
    use crate::layout::ShardType;
    let path = temp_path("shared_pool_tags");
    let _ = fs::remove_file(&path);

    let (mut journal, scan) = Journal::open_shared(&path).unwrap();
    assert_eq!(scan.groups.len(), 0);
    let tagged = [
        (ShardType::State, put(1, 1, b"state")),
        (ShardType::EventDag, put(2, 2, b"event")),
        (ShardType::ServerInfo, put(3, 3, b"edges")),
    ];
    journal
        .append_group_tagged_with_sequence(&tagged, None)
        .unwrap();
    journal.make_durable().unwrap();

    let scan = Journal::scan_read_only(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    let pools: Vec<_> = scan.groups[0]
        .entries
        .iter()
        .map(|entry| entry.pool)
        .collect();
    assert_eq!(
        pools,
        vec![ShardType::State, ShardType::EventDag, ShardType::ServerInfo,]
    );

    // Recovery must preserve the tags so each frame can be routed.
    let (_journal, scan) = Journal::open_shared(&path).unwrap();
    assert_eq!(scan.groups[0].entries[1].pool, ShardType::EventDag);
    fs::remove_file(path).unwrap();
}

#[test]
fn shared_segment_refuses_a_seed_ahead_of_its_existing_lsn_range() {
    let path = temp_path("shared_seed_ahead");
    let _ = fs::remove_file(&path);

    let (mut journal, scan) = Journal::open_shared_with_base(&path, 5).unwrap();
    assert!(scan.created);
    journal
        .append_group_tagged_with_sequence(
            &[(crate::layout::ShardType::State, put(1, 1, b"first"))],
            None,
        )
        .unwrap();
    drop(journal);
    let before = fs::read(&path).unwrap();

    let error = Journal::open_shared_with_base(&path, 10)
        .err()
        .expect("an existing journal must not jump over missing LSNs");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(fs::read(&path).unwrap(), before);

    fs::remove_file(path).unwrap();
}

#[test]
fn single_pool_helper_writes_a_tagged_frame() {
    let path = temp_path("shared_untagged");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open_shared(&path).unwrap();
    journal.append_group(&[put(1, 1, b"x")]).unwrap();
    journal.make_durable().unwrap();
    drop(journal);

    let (_, scan) = Journal::open_shared(&path).unwrap();
    assert_eq!(
        scan.groups[0].entries[0].pool,
        crate::layout::ShardType::State
    );
    fs::remove_file(path).unwrap();
}

#[test]
fn shared_committed_watermark_is_per_pool() {
    use crate::layout::ShardType;
    let path = temp_path("shared_pool_watermark");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);

    // Group one: state only. Only state's watermark may advance past zero.
    let state_receipt = coordinator
        .publish_group_tagged(ShardType::State, &[put(1, 1, b"state")])
        .unwrap();
    coordinator.transaction_materialized(state_receipt.first_lsn);
    coordinator.sync().unwrap();
    let state_only = coordinator.committed_lsn();
    assert_eq!(
        coordinator.committed_lsn_for_pool(ShardType::State),
        state_only,
        "the state frame's group advances state's watermark"
    );
    assert_eq!(
        coordinator.committed_lsn_for_pool(ShardType::EventDag),
        0,
        "another pool's group must not advance event-DAG's watermark"
    );
    assert_eq!(coordinator.committed_lsn_for_pool(ShardType::ServerInfo), 0);

    // Group two: event-DAG only. State's watermark must stay put.
    let event_receipt = coordinator
        .publish_group_tagged(ShardType::EventDag, &[put(2, 2, b"event")])
        .unwrap();
    coordinator.transaction_materialized(event_receipt.first_lsn);
    coordinator.sync().unwrap();
    assert_eq!(
        coordinator.committed_lsn_for_pool(ShardType::State),
        state_only
    );
    assert!(coordinator.committed_lsn_for_pool(ShardType::EventDag) > state_only);

    // A group carrying both pools advances both to the group's own end, once
    // its writes are in the packs. Until then a transaction group holds the
    // watermarks below its first frame: the packs do not have it yet.
    let receipt = coordinator
        .publish_tagged_groups(&[
            (ShardType::State, &[put(3, 3, b"s2")]),
            (ShardType::EventDag, &[put(4, 4, b"e2")]),
        ])
        .unwrap();
    coordinator.sync().unwrap();
    assert!(coordinator.committed_lsn_for_pool(ShardType::State) < receipt.first_lsn);
    assert!(coordinator.committed_lsn_for_pool(ShardType::EventDag) < receipt.first_lsn);
    coordinator.transaction_materialized(receipt.first_lsn);
    let shared = coordinator.committed_lsn();
    assert_eq!(coordinator.committed_lsn_for_pool(ShardType::State), shared);
    assert_eq!(
        coordinator.committed_lsn_for_pool(ShardType::EventDag),
        shared
    );
    fs::remove_file(path).unwrap();
}

#[test]
fn shared_reclaim_waits_for_a_staged_pools_frame() {
    use crate::layout::ShardType;
    let path = temp_path("shared_staged_required");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);

    // A transaction stages an event-DAG frame without going through
    // `publish`; it must still block reclaim until event-DAG checkpoints.
    let receipt = coordinator
        .publish_group_tagged(ShardType::EventDag, &[put(2, 2, b"event")])
        .unwrap();
    coordinator.transaction_materialized(receipt.first_lsn);
    let receipt = coordinator
        .publish_group_tagged(ShardType::State, &[put(1, 1, b"state")])
        .unwrap();
    coordinator.transaction_materialized(receipt.first_lsn);
    coordinator.sync().unwrap();
    let committed = coordinator.committed_lsn();
    assert!(coordinator.committed_lsn_for_pool(ShardType::EventDag) > 0);

    // State checkpoints, event-DAG does not: the staged frame's group must
    // survive, because event-DAG has no durable coverage for it yet.
    coordinator.report_pool_coverage(ShardType::State, committed);
    assert!(
        coordinator.reclaim_shared().unwrap().is_none(),
        "a staged pool without coverage must block reclaim"
    );

    // Once every pool reports, the prefix can go.
    coordinator.report_pool_coverage(ShardType::EventDag, committed);
    assert!(coordinator.reclaim_shared().unwrap().is_some());
    fs::remove_file(path).unwrap();
}

#[test]
fn shared_reclaim_does_not_wait_for_an_idle_pool() {
    use crate::layout::ShardType;
    let path = temp_path("shared_idle_pool_reclaim");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);

    // State contributes only the first group, then goes idle.
    let state_receipt = coordinator
        .publish_group_tagged(ShardType::State, &[put(1, 1, b"state")])
        .unwrap();
    coordinator.transaction_materialized(state_receipt.first_lsn);
    coordinator.sync().unwrap();
    let state_lsn = coordinator.committed_lsn_for_pool(ShardType::State);

    // Event-DAG writes several later groups that never carry a state frame.
    let mut event_lsn = 0;
    for id in 0..4u8 {
        let receipt = coordinator
            .publish_group_tagged(ShardType::EventDag, &[put(2, id, b"event")])
            .unwrap();
        coordinator.transaction_materialized(receipt.first_lsn);
        coordinator.sync().unwrap();
        event_lsn = coordinator.committed_lsn_for_pool(ShardType::EventDag);
    }
    assert!(event_lsn > state_lsn);

    // State covers only its own group. Reclaim must advance through that
    // group and stop at the first uncovered event-DAG group — not refuse to
    // advance at all because some pool is behind.
    coordinator.report_pool_coverage(ShardType::State, state_lsn);
    assert!(coordinator.reclaim_shared().unwrap().is_some());
    let scan = Journal::scan_read_only(&path).unwrap();
    assert_eq!(scan.groups.len(), 4, "uncovered event groups must survive");
    assert_eq!(
        scan.base_lsn,
        state_lsn + 1,
        "the covered state group is reclaimed independently"
    );

    // Once event-DAG covers its frames, the idle state pool must not pin
    // the later groups its frames never reached.
    coordinator.report_pool_coverage(ShardType::EventDag, event_lsn);
    assert!(coordinator.reclaim_shared().unwrap().is_some());
    let scan = Journal::scan_read_only(&path).unwrap();
    assert!(
        scan.groups.is_empty(),
        "an idle pool must not block later groups it never contributed to"
    );
    assert_eq!(scan.base_lsn, event_lsn + 1);
    fs::remove_file(path).unwrap();
}

#[test]
fn all_openers_accept_the_v1_tagged_format() {
    use crate::layout::ShardType;
    let path = temp_path("perpool_tagged");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    let tagged = [(ShardType::State, put(1, 1, b"x"))];
    journal
        .append_group_tagged_with_sequence(&tagged, None)
        .unwrap();
    fs::remove_file(path).unwrap();
}

#[test]
fn open_modes_share_the_v1_format() {
    let path = temp_path("version_mismatch");
    let _ = fs::remove_file(&path);
    Journal::open(&path).unwrap();
    Journal::open_shared(&path).unwrap();
    fs::remove_file(&path).unwrap();

    Journal::open_shared(&path).unwrap();
    Journal::open(&path).unwrap();
    fs::remove_file(path).unwrap();
}

#[test]
fn coordinator_publishes_tagged_frames() {
    use crate::layout::ShardType;
    let path = temp_path("coordinator_tagged");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    coordinator
        .publish_tagged_groups(&[
            (ShardType::State, &[put(1, 1, b"a")]),
            (ShardType::ServerInfo, &[put(3, 3, b"c")]),
        ])
        .unwrap();
    coordinator.sync().unwrap();

    let scan = Journal::scan_read_only(&path).unwrap();
    let pools: Vec<_> = scan.groups[0]
        .entries
        .iter()
        .map(|entry| entry.pool)
        .collect();
    assert_eq!(pools, vec![ShardType::State, ShardType::ServerInfo]);
    fs::remove_file(path).unwrap();
}

/// After a reclaim and reopen the WAL no longer says a record was ever written
/// or deleted. An absent record must then resolve to the checkpoint baseline,
/// not `0`, so a pre-delete "absent at 0" expectation is rejected.
#[test]
fn absent_record_resolves_to_checkpoint_baseline_after_reopen() {
    use crate::layout::ShardType;
    let path = temp_path("absent_record_baseline");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    let collection = [1_u8; 16];
    let record = [2_u8; 16];

    assert_eq!(
        coordinator.effective_record_version(ShardType::State, &collection, &record),
        0,
        "a never-written collection reads 0"
    );

    coordinator.restore_collection_versions(ShardType::State, &[(collection, 9)]);
    assert_eq!(
        coordinator.effective_record_version(ShardType::State, &collection, &record),
        9,
        "the reclaimed history leaves the checkpoint baseline"
    );
    assert_eq!(
        coordinator.effective_record_version(ShardType::State, &[3_u8; 16], &record),
        0,
        "other collections are unaffected"
    );
    // The baseline is fixed at open: later writes to the collection must not
    // move an absent record's token.
    coordinator.restore_collection_versions(ShardType::State, &[(collection, 4)]);
    assert_eq!(
        coordinator.effective_record_version(ShardType::State, &collection, &record),
        9
    );
    fs::remove_file(path).unwrap();
}

#[test]
fn transaction_stage_publishes_all_pools_as_one_shared_group() {
    use crate::layout::ShardType;

    let path = temp_path("txn_stage_shared_group");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    let stage = TxnStage::new();
    stage
        .stage_put(ShardType::State, [1; 16], [1; 16], b"state".to_vec())
        .unwrap();
    stage
        .stage_put(ShardType::EventDag, [2; 16], [2; 16], b"event".to_vec())
        .unwrap();
    stage
        .stage_put(ShardType::ServerInfo, [3; 16], [3; 16], b"edge".to_vec())
        .unwrap();

    stage
        .publish(ShardType::ALL.map(|_| Some(&coordinator)))
        .unwrap();
    stage
        .publish(ShardType::ALL.map(|_| Some(&coordinator)))
        .unwrap();

    let scan = Journal::scan_read_only(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(scan.groups[0].entries.len(), 3);
    assert_eq!(
        scan.groups[0]
            .entries
            .iter()
            .map(|entry| entry.pool)
            .collect::<Vec<_>>(),
        vec![ShardType::EventDag, ShardType::State, ShardType::ServerInfo]
    );
    assert_eq!(stage.state(), TxnStageState::JournalPublished);
    fs::remove_file(path).unwrap();
}

#[test]
fn transaction_stage_publishes_after_autocommit_groups_in_lsn_order() {
    use crate::layout::ShardType;

    let path = temp_path("txn_stage_after_autocommit");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    let autocommit = coordinator
        .publish_group_tagged(ShardType::State, &[put(9, 9, b"autocommit")])
        .unwrap();
    assert_eq!((autocommit.first_lsn, autocommit.last_lsn), (1, 1));

    let stage = TxnStage::new();
    stage
        .stage_put(
            ShardType::EventDag,
            [2; 16],
            [2; 16],
            b"transaction".to_vec(),
        )
        .unwrap();
    stage
        .publish(ShardType::ALL.map(|_| Some(&coordinator)))
        .unwrap();

    // The autocommit write keeps its own complete group ahead of the
    // transaction's group; the transaction never absorbs it.
    let scan = Journal::scan_read_only(&path).unwrap();
    assert_eq!(scan.groups.len(), 2);
    assert_eq!(scan.groups[0].entries.len(), 1);
    assert_eq!(scan.groups[0].entries[0].pool, ShardType::State);
    assert_eq!(scan.groups[1].entries.len(), 1);
    assert_eq!(scan.groups[1].entries[0].pool, ShardType::EventDag);
    assert_eq!(coordinator.visible_lsn(), 2);
    fs::remove_file(path).unwrap();
}

#[test]
fn append_group_is_visible_before_make_durable() {
    let path = temp_path("append_visible");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    let receipt = journal.append_group(&[put(1, 1, b"pending")]).unwrap();
    assert_eq!((receipt.first_lsn, receipt.last_lsn), (1, 1));

    // The complete group, trailer included, is readable by a read-only
    // scanner before any fsync: this is the committed-but-unflushed state
    // the read overlay observes.
    let scan = Journal::scan_read_only(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(scan.groups[0].last_lsn, 1);
    assert!(!scan.truncated_tail);

    // `make_durable` is idempotent and must not duplicate the group.
    journal.make_durable().unwrap();
    journal.make_durable().unwrap();
    let scan = Journal::scan_read_only(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);

    drop(journal);
    fs::remove_file(path).unwrap();
}

#[test]
fn commit_group_appends_then_syncs() {
    let path = temp_path("commit_appends_then_syncs");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    let receipt = journal.commit_group(&[put(1, 1, b"durable")]).unwrap();
    assert_eq!(receipt.last_lsn, 1);
    // The wrapper left the group complete and readable.
    let scan = Journal::scan_read_only(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    // A later explicit make_durable is a harmless no-op.
    journal.make_durable().unwrap();
    assert_eq!(Journal::scan_read_only(&path).unwrap().groups.len(), 1);
    drop(journal);
    fs::remove_file(path).unwrap();
}

#[test]
fn coordinator_visible_lsn_matches_committed_after_sync() {
    let path = temp_path("coordinator_visible");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    assert_eq!(coordinator.visible_lsn(), 0);
    let lsn = coordinator
        .publish_group(&[put(1, 1, b"first")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    coordinator.sync().unwrap();
    assert_eq!(coordinator.visible_lsn(), lsn);
    assert_eq!(coordinator.committed_lsn(), lsn);
    drop(coordinator);
    fs::remove_file(path).unwrap();
}

#[test]
fn published_groups_are_visible_not_durable_until_one_fsync_covers_them() {
    use crate::layout::ShardType;
    let path = temp_path("published_groups_one_fsync");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);

    let first = coordinator
        .publish_group_tagged(ShardType::State, &[put(1, 1, b"state")])
        .unwrap();
    let second = coordinator
        .publish_group_tagged(ShardType::EventDag, &[put(2, 2, b"event")])
        .unwrap();
    assert_eq!((first.last_lsn, second.last_lsn), (1, 2));
    // Complete and visible to a read-only overlay, but not yet durable.
    assert_eq!(coordinator.visible_lsn(), 2);
    assert_eq!(coordinator.committed_lsn(), 0);

    // One sync makes both groups durable and promotes each pool.
    coordinator.sync_through(2).unwrap();
    coordinator.transaction_materialized(first.first_lsn);
    coordinator.transaction_materialized(second.first_lsn);
    assert_eq!(coordinator.committed_lsn(), 2);
    assert_eq!(coordinator.committed_lsn_for_pool(ShardType::State), 1);
    assert_eq!(coordinator.committed_lsn_for_pool(ShardType::EventDag), 2);
    assert_eq!(coordinator.durability_stats().commits, 1);
    drop(coordinator);
    fs::remove_file(path).unwrap();
}

#[test]
fn empty_group_publication_is_rejected() {
    let path = temp_path("publish_group_empty");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);

    let error = coordinator.publish_group(&[]).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    {
        use crate::layout::ShardType;
        let error = coordinator
            .publish_group_tagged(ShardType::State, &[])
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
    assert_eq!(coordinator.visible_lsn(), 0);
    fs::remove_file(path).unwrap();
}

#[test]
fn committed_groups_round_trip_with_contiguous_lsns() {
    let path = temp_path("round_trip");
    let _ = fs::remove_file(&path);
    let (mut journal, initial) = Journal::open(&path).unwrap();
    assert_eq!(initial.groups.len(), 0);
    let committed = journal
        .commit_group(&[
            Mutation::Put {
                collection_id: [1; 16],
                node_id: [2; 16],
                payload: b"alpha".to_vec(),
            },
            Mutation::DeleteCollection {
                collection_id: [3; 16],
            },
        ])
        .unwrap();
    assert_eq!((committed.first_lsn, committed.last_lsn), (1, 2));
    drop(journal);

    let (reopened, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(scan.groups[0].sequence, 1);
    assert_eq!(scan.groups[0].first_lsn, committed.first_lsn);
    assert_eq!(scan.groups[0].last_lsn, committed.last_lsn);
    let entries = &scan.groups[0].entries;
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].lsn, 1);
    assert_eq!(
        entries[0].mutation,
        Mutation::Put {
            collection_id: [1; 16],
            node_id: [2; 16],
            payload: b"alpha".to_vec(),
        }
    );
    assert_eq!(entries[1].lsn, 2);
    assert_eq!(
        entries[1].mutation,
        Mutation::DeleteCollection {
            collection_id: [3; 16]
        }
    );
    // The recovered byte ranges must let a reader re-read each frame from
    // the segment: the first frame starts right after the file + group
    // headers, and lengths are fixed + payload + CRC.
    let group_payload_start = super::FILE_HEADER_LEN + super::GROUP_HEADER_LEN;
    assert_eq!(entries[0].offset, group_payload_start as u64);
    assert_eq!(
        entries[0].frame_len,
        (super::FRAME_FIXED_LEN + 5 + super::FRAME_TRAILER_LEN) as u64
    );
    assert_eq!(
        entries[1].offset,
        entries[0].offset.saturating_add(entries[0].frame_len)
    );
    drop(reopened);
    fs::remove_file(path).unwrap();
}

#[test]
fn incomplete_final_group_is_truncated_on_open() {
    let path = temp_path("torn_tail");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    journal
        .commit_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [2; 16],
            payload: b"complete".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let good_len = fs::metadata(&path).unwrap().len();
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"MWG1\x30\0")
        .unwrap();
    let (reopened, scan) = Journal::open(&path).unwrap();
    assert!(scan.truncated_tail);
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(fs::metadata(&path).unwrap().len(), good_len);
    drop(reopened);
    fs::remove_file(path).unwrap();
}

#[test]
fn read_only_scan_keeps_complete_groups_and_leaves_torn_tail_untouched() {
    let path = temp_path("read_only_torn_tail");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    journal.commit_group(&[put(1, 2, b"complete")]).unwrap();
    drop(journal);

    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"MWG1\x30\0")
        .unwrap();
    let before = fs::read(&path).unwrap();
    let scan = Journal::scan_read_only(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert!(scan.truncated_tail);
    assert_eq!(fs::read(&path).unwrap(), before, "scan must not truncate");
    fs::remove_file(path).unwrap();
}

#[test]
fn committed_group_corruption_fails_open() {
    let path = temp_path("corrupt");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    journal
        .commit_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [2; 16],
            payload: b"committed".to_vec(),
        }])
        .unwrap();
    drop(journal);

    let mut bytes = fs::read(&path).unwrap();
    let payload_byte = super::FILE_HEADER_LEN
        .saturating_add(super::GROUP_HEADER_LEN)
        .saturating_add(super::FRAME_FIXED_LEN);
    bytes[payload_byte] ^= 0x80;
    fs::write(&path, bytes).unwrap();
    assert!(Journal::open(&path).is_err());
    fs::remove_file(path).unwrap();
}

/// A partial header is a crash mid-creation, not corruption: no group can
/// exist without a synced header, so open resets the segment and it
/// remains usable.
#[test]
fn partial_file_header_is_reset_on_open() {
    let path = temp_path("partial_header");
    let _ = fs::remove_file(&path);
    fs::write(&path, b"MTX").unwrap();

    let (mut journal, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 0);
    assert!(!scan.truncated_tail);
    let committed = journal
        .commit_group(&[Mutation::Put {
            collection_id: [4; 16],
            node_id: [5; 16],
            payload: b"after-reset".to_vec(),
        }])
        .unwrap();
    assert_eq!(committed.sequence, 1);
    assert_eq!(committed.first_lsn, 1);
    drop(journal);

    let (_reopened, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(scan.groups[0].entries.len(), 1);
    fs::remove_file(path).unwrap();
}

/// Reopen after a torn tail, truncate it, and confirm numbering continues
/// from the last committed group rather than restarting.
#[test]
fn recovery_after_torn_tail_continues_numbering() {
    let path = temp_path("continue");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    journal
        .commit_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [1; 16],
            payload: b"one".to_vec(),
        }])
        .unwrap();
    drop(journal);

    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"MWG1\x30\0\x30\0")
        .unwrap();

    let (mut journal, scan) = Journal::open(&path).unwrap();
    assert!(scan.truncated_tail);
    assert_eq!(scan.groups.len(), 1);
    let committed = journal
        .commit_group(&[
            Mutation::Put {
                collection_id: [2; 16],
                node_id: [2; 16],
                payload: b"two".to_vec(),
            },
            Mutation::DeleteCollection {
                collection_id: [3; 16],
            },
        ])
        .unwrap();
    assert_eq!(committed.sequence, 2);
    assert_eq!(committed.first_lsn, 2);
    assert_eq!(committed.last_lsn, 3);
    drop(journal);

    let (_reopened, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 2);
    assert_eq!(scan.groups[0].last_lsn, 1);
    assert_eq!(scan.groups[1].first_lsn, 2);
    assert_eq!(scan.groups[1].last_lsn, 3);
    fs::remove_file(path).unwrap();
}

#[test]
fn sync_commits_through_the_newest_visible_lsn() {
    let path = temp_path("coordinator_boundary");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);

    let first_lsn = coordinator
        .publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [1; 16],
            payload: b"first".to_vec(),
        }])
        .unwrap()
        .last_lsn;
    let first_target = coordinator.capture_sync_target();
    assert_eq!(first_target, first_lsn);

    let second_lsn = coordinator
        .publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [2; 16],
            payload: b"second".to_vec(),
        }])
        .unwrap()
        .last_lsn;
    assert_eq!(second_lsn, first_lsn.saturating_add(1));

    // A sync commits through the newest visible LSN, not just the
    // caller's target: one fsync covers everything already appended, and
    // later callers find their target already durable.
    let first_commit = coordinator.sync_through(first_target).unwrap().unwrap();
    assert_eq!(first_commit.first_lsn, first_lsn);
    assert_eq!(first_commit.last_lsn, second_lsn);
    assert_eq!(coordinator.committed_lsn(), second_lsn);
    assert!(coordinator.sync_through(first_target).unwrap().is_none());
    assert!(coordinator.sync().unwrap().is_none());

    drop(coordinator);
    let (_journal, recovered) = Journal::open(&path).unwrap();
    assert_eq!(recovered.groups.len(), 2);
    assert_eq!(recovered.groups[0].last_lsn, first_target);
    assert_eq!(recovered.groups[1].first_lsn, second_lsn);
    fs::remove_file(path).unwrap();
}

/// Park the next sync between its handle clone and its fsync, with the
/// journal lock released. Returns a receiver that fires once a sync is
/// parked and a sender that releases it.
fn park_next_fsync(
    coordinator: &JournalCoordinator,
) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (parked_tx, parked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let parked_tx = std::sync::Mutex::new(parked_tx);
    let release_rx = std::sync::Mutex::new(release_rx);
    *coordinator.fsync_hook.lock() = Some(Arc::new(move || {
        parked_tx.lock().unwrap().send(()).ok();
        release_rx.lock().unwrap().recv().ok();
        Ok(())
    }));
    (parked_rx, release_tx)
}

/// The regression this change exists for: a publisher must not stall
/// behind an fsync in flight. The sync is parked mid-fsync and a publish
/// must still complete; that later group is then correctly left for the
/// next sync because it was appended after the range was captured.
#[test]
fn publish_makes_progress_while_an_fsync_is_in_flight() {
    let coordinator = open_arc("publish_during_fsync");
    let first = coordinator
        .publish_group(&[put(1, 1, b"first")])
        .unwrap()
        .last_lsn;
    let (parked, release) = park_next_fsync(&coordinator);

    let syncer = {
        let coordinator = coordinator.clone();
        std::thread::spawn(move || coordinator.sync().unwrap().unwrap())
    };
    parked
        .recv_timeout(Duration::from_secs(5))
        .expect("the sync must reach its fsync");

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let publisher = {
        let coordinator = coordinator.clone();
        std::thread::spawn(move || {
            let receipt = coordinator.publish_group(&[put(1, 2, b"second")]).unwrap();
            done_tx.send(receipt.last_lsn).unwrap();
        })
    };
    let second = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("a publish must not block behind an in-flight fsync");
    assert_eq!(second, first + 1);
    assert_eq!(coordinator.visible_lsn(), second);
    assert_eq!(coordinator.committed_lsn(), 0, "the fsync is still parked");

    release.send(()).unwrap();
    let parked_receipt = syncer.join().unwrap();
    publisher.join().unwrap();
    assert_eq!(
        (parked_receipt.first_lsn, parked_receipt.last_lsn),
        (first, first),
        "the parked sync's receipt covers only the range it captured"
    );
    assert_eq!(
        coordinator.committed_lsn(),
        first,
        "the group published during the fsync is visible but not committed"
    );

    *coordinator.fsync_hook.lock() = None;
    let later = coordinator.sync().unwrap().unwrap();
    assert_eq!((later.first_lsn, later.last_lsn), (second, second));
    assert_eq!(coordinator.committed_lsn(), second);
    fs::remove_file(coordinator.path()).unwrap();
}

/// An fsync error must never be reported as durable, and must poison the
/// journal so no later publish or sync can succeed on top of it: the
/// kernel may have dropped the dirty pages, so a retry could falsely pass.
/// The error is injected through the fsync hook, which stands in for
/// `sync_all` failing; it exercises the production poison path, not the
/// kernel's behavior.
#[test]
fn an_injected_fsync_error_poisons_and_is_never_reported_durable() {
    let coordinator = open_arc("failed_fsync_poison");
    coordinator.publish_group(&[put(1, 1, b"first")]).unwrap();
    *coordinator.fsync_hook.lock() = Some(Arc::new(|| Err(std::io::Error::other("injected"))));

    assert!(coordinator.sync().is_err());
    assert_eq!(
        coordinator.committed_lsn(),
        0,
        "a failed fsync is not marked durable"
    );
    assert!(
        coordinator.publish_group(&[put(1, 2, b"second")]).is_err(),
        "publication must be rejected after a failed fsync"
    );

    // Even with the fault gone, the poison persists: no retry may report
    // the earlier data durable.
    *coordinator.fsync_hook.lock() = None;
    assert!(coordinator.sync().is_err());
    assert_eq!(coordinator.committed_lsn(), 0);
    fs::remove_file(coordinator.path()).unwrap();
}

/// Torn-tail recovery on hand-built truncated images. It writes two
/// groups, cuts a copy at the boundary before the second group (and again
/// inside it, as a torn write), and checks that recovery keeps exactly the
/// earlier prefix and continues numbering from it. It says nothing about
/// what an actual crash would leave on disk after an in-flight fsync.
#[test]
fn recovery_discards_a_clean_or_torn_tail_group() {
    let coordinator = open_arc("torn_tail_recovery");
    let path = coordinator.path().clone();
    let first = coordinator.publish_group(&[put(1, 1, b"first")]).unwrap();
    let second = coordinator.publish_group(&[put(1, 2, b"second")]).unwrap();
    coordinator.sync().unwrap();
    drop(coordinator);

    let prefix_len = super::FILE_HEADER_LEN as u64 + first.bytes_written;
    let full_len = prefix_len + second.bytes_written;
    assert_eq!(fs::metadata(&path).unwrap().len(), full_len);
    for cut in [prefix_len, prefix_len + second.bytes_written / 2] {
        let copy = temp_path("torn_tail_recovery_copy");
        fs::copy(&path, &copy).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&copy)
            .unwrap()
            .set_len(cut)
            .unwrap();
        let (journal, scan) = Journal::open(&copy).unwrap();
        assert_eq!(scan.groups.len(), 1, "only the intact prefix is recovered");
        assert_eq!(scan.groups[0].last_lsn, first.last_lsn);
        let recovered = JournalCoordinator::new(journal, &scan);
        let next = recovered.publish_group(&[put(1, 3, b"third")]).unwrap();
        assert_eq!(next.first_lsn, first.last_lsn + 1, "numbering continues");
        drop(recovered);
        fs::remove_file(copy).unwrap();
    }
    fs::remove_file(path).unwrap();
}

/// A crash can persist a later page while an earlier one never reached the
/// disk, leaving a hole with intact groups after it. That is
/// indistinguishable from bit rot in acknowledged data, so the journal
/// fails closed: the read-only scan and recovery both refuse the segment
/// with `InvalidData` and neither repairs it, instead of silently dropping
/// the later groups. A hole with nothing valid after it is an ordinary torn
/// tail and is covered elsewhere. The image is built by zeroing the middle
/// group of a finished file; it says nothing about which pages a real crash
/// would leave behind.
#[test]
fn a_hole_before_a_later_intact_group_fails_closed() {
    let coordinator = open_arc("hole_before_later_group");
    let path = coordinator.path().clone();
    let first = coordinator.publish_group(&[put(1, 1, b"first")]).unwrap();
    let middle = coordinator.publish_group(&[put(1, 2, b"middle")]).unwrap();
    coordinator.publish_group(&[put(1, 3, b"last")]).unwrap();
    coordinator.sync().unwrap();
    drop(coordinator);

    let hole_start = super::FILE_HEADER_LEN as u64 + first.bytes_written;
    let hole_len = usize::try_from(middle.bytes_written).unwrap();
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(hole_start)).unwrap();
        file.write_all(&vec![0; hole_len]).unwrap();
    }
    let before = fs::read(&path).unwrap();

    let scan_error = Journal::scan_read_only(&path).unwrap_err();
    assert_eq!(scan_error.kind(), std::io::ErrorKind::InvalidData);
    let open_error = Journal::open(&path)
        .err()
        .expect("recovery must refuse a hole");
    assert_eq!(open_error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(
        fs::read(&path).unwrap(),
        before,
        "neither the scan nor a failed recovery may modify the segment"
    );
    fs::remove_file(path).unwrap();
}

/// A scan reports the last bytes of the groups it consumed, never reaching
/// into the file header, whether it read the whole segment or only a tail.
#[test]
fn a_scan_reports_the_bytes_it_consumed() {
    let path = temp_path("consumed_tail");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    journal.append_group(&[put(1, 1, b"small")]).unwrap();
    let bytes = fs::read(&path).unwrap();

    let scan = Journal::scan_read_only(&path).unwrap();
    assert!(bytes.len() < super::FILE_HEADER_LEN + super::CONSUMED_TAIL_LEN);
    assert_eq!(
        scan.consumed_tail,
        &bytes[super::FILE_HEADER_LEN..],
        "a short segment reports everything after the header"
    );
    assert_eq!(
        scan.consumed_tail.len(),
        super::consumed_tail_len(scan.valid_len)
    );

    for node in 2..12u8 {
        journal.append_group(&[put(1, node, &[node; 300])]).unwrap();
    }
    let bytes = fs::read(&path).unwrap();
    let full = Journal::scan_read_only(&path).unwrap();
    let valid = usize::try_from(full.valid_len).unwrap();
    assert_eq!(
        full.consumed_tail,
        &bytes[valid - super::CONSUMED_TAIL_LEN..valid]
    );

    // An incremental scan reports only what it consumed from its start, so
    // the window is the last `CONSUMED_TAIL_LEN` bytes of `start..valid`,
    // or all of it when that range is shorter. The ten 300-byte groups
    // above give a range longer than the window.
    let start = scan.valid_len;
    let tail = Journal::scan_read_only_from(&path, start, scan.groups[0].last_lsn + 1).unwrap();
    let start = usize::try_from(start).unwrap();
    let expected_start = valid.saturating_sub(super::CONSUMED_TAIL_LEN).max(start);
    assert_eq!(
        tail.consumed_tail,
        &bytes[expected_start..valid],
        "incremental scans report the exact consumed suffix"
    );

    // A small incremental scan consumes fewer bytes than the window, so it
    // reports exactly those bytes and nothing from before its start.
    let before_small = full.valid_len;
    journal.append_group(&[put(1, 99, b"tiny")]).unwrap();
    let bytes = fs::read(&path).unwrap();
    let small = Journal::scan_read_only_from(
        &path,
        before_small,
        full.groups.last().unwrap().last_lsn + 1,
    )
    .unwrap();
    let from = usize::try_from(before_small).unwrap();
    let end = usize::try_from(small.valid_len).unwrap();
    assert!(end - from < super::CONSUMED_TAIL_LEN);
    assert_eq!(
        small.consumed_tail,
        &bytes[from..end],
        "a scan shorter than the window reports exactly the bytes it consumed"
    );
    fs::remove_file(path).unwrap();
}

/// Zero `len` bytes of the file at `start`, standing in for a page that
/// never reached the disk.
fn punch_hole(path: &Path, start: u64, len: u64) {
    use std::io::{Seek, SeekFrom, Write};
    let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.seek(SeekFrom::Start(start)).unwrap();
    file.write_all(&vec![0; usize::try_from(len).unwrap()])
        .unwrap();
}

/// The embedded mark a shared segment currently claims.
fn durable_mark(path: &Path) -> u64 {
    let bytes = fs::read(path).unwrap();
    let (_base_sequence, _base_lsn) = super::validate_file_header(&bytes).unwrap();
    super::read_durable_len_from_header(&bytes, u64::try_from(bytes.len()).unwrap())
}

fn open_shared_arc(label: &str) -> Arc<JournalCoordinator> {
    let path = temp_path(label);
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    Arc::new(JournalCoordinator::new(journal, &scan))
}

#[test]
fn configured_reclaim_trigger_stays_below_the_live_emergency_boundary() {
    let coordinator = open_shared_arc("configured_reclaim_trigger_boundary");

    coordinator
        .configure_reclaim_trigger_len(MAX_RECLAIM_TRIGGER_LEN)
        .unwrap();
    assert_eq!(coordinator.reclaim_trigger_len(), MAX_RECLAIM_TRIGGER_LEN);

    let over = MAX_RECLAIM_TRIGGER_LEN.saturating_add(1);
    let error = coordinator.configure_reclaim_trigger_len(over).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        coordinator.reclaim_trigger_len(),
        MAX_RECLAIM_TRIGGER_LEN,
        "a rejected value must not change the trigger"
    );

    // A shrunk cap lowers the boundary even for a value below the
    // compile-time ceiling.
    coordinator.set_segment_cap(1024);
    let shrunk_max = super::max_reclaim_trigger_for_cap(1024);
    coordinator
        .configure_reclaim_trigger_len(shrunk_max)
        .unwrap();
    assert_eq!(coordinator.reclaim_trigger_len(), shrunk_max);
    assert!(coordinator
        .configure_reclaim_trigger_len(shrunk_max.saturating_add(1))
        .is_err());
    assert!(
        coordinator
            .configure_reclaim_trigger_len(MAX_RECLAIM_TRIGGER_LEN)
            .is_err(),
        "the compile-time ceiling must not override a shrunk live cap"
    );
}

fn publish(coordinator: &JournalCoordinator, node: u8, payload: &[u8]) -> super::CommitReceipt {
    coordinator
        .publish_group_tagged(crate::layout::ShardType::State, &[put(1, node, payload)])
        .unwrap()
}

/// The embedded mark advances only after the data fsync succeeds.
#[test]
fn a_sync_records_the_embedded_durable_mark_after_its_fsync() {
    let coordinator = open_shared_arc("embedded_mark_after_sync");
    let path = coordinator.path();
    assert_eq!(durable_mark(&path), 0);
    let first = publish(&coordinator, 1, b"first");
    assert_eq!(durable_mark(&path), 0);
    coordinator.sync().unwrap();
    assert_eq!(
        durable_mark(&path),
        super::FILE_HEADER_LEN as u64 + first.bytes_written
    );
    fs::remove_file(path).unwrap();
}

#[test]
fn a_failed_fsync_does_not_advance_the_embedded_mark() {
    let coordinator = open_shared_arc("embedded_mark_failed_fsync");
    let path = coordinator.path();
    publish(&coordinator, 1, b"first");
    coordinator.sync().unwrap();
    let mark = durable_mark(&path);
    publish(&coordinator, 2, b"second");
    *coordinator.fsync_hook.lock() = Some(Arc::new(|| Err(std::io::Error::other("injected"))));
    assert!(coordinator.sync().is_err());
    assert_eq!(durable_mark(&path), mark);
    fs::remove_file(path).unwrap();
}

#[test]
fn a_hole_above_the_embedded_mark_is_truncated() {
    let coordinator = open_shared_arc("embedded_hole_above_mark");
    let path = coordinator.path();
    let first = publish(&coordinator, 1, b"first");
    coordinator.sync().unwrap();
    let middle = publish(&coordinator, 2, b"middle");
    publish(&coordinator, 3, b"last");
    drop(coordinator);
    let hole_start = super::FILE_HEADER_LEN as u64 + first.bytes_written;
    punch_hole(&path, hole_start, middle.bytes_written);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(fs::metadata(&path).unwrap().len(), hole_start);
    drop(journal);
    fs::remove_file(path).unwrap();
}

#[test]
fn a_hole_below_the_embedded_mark_still_fails_closed() {
    let coordinator = open_shared_arc("embedded_hole_below_mark");
    let path = coordinator.path();
    let first = publish(&coordinator, 1, b"first");
    let middle = publish(&coordinator, 2, b"middle");
    publish(&coordinator, 3, b"last");
    coordinator.sync().unwrap();
    drop(coordinator);
    punch_hole(
        &path,
        super::FILE_HEADER_LEN as u64 + first.bytes_written,
        middle.bytes_written,
    );
    let error = Journal::open_shared(&path).err().expect("must refuse");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    fs::remove_file(path).unwrap();
}

#[test]
fn recovery_marks_groups_it_keeps() {
    let path = temp_path("embedded_recovery_mark");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open_shared(&path).unwrap();
    journal
        .append_group_for_current_mode(
            &[(crate::layout::ShardType::State, put(1, 1, b"cached"))],
            None,
        )
        .unwrap();
    drop(journal);
    assert_eq!(durable_mark(&path), 0);
    let (_journal, scan) = Journal::open_shared(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert!(durable_mark(&path) > super::FILE_HEADER_LEN as u64);
    fs::remove_file(path).unwrap();
}

/// A torn newest slot leaves the previous valid slot usable. The immutable
/// base header is separate: corrupting it still fails header validation
/// rather than being interpreted as a durability-mark failure.
#[test]
fn a_torn_newest_mark_falls_back_without_trusting_the_tail() {
    let coordinator = open_shared_arc("embedded_mark_slots");
    let path = coordinator.path();
    let first = publish(&coordinator, 1, b"first");
    coordinator.sync().unwrap();
    let second = publish(&coordinator, 2, b"second");
    coordinator.sync().unwrap();
    drop(coordinator);

    let mut bytes = fs::read(&path).unwrap();
    // Generation two occupies slot zero; damage its CRC/data while the
    // generation-one slot remains intact.
    bytes[super::MARK_SLOT_OFFSETS[0]] ^= 0x80;
    fs::write(&path, &bytes).unwrap();
    punch_hole(
        &path,
        super::FILE_HEADER_LEN as u64 + first.bytes_written,
        second.bytes_written,
    );
    let (_journal, scan) = Journal::open_shared(&path).unwrap();
    assert_eq!(scan.groups.len(), 1, "the older mark bounds recovery");
    fs::remove_file(path).unwrap();
}

/// Overwrite `bytes` at `offset`, standing in for a torn or garbled write.
fn overwrite(path: &Path, offset: usize, bytes: &[u8]) {
    use std::io::{Seek, SeekFrom};
    let mut file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.seek(SeekFrom::Start(u64::try_from(offset).unwrap()))
        .unwrap();
    file.write_all(bytes).unwrap();
}

/// Both mark slots as currently decoded from the file's header region.
fn mark_slots(path: &Path) -> [Option<(u64, u64)>; 2] {
    let bytes = fs::read(path).unwrap();
    super::MARK_SLOT_OFFSETS.map(|offset| {
        super::decode_mark_slot(&bytes[offset..]).map(|slot| (slot.generation, slot.durable_len))
    })
}

/// Groups begin after the base header's sector and both mark sectors, and
/// each region sits in a sector of its own, so a torn write to one cannot
/// reach another.
#[test]
fn groups_start_after_a_reserved_sector_aligned_mark_region() {
    assert_eq!(super::FILE_HEADER_LEN % super::MARK_SECTOR_LEN, 0);
    const { assert!(super::FH_SLOTS.end <= super::MARK_SECTOR_LEN) };
    for offset in super::MARK_SLOT_OFFSETS {
        assert_eq!(offset % super::MARK_SECTOR_LEN, 0, "slot starts a sector");
        assert!(offset >= super::MARK_SECTOR_LEN, "not in the header sector");
        assert!(offset + super::MARK_SLOT_LEN <= offset + super::MARK_SECTOR_LEN);
        assert!(offset + super::MARK_SECTOR_LEN <= super::FILE_HEADER_LEN);
    }
    assert_ne!(super::MARK_SLOT_OFFSETS[0], super::MARK_SLOT_OFFSETS[1]);

    let coordinator = open_shared_arc("mark_region_layout");
    let path = coordinator.path().clone();
    let first = publish(&coordinator, 1, b"first");
    drop(coordinator);
    assert_eq!(
        fs::metadata(&path).unwrap().len(),
        super::FILE_HEADER_LEN as u64 + first.bytes_written,
        "the first group starts right after the reserved region"
    );
    fs::remove_file(path).unwrap();
}

/// A fresh segment has written no mark: both slots are unwritten and claim
/// nothing.
#[test]
fn an_unwritten_mark_region_claims_nothing() {
    let coordinator = open_shared_arc("mark_unwritten");
    let path = coordinator.path().clone();
    publish(&coordinator, 1, b"first");
    drop(coordinator);
    assert_eq!(mark_slots(&path), [None, None]);
    assert_eq!(durable_mark(&path), 0);
    fs::remove_file(path).unwrap();
}

/// Marks alternate between the two slots by generation, so a write always
/// goes to the slot that does not hold the newest mark.
#[test]
fn marks_alternate_between_the_two_slots() {
    let coordinator = open_shared_arc("mark_alternate");
    let path = coordinator.path().clone();
    let mut file_sizes = Vec::new();
    for node in 1..=3u8 {
        publish(&coordinator, node, b"x");
        coordinator.sync().unwrap();
        file_sizes.push(fs::metadata(&path).unwrap().len());
    }
    drop(coordinator);

    let [slot0, slot1] = mark_slots(&path);
    let (generation0, len0) = slot0.expect("slot 0 holds a mark");
    let (generation1, len1) = slot1.expect("slot 1 holds a mark");
    // Generations 1 and 3 land in slot 1, generation 2 in slot 0, and the
    // third overwrote the first: the two slots hold the two newest.
    assert_eq!((generation0, len0), (2, file_sizes[1]));
    assert_eq!((generation1, len1), (3, file_sizes[2]));
    assert_eq!(
        durable_mark(&path),
        file_sizes[2],
        "recovery takes the newest"
    );
    fs::remove_file(path).unwrap();
}

/// Fault injection: the newest slot is torn, so recovery falls back to the
/// older slot's mark instead of losing the mark altogether.
#[test]
fn a_torn_newest_slot_falls_back_to_the_older_one() {
    let coordinator = open_shared_arc("mark_torn_newest");
    let path = coordinator.path().clone();
    publish(&coordinator, 1, b"first");
    coordinator.sync().unwrap();
    let first_len = fs::metadata(&path).unwrap().len();
    publish(&coordinator, 2, b"second");
    coordinator.sync().unwrap();
    drop(coordinator);
    assert_eq!(mark_slots(&path)[0].unwrap().0, 2, "generation 2 is newest");

    // Tear generation 2, in slot 0: half of it never reached the disk.
    overwrite(&path, super::MARK_SLOT_OFFSETS[0] + 12, &[0xAB; 16]);
    let [torn, older] = mark_slots(&path);
    assert!(torn.is_none(), "the torn slot fails its checksum");
    assert_eq!(older.unwrap().0, 1);
    assert_eq!(durable_mark(&path), first_len);
    fs::remove_file(path).unwrap();
}

/// Fault injection: both slots are invalid. Durability is then unknown,
/// not proven, so recovery treats damage as an unacknowledged tail and
/// truncates instead of refusing to open.
#[test]
fn two_invalid_slots_mean_unknown_durability() {
    let coordinator = open_shared_arc("mark_both_invalid");
    let path = coordinator.path().clone();
    let first = publish(&coordinator, 1, b"first");
    let middle = publish(&coordinator, 2, b"middle");
    publish(&coordinator, 3, b"last");
    coordinator.sync().unwrap();
    coordinator.sync().unwrap();
    drop(coordinator);
    // Garble every slot (both are nonzero, so neither reads as unwritten).
    for offset in super::MARK_SLOT_OFFSETS {
        overwrite(&path, offset, &[0xCD; super::MARK_SLOT_LEN]);
    }
    assert_eq!(mark_slots(&path), [None, None]);
    assert_eq!(durable_mark(&path), 0);

    // A hole that would be corruption under a valid mark is now a tail.
    let hole_start = super::FILE_HEADER_LEN as u64 + first.bytes_written;
    punch_hole(&path, hole_start, middle.bytes_written);
    let (_journal, scan) = Journal::open_shared(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(fs::metadata(&path).unwrap().len(), hole_start);
    fs::remove_file(path).unwrap();
}

/// The base header and the mark slots are checked independently: garbling
/// every mark leaves the base header valid and the segment openable, while
/// garbling the base header is detected even with valid marks.
#[test]
fn base_header_and_mark_slots_are_corrupted_independently() {
    let coordinator = open_shared_arc("mark_vs_base");
    let path = coordinator.path().clone();
    publish(&coordinator, 1, b"first");
    coordinator.sync().unwrap();
    drop(coordinator);
    let pristine = fs::read(&path).unwrap();

    // Mark sectors garbled: the base header is untouched and still valid.
    for offset in super::MARK_SLOT_OFFSETS {
        overwrite(&path, offset, &vec![0xEE; super::MARK_SECTOR_LEN]);
    }
    assert!(super::validate_file_header(&fs::read(&path).unwrap()).is_ok());
    let (_journal, scan) = Journal::open_shared(&path).unwrap();
    assert_eq!(scan.groups.len(), 1, "the data is still there");

    // Base header garbled, marks restored: detected on its own.
    fs::write(&path, &pristine).unwrap();
    overwrite(&path, super::FH_BASE_SEQUENCE.start, &[0x77; 4]);
    assert_eq!(
        Journal::open_shared(&path)
            .err()
            .expect("must refuse")
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(
        Journal::scan_read_only(&path).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    fs::remove_file(path).unwrap();
}

/// Writes the damage directly, modelling the post-crash disk image rather
/// than proving power-loss behavior. The reason the slots have sectors of their own: a
/// mark write torn across its whole sector leaves the base header and the
/// first group readable.
#[test]
fn a_torn_mark_sector_cannot_reach_the_base_header() {
    let coordinator = open_shared_arc("mark_sector_torn");
    let path = coordinator.path().clone();
    publish(&coordinator, 1, b"first");
    coordinator.sync().unwrap();
    let before = fs::read(&path).unwrap();
    drop(coordinator);
    overwrite(
        &path,
        super::MARK_SLOT_OFFSETS[1],
        &vec![0x00; super::MARK_SECTOR_LEN],
    );
    let after = fs::read(&path).unwrap();
    assert_eq!(
        after[..super::MARK_SECTOR_LEN],
        before[..super::MARK_SECTOR_LEN],
        "the base header's sector is untouched"
    );
    assert!(super::validate_file_header(&after).is_ok());
    assert_eq!(Journal::scan_read_only(&path).unwrap().groups.len(), 1);
    fs::remove_file(path).unwrap();
}

/// The mark is written with a positioned write, so it never moves the
/// append cursor: groups published after a sync land at the end, not at
/// the mark's offset.
#[test]
fn a_mark_write_leaves_the_append_cursor_alone() {
    let coordinator = open_shared_arc("mark_cursor");
    let path = coordinator.path().clone();
    let mut total = super::FILE_HEADER_LEN as u64;
    for node in 1..=4u8 {
        total += publish(&coordinator, node, b"data").bytes_written;
        coordinator.sync().unwrap();
    }
    drop(coordinator);
    assert_eq!(fs::metadata(&path).unwrap().len(), total);
    let (_journal, scan) = Journal::open_shared(&path).unwrap();
    assert_eq!(scan.groups.len(), 4, "no group was overwritten by a mark");
    fs::remove_file(path).unwrap();
}

/// Reclaim puts a first-generation mark into the rebuilt file before that
/// file is fsynced, so the mark is durable with the data and covers all of
/// it; the old segment's marks are gone. A hole in what it retained is
/// corruption and still fails closed.
#[test]
fn reclaim_writes_a_first_generation_mark_with_the_rebuilt_data() {
    let coordinator = open_shared_arc("mark_reclaim");
    let path = coordinator.path().clone();
    let first = publish(&coordinator, 1, b"first");
    let second = publish(&coordinator, 2, b"second");
    publish(&coordinator, 3, b"third");
    coordinator.sync().unwrap();
    coordinator.reclaim_through(first.last_lsn).unwrap();
    drop(coordinator);

    let len = fs::metadata(&path).unwrap().len();
    let [slot0, slot1] = mark_slots(&path);
    assert_eq!(slot0, None);
    assert_eq!(slot1, Some((1, len)));

    punch_hole(&path, super::FILE_HEADER_LEN as u64, second.bytes_written);
    assert_eq!(
        Journal::open_shared(&path)
            .err()
            .expect("must refuse")
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    fs::remove_file(path).unwrap();
}

/// Only damage a crash can explain is truncated, and only above the mark. A
/// group whose header checksum verifies but whose LSN skips ahead cannot be
/// produced by a crash on an append-only file, so it stays fatal even above
/// the mark: dropping it would hide a writer bug.
#[test]
fn a_checksum_valid_group_with_a_wrong_lsn_is_fatal_even_above_the_mark() {
    let coordinator = open_shared_arc("mark_fatal_class");
    let path = coordinator.path().clone();
    let first = publish(&coordinator, 1, b"first");
    coordinator.sync().unwrap();
    drop(coordinator);

    let bad_lsn = first.last_lsn + 5;
    let group = super::CommittedGroup {
        sequence: first.sequence + 1,
        first_lsn: bad_lsn,
        last_lsn: bad_lsn,
        entries: vec![super::JournalEntry {
            lsn: bad_lsn,
            offset: 0,
            frame_len: 0,
            pool: crate::layout::ShardType::State,
            mutation: put(1, 2, b"skipped"),
        }],
    };
    let mut bytes = Vec::new();
    super::encode_group(&group, &mut bytes).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    assert!(fs::metadata(&path).unwrap().len() > durable_mark(&path));
    assert_eq!(
        Journal::open_shared(&path)
            .err()
            .expect("must refuse")
            .kind(),
        std::io::ErrorKind::InvalidData
    );
    fs::remove_file(path).unwrap();
}

/// The v1 format records a durability mark for every journal.
#[test]
fn a_per_pool_segment_with_mark_fails_closed() {
    let coordinator = open_arc("per_pool_marked");
    let path = coordinator.path().clone();
    let first = coordinator.publish_group(&[put(1, 1, b"first")]).unwrap();
    let middle = coordinator.publish_group(&[put(1, 2, b"middle")]).unwrap();
    coordinator.publish_group(&[put(1, 3, b"last")]).unwrap();
    coordinator.sync().unwrap();
    drop(coordinator);
    let bytes = fs::read(&path).unwrap();
    assert!(
        bytes[super::MARK_SECTOR_LEN..super::FILE_HEADER_LEN]
            .iter()
            .any(|&byte| byte != 0),
        "a v1 segment must write a mark"
    );

    {
        use std::io::{Seek, SeekFrom};
        let mut file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(
            super::FILE_HEADER_LEN as u64 + first.bytes_written,
        ))
        .unwrap();
        file.write_all(&vec![0; usize::try_from(middle.bytes_written).unwrap()])
            .unwrap();
    }
    assert_eq!(
        Journal::open(&path).err().expect("must refuse").kind(),
        std::io::ErrorKind::InvalidData
    );
    fs::remove_file(path).unwrap();
}

/// Reclaim replaces the segment file, so it must wait for an in-flight
/// fsync instead of swapping the inode under it.
#[test]
fn reclaim_blocks_behind_an_in_flight_fsync() {
    let coordinator = open_arc("reclaim_behind_fsync");
    let first = coordinator
        .publish_group(&[put(1, 1, b"first")])
        .unwrap()
        .last_lsn;
    let (parked, release) = park_next_fsync(&coordinator);

    let syncer = {
        let coordinator = coordinator.clone();
        std::thread::spawn(move || coordinator.sync().unwrap())
    };
    parked
        .recv_timeout(Duration::from_secs(5))
        .expect("the sync must reach its fsync");

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let reclaimer = {
        let coordinator = coordinator.clone();
        std::thread::spawn(move || {
            coordinator.reclaim_through(first).unwrap();
            done_tx.send(()).unwrap();
        })
    };
    assert!(
        done_rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "reclaim must wait for the in-flight fsync"
    );

    release.send(()).unwrap();
    syncer.join().unwrap();
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("reclaim must run once the fsync finishes");
    reclaimer.join().unwrap();
    assert_eq!(coordinator.committed_lsn(), first);
    fs::remove_file(coordinator.path()).unwrap();
}

/// Concurrent callers that queue behind an in-flight fsync must share the
/// next one instead of each starting their own. The first fsync is parked
/// until every other writer has published and is waiting on `sync_lock`,
/// so the outcome is exact: the first fsync covers only the first group,
/// and one more fsync covers the other seven.
#[test]
fn concurrent_syncs_coalesce_into_one_follow_up_fsync() {
    const WRITERS: u8 = 8;
    let coordinator = open_arc("concurrent_sync_coalesce");
    let (parked, release) = park_next_fsync(&coordinator);

    let leader = {
        let coordinator = coordinator.clone();
        std::thread::spawn(move || {
            coordinator.publish_group(&[put(2, 0, b"w")]).unwrap();
            coordinator.sync().unwrap();
        })
    };
    parked
        .recv_timeout(Duration::from_secs(5))
        .expect("the first sync must reach its fsync");

    let mut followers = Vec::new();
    for node in 1..WRITERS {
        let coordinator = coordinator.clone();
        followers.push(std::thread::spawn(move || {
            coordinator.publish_group(&[put(2, node, b"w")]).unwrap();
            coordinator.sync().unwrap();
        }));
    }
    // Each follower counts itself as a waiter before blocking on
    // `sync_lock`, which the parked leader holds.
    let waiting = coordinator.clone();
    wait_until(
        move || waiting.journal_waiters.load(Ordering::Relaxed) == u64::from(WRITERS - 1),
        "every follower to queue behind the parked fsync",
    );
    assert_eq!(coordinator.committed_lsn(), 0);

    // Let the parked fsync finish, and every later fsync run unparked
    // (a dropped sender makes the hook's wait return at once).
    release.send(()).unwrap();
    drop(release);
    leader.join().unwrap();
    for follower in followers {
        follower.join().unwrap();
    }

    assert_eq!(coordinator.committed_lsn(), u64::from(WRITERS));
    let stats = coordinator.durability_stats();
    assert_eq!(
        stats.commits, 2,
        "the leader's fsync plus one shared follow-up"
    );
    assert_eq!(
        stats.sync_coalesced,
        u64::from(WRITERS - 2),
        "all but the follow-up's leader found their target already marked durable"
    );
    *coordinator.fsync_hook.lock() = None;
    fs::remove_file(coordinator.path()).unwrap();
}

/// A target that was never published is a caller bug, not a durable commit.
#[test]
fn sync_through_rejects_an_unpublished_target() {
    let path = temp_path("coordinator_unpublished");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);

    assert!(coordinator.sync_through(0).unwrap().is_none());
    let error = coordinator.sync_through(1).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    fs::remove_file(path).unwrap();
}

/// Many writers publishing and syncing concurrently must produce one
/// contiguous, gap-free LSN sequence: a caller that loses the commit race
/// is covered by another caller's group rather than acknowledged early.
#[test]
fn concurrent_callers_produce_contiguous_groups() {
    let path = temp_path("coordinator_concurrent");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open(&path).unwrap();
    let coordinator = std::sync::Arc::new(JournalCoordinator::new(journal, &scan));

    let threads = 8_u8;
    let per_thread = 16_u8;
    let mut handles = Vec::new();
    for thread in 0..threads {
        let coordinator = std::sync::Arc::clone(&coordinator);
        handles.push(std::thread::spawn(move || {
            for item in 0..per_thread {
                coordinator
                    .publish_group(&[Mutation::Put {
                        collection_id: [thread; 16],
                        node_id: [item; 16],
                        payload: b"payload".to_vec(),
                    }])
                    .unwrap();
                // Either this caller commits the group or a concurrent
                // caller already committed one covering this LSN.
                coordinator.sync().unwrap();
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let published = coordinator.capture_sync_target();
    assert_eq!(
        published,
        u64::from(u32::from(threads) * u32::from(per_thread))
    );
    coordinator.sync().unwrap();

    drop(coordinator);
    let (_journal, recovered) = Journal::open(&path).unwrap();
    let total: u64 = recovered
        .groups
        .iter()
        .map(|group| u64::try_from(group.entries.len()).unwrap())
        .sum();
    assert_eq!(total, published);
    let mut expected_first = 1;
    for group in &recovered.groups {
        assert_eq!(group.first_lsn, expected_first);
        expected_first = group.last_lsn.saturating_add(1);
    }
    fs::remove_file(path).unwrap();
}

/// Rotation drops covered groups but keeps the uncovered suffix, preserving
/// each surviving group's original sequence and LSNs.
#[test]
fn reclaim_retains_uncovered_suffix_and_preserves_numbering() {
    let path = temp_path("reclaim_suffix");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    let first = journal.commit_group(&[put(1, 1, b"first")]).unwrap();
    let second = journal
        .commit_group(&[
            put(1, 2, b"second"),
            Mutation::DeleteCollection {
                collection_id: [9; 16],
            },
        ])
        .unwrap();
    let third = journal.commit_group(&[put(1, 3, b"third")]).unwrap();

    let reclaim = journal.reclaim_through(first.last_lsn).unwrap();
    assert_eq!(reclaim.retained_groups, 2);
    assert!(reclaim.reclaimed_bytes > 0);
    assert!(!path.with_extension("rotate").exists());
    drop(journal);

    let (mut journal, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 2);
    assert_eq!(scan.groups[0].sequence, second.sequence);
    assert_eq!(scan.groups[0].first_lsn, second.first_lsn);
    assert_eq!(scan.groups[0].last_lsn, second.last_lsn);
    assert_eq!(scan.groups[1].sequence, third.sequence);
    assert_eq!(scan.groups[1].last_lsn, third.last_lsn);

    // Numbering continues from the global high-water mark, not the new base.
    let fourth = journal.commit_group(&[put(1, 4, b"fourth")]).unwrap();
    assert_eq!(fourth.sequence, third.sequence.saturating_add(1));
    assert_eq!(fourth.first_lsn, third.last_lsn.saturating_add(1));
    drop(journal);

    let (_journal, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 3);
    fs::remove_file(path).unwrap();
}

/// Reclaiming everything leaves an empty segment whose base still points
/// past the last committed LSN, so numbering never restarts.
#[test]
fn reclaim_all_covered_keeps_numbering_for_the_next_group() {
    let path = temp_path("reclaim_all");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    journal.commit_group(&[put(1, 1, b"first")]).unwrap();
    let second = journal.commit_group(&[put(1, 2, b"second")]).unwrap();

    let reclaim = journal.reclaim_through(second.last_lsn).unwrap();
    assert_eq!(reclaim.retained_groups, 0);
    drop(journal);

    let (mut journal, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 0);
    let third = journal.commit_group(&[put(1, 3, b"third")]).unwrap();
    assert_eq!(third.sequence, second.sequence.saturating_add(1));
    assert_eq!(third.first_lsn, second.last_lsn.saturating_add(1));
    drop(journal);

    let (_journal, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(scan.groups[0].first_lsn, second.last_lsn.saturating_add(1));
    fs::remove_file(path).unwrap();
}

/// A covered LSN at or below the segment base reclaims nothing.
#[test]
fn reclaim_below_base_is_a_noop() {
    let path = temp_path("reclaim_noop");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    journal.commit_group(&[put(1, 1, b"only")]).unwrap();

    let reclaim = journal.reclaim_through(0).unwrap();
    assert_eq!(reclaim.retained_groups, 1);
    assert_eq!(reclaim.reclaimed_bytes, 0);
    drop(journal);
    fs::remove_file(path).unwrap();
}

/// A reclaim boundary past the last committed LSN would drop data no
/// checkpoint covers; it is rejected and the segment is left untouched.
#[test]
fn reclaim_refuses_an_lsn_past_the_committed_frontier() {
    let path = temp_path("reclaim_uncommitted");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    let only = journal.commit_group(&[put(1, 1, b"only")]).unwrap();
    let before = fs::metadata(&path).unwrap().len();

    let error = journal
        .reclaim_through(only.last_lsn.saturating_add(1))
        .expect_err("an uncommitted LSN cannot be reclaimed");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(fs::metadata(&path).unwrap().len(), before);

    drop(journal);
    let (_journal, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    fs::remove_file(path).unwrap();
}

/// Dropping a sliver while copying a large suffix is skipped, and the cut that
/// later covers the rest drops the whole segment with no copy.
#[test]
fn reclaim_skips_a_sliver_that_would_copy_a_large_suffix() {
    let path = temp_path("reclaim_unprofitable");
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open(&path).unwrap();
    let first = journal.commit_group(&[put(1, 1, b"small")]).unwrap();
    let big = vec![7u8; 2 << 20];
    let second = journal.commit_group(&[put(1, 2, &big)]).unwrap();
    let before = fs::metadata(&path).unwrap().len();

    let skipped = journal.reclaim_through(first.last_lsn).unwrap();
    assert_eq!(skipped.reclaimed_bytes, 0);
    assert_eq!(skipped.retained_groups, 2);
    assert_eq!(
        fs::metadata(&path).unwrap().len(),
        before,
        "the file is unchanged"
    );

    let dropped = journal.reclaim_through(second.last_lsn).unwrap();
    assert_eq!(dropped.retained_groups, 0);
    assert!(dropped.reclaimed_bytes > 0);
    assert!(
        fs::metadata(&path).unwrap().len() < 64 * 1024,
        "only the header and marks remain"
    );
    drop(journal);
    fs::remove_file(path).unwrap();
}

/// The coordinator exposes reclamation without disturbing its LSN counters:
/// a publish after reclaim still continues the sequence.
#[test]
fn coordinator_reclaims_without_reusing_lsns() {
    let path = temp_path("coordinator_reclaim");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    let lsn = coordinator
        .publish_group(&[put(1, 1, b"first")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    let receipt = coordinator.sync().unwrap().unwrap();
    assert_eq!(receipt.last_lsn, lsn);

    let reclaim = coordinator.reclaim_through(receipt.last_lsn).unwrap();
    assert_eq!(reclaim.retained_groups, 0);
    assert_eq!(coordinator.committed_lsn(), receipt.last_lsn);

    let next = coordinator
        .publish_group(&[put(1, 2, b"second")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    assert_eq!(next, lsn.saturating_add(1));
    coordinator.sync().unwrap();
    drop(coordinator);

    let (_journal, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(scan.groups[0].first_lsn, lsn.saturating_add(1));
    fs::remove_file(path).unwrap();
}

/// A reclaim publishes no group, but it does replace the segment and move
/// its base LSN. A gated reader watching only publishes would skip the
/// base-jump check, so the reclaim must advance the publish signal too.
#[test]
fn a_reclaim_advances_the_publish_signal() {
    // The signal file lives beside the segment under a fixed name, so these
    // tests need a directory of their own rather than a shared temp dir.
    let dir = ReplayTestDir::new("reclaim_publish_signal");
    let (journal, scan) = Journal::open(dir.journal_path()).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    coordinator.enable_publish_signal().unwrap();
    let signal = coordinator.publish_signal().expect("signal created");
    let (epoch, revision) = signal.snapshot();

    let receipt = coordinator
        .publish_group(&[put(1, 1, b"first")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    assert_eq!(
        signal.snapshot(),
        (epoch, revision.saturating_add(1)),
        "a publish advances the revision"
    );

    coordinator.sync().unwrap();
    coordinator.reclaim_through(receipt).unwrap();
    assert_eq!(
        signal.snapshot(),
        (epoch, revision.saturating_add(2)),
        "a reclaim advances the revision even though it publishes nothing"
    );
}

#[test]
fn journal_signal_setup_failure_is_reported_before_attachment() {
    let dir = ReplayTestDir::new("publish_signal_setup_failure");
    let signal_path = crate::packfile::publish_signal::PublishSignal::path_for(&dir.journal_path());
    let (journal, scan) = Journal::open(dir.journal_path()).unwrap();
    fs::create_dir(&signal_path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);

    assert!(coordinator.enable_publish_signal().is_err());
    assert!(coordinator.publish_signal().is_none());
}

#[test]
fn shared_sequence_orders_groups_across_segments_and_allows_gaps() {
    let dir = temp_path("shared_sequence");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let counter = Arc::new(AtomicU64::new(1));

    let path_a = dir.join("a.wal");
    let path_b = dir.join("b.wal");
    let (journal_a, scan_a) = Journal::open(&path_a).unwrap();
    let (journal_b, scan_b) = Journal::open(&path_b).unwrap();
    let a = JournalCoordinator::with_shared_sequence(journal_a, &scan_a, Arc::clone(&counter));
    let b = JournalCoordinator::with_shared_sequence(journal_b, &scan_b, Arc::clone(&counter));

    // Interleave commits; the shared counter hands out 1, 2, 3 so each
    // segment skips the values the other consumed.
    a.publish_group(&[put(1, 1, b"a1")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    a.sync().unwrap();
    b.publish_group(&[put(2, 1, b"b1")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    b.sync().unwrap();
    a.publish_group(&[put(1, 2, b"a2")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    a.sync().unwrap();

    drop(a);
    drop(b);
    // Segment A holds sequences 1 and 3; recovery must accept the gap.
    let (_journal, scan) = Journal::open(&path_a).unwrap();
    assert_eq!(
        scan.groups
            .iter()
            .map(|group| group.sequence)
            .collect::<Vec<_>>(),
        vec![1, 3]
    );
    let (_journal, scan) = Journal::open(&path_b).unwrap();
    assert_eq!(
        scan.groups
            .iter()
            .map(|group| group.sequence)
            .collect::<Vec<_>>(),
        vec![2]
    );
    fs::remove_dir_all(dir).unwrap();
}

/// Block until the committer has parked at least once since `parks_before`,
/// then until it has released `durable_lock` into its wait, so a following
/// publish cannot race the committer's entry-time pending check.
fn wait_parked(coordinator: &Arc<JournalCoordinator>, parks_before: u64) {
    wait_until(
        {
            let coordinator = coordinator.clone();
            move || coordinator.committer_parks.load(Ordering::Acquire) > parks_before
        },
        "committer to park",
    );
    // The park counter is bumped under `durable_lock`; taking the lock here
    // returns only once the committer is inside its condvar wait.
    drop(coordinator.durable_lock.lock());
}

fn open_arc(label: &str) -> Arc<JournalCoordinator> {
    let path = temp_path(label);
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open(&path).unwrap();
    Arc::new(JournalCoordinator::new(journal, &scan))
}

fn open_replay_arc(dir: &ReplayTestDir) -> Arc<JournalCoordinator> {
    let (journal, scan) = Journal::open(dir.journal_path()).unwrap();
    let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
    coordinator.enable_publish_signal().unwrap();
    coordinator
}

#[test]
fn changes_since_pages_complete_groups_in_order() {
    let dir = ReplayTestDir::new("changes_since_pages");
    let coordinator = open_replay_arc(&dir);
    let first = coordinator
        .publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [1; 16],
            payload: b"one".to_vec(),
        }])
        .unwrap();
    let second = coordinator
        .publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [2; 16],
            payload: b"two".to_vec(),
        }])
        .unwrap();
    coordinator.sync().unwrap();

    let start = coordinator.replay_cursor(0).unwrap();
    let page_one = coordinator.changes_since(&start, 1).unwrap();
    assert_eq!(page_one.groups.len(), 1);
    assert_eq!(page_one.groups[0].last_lsn, first.last_lsn);
    assert!(page_one.has_more);

    let page_two = coordinator.changes_since(&page_one.next_cursor, 1).unwrap();
    assert_eq!(page_two.groups.len(), 1);
    assert_eq!(page_two.groups[0].last_lsn, second.last_lsn);
    assert!(!page_two.has_more);
    assert_eq!(page_two.through_lsn, second.last_lsn);
}

/// Without a trustworthy directory, `changes_since` must still page by resuming
/// from the cursor's own byte offset rather than rescanning the prefix.
#[test]
fn changes_since_resumes_incrementally_without_a_directory() {
    let dir = ReplayTestDir::new("changes_since_incremental");
    let coordinator = open_replay_arc(&dir);
    let first = coordinator
        .publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [1; 16],
            payload: b"one".to_vec(),
        }])
        .unwrap();
    let second = coordinator
        .publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [2; 16],
            payload: b"two".to_vec(),
        }])
        .unwrap();
    coordinator.sync().unwrap();

    let start = coordinator.replay_cursor(0).unwrap();
    let replay_stats_before = coordinator.replay_page_stats();
    set_changes_since_force_untrusted(true);

    let page_one = coordinator.changes_since(&start, 1).unwrap();
    assert_eq!(page_one.groups.len(), 1);
    assert_eq!(page_one.groups[0].last_lsn, first.last_lsn);
    assert!(page_one.has_more);
    assert!(
        page_one.next_cursor.resume_offset > start.resume_offset,
        "the next page resumes past the group it already returned"
    );

    let page_two = coordinator.changes_since(&page_one.next_cursor, 1).unwrap();
    assert_eq!(page_two.groups.len(), 1);
    assert_eq!(page_two.groups[0].last_lsn, second.last_lsn);
    assert!(!page_two.has_more);
    let replay_stats_after = coordinator.replay_page_stats();
    assert_eq!(
        replay_stats_after.resumed_pages - replay_stats_before.resumed_pages,
        2,
        "both valid tail pages count as successful resumes"
    );
    assert_eq!(
        replay_stats_after.full_scan_fallbacks, replay_stats_before.full_scan_fallbacks,
        "the untrusted directory does not itself require a full scan"
    );

    set_changes_since_force_untrusted(false);
}

/// A cursor parked at the end of the segment with no directory must report an
/// idle tail from its own offset, not rebuild from the file header.
#[test]
fn changes_since_keeps_an_idle_tail_on_the_resume_path() {
    let dir = ReplayTestDir::new("changes_since_idle_tail");
    let coordinator = open_replay_arc(&dir);
    let first = coordinator.publish_group(&[put(1, 1, b"one")]).unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();

    set_changes_since_force_untrusted(true);
    let full_scans = changes_since_full_scans();
    let page = coordinator.changes_since(&cursor, 8).unwrap();
    assert!(
        page.groups.is_empty(),
        "an idle tail must not return any groups"
    );
    assert!(!page.has_more);
    assert_eq!(page.next_cursor.resume_offset, cursor.resume_offset);
    assert_eq!(
        changes_since_full_scans(),
        full_scans,
        "an idle tail must stay on the resume path"
    );
    set_changes_since_force_untrusted(false);
}

/// A reclaim can move the cursor offset such that a later equal-sized group
/// ends at exactly the stale offset. The page must use the directory's group
/// presence, not offset equality alone, to distinguish that case from idle.
#[test]
fn changes_since_falls_back_when_reclaimed_group_ends_at_stale_offset() {
    let dir = ReplayTestDir::new("changes_since_reclaim_equal_offset");
    let coordinator = open_replay_arc(&dir);
    let first = coordinator.publish_group(&[put(1, 1, b"same")]).unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let old_offset = cursor.resume_offset;

    coordinator.reclaim_through(first.last_lsn).unwrap();
    let second = coordinator.publish_group(&[put(1, 2, b"same")]).unwrap();
    coordinator.sync().unwrap();
    let full_scans_before = coordinator.replay_page_stats().full_scan_fallbacks;

    let page = coordinator.changes_since(&cursor, 8).unwrap();
    assert_eq!(page.groups.len(), 1, "the post-reclaim group is replayed");
    assert_eq!(page.groups[0].last_lsn, second.last_lsn);
    assert_eq!(page.next_cursor.resume_offset, old_offset);
    assert_eq!(
        coordinator.replay_page_stats().full_scan_fallbacks,
        full_scans_before + 1,
        "the moved resume offset is recorded as a full-scan fallback"
    );
}

#[test]
fn changes_since_does_not_publish_visible_but_undurable_groups() {
    let dir = ReplayTestDir::new("changes_since_undurable");
    let coordinator = open_replay_arc(&dir);
    coordinator
        .publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [1; 16],
            payload: b"pending".to_vec(),
        }])
        .unwrap();
    let cursor = coordinator.replay_cursor(0).unwrap();

    let before_sync = coordinator.changes_since(&cursor, 10).unwrap();
    assert_eq!(before_sync.groups, Vec::new());
    assert!(!before_sync.has_more);

    coordinator.sync().unwrap();
    let after_sync = coordinator.changes_since(&cursor, 10).unwrap();
    assert_eq!(after_sync.groups.len(), 1);
}

#[test]
fn changes_since_reports_cursor_expired_after_reclaim() {
    let dir = ReplayTestDir::new("changes_since_expired");
    let coordinator = open_replay_arc(&dir);
    let receipt = coordinator
        .publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [1; 16],
            payload: b"one".to_vec(),
        }])
        .unwrap();
    coordinator.sync().unwrap();
    let stale = coordinator.replay_cursor(0).unwrap();

    coordinator.reclaim_through(receipt.last_lsn).unwrap();
    let error = coordinator.changes_since(&stale, 10).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn replay_lease_pins_the_original_cursor_until_drop() {
    let dir = ReplayTestDir::new("changes_since_lease");
    let coordinator = open_replay_arc(&dir);
    let first = coordinator
        .publish_group(&[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();

    let second = coordinator.publish_group(&[put(1, 2, b"replay")]).unwrap();
    coordinator.sync().unwrap();
    coordinator.reclaim_through(second.last_lsn).unwrap();

    let page = coordinator.changes_since(&cursor, 8).unwrap();
    assert_eq!(page.groups.len(), 1);
    assert_eq!(page.groups[0].last_lsn, second.last_lsn);
    assert!(!page.has_more);
    drop(lease);

    coordinator.reclaim_through(second.last_lsn).unwrap();
    let error = coordinator.changes_since(&cursor, 8).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

/// Advancing a lease past a page it has durably applied lets reclaim pass that
/// page, so a long rebuild does not pin the whole retained WAL.
#[test]
fn replay_lease_advance_lets_reclaim_pass_consumed_pages() {
    let dir = ReplayTestDir::new("changes_since_lease_advance");
    let coordinator = open_replay_arc(&dir);
    let first = coordinator
        .publish_group(&[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();

    let second = coordinator.publish_group(&[put(1, 2, b"replay")]).unwrap();
    coordinator.sync().unwrap();

    // Un-advanced, the lease holds the cut at the snapshot LSN, so the page is
    // still readable.
    coordinator.reclaim_through(second.last_lsn).unwrap();
    let page = coordinator.changes_since(&cursor, 8).unwrap();
    assert_eq!(page.groups.len(), 1);
    assert_eq!(page.groups[0].last_lsn, second.last_lsn);

    // Once the page is applied, advancing the floor releases the snapshot.
    lease.advance(page.through_lsn).unwrap();
    coordinator.reclaim_through(second.last_lsn).unwrap();
    let error = coordinator.changes_since(&cursor, 8).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

/// A stale or out-of-order `advance` must never lower the floor.
#[test]
fn replay_lease_advance_is_monotonic() {
    let dir = ReplayTestDir::new("changes_since_lease_monotonic");
    let coordinator = open_replay_arc(&dir);
    let first = coordinator
        .publish_group(&[put(1, 1, b"snapshot")])
        .unwrap();
    let second = coordinator.publish_group(&[put(1, 2, b"replay")]).unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();

    lease.advance(second.last_lsn).unwrap();
    lease.advance(first.last_lsn).unwrap();

    // The floor stays at `second`, so reclaim may drop the snapshot and expire
    // the cursor. A lowered floor would clamp the cut to `first` and keep the
    // page readable.
    coordinator.reclaim_through(second.last_lsn).unwrap();
    let error = coordinator.changes_since(&cursor, 8).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

/// The retention cap is opt-in: with no cap configured, a lease pins its
/// original cursor however far the segment grows.
#[test]
fn replay_lease_cap_is_off_by_default() {
    let dir = ReplayTestDir::new("changes_since_lease_cap_off");
    let coordinator = open_replay_arc(&dir);
    coordinator.configure_replay_lease_cap(None);
    let first = coordinator
        .publish_group(&[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();

    let second = coordinator.publish_group(&[put(1, 2, b"replay")]).unwrap();
    coordinator.sync().unwrap();
    coordinator.reclaim_through(second.last_lsn).unwrap();

    assert!(!lease.is_revoked());
    assert_eq!(coordinator.replay_leases_revoked(), 0);
    lease.advance(second.last_lsn).unwrap();
    let page = coordinator.changes_since(&cursor, 8).unwrap();
    assert_eq!(page.groups.len(), 1);
}

/// A lease pinning more history than the cap allows is revoked by the next
/// reclaim, which then passes it; reads fall through to the cursor-expired
/// error and `advance` reports the revocation.
#[test]
fn replay_lease_cap_revokes_a_lease_that_retains_too_much() {
    let dir = ReplayTestDir::new("changes_since_lease_cap_breach");
    let coordinator = open_replay_arc(&dir);
    coordinator.configure_replay_lease_cap(Some(1));
    let first = coordinator
        .publish_group(&[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();
    assert_eq!(coordinator.replay_lease_count(), 1);

    let second = coordinator.publish_group(&[put(1, 2, b"replay")]).unwrap();
    coordinator.sync().unwrap();
    coordinator.reclaim_through(second.last_lsn).unwrap();

    assert!(lease.is_revoked());
    assert_eq!(coordinator.replay_leases_revoked(), 1);
    assert_eq!(coordinator.replay_lease_count(), 0);
    assert_eq!(
        lease.advance(second.last_lsn),
        Err(crate::journal::ReplayLeaseRevoked)
    );
    let error = coordinator.changes_since(&cursor, 8).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

/// The cap is per lease: at the next reclaim, an older lease over the limit is
/// revoked while a newer lease retaining exactly the cap is kept.
#[test]
fn replay_lease_cap_revokes_only_leases_over_the_limit() {
    let dir = ReplayTestDir::new("changes_since_lease_cap_selective");
    let coordinator = open_replay_arc(&dir);
    let first = coordinator
        .publish_group(&[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let newer_cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let newer = coordinator.pin_replay_cursor(&newer_cursor).unwrap();

    let second = coordinator.publish_group(&[put(1, 2, b"replay")]).unwrap();
    coordinator.sync().unwrap();
    let retained_by_newer = coordinator.replay_lease_lag_bytes().unwrap();
    assert!(
        retained_by_newer > 0,
        "the newer lease retains the new group"
    );

    // Exactly at the cap: kept. The older lease retains more than that.
    coordinator.configure_replay_lease_cap(Some(retained_by_newer));
    let older_cursor = coordinator.replay_cursor(0).unwrap();
    let older = coordinator.pin_replay_cursor(&older_cursor).unwrap();
    coordinator.reclaim_through(second.last_lsn).unwrap();

    assert!(older.is_revoked());
    assert!(!newer.is_revoked());
    assert_eq!(coordinator.replay_leases_revoked(), 1);
    assert_eq!(coordinator.replay_lease_count(), 1);
    let error = coordinator.changes_since(&older_cursor, 8).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

    // The surviving lease still reads the retained group and can advance.
    let page = coordinator.changes_since(&newer_cursor, 8).unwrap();
    assert_eq!(page.groups.len(), 1);
    assert_eq!(page.groups[0].last_lsn, second.last_lsn);
    newer.advance(second.last_lsn).unwrap();
}

/// Dropping a lease releases its pin without revoking it; the revoked counter
/// only tracks cap-driven invalidations.
#[test]
fn dropping_a_replay_lease_is_not_a_revocation() {
    let dir = ReplayTestDir::new("changes_since_lease_cap_drop");
    let coordinator = open_replay_arc(&dir);
    coordinator.configure_replay_lease_cap(Some(1));
    let first = coordinator
        .publish_group(&[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();
    drop(lease);

    let second = coordinator.publish_group(&[put(1, 2, b"replay")]).unwrap();
    coordinator.sync().unwrap();
    coordinator.reclaim_through(second.last_lsn).unwrap();
    assert_eq!(coordinator.replay_leases_revoked(), 0);
    assert_eq!(coordinator.replay_lease_count(), 0);
}

/// A lease that fits under the cap is left active, and its lag is reported so
/// a stuck lease is visible before it matters.
#[test]
fn replay_lease_lag_reports_retained_bytes_within_the_cap() {
    let dir = ReplayTestDir::new("changes_since_lease_lag");
    let coordinator = open_replay_arc(&dir);
    let first = coordinator
        .publish_group(&[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();
    coordinator.configure_replay_lease_cap(Some(u64::MAX / 2));

    let second = coordinator.publish_group(&[put(1, 2, b"replay")]).unwrap();
    coordinator.sync().unwrap();
    let lag = coordinator.replay_lease_lag_bytes().unwrap();
    assert!(lag > 0, "the second group is retained by the lease");
    assert!(coordinator.oldest_replay_lease_age().is_some());
    coordinator.reclaim_through(second.last_lsn).unwrap();

    assert!(!lease.is_revoked());
    lease.advance(second.last_lsn).unwrap();
}

/// Concurrent `advance` and cap revocation share the pin registry: after the
/// reclaim revokes the lease, every later `advance` reports it.
#[test]
fn replay_lease_advance_observes_concurrent_revocation() {
    let dir = ReplayTestDir::new("changes_since_lease_cap_race");
    let coordinator = open_replay_arc(&dir);
    coordinator.configure_replay_lease_cap(Some(1));
    let first = coordinator
        .publish_group(&[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();
    let second = coordinator.publish_group(&[put(1, 2, b"replay")]).unwrap();
    coordinator.sync().unwrap();

    let revoked = std::thread::scope(|scope| {
        let worker = scope.spawn(|| loop {
            if lease.is_revoked() {
                return lease.advance(first.last_lsn).err();
            }
            if let Err(error) = lease.advance(first.last_lsn) {
                return Some(error);
            }
            std::thread::yield_now();
        });
        coordinator.reclaim_through(second.last_lsn).unwrap();
        worker.join().unwrap()
    });

    assert_eq!(revoked, Some(crate::journal::ReplayLeaseRevoked));
    assert!(lease.is_revoked());
}

#[test]
fn shared_reclaim_honors_replay_lease_across_pool_coverage() {
    use crate::layout::ShardType;

    let dir = ReplayTestDir::new("shared_replay_lease");
    let path = dir.journal_path();
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    coordinator.enable_publish_signal().unwrap();

    let first = coordinator
        .publish_group_tagged(ShardType::State, &[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();

    let second = coordinator
        .publish_group_tagged(ShardType::EventDag, &[put(2, 2, b"replay")])
        .unwrap();
    coordinator.sync().unwrap();
    coordinator.report_pool_coverage(ShardType::State, second.last_lsn);
    coordinator.report_pool_coverage(ShardType::EventDag, second.last_lsn);

    coordinator.reclaim_shared().unwrap();
    let page = coordinator.changes_since(&cursor, 8).unwrap();
    assert_eq!(page.groups.len(), 1);
    assert_eq!(page.groups[0].last_lsn, second.last_lsn);

    drop(lease);
    coordinator.reclaim_shared().unwrap();
    let error = coordinator.changes_since(&cursor, 8).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn segment_position_moves_the_base_but_not_the_next_number_on_reclaim() {
    use crate::layout::ShardType;

    let dir = ReplayTestDir::new("segment_position");
    let path = dir.journal_path();
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    coordinator.enable_publish_signal().unwrap();

    let initial = coordinator.segment_position();
    assert_eq!(
        initial,
        SegmentPosition {
            base_sequence: 1,
            next_sequence: 1,
            base_lsn: 1,
            next_lsn: 1,
            groups: 0,
        }
    );

    let first = coordinator
        .publish_group_tagged(ShardType::State, &[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let second = coordinator
        .publish_group_tagged(ShardType::EventDag, &[put(2, 2, b"event")])
        .unwrap();
    coordinator.sync().unwrap();

    let before = coordinator.segment_position();
    assert_eq!(before.groups, 2);
    assert_eq!(before.base_sequence, first.sequence);
    assert_eq!(before.base_lsn, first.first_lsn);
    assert_eq!(before.next_sequence, second.sequence.saturating_add(1));
    assert_eq!(before.next_lsn, second.last_lsn.saturating_add(1));

    coordinator.report_pool_coverage(ShardType::State, second.last_lsn);
    coordinator.report_pool_coverage(ShardType::EventDag, second.last_lsn);
    let reclaimed = coordinator.reclaim_shared().unwrap().unwrap();
    assert!(reclaimed.reclaimed_bytes > 0);

    // Reclaim drops assigned groups: the retained window's base becomes the
    // next number, while nothing new is assigned.
    let after = coordinator.segment_position();
    assert_eq!(after.groups, 0);
    assert_eq!(after.base_sequence, before.next_sequence);
    assert_eq!(after.base_lsn, before.next_lsn);
    assert_eq!(after.next_sequence, before.next_sequence);
    assert_eq!(after.next_lsn, before.next_lsn);
}

#[test]
fn shared_reclaim_revokes_a_lease_over_the_cap() {
    use crate::layout::ShardType;

    let dir = ReplayTestDir::new("shared_replay_lease_cap");
    let path = dir.journal_path();
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    coordinator.enable_publish_signal().unwrap();
    coordinator.configure_replay_lease_cap(Some(1));

    let first = coordinator
        .publish_group_tagged(ShardType::State, &[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();

    let second = coordinator
        .publish_group_tagged(ShardType::State, &[put(1, 2, b"replay")])
        .unwrap();
    coordinator.sync().unwrap();
    coordinator.report_pool_coverage(ShardType::State, second.last_lsn);
    coordinator.reclaim_shared().unwrap();

    assert!(lease.is_revoked());
    assert_eq!(coordinator.replay_leases_revoked(), 1);
    let error = coordinator.changes_since(&cursor, 8).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

/// A reclaim the lease alone holds back is not a pool-coverage stall: it must
/// not arm the stall/remediation path while a rebuild pins its own window.
#[test]
fn lease_limited_shared_reclaim_is_not_recorded_as_a_stall() {
    use crate::layout::ShardType;

    let dir = ReplayTestDir::new("shared_replay_lease_stall");
    let path = dir.journal_path();
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    coordinator.enable_publish_signal().unwrap();
    // Every reclaim leaves the segment over the trigger, so a recorded outcome
    // would show up as a stall immediately.
    coordinator.set_reclaim_trigger_len(1);

    let first = coordinator
        .publish_group_tagged(ShardType::State, &[put(1, 1, b"snapshot")])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(first.last_lsn).unwrap();
    let lease = coordinator.pin_replay_cursor(&cursor).unwrap();

    let second = coordinator
        .publish_group_tagged(ShardType::State, &[put(1, 2, b"replay")])
        .unwrap();
    coordinator.sync().unwrap();
    coordinator.report_pool_coverage(ShardType::State, second.last_lsn);

    coordinator.reclaim_shared().unwrap();
    assert!(
        !coordinator.is_reclaim_stalled(),
        "the active lease, not missing coverage, held the cut back"
    );
    assert_eq!(coordinator.reclaim_stalls(), 0);
    let page = coordinator.changes_since(&cursor, 8).unwrap();
    assert_eq!(page.groups.len(), 1);
    assert_eq!(page.groups[0].last_lsn, second.last_lsn);

    drop(lease);
    coordinator.reclaim_shared().unwrap();
    assert_eq!(
        coordinator.reclaim_stalls(),
        1,
        "without the lease the lease-free outcome is recorded"
    );
}

#[test]
fn changes_since_rejects_a_cursor_from_a_previous_writer_incarnation() {
    let dir = ReplayTestDir::new("changes_since_restart");
    let coordinator = open_replay_arc(&dir);
    let path = coordinator.path();
    coordinator
        .publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [1; 16],
            payload: b"one".to_vec(),
        }])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(0).unwrap();
    drop(coordinator);

    let (journal, scan) = Journal::open(&path).unwrap();
    let reopened = Arc::new(JournalCoordinator::new(journal, &scan));
    reopened.enable_publish_signal().unwrap();
    let error = reopened.changes_since(&cursor, 10).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

/// A commit that lands after the durable horizon is fixed but before the WAL is
/// read is inside the scan yet beyond the page's horizon. The page must not
/// claim it, and a later pass must return it.
#[test]
fn changes_since_does_not_claim_a_commit_beyond_its_horizon() {
    let dir = ReplayTestDir::new("changes_since_horizon_window");
    let coordinator = open_replay_arc(&dir);
    let first = coordinator
        .publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [1; 16],
            payload: b"one".to_vec(),
        }])
        .unwrap();
    coordinator.sync().unwrap();
    let cursor = coordinator.replay_cursor(0).unwrap();

    let late = Arc::clone(&coordinator);
    set_changes_since_before_read_hook(move || {
        late.publish_group(&[Mutation::Put {
            collection_id: [1; 16],
            node_id: [2; 16],
            payload: b"two".to_vec(),
        }])
        .unwrap();
        late.sync().unwrap();
    });

    let page = coordinator.changes_since(&cursor, 10).unwrap();
    assert_eq!(page.groups.len(), 1);
    assert_eq!(page.groups[0].last_lsn, first.last_lsn);
    assert_eq!(page.horizon_lsn, first.last_lsn);
    assert!(!page.has_more);
    assert_eq!(page.next_cursor.lsn(), first.last_lsn);
    // The late group is durable now, but lies beyond the fixed horizon.
    assert!(
        page.horizon_lsn < coordinator.committed_lsn(),
        "the late group must lie beyond the page's horizon"
    );
    assert!(
        page.groups
            .iter()
            .all(|group| group.last_lsn <= page.horizon_lsn),
        "a page must never return a group beyond its claimed horizon"
    );

    let next = coordinator.changes_since(&page.next_cursor, 10).unwrap();
    assert_eq!(next.groups.len(), 1);
    assert_eq!(next.groups[0].last_lsn, coordinator.committed_lsn());
    assert!(next.horizon_lsn >= next.groups[0].last_lsn);
}

fn wait_until(mut condition: impl FnMut() -> bool, label: &str) {
    let start = std::time::Instant::now();
    let deadline = start.checked_add(Duration::from_secs(5)).unwrap_or(start);
    while !condition() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {label}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn pre_sync_hook_runs_after_the_boundary_is_captured_and_before_it_is_durable() {
    let coordinator = open_arc("pre_sync_order");
    let first = coordinator.publish_group(&[put(1, 1, b"first")]).unwrap();
    let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
    {
        let hooked = coordinator.clone();
        let seen = seen.clone();
        coordinator.set_pre_sync_hook(Some(Arc::new(move || {
            // Not durable yet when the hook runs.
            seen.lock().push(hooked.committed_lsn());
            Ok(())
        })));
    }

    coordinator.sync_through(first.last_lsn).unwrap();

    assert_eq!(
        *seen.lock(),
        vec![0],
        "the hook runs once, before the fsync"
    );
    assert_eq!(coordinator.committed_lsn(), first.last_lsn);
    coordinator.set_pre_sync_hook(None);
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn a_group_published_while_the_hook_runs_is_not_in_the_boundary() {
    let coordinator = open_arc("pre_sync_late_publish");
    let first = coordinator.publish_group(&[put(1, 1, b"first")]).unwrap();
    let late = Arc::new(AtomicU64::new(0));
    {
        let hooked = coordinator.clone();
        let late = late.clone();
        coordinator.set_pre_sync_hook(Some(Arc::new(move || {
            // A writer publishes after the boundary was captured: its record
            // must not become durable on the strength of this hook's work.
            if late.load(Ordering::SeqCst) == 0 {
                let receipt = hooked.publish_group(&[put(2, 2, b"late")]).unwrap();
                late.store(receipt.last_lsn, Ordering::SeqCst);
            }
            Ok(())
        })));
    }

    coordinator.sync_through(first.last_lsn).unwrap();

    let late_lsn = late.load(Ordering::SeqCst);
    assert!(late_lsn > first.last_lsn);
    assert_eq!(
        coordinator.committed_lsn(),
        first.last_lsn,
        "the late group is outside the captured boundary"
    );
    // The next sync covers it, running the hook again first.
    coordinator.sync_through(late_lsn).unwrap();
    assert_eq!(coordinator.committed_lsn(), late_lsn);
    coordinator.set_pre_sync_hook(None);
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn reclaim_runs_the_pre_sync_hook_before_making_retained_groups_durable() {
    let coordinator = open_arc("reclaim_pre_sync");
    let first = coordinator.publish_group(&[put(1, 1, b"first")]).unwrap();
    coordinator
        .publish_group(&[put(1, 2, b"retained")])
        .unwrap();
    let runs = Arc::new(AtomicU64::new(0));
    {
        let runs = runs.clone();
        coordinator.set_pre_sync_hook(Some(Arc::new(move || {
            runs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })));
    }

    let reclaim = coordinator.reclaim_through(first.last_lsn).unwrap();

    assert_eq!(
        runs.load(Ordering::SeqCst),
        1,
        "the hook covers the retained suffix before its fsync"
    );
    assert!(reclaim.reclaimed_bytes > 0);
    coordinator.set_pre_sync_hook(None);
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn reclaim_skips_a_group_published_after_the_hook_boundary() {
    let coordinator = open_arc("reclaim_pre_sync_late");
    let first = coordinator.publish_group(&[put(1, 1, b"first")]).unwrap();
    let late = Arc::new(AtomicU64::new(0));
    {
        let hooked = coordinator.clone();
        let late = late.clone();
        coordinator.set_pre_sync_hook(Some(Arc::new(move || {
            if late.load(Ordering::SeqCst) == 0 {
                let receipt = hooked.publish_group(&[put(2, 2, b"late")]).unwrap();
                late.store(receipt.last_lsn, Ordering::SeqCst);
            }
            Ok(())
        })));
    }
    let reclaim = coordinator.reclaim_through(first.last_lsn).unwrap();

    assert!(late.load(Ordering::SeqCst) > first.last_lsn);
    assert_eq!(
        reclaim.reclaimed_bytes, 0,
        "a late group must not become durable through the rewrite"
    );
    coordinator.set_pre_sync_hook(None);
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn a_failing_pre_sync_hook_fails_the_sync_without_poisoning_the_journal() {
    let coordinator = open_arc("pre_sync_failure");
    let first = coordinator.publish_group(&[put(1, 1, b"first")]).unwrap();
    coordinator.set_pre_sync_hook(Some(Arc::new(|| {
        Err(std::io::Error::other("adjacency flush failed"))
    })));

    assert!(coordinator.sync_through(first.last_lsn).is_err());
    assert_eq!(coordinator.committed_lsn(), 0, "nothing became durable");

    // The hook's failure is not a dropped-pages fsync failure: clearing it
    // lets the same group commit.
    coordinator.set_pre_sync_hook(None);
    coordinator.sync_through(first.last_lsn).unwrap();
    assert_eq!(coordinator.committed_lsn(), first.last_lsn);
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn the_background_committer_runs_the_pre_sync_hook_before_its_group_commit() {
    let coordinator = open_arc("pre_sync_background");
    let runs = Arc::new(AtomicU64::new(0));
    {
        let runs = runs.clone();
        coordinator.set_pre_sync_hook(Some(Arc::new(move || {
            runs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })));
    }
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_millis(20),
            max_pending: u64::MAX,
        })
        .unwrap();

    let lsn = coordinator
        .publish_group(&[put(3, 3, b"timer")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    let token = coordinator.request_durable(lsn);
    coordinator.wait_durable(token).unwrap();

    assert!(
        runs.load(Ordering::SeqCst) >= 1,
        "a timer commit must run the hook before it fsyncs"
    );
    coordinator.stop_background_committer().unwrap();
    coordinator.set_pre_sync_hook(None);
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn durability_stats_show_requests_sharing_few_fsyncs() {
    const WRITERS: u8 = 16;
    let coordinator = open_arc("dur_stats_shared");
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_millis(200),
            max_pending: u64::MAX,
        })
        .unwrap();

    let mut handles = Vec::new();
    for node in 0..WRITERS {
        let coordinator = coordinator.clone();
        handles.push(std::thread::spawn(move || {
            let lsn = coordinator
                .publish_group(&[put(3, node, b"shared")])
                .map(|receipt| receipt.last_lsn)
                .unwrap();
            let token = coordinator.request_durable(lsn);
            coordinator.wait_durable(token).unwrap();
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let stats = coordinator.durability_stats();
    assert_eq!(stats.durable_requests, u64::from(WRITERS));
    assert_eq!(
        stats.durable_wait.calls + stats.durable_waits_already_durable,
        u64::from(WRITERS),
        "every wait is either blocked or already durable"
    );
    assert_eq!(
        stats.durable_wait.buckets.iter().sum::<u64>(),
        stats.durable_wait.calls
    );
    assert_eq!(stats.commit_records, u64::from(WRITERS));
    assert!(
        stats.commits >= 1 && stats.commits < u64::from(WRITERS),
        "{WRITERS} requests must share fewer fsyncs, saw {}",
        stats.commits
    );
    assert!(stats.max_commit_records > 1);
    assert!(stats.records_per_commit() > 1.0);
    assert!(
        stats.durable_wait.max
            >= stats.durable_wait.total / u32::try_from(stats.durable_wait.calls.max(1)).unwrap()
    );
    coordinator.stop_background_committer().unwrap();
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn durability_stats_count_already_durable_and_explicit_sync() {
    let coordinator = open_arc("dur_stats_explicit");
    let lsn = coordinator
        .publish_group(&[put(4, 1, b"one")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    let before = coordinator.durability_stats();
    assert_eq!(before.commits, 0);

    coordinator.sync_through(lsn).unwrap();
    let token = coordinator.request_durable(lsn);
    coordinator.wait_durable(token).unwrap();
    // A second barrier on the same LSN is covered, not a new fsync.
    coordinator.sync_through(lsn).unwrap();

    let stats = coordinator.durability_stats();
    assert_eq!(stats.commits, 1);
    assert_eq!(stats.commit_records, 1);
    assert_eq!(stats.durable_requests, 1);
    assert_eq!(stats.durable_waits_already_durable, 1);
    assert_eq!(stats.durable_wait.calls, 0);
    assert_eq!(stats.sync_requests, 2);
    assert_eq!(stats.sync_coalesced, 1);
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn background_committer_batches_sequential_requests_into_one_commit() {
    let coordinator = open_arc("bg_batch");
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_millis(750),
            max_pending: u64::MAX,
        })
        .unwrap();

    let mut token = None;
    for node in 0..8u8 {
        let lsn = coordinator
            .publish_group(&[put(1, node, b"batch")])
            .map(|receipt| receipt.last_lsn)
            .unwrap();
        token = Some(coordinator.request_durable(lsn));
    }
    let token = token.unwrap();
    coordinator.wait_durable(token).unwrap();

    assert!(token.is_satisfied_by(coordinator.committed_lsn()));
    assert_eq!(coordinator.pending_count(), 0);
    // `background_commits` is bumped after the committer's sync returns,
    // which is after the durable boundary a waiter observes. Wait for the
    // counter instead of racing it.
    let counted = coordinator.clone();
    wait_until(
        move || counted.background_commits() >= 1,
        "background commit to be counted",
    );
    assert_eq!(
        coordinator.background_commits(),
        1,
        "sequential requests inside one window must coalesce into one group"
    );
    coordinator.stop_background_committer().unwrap();
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn background_committer_flushes_a_quiet_stream_on_the_interval() {
    let coordinator = open_arc("bg_quiet");
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_millis(100),
            max_pending: u64::MAX,
        })
        .unwrap();

    let lsn = coordinator
        .publish_group(&[put(2, 1, b"quiet")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    // No wait, no further request: the interval timer alone must flush it.
    let committed = coordinator.clone();
    wait_until(
        move || committed.committed_lsn() >= lsn,
        "quiet-stream interval flush",
    );
    // The committer bumps `background_commits` after its sync returns,
    // which is after the durable boundary observed above.
    let counted = coordinator.clone();
    wait_until(
        move || counted.background_commits() >= 1,
        "background commit to be counted",
    );
    // Idle timer ticks after the flush must not register as coalesced work.
    assert_eq!(coordinator.background_coalesced(), 0);
    let parks_before = coordinator.committer_parks.load(Ordering::Acquire);
    wait_until(
        {
            let coordinator = coordinator.clone();
            move || coordinator.committer_parks.load(Ordering::Acquire) >= parks_before + 2
        },
        "two idle interval ticks",
    );
    assert_eq!(
        coordinator.background_coalesced(),
        0,
        "idle ticks must not inflate the coalescing counter"
    );
    coordinator.stop_background_committer().unwrap();
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn background_committer_flushes_early_at_max_pending() {
    let coordinator = open_arc("bg_threshold");
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_secs(60),
            max_pending: 4,
        })
        .unwrap();

    // Publish only: no request_durable call, so the threshold crossing in
    // `publish` itself must be what wakes the committer.
    for node in 0..6u8 {
        coordinator
            .publish_group(&[put(3, node, b"burst")])
            .map(|receipt| receipt.last_lsn)
            .unwrap();
    }
    // The 60s interval cannot be the trigger; the pending bound must be.
    // The wake fires on the fourth publish and the committer flushes
    // through whatever is published by then, so later publishes may wait
    // for the next crossing or the interval; the bound's worth must not.
    let committed = coordinator.clone();
    wait_until(
        move || committed.committed_lsn() >= 4,
        "max-pending early flush",
    );
    // The committer bumps `background_commits` after its sync returns,
    // which is after the durable boundary observed above.
    let counted = coordinator.clone();
    wait_until(
        move || counted.background_commits() >= 1,
        "background commit to be counted",
    );
    assert_eq!(coordinator.background_coalesced(), 0);
    coordinator.stop_background_committer().unwrap();
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn background_committer_rejects_degenerate_config() {
    let coordinator = open_arc("bg_bad_config");
    let zero_interval = coordinator.start_background_committer(GroupCommitConfig {
        interval: Duration::ZERO,
        max_pending: 1,
    });
    assert_eq!(
        zero_interval.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    let zero_pending = coordinator.start_background_committer(GroupCommitConfig {
        interval: Duration::from_secs(1),
        max_pending: 0,
    });
    assert_eq!(
        zero_pending.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert!(!coordinator.has_background_committer());
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn stop_background_committer_flushes_pending_before_returning() {
    let coordinator = open_arc("bg_stop_flush");
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_secs(60),
            max_pending: u64::MAX,
        })
        .unwrap();

    let lsn = coordinator
        .publish_group(&[put(4, 1, b"final")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    let _ = coordinator.request_durable(lsn);
    coordinator.stop_background_committer().unwrap();

    assert!(
        coordinator.committed_lsn() >= lsn,
        "stop must flush the final pending group"
    );
    assert!(!coordinator.has_background_committer());
    wait_until(
        || coordinator.background_commits() >= 1,
        "background commit to be counted after stop",
    );
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn explicit_sync_through_remains_immediate_with_committer_running() {
    let coordinator = open_arc("bg_explicit_sync");
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_secs(60),
            max_pending: u64::MAX,
        })
        .unwrap();

    let lsn = coordinator
        .publish_group(&[put(5, 1, b"explicit")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    // The explicit barrier must not wait for the committer's 60s interval:
    // the committer cannot fire early here (max_pending is unbounded), so a
    // barrier that returns promptly and satisfies `lsn` can only have done
    // the commit itself.
    let started = std::time::Instant::now();
    coordinator.sync_through(lsn).unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "explicit barrier must not block on the background interval"
    );
    assert!(coordinator.committed_lsn() >= lsn);
    assert_eq!(
        coordinator.background_commits(),
        0,
        "an explicit barrier is not a background commit"
    );
    coordinator.stop_background_committer().unwrap();
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn wait_durable_without_committer_commits_directly() {
    let coordinator = open_arc("no_committer_wait");
    assert!(!coordinator.has_background_committer());
    let lsn = coordinator
        .publish_group(&[put(6, 1, b"direct")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    let token = coordinator.request_durable(lsn);
    coordinator.wait_durable(token).unwrap();
    assert!(coordinator.committed_lsn() >= lsn);
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn durability_token_reports_an_already_committed_boundary() {
    let coordinator = open_arc("token_committed");
    let lsn = coordinator
        .publish_group(&[put(7, 1, b"done")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    coordinator.sync().unwrap();
    let token = coordinator.request_durable(lsn);
    assert!(token.is_satisfied_by(coordinator.committed_lsn()));
    assert_eq!(token.lsn(), lsn);
}

#[test]
fn explicit_sync_advances_the_epoch_and_rearms_the_wake() {
    use std::sync::atomic::Ordering;

    let coordinator = open_arc("bg_epoch_explicit");
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_secs(60),
            max_pending: 4,
        })
        .unwrap();
    // Park first: on entry the committer checks pending itself, which would
    // flush the burst below and mask a missing epoch bump.
    wait_parked(&coordinator, 0);

    // Pretend a wake was already claimed for the current epoch. From here
    // only a commit that advances the epoch can re-arm the crossing; a
    // burst alone must not wake the committer.
    coordinator.threshold_notified_epoch.store(
        coordinator.commit_epoch.load(Ordering::Acquire),
        Ordering::Release,
    );

    let lsn = coordinator
        .publish_group(&[put(1, 10, b"mid")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    coordinator.sync_through(lsn).unwrap();
    assert_eq!(coordinator.background_commits(), 0);
    assert_eq!(coordinator.threshold_wakes.load(Ordering::Relaxed), 0);

    // The explicit commit above advanced the epoch, so this burst wakes it.
    for node in 20..24u8 {
        coordinator
            .publish_group(&[put(1, node, b"second")])
            .map(|receipt| receipt.last_lsn)
            .unwrap();
    }
    wait_until(
        {
            let committed = coordinator.clone();
            move || committed.background_commits() >= 1
        },
        "background flush after an explicit commit re-armed the wake",
    );

    coordinator.stop_background_committer().unwrap();
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn threshold_wakes_again_after_a_background_flush() {
    let coordinator = open_arc("bg_epoch_background");
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_secs(60),
            max_pending: 4,
        })
        .unwrap();

    for (burst, expected) in (0u64..2).enumerate() {
        let base = u8::try_from(burst).unwrap() * 10;
        for node in 0..4u8 {
            coordinator
                .publish_group(&[put(2, base + node, b"burst")])
                .map(|receipt| receipt.last_lsn)
                .unwrap();
        }
        wait_until(
            {
                let committed = coordinator.clone();
                let want = expected + 1;
                move || committed.background_commits() >= want
            },
            "background burst flush",
        );
    }
    assert_eq!(coordinator.background_commits(), 2);

    coordinator.stop_background_committer().unwrap();
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn commit_leaving_a_backlog_wakes_a_parked_committer() {
    use std::sync::atomic::Ordering;

    let coordinator = open_arc("bg_epoch_backlog");
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_secs(60),
            max_pending: 4,
        })
        .unwrap();
    // Let the committer park so that only an explicit wake can move it.
    wait_parked(&coordinator, 0);

    // Suppress the publish wake for this epoch, modelling publishers that
    // arrived during an fsync and read the pre-commit epoch.
    coordinator.threshold_notified_epoch.store(
        coordinator.commit_epoch.load(Ordering::Acquire),
        Ordering::Release,
    );
    let mut lsns = Vec::new();
    for node in 0..4u8 {
        lsns.push(
            coordinator
                .publish_group(&[put(3, node, b"window")])
                .map(|receipt| receipt.last_lsn)
                .unwrap(),
        );
    }
    // `publish` computes its wake inline, so this is exact: the suppressed
    // burst selected none. (`background_commits` alone could not prove that, as
    // a wrongly woken committer needs time to flush.)
    assert_eq!(
        coordinator.threshold_wakes.load(Ordering::Relaxed),
        0,
        "a suppressed burst must not select a threshold wake"
    );
    assert_eq!(
        coordinator.background_commits(),
        0,
        "a suppressed burst must not flush before the explicit commit"
    );

    // Commit the first half explicitly while publishers add four more
    // during the fsync (the journal lock is released for it). Those four
    // arrive after the sync captured its range, so four records remain
    // pending at the bound; the post-commit recheck, not a publish, must
    // wake the committer.
    let publisher = coordinator.clone();
    let during_fsync = std::sync::Once::new();
    *coordinator.fsync_hook.lock() = Some(Arc::new(move || {
        during_fsync.call_once(|| {
            for node in 4..8u8 {
                publisher.publish_group(&[put(3, node, b"window")]).unwrap();
            }
        });
        Ok(())
    }));
    coordinator.sync_through(lsns[3]).unwrap();
    *coordinator.fsync_hook.lock() = None;
    wait_until(
        {
            let committed = coordinator.clone();
            move || committed.background_commits() >= 1
        },
        "post-commit backlog wake",
    );
    assert_eq!(coordinator.pending_count(), 0);

    coordinator.stop_background_committer().unwrap();
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn start_during_stopping_is_a_noop() {
    let coordinator = open_arc("bg_start_stopping");
    // Simulate the join window: the slot is `Stopping` while the old worker
    // exits, before `stop_background_committer` has joined it.
    *coordinator.background.lock() = BackgroundState::Stopping;

    // The exiting worker must leave the transition to the stopper.
    coordinator.finish_background(None);
    assert!(matches!(
        *coordinator.background.lock(),
        BackgroundState::Stopping
    ));

    // A concurrent start must not spawn a second worker.
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_secs(60),
            max_pending: u64::MAX,
        })
        .unwrap();
    assert!(matches!(
        *coordinator.background.lock(),
        BackgroundState::Stopping
    ));
    assert!(!coordinator.has_background_committer());
    assert_eq!(coordinator.background_commits(), 0);

    // The stop path owns `Stopping -> Stopped` and still completes.
    coordinator.stop_background_committer().unwrap();
    assert!(matches!(
        *coordinator.background.lock(),
        BackgroundState::Stopped
    ));
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn worker_failure_is_surfaced_and_cleared_by_restart() {
    use std::sync::atomic::Ordering;

    let coordinator = open_arc("bg_failure_restart");
    coordinator.finish_background(Some(BackgroundFailure {
        kind: std::io::ErrorKind::Other,
        message: "boom".to_owned(),
    }));
    assert_eq!(
        coordinator.background_failure_message().as_deref(),
        Some("boom")
    );

    // A waiter must observe the terminal failure rather than block. The
    // failure check precedes publication validation by contract, so even a
    // never-published target reports the worker's failure, not InvalidInput.
    let error = coordinator
        .wait_durable(coordinator.request_durable(999))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
    assert!(error.to_string().contains("boom"));

    // A worker that died before committing can leave the notification epoch
    // equal to the current commit epoch. Without the start reset, the first
    // threshold wake after restart would be suppressed until the timer.
    coordinator.threshold_notified_epoch.store(
        coordinator.commit_epoch.load(Ordering::Acquire),
        Ordering::Release,
    );
    let parks_before = coordinator.committer_parks.load(Ordering::Acquire);
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_secs(60),
            max_pending: 1,
        })
        .unwrap();
    // Let the committer park before publishing: its entry-time pending check
    // would otherwise flush the burst and mask a suppressed wake.
    wait_parked(&coordinator, parks_before);
    assert!(coordinator.background_failure_detail().is_none());
    let lsn = coordinator
        .publish_group(&[put(5, 1, b"restart")])
        .map(|receipt| receipt.last_lsn)
        .unwrap();
    wait_until(
        {
            let committed = coordinator.clone();
            move || committed.committed_lsn() >= lsn
        },
        "first threshold wake after a restart",
    );
    coordinator
        .wait_durable(coordinator.request_durable(lsn))
        .unwrap();
    assert!(coordinator.committed_lsn() >= lsn);

    coordinator.stop_background_committer().unwrap();
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn wait_durable_unpublished_target_has_a_stable_error() {
    // Without a committer the call falls through to `sync_through`.
    let coordinator = open_arc("bg_unpublished_none");
    let error = coordinator
        .wait_durable(coordinator.request_durable(1234))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("has not been published"));
    fs::remove_file(coordinator.path()).unwrap();

    // With a committer the unpublished target is rejected under the lock.
    let coordinator = open_arc("bg_unpublished_committer");
    coordinator
        .start_background_committer(GroupCommitConfig {
            interval: Duration::from_secs(60),
            max_pending: u64::MAX,
        })
        .unwrap();
    let error = coordinator
        .wait_durable(coordinator.request_durable(1234))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert!(error.to_string().contains("has not been published"));
    coordinator.stop_background_committer().unwrap();
    fs::remove_file(coordinator.path()).unwrap();
}

#[test]
fn claim_retries_when_a_commit_lands_between_claim_and_recheck() {
    let coordinator = open_arc("bg_claim_race");
    let mut fired = false;
    let won = coordinator.claim_threshold_wake_with(|| {
        if !fired {
            fired = true;
            coordinator.commit_epoch.fetch_add(1, Ordering::AcqRel);
        }
    });
    // The commit invalidated the first claim; the retry claims the new
    // epoch, so the wake is not suppressed.
    assert!(won);
    assert_eq!(
        coordinator.threshold_notified_epoch.load(Ordering::Acquire),
        coordinator.commit_epoch.load(Ordering::Acquire)
    );
    // Same epoch again: exactly one wake per epoch.
    assert!(!coordinator.claim_threshold_wake());
    fs::remove_file(coordinator.path()).unwrap();
}
/// A shared segment with tagged groups spread across all pools.
fn shared_journal_with_groups(label: &str, groups: u8) -> (Journal, std::path::PathBuf) {
    use crate::layout::ShardType;
    let path = temp_path(label);
    let _ = fs::remove_file(&path);
    let (mut journal, _) = Journal::open_shared(&path).unwrap();
    for i in 0..groups {
        let first = ShardType::ALL[usize::from(i)
            .checked_rem(ShardType::ALL.len())
            .expect("pool list is non-empty")];
        let second = ShardType::ALL[usize::from(i)
            .checked_add(1)
            .expect("index fits in usize")
            .checked_rem(ShardType::ALL.len())
            .expect("pool list is non-empty")];
        journal
            .append_group_tagged_with_sequence(
                &[
                    (first, put(1, i, b"first-frame")),
                    (second, put(2, i, b"second-frame")),
                ],
                None,
            )
            .unwrap();
    }
    journal.make_durable().unwrap();
    (journal, path)
}

fn directory_of_file(path: &std::path::Path) -> Vec<super::GroupMark> {
    super::marks_from_scan(&Journal::scan_read_only(path).unwrap())
}

/// The directory built on append, and the one built when reopening, must
/// both equal what a scan of the file finds.
#[test]
fn group_directory_matches_a_scan_of_the_file() {
    let (journal, path) = shared_journal_with_groups("dir_matches_scan", 9);
    assert!(journal.directory_matches_file());
    assert_eq!(journal.groups, directory_of_file(&path));
    drop(journal);
    let (reopened, _) = Journal::open_shared(&path).unwrap();
    assert!(reopened.directory_matches_file());
    assert_eq!(reopened.groups, directory_of_file(&path));
    fs::remove_file(&path).unwrap();
}

/// Reclaiming through the directory must leave exactly the bytes the
/// full-scan reclaim leaves, report the same result, and keep appends and a
/// later reclaim working.
#[test]
fn directory_reclaim_writes_the_same_file_as_the_scan_reclaim() {
    // Groups carry two LSNs each, so LSN 7 ends the fourth group.
    for covered in [0_u64, 1, 6, 7, 8, 17, 18] {
        let (mut by_directory, dir_path) =
            shared_journal_with_groups(&format!("reclaim_dir_{covered}"), 9);
        let (mut by_scan, scan_path) =
            shared_journal_with_groups(&format!("reclaim_scan_{covered}"), 9);
        let expected = by_scan.reclaim_through_scan(covered).unwrap();
        let actual = by_directory.reclaim_through(covered).unwrap();
        assert_eq!(
            (actual.retained_groups, actual.reclaimed_bytes),
            (expected.retained_groups, expected.reclaimed_bytes),
            "covered {covered}"
        );
        assert_eq!(
            fs::read(&dir_path).unwrap(),
            fs::read(&scan_path).unwrap(),
            "covered {covered}: reclaimed file"
        );
        assert_eq!(by_directory.groups, by_scan.groups, "covered {covered}");
        assert!(by_directory.directory_matches_file());
        assert_eq!(by_directory.groups, directory_of_file(&dir_path));

        // The handle keeps working: append to both, then reclaim again.
        for journal in [&mut by_directory, &mut by_scan] {
            journal
                .append_group_tagged_with_sequence(
                    &[(crate::layout::ShardType::State, put(3, 9, b"after"))],
                    None,
                )
                .unwrap();
            journal.make_durable().unwrap();
        }
        assert_eq!(
            fs::read(&dir_path).unwrap(),
            fs::read(&scan_path).unwrap(),
            "covered {covered}: after append"
        );
        let next_covered = by_directory.next_lsn.saturating_sub(2);
        let again_expected = by_scan.reclaim_through_scan(next_covered).unwrap();
        let again_actual = by_directory.reclaim_through(next_covered).unwrap();
        assert_eq!(
            (again_actual.retained_groups, again_actual.reclaimed_bytes),
            (
                again_expected.retained_groups,
                again_expected.reclaimed_bytes
            ),
            "covered {covered}: second"
        );
        assert_eq!(
            fs::read(&dir_path).unwrap(),
            fs::read(&scan_path).unwrap(),
            "covered {covered}: second reclaim"
        );
        drop((by_directory, by_scan));
        // A reopen after the reclaim recovers the same groups.
        let (reopened, _) = Journal::open_shared(&dir_path).unwrap();
        assert_eq!(reopened.groups, directory_of_file(&dir_path));
        fs::remove_file(&dir_path).unwrap();
        fs::remove_file(&scan_path).unwrap();
    }
}

/// A directory that disagrees with the file must not be trusted: reclaim
/// falls back to the scan, gets the right answer, and repairs the directory.
#[test]
fn a_stale_directory_falls_back_to_the_scan() {
    let (mut journal, path) = shared_journal_with_groups("dir_stale", 6);
    journal.groups.pop();
    assert!(!journal.directory_matches_file());
    let reclaimed = journal.reclaim_through(5).unwrap();
    assert_eq!(reclaimed.retained_groups, 4);
    assert!(journal.directory_matches_file());
    assert_eq!(journal.groups, directory_of_file(&path));
    fs::remove_file(&path).unwrap();
}

/// The boundary the directory yields must equal the one a scan of the file
/// yields, for every coverage combination.
#[test]
fn directory_boundary_equals_the_scan_boundary() {
    use crate::layout::ShardType;
    use std::collections::HashMap;
    let (journal, path) = shared_journal_with_groups("dir_boundary", 12);
    let scan = Journal::scan_read_only(&path).unwrap();
    let by_scan = |covered: &HashMap<ShardType, u64>| {
        let mut boundary = None;
        'groups: for group in &scan.groups {
            for entry in &group.entries {
                match entry.pool {
                    pool if covered.get(&pool).is_some_and(|lsn| *lsn >= group.last_lsn) => {}
                    _ => break 'groups,
                }
            }
            boundary = Some(group.last_lsn);
        }
        boundary
    };
    let levels = [None, Some(0_u64), Some(6), Some(13), Some(24)];
    for state in levels {
        for event_dag in levels {
            for edges in levels {
                let mut covered = HashMap::new();
                for (pool, level) in [
                    (ShardType::State, state),
                    (ShardType::EventDag, event_dag),
                    (ShardType::ServerInfo, edges),
                ] {
                    if let Some(lsn) = level {
                        covered.insert(pool, lsn);
                    }
                }
                let from_directory = match journal.shared_reclaim_boundary(&covered) {
                    super::SharedBoundary::Through(lsn, _) => Some(lsn),
                    super::SharedBoundary::NothingCovered | super::SharedBoundary::Untrusted => {
                        None
                    }
                };
                assert_eq!(from_directory, by_scan(&covered), "coverage {covered:?}");
            }
        }
    }
    fs::remove_file(&path).unwrap();
}
/// The boundary stops at the first group whose pool has not reported coverage
/// through it, and names that pool.
#[test]
fn a_pool_without_coverage_stops_the_boundary() {
    use super::{boundary_through, GroupMark};
    use crate::layout::ShardType;
    use std::collections::HashMap;
    let mark = |last_lsn: u64| GroupMark {
        sequence: last_lsn,
        first_lsn: last_lsn,
        last_lsn,
        end_offset: last_lsn * 100,
        pools: 1,
    };
    let groups = [mark(1), mark(2), mark(3)];
    let covered = HashMap::from([(ShardType::State, 99_u64)]);
    assert_eq!(boundary_through(&groups, &covered), Some((3, None)));
    // A pool that has not reported blocks its group.
    assert_eq!(boundary_through(&groups[..1], &HashMap::new()), None);
    // With a prefix covered, the blocking pool is named: group 2's State
    // coverage (1) does not reach it.
    let partial = HashMap::from([(ShardType::State, 1_u64)]);
    assert_eq!(
        boundary_through(&groups, &partial),
        Some((1, Some(ShardType::State)))
    );
}

/// A directory whose offsets make the retained suffix start mid-group must
/// not fail the reclaim: the suffix check errors, and the scan path decides.
#[test]
fn a_misaligned_directory_falls_back_to_the_scan_instead_of_failing() {
    let (mut broken, broken_path) = shared_journal_with_groups("dir_misaligned", 6);
    let (mut reference, reference_path) = shared_journal_with_groups("dir_reference", 6);
    // Keep the last group ending at the file length (so the directory is
    // trusted) but point an earlier group's end into the middle of a group.
    let true_end = broken.groups[1].end_offset;
    assert!(
        directory_of_file(&broken_path)
            .iter()
            .any(|mark| mark.end_offset == true_end),
        "groups[1] must end on a real group boundary before it is corrupted"
    );
    broken.groups[1].end_offset += 1;
    assert!(
        !directory_of_file(&broken_path)
            .iter()
            .any(|mark| mark.end_offset == broken.groups[1].end_offset),
        "the corrupted end must not be a real group boundary"
    );
    assert!(broken.directory_matches_file());
    let actual = broken.reclaim_through(5).unwrap();
    let expected = reference.reclaim_through_scan(5).unwrap();
    assert_eq!(
        (actual.retained_groups, actual.reclaimed_bytes),
        (expected.retained_groups, expected.reclaimed_bytes)
    );
    assert_eq!(
        fs::read(&broken_path).unwrap(),
        fs::read(&reference_path).unwrap()
    );
    assert!(broken.directory_matches_file());
    assert_eq!(broken.groups, directory_of_file(&broken_path));
    fs::remove_file(&broken_path).unwrap();
    fs::remove_file(&reference_path).unwrap();
}
/// The directory's accounting follows appends and reclaims, and its worst
/// case is what the format allows.
#[test]
fn group_directory_accounting_follows_appends_and_reclaims() {
    use super::{GroupDirectoryStats, GroupMark};
    let (journal, path) = shared_journal_with_groups("dir_accounting", 9);
    let stats = journal.directory_stats();
    assert_eq!(stats.groups, 9);
    assert!(stats.allocated_bytes >= 9 * std::mem::size_of::<GroupMark>() as u64);
    drop(journal);
    let (mut journal, _) = Journal::open_shared(&path).unwrap();
    assert_eq!(journal.directory_stats().groups, 9);
    journal.reclaim_through(10).unwrap();
    assert_eq!(journal.directory_stats().groups, 4);
    // A segment full of the smallest possible groups: a bounded, modest
    // number of entries.
    assert!(GroupDirectoryStats::worst_case_groups() > 0);
    assert!(GroupDirectoryStats::worst_case_bytes() < (1 << 30));
    fs::remove_file(&path).unwrap();
}

#[test]
fn collection_version_advances_with_each_publish() {
    use crate::layout::ShardType;

    let dir = ReplayTestDir::new("collection_version_publish");
    let (journal, scan) = Journal::open_shared(dir.0.join("shared.wal")).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    coordinator.enable_publish_signal().unwrap();
    assert_eq!(
        coordinator.collection_version(ShardType::State, &[7; 16]),
        0,
        "an unwritten collection has no version"
    );
    let first = coordinator
        .publish_group_tagged(ShardType::State, &[put(7, 1, b"one")])
        .unwrap();
    assert_eq!(
        coordinator.collection_version(ShardType::State, &[7; 16]),
        first.last_lsn
    );
    let second = coordinator
        .publish_group_tagged(ShardType::State, &[put(7, 2, b"two")])
        .unwrap();
    assert_eq!(
        coordinator.collection_version(ShardType::State, &[7; 16]),
        second.last_lsn
    );
    assert_eq!(
        coordinator.collection_version(ShardType::EventDag, &[7; 16]),
        0,
        "the same collection id in another pool is independent"
    );
}

#[test]
fn collection_version_is_recovered_from_the_segment() {
    use crate::layout::ShardType;

    let dir = ReplayTestDir::new("collection_version_recovery");
    let path = dir.0.join("shared.wal");
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    coordinator.enable_publish_signal().unwrap();
    let receipt = coordinator
        .publish_group_tagged(ShardType::ServerInfo, &[put(9, 1, b"edge")])
        .unwrap();
    coordinator.sync().unwrap();
    drop(coordinator);

    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let recovered = JournalCoordinator::new(journal, &scan);
    assert_eq!(
        recovered.collection_version(ShardType::ServerInfo, &[9; 16]),
        receipt.last_lsn,
        "a retained group's collection version survives a reopen"
    );
}

#[test]
fn expectations_are_staged_and_discarded_with_the_transaction() {
    use super::CollectionExpectation;
    use crate::layout::ShardType;

    let stage = TxnStage::new();
    assert!(
        stage.expectations().is_empty(),
        "a fresh stage must not carry any expectations"
    );
    stage
        .stage_expectation(ShardType::State, [4; 16], 42)
        .unwrap();
    assert_eq!(
        stage.expectations(),
        vec![CollectionExpectation {
            pool: ShardType::State,
            collection_id: [4; 16],
            expected: 42,
        }]
    );
    stage.discard();
    assert!(
        stage.expectations().is_empty(),
        "discard drops staged expectations"
    );
}

#[test]
fn conflicting_collection_expectations_are_rejected_but_synthetic_zero_is_ignored() {
    use crate::layout::ShardType;

    let stage = TxnStage::new();
    stage
        .stage_expectation(ShardType::State, [4; 16], 42)
        .unwrap();
    // A later staged-view read can report a synthetic zero; it must not
    // replace the original precondition.
    stage
        .stage_expectation(ShardType::State, [4; 16], 0)
        .unwrap();
    assert_eq!(stage.expectations().len(), 1);
    assert_eq!(stage.expectations()[0].expected, 42);

    // A second real token is a conflict, not something to silently drop.
    let error = stage
        .stage_expectation(ShardType::State, [4; 16], 43)
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(stage.expectations()[0].expected, 42);
}

#[test]
fn stale_expectations_reject_the_publish_without_appending() {
    use super::{CollectionExpectation, StaleVersion};
    use crate::layout::ShardType;

    let dir = ReplayTestDir::new("stale_expectation");
    let (journal, scan) = Journal::open_shared(dir.0.join("shared.wal")).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    coordinator.enable_publish_signal().unwrap();

    let first = coordinator
        .publish_group_tagged(ShardType::State, &[put(7, 1, b"one")])
        .unwrap();
    let matching = CollectionExpectation {
        pool: ShardType::State,
        collection_id: [7; 16],
        expected: first.last_lsn,
    };
    let second = coordinator
        .publish_group_tagged_checked(ShardType::State, &[put(7, 2, b"two")], &[matching])
        .unwrap();
    assert_eq!(
        coordinator.collection_version(ShardType::State, &[7; 16]),
        second.last_lsn
    );

    // The first version is now stale; a second commit built on it must be
    // rejected without appending, leaving the clock at the second group.
    let error = coordinator
        .publish_group_tagged_checked(
            ShardType::State,
            &[put(7, 3, b"three")],
            &[CollectionExpectation {
                pool: ShardType::State,
                collection_id: [7; 16],
                expected: first.last_lsn,
            }],
        )
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    let conflict = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<StaleVersion>())
        .expect("stale-version payload");
    assert_eq!(conflict.expected, first.last_lsn);
    assert_eq!(conflict.actual, second.last_lsn);
    assert_eq!(
        coordinator.collection_version(ShardType::State, &[7; 16]),
        second.last_lsn,
        "a rejected publish must not advance the clock"
    );
}

// ---- Removal mutation framing and the downgrade boundary ----
//
// A build that predates `Mutation::RemoveRecord` reads kind byte 3 as an
// unknown kind. These tests pin what that looks like on the decode side: a
// frame with valid checksums but an unrecognized or malformed kind is an
// error, never silently skipped, so an older binary refuses the journal
// instead of dropping committed removals.

fn framed(lsn: u64, mutation: &Mutation) -> Vec<u8> {
    let mut buf = Vec::new();
    super::encode_mutation(lsn, crate::layout::ShardType::State, mutation, &mut buf).unwrap();
    buf
}

/// Overwrite the frame's kind byte and recompute its trailing checksum so only
/// the kind is wrong.
fn with_kind_and_valid_crc(mut frame: Vec<u8>, kind: u8) -> Vec<u8> {
    frame[super::MF_KIND.start] = kind;
    let body_end = frame.len().saturating_sub(super::FRAME_TRAILER_LEN);
    let mut crc = crc32fast::Hasher::new();
    crc.update(&frame[..body_end]);
    frame[body_end..].copy_from_slice(&crc.finalize().to_le_bytes());
    frame
}

fn removal(collection: u8, node: u8) -> Mutation {
    Mutation::RemoveRecord {
        collection_id: [collection; 16],
        node_id: [node; 16],
    }
}

#[test]
fn a_removal_mutation_round_trips_through_encode_and_decode() {
    let frame = framed(7, &removal(0x11, 0x22));
    let entries = super::decode_mutations(&frame, 7, 1, 0).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].mutation, removal(0x11, 0x22));
    assert_eq!(entries[0].pool, crate::layout::ShardType::State);
}

#[test]
fn a_checksummed_frame_with_an_unknown_kind_is_rejected_not_skipped() {
    let frame = with_kind_and_valid_crc(framed(7, &removal(0x11, 0x22)), 9);
    let error = super::decode_mutations(&frame, 7, 1, 0).unwrap_err();
    assert!(
        error.to_string().contains("unknown or malformed"),
        "an unrecognized kind must fail the decode: {error}"
    );
}

#[test]
fn a_removal_frame_must_carry_a_node_id_and_no_payload() {
    // Kind 3 with a zero node id is malformed.
    let zero_node = with_kind_and_valid_crc(framed(7, &removal(0x11, 0x00)), 3);
    assert!(super::decode_mutations(&zero_node, 7, 1, 0).is_err());

    // A Put frame relabelled as kind 3 carries a payload, which a removal must not.
    let put = Mutation::Put {
        collection_id: [0x11; 16],
        node_id: [0x22; 16],
        payload: b"payload".to_vec(),
    };
    let relabelled = with_kind_and_valid_crc(framed(7, &put), 3);
    assert!(super::decode_mutations(&relabelled, 7, 1, 0).is_err());
}

/// The segment rewrite renames the rebuilt file over the journal and then syncs
/// the directory. A failed directory sync after the rename leaves the new
/// segment in place with its rename possibly not durable, so the handle must
/// refuse further appends rather than acknowledge writes it cannot place.
#[test]
fn a_failed_directory_sync_after_the_rewrite_poisons_the_journal() {
    let dir = ReplayTestDir::new("rewrite_dirsync");
    let path = dir.journal_path();
    let (mut journal, _) = Journal::open(&path).unwrap();
    let first = journal.commit_group(&[put(1, 1, b"first")]).unwrap();
    let second = journal.commit_group(&[put(1, 2, b"second")]).unwrap();

    crate::shard::fail_directory_sync_after(&dir.0, 0);
    journal
        .reclaim_through(first.last_lsn)
        .expect_err("the rewrite reports the failed directory sync");
    crate::shard::clear_directory_sync_failure(&dir.0);

    journal
        .commit_group(&[put(1, 3, b"third")])
        .expect_err("a poisoned handle acknowledges nothing");
    journal
        .reclaim_through(first.last_lsn)
        .expect_err("a poisoned handle must not rewrite the segment either");
    assert!(!path.with_extension("rotate").exists(), "no temp file left");
    drop(journal);

    // Whichever segment the crash leaves, it opens, and the group the rewrite
    // retained is intact.
    let (_journal, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
    assert_eq!(scan.groups[0].last_lsn, second.last_lsn);
}

/// A crash after the temp file is written but before it is renamed leaves the
/// old segment authoritative and a stray temp file. Opening must ignore the
/// temp, and the next rewrite must replace it.
#[test]
fn a_stray_rewrite_temp_file_does_not_disturb_the_segment() {
    let dir = ReplayTestDir::new("rewrite_stray_temp");
    let path = dir.journal_path();
    let (mut journal, _) = Journal::open(&path).unwrap();
    let first = journal.commit_group(&[put(1, 1, b"first")]).unwrap();
    let second = journal.commit_group(&[put(1, 2, b"second")]).unwrap();
    drop(journal);

    fs::write(
        path.with_extension("rotate"),
        b"half-written rebuilt segment",
    )
    .unwrap();

    let (mut journal, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 2, "the old segment is whole");
    assert_eq!(scan.groups[1].last_lsn, second.last_lsn);

    journal.reclaim_through(first.last_lsn).unwrap();
    assert!(
        !path.with_extension("rotate").exists(),
        "the rewrite replaced the stray temp file"
    );
    drop(journal);
    let (_journal, scan) = Journal::open(&path).unwrap();
    assert_eq!(scan.groups.len(), 1);
}

/// A crash between the rename and the directory sync leaves either the old or
/// the new segment on disk. Both must open, and numbering must continue from
/// the same point either way, so no LSN is handed out twice.
#[test]
fn either_segment_a_rewrite_crash_leaves_opens_and_numbers_consistently() {
    let dir = ReplayTestDir::new("rewrite_either");
    let path = dir.journal_path();
    let (mut journal, _) = Journal::open(&path).unwrap();
    let first = journal.commit_group(&[put(1, 1, b"first")]).unwrap();
    let second = journal.commit_group(&[put(1, 2, b"second")]).unwrap();
    let old_image = fs::read(&path).unwrap();

    journal.reclaim_through(first.last_lsn).unwrap();
    drop(journal);
    let new_image = fs::read(&path).unwrap();
    assert_ne!(old_image, new_image, "the rewrite changed the file");

    let mut next_lsns = Vec::new();
    for (name, image, groups) in [("old", &old_image, 2), ("new", &new_image, 1)] {
        fs::write(&path, image).unwrap();
        let (mut journal, scan) = Journal::open(&path).unwrap();
        assert_eq!(scan.groups.len(), groups, "{name} segment");
        assert_eq!(scan.groups.last().unwrap().last_lsn, second.last_lsn);
        let third = journal.commit_group(&[put(1, 3, b"third")]).unwrap();
        next_lsns.push(third.first_lsn);
    }
    assert_eq!(
        next_lsns[0], next_lsns[1],
        "numbering continues identically"
    );
    assert_eq!(next_lsns[0], second.last_lsn.saturating_add(1));
}

/// The original lookup: one pass over every staged mutation. Kept as the
/// reference the incremental index must agree with.
fn scan_lookup(
    mutations: &[Mutation],
    collection_id: &[u8; 16],
    node_ids: &[[u8; 16]],
) -> Vec<super::StagedLookup> {
    use super::StagedLookup;
    use std::collections::{HashMap, HashSet};

    let wanted: HashSet<[u8; 16]> = node_ids.iter().copied().collect();
    let mut newest: HashMap<[u8; 16], (usize, Option<&Vec<u8>>)> = HashMap::new();
    let mut last_delete: Option<usize> = None;
    for (position, mutation) in mutations.iter().enumerate() {
        match mutation {
            Mutation::Put {
                collection_id: staged,
                node_id,
                payload,
            } if staged == collection_id && wanted.contains(node_id) => {
                newest.insert(*node_id, (position, Some(payload)));
            }
            Mutation::RemoveRecord {
                collection_id: staged,
                node_id,
            } if staged == collection_id && wanted.contains(node_id) => {
                newest.insert(*node_id, (position, None));
            }
            Mutation::DeleteCollection {
                collection_id: staged,
            } if staged == collection_id => last_delete = Some(position),
            _ => {}
        }
    }
    node_ids
        .iter()
        .map(|node_id| match (newest.get(node_id), last_delete) {
            (Some((position, _)), Some(delete)) if *position < delete => StagedLookup::Deleted,
            (Some((_, Some(payload))), _) => StagedLookup::Put((*payload).clone()),
            (Some((_, None)), _) | (None, Some(_)) => StagedLookup::Deleted,
            (None, None) => StagedLookup::Absent,
        })
        .collect()
}

#[test]
fn staged_lookup_index_matches_a_full_scan() {
    use crate::layout::ShardType;
    use std::collections::HashSet;

    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |bound: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % u64::try_from(bound).unwrap()).unwrap()
    };
    let pool = ShardType::EventDag;
    let pool_position = pool.index();
    let ids: Vec<[u8; 16]> = (0..12_u8).map(|n| [n; 16]).collect();
    let collections = [[0xa0_u8; 16], [0xb0_u8; 16]];
    let stage = TxnStage::new();

    for step in 0..600_u32 {
        let collection = collections[next(2)];
        let id = ids[next(12)];
        match next(8) {
            0..=2 => stage
                .stage_put(pool, collection, id, step.to_le_bytes().to_vec())
                .unwrap(),
            3 => stage.stage_remove_record(pool, collection, id).unwrap(),
            4 => stage.stage_delete_collection(pool, collection).unwrap(),
            5 => stage
                .stage_puts(pool, collection, &[(id, vec![1]), (ids[next(12)], vec![2])])
                .unwrap(),
            // These two rewrite the staged vector and must invalidate the index.
            6 => stage
                .forget_staged_records(pool, collection, &HashSet::from([id]))
                .unwrap(),
            _ => stage
                .stage_removals_normalized(pool, collection, &[(id, 0)], &[id])
                .unwrap(),
        }
        let mutations = stage.snapshot_mutations()[pool_position].clone();
        for collection in &collections {
            assert_eq!(
                stage.lookup_many(pool, collection, &ids),
                scan_lookup(&mutations, collection, &ids),
                "step {step}"
            );
        }
    }

    stage.discard();
    assert_eq!(stage.state(), TxnStageState::Discarded);
}

#[test]
fn inactive_stage_rejects_every_staging_call_without_changing_state() {
    use crate::layout::ShardType;

    let stage = TxnStage::new();
    stage
        .stage_put(ShardType::State, [1; 16], [1; 16], b"v".to_vec())
        .unwrap();
    stage.discard();
    assert_eq!(stage.state(), TxnStageState::Discarded);

    assert!(stage.ensure_capacity(1).is_err());
    assert!(stage
        .stage_remove_record(ShardType::State, [1; 16], [1; 16])
        .is_err());
    assert!(stage
        .stage_remove_records(ShardType::State, [1; 16], &[[1; 16]])
        .is_err());
    assert!(stage
        .forget_staged_record(ShardType::State, [1; 16], [1; 16])
        .is_err());
    // An empty removal batch is a no-op even on an inactive stage.
    stage
        .stage_remove_records(ShardType::State, [1; 16], &[])
        .unwrap();
    assert!(stage.is_empty(), "value should be empty");
}

#[test]
fn stage_budget_is_enforced_and_released_by_forgetting() {
    use crate::layout::ShardType;

    // Each removal marker is charged 64 bytes.
    let stage = TxnStage::with_limit(64 * 3);
    stage
        .stage_remove_records(ShardType::State, [1; 16], &[[1; 16], [2; 16], [3; 16]])
        .unwrap();
    // The stage is exactly full: more of either shape is refused and nothing
    // is staged on failure.
    assert!(stage
        .stage_remove_records(ShardType::State, [1; 16], &[[4; 16]])
        .is_err());
    assert!(stage
        .stage_remove_record(ShardType::State, [1; 16], [4; 16])
        .is_err());
    assert!(stage.ensure_capacity(1).is_err());
    assert_eq!(
        stage.snapshot_mutations()[0..]
            .iter()
            .map(Vec::len)
            .sum::<usize>(),
        3
    );

    // Forgetting one staged key releases its budget for reuse.
    stage
        .forget_staged_record(ShardType::State, [1; 16], [2; 16])
        .unwrap();
    stage.ensure_capacity(64).unwrap();
    stage
        .stage_remove_record(ShardType::State, [1; 16], [4; 16])
        .unwrap();
    assert_eq!(
        stage
            .snapshot_mutations()
            .iter()
            .map(Vec::len)
            .sum::<usize>(),
        3
    );
}

#[test]
fn publish_refuses_cross_pool_stage_without_a_shared_coordinator() {
    use crate::layout::ShardType;

    let first_path = temp_path("txn_stage_split_a");
    let second_path = temp_path("txn_stage_split_b");
    let _ = fs::remove_file(&first_path);
    let _ = fs::remove_file(&second_path);
    let (first_journal, first_scan) = Journal::open_shared(&first_path).unwrap();
    let (second_journal, second_scan) = Journal::open_shared(&second_path).unwrap();
    let first = JournalCoordinator::new(first_journal, &first_scan);
    let second = JournalCoordinator::new(second_journal, &second_scan);

    let stage = TxnStage::new();
    stage
        .stage_put(ShardType::EventDag, [1; 16], [1; 16], b"e".to_vec())
        .unwrap();
    stage
        .stage_put(ShardType::State, [2; 16], [2; 16], b"s".to_vec())
        .unwrap();
    let mut coordinators: [Option<&JournalCoordinator>; ShardType::ALL.len()] =
        ShardType::ALL.map(|_| None);
    coordinators[ShardType::EventDag as usize] = Some(&first);
    coordinators[ShardType::State as usize] = Some(&second);
    let error = stage.publish(coordinators).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(stage.state(), TxnStageState::Active);

    let _ = fs::remove_file(first_path);
    let _ = fs::remove_file(second_path);
}

#[test]
fn publish_reports_a_staged_pool_with_no_journal() {
    use crate::layout::ShardType;

    let path = temp_path("txn_stage_unconnected");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);

    let stage = TxnStage::new();
    stage
        .stage_put(ShardType::State, [1; 16], [1; 16], b"s".to_vec())
        .unwrap();
    // Some other pool is journaled, but the touched pool is not.
    let mut coordinators: [Option<&JournalCoordinator>; ShardType::ALL.len()] =
        ShardType::ALL.map(|_| None);
    coordinators[ShardType::EventDag as usize] = Some(&coordinator);
    let error = stage.publish(coordinators).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);

    // With journaling disabled everywhere the stage is simply published.
    let no_journal = TxnStage::new();
    no_journal
        .stage_put(ShardType::State, [1; 16], [1; 16], b"s".to_vec())
        .unwrap();
    no_journal.publish(ShardType::ALL.map(|_| None)).unwrap();
    assert_eq!(no_journal.state(), TxnStageState::Published);
    let _ = fs::remove_file(path);
}

#[test]
fn shared_wal_lock_refuses_a_directory_that_is_not_a_database_root() {
    let dir = ReplayTestDir::new("wal_lock_not_root");
    let Err(error) = super::SharedWalLock::acquire(&dir.0) else {
        panic!("a plain directory must not be lockable as a database root");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("not an mtxdb database root"));
}

/// Publish one tagged group and return its last LSN, with its frame
/// materialized so reclaim can consider it.
fn publish_for(coordinator: &JournalCoordinator, pool: crate::layout::ShardType, byte: u8) -> u64 {
    let receipt = coordinator
        .publish_group_tagged(pool, &[put(byte, byte, b"x")])
        .unwrap();
    coordinator.transaction_materialized(receipt.first_lsn);
    receipt.last_lsn
}

fn reclaimed_marks(coordinator: &JournalCoordinator) -> [u64; 3] {
    use crate::layout::ShardType;
    ShardType::ALL.map(|pool| coordinator.reclaimed_history_through(pool))
}

/// The version table a coverage claim carries is snapshotted through exactly
/// the claimed LSN, so a group published after that boundary is never claimed
/// as durable in the delta batch.
#[test]
fn collection_versions_through_stops_at_the_covered_boundary() {
    use crate::layout::ShardType::{EventDag, State};
    let path = temp_path("versions_boundary");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    let first = publish_for(&coordinator, State, 1);
    let second = publish_for(&coordinator, State, 1);
    let later = publish_for(&coordinator, EventDag, 2);
    coordinator.sync().unwrap();
    assert!(first < second && second < later);

    assert_eq!(
        coordinator.collection_versions_through(State, first),
        Vec::new(),
        "the only known state version is the later write, above the boundary"
    );
    assert_eq!(
        coordinator.collection_versions_through(State, second),
        vec![([1; 16], second)]
    );
    assert_eq!(
        coordinator.collection_versions_through(EventDag, second),
        Vec::new(),
        "another pool's group is never claimed through this pool's boundary"
    );
    fs::remove_file(path).unwrap();
}

/// A reclaim records, per pool, only the history it removed, never the coverage a
/// pool reported, and the marks only grow: a later rewrite that drops nothing of
/// a pool's still carries that pool's mark forward. They live in the header, so
/// they survive a reopen.
#[test]
fn reclaimed_history_marks_record_only_removed_history_and_only_grow() {
    use crate::layout::ShardType::{EventDag, ServerInfo, State};
    let path = temp_path("reclaimed_history_marks");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    assert_eq!(
        reclaimed_marks(&coordinator),
        [0; 3],
        "a fresh journal has reclaimed nothing"
    );

    let first = [
        publish_for(&coordinator, State, 1),
        publish_for(&coordinator, EventDag, 2),
        publish_for(&coordinator, State, 3),
        publish_for(&coordinator, EventDag, 4),
    ];
    coordinator.sync().unwrap();
    // State reports far more than will be removed; EventDag only its first group.
    coordinator.report_pool_coverage(State, first[3]);
    coordinator.report_pool_coverage(EventDag, first[1]);
    assert!(coordinator.reclaim_shared().unwrap().is_some());
    // The cut falls before EventDag's second group: the first three go.
    assert_eq!(
        reclaimed_marks(&coordinator),
        [first[2], first[1], 0],
        "State's mark is its newest removed group, not its reported coverage"
    );

    // Only EventDag writes next. The rewrite removes EventDag groups and none of
    // State's, so State's mark must be carried, not lowered or reset.
    let second = [
        publish_for(&coordinator, EventDag, 5),
        publish_for(&coordinator, EventDag, 6),
    ];
    coordinator.sync().unwrap();
    coordinator.report_pool_coverage(EventDag, second[0]);
    assert!(coordinator.reclaim_shared().unwrap().is_some());
    let expected = [first[2], second[0], 0];
    assert_eq!(reclaimed_marks(&coordinator), expected);
    // Nothing more to remove: the marks do not move.
    coordinator.report_pool_coverage(EventDag, second[0]);
    let _ = coordinator.reclaim_shared().unwrap();
    assert_eq!(reclaimed_marks(&coordinator), expected);
    drop(coordinator);

    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let reopened = JournalCoordinator::new(journal, &scan);
    assert_eq!(
        reclaimed_marks(&reopened),
        expected,
        "marks survive a reopen"
    );
    assert_eq!(reopened.reclaimed_history_through(ServerInfo), 0);
    fs::remove_file(path).unwrap();
}

/// The marks are covered by the header checksum: damage to a mark, to the slot
/// count or to the checksum itself fails the open instead of yielding other
/// marks.
#[test]
fn a_damaged_reclaimed_history_header_fails_to_open() {
    use crate::layout::ShardType::State;
    let path = temp_path("reclaimed_history_damage");
    let _ = fs::remove_file(&path);
    let (journal, scan) = Journal::open_shared(&path).unwrap();
    let coordinator = JournalCoordinator::new(journal, &scan);
    let last = publish_for(&coordinator, State, 1);
    publish_for(&coordinator, State, 2);
    coordinator.sync().unwrap();
    coordinator.report_pool_coverage(State, last);
    assert!(coordinator.reclaim_shared().unwrap().is_some());
    drop(coordinator);
    let good = fs::read(&path).unwrap();

    let slots_at = super::FH_SLOTS.start;
    let crc_at = super::FH_MARKS_AT + 3 * 8;
    for (what, at) in [
        ("a mark", super::FH_MARKS_AT),
        ("the slot count", slots_at),
        ("the checksum", crc_at),
    ] {
        let mut bytes = good.clone();
        bytes[at] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        let error = Journal::open_shared(&path).map(|_| ()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{what}");
        assert!(
            Journal::scan_read_only(&path).is_err(),
            "{what}: a read-only scan accepted the damaged header"
        );
    }
    fs::write(&path, &good).unwrap();
    assert!(Journal::open_shared(&path).is_ok());
    fs::remove_file(path).unwrap();
}

/// Policy harness: the coordinator driven the way a pool's forced checkpoint
/// drives it. A forced checkpoint reports the pool's coverage and reclaims the
/// shared segment; everything else a commit does is an append, so groups are
/// published with no fsync at all, and the real `should_force_reclaim_checkpoint`
/// decides when a pool "syncs". What this cannot show is that a real sync reports
/// the coverage injected here; the real-stack tests in `test_database.rs` keep
/// that short and scaled down.
struct PolicyHarness {
    coordinator: Arc<JournalCoordinator>,
    path: PathBuf,
    /// Each pool's newest published LSN and the coverage it last reported.
    published: [u64; 3],
    reported: [u64; 3],
    /// Pools a remediation asked to checkpoint, in order.
    remediated: Arc<std::sync::Mutex<Vec<crate::layout::ShardType>>>,
}

impl PolicyHarness {
    fn new(label: &str, segment_cap: u64) -> Self {
        let path = temp_path(label);
        let _ = fs::remove_file(&path);
        let (journal, scan) = Journal::open_shared(&path).unwrap();
        let coordinator = Arc::new(JournalCoordinator::new(journal, &scan));
        coordinator.set_segment_cap(segment_cap);
        Self {
            coordinator,
            path,
            published: [0; 3],
            reported: [0; 3],
            remediated: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// A pool's checkpoint reports its coverage and reclaims, which is what a
    /// real checkpoint does for the pool that owns it. This is the only way
    /// coverage advances here, so a pool that never "syncs" stays silent.
    fn checkpoint(&mut self, pool: crate::layout::ShardType) {
        let index = pool.index();
        self.reported[index] = self.published[index];
        self.coordinator
            .report_pool_coverage(pool, self.published[index]);
        self.coordinator.reclaim_shared().unwrap();
    }

    /// Make a lagging pool checkpoint when reclaim reaches the emergency zone,
    /// the same role the database's remediation closure has for real pools.
    /// The ask is recorded so a test can assert it happened.
    fn remediate_laggards(&self) {
        let coordinator = Arc::clone(&self.coordinator);
        let remediated = Arc::clone(&self.remediated);
        self.coordinator.set_blocker_remediation(move |pool| {
            remediated.lock().unwrap().push(pool);
            coordinator.report_pool_coverage(pool, coordinator.published_lsn());
            let _ = coordinator.reclaim_shared();
        });
    }

    fn remediated(&self) -> Vec<crate::layout::ShardType> {
        self.remediated.lock().unwrap().clone()
    }

    /// One commit's worth for `pool`: twenty 256-byte puts in one group, about
    /// what a real batch writes per pool. `Err` once the segment cannot take it.
    fn commit(&mut self, pool: crate::layout::ShardType) -> std::io::Result<()> {
        let mutations: Vec<Mutation> = (0..20_u8)
            .map(|node| put(0x7c, node, &[0x5a; 256]))
            .collect();
        let receipt = self.coordinator.publish_group_tagged(pool, &mutations)?;
        self.coordinator.transaction_materialized(receipt.first_lsn);
        self.published[pool.index()] = receipt.last_lsn;
        Ok(())
    }

    /// `pool` syncs: when the policy would force a checkpoint for it (the
    /// segment is over the trigger, the stall gate permits it, and it has
    /// something uncovered) it checkpoints. Then, like a real sync, it gives
    /// the coordinator a chance to remediate pools holding reclaim back.
    /// Returns whether the checkpoint was forced.
    fn sync(&mut self, pool: crate::layout::ShardType) -> bool {
        let index = pool.index();
        let forced = self.coordinator.should_force_reclaim_checkpoint(Some(pool))
            && self.published[index] > self.reported[index];
        if forced {
            self.checkpoint(pool);
        }
        self.coordinator.remediate_blockers(Some(pool));
        forced
    }
}

impl Drop for PolicyHarness {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// A pool that stays silent is reported, but only after the segment has grown by
/// an eighth of the trigger past the first failed reclaim, and only once. The
/// full-scale arithmetic (1 MiB segment, 256 KiB trigger), with no fsyncs.
#[test]
fn a_silent_pool_is_reported_only_after_the_grace_period() {
    use crate::layout::ShardType::{EventDag, State};
    let mut harness = PolicyHarness::new("policy_stall_grace", 1 << 20);
    harness.coordinator.set_blocker_remediation(|_| {});
    let grace = harness.coordinator.reclaim_trigger_len() / 8;
    let mut first_len = None;
    let mut reported_at = None;
    for _ in 0..200 {
        // State commits and never syncs; EventDag commits and syncs.
        if harness.commit(State).is_err() || harness.commit(EventDag).is_err() {
            break;
        }
        harness.sync(EventDag);
        if first_len.is_none() && harness.coordinator.is_reclaim_stalled() {
            first_len = Some(harness.coordinator.segment_len());
            assert_eq!(
                harness.coordinator.reclaim_stalls(),
                0,
                "reported with no grace"
            );
        }
        if reported_at.is_none() && harness.coordinator.reclaim_stalls() > 0 {
            reported_at = Some(harness.coordinator.segment_len());
        }
    }
    let first_len = first_len.expect("the pending stall was never seen");
    let reported_at = reported_at.expect("a silent pool was never reported");
    assert!(
        reported_at >= first_len + grace,
        "reported at {reported_at}, only {} past the first failure",
        reported_at - first_len
    );
    assert_eq!(
        harness.coordinator.reclaim_stalls(),
        1,
        "one stall, reported once"
    );
    assert_eq!(
        harness.coordinator.reclaim_blockers(),
        vec![crate::layout::ShardType::State],
        "the silent pool is the one named"
    );
}

/// `State` and `EventDag` both commit, but only `EventDag` ever syncs and
/// nothing remediates the lag. Reclaim stalls, is reported once with the pool
/// named, and `EventDag` stops repeating a checkpoint that cannot help. The
/// commit that finally hits the hard limit says which pool it waits on.
#[test]
fn a_pool_that_never_reports_stalls_reclaim_visibly_and_without_thrashing() {
    use crate::layout::ShardType::{EventDag, State};
    let mut harness = PolicyHarness::new("policy_lagging_no_remediation", 1 << 20);
    let coordinator = Arc::clone(&harness.coordinator);
    let emergency = coordinator.segment_cap() - coordinator.segment_cap() / 4;
    let trigger = coordinator.reclaim_trigger_len();
    let mut backed_off_syncs = 0usize;
    let mut backed_off_checkpoints = 0usize;
    let mut rounds = 0usize;
    let failure = loop {
        let failure = harness
            .commit(State)
            .and_then(|()| harness.commit(EventDag));
        if let Err(error) = failure {
            break error;
        }
        let in_back_off_zone =
            coordinator.is_reclaim_stalled() && coordinator.segment_len() < emergency;
        let forced = harness.sync(EventDag);
        if in_back_off_zone {
            backed_off_syncs += 1;
            if forced {
                backed_off_checkpoints += 1;
            }
        }
        rounds += 1;
        assert!(rounds < 400, "the segment never filled");
    };
    let message = failure.to_string();
    assert!(message.contains("segment is full"), "{message}");
    assert!(
        message.contains("waiting on pools") && message.contains("State"),
        "the error must name the lagging pool: {message}"
    );
    assert!(coordinator.is_reclaim_stalled());
    assert_eq!(coordinator.reclaim_stalls(), 1, "one stall, reported once");
    assert_eq!(coordinator.reclaim_blockers(), vec![State]);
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
}

/// Pools sync one after another, so the first to cross the trigger cannot yet
/// reclaim what the others have not reported. That is normal: it must neither
/// be counted nor logged as a stall, and the later pool's coverage clears the
/// pending state.
#[test]
fn a_healthy_sequential_sync_is_not_reported_as_a_stall() {
    use crate::layout::ShardType::{EventDag, State};
    let mut harness = PolicyHarness::new("policy_healthy_sequential", 1 << 20);
    let coordinator = Arc::clone(&harness.coordinator);
    let mut saw_pending = false;
    for round in 0..150 {
        harness
            .commit(State)
            .and_then(|()| harness.commit(EventDag))
            .unwrap_or_else(|error| panic!("round {round}: {error}"));
        harness.sync(EventDag);
        saw_pending |= coordinator.is_reclaim_stalled();
        harness.sync(State);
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
}

/// With a pool that stays silent, reclaim reaches the emergency zone, asks
/// that pool to checkpoint, and succeeds. The segment never fills and no
/// commit is refused, however many rounds run.
#[test]
fn a_lagging_pool_is_checkpointed_before_the_segment_fills() {
    use crate::layout::ShardType::{EventDag, State};
    let mut harness = PolicyHarness::new("policy_lagging_remediated", 1 << 20);
    let coordinator = Arc::clone(&harness.coordinator);
    harness.remediate_laggards();
    for round in 0..120 {
        harness
            .commit(State)
            .and_then(|()| harness.commit(EventDag))
            .unwrap_or_else(|error| panic!("round {round}: {error}"));
        harness.sync(EventDag);
        assert!(
            coordinator.segment_len() < coordinator.segment_cap(),
            "round {round}: the segment reached its cap"
        );
    }
    assert!(
        coordinator.reclaim_stalls() >= 1,
        "a stall must have been seen"
    );
    assert!(
        harness.remediated().contains(&State),
        "State was never asked to checkpoint"
    );
}

/// Pools sync one after another, so the first to cross the trigger cannot yet
/// reclaim what the others have not reported. That is normal: it must neither be
/// counted nor logged as a stall, and the later pool's coverage clears the
/// pending state. Full scale, no fsyncs.
#[test]
fn a_healthy_sequential_pool_sync_is_not_a_stall() {
    use crate::layout::ShardType::{EventDag, State};
    let mut harness = PolicyHarness::new("policy_healthy_sequential", 1 << 20);
    let mut saw_pending = false;
    for round in 0..150 {
        harness
            .commit(State)
            .unwrap_or_else(|error| panic!("round {round}: {error}"));
        harness
            .commit(EventDag)
            .unwrap_or_else(|error| panic!("round {round}: {error}"));
        harness.sync(EventDag);
        saw_pending |= harness.coordinator.is_reclaim_stalled();
        harness.sync(State);
        assert_eq!(
            harness.coordinator.reclaim_stalls(),
            0,
            "round {round}: a healthy crossing was reported as a stall"
        );
    }
    assert!(
        saw_pending,
        "the first pool to cross must have seen a pending stall, or this proves nothing"
    );
    assert!(
        !harness.coordinator.is_reclaim_stalled(),
        "the second pool's coverage must clear it"
    );
    assert!(harness.coordinator.reclaim_trigger_len() > 0);
}
