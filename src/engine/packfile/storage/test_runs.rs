use super::*;
use std::sync::atomic::AtomicU32;

const CONFIG: RunCollectionConfig = RunCollectionConfig {
    collection_id: [7; 16],
    value_len: 8,
};

/// A pool directory removed on drop.
struct Pool(PathBuf);

impl Pool {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "mtxdb-run-binding-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create pool directory");
        Self(path)
    }

    fn open(&self, facts: PoolFacts) -> Result<RunBinding, StorageError> {
        RunBinding::open(&self.0, CONFIG, facts)
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn put(collection_id: [u8; 16]) -> Mutation {
    Mutation::Put {
        collection_id,
        node_id: [1; 16],
        payload: vec![9; 8],
    }
}

fn holds_key(binding: &RunBinding) -> bool {
    binding
        .store()
        .read()
        .get(&[1; 16])
        .expect("get")
        .is_some_and(|record| matches!(record.op, RunOp::Put(_)))
}

#[test]
fn only_a_pool_that_never_held_the_collection_gets_a_new_store() {
    let existing = [
        PoolFacts {
            has_pool_data: true,
            ..PoolFacts::default()
        },
        PoolFacts {
            reclaimed_through: 1,
            ..PoolFacts::default()
        },
        PoolFacts {
            log_names_collection: true,
            ..PoolFacts::default()
        },
    ];
    for facts in existing {
        let pool = Pool::new();
        assert!(pool.open(facts).is_err(), "{facts:?}");
        assert!(
            !pool.0.join(RUNS_DIR).exists(),
            "nothing created: {facts:?}"
        );
    }
    let pool = Pool::new();
    drop(pool.open(PoolFacts::default()).expect("fresh pool"));
    let reopened = pool.open(PoolFacts {
        has_pool_data: true,
        ..PoolFacts::default()
    });
    assert!(reopened.is_ok(), "an existing store opens over pool data");
}

#[test]
fn a_run_directory_without_its_configuration_is_refused() {
    let pool = Pool::new();
    refuse_unconfigured(&pool.0).expect("no runs yet");
    drop(pool.open(PoolFacts::default()).expect("create"));
    assert!(refuse_unconfigured(&pool.0).is_err());
    let other = RunCollectionConfig {
        collection_id: [8; 16],
        ..CONFIG
    };
    assert!(RunBinding::open(&pool.0, other, PoolFacts::default()).is_err());
}

#[test]
fn a_log_that_cannot_bring_the_runs_up_to_date_is_refused() {
    let pool = Pool::new();
    pool.open(PoolFacts::default())
        .expect("create")
        .flush(5)
        .expect("flush");
    let facts = |reclaimed_through, journal_lsn, log_recreated| PoolFacts {
        has_pool_data: true,
        reclaimed_through,
        journal_lsn,
        log_recreated,
        ..PoolFacts::default()
    };
    assert!(pool.open(facts(5, 5, false)).is_ok());
    assert!(
        pool.open(facts(6, 9, false)).is_err(),
        "reclaimed past runs"
    );
    assert!(pool.open(facts(0, 9, false)).is_ok(), "intact log replays");
    assert!(
        pool.open(facts(0, 6, true)).is_err(),
        "new log, packs ahead"
    );
    assert!(pool.open(facts(0, 5, true)).is_ok(), "new log, runs level");
}

#[test]
fn the_log_is_never_told_more_than_the_published_runs_hold() {
    let pool = Pool::new();
    let binding = pool.open(PoolFacts::default()).expect("create");
    assert!(binding.apply(3, &put(CONFIG.collection_id)).expect("apply"));
    assert_eq!(binding.clamp(10), 0, "memtable writes are not coverage");
    binding.flush(3).expect("flush");
    assert_eq!((binding.clamp(10), binding.clamp(2)), (3, 2));
    binding
        .flush(0)
        .expect("a restarted watermark is not an error");
    assert_eq!(binding.covered_lsn(), 3, "coverage never moves back");
    binding.flush(8).expect("idle advance");
    assert_eq!(binding.clamp(10), 8, "an idle store does not pin the log");
}

#[test]
fn only_the_configured_collection_is_taken_and_a_delete_is_not_published() {
    let pool = Pool::new();
    let binding = pool.open(PoolFacts::default()).expect("create");
    assert!(!binding.apply(1, &put([8; 16])).expect("other collection"));
    assert!(!holds_key(&binding));
    assert!(binding.apply(1, &put(CONFIG.collection_id)).expect("apply"));
    binding.flush(1).expect("flush");
    let delete = Mutation::DeleteCollection {
        collection_id: CONFIG.collection_id,
    };
    assert!(binding.apply(2, &delete).expect("delete"));
    assert!(!holds_key(&binding), "hidden at once");
    drop(binding);
    let reopened = pool.open(PoolFacts::default()).expect("reopen");
    assert!(holds_key(&reopened), "kept until a flush covers the delete");
}

#[test]
fn a_lagging_run_attaches_only_when_the_wal_spans_the_whole_gap() {
    let pool = Pool::new();
    let dir = run_collection_dir(&pool.0, CONFIG.collection_id);
    let proof = PackDerivedProof {
        collection_id: CONFIG.collection_id,
        converted_through_lsn: 1,
    };
    RunStore::replace_with_stream(
        &dir,
        CONFIG.collection_id,
        CONFIG.value_len,
        1,
        RunSource::pack_derived(proof),
        0,
        |_| Ok(()),
    )
    .expect("write a pack-derived manifest at LSN 1");

    // The run ends at 1, packs cover 2, and the WAL holds through 2.
    assert!(matches!(
        inspect_run_store(&pool.0, CONFIG, 2, Some(1), Some(2)).expect("inspect"),
        RunReadiness::Attach(_)
    ));

    // The same floor, but the WAL's newest group never reaches the pack
    // checkpoint: the missing tail cannot be replayed.
    assert!(matches!(
        inspect_run_store(&pool.0, CONFIG, 2, Some(1), Some(1)).expect("inspect"),
        RunReadiness::Rebuild(Some(1))
    ));
}
