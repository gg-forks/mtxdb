use super::*;
use std::sync::atomic::AtomicU32;

const CONFIG: RunCollectionConfig = RunCollectionConfig {
    collection_id: [7; 16],
    value_len: 8,
};

struct Pool(PathBuf);

impl Pool {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "mtxdb-run-readiness-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create pool directory");
        Self(path)
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_run_directory_without_its_configuration_is_refused() {
    let pool = Pool::new();
    refuse_unconfigured(&pool.0).expect("no runs yet");
    let dir = run_collection_dir(&pool.0, CONFIG.collection_id);
    let proof = PackDerivedProof {
        collection_id: CONFIG.collection_id,
        converted_through_lsn: 0,
    };
    RunStore::replace_with_stream(
        &dir,
        CONFIG.collection_id,
        CONFIG.value_len,
        0,
        RunSource::pack_derived(proof),
        0,
        |_| Ok(()),
    )
    .expect("create derived run");
    assert!(refuse_unconfigured(&pool.0).is_err());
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

    assert!(matches!(
        inspect_run_store(&pool.0, CONFIG, 2, Some(1), Some(2)).expect("inspect"),
        RunReadiness::Attach(_)
    ));
    assert!(matches!(
        inspect_run_store(&pool.0, CONFIG, 2, Some(1), Some(1)).expect("inspect"),
        RunReadiness::Rebuild(Some(1))
    ));
}

#[test]
fn a_legacy_authoritative_manifest_is_refused_without_modifying_its_files() {
    let pool = Pool::new();
    let dir = run_collection_dir(&pool.0, CONFIG.collection_id);
    crate::index::run_store::test_util::create_legacy_authoritative_for_test(
        &dir,
        CONFIG.collection_id,
        CONFIG.value_len,
    )
    .expect("create legacy fixture");
    let before: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_owned(),
                fs::read(&path).unwrap(),
            )
        })
        .collect();

    assert!(inspect_run_store(&pool.0, CONFIG, 0, None, None).is_err());
    let after: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_owned(),
                fs::read(&path).unwrap(),
            )
        })
        .collect();
    assert_eq!(after, before);
}
