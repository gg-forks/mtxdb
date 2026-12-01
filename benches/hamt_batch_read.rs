//! Warm multi-key HAMT lookup: sequential spine reads vs depth-batched reads.
//!
//! Builds one persisted CHAMP collection, then compares
//! [`HamtCollection::get_many`] with [`HamtCollection::get_many_batched`] for
//! several query widths. Each measurement resets the storage counters and
//! prints the actual `get`/`get_many` plan counters, so call counts and
//! reported offset runs are observable rather than inferred.
//!
//! The page cache is not evicted: these are warm-read plan measurements. Use
//! `read_plan` for cold-cache disk-byte experiments.
//!
//! Run with:
//!
//! ```text
//! cargo bench --manifest-path benches/Cargo.toml --bench hamt_batch_read
//! ```
//!
//! Environment:
//! - `MTXDB_HAMT_RECORDS` (default 32768)
//! - `MTXDB_HAMT_QUERIES` (comma-separated widths, default `1,8,32,64`)
//! - `MTXDB_BENCH_ROOT` (scratch root override)

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use mtxdb::hamt::{build_hamt, StructuralHash};
use mtxdb::hamt_store::{encode_nodes, put_nodes, HamtCollection};
use mtxdb::{Database, ReadPlanPolicy, ShardType};

const KEY: &[u8] = b"mtxdb-hamt-batch-bench";
const COLLECTION: [u8; 16] = [0xB7; 16];

fn bench_root() -> PathBuf {
    std::env::var_os("MTXDB_BENCH_ROOT")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join(format!("mtxdb-hamt-batch-read-{}", std::process::id()))
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn query_widths() -> Vec<usize> {
    std::env::var("MTXDB_HAMT_QUERIES")
        .ok()
        .map(|value| {
            value
                .split(',')
                .filter_map(|part| part.trim().parse().ok())
                .filter(|width| *width > 0)
                .collect()
        })
        .filter(|widths: &Vec<usize>| !widths.is_empty())
        .unwrap_or_else(|| vec![1, 8, 32, 64])
}

fn keys(records: usize, width: usize) -> Vec<u64> {
    let present = width.div_ceil(2);
    let step = records.checked_div(width).unwrap_or(1).max(1);
    let mut keys = (0..present)
        .map(|index| {
            let position = index.saturating_mul(step).min(records.saturating_sub(1));
            u64::try_from(position).expect("record position fits u64")
        })
        .collect::<Vec<_>>();
    keys.extend(
        (0..width.saturating_sub(present)).map(|index| {
            u64::try_from(records.saturating_add(index)).expect("absent key fits u64")
        }),
    );
    keys
}

fn main() {
    let records = env_usize("MTXDB_HAMT_RECORDS", 32_768);
    assert!(records > 0, "MTXDB_HAMT_RECORDS must be positive");

    let dir = bench_root();
    let _ = fs::remove_dir_all(&dir);
    let db = Database::open(dir.clone()).expect("open benchmark database");
    let entries = (0..records)
        .map(|index| {
            (
                u64::try_from(index).expect("record index fits u64"),
                format!("value-{index}").into_bytes(),
            )
        })
        .collect::<Vec<_>>();
    let root = build_hamt::<u64, Vec<u8>, _>(KEY, entries);
    let nodes = encode_nodes(&root);
    let txn = db.begin_transaction();
    put_nodes(&txn, ShardType::State, COLLECTION, &nodes).expect("stage HAMT nodes");
    txn.commit().expect("publish HAMT nodes");
    drop(db);

    // Reopen so reads reach the packfile path instead of the generation cache
    // populated by the build transaction.
    let db = Database::open(dir.clone()).expect("reopen benchmark database");
    let store = db.pool(ShardType::State);
    store.set_stats_enabled(true);
    store.set_read_plan_policy(ReadPlanPolicy::prefetch());
    let collection = HamtCollection::new(store, COLLECTION, KEY);

    println!(
        "HAMT batch read (warm, records={records}, nodes={}, read_plan=prefetch)",
        nodes.len()
    );
    for width in query_widths() {
        let keys = keys(records, width);
        let sequential = collection
            .get_many::<u64, Vec<u8>>(root.structural_hash, &keys)
            .expect("sequential get_many");
        let batched = collection
            .get_many_batched::<u64, Vec<u8>>(root.structural_hash, &keys)
            .expect("batched get_many");
        assert_eq!(sequential, batched, "batched and sequential results differ");

        let sequential_stats = measure_sequential(&collection, root.structural_hash, &keys, store);
        let batched_stats = measure_batched(&collection, root.structural_hash, &keys, store);
        report("sequential", width, &sequential_stats);
        report("batched", width, &batched_stats);
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

struct Measurement {
    elapsed: Duration,
    get_calls: u64,
    get_many_calls: u64,
    get_many_records: u64,
    get_many_misses: u64,
    shards_touched: u64,
    runs: u64,
    span_bytes: u64,
    candidate_reads: u64,
    candidate_frame_bytes: u64,
    plan_extents: u64,
    prefetch_bytes: u64,
}

fn measure_sequential(
    collection: &HamtCollection<'_>,
    root: StructuralHash,
    keys: &[u64],
    store: &mtxdb::PackfileStorage,
) -> Measurement {
    store.evict_resident_caches();
    store.reset_stats();
    let start = Instant::now();
    let values = collection
        .get_many::<u64, Vec<u8>>(root, keys)
        .expect("sequential get_many");
    let elapsed = start.elapsed();
    let stats = store.stats();
    assert_eq!(
        values.len(),
        keys.len(),
        "reader must return one result per query"
    );
    Measurement {
        elapsed,
        get_calls: stats.get_calls,
        get_many_calls: stats.get_many_calls,
        get_many_records: stats.get_many_records,
        get_many_misses: stats.get_many_misses,
        shards_touched: stats.get_many_shards_touched,
        runs: stats.read_many_runs,
        span_bytes: stats.read_many_span_bytes,
        candidate_reads: stats.candidate_reads,
        candidate_frame_bytes: stats.candidate_frame_bytes,
        plan_extents: stats.read_plan_extents,
        prefetch_bytes: stats.read_plan_prefetch_bytes,
    }
}

fn measure_batched(
    collection: &HamtCollection<'_>,
    root: StructuralHash,
    keys: &[u64],
    store: &mtxdb::PackfileStorage,
) -> Measurement {
    store.evict_resident_caches();
    store.reset_stats();
    let start = Instant::now();
    let values = collection
        .get_many_batched::<u64, Vec<u8>>(root, keys)
        .expect("batched get_many");
    let elapsed = start.elapsed();
    let stats = store.stats();
    assert_eq!(
        values.len(),
        keys.len(),
        "reader must return one result per query"
    );
    Measurement {
        elapsed,
        get_calls: stats.get_calls,
        get_many_calls: stats.get_many_calls,
        get_many_records: stats.get_many_records,
        get_many_misses: stats.get_many_misses,
        shards_touched: stats.get_many_shards_touched,
        runs: stats.read_many_runs,
        span_bytes: stats.read_many_span_bytes,
        candidate_reads: stats.candidate_reads,
        candidate_frame_bytes: stats.candidate_frame_bytes,
        plan_extents: stats.read_plan_extents,
        prefetch_bytes: stats.read_plan_prefetch_bytes,
    }
}

fn report(mode: &str, width: usize, measurement: &Measurement) {
    let width_f64 = f64::from(u32::try_from(width).unwrap_or(u32::MAX));
    println!(
        "  {mode:<10} q={width:<3} {:>10.1} ns/query  get={:<5} get_many={:<4} \
         records={:<5} misses={:<4} shards={:<4} runs={:<5} span={:<10} \
         candidates={:<5} frame_bytes={:<10} extents={:<4} prefetch={:<10}",
        measurement.elapsed.as_secs_f64() * 1_000_000_000.0 / width_f64,
        measurement.get_calls,
        measurement.get_many_calls,
        measurement.get_many_records,
        measurement.get_many_misses,
        measurement.shards_touched,
        measurement.runs,
        measurement.span_bytes,
        measurement.candidate_reads,
        measurement.candidate_frame_bytes,
        measurement.plan_extents,
        measurement.prefetch_bytes,
    );
}
