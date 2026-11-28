//! Gate benchmark: `RunStore` (`MTXRUN01`) vs a resident `BucketIndex`.
//!
//! Standalone: no engine plumbing. Run with
//!
//! ```text
//! MTXDB_RUN_BENCH_N=1000000 \
//! MTXDB_RUN_BENCH_DIR=/run/media/shane/shane4tb-ent/.mtxdb-run-bench \
//! cargo bench --ignore-rust-version --bench run_store_vs_bucket
//! ```
//!
//! Every result line starts with `BENCH ` so it can be grepped from a log.

use std::convert::Infallible;
use std::env;
use std::fmt::Display;
use std::fs::{self, File};
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use mtxdb::index::run_store::RunStore;
use mtxdb::index::sorted_run::{RunId, RunOp, RunRecord};
use mtxdb::index::{BucketIndex, InsertError};
use rustix::fs::{fadvise, Advice};

const COLLECTION: [u8; 16] = [0x5a; 16];
const VALUE_LEN: u16 = 8;
const POINT_SAMPLES: usize = 10_000;
const BATCHES: usize = 200;

fn key(tag: &str, i: u64) -> RunId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"event_to_state_group:");
    hasher.update(tag.as_bytes());
    hasher.update(&i.to_be_bytes());
    let digest = hasher.finalize();
    digest.as_bytes()[..16].try_into().expect("16-byte prefix")
}

fn value(i: u64) -> Vec<u8> {
    i.to_be_bytes().to_vec()
}

fn rss_kb() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn evict(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("run") {
            continue;
        }
        if let Ok(file) = File::open(&path) {
            let _ = fadvise(&file, 0, None, Advice::DontNeed);
        }
    }
}

fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let index = sorted.len().saturating_sub(1).saturating_mul(percent) / 100;
    sorted[index]
}

fn micros(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e6
}

fn metric_f64(value: impl Display) -> f64 {
    value
        .to_string()
        .parse()
        .expect("benchmark metric fits f64")
}

/// A deterministic sample without replacement, using a small `SplitMix64`.
fn indices(count: usize, len: usize, seed: u64) -> Vec<usize> {
    let mut state = seed;
    let mut out = Vec::with_capacity(count);
    let len = len.max(1);
    let len_u64 = u64::try_from(len).expect("benchmark length fits u64");
    for _ in 0..count {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        out.push(
            usize::try_from(z.checked_rem(len_u64).expect("nonzero sample length"))
                .expect("sample index fits usize"),
        );
    }
    out
}

fn build_store(dir: &Path, keys: &[RunId], runs: usize) -> (Duration, Vec<Duration>) {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).expect("bench directory");
    let started = Instant::now();
    let mut store = RunStore::create(dir, COLLECTION, VALUE_LEN).expect("create run store");
    // One run is produced by compacting several flushes; that keeps the
    // memtable bounded while still yielding a single on-disk run.
    let phases = if runs == 1 { 16 } else { runs };
    let chunk = keys.len().div_ceil(phases);
    let mut flush_times = Vec::new();
    for (phase, start) in (0..keys.len()).step_by(chunk).enumerate() {
        let end = start.saturating_add(chunk).min(keys.len());
        for (offset, id) in keys[start..end].iter().enumerate() {
            let i = u64::try_from(start.saturating_add(offset)).expect("key index fits u64");
            store
                .apply(
                    *id,
                    RunRecord {
                        lsn: i.saturating_add(1),
                        op: RunOp::Put(value(i)),
                    },
                )
                .expect("apply");
        }
        let through = u64::try_from(end).expect("flush boundary fits u64");
        let flush_started = Instant::now();
        store.flush(through).expect("flush");
        flush_times.push(flush_started.elapsed());
        black_box(phase);
    }
    if runs == 1 {
        store.compact().expect("compact to one run");
    }
    (started.elapsed(), flush_times)
}

fn measure_point(store: &RunStore, ids: &[RunId]) -> (Vec<Duration>, u64) {
    let reads_before = store.reads();
    let mut latencies = Vec::with_capacity(ids.len());
    for id in ids {
        let started = Instant::now();
        black_box(store.get(id).expect("get"));
        latencies.push(started.elapsed());
    }
    (latencies, store.reads().saturating_sub(reads_before))
}

fn measure_batch(store: &RunStore, ids: &[RunId], batch: usize) -> (f64, f64) {
    let reads_before = store.reads();
    let mut batch = batch.max(1);
    if batch > ids.len() {
        batch = ids.len();
    }
    let batches = BATCHES.max(1);
    let started = Instant::now();
    for b in 0..batches {
        let start = b
            .saturating_mul(batch)
            .checked_rem(ids.len().max(1))
            .expect("nonzero id count");
        let end = start.saturating_add(batch).min(ids.len());
        black_box(store.get_many(&ids[start..end]).expect("get_many"));
    }
    let elapsed = started.elapsed();
    let ops = batches.saturating_mul(batch).max(1);
    (
        micros(elapsed) / metric_f64(batches),
        metric_f64(store.reads().saturating_sub(reads_before)) / metric_f64(ops),
    )
}

#[allow(clippy::too_many_lines)]
fn main() {
    let n: usize = env::var("MTXDB_RUN_BENCH_N")
        .ok()
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(1_000_000);
    let dir = PathBuf::from(
        env::var("MTXDB_RUN_BENCH_DIR")
            .unwrap_or_else(|_| "/run/media/shane/shane4tb-ent/.mtxdb-run-bench".to_owned()),
    );
    let run_shapes: Vec<usize> = env::var("MTXDB_RUN_BENCH_RUNS").map_or_else(
        |_| vec![1, 4, 8],
        |raw| {
            raw.split(',')
                .filter_map(|part| part.trim().parse().ok())
                .collect()
        },
    );

    eprintln!("BENCH start n={n} dir={}", dir.display());
    let generate_started = Instant::now();
    let n_u64 = u64::try_from(n).expect("benchmark row count fits u64");
    let keys: Vec<RunId> = (0..n_u64).map(|i| key("ev", i)).collect();
    eprintln!(
        "BENCH generate n={n} elapsed_ms={:.1}",
        micros(generate_started.elapsed()) / 1000.0
    );

    // 1. Resident BucketIndex baseline.
    let rss_before = rss_kb();
    let capacity = BucketIndex::capacity_for_entries(n, 64).expect("bucket capacity");
    let build_started = Instant::now();
    let bucket = BucketIndex::new(capacity);
    for (i, id) in keys.iter().enumerate() {
        let inserted = bucket.insert_with_identity(
            id,
            0,
            u64::try_from(i).expect("bucket offset fits u64"),
            false,
            |candidate| {
                Ok::<RunId, Infallible>(
                    keys[usize::try_from(candidate.offset).expect("candidate offset fits usize")],
                )
            },
        );
        match inserted {
            Ok(Ok(_)) => {}
            Ok(Err(InsertError::TableFull)) => panic!("bucket index filled at {i}"),
            Err(error) => match error {},
        }
    }
    let bucket_build = build_started.elapsed();
    let bucket_bytes = bucket.resident_bytes();
    println!(
        "BENCH bucket n={n} build_ms={:.1} resident_bytes={bucket_bytes} resident_mib={:.1} rss_mib={:.1}",
        micros(bucket_build) / 1000.0,
        metric_f64(bucket_bytes) / (1024.0 * 1024.0),
        metric_f64(rss_kb().saturating_sub(rss_before)) / 1024.0,
    );
    let hit_indices = indices(POINT_SAMPLES, n, 0x1234_5678);
    let bucket_hit_ids: Vec<RunId> = hit_indices.iter().map(|index| keys[*index]).collect();
    let bucket_miss_ids: Vec<RunId> = (0..POINT_SAMPLES as u64).map(|i| key("miss", i)).collect();
    let mut latencies = Vec::with_capacity(bucket_hit_ids.len());
    for id in &bucket_hit_ids {
        let started = Instant::now();
        black_box(bucket.lookup(id));
        latencies.push(started.elapsed());
    }
    latencies.sort();
    println!(
        "BENCH bucket_hits n={POINT_SAMPLES} p50_us={:.3} p95_us={:.3} p99_us={:.3}",
        micros(percentile(&latencies, 50)),
        micros(percentile(&latencies, 95)),
        micros(percentile(&latencies, 99)),
    );
    latencies.clear();
    for id in &bucket_miss_ids {
        let started = Instant::now();
        black_box(bucket.lookup(id));
        latencies.push(started.elapsed());
    }
    latencies.sort();
    println!(
        "BENCH bucket_misses n={POINT_SAMPLES} p50_us={:.3} p95_us={:.3} p99_us={:.3}",
        micros(percentile(&latencies, 50)),
        micros(percentile(&latencies, 95)),
        micros(percentile(&latencies, 99)),
    );
    drop(bucket);

    // 2. RunStore at the requested run counts.
    for runs in run_shapes {
        let store_dir = dir.join(format!("runs-{runs}"));
        let (build_elapsed, flush_times) = build_store(&store_dir, &keys, runs);
        let flush_total: Duration = flush_times.iter().copied().sum();
        drop(flush_times);
        evict(&store_dir);
        let rss_before = rss_kb();
        let open_started = Instant::now();
        let store = RunStore::open(&store_dir, COLLECTION, VALUE_LEN).expect("open run store");
        let open_elapsed = open_started.elapsed();
        let index_bytes = store.index_bytes();
        let mapped_bytes = store.mapped_bytes();
        println!(
            "BENCH run n={n} runs={runs} build_ms={:.1} flush_ms={:.1} open_ms={:.2} \
             index_bytes={index_bytes} index_mib={:.2} mapped_bytes={mapped_bytes} \
             mapped_mib={:.2} rss_mib={:.1}",
            micros(build_elapsed) / 1000.0,
            micros(flush_total) / 1000.0,
            micros(open_elapsed) / 1000.0,
            metric_f64(index_bytes) / (1024.0 * 1024.0),
            metric_f64(mapped_bytes) / (1024.0 * 1024.0),
            metric_f64(rss_kb().saturating_sub(rss_before)) / 1024.0,
        );

        evict(&store_dir);
        let hit_ids: Vec<RunId> = hit_indices.iter().map(|index| keys[*index]).collect();
        let (mut latencies, reads) = measure_point(&store, &hit_ids);
        latencies.sort();
        println!(
            "BENCH run_hits n={POINT_SAMPLES} runs={runs} p50_us={:.1} p95_us={:.1} p99_us={:.1} \
             reads_per_op={:.4}",
            micros(percentile(&latencies, 50)),
            micros(percentile(&latencies, 95)),
            micros(percentile(&latencies, 99)),
            metric_f64(reads) / metric_f64(POINT_SAMPLES),
        );

        evict(&store_dir);
        let (mut latencies, reads) = measure_point(&store, &bucket_miss_ids);
        latencies.sort();
        println!(
            "BENCH run_misses n={POINT_SAMPLES} runs={runs} p50_us={:.1} p95_us={:.1} p99_us={:.1} \
             reads_per_op={:.4}",
            micros(percentile(&latencies, 50)),
            micros(percentile(&latencies, 95)),
            micros(percentile(&latencies, 99)),
            metric_f64(reads) / metric_f64(POINT_SAMPLES),
        );

        for batch in [1_usize, 8, 64, 256] {
            evict(&store_dir);
            let (per_batch_us, reads_per_op) = measure_batch(&store, &hit_ids, batch);
            println!(
                "BENCH run_batch_hits runs={runs} batch={batch} per_batch_us={per_batch_us:.1} \
                 reads_per_op={reads_per_op:.4}"
            );
            evict(&store_dir);
            let (per_batch_us, reads_per_op) = measure_batch(&store, &bucket_miss_ids, batch);
            println!(
                "BENCH run_batch_misses runs={runs} batch={batch} per_batch_us={per_batch_us:.1} \
                 reads_per_op={reads_per_op:.4}"
            );
        }
        drop(store);
        let _ = fs::remove_dir_all(&store_dir);
    }
    eprintln!("BENCH done");
}
