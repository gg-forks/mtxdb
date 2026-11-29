//! End-to-end scale comparison for indexed packs and pack-backed sorted runs.
//!
//! Run both representations at 1M and 10M records with:
//!
//! ```text
//! MTXDB_SCALE_COUNTS=1000000,10000000 \
//! MTXDB_SCALE_BENCH_ROOT=/tmp/mtxdb-derived-runs-scale \
//! cargo bench --manifest-path benches/Cargo.toml --bench derived_runs_scale
//! ```
//!
//! The benchmark uses fresh child processes for warm reopen and cold recovery,
//! so `/proc/self/status` reports meaningful per-process RSS high water marks.
//! Cold recovery removes only the disposable run directory or index checkpoint
//! and delta files from the benchmark-owned database.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::pedantic,
    clippy::too_many_lines
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use mtxdb::layout::ShardType;
use mtxdb::storage::{NodeData, NodeId, StorageEngine};
use mtxdb::{Database, PoolPolicies, PoolPolicy};

const COLLECTION: [u8; 16] = [0x6c; 16];
const VALUE_LEN: usize = 8;
const BASE_BATCH: u64 = 512;
const SYNC_INTERVAL_RECORDS: u64 = 500_000;
const WRITERS: u64 = 8;
const CONCURRENT_COMMITS_PER_WRITER: u64 = 64;
const CONCURRENT_BATCH: u64 = 32;

fn node_id(sequence: u64) -> NodeId {
    let mut id = [0; 16];
    let mixed =
        sequence.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(23) ^ sequence.rotate_right(7);
    id[..8].copy_from_slice(&mixed.to_be_bytes());
    id[8..].copy_from_slice(&sequence.to_be_bytes());
    id
}

fn policies(runs: bool) -> PoolPolicies {
    if runs {
        PoolPolicies::default().with(
            ShardType::State,
            PoolPolicy {
                run_collection: Some(mtxdb::packfile::storage::RunCollectionConfig {
                    collection_id: COLLECTION,
                    value_len: u16::try_from(VALUE_LEN).expect("value length fits u16"),
                }),
                ..PoolPolicy::default()
            },
        )
    } else {
        PoolPolicies::default()
    }
}

fn status_kib(field: &str) -> u64 {
    fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|line| {
            let value = line.strip_prefix(field)?.strip_prefix(':')?;
            value.split_whitespace().next()?.parse().ok()
        })
        .unwrap_or(0)
}

fn directory_bytes(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| {
            let path = entry.path();
            if path.is_dir() {
                directory_bytes(&path)
            } else {
                fs::metadata(path).map_or(0, |metadata| metadata.len())
            }
        })
        .sum()
}

fn count_files_with_extension(path: &Path, extension: &str) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .map(|path| {
            if path.is_dir() {
                count_files_with_extension(&path, extension)
            } else {
                u64::from(path.extension().is_some_and(|ext| ext == extension))
            }
        })
        .sum()
}

fn print_memory(label: &str) {
    println!(
        "BENCH {label} VmRSS_KiB={} VmHWM_KiB={} RssAnon_KiB={} RssFile_KiB={} RssShmem_KiB={}",
        status_kib("VmRSS"),
        status_kib("VmHWM"),
        status_kib("RssAnon"),
        status_kib("RssFile"),
        status_kib("RssShmem")
    );
}

fn run_directory(root: &Path) -> PathBuf {
    root.join("mtpl-state")
        .join("runs")
        .join(format!("{:032x}", u128::from_be_bytes(COLLECTION)))
}

fn remove_index_images(root: &Path) {
    let pool = root.join("mtpl-state");
    let Ok(entries) = fs::read_dir(&pool) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "index.checkpoint" || name == "index.delta" || name.starts_with("index.delta.") {
            fs::remove_file(path).expect("remove benchmark index image");
        }
    }
}

fn open_child(root: &Path, runs: bool, cold: bool, count: u64) {
    if cold {
        if runs {
            fs::remove_dir_all(run_directory(root)).expect("remove benchmark run directory");
        } else {
            remove_index_images(root);
        }
    }
    let peak_disk = Arc::new(AtomicU64::new(directory_bytes(root)));
    let stop_monitor = Arc::new(AtomicBool::new(false));
    let monitor = {
        let peak_disk = Arc::clone(&peak_disk);
        let stop_monitor = Arc::clone(&stop_monitor);
        let root = root.to_path_buf();
        std::thread::spawn(move || {
            while !stop_monitor.load(Ordering::Acquire) {
                peak_disk.fetch_max(directory_bytes(&root), Ordering::Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        })
    };
    let started = Instant::now();
    let db = Database::open_with_policies(root.to_path_buf(), policies(runs))
        .expect("reopen benchmark database");
    let open = started.elapsed();
    let probe = count.saturating_sub(1);
    let read_started = Instant::now();
    let found = db
        .pool(ShardType::State)
        .get(&COLLECTION, &node_id(probe))
        .expect("read benchmark probe");
    let read = read_started.elapsed();
    assert!(found.is_some(), "reopen lost the last base record");
    let pool = root.join("mtpl-state");
    let total = directory_bytes(root);
    let packs = count_files_with_extension(&pool, "pack");
    let run_bytes = directory_bytes(&pool.join("runs"));
    peak_disk.fetch_max(total, Ordering::Relaxed);
    stop_monitor.store(true, Ordering::Release);
    monitor.join().expect("join disk-size monitor");
    println!(
        "BENCH reopen mode={} representation={} records={} open_ms={:.1} read_ms={:.2} \
         total_bytes={} peak_disk_bytes={} pack_files={} run_bytes={} path={:?}",
        if cold { "cold" } else { "warm" },
        if runs {
            "derived_runs"
        } else {
            "collection_index"
        },
        count,
        open.as_secs_f64() * 1e3,
        read.as_secs_f64() * 1e3,
        total,
        peak_disk.load(Ordering::Relaxed),
        packs,
        run_bytes,
        db.pool(ShardType::State)
            .open_timings()
            .map(|timings| timings.path)
    );
    print_memory("reopen");
    drop(db);
}

fn run_child(root: PathBuf, runs: bool, cold: bool, count: u64) {
    open_child(&root, runs, cold, count);
}

fn spawn_open(root: &Path, runs: bool, cold: bool, count: u64) {
    let status = Command::new(std::env::current_exe().expect("benchmark executable"))
        .arg("--open-child")
        .arg(if runs { "runs" } else { "index" })
        .arg(if cold { "cold" } else { "warm" })
        .arg(root)
        .arg(count.to_string())
        .status()
        .expect("spawn reopen measurement");
    assert!(status.success(), "reopen child failed: {status}");
}

fn spawn_population(root: &Path, runs: bool, count: u64) {
    let status = Command::new(std::env::current_exe().expect("benchmark executable"))
        .arg("--population-child")
        .arg(if runs { "runs" } else { "index" })
        .arg(root)
        .arg(count.to_string())
        .status()
        .expect("spawn population measurement");
    assert!(status.success(), "population child failed: {status}");
}

fn commit_contention(db: Arc<Database>, first_sequence: u64) {
    let start = Instant::now();
    let workers: Vec<_> = (0..WRITERS)
        .map(|writer| {
            let db = Arc::clone(&db);
            std::thread::spawn(move || {
                let mut commit_latencies = Vec::new();
                for commit in 0..CONCURRENT_COMMITS_PER_WRITER {
                    let txn = db.begin_transaction();
                    for record in 0..CONCURRENT_BATCH {
                        let sequence = first_sequence
                            + writer * CONCURRENT_COMMITS_PER_WRITER * CONCURRENT_BATCH
                            + commit * CONCURRENT_BATCH
                            + record;
                        let payload = Bytes::copy_from_slice(&sequence.to_be_bytes());
                        txn.put(
                            ShardType::State,
                            COLLECTION,
                            node_id(sequence),
                            &NodeData::new(payload),
                        )
                        .expect("stage concurrent write");
                    }
                    let commit_start = Instant::now();
                    txn.commit().expect("commit concurrent write");
                    commit_latencies.push(commit_start.elapsed());
                }
                commit_latencies
            })
        })
        .collect();
    let mut latencies: Vec<_> = workers
        .into_iter()
        .flat_map(|worker| worker.join().expect("writer worker"))
        .collect();
    let elapsed = start.elapsed();
    latencies.sort_unstable();
    let percentile = |percent: usize| {
        latencies[(latencies.len().saturating_sub(1) * percent) / 100].as_secs_f64() * 1e3
    };
    println!(
        "BENCH concurrent writers={} commits={} records={} \
         wall_s={:.2} commits_per_s={:.1} p50_ms={:.2} p95_ms={:.2} p99_ms={:.2}",
        WRITERS,
        latencies.len(),
        WRITERS * CONCURRENT_COMMITS_PER_WRITER * CONCURRENT_BATCH,
        elapsed.as_secs_f64(),
        latencies.len() as f64 / elapsed.as_secs_f64(),
        percentile(50),
        percentile(95),
        percentile(99)
    );
}

fn run_population(root: PathBuf, runs: bool, count: u64) {
    let _ = fs::remove_dir_all(&root);
    let db = Arc::new(
        Database::open_with_policies(root.clone(), policies(runs))
            .expect("open benchmark database"),
    );
    let payload = NodeData::new(Bytes::from(vec![0; VALUE_LEN]));
    let started = Instant::now();
    let mut first = 0;
    let mut next_sync = SYNC_INTERVAL_RECORDS;
    while first < count {
        let end = count.min(first.saturating_add(BASE_BATCH));
        let txn = db.begin_transaction();
        for sequence in first..end {
            txn.put(ShardType::State, COLLECTION, node_id(sequence), &payload)
                .expect("stage base population");
        }
        txn.commit().expect("commit base population");
        first = end;
        if first >= next_sync {
            db.pool(ShardType::State)
                .sync_all()
                .expect("periodic population sync");
            next_sync = next_sync.saturating_add(SYNC_INTERVAL_RECORDS);
        }
    }
    let population_elapsed = started.elapsed();
    db.pool(ShardType::State)
        .sync_all()
        .expect("sync base population");
    println!(
        "BENCH population representation={} records={} seconds={:.2} records_per_s={:.0}",
        if runs {
            "derived_runs"
        } else {
            "collection_index"
        },
        count,
        population_elapsed.as_secs_f64(),
        count as f64 / population_elapsed.as_secs_f64()
    );
    print_memory("steady_after_sync");
    println!(
        "BENCH disk representation={} records={} total_bytes={} pack_files={} run_bytes={}",
        if runs {
            "derived_runs"
        } else {
            "collection_index"
        },
        count,
        directory_bytes(&root),
        count_files_with_extension(&root.join("mtpl-state"), "pack"),
        directory_bytes(&root.join("mtpl-state/runs"))
    );

    commit_contention(Arc::clone(&db), count);
    db.pool(ShardType::State)
        .sync_all()
        .expect("sync concurrent writes");
    drop(db);

    spawn_open(&root, runs, false, count);
    spawn_open(&root, runs, true, count);
    if std::env::var_os("MTXDB_SCALE_KEEP").is_none() {
        let _ = fs::remove_dir_all(root);
    } else {
        println!("BENCH kept_root={}", root.display());
    }
}

fn parse_counts() -> Vec<u64> {
    std::env::var("MTXDB_SCALE_COUNTS")
        .unwrap_or_else(|_| "1000000,10000000".to_owned())
        .split(',')
        .filter_map(|part| part.trim().parse().ok())
        .collect()
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).is_some_and(|arg| arg == "--population-child") {
        let runs = args.get(2).is_some_and(|arg| arg == "runs");
        let root = PathBuf::from(args.get(3).expect("child database path"));
        let count = args
            .get(4)
            .expect("child record count")
            .parse()
            .expect("valid child record count");
        run_population(root, runs, count);
        return;
    }
    if args.get(1).is_some_and(|arg| arg == "--open-child") {
        let runs = args.get(2).is_some_and(|arg| arg == "runs");
        let cold = args.get(3).is_some_and(|arg| arg == "cold");
        let root = PathBuf::from(args.get(4).expect("child database path"));
        let count = args
            .get(5)
            .expect("child record count")
            .parse()
            .expect("valid child record count");
        run_child(root, runs, cold, count);
        return;
    }

    let base = std::env::var_os("MTXDB_SCALE_BENCH_ROOT").map_or_else(
        || std::env::temp_dir().join("mtxdb-derived-runs-scale"),
        PathBuf::from,
    );
    fs::create_dir_all(&base).expect("create benchmark root");
    let pid = std::process::id();
    for count in parse_counts() {
        for runs in [false, true] {
            let mode = if runs {
                "derived-runs"
            } else {
                "collection-index"
            };
            let root = base.join(format!("{mode}-{count}-{pid}"));
            println!(
                "BENCH start representation={mode} records={count} root={}",
                root.display()
            );
            spawn_population(&root, runs, count);
        }
    }
}
