//! Compare sequential and depth-batched persisted HAMT reads across read-plan
//! policies and two physical write histories.
//!
//! The bulk history writes one canonical tree in one transaction. The
//! incremental history starts empty, publishes small insertion batches in
//! separate transactions, and interleaves overwrites of earlier keys. This
//! leaves nodes from different trie depths and generations at different pack
//! offsets. Both histories are reopened before measurement; the benchmark
//! evicts mtxdb's resident caches but intentionally leaves the OS page cache
//! warm.
//!
//! Each case reports end-to-end traversal timing and PackfileStorage plan
//! counters. A separate pass measures the exact per-depth `get_many` fetches,
//! then times `decode_v1_verified` over the returned records so storage and
//! decode costs are visible independently.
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
//! - `MTXDB_HAMT_BATCH_SIZE` (incremental insert batch size, default 512)
//! - `MTXDB_BENCH_ROOT` (scratch root override)

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mtxdb::hamt::{
    build_hamt, key_path_hash, persist_mutations_batch, HamtNode, NodeRef, PersistedInternalNode,
    StructuralHash,
};
use mtxdb::hamt_store::{encode_nodes, put_nodes, HamtCollection};
use mtxdb::storage::StorageEngine;
use mtxdb::{Database, PackfileStorage, ReadPlanPolicy, ShardType};

const KEY: &[u8] = b"mtxdb-hamt-batch-bench";
const COLLECTION: [u8; 16] = [0xB7; 16];
const BRANCH_BITS: usize = 5;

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

fn query_keys(records: usize, width: usize) -> Vec<u64> {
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

fn value(index: usize) -> Vec<u8> {
    format!("value-{index}").into_bytes()
}

type Root = Arc<HamtNode<u64, Vec<u8>>>;
type EncodedNodes = Vec<(StructuralHash, Vec<u8>)>;

fn commit_nodes(
    db: &Database,
    nodes: &[(StructuralHash, Vec<u8>)],
) -> Result<(), Box<dyn std::error::Error>> {
    if nodes.is_empty() {
        return Ok(());
    }
    let txn = db.begin_transaction();
    put_nodes(&txn, ShardType::State, COLLECTION, nodes)?;
    txn.commit()?;
    Ok(())
}

fn build_bulk(records: usize) -> Result<(Root, EncodedNodes), Box<dyn std::error::Error>> {
    let root = build_hamt::<u64, Vec<u8>, _>(
        KEY,
        (0..records).map(|index| (u64::try_from(index).expect("index fits u64"), value(index))),
    );
    let nodes = encode_nodes(&root);
    Ok((root, nodes))
}

fn build_incremental(
    db: &Database,
    records: usize,
    batch_size: usize,
) -> Result<(Root, EncodedNodes), Box<dyn std::error::Error>> {
    let mut root = build_hamt::<u64, Vec<u8>, _>(KEY, core::iter::empty());
    let initial = encode_nodes(&root);
    commit_nodes(db, &initial)?;
    let mut all_nodes = initial
        .into_iter()
        .collect::<BTreeMap<StructuralHash, Vec<u8>>>();
    let batch_size = batch_size.max(1);
    let mut batch_number = 0usize;

    for start in (0..records).step_by(batch_size) {
        let end = start.saturating_add(batch_size).min(records);
        let mut mutations = (start..end)
            .map(|index| {
                (
                    u64::try_from(index).expect("index fits u64"),
                    Some(value(index)),
                )
            })
            .collect::<Vec<_>>();

        // Overwrite earlier keys on later commits, so touched upper nodes are
        // born in multiple generations while new leaves continue to arrive.
        if start > 0 {
            let overwrite_count = (end - start).min(start).div_ceil(8).max(1);
            for offset in 0..overwrite_count {
                let old_index = start
                    .saturating_add(batch_number.saturating_mul(37))
                    .saturating_add(offset.saturating_mul(101))
                    % start;
                mutations.push((
                    u64::try_from(old_index).expect("old index fits u64"),
                    Some(format!("overwrite-{batch_number}-{old_index}").into_bytes()),
                ));
            }
        }

        let mut resolver = |_: &StructuralHash| -> Result<Root, Infallible> {
            unreachable!("incremental benchmark tree stays fully resolved")
        };
        let (next_root, _displaced, created) =
            persist_mutations_batch(&root, KEY, mutations, &mut resolver)?;
        commit_nodes(db, &created)?;
        for (hash, bytes) in created {
            all_nodes.insert(hash, bytes);
        }
        root = next_root;
        batch_number = batch_number.saturating_add(1);
    }

    Ok((root, all_nodes.into_iter().collect()))
}

#[derive(Clone, Copy)]
struct Policy {
    name: &'static str,
    value: ReadPlanPolicy,
}

fn policies() -> [Policy; 3] {
    [
        Policy {
            name: "disabled",
            value: ReadPlanPolicy::disabled(),
        },
        Policy {
            name: "random_advice",
            value: ReadPlanPolicy::random_advice(),
        },
        Policy {
            name: "prefetch",
            value: ReadPlanPolicy::prefetch(),
        },
    ]
}

#[derive(Default, Clone, Copy)]
struct ReadCounters {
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

impl ReadCounters {
    fn from_store(store: &PackfileStorage) -> Self {
        let stats = store.stats();
        Self {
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

    fn add_assign(&mut self, other: Self) {
        self.get_calls += other.get_calls;
        self.get_many_calls += other.get_many_calls;
        self.get_many_records += other.get_many_records;
        self.get_many_misses += other.get_many_misses;
        self.shards_touched += other.shards_touched;
        self.runs += other.runs;
        self.span_bytes += other.span_bytes;
        self.candidate_reads += other.candidate_reads;
        self.candidate_frame_bytes += other.candidate_frame_bytes;
        self.plan_extents += other.plan_extents;
        self.prefetch_bytes += other.prefetch_bytes;
    }
}

struct Measurement {
    elapsed: Duration,
    counters: ReadCounters,
}

fn measure_traversal(
    collection: &HamtCollection<'_>,
    root: StructuralHash,
    keys: &[u64],
    store: &PackfileStorage,
    batched: bool,
) -> Measurement {
    store.evict_resident_caches();
    store.reset_stats();
    let start = Instant::now();
    let values = if batched {
        collection.get_many_batched::<u64, Vec<u8>>(root, keys)
    } else {
        collection.get_many::<u64, Vec<u8>>(root, keys)
    }
    .expect("HAMT read");
    let elapsed = start.elapsed();
    assert_eq!(
        values.len(),
        keys.len(),
        "reader returns one result per key"
    );
    black_box(values);
    Measurement {
        elapsed,
        counters: ReadCounters::from_store(store),
    }
}

fn slot(hash: &StructuralHash, depth: usize) -> usize {
    let bit_offset = depth.saturating_mul(BRANCH_BITS);
    let byte_index = bit_offset / 8;
    let bit_shift = bit_offset % 8;
    let mut word = u16::from(hash[byte_index]);
    if let Some(next) = hash.get(byte_index.saturating_add(1)) {
        word |= u16::from(*next) << 8;
    }
    usize::from((word >> bit_shift) & 0x1f)
}

fn packed_index(bitmap: u32, slot: usize) -> usize {
    (bitmap & ((1_u32 << slot).wrapping_sub(1))).count_ones() as usize
}

/// Exact node frontier that a batched reader needs for this query set, derived
/// from the already-built in-memory tree. It is used only to time the storage
/// batches and verified decodes separately from trie traversal.
fn frontiers(root: &Root, keys: &[u64]) -> Vec<Vec<StructuralHash>> {
    let mut levels = vec![BTreeSet::new(); 53];
    for key in keys {
        let path = key_path_hash(KEY, key);
        let mut node = Arc::clone(root);
        for depth in 0..levels.len() {
            levels[depth].insert(node.structural_hash);
            if node.is_collision() {
                break;
            }
            let current_slot = slot(&path, depth);
            let bit = 1_u32 << current_slot;
            if node.datamap & bit != 0 || node.nodemap & bit == 0 {
                break;
            }
            let child_index = packed_index(node.nodemap, current_slot);
            match &node.children[child_index] {
                NodeRef::Resolved(child) => node = Arc::clone(child),
                NodeRef::Lazy(_) => unreachable!("benchmark roots stay resolved"),
            }
        }
    }
    levels
        .into_iter()
        .take_while(|level| !level.is_empty())
        .map(|level| level.into_iter().collect())
        .collect()
}

struct Decomposed {
    storage_elapsed: Duration,
    storage_records: usize,
    decode_elapsed: Duration,
    decoded_records: usize,
    counters: ReadCounters,
}

fn measure_frontier_storage_and_decode(
    store: &PackfileStorage,
    root: &Root,
    collection: [u8; 16],
    keys: &[u64],
) -> Decomposed {
    let levels = frontiers(root, keys);
    store.evict_resident_caches();
    store.reset_stats();
    let storage_start = Instant::now();
    let mut payloads = BTreeMap::<StructuralHash, Vec<u8>>::new();
    for hashes in &levels {
        let ids = hashes
            .iter()
            .map(mtxdb::state_hamt_node_id)
            .collect::<Vec<_>>();
        let records = store
            .get_many(&collection, &ids)
            .expect("frontier get_many");
        assert_eq!(
            records.len(),
            hashes.len(),
            "storage preserves request order"
        );
        for (hash, record) in hashes.iter().zip(records) {
            let record = record.expect("frontier node exists");
            payloads.insert(*hash, record.bytes.to_vec());
        }
    }
    let storage_elapsed = storage_start.elapsed();
    let counters = ReadCounters::from_store(store);

    let decode_start = Instant::now();
    for (hash, bytes) in &payloads {
        let decoded = PersistedInternalNode::<u64, Vec<u8>>::decode_v1_verified(bytes, KEY, *hash)
            .expect("verified persisted node");
        black_box(decoded);
    }
    let decode_elapsed = decode_start.elapsed();

    Decomposed {
        storage_elapsed,
        storage_records: payloads.len(),
        decode_elapsed,
        decoded_records: payloads.len(),
        counters,
    }
}

fn report(history: &str, policy: &str, mode: &str, width: usize, measurement: &Measurement) {
    let width_f64 = f64::from(u32::try_from(width).unwrap_or(u32::MAX));
    let c = measurement.counters;
    println!(
        "  history={history:<11} policy={policy:<13} mode={mode:<10} q={width:<3} \
         ns/query={:>10.1} get={:<5} get_many={:<4} records={:<5} misses={:<4} \
         shards={:<3} runs={:<5} span_bytes={:<10} candidates={:<5} frame_bytes={:<10} \
         extents={:<4} prefetch_bytes={:<10}",
        measurement.elapsed.as_secs_f64() * 1_000_000_000.0 / width_f64,
        c.get_calls,
        c.get_many_calls,
        c.get_many_records,
        c.get_many_misses,
        c.shards_touched,
        c.runs,
        c.span_bytes,
        c.candidate_reads,
        c.candidate_frame_bytes,
        c.plan_extents,
        c.prefetch_bytes,
    );
}

fn run_history(
    history: &str,
    dir: PathBuf,
    root: &Root,
    nodes: &EncodedNodes,
    query_sizes: &[usize],
    records: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let db = Database::open(dir.clone())?;
    let store = db.pool(ShardType::State);
    store.set_stats_enabled(true);
    let collection = HamtCollection::new(store, COLLECTION, KEY);
    println!(
        "history={history} nodes={} queries={query_sizes:?}",
        nodes.len()
    );

    for policy in policies() {
        store.set_read_plan_policy(policy.value);
        for width in query_sizes {
            let keys = query_keys(records, *width);
            let sequential =
                measure_traversal(&collection, root.structural_hash, &keys, store, false);
            let batched = measure_traversal(&collection, root.structural_hash, &keys, store, true);
            let decomposition = measure_frontier_storage_and_decode(store, root, COLLECTION, &keys);
            report(history, policy.name, "sequential", *width, &sequential);
            report(history, policy.name, "batched", *width, &batched);
            let records_f64 =
                f64::from(u32::try_from(decomposition.storage_records).unwrap_or(u32::MAX));
            println!(
                "  history={history:<11} policy={:<13} mode=decompose  q={:<3} \
                 frontier_depths={} frontier_nodes={} storage_ms={:.3} storage_ns/node={:.1} \
                 decode_ms={:.3} decode_ns/node={:.1} get_many={} runs={} span_bytes={} \
                 candidates={} frame_bytes={} extents={} prefetch_bytes={}",
                policy.name,
                width,
                frontiers(root, &keys).len(),
                decomposition.storage_records,
                decomposition.storage_elapsed.as_secs_f64() * 1_000.0,
                decomposition.storage_elapsed.as_secs_f64() * 1_000_000_000.0
                    / records_f64.max(1.0),
                decomposition.decode_elapsed.as_secs_f64() * 1_000.0,
                decomposition.decode_elapsed.as_secs_f64() * 1_000_000_000.0 / records_f64.max(1.0),
                decomposition.counters.get_many_calls,
                decomposition.counters.runs,
                decomposition.counters.span_bytes,
                decomposition.counters.candidate_reads,
                decomposition.counters.candidate_frame_bytes,
                decomposition.counters.plan_extents,
                decomposition.counters.prefetch_bytes,
            );
            assert_eq!(
                collection.get_many::<u64, Vec<u8>>(root.structural_hash, &keys)?,
                collection.get_many_batched::<u64, Vec<u8>>(root.structural_hash, &keys)?,
                "batch result parity for history={history}, policy={}, q={width}",
                policy.name,
            );
        }
    }

    drop(db);
    let _ = fs::remove_dir_all(dir);
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let records = env_usize("MTXDB_HAMT_RECORDS", 32_768);
    assert!(records > 0, "MTXDB_HAMT_RECORDS must be positive");
    let batch_size = env_usize("MTXDB_HAMT_BATCH_SIZE", 512).max(1);
    let query_sizes = query_widths();
    let root_dir = std::env::var_os("MTXDB_BENCH_ROOT")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join(format!("mtxdb-hamt-batch-read-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root_dir);
    fs::create_dir_all(&root_dir)?;

    let bulk_dir = root_dir.join("bulk");
    let bulk_db = Database::open(bulk_dir.clone())?;
    let (bulk_root, bulk_nodes) = build_bulk(records)?;
    commit_nodes(&bulk_db, &bulk_nodes)?;
    drop(bulk_db);
    run_history(
        "bulk",
        bulk_dir,
        &bulk_root,
        &bulk_nodes,
        &query_sizes,
        records,
    )?;

    let incremental_dir = root_dir.join("incremental");
    let incremental_db = Database::open(incremental_dir.clone())?;
    let (incremental_root, incremental_nodes) =
        build_incremental(&incremental_db, records, batch_size)?;
    drop(incremental_db);
    run_history(
        "incremental",
        incremental_dir,
        &incremental_root,
        &incremental_nodes,
        &query_sizes,
        records,
    )?;

    let _ = fs::remove_dir_all(root_dir);
    Ok(())
}
