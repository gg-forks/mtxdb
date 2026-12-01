//! Gate benchmark: `RunStore` (`MTXRUN01`) vs a resident `BucketIndex`.
//!
//! Standalone: no engine plumbing. Run with
//!
//! ```text
//! MTXDB_RUN_BENCH_N=10000000 \
//! MTXDB_RUN_BENCH_DIR=/run/media/shane/shane4tb-ent/.mtxdb-run-bench \
//! cargo bench --ignore-rust-version --bench run_store_vs_bucket
//! ```
//!
//! Every result line starts with `BENCH ` so it can be grepped from a log.
//!
//! The comparison is deliberately fair:
//!
//! - A bucket hit is `BucketIndex::lookup` plus the same 33-byte entry read a
//!   run hit pays, from a pack file opened `POSIX_FADV_RANDOM`.
//! - Point samples and batches draw distinct ids, and only whole batches are
//!   timed, so a warm repeated key cannot dominate a result.
//! - Store memory comes from a fresh child process that only opens the store,
//!   and every pass reports `read_bytes` and major faults from `/proc`.

use std::collections::HashSet;
use std::convert::Infallible;
use std::env;
use std::fmt::Display;
use std::fs::{self, File};
use std::hint::black_box;
use std::io::{BufWriter, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use mtxdb::index::run_store::RunStore;
use mtxdb::index::sorted_run::{RunId, RunOp, RunRecord};
use mtxdb::index::{BucketIndex, IndexConfig, InsertError};
use rustix::fs::{fadvise, Advice};

const COLLECTION: [u8; 16] = [0x5a; 16];
const VALUE_LEN: u16 = 8;
/// Bytes in one run entry with an 8-byte value: a 12-byte id suffix, an 8-byte
/// LSN, a 1-byte kind, the 8-byte value and a 4-byte CRC. A 13-byte suffix
/// (when the bucket and tag leave 97 bits) makes it 34; the baseline uses the
/// smaller figure for all run shapes so it cannot understate the comparison.
const RECORD_LEN: usize = 33;
const POINT_SAMPLES: usize = 10_000;
const BATCHES: usize = 200;
const BATCH_SIZES: [usize; 4] = [1, 8, 64, 256];
/// A denser table than the default two-times allocation, for the memory
/// comparison at a comparable occupancy.
const DENSE_LOAD_PERCENT: u8 = 90;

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

/// One `/proc/self/status` field in KiB.
fn status_kb(field: &str) -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix(field)?.strip_prefix(':')?;
            rest.split_whitespace().next()?.parse().ok()
        })
        .unwrap_or(0)
}

/// Physical I/O counters for one pass.
#[derive(Clone, Copy, Default)]
struct IoStats {
    read_bytes: u64,
    majflt: u64,
}

impl IoStats {
    fn now() -> Self {
        let read_bytes = fs::read_to_string("/proc/self/io")
            .ok()
            .and_then(|io| {
                io.lines()
                    .find_map(|line| line.strip_prefix("read_bytes:")?.trim().parse().ok())
            })
            .unwrap_or(0);
        let majflt = fs::read_to_string("/proc/self/stat")
            .ok()
            .and_then(|stat| {
                let rest = stat.rsplit_once(')')?.1;
                rest.split_whitespace().nth(9)?.parse().ok()
            })
            .unwrap_or(0);
        Self { read_bytes, majflt }
    }

    fn delta(self, earlier: Self) -> Self {
        Self {
            read_bytes: self.read_bytes.saturating_sub(earlier.read_bytes),
            majflt: self.majflt.saturating_sub(earlier.majflt),
        }
    }
}

/// Drop the page cache for the store's run files.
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

fn evict_file(file: &File) {
    let _ = fadvise(file, 0, None, Advice::DontNeed);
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

fn splitmix(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// `count` distinct indices below `len`, by Floyd's algorithm.
fn distinct_indices(count: usize, len: usize, seed: u64) -> Vec<usize> {
    let count = count.min(len);
    let mut state = seed;
    let mut chosen = HashSet::with_capacity(count);
    let mut out = Vec::with_capacity(count);
    for j in len.saturating_sub(count)..len {
        let bound = u64::try_from(j).expect("index fits u64").saturating_add(1);
        let picked = splitmix(&mut state)
            .checked_rem(bound)
            .expect("nonzero bound");
        let t = usize::try_from(picked).expect("index fits usize");
        let pick = if chosen.insert(t) {
            t
        } else {
            let fresh = chosen.insert(j);
            debug_assert!(fresh, "Floyd's algorithm revisits the cursor");
            j
        };
        out.push(pick);
    }
    out
}

/// Write `n` fixed-width records, then reopen the file `POSIX_FADV_RANDOM`.
fn build_pack(path: &Path, n: usize) -> File {
    let total = n.saturating_mul(RECORD_LEN);
    let file = File::create(path).expect("pack file");
    let mut writer = BufWriter::new(file);
    let chunk = [0x5a_u8; 4096];
    let mut left = total;
    while left > 0 {
        let take = left.min(chunk.len());
        writer.write_all(&chunk[..take]).expect("pack write");
        left = left.saturating_sub(take);
    }
    writer.flush().expect("pack flush");
    // Clean the pages so a later DONTNEED actually drops them; otherwise the
    // first baseline pass reads its own dirty write from the cache.
    writer.get_ref().sync_all().expect("pack sync");
    let file = File::open(path).expect("pack open");
    let _ = fadvise(&file, 0, None, Advice::Random);
    file
}

fn build_bucket(keys: &[RunId], capacity: usize, config: IndexConfig) -> BucketIndex {
    let bucket = BucketIndex::with_config(capacity, config);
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
    bucket
}

fn measure_bucket(bucket: &BucketIndex, ids: &[RunId]) -> Vec<Duration> {
    let mut latencies = Vec::with_capacity(ids.len());
    for id in ids {
        let started = Instant::now();
        black_box(bucket.lookup(id));
        latencies.push(started.elapsed());
    }
    latencies
}

/// A bucket hit including the record read the run-backed path also pays.
fn measure_bucket_read(
    bucket: &BucketIndex,
    pack: &File,
    ids: &[RunId],
) -> (Vec<Duration>, IoStats) {
    let before = IoStats::now();
    let mut buffer = [0_u8; RECORD_LEN];
    let mut latencies = Vec::with_capacity(ids.len());
    for id in ids {
        let started = Instant::now();
        if let Some((_, offset)) = bucket.lookup(id) {
            pack.read_exact_at(&mut buffer, offset.saturating_mul(RECORD_LEN as u64))
                .expect("pack record read");
        }
        black_box(&buffer);
        latencies.push(started.elapsed());
    }
    (latencies, IoStats::now().delta(before))
}

fn report_latencies(label: &str, latencies: &mut [Duration]) {
    latencies.sort();
    println!(
        "{label} p50_us={:.3} p95_us={:.3} p99_us={:.3}",
        micros(percentile(latencies, 50)),
        micros(percentile(latencies, 95)),
        micros(percentile(latencies, 99)),
    );
}

fn build_store(dir: &Path, keys: &[RunId], runs: usize) -> (Duration, Vec<Duration>) {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).expect("bench directory");
    let started = Instant::now();
    let mut store =
        mtxdb::index::run_store::test_util::create_pack_derived(dir, COLLECTION, VALUE_LEN)
            .expect("create run store");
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

fn measure_point(store: &RunStore, ids: &[RunId]) -> (Vec<Duration>, u64, IoStats) {
    let reads_before = store.reads();
    let before = IoStats::now();
    let mut latencies = Vec::with_capacity(ids.len());
    for id in ids {
        let started = Instant::now();
        black_box(store.get(id).expect("get"));
        latencies.push(started.elapsed());
    }
    (
        latencies,
        store.reads().saturating_sub(reads_before),
        IoStats::now().delta(before),
    )
}

/// Only whole batches, over distinct ids caller-provided in distinct order.
fn measure_batch(store: &RunStore, ids: &[RunId], batch: usize) -> (f64, f64, IoStats) {
    let batch = batch.max(1).min(ids.len());
    let whole = ids.len().checked_div(batch).unwrap_or(0);
    if whole == 0 {
        return (0.0, 0.0, IoStats::default());
    }
    let reads_before = store.reads();
    let before = IoStats::now();
    let started = Instant::now();
    for b in 0..whole {
        let start = b.saturating_mul(batch);
        let end = start.saturating_add(batch).min(ids.len());
        black_box(store.get_many(&ids[start..end]).expect("get_many"));
    }
    let elapsed = started.elapsed();
    let ops = whole.saturating_mul(batch).max(1);
    (
        micros(elapsed) / metric_f64(whole),
        metric_f64(store.reads().saturating_sub(reads_before)) / metric_f64(ops),
        IoStats::now().delta(before),
    )
}

/// A bench-local copy of `SortedRun::open` that omits the eager tag-order scan.
///
/// Production `open()` must always scan: a lookup narrows its search with the
/// tag bounds, so unsorted tags could hide a live id without reading any entry,
/// and the metadata checksum cannot prove the writer sorted them. This copy
/// exists only to price that scan. Keep it in step with
/// `src/engine/index/sorted_run.rs` if the on-disk format changes.
mod fast_open {
    use std::fs::{self, File};
    use std::hint::black_box;
    use std::io;
    use std::os::unix::fs::FileExt;
    use std::path::Path;

    const HEADER_LEN: usize = 64;
    const CRC_AT: usize = 56;
    const ID_LEN: usize = 16;
    const ENTRY_CRC_LEN: usize = 4;
    const MAX_VALUE_LEN: u16 = 1024;
    const MAX_BUCKET_BITS: u32 = 28;
    const SELECT_STRIDE: u64 = 256;
    const MAGIC: [u8; 8] = *b"MTXRUN01";
    const VERSION: u32 = 1;

    #[derive(Clone, Copy)]
    struct Shape {
        bucket_bits: u32,
        tag_bits: u32,
        value_len: u16,
    }

    impl Shape {
        fn rest_bits(self) -> u32 {
            128_u32
                .saturating_sub(self.bucket_bits)
                .saturating_sub(self.tag_bits)
        }

        fn suffix_len(self) -> usize {
            self.rest_bits().div_ceil(8) as usize
        }

        fn tag_len(self) -> usize {
            (self.tag_bits / 8) as usize
        }

        fn stride(self) -> usize {
            self.suffix_len()
                .saturating_add(8 + 1 + ENTRY_CRC_LEN)
                .saturating_add(usize::from(self.value_len))
        }

        fn buckets(self) -> u64 {
            1_u64 << self.bucket_bits
        }
    }

    /// Open every `*.run` in `dir` the way `RunStore::open` does, minus the
    /// tag-order pass, and return the total entry count as a sanity check.
    pub(crate) fn open_store(dir: &Path) -> io::Result<u64> {
        let mut entries = 0_u64;
        for item in fs::read_dir(dir)? {
            let path = item?.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("run") {
                continue;
            }
            entries = entries.saturating_add(open_run(&path)?);
        }
        Ok(entries)
    }

    #[allow(clippy::too_many_lines)]
    fn open_run(path: &Path) -> io::Result<u64> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < HEADER_LEN as u64 {
            return corrupt("shorter than the header");
        }
        let mut header = [0_u8; HEADER_LEN];
        file.read_exact_at(&mut header, 0)?;
        if header[0..8] != MAGIC {
            return corrupt("magic");
        }
        if le_u32(&header[8..12]) != VERSION {
            return corrupt("version");
        }
        let shape = Shape {
            value_len: le_u16(&header[12..14]),
            bucket_bits: le_u32(&header[16..20]),
            tag_bits: le_u32(&header[20..24]),
        };
        let entry_count = le_u64(&header[24..32]);
        let meta_offset = le_u64(&header[32..40]);
        let meta_len = le_u64(&header[40..48]);
        if le_u16(&header[14..16]) != 0 || le_u32(&header[60..64]) != 0 {
            return corrupt("reserved field");
        }
        if shape.value_len == 0
            || shape.value_len > MAX_VALUE_LEN
            || shape.bucket_bits > MAX_BUCKET_BITS
            || !matches!(shape.tag_bits, 8 | 16)
            || entry_count == 0
        {
            return corrupt("header parameters");
        }
        let data_end = entry_count
            .checked_mul(shape.stride() as u64)
            .and_then(|len| len.checked_add(HEADER_LEN as u64));
        if data_end != Some(meta_offset) || meta_offset.checked_add(meta_len) != Some(file_len) {
            return corrupt("metadata bounds");
        }
        let bitmap_bits = entry_count.saturating_add(shape.buckets());
        let word_count = bitmap_bits.div_ceil(64);
        let expected_meta_len = entry_count
            .checked_mul(shape.tag_len() as u64)
            .and_then(|tags| tags.checked_add(word_count.saturating_mul(8)))
            .and_then(|len| len.checked_add(ID_LEN as u64));
        if expected_meta_len != Some(meta_len) {
            return corrupt("metadata length");
        }
        let meta_len = usize::try_from(meta_len).map_err(|_| invalid("metadata length"))?;
        let bitmap_words = usize::try_from(word_count).map_err(|_| invalid("metadata length"))?;
        let mut meta = vec![0_u8; meta_len];
        file.read_exact_at(&mut meta, meta_offset)?;

        let mut zeroed = header;
        zeroed[CRC_AT..CRC_AT + 4].fill(0);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&zeroed);
        hasher.update(&meta);
        if hasher.finalize() != le_u32(&header[CRC_AT..CRC_AT + 4]) {
            return corrupt("metadata checksum");
        }

        let mut selects: Vec<u64> = Vec::with_capacity(
            usize::try_from(shape.buckets().div_ceil(SELECT_STRIDE)).unwrap_or(0),
        );
        let (mut entries, mut zeros) = (0_u64, 0_u64);
        let words = bitmap_words as u64;
        let mut word_index = 0_u64;
        while word_index < words {
            let word_start = word_index.saturating_mul(64);
            if word_start >= bitmap_bits {
                break;
            }
            let bits_in_word = bitmap_bits.saturating_sub(word_start).min(64);
            let mask = if bits_in_word == 64 {
                u64::MAX
            } else {
                let shift = u32::try_from(bits_in_word).expect("bits fit u32");
                1_u64
                    .checked_shl(shift)
                    .expect("partial word shifts by less than 64")
                    .saturating_sub(1)
            };
            let Some(word) = word_at(&meta, usize::try_from(word_index).expect("word fits")) else {
                return corrupt("bitmap length");
            };
            let mut remaining = word & mask;
            let mut cursor = 0_u64;
            loop {
                if remaining == 0 {
                    if cursor < bits_in_word {
                        zeros = zeros.saturating_add(record_zero_selects(
                            &mut selects,
                            zeros,
                            word_start.saturating_add(cursor),
                            bits_in_word.saturating_sub(cursor),
                        ));
                    }
                    break;
                }
                let offset = u64::from(remaining.trailing_zeros());
                if offset > cursor {
                    zeros = zeros.saturating_add(record_zero_selects(
                        &mut selects,
                        zeros,
                        word_start.saturating_add(cursor),
                        offset.saturating_sub(cursor),
                    ));
                }
                if entries == entry_count {
                    return corrupt("bitmap entry count");
                }
                entries = entries.saturating_add(1);
                remaining &= remaining.saturating_sub(1);
                cursor = offset.saturating_add(1);
            }
            word_index = word_index.saturating_add(1);
        }

        let ends_closed = bitmap_bits
            .checked_sub(1)
            .is_some_and(|last| !bit(&meta, bitmap_words, last));
        let split = usize::try_from(bitmap_bits / 64).expect("word offset fits");
        let tail = bitmap_bits % 64;
        let mut padding_clear =
            tail == 0 || word_at(&meta, split).is_none_or(|word| word & (u64::MAX << tail) == 0);
        if padding_clear {
            let after = if tail == 0 {
                split
            } else {
                split.saturating_add(1)
            };
            padding_clear = (after..bitmap_words)
                .all(|index| word_at(&meta, index).is_some_and(|word| word == 0));
        }
        if entries != entry_count || zeros != shape.buckets() || !ends_closed || !padding_clear {
            return corrupt("bitmap shape");
        }
        // Keep the select construction: it is part of the real open, so it
        // must be part of the comparison.
        black_box(&selects);
        Ok(entry_count)
    }

    fn word_at(meta: &[u8], index: usize) -> Option<u64> {
        let start = ID_LEN.checked_add(index.checked_mul(8)?)?;
        let bytes = meta.get(start..start.checked_add(8)?)?;
        Some(u64::from_le_bytes(
            bytes.try_into().expect("eight-byte bitmap word"),
        ))
    }

    fn bit(meta: &[u8], words: usize, position: u64) -> bool {
        usize::try_from(position / 64)
            .ok()
            .filter(|word| *word < words)
            .and_then(|word| word_at(meta, word))
            .is_some_and(|word| word >> (position % 64) & 1 == 1)
    }

    fn record_zero_selects(selects: &mut Vec<u64>, first_rank: u64, start: u64, count: u64) -> u64 {
        if count == 0 {
            return 0;
        }
        let remainder = first_rank
            .checked_rem(SELECT_STRIDE)
            .expect("nonzero stride");
        let mut offset = if remainder == 0 {
            0
        } else {
            SELECT_STRIDE.saturating_sub(remainder)
        };
        while offset < count {
            selects.push(start.saturating_add(offset));
            offset = offset.saturating_add(SELECT_STRIDE);
        }
        count
    }

    fn le_u16(bytes: &[u8]) -> u16 {
        u16::from_le_bytes(bytes.try_into().expect("two-byte field"))
    }

    fn le_u32(bytes: &[u8]) -> u32 {
        u32::from_le_bytes(bytes.try_into().expect("four-byte field"))
    }

    fn le_u64(bytes: &[u8]) -> u64 {
        u64::from_le_bytes(bytes.try_into().expect("eight-byte field"))
    }

    fn invalid(what: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, what)
    }

    fn corrupt<T>(what: &'static str) -> io::Result<T> {
        Err(invalid(what))
    }
}

/// Child mode: open the store in a fresh process and report its memory.
fn open_only(dir: &Path) {
    let runs = env::var("MTXDB_RUN_BENCH_RUNS").unwrap_or_else(|_| "?".to_owned());
    let rss_before = status_kb("VmRSS");
    let file_before = status_kb("RssFile");
    let io_before = IoStats::now();
    let store = RunStore::open(dir, COLLECTION, VALUE_LEN).expect("open run store");
    let io = IoStats::now().delta(io_before);
    println!(
        "BENCH run_mem runs={runs} rss_kb={} rss_delta_kb={} rss_anon_kb={} rss_file_kb={} \
         rss_file_delta_kb={} rss_shmem_kb={} private_bytes={} mapped_bytes={} majflt={} \
         read_bytes={}",
        status_kb("VmRSS"),
        status_kb("VmRSS").saturating_sub(rss_before),
        status_kb("RssAnon"),
        status_kb("RssFile"),
        status_kb("RssFile").saturating_sub(file_before),
        status_kb("RssShmem"),
        store.index_bytes(),
        store.mapped_bytes(),
        io.majflt,
        io.read_bytes,
    );
}

/// Re-exec this binary to open `dir` with no allocator history from the build.
fn memory_probe(dir: &Path, runs: usize) {
    let exe = env::current_exe().expect("current benchmark exe");
    let output = Command::new(exe)
        .env("MTXDB_RUN_BENCH_OPEN", dir)
        .env("MTXDB_RUN_BENCH_RUNS", runs.to_string())
        .output()
        .expect("memory probe child");
    if !output.status.success() {
        println!(
            "BENCH run_mem runs={runs} status={:?} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        return;
    }
    print!("{}", String::from_utf8_lossy(&output.stdout));
}

#[allow(clippy::too_many_lines)]
fn main() {
    if let Ok(dir) = env::var("MTXDB_RUN_BENCH_OPEN") {
        open_only(Path::new(&dir));
        return;
    }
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
    fs::create_dir_all(&dir).expect("bench directory");

    eprintln!("BENCH start n={n} dir={}", dir.display());
    let generate_started = Instant::now();
    let n_u64 = u64::try_from(n).expect("benchmark row count fits u64");
    let keys: Vec<RunId> = (0..n_u64).map(|i| key("ev", i)).collect();
    eprintln!(
        "BENCH generate n={n} elapsed_ms={:.1}",
        micros(generate_started.elapsed()) / 1000.0
    );

    let hit_indices = distinct_indices(POINT_SAMPLES, n, 0x1234_5678);
    let hit_ids: Vec<RunId> = hit_indices.iter().map(|index| keys[*index]).collect();
    let miss_ids: Vec<RunId> = (0..POINT_SAMPLES as u64).map(|i| key("miss", i)).collect();

    let pack = build_pack(&dir.join("pack.bin"), n);
    let batch_total: usize = BATCHES.saturating_mul(BATCH_SIZES.iter().copied().sum());
    let batch_hit_indices = distinct_indices(batch_total, n, 0x0bad_cafe);
    let batch_miss_ids: Vec<RunId> = (0..u64::try_from(batch_total).expect("fits u64"))
        .map(|i| key("bm", i))
        .collect();

    // 1. Resident BucketIndex at the default two-times allocation.
    let capacity = BucketIndex::capacity_for_entries(n, 64).expect("bucket capacity");
    let build_started = Instant::now();
    let bucket = build_bucket(&keys, capacity, IndexConfig::default());
    let bucket_build = build_started.elapsed();
    let bucket_bytes = bucket.resident_bytes();
    println!(
        "BENCH bucket n={n} capacity={} len={} load_pct={:.1} build_ms={:.1} \
         resident_bytes={bucket_bytes} resident_mib={:.1}",
        bucket.capacity(),
        bucket.len(),
        metric_f64(bucket.len()) * 100.0 / metric_f64(bucket.capacity()),
        micros(bucket_build) / 1000.0,
        metric_f64(bucket_bytes) / (1024.0 * 1024.0),
    );
    let mut latencies = measure_bucket(&bucket, &hit_ids);
    report_latencies("BENCH bucket_hits", &mut latencies);
    let mut latencies = measure_bucket(&bucket, &miss_ids);
    report_latencies("BENCH bucket_misses", &mut latencies);
    evict_file(&pack);
    let (mut latencies, io) = measure_bucket_read(&bucket, &pack, &hit_ids);
    report_latencies("BENCH bucket_read_hits", &mut latencies);
    println!(
        "BENCH bucket_read_io read_bytes_per_op={:.1} majflt_per_op={:.4}",
        metric_f64(io.read_bytes) / metric_f64(hit_ids.len()),
        metric_f64(io.majflt) / metric_f64(hit_ids.len()),
    );
    drop(bucket);

    // 2. Resident BucketIndex at a denser configured load factor.
    let dense_config = IndexConfig {
        seed: 1,
        floor: 64,
        load_factor_percent: DENSE_LOAD_PERCENT,
    };
    let dense_capacity =
        BucketIndex::capacity_for_entries_with_config(n, 64, dense_config).expect("dense capacity");
    let build_started = Instant::now();
    let dense = build_bucket(&keys, dense_capacity, dense_config);
    let dense_build = build_started.elapsed();
    let dense_bytes = dense.resident_bytes();
    println!(
        "BENCH bucket_dense n={n} capacity={} len={} load_pct={:.1} build_ms={:.1} \
         resident_bytes={dense_bytes} resident_mib={:.1}",
        dense.capacity(),
        dense.len(),
        metric_f64(dense.len()) * 100.0 / metric_f64(dense.capacity()),
        micros(dense_build) / 1000.0,
        metric_f64(dense_bytes) / (1024.0 * 1024.0),
    );
    let mut latencies = measure_bucket(&dense, &hit_ids);
    report_latencies("BENCH bucket_dense_hits", &mut latencies);
    evict_file(&pack);
    let (mut latencies, io) = measure_bucket_read(&dense, &pack, &hit_ids);
    report_latencies("BENCH bucket_dense_read_hits", &mut latencies);
    println!(
        "BENCH bucket_dense_read_io read_bytes_per_op={:.1} majflt_per_op={:.4}",
        metric_f64(io.read_bytes) / metric_f64(hit_ids.len()),
        metric_f64(io.majflt) / metric_f64(hit_ids.len()),
    );
    drop(dense);

    // 3. RunStore at the requested run counts.
    for runs in run_shapes {
        let store_dir = dir.join(format!("runs-{runs}"));
        let (build_elapsed, flush_times) = build_store(&store_dir, &keys, runs);
        let flush_total: Duration = flush_times.iter().copied().sum();
        drop(flush_times);

        evict(&store_dir);
        memory_probe(&store_dir, runs);

        // A bench-local open that skips only the tag-order scan, so the scan's
        // cost is visible next to the validated path rather than inferred.
        evict(&store_dir);
        let fast_started = Instant::now();
        let fast_entries = fast_open::open_store(&store_dir).expect("open without the tag scan");
        let fast_elapsed = fast_started.elapsed();
        assert_eq!(
            fast_entries,
            u64::try_from(n).expect("entry count fits u64"),
            "the bench-local open saw {fast_entries} entries"
        );
        println!(
            "BENCH run_open_fast runs={runs} open_ms={:.2}",
            micros(fast_elapsed) / 1000.0,
        );

        evict(&store_dir);
        let open_io_before = IoStats::now();
        let open_started = Instant::now();
        let store = RunStore::open(&store_dir, COLLECTION, VALUE_LEN).expect("open run store");
        let open_elapsed = open_started.elapsed();
        let open_io = IoStats::now().delta(open_io_before);
        println!(
            "BENCH run n={n} runs={runs} build_ms={:.1} flush_ms={:.1} open_ms={:.2} \
             open_read_bytes={} private_bytes={} private_mib={:.2} mapped_bytes={} mapped_mib={:.2}",
            micros(build_elapsed) / 1000.0,
            micros(flush_total) / 1000.0,
            micros(open_elapsed) / 1000.0,
            open_io.read_bytes,
            store.index_bytes(),
            metric_f64(store.index_bytes()) / (1024.0 * 1024.0),
            store.mapped_bytes(),
            metric_f64(store.mapped_bytes()) / (1024.0 * 1024.0),
        );

        evict(&store_dir);
        let (mut latencies, reads, io) = measure_point(&store, &hit_ids);
        report_latencies("BENCH run_hits", &mut latencies);
        println!(
            "BENCH run_hit_io runs={runs} reads_per_op={:.4} read_bytes_per_op={:.1} \
             majflt_per_op={:.4}",
            metric_f64(reads) / metric_f64(hit_ids.len()),
            metric_f64(io.read_bytes) / metric_f64(hit_ids.len()),
            metric_f64(io.majflt) / metric_f64(hit_ids.len()),
        );

        evict(&store_dir);
        let (mut latencies, reads, io) = measure_point(&store, &miss_ids);
        report_latencies("BENCH run_misses", &mut latencies);
        println!(
            "BENCH run_miss_io runs={runs} reads_per_op={:.4} read_bytes_per_op={:.1} \
             majflt_per_op={:.4}",
            metric_f64(reads) / metric_f64(miss_ids.len()),
            metric_f64(io.read_bytes) / metric_f64(miss_ids.len()),
            metric_f64(io.majflt) / metric_f64(miss_ids.len()),
        );

        // Each batch size gets a disjoint slice of distinct ids.
        let mut cursor = 0_usize;
        for batch in BATCH_SIZES {
            let take = BATCHES.saturating_mul(batch);
            let end = cursor.saturating_add(take).min(batch_hit_indices.len());
            let hit_batch: Vec<RunId> = batch_hit_indices[cursor..end]
                .iter()
                .map(|index| keys[*index])
                .collect();
            let miss_batch: Vec<RunId> = batch_miss_ids[cursor..end].to_vec();
            cursor = end;

            evict(&store_dir);
            let (per_batch_us, reads_per_op, io) = measure_batch(&store, &hit_batch, batch);
            println!(
                "BENCH run_batch_hits runs={runs} batch={batch} batches={} per_batch_us={per_batch_us:.1} \
                 per_op_us={:.1} reads_per_op={reads_per_op:.4} read_bytes_per_op={:.1} \
                 majflt_per_op={:.4}",
                hit_batch.len().checked_div(batch).unwrap_or(0),
                per_batch_us / metric_f64(batch),
                metric_f64(io.read_bytes) / metric_f64(hit_batch.len()),
                metric_f64(io.majflt) / metric_f64(hit_batch.len()),
            );

            evict(&store_dir);
            let (per_batch_us, reads_per_op, io) = measure_batch(&store, &miss_batch, batch);
            println!(
                "BENCH run_batch_misses runs={runs} batch={batch} batches={} per_batch_us={per_batch_us:.1} \
                 per_op_us={:.1} reads_per_op={reads_per_op:.4} read_bytes_per_op={:.1} \
                 majflt_per_op={:.4}",
                miss_batch.len().checked_div(batch).unwrap_or(0),
                per_batch_us / metric_f64(batch),
                metric_f64(io.read_bytes) / metric_f64(miss_batch.len()),
                metric_f64(io.majflt) / metric_f64(miss_batch.len()),
            );
        }
        drop(store);
        let _ = fs::remove_dir_all(&store_dir);
    }
    let _ = fs::remove_file(dir.join("pack.bin"));
    eprintln!("BENCH done");
}
