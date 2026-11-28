use super::*;
use std::sync::atomic::AtomicU32;

const COLLECTION: [u8; 16] = [7; 16];
const VALUE_LEN: u16 = 8;

/// A directory removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "mtxdb-sorted-run-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .expect("list test directory")
            .map(|entry| {
                entry
                    .expect("directory entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Ids in the order of `n`, spread over the top bits as hashes would be, with
/// gaps between them. `n` must be below 8192.
fn id(n: u32) -> RunId {
    assert!(n < 8192, "id range");
    ((u128::from(n) << 115) | 1).to_be_bytes()
}

/// Ids that differ only in their low bits, so they share a bucket and a tag in
/// every shape: what a caller grinding ids would aim for.
fn crowded_id(n: u32) -> RunId {
    ((0xabcd_u128 << 100) | u128::from(n)).to_be_bytes()
}

/// A small deterministic generator.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn id(&mut self) -> RunId {
        ((u128::from(self.next()) << 64) | u128::from(self.next())).to_be_bytes()
    }
}

fn plain_put(id: RunId, lsn: u64) -> RunEntry {
    RunEntry {
        id,
        record: RunRecord {
            lsn,
            op: RunOp::Put(lsn.to_be_bytes().to_vec()),
        },
    }
}

fn put(n: u32, lsn: u64, value: i64) -> RunEntry {
    RunEntry {
        id: id(n),
        record: RunRecord {
            lsn,
            op: RunOp::Put(value.to_be_bytes().to_vec()),
        },
    }
}

fn delete(n: u32, lsn: u64) -> RunEntry {
    RunEntry {
        id: id(n),
        record: RunRecord {
            lsn,
            op: RunOp::Delete,
        },
    }
}

fn writer(path: &Path, expected: u64) -> SortedRunWriter {
    SortedRunWriter::create(path, COLLECTION, VALUE_LEN, expected).expect("create writer")
}

fn write_run(path: &Path, expected: u64, entries: &[RunEntry]) -> RunSummary {
    let mut writer = writer(path, expected);
    for entry in entries {
        writer.push(entry).expect("push entry");
    }
    writer.finish().expect("finish run").expect("non-empty run")
}

fn all_entries(run: &SortedRun) -> Vec<RunEntry> {
    run.entries()
        .collect::<Result<_, _>>()
        .expect("read entries")
}

/// Even ids 0..200, with every tenth one deleted.
fn sample() -> Vec<RunEntry> {
    (0..100_u32)
        .map(|n| {
            let lsn = u64::from(n).saturating_add(10);
            if n % 10 == 3 {
                delete(n.saturating_mul(2), lsn)
            } else {
                put(n.saturating_mul(2), lsn, i64::from(n))
            }
        })
        .collect()
}

#[test]
fn round_trips_puts_and_deletes() {
    let dir = TempDir::new();
    let path = dir.path("a.run");
    let entries = sample();
    let summary = write_run(&path, 100, &entries);
    assert_eq!(summary.entry_count, 100, "entry count");
    assert_eq!((summary.bucket_bits, summary.tag_bits), (7, 16), "shape");
    assert_eq!(summary.max_lsn, 109, "maximum LSN");
    assert_eq!(
        summary.file_len,
        fs::metadata(&path).expect("run metadata").len(),
        "file length"
    );

    let run = SortedRun::open(&path).expect("open run");
    assert_eq!(run.collection_id(), COLLECTION, "collection id");
    assert_eq!(run.value_len(), VALUE_LEN, "value length");
    assert_eq!(run.entry_count(), 100, "reopened entry count");
    assert_eq!(run.max_lsn(), 109, "reopened maximum LSN");
    for entry in &entries {
        assert_eq!(
            run.get(&entry.id).expect("get"),
            Some(entry.record.clone()),
            "present id"
        );
    }
    assert_eq!(all_entries(&run), entries, "iteration order and content");
    assert_eq!(dir.files(), ["a.run"], "no temporary file remains");
}

#[test]
fn absent_ids_are_none_including_outside_the_range() {
    let dir = TempDir::new();
    let path = dir.path("a.run");
    write_run(&path, 100, &sample());
    let run = SortedRun::open(&path).expect("open run");
    for n in (1..200).step_by(2).chain([199, 200, 5_000]) {
        assert_eq!(run.get(&id(n)).expect("get"), None, "absent id {n}");
    }
    assert_eq!(run.get(&[0; 16]).expect("get"), None, "below every id");
    assert_eq!(run.get(&[0xff; 16]).expect("get"), None, "above every id");
}

#[test]
fn get_many_keeps_request_order_and_joins_nearby_reads() {
    let dir = TempDir::new();
    let path = dir.path("a.run");
    write_run(&path, 100, &sample());
    let run = SortedRun::open(&path).expect("open run");

    // Descending, with duplicates and misses.
    let mut wanted: Vec<RunId> = (0..220_u32).rev().map(id).collect();
    wanted.extend([id(4), id(4), id(198)]);
    let results = run.get_many(&wanted).expect("get many");
    assert_eq!(run.reads(), 1, "the whole run fits one joined read");
    assert_eq!(results.len(), wanted.len(), "one result per request");
    for (wanted, result) in wanted.iter().zip(&results) {
        assert_eq!(*result, run.get(wanted).expect("get"), "same as get");
    }
    assert_eq!(run.get_many(&[]).expect("empty batch"), [], "empty batch");
}

/// The index and the stored suffix must together keep all 128 bits, whatever
/// the split. With 23 bucket bits and an 8-bit tag, twelve bytes would hold
/// only 127.
#[test]
fn every_shape_keeps_all_id_bits() {
    let mut random = Random(0x1234_5678_9abc_def1);
    for bucket_bits in 0..=MAX_BUCKET_BITS {
        for tag_bits in [8, 16] {
            let shape = Shape {
                bucket_bits,
                tag_bits,
                value_len: VALUE_LEN,
            };
            let split = |id: &RunId| {
                (
                    shape.bucket_of(id),
                    shape.tag_of(id),
                    id[ID_LEN - shape.suffix_len()..].to_vec(),
                )
            };
            for _ in 0..8 {
                let id = random.id();
                let (bucket, tag, suffix) = split(&id);
                assert!(bucket < shape.buckets(), "bucket range");
                assert_eq!(
                    shape.rebuild_id(bucket, tag, &suffix),
                    Some(id),
                    "rebuild with {bucket_bits}+{tag_bits}"
                );
                for bit in 0..128 {
                    let other = (u128::from_be_bytes(id) ^ (1 << bit)).to_be_bytes();
                    assert_ne!(
                        split(&other),
                        (bucket, tag, suffix.clone()),
                        "bit {bit} is lost with {bucket_bits}+{tag_bits}"
                    );
                }
            }
        }
    }
}

#[test]
fn ids_one_bit_apart_are_different_ids() {
    let dir = TempDir::new();
    let mut random = Random(42);
    let stored = random.id();
    for (name, expected) in [("narrow.run", 1 << 23), ("wide.run", 1)] {
        let path = dir.path(name);
        write_run(&path, expected, &[plain_put(stored, 1)]);
        let run = SortedRun::open(&path).expect("open run");
        assert!(
            run.get(&stored).expect("get").is_some(),
            "{name}: stored id"
        );
        for bit in 0..128 {
            let other = (u128::from_be_bytes(stored) ^ (1 << bit)).to_be_bytes();
            assert_eq!(run.get(&other).expect("get"), None, "{name}: bit {bit}");
        }
    }
}

/// Random ids over every shape the size estimate can produce, including enough
/// buckets to need many select positions, and badly wrong estimates.
#[test]
fn random_ids_round_trip_for_any_size_estimate() {
    let dir = TempDir::new();
    let mut random = Random(7);
    let mut ids: Vec<RunId> = (0..6_000).map(|_| random.id()).collect();
    ids.sort_unstable();
    ids.dedup();
    let (stored, absent): (Vec<_>, Vec<_>) = ids.iter().enumerate().partition(|(n, _)| n % 2 == 0);
    let entries: Vec<RunEntry> = stored
        .iter()
        .map(|(n, id)| plain_put(**id, *n as u64))
        .collect();
    for expected in [1, 16, 3_000, 65_536, WIDE_TAG_BELOW] {
        let path = dir.path(&format!("{expected}.run"));
        write_run(&path, expected, &entries);
        let run = SortedRun::open(&path).expect("open run");
        assert_eq!(all_entries(&run), entries, "iterate, estimate {expected}");
        let wanted: Vec<RunId> = ids.clone();
        let found = run.get_many(&wanted).expect("get many");
        for (n, found) in found.iter().enumerate() {
            let want = (n % 2 == 0).then(|| plain_put(ids[n], n as u64).record);
            assert_eq!(*found, want, "batch {n}, estimate {expected}");
        }
        for (_, absent) in absent.iter().step_by(37) {
            assert_eq!(run.get(absent).expect("get"), None, "absent point");
        }
        for entry in entries.iter().step_by(37) {
            assert_eq!(
                run.get(&entry.id).expect("get"),
                Some(entry.record.clone()),
                "stored point"
            );
        }
    }
}

#[test]
fn absent_hash_ids_cost_almost_no_reads() {
    let dir = TempDir::new();
    let path = dir.path("a.run");
    let mut random = Random(99);
    let mut ids: Vec<RunId> = (0..20_000).map(|_| random.id()).collect();
    ids.sort_unstable();
    let entries: Vec<RunEntry> = ids.iter().map(|id| plain_put(*id, 1)).collect();
    write_run(&path, entries.len() as u64, &entries);
    let run = SortedRun::open(&path).expect("open run");
    for _ in 0..20_000 {
        assert_eq!(run.get(&random.id()).expect("get"), None, "absent");
    }
    // About one entry per bucket and 16-bit tags: false matches are rare.
    assert!(run.reads() < 10, "{} reads for absent ids", run.reads());
    assert!(
        run.index_bytes() < 4 * entries.len() as u64,
        "{} index bytes",
        run.index_bytes()
    );
}

/// Ids ground to one bucket and tag must not turn a lookup into a scan.
#[test]
fn a_crowded_bucket_costs_a_logarithmic_number_of_reads() {
    let dir = TempDir::new();
    let path = dir.path("a.run");
    let entries: Vec<RunEntry> = (0..10_000_u32)
        .map(|n| plain_put(crowded_id(n * 2), u64::from(n)))
        .collect();
    write_run(&path, entries.len() as u64, &entries);
    let run = SortedRun::open(&path).expect("open run");
    assert_eq!(
        run.candidates(&crowded_id(0)),
        0..10_000,
        "one bucket and tag"
    );
    for n in [
        0, 1, 2, 63, 64, 65, 9_999, 10_000, 19_997, 19_998, 19_999, 30_000,
    ] {
        let before = run.reads();
        let want =
            (n % 2 == 0 && n < 20_000).then(|| plain_put(crowded_id(n), u64::from(n / 2)).record);
        assert_eq!(run.get(&crowded_id(n)).expect("get"), want, "id {n}");
        // log2(10000 / 64) probes and one final read.
        assert!(run.reads() - before <= 9, "{} reads", run.reads() - before);
    }
    let wanted: Vec<RunId> = (0..40).map(crowded_id).collect();
    for (n, found) in run.get_many(&wanted).expect("get many").iter().enumerate() {
        assert_eq!(found.is_some(), n % 2 == 0, "batch {n}");
    }
}

#[test]
fn rejected_pushes_leave_the_writer_usable() {
    let dir = TempDir::new();
    let path = dir.path("a.run");
    let mut writer = writer(&path, 2);
    writer.push(&put(5, 1, 50)).expect("first push");
    for entry in [put(5, 2, 51), put(4, 2, 40), delete(5, 3)] {
        assert!(
            matches!(writer.push(&entry), Err(SortedRunError::OutOfOrder)),
            "equal or lower id"
        );
    }
    let short = RunEntry {
        id: id(6),
        record: RunRecord {
            lsn: 4,
            op: RunOp::Put(vec![0; 7]),
        },
    };
    assert!(
        matches!(
            writer.push(&short),
            Err(SortedRunError::ValueLength {
                expected: 8,
                actual: 7
            })
        ),
        "short value"
    );
    writer.push(&put(6, 5, 60)).expect("push after rejections");
    let summary = writer.finish().expect("finish").expect("non-empty");
    assert_eq!(summary.entry_count, 2, "rejected entries are not stored");
}

#[test]
fn bad_configuration_is_rejected() {
    let dir = TempDir::new();
    let path = dir.path("a.run");
    for value_len in [0, MAX_VALUE_LEN + 1] {
        assert!(
            matches!(
                SortedRunWriter::create(&path, COLLECTION, value_len, 1),
                Err(SortedRunError::InvalidConfig(_))
            ),
            "value length {value_len}"
        );
    }
    assert!(dir.files().is_empty(), "nothing created");
}

#[test]
fn nothing_is_published_when_empty_or_abandoned() {
    let dir = TempDir::new();
    assert_eq!(
        writer(&dir.path("empty.run"), 4)
            .finish()
            .expect("finish empty"),
        None,
        "empty run"
    );
    let mut abandoned = writer(&dir.path("abandoned.run"), 1);
    abandoned.push(&put(1, 1, 1)).expect("push");
    drop(abandoned);
    assert!(dir.files().is_empty(), "no run and no temporary file");
}

#[test]
fn publication_never_replaces_a_run() {
    let dir = TempDir::new();
    let path = dir.path("a.run");
    write_run(&path, 4, &[put(1, 1, 11)]);
    let before = fs::read(&path).expect("read run");

    let mut second = writer(&path, 4);
    second.push(&put(2, 2, 22)).expect("push");
    match second.finish() {
        Err(SortedRunError::Io(error)) => {
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists, "error kind");
        }
        other => panic!("expected AlreadyExists, got {other:?}"),
    }
    assert_eq!(fs::read(&path).expect("read run"), before, "unchanged");
    assert_eq!(dir.files(), ["a.run"], "temporary file removed");
}

/// Every flipped byte of a run is reported when the run is opened or when all
/// its ids are read. None may turn a stored id into a miss.
#[test]
fn every_single_byte_flip_is_detected() {
    let dir = TempDir::new();
    let entries: Vec<RunEntry> = sample().into_iter().take(9).collect();
    let crowded: Vec<RunEntry> = (0..9).map(|n| plain_put(crowded_id(n), 5)).collect();
    for (name, tag_bits, entries) in [
        ("spread.run", 16, &entries),
        ("narrow.run", 8, &entries),
        ("crowded.run", 16, &crowded),
        ("crowded-narrow.run", 8, &crowded),
    ] {
        let path = dir.path(name);
        // Small runs get 16-bit tags. Override that before the first push, so
        // 8-bit tags are covered without a bitmap sized for a million entries.
        let mut writer = writer(&path, 9);
        writer.shape.tag_bits = tag_bits;
        for entry in entries {
            writer.push(entry).expect("push entry");
        }
        writer.finish().expect("finish run").expect("non-empty run");
        assert_eq!(
            SortedRun::open(&path).expect("open run").shape.tag_bits,
            tag_bits,
            "{name}: tag width"
        );
        let original = fs::read(&path).expect("read run");
        let wanted: Vec<RunId> = entries.iter().map(|entry| entry.id).collect();
        for position in 0..original.len() {
            for bit in [0x01_u8, 0x80] {
                let mut damaged = original.clone();
                damaged[position] ^= bit;
                fs::write(&path, &damaged).expect("write damaged run");
                let read = SortedRun::open(&path).and_then(|run| run.get_many(&wanted));
                assert!(
                    matches!(read, Err(SortedRunError::Corrupt(_))),
                    "{name}: byte {position} bit {bit:#x} gave {read:?}"
                );
            }
        }
    }
}

#[test]
fn every_truncation_and_extension_is_detected() {
    let dir = TempDir::new();
    let path = dir.path("a.run");
    write_run(&path, 4, &sample());
    let original = fs::read(&path).expect("read run");
    for len in 0..original.len() {
        fs::write(&path, &original[..len]).expect("write truncated run");
        assert!(
            matches!(SortedRun::open(&path), Err(SortedRunError::Corrupt(_))),
            "length {len}"
        );
    }
    let mut longer = original;
    longer.push(0);
    fs::write(&path, &longer).expect("write extended run");
    assert!(
        matches!(SortedRun::open(&path), Err(SortedRunError::Corrupt(_))),
        "one extra byte"
    );
}

#[test]
fn merge_takes_the_highest_lsn_whatever_the_input_order() {
    let dir = TempDir::new();
    write_run(
        &dir.path("old.run"),
        2,
        &[put(1, 1, 10), put(2, 2, 20), put(3, 3, 30), put(5, 4, 50)],
    );
    write_run(
        &dir.path("new.run"),
        2,
        &[put(2, 9, 21), delete(3, 10), put(4, 11, 40)],
    );
    let old = SortedRun::open(&dir.path("old.run")).expect("open old");
    let new = SortedRun::open(&dir.path("new.run")).expect("open new");
    let kept = [
        put(1, 1, 10),
        put(2, 9, 21),
        delete(3, 10),
        put(4, 11, 40),
        put(5, 4, 50),
    ];

    for (name, inputs) in [("ab.run", [&old, &new]), ("ba.run", [&new, &old])] {
        let path = dir.path(name);
        merge_runs(&inputs, writer(&path, 2), DeleteRetention::Keep).expect("merge");
        let merged = SortedRun::open(&path).expect("open merged");
        assert_eq!(all_entries(&merged), kept, "{name}");
    }

    let path = dir.path("dropped.run");
    let summary = merge_runs(&[&old, &new], writer(&path, 2), DeleteRetention::Drop)
        .expect("merge")
        .expect("non-empty");
    let merged = SortedRun::open(&path).expect("open merged");
    assert_eq!(merged.get(&id(3)).expect("get"), None, "delete dropped");
    assert_eq!(summary.entry_count, 4, "survivors");
}

/// Dropping the newest delete lowers the file's maximum LSN, which is why that
/// number must not be read as coverage.
#[test]
fn dropping_deletes_can_lower_the_maximum_lsn_or_empty_the_run() {
    let dir = TempDir::new();
    write_run(&dir.path("a.run"), 4, &[put(1, 1, 1)]);
    write_run(&dir.path("b.run"), 4, &[delete(1, 8)]);
    let a = SortedRun::open(&dir.path("a.run")).expect("open a");
    let b = SortedRun::open(&dir.path("b.run")).expect("open b");
    assert_eq!(
        merge_runs(
            &[&a, &b],
            writer(&dir.path("c.run"), 4),
            DeleteRetention::Drop
        )
        .expect("merge"),
        None,
        "nothing survives"
    );
    assert_eq!(dir.files(), ["a.run", "b.run"], "nothing published");
}

#[test]
fn equal_lsns_must_agree_unless_a_newer_entry_wins() {
    let dir = TempDir::new();
    for (name, entry) in [
        ("x.run", put(1, 5, 1)),
        ("y.run", put(1, 5, 2)),
        ("same.run", put(1, 5, 1)),
        ("newer.run", put(1, 6, 3)),
    ] {
        write_run(&dir.path(name), 4, &[entry]);
    }
    let open = |name: &str| SortedRun::open(&dir.path(name)).expect("open run");
    let (x, y, same, newer) = (
        open("x.run"),
        open("y.run"),
        open("same.run"),
        open("newer.run"),
    );

    let out = dir.path("conflict.run");
    assert!(
        matches!(
            merge_runs(&[&x, &y], writer(&out, 4), DeleteRetention::Keep),
            Err(SortedRunError::Conflict(conflicted)) if conflicted == id(1)
        ),
        "conflict"
    );
    assert!(!out.exists(), "nothing published");

    merge_runs(
        &[&x, &same],
        writer(&dir.path("equal.run"), 4),
        DeleteRetention::Keep,
    )
    .expect("identical entries merge");

    // The order in which the shadowed entries appear must not matter.
    for (name, inputs) in [
        ("n1.run", [&x, &y, &newer]),
        ("n2.run", [&newer, &x, &y]),
        ("n3.run", [&x, &newer, &y]),
    ] {
        let path = dir.path(name);
        merge_runs(&inputs, writer(&path, 4), DeleteRetention::Keep).expect("newer entry wins");
        assert_eq!(all_entries(&open(name)), [put(1, 6, 3)], "{name}");
    }
}

#[test]
fn merge_publishes_nothing_for_corrupt_or_mismatched_inputs() {
    let dir = TempDir::new();
    let path = dir.path("a.run");
    write_run(&path, 4, &sample());
    let mut damaged = fs::read(&path).expect("read run");
    // The last data byte: the final entry, reached after output has started.
    let meta_offset = le_u64(&damaged[32..40]);
    damaged[usize::try_from(meta_offset).expect("offset fits") - 1] ^= 1;
    fs::write(&path, &damaged).expect("write damaged run");
    let run = SortedRun::open(&path).expect("metadata is intact");

    let out = dir.path("out.run");
    assert!(
        matches!(
            merge_runs(&[&run], writer(&out, 4), DeleteRetention::Keep),
            Err(SortedRunError::Corrupt("entry checksum"))
        ),
        "corrupt input"
    );
    assert_eq!(dir.files(), ["a.run"], "nothing published or left over");

    let other = SortedRunWriter::create(&out, [9; 16], VALUE_LEN, 4).expect("create writer");
    assert!(
        matches!(
            merge_runs(&[&run], other, DeleteRetention::Keep),
            Err(SortedRunError::InvalidConfig(_))
        ),
        "different collection"
    );
    assert_eq!(dir.files(), ["a.run"], "nothing published");
}
