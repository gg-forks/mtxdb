#![allow(clippy::tests_outside_test_module)]

use mtxdb::index::checkpoint::*;
use mtxdb::index::format::{CheckpointHeader, CHECKPOINT_HEADER_LEN, COLLECTION_DIR_ENTRY_LEN};
use mtxdb::index::{BucketIndex, IndexConfig};
use mtxdb::packfile::{PackId, PACK_ID_LEN};
use std::collections::HashMap;
use std::io::Write;

fn hash_for(seed: u16, i: usize) -> [u8; 16] {
    let mut hash = [0u8; 16];
    hash[..2].copy_from_slice(&seed.wrapping_add(u16::try_from(i).unwrap()).to_le_bytes());
    hash
}

/// Deterministic [`PackId`] fixture from a small integer.
fn pid(n: u64) -> PackId {
    let mut bytes = [0u8; PACK_ID_LEN];
    bytes[..8].copy_from_slice(&n.to_be_bytes());
    PackId(bytes)
}

fn index_with_entries(seed: u16, count: usize) -> BucketIndex {
    let config = IndexConfig {
        seed: u64::from(seed),
        ..IndexConfig::default()
    };
    let index = BucketIndex::with_config(count.max(16).saturating_mul(2), config);
    let mut identities = HashMap::with_capacity(count);
    for i in 0..count {
        let shard = u16::try_from(i % 64).unwrap();
        let hash = hash_for(seed, i);
        let offset = u64::try_from(i).unwrap().wrapping_mul(128);
        let inserted = index
            .insert_with_identity(&hash, shard, offset, false, |candidate| {
                identities
                    .get(&(candidate.shard_slot, candidate.offset))
                    .copied()
                    .ok_or(())
            })
            .unwrap();
        assert!(
            inserted.is_ok(),
            "test index must have room for every entry"
        );
        identities.insert((shard, offset), hash);
    }
    index
}

#[test]
fn fingerprint_is_deterministic_but_sensitive() {
    let packs = [(pid(3), 100), (pid(1), 50), (pid(2), 75)];
    assert_eq!(pack_fingerprint(&packs), pack_fingerprint(&packs));
    assert_eq!(
        pack_fingerprint(&packs),
        pack_fingerprint(&[(pid(1), 50), (pid(2), 75), (pid(3), 100)])
    );
    // A length change (append/rotation) must change the fingerprint.
    assert_ne!(
        pack_fingerprint(&packs),
        pack_fingerprint(&[(pid(1), 51), (pid(2), 75), (pid(3), 100)])
    );
    // A pack-id change (repack/retire) must change it too.
    assert_ne!(
        pack_fingerprint(&packs),
        pack_fingerprint(&[(pid(1), 50), (pid(2), 75), (pid(4), 100)])
    );
}

#[test]
fn checkpoint_round_trips_index_slots() {
    let cases: Vec<([u8; 16], u16, usize)> =
        vec![([1u8; 16], 1, 40), ([2u8; 16], 2, 200), ([3u8; 16], 3, 5)];
    let indexes: Vec<BucketIndex> = cases
        .iter()
        .map(|(_, seed, count)| index_with_entries(*seed, *count))
        .collect();
    let blobs: Vec<([u8; 16], Vec<u8>)> = cases
        .iter()
        .zip(&indexes)
        .map(|((id, _, _), index)| (*id, index.serialize()))
        .collect();
    let dir = crate::test_scratch::root().join(format!("mtxdb_checkpoint_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);

    let fingerprint = pack_fingerprint(&[(pid(7), 12345)]);
    write_checkpoint(
        &path,
        fingerprint,
        0,
        0,
        &blobs
            .iter()
            .map(|(id, blob)| (*id, 0, blob.as_slice()))
            .collect::<Vec<_>>(),
        &[],
        &[],
    )
    .unwrap();

    let loaded = read_checkpoint(&path).unwrap_or_else(|| {
        panic!(
            "valid checkpoint should read; file has {} bytes",
            std::fs::read(&path).map_or(0, |b| b.len())
        )
    });
    assert_eq!(loaded.fingerprint, fingerprint);
    assert_eq!(
        loaded.collections.len(),
        3,
        "checkpoint must preserve directory order and count"
    );
    for (((case, loaded_collection), (_blob_id, expected_blob)), original_index) in cases
        .iter()
        .zip(&loaded.collections)
        .zip(&blobs)
        .zip(&indexes)
    {
        let (expected_id, seed, count) = case;
        assert_eq!(loaded_collection.collection_id, *expected_id);
        assert_eq!(loaded_collection.capacity, original_index.capacity());
        let slots_len = loaded_collection.snapshot_len;
        assert_eq!(
            &loaded.mmap[loaded_collection.slots_offset
                ..loaded_collection.slots_offset.saturating_add(slots_len)],
            expected_blob,
            "the bucket snapshot must round-trip byte for byte"
        );

        let loaded_index = BucketIndex::deserialize(expected_blob, IndexConfig::default()).unwrap();
        for i in 0..*count {
            let hash = hash_for(*seed, i);
            assert_eq!(
                loaded_index.lookup(&hash),
                original_index.lookup(&hash),
                "loaded index must agree with the source index on spot lookups"
            );
            assert!(
                loaded_index.lookup(&hash).is_some(),
                "round-tripped index lost a record"
            );
        }
    }

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn empty_checkpoint_round_trips() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_checkpoint_empty_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);
    write_checkpoint(&path, pack_fingerprint(&[]), 0, 0, &[], &[], &[]).unwrap();
    let loaded = read_checkpoint(&path).expect("empty checkpoint is still a valid file");
    assert_eq!(loaded.fingerprint, pack_fingerprint(&[]));
    assert!(loaded.collections.is_empty(), "value should be empty");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn corrupt_checkpoints_read_as_none() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_checkpoint_bad_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);

    // Missing file.
    assert!(read_checkpoint(&path).is_none());

    // Truncated (valid header, cut slot section).
    let blobs = [([1u8; 16], index_with_entries(1, 40).serialize())];
    write_checkpoint(
        &path,
        0,
        0,
        0,
        &blobs
            .iter()
            .map(|(id, b)| (*id, 0, b.as_slice()))
            .collect::<Vec<_>>(),
        &[],
        &[],
    )
    .unwrap();
    let full = std::fs::read(&path).unwrap();
    std::fs::write(&path, &full[..full.len().saturating_sub(10)]).unwrap();
    assert!(read_checkpoint(&path).is_none());

    // Wrong magic.
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(&[0xEE; 64]).unwrap();
    assert!(read_checkpoint(&path).is_none());

    // Wrong version byte in an otherwise valid file.
    write_checkpoint(
        &path,
        0,
        0,
        0,
        &blobs
            .iter()
            .map(|(id, b)| (*id, 0, b.as_slice()))
            .collect::<Vec<_>>(),
        &[],
        &[],
    )
    .unwrap();
    let full = std::fs::read(&path).unwrap();
    std::fs::write(&path, {
        let mut v = full.clone();
        v[8..12].copy_from_slice(&99u32.to_le_bytes());
        v
    })
    .unwrap();
    assert!(read_checkpoint(&path).is_none());

    std::fs::remove_dir_all(&dir).unwrap();
}

/// A checkpoint written with a different version (36-byte
/// pack-table entries carrying a 32-byte `PackId`) must be rejected, not
/// misread as the current 20-byte entries. The version gate is what forces the
/// caller's full-rescan fallback instead of serving a garbled index.
#[test]
fn previous_version_checkpoint_is_rejected() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_ckpt_prevver_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);

    let blobs = [([1u8; 16], index_with_entries(1, 40).serialize())];
    write_checkpoint(
        &path,
        pack_fingerprint(&[(pid(1), 10)]),
        0,
        0,
        &blobs
            .iter()
            .map(|(id, b)| (*id, 0, b.as_slice()))
            .collect::<Vec<_>>(),
        &[(0, pid(1))],
        &[],
    )
    .unwrap();
    assert!(
        read_checkpoint(&path).is_some(),
        "sanity: current version reads"
    );

    // Rewrite the version field to the previous version.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[8..12].copy_from_slice(&(CHECKPOINT_VERSION - 1).to_le_bytes());
    std::fs::write(&path, &bytes).unwrap();

    assert!(
        read_checkpoint(&path).is_none(),
        "a v{} checkpoint must be rejected by the v{} reader",
        CHECKPOINT_VERSION - 1,
        CHECKPOINT_VERSION
    );
    // The lightweight header reader must agree, so `open` sees the same
    // rejection and falls back to a full scan rather than trusting it.
    assert!(read_checkpoint_summary(&path).is_err());

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn content_crc32_catches_value_preserving_slot_corruption() {
    // The pre-CRC occupancy walk only ever compared a *count* of
    // non-empty slots against `slot_count` — a corruption that flips
    // bits within an already-occupied slot (changing which shard/offset
    // it names, without zeroing it) preserves that count and would have
    // silently passed. The CRC covers the exact bytes, so this same
    // corruption must now be rejected.
    let dir = crate::test_scratch::root().join(format!(
        "mtxdb_checkpoint_slot_corruption_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);

    let blobs = [([7u8; 16], index_with_entries(3, 40).serialize())];
    write_checkpoint(
        &path,
        0,
        0,
        0,
        &blobs
            .iter()
            .map(|(id, b)| (*id, 0, b.as_slice()))
            .collect::<Vec<_>>(),
        &[],
        &[],
    )
    .unwrap();
    assert!(
        read_checkpoint(&path).is_some(),
        "sanity check: the unmodified checkpoint must read back cleanly"
    );

    let mut bytes = std::fs::read(&path).unwrap();
    // Change one byte of the first locator's offset. This preserves snapshot
    // structure while invalidating both its inner CRC and the outer body CRC.
    let slots_start = CHECKPOINT_HEADER_LEN + COLLECTION_DIR_ENTRY_LEN;
    let corrupt_at = slots_start + 32 + 16;
    bytes[corrupt_at] ^= 0x01;
    std::fs::write(&path, &bytes).unwrap();

    assert!(
        read_checkpoint_with_policy(&path, CheckpointChecksumPolicy::Full).is_none(),
        "a value-preserving bit flip inside an occupied slot must be rejected"
    );
    assert!(
        read_checkpoint_with_policy(&path, CheckpointChecksumPolicy::WriteOnly).is_some(),
        "write-only mode deliberately trusts a structurally valid checkpoint"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn read_pack_fingerprint_missing_file() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_ckpt_fp_missing_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);
    assert!(
        matches!(read_pack_fingerprint(&path), Ok(None)),
        "missing file must return Ok(None)"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn read_pack_fingerprint_truncated() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_ckpt_fp_trunc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);
    std::fs::write(&path, [0u8; 32]).unwrap();
    assert!(
        read_pack_fingerprint(&path).is_err(),
        "truncated header must return an error"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn read_pack_fingerprint_invalid_magic() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_ckpt_fp_badmagic_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);
    let mut buf = [0u8; CHECKPOINT_HEADER_LEN];
    buf[..8].copy_from_slice(b"BADMAGIC");
    std::fs::write(&path, buf).unwrap();
    assert!(
        read_pack_fingerprint(&path).is_err(),
        "bad magic must return an error"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn read_pack_fingerprint_valid_roundtrip() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_ckpt_fp_valid_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);

    let header = CheckpointHeader {
        magic: CHECKPOINT_MAGIC,
        version: CHECKPOINT_VERSION,
        collection_count: 0,
        directory_bytes: 0,
        slots_bytes: 0,
        pack_fingerprint: 0xDEAD_BEEF_CAFE_BABE,
        content_crc32: 0,
        omitted_covered_bytes: 0,
        omitted_shard_bytes: 0,
        covered_lsn: 0,
        pack_table_count: 0,
        pack_table_bytes: 0,
        base_delta_seq: 0,
        logical_version_count: 0,
        logical_version_bytes: 0,
    };
    std::fs::write(&path, header.encode()).unwrap();

    let fp = read_pack_fingerprint(&path).expect("valid checkpoint");
    assert_eq!(fp, Some(0xDEAD_BEEF_CAFE_BABE));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn read_durable_fingerprint_no_checkpoint() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_durable_no_ckpt_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    assert!(
        matches!(read_durable_fingerprint(&dir), Ok(None)),
        "missing checkpoint must return Ok(None)"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn read_durable_fingerprint_checkpoint_only() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_durable_ckpt_only_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);

    let header = CheckpointHeader {
        magic: CHECKPOINT_MAGIC,
        version: CHECKPOINT_VERSION,
        collection_count: 0,
        directory_bytes: 0,
        slots_bytes: 0,
        pack_fingerprint: 0x42,
        content_crc32: 0,
        omitted_covered_bytes: 0,
        omitted_shard_bytes: 0,
        covered_lsn: 0,
        pack_table_count: 0,
        pack_table_bytes: 0,
        base_delta_seq: 0,
        logical_version_count: 0,
        logical_version_bytes: 0,
    };
    std::fs::write(&path, header.encode()).unwrap();

    let fp = read_durable_fingerprint(&dir).expect("read should succeed");
    assert_eq!(
        fp.map(|durable| durable.fingerprint),
        Some(0x42),
        "without a delta, durable = checkpoint fp"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn read_pack_fingerprint_malformed_returns_err() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_malformed_ckpt_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);

    // Write a corrupted checkpoint (bad magic).
    std::fs::write(&path, vec![0xFF; CHECKPOINT_HEADER_LEN]).unwrap();

    assert!(
        read_pack_fingerprint(&path).is_err(),
        "malformed checkpoint must return Err"
    );
}

/// The base sequence a checkpoint incorporates survives the header round trip
/// and is visible without reading the body.
#[test]
fn base_delta_seq_round_trips_through_the_header() {
    let dir = crate::test_scratch::root().join(format!("mtxdb-base-seq-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);
    let blobs = [([3u8; 16], index_with_entries(1, 20).serialize())];
    write_checkpoint(
        &path,
        pack_fingerprint(&[(pid(1), 10)]),
        5,
        0xDEAD_BEEF_0042,
        &blobs
            .iter()
            .map(|(id, b)| (*id, 1, b.as_slice()))
            .collect::<Vec<_>>(),
        &[(0, pid(1))],
        &[],
    )
    .unwrap();
    assert_eq!(
        read_checkpoint(&path).unwrap().base_delta_seq,
        0xDEAD_BEEF_0042
    );
    let summary = read_checkpoint_summary(&path).unwrap().unwrap();
    assert_eq!(summary.base_delta_seq, 0xDEAD_BEEF_0042);
    assert_eq!(summary.covered_lsn, 5);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn checkpoint_round_trips_sorted_collection_versions() {
    let dir =
        crate::test_scratch::root().join(format!("mtxdb_ckpt_versions_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(INDEX_CHECKPOINT_FILE);
    let versions = [([1; 16], 3), ([2; 16], 7)];
    write_checkpoint(&path, pack_fingerprint(&[]), 7, 0, &[], &[], &versions).unwrap();

    let loaded = read_checkpoint(&path).expect("valid logical-version checkpoint");
    assert_eq!(loaded.logical_versions, versions);

    let unsorted = [([2; 16], 7), ([1; 16], 3)];
    assert!(write_checkpoint(&path, pack_fingerprint(&[]), 7, 0, &[], &[], &unsorted).is_err());
    let uncovered = [([1; 16], 8)];
    assert!(write_checkpoint(&path, pack_fingerprint(&[]), 7, 0, &[], &[], &uncovered).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
