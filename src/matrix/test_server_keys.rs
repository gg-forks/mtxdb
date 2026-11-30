use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use super::*;

#[test]
fn would_block_server_key_update_retries_after_backoff() {
    let attempts = std::cell::Cell::new(0);
    let result = retry_transient_update(|| {
        attempts.set(attempts.get() + 1);
        if attempts.get() == 1 {
            Err(StorageError::WouldBlock(
                "journal segment is full".to_owned(),
            ))
        } else {
            Ok(())
        }
    });
    assert!(result.is_ok());
    assert_eq!(attempts.get(), 2);
}

fn test_root(name: &str) -> PathBuf {
    let path = crate::test_scratch::root()
        .join(format!("mtxdb-server-keys-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    path
}

fn observed(key_id: &str, key: &[u8], valid_until_ts: u64) -> ObservedKey {
    ObservedKey {
        key_id: key_id.as_bytes().to_vec(),
        key: key.to_vec(),
        valid_until_ts,
        expired_ts: None,
    }
}

fn retired(key_id: &str, key: &[u8], valid_until_ts: u64, expired_ts: u64) -> ObservedKey {
    ObservedKey {
        expired_ts: Some(expired_ts),
        ..observed(key_id, key, valid_until_ts)
    }
}

const WINDOW: u64 = 1_000;

/// The kept keys of a merge; tests that care about issues call
/// [`update_server_keys`] directly.
fn merge(db: &Database, update: &KeyUpdate<'_>) -> Result<Vec<ServerKey>, StorageError> {
    update_server_keys(db, update).map(|merged| merged.keys)
}

fn update<'a>(
    origin: &'a str,
    sighting: KeySighting,
    source: &'a str,
    observed: &'a [ObservedKey],
    now_ms: u64,
) -> KeyUpdate<'a> {
    KeyUpdate {
        origin: origin.as_bytes(),
        sighting,
        source: source.as_bytes(),
        observed,
        now_ms,
        notary: None,
        promotion_window_ms: WINDOW,
        snapshot: false,
        limits: KeyLimits::default(),
    }
}

fn open(name: &str) -> (Database, PathBuf) {
    let root = test_root(name);
    (Database::open(root.clone()).unwrap(), root)
}

#[test]
fn key_record_round_trips_and_rejects_damage() {
    let key = ServerKey {
        key_id: b"ed25519:a".to_vec(),
        key: vec![7; 32],
        valid_until_ts: u64::MAX - 1,
        source: b"notary.example".to_vec(),
        ts_added_ms: 42,
        tier: KeyTier::Provisional,
        expired_ts: Some(7),
        promote_by_ms: 99,
        digest: key_digest(&[7; 32]),
        first_seen_ms: 5,
        last_active_ms: 6,
        corroborated: true,
        inferred_retired: true,
    };
    let bytes = encode_server_key_record(b"a.example", &key).unwrap();
    assert_eq!(
        decode_server_key_record(&bytes).unwrap(),
        (b"a.example".to_vec(), key.clone())
    );

    assert!(decode_server_key_record(&[]).is_err());
    for cut in 0..bytes.len() {
        assert!(
            decode_server_key_record(&bytes[..cut]).is_err(),
            "cut at {cut}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_server_key_record(&trailing).is_err());
    let mut bad_tier = bytes.clone();
    bad_tier[1] = 9;
    let mut bad_flag = bytes.clone();
    bad_flag[2] = 0x80;
    assert!(decode_server_key_record(&bad_flag).is_err());
    assert!(decode_server_key_record(&bad_tier).is_err());
    let mut wrong_digest = key.clone();
    wrong_digest.digest = key_digest(b"different");
    assert!(encode_server_key_record(b"a.example", &wrong_digest).is_err());
    let mut bad_version = bytes;
    bad_version[0] = 2;
    assert!(decode_server_key_record(&bad_version).is_err());
}

#[test]
fn first_key_seen_wins_and_tier_follows_the_sighting() {
    let (db, root) = open("first");
    let keys = [observed("ed25519:a", b"AAAA", 100)];
    let direct = merge(&db, &update("o", KeySighting::Direct, "origin", &keys, 1)).unwrap();
    assert_eq!(direct[0].tier, KeyTier::Permanent);

    let keys = [observed("ed25519:b", b"BBBB", 100)];
    let relayed = merge(
        &db,
        &update("o", KeySighting::Notary, "n.example", &keys, 2),
    )
    .unwrap();
    assert_eq!(relayed[0].tier, KeyTier::Provisional);
    assert_eq!(relayed[0].source, b"n.example");

    let all = read_server_keys(db.server_info(), b"o").unwrap();
    assert_eq!(all.len(), 2);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn selected_server_keys_are_read_by_indexed_key_id() {
    let (db, root) = open("selected-read");
    let keys = [
        observed("ed25519:a", b"AAAA", 100),
        observed("ed25519:b", b"BBBB", 100),
    ];
    merge(&db, &update("o", KeySighting::Direct, "origin", &keys, 1)).unwrap();

    let selected = read_server_keys_by_ids(
        db.server_info(),
        b"o",
        &[b"ed25519:b".to_vec(), b"ed25519:missing".to_vec()],
    )
    .unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].key_id, b"ed25519:b");
    assert_eq!(
        read_server_keys_by_ids(db.server_info(), b"o", &[]).unwrap(),
        Vec::new()
    );

    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_same_body_refreshes_times_and_keeps_the_source() {
    let (db, root) = open("same");
    let keys = [observed("ed25519:a", b"AAAA", 100)];
    merge(
        &db,
        &update("o", KeySighting::Notary, "n.example", &keys, 1),
    )
    .unwrap();

    let keys = [observed("ed25519:a", b"AAAA", 900)];
    let again = merge(
        &db,
        &update("o", KeySighting::Notary, "m.example", &keys, 5),
    )
    .unwrap();
    assert_eq!(again[0].valid_until_ts, 900);
    assert_eq!(again[0].ts_added_ms, 5);
    assert_eq!(again[0].source, b"n.example", "the original source stays");
    assert_eq!(again[0].tier, KeyTier::Provisional);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// Pins the current choice: a same-body sighting replaces `valid_until_ts`
/// exactly, even with an earlier time. Revisit if the MSC requires monotonic.
#[test]
fn the_same_body_replaces_validity_exactly_even_backwards() {
    let (db, root) = open("validity");
    let keys = [observed("ed25519:a", b"AAAA", 900)];
    merge(&db, &update("o", KeySighting::Direct, "d", &keys, 1)).unwrap();
    let keys = [observed("ed25519:a", b"AAAA", 100)];
    let again = merge(&db, &update("o", KeySighting::Direct, "d", &keys, 2)).unwrap();
    assert_eq!(again[0].valid_until_ts, 100);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn invalid_updates_are_rejected_before_any_write() {
    let (db, root) = open("invalid");
    let good = observed("ed25519:a", b"AAAA", 1);
    for bad in [observed("", b"AAAA", 1), observed("ed25519:b", b"", 1)] {
        let keys = [good.clone(), bad];
        assert!(merge(&db, &update("o", KeySighting::Direct, "d", &keys, 1)).is_err());
    }
    let keys = [good.clone()];
    assert!(merge(&db, &update("", KeySighting::Direct, "d", &keys, 1)).is_err());
    assert_eq!(read_server_keys(db.server_info(), b"o").unwrap().len(), 0);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_direct_fetch_promotes_the_same_provisional_key() {
    let (db, root) = open("promote");
    let keys = [observed("ed25519:a", b"AAAA", 100)];
    merge(
        &db,
        &update("o", KeySighting::Notary, "n.example", &keys, 1),
    )
    .unwrap();
    let confirmed = merge(&db, &update("o", KeySighting::Direct, "origin", &keys, 2)).unwrap();
    assert_eq!(confirmed[0].tier, KeyTier::Permanent);
    assert_eq!(confirmed[0].source, b"n.example");
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_direct_fetch_overrides_only_a_provisional_binding() {
    let (db, root) = open("override");
    let provisional = [observed("ed25519:a", b"AAAA", 100)];
    merge(
        &db,
        &update("o", KeySighting::Notary, "n.example", &provisional, 1),
    )
    .unwrap();

    // A notary cannot replace a provisional binding.
    let other = [observed("ed25519:a", b"XXXX", 200)];
    let kept = merge(
        &db,
        &update("o", KeySighting::Notary, "m.example", &other, 2),
    )
    .unwrap();
    assert_eq!(kept[0].key, b"AAAA");
    assert_eq!(kept[0].ts_added_ms, 1, "an ignored key changes nothing");

    // A direct fetch does, and the new binding is promoted.
    let replaced = merge(&db, &update("o", KeySighting::Direct, "origin", &other, 3)).unwrap();
    assert_eq!(replaced[0].key, b"XXXX");
    assert_eq!(replaced[0].tier, KeyTier::Permanent);
    assert_eq!(replaced[0].source, b"origin");

    // A promoted binding then holds against everything.
    let third = [observed("ed25519:a", b"ZZZZ", 300)];
    for sighting in [KeySighting::Direct, KeySighting::Notary] {
        let held = merge(&db, &update("o", sighting, "x", &third, 4)).unwrap();
        assert_eq!(held[0].key, b"XXXX");
    }
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_repeated_key_id_in_one_batch_sees_the_earlier_result() {
    let (db, root) = open("repeat");
    let keys = [
        observed("ed25519:a", b"AAAA", 100),
        observed("ed25519:a", b"XXXX", 200),
        observed("ed25519:b", b"BBBB", 100),
    ];
    let merged = merge(&db, &update("o", KeySighting::Direct, "origin", &keys, 1)).unwrap();
    assert_eq!(merged.len(), 2, "one result per distinct key id");
    assert_eq!(merged[0].key, b"AAAA", "the first one seen wins");
    assert_eq!(merged[1].key_id, b"ed25519:b");
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn origins_are_isolated_and_reads_are_ordered_and_filterable() {
    let (db, root) = open("isolated");
    let keys = [
        observed("ed25519:b", b"BBBB", 1),
        observed("ed25519:a", b"AAAA", 1),
    ];
    merge(&db, &update("one", KeySighting::Notary, "n", &keys, 1)).unwrap();
    let keys = [observed("ed25519:a", b"CCCC", 1)];
    merge(&db, &update("two", KeySighting::Direct, "d", &keys, 1)).unwrap();

    let one = read_server_keys(db.server_info(), b"one").unwrap();
    let ids: Vec<_> = one.iter().map(|key| key.key_id.clone()).collect();
    assert_eq!(ids, [b"ed25519:a".to_vec(), b"ed25519:b".to_vec()]);
    assert!(one.iter().all(|key| key.tier == KeyTier::Provisional));

    let two = read_server_keys(db.server_info(), b"two").unwrap();
    assert_eq!(two.len(), 1);
    assert_eq!(two[0].key, b"CCCC");
    assert_eq!(
        read_server_keys(db.server_info(), b"three").unwrap().len(),
        0
    );

    let single = read_server_key(db.server_info(), b"one", b"ed25519:a")
        .unwrap()
        .unwrap();
    assert_eq!(single.key, b"AAAA");
    assert!(read_server_key(db.server_info(), b"one", b"ed25519:zzz")
        .unwrap()
        .is_none());
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_notary_payload_is_stored_verbatim_with_the_keys() {
    let (db, root) = open("notary");
    assert!(read_notary_payload(db.server_info(), b"o")
        .unwrap()
        .is_none());
    // Spacing and key order that no re-encoder would reproduce.
    let payload = br#"{ "verify_keys":{},  "server_name":"o" , "signatures":{}}"#;
    let keys = [observed("ed25519:a", b"AAAA", 1)];
    let mut batch = update("o", KeySighting::Direct, "origin", &keys, 1);
    batch.notary = Some(payload);
    merge(&db, &batch).unwrap();
    assert_eq!(
        read_notary_payload(db.server_info(), b"o")
            .unwrap()
            .unwrap(),
        payload
    );
    assert!(read_notary_payload(db.server_info(), b"other")
        .unwrap()
        .is_none());

    // A notary-only update publishes no keys.
    let mut only = update("o", KeySighting::Direct, "origin", &[], 2);
    only.notary = Some(b"{}");
    assert_eq!(merge(&db, &only).unwrap().len(), 0);
    assert_eq!(
        read_notary_payload(db.server_info(), b"o")
            .unwrap()
            .unwrap(),
        b"{}"
    );
    assert_eq!(read_server_keys(db.server_info(), b"o").unwrap().len(), 1);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_record_in_the_wrong_slot_is_rejected() {
    let (db, root) = open("wrong-slot");
    let key = ServerKey {
        key_id: b"ed25519:a".to_vec(),
        key: b"AAAA".to_vec(),
        valid_until_ts: 1,
        source: b"s".to_vec(),
        ts_added_ms: 1,
        tier: KeyTier::Permanent,
        expired_ts: None,
        promote_by_ms: 0,
        digest: key_digest(b"AAAA"),
        first_seen_ms: 1,
        last_active_ms: 1,
        corroborated: false,
        inferred_retired: false,
    };
    // A record written under `one`'s collection that names another origin.
    let tx = db.begin_transaction();
    tx.put(
        SERVER_INFO_POOL,
        origin_keys_collection_id(b"one"),
        origin_key_record_id(b"ed25519:a"),
        &NodeData::new(Bytes::from(encode_server_key_record(b"two", &key).unwrap())),
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(read_server_keys(db.server_info(), b"one").is_err());
    assert!(read_server_key(db.server_info(), b"one", b"ed25519:a").is_err());
    let keys = [observed("ed25519:a", b"AAAA", 1)];
    assert!(merge(&db, &update("one", KeySighting::Direct, "d", &keys, 1)).is_err());
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_record_under_another_keys_slot_is_rejected() {
    let (db, root) = open("wrong-key-slot");
    let key = ServerKey {
        key_id: b"ed25519:a".to_vec(),
        key: b"AAAA".to_vec(),
        valid_until_ts: 1,
        source: b"s".to_vec(),
        ts_added_ms: 1,
        tier: KeyTier::Permanent,
        expired_ts: None,
        promote_by_ms: 0,
        digest: key_digest(b"AAAA"),
        first_seen_ms: 1,
        last_active_ms: 1,
        corroborated: false,
        inferred_retired: false,
    };
    // Same origin, but the record naming `ed25519:a` lives in `ed25519:b`'s
    // slot. Every reader and the merge path must reject the slot mismatch.
    let tx = db.begin_transaction();
    tx.put(
        SERVER_INFO_POOL,
        origin_keys_collection_id(b"one"),
        origin_key_record_id(b"ed25519:b"),
        &NodeData::new(Bytes::from(encode_server_key_record(b"one", &key).unwrap())),
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(read_server_keys(db.server_info(), b"one").is_err());
    assert!(read_server_key(db.server_info(), b"one", b"ed25519:b").is_err());
    let keys = [observed("ed25519:b", b"AAAA", 1)];
    assert!(matches!(
        update_server_keys(&db, &update("one", KeySighting::Direct, "d", &keys, 1)),
        Err(StorageError::Collision(_))
    ));
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn overlapping_writers_never_lose_a_key() {
    let (db, root) = open("race");
    let db = Arc::new(db);
    let workers: Vec<_> = (0..4_u8)
        .map(|worker| {
            let db = Arc::clone(&db);
            std::thread::spawn(move || {
                for round in 0..10_u8 {
                    let keys = [
                        observed(&format!("ed25519:{worker}-{round}"), &[worker, round], 1),
                        observed("ed25519:shared", b"SHAR", 1),
                    ];
                    merge(
                        &db,
                        &update("o", KeySighting::Direct, "d", &keys, u64::from(round)),
                    )
                    .unwrap();
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let all = read_server_keys(db.server_info(), b"o").unwrap();
    let expected: std::collections::BTreeSet<Vec<u8>> = (0..4_u8)
        .flat_map(|worker| {
            (0..10_u8).map(move |round| format!("ed25519:{worker}-{round}").into_bytes())
        })
        .chain(std::iter::once(b"ed25519:shared".to_vec()))
        .collect();
    assert_eq!(all.len(), expected.len(), "key records must be unique");
    let actual: std::collections::BTreeSet<Vec<u8>> =
        all.iter().map(|key| key.key_id.clone()).collect();
    let diagnostics = if actual == expected {
        String::new()
    } else {
        expected
            .difference(&actual)
            .map(|key_id| {
                let record_id = origin_key_record_id(key_id);
                let direct_get = db
                    .server_info()
                    .get_many(&origin_keys_collection_id(b"o"), &[record_id])
                    .map(|records| records.first().is_some_and(Option::is_some));
                let location = db
                    .server_info()
                    .get_location(&origin_keys_collection_id(b"o"), &record_id);
                let mut record_id_hex = String::with_capacity(record_id.len() * 2);
                for byte in record_id {
                    write!(&mut record_id_hex, "{byte:02x}")
                        .expect("writing to a String cannot fail");
                }
                format!(
                    "missing {:?} record_id={}: direct_get={direct_get:?}, get_location={location:?}",
                    String::from_utf8_lossy(key_id),
                    record_id_hex,
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    assert_eq!(
        actual,
        expected,
        "every worker's keys and the shared one; keys read: {:?}; diagnostics: {diagnostics}",
        all.iter().map(|key| &key.key_id).collect::<Vec<_>>(),
    );
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_direct_fetch_cannot_override_a_closed_expired_or_retired_provisional() {
    let other = [observed("ed25519:a", b"XXXX", 5_000)];
    let cases: [(&str, ObservedKey, u64); 3] = [
        ("window", observed("ed25519:a", b"AAAA", 5_000), WINDOW + 2),
        ("expired", observed("ed25519:a", b"AAAA", 10), 50),
        ("retired", retired("ed25519:a", b"AAAA", 5_000, 20), 50),
    ];
    for (name, first, now) in cases {
        let (db, root) = open(&format!("frozen-{name}"));
        let provisional = [first];
        merge(&db, &update("o", KeySighting::Notary, "n", &provisional, 1)).unwrap();
        let merged =
            update_server_keys(&db, &update("o", KeySighting::Direct, "d", &other, now)).unwrap();
        assert_eq!(merged.keys[0].key, b"AAAA", "{name}: the binding holds");
        assert_eq!(
            merged.issues[0].kind,
            KeyIssueKind::Collision,
            "{name}: reported"
        );
        drop(db);
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn each_provisional_binding_keeps_its_own_window() {
    let (db, root) = open("windows");
    let first = [observed("ed25519:a", b"AAAA", 9_000)];
    merge(&db, &update("o", KeySighting::Notary, "n", &first, 1)).unwrap();
    // A later sighting of another key does not move the first key's deadline.
    let second = [observed("ed25519:b", b"BBBB", 9_000)];
    merge(&db, &update("o", KeySighting::Notary, "n", &second, 900)).unwrap();
    let again = merge(&db, &update("o", KeySighting::Notary, "n", &first, 950)).unwrap();
    assert_eq!(again[0].promote_by_ms, 1 + WINDOW, "a refresh keeps it");
    let a = [observed("ed25519:a", b"XXXX", 9_000)];
    let b = [observed("ed25519:b", b"YYYY", 9_000)];
    let now = 1 + WINDOW + 1;
    assert_eq!(
        merge(&db, &update("o", KeySighting::Direct, "d", &a, now)).unwrap()[0].key,
        b"AAAA"
    );
    assert_eq!(
        merge(&db, &update("o", KeySighting::Direct, "d", &b, now)).unwrap()[0].key,
        b"YYYY"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_greatest_expired_ts_wins_even_when_it_is_ahead() {
    let (db, root) = open("expired");
    let active = [observed("ed25519:a", b"AAAA", 9_000)];
    merge(&db, &update("o", KeySighting::Direct, "d", &active, 1_000)).unwrap();

    // A value ahead of `now_ms` is a clock-skew observation, not a malformed
    // entry: store it as signed and include it in the maximum observed bound.
    let future_ts = 1_000 + 24 * 60 * 60 * 1000;
    let future = [retired("ed25519:a", b"AAAA", 9_000, future_ts)];
    let merged =
        update_server_keys(&db, &update("o", KeySighting::Direct, "d", &future, 1_000)).unwrap();
    assert_eq!(merged.keys[0].expired_ts, Some(future_ts));
    assert_eq!(merged.issues.len(), 0);
    assert_eq!(
        read_server_key(db.server_info(), b"o", b"ed25519:a")
            .unwrap()
            .unwrap()
            .expired_ts,
        Some(future_ts)
    );

    // Earlier and later values are reported; the greatest value is retained.
    for other in [900, 800, future_ts + 1] {
        let later = [retired("ed25519:a", b"AAAA", 9_000, other)];
        let merged =
            update_server_keys(&db, &update("o", KeySighting::Direct, "d", &later, 1_000)).unwrap();
        let expected = future_ts.max(other);
        assert_eq!(merged.keys[0].expired_ts, Some(expected));
        assert_eq!(merged.issues[0].kind, KeyIssueKind::ExpiredTsConflict);
    }

    // The observation encoder uses `u64::MAX` for "unset", so a real value of
    // that size is refused for either timestamp rather than silently written
    // as absent.
    for sentinel in [
        retired("ed25519:a", b"AAAA", 9_000, u64::MAX),
        observed("ed25519:a", b"AAAA", u64::MAX),
    ] {
        let merged = update_server_keys(
            &db,
            &update("o", KeySighting::Direct, "d", &[sentinel], 1_000),
        )
        .unwrap();
        assert_eq!(merged.issues[0].kind, KeyIssueKind::MalformedTimestamp);
    }
    assert_eq!(
        read_server_key(db.server_info(), b"o", b"ed25519:a")
            .unwrap()
            .unwrap()
            .expired_ts,
        Some(future_ts + 1)
    );
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn retired_key_eviction_uses_greatest_expired_ts_in_any_observation_order() {
    fn run(name: &str, expired_order: [u64; 2]) -> Vec<Vec<u8>> {
        let (db, root) = open(name);
        let limits = KeyLimits {
            retired_retained: 1,
            ..KeyLimits::default()
        };
        // A effective retirement is 200 in either order; B retires at 150.
        for expired_ts in expired_order {
            let a = [retired("ed25519:a", b"AAAA", 9_000, expired_ts)];
            update_server_keys(
                &db,
                &with_limits(update("o", KeySighting::Direct, "d", &a, 1_000), limits),
            )
            .unwrap();
        }
        let b = [retired("ed25519:b", b"BBBB", 9_000, 150)];
        update_server_keys(
            &db,
            &with_limits(update("o", KeySighting::Direct, "d", &b, 1_000), limits),
        )
        .unwrap();

        let retained = read_server_keys(db.server_info(), b"o")
            .unwrap()
            .into_iter()
            .filter(|key| !key.is_evicted())
            .map(|key| key.key_id)
            .collect();
        drop(db);
        let _ = std::fs::remove_dir_all(root);
        retained
    }

    assert_eq!(run("evict-t1-then-t2", [100, 200]), [b"ed25519:a".to_vec()]);
    assert_eq!(run("evict-t2-then-t1", [200, 100]), [b"ed25519:a".to_vec()]);
}

#[test]
fn a_rejected_collision_leaves_the_served_payload_alone() {
    let (db, root) = open("served");
    let keys = [observed("ed25519:a", b"AAAA", 9_000)];
    let mut first = update("o", KeySighting::Direct, "d", &keys, 1);
    first.notary = Some(b"first");
    merge(&db, &first).unwrap();

    let clash = [observed("ed25519:a", b"XXXX", 9_000)];
    let mut second = update("o", KeySighting::Direct, "d", &clash, 2);
    second.notary = Some(b"second");
    let merged = update_server_keys(&db, &second).unwrap();
    assert_eq!(merged.issues[0].kind, KeyIssueKind::Collision);
    assert_eq!(
        read_notary_payload(db.server_info(), b"o")
            .unwrap()
            .unwrap(),
        b"first"
    );

    // A displacing direct fetch is accepted, so its payload is served.
    let (db2, root2) = open("served-displace");
    let mut provisional = update("o", KeySighting::Notary, "n", &keys, 1);
    provisional.notary = Some(b"first");
    merge(&db2, &provisional).unwrap();
    let mut direct = update("o", KeySighting::Direct, "d", &clash, 2);
    direct.notary = Some(b"second");
    let merged = update_server_keys(&db2, &direct).unwrap();
    assert_eq!(merged.issues[0].kind, KeyIssueKind::Displaced);
    assert_eq!(
        read_notary_payload(db2.server_info(), b"o")
            .unwrap()
            .unwrap(),
        b"second"
    );
    drop((db, db2));
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(root2);
}

fn with_limits(mut batch: KeyUpdate<'_>, limits: KeyLimits) -> KeyUpdate<'_> {
    batch.limits = limits;
    batch
}

fn snapshot(mut batch: KeyUpdate<'_>) -> KeyUpdate<'_> {
    batch.snapshot = true;
    batch
}

#[test]
fn a_direct_snapshot_retires_the_keys_it_leaves_out() {
    let (db, root) = open("inferred");
    let both = [
        observed("ed25519:a", b"AAAA", 9_000),
        observed("ed25519:b", b"BBBB", 9_000),
    ];
    merge(&db, &update("o", KeySighting::Direct, "d", &both, 100)).unwrap();

    // A notary snapshot that omits `a` retires nothing: only the origin's
    // own responses do.
    let only_b = [observed("ed25519:b", b"BBBB", 9_000)];
    merge(
        &db,
        &snapshot(update("o", KeySighting::Notary, "n", &only_b, 200)),
    )
    .unwrap();
    let a = read_server_key(db.server_info(), b"o", b"ed25519:a")
        .unwrap()
        .unwrap();
    assert_eq!(a.retirement_ts(), None);

    merge(
        &db,
        &snapshot(update("o", KeySighting::Direct, "d", &only_b, 300)),
    )
    .unwrap();
    let a = read_server_key(db.server_info(), b"o", b"ed25519:a")
        .unwrap()
        .unwrap();
    assert_eq!(
        a.retirement_ts(),
        Some(100),
        "retired when last seen active"
    );
    assert!(a.corroborated);

    // Seeing it active again undoes the inference.
    merge(&db, &update("o", KeySighting::Direct, "d", &both, 400)).unwrap();
    let a = read_server_key(db.server_info(), b"o", b"ed25519:a")
        .unwrap()
        .unwrap();
    assert_eq!(a.retirement_ts(), None);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn retired_keys_are_evicted_in_the_msc_order_and_keep_their_digest() {
    let (db, root) = open("evict");
    let limits = KeyLimits {
        retired_retained: 2,
        ..KeyLimits::default()
    };
    // Active once, so corroborated, then retired at 100.
    let active = [observed("ed25519:c", b"CCCC", 9_000)];
    merge(&db, &update("o", KeySighting::Direct, "d", &active, 50)).unwrap();
    let old = [
        retired("ed25519:c", b"CCCC", 9_000, 100),
        // Never seen active: uncorroborated, though retired later.
        retired("ed25519:u", b"UUUU", 9_000, 900),
        retired("ed25519:z", b"ZZZZ", 9_000, 500),
        retired("ed25519:y", b"YYYY", 9_000, 500),
    ];
    let merged = update_server_keys(
        &db,
        &with_limits(update("o", KeySighting::Direct, "d", &old, 1_000), limits),
    )
    .unwrap();
    // The later retirement `u` first; `y` and `z` tie on time and sort by key
    // id, so `y` takes the last slot and `z` is evicted just before the
    // corroborated but older `c`.
    let kept: Vec<_> = read_server_keys(db.server_info(), b"o")
        .unwrap()
        .into_iter()
        .filter(|key| !key.is_evicted())
        .map(|key| key.key_id)
        .collect();
    assert_eq!(kept, [b"ed25519:u".to_vec(), b"ed25519:y".to_vec()]);
    let kinds: Vec<_> = merged.issues.iter().map(|issue| issue.kind).collect();
    assert_eq!(
        kinds,
        [KeyIssueKind::Evicted, KeyIssueKind::EvictedCorroborated]
    );

    // The evicted key id still collides with a different body.
    let clash = [retired("ed25519:z", b"XXXX", 9_000, 500)];
    let again = update_server_keys(
        &db,
        &with_limits(update("o", KeySighting::Direct, "d", &clash, 1_100), limits),
    )
    .unwrap();
    assert_eq!(again.issues[0].kind, KeyIssueKind::Collision);
    assert!(again.keys[0].is_evicted());
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

fn pin(key_id: &str, body: &[u8]) -> PinnedKey {
    PinnedKey {
        origin: b"o".to_vec(),
        key_id: key_id.as_bytes().to_vec(),
        body: body.to_vec(),
    }
}

/// Merge `keys` with room for `retained` unpinned retired keys, returning the
/// key ids evicted.
fn evictions(db: &Database, keys: &[ObservedKey], retained: usize, now_ms: u64) -> Vec<Vec<u8>> {
    let limits = KeyLimits {
        retired_retained: retained,
        ..KeyLimits::default()
    };
    let payload = format!("{keys:?} at {now_ms}");
    let mut batch = update("o", KeySighting::Direct, "d", keys, now_ms);
    batch.notary = Some(payload.as_bytes());
    let mut evicted: Vec<_> = update_server_keys(db, &with_limits(batch, limits))
        .unwrap()
        .issues
        .into_iter()
        .filter(|issue| {
            matches!(
                issue.kind,
                KeyIssueKind::Evicted | KeyIssueKind::EvictedCorroborated
            )
        })
        .map(|issue| issue.key_id)
        .collect();
    evicted.sort();
    evicted
}

/// Store a signed payload listing `body` under `key_id` as retired.
fn attest(db: &Database, key_id: &str, body: &[u8], now_ms: u64) {
    let keys = [retired(key_id, body, 9_000, 10)];
    evictions(db, &keys, 3_000, now_ms);
}

fn bound(db: &Database, key_id: &str) -> ServerKey {
    read_server_key(db.server_info(), b"o", key_id.as_bytes())
        .unwrap()
        .unwrap()
}

#[test]
fn a_pinned_key_is_neither_counted_nor_evicted() {
    let (db, root) = open("pinned");
    // All uncorroborated, and `p` ranks last, so only the pin can save it.
    let p = [retired("ed25519:p", b"PPPP", 9_000, 10)];
    assert!(evictions(&db, &p, 2, 20).is_empty());
    pin_event_keys(&db, b"$one", &[pin("ed25519:p", b"PPPP")]).unwrap();
    let more = [
        retired("ed25519:a", b"AAAA", 9_000, 100),
        retired("ed25519:b", b"BBBB", 9_000, 200),
        retired("ed25519:c", b"CCCC", 9_000, 300),
    ];
    // Three unpinned keys over a limit of two: exactly one goes.
    assert_eq!(evictions(&db, &more, 2, 400), [b"ed25519:a".to_vec()]);
    assert!(!bound(&db, "ed25519:p").is_evicted());
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn pinned_keys_survive_newer_corroborated_keys() {
    let (db, root) = open("pinned-pressure");
    let p = [retired("ed25519:p", b"PPPP", 9_000, 10)];
    assert!(evictions(&db, &p, 1, 20).is_empty());
    pin_event_keys(&db, b"$one", &[pin("ed25519:p", b"PPPP")]).unwrap();
    let active = [
        observed("ed25519:a", b"AAAA", 9_000),
        observed("ed25519:b", b"BBBB", 9_000),
    ];
    assert!(evictions(&db, &active, 1, 30).is_empty());
    let old = [
        retired("ed25519:a", b"AAAA", 9_000, 40),
        retired("ed25519:b", b"BBBB", 9_000, 50),
    ];
    assert_eq!(evictions(&db, &old, 1, 60), [b"ed25519:a".to_vec()]);
    assert!(!bound(&db, "ed25519:p").is_evicted());
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_body_stays_pinned_until_its_last_event_is_released() {
    let (db, root) = open("pin-release");
    let first = [retired("ed25519:p", b"PPPP", 9_000, 10)];
    assert!(evictions(&db, &first, 1, 20).is_empty());
    let keys = [pin("ed25519:p", b"PPPP")];
    pin_event_keys(&db, b"$one", &keys).unwrap();
    // A retry must not need a second release.
    pin_event_keys(&db, b"$one", &keys).unwrap();
    pin_event_keys(&db, b"$two", &keys).unwrap();
    let a = [retired("ed25519:a", b"AAAA", 9_000, 100)];
    assert!(evictions(&db, &a, 1, 110).is_empty());

    release_event_keys(&db, b"$one").unwrap();
    release_event_keys(&db, b"$one").unwrap();
    assert!(read_event_pins(db.server_info(), b"$one")
        .unwrap()
        .is_empty());
    assert_eq!(read_pinned_keys(db.server_info(), b"o").unwrap(), keys);
    let b = [retired("ed25519:b", b"BBBB", 9_000, 200)];
    assert_eq!(evictions(&db, &b, 1, 210), [b"ed25519:a".to_vec()]);

    release_event_keys(&db, b"$two").unwrap();
    assert!(read_pinned_keys(db.server_info(), b"o").unwrap().is_empty());
    assert!(read_pinned_event_ids(db.server_info()).unwrap().is_empty());
    let c = [retired("ed25519:c", b"CCCC", 9_000, 300)];
    assert_eq!(
        evictions(&db, &c, 1, 310),
        [b"ed25519:b".to_vec(), b"ed25519:p".to_vec()]
    );
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_body_other_than_the_bound_one_can_be_pinned() {
    let (db, root) = open("pin-alternate");
    let a = [retired("ed25519:a", b"AAAA", 9_000, 10)];
    assert!(evictions(&db, &a, 1, 20).is_empty());
    attest(&db, "ed25519:a", b"XXXX", 30);
    pin_event_keys(&db, b"$one", &[pin("ed25519:a", b"XXXX")]).unwrap();
    assert_eq!(
        read_pinned_keys(db.server_info(), b"o").unwrap(),
        [pin("ed25519:a", b"XXXX")]
    );
    // The binding is untouched, and its unpinned body gets no exemption.
    assert_eq!(bound(&db, "ed25519:a").key, b"AAAA");
    let b = [retired("ed25519:b", b"BBBB", 9_000, 100)];
    assert_eq!(evictions(&db, &b, 1, 110), [b"ed25519:a".to_vec()]);
    assert_eq!(
        read_pinned_keys(db.server_info(), b"o").unwrap(),
        [pin("ed25519:a", b"XXXX")]
    );
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_body_without_a_signed_payload_cannot_be_pinned() {
    let (db, root) = open("pin-no-payload");
    // Bound, but merged without any payload.
    let a = [retired("ed25519:a", b"AAAA", 9_000, 10)];
    merge(&db, &update("o", KeySighting::Direct, "d", &a, 20)).unwrap();
    let keys = [pin("ed25519:a", b"AAAA")];
    assert!(matches!(
        pin_event_keys(&db, b"$one", &keys),
        Err(StorageError::NotFound(_))
    ));
    assert!(read_pinned_keys(db.server_info(), b"o").unwrap().is_empty());
    assert!(read_pinned_event_ids(db.server_info()).unwrap().is_empty());

    // One body with a payload and one without pins neither.
    attest(&db, "ed25519:a", b"AAAA", 30);
    let both = [pin("ed25519:a", b"AAAA"), pin("ed25519:a", b"XXXX")];
    assert!(pin_event_keys(&db, b"$one", &both).is_err());
    assert!(read_pinned_keys(db.server_info(), b"o").unwrap().is_empty());

    pin_event_keys(&db, b"$one", &keys).unwrap();
    // Newer payloads that leave the body out must not drop its evidence.
    for n in 0..5 {
        let newer = [observed("ed25519:b", b"BBBB", 10_000 + n)];
        evictions(&db, &newer, 3_000, 100 + n);
    }
    let digest = key_digest(b"AAAA");
    assert!(read_signed_payload_records(db.server_info(), b"o")
        .unwrap()
        .iter()
        .any(|record| record
            .observations
            .iter()
            .any(|observation| observation.body_digest == digest)));
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn pinned_payloads_are_exempt_and_releasing_them_never_blocks_updates() {
    let (db, root) = open("pin-payload-limit");
    let limits = KeyLimits {
        signed_payloads: 2,
        ..KeyLimits::default()
    };
    // Each payload is the only holder of its own key, so none can be pruned.
    let publish = |key_id: &str, body: &[u8], now_ms: u64| {
        let keys = [retired(key_id, body, 9_000, now_ms)];
        let payload = format!("payload for {key_id}");
        let mut batch = update("o", KeySighting::Notary, "n", &keys, now_ms);
        batch.notary = Some(payload.as_bytes());
        update_server_keys(&db, &with_limits(batch, limits)).unwrap()
    };
    let declined = |merge: &KeyMerge| {
        merge
            .issues
            .iter()
            .any(|issue| issue.kind == KeyIssueKind::PayloadDeclined)
    };
    let stored = || {
        read_signed_payload_records(db.server_info(), b"o")
            .unwrap()
            .len()
    };

    assert!(!declined(&publish("ed25519:p", b"PPPP", 10)));
    pin_event_keys(&db, b"$one", &[pin("ed25519:p", b"PPPP")]).unwrap();
    assert!(!declined(&publish("ed25519:a", b"AAAA", 20)));
    // Over the limit of two only because of the pinned payload.
    assert!(!declined(&publish("ed25519:b", b"BBBB", 30)));
    assert_eq!(stored(), 3);
    assert!(declined(&publish("ed25519:c", b"CCCC", 40)));
    assert_eq!(stored(), 3);

    release_event_keys(&db, b"$one").unwrap();
    // Three payloads now exceed the limit, but the key still merges.
    let merged = publish("ed25519:d", b"DDDD", 50);
    assert!(declined(&merged));
    assert_eq!(stored(), 3);
    assert_eq!(bound(&db, "ed25519:d").key, b"DDDD");
    // A body whose payload was declined is recovered from the pending copy.
    pin_event_keys(&db, b"$two", &[pin("ed25519:d", b"DDDD")]).unwrap();
    assert_eq!(stored(), 4);
    // Only that copy moved; the unpinned one stays pending.
    let pending = read_pending_payloads(
        db.server_info(),
        b"o",
        50,
        KeyLimits::default().pending_max_age_ms,
    )
    .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].record.payload, b"payload for ed25519:c");
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

/// Publish `key_id` as a retired key in a Notary payload named after it, with
/// room for `signed_payloads` payloads.
fn publish_limited(db: &Database, key_id: &str, body: &[u8], signed_payloads: usize) -> KeyMerge {
    let keys = [retired(key_id, body, 9_000, 10)];
    let payload = format!("payload for {key_id}");
    let mut batch = update("o", KeySighting::Notary, "n", &keys, 10);
    batch.notary = Some(payload.as_bytes());
    let limits = KeyLimits {
        signed_payloads,
        ..KeyLimits::default()
    };
    update_server_keys(db, &with_limits(batch, limits)).unwrap()
}

#[test]
fn declined_payload_is_pending_until_its_pin_moves_it() {
    let (db, root) = open("pending-decline");
    publish_limited(&db, "ed25519:a", b"AAAA", 1);
    let declined = publish_limited(&db, "ed25519:b", b"BBBB", 1);
    assert!(declined
        .issues
        .iter()
        .any(|issue| issue.kind == KeyIssueKind::PayloadDeclined));

    let max_age = KeyLimits::default().pending_max_age_ms;
    let pending = read_pending_payloads(db.server_info(), b"o", 10, max_age).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].record.payload.as_slice(),
        b"payload for ed25519:b"
    );
    let origins = read_pending_origins(db.server_info()).unwrap();
    assert_eq!(origins.len(), 1);
    assert_eq!(origins[0].origin, b"o");
    assert_eq!(origins[0].count, 1);
    assert_eq!(read_pending_totals(db.server_info()).unwrap().0, 1);

    // The pending copy survives a restart.
    db.server_info().sync_all().unwrap();
    drop(db);
    let db = Database::open(root.clone()).unwrap();
    assert_eq!(
        read_pending_payloads(db.server_info(), b"o", 10, max_age)
            .unwrap()
            .len(),
        1
    );

    let wanted = [pin("ed25519:b", b"BBBB")];
    pin_event_keys(&db, b"$one", &wanted).unwrap();
    assert_eq!(
        read_event_pins(db.server_info(), b"$one").unwrap(),
        BTreeSet::from(wanted.clone())
    );
    assert!(read_pending_payloads(db.server_info(), b"o", 10, max_age)
        .unwrap()
        .is_empty());
    assert!(read_pending_origins(db.server_info()).unwrap().is_empty());
    assert_eq!(read_pending_totals(db.server_info()).unwrap(), (0, 0));
    assert!(read_signed_payload_records(db.server_info(), b"o")
        .unwrap()
        .iter()
        .any(|record| record.payload.as_slice() == b"payload for ed25519:b"));

    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn pending_copies_are_refused_when_unexpired_ones_fill_the_limit() {
    let (db, root) = open("pending-full");
    let publish = |key_id: &str, body: &[u8]| {
        let keys = [retired(key_id, body, 9_000, 10)];
        let payload = format!("payload for {key_id}");
        let mut batch = update("o", KeySighting::Notary, "n", &keys, 10);
        batch.notary = Some(payload.as_bytes());
        let limits = KeyLimits {
            signed_payloads: 1,
            pending_per_origin: 1,
            ..KeyLimits::default()
        };
        update_server_keys(&db, &with_limits(batch, limits)).unwrap()
    };
    assert!(publish("ed25519:a", b"AAAA").issues.is_empty());
    let declined = publish("ed25519:b", b"BBBB");
    assert!(declined
        .issues
        .iter()
        .any(|issue| issue.kind == KeyIssueKind::PayloadDeclined));
    let refused = publish("ed25519:c", b"CCCC");
    assert!(refused
        .issues
        .iter()
        .any(|issue| issue.kind == KeyIssueKind::PayloadNotStored));

    let max_age = KeyLimits::default().pending_max_age_ms;
    let pending = read_pending_payloads(db.server_info(), b"o", 10, max_age).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].record.payload.as_slice(),
        b"payload for ed25519:b"
    );
    assert!(matches!(
        pin_event_keys(&db, b"$c", &[pin("ed25519:c", b"CCCC")]),
        Err(StorageError::NotFound(_))
    ));

    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn pending_copies_expire_and_are_then_unavailable() {
    let (db, root) = open("pending-expiry");
    let max_age = KeyLimits::default().pending_max_age_ms;
    publish_limited(&db, "ed25519:a", b"AAAA", 1);
    publish_limited(&db, "ed25519:b", b"BBBB", 1);
    assert_eq!(
        read_pending_payloads(db.server_info(), b"o", 10, max_age)
            .unwrap()
            .len(),
        1
    );

    let at = 10_u64.saturating_add(max_age).saturating_add(1);
    assert_eq!(prune_expired_pending(&db, at, max_age).unwrap(), 1);
    assert!(read_pending_payloads(db.server_info(), b"o", at, max_age)
        .unwrap()
        .is_empty());
    assert!(read_pending_origins(db.server_info()).unwrap().is_empty());
    assert_eq!(read_pending_totals(db.server_info()).unwrap(), (0, 0));
    assert!(matches!(
        pin_event_keys(&db, b"$late", &[pin("ed25519:b", b"BBBB")]),
        Err(StorageError::NotFound(_))
    ));

    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn pending_total_limit_refuses_a_copy_without_removing_history() {
    let (db, root) = open("pending-total");
    let keys = [retired("ed25519:a", b"AAAA", 9_000, 10)];
    let mut batch = update("o", KeySighting::Notary, "n", &keys, 10);
    batch.notary = Some(b"payload for ed25519:a");
    let limits = KeyLimits {
        signed_payloads: 1,
        pending_bytes_total: 1,
        ..KeyLimits::default()
    };
    assert!(update_server_keys(&db, &with_limits(batch, limits))
        .unwrap()
        .issues
        .is_empty());
    let keys = [retired("ed25519:b", b"BBBB", 9_000, 10)];
    let mut batch = update("o", KeySighting::Notary, "n", &keys, 20);
    batch.notary = Some(b"payload for ed25519:b");
    let refused = update_server_keys(&db, &with_limits(batch, limits)).unwrap();
    assert!(refused
        .issues
        .iter()
        .any(|issue| issue.kind == KeyIssueKind::PayloadNotStored));
    let max_age = KeyLimits::default().pending_max_age_ms;
    assert!(read_pending_payloads(db.server_info(), b"o", 20, max_age)
        .unwrap()
        .is_empty());
    assert_eq!(
        read_signed_payload_records(db.server_info(), b"o")
            .unwrap()
            .len(),
        1
    );

    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

fn evidence<'a>(
    payload: &'a [u8],
    sighting: KeySighting,
    received_ms: u64,
    observed: &'a [ObservedKey],
) -> PinEvidence<'a> {
    PinEvidence {
        origin: b"o",
        sighting,
        received_ms,
        payload,
        observed,
    }
}

fn payload_count(db: &Database) -> usize {
    read_signed_payload_records(db.server_info(), b"o")
        .unwrap()
        .len()
}

#[test]
fn evidence_is_admitted_with_its_pin_when_the_history_is_full() {
    let (db, root) = open("pin-evidence-full");
    publish_limited(&db, "ed25519:a", b"AAAA", 1);
    let declined = publish_limited(&db, "ed25519:b", b"BBBB", 1);
    assert!(declined
        .issues
        .iter()
        .any(|issue| issue.kind == KeyIssueKind::PayloadDeclined));
    let keys = [retired("ed25519:b", b"BBBB", 9_000, 10)];
    let offered = [evidence(
        b"payload for ed25519:b",
        KeySighting::Notary,
        10,
        &keys,
    )];
    let wanted = [pin("ed25519:b", b"BBBB")];
    pin_event_keys_with_evidence(&db, b"$one", &wanted, &offered).unwrap();
    pin_event_keys_with_evidence(&db, b"$one", &wanted, &offered).unwrap();
    // Nothing was removed to make room, and the repeat added nothing.
    assert_eq!(payload_count(&db), 2);
    assert_eq!(
        read_event_pins(db.server_info(), b"$one").unwrap(),
        BTreeSet::from(wanted.clone())
    );

    db.server_info().sync_all().unwrap();
    drop(db);
    let db = Database::open(root.clone()).unwrap();
    assert_eq!(payload_count(&db), 2);
    assert_eq!(read_pinned_keys(db.server_info(), b"o").unwrap(), wanted);

    // After release the history is over its limit; evidence is still admitted.
    release_event_keys(&db, b"$one").unwrap();
    publish_limited(&db, "ed25519:c", b"CCCC", 1);
    assert_eq!(payload_count(&db), 2);
    let keys = [retired("ed25519:c", b"CCCC", 9_000, 10)];
    let offered = [evidence(
        b"payload for ed25519:c",
        KeySighting::Notary,
        10,
        &keys,
    )];
    let wanted = [pin("ed25519:c", b"CCCC")];
    pin_event_keys_with_evidence(&db, b"$two", &wanted, &offered).unwrap();
    assert_eq!(payload_count(&db), 3);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn admitted_evidence_survives_a_later_update() {
    let (db, root) = open("pin-evidence-update");
    publish_limited(&db, "ed25519:a", b"AAAA", 1);
    publish_limited(&db, "ed25519:b", b"BBBB", 1);
    let keys = [retired("ed25519:b", b"BBBB", 9_000, 10)];
    let offered = [evidence(
        b"payload for ed25519:b",
        KeySighting::Notary,
        10,
        &keys,
    )];
    let wanted = [pin("ed25519:b", b"BBBB")];
    pin_event_keys_with_evidence(&db, b"$one", &wanted, &offered).unwrap();
    // An update that is not declined is the one that prunes the history.
    let merged = publish_limited(&db, "ed25519:c", b"CCCC", 10);
    assert!(merged.issues.is_empty());
    assert_eq!(payload_count(&db), 3);
    release_event_keys(&db, b"$one").unwrap();
    // With no evidence offered, only the stored payload can allow this.
    pin_event_keys(&db, b"$two", &wanted).unwrap();
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn evidence_pins_a_body_when_pending_storage_refused_the_copy() {
    let (db, root) = open("pin-evidence-no-pending");
    let limits = KeyLimits {
        signed_payloads: 1,
        pending_bytes_total: 1,
        ..KeyLimits::default()
    };
    let first = [retired("ed25519:a", b"AAAA", 9_000, 10)];
    let mut batch = update("o", KeySighting::Notary, "n", &first, 10);
    batch.notary = Some(b"payload for ed25519:a");
    assert!(update_server_keys(&db, &with_limits(batch, limits))
        .unwrap()
        .issues
        .is_empty());

    // The history is full and pending storage is too small, so neither keeps
    // the second response.
    let second = [retired("ed25519:b", b"BBBB", 9_000, 10)];
    let mut batch = update("o", KeySighting::Notary, "n", &second, 20);
    batch.notary = Some(b"payload for ed25519:b");
    let refused = update_server_keys(&db, &with_limits(batch, limits)).unwrap();
    assert!(refused
        .issues
        .iter()
        .any(|issue| issue.kind == KeyIssueKind::PayloadNotStored));
    let max_age = KeyLimits::default().pending_max_age_ms;
    assert!(read_pending_payloads(db.server_info(), b"o", 20, max_age)
        .unwrap()
        .is_empty());
    assert_eq!(payload_count(&db), 1);

    // The response that was just fetched is enough to prove the pin.
    let wanted = [pin("ed25519:b", b"BBBB")];
    let offered = [evidence(
        b"payload for ed25519:b",
        KeySighting::Notary,
        21,
        &second,
    )];
    pin_event_keys_with_evidence(&db, b"$one", &wanted, &offered).unwrap();
    assert_eq!(payload_count(&db), 2);
    assert_eq!(
        read_event_pins(db.server_info(), b"$one").unwrap(),
        BTreeSet::from(wanted.clone())
    );

    db.server_info().sync_all().unwrap();
    drop(db);
    let db = Database::open(root.clone()).unwrap();
    assert_eq!(read_pinned_keys(db.server_info(), b"o").unwrap(), wanted);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn evidence_without_the_body_pins_and_stores_nothing() {
    let (db, root) = open("pin-evidence-missing");
    attest(&db, "ed25519:a", b"AAAA", 20);
    let other = [observed("ed25519:b", b"BBBB", 9_000)];
    let offered = [evidence(b"other", KeySighting::Notary, 30, &other)];
    // One body has retained evidence and the other has none.
    let wanted = [pin("ed25519:a", b"AAAA"), pin("ed25519:x", b"XXXX")];
    assert!(matches!(
        pin_event_keys_with_evidence(&db, b"$one", &wanted, &offered),
        Err(StorageError::NotFound(_))
    ));
    assert!(read_event_pins(db.server_info(), b"$one")
        .unwrap()
        .is_empty());
    assert_eq!(payload_count(&db), 1);
    // Evidence nothing needs is not stored.
    pin_event_keys_with_evidence(&db, b"$one", &wanted[..1], &offered).unwrap();
    assert_eq!(payload_count(&db), 1);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn old_evidence_changes_no_binding_and_does_not_become_the_newest() {
    let (db, root) = open("pin-evidence-old");
    let current = [observed("ed25519:b", b"BBBB", 9_000)];
    let mut batch = update("o", KeySighting::Direct, "origin", &current, 100);
    batch.notary = Some(b"current");
    batch.snapshot = true;
    update_server_keys(&db, &batch).unwrap();
    let before = bound(&db, "ed25519:b");

    // A response received earlier, from before `ed25519:b` existed.
    let old = [observed("ed25519:a", b"AAAA", 9_000)];
    let offered = [evidence(b"old", KeySighting::Direct, 40, &old)];
    pin_event_keys_with_evidence(&db, b"$one", &[pin("ed25519:a", b"AAAA")], &offered).unwrap();

    assert_eq!(bound(&db, "ed25519:b"), before);
    assert!(read_server_key(db.server_info(), b"o", b"ed25519:a")
        .unwrap()
        .is_none());
    assert_eq!(
        read_notary_payload(db.server_info(), b"o")
            .unwrap()
            .as_deref(),
        Some(b"current".as_slice())
    );
    let mut seen: Vec<_> = read_signed_payload_records(db.server_info(), b"o")
        .unwrap()
        .into_iter()
        .map(|record| (record.payload, record.direct_seen_ms))
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            (b"current".to_vec(), Some(100)),
            (b"old".to_vec(), Some(40))
        ]
    );
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn payloads_held_for_pins_count_a_shared_payload_once() {
    let row = |id: u8, bodies: &[&str]| {
        let record = SignedPayloadRecord {
            payload: vec![id],
            sighting: KeySighting::Notary,
            direct_seen_ms: None,
            valid_until_ts: 0,
            observations: bodies
                .iter()
                .map(|body| SignedPayloadObservation {
                    key_id: body.as_bytes().to_vec(),
                    body_digest: key_digest(body.as_bytes()),
                    valid_until_ts: Some(1),
                    expired_ts: None,
                })
                .collect(),
        };
        (0_u64, [id; 16], record)
    };
    let identity = |body: &str| (body.as_bytes().to_vec(), key_digest(body.as_bytes()));
    let rows = [
        row(1, &["a"]),
        row(2, &["a", "b"]),
        row(3, &["c"]),
        row(4, &["unpinned"]),
    ];
    let keep: BTreeSet<[u8; 16]> = rows.iter().map(|(_, id, _)| *id).collect();
    let pinned = ["a", "b", "c"].into_iter().map(identity).collect();
    assert_eq!(payloads_held_for_pins(&rows, &keep, &pinned), 2);
    assert_eq!(payloads_held_for_pins(&rows, &keep, &BTreeSet::new()), 0);
}

#[test]
fn every_body_published_under_one_key_id_is_pinned_independently() {
    let (db, root) = open("pin-reused-id");
    let bodies: Vec<Vec<u8>> = (0..10u8).map(|n| vec![n + 1; 4]).collect();
    for (n, body) in bodies.iter().enumerate() {
        let event_id = format!("$event{n}");
        attest(&db, "ed25519:a", body, 100 + n as u64);
        pin_event_keys(&db, event_id.as_bytes(), &[pin("ed25519:a", body)]).unwrap();
    }
    let held = |db: &Database| -> Vec<Vec<u8>> {
        read_pinned_keys(db.server_info(), b"o")
            .unwrap()
            .into_iter()
            .map(|key| key.body)
            .collect()
    };
    assert_eq!(held(&db), bodies);
    release_event_keys(&db, b"$event3").unwrap();
    let mut expected = bodies.clone();
    expected.remove(3);
    assert_eq!(held(&db), expected);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn pinning_an_evicted_body_restores_it_and_survives_reopening() {
    let (db, root) = open("pin-restore");
    let old = [
        retired("ed25519:a", b"AAAA", 9_000, 10),
        retired("ed25519:b", b"BBBB", 9_000, 20),
    ];
    assert_eq!(evictions(&db, &old, 1, 30), [b"ed25519:a".to_vec()]);
    pin_event_keys(&db, b"$one", &[pin("ed25519:a", b"AAAA")]).unwrap();
    assert_eq!(bound(&db, "ed25519:a").key, b"AAAA");
    db.server_info().sync_all().unwrap();
    drop(db);

    let db = Database::open(root.clone()).unwrap();
    assert_eq!(
        read_pinned_event_ids(db.server_info()).unwrap(),
        [b"$one".to_vec()]
    );
    let c = [retired("ed25519:c", b"CCCC", 9_000, 40)];
    assert_eq!(evictions(&db, &c, 1, 50), [b"ed25519:b".to_vec()]);
    assert_eq!(bound(&db, "ed25519:a").key, b"AAAA");
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn evicting_a_corroborated_key_is_flagged() {
    let (db, root) = open("flood");
    let limits = KeyLimits {
        retired_retained: 1,
        ..KeyLimits::default()
    };
    let active = [
        observed("ed25519:a", b"AAAA", 9_000),
        observed("ed25519:b", b"BBBB", 9_000),
    ];
    merge(&db, &update("o", KeySighting::Direct, "d", &active, 10)).unwrap();
    let old = [
        retired("ed25519:a", b"AAAA", 9_000, 20),
        retired("ed25519:b", b"BBBB", 9_000, 30),
    ];
    let merged = update_server_keys(
        &db,
        &with_limits(update("o", KeySighting::Direct, "d", &old, 40), limits),
    )
    .unwrap();
    assert_eq!(merged.issues.len(), 1);
    assert_eq!(merged.issues[0].key_id, b"ed25519:a");
    assert_eq!(merged.issues[0].kind, KeyIssueKind::EvictedCorroborated);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn an_evicted_key_that_returns_competes_for_a_slot_again() {
    let (db, root) = open("return");
    let limits = KeyLimits {
        retired_retained: 1,
        ..KeyLimits::default()
    };
    let old = [
        retired("ed25519:a", b"AAAA", 9_000, 10),
        retired("ed25519:b", b"BBBB", 9_000, 20),
    ];
    merge(
        &db,
        &with_limits(update("o", KeySighting::Direct, "d", &old, 30), limits),
    )
    .unwrap();
    let again = [retired("ed25519:a", b"AAAA", 9_000, 10)];
    let merged = update_server_keys(
        &db,
        &with_limits(update("o", KeySighting::Direct, "d", &again, 40), limits),
    )
    .unwrap();
    assert!(merged.keys[0].is_evicted(), "it still sorts below `b`");
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn the_digest_cap_refuses_new_key_ids_per_bucket_and_promotion_moves_one() {
    let (db, root) = open("cap");
    let limits = KeyLimits {
        digest_cap: 1,
        ..KeyLimits::default()
    };
    let capped = |sighting, keys, now| with_limits(update("o", sighting, "s", keys, now), limits);

    let a = [observed("ed25519:a", b"AAAA", 9_000)];
    merge(&db, &capped(KeySighting::Notary, &a, 1)).unwrap();
    let b = [observed("ed25519:b", b"BBBB", 9_000)];
    let refused = update_server_keys(&db, &capped(KeySighting::Notary, &b, 2)).unwrap();
    assert_eq!(refused.issues[0].kind, KeyIssueKind::DigestCapReached);
    assert_eq!(refused.keys, Vec::new(), "no digest binding, no key");

    // The direct bucket is separate, so a notary flood does not block it.
    let direct = merge(&db, &capped(KeySighting::Direct, &b, 3)).unwrap();
    assert_eq!(direct[0].key, b"BBBB");

    // Promotion would move `a` into the already-full direct bucket, so it is
    // refused and `a` stays provisional.
    let promoted = update_server_keys(&db, &capped(KeySighting::Direct, &a, 4)).unwrap();
    assert_eq!(promoted.issues[0].kind, KeyIssueKind::DigestCapReached);
    assert_eq!(
        promoted.keys,
        Vec::new(),
        "a promotion into a full direct bucket must be refused"
    );
    assert_eq!(
        read_server_key(db.server_info(), b"o", b"ed25519:a")
            .unwrap()
            .unwrap()
            .tier,
        KeyTier::Provisional
    );

    // The notary bucket is still full because `a` was not promoted.
    let c = [observed("ed25519:c", b"CCCC", 9_000)];
    let fresh = update_server_keys(&db, &capped(KeySighting::Notary, &c, 5)).unwrap();
    assert_eq!(fresh.issues[0].kind, KeyIssueKind::DigestCapReached);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_response_over_the_ceilings_or_with_a_long_key_id_is_rejected() {
    let (db, root) = open("ceilings");
    let limits = KeyLimits {
        active_per_response: 1,
        retired_per_response: 1,
        ..KeyLimits::default()
    };
    let two_active = [
        observed("ed25519:a", b"AAAA", 1),
        observed("ed25519:b", b"BBBB", 1),
    ];
    let two_retired = [
        retired("ed25519:a", b"AAAA", 1, 1),
        retired("ed25519:b", b"BBBB", 1, 1),
    ];
    for keys in [&two_active[..], &two_retired[..]] {
        assert!(update_server_keys(
            &db,
            &with_limits(update("o", KeySighting::Direct, "d", keys, 1), limits)
        )
        .is_err());
    }
    let long = [observed(&"k".repeat(256), b"AAAA", 1)];
    assert!(update_server_keys(&db, &update("o", KeySighting::Direct, "d", &long, 1)).is_err());
    let edge = [observed(&"k".repeat(255), b"AAAA", 1)];
    assert!(update_server_keys(&db, &update("o", KeySighting::Direct, "d", &edge, 1)).is_ok());
    assert_eq!(read_server_keys(db.server_info(), b"o").unwrap().len(), 1);
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn concurrent_inserts_cannot_overrun_the_digest_cap() {
    let (db, root) = open("cap-race");
    let db = Arc::new(db);
    let limits = KeyLimits {
        digest_cap: 5,
        ..KeyLimits::default()
    };
    let workers: Vec<_> = (0..4_u8)
        .map(|worker| {
            let db = Arc::clone(&db);
            std::thread::spawn(move || {
                for round in 0..10_u8 {
                    let keys = [observed(
                        &format!("ed25519:{worker}-{round}"),
                        &[worker, round],
                        1,
                    )];
                    let batch =
                        with_limits(update("o", KeySighting::Direct, "d", &keys, 1), limits);
                    update_server_keys(&db, &batch).unwrap();
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let all = read_server_keys(db.server_info(), b"o").unwrap();
    assert_eq!(all.len(), 5, "the cap holds exactly under racing inserts");
    drop(db);
    let _ = std::fs::remove_dir_all(root);
}
