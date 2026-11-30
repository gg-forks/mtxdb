//! Federation signing keys in the server-info pool.
//!
//! Each origin owns one collection holding one record per key id, so a key is
//! a direct lookup and an origin's keys are one collection scan. There are no
//! tier or reverse indexes: an origin has a handful of keys, and a tier is a
//! field of the key's own record, so changing it rewrites one record. The
//! Notary payload, the self-signed JSON the notary endpoint re-serves, is the
//! one exception: it lives beside the keys as verbatim bytes, since any
//! re-encoding would invalidate its signature.
//!
//! [`update_server_keys`](crate::server_keys::update_server_keys) is the write path. It reads the records of the keys
//! it was handed (their ids are derived from the key id), applies the MSC4499
//! binding rules, and commits the changed records, and the Notary payload when
//! one is given, in one transaction guarded by per-record version checks. A
//! snapshot, or a key id new to the origin, also reads the origin's other
//! records, since retiring omitted keys, the digest-cap buckets and the
//! retired-key ceiling are judged across them. A concurrent writer that touched
//! any record read makes the commit fail with a stale read, and the whole
//! read-resolve-write is retried. Updates for the same origin collection are
//! serialized in process, while version checks still protect against writes
//! outside this path.
//!
//! A key's record is also its digest binding: evicting a retired key clears
//! its bytes and keeps the record, so a later body for the key id still
//! collides.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use bytes::Bytes;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::database::{Database, DatabaseTransaction};
use crate::interop::{
    decode_server_key, derive_id, encode_server_key, notary_record_id, server_keys_collection_id,
    SERVER_INFO_POOL,
};
use crate::packfile::storage::PackfileStorage;
use crate::storage::{NodeData, StorageEngine, StorageError};

/// Version byte of the per-key record encoding.
pub const SERVER_KEY_VERSION: u8 = 1;

/// How many times [`update_server_keys`] re-runs after losing a race before it
/// returns the stale-read error.
const UPDATE_ATTEMPTS: usize = 32;
/// Retry storage's explicitly transient read-committed reload failures.
const OBSERVATION_RETRIES: usize = 8;
const OBSERVATION_BATCH_SIZE: usize = 256;
const UPDATE_LOCK_STRIPES: usize = 64;
const SIGNED_PAYLOADS_DOMAIN: &[u8] = b"server-key-signed-payloads-v1";
const SIGNED_PAYLOAD_NODE_DOMAIN: &[u8] = b"server-key-signed-payload-v1";
const SIGNED_PAYLOAD_METADATA_MAGIC: &[u8; 4] = b"SKH1";
type PayloadBodyIdentity = (Vec<u8>, [u8; 32]);
type PayloadRank = (u64, BTreeSet<[u8; 16]>);
type PayloadRankMap = BTreeMap<PayloadBodyIdentity, PayloadRank>;

/// Fixed process-local lock stripes for origin updates. Different origins can
/// occasionally share a stripe, avoiding an unbounded per-origin registry.
static UPDATE_LOCKS: LazyLock<[Mutex<()>; UPDATE_LOCK_STRIPES]> =
    LazyLock::new(|| std::array::from_fn(|_| Mutex::new(())));

fn lock_stripe(id: &[u8; 16]) -> usize {
    usize::from(id[0] ^ id[7] ^ id[15]) % UPDATE_LOCK_STRIPES
}

fn update_lock(collection: &[u8; 16]) -> &'static Mutex<()> {
    &UPDATE_LOCKS[lock_stripe(collection)]
}

#[path = "server_key_pins.rs"]
mod pins;
pub use pins::{
    pin_event_keys, pin_event_keys_with_evidence, read_event_pins, read_pinned_event_ids,
    read_pinned_keys, release_event_keys, PinEvidence, PinnedKey,
};

#[path = "server_key_pending.rs"]
mod pending;
pub use pending::{
    prune_expired_pending, read_pending_origins, read_pending_payloads, read_pending_totals,
    PendingOrigin, PendingPayload,
};

/// How firmly a key is bound to its origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyTier {
    /// Seen only through a notary so far.
    Provisional,
    /// Observed by a direct fetch from the origin. First Seen Wins from here.
    Permanent,
}

impl KeyTier {
    const fn tag(self) -> u8 {
        match self {
            Self::Provisional => 1,
            Self::Permanent => 2,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Provisional),
            2 => Some(Self::Permanent),
            _ => None,
        }
    }
}

/// How a key reached us.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeySighting {
    /// Fetched from the origin itself.
    Direct,
    /// Relayed by a notary.
    Notary,
}

/// One retained signed response and the observation metadata needed to select
/// it without reconstructing or modifying its signed JSON.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedPayloadRecord {
    /// Verbatim origin-signed response bytes.
    pub payload: Vec<u8>,
    /// Source of the latest direct sighting, or the original source when no
    /// direct sighting has occurred.
    pub sighting: KeySighting,
    /// Monotonic millisecond marker for the most recent direct fetch of this
    /// exact payload; advances on same-millisecond observations to preserve
    /// fetch order.
    pub direct_seen_ms: Option<u64>,
    /// Maximum response validity observed for this payload.
    pub valid_until_ts: u64,
    /// Key bodies and retirement bounds this payload carried.
    pub observations: Vec<SignedPayloadObservation>,
}

/// One key-body observation summarized for retained-payload selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedPayloadObservation {
    /// Matrix key identifier.
    pub key_id: Vec<u8>,
    /// SHA-256 digest of the raw public key body.
    pub body_digest: [u8; 32],
    /// Validity timestamp for an active listing; absent for retired listings.
    pub valid_until_ts: Option<u64>,
    /// Retirement timestamp for a retired listing; absent for active listings.
    pub expired_ts: Option<u64>,
}

/// One stored signing key of an origin.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerKey {
    /// Matrix key identifier, for example `ed25519:abc`.
    pub key_id: Vec<u8>,
    /// Raw public key bytes.
    pub key: Vec<u8>,
    /// Millisecond timestamp the key is valid until.
    pub valid_until_ts: u64,
    /// Who first supplied this binding; kept when the same key is seen again.
    pub source: Vec<u8>,
    /// Millisecond timestamp the key was last seen.
    pub ts_added_ms: u64,
    /// Whether a direct fetch has confirmed the binding. The tier also names
    /// the digest-cap bucket the key counts against: permanent is the direct
    /// bucket, provisional the notary one.
    pub tier: KeyTier,
    /// SHA-256 of the key body. It is the digest binding: it outlives the key
    /// bytes when they are evicted, so a later body for the key id is still a
    /// collision.
    pub digest: [u8; 32],
    /// When this receiver first bound the key id.
    pub first_seen_ms: u64,
    /// The last time the key was seen active; `0` if it never was.
    pub last_active_ms: u64,
    /// Whether this receiver itself observed the key active. It only labels an
    /// eviction as the flood signal; it does not change the eviction order.
    pub corroborated: bool,
    /// The key vanished from the origin's responses without an `expired_ts`, so
    /// it counts as retired at `last_active_ms`.
    pub inferred_retired: bool,
    /// When the key was retired: the greatest `expired_ts` observed for it, kept
    /// for good. `None` while no sane `expired_ts` has been seen.
    pub expired_ts: Option<u64>,
    /// The last millisecond a direct fetch may still override a provisional
    /// binding, fixed when the binding was made; `0` once it is permanent.
    pub promote_by_ms: u64,
}

impl ServerKey {
    /// Whether the key bytes were evicted, leaving only the digest binding.
    #[must_use]
    pub fn is_evicted(&self) -> bool {
        self.key.is_empty()
    }

    /// The effective retirement timestamp: the greatest observed `expired_ts`, else the
    /// last time an inferred-retired key was seen active, else `None` for a
    /// key still current.
    #[must_use]
    pub fn retirement_ts(&self) -> Option<u64> {
        self.expired_ts
            .or_else(|| self.inferred_retired.then_some(self.last_active_ms))
    }
}

/// The SHA-256 digest of a key body, as a [`ServerKey::digest`].
#[must_use]
pub fn key_digest(key: &[u8]) -> [u8; 32] {
    Sha256::digest(key).into()
}

/// The ceilings of MSC4499.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyLimits {
    /// Most active keys one response may carry; more rejects the response.
    pub active_per_response: usize,
    /// Most retired keys one response may carry; more rejects the response.
    pub retired_per_response: usize,
    /// Most unpinned retired keys, with key bytes, kept per origin. The rest
    /// are evicted to their digest binding. See [`pin_event_keys`].
    pub retired_retained: usize,
    /// Most digest bindings per origin and bucket; a new key id past it is
    /// refused, never made room for.
    pub digest_cap: usize,
    /// Most signed payloads kept per origin, not counting those held for pinned
    /// bodies. An update declines a payload that would need more.
    /// [`pin_event_keys_with_evidence`] never declines a payload that a new pin
    /// needs.
    pub signed_payloads: usize,
    /// Most declined signed payloads kept pending per origin. A declined
    /// payload that does not fit is reported as [`KeyIssueKind::PayloadNotStored`].
    pub pending_per_origin: usize,
    /// Most pending bytes kept per origin. A declined payload that does not fit
    /// is reported as [`KeyIssueKind::PayloadNotStored`].
    pub pending_bytes_per_origin: usize,
    /// Most pending bytes kept across all origins. A declined payload that does
    /// not fit is reported as [`KeyIssueKind::PayloadNotStored`].
    pub pending_bytes_total: usize,
    /// How long a pending response is kept before it is pruned.
    pub pending_max_age_ms: u64,
}

impl Default for KeyLimits {
    fn default() -> Self {
        Self {
            active_per_response: 50,
            retired_per_response: 3_000,
            retired_retained: 3_000,
            digest_cap: 30_000,
            signed_payloads: 3_000,
            pending_per_origin: 16,
            pending_bytes_per_origin: 4 * 1024 * 1024,
            pending_bytes_total: 256 * 1024 * 1024,
            pending_max_age_ms: 7 * 24 * 60 * 60 * 1_000,
        }
    }
}

/// A key as one response presented it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedKey {
    /// Matrix key identifier.
    pub key_id: Vec<u8>,
    /// Raw public key bytes.
    pub key: Vec<u8>,
    /// Millisecond timestamp the key is valid until.
    pub valid_until_ts: u64,
    /// The `expired_ts` of an `old_verify_keys` entry, if it came from one.
    pub expired_ts: Option<u64>,
}

/// One batch of keys to merge into an origin's records.
#[derive(Clone, Copy, Debug)]
pub struct KeyUpdate<'a> {
    /// The server the keys belong to.
    pub origin: &'a [u8],
    /// Whether the keys came from the origin or from a notary.
    pub sighting: KeySighting,
    /// Where the keys came from, recorded when a binding is created or replaced.
    pub source: &'a [u8],
    /// The keys the response carried.
    pub observed: &'a [ObservedKey],
    /// The current time, written as `ts_added_ms`.
    pub now_ms: u64,
    /// The response's self-signed payload, stored verbatim when present and
    /// when no key of the batch was rejected.
    pub notary: Option<&'a [u8]>,
    /// How long a new provisional binding stays open to a direct override.
    pub promotion_window_ms: u64,
    /// Whether `observed` is the origin's whole key set. A direct snapshot
    /// retires every stored active key it leaves out.
    pub snapshot: bool,
    /// The ceilings to enforce.
    pub limits: KeyLimits,
}

/// What went wrong, or notable, for one key of a batch. The caller logs these.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyIssueKind {
    /// A different body for a bound key id arrived and was rejected.
    Collision,
    /// A direct fetch displaced a provisional binding with a different body.
    Displaced,
    /// A different `expired_ts` arrived for a key that already has one.
    ExpiredTsConflict,
    /// A timestamp field used the `u64::MAX` sentinel that encodes "no
    /// value", so storing it would change its meaning.
    MalformedTimestamp,
    /// A new key id was refused because its bucket is at the digest cap.
    DigestCapReached,
    /// A retired key fell below the retention floor; its bytes were evicted.
    Evicted,
    /// Like [`Self::Evicted`], but the key was corroborated: the flood signal.
    EvictedCorroborated,
    /// The signed payload was not added to the history, which has no room for
    /// it under [`KeyLimits::signed_payloads`]. The key records were still
    /// merged. Its [`KeyIssue::key_id`] is empty. A copy is kept pending under
    /// [`KeyLimits::pending_per_origin`] so a later pin can recover it.
    PayloadDeclined,
    /// The signed payload was neither retained nor kept pending: the history
    /// is full and the pending limits refuse another copy. The key records
    /// were still merged. Its [`KeyIssue::key_id`] is empty.
    PayloadNotStored,
}

/// One [`KeyIssueKind`] and the key id it concerns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyIssue {
    /// The key id.
    pub key_id: Vec<u8>,
    /// What happened to it.
    pub kind: KeyIssueKind,
}

/// The result of [`update_server_keys`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyMerge {
    /// The authoritative key of each distinct key id kept, in first-seen order.
    pub keys: Vec<ServerKey>,
    /// Collisions and rejected values, for the caller to log.
    pub issues: Vec<KeyIssue>,
}

/// The collection holding one origin's key records.
#[must_use]
pub fn origin_keys_collection_id(origin: &[u8]) -> [u8; 16] {
    derive_id(b"server-key-origin", origin)
}

/// The record id of one key within its origin's collection.
#[must_use]
pub fn origin_key_record_id(key_id: &[u8]) -> [u8; 16] {
    derive_id(b"server-key-id", key_id)
}

fn corrupt(what: &str) -> StorageError {
    StorageError::Corrupt(format!("malformed signing-key record: {what}"))
}

fn push_field(out: &mut Vec<u8>, field: &[u8]) -> Result<(), StorageError> {
    let length = u32::try_from(field.len())
        .map_err(|_| StorageError::Corrupt("signing-key field is too large".to_owned()))?;
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(field);
    Ok(())
}

fn take<'a>(rest: &mut &'a [u8], length: usize, what: &str) -> Result<&'a [u8], StorageError> {
    let (head, tail) = rest.split_at_checked(length).ok_or_else(|| corrupt(what))?;
    *rest = tail;
    Ok(head)
}

fn take_u64(rest: &mut &[u8], what: &str) -> Result<u64, StorageError> {
    let bytes = take(rest, 8, what)?;
    Ok(u64::from_le_bytes(
        bytes.try_into().map_err(|_| corrupt(what))?,
    ))
}

fn take_field<'a>(rest: &mut &'a [u8], what: &str) -> Result<&'a [u8], StorageError> {
    let bytes = take(rest, 4, what)?;
    let length = u32::from_le_bytes(bytes.try_into().map_err(|_| corrupt(what))?);
    take(
        rest,
        usize::try_from(length).map_err(|_| corrupt(what))?,
        what,
    )
}

/// Encode one key record: version, tier, a flags byte (`expired_ts` present,
/// corroborated, inferred retired), the numbers `valid_until_ts`,
/// `ts_added_ms`, `promote_by_ms`, `expired_ts` (zero when absent),
/// `first_seen_ms` and `last_active_ms`, the key digest, then the
/// length-prefixed origin, key id, key bytes (empty once evicted) and source.
///
/// The origin rides along so a read can reject a record that landed in the
/// wrong origin's collection, which a 128-bit collection id alone cannot rule
/// out.
///
/// # Errors
/// Returns [`StorageError::Corrupt`] if a field does not fit its length prefix.
pub fn encode_server_key_record(origin: &[u8], key: &ServerKey) -> Result<Vec<u8>, StorageError> {
    // An evicted key has no body to hash, but any key that still carries bytes
    // must agree with its digest binding or the record would fail to read back.
    if !key.key.is_empty() && key_digest(&key.key) != key.digest {
        return Err(corrupt("digest does not match the key"));
    }
    let flags = u8::from(key.expired_ts.is_some())
        | u8::from(key.corroborated) << 1
        | u8::from(key.inferred_retired) << 2;
    let mut out = vec![SERVER_KEY_VERSION, key.tier.tag(), flags];
    for number in [
        key.valid_until_ts,
        key.ts_added_ms,
        key.promote_by_ms,
        key.expired_ts.unwrap_or(0),
        key.first_seen_ms,
        key.last_active_ms,
    ] {
        out.extend_from_slice(&number.to_le_bytes());
    }
    out.extend_from_slice(&key.digest);
    for field in [origin, &key.key_id, &key.key, &key.source] {
        push_field(&mut out, field)?;
    }
    Ok(out)
}

/// Decode a key record into its origin and key.
///
/// # Errors
/// Returns [`StorageError::Corrupt`] for a truncated record, an unknown
/// version or tier, or trailing bytes.
pub fn decode_server_key_record(bytes: &[u8]) -> Result<(Vec<u8>, ServerKey), StorageError> {
    let mut rest = bytes;
    if take(&mut rest, 1, "version")? != [SERVER_KEY_VERSION] {
        return Err(StorageError::Corrupt(
            "unknown signing-key record version".to_owned(),
        ));
    }
    let tier = KeyTier::from_tag(take(&mut rest, 1, "tier")?[0]).ok_or_else(|| corrupt("tier"))?;
    let flags = take(&mut rest, 1, "flags")?[0];
    if flags & !0b111 != 0 {
        return Err(corrupt("flags"));
    }
    let has_expired = flags & 1 != 0;
    let valid_until_ts = take_u64(&mut rest, "valid_until_ts")?;
    let ts_added_ms = take_u64(&mut rest, "ts_added_ms")?;
    let promote_by_ms = take_u64(&mut rest, "promote_by_ms")?;
    let expired = take_u64(&mut rest, "expired_ts")?;
    if !has_expired && expired != 0 {
        return Err(corrupt("expired_ts without its flag"));
    }
    let first_seen_ms = take_u64(&mut rest, "first_seen_ms")?;
    let last_active_ms = take_u64(&mut rest, "last_active_ms")?;
    let digest: [u8; 32] = take(&mut rest, 32, "digest")?
        .try_into()
        .map_err(|_| corrupt("digest"))?;
    let origin = take_field(&mut rest, "origin")?.to_vec();
    let key_id = take_field(&mut rest, "key id")?.to_vec();
    let key = take_field(&mut rest, "key")?.to_vec();
    let source = take_field(&mut rest, "source")?.to_vec();
    if !rest.is_empty() {
        return Err(corrupt("trailing bytes"));
    }
    if !key.is_empty() && key_digest(&key) != digest {
        return Err(corrupt("digest does not match the key"));
    }
    Ok((
        origin,
        ServerKey {
            key_id,
            key,
            valid_until_ts,
            source,
            ts_added_ms,
            tier,
            expired_ts: has_expired.then_some(expired),
            promote_by_ms,
            digest,
            first_seen_ms,
            last_active_ms,
            corroborated: flags & 0b10 != 0,
            inferred_retired: flags & 0b100 != 0,
        },
    ))
}

/// Decode `bytes` and check it is the record of `origin`'s `key_id`.
fn decode_for(
    origin: &[u8],
    expected_key_id: Option<&[u8]>,
    bytes: &[u8],
) -> Result<ServerKey, StorageError> {
    let (stored_origin, key) = decode_server_key_record(bytes)?;
    if stored_origin != origin || expected_key_id.is_some_and(|id| id != key.key_id) {
        return Err(StorageError::Collision(
            "signing-key record does not belong to its slot".to_owned(),
        ));
    }
    Ok(key)
}

/// Decode `bytes` and check it is the record of `origin` at slot `id`.
fn decode_at(
    origin: &[u8],
    expected_key_id: Option<&[u8]>,
    id: &[u8; 16],
    bytes: &[u8],
) -> Result<ServerKey, StorageError> {
    let key = decode_for(origin, expected_key_id, bytes)?;
    if origin_key_record_id(&key.key_id) != *id {
        return Err(StorageError::Collision(
            "signing-key record does not belong to its slot".to_owned(),
        ));
    }
    Ok(key)
}

/// Read one key of `origin` from `store`.
///
/// # Errors
/// Returns an error if the pool cannot be read or the record is corrupt.
pub fn read_server_key(
    store: &PackfileStorage,
    origin: &[u8],
    key_id: &[u8],
) -> Result<Option<ServerKey>, StorageError> {
    let slot = origin_key_record_id(key_id);
    let found = store.get_many(&origin_keys_collection_id(origin), &[slot])?;
    found
        .into_iter()
        .next()
        .flatten()
        .map(|data| decode_at(origin, Some(key_id), &slot, &data.bytes))
        .transpose()
}

/// Read every key of `origin` from `store`, ordered by key id. Filter on
/// [`ServerKey::tier`] for one tier.
///
/// Reads the live pool, so a read-only worker holding a store with the
/// committed-journal overlay installed sees keys written since it opened.
///
/// # Errors
/// Returns an error if the pool cannot be scanned or a record is corrupt.
pub fn read_server_keys(
    store: &PackfileStorage,
    origin: &[u8],
) -> Result<Vec<ServerKey>, StorageError> {
    let mut keys = Vec::new();
    for item in store.scan_collection(&origin_keys_collection_id(origin))? {
        let (node_id, data) = item?;
        let key = decode_at(origin, None, &node_id, &data.bytes)?;
        keys.push(key);
    }
    keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    Ok(keys)
}

/// Read selected keys of `origin` by their indexed key ids.
///
/// This avoids scanning every shard when a caller only needs the keys named
/// by signatures in an input batch.
///
/// # Errors
/// Returns an error if the pool cannot be read or a selected record is corrupt.
pub fn read_server_keys_by_ids(
    store: &PackfileStorage,
    origin: &[u8],
    key_ids: &[Vec<u8>],
) -> Result<Vec<ServerKey>, StorageError> {
    if key_ids.is_empty() {
        return Ok(Vec::new());
    }
    let collection = origin_keys_collection_id(origin);
    let record_ids: Vec<_> = key_ids
        .iter()
        .map(|key_id| origin_key_record_id(key_id))
        .collect();
    let found = store.get_many(&collection, &record_ids)?;
    let mut keys = Vec::with_capacity(found.len());
    for ((key_id, slot), data) in key_ids.iter().zip(&record_ids).zip(found) {
        let Some(data) = data else {
            continue;
        };
        keys.push(decode_at(origin, Some(key_id), slot, &data.bytes)?);
    }
    keys.sort_by(|left, right| left.key_id.cmp(&right.key_id));
    Ok(keys)
}

/// Read the verbatim Notary payload stored for `origin`.
///
/// # Errors
/// Returns an error if the pool cannot be read or the record is corrupt.
pub fn read_notary_payload(
    store: &PackfileStorage,
    origin: &[u8],
) -> Result<Option<Vec<u8>>, StorageError> {
    let found = store.get_many(&server_keys_collection_id(), &[notary_record_id(origin)])?;
    let Some(data) = found.into_iter().next().flatten() else {
        return Ok(None);
    };
    let (stored_origin, payload) = decode_server_key(&data.bytes)?;
    if stored_origin != origin {
        return Err(StorageError::Collision(
            "notary record does not belong to its origin".to_owned(),
        ));
    }
    Ok(Some(payload.to_vec()))
}

/// Read the bounded history of complete signed payloads for one origin.
///
/// # Errors
/// Returns an error if the collection cannot be scanned or a stored payload is
/// truncated.
pub fn read_signed_payloads(
    store: &PackfileStorage,
    origin: &[u8],
) -> Result<Vec<Vec<u8>>, StorageError> {
    let mut payloads: Vec<_> = read_signed_payload_records(store, origin)?
        .into_iter()
        .map(|record| record.payload)
        .collect();
    payloads.sort();
    Ok(payloads)
}

/// Read retained signed responses with source, body, and retirement metadata.
/// Legacy payload rows are returned with unknown source semantics represented
/// as notary observations and no derived body metadata.
///
/// # Errors
/// Returns an error if the collection cannot be scanned or a record is corrupt.
pub fn read_signed_payload_records(
    store: &PackfileStorage,
    origin: &[u8],
) -> Result<Vec<SignedPayloadRecord>, StorageError> {
    let collection = derive_id(SIGNED_PAYLOADS_DOMAIN, origin);
    let mut payloads = Vec::new();
    for item in store.scan_collection(&collection)? {
        let (_, data) = item?;
        if data.bytes.len() < 8 {
            return Err(corrupt("signed key payload"));
        }
        payloads.push(decode_signed_payload_record(&data.bytes[8..])?);
    }
    payloads.sort_by(|left, right| left.payload.cmp(&right.payload));
    Ok(payloads)
}

fn decode_signed_payload_record(bytes: &[u8]) -> Result<SignedPayloadRecord, StorageError> {
    if !bytes.starts_with(SIGNED_PAYLOAD_METADATA_MAGIC) {
        return Ok(SignedPayloadRecord {
            payload: bytes.to_vec(),
            sighting: KeySighting::Notary,
            direct_seen_ms: None,
            valid_until_ts: 0,
            observations: Vec::new(),
        });
    }

    let mut cursor = PayloadMetadataCursor { bytes, offset: 4 };
    let sighting = match cursor.u8()? {
        0 => KeySighting::Notary,
        1 => KeySighting::Direct,
        _ => return Err(corrupt("signed key payload source")),
    };
    let direct_seen = cursor.u64()?;
    let valid_until_ts = cursor.u64()?;
    let observation_count = usize::from(cursor.u16()?);
    let mut observations = Vec::with_capacity(observation_count);
    for _ in 0..observation_count {
        let key_id_len = usize::from(cursor.u16()?);
        let key_id = cursor.take(key_id_len)?.to_vec();
        let digest: [u8; 32] = cursor
            .take(32)?
            .try_into()
            .map_err(|_| corrupt("signed key body digest"))?;
        let valid_until_ts = match cursor.u64()? {
            u64::MAX => None,
            value => Some(value),
        };
        let expired_ts = match cursor.u64()? {
            u64::MAX => None,
            value => Some(value),
        };
        observations.push(SignedPayloadObservation {
            key_id,
            body_digest: digest,
            valid_until_ts,
            expired_ts,
        });
    }
    Ok(SignedPayloadRecord {
        payload: bytes[cursor.offset..].to_vec(),
        sighting,
        direct_seen_ms: (direct_seen != u64::MAX).then_some(direct_seen),
        valid_until_ts,
        observations,
    })
}

struct PayloadMetadataCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> PayloadMetadataCursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], StorageError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| corrupt("signed key metadata"))?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| corrupt("signed key metadata"))?;
        self.offset = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8, StorageError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, StorageError> {
        Ok(u16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| corrupt("signed key metadata"))?,
        ))
    }

    fn u64(&mut self) -> Result<u64, StorageError> {
        Ok(u64::from_le_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| corrupt("signed key metadata"))?,
        ))
    }
}

/// Stage `key` as a record of `origin`, replacing any record of the same key
/// id. No merge rules apply; use [`update_server_keys`] for those.
///
/// # Errors
/// Returns an error if the record cannot be encoded or the transaction cannot
/// take another write.
pub fn put_server_key(
    tx: &DatabaseTransaction<'_>,
    origin: &[u8],
    key: &ServerKey,
) -> Result<(), StorageError> {
    let bytes = encode_server_key_record(origin, key)?;
    tx.put(
        SERVER_INFO_POOL,
        origin_keys_collection_id(origin),
        origin_key_record_id(&key.key_id),
        &NodeData::new(Bytes::from(bytes)),
    )?;
    Ok(())
}

/// One imported signing-key binding and its verified event-time range.
pub type VerifiedObservationUpdate<'a> = (&'a [u8], &'a [u8], Option<(u64, u64)>);

/// Replace only the event-observation metadata after migration signature checks.
/// The key binding, expiry claim, source, tier, and import timestamp are kept.
/// `None` clears unverified exporter candidate timestamps.
///
/// # Errors
/// Returns an error if the existing key record cannot be read, rewritten, or
/// committed. Returns `Ok(false)` when the binding is not present.
pub fn set_verified_observation(
    db: &Database,
    origin: &[u8],
    key_id: &[u8],
    observation: Option<(u64, u64)>,
) -> Result<bool, StorageError> {
    let updates = [(origin, key_id, observation)];
    Ok(set_verified_observations(db, &updates)?.is_empty())
}

/// Apply verified migration observations in bounded transactions. Each row is
/// read from the stored key, changes only the observation fields, and is
/// written through [`put_server_key`]. Missing bindings are returned by input
/// index; transient read-committed reload failures are retried.
///
/// # Errors
/// Returns an error if a key cannot be read, encoded, rewritten, or committed
/// after retrying transient read-committed reload failures.
pub fn set_verified_observations(
    db: &Database,
    updates: &[VerifiedObservationUpdate<'_>],
) -> Result<Vec<usize>, StorageError> {
    let mut missing = Vec::new();
    for (batch_index, batch) in updates.chunks(OBSERVATION_BATCH_SIZE).enumerate() {
        let first_index = batch_index.saturating_mul(OBSERVATION_BATCH_SIZE);
        let mut attempt = 0;
        loop {
            let result: Result<Vec<usize>, StorageError> = (|| {
                let tx = db.begin_transaction();
                let mut batch_missing = Vec::new();
                let mut changed = 0_usize;
                for (offset, (origin, key_id, observation)) in batch.iter().enumerate() {
                    let collection = origin_keys_collection_id(origin);
                    let id = origin_key_record_id(key_id);
                    let (records, versions, staged) = tx.get_with_record_versions_and_staged(
                        SERVER_INFO_POOL,
                        &collection,
                        &[id],
                    )?;
                    let Some(data) = records.into_iter().next().flatten() else {
                        batch_missing.push(first_index.saturating_add(offset));
                        continue;
                    };
                    let mut key = decode_at(origin, Some(key_id), &id, &data.bytes)?;
                    // Only a value staged earlier in this same transaction has
                    // no published version to fence; a live token-0 record does.
                    if !staged.first().copied().unwrap_or(false) {
                        tx.expect_record_version(
                            SERVER_INFO_POOL,
                            collection,
                            id,
                            versions.first().copied().unwrap_or(0),
                        )?;
                    }
                    if let Some((first_seen_ms, last_active_ms)) = observation {
                        key.first_seen_ms = *first_seen_ms;
                        key.last_active_ms = *last_active_ms;
                        key.corroborated = true;
                    } else {
                        key.first_seen_ms = 0;
                        key.last_active_ms = 0;
                        key.corroborated = false;
                        key.inferred_retired = false;
                    }
                    put_server_key(&tx, origin, &key)?;
                    changed = changed.saturating_add(1);
                }
                if changed != 0 {
                    tx.commit()?;
                }
                Ok(batch_missing)
            })();
            match result {
                Ok(batch_missing) => {
                    missing.extend(batch_missing);
                    break;
                }
                Err(error)
                    if (error.is_stale_read() || error.is_would_block())
                        && attempt < OBSERVATION_RETRIES =>
                {
                    let delay = 5_u64
                        .checked_shl(u32::try_from(attempt).unwrap_or(u32::MAX))
                        .unwrap_or(250)
                        .min(250);
                    std::thread::sleep(std::time::Duration::from_millis(delay));
                    attempt = attempt.saturating_add(1);
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(missing)
}

/// Stage `payload` as `origin`'s Notary record, replacing any earlier one. The
/// bytes are stored exactly as given.
///
/// # Errors
/// Returns an error if the record cannot be encoded or the transaction cannot
/// take another write.
pub fn put_notary_payload(
    tx: &DatabaseTransaction<'_>,
    origin: &[u8],
    payload: &[u8],
) -> Result<(), StorageError> {
    let bytes = encode_server_key(origin, payload)?;
    tx.put(
        SERVER_INFO_POOL,
        server_keys_collection_id(),
        notary_record_id(origin),
        &NodeData::new(Bytes::from(bytes)),
    )?;
    Ok(())
}

/// Whether a direct fetch may still displace the provisional binding `stored`:
/// its own promotion window is open, and it has neither expired nor retired.
fn overridable(stored: &ServerKey, now_ms: u64) -> bool {
    stored.tier == KeyTier::Provisional
        && now_ms <= stored.promote_by_ms
        && stored.valid_until_ts >= now_ms
        && stored
            .retirement_ts()
            .is_none_or(|retired| retired > now_ms)
}

/// Apply the MSC4499 binding rules to one observed key, returning the binding
/// that stands and anything notable that happened.
///
/// * A key id seen for the first time is bound: the first one seen wins. A
///   direct fetch binds it permanent, a notary provisionally with its own
///   promotion deadline.
/// * The same key body (compared by digest, so an evicted key matches too)
///   refreshes only the validity time and `ts_added_ms`; the original source
///   stays. The validity time is replaced exactly, as Synapse's upsert does,
///   not only moved forward. A direct fetch of a provisional key also makes it
///   permanent, moving it to the direct digest bucket. An evicted key whose
///   body returns gets its bytes back.
/// * Seeing a key active records the observation: it is corroborated, its
///   last-active time moves, and an inferred retirement is undone.
/// * `expired_ts` keeps the greatest value observed for this body. A different
///   later value is reported, but still contributes to retirement and eviction
///   ranking.
/// * A different body replaces the stored one only when a direct fetch meets
///   an [`overridable`] provisional binding; the new binding is permanent and
///   takes the new source. Any other different body is a collision.
fn bind(
    stored: Option<&ServerKey>,
    observed: &ObservedKey,
    update: &KeyUpdate<'_>,
) -> (ServerKey, Option<KeyIssueKind>) {
    let direct = update.sighting == KeySighting::Direct;
    let active = observed.expired_ts.is_none();
    let digest = key_digest(&observed.key);
    let fresh = |tier| ServerKey {
        key_id: observed.key_id.clone(),
        key: observed.key.clone(),
        valid_until_ts: observed.valid_until_ts,
        source: update.source.to_vec(),
        ts_added_ms: update.now_ms,
        tier,
        digest,
        first_seen_ms: update.now_ms,
        last_active_ms: if active { update.now_ms } else { 0 },
        corroborated: active,
        inferred_retired: false,
        expired_ts: observed.expired_ts,
        promote_by_ms: match tier {
            KeyTier::Provisional => update.now_ms.saturating_add(update.promotion_window_ms),
            KeyTier::Permanent => 0,
        },
    };
    match stored {
        None => (
            fresh(if direct {
                KeyTier::Permanent
            } else {
                KeyTier::Provisional
            }),
            None,
        ),
        Some(stored) if stored.digest == digest => {
            let mut key = stored.clone();
            key.key.clone_from(&observed.key);
            key.valid_until_ts = observed.valid_until_ts;
            key.ts_added_ms = update.now_ms;
            if active {
                key.corroborated = true;
                key.last_active_ms = update.now_ms;
                key.inferred_retired = false;
            }
            let mut issue = None;
            match (stored.expired_ts, observed.expired_ts) {
                (None, Some(expired)) => key.expired_ts = Some(expired),
                (Some(previous), Some(observed)) if previous != observed => {
                    key.expired_ts = Some(previous.max(observed));
                    issue = Some(KeyIssueKind::ExpiredTsConflict);
                }
                _ => {}
            }
            if direct {
                key.tier = KeyTier::Permanent;
                key.promote_by_ms = 0;
            }
            (key, issue)
        }
        Some(stored) if direct && overridable(stored, update.now_ms) => {
            (fresh(KeyTier::Permanent), Some(KeyIssueKind::Displaced))
        }
        Some(stored) => (stored.clone(), Some(KeyIssueKind::Collision)),
    }
}

/// Reject input that could not be stored faithfully, before anything is read
/// or staged: an empty origin, key id or key body, a key id past the 255-byte
/// digest-binding limit, more keys than a response may carry, or two distinct
/// key ids that derive the same record id.
fn validate(update: &KeyUpdate<'_>) -> Result<(), StorageError> {
    let invalid = |what: &str| StorageError::Corrupt(format!("invalid server key update: {what}"));
    if update.origin.is_empty() {
        return Err(invalid("empty origin"));
    }
    let retired = update
        .observed
        .iter()
        .filter(|observed| observed.expired_ts.is_some())
        .count();
    if retired > update.limits.retired_per_response
        || update.observed.len().saturating_sub(retired) > update.limits.active_per_response
    {
        return Err(invalid("too many keys in one response"));
    }
    let mut seen: BTreeMap<[u8; 16], &[u8]> = BTreeMap::new();
    for observed in update.observed {
        if observed.key_id.is_empty() {
            return Err(invalid("empty key id"));
        }
        if observed.key_id.len() > MAX_KEY_ID_BYTES {
            return Err(invalid("key id is too long"));
        }
        if observed.key.is_empty() {
            return Err(invalid("empty key bytes"));
        }
        let id = origin_key_record_id(&observed.key_id);
        if *seen.entry(id).or_insert(&observed.key_id) != observed.key_id.as_slice() {
            return Err(invalid("key ids share a record id"));
        }
    }
    Ok(())
}

/// Longest key id a digest binding may carry.
pub const MAX_KEY_ID_BYTES: usize = 255;

/// Retire every stored key a direct snapshot left out, then evict retired keys
/// below the retention floor.
///
/// A key whose bound body any event pins is neither counted nor evicted.
///
/// The order is retirement timestamp descending, then `algorithm:key_id`
/// ascending, then body digest ascending. Corroboration does not affect the
/// order; it only labels a corroborated eviction. Evicting clears the key bytes
/// and keeps the digest binding. Returns the issues for the keys evicted now.
fn retire_and_evict(
    current: &mut BTreeMap<[u8; 16], ServerKey>,
    seen: &BTreeSet<[u8; 16]>,
    update: &KeyUpdate<'_>,
    pinned: &BTreeSet<(Vec<u8>, [u8; 32])>,
) -> Vec<KeyIssue> {
    if update.snapshot && update.sighting == KeySighting::Direct {
        for (id, key) in current.iter_mut() {
            if !seen.contains(id) && key.retirement_ts().is_none() {
                key.inferred_retired = true;
            }
        }
    }
    let mut retained: Vec<&ServerKey> = current
        .values()
        .filter(|key| {
            key.retirement_ts().is_some()
                && !key.is_evicted()
                && !pinned.contains(&(key.key_id.clone(), key.digest))
        })
        .collect();
    retained.sort_by(|a, b| {
        b.retirement_ts()
            .cmp(&a.retirement_ts())
            .then(a.key_id.cmp(&b.key_id))
            .then(a.digest.cmp(&b.digest))
    });
    let evicted: Vec<(Vec<u8>, bool)> = retained
        .into_iter()
        .skip(update.limits.retired_retained)
        .map(|key| (key.key_id.clone(), key.corroborated))
        .collect();
    let mut issues = Vec::new();
    for (key_id, corroborated) in evicted {
        if let Some(key) = current.get_mut(&origin_key_record_id(&key_id)) {
            key.key.clear();
        }
        issues.push(KeyIssue {
            key_id,
            kind: if corroborated {
                KeyIssueKind::EvictedCorroborated
            } else {
                KeyIssueKind::Evicted
            },
        });
    }
    issues
}

/// The record ids of every key stored for `origin`, from a scan.
fn stored_ids(db: &Database, collection: &[u8; 16]) -> Result<Vec<[u8; 16]>, StorageError> {
    let mut ids = Vec::new();
    for item in db.server_info().scan_collection(collection)? {
        ids.push(item?.0);
    }
    Ok(ids)
}

/// Merge `update` into its origin's records in one transaction and return the
/// authoritative key for each distinct key id it carried, in first-seen order,
/// with the issues the caller should log.
///
/// Reads the stored records of the carried key ids and applies the binding
/// rules in order (a key id repeated in `observed` sees the earlier result).
/// An `expired_ts` is stored as signed, including values ahead of `now_ms`. A
/// key id new to its digest bucket is refused once the bucket is at
/// [`KeyLimits::digest_cap`]. A snapshot, or any
/// update that meets a new key id, also reads the origin's remaining records:
/// that is what retires keys a direct snapshot omits, counts the digest
/// buckets, and enforces the retired-key ceiling by evicting key bytes while
/// keeping the digest binding. That read pins the origin's whole collection
/// version, and every other read is version-checked per record, so an
/// overlapping writer, including one that inserts a record the scan missed,
/// fails the commit and the whole read-resolve-write is re-run on fresh data.
///
/// When a body collision, a conflicting `expired_ts` or a refused key was
/// rejected, the Notary payload is not stored, so what is served stays
/// consistent with what is bound.
///
/// # Errors
/// Returns an error if the update fails validation, if a stored record is
/// corrupt, if the pool cannot be read or written, or if retries are exhausted
/// because of a stale read or a full journal segment.
pub fn update_server_keys(db: &Database, update: &KeyUpdate<'_>) -> Result<KeyMerge, StorageError> {
    update_server_keys_with_signed_payload(db, update, update.notary)
}

/// Merge key metadata and retain the complete source payload atomically.
///
/// # Errors
/// Same as [`update_server_keys`]; the signed payload is stored only when the
/// merge commits.
pub fn update_server_keys_with_signed_payload(
    db: &Database,
    update: &KeyUpdate<'_>,
    signed_payload: Option<&[u8]>,
) -> Result<KeyMerge, StorageError> {
    validate(update)?;
    if update.observed.is_empty()
        && update.notary.is_none()
        && signed_payload.is_none()
        && !update.snapshot
    {
        return Ok(KeyMerge {
            keys: Vec::new(),
            issues: Vec::new(),
        });
    }
    let collection = origin_keys_collection_id(update.origin);
    let collection_lock = update_lock(&collection);
    let _update_guard = collection_lock.lock();
    retry_transient_update(|| try_update(db, update, collection, signed_payload))
}

fn retry_transient_update<T>(
    mut update: impl FnMut() -> Result<T, StorageError>,
) -> Result<T, StorageError> {
    let mut attempt = 1;
    loop {
        match update() {
            Err(error)
                if (error.is_stale_read() || error.is_would_block())
                    && attempt < UPDATE_ATTEMPTS =>
            {
                attempt = attempt.saturating_add(1);
                // Per-thread jitter: identical backoffs keep contending
                // writers in lockstep, so one can lose every attempt on a
                // slow (emulated) CPU.
                let mut hasher = std::hash::DefaultHasher::new();
                std::hash::Hash::hash(&(std::thread::current().id(), attempt), &mut hasher);
                let cap = u64::try_from(attempt.min(16)).unwrap_or(16);
                let base = cap.saturating_mul(50);
                let jitter = std::hash::Hasher::finish(&hasher)
                    .checked_rem(base.saturating_add(1))
                    .unwrap_or(0);
                let backoff = std::time::Duration::from_micros(base.saturating_add(jitter));
                std::thread::sleep(backoff);
            }
            result => return result,
        }
    }
}

/// Read `ids` through `tx`, version-checking each, into `current`.
fn load(
    tx: &DatabaseTransaction<'_>,
    collection: [u8; 16],
    origin: &[u8],
    ids: &[[u8; 16]],
    current: &mut BTreeMap<[u8; 16], ServerKey>,
) -> Result<(), StorageError> {
    let (records, versions) = tx.get_with_record_versions(SERVER_INFO_POOL, &collection, ids)?;
    for ((id, record), version) in ids.iter().zip(&records).zip(&versions) {
        tx.expect_record_version(SERVER_INFO_POOL, collection, *id, *version)?;
        if let Some(data) = record {
            let key = decode_at(origin, None, id, &data.bytes)?;
            current.insert(*id, key);
        }
    }
    Ok(())
}

fn stage_signed_payload(
    tx: &DatabaseTransaction<'_>,
    db: &Database,
    update: &KeyUpdate<'_>,
    payload: &[u8],
) -> Result<Option<KeyIssue>, StorageError> {
    let origin = update.origin;
    let now_ms = update.now_ms;
    let collection = derive_id(SIGNED_PAYLOADS_DOMAIN, origin);
    let (_, version) = tx.get_with_collection_version(SERVER_INFO_POOL, &collection, &[])?;
    let node = derive_id(SIGNED_PAYLOAD_NODE_DOMAIN, &key_digest(payload));
    let mut rows = read_signed_payload_rows(db, collection, node, payload)?;

    let newest_direct_seen_ms = rows
        .iter()
        .filter_map(|(_, _, record)| record.direct_seen_ms)
        .max();
    let direct_seen_ms = (update.sighting == KeySighting::Direct)
        .then(|| newest_direct_seen_ms.map_or(now_ms, |seen| now_ms.max(seen.saturating_add(1))));
    let incoming = signed_payload_record(payload, update.sighting, direct_seen_ms, update.observed);
    if let Some((timestamp, _, existing)) = rows.iter_mut().find(|(_, id, _)| *id == node) {
        merge_signed_payload_record(existing, &incoming);
        *timestamp = now_ms;
    } else {
        rows.push((now_ms, node, incoming.clone()));
    }

    let mut keep = select_signed_payloads_to_keep(&rows);
    // Payloads held for pinned bodies are exempt from the limit. The caller
    // holds the origin's update lock, as every pin change does.
    let max = update.limits.signed_payloads;
    let exempt = if keep.len() > max {
        payloads_held_for_pins(&rows, &keep, &pinned_identities(db, origin)?)
    } else {
        0
    };
    let limit = max.saturating_add(exempt);
    if keep.len() > limit {
        let mut legacy: Vec<_> = rows
            .iter()
            .filter(|(_, id, record)| {
                keep.contains(id)
                    && record.observations.is_empty()
                    && record.direct_seen_ms.is_none()
            })
            .map(|(timestamp, id, _)| (*timestamp, *id))
            .collect();
        legacy.sort_unstable();
        for (_, id) in legacy {
            if keep.len() <= limit {
                break;
            }
            keep.remove(&id);
        }
    }
    // Observed evidence cannot be pruned, and releasing pins can leave more of
    // it than the limit allows. Decline the new payload instead of failing the
    // key update, and leave the history untouched: rows that only this payload
    // would have superseded must stay. Keep a pending copy in this transaction
    // so a later pin can still prove a body only this payload presented.
    if keep.len() > limit {
        // The stored row merges this payload's observations with any already
        // held for the same digest, so the pending copy keeps all of them.
        let pending_record = rows
            .iter()
            .find(|(_, id, _)| *id == node)
            .map_or_else(|| incoming.clone(), |(_, _, record)| record.clone());
        let stored = pending::stage_declined_payload(
            db,
            tx,
            origin,
            update.now_ms,
            &pending_record,
            &update.limits,
        )?;
        return Ok(Some(KeyIssue {
            key_id: Vec::new(),
            kind: if stored {
                KeyIssueKind::PayloadDeclined
            } else {
                KeyIssueKind::PayloadNotStored
            },
        }));
    }

    tx.expect_collection_version(SERVER_INFO_POOL, collection, version)?;
    for (timestamp, id, record) in rows {
        if keep.contains(&id) {
            if id == node {
                put_signed_payload_row(tx, collection, id, timestamp, &record)?;
            }
        } else {
            tx.remove(SERVER_INFO_POOL, collection, id)?;
        }
    }
    Ok(None)
}

/// The history record of `payload`, which presented the keys in `observed`.
fn signed_payload_record(
    payload: &[u8],
    sighting: KeySighting,
    direct_seen_ms: Option<u64>,
    observed: &[ObservedKey],
) -> SignedPayloadRecord {
    SignedPayloadRecord {
        payload: payload.to_vec(),
        sighting,
        direct_seen_ms,
        valid_until_ts: observed
            .iter()
            .map(|observed| observed.valid_until_ts)
            .max()
            .unwrap_or_default(),
        observations: observed
            .iter()
            .map(|observed| SignedPayloadObservation {
                key_id: observed.key_id.clone(),
                body_digest: key_digest(&observed.key),
                valid_until_ts: observed
                    .expired_ts
                    .is_none()
                    .then_some(observed.valid_until_ts),
                expired_ts: observed.expired_ts,
            })
            .collect(),
    }
}

fn put_signed_payload_row(
    tx: &DatabaseTransaction<'_>,
    collection: [u8; 16],
    node: [u8; 16],
    timestamp: u64,
    record: &SignedPayloadRecord,
) -> Result<(), StorageError> {
    let mut bytes = Vec::with_capacity(record.payload.len().saturating_add(128));
    bytes.extend_from_slice(&timestamp.to_le_bytes());
    bytes.extend_from_slice(&encode_signed_payload_record(record)?);
    tx.put(
        SERVER_INFO_POOL,
        collection,
        node,
        &NodeData::new(Bytes::from(bytes)),
    )?;
    Ok(())
}

/// Read every retained payload for `collection`, rejecting a digest collision
/// with the incoming payload.
fn read_signed_payload_rows(
    db: &Database,
    collection: [u8; 16],
    node: [u8; 16],
    payload: &[u8],
) -> Result<Vec<(u64, [u8; 16], SignedPayloadRecord)>, StorageError> {
    let mut rows = Vec::new();
    for item in db.server_info().scan_collection(&collection)? {
        let (id, data) = item?;
        if data.bytes.len() < 8 {
            return Err(corrupt("signed key payload"));
        }
        let (timestamp, body) = data.bytes.split_at(8);
        let timestamp = u64::from_le_bytes(
            timestamp
                .try_into()
                .map_err(|_| corrupt("signed key payload timestamp"))?,
        );
        let record = decode_signed_payload_record(body)?;
        if id == node && record.payload != payload {
            return Err(StorageError::Collision(
                "signed key payload digest collision".to_owned(),
            ));
        }
        rows.push((timestamp, id, record));
    }
    Ok(rows)
}

/// The `(key id, body digest)` of every body of `origin` that an event pins.
fn pinned_identities(
    db: &Database,
    origin: &[u8],
) -> Result<BTreeSet<PayloadBodyIdentity>, StorageError> {
    Ok(read_pinned_keys(db.server_info(), origin)?
        .into_iter()
        .map(|key| (key.key_id, key_digest(&key.body)))
        .collect())
}

/// The size of one set of kept payloads that holds every pinned body any of
/// them holds. Payloads are sorted once, by how many pinned bodies each holds,
/// then taken in that order if they add a body not yet covered. The set may not
/// be the smallest, so the count can exceed the minimum but never fall below it.
fn payloads_held_for_pins(
    rows: &[(u64, [u8; 16], SignedPayloadRecord)],
    keep: &BTreeSet<[u8; 16]>,
    pinned: &BTreeSet<PayloadBodyIdentity>,
) -> usize {
    let mut holders: Vec<BTreeSet<PayloadBodyIdentity>> = rows
        .iter()
        .filter(|(_, id, _)| keep.contains(id))
        .map(|(_, _, record)| {
            record
                .observations
                .iter()
                .map(|observation| (observation.key_id.clone(), observation.body_digest))
                .filter(|identity| pinned.contains(identity))
                .collect::<BTreeSet<_>>()
        })
        .filter(|held| !held.is_empty())
        .collect();
    holders.sort_by_key(|held| std::cmp::Reverse(held.len()));
    let mut covered = BTreeSet::new();
    let mut count = 0_usize;
    for held in holders {
        if !held.is_subset(&covered) {
            covered.extend(held);
            count = count.saturating_add(1);
        }
    }
    count
}

/// Which payloads to keep. Every `(key id, body)` that any row records an
/// observation of stays held by at least one kept row; pins rely on this.
fn select_signed_payloads_to_keep(
    rows: &[(u64, [u8; 16], SignedPayloadRecord)],
) -> BTreeSet<[u8; 16]> {
    let mut keep = BTreeSet::new();
    if let Some(maximum) = rows
        .iter()
        .map(|(_, _, record)| record.valid_until_ts)
        .max()
    {
        keep.extend(
            rows.iter()
                .filter_map(|(_, id, record)| (record.valid_until_ts == maximum).then_some(*id)),
        );
    }
    keep.extend(rows.iter().filter_map(|(_, id, record)| {
        (record.observations.is_empty() && record.direct_seen_ms.is_none()).then_some(*id)
    }));
    let mut active_best = PayloadRankMap::new();
    let mut retired_best = PayloadRankMap::new();
    let mut direct_body_best = PayloadRankMap::new();
    let mut newest_direct: Option<PayloadRank> = None;
    for (_, id, record) in rows {
        if record.sighting == KeySighting::Direct {
            let seen = record.direct_seen_ms.unwrap_or_default();
            if let Some((best_seen, ids)) = &mut newest_direct {
                if seen > *best_seen {
                    *best_seen = seen;
                    ids.clear();
                    ids.insert(*id);
                } else if seen == *best_seen {
                    ids.insert(*id);
                }
            } else {
                newest_direct = Some((seen, BTreeSet::from([*id])));
            }
        }
        for observation in &record.observations {
            let identity = (observation.key_id.clone(), observation.body_digest);
            if let Some(valid_until_ts) = observation.valid_until_ts {
                keep_all_max_rank(&mut active_best, identity.clone(), valid_until_ts, *id);
                if record.sighting == KeySighting::Direct {
                    keep_all_max_rank(
                        &mut direct_body_best,
                        identity.clone(),
                        record.direct_seen_ms.unwrap_or_default(),
                        *id,
                    );
                }
            }
            if let Some(expired_ts) = observation.expired_ts {
                keep_all_max_rank(&mut retired_best, identity, expired_ts, *id);
            }
        }
    }
    keep.extend(
        active_best
            .values()
            .flat_map(|(_, ids)| ids.iter().copied()),
    );
    keep.extend(
        retired_best
            .values()
            .flat_map(|(_, ids)| ids.iter().copied()),
    );
    keep.extend(
        direct_body_best
            .values()
            .flat_map(|(_, ids)| ids.iter().copied()),
    );
    if let Some((_, ids)) = newest_direct {
        keep.extend(ids);
    }
    keep
}

fn merge_signed_payload_record(existing: &mut SignedPayloadRecord, incoming: &SignedPayloadRecord) {
    if incoming.sighting == KeySighting::Direct {
        existing.sighting = KeySighting::Direct;
        existing.direct_seen_ms = Some(
            existing
                .direct_seen_ms
                .unwrap_or_default()
                .max(incoming.direct_seen_ms.unwrap_or_default()),
        );
    }
    existing.valid_until_ts = existing.valid_until_ts.max(incoming.valid_until_ts);
    for observation in &incoming.observations {
        if let Some(old) = existing.observations.iter_mut().find(|old| {
            old.key_id == observation.key_id
                && old.body_digest == observation.body_digest
                && old.expired_ts.is_some() == observation.expired_ts.is_some()
        }) {
            old.valid_until_ts = max_option(old.valid_until_ts, observation.valid_until_ts);
            old.expired_ts = max_option(old.expired_ts, observation.expired_ts);
        } else {
            existing.observations.push(observation.clone());
        }
    }
}

fn keep_all_max_rank(
    map: &mut PayloadRankMap,
    identity: PayloadBodyIdentity,
    rank: u64,
    node: [u8; 16],
) {
    match map.get_mut(&identity) {
        Some((best, nodes)) if rank > *best => {
            *best = rank;
            nodes.clear();
            nodes.insert(node);
        }
        Some((best, nodes)) if rank == *best => {
            nodes.insert(node);
        }
        Some(_) => {}
        None => {
            map.insert(identity, (rank, BTreeSet::from([node])));
        }
    }
}

fn max_option(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

fn encode_signed_payload_record(record: &SignedPayloadRecord) -> Result<Vec<u8>, StorageError> {
    let count = u16::try_from(record.observations.len())
        .map_err(|_| StorageError::Internal("too many signed-key observations".to_owned()))?;
    let mut out = Vec::with_capacity(record.payload.len().saturating_add(16));
    out.extend_from_slice(SIGNED_PAYLOAD_METADATA_MAGIC);
    out.push(u8::from(record.sighting == KeySighting::Direct));
    out.extend_from_slice(&record.direct_seen_ms.unwrap_or(u64::MAX).to_le_bytes());
    out.extend_from_slice(&record.valid_until_ts.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    for observation in &record.observations {
        let key_id_len = u16::try_from(observation.key_id.len())
            .map_err(|_| StorageError::Internal("signing key id too long".to_owned()))?;
        out.extend_from_slice(&key_id_len.to_le_bytes());
        out.extend_from_slice(&observation.key_id);
        out.extend_from_slice(&observation.body_digest);
        out.extend_from_slice(&observation.valid_until_ts.unwrap_or(u64::MAX).to_le_bytes());
        out.extend_from_slice(&observation.expired_ts.unwrap_or(u64::MAX).to_le_bytes());
    }
    out.extend_from_slice(&record.payload);
    Ok(out)
}

fn try_update(
    db: &Database,
    update: &KeyUpdate<'_>,
    collection: [u8; 16],
    signed_payload: Option<&[u8]>,
) -> Result<KeyMerge, StorageError> {
    let mut ids = Vec::new();
    for observed in update.observed {
        let id = origin_key_record_id(&observed.key_id);
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let seen: BTreeSet<[u8; 16]> = ids.iter().copied().collect();
    let tx = db.begin_transaction();
    // Sampled before any data is read, so it can only be older than what the
    // scan below sees: a write that lands later makes the commit stale, and a
    // write the scan already saw only costs a retry.
    let (_, version) = tx.get_with_collection_version(SERVER_INFO_POOL, &collection, &[])?;
    let mut current: BTreeMap<[u8; 16], ServerKey> = BTreeMap::new();
    load(&tx, collection, update.origin, &ids, &mut current)?;
    // An evicted key whose body returns competes for a retention slot again,
    // which only a full read can rank.
    if update.snapshot
        || update
            .observed
            .iter()
            .any(|observed| observed.expired_ts.is_some())
        || ids.iter().any(|id| !current.contains_key(id))
        || current.values().any(ServerKey::is_evicted)
        // A direct fetch can promote a provisional binding into the direct
        // bucket, whose cap needs the origin's other keys to count.
        || (update.sighting == KeySighting::Direct
            && current
                .values()
                .any(|key| key.tier == KeyTier::Provisional))
    {
        let rest: Vec<[u8; 16]> = stored_ids(db, &collection)?
            .into_iter()
            .filter(|id| !seen.contains(id))
            .collect();
        load(&tx, collection, update.origin, &rest, &mut current)?;
        // The scan is not versioned record by record, so pin the whole
        // collection: any insert it could have missed fails the commit.
        tx.expect_collection_version(SERVER_INFO_POOL, collection, version)?;
    }
    let stored = current.clone();
    let bucket = |tier: KeyTier, records: &BTreeMap<[u8; 16], ServerKey>| {
        records.values().filter(|key| key.tier == tier).count()
    };
    let mut order = Vec::with_capacity(ids.len());
    let mut issues = Vec::new();
    let mut rejected = false;
    for observed in update.observed {
        let issue = |kind| KeyIssue {
            key_id: observed.key_id.clone(),
            kind,
        };
        // The stored observation reserves `u64::MAX` for an absent
        // `valid_until_ts` or `expired_ts`; accept a real value only when it
        // round-trips unambiguously.
        if observed.valid_until_ts == u64::MAX || observed.expired_ts == Some(u64::MAX) {
            issues.push(issue(KeyIssueKind::MalformedTimestamp));
            rejected = true;
            continue;
        }
        let id = origin_key_record_id(&observed.key_id);
        if !current.contains_key(&id) {
            let tier = match update.sighting {
                KeySighting::Direct => KeyTier::Permanent,
                KeySighting::Notary => KeyTier::Provisional,
            };
            if bucket(tier, &current) >= update.limits.digest_cap {
                issues.push(issue(KeyIssueKind::DigestCapReached));
                rejected = true;
                continue;
            }
        }
        let previous_tier = current.get(&id).map(|key| key.tier);
        let (bound, kind) = bind(current.get(&id), observed, update);
        // A promotion moves the binding from the notary bucket to the direct
        // one, so it must fit the direct bucket's cap just like a new key.
        if previous_tier == Some(KeyTier::Provisional)
            && bound.tier == KeyTier::Permanent
            && bucket(KeyTier::Permanent, &current) >= update.limits.digest_cap
        {
            issues.push(issue(KeyIssueKind::DigestCapReached));
            rejected = true;
            continue;
        }
        if let Some(kind) = kind {
            rejected |= kind != KeyIssueKind::Displaced;
            issues.push(issue(kind));
        }
        current.insert(id, bound);
        if !order.contains(&id) {
            order.push(id);
        }
    }
    // The caller holds the origin's update lock, as every pin change does.
    let pinned = pinned_identities(db, update.origin)?;
    issues.extend(retire_and_evict(&mut current, &seen, update, &pinned));
    for (id, key) in &current {
        if stored.get(id) != Some(key) {
            put_server_key(&tx, update.origin, key)?;
        }
    }
    if let Some(payload) = update.notary.filter(|_| !rejected) {
        put_notary_payload(&tx, update.origin, payload)?;
    }
    if let Some(payload) = signed_payload {
        issues.extend(stage_signed_payload(&tx, db, update, payload)?);
    }
    tx.commit()?;
    Ok(KeyMerge {
        keys: order.iter().map(|id| current[id].clone()).collect(),
        issues,
    })
}

#[cfg(test)]
#[path = "test_server_keys.rs"]
mod tests;
