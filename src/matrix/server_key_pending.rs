//! Pending signed-response evidence.
//!
//! A signed key response can be declined by the retained-payload history when
//! the history is full. The key records are still merged, so an event that
//! later needs one of the presented bodies would have no origin-signed payload
//! to prove it. This module keeps such a response until either a pin moves it
//! into the history or it expires, so recovery does not depend on the origin
//! still serving it.
//!
//! Records are ordinary `ServerInfo` records, not an ephemeral pool:
//!
//! * per origin, one collection holding one record per payload digest;
//! * a marker collection with one record per origin that has pending data,
//!   carrying its count, byte size and earliest receive time;
//! * one totals record for the whole database.
//!
//! A pending copy is written in the same transaction as the key update that
//! declined it, so a crash cannot keep the key changes without the evidence.
//! A pin deletes the copy in the transaction that moves it into the history.
//! Expired copies are removed first, in that same transaction; if the limits
//! are still full the new copy is refused, and unexpired copies are kept.
//! Expired records are also pruned [by `prune_expired_pending`].

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;

use super::{
    corrupt, decode_signed_payload_record, derive_id, encode_signed_payload_record, key_digest,
    origin_keys_collection_id, push_field, retry_transient_update, take_field, update_lock,
    Database, DatabaseTransaction, KeyLimits, NodeData, PackfileStorage, SignedPayloadRecord,
    StorageEngine, StorageError, SERVER_INFO_POOL,
};

const PENDING_PAYLOADS_DOMAIN: &[u8] = b"server-key-pending-payloads-v1";
const PENDING_PAYLOAD_NODE_DOMAIN: &[u8] = b"server-key-pending-payload-v1";
const PENDING_ORIGINS_DOMAIN: &[u8] = b"server-key-pending-origins-v1";
const PENDING_ORIGIN_NODE_DOMAIN: &[u8] = b"server-key-pending-origin-v1";
const PENDING_TOTALS_DOMAIN: &[u8] = b"server-key-pending-totals-v1";
const PENDING_TOTAL_NODE_DOMAIN: &[u8] = b"server-key-pending-total-v1";
const ORIGIN_MAGIC: &[u8; 4] = b"KPO1";
const TOTAL_MAGIC: &[u8; 4] = b"KPT1";

/// One origin's pending-evidence summary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingOrigin {
    /// The origin whose responses are pending.
    pub origin: Vec<u8>,
    /// Number of pending responses.
    pub count: u64,
    /// Total stored bytes of those responses.
    pub bytes: u64,
    /// When the oldest pending response was received.
    pub earliest_ms: u64,
}

/// One pending signed response and when it was received.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingPayload {
    /// The origin whose response this is.
    pub origin: Vec<u8>,
    /// Receipt time supplied by the caller, not the time it was stored.
    pub received_ms: u64,
    /// The response and the keys it presented.
    pub record: SignedPayloadRecord,
}

fn payloads_collection(origin: &[u8]) -> [u8; 16] {
    derive_id(PENDING_PAYLOADS_DOMAIN, origin)
}

fn payload_node(payload: &[u8]) -> [u8; 16] {
    derive_id(PENDING_PAYLOAD_NODE_DOMAIN, &key_digest(payload))
}

fn origins_collection() -> [u8; 16] {
    derive_id(PENDING_ORIGINS_DOMAIN, b"index")
}

fn origin_node(origin: &[u8]) -> [u8; 16] {
    derive_id(PENDING_ORIGIN_NODE_DOMAIN, origin)
}

fn totals_collection() -> [u8; 16] {
    derive_id(PENDING_TOTALS_DOMAIN, b"index")
}

fn total_node() -> [u8; 16] {
    derive_id(PENDING_TOTAL_NODE_DOMAIN, b"total")
}

fn decode_origin(node: &[u8; 16], bytes: &[u8]) -> Result<PendingOrigin, StorageError> {
    let mut rest = bytes
        .strip_prefix(ORIGIN_MAGIC)
        .ok_or_else(|| corrupt("pending origin marker"))?;
    let origin = take_field(&mut rest, "pending origin")?.to_vec();
    let count = take_u64(&mut rest, "pending count")?;
    let bytes = take_u64(&mut rest, "pending bytes")?;
    let earliest_ms = take_u64(&mut rest, "pending earliest")?;
    if !rest.is_empty() || origin_node(&origin) != *node {
        return Err(corrupt("pending origin marker is in the wrong slot"));
    }
    Ok(PendingOrigin {
        origin,
        count,
        bytes,
        earliest_ms,
    })
}

fn encode_origin(marker: &PendingOrigin) -> Result<Vec<u8>, StorageError> {
    let mut bytes = ORIGIN_MAGIC.to_vec();
    push_field(&mut bytes, &marker.origin)?;
    bytes.extend_from_slice(&marker.count.to_le_bytes());
    bytes.extend_from_slice(&marker.bytes.to_le_bytes());
    bytes.extend_from_slice(&marker.earliest_ms.to_le_bytes());
    Ok(bytes)
}

fn decode_totals(bytes: &[u8]) -> Result<(u64, u64), StorageError> {
    let mut rest = bytes
        .strip_prefix(TOTAL_MAGIC)
        .ok_or_else(|| corrupt("pending totals"))?;
    let count = take_u64(&mut rest, "pending total count")?;
    let bytes = take_u64(&mut rest, "pending total bytes")?;
    if !rest.is_empty() {
        return Err(corrupt("pending totals"));
    }
    Ok((count, bytes))
}

fn encode_totals(count: u64, bytes: u64) -> Vec<u8> {
    let mut out = TOTAL_MAGIC.to_vec();
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&bytes.to_le_bytes());
    out
}

fn take_u64(rest: &mut &[u8], what: &str) -> Result<u64, StorageError> {
    let bytes = rest
        .get(..8)
        .ok_or_else(|| corrupt(what))?
        .try_into()
        .map_err(|_| corrupt(what))?;
    *rest = &rest[8..];
    Ok(u64::from_le_bytes(bytes))
}

/// Read one record in `tx` and make the commit depend on it not changing.
fn read_versioned(
    tx: &DatabaseTransaction<'_>,
    collection: [u8; 16],
    node: [u8; 16],
) -> Result<Option<Bytes>, StorageError> {
    let (records, versions) =
        tx.get_with_record_versions(SERVER_INFO_POOL, &collection, &[node])?;
    let version = versions
        .first()
        .copied()
        .ok_or_else(|| corrupt("record version"))?;
    tx.expect_record_version(SERVER_INFO_POOL, collection, node, version)?;
    Ok(records.into_iter().next().flatten().map(|data| data.bytes))
}

fn put_bytes(
    tx: &DatabaseTransaction<'_>,
    collection: [u8; 16],
    node: [u8; 16],
    bytes: Vec<u8>,
) -> Result<(), StorageError> {
    tx.put(
        SERVER_INFO_POOL,
        collection,
        node,
        &NodeData::new(Bytes::from(bytes)),
    )?;
    Ok(())
}

/// Decode a pending row, whose first eight bytes are the receive time.
fn decode_row(bytes: &[u8]) -> Result<(u64, SignedPayloadRecord), StorageError> {
    let (timestamp, body) = bytes
        .split_first_chunk::<8>()
        .ok_or_else(|| corrupt("pending key payload"))?;
    Ok((
        u64::from_le_bytes(*timestamp),
        decode_signed_payload_record(body)?,
    ))
}

fn encode_row(received_ms: u64, record: &SignedPayloadRecord) -> Result<Vec<u8>, StorageError> {
    let mut bytes = received_ms.to_le_bytes().to_vec();
    bytes.extend_from_slice(&encode_signed_payload_record(record)?);
    Ok(bytes)
}

fn payload_collision() -> StorageError {
    StorageError::Collision("pending signed key payload digest collision".to_owned())
}

/// Every pending response of `origin`, oldest first, ignoring records older
/// than `max_age_ms`.
///
/// # Errors
/// Returns an error if the collection cannot be scanned or a record is corrupt.
pub fn read_pending_payloads(
    store: &PackfileStorage,
    origin: &[u8],
    now_ms: u64,
    max_age_ms: u64,
) -> Result<Vec<PendingPayload>, StorageError> {
    let mut payloads = Vec::new();
    for item in store.scan_collection(&payloads_collection(origin))? {
        let (_, data) = item?;
        let (received_ms, record) = decode_row(&data.bytes)?;
        if now_ms.saturating_sub(received_ms) > max_age_ms {
            continue;
        }
        payloads.push(PendingPayload {
            origin: origin.to_vec(),
            received_ms,
            record,
        });
    }
    payloads.sort_by(|left, right| {
        left.received_ms
            .cmp(&right.received_ms)
            .then(left.record.payload.cmp(&right.record.payload))
    });
    Ok(payloads)
}

/// Every origin's pending-evidence summary.
///
/// # Errors
/// Returns an error if the collection cannot be scanned or a record is corrupt.
pub fn read_pending_origins(store: &PackfileStorage) -> Result<Vec<PendingOrigin>, StorageError> {
    let mut origins = Vec::new();
    for item in store.scan_collection(&origins_collection())? {
        let (node, data) = item?;
        origins.push(decode_origin(&node, &data.bytes)?);
    }
    origins.sort_by(|left, right| left.origin.cmp(&right.origin));
    Ok(origins)
}

/// Total pending responses and bytes, as last written.
///
/// # Errors
/// Returns an error if the record is corrupt.
pub fn read_pending_totals(store: &PackfileStorage) -> Result<(u64, u64), StorageError> {
    match store
        .get_many(&totals_collection(), &[total_node()])?
        .into_iter()
        .next()
        .flatten()
    {
        Some(data) => decode_totals(&data.bytes),
        None => Ok((0, 0)),
    }
}

/// Stage `record` as pending evidence for `origin`, in `tx`.
///
/// Expired records of the origin are removed first. The response is stored
/// only if it fits [`KeyLimits::pending_per_origin`],
/// [`KeyLimits::pending_bytes_per_origin`] and
/// [`KeyLimits::pending_bytes_total`]; otherwise nothing is added and `false`
/// is returned. The caller owns the origin's update lock.
pub(crate) fn stage_declined_payload(
    db: &Database,
    tx: &DatabaseTransaction<'_>,
    origin: &[u8],
    now_ms: u64,
    record: &SignedPayloadRecord,
    limits: &KeyLimits,
) -> Result<bool, StorageError> {
    if limits.pending_per_origin == 0
        || limits.pending_bytes_per_origin == 0
        || limits.pending_bytes_total == 0
    {
        return Ok(false);
    }
    let collection = payloads_collection(origin);
    let node = payload_node(&record.payload);
    let (mut total_count, mut total_bytes) =
        match read_versioned(tx, totals_collection(), total_node())? {
            Some(bytes) => decode_totals(&bytes)?,
            None => (0, 0),
        };

    let mut count = 0_u64;
    let mut bytes = 0_u64;
    let mut earliest = u64::MAX;
    let mut previous_len = None;
    for item in db.server_info().scan_collection(&collection)? {
        let (id, data) = item?;
        let (received_ms, stored) = decode_row(&data.bytes)?;
        if id == node && stored.payload != record.payload {
            return Err(payload_collision());
        }
        let len = u64::try_from(data.bytes.len()).unwrap_or(u64::MAX);
        if now_ms.saturating_sub(received_ms) > limits.pending_max_age_ms {
            tx.remove(SERVER_INFO_POOL, collection, id)?;
            total_count = total_count.saturating_sub(1);
            total_bytes = total_bytes.saturating_sub(len);
            continue;
        }
        if id == node {
            previous_len = Some(len);
        }
        count = count.saturating_add(1);
        bytes = bytes.saturating_add(len);
        earliest = earliest.min(received_ms);
    }

    let row = encode_row(now_ms, record)?;
    let row_len = u64::try_from(row.len()).unwrap_or(u64::MAX);
    let new_count = if previous_len.is_some() {
        count
    } else {
        count.saturating_add(1)
    };
    let new_bytes = bytes
        .saturating_sub(previous_len.unwrap_or_default())
        .saturating_add(row_len);
    let new_total_bytes = total_bytes
        .saturating_sub(previous_len.unwrap_or_default())
        .saturating_add(row_len);
    let fits = new_count <= u64::try_from(limits.pending_per_origin).unwrap_or(u64::MAX)
        && new_bytes <= u64::try_from(limits.pending_bytes_per_origin).unwrap_or(u64::MAX)
        && new_total_bytes <= u64::try_from(limits.pending_bytes_total).unwrap_or(u64::MAX);

    let (marker_count, marker_bytes, marker_earliest) = if fits {
        (
            new_count,
            new_bytes,
            if previous_len.is_some() {
                earliest
            } else {
                earliest.min(now_ms)
            },
        )
    } else {
        (count, bytes, earliest)
    };

    if marker_count == 0 {
        tx.remove(SERVER_INFO_POOL, origins_collection(), origin_node(origin))?;
    } else {
        put_bytes(
            tx,
            origins_collection(),
            origin_node(origin),
            encode_origin(&PendingOrigin {
                origin: origin.to_vec(),
                count: marker_count,
                bytes: marker_bytes,
                earliest_ms: marker_earliest,
            })?,
        )?;
    }
    put_bytes(
        tx,
        totals_collection(),
        total_node(),
        encode_totals(
            if fits {
                total_count.saturating_add(u64::from(previous_len.is_none()))
            } else {
                total_count
            },
            if fits { new_total_bytes } else { total_bytes },
        ),
    )?;
    if !fits {
        return Ok(false);
    }
    put_bytes(tx, collection, node, row)?;
    Ok(true)
}

/// One pending row to delete, with the bytes it occupies.
#[derive(Clone, Debug)]
pub(crate) struct PendingRemoval {
    /// The origin whose row is removed.
    pub origin: Vec<u8>,
    /// The row's record id.
    pub node: [u8; 16],
    /// The stored row length.
    pub row_len: u64,
}

/// Find the pending copy of `payload`, if any, and describe removing it.
/// Nothing is staged: [`apply_removals`] applies a batch in one transaction,
/// so a record's version is only read and checked once per commit.
pub(crate) fn pending_removal(
    tx: &DatabaseTransaction<'_>,
    origin: &[u8],
    payload: &[u8],
) -> Result<Option<PendingRemoval>, StorageError> {
    let node = payload_node(payload);
    let Some(bytes) = read_versioned(tx, payloads_collection(origin), node)? else {
        return Ok(None);
    };
    let (_, stored) = decode_row(&bytes)?;
    if stored.payload != payload {
        return Err(payload_collision());
    }
    Ok(Some(PendingRemoval {
        origin: origin.to_vec(),
        node,
        row_len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
    }))
}

/// Remove a batch of pending rows, updating each origin's marker and the
/// totals in the same transaction.
pub(crate) fn apply_removals(
    db: &Database,
    tx: &DatabaseTransaction<'_>,
    removals: &[PendingRemoval],
) -> Result<(), StorageError> {
    if removals.is_empty() {
        return Ok(());
    }
    let mut by_origin: BTreeMap<Vec<u8>, Vec<&PendingRemoval>> = BTreeMap::new();
    let mut seen: BTreeSet<(Vec<u8>, [u8; 16])> = BTreeSet::new();
    for removal in removals {
        if seen.insert((removal.origin.clone(), removal.node)) {
            by_origin
                .entry(removal.origin.clone())
                .or_default()
                .push(removal);
        }
    }
    let (mut total_count, mut total_bytes) =
        match read_versioned(tx, totals_collection(), total_node())? {
            Some(bytes) => decode_totals(&bytes)?,
            None => (0, 0),
        };
    for (origin, removed) in by_origin {
        let removed_nodes: BTreeSet<[u8; 16]> =
            removed.iter().map(|removal| removal.node).collect();
        for removal in &removed {
            tx.remove(SERVER_INFO_POOL, payloads_collection(&origin), removal.node)?;
            total_count = total_count.saturating_sub(1);
            total_bytes = total_bytes.saturating_sub(removal.row_len);
        }
        // Rebuild the marker from the rows that remain, so a stale marker
        // cannot outlive the removals.
        let mut count = 0_u64;
        let mut bytes = 0_u64;
        let mut earliest = u64::MAX;
        for item in db
            .server_info()
            .scan_collection(&payloads_collection(&origin))?
        {
            let (id, data) = item?;
            if removed_nodes.contains(&id) {
                continue;
            }
            let (received_ms, _) = decode_row(&data.bytes)?;
            count = count.saturating_add(1);
            bytes = bytes.saturating_add(u64::try_from(data.bytes.len()).unwrap_or(u64::MAX));
            earliest = earliest.min(received_ms);
        }
        let node = origin_node(&origin);
        if count == 0 {
            tx.remove(SERVER_INFO_POOL, origins_collection(), node)?;
        } else {
            put_bytes(
                tx,
                origins_collection(),
                node,
                encode_origin(&PendingOrigin {
                    origin,
                    count,
                    bytes,
                    earliest_ms: earliest,
                })?,
            )?;
        }
    }
    put_bytes(
        tx,
        totals_collection(),
        total_node(),
        encode_totals(total_count, total_bytes),
    )
}

/// Move one pending response that presents `(key_id, body_digest)` out of the
/// pending store and return it, so the caller can stage it into the history in
/// the same transaction. The caller removes the row with [`pending_removal`],
/// so every removal in the commit is applied as one batch.
///
/// `consumed` prevents the same row being taken twice in one call.
pub(crate) fn take_pending_evidence(
    db: &Database,
    tx: &DatabaseTransaction<'_>,
    origin: &[u8],
    key_id: &[u8],
    body_digest: [u8; 32],
    consumed: &mut BTreeSet<[u8; 16]>,
) -> Result<Option<PendingPayload>, StorageError> {
    let collection = payloads_collection(origin);
    let mut candidates = Vec::new();
    for item in db.server_info().scan_collection(&collection)? {
        let (id, data) = item?;
        if consumed.contains(&id) {
            continue;
        }
        let (received_ms, record) = decode_row(&data.bytes)?;
        if record.observations.iter().any(|observation| {
            observation.key_id == key_id && observation.body_digest == body_digest
        }) {
            candidates.push((received_ms, id, record.payload));
        }
    }
    candidates.sort_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(&right.1)));
    for (received_ms, id, payload) in candidates {
        let Some(bytes) = read_versioned(tx, collection, id)? else {
            continue;
        };
        let (stored_at, record) = decode_row(&bytes)?;
        if record.payload != payload {
            return Err(payload_collision());
        }
        consumed.insert(id);
        return Ok(Some(PendingPayload {
            origin: origin.to_vec(),
            received_ms: stored_at.max(received_ms),
            record,
        }));
    }
    Ok(None)
}

/// Delete the pending evidence of `origin` older than `max_age_ms`.
fn prune_origin(
    db: &Database,
    origin: &[u8],
    now_ms: u64,
    max_age_ms: u64,
) -> Result<usize, StorageError> {
    let _guard = update_lock(&origin_keys_collection_id(origin)).lock();
    retry_transient_update(|| {
        let tx = db.begin_transaction();
        let collection = payloads_collection(origin);
        let mut removals = Vec::new();
        for item in db.server_info().scan_collection(&collection)? {
            let (id, data) = item?;
            let (received_ms, _) = decode_row(&data.bytes)?;
            if now_ms.saturating_sub(received_ms) <= max_age_ms {
                continue;
            }
            removals.push(PendingRemoval {
                origin: origin.to_vec(),
                node: id,
                row_len: u64::try_from(data.bytes.len()).unwrap_or(u64::MAX),
            });
        }
        let removed = removals.len();
        if removed == 0 {
            return Ok(0);
        }
        apply_removals(db, &tx, &removals)?;
        tx.commit()?;
        Ok(removed)
    })
}

/// Delete expired pending evidence for every origin.
///
/// # Errors
/// Returns an error if a marker or record is corrupt or a transaction fails.
pub fn prune_expired_pending(
    db: &Database,
    now_ms: u64,
    max_age_ms: u64,
) -> Result<usize, StorageError> {
    let mut removed = 0_usize;
    for marker in read_pending_origins(db.server_info())? {
        removed = removed.saturating_add(prune_origin(db, &marker.origin, now_ms, max_age_ms)?);
    }
    Ok(removed)
}
