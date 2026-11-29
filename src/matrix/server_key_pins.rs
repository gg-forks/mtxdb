//! Event-owned pins on signing-key bodies.
//!
//! MSC4499 keeps a body that verified a signature on an accepted event for as
//! long as the server retains the event. A pin is one event's reference to one
//! exact body, which need not be the body bound to its key id. Pins live in
//! their own server-info collections, so the key record format is unchanged and
//! importing key records cannot clear them. A build that does not know about
//! pins reads the keys as before, but does not honour the pins.
//!
//! Three kinds of record are kept, and each call updates them in one
//! transaction:
//!
//! * per event, the bodies it pins, so it can be released by event id alone;
//! * per body, one reference per event, so pinning and releasing are idempotent;
//! * per origin, each body that has any reference, with its bytes. This is what
//!   retention reads.
//!
//! What counts as an accepted event is the caller's decision. For crash safety
//! the caller pins before it records the event as accepted, and releases after
//! it has recorded the removal. It must not run orphan cleanup concurrently
//! with accepting the same event.
//!
//! A commit publishes to the journal without necessarily syncing it. A caller
//! that records acceptance in another store must first sync the server-info
//! pool (`db.server_info().sync_all()`).

use super::{
    corrupt, decode_signed_payload_record, derive_id, key_digest, load, lock_stripe,
    merge_signed_payload_record, origin_key_record_id, origin_keys_collection_id, push_field,
    put_server_key, put_signed_payload_row, read_signed_payload_records, retry_transient_update,
    signed_payload_record, take_field, BTreeMap, BTreeSet, Bytes, Database, DatabaseTransaction,
    KeySighting, LazyLock, Mutex, NodeData, ObservedKey, PackfileStorage, SignedPayloadRecord,
    StorageEngine, StorageError, MAX_KEY_ID_BYTES, SERVER_INFO_POOL, SIGNED_PAYLOADS_DOMAIN,
    SIGNED_PAYLOAD_NODE_DOMAIN, UPDATE_LOCKS, UPDATE_LOCK_STRIPES,
};

const PIN_BODIES_DOMAIN: &[u8] = b"server-key-pin-bodies-v1";
const PIN_REFS_DOMAIN: &[u8] = b"server-key-pin-refs-v1";
const PIN_EVENTS_DOMAIN: &[u8] = b"server-key-pin-events-v1";
const PIN_NODE_DOMAIN: &[u8] = b"server-key-pin-node-v1";
// No magic may start with `SERVER_KEY_VERSION`, so a scan for key records
// cannot mistake a pin record for one.
const BODY_MAGIC: &[u8; 4] = b"KPB1";
const REF_MAGIC: &[u8; 4] = b"KPR1";
const EVENT_MAGIC: &[u8; 4] = b"KPE1";

/// Serializes calls for one event, which may span several origins.
static EVENT_LOCKS: LazyLock<[Mutex<()>; UPDATE_LOCK_STRIPES]> =
    LazyLock::new(|| std::array::from_fn(|_| Mutex::new(())));

/// One exact key body an event depends on.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PinnedKey {
    /// The server the key belongs to.
    pub origin: Vec<u8>,
    /// Matrix key identifier.
    pub key_id: Vec<u8>,
    /// Raw public key bytes.
    pub body: Vec<u8>,
}

/// A signed key response the caller still holds, offered as the evidence a pin
/// needs. Its signature is the caller's to check.
#[derive(Clone, Copy, Debug)]
pub struct PinEvidence<'a> {
    /// The server the response is about.
    pub origin: &'a [u8],
    /// Whether the response came from the origin or from a notary.
    pub sighting: KeySighting,
    /// When the response was received, not when it is stored here, so that an
    /// old direct response cannot pass for the newest one.
    pub received_ms: u64,
    /// The complete signed payload.
    pub payload: &'a [u8],
    /// The keys the payload carries.
    pub observed: &'a [ObservedKey],
}

impl PinEvidence<'_> {
    fn carries(&self, key: &PinnedKey) -> bool {
        self.origin == key.origin
            && self
                .observed
                .iter()
                .any(|observed| observed.key_id == key.key_id && observed.key == key.body)
    }
}

fn event_lock(event_id: &[u8]) -> &'static Mutex<()> {
    &EVENT_LOCKS[lock_stripe(&event_node(event_id))]
}

/// Take the update lock of every origin in `keys`, in stripe order so that
/// callers cannot deadlock each other. [`update_server_keys`] takes one of the
/// same locks, so retention never runs against a half-applied pin.
fn lock_origins(keys: &BTreeSet<PinnedKey>) -> Vec<parking_lot::MutexGuard<'static, ()>> {
    let stripes: BTreeSet<usize> = keys
        .iter()
        .map(|key| lock_stripe(&origin_keys_collection_id(&key.origin)))
        .collect();
    stripes
        .into_iter()
        .map(|stripe| UPDATE_LOCKS[stripe].lock())
        .collect()
}

fn bodies_collection(origin: &[u8]) -> [u8; 16] {
    derive_id(PIN_BODIES_DOMAIN, origin)
}

fn events_collection() -> [u8; 16] {
    derive_id(PIN_EVENTS_DOMAIN, b"index")
}

fn event_node(event_id: &[u8]) -> [u8; 16] {
    derive_id(PIN_NODE_DOMAIN, event_id)
}

fn body_node(key: &PinnedKey) -> Result<[u8; 16], StorageError> {
    let mut identity = Vec::new();
    push_field(&mut identity, &key.key_id)?;
    identity.extend_from_slice(&key_digest(&key.body));
    Ok(derive_id(PIN_NODE_DOMAIN, &identity))
}

fn refs_collection(key: &PinnedKey) -> Result<[u8; 16], StorageError> {
    let mut identity = Vec::new();
    push_field(&mut identity, &key.origin)?;
    push_field(&mut identity, &key.key_id)?;
    identity.extend_from_slice(&key_digest(&key.body));
    Ok(derive_id(PIN_REFS_DOMAIN, &identity))
}

fn push_key(out: &mut Vec<u8>, key: &PinnedKey) -> Result<(), StorageError> {
    for field in [&key.origin, &key.key_id, &key.body] {
        push_field(out, field)?;
    }
    Ok(())
}

fn take_key(rest: &mut &[u8]) -> Result<PinnedKey, StorageError> {
    Ok(PinnedKey {
        origin: take_field(rest, "pin origin")?.to_vec(),
        key_id: take_field(rest, "pin key id")?.to_vec(),
        body: take_field(rest, "pin body")?.to_vec(),
    })
}

fn decode_body(origin: &[u8], node: &[u8; 16], bytes: &[u8]) -> Result<PinnedKey, StorageError> {
    let mut rest = bytes
        .strip_prefix(BODY_MAGIC)
        .ok_or_else(|| corrupt("pinned body"))?;
    let key = take_key(&mut rest)?;
    if !rest.is_empty() || key.origin != origin || body_node(&key)? != *node {
        return Err(corrupt("pinned body is in the wrong slot"));
    }
    Ok(key)
}

fn decode_event(bytes: &[u8]) -> Result<(Vec<u8>, BTreeSet<PinnedKey>), StorageError> {
    let mut rest = bytes
        .strip_prefix(EVENT_MAGIC)
        .ok_or_else(|| corrupt("event pins"))?;
    let event_id = take_field(&mut rest, "pin event id")?.to_vec();
    let mut keys = BTreeSet::new();
    while !rest.is_empty() {
        keys.insert(take_key(&mut rest)?);
    }
    Ok((event_id, keys))
}

fn decode_event_for(event_id: &[u8], bytes: &[u8]) -> Result<BTreeSet<PinnedKey>, StorageError> {
    let (stored, keys) = decode_event(bytes)?;
    if stored != event_id {
        return Err(StorageError::Collision(
            "pin event record id collision".to_owned(),
        ));
    }
    Ok(keys)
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

/// The bodies in `keys` that are neither pinned already nor recorded by a
/// retained signed payload of their origin.
fn without_signed_payloads<'a>(
    db: &Database,
    tx: &DatabaseTransaction<'_>,
    keys: &[&'a PinnedKey],
) -> Result<Vec<&'a PinnedKey>, StorageError> {
    // A pinned body passed this check and its payload has been retained since,
    // so only a body's first pin needs to read the origin's payloads.
    let mut unpinned: BTreeMap<&[u8], Vec<&PinnedKey>> = BTreeMap::new();
    for &key in keys {
        if read_versioned(tx, bodies_collection(&key.origin), body_node(key)?)?.is_none() {
            unpinned.entry(&key.origin).or_default().push(key);
        }
    }
    let mut missing = Vec::new();
    for (origin, keys) in unpinned {
        let payloads = read_signed_payload_records(db.server_info(), origin)?;
        missing.extend(keys.into_iter().filter(|key| {
            let digest = key_digest(&key.body);
            !payloads.iter().any(|payload| {
                payload.observations.iter().any(|observation| {
                    observation.key_id == key.key_id && observation.body_digest == digest
                })
            })
        }));
    }
    Ok(missing)
}

type EvidenceRows = BTreeMap<([u8; 16], [u8; 16]), (u64, SignedPayloadRecord)>;

/// Stage the payloads from `evidence` that the bodies in `missing` need, adding
/// to any stored copy. Evidence that no body needs is not stored. When neither
/// `evidence` nor the retained history holds a body, a pending copy kept from a
/// declined update is moved into the history and removed.
///
/// [`KeyLimits::signed_payloads`](super::KeyLimits::signed_payloads) does not
/// apply, since each staged payload is held for a pin, and no stored payload is
/// pruned here.
fn stage_evidence(
    db: &Database,
    tx: &DatabaseTransaction<'_>,
    missing: &[&PinnedKey],
    evidence: &[PinEvidence<'_>],
) -> Result<(), StorageError> {
    let mut chosen: Vec<&PinEvidence<'_>> = Vec::new();
    let mut from_pending: Vec<super::pending::PendingPayload> = Vec::new();
    let mut removals: Vec<super::pending::PendingRemoval> = Vec::new();
    let mut consumed: BTreeSet<[u8; 16]> = BTreeSet::new();
    for key in missing {
        if chosen.iter().any(|offer| offer.carries(key))
            || from_pending
                .iter()
                .any(|payload| payload_carries(&payload.record, key))
        {
            continue;
        }
        if let Some(offer) = evidence.iter().find(|offer| offer.carries(key)) {
            chosen.push(offer);
            continue;
        }
        match super::pending::take_pending_evidence(
            db,
            tx,
            &key.origin,
            &key.key_id,
            key_digest(&key.body),
            &mut consumed,
        )? {
            Some(payload) => {
                if let Some(removal) =
                    super::pending::pending_removal(tx, &payload.origin, &payload.record.payload)?
                {
                    removals.push(removal);
                }
                from_pending.push(payload);
            }
            None => return Err(StorageError::NotFound(body_node(key)?)),
        }
    }
    // A payload that an offer supplied may also sit pending; the same response
    // is about to be retained, so drop the duplicate.
    let mut discarded: BTreeSet<[u8; 32]> = BTreeSet::new();
    for offer in &chosen {
        if !discarded.insert(key_digest(offer.payload)) {
            continue;
        }
        if let Some(removal) = super::pending::pending_removal(tx, offer.origin, offer.payload)? {
            removals.push(removal);
        }
    }
    // Collected first so that each payload row is written once.
    let mut rows: EvidenceRows = BTreeMap::new();
    for offer in chosen {
        let slot = (
            derive_id(SIGNED_PAYLOADS_DOMAIN, offer.origin),
            derive_id(SIGNED_PAYLOAD_NODE_DOMAIN, &key_digest(offer.payload)),
        );
        let record = signed_payload_record(
            offer.payload,
            offer.sighting,
            (offer.sighting == KeySighting::Direct).then_some(offer.received_ms),
            offer.observed,
        );
        merge_row(&mut rows, slot, offer.received_ms, record)?;
    }
    for payload in from_pending {
        let slot = (
            derive_id(SIGNED_PAYLOADS_DOMAIN, &payload.origin),
            derive_id(
                SIGNED_PAYLOAD_NODE_DOMAIN,
                &key_digest(&payload.record.payload),
            ),
        );
        merge_row(&mut rows, slot, payload.received_ms, payload.record)?;
    }
    for ((collection, node), (mut timestamp, mut record)) in rows {
        if let Some(bytes) = read_versioned(tx, collection, node)? {
            let (stored_at, body) = bytes
                .split_first_chunk::<8>()
                .ok_or_else(|| corrupt("signed key payload"))?;
            let mut stored = decode_signed_payload_record(body)?;
            if stored.payload != record.payload {
                return Err(payload_collision());
            }
            merge_signed_payload_record(&mut stored, &record);
            record = stored;
            timestamp = timestamp.max(u64::from_le_bytes(*stored_at));
        }
        put_signed_payload_row(tx, collection, node, timestamp, &record)?;
    }
    super::pending::apply_removals(db, tx, &removals)?;
    Ok(())
}

fn payload_carries(record: &SignedPayloadRecord, key: &PinnedKey) -> bool {
    let digest = key_digest(&key.body);
    record
        .observations
        .iter()
        .any(|observation| observation.key_id == key.key_id && observation.body_digest == digest)
}

fn merge_row(
    rows: &mut EvidenceRows,
    slot: ([u8; 16], [u8; 16]),
    timestamp: u64,
    record: SignedPayloadRecord,
) -> Result<(), StorageError> {
    if let Some((stored_at, staged)) = rows.get_mut(&slot) {
        if staged.payload != record.payload {
            return Err(payload_collision());
        }
        merge_signed_payload_record(staged, &record);
        *stored_at = (*stored_at).max(timestamp);
    } else {
        rows.insert(slot, (timestamp, record));
    }
    Ok(())
}

fn payload_collision() -> StorageError {
    StorageError::Collision("signed key payload digest collision".to_owned())
}

/// Stage the records that add `added` to the pins `event_id` already holds.
fn stage_pins(
    tx: &DatabaseTransaction<'_>,
    event_id: &[u8],
    existing: &BTreeSet<PinnedKey>,
    added: &[&PinnedKey],
) -> Result<(), StorageError> {
    let node = event_node(event_id);
    let mut restored = BTreeSet::new();
    for &key in added {
        let bodies = bodies_collection(&key.origin);
        let slot = body_node(key)?;
        if let Some(bytes) = read_versioned(tx, bodies, slot)? {
            if decode_body(&key.origin, &slot, &bytes)? != *key {
                return Err(StorageError::Collision(
                    "pinned body record id collision".to_owned(),
                ));
            }
        } else {
            let mut bytes = BODY_MAGIC.to_vec();
            push_key(&mut bytes, key)?;
            put_bytes(tx, bodies, slot, bytes)?;
        }
        let mut reference = REF_MAGIC.to_vec();
        push_field(&mut reference, event_id)?;
        put_bytes(tx, refs_collection(key)?, node, reference)?;

        let id = origin_key_record_id(&key.key_id);
        let record = (key.origin.clone(), id);
        if restored.contains(&record) {
            continue;
        }
        let mut current = BTreeMap::new();
        load(
            tx,
            origin_keys_collection_id(&key.origin),
            &key.origin,
            &[id],
            &mut current,
        )?;
        if let Some(mut bound) = current.remove(&id).filter(|bound| {
            bound.is_evicted()
                && bound.key_id == key.key_id
                && bound.digest == key_digest(&key.body)
        }) {
            bound.key.clone_from(&key.body);
            put_server_key(tx, &key.origin, &bound)?;
            restored.insert(record);
        }
    }
    let all: BTreeSet<&PinnedKey> = existing.iter().chain(added.iter().copied()).collect();
    let mut bytes = EVENT_MAGIC.to_vec();
    push_field(&mut bytes, event_id)?;
    for key in all {
        push_key(&mut bytes, key)?;
    }
    put_bytes(tx, events_collection(), node, bytes)?;
    Ok(())
}

/// The bodies `event_id` pins; empty if it pins none.
///
/// # Errors
/// Returns an error if the record cannot be read or is corrupt.
pub fn read_event_pins(
    store: &PackfileStorage,
    event_id: &[u8],
) -> Result<BTreeSet<PinnedKey>, StorageError> {
    let found = store.get_many(&events_collection(), &[event_node(event_id)])?;
    match found.into_iter().next().flatten() {
        Some(data) => decode_event_for(event_id, &data.bytes),
        None => Ok(BTreeSet::new()),
    }
}

/// Every event that holds a pin, for reconciling pins with retained events.
///
/// # Errors
/// Returns an error if the pool cannot be scanned or a record is corrupt.
pub fn read_pinned_event_ids(store: &PackfileStorage) -> Result<Vec<Vec<u8>>, StorageError> {
    let mut event_ids = Vec::new();
    for item in store.scan_collection(&events_collection())? {
        event_ids.push(decode_event(&item?.1.bytes)?.0);
    }
    Ok(event_ids)
}

/// Every body of `origin` that some event pins.
///
/// # Errors
/// Returns an error if the pool cannot be scanned or a record is corrupt.
pub fn read_pinned_keys(
    store: &PackfileStorage,
    origin: &[u8],
) -> Result<Vec<PinnedKey>, StorageError> {
    let mut keys = Vec::new();
    for item in store.scan_collection(&bodies_collection(origin))? {
        let (node, data) = item?;
        keys.push(decode_body(origin, &node, &data.bytes)?);
    }
    keys.sort();
    Ok(keys)
}

/// Pin the bodies that verified `event_id`, adding to any it already pins.
///
/// A pinned body is kept with its bytes whether or not it is bound to its key
/// id. If it is the bound body and its bytes were evicted, they are restored.
/// Repeating a call writes nothing.
///
/// This is [`pin_event_keys_with_evidence`] with no evidence offered.
///
/// A body can only be pinned once a retained signed payload records an
/// observation of it; payload retention then always keeps such a payload.
/// A payload stored without observations does not count. Submitting it again
/// with an update records them. The payload's signature is the caller's to
/// check, as for any stored payload.
///
/// # Errors
/// Returns [`StorageError::NotFound`], pinning nothing, if no signed payload
/// holds one of the bodies. Also returns an error if an argument is empty, a
/// key id is too long, or the records cannot be read or committed. The caller
/// must then not treat the event as protected.
pub fn pin_event_keys(
    db: &Database,
    event_id: &[u8],
    keys: &[PinnedKey],
) -> Result<(), StorageError> {
    pin_event_keys_with_evidence(db, event_id, keys, &[])
}

/// Like [`pin_event_keys`], but a body with no retained signed payload may be
/// proven by one in `evidence`, which is stored in the same transaction as the
/// pins. This lets an event be protected when the origin's payload history had
/// no room for its evidence.
///
/// Only evidence that a new pin needs is stored. It is admitted whatever
/// [`KeyLimits::signed_payloads`](super::KeyLimits::signed_payloads) says, and
/// no other payload is removed. Key bindings, retirement and the served Notary
/// payload are left as they are. After the pins are released the payload counts
/// toward the limit like any other and is not removed just for exceeding it.
///
/// # Errors
/// As for [`pin_event_keys`]. [`StorageError::NotFound`], storing nothing,
/// means a body is in neither a retained payload nor `evidence`. Evidence with
/// an empty field, a key id that is too long or a `u64::MAX` timestamp is also
/// an error.
pub fn pin_event_keys_with_evidence(
    db: &Database,
    event_id: &[u8],
    keys: &[PinnedKey],
    evidence: &[PinEvidence<'_>],
) -> Result<(), StorageError> {
    let invalid = |what: &str| StorageError::Corrupt(format!("invalid server key pin: {what}"));
    if event_id.is_empty() {
        return Err(invalid("empty event id"));
    }
    for key in keys {
        if key.origin.is_empty() || key.key_id.is_empty() || key.body.is_empty() {
            return Err(invalid("empty origin, key id or key body"));
        }
        if key.key_id.len() > MAX_KEY_ID_BYTES {
            return Err(invalid("key id is too long"));
        }
    }
    for offer in evidence {
        if offer.origin.is_empty() || offer.payload.is_empty() || offer.received_ms == u64::MAX {
            return Err(invalid("unusable evidence"));
        }
        if offer.observed.iter().any(|observed| {
            observed.key_id.is_empty()
                || observed.key_id.len() > MAX_KEY_ID_BYTES
                || observed.key.is_empty()
                || observed.valid_until_ts == u64::MAX
                || observed.expired_ts == Some(u64::MAX)
        }) {
            return Err(invalid("unusable key in evidence"));
        }
    }
    if keys.is_empty() {
        return Ok(());
    }
    let requested: BTreeSet<PinnedKey> = keys.iter().cloned().collect();
    let _event_guard = event_lock(event_id).lock();
    let _origin_guards = lock_origins(&requested);
    retry_transient_update(|| {
        let tx = db.begin_transaction();
        let node = event_node(event_id);
        let existing = match read_versioned(&tx, events_collection(), node)? {
            Some(bytes) => decode_event_for(event_id, &bytes)?,
            None => BTreeSet::new(),
        };
        let added: Vec<&PinnedKey> = requested.difference(&existing).collect();
        if added.is_empty() {
            return Ok(());
        }
        let missing = without_signed_payloads(db, &tx, &added)?;
        stage_evidence(db, &tx, &missing, evidence)?;
        stage_pins(&tx, event_id, &existing, &added)?;
        tx.commit()
    })
}

/// Drop every pin `event_id` holds. A body stays pinned while another event
/// references it. Releasing an event with no pins does nothing.
///
/// Pinning only ever adds, so an event that was verified again with a
/// different body holds both until it is released.
///
/// For each body, finding another reference scans that body's references. The
/// scan is built in full before it is read, so the cost grows with the number
/// of events pinning the body.
///
/// A released body is not evicted here; it counts toward the retired-key
/// ceiling again the next time an update enforces it.
///
/// # Errors
/// Returns an error if the records cannot be read or committed.
pub fn release_event_keys(db: &Database, event_id: &[u8]) -> Result<(), StorageError> {
    let _event_guard = event_lock(event_id).lock();
    let held = read_event_pins(db.server_info(), event_id)?;
    if held.is_empty() {
        return Ok(());
    }
    let _origin_guards = lock_origins(&held);
    retry_transient_update(|| {
        let tx = db.begin_transaction();
        let node = event_node(event_id);
        let Some(bytes) = read_versioned(&tx, events_collection(), node)? else {
            return Ok(());
        };
        for key in decode_event_for(event_id, &bytes)? {
            let refs = refs_collection(&key)?;
            let mut referenced_elsewhere = false;
            for item in db.server_info().scan_collection(&refs)? {
                if item?.0 != node {
                    referenced_elsewhere = true;
                    break;
                }
            }
            tx.remove(SERVER_INFO_POOL, refs, node)?;
            if !referenced_elsewhere {
                tx.remove(
                    SERVER_INFO_POOL,
                    bodies_collection(&key.origin),
                    body_node(&key)?,
                )?;
            }
        }
        tx.remove(SERVER_INFO_POOL, events_collection(), node)?;
        tx.commit()
    })
}
