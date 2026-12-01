//! Test- and benchmark-only construction helpers for [`RunStore`].
//!
//! Production creation must go through the checked pack-rebuild path. These
//! helpers exist only for unit tests and the standalone benchmark harnesses
//! that compare a run store against a resident bucket index.

use std::fs;
use std::path::Path;

use crate::index::sorted_run::MAX_VALUE_LEN;

use super::{file_names, sync_dir, write_manifest, Manifest, RunOrigin, RunStore, RunStoreError};

/// Create a fresh pack-derived store for tests and standalone benchmarks.
///
/// This deliberately bypasses the pack-coverage proof that production creation
/// requires. It must not be reachable from a production build.
///
/// # Errors
/// Returns an error if the directory is not empty or the store parameters are
/// outside the supported format limits.
pub fn create_pack_derived(
    dir: &Path,
    collection_id: [u8; 16],
    value_len: u16,
) -> Result<RunStore, RunStoreError> {
    create_with_origin(dir, collection_id, value_len, RunOrigin::PackDerived)
}

/// Create a legacy authoritative fixture so refusal paths remain tested.
///
/// # Errors
/// Returns an error if the directory is not empty or the store parameters are
/// outside the supported format limits.
#[cfg(test)]
pub fn create_legacy_authoritative_for_test(
    dir: &Path,
    collection_id: [u8; 16],
    value_len: u16,
) -> Result<RunStore, RunStoreError> {
    create_with_origin(dir, collection_id, value_len, RunOrigin::Authoritative)
}

fn create_with_origin(
    dir: &Path,
    collection_id: [u8; 16],
    value_len: u16,
    origin: RunOrigin,
) -> Result<RunStore, RunStoreError> {
    if value_len == 0 || value_len > MAX_VALUE_LEN {
        return Err(RunStoreError::Corrupt("manifest parameters"));
    }
    fs::create_dir_all(dir)?;
    if !file_names(dir)?.is_empty() {
        return Err(RunStoreError::NotEmpty);
    }
    let manifest = Manifest {
        collection_id,
        value_len,
        origin,
        generation: 1,
        covered_lsn: 0,
        delete_floor_lsn: 0,
        next_run: 1,
        runs: Vec::new(),
    };
    write_manifest(dir, &manifest)?;
    if let Some(parent) = dir.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        sync_dir(parent)?;
    }
    Ok(RunStore::assemble(dir, manifest, Vec::new(), false))
}
