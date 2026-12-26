//! Blob garbage collection — mark-and-sweep over the content-addressed
//! store, reclaiming exactly two things: blobs from a dataset's *previous*
//! manifest version(s) (see README's "Known limitations" — materialization
//! already prunes stale *files* from `datasets-materialized/`, but nothing
//! used to prune the underlying blobs), and nothing else, ever, unless a
//! blob was directly `PUT` and then explicitly `DELETE`d.
//!
//! The one thing this must never do is delete an object someone `PUT`
//! directly and is still relying on being able to `GET` — that's the whole
//! point of this store. There is no reference tracking for direct PUTs
//! anywhere else in the system (the API just hands back a hash and forgets
//! about it), so `RootRegistry` exists to close that gap: every successful
//! `PUT /v1/objects` registers its root hash here, and it stays "live"
//! (protected from GC) until something explicitly calls `DELETE
//! /v1/objects/:hash`, which unregisters it. Until then, the live set for a
//! sweep is exactly: every registered root, plus every current dataset
//! manifest entry — both expanded through `Envelope::Chunked` to their
//! chunk hashes, since a chunk with no reachable root is just as much
//! garbage as an unreachable root.
//!
//! The other safety property, independent of the above: a blob younger than
//! `min_age` is never swept, live set or not. Mark-and-sweep run from a
//! separate `gc` invocation has no synchronization with an in-flight PUT or
//! `dataset-publish` on a *running* node — a multi-gigabyte upload writes
//! several chunk blobs before the root blob that would make them reachable
//! even exists, and registers the root only after `seal_and_store` returns.
//! A sweep landing inside that window would see an apparently-unreachable
//! chunk and delete it out from under the write in progress. Aging every
//! blob out by its filesystem mtime before it's sweep-eligible closes that
//! window without needing any actual locking between `gc` and `run`.

use crate::config::ClusterConfig;
use crate::dataset::DatasetManifest;
use crate::storage::{self, BlobStore};
use crate::{arg_value, Paths};
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

/// Tracks which root hashes were handed out by `PUT /v1/objects` and haven't
/// since been `DELETE`d — the GC "keep forever, until told otherwise" list
/// for objects with no dataset manifest pointing at them. One zero-byte
/// marker file per hash; existence is the only thing that matters.
pub struct RootRegistry {
    dir: PathBuf,
}

impl RootRegistry {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(Self { dir })
    }

    fn path_for(&self, hash: &[u8; 32]) -> PathBuf {
        self.dir.join(hex::encode(hash))
    }

    /// Idempotent — registering an already-registered hash is a no-op.
    pub fn register(&self, hash: &[u8; 32]) -> Result<()> {
        match std::fs::File::create(self.path_for(hash)) {
            Ok(_) => Ok(()),
            Err(e) => Err(e).context("registering object root"),
        }
    }

    /// Returns whether it was actually registered (i.e. whether there's
    /// anything for the caller to report as "deleted").
    pub fn unregister(&self, hash: &[u8; 32]) -> Result<bool> {
        match std::fs::remove_file(self.path_for(hash)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).context("unregistering object root"),
        }
    }

    pub fn all(&self) -> Result<Vec<[u8; 32]>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue };
            let Ok(bytes) = hex::decode(&name) else { continue };
            let Ok(hash) = bytes.try_into() else { continue };
            out.push(hash);
        }
        Ok(out)
    }
}

/// Follow one root hash to everything it keeps alive (itself, plus its chunk
/// hashes if it decodes locally as `Envelope::Chunked`) and add all of it to
/// `live`. If the root isn't present locally at all (a dataset entry this
/// node hasn't fetched yet), there's nothing to expand — the root hash is
/// marked live regardless so a sweep never trips over it, but that's moot
/// since an absent blob can't be swept anyway.
fn mark_reachable(
    blob_store: &BlobStore,
    object_key: &[u8; 32],
    root_hash: &[u8; 32],
    live: &mut HashSet<[u8; 32]>,
) -> Result<()> {
    if !live.insert(*root_hash) {
        return Ok(()); // already visited via another reference to the same root
    }
    if let Some(storage::Envelope::Chunked { chunk_hashes, .. }) =
        storage::read_root_envelope(blob_store, object_key, root_hash)?
    {
        live.extend(chunk_hashes);
    }
    Ok(())
}

/// Build the full live set: every registered direct-PUT root, plus every
/// entry hash in every manifest passed in (intended to be each dataset's
/// *current* manifest — pass yesterday's and this reclaims nothing).
pub fn collect_live_set<'a>(
    blob_store: &BlobStore,
    object_key: &[u8; 32],
    registry: &RootRegistry,
    manifests: impl Iterator<Item = &'a DatasetManifest>,
) -> Result<HashSet<[u8; 32]>> {
    let mut live = HashSet::new();
    for root_hash in registry.all()? {
        mark_reachable(blob_store, object_key, &root_hash, &mut live)?;
    }
    for manifest in manifests {
        for entry in &manifest.entries {
            mark_reachable(blob_store, object_key, &entry.hash, &mut live)?;
        }
    }
    Ok(live)
}

#[derive(Debug, Default, Clone, Copy)]
pub struct GcStats {
    pub scanned: usize,
    pub kept_live: usize,
    pub kept_too_young: usize,
    pub deleted: usize,
    pub bytes_reclaimed: u64,
}

/// Delete every blob that's neither in `live` nor younger than `min_age`.
/// `dry_run` runs the same scan and produces the same stats without
/// actually deleting anything — use it to sanity-check what a real run
/// would do first.
pub fn sweep(blob_store: &BlobStore, live: &HashSet<[u8; 32]>, min_age: Duration, dry_run: bool) -> Result<GcStats> {
    let mut stats = GcStats::default();
    let now = std::time::SystemTime::now();
    for hash in blob_store.list_hashes()? {
        stats.scanned += 1;
        if live.contains(&hash) {
            stats.kept_live += 1;
            continue;
        }
        let Some((size, mtime)) = blob_store.blob_meta(&hash)? else {
            continue; // vanished between listing and stat-ing — nothing to do
        };
        let age = now.duration_since(mtime).unwrap_or(Duration::ZERO);
        if age < min_age {
            stats.kept_too_young += 1;
            continue;
        }
        if !dry_run {
            blob_store.remove(&hash)?;
        }
        stats.deleted += 1;
        stats.bytes_reclaimed += size;
    }
    Ok(stats)
}

pub fn cmd_gc(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let min_age_secs: u64 = arg_value(args, "--min-age-secs", Some("3600"))?
        .parse()
        .context("--min-age-secs must be a non-negative integer")?;

    let paths = Paths::new(&data_dir);
    let cfg = ClusterConfig::load(&paths.config)?;
    let object_key = cfg.object_key()?;
    let blob_store = BlobStore::new(&paths.blobs_dir)?;
    let registry = RootRegistry::new(&paths.object_roots_dir)?;

    let mut manifests = Vec::with_capacity(cfg.datasets.len());
    for d in &cfg.datasets {
        match DatasetManifest::load(&paths.dataset_manifest_path(&d.name)) {
            Ok(m) => manifests.push(m),
            Err(_) => { /* dataset registered but never synced/published here locally yet — nothing to protect for it beyond what's already covered */ }
        }
    }

    let mut live = collect_live_set(&blob_store, &object_key, &registry, manifests.iter())?;
    live.extend(crate::keys::referenced_blobs(&paths.keys_dir)?);
    let stats = sweep(&blob_store, &live, Duration::from_secs(min_age_secs), dry_run)?;

    println!(
        "scanned {} blob(s): {} kept (referenced), {} kept (younger than {min_age_secs}s grace period), \
         {} deleted, {} bytes reclaimed{}",
        stats.scanned,
        stats.kept_live,
        stats.kept_too_young,
        stats.deleted,
        stats.bytes_reclaimed,
        if dry_run { " — dry run, nothing was actually deleted" } else { "" }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataset::ManifestEntry;
    use crate::storage;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rym-gc-test-{name}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn registry_register_unregister_roundtrip() {
        let dir = temp_dir("registry");
        let registry = RootRegistry::new(&dir).unwrap();
        let hash = [7u8; 32];

        assert!(registry.all().unwrap().is_empty());
        registry.register(&hash).unwrap();
        assert_eq!(registry.all().unwrap(), vec![hash]);
        registry.register(&hash).unwrap(); // idempotent
        assert_eq!(registry.all().unwrap().len(), 1);

        assert!(registry.unregister(&hash).unwrap());
        assert!(registry.all().unwrap().is_empty());
        assert!(!registry.unregister(&hash).unwrap()); // already gone

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The core safety property: a blob that was PUT directly (and so lives
    /// only in the registry, not in any dataset manifest) must never be
    /// swept, while a blob from a dataset's now-superseded content — which
    /// exists on disk but is referenced by nothing live — must be.
    #[test]
    fn sweep_keeps_direct_puts_and_current_manifest_but_reclaims_orphans() {
        let dir = temp_dir("sweep");
        let blob_store = storage::BlobStore::new(dir.join("blobs")).unwrap();
        let registry = RootRegistry::new(dir.join("roots")).unwrap();
        let key = [1u8; 32];

        // A direct PUT — small enough to be Inline.
        let put_path = dir.join("put-source");
        std::fs::write(&put_path, b"a standalone backup nobody else references").unwrap();
        let put_hash = storage::seal_and_store(&blob_store, &key, &put_path, 44).unwrap();
        registry.register(&put_hash).unwrap();

        // A dataset's current content.
        let current_path = dir.join("current-source");
        std::fs::write(&current_path, b"current dataset file content").unwrap();
        let current_hash = storage::seal_and_store(&blob_store, &key, &current_path, 29).unwrap();
        let manifest = DatasetManifest {
            dataset_name: "d".into(),
            version: 2,
            entries: vec![ManifestEntry { path: "f".into(), hash: current_hash, size: 29, mtime_unix: 0 }],
            signature_hex: None,
        };

        // An orphan: what USED to be this dataset's content before a
        // republish — still sitting in the blob store, referenced by
        // nothing anymore.
        let orphan_path = dir.join("orphan-source");
        std::fs::write(&orphan_path, b"stale superseded dataset content").unwrap();
        let orphan_hash = storage::seal_and_store(&blob_store, &key, &orphan_path, 33).unwrap();

        let live = collect_live_set(&blob_store, &key, &registry, std::iter::once(&manifest)).unwrap();
        assert!(live.contains(&put_hash));
        assert!(live.contains(&current_hash));
        assert!(!live.contains(&orphan_hash));

        // No grace period — every blob here is "old enough" by construction
        // for this test.
        let stats = sweep(&blob_store, &live, Duration::ZERO, false).unwrap();
        assert_eq!(stats.deleted, 1);
        assert!(blob_store.has(&put_hash), "a direct PUT must never be swept");
        assert!(blob_store.has(&current_hash), "current dataset content must never be swept");
        assert!(!blob_store.has(&orphan_hash), "unreferenced blob should have been reclaimed");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sweep_respects_min_age_grace_period() {
        let dir = temp_dir("grace");
        let blob_store = storage::BlobStore::new(dir.join("blobs")).unwrap();
        let key = [2u8; 32];
        let source = dir.join("source");
        std::fs::write(&source, b"freshly written, unreferenced, in-flight-looking blob").unwrap();
        let hash = storage::seal_and_store(&blob_store, &key, &source, 55).unwrap();

        let live = HashSet::new(); // nothing references it
        let stats = sweep(&blob_store, &live, Duration::from_secs(3600), false).unwrap();
        assert_eq!(stats.deleted, 0);
        assert_eq!(stats.kept_too_young, 1);
        assert!(blob_store.has(&hash), "a young orphan must survive the grace period");

        std::fs::remove_dir_all(&dir).ok();
    }
}
