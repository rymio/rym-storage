//! Named, expiring, replicated objects — the `/v1/keys/*` API.
//!
//! `/v1/objects` hands back a hash and keeps the object on the one node that
//! received it. That is not enough for an application that needs a file to
//! survive losing a server, so this adds a small replicated index on top of
//! the same blob store: `key -> KeyRecord`, held by every node, where a
//! record names every blob the object needs.
//!
//! This module is the local half: records on disk, which of two versions
//! wins, what is missing, what can be deleted. Talking to other nodes is
//! `replication.rs`.
//!
//! Conflicts are last-write-wins on `updated_ms`, with a total order behind
//! it so every node picks the same winner. That suits content-named uploads
//! (which never really conflict) and is NOT suitable for data where two
//! concurrent writers must both be heard — use a database for that.

use crate::storage::{self, BlobStore};
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

/// Records are grouped by key hash so two nodes can compare 256 numbers and
/// exchange only the groups that differ.
pub const BUCKETS: usize = 256;

/// How long blobs outlive the record that named them, so a download already
/// streaming them can finish.
const TRASH_GRACE_MS: u64 = 10 * 60 * 1000;

/// A tombstone must outlive every copy of the record it deletes, or a node
/// that was offline would bring the object back. Records stop being valid at
/// their own expiry, so this only has to cover an extension the deleting node
/// had not heard about.
const MIN_TOMBSTONE_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Refuse records from further in the future than this. Under
/// last-write-wins, one node with a badly wrong clock could otherwise write
/// records nobody can replace.
pub const MAX_CLOCK_SKEW_MS: u64 = 10 * 60 * 1000;

/// Whole buckets are added to a sync reply until it holds this many records,
/// which keeps it well under libp2p's 10 MiB response cap.
const MAX_SYNC_RECORDS: usize = 4000;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn is_valid_key(key: &str) -> bool {
    (1..=200).contains(&key.len())
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRecord {
    pub key: String,
    pub updated_ms: u64,
    /// A tombstone. Kept until `expires_ms` so the delete reaches nodes that
    /// were offline for it.
    pub deleted: bool,
    pub size: u64,
    /// 0 means never.
    pub expires_ms: u64,
    /// Keyed hash of the plaintext, so re-uploading the same bytes extends
    /// the existing object instead of storing them again. Keyed with the
    /// object key: a bare hash would let anyone holding a candidate file
    /// confirm whether it is stored here.
    pub content_tag: String,
    /// Every blob the object needs, root first. Listing them here means
    /// "is this complete?" is a few `stat` calls, not a decrypt.
    #[serde(with = "hex_hashes")]
    pub blobs: Vec<[u8; 32]>,
}

impl KeyRecord {
    pub fn expired(&self, now: u64) -> bool {
        self.expires_ms != 0 && self.expires_ms <= now
    }

    pub fn live(&self, now: u64) -> bool {
        !self.deleted && !self.expired(now)
    }

    pub fn root(&self) -> Option<[u8; 32]> {
        self.blobs.first().copied()
    }

    /// Total order, so any two nodes holding the same two records agree.
    fn wins_over(&self, other: &KeyRecord) -> bool {
        (self.updated_ms, self.deleted, &self.blobs, self.expires_ms)
            > (other.updated_ms, other.deleted, &other.blobs, other.expires_ms)
    }

    fn digest(&self) -> u64 {
        let mut h = blake3::Hasher::new();
        h.update(self.key.as_bytes());
        h.update(&[0, self.deleted as u8]);
        h.update(&self.updated_ms.to_le_bytes());
        h.update(&self.expires_ms.to_le_bytes());
        for b in &self.blobs {
            h.update(b);
        }
        u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap())
    }

    fn check(&self) -> Result<()> {
        if !is_valid_key(&self.key) {
            return Err(anyhow!("invalid key"));
        }
        if !self.deleted && self.blobs.is_empty() {
            return Err(anyhow!("record names no blobs"));
        }
        Ok(())
    }
}

mod hex_hashes {
    use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(v: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        v.iter().map(hex::encode).collect::<Vec<_>>().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|h| {
                hex::decode(h)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| D::Error::custom("blob hash must be 64 hex chars"))
            })
            .collect()
    }
}

struct Inner {
    buckets: Vec<HashMap<String, KeyRecord>>,
    /// XOR of the digests of each bucket's records, kept up to date.
    digests: Vec<u64>,
    /// Live keys with at least one blob not on this node's disk.
    incomplete: HashSet<String>,
    /// Blobs no record needs any more: hash -> when it was dropped.
    trash: HashMap<[u8; 32], u64>,
}

pub struct KeyStore {
    dir: PathBuf,
    blobs: Arc<BlobStore>,
    /// Held across check + disk write + index update. Separate from `inner`
    /// so reads never wait for an fsync.
    writer: Mutex<()>,
    inner: Mutex<Inner>,
}

fn bucket_of(key: &str) -> usize {
    blake3::hash(key.as_bytes()).as_bytes()[0] as usize
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl KeyStore {
    pub fn open(dir: impl Into<PathBuf>, blobs: Arc<BlobStore>, now: u64) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        let store = Self {
            dir,
            blobs,
            writer: Mutex::new(()),
            inner: Mutex::new(Inner {
                buckets: (0..BUCKETS).map(|_| HashMap::new()).collect(),
                digests: vec![0; BUCKETS],
                incomplete: HashSet::new(),
                trash: HashMap::new(),
            }),
        };
        for record in read_records(&store.dir)? {
            store.index(record, now);
        }
        Ok(store)
    }

    fn path_for(&self, key: &str) -> PathBuf {
        let h = blake3::hash(key.as_bytes()).to_hex();
        self.dir.join(&h[..2]).join(&h[..])
    }

    /// Put `record` in the in-memory index, replacing whatever was there.
    fn index(&self, record: KeyRecord, now: u64) {
        let complete = record.deleted || record.blobs.iter().all(|h| self.blobs.has(h));
        let b = bucket_of(&record.key);
        let mut guard = lock(&self.inner);
        let inner = &mut *guard;
        inner.digests[b] ^= record.digest();
        if record.deleted {
            // A tombstone keeps the list of what it deleted, so a restart
            // between the delete and the cleanup doesn't leak the blobs.
            inner.trash.extend(record.blobs.iter().map(|h| (*h, now)));
        } else {
            for h in &record.blobs {
                inner.trash.remove(h);
            }
        }
        if complete {
            inner.incomplete.remove(&record.key);
        } else {
            inner.incomplete.insert(record.key.clone());
        }
        if let Some(old) = inner.buckets[b].insert(record.key.clone(), record.clone()) {
            inner.digests[b] ^= old.digest();
            for h in old.blobs.iter().filter(|h| !record.blobs.contains(h)) {
                inner.trash.insert(*h, now);
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<KeyRecord> {
        lock(&self.inner).buckets[bucket_of(key)].get(key).cloned()
    }

    pub fn has_all_blobs(&self, record: &KeyRecord) -> bool {
        record.blobs.iter().all(|h| self.blobs.has(h))
    }

    /// Adopt `record` if it beats what this node has, durably. Returns
    /// whether it did.
    pub fn apply(&self, record: KeyRecord, now: u64) -> Result<bool> {
        record.check()?;
        if record.updated_ms > now + MAX_CLOCK_SKEW_MS {
            return Err(anyhow!("record is dated in the future — check the clocks on the cluster's servers"));
        }
        let _w = lock(&self.writer);
        let current = self.get(&record.key);
        if current.as_ref() == Some(&record) {
            return Ok(false);
        }
        if record.expired(now) || current.as_ref().is_some_and(|c| !record.wins_over(c)) {
            let keep = current.map(|c| if c.deleted { Vec::new() } else { c.blobs }).unwrap_or_default();
            let mut inner = lock(&self.inner);
            for h in record.blobs.iter().filter(|h| !keep.contains(h)) {
                inner.trash.entry(*h).or_insert(now);
            }
            return Ok(false);
        }
        let raw = toml::to_string(&record).context("serializing key record")?;
        crate::fsutil::write_private_atomic(&self.path_for(&record.key), raw.as_bytes())?;
        self.index(record, now);
        Ok(true)
    }

    /// Encrypt and store the file at `path` under `key`. `ttl_ms` of 0 means
    /// it never expires. Re-uploading identical bytes extends the expiry.
    pub fn put_file(&self, object_key: &[u8; 32], key: &str, path: &Path, size: u64, ttl_ms: u64) -> Result<KeyRecord> {
        let content_tag = keyed_hash_file(object_key, path)?;
        let now = now_ms();
        let current = self.get(key);
        let mut expires_ms = if ttl_ms == 0 { 0 } else { now + ttl_ms };
        let reusable = current.as_ref().filter(|c| {
            c.live(now) && c.size == size && c.content_tag == content_tag && self.has_all_blobs(c)
        });
        let blobs = match reusable {
            Some(c) => {
                if c.expires_ms == 0 || expires_ms == 0 {
                    expires_ms = 0;
                } else {
                    expires_ms = expires_ms.max(c.expires_ms);
                }
                c.blobs.clone()
            }
            None => storage::seal_and_list(&self.blobs, object_key, path, size)?,
        };
        let record = KeyRecord {
            key: key.to_string(),
            updated_ms: next_version(current.as_ref(), now),
            deleted: false,
            size,
            expires_ms,
            content_tag,
            blobs,
        };
        if self.apply(record.clone(), now)? {
            return Ok(record);
        }
        // Another write to the same key landed first and won.
        self.get(key).ok_or_else(|| anyhow!("write was superseded"))
    }

    /// Replace `key` with a tombstone. `None` if there is nothing to delete.
    pub fn delete(&self, key: &str) -> Result<Option<KeyRecord>> {
        let now = now_ms();
        let Some(current) = self.get(key).filter(|c| c.live(now)) else { return Ok(None) };
        let expires_ms = if current.expires_ms == 0 { 0 } else { current.expires_ms.max(now + MIN_TOMBSTONE_MS) };
        let tombstone = KeyRecord {
            updated_ms: next_version(Some(&current), now),
            deleted: true,
            expires_ms,
            ..current
        };
        self.apply(tombstone.clone(), now)?;
        Ok(Some(tombstone))
    }

    pub fn digests(&self) -> Vec<u64> {
        lock(&self.inner).digests.clone()
    }

    /// Records from every bucket whose digest differs from `theirs`, starting
    /// at bucket `start` so a capped reply doesn't always cover the same
    /// ones. The bool says whether there was more to send.
    pub fn records_differing(&self, theirs: &[u64], start: usize) -> (Vec<KeyRecord>, bool) {
        let inner = lock(&self.inner);
        let mut out = Vec::new();
        for i in 0..BUCKETS {
            let b = (start % BUCKETS + i) % BUCKETS;
            if theirs.get(b) == Some(&inner.digests[b]) {
                continue;
            }
            if out.len() >= MAX_SYNC_RECORDS {
                return (out, true);
            }
            out.extend(inner.buckets[b].values().cloned());
        }
        (out, false)
    }

    /// Live records still missing blobs. Also notices ones that have since
    /// been completed by an ordinary download.
    pub fn incomplete(&self, limit: usize, skip: &HashSet<String>) -> Vec<KeyRecord> {
        let keys: Vec<String> =
            lock(&self.inner).incomplete.iter().filter(|k| !skip.contains(*k)).take(limit).cloned().collect();
        let mut out = Vec::new();
        for key in keys {
            if !self.recheck(&key) {
                out.extend(self.get(&key));
            }
        }
        out
    }

    /// Re-evaluate whether `key` has all its blobs. Returns true if it does,
    /// or if it no longer needs any.
    pub fn recheck(&self, key: &str) -> bool {
        let complete = match self.get(key) {
            Some(r) if !r.deleted => self.has_all_blobs(&r),
            _ => true,
        };
        let mut inner = lock(&self.inner);
        if complete {
            inner.incomplete.remove(key);
        } else {
            inner.incomplete.insert(key.to_string());
        }
        complete
    }

    /// Drop expired records, and delete blobs dropped more than
    /// [TRASH_GRACE_MS] ago. Returns (records dropped, blobs deleted).
    pub fn purge(&self, now: u64) -> Result<(usize, usize)> {
        let _w = lock(&self.writer);
        let expired: Vec<KeyRecord> = lock(&self.inner)
            .buckets
            .iter()
            .flat_map(|b| b.values())
            .filter(|r| r.expired(now))
            .cloned()
            .collect();
        for r in &expired {
            match std::fs::remove_file(self.path_for(&r.key)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
            let b = bucket_of(&r.key);
            let mut inner = lock(&self.inner);
            inner.buckets[b].remove(&r.key);
            inner.digests[b] ^= r.digest();
            inner.incomplete.remove(&r.key);
            for h in &r.blobs {
                inner.trash.entry(*h).or_insert(now);
            }
        }
        let due: Vec<[u8; 32]> = {
            let mut inner = lock(&self.inner);
            let due: Vec<_> =
                inner.trash.iter().filter(|(_, t)| *t + TRASH_GRACE_MS <= now).map(|(h, _)| *h).collect();
            for h in &due {
                inner.trash.remove(h);
            }
            due
        };
        let mut deleted = 0;
        for h in &due {
            if self.blobs.has(h) {
                self.blobs.remove(h)?;
                deleted += 1;
            }
        }
        Ok((expired.len(), deleted))
    }

    /// Re-read every blob of every live record and check it against its hash.
    /// A damaged one is removed, which makes the normal repair fetch a good
    /// copy. Returns how many were damaged. `pause` between blobs keeps this
    /// out of the way of real traffic.
    pub fn scrub(&self, pause: std::time::Duration) -> Result<usize> {
        let keys: Vec<String> =
            lock(&self.inner).buckets.iter().flat_map(|b| b.values()).filter(|r| !r.deleted).map(|r| r.key.clone()).collect();
        let mut damaged = 0;
        for key in keys {
            let Some(record) = self.get(&key).filter(|r| !r.deleted) else { continue };
            for h in &record.blobs {
                if self.blobs.get(h)?.is_some_and(|data| blake3::hash(&data).as_bytes() != h) {
                    self.blobs.remove(h)?;
                    damaged += 1;
                }
                std::thread::sleep(pause);
            }
            self.recheck(&key);
        }
        Ok(damaged)
    }

    /// (live objects, objects still missing blobs).
    pub fn counts(&self, now: u64) -> (usize, usize) {
        let inner = lock(&self.inner);
        let live = inner.buckets.iter().flat_map(|b| b.values()).filter(|r| r.live(now)).count();
        (live, inner.incomplete.len())
    }
}

fn next_version(current: Option<&KeyRecord>, now: u64) -> u64 {
    now.max(current.map_or(0, |c| c.updated_ms + 1))
}

/// Every blob a stored record still needs, for garbage collection. Reads the
/// directory rather than an open store because `gc` runs as its own process.
/// Errors out on an unreadable record: guessing would mean deleting blobs
/// that may be needed.
pub fn referenced_blobs(dir: &Path) -> Result<HashSet<[u8; 32]>> {
    Ok(read_records(dir)?.into_iter().filter(|r| !r.deleted).flat_map(|r| r.blobs).collect())
}

fn read_records(dir: &Path) -> Result<Vec<KeyRecord>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for shard in std::fs::read_dir(dir)? {
        let shard = shard?;
        if !shard.file_type()?.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(shard.path())? {
            let path = entry?.path();
            // Leftover temp files start with a dot (see fsutil).
            if path.file_name().and_then(|n| n.to_str()).is_none_or(|n| n.starts_with('.')) {
                continue;
            }
            let raw = match std::fs::read_to_string(&path) {
                Ok(raw) => raw,
                // Purged by a running node while `gc` was listing.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
            };
            out.push(toml::from_str(&raw).with_context(|| format!("parsing key record {}", path.display()))?);
        }
    }
    Ok(out)
}

fn keyed_hash_file(key: &[u8; 32], path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = blake3::Hasher::new_keyed(key);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(hasher.finalize().to_hex().to_string());
        }
        hasher.update(&buf[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [9; 32];
    const HOUR: u64 = 3_600_000;

    struct Node {
        dir: PathBuf,
        blobs: Arc<BlobStore>,
        keys: KeyStore,
    }

    fn node() -> Node {
        let dir = std::env::temp_dir().join(format!("rym-keys-{}-{}", std::process::id(), rand::random::<u64>()));
        let blobs = Arc::new(BlobStore::new(dir.join("blobs")).unwrap());
        let keys = KeyStore::open(dir.join("keys"), blobs.clone(), now_ms()).unwrap();
        Node { dir, blobs, keys }
    }

    impl Node {
        fn put(&self, key: &str, data: &[u8], ttl: u64) -> KeyRecord {
            let src = self.dir.join(format!("src-{}", rand::random::<u64>()));
            std::fs::write(&src, data).unwrap();
            self.keys.put_file(&KEY, key, &src, data.len() as u64, ttl).unwrap()
        }
        fn reopen(&mut self) {
            self.keys = KeyStore::open(self.dir.join("keys"), self.blobs.clone(), now_ms()).unwrap();
        }
    }

    impl Drop for Node {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    #[test]
    fn records_survive_reopening() {
        let mut n = node();
        let r = n.put("media.a", b"hello", HOUR);
        n.reopen();
        assert_eq!(n.keys.get("media.a"), Some(r));
        assert_eq!(n.keys.counts(now_ms()), (1, 0));
    }

    #[test]
    fn a_large_object_lists_its_root_and_every_chunk() {
        let n = node();
        let r = n.put("big", &vec![7u8; storage::CHUNK_SIZE * 2 + 5], HOUR);
        assert_eq!(r.blobs.len(), 4);
        assert!(n.keys.has_all_blobs(&r));
    }

    #[test]
    fn uploading_the_same_bytes_again_extends_the_expiry_without_storing_them_twice() {
        let n = node();
        let first = n.put("k", b"same", HOUR);
        let again = n.put("k", b"same", 2 * HOUR);
        assert_eq!(again.blobs, first.blobs);
        assert!(again.expires_ms > first.expires_ms);
        // A shorter TTL must not cut an existing one short.
        assert_eq!(n.put("k", b"same", 1).expires_ms, again.expires_ms);
        assert_ne!(n.put("k", b"other", HOUR).blobs, first.blobs);
    }

    #[test]
    fn the_same_winner_is_chosen_whatever_order_records_arrive_in() {
        let src = node();
        let old = src.put("k", b"one", HOUR);
        let new = src.put("k", b"two", HOUR);
        let tomb = src.keys.delete("k").unwrap().unwrap();
        for order in [[&old, &new, &tomb], [&tomb, &new, &old], [&new, &tomb, &old]] {
            let n = node();
            for r in order {
                n.keys.apply(r.clone(), now_ms()).unwrap();
            }
            assert_eq!(n.keys.get("k").as_ref(), Some(&tomb));
            assert_eq!(n.keys.digests(), src.keys.digests());
        }
    }

    #[test]
    fn expired_records_are_dropped_and_their_blobs_deleted_after_the_grace_period() {
        let n = node();
        let r = n.put("k", b"bye", HOUR);
        let after = r.expires_ms + 1;
        assert!(!r.live(after));
        assert_eq!(n.keys.purge(after).unwrap(), (1, 0));
        assert!(n.blobs.has(&r.blobs[0]), "a download in progress still needs it");
        assert_eq!(n.keys.purge(after + TRASH_GRACE_MS).unwrap(), (0, 1));
        assert!(!n.blobs.has(&r.blobs[0]));
        assert_eq!(n.keys.digests(), vec![0; BUCKETS]);
        // A peer that hasn't purged yet must not hand it back.
        assert!(!n.keys.apply(r, after).unwrap());
    }

    #[test]
    fn deleting_removes_the_blobs_even_across_a_restart() {
        let mut n = node();
        let r = n.put("k", b"secret", HOUR);
        assert!(n.keys.delete("k").unwrap().is_some());
        assert!(n.keys.delete("k").unwrap().is_none());
        n.reopen();
        n.keys.purge(now_ms() + TRASH_GRACE_MS + 1000).unwrap();
        assert!(!n.blobs.has(&r.blobs[0]));
        assert!(n.keys.get("k").unwrap().deleted, "the tombstone itself must remain");
    }

    #[test]
    fn a_newer_record_rescues_blobs_an_older_delete_had_dropped() {
        let n = node();
        let r = n.put("k", b"x", HOUR);
        let tomb = n.keys.delete("k").unwrap().unwrap();
        // Another node extended the same object after our delete.
        let refreshed = KeyRecord { updated_ms: tomb.updated_ms + 1, ..r.clone() };
        assert!(n.keys.apply(refreshed, now_ms() + 1000).unwrap());
        n.keys.purge(now_ms() + TRASH_GRACE_MS + 5000).unwrap();
        assert!(n.blobs.has(&r.blobs[0]));
    }

    #[test]
    fn records_from_the_far_future_are_refused() {
        let n = node();
        let mut r = n.put("k", b"x", 0);
        r.updated_ms = now_ms() + MAX_CLOCK_SKEW_MS + 60_000;
        assert!(n.keys.apply(r, now_ms()).is_err());
    }

    #[test]
    fn sync_sends_only_what_differs_and_reports_missing_blobs() {
        let (a, b) = (node(), node());
        for i in 0..20 {
            a.put(&format!("k{i}"), &[i], HOUR);
        }
        let (records, more) = a.keys.records_differing(&b.keys.digests(), 200);
        assert_eq!((records.len(), more), (20, false));
        for r in records {
            assert!(b.keys.apply(r, now_ms()).unwrap());
        }
        assert_eq!(b.keys.counts(now_ms()), (20, 20), "b has the records but none of the data");
        assert_eq!(b.keys.incomplete(5, &HashSet::new()).len(), 5);
        assert!(a.keys.records_differing(&b.keys.digests(), 0).0.is_empty());
    }

    #[test]
    fn scrub_removes_a_damaged_blob_so_it_gets_repaired() {
        let n = node();
        let r = n.put("k", b"precious", HOUR);
        assert_eq!(n.keys.scrub(std::time::Duration::ZERO).unwrap(), 0);
        std::fs::write(n.dir.join("blobs").join(hex::encode(r.blobs[0])), b"rotten").unwrap();
        assert_eq!(n.keys.scrub(std::time::Duration::ZERO).unwrap(), 1);
        assert_eq!(n.keys.incomplete(10, &HashSet::new()), vec![r]);
    }

    #[test]
    fn key_names_are_restricted() {
        assert!(is_valid_key("media.0123abcDEF_-:x"));
        for bad in ["", "a/b", "a b", "é", &"x".repeat(201)] {
            assert!(!is_valid_key(bad), "{bad:?}");
        }
    }
}
