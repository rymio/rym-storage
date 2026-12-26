use anyhow::{anyhow, Context, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Root directory blobs are stored under, one file per content hash.
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn path_for(&self, hash: &[u8; 32]) -> PathBuf {
        self.root.join(hex::encode(hash))
    }

    pub fn get(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let p = self.path_for(hash);
        if !p.exists() {
            return Ok(None);
        }
        Ok(Some(std::fs::read(p)?))
    }

    pub fn put_ciphertext(&self, ciphertext: &[u8]) -> Result<[u8; 32]> {
        let hash = *blake3::hash(ciphertext).as_bytes();
        // Atomic (temp file + rename), like every other on-disk write in
        // this codebase — a crash mid-write must never leave a blob whose
        // filename (the correct full-content hash) doesn't match its
        // truncated on-disk bytes, which would otherwise fail decryption
        // permanently and silently the next time this hash is read.
        crate::fsutil::write_private_atomic(&self.path_for(&hash), ciphertext)?;
        Ok(hash)
    }

    /// Store a blob received from a peer, if it really is the one asked for.
    /// Returns false, storing nothing, if it isn't.
    pub fn put_expected(&self, hash: &[u8; 32], ciphertext: &[u8]) -> Result<bool> {
        if blake3::hash(ciphertext).as_bytes() != hash {
            return Ok(false);
        }
        self.put_ciphertext(ciphertext)?;
        Ok(true)
    }

    pub fn has(&self, hash: &[u8; 32]) -> bool {
        self.path_for(hash).exists()
    }

    /// Every blob hash currently on disk — the sweep side of mark-and-sweep
    /// GC (see `gc.rs`). Filenames are exactly `hex::encode(hash)` (see
    /// `path_for`), so anything that doesn't parse as one is silently
    /// skipped rather than treated as a blob (e.g. a stray file dropped in
    /// by hand).
    pub fn list_hashes(&self) -> Result<Vec<[u8; 32]>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else { continue };
            let Ok(bytes) = hex::decode(&name) else { continue };
            let Ok(hash) = bytes.try_into() else { continue };
            out.push(hash);
        }
        Ok(out)
    }

    /// Size and last-modified time of a blob, if present — GC uses the mtime
    /// as a grace-period guard (see `gc.rs::sweep`) so a blob written by an
    /// in-flight PUT/publish can't be swept before whatever's writing it has
    /// had a chance to register it as reachable.
    pub fn blob_meta(&self, hash: &[u8; 32]) -> Result<Option<(u64, std::time::SystemTime)>> {
        match std::fs::metadata(self.path_for(hash)) {
            Ok(m) => Ok(Some((m.len(), m.modified()?))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// (blob count, total bytes on disk) — the whole point of `gc`/
    /// `--gc-interval` is to keep this from growing forever; this is how an
    /// operator actually sees whether that's working, via `/metrics` (see
    /// `metrics.rs`) rather than SSHing in to run `du`.
    pub fn stats(&self) -> Result<(usize, u64)> {
        let mut count = 0usize;
        let mut bytes = 0u64;
        for hash in self.list_hashes()? {
            if let Some((size, _)) = self.blob_meta(&hash)? {
                count += 1;
                bytes += size;
            }
        }
        Ok((count, bytes))
    }

    /// Delete a blob. Idempotent — removing an already-absent blob is not
    /// an error, since GC and a concurrent fetch racing to conclude the same
    /// blob is unneeded is a normal outcome, not a bug.
    pub fn remove(&self, hash: &[u8; 32]) -> Result<()> {
        match std::fs::remove_file(self.path_for(hash)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Encrypt `plaintext` under `key` (the cluster/sync-group symmetric key —
/// see README for the "one key per sync group" vs "per-object wrapped key"
/// tradeoff). Nonce is random and prepended to the returned ciphertext, so
/// the ciphertext blob is self-contained and its hash can serve as the
/// content address.
pub fn encrypt_object(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|e| anyhow!("bad key: {e}"))?;
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| anyhow!("encryption failed: {e}"))?;
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_object(key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < 24 {
        return Err(anyhow!("ciphertext too short to contain a nonce"));
    }
    let (nonce_bytes, ct) = sealed.split_at(24);
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|e| anyhow!("bad key: {e}"))?;
    let nonce = XNonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, ct)
        .map_err(|e| anyhow!("decryption failed (wrong key or tampered blob): {e}"))
}

/// Chunk size for objects too big to store as a single blob. Chosen to sit
/// comfortably under `RESPONSE_SIZE_MAXIMUM` (10MiB) in the vendored
/// `libp2p-request-response` cbor codec — that constant isn't configurable
/// through the `request_response::cbor::Behaviour` type this codebase uses,
/// so any single blob sent over the network (the blob-fetch protocol, and
/// eventually the dataset materializer) must stay under it regardless of
/// how big the object it's part of is. 4MiB leaves generous headroom for
/// AEAD/nonce/cbor framing overhead.
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// What a stored object's root blob decrypts to. Every object PUT through
/// this store — regardless of size — is represented as one small root blob
/// (`Inline` if it fits in one chunk, or `Chunked` naming the ordered list
/// of separately-stored chunk blobs otherwise) plus, for `Chunked`, the
/// chunk blobs themselves (each an ordinary encrypted blob no different
/// from what `Inline` used to store directly). This keeps every blob ever
/// requested over the network — root or chunk — under `CHUNK_SIZE`, while
/// leaving small objects a single round trip: fetch the root, see `Inline`,
/// done.
pub enum Envelope {
    Inline(Vec<u8>),
    Chunked { total_size: u64, chunk_hashes: Vec<[u8; 32]> },
}

fn encode_envelope(env: &Envelope) -> Vec<u8> {
    match env {
        Envelope::Inline(data) => {
            let mut buf = Vec::with_capacity(1 + data.len());
            buf.push(0u8);
            buf.extend_from_slice(data);
            buf
        }
        Envelope::Chunked { total_size, chunk_hashes } => {
            let mut buf = Vec::with_capacity(13 + chunk_hashes.len() * 32);
            buf.push(1u8);
            buf.extend_from_slice(&total_size.to_le_bytes());
            buf.extend_from_slice(&(chunk_hashes.len() as u32).to_le_bytes());
            for h in chunk_hashes {
                buf.extend_from_slice(h);
            }
            buf
        }
    }
}

pub fn decode_envelope(bytes: &[u8]) -> Result<Envelope> {
    match bytes.first() {
        Some(0) => Ok(Envelope::Inline(bytes[1..].to_vec())),
        Some(1) => {
            if bytes.len() < 13 {
                return Err(anyhow!("truncated chunked object envelope"));
            }
            let total_size = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
            let count = u32::from_le_bytes(bytes[9..13].try_into().unwrap()) as usize;
            if bytes.len() != 13 + count * 32 {
                return Err(anyhow!("chunked object envelope has the wrong length for its chunk count"));
            }
            let chunk_hashes = bytes[13..]
                .chunks_exact(32)
                .map(|c| c.try_into().unwrap())
                .collect();
            Ok(Envelope::Chunked { total_size, chunk_hashes })
        }
        _ => Err(anyhow!("unrecognized object envelope tag")),
    }
}

/// Read the root blob for `hash`, if present locally, and decode it — the
/// bounded, cheap half of resolving a GET (see `Envelope`). `None` means
/// this node doesn't have the object at all (yet).
pub fn read_root_envelope(store: &BlobStore, key: &[u8; 32], hash: &[u8; 32]) -> Result<Option<Envelope>> {
    let Some(root_ct) = store.get(hash)? else {
        return Ok(None);
    };
    let envelope_bytes = decrypt_object(key, &root_ct)?;
    Ok(Some(decode_envelope(&envelope_bytes)?))
}

/// Read a fully-local object (root + every chunk, if `Chunked`) and write it
/// to `dest`, atomically (temp file in the same directory, then rename —
/// same pattern as `fsutil::write_private_atomic`, owner-only permissions)
/// and one chunk at a time rather than assembling the whole thing in memory
/// first — used by the dataset materializer (see main.rs) to keep a
/// multi-gigabyte replicated file's memory footprint bounded the same way
/// PUT/GET already are (see "Object chunking & streaming" in the README).
/// Caller must have already confirmed `hash` (and every chunk it names) is
/// present in `store` — this returns an error if anything's missing rather
/// than trying to fetch it, since fetching needs network access this
/// function doesn't have.
pub fn materialize_to_path(store: &BlobStore, key: &[u8; 32], hash: &[u8; 32], dest: &Path) -> Result<()> {
    let envelope = read_root_envelope(store, key, hash)?
        .ok_or_else(|| anyhow!("object {} not present locally", hex::encode(hash)))?;

    let dir = dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp_path = dir.join(format!(
        ".{}.materializing.{}",
        dest.file_name().and_then(|n| n.to_str()).unwrap_or("object"),
        std::process::id()
    ));

    let mut open_options = std::fs::OpenOptions::new();
    open_options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_options.mode(0o600);
    }
    let write_result = (|| -> Result<()> {
        let mut file = open_options
            .open(&tmp_path)
            .with_context(|| format!("creating {}", tmp_path.display()))?;
        match envelope {
            Envelope::Inline(data) => file.write_all(&data)?,
            Envelope::Chunked { chunk_hashes, .. } => {
                for h in &chunk_hashes {
                    let ct = store
                        .get(h)?
                        .ok_or_else(|| anyhow!("chunk {} unexpectedly missing", hex::encode(h)))?;
                    let pt = decrypt_object(key, &ct)?;
                    file.write_all(&pt)?;
                }
            }
        }
        file.flush()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    std::fs::rename(&tmp_path, dest)
        .with_context(|| format!("renaming {} into place at {}", tmp_path.display(), dest.display()))
}

/// Encrypt+store an object whose `size` bytes of plaintext already live on
/// disk at `path`, splitting it into `CHUNK_SIZE` pieces (each stored as its
/// own blob) if it doesn't fit in one. Reads and encrypts one chunk at a
/// time rather than pulling the whole plaintext into memory first — bounds
/// peak memory to about one chunk regardless of the object's total size, so
/// a multi-gigabyte PUT or `dataset-publish` doesn't need gigabytes of free
/// RAM to seal. Returns the hash of the root blob — the same hash callers
/// use for everything (GET, dataset manifest entries, ...) whether or not
/// the object ended up chunked underneath.
pub fn seal_and_store(store: &BlobStore, key: &[u8; 32], path: &Path, size: u64) -> Result<[u8; 32]> {
    Ok(seal_and_list(store, key, path, size)?[0])
}

/// [seal_and_store], returning every blob written: the root first, then any
/// chunks.
pub fn seal_and_list(store: &BlobStore, key: &[u8; 32], path: &Path, size: u64) -> Result<Vec<[u8; 32]>> {
    let mut file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let envelope = if size as usize <= CHUNK_SIZE {
        let mut buf = Vec::with_capacity(size as usize);
        file.read_to_end(&mut buf)?;
        Envelope::Inline(buf)
    } else {
        let mut chunk_hashes = Vec::with_capacity((size as usize / CHUNK_SIZE) + 1);
        loop {
            let mut buf = Vec::with_capacity(CHUNK_SIZE);
            (&mut file).take(CHUNK_SIZE as u64).read_to_end(&mut buf)?;
            if buf.is_empty() {
                break;
            }
            let short_read = buf.len() < CHUNK_SIZE; // hit EOF mid-chunk: this was the last one
            let ct = encrypt_object(key, &buf)?;
            chunk_hashes.push(store.put_ciphertext(&ct)?);
            if short_read {
                break;
            }
        }
        Envelope::Chunked { total_size: size, chunk_hashes }
    };
    let root_ct = encrypt_object(key, &encode_envelope(&envelope))?;
    let mut blobs = vec![store.put_ciphertext(&root_ct)?];
    if let Envelope::Chunked { chunk_hashes, .. } = envelope {
        blobs.extend(chunk_hashes);
    }
    Ok(blobs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rym-storage-test-{name}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = [3u8; 32];
        let plaintext = b"round trip me".to_vec();
        let sealed = encrypt_object(&key, &plaintext).unwrap();
        assert_eq!(decrypt_object(&key, &sealed).unwrap(), plaintext);
    }

    #[test]
    fn decrypt_rejects_tampered_ciphertext() {
        let key = [4u8; 32];
        let mut sealed = encrypt_object(&key, b"secret").unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0xFF; // flip a bit in the AEAD tag/ciphertext
        assert!(decrypt_object(&key, &sealed).is_err());
    }

    #[test]
    fn decrypt_rejects_wrong_key() {
        let sealed = encrypt_object(&[5u8; 32], b"secret").unwrap();
        assert!(decrypt_object(&[6u8; 32], &sealed).is_err());
    }

    #[test]
    fn envelope_roundtrip_inline_and_chunked() {
        let inline = Envelope::Inline(vec![1, 2, 3]);
        match decode_envelope(&encode_envelope(&inline)).unwrap() {
            Envelope::Inline(v) => assert_eq!(v, vec![1, 2, 3]),
            _ => panic!("expected Inline"),
        }

        let chunked = Envelope::Chunked { total_size: 9_000_000, chunk_hashes: vec![[7u8; 32], [8u8; 32]] };
        match decode_envelope(&encode_envelope(&chunked)).unwrap() {
            Envelope::Chunked { total_size, chunk_hashes } => {
                assert_eq!(total_size, 9_000_000);
                assert_eq!(chunk_hashes, vec![[7u8; 32], [8u8; 32]]);
            }
            _ => panic!("expected Chunked"),
        }
    }

    #[test]
    fn decode_envelope_rejects_truncated_and_unknown_tag() {
        assert!(decode_envelope(&[]).is_err());
        assert!(decode_envelope(&[9]).is_err()); // unknown tag
        assert!(decode_envelope(&[1, 0, 0]).is_err()); // tag 1 (Chunked) but truncated
    }

    #[test]
    fn seal_and_materialize_roundtrip_small_object() {
        let dir = temp_dir("small");
        let store = BlobStore::new(dir.join("blobs")).unwrap();
        let key = [1u8; 32];

        let src = dir.join("src.txt");
        let content = b"a small object well under the chunk size";
        std::fs::write(&src, content).unwrap();

        let hash = seal_and_store(&store, &key, &src, content.len() as u64).unwrap();
        match read_root_envelope(&store, &key, &hash).unwrap().unwrap() {
            Envelope::Inline(_) => {}
            Envelope::Chunked { .. } => panic!("small object should be stored Inline"),
        }

        let dest = dir.join("restored.txt");
        materialize_to_path(&store, &key, &hash, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), content);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The whole point of chunking (see `CHUNK_SIZE`'s doc comment): an
    /// object bigger than one chunk must round-trip byte-for-byte through
    /// seal_and_store -> materialize_to_path, landing on an exact chunk
    /// boundary being the trickiest case (off-by-one in the "was that the
    /// last chunk" check would corrupt or truncate the object).
    #[test]
    fn seal_and_materialize_roundtrip_chunked_object_on_exact_boundary() {
        let dir = temp_dir("chunked");
        let store = BlobStore::new(dir.join("blobs")).unwrap();
        let key = [2u8; 32];

        let size = CHUNK_SIZE * 2; // exactly two chunks, no remainder
        let mut content = vec![0u8; size];
        for (i, b) in content.iter_mut().enumerate() {
            *b = (i % 251) as u8; // cheap deterministic non-uniform pattern
        }
        let src = dir.join("src.bin");
        std::fs::write(&src, &content).unwrap();

        let hash = seal_and_store(&store, &key, &src, size as u64).unwrap();
        match read_root_envelope(&store, &key, &hash).unwrap().unwrap() {
            Envelope::Chunked { total_size, chunk_hashes } => {
                assert_eq!(total_size, size as u64);
                assert_eq!(chunk_hashes.len(), 2);
            }
            Envelope::Inline(_) => panic!("large object should be stored Chunked"),
        }

        let dest = dir.join("restored.bin");
        materialize_to_path(&store, &key, &hash, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), content);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn blob_store_list_meta_remove() {
        let dir = temp_dir("blobstore");
        let store = BlobStore::new(dir.join("blobs")).unwrap();
        let hash = store.put_ciphertext(b"some ciphertext bytes").unwrap();

        assert!(store.has(&hash));
        assert_eq!(store.list_hashes().unwrap(), vec![hash]);
        let (size, _mtime) = store.blob_meta(&hash).unwrap().unwrap();
        assert_eq!(size, "some ciphertext bytes".len() as u64);

        store.remove(&hash).unwrap();
        assert!(!store.has(&hash));
        assert!(store.list_hashes().unwrap().is_empty());
        assert!(store.blob_meta(&hash).unwrap().is_none());
        store.remove(&hash).unwrap(); // idempotent, not an error

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn blob_store_stats_counts_and_sums() {
        let dir = temp_dir("stats");
        let store = BlobStore::new(dir.join("blobs")).unwrap();
        assert_eq!(store.stats().unwrap(), (0, 0));

        store.put_ciphertext(b"aaaaa").unwrap();
        store.put_ciphertext(b"bbb").unwrap();
        let (count, bytes) = store.stats().unwrap();
        assert_eq!(count, 2);
        assert_eq!(bytes, 8);

        std::fs::remove_dir_all(&dir).ok();
    }
}
