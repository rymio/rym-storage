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

    pub fn has(&self, hash: &[u8; 32]) -> bool {
        self.path_for(hash).exists()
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
    store.put_ciphertext(&root_ct)
}

#[allow(dead_code)]
fn _touch(_: &Path) {}
