use anyhow::{anyhow, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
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
        std::fs::write(self.path_for(&hash), ciphertext)?;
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

/// Convenience: encrypt a plaintext object and store it, returning the
/// content hash it's now addressable by.
pub fn seal_and_store(store: &BlobStore, key: &[u8; 32], plaintext: &[u8]) -> Result<[u8; 32]> {
    let ct = encrypt_object(key, plaintext)?;
    store.put_ciphertext(&ct)
}

pub fn fetch_and_open(store: &BlobStore, key: &[u8; 32], hash: &[u8; 32]) -> Result<Vec<u8>> {
    let ct = store
        .get(hash)?
        .ok_or_else(|| anyhow!("blob not present locally"))?;
    decrypt_object(key, &ct)
}

#[allow(dead_code)]
fn _touch(_: &Path) {}
