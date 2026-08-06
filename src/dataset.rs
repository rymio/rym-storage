//! Replicated datasets — a named, path-structured set of files kept in
//! sync across the cluster, layered on top of the content-addressed blob
//! store. See README's "Dataset replication" section for the full design.
//!
//! A `DatasetManifest` is the mutable, versioned pointer: it maps logical
//! paths to content hashes already sitting in the (existing, unmodified)
//! blob store. It's signed by a per-dataset writer key — not the cluster
//! admin key — and gossiped between nodes the same way `ClusterConfig` is
//! (see `protocol::DatasetSyncRequest`/`DatasetSyncResponse` and the
//! `dataset_sync` behaviour in `main.rs`), so frequent data-plane updates
//! never need the admin key involved. The admin key only authorizes *which*
//! datasets exist and *whose* signature counts for them — once, at
//! `add-dataset` time — not each individual update after that.

use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// One file's current state within a dataset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Logical path within the dataset, e.g. "sigsau.db".
    pub path: String,
    /// blake3 hash of the *ciphertext* already stored in this node's blob
    /// store (or a peer's) — same content-addressing scheme as everything
    /// else here, see `storage.rs`.
    pub hash: [u8; 32],
    pub size: u64,
    pub mtime_unix: u64,
}

/// The current state of a whole dataset: every file it contains, as of
/// `version`. Unlike `ClusterConfig`, this does NOT carry its own verify
/// key — the trust anchor lives in the corresponding `DatasetDescriptor`
/// in `ClusterConfig.datasets`, which the admin registered separately (see
/// module docs). That indirection is what stops a compromised writer key
/// for one dataset from being usable to forge manifests for another.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatasetManifest {
    pub dataset_name: String,
    pub version: u64,
    pub entries: Vec<ManifestEntry>,
    #[serde(default)]
    pub signature_hex: Option<String>,
}

impl DatasetManifest {
    pub fn new(dataset_name: String) -> Self {
        Self {
            dataset_name,
            version: 0,
            entries: Vec::new(),
            signature_hex: None,
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading dataset manifest at {}", path.display()))?;
        toml::from_str(&raw).context("parsing dataset manifest TOML")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let raw = toml::to_string_pretty(self).context("serializing dataset manifest")?;
        crate::fsutil::write_private_atomic(path, raw.as_bytes())
            .with_context(|| format!("writing dataset manifest to {}", path.display()))
    }

    fn signable_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.signature_hex = None;
        toml::to_string(&unsigned)
            .expect("DatasetManifest always serializes")
            .into_bytes()
    }

    pub fn sign(&mut self, writer_key: &SigningKey) {
        let bytes = self.signable_bytes();
        let sig: Signature = writer_key.sign(&bytes);
        self.signature_hex = Some(hex::encode(sig.to_bytes()));
    }

    /// Verify this manifest's signature against a dataset's registered
    /// writer key (from `ClusterConfig::dataset_writer_key` — passed in
    /// rather than embedded, see module docs).
    pub fn verify(&self, writer_verify_key_hex: &str) -> Result<()> {
        let sig_hex = self
            .signature_hex
            .as_ref()
            .ok_or_else(|| anyhow!("dataset manifest has no signature"))?;
        let sig_bytes = hex::decode(sig_hex).context("bad signature hex")?;
        let sig = Signature::from_slice(&sig_bytes).context("malformed signature")?;

        let vk_bytes = hex::decode(writer_verify_key_hex).context("bad writer verify key hex")?;
        let vk = VerifyingKey::from_bytes(
            vk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("writer verify key must be 32 bytes"))?,
        )
        .context("bad writer verify key")?;

        let bytes = self.signable_bytes();
        vk.verify(&bytes, &sig).context("dataset manifest signature invalid")
    }

    /// Adopt `incoming` if it's for the same dataset, verifies against
    /// `writer_verify_key_hex`, and is newer than `self`. Mirrors
    /// `ClusterConfig::merge_incoming`, just with the verify key supplied
    /// by the caller instead of read from the incoming value itself.
    pub fn merge_incoming(&mut self, incoming: DatasetManifest, writer_verify_key_hex: &str) -> Result<bool> {
        if incoming.dataset_name != self.dataset_name {
            return Err(anyhow!(
                "manifest is for dataset '{}', expected '{}'",
                incoming.dataset_name,
                self.dataset_name
            ));
        }
        incoming.verify(writer_verify_key_hex)?;
        if incoming.version > self.version {
            *self = incoming;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}
