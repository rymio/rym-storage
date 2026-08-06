use crate::config::ClusterConfig;
use crate::dataset::DatasetManifest;
use serde::{Deserialize, Serialize};

/// "Give me the object stored under this content hash." Hash is blake3 of
/// the *ciphertext* (see storage.rs), so a peer serving the blob never
/// needs to see plaintext to serve it correctly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobRequest {
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobResponse {
    /// None if this node doesn't have the blob.
    pub data: Option<Vec<u8>>,
}

/// Config replication request: "here's the config version I'm on, send me
/// yours if it's newer." Nodes gossip this on connect and periodically, so
/// an `add-peer` done against any single node eventually reaches everyone
/// without needing DHT discovery — the static peer list itself is what's
/// being kept in sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSyncRequest {
    pub our_version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSyncResponse {
    /// Some(cfg) if the responder's version is newer than `our_version`.
    pub newer_config: Option<ClusterConfig>,
}

/// Same idea as `ConfigSyncRequest`, scoped to one dataset (see
/// `dataset.rs`). Sent once per known dataset, per peer, on connect and
/// periodically — a node with no datasets registered sends none of these.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatasetSyncRequest {
    pub dataset_name: String,
    pub our_version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatasetSyncResponse {
    /// Some(manifest) if the responder's version for this dataset is newer
    /// than `our_version`.
    pub newer_manifest: Option<DatasetManifest>,
}
