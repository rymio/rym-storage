use crate::config::ClusterConfig;
use crate::dataset::DatasetManifest;
use crate::keys::KeyRecord;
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
    #[serde(with = "opt_bytes")]
    pub data: Option<Vec<u8>>,
}

/// Send blob data as a CBOR byte string. Serde's default for `Vec<u8>` is a
/// list of integers, which nearly doubles its size on the wire.
mod opt_bytes {
    use serde::{de::Visitor, Deserializer, Serialize, Serializer};

    struct Bytes<'a>(&'a [u8]);
    impl Serialize for Bytes<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(self.0)
        }
    }

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        v.as_deref().map(Bytes).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        struct BytesVisitor;
        impl Visitor<'_> for BytesVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a byte string")
            }
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(v)
            }
        }
        struct OptVisitor;
        impl<'de> Visitor<'de> for OptVisitor {
            type Value = Option<Vec<u8>>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an optional byte string")
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                d.deserialize_byte_buf(BytesVisitor).map(Some)
            }
        }
        d.deserialize_option(OptVisitor)
    }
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

/// "Store this, and tell me once you have." Answered only when the record and
/// every blob it names are on the receiver's disk — the sender counts the
/// answers before telling its client the write succeeded. The receiver pulls
/// the blobs over the blob protocol: libp2p caps a request at 1 MiB, too small
/// to push a chunk in.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicateRequest {
    pub record: KeyRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicateResponse {
    pub stored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum KeySyncRequest {
    /// "Here is a digest of each of my buckets; send me the records in the
    /// ones where yours differs."
    Digests { digests: Vec<u64>, start: usize },
    /// "Do you know this key?"
    Lookup { key: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum KeySyncResponse {
    Records { records: Vec<KeyRecord>, more: bool },
    Lookup { record: Option<KeyRecord> },
}
