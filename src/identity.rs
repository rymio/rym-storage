use anyhow::{Context, Result};
use libp2p::identity::Keypair;
use std::path::Path;

/// Load this node's persistent libp2p identity keypair from disk, or
/// generate + save a new one on first run. This is the key libp2p uses to
/// derive the node's PeerId and to authenticate the Noise handshake — it's
/// separate from the cluster admin key in config.rs, which authorizes
/// *config changes*, not network identity.
pub fn load_or_generate_node_key(path: &Path) -> Result<Keypair> {
    if path.exists() {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Keypair::from_protobuf_encoding(&bytes).context("decoding node identity key")
    } else {
        let kp = Keypair::generate_ed25519();
        let bytes = kp.to_protobuf_encoding().context("encoding node identity key")?;
        crate::fsutil::write_private_atomic(path, &bytes)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(kp)
    }
}

/// Load or generate an ed25519 signing key at `path`. Used for two distinct
/// roles that share nothing but the key shape: the cluster admin key
/// (mints config updates — add/remove peers, register datasets) and
/// per-dataset writer keys (mint manifest updates for one dataset — see
/// `dataset.rs`). Whoever holds the file can sign whatever that specific
/// key is registered to authorize; keep each off nodes that don't need it.
pub fn load_or_generate_signing_key(path: &Path) -> Result<ed25519_dalek::SigningKey> {
    use ed25519_dalek::SigningKey;
    if path.exists() {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .context("signing key file must be exactly 32 bytes")?;
        Ok(SigningKey::from_bytes(&arr))
    } else {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        crate::fsutil::write_private_atomic(path, &key.to_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(key)
    }
}
