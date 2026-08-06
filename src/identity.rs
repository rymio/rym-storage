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
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(path, &bytes).with_context(|| format!("writing {}", path.display()))?;
        Ok(kp)
    }
}

/// Load or generate the cluster admin ed25519 signing key. Whoever holds
/// this file can mint valid config updates (add/remove peers, rotate the
/// swarm key). Keep it off the storage nodes themselves in a real
/// deployment — it only needs to exist wherever you run `rym-storage init`
/// / `rym-storage add-peer`.
pub fn load_or_generate_admin_key(path: &Path) -> Result<ed25519_dalek::SigningKey> {
    use ed25519_dalek::SigningKey;
    if path.exists() {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .context("admin key file must be exactly 32 bytes")?;
        Ok(SigningKey::from_bytes(&arr))
    } else {
        let key = SigningKey::generate(&mut rand::rngs::OsRng);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(path, key.to_bytes()).with_context(|| format!("writing {}", path.display()))?;
        Ok(key)
    }
}
