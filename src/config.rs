use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// A single known peer in the static peer list (no DHT discovery — every
/// node is told about every other node up front, via this config).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerEntry {
    /// libp2p PeerId, base58 encoded (as printed by `PeerId::to_string()`).
    pub peer_id: String,
    /// Dialable multiaddr, e.g. "/ip4/10.0.0.5/tcp/4001"
    pub addr: String,
}

/// A registered replicated dataset (see `dataset.rs`). Admin-authorized,
/// like a peer — but note it only names *who may write* the dataset, via
/// `writer_verify_key_hex`; it doesn't carry the dataset's actual content
/// or current version. That's `DatasetManifest`, signed by the writer key
/// this descriptor names and gossiped on its own protocol, precisely so
/// frequent data-plane updates don't need the admin key involved every
/// time — the admin only signs off once, on who's allowed to write.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatasetDescriptor {
    pub name: String,
    /// Hex-encoded ed25519 verifying key. A `DatasetManifest` for this
    /// dataset is only accepted if it's signed by the matching private key
    /// (see `identity::load_or_generate_signing_key`, `dataset-init`).
    pub writer_verify_key_hex: String,
}

/// One planned admin-key change: the key before it vouching for the one after.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminRotation {
    /// Config version the change took effect at. Kept because the signature
    /// covers it, and the config's own version moves on with every edit.
    pub version: u64,
    pub new_admin_verify_key_hex: String,
    /// By the previous admin key, over `rotation_message`.
    pub signature_hex: String,
}

/// The full cluster config: the shared swarm (pre-shared network) key, and
/// the list of every node allowed to join. This whole struct is what gets
/// replicated between nodes — see `protocol::ConfigSync`.
///
/// `version` is a monotonically increasing counter. When two nodes exchange
/// configs, the higher `version` wins and is adopted wholesale. Only the
/// holder of `admin_signing_key` (kept out of this struct, see `identity.rs`)
/// can produce a config that verifies against `admin_verify_key`, so a
/// malicious peer can't just broadcast a version bump with its own peers
/// injected.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterConfig {
    pub version: u64,
    /// Hex-encoded 32-byte pre-shared key used to build the private libp2p
    /// swarm (see `libp2p::pnet::PreSharedKey`). Every node must have the
    /// identical key or the transport handshake fails and they simply can't
    /// talk to each other — this is the network-level encryption boundary.
    pub swarm_key_hex: String,
    /// Hex-encoded 32-byte XChaCha20-Poly1305 key objects are encrypted
    /// with before they're ever written to disk or sent over the wire.
    /// Deliberately separate from `swarm_key_hex`: the swarm key only gets
    /// you into the private network, this key is what actually protects
    /// object contents from any node in it (or anyone storing a blob on
    /// your behalf) — see storage.rs.
    pub object_key_hex: String,
    /// Hex-encoded ed25519 verifying key for the cluster admin. Used to
    /// check the signature on this config, and to check signatures on
    /// individual objects/manifests written by an authorized writer.
    pub admin_verify_key_hex: String,
    pub peers: Vec<PeerEntry>,
    /// Registered datasets this cluster replicates (see `dataset.rs`).
    /// `#[serde(default)]` so a `cluster.toml` written before this field
    /// existed still loads fine, with an empty dataset list.
    #[serde(default)]
    pub datasets: Vec<DatasetDescriptor>,
    /// Refuse every peer not in `peers`, even one holding the swarm key. Set
    /// by `remove-peer`: a removed server still has that key, and could
    /// otherwise reconnect under a new identity. Left out of the file while
    /// false so configs signed before this field existed still verify.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub members_only: bool,
    /// Hex-encoded ed25519 signature over the canonical bytes of this
    /// config (everything above, with `signature` itself excluded).
    #[serde(default)]
    pub signature_hex: Option<String>,
    /// Every planned admin-key change so far, oldest first, so a node that
    /// was away for any number of them (and for whatever was changed since)
    /// can follow them from the key it trusts to the current one — see
    /// `verify_rotated_from`. Left out of the file while empty so configs
    /// signed before this field existed still verify.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admin_rotations: Vec<AdminRotation>,
    /// Older builds' only rotation proof, still accepted but no longer
    /// written. It doesn't say which version it was signed for, so it only
    /// works on the exact config the rotation produced.
    #[serde(default)]
    pub rotation_hex: Option<String>,
}

/// The exact bytes a rotation signature covers — domain-separated (so a
/// signature meant for this purpose can't be confused with a signature
/// meant for anything else this codebase signs) and bound to both the
/// version the rotation takes effect at and the specific new key, so a
/// captured rotation signature can't be replayed to justify a different
/// version or a different new key later.
fn rotation_message(new_version: u64, new_admin_verify_key_hex: &str) -> Vec<u8> {
    format!("rym-storage-admin-rotation:v{new_version}:{new_admin_verify_key_hex}").into_bytes()
}

/// Produce the rotation proof for `rotate_admin`: called with the OLD
/// admin key (the one a config's current holders already trust) to
/// authorize handing off to `new_admin_verify_key_hex` as of `new_version`.
fn sign_admin_rotation(old_admin_key: &SigningKey, new_version: u64, new_admin_verify_key_hex: &str) -> String {
    let msg = rotation_message(new_version, new_admin_verify_key_hex);
    let sig: Signature = old_admin_key.sign(&msg);
    hex::encode(sig.to_bytes())
}

/// The other half of `sign_admin_rotation` — used by `merge_incoming` to
/// check that a config claiming a new admin key was actually authorized by
/// the old one this node already trusts, not just self-consistently signed
/// by whoever minted the new key (which anyone can do for their own key).
fn verify_admin_rotation(
    old_admin_verify_key_hex: &str,
    rotation_hex: &str,
    new_version: u64,
    new_admin_verify_key_hex: &str,
) -> Result<()> {
    let sig_bytes = hex::decode(rotation_hex).context("bad rotation signature hex")?;
    let sig = Signature::from_slice(&sig_bytes).context("malformed rotation signature")?;
    let vk_bytes = hex::decode(old_admin_verify_key_hex).context("bad old admin verify key hex")?;
    let vk = VerifyingKey::from_bytes(
        vk_bytes.as_slice().try_into().map_err(|_| anyhow!("old admin verify key must be 32 bytes"))?,
    )
    .context("bad old admin verify key")?;
    let msg = rotation_message(new_version, new_admin_verify_key_hex);
    vk.verify(&msg, &sig).context("rotation signature invalid")
}

impl ClusterConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config at {}", path.display()))?;
        let cfg: ClusterConfig = toml::from_str(&raw).context("parsing config TOML")?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let raw = toml::to_string_pretty(self).context("serializing config")?;
        crate::fsutil::write_private_atomic(path, raw.as_bytes())
            .with_context(|| format!("writing config to {}", path.display()))
    }

    /// Bytes that get signed / verified. Signature field is zeroed out so
    /// signing is deterministic and doesn't sign over itself.
    fn signable_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.signature_hex = None;
        // TOML isn't guaranteed canonical across implementations, but since
        // both sign and verify happen through this same struct + serializer
        // it's stable enough here. Swap for a canonical format (e.g. a
        // fixed-order manual byte encoding) if you need cross-language compat.
        toml::to_string(&unsigned)
            .expect("ClusterConfig always serializes")
            .into_bytes()
    }

    pub fn sign(&mut self, admin_key: &SigningKey) {
        let bytes = self.signable_bytes();
        let sig: Signature = admin_key.sign(&bytes);
        self.signature_hex = Some(hex::encode(sig.to_bytes()));
    }

    pub fn verify(&self) -> Result<()> {
        let sig_hex = self
            .signature_hex
            .as_ref()
            .ok_or_else(|| anyhow!("config has no signature"))?;
        let sig_bytes = hex::decode(sig_hex).context("bad signature hex")?;
        let sig = Signature::from_slice(&sig_bytes).context("malformed signature")?;

        let vk_bytes = hex::decode(&self.admin_verify_key_hex).context("bad verify key hex")?;
        let vk = VerifyingKey::from_bytes(
            vk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("verify key must be 32 bytes"))?,
        )
        .context("bad verify key")?;

        let bytes = self.signable_bytes();
        vk.verify(&bytes, &sig).context("config signature invalid")
    }

    /// Whether this node should talk to `peer_id` at all.
    pub fn allows(&self, peer_id: &str) -> bool {
        !self.members_only || self.peers.iter().any(|p| p.peer_id == peer_id)
    }

    /// How many servers the cluster has, `local` included.
    pub fn member_count(&self, local: &str) -> usize {
        self.peers.len() + usize::from(!self.peers.iter().any(|p| p.peer_id == local))
    }

    pub fn swarm_key(&self) -> Result<[u8; 32]> {
        let raw = hex::decode(&self.swarm_key_hex).context("bad swarm key hex")?;
        raw.try_into()
            .map_err(|_| anyhow!("swarm key must be exactly 32 bytes"))
    }

    pub fn object_key(&self) -> Result<[u8; 32]> {
        let raw = hex::decode(&self.object_key_hex).context("bad object key hex")?;
        raw.try_into()
            .map_err(|_| anyhow!("object key must be exactly 32 bytes"))
    }

    /// Registered writer key for a dataset by name, if it's been
    /// `add-dataset`'d. This is the trust anchor `DatasetManifest::verify`
    /// checks against — a manifest doesn't self-declare its own signer the
    /// way `ClusterConfig` does (see `dataset.rs`).
    pub fn dataset_writer_key(&self, name: &str) -> Option<&str> {
        self.datasets
            .iter()
            .find(|d| d.name == name)
            .map(|d| d.writer_verify_key_hex.as_str())
    }

    /// Hand the cluster over from `old_admin_key` to `new_admin_key`: bumps the
    /// version, records the old key's proof, signs with the new key.
    pub fn rotate_admin(&mut self, old_admin_key: &SigningKey, new_admin_key: &SigningKey) {
        self.version += 1;
        self.admin_verify_key_hex = hex::encode(new_admin_key.verifying_key().to_bytes());
        self.admin_rotations.push(AdminRotation {
            version: self.version,
            new_admin_verify_key_hex: self.admin_verify_key_hex.clone(),
            signature_hex: sign_admin_rotation(old_admin_key, self.version, &self.admin_verify_key_hex),
        });
        self.rotation_hex = None;
        self.sign(new_admin_key);
    }

    /// Check that this config's admin key descends from `trusted_key_hex`, the
    /// one a node at `trusted_version` holds: each key since must have been
    /// authorized by the one before it.
    fn verify_rotated_from(&self, trusted_key_hex: &str, trusted_version: u64) -> Result<()> {
        if self.admin_rotations.is_empty() {
            let proof = self
                .rotation_hex
                .as_deref()
                .ok_or_else(|| anyhow!("different admin key with no rotation proof"))?;
            return verify_admin_rotation(trusted_key_hex, proof, self.version, &self.admin_verify_key_hex);
        }
        // Skip the changes that led up to the key we already trust.
        let known = self
            .admin_rotations
            .iter()
            .rposition(|r| r.new_admin_verify_key_hex == trusted_key_hex)
            .map_or(0, |i| i + 1);
        let (mut key, mut version) = (trusted_key_hex, trusted_version);
        for r in &self.admin_rotations[known..] {
            if r.version <= version || r.version > self.version {
                return Err(anyhow!("rotation at version {} is out of order", r.version));
            }
            verify_admin_rotation(key, &r.signature_hex, r.version, &r.new_admin_verify_key_hex)?;
            (key, version) = (&r.new_admin_verify_key_hex, r.version);
        }
        if key != self.admin_verify_key_hex {
            return Err(anyhow!("rotations don't lead to this config's admin key"));
        }
        Ok(())
    }

    /// Merge an incoming config learned from a peer. Only replaces `self`
    /// if the incoming one is newer AND verifies against its own embedded
    /// admin key. Returns true if we adopted it.
    ///
    /// A config claiming a *different* admin key than the one this node
    /// already trusts is only accepted if it also carries proof that the
    /// trusted key authorized the change, directly or through the keys in
    /// between (see `verify_rotated_from`). Without that, anyone could mint their own
    /// keypair, build a self-consistent config around it, and have it
    /// adopted just because the version number is higher — the whole point
    /// of pinning an admin key in the first place is that a higher version
    /// alone isn't supposed to be enough.
    pub fn merge_incoming(&mut self, incoming: ClusterConfig) -> Result<bool> {
        if incoming.admin_verify_key_hex != self.admin_verify_key_hex {
            incoming.verify()?; // must still self-verify under the NEW key
            incoming
                .verify_rotated_from(&self.admin_verify_key_hex, self.version)
                .context("incoming config's admin-key rotation proof is invalid — refusing to merge")?;
            if incoming.version > self.version {
                *self = incoming;
                return Ok(true);
            }
            return Ok(false);
        }
        incoming.verify()?;
        if incoming.version > self.version {
            *self = incoming;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Generate a fresh cluster config: new random swarm key, new admin
/// keypair (returned separately — it is NOT stored in the config file,
/// only its public half is), version 0, empty peer list.
pub fn new_cluster(admin_key: &SigningKey) -> ClusterConfig {
    use rand::RngCore;
    let mut swarm_key_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut swarm_key_bytes);
    let mut object_key_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut object_key_bytes);

    let mut cfg = ClusterConfig {
        version: 0,
        swarm_key_hex: hex::encode(swarm_key_bytes),
        object_key_hex: hex::encode(object_key_bytes),
        admin_verify_key_hex: hex::encode(admin_key.verifying_key().to_bytes()),
        peers: Vec::new(),
        datasets: Vec::new(),
        members_only: false,
        signature_hex: None,
        admin_rotations: Vec::new(),
        rotation_hex: None,
    };
    cfg.sign(admin_key);
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin() -> SigningKey {
        SigningKey::generate(&mut rand::rngs::OsRng)
    }

    #[test]
    fn new_cluster_verifies() {
        let admin_key = admin();
        let cfg = new_cluster(&admin_key);
        cfg.verify().unwrap();
    }

    #[test]
    fn tampering_after_signing_breaks_verification() {
        let admin_key = admin();
        let mut cfg = new_cluster(&admin_key);
        cfg.peers.push(PeerEntry { peer_id: "fake".into(), addr: "/ip4/1.2.3.4/tcp/1".into() });
        // signature was over the config *before* this push — must no longer verify
        assert!(cfg.verify().is_err());
    }

    #[test]
    fn sign_then_verify_after_legitimate_edit() {
        let admin_key = admin();
        let mut cfg = new_cluster(&admin_key);
        cfg.peers.push(PeerEntry { peer_id: "real".into(), addr: "/ip4/1.2.3.4/tcp/1".into() });
        cfg.version += 1;
        cfg.sign(&admin_key);
        cfg.verify().unwrap();
    }

    #[test]
    fn merge_incoming_rejects_lower_or_equal_version() {
        let admin_key = admin();
        let mut cfg = new_cluster(&admin_key); // version 0
        cfg.version = 5;
        cfg.sign(&admin_key);

        let mut incoming = cfg.clone();
        incoming.version = 5; // same version — not newer
        assert!(!cfg.clone().merge_incoming(incoming).unwrap());

        let mut older = cfg.clone();
        older.version = 3;
        older.sign(&admin_key);
        assert!(!cfg.clone().merge_incoming(older).unwrap());
    }

    #[test]
    fn merge_incoming_accepts_newer_verified_config() {
        let admin_key = admin();
        let mut cfg = new_cluster(&admin_key);
        let mut newer = cfg.clone();
        newer.version = 1;
        newer.peers.push(PeerEntry { peer_id: "p".into(), addr: "/ip4/1.2.3.4/tcp/1".into() });
        newer.sign(&admin_key);

        assert!(cfg.merge_incoming(newer.clone()).unwrap());
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.peers, newer.peers);
    }

    #[test]
    fn merge_incoming_rejects_different_admin_key() {
        let admin_key = admin();
        let mut cfg = new_cluster(&admin_key);

        let other_admin = admin();
        let mut foreign = new_cluster(&other_admin);
        foreign.version = 99;

        assert!(cfg.merge_incoming(foreign).is_err());
    }

    #[test]
    fn merge_incoming_rejects_forged_signature() {
        let admin_key = admin();
        let mut cfg = new_cluster(&admin_key);

        // Same admin_verify_key_hex as `cfg`, but signed by a DIFFERENT key
        // — simulates a peer that knows the public key but not the private
        // one, trying to sneak in a bumped version.
        let attacker_key = admin();
        let mut forged = cfg.clone();
        forged.version = 1;
        forged.peers.push(PeerEntry { peer_id: "attacker".into(), addr: "/ip4/6.6.6.6/tcp/1".into() });
        forged.sign(&attacker_key); // wrong key — signature won't match admin_verify_key_hex

        assert!(cfg.merge_incoming(forged).is_err());
    }

    #[test]
    fn merge_incoming_accepts_properly_authorized_rotation() {
        let old_admin_key = admin();
        let mut cfg = new_cluster(&old_admin_key);

        let new_admin_key = admin();
        let new_verify_key_hex = hex::encode(new_admin_key.verifying_key().to_bytes());
        let mut rotated = cfg.clone();
        rotated.version = 1;
        rotated.admin_verify_key_hex = new_verify_key_hex.clone();
        rotated.rotation_hex = Some(sign_admin_rotation(&old_admin_key, 1, &new_verify_key_hex));
        rotated.sign(&new_admin_key); // self-signed by the NEW key, as normal going forward

        assert!(cfg.merge_incoming(rotated).unwrap());
        assert_eq!(cfg.admin_verify_key_hex, new_verify_key_hex);
        assert_eq!(cfg.version, 1);

        // Steady state afterward: further updates just need the new key's
        // ordinary self-signature, same as any non-rotation update.
        let mut next = cfg.clone();
        next.version = 2;
        next.sign(&new_admin_key);
        assert!(cfg.merge_incoming(next).unwrap());
    }

    #[test]
    fn merge_incoming_rejects_rotation_with_no_proof() {
        let old_admin_key = admin();
        let mut cfg = new_cluster(&old_admin_key);

        let new_admin_key = admin();
        let mut rotated = cfg.clone();
        rotated.version = 1;
        rotated.admin_verify_key_hex = hex::encode(new_admin_key.verifying_key().to_bytes());
        rotated.sign(&new_admin_key); // self-consistent, but no rotation_hex — anyone can do this for their own key

        assert!(cfg.merge_incoming(rotated).is_err());
    }

    #[test]
    fn merge_incoming_rejects_rotation_signed_by_wrong_old_key() {
        let old_admin_key = admin();
        let mut cfg = new_cluster(&old_admin_key);

        let attacker_key = admin(); // NOT the real old admin key
        let new_admin_key = admin();
        let new_verify_key_hex = hex::encode(new_admin_key.verifying_key().to_bytes());
        let mut rotated = cfg.clone();
        rotated.version = 1;
        rotated.admin_verify_key_hex = new_verify_key_hex.clone();
        rotated.rotation_hex = Some(sign_admin_rotation(&attacker_key, 1, &new_verify_key_hex));
        rotated.sign(&new_admin_key);

        assert!(cfg.merge_incoming(rotated).is_err());
    }

    #[test]
    fn merge_incoming_rejects_replayed_rotation_for_a_different_new_key() {
        let old_admin_key = admin();
        let mut cfg = new_cluster(&old_admin_key);

        let legitimate_new_key = admin();
        let legitimate_hex = hex::encode(legitimate_new_key.verifying_key().to_bytes());
        // A real rotation proof for `legitimate_new_key` — but an attacker
        // tries to reuse it (replay) to vouch for THEIR OWN key instead.
        let real_rotation_sig = sign_admin_rotation(&old_admin_key, 1, &legitimate_hex);

        let attacker_new_key = admin();
        let mut forged = cfg.clone();
        forged.version = 1;
        forged.admin_verify_key_hex = hex::encode(attacker_new_key.verifying_key().to_bytes());
        forged.rotation_hex = Some(real_rotation_sig); // doesn't match this key or this message
        forged.sign(&attacker_new_key);

        assert!(cfg.merge_incoming(forged).is_err());
    }

    #[test]
    fn a_node_that_missed_rotations_catches_up_despite_later_changes() {
        let (key_a, key_b, key_c) = (admin(), admin(), admin());
        let original = new_cluster(&key_a);
        let edit = |cfg: &mut ClusterConfig, key: &SigningKey| {
            cfg.version += 1;
            cfg.peers.push(PeerEntry { peer_id: format!("p{}", cfg.version), addr: "/ip4/1.2.3.4/tcp/1".into() });
            cfg.sign(key);
        };

        let mut latest = original.clone();
        latest.rotate_admin(&key_a, &key_b);
        edit(&mut latest, &key_b);
        let after_one = latest.clone();
        assert!(original.clone().merge_incoming(after_one.clone()).unwrap());

        latest.rotate_admin(&key_b, &key_c);
        edit(&mut latest, &key_c);
        for mut behind in [original.clone(), after_one] {
            assert!(behind.merge_incoming(latest.clone()).unwrap());
            assert_eq!((behind.version, behind.peers.len()), (4, 2));
        }

        // Set up with `join` between the two rotations: trusts B, at version 0.
        let mut joined = original;
        joined.admin_verify_key_hex = hex::encode(key_b.verifying_key().to_bytes());
        joined.signature_hex = None;
        assert!(joined.merge_incoming(latest).unwrap());
    }

    #[test]
    fn a_rotation_history_must_link_our_key_to_the_new_one() {
        let (key_a, key_b, key_c, attacker) = (admin(), admin(), admin(), admin());
        let original = new_cluster(&key_a);
        let mut genuine = original.clone();
        genuine.rotate_admin(&key_a, &key_b);

        // Each is signed properly by the key it claims, so only the history is wrong.
        let rejected = |mut cfg: ClusterConfig, key: &SigningKey, held: &ClusterConfig| {
            cfg.admin_verify_key_hex = hex::encode(key.verifying_key().to_bytes());
            cfg.sign(key);
            assert!(held.clone().merge_incoming(cfg).is_err());
        };

        // A genuine history with the attacker's key on the end, vouched for by nobody.
        let mut cfg = genuine.clone();
        cfg.version += 1;
        rejected(cfg.clone(), &attacker, &original);
        // ... or vouched for only by the attacker.
        cfg.rotate_admin(&attacker, &attacker);
        rejected(cfg, &attacker, &original);
        // The genuine proof, edited to name the attacker's key.
        let mut cfg = genuine.clone();
        cfg.admin_rotations[0].new_admin_verify_key_hex = hex::encode(attacker.verifying_key().to_bytes());
        rejected(cfg, &attacker, &original);
        // A missing link.
        let mut cfg = genuine.clone();
        cfg.rotate_admin(&key_b, &key_c);
        cfg.admin_rotations.remove(0);
        rejected(cfg, &key_c, &original);
        // The proof moved to another version.
        let mut cfg = genuine.clone();
        cfg.version = 9;
        cfg.admin_rotations[0].version = 9;
        rejected(cfg, &key_b, &original);
        // The retired key can't take the cluster back.
        let mut cfg = genuine.clone();
        cfg.rotate_admin(&key_a, &attacker);
        rejected(cfg, &attacker, &genuine);
    }

    #[test]
    fn rotation_history_is_unwritten_until_there_is_one() {
        let cfg = new_cluster(&admin());
        assert!(!toml::to_string(&cfg).unwrap().contains("admin_rotations"), "would break existing signatures");
    }

    #[test]
    fn members_only_is_off_and_unwritten_by_default() {
        let key = admin();
        let mut cfg = new_cluster(&key);
        assert!(!toml::to_string(&cfg).unwrap().contains("members_only"), "would break existing signatures");
        assert!(cfg.allows("stranger"));
        cfg.peers.push(PeerEntry { peer_id: "p".into(), addr: "/ip4/1.2.3.4/tcp/1".into() });
        cfg.members_only = true;
        assert!(cfg.allows("p") && !cfg.allows("stranger"));
        assert_eq!((cfg.member_count("p"), cfg.member_count("me")), (1, 2));
    }

    #[test]
    fn save_load_roundtrip() {
        let admin_key = admin();
        let cfg = new_cluster(&admin_key);
        let path = std::env::temp_dir().join(format!(
            "rym-config-test-{}-{}.toml",
            std::process::id(),
            rand::random::<u64>()
        ));
        cfg.save(&path).unwrap();
        let loaded = ClusterConfig::load(&path).unwrap();
        loaded.verify().unwrap();
        assert_eq!(loaded.swarm_key_hex, cfg.swarm_key_hex);
        std::fs::remove_file(&path).ok();
    }
}
