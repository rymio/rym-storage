//! TLS for the HTTP API. Three modes, chosen by which `run` flags are
//! passed: plain HTTP (none of them — unchanged default, so nothing about
//! an existing deployment breaks by upgrading), a cert/key pair the
//! operator brings themselves (`--tls-cert`/`--tls-key`), or a self-signed
//! cert this node generates and reuses across restarts (`--tls-self-signed`
//! [`--tls-self-signed-host` ...]).
//!
//! Self-signed is a real, deliberate option here, not just a toy — this
//! API is meant to run between nodes/apps on a private network the
//! operator controls (see README's Network ports section), where getting a
//! CA-issued certificate for an internal address is often more friction
//! than it's worth. It genuinely stops the bearer token and every object's
//! plaintext from being readable by anything passively observing the wire
//! between client and node, which is the concrete problem this closes. It
//! does NOT authenticate the server to a client that doesn't already trust
//! (pin) this specific certificate — a client that blindly disables
//! verification (`curl -k`, `InsecureSkipVerify`, ...) to talk to it is
//! still exposed to an active machine-in-the-middle. Bring your own
//! CA-issued cert (`--tls-cert`/`--tls-key`) instead if that matters for
//! your deployment.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Generate (once) or reuse a self-signed certificate + key under
/// `dir`, covering `hosts` (plus `localhost`/`127.0.0.1` always). Reused
/// across restarts rather than regenerated every time — a client that
/// pins this cert's fingerprint (the only way self-signed TLS is actually
/// safe against an active attacker, see module docs) would otherwise have
/// its pin silently invalidated by every restart.
pub fn ensure_self_signed(dir: &Path, hosts: &[String]) -> Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");

    if cert_path.exists() && key_path.exists() {
        return Ok((cert_path, key_path));
    }

    let mut subject_alt_names: Vec<String> = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    for h in hosts {
        if !subject_alt_names.contains(h) {
            subject_alt_names.push(h.clone());
        }
    }

    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(subject_alt_names).context("generating self-signed certificate")?;

    // Same owner-only-atomic-write convention as every other file under
    // --data-dir that carries key material (see fsutil::write_private_atomic)
    // — the private key here is just as sensitive as a node/admin/writer key.
    crate::fsutil::write_private_atomic(&cert_path, cert.pem().as_bytes())
        .with_context(|| format!("writing {}", cert_path.display()))?;
    crate::fsutil::write_private_atomic(&key_path, key_pair.serialize_pem().as_bytes())
        .with_context(|| format!("writing {}", key_path.display()))?;

    Ok((cert_path, key_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rym-tls-test-{name}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn generates_valid_pem_cert_and_key() {
        let dir = temp_dir("gen");
        let (cert_path, key_path) = ensure_self_signed(&dir, &[]).unwrap();
        let cert_pem = std::fs::read_to_string(&cert_path).unwrap();
        let key_pem = std::fs::read_to_string(&key_path).unwrap();
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("PRIVATE KEY"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reuses_existing_cert_across_calls() {
        let dir = temp_dir("reuse");
        let (cert_path, _) = ensure_self_signed(&dir, &[]).unwrap();
        let first = std::fs::read_to_string(&cert_path).unwrap();
        let (cert_path2, _) = ensure_self_signed(&dir, &[]).unwrap();
        let second = std::fs::read_to_string(&cert_path2).unwrap();
        assert_eq!(first, second, "a second call must reuse the same cert, not regenerate it");
        std::fs::remove_dir_all(&dir).ok();
    }
}
