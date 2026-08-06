use anyhow::{Context, Result};
use std::path::Path;

/// Write `contents` to `path` atomically — write to a temp file in the same
/// directory, then `rename` over the target — and restrict permissions to
/// the owner only. Used for every file under a node's data-dir that carries
/// key material or signed cluster state: a crash or kill mid-write must
/// never leave a truncated/partial file where `path` used to be (plain
/// `fs::write` truncates-then-writes, so it can), and none of these files
/// (swarm key, object key, admin/node identity keys) should be readable by
/// other local users.
pub fn write_private_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp_path = dir.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("rym-storage"),
        std::process::id()
    ));

    std::fs::write(&tmp_path, contents)
        .with_context(|| format!("writing temp file at {}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting permissions on {}", tmp_path.display()))?;
    }

    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("renaming {} into place at {}", tmp_path.display(), path.display()))
}
