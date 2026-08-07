use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;

/// Write `contents` to `path` atomically — write to a temp file in the same
/// directory, then `rename` over the target — and restrict permissions to
/// the owner only. Used for every file under a node's data-dir that carries
/// key material or signed cluster state: a crash or kill mid-write must
/// never leave a truncated/partial file where `path` used to be (plain
/// `fs::write` truncates-then-writes, so it can), and none of these files
/// (swarm key, object key, admin/node identity keys) should be readable by
/// other local users.
///
/// The permission restriction is applied via `mode()` at file *creation*
/// (the `open()` call itself), not with a separate `set_permissions` after
/// an initial default-mode write — the latter leaves a window, however
/// brief, where the temp file exists at the default (world/group-readable)
/// mode before being tightened. Creating it pre-restricted has no such gap.
pub fn write_private_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let tmp_path = dir.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("rym-storage"),
        std::process::id()
    ));

    let mut open_options = std::fs::OpenOptions::new();
    open_options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_options.mode(0o600);
    }
    let mut file = open_options
        .open(&tmp_path)
        .with_context(|| format!("creating temp file at {}", tmp_path.display()))?;
    file.write_all(contents)
        .with_context(|| format!("writing temp file at {}", tmp_path.display()))?;
    drop(file);

    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("renaming {} into place at {}", tmp_path.display(), path.display()))
}
