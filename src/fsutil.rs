use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Makes temp names unique within the process: two threads may write the same
/// target at once, and must not share a temp file.
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("rym-storage"),
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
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
    // On disk before the rename, and the rename on disk before returning:
    // callers tell clients and other nodes "stored" on the strength of this,
    // and that has to survive a power cut, not just a process crash.
    file.sync_all().with_context(|| format!("syncing {}", tmp_path.display()))?;
    drop(file);

    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("renaming {} into place at {}", tmp_path.display(), path.display()))?;
    sync_dir(dir)
}

/// Make a rename or create in `dir` durable.
pub fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("syncing directory {}", dir.display()))?;
    Ok(())
}

/// Delete temp files a killed process left in `dir`. Only safe before
/// anything in this process has started writing there.
pub fn remove_stale_temp_files(dir: &Path) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') && name.contains(".tmp.") {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}
