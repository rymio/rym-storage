//! `dataset-watch`: automatically re-publish a dataset whenever its source
//! files change on disk, instead of requiring a manual `dataset-publish`
//! every time. Poll-based (mtime+size on an interval) rather than an
//! OS file-change-notification crate (`notify`) — this needs to behave
//! identically across every platform this ships on, keep working over
//! network filesystems where inotify/FSEvents/ReadDirectoryChangesW are
//! flaky or unavailable, and stay trivially auditable. A plain poll loop is
//! all three, at the cost of reaction time being bounded by `--interval`
//! rather than immediate.
//!
//! Two different safety mechanisms for two different kinds of "the file is
//! changing while I'm trying to read it":
//!
//! - **Plain files** (`--file`, `--dir`): wait for the file to stop
//!   changing — no mtime/size change for `--quiet-period` — before reading
//!   it. Not a real guarantee (a writer could pause mid-record and still be
//!   torn), but it's the best available signal without format-specific
//!   knowledge of what's being written.
//! - **SQLite databases** (`--sqlite-file`, or auto-detected `.db`/
//!   `.sqlite`/`.sqlite3` files under `--dir`): don't wait at all — snapshot
//!   via `VACUUM INTO` instead, which SQLite guarantees is consistent
//!   against concurrent writers (it runs inside its own read transaction —
//!   see the SQLite docs for `VACUUM INTO`). This is the scenario this tool
//!   exists for: a live, growing database that must never be replicated
//!   mid-write, and that shouldn't have to go quiet first.

use crate::dataset::{DatasetManifest, ManifestEntry};
use crate::storage::{self, BlobStore};
use crate::{arg_value, arg_values, Paths};
use anyhow::{anyhow, Context, Result};
use config::ClusterConfig;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use crate::config;
use crate::identity;

/// Directory names skipped by every `--dir` walk, on top of anything named
/// by `--ignore`. Dependency/build/VCS noise that's essentially never
/// meant to be part of a replicated dataset, and that can be enormous
/// (`node_modules`) or actively wrong to replicate (`.git`, `target`,
/// `__pycache__`).
const DEFAULT_IGNORE_NAMES: &[&str] =
    &[".git", "node_modules", "target", "__pycache__", ".venv", "venv", "dist", "build"];

/// File extensions (case-insensitive) auto-treated as SQLite databases when
/// discovered under a `--dir` walk — same `VACUUM INTO` handling as an
/// explicit `--sqlite-file`. Doesn't apply to `--file`/`--sqlite-file`,
/// which already say explicitly what they are.
const SQLITE_EXTENSIONS: &[&str] = &["db", "sqlite", "sqlite3"];

/// Matches a plain name (`node_modules`), a `*suffix` glob, a `prefix*`
/// glob, or a `*substring*` glob — enough to cover realistic ignore
/// patterns (`*.log`, `.cache*`) without pulling in a glob crate for it.
fn glob_match(pattern: &str, name: &str) -> bool {
    let starts = pattern.starts_with('*');
    let ends = pattern.ends_with('*');
    match (starts, ends) {
        (true, true) if pattern.len() >= 2 => name.contains(&pattern[1..pattern.len() - 1]),
        (true, _) => name.ends_with(&pattern[1..]),
        (_, true) => name.starts_with(&pattern[..pattern.len() - 1]),
        (false, false) => name == pattern,
    }
}

fn should_ignore(name: &str, extra_patterns: &[String]) -> bool {
    DEFAULT_IGNORE_NAMES.contains(&name) || extra_patterns.iter().any(|p| glob_match(p, name))
}

fn looks_like_sqlite(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| SQLITE_EXTENSIONS.iter().any(|ext| ext.eq_ignore_ascii_case(e)))
        .unwrap_or(false)
}

/// One file this watch loop is tracking, resolved to a concrete local path
/// and its manifest-relative path.
struct ResolvedFile {
    local_path: PathBuf,
    rel_path: String,
    sqlite: bool,
}

/// A `--file`, `--sqlite-file`, or `--dir` target as given on the command
/// line, before resolving to the concrete file(s) it currently covers —
/// re-resolved on every poll tick, since a `--dir` target's file set can
/// change (files added/removed) between ticks.
enum Target {
    File { local_path: PathBuf, rel_path: String, sqlite: bool },
    Dir { local_dir: PathBuf, rel_prefix: String },
}

fn walk_dir(
    root: &Path,
    rel_prefix: &str,
    ignore_patterns: &[String],
    out: &mut Vec<ResolvedFile>,
) -> Result<()> {
    let entries = std::fs::read_dir(root).with_context(|| format!("reading directory {}", root.display()))?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if should_ignore(&name, ignore_patterns) {
            continue;
        }
        let path = entry.path();
        let rel = if rel_prefix.is_empty() { name.clone() } else { format!("{rel_prefix}/{name}") };
        // Symlinks are skipped rather than followed — avoids both escaping
        // the watched tree onto an unintended part of the filesystem and
        // infinite loops from a symlink cycle.
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            walk_dir(&path, &rel, ignore_patterns, out)?;
        } else if file_type.is_file() {
            let sqlite = looks_like_sqlite(&path);
            out.push(ResolvedFile { local_path: path, rel_path: rel, sqlite });
        }
    }
    Ok(())
}

fn resolve_targets(targets: &[Target], ignore_patterns: &[String]) -> Result<Vec<ResolvedFile>> {
    let mut out = Vec::new();
    for t in targets {
        match t {
            Target::File { local_path, rel_path, sqlite } => {
                out.push(ResolvedFile { local_path: local_path.clone(), rel_path: rel_path.clone(), sqlite: *sqlite });
            }
            Target::Dir { local_dir, rel_prefix } => {
                walk_dir(local_dir, rel_prefix, ignore_patterns, &mut out)?;
            }
        }
    }
    Ok(out)
}

/// `(mtime, size)` per rel_path, `None` if the file didn't exist (or its
/// metadata couldn't be read) at poll time — a target disappearing counts
/// as a change like any other.
type Snapshot = HashMap<String, Option<(SystemTime, u64)>>;

fn stat_all(files: &[ResolvedFile]) -> Snapshot {
    files
        .iter()
        .map(|f| {
            let stat = std::fs::metadata(&f.local_path)
                .ok()
                .and_then(|m| m.modified().ok().map(|mtime| (mtime, m.len())));
            (f.rel_path.clone(), stat)
        })
        .collect()
}

/// Run `VACUUM INTO` against a live SQLite database via the `sqlite3` CLI,
/// producing a fresh, transactionally-consistent snapshot file — safe to
/// run against a database under concurrent write load (SQLite documents
/// `VACUUM INTO` as running inside a read transaction). Caller is
/// responsible for deleting the returned path once it's been sealed.
fn snapshot_sqlite(db_path: &Path, tmp_dir: &Path) -> Result<PathBuf> {
    let snapshot_path =
        tmp_dir.join(format!("snapshot-{}-{:016x}.db", std::process::id(), rand::random::<u64>()));
    // sqlite3's VACUUM INTO refuses to overwrite an existing file, and our
    // temp name is fresh, so no need to pre-remove it. The path is escaped
    // as a SQL string literal (doubled single quotes) — not for injection
    // safety (no shell is involved; std::process::Command execs sqlite3
    // directly with argv, not via `sh -c`), but because it's SQL text the
    // sqlite3 CLI parses, and a literal `'` in the path would otherwise
    // terminate the string early.
    let escaped = snapshot_path.display().to_string().replace('\'', "''");
    let status = std::process::Command::new("sqlite3")
        .arg(db_path)
        .arg(format!("VACUUM INTO '{escaped}';"))
        .status()
        .context("running `sqlite3` — is it installed and on PATH? required for --sqlite-file / auto-detected .db files")?;
    if !status.success() {
        return Err(anyhow!("sqlite3 VACUUM INTO {} failed (exit status {status})", db_path.display()));
    }
    Ok(snapshot_path)
}

/// Seal+store every file in `files` under `name`, bump the manifest
/// version, sign with `writer_key`, save to `manifest_path`. Shared by the
/// one-shot `dataset-publish` CLI command and this module's watch loop —
/// same "full replacement, not a diff" semantics either way.
pub fn publish_dataset_version(
    blob_store: &BlobStore,
    object_key: &[u8; 32],
    writer_key: &ed25519_dalek::SigningKey,
    manifest_path: &Path,
    name: &str,
    files: &[(PathBuf, String)],
) -> Result<DatasetManifest> {
    let mut entries = Vec::with_capacity(files.len());
    for (local_path, rel_path) in files {
        let metadata =
            std::fs::metadata(local_path).with_context(|| format!("reading metadata for {}", local_path.display()))?;
        let size = metadata.len();
        let mtime_unix = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let hash = storage::seal_and_store(blob_store, object_key, local_path, size)
            .with_context(|| format!("sealing {}", local_path.display()))?;
        entries.push(ManifestEntry { path: rel_path.clone(), hash, size, mtime_unix });
    }

    let mut manifest =
        DatasetManifest::load(manifest_path).unwrap_or_else(|_| DatasetManifest::new(name.to_string()));
    manifest.version += 1;
    manifest.entries = entries;
    manifest.sign(writer_key);
    manifest.save(manifest_path)?;
    Ok(manifest)
}

/// `--file`/`--sqlite-file`/`--dir` are `LOCAL:REL` pairs, same split as
/// `dataset-publish`'s `--file`. `--dir` additionally requires `LOCAL` to
/// already be a directory (checked here, not deferred to the first walk).
fn parse_pair(spec: &str, flag: &str) -> Result<(String, String)> {
    spec.split_once(':')
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .ok_or_else(|| anyhow!("{flag} must be LOCAL:REL, got '{spec}'"))
}

pub async fn cmd_dataset_watch(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let name = arg_value(args, "--name", None)?;
    let interval_secs: u64 = arg_value(args, "--interval", Some("5"))?
        .parse()
        .context("--interval must be a whole number of seconds")?;
    let quiet_secs: u64 = arg_value(args, "--quiet-period", Some("10"))?
        .parse()
        .context("--quiet-period must be a whole number of seconds")?;
    let ignore_patterns = arg_values(args, "--ignore");

    let paths = Paths::new(&data_dir);

    let mut targets = Vec::new();
    for spec in arg_values(args, "--file") {
        let (local, rel) = parse_pair(&spec, "--file")?;
        targets.push(Target::File { local_path: PathBuf::from(local), rel_path: rel, sqlite: false });
    }
    for spec in arg_values(args, "--sqlite-file") {
        let (local, rel) = parse_pair(&spec, "--sqlite-file")?;
        targets.push(Target::File { local_path: PathBuf::from(local), rel_path: rel, sqlite: true });
    }
    for spec in arg_values(args, "--dir") {
        let (local, rel) = parse_pair(&spec, "--dir")?;
        let local_path = PathBuf::from(&local);
        if !local_path.is_dir() {
            return Err(anyhow!("--dir local path '{local}' is not a directory"));
        }
        targets.push(Target::Dir { local_dir: local_path, rel_prefix: rel });
    }
    if targets.is_empty() {
        return Err(anyhow!("at least one --file, --sqlite-file, or --dir is required"));
    }

    // Same pre-flight checks as dataset-publish, once at startup — see that
    // command's comments for why load_or_generate_signing_key isn't safe
    // to rely on here if the writer key was never actually generated.
    let cfg = ClusterConfig::load(&paths.config)?;
    if cfg.signature_hex.is_some() {
        cfg.verify().context("cluster config signature invalid — refusing to watch against it")?;
    }
    if !cfg.datasets.iter().any(|d| d.name == name) {
        return Err(anyhow!(
            "dataset '{name}' isn't registered in this node's cluster config — run \
             `add-dataset` (on the admin node) first, and let it sync here"
        ));
    }
    let object_key = cfg.object_key()?;
    let writer_key_path = paths.dataset_writer_key_path(&name);
    if !writer_key_path.exists() {
        return Err(anyhow!(
            "no writer key for dataset '{name}' at {} — run `dataset-init --data-dir {data_dir} \
             --name {name}` first",
            writer_key_path.display()
        ));
    }
    let writer_key = identity::load_or_generate_signing_key(&writer_key_path)?;

    let blob_store = BlobStore::new(&paths.blobs_dir)?;
    let manifest_path = paths.dataset_manifest_path(&name);
    std::fs::create_dir_all(paths.dataset_dir(&name))?;

    let tmp_dir = paths.root.join("tmp-dataset-snapshots");
    // Fresh on every start, same reasoning as run's tmp-uploads: nothing
    // here is ever resumed, so anything left from a previous run (crash,
    // kill) is always safe to discard.
    if tmp_dir.exists() {
        std::fs::remove_dir_all(&tmp_dir)?;
    }
    std::fs::create_dir_all(&tmp_dir)?;

    let quiet_period = Duration::from_secs(quiet_secs);
    let mut interval = tokio::time::interval(Duration::from_secs(interval_secs.max(1)));

    println!(
        "Watching dataset '{name}' ({} target(s)) — interval {interval_secs}s, quiet-period {quiet_secs}s. Ctrl-C to stop.",
        targets.len()
    );

    let mut last_poll: Snapshot = HashMap::new();
    let mut last_non_sqlite_change_at = Instant::now();
    let mut last_published: Option<Snapshot> = None;
    let mut first_tick = true;

    loop {
        interval.tick().await;

        let resolved = match resolve_targets(&targets, &ignore_patterns) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "failed to resolve watch targets this tick — retrying next interval");
                continue;
            }
        };
        if resolved.is_empty() {
            tracing::warn!("no files currently match the watched targets — nothing to publish");
            continue;
        }

        let current = stat_all(&resolved);
        let non_sqlite_rel: std::collections::HashSet<&str> =
            resolved.iter().filter(|f| !f.sqlite).map(|f| f.rel_path.as_str()).collect();

        let non_sqlite_changed = first_tick
            || current.iter().any(|(k, v)| non_sqlite_rel.contains(k.as_str()) && last_poll.get(k) != Some(v))
            || last_poll.keys().any(|k| non_sqlite_rel.contains(k.as_str()) && !current.contains_key(k));
        if non_sqlite_changed {
            last_non_sqlite_change_at = Instant::now();
        }
        last_poll = current.clone();
        first_tick = false;

        let quiet_ok = non_sqlite_rel.is_empty() || last_non_sqlite_change_at.elapsed() >= quiet_period;
        let differs_from_published = last_published.as_ref() != Some(&current);

        if !(quiet_ok && differs_from_published) {
            continue;
        }

        let mut files_to_seal: Vec<(PathBuf, String)> = Vec::with_capacity(resolved.len());
        let mut sqlite_temp_paths: Vec<PathBuf> = Vec::new();
        let mut snapshot_failed = false;
        for f in &resolved {
            if f.sqlite {
                match snapshot_sqlite(&f.local_path, &tmp_dir) {
                    Ok(snap) => {
                        files_to_seal.push((snap.clone(), f.rel_path.clone()));
                        sqlite_temp_paths.push(snap);
                    }
                    Err(e) => {
                        tracing::warn!(file = %f.local_path.display(), error = %e, "sqlite snapshot failed — skipping this publish, will retry next tick");
                        snapshot_failed = true;
                        break;
                    }
                }
            } else {
                files_to_seal.push((f.local_path.clone(), f.rel_path.clone()));
            }
        }
        if snapshot_failed {
            for p in &sqlite_temp_paths {
                let _ = std::fs::remove_file(p);
            }
            continue;
        }

        let result =
            publish_dataset_version(&blob_store, &object_key, &writer_key, &manifest_path, &name, &files_to_seal);
        for p in &sqlite_temp_paths {
            let _ = std::fs::remove_file(p);
        }
        match result {
            Ok(manifest) => {
                tracing::info!(dataset = %name, version = manifest.version, files = files_to_seal.len(), "auto-published dataset version");
                last_published = Some(current);
            }
            Err(e) => {
                tracing::warn!(dataset = %name, error = %e, "auto-publish failed — will retry next tick");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rym-watch-test-{name}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn glob_match_cases() {
        assert!(glob_match("node_modules", "node_modules"));
        assert!(!glob_match("node_modules", "node_modules_backup"));

        assert!(glob_match("*.log", "app.log"));
        assert!(!glob_match("*.log", "app.log.gz"));

        assert!(glob_match(".cache*", ".cache-v2"));
        assert!(!glob_match(".cache*", "not-cache"));

        assert!(glob_match("*tmp*", "some-tmp-dir"));
        assert!(!glob_match("*tmp*", "permanent"));
    }

    #[test]
    fn should_ignore_defaults_and_extra_patterns() {
        assert!(should_ignore("node_modules", &[]));
        assert!(should_ignore(".git", &[]));
        assert!(!should_ignore("src", &[]));

        let extra = vec!["*.log".to_string()];
        assert!(should_ignore("debug.log", &extra));
        assert!(!should_ignore("debug.txt", &extra));
    }

    #[test]
    fn looks_like_sqlite_by_extension() {
        assert!(looks_like_sqlite(Path::new("sigsau.db")));
        assert!(looks_like_sqlite(Path::new("app.SQLITE3")));
        assert!(!looks_like_sqlite(Path::new("backup.tar.zst")));
        assert!(!looks_like_sqlite(Path::new("no_extension")));
    }

    #[test]
    fn walk_dir_skips_ignored_and_detects_sqlite() {
        let dir = temp_dir("walk");
        std::fs::create_dir_all(dir.join("node_modules")).unwrap();
        std::fs::write(dir.join("node_modules/pkg.json"), b"{}").unwrap();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/data.db"), b"sqlite-ish").unwrap();
        std::fs::write(dir.join("keep.txt"), b"hello").unwrap();

        let mut out = Vec::new();
        walk_dir(&dir, "", &[], &mut out).unwrap();
        let rel_paths: std::collections::HashSet<_> = out.iter().map(|f| f.rel_path.as_str()).collect();

        assert!(!rel_paths.contains("node_modules/pkg.json"), "node_modules should be skipped by default");
        assert!(rel_paths.contains("sub/data.db"));
        assert!(rel_paths.contains("keep.txt"));

        let db_entry = out.iter().find(|f| f.rel_path == "sub/data.db").unwrap();
        assert!(db_entry.sqlite);
        let txt_entry = out.iter().find(|f| f.rel_path == "keep.txt").unwrap();
        assert!(!txt_entry.sqlite);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parse_pair_splits_local_and_rel() {
        assert_eq!(parse_pair("/a/b:c/d", "--file").unwrap(), ("/a/b".to_string(), "c/d".to_string()));
        assert!(parse_pair("no-colon", "--file").is_err());
    }

    #[test]
    fn publish_dataset_version_bumps_and_signs() {
        let dir = temp_dir("publish");
        let store = BlobStore::new(dir.join("blobs")).unwrap();
        let object_key = [1u8; 32];
        let writer_key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let writer_verify_hex = hex::encode(writer_key.verifying_key().to_bytes());
        let manifest_path = dir.join("manifest.toml");

        let src = dir.join("a.txt");
        std::fs::write(&src, b"first version").unwrap();
        let m1 = publish_dataset_version(&store, &object_key, &writer_key, &manifest_path, "ds", &[(src.clone(), "a.txt".into())]).unwrap();
        assert_eq!(m1.version, 1);
        m1.verify(&writer_verify_hex).unwrap();

        std::fs::write(&src, b"second version, different content").unwrap();
        let m2 = publish_dataset_version(&store, &object_key, &writer_key, &manifest_path, "ds", &[(src.clone(), "a.txt".into())]).unwrap();
        assert_eq!(m2.version, 2);
        assert_ne!(m1.entries[0].hash, m2.entries[0].hash, "different content must hash differently");

        // Loading from disk should reflect the latest publish, not the first.
        let loaded = DatasetManifest::load(&manifest_path).unwrap();
        assert_eq!(loaded.version, 2);

        std::fs::remove_dir_all(&dir).ok();
    }
}
