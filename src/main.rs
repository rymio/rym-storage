mod api;
mod config;
mod dataset;
mod deploy;
mod fsutil;
mod gc;
mod identity;
mod keys;
mod metrics;
mod protocol;
mod replication;
mod storage;
mod tls;
mod watch;

use crate::api::{ApiCommand, ApiState, GetObjectHandle};
use anyhow::{anyhow, Context, Result};
use config::{ClusterConfig, DatasetDescriptor, PeerEntry};
use dataset::DatasetManifest;
use futures::StreamExt;
use libp2p::{
    core::upgrade,
    identify,
    noise,
    pnet::{PnetConfig, PreSharedKey},
    request_response::{self, OutboundRequestId, ProtocolSupport},
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, Transport,
};
use protocol::{
    BlobRequest, BlobResponse, ConfigSyncRequest, ConfigSyncResponse, DatasetSyncRequest,
    DatasetSyncResponse, KeySyncRequest, KeySyncResponse, ReplicateRequest, ReplicateResponse,
};
use replication::{Internal, Replicator};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// 2.0.0 sends blobs as byte strings; a 1.0.0 node can't read them.
const BLOB_PROTOCOL: StreamProtocol = StreamProtocol::new("/rym-storage/blob/2.0.0");
const REPLICATE_PROTOCOL: StreamProtocol = StreamProtocol::new("/rym-storage/replicate/1.0.0");
const KEY_SYNC_PROTOCOL: StreamProtocol = StreamProtocol::new("/rym-storage/key-sync/1.0.0");

/// How long a node may take to pull and store a whole object before the write
/// stops counting on it.
const REPLICATE_TIMEOUT: Duration = Duration::from_secs(45);
const CONFIG_SYNC_PROTOCOL: StreamProtocol = StreamProtocol::new("/rym-storage/config-sync/1.0.0");
const DATASET_SYNC_PROTOCOL: StreamProtocol = StreamProtocol::new("/rym-storage/dataset-sync/1.0.0");

/// `materialized[dataset_name][entry_path] = hash` — tracks which exact
/// (path, hash) pairs have actually been written to
/// `datasets-materialized/`, so the `/v1/datasets` status endpoint can
/// answer "is this node's replica of dataset X caught up with what its
/// current manifest says it should contain" by comparing this against the
/// live in-memory manifest, rather than tracking per-version progress
/// counters (which a newer manifest superseding an in-flight one would
/// otherwise complicate). Written from the materializer's spawned
/// completion tasks (see `finish_get`), read from `handle_api_command`'s
/// `DatasetStatus` — both off the main loop's own borrow of state, hence
/// the `Mutex` despite everything else here being single-writer.
type MaterializedIndex = std::sync::Arc<std::sync::Mutex<HashMap<String, HashMap<String, [u8; 32]>>>>;

#[derive(NetworkBehaviour)]
struct RymBehaviour {
    identify: identify::Behaviour,
    blobs: request_response::cbor::Behaviour<BlobRequest, BlobResponse>,
    config_sync: request_response::cbor::Behaviour<ConfigSyncRequest, ConfigSyncResponse>,
    dataset_sync: request_response::cbor::Behaviour<DatasetSyncRequest, DatasetSyncResponse>,
    replicate: request_response::cbor::Behaviour<ReplicateRequest, ReplicateResponse>,
    key_sync: request_response::cbor::Behaviour<KeySyncRequest, KeySyncResponse>,
}

/// Blob fetches in flight, by the id libp2p gave the request.
type PendingGets = HashMap<OutboundRequestId, PendingGet>;

pub(crate) struct Paths {
    pub(crate) root: PathBuf,
    pub(crate) node_key: PathBuf,
    pub(crate) admin_key: PathBuf,
    pub(crate) config: PathBuf,
    pub(crate) blobs_dir: PathBuf,
    /// Where the HTTP API spools an incoming PUT body while it streams in,
    /// before the node loop reads it back to encrypt+store (see api.rs).
    /// Same filesystem as `blobs_dir` so nothing needs a cross-filesystem
    /// copy.
    tmp_uploads_dir: PathBuf,
    /// One zero-byte marker file per root hash ever handed back by
    /// `PUT /v1/objects` and not since `DELETE`d — see `gc::RootRegistry`.
    /// This is what stops garbage collection from reclaiming a standalone
    /// object nothing else (no dataset manifest) points at.
    pub(crate) object_roots_dir: PathBuf,
    /// Records of the replicated `/v1/keys` store — see `keys.rs`.
    pub(crate) keys_dir: PathBuf,
    /// Where `--tls-self-signed` generates (once) and reuses this node's
    /// self-signed HTTPS certificate + key — see `tls::ensure_self_signed`.
    /// Unused when `run` is given `--tls-cert`/`--tls-key` (an
    /// operator-supplied cert) or no TLS flags at all.
    pub(crate) tls_dir: PathBuf,
    /// Where materialized dataset files (see "Object chunking & streaming"
    /// / the materializer in this file) are written — a real, readable
    /// copy of each dataset's current content on every node that runs it,
    /// kept up to date as newer manifests are adopted, not just fetchable
    /// on demand.
    materialized_dir: PathBuf,
}

impl Paths {
    fn new(data_dir: &str) -> Self {
        let root = PathBuf::from(data_dir);
        Self {
            node_key: root.join("node_identity.key"),
            admin_key: root.join("admin.key"),
            config: root.join("cluster.toml"),
            blobs_dir: root.join("blobs"),
            tmp_uploads_dir: root.join("tmp-uploads"),
            object_roots_dir: root.join("object-roots"),
            keys_dir: root.join("keys"),
            tls_dir: root.join("tls"),
            materialized_dir: root.join("datasets-materialized"),
            root,
        }
    }

    pub(crate) fn dataset_dir(&self, name: &str) -> PathBuf {
        self.root.join("datasets").join(name)
    }

    pub(crate) fn dataset_manifest_path(&self, name: &str) -> PathBuf {
        self.dataset_dir(name).join("manifest.toml")
    }

    pub(crate) fn dataset_writer_key_path(&self, name: &str) -> PathBuf {
        self.dataset_dir(name).join("writer.key")
    }

    /// Where one dataset's materialized files live: `materialized_dir/name/`.
    /// Entry paths are joined under this after being checked for
    /// traversal — see `safe_materialize_path`.
    fn dataset_materialized_dir(&self, name: &str) -> PathBuf {
        self.materialized_dir.join(name)
    }
}

fn print_usage() {
    eprintln!(
        "rym-storage — encrypted object storage over a private libp2p swarm\n\n\
         Usage:\n  \
         rym-storage init [--data-dir DIR]\n      \
         Generate a node identity, a fresh admin key + cluster config (version 0,\n      \
         empty peer list, random swarm key). Run once per NEW cluster.\n\n  \
         rym-storage join --data-dir DIR --swarm-key HEX --object-key HEX\n      \
         --admin-verify-key HEX\n      \
         Set up a node that will join an EXISTING cluster. Generates only a node\n      \
         identity; the config's peer list is filled in via add-peer / config-sync.\n\n  \
         rym-storage add-peer --data-dir DIR --peer-id ID --addr MULTIADDR\n      \
         [--self-addr MULTIADDR]\n      \
         Requires admin.key to be present in DIR. Bumps config version, adds the\n      \
         peer, re-signs. Other nodes pick this up automatically via config-sync\n      \
         next time they connect to this node (or any node that has synced with it).\n      \
         --self-addr registers THIS node's own dialable address the first time it's\n      \
         missing from the peer list — without it, a newly-added peer has no way to\n      \
         dial back to this node after its own restart.\n\n  \
         rym-storage remove-peer --data-dir DIR --peer-id ID\n      \
         Requires admin.key. Removes a member; the others disconnect it and refuse it\n      \
         from then on. It keeps the object key and whatever is already on its disk.\n\n  \
         rym-storage admin-rotate --data-dir DIR\n      \
         Requires admin.key. Generates a fresh admin key, has the OLD key sign a\n      \
         rotation proof for it, bumps + saves the config. Propagates to every other\n      \
         node automatically via config-sync, same as add-peer — no manual per-node\n      \
         action needed. Only works while you still HOLD the old key; for after it's\n      \
         lost or leaked, see admin-force-trust below.\n\n  \
         rym-storage admin-force-trust --data-dir DIR --force\n      \
         [--new-admin-verify-key HEX]\n      \
         Emergency recovery when the old admin.key is gone and admin-rotate isn't\n      \
         possible. Without --new-admin-verify-key: generates a fresh admin key HERE,\n      \
         forces this node to trust it, self-signs (this becomes the new admin\n      \
         machine). With --new-admin-verify-key HEX: forces THIS node to trust that\n      \
         key without holding it (unsigned/bootstrap state, like a fresh `join`, but\n      \
         keeps this node's existing peers/datasets instead of wiping them). Must be\n      \
         run once per node either way — there is no way to automatically propagate\n      \
         trust in a new key without the old key's authorization, by design. --force\n      \
         is required and is not a formality: this bypasses normal signature\n      \
         verification, so only use it once you've confirmed the new key's legitimacy\n      \
         yourself.\n\n  \
         rym-storage dataset-init --data-dir DIR --name NAME\n      \
         Generates this dataset's writer signing key locally. Prints the writer-\n      \
         verify-key for the admin to register with add-dataset. Run wherever you'll\n      \
         `dataset-publish` from.\n\n  \
         rym-storage add-dataset --data-dir DIR --name NAME --writer-verify-key HEX\n      \
         Admin-authorized (requires admin.key), like add-peer. Registers the dataset\n      \
         in the cluster config, replicates via config-sync like everything else in it.\n\n  \
         rym-storage dataset-publish --data-dir DIR --name NAME\n      \
         --file LOCAL_PATH:REL_PATH [--file ... repeatable]\n      \
         Requires this dataset's writer key (dataset-init) and the dataset to already\n      \
         be registered (add-dataset, synced here). Encrypts+stores each file, signs a\n      \
         new manifest version naming ALL of them (full replacement, not a diff), saves\n      \
         it locally. A `run`ning node on this data-dir picks it up within ~5s; other\n      \
         nodes get it via dataset-sync once they resync with this one.\n\n  \
         rym-storage dataset-watch --data-dir DIR --name NAME\n      \
         [--file LOCAL:REL ...] [--sqlite-file LOCAL:REL ...] [--dir LOCAL:REL ...]\n      \
         [--ignore PATTERN ...] [--interval SECS=5] [--quiet-period SECS=10]\n      \
         Polls the given files/directories and runs dataset-publish automatically\n      \
         whenever they change, instead of you running it by hand. --sqlite-file (and\n      \
         any .db/.sqlite/.sqlite3 found under --dir) is snapshotted via `sqlite3 ...\n      \
         VACUUM INTO` before publishing, safe against a database being written to\n      \
         concurrently; plain files are published once they've stopped changing for\n      \
         --quiet-period. --dir walks recursively, skipping .git/node_modules/target/\n      \
         __pycache__/.venv/venv/dist/build plus anything matching --ignore.\n\n  \
         rym-storage run --data-dir DIR [--listen /ip4/0.0.0.0/tcp/4001]\n      \
         [--api-listen 127.0.0.1:8787] [--api-token TOKEN]\n      \
         [--gc-interval SECS] [--gc-min-age-secs 3600]\n      \
         [--min-copies N] [--scrub-interval 86400]\n      \
         [--tls-cert PATH --tls-key PATH | --tls-self-signed\n      \
         [--tls-self-signed-host NAME ...]]\n      \
         Start the node: listen, dial every peer in the config, serve blobs and\n      \
         config-sync requests over libp2p, AND serve an HTTP API (see api.rs) that\n      \
         apps like sigs.au can call to store/fetch objects. --api-token is required\n      \
         unless RYM_API_TOKEN is set in the environment; there is no default.\n      \
         --gc-interval is opt-in (absent = disabled) — runs a gc sweep on that cadence\n      \
         (see the gc subcommand below). --min-copies is how many servers must hold a\n      \
         /v1/keys write before it is confirmed (default: a majority).\n      \
         --scrub-interval is how often stored objects are checked for damage and\n      \
         repaired from another server (0 = never). TLS is also opt-in (absent = plain HTTP,\n      \
         logged as a warning at startup) — bring a cert/key pair, or use\n      \
         --tls-self-signed to generate and reuse one automatically (see README's\n      \
         Security model / TLS section for the tradeoff between the two).\n\n  \
         rym-storage deploy --data-dir DIR --deploy-ip IP --remote-path DIR\n      \
         [--ssh-user USER] [--ssh-port 22] [--listen-port 4001] [--api-port 8787]\n      \
         [--api-token TOKEN] [--self-addr MULTIADDR] [--tls-self-signed]\n      \
         Requires admin.key (like add-peer). Generates a fresh node identity for the\n      \
         new node locally, registers it in the cluster config (bumped + re-signed,\n      \
         same as add-peer), then ships that identity + the signed config + the\n      \
         current binary + a start.sh to IP:DIR over ssh/scp. Only persists the config\n      \
         change here once the copy succeeds. The remote machine needs nothing done to\n      \
         it beforehand beyond accepting your ssh key — running start.sh there brings\n      \
         it up already a full cluster member, no join/add-peer needed on that end,\n      \
         and it starts fetching+materializing every registered dataset automatically.\n      \
         --self-addr registers THIS node's own address too, same as add-peer, if it's\n      \
         not in the peer list yet. --tls-self-signed bakes --tls-self-signed into the\n      \
         generated start.sh, so the new node serves HTTPS from its first start instead\n      \
         of plain HTTP — worth it by default for a real remote host, see \"TLS\" above.\n\n  \
         rym-storage gc --data-dir DIR [--dry-run] [--min-age-secs 3600]\n      \
         Reclaims blobs nothing references any more: superseded content from a\n      \
         dataset's previous manifest version(s). Never touches a blob directly PUT\n      \
         via the HTTP API unless it's since been DELETEd (see HTTP API reference) —\n      \
         those are tracked separately and kept forever until then. A blob younger\n      \
         than --min-age-secs is never reclaimed regardless, so a concurrent in-flight\n      \
         PUT/dataset-publish on a `run`ning node can't have its not-yet-referenced\n      \
         blobs swept out from under it. --dry-run reports what would happen without\n      \
         deleting anything.\n"
    );
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");

    match cmd {
        "init" => cmd_init(&args)?,
        "join" => cmd_join(&args)?,
        "add-peer" => cmd_add_peer(&args)?,
        "remove-peer" => cmd_remove_peer(&args)?,
        "admin-rotate" => cmd_admin_rotate(&args)?,
        "admin-force-trust" => cmd_admin_force_trust(&args)?,
        "dataset-init" => cmd_dataset_init(&args)?,
        "add-dataset" => cmd_add_dataset(&args)?,
        "dataset-publish" => cmd_dataset_publish(&args)?,
        "dataset-watch" => watch::cmd_dataset_watch(&args).await?,
        "deploy" => deploy::cmd_deploy(&args)?,
        "gc" => gc::cmd_gc(&args)?,
        "run" => cmd_run(&args).await?,
        _ => print_usage(),
    }
    Ok(())
}

pub(crate) fn arg_value(args: &[String], flag: &str, default: Option<&str>) -> Result<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
        .or_else(|| default.map(String::from))
        .ok_or_else(|| anyhow!("missing required flag {flag}"))
}

/// Like `arg_value`, but collects every occurrence of a repeatable flag
/// instead of just the first — used by `dataset-publish --file` (one per
/// file in the dataset).
pub(crate) fn arg_values(args: &[String], flag: &str) -> Vec<String> {
    args.iter()
        .zip(args.iter().skip(1))
        .filter(|(a, _)| a.as_str() == flag)
        .map(|(_, v)| v.clone())
        .collect()
}

#[cfg(test)]
mod arg_parsing_tests {
    use super::{arg_value, arg_values};

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn arg_value_finds_flag() {
        let a = args(&["run", "--data-dir", "./node-a", "--listen", "/ip4/0.0.0.0/tcp/4001"]);
        assert_eq!(arg_value(&a, "--data-dir", None).unwrap(), "./node-a");
    }

    #[test]
    fn arg_value_falls_back_to_default() {
        let a = args(&["run"]);
        assert_eq!(arg_value(&a, "--listen", Some("/ip4/0.0.0.0/tcp/4001")).unwrap(), "/ip4/0.0.0.0/tcp/4001");
    }

    #[test]
    fn arg_value_errors_when_missing_and_no_default() {
        let a = args(&["run"]);
        assert!(arg_value(&a, "--data-dir", None).is_err());
    }

    #[test]
    fn arg_value_errors_when_flag_is_last_token_with_no_value() {
        let a = args(&["run", "--data-dir"]);
        assert!(arg_value(&a, "--data-dir", None).is_err());
    }

    #[test]
    fn arg_values_collects_every_occurrence_in_order() {
        let a = args(&["dataset-publish", "--file", "a:a", "--name", "ds", "--file", "b:b"]);
        assert_eq!(arg_values(&a, "--file"), vec!["a:a".to_string(), "b:b".to_string()]);
    }

    #[test]
    fn arg_values_empty_when_flag_absent() {
        let a = args(&["run"]);
        assert!(arg_values(&a, "--file").is_empty());
    }
}

fn cmd_init(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", Some("./data"))?;
    let paths = Paths::new(&data_dir);
    std::fs::create_dir_all(&data_dir)?;

    let node_key = identity::load_or_generate_node_key(&paths.node_key)?;
    let admin_key = identity::load_or_generate_signing_key(&paths.admin_key)?;
    let cfg = config::new_cluster(&admin_key);
    cfg.save(&paths.config)?;

    println!("Initialized new cluster in {data_dir}");
    println!("  node peer id      : {}", libp2p::PeerId::from(node_key.public()));
    println!("  swarm key (share these three with nodes that `join`):");
    println!("    swarm-key       : {}", cfg.swarm_key_hex);
    println!("    object-key      : {}", cfg.object_key_hex);
    println!("    admin-verify-key: {}", cfg.admin_verify_key_hex);
    println!(
        "  ⚠ admin.key was written to {} — back it up, keep it off untrusted storage nodes.\n    It's the only thing that can authorize adding/removing peers.",
        paths.admin_key.display()
    );
    Ok(())
}

fn cmd_join(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let swarm_key_hex = arg_value(args, "--swarm-key", None)?;
    let object_key_hex = arg_value(args, "--object-key", None)?;
    let admin_verify_key_hex = arg_value(args, "--admin-verify-key", None)?;
    let paths = Paths::new(&data_dir);
    std::fs::create_dir_all(&data_dir)?;

    let node_key = identity::load_or_generate_node_key(&paths.node_key)?;

    // A joining node starts from an unsigned, version-0 stub config that
    // only carries the swarm key + object key + admin verify key. It has
    // no peers yet and will accept a signed replacement the moment it
    // connects to any node that's already in the cluster (see
    // handle_event's ConfigSync branch) — don't hand-edit the peer list
    // here, that's what add-peer + sync are for.
    let cfg = ClusterConfig {
        version: 0,
        swarm_key_hex,
        object_key_hex,
        admin_verify_key_hex,
        peers: Vec::new(),
        datasets: Vec::new(),
        members_only: false,
        signature_hex: None,
        admin_rotations: Vec::new(),
        rotation_hex: None,
    };
    cfg.save(&paths.config)?;

    println!("Set up node to join existing cluster in {data_dir}");
    println!("  node peer id: {}", libp2p::PeerId::from(node_key.public()));
    println!("  Now: on an existing node, run `add-peer` with this peer id and this node's");
    println!("  listen address, then start this node with `run` — pointing --listen wherever");
    println!("  makes sense — and dial/be dialed by one existing member; it'll pick up the");
    println!("  full peer list automatically via config-sync.");
    Ok(())
}

fn cmd_add_peer(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let peer_id = arg_value(args, "--peer-id", None)?;
    let addr = arg_value(args, "--addr", None)?;
    let self_addr = arg_value(args, "--self-addr", None).ok();
    let paths = Paths::new(&data_dir);

    let admin_key = identity::load_or_generate_signing_key(&paths.admin_key).context(
        "add-peer requires admin.key to be present (run `init` first, on the admin's machine)",
    )?;
    let node_key = identity::load_or_generate_node_key(&paths.node_key)?;
    let local_peer_id = libp2p::PeerId::from(node_key.public()).to_string();
    let mut cfg = ClusterConfig::load(&paths.config)?;
    cfg.verify()
        .context("existing config's signature doesn't verify — refusing to build on it")?;

    if cfg.peers.iter().any(|p| p.peer_id == peer_id) {
        return Err(anyhow!("peer {peer_id} already in config"));
    }
    cfg.peers.push(PeerEntry {
        peer_id: peer_id.clone(),
        addr: addr.clone(),
    });

    // The peer list is what gets replicated wholesale to every node via
    // config-sync (see merge_incoming). init() starts with an empty peer
    // list and add-peer only ever adds "the other guy" — so unless this
    // node (the one holding admin.key) also registers itself, the synced
    // config a peer like `peer_id` ends up with won't mention this node at
    // all. That peer would then dial nobody on its next restart (its own
    // entry is skipped in the dial loop) and stay permanently disconnected
    // from the cluster. Register self here, once, the first time it's
    // missing, so every synced config carries a dialable address for every
    // member, in both directions.
    let self_registered = match &self_addr {
        Some(self_addr) if !cfg.peers.iter().any(|p| p.peer_id == local_peer_id) => {
            cfg.peers.push(PeerEntry {
                peer_id: local_peer_id.clone(),
                addr: self_addr.clone(),
            });
            true
        }
        _ => false,
    };

    cfg.version += 1;
    cfg.sign(&admin_key);
    cfg.save(&paths.config)?;

    println!("Added peer {peer_id} @ {addr}, config now at version {}", cfg.version);
    println!("It will replicate to other nodes via config-sync once they connect to this one.");
    if self_registered {
        println!(
            "Also registered this node ({local_peer_id}) @ {} in the peer list, so {peer_id} \
             (and any future peer) can dial back to it after its own restart.",
            self_addr.as_deref().unwrap_or_default()
        );
    } else if !cfg.peers.iter().any(|p| p.peer_id == local_peer_id) {
        println!(
            "⚠ this node ({local_peer_id}) is not itself in the peer list — other nodes won't \
             be able to dial back to it once they restart. Re-run with --self-addr <this node's \
             dialable multiaddr> to fix that."
        );
    }
    Ok(())
}

/// Take a server out of the cluster for good. Every other node then refuses
/// it, and any other server not in the list, even though it still holds the
/// swarm key.
fn cmd_remove_peer(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let peer_id = arg_value(args, "--peer-id", None)?;
    let paths = Paths::new(&data_dir);
    if !paths.admin_key.exists() {
        return Err(anyhow!("remove-peer requires admin.key — run it on the admin's machine"));
    }
    let admin_key = identity::load_or_generate_signing_key(&paths.admin_key)?;
    let local = PeerId::from(identity::load_or_generate_node_key(&paths.node_key)?.public()).to_string();
    let mut cfg = ClusterConfig::load(&paths.config)?;
    cfg.verify().context("existing config's signature doesn't verify — refusing to build on it")?;

    if peer_id == local {
        return Err(anyhow!("that is this node — remove it from another machine that holds admin.key"));
    }
    if !cfg.peers.iter().any(|p| p.peer_id == peer_id) {
        return Err(anyhow!("peer {peer_id} is not in the config"));
    }
    if !cfg.peers.iter().any(|p| p.peer_id == local) {
        // From here on only listed servers are accepted, so an unlisted
        // admin node would lock itself out.
        let addr = arg_value(args, "--self-addr", None)
            .context("this node isn't in the peer list; pass --self-addr <its dialable multiaddr>")?;
        cfg.peers.push(PeerEntry { peer_id: local, addr });
    }
    cfg.peers.retain(|p| p.peer_id != peer_id);
    cfg.members_only = true;
    cfg.version += 1;
    cfg.sign(&admin_key);
    cfg.save(&paths.config)?;

    println!("Removed peer {peer_id}, config now at version {}.", cfg.version);
    println!("The cluster now accepts only the {} listed server(s).", cfg.peers.len());
    println!("⚠ The removed server still has the object key and whatever was on its disk.");
    Ok(())
}

/// Rename an existing `admin.key` aside (owner-only, same permissions
/// carried over) rather than deleting it outright — a safety net for the
/// legitimate-operator case (undo, audit trail), not a claim that it's
/// still safe to trust if this rotation was prompted by a suspected leak.
/// Shared by `admin-rotate` and `admin-force-trust`, both of which replace
/// this node's admin.key.
fn backup_existing_admin_key(paths: &Paths) -> Result<Option<PathBuf>> {
    if !paths.admin_key.exists() {
        return Ok(None);
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup_path = paths.root.join(format!("admin.key.rotated-{ts}"));
    std::fs::rename(&paths.admin_key, &backup_path)
        .with_context(|| format!("backing up {} to {}", paths.admin_key.display(), backup_path.display()))?;
    Ok(Some(backup_path))
}

/// Planned admin-key rotation: run from the node that already holds the
/// CURRENT admin.key. Generates a fresh key, has the old key sign a
/// rotation proof for it (see `ClusterConfig::rotate_admin`), and saves a
/// new config carrying both — every other node adopts it automatically via
/// ordinary config-sync (see `ClusterConfig::merge_incoming`'s rotation
/// branch), no manual per-node action needed. This is the case where "a
/// graceful recovery path" is actually possible: it requires the old key,
/// so it's for rotating on a schedule or ahead of e.g. an operator
/// departing — not for after the old key is already gone (see
/// `admin-force-trust` for that).
fn cmd_admin_rotate(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let paths = Paths::new(&data_dir);

    let old_admin_key = identity::load_or_generate_signing_key(&paths.admin_key).context(
        "admin-rotate requires admin.key to be present (run `init` first, on the admin's machine)",
    )?;
    let mut cfg = ClusterConfig::load(&paths.config)?;
    cfg.verify()
        .context("existing config's signature doesn't verify — refusing to build on it")?;

    let new_admin_key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let new_verify_key_hex = hex::encode(new_admin_key.verifying_key().to_bytes());
    let old_verify_key_hex = hex::encode(old_admin_key.verifying_key().to_bytes());

    cfg.rotate_admin(&old_admin_key, &new_admin_key);
    cfg.save(&paths.config)?;

    let backup = backup_existing_admin_key(&paths)?;
    crate::fsutil::write_private_atomic(&paths.admin_key, &new_admin_key.to_bytes())
        .with_context(|| format!("writing new admin key to {}", paths.admin_key.display()))?;

    println!("Rotated admin key. Cluster config now at version {}.", cfg.version);
    println!("  old admin-verify-key: {old_verify_key_hex}");
    println!("  new admin-verify-key: {new_verify_key_hex}");
    if let Some(p) = backup {
        println!(
            "  old admin.key backed up to {} — securely delete it once you've confirmed the \
             rotation propagated everywhere, especially if this rotation was prompted by a \
             suspected leak of the old key.",
            p.display()
        );
    }
    println!(
        "This propagates automatically via config-sync to every other node, the same way any \
         other config change does (add-peer, add-dataset, ...) — no manual per-node action \
         needed, unlike the old admin-key-loss recovery path."
    );
    Ok(())
}

/// Emergency admin-key recovery for when the OLD key is genuinely gone
/// (lost, or compromised so it can no longer be trusted) — `admin-rotate`
/// isn't possible without it, since a rotation proof can only be produced
/// by the key being rotated away from. There is no way to make this fully
/// automatic without breaking the whole point of pinning an admin key: if
/// a higher version with a self-consistent signature were enough on its
/// own, anyone could mint their own admin identity. So this still has to
/// be run once per node (an inherent property of losing the key, not a
/// gap in this command) — what it fixes relative to the old "re-`join`
/// every node" recovery path is that it (a) doesn't require the old key at
/// all, (b) preserves the existing peer list/datasets/swarm+object keys
/// instead of wiping them back to empty, and (c) is a single explicit,
/// clearly-named command instead of hand-editing `cluster.toml`.
///
/// Two-step workflow across the cluster:
/// 1. On ONE node (the new admin machine): `admin-force-trust --force`
///    with no `--new-admin-verify-key` — generates a fresh admin key here,
///    forces this node's own config to trust it, and self-signs (this
///    node ends up with a fully valid config, since it holds the new key).
/// 2. On every OTHER node: `admin-force-trust --new-admin-verify-key
///    <hex from step 1> --force` — forces trust in that key without
///    holding it, leaving this node's config unsigned (same bootstrap
///    state as a freshly-`join`ed node) until it syncs a properly-signed
///    version from the step-1 node (or any node that already has it) via
///    ordinary config-sync cascading.
fn cmd_admin_force_trust(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    if !args.iter().any(|a| a == "--force") {
        return Err(anyhow!(
            "admin-force-trust bypasses this cluster's normal cryptographic verification of \
             admin-key changes — pass --force to confirm you've established the new admin key's \
             legitimacy some other way (e.g. directly from whoever now holds it), not just via \
             a signature this tool can check"
        ));
    }
    let new_verify_key_arg = arg_value(args, "--new-admin-verify-key", None).ok();
    let paths = Paths::new(&data_dir);
    let mut cfg = ClusterConfig::load(&paths.config)?;

    let (new_verify_key_hex, holds_new_key) = match new_verify_key_arg {
        Some(hex_str) => {
            let bytes = hex::decode(&hex_str).context("--new-admin-verify-key must be hex")?;
            if bytes.len() != 32 {
                return Err(anyhow!("--new-admin-verify-key must be exactly 32 bytes (64 hex chars)"));
            }
            (hex_str, false)
        }
        None => {
            let backup = backup_existing_admin_key(&paths)?;
            if let Some(p) = &backup {
                println!("Backed up existing admin.key to {}", p.display());
            }
            let new_key = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
            crate::fsutil::write_private_atomic(&paths.admin_key, &new_key.to_bytes())
                .with_context(|| format!("writing new admin key to {}", paths.admin_key.display()))?;
            (hex::encode(new_key.verifying_key().to_bytes()), true)
        }
    };

    cfg.admin_verify_key_hex = new_verify_key_hex.clone();
    cfg.admin_rotations.clear();
    cfg.rotation_hex = None; // no valid rotation proof is possible on this path — see doc comment above
    cfg.signature_hex = None;
    if holds_new_key {
        // Bump + self-sign ONLY here, not on a trust-only node below — this
        // is what makes ordinary config-sync ("higher version wins") do the
        // rest of the propagation for free, with no protocol changes. Every
        // trust-only node keeps whatever version it already had (still
        // unsigned, so it starts this node in the same bootstrap-trust
        // state a fresh `join` would), which is guaranteed to compare as
        // OLDER than this node's bumped-and-signed version the moment they
        // reconnect — if both sides bumped independently instead, they
        // could land on the same version with different (signed vs
        // unsigned) content, which config-sync's version-only comparison
        // has no way to break the tie on.
        cfg.version += 1;
        let new_key = identity::load_or_generate_signing_key(&paths.admin_key)?;
        cfg.sign(&new_key);
    }
    cfg.save(&paths.config)?;

    println!("Forced admin key to {new_verify_key_hex} (cluster config now at version {}).", cfg.version);
    if holds_new_key {
        println!("This node now holds the new admin.key and its config is fully signed.");
        println!(
            "Run `admin-force-trust --data-dir <dir> --new-admin-verify-key {new_verify_key_hex} \
             --force` on every OTHER node in the cluster — this does not propagate on its own to \
             nodes that haven't already been told to trust the new key."
        );
    } else {
        println!(
            "This node now trusts {new_verify_key_hex} but its own config is unsigned until it \
             syncs a properly-signed version from a node that holds the new admin.key (same \
             bootstrap state as a freshly-`join`ed node) — its peers/datasets are preserved \
             either way, unlike `join`."
        );
    }
    Ok(())
}

fn cmd_dataset_init(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let name = arg_value(args, "--name", None)?;
    let paths = Paths::new(&data_dir);
    std::fs::create_dir_all(paths.dataset_dir(&name))?;

    let writer_key = identity::load_or_generate_signing_key(&paths.dataset_writer_key_path(&name))?;

    println!("Initialized writer key for dataset '{name}' in {data_dir}");
    println!("  writer-verify-key: {}", hex::encode(writer_key.verifying_key().to_bytes()));
    println!("  Register it on the admin node with:");
    println!(
        "    rym-storage add-dataset --data-dir <admin-data-dir> --name {name} \\\n      \
         --writer-verify-key {}",
        hex::encode(writer_key.verifying_key().to_bytes())
    );
    Ok(())
}

fn cmd_add_dataset(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let name = arg_value(args, "--name", None)?;
    let writer_verify_key_hex = arg_value(args, "--writer-verify-key", None)?;
    let paths = Paths::new(&data_dir);

    let admin_key = identity::load_or_generate_signing_key(&paths.admin_key).context(
        "add-dataset requires admin.key to be present (run `init` first, on the admin's machine)",
    )?;
    let mut cfg = ClusterConfig::load(&paths.config)?;
    cfg.verify()
        .context("existing config's signature doesn't verify — refusing to build on it")?;

    if cfg.datasets.iter().any(|d| d.name == name) {
        return Err(anyhow!("dataset '{name}' already registered"));
    }
    cfg.datasets.push(DatasetDescriptor {
        name: name.clone(),
        writer_verify_key_hex: writer_verify_key_hex.clone(),
    });
    cfg.version += 1;
    cfg.sign(&admin_key);
    cfg.save(&paths.config)?;

    println!(
        "Registered dataset '{name}' (writer key {writer_verify_key_hex}), cluster config now at version {}",
        cfg.version
    );
    println!("It will replicate to other nodes via config-sync once they connect to this one.");
    Ok(())
}

fn cmd_dataset_publish(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let name = arg_value(args, "--name", None)?;
    let paths = Paths::new(&data_dir);

    let cfg = ClusterConfig::load(&paths.config)?;
    if cfg.signature_hex.is_some() {
        cfg.verify()
            .context("cluster config signature invalid — refusing to publish against it")?;
    }
    if !cfg.datasets.iter().any(|d| d.name == name) {
        return Err(anyhow!(
            "dataset '{name}' isn't registered in this node's cluster config — run \
             `add-dataset` (on the admin node) first, and let it sync here"
        ));
    }
    let object_key = cfg.object_key()?;
    let writer_key_path = paths.dataset_writer_key_path(&name);
    // load_or_generate_signing_key happily *mints a new key* if the file's
    // missing — right for dataset-init (that's the point), wrong here: a
    // publish against a dataset whose writer key was never generated on
    // this data-dir must fail loudly, not silently sign with a fresh key
    // nobody registered (which would publish successfully but never verify
    // anywhere, on this node or any peer — a no-op dressed as success).
    if !writer_key_path.exists() {
        return Err(anyhow!(
            "no writer key for dataset '{name}' at {} — run `dataset-init --data-dir {data_dir} \
             --name {name}` first",
            writer_key_path.display()
        ));
    }
    let writer_key = identity::load_or_generate_signing_key(&writer_key_path)?;

    let file_specs = arg_values(args, "--file");
    if file_specs.is_empty() {
        return Err(anyhow!("at least one --file LOCAL_PATH:REL_PATH is required"));
    }
    let mut files = Vec::with_capacity(file_specs.len());
    for spec in &file_specs {
        let (local_path, rel_path) = spec
            .split_once(':')
            .ok_or_else(|| anyhow!("--file must be LOCAL_PATH:REL_PATH, got '{spec}'"))?;
        files.push((std::path::PathBuf::from(local_path), rel_path.to_string()));
    }

    let blob_store = storage::BlobStore::new(&paths.blobs_dir)?;
    let manifest_path = paths.dataset_manifest_path(&name);
    // Reads and encrypts each file in CHUNK_SIZE pieces rather than loading
    // it into memory whole first — a multi-gigabyte backup file shouldn't
    // need multiple gigabytes of free RAM just to publish. Same logic
    // `dataset-watch` uses for its automatic publishes.
    let manifest = watch::publish_dataset_version(&blob_store, &object_key, &writer_key, &manifest_path, &name, &files)?;

    println!(
        "Published dataset '{name}' version {} ({} file(s))",
        manifest.version,
        manifest.entries.len()
    );
    println!(
        "A `run`ning node on this data-dir will pick it up within ~5s; other nodes get it \
         via dataset-sync once they resync with this one."
    );
    Ok(())
}

async fn cmd_run(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", None)?;
    let listen_addr = arg_value(args, "--listen", Some("/ip4/0.0.0.0/tcp/4001"))?;
    let api_listen = arg_value(args, "--api-listen", Some("127.0.0.1:8787"))?;
    let api_token = arg_value(args, "--api-token", None)
        .ok()
        .or_else(|| std::env::var("RYM_API_TOKEN").ok())
        .ok_or_else(|| anyhow!("no API token: pass --api-token or set RYM_API_TOKEN"))?;
    // Absent (default) disables periodic GC entirely — same behavior as
    // before this existed. Set to opt in once you're comfortable with what
    // `gc` reclaims (see its --dry-run output first).
    let gc_interval_secs: Option<u64> = match arg_value(args, "--gc-interval", None) {
        Ok(v) => Some(v.parse().context("--gc-interval must be a non-negative integer")?),
        Err(_) => None,
    };
    let gc_min_age_secs: u64 = arg_value(args, "--gc-min-age-secs", Some("3600"))?
        .parse()
        .context("--gc-min-age-secs must be a non-negative integer")?;
    let min_copies: Option<usize> = match arg_value(args, "--min-copies", None) {
        Ok(v) => Some(v.parse().ok().filter(|n| *n > 0).context("--min-copies must be a positive integer")?),
        Err(_) => None,
    };
    let scrub_interval_secs: u64 = arg_value(args, "--scrub-interval", Some("86400"))?
        .parse()
        .context("--scrub-interval must be a number of seconds, 0 to disable")?;
    let paths = Paths::new(&data_dir);

    // TLS is opt-in on three mutually exclusive paths: bring your own
    // cert/key, ask for a self-signed one, or (default, unchanged from
    // before TLS support existed) plain HTTP. See tls.rs for why
    // self-signed is a real option here, not just a toy.
    let tls_cert = arg_value(args, "--tls-cert", None).ok();
    let tls_key = arg_value(args, "--tls-key", None).ok();
    let tls_self_signed = args.iter().any(|a| a == "--tls-self-signed");
    let tls_self_signed_hosts = arg_values(args, "--tls-self-signed-host");
    if tls_self_signed && (tls_cert.is_some() || tls_key.is_some()) {
        return Err(anyhow!("--tls-self-signed is mutually exclusive with --tls-cert/--tls-key"));
    }
    let tls_paths: Option<(PathBuf, PathBuf)> = match (tls_cert, tls_key, tls_self_signed) {
        (None, None, false) => None,
        (Some(cert), Some(key), false) => Some((PathBuf::from(cert), PathBuf::from(key))),
        (None, None, true) => Some(tls::ensure_self_signed(&paths.tls_dir, &tls_self_signed_hosts)?),
        (Some(_), None, false) | (None, Some(_), false) => {
            return Err(anyhow!("--tls-cert and --tls-key must both be given together"))
        }
        (Some(_), _, true) | (_, Some(_), true) => unreachable!("ruled out above"),
    };
    if tls_paths.is_none() {
        tracing::warn!(
            "HTTP API starting without TLS — traffic (including the bearer token) is \
             unencrypted on the wire. Pass --tls-cert/--tls-key or --tls-self-signed to enable it."
        );
    }

    let node_key = identity::load_or_generate_node_key(&paths.node_key)?;
    let local_peer_id = PeerId::from(node_key.public());
    let mut cfg = ClusterConfig::load(&paths.config)?;
    if cfg.signature_hex.is_some() {
        cfg.verify().context("config signature invalid — refusing to start")?;
    }
    let mut cfg_mtime = file_mtime(&paths.config);
    let psk = PreSharedKey::new(cfg.swarm_key()?);
    // Arc'd so PutObject/GetObject can hand a clone into a spawn_blocking
    // task instead of doing multi-gigabyte disk I/O inline on this loop —
    // see handle_api_command.
    let blob_store = std::sync::Arc::new(storage::BlobStore::new(&paths.blobs_dir)?);
    fsutil::remove_stale_temp_files(&paths.blobs_dir)?;
    let key_store = std::sync::Arc::new(keys::KeyStore::open(&paths.keys_dir, blob_store.clone(), keys::now_ms())?);

    // In-memory dataset manifests (see dataset.rs), one per dataset this
    // node's cluster config knows about, loaded from whatever's already on
    // disk locally (nothing, for a dataset this node has never seen a
    // publish or sync for). `manifest_mtimes` backs the same out-of-band
    // reload-on-change mechanism `cfg_mtime` gives cluster.toml, below.
    let mut manifests: HashMap<String, DatasetManifest> = HashMap::new();
    let mut manifest_mtimes: HashMap<String, Option<std::time::SystemTime>> = HashMap::new();
    for d in &cfg.datasets {
        let manifest_path = paths.dataset_manifest_path(&d.name);
        manifest_mtimes.insert(d.name.clone(), file_mtime(&manifest_path));
        // Route through merge_incoming (starting from a fresh version-0
        // manifest) rather than trusting the file on disk outright — a
        // corrupted, hand-edited, or pre-signing-enforcement leftover
        // manifest.toml must not be adopted as-is just because it's the
        // one sitting in the data-dir at startup; it has to verify against
        // this dataset's registered writer key like every other manifest
        // this node ever adopts.
        if let Ok(loaded) = DatasetManifest::load(&manifest_path) {
            let entry = manifests
                .entry(d.name.clone())
                .or_insert_with(|| DatasetManifest::new(d.name.clone()));
            if let Err(e) = entry.merge_incoming(loaded, &d.writer_verify_key_hex) {
                tracing::warn!(dataset = %d.name, error = %e, "local dataset manifest failed verification at startup — ignoring, starting from version 0");
            }
        }
    }

    tracing::info!(%local_peer_id, "starting node");

    let transport = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true))
        .and_then(move |socket, _| PnetConfig::new(psk).handshake(socket))
        .upgrade(upgrade::Version::V1Lazy)
        .authenticate(noise::Config::new(&node_key).context("noise config")?)
        .multiplex(yamux::Config::default())
        .timeout(Duration::from_secs(20))
        .boxed();

    let behaviour = RymBehaviour {
        identify: identify::Behaviour::new(identify::Config::new(
            "/rym-storage/1.0.0".into(),
            node_key.public(),
        )),
        blobs: request_response::cbor::Behaviour::new(
            [(BLOB_PROTOCOL, ProtocolSupport::Full)],
            request_response::Config::default(),
        ),
        config_sync: request_response::cbor::Behaviour::new(
            [(CONFIG_SYNC_PROTOCOL, ProtocolSupport::Full)],
            request_response::Config::default(),
        ),
        dataset_sync: request_response::cbor::Behaviour::new(
            [(DATASET_SYNC_PROTOCOL, ProtocolSupport::Full)],
            request_response::Config::default(),
        ),
        replicate: request_response::cbor::Behaviour::new(
            [(REPLICATE_PROTOCOL, ProtocolSupport::Full)],
            request_response::Config::default().with_request_timeout(REPLICATE_TIMEOUT),
        ),
        key_sync: request_response::cbor::Behaviour::new(
            [(KEY_SYNC_PROTOCOL, ProtocolSupport::Full)],
            request_response::Config::default(),
        ),
    };

    let mut swarm = Swarm::new(
        transport,
        behaviour,
        local_peer_id,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(60)),
    );

    swarm.listen_on(listen_addr.parse::<Multiaddr>().context("bad --listen address")?)?;

    let (internal_tx, mut internal_rx) = mpsc::unbounded_channel::<Internal>();
    let mut repl = Replicator::new(key_store.clone(), blob_store.clone(), min_copies, internal_tx);
    repl.maintain_connections(&mut swarm, &cfg);

    if scrub_interval_secs > 0 {
        let key_store = key_store.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(scrub_interval_secs)).await;
                let key_store = key_store.clone();
                match tokio::task::spawn_blocking(move || key_store.scrub(Duration::from_millis(5))).await {
                    Ok(Ok(0)) => tracing::info!("scrub finished, no damage found"),
                    Ok(Ok(damaged)) => tracing::warn!(damaged, "scrub removed damaged blobs, repairing from peers"),
                    Ok(Err(e)) => tracing::warn!(error = %e, "scrub failed"),
                    Err(e) => tracing::warn!(error = %e, "scrub task panicked"),
                }
            }
        });
    }

    // Fresh on every start: any file left here is from a PUT that never
    // finished (client disconnected mid-upload, or the process was killed
    // before the node loop replied) — nothing resumes from it, so it's
    // always safe to discard at startup rather than leaking disk forever.
    if paths.tmp_uploads_dir.exists() {
        std::fs::remove_dir_all(&paths.tmp_uploads_dir)?;
    }
    std::fs::create_dir_all(&paths.tmp_uploads_dir)?;
    // Arc'd for the same reason blob_store is — PutObject/DeleteObject
    // handling touches it from a spawned task rather than blocking this
    // loop, and `gc`'s own process reads the same directory independently.
    let root_registry = std::sync::Arc::new(gc::RootRegistry::new(&paths.object_roots_dir)?);

    // HTTP API runs as its own task; it only ever talks to this loop
    // through `cmd_rx`, never touching the Swarm directly.
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ApiCommand>(256);
    let api_state = ApiState {
        cmd_tx,
        token: std::sync::Arc::new(api_token),
        tmp_dir: paths.tmp_uploads_dir.clone(),
        blob_store: blob_store.clone(),
        metrics: std::sync::Arc::new(metrics::HttpMetrics::default()),
    };
    let api_addr: std::net::SocketAddr = api_listen.parse().context("bad --api-listen address")?;
    match tls_paths {
        Some((cert_path, key_path)) => {
            tokio::spawn(async move {
                if let Err(e) = api::serve_tls(api_addr, api_state, cert_path, key_path).await {
                    tracing::error!(error = %e, "HTTPS API server exited");
                }
            });
        }
        None => {
            tokio::spawn(async move {
                if let Err(e) = api::serve(api_addr, api_state).await {
                    tracing::error!(error = %e, "HTTP API server exited");
                }
            });
        }
    }

    // Outstanding network blob fetches, keyed by the OutboundRequestId
    // libp2p handed back from send_request. Filled in on GetObject when
    // the object isn't local; drained when a Blobs::Response event for
    // that request id arrives (or the requesting peer disconnects, which
    // we don't special-case here — the HTTP caller will just see a
    // timeout-shaped None if you add one; see README caveats).
    let mut pending_gets: PendingGets = HashMap::new();
    // See MaterializedIndex's doc comment — tracks which (dataset, path,
    // hash) triples have actually been written to datasets-materialized/,
    // for the /v1/datasets status endpoint.
    let materialized_index: MaterializedIndex = Default::default();

    // Materialize whatever datasets this node already knows about as of
    // startup — covers both a node that's been offline and comes back to
    // find its materialized copy stale or missing, and one running for the
    // first time against a data-dir that already has synced manifests but
    // never had a chance to write their content out to
    // datasets-materialized/ (e.g. the directory was cleared by hand).
    match cfg.object_key() {
        Ok(object_key) => {
            for manifest in manifests.values() {
                materialize_dataset(&mut swarm, &blob_store, object_key, &paths, manifest, &cfg.peers, &materialized_index, &mut pending_gets);
            }
        }
        Err(e) => tracing::warn!(error = %e, "bad object key — can't materialize datasets at startup"),
    }

    let mut sync_tick = tokio::time::interval(Duration::from_secs(30));
    let mut repl_tick = tokio::time::interval(Duration::from_secs(5));
    let mut purge_tick = tokio::time::interval(Duration::from_secs(60));
    // add-peer writes cluster.toml straight to disk and never talks to a
    // running node — so without this, `add-peer`'d against a node's own
    // data-dir while it's already `run`ning is silently stranded on disk
    // until the process is restarted (it has no peer of its own to sync a
    // newer version *from*). Poll for out-of-band edits and adopt them the
    // same way a peer-synced config would be adopted.
    let mut cfg_reload_tick = tokio::time::interval(Duration::from_secs(5));
    // Placeholder duration when disabled (the common case, see
    // gc_interval_secs above) — the `if` guard on the select! branch below
    // is what actually stops it from ever firing meaningfully.
    let mut gc_tick = tokio::time::interval(Duration::from_secs(gc_interval_secs.unwrap_or(3600)));

    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                handle_event(&mut swarm, event, &mut cfg, &paths, &blob_store, &materialized_index, &mut pending_gets, &mut manifests, &mut repl)?;
            }
            Some(message) = internal_rx.recv() => {
                repl.on_internal(&mut swarm, &cfg, &mut pending_gets, message);
            }
            _ = repl_tick.tick() => {
                repl.maintain_connections(&mut swarm, &cfg);
                repl.sync_all(&mut swarm, &cfg);
                repl.repair(&mut swarm, &cfg, &mut pending_gets);
            }
            _ = purge_tick.tick() => repl.purge(),
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(ApiCommand::Key(cmd)) => repl.on_command(&mut swarm, &cfg, &mut pending_gets, cmd),
                    Some(cmd) => handle_api_command(&mut swarm, cmd, &cfg, &blob_store, &root_registry, &manifests, &materialized_index, &mut pending_gets, &repl)?,
                    None => { /* all senders dropped; keep running the swarm anyway */ }
                }
            }
            _ = gc_tick.tick(), if gc_interval_secs.is_some() => {
                match cfg.object_key() {
                    Ok(object_key) => {
                        let blob_store = blob_store.clone();
                        let root_registry = root_registry.clone();
                        let keys_dir = paths.keys_dir.clone();
                        let manifests_snapshot: Vec<DatasetManifest> = manifests.values().cloned().collect();
                        let min_age = Duration::from_secs(gc_min_age_secs);
                        tokio::spawn(async move {
                            let result = tokio::task::spawn_blocking(move || -> Result<gc::GcStats> {
                                let mut live = gc::collect_live_set(&blob_store, &object_key, &root_registry, manifests_snapshot.iter())?;
                                live.extend(keys::referenced_blobs(&keys_dir)?);
                                gc::sweep(&blob_store, &live, min_age, false)
                            }).await;
                            match result {
                                Ok(Ok(stats)) => tracing::info!(?stats, "periodic gc sweep"),
                                Ok(Err(e)) => tracing::warn!(error = %e, "periodic gc sweep failed"),
                                Err(e) => tracing::warn!(error = %e, "periodic gc sweep task panicked"),
                            }
                        });
                    }
                    Err(e) => tracing::warn!(error = %e, "periodic gc: bad object key — skipping this cycle"),
                }
            }
            _ = sync_tick.tick() => {
                let connected: Vec<PeerId> = swarm.connected_peers().cloned().collect();
                for peer in &connected {
                    swarm.behaviour_mut().config_sync.send_request(
                        peer,
                        ConfigSyncRequest { our_version: cfg.version },
                    );
                }
                for d in &cfg.datasets {
                    let our_version = manifests.get(&d.name).map(|m| m.version).unwrap_or(0);
                    for peer in &connected {
                        swarm.behaviour_mut().dataset_sync.send_request(
                            peer,
                            DatasetSyncRequest { dataset_name: d.name.clone(), our_version },
                        );
                    }
                }
            }
            _ = cfg_reload_tick.tick() => {
                let current_mtime = file_mtime(&paths.config);
                if current_mtime != cfg_mtime {
                    cfg_mtime = current_mtime;
                    reload_config_from_disk(&mut swarm, &mut cfg, &paths);
                }
                // Same rationale as the cluster.toml reload above, but for
                // datasets: `dataset-publish` run against this node's own
                // data-dir while it's already running has no other way to
                // reach the running process (see reload_dataset_manifest_from_disk).
                for d in cfg.datasets.clone() {
                    let manifest_path = paths.dataset_manifest_path(&d.name);
                    let current = file_mtime(&manifest_path);
                    let prev = manifest_mtimes.get(&d.name).copied().unwrap_or(None);
                    if current != prev {
                        manifest_mtimes.insert(d.name.clone(), current);
                        match cfg.object_key() {
                            Ok(object_key) => reload_dataset_manifest_from_disk(
                                &mut swarm,
                                &blob_store,
                                object_key,
                                &paths,
                                &d.name,
                                &d.writer_verify_key_hex,
                                &manifest_path,
                                &mut manifests,
                                &cfg.peers,
                                &materialized_index,
                                &mut pending_gets,
                            ),
                            Err(e) => tracing::warn!(error = %e, "bad object key — can't reload/materialize datasets"),
                        }
                    }
                }
            }
        }
    }
}

fn file_mtime(path: &std::path::Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Re-read cluster.toml and adopt it if it verifies and is newer than what
/// we're currently running — the same acceptance rule config-sync uses for
/// configs learned from a peer (see `ClusterConfig::merge_incoming`), just
/// sourced from disk instead of the network. Covers `add-peer` run directly
/// against a live node's own data-dir.
fn reload_config_from_disk(swarm: &mut Swarm<RymBehaviour>, cfg: &mut ClusterConfig, paths: &Paths) {
    let loaded = match ClusterConfig::load(&paths.config) {
        Ok(loaded) => loaded,
        Err(e) => {
            tracing::warn!(error = %e, "cluster.toml changed on disk but failed to (re)load — ignoring");
            return;
        }
    };
    match cfg.merge_incoming(loaded) {
        Ok(true) => {
            tracing::info!(new_version = cfg.version, "adopted cluster config change from disk");
            let local_peer_id = swarm.local_peer_id().to_string();
            let known: Vec<PeerEntry> = cfg.peers.clone();
            for p in known {
                if p.peer_id == local_peer_id {
                    continue;
                }
                if let Ok(addr) = p.addr.parse::<Multiaddr>() {
                    let _ = swarm.dial(addr);
                }
            }
        }
        Ok(false) => { /* same version we already have (e.g. our own prior save) — nothing to do */ }
        Err(e) => tracing::warn!(error = %e, "cluster.toml changed on disk but didn't verify — ignoring"),
    }
}

/// Re-read one dataset's manifest.toml and adopt it if it verifies against
/// the writer key registered for it and is newer than what we have —
/// same idea as `reload_config_from_disk`, scoped to a dataset. Covers
/// `dataset-publish` run directly against a live node's own data-dir,
/// which otherwise has no way to reach the running process (it isn't a
/// peer of itself, so it never receives its own edit via dataset-sync).
fn reload_dataset_manifest_from_disk(
    swarm: &mut Swarm<RymBehaviour>,
    blob_store: &std::sync::Arc<storage::BlobStore>,
    object_key: [u8; 32],
    paths: &Paths,
    name: &str,
    writer_verify_key_hex: &str,
    manifest_path: &std::path::Path,
    manifests: &mut HashMap<String, DatasetManifest>,
    known_peers: &[PeerEntry],
    materialized_index: &MaterializedIndex,
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
) {
    let loaded = match DatasetManifest::load(manifest_path) {
        Ok(loaded) => loaded,
        Err(e) => {
            tracing::warn!(dataset = %name, error = %e, "dataset manifest changed on disk but failed to (re)load — ignoring");
            return;
        }
    };
    let entry = manifests
        .entry(name.to_string())
        .or_insert_with(|| DatasetManifest::new(name.to_string()));
    match entry.merge_incoming(loaded, writer_verify_key_hex) {
        Ok(true) => {
            tracing::info!(dataset = %name, new_version = entry.version, "picked up dataset manifest change from disk");
            materialize_dataset(swarm, blob_store, object_key, paths, entry, known_peers, materialized_index, pending_gets);
        }
        Ok(false) => {}
        Err(e) => tracing::warn!(dataset = %name, error = %e, "dataset manifest on disk didn't verify — ignoring"),
    }
}

/// Where `entry.path` from a dataset manifest ends up on disk under a
/// node's materialized-files directory for that dataset. Manifest entries
/// are only ever accepted from a signed manifest (see
/// `DatasetManifest::verify`), so this isn't guarding against a hostile
/// writer key so much as it's the same defense-in-depth this codebase
/// applies everywhere else a path gets built from a string that didn't
/// originate as a literal in this process (see the HTTP API's hash
/// parsing) — refuses anything that could escape `base`: an absolute path,
/// or any `..`/`.`/root component.
fn safe_materialize_path(base: &std::path::Path, rel_path: &str) -> Result<PathBuf> {
    let rel = std::path::Path::new(rel_path);
    if rel.as_os_str().is_empty() {
        return Err(anyhow!("empty path"));
    }
    for component in rel.components() {
        match component {
            std::path::Component::Normal(_) => {}
            other => return Err(anyhow!("disallowed path component {other:?}")),
        }
    }
    Ok(base.join(rel))
}

#[cfg(test)]
mod safe_materialize_path_tests {
    use super::safe_materialize_path;
    use std::path::Path;

    #[test]
    fn accepts_plain_relative_paths() {
        let base = Path::new("/data/datasets-materialized/ds");
        assert_eq!(
            safe_materialize_path(base, "sigsau.db").unwrap(),
            base.join("sigsau.db")
        );
        assert_eq!(
            safe_materialize_path(base, "sub/dir/file.txt").unwrap(),
            base.join("sub/dir/file.txt")
        );
    }

    #[test]
    fn rejects_parent_traversal() {
        let base = Path::new("/data/datasets-materialized/ds");
        assert!(safe_materialize_path(base, "../../../../tmp/escaped.txt").is_err());
        assert!(safe_materialize_path(base, "sub/../../escaped.txt").is_err());
    }

    #[test]
    fn rejects_absolute_paths() {
        let base = Path::new("/data/datasets-materialized/ds");
        assert!(safe_materialize_path(base, "/etc/passwd").is_err());
    }

    #[test]
    fn rejects_empty_path() {
        let base = Path::new("/data/datasets-materialized/ds");
        assert!(safe_materialize_path(base, "").is_err());
    }
}

/// Kick off materialization of every entry in `manifest`: ensure each is
/// fully present in local storage (fetching from connected peers if
/// needed, caching as it arrives — the exact same machinery an HTTP
/// GetObject uses, see `start_get`) and, once it is, write it out to
/// `datasets-materialized/<name>/<entry.path>`, atomically. Called
/// whenever this node adopts a newer manifest for a dataset — via gossip,
/// its own out-of-band reload, or at startup for whatever's already known
/// — so that a replica of a dataset is a real, readable file on disk on
/// every node that runs it, kept current automatically, not just
/// fetchable on demand. This is what makes the replica usable for HA
/// failover: a standby node doesn't have to be asked for the data before
/// it has it.
fn materialize_dataset(
    swarm: &mut Swarm<RymBehaviour>,
    blob_store: &std::sync::Arc<storage::BlobStore>,
    object_key: [u8; 32],
    paths: &Paths,
    manifest: &DatasetManifest,
    known_peers: &[PeerEntry],
    index: &MaterializedIndex,
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
) {
    let target_dir = paths.dataset_materialized_dir(&manifest.dataset_name);

    // Remove any previously-materialized file this manifest no longer
    // names — otherwise a file dropped from a later publish would leave a
    // stale, potentially misleading copy on disk forever, undermining the
    // whole point of "materialized = what the current manifest says".
    let current_paths: std::collections::HashSet<&str> = manifest.entries.iter().map(|e| e.path.as_str()).collect();
    prune_stale_materialized_files(&target_dir, &target_dir, &current_paths);
    if let Ok(mut idx) = index.lock() {
        if let Some(known) = idx.get_mut(&manifest.dataset_name) {
            known.retain(|path, _| current_paths.contains(path.as_str()));
        }
    }

    for entry in &manifest.entries {
        // Skip entries already materialized under this exact hash — cheap,
        // and means re-triggering materialization for a whole manifest
        // (every reload, every startup) doesn't re-fetch/re-write files
        // that haven't actually changed since last time.
        let already_done = index
            .lock()
            .ok()
            .and_then(|idx| idx.get(&manifest.dataset_name).and_then(|m| m.get(&entry.path).copied()))
            == Some(entry.hash);
        if already_done {
            continue;
        }
        let dest = match safe_materialize_path(&target_dir, &entry.path) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(dataset = %manifest.dataset_name, path = %entry.path, error = %e, "refusing to materialize — unsafe path in manifest entry");
                continue;
            }
        };
        start_get(
            swarm,
            blob_store,
            object_key,
            entry.hash,
            GetCompletion::Materialize {
                dataset: manifest.dataset_name.clone(),
                rel_path: entry.path.clone(),
                dest,
                index: index.clone(),
            },
            known_peers,
            pending_gets,
        );
    }
}

/// Delete any file under `dir` (recursing into subdirectories) whose path
/// relative to `base` isn't in `keep`, and prune directories left empty by
/// that — used to keep a dataset's materialized files in exact sync with
/// its current manifest, not just a superset that only ever grows. Best
/// effort: a file that fails to delete is logged and left in place rather
/// than treated as fatal, since a stale extra file is far less harmful
/// than aborting materialization of the files that actually matter.
fn prune_stale_materialized_files(base: &std::path::Path, dir: &std::path::Path, keep: &std::collections::HashSet<&str>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else { continue };
        if file_type.is_dir() {
            prune_stale_materialized_files(base, &path, keep);
            let _ = std::fs::remove_dir(&path); // no-op (fails silently) if not empty
        } else if file_type.is_file() {
            if let Ok(rel) = path.strip_prefix(base) {
                if !keep.contains(rel.to_string_lossy().as_ref()) {
                    match std::fs::remove_file(&path) {
                        Ok(()) => tracing::info!(path = %path.display(), "pruned stale materialized file no longer in manifest"),
                        Err(e) => tracing::warn!(path = %path.display(), error = %e, "failed to prune stale materialized file"),
                    }
                }
            }
        }
    }
}

/// Which blob `pending.hash` currently refers to, and what to do once it
/// arrives.
enum FetchStage {
    /// `pending.hash` is the object's root blob. On arrival, cache it,
    /// decrypt it, and decode the envelope (see storage.rs) — `Inline`
    /// resolves the request immediately, `Chunked` transitions to `Chunks`
    /// and starts fetching whatever chunks aren't already local.
    Root,
    /// `pending.hash` is one chunk of a `Chunked` object. `remaining` holds
    /// the chunk hashes not yet confirmed present in local storage, in
    /// order, starting with the one currently being requested (if any is
    /// in flight). Each chunk received from a peer is cached to disk
    /// immediately (see handle_event's Blobs response arm) rather than
    /// accumulated in memory — once every hash in `remaining` is confirmed
    /// local, the object is fully resolvable from disk and the request
    /// completes with a `GetObjectHandle`, not an in-memory buffer.
    Chunks { remaining: std::collections::VecDeque<[u8; 32]> },
}

/// What to do once a `PendingGet` (or an immediately-local resolution — see
/// `start_get`) finishes: either it's an HTTP GetObject request waiting on
/// a oneshot reply, or it's the dataset materializer (see "Dataset
/// materialization" below) wanting the object written straight to a file
/// path instead — nothing on the other end waiting synchronously, so
/// failures there are logged (`tracing`) rather than returned to a caller.
enum GetCompletion {
    Http(oneshot::Sender<Result<Option<GetObjectHandle>>>),
    Materialize { dataset: String, rel_path: String, dest: PathBuf, index: MaterializedIndex },
    /// A `/v1/keys` read waiting for blobs this node doesn't have.
    Key { record: keys::KeyRecord, reply: oneshot::Sender<api::KeyReply> },
    /// This node filling in its own copy: because another node asked it to
    /// (`channel` is where to confirm), or repairing itself.
    Replica {
        key: String,
        channel: Option<request_response::ResponseChannel<ReplicateResponse>>,
        tx: mpsc::UnboundedSender<Internal>,
    },
}

/// Finish resolving a `hash` — `outcome` is `Ok(Some(size))` if it's now
/// fully present in local storage, `Ok(None)` if it couldn't be found
/// anywhere, `Err` on a hard failure (bad key, corrupt local data, ...).
/// Shared tail end for both `GetCompletion` variants and every path that
/// can produce one of these outcomes (immediately-local, or after a
/// network fetch via `PendingGet`).
fn finish_get(
    completion: GetCompletion,
    object_key: [u8; 32],
    blob_store: &std::sync::Arc<storage::BlobStore>,
    hash: [u8; 32],
    outcome: Result<Option<u64>>,
) {
    match completion {
        GetCompletion::Http(reply) => {
            let result = outcome
                .map(|maybe_size| maybe_size.map(|size| GetObjectHandle { object_key, blob_store: blob_store.clone(), size }));
            let _ = reply.send(result);
        }
        GetCompletion::Key { record, reply } => {
            let _ = reply.send(replication::key_fetch_result(record, object_key, blob_store, outcome));
        }
        GetCompletion::Replica { key, channel, tx } => {
            if let Err(e) = &outcome {
                tracing::warn!(error = %e, "couldn't store a replica");
            }
            let _ = tx.send(Internal::ReplicaFetched { key, channel, ok: matches!(outcome, Ok(Some(_))) });
        }
        GetCompletion::Materialize { dataset, rel_path, dest, index } => match outcome {
            Ok(Some(_size)) => {
                let blob_store = blob_store.clone();
                tokio::spawn(async move {
                    let dest_for_write = dest.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        storage::materialize_to_path(&blob_store, &object_key, &hash, &dest_for_write)
                    })
                    .await
                    .unwrap_or_else(|e| Err(anyhow!("blocking materialize task panicked: {e}")));
                    match result {
                        Ok(()) => {
                            tracing::info!(dataset = %dataset, path = %dest.display(), "materialized dataset file");
                            if let Ok(mut idx) = index.lock() {
                                idx.entry(dataset).or_default().insert(rel_path, hash);
                            }
                        }
                        Err(e) => tracing::warn!(dataset = %dataset, path = %dest.display(), error = %e, "failed to materialize dataset file"),
                    }
                });
            }
            Ok(None) => {
                tracing::warn!(dataset = %dataset, path = %dest.display(), "couldn't materialize — object not found on any connected peer");
            }
            Err(e) => {
                tracing::warn!(dataset = %dataset, path = %dest.display(), error = %e, "failed to materialize dataset file");
            }
        },
    }
}

/// State for a `hash` resolution that had to go over the network — either
/// because the root blob itself isn't local, or because it is but names one
/// or more chunks (see storage::Envelope) that aren't. `candidates` holds
/// peers not yet tried *for the blob `hash` currently names*; on
/// OutboundFailure (timeout, no connection, unsupported protocol) or an
/// explicit "I don't have it" response, we pop the next one and retry, so a
/// single unresponsive peer doesn't strand the request. `peer_pool` is
/// every peer this node's cluster config knows about (not just currently
/// connected — see `candidate_peers`), used to rebuild `candidates` each
/// time `hash` moves on to a new chunk — a different chunk of the same
/// object may live on a different peer, and a peer that wasn't connected
/// when the request started may be by then. `size` is the object's total
/// plaintext size, known once the root has been seen (0 until then) —
/// carried along so `finish_get` can report it without needing to
/// re-derive it.
struct PendingGet {
    completion: GetCompletion,
    object_key: [u8; 32],
    /// The object being resolved. Never changes, unlike `hash`, which moves
    /// on to each chunk in turn.
    root: [u8; 32],
    hash: [u8; 32],
    size: u64,
    stage: FetchStage,
    candidates: std::collections::VecDeque<PeerId>,
    peer_pool: Vec<PeerEntry>,
    /// Try this peer first: the one that just told us it has the object.
    prefer: Option<PeerId>,
}

/// Every peer worth trying for one blob request, in order: currently
/// connected peers first (fast path — no dial needed), then every other
/// peer in `known_peers` that isn't connected yet. For each of the latter,
/// registers its configured address with the swarm (`add_peer_address`) so
/// `send_request` can dial it on demand — libp2p-request-response queues a
/// request and dials automatically for a peer it has an address for but no
/// live connection to, but does nothing for a peer it has no address for
/// at all, which is what made GetObject previously unable to find an
/// object on a cluster member it just hadn't happened to connect to yet.
fn candidate_peers(swarm: &mut Swarm<RymBehaviour>, known_peers: &[PeerEntry]) -> std::collections::VecDeque<PeerId> {
    let local = *swarm.local_peer_id();
    let connected: Vec<PeerId> = swarm.connected_peers().cloned().collect();
    let mut order: std::collections::VecDeque<PeerId> = connected.iter().cloned().collect();
    for p in known_peers {
        let Ok(pid) = p.peer_id.parse::<PeerId>() else { continue };
        if pid == local || connected.contains(&pid) {
            continue;
        }
        let Ok(addr) = p.addr.parse::<Multiaddr>() else { continue }; // no usable address — can't dial, skip
        swarm.add_peer_address(pid, addr);
        if !order.contains(&pid) {
            order.push_back(pid);
        }
    }
    order
}

/// Resolve `hash` to `completion` — reply/materialize immediately if it's
/// already fully local (bounded, cheap root read, same reasoning as before
/// — see `storage::CHUNK_SIZE`), otherwise start fetching it from a peer —
/// connected ones tried first, then any other peer in `known_peers` (dialed
/// on demand — see `candidate_peers`), not just whoever happened to be
/// connected when the request started. Shared by HTTP GetObject requests
/// (`handle_api_command`) and the dataset materializer (`materialize_dataset`,
/// triggered on manifest adoption), which both need exactly the same "check
/// local, chunk-by-chunk peer fallback, cache as it arrives" behavior.
fn start_get(
    swarm: &mut Swarm<RymBehaviour>,
    blob_store: &std::sync::Arc<storage::BlobStore>,
    object_key: [u8; 32],
    hash: [u8; 32],
    completion: GetCompletion,
    known_peers: &[PeerEntry],
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
) {
    let envelope = match storage::read_root_envelope(blob_store, &object_key, &hash) {
        Ok(v) => v,
        Err(e) => {
            finish_get(completion, object_key, blob_store, hash, Err(e));
            return;
        }
    };

    if let Some(envelope) = envelope {
        match envelope {
            storage::Envelope::Inline(data) => {
                finish_get(completion, object_key, blob_store, hash, Ok(Some(data.len() as u64)));
                return;
            }
            storage::Envelope::Chunked { total_size, chunk_hashes } => {
                let all_local = chunk_hashes.iter().all(|h| blob_store.has(h));
                if all_local {
                    finish_get(completion, object_key, blob_store, hash, Ok(Some(total_size)));
                    return;
                }
                // At least one chunk isn't local — fetch the missing ones
                // from a peer, chunk by chunk, one candidate peer at a time
                // per chunk (same no-fan-out philosophy as everything else
                // in this GET path), caching each to disk as it arrives
                // instead of buffering it in memory.
                let pending = PendingGet {
                    completion,
                    object_key,
                    root: hash,
                    hash,
                    size: total_size,
                    stage: FetchStage::Chunks { remaining: chunk_hashes.into() },
                    candidates: std::collections::VecDeque::new(),
                    peer_pool: known_peers.to_vec(),
                    prefer: None,
                };
                drive_pending_get(swarm, blob_store, pending, pending_gets);
                return;
            }
        }
    }

    // Root itself isn't local — try candidate peers one at a time until one
    // answers with data, a real "I don't have it", or we run out of
    // candidates. No fan-out/racing multiple peers at once by design —
    // simple and enough for a small trusted cluster.
    let candidates = candidate_peers(swarm, known_peers);
    if candidates.is_empty() {
        finish_get(completion, object_key, blob_store, hash, Ok(None));
        return;
    }
    let pending = PendingGet {
        completion,
        object_key,
        root: hash,
        hash,
        size: 0, // unknown until the root arrives
        stage: FetchStage::Root,
        candidates,
        peer_pool: known_peers.to_vec(),
        prefer: None,
    };
    dispatch_next_candidate(swarm, blob_store, pending, pending_gets);
}

fn handle_api_command(
    swarm: &mut Swarm<RymBehaviour>,
    cmd: ApiCommand,
    cfg: &ClusterConfig,
    blob_store: &std::sync::Arc<storage::BlobStore>,
    root_registry: &std::sync::Arc<gc::RootRegistry>,
    manifests: &HashMap<String, DatasetManifest>,
    materialized_index: &MaterializedIndex,
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
    repl: &Replicator,
) -> Result<()> {
    match cmd {
        ApiCommand::Key(_) => unreachable!("handled by the replicator before this"),
        ApiCommand::PutObject { tmp_path, size, reply } => {
            let object_key = match cfg.object_key() {
                Ok(k) => k,
                Err(e) => {
                    let _ = reply.send(Err(e));
                    return Ok(());
                }
            };
            // Reading tmp_path, encrypting, and writing it out chunk by
            // chunk can be seconds of work for a multi-gigabyte object —
            // offload it so it doesn't stall this loop (which also owns the
            // Swarm and every other in-flight API command) for the
            // duration. storage::seal_and_store itself reads tmp_path in
            // CHUNK_SIZE pieces rather than loading it into memory whole.
            let blob_store = blob_store.clone();
            let root_registry = root_registry.clone();
            tokio::spawn(async move {
                let result = tokio::task::spawn_blocking(move || {
                    let hash = storage::seal_and_store(&blob_store, &object_key, &tmp_path, size)?;
                    // Register BEFORE returning the hash to the caller — a
                    // GC sweep landing between these two would otherwise see
                    // a brand new, unreferenced-by-anything root and (once
                    // it ages past the grace period) reclaim an object the
                    // caller was never told failed to save.
                    root_registry.register(&hash)?;
                    Ok(hash)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow!("blocking put task panicked: {e}")));
                let _ = reply.send(result);
            });
        }
        ApiCommand::DeleteObject { hash, reply } => {
            let was_registered = root_registry.unregister(&hash).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "failed to unregister object root — leaving it protected");
                false
            });
            // Doesn't touch the blob store directly — `gc` (or the optional
            // periodic sweep) reclaims it later, once nothing else (e.g. a
            // dataset manifest) still references it and it's aged past the
            // grace period. Deleting inline here would risk racing an
            // in-flight GET of the same hash.
            let _ = reply.send(was_registered);
        }
        ApiCommand::HasObjectLocal { hash, reply } => {
            let _ = reply.send(blob_store.has(&hash));
        }
        ApiCommand::GetObject { hash, reply } => {
            let object_key = match cfg.object_key() {
                Ok(k) => k,
                Err(e) => {
                    let _ = reply.send(Err(e));
                    return Ok(());
                }
            };
            start_get(swarm, blob_store, object_key, hash, GetCompletion::Http(reply), &cfg.peers, pending_gets);
        }
        ApiCommand::DatasetStatus { name, reply } => {
            let _ = reply.send(build_dataset_statuses(manifests, materialized_index, name.as_deref()));
        }
        ApiCommand::Metrics { reply } => {
            let repl_ready = repl.readiness(swarm, cfg);
            let snapshot = metrics::NodeSnapshot {
                connected_peers: swarm.connected_peers().count(),
                known_peers: cfg.peers.len(),
                config_version: cfg.version,
                pending_gets: pending_gets.len(),
                keys: repl_ready,
                datasets: build_dataset_statuses(manifests, materialized_index, None),
            };
            let _ = reply.send(snapshot);
        }
    }
    Ok(())
}

/// Shared by `ApiCommand::DatasetStatus` (`/v1/datasets[/:name]`) and
/// `ApiCommand::Metrics` (`/metrics`) — both need the exact same "compare
/// each manifest's entries against what's actually been materialized"
/// computation, just consumed differently (JSON vs. Prometheus gauges).
/// `name_filter`, if given, restricts the result to that one dataset.
fn build_dataset_statuses(
    manifests: &HashMap<String, DatasetManifest>,
    materialized_index: &MaterializedIndex,
    name_filter: Option<&str>,
) -> Vec<api::DatasetStatus> {
    let idx = materialized_index.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut out = Vec::new();
    for (dataset_name, manifest) in manifests.iter() {
        if let Some(want) = name_filter {
            if want != dataset_name {
                continue;
            }
        }
        let materialized_for_dataset = idx.get(dataset_name);
        let mut entries = Vec::with_capacity(manifest.entries.len());
        let mut materialized_entries = 0usize;
        for e in &manifest.entries {
            let is_materialized = materialized_for_dataset.and_then(|m| m.get(&e.path)) == Some(&e.hash);
            if is_materialized {
                materialized_entries += 1;
            }
            entries.push(api::DatasetEntryStatus {
                path: e.path.clone(),
                size: e.size,
                hash: hex::encode(e.hash),
                materialized: is_materialized,
            });
        }
        let total_entries = manifest.entries.len();
        out.push(api::DatasetStatus {
            name: dataset_name.clone(),
            version: manifest.version,
            fully_materialized: total_entries > 0 && materialized_entries == total_entries,
            materialized_entries,
            total_entries,
            entries,
        });
    }
    out
}

/// Pop the next candidate peer for a pending GetObject and send the blob
/// request to it, registering the new request id. If there are no
/// candidates left, resolves the request with `Ok(None)` and drops it.
fn dispatch_next_candidate(
    swarm: &mut Swarm<RymBehaviour>,
    blob_store: &std::sync::Arc<storage::BlobStore>,
    mut pending: PendingGet,
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
) {
    match pending.candidates.pop_front() {
        Some(peer) => {
            let req_id = swarm
                .behaviour_mut()
                .blobs
                .send_request(&peer, BlobRequest { hash: pending.hash });
            pending_gets.insert(req_id, pending);
        }
        None => {
            let PendingGet { completion, object_key, root, .. } = pending;
            finish_get(completion, object_key, blob_store, root, Ok(None));
        }
    }
}

/// Advance a `FetchStage::Chunks` pending GET: skip past chunks that turn
/// out to already be cached locally (a cheap stat check — see
/// `BlobStore::has`), stopping either to dispatch a network request for the
/// first one that isn't, or to resolve the request once every chunk is
/// confirmed present. Called both to kick off the chunk-fetching phase
/// (after a `Root` blob resolves to `Chunked`) and to continue it after
/// each chunk arrives from a peer and gets cached (see handle_event).
fn drive_pending_get(
    swarm: &mut Swarm<RymBehaviour>,
    blob_store: &std::sync::Arc<storage::BlobStore>,
    mut pending: PendingGet,
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
) {
    loop {
        let next_hash = match &pending.stage {
            FetchStage::Chunks { remaining } => match remaining.front() {
                Some(h) => *h,
                None => {
                    let PendingGet { completion, object_key, root, size, .. } = pending;
                    finish_get(completion, object_key, blob_store, root, Ok(Some(size)));
                    return;
                }
            },
            FetchStage::Root => {
                tracing::warn!("drive_pending_get called on a Root-stage request — ignoring");
                return;
            }
        };

        if blob_store.has(&next_hash) {
            if let FetchStage::Chunks { remaining } = &mut pending.stage {
                remaining.pop_front();
            }
            continue; // check whether the next chunk is also local
        }

        pending.hash = next_hash;
        pending.candidates = candidate_peers(swarm, &pending.peer_pool);
        if let Some(i) = pending.prefer.and_then(|p| pending.candidates.iter().position(|c| *c == p)) {
            pending.candidates.swap(0, i);
        }
        dispatch_next_candidate(swarm, blob_store, pending, pending_gets);
        return;
    }
}

fn handle_event(
    swarm: &mut Swarm<RymBehaviour>,
    event: SwarmEvent<RymBehaviourEvent>,
    cfg: &mut ClusterConfig,
    paths: &Paths,
    blob_store: &std::sync::Arc<storage::BlobStore>,
    materialized_index: &MaterializedIndex,
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
    manifests: &mut HashMap<String, DatasetManifest>,
    repl: &mut Replicator,
) -> Result<()> {
    // Turn away servers that aren't (or are no longer) part of the cluster,
    // including requests already queued on an open connection.
    if let Some(peer) = event_peer(&event).filter(|p| !cfg.allows(&p.to_string())) {
        let _ = swarm.disconnect_peer_id(peer);
        return Ok(());
    }
    match event {
        SwarmEvent::NewListenAddr { address, .. } => {
            tracing::info!(%address, "listening");
        }
        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
            tracing::info!(%peer_id, "connected");
            // Kick off a config-sync immediately on connect so a freshly
            // `join`-ed node (version 0, empty peers) fills in its peer
            // list as soon as it reaches its first cluster member.
            swarm
                .behaviour_mut()
                .config_sync
                .send_request(&peer_id, ConfigSyncRequest { our_version: cfg.version });
            repl.sync_with(swarm, peer_id);
            // Same for every known dataset — a node that's never seen a
            // dataset's manifest starts from version 0, so it'll accept
            // whatever the peer has.
            for d in &cfg.datasets {
                let our_version = manifests.get(&d.name).map(|m| m.version).unwrap_or(0);
                swarm.behaviour_mut().dataset_sync.send_request(
                    &peer_id,
                    DatasetSyncRequest { dataset_name: d.name.clone(), our_version },
                );
            }
        }
        SwarmEvent::Behaviour(RymBehaviourEvent::Replicate(event)) => repl.on_replicate_event(event),
        SwarmEvent::Behaviour(RymBehaviourEvent::KeySync(event)) => repl.on_key_sync_event(swarm, cfg, event),
        SwarmEvent::Behaviour(RymBehaviourEvent::ConfigSync(request_response::Event::Message {
            peer,
            message,
        })) => match message {
            request_response::Message::Request { request, channel, .. } => {
                let newer = if cfg.version > request.our_version {
                    Some(cfg.clone())
                } else {
                    None
                };
                let _ = swarm
                    .behaviour_mut()
                    .config_sync
                    .send_response(channel, ConfigSyncResponse { newer_config: newer });
            }
            request_response::Message::Response { response, .. } => {
                if let Some(incoming) = response.newer_config {
                    match cfg.merge_incoming(incoming) {
                        Ok(true) => {
                            tracing::info!(from = %peer, new_version = cfg.version, "adopted newer cluster config");
                            if let Err(e) = cfg.save(&paths.config) {
                                tracing::error!(error = %e, "failed to persist synced config");
                            }
                            // Dial any peers we just learned about (skipping
                            // our own entry, if the config has one).
                            let local_peer_id = swarm.local_peer_id().to_string();
                            let known: Vec<PeerEntry> = cfg.peers.clone();
                            for p in known {
                                if p.peer_id == local_peer_id {
                                    continue;
                                }
                                if let Ok(addr) = p.addr.parse::<Multiaddr>() {
                                    let _ = swarm.dial(addr);
                                }
                            }
                        }
                        Ok(false) => {}
                        Err(e) => tracing::warn!(from = %peer, error = %e, "rejected config from peer"),
                    }
                }
            }
        },
        SwarmEvent::Behaviour(RymBehaviourEvent::DatasetSync(request_response::Event::Message {
            peer,
            message,
        })) => match message {
            request_response::Message::Request { request, channel, .. } => {
                let our_version = manifests.get(&request.dataset_name).map(|m| m.version).unwrap_or(0);
                let newer = if our_version > request.our_version {
                    manifests.get(&request.dataset_name).cloned()
                } else {
                    None
                };
                let _ = swarm
                    .behaviour_mut()
                    .dataset_sync
                    .send_response(channel, DatasetSyncResponse { newer_manifest: newer });
            }
            request_response::Message::Response { response, .. } => {
                if let Some(incoming) = response.newer_manifest {
                    let name = incoming.dataset_name.clone();
                    match cfg.dataset_writer_key(&name).map(str::to_string) {
                        Some(writer_verify_key_hex) => {
                            let entry = manifests
                                .entry(name.clone())
                                .or_insert_with(|| DatasetManifest::new(name.clone()));
                            match entry.merge_incoming(incoming, &writer_verify_key_hex) {
                                Ok(true) => {
                                    tracing::info!(from = %peer, dataset = %name, new_version = entry.version, "adopted newer dataset manifest");
                                    if let Err(e) = entry.save(&paths.dataset_manifest_path(&name)) {
                                        tracing::error!(error = %e, dataset = %name, "failed to persist synced dataset manifest");
                                    }
                                    match cfg.object_key() {
                                        Ok(object_key) => materialize_dataset(swarm, blob_store, object_key, paths, entry, &cfg.peers, materialized_index, pending_gets),
                                        Err(e) => tracing::warn!(error = %e, dataset = %name, "bad object key — can't materialize"),
                                    }
                                }
                                Ok(false) => {}
                                Err(e) => tracing::warn!(from = %peer, dataset = %name, error = %e, "rejected dataset manifest from peer"),
                            }
                        }
                        None => {
                            tracing::warn!(from = %peer, dataset = %name, "received manifest for a dataset not in our cluster config — ignoring");
                        }
                    }
                }
            }
        },
        SwarmEvent::Behaviour(RymBehaviourEvent::Blobs(request_response::Event::Message {
            peer,
            message,
        })) => match message {
            request_response::Message::Request { request, channel, .. } => {
                let (store, tx) = (blob_store.clone(), repl.tx.clone());
                tokio::task::spawn_blocking(move || {
                    let data = store.get(&request.hash).unwrap_or(None);
                    let _ = tx.send(Internal::BlobRead { channel, data });
                });
            }
            request_response::Message::Response { request_id, response } => {
                if let Some(pending) = pending_gets.remove(&request_id) {
                    match response.data {
                        // Store it before using it: repeat reads then come
                        // from local disk, and `put_expected` checks it
                        // really is the blob we asked for.
                        Some(ciphertext) => {
                            let (store, tx) = (blob_store.clone(), repl.tx.clone());
                            tokio::task::spawn_blocking(move || {
                                let result = store.put_expected(&pending.hash, &ciphertext);
                                let _ = tx.send(Internal::BlobStored { peer, pending, ciphertext, result });
                            });
                        }
                        None => {
                            // This peer doesn't have the blob `pending.hash`
                            // currently names (root or chunk) — another one
                            // might.
                            dispatch_next_candidate(swarm, blob_store, pending, pending_gets);
                        }
                    }
                } else {
                    tracing::debug!(%request_id, "blob response for unknown/expired request");
                }
            }
        },
        SwarmEvent::Behaviour(RymBehaviourEvent::Blobs(request_response::Event::OutboundFailure {
            request_id,
            error,
            ..
        })) => {
            if let Some(pending) = pending_gets.remove(&request_id) {
                tracing::debug!(%request_id, %error, "blob request failed, trying next candidate");
                dispatch_next_candidate(swarm, blob_store, pending, pending_gets);
            }
        }
        _ => {}
    }
    Ok(())
}

/// Carry on with a fetch now that the blob it was waiting for is on disk.
fn on_blob_stored(
    swarm: &mut Swarm<RymBehaviour>,
    blob_store: &std::sync::Arc<storage::BlobStore>,
    pending_gets: &mut PendingGets,
    peer: PeerId,
    mut pending: PendingGet,
    ciphertext: Vec<u8>,
    result: Result<bool>,
) {
    let outcome = match result {
        Ok(true) => match &pending.stage {
            // drive_pending_get will see it's now local and move on to
            // whatever is still missing, or finish.
            FetchStage::Chunks { .. } => {
                drive_pending_get(swarm, blob_store, pending, pending_gets);
                return;
            }
            FetchStage::Root => {
                match storage::decrypt_object(&pending.object_key, &ciphertext).and_then(|b| storage::decode_envelope(&b)) {
                    Ok(storage::Envelope::Inline(data)) => Ok(Some(data.len() as u64)),
                    Ok(storage::Envelope::Chunked { total_size, chunk_hashes }) => {
                        pending.size = total_size;
                        pending.stage = FetchStage::Chunks { remaining: chunk_hashes.into() };
                        drive_pending_get(swarm, blob_store, pending, pending_gets);
                        return;
                    }
                    Err(e) => Err(e),
                }
            }
        },
        Ok(false) => {
            tracing::warn!(
                from = %peer,
                expected = %hex::encode(pending.hash),
                "peer returned content that doesn't match the requested hash — trying next candidate"
            );
            dispatch_next_candidate(swarm, blob_store, pending, pending_gets);
            return;
        }
        Err(e) => Err(e),
    };
    let PendingGet { completion, object_key, root, .. } = pending;
    finish_get(completion, object_key, blob_store, root, outcome);
}

/// Which peer an event came from, for events that let a peer in or carry a
/// message from one.
fn event_peer(event: &SwarmEvent<RymBehaviourEvent>) -> Option<PeerId> {
    use request_response::Event::Message;
    match event {
        SwarmEvent::ConnectionEstablished { peer_id, .. } => Some(*peer_id),
        SwarmEvent::Behaviour(RymBehaviourEvent::Blobs(Message { peer, .. }))
        | SwarmEvent::Behaviour(RymBehaviourEvent::ConfigSync(Message { peer, .. }))
        | SwarmEvent::Behaviour(RymBehaviourEvent::DatasetSync(Message { peer, .. }))
        | SwarmEvent::Behaviour(RymBehaviourEvent::Replicate(Message { peer, .. }))
        | SwarmEvent::Behaviour(RymBehaviourEvent::KeySync(Message { peer, .. })) => Some(*peer),
        _ => None,
    }
}
