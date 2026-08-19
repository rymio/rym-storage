mod api;
mod config;
mod dataset;
mod fsutil;
mod identity;
mod protocol;
mod storage;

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
    DatasetSyncResponse,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

const BLOB_PROTOCOL: StreamProtocol = StreamProtocol::new("/rym-storage/blob/1.0.0");
const CONFIG_SYNC_PROTOCOL: StreamProtocol = StreamProtocol::new("/rym-storage/config-sync/1.0.0");
const DATASET_SYNC_PROTOCOL: StreamProtocol = StreamProtocol::new("/rym-storage/dataset-sync/1.0.0");

#[derive(NetworkBehaviour)]
struct RymBehaviour {
    identify: identify::Behaviour,
    blobs: request_response::cbor::Behaviour<BlobRequest, BlobResponse>,
    config_sync: request_response::cbor::Behaviour<ConfigSyncRequest, ConfigSyncResponse>,
    dataset_sync: request_response::cbor::Behaviour<DatasetSyncRequest, DatasetSyncResponse>,
}

struct Paths {
    root: PathBuf,
    node_key: PathBuf,
    admin_key: PathBuf,
    config: PathBuf,
    blobs_dir: PathBuf,
    /// Where the HTTP API spools an incoming PUT body while it streams in,
    /// before the node loop reads it back to encrypt+store (see api.rs).
    /// Same filesystem as `blobs_dir` so nothing needs a cross-filesystem
    /// copy.
    tmp_uploads_dir: PathBuf,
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
            root,
        }
    }

    fn dataset_dir(&self, name: &str) -> PathBuf {
        self.root.join("datasets").join(name)
    }

    fn dataset_manifest_path(&self, name: &str) -> PathBuf {
        self.dataset_dir(name).join("manifest.toml")
    }

    fn dataset_writer_key_path(&self, name: &str) -> PathBuf {
        self.dataset_dir(name).join("writer.key")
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
         rym-storage run --data-dir DIR [--listen /ip4/0.0.0.0/tcp/4001]\n      \
         [--api-listen 127.0.0.1:8787] [--api-token TOKEN]\n      \
         Start the node: listen, dial every peer in the config, serve blobs and\n      \
         config-sync requests over libp2p, AND serve an HTTP API (see api.rs) that\n      \
         apps like sigs.au can call to store/fetch objects. --api-token is required\n      \
         unless RYM_API_TOKEN is set in the environment; there is no default.\n"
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
        "dataset-init" => cmd_dataset_init(&args)?,
        "add-dataset" => cmd_add_dataset(&args)?,
        "dataset-publish" => cmd_dataset_publish(&args)?,
        "run" => cmd_run(&args).await?,
        _ => print_usage(),
    }
    Ok(())
}

fn arg_value(args: &[String], flag: &str, default: Option<&str>) -> Result<String> {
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
fn arg_values(args: &[String], flag: &str) -> Vec<String> {
    args.iter()
        .zip(args.iter().skip(1))
        .filter(|(a, _)| a.as_str() == flag)
        .map(|(_, v)| v.clone())
        .collect()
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
        signature_hex: None,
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

    let blob_store = storage::BlobStore::new(&paths.blobs_dir)?;
    let mut entries = Vec::with_capacity(file_specs.len());
    for spec in &file_specs {
        let (local_path, rel_path) = spec
            .split_once(':')
            .ok_or_else(|| anyhow!("--file must be LOCAL_PATH:REL_PATH, got '{spec}'"))?;
        let metadata = std::fs::metadata(local_path).with_context(|| format!("reading metadata for {local_path}"))?;
        let size = metadata.len();
        let mtime_unix = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Reads and encrypts local_path in CHUNK_SIZE pieces rather than
        // loading it into memory whole first — a multi-gigabyte backup file
        // shouldn't need multiple gigabytes of free RAM just to publish.
        let hash = storage::seal_and_store(&blob_store, &object_key, std::path::Path::new(local_path), size)
            .with_context(|| format!("sealing {local_path}"))?;
        entries.push(dataset::ManifestEntry {
            path: rel_path.to_string(),
            hash,
            size,
            mtime_unix,
        });
    }

    let manifest_path = paths.dataset_manifest_path(&name);
    let mut manifest =
        DatasetManifest::load(&manifest_path).unwrap_or_else(|_| DatasetManifest::new(name.clone()));
    manifest.version += 1;
    manifest.entries = entries;
    manifest.sign(&writer_key);
    manifest.save(&manifest_path)?;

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
    let paths = Paths::new(&data_dir);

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
    };

    let mut swarm = Swarm::new(
        transport,
        behaviour,
        local_peer_id,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(60)),
    );

    swarm.listen_on(listen_addr.parse::<Multiaddr>().context("bad --listen address")?)?;

    for peer in &cfg.peers {
        if peer.peer_id == local_peer_id.to_string() {
            continue;
        }
        match peer.addr.parse::<Multiaddr>() {
            Ok(addr) => {
                tracing::info!(peer = %peer.peer_id, %addr, "dialing configured peer");
                if let Err(e) = swarm.dial(addr) {
                    tracing::warn!(peer = %peer.peer_id, error = %e, "dial failed");
                }
            }
            Err(e) => tracing::warn!(peer = %peer.peer_id, error = %e, "bad addr in config, skipping"),
        }
    }

    // Fresh on every start: any file left here is from a PUT that never
    // finished (client disconnected mid-upload, or the process was killed
    // before the node loop replied) — nothing resumes from it, so it's
    // always safe to discard at startup rather than leaking disk forever.
    if paths.tmp_uploads_dir.exists() {
        std::fs::remove_dir_all(&paths.tmp_uploads_dir)?;
    }
    std::fs::create_dir_all(&paths.tmp_uploads_dir)?;

    // HTTP API runs as its own task; it only ever talks to this loop
    // through `cmd_rx`, never touching the Swarm directly.
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ApiCommand>(256);
    let api_state = ApiState {
        cmd_tx,
        token: std::sync::Arc::new(api_token),
        tmp_dir: paths.tmp_uploads_dir.clone(),
    };
    let api_addr: std::net::SocketAddr = api_listen.parse().context("bad --api-listen address")?;
    tokio::spawn(async move {
        if let Err(e) = api::serve(api_addr, api_state).await {
            tracing::error!(error = %e, "HTTP API server exited");
        }
    });

    // Outstanding network blob fetches, keyed by the OutboundRequestId
    // libp2p handed back from send_request. Filled in on GetObject when
    // the object isn't local; drained when a Blobs::Response event for
    // that request id arrives (or the requesting peer disconnects, which
    // we don't special-case here — the HTTP caller will just see a
    // timeout-shaped None if you add one; see README caveats).
    let mut pending_gets: HashMap<OutboundRequestId, PendingGet> = HashMap::new();

    let mut sync_tick = tokio::time::interval(Duration::from_secs(30));
    // add-peer writes cluster.toml straight to disk and never talks to a
    // running node — so without this, `add-peer`'d against a node's own
    // data-dir while it's already `run`ning is silently stranded on disk
    // until the process is restarted (it has no peer of its own to sync a
    // newer version *from*). Poll for out-of-band edits and adopt them the
    // same way a peer-synced config would be adopted.
    let mut cfg_reload_tick = tokio::time::interval(Duration::from_secs(5));

    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                handle_event(&mut swarm, event, &mut cfg, &paths, &blob_store, &mut pending_gets, &mut manifests)?;
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(cmd) => handle_api_command(&mut swarm, cmd, &cfg, &blob_store, &mut pending_gets)?,
                    None => { /* all senders dropped; keep running the swarm anyway */ }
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
                        reload_dataset_manifest_from_disk(
                            &d.name,
                            &d.writer_verify_key_hex,
                            &manifest_path,
                            &mut manifests,
                        );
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
    name: &str,
    writer_verify_key_hex: &str,
    manifest_path: &std::path::Path,
    manifests: &mut HashMap<String, DatasetManifest>,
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
        }
        Ok(false) => {}
        Err(e) => tracing::warn!(dataset = %name, error = %e, "dataset manifest on disk didn't verify — ignoring"),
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

/// State for a GetObject HTTP request that had to go over the network —
/// either because the root blob itself isn't local, or because it is but
/// names one or more chunks (see storage::Envelope) that aren't. `candidates`
/// holds peers not yet tried *for the blob `hash` currently names*; on
/// OutboundFailure (timeout, no connection, unsupported protocol) or an
/// explicit "I don't have it" response, we pop the next one and retry, so a
/// single unresponsive peer doesn't strand the request. `peer_pool` is the
/// full connected-peer snapshot taken when the request started, used to
/// refill `candidates` each time `hash` moves on to a new chunk — a
/// different chunk of the same object may live on a different peer. `size`
/// is the object's total plaintext size, known once the root has been seen
/// (0 until then) — carried along so the eventual `GetObjectHandle` can
/// tell the HTTP layer a Content-Length without it needing to re-derive it.
struct PendingGet {
    reply: oneshot::Sender<Result<Option<GetObjectHandle>>>,
    object_key: [u8; 32],
    hash: [u8; 32],
    size: u64,
    stage: FetchStage,
    candidates: std::collections::VecDeque<PeerId>,
    peer_pool: Vec<PeerId>,
}

fn handle_api_command(
    swarm: &mut Swarm<RymBehaviour>,
    cmd: ApiCommand,
    cfg: &ClusterConfig,
    blob_store: &std::sync::Arc<storage::BlobStore>,
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
) -> Result<()> {
    match cmd {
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
            tokio::spawn(async move {
                let result = tokio::task::spawn_blocking(move || {
                    storage::seal_and_store(&blob_store, &object_key, &tmp_path, size)
                })
                .await
                .unwrap_or_else(|e| Err(anyhow!("blocking put task panicked: {e}")));
                let _ = reply.send(result);
            });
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

            // The root blob is always small — bounded to CHUNK_SIZE if the
            // object is `Inline`, or a few dozen bytes per chunk if it's
            // `Chunked` (a chunk-hash list, not the payload) — so reading
            // and decrypting it here, inline on this loop, is cheap and
            // bounded regardless of how big the object it names actually
            // is. See storage::CHUNK_SIZE.
            let envelope = match storage::read_root_envelope(blob_store, &object_key, &hash) {
                Ok(v) => v,
                Err(e) => {
                    let _ = reply.send(Err(e));
                    return Ok(());
                }
            };

            if let Some(envelope) = envelope {
                match envelope {
                    storage::Envelope::Inline(data) => {
                        // Already fully in hand from the cheap, bounded
                        // read above — the actual bytes get re-read (still
                        // cheap, still bounded) when the HTTP layer streams
                        // the response; this reply just confirms it's local.
                        let handle = GetObjectHandle {
                            object_key,
                            blob_store: blob_store.clone(),
                            size: data.len() as u64,
                        };
                        let _ = reply.send(Ok(Some(handle)));
                        return Ok(());
                    }
                    storage::Envelope::Chunked { total_size, chunk_hashes } => {
                        let all_local = chunk_hashes.iter().all(|h| blob_store.has(h));
                        if all_local {
                            let handle = GetObjectHandle {
                                object_key,
                                blob_store: blob_store.clone(),
                                size: total_size,
                            };
                            let _ = reply.send(Ok(Some(handle)));
                            return Ok(());
                        }
                        // At least one chunk isn't local — fetch the
                        // missing ones from connected peers, chunk by
                        // chunk, one candidate peer at a time per chunk
                        // (same no-fan-out philosophy as everything else
                        // in this GET path), caching each to disk as it
                        // arrives instead of buffering it in memory.
                        let peer_pool: Vec<PeerId> = swarm.connected_peers().cloned().collect();
                        let pending = PendingGet {
                            reply,
                            object_key,
                            hash,
                            size: total_size,
                            stage: FetchStage::Chunks { remaining: chunk_hashes.into() },
                            candidates: std::collections::VecDeque::new(),
                            peer_pool,
                        };
                        drive_pending_get(swarm, blob_store, pending, pending_gets);
                        return Ok(());
                    }
                }
            }

            // Root itself isn't local — try connected peers one at a time
            // until one answers with data, a real "I don't have it", or we
            // run out of candidates. No fan-out/racing multiple peers at
            // once by design — simple and enough for a small trusted
            // cluster.
            let peer_pool: Vec<PeerId> = swarm.connected_peers().cloned().collect();
            if peer_pool.is_empty() {
                let _ = reply.send(Ok(None));
                return Ok(());
            }
            let pending = PendingGet {
                reply,
                object_key,
                hash,
                size: 0, // unknown until the root arrives
                stage: FetchStage::Root,
                candidates: peer_pool.iter().cloned().collect(),
                peer_pool,
            };
            dispatch_next_candidate(swarm, pending, pending_gets);
        }
    }
    Ok(())
}

/// Pop the next candidate peer for a pending GetObject and send the blob
/// request to it, registering the new request id. If there are no
/// candidates left, resolves the request with `Ok(None)` and drops it.
fn dispatch_next_candidate(
    swarm: &mut Swarm<RymBehaviour>,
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
            let _ = pending.reply.send(Ok(None));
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
                    let handle = GetObjectHandle {
                        object_key: pending.object_key,
                        blob_store: blob_store.clone(),
                        size: pending.size,
                    };
                    let _ = pending.reply.send(Ok(Some(handle)));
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
        pending.candidates = pending.peer_pool.iter().cloned().collect();
        dispatch_next_candidate(swarm, pending, pending_gets);
        return;
    }
}

fn handle_event(
    swarm: &mut Swarm<RymBehaviour>,
    event: SwarmEvent<RymBehaviourEvent>,
    cfg: &mut ClusterConfig,
    paths: &Paths,
    blob_store: &std::sync::Arc<storage::BlobStore>,
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
    manifests: &mut HashMap<String, DatasetManifest>,
) -> Result<()> {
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
                                    // Materializing entries to local disk
                                    // (fetching any blobs we don't have yet
                                    // and writing them under a replica
                                    // path) is phase 3 — for now, adopting
                                    // and persisting the manifest is the
                                    // whole job; the blobs it references
                                    // are already fetchable on demand via
                                    // the existing blob protocol.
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
                let data = blob_store.get(&request.hash).unwrap_or(None);
                let _ = swarm
                    .behaviour_mut()
                    .blobs
                    .send_response(channel, BlobResponse { data });
            }
            request_response::Message::Response { request_id, response } => {
                if let Some(mut pending) = pending_gets.remove(&request_id) {
                    match response.data {
                        Some(ciphertext) => {
                            // Cache to disk *before* trusting it — this both
                            // gives repeat GETs (from this node or, once
                            // served back out, from other peers) a local
                            // copy instead of re-fetching over the network
                            // every time, and doubles as the integrity
                            // check: put_ciphertext hashes what actually
                            // arrived, so a peer that responds with content
                            // that doesn't match the hash we asked for gets
                            // caught here rather than silently accepted.
                            let actual_hash = match blob_store.put_ciphertext(&ciphertext) {
                                Ok(h) => h,
                                Err(e) => {
                                    let _ = pending.reply.send(Err(e));
                                    return Ok(());
                                }
                            };
                            if actual_hash != pending.hash {
                                tracing::warn!(
                                    from = %peer,
                                    expected = %hex::encode(pending.hash),
                                    got = %hex::encode(actual_hash),
                                    "peer returned content that doesn't match the requested hash — trying next candidate"
                                );
                                dispatch_next_candidate(swarm, pending, pending_gets);
                                return Ok(());
                            }
                            match &pending.stage {
                                FetchStage::Root => {
                                    let envelope = match storage::decrypt_object(&pending.object_key, &ciphertext) {
                                        Ok(v) => v,
                                        Err(e) => { let _ = pending.reply.send(Err(e)); return Ok(()); }
                                    };
                                    match storage::decode_envelope(&envelope) {
                                        Ok(storage::Envelope::Inline(data)) => {
                                            let handle = GetObjectHandle {
                                                object_key: pending.object_key,
                                                blob_store: blob_store.clone(),
                                                size: data.len() as u64,
                                            };
                                            let _ = pending.reply.send(Ok(Some(handle)));
                                        }
                                        Ok(storage::Envelope::Chunked { total_size, chunk_hashes }) => {
                                            pending.size = total_size;
                                            pending.stage = FetchStage::Chunks { remaining: chunk_hashes.into() };
                                            drive_pending_get(swarm, blob_store, pending, pending_gets);
                                        }
                                        Err(e) => {
                                            let _ = pending.reply.send(Err(e));
                                        }
                                    }
                                }
                                FetchStage::Chunks { .. } => {
                                    // Already cached above; drive_pending_get
                                    // will see it's now local and move on to
                                    // whatever's still missing, or finish.
                                    drive_pending_get(swarm, blob_store, pending, pending_gets);
                                }
                            }
                        }
                        None => {
                            // This peer doesn't have the blob `pending.hash`
                            // currently names (root or chunk) — another one
                            // might.
                            dispatch_next_candidate(swarm, pending, pending_gets);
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
                dispatch_next_candidate(swarm, pending, pending_gets);
            }
        }
        _ => {}
    }
    Ok(())
}
