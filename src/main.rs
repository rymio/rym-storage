mod api;
mod config;
mod identity;
mod protocol;
mod storage;

use crate::api::{ApiCommand, ApiState};
use anyhow::{anyhow, Context, Result};
use config::{ClusterConfig, PeerEntry};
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
use protocol::{BlobRequest, BlobResponse, ConfigSyncRequest, ConfigSyncResponse};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

const BLOB_PROTOCOL: StreamProtocol = StreamProtocol::new("/rym-storage/blob/1.0.0");
const CONFIG_SYNC_PROTOCOL: StreamProtocol = StreamProtocol::new("/rym-storage/config-sync/1.0.0");

#[derive(NetworkBehaviour)]
struct RymBehaviour {
    identify: identify::Behaviour,
    blobs: request_response::cbor::Behaviour<BlobRequest, BlobResponse>,
    config_sync: request_response::cbor::Behaviour<ConfigSyncRequest, ConfigSyncResponse>,
}

struct Paths {
    node_key: PathBuf,
    admin_key: PathBuf,
    config: PathBuf,
    blobs_dir: PathBuf,
}

impl Paths {
    fn new(data_dir: &str) -> Self {
        let root = PathBuf::from(data_dir);
        Self {
            node_key: root.join("node_identity.key"),
            admin_key: root.join("admin.key"),
            config: root.join("cluster.toml"),
            blobs_dir: root.join("blobs"),
        }
    }
}

fn print_usage() {
    eprintln!(
        "rym-storage — encrypted object storage over a private libp2p swarm\n\n\
         Usage:\n  \
         rym-storage init [--data-dir DIR]\n      \
         Generate a node identity, a fresh admin key + cluster config (version 0,\n      \
         empty peer list, random swarm key). Run once per NEW cluster.\n\n  \
         rym-storage join --data-dir DIR --swarm-key HEX --admin-verify-key HEX\n      \
         Set up a node that will join an EXISTING cluster. Generates only a node\n      \
         identity; the config's peer list is filled in via add-peer / config-sync.\n\n  \
         rym-storage add-peer --data-dir DIR --peer-id ID --addr MULTIADDR\n      \
         Requires admin.key to be present in DIR. Bumps config version, adds the\n      \
         peer, re-signs. Other nodes pick this up automatically via config-sync\n      \
         next time they connect to this node (or any node that has synced with it).\n\n  \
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

fn cmd_init(args: &[String]) -> Result<()> {
    let data_dir = arg_value(args, "--data-dir", Some("./data"))?;
    let paths = Paths::new(&data_dir);
    std::fs::create_dir_all(&data_dir)?;

    let node_key = identity::load_or_generate_node_key(&paths.node_key)?;
    let admin_key = identity::load_or_generate_admin_key(&paths.admin_key)?;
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
    let paths = Paths::new(&data_dir);

    let admin_key = identity::load_or_generate_admin_key(&paths.admin_key).context(
        "add-peer requires admin.key to be present (run `init` first, on the admin's machine)",
    )?;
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
    cfg.version += 1;
    cfg.sign(&admin_key);
    cfg.save(&paths.config)?;

    println!("Added peer {peer_id} @ {addr}, config now at version {}", cfg.version);
    println!("It will replicate to other nodes via config-sync once they connect to this one.");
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
    let psk = PreSharedKey::new(cfg.swarm_key()?);
    let blob_store = storage::BlobStore::new(&paths.blobs_dir)?;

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
    };

    let mut swarm = Swarm::new(
        transport,
        behaviour,
        local_peer_id,
        libp2p::swarm::Config::with_tokio_executor(),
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

    // HTTP API runs as its own task; it only ever talks to this loop
    // through `cmd_rx`, never touching the Swarm directly.
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<ApiCommand>(256);
    let api_state = ApiState { cmd_tx, token: std::sync::Arc::new(api_token) };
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

    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                handle_event(&mut swarm, event, &mut cfg, &paths, &blob_store, &mut pending_gets)?;
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(cmd) => handle_api_command(&mut swarm, cmd, &cfg, &blob_store, &mut pending_gets)?,
                    None => { /* all senders dropped; keep running the swarm anyway */ }
                }
            }
            _ = sync_tick.tick() => {
                let connected: Vec<PeerId> = swarm.connected_peers().cloned().collect();
                for peer in connected {
                    swarm.behaviour_mut().config_sync.send_request(
                        &peer,
                        ConfigSyncRequest { our_version: cfg.version },
                    );
                }
            }
        }
    }
}

/// State for a GetObject HTTP request that had to go over the network.
/// `candidates` holds peers not yet tried; on OutboundFailure (timeout, no
/// connection, unsupported protocol) we pop the next one and retry, so a
/// single unresponsive peer doesn't strand the request — it falls through
/// to the next candidate, then finally to `Ok(None)` once the list is
/// empty.
struct PendingGet {
    reply: oneshot::Sender<Result<Option<Vec<u8>>>>,
    object_key: [u8; 32],
    hash: [u8; 32],
    candidates: std::collections::VecDeque<PeerId>,
}

fn handle_api_command(
    swarm: &mut Swarm<RymBehaviour>,
    cmd: ApiCommand,
    cfg: &ClusterConfig,
    blob_store: &storage::BlobStore,
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
) -> Result<()> {
    match cmd {
        ApiCommand::PutObject { plaintext, reply } => {
            let result = cfg
                .object_key()
                .and_then(|key| storage::seal_and_store(blob_store, &key, &plaintext));
            let _ = reply.send(result);
        }
        ApiCommand::HasObjectLocal { hash, reply } => {
            let _ = reply.send(blob_store.has(&hash));
        }
        ApiCommand::GetObject { hash, reply } => {
            if blob_store.has(&hash) {
                let object_key = match cfg.object_key() {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = reply.send(Err(e));
                        return Ok(());
                    }
                };
                let result = storage::fetch_and_open(blob_store, &object_key, &hash).map(Some);
                let _ = reply.send(result);
                return Ok(());
            }
            // Not local — try connected peers one at a time until one
            // answers with data, a real "I don't have it", or we run out
            // of candidates. No fan-out/racing multiple peers at once by
            // design — simple and enough for a small trusted cluster.
            let object_key = match cfg.object_key() {
                Ok(k) => k,
                Err(e) => {
                    let _ = reply.send(Err(e));
                    return Ok(());
                }
            };
            let candidates: std::collections::VecDeque<PeerId> =
                swarm.connected_peers().cloned().collect();
            if candidates.is_empty() {
                let _ = reply.send(Ok(None));
                return Ok(());
            }
            let pending = PendingGet { reply, object_key, hash, candidates };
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

fn handle_event(
    swarm: &mut Swarm<RymBehaviour>,
    event: SwarmEvent<RymBehaviourEvent>,
    cfg: &mut ClusterConfig,
    paths: &Paths,
    blob_store: &storage::BlobStore,
    pending_gets: &mut HashMap<OutboundRequestId, PendingGet>,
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
                            // Dial any peers we just learned about.
                            let known: Vec<PeerEntry> = cfg.peers.clone();
                            for p in known {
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
        SwarmEvent::Behaviour(RymBehaviourEvent::Blobs(request_response::Event::Message {
            message, ..
        })) => match message {
            request_response::Message::Request { request, channel, .. } => {
                let data = blob_store.get(&request.hash).unwrap_or(None);
                let _ = swarm
                    .behaviour_mut()
                    .blobs
                    .send_response(channel, BlobResponse { data });
            }
            request_response::Message::Response { request_id, response } => {
                if let Some(pending) = pending_gets.remove(&request_id) {
                    match response.data {
                        Some(ciphertext) => {
                            let result = storage::decrypt_object(&pending.object_key, &ciphertext).map(Some);
                            let _ = pending.reply.send(result);
                        }
                        None => {
                            // This peer doesn't have it — another one might.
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
