//! The distributed half of `keys.rs`: writes that wait for a quorum, reads
//! that ask around, and the background work that keeps every node complete.
//!
//! Everything here runs on the node loop in main.rs, which owns the `Swarm`.
//! Disk work is pushed to blocking threads, whose results come back through
//! [Internal] messages, so a slow disk never stalls networking.
//!
//! How a write works: the receiving node stores the object, then sends every
//! member a `ReplicateRequest`. Each member pulls the blobs, syncs them to
//! disk and answers. The client gets its 201 once enough nodes (a majority by
//! default) hold it; the rest carry on in the background. A write that can't
//! reach enough nodes fails with 503. Like any quorum write it may still
//! exist somewhere and spread later, so clients should simply retry.
//!
//! How a node that missed something catches up: every few seconds it compares
//! bucket digests with its peers, adopts any newer records, and fetches the
//! blobs it lacks.

use crate::api::{GetObjectHandle, KeyError, KeyReply, Readiness, WriteReply};
use crate::config::ClusterConfig;
use crate::keys::{now_ms, KeyRecord, KeyStore};
use crate::protocol::{KeySyncRequest, KeySyncResponse, ReplicateRequest, ReplicateResponse};
use crate::storage::BlobStore;
use crate::{candidate_peers, drive_pending_get, FetchStage, GetCompletion, PendingGet, PendingGets, RymBehaviour};
use anyhow::{anyhow, Result};
use libp2p::request_response::{self, OutboundRequestId, ResponseChannel};
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::{Multiaddr, PeerId, Swarm};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

/// Objects being repaired at once. Low, so catching up after an outage
/// doesn't crowd out live traffic.
const MAX_REPAIRS: usize = 8;

/// Digest requests go out every few seconds. A connected peer that lets this
/// many in a row time out is gone, even if TCP hasn't noticed yet.
const MAX_SILENT_SYNCS: u32 = 2;

pub(crate) enum Internal {
    /// A blob arrived from `peer` and was (or wasn't) stored. `Ok(false)`
    /// means it wasn't the blob we asked for.
    BlobStored { peer: PeerId, pending: PendingGet, ciphertext: Vec<u8>, result: Result<bool> },
    /// A blob a peer asked for has been read.
    BlobRead { channel: ResponseChannel<crate::protocol::BlobResponse>, data: Option<Vec<u8>> },
    /// This node's own copy of a client write is on disk.
    WriteStored { reply: oneshot::Sender<WriteReply>, result: Result<Option<KeyRecord>> },
    /// A record another node asked us to hold is on disk.
    ReplicaApplied { peer: PeerId, key: String, channel: ResponseChannel<ReplicateResponse>, result: Result<bool> },
    /// Fetching a record's blobs finished.
    ReplicaFetched { key: String, channel: Option<ResponseChannel<ReplicateResponse>>, ok: bool },
    /// Records from a digest exchange have been adopted.
    SyncApplied { peer: PeerId, changed: bool, more: bool },
    /// A record found by asking around has been adopted.
    LookupApplied { key: String, want_data: bool, reply: oneshot::Sender<KeyReply> },
}

struct PendingWrite {
    /// Taken once the client has been answered.
    reply: Option<oneshot::Sender<WriteReply>>,
    record: KeyRecord,
    copies: usize,
    needed: usize,
    outstanding: usize,
}

struct PendingLookup {
    reply: Option<oneshot::Sender<KeyReply>>,
    key: String,
    want_data: bool,
    outstanding: usize,
    answered: usize,
}

enum KeyRequest {
    Sync,
    Lookup(u64),
}

pub(crate) struct Replicator {
    pub(crate) keys: Arc<KeyStore>,
    pub(crate) tx: mpsc::UnboundedSender<Internal>,
    blobs: Arc<BlobStore>,
    /// `--min-copies`; a majority of the cluster if not given.
    min_copies: Option<usize>,
    next_id: u64,
    writes: HashMap<u64, PendingWrite>,
    write_requests: HashMap<OutboundRequestId, u64>,
    lookups: HashMap<u64, PendingLookup>,
    key_requests: HashMap<OutboundRequestId, KeyRequest>,
    /// Keys whose blobs are being fetched right now.
    fetching: HashSet<String>,
    silent_syncs: HashMap<PeerId, u32>,
}

/// Run blocking `work` off the node loop.
fn offload(work: impl FnOnce() + Send + 'static) {
    tokio::task::spawn_blocking(work);
}

impl Replicator {
    pub(crate) fn new(
        keys: Arc<KeyStore>,
        blobs: Arc<BlobStore>,
        min_copies: Option<usize>,
        tx: mpsc::UnboundedSender<Internal>,
    ) -> Self {
        Self {
            keys,
            tx,
            blobs,
            min_copies,
            next_id: 0,
            writes: HashMap::new(),
            write_requests: HashMap::new(),
            lookups: HashMap::new(),
            key_requests: HashMap::new(),
            fetching: HashSet::new(),
            silent_syncs: HashMap::new(),
        }
    }

    fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    // --- cluster state -----------------------------------------------------

    pub(crate) fn readiness(&self, swarm: &Swarm<RymBehaviour>, cfg: &ClusterConfig) -> Readiness {
        let members = cfg.member_count(&swarm.local_peer_id().to_string());
        let reachable = 1 + swarm.connected_peers().filter(|p| is_member(cfg, p)).count();
        let needed = self.min_copies.unwrap_or(members / 2 + 1);
        let (objects, incomplete) = self.keys.counts(now_ms());
        Readiness { ready: reachable >= needed, members, reachable, needed, objects, incomplete }
    }

    /// Whether a write could succeed right now. Checked before accepting an
    /// upload, so a cut-off node says so immediately.
    pub(crate) fn can_write(&self, swarm: &Swarm<RymBehaviour>, cfg: &ClusterConfig) -> Result<(), KeyError> {
        let r = self.readiness(swarm, cfg);
        if r.ready {
            return Ok(());
        }
        Err(KeyError::Unavailable(format!(
            "only {} of the {} servers needed for a write are reachable",
            r.reachable, r.needed
        )))
    }

    /// Dial every member we aren't connected to, and drop anyone who isn't
    /// allowed here. Runs on a timer: libp2p doesn't redial by itself.
    pub(crate) fn maintain_connections(&self, swarm: &mut Swarm<RymBehaviour>, cfg: &ClusterConfig) {
        let refused: Vec<PeerId> = swarm.connected_peers().filter(|p| !cfg.allows(&p.to_string())).copied().collect();
        for peer in refused {
            let _ = swarm.disconnect_peer_id(peer);
        }
        let local = *swarm.local_peer_id();
        for entry in &cfg.peers {
            let (Ok(peer), Ok(addr)) = (entry.peer_id.parse::<PeerId>(), entry.addr.parse::<Multiaddr>()) else {
                tracing::warn!(peer = %entry.peer_id, addr = %entry.addr, "bad peer entry in config, skipping");
                continue;
            };
            if peer == local || swarm.is_connected(&peer) {
                continue;
            }
            // The default condition skips a peer already being dialed.
            let _ = swarm.dial(DialOpts::peer_id(peer).addresses(vec![addr]).build());
        }
    }

    // --- writes ------------------------------------------------------------

    pub(crate) fn put(
        &self,
        object_key: [u8; 32],
        key: String,
        tmp_path: PathBuf,
        size: u64,
        ttl_ms: u64,
        reply: oneshot::Sender<WriteReply>,
    ) {
        let (keys, tx) = (self.keys.clone(), self.tx.clone());
        offload(move || {
            let result = keys.put_file(&object_key, &key, &tmp_path, size, ttl_ms).map(Some);
            let _ = tx.send(Internal::WriteStored { reply, result });
        });
    }

    fn delete(&self, key: String, reply: oneshot::Sender<WriteReply>) {
        let (keys, tx) = (self.keys.clone(), self.tx.clone());
        offload(move || {
            let result = keys.delete(&key);
            let _ = tx.send(Internal::WriteStored { reply, result });
        });
    }

    fn replicate(
        &mut self,
        swarm: &mut Swarm<RymBehaviour>,
        cfg: &ClusterConfig,
        record: KeyRecord,
        reply: oneshot::Sender<WriteReply>,
    ) {
        let needed = self.readiness(swarm, cfg).needed;
        let id = self.next_id();
        // Includes members we aren't connected to: sending dials them.
        let peers: Vec<PeerId> = candidate_peers(swarm, &cfg.peers).into_iter().filter(|p| is_member(cfg, p)).collect();
        for peer in &peers {
            let request = swarm.behaviour_mut().replicate.send_request(peer, ReplicateRequest { record: record.clone() });
            self.write_requests.insert(request, id);
        }
        self.writes.insert(
            id,
            PendingWrite { reply: Some(reply), record, copies: 1, needed, outstanding: peers.len() },
        );
        self.settle_write(id);
    }

    fn settle_write(&mut self, id: u64) {
        let Some(w) = self.writes.get_mut(&id) else { return };
        if w.copies >= w.needed {
            if let Some(reply) = w.reply.take() {
                let _ = reply.send(Ok((w.record.clone(), w.copies)));
            }
        }
        if w.outstanding == 0 {
            if let Some(reply) = w.reply.take() {
                let _ = reply.send(Err(KeyError::Unavailable(format!(
                    "stored on {} of the {} servers needed — safe to retry",
                    w.copies, w.needed
                ))));
            }
            self.writes.remove(&id);
        }
    }

    fn write_answered(&mut self, request: OutboundRequestId, stored: bool) {
        let Some(id) = self.write_requests.remove(&request) else { return };
        if let Some(w) = self.writes.get_mut(&id) {
            w.outstanding -= 1;
            w.copies += usize::from(stored);
        }
        self.settle_write(id);
    }

    // --- reads -------------------------------------------------------------

    /// Find `key`, asking the other nodes if this one has never heard of it —
    /// it may have been written moments ago elsewhere. With `want_data`, also
    /// make sure every blob is local before answering.
    pub(crate) fn get(
        &mut self,
        swarm: &mut Swarm<RymBehaviour>,
        cfg: &ClusterConfig,
        pending_gets: &mut PendingGets,
        key: String,
        want_data: bool,
        reply: oneshot::Sender<KeyReply>,
    ) {
        if self.keys.get(&key).is_some() {
            self.serve(swarm, cfg, pending_gets, &key, want_data, reply);
            return;
        }
        let peers: Vec<PeerId> = swarm.connected_peers().filter(|p| is_member(cfg, p)).copied().collect();
        let id = self.next_id();
        for peer in &peers {
            let request = swarm.behaviour_mut().key_sync.send_request(peer, KeySyncRequest::Lookup { key: key.clone() });
            self.key_requests.insert(request, KeyRequest::Lookup(id));
        }
        self.lookups
            .insert(id, PendingLookup { reply: Some(reply), key, want_data, outstanding: peers.len(), answered: 0 });
        self.settle_lookup(swarm, cfg, id);
    }

    /// Answer a read from the local record.
    fn serve(
        &mut self,
        swarm: &mut Swarm<RymBehaviour>,
        cfg: &ClusterConfig,
        pending_gets: &mut PendingGets,
        key: &str,
        want_data: bool,
        reply: oneshot::Sender<KeyReply>,
    ) {
        let Some(record) = self.keys.get(key).filter(|r| r.live(now_ms())) else {
            let _ = reply.send(Err(KeyError::NotFound));
            return;
        };
        if !want_data {
            let _ = reply.send(Ok((record, None)));
            return;
        }
        let object_key = match cfg.object_key() {
            Ok(k) => k,
            Err(e) => {
                let _ = reply.send(Err(KeyError::Internal(e.to_string())));
                return;
            }
        };
        if self.keys.has_all_blobs(&record) {
            let handle = GetObjectHandle { object_key, blob_store: self.blobs.clone(), size: record.size };
            let _ = reply.send(Ok((record, Some(handle))));
            return;
        }
        let completion = GetCompletion::Key { record: record.clone(), reply };
        self.fetch(swarm, cfg, pending_gets, object_key, &record, completion, None);
    }

    fn settle_lookup(&mut self, swarm: &Swarm<RymBehaviour>, cfg: &ClusterConfig, id: u64) {
        if self.lookups.get(&id).is_none_or(|l| l.outstanding > 0) {
            return;
        }
        let Some(lookup) = self.lookups.remove(&id) else { return };
        let Some(reply) = lookup.reply else { return };
        // Every acknowledged write is on `needed` nodes. "Not found" is only
        // certain if the nodes that answered, plus this one, must overlap any
        // such group. Otherwise say so: a client may treat 404 as "gone".
        let r = self.readiness(swarm, cfg);
        let _ = reply.send(Err(if lookup.answered + 1 + r.needed > r.members {
            KeyError::NotFound
        } else {
            KeyError::Unavailable("too few servers reachable to be sure this doesn't exist".into())
        }));
    }

    /// Fetch whatever blobs of `record` aren't local, then run `completion`.
    #[allow(clippy::too_many_arguments)]
    fn fetch(
        &self,
        swarm: &mut Swarm<RymBehaviour>,
        cfg: &ClusterConfig,
        pending_gets: &mut PendingGets,
        object_key: [u8; 32],
        record: &KeyRecord,
        completion: GetCompletion,
        prefer: Option<PeerId>,
    ) {
        let Some(root) = record.root() else { return };
        let pending = PendingGet {
            completion,
            object_key,
            root,
            hash: root,
            size: record.size,
            stage: FetchStage::Chunks { remaining: record.blobs.clone().into() },
            candidates: Default::default(),
            peer_pool: cfg.peers.clone(),
            prefer,
        };
        drive_pending_get(swarm, &self.blobs, pending, pending_gets);
    }

    // --- staying in sync ---------------------------------------------------

    pub(crate) fn sync_with(&mut self, swarm: &mut Swarm<RymBehaviour>, peer: PeerId) {
        let request = KeySyncRequest::Digests { digests: self.keys.digests(), start: rand::random::<u8>() as usize };
        let id = swarm.behaviour_mut().key_sync.send_request(&peer, request);
        self.key_requests.insert(id, KeyRequest::Sync);
    }

    pub(crate) fn sync_all(&mut self, swarm: &mut Swarm<RymBehaviour>, cfg: &ClusterConfig) {
        let peers: Vec<PeerId> = swarm.connected_peers().filter(|p| cfg.allows(&p.to_string())).copied().collect();
        for peer in peers {
            self.sync_with(swarm, peer);
        }
    }

    pub(crate) fn repair(&mut self, swarm: &mut Swarm<RymBehaviour>, cfg: &ClusterConfig, pending_gets: &mut PendingGets) {
        let Ok(object_key) = cfg.object_key() else { return };
        let room = MAX_REPAIRS.saturating_sub(self.fetching.len());
        // Nobody to fetch from: don't churn through dials that will fail.
        if room == 0 || swarm.connected_peers().next().is_none() {
            return;
        }
        for record in self.keys.incomplete(room, &self.fetching) {
            self.fetching.insert(record.key.clone());
            let completion = GetCompletion::Replica { key: record.key.clone(), channel: None, tx: self.tx.clone() };
            self.fetch(swarm, cfg, pending_gets, object_key, &record, completion, None);
        }
    }

    /// Drop expired objects and delete blobs nothing needs any more.
    pub(crate) fn purge(&self) {
        let keys = self.keys.clone();
        offload(move || match keys.purge(now_ms()) {
            Ok((0, 0)) => {}
            Ok((records, blobs)) => tracing::info!(records, blobs, "purged expired and deleted objects"),
            Err(e) => tracing::warn!(error = %e, "purge failed"),
        });
    }

    // --- events ------------------------------------------------------------

    pub(crate) fn on_replicate_event(&mut self, event: request_response::Event<ReplicateRequest, ReplicateResponse>) {
        use request_response::{Event, Message};
        match event {
            Event::Message { peer, message: Message::Request { request, channel, .. } } => {
                let (keys, tx) = (self.keys.clone(), self.tx.clone());
                offload(move || {
                    let key = request.record.key.clone();
                    let result = keys.apply(request.record, now_ms());
                    let _ = tx.send(Internal::ReplicaApplied { peer, key, channel, result });
                });
            }
            Event::Message { message: Message::Response { request_id, response }, .. } => {
                self.write_answered(request_id, response.stored);
            }
            Event::OutboundFailure { request_id, peer, error } => {
                tracing::debug!(%peer, %error, "replication request failed");
                self.write_answered(request_id, false);
            }
            _ => {}
        }
    }

    pub(crate) fn on_key_sync_event(
        &mut self,
        swarm: &mut Swarm<RymBehaviour>,
        cfg: &ClusterConfig,
        event: request_response::Event<KeySyncRequest, KeySyncResponse>,
    ) {
        use request_response::{Event, Message, OutboundFailure};
        match event {
            Event::Message { message: Message::Request { request, channel, .. }, .. } => {
                let response = match request {
                    KeySyncRequest::Digests { digests, start } => {
                        let (records, more) = self.keys.records_differing(&digests, start);
                        KeySyncResponse::Records { records, more }
                    }
                    KeySyncRequest::Lookup { key } => KeySyncResponse::Lookup { record: self.keys.get(&key) },
                };
                let _ = swarm.behaviour_mut().key_sync.send_response(channel, response);
            }
            Event::Message { peer, message: Message::Response { request_id, response } } => {
                self.silent_syncs.remove(&peer);
                let request = self.key_requests.remove(&request_id);
                match (request, response) {
                    (Some(KeyRequest::Sync), KeySyncResponse::Records { records, more }) => {
                        if records.is_empty() {
                            return;
                        }
                        let (keys, tx) = (self.keys.clone(), self.tx.clone());
                        offload(move || {
                            let mut changed = false;
                            for record in records {
                                match keys.apply(record, now_ms()) {
                                    Ok(adopted) => changed |= adopted,
                                    Err(e) => tracing::warn!(from = %peer, error = %e, "couldn't adopt a record"),
                                }
                            }
                            let _ = tx.send(Internal::SyncApplied { peer, changed, more });
                        });
                    }
                    (Some(KeyRequest::Lookup(id)), response) => {
                        if let Some(l) = self.lookups.get_mut(&id) {
                            l.outstanding -= 1;
                            l.answered += 1;
                            if let KeySyncResponse::Lookup { record: Some(record) } = response {
                                if let Some(reply) = l.reply.take() {
                                    let (keys, tx) = (self.keys.clone(), self.tx.clone());
                                    let (key, want_data) = (l.key.clone(), l.want_data);
                                    offload(move || {
                                        if let Err(e) = keys.apply(record, now_ms()) {
                                            tracing::warn!(from = %peer, error = %e, "couldn't adopt a record");
                                        }
                                        let _ = tx.send(Internal::LookupApplied { key, want_data, reply });
                                    });
                                }
                            }
                        }
                        self.settle_lookup(swarm, cfg, id);
                    }
                    _ => {}
                }
            }
            Event::OutboundFailure { request_id, peer, error } => {
                if matches!(error, OutboundFailure::Timeout) {
                    let silent = self.silent_syncs.entry(peer).or_insert(0);
                    *silent += 1;
                    if *silent >= MAX_SILENT_SYNCS {
                        tracing::warn!(%peer, "peer stopped answering — reconnecting");
                        self.silent_syncs.remove(&peer);
                        let _ = swarm.disconnect_peer_id(peer);
                    }
                }
                if let Some(KeyRequest::Lookup(id)) = self.key_requests.remove(&request_id) {
                    if let Some(l) = self.lookups.get_mut(&id) {
                        l.outstanding -= 1;
                    }
                    self.settle_lookup(swarm, cfg, id);
                }
            }
            _ => {}
        }
    }

    pub(crate) fn on_internal(
        &mut self,
        swarm: &mut Swarm<RymBehaviour>,
        cfg: &ClusterConfig,
        pending_gets: &mut PendingGets,
        message: Internal,
    ) {
        match message {
            Internal::BlobStored { peer, pending, ciphertext, result } => {
                crate::on_blob_stored(swarm, &self.blobs, pending_gets, peer, pending, ciphertext, result);
            }
            Internal::BlobRead { channel, data } => {
                let _ = swarm.behaviour_mut().blobs.send_response(channel, crate::protocol::BlobResponse { data });
            }
            Internal::WriteStored { reply, result } => match result {
                Ok(Some(record)) => self.replicate(swarm, cfg, record, reply),
                Ok(None) => {
                    let _ = reply.send(Err(KeyError::NotFound));
                }
                Err(e) => {
                    let _ = reply.send(Err(KeyError::Internal(e.to_string())));
                }
            },
            Internal::ReplicaApplied { peer, key, channel, result } => {
                if let Err(e) = result {
                    tracing::warn!(from = %peer, error = %e, "refused a replica");
                    let _ = swarm.behaviour_mut().replicate.send_response(channel, ReplicateResponse { stored: false });
                    return;
                }
                // What we now hold may be newer than what was sent. Either
                // way, having all of it is what the sender needs to know.
                match (self.keys.get(&key), cfg.object_key()) {
                    (Some(record), Ok(object_key)) if !record.deleted => {
                        self.fetching.insert(key.clone());
                        let completion = GetCompletion::Replica { key, channel: Some(channel), tx: self.tx.clone() };
                        self.fetch(swarm, cfg, pending_gets, object_key, &record, completion, Some(peer));
                    }
                    (record, _) => {
                        let stored = record.is_some_and(|r| r.deleted);
                        let _ = swarm.behaviour_mut().replicate.send_response(channel, ReplicateResponse { stored });
                    }
                }
            }
            Internal::ReplicaFetched { key, channel, ok } => {
                self.fetching.remove(&key);
                let stored = self.keys.recheck(&key) && ok;
                if let Some(channel) = channel {
                    let _ = swarm.behaviour_mut().replicate.send_response(channel, ReplicateResponse { stored });
                }
                // Work through a backlog without waiting for the next tick.
                if ok {
                    self.repair(swarm, cfg, pending_gets);
                }
            }
            Internal::SyncApplied { peer, changed, more } => {
                if changed {
                    self.repair(swarm, cfg, pending_gets);
                    if more {
                        self.sync_with(swarm, peer);
                    }
                }
            }
            Internal::LookupApplied { key, want_data, reply } => {
                self.serve(swarm, cfg, pending_gets, &key, want_data, reply);
            }
        }
    }

    pub(crate) fn on_command(
        &mut self,
        swarm: &mut Swarm<RymBehaviour>,
        cfg: &ClusterConfig,
        pending_gets: &mut PendingGets,
        command: KeyCommand,
    ) {
        match command {
            KeyCommand::Ready { reply } => {
                let _ = reply.send(self.readiness(swarm, cfg));
            }
            KeyCommand::CanWrite { reply } => {
                let _ = reply.send(self.can_write(swarm, cfg));
            }
            KeyCommand::Put { key, tmp_path, size, ttl_ms, reply } => match cfg.object_key() {
                Ok(object_key) => self.put(object_key, key, tmp_path, size, ttl_ms, reply),
                Err(e) => {
                    let _ = reply.send(Err(KeyError::Internal(e.to_string())));
                }
            },
            KeyCommand::Get { key, want_data, reply } => self.get(swarm, cfg, pending_gets, key, want_data, reply),
            KeyCommand::Delete { key, reply } => match self.can_write(swarm, cfg) {
                Ok(()) => self.delete(key, reply),
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            },
        }
    }
}

/// What the HTTP layer can ask for. See `api.rs`.
pub enum KeyCommand {
    Ready { reply: oneshot::Sender<Readiness> },
    CanWrite { reply: oneshot::Sender<Result<(), KeyError>> },
    Put { key: String, tmp_path: PathBuf, size: u64, ttl_ms: u64, reply: oneshot::Sender<WriteReply> },
    Get { key: String, want_data: bool, reply: oneshot::Sender<KeyReply> },
    Delete { key: String, reply: oneshot::Sender<WriteReply> },
}

/// Only listed servers count towards a quorum, whoever else is connected.
fn is_member(cfg: &ClusterConfig, peer: &PeerId) -> bool {
    let id = peer.to_string();
    cfg.peers.iter().any(|p| p.peer_id == id)
}

/// Turn a finished blob fetch into the answer to a read.
pub(crate) fn key_fetch_result(
    record: KeyRecord,
    object_key: [u8; 32],
    blobs: &Arc<BlobStore>,
    outcome: Result<Option<u64>>,
) -> KeyReply {
    match outcome {
        Ok(Some(size)) => Ok((record, Some(GetObjectHandle { object_key, blob_store: blobs.clone(), size }))),
        Ok(None) => Err(KeyError::Unavailable("no reachable server has all of this object's data".into())),
        Err(e) => Err(KeyError::Internal(anyhow!(e).to_string())),
    }
}
