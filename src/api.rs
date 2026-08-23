//! HTTP front door for the storage node — this is what an app (e.g. sigs.au)
//! talks to. It never touches libp2p directly: everything goes through
//! `ApiHandle`, a channel into the swarm's single-owner event loop in
//! main.rs. That keeps the `Swarm` un-shared (it isn't `Sync`-friendly to
//! pass around) while still letting many concurrent HTTP requests be in
//! flight.
//!
//! Endpoints (see README for the full contract):
//!   POST   /v1/objects            body: raw bytes  -> { hash }
//!   GET    /v1/objects/:hash                        -> raw bytes
//!   HEAD   /v1/objects/:hash                         -> 200/404, local-only check
//!   DELETE /v1/objects/:hash                         -> 204/404, see below
//!   GET    /v1/datasets                              -> [DatasetStatus] for every known dataset
//!   GET    /v1/datasets/:name                        -> DatasetStatus, sync/materialization health
//!   GET    /metrics                                   -> Prometheus text exposition (see metrics.rs)
//!   GET    /healthz                                  -> 200 OK
//!
//! DELETE doesn't free any disk space itself — it only unregisters the hash
//! from `gc::RootRegistry`, the "keep this direct PUT forever" list that
//! protects standalone objects (ones no dataset manifest references) from
//! garbage collection. The blob is actually reclaimed the next time `gc`
//! runs (see main.rs's `--gc-interval`, or the standalone `gc` subcommand),
//! and only once nothing else still references it and it's aged past GC's
//! grace period.
//!
//! Auth: a single bearer token (see `ApiConfig::token`) checked on every
//! /v1/* route. This is deliberately simple — swap for per-client tokens
//! or mTLS in front of this if sigs.au needs multi-tenant isolation later.
//!
//! Transport: plain HTTP by default (`serve`), or HTTPS (`serve_tls`) if
//! `run` was given `--tls-cert`/`--tls-key` or `--tls-self-signed` — see
//! `tls.rs` and the README's "TLS" section for the self-signed caveat
//! (protects confidentiality against passive observation; doesn't
//! authenticate the server to a client that doesn't pin the cert).
//!
//! Both PUT and GET stream rather than buffer a whole object in memory:
//! PUT spools the incoming body straight to a temp file on disk as it
//! arrives (the node loop then reads *that* file in CHUNK_SIZE pieces to
//! encrypt+store it — see `storage::seal_and_store`); GET streams the
//! response by reading+decrypting one chunk at a time from local storage
//! (see `stream_object`) instead of assembling the whole object into one
//! buffer first. Either way, peak memory per request stays on the order of
//! one chunk (a few MiB), not the size of the object — the point, given
//! this API accepts objects of any size (see README's "Known limitations"
//! on why: multi-gigabyte backups are an explicit use case).

use crate::metrics;
use crate::storage;
use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use futures::StreamExt;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};

/// Handed back by a successful `GetObject` once the object is confirmed
/// fully present in local storage (whether it always was, or a network
/// fetch just finished caching every chunk there — see `main.rs`'s
/// `drive_pending_get`). Streaming the actual bytes out to the HTTP
/// response happens independently after this, in `stream_object` — the
/// node loop's job is done once it can hand back "yes, it's all on disk."
pub struct GetObjectHandle {
    pub object_key: [u8; 32],
    pub blob_store: Arc<storage::BlobStore>,
    pub size: u64,
}

/// Commands the HTTP layer can ask the swarm loop to do. The swarm loop
/// (in main.rs) owns the only `Swarm` and the only mutable `ClusterConfig`;
/// this is the sole way in from HTTP-handler tasks.
pub enum ApiCommand {
    /// Encrypt+store the plaintext already spooled to `tmp_path` (`size`
    /// bytes), return the content hash. `tmp_path` is created and cleaned
    /// up by the HTTP handler (see `put_object`) — the node loop only reads
    /// it.
    PutObject {
        tmp_path: PathBuf,
        size: u64,
        reply: oneshot::Sender<anyhow::Result<[u8; 32]>>,
    },
    /// Resolve locally if possible; if some chunk of the object isn't
    /// local, fetch it from connected peers (caching each to disk as it
    /// arrives) before giving up.
    GetObject {
        hash: [u8; 32],
        reply: oneshot::Sender<anyhow::Result<Option<GetObjectHandle>>>,
    },
    /// Local-only existence check (no network fan-out) — used by HEAD.
    HasObjectLocal {
        hash: [u8; 32],
        reply: oneshot::Sender<bool>,
    },
    /// Unregister `hash` as a directly-PUT root (see `gc::RootRegistry`),
    /// making it eligible for reclamation on the next `gc` sweep once
    /// nothing else (e.g. a dataset manifest) references it and it's aged
    /// past the grace period — does NOT delete anything itself. `reply`
    /// carries whether it was actually registered (false if this hash was
    /// never PUT directly, or was already deleted).
    DeleteObject {
        hash: [u8; 32],
        reply: oneshot::Sender<bool>,
    },
    /// Sync-health snapshot for one dataset (`Some(name)`) or every dataset
    /// this node knows about (`None`) — see "Dataset materialization" in
    /// main.rs and the README. Empty vec if `name` doesn't match anything
    /// known.
    DatasetStatus {
        name: Option<String>,
        reply: oneshot::Sender<Vec<DatasetStatus>>,
    },
    /// Node-loop-owned state for a `/metrics` scrape — see `metrics.rs`'s
    /// module docs for why this can't just be read directly from the HTTP
    /// layer the way `blob_store`/`metrics` (the HTTP-layer counters) can.
    Metrics {
        reply: oneshot::Sender<metrics::NodeSnapshot>,
    },
}

/// One dataset's replication/materialization health, as reported by
/// `GET /v1/datasets` and `GET /v1/datasets/:name`.
#[derive(Serialize)]
pub struct DatasetStatus {
    pub name: String,
    /// Version of the manifest this node currently holds — from gossip, or
    /// its own `dataset-publish`/`dataset-watch`.
    pub version: u64,
    /// True once every entry in `version`'s manifest has been fetched (if
    /// needed) and written to `datasets-materialized/<name>/` — i.e. this
    /// node's on-disk replica is fully caught up with what it knows the
    /// dataset should contain. False while a materialization is still in
    /// flight (fetching from peers) or has failed for some entry.
    pub fully_materialized: bool,
    pub materialized_entries: usize,
    pub total_entries: usize,
    pub entries: Vec<DatasetEntryStatus>,
}

#[derive(Serialize)]
pub struct DatasetEntryStatus {
    pub path: String,
    pub size: u64,
    pub hash: String,
    /// Whether *this* entry (this exact path+hash, not just "some version
    /// of this path") has been written to
    /// `datasets-materialized/<name>/<path>`.
    pub materialized: bool,
}

#[derive(Clone)]
pub struct ApiState {
    pub cmd_tx: mpsc::Sender<ApiCommand>,
    pub token: Arc<String>,
    /// Where incoming PUT bodies get spooled while streaming in from the
    /// client, before the node loop reads them back to encrypt+store. Kept
    /// on the same filesystem as the blob store so nothing needs a
    /// cross-filesystem copy.
    pub tmp_dir: PathBuf,
    /// Read directly from the HTTP layer for `/metrics`'s blob count/bytes
    /// (see `storage::BlobStore::stats`) — safe to share like this (unlike
    /// the `Swarm`) since it's just filesystem operations behind an `Arc`,
    /// nothing that needs single-owner access.
    pub blob_store: Arc<storage::BlobStore>,
    /// HTTP-layer request counters for `/metrics` — see `metrics.rs`.
    pub metrics: Arc<metrics::HttpMetrics>,
}

#[derive(Serialize)]
struct PutResponse {
    hash: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

fn err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<ErrorResponse>) {
    (status, Json(ErrorResponse { error: msg.into() }))
}

fn check_auth(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|tok| {
            // constant-time-ish compare; good enough for a single static
            // token, swap for a proper constant_time_eq if this grows.
            tok.len() == expected.len() && tok.as_bytes() == expected.as_bytes()
        })
        .unwrap_or(false)
}

/// Thin wrapper around the actual handler so metrics can be recorded from
/// one place (the final response status) instead of at every one of
/// `put_object_impl`'s several early-return error sites.
async fn put_object(State(state): State<ApiState>, request: Request) -> impl IntoResponse {
    let response = put_object_impl(&state, request).await;
    if response.status() != StatusCode::CREATED {
        metrics::HttpMetrics::inc(&state.metrics.put_errors);
    }
    response
}

async fn put_object_impl(state: &ApiState, request: Request) -> axum::response::Response {
    if !check_auth(request.headers(), &state.token) {
        return err(StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response();
    }
    metrics::HttpMetrics::inc(&state.metrics.put_requests);

    let tmp_path = state
        .tmp_dir
        .join(format!("put-{}-{:016x}", std::process::id(), rand::random::<u64>()));
    // Owner-only (0600), like every other file under --data-dir that ever
    // holds sensitive bytes (see fsutil::write_private_atomic) — this one
    // briefly holds plaintext before it's read back, encrypted, and stored.
    let mut open_options = tokio::fs::OpenOptions::new();
    open_options.write(true).create_new(true);
    #[cfg(unix)]
    open_options.mode(0o600);
    let mut file = match open_options.open(&tmp_path).await {
        Ok(f) => f,
        Err(e) => {
            return err(StatusCode::INTERNAL_SERVER_ERROR, format!("creating temp upload file: {e}"))
                .into_response()
        }
    };

    let mut stream = request.into_body().into_data_stream();
    let mut total: u64 = 0;
    loop {
        match stream.next().await {
            Some(Ok(chunk)) => {
                if let Err(e) = file.write_all(&chunk).await {
                    let _ = tokio::fs::remove_file(&tmp_path).await;
                    return err(StatusCode::INTERNAL_SERVER_ERROR, format!("writing upload: {e}")).into_response();
                }
                total += chunk.len() as u64;
            }
            Some(Err(e)) => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                return err(StatusCode::BAD_REQUEST, format!("reading upload body: {e}")).into_response();
            }
            None => break,
        }
    }
    if let Err(e) = file.flush().await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("flushing upload: {e}")).into_response();
    }
    drop(file);

    if total == 0 {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return err(StatusCode::BAD_REQUEST, "empty body").into_response();
    }

    let (reply, rx) = oneshot::channel();
    if state
        .cmd_tx
        .send(ApiCommand::PutObject { tmp_path: tmp_path.clone(), size: total, reply })
        .await
        .is_err()
    {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return err(StatusCode::SERVICE_UNAVAILABLE, "node loop not running").into_response();
    }

    let result = rx.await;
    // The node loop has finished reading tmp_path by the time it replies
    // (success or failure) — safe to clean up either way.
    let _ = tokio::fs::remove_file(&tmp_path).await;
    match result {
        Ok(Ok(hash)) => {
            metrics::HttpMetrics::add(&state.metrics.put_bytes, total);
            (StatusCode::CREATED, Json(PutResponse { hash: hex::encode(hash) })).into_response()
        }
        Ok(Err(e)) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "node loop dropped the request").into_response(),
    }
}

fn parse_hash(hash_hex: &str) -> Result<[u8; 32], (StatusCode, Json<ErrorResponse>)> {
    let bytes = hex::decode(hash_hex)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "hash must be 64 hex chars (blake3, 32 bytes)"))?;
    bytes
        .try_into()
        .map_err(|_| err(StatusCode::BAD_REQUEST, "hash must be exactly 32 bytes"))
}

fn io_err(e: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Other, e.to_string())
}

/// Build a streaming HTTP body for `hash`, which the caller has already
/// confirmed is fully present in local storage (root + every chunk, if
/// any). Reads and decrypts one chunk at a time in a blocking task, handing
/// each off through a small bounded channel — the channel's capacity is
/// the backpressure: this can't run far ahead of what the client is
/// actually consuming, so peak memory for the whole GET stays on the order
/// of one chunk regardless of the object's total size.
fn stream_object(blob_store: Arc<storage::BlobStore>, object_key: [u8; 32], hash: [u8; 32]) -> Body {
    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(2);
    tokio::task::spawn_blocking(move || {
        let envelope = match storage::read_root_envelope(&blob_store, &object_key, &hash) {
            Ok(Some(e)) => e,
            Ok(None) => {
                let _ = tx.blocking_send(Err(io_err("object vanished from local storage")));
                return;
            }
            Err(e) => {
                let _ = tx.blocking_send(Err(io_err(e)));
                return;
            }
        };
        match envelope {
            storage::Envelope::Inline(data) => {
                let _ = tx.blocking_send(Ok(Bytes::from(data)));
            }
            storage::Envelope::Chunked { chunk_hashes, .. } => {
                for h in chunk_hashes {
                    let ct = match blob_store.get(&h) {
                        Ok(Some(v)) => v,
                        Ok(None) => {
                            let _ = tx.blocking_send(Err(io_err("chunk vanished from local storage")));
                            return;
                        }
                        Err(e) => {
                            let _ = tx.blocking_send(Err(io_err(e)));
                            return;
                        }
                    };
                    let pt = match storage::decrypt_object(&object_key, &ct) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = tx.blocking_send(Err(io_err(e)));
                            return;
                        }
                    };
                    if tx.blocking_send(Ok(Bytes::from(pt))).is_err() {
                        return; // client disconnected — receiver dropped
                    }
                }
            }
        }
    });
    Body::from_stream(futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    }))
}

async fn get_object(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(hash_hex): Path<String>,
) -> impl IntoResponse {
    if !check_auth(&headers, &state.token) {
        return err(StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response();
    }
    metrics::HttpMetrics::inc(&state.metrics.get_requests);
    let hash = match parse_hash(&hash_hex) {
        Ok(h) => h,
        Err(e) => {
            metrics::HttpMetrics::inc(&state.metrics.get_errors);
            return e.into_response();
        }
    };

    let (reply, rx) = oneshot::channel();
    if state
        .cmd_tx
        .send(ApiCommand::GetObject { hash, reply })
        .await
        .is_err()
    {
        metrics::HttpMetrics::inc(&state.metrics.get_errors);
        return err(StatusCode::SERVICE_UNAVAILABLE, "node loop not running").into_response();
    }

    match rx.await {
        Ok(Ok(Some(handle))) => {
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(v) = HeaderValue::from_str(&handle.size.to_string()) {
                resp_headers.insert(axum::http::header::CONTENT_LENGTH, v);
            }
            // Counted here (the object is confirmed fully local and about
            // to stream) rather than after the stream finishes — a client
            // that disconnects mid-transfer would otherwise never be
            // counted at all, undercounting what this node actually did.
            metrics::HttpMetrics::add(&state.metrics.get_bytes, handle.size);
            let body = stream_object(handle.blob_store, handle.object_key, hash);
            (StatusCode::OK, resp_headers, body).into_response()
        }
        Ok(Ok(None)) => {
            metrics::HttpMetrics::inc(&state.metrics.get_not_found);
            err(StatusCode::NOT_FOUND, "object not found locally or on any connected peer").into_response()
        }
        Ok(Err(e)) => {
            metrics::HttpMetrics::inc(&state.metrics.get_errors);
            err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response()
        }
        Err(_) => {
            metrics::HttpMetrics::inc(&state.metrics.get_errors);
            err(StatusCode::INTERNAL_SERVER_ERROR, "node loop dropped the request").into_response()
        }
    }
}

async fn delete_object(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(hash_hex): Path<String>,
) -> impl IntoResponse {
    if !check_auth(&headers, &state.token) {
        return err(StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response();
    }
    metrics::HttpMetrics::inc(&state.metrics.delete_requests);
    let hash = match parse_hash(&hash_hex) {
        Ok(h) => h,
        Err(e) => return e.into_response(),
    };
    let (reply, rx) = oneshot::channel();
    if state
        .cmd_tx
        .send(ApiCommand::DeleteObject { hash, reply })
        .await
        .is_err()
    {
        return err(StatusCode::SERVICE_UNAVAILABLE, "node loop not running").into_response();
    }
    match rx.await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => {
            metrics::HttpMetrics::inc(&state.metrics.delete_not_found);
            err(StatusCode::NOT_FOUND, "not a directly-PUT object on this node (or already deleted)").into_response()
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "node loop dropped the request").into_response(),
    }
}

async fn head_object(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(hash_hex): Path<String>,
) -> impl IntoResponse {
    if !check_auth(&headers, &state.token) {
        return StatusCode::UNAUTHORIZED;
    }
    metrics::HttpMetrics::inc(&state.metrics.head_requests);
    let hash = match parse_hash(&hash_hex) {
        Ok(h) => h,
        Err(_) => return StatusCode::BAD_REQUEST,
    };
    let (reply, rx) = oneshot::channel();
    if state
        .cmd_tx
        .send(ApiCommand::HasObjectLocal { hash, reply })
        .await
        .is_err()
    {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    match rx.await {
        Ok(true) => StatusCode::OK,
        Ok(false) => StatusCode::NOT_FOUND,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn healthz() -> &'static str {
    "ok"
}

async fn list_datasets(State(state): State<ApiState>, headers: HeaderMap) -> impl IntoResponse {
    if !check_auth(&headers, &state.token) {
        return err(StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response();
    }
    metrics::HttpMetrics::inc(&state.metrics.dataset_status_requests);
    let (reply, rx) = oneshot::channel();
    if state
        .cmd_tx
        .send(ApiCommand::DatasetStatus { name: None, reply })
        .await
        .is_err()
    {
        return err(StatusCode::SERVICE_UNAVAILABLE, "node loop not running").into_response();
    }
    match rx.await {
        Ok(statuses) => (StatusCode::OK, Json(statuses)).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "node loop dropped the request").into_response(),
    }
}

async fn dataset_status(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> impl IntoResponse {
    if !check_auth(&headers, &state.token) {
        return err(StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response();
    }
    metrics::HttpMetrics::inc(&state.metrics.dataset_status_requests);
    let (reply, rx) = oneshot::channel();
    if state
        .cmd_tx
        .send(ApiCommand::DatasetStatus { name: Some(name.clone()), reply })
        .await
        .is_err()
    {
        return err(StatusCode::SERVICE_UNAVAILABLE, "node loop not running").into_response();
    }
    match rx.await {
        Ok(mut statuses) if !statuses.is_empty() => (StatusCode::OK, Json(statuses.remove(0))).into_response(),
        Ok(_) => err(StatusCode::NOT_FOUND, format!("dataset '{name}' not known to this node")).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "node loop dropped the request").into_response(),
    }
}

/// `GET /metrics` — Prometheus text exposition. Requires the same bearer
/// token as every other `/v1/*` route (unlike `/healthz`) — a scrape
/// endpoint that reports peer counts and dataset names isn't something to
/// leave open to whatever can reach this port; Prometheus's `bearer_token`
/// scrape-config option makes this a non-issue for actually setting up
/// scraping. Blob store stats are computed fresh on every scrape (a
/// directory listing, offloaded to a blocking task so it doesn't stall
/// this handler's executor thread) rather than tracked incrementally — see
/// `metrics.rs`'s module docs for why.
async fn metrics_handler(State(state): State<ApiState>, headers: HeaderMap) -> impl IntoResponse {
    if !check_auth(&headers, &state.token) {
        return err(StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response();
    }

    let (reply, rx) = oneshot::channel();
    if state.cmd_tx.send(ApiCommand::Metrics { reply }).await.is_err() {
        return err(StatusCode::SERVICE_UNAVAILABLE, "node loop not running").into_response();
    }
    let node_snapshot = match rx.await {
        Ok(s) => s,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "node loop dropped the request").into_response(),
    };

    let blob_store = state.blob_store.clone();
    let (blob_count, blob_bytes) = match tokio::task::spawn_blocking(move || blob_store.stats()).await {
        Ok(Ok(stats)) => stats,
        Ok(Err(e)) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, format!("blob stats task panicked: {e}")).into_response(),
    };

    let body = metrics::render(&state.metrics, &node_snapshot, blob_count, blob_bytes);
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4"),
    );
    (StatusCode::OK, resp_headers, body).into_response()
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        .route("/v1/objects", post(put_object))
        .route("/v1/objects/:hash", get(get_object).head(head_object).delete(delete_object))
        .route("/v1/datasets", get(list_datasets))
        .route("/v1/datasets/:name", get(dataset_status))
        // No size cap on objects stored through this API (see PutObject) —
        // axum defaults to 2MiB otherwise, which would silently 413 anything
        // bigger before it ever reaches put_object.
        .layer(DefaultBodyLimit::disable())
        .with_state(state)
}

/// Bind and serve plain HTTP. Call this as its own tokio task from main.rs
/// alongside the swarm event loop.
pub async fn serve(addr: std::net::SocketAddr, state: ApiState) -> anyhow::Result<()> {
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "HTTP API listening (no TLS)");
    axum::serve(listener, app).await?;
    Ok(())
}

/// Bind and serve HTTPS, using the cert/key PEM files at `cert_path`/
/// `key_path` — either brought by the operator or generated by
/// `tls::ensure_self_signed`, this function doesn't care which (see
/// `tls.rs` for the distinction that actually matters). Same task/error
/// handling shape as `serve`, just terminating TLS first.
pub async fn serve_tls(
    addr: std::net::SocketAddr,
    state: ApiState,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
) -> anyhow::Result<()> {
    // rustls 0.23 needs a process-level crypto provider installed before
    // building any TLS config when built without a default one (see
    // Cargo.toml — "ring" chosen explicitly over the default "aws-lc-rs" to
    // avoid a cmake build-time dependency). Idempotent: an Err here just
    // means something already installed one, which is exactly as good.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let app = router(state);
    let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert_path, &key_path)
        .await
        .map_err(|e| anyhow::anyhow!("loading TLS cert/key ({}, {}): {e}", cert_path.display(), key_path.display()))?;
    tracing::info!(%addr, cert = %cert_path.display(), "HTTPS API listening");
    axum_server::bind_rustls(addr, config)
        .serve(app.into_make_service())
        .await?;
    Ok(())
}
