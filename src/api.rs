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
//!   GET    /healthz                                  -> 200 OK
//!
//! Auth: a single bearer token (see `ApiConfig::token`) checked on every
//! /v1/* route. This is deliberately simple — swap for per-client tokens
//! or mTLS in front of this if sigs.au needs multi-tenant isolation later.

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

/// Commands the HTTP layer can ask the swarm loop to do. The swarm loop
/// (in main.rs) owns the only `Swarm` and the only mutable `ClusterConfig`;
/// this is the sole way in from HTTP-handler tasks.
pub enum ApiCommand {
    /// Encrypt+store locally, return the content hash.
    PutObject {
        plaintext: Vec<u8>,
        reply: oneshot::Sender<anyhow::Result<[u8; 32]>>,
    },
    /// Look up locally; if absent, ask connected peers for it (blob
    /// request-response) before giving up.
    GetObject {
        hash: [u8; 32],
        reply: oneshot::Sender<anyhow::Result<Option<Vec<u8>>>>,
    },
    /// Local-only existence check (no network fan-out) — used by HEAD.
    HasObjectLocal {
        hash: [u8; 32],
        reply: oneshot::Sender<bool>,
    },
}

#[derive(Clone)]
pub struct ApiState {
    pub cmd_tx: mpsc::Sender<ApiCommand>,
    pub token: Arc<String>,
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

async fn put_object(
    State(state): State<ApiState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !check_auth(&headers, &state.token) {
        return err(StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response();
    }
    if body.is_empty() {
        return err(StatusCode::BAD_REQUEST, "empty body").into_response();
    }
    if body.len() > 64 * 1024 * 1024 {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "objects capped at 64MiB over this API").into_response();
    }

    let (reply, rx) = oneshot::channel();
    if state
        .cmd_tx
        .send(ApiCommand::PutObject { plaintext: body.to_vec(), reply })
        .await
        .is_err()
    {
        return err(StatusCode::SERVICE_UNAVAILABLE, "node loop not running").into_response();
    }

    match rx.await {
        Ok(Ok(hash)) => (
            StatusCode::CREATED,
            Json(PutResponse { hash: hex::encode(hash) }),
        )
            .into_response(),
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

async fn get_object(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(hash_hex): Path<String>,
) -> impl IntoResponse {
    if !check_auth(&headers, &state.token) {
        return err(StatusCode::UNAUTHORIZED, "missing or bad bearer token").into_response();
    }
    let hash = match parse_hash(&hash_hex) {
        Ok(h) => h,
        Err(e) => return e.into_response(),
    };

    let (reply, rx) = oneshot::channel();
    if state
        .cmd_tx
        .send(ApiCommand::GetObject { hash, reply })
        .await
        .is_err()
    {
        return err(StatusCode::SERVICE_UNAVAILABLE, "node loop not running").into_response();
    }

    match rx.await {
        Ok(Ok(Some(data))) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
            data,
        )
            .into_response(),
        Ok(Ok(None)) => err(StatusCode::NOT_FOUND, "object not found locally or on any connected peer").into_response(),
        Ok(Err(e)) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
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

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/objects", post(put_object))
        .route("/v1/objects/:hash", get(get_object).head(head_object))
        .with_state(state)
}

/// Bind and serve. Call this as its own tokio task from main.rs alongside
/// the swarm event loop.
pub async fn serve(addr: std::net::SocketAddr, state: ApiState) -> anyhow::Result<()> {
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "HTTP API listening");
    axum::serve(listener, app).await?;
    Ok(())
}
