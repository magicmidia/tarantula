//! The WebSocket of the terminal, `GET /api/v1/terminal/ws` (05-T7; S7-2, S7-10, S7-21). Outside `/organizations/{o}/`:
//! the connection has no cookie and no bearer, the TICKET (first frame, never the URL) is the only credential.
//!
//! Everything that can be decided BEFORE the handshake is decided here, before the upgrade, so that what fails does not
//! allocate a buffer or a session ([`gate`]), in this order: the version 13 and the subprotocol `tarantula.terminal.v1`
//! (`400`, no I/O), the `Origin` as a URL against the public URL of the instance (`403`; the URL is read from the
//! database at most once every 30 s, [`PublicUrlCache`], so a flood of hostile handshakes does not take a connection of
//! the pool), and only then the cap of connections that have not authenticated (64 in all, 8 per address: `429`). A
//! request that fails an earlier check never takes a place in the cap. No extension is negotiated (no compression: no bomb
//! of decompression); the frame is 8 KiB and the message 16 KiB, in the transport, before the scheme of frames.
//!
//! **The transport is a thin adapter.** The relay, the ticket, the limits, the revocation and the recording live in
//! `terminal.rs` over two channels of application frames and are tested with an in-memory transport. The adapter that
//! pumps a real WebSocket into those channels needs the `ws` feature of `axum` (it brings `tungstenite`, a crate that is
//! NOT in the lockfile and has no P-01 report approved). Until the Manager approves it, that adapter is behind the Cargo
//! feature `terminal-ws`, OFF by default and NOT compiled here (see "Implementação" in `05-T7-terminal-server.md`): the
//! route exists and answers `503 terminal_transport_unavailable` after the gate. Turning it on is: approve the report,
//! add `features = ["ws"]` to `axum` in `Cargo.toml`, enable `terminal-ws`, and compile.

use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use axum::{
    Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};

use crate::{
    http::{AppState, Problem},
    terminal::{self, UnauthPermit, origin_allowed},
    terminal_api::limit_response,
};

pub fn routes() -> Router<AppState> {
    Router::new().route("/terminal/ws", get(upgrade))
}

/// The public URL of the installation (what the `Origin` of a WebSocket must be), kept in memory for `ttl` (M-4). One read
/// at a time (the others wait for it): a flood of connections reads the database once per `ttl`, not once per request.
/// A read that fails is not kept (the next request tries again; the gate fails closed meanwhile), and an absent URL is a
/// value like another one: it refuses every `Origin` until it is configured and the time passes.
pub struct PublicUrlCache {
    ttl: Duration,
    cached: tokio::sync::Mutex<Option<(Instant, Option<String>)>>,
}

impl PublicUrlCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            cached: tokio::sync::Mutex::new(None),
        }
    }

    /// 30 s: a change of the public URL is in force within that (the old one is accepted meanwhile, never a wider set).
    pub fn production() -> Self {
        Self::new(Duration::from_secs(30))
    }

    async fn get(&self, pool: &sqlx::PgPool) -> Result<Option<String>, sqlx::Error> {
        let mut cached = self.cached.lock().await;
        if let Some((read_at, value)) = cached.as_ref()
            && read_at.elapsed() < self.ttl
        {
            return Ok(value.clone());
        }
        let value: Option<String> = sqlx::query_scalar("SELECT tarantula.terminal_public_url()")
            .fetch_one(pool)
            .await?;
        *cached = Some((Instant::now(), value.clone()));
        Ok(value)
    }
}

/// What happens before the handshake. `Ok` carries the place in the cap of unauthenticated connections (released when
/// the `hello` is valid or the connection dies); `Err` is the refusal, already an HTTP response.
pub async fn gate(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
) -> Result<UnauthPermit, Response> {
    // 1. Version 13 and the subprotocol: no I/O, no state.
    let version_13 = headers
        .get("sec-websocket-version")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim() == "13");
    let subprotocol = headers
        .get_all("sec-websocket-protocol")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|protocol| protocol.trim() == terminal::SUBPROTOCOL);
    if !version_13 || !subprotocol {
        return Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "Unsupported WebSocket handshake",
            "The handshake must be version 13 with the subprotocol tarantula.terminal.v1.",
            "invalid_websocket_handshake",
        )
        .into_response());
    }
    // 2. S7-2: the Origin is the public URL AS URLs (L2). A missing or unusable public URL refuses (fail closed). The URL
    // comes from the memory of the process (M-4); the database is read only when it is older than its life.
    let origin = headers.get("origin").and_then(|value| value.to_str().ok());
    let public_url = state
        .terminal
        .public_url
        .get(&state.database)
        .await
        .map_err(|_| Problem::unavailable().into_response())?;
    if !origin_allowed(origin, public_url.as_deref()) {
        return Err(Problem::new(
            StatusCode::FORBIDDEN,
            "Origin not allowed",
            "The Origin of the connection is not the public URL of this installation.",
            "origin_not_allowed",
        )
        .into_response());
    }
    // 3. Only a request that passed both takes a place in the cap of connections that have not authenticated.
    state
        .terminal
        .gate
        .acquire(peer)
        .map_err(|_| limit_response("unauthenticated"))
}

async fn upgrade(State(state): State<AppState>, request: Request) -> Response {
    // The address of the connection exists only when the server is built with `into_make_service_with_connect_info`.
    // It is NOT wired on purpose (review of 05-T7, M-3): behind the reverse proxy of the customer every browser has the
    // address of the proxy, so the cap of 8 per address would become a cap of the whole installation (8 people). Only the
    // global cap of 64 applies; the residue (about 13 connections a second can keep the opening closed) is for E4/OND-07.
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());
    let (parts, _body) = request.into_parts();
    let permit = match gate(&state, &parts.headers, peer).await {
        Ok(permit) => permit,
        Err(refusal) => return refusal,
    };
    finish(state, parts, permit).await
}

#[cfg(not(feature = "terminal-ws"))]
async fn finish(
    _state: AppState,
    _parts: axum::http::request::Parts,
    permit: UnauthPermit,
) -> Response {
    // The gate passed; this build has no WebSocket transport (the feature is off until the P-01 report is approved).
    drop(permit);
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Terminal transport unavailable",
        "This build of the SERVER has no WebSocket transport for the terminal.",
        "terminal_transport_unavailable",
    )
    .into_response()
}

// ---------------------------------------------------------------------------------------------
// The adapter of a real WebSocket. NOT COMPILED in this build (needs `axum/ws`); written against axum 0.8.9.
// ---------------------------------------------------------------------------------------------

#[cfg(feature = "terminal-ws")]
async fn finish(
    state: AppState,
    mut parts: axum::http::request::Parts,
    permit: UnauthPermit,
) -> Response {
    use axum::extract::{FromRequestParts, ws::WebSocketUpgrade};
    let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(upgrade) => upgrade,
        Err(rejection) => return rejection.into_response(),
    };
    upgrade
        .protocols([terminal::SUBPROTOCOL])
        // M4: the limits of the transport, before the scheme of frames.
        .max_frame_size(8 * 1024)
        .max_message_size(16 * 1024)
        .on_upgrade(move |socket| pump(socket, state, permit))
}

/// Moves frames between the socket and the relay. The relay owns the life of the session: when it ends it drops its
/// sender, the loop ends and the socket closes; when the socket ends the channel closes and the relay ends the session.
#[cfg(feature = "terminal-ws")]
async fn pump(mut socket: axum::extract::ws::WebSocket, state: AppState, permit: UnauthPermit) {
    use crate::{
        terminal::{ClientEnd, ClientFrame, Payload, ToClient, browser_pair, serve_browser},
        terminal_api::PgStore,
    };
    use axum::{body::Bytes, extract::ws::Message};
    let (io, ClientEnd { tx, mut rx }) = browser_pair(state.terminal.limits.client_buffer);
    let store = PgStore::new(state.database.clone(), state.write_signer.clone());
    let limits = state.terminal.limits.clone();
    let links = state.terminal.links.clone();
    let key = state.terminal.recording_key.clone();
    let relay =
        tokio::spawn(
            async move { serve_browser(store, limits, &links, key, io, Some(permit)).await },
        );
    loop {
        tokio::select! {
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Text(text))) => {
                    if tx.send(ClientFrame::Text(text.as_str().to_owned())).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Binary(bytes))) => {
                    if tx.send(ClientFrame::Binary(Payload::new(bytes.to_vec()))).await.is_err() {
                        break;
                    }
                }
                // Ping and pong are answered by the library; a close, an error or the end is the browser going away.
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
            },
            outgoing = rx.recv() => match outgoing {
                Some(ToClient::Text(text)) => {
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                Some(ToClient::Binary(payload)) => {
                    if socket.send(Message::Binary(Bytes::from(payload.into_vec()))).await.is_err() {
                        break;
                    }
                }
                // The relay finished (`end` was the last frame).
                None => break,
            },
        }
    }
    drop(tx);
    let _ = socket.send(Message::Close(None)).await;
    let _ = relay.await;
}
