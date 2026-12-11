use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::time::{interval, timeout};
use tungstenite::Error as WsError;

use crate::auth::{lower_hex, now_ms, signature_matches, stream_key};
use crate::relay::{MAX_BINARY, Outbox, Relay};

const SUBPROTOCOL: &str = "sdphone-media-v1";
const CONTROL_BODY_MAX: usize = 16_384;

struct Config {
    key: Vec<u8>,
    host: String,
    port: u16,
    origins: Vec<String>,
    tls: Option<(String, String)>,
    max_sockets: usize,
    trust_proxy: bool,
    log: tracing::Level,
}

impl Config {
    fn load() -> io::Result<Self> {
        fn env(name: &str, fallback: &str) -> String {
            std::env::var(format!("SD_PHONE_RELAY_{name}"))
                .unwrap_or_else(|_| fallback.to_owned())
                .trim()
                .to_owned()
        }

        fn number(name: &str, fallback: u32, max: u32) -> u32 {
            parse_decimal(&env(name, ""))
                .map_or(fallback, |value| value.clamp(1, i64::from(max)) as u32)
        }

        let key = env("KEY", "");
        if key.len() != 64 || !lower_hex(&key) {
            return Err(io::Error::other(
                "SD_PHONE_RELAY_KEY must be exactly 64 lowercase hex characters (32 bytes).",
            ));
        }
        let cert = env("TLS_CERT", "");
        let tls_key = env("TLS_KEY", "");
        let tls = match (cert.is_empty(), tls_key.is_empty()) {
            (true, true) => None,
            (false, false) => Some((cert, tls_key)),
            _ => {
                return Err(io::Error::other(
                    "SD_PHONE_RELAY_TLS_CERT and SD_PHONE_RELAY_TLS_KEY must both be set, or both be empty.",
                ));
            }
        };
        let log = match env("LOG", "info").to_ascii_lowercase().as_str() {
            "debug" => tracing::Level::DEBUG,
            "info" => tracing::Level::INFO,
            "warn" => tracing::Level::WARN,
            "error" => tracing::Level::ERROR,
            _ => {
                return Err(io::Error::other(
                    "SD_PHONE_RELAY_LOG must be one of error, warn, info, debug.",
                ));
            }
        };
        let host = env("HOST", "0.0.0.0");
        Ok(Self {
            key: hex::decode(key).expect("validated lowercase hex"),
            host: if host.is_empty() {
                "0.0.0.0".into()
            } else {
                host
            },
            port: number("PORT", 30567, 65_535) as u16,
            origins: env(
                "ORIGIN",
                "https://cfx-nui-sd-phone,https://cfx-nui-sd-tablet",
            )
            .split(',')
            .map(str::trim)
            .filter(|origin| !origin.is_empty())
            .map(str::to_ascii_lowercase)
            .collect(),
            tls,
            max_sockets: number("MAX_SOCKETS", 512, 100_000) as usize,
            trust_proxy: env("TRUST_PROXY", "") == "1",
            log,
        })
    }
}

fn parse_decimal(value: &str) -> Option<i64> {
    let value = value.trim_start();
    let sign = usize::from(value.starts_with(['-', '+']));
    let digits = value[sign..].bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    Some(
        value[..sign + digits]
            .parse()
            .unwrap_or(if value.starts_with('-') {
                i64::MIN
            } else {
                i64::MAX
            }),
    )
}

struct Server {
    config: Config,
    relay: Mutex<Relay>,
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn error(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"ok":false,"error":code}))).into_response()
}

async fn control(server: &Server, headers: HeaderMap, body: Body) -> Response {
    let Ok(body) = to_bytes(body, CONTROL_BODY_MAX).await else {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
    };
    let Some(timestamp) = header(&headers, "x-sdmr-ts")
        .and_then(parse_decimal)
        .filter(|timestamp| timestamp.abs_diff(now_ms() as i64) <= 30_000)
    else {
        return error(StatusCode::UNAUTHORIZED, "stale_timestamp");
    };
    let Some(signature) = header(&headers, "x-sdmr-sig")
        .filter(|value| value.len() == 64)
        .and_then(|value| hex::decode(value).ok())
    else {
        return error(StatusCode::UNAUTHORIZED, "bad_signature");
    };
    let signed = format!("{timestamp}.");
    if !signature_matches(&server.config.key, &[signed.as_bytes(), &body], &signature) {
        return error(StatusCode::UNAUTHORIZED, "bad_signature");
    }
    let body = if body.is_empty() {
        b"{}".as_slice()
    } else {
        &body
    };
    let Ok(message) = serde_json::from_slice::<Value>(body) else {
        return error(StatusCode::BAD_REQUEST, "bad_json");
    };
    if !message.is_object() {
        return error(StatusCode::BAD_REQUEST, "bad_json");
    }
    let mut relay = server.relay.lock().unwrap();
    let op = message["op"].as_str().unwrap_or_default();
    let applied = match op {
        "stats" => return Json(relay.stats()).into_response(),
        "revoke" | "gen" => {
            let Some(key) = message["key"].as_str().filter(|key| stream_key(key)) else {
                return error(StatusCode::BAD_REQUEST, "bad_key");
            };
            if op == "revoke" {
                relay.revoke(key)
            } else {
                let value = &message["gen"];
                let generation = if let Some(value) = value.as_str() {
                    parse_decimal(value)
                } else {
                    parse_decimal(&value.to_string())
                };
                let Some(generation) =
                    generation.filter(|generation| (0..=i32::MAX as i64).contains(generation))
                else {
                    return error(StatusCode::BAD_REQUEST, "bad_gen");
                };
                relay.force_gen(key, generation as u32)
            }
        }
        _ => return error(StatusCode::BAD_REQUEST, "unknown_op"),
    };
    Json(json!({"ok":true,"applied":applied})).into_response()
}

async fn request(
    State(server): State<Arc<Server>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let (mut parts, body) = request.into_parts();
    if header(&parts.headers, "upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
    {
        let ip = if server.config.trust_proxy {
            header(&parts.headers, "x-forwarded-for")
                .and_then(|value| value.split(',').next())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| peer.ip().to_string())
        } else {
            peer.ip().to_string()
        };
        let origin = header(&parts.headers, "origin")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let upgraded = WebSocketUpgrade::from_request_parts(&mut parts, &server).await;
        let (id, out) = {
            let mut relay = server.relay.lock().unwrap();
            relay.upgrades += 1;
            let refusal = if relay.banned(&ip) {
                Some(StatusCode::TOO_MANY_REQUESTS)
            } else if relay.socket_count() >= server.config.max_sockets {
                Some(StatusCode::SERVICE_UNAVAILABLE)
            } else if !origin.is_empty()
                && !server
                    .config
                    .origins
                    .iter()
                    .any(|allowed| allowed == "*" || allowed == &origin)
            {
                Some(StatusCode::FORBIDDEN)
            } else if upgraded.is_err() {
                Some(StatusCode::BAD_REQUEST)
            } else {
                None
            };
            if let Some(status) = refusal {
                relay.rejected += 1;
                return status.into_response();
            }
            let Some(session) = relay.register(ip, server.config.max_sockets) else {
                relay.rejected += 1;
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            session
        };
        let failed = server.clone();
        return upgraded
            .unwrap()
            .protocols([SUBPROTOCOL])
            // One extra byte lets SDMR send its error and close code for over-limit messages.
            .max_message_size(MAX_BINARY + 1)
            .max_frame_size(MAX_BINARY + 1)
            .read_buffer_size(16_384)
            .on_failed_upgrade(move |_| failed.relay.lock().unwrap().disconnected(id))
            .on_upgrade(move |socket| connection(server, socket, id, out));
    }
    match (parts.method, parts.uri.path()) {
        (Method::GET, "/health") => Json(server.relay.lock().unwrap().health()).into_response(),
        (Method::POST, "/control") => control(&server, parts.headers, body).await,
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({"ok":false,"error":"not_found",
            "endpoints":["GET /health","POST /control","WS upgrade on any path"]})),
        )
            .into_response(),
    }
}

async fn connection(server: Arc<Server>, socket: WebSocket, id: u64, out: Arc<Outbox>) {
    let (mut ws_out, mut ws_in) = socket.split();
    let read = async {
        while let Some(incoming) = ws_in.next().await {
            {
                let mut relay = server.relay.lock().unwrap();
                match incoming {
                    Ok(Message::Text(text)) => relay.text(id, text.as_str()),
                    Ok(Message::Binary(bytes)) => relay.binary(id, bytes),
                    Ok(Message::Ping(_) | Message::Pong(_)) => relay.touch(id),
                    Ok(Message::Close(_)) => return true,
                    Err(error) => {
                        let error: &dyn std::error::Error = &error;
                        match error
                            .source()
                            .and_then(|source| source.downcast_ref::<WsError>())
                        {
                            Some(WsError::Capacity(_)) => relay.oversize(id, true),
                            Some(WsError::Protocol(_) | WsError::Utf8(_)) => {
                                relay.close(id, 4400, "websocket_protocol")
                            }
                            _ => return false,
                        }
                    }
                }
            }
            if out.closing() {
                // Keep the connection alive until its writer has sent the protocol close.
                std::future::pending::<()>().await;
            }
        }
        false
    };
    let write = async {
        loop {
            let message = out.next().await.into_wire();
            let closing = matches!(message, Message::Close(_));
            match timeout(Duration::from_secs(10), ws_out.send(message)).await {
                Ok(Ok(())) if !closing => {}
                _ => break,
            }
        }
    };
    let peer_closed = tokio::select! {
        peer_closed = read => peer_closed,
        () = write => false,
    };
    if peer_closed {
        // Tungstenite queues the close reply while reading the peer's close frame.
        let _ = timeout(Duration::from_secs(2), ws_out.flush()).await;
    }
    server.relay.lock().unwrap().disconnected(id);
}

async fn shutdown_signal() {
    #[cfg(unix)]
    if let Ok(mut sigterm) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = sigterm.recv() => {},
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::load()?;
    tracing_subscriber::fmt().with_max_level(config.log).init();
    let address = tokio::net::lookup_host((config.host.as_str(), config.port))
        .await?
        .next()
        .ok_or_else(|| io::Error::other("could not resolve SD_PHONE_RELAY_HOST"))?;
    let tls = if let Some((cert, key)) = &config.tls {
        Some(RustlsConfig::from_pem_file(cert, key).await?)
    } else {
        None
    };
    let relay = Relay::new(config.key.clone());
    let server = Arc::new(Server {
        config,
        relay: Mutex::new(relay),
    });
    let app = Router::new()
        .fallback(request)
        .with_state(server.clone())
        .into_make_service_with_connect_info::<SocketAddr>();
    let tick_server = server.clone();
    let tick = tokio::spawn(async move {
        let mut tick = interval(Duration::from_millis(100));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            tick_server.relay.lock().unwrap().tick();
        }
    });
    let handle = axum_server::Handle::new();
    let shutdown_handle = handle.clone();
    let shutdown = tokio::spawn(async move {
        shutdown_signal().await;
        server.relay.lock().unwrap().stop();
        shutdown_handle.graceful_shutdown(Some(Duration::from_secs(2)));
        // HTTP upgrades are detached from axum-server's HTTP connection count.
        let _ = timeout(Duration::from_secs(2), async {
            while server.relay.lock().unwrap().socket_count() != 0 {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
    });
    tracing::info!(%address, tls = tls.is_some(), "starting media relay");
    let result = if let Some(tls) = tls {
        axum_server::tls_rustls::bind_rustls(address, tls)
            .handle(handle)
            .serve(app)
            .await
    } else {
        axum_server::bind(address).handle(handle).serve(app).await
    };
    tick.abort();
    if result.is_ok() {
        shutdown.await?;
    } else {
        shutdown.abort();
    }
    Ok(result?)
}
