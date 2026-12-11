use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::auth::{self, Claims, Failure, now_ms};
use crate::stream::{Description, Frame, HARD_LIMIT, SOFT_LIMIT, Stream};

pub const MAX_BINARY: usize = 1_048_576;
pub const MAX_TEXT: usize = 8_192;
const MAX_STREAMS_PER_SOCKET: usize = 12;
const MAX_STREAMS: usize = 256;
const CONTROL_HEADROOM: usize = 1_048_576;

pub fn limited_text(value: &Value, max: usize) -> Option<&str> {
    value
        .as_str()
        .filter(|value| value.encode_utf16().count() <= max)
}

pub fn bounded_number(value: &Value, min: u32, max: u32, fallback: u32) -> u32 {
    value
        .as_f64()
        .map_or(fallback, |value| (value.floor() as u32).clamp(min, max))
}

pub enum Outgoing {
    Message(Message),
    Media { sid: u32, frame: Frame, flags: u8 },
}

impl Outgoing {
    fn size(&self) -> usize {
        match self {
            Self::Message(Message::Text(text)) => text.len() + 32,
            Self::Media { frame, .. } => frame.len() + 32,
            _ => 32,
        }
    }

    pub fn into_wire(self) -> Message {
        match self {
            Self::Message(message) => message,
            Self::Media { sid, frame, flags } => Message::Binary(frame.wire_bytes(sid, flags)),
        }
    }
}

#[derive(Default)]
struct Queue {
    pending: VecDeque<Outgoing>,
    queued_bytes: usize,
    inflight_bytes: usize,
    closing: bool,
}

#[derive(Default)]
pub struct Outbox {
    queue: Mutex<Queue>,
    ready: Notify,
}

impl Outbox {
    pub fn load(&self) -> usize {
        let queue = self.queue.lock().unwrap();
        queue.queued_bytes + queue.inflight_bytes
    }

    pub fn closing(&self) -> bool {
        self.queue.lock().unwrap().closing
    }

    fn push(&self, outgoing: Outgoing) {
        let mut queue = self.queue.lock().unwrap();
        if queue.closing {
            return;
        }
        let bytes = outgoing.size();
        if !matches!(outgoing, Outgoing::Media { .. })
            && queue.queued_bytes + queue.inflight_bytes >= SOFT_LIMIT
            && let Some(index) = queue
                .pending
                .iter()
                .position(|item| matches!(item, Outgoing::Media { .. }))
        {
            queue.pending.insert(index, outgoing);
        } else {
            queue.pending.push_back(outgoing);
        }
        queue.queued_bytes += bytes;
        self.ready.notify_one();
    }

    fn json(&self, value: Value) {
        self.push(Outgoing::Message(Message::Text(value.to_string().into())));
    }

    pub fn media(&self, sid: u32, frame: Frame, flags: u8) {
        self.push(Outgoing::Media { sid, frame, flags });
    }

    pub fn clear_media(&self, sid: u32) {
        let mut queue = self.queue.lock().unwrap();
        let mut removed = 0;
        queue.pending.retain(|entry| {
            let keep = !matches!(entry, Outgoing::Media { sid: queued, .. } if *queued == sid);
            if !keep {
                removed += entry.size();
            }
            keep
        });
        queue.queued_bytes -= removed;
    }

    fn close(&self, code: u16, reason: &str, send_bye: bool) {
        let mut queue = self.queue.lock().unwrap();
        if queue.closing {
            return;
        }
        queue.closing = true;
        queue
            .pending
            .retain(|entry| !matches!(entry, Outgoing::Media { .. }));
        if send_bye {
            let bye = json!({"t":"bye","code":code,"reason":reason});
            queue
                .pending
                .push_back(Outgoing::Message(Message::Text(bye.to_string().into())));
        }
        queue
            .pending
            .push_back(Outgoing::Message(Message::Close(Some(CloseFrame {
                code,
                reason: reason.into(),
            }))));
        queue.queued_bytes = queue.pending.iter().map(Outgoing::size).sum();
        self.ready.notify_one();
    }

    pub async fn next(&self) -> Outgoing {
        loop {
            let ready = self.ready.notified();
            {
                let mut queue = self.queue.lock().unwrap();
                // The writer calls this again only after flushing its previous message.
                queue.inflight_bytes = 0;
                if let Some(item) = queue.pending.pop_front() {
                    queue.inflight_bytes = item.size();
                    queue.queued_bytes -= queue.inflight_bytes;
                    return item;
                }
            }
            ready.await;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Endpoint {
    pub socket: u64,
    pub sid: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Publish,
    Watch,
}

struct Session {
    ip: String,
    out: Arc<Outbox>,
    sub: Option<String>,
    opened: u64,
    last_recv: u64,
    next_sid: u32,
    streams: BTreeMap<u32, (Role, String)>,
}

struct AuthWindow {
    since: u64,
    count: u32,
    banned_until: u64,
}

pub struct Relay {
    secret: Vec<u8>,
    started: u64,
    pub upgrades: u64,
    pub rejected: u64,
    next_socket: u64,
    sessions: HashMap<u64, Session>,
    streams: BTreeMap<String, Stream>,
    seen: HashMap<String, u32>,
    auth_failures: HashMap<String, AuthWindow>,
    last_ping: u64,
    last_cleanup: u64,
    stopping: bool,
}

impl Relay {
    pub fn new(secret: Vec<u8>) -> Self {
        let now = now_ms();
        Self {
            secret,
            started: now,
            upgrades: 0,
            rejected: 0,
            next_socket: 1,
            sessions: HashMap::new(),
            streams: BTreeMap::new(),
            seen: HashMap::new(),
            auth_failures: HashMap::new(),
            last_ping: now,
            last_cleanup: now,
            stopping: false,
        }
    }

    pub fn banned(&self, ip: &str) -> bool {
        self.auth_failures
            .get(ip)
            .is_some_and(|entry| entry.banned_until > now_ms())
    }

    pub fn socket_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn register(&mut self, ip: String, max_sockets: usize) -> Option<(u64, Arc<Outbox>)> {
        if self.stopping || self.socket_count() >= max_sockets || self.banned(&ip) {
            return None;
        }
        let id = self.next_socket;
        self.next_socket += 1;
        let now = now_ms();
        let out = Arc::new(Outbox::default());
        self.sessions.insert(
            id,
            Session {
                ip,
                out: out.clone(),
                sub: None,
                opened: now,
                last_recv: now,
                next_sid: 1,
                streams: BTreeMap::new(),
            },
        );
        Some((id, out))
    }

    fn accept_message(&mut self, socket: u64) -> bool {
        let Some(session) = self.sessions.get_mut(&socket) else {
            return false;
        };
        session.last_recv = now_ms();
        !session.out.closing()
    }

    pub fn touch(&mut self, socket: u64) {
        self.accept_message(socket);
    }

    pub fn outbox(&self, endpoint: Endpoint) -> Option<&Outbox> {
        self.sessions
            .get(&endpoint.socket)
            .map(|session| session.out.as_ref())
    }

    fn send_json(&self, socket: u64, message: Value) {
        let Some(session) = self.sessions.get(&socket) else {
            return;
        };
        session.out.json(message);
        let load = session.out.load();
        if load > HARD_LIMIT + CONTROL_HEADROOM {
            self.close(socket, 4500, "control_backlog");
        } else if load > CONTROL_HEADROOM
            && !session
                .streams
                .values()
                .any(|(role, _)| *role == Role::Watch)
        {
            self.close(socket, 4500, "publisher_backlog");
        }
    }

    pub fn send(&self, endpoint: Endpoint, message: Value) {
        self.send_json(endpoint.socket, message);
    }

    pub fn error(&self, socket: u64, code: &str, message: &str, sid: Option<u32>, fatal: bool) {
        let mut error = json!({"t":"error","code":code,"message":message,"fatal":fatal});
        if let Some(sid) = sid {
            error["sid"] = json!(sid);
        }
        self.send_json(socket, error);
    }

    pub fn close(&self, socket: u64, code: u16, reason: &str) {
        if let Some(session) = self.sessions.get(&socket) {
            session.out.close(code, reason, true);
        }
    }

    fn fatal(&self, socket: u64, code: &str, message: &str, close: u16, reason: &str) {
        self.error(socket, code, message, None, true);
        self.close(socket, close, reason);
    }

    pub fn oversize(&self, socket: u64, binary: bool) {
        if binary {
            self.fatal(
                socket,
                "frame_too_large",
                "binary message over the 1 MiB cap",
                4413,
                "frame_too_large",
            );
        } else {
            self.fatal(
                socket,
                "bad_message",
                "control message over the 8 KiB cap",
                4400,
                "control_too_large",
            );
        }
    }

    fn check_token(&mut self, socket: u64, value: &Value, role: &str, key: &str) -> Option<Claims> {
        let session = self.sessions.get(&socket)?;
        let result = auth::verify(
            &self.secret,
            value.as_str(),
            role,
            key,
            session.sub.as_deref(),
            &mut self.seen,
        );
        match result {
            Ok(claims) => Some(claims),
            Err(failure) => {
                let (code, message, close) = failure.response();
                let fatal = failure != Failure::Expired || session.sub.is_none();
                if !matches!(failure, Failure::Expired | Failure::Overloaded) {
                    let now = now_ms();
                    let entry =
                        self.auth_failures
                            .entry(session.ip.clone())
                            .or_insert(AuthWindow {
                                since: now,
                                count: 0,
                                banned_until: 0,
                            });
                    if now.saturating_sub(entry.since) > 60_000 {
                        entry.since = now;
                        entry.count = 0;
                    }
                    entry.count += 1;
                    if entry.count >= 20 && entry.banned_until <= now {
                        entry.banned_until = now + 300_000;
                        tracing::warn!(ip = %session.ip, "temporarily refusing upgrades after repeated authentication failures");
                    }
                }
                self.error(socket, code, message, None, fatal);
                if fatal {
                    self.close(socket, close, code);
                }
                None
            }
        }
    }

    fn hello(&mut self, socket: u64, message: &Value) {
        if message
            .get("v")
            .is_some_and(|value| value.as_f64() != Some(1.0))
        {
            self.fatal(
                socket,
                "bad_message",
                "unsupported wire version",
                4400,
                "bad_version",
            );
            return;
        }
        let Some(claims) = self.check_token(socket, &message["token"], "session", "") else {
            return;
        };
        self.sessions.get_mut(&socket).unwrap().sub = Some(claims.sub.clone());
        let session_id = format!("{:016x}", rand::random::<u64>());
        self.send_json(socket, json!({
            "t":"welcome","v":1,"sub":claims.sub,"session":session_id,"serverTimeMs":now_ms(),
            "limits":{"maxStreams":MAX_STREAMS_PER_SOCKET,"maxMessageBytes":MAX_BINARY,"pingMs":10000,"idleMs":30000}
        }));
    }

    pub fn text(&mut self, socket: u64, text: &str) {
        if !self.accept_message(socket) {
            return;
        }
        if text.len() > MAX_TEXT {
            self.oversize(socket, false);
            return;
        }
        let Ok(message) = serde_json::from_str::<Value>(text) else {
            self.fatal(
                socket,
                "bad_message",
                "control message is not json",
                4400,
                "bad_json",
            );
            return;
        };
        if !message.is_object() {
            self.fatal(
                socket,
                "bad_message",
                "control message is not an object",
                4400,
                "bad_message",
            );
            return;
        }
        let kind = message["t"].as_str().unwrap_or("undefined");
        if self.sessions[&socket].sub.is_none() {
            if kind == "hello" {
                self.hello(socket, &message);
            } else {
                self.no_hello(socket);
            }
            return;
        }

        match kind {
            "hello" => self.fatal(
                socket,
                "bad_message",
                "hello already sent",
                4400,
                "duplicate_hello",
            ),
            "publish" => self.subscribe(socket, &message, Role::Publish),
            "join" => self.subscribe(socket, &message, Role::Watch),
            "unpublish" | "leave" | "keyframe" => {
                self.handle_stream_message(socket, &message, kind)
            }
            "ping" => {
                let mut pong = json!({"t":"pong","serverTimeMs":now_ms()});
                if let Some(value) = message.get("ts") {
                    pong["ts"] = value.clone();
                }
                self.send_json(socket, pong);
            }
            "bye" => self.sessions[&socket].out.close(1000, "bye", false),
            _ => {
                let kind: String = kind.chars().take(32).collect();
                self.error(
                    socket,
                    "unknown_type",
                    &format!("unknown control type {kind}"),
                    None,
                    false,
                );
            }
        }
    }

    fn no_hello(&self, socket: u64) {
        self.fatal(
            socket,
            "no_hello",
            "hello must be the first message",
            4400,
            "no_hello",
        );
    }

    fn subscribe(&mut self, socket: u64, message: &Value, role: Role) {
        let Some(key) = message["key"].as_str().filter(|key| auth::stream_key(key)) else {
            self.error(
                socket,
                "bad_message",
                "stream key is not valid",
                None,
                false,
            );
            return;
        };
        if self.sessions[&socket].streams.len() >= MAX_STREAMS_PER_SOCKET {
            self.error(
                socket,
                "too_many_streams",
                "stream cap for this socket reached",
                None,
                false,
            );
            return;
        }
        if self.streams.len() >= MAX_STREAMS && !self.streams.contains_key(key) {
            self.error(
                socket,
                "overloaded",
                "relay stream cap reached",
                None,
                false,
            );
            return;
        }
        let description = if role == Role::Publish {
            let Some(description) = Description::from_message(message) else {
                self.error(
                    socket,
                    "bad_message",
                    "publish mode or wire is not valid",
                    None,
                    false,
                );
                return;
            };
            Some(description)
        } else {
            None
        };
        let token_role = if role == Role::Publish {
            "publish"
        } else {
            "watch"
        };
        let Some(claims) = self.check_token(socket, &message["token"], token_role, key) else {
            return;
        };
        let mut stream = self.streams.remove(key).unwrap_or_default();
        if role == Role::Publish
            && let Some(previous) = stream.publisher
        {
            if previous.socket == socket {
                stream.publisher = None;
                self.release(previous, false);
            } else if claims.generation > stream.generation {
                stream.publisher = None;
                self.release(previous, false);
                self.close(previous.socket, 4409, "superseded");
            } else {
                self.error(
                    socket,
                    "stream_busy",
                    "another publisher holds this stream",
                    None,
                    false,
                );
                self.streams.insert(key.to_owned(), stream);
                return;
            }
        }

        let session = self.sessions.get_mut(&socket).unwrap();
        let sid = session.next_sid;
        session.next_sid += 1;
        session.streams.insert(sid, (role, key.to_owned()));
        let endpoint = Endpoint { socket, sid };
        let now = now_ms();
        if let Some(description) = description {
            self.send(endpoint, json!({"t":"ready","sid":sid,"key":key,"gen":claims.generation,"viewers":stream.viewers()}));
            stream.attach(self, key, endpoint, claims.generation, description, now);
        } else {
            stream.join(self, key, endpoint, now);
        }
        self.streams.insert(key.to_owned(), stream);
    }

    fn handle_stream_message(&mut self, socket: u64, message: &Value, kind: &str) {
        let sid = bounded_number(&message["sid"], 0, u32::MAX, 0);
        let endpoint = Endpoint { socket, sid };
        let role = if kind == "unpublish" {
            Role::Publish
        } else {
            Role::Watch
        };
        let entry = self.sessions[&socket]
            .streams
            .get(&sid)
            .filter(|(actual, _)| *actual == role)
            .map(|(_, key)| key.clone());
        let Some(key) = entry else {
            let message = if role == Role::Publish {
                "no such published stream"
            } else {
                "no such watched stream"
            };
            self.error(socket, "stream_unknown", message, Some(sid), false);
            return;
        };
        if kind == "keyframe" {
            if let Some(mut stream) = self.streams.remove(&key) {
                stream.keyframe(self, "viewer_request", now_ms());
                self.streams.insert(key, stream);
            }
        } else {
            self.detach(endpoint, role, key, "unpublished");
        }
    }

    fn detach(&mut self, endpoint: Endpoint, role: Role, key: String, reason: &str) {
        self.release(endpoint, false);
        if let Some(mut stream) = self.streams.remove(&key) {
            let now = now_ms();
            match role {
                Role::Publish => stream.detach_publisher(self, &key, endpoint, reason, now),
                Role::Watch if stream.leave(self, &key, endpoint, now) => return,
                Role::Watch => {}
            }
            self.streams.insert(key, stream);
        }
    }

    pub fn release(&mut self, endpoint: Endpoint, slow: bool) {
        if let Some(session) = self.sessions.get_mut(&endpoint.socket) {
            session.streams.remove(&endpoint.sid);
            session.out.clear_media(endpoint.sid);
            if slow && session.streams.is_empty() {
                session.out.close(4429, "too_slow", true);
            }
        }
    }

    pub fn binary(&mut self, socket: u64, bytes: Bytes) {
        if !self.accept_message(socket) {
            return;
        }
        if bytes.len() > MAX_BINARY {
            self.oversize(socket, true);
            return;
        }
        if self.sessions[&socket].sub.is_none() {
            self.no_hello(socket);
            return;
        }
        let now = now_ms();
        let (sid, frame) = match Frame::decode(bytes, now) {
            Ok(frame) => frame,
            Err(reason) => {
                self.fatal(
                    socket,
                    "bad_message",
                    &format!("media frame rejected ({reason})"),
                    4400,
                    &format!("bad_frame_{reason}"),
                );
                return;
            }
        };
        if let Some((Role::Publish, key)) = self.sessions[&socket].streams.get(&sid) {
            let key = key.clone();
            if let Some(mut stream) = self.streams.remove(&key) {
                stream.ingest(self, &key, Endpoint { socket, sid }, frame, now);
                self.streams.insert(key, stream);
            }
        }
    }

    pub fn disconnected(&mut self, socket: u64) {
        if let Some(session) = self.sessions.remove(&socket) {
            for (sid, (role, key)) in session.streams {
                self.detach(Endpoint { socket, sid }, role, key, "publisher_gone");
            }
        }
    }

    pub fn tick(&mut self) {
        let now = now_ms();
        let ping = now.saturating_sub(self.last_ping) >= 15_000;
        if ping {
            self.last_ping = now;
        }
        for (&socket, session) in &self.sessions {
            if session.sub.is_none() && now.saturating_sub(session.opened) >= 5_000 {
                self.close(socket, 4408, "hello_timeout");
            } else if now.saturating_sub(session.last_recv) > 30_000 {
                self.close(socket, 4408, "idle_timeout");
            } else if ping {
                session
                    .out
                    .push(Outgoing::Message(Message::Ping(Bytes::new())));
            }
        }
        if now.saturating_sub(self.last_cleanup) >= 10_000 {
            self.last_cleanup = now;
            self.seen.retain(|_, exp| u64::from(*exp) + 5 > now / 1000);
            self.auth_failures.retain(|_, entry| {
                entry.banned_until > now || now.saturating_sub(entry.since) <= 60_000
            });
        }
        let mut streams = std::mem::take(&mut self.streams);
        let expired: Vec<_> = streams
            .iter_mut()
            .filter_map(|(key, stream)| (!stream.tick(self, now)).then(|| key.clone()))
            .collect();
        self.streams = streams;
        for key in expired {
            self.streams
                .remove(&key)
                .unwrap()
                .end(self, &key, "expired");
        }
    }

    pub fn revoke(&mut self, key: &str) -> bool {
        if let Some(stream) = self.streams.remove(key) {
            stream.end(self, key, "revoked");
            return true;
        }
        false
    }

    pub fn force_gen(&mut self, key: &str, generation: u32) -> bool {
        let Some(mut stream) = self.streams.remove(key) else {
            return false;
        };
        let apply = generation > stream.generation;
        if apply {
            stream.reset(self, key, generation);
        }
        self.streams.insert(key.to_owned(), stream);
        apply
    }

    pub fn health(&self) -> Value {
        json!({"ok":true,"streams":self.streams.len(),"sockets":self.sessions.len(),
            "uptimeMs":now_ms().saturating_sub(self.started)})
    }

    pub fn stats(&self) -> Value {
        let now = now_ms();
        let mut stats = self.health();
        stats["upgrades"] = json!(self.upgrades);
        stats["rejected"] = json!(self.rejected);
        stats["jti"] = json!(self.seen.len());
        stats["banned"] = json!(
            self.auth_failures
                .values()
                .filter(|entry| entry.banned_until > now)
                .count()
        );
        stats["streamList"] = json!(
            self.streams
                .iter()
                .map(|(key, stream)| stream.stats(key))
                .collect::<Vec<_>>()
        );
        stats
    }

    pub fn stop(&mut self) {
        self.stopping = true;
        for &socket in self.sessions.keys() {
            self.close(socket, 1001, "shutdown");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, size: usize, now: u64) -> Frame {
        let mut bytes = vec![0; 24 + size];
        bytes[..3].copy_from_slice(&[0xa7, 1, kind]);
        Frame::decode(bytes.into(), now).unwrap().1
    }

    #[test]
    fn slow_viewer_drops_deltas_recovers_at_a_keyframe_and_eventually_detaches() {
        const KEY: &str = "mdt:cam:TEST";
        const SID: u32 = 1;
        let now = now_ms();
        let mut relay = Relay::new(vec![0; 32]);
        let (publisher, _) = relay.register("publisher".into(), 2).unwrap();
        let (viewer, out) = relay.register("viewer".into(), 2).unwrap();
        let publisher = Endpoint {
            socket: publisher,
            sid: SID,
        };
        let viewer = Endpoint {
            socket: viewer,
            sid: SID,
        };
        relay
            .sessions
            .get_mut(&viewer.socket)
            .unwrap()
            .streams
            .insert(SID, (Role::Watch, KEY.into()));

        let mut stream = Stream::default();
        let desc = Description::from_message(&json!({"wire":"chunks"})).unwrap();
        stream.attach(&relay, KEY, publisher, 0, desc, now);
        stream.join(&relay, KEY, viewer, now);
        stream.ingest(&mut relay, KEY, publisher, frame(1, 32, now), now);
        stream.ingest(&mut relay, KEY, publisher, frame(3, 32, now), now);

        let pending_for_viewer = || {
            out.queue
                .lock()
                .unwrap()
                .pending
                .iter()
                .filter_map(|item| match item {
                    Outgoing::Media {
                        sid: SID,
                        frame,
                        flags,
                    } => Some((frame.kind, *flags)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(pending_for_viewer(), [(1, 0), (3, 0)]);

        let other_stream = frame(2, SOFT_LIMIT, now);
        out.media(2, other_stream.clone(), 0);
        out.media(2, other_stream.clone(), 0);
        stream.ingest(&mut relay, KEY, publisher, frame(3, 32, now), now);
        assert_eq!(pending_for_viewer(), [(1, 0), (3, 0)]);

        stream.ingest(&mut relay, KEY, publisher, frame(2, 32, now), now);
        assert_eq!(pending_for_viewer(), [(2, 2)]);
        for _ in 0..3 {
            out.media(2, other_stream.clone(), 0);
        }
        stream.ingest(&mut relay, KEY, publisher, frame(2, 32, now), now);
        assert_eq!(stream.viewers(), 1);
        stream.ingest(&mut relay, KEY, publisher, frame(2, 32, now), now + 5_001);
        assert_eq!(stream.viewers(), 0);
        assert!(out.closing());
        assert!(pending_for_viewer().is_empty());
    }
}
