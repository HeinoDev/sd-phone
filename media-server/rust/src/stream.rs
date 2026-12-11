use std::collections::{BTreeMap, VecDeque};

use axum::body::Bytes;
use serde::Serialize;
use serde_json::{Value, json};

use crate::relay::{Endpoint, Relay, bounded_number, limited_text};

pub const HEADER_BYTES: usize = 24;
pub const SOFT_LIMIT: usize = 1_048_576;
pub const HARD_LIMIT: usize = 4_194_304;
const INIT: u8 = 1;
const KEY: u8 = 2;
const DELTA: u8 = 3;
const JPEG: u8 = 4;
const REPLAY: u8 = 1;
const DISCONTINUITY: u8 = 2;
const LAST: u8 = 4;

#[derive(Clone)]
pub struct Frame {
    pub kind: u8,
    flags: u8,
    pub generation: u32,
    seq: u32,
    timestamp: [u8; 8],
    pub payload: Bytes,
    at: u64,
}

impl Frame {
    pub fn decode(bytes: Bytes, now: u64) -> Result<(u32, Self), &'static str> {
        if bytes.len() < HEADER_BYTES {
            return Err("short");
        }
        if bytes[0] != 0xa7 {
            return Err("magic");
        }
        if bytes[1] != 1 {
            return Err("version");
        }
        if !matches!(bytes[2], INIT | KEY | DELTA | JPEG) {
            return Err("kind");
        }
        let number = |start| u32::from_be_bytes(bytes[start..start + 4].try_into().unwrap());
        Ok((
            number(4),
            Self {
                kind: bytes[2],
                flags: bytes[3] & LAST,
                generation: number(8),
                seq: number(12),
                timestamp: bytes[16..24].try_into().unwrap(),
                payload: bytes.slice(HEADER_BYTES..),
                at: now,
            },
        ))
    }

    pub fn wire_bytes(&self, sid: u32, flags: u8) -> Bytes {
        let mut bytes = Vec::with_capacity(self.len());
        bytes.extend_from_slice(&[0xa7, 1, self.kind, flags]);
        bytes.extend_from_slice(&sid.to_be_bytes());
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        bytes.extend_from_slice(&self.seq.to_be_bytes());
        bytes.extend_from_slice(&self.timestamp);
        bytes.extend_from_slice(&self.payload);
        bytes.into()
    }

    pub fn len(&self) -> usize {
        HEADER_BYTES + self.payload.len()
    }
}

#[derive(Serialize)]
pub struct Description {
    mode: &'static str,
    wire: &'static str,
    codec: String,
    mime: String,
    width: u32,
    height: u32,
    fps: u32,
    #[serde(skip)]
    bitrate: u32,
}

impl Default for Description {
    fn default() -> Self {
        Self {
            mode: "video",
            wire: "",
            codec: String::new(),
            mime: String::new(),
            width: 0,
            height: 0,
            fps: 0,
            bitrate: 0,
        }
    }
}

impl Description {
    pub fn from_message(message: &Value) -> Option<Self> {
        let mode = match limited_text(&message["mode"], 16).unwrap_or("video") {
            "video" => "video",
            "image" => "image",
            _ => return None,
        };
        let wire = match limited_text(&message["wire"], 16) {
            Some("chunks") => "chunks",
            Some("mse") => "mse",
            _ => return None,
        };
        Some(Self {
            mode,
            wire,
            codec: limited_text(&message["codec"], 64)
                .unwrap_or_default()
                .into(),
            mime: limited_text(&message["mime"], 128)
                .unwrap_or_default()
                .into(),
            width: bounded_number(&message["width"], 0, 8192, 0),
            height: bounded_number(&message["height"], 0, 8192, 0),
            fps: bounded_number(&message["fps"], 0, 240, 0),
            bitrate: bounded_number(&message["bitrate"], 1, 12_000_000, 1_000_000),
        })
    }
}

#[derive(Default)]
struct Viewer {
    init_gen: Option<u32>,
    discontinuity: bool,
    starving_since: Option<u64>,
    dropped_frames: u64,
    dropped_bytes: usize,
    drop_since: Option<u64>,
    last_drop_report: u64,
}

struct Feed<'a> {
    generation: u32,
    image: bool,
    init: Option<&'a Frame>,
    now: u64,
}

impl Viewer {
    fn push(
        &mut self,
        feed: &Feed<'_>,
        relay: &Relay,
        endpoint: Endpoint,
        frame: &Frame,
        replay: bool,
    ) -> bool {
        let Some(socket) = relay.outbox(endpoint) else {
            return false;
        };
        let now = feed.now;
        if feed.image && frame.kind == JPEG {
            socket.clear_media(endpoint.sid);
        }
        let load = socket.load();
        let mut flags = frame.flags | if replay { REPLAY } else { 0 };
        if load > SOFT_LIMIT {
            if frame.kind == DELTA || load > HARD_LIMIT {
                if frame.kind == DELTA {
                    self.starving_since = None;
                    self.discontinuity = true;
                }
                self.dropped_frames += 1;
                self.dropped_bytes += frame.payload.len();
                let since = *self.drop_since.get_or_insert(now);
                if now.saturating_sub(self.last_drop_report) >= 2_000 {
                    relay.send(
                        endpoint,
                        json!({"t":"drop","sid":endpoint.sid,"frames":self.dropped_frames,
                        "bytes":self.dropped_bytes,"sinceMs":now.saturating_sub(since)}),
                    );
                    self.last_drop_report = now;
                    self.dropped_frames = 0;
                    self.dropped_bytes = 0;
                    self.drop_since = None;
                }
                return frame.kind == DELTA
                    || now.saturating_sub(*self.starving_since.get_or_insert(now)) <= 5_000;
            }
            socket.clear_media(endpoint.sid);
            self.discontinuity = false;
            flags |= DISCONTINUITY;
        }

        self.starving_since = None;
        if frame.kind == INIT {
            self.init_gen = Some(feed.generation);
        } else if self.init_gen != Some(feed.generation)
            && let Some(init) = feed.init
        {
            socket.media(endpoint.sid, init.clone(), REPLAY);
            self.init_gen = Some(feed.generation);
        }
        if self.discontinuity && frame.kind != DELTA {
            flags |= DISCONTINUITY;
            self.discontinuity = false;
        }
        socket.media(endpoint.sid, frame.clone(), flags);
        true
    }
}

struct Gop {
    at: u64,
    frames: Vec<Frame>,
    bytes: usize,
}

#[derive(Default)]
pub struct Stream {
    pub generation: u32,
    pub publisher: Option<Endpoint>,
    pub desc: Description,
    established: bool,
    viewers: BTreeMap<Endpoint, Viewer>,
    init: Option<Frame>,
    gops: VecDeque<Gop>,
    jpeg: Option<Frame>,
    prime_frames: usize,
    prime_bytes: usize,
    stale: bool,
    frames_in: u64,
    bytes_in: u64,
    keyframe_at: u64,
    viewers_due: Option<u64>,
    linger_until: Option<u64>,
    ingest_at: u64,
    ingest_bytes: usize,
    over_windows: u32,
    ingest_report_at: u64,
}

impl Stream {
    pub fn viewers(&self) -> usize {
        self.viewers.len()
    }

    fn with_description(&self, message: Value) -> Value {
        let mut message = message.as_object().unwrap().clone();
        if let Value::Object(description) = serde_json::to_value(&self.desc).unwrap() {
            message.extend(description);
        }
        Value::Object(message)
    }

    fn state(&self, relay: &Relay, key: &str, endpoint: Endpoint, state: &str, reason: &str) {
        relay.send(endpoint, self.with_description(json!({
            "t":"stream","key":key,"sid":endpoint.sid,"gen":self.generation,"state":state,"reason":reason
        })));
    }

    fn broadcast(&self, relay: &Relay, key: &str, state: &str, reason: &str) {
        for &endpoint in self.viewers.keys() {
            self.state(relay, key, endpoint, state, reason);
        }
    }

    fn schedule_viewers(&mut self, now: u64) {
        self.viewers_due.get_or_insert(now + 500);
    }

    pub fn keyframe(&mut self, relay: &Relay, reason: &str, now: u64) {
        if let Some(publisher) = self.publisher
            && now.saturating_sub(self.keyframe_at) >= 1_000
        {
            self.keyframe_at = now;
            relay.send(
                publisher,
                json!({"t":"keyframe","sid":publisher.sid,"reason":reason}),
            );
        }
    }

    pub fn attach(
        &mut self,
        relay: &Relay,
        key: &str,
        publisher: Endpoint,
        generation: u32,
        desc: Description,
        now: u64,
    ) {
        let resumed =
            self.publisher.is_none() && self.generation == generation && self.init.is_some();
        self.publisher = Some(publisher);
        self.linger_until = None;
        self.desc = desc;
        self.ingest_at = now;
        self.ingest_bytes = 0;
        self.over_windows = 0;
        if !self.established {
            self.established = true;
            self.generation = generation;
        }
        if generation != self.generation {
            self.reset(relay, key, generation);
        } else {
            self.broadcast(relay, key, "live", "publisher_attached");
            if self.viewers() > 0 {
                self.keyframe_at = 0;
                self.keyframe(
                    relay,
                    if resumed {
                        "stale_prime"
                    } else {
                        "viewer_join"
                    },
                    now,
                );
            }
        }
        if self.viewers() == 0 {
            self.state(relay, key, publisher, "idle", "no_viewers");
        }
        self.schedule_viewers(now);
    }

    pub fn reset(&mut self, relay: &Relay, key: &str, generation: u32) {
        self.generation = generation;
        self.init = None;
        self.jpeg = None;
        self.clear_prime();
        self.stale = false;
        self.keyframe_at = 0;
        for (&endpoint, viewer) in &mut self.viewers {
            if let Some(socket) = relay.outbox(endpoint) {
                socket.clear_media(endpoint.sid);
            }
            viewer.init_gen = None;
            viewer.discontinuity = false;
        }
        self.broadcast(relay, key, "reset", "gen_change");
    }

    pub fn detach_publisher(
        &mut self,
        relay: &Relay,
        key: &str,
        endpoint: Endpoint,
        reason: &str,
        now: u64,
    ) {
        if self.publisher == Some(endpoint) {
            self.publisher = None;
            self.broadcast(relay, key, "idle", reason);
            self.linger_until = Some(now + 10_000);
        }
    }

    pub fn join(&mut self, relay: &Relay, key: &str, endpoint: Endpoint, now: u64) {
        let mut viewer = Viewer::default();
        relay.send(
            endpoint,
            self.with_description(json!({"t":"joined","sid":endpoint.sid,"key":key,
            "gen":self.generation,"live":self.publisher.is_some(),"viewers":self.viewers() + 1})),
        );
        let image = self.desc.mode == "image";
        let feed = Feed {
            generation: self.generation,
            image,
            init: self.init.as_ref(),
            now,
        };
        let prime = if image {
            self.jpeg.as_ref()
        } else {
            self.init.as_ref()
        };
        if let Some(frame) = prime {
            viewer.push(&feed, relay, endpoint, frame, true);
        }
        if !image && self.init.is_some() && !self.stale {
            for frame in self.gops.iter().flat_map(|gop| &gop.frames) {
                viewer.push(&feed, relay, endpoint, frame, true);
            }
        }

        let (state, reason) = if self.publisher.is_none() {
            ("idle", "publisher_gone")
        } else if prime.is_none() || self.stale {
            self.keyframe(relay, "viewer_join", now);
            ("priming", "stale_prime")
        } else {
            ("live", "publisher_attached")
        };
        self.state(relay, key, endpoint, state, reason);
        self.viewers.insert(endpoint, viewer);
        self.schedule_viewers(now);
        self.keyframe(relay, "viewer_join", now);
    }

    pub fn leave(&mut self, relay: &Relay, key: &str, endpoint: Endpoint, now: u64) -> bool {
        self.viewers.remove(&endpoint);
        if let Some(socket) = relay.outbox(endpoint) {
            socket.clear_media(endpoint.sid);
        }
        self.schedule_viewers(now);
        if self.viewers.is_empty()
            && let Some(publisher) = self.publisher
        {
            self.state(relay, key, publisher, "idle", "no_viewers");
        }
        self.publisher.is_none() && self.viewers.is_empty() && self.linger_until.is_none()
    }

    pub fn tick(&mut self, relay: &Relay, now: u64) -> bool {
        if self.linger_until.is_some_and(|until| now >= until) {
            return false;
        }
        if self.viewers_due.is_some_and(|due| now >= due) {
            self.viewers_due = None;
            for endpoint in self
                .publisher
                .into_iter()
                .chain(self.viewers.keys().copied())
            {
                relay.send(
                    endpoint,
                    json!({"t":"viewers","sid":endpoint.sid,"viewers":self.viewers()}),
                );
            }
        }
        true
    }

    pub fn end(self, relay: &mut Relay, key: &str, reason: &str) {
        for endpoint in self
            .publisher
            .into_iter()
            .chain(self.viewers.keys().copied())
        {
            self.state(relay, key, endpoint, "ended", reason);
            relay.release(endpoint, false);
        }
    }

    pub fn ingest(
        &mut self,
        relay: &mut Relay,
        key: &str,
        publisher: Endpoint,
        frame: Frame,
        now: u64,
    ) {
        if self.publisher != Some(publisher) || self.generation != frame.generation {
            return;
        }
        let limit = (3 * (self.desc.bitrate / 8) as usize).min(4_194_304);
        if now.saturating_sub(self.ingest_at) >= 1_000 {
            self.ingest_bytes = self.ingest_bytes.saturating_sub(limit);
            self.over_windows = if self.ingest_bytes > 0 {
                self.over_windows + 1
            } else {
                0
            };
            self.ingest_at = now;
        }
        if self.ingest_bytes >= limit {
            if now.saturating_sub(self.ingest_report_at) >= 2_000 {
                self.ingest_report_at = now;
                relay.error(
                    publisher.socket,
                    "ingest_over_budget",
                    "ingest over budget",
                    Some(publisher.sid),
                    false,
                );
            }
            if self.over_windows >= 3 {
                relay.close(publisher.socket, 4429, "ingest_over_budget");
            }
            return;
        }
        self.ingest_bytes += frame.payload.len();
        self.frames_in += 1;
        self.bytes_in += frame.payload.len() as u64;
        self.cache(&frame, now);

        let feed = Feed {
            generation: self.generation,
            image: self.desc.mode == "image",
            init: self.init.as_ref(),
            now,
        };
        let mut detached = Vec::new();
        self.viewers.retain(|&endpoint, viewer| {
            if viewer.push(&feed, relay, endpoint, &frame, false) {
                true
            } else {
                detached.push(endpoint);
                false
            }
        });
        if !detached.is_empty() {
            for endpoint in detached {
                relay.error(
                    endpoint.socket,
                    "too_slow",
                    "viewer too slow",
                    Some(endpoint.sid),
                    false,
                );
                self.state(relay, key, endpoint, "ended", "too_slow");
                relay.release(endpoint, true);
            }
            self.schedule_viewers(now);
            if self.viewers.is_empty() {
                self.state(relay, key, publisher, "idle", "no_viewers");
            }
        }
    }

    fn clear_prime(&mut self) {
        self.gops.clear();
        self.prime_frames = 0;
        self.prime_bytes = 0;
    }

    fn cache(&mut self, frame: &Frame, now: u64) {
        if self.desc.mode == "image" {
            if frame.kind == JPEG {
                self.jpeg = Some(frame.clone());
            } else if frame.kind == INIT {
                self.init = Some(frame.clone());
            }
            return;
        }
        if frame.kind == INIT {
            self.init = Some(frame.clone());
            self.clear_prime();
            self.stale = false;
            return;
        }
        if frame.kind == KEY {
            self.gops.push_back(Gop {
                at: frame.at,
                frames: Vec::new(),
                bytes: 0,
            });
            self.stale = false;
        }
        let Some(gop) = self.gops.back_mut() else {
            return;
        };
        gop.frames.push(frame.clone());
        gop.bytes += frame.payload.len();
        self.prime_frames += 1;
        self.prime_bytes += frame.payload.len();
        while let Some(oldest) = self.gops.front() {
            let over = self.prime_frames > 300
                || self.prime_bytes > 8_388_608
                || now.saturating_sub(oldest.at) > 30_000;
            if self.gops.len() <= 2 && !over {
                break;
            }
            if self.gops.len() == 1 {
                self.clear_prime();
                self.stale = true;
                break;
            }
            let oldest = self.gops.pop_front().unwrap();
            self.prime_frames -= oldest.frames.len();
            self.prime_bytes -= oldest.bytes;
        }
    }

    pub fn stats(&self, key: &str) -> Value {
        json!({"key":key,"gen":self.generation,"live":self.publisher.is_some(),"viewers":self.viewers(),
            "mode":self.desc.mode,"wire":self.desc.wire,"framesIn":self.frames_in,"bytesIn":self.bytes_in,
            "primeFrames":self.prime_frames,"primeBytes":self.prime_bytes,"primeStale":self.stale,
            "hasInit":self.init.is_some()})
    }
}
