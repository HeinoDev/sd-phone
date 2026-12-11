use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn signature_matches(key: &[u8], parts: &[&[u8]], signature: &[u8]) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.verify_slice(signature).is_ok()
}

pub fn identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub fn stream_key(value: &str) -> bool {
    let mut parts = value.splitn(3, ':');
    matches!(parts.next(), Some("mdt" | "photogram" | "vibez"))
        && matches!(parts.next(), Some("cam" | "live"))
        && parts.next().is_some_and(identifier)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    v: u32,
    iss: String,
    pub sub: String,
    src: u16,
    name: String,
    key: String,
    role: String,
    #[serde(rename = "gen")]
    pub generation: u32,
    iat: u32,
    exp: u32,
    jti: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Malformed,
    Signature,
    Replay,
    Scope,
    Expired,
    Overloaded,
}

impl Failure {
    pub fn response(self) -> (&'static str, &'static str, u16) {
        match self {
            Self::Malformed => ("token_malformed", "token malformed", 4400),
            Self::Signature => ("token_bad_signature", "token signature mismatch", 4401),
            Self::Replay => ("token_replayed", "token already used", 4401),
            Self::Scope => ("token_scope", "token scope mismatch", 4403),
            Self::Expired => ("token_expired", "token expired", 4401),
            Self::Overloaded => ("overloaded", "relay overloaded", 4500),
        }
    }
}

pub fn verify(
    secret: &[u8],
    token: Option<&str>,
    role: &str,
    key: &str,
    subject: Option<&str>,
    seen: &mut HashMap<String, u32>,
) -> Result<Claims, Failure> {
    let token = token
        .filter(|token| !token.is_empty() && token.len() <= 1024)
        .ok_or(Failure::Malformed)?;
    let (signed, signature) = token.rsplit_once('.').ok_or(Failure::Malformed)?;
    let payload = signed.strip_prefix("sdmr1.").ok_or(Failure::Malformed)?;
    let base64 = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    };
    if !base64(payload) || !base64(signature) {
        return Err(Failure::Malformed);
    }
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| Failure::Signature)?;
    if !signature_matches(secret, &[signed.as_bytes()], &signature) {
        return Err(Failure::Signature);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| Failure::Malformed)?;
    let claims: Claims = serde_json::from_slice(&decoded).map_err(|_| Failure::Malformed)?;
    if claims.v != 1
        || claims.iss != "sd-phone"
        || !identifier(&claims.sub)
        || claims.src == 0
        || claims.name.encode_utf16().count() > 64
        || claims.key.encode_utf16().count() > 200
        || !matches!(claims.role.as_str(), "session" | "publish" | "watch")
        || claims.generation > i32::MAX as u32
        || claims.jti.len() != 32
        || !lower_hex(&claims.jti)
        || (claims.role == "session" && (!claims.key.is_empty() || claims.generation != 0))
    {
        return Err(Failure::Malformed);
    }

    let now = now_ms() / 1000;
    if u64::from(claims.exp) + 5 <= now {
        return Err(Failure::Expired);
    }
    if u64::from(claims.iat) > now + 5 || claims.exp <= claims.iat || claims.exp - claims.iat > 120
    {
        return Err(Failure::Malformed);
    }
    if seen.contains_key(&claims.jti) {
        return Err(Failure::Replay);
    }
    if seen.len() >= 100_000 {
        return Err(Failure::Overloaded);
    }
    if claims.role != role || claims.key != key || subject.is_some_and(|sub| sub != claims.sub) {
        return Err(Failure::Scope);
    }
    seen.insert(claims.jti.clone(), claims.exp);
    Ok(claims)
}

pub fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
