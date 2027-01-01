//! 新版边缘加密接口协议（`dx150-edge-v1`）与分域路由。
//!
//! 站点在 2026-12-26 停用旧的明文 `POST /api/edge/request`，改为按业务分域：
//! - `/api/public/request`（支持 `X-HG-Public-JSON: 1` 明文直通，失败自动退回加密通道）
//! - `/api/dynamic/request`
//! - `/api/playback/request`
//! - `/api/user/request`
//!
//! 加密通道使用 ECDH P-256 临时密钥握手 + HKDF-SHA256 派生双向密钥 + AES-256-GCM。

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use hkdf::Hkdf;
use once_cell::sync::Lazy;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::PublicKey;
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PROTOCOL: &str = "dx150-edge-v1";
const MAX_SEQUENCE: u32 = 16384;
const SESSION_MARGIN: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdgeScope {
    Public,
    Dynamic,
    Playback,
    User,
}

impl EdgeScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Dynamic => "dynamic",
            Self::Playback => "playback",
            Self::User => "user",
        }
    }

    pub fn endpoint_path(self) -> &'static str {
        match self {
            Self::Public => "/api/public/request",
            Self::Dynamic => "/api/dynamic/request",
            Self::Playback => "/api/playback/request",
            Self::User => "/api/user/request",
        }
    }
}

struct RouteRule {
    scope: EdgeScope,
    method: &'static str,
    segments: Vec<&'static str>,
    dynamic: usize,
}

static ROUTES: Lazy<Vec<RouteRule>> = Lazy::new(|| {
    let specs: &[(EdgeScope, &[&str])] = &[
        (
            EdgeScope::Public,
            &[
                "GET /api/feed/post/today",
                "GET /api/feed/recommend",
                "GET /api/feed/today",
                "GET /api/home/latest",
                "GET /api/home/recommends",
                "GET /api/posts",
                "GET /api/posts/:id/adjacent",
                "GET /api/posts/:id/related",
                "GET /api/posts/category/:route",
                "GET /api/posts/tag/:tag",
                "GET /api/posts/user/:id",
                "GET /api/ranks/:type",
                "GET /api/search/hot",
                "GET /api/search/suggest",
                "GET /api/search/tags/hot",
                "GET /api/site/categories/post",
                "GET /api/site/categories/video",
                "GET /api/site/config",
                "GET /api/site/links",
                "GET /api/site/menus",
                "GET /api/site/meta",
                "GET /api/site/pages",
                "GET /api/site/pages/:slug",
                "GET /api/site/sorts/video",
                "GET /api/site/transit",
                "GET /api/site/watermark",
                "GET /api/tags",
                "GET /api/topics",
                "GET /api/topics/:slug",
                "GET /api/users/:id/stats",
                "GET /api/videos",
                "GET /api/videos/:id/related",
                "GET /api/videos/category/:route",
                "GET /api/videos/long",
                "GET /api/videos/report-reasons",
                "GET /api/videos/sort/:route",
                "GET /api/videos/tag/:tag",
                "GET /api/videos/user/:id",
            ],
        ),
        (
            EdgeScope::Playback,
            &[
                "POST /api/media/playback/previews",
                "POST /api/media/prerolls/:id/playback",
                "POST /api/posts/:id/playback",
                "POST /api/videos/:id/episodes/:ep/playback",
                "GET /api/videos/:id/play",
                "POST /api/videos/:id/playback",
            ],
        ),
        (
            EdgeScope::Dynamic,
            &[
                "POST /api/edge/image",
                "GET /api/home",
                "POST /api/media/covers",
                "GET /api/posts/:id",
                "GET /api/posts/:id/comments",
                "POST /api/posts/:id/share",
                "GET /api/search",
                "GET /api/site/address-poster",
                "POST /api/site/click",
                "GET /api/site/entries",
                "GET /api/site/go-home",
                "POST /api/site/home-slots",
                "POST /api/stats/click",
                "POST /api/stats/origin",
                "GET /api/users/:id",
                "GET /api/videos/:id",
                "GET /api/videos/:id/comments",
                "GET /api/videos/:id/comments/:cid/replies",
                "GET /api/videos/:id/next",
                "POST /api/videos/:id/play",
                "POST /api/videos/:id/episode-stats",
                "POST /api/videos/:id/visit",
                "POST /api/videos/recommend",
                "POST /api/videos/recommend/ref/:ref",
                "GET /api/whoami",
            ],
        ),
        (
            EdgeScope::User,
            &[
                "POST /api/account/loginByPassword",
                "POST /api/account/logout",
                "GET /api/account/me",
                "POST /api/account/password",
                "PATCH /api/account/profile",
                "POST /api/account/registerByPassword",
                "POST /api/ai-wish",
                "DELETE /api/posts/:id/collect",
                "POST /api/posts/:id/collect",
                "POST /api/posts/:id/comments",
                "POST /api/posts/:id/comments/:cid/guest-like",
                "DELETE /api/posts/:id/comments/:cid/like",
                "POST /api/posts/:id/comments/:cid/like",
                "GET /api/posts/:id/comments/liked",
                "POST /api/posts/:id/guest-comments",
                "POST /api/posts/:id/guest-like",
                "GET /api/posts/:id/guest-liked",
                "DELETE /api/posts/:id/like",
                "POST /api/posts/:id/like",
                "POST /api/posts/:id/visit",
                "DELETE /api/users/:id/follow",
                "POST /api/users/:id/follow",
                "GET /api/users/me/collects",
                "POST /api/users/me/collects/delete",
                "GET /api/users/me/comments",
                "GET /api/users/me/follows",
                "GET /api/users/me/history",
                "POST /api/users/me/history",
                "POST /api/users/me/history/delete",
                "POST /api/users/me/history/sync",
                "GET /api/users/me/likes",
                "POST /api/users/me/likes/delete",
                "POST /api/users/me/likes/sync",
                "GET /api/users/me/messages",
                "DELETE /api/users/me/messages/:id",
                "POST /api/users/me/messages/:id/read",
                "POST /api/users/me/messages/batch-delete",
                "POST /api/users/me/messages/read-all",
                "GET /api/users/me/messages/unread-count",
                "GET /api/users/me/notify-preferences",
                "PATCH /api/users/me/notify-preferences",
                "DELETE /api/videos/:id/collect",
                "POST /api/videos/:id/collect",
                "POST /api/videos/:id/comments",
                "POST /api/videos/:id/comments/:cid/guest-like",
                "DELETE /api/videos/:id/comments/:cid/like",
                "POST /api/videos/:id/comments/:cid/like",
                "GET /api/videos/:id/comments/liked",
                "GET /api/videos/:id/comments/state",
                "POST /api/videos/:id/feedback",
                "POST /api/videos/:id/guest-comments",
                "POST /api/videos/:id/guest-like",
                "GET /api/videos/:id/guest-liked",
                "GET /api/videos/:id/interaction-state",
                "DELETE /api/videos/:id/like",
                "POST /api/videos/:id/like",
                "GET /api/videos/:id/rating",
                "POST /api/videos/:id/rating",
                "POST /api/videos/:id/report",
                "GET /api/videos/following",
            ],
        ),
    ];

    let mut rules = Vec::new();
    for (scope, entries) in specs {
        for entry in *entries {
            if let Some((method, pattern)) = entry.split_once(' ') {
                let segments: Vec<&'static str> = pattern.split('/').collect();
                let dynamic = segments.iter().filter(|s| s.starts_with(':')).count();
                rules.push(RouteRule {
                    scope: *scope,
                    method,
                    segments,
                    dynamic,
                });
            }
        }
    }
    rules.sort_by_key(|r| r.dynamic);
    rules
});

/// 按上游 `edge-cache-runtime.js` 规则决定请求归属的分域通道。
pub fn resolve_scope(method: &str, path_and_query: &str) -> Option<EdgeScope> {
    let m = method.to_ascii_uppercase();
    let lookup_method = if m == "HEAD" { "GET" } else { m.as_str() };
    let (pathname, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let segments: Vec<&str> = pathname.split('/').collect();
    for rule in ROUTES.iter() {
        if rule.method != lookup_method || rule.segments.len() != segments.len() {
            continue;
        }
        let matched = rule.segments.iter().zip(segments.iter()).all(|(pat, actual)| {
            if matches!(*pat, ":id" | ":cid" | ":ep") {
                !actual.is_empty() && actual.bytes().all(|b| b.is_ascii_digit())
            } else if pat.starts_with(':') {
                !actual.is_empty()
            } else {
                *pat == *actual
            }
        });
        if !matched {
            continue;
        }
        if rule.scope == EdgeScope::Public {
            if let Some(q) = query {
                let is_random = url::form_urlencoded::parse(q.as_bytes()).any(|(k, v)| {
                    if k != "sort" {
                        return false;
                    }
                    let trimmed = v.trim();
                    trimmed.eq_ignore_ascii_case("random") || trimmed.eq_ignore_ascii_case("rand")
                });
                if is_random {
                    return Some(EdgeScope::Dynamic);
                }
            }
        }
        return Some(rule.scope);
    }
    None
}

/// 公开 JSON 快速通道要求查询参数按参数名稳定排序（保留同名参数原有顺序）。
pub fn sort_public_path(path_and_query: &str) -> String {
    let Some((pathname, query)) = path_and_query.split_once('?') else {
        return path_and_query.to_string();
    };
    if query.is_empty() {
        return pathname.to_string();
    }
    let mut pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(&k, &v);
    }
    let sorted = ser.finish();
    if sorted.is_empty() {
        pathname.to_string()
    } else {
        format!("{pathname}?{sorted}")
    }
}

struct CryptoSession {
    info: String,
    kid: String,
    sid: String,
    clock_offset: i64,
    expires_at: Instant,
    sequence: AtomicU32,
    req_key: [u8; 32],
    res_key: [u8; 32],
}

impl CryptoSession {
    fn is_usable(&self, now: Instant) -> bool {
        self.expires_at > now + SESSION_MARGIN
            && self.sequence.load(Ordering::Relaxed) < MAX_SEQUENCE
    }

    fn next_sequence(&self) -> Option<u32> {
        let mut cur = self.sequence.load(Ordering::Relaxed);
        while cur < MAX_SEQUENCE {
            match self.sequence.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(cur + 1),
                Err(actual) => cur = actual,
            }
        }
        None
    }

    fn nonce_bytes(seq: u32) -> [u8; 12] {
        let mut iv = [0u8; 12];
        iv[8..12].copy_from_slice(&seq.to_be_bytes());
        iv
    }

    fn encrypt_request(&self, seq: u32, ts: i64, plaintext: &[u8]) -> Result<String, String> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.req_key));
        let iv = Self::nonce_bytes(seq);
        let aad = format!("{}\nreq\n{seq}\n{ts}", self.info);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "加密接口请求加密失败".to_string())?;
        Ok(B64URL.encode(ct))
    }

    fn decrypt_response(&self, seq: u32, ts: i64, ciphertext_b64url: &str) -> Result<Vec<u8>, String> {
        let ct = decode_b64url(ciphertext_b64url)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.res_key));
        let iv = Self::nonce_bytes(seq);
        let aad = format!("{}\nres\n{seq}\n{ts}", self.info);
        cipher
            .decrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "加密接口响应解密失败".to_string())
    }
}

type SessionKey = (String, EdgeScope);
static SESSIONS: Lazy<Mutex<HashMap<SessionKey, Arc<CryptoSession>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static SESSION_LOCKS: Lazy<Mutex<HashMap<SessionKey, Arc<tokio::sync::Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

fn session_lock_for(origin: &str, scope: EdgeScope) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = SESSION_LOCKS.lock().unwrap();
    if locks.len() >= 64 {
        locks.retain(|_, v| Arc::strong_count(v) > 1);
    }
    locks
        .entry((origin.to_string(), scope))
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

pub fn clear_sessions() {
    if let Ok(mut map) = SESSIONS.lock() {
        map.clear();
    }
}

fn get_cached_session(origin: &str, scope: EdgeScope) -> Option<Arc<CryptoSession>> {
    let now = Instant::now();
    let map = SESSIONS.lock().ok()?;
    map.get(&(origin.to_string(), scope))
        .filter(|s| s.is_usable(now))
        .cloned()
}

fn put_cached_session(origin: &str, scope: EdgeScope, session: Arc<CryptoSession>) {
    if let Ok(mut map) = SESSIONS.lock() {
        let now = Instant::now();
        map.retain(|_, s| s.is_usable(now));
        map.insert((origin.to_string(), scope), session);
    }
}

fn invalidate_session(origin: &str, scope: EdgeScope, sid: &str) {
    if let Ok(mut map) = SESSIONS.lock() {
        let key = (origin.to_string(), scope);
        if map.get(&key).is_some_and(|s| s.sid == sid) {
            map.remove(&key);
        }
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn valid_token_str(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_site_str(s: &str) -> bool {
    (1..=256).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b':' | b'[' | b']' | b'-')
        })
}

fn decode_b64url(value: &str) -> Result<Vec<u8>, String> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("加密响应编码无效".into());
    }
    B64URL
        .decode(value)
        .map_err(|_| "加密响应编码无效".to_string())
}

fn derive_session_keys(
    shared_secret: &[u8],
    salt: &[u8],
    info_base: &str,
) -> Result<([u8; 32], [u8; 32]), String> {
    if salt.len() != 32 {
        return Err("加密握手响应无效".into());
    }
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut req_key = [0u8; 32];
    let mut res_key = [0u8; 32];
    hk.expand(format!("{info_base}\nreq").as_bytes(), &mut req_key)
        .map_err(|_| "密钥派生失败".to_string())?;
    hk.expand(format!("{info_base}\nres").as_bytes(), &mut res_key)
        .map_err(|_| "密钥派生失败".to_string())?;
    Ok((req_key, res_key))
}

async fn open_session(origin: &str, scope: EdgeScope) -> Result<Arc<CryptoSession>, String> {
    let secret = EphemeralSecret::random(&mut OsRng);
    let client_pub = secret.public_key().to_encoded_point(false);
    let endpoint = format!("{origin}{}", scope.endpoint_path());
    let referer = format!("{origin}/");

    let (target, client) = crate::net::client_for(&endpoint).await?;
    let resp = client
        .post(target)
        .timeout(HANDSHAKE_TIMEOUT)
        .header("Accept", "application/json")
        .header("Referer", &referer)
        .json(&json!({
            "v": 1,
            "type": "hello",
            "client_pub": B64URL.encode(client_pub.as_bytes()),
        }))
        .send()
        .await
        .map_err(|e| crate::net::err_text(&e))?;

    let status = resp.status();
    let text = resp.text().await.map_err(|e| crate::net::err_text(&e))?;
    if !status.is_success() {
        return Err(format!(
            "HTTP {status}: {}",
            text.chars().take(160).collect::<String>()
        ));
    }

    let hello: Value = serde_json::from_str(&text)
        .map_err(|_| "加密握手响应无效".to_string())?;
    let v = hello.get("v").and_then(Value::as_i64);
    let ty = hello.get("type").and_then(Value::as_str);
    let kid = hello.get("kid").and_then(Value::as_str).unwrap_or("");
    let sid = hello.get("sid").and_then(Value::as_str).unwrap_or("");
    let site = hello.get("site").and_then(Value::as_str).unwrap_or("");
    let server_time = hello.get("server_time").and_then(Value::as_i64);
    let expires_at = hello.get("expires_at").and_then(Value::as_i64);
    let server_pub_b64 = hello.get("server_pub").and_then(Value::as_str).unwrap_or("");
    let salt_b64 = hello.get("salt").and_then(Value::as_str).unwrap_or("");

    let (Some(server_time), Some(expires_at)) = (server_time, expires_at) else {
        return Err("加密握手响应无效".into());
    };
    let ttl = expires_at.saturating_sub(server_time);
    if v != Some(1)
        || ty != Some("hello")
        || !valid_token_str(kid, 1, 64)
        || !valid_token_str(sid, 16, 128)
        || !valid_site_str(site)
        || ttl <= 0
        || ttl > 600
    {
        return Err("加密握手响应无效".into());
    }

    let server_pub_bytes = decode_b64url(server_pub_b64)?;
    let server_pub = PublicKey::from_sec1_bytes(&server_pub_bytes)
        .map_err(|_| "加密握手公钥无效".to_string())?;
    let salt = decode_b64url(salt_b64)?;
    let shared = secret.diffie_hellman(&server_pub);
    let info = format!("{PROTOCOL}\n{}\n{site}\n{kid}\n{sid}", scope.as_str());
    let (req_key, res_key) = derive_session_keys(shared.raw_secret_bytes().as_slice(), &salt, &info)?;

    let local_now = unix_now_secs();
    let session = Arc::new(CryptoSession {
        info,
        kid: kid.to_string(),
        sid: sid.to_string(),
        clock_offset: server_time - local_now,
        expires_at: Instant::now() + Duration::from_secs(ttl as u64),
        sequence: AtomicU32::new(0),
        req_key,
        res_key,
    });
    put_cached_session(origin, scope, session.clone());
    Ok(session)
}

async fn get_or_open_session(origin: &str, scope: EdgeScope) -> Result<Arc<CryptoSession>, String> {
    if let Some(existing) = get_cached_session(origin, scope) {
        return Ok(existing);
    }
    let lock = session_lock_for(origin, scope);
    let _guard = lock.lock().await;
    if let Some(existing) = get_cached_session(origin, scope) {
        return Ok(existing);
    }
    open_session(origin, scope).await
}

/// 确保指定分域已完成加密会话握手（带 single-flight 去重），供启动预热复用。
pub async fn ensure_session(origin: &str, scope: EdgeScope) -> Result<(), String> {
    get_or_open_session(origin, scope).await.map(|_| ())
}

pub struct ScopedResponse {
    pub status_code: u16,
    pub gateway: &'static str,
    pub response_kind: &'static str,
    pub value: Value,
}

fn gateway_of(headers: &reqwest::header::HeaderMap) -> &'static str {
    if headers.contains_key("x-amz-cf-id") {
        "cloudfront"
    } else if headers.contains_key("cf-ray") {
        "cloudflare"
    } else {
        "other"
    }
}

/// 尝试 `public` 分域的 `X-HG-Public-JSON: 1` 明文直通；返回 `Ok(None)` 表示服务端要求回退到加密通道。
pub async fn try_public_json(
    origin: &str,
    method: &str,
    path: &str,
    encoded_body: &str,
    content_type: &str,
) -> Result<Option<ScopedResponse>, String> {
    let endpoint = format!("{origin}{}", EdgeScope::Public.endpoint_path());
    let referer = format!("{origin}/");
    let sorted_path = sort_public_path(path);
    let packet = json!({
        "method": method,
        "path": sorted_path,
        "body": encoded_body,
        "content_type": content_type,
    });

    let (target, client) = crate::net::client_for(&endpoint).await?;
    let resp = client
        .post(target)
        .header("Accept", "application/json")
        .header("Referer", &referer)
        .header("X-HG-Public-JSON", "1")
        .json(&packet)
        .send()
        .await
        .map_err(|e| crate::net::err_text(&e))?;

    let status = resp.status();
    let status_code = status.as_u16();
    let gateway = gateway_of(resp.headers());
    let echoed_public = resp
        .headers()
        .get("x-hg-public-json")
        .and_then(|v| v.to_str().ok())
        == Some("1");
    let ctype = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let response_kind = if ctype.contains("json") {
        "json"
    } else if ctype.contains("html") {
        "html"
    } else {
        "other"
    };
    let text = resp.text().await.map_err(|e| crate::net::err_text(&e))?;

    if status_code == 400 && !echoed_public {
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            if matches!(
                v.get("error").and_then(Value::as_str),
                Some("invalid_request" | "unsupported_version")
            ) {
                return Ok(None);
            }
        }
    }
    if status_code == 401 || status_code == 403 {
        return Err("401".to_string());
    }
    if !status.is_success() {
        return Err(format!(
            "HTTP {status}: {}",
            text.chars().take(160).collect::<String>()
        ));
    }
    let value = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str::<Value>(&text)
            .map_err(|e| format!("{e}: {}", text.chars().take(160).collect::<String>()))?
    };
    Ok(Some(ScopedResponse {
        status_code,
        gateway,
        response_kind,
        value,
    }))
}

/// 经 `dx150-edge-v1` 加密通道发起一次业务请求；遇到会话过期自动重新握手一次。
pub async fn call_encrypted(
    origin: &str,
    scope: EdgeScope,
    method: &str,
    path: &str,
    encoded_body: &str,
    content_type: &str,
    token: Option<&str>,
) -> Result<ScopedResponse, String> {
    for refresh_attempt in 0..2 {
        let session = if refresh_attempt == 0 {
            get_or_open_session(origin, scope).await?
        } else {
            open_session(origin, scope).await?
        };
        let Some(seq) = session.next_sequence() else {
            invalidate_session(origin, scope, &session.sid);
            if refresh_attempt == 0 {
                continue;
            }
            return Err("加密会话已到期".into());
        };
        let ts = unix_now_secs() + session.clock_offset;

        let mut packet = json!({
            "request": {
                "method": method,
                "path": path,
                "body": encoded_body,
                "content_type": content_type,
            }
        });
        if scope != EdgeScope::Public {
            if let Some(t) = token {
                if !t.is_empty() {
                    packet["authorization"] = json!(format!("Bearer {t}"));
                }
            }
        }
        let plaintext = serde_json::to_vec(&packet).map_err(|e| e.to_string())?;
        let ciphertext = session.encrypt_request(seq, ts, &plaintext)?;

        let endpoint = format!("{origin}{}", scope.endpoint_path());
        let referer = format!("{origin}/");
        let (target, client) = crate::net::client_for(&endpoint).await?;
        let resp = client
            .post(target)
            .header("Accept", "application/json")
            .header("Referer", &referer)
            .json(&json!({
                "v": 1,
                "type": "call",
                "kid": session.kid,
                "sid": session.sid,
                "seq": seq,
                "ts": ts,
                "ciphertext": ciphertext,
            }))
            .send()
            .await
            .map_err(|e| crate::net::err_text(&e))?;

        let outer_status = resp.status();
        let gateway = gateway_of(resp.headers());
        let text = resp.text().await.map_err(|e| crate::net::err_text(&e))?;
        if !outer_status.is_success() {
            let err_code = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned));
            if matches!(
                err_code.as_deref(),
                Some("session_expired" | "invalid_session" | "unknown_session")
            ) {
                invalidate_session(origin, scope, &session.sid);
                if refresh_attempt == 0 {
                    continue;
                }
            }
            return Err(format!(
                "HTTP {outer_status}: {}",
                text.chars().take(160).collect::<String>()
            ));
        }

        let result: Value = serde_json::from_str(&text)
            .map_err(|_| "加密接口响应格式无效".to_string())?;
        if result.get("v").and_then(Value::as_i64) != Some(1)
            || result.get("type").and_then(Value::as_str) != Some("result")
            || result.get("sid").and_then(Value::as_str) != Some(session.sid.as_str())
            || result.get("kid").and_then(Value::as_str) != Some(session.kid.as_str())
            || result.get("seq").and_then(Value::as_u64) != Some(seq as u64)
            || result.get("ts").and_then(Value::as_i64) != Some(ts)
        {
            return Err("加密接口响应不匹配".into());
        }

        let res_ct = result
            .get("ciphertext")
            .and_then(Value::as_str)
            .ok_or_else(|| "加密接口响应缺少密文".to_string())?;
        let decrypted = session.decrypt_response(seq, ts, res_ct)?;
        let inner: Value = serde_json::from_slice(&decrypted)
            .map_err(|_| "加密接口响应格式无效".to_string())?;

        let inner_status = inner
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok())
            .filter(|s| (200..=599).contains(s))
            .ok_or_else(|| "加密接口响应格式无效".to_string())?;
        if !inner.get("headers").is_some_and(Value::is_object) {
            return Err("加密接口响应格式无效".into());
        }

        let inner_ctype = inner
            .get("headers")
            .and_then(Value::as_object)
            .and_then(|map| {
                map.iter().find_map(|(k, v)| {
                    if k.eq_ignore_ascii_case("content-type") {
                        v.as_array()
                            .and_then(|arr| arr.first())
                            .and_then(Value::as_str)
                    } else {
                        None
                    }
                })
            })
            .unwrap_or("");
        let response_kind = if inner_ctype.contains("json") {
            "json"
        } else if inner_ctype.contains("html") {
            "html"
        } else {
            "other"
        };

        let no_body = method.eq_ignore_ascii_case("HEAD")
            || matches!(inner_status, 204 | 205 | 304);
        let body_bytes = if no_body {
            Vec::new()
        } else {
            let b64 = inner.get("body").and_then(Value::as_str).unwrap_or("");
            if b64.is_empty() {
                Vec::new()
            } else {
                B64.decode(b64)
                    .map_err(|_| "加密接口响应体解码失败".to_string())?
            }
        };

        if inner_status == 401 || inner_status == 403 {
            return Err("401".to_string());
        }
        if !(200..300).contains(&inner_status) {
            let preview = String::from_utf8_lossy(&body_bytes)
                .chars()
                .take(160)
                .collect::<String>();
            return Err(format!("HTTP {inner_status}: {preview}"));
        }

        let value = if body_bytes.is_empty() {
            Value::Null
        } else {
            let body_text = std::str::from_utf8(&body_bytes)
                .map_err(|_| "加密接口响应不是有效 UTF-8".to_string())?;
            if body_text.trim().is_empty() {
                Value::Null
            } else {
                serde_json::from_str::<Value>(body_text).map_err(|e| {
                    format!("{e}: {}", body_text.chars().take(160).collect::<String>())
                })?
            }
        };

        return Ok(ScopedResponse {
            status_code: inner_status,
            gateway,
            response_kind,
            value,
        });
    }

    Err("加密会话重试失败".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_all_hghub_routes_to_expected_scopes() {
        for (method, path, expected) in [
            ("GET", "/api/videos?page=1&size=20", Some(EdgeScope::Public)),
            (
                "GET",
                "/api/videos?page=1&size=20&sort=random",
                Some(EdgeScope::Dynamic),
            ),
            (
                "GET",
                "/api/videos/category/hot?page=1&size=20",
                Some(EdgeScope::Public),
            ),
            ("GET", "/api/ranks/hot", Some(EdgeScope::Public)),
            ("GET", "/api/posts?page=1&size=20", Some(EdgeScope::Public)),
            ("GET", "/api/posts/42", Some(EdgeScope::Dynamic)),
            (
                "GET",
                "/api/posts/42/comments?page=1&size=20",
                Some(EdgeScope::Dynamic),
            ),
            (
                "GET",
                "/api/search?q=abc&page=1&size=20",
                Some(EdgeScope::Dynamic),
            ),
            ("GET", "/api/videos/12", Some(EdgeScope::Dynamic)),
            (
                "GET",
                "/api/videos/12/comments?ep=1&page=1&size=20",
                Some(EdgeScope::Dynamic),
            ),
            (
                "POST",
                "/api/videos/12/episodes/1/playback",
                Some(EdgeScope::Playback),
            ),
            (
                "GET",
                "/api/videos/12/play?ep=1&page_texts=0",
                Some(EdgeScope::Playback),
            ),
            (
                "POST",
                "/api/account/loginByPassword",
                Some(EdgeScope::User),
            ),
            (
                "POST",
                "/api/account/registerByPassword",
                Some(EdgeScope::User),
            ),
            ("POST", "/api/account/logout", Some(EdgeScope::User)),
            ("GET", "/api/account/me", Some(EdgeScope::User)),
            ("POST", "/api/videos/12/comments?ep=1", Some(EdgeScope::User)),
            ("POST", "/api/videos/12/like?ep=1", Some(EdgeScope::User)),
            ("DELETE", "/api/videos/12/like?ep=1", Some(EdgeScope::User)),
            ("POST", "/api/videos/12/collect", Some(EdgeScope::User)),
            ("DELETE", "/api/videos/12/collect", Some(EdgeScope::User)),
            ("POST", "/api/users/99/follow", Some(EdgeScope::User)),
            ("POST", "/api/posts/42/like", Some(EdgeScope::User)),
            ("DELETE", "/api/posts/42/collect", Some(EdgeScope::User)),
            ("GET", "/api/videos/non-numeric", None),
        ] {
            assert_eq!(resolve_scope(method, path), expected, "{method} {path}");
        }
    }

    #[test]
    fn public_query_params_are_stably_sorted_by_name() {
        assert_eq!(
            sort_public_path("/api/videos?size=20&page=1"),
            "/api/videos?page=1&size=20"
        );
        assert_eq!(
            sort_public_path("/api/videos?b=2&a=first&a=second"),
            "/api/videos?a=first&a=second&b=2"
        );
        assert_eq!(sort_public_path("/api/ranks/hot"), "/api/ranks/hot");
    }

    #[test]
    fn hkdf_and_aes_gcm_roundtrip_matches_protocol() {
        let salt = [7u8; 32];
        let shared = [9u8; 32];
        let info = "dx150-edge-v1\ndynamic\nhuangguoai.com\nkid1\nsid_1234567890abcdef";
        let (req_key, res_key) = derive_session_keys(&shared, &salt, info).unwrap();
        assert_ne!(req_key, res_key);

        let session = CryptoSession {
            info: info.to_string(),
            kid: "kid1".into(),
            sid: "sid_1234567890abcdef".into(),
            clock_offset: 0,
            expires_at: Instant::now() + Duration::from_secs(60),
            sequence: AtomicU32::new(0),
            req_key,
            res_key,
        };
        let seq = session.next_sequence().unwrap();
        assert_eq!(seq, 1);
        let ts = 1798312532;
        let pt = br#"{"request":{"method":"GET","path":"/api/videos/12","body":"","content_type":""}}"#;
        let ct_b64 = session.encrypt_request(seq, ts, pt).unwrap();

        // 模拟服务端用 req_key 解密请求，并用 res_key 加密响应
        let iv = CryptoSession::nonce_bytes(seq);
        let req_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&req_key));
        let dec_req = req_cipher
            .decrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &decode_b64url(&ct_b64).unwrap(),
                    aad: format!("{info}\nreq\n{seq}\n{ts}").as_bytes(),
                },
            )
            .unwrap();
        assert_eq!(dec_req, pt);

        let res_cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&res_key));
        let res_pt = br#"{"status":200,"headers":{},"body":"e30="}"#;
        let res_ct = res_cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: res_pt,
                    aad: format!("{info}\nres\n{seq}\n{ts}").as_bytes(),
                },
            )
            .unwrap();
        let dec_res = session
            .decrypt_response(seq, ts, &B64URL.encode(res_ct))
            .unwrap();
        assert_eq!(dec_res, res_pt);
    }

    #[tokio::test]
    #[ignore = "联网测试：端到端验证新版分域加密通道、封面解密、HLS代理与线路探测"]
    async fn live_full_chain() {
        let t0 = Instant::now();
        let origin = crate::net::DEFAULT_BASE;
        // 1. 首页 feed (public)
        let s = Instant::now();
        let feed = crate::net::edge(origin, "GET", "/api/videos?page=1&size=5", None, None)
            .await
            .expect("feed");
        let items = feed["items"].as_array().expect("feed items");
        assert!(!items.is_empty(), "feed should not be empty");
        let first = &items[0];
        let vid = first["id"].as_i64().expect("video id");
        let cover = first["cover"].as_str().expect("cover url");
        println!("[{:>4}ms] feed ok: count={} first_id={vid}", s.elapsed().as_millis(), items.len());

        // 2. 加密封面下载并解密（首次 + 缓存命中）
        let s = Instant::now();
        let (kind, img_bytes) = crate::media::load_image(cover).await.expect("load_image");
        assert!(kind.starts_with("image/"));
        assert!(img_bytes.len() > 1000);
        let t_cold = s.elapsed().as_millis();
        let s2 = Instant::now();
        let (_, img_bytes2) = crate::media::load_image(cover).await.expect("load_image cached");
        assert_eq!(img_bytes2.len(), img_bytes.len());
        println!("[{:>4}ms / hit {}ms] cover ok: kind={kind} bytes={}", t_cold, s2.elapsed().as_millis(), img_bytes.len());

        // 3. 详情 (dynamic, 加密通道)
        let s = Instant::now();
        let detail = crate::net::edge(origin, "GET", &format!("/api/videos/{vid}"), None, None)
            .await
            .expect("detail");
        assert!(detail.is_object(), "detail object");
        println!("[{:>4}ms] detail ok: id={vid}", s.elapsed().as_millis());

        // 4. 播放地址 (playback, 加密通道) + HLS 改写 + 分片
        let s = Instant::now();
        let play = crate::net::edge(
            origin,
            "POST",
            &format!("/api/videos/{vid}/episodes/1/playback"),
            Some(json!({})),
            None,
        )
        .await
        .expect("playback");
        let t_play = s.elapsed().as_millis();
        let m3u8 = play["streams"]["main"].as_str().expect("streams.main");
        assert!(!m3u8.is_empty());
        let s = Instant::now();
        let hls = crate::media::handle(
            "/hls",
            &format!("u={}", percent_encoding::utf8_percent_encode(m3u8, percent_encoding::NON_ALPHANUMERIC)),
            crate::media::LOCAL_ORIGIN,
        )
        .await;
        let t_hls = s.elapsed().as_millis();
        assert_eq!(hls.status(), 200);
        let hls_txt = std::str::from_utf8(hls.body()).unwrap();
        assert!(hls_txt.contains("#EXTM3U"));
        let seg_line = hls_txt
            .lines()
            .find(|l| !l.starts_with('#') && l.contains("/seg?u="))
            .expect("seg line");
        let seg_q = seg_line.split("?u=").nth(1).unwrap();
        let s = Instant::now();
        let seg = crate::media::handle("/seg", &format!("u={seg_q}"), crate::media::LOCAL_ORIGIN).await;
        let t_seg = s.elapsed().as_millis();
        assert_eq!(seg.status(), 200);
        assert!(seg.body().len() > 1000);
        println!("[play={}ms hls={}ms seg={}ms] playback+hls+seg ok: m3u8_len={} seg_len={}", t_play, t_hls, t_seg, hls_txt.len(), seg.body().len());

        // 5. 全部分类频道 + 搜索 / 排行 / 帖子 / 帖子播放 / 评论
        let s = Instant::now();
        for path in [
            "/api/videos/category/ai-duanju?page=1&size=8",
            "/api/videos/category/ai-manju?page=1&size=8",
            "/api/videos/sort/new?page=1&size=8",
            "/api/videos?page=1&size=8&sort=hot_window",
        ] {
            let ch = crate::net::edge(origin, "GET", path, None, None)
                .await
                .unwrap_or_else(|e| panic!("channel {path} failed: {e}"));
            let ch_items = ch["items"].as_array().expect("channel items");
            assert!(!ch_items.is_empty(), "channel {path} should not be empty");
        }
        println!("[{:>4}ms] 4 channels ok", s.elapsed().as_millis());
        let s = Instant::now();
        let _search = crate::net::edge(origin, "GET", "/api/search?q=a&page=1&size=3", None, None)
            .await
            .expect("search");
        for kind in ["hot", "recommend", "potential"] {
            let r = crate::net::edge(origin, "GET", &format!("/api/ranks/{kind}"), None, None)
                .await
                .unwrap_or_else(|e| panic!("rank {kind} failed: {e}"));
            assert!(!r["items"].as_array().expect("rank items").is_empty());
        }
        let posts = crate::net::edge(origin, "GET", "/api/posts?page=1&size=3", None, None)
            .await
            .expect("posts");
        let pid = posts["items"][0]["id"].as_i64().expect("post id");
        let _post_detail = crate::net::edge(origin, "GET", &format!("/api/posts/{pid}"), None, None)
            .await
            .expect("post detail");
        let post_pb = crate::net::edge(
            origin,
            "POST",
            &format!("/api/posts/{pid}/playback"),
            Some(json!({})),
            None,
        )
        .await
        .expect("post playback");
        assert!(
            post_pb["videos"][0]["url"]
                .as_str()
                .is_some_and(|u| u.starts_with("https://")),
            "post playback missing video url: {post_pb}"
        );
        let _comments = crate::net::edge(
            origin,
            "GET",
            &format!("/api/videos/{vid}/comments?ep=1&page=1&size=5"),
            None,
            None,
        )
        .await
        .expect("comments");
        println!("[{:>4}ms] ranks(3)/search/posts+playback/comments ok", s.elapsed().as_millis());

        // 6. user 分域加密握手 + 调用验真（未登录应返回 401，证明握手与加解密成功）
        let s = Instant::now();
        let me_err = crate::net::edge(origin, "GET", "/api/account/me", None, None)
            .await
            .expect_err("unauthenticated /api/account/me should return 401");
        assert_eq!(me_err, "401", "unexpected /api/account/me error: {me_err}");
        println!("[{:>4}ms] user scope crypto handshake+call ok (got expected 401)", s.elapsed().as_millis());

        // 7. 线路镜像与探测
        let s = Instant::now();
        let mirrors = crate::lines::mirrors().await.expect("mirrors");
        let m_items = mirrors["items"].as_array().expect("mirror items");
        assert!(!m_items.is_empty());
        let probed = crate::lines::probe(vec![
            origin.to_string(),
            "https://huangguoai.ai".to_string(),
        ])
        .await;
        let arr = probed.as_array().expect("probe array");
        assert_eq!(arr[0]["ok"], true, "default line should probe ok: {probed}");
        assert_eq!(arr[1]["ok"], false, "landing-only .ai should probe false: {probed}");
        println!("[{:>4}ms] mirrors({}) & probe ok | TOTAL={}ms", s.elapsed().as_millis(), m_items.len(), t0.elapsed().as_millis());
    }

    #[tokio::test]
    #[ignore = "联网基准测试：对比冷启动串行链路与 warm_startup 并行抢跑首帧耗时"]
    async fn live_startup_pipeline() {
        let origin = crate::net::DEFAULT_BASE;
        // 1) 无抢跑冷启动基线（清空全部连接池、会话与缓存）
        crate::net::refresh_client();
        crate::media::clear_caches();
        crate::api::clear_api_caches();
        let t_base = Instant::now();
        let feed = crate::net::edge(origin, "GET", "/api/videos?page=1&size=10", None, None)
            .await
            .expect("base feed");
        let first = &feed["items"].as_array().expect("items")[0];
        let vid = first["id"].as_i64().expect("id");
        let cover_url = first["cover"].as_str().expect("cover");
        let t_base_feed = t_base.elapsed().as_millis();
        let (_, _) = crate::media::load_image(cover_url).await.expect("base cover");
        let t_base_cover = t_base.elapsed().as_millis();
        let play = crate::net::edge(
            origin,
            "POST",
            &format!("/api/videos/{vid}/episodes/1/playback"),
            Some(json!({})),
            None,
        )
        .await
        .expect("base play");
        let m3u8 = play["streams"]["main"].as_str().expect("m3u8");
        let hls = crate::media::handle(
            "/hls",
            &format!("u={}", percent_encoding::utf8_percent_encode(m3u8, percent_encoding::NON_ALPHANUMERIC)),
            crate::media::LOCAL_ORIGIN,
        )
        .await;
        assert_eq!(hls.status(), 200);
        let seg_line = std::str::from_utf8(hls.body())
            .unwrap()
            .lines()
            .find(|l| !l.starts_with('#') && l.contains("/seg?u="))
            .expect("seg line");
        let seg_q = seg_line.split("?u=").nth(1).unwrap();
        let seg = crate::media::handle("/seg", &format!("u={seg_q}"), crate::media::LOCAL_ORIGIN).await;
        assert_eq!(seg.status(), 200);
        let t_base_first_seg = t_base.elapsed().as_millis();
        println!(
            "BASELINE (no boot warmup): feed={}ms | cover={}ms | first_seg_ready={}ms",
            t_base_feed, t_base_cover, t_base_first_seg
        );

        // 2) 开启 warm_startup（模拟 Android WebView 700ms 初始化与前端调用重叠）
        crate::net::refresh_client();
        crate::media::clear_caches();
        crate::api::clear_api_caches();
        crate::api::warm_startup(origin.to_string(), None);
        tokio::time::sleep(Duration::from_millis(700)).await;

        let t_ui = Instant::now();
        let feed2 = crate::api::fetch_feed_page1(origin, None, 10)
            .await
            .expect("warm feed");
        let t_ui_feed = t_ui.elapsed().as_millis();
        let first2 = &feed2["items"].as_array().expect("items2")[0];
        let vid2 = first2["id"].as_i64().expect("id2");
        let cover_url2 = first2["cover"].as_str().expect("cover2");

        let (cover_res, play_res, detail_res) = tokio::join!(
            crate::media::load_image(cover_url2),
            crate::api::fetch_play_cached(origin, None, vid2, 1),
            crate::api::fetch_detail_cached(origin, None, vid2),
        );
        let _ = cover_res.expect("warm cover");
        let play2 = play_res.expect("warm play");
        let _ = detail_res.expect("warm detail");
        let t_ui_play = t_ui.elapsed().as_millis();

        let m3u8_2 = play2["video_url"].as_str().expect("m3u8_2");
        let hls2 = crate::media::handle(
            "/hls",
            &format!("u={}", percent_encoding::utf8_percent_encode(m3u8_2, percent_encoding::NON_ALPHANUMERIC)),
            crate::media::LOCAL_ORIGIN,
        )
        .await;
        assert_eq!(hls2.status(), 200);
        let t_ui_hls = t_ui.elapsed().as_millis();
        let seg_line2 = std::str::from_utf8(hls2.body())
            .unwrap()
            .lines()
            .find(|l| !l.starts_with('#') && l.contains("/seg?u="))
            .expect("seg line 2");
        let seg_q2 = seg_line2.split("?u=").nth(1).unwrap();
        let seg2 = crate::media::handle("/seg", &format!("u={seg_q2}"), crate::media::LOCAL_ORIGIN).await;
        assert_eq!(seg2.status(), 200);
        let t_ui_first_seg = t_ui.elapsed().as_millis();

        // 二次访问详情缓存命中验证
        let t_revisit = Instant::now();
        let _ = crate::api::fetch_detail_cached(origin, None, vid2).await.expect("detail hit");
        let t_detail_hit = t_revisit.elapsed().as_millis();

        println!(
            "OPTIMIZED (after 700ms WebView boot): ui_feed={}ms | ui_cover+play+detail={}ms | ui_hls={}ms | ui_first_seg_ready={}ms | detail_revisit={}ms",
            t_ui_feed, t_ui_play, t_ui_hls, t_ui_first_seg, t_detail_hit
        );
    }
}
