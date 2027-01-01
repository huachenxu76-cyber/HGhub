//! 业务命令：登录 / 列表 / 详情 / 播放 / 互动。

use crate::net::{base, edge};
use crate::session::SessionStore;
use once_cell::sync::Lazy;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::State;
use tauri_plugin_opener::OpenerExt;

type PlayKey = (String, i64, u32);
type FeedKey = (String, u32);
type DetailKey = (String, i64);
type PublicKey = (String, String);

const PLAY_CACHE_TTL: Duration = Duration::from_secs(90);
const PLAY_CACHE_MAX: usize = 48;
const FEED_CACHE_TTL: Duration = Duration::from_secs(25);
const FEED_CACHE_MAX: usize = 8;
const DETAIL_CACHE_TTL: Duration = Duration::from_secs(300);
const DETAIL_CACHE_MAX: usize = 120;
const POST_CACHE_TTL: Duration = Duration::from_secs(300);
const POST_CACHE_MAX: usize = 48;
const PUBLIC_CACHE_TTL: Duration = Duration::from_secs(60);
const PUBLIC_CACHE_MAX: usize = 48;

static PLAY_CACHE: Lazy<Mutex<HashMap<PlayKey, (Instant, Value)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static PLAY_LOCKS: Lazy<Mutex<HashMap<PlayKey, Arc<tokio::sync::Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static FEED_CACHE: Lazy<Mutex<HashMap<FeedKey, (Instant, Value)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static FEED_LOCKS: Lazy<Mutex<HashMap<FeedKey, Arc<tokio::sync::Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static DETAIL_CACHE: Lazy<Mutex<HashMap<DetailKey, (Instant, Value)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static DETAIL_LOCKS: Lazy<Mutex<HashMap<DetailKey, Arc<tokio::sync::Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static POST_CACHE: Lazy<Mutex<HashMap<DetailKey, (Instant, Value)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static POST_LOCKS: Lazy<Mutex<HashMap<DetailKey, Arc<tokio::sync::Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static PUBLIC_CACHE: Lazy<Mutex<HashMap<PublicKey, (Instant, Value)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static PUBLIC_LOCKS: Lazy<Mutex<HashMap<PublicKey, Arc<tokio::sync::Mutex<()>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

fn spawn_bg<F>(fut: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(fut);
    } else {
        tauri::async_runtime::spawn(fut);
    }
}

pub fn clear_api_caches() {
    if let Ok(mut g) = PLAY_CACHE.lock() {
        g.clear();
    }
    if let Ok(mut g) = FEED_CACHE.lock() {
        g.clear();
    }
    if let Ok(mut g) = DETAIL_CACHE.lock() {
        g.clear();
    }
    if let Ok(mut g) = POST_CACHE.lock() {
        g.clear();
    }
    if let Ok(mut g) = PUBLIC_CACHE.lock() {
        g.clear();
    }
}

fn lock_for<K: Eq + std::hash::Hash + Clone>(
    map: &Mutex<HashMap<K, Arc<tokio::sync::Mutex<()>>>>,
    key: &K,
) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = map.lock().unwrap();
    if locks.len() >= 128 {
        locks.retain(|_, v| Arc::strong_count(v) > 1);
    }
    locks
        .entry(key.clone())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn ttl_get<K: Eq + std::hash::Hash>(
    map: &Mutex<HashMap<K, (Instant, Value)>>,
    key: &K,
) -> Option<Value> {
    let now = Instant::now();
    let cache = map.lock().ok()?;
    cache
        .get(key)
        .filter(|(expires, _)| now < *expires)
        .map(|(_, v)| v.clone())
}

fn ttl_put<K: Eq + std::hash::Hash + Clone>(
    map: &Mutex<HashMap<K, (Instant, Value)>>,
    key: K,
    val: Value,
    ttl: Duration,
    max: usize,
) {
    let now = Instant::now();
    if let Ok(mut cache) = map.lock() {
        cache.retain(|_, (expires, _)| now < *expires);
        if cache.len() >= max {
            if let Some(k) = cache.keys().next().cloned() {
                cache.remove(&k);
            }
        }
        cache.insert(key, (now + ttl, val));
    }
}

/// 应用启动或切线时在后台抢跑预热：
/// 1) 提前完成主线 DNS 解析与 HTTP/2 连接池构建；
/// 2) 并行拉取首页第 1 页列表与 Playback/Dynamic 加密会话握手；
/// 3) 列表返回后立刻在后台预取首两条封面与第 1 条视频的播放地址 + HLS 清单 + 首片。
/// WebView 初始化完成后前端调 `api_feed` / `api_play` / `/img` / `/hls` / `/seg` 即可直接命中缓存。
pub fn warm_startup(origin: String, token: Option<String>) {
    let Some(cur) = crate::net::normalize_base(&origin) else {
        return;
    };
    spawn_bg(async move {
        let probe_url = format!("{cur}{}", crate::edge_crypto::EdgeScope::Public.endpoint_path());
        let _ = crate::net::client_for(&probe_url).await;
        let _ = tokio::join!(
            fetch_feed_page1(&cur, token.as_deref(), 10),
            crate::edge_crypto::ensure_session(&cur, crate::edge_crypto::EdgeScope::Playback),
            crate::edge_crypto::ensure_session(&cur, crate::edge_crypto::EdgeScope::Dynamic),
        );
    });
}

pub struct Api {
    pub session: SessionStore,
}

impl Api {
    pub fn new() -> Self {
        Self {
            session: SessionStore::new(),
        }
    }

    async fn get(&self, path: &str) -> Result<Value, String> {
        let origin = base();
        let token = self.session.token(&origin);
        edge(&origin, "GET", path, None, token.as_deref()).await
    }

    async fn authed(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let origin = base();
        let token = self
            .session
            .token(&origin)
            .ok_or_else(|| "请先登录".to_string())?;
        edge(&origin, method, path, body, Some(&token)).await
    }
}

/// API/运行错误与自检统一写入 debug.log，每行附 RFC 3339 UTC 时间和进程编号。
#[tauri::command]
pub async fn debug_log(app: tauri::AppHandle, msg: String) -> Result<(), String> {
    use tauri::Manager;
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    crate::logging::append_debug(&dir, &msg)
}

/// 网络自检：系统代理 / DNS / 连通性快照，用于远程定位「打不开」。
#[tauri::command]
pub async fn net_diag() -> Result<Value, String> {
    Ok(crate::net::diagnose().await)
}

/* ───────────────────────── 线路（数据源） ───────────────────────── */

/// 当前线路 + 固定线路清单（镜像线路另外按需拉取）。
#[tauri::command]
pub async fn line_state() -> Result<Value, String> {
    Ok(json!({
        "base": base(),
        "default": crate::net::DEFAULT_BASE,
        "fixed": crate::lines::fixed(),
    }))
}

/// 手动切换线路：立即生效并落盘（下次启动沿用）。
#[tauri::command]
pub async fn line_set(state: State<'_, Api>, url: String) -> Result<String, String> {
    let previous = base();
    let next = crate::net::set_base(&url)?;
    if previous != next {
        state.session.clear();
        clear_api_caches();
        warm_startup(next.clone(), None);
    }
    Ok(next)
}

/// 从地址发布页抓镜像线路（只在用户点开「线路」时调用）。
#[tauri::command]
pub async fn line_mirrors() -> Result<Value, String> {
    // 用户手动点「刷新 / 打开线路」时重新读一次系统代理：代理软件开关过之后旧客户端会卡死
    crate::net::refresh_client();
    crate::lines::mirrors().await
}

/// 可达性探测：只报结果，不做自动检查 / 自动切换。
#[tauri::command]
pub async fn line_probe(urls: Vec<String>) -> Result<Value, String> {
    crate::net::refresh_client();
    Ok(crate::lines::probe(urls).await)
}

/* ───────────────────────── 更新检查 ───────────────────────── */

const REPO: &str = "Minireel/HGhub";

fn ver_parts(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .split(['.', '-', '+'])
        .map(|s| s.trim().parse::<u64>().unwrap_or(0))
        .collect()
}

/// 只比较数字段：`v1.2.0` > `1.1.9`；解析不出的段按 0 处理。
fn is_newer(latest: &str, current: &str) -> bool {
    let (a, b) = (ver_parts(latest), ver_parts(current));
    for i in 0..a.len().max(b.len()) {
        let x = *a.get(i).unwrap_or(&0);
        let y = *b.get(i).unwrap_or(&0);
        if x != y {
            return x > y;
        }
    }
    false
}

/// 对比 GitHub Release 的 tag 与当前版本（未认证 60 次/小时/IP，够用）。
#[tauri::command]
pub async fn check_update() -> Result<Value, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let resp = crate::net::get(
        &url,
        std::time::Duration::from_secs(12),
        Some("application/vnd.github+json"),
        None,
    )
    .await?;

    let status = resp.status();
    if status.as_u16() == 404 {
        // 还没发过 release
        return Ok(json!({
            "current": current, "latest": "", "has_update": false,
            "url": format!("https://github.com/{REPO}/releases"),
        }));
    }
    if !status.is_success() {
        return Err(format!("GitHub 返回 HTTP {status}"));
    }

    let v: Value = resp.json().await.map_err(|e| crate::net::err_text(&e))?;
    let tag = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let html = v
        .get("html_url")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("https://github.com/{REPO}/releases"));
    let notes = v.get("body").and_then(|x| x.as_str()).unwrap_or("");

    Ok(json!({
        "current": current,
        "latest": tag.trim_start_matches(['v', 'V']).to_string(),
        "tag": tag,
        "has_update": !tag.is_empty() && is_newer(&tag, &current),
        "url": html,
        "name": v.get("name").and_then(|x| x.as_str()).unwrap_or(""),
        "published_at": v.get("published_at").and_then(|x| x.as_str()).unwrap_or(""),
        "notes": notes.chars().take(800).collect::<String>(),
    }))
}

/// 用系统默认浏览器打开链接（只允许 http/https）。
#[tauri::command]
pub async fn open_url(app: tauri::AppHandle, url: String) -> Result<(), String> {
    let target = crate::network_policy::parse_target(&url)?;
    // 固定使用默认处理器；不向前端暴露可指定程序的 opener 命令。
    app.opener()
        .open_url(target.as_str(), None::<&str>)
        .map_err(|e| e.to_string())
}

/// 切换移动端屏幕方向（iOS 原生旋转屏幕方向：横屏 Landscape / 竖屏 Portrait）。
#[tauri::command]
pub async fn set_orientation(app: tauri::AppHandle, landscape: bool) -> Result<(), String> {
    #[cfg(target_os = "ios")]
    {
        let _ = app.run_on_main_thread(move || {
            request_ios_orientation(landscape);
        });
    }
    #[cfg(not(target_os = "ios"))]
    {
        let _ = (&app, landscape);
    }
    Ok(())
}

#[cfg(target_os = "ios")]
fn request_ios_orientation(landscape: bool) {
    use std::ffi::{c_char, c_void};
    extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
    }
    unsafe {
        let msg0: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const ());
        let msg0_usize: unsafe extern "C" fn(*mut c_void, *mut c_void) -> usize =
            std::mem::transmute(objc_msgSend as *const ());
        let msg1_usize: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) -> *mut c_void =
            std::mem::transmute(objc_msgSend as *const ());
        let msg2_ptr: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) =
            std::mem::transmute(objc_msgSend as *const ());
        let msg1_void: unsafe extern "C" fn(*mut c_void, *mut c_void) =
            std::mem::transmute(objc_msgSend as *const ());

        // 1. iOS 16+ UIWindowScene.requestGeometryUpdateWithPreferences:errorHandler:
        // UIInterfaceOrientationMaskPortrait = 1 << 1 = 2
        // UIInterfaceOrientationMaskLandscapeRight = 1 << 3 = 8
        let mask: usize = if landscape { 8 } else { 2 };
        let prefs_cls = objc_getClass(b"UIWindowSceneGeometryPreferencesIOS\0".as_ptr() as *const c_char);
        let app_cls = objc_getClass(b"UIApplication\0".as_ptr() as *const c_char);
        if !prefs_cls.is_null() && !app_cls.is_null() {
            let sel_alloc = sel_registerName(b"alloc\0".as_ptr() as *const c_char);
            let sel_init = sel_registerName(b"initWithInterfaceOrientations:\0".as_ptr() as *const c_char);
            let raw_prefs = msg0(prefs_cls, sel_alloc);
            let prefs = if !raw_prefs.is_null() {
                msg1_usize(raw_prefs, sel_init, mask)
            } else {
                std::ptr::null_mut()
            };

            let sel_shared = sel_registerName(b"sharedApplication\0".as_ptr() as *const c_char);
            let app = msg0(app_cls, sel_shared);
            if !app.is_null() && !prefs.is_null() {
                let sel_scenes = sel_registerName(b"connectedScenes\0".as_ptr() as *const c_char);
                let scenes_set = msg0(app, sel_scenes);
                if !scenes_set.is_null() {
                    let sel_all = sel_registerName(b"allObjects\0".as_ptr() as *const c_char);
                    let arr = msg0(scenes_set, sel_all);
                    if !arr.is_null() {
                        let sel_count = sel_registerName(b"count\0".as_ptr() as *const c_char);
                        let sel_at = sel_registerName(b"objectAtIndex:\0".as_ptr() as *const c_char);
                        let sel_req = sel_registerName(
                            b"requestGeometryUpdateWithPreferences:errorHandler:\0".as_ptr() as *const c_char,
                        );
                        let sel_responds = sel_registerName(b"respondsToSelector:\0".as_ptr() as *const c_char);
                        let msg_responds: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> bool =
                            std::mem::transmute(objc_msgSend as *const ());
                        let count = msg0_usize(arr, sel_count);
                        for i in 0..count {
                            let scene = msg1_usize(arr, sel_at, i);
                            if !scene.is_null() && msg_responds(scene, sel_responds, sel_req) {
                                msg2_ptr(scene, sel_req, prefs, std::ptr::null_mut());
                            }
                        }
                    }
                }
            }
        }

        // 2. Fallback: UIDevice setValue:forKey:@"orientation" + attemptRotationToDeviceOrientation
        let dev_cls = objc_getClass(b"UIDevice\0".as_ptr() as *const c_char);
        let num_cls = objc_getClass(b"NSNumber\0".as_ptr() as *const c_char);
        let str_cls = objc_getClass(b"NSString\0".as_ptr() as *const c_char);
        let vc_cls = objc_getClass(b"UIViewController\0".as_ptr() as *const c_char);
        if !dev_cls.is_null() && !num_cls.is_null() && !str_cls.is_null() {
            let sel_cur = sel_registerName(b"currentDevice\0".as_ptr() as *const c_char);
            let dev = msg0(dev_cls, sel_cur);
            let sel_num = sel_registerName(b"numberWithInteger:\0".as_ptr() as *const c_char);
            let orient_val: usize = if landscape { 3 } else { 1 };
            let num = msg1_usize(num_cls, sel_num, orient_val);
            let sel_str = sel_registerName(b"stringWithUTF8String:\0".as_ptr() as *const c_char);
            let msg_str: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const ());
            let key = msg_str(str_cls, sel_str, b"orientation\0".as_ptr() as *const c_char);
            if !dev.is_null() && !num.is_null() && !key.is_null() {
                let sel_set_val = sel_registerName(b"setValue:forKey:\0".as_ptr() as *const c_char);
                msg2_ptr(dev, sel_set_val, num, key);
            }
            if !vc_cls.is_null() {
                let sel_attempt = sel_registerName(b"attemptRotationToDeviceOrientation\0".as_ptr() as *const c_char);
                msg1_void(vc_cls, sel_attempt);
            }
        }
    }
}

/* ───────────────────────── 会话 ───────────────────────── */

#[tauri::command]
pub async fn app_boot(state: State<'_, Api>) -> Result<Value, String> {
    let origin = base();
    Ok(json!({
        "user": state.session.user(&origin),
        "logged_in": state.session.token(&origin).is_some(),
        "base": origin,
        "strict_security": crate::network_policy::strict_security(),
        "cli_relaxed": crate::network_policy::cli_strict_override() == Some(false),
    }))
}

/// 切换严格安全模式（关闭后回退到兼容清洗与网络守卫模式，立即生效并落盘）。
#[tauri::command]
pub async fn security_set(strict: bool) -> Result<bool, String> {
    crate::network_policy::set_strict_security(strict)?;
    crate::net::refresh_client();
    clear_api_caches();
    crate::playback_log::record(
        "security.mode_changed",
        json!({"strict": crate::network_policy::strict_security()}),
    );
    Ok(crate::network_policy::strict_security())
}

#[tauri::command]
pub async fn api_login(
    state: State<'_, Api>,
    username: String,
    password: String,
) -> Result<Value, String> {
    let origin = base();
    let data = edge(
        &origin,
        "POST",
        "/api/account/loginByPassword",
        Some(json!({ "username": username, "password": password })),
        None,
    )
    .await?;
    let token = data
        .get("token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "登录返回缺少 token".to_string())?
        .to_string();
    let user = data.get("user").cloned().unwrap_or(Value::Null);
    if base() != origin {
        return Err("登录期间线路已变化，请重新登录".into());
    }
    state.session.set(&origin, token, user.clone());
    clear_api_caches();
    Ok(json!({ "user": user }))
}

#[tauri::command]
pub async fn api_register(
    state: State<'_, Api>,
    username: String,
    password: String,
    email: String,
) -> Result<Value, String> {
    let origin = base();
    let mut body = json!({
        "username": username,
        "password": password,
        "confirm_password": password,
    });
    if !email.trim().is_empty() {
        body["email"] = json!(email);
    }
    let data = edge(
        &origin,
        "POST",
        "/api/account/registerByPassword",
        Some(body),
        None,
    )
    .await?;
    let token = data
        .get("token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "注册返回缺少 token".to_string())?
        .to_string();
    let user = data.get("user").cloned().unwrap_or(Value::Null);
    if base() != origin {
        return Err("注册期间线路已变化，请重新登录".into());
    }
    state.session.set(&origin, token, user.clone());
    clear_api_caches();
    Ok(json!({ "user": user }))
}

#[tauri::command]
pub async fn api_logout(state: State<'_, Api>) -> Result<Value, String> {
    let origin = base();
    let token = state.session.token(&origin);
    let _ = edge(
        &origin,
        "POST",
        "/api/account/logout",
        None,
        token.as_deref(),
    )
    .await;
    state.session.clear();
    clear_api_caches();
    Ok(json!({ "ok": true }))
}

#[tauri::command]
pub async fn api_me(state: State<'_, Api>) -> Result<Value, String> {
    let origin = base();
    let token = state.session.token(&origin);
    let me = edge(&origin, "GET", "/api/account/me", None, token.as_deref()).await?;
    if base() != origin {
        return Err("读取账号期间线路已变化".into());
    }
    if let Some(token) = state.session.token(&origin) {
        state.session.set(&origin, token, me.clone());
    }
    Ok(me)
}

/* ───────────────────────── 列表 ───────────────────────── */

fn trigger_first_screen_prefetch(origin: &str, token: Option<&str>, data: &Value) {
    let Some(items) = data.get("items").and_then(Value::as_array) else {
        return;
    };
    for item in items.iter().take(2) {
        if let Some(c) = item.get("cover").and_then(Value::as_str) {
            crate::media::prefetch_image(c.to_string());
        }
    }
    if let Some(first_id) = items.first().and_then(|v| v.get("id")).and_then(Value::as_i64) {
        let o = origin.to_string();
        let t = token.map(str::to_owned);
        spawn_bg(async move {
            let _ = fetch_play_cached(&o, t.as_deref(), first_id, 1).await;
        });
    }
}

pub(crate) async fn fetch_feed_page1(
    origin: &str,
    token: Option<&str>,
    size: u32,
) -> Result<Value, String> {
    let key: FeedKey = (origin.to_string(), size);
    if let Some(hit) = ttl_get(&FEED_CACHE, &key) {
        trigger_first_screen_prefetch(origin, token, &hit);
        return Ok(hit);
    }
    let lock = lock_for(&FEED_LOCKS, &key);
    let _guard = lock.lock().await;
    if let Some(hit) = ttl_get(&FEED_CACHE, &key) {
        trigger_first_screen_prefetch(origin, token, &hit);
        return Ok(hit);
    }
    let data = edge(
        origin,
        "GET",
        &format!("/api/videos?page=1&size={size}"),
        None,
        token,
    )
    .await?;
    if data
        .get("items")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
    {
        ttl_put(&FEED_CACHE, key, data.clone(), FEED_CACHE_TTL, FEED_CACHE_MAX);
        trigger_first_screen_prefetch(origin, token, &data);
    }
    Ok(data)
}

async fn fetch_public_cached(origin: &str, token: Option<&str>, path: &str) -> Result<Value, String> {
    let key: PublicKey = (origin.to_string(), path.to_string());
    if let Some(hit) = ttl_get(&PUBLIC_CACHE, &key) {
        return Ok(hit);
    }
    let lock = lock_for(&PUBLIC_LOCKS, &key);
    let _guard = lock.lock().await;
    if let Some(hit) = ttl_get(&PUBLIC_CACHE, &key) {
        return Ok(hit);
    }
    let data = edge(origin, "GET", path, None, token).await?;
    if data
        .get("items")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
    {
        ttl_put(&PUBLIC_CACHE, key, data.clone(), PUBLIC_CACHE_TTL, PUBLIC_CACHE_MAX);
    }
    Ok(data)
}

#[tauri::command]
pub async fn api_feed(state: State<'_, Api>, page: u32, size: u32) -> Result<Value, String> {
    let origin = base();
    let token = state.session.token(&origin);
    if page == 1 {
        return fetch_feed_page1(&origin, token.as_deref(), size).await;
    }
    edge(
        &origin,
        "GET",
        &format!("/api/videos?page={page}&size={size}"),
        None,
        token.as_deref(),
    )
    .await
}

fn category_path(cate: &str, page: u32, size: u32) -> String {
    match cate {
        "long" => format!("/api/videos/long?page={page}&size={size}"),
        "hot-window" => format!("/api/videos?page={page}&size={size}&sort=hot_window"),
        _ => {
            if let Some(sort_route) = cate.strip_prefix("sort:") {
                format!("/api/videos/sort/{sort_route}?page={page}&size={size}")
            } else {
                format!("/api/videos/category/{cate}?page={page}&size={size}")
            }
        }
    }
}

#[tauri::command]
pub async fn api_category(
    state: State<'_, Api>,
    cate: String,
    page: u32,
    size: u32,
) -> Result<Value, String> {
    let origin = base();
    let token = state.session.token(&origin);
    let path = category_path(&cate, page, size);
    if page == 1 {
        return fetch_public_cached(&origin, token.as_deref(), &path).await;
    }
    edge(&origin, "GET", &path, None, token.as_deref()).await
}

#[tauri::command]
pub async fn api_rank(state: State<'_, Api>, kind: String) -> Result<Value, String> {
    let kind = match kind.as_str() {
        "recommend" | "potential" => kind,
        _ => "hot".to_string(),
    };
    let origin = base();
    let token = state.session.token(&origin);
    fetch_public_cached(&origin, token.as_deref(), &format!("/api/ranks/{kind}")).await
}

#[tauri::command]
pub async fn api_search(
    state: State<'_, Api>,
    q: String,
    page: u32,
    size: u32,
) -> Result<Value, String> {
    let encoded: String = url::form_urlencoded::byte_serialize(q.as_bytes()).collect();
    state
        .get(&format!("/api/search?q={encoded}&page={page}&size={size}"))
        .await
}

#[tauri::command]
pub async fn api_posts(state: State<'_, Api>, page: u32, size: u32) -> Result<Value, String> {
    let origin = base();
    let token = state.session.token(&origin);
    let path = format!("/api/posts?page={page}&size={size}");
    if page == 1 {
        return fetch_public_cached(&origin, token.as_deref(), &path).await;
    }
    edge(&origin, "GET", &path, None, token.as_deref()).await
}

fn fill_post_playback_url(post: &mut Value, playback: &Value) {
    let Some(obj) = post.as_object_mut() else {
        return;
    };
    if obj
        .get("video_url")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return;
    }
    let url = playback
        .get("videos")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find_map(|item| item.get("url").and_then(Value::as_str).filter(|s| !s.is_empty()))
        })
        .or_else(|| {
            playback
                .get("streams")
                .and_then(|s| s.get("main"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            playback
                .get("video_url")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        });
    if let Some(url) = url {
        obj.insert("video_url".into(), json!(url));
    }
}

async fn fetch_post_cached(
    origin: &str,
    token: Option<&str>,
    id: i64,
) -> Result<Value, String> {
    let key: DetailKey = (origin.to_string(), id);
    if let Some(hit) = ttl_get(&POST_CACHE, &key) {
        return Ok(hit);
    }
    let lock = lock_for(&POST_LOCKS, &key);
    let _guard = lock.lock().await;
    if let Some(hit) = ttl_get(&POST_CACHE, &key) {
        return Ok(hit);
    }
    // 吃瓜详情与播放地址分属 Dynamic / Playback 两个加密域，并行拉取可把打开耗时直接减半
    let detail_path = format!("/api/posts/{id}");
    let play_path = format!("/api/posts/{id}/playback");
    let (post_res, play_res) = tokio::join!(
        edge(origin, "GET", &detail_path, None, token),
        edge(origin, "POST", &play_path, Some(json!({})), token),
    );
    let mut post = post_res?;
    if let Ok(playback) = play_res {
        fill_post_playback_url(&mut post, &playback);
    }
    if let Some(url) = post
        .get("video_url")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let lower = url.split('?').next().unwrap_or(url).to_ascii_lowercase();
        if lower.ends_with(".m3u8") {
            crate::media::prefetch_playlist(url.to_string());
        }
    }
    if post.is_object() {
        ttl_put(&POST_CACHE, key, post.clone(), POST_CACHE_TTL, POST_CACHE_MAX);
    }
    Ok(post)
}

#[tauri::command]
pub async fn api_post(state: State<'_, Api>, id: i64) -> Result<Value, String> {
    let origin = base();
    let token = state.session.token(&origin);
    fetch_post_cached(&origin, token.as_deref(), id).await
}

/* ───────────────────────── 详情 / 播放 ───────────────────────── */

pub(crate) async fn fetch_detail_cached(
    origin: &str,
    token: Option<&str>,
    id: i64,
) -> Result<Value, String> {
    let key: DetailKey = (origin.to_string(), id);
    if let Some(hit) = ttl_get(&DETAIL_CACHE, &key) {
        return Ok(hit);
    }
    let lock = lock_for(&DETAIL_LOCKS, &key);
    let _guard = lock.lock().await;
    if let Some(hit) = ttl_get(&DETAIL_CACHE, &key) {
        return Ok(hit);
    }
    let data = edge(origin, "GET", &format!("/api/videos/{id}"), None, token).await?;
    if data.is_object() {
        ttl_put(&DETAIL_CACHE, key, data.clone(), DETAIL_CACHE_TTL, DETAIL_CACHE_MAX);
    }
    Ok(data)
}

#[tauri::command]
pub async fn api_video(state: State<'_, Api>, id: i64) -> Result<Value, String> {
    let origin = base();
    let token = state.session.token(&origin);
    fetch_detail_cached(&origin, token.as_deref(), id).await
}

/// 新版播放接口返回 `streams.{main,hevc,preview}`，旧接口的 `video_url` 现在恒为空串。
/// 这里把新字段回填到 `video_url` / `video_url_hevc`，前端和自检继续按原字段取流。
fn normalize_play_info(info: &mut Value) {
    fn non_empty(v: Option<&Value>) -> Option<String> {
        v.and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }
    let main = non_empty(info.get("streams").and_then(|s| s.get("main")));
    let hevc = non_empty(info.get("streams").and_then(|s| s.get("hevc")));
    let Some(obj) = info.as_object_mut() else { return };
    for (field, stream) in [("video_url", main), ("video_url_hevc", hevc)] {
        if let Some(url) = stream {
            if non_empty(obj.get(field)).is_none() {
                obj.insert(field.into(), json!(url));
            }
        }
    }
}

fn has_play_url(info: &Value) -> bool {
    info.get("video_url")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty())
}

pub(crate) async fn fetch_play_cached(
    origin: &str,
    token: Option<&str>,
    id: i64,
    ep: u32,
) -> Result<Value, String> {
    let key: PlayKey = (origin.to_string(), id, ep);
    if let Some(hit) = ttl_get(&PLAY_CACHE, &key) {
        return Ok(hit);
    }
    let lock = lock_for(&PLAY_LOCKS, &key);
    let _guard = lock.lock().await;
    if let Some(hit) = ttl_get(&PLAY_CACHE, &key) {
        return Ok(hit);
    }

    // 优先走新接口；失败或没有可用地址时再退回旧接口，两者都不行就返回新接口的结果/错误。
    let primary = edge(
        origin,
        "POST",
        &format!("/api/videos/{id}/episodes/{ep}/playback"),
        Some(json!({})),
        token,
    )
    .await
    .map(|mut info| {
        normalize_play_info(&mut info);
        info
    });
    let resolved = if matches!(&primary, Ok(info) if has_play_url(info)) {
        primary
    } else {
        match edge(
            origin,
            "GET",
            &format!("/api/videos/{id}/play?ep={ep}&page_texts=0"),
            None,
            token,
        )
        .await
        {
            Ok(mut legacy) => {
                normalize_play_info(&mut legacy);
                if has_play_url(&legacy) || primary.is_err() {
                    Ok(legacy)
                } else {
                    primary
                }
            }
            Err(_) => primary,
        }
    };

    if let Ok(info) = &resolved {
        if let Some(url) = info.get("video_url").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            // 拿到播放地址即在后台预取 m3u8 清单与首片分片，让 WebView 发起请求时直接命中缓存
            crate::media::prefetch_playlist(url.to_string());
            ttl_put(&PLAY_CACHE, key, info.clone(), PLAY_CACHE_TTL, PLAY_CACHE_MAX);
        }
    }
    resolved
}

#[tauri::command]
pub async fn api_play(state: State<'_, Api>, id: i64, ep: u32) -> Result<Value, String> {
    let origin = base();
    let token = state.session.token(&origin);
    fetch_play_cached(&origin, token.as_deref(), id, ep).await
}

/// 后台静默预热指定视频的播放地址与 HLS 首片（用于短视频流预加载下一条）。
#[tauri::command]
pub async fn api_prefetch_play(state: State<'_, Api>, id: i64, ep: u32) -> Result<(), String> {
    let origin = base();
    let token = state.session.token(&origin);
    spawn_bg(async move {
        let _ = fetch_play_cached(&origin, token.as_deref(), id, ep).await;
    });
    Ok(())
}

/* ───────────────────────── 评论 / 互动 ───────────────────────── */

#[tauri::command]
pub async fn api_comments(
    state: State<'_, Api>,
    id: i64,
    ep: u32,
    page: u32,
    size: u32,
) -> Result<Value, String> {
    state
        .get(&format!(
            "/api/videos/{id}/comments?ep={ep}&page={page}&size={size}"
        ))
        .await
}

#[tauri::command]
pub async fn api_comment_send(
    state: State<'_, Api>,
    id: i64,
    ep: u32,
    text: String,
    reply_id: Option<i64>,
) -> Result<Value, String> {
    let mut body = json!({ "text": text });
    let path = match reply_id {
        Some(rid) if rid > 0 => {
            body["reply_id"] = json!(rid);
            format!("/api/videos/{id}/comments")
        }
        _ => format!("/api/videos/{id}/comments?ep={ep}"),
    };
    state.authed("POST", &path, Some(body)).await
}

#[tauri::command]
pub async fn api_like(state: State<'_, Api>, id: i64, ep: u32, on: bool) -> Result<Value, String> {
    let method = if on { "POST" } else { "DELETE" };
    state
        .authed(method, &format!("/api/videos/{id}/like?ep={ep}"), None)
        .await
}

#[tauri::command]
pub async fn api_collect(state: State<'_, Api>, id: i64, on: bool) -> Result<Value, String> {
    let method = if on { "POST" } else { "DELETE" };
    state
        .authed(method, &format!("/api/videos/{id}/collect"), None)
        .await
}

#[tauri::command]
pub async fn api_follow(state: State<'_, Api>, uid: i64, on: bool) -> Result<Value, String> {
    let method = if on { "POST" } else { "DELETE" };
    state
        .authed(method, &format!("/api/users/{uid}/follow"), None)
        .await
}

/* ───────────────────────── 本地缓存 ───────────────────────── */

#[tauri::command]
pub async fn cache_clear() -> Result<(), String> {
    crate::media::clear_caches();
    clear_api_caches();
    Ok(())
}

/* ───────────────────────── 吃瓜帖子互动 ───────────────────────── */

#[tauri::command]
pub async fn api_post_like(state: State<'_, Api>, id: i64, on: bool) -> Result<Value, String> {
    let method = if on { "POST" } else { "DELETE" };
    state
        .authed(method, &format!("/api/posts/{id}/like"), None)
        .await
}

#[tauri::command]
pub async fn api_post_collect(state: State<'_, Api>, id: i64, on: bool) -> Result<Value, String> {
    let method = if on { "POST" } else { "DELETE" };
    state
        .authed(method, &format!("/api/posts/{id}/collect"), None)
        .await
}

#[tauri::command]
pub async fn api_post_comments(
    state: State<'_, Api>,
    id: i64,
    page: u32,
    size: u32,
) -> Result<Value, String> {
    state
        .get(&format!("/api/posts/{id}/comments?page={page}&size={size}"))
        .await
}
#[cfg(test)]
mod tests {
    use super::{category_path, fill_post_playback_url, has_play_url, is_newer, normalize_play_info};
    use serde_json::{json, Value};

    #[test]
    fn category_routes_map_special_channels_and_slugs() {
        assert_eq!(
            category_path("ai-duanju", 1, 8),
            "/api/videos/category/ai-duanju?page=1&size=8"
        );
        assert_eq!(
            category_path("sort:new", 2, 20),
            "/api/videos/sort/new?page=2&size=20"
        );
        assert_eq!(
            category_path("hot-window", 1, 8),
            "/api/videos?page=1&size=8&sort=hot_window"
        );
        assert_eq!(
            category_path("long", 1, 10),
            "/api/videos/long?page=1&size=10"
        );
    }

    #[test]
    fn post_playback_backfills_missing_video_url() {
        let mut post = json!({"id": 65, "title": "demo"});
        let playback = json!({"videos": [{"index": 0, "url": "https://cdn.example/p.m3u8"}]});
        fill_post_playback_url(&mut post, &playback);
        assert_eq!(post["video_url"], "https://cdn.example/p.m3u8");

        let mut keep = json!({"id": 66, "video_url": "https://old.example/a.m3u8"});
        fill_post_playback_url(&mut keep, &playback);
        assert_eq!(keep["video_url"], "https://old.example/a.m3u8");
    }

    #[test]
    fn new_playback_streams_fill_legacy_url_fields() {
        let mut info = json!({
            "video_url": "",
            "streams": {"main": "https://x/main.m3u8", "hevc": "https://x/hevc.m3u8", "preview": "https://x/p.m3u8"}
        });
        normalize_play_info(&mut info);
        assert_eq!(info["video_url"], "https://x/main.m3u8");
        assert_eq!(info["video_url_hevc"], "https://x/hevc.m3u8");
        assert!(has_play_url(&info));
    }

    #[test]
    fn existing_video_url_is_kept_and_empty_streams_stay_empty() {
        let mut keep = json!({"video_url": "https://old/a.m3u8", "streams": {"main": "https://x/main.m3u8"}});
        normalize_play_info(&mut keep);
        assert_eq!(keep["video_url"], "https://old/a.m3u8");

        let mut empty = json!({"video_url": "", "streams": {"main": ""}});
        normalize_play_info(&mut empty);
        assert!(!has_play_url(&empty));
        assert!(!has_play_url(&json!({"id": 1})));
    }

    #[test]
    fn frontend_cannot_bypass_url_policy_with_opener_commands() {
        let capability: Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        for permission in capability["permissions"].as_array().unwrap() {
            let name = permission
                .as_str()
                .or_else(|| permission["identifier"].as_str())
                .unwrap();
            assert!(
                !name.starts_with("opener:"),
                "frontend opener command exposed: {name}"
            );
        }
    }

    #[test]
    fn external_links_are_urls_not_shell_commands() {
        for raw in [
            "https://example.com/|calc.exe",
            "https://example.com/?a=1&b=2",
            "https://example.com/%25PATH%25",
            "https://example.com/%VAR%",
        ] {
            assert!(crate::network_policy::parse_target(raw).is_ok());
        }
        for raw in [
            "file:///etc/passwd",
            "mailto:user@example.com",
            "tel:123",
            "data:text/html,test",
            "javascript:alert(1)",
            "https://example.com/\0cmd",
            "https://user:password@example.com/",
        ] {
            assert!(crate::network_policy::parse_target(raw).is_err());
        }
    }

    #[test]
    fn compares_versions() {
        assert!(is_newer("v1.0.2", "1.0.1"));
        assert!(is_newer("v1.1", "1.0.9"));
        assert!(is_newer("1.0.10", "1.0.9"));
        assert!(!is_newer("v1.0.1", "1.0.1"));
        assert!(!is_newer("v0.9.9", "1.0.1"));
        assert!(!is_newer("", "1.0.1"));
    }
}
