//! Recovery for the anonymous first page only. Preserve TLS, DNS and origin checks.
use crate::{net, network_policy};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Duration;

const ROUTES: &str = include_str!("guest_routes.txt");
const ALLOWED: &str = include_str!("../../ci/guest_routes.sha256");

pub(crate) fn guest_only(origin: &str) -> bool {
    if !origin.starts_with("https://") || net::normalize_base(origin).as_deref() != Some(origin) {
        return false;
    }
    let digest = format!("{:x}", Sha256::digest(origin.as_bytes()));
    ALLOWED.lines().any(|s| s == digest)
}

pub(crate) fn recognized(origin: &str) -> bool {
    net::trusted_auth_origin(origin) || guest_only(origin)
}

fn candidates(current: &str) -> Vec<&'static str> {
    // No automatic requests to new addresses supplied by a remote page at run time.
    std::iter::once(net::DEFAULT_BASE)
        .chain(ROUTES.lines().filter(|s| guest_only(s)))
        .filter(|s| *s != current)
        .take(3)
        .collect()
}

fn recoverable(error: &str) -> bool {
    if let Some(status) = error.strip_prefix("HTTP ") {
        return matches!(status.split_whitespace().next(), Some("408" | "500" | "502" | "503" | "504"));
    }
    if matches!(crate::playback_log::error_kind(error),
        "https_downgrade_denied" | "private_address_denied" | "target_policy_denied" | "redirect_error") {
        return false;
    }
    let lower = error.to_ascii_lowercase();
    net::certificate_error(error) || error.contains("超时") ||
        ["dns", "timed out", "timeout", "error sending request", "connection refused",
         "connection reset", "client error (connect)", "network is unreachable", "网络连接已更新"]
            .iter().any(|part| lower.contains(*part))
}

fn card_id(page: &Value) -> Option<i64> {
    let first = page["items"].as_array()?.first()?;
    for field in ["title", "cover"] {
        if first[field].as_str()?.trim().is_empty() { return None; }
    }
    first["id"].as_i64().filter(|n| *n > 0)
}

fn detail_ok(id: i64, data: &Value) -> bool {
    data["id"].as_i64() == Some(id)
        && data["episodes"].as_array().is_some_and(|rows| !rows.is_empty())
}

async fn guest_page(origin: &'static str, size: u32) -> Option<Value> {
    let path = format!("/api/videos?page=1&size={size}");
    let page = net::edge(origin, "GET", &path, None, None).await.ok()?;
    let id = card_id(&page)?;
    let detail = net::edge(origin, "GET", &format!("/api/videos/{id}"), None, None).await.ok()?;
    detail_ok(id, &detail).then_some(page)
}

async fn first_valid<F, Fut>(
    origins: Vec<&'static str>, probe: F, budget: Duration,
) -> Option<(&'static str, Value)>
where
    F: Fn(&'static str) -> Fut,
    Fut: std::future::Future<Output=Option<Value>> + Send + 'static,
{
    let mut pending = tokio::task::JoinSet::new();
    for origin in origins {
        let future = probe(origin);
        pending.spawn(async move { (origin, future.await) });
    }
    tokio::time::timeout(budget, async {
        while let Some(outcome) = pending.join_next().await {
            if let Ok((origin, Some(page))) = outcome {
                if card_id(&page).is_some() { return Some((origin, page)); }
            }
        }
        None
    }).await.ok().flatten()
    // Dropping JoinSet cancels any unfinished requests.
}

pub(crate) async fn recover(current: &str, size: u32, cause: &str) -> Option<(&'static str,Value)> {
    if !network_policy::strict_security() || !recognized(current) || !recoverable(cause) {
        return None;
    }
    first_valid(candidates(current), |origin| guest_page(origin, size),Duration::from_secs(9)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const CERT: &str = "error sending request for url (https://fixture.invalid/) ← client error (Connect) ← invalid peer certificate: Other(OtherError)";

    #[test]
    fn screenshot_error_and_policy_boundaries() {
        for allowed in [CERT, "DNS 解析超时", "connection reset", "HTTP 503 Service Unavailable"] {
            assert!(recoverable(allowed));
        }
        for denied in ["401", "HTTP 403 Forbidden", "HTTP 410 Gone", "HTTP 429 Too Many Requests",
            "HTTP 404 Not Found", "HTTP 403 invalid peer certificate", "禁止访问普通内网", "禁止 HTTPS 降级",
            "重定向次数超过限制", "内容已下线"] {
            assert!(!recoverable(denied));
        }
        assert!(!recognized("https://other.invalid"));
        assert!(!recognized("http://127.0.0.1"));
        assert!(!guest_only(net::DEFAULT_BASE));
        assert_eq!(card_id(&json!({"items":[]})),None);
        assert!(!detail_ok(7,&json!({"id":8,"episodes":[{}]})));
        assert!(!detail_ok(7,&json!({"id":7,"episodes":[]})));
    }

    #[tokio::test]
    async fn only_usable_pages_win() {
        let found=first_valid(vec!["empty","failed","valid"],|origin|async move{
            match origin {
                "valid"=>Some(json!({"items":[{"id":42,"title":"test","cover":"test"}]})),
                "empty"=>Some(json!({"items":[]})),
                _=>None,
            }
        },Duration::from_secs(1)).await.unwrap();
        assert_eq!(found.0,"valid");
        assert!(first_valid(vec!["slow"], |_|async {std::future::pending().await},
            Duration::from_millis(15)).await.is_none());
    }

    #[tokio::test]
    #[ignore]
    async fn live_guest_recovery() {
        let backup=candidates(net::DEFAULT_BASE);
        assert!(backup.len()>=2);
        assert!(backup.iter().all(|s| !net::trusted_auth_origin(s)));
        let (origin, page) = recover(net::DEFAULT_BASE,10,CERT).await.expect("no verified backup");
        assert!(guest_only(origin));
        assert!(card_id(&page).is_some());
        println!("report simulated primary TLS rejection, live guest HTTPS feed and detail OK, {} routes",backup.len());
    }
}
