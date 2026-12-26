//! 线路（数据源）：固定线路 + 地址发布页上的镜像线路。
//!
//! 上游只是域名在变，请求链路与数据模型完全一致，所以「切线路」等价于换 `net::base()`。
//! 镜像地址来自 <https://huangguoai.pages.dev/>：那个页面本身是空壳，真正的清单在
//! `publish.js` 里（`var urls` 域名数组 + `var subdomains` 子域数组，页面自己随机拼）。

use serde_json::{json, Value};
use std::time::{Duration, Instant};

/// 固定线路：写死在客户端里，不依赖任何外部页面。
pub const FIXED: [(&str, &str); 2] = [
    ("固定线路 1", "https://huangguoai.com"),
    ("固定线路 2", "https://huangguoai.ai"),
];

const PUBLISH_PAGE: &str = "https://huangguoai.pages.dev/";
/// 镜像列表上限（子域 × 域名是笛卡尔积，界面只展示这么多）
const MIRROR_MAX: usize = 60;
/// 手动检测只允许内置站点和本次运行已从原发布页读到的镜像。
static PUBLISHED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub fn fixed() -> Value {
    json!(FIXED
        .iter()
        .map(|(name, url)| json!({ "name": name, "url": url }))
        .collect::<Vec<_>>())
}

/// 用户打开线路面板，或游客首页的内置线路均不可用时，读取发布页。
pub async fn mirrors() -> Result<Value, String> {
    let html = get_text(PUBLISH_PAGE).await?;
    let js_rel = script_src(&html).unwrap_or_else(|| "publish.js".to_string());
    let js_url = absolute(PUBLISH_PAGE, &js_rel);
    let js = get_text(&js_url).await?;

    let domains = js_array(&js, "var urls");
    let subs = js_array(&js, "var subdomains");
    if domains.is_empty() {
        return Err("地址发布页格式有变化：没找到镜像域名".to_string());
    }

    let mut items: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    'outer: for domain in domains {
        let domain = domain.trim_end_matches('/').to_string();
        if domain.is_empty() {
            continue;
        }
        let hosts: Vec<String> = if subs.is_empty() {
            vec![domain.clone()]
        } else {
            subs.iter().map(|s| format!("{s}.{domain}")).collect()
        };
        for host in hosts {
            if !seen.insert(host.clone()) {
                continue;
            }
            items.push(json!({ "url": format!("https://{host}"), "host": host }));
            if items.len() >= MIRROR_MAX {
                break 'outer;
            }
        }
    }
    if items.is_empty() {
        return Err("地址发布页里没有可用的镜像地址".to_string());
    }

    if let Ok(mut published) = PUBLISHED.lock() {
        *published = items.iter()
            .filter_map(|row| row["url"].as_str().and_then(crate::net::normalize_base))
            .collect();
    }
    Ok(json!({ "source": PUBLISH_PAGE, "script": js_url, "items": items }))
}

fn probe_targets(urls: &[String], published: &[String]) -> Option<Vec<String>> {
    if urls.is_empty() || urls.len() > FIXED.len() {
        return None;
    }
    let mut targets = Vec::new();
    for raw in urls {
        let addr = crate::net::normalize_base(raw)?;
        let parsed = crate::network_policy::parse_target_with_mode(&addr, true).ok()?;
        if parsed.domain().is_none() || parsed.port().is_some() || targets.contains(&addr) {
            return None;
        }
        if !FIXED.iter().any(|&(_, host)| host == addr.as_str())
            && !(urls.len() == 1 && published.contains(&addr))
        {
            return None;
        }
        targets.push(addr);
    }
    Some(targets)
}

/// 和首页使用同一接口与校验，不以网页根目录的状态码判断可用性。
/// 可手动检测两条固定线路，镜像每次仅允许用户选中的一条。检测不触发换线。
pub async fn probe(urls: Vec<String>) -> Value {
    let targets = PUBLISHED.lock().ok().and_then(|p| probe_targets(&urls, &p));
    let Some(targets) = targets else { return json!([]) };
    let mut out = Vec::new();
    for (url, origin) in urls.into_iter().zip(targets) {
        let started = Instant::now();
        let result = crate::api::feed_once(&origin, "/api/videos?page=1&size=10").await;
        let ms = started.elapsed().as_millis() as u64;
        let row = match result {
            Ok(_) => json!({ "url": url, "ok": true, "ms": ms }),
            Err(e) => {
                let status = e.strip_prefix("HTTP ")
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(|s| s.parse::<u16>().ok());
                json!({ "url": url, "ok": false, "ms": ms, "status": status, "error": "未取得有效首页数据" })
            }
        };
        out.push(row);
    }
    json!(out)
}

async fn get_text(url: &str) -> Result<String, String> {
    let resp = crate::net::get(url, Duration::from_secs(12), None, None).await?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    resp.text().await.map_err(|e| crate::net::err_text(&e))
}

/// 从 HTML 里挑出脚本地址（发布页只有一个 `publish.js?<版本>`）。
fn script_src(html: &str) -> Option<String> {
    let mut rest = html;
    while let Some(i) = rest.find("src=\"") {
        let after = &rest[i + 5..];
        let end = after.find('"')?;
        let candidate = &after[..end];
        if candidate.contains(".js") {
            return Some(candidate.to_string());
        }
        rest = &after[end..];
    }
    None
}

fn absolute(base: &str, rel: &str) -> String {
    if rel.starts_with("http://") || rel.starts_with("https://") {
        return rel.to_string();
    }
    let origin = url::Url::parse(base)
        .ok()
        .map(|u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default()));
    match origin {
        Some(o) if rel.starts_with('/') => format!("{o}{rel}"),
        Some(o) => format!("{o}/{rel}"),
        None => rel.to_string(),
    }
}

/// 取 JS 里 `var <name> = [ ... ]` 的字符串数组（去掉行尾 `//` 注释，但保留字符串里的 `//`）。
fn js_array(src: &str, decl: &str) -> Vec<String> {
    let Some(at) = src.find(decl) else {
        return Vec::new();
    };
    let rest = &src[at..];
    let Some(open) = rest.find('[') else {
        return Vec::new();
    };
    let Some(close) = rest[open..].find(']') else {
        return Vec::new();
    };
    strip_line_comments(&rest[open + 1..open + close])
        .split(',')
        .map(|raw| {
            raw.trim()
                .trim_matches(|c: char| c == '\'' || c == '"')
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

/// 去掉 `//` 行尾注释（引号内的 `//` 是 URL，不能动）。
fn strip_line_comments(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut quote: Option<char> = None;
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                out.push(c);
                if c == q {
                    quote = None;
                }
            }
            None => {
                if c == '\'' || c == '"' {
                    quote = Some(c);
                    out.push(c);
                } else if c == '/' && chars.peek() == Some(&'/') {
                    for n in chars.by_ref() {
                        if n == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                } else {
                    out.push(c);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
var subdomains = [
    'thu',  // 清华
    'pku',  // 北大
];
var urls=[
	'xxbgwypx.cc/',
];
var otherUrls = [
	'https://huangguoai.pages.dev',
];
var foreverUrls = [
	  'https://huangguoai.com',
	JumpPage,
	'https://huangguoai.ai',
];
"#;

    #[test]
    fn probe_limits_fixed_and_published_routes() {
        let fixed: Vec<String> = FIXED.iter().map(|&(_, v)| v.to_string()).collect();
        let mirrors = vec!["https://one.example".to_owned(), "https://two.example".to_owned()];
        assert_eq!(probe_targets(&fixed, &mirrors), Some(fixed.clone()));
        assert_eq!(probe_targets(&mirrors[..1], &mirrors), Some(mirrors[..1].to_vec()));
        assert!(probe_targets(&mirrors, &mirrors).is_none());
        assert!(probe_targets(&mirrors[..1], &[]).is_none());
        for url in ["http://one.example", "https://127.0.0.1", "https://one.example/path"] {
            let input = vec![url.to_owned()];
            assert!(probe_targets(&input, &input).is_none());
        }
    }

    #[test]
    fn parses_publish_js_arrays() {
        assert_eq!(js_array(SAMPLE, "var urls"), vec!["xxbgwypx.cc/"]);
        assert_eq!(js_array(SAMPLE, "var subdomains"), vec!["thu", "pku"]);
        assert_eq!(
            js_array(SAMPLE, "var foreverUrls"),
            vec![
                "https://huangguoai.com",
                "JumpPage",
                "https://huangguoai.ai"
            ]
        );
    }

    #[test]
    fn resolves_relative_script() {
        assert_eq!(
            absolute("https://huangguoai.pages.dev/", "publish.js?20261103-2"),
            "https://huangguoai.pages.dev/publish.js?20261103-2"
        );
        assert_eq!(
            absolute("https://huangguoai.pages.dev/", "/a/b.js"),
            "https://huangguoai.pages.dev/a/b.js"
        );
    }

    #[test]
    fn picks_script_src() {
        let html = r#"<link rel="stylesheet" href="publish.css?1" /><script type="text/javascript" src="publish.js?20261103-2"></script>"#;
        assert_eq!(script_src(html).as_deref(), Some("publish.js?20261103-2"));
    }

    /// 手动跑：`cargo test --lib -- --ignored lines::tests::mirrors_live -- --nocapture`
    #[tokio::test]
    #[ignore = "联网测试：请求上游镜像列表，手动用 --ignored 运行"]
    async fn mirrors_live() {
        match mirrors().await {
            Ok(v) => println!("{}", serde_json::to_string_pretty(&v).expect("json")),
            Err(e) => panic!("mirrors failed: {e}"),
        }
    }

    /// 手动跑：`cargo test --lib -- --ignored lines::tests::probe_live -- --nocapture`
    #[tokio::test]
    #[ignore = "联网测试：探测上游线路连通性，手动用 --ignored 运行"]
    async fn probe_live() {
        let urls = FIXED.iter().map(|&(_, v)| v.to_string()).collect();
        let rows = probe(urls).await;
        let rows = rows.as_array().expect("probe results");
        assert_eq!(rows.len(), FIXED.len());
        for (index, row) in rows.iter().enumerate() {
            println!("fixed {} ok={} status={} ms={}", index + 1, row["ok"], row["status"], row["ms"]);
        }
    }
}
