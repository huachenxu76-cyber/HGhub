
#[cfg(test)]
mod fixture_https {
    // Only the initial, anonymous home request in this isolated Linux test uses
    // the loopback TLS server. The production recovery, policy and all alternate
    // HTTPS requests are unchanged. Never send a token or request body here.
    use super::*;
    use std::sync::atomic::{AtomicUsize,Ordering};
    static REJECTIONS: AtomicUsize = AtomicUsize::new(0);

    pub(super) async fn primary(origin:&str,method:&str,path:&str,body:Option<Value>,token:Option<&str>) -> Result<Value,String> {
        assert!(origin==crate::net::DEFAULT_BASE && method=="GET" && path=="/api/videos?page=1&size=10");
        assert!(token.is_none() && body.is_none());
        let error=reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(3))
            .build().unwrap().get("https://127.0.0.1:18443/")
            .send().await.expect_err("untrusted localhost certificate was accepted");
        let cause=crate::net::err_text(&error);
        assert!(crate::net::certificate_error(&cause));
        REJECTIONS.fetch_add(1,Ordering::Relaxed);
        Err(cause)
    }

    #[tokio::test]
    #[ignore]
    async fn untrusted_certificate_and_verified_guest_route() {
        assert!(crate::network_policy::strict_security());
        let app=Api::new();
        assert!(app.is_guest() && base()==crate::net::DEFAULT_BASE);
        let page=app.first_page(10).await.ok().expect("recovery failed");
        assert_eq!(REJECTIONS.load(Ordering::Relaxed),1);
        assert!(page["auto_switched"]==true && crate::home::guest_only(&base()));
        assert!(app.is_guest() && crate::network_policy::strict_security());
        let first=page["items"][0]["id"].as_i64().unwrap();
        let detail=app.get(&format!("/api/videos/{first}")).await.ok().expect("follow-up detail failed");
        assert!(detail["id"]==first && detail["episodes"].as_array().is_some_and(|a|!a.is_empty()));
        println!("report genuine untrusted localhost TLS certificate rejected; anonymous production fallback, live page and matching follow-up detail verified");
    }
}
