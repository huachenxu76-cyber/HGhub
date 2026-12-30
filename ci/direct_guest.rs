
#[cfg(test)]
mod route_guest_ci {
    use super::*;
    use sha2::{Digest, Sha256};

    #[tokio::test]
    #[ignore]
    async fn published_guest_status() {
        assert!(crate::network_policy::strict_security());
        let mut addresses: Vec<_> = FIXED.iter().map(|(_, s)| s.to_string()).collect();
        match mirrors().await {
            Ok(rows) => {
                let mut groups = std::collections::HashSet::new();
                let rows=rows["items"].as_array().unwrap();
                println!("report published candidates {}",rows.len());
                for item in rows {
                    let Some(origin) = item["url"].as_str().and_then(crate::net::normalize_base) else { continue };
                    let Ok(parsed) = url::Url::parse(&origin) else { continue };
                    let Some(url::Host::Domain(host))=parsed.host() else { continue };
                    if parsed.port().is_some() || addresses.contains(&origin) { continue; }
                    let group=host.rsplit('.').take(2).collect::<Vec<_>>().join(".");
                    if !groups.insert(group) { continue; }
                    addresses.push(origin);
                    if addresses.len() >= 6 {break;}
                }
            }
            Err(e)=>println!("report publisher failed {}",crate::playback_log::error_kind(&e)),
        }
        let mut approved=Vec::new();
        let mut reference=std::collections::HashSet::new();
        for (n,origin) in addresses.iter().enumerate() {
            let fetch=|path: String| async move {
                tokio::time::timeout(Duration::from_secs(9), crate::net::edge(origin,"GET",&path,None,None)).await
                    .unwrap_or_else(|_| Err("超时".to_string()))
            };
            let result=fetch("/api/videos?page=1&size=10".into()).await;
            let mut overlap=0;
            let mut valid=0;
            let mut detail_ok=false;
            let mut status="no cards";
            if let Ok(v)=&result {
                if let Some(rows)=v["items"].as_array() {
                    let ids:Vec<_>=rows.iter().filter(|r|r["title"].is_string() && r["cover"].is_string()).filter_map(|r|r["id"].as_i64()).filter(|i| *i>0).collect();
                    valid=ids.len();
                    if n==0 {reference.extend(ids.iter().copied());}
                    overlap=ids.iter().filter(|i| reference.contains(*i)).count();
                    if let Some(id)=ids.first().filter(|_|overlap>=5) {
                        if let Ok(d)=fetch(format!("/api/videos/{id}")).await {
                            detail_ok=d["id"].as_i64()==Some(*id) && d["episodes"].as_array().is_some_and(|a|!a.is_empty());
                        }
                    }
                    status="received";
                }
            } else if let Err(e)=&result {
                status=crate::playback_log::error_kind(e);
            }
            let hash=format!("{:x}", Sha256::digest(origin.as_bytes()));
            println!("report client route {} {} cards {} matching {} detail {} fingerprint {}",n+1,status,valid,overlap,detail_ok,hash);
            if n>=2 && detail_ok && overlap>=5 {approved.push(origin.to_string());}
        }
        println!("report usable guest alternatives {}",approved.len());
    }
}
