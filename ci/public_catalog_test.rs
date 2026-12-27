
// Run in the test checkout only. Report aggregate counts, never raw search results.
#[cfg(test)]
mod catalog_check {
    use serde_json::Value;
    fn classify(v: &Value, category_only: bool, count: &mut [usize; 4]) {
        match v {
            Value::Array(values) => {
                for x in values {
                    classify(x, category_only, count);
                }
            }
            Value::Object(map) => {
                for (k, x) in map {
                    if !category_only || ["category", "categories", "cate_name", "cate_id", "cate_code", "cate", "tag_links", "category_id", "cat_id", "cat", "cat_code", "category_name", "category_route", "category_code", "channel", "channel_name", "channel_id", "topic", "topic_name", "tags", "tag_list"].contains(&k.as_str()) {
                        classify(x, false, count);
                    }
                }
            }
            Value::String(s) => {
                let normalized = s.replace(' ', "").to_lowercase();
                for (i, (code, name)) in [("ai-huanlian", "换脸"), ("ai-mogai", "魔改")].into_iter().enumerate() {
                    if normalized == code || normalized == name || normalized == format!("ai{name}") {
                        count[i] += 1;
                    }
                    if normalized.contains(code) || normalized.contains(name) {
                        count[i + 2] += 1;
                    }
                }
            }
            _ => {}
        }
    }

    #[tokio::test]
    #[ignore]
    async fn public_discovery() {
        let api = super::Api::new();
        use std::collections::BTreeSet;
        let mut common = BTreeSet::new();
        let mut baseline = BTreeSet::new();
        let mut prior = BTreeSet::new();
        for term in ["首页", "短剧", "AI", "AI换脸", "AI魔改", "换脸", "魔改"] {
            let query = url::form_urlencoded::byte_serialize(term.as_bytes()).collect::<String>();
            let path = if term == "首页" {
                "/api/home".to_string()
            } else {
                format!("/api/search?q={query}&page=1&size=20")
            };
            let value = match api.get(&path).await {
                Ok(v) => v,
                Err(e) => {
                    println!("report {term} request_failed 410={}", e.contains("410"));
                    continue;
                }
            };
            let mut labels = [0; 4];
            let mut all = [0; 4];
            classify(&value, false, &mut all);
            let Some(first_page) = value["items"].as_array() else {
                println!("report {term} no items array all={all:?}");
                continue;
            };
            let total = value["pagination"]["total"].as_u64();
            let pages = value["pagination"]["pages"].as_u64().unwrap_or(1);
            let mut cards = first_page.clone();
            for p in 2..=pages.min(3) {
                let next_path = format!("/api/search?q={query}&page={p}&size=20");
                tokio::time::sleep(std::time::Duration::from_millis(450)).await;
                let next = api.get(&next_path).await.expect("search pagination failed");
                cards.extend(next["items"].as_array().expect("page without items").iter().cloned());
            }
            let mut ids = BTreeSet::new();
            let mut hits = [0; 2];
            let mut claimed = 0;
            let mut detail_count = 0;
            let mut detail_claimed = 0;
            let mut detail_labels = [0; 4];
            let mut details_ready = 0;
            let mut exact_ids = 0;
            let mut kinds = [0; 3];
            for item in &cards {
                let Some(id) = item["id"].as_u64() else {continue};
                if id == 0 || !ids.insert(id) {continue;}
                classify(item, true, &mut labels);
                if ["cat_id","category_id","cate_id","channel_id"].into_iter().any(|k| matches!(item[k].as_u64(), Some(26 | 27))) {
                    exact_ids += 1;
                }
                if ["cat_id","category_id","cate_id","channel_id","cat_code","category","cate_name","category_name","channel"].into_iter().any(|k| !item[k].is_null()) {
                    claimed += 1;
                }
                for (n, keyword) in ["换脸", "魔改"].into_iter().enumerate() {
                    if ["title","description","tags"].into_iter().any(|k| item[k].to_string().contains(keyword)) {
                        hits[n] += 1;
                    }
                }
                if matches!(term, "换脸" | "魔改") && detail_count < 5 {
                    detail_count += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(450)).await;
                    let Ok(detail) = api.get(&format!("/api/videos/{id}")).await else {continue;};
                    if detail["id"].as_u64() != Some(id) {continue;}
                    if detail["episodes"].as_array().is_some_and(|xs| !xs.is_empty()) {details_ready += 1;}
                    if ["cat_id","category_id","cate_id","channel_id","cat_code","category","cate_name","category_name","channel"].into_iter().any(|k| !detail[k].is_null()) {
                        detail_claimed += 1;
                    }
                    for (i,key) in ["title","description","tags"].into_iter().enumerate() {
                        if detail[key].to_string().contains(term) { kinds[i]+=1; }
                    }
                    classify(&detail,true,&mut detail_labels);
                }
            }
            if term == "AI" { baseline = ids.clone(); }
            if term == "AI换脸" { prior = ids.clone(); }
            if term == "AI魔改" { common = prior.intersection(&ids).copied().collect(); }
            let overlap = ids.intersection(&baseline).count();
            println!("report search {term} total={total:?} unique={} shared_with_AI={overlap} specific_word_hits={hits:?} category_present={claimed} legacy_ids={exact_ids} labels={labels:?}",ids.len());
            if detail_count > 0 {
                println!("report details {term} checked={detail_count} episodes={details_ready} category_present={detail_claimed} title_description_tags={kinds:?} labels={detail_labels:?}");
            }
            tokio::time::sleep(std::time::Duration::from_millis(450)).await;
        }
        println!("report overlap between both full channel names {}", common.len());
        for kind in ["hot","recommend","potential"] {
            if let Ok(ranks) = api.get(&format!("/api/ranks/{kind}")).await {
                let mut labels = [0; 4];
                classify(&ranks["items"],true,&mut labels);
                let names = ranks["items"].as_array().map(|a| a.iter().filter(|r| r["cate_name"].is_string()).count());
                println!("report ranks {kind} named_categories={names:?} labels={labels:?}");
            }
        }
    }
}
