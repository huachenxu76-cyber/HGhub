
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
                    if !category_only || ["category", "categories", "category_id", "cat_id", "cat", "cat_code", "category_name", "category_route", "category_code", "channel", "channel_name", "channel_id", "topic", "topic_name", "tags", "tag_list"].contains(&k.as_str()) {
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
        for term in ["首页", "短剧", "AI换脸", "AI魔改", "换脸", "魔改"] {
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
            let count = value["items"].as_array().map(|items| {
                classify(&value["items"], true, &mut labels);
                items.len()
            });
            let total = value["pagination"]["total"].as_u64();
            let has_ids = value["items"].as_array().map(|a| a.iter().filter(|r| {
                ["cat_id","category_id"].into_iter().any(|k| matches!(r[k].as_u64(), Some(26 | 27)))
            }).count());
            println!("report {term} items={count:?} total={total:?} legacy_category_ids={has_ids:?} labels={labels:?} all={all:?}");
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }
}
