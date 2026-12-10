use crate::mcp::{McpService, ToolFuture, ToolSpec};
use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;

const UA: &str = "Mozilla/5.0 (pipeline-search-mcp-rust)";

fn strip_html(raw: &str) -> String {
    static SCRIPT_STYLE_RE: OnceLock<Regex> = OnceLock::new();
    static TAG_RE: OnceLock<Regex> = OnceLock::new();
    static WS_RE: OnceLock<Regex> = OnceLock::new();

    let ss_re = SCRIPT_STYLE_RE
        .get_or_init(|| Regex::new(r"(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)>").unwrap());
    let tag_re = TAG_RE.get_or_init(|| Regex::new(r"(?s)<[^>]+>").unwrap());
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"\s+").unwrap());

    let no_ss = ss_re.replace_all(raw, " ");
    let no_tags = tag_re.replace_all(&no_ss, " ");
    let decoded = no_tags
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ");
    ws_re.replace_all(&decoded, " ").trim().to_string()
}

#[derive(Clone)]
pub struct SearchService {
    searxng_base: String,
    default_max_results: usize,
    default_fetch_chars: usize,
    client: reqwest::Client,
}

impl SearchService {
    pub fn from_env() -> Self {
        let searxng_base = std::env::var("SEARXNG_BASE")
            .unwrap_or_else(|_| "http://searxng:8080".to_string())
            .trim_end_matches('/')
            .to_string();
        let default_max_results: usize = std::env::var("SEARCH_MAX_RESULTS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(8);
        let default_fetch_chars: usize = std::env::var("FETCH_MAX_CHARS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(6000);
        let timeout_secs: u64 = std::env::var("HTTP_TIMEOUT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(30);

        let client = reqwest::Client::builder()
            .user_agent(UA)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(timeout_secs))
            .build()
            .expect("failed to build search client");

        Self {
            searxng_base,
            default_max_results,
            default_fetch_chars,
            client,
        }
    }
}

impl McpService for SearchService {
    fn server_name(&self) -> &'static str {
        "search"
    }

    fn tools(&self) -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: "web_search",
                description: "Search the web via self-hosted SearXNG and return ranked results (title, url, snippet).",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "max_results": { "type": "integer", "default": 8 }
                    },
                    "required": ["query"]
                }),
            },
            ToolSpec {
                name: "fetch_url",
                description: "Fetch a URL and return its text (HTML tags stripped, truncated).",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "url": { "type": "string" },
                        "max_chars": { "type": "integer", "default": 6000 }
                    },
                    "required": ["url"]
                }),
            },
        ]
    }

    fn call_tool(&self, name: &str, args: Value) -> ToolFuture {
        let this = self.clone();
        let tool_name = name.to_string();
        Box::pin(async move {
            match tool_name.as_str() {
                "web_search" => {
                    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if query.is_empty() {
                        return json!({"error": "query is required"});
                    }
                    let n = args
                        .get("max_results")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as usize)
                        .unwrap_or(this.default_max_results)
                        .clamp(1, 20);

                    let url = format!("{}/search", this.searxng_base);
                    let resp = match this
                        .client
                        .get(&url)
                        .query(&[("q", query), ("format", "json")])
                        .send()
                        .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            return json!({
                                "error": format!("request error: {e}"),
                                "hint": format!("is SearXNG up at {} with json format enabled?", this.searxng_base)
                            })
                        }
                    };
                    if !resp.status().is_success() {
                        return json!({"error": format!("SearXNG HTTP {}", resp.status())});
                    }
                    let data: Value = match resp.json().await {
                        Ok(v) => v,
                        Err(e) => return json!({"error": format!("invalid SearXNG JSON: {e}")}),
                    };
                    let results: Vec<Value> = data
                        .get("results")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .take(n)
                                .map(|it| {
                                    let snip: String = it
                                        .get("content")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .chars()
                                        .take(300)
                                        .collect();
                                    json!({
                                        "title": it.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                                        "url": it.get("url").and_then(|v| v.as_str()).unwrap_or(""),
                                        "snippet": snip,
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    json!({ "query": query, "count": results.len(), "results": results })
                }
                "fetch_url" => {
                    let u = args.get("url").and_then(|v| v.as_str()).unwrap_or("").trim();
                    if u.is_empty() {
                        return json!({"error": "url is required"});
                    }
                    if !u.starts_with("http://") && !u.starts_with("https://") {
                        return json!({"error": "url must start with http:// or https://"});
                    }
                    let lim = args
                        .get("max_chars")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as usize)
                        .unwrap_or(this.default_fetch_chars)
                        .clamp(500, 20000);

                    let resp = match this.client.get(u).send().await {
                        Ok(r) => r,
                        Err(e) => return json!({"error": format!("fetch error: {e}")}),
                    };
                    let status = resp.status().as_u16();
                    let ctype = resp
                        .headers()
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    if status >= 400 {
                        return json!({"error": format!("HTTP {status}"), "url": u});
                    }
                    let raw = resp.text().await.unwrap_or_default();
                    let body = if ctype.to_ascii_lowercase().contains("html") {
                        strip_html(&raw)
                    } else {
                        raw
                    };
                    let char_count = body.chars().count();
                    let content: String = body.chars().take(lim).collect();
                    json!({
                        "url": u,
                        "status": status,
                        "content_type": ctype,
                        "truncated": char_count > lim,
                        "content": content,
                    })
                }
                _ => json!({"error": format!("unknown tool: {tool_name}")}),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_html() {
        let html = "<html><head><script>alert(1)</script><style>body{}</style></head><body><h1>Title &amp; Demo</h1><p>Hello   World</p></body></html>";
        assert_eq!(strip_html(html), "Title & Demo Hello World");
    }
}
