mod config;
mod router;

use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use config::GatewayConfig;
use futures::StreamExt;
use router::GatewayState;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};

#[derive(Parser)]
#[command(
    name = "malaria-llm-gateway",
    about = "Ultra-lightweight Rust Smart LLM Gateway (drop-in LiteLLM replacement with slot-aware fast failover)"
)]
struct Cli {
    /// Path to litellm-config.yaml
    #[arg(long, env = "GATEWAY_CONFIG", default_value = "/app/config.yaml")]
    config: PathBuf,

    /// Host to bind
    #[arg(long, env = "GATEWAY_HOST", default_value = "0.0.0.0")]
    host: String,

    /// Port to bind
    #[arg(long, env = "GATEWAY_PORT", default_value_t = 4000)]
    port: u16,

    /// Optional replacement for `host.docker.internal` (e.g. 127.0.0.1 when running natively on host)
    #[arg(long, env = "REWRITE_HOST_DOCKER_INTERNAL")]
    rewrite_host_docker_internal: Option<String>,
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "malaria-llm-gateway", "runtime": "rust" }))
}

async fn gateway_status(State(state): State<Arc<GatewayState>>) -> Json<Value> {
    let cfg = state.config.read().await;
    let aliases: Vec<String> = cfg.routes.keys().cloned().collect();
    let slots = state.snapshot_slots().await;
    Json(json!({
        "ok": true,
        "service": "malaria-llm-gateway",
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "total_requests": state.total_requests.load(Ordering::Relaxed),
        "fallback_hits": state.fallback_hits.load(Ordering::Relaxed),
        "fast_dead_skips": state.fast_dead_skips.load(Ordering::Relaxed),
        "model_count": aliases.len(),
        "local_backends": slots,
    }))
}

async fn list_models(State(state): State<Arc<GatewayState>>) -> Json<Value> {
    let cfg = state.config.read().await;
    let mut keys: Vec<String> = cfg.routes.keys().cloned().collect();
    keys.sort();
    let data: Vec<Value> = keys
        .into_iter()
        .map(|id| {
            json!({
                "id": id,
                "object": "model",
                "created": 1700000000,
                "owned_by": "project-malaria"
            })
        })
        .collect();
    Json(json!({ "object": "list", "data": data }))
}

fn prepare_upstream_body(body: &Value, upstream_model: &str, is_local_llama: bool) -> Value {
    let mut upstream_body = body.clone();
    if let Some(obj) = upstream_body.as_object_mut() {
        obj.insert(
            "model".to_string(),
            Value::String(upstream_model.to_string()),
        );
        // Strip llama-server-specific slot/cache fields before forwarding to cloud APIs
        // so local-to-cloud failover never fails with HTTP 400 invalid_request_error.
        if !is_local_llama {
            obj.remove("id_slot");
            obj.remove("cache_prompt");
        }
    }
    upstream_body
}

async fn proxy_openai_endpoint(
    state: Arc<GatewayState>,
    endpoint_suffix: &str,
    body: Value,
) -> Response {
    state.total_requests.fetch_add(1, Ordering::Relaxed);

    let requested_model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    if requested_model.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": {"message": "missing required field: model", "type": "invalid_request_error"}})),
        )
            .into_response();
    }

    let raw_candidates = {
        let cfg = state.config.read().await;
        cfg.resolve_candidates(&requested_model)
    };
    if raw_candidates.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": {"message": format!("unknown model alias: {requested_model}"), "type": "invalid_request_error"}})),
        )
            .into_response();
    }

    let candidates = state.order_candidates(raw_candidates).await;
    let is_stream = body
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut last_err = String::from("no reachable backend");

    for (idx, route) in candidates.iter().enumerate() {
        if idx > 0 {
            state.fallback_hits.fetch_add(1, Ordering::Relaxed);
            tracing::info!(
                requested = %requested_model,
                fallback_alias = %route.alias,
                upstream = %route.api_base,
                "failing over to fallback backend"
            );
        }

        let upstream_body =
            prepare_upstream_body(&body, &route.upstream_model, route.is_local_llama);

        let target_url = format!("{}/{}", route.api_base.trim_end_matches('/'), endpoint_suffix);

        match send_upstream_with_retry(&state, route, &target_url, &upstream_body).await {
            Ok(resp) => {
                let status = resp.status();
                // Retry next fallback on upstream 5xx / 429
                if (status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS)
                    && idx + 1 < candidates.len()
                {
                    let err_txt = resp.text().await.unwrap_or_default();
                    last_err = format!("{} -> HTTP {}: {}", route.alias, status.as_u16(), err_txt);
                    continue;
                }

                let mut out_headers = HeaderMap::new();
                if let Some(ct) = resp.headers().get(header::CONTENT_TYPE) {
                    out_headers.insert(header::CONTENT_TYPE, ct.clone());
                } else if is_stream {
                    out_headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    );
                } else {
                    out_headers.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    );
                }
                if let Ok(v) = HeaderValue::from_str(&route.alias) {
                    out_headers.insert("x-malaria-routed-alias", v);
                }

                if is_stream {
                    out_headers.insert(
                        header::CACHE_CONTROL,
                        HeaderValue::from_static("no-cache"),
                    );
                    let stream = resp
                        .bytes_stream()
                        .map(|chunk| chunk.map_err(std::io::Error::other));
                    let axum_body = Body::from_stream(stream);
                    return (
                        StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::OK),
                        out_headers,
                        axum_body,
                    )
                        .into_response();
                } else {
                    let bytes = resp.bytes().await.unwrap_or_default();
                    return (
                        StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::OK),
                        out_headers,
                        bytes,
                    )
                        .into_response();
                }
            }
            Err(e) => {
                if route.is_local_llama {
                    state.mark_dead(&route.server_origin).await;
                }
                let detail = format_reqwest_err(&e);
                last_err = format!("{} ({}): {detail}", route.alias, route.api_base);
                tracing::warn!(alias = %route.alias, error = %detail, "upstream request failed");
            }
        }
    }

    (
        StatusCode::BAD_GATEWAY,
        Json(json!({
            "error": {
                "message": format!("all backends failed for model '{requested_model}': {last_err}"),
                "type": "upstream_error"
            }
        })),
    )
        .into_response()
}

fn format_reqwest_err(e: &reqwest::Error) -> String {
    use std::error::Error;
    let mut parts = vec![e.to_string()];
    let mut src = e.source();
    while let Some(cause) = src {
        let s = cause.to_string();
        if !parts.last().map(|p| p.contains(&s)).unwrap_or(false) {
            parts.push(s);
        }
        src = cause.source();
    }
    parts.join(": ")
}

async fn send_upstream_with_retry(
    state: &GatewayState,
    route: &config::ModelRoute,
    target_url: &str,
    upstream_body: &Value,
) -> Result<reqwest::Response, reqwest::Error> {
    let max_attempts: usize = if route.is_local_llama { 2 } else { 1 };
    let http_client = if route.is_local_llama {
        &state.local_client
    } else {
        &state.client
    };
    let mut last_err = None;
    for attempt in 1..=max_attempts {
        let mut req = http_client
            .post(target_url)
            .header(header::CONTENT_TYPE, "application/json")
            .json(upstream_body);
        if route.is_local_llama {
            req = req.header(header::CONNECTION, "close");
        }
        if !route.api_key.is_empty() {
            req = req.header(header::AUTHORIZATION, format!("Bearer {}", route.api_key));
        }
        match req.send().await {
            Ok(resp) => return Ok(resp),
            Err(e) => {
                if attempt < max_attempts {
                    tracing::warn!(
                        alias = %route.alias,
                        attempt,
                        error = %format_reqwest_err(&e),
                        "transient local upstream error; retrying with fresh TCP connection"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                }
                last_err = Some(e);
            }
        }
    }
    Err(last_err.expect("at least one attempt"))
}

async fn chat_completions(
    State(state): State<Arc<GatewayState>>,
    Json(body): Json<Value>,
) -> Response {
    proxy_openai_endpoint(state, "chat/completions", body).await
}

async fn embeddings(State(state): State<Arc<GatewayState>>, Json(body): Json<Value>) -> Response {
    proxy_openai_endpoint(state, "embeddings", body).await
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "malaria_llm_gateway=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let initial_cfg =
        GatewayConfig::load_from_path(&cli.config, cli.rewrite_host_docker_internal.as_deref())
            .expect("failed to load initial gateway config");

    tracing::info!(
        config = %cli.config.display(),
        models = initial_cfg.routes.len(),
        timeout = initial_cfg.timeout_secs,
        "loaded gateway config"
    );

    let state = GatewayState::new(cli.config, cli.rewrite_host_docker_internal, initial_cfg);
    // Run one immediate probe before serving so dead ports (:8090) are known at t=0
    state.poll_local_slots().await;
    state.spawn_background_tasks();

    let app = Router::new()
        .route("/health", get(health))
        .route("/health/liveliness", get(health))
        .route("/health/readiness", get(health))
        .route("/gateway/status", get(gateway_status))
        .route("/v1/models", get(list_models))
        .route("/models", get(list_models))
        .route("/v1/chat/completions", post(chat_completions))
        .route("/chat/completions", post(chat_completions))
        .route("/v1/embeddings", post(embeddings))
        .route("/embeddings", post(embeddings))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
        .with_state(state);

    let addr: SocketAddr = format!("{}:{}", cli.host, cli.port)
        .parse()
        .expect("invalid listen address");
    tracing::info!("malaria-llm-gateway listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, app).await.expect("server error");
}

#[cfg(test)]
mod tests {
    use super::prepare_upstream_body;
    use serde_json::json;

    #[test]
    fn preserves_slot_and_cache_prompt_for_local_llama() {
        let req = json!({
            "model": "cyber-model",
            "id_slot": 1,
            "cache_prompt": true,
            "messages": [{"role": "user", "content": "hi"}]
        });
        let out = prepare_upstream_body(&req, "dark-frost", true);
        assert_eq!(out["model"], "dark-frost");
        assert_eq!(out["id_slot"], 1);
        assert_eq!(out["cache_prompt"], true);
    }

    #[test]
    fn strips_slot_and_cache_prompt_on_cloud_failover() {
        let req = json!({
            "model": "cyber-model",
            "id_slot": 1,
            "cache_prompt": true,
            "messages": [{"role": "user", "content": "hi"}]
        });
        let out = prepare_upstream_body(&req, "openai/gpt-4o", false);
        assert_eq!(out["model"], "openai/gpt-4o");
        assert!(out.get("id_slot").is_none());
        assert!(out.get("cache_prompt").is_none());
    }
}
