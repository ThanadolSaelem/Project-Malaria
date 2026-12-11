mod mcp;
mod memory;
mod search;
mod specialist;
mod toon;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{delete, get, post},
    Json, Router,
};
use clap::Parser;
use mcp::{handle_mcp_post, McpService};
use memory::MemoryService;
use search::SearchService;
use serde_json::{json, Value};
use specialist::SpecialistService;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};

#[derive(Parser)]
#[command(
    name = "malaria-mcp-hub",
    about = "Unified Rust MCP Streamable-HTTP Hub consolidating memory-mcp (:8002), specialist-mcp (:8003), and search-mcp (:8004) into a single low-RAM process"
)]
struct Cli {
    #[arg(long, env = "MCP_HOST", default_value = "0.0.0.0")]
    host: String,

    #[arg(long, env = "MEMORY_PORT", default_value_t = 8002)]
    memory_port: u16,

    #[arg(long, env = "SPECIALIST_PORT", default_value_t = 8003)]
    specialist_port: u16,

    #[arg(long, env = "SEARCH_PORT", default_value_t = 8004)]
    search_port: u16,

    #[arg(long, env = "MEMORY_FILE", default_value = "/data/memory.json")]
    memory_file: PathBuf,
}

fn build_service_router<S: McpService>(svc: Arc<S>) -> Router {
    let svc_name = svc.server_name();
    Router::new()
        .route(
            "/health",
            get(move || async move {
                Json(json!({"ok": true, "service": svc_name, "runtime": "rust"}))
            }),
        )
        .route(
            "/mcp",
            post(|State(s): State<Arc<S>>, headers: HeaderMap, Json(body): Json<Value>| async move {
                handle_mcp_post(s.as_ref(), headers, body).await
            }),
        )
        .route("/mcp", delete(|| async { StatusCode::OK }))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
        .with_state(svc)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "malaria_mcp_hub=info".into()),
        )
        .init();

    let cli = Cli::parse();

    let mem_svc = Arc::new(MemoryService::new(cli.memory_file.clone()));
    let spec_svc = Arc::new(SpecialistService::from_env());
    let search_svc = Arc::new(SearchService::from_env());

    // Build dedicated routers for each standard MCP port PLUS mounted aliases on memory port
    let mem_app = build_service_router(Arc::clone(&mem_svc))
        .nest("/memory", build_service_router(Arc::clone(&mem_svc)))
        .nest("/specialist", build_service_router(Arc::clone(&spec_svc)))
        .nest("/search", build_service_router(Arc::clone(&search_svc)))
        .route(
            "/hub/health",
            get(|| async {
                Json(json!({
                    "ok": true,
                    "service": "malaria-mcp-hub",
                    "runtime": "rust",
                    "modules": ["memory", "specialist", "search"]
                }))
            }),
        );

    let spec_app = build_service_router(spec_svc);
    let search_app = build_service_router(search_svc);

    let mem_addr: SocketAddr = format!("{}:{}", cli.host, cli.memory_port).parse().unwrap();
    let spec_addr: SocketAddr = format!("{}:{}", cli.host, cli.specialist_port).parse().unwrap();
    let search_addr: SocketAddr = format!("{}:{}", cli.host, cli.search_port).parse().unwrap();

    let mem_listener = tokio::net::TcpListener::bind(mem_addr)
        .await
        .expect("bind memory_port failed");
    let spec_listener = tokio::net::TcpListener::bind(spec_addr)
        .await
        .expect("bind specialist_port failed");
    let search_listener = tokio::net::TcpListener::bind(search_addr)
        .await
        .expect("bind search_port failed");

    tracing::info!(
        memory = %mem_addr,
        specialist = %spec_addr,
        search = %search_addr,
        memory_file = %cli.memory_file.display(),
        "malaria-mcp-hub serving all 3 MCP services in one Rust process"
    );

    let t1 = tokio::spawn(async move { axum::serve(mem_listener, mem_app).await.unwrap() });
    let t2 = tokio::spawn(async move { axum::serve(spec_listener, spec_app).await.unwrap() });
    let t3 = tokio::spawn(async move { axum::serve(search_listener, search_app).await.unwrap() });

    let _ = tokio::try_join!(t1, t2, t3);
}
