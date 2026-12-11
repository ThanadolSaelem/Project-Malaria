use axum::{
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use uuid::Uuid;

#[derive(Clone)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

pub type ToolFuture = Pin<Box<dyn Future<Output = Value> + Send>>;

pub trait McpService: Send + Sync + 'static {
    fn server_name(&self) -> &'static str;
    fn tools(&self) -> Vec<ToolSpec>;
    fn call_tool(&self, name: &str, args: Value) -> ToolFuture;
}

pub async fn handle_mcp_post<S: McpService>(
    svc: &S,
    req_headers: HeaderMap,
    payload: Value,
) -> Response {
    let method = payload
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let id = payload.get("id").cloned();

    // JSON-RPC notifications (no `id`) receive 202 Accepted per MCP Streamable HTTP spec
    if id.is_none() || method == "notifications/initialized" {
        return StatusCode::ACCEPTED.into_response();
    }
    let req_id = id.unwrap();

    let session_id = req_headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Ok(v) = HeaderValue::from_str(&session_id) {
        resp_headers.insert("mcp-session-id", v);
    }

    let body = match method {
        "initialize" => {
            let client_ver = payload
                .pointer("/params/protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2025-03-26");
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": svc.server_name(),
                        "version": "0.1.0-rust"
                    }
                }
            })
        }
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        }),
        "tools/list" => {
            let tools_json: Vec<Value> = svc
                .tools()
                .into_iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": t.input_schema,
                    })
                })
                .collect();
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": { "tools": tools_json }
            })
        }
        "tools/call" => {
            let tool_name = payload
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = payload
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let known = svc.tools().iter().any(|t| t.name == tool_name);
            if !known {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": format!("unknown tool: {tool_name}")
                    }
                })
            } else {
                let result_val = svc.call_tool(tool_name, args).await;
                let text = crate::toon::encode_tool_result(tool_name, &result_val)
                    .unwrap_or_else(|| serde_json::to_string(&result_val).unwrap_or_else(|_| "{}".into()));
                let is_error = result_val.get("error").is_some();
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": result_val,
                        "isError": is_error
                    }
                })
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": format!("method not found: {other}")
            }
        }),
    };

    (StatusCode::OK, resp_headers, Json(body)).into_response()
}
