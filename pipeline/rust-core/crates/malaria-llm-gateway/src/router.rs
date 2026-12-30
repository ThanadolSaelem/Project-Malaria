use crate::config::{GatewayConfig, ModelRoute};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize)]
pub struct BackendSlotStatus {
    pub origin: String,
    pub alive: bool,
    pub total_slots: usize,
    pub busy_slots: usize,
    pub idle_slots: usize,
    pub last_checked_ms_ago: u64,
}

#[derive(Debug, Clone)]
struct InternalSlotStatus {
    alive: bool,
    total_slots: usize,
    busy_slots: usize,
    checked_at: Instant,
}

pub struct GatewayState {
    pub config_path: std::path::PathBuf,
    pub rewrite_hdi: Option<String>,
    pub config: RwLock<GatewayConfig>,
    pub client: reqwest::Client,
    pub local_client: reqwest::Client,
    pub probe_client: reqwest::Client,
    slots: RwLock<HashMap<String, InternalSlotStatus>>,
    pub total_requests: AtomicU64,
    pub fallback_hits: AtomicU64,
    pub fast_dead_skips: AtomicU64,
    pub started_at: Instant,
}

impl GatewayState {
    pub fn new(
        config_path: std::path::PathBuf,
        rewrite_hdi: Option<String>,
        initial_cfg: GatewayConfig,
    ) -> Arc<Self> {
        let timeout_secs = initial_cfg.timeout_secs;
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(timeout_secs))
            .tcp_keepalive(Some(Duration::from_secs(15)))
            .pool_idle_timeout(Some(Duration::from_secs(30)))
            .pool_max_idle_per_host(8)
            .build()
            .expect("failed to build HTTP client");

        // Dedicated fresh-TCP client for local llama-server (cpp-httplib HTTP/1.1):
        // pool_max_idle_per_host(0) eliminates stale keep-alive socket errors after idle gaps,
        // and connect_timeout(15s) survives transient Docker Desktop host.docker.internal stalls.
        let local_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(timeout_secs))
            .tcp_keepalive(Some(Duration::from_secs(15)))
            .pool_max_idle_per_host(0)
            .http1_only()
            .build()
            .expect("failed to build local HTTP client");

        let probe_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(3))
            .pool_max_idle_per_host(0)
            .http1_only()
            .build()
            .expect("failed to build probe client");

        Arc::new(Self {
            config_path,
            rewrite_hdi,
            config: RwLock::new(initial_cfg),
            client,
            local_client,
            probe_client,
            slots: RwLock::new(HashMap::new()),
            total_requests: AtomicU64::new(0),
            fallback_hits: AtomicU64::new(0),
            fast_dead_skips: AtomicU64::new(0),
            started_at: Instant::now(),
        })
    }

    /// Background loop: hot-reload YAML on mtime change + poll local llama-server /slots every 3s.
    pub fn spawn_background_tasks(self: &Arc<Self>) {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                state.maybe_reload_config().await;
                state.poll_local_slots().await;
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });
    }

    async fn maybe_reload_config(&self) {
        let disk_mtime = std::fs::metadata(&self.config_path)
            .ok()
            .and_then(|m| m.modified().ok());
        let cur_mtime = self.config.read().await.mtime;
        if disk_mtime.is_some() && disk_mtime != cur_mtime {
            match GatewayConfig::load_from_path(&self.config_path, self.rewrite_hdi.as_deref()) {
                Ok(new_cfg) => {
                    tracing::info!(
                        routes = new_cfg.routes.len(),
                        "hot-reloaded gateway config from {}",
                        self.config_path.display()
                    );
                    *self.config.write().await = new_cfg;
                }
                Err(e) => {
                    tracing::warn!("config hot-reload skipped (invalid YAML): {e}");
                }
            }
        }
    }

    pub async fn poll_local_slots(&self) {
        let origins = self.config.read().await.unique_local_origins();
        for origin in origins {
            let slots_url = format!("{origin}/slots");
            let status = match self.probe_client.get(&slots_url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    match resp.json::<serde_json::Value>().await {
                        Ok(serde_json::Value::Array(arr)) => {
                            let total = arr.len();
                            let busy = arr
                                .iter()
                                .filter(|s| {
                                    s.get("is_processing")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(false)
                                })
                                .count();
                            InternalSlotStatus {
                                alive: true,
                                total_slots: total,
                                busy_slots: busy,
                                checked_at: Instant::now(),
                            }
                        }
                        _ => InternalSlotStatus {
                            alive: true,
                            total_slots: 1,
                            busy_slots: 0,
                            checked_at: Instant::now(),
                        },
                    }
                }
                _ => {
                    // Fallback to /health check if /slots endpoint is disabled
                    let health_ok = self
                        .probe_client
                        .get(format!("{origin}/health"))
                        .send()
                        .await
                        .map(|r| r.status().is_success())
                        .unwrap_or(false);
                    InternalSlotStatus {
                        alive: health_ok,
                        total_slots: usize::from(health_ok),
                        busy_slots: 0,
                        checked_at: Instant::now(),
                    }
                }
            };
            self.slots.write().await.insert(origin, status);
        }
    }

    pub async fn mark_dead(&self, origin: &str) {
        let mut guard = self.slots.write().await;
        guard.insert(
            origin.to_string(),
            InternalSlotStatus {
                alive: false,
                total_slots: 0,
                busy_slots: 0,
                checked_at: Instant::now(),
            },
        );
    }

    /// Reorder candidates: skip known-dead local llama-servers when a live fallback exists,
    /// and prefer backends with idle slots to prevent queue starvation / cache thrashing.
    pub async fn order_candidates(&self, raw: Vec<ModelRoute>) -> Vec<ModelRoute> {
        if raw.len() <= 1 {
            return raw;
        }
        let slots = self.slots.read().await;
        let mut live = Vec::new();
        let mut dead = Vec::new();

        for r in raw {
            if r.is_local_llama {
                if let Some(st) = slots.get(&r.server_origin) {
                    if !st.alive && st.checked_at.elapsed() < Duration::from_secs(15) {
                        self.fast_dead_skips.fetch_add(1, Ordering::Relaxed);
                        dead.push(r);
                        continue;
                    }
                }
            }
            live.push(r);
        }

        // Keep primary order among live routes, only appending dead routes as last resort
        live.extend(dead);
        live
    }

    pub async fn snapshot_slots(&self) -> Vec<BackendSlotStatus> {
        let guard = self.slots.read().await;
        let mut out: Vec<BackendSlotStatus> = guard
            .iter()
            .map(|(origin, st)| BackendSlotStatus {
                origin: origin.clone(),
                alive: st.alive,
                total_slots: st.total_slots,
                busy_slots: st.busy_slots,
                idle_slots: st.total_slots.saturating_sub(st.busy_slots),
                last_checked_ms_ago: st.checked_at.elapsed().as_millis() as u64,
            })
            .collect();
        out.sort_by(|a, b| a.origin.cmp(&b.origin));
        out
    }
}
