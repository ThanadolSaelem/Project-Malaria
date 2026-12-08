use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::SystemTime;

#[derive(Debug, Clone, Deserialize)]
pub struct RawLiteLLMConfig {
    #[serde(default)]
    pub model_list: Vec<RawModelEntry>,
    #[serde(default)]
    pub litellm_settings: RawFallbackSection,
    #[serde(default)]
    pub router_settings: RawRouterSettings,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawModelEntry {
    pub model_name: String,
    pub litellm_params: RawLiteLLMParams,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawLiteLLMParams {
    pub model: String,
    #[serde(default)]
    pub api_base: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawFallbackSection {
    #[serde(default)]
    pub fallbacks: Vec<HashMap<String, Vec<String>>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawRouterSettings {
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    #[serde(default = "default_retries")]
    #[allow(dead_code)]
    pub num_retries: u32,
    #[serde(default)]
    pub fallbacks: Vec<HashMap<String, Vec<String>>>,
}

fn default_timeout() -> u64 {
    1200
}

fn default_retries() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelRoute {
    pub alias: String,
    pub upstream_model: String,
    pub api_base: String,
    #[serde(skip_serializing)]
    pub api_key: String,
    pub is_local_llama: bool,
    pub server_origin: String,
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub routes: HashMap<String, Vec<ModelRoute>>,
    pub fallbacks: HashMap<String, Vec<String>>,
    pub timeout_secs: u64,
    #[allow(dead_code)]
    pub num_retries: u32,
    pub mtime: Option<SystemTime>,
}

fn resolve_api_key(raw: Option<&str>) -> String {
    let val = raw.unwrap_or("sk-local").trim();
    if let Some(env_name) = val.strip_prefix("os.environ/") {
        std::env::var(env_name.trim()).unwrap_or_default()
    } else {
        val.to_string()
    }
}

fn normalize_upstream(raw_model: &str, raw_base: Option<&str>, rewrite_hdi: Option<&str>) -> (String, String, bool, String) {
    let model_trimmed = raw_model.trim();
    let (upstream_model, default_base) = if let Some(rest) = model_trimmed.strip_prefix("openai/") {
        (rest.to_string(), "https://api.openai.com/v1".to_string())
    } else if let Some(rest) = model_trimmed.strip_prefix("nvidia_nim/") {
        (rest.to_string(), "https://integrate.api.nvidia.com/v1".to_string())
    } else if let Some(rest) = model_trimmed.strip_prefix("openrouter/") {
        (rest.to_string(), "https://openrouter.ai/api/v1".to_string())
    } else {
        // Bare models without api_base in Project Malaria (e.g. nvidia/nemotron-3.5-super-vl:free)
        // route to OpenRouter.
        (model_trimmed.to_string(), "https://openrouter.ai/api/v1".to_string())
    };

    let mut base = raw_base
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_base);

    if let Some(replacement) = rewrite_hdi {
        if !replacement.is_empty() {
            base = base.replace("host.docker.internal", replacement);
        }
    }

    let origin = base
        .strip_suffix("/v1")
        .unwrap_or(&base)
        .trim_end_matches('/')
        .to_string();

    let is_local_llama = base.contains("host.docker.internal:809")
        || base.contains("127.0.0.1:809")
        || base.contains("localhost:809");

    (upstream_model, base, is_local_llama, origin)
}

impl GatewayConfig {
    pub fn load_from_path(path: &Path, rewrite_hdi: Option<&str>) -> Result<Self, String> {
        let meta_mtime = fs::metadata(path).ok().and_then(|m| m.modified().ok());
        let raw_text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        Self::parse_yaml(&raw_text, rewrite_hdi, meta_mtime)
    }

    pub fn parse_yaml(
        raw_text: &str,
        rewrite_hdi: Option<&str>,
        mtime: Option<SystemTime>,
    ) -> Result<Self, String> {
        let parsed: RawLiteLLMConfig =
            serde_yaml::from_str(raw_text).map_err(|e| format!("invalid YAML config: {e}"))?;

        let mut routes: HashMap<String, Vec<ModelRoute>> = HashMap::new();
        for entry in parsed.model_list {
            let (upstream_model, api_base, is_local_llama, server_origin) = normalize_upstream(
                &entry.litellm_params.model,
                entry.litellm_params.api_base.as_deref(),
                rewrite_hdi,
            );
            let route = ModelRoute {
                alias: entry.model_name.clone(),
                upstream_model,
                api_base,
                api_key: resolve_api_key(entry.litellm_params.api_key.as_deref()),
                is_local_llama,
                server_origin,
            };
            routes.entry(entry.model_name).or_default().push(route);
        }

        let mut fallbacks: HashMap<String, Vec<String>> = HashMap::new();
        for map in parsed
            .litellm_settings
            .fallbacks
            .into_iter()
            .chain(parsed.router_settings.fallbacks.into_iter())
        {
            for (k, v) in map {
                let entry = fallbacks.entry(k).or_default();
                for target in v {
                    if !entry.contains(&target) {
                        entry.push(target);
                    }
                }
            }
        }

        Ok(Self {
            routes,
            fallbacks,
            timeout_secs: parsed.router_settings.timeout.max(30),
            num_retries: parsed.router_settings.num_retries,
            mtime,
        })
    }

    /// Resolve ordered candidate routes for a requested model alias (primary + configured fallbacks).
    pub fn resolve_candidates(&self, requested_model: &str) -> Vec<ModelRoute> {
        let mut out = Vec::new();
        let mut seen_aliases = Vec::new();

        let mut queue = vec![requested_model.to_string()];
        if let Some(fbs) = self.fallbacks.get(requested_model) {
            queue.extend(fbs.iter().cloned());
        }

        for alias in queue {
            if seen_aliases.contains(&alias) {
                continue;
            }
            seen_aliases.push(alias.clone());
            if let Some(list) = self.routes.get(&alias) {
                out.extend(list.iter().cloned());
            }
        }
        out
    }

    pub fn unique_local_origins(&self) -> Vec<String> {
        let mut origins = Vec::new();
        for list in self.routes.values() {
            for r in list {
                if r.is_local_llama && !origins.contains(&r.server_origin) {
                    origins.push(r.server_origin.clone());
                }
            }
        }
        origins
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_litellm_yaml_and_fallbacks() {
        let yaml = r#"
model_list:
  - model_name: orchestrator
    litellm_params:
      model: openai/cybermodel
      api_base: http://host.docker.internal:8090/v1
      api_key: "sk-local"
  - model_name: cyber-model
    litellm_params:
      model: openai/exploit-specialist
      api_base: http://host.docker.internal:8091/v1
      api_key: "sk-local"
  - model_name: nim
    litellm_params:
      model: nvidia_nim/nvidia/nemotron-3.5-super-vl-120b-a12b
      api_base: https://integrate.api.nvidia.com/v1
      api_key: os.environ/NVIDIA_API_KEY
litellm_settings:
  fallbacks:
    - "orchestrator": ["cyber-model"]
router_settings:
  timeout: 1200
  num_retries: 1
"#;
        let cfg = GatewayConfig::parse_yaml(yaml, Some("127.0.0.1"), None).unwrap();
        let cands = cfg.resolve_candidates("orchestrator");
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].upstream_model, "cybermodel");
        assert_eq!(cands[0].api_base, "http://127.0.0.1:8090/v1");
        assert!(cands[0].is_local_llama);
        assert_eq!(cands[1].alias, "cyber-model");
        assert_eq!(cands[1].upstream_model, "exploit-specialist");
        assert_eq!(cands[1].api_base, "http://127.0.0.1:8091/v1");

        let nim = cfg.resolve_candidates("nim");
        assert_eq!(nim[0].upstream_model, "nvidia/nemotron-3.5-super-vl-120b-a12b");
        assert!(!nim[0].is_local_llama);
    }
}
