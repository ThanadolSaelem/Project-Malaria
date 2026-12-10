use crate::mcp::{McpService, ToolFuture, ToolSpec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct EntityRecord {
    #[serde(rename = "type", default)]
    entity_type: String,
    #[serde(default)]
    observations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RelationRecord {
    from: String,
    to: String,
    #[serde(rename = "type")]
    rel_type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct MemoryGraph {
    #[serde(default)]
    entities: BTreeMap<String, EntityRecord>,
    #[serde(default)]
    relations: Vec<RelationRecord>,
}

#[derive(Clone)]
pub struct MemoryService {
    file_path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl MemoryService {
    pub fn new(file_path: PathBuf) -> Self {
        Self {
            file_path,
            lock: Arc::new(Mutex::new(())),
        }
    }

    fn load_graph(&self) -> MemoryGraph {
        match fs::read_to_string(&self.file_path) {
            Ok(txt) => serde_json::from_str(&txt).unwrap_or_default(),
            Err(_) => MemoryGraph::default(),
        }
    }

    fn save_graph(&self, data: &MemoryGraph) -> Result<(), String> {
        if let Some(parent) = self.file_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
            }
        }
        let tmp_name = format!(
            ".memory.{}.tmp",
            uuid::Uuid::new_v4().simple()
        );
        let tmp_path = self
            .file_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join(tmp_name);
        let serialized =
            serde_json::to_string_pretty(data).map_err(|e| format!("json serialize failed: {e}"))?;
        fs::write(&tmp_path, serialized).map_err(|e| format!("write tmp failed: {e}"))?;
        fs::rename(&tmp_path, &self.file_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("atomic rename failed: {e}")
        })
    }

    fn score(query: &str, name: &str, etype: &str, obs: &[String]) -> usize {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return 0;
        }
        let terms: Vec<&str> = q.split_whitespace().collect();
        let name_l = name.to_ascii_lowercase();
        let type_l = etype.to_ascii_lowercase();
        let hay = format!("{} {} {}", name_l, type_l, obs.join(" ").to_ascii_lowercase());
        let mut s = 0usize;
        for t in terms {
            if name_l.contains(t) {
                s += 5;
            }
            if type_l.contains(t) {
                s += 2;
            }
            if hay.contains(t) {
                s += 1;
            }
        }
        if hay.contains(&q) {
            s += 2;
        }
        s
    }

    fn relations_of(data: &MemoryGraph, name: &str) -> Vec<RelationRecord> {
        data.relations
            .iter()
            .filter(|r| r.from == name || r.to == name)
            .cloned()
            .collect()
    }
}

impl McpService for MemoryService {
    fn server_name(&self) -> &'static str {
        "memory"
    }

    fn tools(&self) -> Vec<ToolSpec> {
        vec![
            ToolSpec {
                name: "memory_add",
                description: "Create or update one entity (memory node) with observations (facts). If the entity already exists, new observations are appended (deduped).",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "entity_type": { "type": "string", "default": "" },
                        "observations": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["name"]
                }),
            },
            ToolSpec {
                name: "memory_relate",
                description: "Link two entities with a directed relation (source -> target).",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "source": { "type": "string" },
                        "target": { "type": "string" },
                        "relation": { "type": "string" }
                    },
                    "required": ["source", "target", "relation"]
                }),
            },
            ToolSpec {
                name: "memory_search",
                description: "Search memory by keyword (name/type/observations) and return matching entities with observations and relations.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "limit": { "type": "integer", "default": 10 }
                    },
                    "required": ["query"]
                }),
            },
            ToolSpec {
                name: "memory_read",
                description: "Return an overview of the whole memory graph (entities + relations).",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer", "default": 50 }
                    }
                }),
            },
            ToolSpec {
                name: "memory_delete",
                description: "Delete the entity named `name` and every relation that touches it.",
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" }
                    },
                    "required": ["name"]
                }),
            },
        ]
    }

    fn call_tool(&self, name: &str, args: Value) -> ToolFuture {
        let this = self.clone();
        let tool_name = name.to_string();
        Box::pin(async move {
            match tool_name.as_str() {
                "memory_add" => {
                    let ename = args.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if ename.is_empty() {
                        return json!({"error": "name is required"});
                    }
                    let etype = args
                        .get("entity_type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let obs: Vec<String> = args
                        .get("observations")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();

                    let _g = this.lock.lock().await;
                    let mut data = this.load_graph();
                    let ent = data.entities.entry(ename.clone()).or_default();
                    if !etype.is_empty() {
                        ent.entity_type = etype;
                    }
                    for o in obs {
                        if !ent.observations.contains(&o) {
                            ent.observations.push(o);
                        }
                    }
                    let saved_type = ent.entity_type.clone();
                    let obs_count = ent.observations.len();
                    if let Err(e) = this.save_graph(&data) {
                        return json!({"error": e});
                    }
                    json!({
                        "saved": ename,
                        "type": saved_type,
                        "observation_count": obs_count
                    })
                }
                "memory_relate" => {
                    let source = args.get("source").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let target = args.get("target").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let relation = args.get("relation").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if source.is_empty() || target.is_empty() || relation.is_empty() {
                        return json!({"error": "source, target, and relation are required"});
                    }
                    let _g = this.lock.lock().await;
                    let mut data = this.load_graph();
                    data.entities.entry(source.clone()).or_default();
                    data.entities.entry(target.clone()).or_default();
                    let rel = RelationRecord {
                        from: source.clone(),
                        to: target.clone(),
                        rel_type: relation.clone(),
                    };
                    if !data.relations.contains(&rel) {
                        data.relations.push(rel);
                    }
                    if let Err(e) = this.save_graph(&data) {
                        return json!({"error": e});
                    }
                    json!({"related": format!("{source} -[{relation}]-> {target}")})
                }
                "memory_search" => {
                    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
                    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(10).clamp(1, 200) as usize;
                    let data = this.load_graph();
                    let mut scored: Vec<(usize, String, EntityRecord)> = data
                        .entities
                        .iter()
                        .filter_map(|(name, ent)| {
                            let sc = Self::score(query, name, &ent.entity_type, &ent.observations);
                            (sc > 0).then(|| (sc, name.clone(), ent.clone()))
                        })
                        .collect();
                    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                    let hits: Vec<Value> = scored
                        .into_iter()
                        .take(limit)
                        .map(|(_, name, ent)| {
                            let rels = Self::relations_of(&data, &name);
                            json!({
                                "name": name,
                                "type": ent.entity_type,
                                "observations": ent.observations,
                                "relations": rels,
                            })
                        })
                        .collect();
                    json!({ "query": query, "count": hits.len(), "results": hits })
                }
                "memory_read" => {
                    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(50).clamp(1, 500) as usize;
                    let data = this.load_graph();
                    let entities: Vec<Value> = data
                        .entities
                        .iter()
                        .take(limit)
                        .map(|(n, e)| {
                            json!({
                                "name": n,
                                "type": e.entity_type,
                                "observations": e.observations
                            })
                        })
                        .collect();
                    let rels: Vec<RelationRecord> = data
                        .relations
                        .iter()
                        .take(limit * 4)
                        .cloned()
                        .collect();
                    json!({
                        "entity_count": data.entities.len(),
                        "relation_count": data.relations.len(),
                        "entities": entities,
                        "relations": rels,
                    })
                }
                "memory_delete" => {
                    let ename = args.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let _g = this.lock.lock().await;
                    let mut data = this.load_graph();
                    let existed = data.entities.remove(ename).is_some();
                    let before = data.relations.len();
                    data.relations.retain(|r| r.from != ename && r.to != ename);
                    let removed = before - data.relations.len();
                    if let Err(e) = this.save_graph(&data) {
                        return json!({"error": e});
                    }
                    json!({
                        "deleted": ename,
                        "existed": existed,
                        "relations_removed": removed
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

    #[tokio::test]
    async fn test_memory_crud_and_search() {
        let tmp = std::env::temp_dir().join(format!("malaria_mem_test_{}.json", uuid::Uuid::new_v4()));
        let svc = MemoryService::new(tmp.clone());

        let r1 = svc
            .call_tool(
                "memory_add",
                json!({"name": "199.19.95.67", "entity_type": "host", "observations": ["8099/tcp open Wisp C2"]}),
            )
            .await;
        assert_eq!(r1["observation_count"], 1);

        let r2 = svc
            .call_tool(
                "memory_relate",
                json!({"source": "199.19.95.67", "target": "CVE-2026-0001", "relation": "affected_by"}),
            )
            .await;
        assert!(r2["related"].as_str().unwrap().contains("affected_by"));

        let s = svc.call_tool("memory_search", json!({"query": "Wisp"})).await;
        assert_eq!(s["count"], 1);
        assert_eq!(s["results"][0]["name"], "199.19.95.67");

        let d = svc.call_tool("memory_delete", json!({"name": "199.19.95.67"})).await;
        assert_eq!(d["existed"], true);
        assert_eq!(d["relations_removed"], 1);

        let _ = fs::remove_file(tmp);
    }
}
