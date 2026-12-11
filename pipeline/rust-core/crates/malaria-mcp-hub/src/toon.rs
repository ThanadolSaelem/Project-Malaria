//! Lightweight Token-Oriented Object Notation (TOON) encoder for LLM tool recall.
//! Spec reference: https://github.com/toon-format/toon

use serde_json::Value;

/// Quote a scalar string according to TOON quoting rules.
pub fn quote(s: &str) -> String {
    if !needs_quotes(s) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn needs_quotes(s: &str) -> bool {
    if s.is_empty() || matches!(s, "true" | "false" | "null") {
        return true;
    }
    let first = s.chars().next().unwrap();
    let last = s.chars().last().unwrap();
    if first.is_whitespace() || last.is_whitespace() || first == '-' {
        return true;
    }
    if s.parse::<i64>().is_ok() || s.parse::<f64>().is_ok() {
        return true;
    }
    s.chars().any(|c| {
        matches!(
            c,
            ',' | ':' | '"' | '\\' | '[' | ']' | '{' | '}' | '\n' | '\r' | '\t'
        ) || (c as u32) < 0x20
    })
}

fn clip(s: &str, max_chars: usize) -> String {
    let normalized: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if max_chars == 0 {
        return normalized;
    }
    let count = normalized.chars().count();
    if count <= max_chars {
        normalized
    } else {
        let mut t: String = normalized.chars().take(max_chars).collect();
        t.push('…');
        t
    }
}

fn format_cell(v: Option<&Value>, max_chars: usize) -> String {
    match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => {
            let c = clip(s, max_chars);
            if c.is_empty() {
                String::new()
            } else {
                quote(&c)
            }
        }
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                return String::new();
            }
            let joined: Vec<String> = arr
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => Some(clip(s, 140)),
                    Value::Object(map) => {
                        // Compact relation summary: from -[type]-> to
                        let f = map.get("from").and_then(|x| x.as_str()).unwrap_or("");
                        let r = map.get("type").and_then(|x| x.as_str()).unwrap_or("");
                        let t = map.get("to").and_then(|x| x.as_str()).unwrap_or("");
                        if !f.is_empty() || !t.is_empty() {
                            Some(format!("{f}-[{r}]->{t}"))
                        } else {
                            Some(clip(&item.to_string(), 120))
                        }
                    }
                    other => Some(clip(&other.to_string(), 120)),
                })
                .filter(|s| !s.is_empty())
                .collect();
            if joined.is_empty() {
                String::new()
            } else {
                quote(&clip(&joined.join(" | "), max_chars))
            }
        }
        Some(other) => quote(&clip(&other.to_string(), max_chars)),
    }
}

fn is_empty_cell(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        Some(Value::Array(a)) => a.is_empty(),
        _ => false,
    }
}

fn append_compact_table(
    out: &mut String,
    name: &str,
    candidate_cols: &[&str],
    always_keep: &[&str],
    rows: &[Value],
    max_cell_chars: usize,
) {
    if rows.is_empty() {
        out.push_str(&format!("{name}[0]:\n"));
        return;
    }
    let active_cols: Vec<&str> = candidate_cols
        .iter()
        .copied()
        .filter(|col| {
            always_keep.contains(col)
                || rows
                    .iter()
                    .any(|row| !is_empty_cell(row.get(*col)))
        })
        .collect();
    out.push_str(&format!("{name}[{}]{{{}}}:\n", rows.len(), active_cols.join(",")));
    for row in rows {
        out.push_str("  ");
        for (i, col) in active_cols.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format_cell(row.get(*col), max_cell_chars));
        }
        out.push('\n');
    }
}

/// Encode tabular recall tool outputs (memory_search, memory_read) into compact TOON.
/// Returns `None` for non-tabular or error responses so callers fall back to JSON.
pub fn encode_tool_result(tool_name: &str, val: &Value) -> Option<String> {
    if val.get("error").is_some() {
        return None;
    }
    match tool_name {
        "memory_search" => {
            let query = val.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let count = val.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
            let rows = val.get("results").and_then(|v| v.as_array())?;
            let mut out = String::new();
            out.push_str(&format!("query: {}\ncount: {count}\n", quote(query)));
            append_compact_table(
                &mut out,
                "results",
                &["name", "type", "observations", "relations"],
                &["name", "type"],
                rows,
                320,
            );
            Some(out.trim_end().to_string())
        }
        "memory_read" => {
            let ec = val.get("entity_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let rc = val.get("relation_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let entities = val.get("entities").and_then(|v| v.as_array())?;
            let relations = val.get("relations").and_then(|v| v.as_array())?;
            let mut out = String::new();
            out.push_str(&format!("entity_count: {ec}\nrelation_count: {rc}\n"));
            append_compact_table(
                &mut out,
                "entities",
                &["name", "type", "observations"],
                &["name", "type"],
                entities,
                260,
            );
            append_compact_table(
                &mut out,
                "relations",
                &["from", "type", "to"],
                &["from", "type", "to"],
                relations,
                160,
            );
            Some(out.trim_end().to_string())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_memory_search_toon_encoding_and_savings() {
        let mut results = Vec::new();
        for i in 0..15 {
            results.push(json!({
                "name": format!("10.0.0.{i}"),
                "type": "host",
                "observations": [format!("port 443 open nginx 1.24 on host {i}")],
                "relations": [{"from": format!("10.0.0.{i}"), "type": "runs", "to": "nginx"}]
            }));
        }
        let val = json!({"query": "nginx", "count": 15, "results": results});
        let json_str = serde_json::to_string(&val).unwrap();
        let toon_str = encode_tool_result("memory_search", &val).unwrap();

        assert!(toon_str.contains("results[15]{name,type,observations,relations}:"));
        assert!(toon_str.contains("10.0.0.0,host,"));
        assert!(
            toon_str.len() < (json_str.len() * 75) / 100,
            "expected >=25% savings: json={} toon={}",
            json_str.len(),
            toon_str.len()
        );
    }

    #[test]
    fn test_memory_read_prunes_empty_observations() {
        let val = json!({
            "entity_count": 1,
            "relation_count": 1,
            "entities": [{"name": "api.local", "type": "service", "observations": []}],
            "relations": [{"from": "api.local", "type": "uses", "to": "postgres"}]
        });
        let toon_str = encode_tool_result("memory_read", &val).unwrap();
        assert!(toon_str.contains("entities[1]{name,type}:"));
        assert!(toon_str.contains("relations[1]{from,type,to}:"));
        assert!(toon_str.contains("  api.local,uses,postgres"));
    }
}
