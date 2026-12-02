#!/usr/bin/env python3
"""
Project-Malaria — PentAGI-Inspired Observability & Exploit Search Engine
========================================================================
Provides backend capabilities for three PentAGI-style Task Detail tabs:
  1) Searches Tab + Multi-Engine Searcher:
     - Sploitus Exploit & Tool Searcher (faithful port of PentAGI's sploitus.go)
     - DuckDuckGo Web Searcher (keyless ddgs + HTML fallback)
     - Per-task persistent search log (`pipeline/evidence/task-<id>/search_logs.json`)
       merged with ARTEX PostgreSQL `activity` / `conversation_activities` search calls.
  2) Vector Store Tab:
     - Live pgvector `semantic_playbooks` explorer + `learned-*` skills overview
     - Chronological Retrieve / Store event feed (`vector_logs.json` + DB records)
     - Interactive semantic query runner from the UI.
  3) Files Tab:
     - Safe, root-contained Task File Explorer across:
       sandbox (`pipeline/sandboxes/task_<id>`), workspace (`pipeline/dsh-workspace`),
       evidence (`pipeline/evidence/task-<id>`), reports (`pipeline/reports/generated/task_<id>`),
       and learned_skills (`pipeline/artex/skills/learned-*`).
     - Text/Code/Markdown previewer + binary/PNG download & inline viewer.
"""
from __future__ import annotations

import datetime
import html as html_lib
import json
import mimetypes
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
EVIDENCE_DIR = HERE / "evidence"
SANDBOX_ROOT = HERE / "sandboxes"
WORKSPACE_DIR = HERE / "dsh-workspace"
REPORTS_OUT_DIR = HERE / "reports" / "generated"
SKILLS_DIR = HERE / "artex" / "skills"

SPLOITUS_API_URL = "https://sploitus.com/search"
MAX_SPLOITUS_SOURCE = 24 * 1024
MAX_SPLOITUS_TOTAL = 60 * 1024

_LOG_LOCK = threading.Lock()

_TEXT_EXTS = {
    ".py", ".go", ".js", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".env",
    ".md", ".txt", ".log", ".csv", ".tsv", ".xml", ".html", ".htm", ".css",
    ".sql", ".php", ".rb", ".java", ".c", ".h", ".cpp", ".rs", ".http", ".raw",
}
_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"}
_SKIP_DIR_NAMES = {".git", "node_modules", "__pycache__", ".next", ".venv", "venv"}
_SKIP_FILE_NAMES = {".DS_Store", "Thumbs.db"}


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()


def _task_evidence_dir(task_id: int) -> Path:
    tid = max(0, int(task_id or 0))
    d = EVIDENCE_DIR / f"task-{tid}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _read_json_list(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _write_json_list(path: Path, items: list[dict[str, Any]]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _psql_json(sql: str, timeout: int = 8) -> list[dict[str, Any]]:
    """Run a read-only JSON-returning query against pipeline-artex-db-1."""
    wrapped = f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql}) t;"
    try:
        proc = subprocess.run(
            ["docker", "exec", "-i", "pipeline-artex-db-1", "psql", "-U", "artex", "-d", "artex", "-t", "-A", "-c", wrapped],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            return []
        raw = (proc.stdout or "").strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


# =============================================================================
# 1. MULTI-ENGINE SEARCHERS (Sploitus + DuckDuckGo) & PERSISTENT SEARCH LOGS
# =============================================================================

def search_sploitus(
    query: str,
    *,
    exploit_type: str = "exploits",
    sort: str = "default",
    max_results: int = 10,
) -> dict[str, Any]:
    """Faithful port of PentAGI's `backend/pkg/tools/searchers/sploitus.go`."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "engine": "sploitus", "error": "query is required", "markdown": "", "items": []}

    etype = (exploit_type or "exploits").strip().lower()
    if etype not in ("exploits", "tools"):
        etype = "exploits"
    sort_by = (sort or "default").strip().lower()
    if sort_by not in ("default", "date", "score"):
        sort_by = "default"
    limit = max(1, min(int(max_results or 10), 25))

    req_body = json.dumps({
        "query": q,
        "type": etype,
        "sort": sort_by,
        "title": False,
        "offset": 0,
    }).encode("utf-8")

    referer = f"https://sploitus.com/?query={urllib.parse.quote(q)}"
    headers = {
        "Accept": "application/json",
        "Accept-Language": "en-US,en;q=0.9",
        "Content-Type": "application/json",
        "Origin": "https://sploitus.com",
        "Referer": referer,
        "User-Agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
        ),
        "sec-ch-ua": '"Not:A-Brand";v="99", "Google Chrome";v="145", "Chromium";v="145"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"macOS"',
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "DNT": "1",
    }

    req = urllib.request.Request(SPLOITUS_API_URL, data=req_body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        return {
            "ok": False,
            "engine": "sploitus",
            "error": f"Sploitus API HTTP {e.code}",
            "markdown": f"Sploitus API returned HTTP {e.code}.",
            "items": [],
        }
    except Exception as e:
        return {
            "ok": False,
            "engine": "sploitus",
            "error": f"Sploitus request failed: {e}",
            "markdown": f"Sploitus request failed: {e}",
            "items": [],
        }

    exploits = list(data.get("exploits") or [])[:limit]
    total = int(data.get("exploits_total") or len(exploits))

    lines: list[str] = [
        f"### Sploitus Exploit Search (`{etype}`)",
        f"**Query:** `{q}` · **Total matches:** {total}",
        "",
    ]
    if not exploits:
        lines.append("_No matching exploits/tools found on Sploitus._")
    else:
        total_chars = 0
        for idx, ex in enumerate(exploits, 1):
            title = str(ex.get("title") or ex.get("id") or "Untitled").strip()
            href = str(ex.get("href") or ex.get("download") or "").strip()
            score = ex.get("score")
            pub = str(ex.get("published") or "").strip()
            lang = str(ex.get("language") or "").strip()
            meta_parts = []
            if score:
                meta_parts.append(f"CVSS `{score}`")
            if pub:
                meta_parts.append(f"Published `{pub}`")
            if lang:
                meta_parts.append(f"Lang `{lang}`")
            if ex.get("type"):
                meta_parts.append(f"Source `{ex['type']}`")
            block = [f"#### {idx}. {title}"]
            if meta_parts:
                block.append(" · ".join(meta_parts))
            if href:
                block.append(f"- **URL:** {href}")
            src = str(ex.get("source") or "").strip()
            if src:
                if len(src) > 1200:
                    src = src[:1200] + "\n... (truncated)"
                block.append(f"```text\n{src}\n```")
            block.append("")
            chunk = "\n".join(block)
            if total_chars + len(chunk) > MAX_SPLOITUS_TOTAL:
                lines.append("_...remaining results truncated to preserve context budget._")
                break
            lines.append(chunk)
            total_chars += len(chunk)

    return {
        "ok": True,
        "engine": "sploitus",
        "query": q,
        "total": total,
        "count": len(exploits),
        "items": exploits,
        "markdown": "\n".join(lines).strip(),
    }


def _search_via_local_searxng_mcp(query: str, max_results: int = 8) -> list[dict[str, str]]:
    """Query Project-Malaria's self-hosted SearXNG MCP (`pipeline-search-mcp-1` on :8004)."""
    url = os.environ.get("SEARCH_MCP_URL", "http://127.0.0.1:8004/mcp")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    try:
        # 1) Initialize streamable-http MCP session
        init_body = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "malaria-obs", "version": "1.0"},
            },
        }).encode("utf-8")
        req1 = urllib.request.Request(url, data=init_body, headers=headers, method="POST")
        with urllib.request.urlopen(req1, timeout=10) as r1:
            sid = r1.headers.get("mcp-session-id") or r1.headers.get("Mcp-Session-Id") or ""
            _ = r1.read()

        call_headers = dict(headers)
        if sid:
            call_headers["mcp-session-id"] = sid
        call_body = json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "web_search",
                "arguments": {"query": query, "max_results": max_results},
            },
        }).encode("utf-8")
        req2 = urllib.request.Request(url, data=call_body, headers=call_headers, method="POST")
        with urllib.request.urlopen(req2, timeout=20) as r2:
            raw = r2.read().decode("utf-8", errors="replace")

        # Parse JSON or SSE data: line
        payload_obj = None
        for line in raw.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                line = line[5:].strip()
            if line.startswith("{"):
                try:
                    payload_obj = json.loads(line)
                    break
                except Exception:
                    continue
        if not isinstance(payload_obj, dict):
            return []
        result = payload_obj.get("result") or {}
        content = result.get("content") or []
        data_obj = None
        if isinstance(result.get("structuredContent"), dict):
            data_obj = result["structuredContent"]
        elif content and isinstance(content, list):
            txt = str((content[0] or {}).get("text") or "").strip()
            if txt.startswith("{"):
                data_obj = json.loads(txt)
        if not isinstance(data_obj, dict):
            return []
        out: list[dict[str, str]] = []
        for r in (data_obj.get("results") or [])[:max_results]:
            if not isinstance(r, dict):
                continue
            out.append({
                "title": str(r.get("title") or r.get("url") or "").strip(),
                "href": str(r.get("url") or r.get("href") or "").strip(),
                "snippet": str(r.get("snippet") or r.get("content") or "").strip(),
            })
        return out
    except Exception:
        return []


def search_duckduckgo(query: str, *, max_results: int = 8) -> dict[str, Any]:
    """Keyless web search backed by Project-Malaria's self-hosted SearXNG MCP (:8004),
    with ddgs and DuckDuckGo HTML fallback."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "engine": "duckduckgo", "error": "query is required", "markdown": "", "items": []}
    limit = max(1, min(int(max_results or 8), 15))
    items: list[dict[str, str]] = _search_via_local_searxng_mcp(q, max_results=limit)

    # 1) Try ddgs / duckduckgo_search if installed
    if not items:
        for mod_name in ("ddgs", "duckduckgo_search"):
            try:
                mod = __import__(mod_name)
                cls = getattr(mod, "DDGS", None)
                if cls is not None:
                    with cls() as ddgs:
                        raw_res = list(ddgs.text(q, max_results=limit))
                    for r in raw_res:
                        items.append({
                            "title": str(r.get("title") or "").strip(),
                            "href": str(r.get("href") or r.get("link") or "").strip(),
                            "snippet": str(r.get("body") or r.get("snippet") or "").strip(),
                        })
                    if items:
                        break
            except Exception:
                continue

    # 2) Pure-stdlib DuckDuckGo HTML endpoint fallback
    if not items:
        try:
            form = urllib.parse.urlencode({"q": q}).encode("utf-8")
            req = urllib.request.Request(
                "https://html.duckduckgo.com/html/",
                data=form,
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36"
                    ),
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept-Language": "en-US,en;q=0.9",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                page = resp.read(250000).decode("utf-8", errors="ignore")

            link_matches = re.findall(
                r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
                page,
                re.IGNORECASE | re.DOTALL,
            )
            snip_matches = re.findall(
                r'<a[^>]+class="result__snippet"[^>]*>(.*?)</a>|<div[^>]+class="result__snippet"[^>]*>(.*?)</div>',
                page,
                re.IGNORECASE | re.DOTALL,
            )
            for idx, (raw_href, raw_title) in enumerate(link_matches[:limit]):
                href = html_lib.unescape(raw_href)
                # Unwrap DuckDuckGo redirect uddg=...
                if "uddg=" in href:
                    qs = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)
                    if qs.get("uddg"):
                        href = qs["uddg"][0]
                title = html_lib.unescape(re.sub(r"<[^>]+>", "", raw_title)).strip()
                raw_snip = ""
                if idx < len(snip_matches):
                    raw_snip = snip_matches[idx][0] or snip_matches[idx][1] or ""
                snip = html_lib.unescape(re.sub(r"<[^>]+>", "", raw_snip)).strip()
                if title or href:
                    items.append({"title": title or href, "href": href, "snippet": snip})
        except Exception as e:
            return {
                "ok": False,
                "engine": "duckduckgo",
                "error": f"DuckDuckGo search failed: {e}",
                "markdown": f"DuckDuckGo search failed: {e}",
                "items": [],
            }

    lines = [
        f"### DuckDuckGo Search Results",
        f"**Query:** `{q}` · **Results:** {len(items)}",
        "",
    ]
    if not items:
        lines.append("_No web results returned._")
    else:
        for idx, it in enumerate(items, 1):
            lines.append(f"{idx}. **[{it['title']}]({it['href']})**")
            if it.get("snippet"):
                lines.append(f"   {it['snippet']}")
            lines.append("")

    return {
        "ok": True,
        "engine": "duckduckgo",
        "query": q,
        "count": len(items),
        "items": items,
        "markdown": "\n".join(lines).strip(),
    }


def _append_search_log(
    task_id: int,
    *,
    engine: str,
    query: str,
    result: str,
    result_count: int = 0,
    initiator: str = "pentester",
    executor: str = "searcher",
) -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    log_path = _task_evidence_dir(tid) / "search_logs.json"
    rec = {
        "id": f"srch_{int(time.time())}_{uuid.uuid4().hex[:6]}",
        "task_id": tid,
        "engine": engine,
        "query": query,
        "result": result[:40000],
        "result_count": int(result_count or 0),
        "initiator": initiator or "pentester",
        "executor": executor or "searcher",
        "created_at": _now_iso(),
    }
    with _LOG_LOCK:
        items = _read_json_list(log_path)
        items.append(rec)
        _write_json_list(log_path, items[-200:])
    return rec


def execute_and_log_search(
    *,
    task_id: int,
    query: str,
    engine: str = "auto",
    exploit_type: str = "exploits",
    sort: str = "default",
    max_results: int = 8,
    initiator: str = "pentester",
    executor: str = "searcher",
) -> dict[str, Any]:
    q = (query or "").strip()
    if not q:
        return {"ok": False, "error": "query is required"}

    eng = (engine or "auto").strip().lower()
    is_exploit_query = bool(re.search(
        r"\b(cve-\d{4}-\d+|exploit|poc|rce|sqli|xss|bypass|metasploit|payload|php\s*\d|apache\s*\d|nginx\s*\d|jquery\s*\d|wordpress|laravel|struts|spring)\b",
        q,
        re.IGNORECASE,
    ))

    results_logged: list[dict[str, Any]] = []
    combined_md: list[str] = []

    if eng == "sploitus":
        res = search_sploitus(q, exploit_type=exploit_type, sort=sort, max_results=max_results)
        rec = _append_search_log(
            task_id,
            engine="sploitus",
            query=q,
            result=res.get("markdown") or res.get("error") or "",
            result_count=int(res.get("count") or 0),
            initiator=initiator,
            executor=executor,
        )
        results_logged.append(rec)
        combined_md.append(res.get("markdown") or res.get("error") or "")
        return {
            "ok": bool(res.get("ok")),
            "engine": "sploitus",
            "query": q,
            "count": int(res.get("count") or 0),
            "log": rec,
            "markdown": "\n\n".join(combined_md),
            "error": res.get("error"),
        }

    if eng == "duckduckgo":
        res = search_duckduckgo(q, max_results=max_results)
        rec = _append_search_log(
            task_id,
            engine="duckduckgo",
            query=q,
            result=res.get("markdown") or res.get("error") or "",
            result_count=int(res.get("count") or 0),
            initiator=initiator,
            executor=executor,
        )
        results_logged.append(rec)
        combined_md.append(res.get("markdown") or res.get("error") or "")
        return {
            "ok": bool(res.get("ok")),
            "engine": "duckduckgo",
            "query": q,
            "count": int(res.get("count") or 0),
            "log": rec,
            "markdown": "\n\n".join(combined_md),
            "error": res.get("error"),
        }

    # "auto": run Sploitus first for exploit/CVE/version queries, and DuckDuckGo alongside
    any_ok = False
    total_count = 0
    if is_exploit_query:
        sp = search_sploitus(q, exploit_type=exploit_type, sort=sort, max_results=min(max_results, 8))
        rec_sp = _append_search_log(
            task_id,
            engine="sploitus",
            query=q,
            result=sp.get("markdown") or sp.get("error") or "",
            result_count=int(sp.get("count") or 0),
            initiator=initiator,
            executor=executor,
        )
        results_logged.append(rec_sp)
        if sp.get("ok"):
            any_ok = True
            total_count += int(sp.get("count") or 0)
            combined_md.append(sp.get("markdown") or "")

    ddg = search_duckduckgo(q, max_results=min(max_results, 8))
    rec_ddg = _append_search_log(
        task_id,
        engine="duckduckgo",
        query=q,
        result=ddg.get("markdown") or ddg.get("error") or "",
        result_count=int(ddg.get("count") or 0),
        initiator=initiator,
        executor=executor,
    )
    results_logged.append(rec_ddg)
    if ddg.get("ok"):
        any_ok = True
        total_count += int(ddg.get("count") or 0)
        combined_md.append(ddg.get("markdown") or "")

    return {
        "ok": any_ok,
        "engine": "auto",
        "query": q,
        "count": total_count,
        "logs": results_logged,
        "markdown": "\n\n---\n\n".join(x for x in combined_md if x),
    }


def _fetch_db_search_activities(task_id: int) -> list[dict[str, Any]]:
    """Pull historical web_search / cve / traffic_search tool calls for this task from ARTEX DB."""
    tid = int(task_id or 0)
    if tid <= 0:
        return []
    rows = _psql_json(f"""
        SELECT a.id, a.kind, a.tool, a.detail, a.ts, a.worker
        FROM activity a
        JOIN tasks t ON t.exploration_id = a.exploration_id
        WHERE t.id = {tid}
          AND a.tool IS NOT NULL
          AND (
              a.tool ILIKE '%web_search%'
              OR a.tool ILIKE '%sploitus%'
              OR a.tool ILIKE '%cve%'
              OR a.tool = 'search_exploits_and_web'
          )
        ORDER BY a.id ASC
        LIMIT 80
    """)
    # Also check linked conversation_activities
    conv_rows = _psql_json(f"""
        SELECT ca.id, ca.kind, ca.tool, ca.detail, ca.ts, 'chat' AS worker
        FROM conversation_activities ca
        JOIN conversation_links cl ON cl.conversation_id = ca.conversation_id
        WHERE cl.task_id = {tid}
          AND ca.tool IS NOT NULL
          AND (
              ca.tool ILIKE '%web_search%'
              OR ca.tool ILIKE '%sploitus%'
              OR ca.tool ILIKE '%cve%'
              OR ca.tool = 'search_exploits_and_web'
          )
        ORDER BY ca.id ASC
        LIMIT 80
    """)
    out: list[dict[str, Any]] = []
    for prefix, rlist in (("act", rows), ("cact", conv_rows)):
        for r in rlist:
            tool = str(r.get("tool") or "")
            if tool == "search_exploits_and_web":
                continue  # Already logged with richer detail in search_logs.json
            detail = str(r.get("detail") or "").strip()
            if not detail:
                continue
            eng = "cve_mcp" if "cve" in tool.lower() else ("sploitus" if "sploitus" in tool.lower() else "web_search")
            query_txt = detail[:220]
            try:
                parsed = json.loads(detail)
                if isinstance(parsed, dict):
                    query_txt = str(parsed.get("query") or parsed.get("q") or parsed.get("keyword") or parsed.get("arguments") or detail[:220])
            except Exception:
                pass
            out.append({
                "id": f"db_{prefix}_{r.get('id')}",
                "task_id": tid,
                "engine": eng,
                "query": query_txt,
                "result": detail if r.get("kind") == "tool_result" else "",
                "result_count": 0,
                "initiator": str(r.get("worker") or "agent"),
                "executor": tool,
                "created_at": str(r.get("ts") or _now_iso()),
            })
    return out


def list_search_logs(task_id: int, q: str = "", engine: str = "") -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    log_path = _task_evidence_dir(tid) / "search_logs.json"
    with _LOG_LOCK:
        local_logs = _read_json_list(log_path)
    db_logs = _fetch_db_search_activities(tid)

    all_logs = local_logs + db_logs
    all_logs.sort(key=lambda x: str(x.get("created_at") or ""))

    eng_filter = (engine or "").strip().lower()
    q_low = (q or "").strip().lower()
    filtered = []
    for it in all_logs:
        if eng_filter and eng_filter != "all" and str(it.get("engine") or "").lower() != eng_filter:
            continue
        if q_low:
            hay = " ".join([
                str(it.get("engine") or ""),
                str(it.get("query") or ""),
                str(it.get("result") or ""),
                str(it.get("initiator") or ""),
                str(it.get("executor") or ""),
            ]).lower()
            if q_low not in hay:
                continue
        filtered.append(it)

    engines_present = sorted({str(it.get("engine") or "").lower() for it in all_logs if it.get("engine")})
    return {
        "ok": True,
        "task_id": tid,
        "total": len(all_logs),
        "count": len(filtered),
        "engines": engines_present,
        "logs": filtered,
    }


# =============================================================================
# 2. VECTOR STORE TAB (pgvector semantic_playbooks + learned-* skills + logs)
# =============================================================================

def log_vector_store_event(
    *,
    task_id: int,
    action: str,
    query: str,
    result: str,
    doc_type: str = "playbook",
    tech_tags: list[str] | None = None,
    initiator: str = "pentester",
    executor: str = "pgvector",
) -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    vpath = _task_evidence_dir(tid) / "vector_logs.json"
    act = "store" if str(action or "").lower() in ("store", "save", "write", "crystallize") else "retrieve"
    rec = {
        "id": f"vec_{int(time.time())}_{uuid.uuid4().hex[:6]}",
        "task_id": tid,
        "action": act,
        "doc_type": doc_type or "playbook",
        "tech_tags": tech_tags or [],
        "query": str(query or "")[:1200],
        "result": str(result or "")[:20000],
        "initiator": initiator or "pentester",
        "executor": executor or "pgvector",
        "created_at": _now_iso(),
    }
    with _LOG_LOCK:
        items = _read_json_list(vpath)
        items.append(rec)
        _write_json_list(vpath, items[-200:])
    return rec


def get_vector_store_overview(task_id: int, q: str = "", action: str = "") -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    vpath = _task_evidence_dir(tid) / "vector_logs.json"
    with _LOG_LOCK:
        local_events = _read_json_list(vpath)

    playbooks = _psql_json("""
        SELECT id, fingerprint, title, vuln_class, tactic, tech_tags,
               playbook_text, source_kind, source_task_id, skill_slug,
               hit_count, created_at, updated_at
        FROM semantic_playbooks
        ORDER BY
            CASE WHEN source_task_id = """ + str(tid) + """ THEN 0 ELSE 1 END,
            hit_count DESC,
            updated_at DESC
        LIMIT 120
    """)

    # Synthesize PentAGI-style "Stored in memory" log entries for playbooks harvested from this task
    synth_events: list[dict[str, Any]] = []
    seen_pb_ids = set()
    for pb in playbooks:
        if int(pb.get("source_task_id") or 0) == tid:
            pb_id = pb.get("id")
            seen_pb_ids.add(pb_id)
            tags = pb.get("tech_tags") or []
            synth_events.append({
                "id": f"pb_store_{pb_id}",
                "task_id": tid,
                "action": "store",
                "doc_type": str(pb.get("source_kind") or "playbook"),
                "tech_tags": tags if isinstance(tags, list) else [],
                "query": str(pb.get("title") or ""),
                "result": (
                    f"**Class:** `{pb.get('vuln_class') or '-'}` · **Tactic:** `{pb.get('tactic') or '-'}` · "
                    f"**Hits:** `{pb.get('hit_count') or 0}`"
                    + (f" · **Skill:** `{pb.get('skill_slug')}`" if pb.get("skill_slug") else "")
                    + f"\n\n{pb.get('playbook_text') or ''}"
                ),
                "initiator": "crystallizer" if pb.get("source_kind") == "crystallized_technique" else "task_harvester",
                "executor": "pgvector",
                "created_at": str(pb.get("updated_at") or pb.get("created_at") or _now_iso()),
            })

    all_events = synth_events + local_events
    all_events.sort(key=lambda x: str(x.get("created_at") or ""))

    q_low = (q or "").strip().lower()
    act_low = (action or "").strip().lower()

    def _matches_q(obj: dict[str, Any]) -> bool:
        if not q_low:
            return True
        return q_low in json.dumps(obj, ensure_ascii=False).lower()

    filtered_events = [
        ev for ev in all_events
        if (not act_low or act_low == "all" or str(ev.get("action") or "").lower() == act_low)
        and _matches_q(ev)
    ]
    filtered_playbooks = [pb for pb in playbooks if _matches_q(pb)]

    learned_skills: list[dict[str, Any]] = []
    try:
        import skill_crystallizer
        ls = skill_crystallizer.get_learning_status()
        raw_skills = ls.get("learned_skills_artex") or ls.get("learned_skills") or []
        for sk in raw_skills:
            if isinstance(sk, str):
                sk_slug = sk.strip()
                desc = ""
                sk_md = SKILLS_DIR / sk_slug / "SKILL.md"
                if sk_md.is_file():
                    m_desc = re.search(r"^description:\s*(.+)$", sk_md.read_text(encoding="utf-8", errors="ignore"), re.MULTILINE)
                    if m_desc:
                        desc = m_desc.group(1).strip().strip("\"'")
                learned_skills.append({"slug": sk_slug, "name": sk_slug, "description": desc})
            elif isinstance(sk, dict):
                learned_skills.append(sk)
    except Exception:
        pass

    total_hits = sum(int(pb.get("hit_count") or 0) for pb in playbooks)
    task_pb_count = sum(1 for pb in playbooks if int(pb.get("source_task_id") or 0) == tid)

    return {
        "ok": True,
        "task_id": tid,
        "summary": {
            "total_playbooks": len(playbooks),
            "total_hits": total_hits,
            "task_playbooks": task_pb_count,
            "learned_skills_count": len(learned_skills),
            "logs_count": len(all_events),
        },
        "logs": filtered_events,
        "playbooks": filtered_playbooks,
        "learned_skills": learned_skills,
    }


def query_vector_store(task_id: int, query: str, limit: int = 8) -> dict[str, Any]:
    """Run an interactive semantic/keyword search against pgvector semantic_playbooks & log it."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "error": "query is required"}
    lim = max(1, min(int(limit or 8), 20))
    terms = [re.sub(r"[^a-zA-Z0-9._-]+", "", t).lower() for t in q.split() if len(t.strip()) >= 2][:8]

    all_pbs = _psql_json("""
        SELECT id, fingerprint, title, vuln_class, tactic, tech_tags,
               playbook_text, source_kind, source_task_id, skill_slug, hit_count, updated_at
        FROM semantic_playbooks
        ORDER BY hit_count DESC, updated_at DESC
        LIMIT 200
    """)
    scored: list[tuple[float, dict[str, Any]]] = []
    for pb in all_pbs:
        hay = " ".join([
            str(pb.get("title") or ""),
            str(pb.get("vuln_class") or ""),
            str(pb.get("tactic") or ""),
            str(pb.get("playbook_text") or ""),
            " ".join(pb.get("tech_tags") or []) if isinstance(pb.get("tech_tags"), list) else "",
        ]).lower()
        score = 0.0
        if q.lower() in hay:
            score += 5.0
        for t in terms:
            if t in hay:
                score += 2.0
        if score > 0:
            score += min(3.0, float(pb.get("hit_count") or 0) * 0.15)
            scored.append((score, pb))
    scored.sort(key=lambda pair: pair[0], reverse=True)
    matches = [p for _, p in scored[:lim]]

    md_lines = [f"**Matched {len(matches)} playbook(s) in `pgvector` for:** `{q}`", ""]
    for idx, m in enumerate(matches, 1):
        tags = ", ".join(m.get("tech_tags") or []) if isinstance(m.get("tech_tags"), list) else ""
        md_lines.append(f"#### {idx}. {m.get('title')}")
        md_lines.append(
            f"- Class: `{m.get('vuln_class') or '-'}` · Hits: `{m.get('hit_count') or 0}`"
            + (f" · Tags: `{tags}`" if tags else "")
            + (f" · Skill: `{m.get('skill_slug')}`" if m.get("skill_slug") else "")
        )
        md_lines.append(str(m.get("playbook_text") or "")[:600])
        md_lines.append("")

    ev = log_vector_store_event(
        task_id=task_id,
        action="retrieve",
        query=q,
        result="\n".join(md_lines).strip(),
        doc_type="playbook",
        initiator="operator",
        executor="pgvector",
    )
    return {
        "ok": True,
        "task_id": task_id,
        "query": q,
        "count": len(matches),
        "matches": matches,
        "log": ev,
    }


# =============================================================================
# 3. FILES TAB (Safe Root-Contained Task File Explorer + Preview + Download)
# =============================================================================

def _task_file_roots(task_id: int) -> dict[str, tuple[str, Path]]:
    tid = max(0, int(task_id or 0))
    return {
        "evidence": ("Evidence & Screenshots", EVIDENCE_DIR / f"task-{tid}"),
        "reports": ("Generated Reports", REPORTS_OUT_DIR / f"task_{tid}"),
        "skills": ("Auto-Learned Skills", SKILLS_DIR),
        "sandbox": ("Task Kali Sandbox", SANDBOX_ROOT / f"task_{tid}"),
        "workspace": ("Shared Workspace", WORKSPACE_DIR),
    }


def _safe_resolve_file(task_id: int, group: str, rel_path: str) -> tuple[Path, str] | None:
    roots = _task_file_roots(task_id)
    if group not in roots:
        return None
    _, root_dir = roots[group]
    if not root_dir.exists():
        return None
    clean_rel = (rel_path or "").strip().lstrip("/")
    if not clean_rel or ".." in Path(clean_rel).parts:
        return None
    if group == "skills" and not clean_rel.startswith("learned-"):
        return None
    target = (root_dir / clean_rel).resolve()
    try:
        target.relative_to(root_dir.resolve())
    except ValueError:
        return None
    if not target.is_file():
        return None
    mime, _ = mimetypes.guess_type(str(target))
    return target, mime or "application/octet-stream"


def list_task_files(task_id: int, q: str = "", group: str = "") -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    roots = _task_file_roots(tid)
    q_low = (q or "").strip().lower()
    grp_filter = (group or "").strip().lower()

    files: list[dict[str, Any]] = []
    group_counts: dict[str, int] = {}

    for gkey, (glabel, gdir) in roots.items():
        group_counts[gkey] = 0
        if not gdir.is_dir():
            continue
        added_in_group = 0
        per_group_limit = 160
        for dirpath, dirnames, filenames in os.walk(gdir):
            dirnames[:] = [
                d for d in sorted(dirnames)
                if d not in _SKIP_DIR_NAMES
                and (gkey != "skills" or Path(dirpath) != gdir or d.startswith("learned-"))
            ]
            # For skills root, skip top-level files not inside learned-* dirs
            if gkey == "skills" and Path(dirpath) == gdir:
                continue
            for fn in sorted(filenames):
                if fn in _SKIP_FILE_NAMES:
                    continue
                fp = Path(dirpath) / fn
                try:
                    st = fp.stat()
                except OSError:
                    continue
                rel = str(fp.relative_to(gdir))
                ext = fp.suffix.lower()
                group_counts[gkey] += 1
                if grp_filter and grp_filter != "all" and grp_filter != gkey:
                    continue
                if q_low and q_low not in rel.lower() and q_low not in fn.lower() and q_low not in glabel.lower():
                    continue
                if added_in_group >= per_group_limit:
                    continue
                added_in_group += 1
                files.append({
                    "id": f"{gkey}:{rel}",
                    "group": gkey,
                    "group_label": glabel,
                    "name": fn,
                    "path": rel,
                    "ext": ext,
                    "size_bytes": st.st_size,
                    "modified_at": datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).astimezone().isoformat(),
                    "is_text": ext in _TEXT_EXTS or st.st_size < 4096 and ext == "",
                    "is_image": ext in _IMAGE_EXTS,
                    "download_url": (
                        f"/model-studio-api/observability/files/download?"
                        f"task_id={tid}&group={urllib.parse.quote(gkey)}&path={urllib.parse.quote(rel)}"
                    ),
                })

    files.sort(key=lambda x: (
        ["evidence", "reports", "sandbox", "workspace", "skills"].index(x["group"])
        if x["group"] in ["evidence", "reports", "sandbox", "workspace", "skills"] else 9,
        x["path"].lower(),
    ))
    return {
        "ok": True,
        "task_id": tid,
        "total": sum(group_counts.values()),
        "count": len(files),
        "groups": [
            {"key": k, "label": lbl, "count": group_counts.get(k, 0)}
            for k, (lbl, _) in roots.items()
        ],
        "files": files,
    }


def read_task_file(task_id: int, group: str, rel_path: str) -> dict[str, Any]:
    resolved = _safe_resolve_file(task_id, group, rel_path)
    if not resolved:
        return {"ok": False, "error": "File not found or access denied"}
    fpath, mime = resolved
    ext = fpath.suffix.lower()
    st = fpath.stat()
    tid = max(0, int(task_id or 0))
    dl_url = (
        f"/model-studio-api/observability/files/download?"
        f"task_id={tid}&group={urllib.parse.quote(group)}&path={urllib.parse.quote(rel_path)}"
    )
    if ext in _IMAGE_EXTS:
        return {
            "ok": True,
            "kind": "image",
            "name": fpath.name,
            "path": rel_path,
            "group": group,
            "mime": mime,
            "size_bytes": st.st_size,
            "download_url": dl_url,
            "preview_url": dl_url + "&inline=1",
        }
    if ext not in _TEXT_EXTS and st.st_size > 8192:
        return {
            "ok": True,
            "kind": "binary",
            "name": fpath.name,
            "path": rel_path,
            "group": group,
            "mime": mime,
            "size_bytes": st.st_size,
            "download_url": dl_url,
            "content": "",
        }
    max_bytes = 220 * 1024
    raw = fpath.read_bytes()
    truncated = len(raw) > max_bytes
    text = raw[:max_bytes].decode("utf-8", errors="replace")
    return {
        "ok": True,
        "kind": "text",
        "name": fpath.name,
        "path": rel_path,
        "group": group,
        "ext": ext,
        "mime": mime,
        "size_bytes": st.st_size,
        "truncated": truncated,
        "download_url": dl_url,
        "content": text,
    }


def resolve_task_file_download(task_id: int, group: str, rel_path: str) -> tuple[Path, str, str] | None:
    resolved = _safe_resolve_file(task_id, group, rel_path)
    if not resolved:
        return None
    fpath, mime = resolved
    return fpath, mime, fpath.name
