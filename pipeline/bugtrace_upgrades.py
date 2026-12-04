#!/usr/bin/env python3
"""
bugtrace_upgrades.py — Local-First Anti-False-Positive, Q-Learning FP Memory, Web Surface & Auth Engine
=======================================================================================================
Upgrades Project-Malaria with BugTraceAI-inspired defensive quality gates while staying 100% Local-First:
  1. Web Surface Pre-Filter:
     - URL Pattern Deduplicator (/products/1, /products/2 -> /products/{int})
     - JS Endpoint Mining (HTML <script src> + JS bundles)
     - Optional SPA Hydration (via local Playwright `shot` container /hydrate)
     - Optional Wayback Machine CDX historical URL discovery
  2. Deterministic Anti-False-Positive Engine + Traffic Differential Analyzer:
     - ZERO_AB_DIFF: detects identical response lengths on TRUE vs FALSE probes of the same syntax
     - REFLECTION_LENGTH_ARTIFACT: detects byte differences that merely equal URL/payload reflection length
     - BASELINE_COLLAPSE_EMPTY_PAGE: detects when all probes collapse to empty/not-found vs baseline page
     - UNBACKED_EXFIL_CLAIM: detects "data exfiltration / extracted user()/db/version" without real values
     - WAF_BLOCK_EVIDENCE, SELF_CONTRADICTORY_EVIDENCE, UNVALIDATED_XSS_REFLECTION, MISSING_CONCRETE_EVIDENCE
  3. Adaptive FP-Learning Memory (Q-Learning + UCB1 Mistake Memory):
     - Learns from operator false_positive / noise / confirmed labels
     - Persists per-(vuln_class, signal, target/WAF) Q_FP values in pipeline/reports/fp_learning_memory.json
     - Applies learned FP penalties & injects past mistake lessons into future Skeptical Judge runs
  4. Blind Multi-Persona Skeptical Judge + Local Vision Screenshot Validator + Auto-Judge Gate:
     - Strips worker hype before Blind Review (prevents LLM Confirmation Bias)
     - Multi-perspective triage (Skeptical Reviewer + HTTP/Code Auditor + Vision Validator)
     - Mandatory Pre-Report Gate & batch task auto-judge
  5. Target Auth YAML (Bearer / Login + RFC 6238 TOTP 2FA) Manager
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import ssl
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

PIPELINE_DIR = Path(__file__).resolve().parent
DATA_DIR = PIPELINE_DIR / "reports"
DATA_DIR.mkdir(parents=True, exist_ok=True)
AUTH_STORE_PATH = DATA_DIR / "task_auth_configs.json"
VERDICT_STORE_PATH = DATA_DIR / "skeptical_verdicts.json"
FP_MEMORY_PATH = DATA_DIR / "fp_learning_memory.json"
EVIDENCE_DIR = PIPELINE_DIR / "evidence"

LITELLM_BASE = os.environ.get("LITELLM_BASE", "http://127.0.0.1:4000/v1").rstrip("/")
LITELLM_KEY = os.environ.get("LITELLM_KEY", os.environ.get("LITELLM_MASTER_KEY", "sk-local-cybertiel-master-key"))
JUDGE_MODEL = os.environ.get("SKEPTICAL_JUDGE_MODEL", "cyber-model")
VISION_MODEL = os.environ.get("VISION_MODEL", "vision")
SHOT_URL = os.environ.get("SHOT_URL", "http://127.0.0.1:9000").rstrip("/")
ARTEX_DB_CONTAINER = os.environ.get("ARTEX_DB_CONTAINER", "pipeline-artex-db-1")

# Per-class skeptical score thresholds (0-10) inspired by BugTraceAI [SKEPTICAL_THRESHOLDS]
SKEPTICAL_THRESHOLDS: dict[str, int] = {
    "RCE": 4,
    "SQLI": 6,
    "SQL": 6,
    "XXE": 5,
    "SSRF": 5,
    "LFI": 5,
    "XSS": 5,
    "JWT": 6,
    "FILE_UPLOAD": 6,
    "IDOR": 6,
    "AUTH": 6,
    "DEFAULT": 5,
}

# Q-Learning hyperparameters for Adaptive False-Positive Learning
QL_ALPHA = 0.35          # Learning rate for TD Q-update: Q <- Q + alpha * (r - Q)
QL_UCB_C = 0.40          # Exploration/uncertainty weight for audit visibility
QL_MAX_LESSONS = 60

# =============================================================================
# Shared Persistence & Local ARTEX Postgres Reader (read-only)
# =============================================================================

def _load_json_store(path: Path) -> dict[str, Any]:
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def _save_json_store(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


def _query_artex_pg_json(sql: str) -> list[dict[str, Any]]:
    """Read-only JSON query against pipeline-artex-db-1 (safe fallback to [] if unavailable)."""
    wrapped = f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql}) t;"
    try:
        proc = subprocess.run(
            ["docker", "exec", ARTEX_DB_CONTAINER, "psql", "-U", "artex", "-d", "artex", "-t", "-A", "-c", wrapped],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if proc.returncode != 0:
            return []
        raw = (proc.stdout or "").strip()
        if not raw:
            return []
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def fetch_finding_traffic_snapshots(finding_id: int | str) -> list[dict[str, Any]]:
    """Load real captured traffic snapshots bound to a finding from ARTEX DB."""
    try:
        fid = int(str(finding_id).strip())
    except Exception:
        return []
    if fid <= 0:
        return []
    sql = (
        "SELECT b.role, b.note, s.method, s.status, s.resp_len, s.req_len, s.url, "
        "COALESCE(s.content_type, '') AS content_type, "
        "LEFT(COALESCE(s.resp_head, ''), 600) AS resp_head "
        "FROM finding_traffic_bindings b "
        "JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id "
        f"WHERE b.finding_id = {fid} ORDER BY b.position ASC, b.created_at ASC LIMIT 40"
    )
    return _query_artex_pg_json(sql)


def fetch_finding_row(finding_id: int | str) -> dict[str, Any] | None:
    try:
        fid = int(str(finding_id).strip())
    except Exception:
        return None
    if fid <= 0:
        return None
    sql = (
        "SELECT id, task_id, COALESCE(name, '') AS name, COALESCE(vulnclass, '') AS vulnclass, "
        "COALESCE(severity, 'medium') AS severity, COALESCE(status, 'pending') AS status, "
        "COALESCE(summary, '') AS summary, COALESCE(evidence, '') AS evidence "
        f"FROM findings WHERE id = {fid} LIMIT 1"
    )
    rows = _query_artex_pg_json(sql)
    return rows[0] if rows else None


def fetch_task_findings(task_id: int) -> list[dict[str, Any]]:
    if task_id <= 0:
        return []
    sql = (
        "SELECT id, task_id, COALESCE(name, '') AS name, COALESCE(vulnclass, '') AS vulnclass, "
        "COALESCE(severity, 'medium') AS severity, COALESCE(status, 'pending') AS status, "
        "COALESCE(summary, '') AS summary, COALESCE(evidence, '') AS evidence "
        f"FROM findings WHERE task_id = {int(task_id)} ORDER BY id ASC LIMIT 60"
    )
    return _query_artex_pg_json(sql)


# =============================================================================
# 1. Web Surface Pre-Filter (URL Dedup + JS Mining + SPA Hydration + Wayback)
# =============================================================================

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DATE_RE = re.compile(r"^\d{4}[-/]\d{2}[-/]\d{2}$")
_INT_RE = re.compile(r"^\d+$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_SLUG_ID_RE = re.compile(r"^([a-zA-Z0-9_-]{2,40})-(\d{2,}|[0-9a-fA-F]{8,})$")
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")

_STATIC_EXTS = {
    ".css", ".scss", ".less", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".wav",
    ".avi", ".mov", ".pdf", ".zip", ".gz", ".tar", ".map",
}

_NOISE_PREFIXES = (
    "http://www.w3.org", "https://www.w3.org", "http://schemas.", "https://schemas.",
    "https://fonts.googleapis.com", "https://fonts.gstatic.com", "data:", "javascript:", "mailto:", "tel:",
)

_SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.IGNORECASE)

_JS_ENDPOINT_PATTERNS = [
    re.compile(r"""\bfetch\s*\(\s*["'`]([^"'`\s]{2,200})["'`]"""),
    re.compile(r"""\baxios\.(?:get|post|put|delete|patch|request)\s*\(\s*["'`]([^"'`\s]{2,200})["'`]"""),
    re.compile(r"""\.open\s*\(\s*["'](?:GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)["']\s*,\s*["'`]([^"'`\s]{2,200})["'`]""", re.IGNORECASE),
    re.compile(r"""["'`](/(?:api|v[0-9]+|graphql|rest|auth|oauth|admin|internal|backend|rpc|webhook|uploads?|download|export|user|users|account|session|token|config|health|metrics|debug|status|task|tasks|order|orders|payment|product|products|search)[A-Za-z0-9_./:${}-]{0,160})["'`]"""),
    re.compile(r"""(?:url|endpoint|path|route|apiUrl|baseURL|href)\s*[:=]\s*["'`]((?:/|https?://)[^"'`\s]{2,180})["'`]""", re.IGNORECASE),
]


def _normalize_segment(seg: str) -> str:
    if not seg:
        return ""
    if _UUID_RE.match(seg):
        return "{uuid}"
    if _DATE_RE.match(seg):
        return "{date}"
    if _INT_RE.match(seg):
        return "{int}"
    if _JWT_RE.match(seg):
        return "{jwt}"
    if _HEX_RE.match(seg):
        return "{hash}"
    if len(seg) >= 24 and re.match(r"^[A-Za-z0-9_-]+$", seg) and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg):
        return "{token}"
    m = _SLUG_ID_RE.match(seg)
    if m:
        return f"{m.group(1)}-{{id}}"
    return seg


def normalize_url_pattern(raw_url: str) -> str:
    """Convert concrete URL to canonical route template for deduplication."""
    s = (raw_url or "").strip()
    if not s:
        return ""
    s_clean = re.sub(r"\$\{[^}]+\}", "{var}", s)
    parsed = urllib.parse.urlsplit(s_clean)
    scheme = (parsed.scheme or "").lower()
    netloc = (parsed.netloc or "").lower()
    raw_path = parsed.path or "/"
    parts = [_normalize_segment(p) for p in raw_path.split("/")]
    norm_path = "/".join(parts)
    if not norm_path.startswith("/") and (scheme or netloc):
        norm_path = "/" + norm_path
    norm_path = re.sub(r"/{2,}", "/", norm_path)
    q_keys = sorted({k for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True) if k})
    q_sig = ("?" + "&".join(f"{k}=" for k in q_keys)) if q_keys else ""
    prefix = f"{scheme}://{netloc}" if (scheme and netloc) else (netloc if netloc else "")
    return f"{prefix}{norm_path}{q_sig}"


def dedup_urls(urls: list[str], max_per_pattern: int = 1) -> dict[str, Any]:
    """Deduplicate URLs by normalized route template."""
    max_per_pattern = max(1, min(int(max_per_pattern or 1), 10))
    cleaned: list[str] = []
    seen_exact: set[str] = set()
    for u in urls or []:
        s = str(u or "").strip()
        if not s or s.startswith("#"):
            continue
        if s not in seen_exact:
            seen_exact.add(s)
            cleaned.append(s)

    groups: dict[str, list[str]] = {}
    order: list[str] = []
    for u in cleaned:
        pat = normalize_url_pattern(u)
        if not pat:
            continue
        if pat not in groups:
            groups[pat] = []
            order.append(pat)
        groups[pat].append(u)

    kept: list[str] = []
    pattern_rows: list[dict[str, Any]] = []
    for pat in order:
        samples = groups[pat]
        chosen = samples[:max_per_pattern]
        kept.extend(chosen)
        pattern_rows.append({
            "pattern": pat,
            "count": len(samples),
            "representative": samples[0],
            "samples": samples[:5],
            "collapsed": max(0, len(samples) - len(chosen)),
        })

    total_in = len(cleaned)
    total_out = len(kept)
    saved_pct = round(((total_in - total_out) / total_in) * 100, 1) if total_in > 0 else 0.0
    return {
        "ok": True,
        "input_count": total_in,
        "unique_patterns": len(pattern_rows),
        "kept_count": total_out,
        "collapsed_count": max(0, total_in - total_out),
        "savings_percent": saved_pct,
        "kept_urls": kept,
        "patterns": pattern_rows,
    }


def _http_fetch_text(url: str, headers: dict[str, str] | None = None, timeout_sec: int = 10, max_bytes: int = 1_500_000) -> tuple[int, str, str]:
    hdrs = {
        "User-Agent": "Project-Malaria-WebIntel/1.0 (+authorized-security-assessment)",
        "Accept": "text/html,application/javascript,application/json,*/*;q=0.8",
    }
    if headers:
        for k, v in headers.items():
            if k and v is not None:
                hdrs[str(k)] = str(v)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, timeout=timeout_sec, context=ctx) as resp:
        ctype = resp.headers.get("Content-Type", "")
        raw = resp.read(max_bytes)
        return resp.status, ctype, raw.decode("utf-8", errors="replace")


def _extract_endpoints_from_js(js_text: str, base_url: str = "") -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for pat in _JS_ENDPOINT_PATTERNS:
        for m in pat.finditer(js_text or ""):
            cand = (m.group(1) or "").strip()
            if not cand or len(cand) < 2 or len(cand) > 200:
                continue
            low = cand.lower()
            if any(low.startswith(p) for p in _NOISE_PREFIXES):
                continue
            if any(c in cand for c in ("\n", "\r", " ", "<", ">", "\\n")):
                continue
            path_part = urllib.parse.urlsplit(cand).path.lower()
            if any(path_part.endswith(ext) for ext in _STATIC_EXTS):
                continue
            if cand.startswith("//"):
                continue
            resolved = urllib.parse.urljoin(base_url, cand) if (base_url and cand.startswith("/")) else cand
            if resolved not in seen:
                seen.add(resolved)
                found.append(resolved)
    return found


def _fetch_wayback_urls(target_url: str, limit: int = 120) -> tuple[list[str], str]:
    """Passively query Wayback Machine CDX API for historical URLs on the target host."""
    host = urllib.parse.urlsplit(target_url).hostname or target_url.strip()
    if not host or host in ("localhost", "127.0.0.1"):
        return [], "Wayback skipped for local host"
    cdx = (
        f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(host)}/*"
        f"&output=json&fl=original&collapse=urlkey&limit={max(10, min(limit, 250))}"
    )
    try:
        req = urllib.request.Request(cdx, headers={"User-Agent": "Project-Malaria-WebIntel/1.0"})
        with urllib.request.urlopen(req, timeout=12) as resp:
            rows = json.loads(resp.read(1_000_000).decode("utf-8", errors="replace"))
        out: list[str] = []
        for row in rows[1:]:
            if isinstance(row, list) and row:
                u = str(row[0]).strip()
                path_low = urllib.parse.urlsplit(u).path.lower()
                if u.startswith(("http://", "https://")) and not any(path_low.endswith(ext) for ext in _STATIC_EXTS):
                    out.append(u)
        return out, ""
    except Exception as e:
        return [], f"Wayback CDX unavailable ({type(e).__name__}: {e})"


def _hydrate_spa_via_shot(target_url: str, headers: dict[str, str] | None = None, wait_ms: int = 2500) -> tuple[dict[str, Any] | None, str]:
    """Call local Playwright `shot` container (/hydrate) to render SPA and capture XHR/Fetch + dynamic JS."""
    body = json.dumps({
        "url": target_url,
        "wait_ms": wait_ms,
        "timeout_ms": 20000,
        "headers": headers or {},
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{SHOT_URL}/hydrate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if data.get("ok"):
            return data, ""
        return None, str(data.get("error") or "SPA hydrate returned not ok")
    except Exception as e:
        return None, f"SPA hydration unavailable ({type(e).__name__}: {e})"


def dedup_and_mine_js(payload: dict[str, Any]) -> dict[str, Any]:
    """Run URL Pattern Dedup + JS Endpoint Mining + optional SPA Hydration & Wayback Archive."""
    raw_urls = payload.get("urls") or []
    if isinstance(raw_urls, str):
        raw_urls = [line.strip() for line in re.split(r"[\r\n,]+", raw_urls) if line.strip()]
    target_url = str(payload.get("target_url") or "").strip()
    if target_url and target_url not in raw_urls:
        raw_urls = [target_url] + list(raw_urls)

    max_per_pattern = int(payload.get("max_per_pattern") or 1)
    mine_js = bool(payload.get("mine_js", True))
    use_spa = bool(payload.get("use_spa_hydration", False))
    use_wayback = bool(payload.get("use_wayback", False))
    max_js_files = max(1, min(int(payload.get("max_js_files") or 10), 25))
    timeout_sec = max(3, min(int(payload.get("timeout_sec") or 10), 30))
    auth_headers = payload.get("headers") if isinstance(payload.get("headers"), dict) else {}
    task_id = int(payload.get("task_id") or 0)

    if task_id > 0 and not auth_headers:
        saved_auth = get_task_auth_config(task_id, reveal=True)
        if saved_auth.get("configured"):
            auth_headers = build_auth_headers_from_config(saved_auth.get("parsed") or {})

    js_snippets = payload.get("js_snippets") or []
    mined_endpoints: list[dict[str, str]] = []
    mined_seen: set[str] = set()
    js_files_scanned: list[dict[str, Any]] = []
    wayback_urls: list[str] = []
    spa_xhr_urls: list[str] = []
    warnings: list[str] = []

    def _record_mined(ep: str, source: str):
        if ep not in mined_seen:
            mined_seen.add(ep)
            mined_endpoints.append({"endpoint": ep, "pattern": normalize_url_pattern(ep), "source": source})

    # 1) Inline JS snippets
    if isinstance(js_snippets, list):
        for idx, item in enumerate(js_snippets):
            src = str(item.get("source") or f"snippet-{idx + 1}") if isinstance(item, dict) else f"snippet-{idx + 1}"
            code = str(item.get("content") or "") if isinstance(item, dict) else str(item or "")
            for ep in _extract_endpoints_from_js(code, target_url):
                _record_mined(ep, src)

    # 2) Optional Wayback Machine CDX historical URLs
    if use_wayback and target_url.startswith(("http://", "https://")):
        wb, werr = _fetch_wayback_urls(target_url)
        wayback_urls = wb
        if werr:
            warnings.append(werr)

    # 3) Optional SPA Hydration (Playwright Chromium in shot container)
    js_queue: list[tuple[str, str]] = []
    queued_urls: set[str] = set()
    if use_spa and target_url.startswith(("http://", "https://")):
        spa_data, serr = _hydrate_spa_via_shot(target_url, auth_headers)
        if serr:
            warnings.append(serr)
        elif spa_data:
            origin_host = urllib.parse.urlsplit(target_url).netloc
            for xu in spa_data.get("xhr_endpoints") or []:
                if not xu.lower().endswith(".js"):
                    spa_xhr_urls.append(xu)
                    _record_mined(xu, "spa-xhr")
                elif urllib.parse.urlsplit(xu).netloc == origin_host and xu not in queued_urls:
                    queued_urls.add(xu)
                    js_queue.append((xu, target_url))
            for su in spa_data.get("scripts") or []:
                if urllib.parse.urlsplit(su).netloc == origin_host and su not in queued_urls:
                    queued_urls.add(su)
                    js_queue.append((su, target_url))
            for lu in spa_data.get("links") or []:
                if urllib.parse.urlsplit(lu).netloc == origin_host:
                    _record_mined(lu, "spa-dom")
            for ep in _extract_endpoints_from_js(spa_data.get("html") or "", target_url):
                _record_mined(ep, "spa-html")

    # 4) Live fetch HTML/JS bundles
    if mine_js:
        for u in raw_urls[:max_js_files]:
            if not u.startswith(("http://", "https://")):
                continue
            path_low = urllib.parse.urlsplit(u).path.lower()
            if path_low.endswith((".js", ".mjs")):
                if u not in queued_urls:
                    queued_urls.add(u)
                    js_queue.append((u, u))
            else:
                try:
                    status, _ctype, text = _http_fetch_text(u, auth_headers, timeout_sec)
                    for ep in _extract_endpoints_from_js(text, u):
                        _record_mined(ep, u)
                    for src_match in _SCRIPT_SRC_RE.findall(text):
                        full_js = urllib.parse.urljoin(u, src_match.strip())
                        if full_js.startswith(("http://", "https://")) and full_js not in queued_urls:
                            if urllib.parse.urlsplit(full_js).netloc == urllib.parse.urlsplit(u).netloc:
                                queued_urls.add(full_js)
                                js_queue.append((full_js, u))
                except Exception as e:
                    warnings.append(f"Fetch {u} skipped: {type(e).__name__}: {e}")

        for js_url, origin_url in js_queue[:max_js_files]:
            try:
                status, _ctype, js_body = _http_fetch_text(js_url, auth_headers, timeout_sec)
                eps = _extract_endpoints_from_js(js_body, origin_url)
                js_files_scanned.append({"url": js_url, "status": status, "bytes": len(js_body), "endpoints_found": len(eps)})
                for ep in eps:
                    _record_mined(ep, js_url)
            except Exception as e:
                warnings.append(f"JS fetch {js_url} skipped: {type(e).__name__}: {e}")

    combined_urls = list(raw_urls) + wayback_urls + [m["endpoint"] for m in mined_endpoints]
    dedup_res = dedup_urls(combined_urls, max_per_pattern=max_per_pattern)

    return {
        "ok": True,
        "dedup": dedup_res,
        "js_mining": {
            "enabled": mine_js,
            "spa_hydration_used": use_spa,
            "spa_xhr_count": len(spa_xhr_urls),
            "wayback_used": use_wayback,
            "wayback_count": len(wayback_urls),
            "js_files_scanned": js_files_scanned,
            "mined_count": len(mined_endpoints),
            "endpoints": mined_endpoints[:200],
        },
        "warnings": warnings,
    }


# =============================================================================
# 2. Deterministic Anti-False-Positive Rules + Traffic Differential Analyzer
# =============================================================================

def _normalize_vuln_key(vuln_class: str, title: str = "") -> str:
    txt = f"{vuln_class} {title}".upper()
    if "SQL" in txt:
        return "SQLI"
    for k in ("RCE", "XSS", "SSRF", "XXE", "LFI", "IDOR", "JWT", "FILE_UPLOAD", "AUTH"):
        if k in txt:
            return k
    return "DEFAULT"


def _extract_domain_and_waf(text: str, snapshots: list[dict[str, Any]]) -> tuple[str, str]:
    domain = ""
    waf = "none"
    for s in snapshots:
        u = str(s.get("url") or "")
        if u.startswith(("http://", "https://")) and not domain:
            domain = (urllib.parse.urlsplit(u).hostname or "").lower()
        head = str(s.get("resp_head") or "").lower()
        if "cloudflare" in head or "cf-ray" in head:
            waf = "cloudflare"
        elif "akamai" in head:
            waf = "akamai"
        elif "awselb" in head or "x-amzn" in head:
            waf = "aws_waf"
        elif "incapsula" in head or "imperva" in head:
            waf = "imperva"
    low = (text or "").lower()
    if waf == "none":
        for w in ("cloudflare", "modsecurity", "aws waf", "akamai", "imperva", "fortiweb", "sucuri"):
            if w in low:
                waf = w.replace(" ", "_")
                break
    if not domain:
        m = re.search(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", text or "")
        if m:
            domain = m.group(1).lower()
    return domain, waf


def _sql_probe_syntax_skeleton(url: str) -> tuple[str, str]:
    """Normalize a probe URL into (syntax_skeleton, literal_value) so we can detect
    same-syntax TRUE vs FALSE probes like left(user(),1)='p' vs left(user(),1)='z'."""
    decoded = urllib.parse.unquote(url or "")
    # Replace quoted single-char / short literal comparisons ='p', ='z', ='5', ='9', <'z', >'a'
    literals: list[str] = []

    def _sub_lit(m: re.Match) -> str:
        literals.append(m.group(2))
        return f"{m.group(1)}'{{LIT}}'"

    skel = re.sub(r"([=<>!]+\s*)'([^']{1,12})'", _sub_lit, decoded)
    # Also normalize simple numeric comparisons like =1 vs =2
    def _sub_num(m: re.Match) -> str:
        literals.append(m.group(2))
        return f"{m.group(1)}{{NUM}}"

    skel = re.sub(r"(\b(?:AND|OR)\s+\d+\s*[=<>!]+\s*)(\d+)", _sub_num, skel, flags=re.I)
    return skel, "|".join(literals)


def run_deterministic_anti_fp_rules(
    title: str,
    vuln_class: str,
    severity: str,
    summary: str,
    evidence: str,
    snapshots: list[dict[str, Any]] | None = None,
    has_vision_confirmed: bool = False,
) -> dict[str, Any]:
    """Zero-LLM mathematical & structural anti-false-positive checks."""
    vkey = _normalize_vuln_key(vuln_class, f"{title} {summary}")
    snaps = snapshots or []
    full_text = f"{title}\n{summary}\n{evidence}"
    ev = (evidence or "").strip()

    triggered_codes: list[str] = []
    reasons_th: list[str] = []
    penalty = 0
    hard_fp_triggers = 0
    traffic_stats: dict[str, Any] = {
        "snapshot_count": len(snaps),
        "baseline_len": None,
        "proof_lengths": [],
        "same_syntax_zero_diff_pairs": 0,
        "reflection_artifact_pairs": 0,
    }

    def _add(code: str, msg_th: str, pen: int, hard: bool = False):
        nonlocal penalty, hard_fp_triggers
        if code not in triggered_codes:
            triggered_codes.append(code)
            reasons_th.append(msg_th)
            penalty += pen
            if hard:
                hard_fp_triggers += 1

    # --- Traffic-level deterministic math checks ---
    baselines = [s for s in snaps if str(s.get("role") or "").lower() == "baseline" and int(s.get("resp_len") or 0) > 0]
    proofs = [s for s in snaps if str(s.get("role") or "").lower() != "baseline" and int(s.get("resp_len") or 0) > 0]
    base_len = max((int(b.get("resp_len") or 0) for b in baselines), default=0)
    if base_len > 0:
        traffic_stats["baseline_len"] = base_len
    traffic_stats["proof_lengths"] = [int(p.get("resp_len") or 0) for p in proofs]

    # Rule 1: ZERO_AB_DIFF — Same-syntax TRUE vs FALSE probes with identical response length
    if len(proofs) >= 2:
        by_skel: dict[str, list[tuple[str, int, str]]] = {}
        for p in proofs:
            u = str(p.get("url") or "")
            rlen = int(p.get("resp_len") or 0)
            skel, lit = _sql_probe_syntax_skeleton(u)
            if lit:
                by_skel.setdefault(skel, []).append((lit, rlen, u))
        for skel, items in by_skel.items():
            distinct_lits = {lit for lit, _, _ in items}
            distinct_lens = {rlen for _, rlen, _ in items}
            if len(distinct_lits) >= 2 and len(distinct_lens) == 1:
                traffic_stats["same_syntax_zero_diff_pairs"] += 1
        if traffic_stats["same_syntax_zero_diff_pairs"] > 0:
            _add(
                "ZERO_AB_DIFF",
                f"ตรวจพบคู่ทดสอบ TRUE/FALSE ในรูปแบบ syntax เดียวกันจำนวน {traffic_stats['same_syntax_zero_diff_pairs']} ชุด ที่ได้ขนาด Response เท่ากันเป๊ะ (0-byte difference) — ไม่มี Boolean Oracle จริง",
                5,
                hard=True,
            )

    # Rule 2: REFLECTION_LENGTH_ARTIFACT — Response length diff equals URL/payload length diff (±4 bytes)
    if len(proofs) >= 2:
        for i in range(len(proofs)):
            for j in range(i + 1, len(proofs)):
                u1, l1 = str(proofs[i].get("url") or ""), int(proofs[i].get("resp_len") or 0)
                u2, l2 = str(proofs[j].get("url") or ""), int(proofs[j].get("resp_len") or 0)
                resp_diff = abs(l1 - l2)
                raw_url_diff = abs(len(u1) - len(u2))
                dec_url_diff = abs(len(urllib.parse.unquote(u1)) - len(urllib.parse.unquote(u2)))
                if 1 <= resp_diff <= 120 and (
                    (raw_url_diff > 0 and abs(resp_diff - raw_url_diff) <= 4)
                    or (dec_url_diff > 0 and abs(resp_diff - dec_url_diff) <= 4)
                ):
                    traffic_stats["reflection_artifact_pairs"] += 1
        if traffic_stats["reflection_artifact_pairs"] > 0:
            _add(
                "REFLECTION_LENGTH_ARTIFACT",
                "ส่วนต่างขนาด Response ตรงกับความยาวของ URL/Payload ที่สะท้อนกลับลงหน้า HTML พอดี (Reflection Artifact) ไม่ใช่ผลจากฐานข้อมูลหรือช่องโหว่",
                4,
                hard=True,
            )

    # Rule 3: BASELINE_COLLAPSE_EMPTY_PAGE — Baseline is full page, ALL proof probes collapse to empty/short page
    if base_len >= 10000 and proofs:
        max_proof = max(int(p.get("resp_len") or 0) for p in proofs)
        if max_proof < base_len * 0.45 and vkey in ("SQLI", "IDOR", "AUTH"):
            _add(
                "BASELINE_COLLAPSE_EMPTY_PAGE",
                f"หน้าปกติ (Baseline) ยาว {base_len:,} B แต่ทุก Payload ที่ทดสอบคืนหน้าเปล่า/สั้นกว่ามาก (สูงสุดแค่ {max_proof:,} B) แสดงว่า query เดิมหาไม่เจอหรือถูกตัดทิ้ง ไม่ใช่ TRUE condition",
                4,
                hard=True,
            )

    # Rule 4: UNBACKED_EXFIL_CLAIM — Claims extracted/exfiltration/data theft without actual concrete value
    claims_exfil = bool(re.search(
        r"\b(data\s+exfiltration|data\s+theft|extract(?:ed|ing)\s+(?:database|user|version|table|credential|data)|confirmed\s+blind\s+sql\s+injection\s+data)\b",
        full_text,
        re.IGNORECASE,
    ))
    has_concrete_db_val = bool(re.search(
        r"(?:current_user|current_db|database\(\)|version\(\)|user\(\))\s*(?:=|:|->|is)\s*['\"]?[a-zA-Z0-9_@.-]{3,}|"
        r"\b(?:mariadb|mysql|postgresql)\s+\d+\.\d+\.\d+|"
        r"[a-zA-Z0-9_.-]+@(?:localhost|%|127\.0\.0\.1|\d+\.\d+\.\d+\.\d+)|"
        r"sqlmap identified the following injection point",
        ev,
        re.IGNORECASE,
    ))
    if claims_exfil and not has_concrete_db_val:
        _add(
            "UNBACKED_EXFIL_CLAIM",
            "อ้างว่าดึงข้อมูล/Data Exfiltration สำเร็จ (user/database/version) แต่ไม่ปรากฏค่าจริงที่ดึงได้หรือผลยืนยันจาก sqlmap ในหลักฐาน",
            4,
            hard=True,
        )

    # Rule 5: SELF_CONTRADICTORY_EVIDENCE — Evidence admits no diff / no delay / theoretical while claiming high/confirmed
    if re.search(
        r"(no\s+true/false\s+length\s+difference|no\s+delay|no\s+data\s+exfiltration\s+confirmed|"
        r"potential|possible|might\s+be|could\s+be|theoretical|unverified|banner\s+only)",
        full_text,
        re.IGNORECASE,
    ):
        _add(
            "SELF_CONTRADICTORY_EVIDENCE",
            "ข้อความหลักฐานมีลักษณะคาดเดาหรือยอมรับเองว่ายังไม่พบความต่าง/ยังไม่ยืนยัน (no length diff / no delay / theoretical / might be)",
            3,
            hard=(severity in ("critical", "high") and "no true/false" in full_text.lower()),
        )

    # Rule 6: WAF_BLOCK_EVIDENCE — 403 / Cloudflare / Access Denied in evidence without verified bypass proof
    all_403_404 = bool(proofs) and all(int(p.get("status") or 0) in (403, 404, 406, 429, 503) for p in proofs)
    waf_in_text = bool(re.search(r"(403 Forbidden|Attention Required|Cloudflare WAF|Access Denied|blocked by WAF)", ev, re.IGNORECASE))
    if all_403_404 or (waf_in_text and not has_concrete_db_val and "200 ok" not in ev.lower()):
        _add(
            "WAF_BLOCK_EVIDENCE",
            "หลักฐานถูกบล็อกด้วย WAF/HTTP 403-404 (เช่น Cloudflare) ยังไม่มีหลักฐานการผ่านไปถึง Backend จริง",
            3,
            hard=all_403_404,
        )

    # Rule 7: UNVALIDATED_XSS_REFLECTION — XSS without real browser/Vision proof
    if vkey == "XSS" and not has_vision_confirmed:
        has_browser_proof = bool(re.search(r"(alert\s+dialog|console\.log|playwright|chromium|executed\s+in\s+dom|screenshot)", ev, re.IGNORECASE))
        if not has_browser_proof:
            _add(
                "UNVALIDATED_XSS_REFLECTION",
                "ช่องโหว่ XSS ยังไม่มีหลักฐานการรัน JavaScript จริงบน Browser หรือ Vision Screenshot (อาจเป็นแค่การสะท้อนข้อความใน HTML/Comment)",
                2,
                hard=False,
            )

    # Rule 8: MISSING_CONCRETE_EVIDENCE
    if len(ev) < 40 and not snaps:
        _add(
            "MISSING_CONCRETE_EVIDENCE",
            "หลักฐานสั้นเกินไป (<40 ตัวอักษร) และไม่มี HTTP Traffic Snapshot ผูกไว้กับ Finding",
            3,
            hard=True,
        )

    # Also detect identical-length pairs written inside evidence text itself (when no DB snapshots exist)
    if not snaps and vkey == "SQLI":
        if re.search(r"both\s+\d{4,6}|same\s+length|identical\s+length", full_text, re.IGNORECASE):
            _add(
                "ZERO_AB_DIFF",
                "หลักฐานระบุเองว่าความยาวหน้าเว็บเท่ากันทั้งสองเงื่อนไข (identical length)",
                4,
                hard=True,
            )

    return {
        "vuln_class": vkey,
        "triggered_codes": triggered_codes,
        "reasons_th": reasons_th,
        "penalty": min(10, penalty),
        "hard_fp_triggers": hard_fp_triggers,
        "force_fp": hard_fp_triggers >= 2 or (hard_fp_triggers >= 1 and penalty >= 6),
        "traffic_stats": traffic_stats,
    }


# =============================================================================
# 3. Adaptive FP-Learning Memory (Q-Learning + UCB1 Mistake-Driven Filter)
# =============================================================================

def _load_fp_memory() -> dict[str, Any]:
    data = _load_json_store(FP_MEMORY_PATH)
    if not isinstance(data, dict) or "q_table" not in data:
        data = {
            "version": 1,
            "alpha": QL_ALPHA,
            "ucb_c": QL_UCB_C,
            "total_feedback": 0,
            "total_fp": 0,
            "total_tp": 0,
            "q_table": {},
            "lessons": [],
        }
    return data


def _extract_feature_keys(vuln_class: str, domain: str, waf: str, codes: list[str]) -> list[str]:
    v = (vuln_class or "DEFAULT").upper()
    keys: list[str] = []
    if codes:
        for c in codes:
            keys.append(f"{v}::{c}")
            if waf and waf != "none":
                keys.append(f"{v}::{waf}::{c}")
            if domain:
                keys.append(f"{domain}::{v}::{c}")
    else:
        keys.append(f"{v}::GENERIC")
        if waf and waf != "none":
            keys.append(f"{v}::{waf}::GENERIC")
    return list(dict.fromkeys(keys))


def record_fp_feedback(payload: dict[str, Any]) -> dict[str, Any]:
    """Update Q-Learning FP-risk table from operator feedback (false_positive/noise vs confirmed/fixed)."""
    label = str(payload.get("label") or payload.get("status") or "").strip().lower()
    is_fp = label in ("false_positive", "noise", "ignored", "fp", "reject", "rejected")
    is_tp = label in ("confirmed", "fixed", "resolved", "tp", "valid", "verified")
    if not (is_fp or is_tp):
        return {"ok": False, "error": f"Unsupported feedback label: {label} (use false_positive/noise or confirmed/fixed)"}

    finding_id = str(payload.get("finding_id") or "").strip()
    task_id = int(payload.get("task_id") or 0)
    title = str(payload.get("title") or "").strip()
    vuln_class = str(payload.get("vuln_class") or "").strip()
    summary = str(payload.get("summary") or "").strip()
    evidence = str(payload.get("evidence") or "").strip()
    note = str(payload.get("note") or "").strip()

    # Auto-enrich from ARTEX DB if finding_id was supplied
    snapshots: list[dict[str, Any]] = []
    if finding_id:
        row = fetch_finding_row(finding_id)
        if row:
            task_id = task_id or int(row.get("task_id") or 0)
            title = title or str(row.get("name") or row.get("summary") or "")[:140]
            vuln_class = vuln_class or str(row.get("vulnclass") or "")
            summary = summary or str(row.get("summary") or "")
            evidence = evidence or str(row.get("evidence") or "")
        snapshots = fetch_finding_traffic_snapshots(finding_id)

    det = run_deterministic_anti_fp_rules(title, vuln_class, "medium", summary, evidence, snapshots)
    vkey = det["vuln_class"]
    codes = list(payload.get("signals") or det["triggered_codes"])
    domain, waf = _extract_domain_and_waf(f"{title} {summary} {evidence}", snapshots)
    if payload.get("domain"):
        domain = str(payload["domain"]).strip().lower()

    mem = _load_fp_memory()
    q_table: dict[str, dict[str, Any]] = mem.setdefault("q_table", {})
    reward = 1.0 if is_fp else 0.0

    mem["total_feedback"] = int(mem.get("total_feedback") or 0) + 1
    if is_fp:
        mem["total_fp"] = int(mem.get("total_fp") or 0) + 1
    else:
        mem["total_tp"] = int(mem.get("total_tp") or 0) + 1

    keys = _extract_feature_keys(vkey, domain, waf, codes)
    updated_entries: list[dict[str, Any]] = []
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    for k in keys:
        entry = q_table.get(k) or {
            "key": k,
            "vuln_class": vkey,
            "domain": domain if k.startswith(f"{domain}::") else "",
            "waf": waf if f"::{waf}::" in k else "",
            "signal": k.split("::")[-1],
            "q_fp": 0.5,
            "fp_count": 0,
            "tp_count": 0,
            "attempts": 0,
            "updated_at": now_iso,
        }
        old_q = float(entry.get("q_fp", 0.5))
        new_q = round(old_q + QL_ALPHA * (reward - old_q), 4)
        entry["q_fp"] = max(0.0, min(1.0, new_q))
        entry["attempts"] = int(entry.get("attempts") or 0) + 1
        if is_fp:
            entry["fp_count"] = int(entry.get("fp_count") or 0) + 1
        else:
            entry["tp_count"] = int(entry.get("tp_count") or 0) + 1
        entry["updated_at"] = now_iso
        q_table[k] = entry
        updated_entries.append(entry)

    # Record human-readable lesson for Thai operator visibility & future prompt injection
    lesson_text = (
        note
        or ("; ".join(det["reasons_th"][:2]) if det["reasons_th"] else "")
        or f"ผู้ปฏิบัติงานระบุสถานะ {label} สำหรับ {vkey} ({title[:80]})"
    )
    lessons: list[dict[str, Any]] = mem.setdefault("lessons", [])
    lessons.insert(0, {
        "ts": now_iso,
        "task_id": task_id,
        "finding_id": finding_id,
        "label": "false_positive" if is_fp else "confirmed",
        "vuln_class": vkey,
        "domain": domain,
        "waf": waf,
        "signals": codes,
        "title": title[:120],
        "lesson_th": lesson_text[:280],
    })
    mem["lessons"] = lessons[:QL_MAX_LESSONS]
    _save_json_store(FP_MEMORY_PATH, mem)

    return {
        "ok": True,
        "recorded_as": "false_positive" if is_fp else "confirmed",
        "vuln_class": vkey,
        "domain": domain,
        "waf": waf,
        "signals": codes,
        "updated_keys": len(updated_entries),
        "total_feedback": mem["total_feedback"],
        "total_fp": mem["total_fp"],
        "total_tp": mem["total_tp"],
    }


def query_fp_learning(vuln_class: str, domain: str, waf: str, codes: list[str]) -> dict[str, Any]:
    """Compute learned FP risk score & UCB1 confidence from Q-Learning Mistake Memory."""
    mem = _load_fp_memory()
    q_table: dict[str, dict[str, Any]] = mem.get("q_table") or {}
    total_n = max(1, int(mem.get("total_feedback") or 1))
    keys = _extract_feature_keys(vuln_class, domain, waf, codes)

    matched: list[dict[str, Any]] = []
    max_weighted_risk = 0.0
    for k in keys:
        e = q_table.get(k)
        if not e:
            continue
        attempts = max(1, int(e.get("attempts") or 1))
        q_fp = float(e.get("q_fp") or 0.0)
        # Shrinkage weight so 1 observation has moderate influence, 3+ observations have strong influence
        conf_weight = attempts / (attempts + 1.5)
        weighted_risk = round(q_fp * conf_weight, 4)
        ucb = round(min(1.0, q_fp + QL_UCB_C * math.sqrt(math.log(total_n + 1) / attempts)), 4)
        max_weighted_risk = max(max_weighted_risk, weighted_risk)
        matched.append({
            "key": k,
            "q_fp": q_fp,
            "weighted_risk": weighted_risk,
            "ucb_score": ucb,
            "fp_count": int(e.get("fp_count") or 0),
            "tp_count": int(e.get("tp_count") or 0),
            "attempts": attempts,
        })

    # Convert learned FP risk into penalty (0..3 points)
    learned_penalty = 0
    if max_weighted_risk >= 0.72:
        learned_penalty = 3
    elif max_weighted_risk >= 0.55:
        learned_penalty = 2
    elif max_weighted_risk >= 0.40:
        learned_penalty = 1

    relevant_lessons = [
        ls for ls in (mem.get("lessons") or [])
        if ls.get("label") == "false_positive"
        and (ls.get("vuln_class") == vuln_class or (domain and ls.get("domain") == domain))
    ][:4]

    return {
        "matched_patterns": sorted(matched, key=lambda x: x["weighted_risk"], reverse=True)[:8],
        "learned_fp_risk": round(max_weighted_risk, 3),
        "learned_penalty": learned_penalty,
        "relevant_lessons": relevant_lessons,
        "memory_stats": {
            "total_feedback": int(mem.get("total_feedback") or 0),
            "total_fp": int(mem.get("total_fp") or 0),
            "total_tp": int(mem.get("total_tp") or 0),
            "pattern_count": len(q_table),
        },
    }


def get_fp_memory_overview() -> dict[str, Any]:
    mem = _load_fp_memory()
    q_table = mem.get("q_table") or {}
    rows = sorted(
        q_table.values(),
        key=lambda x: (float(x.get("q_fp") or 0), int(x.get("attempts") or 0)),
        reverse=True,
    )
    return {
        "ok": True,
        "alpha": mem.get("alpha", QL_ALPHA),
        "ucb_c": mem.get("ucb_c", QL_UCB_C),
        "total_feedback": int(mem.get("total_feedback") or 0),
        "total_fp": int(mem.get("total_fp") or 0),
        "total_tp": int(mem.get("total_tp") or 0),
        "pattern_count": len(rows),
        "patterns": rows[:40],
        "lessons": (mem.get("lessons") or [])[:25],
    }


# =============================================================================
# 4. Blind Multi-Persona Skeptical Judge + Local Vision Screenshot Validator
# =============================================================================

def _llama_ready(port: int, timeout: float = 0.5) -> bool:
    """Return True only when local llama-server on `port` is healthy (HTTP 200) AND has at least one idle slot."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=timeout) as r:
            if r.status != 200:
                return False
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/slots", timeout=timeout) as sr:
                slots = json.loads(sr.read().decode("utf-8", errors="replace"))
            if isinstance(slots, list) and slots and all(bool(s.get("is_processing")) for s in slots):
                return False
        except Exception:
            pass
        return True
    except Exception:
        return False


def _preprocess_image_bytes_with_vflat(raw_bytes: bytes, filename: str = "evidence.png", dewarp: bool = False) -> tuple[bytes, str, bool]:
    """Always preprocess image bytes via local vFlat before sending to any vision/multimodal model.
    Falls back cleanly to the original image bytes if vflat-scan is unreachable.
    """
    if not raw_bytes:
        return raw_bytes, "image/png", False
    vflat_bases = [
        os.environ.get("VFLAT_URL", "").strip(),
        "http://127.0.0.1:8006",
        "http://vflat-scan:8000",
    ]
    q = "?dewarp=true" if dewarp else "?dewarp=false"
    boundary = "----vflatbugtrace7f3a"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
        f"filename=\"{os.path.basename(filename) or 'evidence.png'}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + raw_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    for base in vflat_bases:
        if not base:
            continue
        base = base.rstrip("/")
        try:
            req = urllib.request.Request(
                f"{base}/scan{q}",
                data=body,
                headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=45) as resp:
                cleaned = resp.read()
            if cleaned and len(cleaned) > 128:
                return cleaned, "image/jpeg", True
        except Exception:
            continue
    return raw_bytes, "image/png", False


def _call_local_llm(model: str, messages: list[dict[str, Any]], max_tokens: int = 900, temperature: float = 0.1, timeout_sec: int = 90) -> tuple[bool, str, str]:
    """Call local GGUF / LiteLLM endpoints (100% local models only, fast direct fallback).
    For image/vision turns: ALWAYS try primary multimodal models (:8090 Inkling, :8091 Cyber-Tiel)
    FIRST, and fall back to the dedicated vision specialist (:8093 Qwen2.5-VL) ONLY if primary cannot read images.
    """
    candidates: list[tuple[str, str, str, bool, int]] = []
    if model == VISION_MODEL:
        if _llama_ready(8090):
            candidates.append(("http://127.0.0.1:8090/v1/chat/completions", "sk-local", "cybermodel", True, timeout_sec))
        if _llama_ready(8091):
            candidates.append(("http://127.0.0.1:8091/v1/chat/completions", "sk-local", "exploit-specialist", True, timeout_sec))
        if _llama_ready(8093):
            candidates.append(("http://127.0.0.1:8093/v1/chat/completions", "sk-local", "vision", False, timeout_sec))
        if not candidates:
            for m_alias in ("orchestrator", "cyber-model", VISION_MODEL):
                candidates.append((f"{LITELLM_BASE}/chat/completions", LITELLM_KEY, m_alias, False, min(timeout_sec, 12)))
    else:
        if _llama_ready(8091):
            candidates.append(("http://127.0.0.1:8091/v1/chat/completions", "sk-local", "exploit-specialist", True, timeout_sec))
        if _llama_ready(8090):
            candidates.append(("http://127.0.0.1:8090/v1/chat/completions", "sk-local", "cybermodel", True, timeout_sec))
        if not candidates:
            # No local GGUF slot ready yet (stopped or loading weights): fail fast so deterministic fallback responds in <1s
            return False, "local GGUF model server not ready (stopped or still loading)", model

    last_err = "no local model reachable"
    for endpoint, key, req_model, disable_think, ep_timeout in candidates:
        payload: dict[str, Any] = {
            "model": req_model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if disable_think:
            payload["chat_template_kwargs"] = {"enable_thinking": False}
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=ep_timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            msg = (data.get("choices") or [{}])[0].get("message") or {}
            content = str(msg.get("content") or "").strip()
            content = re.sub(r"<think>.*?</think>", "", content, flags=re.S).strip()
            used_model = str(data.get("model") or req_model)
            if content:
                return True, content, used_model
        except Exception as e:
            last_err = f"{type(e).__name__}: {e}"
            continue
    return False, last_err, model


def _capture_shot_if_requested(url: str, headers: dict[str, str] | None = None) -> tuple[str, str]:
    if not url:
        return "", ""
    payload = json.dumps({
        "url": url,
        "out": f"skeptic_{int(time.time())}.png",
        "full_page": False,
        "wait_until": "load",
        "timeout_ms": 15000,
        "headers": headers or {},
        "describe": False,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{SHOT_URL}/screenshot",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            res = json.loads(resp.read().decode("utf-8", errors="replace"))
        if res.get("ok") and res.get("path"):
            shot_path = str(res["path"])
            fname = os.path.basename(shot_path)
            host_path = EVIDENCE_DIR / fname
            if host_path.exists():
                return str(host_path), ""
            if os.path.exists(shot_path):
                return shot_path, ""
            return "", f"Screenshot saved in container ({shot_path}) but not found on host"
        return "", str(res.get("error") or "shot capture failed")
    except Exception as e:
        return "", f"shot service unreachable ({type(e).__name__}: {e})"


def _validate_screenshot_with_vision(image_b64: str, mime: str, title: str, vuln_class: str, summary: str) -> dict[str, Any]:
    raw_b64 = image_b64.split(",", 1)[1] if image_b64.startswith("data:") and "," in image_b64 else image_b64
    vflat_applied = False
    eff_mime = mime or "image/png"
    eff_b64 = raw_b64
    try:
        raw_bytes = base64.b64decode(raw_b64)
        cleaned_bytes, cleaned_mime, vflat_applied = _preprocess_image_bytes_with_vflat(
            raw_bytes, filename="evidence.png", dewarp=False
        )
        if vflat_applied:
            eff_b64 = base64.b64encode(cleaned_bytes).decode("ascii")
            eff_mime = cleaned_mime
    except Exception:
        pass
    data_uri = f"data:{eff_mime};base64,{eff_b64}"
    prompt = (
        "You are a strict Skeptical Security Vision Validator reviewing a browser screenshot "
        "captured during an authorized security audit.\n"
        f"Candidate Finding: {title}\n"
        f"Vulnerability Class: {vuln_class}\n"
        f"Claimed Summary: {summary[:400]}\n\n"
        "Inspect the screenshot factually and respond ONLY with a JSON object:\n"
        "{\n"
        '  "visual_confirmed": true/false,\n'
        '  "visual_score": 0-10,\n'
        '  "page_observation": "short factual description of what is visible on screen",\n'
        '  "evidence_match": "does the screenshot corroborate the claimed issue or show a normal/error/false-positive page?",\n'
        '  "reasoning_th": "สรุปผลการตรวจหลักฐานจากภาพหน้าจอเป็นภาษาไทย 1-2 ประโยค"\n'
        "}\n"
        "Be strictly skeptical: mere unrendered text reflection, generic 404/WAF block pages, or normal login screens are NOT visual confirmation."
    )
    ok, raw, used_model = _call_local_llm(
        VISION_MODEL,
        [{
            "role": "user",
            "content": [
                {"type": "image_url", "image_url": {"url": data_uri}},
                {"type": "text", "text": prompt},
            ],
        }],
        max_tokens=512,
        temperature=0.1,
        timeout_sec=120,
    )
    if not ok:
        return {"ok": False, "model": used_model, "vflat_preprocessed": vflat_applied, "error": raw}
    parsed = _extract_json_block(raw)
    if not parsed:
        return {
            "ok": True,
            "model": used_model,
            "vflat_preprocessed": vflat_applied,
            "visual_confirmed": False,
            "visual_score": 4,
            "page_observation": raw[:400],
            "evidence_match": "Unstructured vision response",
            "reasoning_th": raw[:300],
        }
    parsed["ok"] = True
    parsed["model"] = used_model
    return parsed


def _extract_json_block(text: str) -> dict[str, Any] | None:
    s = (text or "").strip()
    if not s:
        return None
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", s, re.DOTALL)
    if m:
        s = m.group(1)
    else:
        start = s.find("{")
        end = s.rfind("}")
        if start != -1 and end != -1 and end > start:
            s = s[start:end + 1]
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _strip_worker_hype(text: str) -> str:
    """Blind Review sanitizer: removes worker self-congratulation to avoid LLM Confirmation Bias."""
    s = text or ""
    s = re.sub(r"\b(CONFIRMED\s+DATA\s+EXFILTRATION|100%\s+oracle\s+reliability|upgraded\s+to\s+confirmed\s+data\s+theft|fully\s+demonstrated|proven\s+beyond\s+doubt)\b", "[UNVERIFIED_CLAIM]", s, flags=re.I)
    return s


def _format_traffic_table_for_judge(snapshots: list[dict[str, Any]]) -> str:
    if not snapshots:
        return "(No HTTP traffic snapshots attached to this finding)"
    lines = ["Role | Status | RespLen | URL"]
    for s in snapshots[:15]:
        lines.append(
            f"{s.get('role') or 'proof'} | {s.get('status') or '?'} | {s.get('resp_len') or 0} B | {str(s.get('url') or '')[:140]}"
        )
    return "\n".join(lines)


def skeptical_judge_finding(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a finding with Deterministic Anti-FP + Q-Learning Memory + Blind Multi-Persona Local LLM + Vision."""
    task_id = int(payload.get("task_id") or 0)
    finding_id = str(payload.get("finding_id") or payload.get("id") or "").strip()
    title = str(payload.get("title") or payload.get("name") or "").strip()
    vuln_class = str(payload.get("vuln_class") or payload.get("vulnclass") or "").strip()
    severity = str(payload.get("severity") or "medium").strip().lower()
    summary = str(payload.get("summary") or "").strip()
    evidence = str(payload.get("evidence") or "").strip()
    screenshot_path = str(payload.get("screenshot_path") or "").strip()
    screenshot_b64 = str(payload.get("screenshot_b64") or "").strip()
    screenshot_mime = str(payload.get("screenshot_mime") or "image/png").strip()
    capture_url = str(payload.get("capture_url") or payload.get("url") or "").strip()
    use_vision = bool(payload.get("use_vision", True))
    use_llm = bool(payload.get("use_llm", True))

    # Load DB record & real HTTP traffic snapshots automatically if finding_id is provided
    snapshots: list[dict[str, Any]] = payload.get("traffic_snapshots") if isinstance(payload.get("traffic_snapshots"), list) else []
    if finding_id:
        if not snapshots:
            snapshots = fetch_finding_traffic_snapshots(finding_id)
        if not evidence or not title:
            row = fetch_finding_row(finding_id)
            if row:
                task_id = task_id or int(row.get("task_id") or 0)
                title = title or str(row.get("name") or row.get("summary") or "Untitled Finding")[:160]
                vuln_class = vuln_class or str(row.get("vulnclass") or "")
                severity = severity or str(row.get("severity") or "medium")
                summary = summary or str(row.get("summary") or "")
                evidence = evidence or str(row.get("evidence") or "")

    title = title or "Untitled Finding"

    # Stage 0: Local Vision Screenshot Validation (run before final score so XSS rule knows if Vision confirmed)
    vision_result: dict[str, Any] | None = None
    vision_note = ""
    if use_vision:
        img_b64 = screenshot_b64
        if not img_b64 and screenshot_path:
            p = Path(screenshot_path)
            if not p.exists() and not p.is_absolute():
                p = EVIDENCE_DIR / screenshot_path
            if p.exists() and p.is_file():
                img_b64 = base64.b64encode(p.read_bytes()).decode("ascii")
                if p.suffix.lower() in (".jpg", ".jpeg"):
                    screenshot_mime = "image/jpeg"
                elif p.suffix.lower() == ".webp":
                    screenshot_mime = "image/webp"
            else:
                vision_note = f"Screenshot file not found: {screenshot_path}"
        elif not img_b64 and capture_url and capture_url.startswith(("http://", "https://")):
            auth_hdrs = {}
            if task_id > 0:
                saved_auth = get_task_auth_config(task_id, reveal=True)
                if saved_auth.get("configured"):
                    auth_hdrs = build_auth_headers_from_config(saved_auth.get("parsed") or {})
            shot_file, err = _capture_shot_if_requested(capture_url, auth_hdrs)
            if shot_file and os.path.exists(shot_file):
                img_b64 = base64.b64encode(Path(shot_file).read_bytes()).decode("ascii")
                screenshot_path = shot_file
            elif err:
                vision_note = err

        if img_b64:
            vision_result = _validate_screenshot_with_vision(img_b64, screenshot_mime, title, vuln_class or "DEFAULT", summary)

    vision_confirmed = bool(vision_result and vision_result.get("ok") and vision_result.get("visual_confirmed"))

    # Stage 1: Deterministic Anti-FP Engine (zero-LLM math & traffic diff)
    det = run_deterministic_anti_fp_rules(
        title=title,
        vuln_class=vuln_class,
        severity=severity,
        summary=summary,
        evidence=evidence,
        snapshots=snapshots,
        has_vision_confirmed=vision_confirmed,
    )
    vkey = det["vuln_class"]
    threshold = SKEPTICAL_THRESHOLDS.get(vkey, SKEPTICAL_THRESHOLDS["DEFAULT"])
    domain, waf = _extract_domain_and_waf(f"{title} {summary} {evidence}", snapshots)

    # Stage 2: Adaptive Q-Learning FP Memory lookup
    ql = query_fp_learning(vkey, domain, waf, det["triggered_codes"])

    # Stage 3: Blind Multi-Persona Local LLM Review (Skeptical Reviewer + HTTP/Code Auditor)
    judge_data: dict[str, Any] | None = None
    judge_source = "deterministic-anti-fp"
    if use_llm:
        lessons_block = ""
        if ql["relevant_lessons"]:
            lessons_block = "\nPast Operator FP Mistakes (Q-Learning Memory):\n" + "\n".join(
                f"- [{ls.get('vuln_class')}] {ls.get('lesson_th')}" for ls in ql["relevant_lessons"]
            )
        det_block = (
            "\nDeterministic Pre-Check Signals:\n" + "\n".join(f"- [{c}] {r}" for c, r in zip(det["triggered_codes"], det["reasons_th"]))
            if det["triggered_codes"]
            else "\nDeterministic Pre-Check Signals: None triggered"
        )
        judge_prompt = (
            "You are Project-Malaria's Blind Multi-Persona Anti-False-Positive Panel (running 100% locally).\n"
            "Evaluate this candidate finding from TWO strict independent roles:\n"
            "  1) Skeptical Pentester Reviewer (hunts for hallucinations, reflection artifacts, WAF 403s, empty-page collapses)\n"
            "  2) HTTP/Code Evidence Auditor (demands concrete extracted values, true A/B differential proof, or tool/DOM execution)\n"
            "IMPORTANT: Worker hype phrases have been redacted to prevent confirmation bias. Judge ONLY the raw evidence & traffic table.\n\n"
            f"Candidate Title: {_strip_worker_hype(title)}\n"
            f"Vuln Class: {vkey} (Minimum pass threshold: {threshold}/10)\n"
            f"Severity: {severity}\n"
            f"Summary: {_strip_worker_hype(summary)[:1000]}\n"
            f"Raw Traffic Snapshots:\n{_format_traffic_table_for_judge(snapshots)}\n"
            f"Raw Evidence:\n{_strip_worker_hype(evidence)[:3000]}\n"
            f"{det_block}{lessons_block}\n\n"
            "Respond ONLY with valid JSON:\n"
            "{\n"
            '  "skeptic_score": <integer 0-10>,\n'
            '  "auditor_score": <integer 0-10>,\n'
            '  "score": <integer 0-10 consensus>,\n'
            '  "fp_confidence": <float 0.0-1.0 where 1.0 = definitely real, 0.0 = definitely false positive>,\n'
            '  "verdict": "confirmed" | "needs_verification" | "likely_false_positive",\n'
            '  "reasoning_th": "สรุปเหตุผลการตัดสินเป็นภาษาไทย 2-3 ประโยคแบบตรงไปตรงมา",\n'
            '  "fp_signals": ["สัญญาณ False Positive ที่พบ"],\n'
            '  "missing_evidence": ["หลักฐานจริงที่ยังขาด"],\n'
            '  "recommended_checks": ["วิธีตรวจสอบยืนยันแบบปลอดภัย"]\n'
            "}"
        )
        llm_ok, llm_raw, llm_model = _call_local_llm(
            JUDGE_MODEL,
            [
                {"role": "system", "content": "You are a strict blind multi-persona security audit panel. Output valid JSON only."},
                {"role": "user", "content": judge_prompt},
            ],
            max_tokens=750,
            temperature=0.1,
            timeout_sec=70,
        )
        if llm_ok:
            parsed = _extract_json_block(llm_raw)
            if parsed:
                judge_data = parsed
                judge_source = f"multi-persona-local ({llm_model})"

    # Base score from LLM consensus or deterministic baseline
    if judge_data:
        raw_score = int(max(0, min(10, int(judge_data.get("score") or 0))))
        skeptic_score = int(judge_data.get("skeptic_score") if judge_data.get("skeptic_score") is not None else raw_score)
        auditor_score = int(judge_data.get("auditor_score") if judge_data.get("auditor_score") is not None else raw_score)
        score = min(raw_score, round((skeptic_score + auditor_score) / 2))
        fp_signals = list(dict.fromkeys(list(det["reasons_th"]) + list(judge_data.get("fp_signals") or [])))
        missing_ev = list(judge_data.get("missing_evidence") or [])
        rec_checks = list(judge_data.get("recommended_checks") or [])
        reasoning_th = str(judge_data.get("reasoning_th") or "")
    else:
        # Pure deterministic scoring (fast pre-report gate or LLM unavailable)
        base = 7 if (snapshots or len(evidence) >= 80) else 5
        score = max(0, min(10, base - det["penalty"]))
        skeptic_score = score
        auditor_score = score
        fp_signals = list(det["reasons_th"])
        missing_ev = ["แนบ HTTP Request/Response คู่เทียบ (Baseline vs Proof) หรือผลยืนยันจากเครื่องมือจริง"] if det["triggered_codes"] else []
        rec_checks = ["ตรวจสอบความต่างของเนื้อหาจริงหลังตัด URL reflection และยืนยันด้วย sqlmap/Browser"]
        reasoning_th = (
            f"ตรวจด้วย Deterministic Anti-FP Engine ได้ {score}/10 (เกณฑ์ {vkey}: {threshold}/10) — "
            + ("; ".join(det["reasons_th"][:2]) if det["reasons_th"] else "ไม่พบสัญญาณ False Positive เชิงโครงสร้าง (แนะนำกดรัน LLM/Vision Judge เพิ่มเติม)")
        )

    # Apply Q-Learning historical FP penalty
    if ql["learned_penalty"] > 0:
        score = max(0, score - ql["learned_penalty"])
        fp_signals.append(
            f"Q-Learning FP Memory เตือนความเสี่ยงซ้ำรอย (FP Risk {int(ql['learned_fp_risk']*100)}%, หัก {ql['learned_penalty']} คะแนน)"
        )

    # Apply Deterministic Hard Anti-FP Ceiling (LLM cannot override hard mathematical FP proof!)
    if det["force_fp"]:
        score = min(score, 2)
    elif det["hard_fp_triggers"] >= 1:
        score = min(score, max(0, threshold - 1))

    # Blend Local Vision Screenshot validation if performed
    if vision_result and vision_result.get("ok") and "visual_score" in vision_result:
        v_score = int(max(0, min(10, int(vision_result.get("visual_score") or 0))))
        if vision_result.get("visual_confirmed") and not det["force_fp"]:
            score = min(10, max(score, round((score + v_score) / 2)))
        else:
            score = max(0, min(score, round((score + v_score) / 2)))

    # Final verdict decision (strictly respecting deterministic hard FP & XSS unvalidated cap)
    if det["force_fp"] or score < threshold:
        verdict = "likely_false_positive"
    elif "UNVALIDATED_XSS_REFLECTION" in det["triggered_codes"] and not vision_confirmed:
        verdict = "needs_verification"
    elif score >= threshold + 2 and det["hard_fp_triggers"] == 0:
        verdict = "confirmed"
    else:
        verdict = "needs_verification"

    fp_confidence = round(max(0.0, min(1.0, score / 10.0)), 2)

    record = {
        "ok": True,
        "task_id": task_id,
        "finding_id": finding_id,
        "title": title,
        "vuln_class": vkey,
        "domain": domain,
        "waf": waf,
        "threshold": threshold,
        "passed_threshold": verdict != "likely_false_positive" and score >= threshold,
        "score": score,
        "skeptic_score": skeptic_score,
        "auditor_score": auditor_score,
        "fp_confidence": fp_confidence,
        "verdict": verdict,
        "judge_source": judge_source,
        "deterministic": det,
        "q_learning": ql,
        "reasoning_th": reasoning_th,
        "fp_signals": fp_signals[:10],
        "missing_evidence": missing_ev[:6],
        "recommended_checks": rec_checks[:6],
        "vision": vision_result,
        "vision_note": vision_note,
        "screenshot_path": screenshot_path,
        "evaluated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    if task_id > 0:
        store = _load_json_store(VERDICT_STORE_PATH)
        tkey = str(task_id)
        task_map = store.get(tkey) if isinstance(store.get(tkey), dict) else {}
        fkey = finding_id or f"ad-hoc-{int(time.time())}"
        task_map[fkey] = record
        store[tkey] = task_map
        _save_json_store(VERDICT_STORE_PATH, store)

    return record


def list_skeptical_verdicts(task_id: int) -> dict[str, Any]:
    store = _load_json_store(VERDICT_STORE_PATH)
    task_map = store.get(str(task_id)) if task_id > 0 else {}
    if not isinstance(task_map, dict):
        task_map = {}
    return {"ok": True, "task_id": task_id, "verdicts": task_map, "count": len(task_map)}


def auto_judge_task_findings(task_id: int, use_llm: bool = True, force: bool = False, finding_id: int = 0) -> dict[str, Any]:
    """Batch auto-judge all findings (or one finding) of a task with Deterministic + Traffic Diff + Q-Learning + Local LLM."""
    if task_id <= 0 and finding_id > 0:
        row = fetch_finding_row(finding_id)
        if row:
            task_id = int(row.get("task_id") or 0)
    if task_id <= 0:
        return {"ok": False, "error": "task_id must be > 0"}

    rows = [fetch_finding_row(finding_id)] if finding_id > 0 else fetch_task_findings(task_id)
    rows = [r for r in rows if r]
    existing = list_skeptical_verdicts(task_id).get("verdicts") or {}

    results: dict[str, Any] = {}
    counts = {"confirmed": 0, "needs_verification": 0, "likely_false_positive": 0}
    judged_now = 0

    for row in rows:
        fid = str(row.get("id") or "")
        cached = existing.get(fid)
        if cached and not force:
            # Re-run if cached was deterministic-only and caller now requests full LLM
            if not (use_llm and str(cached.get("judge_source") or "").startswith("deterministic")):
                results[fid] = cached
                v = str(cached.get("verdict") or "needs_verification")
                counts[v] = counts.get(v, 0) + 1
                continue

        res = skeptical_judge_finding({
            "task_id": task_id,
            "finding_id": fid,
            "title": str(row.get("name") or row.get("summary") or f"Finding #{fid}")[:160],
            "vuln_class": str(row.get("vulnclass") or ""),
            "severity": str(row.get("severity") or "medium"),
            "summary": str(row.get("summary") or ""),
            "evidence": str(row.get("evidence") or ""),
            "use_vision": False,
            "use_llm": use_llm,
        })
        results[fid] = res
        judged_now += 1
        v = str(res.get("verdict") or "needs_verification")
        counts[v] = counts.get(v, 0) + 1

    return {
        "ok": True,
        "task_id": task_id,
        "total_findings": len(rows),
        "judged_now": judged_now,
        "counts": counts,
        "verdicts": results,
    }


# =============================================================================
# 5. Target Auth YAML (Bearer / Login + RFC 6238 TOTP) Manager
# =============================================================================

AUTH_YAML_TEMPLATES: dict[str, str] = {
    "bearer": """# Target Auth YAML — Bearer Token / Custom Headers
mode: bearer
domain: target.example.com
header_name: Authorization
bearer_token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.REPLACE_ME"
headers:
  X-Tenant-ID: "staging"
notes: "Authorized test account token for authenticated DAST/API scan"
""",
    "login_totp": """# Target Auth YAML — Form Login + TOTP 2FA (RFC 6238)
mode: login
domain: target.example.com
login_url: https://target.example.com/login
username: "auditor@example.com"
password: "REPLACE_TEST_PASSWORD"
username_field: "email"
password_field: "password"
totp_secret: "JBSWY3DPEHPK3PXP"
totp_field: "otp_code"
success_indicator: "/dashboard"
notes: "Authorized QA account with 2FA TOTP enabled"
""",
}


def generate_totp(secret: str, digits: int = 6, period: int = 30, timestamp: int | None = None) -> dict[str, Any]:
    cleaned = re.sub(r"[\s\-=]+", "", (secret or "").strip()).upper()
    if not cleaned:
        return {"ok": False, "error": "Empty TOTP secret"}
    pad = (-len(cleaned)) % 8
    try:
        key = base64.b32decode(cleaned + ("=" * pad), casefold=True)
    except Exception as e:
        return {"ok": False, "error": f"Invalid Base32 TOTP secret: {e}"}

    now = int(timestamp if timestamp is not None else time.time())
    counter = now // period
    remaining = period - (now % period)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    code = str(code_int).zfill(digits)
    return {
        "ok": True,
        "code": code,
        "digits": digits,
        "period": period,
        "remaining_seconds": remaining,
        "generated_at": now,
    }


def _strip_yaml_quotes(val: str) -> str:
    v = val.strip()
    if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
        return v[1:-1]
    return v


def parse_target_auth_yaml(raw_yaml: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "mode": "bearer",
        "domain": "",
        "header_name": "Authorization",
        "bearer_token": "",
        "headers": {},
        "login_url": "",
        "username": "",
        "password": "",
        "username_field": "username",
        "password_field": "password",
        "totp_secret": "",
        "totp_field": "totp",
        "success_indicator": "",
        "notes": "",
    }
    in_headers = False
    for raw_line in (raw_yaml or "").splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            in_headers = False
            if ":" not in stripped:
                continue
            k, v = stripped.split(":", 1)
            key = k.strip().lower()
            val = _strip_yaml_quotes(v)
            if key == "headers":
                in_headers = True
                continue
            if key in result:
                result[key] = val
        elif in_headers and ":" in stripped:
            hk, hv = stripped.split(":", 1)
            hkey = _strip_yaml_quotes(hk)
            hval = _strip_yaml_quotes(hv)
            if hkey:
                result["headers"][hkey] = hval

    mode = str(result.get("mode") or "").lower().strip()
    if mode not in ("bearer", "login", "headers"):
        if result.get("login_url") or result.get("username"):
            mode = "login"
        elif result.get("bearer_token"):
            mode = "bearer"
        else:
            mode = "headers"
    result["mode"] = mode
    return result


def build_auth_headers_from_config(parsed: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    if isinstance(parsed.get("headers"), dict):
        for k, v in parsed["headers"].items():
            if k and v:
                headers[str(k)] = str(v)
    token = str(parsed.get("bearer_token") or "").strip()
    if token:
        hname = str(parsed.get("header_name") or "Authorization").strip() or "Authorization"
        if hname.lower() == "authorization" and not token.lower().startswith(("bearer ", "token ", "basic ")):
            headers[hname] = f"Bearer {token}"
        else:
            headers[hname] = token
    return headers


def _mask_secret(val: str) -> str:
    s = (val or "").strip()
    if not s:
        return ""
    if len(s) <= 6:
        return "•" * len(s)
    return s[:3] + "•" * min(10, len(s) - 5) + s[-2:]


def _mask_parsed_auth(parsed: dict[str, Any]) -> dict[str, Any]:
    out = dict(parsed)
    out["bearer_token"] = _mask_secret(str(parsed.get("bearer_token") or ""))
    out["password"] = _mask_secret(str(parsed.get("password") or ""))
    out["totp_secret"] = _mask_secret(str(parsed.get("totp_secret") or ""))
    out["has_bearer"] = bool(str(parsed.get("bearer_token") or "").strip())
    out["has_password"] = bool(str(parsed.get("password") or "").strip())
    out["has_totp"] = bool(str(parsed.get("totp_secret") or "").strip())
    return out


def save_task_auth_config(task_id: int, raw_yaml: str) -> dict[str, Any]:
    if task_id <= 0:
        return {"ok": False, "error": "task_id must be > 0"}
    text = (raw_yaml or "").strip()
    if not text:
        return delete_task_auth_config(task_id)
    parsed = parse_target_auth_yaml(text)
    totp_preview = None
    if parsed.get("totp_secret"):
        totp_preview = generate_totp(parsed["totp_secret"])
        if not totp_preview.get("ok"):
            return {"ok": False, "error": totp_preview.get("error")}

    store = _load_json_store(AUTH_STORE_PATH)
    store[str(task_id)] = {
        "task_id": task_id,
        "yaml": text,
        "parsed": parsed,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _save_json_store(AUTH_STORE_PATH, store)
    return {
        "ok": True,
        "configured": True,
        "task_id": task_id,
        "yaml": text,
        "parsed": _mask_parsed_auth(parsed),
        "totp": totp_preview,
        "updated_at": store[str(task_id)]["updated_at"],
    }


def get_task_auth_config(task_id: int, reveal: bool = False) -> dict[str, Any]:
    store = _load_json_store(AUTH_STORE_PATH)
    entry = store.get(str(task_id)) if task_id > 0 else None
    if not isinstance(entry, dict):
        return {
            "ok": True,
            "configured": False,
            "task_id": task_id,
            "yaml": "",
            "parsed": None,
            "totp": None,
            "templates": AUTH_YAML_TEMPLATES,
        }
    parsed = entry.get("parsed") or parse_target_auth_yaml(entry.get("yaml", ""))
    totp_live = generate_totp(parsed["totp_secret"]) if parsed.get("totp_secret") else None
    return {
        "ok": True,
        "configured": True,
        "task_id": task_id,
        "yaml": entry.get("yaml", ""),
        "parsed": parsed if reveal else _mask_parsed_auth(parsed),
        "headers": build_auth_headers_from_config(parsed) if reveal else list(build_auth_headers_from_config(parsed).keys()),
        "totp": totp_live,
        "updated_at": entry.get("updated_at", ""),
        "templates": AUTH_YAML_TEMPLATES,
    }


def delete_task_auth_config(task_id: int) -> dict[str, Any]:
    store = _load_json_store(AUTH_STORE_PATH)
    removed = store.pop(str(task_id), None) is not None
    _save_json_store(AUTH_STORE_PATH, store)
    return {"ok": True, "configured": False, "task_id": task_id, "removed": removed}


# =============================================================================
# 6. AntiFox-Merged Helpers: Doc Extraction (PDF/DOCX), Kill-Chain Enrich, Egress Test
# =============================================================================

def extract_document_text(filename: str, content_b64: str) -> dict[str, Any]:
    """Extract readable text from uploaded PDF, DOCX, MD, TXT, CSV, JSON, or YAML files."""
    import io
    import tempfile
    import xml.etree.ElementTree as ET
    import zipfile

    raw_b64 = (content_b64 or "").strip()
    if "," in raw_b64 and raw_b64.startswith("data:"):
        raw_b64 = raw_b64.split(",", 1)[1]
    try:
        raw_bytes = base64.b64decode(raw_b64)
    except Exception as e:
        return {"ok": False, "error": f"Invalid base64 payload: {e}"}

    ext = Path(filename or "doc.txt").suffix.lower()
    if ext == ".docx":
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                xml_data = zf.read("word/document.xml")
            root = ET.fromstring(xml_data)
            paras: list[str] = []
            for p in root.iter():
                if p.tag.endswith("}p"):
                    texts = [t.text for t in p.iter() if t.tag.endswith("}t") and t.text]
                    if texts:
                        paras.append("".join(texts))
            return {"ok": True, "filename": filename, "format": "docx", "text": "\n".join(paras).strip()[:120000]}
        except Exception as e:
            return {"ok": False, "error": f"DOCX parse failed: {e}"}

    if ext == ".pdf":
        # Try pypdf / fitz / pdftotext cleanly
        try:
            import pypdf  # type: ignore
            reader = pypdf.PdfReader(io.BytesIO(raw_bytes))
            txt = "\n\n".join((pg.extract_text() or "") for pg in reader.pages[:60]).strip()
            if txt:
                return {"ok": True, "filename": filename, "format": "pdf", "text": txt[:120000]}
        except Exception:
            pass
        try:
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tf:
                tf.write(raw_bytes)
                tmp_pdf = tf.name
            try:
                proc = subprocess.run(["pdftotext", tmp_pdf, "-"], capture_output=True, text=True, timeout=15, check=False)
                if proc.returncode == 0 and proc.stdout.strip():
                    return {"ok": True, "filename": filename, "format": "pdf", "text": proc.stdout.strip()[:120000]}
            finally:
                try:
                    os.unlink(tmp_pdf)
                except OSError:
                    pass
        except Exception:
            pass
        # Fallback: extract printable ASCII/UTF-8 text spans
        fallback = re.sub(r"[^\x20-\x7E\n\r\t\u0E00-\u0E7F]+", " ", raw_bytes.decode("utf-8", errors="ignore"))
        fallback = re.sub(r"\s{3,}", "\n", fallback).strip()
        if len(fallback) < 20:
            return {"ok": False, "error": "Could not extract text from PDF (install pypdf or poppler/pdftotext)"}
        return {"ok": True, "filename": filename, "format": "pdf-fallback", "text": fallback[:120000]}

    text = raw_bytes.decode("utf-8", errors="replace").strip()
    return {"ok": True, "filename": filename, "format": ext.lstrip(".") or "text", "text": text[:120000]}


_DEFAULT_VULN_META: dict[str, tuple[str, float, str, str]] = {
    "SQLI": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "CWE-89", "A03:2021 Injection"),
    "RCE": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "CWE-78", "A03:2021 Injection"),
    "XSS": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "CWE-79", "A03:2021 Injection"),
    "IDOR": ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N", 7.1, "CWE-639", "A01:2021 Broken Access Control"),
    "SSRF": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", 8.6, "CWE-918", "A10:2021 Server-Side Request Forgery"),
    "LFI": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "CWE-22", "A01:2021 Broken Access Control"),
    "AUTH": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1, "CWE-287", "A07:2021 Identification and Authentication Failures"),
    "DEFAULT": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", 5.3, "CWE-200", "A05:2021 Security Misconfiguration"),
}


def enrich_finding_kill_chain(payload: dict[str, Any]) -> dict[str, Any]:
    """AntiFox-style Confirm-to-Enrich: build structured Kill-Chain steps linked to real traffic packets + CVSS/Impact/Fix."""
    fid = int(payload.get("finding_id") or 0)
    if fid <= 0:
        return {"ok": False, "error": "finding_id is required"}
    row = fetch_finding_row(fid)
    if not row:
        return {"ok": False, "error": f"Finding #{fid} not found"}
    snapshots = fetch_finding_traffic_snapshots(fid)

    title = str(row.get("name") or row.get("summary") or f"Finding #{fid}")[:180]
    vkey = _normalize_vuln_key(str(row.get("vulnclass") or ""), title)
    cvss_vec, cvss_score, cwe, owasp = _DEFAULT_VULN_META.get(vkey, _DEFAULT_VULN_META["DEFAULT"])
    sev = str(row.get("severity") or "medium").lower()
    if sev == "low":
        cvss_score = min(cvss_score, 3.7)
    elif sev == "info":
        cvss_score = 0.0

    # Build deterministic baseline steps from captured traffic snapshots
    default_steps: list[dict[str, Any]] = []
    for idx, s in enumerate(snapshots[:10], start=1):
        role = str(s.get("role") or "proof").lower()
        phase = "entry" if role == "baseline" else ("verify" if role == "verification" else "exploit")
        method = str(s.get("method") or "GET")
        url = str(s.get("url") or "")
        status = int(s.get("status") or 0)
        rlen = int(s.get("resp_len") or 0)
        note = str(s.get("note") or "").strip()
        url_path = urllib.parse.urlsplit(url).path or "/"
        default_steps.append({
            "step_index": idx,
            "phase": phase,
            "title": f"Step {idx}: {note or f'{method} {url_path}'}",
            "action_desc": f"Send {method} {url}",
            "expected_outcome": "Observe deterministic server behavior confirming the issue",
            "observed_outcome": f"HTTP {status} ({rlen:,} bytes)",
            "traffic_snapshot_id": str(s.get("snapshot_id") or s.get("id") or ""),
            "screenshot_caption": f"รูปที่ {idx}: ผลลัพธ์ {method} {url_path} (HTTP {status}, {rlen:,} B)",
        })

    # Optional fast Local LLM enrichment for Thai/English narrative, remediation, and step polish
    prompt = (
        "You are a Senior Penetration Test Delivery Engineer (AntiFox Evidence-Driven Delivery style).\n"
        f"Finding #{fid}: {title}\n"
        f"Severity: {sev} | Class: {vkey}\n"
        f"Summary: {str(row.get('summary') or '')[:900]}\n"
        f"Evidence: {str(row.get('evidence') or '')[:2200]}\n"
        f"Captured Traffic Packets:\n{_format_traffic_table_for_judge(snapshots)}\n\n"
        "Output ONLY valid JSON:\n"
        "{\n"
        f'  "cvss_vector": "{cvss_vec}",\n'
        f'  "cvss_score": {cvss_score},\n'
        f'  "cwe": "{cwe}",\n'
        f'  "owasp": "{owasp}",\n'
        '  "kill_chain_summary": "สรุปเส้นทางการเกิดช่องโหว่ (Kill Chain) แบบเข้าใจง่ายเป็นภาษาไทย 2 ประโยค",\n'
        '  "impact_summary": "อธิบายผลกระทบทางธุรกิจและเทคนิคเป็นภาษาไทย 2-3 ประโยค",\n'
        '  "remediation_plan": "แนวทางแก้ไขแบบทำได้จริงเป็นข้อๆ ภาษาไทย 2-4 ข้อ"\n'
        "}"
    )
    ok, raw, used_model = _call_local_llm(
        JUDGE_MODEL,
        [
            {"role": "system", "content": "Output valid JSON only. Be concise, accurate, and grounded in evidence."},
            {"role": "user", "content": prompt},
        ],
        max_tokens=650,
        temperature=0.1,
        timeout_sec=45,
    )
    parsed = _extract_json_block(raw) if ok else None

    if parsed:
        enrichment = {
            "finding_id": fid,
            "cvss_vector": str(parsed.get("cvss_vector") or cvss_vec),
            "cvss_score": float(parsed.get("cvss_score") if parsed.get("cvss_score") is not None else cvss_score),
            "cwe": str(parsed.get("cwe") or cwe),
            "owasp": str(parsed.get("owasp") or owasp),
            "kill_chain_summary": str(parsed.get("kill_chain_summary") or ""),
            "impact_summary": str(parsed.get("impact_summary") or ""),
            "remediation_plan": str(parsed.get("remediation_plan") or ""),
            "enriched_by": f"local-llm ({used_model})",
        }
    else:
        enrichment = {
            "finding_id": fid,
            "cvss_vector": cvss_vec,
            "cvss_score": cvss_score,
            "cwe": cwe,
            "owasp": owasp,
            "kill_chain_summary": f"สรุปลำดับขั้นตอนจากหลักฐานจริง {len(default_steps)} ขั้นตอนสำหรับ {title}",
            "impact_summary": str(row.get("summary") or title)[:400],
            "remediation_plan": "1. ตรวจสอบ Input Validation / Authorization บนฝั่ง Server\n2. ปิดการเปิดเผยข้อมูลภายในใน Error Response\n3. ทดสอบซ้ำ (Retest) และยืนยันผ่าน Skeptical Anti-FP Gate",
            "enriched_by": "deterministic-fallback",
        }

    # Ensure traffic_snapshot_id is populated accurately from DB (snapshot_id column)
    if default_steps:
        id_rows = _query_artex_pg_json(
            f"SELECT b.snapshot_id FROM finding_traffic_bindings b WHERE b.finding_id = {fid} ORDER BY b.position ASC, b.created_at ASC LIMIT 10"
        )
        for idx, st in enumerate(default_steps):
            if idx < len(id_rows) and id_rows[idx].get("snapshot_id"):
                st["traffic_snapshot_id"] = str(id_rows[idx]["snapshot_id"])

    return {
        "ok": True,
        "finding_id": fid,
        "steps": default_steps,
        "enrichment": enrichment,
    }


def test_egress_proxy(proxy_url: str = "") -> dict[str, Any]:
    """AntiFox-style Egress Proxy Connectivity Test: compares Direct Exit IP vs Proxy Exit IP + latency."""
    def _probe_ip(use_proxy: str = "") -> tuple[bool, str, int, str]:
        t0 = time.monotonic()
        cmd = ["curl", "-sS", "-m", "8", "--fail"]
        if use_proxy:
            cmd.extend(["-x", use_proxy])
        cmd.append("https://api.ipify.org?format=json")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
            ms = int((time.monotonic() - t0) * 1000)
            if proc.returncode == 0 and proc.stdout.strip():
                try:
                    ip = str(json.loads(proc.stdout).get("ip") or "").strip()
                except Exception:
                    ip = proc.stdout.strip()[:64]
                return True, ip, ms, ""
            return False, "", ms, (proc.stderr or f"exit {proc.returncode}").strip()[:240]
        except Exception as e:
            return False, "", int((time.monotonic() - t0) * 1000), str(e)

    d_ok, d_ip, d_ms, d_err = _probe_ip("")
    px = (proxy_url or "").strip()
    if not px:
        return {
            "ok": d_ok,
            "proxy_configured": False,
            "direct_ip": d_ip,
            "direct_latency_ms": d_ms,
            "direct_error": d_err,
            "proxy_ip": "",
            "proxy_latency_ms": 0,
            "proxy_error": "No proxy URL specified (showing direct egress IP)",
            "masked_ip_changed": False,
        }

    p_ok, p_ip, p_ms, p_err = _probe_ip(px)
    return {
        "ok": p_ok,
        "proxy_configured": True,
        "proxy_url": re.sub(r"://([^:@/]+):([^@/]+)@", r"://\1:***@", px),
        "direct_ip": d_ip,
        "direct_latency_ms": d_ms,
        "direct_error": d_err,
        "proxy_ip": p_ip,
        "proxy_latency_ms": p_ms,
        "proxy_error": p_err,
        "masked_ip_changed": bool(p_ok and p_ip and p_ip != d_ip),
    }

