#!/usr/bin/env python3
"""
Project-Malaria — Per-Task Evidence Screenshot Manager (PentAGI-inspired)
=============================================================================
Captures, indexes, serves, and auto-harvests visual web evidence screenshots
per ARTEX Task using the already-running headless Chromium `shot` service
(`http://127.0.0.1:9000/screenshot`, container `pipeline-shot-1`).

Storage layout (isolated per task under pipeline/evidence/):
  pipeline/evidence/task-<task_id>/
    index.json          # Atomic JSON list of screenshot records
    shot_<ts>_<hex>.png # Captured PNG evidence files

Why move flat temp outputs from pipeline/evidence/:
  `shot_server.py` sanitizes `out` with `os.path.basename()` and writes to
  `/evidence/<basename>.png` (bind-mounted to `pipeline/evidence/`). We pass a
  unique flat temp name `_cap_<tid>_<id>.png` and atomically `os.replace()` it
  into `pipeline/evidence/task-<tid>/<id>.png` without touching `shot_server.py`.
"""
from __future__ import annotations

import base64
import datetime
import json
import os
import re
import shutil
import ssl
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
SHOT_BASE_URL = os.environ.get("SHOT_SERVICE_URL", "http://127.0.0.1:9000").rstrip("/")

# Mirrors PentAGI's browser.go guardrails (minImgContentSize & non-renderable binaries)
# Intentionally allows .js, .css, .json, .xml, .txt, .html, .php, .map so Chromium
# captures exposed frontend source/config evidence just like PentAGI!
MIN_IMG_BYTES = 1200
_SKIP_BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp", ".tiff",
    ".pdf", ".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar",
    ".mp3", ".mp4", ".webm", ".avi", ".mov", ".wav", ".ogg",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".exe", ".dll", ".so", ".bin", ".dmg", ".iso", ".apk", ".ipa",
}

_URL_RE = re.compile(r"https?://[^\s<>'\"`)\]}]+", re.IGNORECASE)
_HREF_SRC_RE = re.compile(r"""(?:src|href)\s*=\s*["']([^"'#?]+(?:\?[^"']*)?)["']""", re.IGNORECASE)
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")

_INDEX_LOCK = threading.Lock()


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()


def _task_dir(task_id: int) -> Path:
    tid = max(0, int(task_id or 0))
    d = EVIDENCE_DIR / f"task-{tid}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _index_path(task_id: int) -> Path:
    return _task_dir(task_id) / "index.json"


def _load_index(task_id: int) -> list[dict[str, Any]]:
    idx_p = _index_path(task_id)
    if not idx_p.is_file():
        return []
    try:
        raw = json.loads(idx_p.read_text(encoding="utf-8"))
        return raw if isinstance(raw, list) else []
    except Exception:
        return []


def _save_index(task_id: int, items: list[dict[str, Any]]) -> None:
    idx_p = _index_path(task_id)
    tmp_p = idx_p.with_suffix(".tmp")
    tmp_p.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp_p, idx_p)


def _normalize_url(url: str) -> str:
    u = (url or "").strip().rstrip(".,;:")
    if not u:
        return ""
    if not re.match(r"^https?://", u, re.IGNORECASE):
        if "://" in u:
            return ""
        u = "https://" + u
    try:
        parsed = urllib.parse.urlparse(u)
        if not parsed.netloc or parsed.scheme.lower() not in ("http", "https"):
            return ""
        # Strip fragment only; preserve path & query
        return urllib.parse.urlunparse((
            parsed.scheme.lower(),
            parsed.netloc,
            parsed.path or "/",
            parsed.params,
            parsed.query,
            "",
        ))
    except Exception:
        return ""


def _is_skippable_binary(url: str) -> bool:
    try:
        path = urllib.parse.urlparse(url).path.lower()
        _, ext = os.path.splitext(path)
        return ext in _SKIP_BINARY_EXTS
    except Exception:
        return False


def _enrich_record(rec: dict[str, Any]) -> dict[str, Any]:
    out = dict(rec)
    tid = int(out.get("task_id") or 0)
    sid = str(out.get("id") or "")
    out["image_url"] = f"/model-studio-api/screenshots/file?task_id={tid}&id={urllib.parse.quote(sid)}"
    return out


def list_screenshots(task_id: int, q: str = "") -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    tdir = _task_dir(tid)
    with _INDEX_LOCK:
        items = _load_index(tid)
        valid: list[dict[str, Any]] = []
        pruned = False
        for it in items:
            if not isinstance(it, dict):
                pruned = True
                continue
            fname = str(it.get("name") or "")
            if not fname or not (tdir / fname).is_file():
                pruned = True
                continue
            valid.append(it)
        if pruned:
            _save_index(tid, valid)

    query = (q or "").strip().lower()
    if query:
        filtered = [
            it for it in valid
            if query in str(it.get("url") or "").lower()
            or query in str(it.get("caption") or "").lower()
            or query in str(it.get("title") or "").lower()
            or query in str(it.get("name") or "").lower()
            or query in str(it.get("source") or "").lower()
        ]
    else:
        filtered = valid

    return {
        "ok": True,
        "task_id": tid,
        "total": len(valid),
        "count": len(filtered),
        "screenshots": [_enrich_record(it) for it in filtered],
    }


def resolve_screenshot_file(task_id: int, shot_id: str) -> tuple[Path, str] | None:
    tid = max(0, int(task_id or 0))
    sid = _SAFE_ID_RE.sub("", (shot_id or "").strip())
    if not sid:
        return None
    tdir = _task_dir(tid)
    with _INDEX_LOCK:
        items = _load_index(tid)
    target = next((it for it in items if str(it.get("id") or "") == sid), None)
    fname = str(target.get("name") or "") if target else f"{sid}.png"
    fpath = (tdir / os.path.basename(fname)).resolve()
    try:
        fpath.relative_to(tdir.resolve())
    except ValueError:
        return None
    if not fpath.is_file():
        return None
    return fpath, "image/png"


def delete_screenshot(task_id: int, shot_id: str) -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    sid = (shot_id or "").strip()
    if not sid:
        return {"ok": False, "error": "missing screenshot id"}
    tdir = _task_dir(tid)
    removed = None
    with _INDEX_LOCK:
        items = _load_index(tid)
        kept = []
        for it in items:
            if str(it.get("id") or "") == sid:
                removed = it
            else:
                kept.append(it)
        if removed is not None:
            _save_index(tid, kept)
    if removed is None:
        return {"ok": False, "error": f"screenshot {sid} not found"}
    fname = os.path.basename(str(removed.get("name") or ""))
    if fname:
        fpath = tdir / fname
        try:
            if fpath.is_file():
                fpath.unlink()
        except Exception:
            pass
    return {"ok": True, "deleted_id": sid, "task_id": tid}


_LOGIN_PATH_RE = re.compile(
    r"(?:^|/)(?:login|log-in|signin|sign-in|auth|oauth|sso|saml|cas|session/new|account/login|users/sign_in)(?:/|$|\?)",
    re.IGNORECASE,
)
_PASSWORD_INPUT_RE = re.compile(
    r"<input[^>]+type\s*=\s*['\"]?password['\"]?",
    re.IGNORECASE,
)
_LOGIN_TITLE_RE = re.compile(
    r"\b(?:sign\s*in|log\s*in|login|authentication|single\s*sign|เข้าสู่ระบบ|ลงชื่อเข้าใช้|登录|登陆)\b",
    re.IGNORECASE,
)
_WAF_BLOCK_RE = re.compile(
    r"(?:attention\s+required!\s*\|\s*cloudflare|just\s+a\s+moment\.\.\.|cf-browser-verification|cf-challenge|"
    r"access\s+denied\s*-\s*(?:akamai|imperva|sucuri|waf)|request\s+blocked|you\s+have\s+been\s+blocked|"
    r"bot\s+protection|verify\s+you\s+are\s+human|please\s+enable\s+cookies|incapsula\s+incident)",
    re.IGNORECASE,
)
_PROTECTED_PATH_HINTS = (
    "/admin", "/dashboard", "/panel", "/console", "/portal", "/manage", "/settings",
    "/profile", "/account", "/users", "/internal", "/api/", "/graphql", "/config",
    "/metrics", "/debug", "/actuator", "/jenkins", "/gitlab", "/harbor", "/swagger",
)


def _merge_auth_headers(
    headers: dict[str, str] | None = None,
    cookies: str = "",
    authorization: str = "",
) -> dict[str, str]:
    eff: dict[str, str] = {}
    if isinstance(headers, dict):
        for k, v in headers.items():
            ks = str(k or "").strip()
            vs = str(v or "").strip()
            if ks and vs:
                eff[ks] = vs
    ck = str(cookies or "").strip()
    if ck:
        # Don't overwrite explicit Cookie header unless missing
        if not any(k.lower() == "cookie" for k in eff):
            eff["Cookie"] = ck
    auth = str(authorization or "").strip()
    if auth:
        if not any(k.lower() == "authorization" for k in eff):
            eff["Authorization"] = auth
    return eff


def _probe_url_authenticity(
    url: str,
    headers: dict[str, str] | None = None,
    expected_text: str = "",
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Fast pre-flight HTTP probe with the exact same headers/cookies to detect silent login
    redirects, WAF/403/429 blocks, and expected_text matches before accepting a screenshot."""
    info: dict[str, Any] = {
        "probed": False,
        "requested_url": url,
        "final_url": url,
        "http_status": None,
        "content_type": "",
        "redirected": False,
        "redirected_to_login": False,
        "has_login_form": False,
        "blocked_or_waf": False,
        "page_type": "web_page",
        "expected_text_matched": None,
        "text_preview": "",
    }
    req_headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36"}
    for k, v in (headers or {}).items():
        req_headers[k] = v

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    probe_url = url
    try:
        pu = urllib.parse.urlparse(url)
        if pu.hostname == "host.docker.internal":
            probe_url = url.replace("host.docker.internal", "127.0.0.1", 1)
    except Exception:
        pass

    final_url = url
    status_code: int | None = None
    ctype = ""
    raw_body = ""
    try:
        req = urllib.request.Request(probe_url, headers=req_headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_sec, context=ctx) as resp:
            status_code = getattr(resp, "status", None) or resp.getcode()
            final_url = resp.geturl() or url
            ctype = str(resp.headers.get("Content-Type") or "")
            raw_body = resp.read(48000).decode("utf-8", errors="ignore")
            info["probed"] = True
    except urllib.error.HTTPError as e:
        status_code = e.code
        final_url = e.geturl() or url
        ctype = str(e.headers.get("Content-Type") or "") if e.headers else ""
        try:
            raw_body = e.read(32000).decode("utf-8", errors="ignore")
        except Exception:
            raw_body = ""
        info["probed"] = True
    except Exception:
        return info

    req_path = urllib.parse.urlparse(url).path or "/"
    fin_path = urllib.parse.urlparse(final_url).path or "/"
    redirected = (final_url.rstrip("/") != url.rstrip("/")) and (fin_path.rstrip("/") != req_path.rstrip("/"))
    req_is_login = bool(_LOGIN_PATH_RE.search(req_path))
    fin_is_login = bool(_LOGIN_PATH_RE.search(fin_path))
    has_pw_form = bool(_PASSWORD_INPUT_RE.search(raw_body))
    m_title = re.search(r"<title[^>]*>(.*?)</title>", raw_body, re.IGNORECASE | re.S)
    html_title = re.sub(r"\s+", " ", m_title.group(1)).strip()[:160] if m_title else ""
    title_is_login = bool(_LOGIN_TITLE_RE.search(html_title))

    # Strip tags for clean text preview & expected_text matching
    visible_txt = re.sub(r"<(?:script|style)[^>]*>.*?</(?:script|style)>", " ", raw_body, flags=re.I | re.S)
    visible_txt = re.sub(r"<[^>]+>", " ", visible_txt)
    visible_txt = re.sub(r"\s+", " ", visible_txt).strip()

    req_looks_protected = any(h in req_path.lower() for h in _PROTECTED_PATH_HINTS)
    has_auth = any(k.lower() in ("cookie", "authorization", "x-api-key", "x-auth-token") for k in (headers or {}))

    redirected_to_login = False
    if not req_is_login:
        if fin_is_login:
            redirected_to_login = True
        elif has_pw_form and (req_looks_protected or has_auth or title_is_login):
            # Protected route or authenticated request rendered a password login wall!
            redirected_to_login = True
        elif status_code == 401 and (has_auth or req_looks_protected):
            redirected_to_login = True

    waf_hit = bool(_WAF_BLOCK_RE.search(raw_body)) or (
        status_code in (403, 429) and (waf_hint := ("cloudflare" in raw_body.lower() or "akamai" in raw_body.lower() or "access denied" in raw_body.lower() or "too many requests" in raw_body.lower() or status_code == 429))
    )

    page_type = "web_page"
    if waf_hit:
        page_type = "waf_block"
    elif redirected_to_login or (has_pw_form and title_is_login) or fin_is_login:
        page_type = "login_form"
    elif "json" in ctype.lower() or (visible_txt.startswith(("{", "[")) and "html" not in ctype.lower()):
        page_type = "json_api"
    elif status_code and status_code >= 400:
        page_type = f"http_{status_code}"

    exp_matched: bool | None = None
    exp_clean = str(expected_text or "").strip()
    if exp_clean:
        exp_low = exp_clean.lower()
        exp_matched = (exp_low in visible_txt.lower()) or (exp_low in raw_body.lower()) or (exp_low in html_title.lower())

    info.update({
        "final_url": final_url,
        "http_status": status_code,
        "content_type": ctype[:120],
        "html_title": html_title,
        "redirected": redirected,
        "redirected_to_login": redirected_to_login,
        "has_login_form": has_pw_form,
        "blocked_or_waf": waf_hit,
        "page_type": page_type,
        "expected_text_matched": exp_matched,
        "text_preview": visible_txt[:320],
    })
    return info


def import_local_screenshot(
    task_id: int,
    local_image_path: str,
    *,
    url: str = "",
    caption: str = "",
    finding_id: int = 0,
    source: str = "agent_live",
) -> dict[str, Any]:
    """Import an already-captured PNG/JPG/WebP screenshot (e.g., taken directly inside the
    agent's authenticated browser session) into the Task's verified Screenshots gallery."""
    tid = max(0, int(task_id or 0))
    raw_p = str(local_image_path or "").strip()
    if not raw_p:
        return {"ok": False, "error": "local_image_path is empty"}

    # Map container paths (/workspace/..., /evidence/...) to host paths when needed
    candidates = [Path(raw_p)]
    if raw_p.startswith("/workspace/"):
        candidates.append(HERE / "dsh-workspace" / raw_p[len("/workspace/"):].lstrip("/"))
    if raw_p.startswith("/evidence/"):
        candidates.append(EVIDENCE_DIR / raw_p[len("/evidence/"):].lstrip("/"))

    src = next((p for p in candidates if p.is_file()), None)
    if src is None:
        return {"ok": False, "error": f"local screenshot file not found: {raw_p}"}

    size_bytes = src.stat().st_size
    if size_bytes < MIN_IMG_BYTES:
        return {"ok": False, "error": f"local screenshot too small ({size_bytes} bytes < {MIN_IMG_BYTES})"}

    ext = src.suffix.lower()
    if ext not in (".png", ".jpg", ".jpeg", ".webp"):
        return {"ok": False, "error": f"unsupported image format: {ext}"}

    shot_id = f"shot_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    tdir = _task_dir(tid)
    final_name = f"{shot_id}{'.png' if ext == '.png' else ext}"
    dst_path = tdir / final_name
    shutil.copy2(str(src), str(dst_path))

    norm_url = _normalize_url(url) if url else ""
    record = {
        "id": shot_id,
        "task_id": tid,
        "name": final_name,
        "rel_path": f"task-{tid}/{final_name}",
        "url": norm_url or str(url or "").strip(),
        "final_url": norm_url or str(url or "").strip(),
        "title": str(caption or src.name)[:200],
        "caption": str(caption or "").strip()[:280],
        "finding_id": int(finding_id or 0),
        "source": str(source or "agent_live").strip()[:40],
        "full_page": False,
        "http_status": 200,
        "size_bytes": size_bytes,
        "verified": True,
        "verification_status": "verified_live_import",
        "page_type": "live_session_capture",
        "created_at": _now_iso(),
    }
    with _INDEX_LOCK:
        items = _load_index(tid)
        items.append(record)
        _save_index(tid, items)
    return {
        "ok": True,
        "verified": True,
        "verification_status": "verified_live_import",
        "screenshot": _enrich_record(record),
    }


def check_visual_evidence(task_id: int, finding_id: int = 0) -> dict[str, Any]:
    """Quickly check whether a task (and optionally a specific finding_id) has verified screenshots."""
    tid = max(0, int(task_id or 0))
    fid = int(finding_id or 0)
    listing = list_screenshots(tid)
    shots = listing.get("screenshots") or []
    verified_task = [s for s in shots if s.get("verified", True) and s.get("verification_status") not in ("suspect_login_redirect", "suspect_blocked", "expected_text_mismatch")]
    verified_finding = [s for s in verified_task if fid > 0 and int(s.get("finding_id") or 0) == fid]
    return {
        "ok": True,
        "task_id": tid,
        "finding_id": fid,
        "task_total_screenshots": len(shots),
        "task_verified_screenshots": len(verified_task),
        "finding_verified_screenshots": len(verified_finding),
        "has_verified_task_evidence": len(verified_task) > 0,
        "has_verified_finding_evidence": len(verified_finding) > 0,
    }


def _llama_server_has_free_slot(server_origin: str) -> bool | None:
    """Return True if llama-server at server_origin has >=1 idle slot, False if all busy, None if unreachable."""
    try:
        req = urllib.request.Request(f"{server_origin.rstrip('/')}/slots", method="GET")
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            slots = json.loads(resp.read().decode("utf-8", errors="replace"))
        if isinstance(slots, list) and slots:
            return any(not bool(s.get("is_processing")) for s in slots if isinstance(s, dict))
        return True
    except Exception:
        return None


def _describe_screenshot_best_effort(img_path: Path, timeout_sec: float = 22.0) -> tuple[str, str]:
    """Best-effort, deadlock-free vision verification on an already-captured PNG.

    NEVER blocks behind dead ports (e.g. stopped :8090) or saturated GPU slots
    currently held by active ARTEX workers, and NEVER fails the screenshot capture.
    """
    try:
        raw = img_path.read_bytes()
        if not raw or len(raw) > 8 * 1024 * 1024:
            return "", "skipped_size"
        data_uri = "data:image/png;base64," + base64.b64encode(raw).decode("ascii")
    except Exception:
        return "", "skipped_read_error"

    prompt = (
        "Describe FACTUALLY what this web screenshot shows in 3 concise bullet points: "
        "(1) page type (login form, authenticated dashboard, API/JSON, error/404, etc.); "
        "(2) visible headings, form fields, credentials/tables, or sensitive data; "
        "(3) notable UI text. Be brief and literal."
    )

    # Candidate local multimodal servers in priority order:
    # 1) Dedicated Vision server (:8093) if running
    # 2) Primary multimodal server (:8091) ONLY if it has an idle slot (avoids worker self-deadlock!)
    candidates = [
        ("http://127.0.0.1:8093", "vision"),
        ("http://127.0.0.1:8091", "exploit-specialist"),
    ]
    saw_busy = False
    for origin, model_name in candidates:
        slot_state = _llama_server_has_free_slot(origin)
        if slot_state is None:
            continue
        if slot_state is False:
            saw_busy = True
            continue
        body = json.dumps({
            "model": model_name,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image_url", "image_url": {"url": data_uri}},
                    {"type": "text", "text": prompt},
                ],
            }],
            "temperature": 0.1,
            "max_tokens": 320,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{origin}/v1/chat/completions",
            data=body,
            headers={"Content-Type": "application/json", "Authorization": "Bearer sk-local"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            choices = data.get("choices") or []
            if choices and isinstance(choices[0], dict):
                content = str(((choices[0].get("message") or {}).get("content")) or "").strip()
                if content:
                    return content[:1000], "verified"
        except Exception:
            return "", "skipped_timeout"

    return "", ("skipped_gpu_busy" if saw_busy else "skipped_unavailable")


def capture_screenshot(
    task_id: int,
    url: str,
    *,
    caption: str = "",
    finding_id: int = 0,
    source: str = "manual",
    full_page: bool = False,
    wait_until: str = "load",
    wait_selector: str = "",
    timeout_ms: int = 20000,
    width: int = 1280,
    height: int = 800,
    headers: dict[str, str] | None = None,
    cookies: str = "",
    authorization: str = "",
    expected_text: str = "",
    allow_login_page: bool = False,
    verify_vision: bool = False,
    local_image_path: str = "",
    dedupe: bool = False,
) -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    # Direct live-session PNG import path (zero re-fetch, zero login redirect!)
    if str(local_image_path or "").strip():
        return import_local_screenshot(
            tid,
            local_image_path,
            url=url,
            caption=caption,
            finding_id=finding_id,
            source=source or "agent_live",
        )

    norm_url = _normalize_url(url)
    if not norm_url:
        return {"ok": False, "error": f"invalid HTTP/HTTPS url: {url!r}"}
    if _is_skippable_binary(norm_url):
        return {"ok": False, "skipped": True, "error": f"binary/media asset skipped: {norm_url}"}

    eff_headers = _merge_auth_headers(headers=headers, cookies=cookies, authorization=authorization)

    if dedupe and not eff_headers and not expected_text:
        with _INDEX_LOCK:
            existing = _load_index(tid)
        tdir = _task_dir(tid)
        for it in existing:
            if str(it.get("url") or "") == norm_url and (tdir / str(it.get("name") or "")).is_file():
                return {
                    "ok": True,
                    "deduped": True,
                    "verified": bool(it.get("verified", True)),
                    "verification_status": str(it.get("verification_status") or "verified"),
                    "screenshot": _enrich_record(it),
                }

    # Pre-flight authenticity check using exact same Cookie/Authorization/headers
    probe = _probe_url_authenticity(norm_url, headers=eff_headers, expected_text=expected_text)
    if probe.get("probed"):
        # 1) Reject silent redirect to login page when target is NOT a login page and allow_login_page is False
        if probe.get("redirected_to_login") and not allow_login_page:
            return {
                "ok": False,
                "verified": False,
                "verification_status": "suspect_login_redirect",
                "requested_url": norm_url,
                "final_url": probe.get("final_url"),
                "http_status": probe.get("http_status"),
                "title": probe.get("html_title") or "",
                "page_type": probe.get("page_type"),
                "text_preview": probe.get("text_preview") or "",
                "error": (
                    f"WRONG SCREENSHOT REJECTED (login redirect): requested '{norm_url}' landed on login/auth page "
                    f"('{probe.get('final_url')}', title='{probe.get('html_title') or ''}', HTTP {probe.get('http_status')}). "
                    "Do NOT attach a login screen as proof of authenticated access! Re-call capture_evidence_screenshot "
                    "with your active session `cookies` / `headers` (`Cookie`, `Authorization`) or import a live browser PNG "
                    "via `local_image_path` (set `allow_login_page=true` ONLY if the login page itself is the intended evidence)."
                ),
            }
        # 2) Reject WAF/403/429 block screens unless explicitly allowed
        if probe.get("blocked_or_waf") and not allow_login_page:
            return {
                "ok": False,
                "verified": False,
                "verification_status": "suspect_blocked",
                "requested_url": norm_url,
                "final_url": probe.get("final_url"),
                "http_status": probe.get("http_status"),
                "title": probe.get("html_title") or "",
                "page_type": "waf_block",
                "text_preview": probe.get("text_preview") or "",
                "error": (
                    f"WRONG SCREENSHOT REJECTED (WAF/block HTTP {probe.get('http_status')}): '{norm_url}' returned a block/challenge page. "
                    "Pass your active session headers/cookies or import your live browser screenshot via `local_image_path` "
                    "(or set `allow_login_page=true` ONLY if proving the block page itself)."
                ),
            }

    shot_id = f"shot_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    temp_flat_name = f"_cap_{tid}_{shot_id}.png"
    # Always pass describe=False to pipeline-shot-1 so Playwright returns the PNG
    # in 1-3s instead of blocking up to 180s inside shot_server's LiteLLM/vFlat
    # loop (which tries stopped :8090 first and can self-deadlock busy :8091 slots).
    # When verify_vision=True, we run non-fatal, slot-aware vision verification
    # right after the PNG is safely on disk.
    payload = {
        "url": norm_url,
        "out": temp_flat_name,
        "full_page": bool(full_page),
        "wait_until": wait_until or "load",
        "wait_selector": wait_selector or "",
        "timeout_ms": int(timeout_ms or 20000),
        "width": int(width or 1280),
        "height": int(height or 800),
        "headers": eff_headers,
        "describe": False,
    }
    req = urllib.request.Request(
        f"{SHOT_BASE_URL}/screenshot",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=max(25, int(timeout_ms / 1000) + 15)) as resp:
            res = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")[:400]
        return {"ok": False, "error": f"shot service HTTP {e.code}: {err_body}"}
    except Exception as e:
        return {"ok": False, "error": f"shot service unreachable ({SHOT_BASE_URL}): {e}"}

    if not res.get("ok"):
        return {"ok": False, "error": str(res.get("error") or "screenshot capture failed")}

    src_path = EVIDENCE_DIR / temp_flat_name
    if not src_path.is_file():
        # Fallback if shot returned an explicit basename
        alt = EVIDENCE_DIR / os.path.basename(str(res.get("path") or ""))
        if alt.is_file():
            src_path = alt
        else:
            return {"ok": False, "error": f"captured file missing in {EVIDENCE_DIR}"}

    size_bytes = src_path.stat().st_size
    if size_bytes < MIN_IMG_BYTES:
        try:
            src_path.unlink()
        except Exception:
            pass
        return {"ok": False, "error": f"captured image too small ({size_bytes} bytes < {MIN_IMG_BYTES})"}

    rendered_title = str(res.get("title") or "").strip()[:200]
    vision_desc = str(res.get("description") or "").strip()[:1000]
    vision_status = "not_requested"
    if verify_vision and not vision_desc:
        vision_desc, vision_status = _describe_screenshot_best_effort(src_path, timeout_sec=22.0)
    rendered_status = res.get("status") or probe.get("http_status")

    # Post-render authenticity verification (catches JS/SPA client-side redirects to login or missing expected_text!)
    exp_clean = str(expected_text or "").strip()
    exp_matched = probe.get("expected_text_matched")
    if exp_clean:
        exp_low = exp_clean.lower()
        if exp_low in rendered_title.lower() or (vision_desc and exp_low in vision_desc.lower()):
            exp_matched = True
        elif exp_matched is None and (probe.get("probed") or vision_desc):
            exp_matched = False

    req_path = urllib.parse.urlparse(norm_url).path or "/"
    req_is_login = bool(_LOGIN_PATH_RE.search(req_path))
    req_looks_protected = any(h in req_path.lower() for h in _PROTECTED_PATH_HINTS)
    spa_login_detected = (
        not allow_login_page
        and not req_is_login
        and (req_looks_protected or bool(eff_headers))
        and (bool(_LOGIN_TITLE_RE.search(rendered_title)) or (vision_desc and "login" in vision_desc.lower() and "password" in vision_desc.lower()))
    )

    if spa_login_detected:
        try:
            src_path.unlink()
        except Exception:
            pass
        return {
            "ok": False,
            "verified": False,
            "verification_status": "suspect_login_redirect",
            "requested_url": norm_url,
            "final_url": probe.get("final_url") or norm_url,
            "http_status": rendered_status,
            "title": rendered_title,
            "vision_description": vision_desc,
            "error": (
                f"WRONG SCREENSHOT REJECTED (SPA/rendered login page): '{norm_url}' rendered title '{rendered_title}' "
                "which appears to be a login form instead of the protected content. Pass active `cookies`/`headers` "
                "(or import your authenticated browser PNG via `local_image_path`, or set `allow_login_page=true` if intentional)."
            ),
        }

    if exp_clean and exp_matched is False:
        try:
            src_path.unlink()
        except Exception:
            pass
        return {
            "ok": False,
            "verified": False,
            "verification_status": "expected_text_mismatch",
            "requested_url": norm_url,
            "final_url": probe.get("final_url") or norm_url,
            "http_status": rendered_status,
            "title": rendered_title,
            "text_preview": probe.get("text_preview") or "",
            "vision_description": vision_desc,
            "error": (
                f"WRONG SCREENSHOT REJECTED (expected_text not found): expected '{exp_clean}' on '{norm_url}', "
                f"but page rendered title='{rendered_title}' (HTTP {rendered_status}). "
                "Verify your URL/session cookies/headers or pass `local_image_path` from your authenticated session."
            ),
        }

    verification_status = "verified"
    warning_msg = ""
    if probe.get("page_type") == "login_form" or bool(_LOGIN_TITLE_RE.search(rendered_title)):
        verification_status = "verified_login_page"
        warning_msg = (
            "NOTE: Captured page appears to be a login/landing screen. If you are proving authenticated access "
            "beyond login, re-capture with active `cookies`/`headers` or `local_image_path`."
        )

    tdir = _task_dir(tid)
    final_name = f"{shot_id}.png"
    dst_path = tdir / final_name
    shutil.move(str(src_path), str(dst_path))

    record = {
        "id": shot_id,
        "task_id": tid,
        "name": final_name,
        "rel_path": f"task-{tid}/{final_name}",
        "url": norm_url,
        "final_url": probe.get("final_url") or norm_url,
        "title": rendered_title,
        "caption": str(caption or "").strip()[:280],
        "finding_id": int(finding_id or 0),
        "source": str(source or "manual").strip()[:40],
        "full_page": bool(full_page),
        "http_status": rendered_status,
        "size_bytes": size_bytes,
        "verified": True,
        "verification_status": verification_status,
        "page_type": probe.get("page_type") or "web_page",
        "has_auth_headers": bool(eff_headers),
        "expected_text_matched": exp_matched,
        "vision_description": vision_desc,
        "created_at": _now_iso(),
    }

    with _INDEX_LOCK:
        items = _load_index(tid)
        items.append(record)
        _save_index(tid, items)

    out_resp: dict[str, Any] = {
        "ok": True,
        "verified": True,
        "verification_status": verification_status,
        "final_url": record["final_url"],
        "http_status": rendered_status,
        "title": rendered_title,
        "page_type": record["page_type"],
        "text_preview": (probe.get("text_preview") or "")[:240],
        "screenshot": _enrich_record(record),
    }
    if vision_desc:
        out_resp["vision_description"] = vision_desc
    if verify_vision:
        out_resp["vision_status"] = vision_status
    if warning_msg:
        out_resp["warning"] = warning_msg
    return out_resp


def extract_urls_from_text(text: str, base_origin: str = "") -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    for m in _URL_RE.findall(text or ""):
        clean = m.rstrip(".,;:!?\"'\\")
        norm = _normalize_url(clean)
        if norm and not _is_skippable_binary(norm) and norm not in seen:
            seen.add(norm)
            urls.append(norm)
    if base_origin:
        # Also resolve root-relative endpoints mentioned like `/app.js`, `/admin`, `/login`
        for rel in re.findall(r"(?<![A-Za-z0-9_])(/[A-Za-z0-9._~/-]{2,100}(?:\?[A-Za-z0-9._~=&%-]{1,80})?)", text or ""):
            if rel.startswith("//") or rel.startswith("/api/") and len(rel) > 80:
                continue
            joined = _normalize_url(urllib.parse.urljoin(base_origin.rstrip("/") + "/", rel))
            if joined and not _is_skippable_binary(joined) and joined not in seen:
                seen.add(joined)
                urls.append(joined)
    return urls


def _discover_page_frontend_assets(page_url: str, max_items: int = 3) -> list[str]:
    """Lightweight HTML fetch to discover key same-origin frontend files (/app.js, /styles.css)
    just like PentAGI captures during initial browser recon."""
    norm = _normalize_url(page_url)
    if not norm:
        return []
    parsed_root = urllib.parse.urlparse(norm)
    origin = f"{parsed_root.scheme}://{parsed_root.netloc}"
    found: list[str] = []
    seen: set[str] = set()
    try:
        req = urllib.request.Request(
            norm,
            headers={"User-Agent": "Project-Malaria-Evidence/1.0"},
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            ctype = str(r.headers.get("Content-Type") or "").lower()
            if "html" not in ctype and "text" not in ctype:
                return []
            html = r.read(120000).decode("utf-8", errors="ignore")
    except Exception:
        return []

    for ref in _HREF_SRC_RE.findall(html):
        if ref.startswith(("javascript:", "mailto:", "data:", "#")):
            continue
        full = _normalize_url(urllib.parse.urljoin(origin + "/", ref))
        if not full:
            continue
        p = urllib.parse.urlparse(full)
        if p.netloc != parsed_root.netloc:
            continue
        if _is_skippable_binary(full):
            continue
        if full == norm or full in seen:
            continue
        # Prioritize local .js / .css / login / admin pages
        lower_path = p.path.lower()
        if lower_path.endswith((".js", ".css")) or any(k in lower_path for k in ("login", "admin", "dashboard", "robots.txt", "swagger", "openapi")):
            seen.add(full)
            found.append(full)
            if len(found) >= max_items:
                break
    return found


def capture_for_finding(
    task_id: int,
    finding_id: int = 0,
    *,
    title: str = "",
    summary: str = "",
    evidence: str = "",
    urls: list[str] | None = None,
    max_shots: int = 2,
) -> dict[str, Any]:
    """Capture visual evidence for a newly reported finding (non-blocking hook target)."""
    tid = max(0, int(task_id or 0))
    candidates: list[str] = []
    seen: set[str] = set()
    for u in (urls or []):
        n = _normalize_url(u)
        if n and not _is_skippable_binary(n) and n not in seen:
            seen.add(n)
            candidates.append(n)
    for u in extract_urls_from_text(f"{title}\n{summary}\n{evidence}"):
        if u not in seen:
            seen.add(u)
            candidates.append(u)

    captured = []
    errors = []
    cap_label = f"Finding #{finding_id}: {title}" if finding_id > 0 and title else (title or f"Finding #{finding_id}")
    for u in candidates[: max(1, int(max_shots or 2))]:
        r = capture_screenshot(
            tid,
            u,
            caption=cap_label,
            finding_id=finding_id,
            source="auto_finding",
            full_page=False,
            dedupe=True,
        )
        if r.get("ok") and r.get("screenshot"):
            captured.append(r["screenshot"])
        else:
            errors.append({"url": u, "error": r.get("error", "failed")})
    return {
        "ok": True,
        "task_id": tid,
        "finding_id": finding_id,
        "captured_count": len(captured),
        "screenshots": captured,
        "errors": errors,
    }


def auto_capture_task(task_id: int, max_shots: int = 8, force: bool = False) -> dict[str, Any]:
    """Harvest a Task's target URL, active finding URLs, and discovered HTTP assets/frontend
    scripts, and capture clean visual evidence screenshots via `pipeline-shot-1`."""
    tid = max(0, int(task_id or 0))
    if tid <= 0:
        return {"ok": False, "error": "task_id must be > 0"}

    import report_studio  # local import avoids circular import at module load

    dossier = report_studio.harvest_task_dossier(tid)
    queue: list[tuple[str, str, int, str]] = []  # (url, caption, finding_id, source)
    seen: set[str] = set()

    def _enqueue(raw_url: str, caption: str, fid: int, src: str):
        norm = _normalize_url(raw_url)
        if not norm or _is_skippable_binary(norm) or norm in seen:
            return
        seen.add(norm)
        queue.append((norm, caption, fid, src))

    # 1) Primary target URL(s) from task_target / task goal / description / assets
    task_obj = dossier.get("task") or {}
    primary_blob = "\n".join([
        str(dossier.get("task_target") or ""),
        str(dossier.get("task_title") or ""),
        str(task_obj.get("target") or ""),
        str(task_obj.get("goal") or ""),
        str(task_obj.get("description") or ""),
    ])
    primary_urls = extract_urls_from_text(primary_blob)
    # Fallback: infer target_origin from first Task Asset with a real http/https URL
    if not primary_urls:
        for a in (dossier.get("assets") or [])[:20]:
            if not isinstance(a, dict):
                continue
            au = str(a.get("url") or "").strip()
            if not au and a.get("domain"):
                au = f"https://{a['domain']}"
            nu = _normalize_url(au)
            if nu:
                primary_urls.append(nu)
                break
    target_origin = ""
    for u in primary_urls[:2]:
        if not target_origin:
            p = urllib.parse.urlparse(u)
            target_origin = f"{p.scheme}://{p.netloc}"
        _enqueue(u, "Target Landing / Entrypoint", 0, "auto_task")

    _SKIP_DUMMY_HOSTS = {"evil.example.com", "attacker.example.com", "example.com", "evil.com", "attacker.com"}

    # 2) Active findings — prioritize URLs directly tied to confirmed vulnerabilities
    for f in (dossier.get("findings") or [])[:12]:
        if not isinstance(f, dict):
            continue
        fid = int(f.get("finding_id") or f.get("id") or 0)
        fname = str(f.get("name") or f.get("summary") or f"Finding #{fid}").strip()[:140]
        sev = str(f.get("severity") or "").upper()
        cap = f"[{sev}] {fname}" if sev else fname
        blob = "\n".join(
            str(f.get(k) or "")
            for k in ("name", "summary", "evidence", "node_detail", "http_traffic")
        )
        # Prefer explicit full URLs first; then resolve finding-referenced paths on target_origin
        f_urls = extract_urls_from_text(blob, base_origin=target_origin)
        for u in f_urls[:2]:
            u_netloc = urllib.parse.urlparse(u).netloc.lower().split(":")[0]
            if u_netloc in _SKIP_DUMMY_HOSTS:
                continue
            # Stay on-scope if target_origin is known (avoid capturing external CVE/PoC placeholder links)
            if target_origin:
                t_netloc = urllib.parse.urlparse(target_origin).netloc.lower().split(":")[0]
                if t_netloc and t_netloc not in u_netloc and u_netloc not in t_netloc:
                    continue
            _enqueue(u, cap, fid, "auto_finding")

    # 3) Discovered HTTP assets from Task Assets table
    for a in (dossier.get("assets") or [])[:30]:
        if not isinstance(a, dict):
            continue
        au = str(a.get("url") or "").strip()
        if not au and a.get("domain"):
            au = f"https://{a['domain']}"
        if au:
            if not target_origin:
                nu = _normalize_url(au)
                if nu:
                    p = urllib.parse.urlparse(nu)
                    target_origin = f"{p.scheme}://{p.netloc}"
            atype = str(a.get("type") or "asset")
            _enqueue(au, f"Discovered {atype}", 0, "auto_asset")

    # 4) Key same-origin frontend assets (/styles.css, /app.js) — PentAGI style!
    if target_origin:
        for fe_url in _discover_page_frontend_assets(target_origin, max_items=3):
            p = urllib.parse.urlparse(fe_url).path
            _enqueue(fe_url, f"Frontend Source Evidence ({p})", 0, "auto_asset")

    captured: list[dict[str, Any]] = []
    skipped_dedupe = 0
    errors: list[dict[str, Any]] = []
    limit = max(1, min(int(max_shots or 8), 20))

    for url, caption, fid, src in queue:
        if len(captured) >= limit:
            break
        r = capture_screenshot(
            tid,
            url,
            caption=caption,
            finding_id=fid,
            source=src,
            full_page=False,
            dedupe=(not force),
        )
        if r.get("ok") and r.get("screenshot"):
            if r.get("deduped"):
                skipped_dedupe += 1
            else:
                captured.append(r["screenshot"])
        else:
            errors.append({"url": url, "error": r.get("error", "capture failed")})

    listing = list_screenshots(tid)
    return {
        "ok": True,
        "task_id": tid,
        "queued_candidates": len(queue),
        "newly_captured": len(captured),
        "already_captured": skipped_dedupe,
        "total": listing["total"],
        "screenshots": listing["screenshots"],
        "errors": errors,
    }
