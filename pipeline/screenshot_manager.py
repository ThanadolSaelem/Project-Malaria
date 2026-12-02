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

import datetime
import json
import os
import re
import shutil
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
    dedupe: bool = False,
) -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    norm_url = _normalize_url(url)
    if not norm_url:
        return {"ok": False, "error": f"invalid HTTP/HTTPS url: {url!r}"}
    if _is_skippable_binary(norm_url):
        return {"ok": False, "skipped": True, "error": f"binary/media asset skipped: {norm_url}"}

    if dedupe:
        with _INDEX_LOCK:
            existing = _load_index(tid)
        tdir = _task_dir(tid)
        for it in existing:
            if str(it.get("url") or "") == norm_url and (tdir / str(it.get("name") or "")).is_file():
                return {
                    "ok": True,
                    "deduped": True,
                    "screenshot": _enrich_record(it),
                }

    shot_id = f"shot_{int(time.time())}_{uuid.uuid4().hex[:6]}"
    temp_flat_name = f"_cap_{tid}_{shot_id}.png"
    payload = {
        "url": norm_url,
        "out": temp_flat_name,
        "full_page": bool(full_page),
        "wait_until": wait_until or "load",
        "wait_selector": wait_selector or "",
        "timeout_ms": int(timeout_ms or 20000),
        "width": int(width or 1280),
        "height": int(height or 800),
        "headers": headers or {},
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
        "title": str(res.get("title") or "").strip()[:200],
        "caption": str(caption or "").strip()[:280],
        "finding_id": int(finding_id or 0),
        "source": str(source or "manual").strip()[:40],
        "full_page": bool(full_page),
        "http_status": res.get("status"),
        "size_bytes": size_bytes,
        "created_at": _now_iso(),
    }

    with _INDEX_LOCK:
        items = _load_index(tid)
        items.append(record)
        _save_index(tid, items)

    return {
        "ok": True,
        "screenshot": _enrich_record(record),
    }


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
