#!/usr/bin/env python3
"""
vFlat tool pack — Document dewarp / enhance + Vision OCR (router & n8n side)
=============================================================================
Pluggable tool module exposing `vflat_scan_document` and `vision_read_image` so
any harness (n8n, DeepSeek-Harness, HarnessRouter) or HexStrike router can turn
document scanning & Vision OCR on or off as a node without touching code.
"""
from __future__ import annotations

import base64
import inspect
import json
import mimetypes
import os
import urllib.error
import urllib.request

VFLAT_URL = os.environ.get("VFLAT_URL", "http://vflat-scan:8000")
LITELLM_BASE = os.environ.get("LITELLM_BASE", "http://litellm:4000/v1")
LITELLM_KEY = os.environ.get("LITELLM_KEY", "sk-local")
PRIMARY_VISION_MODELS = [
    m.strip()
    for m in os.environ.get("PRIMARY_VISION_MODELS", "orchestrator,cyber-model").split(",")
    if m.strip()
]
VISION_MODEL = os.environ.get("VISION_MODEL", "vision")
EVIDENCE_DIR = os.environ.get("EVIDENCE_DIR", "/evidence")


def _resolve_path(path: str, default_dir: str = EVIDENCE_DIR) -> str:
    if os.path.isabs(path) and os.path.exists(path):
        return path
    cand = os.path.join(default_dir, os.path.basename(path))
    if os.path.exists(cand):
        return cand
    local_ev = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence", os.path.basename(path))
    if os.path.exists(local_ev):
        return local_ev
    return path


def _find_vflat_base() -> str | None:
    for b in [VFLAT_URL, "http://vflat-scan:8000", "http://host.docker.internal:8006", "http://localhost:8006"]:
        if not b:
            continue
        b = b.rstrip("/")
        try:
            urllib.request.urlopen(b + "/healthz", timeout=3)
            return b
        except Exception:
            continue
    return None


def _find_litellm_base() -> str | None:
    for b in [LITELLM_BASE, "http://litellm:4000/v1", "http://host.docker.internal:4000/v1", "http://localhost:4000/v1"]:
        if not b:
            continue
        b = b.rstrip("/")
        try:
            urllib.request.urlopen(b + "/models", timeout=3)
            return b
        except urllib.error.HTTPError:
            return b
        except Exception:
            continue
    return None


def vflat_scan_document(
    image_path: str,
    out_filename: str = "",
    dewarp: bool = True,
    ocr_with_vision: bool = False,
    vision_prompt: str = "อ่านทุกข้อความที่เห็นในภาพให้ครบ แล้วสรุปสาระสำคัญเป็นภาษาไทย",
) -> str:
    """[EVIDENCE/OCR] Flatten, dewarp, remove shadows, and sharpen a document photo/PDF via vFlat, optionally running Vision OCR.

    Args:
      image_path: filename under /evidence or absolute path to a photo (.jpg/.png) or .pdf.
      out_filename: output filename under /evidence (default: <name>.scanned.jpg).
      dewarp: True for full 3D page dewarping + shadow removal; False for shadow/contrast enhance only.
      ocr_with_vision: if True, sends the cleaned image to the local Vision model (Qwen2.5-VL) to read text.
      vision_prompt: question/instruction for the Vision model when ocr_with_vision=True.
    """
    src = _resolve_path(image_path)
    if not os.path.exists(src):
        return f"ERROR: file not found: {image_path} (checked {src})"

    base = _find_vflat_base()
    if not base:
        return "ERROR: vflat-scan service is not reachable (:8000 / :8006). Enable/start the vflat node first."

    with open(src, "rb") as f:
        raw = f.read()

    q = "?dewarp=true" if dewarp else "?dewarp=false"
    boundary = "----vflatboundary7f3a"
    fname = os.path.basename(src)
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
        f"filename=\"{fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + raw + f"\r\n--{boundary}--\r\n".encode("utf-8")

    req = urllib.request.Request(
        f"{base}/scan{q}",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            cleaned = r.read()
    except Exception as e:
        return f"ERROR: vFlat scan failed ({type(e).__name__}: {e})"

    out_dir = EVIDENCE_DIR if os.path.isdir(EVIDENCE_DIR) else os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence")
    os.makedirs(out_dir, exist_ok=True)
    if not out_filename:
        stem, ext = os.path.splitext(fname)
        out_filename = f"{stem}.scanned.pdf" if ext.lower() == ".pdf" else f"{stem}.scanned.jpg"
    out_path = os.path.join(out_dir, os.path.basename(out_filename))
    with open(out_path, "wb") as f:
        f.write(cleaned)

    msg = f"saved scanned document to {out_path} ({len(cleaned)} bytes, dewarp={dewarp})"
    if ocr_with_vision and not out_path.lower().endswith(".pdf"):
        ocr_text = vision_read_image(image_path=out_path, prompt=vision_prompt)
        msg += f"\n--- vision OCR ---\n{ocr_text}"
    return msg


def preprocess_image_with_vflat(
    image_path: str,
    dewarp: bool = False,
    out_filename: str = "",
) -> tuple[str, bool, str]:
    """Always preprocess an image via vFlat before handing it to any model.
    Returns (path_to_use, vflat_applied, note). Gracefully falls back to original path if vFlat is offline.
    """
    src = _resolve_path(image_path)
    if not os.path.exists(src):
        return src, False, f"file not found: {image_path}"
    low = os.path.basename(src).lower()
    if ".scanned." in low or ".vflat." in low or low.endswith(".pdf"):
        return src, True, "already preprocessed"

    base = _find_vflat_base()
    if not base:
        return src, False, "vflat-scan unreachable; falling back to original image"

    with open(src, "rb") as f:
        raw = f.read()

    q = "?dewarp=true" if dewarp else "?dewarp=false"
    boundary = "----vflatboundary7f3a"
    fname = os.path.basename(src)
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
        f"filename=\"{fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + raw + f"\r\n--{boundary}--\r\n".encode("utf-8")

    req = urllib.request.Request(
        f"{base}/scan{q}",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            cleaned = r.read()
    except Exception as e:
        return src, False, f"vFlat preprocess skipped ({type(e).__name__}: {e})"

    if not cleaned:
        return src, False, "vFlat returned empty output"

    out_dir = EVIDENCE_DIR if os.path.isdir(EVIDENCE_DIR) else os.path.dirname(os.path.abspath(src))
    os.makedirs(out_dir, exist_ok=True)
    if not out_filename:
        stem, _ = os.path.splitext(fname)
        out_filename = f"{stem}.vflat.jpg"
    out_path = os.path.join(out_dir, os.path.basename(out_filename))
    with open(out_path, "wb") as f:
        f.write(cleaned)
    return out_path, True, f"vFlat enhanced -> {out_path} ({len(cleaned)} bytes, dewarp={dewarp})"


def vision_read_image(
    image_path: str,
    prompt: str = "อ่านทุกข้อความที่เห็นในภาพให้ครบ แล้วสรุปสาระสำคัญเป็นภาษาไทย",
    preprocess_vflat: bool = True,
    dewarp: bool = False,
    try_primary_first: bool = True,
) -> str:
    """[VISION/OCR] Always preprocess an image via vFlat first, then inspect it with the primary multimodal model (e.g. Inkling / Cyber-Tiel) FIRST and fall back to the dedicated Vision model (:8093) ONLY if the primary model cannot view it.

    Args:
      image_path: filename under /evidence or absolute path to an image (.png/.jpg).
      prompt: question or OCR instruction for the model.
      preprocess_vflat: always preprocess via vFlat before sending to any model (default True).
      dewarp: True for photographed/skewed paper documents; False for flat screenshots/contrast enhance.
      try_primary_first: try primary multimodal model (Inkling/Cyber-Tiel) first before falling back to vision (:8093).
    """
    src = _resolve_path(image_path)
    if not os.path.exists(src):
        return f"ERROR: image not found: {image_path} (checked {src})"

    vflat_note = ""
    if preprocess_vflat:
        cleaned_path, applied, note = preprocess_image_with_vflat(src, dewarp=dewarp)
        if applied and os.path.exists(cleaned_path):
            src = cleaned_path
        vflat_note = note

    gw = _find_litellm_base()
    if not gw:
        return "ERROR: LiteLLM gateway (:4000) not reachable."

    with open(src, "rb") as f:
        raw = f.read()
    mime = mimetypes.guess_type(src)[0] or "image/jpeg"
    durl = f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"

    candidate_models: list[str] = []
    if try_primary_first:
        for m in PRIMARY_VISION_MODELS:
            if m and m not in candidate_models:
                candidate_models.append(m)
    if VISION_MODEL and VISION_MODEL not in candidate_models:
        candidate_models.append(VISION_MODEL)

    last_err = ""
    for mdl in candidate_models:
        payload = {
            "model": mdl,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You read and understand images for an authorized security investigation. "
                        "Read ALL visible text verbatim (including Thai), describe layout/UI/evidence "
                        "faithfully, and do not invent anything not present in the image."
                    ),
                },
                {
                    "role": "user",
                    "content": [
                        {"type": "image_url", "image_url": {"url": durl}},
                        {"type": "text", "text": prompt},
                    ],
                },
            ],
            "temperature": 0.1,
            "max_tokens": 2048,
        }
        req = urllib.request.Request(
            f"{gw}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {LITELLM_KEY}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                res = json.loads(r.read())
            content = str(((res.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
            if content:
                prefix = f"[vFlat: {vflat_note} | model: {mdl}]\n" if vflat_note else f"[model: {mdl}]\n"
                return prefix + content
        except Exception as e:
            last_err = f"{mdl}: {type(e).__name__}: {e}"
            continue

    return f"ERROR: image inspection failed across {candidate_models} ({last_err}). Check mmproj on primary model or vision server (:8093)."


TOOLS = [vflat_scan_document, vision_read_image]
DISPATCH = {fn.__name__: fn for fn in TOOLS}

_PY_JSON_TYPE = {
    int: "integer", "int": "integer",
    bool: "boolean", "bool": "boolean",
    float: "number", "float": "number",
    str: "string", "str": "string",
}


def json_schema(fn) -> dict:
    props, required = {}, []
    for name, p in inspect.signature(fn).parameters.items():
        entry = {"type": _PY_JSON_TYPE.get(p.annotation, "string")}
        if p.default is inspect.Parameter.empty:
            required.append(name)
        else:
            entry["default"] = p.default
        props[name] = entry
    return {"type": "object", "properties": props, "required": required}


def catalog_entries() -> list[tuple[str, str, dict, callable]]:
    return [(fn.__name__, inspect.getdoc(fn) or "", json_schema(fn), fn) for fn in TOOLS]


def register(mcp) -> int:
    for fn in TOOLS:
        mcp.tool()(fn)
    return len(TOOLS)
