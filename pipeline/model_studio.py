#!/usr/bin/env python3
"""
Project-Malaria — Model Studio Backend (Unsloth-style GGUF & Cloud Manager)
===========================================================================
Pure stdlib module imported by control_plane.py (:8010) and exposed through
unified-gateway at /model-studio-api/*.
"""
from __future__ import annotations

from contextlib import contextmanager
import contextvars
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
MAC_DIR = HERE / "mac"
LOGS_DIR = MAC_DIR / "logs"
STUDIO_CONFIG_FILE = HERE / "model-studio.json"
STUDIO_ENV_FILE = MAC_DIR / "llama.studio.env"
SANDBOX_PROFILE = MAC_DIR / "specialist-sandbox.sb"

_STUDIO_LOCK = threading.RLock()
_GGUF_CACHE: dict[str, tuple[float, int, dict[str, Any]]] = {}
_LOG_TIMING_CACHE: dict[str, tuple[int, int, dict[str, Any]]] = {}
_GGUF_SCAN_CACHE: Optional[tuple[float, list[dict[str, Any]]]] = None
_STATE_SNAP_CACHE: Optional[tuple[float, dict[str, Any]]] = None


def invalidate_state_cache(clear_gguf_scan: bool = False) -> None:
    global _STATE_SNAP_CACHE, _GGUF_SCAN_CACHE
    _STATE_SNAP_CACHE = None
    if clear_gguf_scan:
        _GGUF_SCAN_CACHE = None

def _default_path_if_exists(p: Path) -> str:
    return str(p) if p.exists() else ""


ENGINE_CANDIDATES = [
    {
        "id": "unsloth",
        "label": "Unsloth llama.cpp (~/.unsloth · Graph Fold + DSpark)",
        "path": str(Path.home() / ".unsloth" / "llama.cpp" / "build" / "bin" / "llama-server"),
    },
    {
        "id": "prismml",
        "label": "PrismML llama.cpp (~/.prismml · Ternary PTQ1_0 / PQ2_0 + MTP)",
        "path": str(Path.home() / ".prismml" / "llama.cpp" / "llama-server"),
    },
    {
        "id": "local-master",
        "label": "Local Source Build (~/.local/src/llama.cpp)",
        "path": str(Path.home() / ".local" / "src" / "llama.cpp" / "build" / "bin" / "llama-server"),
    },
    {
        "id": "homebrew",
        "label": "Homebrew Apple Silicon (/opt/homebrew/bin/llama-server)",
        "path": "/opt/homebrew/bin/llama-server",
    },
    {
        "id": "usr-local",
        "label": "System Local (/usr/local/bin/llama-server)",
        "path": "/usr/local/bin/llama-server",
    },
    {
        "id": "usr-bin",
        "label": "System Package (/usr/bin/llama-server)",
        "path": "/usr/bin/llama-server",
    },
]
if os.name == "nt":
    ENGINE_CANDIDATES.insert(0, {
        "id": "windows-build",
        "label": "Windows llama.cpp Release build",
        "path": str(Path.home() / "llama.cpp" / "build" / "bin" / "Release" / "llama-server.exe"),
    })

SCAN_DIRS = [
    Path.home() / "Downloads",
    Path.home() / "Downloads" / "model",
    Path.home() / "Downloads" / "model" / "vision",
    Path.home() / "models",
    Path.home() / ".cache" / "huggingface" / "hub",
]


def _is_under_default_scan_dir(dir_path: Path) -> bool:
    try:
        resolved = dir_path.resolve()
    except OSError:
        resolved = dir_path
    for base in SCAN_DIRS:
        try:
            base_res = base.resolve()
        except OSError:
            base_res = base
        if resolved == base_res or base_res in resolved.parents:
            return True
    return False


def _remember_extra_scan_dir(data: dict[str, Any], path_str: str) -> bool:
    raw = (path_str or "").strip()
    if not raw:
        return False
    p = Path(raw).expanduser()
    parent = p if p.is_dir() else p.parent
    if not parent.is_dir():
        return False
    if _is_under_default_scan_dir(parent):
        return False
    norm = str(parent)
    extra = data.setdefault("extra_scan_dirs", [])
    if not isinstance(extra, list):
        extra = []
        data["extra_scan_dirs"] = extra
    if norm in extra:
        return False
    extra.append(norm)
    if len(extra) > 40:
        del extra[:-40]
    return True

FILE_TYPE_MAP = {
    0: "F32",
    1: "F16",
    2: "Q4_0",
    3: "Q4_1",
    7: "Q8_0",
    8: "Q5_0",
    9: "Q5_1",
    10: "Q2_K",
    11: "Q3_K_S",
    12: "Q3_K_M",
    13: "Q3_K_L",
    14: "Q4_K_S",
    15: "Q4_K_M",
    16: "Q5_K_S",
    17: "Q5_K_M",
    18: "Q6_K",
    19: "IQ2_XXS",
    20: "IQ2_XS",
    21: "IQ3_XXS",
    22: "IQ1_S",
    23: "IQ4_NL",
    24: "IQ3_S",
    25: "IQ3_M",
    26: "IQ2_S",
    27: "IQ2_M",
    28: "IQ4_XS",
    29: "IQ1_M",
    30: "BF16",
    36: "MXFP4",
}

_QUANT_NAME_RE = re.compile(
    r"(UD-?(?:I?Q\d+(?:_[A-Z0-9]+)*)|(?:I?Q\d+(?:_[A-Z0-9]+)*)|MXFP4|NVFP4|BF16|F16|F32)",
    re.IGNORECASE,
)


def _default_binary() -> str:
    for eng in ENGINE_CANDIDATES:
        p = Path(eng["path"])
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return shutil.which("llama-server") or "llama-server"


def _default_slots() -> list[dict[str, Any]]:
    default_bin = _default_binary()
    return [
        {
            "id": "orchestrator",
            "node_config_key": "gpt-oss-120b",
            "label": "Orchestrator (Coding & Agent)",
            "role": "orchestrator",
            "port": 8090,
            "alias": "orchestrator",
            "target_alias": "cybermodel",
            "aliases": [
                "orchestrator",
                "inkling",
                "inkling2",
                "inkling-2-mini",
                "Inkling-2-Mini",
                "cybermodel",
                "qwen2.5-coder-32b",
                "qwen2.5-coder-14b",
                "qwen2.5-coder",
                "gpt-oss-120b",
                "big-brain",
                "local-cybertiel",
                "flint",
            ],
            "log_file": "llama.log",
            "enabled": True,
            "binary": default_bin,
            "model_path": _default_path_if_exists(Path.home() / "Downloads" / "Inkling-2-Mini-Q4_K_M.gguf"),
            "mmproj_enabled": False,
            "mmproj_path": "",
            "ctx_size": 49152,
            "gpu_layers": 99,
            "kv_cache_type": "q8_0",
            "speculative_mode": "auto",
            "draft_model_path": _default_path_if_exists(Path.home() / "Downloads" / "dspark-Inkling-2-Mini-Q8_0.gguf"),
            "draft_n_max": 2,
            "parallel_slots": 1,
            "batch_size": 1024,
            "ubatch_size": 512,
            "threads": 6,
            "threads_batch": 8,
            "reasoning_effort": "medium",
            "reasoning_preserve": False,
            "reasoning_budget": -1,
            "ctx_checkpoints": 6,
            "cache_ram_mib": 16384,
            "context_shift": False,
            "flash_attn": True,
            "sandbox": False,
            "n_predict": -1,
            "extra_args": "",
            "presets": {},
        },
        {
            "id": "specialist",
            "node_config_key": "cyber-tiel",
            "label": "Cyber-Model (Security Specialist)",
            "role": "specialist",
            "port": 8091,
            "alias": "cyber-model",
            "target_alias": "exploit-specialist",
            "aliases": ["cyber-model", "cyber-tiel", "exploit-specialist"],
            "log_file": "llama-specialist.log",
            "enabled": True,
            "binary": default_bin,
            "model_path": _default_path_if_exists(Path.home() / "Downloads" / "model" / "Cyber-Tiel-Coder-35B-A3B-MTP-UD-Q8_K_XL.gguf"),
            "mmproj_enabled": True,
            "mmproj_path": _default_path_if_exists(Path.home() / "Downloads" / "model" / "mmproj-BF16.gguf"),
            "ctx_size": 65536,
            "gpu_layers": 99,
            "kv_cache_type": "q8_0",
            "speculative_mode": "auto",
            "draft_model_path": "",
            "draft_n_max": 2,
            "parallel_slots": 1,
            "batch_size": 512,
            "ubatch_size": 256,
            "threads": 6,
            "threads_batch": 8,
            "reasoning_effort": "",
            "reasoning_preserve": False,
            "reasoning_budget": -1,
            "ctx_checkpoints": 20,
            "cache_ram_mib": 24576,
            "context_shift": False,
            "flash_attn": True,
            "sandbox": True,
            "n_predict": -1,
            "extra_args": "",
            "presets": {},
        },
        {
            "id": "summarizer",
            "node_config_key": "summarizer",
            "label": "Summarizer (Intent & Observer)",
            "role": "summarizer",
            "port": 8092,
            "alias": "summarizer",
            "target_alias": "summarizer",
            "aliases": ["summarizer"],
            "log_file": "llama-summarizer.log",
            "enabled": True,
            "binary": default_bin,
            "model_path": _default_path_if_exists(Path.home() / "Downloads" / "model" / "qwen2.5-3b-instruct-q8_0.gguf"),
            "mmproj_enabled": False,
            "mmproj_path": "",
            "ctx_size": 8192,
            "gpu_layers": 99,
            "kv_cache_type": "q8_0",
            "speculative_mode": "auto",
            "draft_model_path": "",
            "draft_n_max": 2,
            "parallel_slots": 1,
            "batch_size": 512,
            "ubatch_size": 256,
            "threads": 4,
            "threads_batch": 4,
            "reasoning_effort": "",
            "reasoning_preserve": True,
            "reasoning_budget": -1,
            "ctx_checkpoints": 8,
            "cache_ram_mib": 2048,
            "context_shift": False,
            "flash_attn": True,
            "sandbox": False,
            "n_predict": 1024,
            "extra_args": "",
            "presets": {},
        },
        {
            "id": "vision",
            "node_config_key": "vision",
            "label": "Vision & OCR (Multimodal)",
            "role": "vision",
            "port": 8093,
            "alias": "vision",
            "target_alias": "vision",
            "aliases": ["vision"],
            "log_file": "llama-vision.log",
            "enabled": True,
            "binary": default_bin,
            "model_path": _default_path_if_exists(Path.home() / "Downloads" / "model" / "vision" / "Qwen2.5-VL-7B-Instruct-UD-Q5_K_XL.gguf"),
            "mmproj_enabled": True,
            "mmproj_path": _default_path_if_exists(Path.home() / "Downloads" / "model" / "vision" / "mmproj-F16.gguf"),
            "ctx_size": 8192,
            "gpu_layers": 99,
            "kv_cache_type": "q8_0",
            "speculative_mode": "auto",
            "draft_model_path": "",
            "draft_n_max": 2,
            "parallel_slots": 1,
            "batch_size": 512,
            "ubatch_size": 256,
            "threads": 4,
            "threads_batch": 4,
            "reasoning_effort": "",
            "reasoning_preserve": True,
            "reasoning_budget": -1,
            "ctx_checkpoints": 8,
            "cache_ram_mib": 4096,
            "context_shift": False,
            "flash_attn": True,
            "sandbox": False,
            "n_predict": 2048,
            "extra_args": "",
            "presets": {},
        },
        {
            "id": "embedding",
            "node_config_key": "embedding",
            "label": "Embedding (Qwen3-0.6B · RAG)",
            "role": "embedding",
            "port": 8095,
            "alias": "embedding",
            "target_alias": "embedding",
            "aliases": ["embedding", "qwen3-embedding", "qwen3-embedding-0.6b"],
            "log_file": "llama-embedding.log",
            "enabled": True,
            "binary": default_bin,
            "model_path": _default_path_if_exists(Path.home() / "Downloads" / "model" / "Qwen3-Embedding-0.6B-Q8_0.gguf"),
            "mmproj_enabled": False,
            "mmproj_path": "",
            "ctx_size": 8192,
            "gpu_layers": 99,
            "kv_cache_type": "f16",
            "speculative_mode": "off",
            "draft_model_path": "",
            "draft_n_max": 0,
            "parallel_slots": 2,
            "batch_size": 2048,
            "ubatch_size": 2048,
            "threads": 4,
            "threads_batch": 4,
            "reasoning_effort": "",
            "reasoning_preserve": False,
            "reasoning_budget": -1,
            "ctx_checkpoints": 0,
            "cache_ram_mib": 0,
            "context_shift": False,
            "flash_attn": True,
            "sandbox": False,
            "n_predict": -1,
            "extra_args": "--pooling last",
            "presets": {},
        },
    ]


_CORE_ROLES: list[tuple[str, str, int]] = [
    ("planner", "Planner / Orchestrator", 0),
    ("worker", "Worker / Executor", 1),
    ("mainagent", "Main Coordinator / Chat", 0),
    ("quickscan", "Quick Scan (Single Model)", 0),
]


def _default_role_routing() -> dict[str, dict[str, Any]]:
    return {
        "planner": {"mode": "auto", "slot_id": "", "profile_id": None, "pinned_slot": None},
        "worker": {"mode": "auto", "slot_id": "", "profile_id": None, "pinned_slot": None},
        "mainagent": {"mode": "auto", "slot_id": "", "profile_id": None, "pinned_slot": None},
        "quickscan": {"mode": "auto", "slot_id": "", "profile_id": None, "pinned_slot": None},
    }


def _normalize_role_routing(raw: Any) -> dict[str, dict[str, Any]]:
    base = _default_role_routing()
    if not isinstance(raw, dict):
        return base
    for role_key, _lbl, _def_slot in _CORE_ROLES:
        item = raw.get(role_key)
        if not isinstance(item, dict):
            continue
        mode = str(item.get("mode") or "auto").strip().lower()
        if mode not in ("auto", "local", "profile"):
            mode = "auto"
        pid = item.get("profile_id")
        try:
            pid_int = int(pid) if pid not in (None, "", 0, "0") else None
        except (TypeError, ValueError):
            pid_int = None
        base[role_key] = {
            "mode": mode,
            "slot_id": str(item.get("slot_id") or "").strip(),
            "profile_id": pid_int,
            # Slot ids are runtime assignments, never user-facing model choices.
            # Ignore legacy pins so stale values cannot collide after model changes.
            "pinned_slot": None,
        }
    return base


def load_studio_config() -> dict[str, Any]:
    with _STUDIO_LOCK:
        if STUDIO_CONFIG_FILE.is_file():
            try:
                data = json.loads(STUDIO_CONFIG_FILE.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("slots"), list):
                    defaults_by_id = {s["id"]: s for s in _default_slots()}
                    deleted_builtins = {
                        str(x).strip()
                        for x in (data.get("deleted_builtin_slots") or [])
                        if str(x).strip()
                    }
                    merged_slots = []
                    seen = set()
                    for s in data["slots"]:
                        sid = s.get("id")
                        if sid in deleted_builtins:
                            continue
                        if sid in defaults_by_id:
                            merged = {**defaults_by_id[sid], **s}
                            merged_slots.append(merged)
                            seen.add(sid)
                        else:
                            merged_slots.append(s)
                    for sid, ds in defaults_by_id.items():
                        if sid not in seen and sid not in deleted_builtins:
                            merged_slots.append(ds)
                    data["slots"] = merged_slots
                    data["deleted_builtin_slots"] = sorted(deleted_builtins)
                    data["role_routing"] = _normalize_role_routing(data.get("role_routing"))
                    return data
            except Exception:
                pass
        data = {"version": 1, "slots": _default_slots(), "role_routing": _default_role_routing()}
        _write_studio_config_unlocked(data)
        return data


def _write_studio_config_unlocked(data: dict[str, Any]) -> None:
    data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    tmp = STUDIO_CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, STUDIO_CONFIG_FILE)


def save_studio_config(data: dict[str, Any]) -> None:
    with _STUDIO_LOCK:
        _write_studio_config_unlocked(data)
    invalidate_state_cache(clear_gguf_scan=True)


# ── GGUF Binary Header Parser (stdlib struct only) ───────────────────────────

_GGUF_SCALAR_FMTS = {
    0: ("<B", 1),   # UINT8
    1: ("<b", 1),   # INT8
    2: ("<H", 2),   # UINT16
    3: ("<h", 2),   # INT16
    4: ("<I", 4),   # UINT32
    5: ("<i", 4),   # INT32
    6: ("<f", 4),   # FLOAT32
    7: ("<?", 1),   # BOOL
    10: ("<Q", 8),  # UINT64
    11: ("<q", 8),  # INT64
    12: ("<d", 8),  # FLOAT64
}


def _read_gguf_string(f) -> str:
    raw_len = f.read(8)
    if len(raw_len) < 8:
        raise EOFError("truncated string length")
    (length,) = struct.unpack("<Q", raw_len)
    if length > 4096:
        # Skip huge strings (e.g., chat_template) without keeping them
        f.seek(length, os.SEEK_CUR)
        return ""
    raw = f.read(length)
    if len(raw) < length:
        raise EOFError("truncated string")
    return raw.decode("utf-8", errors="replace")


def _skip_or_read_gguf_val(f, vtype: int) -> Any:
    if vtype == 8:  # STRING
        return _read_gguf_string(f)
    if vtype in _GGUF_SCALAR_FMTS:
        fmt, sz = _GGUF_SCALAR_FMTS[vtype]
        raw = f.read(sz)
        if len(raw) < sz:
            raise EOFError("truncated scalar")
        return struct.unpack(fmt, raw)[0]
    if vtype == 9:  # ARRAY
        hdr = f.read(12)
        if len(hdr) < 12:
            raise EOFError("truncated array header")
        elem_type, arr_len = struct.unpack("<IQ", hdr)
        if elem_type in _GGUF_SCALAR_FMTS:
            _, esz = _GGUF_SCALAR_FMTS[elem_type]
            f.seek(arr_len * esz, os.SEEK_CUR)
            return f"<array[{arr_len}]>"
        if elem_type == 8:
            # Tokenizer vocab arrays can have 200k strings; stop scanning KV beyond large string arrays
            if arr_len > 256:
                raise StopIteration("large_string_array")
            for _ in range(arr_len):
                _read_gguf_string(f)
            return f"<str_array[{arr_len}]>"
        raise StopIteration("nested_array")
    raise ValueError(f"unknown gguf type {vtype}")


def read_gguf_metadata(path_str: str) -> dict[str, Any]:
    path = Path(path_str)
    info: dict[str, Any] = {
        "path": str(path),
        "name": path.name,
        "exists": path.is_file(),
        "size_bytes": 0,
        "size_gib": 0.0,
        "kind": _classify_gguf_kind(path.name),
        "architecture": "",
        "model_name": "",
        "block_count": None,
        "context_length": None,
        "file_type": None,
        "quant_label": _guess_quant_from_name(path.name),
        "expert_count": None,
        "expert_used_count": None,
    }
    if not path.is_file():
        return info

    try:
        st = path.stat()
    except OSError:
        return info

    info["size_bytes"] = st.st_size
    info["size_gib"] = round(st.st_size / (1024 ** 3), 2)
    cached = _GGUF_CACHE.get(str(path))
    if cached and cached[0] == st.st_mtime and cached[1] == st.st_size:
        return dict(cached[2])

    kv: dict[str, Any] = {}
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
            if magic != b"GGUF":
                return info
            hdr = f.read(20)
            if len(hdr) < 20:
                return info
            version, _tensor_count, kv_count = struct.unpack("<IQQ", hdr)
            if version not in (2, 3):
                return info
            for _ in range(min(kv_count, 96)):
                key = _read_gguf_string(f)
                vtype_raw = f.read(4)
                if len(vtype_raw) < 4:
                    break
                (vtype,) = struct.unpack("<I", vtype_raw)
                val = _skip_or_read_gguf_val(f, vtype)
                if key:
                    kv[key] = val
    except (StopIteration, EOFError, OSError, ValueError):
        pass

    arch = str(kv.get("general.architecture") or "")
    info["architecture"] = arch
    info["model_name"] = str(kv.get("general.name") or "")
    ft = kv.get("general.file_type")
    if isinstance(ft, int):
        info["file_type"] = FILE_TYPE_MAP.get(ft, f"type_{ft}")
        if not info["quant_label"]:
            info["quant_label"] = info["file_type"]
    if arch:
        bc = kv.get(f"{arch}.block_count")
        cl = kv.get(f"{arch}.context_length")
        ec = kv.get(f"{arch}.expert_count")
        euc = kv.get(f"{arch}.expert_used_count")
        info["block_count"] = int(bc) if isinstance(bc, int) else None
        info["context_length"] = int(cl) if isinstance(cl, int) else None
        info["expert_count"] = int(ec) if isinstance(ec, int) else None
        info["expert_used_count"] = int(euc) if isinstance(euc, int) else None
        if kv.get("general.type") == "adapter" or kv.get("adapter.type") == "lora":
            info["kind"] = "lora"
        elif arch in ("clip", "projector"):
            info["kind"] = "mmproj"
        elif arch in ("dflash", "dflash2", "dspark"):
            info["kind"] = "drafter"

    _GGUF_CACHE[str(path)] = (st.st_mtime, st.st_size, dict(info))
    return info


def _classify_gguf_kind(filename: str) -> str:
    low = filename.lower()
    if "mmproj" in low:
        return "mmproj"
    if any(tok in low for tok in ("lora", "adapter")):
        return "lora"
    if any(tok in low for tok in ("dspark", "dflash", "eagle")) or low.startswith(("mtp-", "mtp_")):
        return "drafter"
    return "model"


def _guess_quant_from_name(filename: str) -> str:
    m = _QUANT_NAME_RE.search(filename)
    return m.group(1) if m else ""


def scan_gguf_files(refresh: bool = False) -> list[dict[str, Any]]:
    global _GGUF_SCAN_CACHE
    now_mono = time.monotonic()
    if not refresh and _GGUF_SCAN_CACHE is not None and (now_mono - _GGUF_SCAN_CACHE[0]) <= 30.0:
        return _GGUF_SCAN_CACHE[1]
    found: dict[str, dict[str, Any]] = {}
    studio = load_studio_config()

    def _add_gguf(fpath: Path) -> None:
        fname = fpath.name
        lower = fname.lower()
        if not lower.endswith(".gguf") or ".inprogress" in lower:
            return
        try:
            real = os.path.realpath(fpath)
        except OSError:
            return
        if real in found or not os.path.isfile(real):
            return
        meta = read_gguf_metadata(real)
        meta["display_path"] = str(fpath)
        try:
            meta["mtime"] = fpath.stat().st_mtime
        except OSError:
            meta["mtime"] = 0.0
        found[real] = meta

    for base in SCAN_DIRS:
        if not base.is_dir():
            continue
        base_depth = len(base.parts)
        for root, dirs, files in os.walk(base, followlinks=True):
            cur = Path(root)
            if len(cur.parts) - base_depth >= 5:
                dirs[:] = []
            for fname in files:
                _add_gguf(cur / fname)

    for raw_dir in (studio.get("extra_scan_dirs") or []):
        if not isinstance(raw_dir, str) or not raw_dir.strip():
            continue
        d = Path(raw_dir.strip()).expanduser()
        if not d.is_dir():
            continue
        try:
            with os.scandir(d) as it:
                for entry in it:
                    if entry.is_file(follow_symlinks=True):
                        _add_gguf(Path(entry.path))
        except OSError:
            continue

    for slot in (studio.get("slots") or []):
        for key in ("model_path", "mmproj_path", "draft_model_path"):
            val = str(slot.get(key) or "").strip()
            if val and val.lower().endswith(".gguf"):
                p = Path(val).expanduser()
                if p.is_file():
                    _add_gguf(p)

    items = list(found.values())
    kind_rank = {"model": 0, "mmproj": 1, "drafter": 2, "lora": 3}
    items.sort(key=lambda x: (kind_rank.get(x["kind"], 9), -float(x.get("mtime", 0))))
    _GGUF_SCAN_CACHE = (time.monotonic(), items)
    return items


def _filesystem_roots(studio: dict[str, Any]) -> list[dict[str, str]]:
    candidates = [
        ("Home", str(Path.home())),
        ("Downloads", str(Path.home() / "Downloads")),
        ("Desktop", str(Path.home() / "Desktop")),
        ("Documents", str(Path.home() / "Documents")),
        ("Models", str(Path.home() / "models")),
        ("HuggingFace", str(Path.home() / ".cache" / "huggingface" / "hub")),
        ("Unsloth", str(Path.home() / ".unsloth")),
        ("PrismML", str(Path.home() / ".prismml")),
        ("Volumes", "/Volumes"),
        ("Root /", "/"),
    ]
    seen: set[str] = set()
    roots: list[dict[str, str]] = []
    for label, pstr in candidates:
        p = Path(pstr)
        if p.is_dir() and pstr not in seen:
            seen.add(pstr)
            roots.append({"label": label, "path": pstr})
    for raw_dir in (studio.get("extra_scan_dirs") or []):
        if not isinstance(raw_dir, str) or not raw_dir.strip():
            continue
        p = Path(raw_dir.strip()).expanduser()
        pstr = str(p)
        if p.is_dir() and pstr not in seen:
            seen.add(pstr)
            roots.append({"label": p.name or pstr, "path": pstr})
    return roots


def list_directory(dir_path: str = "", filter_mode: str = ".gguf") -> dict[str, Any]:
    studio = load_studio_config()
    roots = _filesystem_roots(studio)
    raw = (dir_path or "").strip()
    target = Path(raw).expanduser() if raw else Path.home()
    if target.is_file():
        target = target.parent

    if not target.is_dir():
        parent_guess = str(target.parent) if target.parent != target else str(Path.home())
        return {
            "ok": False,
            "error": f"Directory not found: {target}",
            "path": str(target),
            "parent": parent_guess,
            "roots": roots,
            "entries": [],
        }

    try:
        resolved = target.resolve()
    except OSError:
        resolved = target

    parent = str(resolved.parent) if resolved.parent != resolved else ""
    mode = (filter_mode or ".gguf").strip().lower()
    dirs_list: list[dict[str, Any]] = []
    files_list: list[dict[str, Any]] = []

    try:
        with os.scandir(resolved) as it:
            for entry in it:
                name = entry.name
                if name == ".DS_Store":
                    continue
                try:
                    is_dir = entry.is_dir(follow_symlinks=True)
                    st = entry.stat(follow_symlinks=True)
                except OSError:
                    continue
                if is_dir:
                    dirs_list.append({
                        "name": name,
                        "path": str(resolved / name),
                        "is_dir": True,
                        "size_bytes": 0,
                        "mtime": st.st_mtime,
                    })
                else:
                    lower = name.lower()
                    is_exec = os.access(entry.path, os.X_OK)
                    if mode == ".gguf":
                        if not lower.endswith(".gguf") or ".inprogress" in lower:
                            continue
                    elif mode == "binary":
                        if not (is_exec or "llama-server" in lower):
                            continue
                        if lower.endswith((".dylib", ".so", ".a", ".o", ".txt", ".md", ".cmake")):
                            continue
                    files_list.append({
                        "name": name,
                        "path": str(resolved / name),
                        "is_dir": False,
                        "size_bytes": st.st_size,
                        "size_gib": round(st.st_size / (1024 ** 3), 2),
                        "mtime": st.st_mtime,
                        "is_gguf": lower.endswith(".gguf"),
                        "executable": is_exec,
                    })
    except PermissionError:
        return {
            "ok": False,
            "error": f"Permission denied: {resolved}",
            "path": str(resolved),
            "parent": parent,
            "roots": roots,
            "entries": [],
        }
    except OSError as exc:
        return {
            "ok": False,
            "error": str(exc),
            "path": str(resolved),
            "parent": parent,
            "roots": roots,
            "entries": [],
        }

    dirs_list.sort(key=lambda x: (x["name"].startswith("."), x["name"].lower()))
    files_list.sort(key=lambda x: (-float(x["mtime"]), x["name"].lower()))

    combined = dirs_list + files_list
    max_entries = 500
    truncated = len(combined) > max_entries
    return {
        "ok": True,
        "path": str(resolved),
        "parent": parent,
        "roots": roots,
        "entries": combined[:max_entries],
        "truncated": truncated,
    }


def inspect_gguf_path(path_str: str) -> dict[str, Any]:
    raw = (path_str or "").strip()
    if not raw:
        return {"ok": False, "error": "Missing path"}
    p = Path(raw).expanduser()
    if not p.is_file():
        return {"ok": False, "error": f"File not found: {p}"}
    meta = read_gguf_metadata(str(p))
    meta["display_path"] = str(p)
    if p.name.lower().endswith(".gguf"):
        with _STUDIO_LOCK:
            data = load_studio_config()
            if _remember_extra_scan_dir(data, str(p)):
                save_studio_config(data)
    return {"ok": True, "info": meta}


def pick_native_file(filter_mode: str = ".gguf") -> dict[str, Any]:
    mode = (filter_mode or ".gguf").strip().lower()
    prompt_text = "Select GGUF File (.gguf)" if mode == ".gguf" else "Select Inference Engine Binary"
    if sys.platform != "darwin":
        if shutil.which("zenity"):
            try:
                res = subprocess.run(
                    ["zenity", "--file-selection", f"--title={prompt_text}"],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if res.returncode != 0:
                    return {"ok": False, "canceled": True, "error": "Selection canceled"}
                picked = (res.stdout or "").strip()
                if not picked:
                    return {"ok": False, "canceled": True, "error": "No file selected"}
                out_z: dict[str, Any] = {"ok": True, "path": picked}
                if picked.lower().endswith(".gguf"):
                    inspected = inspect_gguf_path(picked)
                    if inspected.get("ok"):
                        out_z["info"] = inspected["info"]
                return out_z
            except Exception as exc:
                return {"ok": False, "error": str(exc)}
        return {"ok": False, "error": "Native OS file dialog requires macOS or zenity; please use the built-in Browse Files modal."}

    script = f'POSIX path of (choose file with prompt "{prompt_text}")'
    try:
        res = subprocess.run(
            ["osascript", "-e", script],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "Finder dialog timed out"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    if res.returncode != 0:
        err = (res.stderr or "").strip()
        if "User canceled" in err or "-128" in err:
            return {"ok": False, "canceled": True, "error": "Selection canceled"}
        return {"ok": False, "error": err or "Finder selection failed"}

    picked = (res.stdout or "").strip()
    if not picked:
        return {"ok": False, "canceled": True, "error": "No file selected"}

    out: dict[str, Any] = {"ok": True, "path": picked}
    if picked.lower().endswith(".gguf"):
        inspected = inspect_gguf_path(picked)
        if inspected.get("ok"):
            out["info"] = inspected["info"]
    return out


_ENGINE_CACHE: Optional[list[dict[str, Any]]] = None


def discover_engines(refresh: bool = False) -> list[dict[str, Any]]:
    global _ENGINE_CACHE
    if _ENGINE_CACHE is not None and not refresh:
        return _ENGINE_CACHE
    engines = []
    for cand in ENGINE_CANDIDATES:
        p = Path(cand["path"])
        available = p.is_file() and os.access(p, os.X_OK)
        version = ""
        if available:
            try:
                res = subprocess.run([str(p), "--version"], capture_output=True, text=True, timeout=3)
                out = (res.stdout or res.stderr or "").strip().splitlines()
                version = out[0] if out else "available"
            except Exception:
                version = "available"
        engines.append({
            "id": cand["id"],
            "label": cand["label"],
            "path": cand["path"],
            "available": available,
            "version": version,
        })
    _ENGINE_CACHE = engines
    return engines


# ── Memory Estimation & Command Builder ──────────────────────────────────────

def get_total_ram_gib() -> float:
    if os.name == "nt":
        try:
            import ctypes

            class _MemoryStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return round(status.ullTotalPhys / (1024 ** 3), 1)
        except Exception:
            pass
    if sys.platform == "darwin":
        try:
            res = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=2)
            if res.returncode == 0 and res.stdout.strip().isdigit():
                return round(int(res.stdout.strip()) / (1024 ** 3), 1)
        except Exception:
            pass
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemTotal:"):
                    kb = int(re.findall(r"\d+", line)[0])
                    return round((kb * 1024) / (1024 ** 3), 1)
        except Exception:
            pass
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        if isinstance(pages, int) and isinstance(page_size, int) and pages > 0 and page_size > 0:
            return round((pages * page_size) / (1024 ** 3), 1)
    except Exception:
        pass
    return 64.0


def estimate_slot_memory(slot: dict[str, Any], meta: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    if meta is None:
        meta = read_gguf_metadata(slot.get("model_path", ""))
    weights_gib = float(meta.get("size_gib") or 0.0)
    if weights_gib == 0.0:
        weights_gib = 16.0

    mmproj_gib = 0.0
    if slot.get("mmproj_enabled") and slot.get("mmproj_path"):
        mp = Path(slot["mmproj_path"])
        if mp.is_file():
            mmproj_gib = round(mp.stat().st_size / (1024 ** 3), 2)

    draft_gib = 0.0
    if slot.get("speculative_mode") in ("dspark", "dflash2", "dflash", "mtp") and slot.get("draft_model_path"):
        dp = Path(slot["draft_model_path"])
        if dp.is_file():
            draft_gib = round(dp.stat().st_size / (1024 ** 3), 2)

    ctx = int(slot.get("ctx_size") or 32768)
    slots_n = max(1, int(slot.get("parallel_slots") or 1))
    kv_dtype = str(slot.get("kv_cache_type") or "f16").lower()
    dtype_mult = 1.0 if kv_dtype == "f16" else (0.55 if kv_dtype == "q8_0" else 0.30)

    arch = str(meta.get("architecture") or "").lower()
    if "inkling2" in arch:
        # 8 global full-attn layers (GQA-8, head_dim 128) + 40 SWA-1024 layers (~0.24 GiB)
        kv_base_64k = 2.24
    else:
        blocks = int(meta.get("block_count") or 32)
        # Typical GQA-8/head_dim=128 F16 KV ~ 0.125 MiB per token per 32 layers -> ~8 GiB @ 64k
        kv_base_64k = max(1.0, (blocks / 32.0) * 6.0)

    kv_cache_gib = round(kv_base_64k * (ctx / 65536.0) * slots_n * dtype_mult, 2)
    compute_gib = round(1.5 + (2.5 if "inkling2" in arch else 0.8) * min(2.0, ctx / 65536.0), 2)
    total_gib = round(weights_gib + mmproj_gib + draft_gib + kv_cache_gib + compute_gib, 2)

    return {
        "weights_gib": round(weights_gib, 2),
        "mmproj_gib": mmproj_gib,
        "draft_gib": draft_gib,
        "kv_cache_gib": kv_cache_gib,
        "compute_gib": compute_gib,
        "total_gib": total_gib,
    }


def build_slot_argv(slot: dict[str, Any], include_sandbox: bool = True) -> list[str]:
    binary = str(slot.get("binary") or _default_binary()).strip()
    if not (Path(binary).is_file() and os.access(binary, os.X_OK)):
        binary = _default_binary()

    argv: list[str] = [
        binary,
        "-m", str(slot.get("model_path") or ""),
    ]

    model_low = str(slot.get("model_path") or "").lower()
    alias_low = str(slot.get("target_alias") or slot.get("alias") or slot.get("id") or "").lower()
    role_low = str(slot.get("role") or "").lower()
    is_embedding = (
        role_low == "embedding"
        or "embedding" in model_low
        or "bge-" in model_low
        or "nomic-embed" in model_low
        or alias_low == "embedding"
    )
    if is_embedding:
        extra = str(slot.get("extra_args") or "").strip()
        extra_tokens: list[str] = []
        if extra:
            try:
                extra_tokens = shlex.split(extra)
            except ValueError:
                extra_tokens = []
        existing_flags = {tok.split("=", 1)[0] for tok in extra_tokens}
        bs = max(512, int(slot.get("batch_size") or 2048))
        ubs = max(512, int(slot.get("ubatch_size") or bs))
        argv.extend([
            "--host", "0.0.0.0",
            "--port", str(int(slot.get("port") or 8095)),
            "--alias", str(slot.get("target_alias") or slot.get("alias") or slot.get("id") or "embedding"),
            "-ngl", str(int(slot.get("gpu_layers") if slot.get("gpu_layers") is not None else 99)),
            "-fa", "on" if slot.get("flash_attn", True) else "off",
            "-c", str(max(2048, int(slot.get("ctx_size") or 8192))),
            "-np", str(max(1, int(slot.get("parallel_slots") or 2))),
            "-b", str(bs),
            "-ub", str(ubs),
            "-t", str(max(1, int(slot.get("threads") or 4))),
            "-tb", str(max(1, int(slot.get("threads_batch") or 4))),
            "--embedding",
        ])
        if "--embd-normalize" not in existing_flags:
            argv.extend(["--embd-normalize", "2"])
        if "--pooling" not in existing_flags:
            if "qwen3-embedding" in model_low or "qwen" in model_low:
                argv.extend(["--pooling", "last"])
            elif "bge-" in model_low:
                argv.extend(["--pooling", "cls"])
        if extra_tokens:
            argv.extend(extra_tokens)
        if include_sandbox and slot.get("sandbox") and SANDBOX_PROFILE.is_file() and shutil.which("sandbox-exec"):
            argv = ["sandbox-exec", "-f", str(SANDBOX_PROFILE)] + argv
        return argv

    if slot.get("mmproj_enabled") and slot.get("mmproj_path"):
        argv.extend(["--mmproj", str(slot["mmproj_path"])])

    spec_mode = str(slot.get("speculative_mode") or "auto")
    is_inkling = "inkling" in model_low or "inkling" in alias_low

    if spec_mode in ("dspark", "dflash2", "dflash", "mtp") and slot.get("draft_model_path"):
        spec_type = (
            "draft-mtp" if spec_mode == "mtp"
            else ("draft-dflash2" if spec_mode == "dflash2"
                  else ("draft-dflash" if spec_mode == "dflash" else "draft-dspark"))
        )
        default_n_max = 3 if spec_mode == "mtp" else (8 if spec_mode == "dflash2" else 2)
        argv.extend([
            "--model-draft", str(slot["draft_model_path"]),
            "--spec-type", spec_type,
            "--spec-draft-n-max", str(int(slot.get("draft_n_max") or default_n_max)),
            "--spec-draft-p-min", "0",
            "-ngld", str(int(slot.get("gpu_layers") or 99)),
        ])
    elif spec_mode == "mtp" and not slot.get("draft_model_path"):
        # Integrated MTP head inside the GGUF (e.g. Ternary-Bonsai-2.5-27B-PQ2_0-mtp.gguf):
        # Apple Silicon Metal preset uses n_min=0, n_max=1 (or configured draft_n_max), p_min=0.6.
        n_max = max(1, int(slot.get("draft_n_max") or 1))
        argv.extend([
            "--spec-type", "draft-mtp",
            "--spec-draft-n-min", "0",
            "--spec-draft-n-max", str(n_max),
            "--spec-draft-p-min", "0.6",
        ])
    elif spec_mode == "auto" and not is_inkling:
        # Avoid --spec-default (n-gram self-speculative copy) on Inkling-2-Mini models,
        # which can amplify verbatim repetition loops on long contexts.
        argv.append("--spec-default")

    argv.extend([
        "--host", "0.0.0.0",
        "--port", str(int(slot.get("port") or 8090)),
        "--alias", str(slot.get("target_alias") or slot.get("alias") or slot.get("id") or "model"),
        "-ngl", str(int(slot.get("gpu_layers") if slot.get("gpu_layers") is not None else 99)),
        "-fa", "on" if slot.get("flash_attn", True) else "off",
    ])

    kv_type = str(slot.get("kv_cache_type") or "f16").lower()
    if kv_type in ("q8_0", "q4_0"):
        argv.extend(["-ctk", kv_type, "-ctv", kv_type])

    argv.append("--context-shift" if slot.get("context_shift") else "--no-context-shift")

    ckpt = int(slot.get("ctx_checkpoints") if slot.get("ctx_checkpoints") is not None else 20)
    if ckpt >= 0:
        argv.extend(["--ctx-checkpoints", str(ckpt)])

    argv.append("--reasoning-preserve" if slot.get("reasoning_preserve") else "--no-reasoning-preserve")

    rb = int(slot.get("reasoning_budget") if slot.get("reasoning_budget") is not None else -1)
    if rb >= 0:
        argv.extend(["--reasoning-budget", str(rb)])

    argv.extend([
        "-c", str(int(slot.get("ctx_size") or 65536)),
        "-np", str(max(1, int(slot.get("parallel_slots") or 1))),
        "-t", str(max(1, int(slot.get("threads") or 8))),
        "-tb", str(max(1, int(slot.get("threads_batch") or 10))),
    ])

    bs = int(slot.get("batch_size") or 0)
    ubs = int(slot.get("ubatch_size") or 0)
    if bs > 0:
        argv.extend(["-b", str(bs)])
    if ubs > 0:
        argv.extend(["-ub", str(ubs)])

    n_pred = int(slot.get("n_predict") if slot.get("n_predict") is not None else -1)
    if n_pred > 0:
        argv.extend(["--n-predict", str(n_pred)])

    argv.append("--jinja")

    effort = str(slot.get("reasoning_effort") or "").strip().lower()
    is_bonsai_qwen38 = any(k in model_low for k in ("bonsai", "qwen3.8", "qwen38"))
    is_qwen4_family = (not is_bonsai_qwen38) and any(k in model_low for k in ("qwen4", "dark-frost", "cyber-frost"))
    is_qwen3_family = (not is_bonsai_qwen38) and (not is_qwen4_family) and any(k in model_low for k in ("qwen3", "qwen3.5", "qwen35"))
    if is_bonsai_qwen38:
        # Qwen3.8 / Ternary-Bonsai-2.5 Jinja template supports:
        #   - enable_thinking: false (non-thinking / fast JSON)
        #   - enable_thinking: true + reasoning_effort in ('xhigh', 'medium', 'low')
        # Passing 'none', 'off', or 'high' into reasoning_effort raises a Jinja exception (HTTP 500)!
        if effort in ("none", "off"):
            argv.extend(["--chat-template-kwargs", json.dumps({"enable_thinking": False})])
        elif effort == "high":
            argv.extend(["--chat-template-kwargs", json.dumps({"enable_thinking": True, "reasoning_effort": "xhigh"})])
        elif effort in ("low", "medium", "xhigh"):
            argv.extend(["--chat-template-kwargs", json.dumps({"enable_thinking": True, "reasoning_effort": effort})])
    elif is_qwen4_family:
        if effort == "medium":
            # Qwen4 / Frost Jinja templates only accept: xhigh, high, low, off (medium raises HTTP 500!).
            # Map medium -> low so multi-slot parallel runs stay fast and stay within worker turn budgets.
            effort = "low"
        elif effort == "none":
            effort = "off"
        if effort:
            argv.extend(["--chat-template-kwargs", json.dumps({"reasoning_effort": effort})])
    elif is_qwen3_family:
        # Qwen3 / Qwen3.5 Jinja templates ignore `reasoning_effort` and use `enable_thinking` (boolean).
        # Passing `{"reasoning_effort": "none"}` leaves thinking enabled, causing short JSON calls to
        # spend all tokens inside reasoning_content and return empty content.
        if effort in ("none", "off"):
            argv.extend(["--chat-template-kwargs", json.dumps({"enable_thinking": False})])
        elif effort in ("low", "medium", "high", "xhigh"):
            argv.extend(["--chat-template-kwargs", json.dumps({"enable_thinking": True})])
    elif effort:
        argv.extend(["--chat-template-kwargs", json.dumps({"reasoning_effort": effort})])

    extra = str(slot.get("extra_args") or "").strip()
    extra_tokens: list[str] = []
    if extra:
        try:
            extra_tokens = shlex.split(extra)
        except ValueError:
            extra_tokens = []

    existing_flags = {tok.split("=", 1)[0] for tok in extra_tokens}

    if "--cache-ram" not in existing_flags and "-cram" not in existing_flags:
        raw_cram = slot.get("cache_ram_mib")
        try:
            cram_val = int(raw_cram) if raw_cram not in (None, "") else 16384
        except (TypeError, ValueError):
            cram_val = 16384
        if cram_val >= -1:
            argv.extend(["--cache-ram", str(cram_val)])
            existing_flags.add("--cache-ram")

    lora_path = str(slot.get("lora_path") or "").strip()
    if lora_path and Path(lora_path).is_file() and "--lora" not in existing_flags and "--lora-scaled" not in existing_flags:
        raw_scale = slot.get("lora_scale")
        try:
            scale_val = float(raw_scale) if raw_scale not in (None, "") else 1.0
        except (TypeError, ValueError):
            scale_val = 1.0
        if abs(scale_val - 1.0) > 1e-6:
            argv.extend(["--lora-scaled", f"{lora_path}:{scale_val:g}"])
            existing_flags.add("--lora-scaled")
        else:
            argv.extend(["--lora", lora_path])
            existing_flags.add("--lora")

    # Explicit structured Sampling & Anti-Loop fields configured from AI Models & Routing UI
    structured_sampling = [
        ("temperature", "--temp", float),
        ("top_k", "--top-k", int),
        ("top_p", "--top-p", float),
        ("min_p", "--min-p", float),
        ("presence_penalty", "--presence-penalty", float),
        ("repeat_penalty", "--repeat-penalty", float),
    ]
    for field_key, flag, caster in structured_sampling:
        raw_val = slot.get(field_key)
        if raw_val is None or raw_val == "":
            continue
        if flag in existing_flags:
            continue
        try:
            num_val = caster(raw_val)
        except (TypeError, ValueError):
            continue
        argv.extend([flag, str(num_val)])
        existing_flags.add(flag)

    if is_inkling:
        # Official Inkling-2-Mini / Inkling-2-Mini-Cyber sampling defaults when not overridden
        # by structured sampling fields or extra_args.
        # Include DRY sampling (allowed-length=3, window=2048) to break Inkling-2-Mini's
        # known >70k-context looped-transformer repetition without harming normal code/JSON.
        inkling_defaults = [
            ("--temp", "1.0"),
            ("--top-k", "0"),
            ("--top-p", "1.0"),
            ("--min-p", "0"),
            ("--presence-penalty", "0.25"),
            ("--dry-multiplier", "0.8"),
            ("--dry-base", "1.75"),
            ("--dry-allowed-length", "3"),
            ("--dry-penalty-last-n", "2048"),
        ]
        for flag, val in inkling_defaults:
            if flag not in existing_flags:
                argv.extend([flag, val])
                existing_flags.add(flag)

    # llama-server defaults --repeat-last-n to 64 tokens, which is too short to catch
    # multi-hundred-token reasoning + tool-call loops (~300-600 tokens per turn).
    # Expand the penalty window to 2048 tokens whenever presence/repeat penalty is active
    # (unless the operator explicitly set --repeat-last-n in extra_args).
    penalty_active = False
    for idx_arg in range(len(argv) - 1):
        if argv[idx_arg] == "--presence-penalty":
            try:
                if float(argv[idx_arg + 1]) > 0.0:
                    penalty_active = True
            except ValueError:
                pass
        elif argv[idx_arg] == "--repeat-penalty":
            try:
                if float(argv[idx_arg + 1]) > 1.0:
                    penalty_active = True
            except ValueError:
                pass
    if penalty_active and "--repeat-last-n" not in existing_flags:
        argv.extend(["--repeat-last-n", "2048"])
        existing_flags.add("--repeat-last-n")

    if extra_tokens:
        argv.extend(extra_tokens)

    if include_sandbox and slot.get("sandbox") and SANDBOX_PROFILE.is_file() and shutil.which("sandbox-exec"):
        argv = ["sandbox-exec", "-f", str(SANDBOX_PROFILE)] + argv

    return argv


def build_shell_command(slot: dict[str, Any], include_sandbox: bool = False) -> str:
    return " ".join(shlex.quote(arg) for arg in build_slot_argv(slot, include_sandbox=include_sandbox))


# ── Telemetry & Log Parsing ──────────────────────────────────────────────────

def _parse_windows_netstat_listeners(output: str, port: int) -> list[int]:
    found: set[int] = set()
    wanted_port = str(int(port))
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[3].upper() != "LISTENING":
            continue
        local_port = parts[1].rsplit(":", 1)[-1]
        if local_port == wanted_port and parts[4].isdigit():
            found.add(int(parts[4]))
    return sorted(found)


def _listening_pids(port: int) -> list[int]:
    if os.name == "nt":
        try:
            res = subprocess.run(
                ["netstat", "-ano", "-p", "tcp"],
                capture_output=True, text=True, timeout=4,
            )
            return _parse_windows_netstat_listeners(res.stdout or "", port)
        except Exception:
            return []
    if shutil.which("lsof"):
        try:
            res = subprocess.run(
                ["lsof", "-sTCP:LISTEN", "-ti", f":{int(port)}"],
                capture_output=True, text=True, timeout=2,
            )
            pids = [int(ln.strip()) for ln in (res.stdout or "").splitlines() if ln.strip().isdigit()]
            if pids:
                return pids
        except Exception:
            pass
    if shutil.which("ss"):
        try:
            res = subprocess.run(
                ["ss", "-ltnp", f"sport = :{int(port)}"],
                capture_output=True, text=True, timeout=2,
            )
            return sorted({int(m) for m in re.findall(r"pid=(\d+)", res.stdout or "")})
        except Exception:
            pass
    return []


def _probe_health(port: int) -> str:
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{int(port)}/health", method="GET")
        with urllib.request.urlopen(req, timeout=0.5) as resp:
            if resp.status == 200:
                return "running"
            return "loading"
    except urllib.error.HTTPError as e:
        if e.code == 503:
            return "loading"
        return "running"
    except Exception:
        return "stopped"


def _batch_listening_pids(ports: list[int]) -> dict[int, list[int]]:
    clean_ports = sorted({int(p) for p in ports if int(p) > 0})
    out: dict[int, list[int]] = {p: [] for p in clean_ports}
    if not clean_ports:
        return out
    if shutil.which("lsof"):
        try:
            cmd = ["lsof", "-nP", "-sTCP:LISTEN", "-F", "pn"] + [f"-iTCP:{p}" for p in clean_ports]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
            cur_pid: Optional[int] = None
            for ln in (res.stdout or "").splitlines():
                if ln.startswith("p") and ln[1:].isdigit():
                    cur_pid = int(ln[1:])
                elif ln.startswith("n") and cur_pid is not None:
                    m = re.search(r":(\d+)$", ln)
                    if m:
                        prt = int(m.group(1))
                        if prt in out and cur_pid not in out[prt]:
                            out[prt].append(cur_pid)
            return out
        except Exception:
            pass
    for p in clean_ports:
        out[p] = _listening_pids(p)
    return out


def _batch_ps_metrics(pids: list[int]) -> dict[int, tuple[float, float, str, str]]:
    clean_pids = sorted({int(p) for p in pids if int(p) > 0})
    out: dict[int, tuple[float, float, str, str]] = {}
    if not clean_pids:
        return out
    if os.name == "nt":
        powershell = shutil.which("powershell.exe") or shutil.which("powershell")
        if not powershell:
            return out
        id_list = ",".join(str(pid) for pid in clean_pids)
        script = (
            f"$ids=@({id_list}); Get-Process -Id $ids -ErrorAction SilentlyContinue | "
            "ForEach-Object { [PSCustomObject]@{ pid=$_.Id; rss=$_.WorkingSet64; "
            "uptime=([DateTime]::Now-$_.StartTime).ToString(); name=$_.ProcessName } } | "
            "ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                [powershell, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True, text=True, timeout=4,
            )
            parsed = json.loads(res.stdout or "[]")
            items = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
            for item in items:
                pid = int(item.get("pid") or 0)
                if pid:
                    rss_gib = round(int(item.get("rss") or 0) / (1024 ** 3), 2)
                    out[pid] = (rss_gib, 0.0, str(item.get("uptime") or ""), str(item.get("name") or ""))
        except Exception:
            pass
        return out
    try:
        res = subprocess.run(
            ["ps", "-o", "pid=,rss=,pcpu=,etime=,command=", "-p", ",".join(str(p) for p in clean_pids)],
            capture_output=True,
            text=True,
            timeout=2,
        )
        for raw_ln in (res.stdout or "").splitlines():
            parts = raw_ln.strip().split(None, 4)
            if len(parts) >= 4 and parts[0].isdigit():
                pid = int(parts[0])
                rss_gib = round(int(parts[1]) / (1024 * 1024), 2)
                cpu_pct = float(parts[2])
                uptime = parts[3]
                cmd_line = parts[4] if len(parts) > 4 else ""
                out[pid] = (rss_gib, cpu_pct, uptime, cmd_line)
    except Exception:
        pass
    return out


def _parse_log_timings(log_path: Path, max_entries: int = 8) -> dict[str, Any]:
    out: dict[str, Any] = {
        "last_tg_tok_s": None,
        "last_pp_tok_s": None,
        "last_e2e_tok_s": None,
        "last_draft_acc": None,
        "history": [],
    }
    if not log_path.is_file():
        return out
    try:
        st = log_path.stat()
        size = st.st_size
        mtime_ns = st.st_mtime_ns
        cached = _LOG_TIMING_CACHE.get(str(log_path))
        if cached and cached[0] == mtime_ns and cached[1] == size:
            return cached[2]
        with open(log_path, "rb") as f:
            if size > 131072:
                f.seek(size - 131072)
            text = f.read().decode("utf-8", errors="replace")
    except OSError:
        return out

    pp_re = re.compile(r"prompt eval time\s*=\s*([\d.]+)\s*ms\s*/\s*(\d+)\s*tokens\s*\([^,]+,\s*([\d.]+)\s*tokens per second")
    tg_re = re.compile(r"\beval time\s*=\s*([\d.]+)\s*ms\s*/\s*(\d+)\s*tokens\s*\([^,]+,\s*([\d.]+)\s*tokens per second")
    live_tg_re = re.compile(r"n_gen\s*=\s*\d+,\s*tg\s*=\s*([\d.]+)\s*t/s")
    draft_re = re.compile(r"draft acceptance\s*=\s*([\d.]+)\s*\(([^)]+)\)")

    history = []
    last_pp = None
    last_pp_ms = 0.0
    for line in text.splitlines():
        mp = pp_re.search(line)
        if mp:
            last_pp_ms = float(mp.group(1))
            last_pp = round(float(mp.group(3)), 1)
            out["last_pp_tok_s"] = last_pp
            continue
        mt = tg_re.search(line)
        if mt:
            tg_ms = float(mt.group(1))
            toks = int(mt.group(2))
            tg = round(float(mt.group(3)), 1)
            total_s = max(0.001, (last_pp_ms + tg_ms) / 1000.0)
            e2e = round(toks / total_s, 1)
            out["last_tg_tok_s"] = tg
            out["last_e2e_tok_s"] = e2e
            history.append({"tokens": toks, "tg_tok_s": tg, "pp_tok_s": last_pp, "e2e_tok_s": e2e})
            last_pp_ms = 0.0
        else:
            ml = live_tg_re.search(line)
            if ml:
                out["last_tg_tok_s"] = round(float(ml.group(1)), 1)
        md = draft_re.search(line)
        if md:
            out["last_draft_acc"] = round(float(md.group(1)) * 100, 1)

    out["history"] = history[-max_entries:]
    _LOG_TIMING_CACHE[str(log_path)] = (mtime_ns, size, out)
    return out


def get_slot_live_info(
    slot: dict[str, Any],
    prefetched_pids: Optional[list[int]] = None,
    prefetched_ps: Optional[dict[int, tuple[float, float, str, str]]] = None,
    prefetched_health: Optional[str] = None,
) -> dict[str, Any]:
    port = int(slot.get("port") or 8090)
    pids = prefetched_pids if prefetched_pids is not None else _listening_pids(port)
    rss_gib = 0.0
    cpu_pct = 0.0
    uptime = ""
    cmd_line = ""
    if pids:
        if prefetched_ps is not None and pids[0] in prefetched_ps:
            rss_gib, cpu_pct, uptime, cmd_line = prefetched_ps[pids[0]]
        else:
            ps_map = _batch_ps_metrics([pids[0]])
            if pids[0] in ps_map:
                rss_gib, cpu_pct, uptime, cmd_line = ps_map[pids[0]]
    health = prefetched_health if prefetched_health is not None else (_probe_health(port) if pids else "stopped")
    if pids and health == "stopped":
        health = "loading"
    log_path = LOGS_DIR / str(slot.get("log_file") or f"llama-{slot['id']}.log")
    timings = _parse_log_timings(log_path)
    meta = read_gguf_metadata(slot.get("model_path", ""))
    mem_est = estimate_slot_memory(slot, meta)
    return {
        "status": health,
        "pid": pids[0] if pids else None,
        "rss_gib": rss_gib,
        "cpu_pct": cpu_pct,
        "uptime": uptime,
        "running_cmd": cmd_line,
        "timings": timings,
        "model_meta": meta,
        "memory_estimate": mem_est,
        "command_preview": build_shell_command(slot, include_sandbox=True),
    }


def _sync_studio_env(slots: list[dict[str, Any]]) -> None:
    lines = [
        "# AUTO-GENERATED BY PROJECT-MALARIA MODEL STUDIO (pipeline/model_studio.py)",
        "# Sourced at the end of pipeline/mac/llama.env so start.command / run-models.command",
        "# always use the exact settings saved in http://localhost:3000/models.",
        "",
    ]
    by_id = {s["id"]: s for s in slots}
    if "orchestrator" in by_id:
        s = by_id["orchestrator"]
        lines.append(f"export ORCHESTRATOR_MODEL_FILE={shlex.quote(str(s.get('model_path') or ''))}")
        lines.append(f"export LLAMA_PORT={int(s.get('port') or 8090)}")
        lines.append(f"export LLAMA_CMD={shlex.quote(build_shell_command(s, include_sandbox=False))}")
    if "specialist" in by_id:
        s = by_id["specialist"]
        lines.append(f"export SPECIALIST_MODEL_FILE={shlex.quote(str(s.get('model_path') or ''))}")
        lines.append(f"export LLAMA_PORT_SPECIALIST={int(s.get('port') or 8091)}")
        lines.append(f"export SPECIALIST_SANDBOX={'1' if s.get('sandbox') else '0'}")
        lines.append(f"export LLAMA_CMD_SPECIALIST={shlex.quote(build_shell_command(s, include_sandbox=False))}")
    if "summarizer" in by_id:
        s = by_id["summarizer"]
        lines.append(f"export SUMMARIZER_MODEL_FILE={shlex.quote(str(s.get('model_path') or ''))}")
        lines.append(f"export LLAMA_PORT_SUMMARIZER={int(s.get('port') or 8092)}")
        lines.append(f"export LLAMA_CMD_SUMMARIZER={shlex.quote(build_shell_command(s, include_sandbox=False))}")
    if "vision" in by_id:
        s = by_id["vision"]
        lines.append(f"export VISION_MODEL_FILE={shlex.quote(str(s.get('model_path') or ''))}")
        lines.append(f"export VISION_MMPROJ_FILE={shlex.quote(str(s.get('mmproj_path') or ''))}")
        lines.append(f"export LLAMA_PORT_VISION={int(s.get('port') or 8093)}")
        lines.append(f"export LLAMA_CMD_VISION={shlex.quote(build_shell_command(s, include_sandbox=False))}")

    STUDIO_ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _sync_downstream(slots: list[dict[str, Any]]) -> dict[str, Any]:
    import control_plane

    cfg = control_plane.load_node_config()
    models = cfg.setdefault("models", {})
    for s in slots:
        nkey = s.get("node_config_key") or s["id"]
        entry = models.get(nkey) or {}
        entry["enabled"] = bool(s.get("enabled", True))
        entry["label"] = s.get("label") or entry.get("label") or nkey
        entry["type"] = "local_llama"
        entry["alias"] = s.get("alias") or entry.get("alias") or nkey
        if s.get("aliases"):
            entry["aliases"] = list(s["aliases"])
        entry["port"] = int(s.get("port") or 8090)
        entry["api_base"] = f"http://host.docker.internal:{entry['port']}/v1"
        entry["api_key"] = entry.get("api_key") or "sk-local"
        talias = s.get("target_alias") or entry["alias"]
        entry["target_model"] = f"openai/{talias}"
        if s.get("mmproj_enabled"):
            entry["supports_vision"] = True
        elif s["id"] != "vision":
            entry["supports_vision"] = False
        if s["id"] == "orchestrator":
            mname = Path(str(s.get("model_path") or "")).stem or "Orchestrator"
            entry["dsh_display_name"] = f"{mname} (:{entry['port']})"
        models[nkey] = entry

    harnesses = cfg.setdefault("harnesses", {})
    if "qwen-code" in harnesses and harnesses["qwen-code"].get("default_model") == "flint":
        harnesses["qwen-code"]["default_model"] = "orchestrator"

    res = control_plane.sync_all_configs(cfg)
    _sync_studio_env(slots)
    return res


def get_full_state(force_refresh: bool = False) -> dict[str, Any]:
    global _STATE_SNAP_CACHE
    now_mono = time.monotonic()
    if not force_refresh and _STATE_SNAP_CACHE is not None and (now_mono - _STATE_SNAP_CACHE[0]) <= 1.5:
        return _STATE_SNAP_CACHE[1]

    import control_plane

    studio = load_studio_config()
    node_cfg = control_plane.load_node_config()
    raw_slots = studio.get("slots", [])
    ports = [int(s.get("port") or 8090) for s in raw_slots]
    pids_by_port = _batch_listening_pids(ports)
    primary_pids = [plist[0] for plist in pids_by_port.values() if plist]
    ps_by_pid = _batch_ps_metrics(primary_pids)

    active_ports = [p for p, plist in pids_by_port.items() if plist]
    health_by_port: dict[int, str] = {}
    if active_ports:
        with ThreadPoolExecutor(max_workers=min(8, len(active_ports))) as pool:
            for p, h in zip(active_ports, pool.map(_probe_health, active_ports)):
                health_by_port[p] = h

    slots_out = []
    total_live_rss = 0.0
    total_est_gib = 0.0
    for s in raw_slots:
        p = int(s.get("port") or 8090)
        plist = pids_by_port.get(p) or []
        live = get_slot_live_info(
            s,
            prefetched_pids=plist,
            prefetched_ps=ps_by_pid,
            prefetched_health=health_by_port.get(p, "stopped") if plist else "stopped",
        )
        total_live_rss += live["rss_gib"]
        if live["status"] in ("running", "loading"):
            total_est_gib += live["memory_estimate"]["total_gib"]
        slots_out.append({**s, "live": live})

    cloud_models = []
    for k, m in (node_cfg.get("models") or {}).items():
        if m.get("type") == "cloud":
            env_name = str(m.get("api_key_env") or "")
            has_key = bool(os.environ.get(env_name) or m.get("api_key") or _env_file_has_key(env_name))
            cloud_models.append({
                "id": k,
                "enabled": bool(m.get("enabled", True)),
                "label": m.get("label") or k,
                "alias": m.get("alias") or k,
                "aliases": m.get("aliases") or [m.get("alias") or k],
                "api_base": m.get("api_base") or "",
                "api_key_env": env_name,
                "target_model": m.get("target_model") or "",
                "supports_vision": bool(m.get("supports_vision", False)),
                "sensitive_safe": bool(m.get("sensitive_safe", False)),
                "has_key": has_key,
            })

    total_ram = get_total_ram_gib()
    role_routing = _normalize_role_routing(studio.get("role_routing"))
    routing_analysis = analyze_role_routing(role_routing=role_routing, slots=slots_out)
    snap = {
        "ok": True,
        "system": {
            "total_ram_gib": total_ram,
            "active_rss_gib": round(total_live_rss, 2),
            "active_estimated_gib": round(total_est_gib, 2),
        },
        "engines": discover_engines(),
        "ggufs": scan_gguf_files(),
        "slots": slots_out,
        "cloud_models": cloud_models,
        "harnesses": node_cfg.get("harnesses") or {},
        "gateway": node_cfg.get("gateway") or {},
        "role_routing": role_routing,
        "routing_analysis": routing_analysis,
    }
    _STATE_SNAP_CACHE = (time.monotonic(), snap)
    return snap


def _env_file_has_key(env_name: str) -> bool:
    if not env_name:
        return False
    env_file = HERE / ".env"
    if not env_file.is_file():
        return False
    try:
        for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith(f"{env_name}="):
                val = line.split("=", 1)[1].strip().strip('"').strip("'")
                return bool(val)
    except OSError:
        pass
    return False


_EDITABLE_SLOT_FIELDS = {
    "label",
    "enabled",
    "binary",
    "model_path",
    "mmproj_enabled",
    "mmproj_path",
    "lora_path",
    "lora_scale",
    "ctx_size",
    "gpu_layers",
    "kv_cache_type",
    "speculative_mode",
    "draft_model_path",
    "draft_n_max",
    "parallel_slots",
    "batch_size",
    "ubatch_size",
    "threads",
    "threads_batch",
    "reasoning_effort",
    "reasoning_preserve",
    "reasoning_budget",
    "ctx_checkpoints",
    "cache_ram_mib",
    "context_shift",
    "flash_attn",
    "sandbox",
    "n_predict",
    "temperature",
    "top_k",
    "top_p",
    "min_p",
    "presence_penalty",
    "repeat_penalty",
    "extra_args",
    "alias",
    "target_alias",
    "aliases",
}

_SAMPLING_FLOAT_FIELDS = {"temperature", "top_p", "min_p", "presence_penalty", "repeat_penalty", "lora_scale"}
_SAMPLING_INT_FIELDS = {"top_k"}


def _normalize_aliases(val: Any) -> list[str]:
    if isinstance(val, str):
        raw_items = [x.strip() for x in val.split(",")]
    elif isinstance(val, list):
        raw_items = [str(x).strip() for x in val]
    else:
        return []
    return list(dict.fromkeys(x for x in raw_items if x))


def save_slot(slot_id: str, patch: dict[str, Any]) -> dict[str, Any]:
    with _STUDIO_LOCK:
        data = load_studio_config()
        target = None
        for s in data["slots"]:
            if s["id"] == slot_id:
                target = s
                break
        if target is None:
            return {"ok": False, "error": f"Unknown slot: {slot_id}"}

        old_aliases = list(target.get("aliases") or [])
        old_alias = str(target.get("alias") or "")
        old_enabled = bool(target.get("enabled", True))

        for k, v in (patch or {}).items():
            if k not in _EDITABLE_SLOT_FIELDS:
                continue
            if k == "aliases":
                target[k] = _normalize_aliases(v)
            elif k in _SAMPLING_FLOAT_FIELDS:
                if v is None or str(v).strip() == "":
                    target[k] = None
                else:
                    try:
                        target[k] = float(v)
                    except (TypeError, ValueError):
                        target[k] = None
            elif k in _SAMPLING_INT_FIELDS:
                if v is None or str(v).strip() == "":
                    target[k] = None
                else:
                    try:
                        target[k] = int(float(v))
                    except (TypeError, ValueError):
                        target[k] = None
            else:
                target[k] = v

        for pkey in ("model_path", "mmproj_path", "draft_model_path"):
            pval = str(target.get(pkey) or "").strip()
            if pval and pval.lower().endswith(".gguf"):
                _remember_extra_scan_dir(data, pval)

        save_studio_config(data)
        slots_snapshot = list(data["slots"])

    sync_res = _sync_downstream(slots_snapshot)
    aliases_changed = (
        old_aliases != list(target.get("aliases") or [])
        or old_alias != str(target.get("alias") or "")
        or old_enabled != bool(target.get("enabled", True))
        or bool((patch or {}).get("restart_litellm"))
    )
    litellm_status = _restart_litellm_best_effort() if aliases_changed else "unchanged"
    return {
        "ok": True,
        "slot": {**target, "live": get_slot_live_info(target)},
        "sync": sync_res,
        "litellm": litellm_status,
    }


def _slugify_slot_id(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (raw or "").strip().lower()).strip("-")
    return slug or f"local-{int(time.time()) % 10000}"


def _next_available_port(slots: list[dict[str, Any]], start: int = 8094) -> int:
    used = {int(s.get("port") or 0) for s in slots}
    port = start
    while port in used or port < 1024:
        port += 1
    return port


def create_slot(payload: dict[str, Any]) -> dict[str, Any]:
    with _STUDIO_LOCK:
        data = load_studio_config()
        slots = data["slots"]

        label = str((payload or {}).get("label") or "").strip()
        model_path = str((payload or {}).get("model_path") or "").strip()
        if not label and model_path:
            label = Path(model_path).stem
        if not label:
            return {"ok": False, "error": "กรุณาระบุชื่อโมเดล (Label)"}

        raw_alias = str((payload or {}).get("alias") or "").strip()
        base_id = _slugify_slot_id(raw_alias or label)
        existing_ids = {str(s.get("id") or "") for s in slots}
        slot_id = base_id
        suffix = 2
        while slot_id in existing_ids:
            slot_id = f"{base_id}-{suffix}"
            suffix += 1

        req_port = int((payload or {}).get("port") or 0)
        used_ports = {int(s.get("port") or 0) for s in slots}
        if req_port <= 0:
            port = _next_available_port(slots)
        elif req_port in used_ports:
            return {"ok": False, "error": f"พอร์ต :{req_port} ถูกใช้งานโดย Slot อื่นแล้ว"}
        else:
            port = req_port

        alias = raw_alias or slot_id
        aliases = _normalize_aliases((payload or {}).get("aliases") or [alias])
        if alias not in aliases:
            aliases.insert(0, alias)

        engines = discover_engines()
        default_bin = next((e["path"] for e in engines if e.get("available")), str(Path.home() / "llama.cpp" / "build" / "bin" / "llama-server"))
        binary = str((payload or {}).get("binary") or "").strip() or default_bin

        mmproj_path = str((payload or {}).get("mmproj_path") or "").strip()
        mmproj_enabled = bool((payload or {}).get("mmproj_enabled", bool(mmproj_path)))

        is_inkling_new = "inkling" in f"{model_path} {label} {alias}".lower()
        default_ctx = 262144 if is_inkling_new else 32768
        default_np = 2 if is_inkling_new else 1
        default_b = 2048 if is_inkling_new else 512
        default_ub = 1024 if is_inkling_new else 256
        default_ckpt = 20 if is_inkling_new else 8

        new_slot: dict[str, Any] = {
            "id": slot_id,
            "node_config_key": slot_id,
            "custom": True,
            "label": label,
            "role": str((payload or {}).get("role") or "Custom Local Model"),
            "port": port,
            "alias": alias,
            "target_alias": alias,
            "aliases": aliases,
            "log_file": f"llama-{slot_id}.log",
            "enabled": True,
            "binary": binary,
            "model_path": model_path,
            "mmproj_enabled": mmproj_enabled,
            "mmproj_path": mmproj_path,
            "ctx_size": max(2048, int((payload or {}).get("ctx_size") or default_ctx)),
            "gpu_layers": int((payload or {}).get("gpu_layers") if (payload or {}).get("gpu_layers") is not None else 99),
            "kv_cache_type": str((payload or {}).get("kv_cache_type") or "q8_0"),
            "speculative_mode": str((payload or {}).get("speculative_mode") or "off"),
            "draft_model_path": str((payload or {}).get("draft_model_path") or "").strip(),
            "draft_n_max": int((payload or {}).get("draft_n_max") or 2),
            "parallel_slots": max(1, int((payload or {}).get("parallel_slots") or default_np)),
            "batch_size": max(64, int((payload or {}).get("batch_size") or default_b)),
            "ubatch_size": max(64, int((payload or {}).get("ubatch_size") or default_ub)),
            "threads": max(1, int((payload or {}).get("threads") or 6)),
            "threads_batch": max(1, int((payload or {}).get("threads_batch") or 8)),
            "reasoning_effort": str((payload or {}).get("reasoning_effort") or ("medium" if is_inkling_new else "")).strip(),
            "reasoning_preserve": bool((payload or {}).get("reasoning_preserve", False)),
            "reasoning_budget": int((payload or {}).get("reasoning_budget") if (payload or {}).get("reasoning_budget") is not None else -1),
            "ctx_checkpoints": int((payload or {}).get("ctx_checkpoints") or default_ckpt),
            "cache_ram_mib": int((payload or {}).get("cache_ram_mib") if (payload or {}).get("cache_ram_mib") is not None else 16384),
            "context_shift": bool((payload or {}).get("context_shift", False)),
            "flash_attn": bool((payload or {}).get("flash_attn", True)),
            "sandbox": bool((payload or {}).get("sandbox", False)),
            "n_predict": int((payload or {}).get("n_predict") or (-1 if is_inkling_new else 4096)),
            "extra_args": str((payload or {}).get("extra_args") or "").strip(),
            "presets": {},
            **(
                {
                    "temperature": 1.0,
                    "top_k": 0,
                    "top_p": 1.0,
                    "min_p": 0.0,
                    "presence_penalty": 0.25,
                    "repeat_penalty": None,
                }
                if is_inkling_new
                else {}
            ),
        }

        for pkey in ("model_path", "mmproj_path", "draft_model_path"):
            pval = str(new_slot.get(pkey) or "").strip()
            if pval and pval.lower().endswith(".gguf"):
                _remember_extra_scan_dir(data, pval)

        slots.append(new_slot)
        save_studio_config(data)
        slots_snapshot = list(slots)

    sync_res = _sync_downstream(slots_snapshot)
    litellm_status = _restart_litellm_best_effort()

    start_res = None
    if bool((payload or {}).get("start_now")) and model_path:
        start_res = slot_action(slot_id, "start")

    return {
        "ok": True,
        "id": slot_id,
        "slot": {**new_slot, "live": get_slot_live_info(new_slot)},
        "sync": sync_res,
        "litellm": litellm_status,
        "start": start_res,
    }


def delete_slot(slot_id: str) -> dict[str, Any]:
    builtin_ids = {s["id"] for s in _default_slots()}

    with _STUDIO_LOCK:
        data = load_studio_config()
        target = next((s for s in data["slots"] if s.get("id") == slot_id), None)
        if target is None:
            return {"ok": False, "error": f"ไม่พบ Slot: {slot_id}"}
        port = int(target.get("port") or 0)
        nkey = str(target.get("node_config_key") or slot_id)
        if port > 0:
            _stop_port(port)
        data["slots"] = [s for s in data["slots"] if s.get("id") != slot_id]
        if slot_id in builtin_ids:
            deleted = set(data.get("deleted_builtin_slots") or [])
            deleted.add(slot_id)
            data["deleted_builtin_slots"] = sorted(deleted)
        # Clear any role_routing entry pointing to the deleted slot.
        rr = _normalize_role_routing(data.get("role_routing"))
        for role_key, rc in rr.items():
            if rc.get("mode") == "local" and rc.get("slot_id") == slot_id:
                rr[role_key] = {"mode": "auto", "slot_id": "", "profile_id": None, "pinned_slot": None}
        data["role_routing"] = rr
        save_studio_config(data)
        slots_snapshot = list(data["slots"])

    import control_plane

    cfg = control_plane.load_node_config()
    models = cfg.get("models") or {}
    if nkey in models and models[nkey].get("type") == "local_llama":
        models.pop(nkey, None)
        control_plane.sync_all_configs(cfg)
    sync_res = _sync_downstream(slots_snapshot)
    litellm_status = _restart_litellm_best_effort()
    return {"ok": True, "deleted": slot_id, "sync": sync_res, "litellm": litellm_status}


def slot_preset(slot_id: str, action: str, name: str, config: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    data = load_studio_config()
    target = next((s for s in data["slots"] if s["id"] == slot_id), None)
    if target is None:
        return {"ok": False, "error": f"Unknown slot: {slot_id}"}
    presets = target.setdefault("presets", {})
    clean_name = str(name or "").strip()
    if not clean_name:
        return {"ok": False, "error": "Preset name is required"}

    if action == "save":
        snap = {k: (config or target).get(k, target.get(k)) for k in _EDITABLE_SLOT_FIELDS if k != "presets"}
        presets[clean_name] = snap
        save_studio_config(data)
        return {"ok": True, "presets": presets}
    if action == "delete":
        presets.pop(clean_name, None)
        save_studio_config(data)
        return {"ok": True, "presets": presets}
    if action == "apply":
        snap = presets.get(clean_name)
        if not snap:
            return {"ok": False, "error": f"Preset not found: {clean_name}"}
        return save_slot(slot_id, snap)
    return {"ok": False, "error": f"Unknown preset action: {action}"}


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _stop_port(port: int) -> list[int]:
    pids = _listening_pids(port)
    if not pids:
        return []
    if os.name == "nt":
        for pid in pids:
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    capture_output=True, text=True, timeout=5,
                )
            except Exception:
                pass
        time.sleep(0.5)
        invalidate_state_cache()
        return pids
    for pid in pids:
        try:
            os.kill(pid, 15)
        except OSError:
            pass
    for _ in range(14):
        if not _listening_pids(port) and not any(_pid_alive(p) for p in pids):
            invalidate_state_cache()
            return pids
        time.sleep(0.25)
    for pid in set(pids) | set(_listening_pids(port)):
        try:
            os.kill(pid, 9)
        except OSError:
            pass
    time.sleep(0.5)
    invalidate_state_cache()
    return pids


def slot_action(slot_id: str, action: str) -> dict[str, Any]:
    data = load_studio_config()
    target = next((s for s in data["slots"] if s["id"] == slot_id), None)
    if target is None:
        return {"ok": False, "error": f"Unknown slot: {slot_id}"}

    port = int(target.get("port") or 8090)
    log_path = LOGS_DIR / str(target.get("log_file") or f"llama-{slot_id}.log")
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    if action == "stop":
        killed = _stop_port(port)
        return {"ok": True, "action": "stop", "killed": killed, "live": get_slot_live_info(target)}

    if action in ("start", "reload"):
        if action == "reload":
            _stop_port(port)
        elif _listening_pids(port):
            return {"ok": True, "action": "start", "note": "already_running", "live": get_slot_live_info(target)}

        mpath = Path(str(target.get("model_path") or ""))
        if not mpath.is_file():
            return {"ok": False, "error": f"Model file not found: {mpath}"}

        argv = build_slot_argv(target, include_sandbox=True)
        lf = open(log_path, "w", encoding="utf-8")
        try:
            proc = subprocess.Popen(
                argv,
                stdout=lf,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
        finally:
            lf.close()

        # Poll briefly so fast models report "running" and early crashes are caught immediately
        for _ in range(16):
            rc = proc.poll()
            if rc is not None:
                tail = ""
                try:
                    tail = "\n".join(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-20:])
                except OSError:
                    pass
                return {
                    "ok": False,
                    "error": f"llama-server exited early (code {rc})",
                    "log_tail": tail,
                    "live": get_slot_live_info(target),
                }
            if _probe_health(port) == "running":
                break
            time.sleep(0.25)

        invalidate_state_cache()
        return {"ok": True, "action": action, "pid": proc.pid, "live": get_slot_live_info(target)}

    return {"ok": False, "error": f"Unknown action: {action}"}


def get_slot_logs(slot_id: str, lines: int = 120) -> dict[str, Any]:
    data = load_studio_config()
    target = next((s for s in data["slots"] if s["id"] == slot_id), None)
    if target is None:
        return {"ok": False, "error": f"Unknown slot: {slot_id}"}
    log_path = LOGS_DIR / str(target.get("log_file") or f"llama-{slot_id}.log")
    timings = _parse_log_timings(log_path, max_entries=12)
    text = ""
    if log_path.is_file():
        try:
            all_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            text = "\n".join(all_lines[-max(10, min(500, lines)):])
        except OSError as e:
            text = f"Error reading log: {e}"
    return {"ok": True, "log_file": str(log_path), "text": text, "timings": timings}


def test_slot(slot_id: str, prompt: Optional[str] = None) -> dict[str, Any]:
    data = load_studio_config()
    target = next((s for s in data["slots"] if s["id"] == slot_id), None)
    if target is None:
        return {"ok": False, "error": f"Unknown slot: {slot_id}"}
    port = int(target.get("port") or 8090)
    alias = str(target.get("target_alias") or target.get("alias") or slot_id)
    user_prompt = (prompt or "").strip() or "ตอบสั้นๆ 1 ประโยคว่าพร้อมทำงานแล้ว"
    payload = json.dumps({
        "model": alias,
        "messages": [{"role": "user", "content": user_prompt}],
        "max_tokens": 160,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/v1/chat/completions",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        wall_s = round(time.time() - t0, 2)
        timings = res.get("timings") or {}
        choice = (res.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        return {
            "ok": True,
            "wall_s": wall_s,
            "pp_tok_s": round(float(timings.get("prompt_per_second") or 0), 1),
            "tg_tok_s": round(float(timings.get("predicted_per_second") or 0), 1),
            "predicted_n": timings.get("predicted_n"),
            "content": (msg.get("content") or "").strip(),
            "reasoning": (msg.get("reasoning_content") or "").strip(),
            "live": get_slot_live_info(target),
        }
    except Exception as e:
        return {"ok": False, "error": str(e), "wall_s": round(time.time() - t0, 2)}


def _restart_litellm_best_effort() -> str:
    try:
        res = subprocess.run(
            ["docker", "restart", "pipeline-litellm-1"],
            capture_output=True, text=True, timeout=15,
        )
        return "restarted" if res.returncode == 0 else (res.stderr or "").strip()
    except Exception as e:
        return str(e)


def save_cloud_model(body: dict[str, Any]) -> dict[str, Any]:
    import control_plane

    key = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(body.get("id") or body.get("alias") or "").strip()).strip("-")
    if not key:
        return {"ok": False, "error": "Provider ID/alias is required"}

    cfg = control_plane.load_node_config()
    models = cfg.setdefault("models", {})
    existing = models.get(key) or {}
    alias = str(body.get("alias") or key).strip()
    aliases = body.get("aliases")
    if isinstance(aliases, str):
        aliases = [a.strip() for a in aliases.split(",") if a.strip()]
    if not aliases:
        aliases = [alias]

    entry = {
        **existing,
        "enabled": bool(body.get("enabled", True)),
        "label": str(body.get("label") or key),
        "type": "cloud",
        "alias": alias,
        "aliases": aliases,
        "api_base": str(body.get("api_base") or "").strip(),
        "target_model": str(body.get("target_model") or f"openai/{alias}").strip(),
        "expose_in_dsh": True,
        "dsh_display_name": str(body.get("label") or key),
        "supports_vision": bool(body.get("supports_vision", False)),
        "sensitive_safe": bool(body.get("sensitive_safe", False)),
    }
    if not entry["api_base"]:
        entry.pop("api_base", None)

    api_key_env = str(body.get("api_key_env") or "").strip()
    api_key_val = str(body.get("api_key") or "").strip()
    if api_key_env:
        entry["api_key_env"] = api_key_env
        entry.pop("api_key", None)
    elif api_key_val:
        entry["api_key"] = api_key_val
        entry.pop("api_key_env", None)

    models[key] = entry
    sync_res = control_plane.sync_all_configs(cfg)
    litellm_status = _restart_litellm_best_effort()
    return {"ok": True, "id": key, "sync": sync_res, "litellm": litellm_status}


def delete_cloud_model(model_id: str) -> dict[str, Any]:
    import control_plane

    cfg = control_plane.load_node_config()
    models = cfg.get("models") or {}
    if model_id not in models or models[model_id].get("type") != "cloud":
        return {"ok": False, "error": f"Cloud provider not found: {model_id}"}
    del models[model_id]
    sync_res = control_plane.sync_all_configs(cfg)
    litellm_status = _restart_litellm_best_effort()
    return {"ok": True, "deleted": model_id, "sync": sync_res, "litellm": litellm_status}


# ── Role-Based Model Routing & Multi-Slot Auto-Detection ─────────────────────

_ARTEX_API_BASE = os.environ.get("ARTEX_API_URL") or "http://127.0.0.1:8787"
_ARTEX_AUTH_HEADERS: contextvars.ContextVar[Optional[dict[str, str]]] = contextvars.ContextVar(
    "artex_auth_headers", default=None
)


@contextmanager
def artex_auth_context(headers: Optional[dict[str, str]]):
    clean = {k: str(v) for k, v in (headers or {}).items() if v}
    tok = _ARTEX_AUTH_HEADERS.set(clean or None)
    try:
        yield
    finally:
        _ARTEX_AUTH_HEADERS.reset(tok)


def _artex_json(path: str, method: str = "GET", payload: Optional[dict[str, Any]] = None, timeout: float = 2.5) -> Optional[Any]:
    url = _ARTEX_API_BASE.rstrip("/") + path
    data_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers: dict[str, str] = {}
    auth_hdrs = _ARTEX_AUTH_HEADERS.get()
    if auth_hdrs:
        headers.update(auth_hdrs)
    if data_bytes is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def _norm_alias(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    for pfx in ("openai/", "litellm/"):
        if s.startswith(pfx):
            s = s[len(pfx):]
    return s


def _slot_alias_set(slot: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for k in (slot.get("id"), slot.get("alias"), slot.get("target_alias")):
        nk = _norm_alias(k)
        if nk:
            names.add(nk)
    for a in (slot.get("aliases") or []):
        nk = _norm_alias(a)
        if nk:
            names.add(nk)
    return names


def _match_profile_to_slot(profile: dict[str, Any], slots: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Match a profile to a local server by endpoint, never by model-name coincidence."""
    try:
        endpoint = urlparse(str(profile.get("base_url") or ""))
        hostname = (endpoint.hostname or "").lower()
        endpoint_port = endpoint.port
    except ValueError:
        return None
    local_hosts = {"localhost", "127.0.0.1", "::1", "host.docker.internal", "host.containers.internal"}
    if hostname not in local_hosts or endpoint_port is None:
        return None
    return next((slot for slot in slots if int(slot.get("port") or 0) == endpoint_port), None)


def _canonical_server_key(slot: dict[str, Any]) -> str:
    """Group roles only when they address the same running llama-server endpoint.

    Two slots may point at identical GGUF files while running as separate servers;
    they have separate KV caches and cannot share an ``id_slot`` namespace.
    """
    return f"port:{int(slot.get('port') or 8090)}"


def _parse_live_np(running_cmd: str) -> Optional[int]:
    if not running_cmd:
        return None
    m = re.search(r"(?:^|\s)(?:-np|--parallel)(?:=|\s+)(\d+)\b", running_cmd)
    if m:
        try:
            return max(1, int(m.group(1)))
        except ValueError:
            return None
    return None


def analyze_role_routing(
    role_routing: Optional[dict[str, Any]] = None,
    slots: Optional[list[dict[str, Any]]] = None,
    profiles: Optional[list[dict[str, Any]]] = None,
    agents: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Auto-detect whether Planner / Worker / Main share the same local model or use separate models,
    whether enough llama-server slots (-np) are configured & running, and assign non-colliding id_slot pins."""
    cfg = load_studio_config()
    eff_slots = slots if slots is not None else cfg.get("slots") or []
    eff_routing = _normalize_role_routing(role_routing if role_routing is not None else cfg.get("role_routing"))

    if profiles is None:
        raw_p = _artex_json("/api/llm/profiles")
        profiles = list((raw_p or {}).get("profiles") or []) if isinstance(raw_p, dict) else (raw_p if isinstance(raw_p, list) else [])
    if agents is None:
        raw_a = _artex_json("/api/agents")
        agents = list((raw_a or {}).get("agents") or []) if isinstance(raw_a, dict) else (raw_a if isinstance(raw_a, list) else [])

    slots_by_id = {str(s.get("id") or ""): s for s in eff_slots}
    profiles_by_id: dict[int, dict[str, Any]] = {}
    default_profile: Optional[dict[str, Any]] = None
    for p in profiles:
        try:
            pid = int(p.get("id") or 0)
        except (TypeError, ValueError):
            continue
        if pid > 0:
            profiles_by_id[pid] = p
            if p.get("is_default"):
                default_profile = p
    if default_profile is None and profiles:
        default_profile = profiles[0]

    agents_by_key = {str(a.get("key") or ""): a for a in agents if isinstance(a, dict)}

    # Step 1: Resolve each core role to its concrete local slot OR external profile
    resolved_roles: list[dict[str, Any]] = []
    for role_key, role_label, default_slot_num in _CORE_ROLES:
        rr = eff_routing.get(role_key) or {}
        mode = str(rr.get("mode") or "auto")
        req_slot_id = str(rr.get("slot_id") or "")
        req_profile_id = rr.get("profile_id")
        # Slot IDs are recomputed from the selected model topology below. Never
        # trust values saved by an older router/runtime as requested pins.
        pinned_slot = None

        matched_slot: Optional[dict[str, Any]] = None
        matched_profile: Optional[dict[str, Any]] = None
        source_kind = "auto"

        if mode == "local" and req_slot_id in slots_by_id:
            matched_slot = slots_by_id[req_slot_id]
            source_kind = "local_override"
            linked = [p for p in profiles if (_match_profile_to_slot(p, [matched_slot]) is not None)]
            matched_profile = next((p for p in linked if p.get("is_default")), linked[0] if linked else None)
        elif mode == "profile" and req_profile_id and int(req_profile_id) in profiles_by_id:
            matched_profile = profiles_by_id[int(req_profile_id)]
            matched_slot = _match_profile_to_slot(matched_profile, eff_slots)
            source_kind = "profile_override"
        else:
            # Auto: read ARTEX agent binding -> default active profile -> studio running/orchestrator slot
            ag = agents_by_key.get(role_key) or {}
            ag_pid = ag.get("llm_profile_id")
            if ag_pid is not None:
                try:
                    matched_profile = profiles_by_id.get(int(ag_pid))
                except (TypeError, ValueError):
                    matched_profile = None
            if matched_profile is None:
                matched_profile = default_profile
            if matched_profile is not None:
                matched_slot = _match_profile_to_slot(matched_profile, eff_slots)
                source_kind = "agent_binding" if ag_pid is not None else "active_default"
            else:
                # ARTEX offline/unconfigured: prefer running/enabled local slots cleanly
                running_slots = [s for s in eff_slots if (s.get("live") or {}).get("status") == "running" and s.get("role") not in ("summarizer", "vision", "embedding")]
                if running_slots:
                    matched_slot = running_slots[0]
                elif "orchestrator" in slots_by_id:
                    matched_slot = slots_by_id["orchestrator"]
                elif eff_slots:
                    matched_slot = eff_slots[0]
                source_kind = "studio_default"

        backing_key = (
            _canonical_server_key(matched_slot)
            if matched_slot is not None
            else f"external:{matched_profile.get('id') if matched_profile else 'none'}"
        )
        resolved_roles.append({
            "role": role_key,
            "label": role_label,
            "mode": mode,
            "source_kind": source_kind,
            "backing_key": backing_key,
            "backing_kind": "local" if matched_slot is not None else ("external" if matched_profile else "unconfigured"),
            "slot_id": str(matched_slot.get("id") or "") if matched_slot else "",
            "slot_label": str(matched_slot.get("label") or "") if matched_slot else "",
            "port": int(matched_slot.get("port") or 0) if matched_slot else 0,
            "model_path": str(matched_slot.get("model_path") or "") if matched_slot else "",
            "profile_id": int(matched_profile["id"]) if matched_profile and str(matched_profile.get("id") or "").isdigit() else None,
            "profile_name": str(matched_profile.get("name") or "") if matched_profile else "",
            "model_alias": str((matched_profile or {}).get("model") or (matched_slot or {}).get("alias") or ""),
            "requested_pinned_slot": pinned_slot,
            "default_slot_num": default_slot_num,
            "assigned_slot_id": 0,
            "is_shared": False,
            "shared_with": [],
            "_slot_ref": matched_slot,
        })

    # Step 2: Group roles sharing the same backing local server / GGUF weights
    local_groups: dict[str, list[dict[str, Any]]] = {}
    for r in resolved_roles:
        if r["backing_kind"] == "local":
            local_groups.setdefault(r["backing_key"], []).append(r)

    servers_out: list[dict[str, Any]] = []
    any_needs_bump = False
    any_needs_restart = False
    shared_groups_summary: list[list[str]] = []

    for bkey, group_roles in local_groups.items():
        # Pick primary slot config representing this backing server (prefer exact slot referenced, else lowest port)
        primary_slot = group_roles[0]["_slot_ref"]
        distinct_server_ids = {r["slot_id"] for r in group_roles if r["slot_id"]}
        # Quick Scan pauses Deep Scan roles while running, so it does NOT require an extra
        # concurrent -np slot when sharing a server with Deep Scan roles.
        concurrent_roles = [r for r in group_roles if r["role"] != "quickscan"]
        quick_roles = [r for r in group_roles if r["role"] == "quickscan"]
        role_names = [r["role"] for r in concurrent_roles] if concurrent_roles else [r["role"] for r in group_roles]
        is_shared = len(concurrent_roles) >= 2

        # Compute deterministic non-colliding slot indices in stable role order.
        # Each concurrent Deep Scan role sharing one server gets its own KV slot.
        configured_np = max(1, int(primary_slot.get("parallel_slots") or 1))
        used_slots: set[int] = set()
        if is_shared:
            role_order = {"planner": 0, "worker": 1, "mainagent": 2}
            for assigned, r in enumerate(sorted(concurrent_roles, key=lambda item: role_order.get(item["role"], 99))):
                r["assigned_slot_id"] = assigned
                r["is_shared"] = True
                r["shared_with"] = [other["role"] for other in concurrent_roles if other["role"] != r["role"]]
                used_slots.add(assigned)
            for qr in quick_roles:
                qr["assigned_slot_id"] = 0
                qr["is_shared"] = False
                qr["shared_with"] = []
            required_slots = max(2, len(concurrent_roles))
            shared_groups_summary.append(role_names)
        else:
            for r0 in group_roles:
                r0["assigned_slot_id"] = 0
            required_slots = 1

        live_info = primary_slot.get("live") or {}
        live_status = str(live_info.get("status") or "stopped")
        running_cmd = str(live_info.get("running_cmd") or "")
        parsed_live_np = _parse_live_np(running_cmd)
        live_np = (parsed_live_np if parsed_live_np is not None else 1) if live_status in ("running", "loading") else parsed_live_np
        ctx_size = max(2048, int(primary_slot.get("ctx_size") or 65536))
        per_slot_ctx = ctx_size // configured_np
        kv_type = str(primary_slot.get("kv_cache_type") or "f16").lower()

        needs_slot_bump = configured_np < required_slots
        needs_restart = live_status in ("running", "loading") and (live_np < required_slots or live_np != configured_np)
        if needs_slot_bump:
            any_needs_bump = True
        if needs_restart:
            any_needs_restart = True

        # Recommend safe KV quant & context budget when splitting slots
        recommended_kv = "q8_0" if (is_shared and kv_type == "f16") else kv_type
        recommended_ctx = ctx_size
        if is_shared and (ctx_size // required_slots) < 49152:
            # e.g., 65536 across 2 slots would drop each slot to 32K; suggest 131072 if total RAM safely allows
            meta = live_info.get("model_meta") or read_gguf_metadata(primary_slot.get("model_path", ""))
            total_ram = get_total_ram_gib()
            candidate_slot = {**primary_slot, "parallel_slots": required_slots, "kv_cache_type": recommended_kv, "ctx_size": required_slots * 65536}
            est = estimate_slot_memory(candidate_slot, meta)
            if est.get("total_gib", 999) <= total_ram * 0.85:
                recommended_ctx = required_slots * 65536

        servers_out.append({
            "slot_id": str(primary_slot.get("id") or ""),
            "label": str(primary_slot.get("label") or ""),
            "port": int(primary_slot.get("port") or 8090),
            "model_path": str(primary_slot.get("model_path") or ""),
            "duplicate_slot_ids": sorted(distinct_server_ids) if len(distinct_server_ids) > 1 else [],
            "roles_using": role_names,
            "is_shared": is_shared,
            "required_slots": required_slots,
            "configured_slots": configured_np,
            "live_slots": live_np,
            "live_status": live_status,
            "ctx_size": ctx_size,
            "per_slot_ctx": per_slot_ctx,
            "kv_cache_type": kv_type,
            "needs_slot_bump": needs_slot_bump,
            "needs_restart": needs_restart,
            "recommended_slots": max(configured_np, required_slots),
            "recommended_kv_type": recommended_kv,
            "recommended_ctx_size": recommended_ctx,
        })

    for r in resolved_roles:
        r.pop("_slot_ref", None)

    planner_r = next((r for r in resolved_roles if r["role"] == "planner"), None)
    worker_r = next((r for r in resolved_roles if r["role"] == "worker"), None)
    planner_worker_same = bool(
        planner_r and worker_r
        and planner_r["backing_key"] == worker_r["backing_key"]
        and planner_r["backing_kind"] != "unconfigured"
    )
    distinct_backings = {r["backing_key"] for r in resolved_roles if r["backing_kind"] != "unconfigured"}

    if planner_worker_same and len(distinct_backings) == 1:
        topology = "same_model_shared"
    elif planner_worker_same:
        topology = "mixed_shared"
    else:
        topology = "separate_models"

    if any_needs_bump:
        status = "needs_slot_expansion"
        status_label_th = "ตรวจพบใช้โมเดลเดียวกันข้ามบทบาท แต่ยังไม่ได้เพิ่ม parallel_slots (-np) ให้เพียงพอ"
    elif any_needs_restart:
        status = "needs_server_restart"
        status_label_th = "บันทึกจำนวนสล็อต (-np) ใหม่แล้ว แต่ llama-server ที่รันอยู่ยังใช้ค่าเดิม ต้องรีสตาร์ทโมเดลเพื่อให้มีผล"
    elif shared_groups_summary:
        status = "ok_shared"
        shared_roles = sorted({role for group in shared_groups_summary for role in group})
        status_label_th = f"ตรวจพบ {', '.join(shared_roles)} ใช้ llama-server ร่วมกันและแบ่งสล็อต KV Cache เรียบร้อยแล้ว"
    elif planner_worker_same:
        status = "ok_external"
        status_label_th = "บทบาทใช้ LLM profile/provider เดียวกันแบบ external — ไม่ต้องกำหนด llama-server id_slot"
    else:
        status = "ok_separate"
        status_label_th = "ตรวจพบแยกโมเดลคนละตัวตามบทบาท (แต่ละโมเดลดูแลแคชของบทบาทตัวเองแยกขาด)"

    return {
        "topology": topology,
        "planner_worker_same_model": planner_worker_same,
        "shared_groups": shared_groups_summary,
        "status": status,
        "status_label_th": status_label_th,
        "ready": not (any_needs_bump or any_needs_restart),
        "roles": resolved_roles,
        "servers": servers_out,
    }


def _ensure_artex_profile_for_slot(
    slot: dict[str, Any],
    profiles: list[dict[str, Any]],
    per_slot_ctx_tokens: int,
    preferred_profile_id: Optional[int] = None,
) -> Optional[int]:
    """Find or create the ARTEX LLM profile corresponding to a Local GGUF slot, keeping context_window_k in sync."""
    port = int(slot.get("port") or 8090)
    local_base_url = f"http://host.docker.internal:{port}/v1"
    matched = next(
        (profile for profile in profiles if preferred_profile_id is not None and str(profile.get("id")) == str(preferred_profile_id)),
        None,
    )
    if matched is None:
        matched = next((profile for profile in profiles if _match_profile_to_slot(profile, [slot]) is not None), None)
    target_k = max(32, min(1000, int(per_slot_ctx_tokens // 1024)))
    if matched is not None:
        try:
            pid = int(matched["id"])
        except (TypeError, ValueError):
            pid = 0
        if pid > 0:
            if int(matched.get("context_window_k") or 0) != target_k or str(matched.get("base_url") or "").rstrip("/") != local_base_url:
                update_payload = {
                    "id": pid,
                    "name": matched.get("name") or f"Local · {slot.get('label')}",
                    "format": matched.get("format") or "openai",
                    "model": matched.get("model") or slot.get("alias") or slot.get("id"),
                    "base_url": local_base_url,
                    "proxy": matched.get("proxy") or "",
                    "api_key": "",
                    "rate_per_second": matched.get("rate_per_second") or 0,
                    "rate_per_minute": matched.get("rate_per_minute") or 0,
                    "context_window_k": target_k,
                    "thinking_type": matched.get("thinking_type") or "",
                    "reasoning_effort": matched.get("reasoning_effort") or "",
                    "priority": matched.get("priority") or 0,
                    "pool_exclude": bool(matched.get("pool_exclude", False)),
                    "streaming": bool(matched.get("streaming", True)),
                    "max_tokens": matched.get("max_tokens") or 0,
                    "max_tokens_field": matched.get("max_tokens_field") or "",
                    "session_header_key": matched.get("session_header_key") or "",
                    "user_agent": matched.get("user_agent") or "",
                    "retry": matched.get("retry"),
                }
                _artex_json("/api/llm/profiles", method="POST", payload=update_payload)
                matched.update(update_payload)
            return pid

    # Auto-create a clean Local LLM Profile for this GGUF slot
    created = _artex_json("/api/llm/profiles", method="POST", payload={
        "name": f"Local · {slot.get('label') or slot.get('id')}",
        "format": "openai",
        "model": str(slot.get("alias") or slot.get("id")),
        "base_url": local_base_url,
        "api_key": "sk-local-litellm",
        "context_window_k": target_k,
        "streaming": True,
        "priority": 20,
    })
    if isinstance(created, dict) and created.get("id"):
        try:
            created_id = int(created["id"])
            profiles.append({
                **created,
                "id": created_id,
                "name": created.get("name") or f"Local · {slot.get('label') or slot.get('id')}",
                "format": created.get("format") or "openai",
                "model": created.get("model") or str(slot.get("alias") or slot.get("id")),
                "base_url": created.get("base_url") or local_base_url,
                "context_window_k": created.get("context_window_k") or target_k,
            })
            return created_id
        except (TypeError, ValueError):
            return None
    return None


def save_role_routing(payload: dict[str, Any]) -> dict[str, Any]:
    """Persist per-role routing, auto-scale parallel_slots when roles share a local model,
    sync ARTEX agent bindings (llm_profile_id + llm_slot), and restart affected running servers."""
    incoming_roles = payload.get("role_routing") if isinstance(payload, dict) else None
    if incoming_roles is None and isinstance(payload, dict):
        # Allow passing planner/worker/mainagent directly at top-level
        incoming_roles = {k: payload[k] for k, _, _ in _CORE_ROLES if k in payload}
    auto_scale = bool(payload.get("auto_scale_slots", True)) if isinstance(payload, dict) else True
    auto_restart = bool(payload.get("auto_restart", True)) if isinstance(payload, dict) else True

    raw_p = _artex_json("/api/llm/profiles")
    profiles = list((raw_p or {}).get("profiles") or []) if isinstance(raw_p, dict) else (raw_p if isinstance(raw_p, list) else [])

    with _STUDIO_LOCK:
        data = load_studio_config()
        norm_routing = _normalize_role_routing(incoming_roles if incoming_roles is not None else data.get("role_routing"))
        data["role_routing"] = norm_routing
        pre_analysis = analyze_role_routing(role_routing=norm_routing, slots=data["slots"], profiles=profiles)

        changed_slots: list[str] = []
        if auto_scale:
            slots_by_id = {str(s.get("id") or ""): s for s in data["slots"]}
            for srv in pre_analysis.get("servers") or []:
                sid = str(srv.get("slot_id") or "")
                s = slots_by_id.get(sid)
                if not s:
                    continue
                if srv.get("needs_slot_bump"):
                    s["parallel_slots"] = int(srv.get("recommended_slots") or 2)
                    if str(s.get("kv_cache_type") or "f16").lower() == "f16":
                        s["kv_cache_type"] = "q8_0"
                    rec_ctx = int(srv.get("recommended_ctx_size") or s.get("ctx_size") or 65536)
                    if rec_ctx > int(s.get("ctx_size") or 0):
                        s["ctx_size"] = rec_ctx
                    changed_slots.append(sid)

        save_studio_config(data)
        slots_snapshot = list(data["slots"])

    sync_res = _sync_downstream(slots_snapshot)

    restarted_slots: list[str] = []
    to_restart: set[str] = set()
    slot_action_results: dict[str, dict[str, Any]] = {}
    if auto_restart:
        to_restart = set(changed_slots)
        for srv in pre_analysis.get("servers") or []:
            if srv.get("needs_restart") and srv.get("slot_id"):
                to_restart.add(str(srv["slot_id"]))
        for sid in sorted(to_restart):
            target = next((s for s in slots_snapshot if s.get("id") == sid), None)
            if target and _listening_pids(int(target.get("port") or 0)):
                # slot_action uses "reload" for a stop + fresh launch; "restart"
                # is not a supported action and previously left stale -np live.
                res_r = slot_action(sid, "reload")
                slot_action_results[sid] = res_r
                if res_r.get("ok"):
                    restarted_slots.append(sid)

    # Refresh ARTEX profiles AFTER _sync_downstream so newly synced local servers
    # (such as a newly added Quick Scan model on :8096) always resolve to their real profile_id.
    raw_p_after = _artex_json("/api/llm/profiles")
    if isinstance(raw_p_after, dict) and raw_p_after.get("profiles"):
        profiles = list(raw_p_after["profiles"])
    elif isinstance(raw_p_after, list) and raw_p_after:
        profiles = list(raw_p_after)

    # Re-analyze post-scale & propagate profile + llm_slot pins to ARTEX agents
    post_analysis = analyze_role_routing(role_routing=norm_routing, slots=slots_snapshot, profiles=profiles)
    slots_by_id = {str(s.get("id") or ""): s for s in slots_snapshot}
    srv_by_port = {int(sv.get("port") or 0): sv for sv in (post_analysis.get("servers") or [])}
    synced_agents: dict[str, Any] = {}

    for r in post_analysis.get("roles") or []:
        rkey = r["role"]
        patch_agent: dict[str, Any] = {}
        mode = r.get("mode") or "auto"
        target_pid: Optional[int] = r.get("profile_id")
        if r.get("backing_kind") == "local" and r.get("slot_id") in slots_by_id:
            sl = slots_by_id[r["slot_id"]]
            per_ctx = int((srv_by_port.get(int(r.get("port") or 0)) or {}).get("per_slot_ctx") or sl.get("ctx_size") or 65536)
            ensured_pid = _ensure_artex_profile_for_slot(sl, profiles, per_ctx, preferred_profile_id=target_pid)
            if ensured_pid and mode in ("local", "profile"):
                target_pid = ensured_pid
        if mode == "auto":
            target_pid = None  # Follow task/global chain cleanly

        if mode in ("local", "profile"):
            patch_agent["llm_profile_id"] = target_pid
        else:
            patch_agent["llm_profile_id"] = None

        # The user selects a model, never a slot ID. Persist the deterministic
        # runtime assignment only for local endpoints; cloud roles clear stale pins.
        if r.get("backing_kind") == "local":
            patch_agent["llm_slot"] = int(r.get("assigned_slot_id") or 0)
        else:
            patch_agent["llm_slot"] = None

        res_ag = _artex_json(f"/api/agents/{rkey}/config", method="PUT", payload=patch_agent)
        synced_agents[rkey] = res_ag or {"ok": False, "note": "artex offline"}

    invalidate_state_cache()
    final_state = get_full_state(force_refresh=True)
    final_analysis = final_state.get("routing_analysis") or analyze_role_routing(role_routing=norm_routing)
    restart_failures = [
        {"slot_id": sid, "error": str(result.get("error") or result.get("note") or "restart failed")}
        for sid, result in ((sid, slot_action_results.get(sid, {})) for sid in sorted(to_restart))
        if result and not result.get("ok")
    ] if auto_restart else []
    return {
        "ok": True,
        "role_routing": norm_routing,
        "changed_slots": changed_slots,
        "restarted_slots": restarted_slots,
        "restart_failures": restart_failures,
        "synced_agents": synced_agents,
        "sync": sync_res,
        "analysis": final_analysis,
    }
