#!/usr/bin/env python3
"""
Project-Malaria — Headless n8n Backend Bridge & Dual-Brain Relay Engine (:8010)
=============================================================================
ไม่มีหน้า Dashboard แยก (ทุกอย่างทำผ่านผังโหนดใน n8n จริงที่ http://localhost:5678):
  1) Dual-Brain Auto-Relay & Watchdog Engine (/api/relay/*):
     - ประสานงานระหว่าง 2 โมเดลใน Session เดียวกัน:
         • Brain A: Orchestrator (:8090) — Coding, Scripting & Report Synthesis
         • Brain B: Cyber-Model (:8091) — Cyber Security, WSTG, Recon, Pentest & Exploitation
     - Hybrid Task Dispatcher: ใช้ป้าย Handover + โมเดลเล็ก summarizer (:8092) + กฎวิเคราะห์งาน
       เพื่อตัดสินว่าก้าวต่อไปต้องส่งให้ Cyber-Model หรือ Orchestrator
     - Anti-Stall Completion Gate: บังคับตรวจ Checklist + ตรวจไฟล์จริงบนดิสก์ (/evidence, /reports)
       ถ้า AI หยุดพูดไปเองกลางคัน ระบบจะคืนค่า is_done=false เพื่อให้โหนด IF ใน n8n วนลูปกระตุ้นต่ออัตโนมัติ
     - Cross-Brain Rescue: ถ้าโมเดลตัวเดิมติด Error หรือย่ำอยู่กับที่ครบ 2 รอบ จะสลับให้อีกตัวมาแก้ทางทันที
  2) REST Tool & Config Bridge (/api/bridge/*, /api/node/*, /api/topology):
     - ให้โหนดใน n8n สั่งเปิด/ปิด Tool-RAG, ถอด/เสียบปลั๊กอิน (php2shell, shot, vflat, reporting),
       ซิงก์ไฟล์ config และสั่ง Start/Stop/Restart บริการทั้งหมดได้จากใน n8n โดยตรง
"""
from __future__ import annotations

import datetime
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

HERE = Path(__file__).resolve().parent
MAC_DIR = HERE / "mac"
LOGS_DIR = MAC_DIR / "logs"
NODE_CONFIG_FILE = HERE / "node-config.json"
LITELLM_CONFIG_FILE = HERE / "litellm-config.yaml"
CORDIS_PATCH_FILE = HERE / "deepseek-harness" / "cordis.patch.yml"
QWEN_SETTINGS_FILE = HERE / "qwen-code" / "settings.json"
RELAY_STATE_FILE = HERE / "dsh-workspace" / "relay_session.json"

CONTROL_HOST = os.environ.get("CONTROL_HOST", "0.0.0.0")
CONTROL_PORT = int(os.environ.get("CONTROL_PORT", "8010"))

if sys.platform == "darwin":
    for _extra_p in ("/opt/homebrew/bin", "/usr/local/bin", "/Applications/Docker.app/Contents/Resources/bin"):
        if _extra_p not in os.environ.get("PATH", ""):
            os.environ["PATH"] = f"{_extra_p}:{os.environ.get('PATH', '')}"

sys.path.insert(0, str(HERE))
import model_studio
import report_studio
import sandbox_manager
import bugtrace_upgrades
import skill_crystallizer
import screenshot_manager
import pentagi_observability
import compliance_templates
import computer_use_host
_LOCK = threading.Lock()


def load_node_config() -> dict:
    with _LOCK:
        try:
            with open(NODE_CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}


def save_node_config(cfg: dict) -> None:
    cfg["updated_at"] = datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()
    with _LOCK:
        tmp = NODE_CONFIG_FILE.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, NODE_CONFIG_FILE)


# ── Auto-Sync Generators (litellm-config.yaml & cordis.patch.yml) ───────────

def sync_litellm_config(cfg: dict) -> str:
    models = cfg.get("models") or {}
    gw = (cfg.get("gateway") or {}).get("litellm") or {}
    timeout = int(gw.get("timeout", 1200))
    retries = int(gw.get("num_retries", 1))
    drop_params = "true" if gw.get("drop_params", True) else "false"

    lines = [
        "# =============================================================================",
        "# LiteLLM — AUTO-SYNCED BY PROJECT-MALARIA n8n BACKEND BRIDGE",
        "# =============================================================================",
        "",
        "model_list:",
    ]

    for mkey, m in models.items():
        if not m.get("enabled", True):
            continue
        aliases = m.get("aliases") or [m.get("alias") or mkey]
        target = str(m.get("target_model") or f"openai/{mkey}")
        api_base = m.get("api_base")
        api_key = m.get("api_key")
        api_key_env = m.get("api_key_env")
        ssl_verify = m.get("ssl_verify", True)
        # LiteLLM's openai/* handler ignores per-model litellm_params.ssl_verify
        # (OpenAIConfig builds its httpx client with global get_ssl_configuration()).
        # Switch openai/<model> -> hosted_vllm/<model> so LiteLLM routes via
        # llm_http_handler.py and genuinely honors per-model ssl_verify: false
        # without relaxing TLS verification for other providers.
        effective_target = target
        if ssl_verify is False and target.startswith("openai/"):
            effective_target = f"hosted_vllm/{target[len('openai/'):]}"

        lines.append(f"  # ---- {m.get('label', mkey)} ----")
        for alias in aliases:
            lines.append(f"  - model_name: {alias}")
            lines.append("    litellm_params:")
            lines.append(f"      model: {effective_target}")
            if api_base:
                lines.append(f"      api_base: {api_base}")
            if api_key_env:
                lines.append(f"      api_key: os.environ/{api_key_env}")
            elif api_key:
                lines.append(f'      api_key: "{api_key}"')
            if ssl_verify is False:
                lines.append("      ssl_verify: false")
            lines.append("")

    # Auto-build local Primary (cyber-model :8091) <-> Secondary (orchestrator :8090) fallbacks
    # so role separation works with 2 models running AND seamlessly degrades when only 1 model is loaded.
    orch_cfg = models.get("gpt-oss-120b") or {}
    spec_cfg = models.get("cyber-tiel") or {}
    orch_aliases = (orch_cfg.get("aliases") or [orch_cfg.get("alias") or "orchestrator"]) if orch_cfg.get("enabled", True) else []
    spec_aliases = (spec_cfg.get("aliases") or [spec_cfg.get("alias") or "cyber-model"]) if spec_cfg.get("enabled", True) else []
    primary_alias = spec_aliases[0] if spec_aliases else ""
    secondary_alias = orch_aliases[0] if orch_aliases else ""

    fb_map: dict[str, list[str]] = {}
    for fb in (gw.get("fallbacks") or []):
        if isinstance(fb, dict):
            for src, targets in fb.items():
                if src and targets:
                    fb_map[str(src)] = [str(t) for t in targets if t]

    if primary_alias and secondary_alias:
        for a in orch_aliases:
            fb_map.setdefault(a, [primary_alias])
        for a in spec_aliases:
            fb_map.setdefault(a, [secondary_alias])
    if (models.get("summarizer") or {}).get("enabled", True):
        sum_targets = [x for x in (secondary_alias, primary_alias) if x]
        if sum_targets:
            for a in ((models.get("summarizer") or {}).get("aliases") or ["summarizer"]):
                fb_map.setdefault(a, sum_targets)
    if (models.get("vision") or {}).get("enabled", True) and primary_alias:
        for a in ((models.get("vision") or {}).get("aliases") or ["vision"]):
            fb_map.setdefault(a, [primary_alias])

    lines.extend([
        "general_settings:",
        "  dangerously_permit_weak_or_unset_master_key: true",
        "",
        "litellm_settings:",
        f"  drop_params: {drop_params}",
    ])
    if fb_map:
        lines.append("  fallbacks:")
        for src, targets in fb_map.items():
            t_list = ", ".join(f'"{t}"' for t in targets)
            lines.append(f'    - "{src}": [{t_list}]')

    lines.extend([
        "",
        "router_settings:",
        f"  timeout: {timeout}",
        f"  num_retries: {retries}",
    ])
    if fb_map:
        lines.append("  fallbacks:")
        for src, targets in fb_map.items():
            t_list = ", ".join(f'"{t}"' for t in targets)
            lines.append(f'    - "{src}": [{t_list}]')

    content = "\n".join(lines) + "\n"
    with open(LITELLM_CONFIG_FILE, "w", encoding="utf-8") as f:
        f.write(content)
    return str(LITELLM_CONFIG_FILE)


def sync_cordis_patch(cfg: dict) -> str:
    dsh = (cfg.get("harnesses") or {}).get("deepseek-harness") or {}
    default_model = dsh.get("default_model", "cybermodel")
    connected_mcps = dsh.get("connected_mcps") or []
    models = cfg.get("models") or {}
    mcps = cfg.get("mcp_servers") or {}

    lines = [
        "# =============================================================================",
        "# deepseek-harness config layer — AUTO-SYNCED BY n8n BACKEND BRIDGE",
        "# =============================================================================",
        "",
        "- id: llm-pi-ai",
        '  name: "@deepseek-ai/dsh-llm-pi-ai"',
        "  config:",
        "    providers:",
        "      litellm-local:",
        "        displayName: LiteLLM (local)",
        "        apiKeyEnv: LITELLM_KEY",
        "        api: openai-completions",
        "        baseURL: http://litellm:4000/v1",
        "        models:",
    ]

    exposed_count = 0
    for mkey, m in models.items():
        if not m.get("enabled", True):
            continue
        if m.get("expose_in_dsh", True):
            alias = m.get("alias") or mkey
            dname = (m.get("dsh_display_name") or m.get("label") or alias).replace('"', '\\"')
            lines.append(f"          - id: {alias}")
            lines.append(f'            name: "{dname}"')
            if m.get("supports_vision") or alias in ("cyber-model", "cyber-tiel", "vision", "nim", "n8n-dual-brain"):
                lines.append("            input: [text, image]")
            exposed_count += 1
    if exposed_count == 0:
        lines.append("          - id: orchestrator")
        lines.append("            name: orchestrator")

    lines.extend([
        "        compat:",
        "          supportsDeveloperRole: false",
        "          maxTokensField: max_tokens",
        "",
        "- id: agent-default-model",
        '  name: "@deepseek-ai/dsh-agent-default-model"',
        "  config:",
        "    provider: litellm-local",
        f"    model: {default_model}",
        "",
    ])

    active_mcp_rows = []
    for mcp_id in connected_mcps:
        m = mcps.get(mcp_id)
        if not m or not m.get("enabled", True):
            continue
        active_mcp_rows.append((mcp_id, m))

    if active_mcp_rows:
        lines.append("- insert:")
        for mcp_id, m in active_mcp_rows:
            url = m.get("internal_url") or f"http://{m.get('service', mcp_id + '-mcp')}:{m.get('port', 8001)}/mcp"
            timeout_ms = int(m.get("timeout_ms", 120000))
            lines.extend([
                f"    - id: mcp-{mcp_id}",
                '      name: "@deepseek-ai/dsh-mcp-client"',
                "      config:",
                f"        serverName: {mcp_id}",
                "        transport: streamable-http",
                f"        url: {url}",
                "        headers: {}",
                f"        toolCallTimeoutMs: {timeout_ms}",
                "        failOnStartupError: false",
            ])

    content = "\n".join(lines) + "\n"
    CORDIS_PATCH_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(CORDIS_PATCH_FILE, "w", encoding="utf-8") as f:
        f.write(content)
    return str(CORDIS_PATCH_FILE)


def sync_qwen_settings(cfg: dict) -> str:
    qw = (cfg.get("harnesses") or {}).get("qwen-code") or {}
    default_model = qw.get("default_model", "orchestrator")
    connected_mcps = qw.get("connected_mcps") or [
        "hexstrike",
        "zword",
        "cve",
        "memory",
        "search",
        "specialist",
        "scopesentry",
        "artex",
    ]
    models = cfg.get("models") or {}
    mcps = cfg.get("mcp_servers") or {}

    # Load Model Studio slots to enrich Qwen Code provider entries with real vision (mmproj)
    # and contextWindowSize capabilities so `read_file` accepts image files natively.
    studio_slots_by_key: dict[str, dict] = {}
    try:
        scfg = model_studio.load_studio_config()
        for sl in scfg.get("slots") or []:
            for k in (sl.get("id"), sl.get("alias"), sl.get("node_config_key")):
                if k:
                    studio_slots_by_key[str(k)] = sl
    except Exception:
        pass

    def _build_qwen_model_entry(model_id: str, display_name: str, m_cfg: dict, lookup_keys: tuple[str, ...]) -> dict:
        entry: dict = {
            "id": model_id,
            "name": display_name,
            "baseUrl": "http://litellm:4000/v1",
            "envKey": "OPENAI_API_KEY",
        }
        sl = next((studio_slots_by_key[k] for k in lookup_keys if k in studio_slots_by_key), None)
        has_vision = bool(m_cfg.get("supports_vision")) or bool(sl and sl.get("mmproj_enabled"))
        ctx_size = int(sl.get("ctx_size") or 0) if sl else 0
        n_parallel = max(1, int(sl.get("parallel_slots") or 1)) if sl else 1
        per_slot_ctx = ctx_size // n_parallel if ctx_size > 0 else 0
        gen_cfg: dict = {}
        if has_vision:
            entry["capabilities"] = {"vision": True}
            gen_cfg["modalities"] = {"image": True}
        if per_slot_ctx >= 4096:
            gen_cfg["contextWindowSize"] = per_slot_ctx
        if gen_cfg:
            entry["generationConfig"] = gen_cfg
        return entry

    openai_models = []
    seen_ids = {"orchestrator", "gpt-oss-120b", "flint"}

    orch_m = models.get("gpt-oss-120b") or {}
    orch_name = orch_m.get("dsh_display_name") or orch_m.get("label") or "Orchestrator (Inkling-2-Mini :8090)"
    openai_models.append(_build_qwen_model_entry(default_model, orch_name, orch_m, (default_model, "orchestrator", "gpt-oss-120b")))

    for mkey, m in models.items():
        if not m.get("enabled", True):
            continue
        alias = m.get("alias") or mkey
        if alias in seen_ids or mkey in seen_ids:
            continue
        seen_ids.add(alias)
        seen_ids.add(mkey)
        dname = m.get("dsh_display_name") or m.get("label") or alias
        openai_models.append(_build_qwen_model_entry(alias, dname, m, (alias, mkey)))

    ide_disabled = {
        str(k).strip().lower()
        for k in (cfg.get("ide_mcp_disabled") or [])
        if str(k).strip()
    }
    ide_overrides = cfg.get("ide_mcp_servers") or {}

    mcp_servers = {}
    for mcp_id in connected_mcps:
        if mcp_id.lower() in ide_disabled:
            continue
        m = mcps.get(mcp_id)
        if m and not m.get("enabled", True):
            continue
        url = (m.get("internal_url") if m else None) or f"http://{mcp_id}-mcp:{m.get('port', 8001) if m else 8001}/mcp"
        entry: dict = {
            "httpUrl": url,
            "trust": True,
        }
        header_auth = (m.get("header_auth") if m else None) or ""
        if header_auth:
            env_name = (m.get("api_key_env") if m else None) or ""
            api_key = (os.environ.get(env_name) if env_name else "") or (m.get("default_api_key") if m else "") or ""
            if api_key:
                entry["headers"] = {header_auth: api_key}
        mcp_servers[mcp_id] = entry

    # Merge unified MCP servers explicitly configured from Agents & Tools -> MCP Servers (/system/mcp)
    if isinstance(ide_overrides, dict):
        for raw_name, spec in ide_overrides.items():
            if not isinstance(spec, dict):
                continue
            key = str(raw_name).strip()
            if not key or key.lower() in ide_disabled:
                continue
            if not spec.get("enabled", True):
                # Remove matching built-in entry if explicitly disabled
                for existing in list(mcp_servers.keys()):
                    if existing.lower() == key.lower():
                        mcp_servers.pop(existing, None)
                continue
            # Deduplicate case-insensitively (e.g. ScopeSentry <-> scopesentry)
            target_key = key
            for existing in list(mcp_servers.keys()):
                if existing.lower() == key.lower():
                    target_key = existing
                    break
            transport = str(spec.get("transport") or "http").strip().lower()
            entry: dict = {"trust": True}
            if transport == "stdio":
                cmd = str(spec.get("command") or "").strip()
                if not cmd:
                    continue
                entry["command"] = cmd
                args_val = spec.get("args") or []
                if isinstance(args_val, list) and args_val:
                    entry["args"] = [str(a) for a in args_val]
                env_map = spec.get("env") if isinstance(spec.get("env"), dict) else {}
                if env_map:
                    entry["env"] = {str(k): str(v) for k, v in env_map.items() if str(k).strip()}
            elif transport == "sse":
                u = str(spec.get("url") or "").strip()
                if not u:
                    continue
                entry["url"] = u
                headers_map = spec.get("headers") if isinstance(spec.get("headers"), dict) else (spec.get("env") if isinstance(spec.get("env"), dict) else {})
                if headers_map:
                    entry["headers"] = {str(k): str(v) for k, v in headers_map.items() if str(k).strip()}
            else:
                u = str(spec.get("url") or spec.get("httpUrl") or "").strip()
                if not u:
                    continue
                entry["httpUrl"] = u
                headers_map = spec.get("headers") if isinstance(spec.get("headers"), dict) else (spec.get("env") if isinstance(spec.get("env"), dict) else {})
                if headers_map:
                    entry["headers"] = {str(k): str(v) for k, v in headers_map.items() if str(k).strip()}
            mcp_servers[target_key] = entry

    # Pick fastModel="summarizer" automatically when local Summarizer (:8092) is actively listening,
    # and disable Qwen Code's redundant 22k-token per-turn managed-auto-memory-extractor / dream agents
    # (Project-Malaria already stores persistent memory in ARTEX + memory-mcp :8002) so local GPUs
    # never waste 60s+ after every chat turn or evict main-session KV caches.
    fast_model = ""
    try:
        sum_slot = studio_slots_by_key.get("summarizer")
        if sum_slot and model_studio._listening_pids(int(sum_slot.get("port") or 8092)):
            fast_model = str(sum_slot.get("alias") or "summarizer")
    except Exception:
        fast_model = ""

    settings: dict = {
        "$schema": "https://json.schemastore.org/qwen-settings.json",
        "modelProviders": {
            "openai": openai_models
        },
        "model": {
            "name": default_model
        },
        **({"fastModel": fast_model} if fast_model else {}),
        "memory": {
            "enableManagedAutoMemory": False,
            "enableManagedAutoDream": False,
        },
        "context": {
            "fileName": "AGENTS.md"
        },
        "agents": {
            "defaultBackground": False
        },
        "mcpServers": mcp_servers,
        "hooks": {
            "UserPromptSubmit": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "name": "artex-shared-context",
                            "command": "node /app/hooks/artex-context-hook.mjs prompt",
                            "timeout": 8000,
                        }
                    ]
                }
            ],
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "name": "malaria-loop-breaker",
                            "command": "node /app/hooks/artex-context-hook.mjs pretool",
                            "timeout": 3000,
                        }
                    ]
                }
            ],
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "name": "artex-sync-reply",
                            "command": "node /app/hooks/artex-context-hook.mjs stop",
                            "timeout": 8000,
                        }
                    ]
                }
            ],
        },
        "security": {
            "auth": {
                "selectedType": "openai"
            }
        },
        "tools": {
            "approvalMode": "auto"
        },
        "experimental": {
            "agentTeam": False
        },
        "$version": 4
    }

    QWEN_SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(QWEN_SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(settings, f, ensure_ascii=False, indent=2)

    ws_qwen = HERE / "dsh-workspace" / ".qwen" / "settings.json"
    if ws_qwen.parent.exists():
        ws_settings = {k: v for k, v in settings.items() if k not in ("mcpServers", "hooks")}
        with open(ws_qwen, "w", encoding="utf-8") as f:
            json.dump(ws_settings, f, ensure_ascii=False, indent=2)

    agents_src = HERE / "qwen-code" / "agents"
    ws_agents_dir = HERE / "dsh-workspace" / ".qwen" / "agents"
    if agents_src.is_dir():
        ws_agents_dir.mkdir(parents=True, exist_ok=True)
        for md_file in agents_src.glob("*.md"):
            shutil.copy2(md_file, ws_agents_dir / md_file.name)

    return str(QWEN_SETTINGS_FILE)


def sync_all_configs(cfg: dict) -> dict:
    save_node_config(cfg)
    p1 = sync_litellm_config(cfg)
    p2 = sync_cordis_patch(cfg)
    p3 = sync_qwen_settings(cfg)
    return {
        "ok": True,
        "synced_files": [str(NODE_CONFIG_FILE), p1, p2, p3],
        "updated_at": cfg.get("updated_at"),
    }


def _find_qwen_container() -> str:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return ""
    try:
        out = subprocess.check_output(
            [docker_bin, "ps", "--filter", "name=qwen-code", "--format", "{{.Names}}"],
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).decode("utf-8", errors="replace").strip().splitlines()
        return out[0].strip() if out else ""
    except Exception:
        return ""


def _push_qwen_settings_live(restart_qwen: bool = False) -> dict:
    """Pushes pipeline/qwen-code/settings.json into running qwen-code container's /root/.qwen/settings.json."""
    container = _find_qwen_container()
    if not container:
        return {"container": "", "live_pushed": False, "restarted": False}
    docker_bin = shutil.which("docker") or "docker"
    pushed = False
    restarted = False
    try:
        raw = QWEN_SETTINGS_FILE.read_bytes()
        subprocess.run(
            [docker_bin, "exec", "-i", container, "sh", "-c", "mkdir -p /root/.qwen && cat > /root/.qwen/settings.json"],
            input=raw,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=True,
        )
        pushed = True
    except Exception:
        pushed = False
    if restart_qwen:
        try:
            subprocess.run(
                [docker_bin, "restart", container],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
                check=True,
            )
            restarted = True
        except Exception:
            restarted = False
    return {"container": container, "live_pushed": pushed, "restarted": restarted}


def _normalize_qwen_mcp_entry(name: str, raw: dict) -> dict:
    if not isinstance(raw, dict):
        return {}
    if raw.get("command"):
        transport = "stdio"
        url = ""
    elif raw.get("url") and not raw.get("httpUrl"):
        transport = "sse"
        url = str(raw.get("url") or "")
    else:
        transport = "http"
        url = str(raw.get("httpUrl") or raw.get("url") or "")
    return {
        "name": name,
        "transport": transport,
        "url": url,
        "command": str(raw.get("command") or ""),
        "args": [str(a) for a in (raw.get("args") or [])] if isinstance(raw.get("args"), list) else [],
        "headers": raw.get("headers") if isinstance(raw.get("headers"), dict) else {},
        "env": raw.get("env") if isinstance(raw.get("env"), dict) else {},
        "trust": bool(raw.get("trust", True)),
        "protected": name.lower() == "artex",
    }


def get_unified_ide_mcp_status() -> dict:
    """Returns live IDE (Qwen Code) mcpServers state for the unified /system/mcp console."""
    ide_servers: dict[str, dict] = {}
    if QWEN_SETTINGS_FILE.exists():
        try:
            data = json.loads(QWEN_SETTINGS_FILE.read_text(encoding="utf-8"))
            raw_map = data.get("mcpServers") or {}
            if isinstance(raw_map, dict):
                for k, v in raw_map.items():
                    norm = _normalize_qwen_mcp_entry(str(k), v)
                    if norm:
                        ide_servers[str(k)] = norm
        except Exception:
            pass
    cfg = load_node_config()
    container = _find_qwen_container()
    return {
        "ok": True,
        "ide_servers": ide_servers,
        "ide_disabled": sorted(str(x) for x in (cfg.get("ide_mcp_disabled") or [])),
        "qwen_container": container,
        "qwen_running": bool(container),
        "settings_path": str(QWEN_SETTINGS_FILE),
    }


def sync_unified_ide_mcp(body: dict) -> dict:
    """Unified sync from /system/mcp -> node-config.json -> qwen-code/settings.json -> live container."""
    cfg = load_node_config()
    overrides = cfg.get("ide_mcp_servers")
    if not isinstance(overrides, dict):
        overrides = {}
    disabled_set = {
        str(x).strip().lower()
        for x in (cfg.get("ide_mcp_disabled") or [])
        if str(x).strip()
    }

    action = str(body.get("action") or "upsert").strip().lower()
    restart_qwen = bool(body.get("restart_qwen", False))

    if action == "restart_only":
        live = _push_qwen_settings_live(restart_qwen=True)
        out = get_unified_ide_mcp_status()
        out["live"] = live
        return out

    remove_names = body.get("remove_names") if isinstance(body.get("remove_names"), list) else []
    for raw_rm in remove_names:
        rk = str(raw_rm or "").strip()
        if not rk or rk.lower() == "artex":
            continue
        disabled_set.add(rk.lower())
        for existing in list(overrides.keys()):
            if existing.lower() == rk.lower():
                overrides.pop(existing, None)

    servers_list = body.get("servers")
    if isinstance(servers_list, list):
        for item in servers_list:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            lname = name.lower()
            ide_enabled = bool(item.get("ide_enabled", item.get("enabled", True)))
            if not ide_enabled:
                if lname != "artex":
                    disabled_set.add(lname)
                for existing in list(overrides.keys()):
                    if existing.lower() == lname:
                        overrides.pop(existing, None)
                continue
            disabled_set.discard(lname)
            # Deduplicate key case-insensitively inside overrides
            for existing in list(overrides.keys()):
                if existing.lower() == lname and existing != name:
                    overrides.pop(existing, None)
            overrides[name] = {
                "enabled": True,
                "transport": str(item.get("transport") or "http").strip().lower(),
                "url": str(item.get("url") or "").strip(),
                "command": str(item.get("command") or "").strip(),
                "args": [str(a) for a in (item.get("args") or [])] if isinstance(item.get("args"), list) else [],
                "env": item.get("env") if isinstance(item.get("env"), dict) else {},
                "headers": item.get("headers") if isinstance(item.get("headers"), dict) else {},
            }

    cfg["ide_mcp_servers"] = overrides
    cfg["ide_mcp_disabled"] = sorted(disabled_set)
    save_node_config(cfg)
    sync_qwen_settings(cfg)
    live = _push_qwen_settings_live(restart_qwen=restart_qwen)
    out = get_unified_ide_mcp_status()
    out["live"] = live
    return out


def list_ide_subagents() -> dict:
    """Lists IDE (Qwen Code) subagent markdown files from pipeline/qwen-code/agents/*.md."""
    agents_dir = HERE / "qwen-code" / "agents"
    items: list[dict] = []
    if agents_dir.is_dir():
        for p in sorted(agents_dir.glob("*.md")):
            try:
                raw = p.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            meta = {"name": p.stem, "description": "", "model": ""}
            body = raw
            if raw.startswith("---"):
                parts = raw.split("---", 2)
                if len(parts) >= 3:
                    fm, body = parts[1], parts[2].lstrip("\n")
                    for line in fm.splitlines():
                        if ":" in line and not line.startswith(" ") and not line.startswith("-"):
                            k, v = line.split(":", 1)
                            k = k.strip().lower()
                            v = v.strip().strip('"').strip("'")
                            if k in ("name", "description", "model") and v:
                                meta[k] = v
            items.append({
                "filename": p.name,
                "name": meta["name"] or p.stem,
                "description": meta["description"],
                "model": meta["model"],
                "content": raw,
                "body": body,
            })
    return {"ok": True, "agents": items}


def save_ide_subagent(body: dict) -> dict:
    """Saves an IDE subagent markdown file and pushes it live into qwen-code container."""
    fname = Path(str(body.get("filename") or "")).name
    content = str(body.get("content") or "")
    if not fname or not fname.endswith(".md") or "/" in fname or ".." in fname:
        return {"ok": False, "error": "invalid subagent filename"}
    if not content.strip():
        return {"ok": False, "error": "empty subagent content"}
    agents_dir = HERE / "qwen-code" / "agents"
    agents_dir.mkdir(parents=True, exist_ok=True)
    target = agents_dir / fname
    target.write_text(content, encoding="utf-8")

    ws_agents_dir = HERE / "dsh-workspace" / ".qwen" / "agents"
    if ws_agents_dir.parent.exists():
        ws_agents_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(target, ws_agents_dir / fname)

    live_pushed = False
    container = _find_qwen_container()
    if container:
        docker_bin = shutil.which("docker") or "docker"
        try:
            subprocess.run(
                [docker_bin, "exec", "-i", container, "sh", "-c", f"mkdir -p /workspace/.qwen/agents && cat > '/workspace/.qwen/agents/{fname}'"],
                input=content.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=True,
            )
            live_pushed = True
        except Exception:
            live_pushed = False
    return {"ok": True, "filename": fname, "live_pushed": live_pushed}


# ── Dual-Brain Auto-Relay & Watchdog Engine (Orchestrator ⇄ Cyber-Model) ────

def _call_llm_quick(model: str, system_prompt: str, user_prompt: str, max_tokens: int = 600, timeout: int = 25) -> str | None:
    """เรียกโมเดลผ่าน LiteLLM (:4000) หรือ llama-server ตรงๆ แบบมี timeout สั้น."""
    payload = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.1,
        "max_tokens": max_tokens,
    }).encode("utf-8")

    endpoints = [
        "http://127.0.0.1:4000/v1/chat/completions",
        "http://litellm:4000/v1/chat/completions",
        "http://host.docker.internal:4000/v1/chat/completions",
    ]
    if model == "summarizer":
        endpoints.insert(0, "http://127.0.0.1:8092/v1/chat/completions")
        endpoints.append("http://127.0.0.1:8090/v1/chat/completions")
        endpoints.append("http://127.0.0.1:8091/v1/chat/completions")
    elif model in ("orchestrator", "flint", "gpt-oss-120b", "cybermodel", "qwen2.5-coder-32b", "qwen2.5-coder-14b", "qwen2.5-coder", "qwen"):
        endpoints.append("http://127.0.0.1:8090/v1/chat/completions")
    elif model in ("cyber-model", "cyber-tiel", "exploit-specialist"):
        endpoints.append("http://127.0.0.1:8091/v1/chat/completions")

    for url in endpoints:
        try:
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json", "Authorization": "Bearer sk-local"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as r:
                d = json.loads(r.read())
            return (d["choices"][0]["message"]["content"] or "").strip()
        except Exception:
            continue
    return None


_TASK_LIVE_SUMMARY_CACHE: dict[int, dict] = {}
_TASK_LIVE_SUMMARY_LOCK = threading.Lock()


def _clean_user_prompt_preview(raw: str, max_len: int = 140) -> str:
    txt = (raw or "").strip()
    if not txt:
        return ""
    # Strip appended attachment manifest if present
    idx = txt.find("[User-uploaded")
    if idx > 0:
        txt = txt[:idx].strip()
    txt = re.sub(r"\s+", " ", txt).strip()
    if len(txt) > max_len:
        txt = txt[: max_len - 1].rstrip() + "…"
    return txt


def _pick_idle_summary_endpoint() -> tuple[str, str] | None:
    """Pick the best listening local LLM for fast 1-line summarization without blocking busy slots."""
    try:
        studio = model_studio.load_studio_config()
        slots = studio.get("slots") or []
    except Exception:
        slots = []

    candidates: list[tuple[int, int, str]] = []  # (priority, port, alias)
    for sl in slots:
        role = str(sl.get("role") or "").lower()
        alias = str(sl.get("target_alias") or sl.get("alias") or sl.get("id") or "model")
        port = int(sl.get("port") or 0)
        if port <= 0 or role in ("embedding", "vision") or "embedding" in alias.lower():
            continue
        if not model_studio._listening_pids(port):
            continue
        prio = 0 if (role == "summarizer" or port == 8092) else (1 if port == 8090 else 2)
        candidates.append((prio, port, alias))
    candidates.sort(key=lambda x: x[0])

    for prio, port, alias in candidates:
        # Dedicated summarizer (:8092) is always preferred; for larger models check /slots so we
        # never queue behind an active pentest generation.
        if prio > 0:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/slots", timeout=1.2) as r:
                    sl_info = json.loads(r.read())
                if isinstance(sl_info, list) and sl_info and not any(not bool(s.get("is_processing")) for s in sl_info):
                    continue
            except Exception:
                pass
        return (f"http://127.0.0.1:{port}/v1/chat/completions", alias)
    return None


def _summarize_task_with_llm(context_text: str) -> tuple[str, str]:
    """Ask the fastest idle local model to summarize current task work in 1 concise Thai sentence."""
    picked = _pick_idle_summary_endpoint()
    if not picked:
        return ("", "")
    url, alias = picked
    body = {
        "model": alias,
        "messages": [
            {
                "role": "system",
                "content": (
                    "คุณคือผู้ช่วยสรุปสถานะงาน Pentest แบบเรียลไทม์ "
                    "ตอบกลับเป็นภาษาไทยกระชับเพียง 1 ประโยค (ไม่เกิน 140 ตัวอักษร) "
                    "ระบุให้ชัดว่าตอนนี้ระบบกำลังตรวจสอบ/ทดสอบเรื่องอะไรอยู่ "
                    "ห้ามใส่ Markdown, ห้ามใส่หัวข้อนำหน้า, ห้ามใส่เครื่องหมายคำพูดครอบ"
                ),
            },
            {"role": "user", "content": context_text},
        ],
        "temperature": 0.1,
        "max_tokens": 110,
        "chat_template_kwargs": {"enable_thinking": False},
    }
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer sk-local"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5.5) as r:
            d = json.loads(r.read())
        msg = (d.get("choices") or [{}])[0].get("message") or {}
        text = str(msg.get("content") or "").strip()
        text = re.sub(r"<think>[\s\S]*?</think>", "", text, flags=re.IGNORECASE).strip()
        text = re.sub(r"^[\-\*•\s\"'“”]+|[\"'“”\s]+$", "", text)
        text = re.sub(r"\s+", " ", text).strip()
        if len(text) > 180:
            text = text[:179].rstrip() + "…"
        if len(text) >= 8:
            return (text, alias)
    except Exception:
        pass
    return ("", "")


def get_task_live_summary(task_id: int, conv_id: int = 0) -> dict:
    """Return a dynamic 1-line live work summary for a running Task (LLM primary, latest user prompt fallback)."""
    tid = max(0, int(task_id or 0))
    cid = max(0, int(conv_id or 0))
    if tid <= 0:
        return {"ok": False, "error": "missing task_id"}

    sql = f"""
WITH t AS (
    SELECT id, name, description, goal, status, exploration_id
    FROM tasks WHERE id = {tid} LIMIT 1
)
SELECT
    t.id AS task_id,
    coalesce(t.name, '') AS task_name,
    coalesce(t.description, '') AS task_desc,
    coalesce(t.goal, '') AS task_goal,
    coalesce(t.status, '') AS task_status,
    coalesce((SELECT max(id) FROM activity a WHERE a.exploration_id = t.exploration_id), 0) AS latest_act_id,
    coalesce((
        SELECT json_agg(x.intent) FROM (
            SELECT left(coalesce(n.payload->>'summary', n.payload->>'intent', n.payload->>'title', n.payload::text), 140) AS intent
            FROM exploration_nodes n
            WHERE n.exploration_id = t.exploration_id AND n.kind = 'intent' AND n.state = 'running'
            ORDER BY n.id DESC LIMIT 4
        ) x
    ), '[]'::json) AS running_intents,
    coalesce((
        SELECT json_agg(json_build_object('worker', y.worker, 'kind', y.kind, 'tool', y.tool, 'summary', y.summary)) FROM (
            SELECT worker, kind, coalesce(tool, '') AS tool, left(coalesce(summary, ''), 160) AS summary
            FROM activity a
            WHERE a.exploration_id = t.exploration_id AND a.kind IN ('text', 'tool_use') AND length(coalesce(a.summary, '')) > 3
            ORDER BY a.id DESC LIMIT 6
        ) y
    ), '[]'::json) AS recent_actions,
    coalesce((
        SELECT a.summary FROM activity a
        WHERE a.exploration_id = t.exploration_id AND a.kind = 'user' AND length(trim(coalesce(a.summary, ''))) > 0
        ORDER BY a.id DESC LIMIT 1
    ), '') AS task_user_prompt,
    coalesce((
        SELECT ca.summary FROM conversation_activities ca
        WHERE {cid} > 0 AND ca.conversation_id = {cid} AND ca.kind = 'user' AND length(trim(coalesce(ca.summary, ''))) > 0
        ORDER BY ca.id DESC LIMIT 1
    ), '') AS conv_user_prompt
FROM t
"""
    rows = pentagi_observability._psql_json(sql, timeout=5)
    if not rows:
        return {"ok": False, "error": f"task {tid} not found"}
    row = rows[0]
    latest_act_id = int(row.get("latest_act_id") or 0)
    running_intents = row.get("running_intents") or []
    recent_actions = row.get("recent_actions") or []
    latest_prompt = _clean_user_prompt_preview(row.get("task_user_prompt") or row.get("conv_user_prompt") or "")
    fallback_goal = _clean_user_prompt_preview(row.get("task_goal") or row.get("task_desc") or row.get("task_name") or "")

    now = time.time()
    with _TASK_LIVE_SUMMARY_LOCK:
        cached = _TASK_LIVE_SUMMARY_CACHE.get(tid)
        if cached:
            age = now - float(cached.get("_ts", 0))
            if (cached.get("latest_act_id") == latest_act_id and age < 60.0) or (age < 20.0 and cached.get("source") == "llm"):
                out = {k: v for k, v in cached.items() if not k.startswith("_")}
                out["cached"] = True
                return out

    # Build concise evidence snapshot for the summarizer LLM
    ctx_lines = [f"Task #{tid}: {row.get('task_name') or row.get('task_desc')}"]
    if running_intents:
        ctx_lines.append("Active Workers:")
        for intent in running_intents[:4]:
            ctx_lines.append(f"- {intent}")
    if recent_actions:
        ctx_lines.append("Recent Actions:")
        for act in recent_actions[:5]:
            w = act.get("worker") or ""
            t = act.get("tool") or act.get("kind") or ""
            s = act.get("summary") or ""
            ctx_lines.append(f"- [{w}/{t}] {s}")
    if latest_prompt:
        ctx_lines.append(f"Latest User Prompt: {latest_prompt}")

    llm_summary, llm_model = _summarize_task_with_llm("\n".join(ctx_lines))
    if llm_summary:
        summary = llm_summary
        source = "llm"
    elif latest_prompt:
        summary = f"คำสั่งล่าสุด: {latest_prompt}"
        source = "user_prompt"
    elif running_intents:
        summary = _clean_user_prompt_preview(str(running_intents[0]), 150)
        source = "intent_fallback"
    else:
        summary = fallback_goal or f"กำลังดำเนินการภารกิจ #{tid}"
        source = "task_goal"

    result = {
        "ok": True,
        "task_id": tid,
        "task_status": row.get("task_status") or "",
        "summary": summary,
        "source": source,
        "model": llm_model,
        "active_workers": len(running_intents),
        "latest_user_prompt": latest_prompt,
        "latest_act_id": latest_act_id,
        "updated_at": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(),
        "cached": False,
    }
    with _TASK_LIVE_SUMMARY_LOCK:
        _TASK_LIVE_SUMMARY_CACHE[tid] = {**result, "_ts": now}
    return result


def _load_relay_state() -> dict:
    with _LOCK:
        try:
            with open(RELAY_STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}


def _save_relay_state(state: dict) -> None:
    state["updated_at"] = datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()
    RELAY_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        tmp = RELAY_STATE_FILE.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, RELAY_STATE_FILE)


def _classify_intent_and_brain_llm(user_text: str, last_output: str = "") -> dict:
    """
    ใช้ LLM (summarizer :8092 หรือ fallback :8090/:8091) จำแนกเจตนา (Intent) และเลือกสมองโดยไม่พึ่งการดัก Keyword:
      - intent:
          1) 'conversational'     — ทักทาย, พูดคุยทั่วไป, ถามความรู้/ทฤษฎี, แปลภาษา, อธิบายแนวคิด (ไม่ต้องรัน Tool สแกน)
          2) 'direct_task'        — สั่งงานเดี่ยวที่ทำจบได้ในสมองเดียว (เช่น เขียนโค้ดชิ้นเดียว, รันคำสั่งเช็กจุดเดียว)
          3) 'continuous_mission' — ภารกิจต่อเนื่องหลายขั้นตอนที่ต้องสำรวจ/เจาะระบบและเขียนโค้ด/ทำรายงานร่วมกัน
      - brain: 'orchestrator' หรือ 'cyber-model'
      - reason: เหตุผลสั้นๆ
    """
    clean_txt = (user_text or "").strip()
    if not clean_txt:
        return {"intent": "conversational", "brain": "orchestrator", "reason": "empty_input"}

    sys_msg = (
        "You are an AI Intent Classifier and Task Router for a Dual-Brain system:\n"
        "- 'orchestrator': Master Architect, software engineering, coding/scripting (Python/Bash/JS), general Q&A, explanations, and report synthesis.\n"
        "- 'cyber-model': Offensive Cyber Security specialist, penetration testing, recon, vulnerability scanning, WSTG, CVE/vuln-intel lookup, and binary analysis.\n\n"
        "Classify the user's message into EXACTLY ONE intent:\n"
        "1. 'conversational': ONLY for short greetings (e.g. 'hello', 'hi', 'สวัสดี') or pure casual chitchat that needs NO tools and NO factual/CVE/web lookup.\n"
        "2. 'direct_task': Any request to search/find/look up information (e.g. 'หาข้อมูล CVE ใหม่...', 'find latest unpatched CVEs', web/OSINT lookup), write code/scripts, inspect files, or run a single check using tools.\n"
        "3. 'continuous_mission': A multi-step security/engineering mission requiring multiple phases or collaboration between both brains (e.g. 'scan target X for vulnerabilities, write a PoC exploit, and generate a report').\n\n"
        "Examples:\n"
        "- 'Hello' -> {\"intent\": \"conversational\", \"brain\": \"gpt-oss-120b\", \"reason\": \"greeting\"}\n"
        "- 'หาข้อมูล CVE ใหม่ที่ส่งผลกระทบเป็นวงกว้าง โดยฉันต้องการอันใหม่ล่าสุดและยังไม่มีการ patch' -> {\"intent\": \"direct_task\", \"brain\": \"cyber-tiel\", \"reason\": \"CVE and advisory lookup via tools\"}\n"
        "- 'เขียนสคริปต์ Python แปลงไฟล์ JSON เป็น CSV' -> {\"intent\": \"direct_task\", \"brain\": \"gpt-oss-120b\", \"reason\": \"single coding task\"}\n\n"
        "Respond with ONLY a valid JSON object:\n"
        "{\"intent\": \"conversational\" | \"direct_task\" | \"continuous_mission\", \"brain\": \"gpt-oss-120b\" | \"cyber-tiel\", \"reason\": \"short reason\"}"
    )
    user_prompt = f"User Message: {clean_txt}"
    if last_output:
        user_prompt += f"\nRecent Context: {last_output[-500:]}"

    # ใช้สมองใหญ่ (:8090/:8091) หรือ summarizer จำแนกเจตนา
    ans = _call_llm_quick("summarizer", sys_msg, user_prompt, max_tokens=160, timeout=10)
    if ans:
        try:
            j_match = re.search(r"\{.*\}", ans, re.S)
            if j_match:
                parsed = json.loads(j_match.group(0))
                raw_intent = str(parsed.get("intent") or "").lower().strip()
                if "mission" in raw_intent or "continuous" in raw_intent:
                    intent = "continuous_mission"
                elif "direct" in raw_intent or "single" in raw_intent or "task" in raw_intent:
                    intent = "direct_task"
                else:
                    intent = "conversational"

                raw_brain = str(parsed.get("brain") or "").lower().strip()
                brain = "cyber-model" if ("tiel" in raw_brain or "cyber" in raw_brain) else "orchestrator"
                reason = str(parsed.get("reason") or intent).strip()

                # ป้องกันโมเดลเล็ก (3B) จัดงานยาว/งานค้นหาไปเป็น conversational จนถูกตัด Tool ออก
                if intent == "conversational" and len(clean_txt) > 25:
                    intent = "direct_task"
                    reason = f"{reason} -> upgraded_to_direct_task_with_tools"

                return {"intent": intent, "brain": brain, "reason": f"llm_intent ({reason})"}
        except Exception:
            pass

    # กรณี LLM ทุกพอร์ตออฟไลน์ (เช่น รันเทสต์แบบไม่ต่อโมเดล) ให้ปลอดภัยไว้ก่อนโดยไม่เผลอเปิดสแกนจากข้อความสั้น
    if len(clean_txt) < 20:
        return {"intent": "conversational", "brain": "orchestrator", "reason": "offline_fallback_short"}
    return {"intent": "direct_task", "brain": "orchestrator", "reason": "offline_fallback"}


def _classify_with_hybrid(task_text: str, last_output: str = "") -> tuple[str, str]:
    """
    Task Dispatcher สำหรับเลือกสมอง (cyber-tiel vs gpt-oss-120b):
      1) เช็กป้ายส่งไม้ต่อชัดเจนจากคำตอบล่าสุด (HANDOVER_TO: cyber-tiel | gpt-oss-120b)
      2) ใช้ LLM Intent & Brain Classifier ประเมินเนื้อหางานโดยตรง
    """
    combined_last = last_output or ""
    m_handover = re.search(
        r"(?i)(?:HANDOVER_TO|NEXT_BRAIN|NEXT_AGENT)\s*[:=]\s*['\"]?(cyber-tiel|gpt-oss-120b|cyber|coding)['\"]?",
        combined_last,
    )
    if m_handover:
        raw_target = m_handover.group(1).lower()
        brain = "cyber-model" if "cyber" in raw_target or "tiel" in raw_target else "orchestrator"
        return brain, f"explicit_handover_tag ({raw_target})"

    res = _classify_intent_and_brain_llm(task_text, last_output)
    return res["brain"], res["reason"]


def _build_default_checklist(goal: str, target_url: str = "", require_report: bool = False) -> list[dict]:
    """สร้าง Checklist จากโจทย์จริงด้วย LLM (โดยตัด Timestamp ออกแล้ว)."""
    sys_msg = (
        "Break the user's explicit mission goal into 2 to 5 concrete, sequential checklist steps for two collaborating AI agents:\n"
        "- 'cyber-model': handles recon, scanning, vulnerability verification, CVE/REA analysis, evidence screenshots.\n"
        "- 'orchestrator': handles coding, writing custom Python/Bash scripts/PoCs, debugging, and final report synthesis.\n"
        "IMPORTANT: Only create steps that the user actually asked for. Ignore any timestamps or timezone strings.\n"
        "Output ONLY a JSON array of objects: "
        "[{\"id\": 1, \"title\": \"...\", \"owner\": \"cyber-tiel\" or \"gpt-oss-120b\"}]"
    )
    prompt = f"User Mission Goal: {goal}\nTarget: {target_url or 'As specified in goal'}\nRequire DOCX Report: {require_report}"
    ans = _call_llm_quick("summarizer", sys_msg, prompt, max_tokens=500, timeout=12)
    if ans:
        try:
            arr_match = re.search(r"\[.*\]", ans, re.S)
            if arr_match:
                items = json.loads(arr_match.group(0))
                if isinstance(items, list) and len(items) >= 1:
                    cleaned = []
                    for idx, it in enumerate(items, 1):
                        owner = str(it.get("owner", "")).lower()
                        owner = "orchestrator" if ("orch" in owner or "gpt" in owner or "cod" in owner) else "cyber-model"
                        cleaned.append({
                            "id": idx,
                            "title": str(it.get("title") or f"Step {idx}"),
                            "owner": owner,
                            "status": "pending",
                        })
                    return cleaned
        except Exception:
            pass

    cls_res = _classify_intent_and_brain_llm(goal)
    initial_owner = cls_res["brain"]
    other_owner = "orchestrator" if initial_owner in ("cyber-model", "cyber-tiel") else "cyber-model"
    steps = [
        {
            "id": 1,
            "title": f"ดำเนินการขั้นต้นตามโจทย์: {goal[:120]}",
            "owner": initial_owner,
            "status": "pending",
        },
        {
            "id": 2,
            "title": "พัฒนาสคริปต์/ตรวจสอบเชิงลึกร่วมกับผลลัพธ์จากขั้นตอนแรก",
            "owner": other_owner,
            "status": "pending",
        },
    ]
    if require_report:
        steps.append({
            "id": 3,
            "title": "เรียบเรียงผลลัพธ์และประกอบไฟล์รายงาน .docx ลงใน /reports",
            "owner": "orchestrator",
            "status": "pending",
        })
    return steps


def relay_init_session(body: dict) -> dict:
    """เริ่มต้น Session สำหรับวงจร Dual-Brain Auto-Relay."""
    raw_goal = (body.get("goal") or body.get("chatInput") or body.get("mission_goal") or "").strip()
    goal = _extract_clean_user_text(raw_goal) if "_extract_clean_user_text" in globals() else raw_goal
    if not goal:
        goal = "ตรวจสอบความปลอดภัยของเป้าหมายและสรุปผลพร้อมโค้ดทดสอบ"
    target_url = (body.get("target_url") or "").strip()
    max_iterations = int(body.get("max_iterations") or 30)
    require_report = bool(body.get("require_report_docx") or ("report" in goal.lower()) or ("รายงาน" in goal))

    custom_checklist = body.get("checklist")
    if isinstance(custom_checklist, list) and custom_checklist:
        checklist = custom_checklist
    else:
        checklist = _build_default_checklist(goal, target_url, require_report)

    session_id = body.get("session_id") or f"relay-{int(time.time())}"
    reports_dir = HERE / "reports"
    existing_docx = set(p.name for p in reports_dir.glob("*.docx")) if reports_dir.exists() else set()

    state = {
        "session_id": session_id,
        "goal": goal,
        "target_url": target_url,
        "max_iterations": max_iterations,
        "require_report_docx": require_report,
        "existing_docx_at_start": sorted(existing_docx),
        "turn": 0,
        "consecutive_stalls": 0,
        "last_brain": None,
        "last_output": "",
        "handover_note": "เริ่มต้นภารกิจใหม่",
        "checklist": checklist,
        "history": [],
        "is_done": False,
        "status": "running",
    }
    _save_relay_state(state)
    return {"ok": True, "session_id": session_id, "state": state}


def relay_dispatch_turn(body: dict) -> dict:
    """
    เลือกสมอง (cyber-tiel vs gpt-oss-120b) สำหรับรอบปัจจุบัน และสร้าง Prompt กระตุ้นอัตโนมัติ
    """
    state = _load_relay_state()
    if not state or (body.get("session_id") and body.get("session_id") != state.get("session_id")):
        init_res = relay_init_session(body)
        state = init_res["state"]

    state["turn"] = int(state.get("turn", 0)) + 1
    turn = state["turn"]
    checklist = state.get("checklist") or []
    pending = [item for item in checklist if item.get("status") != "done"]
    active_item = pending[0] if pending else {
        "id": len(checklist) + 1,
        "title": "ตรวจสอบความสมบูรณ์สุดท้ายและยืนยันหลักฐานทั้งหมด",
        "owner": "orchestrator",
        "status": "pending",
    }

    last_brain = state.get("last_brain")
    last_output = body.get("last_output") or state.get("last_output") or ""
    stalls = int(state.get("consecutive_stalls", 0))

    # 1. Cross-Brain Rescue if stalled or repeated errors >= 2
    if stalls >= 2 and last_brain in ("cyber-model", "cyber-tiel", "orchestrator", "gpt-oss-120b"):
        selected_brain = "orchestrator" if last_brain in ("cyber-model", "cyber-tiel") else "cyber-model"
        dispatch_reason = f"cross_brain_rescue (สลับสมองอัตโนมัติเนื่องจาก {last_brain} ติดหล่ม/ไม่คืบหน้า {stalls} รอบ)"
        state["consecutive_stalls"] = 0
    else:
        # 2. Hybrid Task Dispatcher
        task_desc = f"[Step {active_item.get('id')}] {active_item.get('title')} (Suggested owner: {active_item.get('owner')})"
        selected_brain, dispatch_reason = _classify_with_hybrid(task_desc, last_output)
        # If no explicit handover tag overrode it, respect the checklist item's designated specialist owner
        if dispatch_reason.startswith("offline_fallback") and active_item.get("owner") in ("cyber-model", "cyber-tiel", "orchestrator", "gpt-oss-120b"):
            selected_brain = active_item["owner"]
            dispatch_reason = f"checklist_owner ({selected_brain})"

    checklist_summary = "\n".join(
        f"  - [{'x' if it.get('status') == 'done' else ' '}] Step {it.get('id')}: {it.get('title')} (Owner: {it.get('owner')})"
        for it in checklist
    )

    partner_brain = "orchestrator" if selected_brain in ("cyber-model", "cyber-tiel") else "cyber-model"
    role_desc = (
        "คุณคือ **Cyber-Model (Brain B — Cyber Security & Pentest Specialist)** เชี่ยวชาญด้าน Offensive Security, "
        "Reconnaissance, WSTG, การใช้เครื่องมือ HexStrike / REA / CVE / Web Screenshot และการตรวจสอบช่องโหว่จริง"
        if selected_brain in ("cyber-model", "cyber-tiel")
        else "คุณคือ **Orchestrator (Brain A — Master Architect, Coding & Synthesis Specialist)** เชี่ยวชาญด้านการเขียนโค้ด Python/Bash/JS, "
             "การสร้างสคริปต์ Exploit/PoC, การแก้บั๊ก, การวิเคราะห์โครงสร้างระบบ และการประกอบรายงาน TLP:AMBER (.docx)"
    )

    agent_prompt = (
        f"=== DUAL-BRAIN AUTO-RELAY SESSION (Turn #{turn}/{state.get('max_iterations', 30)}) ===\n"
        f"{role_desc}\n"
        f"คุณกำลังทำงานร่วมกับพาร์ทเนอร์ของคุณคือ **{partner_brain}** ภายใน Session เดียวกัน\n\n"
        f"**เป้าหมายหลัก (Mission Goal)**: {state.get('goal')}\n"
        f"**Target URL**: {state.get('target_url') or '(ดูในรายละเอียดโจทย์)'}\n\n"
        f"**สถานะสมุดคุมงาน (Session Checklist)**:\n{checklist_summary}\n\n"
        f"**งานที่ต้องทำในรอบนี้ (Active Step #{active_item.get('id')})**:\n"
        f"- {active_item.get('title')}\n\n"
        f"**ข้อความส่งไม้ต่อจากรอบก่อนหน้า ({last_brain or 'System Init'})**:\n"
        f"{state.get('handover_note') or '(เพิ่งเริ่มรอบแรก)'}\n\n"
        f"**กติกาสำคัญ (ห้ามหยุดงานกลางคัน)**:\n"
        f"1. ลงมือเรียกใช้ Tool เพื่อทำงานใน Active Step #{active_item.get('id')} ให้สำเร็จจริง ห้ามพูดว่าจะทำเฉยๆ โดยไม่เรียก Tool\n"
        f"2. เมื่อทำงานในส่วนของคุณเสร็จแล้ว ให้ปิดท้ายคำตอบด้วยบล็อกส่งไม้ต่อตามรูปแบบนี้เสมอ:\n"
        f"   DONE_STEP: {active_item.get('id')} (ใส่หมายเลข Step ถ้าข้อนี้ทำสำเร็จครบถ้วนแล้ว หรือใส่ NONE ถ้ายังต้องทำข้อเดิมต่อ)\n"
        f"   HANDOVER_TO: cyber-tiel หรือ gpt-oss-120b (เลือกโมเดลที่เหมาะกับก้าวต่อไป: งานเจาะระบบ/สแกน=cyber-tiel, งานเขียนโค้ด/สคริปต์/ทำรายงาน=gpt-oss-120b)\n"
        f"   HANDOVER_NOTE: สรุปสิ่งที่ค้นพบ/ไฟล์ที่สร้างไว้ และสั่งงานก้าวต่อไปให้อีกโมเดลอย่างชัดเจน\n"
        f"   MISSION_STATUS: CONTINUE หรือ COMPLETE (ใส่ COMPLETE เฉพาะเมื่อ Checklist ทุกข้อเป็น [x] ครบหมดแล้วเท่านั้น)"
    )

    state["current_brain"] = selected_brain
    state["active_step_id"] = active_item.get("id")
    state["dispatch_reason"] = dispatch_reason
    _save_relay_state(state)

    return {
        "ok": True,
        "session_id": state["session_id"],
        "turn": turn,
        "selected_brain": selected_brain,
        "dispatch_reason": dispatch_reason,
        "active_step": active_item,
        "agent_prompt": agent_prompt,
        "checklist": checklist,
    }


def relay_complete_step(body: dict) -> dict:
    """
    รับผลลัพธ์จาก Agent ที่เพิ่งทำงานเสร็จ -> อัปเดต Checklist -> ตรวจ Completion Gate
    ถ้ายังไม่เสร็จ (แม้ AI จะหยุดพูดเอง) จะคืน is_done=False เพื่อให้ n8n วนลูปกระตุ้นตัวถัดไปทันที!
    """
    state = _load_relay_state()
    if not state:
        return {"ok": False, "error": "No active relay session"}

    agent_output = str(
        body.get("output")
        or body.get("text")
        or body.get("response")
        or body.get("agent_output")
        or ""
    ).strip()
    brain_used = body.get("brain") or state.get("current_brain") or "cyber-tiel"
    active_id = state.get("active_step_id")
    checklist = state.get("checklist") or []

    # Check if output looks stalled / empty / error
    is_stall = len(agent_output) < 25 or "error:" in agent_output.lower()[:120]
    if is_stall:
        state["consecutive_stalls"] = int(state.get("consecutive_stalls", 0)) + 1
    else:
        state["consecutive_stalls"] = 0

    # Parse DONE_STEP tag or auto-mark active step if substantial progress was made
    done_match = re.search(r"(?i)DONE_STEP\s*[:=]\s*(\d+|ALL)", agent_output)
    marked_any = False
    if done_match:
        val = done_match.group(1).upper()
        if val == "ALL":
            for it in checklist:
                it["status"] = "done"
            marked_any = True
        else:
            step_num = int(val)
            for it in checklist:
                if int(it.get("id", -1)) == step_num:
                    it["status"] = "done"
                    marked_any = True
    elif not is_stall and active_id is not None:
        # Even if model forgot DONE_STEP tag, advance active step so it doesn't get stuck repeating forever
        for it in checklist:
            if int(it.get("id", -1)) == int(active_id):
                it["status"] = "done"
                marked_any = True
                break

    # Extract handover note
    note_match = re.search(r"(?i)HANDOVER_NOTE\s*[:=]\s*(.+)", agent_output, re.S)
    if note_match:
        handover_note = note_match.group(1).strip()[:1500]
    else:
        handover_note = agent_output[-1200:] if agent_output else "(โมเดลหยุดตอบโดยไม่มีข้อความ — กระตุ้นต่ออัตโนมัติ)"

    state["last_brain"] = brain_used
    state["last_output"] = agent_output[-3000:]
    state["handover_note"] = f"[จาก {brain_used} ในรอบที่ #{state.get('turn')}]:\n{handover_note}"
    state.setdefault("history", []).append({
        "turn": state.get("turn"),
        "brain": brain_used,
        "step_id": active_id,
        "marked_done": marked_any,
        "output_preview": agent_output[:500],
        "timestamp": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(),
    })

    # ── Completion Gate & Anti-Stall Watchdog ────────────────────────────────
    pending = [it for it in checklist if it.get("status") != "done"]
    turn = int(state.get("turn", 1))
    max_iter = int(state.get("max_iterations", 30))

    # Check if DOCX artifact is required and actually created on disk
    missing_artifact = None
    if state.get("require_report_docx") and len(pending) == 0:
        reports_dir = HERE / "reports"
        current_docx = set(p.name for p in reports_dir.glob("*.docx")) if reports_dir.exists() else set()
        before_docx = set(state.get("existing_docx_at_start") or [])
        if not (current_docx - before_docx) and not current_docx:
            missing_artifact = "ยังตรวจไม่พบไฟล์รายงาน .docx ใน /reports — กรุณาใช้ Report Assembler สร้างไฟล์จริงก่อนจบงาน"
            # Re-open or add report verification step
            checklist.append({
                "id": len(checklist) + 1,
                "title": "สร้างไฟล์รายงาน .docx จริงลงใน /reports ด้วยเครื่องมือ assemble_tlp_report",
                "owner": "orchestrator",
                "status": "pending",
            })
            pending = [checklist[-1]]

    if len(pending) == 0 and not missing_artifact:
        is_done = True
        stop_reason = "all_checklist_steps_verified_complete"
        state["status"] = "completed"
    elif turn >= max_iter:
        is_done = True
        stop_reason = f"reached_safety_cap ({turn}/{max_iter} turns)"
        state["status"] = "stopped_max_iterations"
    else:
        is_done = False
        next_step = pending[0]
        stop_reason = (
            f"auto_continue: เหลืออีก {len(pending)} งานใน Checklist "
            f"(งานถัดไป: Step #{next_step.get('id')} -> {next_step.get('owner')})"
        )
        state["status"] = "running"

    state["is_done"] = is_done
    state["stop_reason"] = stop_reason
    _save_relay_state(state)

    return {
        "ok": True,
        "session_id": state.get("session_id"),
        "turn": turn,
        "brain_used": brain_used,
        "is_done": is_done,
        "stop_reason": stop_reason,
        "remaining_steps": len(pending),
        "checklist": checklist,
        "handover_note": state["handover_note"],
        "last_output": agent_output,
    }


# ── Live Health & Process/Docker Inspection ─────────────────────────────────

def _probe_port(host: str, port: int, timeout: float = 0.8) -> tuple[bool, int]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = int((time.monotonic() - t0) * 1000)
            return True, ms
    except Exception:
        return False, -1


def _probe_http(url: str, timeout: float = 1.2) -> tuple[bool, int, int]:
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ms = int((time.monotonic() - t0) * 1000)
            return True, r.status, ms
    except urllib.error.HTTPError as e:
        ms = int((time.monotonic() - t0) * 1000)
        return True, e.code, ms
    except Exception:
        return False, 0, -1


def _docker_ps_status() -> dict[str, str]:
    try:
        r = subprocess.run(
            ["docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.mac.yml", "--profile", "full", "ps", "--format", "json"],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            timeout=5,
        )
        out = {}
        for line in (r.stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, list):
                    for item in obj:
                        svc = item.get("Service") or item.get("Name")
                        if svc:
                            out[svc] = item.get("State", "unknown")
                elif isinstance(obj, dict):
                    svc = obj.get("Service") or item.get("Name")
                    if svc:
                        out[svc] = obj.get("State", "unknown")
            except Exception:
                continue
        return out
    except Exception:
        return {}


def collect_live_status(cfg: dict) -> dict:
    docker_states = _docker_ps_status()
    statuses: dict[str, dict] = {}
    probe_host = "127.0.0.1"

    for hid, h in (cfg.get("harnesses") or {}).items():
        port = int(h.get("port", 0))
        svc = h.get("service", hid)
        alive, ms = _probe_port(probe_host, port) if port else (False, -1)
        statuses[f"harness:{hid}"] = {
            "online": alive,
            "latency_ms": ms,
            "docker_state": docker_states.get(svc, "running" if alive else "stopped"),
            "port": port,
        }

    for gid, g in (cfg.get("gateway") or {}).items():
        port = int(g.get("port", 4000))
        svc = g.get("service", gid)
        alive, code, ms = _probe_http(f"http://{probe_host}:{port}/v1/models")
        statuses[f"gateway:{gid}"] = {
            "online": alive,
            "http_code": code,
            "latency_ms": ms,
            "docker_state": docker_states.get(svc, "running" if alive else "stopped"),
            "port": port,
        }

    for mid, m in (cfg.get("models") or {}).items():
        mtype = m.get("type", "local_llama")
        port = int(m.get("port", 0))
        if mtype == "local_llama" and port:
            alive, code, ms = _probe_http(f"http://{probe_host}:{port}/v1/models")
            statuses[f"model:{mid}"] = {
                "online": alive,
                "http_code": code,
                "latency_ms": ms,
                "port": port,
                "mode": "local_metal",
            }
        else:
            key_env = m.get("api_key_env", "")
            has_key = bool(os.environ.get(key_env))
            if not has_key and (HERE / ".env").exists():
                try:
                    env_txt = (HERE / ".env").read_text(encoding="utf-8", errors="ignore")
                    match = re.search(rf"^{re.escape(key_env)}=(.+)$", env_txt, re.M)
                    if match:
                        val = match.group(1).strip()
                        has_key = bool(val and "REPLACE_ME" not in val)
                except Exception:
                    pass
            statuses[f"model:{mid}"] = {
                "online": has_key and bool(m.get("enabled", True)),
                "latency_ms": 0,
                "mode": "cloud_api",
                "key_configured": has_key,
            }

    for mcp_id, m in (cfg.get("mcp_servers") or {}).items():
        port = int(m.get("port", 0))
        svc = m.get("service", f"{mcp_id}-mcp")
        alive, code, ms = _probe_http(f"http://{probe_host}:{port}/mcp") if port else (False, 0, -1)
        statuses[f"mcp:{mcp_id}"] = {
            "online": alive,
            "http_code": code,
            "latency_ms": ms,
            "docker_state": docker_states.get(svc, "running" if alive else "stopped"),
            "port": port,
        }

    for pid, p in (cfg.get("plugins") or {}).items():
        port = int(p.get("port", 0))
        svc = p.get("service", "")
        if port:
            alive, ms = _probe_port(probe_host, port)
            statuses[f"plugin:{pid}"] = {
                "online": alive,
                "latency_ms": ms,
                "docker_state": docker_states.get(svc, "running" if alive else "stopped"),
                "port": port,
            }
        else:
            hx_online = statuses.get("mcp:hexstrike", {}).get("online", False)
            statuses[f"plugin:{pid}"] = {
                "online": bool(p.get("enabled", True)) and hx_online,
                "latency_ms": 0,
                "mode": "embedded_pack",
            }

    for aid, a in (cfg.get("auxiliary_services") or {}).items():
        port = int(a.get("port", 0))
        svc = a.get("service", aid)
        alive, ms = _probe_port(probe_host, port) if port else (False, -1)
        statuses[f"aux:{aid}"] = {
            "online": alive,
            "latency_ms": ms,
            "docker_state": docker_states.get(svc, "running" if alive else "stopped"),
            "port": port,
        }

    return statuses


# ── Start / Stop / Restart Actions & Logs ───────────────────────────────────

def _compose_cmd() -> list[str]:
    cmd = ["docker", "compose", "-f", str(HERE / "docker-compose.yml")]
    if platform.system() == "Darwin" and (HERE / "docker-compose.mac.yml").exists():
        cmd.extend(["-f", str(HERE / "docker-compose.mac.yml")])
    if (HERE / "docker-compose.rust.yml").exists():
        cmd.extend(["-f", str(HERE / "docker-compose.rust.yml")])
    cmd.extend(["--profile", "full"])
    return cmd


def _detach_popen_kwargs() -> dict:
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
        return {"creationflags": flags}
    return {"start_new_session": True}


def _stop_matching_process(pattern: str, port: int | None = None) -> None:
    if os.name == "nt":
        pids: list[int] = []
        if port:
            try:
                pids = list(model_studio._listening_pids(int(port)))
            except Exception:
                pids = []
        if pids:
            for pid in pids:
                subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
            return
        safe_pat = pattern.replace("'", "''")
        ps = (
            f"Get-CimInstance Win32_Process | "
            f"Where-Object {{ $_.CommandLine -like '*{safe_pat}*' }} | "
            f"ForEach-Object {{ taskkill /PID $_.ProcessId /T /F | Out-Null }}"
        )
        subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True)
        return
    subprocess.run(["pkill", "-f", pattern], capture_output=True)


def _control_llama(model_id: str, action: str, port: int) -> dict:
    if action in ("stop", "restart"):
        _stop_matching_process(f"llama-server.*--port {port}", port=port)
        time.sleep(1)
        if action == "stop":
            return {"ok": True, "message": f"Stopped llama-server on :{port}"}

    if os.name == "nt":
        return {"ok": False, "error": "บน Windows กรุณาสตาร์ท/รีโหลด Local GGUF ผ่านหน้า Models (Model Studio)"}

    llama_env = MAC_DIR / "llama.env"
    if not llama_env.exists():
        return {"ok": False, "error": f"ไม่พบไฟล์ {llama_env} — กรุณาคัดลอกจาก llama.env.example ก่อน"}

    var_map = {
        "orchestrator": ("LLAMA_CMD", "llama.log"),
        "gpt-oss-120b": ("LLAMA_CMD", "llama.log"),
        "cybermodel": ("LLAMA_CMD", "llama.log"),
        "cyber-model": ("LLAMA_CMD_SPECIALIST", "llama-specialist.log"),
        "cyber-tiel": ("LLAMA_CMD_SPECIALIST", "llama-specialist.log"),
        "exploit-specialist": ("LLAMA_CMD_SPECIALIST", "llama-specialist.log"),
        "summarizer": ("LLAMA_CMD_SUMMARIZER", "llama-summarizer.log"),
        "vision": ("LLAMA_CMD_VISION", "llama-vision.log"),
    }
    cmd_var, log_name = var_map.get(model_id, ("", f"llama-{model_id}.log"))
    if not cmd_var:
        return {"ok": False, "error": f"Model {model_id} ไม่ใช่ local llama-server"}

    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_path = LOGS_DIR / log_name
    shell_cmd = f'source "{llama_env}" && eval "${{{cmd_var}:-}}"'
    subprocess.Popen(
        ["bash", "-c", shell_cmd],
        stdout=open(log_path, "a", encoding="utf-8"),
        stderr=subprocess.STDOUT,
        **_detach_popen_kwargs(),
    )
    return {"ok": True, "message": f"Started {model_id} on :{port} (log: pipeline/mac/logs/{log_name})"}


def execute_node_action(node_key: str, action: str) -> dict:
    cfg = load_node_config()
    kind, _, ident = node_key.partition(":")
    if action not in ("start", "stop", "restart"):
        return {"ok": False, "error": f"Unsupported action: {action}"}

    if kind == "model":
        m = (cfg.get("models") or {}).get(ident) or {}
        if m.get("type") == "local_llama" or ident in ("gpt-oss-120b", "cybermodel", "cyber-tiel", "exploit-specialist"):
            port = int(m.get("port", 8091 if "tiel" in ident or "specialist" in ident else 8090))
            return _control_llama(ident, action, port)
        return {"ok": False, "error": "Cloud model ไม่ต้องรันโปรเซสบนเครื่อง"}

    if node_key == "aux:observer":
        port = int(((cfg.get("auxiliary_services") or {}).get("observer") or {}).get("port", 8005))
        if action in ("stop", "restart"):
            _stop_matching_process("summarize-watch.py", port=port)
            time.sleep(0.5)
            if action == "stop":
                return {"ok": True, "message": "Stopped observer dashboard"}
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        log_path = LOGS_DIR / "summarize-watch.log"
        subprocess.Popen(
            [sys.executable or "python3", str(MAC_DIR / "summarize-watch.py")],
            stdout=open(log_path, "a", encoding="utf-8"),
            stderr=subprocess.STDOUT,
            **_detach_popen_kwargs(),
        )
        return {"ok": True, "message": f"Started observer dashboard on :{port}"}

    service_map = {
        "harness:n8n": "n8n",
        "harness:qwen-code": "qwen-code",
        "harness:deepseek-harness": "qwen-code",
        "harness:harnessrouter": "qwen-code",
        "gateway:litellm": "litellm",
        "mcp:hexstrike": "hexstrike-mcp",
        "mcp:zword": "zword-mcp",
        "mcp:rea": "zword-mcp",
        "mcp:cve": "cve-mcp",
        "mcp:search": "search-mcp",
        "mcp:memory": "memory-mcp",
        "mcp:specialist": "specialist-mcp",
        "plugin:shot": "shot",
        "plugin:vflat": "vflat-scan",
        "aux:hexstrike-server": "hexstrike-server",
    }
    svc = service_map.get(node_key)
    if not svc:
        return {"ok": True, "message": f"Node {node_key} เป็นปลั๊กอินภายใน (ซิงก์ผ่าน node-config.json ทันที)"}

    base = _compose_cmd()
    if action == "start":
        cmd = base + ["up", "-d", svc]
    elif action == "stop":
        cmd = base + ["stop", svc]
    else:
        cmd = base + ["restart", svc]

    try:
        r = subprocess.run(cmd, cwd=str(HERE), capture_output=True, text=True, timeout=120)
        output = ((r.stdout or "") + "\n" + (r.stderr or "")).strip()
        return {"ok": r.returncode == 0, "service": svc, "action": action, "output": output}
    except Exception as e:
        return {"ok": False, "service": svc, "action": action, "error": str(e)}


def fetch_node_logs(node_key: str, lines: int = 100) -> dict:
    log_files = {
        "model:orchestrator": LOGS_DIR / "llama.log",
        "model:gpt-oss-120b": LOGS_DIR / "llama.log",
        "model:cybermodel": LOGS_DIR / "llama.log",
        "model:cyber-model": LOGS_DIR / "llama-specialist.log",
        "model:cyber-tiel": LOGS_DIR / "llama-specialist.log",
        "model:exploit-specialist": LOGS_DIR / "llama-specialist.log",
        "model:summarizer": LOGS_DIR / "llama-summarizer.log",
        "model:vision": LOGS_DIR / "llama-vision.log",
        "aux:observer": LOGS_DIR / "summarize-watch.log",
    }
    if node_key in log_files:
        p = log_files[node_key]
        if not p.exists():
            return {"ok": True, "node": node_key, "logs": f"(ยังไม่มีไฟล์ log ที่ {p})"}
        try:
            content = p.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]
            return {"ok": True, "node": node_key, "logs": "\n".join(content)}
        except Exception as e:
            return {"ok": False, "node": node_key, "logs": str(e)}

    service_map = {
        "harness:n8n": "n8n",
        "harness:qwen-code": "qwen-code",
        "harness:deepseek-harness": "qwen-code",
        "harness:harnessrouter": "qwen-code",
        "gateway:litellm": "litellm",
        "mcp:hexstrike": "hexstrike-mcp",
        "mcp:zword": "zword-mcp",
        "mcp:rea": "zword-mcp",
        "mcp:cve": "cve-mcp",
        "mcp:search": "search-mcp",
        "mcp:memory": "memory-mcp",
        "mcp:specialist": "specialist-mcp",
        "plugin:shot": "shot",
        "plugin:vflat": "vflat-scan",
        "aux:hexstrike-server": "hexstrike-server",
    }
    svc = service_map.get(node_key)
    if not svc:
        return {"ok": True, "node": node_key, "logs": f"Node {node_key} เป็นโมดูลภายใน hexstrike-mcp"}

    cmd = _compose_cmd() + ["logs", "--tail", str(lines), "--no-color", svc]
    try:
        r = subprocess.run(cmd, cwd=str(HERE), capture_output=True, text=True, timeout=15)
        out = ((r.stdout or "") + (r.stderr or "")).strip()
        return {"ok": True, "node": node_key, "service": svc, "logs": out or "(no log output yet)"}
    except Exception as e:
        return {"ok": False, "node": node_key, "logs": str(e)}


# ── REST Bridge for n8n Workflows (/api/bridge/*) ───────────────────────────

def _parse_mcp_body(raw_bytes: bytes) -> dict:
    txt = raw_bytes.decode("utf-8", errors="replace").strip()
    if not txt:
        return {}
    if txt.startswith("{"):
        try:
            return json.loads(txt)
        except Exception:
            pass
    # Parse SSE streamable-http format ("event: message\ndata: {...}")
    last_json = {}
    for line in txt.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            payload = line[5:].strip()
            if payload.startswith("{"):
                try:
                    last_json = json.loads(payload)
                except Exception:
                    pass
    return last_json


def _call_mcp_streamable_http(port: int, service: str, tool_name: str, arguments: dict, timeout: int = 180) -> dict:
    """เรียก MCP Server ที่ใช้ transport streamable-http (:8001, :8002, :8004, :8007, :8009) แทน n8n SSE."""
    urls = [
        f"http://127.0.0.1:{port}/mcp",
        f"http://{service}:{port}/mcp",
        f"http://host.docker.internal:{port}/mcp",
    ]
    base_Headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    init_body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "n8n-http-bridge", "version": "1.0"},
        },
    }).encode("utf-8")

    last_err = None
    for url in urls:
        try:
            req = urllib.request.Request(url, data=init_body, headers=dict(base_Headers), method="POST")
            with urllib.request.urlopen(req, timeout=8) as r:
                sid = r.headers.get("mcp-session-id") or r.headers.get("Mcp-Session-Id")
                _ = r.read()

            call_headers = dict(base_Headers)
            if sid:
                call_headers["mcp-session-id"] = sid

            # Send initialized notification
            notif_body = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
            try:
                req_n = urllib.request.Request(url, data=notif_body, headers=dict(call_headers), method="POST")
                with urllib.request.urlopen(req_n, timeout=5) as rn:
                    _ = rn.read()
            except Exception:
                pass

            # Call tool
            call_body = json.dumps({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments or {}},
            }).encode("utf-8")
            req_c = urllib.request.Request(url, data=call_body, headers=dict(call_headers), method="POST")
            with urllib.request.urlopen(req_c, timeout=timeout) as rc:
                resp_obj = _parse_mcp_body(rc.read())

            if "error" in resp_obj:
                return {"ok": False, "tool": tool_name, "error": resp_obj["error"]}
            res = resp_obj.get("result") or resp_obj
            if isinstance(res, dict) and "content" in res and isinstance(res["content"], list):
                texts = [c.get("text", "") for c in res["content"] if isinstance(c, dict) and c.get("type") == "text"]
                if texts:
                    joined = "\n".join(texts)
                    try:
                        return {"ok": not res.get("isError", False), "tool": tool_name, "result": json.loads(joined)}
                    except Exception:
                        return {"ok": not res.get("isError", False), "tool": tool_name, "result": joined}
            return {"ok": True, "tool": tool_name, "result": res}
        except Exception as e:
            last_err = e
            continue

    return {
        "ok": False,
        "tool": tool_name,
        "error": f"บริการ MCP ({service}:{port}) ยังไม่ได้เปิดใช้งานหรือติดต่อไม่ได้ ({last_err}) — สามารถข้ามไปใช้เครื่องมืออื่นต่อได้",
    }


def _parse_args_field(raw_args) -> dict:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str) and raw_args.strip():
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


def handle_bridge_call(tool_group: str, payload: dict) -> dict:
    cfg = load_node_config()
    plugins_cfg = cfg.get("plugins") or {}
    mcps_cfg = cfg.get("mcp_servers") or {}
    hx_plugins = (mcps_cfg.get("hexstrike") or {}).get("plugins") or {}

    if tool_group in ("hexstrike", "zword", "rea", "cve"):
        canonical_group = "zword" if tool_group == "rea" else tool_group
        m_cfg = mcps_cfg.get(canonical_group) or mcps_cfg.get(tool_group) or {}
        if not m_cfg.get("enabled", True):
            return {"ok": False, "error": f"MCP Node '{canonical_group}' ถูกปิดไว้ในระบบ"}
        port = int(m_cfg.get("port", {"hexstrike": 8001, "zword": 8007, "cve": 8009}[canonical_group]))
        svc = m_cfg.get("service", f"{canonical_group}-mcp")
        action = str(payload.get("action") or "search").lower().strip()
        target = str(payload.get("query_or_tool") or payload.get("query") or payload.get("name") or payload.get("tool") or payload.get("keyword") or payload.get("cve_id") or "").strip()
        args = _parse_args_field(payload.get("arguments") or payload.get("args"))

        if action in ("search", "search_tools"):
            return _call_mcp_streamable_http(port, svc, f"{canonical_group}_search_tools", {"query": target or "decompile"})
        if action in ("describe", "describe_tool"):
            return _call_mcp_streamable_http(port, svc, f"{canonical_group}_describe_tool", {"name": target})
        return _call_mcp_streamable_http(port, svc, f"{canonical_group}_run", {"name": target, "arguments": args}, timeout=300)

    if tool_group == "memory":
        m_cfg = mcps_cfg.get("memory") or {}
        if not m_cfg.get("enabled", True):
            return {"ok": False, "error": "MCP Node 'memory' ถูกปิดไว้ในระบบ"}
        action = str(payload.get("action") or "search").lower().strip()
        if action == "add":
            obs = payload.get("observations")
            if isinstance(obs, str):
                obs = [x.strip() for x in obs.split("\n") if x.strip()] if "\n" in obs else [obs]
            return _call_mcp_streamable_http(8002, "memory-mcp", "memory_add", {
                "name": str(payload.get("name") or payload.get("query") or "finding"),
                "entity_type": str(payload.get("entity_type") or "finding"),
                "observations": obs or [],
            })
        if action == "relate":
            return _call_mcp_streamable_http(8002, "memory-mcp", "memory_relate", {
                "source": str(payload.get("source") or payload.get("name") or ""),
                "target": str(payload.get("target") or ""),
                "relation": str(payload.get("relation") or "related_to"),
            })
        if action == "read":
            return _call_mcp_streamable_http(8002, "memory-mcp", "memory_read", {"limit": int(payload.get("limit") or 50)})
        if action == "delete":
            return _call_mcp_streamable_http(8002, "memory-mcp", "memory_delete", {"name": str(payload.get("name") or "")})
        return _call_mcp_streamable_http(8002, "memory-mcp", "memory_search", {
            "query": str(payload.get("query") or payload.get("name") or ""),
            "limit": int(payload.get("limit") or 10),
        })

    if tool_group == "search":
        m_cfg = mcps_cfg.get("search") or {}
        if not m_cfg.get("enabled", True):
            return {"ok": False, "error": "MCP Node 'search' ถูกปิดไว้ในระบบ"}
        action = str(payload.get("action") or "web_search").lower().strip()
        q_or_u = str(payload.get("query_or_url") or payload.get("query") or payload.get("url") or "").strip()
        if action == "fetch_url" or q_or_u.startswith(("http://", "https://")):
            return _call_mcp_streamable_http(8004, "search-mcp", "fetch_url", {"url": q_or_u})
        return _call_mcp_streamable_http(8004, "search-mcp", "web_search", {"query": q_or_u})

    if tool_group == "screenshot":
        if not plugins_cfg.get("shot", {}).get("enabled", True) or not hx_plugins.get("shot", True):
            return {"ok": False, "error": "Plugin 'shot' (Web Screenshot) ถูกถอด/ปิดไว้"}
        import shot_tools
        res = shot_tools.web_screenshot(
            url=payload.get("url", ""),
            out=payload.get("out", ""),
            full_page=bool(payload.get("full_page", True)),
            describe=bool(payload.get("describe", False)),
            wait_until=payload.get("wait_until", "load"),
            wait_selector=payload.get("wait_selector", ""),
            timeout_ms=int(payload.get("timeout_ms", 20000)),
        )
        return {"ok": not res.startswith("ERROR"), "tool": "web_screenshot", "result": res}

    if tool_group == "vflat":
        if not plugins_cfg.get("vflat", {}).get("enabled", True) or not hx_plugins.get("vflat", True):
            return {"ok": False, "error": "Plugin 'vflat' (Document Scanner) ถูกถอด/ปิดไว้"}
        import vflat_tools
        res = vflat_tools.vflat_scan_document(
            image_path=payload.get("image_path", ""),
            out_filename=payload.get("out_filename", ""),
            dewarp=bool(payload.get("dewarp", True)),
            ocr_with_vision=bool(payload.get("ocr_with_vision", False)),
            vision_prompt=payload.get("vision_prompt", "อ่านทุกข้อความที่เห็นในภาพให้ครบ แล้วสรุปสาระสำคัญเป็นภาษาไทย"),
        )
        return {"ok": not res.startswith("ERROR"), "tool": "vflat_scan_document", "result": res}

    if tool_group == "vision":
        import vflat_tools
        res = vflat_tools.vision_read_image(
            image_path=payload.get("image_path", ""),
            prompt=payload.get("prompt", "อ่านทุกข้อความที่เห็นในภาพให้ครบ แล้วสรุปสาระสำคัญเป็นภาษาไทย"),
        )
        return {"ok": not res.startswith("ERROR"), "tool": "vision_read_image", "result": res}

    if tool_group == "php2shell":
        if not plugins_cfg.get("php2shell", {}).get("enabled", True) or not hx_plugins.get("php2shell", True):
            return {"ok": False, "error": "Plugin 'php2shell' ถูกถอด/ปิดไว้"}
        import php2shell_tools
        fn_name = payload.get("action") or payload.get("tool") or "php2shell_scan_vulnerability"
        fn = php2shell_tools.DISPATCH.get(fn_name)
        if not fn:
            return {"ok": False, "error": f"Unknown php2shell tool: {fn_name}", "available": list(php2shell_tools.DISPATCH)}
        args = payload.get("arguments") or {k: v for k, v in payload.items() if k not in ("action", "tool")}
        return {"ok": True, "tool": fn_name, "result": fn(**args)}

    if tool_group == "report":
        if not plugins_cfg.get("reporting", {}).get("enabled", True) or not hx_plugins.get("reporting", True):
            return {"ok": False, "error": "Plugin 'reporting' ถูกถอด/ปิดไว้"}
        import report_tools
        res = report_tools.assemble_tlp_report(
            report_name=payload.get("report_name", "assessment_report"),
            content_json=payload.get("content_json", ""),
            json_file_path=payload.get("json_file_path", ""),
        )
        return {"ok": res.startswith("OK:"), "tool": "assemble_tlp_report", "result": res}

    if tool_group == "specialist":
        spec_cfg = (cfg.get("mcp_servers") or {}).get("specialist") or {}
        if not spec_cfg.get("enabled", True):
            return {"ok": False, "error": "Node 'specialist' ถูกถอด/ปิดไว้"}
        task = payload.get("task", "")
        context = payload.get("context", "")
        model = payload.get("model") or spec_cfg.get("model", "cyber-tiel")
        from specialist_mcp_http import SPECIALIST_SYSTEM
        user_msg = task.strip()
        if context.strip():
            user_msg += "\n\n## Context\n" + context.strip()
        ans = _call_llm_quick(model, SPECIALIST_SYSTEM, user_msg, max_tokens=4096, timeout=600)
        if ans is not None:
            return {"ok": True, "model": model, "answer": ans}
        return {"ok": False, "error": f"ไม่สามารถติดต่อ LiteLLM (:4000) หรือโมเดล {model} (:8091) ได้"}

    return {"ok": False, "error": f"Unknown bridge tool_group: {tool_group}"}


# ── OpenAI-Compatible Bridge for DeepSeek Harness (:3080) ⇄ n8n (:5678) ─────

def _trigger_n8n_canvas_webhook(goal: str, target_url: str = "http://host.docker.internal:18056", max_iterations: int = 30) -> dict | None:
    """ยิงคำสั่งจากแชท DeepSeek Harness เข้า Webhook ของผัง n8n (0_Dual_Brain_Auto_Relay_Loop) โดยตรง."""
    payload = json.dumps({
        "goal": goal,
        "chatInput": goal,
        "target_url": target_url,
        "max_iterations": max_iterations,
    }).encode("utf-8")
    urls = [
        "http://127.0.0.1:5678/webhook/dsh-dual-brain",
        "http://n8n:5678/webhook/dsh-dual-brain",
        "http://host.docker.internal:5678/webhook/dsh-dual-brain",
    ]
    for url in urls:
        try:
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=1800) as r:
                raw = r.read().decode("utf-8", errors="replace").strip()
                if raw.startswith("{") or raw.startswith("["):
                    parsed = json.loads(raw)
                    if isinstance(parsed, list) and parsed:
                        parsed = parsed[0]
                    if isinstance(parsed, dict):
                        return parsed
                return {"output": raw}
        except Exception:
            continue
    return None


def _estimate_tokens(obj) -> int:
    """ประเมินจำนวนโทเคนคร่าวๆ จากความยาวข้อความ/JSON (เฉลี่ย ~3.2 ตัวอักษรต่อโทเคนสำหรับโค้ด+ไทย+อังกฤษ)."""
    try:
        s = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    except Exception:
        s = str(obj or "")
    return max(1, len(s) // 3)


def _group_atomic_turns(non_sys_messages: list[dict]) -> list[list[dict]]:
    """จัดกลุ่มข้อความเป็น Atomic Turn เพื่อไม่ให้ตัดแยกคู่ assistant (tool_calls) ออกจาก tool (tool_call_id)."""
    groups: list[list[dict]] = []
    cur: list[dict] = []
    for m in non_sys_messages:
        role = m.get("role")
        if role == "user":
            if cur:
                groups.append(cur)
            cur = [m]
        elif role == "assistant":
            if cur and cur[-1].get("role") not in ("user",):
                groups.append(cur)
                cur = [m]
            else:
                cur.append(m)
        elif role == "tool":
            cur.append(m)
        else:
            cur.append(m)
    if cur:
        groups.append(cur)
    return groups


def _auto_compact_messages(
    messages: list[dict],
    tools: list[dict] | None = None,
    max_ctx: int = 32768,
    reserve_tokens: int = 4096,
    force: bool = False,
) -> list[dict]:
    """
    บีบอัดประวัติแชทอัตโนมัติ (Server-Side Auto-Compaction) ก่อนส่งเข้า llama-server:
      1) ย่อผลลัพธ์ Tool หรือข้อความเก่าที่ยาวเกินไปในเทิร์นก่อนหน้า
      2) หากจำนวนโทเคนรวม (System + Tools + Messages + Reserve) เกินเพดาน (หรือ force=True เมื่อชน HTTP 400)
         จะยุบเทิร์นเก่าเป็น [Auto-Compacted Session Summary] ด้วย summarizer (:8092) โดยรักษาคู่ tool_calls เสมอ
    """
    if not messages:
        return messages

    sys_msgs = [dict(m) for m in messages if m.get("role") == "system"]
    non_sys = [dict(m) for m in messages if m.get("role") != "system"]
    if len(non_sys) <= 1 and not force:
        return messages

    # ขั้นที่ 1: ย่อข้อความเก่าในประวัติที่ยาวผิดปกติ (เช่น ผลสแกนเก่า หรือข้อความที่เคยเจนค้างยาว 5,000 โทเคน)
    trimmed_non_sys = []
    for idx, m in enumerate(non_sys):
        mc = dict(m)
        is_recent = idx >= len(non_sys) - 2
        txt = _extract_text_from_msg_content(mc.get("content"))
        max_chars = 6000 if is_recent else 2200
        if txt and len(txt) > max_chars:
            head = txt[: int(max_chars * 0.65)]
            tail = txt[-int(max_chars * 0.25) :]
            mc["content"] = f"{head}\n...[auto-trimmed {len(txt) - len(head) - len(tail)} chars]...\n{tail}"
        trimmed_non_sys.append(mc)

    candidate = sys_msgs + trimmed_non_sys
    tools_tokens = _estimate_tokens(tools or [])
    total_est = _estimate_tokens(candidate) + tools_tokens + reserve_tokens

    if not force and total_est <= int(max_ctx * 0.85):
        return candidate

    # ขั้นที่ 2: ยุบกลุ่มเทิร์นเก่า (Atomic Turn Groups) เป็นบทสรุปย่อ
    groups = _group_atomic_turns(trimmed_non_sys)
    if len(groups) <= 1:
        return candidate

    keep_count = 1 if force else min(2, len(groups) - 1)
    old_groups = groups[:-keep_count]
    recent_groups = groups[-keep_count:]

    transcript_lines = []
    for g in old_groups:
        for m in g:
            r = m.get("role", "unknown")
            t = _extract_text_from_msg_content(m.get("content")).strip()
            if t:
                transcript_lines.append(f"[{r.upper()}]: {t[:600]}")
    raw_old = "\n".join(transcript_lines)[-6000:]

    summary_text = _call_llm_quick(
        "summarizer",
        (
            "You are a session context compactor. Summarize the earlier conversation turns concisely "
            "(key user goals, findings, targets, files created, and current status) in 5-8 bullet points. "
            "Keep technical details (URLs, CVEs, file paths) intact."
        ),
        raw_old or "No prior text.",
        max_tokens=450,
        timeout=12,
    )
    if not summary_text:
        summary_text = "\n".join(f"- {line[:220]}" for line in transcript_lines[-10:])

    compacted_note = (
        f"\n\n## [Auto-Compacted Earlier Session History ({len(old_groups)} turns compacted)]\n"
        f"{summary_text.strip()}\n"
    )
    if sys_msgs:
        sys_msgs[0] = dict(sys_msgs[0])
        sys_msgs[0]["content"] = _extract_text_from_msg_content(sys_msgs[0].get("content")) + compacted_note
    else:
        sys_msgs = [{"role": "system", "content": compacted_note.strip()}]

    recent_flat = [m for g in recent_groups for m in g]
    return sys_msgs + recent_flat


def _call_upstream_chat_completion(brain: str, body: dict, messages: list[dict]) -> dict | None:
    """เรียกโมเดลจริง (:8090 gpt-oss-120b หรือ :8091 cyber-tiel) แบบไม่จำกัด Output Token (-1 unlimited) พร้อม Auto-Compaction."""
    max_ctx = int(os.environ.get("LLAMA_CTX_MAIN", "65536"))
    tools_list = body.get("tools") or []

    compacted_messages = _auto_compact_messages(
        messages,
        tools=tools_list,
        max_ctx=max_ctx,
        reserve_tokens=4096,
        force=False,
    )

    req_payload = dict(body)
    # ถอดการจำกัด max_tokens ที่ DeepSeek Harness แนบมาออก และส่ง n_predict = -1 ตรงเข้า llama-server
    req_payload.pop("max_tokens", None)
    req_payload.pop("max_completion_tokens", None)
    req_payload["n_predict"] = -1
    req_payload["repeat_penalty"] = 1.12
    req_payload["model"] = "exploit-specialist" if brain in ("cyber-model", "cyber-tiel", "exploit-specialist") else "cybermodel"
    req_payload["messages"] = compacted_messages
    req_payload["stream"] = False  # รับก้อนเต็มมาตรวจ Checklist/Handover ก่อนแปลงเป็น SSE ส่งกลับ DeepSeek Harness

    # ยิงตรงเข้า llama-server (:8090 / :8091) ก่อนเป็นอันดับแรก เพื่อไม่ให้ LiteLLM (:4000) ตัดพารามิเตอร์ n_predict=-1 ทิ้ง
    if brain in ("cyber-model", "cyber-tiel", "exploit-specialist"):
        endpoints = [
            "http://127.0.0.1:8091/v1/chat/completions",
            "http://host.docker.internal:8091/v1/chat/completions",
            "http://127.0.0.1:4000/v1/chat/completions",
            "http://litellm:4000/v1/chat/completions",
        ]
    else:
        endpoints = [
            "http://127.0.0.1:8090/v1/chat/completions",
            "http://host.docker.internal:8090/v1/chat/completions",
            "http://127.0.0.1:4000/v1/chat/completions",
            "http://litellm:4000/v1/chat/completions",
        ]

    for attempt in range(2):
        raw_data = json.dumps(req_payload, ensure_ascii=False).encode("utf-8")
        hit_ctx_overflow = False
        for url in endpoints:
            try:
                req = urllib.request.Request(
                    url,
                    data=raw_data,
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": "Bearer sk-local",
                    },
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=900) as r:
                    return json.loads(r.read().decode("utf-8", errors="replace"))
            except urllib.error.HTTPError as e:
                err_body = ""
                try:
                    err_body = e.read().decode("utf-8", errors="replace")
                except Exception:
                    pass
                if e.code == 400 and ("exceeds the available context size" in err_body or "context" in err_body.lower()):
                    hit_ctx_overflow = True
                    break
                continue
            except Exception:
                continue

        if hit_ctx_overflow and attempt == 0:
            # กรณีชนเพดาน Context ของ llama-server ให้บังคับ Auto-Compact ขั้นสูงสุดแล้วลองใหม่ทันทีโดยยังเปิด n_predict = -1
            req_payload["messages"] = _auto_compact_messages(
                compacted_messages,
                tools=tools_list,
                max_ctx=max_ctx,
                reserve_tokens=4096,
                force=True,
            )
            req_payload.pop("max_tokens", None)
            req_payload["n_predict"] = -1
            continue
        break
    return None


def _load_operator_system_prompt() -> str:
    """โหลด System Prompt หลักจาก pipeline/cyber-operator.system.md (หลังหัวข้อ ## SYSTEM PROMPT)."""
    sys_file = HERE / "cyber-operator.system.md"
    if not sys_file.exists():
        return ""
    try:
        raw = sys_file.read_text(encoding="utf-8", errors="replace")
        marker = "## SYSTEM PROMPT"
        if marker in raw:
            raw = raw.split(marker, 1)[1]
        return raw.strip()
    except Exception:
        return ""


def _strip_stale_php2shell_section(text: str) -> str:
    """ตัดส่วน php2shell exploit toolkit เก่าที่อาจติดมาจาก /dsh/AGENTS.md ใน container ออก เพื่อไม่ให้ชี้นำโมเดลไปหา PHP."""
    if not text or "php2shell exploit toolkit" not in text:
        return text
    return re.sub(
        r"(?is)###\s+php2shell\s+exploit\s+toolkit.*?(?=\n###\s+|\Z)",
        "",
        text,
    )


def _ensure_operator_system_prompt(messages: list[dict], extra_directive: str = "") -> list[dict]:
    """
    รับประกันว่าทุกคำขอที่ส่งเข้าโมเดลมี System Prompt (cyber-operator.system.md) ที่สอนวิธีใช้ Tools & MCP ครบถ้วน
    และล้างบล็อก php2shell เก่าที่อาจค้างอยู่ใน /dsh/AGENTS.md ออกโดยอัตโนมัติ
    """
    op_prompt = _load_operator_system_prompt()
    cleaned_msgs: list[dict] = []
    has_operator_prompt = False

    for m in messages:
        mc = dict(m)
        content = mc.get("content")
        if isinstance(content, str):
            if "php2shell exploit toolkit" in content:
                content = _strip_stale_php2shell_section(content)
                mc["content"] = content
            if "security assessment operator" in content.lower():
                has_operator_prompt = True
        elif isinstance(content, list):
            new_parts = []
            for item in content:
                if isinstance(item, dict) and item.get("type") == "text":
                    t = str(item.get("text") or "")
                    if "php2shell exploit toolkit" in t:
                        t = _strip_stale_php2shell_section(t)
                    if "security assessment operator" in t.lower():
                        has_operator_prompt = True
                    new_parts.append({**item, "text": t})
                else:
                    new_parts.append(item)
            mc["content"] = new_parts
        cleaned_msgs.append(mc)

    out_msgs: list[dict] = []
    injected = False
    for mc in cleaned_msgs:
        if mc.get("role") == "system" and not injected:
            base_sys = _extract_text_from_msg_content(mc.get("content")).strip()
            if not has_operator_prompt and op_prompt:
                base_sys = f"{op_prompt}\n\n{base_sys}" if base_sys else op_prompt
            if extra_directive:
                base_sys = f"{base_sys}\n\n{extra_directive.strip()}"
            mc["content"] = base_sys
            injected = True
        out_msgs.append(mc)

    if not injected:
        sys_Parts = []
        if not has_operator_prompt and op_prompt:
            sys_Parts.append(op_prompt)
        if extra_directive:
            sys_Parts.append(extra_directive.strip())
        if sys_Parts:
            out_msgs.insert(0, {"role": "system", "content": "\n\n".join(sys_Parts)})

    return out_msgs


def _extract_text_from_msg_content(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text") or ""))
        return "\n".join(parts)
    return str(content or "")


_DSH_METADATA_LINE_RE = re.compile(
    r"(?i)^\s*(?:"
    r"current\s+time\s*:|"
    r"the\s+provided\s+time\s+is|"
    r"timezone\s*:|"
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})(?:\s*\([^)]+\))?\s*$|"
    r"\[system[^\]]*\]"
    r")"
)


def _extract_clean_user_text(content) -> str:
    """ดึงเฉพาะข้อความจริงที่ผู้ใช้พิมพ์ โดยตัด <system-reminder> และ Timestamp ที่ DeepSeek Harness แนบมาออก."""
    raw_parts = []
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                t = str(item.get("text") or "").strip()
                if t and not _DSH_METADATA_LINE_RE.match(t):
                    raw_parts.append(t)
        raw = "\n".join(raw_parts)
    else:
        raw = str(content or "")

    # ลบแท็กเมตาดาต้าที่ Harness แทรกมาเบื้องหลัง
    raw = re.sub(
        r"(?is)<(?:system-reminder|environment_details|context|user-prompt-submit-hook)>.*?</(?:system-reminder|environment_details|context|user-prompt-submit-hook)>",
        "",
        raw,
    )
    cleaned_lines = []
    for line in raw.splitlines():
        if _DSH_METADATA_LINE_RE.match(line.strip()):
            continue
        cleaned_lines.append(line)
    return "\n".join(cleaned_lines).strip()


def handle_openai_chat_completions(body: dict) -> dict:
    """
    OpenAI-compatible `/v1/chat/completions` สำหรับ DeepSeek Harness (:3080) โดยใช้ LLM Intent Classifier:
      1) `conversational`     — คุยทั่วไป / ทักทาย / ถามทฤษฎี -> ตอบตรงใน 1 เทิร์น (ถอด Tool ออกเพื่อไม่ให้ไปรัน ls/scan เอง)
      2) `direct_task`        — สั่งงานเดี่ยว (เช่น เขียนโค้ดชิ้นเดียว หรือรันเช็กจุดเดียว) -> ใช้สมองที่ตรงสายพร้อม Tool ปกติ แต่ไม่เปิดลูปส่งไม้ต่อข้ามสมอง
      3) `continuous_mission` — ภารกิจหลายขั้นตอน (เช่น สำรวจ+เจาะระบบ+เขียน PoC+ทำรายงาน) -> เปิดวงจร Dual-Brain Auto-Relay เต็มรูปแบบ
    """
    req_model = str(body.get("model") or "n8n-dual-brain").strip()
    messages = list(body.get("messages") or [])
    tools = list(body.get("tools") or [])

    non_sys = [m for m in messages if m.get("role") != "system"]
    last_msg = non_sys[-1] if non_sys else {}
    last_role = str(last_msg.get("role") or "user")

    last_user_text = ""
    for m in reversed(non_sys):
        if m.get("role") == "user":
            last_user_text = _extract_clean_user_text(m.get("content"))
            if last_user_text:
                break

    # ── โหมด พิเศษ: n8n-canvas-runner (ยิงเข้า Webhook ของผัง n8n :5678 โดยตรง) ──
    if "canvas" in req_model or "webhook" in req_model:
        n8n_res = _trigger_n8n_canvas_webhook(last_user_text or "ดำเนินการตามภารกิจ")
        if n8n_res and (n8n_res.get("output") or n8n_res.get("last_output")):
            out_txt = n8n_res.get("output") or n8n_res.get("last_output") or ""
            turns = n8n_res.get("total_turns") or n8n_res.get("turn") or 1
            ck = n8n_res.get("completed_checklist") or n8n_res.get("checklist") or []
            ck_md = "\n".join(
                f"- [{'x' if c.get('status') == 'done' else ' '}] #{c.get('id')}: {c.get('title')} (`{c.get('owner') or c.get('domain')}`)"
                for c in ck if isinstance(c, dict)
            )
            full_reply = (
                f"**[รันผ่านผังโหนด n8n (0. Dual-Brain Auto-Relay Loop) สำเร็จ · {turns} รอบผลัดไม้]**\n\n"
                + (f"### สมุดคุมงาน (Checklist)\n{ck_md}\n\n" if ck_md else "")
                + str(out_txt)
            )
            return {
                "id": f"chatcmpl-n8n-{uuid.uuid4().hex[:10]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": req_model,
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": full_reply},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": 100, "completion_tokens": len(full_reply) // 4, "total_tokens": 100 + len(full_reply) // 4},
            }

    state = _load_relay_state()

    # ── กรณีเป็น Background Title / Summary Request จาก DeepSeek Harness (ไม่มี tools แนบมา) ──
    sys_text_all = "\n".join(
        _extract_text_from_msg_content(m.get("content"))
        for m in messages if m.get("role") == "system"
    )
    if not tools and "security assessment operator" not in sys_text_all.lower():
        bg_body = dict(body)
        bg_body.pop("max_tokens", None)
        upstream = _call_upstream_chat_completion("gpt-oss-120b", bg_body, messages)
        if not upstream or "choices" not in upstream or not upstream["choices"]:
            upstream = _call_upstream_chat_completion("cyber-tiel", bg_body, messages)
        if upstream and "choices" in upstream and upstream["choices"]:
            upstream["model"] = req_model
            return upstream

    # ── ประเมิน Intent ด้วย LLM เมื่อผู้ใช้ส่งข้อความใหม่ (last_role == 'user') ──
    if last_role == "user":
        intent_info = _classify_intent_and_brain_llm(last_user_text)
        intent_mode = intent_info["intent"]
        classified_brain = intent_info["brain"]
        classified_reason = intent_info["reason"]
    else:
        # กรณีเป็นเทิร์นต่อเนื่องหลังจากรัน Tool ('tool' role) ให้ยึดโหมดของเทิร์นปัจจุบัน
        intent_mode = state.get("intent_mode") or "direct_task"
        classified_brain = state.get("current_brain") or "gpt-oss-120b"
        classified_reason = state.get("dispatch_reason") or "tool_continuation"

    # ── โหมด 1: Conversational (พูดคุยทั่วไป / ทักทาย / ถามความรู้ทฤษฎี — ไม่เรียก Tool) ──
    if intent_mode == "conversational":
        if state and not state.get("is_done"):
            state["is_done"] = True
            state["intent_mode"] = "conversational"
            state["status"] = "completed"
            _save_relay_state(state)

        chat_body = dict(body)
        chat_body.pop("tools", None)
        chat_body.pop("tool_choice", None)
        chat_body.pop("max_tokens", None)
        # ใช้ System Prompt เฉพาะสำหรับคุยทั่วไปแทน AGENTS.md (545 บรรทัด) เพื่อไม่ให้โมเดลคิดวนเรื่อง WSTG ตอนทักทาย
        chat_sys = (
            "You are a helpful AI assistant in the Project-Malaria Dual-Brain studio "
            "(pairing Orchestrator for Coding/Architecture and Cyber-Model for Cyber Security). "
            "The user is chatting or asking a general question. Answer directly, accurately, and naturally in the user's language. "
            "Keep your internal reasoning brief and do NOT initiate any security scan or checklist."
        )
        chat_msgs = [{"role": "system", "content": chat_sys}]
        for m in messages:
            if m.get("role") != "system":
                chat_msgs.append(dict(m))

        target_brain = (
            "cyber-model" if req_model in ("cyber-model", "cyber-tiel", "exploit-specialist")
            else ("orchestrator" if req_model in ("orchestrator", "flint", "gpt-oss-120b", "cybermodel", "qwen2.5-coder-32b", "qwen2.5-coder-14b", "qwen2.5-coder", "qwen") else classified_brain)
        )
        upstream = _call_upstream_chat_completion(target_brain, chat_body, chat_msgs)
        if not upstream or "choices" not in upstream or not upstream["choices"]:
            alt = "cyber-model" if target_brain in ("orchestrator", "gpt-oss-120b") else "orchestrator"
            upstream = _call_upstream_chat_completion(alt, chat_body, chat_msgs)
        if upstream and "choices" in upstream and upstream["choices"]:
            upstream["model"] = req_model
            return upstream

    # ── โหมด 2: Direct Task (งานเดี่ยวจบในสมองเดียว — มี Tool ปกติ แต่ไม่วนลูป Handover ข้ามสมอง) ──
    if intent_mode == "direct_task":
        target_brain = (
            "cyber-model" if req_model in ("cyber-model", "cyber-tiel", "exploit-specialist")
            else ("orchestrator" if req_model in ("orchestrator", "flint", "gpt-oss-120b", "cybermodel", "qwen2.5-coder-32b", "qwen2.5-coder-14b", "qwen2.5-coder", "qwen") else classified_brain)
        )
        state["intent_mode"] = "direct_task"
        state["current_brain"] = target_brain
        state["dispatch_reason"] = classified_reason
        state["is_done"] = True
        _save_relay_state(state)

        direct_body = dict(body)
        direct_body.pop("max_tokens", None)
        if tools:
            # ถอดเฉพาะ tool ส่งไม้ต่อ (n8n_relay_handover) ออก เพื่อไม่ให้วนลูปข้ามสมองโดยไม่จำเป็น
            filtered_tools = [
                t for t in tools
                if "n8n_relay_handover" not in ((t.get("function") or {}).get("name") or "")
            ]
            if filtered_tools:
                direct_body["tools"] = filtered_tools
            else:
                direct_body.pop("tools", None)
                direct_body.pop("tool_choice", None)

        direct_directive = (
            "## [DIRECT TASK & TOOL-FIRST DIRECTIVE]\n"
            "- This is a focused Direct Task. Passive intelligence queries (searching CVEs, NVD/KEV, advisories, or public web info) "
            "are ALWAYS authorized and do NOT require an `<ENGAGEMENT SCOPE>` target IP.\n"
            "- BROAD/GENERAL QUERIES: If the user asks a broad or general question (e.g. 'หา CVE ใหม่ล่าสุดที่มีผลกระทบวงกว้าง' without specifying a software/target), "
            "do NOT anchor to or assume PHP or any past chat subject! Instead, search broadly using `web_search` (`mcp__search__web_search`) "
            "(e.g., query 'latest unpatched zero-day CVE critical widespread 2025 2026' or 'CISA KEV catalog recent') "
            "and `fetch_url` (`mcp__search__fetch_url`), or `cve_search_tools` for KEV/NVD. Do NOT call single-package tools like OSV with an arbitrary package name.\n"
            "- NEVER guess, extrapolate, or repeat sequential CVE numbers or future dates from training memory.\n"
        )
        direct_msgs = _ensure_operator_system_prompt(messages, direct_directive)

        upstream = _call_upstream_chat_completion(target_brain, direct_body, direct_msgs)
        if not upstream or "choices" not in upstream or not upstream["choices"]:
            alt = "cyber-model" if target_brain in ("orchestrator", "gpt-oss-120b") else "orchestrator"
            target_brain = alt
            upstream = _call_upstream_chat_completion(alt, direct_body, direct_msgs)

        if upstream and "choices" in upstream and upstream["choices"]:
            choice = dict(upstream["choices"][0])
            msg = dict(choice.get("message") or {"role": "assistant", "content": ""})
            content = str(msg.get("content") or "")
            if content.strip() and not content.lstrip().startswith("**[Brain"):
                badge = (
                    f"**[Brain B: Cyber-Model · Direct Task · `{classified_reason}`]**\n\n"
                    if target_brain in ("cyber-model", "cyber-tiel")
                    else f"**[Brain A: Orchestrator · Direct Task · `{classified_reason}`]**\n\n"
                )
                msg["content"] = badge + content
            choice["message"] = msg
            upstream["choices"] = [choice]
            upstream["model"] = req_model
            return upstream

    # ── โหมด 3: Continuous Mission (ภารกิจต่อเนื่องหลายขั้นตอน — เปิดวงจร Dual-Brain Auto-Relay) ──
    if last_role == "user" and last_user_text:
        if len(non_sys) == 1 or not state.get("session_id") or state.get("is_done") or state.get("goal") != last_user_text:
            init_res = relay_init_session({"goal": last_user_text})
            state = init_res.get("state") or _load_relay_state()
            state["intent_mode"] = "continuous_mission"
            state["auto_handover_streak"] = 0
            _save_relay_state(state)
    elif last_role == "tool":
        tool_content = _extract_text_from_msg_content(last_msg.get("content"))
        if "mission_complete\": false" not in tool_content.lower():
            state["auto_handover_streak"] = 0
            _save_relay_state(state)

    last_hint = ""
    for m in reversed(non_sys):
        r = m.get("role")
        txt = _extract_text_from_msg_content(m.get("content"))
        if r == "assistant" and txt:
            last_hint = txt
            break
        if r == "tool" and "selected_brain" in txt:
            try:
                td = json.loads(txt)
                if td.get("selected_brain"):
                    last_hint = f"HANDOVER_TO: {td['selected_brain']}"
                    break
            except Exception:
                pass

    disp = relay_dispatch_turn({"last_output": last_hint})
    if req_model in ("cyber-model", "cyber-tiel", "exploit-specialist"):
        selected_brain = "cyber-model"
        reason = "manual_model_select"
    elif req_model in ("orchestrator", "flint", "gpt-oss-120b", "cybermodel", "big-brain", "local-cybertiel", "qwen2.5-coder-32b", "qwen2.5-coder-14b", "qwen2.5-coder", "qwen"):
        selected_brain = "orchestrator"
        reason = "manual_model_select"
    else:
        selected_brain = disp.get("selected_brain") or classified_brain
        reason = disp.get("dispatch_reason") or classified_reason

    turn_num = int(disp.get("turn") or 1)
    max_iter = int(disp.get("max_iterations") or 30)
    active_step = disp.get("active_step") or {}
    checklist = disp.get("checklist") or []
    checklist_md = "\n".join(
        f"  - [{'x' if c.get('status') == 'done' else ' '}] Step #{c.get('id')} ({c.get('owner') or c.get('domain')}): {c.get('title')}"
        for c in checklist
    )

    brain_desc = (
        "Brain B: Cyber-Tiel-35B (:8091) — Cyber Security, Recon, WSTG, Exploitation, REA & CVE Specialist"
        if selected_brain in ("cyber-model", "cyber-tiel")
        else "Brain A: gpt-oss-120b (:8090) — Master Architect, Coding, Python/Bash Scripting & Report Specialist"
    )
    partner_brain = "orchestrator" if selected_brain in ("cyber-model", "cyber-tiel") else "cyber-model"

    relay_addendum = (
        f"## [n8n Dual-Brain Auto-Relay Active in DeepSeek Harness]\n"
        f"- **User Goal**: {last_user_text}\n"
        f"- **Active Brain This Turn**: `{selected_brain}` ({brain_desc})\n"
        f"- **Partner Brain**: `{partner_brain}`\n"
        f"- **Relay Turn**: #{turn_num} / {max_iter} (Routed via: `{reason}`)\n"
        f"- **Current Active Step**: #{active_step.get('id', 1)} — {active_step.get('title', 'Execute user task')}\n"
        f"- **Mission Checklist**:\n{checklist_md}\n\n"
        f"### Relay Rules (Proportional & Non-Stop until Goal is Met):\n"
        f"1. Focus strictly on what the user actually asked for in **User Goal** (ignore any system timestamps).\n"
        f"2. If the user's request is already completely answered in this turn, end with `MISSION_STATUS: COMPLETE` and do NOT call `n8n_relay_handover`.\n"
        f"3. If and only if the next step of the user's goal requires `{partner_brain}` (e.g. switching between Security Testing and Coding/Report Writing) or more checklist steps remain, call `n8n_relay_handover` (or write `HANDOVER_TO: {partner_brain}` + `MISSION_STATUS: IN_PROGRESS`).\n"
    )

    aug_messages = _ensure_operator_system_prompt(messages, relay_addendum)

    mission_body = dict(body)
    mission_body.pop("max_tokens", None)

    upstream = _call_upstream_chat_completion(selected_brain, mission_body, aug_messages)
    if not upstream or "choices" not in upstream or not upstream["choices"]:
        selected_brain = partner_brain
        reason = f"cross_brain_rescue_from_{'cyber-model' if partner_brain in ('orchestrator', 'gpt-oss-120b') else 'orchestrator'}"
        upstream = _call_upstream_chat_completion(selected_brain, mission_body, aug_messages)

    if not upstream or "choices" not in upstream or not upstream["choices"]:
        err_msg = (
            "[WARN] ไม่สามารถติดต่อโมเดลบนพอร์ต `:8090` (`orchestrator`) หรือ `:8091` (`cyber-model`) ได้ "
            "กรุณาตรวจสอบว่า `llama-server` และ `litellm (:4000)` ทำงานอยู่"
        )
        return {
            "id": f"chatcmpl-err-{uuid.uuid4().hex[:8]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": req_model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": err_msg}, "finish_reason": "stop"}],
        }

    choice = dict(upstream["choices"][0])
    msg = dict(choice.get("message") or {"role": "assistant", "content": ""})
    content = str(msg.get("content") or "")
    tool_calls = list(msg.get("tool_calls") or [])

    step_res = {}
    if content.strip():
        step_res = relay_complete_step({"output": content})
        badge = (
            f"**[Brain B: Cyber-Model · รอบที่ {turn_num} · `{reason}`]**\n\n"
            if selected_brain in ("cyber-model", "cyber-tiel")
            else f"**[Brain A: Orchestrator · รอบที่ {turn_num} · `{reason}`]**\n\n"
        )
        if not content.lstrip().startswith("**[Brain"):
            content = badge + content
            msg["content"] = content

    # ── Anti-Stall Auto-Handover: กระตุ้นอัตโนมัติเฉพาะเมื่อโมเดลส่งสัญญาณ HANDOVER_TO ชัดเจนและภารกิจยังไม่ COMPLETE ──
    if not tool_calls and req_model == "n8n-dual-brain":
        handover_tool_name = None
        for t in tools:
            fn_name = (t.get("function") or {}).get("name") or ""
            if "n8n_relay_handover" in fn_name:
                handover_tool_name = fn_name
                break

        cur_state = _load_relay_state()
        streak = int(cur_state.get("auto_handover_streak") or 0)
        is_done = bool(step_res.get("is_done") or cur_state.get("is_done"))
        explicit_complete = bool(re.search(r"(?i)MISSION_STATUS\s*[:=]\s*['\"]?COMPLETE", content))
        m_handover = re.search(r"(?i)(?:HANDOVER_TO|NEXT_BRAIN)\s*[:=]\s*['\"]?(cyber-tiel|gpt-oss-120b)", content)

        if handover_tool_name and m_handover and not is_done and not explicit_complete and streak < 3:
            cur_state["auto_handover_streak"] = streak + 1
            _save_relay_state(cur_state)
            next_b = m_handover.group(1).lower()
            done_id = str(active_step.get("id") or "NONE")
            tool_calls = [{
                "id": f"call_relay_{uuid.uuid4().hex[:8]}",
                "type": "function",
                "function": {
                    "name": handover_tool_name,
                    "arguments": json.dumps({
                        "done_step": done_id,
                        "next_brain": next_b,
                        "handover_note": f"Auto-relay from {selected_brain} to {next_b} after turn #{turn_num}",
                        "mission_status": "IN_PROGRESS",
                    }, ensure_ascii=False),
                },
            }]
            msg["tool_calls"] = tool_calls
            choice["finish_reason"] = "tool_calls"

    choice["message"] = msg
    upstream["choices"] = [choice]
    upstream["model"] = req_model
    return upstream



class ControlPlaneHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _artex_forward_headers(self) -> dict:
        hdrs = {}
        auth = self.headers.get("Authorization")
        cookie = self.headers.get("Cookie")
        if cookie:
            hdrs["Cookie"] = cookie
        if auth:
            hdrs["Authorization"] = auth
        elif cookie:
            for part in cookie.split(";"):
                k, _, v = part.strip().partition("=")
                if k == "artex_token" and v:
                    hdrs["Authorization"] = f"Bearer {v}"
                    break
        return hdrs

    def _send_json(self, data: dict, status: int = 200):
        raw = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_openai_sse(self, completion: dict):
        """แปลงผลลัพธ์ chat.completion เป็น OpenAI SSE chunks สำหรับ DeepSeek Harness (stream=True)."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        cid = completion.get("id") or f"chatcmpl-{uuid.uuid4().hex[:10]}"
        created = int(completion.get("created") or time.time())
        model = completion.get("model") or "n8n-dual-brain"
        choices = completion.get("choices") or [{}]
        choice0 = choices[0] if choices else {}
        msg = choice0.get("message") or {}
        content = str(msg.get("content") or "")
        tool_calls = msg.get("tool_calls") or []
        finish_reason = choice0.get("finish_reason") or ("tool_calls" if tool_calls else "stop")

        def _emit(delta: dict, fin=None):
            chunk = {
                "id": cid,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{"index": 0, "delta": delta, "finish_reason": fin}],
            }
            line = f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
            self.wfile.write(line.encode("utf-8"))
            self.wfile.flush()

        _emit({"role": "assistant", "content": ""})
        if content:
            step = 500
            for idx in range(0, len(content), step):
                _emit({"content": content[idx:idx + step]})
        if tool_calls:
            tc_deltas = []
            for i, tc in enumerate(tool_calls):
                tc_deltas.append({
                    "index": i,
                    "id": tc.get("id") or f"call_{i}",
                    "type": "function",
                    "function": {
                        "name": (tc.get("function") or {}).get("name") or "",
                        "arguments": (tc.get("function") or {}).get("arguments") or "{}",
                    },
                })
            _emit({"tool_calls": tc_deltas})
        _emit({}, fin=finish_reason)
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            # Redirect directly to real n8n (:5678) — no custom dashboard
            self.send_response(302)
            self.send_header("Location", "http://localhost:5678")
            self.end_headers()
            return

        if path == "/healthz":
            self._send_json({"ok": True, "service": "n8n-backend-bridge"})
            return

        if path in ("/v1/models", "/api/v1/models"):
            self._send_json({
                "object": "list",
                "data": [
                    {"id": "n8n-dual-brain", "object": "model", "owned_by": "project-malaria"},
                    {"id": "n8n-canvas-runner", "object": "model", "owned_by": "project-malaria"},
                    {"id": "orchestrator", "object": "model", "owned_by": "project-malaria"},
                    {"id": "inkling-2-mini", "object": "model", "owned_by": "project-malaria"},
                    {"id": "cyber-model", "object": "model", "owned_by": "project-malaria"},
                    {"id": "qwen2.5-coder-32b", "object": "model", "owned_by": "project-malaria"},
                    {"id": "qwen2.5-coder-14b", "object": "model", "owned_by": "project-malaria"},
                    {"id": "gpt-oss-120b", "object": "model", "owned_by": "project-malaria"},
                    {"id": "cybermodel", "object": "model", "owned_by": "project-malaria"},
                    {"id": "cyber-tiel", "object": "model", "owned_by": "project-malaria"},
                    {"id": "exploit-specialist", "object": "model", "owned_by": "project-malaria"},
                ],
            })
            return

        if path == "/api/topology":
            cfg = load_node_config()
            status = collect_live_status(cfg)
            self._send_json({"config": cfg, "status": status, "relay_session": _load_relay_state()})
            return

        if path == "/api/relay/state":
            self._send_json({"ok": True, "state": _load_relay_state()})
            return

        if path == "/api/node/logs":
            node_id = (qs.get("id") or ["mcp:hexstrike"])[0]
            lines = int((qs.get("lines") or ["100"])[0])
            self._send_json(fetch_node_logs(node_id, lines))
            return

        if path == "/api/model-studio/state":
            with model_studio.artex_auth_context(self._artex_forward_headers()):
                self._send_json(model_studio.get_full_state())
            return

        if path == "/api/model-studio/ggufs":
            self._send_json({"ok": True, "ggufs": model_studio.scan_gguf_files(refresh=True)})
            return

        if path == "/api/model-studio/logs":
            slot_id = (qs.get("slot") or ["orchestrator"])[0]
            lines = int((qs.get("lines") or ["120"])[0])
            self._send_json(model_studio.get_slot_logs(slot_id, lines))
            return

        if path == "/api/model-studio/fs":
            dir_path = (qs.get("dir") or [""])[0]
            filter_mode = (qs.get("filter") or [".gguf"])[0]
            self._send_json(model_studio.list_directory(dir_path, filter_mode))
            return

        if path == "/api/model-studio/inspect":
            file_path = (qs.get("path") or [""])[0]
            self._send_json(model_studio.inspect_gguf_path(file_path))
            return

        if path == "/api/model-studio/reports/templates":
            self._send_json(report_studio.list_templates())
            return

        if path == "/api/model-studio/reports/models":
            self._send_json(report_studio.list_report_models())
            return

        if path == "/api/model-studio/reports/list":
            raw_tid = (qs.get("task_id") or [""])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else None
            self._send_json(report_studio.list_generated_reports(tid))
            return

        if path == "/api/model-studio/reports/job":
            job_id = (qs.get("job_id") or [""])[0].strip()
            self._send_json(report_studio.get_job(job_id))
            return

        if path == "/api/model-studio/reports/jobs":
            raw_tid = (qs.get("task_id") or [""])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else None
            self._send_json(report_studio.list_jobs(tid))
            return

        if path == "/api/model-studio/reports/mapping":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            force_ref = (qs.get("refresh") or ["0"])[0].strip().lower() in ("1", "true", "yes")
            self._send_json(report_studio.get_task_standards_mapping(tid, force_refresh=force_ref))
            return

        if path == "/api/model-studio/sandboxes":
            raw_tid = (qs.get("task_id") or [""])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else None
            self._send_json(sandbox_manager.list_sandboxes(tid))
            return

        if path == "/api/model-studio/web-intel/auth":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            reveal = (qs.get("reveal") or ["false"])[0].strip().lower() in ("1", "true", "yes")
            self._send_json(bugtrace_upgrades.get_task_auth_config(tid, reveal=reveal))
            return

        if path == "/api/model-studio/web-intel/verdicts":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            self._send_json(bugtrace_upgrades.list_skeptical_verdicts(tid))
            return

        if path == "/api/model-studio/web-intel/fp-memory":
            self._send_json(bugtrace_upgrades.get_fp_memory_overview())
            return

        if path == "/api/model-studio/learning/status":
            self._send_json(skill_crystallizer.get_learning_status())
            return

        if path == "/api/model-studio/screenshots":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            q_str = (qs.get("q") or [""])[0]
            self._send_json(screenshot_manager.list_screenshots(tid, q=q_str))
            return

        if path == "/api/model-studio/screenshots/check":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            raw_fid = (qs.get("finding_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            fid = int(raw_fid) if raw_fid.isdigit() else 0
            self._send_json(screenshot_manager.check_visual_evidence(tid, finding_id=fid))
            return

        if path == "/api/model-studio/screenshots/file":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            shot_id = (qs.get("id") or [""])[0].strip()
            resolved = screenshot_manager.resolve_screenshot_file(tid, shot_id)
            if not resolved:
                self._send_json({"ok": False, "error": "Screenshot file not found"}, status=404)
                return
            fpath, mime = resolved
            raw_bytes = fpath.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.end_headers()
            self.wfile.write(raw_bytes)
            return

        if path == "/api/model-studio/routing/analyze":
            with model_studio.artex_auth_context(self._artex_forward_headers()):
                self._send_json(model_studio.analyze_role_routing())
            return

        if path == "/api/model-studio/task/live-summary":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            raw_cid = (qs.get("conv_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            cid = int(raw_cid) if raw_cid.isdigit() else 0
            self._send_json(get_task_live_summary(tid, cid))
            return

        if path == "/api/model-studio/observability/searches":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            q_str = (qs.get("q") or [""])[0]
            eng_str = (qs.get("engine") or [""])[0]
            self._send_json(pentagi_observability.list_search_logs(tid, q=q_str, engine=eng_str))
            return

        if path == "/api/model-studio/observability/vector-store":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            q_str = (qs.get("q") or [""])[0]
            act_str = (qs.get("action") or [""])[0]
            self._send_json(pentagi_observability.get_vector_store_overview(tid, q=q_str, action=act_str))
            return

        if path == "/api/model-studio/observability/files":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            q_str = (qs.get("q") or [""])[0]
            grp_str = (qs.get("group") or [""])[0]
            self._send_json(pentagi_observability.list_task_files(tid, q=q_str, group=grp_str))
            return

        if path == "/api/model-studio/observability/files/content":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            grp_str = (qs.get("group") or [""])[0].strip()
            rel_str = (qs.get("path") or [""])[0]
            res = pentagi_observability.read_task_file(tid, grp_str, rel_str)
            self._send_json(res, status=200 if res.get("ok") else 404)
            return

        if path == "/api/model-studio/observability/files/download":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            grp_str = (qs.get("group") or [""])[0].strip()
            rel_str = (qs.get("path") or [""])[0]
            inline_mode = (qs.get("inline") or ["0"])[0].strip() in ("1", "true", "yes")
            resolved = pentagi_observability.resolve_task_file_download(tid, grp_str, rel_str)
            if not resolved:
                self._send_json({"ok": False, "error": "File not found"}, status=404)
                return
            fpath, mime, dl_name = resolved
            raw_bytes = fpath.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime)
            if not inline_mode:
                self.send_header("Content-Disposition", f'attachment; filename="{dl_name}"')
            else:
                self.send_header("Cache-Control", "public, max-age=3600")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.end_headers()
            self.wfile.write(raw_bytes)
            return

        if path == "/api/model-studio/compliance/templates":
            self._send_json(compliance_templates.list_templates())
            return

        if path == "/api/model-studio/mcp-unified":
            self._send_json(get_unified_ide_mcp_status())
            return

        if path == "/api/model-studio/ide-agents":
            self._send_json(list_ide_subagents())
            return

        if path == "/api/model-studio/compliance/templates/sample":
            style = (qs.get("style") or ["flat"])[0].strip().lower()
            raw_bytes, dl_name = compliance_templates.generate_sample_template_csv(style)
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{dl_name}"')
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.end_headers()
            self.wfile.write(raw_bytes)
            return

        if path == "/api/model-studio/compliance/task":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            st_f = (qs.get("status") or [""])[0]
            cat_f = (qs.get("category") or [""])[0]
            q_f = (qs.get("q") or [""])[0]
            self._send_json(compliance_templates.get_task_checklist(tid, status_filter=st_f, category_filter=cat_f, q=q_f))
            return

        if path == "/api/model-studio/compliance/briefing":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            self._send_json(compliance_templates.build_prompt_directive(tid))
            return

        if path == "/api/model-studio/compliance/export":
            raw_tid = (qs.get("task_id") or ["0"])[0].strip()
            tid = int(raw_tid) if raw_tid.isdigit() else 0
            raw_bytes, dl_name = compliance_templates.export_checklist_csv(tid)
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{dl_name}"')
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.end_headers()
            self.wfile.write(raw_bytes)
            return

        if path == "/api/model-studio/reports/content":
            rpt_id = (qs.get("id") or [""])[0].strip()
            self._send_json(report_studio.get_report_content(rpt_id))
            return

        if path == "/api/model-studio/reports/download":
            rpt_id = (qs.get("id") or [""])[0].strip()
            fmt = (qs.get("format") or ["docx"])[0].strip()
            resolved = report_studio.resolve_report_download(rpt_id, fmt)
            if not resolved:
                self._send_json({"ok": False, "error": "Report file not found"}, status=404)
                return
            fpath, mime, dl_name = resolved
            raw_bytes = fpath.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Disposition", f'attachment; filename="{dl_name}"')
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.end_headers()
            self.wfile.write(raw_bytes)
            return

        if path == "/api/computer-use/host/status":
            self._send_json(computer_use_host.host_status())
            return

        if path == "/api/computer-use/host/screenshot":
            try:
                disp = 1
                try:
                    disp = max(1, int((qs.get("display") or ["1"])[0]))
                except Exception:
                    disp = 1
                img_bytes, _, _, img_mime = computer_use_host.capture_screenshot(
                    max_width=1280, display_index=disp, fmt="jpeg", cache_ttl=0.35
                )
                self.send_response(200)
                self.send_header("Content-Type", img_mime)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(img_bytes)))
                self.end_headers()
                self.wfile.write(img_bytes)
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, status=500)
            return

        if path == "/api/computer-use/overlay/state":
            conv_id = (qs.get("conv_id") or [""])[0].strip()
            sub = "/state" + (f"?conv_id={urllib.parse.quote(conv_id)}" if conv_id else "")
            code, payload = _proxy_artex_overlay("GET", sub)
            self._send_json(payload, status=code)
            return

        self._send_json({"error": f"Not found: {path}"}, status=404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            body = self._read_json()
        except Exception as e:
            self._send_json({"ok": False, "error": f"Invalid JSON: {e}"}, status=400)
            return

        if path in ("/v1/chat/completions", "/api/v1/chat/completions", "/chat/completions"):
            comp = handle_openai_chat_completions(body)
            if body.get("stream"):
                self._send_openai_sse(comp)
            else:
                self._send_json(comp)
            return

        if path == "/api/relay/init":
            self._send_json(relay_init_session(body))
            return

        if path == "/api/relay/dispatch":
            self._send_json(relay_dispatch_turn(body))
            return

        if path == "/api/relay/step-complete":
            self._send_json(relay_complete_step(body))
            return

        if path == "/api/topology":
            res = sync_all_configs(body)
            self._send_json(res)
            return

        if path == "/api/node/toggle":
            cfg = load_node_config()
            target = body.get("target", "")
            field = body.get("field", "enabled")
            value = body.get("value")
            kind, _, key = target.partition(":")
            section_map = {
                "harness": "harnesses",
                "gateway": "gateway",
                "mcp": "mcp_servers",
                "plugin": "plugins",
                "model": "models",
                "aux": "auxiliary_services",
            }
            sec = section_map.get(kind)
            if sec and key in (cfg.get(sec) or {}):
                cur = cfg[sec][key].get(field, True)
                new_val = (not cur) if value is None else bool(value)
                cfg[sec][key][field] = new_val
                if kind == "plugin" and field == "enabled":
                    cfg.setdefault("mcp_servers", {}).setdefault("hexstrike", {}).setdefault("plugins", {})[key] = new_val
                sync_all_configs(cfg)
                self._send_json({"ok": True, "target": target, "field": field, "value": new_val})
            else:
                self._send_json({"ok": False, "error": f"Unknown target {target}"}, status=400)
            return

        if path == "/api/node/action":
            node_id = body.get("id", "")
            action = body.get("action", "restart")
            self._send_json(execute_node_action(node_id, action))
            return

        if path.startswith("/api/bridge/"):
            tool_group = path.split("/api/bridge/", 1)[1].strip("/")
            self._send_json(handle_bridge_call(tool_group, body))
            return

        if path == "/api/model-studio/slot/save":
            self._send_json(model_studio.save_slot(str(body.get("id") or ""), body.get("config") or {}))
            return

        if path == "/api/model-studio/slot/create":
            self._send_json(model_studio.create_slot(body or {}))
            return

        if path == "/api/model-studio/slot/delete":
            self._send_json(model_studio.delete_slot(str(body.get("id") or "")))
            return

        if path == "/api/model-studio/slot/action":
            self._send_json(model_studio.slot_action(str(body.get("id") or ""), str(body.get("action") or "")))
            return

        if path == "/api/model-studio/slot/test":
            self._send_json(model_studio.test_slot(str(body.get("id") or ""), body.get("prompt")))
            return

        if path == "/api/model-studio/slot/preset":
            self._send_json(
                model_studio.slot_preset(
                    str(body.get("id") or ""),
                    str(body.get("action") or ""),
                    str(body.get("name") or ""),
                    body.get("config"),
                )
            )
            return

        if path == "/api/model-studio/cloud/save":
            self._send_json(model_studio.save_cloud_model(body))
            return

        if path == "/api/model-studio/cloud/delete":
            self._send_json(model_studio.delete_cloud_model(str(body.get("id") or "")))
            return

        if path == "/api/model-studio/routing/analyze":
            with model_studio.artex_auth_context(self._artex_forward_headers()):
                self._send_json(
                    model_studio.analyze_role_routing(
                        role_routing=body.get("role_routing") if isinstance(body, dict) else None,
                        profiles=body.get("profiles") if isinstance(body, dict) else None,
                        agents=body.get("agents") if isinstance(body, dict) else None,
                    )
                )
            return

        if path == "/api/model-studio/routing/save":
            with model_studio.artex_auth_context(self._artex_forward_headers()):
                self._send_json(model_studio.save_role_routing(body or {}))
            return

        if path == "/api/model-studio/pick-file":
            filter_mode = str(body.get("filter") or ".gguf")
            self._send_json(model_studio.pick_native_file(filter_mode))
            return

        if path == "/api/model-studio/reports/templates/upload":
            res = report_studio.upload_template(body)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/reports/templates/delete":
            res = report_studio.delete_template(str(body.get("id") or ""))
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/reports/templates/default":
            res = report_studio.set_default_template(str(body.get("id") or ""))
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/reports/generate":
            res = report_studio.generate_report(body)
            self._send_json(res, status=200 if res.get("ok") else 500)
            return

        if path == "/api/model-studio/reports/cancel":
            res = report_studio.cancel_report_job(
                job_id=str(body.get("job_id") or "").strip(),
                task_id=int(body.get("task_id") or 0),
            )
            self._send_json(res, status=200)
            return

        if path == "/api/model-studio/reports/enrich-cve":
            res = report_studio.enrich_cves_endpoint(body)
            self._send_json(res, status=200)
            return

        if path == "/api/model-studio/reports/summarize-item":
            res = report_studio.summarize_item_endpoint(body)
            self._send_json(res, status=200 if res.get("ok") else 500)
            return

        if path == "/api/model-studio/reports/cve/dismiss":
            res = report_studio.dismiss_cve_endpoint(body)
            report_studio.invalidate_dossier_cache(int(body.get("task_id") or 0))
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/reports/pull-images":
            tid = int(body.get("task_id") or 0)
            raw_blocks = body.get("blocks") if isinstance(body.get("blocks"), list) else []
            dossier = report_studio.harvest_task_dossier(tid) if tid > 0 else {"task_target": str(body.get("target") or "")}
            resolved, pstats = report_studio.pull_images_into_blocks(
                raw_blocks,
                task_id=tid,
                dossier=dossier,
                auto_capture_missing_urls=bool(body.get("auto_capture_missing_urls", True)),
                auto_place_unplaced_findings=bool(body.get("auto_place_unplaced_findings", True)),
                append_remaining_appendix=bool(body.get("append_remaining_appendix", True)),
            )
            self._send_json({"ok": True, "task_id": tid, "stats": pstats, "blocks": resolved})
            return

        if path == "/api/model-studio/learning/crystallize":
            res = skill_crystallizer.crystallize_task(
                task_id=int(body.get("task_id") or 0),
                use_llm=bool(body.get("use_llm", True)),
                force=bool(body.get("force", False)),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/screenshots/capture":
            raw_hdrs = body.get("headers")
            hdrs = raw_hdrs if isinstance(raw_hdrs, dict) else None
            res = screenshot_manager.capture_screenshot(
                task_id=int(body.get("task_id") or 0),
                url=str(body.get("url") or ""),
                caption=str(body.get("caption") or ""),
                finding_id=int(body.get("finding_id") or 0),
                source=str(body.get("source") or "manual"),
                full_page=bool(body.get("full_page", False)),
                wait_until=str(body.get("wait_until") or "load"),
                wait_selector=str(body.get("wait_selector") or ""),
                timeout_ms=int(body.get("timeout_ms") or 20000),
                headers=hdrs,
                cookies=str(body.get("cookies") or ""),
                authorization=str(body.get("authorization") or ""),
                expected_text=str(body.get("expected_text") or ""),
                allow_login_page=bool(body.get("allow_login_page", False)),
                verify_vision=bool(body.get("verify_vision", False)),
                local_image_path=str(body.get("local_image_path") or ""),
                dedupe=bool(body.get("dedupe", False)),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/screenshots/capture-finding":
            res = screenshot_manager.capture_for_finding(
                task_id=int(body.get("task_id") or 0),
                finding_id=int(body.get("finding_id") or 0),
                title=str(body.get("title") or ""),
                summary=str(body.get("summary") or ""),
                evidence=str(body.get("evidence") or ""),
                urls=body.get("urls") if isinstance(body.get("urls"), list) else None,
                max_shots=int(body.get("max_shots") or 2),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/screenshots/auto-capture":
            res = screenshot_manager.auto_capture_task(
                task_id=int(body.get("task_id") or 0),
                max_shots=int(body.get("max_shots") or 8),
                force=bool(body.get("force", False)),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/screenshots/delete":
            res = screenshot_manager.delete_screenshot(
                task_id=int(body.get("task_id") or 0),
                shot_id=str(body.get("id") or ""),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/observability/search":
            res = pentagi_observability.execute_and_log_search(
                task_id=int(body.get("task_id") or 0),
                query=str(body.get("query") or ""),
                engine=str(body.get("engine") or "auto"),
                exploit_type=str(body.get("exploit_type") or "exploits"),
                sort=str(body.get("sort") or "default"),
                max_results=int(body.get("max_results") or 8),
                initiator=str(body.get("initiator") or "pentester"),
                executor=str(body.get("executor") or "searcher"),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/observability/vector-store/query":
            res = pentagi_observability.query_vector_store(
                task_id=int(body.get("task_id") or 0),
                query=str(body.get("query") or ""),
                limit=int(body.get("limit") or 8),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/observability/vector-store/log":
            ev = pentagi_observability.log_vector_store_event(
                task_id=int(body.get("task_id") or 0),
                action=str(body.get("action") or "retrieve"),
                query=str(body.get("query") or ""),
                result=str(body.get("result") or ""),
                doc_type=str(body.get("doc_type") or "playbook"),
                tech_tags=body.get("tech_tags") if isinstance(body.get("tech_tags"), list) else [],
                initiator=str(body.get("initiator") or "agent"),
                executor=str(body.get("executor") or "pgvector"),
            )
            self._send_json({"ok": True, "log": ev})
            return

        if path == "/api/model-studio/compliance/templates/upload":
            res = compliance_templates.upload_custom_template(body)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/mcp-unified/sync":
            res = sync_unified_ide_mcp(body)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/ide-agents/save":
            res = save_ide_subagent(body)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/compliance/task/apply":
            res = compliance_templates.apply_template_to_task(
                task_id=int(body.get("task_id") or 0),
                template_id=str(body.get("template_id") or "adaptive_hunter"),
                categories=body.get("categories") if isinstance(body.get("categories"), list) else None,
                preserve_existing=bool(body.get("preserve_existing", True)),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/compliance/task/update":
            raw_updates = body.get("items") or body.get("updates")
            if not isinstance(raw_updates, list) and (body.get("test_id") or body.get("id")):
                raw_updates = [body]
            res = compliance_templates.update_checklist_items(
                task_id=int(body.get("task_id") or 0),
                updates=raw_updates if isinstance(raw_updates, list) else [],
                updated_by=str(body.get("updated_by") or "agent"),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/sandboxes/spawn":
            res = sandbox_manager.spawn_sandbox(
                int(body.get("task_id") or 0),
                int(body.get("ttl_minutes") or 90),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/sandboxes/exec":
            res = sandbox_manager.exec_in_sandbox(
                int(body.get("task_id") or 0),
                str(body.get("command") or ""),
                int(body.get("timeout_sec") or 120),
                str(body.get("workdir") or "/sandbox"),
            )
            self._send_json(res, status=200 if res.get("ok") else 500)
            return

        if path == "/api/model-studio/sandboxes/destroy":
            res = sandbox_manager.destroy_sandbox(
                int(body.get("task_id") or 0),
                bool(body.get("wipe_files", False)),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/dedup-mine":
            res = bugtrace_upgrades.dedup_and_mine_js(body)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/skeptical-judge":
            res = bugtrace_upgrades.skeptical_judge_finding(body)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/auth/save":
            res = bugtrace_upgrades.save_task_auth_config(
                int(body.get("task_id") or 0),
                str(body.get("yaml") or ""),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/auth/totp":
            secret = str(body.get("totp_secret") or body.get("secret") or "").strip()
            tid = int(body.get("task_id") or 0)
            if not secret and tid > 0:
                cfg = bugtrace_upgrades.get_task_auth_config(tid, reveal=True)
                secret = str((cfg.get("parsed") or {}).get("totp_secret") or "")
            res = bugtrace_upgrades.generate_totp(secret)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/auth/delete":
            res = bugtrace_upgrades.delete_task_auth_config(int(body.get("task_id") or 0))
            self._send_json(res, status=200)
            return

        if path == "/api/model-studio/web-intel/fp-feedback":
            res = bugtrace_upgrades.record_fp_feedback(body)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/auto-judge-task":
            res = bugtrace_upgrades.auto_judge_task_findings(
                task_id=int(body.get("task_id") or 0),
                use_llm=bool(body.get("use_llm", True)),
                force=bool(body.get("force", False)),
                finding_id=int(body.get("finding_id") or 0),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/extract-doc":
            res = bugtrace_upgrades.extract_document_text(
                str(body.get("filename") or "doc.txt"),
                str(body.get("content_b64") or ""),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/enrich-finding":
            res = bugtrace_upgrades.enrich_finding_kill_chain(body)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/egress-test":
            res = bugtrace_upgrades.test_egress_proxy(str(body.get("proxy_url") or ""))
            self._send_json(res, status=200)
            return

        if path == "/api/computer-use/host/permissions":
            res = computer_use_host.request_permission(str(body.get("kind") or ""))
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/computer-use/host/action":
            res = computer_use_host.execute_host_actions(body)
            status = 200 if res.get("ok") else (403 if res.get("blocked") else (409 if res.get("requires_approval") else 400))
            self._send_json(res, status=status)
            return

        if path == "/api/computer-use/overlay/send":
            code, payload = _proxy_artex_overlay("POST", "/send", body)
            self._send_json(payload, status=code)
            return

        if path == "/api/computer-use/overlay/control":
            code, payload = _proxy_artex_overlay("POST", "/control", body)
            self._send_json(payload, status=code)
            return

        if path == "/api/model-studio/web-intel/dedup-mine":
            res = bugtrace_upgrades.dedup_and_mine_js(body)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/skeptical-judge":
            res = bugtrace_upgrades.skeptical_judge_finding(body)
            self._send_json(res, status=200 if res.get("ok") else 500)
            return

        if path == "/api/model-studio/web-intel/auth/save":
            res = bugtrace_upgrades.save_task_auth_config(
                int(body.get("task_id") or 0),
                str(body.get("yaml") or ""),
            )
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/auth/delete":
            res = bugtrace_upgrades.delete_task_auth_config(int(body.get("task_id") or 0))
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        if path == "/api/model-studio/web-intel/auth/totp":
            secret = str(body.get("secret") or "").strip()
            if not secret and body.get("task_id"):
                saved = bugtrace_upgrades.get_task_auth_config(int(body.get("task_id") or 0), reveal=True)
                secret = str((saved.get("parsed") or {}).get("totp_secret") or "")
            res = bugtrace_upgrades.generate_totp(secret)
            self._send_json(res, status=200 if res.get("ok") else 400)
            return

        self._send_json({"ok": False, "error": f"Not found: {path}"}, status=404)


_OVERLAY_PROC: Optional[subprocess.Popen] = None


def _read_overlay_token() -> str:
    tok_file = HERE / "artex" / "data" / ".overlay_token"
    try:
        return tok_file.read_text(encoding="utf-8").strip()
    except Exception:
        return ""


def _proxy_artex_overlay(method: str, subpath: str, body: Optional[dict] = None) -> tuple[int, dict]:
    artex_base = os.environ.get("ARTEX_LOCAL_URL", "http://127.0.0.1:8787").rstrip("/")
    tok = _read_overlay_token()
    if not tok:
        return 503, {"visible": False, "error": "ARTEX overlay token not ready"}
    url = f"{artex_base}/api/computer-use/overlay{subpath}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"X-Overlay-Token": tok}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            raw = resp.read().decode("utf-8", "ignore")
            return resp.status, json.loads(raw) if raw else {"ok": True}
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", "ignore")
        try:
            return he.code, json.loads(raw)
        except Exception:
            return he.code, {"visible": False, "error": raw or str(he)}
    except Exception as e:
        return 502, {"visible": False, "error": f"ARTEX unreachable: {e}"}


def _start_overlay_supervisor():
    """Supervise the native Floating Overlay process (SwiftUI on macOS, WPF on Windows)."""
    if os.environ.get("MALARIA_DISABLE_OVERLAY") == "1":
        return
    candidates: list[Path] = []
    if sys.platform == "darwin":
        candidates = [
            Path.home() / "Library" / "Application Support" / "Project-Malaria" / "MalariaOverlay",
            Path.home() / "Applications" / "Malaria Host Bridge.app" / "Contents" / "MacOS" / "MalariaOverlay",
        ]
    elif sys.platform == "win32":
        local_app_data = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
        candidates = [
            local_app_data / "Project-Malaria" / "MalariaOverlay.exe",
            HERE / "windows" / "overlay" / "MalariaOverlay.exe",
        ]
    else:
        return

    overlay_bin = next((p for p in candidates if p.is_file()), None)
    if overlay_bin is None:
        return

    def _loop():
        global _OVERLAY_PROC
        while True:
            try:
                if not overlay_bin.is_file():
                    return
                if _OVERLAY_PROC is None or _OVERLAY_PROC.poll() is not None:
                    env = dict(os.environ)
                    env["MALARIA_CONTROL_PLANE_URL"] = f"http://127.0.0.1:{CONTROL_PORT}"
                    env["MALARIA_WEB_URL"] = os.environ.get("MALARIA_WEB_URL", "http://127.0.0.1:3000/chat")
                    popen_kw: dict = {
                        "env": env,
                        "stdout": subprocess.DEVNULL,
                        "stderr": sys.stderr,
                    }
                    if sys.platform == "win32":
                        popen_kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
                    _OVERLAY_PROC = subprocess.Popen([str(overlay_bin)], **popen_kw)
            except Exception as e:
                print(f"[overlay] spawn failed: {e}", file=sys.stderr)
            time.sleep(4.0)

    threading.Thread(target=_loop, daemon=True).start()


def main():
    print(
        f"[n8n-bridge] Headless n8n Backend Bridge & Dual-Brain Relay API listening on :{CONTROL_PORT} (UI -> http://localhost:5678)",
        file=sys.stderr,
    )
    _start_overlay_supervisor()
    server = ThreadingHTTPServer((CONTROL_HOST, CONTROL_PORT), ControlPlaneHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if _OVERLAY_PROC is not None and _OVERLAY_PROC.poll() is None:
            try:
                _OVERLAY_PROC.terminate()
            except Exception:
                pass


if __name__ == "__main__":
    main()
