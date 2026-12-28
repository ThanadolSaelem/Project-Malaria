#!/usr/bin/env python3
"""
ZWORD MCP ROUTER — tool-RAG / progressive tool disclosure over `zword-mcp`
=============================================================================
Replaces legacy `rea_mcp_router.py` (REA / Ghidra 4.7 GB container) with
Zword v0.2.4 native Rust reverse-engineering engine.

Why wrap `zword-mcp` (stdio) in a 3-meta-tool Streamable HTTP proxy:
  1. `zword-mcp --tools all` exposes ~171 tools (~344 KB JSON schemas).
     Exposing 3 meta-tools (`zword_search_tools`, `zword_describe_tool`,
     `zword_run`) keeps always-on LLM context at ~2 KB (~99.4% savings)
     while giving full 1-hop access to every Zword tool.
  2. `zword-mcp --listen` intentionally binds loopback-only + Bearer token +
     strict Host header checks. Running `zword-mcp` over stdio inside this
     proxy serves clean Streamable HTTP on 0.0.0.0:8007/mcp for Docker service
     DNS (`http://zword-mcp:8007/mcp`, alias `http://rea-mcp:8007/mcp`).
  3. Automatic container path translation so ARTEX (`/app/data/...`),
     Qwen-Code (`/workspace/...`), and drop-in samples (`targets/...` or bare
     filename in `pipeline/rea-targets/`) all resolve cleanly under
     `--import-root /work`.
  4. Built-in loop guard + output cap + live `node-config.json` overrides.

env:
  ZWORD_MCP_CMD   (default: "zword-mcp --store /var/lib/zword-store --import-root /work --tools all --call-budget-ms 15000 --max-output-bytes 65536")
  MCP_HOST        (default: "0.0.0.0")
  MCP_PORT        (default: "8007")
  ZWORD_SEARCH_LIMIT (default: "15")
"""
from __future__ import annotations

import asyncio
import json as _json
import os
import re
import shlex
import sys
from contextlib import AsyncExitStack

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.fastmcp import FastMCP


CANONICAL_BOOST = {
    "decompile",
    "read_decompilation",
    "find_function",
    "function_at",
    "list_functions",
    "find_string",
    "search_strings",
    "search_bytes",
    "search_instructions",
    "search_constants",
    "callers",
    "callees",
    "caller_args",
    "xrefs",
    "value_origin",
    "value_uses",
    "emulate_function",
    "emulate_until",
    "diff_binaries",
    "inspect_artifact",
    "import_artifact",
    "instructions_at",
    "metadata",
    "read_class",
    "list_classes",
    "list_store",
    "resolve_data",
    "start_sweep",
    "sweep_job_status",
    "find_dex_methods",
    "decompile_dex_method",
    "android_resources",
    "android_jni_binding",
    "decompile_cil_method",
    "decompile_jvm_method",
    "decompile_wasm_function",
    "read_pe_imports",
    "read_pe_exports",
    "read_pe_resources",
    "dyld_cache",
    "kernelcache",
    "apple_firmware",
    "apple_platform",
}


def _first_line(text: str, limit: int = 220) -> str:
    if not text:
        return ""
    line = text.strip().splitlines()[0].strip()
    return (line[: limit - 1] + "…") if len(line) > limit else line


def _score(query: str, entry: dict) -> int:
    q = query.lower().strip()
    name_l = entry["name"].lower()
    hay = (entry["name"] + " " + entry["description"]).lower()
    if not q:
        return 10 if name_l in CANONICAL_BOOST else 1
    s = 0
    for term in [w for w in re.split(r"\s+", q) if w]:
        if term == name_l:
            s += 25
        elif term in name_l:
            s += 6
        if term in hay:
            s += 1
    if q in hay:
        s += 3
    if s > 0 and name_l in CANONICAL_BOOST:
        s += 4
    return s


# ── guards: loop prevention + output size cap ──────────────────────────────
_RECENT: list[str] = []
_REPEAT_LIMIT = int(os.environ.get("ROUTER_REPEAT_LIMIT", "3"))
_MAX_OUT = int(os.environ.get("ROUTER_MAX_OUTPUT_BYTES", "40000"))

NODE_CONFIG_PATH = os.environ.get(
    "NODE_CONFIG_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "node-config.json"),
)
IMPORT_ROOT = os.environ.get("ZWORD_IMPORT_ROOT", "/work").rstrip("/")


def _load_node_cfg() -> dict:
    try:
        with open(NODE_CONFIG_PATH, "r", encoding="utf-8") as f:
            data = _json.load(f)
        mcps = data.get("mcp_servers") or {}
        return mcps.get("zword") or mcps.get("rea") or {}
    except Exception:
        return {}


def _sig(name: str, arguments: dict) -> str:
    try:
        return name + "|" + _json.dumps(arguments or {}, sort_keys=True, ensure_ascii=False)
    except Exception:
        return name + "|" + repr(arguments)


def _loop_check(name: str, arguments: dict) -> str | None:
    cfg = _load_node_cfg()
    limit = int(cfg.get("repeat_limit", _REPEAT_LIMIT))
    if limit <= 0:
        return None
    s = _sig(name, arguments)
    _RECENT.append(s)
    if len(_RECENT) > 12:
        del _RECENT[0]
    n = 0
    for x in reversed(_RECENT):
        if x == s:
            n += 1
        else:
            break
    if n >= limit:
        return (
            "LOOP DETECTED: '%s' was called with identical arguments %d times in a row — the "
            "result will not change. STOP repeating it: change the arguments/approach (e.g. "
            "raise budget_ms if preparing, pass offset/next_call for paging, or switch tools)."
            % (name, n)
        )
    return None


def _cap(text: str) -> str:
    if not isinstance(text, str):
        return text
    cfg = _load_node_cfg()
    max_out = int(cfg.get("max_output_bytes", _MAX_OUT))
    b = text.encode("utf-8", "replace")
    if len(b) <= max_out:
        return text
    head = b[: max_out * 2 // 3].decode("utf-8", "replace")
    tail = b[-max_out // 3:].decode("utf-8", "replace")
    return (
        "%s\n\n...[TRUNCATED: %d bytes total, kept ~%d. Use Zword pagination "
        "(offset/limit/next_call/cursor or detail='brief') instead of pulling huge blobs.]...\n\n%s"
        % (head, len(b), max_out, tail)
    )


def _normalize_path_value(val: str) -> str:
    """Translate common Malaria container paths to paths relative to --import-root (/work)."""
    if not isinstance(val, str):
        return val
    p = val.strip()
    if not p:
        return p

    # Map sibling container mount prefixes into /work/*
    prefix_map = (
        (IMPORT_ROOT + "/", ""),
        ("/work/", ""),
        ("/app/data/", "artex-data/"),
        ("/artex-data/", "artex-data/"),
        ("/workspace/", "workspace/"),
        ("/evidence/", "evidence/"),
    )
    for pref, repl in prefix_map:
        if p.startswith(pref):
            return repl + p[len(pref):].lstrip("/")

    # Relative path: if not found directly under /work, check /work/targets/<p>
    if not p.startswith("/"):
        direct = os.path.join(IMPORT_ROOT, p)
        if os.path.exists(direct):
            return p
        in_targets = os.path.join(IMPORT_ROOT, "targets", p)
        if os.path.exists(in_targets):
            return os.path.join("targets", p)
    return p


def _normalize_arguments(arguments: dict | None) -> dict:
    if not isinstance(arguments, dict):
        return {}
    out = dict(arguments)
    for key in ("path", "old_path", "new_path", "target_path", "file_path"):
        if key in out and isinstance(out[key], str):
            out[key] = _normalize_path_value(out[key])
    return out


class ZwordBackend:
    """Persistent stdio MCP client to `zword-mcp` running inside a dedicated background task."""

    def __init__(self, command: str, args: list[str]):
        self.command = command
        self.args = args
        self.session = None
        self.catalog: dict[str, dict] = {}
        self.names: list[str] = []
        self.ready = asyncio.Event()
        self.error: Exception | None = None
        self._task = None
        self._stop = asyncio.Event()

    async def _run(self):
        try:
            async with AsyncExitStack() as stack:
                params = StdioServerParameters(
                    command=self.command, args=self.args, env=os.environ.copy()
                )
                read, write = await stack.enter_async_context(stdio_client(params))
                self.session = await stack.enter_async_context(ClientSession(read, write))
                await self.session.initialize()
                resp = await self.session.list_tools()
                for t in resp.tools:
                    desc = t.description or ""
                    self.catalog[t.name] = {
                        "name": t.name,
                        "description": desc,
                        "brief": _first_line(desc),
                        "parameters": t.inputSchema or {},
                    }
                self.names = sorted(self.catalog)
                print(
                    "[zword-router] indexed %d tools from %s" % (len(self.names), self.command),
                    file=sys.stderr,
                )
                self.ready.set()
                await self._stop.wait()
        except Exception as e:
            self.error = e
            print("[zword-router] backend FAILED: %r" % e, file=sys.stderr)
            self.ready.set()

    async def wait_ready(self):
        if self._task is None:
            self._task = asyncio.create_task(self._run())
        await self.ready.wait()
        if self.error is not None:
            raise RuntimeError("zword-mcp backend not available: %s" % self.error)

    async def call(self, name: str, arguments: dict) -> dict:
        res = await self.session.call_tool(name, arguments or {})
        parts = []
        for c in (getattr(res, "content", None) or []):
            if getattr(c, "type", None) == "text":
                parts.append(c.text)
            else:
                parts.append(repr(c))
        out = {"isError": bool(getattr(res, "isError", False))}
        structured = getattr(res, "structuredContent", None)
        if structured is not None:
            out["structured"] = structured
        out["content"] = _cap("\n".join(parts))
        return out


_DEFAULT_CMD = (
    "zword-mcp --store /var/lib/zword-store --import-root /work "
    "--tools all --call-budget-ms 15000 --max-output-bytes 65536"
)
_CMD = shlex.split(os.environ.get("ZWORD_MCP_CMD", _DEFAULT_CMD))
_BACKEND = ZwordBackend(_CMD[0], _CMD[1:])
_MAX_RESULTS = int(os.environ.get("ZWORD_SEARCH_LIMIT", "15"))

router = FastMCP("zword-router")


@router.tool()
async def zword_search_tools(query: str = "") -> dict:
    """Search Zword reverse-engineering tools (native ELF/PE/Mach-O, IPSW/kernelcache/dyld,
    APK/DEX/JNI, Java JAR, .NET CIL, WebAssembly, binary diffing, IR emulation, byte/instruction/constant
    search). Returns concise tool names and descriptions without loading full schemas.
    Call this first, then `zword_describe_tool(name)` if needed, then `zword_run(name, arguments)`."""
    await _BACKEND.wait_ready()
    cfg = _load_node_cfg()
    max_res = int(cfg.get("search_limit", _MAX_RESULTS))
    disabled = set(cfg.get("disabled_tools") or [])
    cat = _BACKEND.catalog
    names = [n for n in _BACKEND.names if n not in disabled]
    ranked = sorted(names, key=lambda n: _score(query, cat[n]), reverse=True)
    hits = [n for n in ranked if _score(query, cat[n]) > 0][:max_res]
    if not hits:
        hits = ranked[:max_res]
    return {
        "query": query,
        "total_indexed": len(names),
        "count": len(hits),
        "tools": [{"name": n, "description": cat[n]["brief"]} for n in hits],
        "import_root_hints": {
            "targets": "targets/<file>  (pipeline/rea-targets/)",
            "artex_data": "artex-data/tasks/<id>/<file>  (or pass /app/data/... directly)",
            "workspace": "workspace/<file>  (or pass /workspace/... directly)",
        },
        "next": "Call zword_describe_tool(name) for exact parameters, then zword_run(name, arguments).",
    }


@router.tool()
async def zword_describe_tool(name: str) -> dict:
    """Return the full description and JSON input schema for a Zword tool by exact name."""
    await _BACKEND.wait_ready()
    cfg = _load_node_cfg()
    disabled = set(cfg.get("disabled_tools") or [])
    cat = _BACKEND.catalog
    names = [n for n in _BACKEND.names if n not in disabled]
    if name in disabled or name not in cat:
        sugg = sorted(names, key=lambda n: _score(name, cat[n]), reverse=True)[:8]
        return {"error": "Tool '%s' not found (or disabled in Node Config)" % name, "did_you_mean": sugg}
    entry = cat[name]
    return {"name": name, "description": entry["description"], "parameters": entry["parameters"]}


@router.tool()
async def zword_run(name: str, arguments: dict | None = None) -> dict:
    """Run a Zword reverse-engineering tool (e.g. decompile, find_string, find_function, callers,
    callees, caller_args, xrefs, emulate_function, diff_binaries, inspect_artifact, search_bytes,
    search_instructions, search_constants, metadata, read_class, find_dex_methods, decompile_dex_method).
    Never executes the analyzed binary. Paths under /work/targets, /app/data, or /workspace are
    auto-normalized to Zword's import root."""
    norm_args = _normalize_arguments(arguments)
    loop = _loop_check(name, norm_args)
    if loop:
        return {"tool": name, "loop_guard": loop}
    await _BACKEND.wait_ready()
    cfg = _load_node_cfg()
    disabled = set(cfg.get("disabled_tools") or [])
    cat = _BACKEND.catalog
    names = [n for n in _BACKEND.names if n not in disabled]
    if name in disabled or name not in cat:
        sugg = sorted(names, key=lambda n: _score(name, cat[n]), reverse=True)[:8]
        return {"error": "Tool '%s' not found (or disabled in Node Config)" % name, "did_you_mean": sugg}
    try:
        res = await _BACKEND.call(name, norm_args)
        return {"tool": name, "result": res}
    except Exception as e:
        return {"tool": name, "error": "%s: %s" % (type(e).__name__, e)}


def main() -> None:
    host = os.environ.get("MCP_HOST", "0.0.0.0")
    port = int(os.environ.get("MCP_PORT", "8007"))
    try:
        router.settings.host = host
        router.settings.port = port
    except Exception:
        os.environ.setdefault("FASTMCP_HOST", host)
        os.environ.setdefault("FASTMCP_PORT", str(port))
    try:
        from mcp.server.transport_security import TransportSecuritySettings
        router.settings.transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=False
        )
    except Exception as e:
        print("[zword-router] WARN transport_security: %s" % e, file=sys.stderr)

    print(
        "[zword-router] serving Zword v0.2.4 at http://%s:%d/mcp — 3 meta-tools (import-root=%s)"
        % (host, port, IMPORT_ROOT),
        file=sys.stderr,
    )
    router.run(transport="streamable-http")


if __name__ == "__main__":
    main()
