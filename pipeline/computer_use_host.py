#!/usr/bin/env python3
"""
Project-Malaria — macOS Host Desktop Computer-Use Bridge (Unsloth-Parity Edition)
=================================================================================
Imported by pipeline/control_plane.py (:8010) on the macOS host so ARTEX (inside
Docker via host.docker.internal:8010) can see and control real macOS applications
when Computer Use runs in "Host Mac" mode.

Uses pure macOS frameworks via ctypes (ApplicationServices + CoreFoundation) +
built-in `screencapture`, `sips`, `osascript`, and `open` — zero third-party
Python dependencies required.

Feature parity with Unsloth Studio Desktop Computer Use:
  - Actions: screenshot, zoom, navigate (open_url), click, double_click,
    triple_click, right_click, middle_click, move, drag, scroll, type (chunked
    UTF-16LE for Thai/Unicode), key (shortcut chords), wait, open_app
  - Multi-display enumeration & capture (`display: 1, 2, ...`)
  - Corner Failsafe: moving the physical cursor into any display corner halts AI
  - Target-Moved Guard: verifies the screen patch around (x, y) didn't shift
    before clicking; if it did, aborts click and returns the fresh frame
  - Own-Window Guard: prevents AI from clicking/typing inside Malaria's own UI
  - Repeated-Miss Warning: detects 2+ clicks near the same spot with zero visual
    change and instructs the model to zoom or use keyboard shortcuts
  - OS Security Prompt Guard: halts on SecurityAgent / loginwindow / AuthorizationHost
  - Per-app `blocked_apps` and `allowed_apps` (whole-word matching; blocking wins)
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import math
import os
import re
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zlib
from typing import Any, Optional

_LOCK = threading.Lock()
_FRAME_LOCK = threading.Lock()
_LAST_PNG: bytes = b""
_LAST_PNG_SHA: str = ""
_LAST_PNG_SIZE: tuple[int, int] = (1280, 800)
_LAST_PNG_DISPLAY: int = 1
_LAST_PNG_AT: float = 0.0
_FRAME_VERSION: int = 0

# Session safety state (corner failsafe + repeated-miss tracker)
_AI_PLACED_CURSOR: Optional[tuple[float, float]] = None
_LAST_REST_CORNER: Optional[tuple[float, float]] = None
_SESSION_MISSES: dict[str, tuple[int, float, float, str]] = {}  # session -> (count, x, y, frame_sha)

_CORNER_PX = 4.0
_SAME_SPOT_RATIO = 0.03
_TYPE_CHUNK = 40
_DRAG_STEPS = 12

_EVENT_TAP_HID = 0
_MOUSE_MOVED = 5
_MOUSE_DOWN = {"left": 1, "right": 3, "middle": 25}
_MOUSE_UP = {"left": 2, "right": 4, "middle": 26}
_MOUSE_DRAGGED = {"left": 6, "right": 7, "middle": 27}
_MOUSE_BUTTON = {"left": 0, "right": 1, "middle": 2}
_FIELD_CLICK_STATE = 1
_SCROLL_UNIT_LINE = 1
_LINES_PER_NOTCH = 3
_FLAGS = {"shift": 0x20000, "ctrl": 0x40000, "alt": 0x80000, "cmd": 0x100000}

_KEYCODES = {
    "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9, "b": 11,
    "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17, "1": 18, "2": 19, "3": 20, "4": 21,
    "6": 22, "5": 23, "=": 24, "9": 25, "7": 26, "-": 27, "8": 28, "0": 29, "]": 30, "o": 31,
    "u": 32, "[": 33, "i": 34, "p": 35, "l": 37, "j": 38, "'": 39, "k": 40, ";": 41, "\\": 42,
    ",": 43, "/": 44, "n": 45, "m": 46, ".": 47, "`": 50,
    "enter": 36, "return": 36, "tab": 48, "space": 49, "backspace": 51, "escape": 53, "esc": 53,
    "home": 115, "pageup": 116, "delete": 117, "end": 119, "pagedown": 121,
    "left": 123, "right": 124, "down": 125, "up": 126,
    "f1": 122, "f2": 120, "f3": 99, "f4": 118, "f5": 96, "f6": 97,
    "f7": 98, "f8": 100, "f9": 101, "f10": 109, "f11": 103, "f12": 111,
}

# Hard-blocked macOS shortcuts (lock screen, force quit, logout)
_BLOCKED_SHORTCUTS = {
    "ctrl+cmd+q",
    "shift+cmd+q",
    "alt+shift+cmd+q",
    "alt+cmd+escape",
    "alt+shift+cmd+escape",
}

# Shortcuts that require explicit human approval under "risky" policy
_RISKY_SHORTCUTS = {
    "cmd+q",
    "cmd+backspace",
    "shift+cmd+backspace",
    "alt+cmd+backspace",
    "alt+shift+cmd+backspace",
}

# OS security prompts where only the human may interact
_PROTECTED_PROMPTS = (
    "securityagent", "coreservicesuiagent", "usernotificationcenter",
    "loginwindow", "authorizationhost", "pinentry", "askpass",
)

_SENSITIVE_APPS = (
    "terminal", "iterm", "warp", "kitty", "alacritty", "wezterm", "ghostty",
    "1password", "bitwarden", "keepass", "keychain", "lastpass", "dashlane", "enpass",
    "passwords", "authenticator", "credential",
    "system settings", "system preferences", "systemsettings", "systempreferences",
    "disk utility", "diskutility", "activity monitor", "activitymonitor",
    "script editor", "scripteditor", "automator", "installer",
)

_OWN_WINDOW_TITLE_RE = re.compile(
    r"(?:project[- ]?malaria|malaria\s*(?:chat|unified|console|studio)|artex\s*(?:console|studio))",
    re.IGNORECASE,
)

_FENCE_TAG = "untrusted_screen_text"


class _Point(ctypes.Structure):
    _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]


class _Size(ctypes.Structure):
    _fields_ = [("width", ctypes.c_double), ("height", ctypes.c_double)]


class _Rect(ctypes.Structure):
    _fields_ = [("origin", _Point), ("size", _Size)]


_CG = None
_CF = None


def _ensure_frameworks():
    global _CG, _CF
    if sys.platform != "darwin":
        return None, None
    if _CG is not None:
        return _CG, _CF
    lib_path = ctypes.util.find_library("ApplicationServices")
    cf_path = ctypes.util.find_library("CoreFoundation")
    if not lib_path or not cf_path:
        return None, None
    cg = ctypes.CDLL(lib_path)
    cf = ctypes.CDLL(cf_path)
    ref, u32, i32, u64 = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32, ctypes.c_uint64

    def sig(lib, name, restype, *argtypes):
        fn = getattr(lib, name, None)
        if fn is not None:
            fn.restype = restype
            fn.argtypes = list(argtypes)

    sig(cg, "CGMainDisplayID", u32)
    sig(cg, "CGGetActiveDisplayList", i32, u32, ctypes.POINTER(u32), ctypes.POINTER(u32))
    sig(cg, "CGDisplayBounds", _Rect, u32)
    sig(cg, "CGEventCreate", ref, ref)
    sig(cg, "CGEventGetLocation", _Point, ref)
    sig(cg, "CGEventCreateMouseEvent", ref, ref, u32, _Point, u32)
    sig(cg, "CGEventCreateKeyboardEvent", ref, ref, ctypes.c_uint16, ctypes.c_bool)
    sig(cg, "CGEventCreateScrollWheelEvent2", ref, ref, u32, u32, i32, i32, i32)
    sig(cg, "CGEventSetIntegerValueField", None, ref, u32, ctypes.c_int64)
    sig(cg, "CGEventSetFlags", None, ref, u64)
    sig(cg, "CGEventKeyboardSetUnicodeString", None, ref, ctypes.c_ulong, ctypes.c_void_p)
    sig(cg, "CGEventPost", None, u32, ref)
    sig(cg, "CGEventSourceSecondsSinceLastEventType", ctypes.c_double, i32, u32)
    sig(cg, "AXIsProcessTrusted", ctypes.c_bool)
    sig(cg, "AXIsProcessTrustedWithOptions", ctypes.c_bool, ref)
    sig(cg, "CGPreflightScreenCaptureAccess", ctypes.c_bool)
    sig(cg, "CGRequestScreenCaptureAccess", ctypes.c_bool)
    sig(cg, "CGPreflightPostEventAccess", ctypes.c_bool)
    sig(cg, "CGRequestPostEventAccess", ctypes.c_bool)
    sig(cf, "CFStringCreateWithCString", ref, ref, ctypes.c_char_p, u32)
    sig(cf, "CFDictionaryCreate", ref, ref, ctypes.POINTER(ref), ctypes.POINTER(ref), ctypes.c_long, ref, ref)
    sig(cf, "CFRelease", None, ref)

    _CG, _CF = cg, cf
    return _CG, _CF


def list_displays() -> list[dict[str, Any]]:
    """Return active macOS displays ordered with main display as index 1."""
    cg, _ = _ensure_frameworks()
    if cg is None:
        return [{"index": 1, "id": 0, "main": True, "x": 0, "y": 0, "width": 1440, "height": 900}]
    main_id = int(cg.CGMainDisplayID())
    ids_arr = (ctypes.c_uint32 * 16)()
    count = ctypes.c_uint32(0)
    raw_ids: list[int] = []
    try:
        err = cg.CGGetActiveDisplayList(16, ids_arr, ctypes.byref(count))
        if err == 0 and count.value > 0:
            raw_ids = [int(ids_arr[i]) for i in range(int(count.value))]
    except Exception:
        raw_ids = []
    if not raw_ids:
        raw_ids = [main_id]
    # Ensure main display is always index 1
    ordered = [main_id] + [d for d in raw_ids if d != main_id]
    out: list[dict[str, Any]] = []
    for idx, did in enumerate(ordered, start=1):
        rect = cg.CGDisplayBounds(did)
        out.append({
            "index": idx,
            "id": did,
            "main": did == main_id,
            "x": int(rect.origin.x),
            "y": int(rect.origin.y),
            "width": int(rect.size.width),
            "height": int(rect.size.height),
        })
    return out


def _display_bounds(display_index: int = 1) -> tuple[float, float, float, float, int]:
    """Return (origin_x, origin_y, width, height, normalized_display_index)."""
    displays = list_displays()
    for d in displays:
        if d["index"] == display_index:
            return (float(d["x"]), float(d["y"]), float(d["width"]), float(d["height"]), int(d["index"]))
    d0 = displays[0]
    return (float(d0["x"]), float(d0["y"]), float(d0["width"]), float(d0["height"]), int(d0["index"]))


def cursor_position() -> Optional[tuple[float, float]]:
    """Return global macOS cursor coordinates (x, y), or None if unavailable."""
    cg, cf = _ensure_frameworks()
    if cg is None or not hasattr(cg, "CGEventCreate") or not hasattr(cg, "CGEventGetLocation"):
        return None
    ev = cg.CGEventCreate(None)
    if not ev:
        return None
    try:
        pt = cg.CGEventGetLocation(ev)
        return (float(pt.x), float(pt.y))
    finally:
        if cf is not None:
            cf.CFRelease(ev)


def _near(a: Optional[tuple[float, float]], b: Optional[tuple[float, float]], tol: float = _CORNER_PX) -> bool:
    if a is None or b is None:
        return False
    return abs(a[0] - b[0]) <= tol and abs(a[1] - b[1]) <= tol


def _is_in_screen_corner(pt: tuple[float, float], displays: Optional[list[dict[str, Any]]] = None) -> bool:
    """True when the physical pointer is jammed into any corner of any active display."""
    x, y = pt
    for d in (displays or list_displays()):
        ox, oy, w, h = float(d["x"]), float(d["y"]), float(d["width"]), float(d["height"])
        corners = (
            (ox, oy),
            (ox + w - 1.0, oy),
            (ox, oy + h - 1.0),
            (ox + w - 1.0, oy + h - 1.0),
        )
        if any(_near((x, y), c, _CORNER_PX) for c in corners):
            return True
    return False


def _check_corner_failsafe() -> Optional[str]:
    """Unsloth-style corner failsafe: if the human slams the mouse into a screen corner, halt AI."""
    global _AI_PLACED_CURSOR, _LAST_REST_CORNER
    pt = cursor_position()
    if pt is None:
        return None
    if _AI_PLACED_CURSOR is not None and not _near(pt, _AI_PLACED_CURSOR, 8.0):
        _AI_PLACED_CURSOR = None
    if _LAST_REST_CORNER is not None and not _near(pt, _LAST_REST_CORNER, _CORNER_PX + 2.0):
        _LAST_REST_CORNER = None
    if _is_in_screen_corner(pt):
        # Ignore only if AI itself placed the cursor there or it was resting there before AI started
        if _near(pt, _AI_PLACED_CURSOR, 8.0) or _near(pt, _LAST_REST_CORNER, _CORNER_PX + 2.0):
            return None
        return (
            "Corner failsafe triggered: the user moved the mouse pointer into a screen corner to stop AI control. "
            "Do NOT retry Computer Use; report to the user and wait for instructions."
        )
    return None


def _fence_text(value: str) -> str:
    cleaned = re.sub(_FENCE_TAG, "untrusted-screen-text", str(value or ""), flags=re.IGNORECASE)
    return f"<{_FENCE_TAG}>{cleaned}</{_FENCE_TAG}>"


def _ax_prompt_trust() -> Optional[bool]:
    """Call AXIsProcessTrustedWithOptions({kAXTrustedCheckOptionPrompt: True}) so macOS
    pops the native dialog and automatically inserts the app into Accessibility settings."""
    cg, cf = _ensure_frameworks()
    if cg is None or cf is None or not hasattr(cg, "AXIsProcessTrustedWithOptions"):
        return None
    try:
        # kCFStringEncodingUTF8 = 0x08000100
        key = cf.CFStringCreateWithCString(None, b"AXTrustedCheckOptionPrompt", 0x08000100)
        if not key:
            return None
        try:
            k_true = ctypes.c_void_p.in_dll(cf, "kCFBooleanTrue").value
            key_cb = ctypes.c_void_p.in_dll(cf, "kCFTypeDictionaryKeyCallBacks")
            val_cb = ctypes.c_void_p.in_dll(cf, "kCFTypeDictionaryValueCallBacks")
            keys = (ctypes.c_void_p * 1)(key)
            vals = (ctypes.c_void_p * 1)(k_true)
            opts = cf.CFDictionaryCreate(None, keys, vals, 1, ctypes.byref(key_cb), ctypes.byref(val_cb))
            if not opts:
                return None
            try:
                return bool(cg.AXIsProcessTrustedWithOptions(opts))
            finally:
                cf.CFRelease(opts)
        finally:
            cf.CFRelease(key)
    except Exception:
        return None


def permissions() -> dict[str, Optional[bool]]:
    if sys.platform != "darwin":
        return {"screen": None, "input": None}
    cg, _ = _ensure_frameworks()
    if cg is None:
        return {"screen": None, "input": None}
    screen_ok = bool(cg.CGPreflightScreenCaptureAccess()) if hasattr(cg, "CGPreflightScreenCaptureAccess") else None
    # AXIsProcessTrusted() reflects Accessibility toggles LIVE without process restart,
    # whereas CGPreflightPostEventAccess() is cached True for the process lifetime after a revoke!
    if hasattr(cg, "AXIsProcessTrusted"):
        input_ok: Optional[bool] = bool(cg.AXIsProcessTrusted())
    elif hasattr(cg, "CGPreflightPostEventAccess"):
        input_ok = bool(cg.CGPreflightPostEventAccess())
    else:
        input_ok = None
    return {"screen": True if screen_ok is None else screen_ok, "input": input_ok}


def request_permission(kind: str) -> dict[str, Any]:
    if sys.platform != "darwin":
        return {"ok": False, "error": "Host desktop bridge requires macOS"}
    if kind == "recheck":
        # macOS caches CGPreflightScreenCaptureAccess() per-process lifetime; exiting cleanly
        # lets launchd (KeepAlive=true) respawn a fresh PID in <0.5s with live TCC state.
        def _respawn():
            time.sleep(0.15)
            os._exit(0)
        threading.Thread(target=_respawn, daemon=True).start()
        return {"ok": True, "restarting": True, "permissions": permissions()}
    cg, _ = _ensure_frameworks()
    if kind == "screen":
        if cg is not None and hasattr(cg, "CGRequestScreenCaptureAccess"):
            cg.CGRequestScreenCaptureAccess()
        subprocess.Popen(
            ["open", "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    elif kind == "input":
        # Trigger BOTH AXIsProcessTrustedWithOptions(prompt=True) and CGRequestPostEventAccess()
        # so macOS auto-registers the app into the Accessibility list for a 1-click toggle!
        _ax_prompt_trust()
        if cg is not None and hasattr(cg, "CGRequestPostEventAccess"):
            cg.CGRequestPostEventAccess()
        subprocess.Popen(
            ["open", "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        return {"ok": False, "error": f"unknown permission kind: {kind}"}
    return {"ok": True, "permissions": permissions()}


def frontmost_window() -> dict[str, str]:
    if sys.platform != "darwin":
        return {"app": "", "title": ""}
    script = (
        'tell application "System Events"\n'
        '  set frontApp to first application process whose frontmost is true\n'
        '  set appName to name of frontApp\n'
        '  set winTitle to ""\n'
        '  try\n'
        '    set winTitle to name of front window of frontApp\n'
        '  end try\n'
        '  return appName & "\n" & winTitle\n'
        'end tell'
    )
    try:
        out = subprocess.check_output(["osascript", "-e", script], stderr=subprocess.DEVNULL, timeout=2.0).decode("utf-8", "ignore")
        parts = out.splitlines()
        return {"app": parts[0].strip() if parts else "", "title": parts[1].strip() if len(parts) > 1 else ""}
    except Exception:
        return {"app": "", "title": ""}


def idle_seconds() -> Optional[float]:
    cg, _ = _ensure_frameworks()
    if cg is None or not hasattr(cg, "CGEventSourceSecondsSinceLastEventType"):
        return None
    try:
        return round(float(cg.CGEventSourceSecondsSinceLastEventType(0, 0xFFFFFFFF)), 2)
    except Exception:
        return None


def _normalize_chord(raw: str) -> tuple[list[str], str]:
    parts = [p.strip().lower() for p in re.split(r"[+\s]+", str(raw or "").strip()) if p.strip()]
    aliases = {
        "command": "cmd", "meta": "cmd", "super": "cmd",
        "control": "ctrl", "option": "alt", "opt": "alt",
        "return": "enter", "esc": "escape",
    }
    mods = []
    key = ""
    for p in parts:
        p = aliases.get(p, p)
        if p in _FLAGS:
            if p not in mods:
                mods.append(p)
        else:
            key = p
    ordered = [m for m in ("ctrl", "alt", "shift", "cmd") if m in mods]
    return ordered, key


def _whole_word_match(candidate: str, pattern: str) -> bool:
    c = str(candidate or "").strip().casefold()
    p = str(pattern or "").strip().casefold()
    if not c or not p:
        return False
    return bool(re.search(rf"(?<!\w){re.escape(p)}(?!\w)", c))


def is_protected_security_prompt(front_app: str) -> bool:
    low = str(front_app or "").strip().casefold()
    return bool(low and any(p in low for p in _PROTECTED_PROMPTS))


def is_own_malaria_window(fw: dict[str, str]) -> bool:
    title = str(fw.get("title") or "")
    return bool(title and _OWN_WINDOW_TITLE_RE.search(title))


def validate_host_url(raw_url: str) -> str:
    trimmed = str(raw_url or "").strip()
    parsed = urllib.parse.urlparse(trimmed)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f'only http:// and https:// URLs are allowed in host navigate (got "{raw_url}")')
    host = parsed.hostname.lower()
    if host in ("169.254.169.254", "metadata.google.internal"):
        raise ValueError(f'access to cloud metadata host "{host}" is blocked')
    return trimmed


def classify_action_risk(
    action: dict[str, Any],
    front_app: str,
    blocked_apps: list[str],
    allowed_apps: Optional[list[str]] = None,
    front_title: str = "",
    is_human_takeover: bool = False,
) -> dict[str, Any]:
    op = str(action.get("action") or "").strip().lower()
    low_front = front_app.lower()
    target_app = str(action.get("name") or "").strip()
    low_target = target_app.lower()
    allowed_list = allowed_apps or []

    # 1. OS security dialog protection (always halt for human)
    if op not in ("screenshot", "zoom", "wait", "navigate") and is_protected_security_prompt(front_app):
        return {
            "blocked": True,
            "reason": (
                f'An operating system security prompt ({front_app}) is on screen, and only the user can answer it. '
                "Ask the user to deal with it."
            ),
        }

    # 2. Explicit blocked apps (whole-word match; blocking always wins over allowed_apps)
    for b in blocked_apps:
        if _whole_word_match(front_app, b) or _whole_word_match(target_app, b):
            return {
                "blocked": True,
                "reason": f'Application "{b}" is blocked in Computer Use settings. Do not try again; tell the user.',
            }

    # 3. Own-Window Guard (prevent AI from clicking/typing inside Malaria's own chat UI)
    if not is_human_takeover and op in ("click", "double_click", "triple_click", "right_click", "middle_click", "drag", "type", "fill", "key", "scroll"):
        if is_own_malaria_window({"app": front_app, "title": front_title}):
            return {
                "blocked": True,
                "reason": (
                    "The frontmost window is Project-Malaria's own UI, which Host Computer Use does not control. "
                    'Use `open_app` or `navigate` (with a URL) first to focus another app or webpage.'
                ),
            }

    # 4. Shortcut guardrails
    if op == "key":
        mods, key = _normalize_chord(str(action.get("keys") or action.get("text") or ""))
        chord = "+".join([*mods, key]) if key else "+".join(mods)
        if chord in _BLOCKED_SHORTCUTS:
            return {"blocked": True, "reason": f'OS shortcut "{chord}" is permanently blocked for safety.'}
        if chord in _RISKY_SHORTCUTS:
            return {"requires_approval": True, "reason": f'Shortcut "{chord}" may close apps or delete files.'}

    # 5. Sensitive app guardrails (always require approval even if in allowed_apps)
    mutating_ops = ("click", "double_click", "triple_click", "right_click", "middle_click", "drag", "type", "fill", "key", "open_app")
    if op in mutating_ops:
        check_name = low_target if op == "open_app" and low_target else low_front
        for sens in _SENSITIVE_APPS:
            if sens in check_name:
                label = target_app or front_app or sens
                return {
                    "requires_approval": True,
                    "reason": f'Target application "{label}" is a sensitive macOS system/terminal/credential app.',
                }
        # If an explicit allowed_apps allowlist is configured, ask approval for apps outside it
        if allowed_list and check_name:
            subject = target_app if (op == "open_app" and target_app) else front_app
            if subject and not any(_whole_word_match(subject, a) for a in allowed_list):
                return {
                    "requires_approval": True,
                    "reason": f'Application "{subject}" is not in Computer Use allowed_apps.',
                }

    return {"blocked": False, "requires_approval": False}


def _png_dimensions(png: bytes, fallback_w: int, fallback_h: int) -> tuple[int, int]:
    if len(png) > 24 and png[:8] == b"\x89PNG\r\n\x1a\n":
        return (int.from_bytes(png[16:20], "big"), int.from_bytes(png[20:24], "big"))
    return (fallback_w, fallback_h)


def _decode_png_rgb_patch(png: bytes, cx: int, cy: int, radius: int = 24) -> Optional[bytes]:
    """Pure-stdlib PNG decoder for a small square patch around (cx, cy) to power Target-Moved Guard."""
    if len(png) < 33 or png[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos = 8
    width = height = bit_depth = color_type = 0
    idat = bytearray()
    while pos + 8 <= len(png):
        length = struct.unpack(">I", png[pos:pos + 4])[0]
        ctype = png[pos + 4:pos + 8]
        data = png[pos + 8:pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR" and len(data) >= 13:
            width, height, bit_depth, color_type = struct.unpack(">IIBB", data[:10])
        elif ctype == b"IDAT":
            idat.extend(data)
        elif ctype == b"IEND":
            break
    if bit_depth != 8 or color_type not in (2, 6) or width <= 0 or height <= 0:
        return None
    bpp = 4 if color_type == 6 else 3
    stride = width * bpp
    try:
        raw = zlib.decompress(bytes(idat))
    except Exception:
        return None
    if len(raw) < height * (stride + 1):
        return None

    y0 = max(0, cy - radius)
    y1 = min(height - 1, cy + radius)
    x0 = max(0, cx - radius)
    x1 = min(width - 1, cx + radius)

    # Reconstruct scanlines up to y1 (standard PNG filters 0..4)
    prev = bytearray(stride)
    patch = bytearray()
    offset = 0
    for y in range(y1 + 1):
        ftype = raw[offset]
        row = bytearray(raw[offset + 1:offset + 1 + stride])
        offset += 1 + stride
        if ftype == 1:  # Sub
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif ftype == 2:  # Up
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif ftype == 3:  # Average
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[i] = (row[i] + pr) & 0xFF
        if y >= y0:
            # Sample every 2nd pixel in RGB for fast robust comparison
            for x in range(x0, x1 + 1, 2):
                idx = x * bpp
                patch.extend(row[idx:idx + 3])
        prev = row
    return bytes(patch)


def _target_patch_moved(before_png: bytes, after_png: bytes, ix: int, iy: int) -> bool:
    """Return True if the visual patch around (ix, iy) changed significantly between captures."""
    if not before_png or not after_png:
        return False
    if before_png == after_png:
        return False
    p1 = _decode_png_rgb_patch(before_png, ix, iy, radius=22)
    p2 = _decode_png_rgb_patch(after_png, ix, iy, radius=22)
    if not p1 or not p2 or len(p1) != len(p2):
        return False
    diff_channels = sum(1 for a, b in zip(p1, p2) if abs(a - b) > 18)
    ratio = diff_channels / float(len(p1))
    return ratio > 0.22


def capture_screenshot(max_width: int = 1280, display_index: int = 1, update_cache: bool = True) -> tuple[bytes, int, int]:
    global _LAST_PNG, _LAST_PNG_SHA, _LAST_PNG_SIZE, _LAST_PNG_DISPLAY, _LAST_PNG_AT, _FRAME_VERSION
    if sys.platform != "darwin":
        raise RuntimeError("Host desktop screenshots are only supported on macOS")
    _, _, dw, dh, norm_disp = _display_bounds(display_index)
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
        tmp_path = tf.name
    try:
        cmd = ["screencapture", "-x", "-t", "png"]
        if norm_disp >= 1:
            cmd.extend(["-D", str(norm_disp)])
        cmd.append(tmp_path)
        subprocess.check_call(cmd, timeout=8.0)
        if max_width > 0:
            subprocess.call(
                ["sips", "--resampleWidth", str(max_width), tmp_path, "--out", tmp_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=6.0,
            )
        with open(tmp_path, "rb") as f:
            png = f.read()
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    img_w, img_h = _png_dimensions(png, int(dw), int(dh))
    if update_cache:
        with _FRAME_LOCK:
            _LAST_PNG = png
            _LAST_PNG_SHA = hashlib.sha256(png).hexdigest()[:16]
            _LAST_PNG_SIZE = (img_w, img_h)
            _LAST_PNG_DISPLAY = norm_disp
            _LAST_PNG_AT = time.time()
            _FRAME_VERSION += 1
    return png, img_w, img_h


def capture_zoom_region(
    region: list[float],
    coord_mode: str = "pixels",
    display_index: int = 1,
) -> tuple[bytes, int, int, dict[str, int]]:
    """Capture a zoomed/cropped region [left, top, right, bottom] using native macOS `sips`."""
    if not isinstance(region, (list, tuple)) or len(region) != 4:
        raise ValueError("zoom requires region: [left, top, right, bottom]")
    # Capture native-resolution display first for sharp zoom
    _, _, dw, dh, norm_disp = _display_bounds(display_index)
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
        tmp_path = tf.name
    try:
        subprocess.check_call(["screencapture", "-x", "-D", str(norm_disp), "-t", "png", tmp_path], timeout=8.0)
        with open(tmp_path, "rb") as f:
            raw_png = f.read()
        full_w, full_h = _png_dimensions(raw_png, int(dw), int(dh))

        with _FRAME_LOCK:
            ref_w, ref_h = _LAST_PNG_SIZE

        l, t, r, b = [float(v) for v in region]
        if coord_mode == "grid":
            x1 = int(round(max(0.0, min(1000.0, l)) / 1000.0 * full_w))
            y1 = int(round(max(0.0, min(1000.0, t)) / 1000.0 * full_h))
            x2 = int(round(max(0.0, min(1000.0, r)) / 1000.0 * full_w))
            y2 = int(round(max(0.0, min(1000.0, b)) / 1000.0 * full_h))
        else:
            sx = full_w / float(ref_w or full_w)
            sy = full_h / float(ref_h or full_h)
            x1 = int(round(max(0.0, l * sx)))
            y1 = int(round(max(0.0, t * sy)))
            x2 = int(round(min(full_w, r * sx)))
            y2 = int(round(min(full_h, b * sy)))

        if x2 < x1:
            x1, x2 = x2, x1
        if y2 < y1:
            y1, y2 = y2, y1
        cw = max(64, min(full_w - x1, x2 - x1))
        ch = max(64, min(full_h - y1, y2 - y1))

        subprocess.check_call(
            ["sips", "--cropOffset", str(y1), str(x1), "--cropToHeightWidth", str(ch), str(cw), tmp_path, "--out", tmp_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=6.0,
        )
        # Keep zoom output sharp and bounded (up to 1280px wide)
        if cw > 1280:
            subprocess.call(
                ["sips", "--resampleWidth", "1280", tmp_path, "--out", tmp_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=6.0,
            )
        with open(tmp_path, "rb") as f:
            crop_png = f.read()
        out_w, out_h = _png_dimensions(crop_png, cw, ch)
        return crop_png, out_w, out_h, {"left": x1, "top": y1, "width": cw, "height": ch}
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def _map_point(x: float, y: float, coord_mode: str, img_w: int, img_h: int, display_index: int = 1) -> tuple[_Point, int, int]:
    """Return (desktop _Point, image_px_x, image_px_y)."""
    ox, oy, dw, dh, _ = _display_bounds(display_index)
    if coord_mode == "grid":
        nx = max(0.0, min(1000.0, float(x))) / 1000.0
        ny = max(0.0, min(1000.0, float(y))) / 1000.0
        px = ox + nx * dw
        py = oy + ny * dh
        ix = int(round(nx * (img_w or dw)))
        iy = int(round(ny * (img_h or dh)))
    else:
        sx = dw / float(img_w or dw)
        sy = dh / float(img_h or dh)
        ix = int(round(max(0.0, min(float(img_w or dw) - 1.0, float(x)))))
        iy = int(round(max(0.0, min(float(img_h or dh) - 1.0, float(y)))))
        px = ox + max(0.0, min(dw - 1.0, float(x) * sx))
        py = oy + max(0.0, min(dh - 1.0, float(y) * sy))
    return _Point(px, py), ix, iy


def _post(ev):
    cg, cf = _ensure_frameworks()
    if ev and cg is not None:
        cg.CGEventPost(_EVENT_TAP_HID, ev)
        cf.CFRelease(ev)
        time.sleep(0.008)


def _modifier_flags(modifiers: Any) -> int:
    if not modifiers:
        return 0
    if isinstance(modifiers, str):
        mods, _ = _normalize_chord(modifiers)
    elif isinstance(modifiers, (list, tuple)):
        mods = []
        for m in modifiers:
            mm, _ = _normalize_chord(str(m))
            mods.extend(mm)
    else:
        return 0
    flags = 0
    for m in mods:
        flags |= _FLAGS.get(m, 0)
    return flags


def _click(pt: _Point, button: str = "left", count: int = 1, modifiers: Any = None):
    global _AI_PLACED_CURSOR
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
    btn = _MOUSE_BUTTON.get(button, 0)
    down_t = _MOUSE_DOWN.get(button, 1)
    up_t = _MOUSE_UP.get(button, 2)
    flags = _modifier_flags(modifiers)
    _post(cg.CGEventCreateMouseEvent(None, _MOUSE_MOVED, pt, btn))
    for i in range(1, count + 1):
        ev_down = cg.CGEventCreateMouseEvent(None, down_t, pt, btn)
        cg.CGEventSetIntegerValueField(ev_down, _FIELD_CLICK_STATE, i)
        if flags:
            cg.CGEventSetFlags(ev_down, flags)
        _post(ev_down)
        ev_up = cg.CGEventCreateMouseEvent(None, up_t, pt, btn)
        cg.CGEventSetIntegerValueField(ev_up, _FIELD_CLICK_STATE, i)
        if flags:
            cg.CGEventSetFlags(ev_up, flags)
        _post(ev_up)
    _AI_PLACED_CURSOR = (float(pt.x), float(pt.y))


def _type_unicode(text: str, check_failsafe: bool = True) -> Optional[str]:
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
    # Chunked UTF-16LE typing — works for Thai/English/symbols and honors Corner Failsafe mid-stream
    for start in range(0, len(text), _TYPE_CHUNK):
        if check_failsafe:
            halt = _check_corner_failsafe()
            if halt:
                return halt
        chunk = text[start:start + _TYPE_CHUNK]
        for ch in chunk:
            if ch == "\n":
                _press_chord("enter")
                continue
            encoded = ch.encode("utf-16-le")
            arr = (ctypes.c_uint16 * (len(encoded) // 2)).from_buffer_copy(encoded)
            ev_down = cg.CGEventCreateKeyboardEvent(None, 0, True)
            cg.CGEventKeyboardSetUnicodeString(ev_down, len(arr), arr)
            _post(ev_down)
            ev_up = cg.CGEventCreateKeyboardEvent(None, 0, False)
            cg.CGEventKeyboardSetUnicodeString(ev_up, len(arr), arr)
            _post(ev_up)
    return None


def _press_chord(raw: str):
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
    mods, key = _normalize_chord(raw)
    if key not in _KEYCODES:
        raise ValueError(f"unsupported key: {raw}")
    code = _KEYCODES[key]
    flags = 0
    for m in mods:
        flags |= _FLAGS.get(m, 0)
    ev_down = cg.CGEventCreateKeyboardEvent(None, code, True)
    if flags:
        cg.CGEventSetFlags(ev_down, flags)
    _post(ev_down)
    ev_up = cg.CGEventCreateKeyboardEvent(None, code, False)
    if flags:
        cg.CGEventSetFlags(ev_up, flags)
    _post(ev_up)


def _scroll(direction: str, amount: int, pt: Optional[_Point] = None):
    global _AI_PLACED_CURSOR
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
    if pt is not None:
        _post(cg.CGEventCreateMouseEvent(None, _MOUSE_MOVED, pt, 0))
        _AI_PLACED_CURSOR = (float(pt.x), float(pt.y))
    steps = max(1, min(30, int(amount or 3))) * _LINES_PER_NOTCH
    dy = steps if direction == "up" else (-steps if direction == "down" else 0)
    dx = steps if direction == "left" else (-steps if direction == "right" else 0)
    ev = cg.CGEventCreateScrollWheelEvent2(None, _SCROLL_UNIT_LINE, 2, dy, dx, 0)
    _post(ev)


def host_status() -> dict[str, Any]:
    if sys.platform != "darwin":
        return {
            "available": False,
            "platform": sys.platform,
            "reason": "Host desktop bridge requires macOS",
            "permissions": {"screen": None, "input": None},
        }
    perms = permissions()
    displays = list_displays()
    d0 = displays[0] if displays else {"width": 1440, "height": 900}
    fw = frontmost_window()
    with _FRAME_LOCK:
        ver = _FRAME_VERSION
        has_frame = bool(_LAST_PNG)
        active_disp = _LAST_PNG_DISPLAY
    return {
        "available": True,
        "platform": "macos",
        "permissions": perms,
        "display": {"width": int(d0["width"]), "height": int(d0["height"])},
        "displays": displays,
        "active_display": active_disp,
        "front_window": fw,
        "idle_seconds": idle_seconds(),
        "frame_version": ver,
        "has_frame": has_frame,
    }


def _track_repeated_miss(session_key: str, click_pt: Optional[tuple[int, int]], img_w: int, img_h: int, before_sha: str, after_sha: str) -> Optional[str]:
    if click_pt is None or not before_sha or before_sha != after_sha:
        _SESSION_MISSES.pop(session_key, None)
        return None
    cx, cy = float(click_pt[0]), float(click_pt[1])
    prev = _SESSION_MISSES.get(session_key)
    threshold = _SAME_SPOT_RATIO * max(img_w, img_h, 1)
    if prev and math.hypot(cx - prev[1], cy - prev[2]) <= threshold:
        cnt = prev[0] + 1
    else:
        cnt = 1
    _SESSION_MISSES[session_key] = (cnt, cx, cy, after_sha)
    if cnt >= 2:
        return (
            f"{cnt} consecutive clicks around ({int(cx)}, {int(cy)}) caused zero visual change on screen. "
            "Do NOT click that exact spot again: call `zoom` on that region to see the target clearly, or use keyboard shortcuts."
        )
    return None


def execute_host_actions(payload: dict[str, Any]) -> dict[str, Any]:
    global _AI_PLACED_CURSOR, _LAST_REST_CORNER
    if sys.platform != "darwin":
        return {"ok": False, "error": "Host desktop bridge requires macOS"}
    perms = permissions()
    coord_mode = str(payload.get("coord_mode") or "pixels")
    approved = bool(payload.get("approved", False))
    is_human = bool(payload.get("human_takeover", False))
    session_key = str(payload.get("session") or "default")
    blocked_apps = [str(x) for x in (payload.get("blocked_apps") or []) if str(x).strip()]
    allowed_apps = [str(x) for x in (payload.get("allowed_apps") or []) if str(x).strip()]
    actions = payload.get("actions") if isinstance(payload.get("actions"), list) else [payload]
    actions = actions[:8]

    with _LOCK:
        # Record initial cursor if it was already resting in a corner before a read-only screenshot
        if not is_human:
            cur_pt = cursor_position()
            if cur_pt and _is_in_screen_corner(cur_pt) and all(str(a.get("action") or "").lower() in ("screenshot", "zoom", "wait") for a in actions):
                _LAST_REST_CORNER = cur_pt
            elif any(str(a.get("action") or "").lower() not in ("screenshot", "zoom", "wait") for a in actions):
                halt = _check_corner_failsafe()
                if halt:
                    return {"ok": False, "stopped_by_user": True, "blocked": True, "error": halt, "permissions": perms}

        fw = frontmost_window()
        for act in actions:
            risk = classify_action_risk(
                act,
                fw.get("app", ""),
                blocked_apps,
                allowed_apps=allowed_apps,
                front_title=fw.get("title", ""),
                is_human_takeover=is_human,
            )
            if risk.get("blocked"):
                return {"ok": False, "blocked": True, "error": risk["reason"], "front_window": fw, "permissions": perms}
            if risk.get("requires_approval") and not approved:
                return {"ok": False, "requires_approval": True, "reason": risk["reason"], "front_window": fw, "permissions": perms}

        # Active display selection
        with _FRAME_LOCK:
            display_idx = int(payload.get("display") or _LAST_PNG_DISPLAY or 1)
            prev_png = _LAST_PNG
            prev_sha = _LAST_PNG_SHA
            prev_at = _LAST_PNG_AT
            img_w, img_h = _LAST_PNG_SIZE

        for act in actions:
            if act.get("display"):
                display_idx = max(1, int(act["display"]))

        _, _, dw, dh, display_idx = _display_bounds(display_idx)
        if not img_w or not img_h:
            img_w = min(1280, int(dw))
            img_h = int(round(dh * (img_w / float(dw or 1))))

        results = []
        notes: list[str] = []
        zoom_result: Optional[tuple[bytes, int, int, dict[str, int]]] = None
        last_click_img_pt: Optional[tuple[int, int]] = None
        checked_target_moved = False

        for act in actions:
            op = str(act.get("action") or "").strip().lower()
            if not is_human and op not in ("screenshot", "zoom", "wait"):
                halt = _check_corner_failsafe()
                if halt:
                    return {"ok": False, "stopped_by_user": True, "blocked": True, "error": halt, "permissions": perms}

            if op in ("click", "double_click", "triple_click", "right_click", "middle_click", "move", "hover", "drag", "scroll", "type", "fill", "key"):
                if perms.get("input") is False:
                    app_label = os.environ.get("MALARIA_HOST_APP_NAME") or "Malaria Host Bridge"
                    return {
                        "ok": False,
                        "error": (
                            f'macOS Accessibility (Input) permission is OFF for "{app_label}". '
                            f'Click "เปิดสิทธิ์" in the Computer Use panel and toggle "{app_label}" ON in System Settings → Privacy & Security → Accessibility. '
                            "(Note: `screenshot`, `zoom`, `navigate`, and `open_app` still work without Accessibility.)"
                        ),
                        "permissions": perms,
                    }

            if op == "screenshot":
                if act.get("display"):
                    display_idx = max(1, int(act["display"]))
                results.append({"ok": True, "op": op, "display": display_idx})

            elif op == "zoom":
                region = act.get("region")
                try:
                    crop_png, zw, zh, crop_box = capture_zoom_region(region, coord_mode=coord_mode, display_index=display_idx)
                    zoom_result = (crop_png, zw, zh, crop_box)
                    results.append({"ok": True, "op": op, "region": crop_box, "size": {"width": zw, "height": zh}})
                except Exception as ze:
                    return {"ok": False, "error": f"zoom failed: {ze}", "permissions": perms}

            elif op in ("navigate", "open_url"):
                raw_url = str(act.get("url") or act.get("text") or "").strip()
                try:
                    valid_url = validate_host_url(raw_url)
                except ValueError as ve:
                    return {"ok": False, "blocked": True, "error": str(ve), "permissions": perms}
                app_name = str(act.get("name") or "").strip()
                cmd = ["open", "-a", app_name, valid_url] if app_name else ["open", valid_url]
                subprocess.check_call(cmd, timeout=8.0)
                time.sleep(1.2)
                results.append({"ok": True, "op": "navigate", "url": valid_url, "app": app_name or "default_browser"})

            elif op in ("click", "double_click", "triple_click", "right_click", "middle_click"):
                pt, ix, iy = _map_point(act["x"], act["y"], coord_mode, img_w, img_h, display_idx)
                # Target-Moved Guard (Unsloth parity): verify target pixels didn't shift before AI clicks
                if not is_human and not checked_target_moved and prev_png and (time.time() - prev_at) > 0.6:
                    checked_target_moved = True
                    now_png, nw, nh = capture_screenshot(max_width=1280, display_index=display_idx, update_cache=True)
                    if _target_patch_moved(prev_png, now_png, ix, iy):
                        fw_now = frontmost_window()
                        return {
                            "ok": True,
                            "target_moved": True,
                            "steps": results,
                            "notes": [
                                "The screen around that click point changed after the previous screenshot, so the click was aborted for safety. "
                                "Inspect this updated screenshot and pick the target again."
                            ],
                            "front_window": fw_now,
                            "viewport": {"width": nw, "height": nh},
                            "display": display_idx,
                            "permissions": perms,
                            "frame_version": _FRAME_VERSION,
                            "png_base64": base64.b64encode(now_png).decode("ascii"),
                        }
                btn = "right" if op == "right_click" else ("middle" if op == "middle_click" else "left")
                cnt = 3 if op == "triple_click" else (2 if op == "double_click" else 1)
                _click(pt, button=btn, count=cnt, modifiers=act.get("modifiers"))
                last_click_img_pt = (ix, iy)
                results.append({"ok": True, "op": op, "x": round(pt.x), "y": round(pt.y)})

            elif op in ("move", "hover"):
                cg, _ = _ensure_frameworks()
                pt, _, _ = _map_point(act["x"], act["y"], coord_mode, img_w, img_h, display_idx)
                _post(cg.CGEventCreateMouseEvent(None, _MOUSE_MOVED, pt, 0))
                _AI_PLACED_CURSOR = (float(pt.x), float(pt.y))
                results.append({"ok": True, "op": op})

            elif op == "drag":
                cg, _ = _ensure_frameworks()
                p1, _, _ = _map_point(act["x"], act["y"], coord_mode, img_w, img_h, display_idx)
                p2, _, _ = _map_point(act["to_x"], act["to_y"], coord_mode, img_w, img_h, display_idx)
                _post(cg.CGEventCreateMouseEvent(None, _MOUSE_DOWN["left"], p1, 0))
                for step in range(1, _DRAG_STEPS + 1):
                    t = step / float(_DRAG_STEPS)
                    pm = _Point(p1.x + (p2.x - p1.x) * t, p1.y + (p2.y - p1.y) * t)
                    _post(cg.CGEventCreateMouseEvent(None, _MOUSE_DRAGGED["left"], pm, 0))
                _post(cg.CGEventCreateMouseEvent(None, _MOUSE_UP["left"], p2, 0))
                _AI_PLACED_CURSOR = (float(p2.x), float(p2.y))
                results.append({"ok": True, "op": op})

            elif op in ("type", "fill"):
                if act.get("x") is not None and act.get("y") is not None:
                    pt, _, _ = _map_point(act["x"], act["y"], coord_mode, img_w, img_h, display_idx)
                    _click(pt)
                if act.get("clear"):
                    _press_chord("cmd+a")
                    _press_chord("backspace")
                text = str(act.get("text") or "")
                halt = _type_unicode(text, check_failsafe=not is_human)
                if halt:
                    return {"ok": False, "stopped_by_user": True, "blocked": True, "error": halt, "permissions": perms}
                if act.get("submit"):
                    _press_chord("enter")
                results.append({"ok": True, "op": op, "length": len(text), "submit": bool(act.get("submit"))})

            elif op == "key":
                _press_chord(str(act.get("keys") or act.get("text") or ""))
                results.append({"ok": True, "op": op})

            elif op == "scroll":
                pt = None
                if act.get("x") is not None and act.get("y") is not None:
                    pt, _, _ = _map_point(act["x"], act["y"], coord_mode, img_w, img_h, display_idx)
                _scroll(str(act.get("direction") or "down").lower(), int(act.get("amount") or 3), pt)
                results.append({"ok": True, "op": op})

            elif op == "wait":
                secs = max(0.1, min(10.0, float(act.get("seconds") or 1.0)))
                end_t = time.monotonic() + secs
                while time.monotonic() < end_t:
                    if not is_human:
                        halt = _check_corner_failsafe()
                        if halt:
                            return {"ok": False, "stopped_by_user": True, "blocked": True, "error": halt, "permissions": perms}
                    time.sleep(min(0.15, max(0.01, end_t - time.monotonic())))
                results.append({"ok": True, "op": op})

            elif op == "open_app":
                app_name = str(act.get("name") or "").strip()
                if not app_name or len(app_name) > 80:
                    return {"ok": False, "error": "invalid application name", "permissions": perms}
                subprocess.check_call(["open", "-a", app_name], timeout=6.0)
                time.sleep(0.8)
                fw_opened = frontmost_window()
                if fw_opened.get("app") and not _whole_word_match(fw_opened["app"], app_name):
                    notes.append(
                        f'Opened "{app_name}", but {_fence_text(fw_opened["app"])} is currently in front. Look at the screenshot before clicking.'
                    )
                results.append({"ok": True, "op": op, "name": app_name})

            else:
                return {"ok": False, "error": f'unsupported host macOS action "{op}"', "permissions": perms}

        # Small settle delay after mutating actions so UI updates before screenshot
        if any(str(a.get("action") or "").lower() not in ("screenshot", "zoom", "wait") for a in actions):
            time.sleep(0.25)

        if zoom_result is not None:
            png, w, h, crop_box = zoom_result
            fw_after = frontmost_window()
            return {
                "ok": True,
                "zoomed": True,
                "zoom_region": crop_box,
                "steps": results,
                "notes": notes,
                "front_window": fw_after,
                "viewport": {"width": w, "height": h},
                "display": display_idx,
                "permissions": perms,
                "frame_version": _FRAME_VERSION,
                "png_base64": base64.b64encode(png).decode("ascii"),
            }

        png, w, h = capture_screenshot(max_width=1280, display_index=display_idx, update_cache=True)
        with _FRAME_LOCK:
            after_sha = _LAST_PNG_SHA
        if not is_human and len(actions) == 1 and last_click_img_pt is not None:
            miss_note = _track_repeated_miss(session_key, last_click_img_pt, w, h, prev_sha, after_sha)
            if miss_note:
                notes.append(miss_note)
        else:
            _SESSION_MISSES.pop(session_key, None)

        fw_after = frontmost_window()
        return {
            "ok": True,
            "steps": results,
            "notes": notes,
            "front_window": fw_after,
            "viewport": {"width": w, "height": h},
            "display": display_idx,
            "permissions": perms,
            "frame_version": _FRAME_VERSION,
            "png_base64": base64.b64encode(png).decode("ascii"),
        }
