#!/usr/bin/env python3
"""
Project-Malaria — macOS Host Desktop Computer-Use Bridge
========================================================
Imported by pipeline/control_plane.py (:8010) on the macOS host so ARTEX (inside
Docker via host.docker.internal:8010) can optionally see and control real macOS
applications when the user switches Computer Use to "Host Mac" mode.

Uses pure macOS frameworks via ctypes (ApplicationServices + CoreFoundation) +
built-in `screencapture`, `sips`, `osascript`, and `open -a` — zero third-party
Python dependencies required.
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.util
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Optional

_LOCK = threading.Lock()
_FRAME_LOCK = threading.Lock()
_LAST_PNG: bytes = b""
_LAST_PNG_AT: float = 0.0
_FRAME_VERSION: int = 0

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

_SENSITIVE_APPS = (
    "terminal", "iterm", "warp", "kitty", "alacritty", "wezterm", "ghostty",
    "1password", "bitwarden", "keepass", "keychain", "lastpass", "dashlane",
    "passwords", "authenticator", "system settings", "system preferences",
    "disk utility", "activity monitor", "script editor", "automator", "installer",
    "securityagent", "loginwindow", "authorizationhost",
)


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
    sig(cg, "CGDisplayBounds", _Rect, u32)
    sig(cg, "CGEventCreateMouseEvent", ref, ref, u32, _Point, u32)
    sig(cg, "CGEventCreateKeyboardEvent", ref, ref, ctypes.c_uint16, ctypes.c_bool)
    sig(cg, "CGEventCreateScrollWheelEvent2", ref, ref, u32, u32, i32, i32, i32)
    sig(cg, "CGEventSetIntegerValueField", None, ref, u32, ctypes.c_int64)
    sig(cg, "CGEventSetFlags", None, ref, u64)
    sig(cg, "CGEventKeyboardSetUnicodeString", None, ref, ctypes.c_ulong, ctypes.c_void_p)
    sig(cg, "CGEventPost", None, u32, ref)
    sig(cg, "CGEventSourceSecondsSinceLastEventType", ctypes.c_double, i32, u32)
    sig(cg, "AXIsProcessTrusted", ctypes.c_bool)
    sig(cg, "CGPreflightScreenCaptureAccess", ctypes.c_bool)
    sig(cg, "CGRequestScreenCaptureAccess", ctypes.c_bool)
    sig(cg, "CGPreflightPostEventAccess", ctypes.c_bool)
    sig(cg, "CGRequestPostEventAccess", ctypes.c_bool)
    sig(cf, "CFRelease", None, ref)

    _CG, _CF = cg, cf
    return _CG, _CF


def _display_bounds() -> tuple[float, float, float, float]:
    cg, _ = _ensure_frameworks()
    if cg is None:
        return (0.0, 0.0, 1440.0, 900.0)
    did = cg.CGMainDisplayID()
    rect = cg.CGDisplayBounds(did)
    return (float(rect.origin.x), float(rect.origin.y), float(rect.size.width), float(rect.size.height))


def permissions() -> dict[str, Optional[bool]]:
    if sys.platform != "darwin":
        return {"screen": None, "input": None}
    cg, _ = _ensure_frameworks()
    if cg is None:
        return {"screen": None, "input": None}
    screen_ok = bool(cg.CGPreflightScreenCaptureAccess()) if hasattr(cg, "CGPreflightScreenCaptureAccess") else None
    ax_ok = bool(cg.AXIsProcessTrusted()) if hasattr(cg, "AXIsProcessTrusted") else None
    post_ok = bool(cg.CGPreflightPostEventAccess()) if hasattr(cg, "CGPreflightPostEventAccess") else None
    input_ok = ax_ok if post_ok is None else (bool(ax_ok) and bool(post_ok))
    return {"screen": screen_ok, "input": input_ok}


def request_permission(kind: str) -> dict[str, Any]:
    if sys.platform != "darwin":
        return {"ok": False, "error": "Host desktop bridge requires macOS"}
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
        # kCGEventSourceStateCombinedSessionState = 0, kCGAnyInputEventType = 0xFFFFFFFF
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


def classify_action_risk(action: dict[str, Any], front_app: str, blocked_apps: list[str]) -> dict[str, Any]:
    op = str(action.get("action") or "").strip().lower()
    low_front = front_app.lower()
    target_app = str(action.get("name") or "").strip()
    low_target = target_app.lower()

    # Check explicit blocked apps
    for b in blocked_apps:
        b_low = b.strip().lower()
        if not b_low:
            continue
        if (low_front and b_low in low_front) or (low_target and b_low in low_target):
            return {"blocked": True, "reason": f'Application "{b}" is blocked in Computer Use settings.'}

    if op == "key":
        mods, key = _normalize_chord(str(action.get("keys") or action.get("text") or ""))
        chord = "+".join([*mods, key]) if key else "+".join(mods)
        if chord in _BLOCKED_SHORTCUTS:
            return {"blocked": True, "reason": f'OS shortcut "{chord}" is permanently blocked for safety.'}
        if chord in _RISKY_SHORTCUTS:
            return {"requires_approval": True, "reason": f'Shortcut "{chord}" may close apps or delete files.'}

    if op in ("click", "double_click", "right_click", "drag", "type", "fill", "key", "open_app"):
        check_name = low_target if op == "open_app" and low_target else low_front
        for sens in _SENSITIVE_APPS:
            if sens in check_name:
                label = target_app or front_app or sens
                return {
                    "requires_approval": True,
                    "reason": f'Target application "{label}" is a sensitive macOS system/terminal/credential app.',
                }

    return {"blocked": False, "requires_approval": False}


def capture_screenshot(max_width: int = 1280) -> tuple[bytes, int, int]:
    global _LAST_PNG, _LAST_PNG_AT, _FRAME_VERSION
    if sys.platform != "darwin":
        raise RuntimeError("Host desktop screenshots are only supported on macOS")
    _, _, dw, dh = _display_bounds()
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
        tmp_path = tf.name
    try:
        subprocess.check_call(["screencapture", "-x", "-t", "png", tmp_path], timeout=8.0)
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
    # Measure resulting image size via PNG IHDR header (bytes 16..24)
    img_w, img_h = int(dw), int(dh)
    if len(png) > 24 and png[:8] == b"\x89PNG\r\n\x1a\n":
        img_w = int.from_bytes(png[16:20], "big")
        img_h = int.from_bytes(png[20:24], "big")
    with _FRAME_LOCK:
        _LAST_PNG = png
        _LAST_PNG_AT = time.time()
        _FRAME_VERSION += 1
    return png, img_w, img_h


def _map_point(x: float, y: float, coord_mode: str, img_w: int, img_h: int) -> _Point:
    ox, oy, dw, dh = _display_bounds()
    if coord_mode == "grid":
        px = ox + (max(0.0, min(1000.0, float(x))) / 1000.0) * dw
        py = oy + (max(0.0, min(1000.0, float(y))) / 1000.0) * dh
    else:
        sx = dw / float(img_w or dw)
        sy = dh / float(img_h or dh)
        px = ox + max(0.0, min(dw - 1.0, float(x) * sx))
        py = oy + max(0.0, min(dh - 1.0, float(y) * sy))
    return _Point(px, py)


def _post(ev):
    cg, cf = _ensure_frameworks()
    if ev and cg is not None:
        cg.CGEventPost(_EVENT_TAP_HID, ev)
        cf.CFRelease(ev)
        time.sleep(0.008)


def _click(pt: _Point, button: str = "left", count: int = 1):
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
    btn = _MOUSE_BUTTON.get(button, 0)
    down_t = _MOUSE_DOWN.get(button, 1)
    up_t = _MOUSE_UP.get(button, 2)
    _post(cg.CGEventCreateMouseEvent(None, _MOUSE_MOVED, pt, btn))
    for i in range(1, count + 1):
        ev_down = cg.CGEventCreateMouseEvent(None, down_t, pt, btn)
        cg.CGEventSetIntegerValueField(ev_down, _FIELD_CLICK_STATE, i)
        _post(ev_down)
        ev_up = cg.CGEventCreateMouseEvent(None, up_t, pt, btn)
        cg.CGEventSetIntegerValueField(ev_up, _FIELD_CLICK_STATE, i)
        _post(ev_up)


def _type_unicode(text: str):
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
    # UTF-16LE code units — works cleanly for Thai, English, and symbols!
    for ch in text:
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
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
    if pt is not None:
        _post(cg.CGEventCreateMouseEvent(None, _MOUSE_MOVED, pt, 0))
    steps = max(1, min(20, int(amount or 3))) * _LINES_PER_NOTCH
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
    _, _, dw, dh = _display_bounds()
    fw = frontmost_window()
    with _FRAME_LOCK:
        ver = _FRAME_VERSION
        has_frame = bool(_LAST_PNG)
    return {
        "available": True,
        "platform": "macos",
        "permissions": perms,
        "display": {"width": int(dw), "height": int(dh)},
        "front_window": fw,
        "idle_seconds": idle_seconds(),
        "frame_version": ver,
        "has_frame": has_frame,
    }


def execute_host_actions(payload: dict[str, Any]) -> dict[str, Any]:
    if sys.platform != "darwin":
        return {"ok": False, "error": "Host desktop bridge requires macOS"}
    perms = permissions()
    coord_mode = str(payload.get("coord_mode") or "pixels")
    approved = bool(payload.get("approved", False))
    blocked_apps = [str(x) for x in (payload.get("blocked_apps") or []) if str(x).strip()]
    actions = payload.get("actions") if isinstance(payload.get("actions"), list) else [payload]
    actions = actions[:8]

    with _LOCK:
        fw = frontmost_window()
        for act in actions:
            risk = classify_action_risk(act, fw.get("app", ""), blocked_apps)
            if risk.get("blocked"):
                return {"ok": False, "blocked": True, "error": risk["reason"], "front_window": fw}
            if risk.get("requires_approval") and not approved:
                return {"ok": False, "requires_approval": True, "reason": risk["reason"], "front_window": fw}

        # Determine image dimensions matching the latest screenshot scale (1280px wide)
        _, _, dw, dh = _display_bounds()
        img_w = min(1280, int(dw))
        img_h = int(round(dh * (img_w / float(dw or 1))))

        results = []
        for act in actions:
            op = str(act.get("action") or "").strip().lower()
            if op in ("click", "double_click", "right_click", "move", "hover", "drag", "scroll", "type", "fill", "key"):
                if perms.get("input") is False:
                    return {
                        "ok": False,
                        "error": "macOS Accessibility / Input permission not granted for Terminal/Python running control_plane.py. Grant it in System Settings → Privacy & Security → Accessibility.",
                        "permissions": perms,
                    }
            if op == "screenshot":
                results.append({"ok": True, "op": op})
            elif op in ("click", "double_click", "right_click"):
                pt = _map_point(act["x"], act["y"], coord_mode, img_w, img_h)
                btn = "right" if op == "right_click" else "left"
                cnt = 2 if op == "double_click" else 1
                _click(pt, button=btn, count=cnt)
                results.append({"ok": True, "op": op, "x": round(pt.x), "y": round(pt.y)})
            elif op in ("move", "hover"):
                cg, _ = _ensure_frameworks()
                pt = _map_point(act["x"], act["y"], coord_mode, img_w, img_h)
                _post(cg.CGEventCreateMouseEvent(None, _MOUSE_MOVED, pt, 0))
                results.append({"ok": True, "op": op})
            elif op == "drag":
                cg, _ = _ensure_frameworks()
                p1 = _map_point(act["x"], act["y"], coord_mode, img_w, img_h)
                p2 = _map_point(act["to_x"], act["to_y"], coord_mode, img_w, img_h)
                _post(cg.CGEventCreateMouseEvent(None, _MOUSE_DOWN["left"], p1, 0))
                for step in range(1, 11):
                    t = step / 10.0
                    pm = _Point(p1.x + (p2.x - p1.x) * t, p1.y + (p2.y - p1.y) * t)
                    _post(cg.CGEventCreateMouseEvent(None, _MOUSE_DRAGGED["left"], pm, 0))
                _post(cg.CGEventCreateMouseEvent(None, _MOUSE_UP["left"], p2, 0))
                results.append({"ok": True, "op": op})
            elif op in ("type", "fill"):
                if act.get("x") is not None and act.get("y") is not None:
                    _click(_map_point(act["x"], act["y"], coord_mode, img_w, img_h))
                text = str(act.get("text") or "")
                _type_unicode(text)
                if act.get("submit"):
                    _press_chord("enter")
                results.append({"ok": True, "op": op, "length": len(text)})
            elif op == "key":
                _press_chord(str(act.get("keys") or act.get("text") or ""))
                results.append({"ok": True, "op": op})
            elif op == "scroll":
                pt = _map_point(act["x"], act["y"], coord_mode, img_w, img_h) if act.get("x") is not None and act.get("y") is not None else None
                _scroll(str(act.get("direction") or "down").lower(), int(act.get("amount") or 3), pt)
                results.append({"ok": True, "op": op})
            elif op == "wait":
                time.sleep(max(0.1, min(10.0, float(act.get("seconds") or 1.0))))
                results.append({"ok": True, "op": op})
            elif op == "open_app":
                app_name = str(act.get("name") or "").strip()
                if not app_name or len(app_name) > 80:
                    return {"ok": False, "error": "invalid application name"}
                subprocess.check_call(["open", "-a", app_name], timeout=6.0)
                time.sleep(0.8)
                results.append({"ok": True, "op": op, "name": app_name})
            else:
                return {"ok": False, "error": f'unsupported host macOS action "{op}"'}

        png, w, h = capture_screenshot(max_width=1280)
        fw_after = frontmost_window()
        return {
            "ok": True,
            "steps": results,
            "front_window": fw_after,
            "viewport": {"width": w, "height": h},
            "frame_version": _FRAME_VERSION,
            "png_base64": base64.b64encode(png).decode("ascii"),
        }
