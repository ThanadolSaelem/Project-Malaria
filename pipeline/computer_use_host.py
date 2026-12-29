#!/usr/bin/env python3
"""
Project-Malaria — Cross-Platform Host Desktop Computer-Use Bridge (macOS + Windows)
====================================================================================
Imported by pipeline/control_plane.py (:8010) on the macOS or Windows host so ARTEX
(inside Docker via host.docker.internal:8010) can see and control real desktop
applications when Computer Use runs in Host Desktop mode.

  - macOS: pure ctypes (ApplicationServices + CoreFoundation + ImageIO + AXUIElement)
  - Windows 10/11: pure Win32 ctypes (BitBlt/GDI+ or mss/Pillow + SendInput + UIAutomationCore)
  - Shared Unsloth-parity safety guards on both OSes: Corner Failsafe, Target-Moved Guard
    (with lenient mode for video/ads), Own-Window Guard, Repeated-Miss Warning, OS Security
    Prompt Guard (macOS SecurityAgent & Windows UAC consent.exe), allowed_apps / blocked_apps
"""
from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import math
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from collections import deque
from typing import Any, Optional

import computer_use_host_win as _win

_IS_MAC = sys.platform == "darwin"
_IS_WIN = sys.platform == "win32"
_IS_SUPPORTED_HOST = _IS_MAC or _IS_WIN
_HOST_PLATFORM = "macos" if _IS_MAC else ("windows" if _IS_WIN else sys.platform)

_LOCK = threading.Lock()
_FRAME_LOCK = threading.Lock()
_LAST_IMG: bytes = b""
_LAST_IMG_MIME: str = "image/jpeg"
_LAST_IMG_SHA: str = ""
_LAST_IMG_SIZE: tuple[int, int] = (1024, 665)
_LAST_RGBA: bytes = b""  # in-memory RGBA buffer of last frame for <2ms Target-Moved Guard
_LAST_IMG_DISPLAY: int = 1
_LAST_IMG_AT: float = 0.0
_FRAME_VERSION: int = 0

_FW_CACHE: tuple[float, dict[str, Any]] = (0.0, {"app": "", "title": "", "pid": 0})

# Session safety state (corner failsafe + repeated-miss tracker + lenient video guard + AX UI refs)
_AI_PLACED_CURSOR: Optional[tuple[float, float]] = None
_LAST_REST_CORNER: Optional[tuple[float, float]] = None
_SESSION_MISSES: dict[str, tuple[int, float, float, str]] = {}  # session -> (count, x, y, frame_sha)
_LENIENT_NEXT_CLICK: set[str] = set()  # Unsloth-parity: never abort clicks twice in a row on animated/video UI
_HOST_UI_REFS: dict[str, dict[str, tuple[float, float]]] = {}  # session -> {"u1": (desktop_x, desktop_y)}

_CORNER_PX = 4.0
_SAME_SPOT_RATIO = 0.03
_TYPE_CHUNK = 40
_DRAG_STEPS = 10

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
_IIO = None
_CF_KEYS: dict[str, Any] = {}


def _ensure_frameworks():
    global _CG, _CF, _IIO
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
    iio = None
    try:
        iio = ctypes.CDLL("/System/Library/Frameworks/ImageIO.framework/ImageIO")
    except Exception:
        iio = None

    ref, u32, i32, u64, sz = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32, ctypes.c_uint64, ctypes.c_size_t

    def sig(lib, name, restype, *argtypes):
        if lib is None:
            return
        fn = getattr(lib, name, None)
        if fn is not None:
            fn.restype = restype
            fn.argtypes = list(argtypes)

    sig(cg, "CGMainDisplayID", u32)
    sig(cg, "CGGetActiveDisplayList", i32, u32, ctypes.POINTER(u32), ctypes.POINTER(u32))
    sig(cg, "CGDisplayBounds", _Rect, u32)
    sig(cg, "CGDisplayCreateImage", ref, u32)
    sig(cg, "CGDisplayCreateImageForRect", ref, u32, _Rect)
    sig(cg, "CGImageGetWidth", sz, ref)
    sig(cg, "CGImageGetHeight", sz, ref)
    sig(cg, "CGImageRelease", None, ref)
    sig(cg, "CGColorSpaceCreateDeviceRGB", ref)
    sig(cg, "CGColorSpaceRelease", None, ref)
    sig(cg, "CGBitmapContextCreate", ref, ref, sz, sz, sz, sz, ref, u32)
    sig(cg, "CGBitmapContextGetData", ref, ref)
    sig(cg, "CGContextSetInterpolationQuality", None, ref, ctypes.c_int)
    sig(cg, "CGContextDrawImage", None, ref, _Rect, ref)
    sig(cg, "CGBitmapContextCreateImage", ref, ref)
    sig(cg, "CGContextRelease", None, ref)
    sig(cg, "CGWindowListCopyWindowInfo", ref, u32, u32)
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
    sig(cg, "AXUIElementCreateApplication", ref, i32)
    sig(cg, "AXUIElementCopyAttributeValue", i32, ref, ref, ctypes.POINTER(ref))
    sig(cg, "AXValueGetValue", ctypes.c_bool, ref, u32, ctypes.c_void_p)
    sig(cg, "CGPreflightScreenCaptureAccess", ctypes.c_bool)
    sig(cg, "CGRequestScreenCaptureAccess", ctypes.c_bool)
    sig(cg, "CGPreflightPostEventAccess", ctypes.c_bool)
    sig(cg, "CGRequestPostEventAccess", ctypes.c_bool)

    sig(cf, "CFStringCreateWithCString", ref, ref, ctypes.c_char_p, u32)
    sig(cf, "CFStringGetCString", ctypes.c_bool, ref, ctypes.c_char_p, ctypes.c_long, u32)
    sig(cf, "CFArrayGetCount", ctypes.c_long, ref)
    sig(cf, "CFArrayGetValueAtIndex", ref, ref, ctypes.c_long)
    sig(cf, "CFDictionaryGetValue", ref, ref, ref)
    sig(cf, "CFDictionaryCreate", ref, ref, ctypes.POINTER(ref), ctypes.POINTER(ref), ctypes.c_long, ref, ref)
    sig(cf, "CFNumberGetValue", ctypes.c_bool, ref, ctypes.c_long, ctypes.c_void_p)
    sig(cf, "CFNumberCreate", ref, ref, ctypes.c_long, ctypes.c_void_p)
    sig(cf, "CFDataCreateMutable", ref, ref, ctypes.c_long)
    sig(cf, "CFDataGetLength", ctypes.c_long, ref)
    sig(cf, "CFDataGetBytePtr", ctypes.POINTER(ctypes.c_uint8), ref)
    sig(cf, "CFGetTypeID", ctypes.c_ulong, ref)
    sig(cf, "CFStringGetTypeID", ctypes.c_ulong)
    sig(cf, "CFArrayGetTypeID", ctypes.c_ulong)
    sig(cf, "CFRetain", ref, ref)
    sig(cf, "CFRelease", None, ref)

    sig(iio, "CGImageDestinationCreateWithData", ref, ref, ref, sz, ref)
    sig(iio, "CGImageDestinationAddImage", None, ref, ref, ref)
    sig(iio, "CGImageDestinationFinalize", ctypes.c_bool, ref)

    # Pre-allocate constant CFStrings used repeatedly on the hot path
    for k in (
        "kCGWindowLayer", "kCGWindowOwnerName", "kCGWindowName", "kCGWindowOwnerPID",
        "public.jpeg", "public.png",
        "AXFocusedWindow", "AXWindows", "AXChildren", "AXVisibleChildren",
        "AXRole", "AXTitle", "AXDescription", "AXHelp", "AXValue", "AXPosition", "AXSize",
    ):
        _CF_KEYS[k] = cf.CFStringCreateWithCString(None, k.encode("utf-8"), 0x08000100)

    _CG, _CF, _IIO = cg, cf, iio
    return _CG, _CF


def list_displays() -> list[dict[str, Any]]:
    """Return active host displays ordered with main/primary display as index 1."""
    if _IS_WIN:
        return _win.list_displays_win()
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


def _display_info(display_index: int = 1) -> tuple[int, float, float, float, float, int]:
    """Return (display_id, origin_x, origin_y, width, height, normalized_index)."""
    displays = list_displays()
    for d in displays:
        if d["index"] == display_index:
            return (int(d["id"]), float(d["x"]), float(d["y"]), float(d["width"]), float(d["height"]), int(d["index"]))
    d0 = displays[0]
    return (int(d0["id"]), float(d0["x"]), float(d0["y"]), float(d0["width"]), float(d0["height"]), int(d0["index"]))


def _display_bounds(display_index: int = 1) -> tuple[float, float, float, float, int]:
    _, ox, oy, w, h, idx = _display_info(display_index)
    return (ox, oy, w, h, idx)


def cursor_position() -> Optional[tuple[float, float]]:
    if _IS_WIN:
        return _win.cursor_position_win()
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
    global _AI_PLACED_CURSOR, _LAST_REST_CORNER
    pt = cursor_position()
    if pt is None:
        return None
    if _AI_PLACED_CURSOR is not None and not _near(pt, _AI_PLACED_CURSOR, 8.0):
        _AI_PLACED_CURSOR = None
    if _LAST_REST_CORNER is not None and not _near(pt, _LAST_REST_CORNER, _CORNER_PX + 2.0):
        _LAST_REST_CORNER = None
    if _is_in_screen_corner(pt):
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
    if _IS_WIN:
        return _win.permissions_win()
    if not _IS_MAC:
        return {"screen": None, "input": None}
    cg, _ = _ensure_frameworks()
    if cg is None:
        return {"screen": None, "input": None}
    screen_ok = bool(cg.CGPreflightScreenCaptureAccess()) if hasattr(cg, "CGPreflightScreenCaptureAccess") else None
    # AXIsProcessTrusted() reflects Accessibility toggles LIVE without process restart,
    # whereas CGPreflightPostEventAccess() is cached True for the process lifetime after a revoke.
    if hasattr(cg, "AXIsProcessTrusted"):
        input_ok: Optional[bool] = bool(cg.AXIsProcessTrusted())
    elif hasattr(cg, "CGPreflightPostEventAccess"):
        input_ok = bool(cg.CGPreflightPostEventAccess())
    else:
        input_ok = None
    return {"screen": True if screen_ok is None else screen_ok, "input": input_ok}


def request_permission(kind: str) -> dict[str, Any]:
    if _IS_WIN:
        if kind == "recheck":
            return {"ok": True, "permissions": permissions(), "platform": "windows"}
        return {
            "ok": True,
            "permissions": permissions(),
            "platform": "windows",
            "note": "Windows Host Bridge uses native Win32 desktop APIs (no separate Screen/Accessibility toggle required).",
        }
    if not _IS_MAC:
        return {"ok": False, "error": "Host desktop bridge requires macOS or Windows"}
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


def _cf_str_to_py(cf, ptr) -> str:
    if not ptr:
        return ""
    try:
        if cf.CFGetTypeID(ptr) != cf.CFStringGetTypeID():
            return ""
    except Exception:
        return ""
    buf = ctypes.create_string_buffer(512)
    if cf.CFStringGetCString(ptr, buf, 512, 0x08000100):
        return buf.value.decode("utf-8", "ignore").strip()
    return ""


def frontmost_window(force_refresh: bool = False) -> dict[str, Any]:
    """Fast native frontmost window lookup (CoreGraphics on macOS, Win32 on Windows)."""
    global _FW_CACHE
    if _IS_WIN:
        return _win.frontmost_window_win(force_refresh=force_refresh)
    if not _IS_MAC:
        return {"app": "", "title": "", "pid": 0}
    now = time.monotonic()
    if not force_refresh and (now - _FW_CACHE[0]) < 0.4 and _FW_CACHE[1].get("app"):
        return dict(_FW_CACHE[1])

    cg, cf = _ensure_frameworks()
    if cg is not None and cf is not None and hasattr(cg, "CGWindowListCopyWindowInfo"):
        try:
            # kCGWindowListOptionOnScreenOnly (1) | kCGWindowListExcludeDesktopElements (16)
            arr = cg.CGWindowListCopyWindowInfo(17, 0)
            if arr:
                try:
                    k_layer = _CF_KEYS["kCGWindowLayer"]
                    k_owner = _CF_KEYS["kCGWindowOwnerName"]
                    k_name = _CF_KEYS["kCGWindowName"]
                    k_pid = _CF_KEYS["kCGWindowOwnerPID"]
                    count = cf.CFArrayGetCount(arr)
                    for i in range(count):
                        d = cf.CFArrayGetValueAtIndex(arr, i)
                        lv = cf.CFDictionaryGetValue(d, k_layer)
                        layer = ctypes.c_int(0)
                        if lv and cf.CFNumberGetValue(lv, 3, ctypes.byref(layer)) and layer.value == 0:
                            app = _cf_str_to_py(cf, cf.CFDictionaryGetValue(d, k_owner))
                            if app and app not in ("Window Server", "Dock", "Control Center", "Notification Center"):
                                title = _cf_str_to_py(cf, cf.CFDictionaryGetValue(d, k_name))
                                pv = cf.CFDictionaryGetValue(d, k_pid)
                                pnum = ctypes.c_int(0)
                                pid = pnum.value if (pv and cf.CFNumberGetValue(pv, 3, ctypes.byref(pnum))) else 0
                                res = {"app": app, "title": title, "pid": int(pid)}
                                _FW_CACHE = (now, res)
                                return dict(res)
                finally:
                    cf.CFRelease(arr)
        except Exception:
            pass
    return dict(_FW_CACHE[1])


_AX_INTERACTIVE_ROLES = frozenset({
    "AXButton", "AXLink", "AXTextField", "AXTextArea", "AXSearchField",
    "AXComboBox", "AXPopUpButton", "AXCheckBox", "AXRadioButton", "AXTab", "AXMenuItem",
})


def _ax_copy_attr(cg, el, key_ref):
    out = ctypes.c_void_p(0)
    if cg.AXUIElementCopyAttributeValue(el, key_ref, ctypes.byref(out)) == 0 and out.value:
        return out
    return None


def extract_ax_ui_elements(
    pid: int,
    session_key: str,
    display_index: int = 1,
    coord_mode: str = "grid",
    img_w: int = 1024,
    img_h: int = 665,
    query: str = "",
    max_items: int = 45,
    time_budget: float = 0.13,
) -> list[dict[str, Any]]:
    """Read clickable macOS Accessibility UI elements from the frontmost app in ~50-100ms,
    prioritizing AXWebArea (web page controls like YouTube 'ข้าม'/'Skip') before toolbar chrome!"""
    if sys.platform != "darwin" or pid <= 0:
        return []
    cg, cf = _ensure_frameworks()
    if cg is None or cf is None or not hasattr(cg, "AXUIElementCreateApplication"):
        return []
    if hasattr(cg, "AXIsProcessTrusted") and not bool(cg.AXIsProcessTrusted()):
        return []

    ox, oy, dw, dh, _ = _display_bounds(display_index)
    arr_tid = cf.CFArrayGetTypeID()
    q_low = query.strip().lower()
    max_visit = 1100 if q_low else 450
    deadline = time.monotonic() + (0.24 if q_low else time_budget)

    app_el = cg.AXUIElementCreateApplication(int(pid))
    if not app_el:
        return []

    win = _ax_copy_attr(cg, app_el, _CF_KEYS["AXFocusedWindow"])
    if not win:
        wins = _ax_copy_attr(cg, app_el, _CF_KEYS["AXWindows"])
        if wins:
            if cf.CFGetTypeID(wins) == arr_tid and cf.CFArrayGetCount(wins) > 0:
                w0 = cf.CFArrayGetValueAtIndex(wins, 0)
                if w0:
                    cf.CFRetain(w0)
                    win = w0
            cf.CFRelease(wins)
    cf.CFRelease(app_el)
    if not win:
        return []

    web_items: list[tuple[str, str, float, float]] = []
    chrome_items: list[tuple[str, str, float, float]] = []
    seen_spots: set[tuple[str, int, int]] = set()
    visited = 0
    # BFS queue: (element_ref, depth, inside_web_area)
    queue: deque[tuple[Any, int, bool]] = deque([(win, 0, False)])
    try:
        while queue and visited < max_visit and (len(web_items) + len(chrome_items)) < max_items * 2 and time.monotonic() < deadline:
            el, depth, in_web = queue.popleft()
            try:
                if depth > 16:
                    continue
                visited += 1
                role_p = _ax_copy_attr(cg, el, _CF_KEYS["AXRole"])
                role = _cf_str_to_py(cf, role_p) if role_p else ""
                if role_p:
                    cf.CFRelease(role_p)
                now_web = in_web or (role == "AXWebArea")

                if role in _AX_INTERACTIVE_ROLES:
                    pos_p = _ax_copy_attr(cg, el, _CF_KEYS["AXPosition"])
                    sz_p = _ax_copy_attr(cg, el, _CF_KEYS["AXSize"])
                    pt, sz = _Point(), _Size()
                    ok_p = bool(pos_p and cg.AXValueGetValue(pos_p, 1, ctypes.byref(pt)))
                    ok_s = bool(sz_p and cg.AXValueGetValue(sz_p, 2, ctypes.byref(sz)))
                    if pos_p:
                        cf.CFRelease(pos_p)
                    if sz_p:
                        cf.CFRelease(sz_p)
                    if ok_p and ok_s and sz.width >= 4 and sz.height >= 4:
                        cx = pt.x + sz.width / 2.0
                        cy = pt.y + sz.height / 2.0
                        if ox <= cx < (ox + dw) and oy <= cy < (oy + dh):
                            label = ""
                            for attr in ("AXTitle", "AXDescription", "AXHelp", "AXValue"):
                                ap = _ax_copy_attr(cg, el, _CF_KEYS[attr])
                                if ap:
                                    s = _cf_str_to_py(cf, ap)
                                    cf.CFRelease(ap)
                                    if s:
                                        label = " ".join(s.split())[:64]
                                        break
                            if label:
                                short_role = role[2:].lower() if role.startswith("AX") else role.lower()
                                if not q_low or q_low in label.lower() or q_low in short_role:
                                    spot_key = (label.lower(), int(cx // 8), int(cy // 8))
                                    if spot_key not in seen_spots:
                                        seen_spots.add(spot_key)
                                        entry = (short_role, label, cx, cy)
                                        if now_web:
                                            web_items.append(entry)
                                        else:
                                            chrome_items.append(entry)

                ch = _ax_copy_attr(cg, el, _CF_KEYS["AXVisibleChildren"]) or _ax_copy_attr(cg, el, _CF_KEYS["AXChildren"])
                if ch:
                    if cf.CFGetTypeID(ch) == arr_tid:
                        n = min(cf.CFArrayGetCount(ch), 65)
                        for i in range(n):
                            child = cf.CFArrayGetValueAtIndex(ch, i)
                            if child:
                                cf.CFRetain(child)
                                # Prioritize AXWebArea subtrees at the front of the queue!
                                if now_web:
                                    queue.appendleft((child, depth + 1, True))
                                else:
                                    queue.append((child, depth + 1, False))
                    cf.CFRelease(ch)
            finally:
                cf.CFRelease(el)
    finally:
        while queue:
            rem, _, _ = queue.popleft()
            cf.CFRelease(rem)

    # Put webpage elements FIRST, followed by essential browser/app chrome controls
    ordered = (web_items + chrome_items)[:max_items]
    ref_map: dict[str, tuple[float, float]] = {}
    out: list[dict[str, Any]] = []
    for idx, (short_role, label, cx, cy) in enumerate(ordered, start=1):
        ref_id = f"u{idx}"
        ref_map[ref_id] = (cx, cy)
        if coord_mode == "grid":
            rx = int(round((cx - ox) / float(dw or 1) * 1000.0))
            ry = int(round((cy - oy) / float(dh or 1) * 1000.0))
        else:
            rx = int(round((cx - ox) / float(dw or 1) * float(img_w or dw)))
            ry = int(round((cy - oy) / float(dh or 1) * float(img_h or dh)))
        out.append({"ref": ref_id, "role": short_role, "label": label, "x": rx, "y": ry})

    if not q_low:
        _HOST_UI_REFS[session_key] = ref_map
    elif ref_map:
        # Merge find results into session ref map so the model can immediately click them!
        existing = _HOST_UI_REFS.setdefault(session_key, {})
        existing.update(ref_map)
    return out


def extract_host_ui_elements(
    fw: dict[str, Any],
    session_key: str,
    display_index: int = 1,
    coord_mode: str = "grid",
    img_w: int = 1024,
    img_h: int = 665,
    query: str = "",
    max_items: int = 45,
    time_budget: float = 0.13,
) -> list[dict[str, Any]]:
    """Cross-platform clickable UI element extractor (AXUIElement on macOS, UI Automation on Windows)."""
    if _IS_WIN:
        hwnd = int(fw.get("hwnd") or 0)
        ox, oy, dw, dh, _ = _display_bounds(display_index)
        items, ref_map = _win.extract_win_ui_elements(
            hwnd=hwnd,
            ox=ox,
            oy=oy,
            dw=dw,
            dh=dh,
            coord_mode=coord_mode,
            img_w=img_w,
            img_h=img_h,
            query=query,
            max_items=max_items,
            time_budget=time_budget,
        )
        if not query.strip():
            _HOST_UI_REFS[session_key] = ref_map
        elif ref_map:
            existing = _HOST_UI_REFS.setdefault(session_key, {})
            existing.update(ref_map)
        return items
    return extract_ax_ui_elements(
        int(fw.get("pid") or 0),
        session_key=session_key,
        display_index=display_index,
        coord_mode=coord_mode,
        img_w=img_w,
        img_h=img_h,
        query=query,
        max_items=max_items,
        time_budget=time_budget,
    )


def idle_seconds() -> Optional[float]:
    if _IS_WIN:
        return _win.idle_seconds_win()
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
        "command": "cmd", "meta": "cmd", "super": "cmd", "win": "cmd", "windows": "cmd", "lwin": "cmd",
        "control": "ctrl", "option": "alt", "opt": "alt",
        "return": "enter", "esc": "escape",
        "arrowup": "up", "arrowdown": "down", "arrowleft": "left", "arrowright": "right",
        "del": "delete", "pgup": "pageup", "pgdn": "pagedown",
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


def is_protected_security_prompt(front_app: str, platform_name: Optional[str] = None) -> bool:
    low = str(front_app or "").strip().casefold()
    if not low:
        return False
    plat = (platform_name or _HOST_PLATFORM).lower()
    prompts = _win.WIN_PROTECTED_PROMPTS if plat == "windows" else _PROTECTED_PROMPTS
    return any(p in low for p in prompts)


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
    platform_name: Optional[str] = None,
    front_exe: str = "",
) -> dict[str, Any]:
    plat = (platform_name or _HOST_PLATFORM).lower()
    is_win_plat = plat == "windows"
    op = str(action.get("action") or "").strip().lower()
    low_front = front_app.lower()
    low_exe = str(front_exe or "").strip().lower()
    target_app = str(action.get("name") or "").strip()
    low_target = target_app.lower()
    allowed_list = allowed_apps or []

    if op not in ("screenshot", "zoom", "wait", "navigate") and (
        is_protected_security_prompt(front_app, plat) or (low_exe and is_protected_security_prompt(low_exe, plat))
    ):
        return {
            "blocked": True,
            "reason": (
                f'An operating system security prompt ({front_app or front_exe}) is on screen, and only the user can answer it. '
                "Ask the user to deal with it."
            ),
        }

    for b in blocked_apps:
        if _whole_word_match(front_app, b) or (low_exe and _whole_word_match(low_exe, b)) or _whole_word_match(target_app, b):
            return {
                "blocked": True,
                "reason": f'Application "{b}" is blocked in Computer Use settings. Do not try again; tell the user.',
            }

    if not is_human_takeover and op in ("click", "double_click", "triple_click", "right_click", "middle_click", "drag", "type", "fill", "key", "scroll"):
        if is_own_malaria_window({"app": front_app, "title": front_title}):
            return {
                "blocked": True,
                "reason": (
                    "The frontmost window is Project-Malaria's own UI, which Host Computer Use does not control. "
                    'Use `open_app` or `navigate` (with a URL) first to focus another app or webpage.'
                ),
            }

    if op == "key":
        mods, key = _normalize_chord(str(action.get("keys") or action.get("text") or ""))
        chord = "+".join([*mods, key]) if key else "+".join(mods)
        blocked_set = _win.WIN_BLOCKED_SHORTCUTS if is_win_plat else _BLOCKED_SHORTCUTS
        risky_set = _win.WIN_RISKY_SHORTCUTS if is_win_plat else _RISKY_SHORTCUTS
        if chord in blocked_set:
            return {"blocked": True, "reason": f'OS shortcut "{chord}" is permanently blocked for safety.'}
        if chord in risky_set:
            return {"requires_approval": True, "reason": f'Shortcut "{chord}" may close apps or delete files.'}

    mutating_ops = ("click", "double_click", "triple_click", "right_click", "middle_click", "drag", "type", "fill", "key", "open_app")
    if op in mutating_ops:
        check_names = [low_target] if (op == "open_app" and low_target) else [x for x in (low_front, low_exe) if x]
        sens_list = _win.WIN_SENSITIVE_APPS if is_win_plat else _SENSITIVE_APPS
        os_label = "Windows" if is_win_plat else "macOS"
        for cname in check_names:
            for sens in sens_list:
                if sens in cname:
                    label = target_app or front_app or front_exe or sens
                    return {
                        "requires_approval": True,
                        "reason": f'Target application "{label}" is a sensitive {os_label} system/terminal/credential app.',
                    }
        if allowed_list and check_names:
            subject = target_app if (op == "open_app" and target_app) else front_app
            candidates = [subject] + ([front_exe] if (op != "open_app" and front_exe) else [])
            if subject and not any(_whole_word_match(c, a) for c in candidates for a in allowed_list):
                return {
                    "requires_approval": True,
                    "reason": f'Application "{subject}" is not in Computer Use allowed_apps.',
                }

    return {"blocked": False, "requires_approval": False}


def _encode_cgimage(cg_img, fmt: str = "jpeg", quality: float = 0.72) -> Optional[bytes]:
    """Encode a CGImage directly in memory via macOS ImageIO (zero subprocesses, zero disk IO)."""
    _, cf = _ensure_frameworks()
    iio = _IIO
    if not cg_img or cf is None or iio is None:
        return None
    data = cf.CFDataCreateMutable(None, 0)
    if not data:
        return None
    uti = _CF_KEYS["public.png" if fmt == "png" else "public.jpeg"]
    dest = iio.CGImageDestinationCreateWithData(data, uti, 1, None)
    if not dest:
        cf.CFRelease(data)
        return None
    opts = None
    qval = None
    try:
        if fmt != "png":
            try:
                qkey = ctypes.c_void_p.in_dll(iio, "kCGImageDestinationLossyCompressionQuality").value
                qd = ctypes.c_double(quality)
                qval = cf.CFNumberCreate(None, 13, ctypes.byref(qd))
                kcb = ctypes.c_void_p.in_dll(cf, "kCFTypeDictionaryKeyCallBacks")
                vcb = ctypes.c_void_p.in_dll(cf, "kCFTypeDictionaryValueCallBacks")
                opts = cf.CFDictionaryCreate(
                    None,
                    (ctypes.c_void_p * 1)(qkey),
                    (ctypes.c_void_p * 1)(qval),
                    1,
                    ctypes.byref(kcb),
                    ctypes.byref(vcb),
                )
            except Exception:
                opts = None
        iio.CGImageDestinationAddImage(dest, cg_img, opts)
        if not iio.CGImageDestinationFinalize(dest):
            return None
        length = cf.CFDataGetLength(data)
        if length <= 0:
            return None
        return ctypes.string_at(cf.CFDataGetBytePtr(data), length)
    finally:
        if opts:
            cf.CFRelease(opts)
        if qval:
            cf.CFRelease(qval)
        cf.CFRelease(dest)
        cf.CFRelease(data)


def _capture_native_cg(display_id: int, max_width: int = 1280, fmt: str = "jpeg", quality: float = 0.72) -> Optional[tuple[bytes, int, int, bytes]]:
    """Zero-subprocess capture via CGDisplayCreateImage + CGBitmapContext + ImageIO.
    Returns (encoded_bytes, width, height, rgba_bytes) or None if unavailable."""
    cg, _ = _ensure_frameworks()
    if cg is None or _IIO is None or not hasattr(cg, "CGDisplayCreateImage"):
        return None
    raw_img = cg.CGDisplayCreateImage(display_id)
    if not raw_img:
        return None
    cs = ctx = scaled = None
    try:
        ow = int(cg.CGImageGetWidth(raw_img))
        oh = int(cg.CGImageGetHeight(raw_img))
        if ow <= 0 or oh <= 0:
            return None
        tw = min(max_width, ow) if max_width > 0 else ow
        th = max(1, int(round(oh * (tw / float(ow)))))
        cs = cg.CGColorSpaceCreateDeviceRGB()
        # kCGImageAlphaNoneSkipLast = 5
        ctx = cg.CGBitmapContextCreate(None, tw, th, 8, tw * 4, cs, 5)
        if not ctx:
            return None
        cg.CGContextSetInterpolationQuality(ctx, 2)  # medium: fast & crisp
        cg.CGContextDrawImage(ctx, _Rect(_Point(0.0, 0.0), _Size(float(tw), float(th))), raw_img)
        scaled = cg.CGBitmapContextCreateImage(ctx)
        if not scaled:
            return None
        encoded = _encode_cgimage(scaled, fmt=fmt, quality=quality)
        if not encoded:
            return None
        ptr = cg.CGBitmapContextGetData(ctx)
        rgba = ctypes.string_at(ptr, tw * th * 4) if ptr else b""
        return encoded, tw, th, rgba
    finally:
        if scaled:
            cg.CGImageRelease(scaled)
        if ctx:
            cg.CGContextRelease(ctx)
        if cs:
            cg.CGColorSpaceRelease(cs)
        cg.CGImageRelease(raw_img)


def _rgba_patch_moved(before_rgba: bytes, after_rgba: bytes, w: int, h: int, ix: int, iy: int, radius: int = 20) -> bool:
    """Instant (<2ms) in-memory RGBA patch comparison for Target-Moved Guard."""
    expected = w * h * 4
    if not before_rgba or not after_rgba or len(before_rgba) != expected or len(after_rgba) != expected:
        return False
    y0 = max(0, iy - radius)
    y1 = min(h - 1, iy + radius)
    x0 = max(0, ix - radius)
    x1 = min(w - 1, ix + radius)
    total = 0
    changed = 0
    for y in range(y0, y1 + 1, 2):
        row = y * w * 4
        for x in range(x0, x1 + 1, 2):
            idx = row + x * 4
            if (
                abs(before_rgba[idx] - after_rgba[idx]) > 20
                or abs(before_rgba[idx + 1] - after_rgba[idx + 1]) > 20
                or abs(before_rgba[idx + 2] - after_rgba[idx + 2]) > 20
            ):
                changed += 1
            total += 1
    return total > 0 and (changed / float(total)) > 0.25


def capture_screenshot(
    max_width: int = 1280,
    display_index: int = 1,
    update_cache: bool = True,
    fmt: str = "jpeg",
    cache_ttl: float = 0.0,
) -> tuple[bytes, int, int, str]:
    """Capture host display. Returns (image_bytes, width, height, mime_type)."""
    global _LAST_IMG, _LAST_IMG_MIME, _LAST_IMG_SHA, _LAST_IMG_SIZE, _LAST_RGBA, _LAST_IMG_DISPLAY, _LAST_IMG_AT, _FRAME_VERSION
    if not _IS_SUPPORTED_HOST:
        raise RuntimeError("Host desktop screenshots are only supported on macOS or Windows")

    did, ox, oy, dw, dh, norm_disp = _display_info(display_index)

    # Fast cache hit for UI polling (avoids duplicate captures within cache_ttl seconds)
    if cache_ttl > 0.0:
        with _FRAME_LOCK:
            if _LAST_IMG and _LAST_IMG_DISPLAY == norm_disp and (time.time() - _LAST_IMG_AT) <= cache_ttl:
                return _LAST_IMG, _LAST_IMG_SIZE[0], _LAST_IMG_SIZE[1], _LAST_IMG_MIME

    mime = "image/png" if fmt == "png" else "image/jpeg"
    rgba = b""
    jpg_quality = 0.68 if (max_width > 0 and max_width <= 1024) else 0.72
    if _IS_WIN:
        img_bytes, img_w, img_h, mime, rgba = _win.capture_display_win(
            ox, oy, dw, dh, max_width=max_width, fmt=fmt, quality=int(round(jpg_quality * 100))
        )
    else:
        native = _capture_native_cg(did, max_width=max_width, fmt=fmt, quality=jpg_quality)
        if native is not None:
            img_bytes, img_w, img_h, rgba = native
        else:
            # Fallback to screencapture CLI if CGDisplayCreateImage is unavailable
            ext = ".png" if fmt == "png" else ".jpg"
            with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tf:
                tmp_path = tf.name
            try:
                cmd = ["screencapture", "-x", "-t", "png" if fmt == "png" else "jpg"]
                if norm_disp >= 1:
                    cmd.extend(["-D", str(norm_disp)])
                cmd.append(tmp_path)
                subprocess.check_call(cmd, timeout=8.0)
                if max_width > 0:
                    sips_cmd = ["sips", "--resampleWidth", str(max_width)]
                    if fmt != "png":
                        sips_cmd.extend(["-s", "formatOptions", "72"])
                    sips_cmd.extend([tmp_path, "--out", tmp_path])
                    subprocess.call(sips_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=6.0)
                with open(tmp_path, "rb") as f:
                    img_bytes = f.read()
            finally:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            img_w = min(max_width, int(dw)) if max_width > 0 else int(dw)
            img_h = int(round(dh * (img_w / float(dw or 1))))

    if update_cache:
        with _FRAME_LOCK:
            _LAST_IMG = img_bytes
            _LAST_IMG_MIME = mime
            _LAST_IMG_SHA = hashlib.sha256(img_bytes).hexdigest()[:16]
            _LAST_IMG_SIZE = (img_w, img_h)
            _LAST_RGBA = rgba
            _LAST_IMG_DISPLAY = norm_disp
            _LAST_IMG_AT = time.time()
            _FRAME_VERSION += 1
    return img_bytes, img_w, img_h, mime


def capture_zoom_region(
    region: list[float],
    coord_mode: str = "pixels",
    display_index: int = 1,
) -> tuple[bytes, int, int, dict[str, int]]:
    """Fast native zoom crop [left, top, right, bottom] (CoreGraphics on macOS, Win32 on Windows)."""
    if not isinstance(region, (list, tuple)) or len(region) != 4:
        raise ValueError("zoom requires region: [left, top, right, bottom]")
    did, ox, oy, dw, dh, norm_disp = _display_info(display_index)
    with _FRAME_LOCK:
        ref_w, ref_h = _LAST_IMG_SIZE

    l, t, r, b = [float(v) for v in region]
    if coord_mode == "grid":
        x1 = max(0.0, min(1000.0, l)) / 1000.0 * dw
        y1 = max(0.0, min(1000.0, t)) / 1000.0 * dh
        x2 = max(0.0, min(1000.0, r)) / 1000.0 * dw
        y2 = max(0.0, min(1000.0, b)) / 1000.0 * dh
    else:
        sx = dw / float(ref_w or dw)
        sy = dh / float(ref_h or dh)
        x1 = max(0.0, l * sx)
        y1 = max(0.0, t * sy)
        x2 = min(dw, r * sx)
        y2 = min(dh, b * sy)
    if x2 < x1:
        x1, x2 = x2, x1
    if y2 < y1:
        y1, y2 = y2, y1
    cw = max(48.0, min(dw - x1, x2 - x1))
    ch = max(48.0, min(dh - y1, y2 - y1))

    if _IS_WIN:
        png, pw, ph = _win.capture_zoom_win(ox, oy, x1, y1, cw, ch)
        return png, pw, ph, {"left": int(x1), "top": int(y1), "width": int(cw), "height": int(ch)}

    cg, _ = _ensure_frameworks()
    if cg is not None and _IIO is not None and hasattr(cg, "CGDisplayCreateImageForRect"):
        sub = cg.CGDisplayCreateImageForRect(did, _Rect(_Point(x1, y1), _Size(cw, ch)))
        if sub:
            try:
                pw = int(cg.CGImageGetWidth(sub))
                ph = int(cg.CGImageGetHeight(sub))
                png = _encode_cgimage(sub, fmt="png")
                if png:
                    return png, pw, ph, {"left": int(x1), "top": int(y1), "width": int(cw), "height": int(ch)}
            finally:
                cg.CGImageRelease(sub)

    # Fallback to sips crop
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
        tmp_path = tf.name
    try:
        subprocess.check_call(["screencapture", "-x", "-D", str(norm_disp), "-R", f"{int(x1)},{int(y1)},{int(cw)},{int(ch)}", "-t", "png", tmp_path], timeout=8.0)
        with open(tmp_path, "rb") as f:
            crop_png = f.read()
        return crop_png, int(cw), int(ch), {"left": int(x1), "top": int(y1), "width": int(cw), "height": int(ch)}
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def _map_point(x: float, y: float, coord_mode: str, img_w: int, img_h: int, display_index: int = 1) -> tuple[_Point, int, int]:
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
        time.sleep(0.002)


def _parse_modifier_list(modifiers: Any) -> list[str]:
    if not modifiers:
        return []
    if isinstance(modifiers, str):
        mods, _ = _normalize_chord(modifiers)
        return mods
    if isinstance(modifiers, (list, tuple)):
        mods: list[str] = []
        for m in modifiers:
            mm, _ = _normalize_chord(str(m))
            for x in mm:
                if x not in mods:
                    mods.append(x)
        return mods
    return []


def _modifier_flags(modifiers: Any) -> int:
    flags = 0
    for m in _parse_modifier_list(modifiers):
        flags |= _FLAGS.get(m, 0)
    return flags


def _click(pt: _Point, button: str = "left", count: int = 1, modifiers: Any = None):
    global _AI_PLACED_CURSOR
    if _IS_WIN:
        _win.click_win(float(pt.x), float(pt.y), button=button, count=count, mods=_parse_modifier_list(modifiers))
        _AI_PLACED_CURSOR = (float(pt.x), float(pt.y))
        return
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


def _move_cursor(pt: _Point):
    global _AI_PLACED_CURSOR
    if _IS_WIN:
        _win.move_mouse_win(float(pt.x), float(pt.y))
        _AI_PLACED_CURSOR = (float(pt.x), float(pt.y))
        return
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
    _post(cg.CGEventCreateMouseEvent(None, _MOUSE_MOVED, pt, 0))
    _AI_PLACED_CURSOR = (float(pt.x), float(pt.y))


def _drag_mouse(p1: _Point, p2: _Point):
    global _AI_PLACED_CURSOR
    if _IS_WIN:
        _win.drag_win(float(p1.x), float(p1.y), float(p2.x), float(p2.y))
        _AI_PLACED_CURSOR = (float(p2.x), float(p2.y))
        return
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
    _post(cg.CGEventCreateMouseEvent(None, _MOUSE_DOWN["left"], p1, 0))
    for step in range(1, _DRAG_STEPS + 1):
        t = step / float(_DRAG_STEPS)
        pm = _Point(p1.x + (p2.x - p1.x) * t, p1.y + (p2.y - p1.y) * t)
        _post(cg.CGEventCreateMouseEvent(None, _MOUSE_DRAGGED["left"], pm, 0))
    _post(cg.CGEventCreateMouseEvent(None, _MOUSE_UP["left"], p2, 0))
    _AI_PLACED_CURSOR = (float(p2.x), float(p2.y))


def _type_unicode(text: str, check_failsafe: bool = True) -> Optional[str]:
    if _IS_WIN:
        return _win.type_unicode_win(text, check_failsafe_fn=(_check_corner_failsafe if check_failsafe else None))
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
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
    mods, key = _normalize_chord(raw)
    if _IS_WIN:
        _win.press_chord_win(mods, key)
        return
    cg, _ = _ensure_frameworks()
    if cg is None:
        raise RuntimeError("CoreGraphics unavailable")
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
    if _IS_WIN:
        win_pt = (float(pt.x), float(pt.y)) if pt is not None else None
        _win.scroll_win(direction, amount, win_pt)
        if win_pt is not None:
            _AI_PLACED_CURSOR = win_pt
        return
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
    if not _IS_SUPPORTED_HOST:
        return {
            "available": False,
            "platform": sys.platform,
            "reason": "Host desktop bridge requires macOS or Windows",
            "permissions": {"screen": None, "input": None},
        }
    perms = permissions()
    displays = list_displays()
    d0 = displays[0] if displays else {"width": 1440, "height": 900}
    fw = frontmost_window()
    with _FRAME_LOCK:
        ver = _FRAME_VERSION
        has_frame = bool(_LAST_IMG)
        active_disp = _LAST_IMG_DISPLAY
    return {
        "available": True,
        "platform": _HOST_PLATFORM,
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
    if not _IS_SUPPORTED_HOST:
        return {"ok": False, "error": "Host desktop bridge requires macOS or Windows"}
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
        if not is_human:
            cur_pt = cursor_position()
            if cur_pt and _is_in_screen_corner(cur_pt) and all(str(a.get("action") or "").lower() in ("screenshot", "zoom", "wait") for a in actions):
                _LAST_REST_CORNER = cur_pt
            elif any(str(a.get("action") or "").lower() not in ("screenshot", "zoom", "wait") for a in actions):
                halt = _check_corner_failsafe()
                if halt:
                    return {"ok": False, "platform": _HOST_PLATFORM, "stopped_by_user": True, "blocked": True, "error": halt, "permissions": perms}

        fw = frontmost_window(force_refresh=True)
        for act in actions:
            risk = classify_action_risk(
                act,
                fw.get("app", ""),
                blocked_apps,
                allowed_apps=allowed_apps,
                front_title=fw.get("title", ""),
                is_human_takeover=is_human,
                front_exe=str(fw.get("exe") or ""),
            )
            if risk.get("blocked"):
                return {"ok": False, "platform": _HOST_PLATFORM, "blocked": True, "error": risk["reason"], "front_window": fw, "permissions": perms}
            if risk.get("requires_approval") and not approved:
                return {"ok": False, "platform": _HOST_PLATFORM, "requires_approval": True, "reason": risk["reason"], "front_window": fw, "permissions": perms}

        with _FRAME_LOCK:
            display_idx = int(payload.get("display") or _LAST_IMG_DISPLAY or 1)
            prev_rgba = _LAST_RGBA
            prev_sha = _LAST_IMG_SHA
            prev_at = _LAST_IMG_AT
            img_w, img_h = _LAST_IMG_SIZE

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
                    return {"ok": False, "platform": _HOST_PLATFORM, "stopped_by_user": True, "blocked": True, "error": halt, "permissions": perms}

            if op in ("click", "double_click", "triple_click", "right_click", "middle_click", "move", "hover", "drag", "scroll", "type", "fill", "key"):
                if perms.get("input") is False:
                    app_label = os.environ.get("MALARIA_HOST_APP_NAME") or "Malaria Host Bridge"
                    return {
                        "ok": False,
                        "platform": _HOST_PLATFORM,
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

            elif op == "find":
                q_str = str(act.get("query") or act.get("text") or "").strip()
                if not q_str:
                    return {"ok": False, "platform": _HOST_PLATFORM, "error": "query is required for find", "permissions": perms}
                matches = extract_host_ui_elements(
                    fw,
                    session_key=session_key,
                    display_index=display_idx,
                    coord_mode=coord_mode,
                    img_w=img_w,
                    img_h=img_h,
                    query=q_str,
                    max_items=25,
                )
                results.append({"ok": True, "op": "find", "query": q_str, "matches": matches, "total": len(matches)})

            elif op == "zoom":
                region = act.get("region")
                try:
                    crop_png, zw, zh, crop_box = capture_zoom_region(region, coord_mode=coord_mode, display_index=display_idx)
                    zoom_result = (crop_png, zw, zh, crop_box)
                    results.append({"ok": True, "op": op, "region": crop_box, "size": {"width": zw, "height": zh}})
                except Exception as ze:
                    return {"ok": False, "platform": _HOST_PLATFORM, "error": f"zoom failed: {ze}", "permissions": perms}

            elif op in ("navigate", "open_url"):
                raw_url = str(act.get("url") or act.get("text") or "").strip()
                try:
                    valid_url = validate_host_url(raw_url)
                except ValueError as ve:
                    return {"ok": False, "platform": _HOST_PLATFORM, "blocked": True, "error": str(ve), "permissions": perms}
                app_name = str(act.get("name") or "").strip()
                if _IS_WIN:
                    used_app = _win.navigate_win(valid_url, app_name)
                else:
                    cmd = ["open", "-a", app_name, valid_url] if app_name else ["open", valid_url]
                    subprocess.check_call(cmd, timeout=8.0)
                    used_app = app_name or "default_browser"
                time.sleep(0.55)
                results.append({"ok": True, "op": "navigate", "url": valid_url, "app": used_app})

            elif op in ("click", "double_click", "triple_click", "right_click", "middle_click"):
                ref_id = str(act.get("ref") or "").strip()
                used_ax_ref = False
                if ref_id and ref_id in _HOST_UI_REFS.get(session_key, {}):
                    dx, dy = _HOST_UI_REFS[session_key][ref_id]
                    pt = _Point(dx, dy)
                    ix = int(round((dx / float(dw or 1)) * img_w))
                    iy = int(round((dy / float(dh or 1)) * img_h))
                    used_ax_ref = True
                elif act.get("x") is not None and act.get("y") is not None:
                    pt, ix, iy = _map_point(act["x"], act["y"], coord_mode, img_w, img_h, display_idx)
                else:
                    return {"ok": False, "platform": _HOST_PLATFORM, "error": f'{op} requires either valid `ref` (e.g. "u1") or `x` and `y`', "permissions": perms}

                # Target-Moved Guard (Unsloth parity with `lenient` flag so video players / ads NEVER loop-block!)
                is_lenient = used_ax_ref or (session_key in _LENIENT_NEXT_CLICK)
                if not is_human and not is_lenient and not checked_target_moved and prev_rgba and (time.time() - prev_at) > 2.5:
                    checked_target_moved = True
                    now_img, nw, nh, now_mime = capture_screenshot(max_width=1024, display_index=display_idx, update_cache=True, fmt="jpeg")
                    with _FRAME_LOCK:
                        now_rgba = _LAST_RGBA
                    if nw == img_w and nh == img_h and _rgba_patch_moved(prev_rgba, now_rgba, nw, nh, ix, iy):
                        # Mark lenient for the next click (exact Unsloth tool.py:372 behavior!)
                        _LENIENT_NEXT_CLICK.add(session_key)
                        fw_now = frontmost_window(force_refresh=True)
                        ui_els = extract_host_ui_elements(fw_now, session_key, display_idx, coord_mode, nw, nh)
                        return {
                            "ok": True,
                            "platform": _HOST_PLATFORM,
                            "target_moved": True,
                            "steps": results,
                            "notes": [
                                "The screen around that point updated since the previous screenshot, so the click paused once for safety. "
                                "Your next click will proceed immediately (lenient mode active for video/animated content)."
                            ],
                            "front_window": fw_now,
                            "ui_elements": ui_els,
                            "viewport": {"width": nw, "height": nh},
                            "display": display_idx,
                            "permissions": perms,
                            "frame_version": _FRAME_VERSION,
                            "img_mime": now_mime,
                            "png_base64": base64.b64encode(now_img).decode("ascii"),
                        }
                _LENIENT_NEXT_CLICK.discard(session_key)
                btn = "right" if op == "right_click" else ("middle" if op == "middle_click" else "left")
                cnt = 3 if op == "triple_click" else (2 if op == "double_click" else 1)
                _click(pt, button=btn, count=cnt, modifiers=act.get("modifiers"))
                last_click_img_pt = (ix, iy)
                results.append({"ok": True, "op": op, "ref": ref_id or None, "x": round(pt.x), "y": round(pt.y)})

            elif op in ("move", "hover"):
                ref_id = str(act.get("ref") or "").strip()
                if ref_id and ref_id in _HOST_UI_REFS.get(session_key, {}):
                    dx, dy = _HOST_UI_REFS[session_key][ref_id]
                    pt = _Point(dx, dy)
                else:
                    pt, _, _ = _map_point(act["x"], act["y"], coord_mode, img_w, img_h, display_idx)
                _move_cursor(pt)
                results.append({"ok": True, "op": op})

            elif op == "drag":
                p1, _, _ = _map_point(act["x"], act["y"], coord_mode, img_w, img_h, display_idx)
                p2, _, _ = _map_point(act["to_x"], act["to_y"], coord_mode, img_w, img_h, display_idx)
                _drag_mouse(p1, p2)
                results.append({"ok": True, "op": op})

            elif op in ("type", "fill"):
                ref_id = str(act.get("ref") or "").strip()
                if ref_id and ref_id in _HOST_UI_REFS.get(session_key, {}):
                    dx, dy = _HOST_UI_REFS[session_key][ref_id]
                    _click(_Point(dx, dy))
                elif act.get("x") is not None and act.get("y") is not None:
                    pt, _, _ = _map_point(act["x"], act["y"], coord_mode, img_w, img_h, display_idx)
                    _click(pt)
                if act.get("clear"):
                    _press_chord("ctrl+a" if _IS_WIN else "cmd+a")
                    _press_chord("backspace")
                text = str(act.get("text") or "")
                halt = _type_unicode(text, check_failsafe=not is_human)
                if halt:
                    return {"ok": False, "platform": _HOST_PLATFORM, "stopped_by_user": True, "blocked": True, "error": halt, "permissions": perms}
                if act.get("submit"):
                    _press_chord("enter")
                results.append({"ok": True, "op": op, "length": len(text), "submit": bool(act.get("submit"))})

            elif op == "key":
                try:
                    _press_chord(str(act.get("keys") or act.get("text") or ""))
                except ValueError as ke:
                    return {"ok": False, "platform": _HOST_PLATFORM, "error": str(ke), "permissions": perms}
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
                            return {"ok": False, "platform": _HOST_PLATFORM, "stopped_by_user": True, "blocked": True, "error": halt, "permissions": perms}
                    time.sleep(min(0.12, max(0.01, end_t - time.monotonic())))
                results.append({"ok": True, "op": op})

            elif op == "open_app":
                app_name = str(act.get("name") or "").strip()
                if not app_name or len(app_name) > 80:
                    return {"ok": False, "platform": _HOST_PLATFORM, "error": "invalid application name", "permissions": perms}
                try:
                    if _IS_WIN:
                        _win.open_app_win(app_name)
                    else:
                        subprocess.check_call(["open", "-a", app_name], timeout=6.0)
                except Exception as oe:
                    return {"ok": False, "platform": _HOST_PLATFORM, "error": f'failed to open "{app_name}": {oe}', "permissions": perms}
                time.sleep(0.4)
                fw_opened = frontmost_window(force_refresh=True)
                if fw_opened.get("app") and not _whole_word_match(fw_opened["app"], app_name):
                    notes.append(
                        f'Opened "{app_name}", but {_fence_text(fw_opened["app"])} is currently in front. Look at the screenshot before clicking.'
                    )
                results.append({"ok": True, "op": op, "name": app_name})

            else:
                return {"ok": False, "platform": _HOST_PLATFORM, "error": f'unsupported host {_HOST_PLATFORM} action "{op}"', "permissions": perms}

        # Short settle after mutating actions so UI repaints cleanly
        if any(str(a.get("action") or "").lower() not in ("screenshot", "zoom", "wait") for a in actions):
            time.sleep(0.10)

        if zoom_result is not None:
            png, w, h, crop_box = zoom_result
            fw_after = frontmost_window(force_refresh=True)
            return {
                "ok": True,
                "platform": _HOST_PLATFORM,
                "zoomed": True,
                "zoom_region": crop_box,
                "steps": results,
                "notes": notes,
                "front_window": fw_after,
                "viewport": {"width": w, "height": h},
                "display": display_idx,
                "permissions": perms,
                "frame_version": _FRAME_VERSION,
                "img_mime": "image/png",
                "png_base64": base64.b64encode(png).decode("ascii"),
            }

        # Use crisp compact 1024px JPEG q=68 for VLM action screenshots (~35-40% fewer vision tokens, faster prefill!)
        img_bytes, w, h, img_mime = capture_screenshot(max_width=1024, display_index=display_idx, update_cache=True, fmt="jpeg")
        with _FRAME_LOCK:
            after_sha = _LAST_IMG_SHA
        if not is_human and len(actions) == 1 and last_click_img_pt is not None:
            miss_note = _track_repeated_miss(session_key, last_click_img_pt, w, h, prev_sha, after_sha)
            if miss_note:
                notes.append(miss_note)
        else:
            _SESSION_MISSES.pop(session_key, None)

        fw_after = frontmost_window(force_refresh=True)
        ui_elements = [] if is_human else extract_host_ui_elements(
            fw_after,
            session_key=session_key,
            display_index=display_idx,
            coord_mode=coord_mode,
            img_w=w,
            img_h=h,
        )
        return {
            "ok": True,
            "platform": _HOST_PLATFORM,
            "steps": results,
            "notes": notes,
            "front_window": fw_after,
            "ui_elements": ui_elements,
            "viewport": {"width": w, "height": h},
            "display": display_idx,
            "permissions": perms,
            "frame_version": _FRAME_VERSION,
            "img_mime": img_mime,
            "png_base64": base64.b64encode(img_bytes).decode("ascii"),
        }
