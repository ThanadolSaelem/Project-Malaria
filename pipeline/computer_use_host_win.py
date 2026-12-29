#!/usr/bin/env python3
"""
Project-Malaria — Windows 10/11 Host Desktop Computer-Use Backend (High-Speed Unsloth-Parity)
==============================================================================================
Provides full feature parity with the macOS Host Bridge for Windows 10/11 hosts:
  - Per-Monitor DPI-Aware v2 virtual desktop & multi-monitor enumeration (Win32 ctypes)
  - Fast in-memory screen capture & zoom crop (mss/Pillow fast path + pure Win32 BitBlt/
    StretchBlt + GDI+ JPEG/PNG encoder fallback + stdlib zlib PNG ultimate fallback)
  - In-memory RGBA frame buffer for <2ms Target-Moved Guard
  - Windows UI Automation (UIAutomationCore.dll via comtypes) BFS extractor returning
    clickable [u1]..[uN] refs with Document/web-pane prioritization (YouTube 'Skip'/'ข้าม')
    + zero-dependency Win32 EnumChildWindows fallback
  - Pure Win32 SendInput mouse (virtual desktop multi-monitor), drag, scroll, keyboard
    chords, and native UTF-16-LE KEYEVENTF_UNICODE typing (Thai + English + Emoji)
  - Win32 foreground window detection, idle-time tracking, cursor position (Corner Failsafe),
    safe URL navigation, and smart app focus/launch
"""
from __future__ import annotations

import ctypes
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import zlib
from collections import deque
from typing import Any, Optional

_IS_WIN = sys.platform == "win32"

_DPI_INIT_DONE = False
_GDIP_INIT_LOCK = threading.Lock()
_GDIP_TOKEN: Optional[int] = None
_GDIP_DLL = None

_FW_CACHE: tuple[float, dict[str, Any]] = (0.0, {"app": "", "title": "", "pid": 0, "hwnd": 0})
_UIA_MODULE_LOADED = False
_UIA_MOD = None

_TYPE_CHUNK = 40
_DRAG_STEPS = 10
_WHEEL_DELTA = 120

# Win32 constants
_SM_XVIRTUALSCREEN = 76
_SM_YVIRTUALSCREEN = 77
_SM_CXVIRTUALSCREEN = 78
_SM_CYVIRTUALSCREEN = 79
_MONITORINFOF_PRIMARY = 0x00000001
_SRCCOPY = 0x00CC0020
_CAPTUREBLT = 0x40000000
_HALFTONE = 4
_BI_RGB = 0
_DIB_RGB_COLORS = 0
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SW_RESTORE = 9

# SendInput constants
_INPUT_MOUSE = 0
_INPUT_KEYBOARD = 1

_MOUSEEVENTF_MOVE = 0x0001
_MOUSEEVENTF_LEFTDOWN = 0x0002
_MOUSEEVENTF_LEFTUP = 0x0004
_MOUSEEVENTF_RIGHTDOWN = 0x0008
_MOUSEEVENTF_RIGHTUP = 0x0010
_MOUSEEVENTF_MIDDLEDOWN = 0x0020
_MOUSEEVENTF_MIDDLEUP = 0x0040
_MOUSEEVENTF_WHEEL = 0x0800
_MOUSEEVENTF_HWHEEL = 0x01000
_MOUSEEVENTF_VIRTUALDESK = 0x4000
_MOUSEEVENTF_ABSOLUTE = 0x8000

_KEYEVENTF_EXTENDEDKEY = 0x0001
_KEYEVENTF_KEYUP = 0x0002
_KEYEVENTF_UNICODE = 0x0004

# Windows Virtual-Key (VK_*) mapping matching computer_use_host.py normalized key names
_WIN_VK: dict[str, int] = {
    "backspace": 0x08,
    "tab": 0x09,
    "enter": 0x0D,
    "return": 0x0D,
    "shift": 0x10,
    "ctrl": 0x11,
    "alt": 0x12,
    "pause": 0x13,
    "capslock": 0x14,
    "escape": 0x1B,
    "esc": 0x1B,
    "space": 0x20,
    "pageup": 0x21,
    "pagedown": 0x22,
    "end": 0x23,
    "home": 0x24,
    "left": 0x25,
    "up": 0x26,
    "right": 0x27,
    "down": 0x28,
    "printscreen": 0x2C,
    "insert": 0x2D,
    "delete": 0x2E,
    "win": 0x5B,
    "cmd": 0x5B,  # Map meta/super/cmd cleanly to Left Windows key on Windows hosts
    "f1": 0x70, "f2": 0x71, "f3": 0x72, "f4": 0x73,
    "f5": 0x74, "f6": 0x75, "f7": 0x76, "f8": 0x77,
    "f9": 0x78, "f10": 0x79, "f11": 0x7A, "f12": 0x7B,
    ";": 0xBA, "=": 0xBB, ",": 0xBC, "-": 0xBD, ".": 0xBE, "/": 0xBF,
    "`": 0xC0, "[": 0xDB, "\\": 0xDC, "]": 0xDD, "'": 0xDE,
}
for _c in "0123456789":
    _WIN_VK[_c] = ord(_c)
for _c in "abcdefghijklmnopqrstuvwxyz":
    _WIN_VK[_c] = ord(_c.upper())

_WIN_EXTENDED_VKS = frozenset({
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,  # Nav/Arrow keys
    0x2D, 0x2E, 0x5B, 0x5C,  # Insert, Delete, LWin, RWin
})

_WIN_MOD_VKS: dict[str, int] = {
    "ctrl": 0x11,
    "alt": 0x12,
    "shift": 0x10,
    "cmd": 0x5B,
    "win": 0x5B,
}

# Windows-specific safety sets (merged with shared guards in computer_use_host.py)
WIN_BLOCKED_SHORTCUTS = frozenset({
    "ctrl+alt+delete",
    "ctrl+alt+del",
    "cmd+l",   # Win+L (lock workstation)
    "win+l",
})

WIN_RISKY_SHORTCUTS = frozenset({
    "alt+f4",
    "shift+delete",
    "ctrl+shift+escape",
})

WIN_PROTECTED_PROMPTS = (
    "consent",              # Windows UAC elevation prompt (consent.exe)
    "credentialuibroker",   # Windows Hello / Credential prompt
    "lockapp",              # Windows Lock Screen
    "logonui",              # Windows Logon UI
    "smartscreen",          # Windows SmartScreen security gate
)

WIN_SENSITIVE_APPS = (
    "powershell", "pwsh", "windowsterminal", "openconsole", "cmd", "conhost",
    "regedit", "mmc", "taskmgr", "task manager", "control", "systemsettings",
    "msiexec", "runas", "secpol", "gpedit", "lusrmgr", "diskmgmt",
    "1password", "bitwarden", "keepass", "lastpass", "dashlane", "enpass",
    "credential", "authenticator",
)

# Friendly display names for common Windows executables
_EXE_FRIENDLY_NAMES: dict[str, str] = {
    "msedge": "Microsoft Edge",
    "chrome": "Google Chrome",
    "firefox": "Mozilla Firefox",
    "brave": "Brave",
    "opera": "Opera",
    "code": "Visual Studio Code",
    "explorer": "File Explorer",
    "notepad": "Notepad",
    "notepad++": "Notepad++",
    "winword": "Microsoft Word",
    "excel": "Microsoft Excel",
    "powerpnt": "Microsoft PowerPoint",
    "outlook": "Microsoft Outlook",
    "olk": "Microsoft Outlook",
    "ms-teams": "Microsoft Teams",
    "teams": "Microsoft Teams",
    "slack": "Slack",
    "discord": "Discord",
    "line": "LINE",
    "spotify": "Spotify",
    "vlc": "VLC",
    "mspaint": "Paint",
    "calc": "Calculator",
    "calculatorapp": "Calculator",
    "snippingtool": "Snipping Tool",
    "windowsterminal": "Windows Terminal",
    "powershell": "PowerShell",
    "pwsh": "PowerShell",
    "cmd": "Command Prompt",
    "taskmgr": "Task Manager",
    "regedit": "Registry Editor",
    "systemsettings": "Windows Settings",
    "applicationframehost": "Windows App",
}

# Safe curated app aliases for open_app on Windows (no shell execution needed)
_WIN_APP_LAUNCH_MAP: dict[str, list[str]] = {
    "chrome": ["chrome.exe", r"%ProgramFiles%\Google\Chrome\Application\chrome.exe", r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe", r"%LocalAppData%\Google\Chrome\Application\chrome.exe"],
    "google chrome": ["chrome.exe", r"%ProgramFiles%\Google\Chrome\Application\chrome.exe", r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe", r"%LocalAppData%\Google\Chrome\Application\chrome.exe"],
    "edge": ["msedge.exe", r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe", r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"],
    "microsoft edge": ["msedge.exe", r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe", r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"],
    "firefox": ["firefox.exe", r"%ProgramFiles%\Mozilla Firefox\firefox.exe", r"%ProgramFiles(x86)%\Mozilla Firefox\firefox.exe"],
    "brave": ["brave.exe", r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe", r"%LocalAppData%\BraveSoftware\Brave-Browser\Application\brave.exe"],
    "notepad": ["notepad.exe"],
    "calculator": ["calc.exe"],
    "calc": ["calc.exe"],
    "paint": ["mspaint.exe"],
    "explorer": ["explorer.exe"],
    "file explorer": ["explorer.exe"],
    "vscode": ["code.cmd", "code.exe", r"%LocalAppData%\Programs\Microsoft VS Code\Code.exe"],
    "visual studio code": ["code.cmd", "code.exe", r"%LocalAppData%\Programs\Microsoft VS Code\Code.exe"],
    "code": ["code.cmd", "code.exe", r"%LocalAppData%\Programs\Microsoft VS Code\Code.exe"],
    "word": ["winword.exe", r"%ProgramFiles%\Microsoft Office\root\Office16\WINWORD.EXE", r"%ProgramFiles(x86)%\Microsoft Office\root\Office16\WINWORD.EXE"],
    "microsoft word": ["winword.exe", r"%ProgramFiles%\Microsoft Office\root\Office16\WINWORD.EXE"],
    "excel": ["excel.exe", r"%ProgramFiles%\Microsoft Office\root\Office16\EXCEL.EXE", r"%ProgramFiles(x86)%\Microsoft Office\root\Office16\EXCEL.EXE"],
    "microsoft excel": ["excel.exe", r"%ProgramFiles%\Microsoft Office\root\Office16\EXCEL.EXE"],
    "powerpoint": ["powerpnt.exe", r"%ProgramFiles%\Microsoft Office\root\Office16\POWERPNT.EXE"],
    "outlook": ["outlook.exe", "olk.exe"],
    "teams": ["ms-teams.exe", "teams.exe"],
    "microsoft teams": ["ms-teams.exe", "teams.exe"],
    "slack": ["slack.exe", r"%LocalAppData%\slack\slack.exe"],
    "discord": ["discord.exe"],
    "spotify": ["spotify.exe", r"%AppData%\Spotify\Spotify.exe"],
    "line": ["LINE.exe", r"%LocalAppData%\LINE\bin\LineLauncher.exe"],
    "snipping tool": ["snippingtool.exe"],
    "settings": ["ms-settings:"],
    "windows settings": ["ms-settings:"],
}

# UI Automation interactive ControlType IDs (UIAutomationClient.h)
_UIA_DOCUMENT_TYPE = 50030
_UIA_INTERACTIVE_TYPES: dict[int, str] = {
    50000: "button",
    50002: "checkbox",
    50003: "combobox",
    50004: "textfield",
    50005: "link",
    50007: "listitem",
    50011: "menuitem",
    50013: "radiobutton",
    50015: "slider",
    50019: "tab",
    50031: "splitbutton",
}


# ── Cross-Platform Struct Definitions (safe to import on any OS for unit tests) ──

_ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", ctypes.c_long),
        ("top", ctypes.c_long),
        ("right", ctypes.c_long),
        ("bottom", ctypes.c_long),
    ]


class _POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class _MONITORINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint32),
        ("rcMonitor", _RECT),
        ("rcWork", _RECT),
        ("dwFlags", ctypes.c_uint32),
    ]


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_uint32),
        ("dwTime", ctypes.c_uint32),
    ]


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", ctypes.c_uint32),
        ("biWidth", ctypes.c_long),
        ("biHeight", ctypes.c_long),
        ("biPlanes", ctypes.c_uint16),
        ("biBitCount", ctypes.c_uint16),
        ("biCompression", ctypes.c_uint32),
        ("biSizeImage", ctypes.c_uint32),
        ("biXPelsPerMeter", ctypes.c_long),
        ("biYPelsPerMeter", ctypes.c_long),
        ("biClrUsed", ctypes.c_uint32),
        ("biClrImportant", ctypes.c_uint32),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", _BITMAPINFOHEADER),
        ("bmiColors", ctypes.c_uint32 * 3),
    ]


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", ctypes.c_long),
        ("dy", ctypes.c_long),
        ("mouseData", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("time", ctypes.c_uint32),
        ("dwExtraInfo", _ULONG_PTR),
    ]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", ctypes.c_uint16),
        ("wScan", ctypes.c_uint16),
        ("dwFlags", ctypes.c_uint32),
        ("time", ctypes.c_uint32),
        ("dwExtraInfo", _ULONG_PTR),
    ]


class _HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", ctypes.c_uint32),
        ("wParamL", ctypes.c_uint16),
        ("wParamH", ctypes.c_uint16),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", _MOUSEINPUT),
        ("ki", _KEYBDINPUT),
        ("hi", _HARDWAREINPUT),
    ]


class _INPUT(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_uint32),
        ("u", _INPUT_UNION),
    ]


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _GdiplusStartupInput(ctypes.Structure):
    _fields_ = [
        ("GdiplusVersion", ctypes.c_uint32),
        ("DebugEventCallback", ctypes.c_void_p),
        ("SuppressBackgroundThread", ctypes.c_int),
        ("SuppressExternalCodecs", ctypes.c_int),
    ]


class _EncoderParameter(ctypes.Structure):
    _fields_ = [
        ("Guid", _GUID),
        ("NumberOfValues", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("Value", ctypes.c_void_p),
    ]


class _EncoderParameters(ctypes.Structure):
    _fields_ = [
        ("Count", ctypes.c_uint32),
        ("Parameter", _EncoderParameter * 1),
    ]


def _make_guid(d1: int, d2: int, d3: int, d4: tuple[int, ...]) -> _GUID:
    return _GUID(d1, d2, d3, (ctypes.c_ubyte * 8)(*d4))


# Standard GDI+ built-in codec CLSIDs & EncoderQuality GUID
_CLSID_JPEG = _make_guid(0x557CF401, 0x1A04, 0x11D3, (0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E))
_CLSID_PNG = _make_guid(0x557CF406, 0x1A04, 0x11D3, (0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E))
_GUID_ENCODER_QUALITY = _make_guid(0x1D5BE4B5, 0xFA4A, 0x452D, (0x9C, 0xDD, 0x5D, 0xB3, 0x51, 0x05, 0xE7, 0xEB))


# ── Pure Helpers (OS-agnostic & unit-testable on macOS/Linux/Windows) ──

def normalize_virtual_desktop_point(
    px: float,
    py: float,
    vx: int,
    vy: int,
    vw: int,
    vh: int,
) -> tuple[int, int]:
    """Convert physical screen coordinates (px, py) to Win32 SendInput ABSOLUTE|VIRTUALDESK [0..65535]."""
    denom_w = max(1, int(vw) - 1)
    denom_h = max(1, int(vh) - 1)
    nx = int(round((float(px) - float(vx)) * 65535.0 / float(denom_w)))
    ny = int(round((float(py) - float(vy)) * 65535.0 / float(denom_h)))
    return max(0, min(65535, nx)), max(0, min(65535, ny))


def bgra_to_rgba(bgra: bytes) -> bytes:
    """Fast pure-Python BGRA (Win32 DIB) -> RGBA conversion for <2ms Target-Moved Guard."""
    if not bgra:
        return b""
    buf = bytearray(bgra)
    r_slice = buf[2::4]
    b_slice = buf[0::4]
    buf[0::4] = r_slice
    buf[2::4] = b_slice
    buf[3::4] = b"\xff" * (len(buf) // 4)
    return bytes(buf)


def encode_png_stdlib(rgba: bytes, width: int, height: int) -> bytes:
    """Zero-dependency pure-Python stdlib PNG encoder (ultimate fallback if Pillow & GDI+ unavailable)."""
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    stride = width * 4
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # filter type 0 (None)
        row_start = y * stride
        raw_rows.extend(rgba[row_start:row_start + stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)  # 8-bit RGBA
    idat = zlib.compress(bytes(raw_rows), level=3)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def utf16_code_units(text: str) -> list[int]:
    """Encode any Python string (Thai, English, Emoji) into UTF-16-LE 16-bit code units for KEYEVENTF_UNICODE."""
    if not text:
        return []
    raw = text.encode("utf-16-le")
    return list(struct.unpack(f"<{len(raw) // 2}H", raw))


def friendly_exe_name(exe_path_or_name: str) -> str:
    """Map a Windows process path/name (e.g. C:\\...\\msedge.exe) to a clean readable app name."""
    base = os.path.basename(str(exe_path_or_name or "").replace("\\", "/")).strip()
    if not base:
        return ""
    stem = base[:-4] if base.lower().endswith(".exe") else base
    return _EXE_FRIENDLY_NAMES.get(stem.lower(), stem)


def is_safe_win_app_name(app_name: str) -> bool:
    """Validate app_name strictly against shell injection metacharacters."""
    s = str(app_name or "").strip()
    if not s or len(s) > 80:
        return False
    return not bool(re.search(r'[&|;<>^%`"\'\r\n\x00]', s))


def resolve_win_app_candidates(app_name: str) -> list[str]:
    """Return safe executable/URI launch candidates for a Windows application name."""
    key = str(app_name or "").strip().lower()
    if key in _WIN_APP_LAUNCH_MAP:
        return [os.path.expandvars(c) for c in _WIN_APP_LAUNCH_MAP[key]]
    clean = str(app_name or "").strip()
    out = [clean]
    if not clean.lower().endswith(".exe") and " " not in clean:
        out.append(clean + ".exe")
    return out


def lookup_win_vk(key: str) -> Optional[int]:
    """Look up a Win32 Virtual-Key code for a normalized key name."""
    return _WIN_VK.get(str(key or "").strip().lower())


# ── Windows Runtime Implementation (Win32 ctypes + GDI+ + UI Automation) ──

def ensure_dpi_awareness() -> None:
    global _DPI_INIT_DONE
    if not _IS_WIN or _DPI_INIT_DONE:
        return
    _DPI_INIT_DONE = True
    try:
        user32 = ctypes.windll.user32
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = ctypes.c_bool
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass
    try:
        shcore = ctypes.windll.shcore
        if shcore.SetProcessDpiAwareness(2) == 0:
            return
    except Exception:
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def _ensure_gdiplus():
    global _GDIP_TOKEN, _GDIP_DLL
    if not _IS_WIN:
        return None
    with _GDIP_INIT_LOCK:
        if _GDIP_DLL is not None:
            return _GDIP_DLL
        try:
            gdip = ctypes.windll.gdiplus
            token = _ULONG_PTR(0)
            inp = _GdiplusStartupInput(1, None, 0, 0)
            gdip.GdiplusStartup.argtypes = [ctypes.POINTER(_ULONG_PTR), ctypes.POINTER(_GdiplusStartupInput), ctypes.c_void_p]
            gdip.GdiplusStartup.restype = ctypes.c_int
            if gdip.GdiplusStartup(ctypes.byref(token), ctypes.byref(inp), None) == 0:
                _GDIP_TOKEN = int(token.value)
                _GDIP_DLL = gdip
                return _GDIP_DLL
        except Exception:
            return None
    return None


def _encode_via_gdiplus(bgra: bytes, width: int, height: int, fmt: str = "jpeg", quality: int = 70) -> Optional[bytes]:
    """Zero-dependency in-memory JPEG/PNG encoding via built-in Windows gdiplus.dll."""
    gdip = _ensure_gdiplus()
    if gdip is None:
        return None
    try:
        ole32 = ctypes.windll.ole32
        kernel32 = ctypes.windll.kernel32

        ole32.CreateStreamOnHGlobal.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
        ole32.CreateStreamOnHGlobal.restype = ctypes.c_long
        ole32.GetHGlobalFromStream.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        ole32.GetHGlobalFromStream.restype = ctypes.c_long
        kernel32.GlobalSize.argtypes = [ctypes.c_void_p]
        kernel32.GlobalSize.restype = ctypes.c_size_t
        kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalUnlock.restype = ctypes.c_int

        gdip.GdipCreateBitmapFromScan0.argtypes = [
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)
        ]
        gdip.GdipCreateBitmapFromScan0.restype = ctypes.c_int
        gdip.GdipSaveImageToStream.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.c_void_p
        ]
        gdip.GdipSaveImageToStream.restype = ctypes.c_int
        gdip.GdipDisposeImage.argtypes = [ctypes.c_void_p]
        gdip.GdipDisposeImage.restype = ctypes.c_int

        # PixelFormat32bppRGB = 0x00022009 (matches top-down 32bpp BGRA DIB with opaque pixels)
        bmp = ctypes.c_void_p(0)
        buf = ctypes.create_string_buffer(bgra, len(bgra))
        if gdip.GdipCreateBitmapFromScan0(width, height, width * 4, 0x00022009, buf, ctypes.byref(bmp)) != 0 or not bmp.value:
            return None

        stream = ctypes.c_void_p(0)
        try:
            if ole32.CreateStreamOnHGlobal(None, 1, ctypes.byref(stream)) != 0 or not stream.value:
                return None
            try:
                clsid = _CLSID_PNG if fmt == "png" else _CLSID_JPEG
                enc_ptr = None
                q_val = ctypes.c_uint32(max(10, min(100, int(quality))))
                params = None
                if fmt != "png":
                    params = _EncoderParameters()
                    params.Count = 1
                    params.Parameter[0].Guid = _GUID_ENCODER_QUALITY
                    params.Parameter[0].NumberOfValues = 1
                    params.Parameter[0].Type = 4  # EncoderParameterValueTypeLong
                    params.Parameter[0].Value = ctypes.cast(ctypes.byref(q_val), ctypes.c_void_p)
                    enc_ptr = ctypes.byref(params)
                if gdip.GdipSaveImageToStream(bmp, stream, ctypes.byref(clsid), enc_ptr) != 0:
                    return None
                hglobal = ctypes.c_void_p(0)
                if ole32.GetHGlobalFromStream(stream, ctypes.byref(hglobal)) != 0 or not hglobal.value:
                    return None
                size = int(kernel32.GlobalSize(hglobal))
                if size <= 0:
                    return None
                ptr = kernel32.GlobalLock(hglobal)
                if not ptr:
                    return None
                try:
                    return ctypes.string_at(ptr, size)
                finally:
                    kernel32.GlobalUnlock(hglobal)
            finally:
                # Release COM IStream (vtable slot 2 = Release)
                vtbl = ctypes.cast(stream, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
                release_fn = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(vtbl[2])
                release_fn(stream)
        finally:
            gdip.GdipDisposeImage(bmp)
    except Exception:
        return None


def _encode_rgba_or_bgra(
    bgra: bytes,
    rgba: bytes,
    width: int,
    height: int,
    fmt: str = "jpeg",
    quality: int = 70,
) -> tuple[bytes, str]:
    """Encode frame to JPEG or PNG in memory: Pillow -> GDI+ -> pure stdlib PNG."""
    mime = "image/png" if fmt == "png" else "image/jpeg"
    try:
        from PIL import Image  # type: ignore

        im = Image.frombytes("RGBA", (width, height), rgba)
        out = io.BytesIO()
        if fmt == "png":
            im.save(out, format="PNG", compress_level=3)
        else:
            im.convert("RGB").save(out, format="JPEG", quality=int(quality), optimize=False)
        return out.getvalue(), mime
    except Exception:
        pass

    if _IS_WIN and bgra:
        gdip_bytes = _encode_via_gdiplus(bgra, width, height, fmt=fmt, quality=quality)
        if gdip_bytes:
            return gdip_bytes, mime

    # Ultimate zero-dependency fallback (always valid PNG!)
    return encode_png_stdlib(rgba, width, height), "image/png"


def _virtual_desktop_rect() -> tuple[int, int, int, int]:
    ensure_dpi_awareness()
    user32 = ctypes.windll.user32
    vx = int(user32.GetSystemMetrics(_SM_XVIRTUALSCREEN))
    vy = int(user32.GetSystemMetrics(_SM_YVIRTUALSCREEN))
    vw = int(user32.GetSystemMetrics(_SM_CXVIRTUALSCREEN)) or 1920
    vh = int(user32.GetSystemMetrics(_SM_CYVIRTUALSCREEN)) or 1080
    return vx, vy, vw, vh


def list_displays_win() -> list[dict[str, Any]]:
    """Enumerate active Windows monitors via EnumDisplayMonitors with primary display as index 1."""
    if not _IS_WIN:
        return [{"index": 1, "id": 1, "main": True, "x": 0, "y": 0, "width": 1920, "height": 1080}]
    ensure_dpi_awareness()
    user32 = ctypes.windll.user32
    monitors: list[dict[str, Any]] = []

    cb_type = ctypes.WINFUNCTYPE(
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(_RECT),
        ctypes.c_void_p,
    )

    def _on_monitor(hmon, _hdc, lprect, _lparam):
        mi = _MONITORINFO()
        mi.cbSize = ctypes.sizeof(_MONITORINFO)
        is_primary = False
        r = lprect.contents
        if user32.GetMonitorInfoW(ctypes.c_void_p(hmon), ctypes.byref(mi)):
            r = mi.rcMonitor
            is_primary = bool(mi.dwFlags & _MONITORINFOF_PRIMARY)
        w = max(1, int(r.right - r.left))
        h = max(1, int(r.bottom - r.top))
        monitors.append({
            "id": int(hmon or len(monitors) + 1),
            "main": is_primary,
            "x": int(r.left),
            "y": int(r.top),
            "width": w,
            "height": h,
        })
        return 1

    try:
        user32.EnumDisplayMonitors(None, None, cb_type(_on_monitor), 0)
    except Exception:
        pass

    if not monitors:
        vx, vy, vw, vh = _virtual_desktop_rect()
        return [{"index": 1, "id": 1, "main": True, "x": vx, "y": vy, "width": vw, "height": vh}]

    monitors.sort(key=lambda m: (0 if m["main"] else 1, m["x"], m["y"]))
    for idx, m in enumerate(monitors, start=1):
        m["index"] = idx
    return monitors


def permissions_win() -> dict[str, Optional[bool]]:
    """On Windows desktop sessions, screen capture and SendInput work natively without macOS TCC."""
    if not _IS_WIN:
        return {"screen": None, "input": None}
    return {"screen": True, "input": True}


def cursor_position_win() -> Optional[tuple[float, float]]:
    if not _IS_WIN:
        return None
    ensure_dpi_awareness()
    pt = _POINT()
    try:
        if ctypes.windll.user32.GetCursorPos(ctypes.byref(pt)):
            return (float(pt.x), float(pt.y))
    except Exception:
        pass
    return None


def idle_seconds_win() -> Optional[float]:
    if not _IS_WIN:
        return None
    try:
        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            now_ms = int(ctypes.windll.kernel32.GetTickCount()) & 0xFFFFFFFF
            delta_ms = (now_ms - int(lii.dwTime)) & 0xFFFFFFFF
            return round(delta_ms / 1000.0, 2)
    except Exception:
        pass
    return None


def frontmost_window_win(force_refresh: bool = False) -> dict[str, Any]:
    """Fast (~1ms) Win32 foreground window lookup via GetForegroundWindow + QueryFullProcessImageNameW."""
    global _FW_CACHE
    if not _IS_WIN:
        return {"app": "", "title": "", "pid": 0, "hwnd": 0}
    now = time.monotonic()
    if not force_refresh and (now - _FW_CACHE[0]) < 0.35 and _FW_CACHE[1].get("app"):
        return dict(_FW_CACHE[1])

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    hwnd = int(user32.GetForegroundWindow() or 0)
    if not hwnd:
        return dict(_FW_CACHE[1])

    title_buf = ctypes.create_unicode_buffer(512)
    user32.GetWindowTextW(ctypes.c_void_p(hwnd), title_buf, 512)
    title = title_buf.value.strip()

    pid = ctypes.c_uint32(0)
    user32.GetWindowThreadProcessId(ctypes.c_void_p(hwnd), ctypes.byref(pid))
    pid_int = int(pid.value)

    app_name = ""
    exe_stem = ""
    if pid_int > 0:
        hproc = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid_int)
        if hproc:
            try:
                pbuf = ctypes.create_unicode_buffer(1024)
                psize = ctypes.c_uint32(1024)
                if kernel32.QueryFullProcessImageNameW(ctypes.c_void_p(hproc), 0, pbuf, ctypes.byref(psize)):
                    full_path = pbuf.value
                    base = os.path.basename(full_path)
                    exe_stem = base[:-4] if base.lower().endswith(".exe") else base
                    app_name = friendly_exe_name(full_path)
            finally:
                kernel32.CloseHandle(ctypes.c_void_p(hproc))

    res = {"app": app_name or exe_stem, "exe": exe_stem, "title": title, "pid": pid_int, "hwnd": hwnd}
    _FW_CACHE = (now, res)
    return dict(res)


def _capture_gdi_region(
    ox: int,
    oy: int,
    src_w: int,
    src_h: int,
    dst_w: int,
    dst_h: int,
) -> tuple[bytes, bytes]:
    """Zero-dependency Win32 BitBlt/StretchBlt capture returning (top_down_bgra, top_down_rgba)."""
    ensure_dpi_awareness()
    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32

    hdc_src = user32.GetDC(None)
    if not hdc_src:
        raise RuntimeError("Win32 GetDC(0) failed")
    hdc_mem = gdi32.CreateCompatibleDC(hdc_src)
    if not hdc_mem:
        user32.ReleaseDC(None, hdc_src)
        raise RuntimeError("Win32 CreateCompatibleDC failed")
    hbmp = gdi32.CreateCompatibleBitmap(hdc_src, dst_w, dst_h)
    if not hbmp:
        gdi32.DeleteDC(hdc_mem)
        user32.ReleaseDC(None, hdc_src)
        raise RuntimeError("Win32 CreateCompatibleBitmap failed")

    old_obj = gdi32.SelectObject(hdc_mem, hbmp)
    try:
        rop = _SRCCOPY | _CAPTUREBLT
        if dst_w == src_w and dst_h == src_h:
            ok = gdi32.BitBlt(hdc_mem, 0, 0, dst_w, dst_h, hdc_src, ox, oy, rop)
        else:
            gdi32.SetStretchBltMode(hdc_mem, _HALFTONE)
            gdi32.SetBrushOrgEx(hdc_mem, 0, 0, None)
            ok = gdi32.StretchBlt(hdc_mem, 0, 0, dst_w, dst_h, hdc_src, ox, oy, src_w, src_h, rop)
        if not ok:
            raise RuntimeError("Win32 BitBlt/StretchBlt failed")

        bmi = _BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
        bmi.bmiHeader.biWidth = dst_w
        bmi.bmiHeader.biHeight = -dst_h  # Negative = top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = _BI_RGB

        buf_len = dst_w * dst_h * 4
        bgra_buf = ctypes.create_string_buffer(buf_len)
        rows = gdi32.GetDIBits(hdc_mem, hbmp, 0, dst_h, bgra_buf, ctypes.byref(bmi), _DIB_RGB_COLORS)
        if rows <= 0:
            raise RuntimeError("Win32 GetDIBits failed")
        bgra = bgra_buf.raw
        rgba = bgra_to_rgba(bgra)
        return bgra, rgba
    finally:
        gdi32.SelectObject(hdc_mem, old_obj)
        gdi32.DeleteObject(hbmp)
        gdi32.DeleteDC(hdc_mem)
        user32.ReleaseDC(None, hdc_src)


def capture_display_win(
    ox: float,
    oy: float,
    dw: float,
    dh: float,
    max_width: int = 1280,
    fmt: str = "jpeg",
    quality: int = 72,
) -> tuple[bytes, int, int, str, bytes]:
    """Capture a Windows monitor region. Returns (encoded_bytes, width, height, mime, rgba_bytes)."""
    if not _IS_WIN:
        raise RuntimeError("Windows capture requires win32")
    ensure_dpi_awareness()
    sw, sh = max(1, int(round(dw))), max(1, int(round(dh)))
    tw = min(max_width, sw) if max_width > 0 else sw
    th = max(1, int(round(sh * (tw / float(sw)))))

    # Fast Path A: mss + Pillow (if installed)
    try:
        import mss  # type: ignore
        from PIL import Image  # type: ignore

        with mss.mss() as sct:
            shot = sct.grab({"left": int(round(ox)), "top": int(round(oy)), "width": sw, "height": sh})
            im = Image.frombytes("RGB", (shot.width, shot.height), shot.bgra, "raw", "BGRX")
            if tw != shot.width or th != shot.height:
                im = im.resize((tw, th), Image.Resampling.BILINEAR)
            rgba = im.convert("RGBA").tobytes()
            out = io.BytesIO()
            if fmt == "png":
                im.save(out, format="PNG", compress_level=3)
                return out.getvalue(), tw, th, "image/png", rgba
            im.save(out, format="JPEG", quality=int(quality), optimize=False)
            return out.getvalue(), tw, th, "image/jpeg", rgba
    except Exception:
        pass

    # Fast Path B: Zero-dependency pure Win32 GDI BitBlt/StretchBlt + GDI+/Pillow/stdlib encoder
    bgra, rgba = _capture_gdi_region(int(round(ox)), int(round(oy)), sw, sh, tw, th)
    encoded, mime = _encode_rgba_or_bgra(bgra, rgba, tw, th, fmt=fmt, quality=quality)
    return encoded, tw, th, mime, rgba


def capture_zoom_win(
    ox: float,
    oy: float,
    x1: float,
    y1: float,
    cw: float,
    ch: float,
) -> tuple[bytes, int, int]:
    """Capture a crisp lossless PNG crop of a screen sub-region on Windows."""
    if not _IS_WIN:
        raise RuntimeError("Windows zoom requires win32")
    ix = int(round(ox + x1))
    iy = int(round(oy + y1))
    iw = max(48, int(round(cw)))
    ih = max(48, int(round(ch)))
    encoded, w, h, _, _ = capture_display_win(ix, iy, iw, ih, max_width=0, fmt="png", quality=100)
    return encoded, w, h


def _ensure_uia_client():
    """Load Windows UIAutomationCore.dll COM typelib via comtypes if installed."""
    global _UIA_MODULE_LOADED, _UIA_MOD
    if _UIA_MODULE_LOADED:
        return _UIA_MOD
    _UIA_MODULE_LOADED = True
    try:
        import comtypes.client  # type: ignore

        _UIA_MOD = comtypes.client.GetModule("UIAutomationCore.dll")
    except Exception:
        _UIA_MOD = None
    return _UIA_MOD


def _extract_win32_child_controls(
    hwnd: int,
    ox: float,
    oy: float,
    dw: float,
    dh: float,
    q_low: str,
    max_items: int,
) -> list[tuple[str, str, float, float]]:
    """Zero-dependency fallback extracting classic Win32 child buttons/edits via EnumChildWindows."""
    if not _IS_WIN or not hwnd:
        return []
    user32 = ctypes.windll.user32
    items: list[tuple[str, str, float, float]] = []
    seen: set[tuple[str, int, int]] = set()
    cb_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
    class_roles = {
        "button": "button",
        "edit": "textfield",
        "richedit": "textfield",
        "combobox": "combobox",
        "syslink": "link",
        "systabcontrol32": "tab",
    }

    def _on_child(child_hwnd, _lp):
        if len(items) >= max_items:
            return 0
        if not user32.IsWindowVisible(ctypes.c_void_p(child_hwnd)):
            return 1
        cbuf = ctypes.create_unicode_buffer(128)
        user32.GetClassNameW(ctypes.c_void_p(child_hwnd), cbuf, 128)
        cls = cbuf.value.strip().lower()
        role = ""
        for k, r in class_roles.items():
            if k in cls:
                role = r
                break
        if not role:
            return 1
        tbuf = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(ctypes.c_void_p(child_hwnd), tbuf, 256)
        label = " ".join(tbuf.value.split())[:64]
        if not label:
            return 1
        rc = _RECT()
        if not user32.GetWindowRect(ctypes.c_void_p(child_hwnd), ctypes.byref(rc)):
            return 1
        w, h = rc.right - rc.left, rc.bottom - rc.top
        if w < 4 or h < 4:
            return 1
        cx = rc.left + w / 2.0
        cy = rc.top + h / 2.0
        if not (ox <= cx < (ox + dw) and oy <= cy < (oy + dh)):
            return 1
        if q_low and (q_low not in label.lower() and q_low not in role):
            return 1
        spot = (label.lower(), int(cx // 8), int(cy // 8))
        if spot not in seen:
            seen.add(spot)
            items.append((role, label, cx, cy))
        return 1

    try:
        user32.EnumChildWindows(ctypes.c_void_p(hwnd), cb_type(_on_child), 0)
    except Exception:
        pass
    return items


def extract_win_ui_elements(
    hwnd: int,
    ox: float,
    oy: float,
    dw: float,
    dh: float,
    coord_mode: str = "grid",
    img_w: int = 1024,
    img_h: int = 665,
    query: str = "",
    max_items: int = 45,
    time_budget: float = 0.13,
) -> tuple[list[dict[str, Any]], dict[str, tuple[float, float]]]:
    """Read clickable Windows UI Automation elements from the foreground window in ~50-120ms,
    prioritizing Document/web panes (YouTube 'Skip'/'ข้าม', Electron/Edge/Chrome DOM) before chrome!
    Returns (elements_list, ref_map_desktop_coords)."""
    if not _IS_WIN or not hwnd:
        return [], {}
    ensure_dpi_awareness()
    q_low = query.strip().lower()
    max_visit = 1100 if q_low else 450
    deadline = time.monotonic() + (0.24 if q_low else time_budget)

    web_items: list[tuple[str, str, float, float]] = []
    chrome_items: list[tuple[str, str, float, float]] = []
    seen_spots: set[tuple[str, int, int]] = set()

    uia_mod = _ensure_uia_client()
    if uia_mod is not None:
        co_inited = False
        try:
            import comtypes  # type: ignore
            import comtypes.client  # type: ignore

            try:
                comtypes.CoInitialize()
                co_inited = True
            except Exception:
                pass

            uia = comtypes.client.CreateObject(uia_mod.CUIAutomation, interface=uia_mod.IUIAutomation)
            root = uia.ElementFromHandle(ctypes.c_void_p(hwnd))
            if root:
                walker = uia.ControlViewWalker
                visited = 0
                queue: deque[tuple[Any, int, bool]] = deque([(root, 0, False)])
                while (
                    queue
                    and visited < max_visit
                    and (len(web_items) + len(chrome_items)) < max_items * 2
                    and time.monotonic() < deadline
                ):
                    el, depth, in_doc = queue.popleft()
                    if depth > 16:
                        continue
                    visited += 1
                    try:
                        ctype = int(el.CurrentControlType)
                    except Exception:
                        ctype = 0
                    now_doc = in_doc or (ctype == _UIA_DOCUMENT_TYPE)

                    short_role = _UIA_INTERACTIVE_TYPES.get(ctype)
                    if short_role:
                        try:
                            offscreen = bool(el.CurrentIsOffscreen)
                        except Exception:
                            offscreen = False
                        if not offscreen:
                            try:
                                br = el.CurrentBoundingRectangle
                                bw = br.right - br.left
                                bh = br.bottom - br.top
                                if bw >= 4 and bh >= 4:
                                    cx = br.left + bw / 2.0
                                    cy = br.top + bh / 2.0
                                    if ox <= cx < (ox + dw) and oy <= cy < (oy + dh):
                                        raw_name = ""
                                        try:
                                            raw_name = str(el.CurrentName or "")
                                        except Exception:
                                            raw_name = ""
                                        if not raw_name:
                                            try:
                                                raw_name = str(el.CurrentHelpText or "")
                                            except Exception:
                                                raw_name = ""
                                        label = " ".join(raw_name.split())[:64]
                                        if label and (not q_low or q_low in label.lower() or q_low in short_role):
                                            spot = (label.lower(), int(cx // 8), int(cy // 8))
                                            if spot not in seen_spots:
                                                seen_spots.add(spot)
                                                entry = (short_role, label, cx, cy)
                                                if now_doc:
                                                    web_items.append(entry)
                                                else:
                                                    chrome_items.append(entry)
                            except Exception:
                                pass

                    try:
                        child = walker.GetFirstChildElement(el)
                        child_count = 0
                        while child and child_count < 65:
                            if now_doc:
                                queue.appendleft((child, depth + 1, True))
                            else:
                                queue.append((child, depth + 1, False))
                            child_count += 1
                            child = walker.GetNextSiblingElement(child)
                    except Exception:
                        pass
        except Exception:
            pass
        finally:
            if co_inited:
                try:
                    import comtypes  # type: ignore

                    comtypes.CoUninitialize()
                except Exception:
                    pass

    if not web_items and not chrome_items:
        chrome_items = _extract_win32_child_controls(hwnd, ox, oy, dw, dh, q_low, max_items)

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
    return out, ref_map


# ── Pure Win32 SendInput Mouse & Keyboard Synthesis ──

def _send_inputs(inputs: list[_INPUT]) -> None:
    if not _IS_WIN or not inputs:
        return
    arr = (_INPUT * len(inputs))(*inputs)
    user32 = ctypes.windll.user32
    user32.SendInput.argtypes = [ctypes.c_uint32, ctypes.POINTER(_INPUT), ctypes.c_int]
    user32.SendInput.restype = ctypes.c_uint32
    user32.SendInput(len(inputs), arr, ctypes.sizeof(_INPUT))
    time.sleep(0.002)


def _mouse_abs_input(px: float, py: float, flags: int, mouse_data: int = 0) -> _INPUT:
    vx, vy, vw, vh = _virtual_desktop_rect()
    nx, ny = normalize_virtual_desktop_point(px, py, vx, vy, vw, vh)
    inp = _INPUT()
    inp.type = _INPUT_MOUSE
    inp.u.mi.dx = nx
    inp.u.mi.dy = ny
    inp.u.mi.mouseData = mouse_data & 0xFFFFFFFF
    inp.u.mi.dwFlags = flags | _MOUSEEVENTF_ABSOLUTE | _MOUSEEVENTF_VIRTUALDESK
    return inp


def _vk_input(vk: int, key_up: bool = False) -> _INPUT:
    flags = _KEYEVENTF_KEYUP if key_up else 0
    if vk in _WIN_EXTENDED_VKS:
        flags |= _KEYEVENTF_EXTENDEDKEY
    inp = _INPUT()
    inp.type = _INPUT_KEYBOARD
    inp.u.ki.wVk = vk
    inp.u.ki.dwFlags = flags
    return inp


def move_mouse_win(px: float, py: float) -> None:
    ensure_dpi_awareness()
    _send_inputs([_mouse_abs_input(px, py, _MOUSEEVENTF_MOVE)])


def click_win(px: float, py: float, button: str = "left", count: int = 1, mods: Optional[list[str]] = None) -> None:
    ensure_dpi_awareness()
    btn_map = {
        "left": (_MOUSEEVENTF_LEFTDOWN, _MOUSEEVENTF_LEFTUP),
        "right": (_MOUSEEVENTF_RIGHTDOWN, _MOUSEEVENTF_RIGHTUP),
        "middle": (_MOUSEEVENTF_MIDDLEDOWN, _MOUSEEVENTF_MIDDLEUP),
    }
    down_f, up_f = btn_map.get(button, btn_map["left"])
    mod_vks = [_WIN_MOD_VKS[m] for m in (mods or []) if m in _WIN_MOD_VKS]

    batch: list[_INPUT] = [_mouse_abs_input(px, py, _MOUSEEVENTF_MOVE)]
    for vk in mod_vks:
        batch.append(_vk_input(vk, key_up=False))
    for _ in range(max(1, int(count))):
        batch.append(_mouse_abs_input(px, py, down_f))
        batch.append(_mouse_abs_input(px, py, up_f))
    for vk in reversed(mod_vks):
        batch.append(_vk_input(vk, key_up=True))
    _send_inputs(batch)


def drag_win(x1: float, y1: float, x2: float, y2: float) -> None:
    ensure_dpi_awareness()
    _send_inputs([
        _mouse_abs_input(x1, y1, _MOUSEEVENTF_MOVE),
        _mouse_abs_input(x1, y1, _MOUSEEVENTF_LEFTDOWN),
    ])
    for step in range(1, _DRAG_STEPS + 1):
        t = step / float(_DRAG_STEPS)
        mx = x1 + (x2 - x1) * t
        my = y1 + (y2 - y1) * t
        _send_inputs([_mouse_abs_input(mx, my, _MOUSEEVENTF_MOVE)])
        time.sleep(0.008)
    _send_inputs([_mouse_abs_input(x2, y2, _MOUSEEVENTF_LEFTUP)])


def scroll_win(direction: str, amount: int, pt: Optional[tuple[float, float]] = None) -> None:
    ensure_dpi_awareness()
    if pt is not None:
        move_mouse_win(pt[0], pt[1])
    notches = max(1, min(30, int(amount or 3)))
    d = direction.lower()
    inp = _INPUT()
    inp.type = _INPUT_MOUSE
    if d in ("up", "down"):
        delta = notches * _WHEEL_DELTA if d == "up" else -(notches * _WHEEL_DELTA)
        inp.u.mi.dwFlags = _MOUSEEVENTF_WHEEL
        inp.u.mi.mouseData = delta & 0xFFFFFFFF
    else:
        delta = notches * _WHEEL_DELTA if d == "right" else -(notches * _WHEEL_DELTA)
        inp.u.mi.dwFlags = _MOUSEEVENTF_HWHEEL
        inp.u.mi.mouseData = delta & 0xFFFFFFFF
    _send_inputs([inp])


def press_chord_win(mods: list[str], key: str) -> None:
    ensure_dpi_awareness()
    vk = lookup_win_vk(key)
    if vk is None:
        raise ValueError(f"unsupported Windows key: {key}")
    mod_vks = [_WIN_MOD_VKS[m] for m in mods if m in _WIN_MOD_VKS]
    batch: list[_INPUT] = []
    for mvk in mod_vks:
        batch.append(_vk_input(mvk, key_up=False))
    batch.append(_vk_input(vk, key_up=False))
    batch.append(_vk_input(vk, key_up=True))
    for mvk in reversed(mod_vks):
        batch.append(_vk_input(mvk, key_up=True))
    _send_inputs(batch)


def type_unicode_win(text: str, check_failsafe_fn=None) -> Optional[str]:
    """Send arbitrary Unicode text (Thai, English, Emoji) natively via KEYEVENTF_UNICODE."""
    ensure_dpi_awareness()
    for start in range(0, len(text), _TYPE_CHUNK):
        if check_failsafe_fn is not None:
            halt = check_failsafe_fn()
            if halt:
                return halt
        chunk = text[start:start + _TYPE_CHUNK]
        batch: list[_INPUT] = []
        for ch in chunk:
            if ch == "\n":
                if batch:
                    _send_inputs(batch)
                    batch = []
                press_chord_win([], "enter")
                continue
            for unit in utf16_code_units(ch):
                ev_down = _INPUT()
                ev_down.type = _INPUT_KEYBOARD
                ev_down.u.ki.wScan = unit
                ev_down.u.ki.dwFlags = _KEYEVENTF_UNICODE
                ev_up = _INPUT()
                ev_up.type = _INPUT_KEYBOARD
                ev_up.u.ki.wScan = unit
                ev_up.u.ki.dwFlags = _KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP
                batch.append(ev_down)
                batch.append(ev_up)
        if batch:
            _send_inputs(batch)
    return None


def navigate_win(valid_url: str, app_name: str = "") -> str:
    """Open an http/https URL in a specific browser or the Windows default browser."""
    if not _IS_WIN:
        raise RuntimeError("Windows navigate requires win32")
    if app_name:
        for cand in resolve_win_app_candidates(app_name):
            exe = shutil.which(cand) or (cand if os.path.isfile(cand) else None)
            if exe:
                subprocess.Popen([exe, valid_url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return app_name
    os.startfile(valid_url)  # type: ignore[attr-defined]
    return app_name or "default_browser"


def _focus_existing_window_win(app_name: str) -> bool:
    """Try to find and bring an already-running visible window matching app_name to the front."""
    if not _IS_WIN:
        return False
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    target_low = app_name.strip().lower()
    matched_hwnd: list[int] = []
    cb_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)

    def _on_win(hwnd, _lp):
        if not user32.IsWindowVisible(ctypes.c_void_p(hwnd)):
            return 1
        tbuf = ctypes.create_unicode_buffer(512)
        user32.GetWindowTextW(ctypes.c_void_p(hwnd), tbuf, 512)
        title = tbuf.value.strip()
        if not title:
            return 1
        pid = ctypes.c_uint32(0)
        user32.GetWindowThreadProcessId(ctypes.c_void_p(hwnd), ctypes.byref(pid))
        exe_friendly = ""
        exe_stem = ""
        if pid.value:
            hproc = kernel32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid.value))
            if hproc:
                try:
                    pbuf = ctypes.create_unicode_buffer(1024)
                    psize = ctypes.c_uint32(1024)
                    if kernel32.QueryFullProcessImageNameW(ctypes.c_void_p(hproc), 0, pbuf, ctypes.byref(psize)):
                        base = os.path.basename(pbuf.value)
                        exe_stem = (base[:-4] if base.lower().endswith(".exe") else base).lower()
                        exe_friendly = friendly_exe_name(pbuf.value).lower()
                finally:
                    kernel32.CloseHandle(ctypes.c_void_p(hproc))

        if (
            target_low == exe_stem
            or target_low == exe_friendly
            or (len(target_low) >= 3 and (target_low in exe_friendly or target_low in title.lower()))
        ):
            matched_hwnd.append(int(hwnd))
            return 0
        return 1

    try:
        user32.EnumWindows(cb_type(_on_win), 0)
    except Exception:
        return False

    if not matched_hwnd:
        return False
    hwnd = matched_hwnd[0]
    try:
        if user32.IsIconic(ctypes.c_void_p(hwnd)):
            user32.ShowWindow(ctypes.c_void_p(hwnd), _SW_RESTORE)
        # Allow foreground switch reliably even from a background bridge process
        user32.SetForegroundWindow(ctypes.c_void_p(hwnd))
        return True
    except Exception:
        return False


def open_app_win(app_name: str) -> None:
    """Focus an existing Windows app window or launch it safely without shell injection."""
    if not _IS_WIN:
        raise RuntimeError("Windows open_app requires win32")
    if not is_safe_win_app_name(app_name):
        raise ValueError("invalid Windows application name")
    if _focus_existing_window_win(app_name):
        return
    for cand in resolve_win_app_candidates(app_name):
        if cand.endswith(":"):
            os.startfile(cand)  # type: ignore[attr-defined]
            return
        exe = shutil.which(cand) or (cand if os.path.isfile(cand) else None)
        if exe:
            subprocess.Popen([exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
    # Last resort: ShellExecute via os.startfile (no cmd.exe shell parsing!)
    os.startfile(app_name)  # type: ignore[attr-defined]
