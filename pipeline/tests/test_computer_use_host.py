#!/usr/bin/env python3
"""Unit tests for cross-platform Host Desktop Computer Use (macOS + Windows 10/11)."""
from __future__ import annotations

import os
import re
import sys
import unittest
from pathlib import Path

PIPELINE_DIR = Path(__file__).resolve().parent.parent
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

import computer_use_host as cuh
import computer_use_host_win as win


class TestWindowsHostHelpers(unittest.TestCase):
    def test_virtual_desktop_normalization_primary_and_negative_secondary(self):
        # Single 1920x1080 display at (0, 0)
        self.assertEqual(win.normalize_virtual_desktop_point(0, 0, 0, 0, 1920, 1080), (0, 0))
        self.assertEqual(win.normalize_virtual_desktop_point(1919, 1079, 0, 0, 1920, 1080), (65535, 65535))

        # Dual display with secondary 1920x1080 monitor positioned to the LEFT (-1920, 0)
        # Total virtual desktop: vx=-1920, vy=0, vw=3840, vh=1080
        nx, ny = win.normalize_virtual_desktop_point(-1920, 0, -1920, 0, 3840, 1080)
        self.assertEqual((nx, ny), (0, 0))
        # Center of primary monitor (x=960) maps to ~75% of virtual desktop width
        nx2, ny2 = win.normalize_virtual_desktop_point(960, 540, -1920, 0, 3840, 1080)
        self.assertAlmostEqual(nx2, int(round((2880 / 3839) * 65535)), delta=2)
        self.assertAlmostEqual(ny2, 32768, delta=60)

    def test_bgra_to_rgba_and_stdlib_png_roundtrip_and_target_moved(self):
        # 4x4 image: B=10, G=20, R=30, A=0 -> RGBA (30, 20, 10, 255)
        bgra = bytes([10, 20, 30, 0]) * 16
        rgba = win.bgra_to_rgba(bgra)
        self.assertEqual(len(rgba), 64)
        self.assertEqual(rgba[:4], bytes([30, 20, 10, 255]))

        png = win.encode_png_stdlib(rgba, 4, 4)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertIn(b"IHDR", png)
        self.assertIn(b"IEND", png)

        # Target-Moved Guard: identical RGBA -> False, heavily changed -> True
        self.assertFalse(cuh._rgba_patch_moved(rgba, rgba, 4, 4, 2, 2, radius=2))
        rgba2 = bytes([240, 240, 240, 255]) * 16
        self.assertTrue(cuh._rgba_patch_moved(rgba, rgba2, 4, 4, 2, 2, radius=2))

    def test_utf16_unicode_thai_english_emoji(self):
        units = win.utf16_code_units("ข้ามโฆษณา Skip 🎬")
        # Thai + ASCII are BMP (1 code unit each), emoji 🎬 (U+1F3AC) is a surrogate pair (2 units)
        self.assertGreater(len(units), len("ข้ามโฆษณา Skip "))
        # Re-decode verifies lossless UTF-16-LE encoding
        rebuilt = b"".join(u.to_bytes(2, "little") for u in units).decode("utf-16-le")
        self.assertEqual(rebuilt, "ข้ามโฆษณา Skip 🎬")

    def test_win_vk_lookup_and_chord_normalization(self):
        mods, key = cuh._normalize_chord("Ctrl+Shift+ArrowUp")
        self.assertEqual(mods, ["ctrl", "shift"])
        self.assertEqual(key, "up")
        self.assertEqual(win.lookup_win_vk(key), 0x26)
        self.assertEqual(win.lookup_win_vk("f4"), 0x73)
        self.assertEqual(win.lookup_win_vk("enter"), 0x0D)
        self.assertIsNone(win.lookup_win_vk("nonexistent_key_xyz"))

    def test_friendly_exe_names_and_app_safety(self):
        self.assertEqual(win.friendly_exe_name(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"), "Microsoft Edge")
        self.assertEqual(win.friendly_exe_name(r"C:\Windows\System32\notepad.exe"), "Notepad")
        self.assertTrue(win.is_safe_win_app_name("Google Chrome"))
        self.assertTrue(win.is_safe_win_app_name("Notepad++"))
        self.assertFalse(win.is_safe_win_app_name("notepad.exe & calc.exe"))
        self.assertFalse(win.is_safe_win_app_name("chrome | whoami"))
        self.assertFalse(win.is_safe_win_app_name(""))

    def test_windows_vs_macos_safety_guards(self):
        # 1. Windows UAC prompt (consent.exe) is hard-blocked
        r_uac = cuh.classify_action_risk(
            {"action": "click", "x": 500, "y": 500},
            front_app="Consent UI",
            blocked_apps=[],
            front_exe="consent",
            platform_name="windows",
        )
        self.assertTrue(r_uac["blocked"])

        # 2. Win+L is blocked on Windows, whereas Cmd+L (browser URL bar!) is ALLOWED on macOS!
        r_win_lock = cuh.classify_action_risk(
            {"action": "key", "keys": "win+l"},
            front_app="Microsoft Edge",
            blocked_apps=[],
            platform_name="windows",
        )
        self.assertTrue(r_win_lock["blocked"])

        r_mac_urlbar = cuh.classify_action_risk(
            {"action": "key", "keys": "cmd+l"},
            front_app="Safari",
            blocked_apps=[],
            platform_name="macos",
        )
        self.assertFalse(r_mac_urlbar["blocked"])
        self.assertFalse(r_mac_urlbar["requires_approval"])

        # 3. Alt+F4 and PowerShell require approval on Windows
        r_alt_f4 = cuh.classify_action_risk(
            {"action": "key", "keys": "alt+f4"},
            front_app="Notepad",
            blocked_apps=[],
            platform_name="windows",
        )
        self.assertTrue(r_alt_f4["requires_approval"])

        r_ps = cuh.classify_action_risk(
            {"action": "type", "text": "whoami"},
            front_app="Windows PowerShell",
            front_exe="powershell",
            blocked_apps=[],
            platform_name="windows",
        )
        self.assertTrue(r_ps["requires_approval"])

        # 4. Own-window guard blocks controlling Project-Malaria UI on Windows too
        r_own = cuh.classify_action_risk(
            {"action": "click", "x": 100, "y": 100},
            front_app="Google Chrome",
            front_title="Project-Malaria Console — Chat",
            blocked_apps=[],
            platform_name="windows",
        )
        self.assertTrue(r_own["blocked"])

    def test_windows_overlay_cs_csharp5_and_zero_blue_audit(self):
        cs_path = PIPELINE_DIR / "windows" / "overlay" / "MalariaOverlay.cs"
        src = cs_path.read_text(encoding="utf-8")

        # Capture exclusion & non-activating styles present
        self.assertIn("WDA_EXCLUDEFROMCAPTURE = 0x00000011", src)
        self.assertIn("SetWindowDisplayAffinity", src)
        self.assertIn("WS_EX_TRANSPARENT", src)
        self.assertIn("WS_EX_NOACTIVATE", src)
        self.assertIn("WS_EX_TOOLWINDOW", src)
        self.assertIn("ICON_PAUSE", src)

        # Strict ZERO-BLUE audit
        forbidden_blue = ("Colors.Blue", "Brushes.Blue", "SystemColors.Highlight", "CornflowerBlue", "DodgerBlue", "DeepSkyBlue", "#3B82F6", "#2563EB")
        for tok in forbidden_blue:
            self.assertNotIn(tok, src, f"Forbidden blue token found in MalariaOverlay.cs: {tok}")

        # Strict C# 5.0 syntax audit (must compile on built-in Windows .NET 4.8 csc.exe)
        self.assertIsNone(re.search(r'\$"', src), 'C# 6 string interpolation ($"...") not allowed in C# 5.0!')
        self.assertIsNone(re.search(r'\?\.', src), 'C# 6 null-conditional (?.) not allowed in C# 5.0!')
        self.assertIsNone(re.search(r'\bnameof\s*\(', src), 'C# 6 nameof() not allowed in C# 5.0!')
        self.assertEqual(src.count("{"), src.count("}"), "Unbalanced curly braces in MalariaOverlay.cs")
        self.assertEqual(src.count("("), src.count(")"), "Unbalanced parentheses in MalariaOverlay.cs")

    def test_live_macos_regression_if_darwin(self):
        if sys.platform != "darwin":
            self.skipTest("macOS live check only on darwin")
        st = cuh.host_status()
        self.assertTrue(st["available"])
        self.assertEqual(st["platform"], "macos")
        self.assertGreaterEqual(len(st["displays"]), 1)


if __name__ == "__main__":
    unittest.main()
