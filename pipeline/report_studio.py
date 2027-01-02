#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Project-Malaria — Template-Driven Report Studio ("กุศโลบาย" Completeness Engine)
================================================================================
Pure Python stdlib module imported by control_plane.py (:8010) and exposed at:
  - Browser / Frontend: /model-studio-api/reports/*
  - Containers / ARTEX: http://host.docker.internal:8010/api/model-studio/reports/*

Capabilities:
  1. Upload & manage multiple custom .docx / .md report templates (plus 3 built-in
     starter templates: NCSA TLP:AMBER, Full Pentest & Code Audit, Script/Malware Forensics).
  2. Automatically parse every Section, Subsection, Table schema, and Placeholder
     from uploaded .docx (word/document.xml) or .md files into a strict Blueprint.
  3. Harvest complete ARTEX Task Dossier (Assets, Goals, Intents, Facts, Findings,
     HTTP Traffic, Chat History, Evidence Screenshots, and Shared /workspace files).
  4. Multi-pass Section-by-Section LLM generation with a Completeness Gate +
     Targeted Repair Pass so models cannot skip sections or write shallow summaries.
  5. Assemble downloadable Word (.docx preserving uploaded template headers/footers/fonts)
     and Markdown (.md) artifacts.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
REPORTING_DIR = HERE / "reporting"
NCSA_SKILL_DIR = HERE / "skills" / "ncsa-tlp-report"
NCSA_PROFILE_FILE = NCSA_SKILL_DIR / "tlp_amber_profile.json"
THAI_WRITING_SKILL_FILE = HERE / "skills" / "thai-clear-technical-writing" / "SKILL.md"
_THAI_WRITING_SKILL_CACHE: tuple[float, str] = (0.0, "")
DEFAULT_DOCX_SHELL = REPORTING_DIR / "template.docx"
TEMPLATES_DIR = REPORTING_DIR / "templates"
TEMPLATES_INDEX = TEMPLATES_DIR / "index.json"
EVIDENCE_DIR = HERE / "evidence"
REPORTS_OUT_DIR = HERE / "reports" / "generated"
WORKSPACE_HOST_DIR = HERE / "dsh-workspace"
NODE_CONFIG_FILE = HERE / "node-config.json"
CVE_CACHE_FILE = REPORTING_DIR / "cve_cache.json"
TECH_CVE_CACHE_FILE = REPORTING_DIR / "tech_cve_cache.json"
KEV_CACHE_FILE = REPORTING_DIR / "cisa_kev_cache.json"
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
_CVE_MCP_SESSION_ID: Optional[str] = None
_CVE_MCP_LOCK = threading.Lock()

if str(REPORTING_DIR) not in sys.path:
    sys.path.insert(0, str(REPORTING_DIR))

import assemble as report_assembler  # noqa: E402

_REPORT_LOCK = threading.RLock()
_JOBS: dict[str, dict[str, Any]] = {}
_CANCELLED_JOBS: set[str] = set()
_DOSSIER_MEM_CACHE: dict[tuple[int, str, str], tuple[float, dict[str, Any]]] = {}
_DOSSIER_CACHE_LOCK = threading.Lock()


def invalidate_dossier_cache(task_id: int = 0) -> None:
    with _DOSSIER_CACHE_LOCK:
        if task_id <= 0:
            _DOSSIER_MEM_CACHE.clear()
        else:
            for k in [k for k in _DOSSIER_MEM_CACHE if k[0] == int(task_id)]:
                _DOSSIER_MEM_CACHE.pop(k, None)
    if task_id > 0:
        try:
            disk_p = REPORTS_OUT_DIR / f"task_{int(task_id)}" / "_dossier_cache.json"
            if disk_p.is_file():
                disk_p.unlink()
        except OSError:
            pass
JOBS_STATE_FILE = REPORTS_OUT_DIR / "_jobs.json"


def _persist_jobs_locked() -> None:
    try:
        REPORTS_OUT_DIR.mkdir(parents=True, exist_ok=True)
        items = sorted(_JOBS.values(), key=lambda j: str(j.get("updated_at") or j.get("created_at") or ""), reverse=True)[:40]
        tmp = JOBS_STATE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, JOBS_STATE_FILE)
    except Exception:
        pass


def _load_persisted_jobs() -> None:
    try:
        if not JOBS_STATE_FILE.is_file():
            return
        raw = json.loads(JOBS_STATE_FILE.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            return
        with _REPORT_LOCK:
            for item in raw:
                if not isinstance(item, dict) or not item.get("job_id"):
                    continue
                if item.get("status") in ("queued", "running"):
                    item["status"] = "failed"
                    item["stage"] = "งานถูกหยุดชั่วคราวจากการรีสตาร์ตเซิร์ฟเวอร์ (กด Generate ใหม่ได้ทันที)"
                    item["error"] = "interrupted_by_restart"
                _JOBS[str(item["job_id"])] = item
    except Exception:
        pass


_load_persisted_jobs()

THAI_MONTHS = [
    "",
    "มกราคม",
    "กุมภาพันธ์",
    "มีนาคม",
    "เมษายน",
    "พฤษภาคม",
    "มิถุนายน",
    "กรกฎาคม",
    "สิงหาคม",
    "กันยายน",
    "ตุลาคม",
    "พฤศจิกายน",
    "ธันวาคม",
]

W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
PLACEHOLDER_RE = re.compile(
    r"(?:<[^>\n]{2,60}>|\{\{[^}\n]{1,60}\}\}|\[(?:TODO|TBD|INSERT|FILL|ระบุ|เติม|ใส่ข้อมูล)[^\]]*\])",
    re.IGNORECASE,
)


def thai_buddhist_date(dt: Optional[datetime.datetime] = None) -> str:
    now = dt or datetime.datetime.now(datetime.timezone.utc).astimezone()
    be_year = now.year + 543
    return f"วันที่จัดทำรายงาน {now.day} {THAI_MONTHS[now.month]} พ.ศ. {be_year}"


def _slugify(text: str, fallback: str = "template") -> str:
    s = re.sub(r"[^a-zA-Z0-9ก-๙_-]+", "-", (text or "").strip()).strip("-").lower()
    if not s:
        s = fallback
    return s[:48]


def _load_ncsa_tlp_amber_profile() -> dict[str, Any]:
    """Single source of truth for TLP:AMBER: loads unified template + prompt + rules from skills/ncsa-tlp-report/."""
    skill_shell = NCSA_SKILL_DIR / "assets" / "template.docx"
    shell_path = str(skill_shell if skill_shell.is_file() else DEFAULT_DOCX_SHELL)
    if NCSA_PROFILE_FILE.is_file():
        try:
            data = json.loads(NCSA_PROFILE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("id") and isinstance(data.get("blueprint"), dict):
                data.setdefault("format", "docx")
                data["builtin"] = True
                data["docx_shell_path"] = shell_path
                data["source_path"] = str(NCSA_PROFILE_FILE)
                data.setdefault("created_at", "2026-01-01T00:00:00+07:00")
                data["blueprint"].setdefault("style_profile", "ncsa_amber")
                data["blueprint"].setdefault("strict_three_sections", True)
                data["blueprint"].setdefault("tlp_prefix", "[TLP:AMBER]")
                return data
        except Exception:
            pass
    # Safe built-in fallback mirroring skills/ncsa-tlp-report/tlp_amber_profile.json
    return {
        "id": "ncsa-tlp-amber",
        "name": "TLP:AMBER — รายงานผลการตรวจสอบทางเทคนิค (NCSA สกมช. Unified)",
        "description": "แม่แบบและทักษะรวมศูนย์ TLP:AMBER มาตรฐาน สกมช. (3 หัวข้อหลักเป๊ะ, ฟอนต์ TH SarabunPSK 16pt, thaiDistribute, รูปภาพที่ 1..N ตัวหนาต่อเนื่อง)",
        "format": "docx",
        "builtin": True,
        "is_default": True,
        "style_profile": "ncsa_amber",
        "docx_shell_path": shell_path,
        "source_path": shell_path,
        "created_at": "2026-01-01T00:00:00+07:00",
        "blueprint": {
            "blueprint_version": 3,
            "style_profile": "ncsa_amber",
            "strict_three_sections": True,
            "tlp_prefix": "[TLP:AMBER]",
            "style_rules": [
                "ยึดโครงสร้างมาตรฐาน สกมช. (NCSA TLP:AMBER) แบบ 3 หัวข้อหลักเท่านั้น ห้ามสร้างหัวข้อหลักข้อ 4 หรือภาคผนวกแยกนอกหัวข้อที่ 2",
                "ห้ามเอ่ยถึงชื่อระบบ เครื่องมือ หรือรหัสภารกิจภายในของแพลตฟอร์มอัตโนมัติ (เช่น ARTEX, Task #N, Finding ID, Control Plane, TestOnly, Project-Malaria, Report Studio, Dossier) ให้เขียนอ้างอิงจากเรื่องราวการแจ้งเหตุ อีเมลประสานงาน หรือหลักฐานที่ได้รับมอบหมายจริงเท่านั้น",
                "หัวข้อที่ 1 (1. ขอบเขตและลักษณะการตรวจสอบ) ต้องเขียนเป็นความเรียงทางการจากเหตุการณ์หรือหลักฐานที่ได้รับ เช่น 'ฝ่ายปฏิบัติการทางไซเบอร์ได้รับแจ้งเหตุ / ได้รับชุดไฟล์ ...' ระบุวิธีตรวจสอบและการปกปิด credential จริง ปิดด้วย '... มีดังนี้' ตามด้วยรายการ bullet สรุปเป้าหมาย/ระบบจริง",
                "เขียนด้วยประโยคราชการไทยสมบูรณ์ ชัดเจน ไม่ย่อเป็นโน้ตสั้นๆ และปฏิบัติตามหลักการ thai-clear-technical-writing อย่างครบถ้วนทุกข้อ",
                "เลือกใช้คำศัพท์เทคนิคภาษาอังกฤษมาตรฐานโดยตรงตามหลัก Terminology Decision Matrix (ไม่ต้องแปลตรงตัวแข็งทื่อหรือใส่วงเล็บคำแปลซ้ำซ้อน) และใช้ภาษาไทยทางการสำหรับกริยาและการดำเนินงาน",
                "ห้ามใช้เครื่องหมาย em-dash (—) ทุกที่ในรายงาน ให้ใช้คำเชื่อม วงเล็บ หรือเครื่องหมายยัติภังค์ (-) แทน",
                "ห้ามใส่อักขระ CJK เปล่าๆ ลงในข้อความภาษาไทย ให้ทับศัพท์ละติน/ไทยแทน",
                "ต้องอ้างอิงทุกภาพและแผนผังในย่อหน้าก่อนหน้าด้วยคำว่า 'ตามรูปภาพที่ N'",
            ],
            "sections": [
                {
                    "id": "sec-1",
                    "title": "1. ขอบเขตและลักษณะการตรวจสอบ",
                    "subsections": [],
                    "required_tables": [],
                    "placeholders": [],
                    "guidance": "เขียนเป็นความเรียงทางการต่อเนื่องจากบริบทเหตุการณ์ อีเมลแจ้งเหตุ หรือชุดหลักฐานที่ฝ่ายปฏิบัติการทางไซเบอร์ได้รับจริง (ห้ามอ้างคำว่า ARTEX, Task #N, Control Plane หรือรหัสระบบภายใน!) ปิดท้ายประโยคนำ '... มีดังนี้' ตามด้วยรายการ bullet สรุประบบหรือเป้าหมายในขอบเขต",
                },
                {
                    "id": "sec-2",
                    "title": "2. ผลการตรวจสอบ",
                    "dynamic_subsections": True,
                    "target_subsection_count": 4,
                    "expect_diagram": True,
                    "subsections": [
                        "2.1 ภาพรวมโครงสร้างเครือข่ายและการระบุตัวตนเป้าหมาย",
                        "2.2 การตรวจสอบพอร์ต บริการ หรือพื้นผิวการโจมตี",
                        "2.3 รายละเอียดประเด็นที่ตรวจพบ ตัวบ่งชี้การบุกรุก (IoC) และกรอบ MITRE ATT&CK",
                        "2.4 หลักฐานภาพหน้าจอและข้อมูลการตอบกลับทางเทคนิค",
                    ],
                    "required_tables": [
                        ["รายการตรวจสอบ / พอร์ต / องค์ประกอบ", "รายละเอียดทางเทคนิคและผลการตรวจสอบ", "สถานะ"],
                        ["ประเภท", "ตัวบ่งชี้ (Indicator)", "คำอธิบาย"],
                    ],
                    "placeholders": [],
                    "guidance": "รวบรวมผลการตรวจสอบ ตารางข้อมูล ตาราง IoC แผนผัง และหลักฐานภาพหน้าจอ/WHOIS/HTTP ทั้งหมดไว้ภายใต้หัวข้อที่ 2",
                },
                {
                    "id": "sec-3",
                    "title": "3. บทสรุปและแนวทางแก้ไข",
                    "new_page": True,
                    "subsections": [],
                    "required_tables": [],
                    "placeholders": [],
                    "include_closing_signature": True,
                    "guidance": "สรุปประเด็นสำคัญเป็น bullet + แนวทางดำเนินการเชิงรับแบบ numbered 1)-5) + หมายเหตุ (note) + ลายเซ็น (signature)",
                },
            ],
        },
    }


def _builtin_templates() -> list[dict[str, Any]]:
    shell_path = str(DEFAULT_DOCX_SHELL)
    ncsa_shell = str((NCSA_SKILL_DIR / "assets" / "template.docx") if (NCSA_SKILL_DIR / "assets" / "template.docx").is_file() else DEFAULT_DOCX_SHELL)
    return [
        _load_ncsa_tlp_amber_profile(),
        {
            "id": "attacker-infra-assessment",
            "name": "TLP:AMBER — วิเคราะห์โครงสร้างพื้นฐานผู้โจมตี (Attacker Infrastructure Assessment 8 บท)",
            "description": "แม่แบบมาตรฐาน ThaiCERT/สกมช. สำหรับวิเคราะห์ IP/VPS/C2 ต้องสงสัยเชิงรับ 8 บท (ตาราง Metadata, สถานะหลักฐาน 4 ระดับ, ข้อจำกัด, จัดอันดับสมมติฐาน, IOC, MITRE เฉพาะพฤติกรรมเป้าหมาย, มาตรการฝั่งผู้ป้องกัน 7.1–7.6)",
            "format": "docx",
            "builtin": True,
            "is_default": False,
            "style_profile": "ncsa_amber",
            "tlp_prefix": "[TLP:AMBER]",
            "docx_shell_path": ncsa_shell,
            "source_path": ncsa_shell,
            "created_at": "2026-01-01T00:00:00+07:00",
            "blueprint": {
                "blueprint_version": 7,
                "default_redact_mode": "partial",
                "style_profile": "ncsa_amber",
                "strict_three_sections": False,
                "tlp_prefix": "[TLP:AMBER]",
                "fig_numbering": "continuous",
                "style_rules": [
                    "โครงสร้างรายงาน 8 หัวข้อมาตรฐาน Attacker Infrastructure Assessment (เชิงรับ ไม่มีการโจมตีกลับ) ห้ามยุบหรือข้ามหัวข้อ",
                    "แยกสถานะหลักฐาน 4 ระดับอย่างเคร่งครัด: confirmed (ยืนยันแล้ว), inconclusive (ยังสรุปไม่ได้), notobserved (ไม่พบร่องรอยในรอบนี้), notconfirmed (หักล้างไม่ได้หรือไม่สอดคล้องกับระบบ)",
                    "ห้ามระบุต่อสาธารณะหรือเอกสารทางกฎหมายว่า IP เป้าหมาย 'เป็น C2' หรือ 'โจมตีหน่วยงาน' หากไม่มีหลักฐานฝั่งเหยื่อ (NetFlow/EDR/PCAP) ยืนยัน",
                    "ห้ามแนะนำให้แพตช์ อัปเกรด หรือปิดพอร์ตบนเครื่องเซิร์ฟเวอร์ภายนอกของผู้โจมตี ให้แนะนำเฉพาะมาตรการฝั่งองค์กรผู้ป้องกัน (Egress Block, Retrospective Hunt, Firewall Whitelist Test, SSH Host-Key Pivot, ISP/ASN Abuse Takedown)",
                    "MITRE ATT&CK ต้องระบุเฉพาะพฤติกรรมของเป้าหมายพร้อมระดับความเชื่อมั่นและหลักฐาน ห้ามใส่พฤติกรรมที่เกิดจาก proxy/middlebox ฝั่งผู้วิเคราะห์ (เช่น T1040/T1557)",
                    "ห้ามใช้ em-dash (—) ห้ามใส่อักขระ CJK เปล่าๆ ห้ามทิ้งกรอบ [ พื้นที่สำหรับแนบภาพหน้าจอ ] และห้ามเขียนหมายเหตุเรื่องการปกปิด/เปลี่ยนรหัสผ่านเมื่อไม่พบ credential ในหลักฐาน",
                ],
                "sections": [
                    {
                        "id": "sec-1",
                        "title": "1. ขอบเขตและวัตถุประสงค์",
                        "subsections": [],
                        "required_tables": [
                            ["รายการ", "รายละเอียด"]
                        ],
                        "placeholders": [],
                        "guidance": "เริ่มด้วยตาราง Metadata (เลขที่รายงาน, ระดับชั้นความลับ TLP:AMBER, เป้าหมายที่ตรวจสอบพร้อม ASN/ผู้ให้บริการ, ช่วงเวลาตรวจสอบ, ประเภทงาน: Attacker Infrastructure Assessment (เชิงรับ ไม่มีการโจมตีกลับ), ผู้จัดทำ, สถานะเอกสาร) ตามด้วยย่อหน้าขอบเขตและวัตถุประสงค์",
                    },
                    {
                        "id": "sec-2",
                        "title": "2. บทสรุปผู้บริหาร",
                        "subsections": [],
                        "required_tables": [
                            ["ประเด็นที่ตรวจสอบ", "ผลการวิเคราะห์", "สถานะหลักฐาน", "ระดับ"]
                        ],
                        "placeholders": [],
                        "guidance": "สรุปข้อค้นพบหลักและระดับความเชื่อมั่นอย่างตรงไปตรงมา (แยกข้อเท็จจริงจากสมมติฐาน) พร้อมตารางที่ 1 สรุปประเด็นและระดับความเสี่ยง",
                    },
                    {
                        "id": "sec-3",
                        "title": "3. วิธีการและผลการวิเคราะห์",
                        "subsections": [
                            "3.1 ข้อมูลพื้นฐานของที่อยู่ IP และผู้ให้บริการโฮสต์",
                            "3.2 ผลการตรวจสอบพอร์ตที่เปิดให้บริการ",
                            "3.3 ลักษณะของบริการที่เปิดให้บริการและการประเมินช่องโหว่ตามสภาพแวดล้อมจริง",
                            "3.4 ผลการตรวจสอบจากแหล่งข่าวกรองภัยคุกคามภายนอก",
                            "3.5 การประเมินสถานะหลักฐาน",
                            "3.6 ข้อจำกัดของการวิเคราะห์",
                            "3.7 การประเมินสมมติฐาน",
                        ],
                        "required_tables": [
                            ["ข้อค้นพบ", "สถานะ", "เหตุผล"],
                            ["ข้อจำกัด", "ผลกระทบต่อข้อสรุป"],
                            ["สมมติฐาน", "ความเป็นไปได้", "หลักฐานสนับสนุน / หักล้าง"],
                        ],
                        "expect_callout": True,
                        "placeholders": [],
                        "guidance": "เขียนครบทุกหัวข้อย่อย 3.1–3.7 โดย 3.3 ต้องตรวจสอบ OS/stack จริงก่อนประเมิน CVE (ระบุชัดหาก CVE ไม่เข้าเงื่อนไข OS/libc/บริการ), 3.5 ใช้เกณฑ์ 4 สถานะ (confirmed/inconclusive/notobserved/notconfirmed), 3.6 ระบุข้อจำกัดฝั่งผู้วิเคราะห์ (รวม middlebox/proxy/network path ถ้ามี), 3.7 จัดอันดับสมมติฐานพร้อม callout คำเตือนห้ามระบุต่อสาธารณะว่าเป็น C2 โดยไม่มีหลักฐานฝั่งเหยื่อ",
                    },
                    {
                        "id": "sec-4",
                        "title": "4. ลำดับเหตุการณ์",
                        "subsections": [],
                        "required_tables": [
                            ["เวลา / ช่วงเวลา", "เหตุการณ์ / การตรวจสอบ", "ผลการสังเกต"]
                        ],
                        "placeholders": [],
                        "guidance": "เรียงลำดับเหตุการณ์และขั้นตอนการตรวจสอบจริงจากข้อมูลใน Dossier (ห้ามแต่งเวลาหรือเหตุการณ์ที่ไม่มีหลักฐาน)",
                    },
                    {
                        "id": "sec-5",
                        "title": "5. ตัวบ่งชี้การบุกรุก (Indicators of Compromise)",
                        "subsections": [],
                        "required_tables": [
                            ["ประเภท", "ตัวบ่งชี้ (Indicator)", "สถานะ / คำอธิบาย"]
                        ],
                        "placeholders": [],
                        "guidance": "แสดงเฉพาะ IOC ที่ตรวจพบและยืนยันได้จริง (IP, ASN, พอร์ต, แบนเนอร์, SSH Host Key ถ้ามี) ห้ามนำ CVE ที่ไม่เกี่ยวข้องหรือ IOC จากภารกิจอื่นมาใส่",
                    },
                    {
                        "id": "sec-6",
                        "title": "6. การแมป MITRE ATT&CK",
                        "subsections": [],
                        "required_tables": [
                            ["รหัสและเทคนิค MITRE ATT&CK", "ระดับความเชื่อมั่น", "สถานะหลักฐาน", "หลักฐานอ้างอิง"]
                        ],
                        "placeholders": [],
                        "guidance": "ระบุเฉพาะเทคนิคที่เป็นพฤติกรรมของเป้าหมาย/ผู้โจมตีเท่านั้น (เช่น T1583.003, T1595, T1021.004, T1071 [สมมติฐาน], T1562) ห้ามใส่ T1040/T1557 ที่เกิดจาก proxy/middlebox ฝั่งผู้วิเคราะห์เด็ดขาด",
                    },
                    {
                        "id": "sec-7",
                        "title": "7. ข้อเสนอแนะและมาตรการตอบสนอง",
                        "subsections": [
                            "7.1 มาตรการป้องกันเชิงรุก (ดำเนินการได้ทันที)",
                            "7.2 การตรวจสอบย้อนหลังฝั่งเหยื่อ (NetFlow / EDR / PCAP)",
                            "7.3 การทดสอบสมมติฐานไฟร์วอลล์จำกัดสิทธิ์",
                            "7.4 การเก็บกุญแจโฮสต์เพื่อเชื่อมโยงโครงสร้างพื้นฐาน",
                            "7.5 การประสานงานภายนอก",
                            "7.6 สิ่งที่ยังไม่ได้ดำเนินการและข้อเสนอ",
                        ],
                        "required_tables": [],
                        "placeholders": [],
                        "guidance": "มาตรการทั้งหมดต้องเป็นสิ่งที่ฝั่งองค์กรผู้ป้องกันทำได้จริงเท่านั้น (Egress Block, ตรวจ log ฝั่งเหยื่อ, ssh-keyscan pivot, แจ้ง Abuse ไปยัง ISP/Hosting, แชร์ TLP:AMBER) ห้ามแนะนำให้แพตช์หรือแก้คอนฟิกบน IP ภายนอกของผู้โจมตี!",
                    },
                    {
                        "id": "sec-8",
                        "title": "8. บทสรุปและลงชื่อ",
                        "new_page": True,
                        "subsections": [],
                        "required_tables": [
                            ["ประเด็น", "ข้อสรุปและสถานะ"]
                        ],
                        "placeholders": [],
                        "include_closing_signature": True,
                        "guidance": "สรุปภาพรวมพร้อมข้อเสนอเชิงนโยบาย ตารางสรุปสถานะโดยรวม หมายเหตุชั้นความลับ TLP:AMBER (ห้ามกล่าวถึงการปกปิด/เปลี่ยนรหัสผ่านถ้าไม่พบ credential) และบล็อกลงชื่อ",
                    },
                ],
            },
        },
        {
            "id": "full-pentest-va",
            "name": "Full Pentest & Code Audit — รายงานทดสอบเจาะระบบและตรวจซอร์สโค้ด 5 บท",
            "description": "รายงานเชิงลึก 5 บท (Executive Summary, Scope & WSTG Methodology, Attack Surface, Technical Findings & PoC, Remediation Roadmap)",
            "format": "docx",
            "builtin": True,
            "is_default": False,
            "docx_shell_path": shell_path,
            "source_path": shell_path,
            "created_at": "2026-01-01T00:00:00+07:00",
            "blueprint": {
                "style_profile": "modern",
                "style_rules": [
                    "เขียนละเอียดระดับที่วิศวกรความมั่นคงปลอดภัยนำไปทำซ้ำและแก้ไขตามได้ทันที",
                    "แยกส่วนบทสรุปผู้บริหารออกจากรายละเอียดทางเทคนิคอย่างชัดเจน",
                    "ห้ามละหัวข้อย่อยหรือตารางใดๆ ในแม่แบบ",
                ],
                "sections": [
                    {
                        "id": "sec-1",
                        "title": "1. บทสรุปสำหรับผู้บริหาร (Executive Summary)",
                        "subsections": [
                            "1.1 ภาพรวมภารกิจและบริบทความเสี่ยงทางธุรกิจ",
                            "1.2 สรุปจำนวนช่องโหว่และประเด็นที่ตรวจพบแยกตามระดับความรุนแรง",
                        ],
                        "required_tables": [
                            ["ระดับความรุนแรง (Severity)", "จำนวนรายการ", "ภาพรวมผลกระทบหลัก", "กรอบเวลาที่แนะนำให้แก้ไข"]
                        ],
                        "placeholders": [],
                        "guidance": "สรุปภาพรวมความมั่นคงปลอดภัยของเป้าหมาย ผลกระทบต่อระบบ และตารางสรุปจำนวนประเด็นตามระดับ Critical/High/Medium/Low/Info",
                    },
                    {
                        "id": "sec-2",
                        "title": "2. ขอบเขตและระเบียบวิธีการทดสอบ (Scope & Methodology)",
                        "subsections": [
                            "2.1 รายการเป้าหมาย ระบบเครือข่าย และโฟลเดอร์โค้ดในขอบเขต",
                            "2.2 มาตรฐานการทดสอบและขั้นตอนการปฏิบัติงาน (OWASP WSTG / PTES / SAST)",
                        ],
                        "required_tables": [
                            ["เป้าหมาย / โมดูล", "ประเภท", "ที่อยู่ / Path", "สถานะการเข้าถึงและตรวจสอบ"]
                        ],
                        "placeholders": [],
                        "guidance": "ระบุขอบเขตเป้าหมายทั้งหมดและขั้นตอนที่ใช้ตรวจสอบจริงตั้งแต่การสำรวจไปจนถึงการพิสูจน์ผล",
                    },
                    {
                        "id": "sec-3",
                        "title": "3. การวิเคราะห์พื้นผิวการโจมตีและสถาปัตยกรรม (Attack Surface & Architecture)",
                        "subsections": [
                            "3.1 เทคโนโลยี บริการเครือข่าย พอร์ต และโครงสร้างซอร์สโค้ด",
                            "3.2 จุดรับข้อมูล การพิสูจน์ตัวตน และการไหลของข้อมูลสำคัญ",
                        ],
                        "required_tables": [
                            ["องค์ประกอบ / บริการ / ไฟล์สคริปต์", "เทคโนโลยี / เวอร์ชัน", "หน้าที่หลักในระบบ", "ข้อสังเกตด้านความมั่นคงปลอดภัย"]
                        ],
                        "placeholders": [],
                        "guidance": "แจกแจงสถาปัตยกรรม บริการที่เปิดอยู่ หรือไฟล์สคริปต์แต่ละตัวในโปรเจกต์ว่าทำหน้าที่อะไรและมีพื้นผิวความเสี่ยงจุดใด",
                    },
                    {
                        "id": "sec-4",
                        "title": "4. รายละเอียดช่องโหว่และหลักฐานทางเทคนิคเชิงลึก (Detailed Technical Findings)",
                        "subsections": [
                            "4.1 บัญชีรายการช่องโหว่และข้อค้นพบทางเทคนิคทั้งหมด",
                            "4.2 การวิเคราะห์สาเหตุรากฐาน หลักฐานการทดสอบ และผลกระทบรายประเด็น",
                        ],
                        "required_tables": [
                            ["รหัส", "ชื่อช่องโหว่ / ข้อค้นพบ", "ระดับความรุนแรง", "CWE / OWASP", "ตำแหน่งที่พบและหลักฐานยืนยัน"]
                        ],
                        "placeholders": [],
                        "guidance": "อธิบายทุก Finding อย่างละเอียดครบถ้วน: คำอธิบาย สาเหตุในโค้ด/การตั้งค่า หลักฐาน Request/Response หรือบรรทัดโค้ด และผลกระทบ",
                    },
                    {
                        "id": "sec-5",
                        "title": "5. แผนการแก้ไขและยกระดับความมั่นคงปลอดภัย (Remediation & Hardening Roadmap)",
                        "subsections": [
                            "5.1 แนวทางแก้ไขรายช่องโหว่เชิงวิศวกรรม (Code & Config Fixes)",
                            "5.2 มาตรการเสริมความแข็งแกร่งของระบบในระยะยาว (Defense-in-Depth)",
                        ],
                        "required_tables": [
                            ["ลำดับ", "ประเด็นที่ต้องแก้ไข", "วิธีแก้ไขทางเทคนิคอย่างชัดเจน", "ความเร่งด่วน"]
                        ],
                        "placeholders": [],
                        "guidance": "ให้คำแนะนำการแก้โค้ดหรือการตั้งค่าระบบอย่างเจาะจงสำหรับทุกประเด็น พร้อมลงท้ายลายเซ็นรายงาน",
                        "include_closing_signature": True,
                    },
                ],
            },
        },
        {
            "id": "malware-script-forensics",
            "name": "Script & Malware Forensics — รายงานวิเคราะห์สคริปต์และไฟล์ต้องสงสัยรายไฟล์",
            "description": "เหมาะสำหรับงานตรวจโฟลเดอร์ ซอร์สโค้ด สคริปต์ต้องสงสัย หรือชุดเครื่องมือโจมตี แจกแจงความสามารถของสคริปต์ทีละไฟล์ครบถ้วน",
            "format": "docx",
            "builtin": True,
            "is_default": False,
            "docx_shell_path": shell_path,
            "source_path": shell_path,
            "created_at": "2026-01-01T00:00:00+07:00",
            "blueprint": {
                "style_profile": "modern",
                "style_rules": [
                    "ต้องแจกแจงไฟล์และสคริปต์ทุกตัวที่ตรวจพบว่าแต่ละตัวทำหน้าที่อะไร รับพารามิเตอร์อะไร และทำงานอย่างไร",
                    "ห้ามข้ามไฟล์สคริปต์สำคัญโดยเด็ดขาด",
                ],
                "sections": [
                    {
                        "id": "sec-1",
                        "title": "1. ข้อมูลจำเพาะของชุดไฟล์และขอบเขตการวิเคราะห์ (Artifact Overview & Scope)",
                        "subsections": [
                            "1.1 ที่มาของตัวอย่างและโครงสร้างไดเรกทอรีโดยรวม",
                            "1.2 บัญชีรายการไฟล์ ขนาด ชนิดไฟล์ และค่าแฮช (File Inventory)",
                        ],
                        "required_tables": [
                            ["ชื่อไฟล์ / Path", "ชนิดไฟล์ / ภาษา", "ขนาด / SHA-256 (ย่อ)", "บทบาทเบื้องต้น"]
                        ],
                        "placeholders": [],
                        "guidance": "แสดงภาพรวมโครงสร้างโฟลเดอร์และตารางบัญชีไฟล์สำคัญทั้งหมดที่ตรวจสอบ",
                    },
                    {
                        "id": "sec-2",
                        "title": "2. การวิเคราะห์การทำงานของสคริปต์และโมดูลเชิงลึกรายไฟล์ (Per-Script Capability Analysis)",
                        "subsections": [
                            "2.1 กลไกการทำงาน ฟังก์ชันหลัก และคำสั่งสำคัญของแต่ละสคริปต์",
                            "2.2 ความเชื่อมโยงระหว่างสคริปต์และลำดับการทำงาน (Execution Flow)",
                        ],
                        "required_tables": [
                            ["ชื่อสคริปต์ / โมดูล", "ความสามารถหลัก (Capabilities)", "ไลบรารี / คำสั่งระบบที่เรียกใช้", "ความเสี่ยง / พฤติกรรมอันตราย"]
                        ],
                        "placeholders": [],
                        "guidance": "อธิบายสคริปต์แต่ละไฟล์อย่างละเอียดว่าทำอะไรได้บ้าง ใช้เทคนิคใด และส่งต่อข้อมูลกันอย่างไร",
                    },
                    {
                        "id": "sec-3",
                        "title": "3. พฤติกรรมเครือข่าย ตัวบ่งชี้การบุกรุก (IOC) และช่องโหว่ที่เกี่ยวข้อง",
                        "subsections": [
                            "3.1 การเชื่อมต่อเครือข่าย โดเมน IP พอร์ต และ C2 / Webhook ที่ตรวจพบ",
                            "3.2 ช่องโหว่ความมั่นคงปลอดภัยหรือข้อมูลลับที่ตกค้างในโค้ด",
                        ],
                        "required_tables": [
                            ["ประเภท IOC / ข้อค้นพบ", "ค่าที่ตรวจพบ", "ไฟล์/ตำแหน่งที่อ้างอิง", "คำอธิบายผลกระทบ"]
                        ],
                        "placeholders": [],
                        "guidance": "รวบรวม IOC, URL, IP, API Key/Token (ทำ Redaction ตามเหมาะสม) และช่องโหว่ทั้งหมดลงตารางและอธิบายประกอบ",
                    },
                    {
                        "id": "sec-4",
                        "title": "4. สรุปผลการวินิจฉัยภัยคุกคามและมาตรการป้องกันตรวจจับ (Verdict & Detection Rules)",
                        "subsections": [
                            "4.1 คำวินิจฉัยระดับภัยคุกคาม (Threat Verdict)",
                            "4.2 แนวทางการป้องกัน การเฝ้าระวัง และการกำจัดภัยคุกคาม",
                        ],
                        "required_tables": [
                            ["ด้านการป้องกัน/ตรวจจับ", "ข้อเสนอแนะเชิงเทคนิค", "ความสำคัญ"]
                        ],
                        "placeholders": [],
                        "guidance": "สรุประดับความอันตรายและให้แนวทางตรวจจับ/ป้องกันอย่างชัดเจน ปิดท้ายด้วยลายเซ็นรายงาน",
                        "include_closing_signature": True,
                    },
                ],
            },
        },
    ]


def _ensure_dirs() -> None:
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_OUT_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


def _load_templates_index() -> list[dict[str, Any]]:
    _ensure_dirs()
    with _REPORT_LOCK:
        builtins = _builtin_templates()
        saved: list[dict[str, Any]] = []
        if TEMPLATES_INDEX.is_file():
            try:
                raw = json.loads(TEMPLATES_INDEX.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    saved = raw
            except Exception:
                saved = []

        by_id = {b["id"]: b for b in builtins}
        custom_list: list[dict[str, Any]] = []
        default_id = None
        upgraded_any = False
        for item in saved:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            tid = str(item["id"])
            if item.get("is_default"):
                default_id = tid
            if tid in by_id:
                by_id[tid]["is_default"] = bool(item.get("is_default", False))
            else:
                bp = item.get("blueprint") or {}
                shell_p = Path(str(item.get("docx_shell_path") or ""))
                if (
                    item.get("format") == "docx"
                    and int(bp.get("blueprint_version") or 1) < 2
                    and shell_p.is_file()
                    and shell_p != DEFAULT_DOCX_SHELL
                ):
                    try:
                        item["blueprint"] = extract_docx_blueprint(shell_p)
                        upgraded_any = True
                    except Exception:
                        pass
                custom_list.append(item)

        merged = list(by_id.values()) + custom_list
        if not default_id or not any(t.get("id") == default_id for t in merged):
            for t in merged:
                t["is_default"] = t["id"] == "ncsa-tlp-amber"
        else:
            for t in merged:
                t["is_default"] = t["id"] == default_id
        if upgraded_any:
            try:
                tmp = TEMPLATES_INDEX.with_suffix(".tmp")
                tmp.write_text(json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8")
                os.replace(tmp, TEMPLATES_INDEX)
            except Exception:
                pass
        return merged


def _save_templates_index(templates: list[dict[str, Any]]) -> None:
    _ensure_dirs()
    with _REPORT_LOCK:
        tmp = TEMPLATES_INDEX.with_suffix(".tmp")
        tmp.write_text(json.dumps(templates, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, TEMPLATES_INDEX)


def extract_docx_blueprint(docx_path: Path) -> dict[str, Any]:
    """Blueprint v2: Case-agnostic structural extractor distinguishing reusable section/table schemas
    from case-specific titles, dynamic subsections, macOS code evidence cards, callout boxes, & hash grids."""
    if not zipfile.is_zipfile(docx_path):
        raise ValueError("ไฟล์ที่อัปโหลดไม่ใช่ไฟล์ .docx (ZIP) ที่ถูกต้อง")
    with zipfile.ZipFile(docx_path, "r") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("ไม่พบ word/document.xml ในไฟล์ .docx")
        xml_bytes = zf.read("word/document.xml")

    root = ET.fromstring(xml_bytes)
    body = root.find(f"{W_NS}body")
    if body is None:
        raise ValueError("ไม่พบเนื้อหา <w:body> ในไฟล์ .docx")

    sections: list[dict[str, Any]] = []
    cur_sec: Optional[dict[str, Any]] = None
    raw_doc_titles: list[str] = []

    sec_num_re = re.compile(
        r"^(?:บทที่\s*\d+|ส่วนที่\s*\d+|section\s*\d+|chapter\s*\d+|ภาคผนวก(?:\s*[ก-ฮA-Z0-9]+\.?)?|appendix(?:\s*[A-Z0-9]+\.?)?|\d+\.\s+\S+)",
        re.IGNORECASE,
    )
    sub_num_re = re.compile(r"^(?:\d+\.\d+(?:\.\d+)?\s*\S+)")
    tbl_cap_re = re.compile(r"^ตารางที่\s*\d+\s*(.+)$")
    fig_cap_re = re.compile(r"^รูป(?:ภาพ)?ที่\s*\d+\s*(.+)$")
    hex_hash_re = re.compile(r"^[0-9a-fA-F]{12,64}[…\.]{0,3}$")

    def _p_text_and_meta(p_elem: ET.Element) -> tuple[str, str, bool]:
        texts = [t.text for t in p_elem.iter(f"{W_NS}t") if t.text]
        full = "".join(texts).strip()
        style_val = ""
        ppr = p_elem.find(f"{W_NS}pPr")
        if ppr is not None:
            ps = ppr.find(f"{W_NS}pStyle")
            if ps is not None:
                style_val = str(ps.attrib.get(f"{W_NS}val") or "").lower()
        runs = list(p_elem.findall(f"{W_NS}r"))
        non_empty_runs = [r for r in runs if "".join(t.text or "" for t in r.iter(f"{W_NS}t")).strip()]
        all_bold = bool(non_empty_runs) and all(
            (r.find(f"{W_NS}rPr") is not None and r.find(f"{W_NS}rPr").find(f"{W_NS}b") is not None
             and r.find(f"{W_NS}rPr").find(f"{W_NS}b").attrib.get(f"{W_NS}val", "1") not in ("0", "false"))
            for r in non_empty_runs
        )
        return full, style_val, all_bold

    def _new_sec(sec_title: str, phs: Optional[list[str]] = None) -> dict[str, Any]:
        low_t = sec_title.lower()
        is_diag = any(k in low_t for k in ("เส้นทางการโจมตี", "attack path", "kill chain", "แผนผังการโจมตี"))
        is_hash = any(k in low_t for k in ("sha256", "ค่าแฮช", "hash ของสคริปต์", "hash ของไฟล์"))
        return {
            "id": f"sec-{len(sections) + 1}",
            "title": sec_title,
            "subsections": [],
            "example_subsections": [],
            "dynamic_subsections": False,
            "required_tables": [],
            "table_captions": [],
            "expect_code_cards": 0,
            "expect_callout": False,
            "expect_diagram": is_diag,
            "expect_hash_grid": is_hash,
            "placeholders": list(dict.fromkeys(phs or [])),
        }

    for child in list(body):
        tag = child.tag
        if tag == f"{W_NS}p":
            txt, style_val, all_bold = _p_text_and_meta(child)
            if not txt:
                continue
            placeholders = PLACEHOLDER_RE.findall(txt)

            # Table / Figure captions are metadata on the current section, not body guidance
            m_tcap = tbl_cap_re.match(txt)
            if m_tcap and cur_sec is not None:
                cur_sec["table_captions"].append(m_tcap.group(1).strip())
                continue
            if fig_cap_re.match(txt):
                if cur_sec is not None and child.find(f".//{W_NS}drawing") is not None:
                    pass
                continue
            if child.find(f".//{W_NS}drawing") is not None and len(txt) < 40:
                if cur_sec is not None and any(k in cur_sec["title"].lower() for k in ("เส้นทาง", "attack", "diagram")):
                    cur_sec["expect_diagram"] = True

            is_h1 = (
                "heading1" in style_val
                or style_val in ("1", "h1", "heading 1")
                or (not sub_num_re.match(txt) and sec_num_re.match(txt) is not None and (all_bold or len(txt) < 120))
            )
            is_h2 = (
                "heading2" in style_val
                or "heading3" in style_val
                or style_val in ("2", "h2", "heading 2")
                or (sub_num_re.match(txt) is not None and (all_bold or len(txt) < 120))
            )

            if is_h1:
                cur_sec = _new_sec(txt, placeholders)
                sections.append(cur_sec)
            elif is_h2:
                if cur_sec is None:
                    cur_sec = _new_sec("1. รายละเอียดการตรวจสอบ")
                    sections.append(cur_sec)
                if placeholders:
                    cur_sec["subsections"].append(txt)
                else:
                    # Subsections in an example report (e.g. 3.2 vCenter, 3.4 Jenkins) may be case-specific!
                    cur_sec["example_subsections"].append(txt)
                for ph in placeholders:
                    if ph not in cur_sec["placeholders"]:
                        cur_sec["placeholders"].append(ph)
            else:
                if cur_sec is None and len(raw_doc_titles) < 3 and len(txt) < 180:
                    raw_doc_titles.append(txt)
                else:
                    if cur_sec is None:
                        cur_sec = _new_sec("1. ขอบเขตและรายละเอียดรายงาน")
                        sections.append(cur_sec)
                    for ph in placeholders:
                        if ph not in cur_sec["placeholders"]:
                            cur_sec["placeholders"].append(ph)

        elif tag == f"{W_NS}tbl":
            rows = list(child.findall(f"{W_NS}tr"))
            if not rows:
                continue
            first_tcs = list(rows[0].findall(f"{W_NS}tc"))
            first_cells = []
            for tc in first_tcs:
                cell_txt = " ".join("".join(t.text or "" for t in p.iter(f"{W_NS}t")).strip() for p in tc.findall(f"{W_NS}p")).strip()
                first_cells.append(cell_txt)

            if cur_sec is None:
                cur_sec = _new_sec("1. ขอบเขตและตารางข้อมูลหลัก")
                sections.append(cur_sec)

            # 1) Single-cell callout note box (e.g., "หมายเหตุ: ...") or single-cell figure frame
            if len(first_tcs) == 1:
                c0 = first_cells[0] if first_cells else ""
                has_gridspan = first_tcs[0].find(f".//{W_NS}gridSpan") is not None
                if not has_gridspan:
                    if c0.startswith(("หมายเหตุ", "ข้อสังเกต", "คำเตือน", "Note:")):
                        cur_sec["expect_callout"] = True
                    elif child.find(f".//{W_NS}drawing") is not None and any(
                        k in cur_sec["title"].lower() for k in ("เส้นทาง", "attack", "แผนผัง")
                    ):
                        cur_sec["expect_diagram"] = True
                    continue

            # 2) Detect macOS-style Code Evidence Cards (header with gridSpan=2 / drawing / filename, or numeric line gutter)
            r0_has_drawing = rows[0].find(f".//{W_NS}drawing") is not None
            r0_has_span = rows[0].find(f".//{W_NS}gridSpan") is not None
            body_col0_vals = []
            for tr in rows[1:6]:
                tcs = tr.findall(f"{W_NS}tc")
                if tcs:
                    v0 = "".join(t.text or "" for t in tcs[0].iter(f"{W_NS}t")).strip()
                    if v0:
                        body_col0_vals.append(v0)
            is_code_card = (
                (r0_has_span and (r0_has_drawing or len(rows) >= 3))
                or (len(first_tcs) <= 2 and len(body_col0_vals) >= 2 and all(v.isdigit() for v in body_col0_vals)
                    and (not first_cells[0] or r0_has_drawing or ".py" in " ".join(first_cells) or ".sh" in " ".join(first_cells)))
            )
            if is_code_card:
                cur_sec["expect_code_cards"] = int(cur_sec.get("expect_code_cards") or 0) + 1
                continue

            # 3) Detect 4-column SHA256 hash grid (e.g., [file, sha16…, file, sha16…])
            if len(first_cells) == 4 and (
                hex_hash_re.match(first_cells[1]) or hex_hash_re.match(first_cells[3])
            ):
                cur_sec["expect_hash_grid"] = True
                continue

            # 4) Genuine data table schema (deduplicate continuation tables like "ตารางที่ 5 (ต่อ)")
            clean_hdr = [c or "รายละเอียด" for c in first_cells]
            if clean_hdr not in cur_sec["required_tables"]:
                cur_sec["required_tables"].append(clean_hdr)

            for tr in rows[1:4]:
                row_txt = " ".join("".join(t.text or "" for t in tr.iter(f"{W_NS}t")).split())
                for ph in PLACEHOLDER_RE.findall(row_txt):
                    if ph not in cur_sec["placeholders"]:
                        cur_sec["placeholders"].append(ph)

    if not sections:
        sections = _builtin_templates()[0]["blueprint"]["sections"]
    else:
        for idx, s in enumerate(sections):
            ex_subs = s.get("example_subsections") or []
            if ex_subs and not s.get("subsections"):
                # Mark as dynamic subsections so Stage 1 Planner designs subsections tailored to the task's actual evidence!
                s["dynamic_subsections"] = True
                s["target_subsection_count"] = len(ex_subs)

            guidance_parts = [
                f"เขียนเนื้อหาหัวข้อ '{s['title']}' จากหลักฐานจริงของภารกิจอย่างละเอียดและตรงประเด็นที่สุด (ห้ามคัดลอกชื่อระบบหรือข้อมูลของเคสตัวอย่างอื่นที่ไม่เกี่ยวข้อง)"
            ]
            if ex_subs:
                guidance_parts.append(
                    f"หัวข้อนี้ในแม่แบบแบ่งเป็นหัวข้อย่อยเชิงวิเคราะห์ประมาณ {len(ex_subs)} หัวข้อย่อย (แนวทางการแตกประเด็นตัวอย่าง: {', '.join(ex_subs[:5])}) — ให้ออกแบบหัวข้อย่อยตามหลักฐานจริงของภารกิจนี้"
                )
            if s.get("expect_code_cards"):
                guidance_parts.append(
                    f"แทรกกล่องหลักฐานโค้ด/คำสั่ง/HTTP response (`code_card` พร้อม `title`, `source`, `lines` เลขบรรทัดจริง, และ `caption`) จำนวน {min(5, int(s['expect_code_cards']))} กล่องในจุดที่อ้างอิงหลักฐานสำคัญ"
                )
            if s.get("expect_callout"):
                guidance_parts.append("ปิดท้ายตารางด้วยกล่องหมายเหตุ (`callout`) เพื่อระบุข้อจำกัดหรือแหล่ง log ที่ต้องตรวจสอบยืนยัน")
            if s.get("expect_diagram"):
                guidance_parts.append("ใส่แผนผังเส้นทางการโจมตี (`diagram`) ที่สรุปความเชื่อมโยงจากหลักฐานจริงของภารกิจ")
            if s.get("expect_hash_grid"):
                guidance_parts.append("แสดงตารางค่าแฮช SHA256 ของไฟล์สคริปต์/หลักฐานทั้งหมดในขอบเขตงาน (`hash_grid`)")
            if s.get("table_captions"):
                guidance_parts.append(f"ตั้งชื่อคำบรรยายใต้ตาราง (`caption`) ให้ชัดเจน (แนวทางแม่แบบ: {', '.join(s['table_captions'][:3])})")

            s["guidance"] = " | ".join(guidance_parts)
            if idx == len(sections) - 1:
                s["include_closing_signature"] = True

    # Only keep literal doc_titles if they contain explicit {{placeholders}}; otherwise store TLP prefix hint
    tlp_prefix = ""
    if raw_doc_titles:
        m_tlp = re.match(r"^(\[TLP:[^\]]+\])", raw_doc_titles[0].strip(), re.IGNORECASE)
        if m_tlp:
            tlp_prefix = m_tlp.group(1).upper()
    templated_titles = [t for t in raw_doc_titles if PLACEHOLDER_RE.search(t)]

    return {
        "blueprint_version": 2,
        "doc_titles": templated_titles,
        "tlp_prefix": tlp_prefix or "[TLP:AMBER]",
        "title_style_example": raw_doc_titles[0] if raw_doc_titles else "",
        "style_rules": [
            "เขียนรายงานเชิงนิติวิทยาศาสตร์และความมั่นคงปลอดภัยไซเบอร์ภาษาไทยระดับนักวิเคราะห์อาวุโส กระชับ คมชัด อ้างอิง IP, พอร์ต, บัญชี, ชื่อสคริปต์, endpoint และค่าแฮชจริงจาก Dossier เท่านั้น",
            "ปกปิดรหัสผ่าน/Token/Secret จริงด้วย ******** เสมอ และห้ามลอกข้อมูลจากแม่แบบที่ไม่ได้อยู่ใน Dossier ของภารกิจนี้",
            "ใช้ bullet (▪) สำหรับรายการสรุป, ใช้ตารางพร้อม caption และระดับความเสี่ยง (สูงมาก / สูง / ปานกลาง / ต่ำ), ใช้ code_card แสดงหลักฐานโค้ดหรือ HTTP response จริงพร้อมเลขบรรทัด, และใช้ diagram สรุปเส้นทางการโจมตี",
        ],
        "sections": sections,
    }


def extract_markdown_blueprint(md_text: str) -> dict[str, Any]:
    """Extract ordered sections, subsections, pipe-table headers, and placeholders from a Markdown template."""
    lines = (md_text or "").splitlines()
    doc_titles: list[str] = []
    sections: list[dict[str, Any]] = []
    cur_sec: Optional[dict[str, Any]] = None

    has_h2 = any(re.match(r"^##\s+\S+", ln.strip()) for ln in lines)
    i = 0
    while i < len(lines):
        ln = lines[i].strip()
        if not ln:
            i += 1
            continue

        m_h1 = re.match(r"^#\s+(.+)$", ln)
        m_h2 = re.match(r"^##\s+(.+)$", ln)
        m_h3 = re.match(r"^###+\s+(.+)$", ln)

        if m_h1 and has_h2 and not sections:
            doc_titles.append(m_h1.group(1).strip())
            i += 1
            continue

        if (m_h2 and has_h2) or (m_h1 and not has_h2):
            title = (m_h2 or m_h1).group(1).strip()
            cur_sec = {
                "id": f"sec-{len(sections) + 1}",
                "title": title,
                "subsections": [],
                "required_tables": [],
                "placeholders": list(dict.fromkeys(PLACEHOLDER_RE.findall(title))),
                "guidance_snippets": [],
            }
            sections.append(cur_sec)
            i += 1
            continue

        if m_h3:
            if cur_sec is None:
                cur_sec = {
                    "id": "sec-1",
                    "title": "1. รายละเอียดการตรวจสอบ",
                    "subsections": [],
                    "required_tables": [],
                    "placeholders": [],
                    "guidance_snippets": [],
                }
                sections.append(cur_sec)
            sub_t = m_h3.group(1).strip()
            cur_sec["subsections"].append(sub_t)
            for ph in PLACEHOLDER_RE.findall(sub_t):
                if ph not in cur_sec["placeholders"]:
                    cur_sec["placeholders"].append(ph)
            i += 1
            continue

        # Detect Markdown table header
        if ln.startswith("|") and ln.endswith("|") and i + 1 < len(lines):
            sep = lines[i + 1].strip()
            if re.match(r"^\|[\s:|-]+\|$", sep):
                cols = [c.strip() or "รายละเอียด" for c in ln.strip("|").split("|")]
                if len(cols) >= 2:
                    if cur_sec is None:
                        cur_sec = {
                            "id": "sec-1",
                            "title": "1. ขอบเขตและข้อมูลหลัก",
                            "subsections": [],
                            "required_tables": [],
                            "placeholders": [],
                            "guidance_snippets": [],
                        }
                        sections.append(cur_sec)
                    cur_sec["required_tables"].append(cols)
                i += 2
                while i < len(lines) and lines[i].strip().startswith("|"):
                    for ph in PLACEHOLDER_RE.findall(lines[i]):
                        if cur_sec and ph not in cur_sec["placeholders"]:
                            cur_sec["placeholders"].append(ph)
                    i += 1
                continue

        if cur_sec is not None:
            for ph in PLACEHOLDER_RE.findall(ln):
                if ph not in cur_sec["placeholders"]:
                    cur_sec["placeholders"].append(ph)
            if len(cur_sec["guidance_snippets"]) < 6:
                cur_sec["guidance_snippets"].append(ln[:240])
        i += 1

    if not sections:
        sections = _builtin_templates()[0]["blueprint"]["sections"]
    else:
        for idx, s in enumerate(sections):
            snippets = s.pop("guidance_snippets", [])
            s["guidance"] = (
                "เขียนเนื้อหาให้ครบตามโครงสร้างแม่แบบ Markdown นี้ "
                + (f"คำแนะนำจากแม่แบบ: {' | '.join(snippets[:4])}" if snippets else "")
            ).strip()
            if idx == len(sections) - 1:
                s["include_closing_signature"] = True

    return {
        "doc_titles": doc_titles,
        "style_rules": [
            "เติมข้อมูลจริงจากการตรวจสอบลงในทุกหัวข้อ หัวข้อย่อย ตาราง และช่องว่างของแม่แบบให้ครบ 100%",
            "ห้ามทิ้ง <placeholder> หรือ {{variable}} ไว้โดยไม่แทนที่ด้วยผลการตรวจจริง",
        ],
        "sections": sections,
    }


def list_templates() -> dict[str, Any]:
    templates = _load_templates_index()
    summary = []
    for t in templates:
        bp = t.get("blueprint") or {}
        secs = bp.get("sections") or []
        total_subs = sum(len(s.get("subsections") or []) for s in secs)
        total_tables = sum(len(s.get("required_tables") or []) for s in secs)
        total_ph = sum(len(s.get("placeholders") or []) for s in secs)
        summary.append({
            "id": t["id"],
            "name": t["name"],
            "description": t.get("description") or "",
            "format": t.get("format") or "docx",
            "builtin": bool(t.get("builtin", False)),
            "is_default": bool(t.get("is_default", False)),
            "created_at": t.get("created_at") or "",
            "section_count": len(secs),
            "subsection_count": total_subs,
            "table_count": total_tables,
            "placeholder_count": total_ph,
            "sections": [
                {
                    "id": s.get("id"),
                    "title": s.get("title"),
                    "subsections": s.get("subsections") or [],
                    "table_headers": s.get("required_tables") or [],
                    "placeholders": s.get("placeholders") or [],
                }
                for s in secs
            ],
        })
    return {"ok": True, "templates": summary}


def upload_template(body: dict[str, Any]) -> dict[str, Any]:
    filename = str(body.get("filename") or "").strip()
    name = str(body.get("name") or "").strip()
    description = str(body.get("description") or "").strip()
    content_b64 = str(body.get("content_base64") or "").strip()
    raw_markdown = str(body.get("markdown") or "").strip()
    make_default = bool(body.get("set_default", False))

    if not filename and raw_markdown:
        filename = f"{_slugify(name or 'custom')}.md"
    ext = Path(filename).suffix.lower()
    if ext not in (".docx", ".md", ".markdown"):
        return {"ok": False, "error": "รองรับเฉพาะไฟล์แม่แบบนามสกุล .docx หรือ .md เท่านั้น"}

    _ensure_dirs()
    tid = f"tpl-{_slugify(name or Path(filename).stem)}-{uuid.uuid4().hex[:6]}"
    stored_ext = ".docx" if ext == ".docx" else ".md"
    stored_path = TEMPLATES_DIR / f"{tid}{stored_ext}"

    try:
        if stored_ext == ".docx":
            if not content_b64:
                return {"ok": False, "error": "ไม่พบข้อมูลไฟล์ .docx (content_base64)"}
            if "," in content_b64 and content_b64.startswith("data:"):
                content_b64 = content_b64.split(",", 1)[1]
            raw_bytes = base64.b64decode(content_b64)
            stored_path.write_bytes(raw_bytes)
            blueprint = extract_docx_blueprint(stored_path)
            docx_shell = str(stored_path)
        else:
            if content_b64:
                if "," in content_b64 and content_b64.startswith("data:"):
                    content_b64 = content_b64.split(",", 1)[1]
                md_text = base64.b64decode(content_b64).decode("utf-8", errors="replace")
            else:
                md_text = raw_markdown
            if not md_text.strip():
                return {"ok": False, "error": "ไฟล์แม่แบบ Markdown ว่างเปล่า"}
            stored_path.write_text(md_text, encoding="utf-8")
            blueprint = extract_markdown_blueprint(md_text)
            docx_shell = str(DEFAULT_DOCX_SHELL)
    except Exception as e:
        if stored_path.exists():
            stored_path.unlink(missing_ok=True)
        return {"ok": False, "error": f"สกัดโครงสร้างแม่แบบไม่สำเร็จ: {e}"}

    templates = _load_templates_index()
    if make_default:
        for t in templates:
            t["is_default"] = False

    secs = blueprint.get("sections") or []
    auto_desc = description or (
        f"อัปโหลดจาก {filename} · {len(secs)} หัวข้อหลัก · "
        f"{sum(len(s.get('subsections') or []) for s in secs)} หัวข้อย่อย · "
        f"{sum(len(s.get('required_tables') or []) for s in secs)} ตารางบังคับ"
    )
    entry = {
        "id": tid,
        "name": name or Path(filename).stem,
        "description": auto_desc,
        "format": "docx" if stored_ext == ".docx" else "md",
        "builtin": False,
        "is_default": make_default,
        "docx_shell_path": docx_shell,
        "source_path": str(stored_path),
        "created_at": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(),
        "blueprint": blueprint,
    }
    templates.append(entry)
    _save_templates_index(templates)
    return {"ok": True, "template_id": tid, "templates": list_templates()["templates"]}


def delete_template(template_id: str) -> dict[str, Any]:
    templates = _load_templates_index()
    target = next((t for t in templates if t.get("id") == template_id), None)
    if not target:
        return {"ok": False, "error": f"ไม่พบแม่แบบ {template_id}"}
    if target.get("builtin"):
        return {"ok": False, "error": "แม่แบบมาตรฐานในระบบไม่สามารถลบได้ (สามารถตั้งอันอื่นเป็นค่าเริ่มต้นแทนได้)"}
    src = Path(str(target.get("source_path") or ""))
    if src.is_file() and TEMPLATES_DIR in src.parents:
        src.unlink(missing_ok=True)
    remaining = [t for t in templates if t.get("id") != template_id]
    if not any(t.get("is_default") for t in remaining) and remaining:
        remaining[0]["is_default"] = True
    _save_templates_index(remaining)
    return {"ok": True, "templates": list_templates()["templates"]}


def set_default_template(template_id: str) -> dict[str, Any]:
    templates = _load_templates_index()
    if not any(t.get("id") == template_id for t in templates):
        return {"ok": False, "error": f"ไม่พบแม่แบบ {template_id}"}
    for t in templates:
        t["is_default"] = t.get("id") == template_id
    _save_templates_index(templates)
    return {"ok": True, "default_id": template_id, "templates": list_templates()["templates"]}


# ── ARTEX MCP & Workspace Dossier Harvester ──────────────────────────────────

def _artex_api_key() -> str:
    try:
        cfg = json.loads(NODE_CONFIG_FILE.read_text(encoding="utf-8"))
        artex = ((cfg.get("mcp_servers") or {}).get("artex") or {})
        env_key = artex.get("api_key_env") or "ARTEX_MCP_API_KEY"
        return os.environ.get(env_key) or artex.get("default_api_key") or "ak_project_malaria_artex_mcp_key_2026"
    except Exception:
        return "ak_project_malaria_artex_mcp_key_2026"


def _parse_toon_scalar(tok: str) -> Any:
    tok = tok.strip()
    if tok == "" or tok == "null":
        return ""
    if tok == "true":
        return True
    if tok == "false":
        return False
    if tok.startswith('"') and tok.endswith('"') and len(tok) >= 2:
        try:
            return json.loads(tok)
        except Exception:
            return tok[1:-1]
    if re.fullmatch(r"-?\d+", tok):
        try:
            return int(tok)
        except Exception:
            pass
    if re.fullmatch(r"-?\d+\.\d+", tok):
        try:
            return float(tok)
        except Exception:
            pass
    return tok


def _split_toon_csv(line: str) -> list[str]:
    cells: list[str] = []
    buf: list[str] = []
    in_q = False
    esc = False
    for ch in line:
        if esc:
            buf.append(ch)
            esc = False
        elif in_q:
            if ch == "\\":
                buf.append(ch)
                esc = True
            elif ch == '"':
                buf.append(ch)
                in_q = False
            else:
                buf.append(ch)
        else:
            if ch == '"':
                buf.append(ch)
                in_q = True
            elif ch == ",":
                cells.append("".join(buf))
                buf = []
            else:
                buf.append(ch)
    cells.append("".join(buf))
    return cells


def _parse_toon_payload(txt: str) -> Any:
    """Parse TOON tabular tool responses back into structured dict/list for Report Studio."""
    lines = txt.splitlines()
    result: dict[str, Any] = {}
    i = 0
    matched_table = False
    while i < len(lines):
        raw_line = lines[i]
        stripped = raw_line.strip()
        if not stripped:
            i += 1
            continue
        m_tbl = re.match(r"^([A-Za-z0-9_.-]+)\[(\d+)\](?:\{([^}]*)\})?:\s*$", stripped)
        if m_tbl:
            matched_table = True
            tbl_name = m_tbl.group(1)
            cols = [c.strip() for c in (m_tbl.group(3) or "").split(",") if c.strip()]
            rows: list[dict[str, Any]] = []
            i += 1
            while i < len(lines) and (lines[i].startswith("  ") or lines[i].startswith("\t")):
                row_str = lines[i].strip()
                if row_str and cols:
                    vals = _split_toon_csv(row_str)
                    row_obj: dict[str, Any] = {}
                    for idx, col in enumerate(cols):
                        val = _parse_toon_scalar(vals[idx]) if idx < len(vals) else ""
                        if val != "":
                            row_obj[col] = val
                    rows.append(row_obj)
                i += 1
            result[tbl_name] = rows
            continue
        m_kv = re.match(r"^([A-Za-z0-9_.-]+):\s*(.*)$", stripped)
        if m_kv and not raw_line.startswith(" "):
            result[m_kv.group(1)] = _parse_toon_scalar(m_kv.group(2))
            i += 1
            continue
        i += 1
    return result if matched_table else txt


def _call_artex_mcp(tool_name: str, arguments: dict[str, Any], timeout: int = 12) -> Any:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    req = urllib.request.Request(
        "http://127.0.0.1:8787/mcp",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-API-Key": _artex_api_key(),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        # Handle either JSON or SSE envelope
        for line in raw.splitlines():
            if line.startswith("data:"):
                raw = line[5:].strip()
                break
        msg = json.loads(raw)
        content = ((msg.get("result") or {}).get("content") or [])
        if content and isinstance(content[0], dict):
            txt = content[0].get("text") or ""
            try:
                return json.loads(txt)
            except Exception:
                return _parse_toon_payload(txt)
        return msg.get("result")
    except Exception:
        return None


_TASK_WS_RE = re.compile(r"(?:^|/)shared/tasks/task-(\d+)(?:/|$)", re.IGNORECASE)
_CONV_WS_RE = re.compile(r"(?:^|/)shared/chats/conv-(\d+)(?:/|$)", re.IGNORECASE)


def _is_legacy_unscoped_workspace_path(ws_path: str) -> bool:
    """Return True for legacy global shared upload folders that mix files across unrelated tasks."""
    raw = (ws_path or "").strip()
    if not raw:
        return False
    norm = raw.replace("\\", "/").rstrip("/").lower()
    if norm in ("/workspace/shared", "shared"):
        return True
    for legacy in ("/shared/uploads", "/shared/uploaded-folder"):
        if norm.endswith(legacy) or (legacy + "/") in norm:
            return True
    return False


def _is_workspace_safe_for_task(ws_path: str, task_id: int, explicit: bool = False) -> bool:
    """Enforce strict task-level workspace isolation in Report Studio."""
    raw = (ws_path or "").strip()
    if not raw:
        return False
    if _is_legacy_unscoped_workspace_path(raw):
        return False
    norm = raw.replace("\\", "/")
    m_task = _TASK_WS_RE.search(norm)
    if m_task:
        try:
            owner_tid = int(m_task.group(1))
        except Exception:
            return False
        return int(task_id or 0) > 0 and owner_tid == int(task_id)
    m_conv = _CONV_WS_RE.search(norm)
    if m_conv and int(task_id or 0) > 0 and not explicit:
        # Pre-task chat folder should not bleed across unrelated tasks unless explicitly requested.
        return False
    if "/shared/drafts/" in norm.lower() and int(task_id or 0) > 0 and not explicit:
        return False
    return True


def _discover_task_isolated_workspace(task_id: int) -> str:
    """Return /workspace/shared/tasks/task-<id>/<asset-slug> if present on disk."""
    tid = int(task_id or 0)
    if tid <= 0:
        return ""
    task_root = WORKSPACE_HOST_DIR / "shared" / "tasks" / f"task-{tid}"
    if not task_root.is_dir():
        return ""
    try:
        subdirs = sorted(
            [p for p in task_root.iterdir() if p.is_dir() and not p.name.startswith(".")],
            key=lambda p: (1 if p.name == "general" else 0, p.name.lower()),
        )
        if subdirs:
            return f"/workspace/shared/tasks/task-{tid}/{subdirs[0].name}"
        return f"/workspace/shared/tasks/task-{tid}"
    except Exception:
        return ""


def _resolve_host_workspace_path(ws_path: str) -> Optional[Path]:
    raw = (ws_path or "").strip()
    if not raw:
        return None
    if raw.startswith("/workspace"):
        rel = raw[len("/workspace"):].lstrip("/")
        cand = (WORKSPACE_HOST_DIR / rel).resolve()
        if cand.exists() and (cand == WORKSPACE_HOST_DIR.resolve() or WORKSPACE_HOST_DIR.resolve() in cand.parents):
            return cand
    cand2 = Path(raw).expanduser()
    if cand2.exists():
        return cand2
    return None


_SECRET_REDACT_PATTERNS = [
    (re.compile(r"(glpat-)[A-Za-z0-9_\-]{6,}"), r"\1********"),
    (re.compile(r"(AKIA)[0-9A-Z]{12,}"), r"\1************"),
    (re.compile(r"((?:password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*['\"])([^'\"]{3,})(['\"])", re.IGNORECASE), r"\1********\3"),
    (re.compile(r"(<password>)([^<]{2,})(</password>)", re.IGNORECASE), r"\1********\3"),
    (re.compile(r"(echo\s+['\"]?)([A-Za-z0-9!@#$%^&*._\-]{6,})(['\"]?\s*\|\s*sudo\b)"), r"\1********\3"),
]


def _redact_code_secrets(line: str) -> str:
    s = line
    for pat, repl in _SECRET_REDACT_PATTERNS:
        s = pat.sub(repl, s)
    return s


def _harvest_workspace_files(ws_path: str, max_files: int = 80) -> dict[str, Any]:
    host_dir = _resolve_host_workspace_path(ws_path)
    if not host_dir:
        return {"path": ws_path, "files": [], "code_files": []}
    if host_dir.is_file():
        files_iter = [host_dir]
        base = host_dir.parent
    else:
        base = host_dir
        files_iter = [
            p for p in sorted(host_dir.rglob("*"))
            if p.is_file() and not any(part.startswith(".") or part in ("node_modules", "__pycache__", "venv", ".git") for part in p.parts)
        ]

    code_exts = {".py", ".sh", ".js", ".ts", ".mjs", ".ps1", ".bat", ".go", ".php", ".rb", ".pl", ".c", ".cpp", ".rs", ".sql", ".yaml", ".yml", ".json", ".toml"}
    doc_skip_exts = {".docx", ".pdf", ".pptx", ".xlsx"}
    # Prioritize code/script files over document artifacts so report templates inside shared folders never crowd out actual evidence scripts
    prioritized = sorted(
        files_iter,
        key=lambda p: (0 if p.suffix.lower() in code_exts else (2 if p.suffix.lower() in doc_skip_exts else 1), str(p)),
    )
    entries = []
    for p in prioritized[:max_files]:
        if p.suffix.lower() in doc_skip_exts:
            continue
        rel = str(p.relative_to(base))
        sz = p.stat().st_size
        sha16 = ""
        preview = ""
        numbered_preview: list[list[Any]] = []
        line_count = 0
        try:
            data = p.read_bytes()
            sha16 = hashlib.sha256(data).hexdigest()[:16]
            if p.suffix.lower() in code_exts or (p.suffix.lower() in {".txt", ".conf", ".env", ".ini"} and sz < 65536):
                full_txt = data.decode("utf-8", errors="replace")
                all_lines = full_txt.splitlines()
                line_count = len(all_lines)
                kept: list[str] = []
                for ln_idx, raw_ln in enumerate(all_lines, 1):
                    stripped = raw_ln.rstrip()
                    if not stripped.strip():
                        continue
                    safe_ln = _redact_code_secrets(stripped[:130])
                    if len(numbered_preview) < 16:
                        numbered_preview.append([ln_idx, safe_ln])
                        kept.append(f"{ln_idx}: {safe_ln}")
                preview = "\n".join(kept)[:1000]
        except Exception:
            pass
        entries.append({
            "path": rel,
            "name": p.name,
            "ext": p.suffix.lower() or "file",
            "size_bytes": sz,
            "lines": line_count,
            "sha256_prefix": sha16,
            "preview": preview,
            "numbered_lines": numbered_preview[:12],
        })
    return {"path": ws_path, "total_files": len(entries), "files": entries}


def _load_json_cache(path: Path) -> dict[str, Any]:
    try:
        if path.is_file():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def _save_json_cache(path: Path, data: dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    except Exception:
        pass


_KEV_CACHE_VER = 2


def _load_cisa_kev_map() -> dict[str, dict[str, Any]]:
    """Load CISA KEV catalog (cached 24h locally; passive public lookup, zero target leakage)."""
    cache = _load_json_cache(KEV_CACHE_FILE)
    now = time.time()
    if (
        int(cache.get("cache_ver") or 0) == _KEV_CACHE_VER
        and cache.get("fetched_at")
        and (now - float(cache["fetched_at"])) < 86400
        and isinstance(cache.get("vulns"), dict)
    ):
        return cache["vulns"]
    try:
        req = urllib.request.Request(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            headers={"User-Agent": "Project-Malaria-ReportStudio/1.0"},
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
        vulns = {}
        for v in raw.get("vulnerabilities") or []:
            cid = str(v.get("cveID") or "").upper().strip()
            if cid:
                vulns[cid] = {
                    "vendor": v.get("vendorProject", ""),
                    "product": v.get("product", ""),
                    "name": v.get("vulnerabilityName", ""),
                    "short_description": v.get("shortDescription", ""),
                    "required_action": v.get("requiredAction", ""),
                    "cwes": [str(x).upper() for x in (v.get("cwes") or []) if x],
                    "date_added": v.get("dateAdded", ""),
                    "due_date": v.get("dueDate", ""),
                    "ransomware_use": v.get("knownRansomwareCampaignUse", ""),
                }
        _save_json_cache(KEV_CACHE_FILE, {"cache_ver": _KEV_CACHE_VER, "fetched_at": now, "vulns": vulns})
        return vulns
    except Exception:
        return cache.get("vulns") if isinstance(cache.get("vulns"), dict) else {}


def _cve_mcp_post(payload: dict[str, Any], session_id: Optional[str] = None, timeout: int = 8) -> tuple[Optional[str], Optional[dict[str, Any]]]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    req = urllib.request.Request(
        "http://127.0.0.1:8009/mcp",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        new_sid = resp.headers.get("mcp-session-id") or resp.headers.get("Mcp-Session-Id") or session_id
        raw = resp.read().decode("utf-8", errors="replace")
    for line in raw.splitlines():
        if line.startswith("data:"):
            raw = line[5:].strip()
            break
    if not raw.strip():
        return new_sid, None
    return new_sid, json.loads(raw)


def _ensure_cve_mcp_session(force_new: bool = False) -> Optional[str]:
    global _CVE_MCP_SESSION_ID
    with _CVE_MCP_LOCK:
        if _CVE_MCP_SESSION_ID and not force_new:
            return _CVE_MCP_SESSION_ID
        try:
            sid, _ = _cve_mcp_post(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "report-studio", "version": "2.0"},
                    },
                },
                session_id=None,
                timeout=6,
            )
            if sid:
                try:
                    _cve_mcp_post(
                        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                        session_id=sid,
                        timeout=4,
                    )
                except Exception:
                    pass
                _CVE_MCP_SESSION_ID = sid
                return sid
        except Exception:
            _CVE_MCP_SESSION_ID = None
    return None


def _call_cve_mcp_tool(subtool_name: str, arguments: dict[str, Any], timeout: int = 8) -> Any:
    """Invoke a cve-mcp (:8009) sub-tool via proper MCP Streamable HTTP session handshake."""
    for attempt in range(2):
        sid = _ensure_cve_mcp_session(force_new=(attempt > 0))
        if not sid:
            return None
        try:
            _, msg = _cve_mcp_post(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "cve_run", "arguments": {"name": subtool_name, "arguments": arguments}},
                },
                session_id=sid,
                timeout=timeout,
            )
            if not msg or msg.get("error"):
                continue
            content = ((msg.get("result") or {}).get("content") or [])
            if content and isinstance(content[0], dict):
                txt = str(content[0].get("text") or "")
                try:
                    return json.loads(txt)
                except Exception:
                    return txt
            return msg.get("result")
        except urllib.error.HTTPError as he:
            if he.code in (400, 404):
                continue
            break
        except Exception:
            break
    return None


def _decode_cvss_vector_thai(vector: str, cvss: Optional[float], cwe: str) -> str:
    """Translate CVSS v3 vector metrics into a plain-Thai attacker/impact explanation."""
    parts: list[str] = []
    v = (vector or "").upper()
    if "AV:N" in v:
        parts.append("โจมตีจากระยะไกลผ่านเครือข่ายอินเทอร์เน็ตได้")
    elif "AV:A" in v:
        parts.append("ต้องอยู่ในเครือข่ายวงเดียวกัน")
    elif "AV:L" in v:
        parts.append("ต้องเข้าถึงเครื่องเป้าหมายในระดับ Local")

    if "PR:N" in v:
        parts.append("โดยไม่ต้องล็อกอิน (Unauthenticated)")
    elif "PR:L" in v:
        parts.append("ต้องใช้สิทธิ์บัญชีผู้ใช้ทั่วไป (Low Privilege)")
    elif "PR:H" in v:
        parts.append("ต้องใช้สิทธิ์ผู้ดูแลระบบ (Admin Privilege)")

    if "UI:R" in v:
        parts.append("และต้องอาศัยการคลิก/โต้ตอบจากเหยื่อ")

    impacts: list[str] = []
    if "C:H" in v:
        impacts.append("รั่วไหลของข้อมูลสำคัญระดับสูง")
    elif "C:L" in v:
        impacts.append("อ่านข้อมูลบางส่วนได้")
    if "I:H" in v:
        impacts.append("แก้ไขระบบหรือรันโค้ดได้")
    elif "I:L" in v:
        impacts.append("แก้ไขข้อมูลบางส่วนได้")
    if "A:H" in v:
        impacts.append("ทำให้ระบบล่ม (DoS)")

    cwe_names = {
        "CWE-79": "การฝังสคริปต์ (Cross-Site Scripting / XSS)",
        "CWE-89": "การแทรกคำสั่งฐานข้อมูล (SQL Injection)",
        "CWE-94": "การฉีดและรันโค้ด (Code / Shortcode Injection)",
        "CWE-78": "การแทรกคำสั่งระบบปฏิบัติการ (OS Command Injection)",
        "CWE-22": "การเข้าถึงไฟล์นอกโฟลเดอร์ที่กำหนด (Path Traversal)",
        "CWE-287": "การข้ามผ่านการยืนยันตัวตน (Authentication Bypass)",
        "CWE-284": "การควบคุมสิทธิ์ไม่เหมาะสม (Improper Access Control)",
        "CWE-639": "การเข้าถึงข้อมูลข้ามบัญชี (IDOR)",
        "CWE-918": "การบังคับเซิร์ฟเวอร์เรียก URL ภายใน (SSRF)",
        "CWE-434": "การอัปโหลดไฟล์อันตราย (Unrestricted File Upload)",
        "CWE-200": "การเปิดเผยข้อมูลสำคัญ (Information Exposure)",
        "CWE-352": "การปลอมแปลงคำขอข้ามไซต์ (CSRF)",
        "CWE-502": "การแปลงข้อมูลอ็อบเจกต์ที่ไม่ปลอดภัย (Insecure Deserialization)",
    }
    cwe_th = cwe_names.get((cwe or "").upper(), cwe or "ช่องโหว่ด้านความปลอดภัย")
    score_txt = f"คะแนนความรุนแรง CVSS {cvss} — " if cvss is not None else ""
    cond_txt = " ".join(parts) if parts else "ขึ้นอยู่กับเงื่อนไขการตั้งค่าระบบ"
    imp_txt = f" ส่งผลให้เกิด{', '.join(impacts)}" if impacts else ""
    return f"{score_txt}ประเภท {cwe_th}: ผู้โจมตีสามารถ{cond_txt}{imp_txt}"


def _build_instant_thai_cve_summary(cve_id: str, eng_desc: str, vector: str, cvss: Optional[float], cwe: str) -> str:
    """Create an immediate, accurate Thai summary from NVD description + CVSS vector without blocking UI."""
    base_th = _decode_cvss_vector_thai(vector, cvss, cwe)
    desc = (eng_desc or "").strip()
    if not desc:
        return base_th
    # Identify specific plugin/module vs core product from NVD phrasing
    plugin_m = re.search(r"(?i)^The\s+(.+?)\s+plugin\s+for\s+WordPress\s+is\s+vulnerable\s+to\s+([^.]+)", desc)
    if plugin_m:
        plug_name = re.sub(r"^The\s+", "", plugin_m.group(1).strip())
        vuln_what = plugin_m.group(2).strip()
        ver_m = re.search(r"(?i)(all versions up to, and including,\s*[\d.]+|versions?\s*[<>=~\s\d.]+)", desc)
        ver_txt = f" ({ver_m.group(1)})" if ver_m else ""
        return f"ช่องโหว่ในปลั๊กอิน WordPress ชื่อ \"{plug_name}\"{ver_txt} เสี่ยงต่อ {vuln_what} — {base_th}"
    first_sent = desc.split(". ")[0].strip()
    return f"{base_th} (รายละเอียด NVD: {first_sent[:220]})"


def _call_summarizer_fast(system_prompt: str, user_prompt: str, max_tokens: int = 320, timeout: int = 18) -> str:
    """Prefer dedicated local Summarizer (:8092 Qwen2.5-3B) for sub-second summaries; fall back to LiteLLM 'summarizer'."""
    payload_8092 = {
        "model": "summarizer",
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.1,
        "max_tokens": max_tokens,
    }
    for url, key in [
        ("http://127.0.0.1:8092/v1/chat/completions", "sk-local"),
        ("http://127.0.0.1:4000/v1/chat/completions", "sk-local-cybertiel-master-key"),
    ]:
        try:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload_8092).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            choices = data.get("choices") or []
            if choices:
                txt = str((choices[0].get("message") or {}).get("content") or "").strip()
                txt = re.sub(r"<think>.*?</think>", "", txt, flags=re.S).strip()
                if txt:
                    return txt
        except Exception:
            continue
    return ""


def summarize_item_endpoint(body: dict[str, Any]) -> dict[str, Any]:
    """On-demand AI Thai summary & verification/reproduce explanation via Summarizer model."""
    kind = str(body.get("kind") or "cve").strip().lower()
    item_id = str(body.get("id") or "").strip()
    raw_context = str(body.get("context") or "").strip()
    if not item_id and not raw_context:
        return {"ok": False, "error": "id or context is required"}

    sys_p = (
        "คุณคือนักวิเคราะห์ความมั่นคงปลอดภัยไซเบอร์ สรุปข้อมูลเป็นภาษาไทยที่กระชับ ชัดเจน เข้าใจง่ายสำหรับอธิบายผู้บริหารและทีมเทคนิค "
        "แบ่งเป็น 3 หัวข้อสั้นๆ:\n"
        "1) ช่องโหว่นี้คืออะไรและผลกระทบ\n"
        "2) เกี่ยวข้องกับ Asset/Path ใด และเป็นช่องโหว่ที่ยืนยันแล้วหรือแค่เทียบจากเลขเวอร์ชัน\n"
        "3) วิธีตรวจสอบซ้ำ (Verify/Reproduce) อย่างปลอดภัย และแนวทางแก้ไข"
    )
    usr_p = f"รหัส/รายการ: {item_id}\nประเภท: {kind}\nข้อมูลหลักฐานและรายละเอียด:\n{raw_context[:3000]}"
    ai_txt = _call_summarizer_fast(sys_p, usr_p, max_tokens=500, timeout=45)
    if not ai_txt:
        return {"ok": False, "error": "Summarizer ไม่พร้อมใช้งานในขณะนี้"}

    if kind == "cve" and CVE_RE.fullmatch(item_id):
        cid = item_id.upper()
        cache = _load_json_cache(CVE_CACHE_FILE)
        entry = cache.get(cid) or {}
        entry["thai_summary_ai"] = ai_txt
        cache[cid] = entry
        _save_json_cache(CVE_CACHE_FILE, cache)

    return {"ok": True, "id": item_id, "thai_summary_ai": ai_txt}


def _lookup_cve_org_api(cve_id: str, timeout: int = 6) -> dict[str, Any]:
    """Fallback lookup against official CVE.org v5 API (CNA + CISA-ADP) when NVD lacks or omits a CVE record."""
    out: dict[str, Any] = {}
    cid = str(cve_id or "").upper().strip()
    if not CVE_RE.fullmatch(cid):
        return out
    try:
        req = urllib.request.Request(
            f"https://cveawg.mitre.org/api/cve/{cid}",
            headers={"User-Agent": "Project-Malaria-ReportStudio/1.0", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return out

    containers = data.get("containers") if isinstance(data, dict) else None
    if not isinstance(containers, dict):
        return out

    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    adp_list = containers.get("adp") if isinstance(containers.get("adp"), list) else []
    meta = data.get("cveMetadata") if isinstance(data.get("cveMetadata"), dict) else {}

    if meta.get("datePublished"):
        out["published"] = str(meta["datePublished"])[:10]

    # Description (prefer English CNA description)
    for d in (cna.get("descriptions") or []):
        if isinstance(d, dict) and str(d.get("lang") or "").lower().startswith("en") and d.get("value"):
            out["summary"] = re.sub(r"\s+", " ", str(d["value"])).strip()[:700]
            break
    if not out.get("summary") and cna.get("title"):
        out["summary"] = str(cna["title"]).strip()[:400]

    # Collect metrics & CWEs from CNA first, then CISA-ADP / other ADP blocks
    sources: list[dict[str, Any]] = [cna]
    has_cisa_adp = False
    for adp in adp_list:
        if not isinstance(adp, dict):
            continue
        short_name = str(((adp.get("providerMetadata") or {}).get("shortName")) or "").upper()
        if "CISA" in short_name:
            has_cisa_adp = True
        sources.append(adp)

    for src in sources:
        if "cvss" not in out:
            for m in (src.get("metrics") or []):
                if not isinstance(m, dict):
                    continue
                for cvss_key in ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"):
                    cv = m.get(cvss_key)
                    if isinstance(cv, dict) and cv.get("baseScore") is not None:
                        try:
                            out["cvss"] = float(cv["baseScore"])
                        except Exception:
                            pass
                        if cv.get("baseSeverity"):
                            out["cvss_severity"] = str(cv["baseSeverity"]).upper()
                        if cv.get("vectorString"):
                            out["vector"] = str(cv["vectorString"]).strip()
                        break
                if "cvss" in out:
                    break
        if "cwe" not in out:
            for pt in (src.get("problemTypes") or []):
                if not isinstance(pt, dict):
                    continue
                for ptd in (pt.get("descriptions") or []):
                    if not isinstance(ptd, dict):
                        continue
                    cwe_id = str(ptd.get("cweId") or "").upper()
                    if not cwe_id:
                        cm = CWE_RE.search(str(ptd.get("description") or ""))
                        cwe_id = cm.group(0).upper() if cm else ""
                    if cwe_id and CWE_RE.fullmatch(cwe_id):
                        out["cwe"] = cwe_id
                        break
                if "cwe" in out:
                    break

    # Collect structured affected vendor/product/version ranges from CNA + ADP (authoritative semver bounds)
    affected_entries: list[dict[str, Any]] = []
    for src in sources:
        for aff in (src.get("affected") or []):
            if not isinstance(aff, dict):
                continue
            vers_clean = []
            for vr in (aff.get("versions") or []):
                if not isinstance(vr, dict):
                    continue
                vers_clean.append({
                    "version": str(vr.get("version") or "").strip(),
                    "lessThan": str(vr.get("lessThan") or "").strip(),
                    "lessThanOrEqual": str(vr.get("lessThanOrEqual") or "").strip(),
                    "status": str(vr.get("status") or "").strip().lower(),
                    "versionType": str(vr.get("versionType") or "").strip().lower(),
                })
            affected_entries.append({
                "vendor": str(aff.get("vendor") or "").strip(),
                "product": str(aff.get("product") or "").strip(),
                "cpes": [str(x).lower() for x in (aff.get("cpes") or []) if x],
                "defaultStatus": str(aff.get("defaultStatus") or "").strip().lower(),
                "versions": vers_clean,
            })
    if affected_entries:
        out["affected"] = affected_entries

    if out:
        out["cisa_adp"] = has_cisa_adp
        out["source_tag"] = "CVE.org / CISA-ADP" if has_cisa_adp else "CVE.org (CNA)"
    return out


# Package ecosystem map for exact semver CVE discovery via OSV.dev (catches GHSA/CNA CVEs missed by NVD keywordSearch)
_OSV_PACKAGE_MAP: dict[str, list[tuple[str, str]]] = {
    "jquery": [("npm", "jquery")],
    "jquery-ui": [("npm", "jquery-ui")],
    "jquery ui": [("npm", "jquery-ui")],
    "ckeditor": [("npm", "ckeditor4"), ("npm", "ckeditor")],
    "ckeditor4": [("npm", "ckeditor4")],
    "tinymce": [("npm", "tinymce")],
    "select2": [("npm", "select2")],
    "fullcalendar": [("npm", "fullcalendar")],
    "datatables": [("npm", "datatables.net")],
    "bootstrap": [("npm", "bootstrap")],
    "lodash": [("npm", "lodash")],
    "axios": [("npm", "axios")],
    "moment": [("npm", "moment")],
    "dompurify": [("npm", "dompurify")],
    "handlebars": [("npm", "handlebars")],
    "swagger-ui": [("npm", "swagger-ui-dist"), ("npm", "swagger-ui")],
    "angular": [("npm", "angular"), ("npm", "@angular/core")],
    "react": [("npm", "react")],
    "vue": [("npm", "vue")],
    "express": [("npm", "express")],
    "next.js": [("npm", "next")],
    "nuxt": [("npm", "nuxt")],
    "django": [("PyPI", "django")],
    "flask": [("PyPI", "flask")],
    "fastapi": [("PyPI", "fastapi")],
    "laravel": [("Packagist", "laravel/framework")],
    "symfony": [("Packagist", "symfony/symfony")],
    "drupal": [("Packagist", "drupal/core")],
    "spring boot": [("Maven", "org.springframework.boot:spring-boot")],
    "spring": [("Maven", "org.springframework:spring-core"), ("Maven", "org.springframework.boot:spring-boot")],
    "apache struts": [("Maven", "org.apache.struts:struts2-core")],
    "apache tomcat": [("Maven", "org.apache.tomcat:tomcat-catalina")],
    "apache tika": [("Maven", "org.apache.tika:tika-core")],
}

# Product matchers for CISA KEV catalog (vendor/product substrings)
_KEV_PRODUCT_KEYWORDS: dict[str, tuple[list[str], list[str]]] = {
    "apache": (["apache"], ["http server", "httpd"]),
    "apache http server": (["apache"], ["http server", "httpd"]),
    "apache tomcat": (["apache"], ["tomcat"]),
    "apache struts": (["apache"], ["struts"]),
    "apache tika": (["apache"], ["tika"]),
    "nginx": (["nginx", "f5"], ["nginx"]),
    "php": (["php"], ["php"]),
    "wordpress": (["wordpress"], ["wordpress"]),
    "drupal": (["drupal"], ["drupal"]),
    "joomla": (["joomla"], ["joomla"]),
    "jquery": (["jquery", "openjs"], ["jquery"]),
    "openssh": (["openbsd", "openssh"], ["openssh"]),
    "openssl": (["openssl"], ["openssl"]),
    "gitlab": (["gitlab"], ["gitlab"]),
    "jenkins": (["jenkins"], ["jenkins"]),
    "grafana": (["grafana"], ["grafana"]),
    "spring": (["vmware", "pivotal", "spring"], ["spring"]),
    "spring boot": (["vmware", "pivotal", "spring"], ["spring"]),
    "redis": (["redis"], ["redis"]),
    "postgresql": (["postgresql"], ["postgresql"]),
    "mysql": (["oracle", "mysql"], ["mysql"]),
    "iis": (["microsoft"], ["internet information services", "iis"]),
    "exim": (["exim"], ["exim"]),
    "samba": (["samba"], ["samba"]),
    "confluence": (["atlassian"], ["confluence"]),
    "ivanti": (["ivanti"], ["connect secure", "policy secure", "epmm", "avalanche"]),
    "fortios": (["fortinet"], ["fortios", "fortiproxy"]),
    "pan-os": (["palo alto"], ["pan-os"]),
}


def _search_cisa_kev_for_product(prod: str, ver: str, limit: int = 6) -> list[str]:
    """Search locally-cached CISA KEV catalog for actively exploited CVEs matching `prod` (fast, zero-latency)."""
    kev_map = _load_cisa_kev_map()
    if not kev_map:
        return []
    p_low = (prod or "").lower().strip()
    rule = _KEV_PRODUCT_KEYWORDS.get(p_low)
    matches: list[tuple[str, str]] = []  # (date_added, cve_id)
    for cid, entry in kev_map.items():
        if not isinstance(entry, dict):
            continue
        v_txt = str(entry.get("vendor") or "").lower()
        p_txt = str(entry.get("product") or "").lower()
        n_txt = str(entry.get("name") or "").lower()
        s_txt = str(entry.get("short_description") or "").lower()
        matched = False
        if rule:
            v_keys, p_keys = rule
            v_ok = any(vk in v_txt or vk in p_txt for vk in v_keys)
            p_ok = any(pk in p_txt or pk in n_txt for pk in p_keys)
            matched = v_ok and p_ok
        else:
            tok = p_low.split()[0] if p_low else ""
            if len(tok) >= 4 and (tok in p_txt or tok in v_txt):
                matched = True
        if not matched:
            continue
        # Exclude third-party WordPress/Drupal plugins when checking core software
        if p_low in ("wordpress", "drupal", "joomla", "php", "jquery") and _THIRD_PARTY_PLUGIN_RE.search(f"{p_txt} {n_txt} {s_txt}"):
            continue
        # Quick pre-check on CISA short_description if it already mentions an explicit version bound that excludes `ver`
        if s_txt and ver:
            ok_pre, _ = _version_matches_cve_description(prod, ver, entry.get("short_description") or "")
            if not ok_pre and any(k in s_txt for k in ("before ", "prior to ", "through ", "up to ", "fixed in ")):
                continue
        matches.append((str(entry.get("date_added") or ""), cid))

    matches.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return [cid for _, cid in matches[:limit]]


def _search_osv_for_package(prod: str, ver: str, timeout: int = 6) -> list[dict[str, Any]]:
    """Query OSV.dev structured semver API for exact package+version vulnerability matches (e.g. jquery 3.4.1 -> CVE-2020-11023)."""
    p_low = (prod or "").lower().strip()
    pkgs = _OSV_PACKAGE_MAP.get(p_low)
    if not pkgs or not ver:
        return []
    found: dict[str, dict[str, Any]] = {}
    for eco, pkg_name in pkgs:
        try:
            body = json.dumps({"package": {"name": pkg_name, "ecosystem": eco}, "version": ver}).encode("utf-8")
            req = urllib.request.Request(
                "https://api.osv.dev/v1/query",
                data=body,
                headers={"Content-Type": "application/json", "User-Agent": "Project-Malaria-ReportStudio/1.0"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            continue
        for vuln in (data.get("vulns") or []):
            if not isinstance(vuln, dict):
                continue
            aliases = [str(a).upper().strip() for a in (vuln.get("aliases") or [])]
            vid = str(vuln.get("id") or "").upper().strip()
            cve_ids = [a for a in aliases if CVE_RE.fullmatch(a)]
            if not cve_ids and CVE_RE.fullmatch(vid):
                cve_ids = [vid]
            if not cve_ids:
                continue
            summary = re.sub(r"\s+", " ", str(vuln.get("summary") or vuln.get("details") or "")).strip()[:700]
            db_spec = vuln.get("database_specific") if isinstance(vuln.get("database_specific"), dict) else {}
            cwe_ids = [str(c).upper() for c in (db_spec.get("cwe_ids") or []) if CWE_RE.fullmatch(str(c).upper())]
            vec = ""
            for sev in (vuln.get("severity") or []):
                if isinstance(sev, dict) and str(sev.get("score") or "").startswith("CVSS:"):
                    vec = str(sev["score"]).strip()
                    break
            for cid in cve_ids:
                if cid not in found:
                    found[cid] = {
                        "cve": cid,
                        "summary": summary,
                        "cwe": cwe_ids[0] if cwe_ids else "",
                        "vector": vec,
                        "published": str(vuln.get("published") or "")[:10],
                        "osv_id": vid,
                        "osv_verified": True,
                    }
    return list(found.values())


def _call_cve_mcp_lookup(cve_id: str) -> dict[str, Any]:
    """Lookup CVSS/vector/CWE/description/published date via local cve-mcp (NVD), with automatic CVE.org (CNA/CISA-ADP) & CISA KEV fallback."""
    out: dict[str, Any] = {}
    sources: list[str] = []
    res = _call_cve_mcp_tool("lookup_cve", {"cve_id": cve_id}, timeout=8)
    raw_content = ""
    if isinstance(res, dict):
        inner = res.get("result") if isinstance(res.get("result"), dict) else res
        raw_content = str(
            inner.get("content")
            or ((inner.get("structured") or {}).get("result") if isinstance(inner.get("structured"), dict) else "")
            or res.get("description")
            or res.get("summary")
            or ""
        ).strip()
        cvss_val = res.get("cvss_score") or res.get("base_score") or res.get("cvss")
        if isinstance(cvss_val, (int, float)):
            out["cvss"] = float(cvss_val)
    elif isinstance(res, str):
        raw_content = res.strip()

    # Guard against error strings from cve-mcp ("CVE not found", "Rate limit", etc.)
    if raw_content and not re.search(r"(?i)^(error|not found|failed|could not find|no cve found)\b", raw_content):
        sources.append("NVD")
        score_m = re.search(r"(?im)^Score:\s*(\d+(?:\.\d)?)\s*([A-Z]+)?", raw_content)
        if score_m:
            out["cvss"] = float(score_m.group(1))
            if score_m.group(2):
                out["cvss_severity"] = score_m.group(2).upper()
        elif "cvss" not in out:
            cvss_m = re.search(r"(?i)cvss[^\d]{0,12}(\d+(?:\.\d)?)", raw_content)
            if cvss_m:
                out["cvss"] = float(cvss_m.group(1))

        vec_m = re.search(r"(?im)^Vector:\s*(CVSS:[^\s]+)", raw_content)
        if vec_m:
            out["vector"] = vec_m.group(1).strip()

        pub_m = re.search(r"(?im)^Published:\s*(\S+)", raw_content)
        if pub_m:
            out["published"] = pub_m.group(1).strip()

        cwe_m = CWE_RE.search(raw_content)
        if cwe_m:
            out["cwe"] = cwe_m.group(0).upper()

        desc_m = re.search(r"(?is)Description:\s*(.+?)(?:\n\n(?:References|Weaknesses|Configurations):|\Z)", raw_content)
        if desc_m:
            desc_clean = re.sub(r"\s+", " ", desc_m.group(1)).strip()
            out["summary"] = desc_clean[:700]
        else:
            out["summary"] = raw_content[:400]

    # Always enrich with CVE.org v5 API (CNA + CISA-ADP) when summary/CVSS/CWE OR structured affected ranges are missing
    if not out.get("summary") or out.get("cvss") is None or not out.get("cwe") or not out.get("affected"):
        org_info = _lookup_cve_org_api(cve_id)
        if org_info:
            for k in ("cvss", "cvss_severity", "vector", "published", "cwe", "summary", "affected"):
                if out.get(k) in (None, "", []) and org_info.get(k) not in (None, "", []):
                    out[k] = org_info[k]
            if org_info.get("cisa_adp"):
                out["cisa_adp"] = True
            src_tag = str(org_info.get("source_tag") or "CVE.org")
            if src_tag not in sources:
                sources.append(src_tag)

    # Fallback/supplement from CISA KEV catalog if present
    kev_entry = _load_cisa_kev_map().get(str(cve_id).upper().strip())
    if isinstance(kev_entry, dict):
        if "CISA KEV" not in sources:
            sources.append("CISA KEV")
        if not out.get("summary") and kev_entry.get("short_description"):
            out["summary"] = str(kev_entry["short_description"]).strip()[:700]
        if not out.get("cwe") and kev_entry.get("cwes"):
            out["cwe"] = str(kev_entry["cwes"][0]).upper()

    atk = _call_cve_mcp_tool("get_attack_mapping", {"cve_id": cve_id}, timeout=6)
    if atk:
        t_ids = sorted(set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", json.dumps(atk) if not isinstance(atk, str) else atk)))
        if t_ids:
            out["mitre_techniques"] = t_ids[:6]
    if sources:
        out["intel_sources"] = sources
    return out


# Known product/version signature patterns for automatic Tech -> CVE discovery
_TECH_VERSION_PATTERNS = [
    re.compile(
        r"\b(Apache(?:\s+HTTP\s+Server|\s+Tomcat|\s+Tika|\s+Struts)?|nginx|OpenSSH|PHP|Python|WordPress|Drupal|Joomla|jQuery(?:\s+UI|-UI)?|CKEditor4?|TinyMCE|Select2|FullCalendar|DataTables|Bootstrap|Lodash|Axios|Moment|DOMPurify|Handlebars|Swagger-UI|Laravel|Symfony|Django|Flask|FastAPI|Spring(?:\s+Boot)?|Express|Next\.js|Nuxt|React|Vue|Angular|Redis|PostgreSQL|MySQL|MariaDB|MongoDB|Elasticsearch|RabbitMQ|GitLab|Jenkins|Grafana|Keycloak|Harbor|MinIO|Envoy|Traefik|HAProxy|Lighttpd|IIS|OpenSSL|Exim|Postfix|Dovecot|ProFTPD|vsftpd|Samba|Confluence|Ivanti|FortiOS|PAN-OS)[/\s_@-]+v?(\d+\.\d+(?:\.\d+)?(?:p\d+)?)\b",
        re.IGNORECASE,
    ),
    # JS/CSS asset URLs like jquery.min.js?ver=3.4.1 or bootstrap.bundle.min.js?v=4.5.0
    re.compile(
        r"\b(jQuery|Bootstrap|CKEditor|TinyMCE|Lodash|Axios|Moment|DOMPurify|Handlebars)(?:\.(?:min|slim|bundle))*\.(?:js|css)\?(?:ver|v)=(\d+\.\d+(?:\.\d+)?)\b",
        re.IGNORECASE,
    ),
]

# Lines clearly coming from local attacker/scanner tools rather than the target host
_ATTACKER_NOISE_LINE_RE = re.compile(
    r"(?i)(traceback\s+\(most\s+recent|site-packages|/usr/lib/python|/opt/homebrew|llama-server|model_studio|control_plane|python3\s+-c|curl/\d|sqlmap/|nuclei\s+v|nmap\s+\d|playwright|node_modules|/app/)"
)

# Negative/disproven/advisory-fixed context around an explicit CVE mention
_NEGATIVE_CVE_CONTEXT_RE = re.compile(
    r"(?i)\b(not\s+vulnerable|not\s+affected|non[- ]vulnerable|patched|already\s+fixed|already\s+carries|"
    r"fixed\s+in|fixed\s+openssh|fixed\s+by|address(?:ing|ed|es)|remediated|mitigated|false\s+positive|"
    r"failed\s+to\s+reproduce|unable\s+to\s+reproduce|could\s+not\s+be\s+reproduced|immune|no\s+evidence\s+of|"
    r"does\s+not\s+affect|unaffected|precondition\s+is\s+not\s+met|not\s+exploitable|no\s+confirmed\s+(?:remotely\s+)?exploitable\s+cve|"
    r"no\s+cves?\s+(?:are|is)\s+verified|unconfirmed\s+guess(?:es)?|do\s+not\s+treat\s+any\s+cve|"
    r"USN-\d+-\d+|RHSA-\d+:\d+|DSA-\d+-\d+)\b|"
    r"(ไม่พบช่องโหว่|แก้ไขแล้ว|ไม่ได้รับผลกระทบ|ไม่ใช่ช่องโหว่|แพตช์แล้ว|ไม่สามารถทำซ้ำได้|"
    r"ไม่เข้าเงื่อนไข|ไม่สามารถโจมตีได้|ยังไม่มีหลักฐานยืนยัน|ข้อสงสัย)"
)
_THREAT_CONTEXT_CVE_RE = re.compile(
    r"(?i)(?:ใช้ช่องโหว่|โจมตีหน่วยงานอื่น|เห็นว่าใช้|สงสัยว่าใช้|suspected\s+attacker|threat\s+actor|"
    r"attacker\s+c2|operations\s+infrastructure|campaign|used\s+to\s+attack|attribution\s*\(unverified\)|"
    r"alleged(?:ly)?\s+(?:exploiting|using)|ไม่แน่ใจว่าเป็น\s*c2)"
)
_ADVISORY_FIXED_PARA_RE = re.compile(
    r"(?i)(?:USN-\d+-\d+|RHSA-\d+:\d+|DSA-\d+-\d+).{0,180}(?:fixed|address(?:ing|ed)|identical\s+to\s+the\s+running|already\s+carries)"
    r"|(?:build\s+already\s+carries\s+(?:USN|RHSA|DSA)[-\d]+|no\s+confirmed\s+(?:remotely\s+)?exploitable\s+cve|no\s+cves?\s+are\s+verified)"
)

# Distro backport markers (Ubuntu / Debian / RHEL / CentOS)
_DISTRO_BACKPORT_RE = re.compile(
    r"(?i)\b(ubuntu|debian|rhel|centos|rocky|alma|fedora|el[789]|deb\d+u\d+|ubuntu\d+\.\d+)\b"
)

# Third-party plugin / CMS / unrelated app indicators when matching a core runtime/library
_THIRD_PARTY_PLUGIN_RE = re.compile(
    r"(?i)(\bplugin\s+for\s+wordpress\b|\btheme\s+for\s+wordpress\b|\bwordpress\s+plugin\b|\bwordpress\s+theme\b|"
    r"\bplugin\s+for\s+drupal\b|\bextension\s+for\s+joomla\b|\bmodule\s+for\s+drupal\b|"
    r"\bmigrate\s+helper\b|\bsourcecodester\b|\bphpgurukul\b|\bcodeastro\b|\bcampcodes\b|"
    r"\bin\s+[a-z0-9_-]+\s+cms\b|\bplugin\s+for\b|\badd-on\s+for\b|\bextension\s+for\b)"
)

# Product-specific impossible/corrupt version sanity caps (e.g. plugin ?ver=7.1.5 misattributed to WordPress core)
_PRODUCT_MAX_MAJOR: dict[str, int] = {
    "wordpress": 6,
    "jquery": 4,
    "nginx": 2,
    "apache": 2,
    "apache http server": 2,
    "php": 9,
    "openssl": 4,
    "openssh": 11,
    "bootstrap": 6,
}

_TECH_CVE_CACHE_VER = 8


def _parse_ver_tuple(ver_str: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", str(ver_str or ""))
    return tuple(int(x) for x in nums[:4]) if nums else ()


def _cmp_ver(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    ln = max(len(a), len(b))
    pa = a + (0,) * (ln - len(a))
    pb = b + (0,) * (ln - len(b))
    return -1 if pa < pb else (1 if pa > pb else 0)


def _extract_positive_cves(text: str) -> tuple[list[str], list[dict[str, str]]]:
    """Extract CVE IDs from text while rejecting CVEs mentioned in negative/disproven/advisory-fixed contexts."""
    positive: list[str] = []
    rejected: list[dict[str, str]] = []
    seen_pos: set[str] = set()
    seen_rej: set[str] = set()
    raw = text or ""
    for m in CVE_RE.finditer(raw):
        cid = m.group(0).upper()
        # Narrow to the same line AND same sentence so a fixed/not-vulnerable disclaimer
        # in an earlier sentence never suppresses an unrelated confirmed CVE in a later sentence.
        line_start = raw.rfind("\n", 0, m.start())
        line_end = raw.find("\n", m.end())
        l_lo = line_start + 1 if line_start != -1 else 0
        l_hi = line_end if line_end != -1 else len(raw)
        line_txt = raw[l_lo:l_hi]

        sent_lo = l_lo
        for sep in (". ", "。", "\n"):
            pos_sep = raw.rfind(sep, l_lo, m.start())
            if pos_sep != -1:
                sent_lo = max(sent_lo, pos_sep + len(sep))
        sent_hi = l_hi
        for sep in (". ", "。", "\n"):
            pos_sep = raw.find(sep, m.end(), l_hi)
            if pos_sep != -1:
                sent_hi = min(sent_hi, pos_sep)

        snippet = raw[max(sent_lo, m.start() - 180):min(sent_hi, m.end() + 200)]
        neg = _NEGATIVE_CVE_CONTEXT_RE.search(snippet)
        para_fixed = _ADVISORY_FIXED_PARA_RE.search(snippet)
        if neg or para_fixed:
            if cid not in seen_rej:
                seen_rej.add(cid)
                reason_tok = neg.group(0) if neg else (para_fixed.group(0)[:60] if para_fixed else "advisory fixed")
                rejected.append({
                    "cve": cid,
                    "reason": f"NEGATIVE_CONTEXT: ถูกกล่าวถึงในบริบทที่ไม่ได้รับผลกระทบ/แก้ไขแล้ว ({reason_tok})",
                })
            continue
        if cid not in seen_pos:
            seen_pos.add(cid)
            positive.append(cid)
    return positive, rejected


def _affected_entry_matches_product(prod: str, aff: dict[str, Any]) -> bool:
    """Check whether a CVE.org `affected` record actually refers to core product `prod` (not a random third-party app)."""
    p_low = (prod or "").lower().strip()
    aff_prod = str(aff.get("product") or "").lower().strip()
    aff_vendor = str(aff.get("vendor") or "").lower().strip()
    cpes = " ".join(str(c).lower() for c in (aff.get("cpes") or []))

    # Explicit strict matchers for high-collision core products
    strict_rules: dict[str, tuple[list[str], list[str]]] = {
        "php": (["php", "php-fpm"], ["cpe:2.3:a:php:php:"]),
        "jquery": (["jquery"], ["cpe:2.3:a:jquery:jquery:"]),
        "jquery-ui": (["jquery ui", "jquery-ui"], ["cpe:2.3:a:jqueryui:jquery_ui:", "cpe:2.3:a:jquery:jquery_ui:"]),
        "jquery ui": (["jquery ui", "jquery-ui"], ["cpe:2.3:a:jqueryui:jquery_ui:", "cpe:2.3:a:jquery:jquery_ui:"]),
        "nginx": (["nginx", "nginx open source", "nginx plus"], ["cpe:2.3:a:nginx:nginx:", "cpe:2.3:a:f5:nginx:"]),
        "apache": (["apache http server", "http server", "httpd"], ["cpe:2.3:a:apache:http_server:"]),
        "apache http server": (["apache http server", "http server", "httpd"], ["cpe:2.3:a:apache:http_server:"]),
        "wordpress": (["wordpress", "wordpress core"], ["cpe:2.3:a:wordpress:wordpress:"]),
        "bootstrap": (["bootstrap"], ["cpe:2.3:a:getbootstrap:bootstrap:", "cpe:2.3:a:twbs:bootstrap:"]),
        "ckeditor": (["ckeditor", "ckeditor 4", "ckeditor4"], ["cpe:2.3:a:ckeditor:ckeditor:"]),
        "ckeditor4": (["ckeditor", "ckeditor 4", "ckeditor4"], ["cpe:2.3:a:ckeditor:ckeditor:"]),
        "openssh": (["openssh"], ["cpe:2.3:a:openbsd:openssh:"]),
        "openssl": (["openssl"], ["cpe:2.3:a:openssl:openssl:"]),
    }
    if p_low in strict_rules:
        exact_names, cpe_prefixes = strict_rules[p_low]
        if any(cp in cpes for cp in cpe_prefixes):
            return True
        if aff_prod in exact_names:
            # Guard against random third-party vendor using product="PHP"
            if p_low == "php" and aff_vendor and aff_vendor not in ("php", "php group", "the php group", "n/a"):
                return False
            if p_low == "wordpress" and aff_vendor and aff_vendor not in ("wordpress", "wordpress.org", "n/a"):
                return False
            return True
        return False

    # Generic product match
    tok = p_low.split()[0] if p_low else ""
    if not tok:
        return False
    return aff_prod == p_low or (len(tok) >= 4 and (tok in aff_prod or f":{tok}:" in cpes))


def _extract_best_ver_tuple(raw: str) -> tuple[int, ...]:
    """Extract the most specific version tuple from CNA strings like 'Apache HTTP Server 2.4 2.4.49'."""
    tokens = re.findall(r"\b(\d+\.\d+(?:\.\d+)*(?:p\d+)?)\b", str(raw or ""))
    if tokens:
        # Prefer the longest/most specific token (last one breaks ties, e.g. '2.4.49' over '2.4')
        best = max(tokens, key=lambda t: (len(t.split(".")), len(t)))
        return _parse_ver_tuple(best)
    return _parse_ver_tuple(raw)


def _eval_compound_version_expr(v_det: tuple[int, ...], expr: str) -> Optional[bool]:
    """Evaluate compound CNA version constraints like '>= 1.0.3, < 3.5.0' or '< 2.4.50'."""
    ops = re.findall(r"(<=|>=|<|>|=)\s*v?(\d+\.\d+(?:\.\d+)*(?:p\d+)?)", str(expr or ""))
    if not ops:
        return None
    for op, vtxt in ops:
        vt = _parse_ver_tuple(vtxt)
        if not vt:
            continue
        c = _cmp_ver(v_det, vt)
        if op == "<" and not (c < 0):
            return False
        if op == "<=" and not (c <= 0):
            return False
        if op == ">" and not (c > 0):
            return False
        if op == ">=" and not (c >= 0):
            return False
        if op == "=" and not (c == 0):
            return False
    return True


def _verify_against_cve_org_affected(prod: str, detected_ver: str, affected_list: Any) -> tuple[Optional[bool], str]:
    """
    Deterministically evaluate `prod detected_ver` against CVE.org v5 structured
    `affected[].versions[]` ranges (e.g. PHP 8.4.28 vs `8.4.0 <= v < 8.4.28`,
    jQuery 3.4.1 vs `>= 1.0.3, < 3.5.0`, Apache 2.4.49 vs `Apache HTTP Server 2.4 2.4.49`).
    Returns:
      - (True, reason)  if structured version range explicitly covers `detected_ver`
      - (False, reason) if product mismatches OR `detected_ver` is outside/patched
      - (None, reason)  if CVE.org lacks usable structured version bounds (fall back to prose)
    """
    if not isinstance(affected_list, list) or not affected_list:
        return None, "NO_AFFECTED_DATA"

    v_det = _parse_ver_tuple(detected_ver)
    if not v_det:
        return None, "UNPARSEABLE_VERSION"

    # Check if CVE.org explicitly names affected products; if none match `prod`, reject immediately
    named_entries = [a for a in affected_list if isinstance(a, dict) and (a.get("product") or a.get("cpes"))]
    if not named_entries:
        return None, "NO_NAMED_PRODUCTS"

    matching = [a for a in named_entries if _affected_entry_matches_product(prod, a)]
    if not matching:
        actual = ", ".join(sorted(set(str(a.get("product") or "") for a in named_entries if a.get("product"))))[:90]
        return False, f"CVE_ORG_PRODUCT_MISMATCH: CVE.org ระบุว่ากระทบ {actual or 'ผลิตภัณฑ์อื่น'} ไม่ใช่ {prod}"

    evaluated_rules = False
    is_affected = False
    is_explicitly_unaffected = False
    range_summaries: list[str] = []

    for aff in matching:
        default_status = str(aff.get("defaultStatus") or "").lower()
        for vr in (aff.get("versions") or []):
            if not isinstance(vr, dict):
                continue
            st = str(vr.get("status") or default_status or "").lower()
            v_start_raw = str(vr.get("version") or "").strip()
            v_lt_raw = str(vr.get("lessThan") or "").strip()
            v_lte_raw = str(vr.get("lessThanOrEqual") or "").strip()

            if v_start_raw.lower() in ("unspecified", "n/a", "unknown") and not v_lt_raw and not v_lte_raw:
                continue

            # 1) Compound operator strings directly inside `version`, e.g. ">= 1.0.3, < 3.5.0"
            if any(op in v_start_raw for op in ("<", ">")) and not v_lt_raw and not v_lte_raw:
                comp_hit = _eval_compound_version_expr(v_det, v_start_raw)
                if comp_hit is not None:
                    evaluated_rules = True
                    range_summaries.append(v_start_raw)
                    if comp_hit:
                        if st == "affected":
                            is_affected = True
                        elif st == "unaffected":
                            is_explicitly_unaffected = True
                    continue

            v_start = (0,) if v_start_raw in ("", "0", "*", "all") else _extract_best_ver_tuple(v_start_raw)
            v_lt = _extract_best_ver_tuple(v_lt_raw) if v_lt_raw and v_lt_raw not in ("*", "unspecified") else ()
            v_lte = _extract_best_ver_tuple(v_lte_raw) if v_lte_raw and v_lte_raw not in ("*", "unspecified") else ()

            if v_lt:
                evaluated_rules = True
                start_lbl = v_start_raw or "0"
                range_summaries.append(f"[{start_lbl}, < {v_lt_raw})")
                lo_ok = (not v_start) or _cmp_ver(v_det, v_start) >= 0
                hi_ok = _cmp_ver(v_det, v_lt) < 0
                if lo_ok and hi_ok:
                    if st == "affected":
                        is_affected = True
                    elif st == "unaffected":
                        is_explicitly_unaffected = True
            elif v_lte:
                evaluated_rules = True
                start_lbl = v_start_raw or "0"
                range_summaries.append(f"[{start_lbl}, <= {v_lte_raw}]")
                lo_ok = (not v_start) or _cmp_ver(v_det, v_start) >= 0
                hi_ok = _cmp_ver(v_det, v_lte) <= 0
                if lo_ok and hi_ok:
                    if st == "affected":
                        is_affected = True
                    elif st == "unaffected":
                        is_explicitly_unaffected = True
            elif v_start_raw:
                # Handle wildcard like "8.4.*" or "7.2.x" or exact version (including prefixed strings like "Apache HTTP Server 2.4 2.4.49")
                wild_m = re.search(r"\b(\d+(?:\.\d+)*)\.(?:\*|x)\b", v_start_raw, re.I)
                if wild_m:
                    evaluated_rules = True
                    prefix = _parse_ver_tuple(wild_m.group(1))
                    range_summaries.append(v_start_raw)
                    if prefix and v_det[:len(prefix)] == prefix:
                        if st == "affected":
                            is_affected = True
                        elif st == "unaffected":
                            is_explicitly_unaffected = True
                elif v_start:
                    evaluated_rules = True
                    range_summaries.append(v_start_raw)
                    cmp_res = _cmp_ver(v_det, v_start)
                    if st == "affected" and cmp_res == 0:
                        is_affected = True
                    elif st == "unaffected" and cmp_res >= 0 and v_start[0] == v_det[0]:
                        is_explicitly_unaffected = True

    if not evaluated_rules:
        return None, "NO_STRUCTURED_VERSIONS"

    if is_explicitly_unaffected and not is_affected:
        return False, f"ALREADY_FIXED_IN_VERSION (CVE.org): เวอร์ชัน {detected_ver} อยู่ในสถานะ unaffected"
    if is_affected and not is_explicitly_unaffected:
        return True, "CVE_ORG_SEMVER_CONFIRMED"
    ranges_txt = ", ".join(range_summaries[:4])
    return False, f"ALREADY_FIXED_IN_VERSION (CVE.org): ช่วงเวอร์ชันที่กระทบคือ {ranges_txt} (ตรวจพบ {detected_ver} ซึ่งแพตช์แล้ว/ไม่อยู่ในช่วง)"


def _version_matches_cve_description(prod: str, detected_ver: str, desc: str) -> tuple[bool, str]:
    """Deterministically verify whether `prod detected_ver` is actually within the vulnerable version range described by NVD."""
    d_low = (desc or "").lower()
    p_low = (prod or "").lower().strip()
    if not d_low:
        return False, "NO_NVD_DESCRIPTION"

    # 1) Reject third-party plugins/themes/unrelated CMS apps when checking core software
    if p_low in ("wordpress", "jquery", "php", "nginx", "apache", "apache http server", "bootstrap", "drupal", "joomla", "python", "react", "vue"):
        if _THIRD_PARTY_PLUGIN_RE.search(d_low):
            return False, f"THIRD_PARTY_PLUGIN_NOT_CORE: CVE เป็นของปลั๊กอิน/แอปภายนอก ไม่ใช่ {prod} core"

    # 2) For PHP specifically, ensure it's PHP runtime itself (not a random PHP script/project)
    if p_low == "php":
        if not re.search(r"(?i)\b(?:in\s+php\b|php\s+(?:versions?\s+)?\d+\.\d+|php\s+before\s+\d+\.\d+|php\s+from\s+\d+\.\d+|php\s+through\s+\d+\.\d+|php-fpm)", desc[:260]):
            return False, "UNRELATED_PHP_APP: ไม่ใช่ช่องโหว่ของ PHP runtime core"

    # 3) For jQuery specifically, ensure jQuery library itself is the vulnerable subject (not "downgrade jQuery from 3.7.1")
    if p_low == "jquery":
        if not re.search(r"(?i)^\s*(?:in\s+)?jquery\b|\bjquery\s+(?:before|prior\s+to|through|versions?\s+|<=?|<)\s*\d", desc[:200]):
            return False, "UNRELATED_JQUERY_MENTION: แค่กล่าวถึง jQuery ในคำอธิบาย ไม่ใช่ช่องโหว่ของไลบรารี jQuery"

    # 4) Product must appear in the subject/opening portion of the description (not merely a footnote)
    p_token = p_low.split()[0]
    if p_token not in d_low[:260]:
        return False, f"PRODUCT_MISMATCH: คำอธิบายหลักของ NVD ไม่ได้ระบุถึง {prod}"

    v_det = _parse_ver_tuple(detected_ver)
    if not v_det:
        return True, "OK"

    # 5) Check explicit "only affects X.Y.Z" statements
    only_m = re.search(r"(?i)\bonly\s+affects?\s+[^.,;]{0,40}?v?(\d+\.\d+(?:\.\d+)?)\b", desc)
    if only_m:
        v_only = _parse_ver_tuple(only_m.group(1))
        if v_only and _cmp_ver(v_det, v_only) != 0:
            return False, f"EXACT_VERSION_MISMATCH: กระทบเฉพาะเวอร์ชัน {only_m.group(1)} (ตรวจพบ {detected_ver})"

    # 6) Check exclusive upper bounds: "before [versions] 1.23.2 and 1.22.1", "prior to X", "fixed in X", "patched in X"
    excl_bounds: list[tuple[str, tuple[int, ...]]] = []
    for bm in re.finditer(
        r"(?i)\b(?:before(?:\s+versions?)?|below(?:\s+versions?)?|under(?:\s+versions?)?|less\s+than|prior\s+to|fixed\s+in(?:\s+versions?)?|patched\s+in(?:\s+versions?)?|resolved\s+in(?:\s+versions?)?)\s+([0-9][0-9a-z.,\s/-]{1,45})",
        desc,
    ):
        chunk = bm.group(1)
        for vtxt in re.findall(r"\b(\d+\.\d+(?:\.\d+)?(?:p\d+)?)\b", chunk):
            vt = _parse_ver_tuple(vtxt)
            if vt:
                excl_bounds.append((vtxt, vt))

    if excl_bounds:
        # Match same major.minor branch first (e.g. nginx 1.22.1 vs "before 1.23.2 and 1.22.1")
        same_branch = [(s, vt) for s, vt in excl_bounds if len(vt) >= 2 and len(v_det) >= 2 and vt[:2] == v_det[:2]]
        if same_branch:
            if all(_cmp_ver(v_det, vt) >= 0 for _, vt in same_branch):
                fixed_str = ", ".join(s for s, _ in same_branch)
                return False, f"ALREADY_FIXED_IN_VERSION: แก้ไขแล้วในเวอร์ชัน {fixed_str} (ตรวจพบ {detected_ver})"
        else:
            # If detected version is >= ALL exclusive upper bounds in the same major line,
            # OR newer than EVERY fixed/before version mentioned across earlier major branches (e.g. PHP 8.4 vs fixed in 7.3.11)
            same_major = [(s, vt) for s, vt in excl_bounds if vt[0] == v_det[0]]
            if same_major and all(_cmp_ver(v_det, vt) >= 0 for _, vt in same_major):
                fixed_str = ", ".join(s for s, _ in same_major)
                return False, f"ALREADY_FIXED_IN_VERSION: แก้ไขแล้วก่อนหน้า (fixed in {fixed_str}, ตรวจพบ {detected_ver})"
            if not same_major and all(_cmp_ver(v_det, vt) >= 0 for _, vt in excl_bounds):
                fixed_str = ", ".join(s for s, _ in excl_bounds[:4])
                return False, f"ALREADY_FIXED_IN_EARLIER_MAJOR: แก้ไขแล้วตั้งแต่รุ่นก่อนหน้า (fixed in {fixed_str}, ตรวจพบ {detected_ver})"

    # 7) Check inclusive upper bounds: "up to and including X", "through X", "<= X", "X.Y.Z to A.B.C"
    incl_bounds: list[tuple[str, tuple[int, ...]]] = []
    for im in re.finditer(
        r"(?i)(?:(?:up\s+to,?\s+and\s+including,?|up\s+to|through|<=)\s+v?(\d+\.\d+(?:\.\d+)?(?:p\d+)?)\b|\b\d+\.\d+(?:\.\d+)?\s+to\s+v?(\d+\.\d+(?:\.\d+)?(?:p\d+)?)\b)",
        desc,
    ):
        istr = im.group(1) or im.group(2)
        vt = _parse_ver_tuple(istr)
        if vt:
            incl_bounds.append((istr, vt))
    if incl_bounds:
        same_major = [(s, vt) for s, vt in incl_bounds if vt[0] == v_det[0]]
        if same_major and all(_cmp_ver(v_det, vt) > 0 for _, vt in same_major):
            max_str = ", ".join(s for s, _ in same_major)
            return False, f"ABOVE_AFFECTED_RANGE: กระทบถึงเวอร์ชัน {max_str} เท่านั้น (ตรวจพบ {detected_ver})"
        if not same_major and all(_cmp_ver(v_det, vt) > 0 for _, vt in incl_bounds):
            max_str = ", ".join(s for s, _ in incl_bounds[:4])
            return False, f"ABOVE_AFFECTED_RANGE: กระทบเฉพาะรุ่นก่อนหน้าถึง {max_str} เท่านั้น (ตรวจพบ {detected_ver})"

    # 8) Check explicit lower bounds: "from X.Y.Z before/through A.B.C" or "greater than or equal to X.Y.Z"
    for lm in re.finditer(
        r"(?i)(?:\bfrom\s+v?(\d+\.\d+(?:\.\d+)?)\s+(?:before|through|to|up\s+to)\b|(?:greater\s+than\s+or\s+equal\s+to|>=)\s+v?(\d+\.\d+(?:\.\d+)?)\b)",
        desc,
    ):
        lstr = lm.group(1) or lm.group(2)
        vl = _parse_ver_tuple(lstr)
        if vl and _cmp_ver(v_det, vl) < 0:
            return False, f"BELOW_AFFECTED_RANGE: กระทบตั้งแต่เวอร์ชัน {lstr} ขึ้นไป (ตรวจพบ {detected_ver})"

    return True, "OK"


def discover_software_cves(text_corpus: str, asset_technologies: Optional[list[str]] = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract target software versions cleanly and verify candidate CVEs against NVD product + semver + vector rules."""
    candidates: dict[str, tuple[str, str, bool]] = {}
    filtered_out: list[dict[str, Any]] = []

    # Strip attacker/scanner tool noise lines before scanning for target software versions
    clean_lines: list[str] = []
    for ln in (text_corpus or "").splitlines():
        if _ATTACKER_NOISE_LINE_RE.search(ln):
            continue
        clean_lines.append(ln)
    for t in (asset_technologies or []):
        if t and not _ATTACKER_NOISE_LINE_RE.search(str(t)):
            clean_lines.append(str(t))

    for ln in clean_lines:
        # Skip plugin/theme asset URLs so ?ver=X.Y.Z on a plugin isn't misattributed to WordPress core
        low_ln = ln.lower()
        is_wp_plugin_url = "/wp-content/plugins/" in low_ln or "/wp-content/themes/" in low_ln
        has_distro = bool(_DISTRO_BACKPORT_RE.search(ln))
        for pat in _TECH_VERSION_PATTERNS:
            for m in pat.finditer(ln):
                prod = re.sub(r"\s+", " ", m.group(1).strip())
                ver = m.group(2).strip()
                p_low = prod.lower()
                if p_low == "wordpress" and is_wp_plugin_url:
                    continue
                v_tup = _parse_ver_tuple(ver)
                max_maj = _PRODUCT_MAX_MAJOR.get(p_low)
                if max_maj is not None and v_tup and v_tup[0] > max_maj:
                    filtered_out.append({
                        "cve": f"{prod} {ver}",
                        "software": f"{prod} {ver}",
                        "reason": f"IMPOSSIBLE_VERSION: {prod} {ver} เกินเวอร์ชันจริงของ {prod} core (น่าจะเป็นเวอร์ชันปลั๊กอิน)",
                    })
                    continue
                key = f"{p_low} {ver.lower()}"
                prev = candidates.get(key)
                candidates[key] = (prod, ver, bool(prev[2] or has_distro) if prev else has_distro)

    if not candidates:
        return [], filtered_out

    cache = _load_json_cache(TECH_CVE_CACHE_FILE)
    now = time.time()
    dirty = False
    results: list[dict[str, Any]] = []

    for key, (prod, ver, backport_suspected) in list(candidates.items())[:8]:
        cached = cache.get(key)
        if (
            isinstance(cached, dict)
            and int(cached.get("cache_ver") or 0) == _TECH_CVE_CACHE_VER
            and (now - float(cached.get("cached_at", 0))) < 86400
        ):
            cves = list(cached.get("cves") or [])
            rej_list = list(cached.get("rejected") or [])
        else:
            # Multi-source discovery: 1) CISA KEV catalog, 2) OSV.dev exact semver API, 3) NVD via cve-mcp
            kev_cves = _search_cisa_kev_for_product(prod, ver, limit=6)
            osv_entries = _search_osv_for_package(prod, ver, timeout=6)
            osv_by_cve = {str(e["cve"]).upper(): e for e in osv_entries if e.get("cve")}

            resp = _call_cve_mcp_tool("search_cves", {"query": f"{prod} {ver}", "limit": 6}, timeout=8)
            raw_txt = json.dumps(resp, ensure_ascii=False) if resp is not None else ""
            nvd_cves = sorted(set(c.upper() for c in CVE_RE.findall(raw_txt)))[:6]

            # Combine candidates preserving priority: CISA KEV -> OSV exact semver -> NVD keyword
            candidate_cves: list[str] = []
            for cid in kev_cves + list(osv_by_cve.keys()) + nvd_cves:
                if cid not in candidate_cves:
                    candidate_cves.append(cid)
            candidate_cves = candidate_cves[:12]

            kev_map_local = _load_cisa_kev_map()
            cves = []
            rej_list = []
            scored_cves: list[tuple[int, float, str]] = []  # (is_not_kev, -cvss, cid)

            for cid in candidate_cves:
                osv_hit = osv_by_cve.get(cid)
                info = _call_cve_mcp_lookup(cid)
                desc = str(info.get("summary") or (osv_hit or {}).get("summary") or "")
                vec = str(info.get("vector") or (osv_hit or {}).get("vector") or "").upper()
                # Gate C: Reject local-only (AV:L / AV:P) banner candidates for remote web pentests
                if "/AV:L/" in vec or "/AV:P/" in vec:
                    rej_list.append({
                        "cve": cid,
                        "software": f"{prod} {ver}",
                        "reason": f"LOCAL_ONLY_VECTOR ({vec.split('/')[1] if '/' in vec else 'AV:L'}): ไม่สามารถโจมตีจากระยะไกลผ่านเว็บได้",
                    })
                    continue
                if osv_hit and osv_hit.get("osv_verified"):
                    # OSV.dev already verified exact structured semver ranges against ecosystem advisories (e.g. GHSA/npm/PyPI)
                    ok, reason = True, "OSV_SEMVER_VERIFIED"
                else:
                    # Prefer CVE.org v5 machine-readable structured affected[].versions[] bounds first!
                    org_ok, org_reason = _verify_against_cve_org_affected(prod, ver, info.get("affected"))
                    if org_ok is not None:
                        ok, reason = org_ok, org_reason
                    else:
                        ok, reason = _version_matches_cve_description(prod, ver, desc)
                if ok:
                    is_kev = 0 if cid in kev_map_local else 1
                    cvss_num = float(info.get("cvss") or 0.0)
                    scored_cves.append((is_kev, -cvss_num, cid))
                else:
                    rej_list.append({
                        "cve": cid,
                        "software": f"{prod} {ver}",
                        "reason": reason,
                    })

            scored_cves.sort(key=lambda x: (x[0], x[1], x[2]))
            cves = [cid for _, _, cid in scored_cves[:8]]
            cache[key] = {
                "cache_ver": _TECH_CVE_CACHE_VER,
                "product": prod,
                "version": ver,
                "cves": cves,
                "rejected": rej_list,
                "cached_at": now,
            }
            dirty = True

        filtered_out.extend(rej_list)
        if cves:
            results.append({
                "software": f"{prod} {ver}",
                "product": prod,
                "version": ver,
                "cves": cves[:8],
                "backport_suspected": backport_suspected,
            })

    if dirty:
        _save_json_cache(TECH_CVE_CACHE_FILE, cache)
    return results, filtered_out


# Deterministic Vulnerability Taxonomy Rules (CWE + OWASP Top 10 + MITRE ATT&CK)
_TAXONOMY_RULES: list[tuple[re.Pattern[str], list[str], str, list[str]]] = [
    (
        re.compile(r"(?i)\b(idor|bola|bfla|insecure direct object|authorization bypass|broken access|privilege escalation|unauthorized access|cwe-639|cwe-284)\b"),
        ["CWE-639", "CWE-284"],
        "OWASP A01:2021 - Broken Access Control",
        ["T1078 (Valid Accounts)", "T1190 (Exploit Public-Facing Application)"],
    ),
    (
        re.compile(r"(?i)\b(sql injection|sqli|blind sql|union select|cwe-89)\b"),
        ["CWE-89"],
        "OWASP A03:2021 - Injection",
        ["T1190 (Exploit Public-Facing Application)", "T1005 (Data from Local System)"],
    ),
    (
        re.compile(r"(?i)\b(xss|cross-site scripting|script injection|svg upload|html upload|cwe-79)\b"),
        ["CWE-79"],
        "OWASP A03:2021 - Injection",
        ["T1059.007 (JavaScript)", "T1189 (Drive-by Compromise)"],
    ),
    (
        re.compile(r"(?i)\b(command injection|os command|rce|remote code execution|shell execution|cwe-78|cwe-94)\b"),
        ["CWE-78", "CWE-94"],
        "OWASP A03:2021 - Injection",
        ["T1059 (Command and Scripting Interpreter)", "T1190 (Exploit Public-Facing Application)"],
    ),
    (
        re.compile(r"(?i)\b(ssrf|server-side request forgery|cwe-918)\b"),
        ["CWE-918"],
        "OWASP A10:2021 - Server-Side Request Forgery (SSRF)",
        ["T1190 (Exploit Public-Facing Application)", "T1090 (Proxy)"],
    ),
    (
        re.compile(r"(?i)\b(file upload|unrestricted upload|webshell|cwe-434)\b"),
        ["CWE-434"],
        "OWASP A04:2021 - Insecure Design",
        ["T1505.003 (Web Shell)", "T1190 (Exploit Public-Facing Application)"],
    ),
    (
        re.compile(r"(?i)\b(path traversal|directory traversal|lfi|local file inclusion|arbitrary file read|cwe-22)\b"),
        ["CWE-22"],
        "OWASP A01:2021 - Broken Access Control",
        ["T1083 (File and Directory Discovery)", "T1005 (Data from Local System)"],
    ),
    (
        re.compile(r"(?i)\b(mass assignment|over-posting|object property|cwe-915)\b"),
        ["CWE-915"],
        "OWASP API3:2023 - Broken Object Property Level Authorization",
        ["T1190 (Exploit Public-Facing Application)"],
    ),
    (
        re.compile(r"(?i)\b(jwt|hmac|signature not verified|authentication bypass|broken auth|weak token|forged token|cwe-287|cwe-347)\b"),
        ["CWE-287", "CWE-347"],
        "OWASP A07:2021 - Identification and Authentication Failures",
        ["T1550.001 (Application Access Token)", "T1078 (Valid Accounts)"],
    ),
    (
        re.compile(r"(?i)\b(session fixation|session expiration|not invalidated on logout|logout|cookie flag|httponly|samesite|cwe-613|cwe-384)\b"),
        ["CWE-613", "CWE-384"],
        "OWASP A07:2021 - Identification and Authentication Failures",
        ["T1539 (Steal Web Session Cookie)"],
    ),
    (
        re.compile(r"(?i)\b(rate limit|brute force|credential stuffing|lockout|cwe-307|cwe-799)\b"),
        ["CWE-307", "CWE-799"],
        "OWASP A07:2021 - Identification and Authentication Failures",
        ["T1110 (Brute Force)"],
    ),
    (
        re.compile(r"(?i)\b(nsallowsarbitraryloads|cleartext\s+(?:http|traffic|credentials?|password|transmission)|http\s+allowance|weak\s+cipher|expired\s+certificate|self-signed\s+certificate|invalid\s+certificate|tls\s*1\.[01]|sslv[23]|ssl\s+stripp|mixed\s+content|unencrypted\s+(?:traffic|login|credentials?|transport)|cwe-319|cwe-295)\b"),
        ["CWE-319", "CWE-295"],
        "OWASP A02:2021 - Cryptographic Failures",
        ["T1040 (Network Sniffing)", "T1557 (Adversary-in-the-Middle)"],
    ),
    (
        re.compile(r"(?i)\b(embedded\s+malicious|backdoor|trojan|webshell|implant|malicious\s+script|cobalt\s*strike\s+beacon|sliver\s+implant|cwe-506)\b"),
        ["CWE-506"],
        "OWASP A08:2021 - Software and Data Integrity Failures",
        ["T1071 (Application Layer Protocol)", "T1572 (Protocol Tunneling)"],
    ),
    (
        re.compile(r"(?i)\b(privacy manifest|privacyinfo|personal data|pii|gdpr|pdpa|cwe-359)\b"),
        ["CWE-359"],
        "OWASP MASVS-PRIVACY - Mobile Privacy Compliance",
        ["T1430 (Location Tracking)"],
    ),
    (
        re.compile(r"(?i)\b(information disclosure|sensitive data|directory listing|simplehttpserver|stack trace|debug\s+mode|credentials?\s+exposed|firebase\s+exposed|public\s+bucket|s3\s+bucket\s+public|cwe-200|cwe-548)\b"),
        ["CWE-200", "CWE-548"],
        "OWASP A05:2021 - Security Misconfiguration",
        ["T1592 (Gather Victim Host Information)", "T1213 (Data from Information Repositories)"],
    ),
    (
        re.compile(r"(?i)\b(cors\s+(?:misconfig|wildcard|bypass)|missing\s+security\s+header|missing\s+csp|missing\s+hsts|missing\s+x-frame-options|clickjacking|security\s+misconfiguration|cwe-16|cwe-942)\b"),
        ["CWE-16", "CWE-693"],
        "OWASP A05:2021 - Security Misconfiguration",
        ["T1190 (Exploit Public-Facing Application)"],
    ),
]

_CLAUSE_NEGATION_RE = re.compile(
    r"(?i)(?:\b(?:no\s+(?:application[- ]layer|http|https|tls|ssl|web|data|response|certificate|evidence|services?|open\s+web|confirmed|exploitable)|"
    r"not\s+(?:found|observed|vulnerable|affected|exploitable|confirmed|verified|detected|reachable|accessible|a\s+target-owned)|"
    r"none\s+(?:found|observed|detected)|zero\s+(?:http|web|findings?|evidence)|"
    r"timeout|timed\s+out|connection\s+refused|refused|filtered|unverified|inconclusive|"
    r"do\s+not\s+treat|unconfirmed\s+guess(?:es)?)\b|"
    r"(?:ไม่พบ|ไม่มีบริการเว็บ|ไม่มีใบรับรอง|ไม่มีหลักฐานยืนยัน|ปฏิเสธการเชื่อมต่อ|ยังไม่ยืนยัน|ไม่เข้าเงื่อนไข|ไม่สามารถโจมตีได้))"
)
_ANALYST_ARTIFACT_CLAUSE_RE = re.compile(
    r"(?i)(?:\b(?:sandbox|egress\s+proxy|middlebox|analyst[- ]side|from\s+our\s+(?:host|scanner|sandbox|network)|"
    r"local\s+proxy|test\s+environment|scanner\s+proxy|our\s+egress)\b|"
    r"(?:ฝั่งผู้วิเคราะห์|เครื่องวิเคราะห์|ระบบทดสอบของฝั่งผู้วิเคราะห์|proxy/middlebox))"
)
_RECON_OR_ATTRIBUTION_RE = re.compile(
    r"(?i)\b(reconnaissance|active\s+recon|passive\s+recon|infrastructure\s+attribution|attribution\s*\(unverified\)|"
    r"service\s+availability\s+check|attack[- ]surface\s+mapping|port\s+scan|whois|osint|ip\s+attribution|"
    r"host\s+discovery|informational|inventory)\b"
)
_ANALYST_SIDE_MITRE_CODES = ("T1040", "T1557")

_LINUX_OS_RE = re.compile(r"(?i)\b(ubuntu|debian|centos|rhel|red\s+hat|alpine|fedora|rocky|alma|linux|openssh[_\s][\d.]+p\d+\s+ubuntu)\b")
_WINDOWS_OS_RE = re.compile(r"(?i)\b(windows\s+server|microsoft-iis|iis/\d|asp\.net|win32|microsoft-httpapi|exchange\s+server|sharepoint)\b")
_CVE_WINDOWS_STACK_RE = re.compile(
    r"(?i)\b(asp\.net|\.net\s+framework|\.net\s+core|microsoft\s+iis|\biis\b|windows\s+server|microsoft\s+windows|"
    r"microsoft\s+exchange|sharepoint|nemesiis|active\s+directory\s+certificate)\b"
)
_CVE_LINUX_ONLY_RE = re.compile(r"(?i)\b(musl\s+libc|alpine\s+linux|linux\s+kernel|systemd|glibc)\b")
_ATTACKER_INFRA_SIGNALS_RE = re.compile(
    r"(?i)(?:attacker\s+(?:c2|infra|infrastructure|vps|server)|suspected\s+attacker|operations\s+infrastructure|"
    r"third-party\s+cloud/vps|not\s+a\s+target-owned|hosting\s*=\s*true|command-and-control\s*/\s*infrastructure\s+attribution|"
    r"โจมตีหน่วยงานอื่น|เป็น\s*c2\s*อยู่ที่ไหน|ไม่แน่ใจว่าเป็น\s*c2|โครงสร้างพื้นฐานผู้โจมตี|เซิร์ฟเวอร์ผู้โจมตี|ผู้ให้บริการเช่าเครื่องเสมือน)"
)
_WEBAPP_SIGNALS_RE = re.compile(
    r"(?i)\b(owasp\s+wstg|sqli|sql\s+injection|xss|cross-site\s+scripting|idor|bola|csrf|jwt\s+bypass|"
    r"wp-login|wp-content|juice\s*shop|dvwa|/api/login|/api/register|web\s+application\s+pentest)\b"
)


def _strip_playbook_memory_section(text: str) -> str:
    """Strip injected cross-engagement pgvector playbook memory so past tasks' IPs/CWEs/CVEs never leak into current dossier."""
    s = str(text or "")
    marker = "[LEARNED TECHNIQUES & PGVECTOR SEMANTIC PLAYBOOK MEMORY"
    idx = s.find(marker)
    if idx >= 0:
        s = s[:idx].rstrip()
    return s


def _split_clauses(text: str) -> list[str]:
    """Split text into sentence/line clauses for negation-aware matching."""
    out: list[str] = []
    for line in str(text or "").splitlines():
        for part in re.split(r"(?<=[.!?;])\s+|\s+\|\s+", line):
            p = part.strip()
            if p:
                out.append(p)
    return out


def _is_recon_or_attribution_finding(finding: dict[str, Any]) -> bool:
    """Return True if a finding is pure reconnaissance, inventory, or unverified infra attribution (not an exploited vulnerability)."""
    vc = str(finding.get("vulnclass") or "")
    nm = str(finding.get("name") or "")
    summ = str(finding.get("summary") or "")[:220]
    sev = str(finding.get("severity") or "").strip().lower()
    if sev in ("info", "informational"):
        return True
    if _RECON_OR_ATTRIBUTION_RE.search(f"{vc} | {nm}"):
        return True
    if _RECON_OR_ATTRIBUTION_RE.search(summ) and not re.search(r"(?i)\b(exploited|poc\s+verified|bypassed|dump(?:ed)?|extracted\s+credentials)\b", summ):
        return True
    return False


def _has_weak_or_contradictory_verdict(finding: dict[str, Any]) -> bool:
    """Return True when Skeptical Anti-FP Judge flagged self-contradictory/needs_verification evidence."""
    sv = finding.get("skeptical_verdict")
    if not isinstance(sv, dict):
        return False
    verdict = str(sv.get("verdict") or "").strip().lower()
    det = sv.get("deterministic") if isinstance(sv.get("deterministic"), dict) else {}
    codes = set(str(c) for c in (det.get("triggered_codes") or []))
    if verdict == "likely_false_positive":
        return True
    if verdict == "needs_verification" and "SELF_CONTRADICTORY_EVIDENCE" in codes:
        return True
    # Catch judge vuln_class mismatch (e.g. RCE judge applied to pure recon finding)
    sv_vc = str(sv.get("vuln_class") or "").upper()
    f_vc = str(finding.get("vulnclass") or "").lower()
    if verdict == "needs_verification" and sv_vc == "RCE" and _RECON_OR_ATTRIBUTION_RE.search(f_vc):
        return True
    return False


def _detect_assessment_mode(
    briefing_md: str,
    task_title: str,
    task_target: str,
    goals: list[Any],
    assets: list[Any],
    findings: list[dict[str, Any]],
    facts: list[dict[str, Any]],
    workspace_files: list[Any],
    compliance_summary: Optional[dict[str, Any]] = None,
    override: str = "auto",
) -> dict[str, str]:
    """Classify engagement mode into attacker_infra | webapp | own_asset with operator override support."""
    ov = str(override or "auto").strip().lower()
    if ov in ("attacker_infra", "webapp", "own_asset"):
        ownership = "external" if ov == "attacker_infra" else "own"
        return {
            "assessment_mode": ov,
            "assessment_mode_source": "operator",
            "assessment_mode_reason": f"ผู้ปฏิบัติงานกำหนดโหมดการประเมินด้วยตนเอง ({ov})",
            "target_ownership": ownership,
        }

    clean_brief = _strip_playbook_memory_section(briefing_md)
    goal_txt = " ".join(str(g.get("summary") or g.get("description") or g) if isinstance(g, dict) else str(g) for g in (goals or [])[:10])
    finding_txt = "\n".join(
        f"{f.get('vulnclass') or ''} {f.get('name') or ''} {str(f.get('summary') or '')[:300]}"
        for f in (findings or [])[:12]
    )
    fact_txt = "\n".join(str(fc.get("full_detail") or fc.get("summary") or "")[:600] for fc in (facts or [])[:12])
    combined = "\n".join([task_title, task_target, clean_brief, goal_txt, finding_txt, fact_txt])

    # Honor explicit Case Assessment Brief framing emitted by MissionBrief intake (zero VA bias)
    m_framing = re.search(r"Report Framing:\s*([a-z_]+)", combined, re.IGNORECASE)
    if m_framing:
        rf = m_framing.group(1).strip().lower()
        if rf in ("incident_triage", "forensics"):
            return {
                "assessment_mode": "incident_triage",
                "assessment_mode_source": "mission_brief",
                "assessment_mode_reason": f"อ้างอิงจาก Case Assessment Brief ({rf}): โฟกัสการพิสูจน์ข้อเท็จจริงเหตุการณ์/การบุกรุกและผลลัพธ์หลักของเคส (ไม่เบี่ยงเป็น Web VA ทั่วไป)",
                "target_ownership": "own",
            }
        if rf in ("attacker_infra", "osint"):
            return {
                "assessment_mode": "attacker_infra",
                "assessment_mode_source": "mission_brief",
                "assessment_mode_reason": f"อ้างอิงจาก Case Assessment Brief ({rf}): วิเคราะห์โครงสร้างพื้นฐานภายนอก/ข่าวกรองภัยคุกคามเชิงรับ",
                "target_ownership": "external",
            }
        if rf in ("webapp", "own_asset"):
            return {
                "assessment_mode": rf,
                "assessment_mode_source": "mission_brief",
                "assessment_mode_reason": f"อ้างอิงจาก Case Assessment Brief ({rf})",
                "target_ownership": "own",
            }

    attacker_hits = len(_ATTACKER_INFRA_SIGNALS_RE.findall(combined))
    webapp_hits = len(_WEBAPP_SIGNALS_RE.findall(combined))
    is_bare_ip_target = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", str(task_target or "").strip()))
    has_codebase = bool(workspace_files)
    has_web_endpoints = any(
        isinstance(a, dict) and str(a.get("type") or "") == "endpoint"
        for a in (assets or [])
    )
    has_real_web_findings = any(
        not _is_recon_or_attribution_finding(f) and _WEBAPP_SIGNALS_RE.search(f"{f.get('vulnclass') or ''} {f.get('name') or ''}")
        for f in (findings or [])
    )
    has_wstg = bool(compliance_summary and "wstg" in str(compliance_summary.get("template_id") or "").lower())

    if attacker_hits >= 2 and not has_codebase and not has_real_web_findings and (is_bare_ip_target or not has_web_endpoints):
        return {
            "assessment_mode": "attacker_infra",
            "assessment_mode_source": "auto",
            "assessment_mode_reason": "ตรวจพบสัญญาณการตรวจสอบโครงสร้างพื้นฐานภายนอก/VPS ต้องสงสัยของผู้โจมตี (Attacker Infrastructure Assessment เชิงรับ)",
            "target_ownership": "external",
        }
    if has_real_web_findings or has_web_endpoints or has_wstg or (webapp_hits >= 2 and not (attacker_hits >= 2 and is_bare_ip_target)):
        return {
            "assessment_mode": "webapp",
            "assessment_mode_source": "auto",
            "assessment_mode_reason": "ตรวจพบเป้าหมายและข้อค้นพบฝั่ง Web Application / API",
            "target_ownership": "own",
        }
    return {
        "assessment_mode": "own_asset",
        "assessment_mode_source": "auto",
        "assessment_mode_reason": "ประเมินระบบหรือชุดหลักฐานภายในขอบเขตองค์กร (Own Asset Assessment)",
        "target_ownership": "own",
    }


def _build_target_stack_profile(
    assets: list[Any],
    facts: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    software_cves: list[dict[str, Any]],
) -> dict[str, Any]:
    """Derive ground-truth observed OS family, active services, and distro constraints from banners/facts."""
    obs_lines: list[str] = []
    for fc in (facts or []):
        obs_lines.append(str(fc.get("full_detail") or fc.get("summary") or ""))
    for mf in (findings or []):
        obs_lines.append(str(mf.get("summary") or ""))
        obs_lines.append(str(mf.get("evidence") or ""))
    obs_blob = "\n".join(obs_lines)
    low = obs_blob.lower()

    os_family = "unknown"
    os_details: list[str] = []
    if _LINUX_OS_RE.search(obs_blob):
        os_family = "linux"
        for m in re.finditer(r"(?i)\b(ubuntu\s*\d{2}\.\d{2}(?:\s*lts)?|ubuntu-[0-9a-z.\-]+|debian\s*\d+|alpine\s+linux|centos\s*\d+|rhel\s*\d+)\b", obs_blob):
            val = m.group(1).strip()
            if val not in os_details:
                os_details.append(val)
    elif _WINDOWS_OS_RE.search(obs_blob):
        # Ensure Windows/IIS wasn't only mentioned as negative/threat-context ("not IIS", "NemesIIS campaign")
        pos_win = any(
            _WINDOWS_OS_RE.search(cl) and not _CLAUSE_NEGATION_RE.search(cl) and not _THREAT_CONTEXT_CVE_RE.search(cl)
            for cl in _split_clauses(obs_blob)
        )
        if pos_win:
            os_family = "windows"

    observed_services: list[str] = []
    for sc in (software_cves or []):
        sw = str(sc.get("software") or "").strip()
        if sw and sw not in observed_services:
            observed_services.append(sw)
    if re.search(r"(?i)ssh-2\.0-openssh", obs_blob) and not any("openssh" in s.lower() for s in observed_services):
        m_ssh = re.search(r"(?i)(openssh[_\s][0-9.]+p\d+(?:\s+ubuntu[^\s,;\n]*)?)", obs_blob)
        observed_services.append(m_ssh.group(1) if m_ssh else "OpenSSH")

    # Determine if HTTP/HTTPS web service is actually live (not just a seed URL when recon proved ports closed/timeout)
    web_explicitly_absent = bool(
        re.search(r"(?i)(no\s+application[- ]layer\s+services\s+respond|no\s+web\s+service|no\s+http/https|http/https[^\n]{0,60}(?:timeout|refused|no\s+data)|ไม่พบบริการเว็บ|ไม่มีหน้าเว็บสาธารณะ)", obs_blob)
    )
    has_live_http = False
    if not web_explicitly_absent:
        if re.search(r"(?i)(http/[12]\.[01]\s+[2345]\d\d|server:\s*(?:nginx|apache|iis|werkzeug|express|cloudflare|gunicorn))", obs_blob):
            has_live_http = True
        elif any(isinstance(a, dict) and str(a.get("type") or "") == "endpoint" for a in (assets or [])):
            has_live_http = True

    uses_glibc_pam = bool(re.search(r"(?i)\b(ubuntu|debian)\b", obs_blob) and not re.search(r"(?i)\bmusl\s+libc\s+detected\b", obs_blob))
    return {
        "os_family": os_family,
        "os_details": os_details[:4],
        "observed_services": observed_services[:8],
        "has_live_http": has_live_http,
        "web_explicitly_absent": web_explicitly_absent,
        "uses_glibc_pam": uses_glibc_pam,
        "ssh_only": bool(observed_services and all("ssh" in s.lower() for s in observed_services) and web_explicitly_absent),
    }


def _check_cve_os_stack_compatibility(citem: dict[str, Any], target_profile: dict[str, Any]) -> tuple[bool, str]:
    """Verify whether a CVE's OS/runtime preconditions are compatible with the observed target stack."""
    desc = " ".join([
        str(citem.get("summary") or ""),
        str(citem.get("description") or ""),
        str(citem.get("thai_summary") or ""),
        " ".join(str(x) for x in (citem.get("matched_software") or [])),
        " ".join(str(x) for x in (citem.get("affected_products") or [])),
    ])
    os_fam = str(target_profile.get("os_family") or "unknown")

    # 1) Windows / IIS / ASP.NET CVE on a Linux host (e.g. CVE-2026-142748 NemesIIS on Ubuntu OpenSSH)
    if os_fam == "linux" and _CVE_WINDOWS_STACK_RE.search(desc):
        return False, "ไม่สอดคล้องกับระบบปฏิบัติการและซอฟต์แวร์เป้าหมาย (CVE กระทบ ASP.NET / .NET / IIS / Windows แต่เป้าหมายรัน Linux)"

    # 2) Linux-only CVE on Windows host
    if os_fam == "windows" and _CVE_LINUX_ONLY_RE.search(desc):
        return False, "ไม่สอดคล้องกับระบบปฏิบัติการเป้าหมาย (CVE กระทบ Linux แต่เป้าหมายรัน Windows)"

    # 3) Musl libc without PAM precondition on Ubuntu/Debian glibc+PAM host (e.g. CVE-2026-123158 SSHole)
    if target_profile.get("uses_glibc_pam") and re.search(r"(?i)\bmusl\s+libc\b", desc):
        return False, "ไม่เข้าเงื่อนไขสภาพแวดล้อม (CVE ต้องใช้ musl libc โดยไม่เปิด PAM เช่น Alpine Linux แต่เป้าหมายใช้ Ubuntu glibc ร่วมกับ PAM)"

    # 4) Web/HTTP-only CVE when target has zero live web services
    if target_profile.get("web_explicitly_absent") and not target_profile.get("has_live_http"):
        if re.search(r"(?i)\b(asp\.net|iis|wordpress|drupal|joomla|apache\s+http\s+server|nginx|web\s+application)\b", desc):
            return False, "ไม่พบบริการเว็บที่สอดคล้องกับช่องโหว่นี้บนเครื่องเป้าหมาย (ไม่พบบริการ HTTP/HTTPS ที่ตอบสนอง)"

    return True, "OK"


def _extract_target_behavior_mitre(
    finding: dict[str, Any],
    facts: list[dict[str, Any]],
    target_profile: dict[str, Any],
) -> list[dict[str, str]]:
    """Extract target-side (adversary/host behavior ONLY) MITRE ATT&CK techniques with confidence & evidence."""
    blob = "\n".join([
        str(finding.get("name") or ""),
        str(finding.get("summary") or ""),
        str(finding.get("evidence") or ""),
        str(finding.get("node_detail") or ""),
    ] + [str(fc.get("full_detail") or fc.get("summary") or "") for fc in (facts or [])[:12]])
    low = blob.lower()
    items: list[dict[str, str]] = []
    seen: set[str] = set()

    def _add(tech: str, status: str, confidence: str, evidence: str) -> None:
        code = tech.split()[0]
        if code in seen:
            return
        seen.add(code)
        items.append({
            "technique": tech,
            "side": "target_behavior",
            "evidence_status": status,
            "confidence": confidence,
            "evidence": evidence,
        })

    if re.search(r"(?i)\b(hosting\s*=\s*true|vps|kaopu|light\s+node|virtual\s+private\s+server|cloud/vps|commercial\s+hosting)\b", blob):
        _add("T1583.003 (Acquire Infrastructure: Virtual Private Server)", "confirmed", "สูง", "ข้อมูล RIR WHOIS/ASN ยืนยันว่า IP อยู่บนผู้ให้บริการ VPS เชิงพาณิชย์")
    if re.search(r"(?i)\b(greynoise|noise\s*=\s*true|internet\s+scanning|active\s+scanning|masscan\s+from)\b", blob):
        _add("T1595 (Active Scanning)", "confirmed", "ปานกลาง-สูง", "แหล่งข่าวกรองภายนอกรายงานกิจกรรมการสแกนอินเทอร์เน็ตจาก IP เป้าหมาย")
    if re.search(r"(?i)(openssh|22/tcp|port\s*22\b|ssh-2\.0)", blob):
        _add("T1021.004 (Remote Services: SSH)", "confirmed", "สูง", "ตรวจพบพอร์ต 22/tcp เปิดบริการ OpenSSH สำหรับเข้าถึงระยะไกล")
    if re.search(r"(?i)\b(tarpit|throttle|firewall\s+filter|drops?\s+packets|whitelist|restrict(?:ed)?\s+by\s+source\s+ip)\b", blob):
        _add("T1562.004 (Impair Defenses: Disable or Modify System Firewall)", "inconclusive", "ต่ำ-ปานกลาง", "พฤติกรรมตอบสนองพอร์ตเข้าข่ายจำกัดสิทธิ์/หน่วงการเชื่อมต่อ แต่ยังไม่มีหลักฐานคอนฟิกภายใน")
    if re.search(r"(?i)\b(command-and-control|c2|beacon)\b", low):
        _add("T1071 (Application Layer Protocol)", "inconclusive", "ต่ำ (สมมติฐาน)", "เป็นเพียงข้อสงสัยจากข้อมูลแจ้งเหตุ ยังไม่พบหลักฐาน beacon หรือ traffic จากฝั่งเหยื่อ")
    return items


def map_finding_standards(
    finding: dict[str, Any],
    tech_discoveries: Optional[list[dict[str, Any]]] = None,
    *,
    assessment_mode: str = "own_asset",
    target_profile: Optional[dict[str, Any]] = None,
    facts: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Deterministically map a finding to CVE(s) + CWE + OWASP + MITRE ATT&CK with negation & ownership awareness."""
    blob = "\n".join(
        str(finding.get(k) or "")
        for k in ("name", "vulnclass", "summary", "evidence", "report", "node_detail")
        if str(finding.get(k) or "").strip()
    )
    is_recon_attr = _is_recon_or_attribution_finding(finding)
    is_weak_verdict = _has_weak_or_contradictory_verdict(finding)

    # Filter out negative/absence clauses AND analyst-side proxy/middlebox clauses before taxonomy matching
    positive_clauses: list[str] = []
    analyst_artifact_clauses: list[str] = []
    for cl in _split_clauses(blob):
        if _ANALYST_ARTIFACT_CLAUSE_RE.search(cl):
            analyst_artifact_clauses.append(cl)
            continue
        if _CLAUSE_NEGATION_RE.search(cl):
            continue
        positive_clauses.append(cl)
    positive_blob = "\n".join(positive_clauses)

    explicit_cves, rejected_cves = _extract_positive_cves(blob)
    explicit_cves = sorted(set(explicit_cves))
    # Detect whether an explicit CVE in this finding is merely a threat-actor TTP / referral mention (not a host vuln)
    threat_context_cves: list[str] = []
    host_explicit_cves: list[str] = []
    for cid in explicit_cves:
        if is_recon_attr or assessment_mode == "attacker_infra":
            # Check if this CVE is mentioned in attribution/referral/campaign context rather than exploited on target
            m_pos = re.search(re.escape(cid), blob, re.IGNORECASE)
            win = blob[max(0, m_pos.start() - 180):min(len(blob), m_pos.end() + 180)] if m_pos else blob[:400]
            if _THREAT_CONTEXT_CVE_RE.search(win) or _THREAT_CONTEXT_CVE_RE.search(str(finding.get("vulnclass") or "") + " " + str(finding.get("name") or "")):
                threat_context_cves.append(cid)
                continue
        host_explicit_cves.append(cid)

    matched_tech_cves: list[str] = []
    matched_software: list[str] = []
    for td in (tech_discoveries or []):
        prod = str(td.get("product") or "").lower()
        ver = str(td.get("version") or "").lower()
        if prod and prod in positive_blob.lower() and (not ver or ver in positive_blob.lower()):
            matched_software.append(str(td.get("software") or ""))
            for cid in (td.get("cves") or []):
                if cid not in host_explicit_cves and cid not in matched_tech_cves:
                    matched_tech_cves.append(cid)

    all_cves = host_explicit_cves + matched_tech_cves
    explicit_cwes = [c.upper() for c in CWE_RE.findall(positive_blob)]
    cwes: list[str] = list(dict.fromkeys(explicit_cwes))
    owasp = ""
    mitre: list[str] = []
    analyst_artifact_mitre: list[str] = []
    mitre_detailed: list[dict[str, str]] = []

    if is_recon_attr or assessment_mode == "attacker_infra" or is_weak_verdict:
        # Never fabricate web/crypto CWEs (CWE-16/295/319/506) or analyst-side MITRE (T1040/T1557) for recon/attribution!
        cwes = []
        owasp = ""
        mitre_detailed = _extract_target_behavior_mitre(finding, facts or [], target_profile or {})
        mitre = [m["technique"] for m in mitre_detailed if m.get("evidence_status") == "confirmed"]
        if analyst_artifact_clauses:
            analyst_artifact_mitre = ["T1040 (Network Sniffing — Analyst Proxy/Middlebox Artifact)", "T1557 (Adversary-in-the-Middle — Analyst Proxy/Middlebox Artifact)"]
    else:
        for pat, rule_cwes, rule_owasp, rule_mitre in _TAXONOMY_RULES:
            if pat.search(positive_blob):
                for rc in rule_cwes:
                    if rc not in cwes:
                        cwes.append(rc)
                if not owasp:
                    owasp = rule_owasp
                for rm in rule_mitre:
                    if analyst_artifact_clauses and any(rm.startswith(code) for code in _ANALYST_SIDE_MITRE_CODES):
                        if rm not in analyst_artifact_mitre:
                            analyst_artifact_mitre.append(rm)
                        continue
                    if rm not in mitre:
                        mitre.append(rm)

        if not cwes:
            cwes = ["CWE-693"]
        if not owasp:
            owasp = "OWASP A05:2021 - Security Misconfiguration"
        if not mitre:
            mitre = ["T1190 (Exploit Public-Facing Application)"]
        mitre_detailed = [
            {"technique": rm, "side": "target_behavior", "evidence_status": "confirmed", "confidence": "สูง", "evidence": "สอดคล้องกับหลักฐานข้อค้นพบที่ยืนยันแล้ว"}
            for rm in mitre[:4]
        ]

    # Compute 4-state epistemological status for this finding
    if is_weak_verdict:
        f_ev_status = "inconclusive"
    elif is_recon_attr:
        f_ev_status = "inconclusive" if re.search(r"(?i)\b(unverified|suspected|inconclusive|possible|may\s+be)\b", blob) else "confirmed"
    else:
        f_ev_status = "confirmed"

    title = (
        str(finding.get("name") or "").strip()
        or str(finding.get("summary") or "").strip().split("\n")[0][:95]
        or str(finding.get("vulnclass") or "Finding").strip()[:95]
    )
    return {
        "finding_id": finding.get("finding_id") or finding.get("id"),
        "title": title,
        "severity": str(finding.get("severity") or "info").lower(),
        "vulnclass": str(finding.get("vulnclass") or ""),
        "triage_status": str(finding.get("triage_status") or "new"),
        "is_recon_or_attribution": is_recon_attr,
        "weak_verdict": is_weak_verdict,
        "evidence_status": f_ev_status,
        "cves": all_cves,
        "threat_context_cves": threat_context_cves,
        "rejected_cves": rejected_cves,
        "cve_source": "explicit" if host_explicit_cves else ("software_match" if matched_tech_cves else ("threat_context_only" if threat_context_cves else "custom_logic_no_cve")),
        "matched_software": matched_software,
        "cwes": cwes[:4],
        "owasp": owasp,
        "mitre_attack": mitre[:5],
        "mitre_detailed": mitre_detailed[:6],
        "analyst_artifact_mitre": analyst_artifact_mitre,
    }


def enrich_cves(cve_ids: list[str], vex_by_cve: Optional[dict[str, dict[str, str]]] = None) -> list[dict[str, Any]]:
    """Enrich unique CVE IDs with FIRST.org EPSS, CISA KEV, local cve-mcp CVSS/CWE, and VEX disposition."""
    clean_ids = sorted(set(c.upper().strip() for c in cve_ids if CVE_RE.fullmatch(c.strip())))[:30]
    if not clean_ids:
        return []

    cache = _load_json_cache(CVE_CACHE_FILE)
    now = time.time()
    need_epss = [c for c in clean_ids if not (c in cache and (now - float(cache[c].get("cached_at", 0))) < 86400)]

    need_mcp = [
        c for c in clean_ids
        if c in need_epss
        or (
            not (cache.get(c) or {}).get("summary")
            and (now - float((cache.get(c) or {}).get("mcp_checked_at", 0))) >= 3600
        )
    ]
    dirty_cache = False

    if need_epss:
        try:
            url = "https://api.first.org/data/v1/epss?cve=" + ",".join(need_epss[:25])
            req = urllib.request.Request(url, headers={"User-Agent": "Project-Malaria-ReportStudio/1.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                epss_data = json.loads(resp.read().decode("utf-8", errors="replace"))
            for row in epss_data.get("data") or []:
                cid = str(row.get("cve") or "").upper().strip()
                if cid:
                    entry = cache.get(cid) or {}
                    entry["epss"] = round(float(row.get("epss", 0.0)), 5)
                    entry["epss_percentile"] = round(float(row.get("percentile", 0.0)) * 100, 1)
                    entry["cached_at"] = now
                    cache[cid] = entry
                    dirty_cache = True
        except Exception:
            pass

    mcp_targets = need_mcp[:16]
    if mcp_targets:
        with ThreadPoolExecutor(max_workers=min(6, len(mcp_targets))) as pool:
            mcp_results = list(pool.map(_call_cve_mcp_lookup, mcp_targets))
        for cid, mcp_info in zip(mcp_targets, mcp_results):
            entry = cache.get(cid) or {}
            if isinstance(mcp_info, dict):
                for k in ("cvss", "cvss_severity", "vector", "published", "cwe", "mitre_techniques", "summary", "cisa_adp", "intel_sources"):
                    if mcp_info.get(k) not in (None, "", []):
                        entry[k] = mcp_info[k]
            entry["cached_at"] = now
            entry["mcp_checked_at"] = now
            cache[cid] = entry
            dirty_cache = True

    if dirty_cache:
        _save_json_cache(CVE_CACHE_FILE, cache)

    kev_map = _load_cisa_kev_map()
    vex_by_cve = vex_by_cve or {}
    out = []
    for cid in clean_ids:
        cinfo = cache.get(cid) or {}
        epss = cinfo.get("epss")
        epss_pct = round(float(epss) * 100, 2) if epss is not None else None
        kev = kev_map.get(cid)
        in_kev = kev is not None
        vex = vex_by_cve.get(cid) or {}
        vex_status = vex.get("status") or "under_investigation"
        vex_just = vex.get("justification") or ""

        if vex_status == "not_affected":
            priority = "P4 - VEX Not Affected (Mitigated/Unreachable)"
        elif in_kev:
            priority = "P0 - CISA KEV (Actively Exploited)"
        elif epss is not None and float(epss) >= 0.30:
            priority = f"P1 - High EPSS ({epss_pct}%)"
        elif epss is not None and float(epss) >= 0.05:
            priority = f"P2 - Elevated EPSS ({epss_pct}%)"
        else:
            priority = "P3 - Standard"

        eng_summary = str(cinfo.get("summary") or (kev.get("short_description") if kev else "") or "")
        vec = str(cinfo.get("vector") or "")
        cwe_val = str(cinfo.get("cwe") or ((kev.get("cwes") or [""])[0] if kev else "") or "")
        cvss_val = cinfo.get("cvss")
        thai_sum = str(cinfo.get("thai_summary_ai") or "") or _build_instant_thai_cve_summary(cid, eng_summary, vec, cvss_val, cwe_val)
        sources = list(cinfo.get("intel_sources") or [])
        if in_kev and "CISA KEV" not in sources:
            sources.append("CISA KEV")

        out.append({
            "cve": cid,
            "epss": epss,
            "epss_pct": epss_pct,
            "epss_percentile": cinfo.get("epss_percentile"),
            "in_cisa_kev": in_kev,
            "kev_name": kev.get("name", "") if kev else "",
            "kev_due_date": kev.get("due_date", "") if kev else "",
            "kev_ransomware": kev.get("ransomware_use", "") if kev else "",
            "kev_required_action": kev.get("required_action", "") if kev else "",
            "cisa_adp": bool(cinfo.get("cisa_adp")),
            "intel_sources": sources,
            "cvss": cvss_val,
            "cvss_severity": cinfo.get("cvss_severity", ""),
            "vector": vec,
            "published": cinfo.get("published", ""),
            "cwe": cwe_val,
            "mitre_techniques": cinfo.get("mitre_techniques") or [],
            "summary": eng_summary,
            "thai_summary": thai_sum,
            "has_ai_summary": bool(cinfo.get("thai_summary_ai")),
            "vex_status": vex_status,
            "vex_justification": vex_just,
            "risk_priority": priority,
        })
    out.sort(key=lambda x: (0 if x["in_cisa_kev"] else 1, -(x["epss"] or 0.0), x["cve"]))
    return out


def enrich_cves_endpoint(body: dict[str, Any]) -> dict[str, Any]:
    raw_cves = body.get("cves") or []
    if isinstance(raw_cves, str):
        raw_cves = CVE_RE.findall(raw_cves)
    vex_map = body.get("vex_by_cve") if isinstance(body.get("vex_by_cve"), dict) else {}
    return {"ok": True, "items": enrich_cves([str(x) for x in raw_cves], vex_map)}


def harvest_task_dossier(
    task_id: int = 0,
    workspace_path: str = "",
    extra_notes: str = "",
    force_refresh: bool = False,
    ttl_sec: float = 25.0,
    assessment_mode: str = "auto",
) -> dict[str, Any]:
    norm_tid = int(task_id or 0)
    norm_ws = (workspace_path or "").strip()
    norm_notes = (extra_notes or "").strip()
    norm_mode = str(assessment_mode or "auto").strip().lower()
    if norm_mode not in ("auto", "attacker_infra", "webapp", "own_asset"):
        norm_mode = "auto"
    cache_key = (norm_tid, norm_ws, norm_notes, norm_mode)
    now_mono = time.monotonic()

    if not force_refresh and norm_tid > 0:
        with _DOSSIER_CACHE_LOCK:
            cached_entry = _DOSSIER_MEM_CACHE.get(cache_key)
        if cached_entry and (now_mono - cached_entry[0]) <= ttl_sec:
            return cached_entry[1]
        if not norm_ws and not norm_notes and norm_mode == "auto":
            disk_cache = REPORTS_OUT_DIR / f"task_{norm_tid}" / "_dossier_cache.json"
            if disk_cache.is_file():
                try:
                    age = time.time() - disk_cache.stat().st_mtime
                    if age <= ttl_sec:
                        loaded = json.loads(disk_cache.read_text(encoding="utf-8"))
                        if isinstance(loaded, dict) and loaded.get("task_id") and loaded.get("assessment_mode"):
                            with _DOSSIER_CACHE_LOCK:
                                _DOSSIER_MEM_CACHE[cache_key] = (now_mono, loaded)
                            return loaded
                except Exception:
                    pass

    briefing = _call_artex_mcp("get_shared_briefing", {"task_id": norm_tid, "max_turns": 16}, timeout=6) or {}
    if isinstance(briefing, str):
        briefing = {"briefing_markdown": briefing}

    resolved_tid = int(task_id or briefing.get("task_id") or 0)
    resolved_ws = workspace_path or str(briefing.get("workspace_path") or "")

    if resolved_tid > 0:
        rpc_specs = {
            "assets": ("list_assets", {"task_id": resolved_tid, "limit": 80}),
            "findings": ("list_task_findings", {"task_id": resolved_tid}),
            "facts": ("list_facts", {"task_id": resolved_tid, "limit": 50}),
            "goals": ("list_goals", {"task_id": resolved_tid}),
            "chat_hist": ("get_chat_history", {"task_id": resolved_tid, "limit": 20}),
            "corr_resp": ("correlate_task_findings", {"task_id": str(resolved_tid)}),
            "gate_resp": ("evaluate_quality_gate", {"task_id": str(resolved_tid)}),
        }
        rpc_out: dict[str, Any] = {}
        with ThreadPoolExecutor(max_workers=7) as pool:
            futs = {
                k: pool.submit(_call_artex_mcp, tool_n, args_d, 6)
                for k, (tool_n, args_d) in rpc_specs.items()
            }
            for k, fut in futs.items():
                try:
                    rpc_out[k] = fut.result()
                except Exception:
                    rpc_out[k] = None
        assets = rpc_out.get("assets") or []
        findings = rpc_out.get("findings") or []
        facts = rpc_out.get("facts") or []
        goals = rpc_out.get("goals") or []
        chat_hist = rpc_out.get("chat_hist") or {}
        corr_resp = rpc_out.get("corr_resp")
        gate_resp = rpc_out.get("gate_resp")
    else:
        assets, findings, facts, goals = [], [], [], []
        chat_hist, corr_resp, gate_resp = {}, None, None
    correlation = (corr_resp or {}).get("correlation") if isinstance(corr_resp, dict) else None
    fix_groups = (corr_resp or {}).get("fix_groups") if isinstance(corr_resp, dict) else []
    ent_findings = (corr_resp or {}).get("findings") if isinstance(corr_resp, dict) else []
    quality_gate = (gate_resp or {}).get("gate") if isinstance(gate_resp, dict) else None

    # Unwrap list containers if ARTEX returns dict wrappers
    if isinstance(assets, dict):
        assets = assets.get("items") or assets.get("assets") or []
    if isinstance(findings, dict):
        findings = findings.get("items") or findings.get("findings") or []
    if isinstance(facts, dict):
        facts = facts.get("items") or facts.get("facts") or []
    if isinstance(goals, dict):
        goals = goals.get("items") or goals.get("goals") or []

    # Map enterprise triage/VEX/fingerprint by finding ID & node ID
    ent_by_id: dict[int, dict[str, Any]] = {}
    ent_by_node: dict[int, dict[str, Any]] = {}
    vex_by_cve: dict[str, dict[str, str]] = {}
    suppressed_noise: list[dict[str, Any]] = []
    if isinstance(ent_findings, list):
        for ef in ent_findings:
            if not isinstance(ef, dict):
                continue
            if ef.get("id"):
                ent_by_id[int(ef["id"])] = ef
            if ef.get("node_id"):
                ent_by_node[int(ef["node_id"])] = ef
            if ef.get("triage_status") == "noise":
                suppressed_noise.append(ef)
            if ef.get("vex_status"):
                for cid in (ef.get("cves") or []):
                    vex_by_cve[str(cid).upper()] = {
                        "status": str(ef.get("vex_status") or ""),
                        "justification": str(ef.get("vex_justification") or ""),
                    }

    # Automatic Anti-FP Skeptical Gate (Deterministic + Traffic Diff + Q-Learning + cached LLM verdicts)
    skeptical_verdicts: dict[str, Any] = {}
    if resolved_tid > 0:
        try:
            import bugtrace_upgrades as _btu
            _aj = _btu.auto_judge_task_findings(resolved_tid, use_llm=False, force=False)
            if isinstance(_aj, dict) and isinstance(_aj.get("verdicts"), dict):
                skeptical_verdicts = _aj["verdicts"]
        except Exception:
            skeptical_verdicts = {}

    detailed_findings = []
    if isinstance(findings, list):
        kept_findings: list[tuple[dict[str, Any], Any, Any, dict[str, Any], Any]] = []
        seen_finding_sigs: set[tuple[str, str]] = set()
        # Sort so rows backed by a live findings.id come before orphaned exploration nodes (finding_id=None).
        ordered_findings = sorted(
            [f for f in findings if isinstance(f, dict)],
            key=lambda x: (0 if x.get("finding_id") else 1),
        )
        for f in ordered_findings[:24]:
            if len(kept_findings) >= 16:
                break
            nid = f.get("node_id") or f.get("finding_node_id") or f.get("id")
            fid = f.get("finding_id")
            # Skip orphaned exploration finding nodes whose finding row was deleted when enterprise findings exist.
            if not fid and ent_by_id:
                continue
            fid = fid or f.get("id")
            ef = ent_by_id.get(int(fid or 0)) or ent_by_node.get(int(nid or 0)) or {}
            sig_key = (
                str(f.get("vulnclass") or ef.get("vulnclass") or "").strip().lower(),
                str(f.get("summary") or f.get("name") or ef.get("name") or "").strip().lower()[:160],
            )
            if sig_key[1] and sig_key in seen_finding_sigs:
                continue
            f_status = str(f.get("status") or ef.get("status") or "").strip().lower()
            if ef.get("triage_status") == "noise" or f_status in ("false_positive", "ignored", "duplicate"):
                continue  # Exclude Noise/False Positives from active risk findings
            sv = skeptical_verdicts.get(str(fid or "")) or skeptical_verdicts.get(str(nid or ""))
            if (
                isinstance(sv, dict)
                and sv.get("verdict") == "likely_false_positive"
                and f_status not in ("confirmed", "fixed", "resolved")
            ):
                suppressed_noise.append({
                    "id": fid or nid,
                    "title": f.get("name") or f.get("summary") or f"Finding #{fid or nid}",
                    "severity": f.get("severity") or "info",
                    "triage_status": "auto_blocked_fp",
                    "skeptical_score": sv.get("score"),
                    "suppression_reason": f"Auto-blocked by Skeptical Anti-FP Gate ({sv.get('score')}/10): {sv.get('reasoning_th') or ''}",
                    "triggered_codes": (sv.get("deterministic") or {}).get("triggered_codes") or [],
                })
                continue
            if sig_key[1]:
                seen_finding_sigs.add(sig_key)
            kept_findings.append((f, nid, fid, ef, sv))

        detail_futs: dict[int, Any] = {}
        traffic_futs: dict[int, Any] = {}
        if kept_findings:
            with ThreadPoolExecutor(max_workers=8) as pool:
                for idx_k, (_f, nid, fid, _ef, _sv) in enumerate(kept_findings):
                    if resolved_tid > 0 and nid:
                        detail_futs[idx_k] = pool.submit(_call_artex_mcp, "get_task_node_detail", {"task_id": resolved_tid, "id": int(nid)}, 5)
                    if fid or nid:
                        traffic_futs[idx_k] = pool.submit(_call_artex_mcp, "get_finding_traffic", {"finding_id": int(fid or nid or 0), "limit": 2}, 5)
                details_resolved = {k: fut.result() for k, fut in detail_futs.items()}
                traffics_resolved = {k: fut.result() for k, fut in traffic_futs.items()}
        else:
            details_resolved, traffics_resolved = {}, {}

        for idx_k, (f, nid, fid, ef, sv) in enumerate(kept_findings):
            detail = details_resolved.get(idx_k)
            traffic = traffics_resolved.get(idx_k)
            merged_f = dict(f)
            if isinstance(sv, dict):
                merged_f["skeptical_verdict"] = sv
            if ef:
                merged_f["fingerprint"] = ef.get("fingerprint", "")
                merged_f["triage_status"] = ef.get("triage_status", "new")
                merged_f["fix_group_key"] = ef.get("fix_group_key", "")
                merged_f["fix_group_subject"] = ef.get("fix_group_subject", "")
                merged_f["vex_status"] = ef.get("vex_status", "")
                merged_f["vex_justification"] = ef.get("vex_justification", "")
            if detail:
                merged_f["node_detail"] = str(detail)[:1800]
            if traffic:
                merged_f["http_traffic"] = str(traffic)[:1600]
            detailed_findings.append(merged_f)
    elif isinstance(ent_findings, list) and ent_findings:
        detailed_findings = [ef for ef in ent_findings if ef.get("triage_status") != "noise"][:16]

    evidence_images = []
    evidence_screenshots: list[dict[str, Any]] = []
    try:
        import screenshot_manager as _sm
        if resolved_tid > 0:
            _listing = _sm.list_screenshots(resolved_tid)
            _raw_shots = list(_listing.get("screenshots") or [])
            evidence_screenshots = _filter_screenshots_for_task(
                _raw_shots,
                task_id=resolved_tid,
                task_target=str(briefing.get("task_target") or briefing.get("target") or ""),
                assets=assets if isinstance(assets, list) else [],
                findings=detailed_findings,
            )[:16]
            evidence_images = [str(s.get("rel_path") or s.get("name") or "") for s in evidence_screenshots if s.get("rel_path") or s.get("name")]
    except Exception:
        pass
    if not evidence_images and resolved_tid > 0:
        task_ev_dir = EVIDENCE_DIR / f"task-{resolved_tid}"
        if task_ev_dir.is_dir():
            disk_imgs = sorted(
                [p for p in task_ev_dir.iterdir() if p.is_file() and p.suffix.lower() in (".png", ".jpg", ".jpeg")],
                key=lambda p: p.name.lower(),
            )
            for p in disk_imgs[:16]:
                rel = f"task-{resolved_tid}/{p.name}"
                # Derive readable default caption from filename (human-friendly fallback)
                cap_stem = re.sub(r"^(?:fig\d+|shot\d+|evidence\d*)[_\-\s]*", "", p.stem, flags=re.IGNORECASE)
                cap_stem = re.sub(r"[_\-]+", " ", cap_stem).strip()
                evidence_screenshots.append({
                    "name": p.name,
                    "rel_path": rel,
                    "caption": cap_stem or p.name,
                    "url": "",
                })
                evidence_images.append(rel)
    if not evidence_images and resolved_tid <= 0 and EVIDENCE_DIR.is_dir():
        imgs = sorted(
            [p for p in EVIDENCE_DIR.iterdir() if p.suffix.lower() in (".png", ".jpg", ".jpeg")],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        evidence_images = [p.name for p in imgs[:12]]

    # Strict cross-task workspace isolation guard:
    # 1. NEVER harvest legacy global /workspace/shared/uploads or /workspace/shared/uploaded-folder.
    # 2. NEVER harvest another task's /workspace/shared/tasks/task-<other_id>/ folder.
    # 3. Prefer this task's own isolated /workspace/shared/tasks/task-<resolved_tid>/<asset>/ folder.
    explicit_ws = bool((workspace_path or "").strip())
    if resolved_ws and not _is_workspace_safe_for_task(resolved_ws, resolved_tid, explicit=explicit_ws):
        resolved_ws = ""
    if not resolved_ws and resolved_tid > 0:
        resolved_ws = _discover_task_isolated_workspace(resolved_tid)

    ws_snapshot = _harvest_workspace_files(resolved_ws) if resolved_ws else {"path": "", "files": []}

    # Expand truncated technical facts via get_task_node_detail in parallel
    expanded_facts: list[dict[str, Any]] = []
    if isinstance(facts, list):
        fact_slice = [fc for fc in facts[:20] if isinstance(fc, dict)]
        fact_futs: dict[int, Any] = {}
        if resolved_tid > 0 and fact_slice:
            with ThreadPoolExecutor(max_workers=8) as pool:
                for idx_f, fc in enumerate(fact_slice):
                    fid_node = fc.get("id")
                    full_txt = str(fc.get("detail") or fc.get("summary") or "")
                    if idx_f < 12 and fid_node and (fc.get("summary_truncated") or len(full_txt) < 220):
                        fact_futs[idx_f] = pool.submit(_call_artex_mcp, "get_task_node_detail", {"task_id": resolved_tid, "id": int(fid_node)}, 5)
                fact_resolved = {k: fut.result() for k, fut in fact_futs.items()}
        else:
            fact_resolved = {}

        for idx_f, fc in enumerate(fact_slice):
            fc_copy = dict(fc)
            full_txt = str(fc.get("detail") or fc.get("summary") or "")
            nd = fact_resolved.get(idx_f)
            if isinstance(nd, dict):
                pl = nd.get("payload") if isinstance(nd.get("payload"), dict) else {}
                full_txt = str(pl.get("detail") or pl.get("summary") or nd.get("detail") or full_txt)
            elif isinstance(nd, str) and len(nd) > len(full_txt):
                full_txt = nd
            fc_copy["full_detail"] = full_txt[:3000]
            expanded_facts.append(fc_copy)

    # Index Task Assets by ID and by domain/host for accurate Asset & URL resolution
    asset_by_id: dict[int, dict[str, Any]] = {}
    asset_hosts: list[tuple[str, dict[str, Any]]] = []
    asset_techs: list[str] = []
    asset_counts = {"total": 0, "root_domains": 0, "subdomains": 0, "services": 0, "endpoints": 0}
    if isinstance(assets, list):
        asset_counts["total"] = len(assets)
        for a in assets:
            if not isinstance(a, dict):
                continue
            aid = int(a.get("id") or 0)
            atype = str(a.get("type") or "")
            if atype == "root_domain":
                asset_counts["root_domains"] += 1
            elif atype == "subdomain":
                asset_counts["subdomains"] += 1
            elif atype == "service":
                asset_counts["services"] += 1
            elif atype == "endpoint":
                asset_counts["endpoints"] += 1
            label = str(a.get("url") or a.get("domain") or a.get("ip") or f"Asset #{aid}")
            summary_obj = {
                "id": aid,
                "type": atype,
                "label": label,
                "domain": str(a.get("domain") or ""),
                "url": str(a.get("url") or ""),
                "ip": str(a.get("ip") or ""),
                "port": a.get("port"),
            }
            if aid > 0:
                asset_by_id[aid] = summary_obj
            host_key = str(a.get("domain") or a.get("ip") or "").strip().lower()
            if host_key and len(host_key) > 3:
                asset_hosts.append((host_key, summary_obj))
            for t in (a.get("technologies") or []):
                if t:
                    asset_techs.append(str(t))
            if a.get("service_name"):
                asset_techs.append(str(a["service_name"]))

    path_re = re.compile(r"(?:https?://[^\s)\"',<>]+|(?<![a-zA-Z0-9])/(?:wp-[a-zA-Z0-9_.-]+|api/[a-zA-Z0-9_./-]+|\.[a-zA-Z0-9_.-]+|[a-zA-Z0-9_-]+/[a-zA-Z0-9_./?=&-]+))")

    def _extract_assets_and_paths(text_val: str, explicit_asset_ids: Optional[list[Any]] = None) -> tuple[list[dict[str, Any]], list[str]]:
        matched_a: dict[int, dict[str, Any]] = {}
        for raw_id in (explicit_asset_ids or []):
            try:
                ia = int(raw_id)
                if ia in asset_by_id:
                    matched_a[ia] = asset_by_id[ia]
            except Exception:
                pass
        low = (text_val or "").lower()
        for m_id in re.findall(r"\bid\s+(\d{2,7})\b", low):
            ia = int(m_id)
            if ia in asset_by_id:
                matched_a[ia] = asset_by_id[ia]
        for hkey, aobj in asset_hosts:
            if hkey in low and aobj["type"] != "root_domain":
                matched_a[aobj["id"]] = aobj
        if not matched_a:
            for hkey, aobj in asset_hosts:
                if hkey in low:
                    matched_a[aobj["id"]] = aobj
        paths_found = list(dict.fromkeys(m.group(0).rstrip(".,;:") for m in path_re.finditer(text_val or "")))
        for wp_hint in re.findall(r"\b(wp-login(?:\.php)?(?:\s+ver=[\d.]+)?|xmlrpc\.php|admin-ajax\.php)\b", text_val or "", re.IGNORECASE):
            norm_p = "/" + wp_hint.lstrip("/").replace(" ver=", ".php?ver=") if "wp-login ver=" in wp_hint.lower() else "/" + wp_hint.lstrip("/")
            if norm_p not in paths_found:
                paths_found.insert(0, norm_p)
        return list(matched_a.values())[:6], paths_found[:8]

    # Build genuine newline-delimited corpus (NEVER single-line json.dumps, otherwise
    # _ATTACKER_NOISE_LINE_RE matching one noisy tool line would drop the entire corpus!)
    cve_lines: list[str] = []
    for mf in detailed_findings:
        for k in ("name", "vulnclass", "summary", "evidence", "report", "node_detail"):
            val = str(mf.get(k) or "").strip()
            if val:
                cve_lines.append(val)
    for fc in expanded_facts:
        for k in ("summary", "full_detail", "detail"):
            val = str(fc.get(k) or "").strip()
            if val:
                cve_lines.append(val)
    # Strip cross-task pgvector playbook memory before scanning CVEs so past engagements never pollute this task!
    clean_briefing_md = _strip_playbook_memory_section(str(briefing.get("briefing_markdown") or ""))
    if clean_briefing_md:
        cve_lines.append(clean_briefing_md[:4000])
    if extra_notes:
        cve_lines.append(str(extra_notes))
    cve_blob = "\n".join(cve_lines)
    software_cves, auto_filtered_cves = discover_software_cves(cve_blob, asset_techs)

    # Fetch compliance checklist early so assessment_mode detection sees WSTG checklists
    compliance_summary = None
    try:
        import compliance_templates as _ct
        if resolved_tid > 0:
            _cstate = _ct.get_task_checklist(resolved_tid)
            if _cstate.get("mode") == "standard" and (_cstate.get("items") or []):
                _citems = _cstate.get("items") or []
                compliance_summary = {
                    "template_id": _cstate.get("template_id"),
                    "template_name": _cstate.get("template_name"),
                    "progress": _cstate.get("progress"),
                    "issues": [it for it in _citems if it.get("status") == "Issues"],
                    "passed_count": sum(1 for it in _citems if it.get("status") == "Pass"),
                    "na_count": sum(1 for it in _citems if it.get("status") == "N/A"),
                }
    except Exception:
        compliance_summary = None

    task_title_resolved = str(briefing.get("task_description") or briefing.get("task_title") or f"Assessment Task #{resolved_tid}")
    task_target_resolved = str(briefing.get("target") or briefing.get("task_target") or "")
    mode_info = _detect_assessment_mode(
        briefing_md=clean_briefing_md,
        task_title=task_title_resolved,
        task_target=task_target_resolved,
        goals=goals if isinstance(goals, list) else [],
        assets=assets if isinstance(assets, list) else [],
        findings=detailed_findings,
        facts=expanded_facts,
        workspace_files=(ws_snapshot.get("files") or []) if isinstance(ws_snapshot, dict) else [],
        compliance_summary=compliance_summary,
        override=norm_mode,
    )
    eff_assessment_mode = mode_info["assessment_mode"]
    target_ownership = mode_info["target_ownership"]
    target_profile = _build_target_stack_profile(
        assets if isinstance(assets, list) else [],
        expanded_facts,
        detailed_findings,
        software_cves,
    )

    # Map every active finding to CVE (if applicable) + CWE + OWASP Top 10 + MITRE ATT&CK + 4-state evidence status
    finding_mappings: list[dict[str, Any]] = []
    confirmed_cve_to_findings: dict[str, list[dict[str, Any]]] = {}
    threat_context_cve_ids: set[str] = set()
    analyst_artifact_mitre_all: list[str] = []
    pos_explicit_cves, neg_explicit_cves = _extract_positive_cves(cve_blob)
    discovered_cve_ids = list(pos_explicit_cves)
    auto_filtered_cves.extend(neg_explicit_cves)
    for sc in software_cves:
        discovered_cve_ids.extend(sc.get("cves") or [])

    for mf in detailed_findings:
        std = map_finding_standards(
            mf,
            software_cves,
            assessment_mode=eff_assessment_mode,
            target_profile=target_profile,
            facts=expanded_facts,
        )
        f_blob = "\n".join(str(mf.get(k) or "") for k in ("name", "summary", "evidence", "report", "node_detail", "http_traffic"))
        f_assets, f_paths = _extract_assets_and_paths(f_blob, mf.get("asset_ids") if isinstance(mf.get("asset_ids"), list) else None)
        ev_raw = str(mf.get("evidence") or "").strip()
        tr_raw = str(mf.get("http_traffic") or "").strip()
        rpt_raw = str(mf.get("report") or "").strip()

        # Extract Reproduce steps from finding report or evidence
        repro_m = re.search(r"(?is)##+\s*(?:Steps?\s+to\s+Reproduce|Reproduction|PoC|Proof\s+of\s+Concept|วิธีทำซ้ำ)(.+?)(?:\n##+\s|\Z)", rpt_raw)
        if repro_m:
            repro_txt = repro_m.group(1).strip()[:1200]
        elif ev_raw:
            repro_txt = f"ตรวจสอบจากหลักฐานที่บันทึกไว้:\n{ev_raw[:900]}"
        else:
            target_u = (f_assets[0]["url"] or f_assets[0]["label"]) if f_assets else (task_target_resolved or "เป้าหมาย")
            path_u = f_paths[0] if f_paths else "/"
            repro_txt = f"ตรวจสอบเป้าหมาย {target_u} ({path_u}) ตามขอบเขต {std['vulnclass'] or std['owasp'] or 'recon'}"

        std["summary"] = str(mf.get("summary") or "").strip()
        std["verification_status"] = std.get("evidence_status") or str(mf.get("verification_status") or mf.get("state") or "inconclusive")
        std["fix_group_subject"] = "" if eff_assessment_mode == "attacker_infra" else str(mf.get("fix_group_subject") or "")
        std["affected_assets"] = f_assets
        std["affected_paths"] = f_paths
        std["evidence_excerpt"] = (ev_raw or rpt_raw[:800] or "ไม่มีข้อความ PoC แนบแยก (ดูรายละเอียดใน Summary)")[:1400]
        std["http_traffic_excerpt"] = tr_raw[:1000] if tr_raw and tr_raw not in ("None", "{}") else ""
        std["reproduce_steps"] = repro_txt

        mf["evidence_status"] = std.get("evidence_status") or "inconclusive"
        mf["mapped_cves"] = std["cves"]
        mf["mapped_cwes"] = std["cwes"]
        mf["mapped_owasp"] = std["owasp"]
        mf["mapped_mitre_attack"] = std["mitre_attack"]
        mf["mapped_mitre_detailed"] = std.get("mitre_detailed") or []
        mf["cve_mapping_note"] = (
            ", ".join(std["cves"])
            if std["cves"]
            else (
                "N/A (Attacker Infrastructure / Recon — ไม่ใช่ช่องโหว่เว็บที่ยืนยันบนเป้าหมาย)"
                if (std.get("is_recon_or_attribution") or eff_assessment_mode == "attacker_infra")
                else "N/A (Custom App Logic / Config — อ้างอิงรหัส CWE, OWASP และ MITRE ATT&CK)"
            )
        )
        finding_mappings.append(std)
        discovered_cve_ids.extend(std["cves"])
        for tcid in (std.get("threat_context_cves") or []):
            threat_context_cve_ids.add(tcid)
            discovered_cve_ids.append(tcid)
        for am in (std.get("analyst_artifact_mitre") or []):
            if am not in analyst_artifact_mitre_all:
                analyst_artifact_mitre_all.append(am)
        # Only non-recon, non-weak-verdict findings with real host proof may confirm a CVE!
        if (
            std["cve_source"] == "explicit"
            and not std.get("is_recon_or_attribution")
            and not std.get("weak_verdict")
            and std.get("evidence_status") == "confirmed"
        ):
            for cid in std["cves"]:
                confirmed_cve_to_findings.setdefault(cid, []).append(std)

    # Also detect threat-context CVEs mentioned only in referral/briefing (e.g. "ใช้ช่องโหว่ NemesIIS โจมตีหน่วยงานอื่น")
    for cid in list(discovered_cve_ids):
        if cid not in confirmed_cve_to_findings and eff_assessment_mode == "attacker_infra":
            m_pos = re.search(re.escape(cid), cve_blob, re.IGNORECASE)
            win = cve_blob[max(0, m_pos.start() - 180):min(len(cve_blob), m_pos.end() + 180)] if m_pos else ""
            if _THREAT_CONTEXT_CVE_RE.search(win):
                threat_context_cve_ids.add(cid)

    cve_intel = enrich_cves(discovered_cve_ids, vex_by_cve=vex_by_cve)

    # Map CVE -> Software -> Source Facts/Findings -> Assets, Paths, Raw Evidence & Safe Reproduce Guide!
    cve_to_softwares: dict[str, list[str]] = {}
    cve_backport_flag: dict[str, bool] = {}
    for sc in software_cves:
        sw_name = str(sc.get("software") or "")
        for cid in (sc.get("cves") or []):
            cve_to_softwares.setdefault(cid, []).append(sw_name)
            if sc.get("backport_suspected"):
                cve_backport_flag[cid] = True

    host_cve_intel: list[dict[str, Any]] = []
    threat_context_cves: list[dict[str, Any]] = []

    for citem in cve_intel:
        cid = citem["cve"]
        linked_findings = confirmed_cve_to_findings.get(cid) or []
        sw_list = cve_to_softwares.get(cid) or []
        source_refs: list[dict[str, Any]] = []
        c_assets: dict[int, dict[str, Any]] = {}
        c_paths: list[str] = []

        for lf in linked_findings:
            source_refs.append({
                "kind": "finding",
                "id": lf.get("finding_id"),
                "title": f"Finding #{lf.get('finding_id')}: {lf.get('title')}",
                "excerpt": lf.get("evidence_excerpt") or lf.get("summary") or "",
            })
            for a in (lf.get("affected_assets") or []):
                c_assets[int(a["id"])] = a
            for p in (lf.get("affected_paths") or []):
                if p not in c_paths:
                    c_paths.append(p)

        for fc in expanded_facts:
            ftxt = str(fc.get("full_detail") or fc.get("summary") or "")
            matched_sw_in_fact = [
                sw for sw in sw_list
                if sw.lower() in ftxt.lower() or (sw.split()[0].lower() in ftxt.lower() and sw.split()[-1].lower() in ftxt.lower())
            ]
            if cid.lower() in ftxt.lower() or matched_sw_in_fact:
                rel_lines = [
                    ln.strip() for ln in ftxt.splitlines()
                    if cid.lower() in ln.lower()
                    or any(
                        sw.split()[0].lower() in ln.lower() and sw.split()[-1].lower() in ln.lower()
                        for sw in matched_sw_in_fact
                    )
                ]
                excerpt = "\n".join(rel_lines[:4]) if rel_lines else ftxt[:450]
                fa, fp = _extract_assets_and_paths(excerpt)
                if not fa:
                    fa, _ = _extract_assets_and_paths(ftxt[:500])
                for a in fa:
                    c_assets[int(a["id"])] = a
                for p in fp:
                    if p not in c_paths:
                        c_paths.append(p)
                source_refs.append({
                    "kind": "fact",
                    "id": fc.get("id"),
                    "title": f"Recon Fact #{fc.get('id')} ({fc.get('source') or fc.get('origin') or 'recon'})",
                    "excerpt": excerpt[:600],
                })

        citem["matched_software"] = sw_list
        citem["affected_assets"] = list(c_assets.values())[:6]
        citem["affected_paths"] = c_paths[:6]
        citem["source_refs"] = source_refs[:4]
        citem["evidence_refs"] = [sr["title"] for sr in source_refs[:4]]

        os_ok, os_reason = _check_cve_os_stack_compatibility(citem, target_profile)
        is_threat_ctx = (cid in threat_context_cve_ids) and not sw_list

        # 4-State Epistemological Evaluation (confirmed | inconclusive | notobserved | notconfirmed)
        if not os_ok:
            ev_status = "notconfirmed"
            ev_reason = os_reason
            conf_status = "notconfirmed"
        elif is_threat_ctx:
            ev_status = "notobserved"
            ev_reason = "กล่าวถึงเฉพาะในบริบทข้อสงสัย/TTP ที่ผู้โจมตีอาจใช้โจมตีเป้าหมายอื่น ไม่พบหลักฐานหรือบริการที่สอดคล้องบนเครื่องเป้าหมายนี้"
            conf_status = "notobserved"
        elif linked_findings and (sw_list or any(not lf.get("is_recon_or_attribution") for lf in linked_findings)):
            ev_status = "confirmed"
            ev_reason = "ยืนยันช่องโหว่จากหลักฐาน PoC และบริการที่ตรวจพบจริงบนเป้าหมาย (Confirmed)"
            conf_status = "confirmed"
        elif sw_list:
            ev_status = "inconclusive"
            ev_reason = f"ตรวจพบเวอร์ชันซอฟต์แวร์ {', '.join(sw_list)} ที่อาจเข้าข่าย แต่ยังไม่มีหลักฐานการทดสอบยืนยันช่องโหว่จริง"
            conf_status = "candidate"
        else:
            ev_status = "notobserved"
            ev_reason = "ไม่มีซอฟต์แวร์หรือหลักฐานที่ยืนยันว่าช่องโหว่นี้มีอยู่บนเครื่องเป้าหมาย"
            conf_status = "notobserved"

        citem["evidence_status"] = ev_status
        citem["evidence_reason"] = ev_reason
        citem["confirmation_status"] = conf_status
        citem["cve_role"] = "threat_context_ttp" if is_threat_ctx else "host_vulnerability"
        citem["backport_suspected"] = bool(cve_backport_flag.get(cid)) and ev_status != "confirmed"

        # Fix primary_host safely (NEVER emit bare "https:" when asset has only ip!)
        first_a = citem["affected_assets"][0] if citem["affected_assets"] else {}
        if first_a.get("url"):
            primary_host = str(first_a["url"]).rstrip("/")
        elif first_a.get("domain"):
            primary_host = f"https://{first_a['domain']}".rstrip("/")
        elif first_a.get("ip"):
            primary_host = str(first_a["ip"]).strip()
        elif first_a.get("label"):
            primary_host = str(first_a["label"]).strip()
        else:
            primary_host = (task_target_resolved or "target").rstrip("/")
        primary_path = citem["affected_paths"][0] if citem["affected_paths"] else "/"
        desc_en = str(citem.get("summary") or "")
        is_ssh_sw = any("ssh" in s.lower() for s in sw_list) or target_profile.get("ssh_only")

        if ev_status == "confirmed" and linked_findings and linked_findings[0].get("reproduce_steps"):
            citem["reproduce_steps"] = linked_findings[0]["reproduce_steps"]
            citem["verification_note"] = ev_reason
        elif not os_ok or is_threat_ctx:
            citem["verification_note"] = ev_reason
            citem["reproduce_steps"] = f"ไม่แนะนำให้ทดสอบโจมตีช่องโหว่นี้บน {primary_host} เนื่องจาก: {ev_reason}"
        elif is_ssh_sw:
            citem["verification_note"] = (
                f"Candidate CVE (สถานะ: {ev_status}) จากซอฟต์แวร์ {', '.join(sw_list) or 'OpenSSH'} บน {primary_host} — "
                "ต้องตรวจสอบ distro backport / precondition (เช่น glibc vs musl, PAM) ก่อนยืนยันผล"
            )
            citem["reproduce_steps"] = (
                f"1. ตรวจสอบแบนเนอร์ SSH แบบไม่รุกราน: `ssh-keyscan -T 5 -p 22 {primary_host}`\n"
                f"2. เทียบเคียงเงื่อนไขช่องโหว่ {cid} กับแพ็กเกจ/USN ของระบบปฏิบัติการที่รันจริง"
            )
        else:
            plug_m = re.search(r"(?i)^The\s+(.+?)\s+plugin\s+for\s+WordPress", desc_en)
            if plug_m:
                plug_title = re.sub(r"^The\s+", "", plug_m.group(1).strip())
                slug_guess = re.sub(r"[^a-z0-9]+", "-", plug_title.split("–")[0].split("-")[0].strip().lower()).strip("-")
                ajax_m = re.search(r"\b([a-z0-9_]+)\s+AJAX\s+action\b", desc_en, re.IGNORECASE)
                ajax_hint = f"\n3. หากพบว่าติดตั้งปลั๊กอินจริง จึงตรวจสอบ endpoint `{primary_host}/wp-admin/admin-ajax.php` (action `{ajax_m.group(1)}`)" if ajax_m else ""
                citem["verification_note"] = (
                    f"Candidate CVE (เทียบจากเลขเวอร์ชัน {sw_list[0] if sw_list else ''} ที่สำรวจพบใน {primary_host}{primary_path}) — "
                    f"NVD ระบุว่าเป็นช่องโหว่ของปลั๊กอิน \"{plug_title}\" ไม่ใช่ WordPress Core จึงต้องยืนยันก่อนว่าเป้าหมายติดตั้งปลั๊กอินนี้จริงหรือไม่"
                )
                citem["reproduce_steps"] = (
                    f"1. ตรวจสอบหลักฐานเวอร์ชันที่สำรวจพบ: `curl -skI \"{primary_host}{primary_path}\"`\n"
                    f"2. ตรวจสอบแบบไม่ทำลายระบบ (Passive Check) ว่ามีการติดตั้งปลั๊กอิน \"{plug_title}\" หรือไม่:\n"
                    f"   `curl -skI \"{primary_host}/wp-content/plugins/{slug_guess}/readme.txt\"`{ajax_hint}\n"
                    f"4. หากตอบ 404 (ไม่ได้ติดตั้งปลั๊กอินดังกล่าว) สามารถติดป้าย VEX = Not Affected ในแท็บ Governance ได้ทันที"
                )
            else:
                citem["verification_note"] = (
                    f"Candidate CVE ที่จับคู่จากซอฟต์แวร์ {', '.join(sw_list) or 'ที่ตรวจพบ'} บน {primary_host} — ควรตรวจสอบแพตช์และคอนฟิกจริงก่อนยืนยันผล"
                )
                citem["reproduce_steps"] = (
                    f"1. ตรวจสอบแบนเนอร์/เวอร์ชันบนเป้าหมาย: `curl -skI \"{primary_host}{primary_path}\"`\n"
                    f"2. เทียบเคียงเงื่อนไขช่องโหว่ {cid} ({citem.get('vector') or citem.get('cwe') or 'NVD'}) กับฟีเจอร์ที่เปิดใช้งานจริงบน {primary_host}"
                )

        if is_threat_ctx or ev_status == "notconfirmed":
            if is_threat_ctx:
                threat_context_cves.append(citem)
            auto_filtered_cves.append({
                "cve": cid,
                "software": ", ".join(sw_list) or ("Threat Context TTP" if is_threat_ctx else "OS/Stack Mismatch"),
                "reason": f"{ev_status.upper()}: {ev_reason}",
                "cvss": citem.get("cvss"),
                "summary": citem.get("summary") or "",
                "evidence_status": ev_status,
            })
            if not is_threat_ctx:
                # Keep OS-mismatched / precondition-unmet CVEs out of active host CVE table unless explicitly inspected
                continue
        else:
            host_cve_intel.append(citem)

    cve_intel = host_cve_intel

    # Prepare structured Recon Facts summary for the Report Tab Explorer
    recon_facts_view: list[dict[str, Any]] = []
    for fc in expanded_facts[:12]:
        if fc.get("state") == "origin":
            continue
        ftxt = str(fc.get("full_detail") or fc.get("summary") or "").strip()
        if not ftxt:
            continue
        fa, fp = _extract_assets_and_paths(ftxt)
        first_ln = ftxt.splitlines()[0].strip()[:130]
        recon_facts_view.append({
            "id": fc.get("id"),
            "origin": str(fc.get("origin") or ""),
            "source": str(fc.get("source") or ""),
            "headline": str(fc.get("summary") or first_ln)[:150],
            "detail": ftxt,
            "assets": fa,
            "paths": fp,
        })

    # Separate operator-dismissed (VEX not_affected) CVEs out of active list into filtered_cves
    active_cve_intel: list[dict[str, Any]] = []
    vex_filtered_cves: list[dict[str, Any]] = []
    for citem in cve_intel:
        if citem.get("vex_status") == "not_affected":
            vex_filtered_cves.append({
                "cve": citem["cve"],
                "software": ", ".join(citem.get("matched_software") or []),
                "reason": f"VEX_NOT_AFFECTED: {citem.get('vex_justification') or 'Operator marked as False Positive / Not Affected'}",
                "vex_dismissed": True,
                "cvss": citem.get("cvss"),
                "summary": citem.get("summary") or "",
            })
        else:
            active_cve_intel.append(citem)
    cve_intel = active_cve_intel

    # Deduplicate filtered_cves
    seen_filt: set[str] = set()
    filtered_cves: list[dict[str, Any]] = []
    for fc_item in vex_filtered_cves + auto_filtered_cves:
        fkey = f"{fc_item.get('cve')}|{fc_item.get('software') or ''}"
        if fkey in seen_filt:
            continue
        seen_filt.add(fkey)
        filtered_cves.append(fc_item)

    # Filter/adapt FixGroups by target ownership so external attacker infrastructure NEVER receives "Upgrade / Patch" recommendations!
    raw_fix_groups = fix_groups if isinstance(fix_groups, list) else []
    eff_fix_groups: list[dict[str, Any]] = []
    if eff_assessment_mode == "attacker_infra":
        eff_fix_groups = [
            {
                "fix_group_key": "def:egress-block",
                "type": "DefenderContainment",
                "owner": "external",
                "subject": f"ปิดกั้นการเชื่อมต่อขาออก (Egress Block) ไปยัง {task_target_resolved or 'เป้าหมายภายนอก'} ที่ Firewall / Proxy / DNS",
                "remediation_hint": "บล็อก IP/IOC ภายนอกที่จุดออกอินเทอร์เน็ตขององค์กรและคู่ภาคี พร้อมเปิดแจ้งเตือนเมื่อมีการพยายามเชื่อมต่อ",
            },
            {
                "fix_group_key": "def:retrospective-hunt",
                "type": "DefenderHunt",
                "owner": "external",
                "subject": f"ตรวจค้นย้อนหลังฝั่งเหยื่อ (NetFlow / Firewall Log / EDR / PCAP) เพื่อหาการสื่อสารกับ {task_target_resolved or 'เป้าหมายภายนอก'}",
                "remediation_hint": "หลักฐานยืนยันสถานะ C2 อยู่ที่ log ฝั่งเครือข่ายภายใน/เหยื่อ (ไม่ใช่การเข้าไปแก้เครื่องผู้โจมตี)",
            },
            {
                "fix_group_key": "def:external-coord",
                "type": "ExternalCoordination",
                "owner": "external",
                "subject": "ประสานผู้ให้บริการโฮสติ้ง/ASN (Abuse Takedown) และแชร์ตัวบ่งชี้ภายใต้ชั้นความลับ TLP:AMBER",
                "remediation_hint": "เก็บ SSH host key (`ssh-keyscan`) เพื่อเชื่อมโยงโครงสร้างพื้นฐานที่เกี่ยวข้อง และแจ้งผู้ให้บริการโฮสต์ตรวจสอบการละเมิดข้อกำหนด",
            },
        ]
    else:
        filtered_cve_ids = {str(fc.get("cve") or "").upper() for fc in filtered_cves}
        for fg in raw_fix_groups:
            if not isinstance(fg, dict):
                continue
            if fg.get("owner") == "external" or fg.get("type") == "ExternalThreatInfra":
                continue
            fg_cves = [str(c).upper() for c in (fg.get("cves") or [])]
            if fg.get("type") == "OpenSourceLib" and fg_cves and all(c in filtered_cve_ids for c in fg_cves):
                continue
            eff_fix_groups.append(fg)

    all_cwes = sorted(
        {c for fm in finding_mappings if fm.get("evidence_status") == "confirmed" for c in (fm.get("cwes") or [])}
        | {str(c.get("cwe")) for c in cve_intel if c.get("cwe") and c.get("evidence_status") == "confirmed"}
    )
    all_owasp = sorted({str(fm.get("owasp")) for fm in finding_mappings if fm.get("owasp") and fm.get("evidence_status") == "confirmed"})
    all_mitre = sorted(
        {m for fm in finding_mappings for m in (fm.get("mitre_attack") or [])}
        | {m for c in cve_intel if c.get("evidence_status") == "confirmed" for m in (c.get("mitre_techniques") or [])}
    )
    all_mitre_detailed: list[dict[str, str]] = []
    seen_md: set[str] = set()
    for fm in finding_mappings:
        for md in (fm.get("mitre_detailed") or []):
            tkey = str(md.get("technique") or "")
            if tkey and tkey not in seen_md:
                seen_md.add(tkey)
                all_mitre_detailed.append(md)

    standards_mapping = {
        "assessment_mode": eff_assessment_mode,
        "assessment_mode_source": mode_info["assessment_mode_source"],
        "assessment_mode_reason": mode_info["assessment_mode_reason"],
        "target_ownership": target_ownership,
        "target_stack_profile": target_profile,
        "active_finding_count": len(finding_mappings),
        "suppressed_noise_count": len(suppressed_noise),
        "cve_count": len(cve_intel),
        "confirmed_cve_count": sum(1 for c in cve_intel if c.get("evidence_status") == "confirmed"),
        "candidate_cve_count": sum(1 for c in cve_intel if c.get("evidence_status") == "inconclusive"),
        "notobserved_cve_count": sum(1 for c in cve_intel if c.get("evidence_status") == "notobserved"),
        "notconfirmed_cve_count": sum(1 for c in filtered_cves if c.get("evidence_status") == "notconfirmed"),
        "threat_context_cves": threat_context_cves,
        "filtered_cve_count": len(filtered_cves),
        "filtered_cves": filtered_cves[:30],
        "kev_count": sum(1 for c in cve_intel if c.get("in_cisa_kev")),
        "cwe_count": len(all_cwes),
        "owasp_count": len(all_owasp),
        "mitre_count": len(all_mitre),
        "cwes": all_cwes,
        "owasp_categories": all_owasp,
        "mitre_techniques": all_mitre,
        "mitre_detailed": all_mitre_detailed,
        "analyst_artifact_mitre": analyst_artifact_mitre_all,
        "asset_counts": asset_counts,
        "quality_gate": quality_gate,
        "software_cves": software_cves,
        "cve_intel": cve_intel,
        "findings": finding_mappings,
        "recon_facts": recon_facts_view,
    }

    result_dossier = {
        "task_id": resolved_tid,
        "task_title": task_title_resolved,
        "task_target": task_target_resolved,
        "task_state": str(briefing.get("task_status") or briefing.get("task_state") or ""),
        "assessment_mode": eff_assessment_mode,
        "assessment_mode_source": mode_info["assessment_mode_source"],
        "assessment_mode_reason": mode_info["assessment_mode_reason"],
        "target_ownership": target_ownership,
        "target_stack_profile": target_profile,
        "workspace_path": resolved_ws,
        "explicit_workspace_path": bool((workspace_path or "").strip()),
        "briefing_markdown": clean_briefing_md[:6000],
        "goals": goals if isinstance(goals, list) else [],
        "assets": assets if isinstance(assets, list) else [],
        "findings": detailed_findings,
        "suppressed_noise": suppressed_noise,
        "correlation": correlation,
        "fix_groups": eff_fix_groups,
        "quality_gate": quality_gate,
        "cve_intel": cve_intel,
        "threat_context_cves": threat_context_cves,
        "filtered_cves": filtered_cves[:30],
        "software_cves": software_cves,
        "standards_mapping": standards_mapping,
        "compliance_checklist": compliance_summary,
        "facts": expanded_facts[:40],
        "chat_history": chat_hist,
        "workspace_snapshot": ws_snapshot,
        "evidence_images": evidence_images,
        "evidence_screenshots": evidence_screenshots,
        "extra_notes": (extra_notes or "").strip(),
    }

    if resolved_tid > 0:
        with _DOSSIER_CACHE_LOCK:
            _DOSSIER_MEM_CACHE[cache_key] = (time.monotonic(), result_dossier)
            if resolved_tid != norm_tid:
                _DOSSIER_MEM_CACHE[(resolved_tid, norm_ws, norm_notes, norm_mode)] = (time.monotonic(), result_dossier)
        if not norm_ws and not norm_notes and norm_mode == "auto":
            try:
                tdir = REPORTS_OUT_DIR / f"task_{resolved_tid}"
                tdir.mkdir(parents=True, exist_ok=True)
                (tdir / "_dossier_cache.json").write_text(
                    json.dumps(result_dossier, ensure_ascii=False), encoding="utf-8"
                )
            except OSError:
                pass

    return result_dossier


def get_task_standards_mapping(task_id: int, force_refresh: bool = False) -> dict[str, Any]:
    """Fast live endpoint returning full CVE / Tech-to-CVE / CWE / OWASP / MITRE ATT&CK / EPSS / KEV mapping for a task."""
    if task_id <= 0:
        return {"ok": False, "error": "task_id is required"}
    dossier = harvest_task_dossier(task_id=task_id, force_refresh=force_refresh, ttl_sec=90.0)
    sm = dossier.get("standards_mapping") or {}
    return {
        "ok": True,
        "task_id": dossier.get("task_id") or task_id,
        "task_title": dossier.get("task_title") or "",
        "task_target": dossier.get("task_target") or "",
        "assessment_mode": dossier.get("assessment_mode") or "own_asset",
        "target_ownership": dossier.get("target_ownership") or "own",
        **sm,
    }


def _strip_internal_briefing_lines(text: str) -> str:
    """Remove internal platform banners/IDs and cross-task playbook memory from briefing context before feeding to report-writing LLM."""
    cleaned = _strip_playbook_memory_section(text)
    lines = []
    for ln in cleaned.splitlines():
        if re.match(r"^\s*\[ACTIVE SHARED ARTEX WORKSPACE CONTEXT\]", ln, re.IGNORECASE):
            continue
        if re.match(r"^\s*-\s*Active Mission:\s*ARTEX\b", ln, re.IGNORECASE):
            continue
        ln = re.sub(r"\bARTEX\s+Task\s*#\d+\b", "การตรวจสอบครั้งนี้", ln, flags=re.IGNORECASE)
        lines.append(ln)
    return "\n".join(lines).strip()


def _format_dossier_for_prompt(dossier: dict[str, Any]) -> str:
    target_val = dossier.get("task_target") or "(ตามไฟล์/โฟลเดอร์ที่แนบ)"
    amode = str(dossier.get("assessment_mode") or "own_asset")
    ownership = str(dossier.get("target_ownership") or "own")
    tstack = dossier.get("target_stack_profile") or {}
    mode_label = (
        "Attacker Infrastructure Assessment (เชิงรับ ไม่มีการโจมตีกลับ — เครื่องเป้าหมายเป็นโครงสร้างพื้นฐานภายนอก ไม่ใช่ทรัพย์สินขององค์กร ห้ามแนะนำให้แพตช์หรือแก้คอนฟิกบนเครื่องเป้าหมาย!)"
        if amode == "attacker_infra"
        else ("Web Application / API Security Assessment (Own Asset)" if amode == "webapp" else "Own Asset / Internal Evidence Assessment")
    )
    parts = [
        f"Primary Assessment Target: {target_val}",
        f"Assessment Mode: {amode} ({mode_label})",
        f"Target Ownership: {ownership}",
        f"Observed Target OS / Stack Profile: {json.dumps(tstack, ensure_ascii=False)}",
        f"Assessment Context / Subject: {re.sub(r'\\bARTEX\\s+Task\\s*#\\d+\\b', '', str(dossier.get('task_title') or target_val), flags=re.IGNORECASE).strip()}",
    ]
    if dossier.get("workspace_path"):
        parts.append(f"Evidence Files Folder: {dossier['workspace_path']}")
    if dossier.get("extra_notes"):
        parts.append(f"Incident Notification / Referral Email / Case Background (ใช้อ้างอิงเป็นเรื่องราวหลักในหัวข้อที่มาและขอบเขต): {dossier['extra_notes']}")
    if dossier.get("evidence_screenshots"):
        clean_shots = _dedupe_evidence_screenshots(dossier["evidence_screenshots"])
        if clean_shots:
            shot_lines = [
                f"- file: {s.get('name')} (rel: {s.get('rel_path')}) | URL: {s.get('url')} | Caption: {s.get('caption') or s.get('title') or '-'}"
                for s in clean_shots[:10]
            ]
            parts.append(
                "=== EVIDENCE IMAGE MANIFEST (เฉพาะภาพหน้าจอหลักฐานจริงที่ไม่ซ้ำ — วางแต่ละภาพไม่เกิน 1 ครั้งในจุดที่ตรงประเด็นที่สุด) ===\n"
                "วางด้วย block `{\"type\": \"pull_image\", \"file\": \"<ชื่อไฟล์.png>\", \"caption\": \"<คำอธิบายภาษาไทย>\"}`:\n"
                + "\n".join(shot_lines)
            )
    elif dossier.get("evidence_images"):
        parts.append(f"Available Evidence Screenshots in evidence/: {', '.join(dossier['evidence_images'])}")
    else:
        parts.append(
            "=== EVIDENCE SCREENSHOTS: NONE (0 files) ===\n"
            "ภารกิจนี้ไม่มีไฟล์ภาพหน้าจอหลักฐาน ห้ามสร้าง block `pull_image` หรือ `placeholder` และห้ามเขียนว่า '[ พื้นที่สำหรับแนบภาพหน้าจอ ]' เด็ดขาด ให้ใช้ `code_card` หรือ `table` แสดงหลักฐาน CLI/แบนเนอร์แทน"
        )

    if dossier.get("quality_gate"):
        qg_clean = json.dumps(dossier["quality_gate"], ensure_ascii=False, indent=2)[:1800]
        qg_clean = re.sub(r"\bTestOnly\b", "การตรวจสอบเพิ่มเติมเชิงลึก", qg_clean, flags=re.IGNORECASE)
        parts.append("\n=== SCOPE COVERAGE & UNTESTED ASSETS CHECK (ห้ามเอ่ยคำว่า Control Plane หรือ TestOnly ในรายงาน ให้เขียนเป็นรายการที่ยังไม่ได้ทดสอบเชิงลึก) ===\n" + qg_clean)

    if dossier.get("correlation"):
        parts.append("\n=== CROSS-RUN ISSUE CORRELATION DELTA (NEW / OPEN / REOPENED / FIXED / NOISE) ===\n" + json.dumps(dossier["correlation"], ensure_ascii=False, indent=2))

    if dossier.get("fix_groups"):
        fg_hdr = (
            "\n=== DEFENDER-OWNED REMEDIATION ACTIONS (สำหรับโครงสร้างพื้นฐานผู้โจมตี — ดำเนินการฝั่งองค์กร/เครือข่ายเราเท่านั้น ห้ามแนะนำให้แพตช์เครื่องเป้าหมาย!) ===\n"
            if amode == "attacker_infra"
            else "\n=== ROOT-CAUSE FIXGROUPS (แก้ 1 จุด ปิดได้หลายช่องโหว่ — ต้องระบุในส่วนแผนแก้ไข) ===\n"
        )
        parts.append(fg_hdr + json.dumps(dossier["fix_groups"][:15], ensure_ascii=False, indent=2)[:4000])

    if dossier.get("cve_intel"):
        parts.append(
            "\n=== HOST CVE INTELLIGENCE (แยกตามสถานะหลักฐาน 4 ระดับ: confirmed / inconclusive / notobserved / notconfirmed — ห้ามยกระดับ candidate หรือ inconclusive เป็น 'ยืนยันแล้ว'!) ===\n"
            + json.dumps(dossier["cve_intel"], ensure_ascii=False, indent=2)[:4500]
        )

    if dossier.get("threat_context_cves"):
        parts.append(
            "\n=== THREAT CONTEXT / ATTACKER TTP CVEs (ไม่ใช่ช่องโหว่บนเครื่องเป้าหมาย! เป็นเพียงช่องโหว่ที่ผู้โจมตีอาจใช้โจมตีเหยื่ออื่นตามข้อมูลแจ้งเหตุ — ห้ามใส่ในตารางช่องโหว่ของเป้าหมายและห้ามแนะนำให้แพตช์บน IP เป้าหมาย!) ===\n"
            + json.dumps(dossier["threat_context_cves"], ensure_ascii=False, indent=2)[:2500]
        )

    if dossier.get("filtered_cves"):
        parts.append(
            "\n=== DISPROVEN / OS-MISMATCH / ALREADY-FIXED CVEs (สถานะ notconfirmed — ห้ามระบุว่ายืนยันแล้วหรือโจมตีได้บนเป้าหมายนี้) ===\n"
            + json.dumps(dossier["filtered_cves"][:12], ensure_ascii=False, indent=2)[:2500]
        )

    if dossier.get("compliance_checklist"):
        cc = dossier["compliance_checklist"]
        prog = cc.get("progress") or {}
        cc_lines = [
            f"Standard: {cc.get('template_name')} ({cc.get('template_id')})",
            f"Progress: {prog.get('completed', 0)}/{prog.get('total', 0)} ({prog.get('percent', 0)}%) — Pass: {prog.get('pass', 0)} | Issues: {prog.get('issues', 0)} | N/A: {prog.get('na', 0)} | Remaining: {prog.get('not_started', 0)}",
        ]
        for iss in (cc.get("issues") or [])[:20]:
            cc_lines.append(
                f"  * [{iss.get('id')}] ({iss.get('category')}) {iss.get('name')} | Target: {iss.get('affected_target') or '-'} | Likelihood: {iss.get('likelihood') or '-'} | Impact: {iss.get('impact') or '-'} | Risk: {iss.get('risk') or '-'} | Notes: {str(iss.get('notes') or '')[:240]}"
            )
        parts.append("\n=== COMPLIANCE CHECKLIST & OTG RISK MATRIX (อ้างอิง Test ID เช่น WSTG-* และระดับความเสี่ยงตามตารางนี้) ===\n" + "\n".join(cc_lines))

    if dossier.get("software_cves"):
        parts.append("\n=== AUTO-DISCOVERED SOFTWARE VERSION -> CVE MAPPING (จาก cve-mcp NVD Lookup) ===\n" + json.dumps(dossier["software_cves"], ensure_ascii=False, indent=2)[:2500])

    sm = dossier.get("standards_mapping") or {}
    if sm.get("findings"):
        parts.append(
            "\n=== VULNERABILITY STANDARDS & TARGET-BEHAVIOR MITRE MAPPING (ใส่เฉพาะรหัส CVE/CWE/OWASP/MITRE ที่มีสถานะ confirmed และเป็นพฤติกรรมของเป้าหมายจริงเท่านั้น ห้ามใส่ T1040/T1557 จาก proxy ฝั่งผู้วิเคราะห์ และหากไม่มีช่องโหว่ที่ยืนยันได้ให้ระบุว่า 'ไม่พบช่องโหว่ที่ยืนยันได้') ===\n"
            + json.dumps(sm["findings"], ensure_ascii=False, indent=2)[:4500]
        )
    if sm.get("mitre_detailed"):
        parts.append(
            "\n=== TARGET-BEHAVIOR MITRE ATT&CK MATRIX (เฉพาะพฤติกรรมของเป้าหมายพร้อมระดับความเชื่อมั่นและหลักฐาน) ===\n"
            + json.dumps(sm["mitre_detailed"], ensure_ascii=False, indent=2)[:2500]
        )
    if sm.get("analyst_artifact_mitre"):
        parts.append(
            "\n=== ANALYST-SIDE MEASUREMENT ARTIFACTS (ห้ามนำไปใส่เป็น MITRE ATT&CK หรือความเสี่ยงของเป้าหมาย! ให้ระบุเฉพาะในหัวข้อข้อจำกัดของการวิเคราะห์) ===\n"
            + json.dumps(sm["analyst_artifact_mitre"], ensure_ascii=False)
        )

    if dossier.get("suppressed_noise"):
        parts.append(
            f"\n=== SUPPRESSED NOISE / FALSE POSITIVES ({len(dossier['suppressed_noise'])} items — ห้ามนำไปนับรวมในช่องโหว่ที่ยังเปิดอยู่ ให้กล่าวถึงเฉพาะเป็นหมายเหตุการคัดกรอง) ===\n"
            + json.dumps([{"id": x.get("id"), "name": x.get("name"), "fingerprint": x.get("fingerprint"), "note": x.get("triage_note")} for x in dossier["suppressed_noise"][:10]], ensure_ascii=False)
        )

    if dossier.get("briefing_markdown"):
        clean_brief = _strip_internal_briefing_lines(dossier["briefing_markdown"])
        if clean_brief:
            parts.append("\n=== CASE BACKGROUND & OPERATIONAL REQUEST ===\n" + clean_brief)

    if dossier.get("goals"):
        parts.append("\n=== MISSION GOALS ===\n" + json.dumps(dossier["goals"][:15], ensure_ascii=False, indent=2)[:2500])

    if dossier.get("assets"):
        parts.append("\n=== DISCOVERED ASSETS ===\n" + json.dumps(dossier["assets"][:35], ensure_ascii=False, indent=2)[:3500])

    if dossier.get("findings"):
        parts.append("\n=== CONFIRMED & RECORDED FINDINGS (WITH EVIDENCE) ===\n" + json.dumps(dossier["findings"], ensure_ascii=False, indent=2)[:9000])

    if dossier.get("facts"):
        parts.append("\n=== TECHNICAL FACTS & OBSERVATIONS ===\n" + json.dumps(dossier["facts"][:30], ensure_ascii=False, indent=2)[:5500])

    ws = dossier.get("workspace_snapshot") or {}
    code_intel = dossier.get("_code_forensics")
    if code_intel is None and dossier.get("workspace_path"):
        try:
            from reporting import code_forensics as _cf
            code_intel = _cf.analyze_workspace_codebase(_resolve_host_workspace_path(str(dossier["workspace_path"])))
            dossier["_code_forensics"] = code_intel
        except Exception:
            code_intel = {}

    codebase_relevant = False
    if code_intel:
        try:
            from reporting import code_forensics as _cf
            codebase_relevant = _cf.is_codebase_relevant_to_task(dossier, code_intel)
        except Exception:
            codebase_relevant = bool(ws.get("files"))
    dossier["_codebase_relevant"] = codebase_relevant

    if codebase_relevant and code_intel:
        ext_targets = []
        if dossier.get("task_target"):
            ext_targets.append(str(dossier["task_target"]))
        for a in (dossier.get("assets") or [])[:25]:
            av = str(a.get("value") or a.get("name") or "")
            if av and not av.startswith(("10.", "192.168.", "127.")) and av not in ext_targets:
                ext_targets.append(av)

        forensic_digest = {
            "total_scripts": code_intel.get("total_scripts"),
            "total_lines": code_intel.get("total_lines"),
            "accounts_discovered_in_code": code_intel.get("accounts"),
            "credential_reuse_exact_counts": code_intel.get("credential_reuse"),
            "private_internal_ips_in_code": code_intel.get("internal_ips"),
            "public_ips_in_code": code_intel.get("public_ips_in_code"),
            "urls_in_code": code_intel.get("urls_in_code"),
            "scanned_internal_subnets": code_intel.get("scanned_subnets"),
            "staging_and_sensitive_file_paths": code_intel.get("staging_and_sensitive_paths"),
            "exfil_output_markers": code_intel.get("output_markers"),
            "apis_and_commands_in_code": code_intel.get("apis_and_commands"),
            "search_regexes_in_code": code_intel.get("search_regexes_in_code"),
            "grouped_scripts_by_function": code_intel.get("grouped_scripts"),
        }
        compact_scripts = [
            f"- {s['name']} ({s['lines']} lines, sha256={s['sha256']}) [{s['category']}]"
            + (f" ips={','.join(s['ips'][:4])}" if s.get("ips") else "")
            + f" -> {s['purpose']}"
            for s in (code_intel.get("scripts_inventory") or [])
        ]
        compact_cards = [
            {
                "file": c["file"],
                "title": c["title"],
                "source": c["source"],
                "caption_hint": c["caption_hint"],
                "lines": c["lines"],
            }
            for c in (code_intel.get("curated_code_cards") or [])
        ]
        # Insert high-priority Entity Boundary & Static Code Forensics near top of prompt so it is never truncated!
        forensics_block = (
            "\n=== ENTITY BOUNDARY & INFRASTRUCTURE SEPARATION (กติกาเหล็ก ห้ามเขียนปนกันเด็ดขาด!) ===\n"
            f"1) โครงสร้างพื้นฐานภายนอก / เป้าหมายสาธารณะที่ตรวจสอบออนไลน์จริง (External / Tested Public Targets): {', '.join(ext_targets[:12]) or 'ตามขอบเขตภารกิจ'}\n"
            "2) โครงสร้างพื้นฐานภายในหรือระบบที่ถูกอ้างอิงเฉพาะในซอร์สโค้ดหลักฐาน (Internal Private Hosts: RFC1918 10.x / 172.16-31.x / 192.168.x / 127.0.0.1)\n"
            "คำเตือนสำคัญ: ห้ามนำบริการ พาธไฟล์ หรือพอร์ตที่ปรากฏเฉพาะบนเครื่องภายในในซอร์สโค้ด ไปเขียนปนว่าเปิดให้บริการอยู่บน IP สาธารณะ/C2 ภายนอกเด็ดขาด!\n"
            "\n=== FULL-CORPUS STATIC CODE FORENSICS DIGEST (สกัดครบ 100% ทุกบรรทัดของทั้งชุดสคริปต์) ===\n"
            + json.dumps(forensic_digest, ensure_ascii=False)
            + f"\n\n=== COMPLETE SCRIPT INVENTORY ({len(compact_scripts)} files — ครบทุกไฟล์ 100% สำหรับสร้างตารางจัดกลุ่มสคริปต์โดยไม่ตกหล่น) ===\n"
            + "\n".join(compact_scripts)
            + "\n\n=== AUTHORITATIVE VERBATIM GROUNDED CODE CARDS (เวลาสร้าง `code_card` ของไฟล์สคริปต์ ต้องใช้บรรทัดโค้ดและเลขบรรทัดจริงจากรายการนี้เท่านั้น ห้ามแต่งโค้ดจำลองเอง!) ===\n"
            + json.dumps(compact_cards, ensure_ascii=False)
        )
        parts.insert(min(5, len(parts)), forensics_block)
    elif ws.get("files") and not dossier.get("task_target"):
        ws_files = ws["files"]
        compact_index = [
            f"- {f.get('path')} ({f.get('lines') or f.get('size_bytes')} {'lines' if f.get('lines') else 'bytes'}, sha256={f.get('sha256_prefix')}…)"
            for f in ws_files
        ]
        parts.append(
            f"\n=== SHARED WORKSPACE FILE INVENTORY ({ws.get('path')}, total {len(ws_files)} files) ===\n"
            + "\n".join(compact_index[:80])
        )

    ch = dossier.get("chat_history")
    if ch:
        parts.append("\n=== RECENT OPERATOR & AGENT CONVERSATION ===\n" + json.dumps(ch, ensure_ascii=False, indent=2)[:4500])

    return "\n".join(parts)


# ── LLM Caller & Section-by-Section Completeness Gate ────────────────────────

def _is_local_port_open(port: int, host: str = "127.0.0.1") -> bool:
    import socket
    try:
        with socket.create_connection((host, port), timeout=0.25):
            return True
    except Exception:
        return False


def _has_free_llama_slot(port: int, host: str = "127.0.0.1") -> bool:
    """Return True if local llama-server is listening AND has at least one idle slot."""
    if not _is_local_port_open(port, host):
        return False
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/slots", timeout=0.6) as r:
            slots = json.loads(r.read().decode("utf-8", errors="replace"))
        if isinstance(slots, list) and slots:
            return any(not bool(s.get("is_processing")) for s in slots if isinstance(s, dict))
        return True
    except Exception:
        return True


_AUX_MODEL_RE = re.compile(r"(?i)(^|[-_.\s/])(embed|embedding|rerank|whisper|tts|vision|summarizer)([-_.\s/]|$)")
_ARTEX_PROFILES_CACHE: dict[str, Any] = {"ts": 0.0, "rows": []}


def _is_auxiliary_model(alias: str = "", label: str = "", role: str = "") -> bool:
    r = (role or "").strip().lower()
    if r in ("vision", "summarizer", "embedding", "rerank", "audio", "tts"):
        return True
    for text in (alias, label):
        if text and _AUX_MODEL_RE.search(text):
            return True
    return False


def _rewrite_host_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if not url:
        return ""
    url = re.sub(r"^(https?://)litellm(?=[:/]|$)", r"\g<1>127.0.0.1", url, flags=re.IGNORECASE)
    url = re.sub(r"^(https?://)(host\.docker\.internal|host\.containers\.internal)(?=[:/]|$)", r"\g<1>127.0.0.1", url, flags=re.IGNORECASE)
    return url


def _is_litellm_base_url(raw_url: str) -> bool:
    u = _rewrite_host_url(raw_url).lower()
    return u.startswith("http://127.0.0.1:4000") or u.startswith("http://localhost:4000")


def _find_artex_db_container() -> str:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return ""
    try:
        out = subprocess.check_output(
            [docker_bin, "ps", "--filter", "name=artex-db", "--format", "{{.Names}}"],
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).decode("utf-8", errors="replace").strip().splitlines()
        return out[0].strip() if out else ""
    except Exception:
        return ""


def _load_artex_llm_profiles(include_keys: bool = False, profile_id: Optional[int] = None) -> list[dict[str, Any]]:
    """Dynamically load LLM profiles from ARTEX Postgres (zero hardcoding)."""
    now = time.time()
    if not include_keys and profile_id is None and (now - float(_ARTEX_PROFILES_CACHE["ts"])) < 5.0:
        return list(_ARTEX_PROFILES_CACHE["rows"])

    container = _find_artex_db_container()
    if not container:
        return []
    pg_user = os.environ.get("ARTEX_PG_USER") or "artex"
    pg_db = os.environ.get("ARTEX_PG_DB") or "artex"

    cols = (
        "'id', id, 'name', COALESCE(name,''), 'format', COALESCE(format,'openai'), "
        "'model', COALESCE(model,''), 'base_url', COALESCE(base_url,''), "
        "'is_default', COALESCE(is_default,false), "
        "'skip_ssl_verify', COALESCE(skip_ssl_verify,false), "
        "'has_key', (COALESCE(api_key,'') <> '')"
    )
    if include_keys:
        cols += ", 'api_key', COALESCE(api_key,'')"
    where = f"WHERE id = {int(profile_id)}" if profile_id is not None else ""
    sql = f"SELECT COALESCE(json_agg(json_build_object({cols}) ORDER BY is_default DESC, id DESC), '[]'::json) FROM llm_profiles {where};"

    try:
        raw = subprocess.check_output(
            [shutil.which("docker") or "docker", "exec", container, "psql", "-U", pg_user, "-d", pg_db, "-t", "-A", "-c", sql],
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).decode("utf-8", errors="replace").strip()
        rows = json.loads(raw) if raw else []
        if not isinstance(rows, list):
            rows = []
    except Exception:
        rows = []

    if not include_keys and profile_id is None:
        _ARTEX_PROFILES_CACHE["ts"] = now
        _ARTEX_PROFILES_CACHE["rows"] = rows
    return rows


def list_report_models() -> dict[str, Any]:
    """Unified, dynamic model list for Report Studio (ARTEX profiles + LiteLLM cloud + Local slots)."""
    import model_studio

    opts: list[dict[str, Any]] = []
    seen_aliases: set[str] = set()
    known_litellm_models: set[str] = set()
    known_local_ports: set[int] = set()

    state = {}
    try:
        state = model_studio.get_full_state() or {}
    except Exception:
        state = {}

    cloud_list = state.get("cloud_models") or []
    slot_list = state.get("slots") or []

    for cm in cloud_list:
        for k in (cm.get("id"), cm.get("alias"), *(cm.get("aliases") or [])):
            if k:
                known_litellm_models.add(str(k).strip().lower())
    for sl in slot_list:
        p = int(sl.get("port") or 0)
        if p > 0:
            known_local_ports.add(p)
        for k in (sl.get("id"), sl.get("alias"), sl.get("target_alias"), *(sl.get("aliases") or [])):
            if k:
                known_litellm_models.add(str(k).strip().lower())

    # 1) ARTEX External / Custom Profiles (e.g. OP_Darkfrost on http://10.255.250.125:8443/v1)
    for prof in _load_artex_llm_profiles(include_keys=False):
        pid = int(prof.get("id") or 0)
        pname = str(prof.get("name") or f"Profile #{pid}").strip()
        pmodel = str(prof.get("model") or "").strip()
        pbase = str(prof.get("base_url") or "").strip()
        pfmt = str(prof.get("format") or "openai").strip().lower()
        is_def = bool(prof.get("is_default"))
        has_key = bool(prof.get("has_key")) or pfmt == "ollama"
        if not pid or not pmodel:
            continue
        if _is_auxiliary_model(pmodel, pname):
            continue
        # Skip profiles that merely alias an already-discovered LiteLLM route or local slot
        if _is_litellm_base_url(pbase) and pmodel.lower() in known_litellm_models:
            continue
        parsed_port = None
        try:
            parsed_port = urllib.parse.urlparse(_rewrite_host_url(pbase)).port
        except Exception:
            parsed_port = None
        if parsed_port and parsed_port in known_local_ports and _rewrite_host_url(pbase).startswith("http://127.0.0.1"):
            continue

        alias = f"profile:{pid}"
        if alias in seen_aliases:
            continue
        seen_aliases.add(alias)
        status_tag = "Active" if is_def else ("Ready" if has_key else "No Key")
        opts.append({
            "alias": alias,
            "label": pname,
            "group": "profile",
            "ready": has_key,
            "is_default": is_def,
            "meta": f"{pmodel} · {status_tag}",
        })

    # 2) LiteLLM Cloud Routes (from node-config.json / Model Studio)
    for cm in cloud_list:
        if cm.get("enabled") is False:
            continue
        alias = str(cm.get("alias") or cm.get("id") or "").strip()
        label = str(cm.get("label") or alias).strip()
        if not alias or alias in seen_aliases or _is_auxiliary_model(alias, label):
            continue
        seen_aliases.add(alias)
        has_key = cm.get("has_key") is not False
        opts.append({
            "alias": alias,
            "label": label,
            "group": "cloud",
            "ready": has_key,
            "is_default": False,
            "meta": "Cloud · Ready" if has_key else "Cloud · No Key",
        })

    # 3) Local GGUF Slots (from Model Studio)
    for sl in slot_list:
        if sl.get("enabled") is False:
            continue
        alias = str(sl.get("alias") or sl.get("id") or "").strip()
        label = str(sl.get("label") or alias).strip()
        role = str(sl.get("role") or "")
        if not alias or alias in seen_aliases or _is_auxiliary_model(alias, label, role):
            continue
        seen_aliases.add(alias)
        live = sl.get("live") or {}
        live_status = str(live.get("status") or "stopped").lower()
        running = live_status in ("running", "loading")
        port = f":{sl.get('port')}" if sl.get("port") else "Local"
        opts.append({
            "alias": alias,
            "label": label,
            "group": "local",
            "ready": running,
            "is_default": False,
            "meta": f"{port} · {'Running' if running else 'Stopped'}",
        })

    return {"ok": True, "models": opts}


def _resolve_report_endpoints(model: str) -> list[dict[str, Any]]:
    """Resolve real HTTP endpoint(s) dynamically for any selected model — ZERO hardcoded model names or ports."""
    import model_studio

    chosen = (model or "").strip()
    chosen_low = chosen.lower()
    endpoints: list[dict[str, Any]] = []
    seen_ep: set[tuple[str, str]] = set()

    def _add(url: str, key: str, target_model: str, fmt: str = "openai", disable_think: bool = True, skip_ssl: bool = False):
        u = _rewrite_host_url(url).rstrip("/")
        if not u:
            return
        if fmt == "anthropic":
            if not u.endswith("/v1/messages") and not u.endswith("/messages"):
                u = u + ("/messages" if u.endswith("/v1") else "/v1/messages")
        else:
            if not u.endswith("/chat/completions"):
                u = u + ("/chat/completions" if u.endswith("/v1") else "/v1/chat/completions")
        sig = (u, target_model)
        if sig in seen_ep:
            return
        seen_ep.add(sig)
        endpoints.append({
            "url": u,
            "key": key,
            "model": target_model,
            "format": fmt,
            "disable_think": disable_think,
            "skip_ssl": skip_ssl,
        })

    # 1) Explicit ARTEX profile (`profile:<id>`) or matching external profile by name/model
    matched_profile: Optional[dict[str, Any]] = None
    if chosen_low.startswith("profile:") and chosen_low[8:].isdigit():
        rows = _load_artex_llm_profiles(include_keys=True, profile_id=int(chosen_low[8:]))
        if rows:
            matched_profile = rows[0]
    elif chosen:
        for p in _load_artex_llm_profiles(include_keys=True):
            pname = str(p.get("name") or "").strip().lower()
            pmodel = str(p.get("model") or "").strip().lower()
            pbase = str(p.get("base_url") or "").strip()
            if (chosen_low == pname or chosen_low == pmodel) and pbase and not _is_litellm_base_url(pbase):
                matched_profile = p
                break

    if matched_profile:
        pfmt = str(matched_profile.get("format") or "openai").strip().lower()
        pbase = str(matched_profile.get("base_url") or "").strip()
        if not pbase:
            pbase = "https://api.anthropic.com" if pfmt == "anthropic" else (
                "http://127.0.0.1:11434/v1" if pfmt == "ollama" else "https://api.openai.com/v1"
            )
        pmodel = str(matched_profile.get("model") or chosen).strip()
        pkey = str(matched_profile.get("api_key") or "").strip() or ("sk-local" if pfmt == "ollama" else "")
        pskip = bool(matched_profile.get("skip_ssl_verify"))
        strict_vendor = any(h in pbase.lower() for h in ("api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com"))
        _add(pbase, pkey, pmodel, fmt=pfmt, disable_think=(not strict_vendor and pfmt != "anthropic"), skip_ssl=pskip)
        return endpoints

    # Load live Model Studio config dynamically
    slots: list[dict[str, Any]] = []
    cloud_models: list[dict[str, Any]] = []
    try:
        st = model_studio.get_full_state() or {}
        slots = st.get("slots") or []
        cloud_models = st.get("cloud_models") or []
    except Exception:
        pass

    p4000 = _is_local_port_open(4000)

    # 2) Match a configured LiteLLM cloud model dynamically
    matched_cloud = None
    for cm in cloud_models:
        if cm.get("enabled") is False:
            continue
        names = {str(x).strip().lower() for x in (cm.get("id"), cm.get("alias"), *(cm.get("aliases") or [])) if x}
        if chosen_low in names:
            matched_cloud = cm
            break

    if matched_cloud:
        if p4000:
            _add("http://127.0.0.1:4000/v1", "sk-local-cybertiel-master-key", str(matched_cloud.get("alias") or chosen), disable_think=True)
        # Also allow direct api_base fallback if LiteLLM :4000 is down
        raw_base = str(matched_cloud.get("api_base") or "").strip()
        if raw_base and not p4000:
            env_name = str(matched_cloud.get("api_key_env") or "").strip()
            direct_key = os.environ.get(env_name, "") if env_name else ""
            raw_target = str(matched_cloud.get("target_model") or chosen)
            for pfx in ("openai/", "hosted_vllm/"):
                if raw_target.startswith(pfx):
                    raw_target = raw_target[len(pfx):]
            _add(raw_base, direct_key, raw_target, disable_think=True, skip_ssl=(matched_cloud.get("ssl_verify") is False))
        return endpoints

    # 3) Match a configured Local GGUF slot dynamically (using its ACTUAL configured port!)
    matched_slot = None
    for sl in slots:
        if sl.get("enabled") is False:
            continue
        names = {str(x).strip().lower() for x in (sl.get("id"), sl.get("alias"), sl.get("target_alias"), *(sl.get("aliases") or [])) if x}
        if chosen_low in names:
            matched_slot = sl
            break

    if matched_slot:
        port = int(matched_slot.get("port") or 0)
        target_name = str(matched_slot.get("target_alias") or matched_slot.get("alias") or chosen)
        if port > 0 and _is_local_port_open(port):
            _add(f"http://127.0.0.1:{port}/v1", "sk-local", target_name, disable_think=True)
        if p4000:
            _add("http://127.0.0.1:4000/v1", "sk-local-cybertiel-master-key", str(matched_slot.get("alias") or chosen), disable_think=True)
        return endpoints

    # 4) Generic fallback: route through LiteLLM :4000 first, then any active ARTEX profile or running local slot
    if p4000 and chosen:
        _add("http://127.0.0.1:4000/v1", "sk-local-cybertiel-master-key", chosen, disable_think=True)
    for sl in slots:
        if sl.get("enabled") is False or _is_auxiliary_model(str(sl.get("alias") or ""), str(sl.get("label") or ""), str(sl.get("role") or "")):
            continue
        port = int(sl.get("port") or 0)
        if port > 0 and _is_local_port_open(port) and _has_free_llama_slot(port):
            _add(f"http://127.0.0.1:{port}/v1", "sk-local", str(sl.get("target_alias") or sl.get("alias") or "local"), disable_think=True)
    if not endpoints:
        for p in _load_artex_llm_profiles(include_keys=True):
            if p.get("is_default") and p.get("base_url"):
                pfmt = str(p.get("format") or "openai").strip().lower()
                _add(str(p.get("base_url")), str(p.get("api_key") or ""), str(p.get("model") or chosen), fmt=pfmt, disable_think=(pfmt != "anthropic"), skip_ssl=bool(p.get("skip_ssl_verify")))
                break
    return endpoints


def _normalize_thinking_mode(mode: Any) -> str:
    m = str(mode or "").strip().lower()
    if m in ("off", "none", "disabled", "false"):
        return "off"
    if m in ("model_default", "default", "auto", "on", "medium", "high"):
        return "model_default"
    return "low"


def _call_litellm_json(
    model: str,
    system_prompt: str,
    user_prompt: str,
    max_tokens: int = 4096,
    timeout: int = 150,
    thinking_mode: str = "low",
) -> str:
    chosen_model = (model or "").strip()
    eff_thinking = _normalize_thinking_mode(thinking_mode)
    endpoints = _resolve_report_endpoints(chosen_model)
    if not endpoints:
        raise RuntimeError(f"ไม่พบปลายทางที่พร้อมใช้งานสำหรับโมเดล '{chosen_model or 'default'}'")

    max_attempts = 2
    last_err = ""
    for ep in endpoints:
        url = ep["url"]
        key = ep["key"]
        target_m = ep["model"]
        fmt = ep.get("format") or "openai"
        skip_ssl = bool(ep.get("skip_ssl", False))
        lower_t = target_m.lower()
        is_reasoning = any(k in lower_t for k in ("inkling", "deepseek", "r1", "qwq", "dark-frost", "bonsai", "qwen3"))
        # When reasoning is enabled ("low" or "model_default"), reserve ample completion budget
        # and timeout so brief <think> reasoning + full structured JSON never truncate.
        if eff_thinking == "off":
            effective_max_tokens = max(max_tokens, 6144) if is_reasoning else max_tokens
            effective_timeout = timeout
        elif eff_thinking == "model_default":
            effective_max_tokens = max(max_tokens, 8192)
            effective_timeout = max(timeout, 240)
        else:
            effective_max_tokens = max(max_tokens, 8192)
            effective_timeout = max(timeout, 210)
        ssl_ctx = ssl._create_unverified_context() if (skip_ssl and url.lower().startswith("https://")) else None

        strip_think_kwargs = False
        for attempt in range(max_attempts):
            if fmt == "anthropic":
                payload: dict[str, Any] = {
                    "model": target_m,
                    "system": system_prompt,
                    "messages": [{"role": "user", "content": user_prompt}],
                    "temperature": 0.2,
                    "max_tokens": effective_max_tokens,
                }
                headers = {
                    "Content-Type": "application/json",
                    "x-api-key": key,
                    "anthropic-version": "2023-06-01",
                }
            else:
                payload = {
                    "model": target_m,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "temperature": 0.2,
                    "max_tokens": effective_max_tokens,
                }
                if not strip_think_kwargs:
                    if eff_thinking == "off":
                        # Include reasoning_effort="off" alongside enable_thinking=False so models
                        # launched with default --chat-template-kwargs '{"reasoning_effort":"low"}'
                        # (e.g. Dark-Frost-35B) do not raise a Jinja conflicting-thinking 500 error.
                        payload["chat_template_kwargs"] = {
                            "enable_thinking": False,
                            "reasoning_effort": "off",
                        }
                    elif eff_thinking == "low":
                        # Concise, high-accuracy reasoning without runaway token burn.
                        payload["chat_template_kwargs"] = {
                            "enable_thinking": True,
                            "reasoning_effort": "low",
                        }
                    # eff_thinking == "model_default" -> omit chat_template_kwargs so the
                    # server / Model Studio configured reasoning setting applies natively.
                headers = {"Content-Type": "application/json"}
                if key:
                    headers["Authorization"] = f"Bearer {key}"

            try:
                req = urllib.request.Request(
                    url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=effective_timeout, context=ssl_ctx) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                if fmt == "anthropic":
                    blocks = data.get("content") or []
                    txt = "".join(str(b.get("text") or "") for b in blocks if isinstance(b, dict) and b.get("type") == "text").strip()
                    if txt:
                        return txt
                    last_err = f"empty anthropic content: {str(data)[:180]}"
                else:
                    choices = data.get("choices") or []
                    if choices:
                        c0 = choices[0]
                        msg = c0.get("message") or {}
                        txt = str(msg.get("content") or "").strip()
                        if txt:
                            return txt
                        reasoning_txt = str(msg.get("reasoning_content") or "").strip()
                        if reasoning_txt and ('"blocks"' in reasoning_txt or '"sections"' in reasoning_txt):
                            return reasoning_txt
                        last_err = f"empty content (finish_reason={c0.get('finish_reason')}, reasoning_chars={len(reasoning_txt)})"
                    else:
                        last_err = f"empty choices: {str(data)[:180]}"
            except urllib.error.HTTPError as e:
                err_body = ""
                try:
                    err_body = e.read().decode("utf-8", errors="replace")[:320]
                except Exception:
                    pass
                last_err = f"{e}: {err_body}" if err_body else str(e)
                low_body = err_body.lower()
                if (
                    not strip_think_kwargs
                    and (
                        "enable_thinking" in low_body
                        or "reasoning_effort" in low_body
                        or "chat_template_kwargs" in low_body
                        or "conflicting thinking" in low_body
                    )
                ):
                    strip_think_kwargs = True
                    continue
            except Exception as e:
                last_err = str(e)
            if attempt + 1 < max_attempts:
                time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"ไม่สามารถเรียก LLM เพื่อเขียนรายงานได้ ({last_err or 'empty response'})")


def _salvage_truncated_blocks(raw: str) -> list[dict[str, Any]]:
    """Recover all complete block objects from a max_tokens-truncated JSON `{"blocks": [ {...}, {...` string."""
    idx = raw.find('"blocks"')
    arr_start = raw.find("[", idx if idx >= 0 else 0)
    if arr_start < 0:
        return []
    out: list[dict[str, Any]] = []
    pos = arr_start + 1
    n = len(raw)
    while pos < n:
        while pos < n and raw[pos] in " \t\r\n,":
            pos += 1
        if pos >= n or raw[pos] != "{":
            break
        depth = 0
        in_str = False
        esc = False
        i = pos
        while i < n:
            ch = raw[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        try:
                            obj = json.loads(raw[pos:i + 1])
                            if isinstance(obj, dict) and obj.get("type"):
                                out.append(obj)
                        except Exception:
                            pass
                        pos = i + 1
                        break
            i += 1
        else:
            break
    return out


def _extract_json_blocks(raw_text: str) -> list[dict[str, Any]]:
    cleaned = re.sub(r"<think>.*?</think>", "", raw_text or "", flags=re.S).strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\}|\[.*?\])\s*```", cleaned, re.S)
    candidates = []
    if fence:
        candidates.append(fence.group(1))
    obj_match = re.search(r"\{.*\}", cleaned, re.S)
    if obj_match:
        candidates.append(obj_match.group(0))
    arr_match = re.search(r"\[.*\]", cleaned, re.S)
    if arr_match:
        candidates.append(arr_match.group(0))

    for cand in candidates:
        try:
            parsed = json.loads(cand)
            if isinstance(parsed, dict) and isinstance(parsed.get("blocks"), list):
                return [b for b in parsed["blocks"] if isinstance(b, dict)]
            if isinstance(parsed, list):
                return [b for b in parsed if isinstance(b, dict)]
        except Exception:
            continue
    return _salvage_truncated_blocks(cleaned)


_KNOWN_CJK_REPLACEMENTS = {
    "ファイร์วอลล์": "ไฟร์วอลล์",
    "หลาย意图": "หลายวัตถุประสงค์",
    "意图": "วัตถุประสงค์",
    "候选": "Candidate",
    "确认": "ยืนยันแล้ว",
    "漏洞": "ช่องโหว่",
    "主机": "โฮสต์",
    "端口": "พอร์ต",
    "攻击者": "ผู้โจมตี",
    "服务器": "เซิร์ฟเวอร์",
    "防火墙": "ไฟร์วอลล์",
    "证据": "หลักฐาน",
    "可能": "อาจเป็นไปได้",
    "喜羊羊控制台": "Xiyangyang Console [zh-CN]",
    "喜羊羊": "Xiyangyang",
    "OSiint": "OSINT",
    "Osiint": "OSINT",
    "OpenSSW": "OpenSSH",
    "อักษรภาษาต่างประเทศ": "",
}
# Detect stray CJK/Katakana characters directly glued next to Thai characters OR standalone CJK runs
_THAI_GLUED_CJK_RE = re.compile(r"(?<=[\u0e00-\u0e7f])[\u3040-\u30ff\u4e00-\u9fff]+|[\u3040-\u30ff\u4e00-\u9fff]+(?=[\u0e00-\u0e7f])")
_STRAY_CJK_RUN_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff]+")
_INTERNAL_JARGON_PATTERNS = [
    (re.compile(r"ภายใต้ภารกิจ\s*(?:ARTEX\s+|Assessment\s+)?Task\s*#\d+", re.IGNORECASE), "ตามการแจ้งเหตุและขอบเขตการตรวจสอบ"),
    (re.compile(r"ภารกิจ\s*(?:ARTEX\s+|Assessment\s+)?Task\s*#\d+", re.IGNORECASE), "การตรวจสอบครั้งนี้"),
    (re.compile(r"\s*\(\s*(?:(?:ARTEX|Assessment)(?:\s+Task\s*#\d+)?|Task\s*#\d+)\s*\)", re.IGNORECASE), ""),
    (re.compile(r"\s*\(\s*Finding\s*(?:ID|#)?\s*:?\s*\d+\s*\)", re.IGNORECASE), ""),
    (re.compile(r"\s*\(\s*Control\s+Plane\s*\)", re.IGNORECASE), ""),
    (re.compile(r"\b(?:ARTEX|Assessment)\s+Task\s*#\d+\b", re.IGNORECASE), "การตรวจสอบครั้งนี้"),
    (re.compile(r"\bTask\s*#\d+\b", re.IGNORECASE), "การตรวจสอบครั้งนี้"),
    (re.compile(r"ในโหมด\s*TestOnly\b", re.IGNORECASE), "เพิ่มเติมเชิงลึก"),
    (re.compile(r"\bTestOnly\b", re.IGNORECASE), "การตรวจสอบเพิ่มเติมเชิงลึก"),
]

def _mask_secret_value(sec: str, mode: str = "partial") -> str:
    """Format a secret value according to redact_mode: 'partial' (default, e.g. Ae****23), 'full' (********), or 'none'."""
    s = str(sec or "").strip()
    if not s:
        return s
    m = str(mode or "partial").strip().lower()
    if m == "none":
        return s
    if m == "full":
        if s.startswith("glpat-"):
            return "glpat-********"
        if s.startswith(("ghp_", "github_pat_")):
            return s[:4] + "********"
        if s.startswith("AKIA"):
            return "AKIA****************"
        if s.startswith(("AIza", "sk-", "sk_live_", "xox")):
            return s[:6] + "********"
        return "********"
    # Default: partial redaction (head/tail visible so system owners verify exact leaked secret without full plaintext)
    if s.startswith("glpat-") and len(s) >= 12:
        body = s[6:]
        return f"glpat-{body[:2]}****{body[-2:]}"
    if s.startswith(("ghp_", "github_pat_", "AKIA", "AIza", "sk-", "sk_live_", "xox")) and len(s) >= 10:
        return f"{s[:6]}****{s[-3:]}"
    if len(s) <= 4:
        return "****"
    if len(s) <= 7:
        return f"{s[:1]}****{s[-1:]}"
    return f"{s[:2]}****{s[-2:]}"


def _collect_secret_registry(dossier: dict[str, Any] | None) -> list[str]:
    """Build exact-match secret registry from structured finding credentials + workspace code forensics."""
    d = dossier or {}
    found: set[str] = set()
    skip_low = {"password", "passwd", "secret", "token", "none", "null", "true", "false", "********", "****", "admin", "root"}
    for f in (d.get("findings") or []):
        if not isinstance(f, dict):
            continue
        for c in (f.get("discovered_credentials") or f.get("credentials") or []):
            if isinstance(c, dict):
                sv = str(c.get("secret") or c.get("password") or c.get("value") or "").strip()
                if len(sv) >= 4 and sv.lower() not in skip_low and "****" not in sv:
                    found.add(sv)
            elif isinstance(c, str) and len(c.strip()) >= 4 and c.strip().lower() not in skip_low:
                found.add(c.strip())
    ci = d.get("_code_forensics") or {}
    for sv in (ci.get("_corpus_secrets") or []):
        s = str(sv or "").strip()
        if len(s) >= 4 and s.lower() not in skip_low and "****" not in s:
            found.add(s)
    return sorted(found, key=len, reverse=True)


def _apply_secret_registry_to_blocks(blocks: list[dict[str, Any]], secret_registry: list[str], redact_mode: str = "partial") -> list[dict[str, Any]]:
    """Deterministic exact-match redaction across EVERY block field using the task's structured credential registry."""
    m = str(redact_mode or "partial").strip().lower()
    if m == "none" or not secret_registry:
        return blocks

    def _scrub_str(s: str) -> str:
        out = s
        for sec in secret_registry:
            if sec in out:
                out = out.replace(sec, _mask_secret_value(sec, mode=m))
        return out

    def _walk(v: Any) -> Any:
        if isinstance(v, str):
            return _scrub_str(v)
        if isinstance(v, list):
            return [_walk(x) for x in v]
        if isinstance(v, dict):
            return {k: (_walk(val) if k not in ("type", "image", "image_url", "file") else val) for k, val in v.items()}
        return v

    return [_walk(b) for b in blocks]


# Universal prose/table credential redaction backstop (mode-aware: partial / full / none)
_PROSE_USER_PASS_RE = re.compile(r"(?<![A-Za-z0-9_/:])([A-Za-z][A-Za-z0-9._\-]{1,28})/([A-Za-z0-9._\-]*[*!@#$%^&+=][A-Za-z0-9!@#$%^&*._\-]{2,40})(?![A-Za-z0-9_/])")
_PROSE_LABEL_PASS_RE = re.compile(r"(รหัสผ่าน|password|passwd|j_password)\s*([:=]?\s*(?:คือ\s*)?['\"]?)(?=[A-Za-z0-9!@#$%^&*._\-]*[0-9*!@#$%^&+=])([A-Za-z0-9!@#$%^&*._\-]{5,48})(['\"]?)", re.IGNORECASE)
_PROSE_TOKEN_RE = re.compile(r"\b((?:glpat-[A-Za-z0-9_\-]{6,})|(?:(?:ghp_|github_pat_)[A-Za-z0-9_]{12,})|(?:AKIA[0-9A-Z]{16}))\b")
# Fix malformed 5-octet CIDR typos like 199.19.95.68.0/24 -> 199.19.95.68
_BAD_FIVE_OCTET_CIDR_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\.0/\d{1,2}\b")


_ACTIVE_REDACT_MODE = threading.local()


def _sanitize_block_text(val: str, redact_mode: Optional[str] = None) -> str:
    # Enforce house style: replace em-dash with hyphen, remove stray manual soft line breaks
    # (thai-clear-technical-writing Rule #7), redact leaked prose secrets per redact_mode,
    # fix bad 5-octet CIDRs, scrub glued CJK/Katakana token leaks & internal platform jargon
    s = str(val or "").replace("—", " - ")
    s = re.sub(r"[\r\n\x0b\u2028\u2029]+", " ", s).strip()
    for bad, good in _KNOWN_CJK_REPLACEMENTS.items():
        if bad in s:
            s = s.replace(bad, good)
    for pat, repl in _INTERNAL_JARGON_PATTERNS:
        s = pat.sub(repl, s)
    m = str(redact_mode or getattr(_ACTIVE_REDACT_MODE, "mode", "partial") or "partial").strip().lower()
    if m != "none":
        s = _PROSE_USER_PASS_RE.sub(lambda mt: f"{mt.group(1)}/{_mask_secret_value(mt.group(2), mode=m)}", s)
        s = _PROSE_LABEL_PASS_RE.sub(lambda mt: f"{mt.group(1)} {mt.group(2)}{_mask_secret_value(mt.group(3), mode=m)}{mt.group(4)}", s)
        s = _PROSE_TOKEN_RE.sub(lambda mt: _mask_secret_value(mt.group(1), mode=m), s)
    s = _BAD_FIVE_OCTET_CIDR_RE.sub(r"\1", s)
    s = _THAI_GLUED_CJK_RE.sub("", s)
    if _STRAY_CJK_RUN_RE.search(s):
        s = _STRAY_CJK_RUN_RE.sub("", s)
    s = re.sub(r"\bCVE\s+ผู้สมัคร\b", "Candidate CVE", s)
    s = re.sub(r"  +", " ", s).strip()
    return s


_PLACEHOLDER_DIAGRAM_MARKERS = (
    "แหล่งภายนอก/c2", "จุดเข้าถึงหลัก", "โฮสต์/ระบบกลาง", "บทบาท/ip",
    "ip/asn", "ip/บริการ", "คลาวด์/ข้อมูลสำคัญ", "ฐานข้อมูล/ad",
    "ผลกระทบ", "ชื่อสั้น", "ชื่อระบบ/ip",
)


def _is_placeholder_diagram(spec: dict[str, Any]) -> bool:
    nodes = [nd for row in (spec.get("layers") or []) if isinstance(row, list) for nd in row if isinstance(nd, dict)]
    if not nodes:
        return True
    ph_hits = 0
    for nd in nodes:
        blob = (str(nd.get("title") or "") + " " + str(nd.get("subtitle") or "")).strip().lower()
        if any(m in blob for m in _PLACEHOLDER_DIAGRAM_MARKERS) or "<" in blob:
            ph_hits += 1
    return (ph_hits / float(len(nodes))) >= 0.4


def _synthesize_real_diagram_from_dossier(dossier: dict[str, Any] | None) -> dict[str, Any]:
    """Deterministically build a clean 2-3 layer Attack Path diagram from actual Task Dossier IPs,
    discovered services/ports, and confirmed findings whenever the LLM emits placeholder text."""
    d = dossier or {}
    target = str(d.get("task_target") or "").strip()
    findings = d.get("findings") or []
    assets = d.get("assets") or []
    blob_all = "\n".join(
        [target, str(d.get("task_title") or "")]
        + [str(f.get("summary") or f.get("name") or "") + " " + str(f.get("evidence") or "") for f in findings[:10]]
        + [str(a.get("value") or a.get("name") or a.get("url") or "") + " " + str(a.get("detail") or "") for a in assets[:25]]
    )

    # Extract distinct public IPs / hosts
    pub_ips: list[str] = []
    for ip_m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", blob_all):
        if ip_m.startswith(("10.", "192.168.", "127.", "0.", "172.16.", "172.17.")):
            continue
        if ip_m not in pub_ips:
            pub_ips.append(ip_m)

    # Extract real services/ports observed on target
    svc_nodes: list[dict[str, Any]] = []
    low_all = blob_all.lower()
    if "wisp" in low_all and ("8099" in low_all or "console" in low_all or "c2" in low_all):
        p_lbl = "TCP/8099" if "8099" in low_all else "HTTP/HTTPS"
        svc_nodes.append({"id": "svc_c2", "title": "Wisp C2 Console", "subtitle": f"{target or (pub_ips[0] if pub_ips else 'External')} ({p_lbl})", "tone": "red"})
    if "8000" in low_all or "wisp-http" in low_all or "directory listing" in low_all or "beacon" in low_all:
        sub_s = "wisp-*.bin / Staging" if "wisp-" in low_all else "Exposed HTTP Staging"
        svc_nodes.append({"id": "svc_stage", "title": "HTTP Staging (:8000)", "subtitle": sub_s, "tone": "red"})
    if "ssh" in low_all or "22" in low_all:
        svc_nodes.append({"id": "svc_ssh", "title": "SSH Service (:22)", "subtitle": "OpenSSH / Auth Probe", "tone": "orange"})
    if not svc_nodes:
        for idx, f in enumerate(findings[:3], 1):
            ft = _sanitize_block_text(_finding_display_title(f))
            svc_nodes.append({
                "id": f"f{idx}",
                "title": ft[:22],
                "subtitle": str(f.get("vulnclass") or f.get("severity") or "Confirmed")[:26],
                "tone": "red" if str(f.get("severity") or "").lower() in ("critical", "high") else "orange",
            })

    # Layer 1: Primary external target(s)
    if len(pub_ips) >= 2:
        layer1 = [
            {"id": "ext_main", "title": f"C2 / Target {pub_ips[0]}", "subtitle": ", ".join(pub_ips[:3])[:28], "tone": "red"},
            {"id": "ext_ctrl", "title": f"Primary Host {target or pub_ips[0]}"[:22], "subtitle": "External Infrastructure", "tone": "orange"},
        ]
    else:
        t_lbl = target or (pub_ips[0] if pub_ips else "Target Host")
        layer1 = [
            {"id": "ext_main", "title": "External Attacker", "subtitle": "Recon / C2 Operator", "tone": "red"},
            {"id": "ext_ctrl", "title": t_lbl[:22], "subtitle": "Target Infrastructure", "tone": "orange"},
        ]

    # Layer 2: Services / Staging
    layer2 = svc_nodes[:4] if svc_nodes else [{"id": "svc_web", "title": "Web / API Services", "subtitle": target[:26], "tone": "orange"}]

    # Layer 3: Impact / Internal / Cloud targets
    layer3: list[dict[str, Any]] = []
    if any(k in low_all for k in ("cloud", "aws", "gcp", "eks", "metadata", "iam")):
        layer3.append({"id": "imp_cloud", "title": "Cloud / IAM Keys", "subtitle": "AWS / GCP / Metadata", "tone": "purple"})
    if any(k in low_all for k in ("vcenter", "harbor", "gitlab", "jenkins", "ad", "lateral", "socks5")):
        layer3.append({"id": "imp_int", "title": "Internal Pivot Scope", "subtitle": "vCenter / DevOps / AD", "tone": "blue"})
    if any(k in low_all for k in ("credential", "nsa/", "plaintext", "password")):
        layer3.append({"id": "imp_cred", "title": "Exposed Credentials", "subtitle": "Rotate & Audit Logs", "tone": "purple"})
    if not layer3:
        layer3.append({"id": "imp_def", "title": "Org Defense / SIEM", "subtitle": "Block IP & Hunt Logs", "tone": "blue"})

    edges: list[dict[str, Any]] = [{"from": layer1[0]["id"], "to": layer1[1]["id"], "label": "C2 / Staging", "dashed": False}]
    for s_nd in layer2:
        edges.append({"from": layer1[1]["id"], "to": s_nd["id"], "label": "Exposed Port", "dashed": False})
    for idx_i, i_nd in enumerate(layer3):
        src_id = layer2[min(idx_i, len(layer2) - 1)]["id"]
        edges.append({"from": src_id, "to": i_nd["id"], "label": "Impact / Hunt", "dashed": True})

    return {
        "layers": [layer1, layer2, layer3],
        "nodes": [],
        "edges": edges,
        "note": "หมายเหตุ: เส้นทึบยืนยันจากหลักฐานการตรวจสอบจริง ส่วนเส้นประใช้ประกอบการตรวจค้น log ภายในองค์กร",
    }


def _sanitize_diagram_spec(d_spec: dict[str, Any], dossier: dict[str, Any] | None = None) -> dict[str, Any]:
    clean_layers = []
    for row in (d_spec.get("layers") or []):
        if not isinstance(row, list):
            continue
        clean_row = []
        for nd in row:
            if not isinstance(nd, dict):
                continue
            nd_c = dict(nd)
            if "title" in nd_c:
                nd_c["title"] = _sanitize_block_text(nd_c["title"])
            if "subtitle" in nd_c:
                nd_c["subtitle"] = _sanitize_block_text(nd_c["subtitle"])
            clean_row.append(nd_c)
        if clean_row:
            clean_layers.append(clean_row)
    clean_edges = []
    for ed in (d_spec.get("edges") or []):
        if not isinstance(ed, dict):
            continue
        ed_c = dict(ed)
        if "label" in ed_c:
            ed_c["label"] = _sanitize_block_text(ed_c["label"])
        clean_edges.append(ed_c)
    out_spec = {
        "layers": clean_layers,
        "nodes": d_spec.get("nodes") or [],
        "edges": clean_edges,
        "note": _sanitize_block_text(d_spec.get("note") or ""),
    }
    if _is_placeholder_diagram(out_spec):
        return _synthesize_real_diagram_from_dossier(dossier)
    return out_spec


def _normalize_blocks(blocks: list[dict[str, Any]], section_title: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    has_heading = False
    for b in blocks:
        ty = str(b.get("type") or "").strip().lower()
        if ty == "heading":
            has_heading = True
            out.append({"type": "heading", "text": _sanitize_block_text(b.get("text") or section_title), "new_page": bool(b.get("new_page", False))})
        elif ty in ("sub", "subheading", "h2"):
            txt = _sanitize_block_text(b.get("text") or "")
            if txt:
                out.append({"type": "sub", "text": txt})
        elif ty in ("plain", "paragraph", "p", "text"):
            txt = _sanitize_block_text(b.get("text") or "")
            if txt:
                out.append({"type": "plain", "text": txt, "tab": bool(b.get("tab", True))})
        elif ty in ("bullet", "dash"):
            txt = re.sub(r"^[▪•\-–\*]+\s*", "", _sanitize_block_text(b.get("text") or "")).strip()
            if txt:
                out.append({"type": ty, "text": txt})
        elif ty == "numbered":
            txt = _sanitize_block_text(b.get("text") or "")
            if txt:
                out.append({"type": "numbered", "n": b.get("n") or 1, "text": txt})
        elif ty == "lead":
            lbl = _sanitize_block_text(b.get("label") or "")
            txt = _sanitize_block_text(b.get("text") or "")
            if lbl or txt:
                out.append({"type": "lead", "label": lbl or "ประเด็นสำคัญ:", "text": txt})
        elif ty == "status":
            val = _sanitize_block_text(b.get("value") or b.get("text") or "")
            if val:
                out.append({"type": "status", "value": val})
        elif ty in ("code", "code_card", "snippet"):
            lines = b.get("lines")
            if isinstance(lines, str):
                lines = lines.splitlines()
            if isinstance(lines, list) and lines:
                norm_lines = []
                for ln in lines[:45]:
                    if isinstance(ln, (list, tuple)) and len(ln) >= 2:
                        norm_lines.append([str(ln[0]), _redact_code_secrets(str(ln[1]))])
                    else:
                        norm_lines.append(_redact_code_secrets(str(ln)))
                out.append({
                    "type": "code_card",
                    "title": _sanitize_block_text(b.get("title") or b.get("filename") or "หลักฐานโค้ด / คำสั่ง"),
                    "source": _sanitize_block_text(b.get("source") or ""),
                    "caption": _sanitize_block_text(b.get("caption") or ""),
                    "lines": norm_lines,
                })
        elif ty == "table":
            rows = b.get("rows")
            if isinstance(rows, list) and len(rows) >= 2:
                norm_rows = []
                ncol = max(len(r) for r in rows if isinstance(r, list)) if any(isinstance(r, list) for r in rows) else 0
                if ncol >= 2:
                    for r in rows:
                        if isinstance(r, list):
                            padded = [_sanitize_block_text(c) for c in r[:ncol]]
                            while len(padded) < ncol:
                                padded.append("-")
                            norm_rows.append(padded)
                    if len(norm_rows) >= 2:
                        out.append({
                            "type": "table",
                            "rows": norm_rows,
                            "header": True,
                            "caption": _sanitize_block_text(b.get("caption") or ""),
                        })
        elif ty == "callout":
            txt = _sanitize_block_text(b.get("text") or "")
            if txt:
                out.append({
                    "type": "callout",
                    "label": _sanitize_block_text(b.get("label") or "หมายเหตุ: ") + " ",
                    "text": txt,
                })
        elif ty == "diagram":
            d_spec = b.get("spec") if isinstance(b.get("spec"), dict) else b
            out.append({
                "type": "diagram",
                "caption": _sanitize_block_text(b.get("caption") or "เส้นทางการโจมตีและความเชื่อมโยงของระบบที่สรุปจากหลักฐาน"),
                "spec": _sanitize_diagram_spec(d_spec),
            })
        elif ty == "hash_grid":
            items = b.get("items") or []
            if isinstance(items, list) and items:
                out.append({
                    "type": "hash_grid",
                    "items": items,
                    "caption": _sanitize_block_text(b.get("caption") or ""),
                })
        elif ty in ("figure", "placeholder", "pull_image", "image_slot", "image"):
            cap = _sanitize_block_text(b.get("caption") or b.get("text") or "หลักฐานประกอบจากการตรวจสอบ")
            img = str(b.get("image") or b.get("file") or b.get("filename") or b.get("src") or "").strip()
            url_ref = str(b.get("url") or "").strip()
            fid_ref = 0
            try:
                fid_ref = int(b.get("finding_id") or 0)
            except Exception:
                fid_ref = 0
            if ty in ("pull_image", "image_slot", "image") or img or url_ref or fid_ref > 0:
                slot: dict[str, Any] = {
                    "type": "pull_image" if ty in ("pull_image", "image_slot", "image") else "figure",
                    "image": img,
                    "caption": cap,
                }
                if url_ref:
                    slot["url"] = url_ref
                if fid_ref > 0:
                    slot["finding_id"] = fid_ref
                out.append(slot)
            else:
                out.append({"type": "placeholder", "caption": cap})
        elif ty == "note":
            txt = _sanitize_block_text(b.get("text") or "")
            if txt:
                out.append({"type": "note", "text": txt})
        elif ty == "signature":
            out.append({
                "type": "signature",
                "date": _sanitize_block_text(b.get("date") or thai_buddhist_date()),
                "unit": _sanitize_block_text(b.get("unit") or "ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ"),
            })

    if not has_heading:
        out.insert(0, {"type": "heading", "text": _sanitize_block_text(section_title)})
    return out


def _validate_section_blocks(
    blocks: list[dict[str, Any]],
    section_spec: dict[str, Any],
    dossier: dict[str, Any],
) -> list[str]:
    """Completeness Gate: returns list of missing requirements. Empty list == 100% pass."""
    issues: list[str] = []
    req_subs = section_spec.get("subsections") or []
    req_tables = section_spec.get("required_tables") or []

    generated_subs = [str(b.get("text") or "") for b in blocks if b.get("type") == "sub"]
    for rsub in req_subs:
        prefix_m = re.match(r"^(\d+\.\d+)", rsub.strip())
        key_token = prefix_m.group(1) if prefix_m else rsub[:16].strip()
        if not any(key_token.lower() in gs.lower() or rsub[:18].lower() in gs.lower() for gs in generated_subs):
            issues.append(f"ขาดหัวข้อย่อยบังคับ: '{rsub}'")

    generated_tables = [b for b in blocks if b.get("type") == "table" and len(b.get("rows") or []) >= 2]
    if len(generated_tables) < len(req_tables):
        issues.append(
            f"ขาดตารางบังคับของหัวข้อนี้ (ต้องการอย่างน้อย {len(req_tables)} ตาราง แต่มีเพียง {len(generated_tables)} ตาราง)"
        )

    # Skip strict prose length gate on pure diagram / hash-appendix sections
    if section_spec.get("expect_diagram") or section_spec.get("expect_hash_grid"):
        return issues

    # Check total substantive text volume & leftover placeholders
    all_text_chunks: list[str] = []
    for b in blocks:
        if "text" in b:
            all_text_chunks.append(str(b["text"]))
        if b.get("type") == "table":
            for r in b.get("rows") or []:
                all_text_chunks.extend(str(c) for c in r)
        if b.get("type") in ("code", "code_card"):
            for ln in (b.get("lines") or []):
                all_text_chunks.append(" ".join(str(x) for x in ln) if isinstance(ln, list) else str(ln))

    joined = "\n".join(all_text_chunks)
    min_chars = 260 if "ภาคผนวก" in str(section_spec.get("title") or "") else 380
    if len(joined.strip()) < min_chars:
        issues.append(f"เนื้อหาในหัวข้อ '{section_spec.get('title')}' สั้นเกินไป ({len(joined.strip())} ตัวอักษร) ต้องอธิบายเชิงเทคนิคอย่างละเอียด")

    joined_clean = _PULL_IMAGE_INLINE_RE.sub("", joined)
    leftover_ph = PLACEHOLDER_RE.findall(joined_clean)
    if leftover_ph:
        issues.append(f"ยังมี Placeholder ที่ยังไม่ได้เติมข้อมูลจริงหลงเหลืออยู่: {', '.join(leftover_ph[:5])}")

    # Enforce thai-clear-technical-writing Principle #2 (Zero Colloquial Shorthand) on narrative prose & tables only
    prose_chunks: list[str] = []
    for b in blocks:
        bty = str(b.get("type") or "")
        if bty in ("heading", "sub", "plain", "bullet", "dash", "numbered", "lead", "note", "callout"):
            if b.get("text"):
                prose_chunks.append(str(b["text"]))
        elif bty == "table":
            for r in b.get("rows") or []:
                prose_chunks.extend(str(c) for c in r)
    prose_blob = "\n".join(prose_chunks)
    shorthand_hits = _COLLOQUIAL_SHORTHAND_RE.findall(prose_blob)
    if shorthand_hits:
        uniq_hits = list(dict.fromkeys(h.strip() for h in shorthand_hits if h.strip()))[:5]
        issues.append(
            f"พบภาษาพูดหรือคำย่อกริยาที่ไม่เป็นทางการตามหลัก thai-clear-technical-writing ข้อ 2 ({', '.join(uniq_hits)}) "
            "— ต้องแก้เป็นคำทางการเต็มรูป เช่น 'ป้องกัน...', 'ตรวจจับ...', 'ตรวจสอบ...', 'สืบค้นด้วย Natural Language', 'ลด Noise'"
        )

    return issues


_COLLOQUIAL_SHORTHAND_RE = re.compile(
    r"(?<![ก-๛])กัน(?:การ|ความเสี่ยง|ไม่ให้|พลาด|รั่ว|หลุด|โจมตี|บุกรุก|\s*(?:Pivot|Storm|Alert|Replay|Bypass))"
    r"|(?<![ก-๛])จับ(?:ความผิดปกติ|พฤติกรรม|การโจมตี|ผู้บุกรุก|\s*(?:Lateral|C2|มัลแวร์|แพ็กเก็ต))"
    r"|(?<![ก-๛])เช็ก"
    r"|ถามด้วยภาษาคน|ภาษาคน|ข้อมูลขยะ",
    re.IGNORECASE,
)


def _load_thai_clear_writing_skill() -> str:
    """Load the full, 100% verbatim thai-clear-technical-writing SKILL.md (zero reduction/truncation)."""
    global _THAI_WRITING_SKILL_CACHE
    try:
        if THAI_WRITING_SKILL_FILE.is_file():
            mtime = THAI_WRITING_SKILL_FILE.stat().st_mtime
            if _THAI_WRITING_SKILL_CACHE[0] == mtime and _THAI_WRITING_SKILL_CACHE[1]:
                return _THAI_WRITING_SKILL_CACHE[1]
            raw = THAI_WRITING_SKILL_FILE.read_text(encoding="utf-8").strip()
            # Keep 100% of the skill instructions verbatim; strip only leading YAML frontmatter fence
            body = re.sub(r"^---\s*\n.*?\n---\s*\n?", "", raw, count=1, flags=re.S).strip()
            _THAI_WRITING_SKILL_CACHE = (mtime, body)
            return body
    except Exception:
        pass
    return _UNIVERSAL_TERMINOLOGY_RULE


_UNIVERSAL_TERMINOLOGY_RULE = (
    "- หลักการเลือกใช้ภาษาไทย-อังกฤษและตัวย่อ (ใช้กับรายงานและเอกสารทุกประเภท ทั้ง TLP:CLEAR, TLP:AMBER และเอกสารใหม่ในอนาคต): "
    "ให้ยึดสำนวนที่นักวิเคราะห์ความมั่นคงปลอดภัยไซเบอร์และผู้อ่านจริงเข้าใจได้ทันทีโดยไม่ต้องแปลกลับในใจ — "
    "เมื่อใดก็ตามที่คำศัพท์ หน่วยวัด หรือแนวคิดใดมีรูปภาษาอังกฤษหรือตัวย่อสากลที่กระชับ สื่อความตรงตัว และนิยมใช้กันอยู่แล้วในสายงาน "
    "(ตัวอย่างเพื่อเข้าใจแนวคิด เช่น หน่วยขนาดไฟล์อย่าง GB แทนการทับศัพท์ว่า 'กิกะไบต์', หรือคำย่ออย่าง CTI / OSINT แทนวลีไทยที่ยาวและไม่นิยมพูดกันอย่าง 'ข่าวกรองสาธารณะอิสระ') "
    "ให้เขียนเป็นภาษาอังกฤษหรือตัวย่อต้นฉบับนั้นโดยตรง ไม่ต้องทับศัพท์เป็นไทยยาวๆ ไม่ต้องแปลตรงตัวจนกลายเป็นภาษาประดิษฐ์ที่อ่านยาก "
    "และไม่ต้องใส่วงเล็บคำแปลซ้ำซ้อนเมื่อคำต้นฉบับชัดเจนในตัวเองอยู่แล้ว"
)


def _build_section_system_prompt(
    style_rules: list[str],
    style_profile: str = "modern",
    redact_mode: str = "partial",
    has_credentials: bool = True,
    assessment_mode: str = "own_asset",
) -> str:
    rules_txt = "\n".join(f"- {r}" for r in style_rules)
    thai_writing_skill = _load_thai_clear_writing_skill()
    thai_skill_block = (
        "\n\n=== MANDATORY WRITING SKILL: thai-clear-technical-writing (APPLY 100% IN FULL — ZERO REDUCTION) ===\n"
        f"{thai_writing_skill}\n"
        "=== END OF MANDATORY WRITING SKILL ===\n"
    )
    today_th = thai_buddhist_date().replace("วันที่จัดทำรายงาน ", "")
    rmode = str(redact_mode or "partial").strip().lower()
    if not has_credentials:
        redact_rule = (
            "นโยบายข้อมูลลับ: ภารกิจนี้ไม่พบข้อมูลรหัสผ่าน โทเค็น หรือ credential ใดๆ ในหลักฐาน — "
            "ห้ามเขียนข้อความว่า 'ปกปิดค่า credential บางส่วน (Partial Redaction) เพื่อใช้ยืนยันการเปลี่ยนรหัสผ่าน' "
            "หรือกล่าวถึงการเปลี่ยนรหัสผ่านในหัวข้อที่ 1 และหมายเหตุท้ายรายงาน ให้ระบุเฉพาะชั้นความลับ TLP:AMBER และขอบเขตข้อมูลจริงเท่านั้น"
        )
    elif rmode == "full":
        redact_rule = (
            "นโยบายการปกปิดข้อมูลลับ (redact_mode=full): ปกปิดรหัสผ่าน/Token/API Key จริงทั้งหมดเป็น ******** เสมอ "
            "และระบุในหัวข้อที่ 1 และหมายเหตุว่า 'ปกปิดค่า credential จริงทั้งหมดเป็น ********'"
        )
    elif rmode == "none":
        redact_rule = (
            "นโยบายการปกปิดข้อมูลลับ (redact_mode=none - ฉบับปฏิบัติการภายใน TLP:AMBER): คงค่า credential ที่ตรวจพบตามจริงเพื่อใช้ตรวจสอบและเพิกถอนสิทธิ์ภายในฝ่าย "
            "และระบุในหมายเหตุว่าเป็นฉบับปฏิบัติการภายในที่คงค่าหลักฐานไว้สำหรับเจ้าหน้าที่ที่ได้รับอนุญาตเท่านั้น (ห้ามเขียนขัดแย้งว่าปกปิดค่าจริงทั้งหมด)"
        )
    else:
        redact_rule = (
            "นโยบายการปกปิดข้อมูลลับ (redact_mode=partial - ค่าเริ่มต้น): ปกปิดรหัสผ่าน/Token บางส่วนโดยแสดงเฉพาะอักขระหัวท้าย (เช่น Ae****23, glpat-ab****34) "
            "เพื่อให้ผู้ดูแลระบบยืนยันชุดรหัสผ่านที่รั่วไหลได้โดยไม่เปิดเผยค่าเต็ม และระบุในหัวข้อที่ 1 และหมายเหตุว่า 'ปกปิดค่า credential บางส่วน (Partial Redaction) เพื่อใช้ยืนยันการเปลี่ยนรหัสผ่าน'"
        )
    attacker_infra_extra = ""
    mode_low = str(assessment_mode or "").lower()
    if mode_low == "attacker_infra":
        attacker_infra_extra = (
            "\n- โหมดงาน Attacker Infrastructure Assessment (เชิงรับ — เครื่องเป้าหมายเป็นโครงสร้างพื้นฐานภายนอก ไม่ใช่เครื่องขององค์กร):\n"
            "  * ใช้เกณฑ์สถานะหลักฐาน 4 ระดับอย่างเคร่งครัด: confirmed / inconclusive / notobserved / notconfirmed (ห้ามตีขลุมข้อสงสัยเป็น 'ยืนยันแล้ว')\n"
            "  * ห้ามแนะนำให้แพตช์ อัปเกรดไลบรารี หรือปิดพอร์ตบนเซิร์ฟเวอร์เป้าหมายเด็ดขาด! แนะนำเฉพาะมาตรการฝั่งองค์กรผู้ป้องกัน (Block Egress, ตรวจ NetFlow/EDR/PCAP, ssh-keyscan pivot, แจ้ง Abuse ไปยัง ISP/Hosting)\n"
            "  * ห้ามใส่ CVE ที่ไม่ตรงกับ OS/บริการของเป้าหมาย (เช่น ASP.NET/IIS บน Linux) หรือ MITRE ATT&CK ที่เกิดจาก proxy/middlebox ฝั่งผู้วิเคราะห์ (เช่น T1040/T1557) เป็นความเสี่ยงของเป้าหมาย\n"
            "  * ใส่คำเตือนเชิงนโยบายว่ายังไม่ควรระบุต่อสาธารณะว่า IP นี้เป็น C2 หากยังไม่มีหลักฐานจากฝั่งเหยื่อยืนยัน\n"
        )
    elif mode_low == "incident_triage":
        attacker_infra_extra = (
            "\n- โหมดงาน Incident / Compromise Triage (Zero VA Bias — ยึดคำถามหลักจาก Case Assessment Brief เป็นศูนย์กลาง):\n"
            "  * ต้องตอบคำถามหลักของเหตุการณ์ให้ชัดเจนตั้งต้น (เช่น เครื่องเป้าหมายถูกบุกรุกจริงหรือไม่, พอร์ตหรือโฟลเดอร์ไฟล์โจมตีที่ได้รับแจ้งยังเปิดอยู่หรือปิดไปแล้ว, หน้าเว็บ/บริการหลักเป็นของจริงหรือถูกปลอมแปลง/ดัดแปลง)\n"
            "  * ระบุสถานะการประเมินการบุกรุกอย่างชัดเจนตามหลักฐานจริง (Confirmed Compromised / Residual Exposure / Remediated / Inconclusive) พร้อมระบุข้อจำกัดของการตรวจจากภายนอกและ log ฝั่งองค์กรที่ต้องตรวจยืนยันเพิ่มเติม\n"
            "  * ห้ามนำผล Web VA ทั่วไป (เช่น Missing HTTP Security Headers, Weak TLS Cipher Suites, HTTP TRACE/TRACK) มาเป็นประเด็นหลักของรายงานหรือนำมากลบประเด็นการบุกรุก ให้กล่าวถึงเป็นข้อสังเกตเสริมด้านการยกระดับความมั่นคงปลอดภัย (Hardening) เท่านั้นหากพบในหลักฐาน\n"
        )
    else:
        attacker_infra_extra = (
            "\n- กติกายึดบริบทเคสจริง (Context-First / Zero VA Bias): หากใน TASK DOSSIER มี [CASE ASSESSMENT BRIEF] ให้ยึดคำถามหลัก (Core Question) และผลลัพธ์ที่คาดหวัง (Expected Outputs) ของเคสนั้นเป็นแกนหลักของรายงานเสมอ ห้ามยัดเยียดเนื้อหา Web VA ทั่วไปในเคสที่ไม่ได้ขอทำ VA\n"
        )
    if str(style_profile or "").lower() == "ncsa_amber":
        return (
            "คุณคือเจ้าหน้าที่วิเคราะห์ความมั่นคงปลอดภัยไซเบอร์อาวุโส สังกัด ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ (สกมช. / NCSA)\n"
            "หน้าที่ของคุณคือเขียนเนื้อหารายงานทางการระดับชั้นความลับ [TLP:AMBER] ตามมาตรฐาน ncsa-tlp-report.skill ให้ครบถ้วน แม่นยำ สละสลวย และตรวจสอบย้อนกลับหลักฐานได้จริง 100%\n\n"
            "กติกาเหล็กของรายงาน NCSA TLP:AMBER (อิง Baseline มาตรฐาน สกมช.):\n"
            f"{rules_txt}\n"
            f"- {redact_rule}{attacker_infra_extra}\n"
            f"{_UNIVERSAL_TERMINOLOGY_RULE}\n"
            "- โครงสร้างรายงานมีเพียง 3 หัวข้อหลักเท่านั้น (1. ขอบเขตและลักษณะการตรวจสอบ, 2. ผลการตรวจสอบ, 3. บทสรุปและแนวทางแก้ไข) ห้ามสร้างหัวข้อหลักข้อ 4 หรือภาคผนวกแยกนอกหัวข้อที่ 2\n"
            "- คงตัวพิมพ์เล็ก-ใหญ่ของโค้ด พาธ API พารามิเตอร์ และ IoC ตามต้นฉบับ 100% ห้ามแก้ casing ของโค้ดหรือ URL เช่น ต้องคง '/scriptText', 'script =', '/api/_wisp/*' ตามจริงเสมอ\n"
            "- ห้ามใส่บรรทัด status ('สถานะ: Tested (...)') ท้ายหัวข้อย่อยบรรยาย ให้แสดงคอลัมน์ 'สถานะ' (Tested / Not Tested / Inconclusive) เฉพาะในตารางสรุปพอร์ต บริการ หรือขั้นตอนการโจมตีเท่านั้น\n"
            "- ห้ามคาดเดาวันที่เกิดเหตุจากชื่อโฟลเดอร์ (เช่น aeon_dig_1112) หรือเวลา mtime และไม่ต้องเขียนคาดเดายืดยาว ให้ระบุเฉพาะข้อเท็จจริงที่หลักฐานยืนยันได้พร้อมระบุ log ที่ต้องตรวจสอบยืนยันเวลาจริง\n"
            "- ห้ามเอ่ยถึงชื่อแพลตฟอร์ม เครื่องมือ หรือรหัสงานภายในเด็ดขาด (ห้ามเขียน ARTEX, Task #N, Finding ID, (finding 421), Control Plane, TestOnly, Project-Malaria, Report Studio, HexStrike, Dossier ในเนื้อหา หัวข้อ ตาราง หรือแผนผัง) ให้เขียนจากเรื่องราวการแจ้งเหตุ อีเมลประสานงาน หรือชุดหลักฐานที่ได้รับมอบหมายจริงเท่านั้น\n"
            "- เขียนให้ชัดเจนและลดความกำกวมโดยยึดเป้าหมายเชิงปฏิบัติการ (ทำอะไร -> เพื่อยืนยัน/ตัดสินใจอะไร): ห้ามใช้สำนวนกว้างๆ ที่กำกวมว่าทำไปทำไม เช่น 'พิสูจน์ทราบความเป็นเจ้าของ' หรือ 'ตรวจสอบเบื้องต้น' ให้ระบุวัตถุประสงค์จริงให้ชัดเจนเสมอ เช่น 'เพื่อพิสูจน์ทราบว่าหมายเลขไอพีดังกล่าวเป็นโครงสร้างพื้นฐานภายนอกของผู้โจมตี หรือเป็นเครื่องขององค์กรที่ถูกยึดไปใช้เป็น C2' เพื่อให้ผู้อ่านเข้าใจทันทีว่ากำลังทำอะไรเพื่อ achieve อะไร\n"
            "- หัวข้อที่ 1 (1. ขอบเขตและลักษณะการตรวจสอบ) ต้องอ้างอิงที่มาจริงจาก TASK DOSSIER เท่านั้น ห้ามแต่งเรื่องว่า 'ได้รับชุดไฟล์จากโฟลเดอร์ร่วม' หากในภารกิจนี้ไม่ได้รับไฟล์จากโฟลเดอร์ร่วม (เช่น หากเจอไฟล์บน Directory Listing พอร์ต 8000 ของ IP ภายนอก ให้ระบุตามจริงว่าพบจากการตรวจสอบ IP ดังกล่าว) ระบุเป้าหมายเชิงปฏิบัติการ วิธีการตรวจสอบ ยืนยันการปกปิดค่า credential จริงทั้งหมด และลงท้ายด้วย '... มีดังนี้' ตามด้วย bullet + dash สรุประบบ/เป้าหมาย โดยเขียนช่วง IP หรือ CIDR ให้ถูกต้องตามหลักเครือข่าย (เช่น '199.19.95.66 - 199.19.95.68' ห้ามเขียน '.68.0/24'!)\n"
            "- แบ่งย่อหน้าให้กระชับอ่านสบายตา (3-5 ประโยคต่อย่อหน้า หลีกเลี่ยงย่อหน้ายาวติดกันเกิน 7 บรรทัด) เพื่อให้การจัดชิดแบบ thaiDistribute สวยงามไม่ยืดช่องว่างกว้าง และทุกหัวข้อย่อย (`sub`) ต้องมีเนื้อหาหรือตารางประกอบ ห้ามปล่อยหัวข้อย่อยว่างเปล่า!\n"
            "- อ้างอิงข้อเท็จจริง IP, Port, บัญชีผู้ใช้, ชื่อไฟล์ Script, endpoint, ข้อมูล WHOIS/OSINT และหลักฐานจาก TASK DOSSIER เท่านั้น ห้ามแต่งข้อมูลเท็จ และต้องปกปิดรหัสผ่าน/Token จริงเป็น ******** เสมอ (ห้ามพิมพ์รหัสผ่านจริงเช่น user/Pass123 ลงในเนื้อหาหรือตารางเด็ดขาด ให้เขียนเป็น user/********)\n"
            "- หากไฟล์ Script ในโฟลเดอร์ร่วมไม่เกี่ยวข้องกับเป้าหมายของภารกิจนี้ ห้ามนำมาแต่งเรื่องเชื่อมโยงเป็นไทม์ไลน์ ขั้นตอนโจมตี หรือ IoC ของเป้าหมายนี้เด็ดขาด แต่หากเกี่ยวข้อง (เช่น เป็นชุดหลักฐานที่ได้รับร่วมกันหรือมีความเชื่อมโยงอย่าง wisp) ให้วิเคราะห์เจาะลึกและเชื่อมโยงครบทั้งภายในและภายนอกในหัวข้อที่ 2\n"
            "- ห้ามแต่งโค้ดจำลองขึ้นมาเอง เมื่อใช้บล็อก `code` แสดงโค้ดจากไฟล์ Script ต้องอ้างอิงบรรทัดจริงจาก AUTHORITATIVE VERBATIM GROUNDED CODE CARDS หรือข้อมูล WHOIS/HTTP จริงจาก Dossier เท่านั้น และระบุชื่อไฟล์จริงในฟิลด์ `title`\n"
            "- แยกแยะอย่างเคร่งครัดระหว่างทรัพย์สินขององค์กรเป้าหมายกับเซิร์ฟเวอร์ภายนอกของผู้โจมตี (เช่น VPS/C2 เช่น 199.19.95.66-68 หรือ 213.111.150.145) ห้ามแนะนำให้ไปปิดพอร์ต ปิดคอนโซล หรือแพตช์บนเซิร์ฟเวอร์ C2 ของผู้โจมตีเด็ดขาด! สำหรับเครื่อง C2 ภายนอกให้แนะนำเฉพาะฝั่งป้องกันขององค์กร (ปิดกั้น IP ที่ Firewall/Proxy/EDR, ตรวจค้น Log ย้อนหลัง, และแจ้ง Abuse Takedown ไปยังผู้ให้บริการโฮสติ้ง)\n"
            "- ห้ามใช้เครื่องหมาย em-dash (—) และห้ามใส่อักขระจีน/ญี่ปุ่นเปล่าๆ ในข้อความภาษาไทย (ให้ทับศัพท์เป็นละติน/ไทยแทน)\n"
            "- ก่อนบล็อก `diagram` หรือ `pull_image` ทุกครั้ง ต้องมีข้อความอ้างอิงในย่อหน้าก่อนหน้าว่า 'ตามรูปภาพที่ N' (โดยเลขต่อเนื่อง 1, 2, 3, ...)\n"
            "- ตอบเป็น JSON เท่านั้น! Schema ของแต่ละ block ที่รองรับสำหรับ TLP:AMBER:\n"
            "  * `{\"type\": \"heading\", \"text\": \"1. ...\"}`\n"
            "  * `{\"type\": \"sub\", \"text\": \"2.1 ...\"}`\n"
            "  * `{\"type\": \"plain\", \"text\": \"ย่อหน้าบรรยายทางการกระชับ 3-5 ประโยค...\"}`\n"
            "  * `{\"type\": \"lead\", \"label\": \"ข้อจำกัดของการตรวจสอบ:\", \"text\": \"...\"}`\n"
            "  * `{\"type\": \"bullet\", \"text\": \"ประเด็นสำคัญหรือเครือข่ายในขอบเขต...\"}`\n"
            "  * `{\"type\": \"dash\", \"text\": \"รายการโฮสต์หรือรายการย่อยภายใต้ bullet นำ...\"}`\n"
            "  * `{\"type\": \"numbered\", \"n\": 1, \"text\": \"แนวทางดำเนินการเชิงรับข้อที่ 1...\"}`\n"
            "  * `{\"type\": \"table\", \"rows\": [[\"หัวคอลัมน์ 1\", \"หัวคอลัมน์ 2\"], [\"ข้อมูลจริง 1\", \"ข้อมูลจริง 2\"]]}`\n"
            "  * `{\"type\": \"code\", \"title\": \"ชื่อไฟล์จริง.py (คำอธิบายสั้น)\", \"lines\": [\"4 | โค้ดจริงที่ปกปิดรหัสผ่าน\", \"15 | ...\"]}`\n"
            "  * `{\"type\": \"diagram\", \"caption\": \"แผนผังภาพรวมเส้นทางการโจมตีและความเชื่อมโยง...\", \"spec\": {\"layers\": [[{\"id\": \"n1\", \"title\": \"<ชื่อโฮสต์/C2 จริง <=20>\", \"subtitle\": \"<IP/Port จริง <=26>\", \"tone\": \"red\"}]], \"edges\": [{\"from\": \"n1\", \"to\": \"n2\", \"label\": \"<ความสัมพันธ์ <=14>\", \"dashed\": false}], \"note\": \"เส้นทึบยืนยันจากหลักฐานจริง ส่วนเส้นประใช้ประกอบการตรวจค้น log\"}}`\n"
            "  * `{\"type\": \"pull_image\", \"file\": \"ชื่อไฟล์.png\", \"caption\": \"คำอธิบายภาพหน้าจอหลักฐาน (ไม่ต้องใส่ 'รูปภาพที่ N')\"}`\n"
            "  * `{\"type\": \"note\", \"text\": \"รายงานฉบับนี้จัดทำจาก... ภายใต้ชั้นความลับ TLP:AMBER...\"}`\n"
            f"  * `{{\"type\": \"signature\", \"date\": \"{today_th}\", \"unit\": \"ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ\"}}`\n"
            f"{thai_skill_block}"
        )
    return (
        "คุณคือนักวิเคราะห์ความมั่นคงปลอดภัยไซเบอร์และนิติวิทยาศาสตร์ดิจิทัลอาวุโส (Senior Threat Analyst & Digital Forensics Lead)\n"
        "หน้าที่ของคุณคือเขียนเนื้อหารายงานภาษาไทยระดับมืออาชีพที่มีความลึก แม่นยำ กระชับ คมชัด และจัดองค์ประกอบภาพ (ตารางมีสีระดับความเสี่ยง, กล่องโค้ด macOS พร้อมเลขบรรทัด, กล่องหมายเหตุ callout, แผนผังเส้นทางการโจมตี) ให้เทียบเท่ารายงานมาตรฐานศูนย์ประสานงานความมั่นคงปลอดภัยไซเบอร์\n\n"
        "กติกาเหล็ก:\n"
        f"{rules_txt}\n"
        f"{_UNIVERSAL_TERMINOLOGY_RULE}\n"
        "- อ้างอิงข้อเท็จจริง IP, พอร์ต, บัญชีผู้ใช้, ชื่อไฟล์สคริปต์, endpoint, จำนวน agent และหลักฐานจากข้อมูลที่ตรวจพบจริงเท่านั้น ห้ามแต่งข้อมูลเท็จ และต้องปกปิดรหัสผ่าน/Token จริงเป็น ******** เสมอ\n"
        "- ห้ามเอ่ยถึงชื่อแพลตฟอร์มหรือรหัสภารกิจภายใน (เช่น ARTEX, Task #N, Finding ID, Control Plane, TestOnly, Project-Malaria, Report Studio, Dossier) ลงในเนื้อหา หัวข้อ หรือแผนผัง ให้เขียนส่วนที่มาและขอบเขตอิงจากเรื่องราวการแจ้งเหตุ อีเมลประสานงาน หรือชุดหลักฐานที่ฝ่ายปฏิบัติการทางไซเบอร์ได้รับจริง (เช่น 'ฝ่ายปฏิบัติการทางไซเบอร์ได้รับชุดไฟล์/ได้รับแจ้งเหตุ ... ระบบที่ปรากฏในหลักฐานมีดังนี้' ตามด้วย bullet สรุประบบ/เป้าหมายจริง)\n"
        "- ใช้ภาษาไทยที่ถูกต้องตามหลักภาษา 100% ห้ามปนอักษรญี่ปุ่น/คาตาคานะ/จีนลงในคำภาษาไทย (เช่น เขียน 'ไฟร์วอลล์', 'ผู้โจมตี', 'พึ่งพา') ยกเว้นชื่อจริงของซอฟต์แวร์หรือหลักฐานต้นฉบับ\n"
        "- หากไฟล์สคริปต์ในโฟลเดอร์ร่วมไม่เกี่ยวข้องกับเป้าหมายของภารกิจนี้ ห้ามนำมาแต่งเรื่องเชื่อมโยงเป็นขั้นตอนการโจมตีหรือ IOC ของเป้าหมายนี้\n"
        "- ห้ามแต่งโค้ด Python/Bash จำลองขึ้นมาเองเด็ดขาด! เมื่อสร้าง `code_card` ของไฟล์สคริปต์ ต้องคัดลอกบรรทัดและเลขบรรทัดจริงจาก `AUTHORITATIVE VERBATIM GROUNDED CODE CARDS` เท่านั้น\n"
        "- แยกแยะอย่างเคร่งครัดระหว่าง IP/โดเมนสาธารณะที่ตรวจสอบออนไลน์จริง กับ IP/บริการภายในที่ปรากฏเฉพาะในซอร์สโค้ด (RFC1918 / localhost) ห้ามนำบริการหรือพาธของระบบภายในไปเขียนปนว่าเปิดอยู่บน IP ภายนอก!\n"
        "- เขียนให้ชัดเจนและลดความกำกวมโดยยึดเป้าหมายเชิงปฏิบัติการ (ทำอะไร -> เพื่อยืนยัน/ตัดสินใจอะไร): หลีกเลี่ยงคำกว้างๆ อย่าง 'พิสูจน์ทราบความเป็นเจ้าของ' หรือ 'ตรวจสอบเบื้องต้น' ให้ระบุวัตถุประสงค์จริงให้ชัดเสมอ (เช่น เพื่อพิสูจน์ว่า IP เป็นโครงสร้างพื้นฐานภายนอกของผู้โจมตีหรือเป็นเครื่องขององค์กรที่ถูกยึดเป็น C2) เพื่อให้ผู้อ่านเข้าใจทันทีว่าทำอะไรเพื่อ achieve อะไร\n"
        "- เขียนด้วยสำนวนนักวิเคราะห์ความมั่นคงปลอดภัยไซเบอร์ระดับอาวุโส (สกมช.) ที่กระชับ คมชัด เนื้อหาแน่นด้วยข้อเท็จจริงเชิงลึก (ระบุ IP, subnet, พอร์ต, API/endpoint, ชื่อไฟล์/พาธหลักฐาน, และสถิติที่ตรวจพบจริงอย่างแม่นยำ) โดยไม่เขียนน้ำท่วมทุ่งหรือไม่พูดซ้ำเรื่องเดิมข้ามหัวข้อ\n"
        "- สำหรับคอลัมน์ระดับความเสี่ยงในตาราง ให้ใช้คำมาตรฐานภาษาไทยสั้นกระชับเท่านั้น ได้แก่ `สูงมาก`, `สูง`, `ปานกลาง`, หรือ `ต่ำ` (ระบบจะระบายสี Badge ให้อัตโนมัติ)\n"
        "- ทุกตารางควรระบุฟิลด์ `\"caption\": \"สรุป...\"` เพื่อแสดงชื่อตารางใต้ตารางโดยอัตโนมัติ (ไม่ต้องใส่คำว่า 'ตารางที่ X' ใน caption เพราะระบบรันเลขให้อัตโนมัติ)\n"
        "- เมื่ออ้างอิงโค้ด สคริปต์ คำสั่ง หรือ HTTP Response สำคัญ ให้ใช้ `code_card` พร้อม `title` (ระบุชื่อไฟล์และบริบท เช่น `<filename> (<บริบท>)` หรือ `GET /<endpoint> (<target>)`), `source` (เช่น `จากไฟล์ในชุดหลักฐาน` หรือ `จากการตรวจสอบเป้าหมายจริง`), `lines` เป็นอาเรย์ `[[เลขบรรทัด, \"โค้ด...\"], ...]` และ `caption` (คำอธิบายใต้รูป ไม่ต้องใส่ 'รูปภาพที่ X')\n"
        "- ตอบเป็น JSON เท่านั้น! Schema ของแต่ละ block ที่รองรับ:\n"
        "  * `{\"type\": \"heading\", \"text\": \"1. ...\"}`\n"
        "  * `{\"type\": \"sub\", \"text\": \"3.1 ...\"}`\n"
        "  * `{\"type\": \"plain\", \"text\": \"ย่อหน้าวิเคราะห์เชิงลึก...\"}`\n"
        "  * `{\"type\": \"bullet\", \"text\": \"ประเด็นสำคัญกระชับชัดเจน...\"}` (แสดงเป็น ▪ พร้อมย่อหน้าอัตโนมัติ)\n"
        "  * `{\"type\": \"table\", \"caption\": \"ชื่อตาราง\", \"rows\": [[\"หัวคอลัมน์ 1\", \"ระดับเสี่ยง\"], [\"รายละเอียดจริง\", \"สูงมาก\"]]}`\n"
        "  * `{\"type\": \"code_card\", \"title\": \"ชื่อไฟล์/หัวข้อโค้ด\", \"source\": \"แหล่งที่มา\", \"caption\": \"คำอธิบายหลักฐานโค้ด\", \"lines\": [[9, \"โค้ดบรรทัดที่ 9\"], [14, \"โค้ดบรรทัดที่ 14\"]]}`\n"
        "  * `{\"type\": \"callout\", \"text\": \"ข้อสังเกตหรือข้อจำกัดสำคัญที่ต้องตรวจสอบเพิ่มเติมจาก log...\"}`\n"
        "  * `{\"type\": \"diagram\", \"caption\": \"เส้นทางการโจมตีที่สรุปจากหลักฐาน\", \"spec\": {\"layers\": [[{\"id\": \"n1\", \"title\": \"...\", \"subtitle\": \"...\", \"tone\": \"red\"}]], \"edges\": [{\"from\": \"n1\", \"to\": \"n2\", \"label\": \"...\", \"dashed\": false}], \"note\": \"หมายเหตุ: ...\"}}`\n"
        "  * `{\"type\": \"pull_image\", \"file\": \"ชื่อไฟล์.png\", \"caption\": \"คำอธิบายภาพหน้าจอหลักฐาน\"}` (เฉพาะภาพหน้าจอจริงที่มีประโยชน์จาก EVIDENCE IMAGE MANIFEST)\n"
        "  * `{\"type\": \"signature\", \"date\": \"...\", \"unit\": \"ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ\"}` (เฉพาะท้ายรายงาน)\n"
        f"{thai_skill_block}"
    )


_SEV_THAI_MAP = {
    "critical": "สูงมาก",
    "high": "สูง",
    "medium": "ปานกลาง",
    "low": "ต่ำ",
    "info": "ข้อมูล",
    "informational": "ข้อมูล",
}


def _finding_display_title(f: dict[str, Any]) -> str:
    sv = f.get("skeptical_verdict") if isinstance(f.get("skeptical_verdict"), dict) else {}
    return str(
        f.get("title")
        or f.get("summary")
        or sv.get("title")
        or f.get("name")
        or f.get("vulnclass")
        or "ข้อค้นพบจากการตรวจสอบทางเทคนิค"
    ).strip()


def _fallback_guarantee_section(
    blocks: list[dict[str, Any]],
    section_spec: dict[str, Any],
    dossier: dict[str, Any],
) -> list[dict[str, Any]]:
    """Deterministic safety net: ensures zero missing required subsections or tables even if LLM partially omitted one."""
    existing_subs = [str(b.get("text") or "") for b in blocks if b.get("type") == "sub"]
    # For dynamic analytical sections that already produced >= 3 real subsections, never append generic boilerplate stubs!
    is_dyn_rich = bool(section_spec.get("dynamic_subsections")) and len(existing_subs) >= 3
    if not is_dyn_rich:
        for rsub in section_spec.get("subsections") or []:
            prefix_m = re.match(r"^(\d+\.\d+)", rsub.strip())
            key_token = prefix_m.group(1) if prefix_m else rsub[:16].strip()
            if not any(key_token.lower() in gs.lower() or rsub[:18].lower() in gs.lower() for gs in existing_subs):
                blocks.append({"type": "sub", "text": rsub})
                blocks.append({
                    "type": "plain",
                    "text": (
                        f"จากการรวบรวมและตรวจสอบหลักฐานของเป้าหมาย {dossier.get('task_target') or dossier.get('workspace_path') or 'ตามขอบเขตที่ได้รับแจ้ง'} "
                        f"ได้ดำเนินการวิเคราะห์ในส่วนของ {rsub} โดยอ้างอิงข้อมูลและหลักฐานที่ตรวจสอบพบจริงครบถ้วน"
                    ),
                })

    existing_tables = [b for b in blocks if b.get("type") == "table" and len(b.get("rows") or []) >= 2]
    req_tables = section_spec.get("required_tables") or []
    while len(existing_tables) < len(req_tables):
        hdr = req_tables[len(existing_tables)]
        ncol = len(hdr)
        hdr_join = " ".join(str(h) for h in hdr).lower()
        rows = [list(hdr)]

        is_ioc_tbl = any(k in hdr_join for k in ("ตัวบ่งชี้", "indicator", "ioc"))
        is_port_or_asset_tbl = any(k in hdr_join for k in ("พอร์ต", "รายการตรวจสอบ", "สถานะ", "asset", "service")) and not is_ioc_tbl

        if is_ioc_tbl:
            # Build genuine, deduplicated IoC rows from dossier IPs, SHA256 hashes, binary/script names, and endpoints
            ioc_rows: list[list[str]] = []
            seen_iocs: set[str] = set()
            corpus_blob = "\n".join(
                [str(dossier.get("task_target") or "")]
                + [str(f.get("summary") or "") + " " + str(f.get("evidence") or "") for f in (dossier.get("findings") or [])[:12]]
                + [str(a.get("value") or a.get("name") or a.get("url") or "") + " " + str(a.get("detail") or "") for a in (dossier.get("assets") or [])[:25]]
            )
            pub_ips = [ip for ip in dict.fromkeys(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", corpus_blob))
                       if not ip.startswith(("10.", "192.168.", "127.", "0."))]
            if pub_ips:
                val = ", ".join(pub_ips[:6])
                seen_iocs.add(val)
                ioc_rows.append(["External IP / C2", val, "หมายเลขไอพีภายนอกที่ตรวจพบในขอบเขตการตรวจสอบ (ใช้ปิดกั้นที่ Firewall/Proxy/EDR)"])
            sha64s = list(dict.fromkeys(re.findall(r"\b[a-f0-9]{64}\b", corpus_blob.lower())))
            for h64 in sha64s[:4]:
                if h64 not in seen_iocs:
                    seen_iocs.add(h64)
                    ioc_rows.append(["SHA256 Hash", h64, "ค่าแฮชไฟล์ไบนารีหรือ Script ของผู้โจมตีที่ตรวจพบ (ใช้ตรวจค้นใน EDR/SIEM)"])
            bins = list(dict.fromkeys(re.findall(r"\b[A-Za-z0-9._\-]+\.(?:bin|elf|exe|service|py|sh|js)\b", corpus_blob)))
            if bins:
                val = ", ".join(bins[:6])
                ioc_rows.append(["File / Artifact", val, "ชื่อไฟล์เครื่องมือไบนารี Service หรือ Script ที่ปรากฏในหลักฐาน"])
            api_paths = list(dict.fromkeys(re.findall(r"/(?:api/[A-Za-z0-9_/\-*]+|assets/[A-Za-z0-9._\-]+|latest/meta-data/[A-Za-z0-9_/\-]+)", corpus_blob)))
            if api_paths:
                ioc_rows.append(["HTTP / API Path", ", ".join(api_paths[:6]), "เส้นทาง API หรือปลายทางที่เกี่ยวข้องกับการควบคุม/เก็บรวบรวมข้อมูล"])
            if not ioc_rows:
                ioc_rows.append(["Target Indicator", _sanitize_block_text(str(dossier.get("task_target") or "-")), "ตัวบ่งชี้หลักจากขอบเขตการตรวจสอบ"])
            for r_ioc in ioc_rows[:10]:
                rows.append(([_sanitize_block_text(x) for x in r_ioc] + ["-"] * ncol)[:ncol])
        elif is_port_or_asset_tbl and dossier.get("assets"):
            seen_a: set[str] = set()
            for a in dossier["assets"][:12]:
                av = _sanitize_block_text(str(a.get("url") or a.get("value") or a.get("name") or a.get("ip") or dossier.get("task_target") or "-"))
                if not av or av in seen_a:
                    continue
                seen_a.add(av)
                adet = _sanitize_block_text(str(a.get("detail") or a.get("service") or a.get("type") or a.get("kind") or "บริการที่ตรวจพบในขอบเขต"))
                ast = str(a.get("state") or a.get("status") or "Tested").strip()
                ast_norm = "Not Tested" if ast.lower() in ("untested", "not_tested", "pending", "new") else "Tested"
                rows.append(([av, adet, ast_norm] + ["-"] * ncol)[:ncol])
        elif dossier.get("findings"):
            for idx, f in enumerate(dossier["findings"][:10], 1):
                f_title = _sanitize_block_text(_finding_display_title(f))
                raw_sev = str(f.get("severity") or "medium").lower()
                sev_th = _SEV_THAI_MAP.get(raw_sev, raw_sev)
                if ncol == 2 and any("เสี่ยง" in h or "risk" in h.lower() for h in hdr):
                    rows.append([f_title, sev_th])
                else:
                    vals = [
                        str(idx),
                        f_title,
                        sev_th,
                        _sanitize_block_text(str(f.get("target") or f.get("asset") or dossier.get("task_target") or "-")),
                        _sanitize_block_text(str(f.get("vulnclass") or "ยืนยันผลแล้ว")),
                    ]
                    rows.append((vals + ["-"] * ncol)[:ncol])
        elif (dossier.get("workspace_snapshot") or {}).get("files"):
            for f in dossier["workspace_snapshot"]["files"][:10]:
                vals = [
                    str(f.get("path") or "-"),
                    str(f.get("ext") or "-"),
                    f"{f.get('size_bytes', 0)} bytes ({f.get('sha256_prefix', '-')})",
                    (str(f.get("preview") or "ไฟล์ในขอบเขตการตรวจสอบ").splitlines()[0][:80] if f.get("preview") else "ไฟล์ในขอบเขตการตรวจสอบ"),
                ]
                rows.append((vals + ["-"] * ncol)[:ncol])
        else:
            vals = [
                _sanitize_block_text(str(dossier.get("task_target") or dossier.get("workspace_path") or dossier.get("task_title") or "เป้าหมายหลัก")),
                "System / Assessment Target",
                "Tested",
            ]
            rows.append((vals + ["-"] * ncol)[:ncol])
        tbl_block = {"type": "table", "rows": rows, "header": True}
        blocks.append(tbl_block)
        existing_tables.append(tbl_block)

    if section_spec.get("include_closing_signature"):
        if not any(b.get("type") == "signature" for b in blocks):
            blocks.append({
                "type": "note",
                "text": "รายงานฉบับนี้จัดทำขึ้นจากการตรวจสอบทางเทคนิคตามขอบเขตและหลักฐานที่ตรวจพบจริง ณ วันเวลาที่ปฏิบัติงาน ข้อมูลสำคัญได้ผ่านการคัดกรองตามหลักการป้องกันระบบแล้ว",
            })
            blocks.append({
                "type": "signature",
                "date": thai_buddhist_date(),
                "unit": "ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ",
            })
    return blocks


def _extract_allowed_hosts_for_task(
    task_target: str,
    assets: list[dict[str, Any]],
    findings: list[dict[str, Any]],
) -> set[str]:
    """Collect normalized hostnames/IPs belonging strictly to this task."""
    hosts: set[str] = set()
    def _add_from_text(val: Any) -> None:
        s = str(val or "").strip()
        if not s:
            return
        for u in re.findall(r"https?://[^\s<>'\"`)\]},;]+", s, re.IGNORECASE):
            try:
                h = (urllib.parse.urlparse(u).hostname or "").strip().lower()
                if h:
                    hosts.add(h)
            except Exception:
                pass
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s):
            hosts.add(ip)
        # Bare hostname (e.g. example.com)
        if "://" not in s and " " not in s and "/" not in s and "." in s:
            h = s.split(":", 1)[0].strip().lower()
            if h and re.fullmatch(r"[a-z0-9.-]+", h):
                hosts.add(h)

    _add_from_text(task_target)
    for a in (assets or []):
        if not isinstance(a, dict):
            continue
        for k in ("domain", "root_domain", "ip", "url", "host"):
            _add_from_text(a.get(k))
    for f in (findings or []):
        if not isinstance(f, dict):
            continue
        for k in ("url", "host", "target"):
            _add_from_text(f.get(k))
    return hosts


def _filter_screenshots_for_task(
    shots: list[dict[str, Any]],
    *,
    task_id: int,
    task_target: str = "",
    assets: list[dict[str, Any]] | None = None,
    findings: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Defense-in-depth cross-task isolation filter for report screenshots:
    rejects screenshots whose task_id, finding_id, or URL host clearly belong to another task."""
    if not shots or task_id <= 0:
        return list(shots or [])
    known_finding_ids: set[int] = set()
    for f in (findings or []):
        if not isinstance(f, dict):
            continue
        for k in ("id", "finding_id", "finding_node_id"):
            v = f.get(k)
            if v is not None and str(v).isdigit():
                known_finding_ids.add(int(v))
    allowed_hosts = _extract_allowed_hosts_for_task(task_target, assets or [], findings or [])

    kept: list[dict[str, Any]] = []
    for s in shots:
        if not isinstance(s, dict):
            continue
        s_tid = int(s.get("task_id") or 0)
        if s_tid > 0 and s_tid != task_id:
            continue
        s_fid = int(s.get("finding_id") or 0)
        if s_fid > 0 and known_finding_ids and s_fid not in known_finding_ids:
            continue
        s_url = str(s.get("final_url") or s.get("url") or "").strip()
        if s_url and allowed_hosts:
            try:
                s_host = (urllib.parse.urlparse(s_url).hostname or "").strip().lower()
            except Exception:
                s_host = ""
            if s_host:
                host_ok = any(
                    s_host == ah or s_host.endswith("." + ah) or ah.endswith("." + s_host)
                    for ah in allowed_hosts
                )
                if not host_ok:
                    continue
        kept.append(s)
    return kept


def _dedupe_evidence_screenshots(shots_raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Filter out repeated identical byte-hash captures (e.g., 3+ identical 404/error screenshots) and duplicates."""
    shots: list[dict[str, Any]] = []
    seen_hashes: set[str] = set()
    hash_counts: dict[str, int] = {}
    items: list[tuple[dict[str, Any], str]] = []
    for sh in shots_raw or []:
        rel = str(sh.get("rel_path") or sh.get("name") or "").strip()
        fp = EVIDENCE_DIR / rel if rel else None
        h_val = ""
        if fp and fp.is_file():
            try:
                h_val = hashlib.sha256(fp.read_bytes()).hexdigest()
                hash_counts[h_val] = hash_counts.get(h_val, 0) + 1
            except Exception:
                pass
        items.append((sh, h_val))
    for sh, h_val in items:
        sh_url = str(sh.get("url") or "").strip()
        # Skip broken duplicated host:port URLs (e.g. http://IP:8099/IP:8099 returning generic Not Found)
        if sh_url:
            try:
                p_u = urllib.parse.urlparse(sh_url)
                if p_u.netloc and p_u.path.strip("/") == p_u.netloc:
                    continue
            except Exception:
                pass
        if h_val:
            if hash_counts.get(h_val, 0) >= 3 or h_val in seen_hashes:
                continue
            seen_hashes.add(h_val)
        shots.append(sh)
    return shots


_PULL_IMAGE_INLINE_RE = re.compile(
    r"\[\[\s*(?:PULL_IMAGE|IMAGE|IMG|SCREENSHOT)\s*:\s*([^\]|]+?)(?:\s*\|\s*([^\]]*))?\s*\]\]",
    re.IGNORECASE,
)


def _match_screenshot_record(
    ref: str,
    shots: list[dict[str, Any]],
    *,
    finding_id: int = 0,
    url_hint: str = "",
) -> dict[str, Any] | None:
    """Resolve a model-specified filename / shot_id / URL / finding_id to a captured screenshot."""
    raw = (ref or "").strip().strip("`\"'")
    raw_low = raw.lower()
    base_low = os.path.basename(raw_low) if raw_low else ""
    stem_low = os.path.splitext(base_low)[0] if base_low else ""
    url_low = (url_hint or "").strip().lower()

    # 1) Exact rel_path / filename / shot_id match
    if raw_low:
        for s in shots:
            rp = str(s.get("rel_path") or "").lower()
            nm = str(s.get("name") or "").lower()
            sid = str(s.get("id") or "").lower()
            if raw_low in (rp, nm, sid) or (base_low and base_low in (nm, os.path.basename(rp))) or (stem_low and stem_low == sid):
                return s

    # 2) Exact or suffix URL/path match (e.g. "/app.js", "app.js", "https://target/styles.css")
    for needle in (url_low, raw_low):
        if not needle:
            continue
        for s in shots:
            su = str(s.get("url") or "").lower()
            if not su:
                continue
            spath = urllib.parse.urlparse(su).path.lower()
            if needle == su or needle == spath or (len(needle) >= 4 and (su.endswith(needle) or spath.endswith("/" + needle.lstrip("/")))):
                return s

    # 3) Explicit finding_id match
    if finding_id > 0:
        for s in shots:
            if int(s.get("finding_id") or 0) == finding_id:
                return s

    # 4) Fuzzy caption/filename keyword match (e.g. "finding_42", "styles", "login")
    if raw_low:
        m_fid = re.search(r"(?:finding[_#-]?|f#)(\d+)", raw_low)
        if m_fid:
            fid_num = int(m_fid.group(1))
            for s in shots:
                if int(s.get("finding_id") or 0) == fid_num:
                    return s
        for s in shots:
            cap_low = str(s.get("caption") or "").lower()
            su_low = str(s.get("url") or "").lower()
            if stem_low and len(stem_low) >= 4 and (stem_low in su_low or stem_low in cap_low):
                return s
    return None


def pull_image_for_slot(
    ref: str,
    *,
    task_id: int,
    shots: list[dict[str, Any]],
    caption: str = "",
    finding_id: int = 0,
    url_hint: str = "",
    target_origin: str = "",
    workspace_path: str = "",
    auto_capture_missing_urls: bool = True,
) -> tuple[dict[str, Any] | None, str]:
    """Deterministic `pull_image` resolver:
    Takes a lightweight slot specified by the model (filename, shot_id, finding_id, or URL)
    and returns `(figure_block, resolution_source)` ready for assemble.py (.docx) & Markdown."""
    matched = _match_screenshot_record(ref, shots, finding_id=finding_id, url_hint=url_hint)
    if matched:
        rel = str(matched.get("rel_path") or matched.get("name") or "")
        if (EVIDENCE_DIR / rel).is_file():
            sh_cap = str(caption or matched.get("caption") or matched.get("title") or "").strip()
            sh_url = str(matched.get("url") or "").strip()
            full_cap = f"{sh_cap} ({sh_url})" if (sh_cap and sh_url and sh_url not in sh_cap) else (sh_cap or sh_url or "หลักฐานภาพหน้าจอ")
            return ({
                "type": "figure",
                "image": rel,
                "image_url": str(matched.get("image_url") or ""),
                "caption": full_cap,
                "width_cm": 15.0,
                "border": True,
            }, "matched_shot")

    # Check direct image file inside EVIDENCE_DIR / task folder / workspace
    raw = (ref or "").strip().strip("`\"'")
    if raw and not re.match(r"^https?://", raw, re.IGNORECASE):
        cand_paths = [
            EVIDENCE_DIR / raw,
            EVIDENCE_DIR / f"task-{task_id}" / os.path.basename(raw),
            EVIDENCE_DIR / os.path.basename(raw),
        ]
        if workspace_path:
            cand_paths.append(Path(workspace_path) / raw)
            cand_paths.append(Path(workspace_path) / os.path.basename(raw))
        for cp in cand_paths:
            try:
                if cp.is_file() and cp.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp"):
                    # Ensure file lives under EVIDENCE_DIR so assemble.py & web preview can both read it
                    try:
                        rel_str = str(cp.resolve().relative_to(EVIDENCE_DIR.resolve()))
                    except ValueError:
                        dst_dir = EVIDENCE_DIR / f"task-{max(0, int(task_id or 0))}"
                        dst_dir.mkdir(parents=True, exist_ok=True)
                        dst = dst_dir / os.path.basename(cp.name)
                        shutil.copy2(cp, dst)
                        rel_str = str(dst.resolve().relative_to(EVIDENCE_DIR.resolve()))
                    return ({
                        "type": "figure",
                        "image": rel_str,
                        "caption": caption or os.path.basename(rel_str),
                        "width_cm": 15.0,
                        "border": True,
                    }, "local_file")
            except Exception:
                continue

    # On-demand live capture if model placed an HTTP URL (or target-relative /path) not yet screenshotted
    if auto_capture_missing_urls:
        live_url = ""
        if url_hint and re.match(r"^https?://", url_hint, re.IGNORECASE):
            live_url = url_hint.strip()
        elif raw and re.match(r"^https?://", raw, re.IGNORECASE):
            live_url = raw
        elif raw.startswith("/") and target_origin:
            live_url = urllib.parse.urljoin(target_origin.rstrip("/") + "/", raw)
        if live_url:
            try:
                import screenshot_manager as _sm
                cap_res = _sm.capture_screenshot(
                    task_id=task_id,
                    url=live_url,
                    caption=caption or f"Report Evidence ({live_url})",
                    finding_id=finding_id,
                    source="report_pull",
                    full_page=False,
                    dedupe=True,
                )
                if cap_res.get("ok") and cap_res.get("screenshot"):
                    sh = cap_res["screenshot"]
                    shots.append(sh)
                    sh_cap = str(caption or sh.get("caption") or "").strip()
                    full_cap = f"{sh_cap} ({live_url})" if (sh_cap and live_url not in sh_cap) else (sh_cap or live_url)
                    return ({
                        "type": "figure",
                        "image": str(sh.get("rel_path") or sh.get("name") or ""),
                        "image_url": str(sh.get("image_url") or ""),
                        "caption": full_cap,
                        "width_cm": 15.0,
                        "border": True,
                    }, "live_captured")
            except Exception:
                pass

    return None, "unresolved"


def pull_images_into_blocks(
    blocks: list[dict[str, Any]],
    *,
    task_id: int,
    dossier: dict[str, Any],
    auto_capture_missing_urls: bool = True,
    auto_place_unplaced_findings: bool = True,
    append_remaining_appendix: bool = True,
    strict_three_sections: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Post-LLM deterministic Image Puller:
    1) Expands every model-placed `pull_image`/`figure` block and inline `[[PULL_IMAGE: file | caption]]`
       marker into a real verified `figure` block pointing to the PNG in `pipeline/evidence/task-<id>/`.
    2) Auto-places remaining finding-linked screenshots inline right inside the matching finding subsection.
    3) Appends any unplaced general evidence screenshots cleanly at the end without duplicates."""
    shots_raw: list[dict[str, Any]] = list(dossier.get("evidence_screenshots") or [])
    if not shots_raw and task_id > 0:
        try:
            import screenshot_manager as _sm
            shots_raw = list((_sm.list_screenshots(task_id).get("screenshots") or []))
        except Exception:
            shots_raw = []
    shots_raw = _filter_screenshots_for_task(
        shots_raw,
        task_id=task_id,
        task_target=str(dossier.get("task_target") or ""),
        assets=dossier.get("assets") if isinstance(dossier.get("assets"), list) else [],
        findings=dossier.get("findings") if isinstance(dossier.get("findings"), list) else [],
    )

    shots = _dedupe_evidence_screenshots(shots_raw)
    valid_rels = {str(s.get("rel_path") or s.get("name") or "").strip() for s in shots}

    target_origin = ""
    raw_target = str(dossier.get("task_target") or "").strip()
    if raw_target:
        t_m = re.search(r"https?://[^\s<>'\"`)\]}]+", raw_target, re.IGNORECASE)
        if t_m:
            p = urllib.parse.urlparse(t_m.group(0))
            target_origin = f"{p.scheme}://{p.netloc}"
    workspace_path = str(dossier.get("workspace_path") or "")

    stats = {
        "from_model_slots": 0,
        "live_captured": 0,
        "auto_inlined": 0,
        "appendix_attached": 0,
        "unresolved_slots": 0,
        "pulled_total": 0,
    }
    used_rel_paths: set[str] = set()
    resolved_blocks: list[dict[str, Any]] = []

    def _register_fig(fig: dict[str, Any], mode: str):
        rel = str(fig.get("image") or "").strip()
        if rel:
            if rel in used_rel_paths:
                return
            if shots_raw and valid_rels and rel.startswith(f"task-{task_id}/") and rel not in valid_rels:
                return
            used_rel_paths.add(rel)
        resolved_blocks.append(fig)
        stats["pulled_total"] += 1
        if mode == "live_captured":
            stats["live_captured"] += 1
            stats["from_model_slots"] += 1
        elif mode in ("matched_shot", "local_file"):
            stats["from_model_slots"] += 1

    # Stage 1: Resolve all explicit model blocks & inline [[PULL_IMAGE: ...]] markers at exact positions
    cur_sec_idx = 0
    for b in blocks:
        ty = str(b.get("type") or "").strip().lower()
        if ty == "heading":
            cur_sec_idx += 1
        if ty in ("pull_image", "image_slot", "figure", "placeholder"):
            # In strict NCSA 3-section mode, never drop screenshots inside Section 1 (Scope); defer to Section 2
            if strict_three_sections and cur_sec_idx < 2 and ty in ("pull_image", "image_slot"):
                continue
            ref = str(b.get("image") or b.get("file") or b.get("filename") or "").strip()
            url_hint = str(b.get("url") or "").strip()
            fid_hint = int(b.get("finding_id") or 0) if str(b.get("finding_id") or "").isdigit() else 0
            cap = str(b.get("caption") or "").strip()
            if ref or url_hint or fid_hint > 0:
                fig, mode = pull_image_for_slot(
                    ref,
                    task_id=task_id,
                    shots=shots,
                    caption=cap,
                    finding_id=fid_hint,
                    url_hint=url_hint,
                    target_origin=target_origin,
                    workspace_path=workspace_path,
                    auto_capture_missing_urls=auto_capture_missing_urls,
                )
                if fig:
                    _register_fig(fig, mode)
                else:
                    stats["unresolved_slots"] += 1
                    stats["dropped_placeholders"] = int(stats.get("dropped_placeholders") or 0) + 1
            elif ty != "placeholder":
                resolved_blocks.append(b)
            else:
                stats["dropped_placeholders"] = int(stats.get("dropped_placeholders") or 0) + 1
            continue

        # Check text-bearing blocks for inline [[PULL_IMAGE: filename | caption]] tags
        if ty in ("plain", "bullet", "dash", "numbered", "lead", "note") and isinstance(b.get("text"), str):
            txt = b["text"]
            matches = list(_PULL_IMAGE_INLINE_RE.finditer(txt))
            if matches:
                cleaned_txt = _PULL_IMAGE_INLINE_RE.sub("", txt).strip()
                if cleaned_txt:
                    b_copy = dict(b)
                    b_copy["text"] = cleaned_txt
                    resolved_blocks.append(b_copy)
                for m in matches:
                    ref_tok = (m.group(1) or "").strip()
                    cap_tok = (m.group(2) or "").strip()
                    fig, mode = pull_image_for_slot(
                        ref_tok,
                        task_id=task_id,
                        shots=shots,
                        caption=cap_tok,
                        target_origin=target_origin,
                        workspace_path=workspace_path,
                        auto_capture_missing_urls=auto_capture_missing_urls,
                    )
                    if fig:
                        _register_fig(fig, mode)
                    else:
                        stats["unresolved_slots"] += 1
                        stats["dropped_placeholders"] = int(stats.get("dropped_placeholders") or 0) + 1
                continue

        resolved_blocks.append(b)

    # Stage 2: Smart inline placement for unplaced finding-linked screenshots right under matching sections
    if auto_place_unplaced_findings and shots:
        unplaced_finding_shots = [
            s for s in shots
            if str(s.get("rel_path") or "").strip() not in used_rel_paths
            and (int(s.get("finding_id") or 0) > 0 or str(s.get("source") or "") == "auto_finding")
        ]
        for sh in unplaced_finding_shots:
            rel = str(sh.get("rel_path") or sh.get("name") or "").strip()
            if not rel or rel in used_rel_paths or not (EVIDENCE_DIR / rel).is_file():
                continue
            fid = int(sh.get("finding_id") or 0)
            sh_url = str(sh.get("url") or "")
            sh_path = urllib.parse.urlparse(sh_url).path.strip()
            # Build strong matching tokens (finding ID, specific endpoint path like /app.js or /api/documents)
            tokens: list[str] = []
            if fid > 0:
                tokens.extend([f"finding #{fid}", f"finding {fid}", f"#{fid}"])
            if sh_path and len(sh_path) >= 4 and sh_path != "/":
                tokens.append(sh_path.lower())
                if os.path.basename(sh_path) and len(os.path.basename(sh_path)) >= 4:
                    tokens.append(os.path.basename(sh_path).lower())

            # Find best matching content block (preferring Section 2+ finding details, NEVER Section 1 Scope)
            insert_idx = -1
            scan_sec = 0
            for idx_b, blk in enumerate(resolved_blocks):
                bty = str(blk.get("type") or "")
                if bty == "heading":
                    scan_sec += 1
                    continue
                if strict_three_sections and scan_sec < 2:
                    continue
                if bty in ("signature", "figure", "placeholder"):
                    continue
                btxt = " ".join([
                    str(blk.get("text") or ""),
                    str(blk.get("label") or ""),
                    " ".join(str(x) for x in (blk.get("lines") or [])) if bty == "code" else "",
                ]).lower()
                if any(tok in btxt for tok in tokens):
                    insert_idx = idx_b + 1
                    # Advance past an immediately following code/bullet block of the same finding
                    while insert_idx < len(resolved_blocks) and resolved_blocks[insert_idx].get("type") in ("code", "bullet", "dash"):
                        insert_idx += 1
                    break

            if insert_idx > 0:
                sh_cap = str(sh.get("caption") or sh.get("title") or "").strip()
                full_cap = f"{sh_cap} ({sh_url})" if (sh_cap and sh_url and sh_url not in sh_cap) else (sh_cap or sh_url or "หลักฐานภาพหน้าจอ")
                fig_blk = {
                    "type": "figure",
                    "image": rel,
                    "image_url": str(sh.get("image_url") or ""),
                    "caption": full_cap,
                    "width_cm": 15.0,
                    "border": True,
                }
                resolved_blocks.insert(insert_idx, fig_blk)
                used_rel_paths.add(rel)
                stats["auto_inlined"] += 1
                stats["pulled_total"] += 1

    # Stage 3: Append any remaining unplaced screenshots cleanly
    # - In strict NCSA 3-section mode: insert as subsection 2.x right before Section 3 (NEVER add a 4th top-level heading!)
    # - In other templates: append as Visual Evidence Appendix before trailing signature
    if append_remaining_appendix and shots:
        remaining = [
            s for s in shots[:12]
            if str(s.get("rel_path") or "").strip() not in used_rel_paths
            and (EVIDENCE_DIR / str(s.get("rel_path") or s.get("name") or "")).is_file()
        ]
        if remaining:
            if strict_three_sections:
                sec2_subs = [
                    str(b.get("text") or "")
                    for b in resolved_blocks
                    if b.get("type") == "sub" and re.match(r"^\s*2\.(\d+)", str(b.get("text") or ""))
                ]
                next_sub_num = max(
                    [int(re.match(r"^\s*2\.(\d+)", s).group(1)) for s in sec2_subs] or [3]
                ) + 1
                existing_figs = sum(1 for b in resolved_blocks if b.get("type") in ("figure", "diagram", "placeholder"))
                first_n = existing_figs + 1
                last_n = existing_figs + len(remaining)
                fig_ref = f"ตามรูปภาพที่ {first_n}" if first_n == last_n else f"ตามรูปภาพที่ {first_n} ถึง {last_n}"
                appendix_blocks: list[dict[str, Any]] = [
                    {"type": "sub", "text": f"2.{next_sub_num} หลักฐานภาพหน้าจอจากการตรวจสอบทางเทคนิค"},
                    {
                        "type": "plain",
                        "text": f"ภาพหน้าจอหลักฐานจริงที่บันทึกได้ระหว่างการตรวจสอบทางเทคนิคจำนวน {len(remaining)} รายการ แสดงรายละเอียดไว้{fig_ref}",
                    },
                ]
            else:
                appendix_blocks = [
                    {"type": "heading", "text": "ภาคผนวกหลักฐานภาพหน้าจอจากการตรวจสอบ (Visual Evidence Screenshots)"},
                    {
                        "type": "plain",
                        "text": f"ภาพหน้าจอหลักฐานจริงเพิ่มเติมจำนวน {len(remaining)} รายการจากการตรวจสอบทางเทคนิค เพื่อประกอบการยืนยันสถานะระบบและซอร์สโค้ดฝั่งไคลเอนต์",
                    },
                ]
            for sh in remaining:
                rel = str(sh.get("rel_path") or sh.get("name") or "").strip()
                sh_cap = str(sh.get("caption") or sh.get("title") or "").strip()
                sh_url = str(sh.get("url") or "").strip()
                full_cap = f"{sh_cap} ({sh_url})" if (sh_cap and sh_url and sh_url not in sh_cap) else (sh_cap or sh_url or "หลักฐานภาพหน้าจอ")
                appendix_blocks.append({
                    "type": "figure",
                    "image": rel,
                    "image_url": str(sh.get("image_url") or ""),
                    "caption": full_cap,
                    "width_cm": 14.8 if strict_three_sections else 15.0,
                    "border": True,
                })
                used_rel_paths.add(rel)
                stats["appendix_attached"] += 1
                stats["pulled_total"] += 1

            if strict_three_sections:
                sec3_idx = next(
                    (
                        i for i, blk in enumerate(resolved_blocks)
                        if blk.get("type") == "heading" and re.match(r"^\s*3\.", str(blk.get("text") or ""))
                    ),
                    -1,
                )
                if sec3_idx >= 0:
                    resolved_blocks = resolved_blocks[:sec3_idx] + appendix_blocks + resolved_blocks[sec3_idx:]
                else:
                    sig_idx = next((i for i in range(len(resolved_blocks) - 1, -1, -1) if resolved_blocks[i].get("type") == "signature"), -1)
                    if sig_idx >= 0:
                        resolved_blocks = resolved_blocks[:sig_idx] + appendix_blocks + resolved_blocks[sig_idx:]
                    else:
                        resolved_blocks.extend(appendix_blocks)
            else:
                # Insert right before trailing signature block if one exists
                sig_idx = next((i for i in range(len(resolved_blocks) - 1, -1, -1) if resolved_blocks[i].get("type") == "signature"), -1)
                if sig_idx >= 0:
                    resolved_blocks = resolved_blocks[:sig_idx] + appendix_blocks + resolved_blocks[sig_idx:]
                else:
                    resolved_blocks.extend(appendix_blocks)

    return resolved_blocks, stats


def _render_markdown_from_spec(spec: dict[str, Any]) -> str:
    lines: list[str] = []
    for idx, t in enumerate(spec.get("titles") or []):
        if idx == 0:
            lines.append(f"# {t}")
        else:
            lines.append(f"**{t}**")
    if spec.get("date"):
        lines.append(f"*{spec['date']}*")
    lines.append("")
    lines.append("---")
    lines.append("")

    fig_no = 0
    for b in spec.get("blocks") or []:
        ty = b.get("type")
        if ty == "heading":
            lines.append(f"\n## {b.get('text', '')}\n")
        elif ty == "sub":
            lines.append(f"\n### {b.get('text', '')}\n")
        elif ty == "plain":
            lines.append(f"{b.get('text', '')}\n")
        elif ty == "lead":
            lines.append(f"**{b.get('label', '')}** {b.get('text', '')}\n")
        elif ty == "bullet":
            lines.append(f"- {b.get('text', '')}")
        elif ty == "dash":
            lines.append(f"  - {b.get('text', '')}")
        elif ty == "numbered":
            lines.append(f"{b.get('n', 1)}. {b.get('text', '')}")
        elif ty == "status":
            lines.append(f"\n> **สถานะ:** {b.get('value', '')}\n")
        elif ty in ("code", "code_card"):
            title_c = b.get("title") or ""
            src_c = b.get("source") or ""
            if title_c:
                lines.append(f"\n**`{title_c}`**" + (f" *({src_c})*" if src_c else ""))
            lines.append("```python")
            for ln in b.get("lines") or []:
                if isinstance(ln, (list, tuple)) and len(ln) >= 2:
                    lines.append(f"{str(ln[0]):>3s} | {ln[1]}")
                else:
                    lines.append(str(ln))
            lines.append("```")
            if b.get("caption"):
                fig_no += 1
                lines.append(f"*รูปภาพที่ {fig_no}: {b['caption']}*\n")
        elif ty == "callout":
            lines.append(f"\n> **{b.get('label', 'หมายเหตุ:').strip()}** {b.get('text', '')}\n")
        elif ty == "diagram":
            fig_no += 1
            d_cap = b.get("caption", "เส้นทางการโจมตีที่สรุปจากหลักฐาน")
            lines.append(f"\n> **[แผนผังรูปภาพที่ {fig_no}]** {d_cap}\n")
        elif ty == "hash_grid":
            items = b.get("items") or []
            if items:
                lines.append("\n| ไฟล์ | SHA256 | ไฟล์ | SHA256 |")
                lines.append("| --- | --- | --- | --- |")
                half = (len(items) + 1) // 2
                for r_i in range(half):
                    p1 = items[r_i]
                    p2 = items[r_i + half] if (r_i + half) < len(items) else ["", ""]
                    lines.append(f"| `{p1[0]}` | `{p1[1]}` | `{p2[0]}` | `{p2[1]}` |")
                lines.append("")
        elif ty == "table":
            rows = b.get("rows") or []
            if rows:
                hdr = [str(c).replace("|", "\\|").replace("\n", " ") for c in rows[0]]
                lines.append("\n| " + " | ".join(hdr) + " |")
                lines.append("| " + " | ".join(["---"] * len(hdr)) + " |")
                for r in rows[1:]:
                    cells = [str(c).replace("|", "\\|").replace("\n", " ") for c in r]
                    lines.append("| " + " | ".join(cells) + " |")
                if b.get("caption"):
                    lines.append(f"\n*ตาราง: {b['caption']}*")
                lines.append("")
        elif ty in ("figure", "placeholder"):
            fig_no += 1
            cap = b.get("caption", "")
            img = b.get("image", "")
            img_url = b.get("image_url", "")
            if ty == "figure" and img:
                if img_url:
                    lines.append(f"\n![รูปภาพที่ {fig_no}: {cap}]({img_url})\n")
                    lines.append(f"*รูปภาพที่ {fig_no}: {cap} (`{img}`)*\n")
                else:
                    lines.append(f"\n> **[รูปภาพที่ {fig_no}]** `{img}` - {cap}\n")
            else:
                lines.append(f"\n> **[กรอบรูปภาพที่ {fig_no}]** {cap}\n")
        elif ty == "note":
            lines.append(f"\n**หมายเหตุ:** {b.get('text', '')}\n")
        elif ty == "signature":
            lines.append("\n---")
            lines.append(f"**{b.get('unit', 'ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ')}**  ")
            lines.append(f"{b.get('date', '')}\n")

    return "\n".join(lines).strip() + "\n"


def _extract_any_json_obj(raw_text: str) -> dict[str, Any]:
    cleaned = re.sub(r"<think>.*?</think>", "", raw_text or "", flags=re.S).strip()
    cands = []
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.S)
    if fence:
        cands.append(fence.group(1))
    obj_m = re.search(r"\{.*\}", cleaned, re.S)
    if obj_m:
        cands.append(obj_m.group(0))
    for c in cands:
        try:
            obj = json.loads(c)
            if isinstance(obj, dict):
                return obj
        except Exception:
            continue
    return {}


def _plan_holistic_report(
    model: str,
    bp: dict[str, Any],
    sections: list[dict[str, Any]],
    dossier: dict[str, Any],
    dossier_prompt: str,
    custom_title: str,
    thinking_mode: str = "low",
) -> dict[str, Any]:
    """Stage 1 (1 fast LLM call): Synthesize evidence into a cohesive report title, dynamic subsections
    tailored to the actual task evidence, cross-section fact sheet, and Attack Path diagram spec."""
    tlp = str(bp.get("tlp_prefix") or "[TLP:AMBER]").strip()
    dyn_secs = [
        {"id": s["id"], "title": s["title"], "target_count": int(s.get("target_subsection_count") or 5)}
        for s in sections
        if s.get("dynamic_subsections")
    ]
    ex_dyn_id = dyn_secs[0]["id"] if dyn_secs else "sec-2"
    ex_dyn_num = re.match(r"^(\d+)", str(next((s["title"] for s in sections if s["id"] == ex_dyn_id), "2"))).group(1) if dyn_secs else "2"
    sys_p = (
        "คุณคือหัวหน้าทีมวิเคราะห์ภัยคุกคามไซเบอร์ (Lead Threat Intelligence & Forensics Architect)\n"
        "อ่านข้อมูลหลักฐานทั้งหมด แล้ววางโครงร่างหลักของรายงานภาษาไทยให้สอดคล้องกับหลักฐานจริง 100% (ห้ามลอกเคสอื่นที่ไม่เกี่ยว และห้ามใส่คำว่า ARTEX, Task #N, Finding ID, Control Plane หรือ TestOnly ในชื่อรายงาน หัวข้อย่อย หรือป้ายแผนผังเด็ดขาด)\n"
        "ใช้สำนวน SOC ไทย-อังกฤษธรรมชาติ (เช่น Script, Lateral Movement, Cloud, Security Headers, Port, Host, log, OSINT) และห้ามคาดเดาวันที่เกิดเหตุจากชื่อโฟลเดอร์\n"
        "ตอบเป็น JSON Object เท่านั้น ตามโครงสร้างนี้:\n"
        "{\n"
        f'  "report_title": "{tlp} รายงานผลการตรวจสอบ... (ระบุประเภทงานและเป้าหมายจริงของภารกิจให้ชัดเจน ห้ามใส่คำว่า Script/C2 หากไม่มีไฟล์ Script หรือ C2 ในหลักฐานจริง)",\n'
        '  "subtitle": "วันที่จัดทำรายงาน ...",\n'
        '  "cross_section_digest": ["ข้อเท็จจริงหลักข้อ 1 (จำนวน Script/โฮสต์/C2/บัญชีสำคัญ)", "ข้อเท็จจริงหลักข้อ 2...", "...สูงสุด 8 ข้อ"],\n'
        '  "dynamic_subsections": {\n'
        f'    "{ex_dyn_id}": ["{ex_dyn_num}.1 ...", "{ex_dyn_num}.2 ...", "{ex_dyn_num}.3 ..."] (ตั้งจำนวน 4-8 หัวข้อย่อยตามปริมาณหลักฐานจริงของภารกิจ เช่น กรณีมีทั้งชุด Script ภายในและ C2 ภายนอกให้ครอบคลุมทั้ง 2.1/2.1.1-2.1.5 ฝั่ง Script, 2.2 ฝั่ง C2/ภายนอก, 2.3 แผนผังเส้นทางการโจมตี, 2.4 IoC/MITRE/SHA256)\n'
        '  },\n'
        '  "attack_path_diagram": {\n'
        '    "caption": "แผนผังเส้นทางการโจมตีและความเชื่อมโยงของระบบที่สรุปจากหลักฐาน",\n'
        '    "layers": [\n'
        '      [{"id": "n1", "title": "<ชื่อโฮสต์/C2 จริงจาก Dossier <=20>", "subtitle": "<IP/ASN จริง <=26>", "tone": "red"}, {"id": "n2", "title": "<ระบบเป้าหมายหลักจริง <=20>", "subtitle": "<IP/Port จริง <=26>", "tone": "orange"}],\n'
        '      [{"id": "n3", "title": "<บริการ/โฮสต์ที่ตรวจพบจริง 1>", "subtitle": "<Port/ไฟล์จริง <=26>", "tone": "red"}, {"id": "n4", "title": "<บริการ/โฮสต์ที่ตรวจพบจริง 2>", "subtitle": "<Port/ไฟล์จริง <=26>", "tone": "red"}],\n'
        '      [{"id": "n5", "title": "<ระบบผลกระทบ/เป้าหมายจริง 1>", "subtitle": "<รายละเอียดจริง <=26>", "tone": "purple"}, {"id": "n6", "title": "<ระบบผลกระทบ/เป้าหมายจริง 2>", "subtitle": "<รายละเอียดจริง <=26>", "tone": "blue"}]\n'
        '    ] (ต้องใส่ชื่อ IP/พอร์ต/บริการจริงจาก TASK DOSSIER เท่านั้น! ห้ามใส่คำ placeholder เช่น "โฮสต์/ระบบกลาง 1" หรือ "IP/ASN"! จัดเป็น 2-3 ชั้นจากบนลงล่าง แถวละ 2-4 โหนด),\n'
        '    "edges": [\n'
        '      {"from": "n1", "to": "n2", "label": "<ป้ายสั้น <=14>", "dashed": false}\n'
        '    ],\n'
        '    "note": "หมายเหตุ: เส้นทึบยืนยันจากหลักฐานจริง ส่วนเส้นประรอตรวจยืนยันจาก log ภายในองค์กร"\n'
        '  }\n'
        "}\n\n"
        "=== MANDATORY WRITING SKILL: thai-clear-technical-writing (APPLY 100% IN FULL — ZERO REDUCTION) ===\n"
        f"{_load_thai_clear_writing_skill()}\n"
        "=== END OF MANDATORY WRITING SKILL ==="
    )
    planner_notes = bp.get("planner_instructions") or []
    planner_txt = ("\nคำแนะนำเฉพาะของแม่แบบ:\n" + "\n".join(f"- {x}" for x in planner_notes) + "\n") if planner_notes else ""
    usr_p = (
        f"หัวข้อหลักทั้งหมดของรายงาน: {json.dumps([{'id': s['id'], 'title': s['title']} for s in sections], ensure_ascii=False)}\n"
        f"หัวข้อที่ต้องออกแบบหัวข้อย่อย (`dynamic_subsections`) ให้ตรงกับหลักฐานจริงของภารกิจ: {json.dumps(dyn_secs, ensure_ascii=False)}\n"
        + planner_txt
        + (f"ชื่อเรื่องที่ผู้ใช้ระบุเอง (ถ้ามีให้ใช้เป็นหลัก): {custom_title}\n" if custom_title.strip() else "")
        + f"\n=== TASK DOSSIER ===\n{dossier_prompt[:52000]}\n\nส่ง JSON โครงร่างหลักเดี๋ยวนี้:"
    )
    try:
        raw = _call_litellm_json(model=model, system_prompt=sys_p, user_prompt=usr_p, max_tokens=2600, timeout=120, thinking_mode=thinking_mode)
        return _extract_any_json_obj(raw)
    except Exception:
        return {}


def _group_sections_into_batches(sections: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Group sections into 3-5 smart batches so related sections share context and run 3-4x faster without timeouts."""
    batches: list[list[dict[str, Any]]] = []
    cur_batch: list[dict[str, Any]] = []
    cur_weight = 0
    for s in sections:
        if s.get("expect_hash_grid") and not s.get("required_tables") and not s.get("subsections"):
            if cur_batch:
                batches.append(cur_batch)
                cur_batch, cur_weight = [], 0
            batches.append([s])
            continue
        n_subs = len(s.get("subsections") or [])
        n_tbls = len(s.get("required_tables") or [])
        n_cards = int(s.get("expect_code_cards") or 0)
        weight = 1 + n_subs + n_tbls + n_cards
        # Heavy deep-dive section (like Section 3 with 5-7 subsections + code cards) gets its own dedicated full-budget call
        if weight >= 6:
            if cur_batch:
                batches.append(cur_batch)
                cur_batch, cur_weight = [], 0
            batches.append([s])
            continue
        if cur_batch and (len(cur_batch) >= 3 or cur_weight + weight > 6):
            batches.append(cur_batch)
            cur_batch, cur_weight = [], 0
        cur_batch.append(s)
        cur_weight += weight
    if cur_batch:
        batches.append(cur_batch)
    return batches


_CANONICAL_PRODUCTS = (
    "OpenSSH", "OpenSSL", "Ubuntu", "Debian", "Alpine", "Nginx", "Apache",
    "WordPress", "PostgreSQL", "MySQL", "Redis", "MongoDB", "Docker",
    "Kubernetes", "Jenkins", "GitLab", "Werkzeug", "Python", "OSINT",
    "Cloudflare", "GreyNoise", "Shodan", "Censys", "NemesIIS",
)
_OWNERSHIP_PATCH_RE = re.compile(
    r"(?i)(?:อัปเกรด(?:หรือ)?แพตช์|แพตช์ไลบรารี|อัปเกรดไลบรารี|แพตช์(?:ช่องโหว่)?\s*CVE-|ปิดพอร์ต\s*(?:\d+|22)\s*บน(?:เครื่อง|เซิร์ฟเวอร์)?เป้าหมาย|อัปเกรด\s*OpenSSH\s*บน\s*\d{1,3}\.)"
)
_OWNERSHIP_NEG_RE = re.compile(r"(?:ห้าม|ไม่สามารถ|ไม่ควร|ไม่ใช่เครื่องขององค์กร)")
_CRED_BOILERPLATE_RE = re.compile(
    r"(?:และมีการ|พร้อม|มีการ)?ปกปิดค่า\s*credential\s*บางส่วน\s*(?:\([^)]*\)\s*)?เพื่อใช้ยืนยันการเปลี่ยนรหัสผ่าน(?:\s*โดยไม่เปิดเผยค่าเต็มของรหัสผ่านหรือโทเค็นใดๆ\s*ในเนื้อหารายงาน)?|"
    r"(?:และ|พร้อม)?ยืนยันการปกปิดค่า\s*credential\s*จริงทั้งหมด"
)
_TEMPLATE_RESIDUE_RE = re.compile(
    r"\[\s*พื้นที่สำหรับแนบภาพหน้าจอ\s*\]|\{\{[^}]{1,80}\}\}|\bARTEX\s*Task\s*#\d+\b|\bFinding\s*(?:ID|#)\s*:?\s*\d+\b",
    re.IGNORECASE,
)
_DANGLING_FIG_REF_RE = re.compile(r"\s*(?:ดังแสดง|แสดงรายละเอียดไว้)?ตามรูปภาพที่\s*\d+(?:\s*ถึง\s*\d+)?")


def _edit_distance_le1(a: str, b: str) -> bool:
    """Return True if strings a and b differ by exactly 1 substitution/insertion/deletion (case-sensitive length>=5)."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1 or min(la, lb) < 5:
        return False
    if la == lb:
        return sum(1 for ca, cb in zip(a, b) if ca != cb) == 1
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    i = j = diffs = 0
    while i < la and j < lb:
        if a[i] != b[j]:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
        else:
            i += 1
            j += 1
    return True


def report_lint(
    blocks: list[dict[str, Any]],
    dossier: Optional[dict[str, Any]] = None,
    assessment_mode: str = "own_asset",
    has_credentials: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Deterministic post-LLM safety & quality lint before DOCX/MD compilation.
    Covers: (1) placeholder stripping & figure ref cleanup, (2) CJK & translation scrub,
    (3) canonical product typo correction, (4) evidence whitelist & disproven CVE guard,
    (5) attacker-infra ownership remediation guard, (6) conditional credential note & residue guard."""
    d = dossier or {}
    sm = d.get("standards_mapping") or {}
    amode = str(assessment_mode or d.get("assessment_mode") or "own_asset").strip().lower()

    # Build canonical product list from observed stack + known security products
    canonical_products: list[str] = list(_CANONICAL_PRODUCTS)
    for sc in (d.get("software_cves") or []):
        prod = str(sc.get("product") or "").strip()
        if prod and len(prod) >= 5 and prod not in canonical_products:
            canonical_products.append(prod)
    for sv in ((d.get("target_stack_profile") or {}).get("observed_services") or []):
        tok = str(sv).split()[0].split("_")[0].strip()
        if tok and len(tok) >= 5 and tok not in canonical_products:
            canonical_products.append(tok)

    # Build evidence whitelists & disproven sets
    confirmed_cwes = {str(c).upper() for c in (sm.get("cwes") or [])}
    confirmed_mitre_codes = {str(m).split()[0].upper() for m in (sm.get("mitre_techniques") or [])}
    for md in (sm.get("mitre_detailed") or []):
        if md.get("side") == "target_behavior":
            confirmed_mitre_codes.add(str(md.get("technique") or "").split()[0].upper())
    disproven_cves = {
        str(fc.get("cve") or fc.get("id") or "").upper()
        for fc in (d.get("filtered_cves") or sm.get("filtered_cves") or [])
        if (fc.get("cve") or fc.get("id"))
    } | {
        str(tc.get("cve") or tc.get("id") or "").upper()
        for tc in (d.get("threat_context_cves") or sm.get("threat_context_cves") or [])
        if (tc.get("cve") or tc.get("id"))
    }
    confirmed_cves = {
        str(ci.get("cve") or ci.get("id") or "").upper()
        for ci in (d.get("cve_intel") or [])
        if ci.get("evidence_status") == "confirmed" and (ci.get("cve") or ci.get("id"))
    }
    disproven_cves -= confirmed_cves

    repairs: dict[str, int] = {
        "dropped_placeholders": 0,
        "cjk_cleaned": 0,
        "typos_fixed": 0,
        "disproven_cve_downgraded": 0,
        "hallucinated_codes_scrubbed": 0,
        "ownership_remediations_removed": 0,
        "credential_boilerplate_stripped": 0,
        "residue_stripped": 0,
    }
    notes: list[str] = []

    def _fix_text(raw: str, *, is_note: bool = False) -> str:
        s = str(raw or "")
        orig = s
        # 2) CJK + literal translation cleanup
        for bad, good in _KNOWN_CJK_REPLACEMENTS.items():
            if bad in s:
                s = s.replace(bad, good)
                repairs["cjk_cleaned"] += 1
        if _STRAY_CJK_RUN_RE.search(s):
            s = _STRAY_CJK_RUN_RE.sub("", s)
            repairs["cjk_cleaned"] += 1
        s = re.sub(r"\bCVE\s+ผู้สมัคร\b", "Candidate CVE", s)
        s = s.replace("ผู้สมัคร (ไม่สามารถโจมตีได้", "Candidate (ไม่สามารถโจมตีได้")

        # 3) Canonical product typo guard (e.g. OpenSSW -> OpenSSH)
        def _fix_tok(m: re.Match[str]) -> str:
            tok = m.group(0)
            for canon in canonical_products:
                if tok == canon:
                    return tok
                if tok[:4].lower() == canon[:4].lower() and _edit_distance_le1(tok, canon):
                    repairs["typos_fixed"] += 1
                    notes.append(f"typo: {tok} -> {canon}")
                    return canon
            return tok

        s = re.sub(r"\b[A-Za-z][A-Za-z0-9]{4,18}\b", _fix_tok, s)

        # 6) Conditional credential boilerplate removal when no credentials exist
        if not has_credentials:
            s_new = _CRED_BOILERPLATE_RE.sub("", s)
            if s_new != s:
                repairs["credential_boilerplate_stripped"] += 1
                s = s_new
            if is_note and "เปลี่ยนรหัสผ่าน" in s:
                s = re.sub(r"[^.。\n]*เปลี่ยนรหัสผ่าน[^.。\n]*", "", s)
                repairs["credential_boilerplate_stripped"] += 1

        # 6b) Template residue cleanup
        s_res = _TEMPLATE_RESIDUE_RE.sub("", s)
        if s_res != s:
            repairs["residue_stripped"] += 1
            s = s_res

        # Cleanup stray double spaces / punctuation after stripping
        s = re.sub(r"\s+([,.;:])", r"\1", s)
        s = re.sub(r"  +", " ", s).strip()
        if is_note and not s:
            s = "หมายเหตุ: รายงานฉบับนี้จัดทำจากหลักฐานการตรวจสอบทางเทคนิคจริง ภายใต้ชั้นความลับ TLP:AMBER สำหรับการเผยแพร่ภายในองค์กรและคู่ภาคีที่เกี่ยวข้องเท่านั้น"
        return s

    # Pass 1: Drop unresolved placeholders / broken figures, scrub ownership violations, clean text & tables
    cleaned: list[dict[str, Any]] = []
    for blk in (blocks or []):
        if not isinstance(blk, dict):
            continue
        ty = str(blk.get("type") or "").strip().lower()

        # 1) Never emit empty placeholder boxes in final deliverables
        if ty == "placeholder":
            repairs["dropped_placeholders"] += 1
            continue
        if ty == "figure":
            img = str(blk.get("image") or "").strip()
            if not img:
                repairs["dropped_placeholders"] += 1
                continue
            img_p = Path(img) if os.path.isabs(img) else (EVIDENCE_DIR / img)
            if not img_p.is_file():
                repairs["dropped_placeholders"] += 1
                continue

        # 5) Ownership remediation guard in attacker_infra mode
        if amode == "attacker_infra" and ty in ("numbered", "bullet", "dash"):
            txt_raw = str(blk.get("text") or "")
            if txt_raw and _OWNERSHIP_PATCH_RE.search(txt_raw) and not _OWNERSHIP_NEG_RE.search(txt_raw):
                repairs["ownership_remediations_removed"] += 1
                notes.append(f"dropped_attacker_patch_rec: {txt_raw[:70]}")
                continue

        b_new = dict(blk)
        if ty in ("numbered", "bullet", "dash") and isinstance(b_new.get("items"), list):
            kept_items: list[str] = []
            for item_raw in b_new["items"]:
                it_s = _fix_text(str(item_raw))
                if amode == "attacker_infra" and _OWNERSHIP_PATCH_RE.search(it_s) and not _OWNERSHIP_NEG_RE.search(it_s):
                    repairs["ownership_remediations_removed"] += 1
                    notes.append(f"dropped_attacker_patch_rec: {it_s[:70]}")
                    continue
                if it_s:
                    kept_items.append(it_s)
            b_new["items"] = kept_items
        if ty == "table" and isinstance(b_new.get("rows"), list):
            has_separate_headers = isinstance(b_new.get("headers"), list) and len(b_new.get("headers") or []) > 0
            if has_separate_headers:
                b_new["headers"] = [_fix_text(str(c)) for c in b_new["headers"]]
            new_rows: list[list[str]] = []
            for r_idx, row in enumerate(b_new["rows"]):
                if not isinstance(row, list):
                    continue
                fixed_row = [_fix_text(str(c)) for c in row]
                if r_idx == 0 and not has_separate_headers:
                    new_rows.append(fixed_row)
                    continue
                row_join = " ".join(fixed_row)
                row_up = row_join.upper()

                # 4a) Check disproven / OS-mismatched CVE falsely marked Confirmed
                row_cves = [c.upper() for c in CVE_RE.findall(row_up)]
                if any(c in disproven_cves for c in row_cves):
                    for ci, cell in enumerate(fixed_row):
                        if re.search(r"(?i)(ยืนยันแล้ว|confirmed|ยืนยันในระดับโครงสร้าง)", cell) and not re.search(r"(?i)(ไม่ยืนยัน|not\s*confirmed|ไม่สามารถ)", cell):
                            fixed_row[ci] = "ไม่ยืนยัน (Not Confirmed - ไม่สอดคล้องกับ OS/บริการเป้าหมาย)"
                            repairs["disproven_cve_downgraded"] += 1
                            notes.append(f"downgraded_disproven_cve: {','.join(row_cves)}")

                # 4b) Scrub analyst-side MITRE (T1040/T1557) when NOT in confirmed target-behavior MITRE
                row_mitre_bad = [code for code in _ANALYST_SIDE_MITRE_CODES if code in row_up and code not in confirmed_mitre_codes]
                if row_mitre_bad:
                    for ci, cell in enumerate(fixed_row):
                        for code in row_mitre_bad:
                            if code in cell.upper():
                                fixed_row[ci] = re.sub(rf"(?i)\b{code}\b(?:\s*\([^)]*\))?[,;\s]*", "", fixed_row[ci]).strip(" ,;-")
                                repairs["hallucinated_codes_scrubbed"] += 1
                                notes.append(f"scrubbed_analyst_mitre: {code}")
                    # If the entire MITRE/technique row became empty/meaningless, drop row
                    if len(fixed_row) >= 2 and not fixed_row[0].strip():
                        continue

                # 4c) Scrub hallucinated CWEs (e.g. CWE-506/16/295/319) on attacker_infra / recon when NOT confirmed
                if amode == "attacker_infra" or not confirmed_cwes:
                    row_cwes = [c.upper() for c in CWE_RE.findall(row_up)]
                    bad_cwes = [c for c in row_cwes if c not in confirmed_cwes and c in ("CWE-506", "CWE-16", "CWE-295", "CWE-319", "CWE-693")]
                    if bad_cwes:
                        for ci, cell in enumerate(fixed_row):
                            for bc in bad_cwes:
                                if bc in cell.upper():
                                    fixed_row[ci] = re.sub(rf"(?i)\b{bc}\b(?:\s*\([^)]*\))?[,;\s]*", "", fixed_row[ci]).strip(" ,;-") or "ไม่พบช่องโหว่ที่ยืนยันได้"
                                    repairs["hallucinated_codes_scrubbed"] += 1
                                    notes.append(f"scrubbed_unconfirmed_cwe: {bc}")
                        # Also downgrade false "ยืนยันแล้ว" on that row if all CWEs were unconfirmed
                        for ci, cell in enumerate(fixed_row):
                            if re.search(r"(?i)(ยืนยันแล้ว|confirmed)", cell) and not re.search(r"(?i)(ไม่ยืนยัน|not\s*confirmed)", cell):
                                fixed_row[ci] = "ไม่ยืนยัน / ไม่มีหลักฐาน (Not Observed)"
                                repairs["hallucinated_codes_scrubbed"] += 1

                new_rows.append(fixed_row)
            if len(new_rows) >= 2:
                b_new["rows"] = new_rows
            if b_new.get("caption"):
                b_new["caption"] = _fix_text(str(b_new["caption"]))
        else:
            for tk in ("text", "caption", "label", "title", "source"):
                if isinstance(b_new.get(tk), str) and b_new[tk]:
                    b_new[tk] = _fix_text(b_new[tk], is_note=(ty == "note" and tk == "text"))
            if ty in ("code", "code_card") and isinstance(b_new.get("lines"), list):
                fixed_lines = []
                for ln in b_new["lines"]:
                    if isinstance(ln, list) and len(ln) >= 2:
                        fixed_lines.append([ln[0], _fix_text(str(ln[1]))])
                    else:
                        fixed_lines.append(_fix_text(str(ln)))
                b_new["lines"] = fixed_lines
        cleaned.append(b_new)

    # Pass 2: Renumber surviving `numbered` runs cleanly (1, 2, 3...) and fix dangling figure references
    total_visuals = sum(1 for b in cleaned if b.get("type") in ("figure", "diagram"))
    if total_visuals == 0:
        for b in cleaned:
            if isinstance(b.get("text"), str) and "ตามรูปภาพที่" in b["text"]:
                b["text"] = _DANGLING_FIG_REF_RE.sub("", b["text"]).strip()
    num_counter = 0
    for b in cleaned:
        if b.get("type") == "numbered":
            num_counter += 1
            b["n"] = num_counter
        elif b.get("type") in ("heading", "sub"):
            num_counter = 0

    total_repairs = sum(repairs.values())
    lint_report = {
        "passed": True,
        "total_repairs": total_repairs,
        "repairs": repairs,
        "notes": notes[:25],
        "assessment_mode": amode,
        "has_credentials": bool(has_credentials),
    }
    return cleaned, lint_report


def _run_report_job(
    job_id: str,
    task_id: int,
    template_id: str,
    model: str,
    workspace_path: str,
    extra_notes: str,
    custom_title: str,
    redact_mode: str = "partial",
    assessment_mode: str = "auto",
    thinking_mode: str = "low",
) -> dict[str, Any]:
    class _JobCancelled(Exception):
        pass

    def _is_cancelled() -> bool:
        with _REPORT_LOCK:
            return job_id in _CANCELLED_JOBS

    def _check_cancelled() -> None:
        if _is_cancelled():
            raise _JobCancelled()

    def _upd(**kwargs: Any) -> None:
        with _REPORT_LOCK:
            if job_id in _CANCELLED_JOBS and kwargs.get("status") != "failed":
                return
            if job_id in _JOBS:
                _JOBS[job_id].update(kwargs)
                _JOBS[job_id]["updated_at"] = datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()
                _persist_jobs_locked()

    try:
        _check_cancelled()
        templates = _load_templates_index()
        tpl = next((t for t in templates if t.get("id") == template_id), None)
        if not tpl:
            tpl = next((t for t in templates if t.get("is_default")), templates[0])

        if task_id > 0:
            _upd(status="running", stage="Skeptical Anti-FP Gate: กำลังตรวจสอบหลักฐานและคัดกรอง False Positive อัตโนมัติ...")
            try:
                import bugtrace_upgrades as _btu
                _btu.auto_judge_task_findings(task_id=task_id, use_llm=True, force=False)
            except Exception:
                pass

        _check_cancelled()
        _upd(status="running", stage="กำลังดึงหลักฐาน ข้อค้นพบ และโค้ดสคริปต์ทั้งหมดจากภารกิจ (Harvesting Dossier)...")
        dossier = harvest_task_dossier(
            task_id=task_id,
            workspace_path=workspace_path,
            extra_notes=extra_notes,
            assessment_mode=assessment_mode,
        )
        resolved_tid = int(dossier.get("task_id") or task_id or 0)
        eff_assessment_mode = str(dossier.get("assessment_mode") or "own_asset")
        dossier_prompt = _format_dossier_for_prompt(dossier)

        bp = tpl.get("blueprint") or {}
        import copy
        sections: list[dict[str, Any]] = copy.deepcopy(bp.get("sections") or [])
        style_rules = bp.get("style_rules") or []
        style_profile = str(
            bp.get("style_profile")
            or tpl.get("style_profile")
            or ("ncsa_amber" if tpl.get("id") in ("ncsa-tlp-amber", "attacker-infra-assessment") else "modern")
        ).strip().lower()
        strict_three = bool(bp.get("strict_three_sections", style_profile == "ncsa_amber"))
        eff_redact_mode = str(redact_mode or bp.get("default_redact_mode") or "partial").strip().lower()
        if eff_redact_mode not in ("partial", "full", "none"):
            eff_redact_mode = "partial"
        _ACTIVE_REDACT_MODE.mode = eff_redact_mode
        has_credentials = bool(_collect_secret_registry(dossier))
        sys_prompt = _build_section_system_prompt(
            style_rules,
            style_profile=style_profile,
            redact_mode=eff_redact_mode,
            has_credentials=has_credentials,
            assessment_mode=eff_assessment_mode,
        )

        code_intel = dossier.get("_code_forensics") or {}
        codebase_relevant = bool(dossier.get("_codebase_relevant"))
        # If workspace scripts are NOT relevant to this task (e.g. single-IP WHOIS task), omit unrelated SHA256 script appendix
        if not codebase_relevant:
            sections = [s for s in sections if not s.get("expect_hash_grid")]

        _upd(
            task_id=resolved_tid,
            template_id=tpl["id"],
            template_name=tpl["name"],
            total_sections=len(sections),
            completed_sections=0,
            stage="Stage 1/2: กำลังวิเคราะห์ภาพรวม ออกแบบหัวข้อย่อย และสร้างแผนผังเส้นทางการโจมตี (Holistic Planning)...",
        )

        eff_thinking_mode = _normalize_thinking_mode(thinking_mode)
        plan = _plan_holistic_report(
            model=model,
            bp=bp,
            sections=sections,
            dossier=dossier,
            dossier_prompt=dossier_prompt,
            custom_title=custom_title,
            thinking_mode=eff_thinking_mode,
        )
        _check_cancelled()

        # Apply Stage 1 dynamic subsections to any case-adaptive section (e.g., Section 3)
        dyn_map = plan.get("dynamic_subsections") if isinstance(plan.get("dynamic_subsections"), dict) else {}
        for s in sections:
            if s.get("dynamic_subsections"):
                planned_subs = dyn_map.get(s["id"])
                if isinstance(planned_subs, list) and len(planned_subs) >= 2:
                    s["subsections"] = [_sanitize_block_text(str(x)) for x in planned_subs[:8] if str(x).strip()]

        digest_list = plan.get("cross_section_digest") if isinstance(plan.get("cross_section_digest"), list) else []
        digest_txt = "\n".join(f"- {x}" for x in digest_list if str(x).strip())
        planned_diagram = plan.get("attack_path_diagram") if isinstance(plan.get("attack_path_diagram"), dict) else {}

        batches = _group_sections_into_batches(sections)
        all_blocks: list[dict[str, Any]] = []
        gate_repairs = 0
        section_warnings: list[str] = []
        llm_ok_sections = 0
        done_count = 0

        ws_files = (dossier.get("workspace_snapshot") or {}).get("files") or []
        ws_hash_items = [
            [str(f.get("name") or f.get("path")), f"{f.get('sha256_prefix')}…"]
            for f in ws_files
            if f.get("sha256_prefix")
        ]

        for b_idx, batch in enumerate(batches):
            _check_cancelled()
            # Fast-path deterministic SHA256 Appendix (100% accurate hashes of all workspace files, zero hallucination!)
            if len(batch) == 1 and batch[0].get("expect_hash_grid") and not batch[0].get("required_tables"):
                sec0 = batch[0]
                sec0_blocks: list[dict[str, Any]] = [{"type": "heading", "text": sec0["title"]}]
                if ws_hash_items:
                    sec0_blocks.append({"type": "hash_grid", "items": ws_hash_items})
                else:
                    sec0_blocks.append({"type": "plain", "text": "ไม่มีไฟล์สคริปต์แยกในโฟลเดอร์หลักฐานของภารกิจนี้"})
                if sec0.get("include_closing_signature"):
                    sec0_blocks.append({"type": "signature", "date": thai_buddhist_date(), "unit": "ฝ่ายปฏิบัติการทางไซเบอร์ สำนักปฏิบัติการ"})
                all_blocks.extend(sec0_blocks)
                done_count += 1
                llm_ok_sections += 1
                _upd(completed_sections=done_count)
                continue

            batch_titles = ", ".join(str(s.get("title")) for s in batch)
            _upd(
                stage=f"Stage 2/2 (กลุ่มที่ {b_idx + 1}/{len(batches)}): กำลังเขียน {batch_titles}...",
                completed_sections=done_count,
            )

            if len(batch) == 1:
                sec = batch[0]
                sec_title = str(sec.get("title") or "หัวข้อการตรวจสอบ")
                req_subs = sec.get("subsections") or []
                req_tables = sec.get("required_tables") or []
                req_cards = min(5, int(sec.get("expect_code_cards") or 0))
                # Split heavy >=5-subsection analytical deep-dives into 2 focused sub-calls so output never truncates at max_tokens!
                if len(req_subs) >= 5:
                    mid_s = (len(req_subs) + 1) // 2
                    sub_chunks = [
                        (req_subs[:mid_s], req_tables[:1], max(2, (req_cards + 1) // 2), True),
                        (req_subs[mid_s:], req_tables[1:], max(2, req_cards // 2), False),
                    ]
                    sec_blocks = []
                    for c_subs, c_tbls, c_cards, is_first_half in sub_chunks:
                        half_p = (
                            f"=== เขียนหัวข้อหลัก: {sec_title} ({'ครึ่งแรก' if is_first_half else 'ครึ่งหลัง'}: {', '.join(c_subs)}) ===\n"
                            + ("ใส่ `heading` ของหัวข้อหลักเป็น block แรกสุด แล้วตามด้วยหัวข้อย่อยชุดนี้:\n" if is_first_half else "เขียนเฉพาะหัวข้อย่อยชุดนี้ต่อจากครึ่งแรก (ไม่ต้องใส่ `heading` ซ้ำ):\n")
                            + (f"สรุปข้อเท็จจริงแกนกลาง:\n{digest_txt}\n\n" if digest_txt else "")
                            + f"หัวข้อย่อยบังคับในรอบนี้ (`sub` ต้องเขียนให้ละเอียดครบทุกข้อ): {json.dumps(c_subs, ensure_ascii=False)}\n"
                            + (f"ตารางบังคับในรอบนี้ (`table` พร้อม `caption`): {json.dumps(c_tbls, ensure_ascii=False)}\n" if c_tbls else "")
                            + (f"บังคับแทรก `code_card` โค้ดจริงจาก AUTHORITATIVE VERBATIM GROUNDED CODE CARDS อย่างน้อย {c_cards} กล่อง!\n" if c_cards > 0 else "")
                            + f"=== TASK DOSSIER ===\n{dossier_prompt[:46000]}\n\n"
                            + 'ตอบเป็น JSON `{"blocks": [ ... ]}` ทันที:'
                        )
                        try:
                            raw_h = _call_litellm_json(model=model, system_prompt=sys_prompt, user_prompt=half_p, max_tokens=8192, thinking_mode=eff_thinking_mode)
                            _check_cancelled()
                            h_blocks = _normalize_blocks(_extract_json_blocks(raw_h), sec_title)
                            if not is_first_half and h_blocks and h_blocks[0].get("type") == "heading":
                                h_blocks = h_blocks[1:]
                            if h_blocks:
                                sec_blocks.extend(h_blocks)
                                llm_ok_sections += 1
                        except _JobCancelled:
                            raise
                        except Exception as sec_err:
                            section_warnings.append(f"หัวข้อย่อย ({', '.join(c_subs[:2])}): ({sec_err})")
                else:
                    usr_prompt = (
                        f"=== เขียนหัวข้อหลัก: {sec_title} ===\n"
                        + (f"สรุปข้อเท็จจริงแกนกลางของทั้งรายงาน (ต้องสอดคล้องกัน 100%):\n{digest_txt}\n\n" if digest_txt else "")
                        + (f"หัวข้อย่อยบังคับ (`sub` ต้องเขียนครบทุกข้อตามลำดับ): {json.dumps(req_subs, ensure_ascii=False)}\n" if req_subs else "")
                        + (f"ตารางบังคับ (`table` พร้อม `caption` และข้อมูลจริงครบถ้วน): {json.dumps(req_tables, ensure_ascii=False)}\n" if req_tables else "")
                        + (f"บังคับแทรก `code_card` แสดงโค้ด/คำสั่ง/HTTP response จริงพร้อมเลขบรรทัด อย่างน้อย {req_cards} กล่อง กระจายตามหัวข้อย่อยที่เกี่ยวข้อง!\n" if req_cards > 0 else "")
                        + ("บังคับใส่กล่อง `callout` หมายเหตุท้ายตาราง!\n" if sec.get("expect_callout") else "")
                        + ("บังคับใส่ `diagram` แผนผังเส้นทางการโจมตีในหัวข้อนี้!\n" if sec.get("expect_diagram") else "")
                        + ("ปิดท้ายด้วย `signature`!\n" if sec.get("include_closing_signature") else "")
                        + f"คำแนะนำเพิ่มเติม: {sec.get('guidance') or ''}\n\n"
                        + f"=== TASK DOSSIER ===\n{dossier_prompt}\n\n"
                        + 'ตอบเป็น JSON `{"blocks": [ ... ]}` ของหัวข้อนี้ให้ละเอียด ลึกซึ้ง และครบถ้วนทันที:'
                    )
                    budget = 8192 if (len(req_subs) >= 3 or req_cards >= 2) else 4096
                    try:
                        raw_resp = _call_litellm_json(model=model, system_prompt=sys_prompt, user_prompt=usr_prompt, max_tokens=budget, thinking_mode=eff_thinking_mode)
                        _check_cancelled()
                        sec_blocks = _normalize_blocks(_extract_json_blocks(raw_resp), sec_title)
                        if sec_blocks:
                            llm_ok_sections += 1
                    except _JobCancelled:
                        raise
                    except Exception as sec_err:
                        sec_blocks = []
                        section_warnings.append(f"หัวข้อ ({sec_title}): ใช้ข้อมูลสรุปจาก Dossier แทน ({sec_err})")

                # Deterministic enrichment for diagram / hash_grid / missing pieces
                if sec.get("expect_diagram") and not any(b.get("type") == "diagram" for b in sec_blocks):
                    if not sec_blocks:
                        sec_blocks = [{"type": "heading", "text": sec_title}]
                    sec_blocks.append({
                        "type": "diagram",
                        "caption": _sanitize_block_text(str(planned_diagram.get("caption") or "เส้นทางการโจมตีและความเชื่อมโยงของระบบที่สรุปจากหลักฐาน")),
                        "spec": _sanitize_diagram_spec(planned_diagram, dossier=dossier),
                    })

                missing = _validate_section_blocks(sec_blocks, sec, dossier)
                if missing:
                    gate_repairs += 1
                    _upd(stage=f"Completeness Gate: กำลังเติมรายละเอียดส่วนที่ขาดใน '{sec_title}'...")
                    repair_p = (
                        f"หัวข้อ '{sec_title}' ยังขาดรายการต่อไปนี้:\n"
                        + "\n".join(f"- {m}" for m in missing)
                        + f"\n\nเนื้อหารอบแรก:\n{json.dumps({'blocks': sec_blocks}, ensure_ascii=False)[:6000]}\n\n"
                        + f"Dossier:\n{dossier_prompt[:36000]}\n\n"
                        + 'ส่ง JSON `{"blocks": [...]}` ฉบับสมบูรณ์ของหัวข้อนี้ใหม่ทั้งหมด:'
                    )
                    try:
                        raw_rep = _call_litellm_json(model=model, system_prompt=sys_prompt, user_prompt=repair_p, max_tokens=budget, thinking_mode=eff_thinking_mode)
                        rep_blocks = _normalize_blocks(_extract_json_blocks(raw_rep), sec_title)
                        if rep_blocks:
                            sec_blocks = rep_blocks
                    except Exception:
                        pass

                sec_blocks = _fallback_guarantee_section(sec_blocks, sec, dossier)
                # Re-verify diagram presence AFTER Completeness Gate repair so repair never erases the planned diagram!
                if sec.get("expect_diagram") and not any(b.get("type") == "diagram" for b in sec_blocks):
                    sec_blocks.append({
                        "type": "diagram",
                        "caption": _sanitize_block_text(str(planned_diagram.get("caption") or "แผนผังเส้นทางการโจมตีและความเชื่อมโยงของระบบที่สรุปจากหลักฐาน")),
                        "spec": _sanitize_diagram_spec(planned_diagram, dossier=dossier),
                    })
                if sec.get("new_page") and sec_blocks and sec_blocks[0].get("type") == "heading":
                    sec_blocks[0]["new_page"] = True
                all_blocks.extend(sec_blocks)
                done_count += 1
                _upd(completed_sections=done_count)
            else:
                # Multi-section cohesive batch call: returns {"sections": [{"id": "...", "blocks": [...]}, ...]}
                specs_desc = []
                for s in batch:
                    specs_desc.append({
                        "id": s["id"],
                        "heading": s["title"],
                        "required_subsections": s.get("subsections") or [],
                        "required_tables": s.get("required_tables") or [],
                        "expect_callout": bool(s.get("expect_callout")),
                        "expect_diagram": bool(s.get("expect_diagram")),
                        "include_closing_signature": bool(s.get("include_closing_signature")),
                        "guidance": s.get("guidance") or "",
                    })
                batch_prompt = (
                    f"=== เขียนเนื้อหาต่อเนื่องจำนวน {len(batch)} หัวข้อหลักให้สอดคล้องเป็นเรื่องเดียวกัน ===\n"
                    + (f"สรุปข้อเท็จจริงแกนกลางของทั้งรายงาน:\n{digest_txt}\n\n" if digest_txt else "")
                    + f"รายการหัวข้อที่ต้องเขียนในรอบนี้:\n{json.dumps(specs_desc, ensure_ascii=False, indent=2)}\n\n"
                    + f"=== TASK DOSSIER ===\n{dossier_prompt}\n\n"
                    + 'ตอบเป็น JSON รูปแบบ `{"sections": [{"id": "sec-...", "blocks": [ ... ]}, ...]}` ให้ครบทุกหัวข้อในรอบนี้โดยละเอียดทันที:'
                )
                by_sec_id: dict[str, list[dict[str, Any]]] = {}
                try:
                    raw_b = _call_litellm_json(model=model, system_prompt=sys_prompt, user_prompt=batch_prompt, max_tokens=6144, thinking_mode=eff_thinking_mode)
                    _check_cancelled()
                    parsed_b = _extract_any_json_obj(raw_b)
                    if isinstance(parsed_b.get("sections"), list):
                        for item in parsed_b["sections"]:
                            if isinstance(item, dict) and isinstance(item.get("blocks"), list):
                                sid = str(item.get("id") or "")
                                by_sec_id[sid] = [x for x in item["blocks"] if isinstance(x, dict)]
                    elif isinstance(parsed_b.get("blocks"), list):
                        # Split flat blocks by heading if model emitted flat {"blocks": [...]}
                        cur_list: list[dict[str, Any]] = []
                        h_idx = -1
                        for blk in parsed_b["blocks"]:
                            if isinstance(blk, dict) and str(blk.get("type") or "").lower() == "heading":
                                h_idx += 1
                                cur_list = [blk]
                                if h_idx < len(batch):
                                    by_sec_id[batch[h_idx]["id"]] = cur_list
                            elif cur_list:
                                cur_list.append(blk)
                except _JobCancelled:
                    raise
                except Exception as b_err:
                    section_warnings.append(f"กลุ่มหัวข้อ ({batch_titles}): fallback รายหัวข้อ ({b_err})")

                for s in batch:
                    s_title = str(s.get("title") or "")
                    raw_s_blocks = by_sec_id.get(s["id"]) or []
                    s_blocks = _normalize_blocks(raw_s_blocks, s_title) if raw_s_blocks else []
                    if s.get("expect_diagram") and not any(b.get("type") == "diagram" for b in s_blocks):
                        if not s_blocks:
                            s_blocks = [{"type": "heading", "text": s_title}]
                        s_blocks.append({
                            "type": "diagram",
                            "caption": _sanitize_block_text(str(planned_diagram.get("caption") or "เส้นทางการโจมตีและความเชื่อมโยงของระบบที่สรุปจากหลักฐาน")),
                            "spec": _sanitize_diagram_spec(planned_diagram, dossier=dossier),
                        })
                    if s.get("expect_hash_grid") and ws_hash_items and not any(b.get("type") == "hash_grid" for b in s_blocks):
                        if not s_blocks:
                            s_blocks = [{"type": "heading", "text": s_title}]
                        s_blocks.append({"type": "hash_grid", "items": ws_hash_items})

                    missing_s = _validate_section_blocks(s_blocks, s, dossier)
                    if not s_blocks or missing_s:
                        gate_repairs += 1
                        _upd(stage=f"Completeness Gate: กำลังเขียนเสริมหัวข้อ '{s_title}' ให้ครบสมบูรณ์...")
                        single_p = (
                            f"เขียนหัวข้อ '{s_title}' ให้ครบสมบูรณ์ 100%:\n"
                            + (f"ข้อเท็จจริงหลัก:\n{digest_txt}\n" if digest_txt else "")
                            + (f"หัวข้อย่อยบังคับ: {json.dumps(s.get('subsections') or [], ensure_ascii=False)}\n" if s.get("subsections") else "")
                            + (f"ตารางบังคับ (พร้อม caption): {json.dumps(s.get('required_tables') or [], ensure_ascii=False)}\n" if s.get("required_tables") else "")
                            + ("ใส่กล่องหมายเหตุ `callout` ท้ายตารางด้วย\n" if s.get("expect_callout") else "")
                            + ("ปิดท้ายด้วย `signature`\n" if s.get("include_closing_signature") else "")
                            + (f"สิ่งที่ขาด: {', '.join(missing_s)}\n" if missing_s else "")
                            + f"\n=== TASK DOSSIER ===\n{dossier_prompt[:42000]}\n\n"
                            + 'ส่ง JSON `{"blocks": [...]}` ของหัวข้อนี้ทันที:'
                        )
                        try:
                            raw_one = _call_litellm_json(model=model, system_prompt=sys_prompt, user_prompt=single_p, max_tokens=4096, thinking_mode=eff_thinking_mode)
                            rep_s = _normalize_blocks(_extract_json_blocks(raw_one), s_title)
                            if rep_s:
                                s_blocks = rep_s
                        except Exception as s_err:
                            if not s_blocks:
                                section_warnings.append(f"หัวข้อ ({s_title}): ใช้ข้อมูลสรุปจาก Dossier แทน ({s_err})")
                    if s_blocks:
                        llm_ok_sections += 1
                    s_blocks = _fallback_guarantee_section(s_blocks, s, dossier)
                    if s.get("new_page") and s_blocks and s_blocks[0].get("type") == "heading":
                        s_blocks[0]["new_page"] = True
                    all_blocks.extend(s_blocks)
                    done_count += 1
                    _upd(completed_sections=done_count)

        if sections and llm_ok_sections == 0 and section_warnings:
            raise RuntimeError(section_warnings[0])

        # Post-synthesis structural polish:
        # 1) Keep Attack Path `diagram` only in dedicated diagram section(s) (or single final occurrence if none marked)
        # 2) Keep `signature` strictly once at the very end of the report
        # 3) Deduplicate repeated identical `code_card` titles across summary sections
        # 4) In strict NCSA 3-section mode, enforce exactly 3 top-level headings (1., 2., 3.)
        has_dedicated_diag = any(s.get("expect_diagram") for s in sections)
        diag_sec_titles = {str(s.get("title") or "").strip() for s in sections if s.get("expect_diagram")}
        polished_blocks: list[dict[str, Any]] = []
        last_sig: Optional[dict[str, Any]] = None
        cur_h_title = ""
        seen_card_keys: set[str] = set()
        seen_top_headings = 0
        for blk in all_blocks:
            bty = str(blk.get("type") or "")
            if style_profile == "ncsa_amber" and bty == "status":
                # Baseline philosophy: keep 'สถานะ' inside structured Port/Service or Stage tables, not noisy prose footers
                continue
            if style_profile == "ncsa_amber" and bty == "note" and seen_top_headings < 3:
                # Keep closing TLP:AMBER 'หมายเหตุ:' strictly in Section 3 before signature (avoid mid-report sub-chunk duplicates)
                continue
            if bty == "heading":
                h_txt = str(blk.get("text") or "").strip()
                if strict_three and seen_top_headings >= 3:
                    # Demote any stray 4th+ heading into a subsection to preserve strict 3-section NCSA rule
                    blk_sub = dict(blk)
                    blk_sub["type"] = "sub"
                    blk_sub.pop("new_page", None)
                    polished_blocks.append(blk_sub)
                    continue
                seen_top_headings += 1
                cur_h_title = h_txt
                polished_blocks.append(blk)
            elif bty == "signature":
                sig_c = dict(blk)
                sig_c["date"] = thai_buddhist_date().replace("วันที่จัดทำรายงาน ", "")
                last_sig = sig_c
            elif bty == "diagram":
                if has_dedicated_diag and cur_h_title not in diag_sec_titles:
                    continue
                d_blk = dict(blk)
                d_blk["spec"] = _sanitize_diagram_spec(d_blk.get("spec") or {}, dossier=dossier)
                polished_blocks.append(d_blk)
            elif bty == "code_card":
                ckey = (str(blk.get("title") or "").strip().lower(), str((blk.get("lines") or [""])[0])[:48])
                if ckey[0] and ckey in seen_card_keys:
                    continue
                seen_card_keys.add(ckey)
                polished_blocks.append(blk)
            else:
                polished_blocks.append(blk)
        if last_sig:
            polished_blocks.append(last_sig)
        # Drop empty orphan `sub` headings (where a `sub` is immediately followed by another `sub` or `heading` with zero content)
        no_empty_subs: list[dict[str, Any]] = []
        for idx_p, blk in enumerate(polished_blocks):
            if blk.get("type") == "sub":
                nxt = polished_blocks[idx_p + 1] if (idx_p + 1) < len(polished_blocks) else None
                if nxt is None or nxt.get("type") in ("sub", "heading", "signature"):
                    continue
            no_empty_subs.append(blk)
        all_blocks = no_empty_subs

        # Ground all script-named `code_card` & `code` blocks verbatim against actual files on disk + scrub exact Credential Registry everywhere!
        secret_registry = _collect_secret_registry(dossier)
        if codebase_relevant and code_intel:
            try:
                from reporting import code_forensics as _cf
                all_blocks = _cf.ground_code_cards_against_disk(all_blocks, code_intel)
                all_blocks = _cf.redact_blocks_with_corpus_secrets(all_blocks, code_intel, mode=eff_redact_mode)
            except Exception:
                pass
        if secret_registry:
            all_blocks = _apply_secret_registry_to_blocks(all_blocks, secret_registry, redact_mode=eff_redact_mode)

        _check_cancelled()
        _upd(stage="กำลังคัดกรองและดึงภาพหน้าจอหลักฐานจริง (pull_image) มาประกอบในรายงาน...")
        has_diagram_or_cards = any(b.get("type") in ("diagram", "code_card") for b in all_blocks)
        all_blocks, pull_stats = pull_images_into_blocks(
            all_blocks,
            task_id=resolved_tid,
            dossier=dossier,
            auto_capture_missing_urls=False,
            auto_place_unplaced_findings=True,
            append_remaining_appendix=True if strict_three else (not has_diagram_or_cards or len(dossier.get("evidence_screenshots") or []) <= 4),
            strict_three_sections=strict_three,
        )

        # Deterministic final quality & safety lint before DOCX/MD assembly
        all_blocks, lint_report = report_lint(
            all_blocks,
            dossier=dossier,
            assessment_mode=eff_assessment_mode,
            has_credentials=has_credentials,
        )

        # In unified NCSA TLP:AMBER mode, when workspace scripts are relevant to the task, deterministically ensure
        # the verified 4-column SHA256 inventory table is present at the end of Section 2 (just before Section 3).
        if style_profile == "ncsa_amber" and codebase_relevant and ws_hash_items:
            already_has_full_sha = False
            for blk in all_blocks:
                if blk.get("type") == "hash_grid":
                    already_has_full_sha = True
                    break
                if blk.get("type") == "table":
                    rows_t = blk.get("rows") or []
                    hdr_t = " ".join(str(x) for x in (rows_t[0] if rows_t else [])).lower()
                    if "sha256" in hdr_t and len(rows_t) >= max(4, len(ws_hash_items) // 3):
                        already_has_full_sha = True
                        break
            if not already_has_full_sha:
                ws_folder_name = Path(str(dossier.get("workspace_path") or "")).name or "ชุดหลักฐาน"
                sec2_nums = [
                    int(m.group(1))
                    for blk in all_blocks
                    if blk.get("type") == "sub"
                    for m in [re.match(r"^\s*2\.(\d+)\b", str(blk.get("text") or ""))]
                    if m
                ]
                next_2_num = (max(sec2_nums) + 1) if sec2_nums else 4
                sha_blocks_to_add: list[dict[str, Any]] = []
                sha_blocks_to_add.append({
                    "type": "sub",
                    "text": f"2.{next_2_num} บัญชีรายชื่อและค่าแฮช SHA256 ของชุด Script หลักฐาน",
                })
                sha_blocks_to_add.append({
                    "type": "plain",
                    "text": (
                        f"บัญชีรายชื่อและค่าแฮช SHA256 (16 อักขระแรก) ของไฟล์ Script ทั้ง {len(ws_hash_items)} ไฟล์"
                        f"ในชุดหลักฐาน ({ws_folder_name}) เพื่อใช้ประกอบการตรวจค้นและเปรียบเทียบความถูกต้องของไฟล์แสดงไว้ดังตารางต่อไปนี้"
                    ),
                })
                sha_blocks_to_add.append({"type": "hash_grid", "items": ws_hash_items})
                # Insert right before the 3rd top-level heading ('3. บทสรุปและแนวทางแก้ไข')
                insert_idx = len(all_blocks)
                h_seen = 0
                for idx_b, blk in enumerate(all_blocks):
                    if blk.get("type") == "heading":
                        h_seen += 1
                        if h_seen == 3:
                            insert_idx = idx_b
                            break
                all_blocks[insert_idx:insert_idx] = sha_blocks_to_add

        _upd(stage="กำลังประกอบไฟล์รายงาน Word (.docx) และ Markdown (.md)...")
        target_label = dossier.get("task_target") or Path(dossier.get("workspace_path") or "").name or "ระบบเป้าหมายตามขอบเขตการตรวจสอบ"
        tlp_pfx = str(bp.get("tlp_prefix") or "[TLP:AMBER]").strip()
        clean_date_str = thai_buddhist_date().replace("วันที่จัดทำรายงาน ", "")
        doc_titles = list(bp.get("doc_titles") or [])
        if style_profile == "ncsa_amber":
            # Exact NCSA house format: 1-2 bold title lines + separate 'วันที่จัดทำรายงาน <วัน เดือน พ.ศ.>' line
            if custom_title.strip():
                t_main = custom_title.strip()
                if tlp_pfx and not t_main.startswith("[TLP:"):
                    t_main = f"{tlp_pfx} {t_main}"
                doc_titles = [t_main]
            else:
                planned_t = _sanitize_block_text(str(plan.get("report_title") or "")).replace("—", " - ")
                if planned_t:
                    if tlp_pfx and not planned_t.startswith("[TLP:"):
                        planned_t = f"{tlp_pfx} {planned_t}"
                    doc_titles = [planned_t]
                    if target_label and str(target_label) not in planned_t:
                        doc_titles.append(f"เป้าหมายการตรวจสอบ: {target_label}")
                else:
                    doc_titles = [
                        f"{tlp_pfx} รายงานผลการตรวจสอบความมั่นคงปลอดภัยทางเทคนิค",
                        f"เป้าหมายการตรวจสอบ: {target_label}",
                    ]
            doc_date = thai_buddhist_date()
        else:
            if custom_title.strip():
                t_main = custom_title.strip()
                if tlp_pfx and not t_main.startswith("[TLP:"):
                    t_main = f"{tlp_pfx} {t_main}"
                doc_titles = [t_main, f"วันที่วิเคราะห์ {clean_date_str}"]
            elif not doc_titles:
                planned_t = _sanitize_block_text(str(plan.get("report_title") or ""))
                if planned_t:
                    if tlp_pfx and not planned_t.startswith("[TLP:"):
                        planned_t = f"{tlp_pfx} {planned_t}"
                    doc_titles = [planned_t, f"วันที่วิเคราะห์ {clean_date_str}"]
                else:
                    doc_titles = [
                        f"{tlp_pfx} รายงานผลการตรวจสอบความมั่นคงปลอดภัยทางเทคนิค: {target_label}",
                        f"วันที่วิเคราะห์ {clean_date_str}",
                    ]
            has_date_in_titles = any("วันที่" in str(t) for t in doc_titles)
            doc_date = "" if has_date_in_titles else thai_buddhist_date()

        spec = {
            "fig_numbering": "continuous",
            "style_profile": style_profile,
            "titles": doc_titles,
            "date": doc_date,
            "blocks": all_blocks,
        }

        task_folder = REPORTS_OUT_DIR / f"task_{resolved_tid}"
        task_folder.mkdir(parents=True, exist_ok=True)
        ts = datetime.datetime.now(datetime.timezone.utc).astimezone().strftime("%Y%m%d_%H%M%S")
        report_id = f"rpt_t{resolved_tid}_{_slugify(tpl['id'], 'tpl')}_{ts}"

        spec_path = task_folder / f"{report_id}.spec.json"
        docx_path = task_folder / f"{report_id}.docx"
        md_path = task_folder / f"{report_id}.md"
        meta_path = task_folder / f"{report_id}.meta.json"

        spec_path.write_text(json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8")

        docx_shell = str(tpl.get("docx_shell_path") or DEFAULT_DOCX_SHELL)
        if not Path(docx_shell).is_file():
            docx_shell = str(DEFAULT_DOCX_SHELL)

        _, warnings = report_assembler.build(
            str(spec_path),
            str(docx_path),
            template=docx_shell,
            evidence_dir=str(EVIDENCE_DIR),
            style_profile=style_profile,
        )
        warnings = list(section_warnings) + list(warnings or [])
        md_content = _render_markdown_from_spec(spec)
        md_path.write_text(md_content, encoding="utf-8")

        stats = {
            "sections": sum(1 for b in all_blocks if b.get("type") == "heading"),
            "subsections": sum(1 for b in all_blocks if b.get("type") == "sub"),
            "tables": sum(1 for b in all_blocks if b.get("type") == "table"),
            "figures": sum(1 for b in all_blocks if b.get("type") == "figure"),
            "blocks": len(all_blocks),
            "chars": len(md_content),
            "gate_repairs": gate_repairs,
            "image_pull": pull_stats,
            "lint": lint_report,
            "assessment_mode": eff_assessment_mode,
            "docx_size_bytes": docx_path.stat().st_size if docx_path.is_file() else 0,
            "md_size_bytes": md_path.stat().st_size if md_path.is_file() else 0,
        }

        meta = {
            "id": report_id,
            "task_id": resolved_tid,
            "title": doc_titles[0],
            "template_id": tpl["id"],
            "template_name": tpl["name"],
            "model": model or "cyber-model",
            "created_at": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(),
            "docx_path": str(docx_path),
            "md_path": str(md_path),
            "spec_path": str(spec_path),
            "download_docx_url": f"/model-studio-api/reports/download?id={report_id}&format=docx",
            "download_md_url": f"/model-studio-api/reports/download?id={report_id}&format=md",
            "warnings": warnings,
            "stats": stats,
        }
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

        _check_cancelled()
        _upd(status="completed", stage="สร้างรายงานฉบับสมบูรณ์พร้อมดาวน์โหลดแล้ว", report=meta)

        # Auto-Learning Playbook & Skill Crystallization Hook:
        # Ensure tasks completed via /chat, Quick Scan, or Deep Scan also trigger
        # pgvector semantic playbook indexing + reusable `learned-*` skill distillation
        # asynchronously upon report completion (idempotent via crystallizer ledger).
        if resolved_tid > 0:
            def _bg_crystallize(tid_val: int) -> None:
                try:
                    import skill_crystallizer as _sc
                    _sc.crystallize_task(tid_val, use_llm=True, force=False)
                except Exception:
                    pass
            threading.Thread(target=_bg_crystallize, args=(resolved_tid,), daemon=True).start()

        return {"ok": True, "job_id": job_id, "report": meta, "markdown": md_content}

    except _JobCancelled:
        _upd(status="failed", stage="ยกเลิกการสร้างรายงานแล้ว", error="cancelled_by_user")
        return {"ok": False, "job_id": job_id, "cancelled": True, "error": "cancelled_by_user"}
    except Exception as e:
        if _is_cancelled():
            _upd(status="failed", stage="ยกเลิกการสร้างรายงานแล้ว", error="cancelled_by_user")
            return {"ok": False, "job_id": job_id, "cancelled": True, "error": "cancelled_by_user"}
        _upd(status="failed", stage=f"เกิดข้อผิดพลาด: {e}", error=str(e))
        return {"ok": False, "job_id": job_id, "error": str(e)}


def cancel_report_job(job_id: str = "", task_id: int = 0) -> dict[str, Any]:
    cancelled_ids: list[str] = []
    now_iso = datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()
    with _REPORT_LOCK:
        for jid, j in _JOBS.items():
            if j.get("status") not in ("queued", "running"):
                continue
            if job_id and jid != job_id:
                continue
            if not job_id and task_id > 0 and int(j.get("task_id") or 0) != task_id:
                continue
            _CANCELLED_JOBS.add(jid)
            j["status"] = "failed"
            j["error"] = "cancelled_by_user"
            j["stage"] = "ยกเลิกการสร้างรายงานแล้ว"
            j["updated_at"] = now_iso
            cancelled_ids.append(jid)
        if cancelled_ids:
            _persist_jobs_locked()
    return {"ok": True, "cancelled_ids": cancelled_ids}


def generate_report(body: dict[str, Any]) -> dict[str, Any]:
    task_id = int(body.get("task_id") or 0)
    template_id = str(body.get("template_id") or "").strip()
    model = str(body.get("model") or "cyber-model").strip()
    workspace_path = str(body.get("workspace_path") or "").strip()
    extra_notes = str(body.get("extra_notes") or "").strip()
    custom_title = str(body.get("title") or "").strip()
    redact_mode = str(body.get("redact_mode") or "partial").strip().lower()
    if redact_mode not in ("partial", "full", "none"):
        redact_mode = "partial"
    assessment_mode = str(body.get("assessment_mode") or "auto").strip().lower()
    if assessment_mode not in ("auto", "attacker_infra", "webapp", "own_asset"):
        assessment_mode = "auto"
    thinking_mode = _normalize_thinking_mode(body.get("thinking_mode"))
    wait = bool(body.get("wait", False))
    force = bool(body.get("force", False))

    # Reuse already-running background job for the same task so switching tabs or clicking again never spawns duplicate jobs.
    if not wait and not force and task_id > 0:
        with _REPORT_LOCK:
            for existing in _JOBS.values():
                if int(existing.get("task_id") or 0) == task_id and existing.get("status") in ("queued", "running"):
                    return {"ok": True, "job_id": existing["job_id"], "job": dict(existing), "reused": True}

    job_id = f"job-{uuid.uuid4().hex[:10]}"
    now_iso = datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()
    with _REPORT_LOCK:
        _JOBS[job_id] = {
            "job_id": job_id,
            "task_id": task_id,
            "template_id": template_id,
            "model": model,
            "assessment_mode": assessment_mode,
            "thinking_mode": thinking_mode,
            "status": "queued",
            "stage": "เริ่มต้นเตรียมสร้างรายงานเบื้องหลังบน Backend...",
            "completed_sections": 0,
            "total_sections": 0,
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        _persist_jobs_locked()

    if wait:
        return _run_report_job(
            job_id,
            task_id,
            template_id,
            model,
            workspace_path,
            extra_notes,
            custom_title,
            redact_mode=redact_mode,
            assessment_mode=assessment_mode,
            thinking_mode=thinking_mode,
        )

    t = threading.Thread(
        target=_run_report_job,
        args=(job_id, task_id, template_id, model, workspace_path, extra_notes, custom_title, redact_mode, assessment_mode, thinking_mode),
        daemon=True,
    )
    t.start()
    return {"ok": True, "job_id": job_id, "job": dict(_JOBS[job_id])}


def get_job(job_id: str) -> dict[str, Any]:
    with _REPORT_LOCK:
        j = _JOBS.get(job_id)
        if not j:
            return {"ok": False, "error": f"ไม่พบงานสร้างรายงาน {job_id}"}
        return {"ok": True, "job": dict(j)}


def list_jobs(task_id: Optional[int] = None) -> dict[str, Any]:
    with _REPORT_LOCK:
        items = list(_JOBS.values())
        if task_id is not None and task_id > 0:
            items = [j for j in items if int(j.get("task_id") or 0) == task_id]
        items.sort(key=lambda j: str(j.get("updated_at") or j.get("created_at") or ""), reverse=True)
        active = next((dict(j) for j in items if j.get("status") in ("queued", "running")), None)
        return {"ok": True, "jobs": [dict(j) for j in items[:20]], "active_job": active}


def _iter_all_meta_files(task_id: Optional[int] = None) -> list[Path]:
    _ensure_dirs()
    if task_id is not None and task_id > 0:
        folder = REPORTS_OUT_DIR / f"task_{task_id}"
        files = list(folder.glob("*.meta.json")) if folder.is_dir() else []
    else:
        files = list(REPORTS_OUT_DIR.rglob("*.meta.json"))
    return sorted(files, key=lambda p: p.stat().st_mtime, reverse=True)


def list_generated_reports(task_id: Optional[int] = None) -> dict[str, Any]:
    reports = []
    for mp in _iter_all_meta_files(task_id):
        try:
            reports.append(json.loads(mp.read_text(encoding="utf-8")))
        except Exception:
            continue
    return {"ok": True, "reports": reports}


def get_report_content(report_id: str) -> dict[str, Any]:
    clean_id = re.sub(r"[^a-zA-Z0-9_-]", "", report_id or "")
    if not clean_id:
        return {"ok": False, "error": "รหัสรายงานไม่ถูกต้อง"}
    for mp in _iter_all_meta_files(None):
        if mp.name == f"{clean_id}.meta.json":
            meta = json.loads(mp.read_text(encoding="utf-8"))
            md_path = Path(str(meta.get("md_path") or ""))
            md_text = md_path.read_text(encoding="utf-8") if md_path.is_file() else ""
            return {"ok": True, "report": meta, "markdown": md_text}
    return {"ok": False, "error": f"ไม่พบรายงาน {clean_id}"}


def resolve_report_download(report_id: str, fmt: str = "docx") -> Optional[tuple[Path, str, str]]:
    clean_id = re.sub(r"[^a-zA-Z0-9_-]", "", report_id or "")
    if not clean_id:
        return None
    fmt_norm = "md" if (fmt or "").lower() in ("md", "markdown") else "docx"
    for mp in _iter_all_meta_files(None):
        if mp.name == f"{clean_id}.meta.json":
            meta = json.loads(mp.read_text(encoding="utf-8"))
            file_path = Path(str(meta.get("md_path" if fmt_norm == "md" else "docx_path") or ""))
            if not file_path.is_file():
                return None
            mime = (
                "text/markdown; charset=utf-8"
                if fmt_norm == "md"
                else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            )
            dl_name = f"{clean_id}.{fmt_norm}"
            return file_path, mime, dl_name
    return None
