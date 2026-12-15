import json
import os
import sys
import unittest
from pathlib import Path

PIPELINE_DIR = Path(__file__).resolve().parent
if str(PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(PIPELINE_DIR))

import report_studio  # noqa: E402
from reporting import build_report  # noqa: E402


TASK29_DIR = PIPELINE_DIR / "reports" / "generated" / "task_29"
TASK29_DOSSIER_PATH = TASK29_DIR / "_dossier_cache.json"
TASK29_SPEC_PATHS = [
    TASK29_DIR / "rpt_t29_ncsa-tlp-amber_20261211_162803.spec.json",
    TASK29_DIR / "rpt_t29_ncsa-tlp-amber_20261211_172925.spec.json",
]


class TestReportQualityUnit(unittest.TestCase):
    def test_builtin_attacker_infra_template_exists(self):
        tpls = report_studio._builtin_templates()
        ids = {t["id"]: t for t in tpls}
        self.assertIn("attacker-infra-assessment", ids)
        tpl = ids["attacker-infra-assessment"]
        bp = tpl.get("blueprint") or {}
        self.assertFalse(bp.get("strict_three_sections", True))
        self.assertEqual(len(bp.get("sections") or []), 8)

    def test_negative_cve_context_filtering(self):
        text = (
            "Banner check confirmed Ubuntu USN-8928-1 already fixed CVE-2026-106552 "
            "and CVE-2026-106585; target is not vulnerable. "
            "Separately, confirmed active exploitation of CVE-2021-44228 via JNDI."
        )
        pos, filtered = report_studio._extract_positive_cves(text)
        self.assertIn("CVE-2021-44228", pos)
        self.assertNotIn("CVE-2026-106552", pos)
        self.assertNotIn("CVE-2026-106585", pos)
        filtered_ids = {x.get("cve") or x.get("id") for x in filtered}
        self.assertIn("CVE-2026-106552", filtered_ids)
        self.assertIn("CVE-2026-106585", filtered_ids)

    def test_os_stack_compatibility_rejects_aspnet_on_ubuntu(self):
        profile = report_studio._build_target_stack_profile(
            assets=[{"type": "service", "label": "38.60.233.19:22 ssh OpenSSH 9.6p1 Ubuntu"}],
            facts=[{"summary": "Target runs Ubuntu 24.04 Linux with OpenSSH_9.6p1 Ubuntu-3ubuntu13.15; ports 80/443 closed."}],
            findings=[],
            software_cves=[],
        )
        self.assertEqual(profile.get("os_family"), "linux")
        ok, reason = report_studio._check_cve_os_stack_compatibility(
            {
                "id": "CVE-2026-142748",
                "description": "ASP.NET Core / .NET dynamic compilation vulnerability on Windows IIS",
                "affected_products": ["microsoft:asp.net", "microsoft:.net"],
            },
            profile,
        )
        self.assertFalse(ok)
        self.assertTrue(bool(reason))

    def test_negation_and_analyst_proxy_do_not_hallucinate_cwe_or_mitre(self):
        finding = {
            "id": 999,
            "vulnclass": "Infrastructure Attribution (Unverified)",
            "name": "External Attacker VPS Reconnaissance (38.60.233.19)",
            "severity": "medium",
            "summary": (
                "No web application or secret/config files were found on target. "
                "Local analyst mitmproxy intercepted TLS handshake (self-signed cert) in lab; "
                "host runs Ubuntu Linux OpenSSH 9.6p1 with publickey auth only."
            ),
            "evidence": (
                "Suspected attacker C2 server referenced in CVE-2026-142748 campaign; "
                "ports 80/443 unreachable. No hardcoded credentials or source code accessed."
            ),
        }
        mapped = report_studio.map_finding_standards(
            finding,
            assessment_mode="attacker_infra",
            target_profile={"os_family": "linux", "observed_services": ["OpenSSH 9.6p1 Ubuntu"]},
            facts=[],
        )
        cwes = {c.upper() for c in (mapped.get("cwes") or [])}
        mitres = {m.split()[0].upper() for m in (mapped.get("mitre_techniques") or [])}
        for bad_cwe in ("CWE-506", "CWE-16", "CWE-295", "CWE-319"):
            self.assertNotIn(bad_cwe, cwes, f"Hallucinated {bad_cwe} leaked into {cwes}")
        for bad_mitre in ("T1040", "T1557"):
            self.assertNotIn(bad_mitre, mitres, f"Analyst-side MITRE {bad_mitre} leaked into {mitres}")

    def test_webapp_real_sqli_still_maps_cwe_owasp_mitre(self):
        finding = {
            "id": 1001,
            "vulnclass": "SQL Injection",
            "name": "Authentication Bypass via SQL Injection in /api/login",
            "severity": "critical",
            "summary": "Confirmed boolean-based and error-based SQL injection on POST /api/login email parameter.",
            "evidence": "Payload `' OR 1=1--` returned HTTP 200 with admin JWT token.",
        }
        mapped = report_studio.map_finding_standards(
            finding,
            assessment_mode="webapp",
            target_profile={"os_family": "linux", "observed_services": ["nginx", "python"]},
            facts=[],
        )
        cwes = set(mapped.get("cwes") or [])
        owasp = str(mapped.get("owasp") or "")
        self.assertIn("CWE-89", cwes)
        self.assertTrue("A03" in owasp or "Injection" in owasp, f"Expected OWASP Injection, got {owasp!r}")

    def test_cjk_and_product_typo_scrub(self):
        cleaned = report_studio._sanitize_block_text("พบบริการ OpenSSW 9.6p1 และ CVE 候选 1 รายการ")
        self.assertIn("OpenSSH", cleaned)
        self.assertNotIn("OpenSSW", cleaned)
        self.assertNotIn("候选", cleaned)
        self.assertNotIn("อักษรภาษาต่างประเทศ", cleaned)

        doc = object.__new__(build_report.Report)
        doc._ncsa_amber = True
        br_cleaned = doc._clean("ตรวจสอบ CVE 候选 ในระบบ")
        self.assertIn("Candidate", br_cleaned)
        self.assertNotIn("候选", br_cleaned)
        self.assertNotIn("อักษรภาษาต่างประเทศ", br_cleaned)

    def test_pull_images_drops_unresolved_placeholders(self):
        blocks = [
            {"type": "p", "text": "รายละเอียดตามรูปภาพที่ 1"},
            {"type": "placeholder", "caption": "พื้นที่สำหรับแนบภาพหน้าจอ"},
            {"type": "p", "text": "เนื้อหาต่อมา"},
        ]
        out, _meta = report_studio.pull_images_into_blocks(
            blocks,
            task_id=0,
            dossier={"evidence_screenshots": []},
            auto_capture_missing_urls=False,
            auto_place_unplaced_findings=False,
            append_remaining_appendix=False,
        )
        self.assertFalse(any(b.get("type") == "placeholder" for b in out))
        self.assertEqual(len(out), 2)

    def test_report_lint_catches_all_defect_classes(self):
        blocks = [
            {"type": "h2", "text": "2. ผลการตรวจสอบ"},
            {"type": "p", "text": "พบ OpenSSW 9.6p1 และ CVE อักษรภาษาต่างประเทศ 1 รายการ (候选) ดูรายละเอียดตามรูปภาพที่ 1"},
            {"type": "placeholder", "caption": "พื้นที่สำหรับแนบภาพหน้าจอ"},
            {
                "type": "table",
                "headers": ["รหัสมาตรฐาน", "คำอธิบาย", "สถานะ"],
                "rows": [
                    ["CWE-506", "Embedded Malicious Code", "ยืนยันแล้ว"],
                    ["T1040", "Network Sniffing", "ยืนยันแล้ว"],
                    ["CVE-2026-142748", "ASP.NET Dynamic Compilation", "ยืนยันแล้ว"],
                ],
            },
            {"type": "h2", "text": "3. บทสรุปและแนวทางแก้ไข"},
            {
                "type": "numbered",
                "items": [
                    "ปิดกั้นหมายเลขไอพี 38.60.233.19 ที่ Firewall และเฝ้าระวังใน SIEM/EDR",
                    "อัปเกรดหรือแพตช์ไลบรารีและแพ็กเกจที่เกี่ยวข้องกับ CVE-2026-142748 บนเซิร์ฟเวอร์เป้าหมาย",
                ],
            },
            {
                "type": "note",
                "text": "หมายเหตุ: รายงานนี้จัดทำภายใต้ TLP:AMBER โดยมีการปกปิดค่า credential บางส่วนเพื่อใช้ยืนยันการเปลี่ยนรหัสผ่าน",
            },
        ]
        dossier = {
            "assessment_mode": "attacker_infra",
            "target_stack_profile": {"os_family": "linux", "observed_services": ["OpenSSH 9.6p1 Ubuntu"]},
            "software_cves": [],
            "standards_mapping": {
                "cwes": [],
                "mitre_techniques": ["T1583.003"],
                "mitre_detailed": [{"id": "T1583.003", "name": "Virtual Private Server"}],
                "cve_intel": [],
                "filtered_cves": [
                    {"id": "CVE-2026-142748", "reason": "os_stack_mismatch"},
                ],
            },
        }
        cleaned, report = report_studio.report_lint(
            blocks,
            dossier=dossier,
            assessment_mode="attacker_infra",
            has_credentials=False,
        )
        serialized = json.dumps(cleaned, ensure_ascii=False)
        self.assertFalse(any(b.get("type") == "placeholder" for b in cleaned))
        self.assertNotIn("OpenSSW", serialized)
        self.assertIn("OpenSSH", serialized)
        self.assertNotIn("候选", serialized)
        self.assertNotIn("อักษรภาษาต่างประเทศ", serialized)
        self.assertNotIn("CWE-506", serialized)
        self.assertNotIn("T1040", serialized)
        self.assertNotIn("อัปเกรดหรือแพตช์ไลบรารีและแพ็กเกจที่เกี่ยวข้องกับ CVE-2026-142748", serialized)
        self.assertNotIn("ปกปิดค่า credential", serialized)
        self.assertGreater(report.get("total_repairs", 0), 0)


class TestTask29RealRegression(unittest.TestCase):
    @unittest.skipUnless(TASK29_DOSSIER_PATH.exists(), "Task #29 dossier cache not present")
    def test_task29_detection_and_spec_lint(self):
        dossier = json.loads(TASK29_DOSSIER_PATH.read_text(encoding="utf-8"))
        mode_info = report_studio._detect_assessment_mode(
            briefing_md=str(dossier.get("briefing_md") or ""),
            task_title=str(dossier.get("task_title") or ""),
            task_target=str(dossier.get("task_target") or ""),
            goals=dossier.get("goals") or [],
            assets=dossier.get("assets") or [],
            findings=dossier.get("findings") or [],
            facts=dossier.get("facts") or [],
            workspace_files=dossier.get("workspace_files") or [],
            compliance_summary=dossier.get("compliance_summary"),
            override="auto",
        )
        self.assertEqual(mode_info["assessment_mode"], "attacker_infra", f"Task #29 mode info: {mode_info}")

        profile = report_studio._build_target_stack_profile(
            assets=dossier.get("assets") or [],
            facts=dossier.get("facts") or [],
            findings=dossier.get("findings") or [],
            software_cves=dossier.get("software_cves") or [],
        )
        self.assertEqual(profile.get("os_family"), "linux")

        # Re-map every finding in Task #29 with the new engine
        all_cwes = set()
        all_mitres = set()
        for f in (dossier.get("findings") or []):
            m = report_studio.map_finding_standards(
                f,
                assessment_mode=mode_info["assessment_mode"],
                target_profile=profile,
                facts=dossier.get("facts") or [],
            )
            all_cwes.update(c.upper() for c in (m.get("cwes") or []))
            all_mitres.update(t.split()[0].upper() for t in (m.get("mitre_techniques") or []))
        for bad_cwe in ("CWE-506", "CWE-16", "CWE-295", "CWE-319"):
            self.assertNotIn(bad_cwe, all_cwes, f"Task #29 still mapped {bad_cwe}")
        for bad_mitre in ("T1040", "T1557"):
            self.assertNotIn(bad_mitre, all_mitres, f"Task #29 still mapped {bad_mitre}")

        # Run report_lint on actual historical Task #29 spec(s) to confirm every defect is scrubbed
        linted_any = False
        for sp in TASK29_SPEC_PATHS:
            if not sp.exists():
                continue
            linted_any = True
            spec = json.loads(sp.read_text(encoding="utf-8"))
            blocks = spec.get("blocks") or []
            lint_dossier = dict(dossier)
            lint_dossier["assessment_mode"] = "attacker_infra"
            lint_dossier["target_stack_profile"] = profile
            lint_dossier["standards_mapping"] = {
                "cwes": sorted(all_cwes),
                "mitre_techniques": sorted(all_mitres),
                "mitre_detailed": [{"id": x} for x in sorted(all_mitres)],
                "cve_intel": [],
                "filtered_cves": [
                    {"id": "CVE-2026-142748", "reason": "os_stack_mismatch"},
                    {"id": "CVE-2026-106552", "reason": "negative_context_fixed"},
                    {"id": "CVE-2026-106585", "reason": "negative_context_fixed"},
                ],
            }
            cleaned, lint_report = report_studio.report_lint(
                blocks,
                dossier=lint_dossier,
                assessment_mode="attacker_infra",
                has_credentials=False,
            )
            serialized = json.dumps(cleaned, ensure_ascii=False)
            self.assertFalse(any(b.get("type") == "placeholder" for b in cleaned), f"Placeholder remained in {sp.name}")
            self.assertNotIn("OpenSSW", serialized, f"OpenSSW remained in {sp.name}")
            self.assertNotIn("อักษรภาษาต่างประเทศ", serialized, f"Bad CJK placeholder remained in {sp.name}")
            self.assertNotIn("候选", serialized, f"CJK char remained in {sp.name}")
            self.assertNotIn("ปกปิดค่า credential", serialized, f"Credential boilerplate remained in {sp.name}")
            self.assertNotIn("อัปเกรดหรือแพตช์ไลบรารีและแพ็กเกจที่เกี่ยวข้องกับ CVE-2026-142748", serialized)
        self.assertTrue(linted_any, "Expected at least one Task #29 spec file")


if __name__ == "__main__":
    unittest.main()
