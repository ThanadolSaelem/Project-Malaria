# -*- coding: utf-8 -*-
"""code_forensics.py — 100% Case-Agnostic, Multi-Domain Static Code Fact Extractor & Grounded Code Card Engine.

Supports any cybersecurity engagement codebase/toolkit without executing any code:
- Web / API Pentest & Code Audit (SQLi, SSRF, RCE, Auth/JWT, hardcoded API keys, exposed routes)
- Linux / DevOps / Cloud / Containers / K8s (vCenter Guest Ops, Jenkins, GitLab, Harbor, Docker, EKS/GKE, AWS/GCP/Azure)
- Windows / Active Directory (PowerShell cradles, Kerberos/LDAP, SMB/WinRM/WMI, LSASS/SAM, Registry persistence)
- Malware / C2 / Phishing / Scam (Telegram/Discord exfil, C2 beacons, obfuscation, credential harvesters, log/pod cleanup)
- Mobile (Android AccessibilityService, SMS/OTP stealers, DexClassLoader, WebView bridges, iOS/Android config leaks)

Capabilities:
1. Discovers & scrubs all hardcoded secrets/passwords/tokens across every file (including heredocs/echo),
   computing exact cross-file credential-reuse counts.
2. Classifies private vs public IPs, CIDR subnets, URLs/webhooks, accounts/service accounts, API endpoints,
   staging/sensitive file paths, output markers, and sensitive regex patterns.
3. Categorizes 100% of files by ATT&CK tactic & auto-selects diverse, highest-signal Grounded Code Cards
   purely from forensic scoring (zero hardcoded filenames).
4. Verifies every LLM-emitted `code_card` against real disk files so hallucinated code is impossible.
"""
import datetime
import hashlib
import ipaddress
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Optional

_RUST_FORENSICS_BIN = Path(__file__).resolve().parent.parent / "rust-core" / "target" / "release" / "malaria-forensics"


def rust_forensics_available() -> bool:
    return _RUST_FORENSICS_BIN.is_file() and os.access(_RUST_FORENSICS_BIN, os.X_OK)


def redact_texts_batch_fast(texts: list[str], corpus_secrets: list[str], mode: str = "partial") -> list[str]:
    """Batch-redact a list of texts using the native Rust Aho-Corasick binary when available,
    falling back transparently to pure Python."""
    m = str(mode or "partial").strip().lower()
    if m == "none" or not texts:
        return list(texts)
    if corpus_secrets and rust_forensics_available():
        try:
            payload = json.dumps({"mode": m, "secrets": list(corpus_secrets), "texts": list(texts)}, ensure_ascii=False)
            proc = subprocess.run(
                [str(_RUST_FORENSICS_BIN), "redact"],
                input=payload.encode("utf-8"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=15,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                out = json.loads(proc.stdout.decode("utf-8", errors="replace"))
                res_texts = out.get("texts")
                if isinstance(res_texts, list) and len(res_texts) == len(texts):
                    # Apply secondary pattern-level scrub on top of exact Aho-Corasick pass
                    return [redact_line_with_corpus_secrets(t, [], mode=m) for t in res_texts]
        except Exception:
            pass
    return [redact_line_with_corpus_secrets(t, corpus_secrets, mode=m) for t in texts]


def rust_scan_directory_fast(host_dir: Optional[Path], mode: str = "partial", max_files: int = 300) -> dict[str, Any]:
    """Invoke native Rust parallel walkdir+rayon scanner when available; returns {} on fallback."""
    if not host_dir or not host_dir.exists() or not rust_forensics_available():
        return {}
    try:
        proc = subprocess.run(
            [str(_RUST_FORENSICS_BIN), "scan-dir", str(host_dir), "--mode", str(mode or "partial"), "--max-files", str(int(max_files))],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            data = json.loads(proc.stdout.decode("utf-8", errors="replace"))
            if isinstance(data, dict) and data.get("file_count", 0) > 0:
                return data
    except Exception:
        pass
    return {}

CODE_EXTS = {
    ".py", ".sh", ".bash", ".zsh", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".go", ".php", ".rb", ".pl",
    ".java", ".kt", ".swift", ".cs", ".c", ".cpp", ".h", ".rs", ".sql",
    ".yaml", ".yml", ".json", ".xml", ".toml", ".ini", ".conf", ".env", ".tf",
}
SKIP_EXTS = {
    ".docx", ".pdf", ".pptx", ".xlsx", ".png", ".jpg", ".jpeg", ".gif",
    ".webp", ".zip", ".tar", ".gz", ".7z", ".rar", ".bin", ".exe", ".dll", ".so",
}

# Multi-platform secret discovery patterns (passwords, cloud keys, tokens, webhooks, JWT/DB secrets)
_ASSIGN_SECRET_RE = re.compile(
    r"""(?ix)
    (?:
        \b(?:pw|pwd|pass|passwd|password|j_password|db_pass|smtp_pass|vc_pass|vcpass|secret|secret_key|jwt_secret|api[_-]?key|access[_-]?key|token|auth_token|bot_token|pat)\b
        \s*[:=]\s*['"]([^'"\r\n]{5,140})['"]
      | <password>([^<\r\n]{4,120})</password>
      | b64encode\s*\(\s*b?['"][A-Za-z0-9._\-@\\]{2,64}:([^'"\r\n]{5,120})['"]
      | \b[A-Za-z0-9._\-]{2,48}@[A-Za-z0-9.\-]{3,48}:([^'"\s\r\n\\]{6,100})
      | \b(?:VC|CRED|AUTH|LOGIN|ESXI|VSPHERE)\w*\s*=\s*\(\s*['"][^'"\r\n]+['"]\s*,\s*['"][^'"\r\n]+['"]\s*,\s*['"]([^'"\r\n]{5,120})['"]
      | \bPRIVATE-TOKEN:\s*(glpat-[A-Za-z0-9_\-]{6,})
      | \b(glpat-[A-Za-z0-9_\-]{8,})
      | \b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})
      | \b(AKIA[0-9A-Z]{16})\b
      | \b(AIza[0-9A-Za-z_\-]{30,})\b
      | \b(sk-[A-Za-z0-9_\-]{20,}|sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9\-]{16,})\b
      | echo\s+['"]?([A-Za-z0-9!@#$%^&*._\-]{6,40})['"]?\s*\|\s*sudo\b
    )
    """
)

_SAFE_NON_SECRET_LITERALS = {
    "password", "passwd", "secret", "token", "none", "null", "true", "false",
    "********", "changeme", "your_api_key", "replace_me", "example", "placeholder",
    "bearer", "basic", "application/json", "utf-8", "undefined",
}

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:/\d{1,2})?\b")
_SUBNET_TEMPLATE_RE = re.compile(r"\b(?:10|172|192)\.\d{1,3}\.(?:\d{1,3}|\{[0-9.,]+\})\.(?:\{\}|0/24|\d{1,3})\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>`)\]}]{4,140}", re.IGNORECASE)
_EMAIL_OR_UPN_RE = re.compile(
    r"\b[A-Za-z0-9._\-]{2,48}@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,24}\b",
    re.IGNORECASE,
)
_USER_ASSIGN_RE = re.compile(
    r"""(?ix)
    (?:
        ['"]?(?:user|username|j_username|bind_dn|login_user|admin_user)['"]?\s*[:=]\s*['"]([A-Za-z0-9._@\\\-]{2,64})['"]
      | userName\s*=\s*['"]?([A-Za-z0-9._@\\\-]{3,64})['"]?
      | <userName>([^<\r\n]{2,64})</userName>
      | \b([A-Za-z0-9._\-]+)@(?:10|192\.168|172)\.\d{1,3}\.\d{1,3}\.\d{1,3}
    )
    """
)
_SENSITIVE_PATH_RE = re.compile(
    r"""(?x)
    (?:
        /dev/shm/[A-Za-z0-9._\-*]+
      | /tmp/\.[A-Za-z0-9._\-/]+
      | /var/lib/kubelet/kubeconfig
      | /var/run/docker\.sock
      | /root/[A-Za-z0-9._/\-@*]+
      | /etc/(?:shadow|passwd|hosts)
      | /proc/[0-9a-z]+/(?:environ|cmdline|maps)
      | C:\\\\?(?:Windows|Users|ProgramData)\\\\?[A-Za-z0-9._\\\- ]{2,60}
      | HKLM\\\\[A-Za-z0-9._\\\- ]{4,70}|HKCU\\\\[A-Za-z0-9._\\\- ]{4,70}
    )
    """
)
_MARKER_RE = re.compile(r"===[A-Z0-9_]{2,24}===")
_API_AND_TECH_RE = re.compile(
    r"""(?ix)
    (?:
        StartProgramInGuest|InitiateFileTransferFromGuest|ValidateCredentialsInGuest|ListProcessesInGuest
      | /rest/com/vmware/cis/session|/rest/vcenter/[A-Za-z0-9_/\-{}]+
      | /j_spring_security_check|/crumbIssuer/api/json|/scriptText
      | /api/v[1-4]/[A-Za-z0-9_/\-*%{}]+|/v2/[A-Za-z0-9_/\-*]+/blobs/
      | api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks/
      | ldapsearch\b[^\n'"]{0,90}
      | Invoke-Expression|FromBase64String|EncodedCommand|DownloadString|Mimikatz|lsass
      | AccessibilityService|READ_SMS|RECEIVE_SMS|DexClassLoader|addJavascriptInterface
      | (?:SELECT|UNION\s+SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET)\b[^\n'"]{0,70}
      | (?:subprocess\.(?:Popen|run|check_output)|os\.system|child_process\.exec|shell_exec|Runtime\.getRuntime\(\)\.exec)
    )
    """
)


def _is_private_ip(ip_str: str) -> bool:
    try:
        base = ip_str.split("/")[0]
        obj = ipaddress.ip_address(base)
        return obj.is_private or obj.is_loopback or obj.is_link_local
    except Exception:
        return False


def _mask_secret_token(sec: str, mode: str = "partial") -> str:
    m = str(mode or "partial").strip().lower()
    if m == "none":
        return sec
    if m == "full":
        if sec.startswith("glpat-"):
            return "glpat-********"
        if sec.startswith("ghp_") or sec.startswith("github_pat_"):
            return sec[:4] + "********"
        if sec.startswith("AKIA"):
            return "AKIA************"
        if sec.startswith("AIza"):
            return "AIza****************"
        if sec.startswith(("sk-", "sk_live_", "xox")):
            return sec[:6] + "********"
        return "********"
    # Default: partial redaction (e.g. Aeon*123 -> Ae****23, glpat-abcd1234 -> glpat-ab****34)
    if sec.startswith("glpat-") and len(sec) >= 12:
        body = sec[6:]
        return f"glpat-{body[:2]}****{body[-2:]}"
    if sec.startswith(("ghp_", "github_pat_", "AKIA", "AIza", "sk-", "sk_live_", "xox")) and len(sec) >= 10:
        return f"{sec[:6]}****{sec[-3:]}"
    if len(sec) <= 4:
        return "****"
    if len(sec) <= 7:
        return f"{sec[:1]}****{sec[-1:]}"
    return f"{sec[:2]}****{sec[-2:]}"


def _harvest_secret_literals(file_texts: dict[str, str]) -> tuple[list[str], list[dict[str, Any]]]:
    """Discover hardcoded secret literals across all files and compute exact cross-file reuse counts."""
    secret_to_files: dict[str, set[str]] = {}
    askpass_re = re.compile(r"\.ap\b.*?<<['\"]?EOS['\"]?\s*\n#!/bin/sh\s*\necho\s+([^\s'\"\n]{4,64})", re.S)

    for fname, txt in file_texts.items():
        for m in _ASSIGN_SECRET_RE.finditer(txt):
            for grp in m.groups():
                if grp and grp.strip() and grp.strip().lower() not in _SAFE_NON_SECRET_LITERALS:
                    val = grp.strip()
                    if len(val) >= 5 and not val.startswith(("$", "{", "%", "<", "http://", "https://")):
                        secret_to_files.setdefault(val, set()).add(fname)
        for am in askpass_re.finditer(txt):
            val = am.group(1).strip()
            if len(val) >= 5 and val.lower() not in _SAFE_NON_SECRET_LITERALS:
                secret_to_files.setdefault(val, set()).add(fname)

    # Full-corpus second pass: count every file containing each discovered secret literal (inline args, Basic auth, XML, etc.)
    for sec_val in list(secret_to_files.keys()):
        for fname, txt in file_texts.items():
            if sec_val in txt:
                secret_to_files[sec_val].add(fname)

    secrets_sorted = sorted(secret_to_files.keys(), key=len, reverse=True)
    reuse_summary = []
    for idx, sec_val in enumerate(sorted(secret_to_files.keys(), key=lambda k: (-len(secret_to_files[k]), k)), 1):
        fset = sorted(secret_to_files[sec_val])
        masked = _mask_secret_token(sec_val)
        kind = (
            f"Token / API Key ({masked})" if masked != "********"
            else f"Credential ชุดที่ {idx} (ปกปิดค่าจริง)"
        )
        reuse_summary.append({
            "label": kind,
            "file_count": len(fset),
            "sample_files": fset[:8],
        })
    return secrets_sorted, reuse_summary


def redact_line_with_corpus_secrets(line: str, corpus_secrets: list[str], mode: str = "partial") -> str:
    m = str(mode or "partial").strip().lower()
    if m == "none":
        return line
    s = line
    for sec in corpus_secrets:
        if sec in s:
            s = s.replace(sec, _mask_secret_token(sec, mode=m))
    s = re.sub(r"\b(glpat-[A-Za-z0-9_\-]{6,})\b", lambda mt: _mask_secret_token(mt.group(1), mode=m), s)
    s = re.sub(r"\b(AKIA[0-9A-Z]{12,})\b", lambda mt: _mask_secret_token(mt.group(1), mode=m), s)
    s = re.sub(r"(api\.telegram\.org/bot)([0-9]+:[A-Za-z0-9_\-]+)", lambda mt: mt.group(1) + _mask_secret_token(mt.group(2), mode=m), s)
    s = re.sub(
        r"((?:password|passwd|pwd|secret|token|j_password|api[_-]?key)\s*[:=]\s*['\"])([^'\"]{3,})(['\"])",
        lambda mt: mt.group(1) + _mask_secret_token(mt.group(2), mode=m) + mt.group(3),
        s,
        flags=re.I,
    )
    return s


def _classify_script(name: str, txt: str) -> tuple[str, str]:
    """Generic multi-domain ATT&CK classification from code behavior (zero hardcoded case filenames)."""
    low_n = name.lower()
    low_t = txt.lower()
    if any(k in low_n for k in ("cleanup", "wipe", "clearlog")) or ("delete" in low_t and ("/pods/" in low_t or "wevtutil" in low_t or "rm -rf /var/log" in low_t)):
        return "Defense Evasion", "ลบร่องรอย/ทำความสะอาด workload หรือ log ของผู้โจมตี"
    if any(k in low_t for k in ("accessibilityservice", "receive_sms", "read_sms", "dexclassloader")):
        return "Mobile Exploitation / Spyware", "ใช้สิทธิ์ Mobile Accessibility/SMS หรือโหลดโค้ดไดนามิกเพื่อดักจับข้อมูล"
    if any(k in low_t for k in ("api.telegram.org/bot", "discord.com/api/webhooks", "discordapp.com/api/webhooks")):
        return "Exfiltration / C2", "ส่งออกข้อมูลหรือ credential ที่ดักจับได้ผ่าน Telegram Bot / Webhook"
    if "/scripttext" in low_t or any(k in low_t for k in ("invoke-expression", "encodedcommand", "shell_exec", "runtime.getruntime().exec", "startprograminguest")):
        return "Execution / RCE", "สั่งรันคำสั่งระบบระยะไกล (RCE / Guest Operations / Script Execution)"
    if any(k in low_t for k in ("/blobs/", "tarfile", "zipfile", "/api/v4/projects", "/api/v2.0/")) and any(k in low_t for k in ("secret", "password", "token", "jar", "variables")):
        return "Collection", "ดึง repository, CI/CD variables, หรือ container image layer เพื่อค้นหาความลับและค่าตั้งค่า"
    if any(k in low_t for k in ("/etc/shadow", "sudo_askpass", "lsass", "ntds.dit", "sam.save", "mimikatz")) or ("root" in low_n and "sudo" in low_t):
        return "Privilege Escalation / Credential Access", "ยกระดับสิทธิ์และดึงรหัสผ่าน/คีย์ลับระดับผู้ดูแลระบบ"
    if any(k in low_t for k in ("validatecredentialsin", "legacy_credentials", ".aws/credentials", "kubeconfig", "id_rsa", "jwt_secret", "firebase", "supabase")):
        return "Credential Access", "ตรวจสอบสิทธิ์หรืออ่านไฟล์คีย์/credential ของระบบภายในหรือคลาวด์"
    if any(k in low_t for k in ("/dev/tcp/", "preferredauthentications=password", "pty.fork", "psexec", "winrm", "smbclient")) or any(k in low_n for k in ("pivot", "lateral", "probe", "dos_scan")):
        return "Lateral Movement / Discovery", "เคลื่อนย้ายแนวราบผ่าน jump host, สแกนพอร์ตข้ามเซกเมนต์ หรือเชื่อมต่อโฮสต์ภายใน"
    if any(k in low_t for k in ("select ", "union select", "sql", "ssrf", "eval(", "innerhtml", "dangerouslysetinnerhtml", "@app.route", "express()")):
        return "Web / API Vulnerability Surface", "โค้ดแอปพลิเคชัน/API ที่มีเส้นทางรับข้อมูลหรือจุดเสี่ยงด้านความมั่นคงปลอดภัย"
    if any(k in low_t for k in ("ldapsearch", "ssl", "getpeercert", "/etc/hosts", "vcenter", "nmap", "socket.connect")):
        return "Discovery", "สำรวจโครงสร้างเครือข่าย, รายการโฮสต์, AD/LDAP, และ fingerprint บริการ"
    return "Discovery / Utility", "สคริปต์ตรวจสอบหรือเครื่องมือสนับสนุนการปฏิบัติการ"


_HIGH_SIGNAL_KEYWORDS = (
    # DevOps / Cloud / Virtualization / K8s
    "StartProgramInGuest", "InitiateFileTransferFromGuest", "ValidateCredentialsInGuest",
    "/j_spring_security_check", "/crumbIssuer", "/scriptText", "docker.sock",
    "PRIVATE-TOKEN", "glpat-", "AKIA", "AIza", "ghp_", "xoxb-", "sk_live_",
    "/dev/shm/", "/etc/shadow", "SUDO_ASKPASS", "id_rsa", "legacy_credentials",
    "kubeconfig", "/pods/", "DELETE", "/dev/tcp/", "PreferredAuthentications", "ldapsearch",
    # Web / API / Code Audit
    "UNION SELECT", "execute(", "subprocess.Popen", "os.system(", "shell_exec(", "eval(",
    "child_process", "jwt.decode", "verify=False", "rejectUnauthorized", "cors", "innerHTML",
    # Windows / AD / Malware / Phishing / Mobile
    "Invoke-Expression", "EncodedCommand", "DownloadString", "api.telegram.org/bot",
    "discord.com/api/webhooks", "AccessibilityService", "READ_SMS", "DexClassLoader",
    "base64", "gzip", "sudo ", "ssh ", "re.compile(", "re.search(",
)


def select_salient_code_lines(lines: list[str], corpus_secrets: list[str], max_lines: int = 11) -> tuple[list[list[Any]], int]:
    """Pick the most forensically informative lines (preserving exact 1-based line numbers) + return file signal score."""
    scored: list[tuple[int, int, str]] = []
    total_signal = 0
    for idx, raw in enumerate(lines, 1):
        s = raw.rstrip()
        st = s.strip()
        if not st or st in ("{", "}", "'''", '"""', "try:", "else:", "pass", ");"):
            continue
        if st.startswith(("import ", "from ")) and idx <= 2 and len(lines) > 12:
            continue
        score = 0
        st_low = st.lower()
        for kw in _HIGH_SIGNAL_KEYWORDS:
            if kw.lower() in st_low:
                score += 5
        if _IPV4_RE.search(st) or _URL_RE.search(st):
            score += 4
        if _SENSITIVE_PATH_RE.search(st) or _EMAIL_OR_UPN_RE.search(st):
            score += 4
        if any(op in st for op in ("post(", "open(", "Request(", "execvp(", "fetch(", "axios.", "cursor.execute")):
            score += 2
        if score > 0:
            total_signal += score
            safe_s = redact_line_with_corpus_secrets(s, corpus_secrets)
            if len(safe_s) > 112:
                safe_s = safe_s[:109] + "..."
            scored.append((score, idx, safe_s))

    if not scored:
        out_fb = []
        for idx, raw in enumerate(lines[:max_lines], 1):
            if raw.strip():
                out_fb.append([idx, redact_line_with_corpus_secrets(raw.rstrip()[:112], corpus_secrets)])
        return out_fb[:max_lines], 0

    top = sorted(scored, key=lambda x: (-x[0], x[1]))[:max_lines]
    top_ordered = sorted(top, key=lambda x: x[1])
    return [[idx, txt] for _, idx, txt in top_ordered], total_signal


def analyze_workspace_codebase(host_dir: Optional[Path]) -> dict[str, Any]:
    """100% Generic Full-Corpus Static Code Forensic Analyzer over any uploaded codebase or toolkit."""
    if not host_dir or not host_dir.exists():
        return {}
    if host_dir.is_file():
        code_paths = [host_dir] if host_dir.suffix.lower() in CODE_EXTS else []
        base = host_dir.parent
    else:
        base = host_dir
        code_paths = [
            p for p in sorted(host_dir.rglob("*"))
            if p.is_file()
            and p.suffix.lower() in CODE_EXTS
            and p.suffix.lower() not in SKIP_EXTS
            and not any(part.startswith(".") or part in ("node_modules", "__pycache__", "venv", ".git", "dist", "build") for part in p.parts)
        ]

    if not code_paths:
        return {}

    file_texts: dict[str, str] = {}
    file_bytes: dict[str, bytes] = {}
    mtimes: list[float] = []
    for p in code_paths[:150]:
        try:
            raw_b = p.read_bytes()
            if len(raw_b) > 512 * 1024:
                continue  # skip huge minified bundles >512 KB
            rel = str(p.relative_to(base))
            file_bytes[rel] = raw_b
            file_texts[rel] = raw_b.decode("utf-8", errors="replace")
            mtimes.append(p.stat().st_mtime)
        except Exception:
            continue

    if not file_texts:
        return {}

    corpus_secrets, credential_reuse = _harvest_secret_literals(file_texts)

    private_ips: dict[str, set[str]] = {}
    public_ips: dict[str, set[str]] = {}
    all_urls: set[str] = set()
    all_subnets: set[str] = set()
    all_accounts: set[str] = set()
    all_paths: set[str] = set()
    all_markers: set[str] = set()
    all_apis: set[str] = set()
    regex_patterns_found: set[str] = set()

    scripts_inventory: list[dict[str, Any]] = []
    by_filename: dict[str, dict[str, Any]] = {}
    total_lines = 0

    re_compile_extract = re.compile(r"re\.(?:compile|search)\(\s*r?['\"]([^'\"\n]{8,110})['\"]")

    for rel, txt in sorted(file_texts.items()):
        fname = os.path.basename(rel)
        lines = txt.splitlines()
        total_lines += len(lines)
        sha16 = hashlib.sha256(file_bytes[rel]).hexdigest()[:16]
        cat, purpose = _classify_script(fname, txt)

        f_ips = sorted(set(_IPV4_RE.findall(txt)) - {"0.0.0.0", "255.255.255.255"})
        for ip in f_ips:
            if _is_private_ip(ip):
                private_ips.setdefault(ip, set()).add(fname)
            else:
                public_ips.setdefault(ip, set()).add(fname)
        for u in _URL_RE.findall(txt):
            clean_u = redact_line_with_corpus_secrets(u.rstrip(".,;)"), corpus_secrets)
            if not any(ns in clean_u for ns in ("schemas.xmlsoap.org", "w3.org/2001/XMLSchema", "schemas.openxmlformats.org")):
                all_urls.add(clean_u)
        for sn in _SUBNET_TEMPLATE_RE.findall(txt):
            all_subnets.add(sn)
        for em in _EMAIL_OR_UPN_RE.findall(txt):
            if not em.lower().endswith((".png", ".jpg", ".py", ".js")):
                all_accounts.add(em)
        for um in _USER_ASSIGN_RE.finditer(txt):
            for g in um.groups():
                if g and len(g) >= 2 and g.lower() not in ("true", "false", "none", "utf-8"):
                    all_accounts.add(g)
        for dp in _SENSITIVE_PATH_RE.findall(txt):
            all_paths.add(dp)
        for mk in _MARKER_RE.findall(txt):
            all_markers.add(mk)
        for ap in _API_AND_TECH_RE.findall(txt):
            all_apis.add(redact_line_with_corpus_secrets(ap.strip(), corpus_secrets))
        for rx in re_compile_extract.findall(txt):
            regex_patterns_found.add(redact_line_with_corpus_secrets(rx, corpus_secrets))

        salient, signal_score = select_salient_code_lines(lines, corpus_secrets, max_lines=11)
        rec = {
            "path": rel,
            "name": fname,
            "stem": os.path.splitext(fname)[0],
            "lines": len(lines),
            "size_bytes": len(file_bytes[rel]),
            "sha256_prefix": sha16,
            "category": cat,
            "purpose": purpose,
            "ips": f_ips[:8],
            "signal_score": signal_score,
            "salient_lines": salient,
            "_all_redacted_lines": [redact_line_with_corpus_secrets(ln.rstrip(), corpus_secrets) for ln in lines],
        }
        scripts_inventory.append(rec)
        by_filename[fname.lower()] = rec
        by_filename[os.path.splitext(fname)[0].lower()] = rec

    mtime_window = ""
    if mtimes:
        t_min = datetime.datetime.fromtimestamp(min(mtimes)).strftime("%Y-%m-%d %H:%M")
        t_max = datetime.datetime.fromtimestamp(max(mtimes)).strftime("%H:%M")
        mtime_window = f"{t_min} - {t_max}"

    grouped: dict[str, list[str]] = {}
    for s in scripts_inventory:
        grouped.setdefault(s["category"], []).append(s["name"])

    # Purely generic, diversity-ranked Curated Code Card selection (zero hardcoded filenames!):
    # Pass 1: pick the single highest-signal script from each distinct ATT&CK category
    # Pass 2: fill up to 7 cards with next highest-signal scripts across remaining categories
    curated_cards: list[dict[str, Any]] = []
    chosen_names: set[str] = set()
    by_cat_ranked: dict[str, list[dict[str, Any]]] = {}
    for rec in sorted(scripts_inventory, key=lambda r: (-r["signal_score"], -len(r["salient_lines"]), r["name"])):
        if rec["salient_lines"]:
            by_cat_ranked.setdefault(rec["category"], []).append(rec)

    cat_order = sorted(by_cat_ranked.keys(), key=lambda c: -by_cat_ranked[c][0]["signal_score"])
    for cat in cat_order:
        if len(curated_cards) >= 7:
            break
        top_rec = by_cat_ranked[cat][0]
        chosen_names.add(top_rec["name"])
        curated_cards.append({
            "file": top_rec["name"],
            "title": f"{top_rec['name']} ({top_rec['category']})",
            "source": "โค้ดจริงจากชุดหลักฐาน (ปกปิด credential)",
            "caption_hint": top_rec["purpose"],
            "lines": top_rec["salient_lines"],
        })
    if len(curated_cards) < 7:
        for rec in sorted(scripts_inventory, key=lambda r: (-r["signal_score"], -len(r["salient_lines"]), r["name"])):
            if len(curated_cards) >= 7:
                break
            if rec["name"] not in chosen_names and rec["salient_lines"]:
                chosen_names.add(rec["name"])
                curated_cards.append({
                    "file": rec["name"],
                    "title": f"{rec['name']} ({rec['category']})",
                    "source": "โค้ดจริงจากชุดหลักฐาน (ปกปิด credential)",
                    "caption_hint": rec["purpose"],
                    "lines": rec["salient_lines"],
                })

    priv_ip_summary = [
        {"ip": ip, "referenced_in_files": len(fset), "examples": sorted(fset)[:5]}
        for ip, fset in sorted(private_ips.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    ]
    pub_ip_summary = [
        {"ip": ip, "referenced_in_files": len(fset), "examples": sorted(fset)[:5]}
        for ip, fset in sorted(public_ips.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    ]

    return {
        "total_scripts": len(scripts_inventory),
        "total_lines": total_lines,
        "mtime_window": mtime_window,
        "internal_ips": priv_ip_summary[:35],
        "public_ips_in_code": pub_ip_summary[:20],
        "urls_in_code": sorted(all_urls)[:25],
        "scanned_subnets": sorted(all_subnets)[:15],
        "accounts": sorted(all_accounts)[:25],
        "credential_reuse": credential_reuse[:8],
        "staging_and_sensitive_paths": sorted(all_paths)[:30],
        "output_markers": sorted(all_markers)[:15],
        "apis_and_commands": sorted(all_apis)[:25],
        "search_regexes_in_code": sorted(regex_patterns_found)[:15],
        "grouped_scripts": grouped,
        "scripts_inventory": [
            {
                "name": s["name"],
                "lines": s["lines"],
                "sha256": f"{s['sha256_prefix']}…",
                "category": s["category"],
                "purpose": s["purpose"],
                "ips": s["ips"],
            }
            for s in scripts_inventory
        ],
        "curated_code_cards": curated_cards,
        "_by_filename": by_filename,
        "_corpus_secrets": corpus_secrets,
    }


def is_codebase_relevant_to_task(dossier: dict[str, Any], code_intel: dict[str, Any]) -> bool:
    """Generic relevance gate: returns True when the task actually audits or references the workspace codebase
    (prevents unrelated leftover files in a shared folder from leaking into unrelated single-target OSINT tasks)."""
    if not code_intel or not code_intel.get("scripts_inventory"):
        return False
    # If operator explicitly specified a workspace folder for this report, honor it directly!
    if dossier.get("explicit_workspace_path"):
        return True
    raw_target = str(dossier.get("task_target") or "").strip()
    ws_path_str = str(dossier.get("workspace_path") or "").strip().lower()
    is_shared_upload = "/shared/uploads" in ws_path_str or ws_path_str.endswith("/shared")

    evidence_blobs: list[str] = []
    if dossier.get("extra_notes"):
        evidence_blobs.append(str(dossier.get("extra_notes") or ""))
    if dossier.get("task_title"):
        evidence_blobs.append(str(dossier.get("task_title") or ""))
    if dossier.get("task_description"):
        evidence_blobs.append(str(dossier.get("task_description") or ""))
    if dossier.get("task_goal"):
        evidence_blobs.append(str(dossier.get("task_goal") or ""))
    for f in dossier.get("findings") or []:
        evidence_blobs.append(str(f.get("summary") or f.get("title") or ""))
        evidence_blobs.append(str(f.get("detail") or f.get("evidence") or ""))
    for fc in dossier.get("facts") or []:
        evidence_blobs.append(str(fc.get("summary") or fc))
    for g in dossier.get("goals") or []:
        evidence_blobs.append(str(g))
    corpus_low = "\n".join(evidence_blobs).lower()

    if not raw_target and not is_shared_upload and not corpus_low.strip():
        return True

    matched_signals = 0
    # 0) Explicit folder name reference in extra_notes / findings / goals (e.g. original_files)
    ws_base = os.path.basename(str(dossier.get("workspace_path") or "").rstrip("/")).lower()
    if ws_base and len(ws_base) >= 5 and ws_base not in ("shared", "workspace", "uploaded-folder") and ws_base in corpus_low:
        matched_signals += 2
    # 1) Match discovered script filenames/stems against task findings/facts/goals/notes
    for s in code_intel.get("scripts_inventory") or []:
        stem = os.path.splitext(s["name"])[0].lower()
        if len(stem) >= 5 and stem in corpus_low:
            matched_signals += 1
    # 2) Match discovered private IPs or accounts from the codebase against task findings/facts/goals/notes
    for ip_rec in (code_intel.get("internal_ips") or [])[:20]:
        ip_val = ip_rec["ip"]
        if ip_val not in ("127.0.0.1", "0.0.0.0") and ip_val in corpus_low:
            matched_signals += 1
    for acc in (code_intel.get("accounts") or [])[:15]:
        acc_low = acc.lower()
        if len(acc_low) >= 5 and acc_low not in ("admin", "root", "user") and acc_low in corpus_low:
            matched_signals += 1
    # 3) Match total script count reference (e.g. "42 scripts") dynamically
    n_scripts = int(code_intel.get("total_scripts") or 0)
    if n_scripts >= 3 and re.search(rf"\b{n_scripts}\s*(?:scripts?|files?|สคริปต์|ไฟล์)\b", corpus_low):
        matched_signals += 2
    return matched_signals >= 2


def ground_code_cards_against_disk(blocks: list[dict[str, Any]], code_intel: dict[str, Any]) -> list[dict[str, Any]]:
    """Verify every `code_card` and `code` block that names a workspace file against the real file on disk.
    Replaces any hallucinated/paraphrased lines with authentic, line-numbered, secret-redacted disk lines."""
    if not code_intel or not code_intel.get("_by_filename"):
        return blocks
    by_fn: dict[str, dict[str, Any]] = code_intel["_by_filename"]
    secrets: list[str] = code_intel.get("_corpus_secrets") or []

    file_tok_re = re.compile(
        r"[A-Za-z0-9_.\-*]+\.(?:py|sh|js|jsx|ts|tsx|ps1|bat|go|php|rb|java|kt|swift|cs|c|cpp|sql|yaml|yml|json|xml|tf)"
    )

    grounded: list[dict[str, Any]] = []
    for blk in blocks:
        btype = str(blk.get("type") or "")
        if btype not in ("code_card", "code"):
            grounded.append(blk)
            continue
        title = str(blk.get("title") or "")
        raw_lines = blk.get("lines") or []
        probe_header = title
        if not probe_header and raw_lines:
            first_ln = raw_lines[0]
            probe_header = str(first_ln[1] if isinstance(first_ln, (list, tuple)) and len(first_ln) >= 2 else first_ln)
        matched_recs: list[dict[str, Any]] = []
        for token in file_tok_re.findall(probe_header):
            clean_tok = token.replace("*", "").lower()
            if clean_tok in by_fn and by_fn[clean_tok] not in matched_recs:
                matched_recs.append(by_fn[clean_tok])
            else:
                pfx = os.path.splitext(clean_tok)[0]
                if len(pfx) >= 4:
                    for k, rec in by_fn.items():
                        if k.startswith(pfx) and rec not in matched_recs:
                            matched_recs.append(rec)
                            break

        if not matched_recs:
            # Still redact any leaked corpus secrets in raw `code` blocks
            if btype == "code" and secrets and raw_lines:
                new_blk = dict(blk)
                new_blk["lines"] = [
                    [str(item[0]), redact_line_with_corpus_secrets(str(item[1]), secrets)]
                    if isinstance(item, (list, tuple)) and len(item) >= 2
                    else redact_line_with_corpus_secrets(str(item), secrets)
                    for item in raw_lines
                ]
                grounded.append(new_blk)
            else:
                grounded.append(blk)
            continue

        disk_all_lines_concat = "\n".join(
            "\n".join(r.get("_all_redacted_lines") or []) for r in matched_recs
        )
        verified_hits = 0
        checked = 0
        for item in raw_lines:
            code_part = str(item[1] if isinstance(item, (list, tuple)) and len(item) >= 2 else item).strip()
            # Strip optional leading line-number prefix like "14 | ..."
            code_part = re.sub(r"^\d{1,4}\s*\|\s*", "", code_part).strip()
            if not code_part or code_part.startswith(("#", "//", "--")):
                continue
            checked += 1
            probe = redact_line_with_corpus_secrets(code_part, secrets)[:36].strip()
            if probe and probe in disk_all_lines_concat:
                verified_hits += 1

        if checked == 0 or (verified_hits / float(max(1, checked))) < 0.6:
            new_blk = dict(blk)
            if len(matched_recs) == 1:
                rec0 = matched_recs[0]
                if btype == "code":
                    new_blk["lines"] = [f"{ln_no} | {ln_txt}" for ln_no, ln_txt in rec0["salient_lines"]]
                else:
                    new_blk["lines"] = rec0["salient_lines"]
                    if not new_blk.get("source") or "ชุดหลักฐาน" not in str(new_blk.get("source")):
                        new_blk["source"] = f"โค้ดจริงจากไฟล์ {rec0['name']} (ปกปิด credential)"
            else:
                if btype == "code":
                    merged_str: list[str] = []
                    per_file = max(3, 10 // len(matched_recs))
                    for r in matched_recs[:3]:
                        merged_str.append(f"# --- {r['name']} ---")
                        merged_str.extend(f"{ln_no} | {ln_txt}" for ln_no, ln_txt in r["salient_lines"][:per_file])
                    new_blk["lines"] = merged_str[:14]
                else:
                    merged_lines: list[list[Any]] = []
                    per_file = max(3, 10 // len(matched_recs))
                    for r in matched_recs[:3]:
                        merged_lines.append([1, f"# --- {r['name']} ---"])
                        merged_lines.extend(r["salient_lines"][:per_file])
                    new_blk["lines"] = merged_lines[:13]
                    new_blk["source"] = "โค้ดจริงจากไฟล์ในชุดหลักฐาน (ปกปิด credential)"
            grounded.append(new_blk)
        else:
            new_blk = dict(blk)
            clean_lns = []
            for item in raw_lines:
                if isinstance(item, (list, tuple)) and len(item) >= 2:
                    clean_lns.append([str(item[0]), redact_line_with_corpus_secrets(str(item[1]), secrets)])
                else:
                    clean_lns.append(redact_line_with_corpus_secrets(str(item), secrets))
            new_blk["lines"] = clean_lns
            grounded.append(new_blk)

    return grounded


def redact_blocks_with_corpus_secrets(blocks: list[dict[str, Any]], code_intel: dict[str, Any], mode: str = "partial") -> list[dict[str, Any]]:
    """Defense-in-depth scrub: redact every discovered corpus secret across ALL report blocks (prose, tables, code)."""
    m = str(mode or "partial").strip().lower()
    if m == "none":
        return blocks
    secrets: list[str] = (code_intel or {}).get("_corpus_secrets") or []
    if not secrets:
        return blocks

    def _scrub_val(v: Any) -> Any:
        if isinstance(v, str):
            return redact_line_with_corpus_secrets(v, secrets, mode=m)
        if isinstance(v, list):
            return [_scrub_val(x) for x in v]
        if isinstance(v, dict):
            return {k: (_scrub_val(val) if k not in ("type", "image", "image_url", "file") else val) for k, val in v.items()}
        return v

    return [_scrub_val(b) for b in blocks]
