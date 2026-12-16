#!/usr/bin/env python3
"""
Project-Malaria Auto-Learning Technique & Skill Crystallizer (Zero Fine-Tuning)
================================================================================
After every completed assessment task (or on demand), this engine:
  1. Harvests ONLY verified, non-noise, anti-FP-checked findings & execution
     evidence via report_studio.harvest_task_dossier().
  2. Strips all client/target identifiers (domains, IPs, tokens, cookies,
     credentials) so zero engagement data ever leaks across tasks.
  3. Distills confirmed exploit patterns into reusable Structured Techniques
     (When to Use -> Fingerprint Signals -> Probe Pipeline -> Bypass Tricks ->
     Proof Oracle -> Pitfalls) using local LLM (:8091/:8092) with deterministic
     fallback.
  4. Persists techniques into PostgreSQL pgvector `semantic_playbooks`
     (source_kind='crystallized_technique', incrementing win counts across tasks).
  5. Automatically promotes High/Critical or recurring (wins >= 2) techniques
     into live `learned-<slug>/SKILL.md` playbooks in BOTH bind-mounted skill
     catalogs (`pipeline/artex/skills/` and `pipeline/skills/` for Qwen Code
     /ai) and auto-grants visibility to ARTEX agents.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

PIPELINE_DIR = Path(__file__).resolve().parent
ARTEX_SKILLS_DIR = PIPELINE_DIR / "artex" / "skills"
QWEN_SKILLS_DIR = PIPELINE_DIR / "skills"
DATA_DIR = PIPELINE_DIR / "report-studio-data"
LEDGER_FILE = DATA_DIR / "learning_ledger.json"

ARTEX_API_BASE = os.environ.get("ARTEX_API_BASE", "http://127.0.0.1:8787").rstrip("/")
ARTEX_MCP_KEY = os.environ.get("ARTEX_MCP_KEY", "ak_project_malaria_artex_mcp_key_2026")

_LOCK = threading.Lock()

# Canonical technique families for clustering related findings across tasks
_TECHNIQUE_FAMILIES: list[tuple[str, re.Pattern[str], str, str, list[str]]] = [
    (
        "php-upload-waf-bypass",
        re.compile(r"(?i)(file\s+upload|unrestricted\s+upload|webshell|web\s+shell|multipart|cwe-434).*(php|waf|rce|shell|exec)|(php).*(file\s+upload|webshell|cwe-434)"),
        "PHP File Upload & WAF Bypass to RCE",
        "Initial Access / Execution",
        ["file-upload", "php", "waf-bypass"],
    ),
    (
        "stored-xss-file-upload",
        re.compile(r"(?i)(stored\s+xss|xss).*(upload|html|svg|document|attachment)|(upload|html|svg).*(xss|cwe-79)"),
        "Stored XSS via Uploaded HTML/SVG Documents",
        "Execution / Client-Side",
        ["xss", "file-upload"],
    ),
    (
        "sqli-blind-calibration",
        re.compile(r"(?i)(sql\s+injection|sqli|blind\s+sql|union\s+select|boolean.*sql|cwe-89)"),
        "SQL Injection Calibration & Safe Extraction Pipeline",
        "Initial Access / Data Access",
        ["sqli", "php"],
    ),
    (
        "idor-bola-role-matrix",
        re.compile(r"(?i)(idor|bola|bfla|broken\s+object|broken\s+function|insecure\s+direct\s+object|role[- ]gated|cross[- ]tenant|cwe-639|cwe-284)"),
        "BOLA / BFLA / IDOR Cross-Role Authorization Matrix",
        "Privilege Escalation / Access Control",
        ["idor-bac", "auth-session"],
    ),
    (
        "csrf-state-change",
        re.compile(r"(?i)(csrf|cross[- ]site\s+request\s+forgery|samesite|state[- ]changing|cwe-352)"),
        "CSRF Verification on Cookie-Authenticated State Changes",
        "Defense Evasion / State Manipulation",
        ["auth-session", "csrf"],
    ),
    (
        "auth-hardcoded-js-creds",
        re.compile(r"(?i)(hardcoded|seed\s+cred|client[- ]side\s+js|disclosed\s+in.*js|default\s+cred|api\s+key.*js|cwe-798|cwe-259)"),
        "Client-Side JS Bundle Credential & Secret Mining",
        "Credential Access / Recon",
        ["auth-session", "recon"],
    ),
    (
        "path-traversal-download",
        re.compile(r"(?i)(path\s+traversal|directory\s+traversal|path\s+disclosure|lfi|local\s+file\s+inclusion|download\s+endpoint|cwe-22)"),
        "Path Traversal & File Download Disclosure Testing",
        "Discovery / Collection",
        ["path-traversal", "lfi"],
    ),
    (
        "jwt-auth-session-bypass",
        re.compile(r"(?i)(jwt|hmac|session\s+fixation|session\s+invalidation|logout|authentication\s+bypass|cwe-287|cwe-347|cwe-384|cwe-613)"),
        "JWT Signature & Session Lifecycle Security Testing",
        "Credential Access / Auth Bypass",
        ["jwt", "auth-session"],
    ),
    (
        "rate-limit-auth-abuse",
        re.compile(r"(?i)(rate\s+limit|brute\s+force|credential\s+stuffing|lockout|cwe-307|cwe-799)"),
        "Authentication Rate-Limit & Lockout Verification",
        "Credential Access",
        ["rate-limit", "auth-session"],
    ),
    (
        "ssrf-internal-pivot",
        re.compile(r"(?i)(ssrf|server[- ]side\s+request\s+forgery|metadata|169\.254\.169\.254|cwe-918)"),
        "SSRF Internal Service & Cloud Metadata Probing",
        "Lateral Movement / SSRF",
        ["ssrf"],
    ),
    (
        "rce-command-injection",
        re.compile(r"(?i)(command\s+injection|os\s+command|rce|remote\s+code\s+execution|sandbox\s+escape|cwe-78|cwe-94)"),
        "OS Command Injection & Remote Code Execution Pipeline",
        "Execution / RCE",
        ["rce", "command-injection"],
    ),
    (
        "xss-reflected-dom",
        re.compile(r"(?i)(xss|cross[- ]site\s+scripting|dom\s+xss|cwe-79)"),
        "Reflected & DOM XSS Context-Aware Verification",
        "Execution / Client-Side",
        ["xss"],
    ),
]

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _load_ledger() -> dict[str, Any]:
    try:
        if LEDGER_FILE.exists():
            data = json.loads(LEDGER_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"tasks": {}, "techniques": {}, "runs": []}


def _save_ledger(data: dict[str, Any]) -> None:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = LEDGER_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, LEDGER_FILE)
    except Exception:
        pass


def sanitize_client_data(text: str, target_hints: Optional[list[str]] = None) -> str:
    """Strip engagement-specific domains, URLs, IPs, JWTs, cookies, emails, and passwords."""
    s = str(text or "")
    if not s:
        return ""

    # Replace explicit target hostnames / URLs from the task first
    for hint in (target_hints or []):
        h = str(hint or "").strip()
        if not h or len(h) < 4:
            continue
        # Extract host if hint is a URL
        m = re.match(r"https?://([^/\s:]+)", h, re.I)
        host = m.group(1) if m else h
        if host and len(host) >= 4 and "." in host:
            s = re.sub(re.escape(f"https://{host}"), "<BASE_URL>", s, flags=re.I)
            s = re.sub(re.escape(f"http://{host}"), "<BASE_URL>", s, flags=re.I)
            s = re.sub(re.escape(host), "<TARGET_HOST>", s, flags=re.I)

    # Generic URL host sanitization while preserving path/query structure (which is the reusable technique!)
    def _scrub_url(m: re.Match[str]) -> str:
        full = m.group(0)
        if any(pub in full.lower() for pub in ("nvd.nist.gov", "cve.org", "cwe.mitre.org", "owasp.org", "cisa.gov", "github.com", "exploit-db.com", "example.com")):
            return full
        path_part = m.group(2) or ""
        return f"<BASE_URL>{path_part}"

    s = re.sub(r"https?://([a-zA-Z0-9._-]+(?::\d+)?)(/[^\s\"'<>)]*)?", _scrub_url, s)
    # Strip raw IPv4 addresses (except RFC/metadata documentation IPs like 169.254.169.254 / 127.0.0.1)
    def _scrub_ip(m: re.Match[str]) -> str:
        ip = m.group(0)
        if ip in ("127.0.0.1", "0.0.0.0", "169.254.169.254"):
            return ip
        return "<TARGET_IP>"

    s = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", _scrub_ip, s)
    # Strip JWTs
    s = re.sub(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b", "<JWT_TOKEN>", s)
    # Strip Bearer tokens / API keys
    s = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9._-]{16,}", r"\1<AUTH_TOKEN>", s)
    s = re.sub(r"\b(?:sk-|ak_|ghp_|AIza)[A-Za-z0-9_-]{12,}\b", "<API_KEY>", s)
    # Strip session cookies
    s = re.sub(r"(?i)((?:PHPSESSID|JSESSIONID|connect\.sid|session_id|csrftoken|XSRF-TOKEN)=)[^;\s\"']+", r"\1<SESSION_COOKIE>", s)
    # Strip emails
    s = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "<USER_EMAIL>", s)
    # Strip explicit password values in JSON/query/headers
    s = re.sub(r'(?i)("?(?:password|passwd|pwd|secret|pass)"?\s*[:=]\s*"?)([^"\s,&}]{3,})', r"\1<TEST_CREDENTIAL>", s)
    return s


def _classify_finding_family(finding: dict[str, Any], mapping: dict[str, Any]) -> tuple[str, str, str, list[str]]:
    blob = " | ".join([
        str(finding.get("name") or ""),
        str(finding.get("vulnclass") or ""),
        str(finding.get("summary") or ""),
        " ".join(mapping.get("cwes") or []),
        str(mapping.get("owasp") or ""),
    ])
    for slug, pat, title, tactic, base_tags in _TECHNIQUE_FAMILIES:
        if pat.search(blob):
            return slug, title, tactic, list(base_tags)

    # Dynamic fallback slug from vulnclass / CWE
    raw = str(finding.get("vulnclass") or (mapping.get("cwes") or ["general-web"])[0] or "general-web").lower()
    slug = re.sub(r"[^a-z0-9]+", "-", raw).strip("-")[:38] or "web-verification"
    title = str(finding.get("vulnclass") or mapping.get("title") or "Reusable Web Verification Technique").strip()[:80]
    tactic = str(mapping.get("owasp") or "Vulnerability Verification")
    tags = [c.lower() for c in (mapping.get("cwes") or [])[:2]]
    return slug, title, tactic, tags


def _call_local_llm_json(system_prompt: str, user_prompt: str, max_tokens: int = 900, timeout: int = 25) -> Optional[dict[str, Any]]:
    """Distill technique using strictly LOCAL models (:8092 Summarizer -> :8091 Cyber-Model, non-thinking fast JSON)."""
    endpoints = [
        ("http://127.0.0.1:8092/v1/chat/completions", "summarizer", "sk-local"),
        ("http://127.0.0.1:8091/v1/chat/completions", "cyber-model", "sk-local"),
    ]
    for url, model, key in endpoints:
        try:
            payload: dict[str, Any] = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0.1,
                "max_tokens": max_tokens,
                "chat_template_kwargs": {"enable_thinking": False},
            }
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            choices = data.get("choices") or []
            if not choices:
                continue
            txt = str((choices[0].get("message") or {}).get("content") or "").strip()
            txt = re.sub(r"<think>.*?</think>", "", txt, flags=re.S).strip()
            m = re.search(r"\{.*\}", txt, flags=re.S)
            if not m:
                continue
            parsed = json.loads(m.group(0))
            if isinstance(parsed, dict) and parsed.get("probe_pipeline"):
                return parsed
        except Exception:
            continue
    return None


def _distill_group(
    slug: str,
    default_title: str,
    default_tactic: str,
    base_tags: list[str],
    group_findings: list[tuple[dict[str, Any], dict[str, Any]]],
    target_hints: list[str],
    use_llm: bool = True,
) -> dict[str, Any]:
    """Turn a cluster of confirmed findings into a target-agnostic reusable technique."""
    cwes: list[str] = []
    owasps: list[str] = []
    mitres: list[str] = []
    max_sev = "info"
    evidence_blocks: list[str] = []

    for f, m in group_findings:
        sev = str(f.get("severity") or m.get("severity") or "info").lower()
        if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(max_sev, 0):
            max_sev = sev
        for c in (m.get("cwes") or []):
            if c not in cwes:
                cwes.append(c)
        if m.get("owasp") and m["owasp"] not in owasps:
            owasps.append(m["owasp"])
        for mt in (m.get("mitre_attack") or []):
            if mt not in mitres:
                mitres.append(mt)

        raw_ev = "\n".join([
            f"Finding: {f.get('name') or m.get('title') or ''} [{sev.upper()}]",
            f"Summary: {str(f.get('summary') or '')[:500]}",
            f"Evidence: {str(f.get('evidence') or f.get('node_detail') or '')[:900]}",
        ])
        evidence_blocks.append(sanitize_client_data(raw_ev, target_hints))

    sanitized_corpus = "\n---\n".join(evidence_blocks)[:3200]
    tech_tags = sorted(set(base_tags + [c.lower() for c in cwes[:3]]))

    llm_out = None
    if use_llm:
        sys_p = (
            "You are a senior offensive security methodology engineer. Distill verified penetration test "
            "findings into a compact, TARGET-AGNOSTIC reusable security testing technique (never include "
            "any real target hostnames, IPs, credentials, or client names; use <BASE_URL>, <TARGET_HOST>, "
            "<SESSION_COOKIE>, <AUTH_TOKEN>). Return STRICT JSON ONLY with keys: "
            "title (string), when_to_use (string, 1-2 sentences), fingerprint_signals (array of 2-4 strings), "
            "probe_pipeline (array of 3-5 concrete ordered steps), bypass_tricks (array of 2-4 proven tricks), "
            "proof_oracle (string: exact objective proof required before reporting), pitfalls (array of 2-3 false-positive traps)."
        )
        usr_p = (
            f"Technique Family: {slug} ({default_title})\n"
            f"Mapped CWEs: {', '.join(cwes) or 'N/A'} | OWASP: {', '.join(owasps) or 'N/A'}\n"
            f"Sanitized Verified Findings ({len(group_findings)}):\n{sanitized_corpus}"
        )
        llm_out = _call_local_llm_json(sys_p, usr_p, max_tokens=750, timeout=35)

    if isinstance(llm_out, dict):
        title = sanitize_client_data(str(llm_out.get("title") or default_title), target_hints)[:110]
        when_to_use = sanitize_client_data(str(llm_out.get("when_to_use") or ""), target_hints)[:360]
        signals = [sanitize_client_data(str(x), target_hints)[:180] for x in (llm_out.get("fingerprint_signals") or []) if str(x).strip()][:5]
        pipeline = [sanitize_client_data(str(x), target_hints)[:280] for x in (llm_out.get("probe_pipeline") or []) if str(x).strip()][:6]
        bypasses = [sanitize_client_data(str(x), target_hints)[:220] for x in (llm_out.get("bypass_tricks") or []) if str(x).strip()][:5]
        oracle = sanitize_client_data(str(llm_out.get("proof_oracle") or ""), target_hints)[:320]
        pitfalls = [sanitize_client_data(str(x), target_hints)[:200] for x in (llm_out.get("pitfalls") or []) if str(x).strip()][:4]
        distilled_by = "local_llm"
    else:
        # Clean deterministic crystallization fallback (still structured & sanitized)
        title = default_title
        when_to_use = f"Use when target exhibits signals matching {default_title} ({', '.join(cwes[:2]) or 'web attack surface'})."
        signals = [
            f"Endpoint or component aligned with {owasps[0] if owasps else default_tactic}",
            f"Matching tech/vulnerability tags: {', '.join(tech_tags[:5])}",
        ]
        # Extract key sanitized observation lines as concrete steps
        obs_lines = []
        for blk in evidence_blocks[:3]:
            for ln in blk.splitlines():
                ln = ln.strip()
                if ln.startswith(("Summary:", "Evidence:")) and len(ln) > 20:
                    obs_lines.append(ln[:240])
        pipeline = [
            "1. Map target endpoints, auth roles, and input parameters using passive traffic + recon facts.",
            "2. Establish baseline normal request/response (status, length, headers) on <BASE_URL>.",
            *(obs_lines[:3] or ["3. Execute targeted non-destructive probe and compare differential response against baseline."]),
            "4. Independently replay PoC from a clean request to verify reproducibility and capture evidence.",
        ]
        bypasses = [
            "Vary Content-Type, encoding, parameter placement (JSON vs multipart vs query), and HTTP method when filtered.",
            "Test cross-role / cross-ID boundaries using two distinct authenticated identities rather than unauthenticated checks alone.",
        ]
        oracle = "Objective differential proof (unauthorized data returned, confirmed code/script execution, or verified state change) reproduced across >=2 requests."
        pitfalls = [
            "Never report based solely on HTTP 200 status, banner version, or error reflection without end-to-end impact.",
            "Verify downstream controls do not force Content-Disposition: attachment or neutralize the payload.",
        ]
        distilled_by = "deterministic"

    return {
        "slug": slug,
        "skill_name": f"learned-{slug}"[:60].rstrip("-"),
        "title": title,
        "max_severity": max_sev,
        "finding_count": len(group_findings),
        "cwes": cwes[:4],
        "owasp": owasps[:2],
        "mitre_attack": mitres[:4],
        "tactic": default_tactic,
        "tech_tags": tech_tags,
        "when_to_use": when_to_use,
        "fingerprint_signals": signals,
        "probe_pipeline": pipeline,
        "bypass_tricks": bypasses,
        "proof_oracle": oracle,
        "pitfalls": pitfalls,
        "distilled_by": distilled_by,
    }


def _format_playbook_text(tech: dict[str, Any]) -> str:
    parts = [
        f"WHEN TO USE: {tech['when_to_use']}",
        "SIGNALS: " + " ; ".join(tech.get("fingerprint_signals") or []),
        "PIPELINE: " + " -> ".join(tech.get("probe_pipeline") or []),
        "BYPASS TRICKS: " + " ; ".join(tech.get("bypass_tricks") or []),
        f"PROOF ORACLE: {tech['proof_oracle']}",
        "AVOID FP: " + " ; ".join(tech.get("pitfalls") or []),
    ]
    if tech.get("promoted_skill"):
        parts.append(f"SKILL: Load Skill(name=\"{tech['skill_name']}\") for the full reusable playbook.")
    return "\n".join(p for p in parts if p.strip())


def _render_skill_markdown(tech: dict[str, Any], wins: int, source_tasks: list[int]) -> str:
    skill_name = tech["skill_name"]
    cwe_str = ", ".join(tech.get("cwes") or [])
    tags_str = ", ".join(tech.get("tech_tags") or [])
    desc = (
        f"[Auto-Learned · {wins} verified win(s)] {tech['title']}. "
        f"{tech['when_to_use']}"
    ).replace("\n", " ").replace(":", " -")[:240]

    lines = [
        "---",
        f"name: {skill_name}",
        f"description: {json.dumps(desc, ensure_ascii=False)}",
        "---",
        "",
        f"# {tech['title']} (`{skill_name}`)",
        "",
        f"> **Auto-Crystallized Reusable Technique** · Verified Wins: **{wins}** · "
        f"Max Severity: **{tech['max_severity'].upper()}** · "
        f"CWE: `{cwe_str or 'N/A'}` · Tags: `{tags_str}`",
        "",
        "## 1. When to Use & Fingerprint Signals",
        tech["when_to_use"],
        "",
    ]
    for sig in (tech.get("fingerprint_signals") or []):
        lines.append(f"- {sig}")
    lines += ["", "## 2. Step-by-Step Verification Pipeline"]
    for idx, step in enumerate(tech.get("probe_pipeline") or [], 1):
        clean_step = re.sub(r"^\d+[\.)]\s*", "", str(step).strip())
        lines.append(f"{idx}. {clean_step}")
    lines += ["", "## 3. Proven Bypass Tricks & Edge Cases"]
    for b in (tech.get("bypass_tricks") or []):
        lines.append(f"- {b}")
    lines += [
        "",
        "## 4. Proof Oracle (Anti-False-Positive Bar)",
        tech["proof_oracle"],
        "",
        "## 5. Pitfalls & False Positives to Avoid",
    ]
    for p in (tech.get("pitfalls") or []):
        lines.append(f"- {p}")
    lines += [
        "",
        "## 6. Taxonomy & Evolution",
        f"- **OWASP:** {', '.join(tech.get('owasp') or []) or 'N/A'}",
        f"- **MITRE ATT&CK:** {', '.join(tech.get('mitre_attack') or []) or 'N/A'}",
        f"- **Distilled From Tasks:** {', '.join(f'#{t}' for t in sorted(set(source_tasks))) or 'N/A'}",
        f"- **Last Evolved:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
    ]
    return "\n".join(lines)


def _write_learned_skill(skill_name: str, content: str) -> list[str]:
    written: list[str] = []
    for base in (ARTEX_SKILLS_DIR, QWEN_SKILLS_DIR):
        try:
            sdir = base / skill_name
            sdir.mkdir(parents=True, exist_ok=True)
            target = sdir / "SKILL.md"
            tmp = target.with_suffix(".tmp")
            tmp.write_text(content, encoding="utf-8")
            os.replace(tmp, target)
            written.append(str(target))
        except Exception:
            pass
    return written


def _register_in_artex(tech: dict[str, Any], task_id: int, promoted_skill: bool) -> dict[str, Any]:
    """Upsert crystallized technique into ARTEX pgvector semantic_playbooks & auto-grant learned skill visibility."""
    args: dict[str, Any] = {
        "fingerprint": f"tech_{tech['slug']}",
        "title": f"[Learned Technique] {tech['title']}",
        "playbook_text": _format_playbook_text({**tech, "promoted_skill": promoted_skill}),
        "vuln_class": ", ".join(tech.get("cwes") or []) or tech["slug"],
        "tactic": tech.get("tactic") or "Reusable Technique",
        "tech_tags": tech.get("tech_tags") or [],
        "source_kind": "crystallized_technique",
        "task_id": str(task_id) if task_id > 0 else "",
    }
    if promoted_skill:
        args["skill_slug"] = tech["skill_name"]
    try:
        import report_studio as rs
        res = rs._call_artex_mcp("save_playbook_memory", args, timeout=12)
        if isinstance(res, dict):
            return res
        return {"ok": bool(res)}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def crystallize_task(task_id: int, use_llm: bool = True, force: bool = False) -> dict[str, Any]:
    """Harvest verified findings from a completed task, distill reusable techniques, and evolve learned skills."""
    if task_id <= 0:
        return {"ok": False, "error": "task_id > 0 is required"}

    with _LOCK:
        ledger = _load_ledger()
        tkey = str(task_id)
        if not force and tkey in (ledger.get("tasks") or {}):
            prev = ledger["tasks"][tkey]
            return {"ok": True, "skipped": True, "reason": "already_crystallized", "task_id": task_id, "previous": prev}

    import report_studio as rs
    dossier = rs.harvest_task_dossier(task_id=task_id)
    findings = dossier.get("findings") or []
    sm_findings = (dossier.get("standards_mapping") or {}).get("findings") or []
    map_by_id = {str(m.get("finding_id") or m.get("id") or ""): m for m in sm_findings if isinstance(m, dict)}

    if not findings:
        return {"ok": True, "task_id": task_id, "techniques": [], "skills_promoted": [], "message": "No confirmed non-noise findings to crystallize"}

    target_hints = [
        str(dossier.get("task_target") or ""),
        str(dossier.get("task_title") or ""),
    ]
    for a in (dossier.get("assets") or [])[:25]:
        if isinstance(a, dict):
            for k in ("domain", "url", "ip", "label"):
                if a.get(k):
                    target_hints.append(str(a[k]))

    # Group findings into canonical reusable technique families
    groups: dict[str, dict[str, Any]] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("finding_id") or f.get("id") or "")
        m = map_by_id.get(fid) or rs.map_finding_standards(f)
        slug, title, tactic, base_tags = _classify_finding_family(f, m)
        if slug not in groups:
            groups[slug] = {
                "slug": slug,
                "title": title,
                "tactic": tactic,
                "base_tags": base_tags,
                "items": [],
            }
        groups[slug]["items"].append((f, m))

    distilled_results: list[dict[str, Any]] = []
    skills_promoted: list[str] = []

    with _LOCK:
        ledger = _load_ledger()
        tech_store = ledger.setdefault("techniques", {})

    for slug, grp in groups.items():
        tech = _distill_group(
            slug=slug,
            default_title=grp["title"],
            default_tactic=grp["tactic"],
            base_tags=grp["base_tags"],
            group_findings=grp["items"],
            target_hints=target_hints,
            use_llm=use_llm,
        )

        # Merge with historical technique state (evolve wins, bypass tricks, signals)
        with _LOCK:
            ledger = _load_ledger()
            tech_store = ledger.setdefault("techniques", {})
            prev = tech_store.get(slug) if isinstance(tech_store.get(slug), dict) else None
            prev_tasks = list((prev or {}).get("source_tasks") or [])
            is_new_task = task_id not in prev_tasks
            source_tasks = sorted(set(prev_tasks + [task_id]))
            prev_wins = int((prev or {}).get("wins") or 0)
            wins = prev_wins + (1 if is_new_task or force else 0)
            if wins <= 0:
                wins = 1

            # Merge unique bypass tricks and fingerprint signals from prior tasks (evolution!)
            if prev:
                merged_bypasses = list(dict.fromkeys((prev.get("bypass_tricks") or []) + (tech.get("bypass_tricks") or [])))[:6]
                merged_signals = list(dict.fromkeys((prev.get("fingerprint_signals") or []) + (tech.get("fingerprint_signals") or [])))[:6]
                merged_tags = sorted(set((prev.get("tech_tags") or []) + (tech.get("tech_tags") or [])))
                tech["bypass_tricks"] = merged_bypasses
                tech["fingerprint_signals"] = merged_signals
                tech["tech_tags"] = merged_tags
                if _SEV_RANK.get(str(prev.get("max_severity") or "info"), 0) > _SEV_RANK.get(tech["max_severity"], 0):
                    tech["max_severity"] = prev["max_severity"]

            # Promote to live SKILL.md when High/Critical OR repeated >=2 wins across tasks/findings
            promote = (
                tech["max_severity"] in ("critical", "high")
                or wins >= 2
                or tech["finding_count"] >= 2
            )
            skill_paths: list[str] = []
            if promote:
                md = _render_skill_markdown(tech, wins=wins, source_tasks=source_tasks)
                skill_paths = _write_learned_skill(tech["skill_name"], md)
                if skill_paths:
                    skills_promoted.append(tech["skill_name"])

            artex_res = _register_in_artex(tech, task_id=task_id, promoted_skill=bool(skill_paths))

            tech_store[slug] = {
                "slug": slug,
                "skill_name": tech["skill_name"],
                "title": tech["title"],
                "max_severity": tech["max_severity"],
                "wins": wins,
                "source_tasks": source_tasks,
                "promoted_skill": bool(skill_paths),
                "skill_paths": skill_paths,
                "cwes": tech["cwes"],
                "tech_tags": tech["tech_tags"],
                "fingerprint_signals": tech["fingerprint_signals"],
                "bypass_tricks": tech["bypass_tricks"],
                "distilled_by": tech["distilled_by"],
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            ledger.setdefault("tasks", {})[str(task_id)] = {
                "crystallized_at": datetime.now(timezone.utc).isoformat(),
                "finding_count": len(findings),
                "techniques": sorted(groups.keys()),
                "skills_promoted": sorted(set(skills_promoted)),
            }
            runs = ledger.setdefault("runs", [])
            runs.insert(0, {
                "task_id": task_id,
                "at": datetime.now(timezone.utc).isoformat(),
                "techniques": len(groups),
                "skills_promoted": len(skills_promoted),
            })
            ledger["runs"] = runs[:30]
            _save_ledger(ledger)

        distilled_results.append({
            "slug": slug,
            "skill_name": tech["skill_name"] if skill_paths else None,
            "title": tech["title"],
            "wins": wins,
            "max_severity": tech["max_severity"],
            "promoted_skill": bool(skill_paths),
            "distilled_by": tech["distilled_by"],
            "artex_registered": bool(artex_res.get("ok")),
        })

    return {
        "ok": True,
        "task_id": task_id,
        "findings_analyzed": len(findings),
        "techniques_crystallized": len(distilled_results),
        "skills_promoted": sorted(set(skills_promoted)),
        "techniques": distilled_results,
    }


def get_learning_status() -> dict[str, Any]:
    """Return live status of Project-Malaria's self-learning playbook & skill catalog."""
    ledger = _load_ledger()
    learned_artex = sorted([p.name for p in ARTEX_SKILLS_DIR.glob("learned-*") if (p / "SKILL.md").exists()]) if ARTEX_SKILLS_DIR.exists() else []
    learned_qwen = sorted([p.name for p in QWEN_SKILLS_DIR.glob("learned-*") if (p / "SKILL.md").exists()]) if QWEN_SKILLS_DIR.exists() else []
    techniques = list((ledger.get("techniques") or {}).values())
    techniques.sort(key=lambda x: (-int(x.get("wins") or 0), -_SEV_RANK.get(str(x.get("max_severity") or "info"), 0), str(x.get("slug") or "")))
    return {
        "ok": True,
        "tasks_crystallized": len(ledger.get("tasks") or {}),
        "total_techniques": len(techniques),
        "learned_skills_artex": learned_artex,
        "learned_skills_qwen": learned_qwen,
        "techniques": techniques,
        "recent_runs": (ledger.get("runs") or [])[:10],
    }
