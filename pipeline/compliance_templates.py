#!/usr/bin/env python3
"""
Project-Malaria — AppScan 360-Style Assessment Policy & Compliance Checklist Engine
===================================================================================
Supports:
  1) Built-in Assessment Policies:
     - adaptive_hunter : "Adaptive Hunter" (Autonomous attack-surface discovery; no rigid lock)
     - owasp_wstg_v42  : "OWASP WSTG v4.2" (Complete 97-item checklist across 12 categories)
     - owasp_top10_2021: "OWASP Top 10:2021" (A01-A10 with mapped WSTG IDs)
     - owasp_api_2023  : "OWASP API Top 10:2023" (API1-API10 for REST/SPA/GraphQL)
  2) Custom Compliance Checklist Upload (.csv or .xlsx via pure Python stdlib).
  3) Per-Task Live Checklist State (`pipeline/evidence/task-<id>/compliance_checklist.json`):
     - Track Status (`Not Started` | `Pass` | `Issues` | `N/A`), Notes, Finding ID, Evidence Ref
     - Built-in OWASP Risk Assessment Calculator (Likelihood x Impact 3x3 matrix)
     - Category subset filtering (e.g. run only ATHN + ATHZ + SESS + INPV)
     - UTF-8 BOM Excel-ready CSV export matching the user's OWASP WSTG v4.2 workbook format.
"""
from __future__ import annotations

import base64
import csv
import datetime
import io
import json
import os
import re
import threading
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
EVIDENCE_DIR = HERE / "evidence"
CUSTOM_TEMPLATES_DIR = HERE / "compliance_templates"
CUSTOM_TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

_LOCK = threading.Lock()
VALID_STATUSES = ("Not Started", "Pass", "Issues", "N/A")

# =============================================================================
# OWASP RISK ASSESSMENT CALCULATOR (Verbatim 3x3 Matrix from User's Excel)
# =============================================================================
# Likelihood/Impact Band: < 3.0 -> Low, 3.0..5.999 -> Moderate, >= 6.0 -> High
_RISK_MATRIX: dict[tuple[str, str], str] = {
    ("Low", "Low"): "Note",
    ("Low", "Moderate"): "Low",
    ("Low", "High"): "Moderate",
    ("Moderate", "Low"): "Low",
    ("Moderate", "Moderate"): "Moderate",
    ("Moderate", "High"): "High",
    ("High", "Low"): "Moderate",
    ("High", "Moderate"): "High",
    ("High", "High"): "Critical",
}


def score_to_band(score: float | str | None) -> str:
    if isinstance(score, str):
        low = score.strip().lower()
        if low in ("high", "critical"):
            return "High"
        if low in ("moderate", "medium", "med"):
            return "Moderate"
        if low in ("low", "note", "info"):
            return "Low"
        try:
            score = float(low)
        except Exception:
            return ""
    if score is None:
        return ""
    try:
        v = float(score)
    except Exception:
        return ""
    if v >= 6.0:
        return "High"
    if v >= 3.0:
        return "Moderate"
    return "Low"


def calculate_owasp_risk(
    likelihood: float | str | None = None,
    impact: float | str | None = None,
    *,
    likelihood_factors: dict[str, float] | None = None,
    impact_factors: dict[str, float] | None = None,
) -> dict[str, Any]:
    l_score: float | None = None
    i_score: float | None = None
    if likelihood_factors:
        vals = [float(v) for v in likelihood_factors.values() if v is not None]
        if vals:
            l_score = round(sum(vals) / len(vals), 3)
    elif isinstance(likelihood, (int, float)):
        l_score = round(float(likelihood), 3)

    if impact_factors:
        vals = [float(v) for v in impact_factors.values() if v is not None]
        if vals:
            i_score = round(sum(vals) / len(vals), 3)
    elif isinstance(impact, (int, float)):
        i_score = round(float(impact), 3)

    l_band = score_to_band(l_score if l_score is not None else likelihood)
    i_band = score_to_band(i_score if i_score is not None else impact)
    overall = _RISK_MATRIX.get((l_band, i_band), "") if (l_band and i_band) else ""
    return {
        "likelihood_score": l_score,
        "likelihood_band": l_band,
        "impact_score": i_score,
        "impact_band": i_band,
        "risk": overall,
    }


# =============================================================================
# BUILT-IN STANDARDS CATALOG
# =============================================================================

_WSTG_V42_ITEMS: list[tuple[str, str, str, str]] = [
    # 1. Information Gathering (10)
    ("WSTG-INFO-01", "Information Gathering", "Conduct Search Engine Discovery Reconnaissance for Information Leakage", "- Identify what sensitive design and configuration information of the application, system, or organization is exposed directly (on the organization's website) or indirectly (via third-party services)."),
    ("WSTG-INFO-02", "Information Gathering", "Fingerprint Web Server", "- Determine the version and type of a running web server to enable further discovery of any known vulnerabilities."),
    ("WSTG-INFO-03", "Information Gathering", "Review Webserver Metafiles for Information Leakage", "- Identify hidden or obfuscated paths and functionality through the analysis of metadata files.\n- Extract and map other information that could lead to better understanding of the systems at hand."),
    ("WSTG-INFO-04", "Information Gathering", "Enumerate Applications on Webserver", "- Enumerate the applications within scope that exist on a web server."),
    ("WSTG-INFO-05", "Information Gathering", "Review Webpage Content for Information Leakage", "- Review webpage comments and metadata to find any information leakage.\n- Gather JavaScript files and review the JS code to better understand the application and to find any information leakage.\n- Identify if source map files or other front-end debug files exist."),
    ("WSTG-INFO-06", "Information Gathering", "Identify application entry points", "- Identify possible entry and injection points through request and response analysis."),
    ("WSTG-INFO-07", "Information Gathering", "Map execution paths through application", "- Map the target application and understand the principal workflows."),
    ("WSTG-INFO-08", "Information Gathering", "Fingerprint Web Application Framework", "- Fingerprint the components being used by the web applications."),
    ("WSTG-INFO-09", "Information Gathering", "Fingerprint Web Application", ""),
    ("WSTG-INFO-10", "Information Gathering", "Map Application Architecture", "- Generate a map of the application at hand based on the research conducted."),

    # 2. Configuration and Deploy Management Testing (11)
    ("WSTG-CONF-01", "Configuration and Deploy Management Testing", "Test Network Infrastructure Configuration", "- Review the applications' configurations set across the network and validate that they are not vulnerable.\n- Validate that used frameworks and systems are secure and not susceptible to known vulnerabilities due to unmaintained software or default settings and credentials."),
    ("WSTG-CONF-02", "Configuration and Deploy Management Testing", "Test Application Platform Configuration", "- Ensure that defaults and known files have been removed.\n- Validate that no debugging code or extensions are left in the production environments.\n- Review the logging mechanisms set in place for the application."),
    ("WSTG-CONF-03", "Configuration and Deploy Management Testing", "Test File Extensions Handling for Sensitive Information", "- Dirbust sensitive file extensions, or extensions that might contain raw data (*e.g.* scripts, raw data, credentials, etc.).\n- Validate that no system framework bypasses exist on the rules set."),
    ("WSTG-CONF-04", "Configuration and Deploy Management Testing", "Review Old Backup and Unreferenced Files for Sensitive Information", "- Find and analyse unreferenced files that might contain sensitive information."),
    ("WSTG-CONF-05", "Configuration and Deploy Management Testing", "Enumerate Infrastructure and Application Admin Interfaces", "- Identify hidden administrator interfaces and functionality."),
    ("WSTG-CONF-06", "Configuration and Deploy Management Testing", "Test HTTP Methods", "- Enumerate supported HTTP methods.\n- Test for access control bypass.\n- Test XST vulnerabilities.\n- Test HTTP method overriding techniques."),
    ("WSTG-CONF-07", "Configuration and Deploy Management Testing", "Test HTTP Strict Transport Security", "- Review the HSTS header and its validity."),
    ("WSTG-CONF-08", "Configuration and Deploy Management Testing", "Test RIA cross domain policy", "- Review and validate the policy files."),
    ("WSTG-CONF-09", "Configuration and Deploy Management Testing", "Test File Permission", "- Review and identify any rogue file permissions."),
    ("WSTG-CONF-10", "Configuration and Deploy Management Testing", "Test for Subdomain Takeover", "- Enumerate all possible domains (previous and current).\n- Identify forgotten or misconfigured domains."),
    ("WSTG-CONF-11", "Configuration and Deploy Management Testing", "Test Cloud Storage", "- Assess that the access control configuration for the storage services is properly in place."),

    # 3. Identity Management Testing (5)
    ("WSTG-IDNT-01", "Identity Management Testing", "Test Role Definitions", "- Identify and document roles used by the application.\n- Attempt to switch, change, or access another role.\n- Review the granularity of the roles and the needs behind the permissions given."),
    ("WSTG-IDNT-02", "Identity Management Testing", "Test User Registration Process", "- Verify that the identity requirements for user registration are aligned with business and security requirements.\n- Validate the registration process."),
    ("WSTG-IDNT-03", "Identity Management Testing", "Test Account Provisioning Process", "- Verify which accounts may provision other accounts and of what type."),
    ("WSTG-IDNT-04", "Identity Management Testing", "Testing for Account Enumeration and Guessable User Account", "- Review processes that pertain to user identification (*e.g.* registration, login, etc.).\n- Enumerate users where possible through response analysis."),
    ("WSTG-IDNT-05", "Identity Management Testing", "Testing for Weak or unenforced username policy", "- Determine whether a consistent account name structure renders the application vulnerable to account enumeration.\n- Determine whether the application's error messages permit account enumeration."),

    # 4. Authentication Testing (10)
    ("WSTG-ATHN-01", "Authentication Testing", "Testing for Credentials Transported over an Encrypted Channel", "- Assess whether any use case of the web site or application causes the server or the client to exchange credentials without encryption."),
    ("WSTG-ATHN-02", "Authentication Testing", "Testing for Default Credentials", "- Enumerate the applications for default credentials and validate if they still exist.\n- Review and assess new user accounts and if they are created with any defaults or identifiable patterns."),
    ("WSTG-ATHN-03", "Authentication Testing", "Testing for Weak Lock Out Mechanism", "- Evaluate the account lockout mechanism's ability to mitigate brute force password guessing.- Evaluate the unlock mechanism's resistance to unauthorized account unlocking."),
    ("WSTG-ATHN-04", "Authentication Testing", "Testing for Bypassing Authentication Schema", "- Ensure that authentication is applied across all services that require it."),
    ("WSTG-ATHN-05", "Authentication Testing", "Testing for Vulnerable Remember Password", "- Validate that the generated session is managed securely and do not put the user's credentials in danger."),
    ("WSTG-ATHN-06", "Authentication Testing", "Testing for Browser Cache Weaknesses", "- Review if the application stores sensitive information on the client side.\n- Review if access can occur without authorization."),
    ("WSTG-ATHN-07", "Authentication Testing", "Testing for Weak Password Policy", "- Determine the resistance of the application against brute force password guessing using available password dictionaries by evaluating the length, complexity, reuse, and aging requirements of passwords."),
    ("WSTG-ATHN-08", "Authentication Testing", "Testing for Weak Security Question Answer", "- Determine the complexity and how straight-forward the questions are.\n- Assess possible user answers and brute force capabilities."),
    ("WSTG-ATHN-09", "Authentication Testing", "Testing for Weak Password Change or Reset Functionalities", "- Determine the resistance of the application to subversion of the account change process allowing someone to change the password of an account.\n- Determine the resistance of the passwords reset functionality against guessing or bypassing."),
    ("WSTG-ATHN-10", "Authentication Testing", "Testing for Weaker Authentication in Alternative Channel", "- Identify alternative authentication channels.\n- Assess the security measures used and if any bypasses exists on the alternative channels."),

    # 5. Authorization Testing (4)
    ("WSTG-ATHZ-01", "Authorization Testing", "Testing Directory Traversal File Include", "- Identify injection points that pertain to path traversal.\n- Assess bypassing techniques and identify the extent of path traversal."),
    ("WSTG-ATHZ-02", "Authorization Testing", "Testing for Bypassing Authorization Schema", "- Assess if horizontal or vertical access is possible."),
    ("WSTG-ATHZ-03", "Authorization Testing", "Testing for Privilege Escalation", "- Identify injection points related to privilege manipulation.\n- Fuzz or otherwise attempt to bypass security measures."),
    ("WSTG-ATHZ-04", "Authorization Testing", "Testing for Insecure Direct Object References", "- Identify points where object references may occur.\n- Assess the access control measures and if they're vulnerable to IDOR."),

    # 6. Session Management Testing (9)
    ("WSTG-SESS-01", "Session Management Testing", "Testing for Session Management Schema", "- Gather session tokens, for the same user and for different users where possible.\n- Analyze and ensure that enough randomness exists to stop session forging attacks.\n- Modify cookies that are not signed and contain information that can be manipulated."),
    ("WSTG-SESS-02", "Session Management Testing", "Testing for Cookies Attributes", "- Ensure that the proper security configuration is set for cookies."),
    ("WSTG-SESS-03", "Session Management Testing", "Testing for Session Fixation", "- Analyze the authentication mechanism and its flow.\n- Force cookies and assess the impact."),
    ("WSTG-SESS-04", "Session Management Testing", "Testing for Exposed Session Variables", "- Ensure that proper encryption is implemented.\n- Review the caching configuration.\n- Assess the channel and methods' security."),
    ("WSTG-SESS-05", "Session Management Testing", "Testing for Cross Site Request Forgery", "- Determine whether it is possible to initiate requests on a user's behalf that are not initiated by the user."),
    ("WSTG-SESS-06", "Session Management Testing", "Testing for Logout Functionality", "- Assess the logout UI.\n- Analyze the session timeout and if the session is properly killed after logout."),
    ("WSTG-SESS-07", "Session Management Testing", "Testing Session Timeout", "- Validate that a hard session timeout exists."),
    ("WSTG-SESS-08", "Session Management Testing", "Testing for Session Puzzling", "- Identify all session variables.\n- Break the logical flow of session generation."),
    ("WSTG-SESS-09", "Session Management Testing", "Testing for Session Hijacking", "- Identify vulnerable session cookies.\n- Hijack vulnerable cookies and assess the risk level."),

    # 7. Data Validation Testing (19)
    ("WSTG-INPV-01", "Data Validation Testing", "Testing for Reflected Cross Site Scripting", "- Identify variables that are reflected in responses.\n- Assess the input they accept and the encoding that gets applied on return (if any)."),
    ("WSTG-INPV-02", "Data Validation Testing", "Testing for Stored Cross Site Scripting", "- Identify stored input that is reflected on the client-side.\n- Assess the input they accept and the encoding that gets applied on return (if any)."),
    ("WSTG-INPV-03", "Data Validation Testing", "Testing for HTTP Verb Tampering", ""),
    ("WSTG-INPV-04", "Data Validation Testing", "Testing for HTTP Parameter Pollution", "- Identify the backend and the parsing method used.\n- Assess injection points and try bypassing input filters using HPP."),
    ("WSTG-INPV-05", "Data Validation Testing", "Testing for SQL Injection", "- Identify SQL injection points.\n- Assess the severity of the injection and the level of access that can be achieved through it."),
    ("WSTG-INPV-06", "Data Validation Testing", "Testing for LDAP Injection", "- Identify LDAP injection points.\n- Assess the severity of the injection."),
    ("WSTG-INPV-07", "Data Validation Testing", "Testing for XML Injection", "- Identify XML injection points.\n- Assess the types of exploits that can be attained and their severities."),
    ("WSTG-INPV-08", "Data Validation Testing", "Testing for SSI Injection", "- Identify SSI injection points.\n- Assess the severity of the injection."),
    ("WSTG-INPV-09", "Data Validation Testing", "Testing for XPath Injection", "- Identify XPATH injection points."),
    ("WSTG-INPV-10", "Data Validation Testing", "Testing for IMAP SMTP Injection", "- Identify IMAP/SMTP injection points.\n- Understand the data flow and deployment structure of the system.\n- Assess the injection impacts."),
    ("WSTG-INPV-11", "Data Validation Testing", "Testing for Code Injection", "- Identify injection points where you can inject code into the application.\n- Assess the injection severity."),
    ("WSTG-INPV-12", "Data Validation Testing", "Testing for Command Injection", "- Identify and assess the command injection points."),
    ("WSTG-INPV-13", "Data Validation Testing", "Testing for Format String Injection", "- Assess whether injecting format string conversion specifiers into user-controlled fields causes undesired behaviour from the application."),
    ("WSTG-INPV-14", "Data Validation Testing", "Testing for Incubated Vulnerability", "- Identify injections that are stored and require a recall step to the stored injection.\n- Understand how a recall step could occur.\n- Set listeners or activate the recall step if possible."),
    ("WSTG-INPV-15", "Data Validation Testing", "Testing for HTTP Splitting Smuggling", "- Assess if the application is vulnerable to splitting, identifying what possible attacks are achievable.\n- Assess if the chain of communication is vulnerable to smuggling, identifying what possible attacks are achievable."),
    ("WSTG-INPV-16", "Data Validation Testing", "Testing for HTTP Incoming Requests", "- Monitor all incoming and outgoing HTTP requests to the Web Server to inspect any suspicious requests.\n- Monitor HTTP traffic without changes of end user Browser proxy or client-side application."),
    ("WSTG-INPV-17", "Data Validation Testing", "Testing for Host Header Injection", "- Assess if the Host header is being parsed dynamically in the application.\n- Bypass security controls that rely on the header."),
    ("WSTG-INPV-18", "Data Validation Testing", "Testing for Server-side Template Injection", "- Detect template injection vulnerability points.\n- Identify the templating engine.\n- Build the exploit."),
    ("WSTG-INPV-19", "Data Validation Testing", "Testing for Server-Side Request Forgery", "- Identify SSRF injection points.\n- Test if the injection points are exploitable.\n- Assess the severity of the vulnerability."),

    # 8. Error Handling (2)
    ("WSTG-ERRH-01", "Error Handling", "Testing for Improper Error Handling", "- Identify existing error output.\n- Analyze the different output returned."),
    ("WSTG-ERRH-02", "Error Handling", "Testing for Stack Traces", ""),

    # 9. Cryptography (4)
    ("WSTG-CRYP-01", "Cryptography", "Testing for Weak Transport Layer Security", "- Validate the service configuration.\n- Review the digital certificate's cryptographic strength and validity.\n- Ensure that the TLS security is not bypassable and is properly implemented across the application."),
    ("WSTG-CRYP-02", "Cryptography", "Testing for Padding Oracle", "- Identify encrypted messages that rely on padding.- Attempt to break the padding of the encrypted messages and analyze the returned error messages for further analysis."),
    ("WSTG-CRYP-03", "Cryptography", "Testing for Sensitive Information Sent via Unencrypted Channels", "- Identify sensitive information transmitted through the various channels.\n- Assess the privacy and security of the channels used."),
    ("WSTG-CRYP-04", "Cryptography", "Testing for Weak Encryption", "- Provide a guideline for the identification weak encryption or hashing uses and implementations."),

    # 10. Business Logic Testing (9)
    ("WSTG-BUSL-01", "Business Logic Testing", "Test Business Logic Data Validation", "- Identify data injection points.\n- Validate that all checks are occurring on the back end and can't be bypassed.\n- Attempt to break the format of the expected data and analyze how the application is handling it."),
    ("WSTG-BUSL-02", "Business Logic Testing", "Test Ability to Forge Requests", "- Review the project documentation looking for guessable, predictable, or hidden functionality of fields.\n- Insert logically valid data in order to bypass normal business logic workflow."),
    ("WSTG-BUSL-03", "Business Logic Testing", "Test Integrity Checks", "- Review the project documentation for components of the system that move, store, or handle data.\n- Determine what type of data is logically acceptable by the component and what types the system should guard against.\n- Determine who should be allowed to modify or read that data in each component.\n- Attempt to insert, update, or delete data values used by each component that should not be allowed per the business logic workflow."),
    ("WSTG-BUSL-04", "Business Logic Testing", "Test for Process Timing", "- Review the project documentation for system functionality that may be impacted by time.\n- Develop and execute misuse cases."),
    ("WSTG-BUSL-05", "Business Logic Testing", "Test Number of Times a Function Can be Used Limits", "- Identify functions that must set limits to the times they can be called.\n- Assess if there is a logical limit set on the functions and if it is properly validated."),
    ("WSTG-BUSL-06", "Business Logic Testing", "Testing for the Circumvention of Work Flows", "- Review the project documentation for methods to skip or go through steps in the application process in a different order from the intended business logic flow.\n- Develop a misuse case and try to circumvent every logic flow identified."),
    ("WSTG-BUSL-07", "Business Logic Testing", "Test Defenses Against Application Mis-use", "- Generate notes from all tests conducted against the system.\n- Review which tests had a different functionality based on aggressive input.\n- Understand the defenses in place and verify if they are enough to protect the system against bypassing techniques."),
    ("WSTG-BUSL-08", "Business Logic Testing", "Test Upload of Unexpected File Types", "- Review the project documentation for file types that are rejected by the system.\n- Verify that the unwelcomed file types are rejected and handled safely.\n- Verify that file batch uploads are secure and do not allow any bypass against the set security measures."),
    ("WSTG-BUSL-09", "Business Logic Testing", "Test Upload of Malicious Files", "- Identify the file upload functionality.\n- Review the project documentation to identify what file types are considered acceptable, and what types would be considered dangerous or malicious.\n- Determine how the uploaded files are processed.\n- Obtain or create a set of malicious files for testing.\n- Try to upload the malicious files to the application and determine whether it is accepted and processed."),

    # 11. Client Side Testing (13)
    ("WSTG-CLNT-01", "Client Side Testing", "Testing for DOM-Based Cross Site Scripting", "- Identify DOM sinks.\n- Build payloads that pertain to every sink type."),
    ("WSTG-CLNT-02", "Client Side Testing", "Testing for JavaScript Execution", "- Identify sinks and possible JavaScript injection points."),
    ("WSTG-CLNT-03", "Client Side Testing", "Testing for HTML Injection", "- Identify HTML injection points and assess the severity of the injected content."),
    ("WSTG-CLNT-04", "Client Side Testing", "Testing for Client Side URL Redirect", "- Identify injection points that handle URLs or paths.\n- Assess the locations that the system could redirect to."),
    ("WSTG-CLNT-05", "Client Side Testing", "Testing for CSS Injection", "- Identify CSS injection points.\n- Assess the impact of the injection."),
    ("WSTG-CLNT-06", "Client Side Testing", "Testing for Client Side Resource Manipulation", "- Identify sinks with weak input validation.\n- Assess the impact of the resource manipulation."),
    ("WSTG-CLNT-07", "Client Side Testing", "Test Cross Origin Resource Sharing", "- Identify endpoints that implement CORS.\n- Ensure that the CORS configuration is secure or harmless."),
    ("WSTG-CLNT-08", "Client Side Testing", "Testing for Cross Site Flashing", "- Decompile and analyze the application's code.\n- Assess sinks inputs and unsafe method usages."),
    ("WSTG-CLNT-09", "Client Side Testing", "Testing for Clickjacking", "- Understand security measures in place.\n- Assess how strict the security measures are and if they are bypassable."),
    ("WSTG-CLNT-10", "Client Side Testing", "Testing WebSockets", "- Identify the usage of WebSockets.\n- Assess its implementation by using the same tests on normal HTTP channels."),
    ("WSTG-CLNT-11", "Client Side Testing", "Test Web Messaging", "- Assess the security of the message's origin.\n- Validate that it's using safe methods and validating its input."),
    ("WSTG-CLNT-12", "Client Side Testing", "Testing Browser Storage", "- Determine whether the website is storing sensitive data in client-side storage.\n- The code handling of the storage objects should be examined for possibilities of injection attacks, such as utilizing unvalidated input or vulnerable libraries."),
    ("WSTG-CLNT-13", "Client Side Testing", "Testing for Cross Site Script Inclusion", "- Locate sensitive data across the system.\n- Assess the leakage of sensitive data through various techniques."),

    # 12. API Testing (1)
    ("WSTG-APIT-01", "API Testing", "Testing GraphQL", "- Assess that a secure and production-ready configuration is deployed.\n- Validate all input fields against generic attacks.\n- Ensure that proper access controls are applied."),
]

_OWASP_TOP10_2021_ITEMS: list[tuple[str, str, str, str]] = [
    ("A01:2021", "A01 - Broken Access Control", "Broken Access Control (IDOR / BOLA / BFLA / Path Traversal / CORS / CSRF)", "- Test horizontal & vertical authorization bypass (WSTG-ATHZ-01..04), role privilege escalation, unauthenticated state-changing endpoints, CORS misconfiguration (WSTG-CLNT-07), and CSRF (WSTG-SESS-05)."),
    ("A02:2021", "A02 - Cryptographic Failures", "Cryptographic Failures (TLS / Cleartext Secrets / Weak Hashing / Exposed Tokens)", "- Verify TLS/HSTS strength (WSTG-CRYP-01, WSTG-CONF-07), cleartext credential transport (WSTG-ATHN-01, WSTG-CRYP-03), hardcoded credentials/keys in JS bundles (WSTG-INFO-05), and weak encryption/tokens (WSTG-CRYP-04)."),
    ("A03:2021", "A03 - Injection", "Injection (SQLi / Command Injection / XSS / SSTI / XXE / Code Injection)", "- Test SQL Injection (WSTG-INPV-05), OS Command Injection / RCE (WSTG-INPV-12), Reflected/Stored/DOM XSS (WSTG-INPV-01, WSTG-INPV-02, WSTG-CLNT-01), SSTI (WSTG-INPV-18), and Code/XML/LDAP Injection."),
    ("A04:2021", "A04 - Insecure Design", "Insecure Design & Business Logic Abuse", "- Test business logic validation bypass (WSTG-BUSL-01), workflow circumvention (WSTG-BUSL-06), integrity/price/quantity tampering (WSTG-BUSL-03), missing function call limits (WSTG-BUSL-05), and unrestricted file uploads (WSTG-BUSL-08..09)."),
    ("A05:2021", "A05 - Security Misconfiguration", "Security Misconfiguration (Headers / Debug / Default Files / Verbose Errors)", "- Check security headers (CSP, HSTS, X-Frame-Options / Clickjacking WSTG-CLNT-09), debug/admin interfaces (WSTG-CONF-02, WSTG-CONF-05), backup/unreferenced files (WSTG-CONF-04), HTTP methods (WSTG-CONF-06), and verbose stack traces (WSTG-ERRH-01..02)."),
    ("A06:2021", "A06 - Vulnerable & Outdated Components", "Vulnerable and Outdated Components (CVE / CISA KEV Verification)", "- Fingerprint web server, frameworks, and client-side JS libraries (WSTG-INFO-02, WSTG-INFO-08..09); cross-check exact versions via CVE/KEV/Sploitus and verify live exploitability."),
    ("A07:2021", "A07 - Identification & Authentication Failures", "Identification and Authentication Failures", "- Test default credentials (WSTG-ATHN-02), brute-force / missing lockout & rate limiting (WSTG-ATHN-03), authentication bypass (WSTG-ATHN-04), account enumeration (WSTG-IDNT-04), cookie attributes & session fixation/logout (WSTG-SESS-01..07)."),
    ("A08:2021", "A08 - Software & Data Integrity Failures", "Software and Data Integrity Failures (Unsigned Tokens / Deserialization / SRI)", "- Inspect unsigned/tamperable cookies or JWTs (alg=none, weak HMAC), insecure deserialization, unverified third-party scripts, and CI/CD or client-side resource manipulation (WSTG-CLNT-06)."),
    ("A09:2021", "A09 - Security Logging & Monitoring Failures", "Security Logging and Monitoring Failures", "- Assess whether repeated failed logins, invalid privilege attempts, or injection probes trigger rate limits, alerts, or protective lockouts (WSTG-CONF-02, WSTG-BUSL-07)."),
    ("A10:2021", "A10 - Server-Side Request Forgery (SSRF)", "Server-Side Request Forgery (SSRF)", "- Identify URL/webhook/import/PDF/image-fetch parameters and test internal network / cloud metadata (169.254.169.254) reachability and redirect bypasses (WSTG-INPV-19)."),
]

_OWASP_API_2023_ITEMS: list[tuple[str, str, str, str]] = [
    ("API1:2023", "API1 - Broken Object Level Authorization", "Broken Object Level Authorization (BOLA / IDOR)", "- Swap object IDs (numeric, UUID, encoded) across low-privileged and peer accounts on GET/PUT/PATCH/DELETE API endpoints."),
    ("API2:2023", "API2 - Broken Authentication", "Broken Authentication (JWT / Session / Brute Force / Credential Stuffing)", "- Test missing rate-limiting on /api/auth/login, JWT signature/alg bypass, weak/default credentials, and session invalidation on logout."),
    ("API3:2023", "API3 - Broken Object Property Level Authorization", "Broken Object Property Level Authorization (Mass Assignment & Excessive Data Exposure)", "- Inspect API responses for sensitive leaked fields (password hashes, internal flags, PII) and test injecting extra JSON fields (role, is_admin, status, price) on write endpoints."),
    ("API4:2023", "API4 - Unrestricted Resource Consumption", "Unrestricted Resource Consumption (Rate Limit / Pagination / Batching)", "- Test missing rate limits, unbounded pagination/limit parameters, oversized file uploads, and GraphQL query depth/batching abuse."),
    ("API5:2023", "API5 - Broken Function Level Authorization", "Broken Function Level Authorization (BFLA)", "- Call administrative/staff API endpoints and privileged HTTP verbs using lower-privilege or unauthenticated sessions."),
    ("API6:2023", "API6 - Unrestricted Access to Sensitive Business Flows", "Unrestricted Access to Sensitive Business Flows", "- Test automated abuse or workflow-step skipping on sensitive flows (billing, prescriptions, approvals, coupon/inventory adjustment)."),
    ("API7:2023", "API7 - Server Side Request Forgery", "Server-Side Request Forgery in APIs", "- Test URL-accepting API parameters, webhooks, file importers, and header injection for internal/metadata SSRF."),
    ("API8:2023", "API8 - Security Misconfiguration", "API Security Misconfiguration", "- Check permissive CORS, missing security headers, exposed Swagger/OpenAPI/GraphQL introspection, verbose JSON error stack traces, and unsafe HTTP methods."),
    ("API9:2023", "API9 - Improper Inventory Management", "Improper Inventory Management", "- Enumerate shadow/deprecated API versions (/api/v1 vs /api/v2, /internal, /debug, /admin) and unreferenced frontend JS endpoints."),
    ("API10:2023", "API10 - Unsafe Consumption of APIs", "Unsafe Consumption of External APIs & Downstream Inputs", "- Inspect how server endpoints parse downstream data, file uploads, webhooks, and command/SQL arguments passed to backend utilities."),
]


def _items_to_dicts(rows: list[tuple[str, str, str, str]]) -> list[dict[str, Any]]:
    return [
        {
            "id": tid,
            "category": cat,
            "name": name,
            "objectives": obj,
        }
        for tid, cat, name, obj in rows
    ]


BUILTIN_TEMPLATES: dict[str, dict[str, Any]] = {
    "adaptive_hunter": {
        "id": "adaptive_hunter",
        "name": "Adaptive Hunter",
        "subtitle": "Autonomous Attack-Surface Discovery",
        "badge": "Autonomous",
        "mode": "adaptive",
        "builtin": True,
        "description": "โหมดล่าช่องโหว่อิสระเชิงรุก — ปรับกลยุทธ์อัตโนมัติตามพื้นผิวโจมตีที่ค้นพบจริง โดยไม่ล็อกตายตัวตามเช็กลิสต์",
        "items": [],
    },
    "owasp_wstg_v42": {
        "id": "owasp_wstg_v42",
        "name": "OWASP WSTG v4.2",
        "subtitle": "Web Security Testing Guide (97 Checks · 12 Categories)",
        "badge": "WSTG 4.2",
        "mode": "standard",
        "builtin": True,
        "description": "มาตรฐาน OWASP Testing Guide v4.2 ครบทั้ง 97 รายการ 12 หมวด (INFO, CONF, IDNT, ATHN, ATHZ, SESS, INPV, ERRH, CRYP, BUSL, CLNT, APIT) พร้อม OWASP Risk Calculator",
        "items": _items_to_dicts(_WSTG_V42_ITEMS),
    },
    "owasp_top10_2021": {
        "id": "owasp_top10_2021",
        "name": "OWASP Top 10:2021",
        "subtitle": "Core Web Risk Standard (A01–A10)",
        "badge": "OWASP 2021",
        "mode": "standard",
        "builtin": True,
        "description": "ตรวจสอบครบ 10 หมวดความเสี่ยงหลักตามมาตรฐาน OWASP Top 10:2021 (A01–A10) ผูกอ้างอิง WSTG ID และคำนวณระดับความเสี่ยงอัตโนมัติ",
        "items": _items_to_dicts(_OWASP_TOP10_2021_ITEMS),
    },
    "owasp_api_2023": {
        "id": "owasp_api_2023",
        "name": "OWASP API Top 10:2023",
        "subtitle": "REST / SPA / GraphQL API Standard (API1–API10)",
        "badge": "API 2023",
        "mode": "standard",
        "builtin": True,
        "description": "ตรวจสอบความมั่นคงปลอดภัย API ครบ 10 หมวดตามมาตรฐาน OWASP API Security Top 10:2023 (BOLA, Auth, BOPLA, BFLA, SSRF ฯลฯ)",
        "items": _items_to_dicts(_OWASP_API_2023_ITEMS),
    },
}


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat()


def _slugify(raw: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "_", (raw or "").strip().lower()).strip("_")
    return s[:48] or "custom"


def _template_categories(tpl: dict[str, Any]) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    order: list[str] = []
    for it in tpl.get("items") or []:
        c = str(it.get("category") or "General")
        if c not in counts:
            order.append(c)
            counts[c] = 0
        counts[c] += 1
    return [{"name": c, "count": counts[c]} for c in order]


def _load_custom_templates() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if not CUSTOM_TEMPLATES_DIR.is_dir():
        return out
    for fp in sorted(CUSTOM_TEMPLATES_DIR.glob("*.json")):
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(obj, dict) and obj.get("id"):
                obj["builtin"] = False
                obj["mode"] = "standard"
                out[str(obj["id"])] = obj
        except Exception:
            continue
    return out


def get_template(template_id: str) -> dict[str, Any] | None:
    tid = (template_id or "").strip()
    if tid in BUILTIN_TEMPLATES:
        return BUILTIN_TEMPLATES[tid]
    custom = _load_custom_templates()
    return custom.get(tid)


def list_templates() -> dict[str, Any]:
    all_tpls: list[dict[str, Any]] = []
    for key in ("adaptive_hunter", "owasp_wstg_v42", "owasp_top10_2021", "owasp_api_2023"):
        t = BUILTIN_TEMPLATES[key]
        cats = _template_categories(t)
        all_tpls.append({
            "id": t["id"],
            "name": t["name"],
            "subtitle": t.get("subtitle", ""),
            "badge": t.get("badge", ""),
            "mode": t.get("mode", "standard"),
            "builtin": True,
            "description": t.get("description", ""),
            "item_count": len(t.get("items") or []),
            "categories": cats,
        })
    for t in _load_custom_templates().values():
        cats = _template_categories(t)
        all_tpls.append({
            "id": t["id"],
            "name": t.get("name", t["id"]),
            "subtitle": t.get("subtitle", f"Custom Checklist ({len(t.get('items') or [])} Checks)"),
            "badge": t.get("badge", "Custom"),
            "mode": "standard",
            "builtin": False,
            "description": t.get("description", ""),
            "item_count": len(t.get("items") or []),
            "categories": cats,
        })
    return {"ok": True, "templates": all_tpls}


# =============================================================================
# CUSTOM CSV / XLSX CHECKLIST UPLOAD PARSER (Pure stdlib)
# =============================================================================

def _col_ref_to_idx(ref: str) -> int:
    """Converts Excel cell reference like 'A5' or 'AA12' to 0-based column index."""
    idx = 0
    found = False
    for ch in ref:
        if ch.isalpha():
            found = True
            idx = idx * 26 + (ord(ch.upper()) - ord("A") + 1)
        else:
            break
    return (idx - 1) if found and idx > 0 else -1


def _parse_xlsx_rows(raw_bytes: bytes) -> list[list[str]]:
    """Minimal pure-stdlib XLSX first-sheet parser (handles sharedStrings, inlineStr, and sparse cells)."""
    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
        shared: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in root.iter():
                if si.tag.endswith("}si") or si.tag == "si":
                    txt = "".join(t.text or "" for t in si.iter() if t.tag.endswith("}t") or t.tag == "t")
                    shared.append(txt)
        sheet_name = next((n for n in sorted(zf.namelist()) if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")), "")
        if not sheet_name:
            return []
        sroot = ET.fromstring(zf.read(sheet_name))
        rows: list[list[str]] = []
        for row_el in sroot.iter():
            if not (row_el.tag.endswith("}row") or row_el.tag == "row"):
                continue
            vals: list[str] = []
            for c_el in row_el:
                if not (c_el.tag.endswith("}c") or c_el.tag == "c"):
                    continue
                col_idx = _col_ref_to_idx(c_el.attrib.get("r", ""))
                ctype = c_el.attrib.get("t", "")
                val = ""
                if ctype == "s":
                    v_el = next((x for x in c_el if x.tag.endswith("}v") or x.tag == "v"), None)
                    if v_el is not None and (v_el.text or "").isdigit():
                        idx = int(v_el.text)
                        val = shared[idx] if 0 <= idx < len(shared) else ""
                elif ctype == "inlineStr":
                    val = "".join(t.text or "" for t in c_el.iter() if t.tag.endswith("}t") or t.tag == "t")
                else:
                    v_el = next((x for x in c_el if x.tag.endswith("}v") or x.tag == "v"), None)
                    if v_el is not None and v_el.text is not None:
                        val = v_el.text
                if col_idx >= 0:
                    while len(vals) < col_idx:
                        vals.append("")
                    if col_idx == len(vals):
                        vals.append(val)
                    else:
                        vals[col_idx] = val
                else:
                    vals.append(val)
            rows.append(vals)
        return rows


_ID_HEADERS = {"id", "test id", "check id", "control id", "code", "ref", "reference"}
_CAT_HEADERS = {"category", "domain", "section", "group", "chapter", "topic"}
_NAME_HEADERS = {"test name", "check name", "name", "title", "control", "control name", "requirement name"}
_OBJ_HEADERS = {"objectives", "objective", "description", "details", "requirement", "criteria", "test objective"}


def _extract_checklist_items_from_rows(rows: list[list[str]]) -> list[dict[str, Any]]:
    """Parses 3 spreadsheet checklist formats cleanly:
    1. WSTG Grouped: '<Category Name>, Test Name, Objectives, Status, Notes' + '<Test ID>, <Name>, <Objectives>'
    2. Flat 4+ columns with header: 'Test ID, Category, Test Name, Objectives' (any column order)
    3. Flat 3 columns (with or without header): 'Category, Test Name, Objectives' (auto-generates CHK-001...)
    """
    items: list[dict[str, Any]] = []
    cur_cat = "General"
    seen_ids: set[str] = set()
    auto_idx = 0
    flat_cols: dict[str, int] | None = None

    for row in rows:
        cells = [str(c or "").strip() for c in row]
        while cells and not cells[-1]:
            cells.pop()
        if not cells:
            continue
        c0 = cells[0]
        c1 = cells[1] if len(cells) > 1 else ""
        c2 = cells[2] if len(cells) > 2 else ""

        # Stop if we reached trailing OWASP Risk Calculator or Finding summary legend
        if c0.lower().startswith(("no.", "owasp risk assessment", "likelihood factors")):
            break
        if c0 in VALID_STATUSES and not c1:
            continue

        # Detect Flat table header row when column 0 is an ID or Category header word
        lowered = [c.lower() for c in cells]
        if c0.lower() in (_ID_HEADERS | _CAT_HEADERS) and any(h in _NAME_HEADERS for h in lowered[1:]):
            id_i = next((i for i, h in enumerate(lowered) if h in _ID_HEADERS), -1)
            cat_i = next((i for i, h in enumerate(lowered) if h in _CAT_HEADERS), -1)
            name_i = next((i for i, h in enumerate(lowered) if h in _NAME_HEADERS), -1)
            obj_i = next((i for i, h in enumerate(lowered) if h in _OBJ_HEADERS), -1)
            if name_i >= 0 and (id_i >= 0 or (cat_i == 0 and name_i == 1)):
                flat_cols = {"id": id_i, "category": cat_i, "name": name_i, "objectives": obj_i}
                continue

        if flat_cols is not None:
            def _cell(idx: int) -> str:
                return cells[idx] if 0 <= idx < len(cells) else ""

            raw_tid = _cell(flat_cols["id"]).strip()
            name_val = _cell(flat_cols["name"]).strip()
            if not name_val or raw_tid.lower() in _ID_HEADERS:
                continue
            cat_val = _cell(flat_cols["category"]).strip() or "General"
            obj_val = _cell(flat_cols["objectives"]).strip() or name_val
            if raw_tid:
                tid = raw_tid
            else:
                auto_idx += 1
                tid = f"CHK-{auto_idx:03d}"
            while tid in seen_ids:
                auto_idx += 1
                tid = f"{tid}-{auto_idx}"
            seen_ids.add(tid)
            items.append({
                "id": tid,
                "category": cat_val,
                "name": name_val,
                "objectives": obj_val,
            })
            continue

        # Detect WSTG category header row like ["Information Gathering", "Test Name", "Objectives", "Status", "Notes"]
        if c1.lower() in _NAME_HEADERS and c0 and not re.match(r"^[A-Z]{2,8}-\w+", c0):
            cur_cat = c0
            continue
        # Skip sheet title row
        if not c1 and not c2:
            continue
        # Match structured test ID like WSTG-INFO-01, A01:2021, API1:2023, ASVS-1.1, CHK-01
        if re.match(r"^[A-Za-z][A-Za-z0-9._:-]{2,24}$", c0) and c1:
            tid = c0
            if tid in seen_ids:
                continue
            seen_ids.add(tid)
            items.append({
                "id": tid,
                "category": cur_cat,
                "name": c1,
                "objectives": c2 or c1,
            })
        elif len(cells) >= 3 and c0 and c1 and c2 and c0.lower() not in (_ID_HEADERS | _CAT_HEADERS):
            # Flat 3-col table without header: [Category, Test Name, Objectives]
            auto_idx += 1
            tid = f"CHK-{auto_idx:03d}"
            seen_ids.add(tid)
            items.append({
                "id": tid,
                "category": c0,
                "name": c1,
                "objectives": c2,
            })
    return items


def generate_sample_template_csv(style: str = "flat") -> tuple[bytes, str]:
    """Generates a downloadable UTF-8 BOM sample CSV showing supported upload formats."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    if style == "wstg":
        writer.writerow(["Authentication", "Test Name", "Objectives", "Status", "Notes"])
        writer.writerow([
            "ASVS-2.1.1",
            "Verify Password Length & Complexity",
            "Verify that user set passwords are at least 12 characters in length and not truncated.",
            "Not Started",
            "",
        ])
        writer.writerow([
            "ASVS-2.2.1",
            "Verify Anti-Automation Controls",
            "Verify that anti-automation controls protect against credential stuffing and brute force.",
            "Not Started",
            "",
        ])
        writer.writerow(["Access Control", "Test Name", "Objectives", "Status", "Notes"])
        writer.writerow([
            "ASVS-4.1.1",
            "Verify Server-Side Access Control Enforcement",
            "Verify that the application enforces access control rules on a trusted service layer.",
            "Not Started",
            "",
        ])
        writer.writerow([
            "ASVS-4.2.1",
            "Protect Against IDOR",
            "Verify that sensitive data and APIs are protected against Insecure Direct Object Reference.",
            "Not Started",
            "",
        ])
        dl_name = "custom-checklist-sample-wstg.csv"
    else:
        writer.writerow(["Test ID", "Category", "Test Name", "Objectives", "Status", "Notes"])
        writer.writerow([
            "ASVS-2.1.1",
            "Authentication",
            "Verify Password Length & Complexity",
            "Verify that user set passwords are at least 12 characters in length and not truncated.",
            "Not Started",
            "",
        ])
        writer.writerow([
            "ASVS-4.1.1",
            "Access Control",
            "Verify Server-Side Access Control Enforcement",
            "Verify that the application enforces access control rules on a trusted service layer.",
            "Not Started",
            "",
        ])
        writer.writerow([
            "NIST-AC-2",
            "Account Management",
            "Verify Account Lifecycle & Role Assignment",
            "Ensure account creation, modification, disabling, and role privileges require authorization.",
            "Not Started",
            "",
        ])
        writer.writerow([
            "ISO-A.8.28",
            "Secure Coding",
            "Verify Input Validation & Output Encoding",
            "Verify all untrusted user input is validated server-side and encoded safely before rendering.",
            "Not Started",
            "",
        ])
        writer.writerow([
            "CUST-API-01",
            "API Security",
            "Verify Rate Limiting on Sensitive Endpoints",
            "Confirm login, OTP, and password reset endpoints enforce per-IP and per-account rate limits.",
            "Not Started",
            "",
        ])
        dl_name = "custom-checklist-sample-flat.csv"
    return buf.getvalue().encode("utf-8-sig"), dl_name


def upload_custom_template(body: dict[str, Any]) -> dict[str, Any]:
    name = str(body.get("name") or "").strip()
    filename = str(body.get("filename") or "checklist.csv").strip()
    content_b64 = str(body.get("content_b64") or "").strip()
    raw_text = str(body.get("content_text") or "")

    if not content_b64 and not raw_text:
        return {"ok": False, "error": "missing file content (content_b64 or content_text)"}

    try:
        if content_b64:
            raw_bytes = base64.b64decode(content_b64)
        else:
            raw_bytes = raw_text.encode("utf-8")
    except Exception as e:
        return {"ok": False, "error": f"invalid base64 payload: {e}"}

    rows: list[list[str]] = []
    if filename.lower().endswith(".xlsx"):
        try:
            rows = _parse_xlsx_rows(raw_bytes)
        except Exception as e:
            return {"ok": False, "error": f"failed to parse .xlsx workbook: {e}"}
    else:
        txt = raw_bytes.decode("utf-8-sig", errors="replace")
        rows = list(csv.reader(io.StringIO(txt)))

    items = _extract_checklist_items_from_rows(rows)
    if not items:
        return {
            "ok": False,
            "error": "ไม่พบรายการ Checklist ในไฟล์ที่อัปโหลด (รองรับแบบ Flat: Test ID, Category, Test Name, Objectives หรือแบบ WSTG Grouped: <Category>, Test Name, Objectives)",
        }

    if not name:
        name = Path(filename).stem.replace("_", " ").strip() or "Custom Checklist"
    tpl_id = f"custom_{_slugify(name)}"
    tpl_obj = {
        "id": tpl_id,
        "name": name,
        "subtitle": f"Custom Checklist ({len(items)} Checks)",
        "badge": "Custom",
        "mode": "standard",
        "builtin": False,
        "description": str(body.get("description") or f"นำเข้าจากไฟล์ {filename} จำนวน {len(items)} รายการ"),
        "created_at": _now_iso(),
        "items": items,
    }
    out_path = CUSTOM_TEMPLATES_DIR / f"{tpl_id}.json"
    out_path.write_text(json.dumps(tpl_obj, ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "ok": True,
        "template": {
            **{k: v for k, v in tpl_obj.items() if k != "items"},
            "item_count": len(items),
            "categories": _template_categories(tpl_obj),
        },
    }


# =============================================================================
# PER-TASK COMPLIANCE CHECKLIST STATE
# =============================================================================

def _task_checklist_path(task_id: int) -> Path:
    tid = max(0, int(task_id or 0))
    d = EVIDENCE_DIR / f"task-{tid}"
    d.mkdir(parents=True, exist_ok=True)
    return d / "compliance_checklist.json"


def _compute_progress(items: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {"Not Started": 0, "Pass": 0, "Issues": 0, "N/A": 0}
    by_cat: dict[str, dict[str, int]] = {}
    cat_order: list[str] = []
    for it in items:
        st = str(it.get("status") or "Not Started")
        if st not in counts:
            st = "Not Started"
        counts[st] += 1
        cat = str(it.get("category") or "General")
        if cat not in by_cat:
            cat_order.append(cat)
            by_cat[cat] = {"total": 0, "done": 0, "pass": 0, "issues": 0, "na": 0, "not_started": 0}
        by_cat[cat]["total"] += 1
        if st == "Not Started":
            by_cat[cat]["not_started"] += 1
        else:
            by_cat[cat]["done"] += 1
            if st == "Pass":
                by_cat[cat]["pass"] += 1
            elif st == "Issues":
                by_cat[cat]["issues"] += 1
            elif st == "N/A":
                by_cat[cat]["na"] += 1
    total = len(items)
    completed = total - counts["Not Started"]
    pct = round((completed / total) * 100, 1) if total > 0 else 0.0
    return {
        "total": total,
        "completed": completed,
        "percent": pct,
        "not_started": counts["Not Started"],
        "pass": counts["Pass"],
        "issues": counts["Issues"],
        "na": counts["N/A"],
        "by_category": [{"category": c, **by_cat[c]} for c in cat_order],
    }


def apply_template_to_task(
    task_id: int,
    template_id: str,
    categories: list[str] | None = None,
    preserve_existing: bool = True,
) -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    tpl_key = (template_id or "adaptive_hunter").strip() or "adaptive_hunter"
    tpl = get_template(tpl_key)
    if tpl is None:
        return {"ok": False, "error": f"unknown compliance template: {tpl_key}"}

    cpath = _task_checklist_path(tid)
    selected_cats = [str(c).strip() for c in (categories or []) if str(c).strip()]
    cat_set = {c.lower() for c in selected_cats}

    with _LOCK:
        existing_map: dict[str, dict[str, Any]] = {}
        if preserve_existing and cpath.is_file():
            try:
                old = json.loads(cpath.read_text(encoding="utf-8"))
                for it in (old.get("items") or []):
                    if isinstance(it, dict) and it.get("id"):
                        existing_map[str(it["id"])] = it
            except Exception:
                pass

        items: list[dict[str, Any]] = []
        for raw in (tpl.get("items") or []):
            cat = str(raw.get("category") or "General")
            if cat_set and cat.lower() not in cat_set:
                continue
            item_id = str(raw["id"])
            prev = existing_map.get(item_id) if preserve_existing else None
            items.append({
                "id": item_id,
                "category": cat,
                "name": str(raw.get("name") or ""),
                "objectives": str(raw.get("objectives") or ""),
                "status": str(prev.get("status") or "Not Started") if prev else "Not Started",
                "notes": str(prev.get("notes") or "") if prev else "",
                "finding_id": int(prev.get("finding_id") or 0) if prev else 0,
                "affected_target": str(prev.get("affected_target") or "") if prev else "",
                "likelihood": prev.get("likelihood") if prev else None,
                "impact": prev.get("impact") if prev else None,
                "risk": str(prev.get("risk") or "") if prev else "",
                "evidence_ref": str(prev.get("evidence_ref") or "") if prev else "",
                "updated_at": str(prev.get("updated_at") or "") if prev else "",
                "updated_by": str(prev.get("updated_by") or "") if prev else "",
            })

        state = {
            "task_id": tid,
            "template_id": tpl["id"],
            "template_name": tpl["name"],
            "template_badge": tpl.get("badge", ""),
            "mode": tpl.get("mode", "standard"),
            "selected_categories": selected_cats,
            "updated_at": _now_iso(),
            "items": items,
        }
        tmp = cpath.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, cpath)

    return {
        "ok": True,
        **state,
        "progress": _compute_progress(items),
    }


def get_task_checklist(
    task_id: int,
    *,
    status_filter: str = "",
    category_filter: str = "",
    q: str = "",
) -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    cpath = _task_checklist_path(tid)
    with _LOCK:
        if cpath.is_file():
            try:
                state = json.loads(cpath.read_text(encoding="utf-8"))
            except Exception:
                state = None
        else:
            state = None

    if not isinstance(state, dict):
        state = {
            "task_id": tid,
            "template_id": "adaptive_hunter",
            "template_name": "Adaptive Hunter",
            "template_badge": "Autonomous",
            "mode": "adaptive",
            "selected_categories": [],
            "updated_at": "",
            "items": [],
        }

    all_items = list(state.get("items") or [])
    progress = _compute_progress(all_items)

    st_low = (status_filter or "").strip().lower()
    cat_low = (category_filter or "").strip().lower()
    q_low = (q or "").strip().lower()
    filtered = []
    for it in all_items:
        if st_low and st_low != "all" and str(it.get("status") or "").lower() != st_low:
            continue
        if cat_low and cat_low != "all" and str(it.get("category") or "").lower() != cat_low:
            continue
        if q_low:
            hay = " ".join([
                str(it.get("id") or ""),
                str(it.get("category") or ""),
                str(it.get("name") or ""),
                str(it.get("objectives") or ""),
                str(it.get("notes") or ""),
            ]).lower()
            if q_low not in hay:
                continue
        filtered.append(it)

    return {
        "ok": True,
        "task_id": tid,
        "template_id": state.get("template_id", "adaptive_hunter"),
        "template_name": state.get("template_name", "Adaptive Hunter"),
        "template_badge": state.get("template_badge", "Autonomous"),
        "mode": state.get("mode", "adaptive"),
        "selected_categories": state.get("selected_categories") or [],
        "updated_at": state.get("updated_at", ""),
        "progress": progress,
        "items": filtered,
        "export_csv_url": f"/model-studio-api/compliance/export?task_id={tid}",
    }


def _normalize_status(raw: str) -> str:
    low = (raw or "").strip().lower()
    if low in ("pass", "passed", "clean", "ok", "secure"):
        return "Pass"
    if low in ("issues", "issue", "fail", "failed", "vulnerable", "vuln", "finding"):
        return "Issues"
    if low in ("n/a", "na", "not applicable", "skip", "skipped"):
        return "N/A"
    return "Not Started"


def update_checklist_items(
    task_id: int,
    updates: list[dict[str, Any]],
    *,
    updated_by: str = "agent",
) -> dict[str, Any]:
    tid = max(0, int(task_id or 0))
    if not updates:
        return {"ok": False, "error": "updates list is empty"}

    cpath = _task_checklist_path(tid)
    if not cpath.is_file():
        first_id = str(updates[0].get("test_id") or updates[0].get("id") or "").upper()
        inferred = "owasp_wstg_v42" if first_id.startswith("WSTG-") else (
            "owasp_api_2023" if first_id.startswith("API") else "owasp_top10_2021"
        )
        apply_template_to_task(tid, inferred)

    with _LOCK:
        try:
            state = json.loads(cpath.read_text(encoding="utf-8"))
        except Exception as e:
            return {"ok": False, "error": f"corrupt checklist file: {e}"}

        items = list(state.get("items") or [])
        by_id = {str(it["id"]).upper(): it for it in items if it.get("id")}
        changed = 0
        not_found: list[str] = []

        for u in updates:
            if not isinstance(u, dict):
                continue
            key = str(u.get("test_id") or u.get("id") or "").strip().upper()
            if not key or key not in by_id:
                if key:
                    not_found.append(key)
                continue
            it = by_id[key]
            if "status" in u and u["status"] is not None:
                it["status"] = _normalize_status(str(u["status"]))
            if "notes" in u and u["notes"] is not None:
                it["notes"] = str(u["notes"]).strip()[:1500]
            if "finding_id" in u and u["finding_id"] is not None:
                try:
                    it["finding_id"] = int(u["finding_id"])
                except Exception:
                    pass
            if "affected_target" in u and u["affected_target"] is not None:
                it["affected_target"] = str(u["affected_target"]).strip()[:400]
            if "evidence_ref" in u and u["evidence_ref"] is not None:
                it["evidence_ref"] = str(u["evidence_ref"]).strip()[:400]
            if "likelihood" in u or "impact" in u or "likelihood_factors" in u or "impact_factors" in u:
                calc = calculate_owasp_risk(
                    u.get("likelihood", it.get("likelihood")),
                    u.get("impact", it.get("impact")),
                    likelihood_factors=u.get("likelihood_factors"),
                    impact_factors=u.get("impact_factors"),
                )
                if calc["likelihood_band"]:
                    it["likelihood"] = calc["likelihood_score"] if calc["likelihood_score"] is not None else calc["likelihood_band"]
                if calc["impact_band"]:
                    it["impact"] = calc["impact_score"] if calc["impact_score"] is not None else calc["impact_band"]
                if calc["risk"]:
                    it["risk"] = calc["risk"]
            elif "risk" in u and u["risk"]:
                it["risk"] = str(u["risk"]).strip()

            it["updated_at"] = _now_iso()
            it["updated_by"] = updated_by
            changed += 1

        state["items"] = items
        state["updated_at"] = _now_iso()
        tmp = cpath.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, cpath)

    return {
        "ok": True,
        "task_id": tid,
        "updated": changed,
        "not_found": not_found,
        "progress": _compute_progress(items),
    }


def build_prompt_directive(task_id: int) -> dict[str, Any]:
    """Compact prompt briefing injected into GraphChat & ARTEX Planner/Worker
    whenever a task is using a Compliance Standard template (empty for Adaptive Hunter)."""
    data = get_task_checklist(task_id)
    if data.get("mode") != "standard" or not data.get("items"):
        return {"ok": True, "active": False, "template_id": data.get("template_id", "adaptive_hunter"), "briefing": ""}

    prog = data["progress"]
    pending = [it for it in data["items"] if it.get("status") == "Not Started"]
    issues = [it for it in data["items"] if it.get("status") == "Issues"]

    lines = [
        f"[ACTIVE COMPLIANCE ASSESSMENT STANDARD: {data['template_name']} ({data['template_id']})]",
        f"- Progress: {prog['completed']}/{prog['total']} ({prog['percent']}%) — Pass: {prog['pass']} | Issues: {prog['issues']} | N/A: {prog['na']} | Remaining: {prog['not_started']}",
        "- Mandatory Execution Rule: Systematically verify the target against the active checklist below. Break remaining checks into focused atomic subtasks by category. After testing each check (or confirming it does not apply, e.g. no GraphQL/Flash), call `update_checklist_item` with `status` (`Pass` | `Issues` | `N/A`), concise factual `notes`, `affected_target`, and OWASP `likelihood`/`impact` (`Low`/`Moderate`/`High` or 0-9 score). Every `Issues` item MUST also be backed by a verified `report_finding` citing the Test ID (e.g. `WSTG-INPV-05`).",
    ]
    if pending:
        lines.append(f"- Next Priority Pending Checklist Items ({min(len(pending), 18)} of {len(pending)} remaining):")
        for it in pending[:18]:
            obj_one = str(it.get("objectives") or "").replace("\n", " ").strip()[:160]
            lines.append(f"  * [{it['id']}] ({it['category']}) {it['name']} — {obj_one}")
        if len(pending) > 18:
            lines.append(f"  * (... {len(pending) - 18} more pending checks; call `get_compliance_checklist(status=\"Not Started\")` for the next batch)")
    if issues:
        lines.append(f"- Already Flagged Issues ({len(issues)}): " + ", ".join(it["id"] for it in issues[:15]))

    return {
        "ok": True,
        "active": True,
        "template_id": data["template_id"],
        "template_name": data["template_name"],
        "progress": prog,
        "briefing": "\n".join(lines),
    }


def export_checklist_csv(task_id: int) -> tuple[bytes, str]:
    """Export per-task compliance checklist as UTF-8 BOM CSV matching the user's OWASP WSTG v4.2 Excel format."""
    data = get_task_checklist(task_id)
    tpl_name = str(data.get("template_name") or "Compliance Checklist")
    items = list(data.get("items") or [])

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([f"{tpl_name} — Task #{task_id}", "", "", "", ""])
    writer.writerow([f"Exported: {_now_iso()}", "", "", "", ""])
    writer.writerow([])

    # Group by category preserving original order
    grouped: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for it in items:
        cat = str(it.get("category") or "General")
        if cat not in grouped:
            order.append(cat)
            grouped[cat] = []
        grouped[cat].append(it)

    for cat in order:
        writer.writerow([cat, "Test Name", "Objectives", "Status", "Notes"])
        for it in grouped[cat]:
            writer.writerow([
                it.get("id", ""),
                it.get("name", ""),
                it.get("objectives", ""),
                it.get("status", "Not Started"),
                it.get("notes", ""),
            ])
        writer.writerow([])

    # Summary Finding Table matching user's Excel schema
    writer.writerow([
        "No.", "Vulnerability Name", "OTG", "Affected Host/Path",
        "Impact", "Likelihood", "Risk", "Observation/Implication", "Recommendation", "Test Evidence",
    ])
    issue_items = [it for it in items if it.get("status") == "Issues"]
    for idx, it in enumerate(issue_items, 1):
        calc = calculate_owasp_risk(it.get("likelihood"), it.get("impact"))
        writer.writerow([
            idx,
            it.get("name", ""),
            it.get("id", ""),
            it.get("affected_target", ""),
            calc.get("impact_band") or str(it.get("impact") or ""),
            calc.get("likelihood_band") or str(it.get("likelihood") or ""),
            it.get("risk") or calc.get("risk") or "",
            it.get("notes", ""),
            "",
            it.get("evidence_ref") or (f"Finding #{it['finding_id']}" if it.get("finding_id") else ""),
        ])

    slug = _slugify(tpl_name)
    fname = f"task_{task_id}_{slug}_checklist.csv"
    return ("\ufeff" + buf.getvalue()).encode("utf-8"), fname
