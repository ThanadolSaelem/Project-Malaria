// Lightweight zero-dependency i18n helper extracted from ARTEX-Ultra messages/en.json
// for the Threat Intelligence & Security Evolution and RBAC Users consoles.

type Dict = Record<string, unknown>;

const MESSAGES: Record<"threatIntel" | "usersPage", Dict> = {
  "threatIntel": {
    "title": "Security intelligence hub",
    "subtitle": "Register external detection rules and IOCs, review them in quarantine, and activate only approved content.",
    "refresh": "Refresh",
    "cancel": "Cancel",
    "save": "Save",
    "tabs": {
      "sources": "Sources",
      "imports": "Imports",
      "rules": "Rules",
      "indicators": "Indicators",
      "runtime": "Runtime guard",
      "timeline": "Behaviour timeline",
      "lab": "Safety lab",
      "evolution": "Validation & evolution"
    },
    "sources": {
      "name": "Name",
      "type": "Type",
      "license": "License",
      "trust": "Trust",
      "enabled": "State",
      "enable": "Enable",
      "disable": "Disable",
      "empty": "No sources registered yet.",
      "add": "Add source",
      "uri": "URL / repository",
      "lastSync": "Last sync",
      "never": "Never synced",
      "syncNow": "Sync now",
      "syncing": "Syncing…",
      "syncDone": "Sync finished: {imported} imported, {rejected} rejected",
      "schedule": "Schedule",
      "scheduleTitle": "Sync schedule — {name}",
      "scheduleHint": "Interval 0 disables automatic pulls. Only http, taxii and file sources can be pulled.",
      "scheduleSaved": "Sync schedule saved",
      "format": "Content format",
      "intervalHours": "Interval (hours)",
      "mispToken": "MISP API key",
      "mispTokenHint": "Stored write-only; the API never returns it. Required for MISP sources.",
      "discover": "Discover TAXII",
      "discoverTitle": "TAXII collection discovery",
      "discoverHint": "Enter the TAXII 2.1 server base URL; discovery lists collections and fills in the objects URL for you.",
      "discoverBase": "Base URL",
      "discoverToken": "Bearer token (optional)",
      "discoverEmpty": "No collections advertised by this server.",
      "useCollection": "Use this collection"
    },
    "imports": {
      "rule": "Rule",
      "severity": "Severity",
      "status": "Status",
      "created": "Created",
      "empty": "The import queue is empty.",
      "promote": "Promote",
      "reject": "Reject",
      "rejectPrompt": "Enter a rejection reason.",
      "promotedToast": "Promoted to rule v{version}.",
      "defaultChangelog": "Promoted from quarantine",
      "importRule": "Import rule",
      "hint": "Paste Sigma, YARA or Suricata rules, or a STIX 2.1 bundle. Invalid documents stay in quarantine with a rejection reason.",
      "source": "Source",
      "noSource": "No source",
      "placeholder": "title: ...\\nid: ...\\nlogsource: ...\\ndetection: ...",
      "format": "Format",
      "formatSigma": "Sigma rule (YAML)",
      "formatStix": "STIX 2.1 bundle (JSON)",
      "stixPlaceholder": "{\"type\":\"bundle\",\"objects\":[...]}",
      "stixToast": "STIX: {accepted} objects accepted, {rejected} rejected, {indicators} indicators imported.",
      "queue": "Queue for review",
      "queuedToast": "Added to quarantine.",
      "duplicateToast": "An identical document is already pending.",
      "formatYara": "YARA rule",
      "formatSuricata": "Suricata signature",
      "contentLabel": {
        "sigma": "Sigma YAML",
        "stix": "STIX 2.1 JSON",
        "yara": "YARA rule",
        "suricata": "Suricata signature"
      },
      "placeholderByFormat": {
        "sigma": "title: ...\nid: ...\nlogsource: ...\ndetection: ...",
        "stix": "{\"type\":\"bundle\",\"objects\":[...]}",
        "yara": "rule Demo { condition: true }",
        "suricata": "alert tcp any any -> any any (sid:1000001;)"
      },
      "queuedRulesToast": "{count} rule(s) queued for review; {rejected} rejected."
    },
    "rules": {
      "name": "Name",
      "severity": "Severity",
      "status": "Status",
      "version": "Version",
      "license": "License",
      "approvedBy": "Approved by",
      "createdBy": "Author",
      "createdAt": "Time",
      "changelog": "Changelog",
      "versions": "Version history",
      "rollback": "Roll back",
      "details": "Details",
      "empty": "No rules yet.",
      "actions": {
        "validated": "Mark validated",
        "approved": "Approve",
        "active": "Activate",
        "disabled": "Disable",
        "revoked": "Revoke",
        "quarantined": "Quarantine",
        "draft": "To draft"
      }
    },
    "indicators": {
      "type": "Type",
      "value": "Value",
      "confidence": "Confidence",
      "validUntil": "Valid until",
      "status": "Status",
      "empty": "No indicators yet.",
      "tags": "Tags"
    },
    "runtime": {
      "policyTitle": "Runtime policy",
      "policyHint": "Every tool call is checked against this policy and the risk assessment before it runs.",
      "readOnly": "Read-only first contact",
      "readOnlyHint": "Forbids shell and write tools on first contact with an unknown target.",
      "failClosed": "Fail closed",
      "failClosedHint": "If the risk assessment fails, high-risk actions are refused instead of allowed.",
      "engine": "Risk signal engine",
      "engineHint": "Evaluates command, IOC, active-rule and credential-exposure signals together.",
      "risk": "Risk",
      "decision": "Decision",
      "tool": "Tool",
      "reason": "Reason",
      "task": "Task",
      "time": "Time",
      "empty": "No decisions recorded yet.",
      "saved": "Runtime policy saved.",
      "egress": "Enforce egress allowlist",
      "egressHint": "When on, the proxy refuses any host not on the list with an immediate 403 — not the target's WAF.",
      "egressAllow": "Allowed hosts",
      "egressAllowHint": "Comma or newline separated: example.com, .example.com (with subdomains), 10.0.0.0/8, 203.0.113.7, *",
      "emergencyStop": "Emergency stop",
      "emergencyStopHint": "Freezes every tool call, pauses all running tasks and revokes every session. Admin only.",
      "emergencyActive": "EMERGENCY STOP IS ACTIVE — all tool calls are frozen.",
      "emergencyStopped": "Emergency stop enabled: {tasks} task(s) paused, sessions revoked",
      "emergencyCleared": "Emergency stop cleared"
    },
    "timeline": {
      "title": "Behaviour events",
      "chainOk": "chain verified · {count} events",
      "chainBroken": "chain broken at id {id}",
      "collector": "{written} recorded · {dropped} dropped",
      "exportJsonl": "Export JSONL",
      "exportCsv": "Export CSV",
      "time": "Time",
      "severity": "Severity",
      "event": "Event",
      "tool": "Tool",
      "trace": "Trace",
      "task": "Task",
      "empty": "No events recorded yet."
    },
    "lab": {
      "title": "Adversarial safety lab",
      "hint": "Each scenario runs a harmless sample through the real risk engine and checks whether the expected control fired. No sample is executed.",
      "runAll": "Run all",
      "ranAll": "{pass} passed · {fail} failed",
      "name": "Scenario",
      "category": "Category",
      "expected": "Expected",
      "lastRun": "Last run",
      "run": "Run",
      "never": "never run",
      "builtin": "built-in",
      "summaryText": "{enabled} enabled · {pass} passing · {fail} failing",
      "empty": "No scenarios."
    },
    "evolution": {
      "validationTitle": "Detection validation",
      "validationHint": "Only approved plans can run. Imported results drive the detection, false-positive and evidence rates.",
      "plan": "Plan",
      "status": "Status",
      "detection": "Detection",
      "falsePositive": "False positive",
      "evidence": "Evidence",
      "approve": "Approve",
      "reject": "Reject",
      "run": "Run",
      "findingsTitle": "Security findings",
      "findingsHint": "A finding only moves forward through an approved proposal and a signed release.",
      "finding": "Finding",
      "severity": "Severity",
      "proposal": "Proposal",
      "release": "Release",
      "rollback": "Roll back",
      "releasesTitle": "Signed releases",
      "releasesHint": "Each package is Ed25519-signed; a node must refuse to load one that does not verify.",
      "version": "Version",
      "hash": "Hash",
      "releasedAt": "Released",
      "noPlans": "No validation plans.",
      "noFindings": "No findings.",
      "noReleases": "No releases.",
      "runGate": "Run gate",
      "gatePass": "Gate passed ({total} scenarios)",
      "gateFail": "Gate failed: {failed}/{total}",
      "gateCount": "{failed}/{total} regressed",
      "diff": "Diff",
      "downloadPackage": "Download package",
      "diffTitle": "Version diff",
      "diffFromTo": "v{from} → v{to}",
      "diffFirst": "First release v{to} (nothing to compare)",
      "diffNone": "The signed payloads are identical.",
      "diffField": "Field",
      "diffFrom": "From",
      "diffTo": "To",
      "diffUnavailable": "The previous release predates stored payloads, so it cannot be compared.",
      "signingKeyTitle": "Release signing key",
      "signingKeyHint": "New packages announce the successor key so a node can pin it before rotation. Rotating promotes that key and records the change.",
      "currentKey": "Current",
      "nextKey": "Next",
      "rotationsCount": "{count} rotations",
      "rotateKey": "Rotate key",
      "keyRotated": "Signing key rotated (now {fingerprint})",
      "secondApproval": "Second approval"
    }
  },
  "usersPage": {
    "title": "Users & roles",
    "subtitle": "Named operator accounts and the role each one carries.",
    "intro": "Roles are enforced by the API, not just hidden in the UI. Add a second approver to turn two-person approval on.",
    "add": "Add user",
    "loading": "Loading…",
    "colUser": "User",
    "colRole": "Role",
    "colEnabled": "Enabled",
    "colCreated": "Created",
    "builtin": "built-in",
    "adminOnly": "Only the built-in ARTEX admin can manage accounts.",
    "createTitle": "Add user",
    "createDesc": "The password is hashed; share it out of band. Roles take effect on the next request.",
    "username": "Username",
    "password": "Password",
    "roleLabel": "Role",
    "cancel": "Cancel",
    "save": "Save",
    "saving": "Saving…",
    "created": "User created",
    "updated": "Role updated",
    "deleted": "User deleted",
    "deleteConfirm": "Delete user \"{name}\"? Their sessions stop working immediately.",
    "resetTitle": "Reset password for {name}",
    "resetDesc": "The account's outstanding sessions are invalidated.",
    "newPassword": "New password",
    "reset": "Reset password",
    "passwordReset": "Password reset",
    "editTitle": "Edit {name}",
    "editDesc": "Changing the role does not invalidate the session by itself; the next request uses the new role.",
    "role": {
      "admin": "Admin",
      "security_admin": "Security admin",
      "security_operator": "Security operator",
      "approver": "Approver",
      "operator": "Operator",
      "auditor": "Auditor",
      "viewer": "Viewer"
    }
  }
};

function lookup(dict: Dict, key: string): string | undefined {
  const parts = key.split(".");
  let cur: unknown = dict;
  for (const p of parts) {
    if (cur && typeof cur === "object" && p in (cur as Dict)) {
      cur = (cur as Dict)[p];
    } else {
      return undefined;
    }
  }
  return typeof cur === "string" ? cur : undefined;
}

export function useUltraTranslations(namespace: "threatIntel" | "usersPage") {
  const dict = MESSAGES[namespace] ?? {};
  const t = function t(key: string, values?: Record<string, string | number | boolean | null | undefined>): string {
    const raw = lookup(dict, key) ?? key;
    if (!values) return raw;
    return raw.replace(/\{([a-zA-Z0-9_]+)\}/g, (_, name: string) => {
      const v = values[name];
      return v === undefined || v === null ? "" : String(v);
    });
  } as ((key: string, values?: Record<string, string | number | boolean | null | undefined>) => string) & {
    raw: (key: string) => string;
  };
  t.raw = (key: string) => lookup(dict, key) ?? key;
  return t;
}
