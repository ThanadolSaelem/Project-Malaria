"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  CircleAlertIcon,
  CpuIcon,
  DownloadIcon,
  FileCode2Icon,
  FingerprintIcon,
  GitPullRequestIcon,
  KeyRoundIcon,
  Loader2Icon,
  LockIcon,
  PlusIcon,
  RefreshCwIcon,
  SendIcon,
  ServerIcon,
  ShieldCheckIcon,
  Trash2Icon,
  UploadIcon,
  WrenchIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

type SectionKey = "scanners" | "assurance" | "compliance" | "ops";

export function SecuritySuiteCard({
  taskId,
  onFindingsUpdated,
}: {
  taskId: string;
  onFindingsUpdated?: () => Promise<void> | void;
}) {
  const [section, setSection] = React.useState<SectionKey>("scanners");
  const [busy, setBusy] = React.useState<string | null>(null);

  // Tab 1: Scanners & Sandbox Fix Verifier
  const [targetPath, setTargetPath] = React.useState("");
  const [persistFindings, setPersistFindings] = React.useState(true);
  const [codeIndexRes, setCodeIndexRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseRunCodeIndex>> | null>(null);
  const [modelScanRes, setModelScanRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseRunModelScan>> | null>(null);
  const [binAuditRes, setBinAuditRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseRunBinaryAudit>> | null>(null);
  const [fixSource, setFixSource] = React.useState("");
  const [fixCmd, setFixCmd] = React.useState("go test ./...");
  const [fixDiff, setFixDiff] = React.useState("");
  const [fixRes, setFixRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseVerifyFixInSandbox>> | null>(null);

  // Tab 2: Ledger, DSSE Sign & Verify, SARIF/SBOM/SPDX Export & Import
  const [ledgerData, setLedgerData] = React.useState<Awaited<ReturnType<typeof api.enterpriseVerifyAuditLedger>> | null>(null);
  const [tsaUrl, setTsaUrl] = React.useState("");
  const [dsseRes, setDsseRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseSignTaskEvidence>> | null>(null);
  const [verifyDSSEJson, setVerifyDSSEJson] = React.useState("");
  const [verifyDSSERes, setVerifyDSSERes] = React.useState<{ valid: boolean; message: string } | null>(null);
  const sarifInputRef = React.useRef<HTMLInputElement | null>(null);
  const sbomInputRef = React.useRef<HTMLInputElement | null>(null);

  // Tab 3: Compliance Matrix, Custom Pack Creator, Central Policy & Suppressions
  const [matrix, setMatrix] = React.useState<Awaited<ReturnType<typeof api.enterpriseTaskComplianceReport>> | null>(null);
  const [packs, setPacks] = React.useState<Awaited<ReturnType<typeof api.enterpriseListFrameworkPacks>>["packs"]>([]);
  const [newPackID, setNewPackID] = React.useState("");
  const [newPackName, setNewPackName] = React.useState("");
  const [newPackCtrlID, setNewPackCtrlID] = React.useState("ORG-01");
  const [newPackCtrlTitle, setNewPackCtrlTitle] = React.useState("Zero Critical Injection");
  const [newPackCWEs, setNewPackCWEs] = React.useState("CWE-89,CWE-78,CWE-79");
  const [policy, setPolicy] = React.useState<Awaited<ReturnType<typeof api.enterpriseGetCentralPolicy>> | null>(null);
  const [polFailSev, setPolFailSev] = React.useState("high");
  const [polBlockedCWEs, setPolBlockedCWEs] = React.useState("CWE-89,CWE-78,CWE-502,CWE-798");
  const [suppPath, setSuppPath] = React.useState("");
  const [suppressions, setSuppressions] = React.useState<Awaited<ReturnType<typeof api.enterpriseListTaskSuppressions>>["suppressions"]>([]);

  // Tab 4: Durable SIEM Multi-Sink + Health, PR Sentinels, Ticket Sync, SAML/SCIM, HA & Retention
  const [siemHealth, setSiemHealth] = React.useState<Awaited<ReturnType<typeof api.enterpriseSIEMHealth>> | null>(null);
  const [sinkName, setSinkName] = React.useState("");
  const [sinkProvider, setSinkProvider] = React.useState("datadog");
  const [sinkUrl, setSinkUrl] = React.useState("");
  const [sinkToken, setSinkToken] = React.useState("");
  const [sentinels, setSentinels] = React.useState<Awaited<ReturnType<typeof api.enterpriseListSentinels>> | null>(null);
  const [sentName, setSentName] = React.useState("");
  const [sentProvider, setSentProvider] = React.useState("github");
  const [sentLocalPath, setSentLocalPath] = React.useState("");
  const [sentSecret, setSentSecret] = React.useState("");
  const [ticketProvider, setTicketProvider] = React.useState("jira");
  const [ticketBaseUrl, setTicketBaseUrl] = React.useState("");
  const [ticketProject, setTicketProject] = React.useState("");
  const [ticketToken, setTicketToken] = React.useState("");
  const [ticketEnabled, setTicketEnabled] = React.useState(false);
  const [samlCfg, setSamlCfg] = React.useState<Awaited<ReturnType<typeof api.enterpriseGetSAMLConfig>> | null>(null);
  const [scimCfg, setScimCfg] = React.useState<Awaited<ReturnType<typeof api.enterpriseGetSCIMConfig>> | null>(null);
  const [scimTokenOnce, setScimTokenOnce] = React.useState("");
  const [haStatus, setHaStatus] = React.useState<Awaited<ReturnType<typeof api.enterpriseHAStatus>> | null>(null);
  const [retentionRes, setRetentionRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseApplyRetention>> | null>(null);

  const run = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  React.useEffect(() => {
    if (section === "assurance" && !ledgerData) {
      void api.enterpriseVerifyAuditLedger().then(setLedgerData).catch(() => {});
    }
    if (section === "compliance") {
      void api.enterpriseTaskComplianceReport(taskId).then(setMatrix).catch(() => {});
      void api.enterpriseListFrameworkPacks().then((r) => setPacks(r.packs ?? [])).catch(() => {});
      void api
        .enterpriseGetCentralPolicy()
        .then((r) => {
          setPolicy(r);
          if (r.policy) {
            setPolFailSev(r.policy.fail_on_severity || "high");
            setPolBlockedCWEs((r.policy.blocked_cwes ?? []).join(","));
          }
        })
        .catch(() => {});
      void api.enterpriseListTaskSuppressions(taskId).then((r) => setSuppressions(r.suppressions ?? [])).catch(() => {});
    }
    if (section === "ops") {
      void api.enterpriseSIEMHealth().then(setSiemHealth).catch(() => {});
      void api.enterpriseListSentinels().then(setSentinels).catch(() => {});
      void api.enterpriseHAStatus().then(setHaStatus).catch(() => {});
      void api.enterpriseGetSAMLConfig().then(setSamlCfg).catch(() => {});
      void api.enterpriseGetSCIMConfig().then(setScimCfg).catch(() => {});
      void api
        .enterpriseGetTicketConfig()
        .then((r) => {
          if (r.config) {
            setTicketProvider(r.config.provider || "jira");
            setTicketBaseUrl(r.config.base_url || "");
            setTicketProject(r.config.project_key || "");
            setTicketToken(r.config.token || "");
            setTicketEnabled(Boolean(r.config.enabled));
          }
        })
        .catch(() => {});
    }
  }, [section, taskId, ledgerData]);

  const downloadJSON = (filename: string, obj: unknown) => {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } finally {
      URL.revokeObjectURL(url);
    }
  };

  return (
    <Card>
      <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
        <div>
          <CardTitle className="flex items-center gap-2 text-sm">
            <ShieldCheckIcon className="size-4" /> Enterprise Security Suite (0security Full Parity)
          </CardTitle>
          <CardDescription className="text-xs">
            Code-Index · AI Model/MCP · Binary/Firmware · Ledger/DSSE/RFC 3161 · SARIF/CDX/SPDX · Control Matrix · Durable SIEM · PR Sentinels · SAML/SCIM · HA Lease
          </CardDescription>
        </div>
        <div className="flex flex-wrap gap-1">
          {(
            [
              ["scanners", "Code · Model · Binary · Fix"],
              ["assurance", "Ledger · DSSE · SARIF/SBOM"],
              ["compliance", "Matrix · Policy · Suppressions"],
              ["ops", "SIEM · Sentinels · SAML/SCIM · HA"],
            ] as const
          ).map(([k, label]) => (
            <button
              key={k}
              type="button"
              onClick={() => setSection(k)}
              className={cn(
                "rounded-md border px-2.5 py-1 text-[11px] font-medium transition-all duration-150",
                section === k
                  ? "border-foreground bg-foreground text-background"
                  : "border-border bg-background text-muted-foreground hover:border-foreground/40 hover:text-foreground",
              )}
            >
              {label}
            </button>
          ))}
        </div>
      </CardHeader>

      <CardContent className="grid gap-3 text-xs">
        {/* TAB 1: Scanners + Sandbox Fix Verifier */}
        {section === "scanners" && (
          <div className="grid gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={targetPath}
                onChange={(e) => setTargetPath(e.target.value)}
                placeholder="Path โค้ด / โมเดล AI (.gguf/.pkl/.onnx/mcp.json) / Binary หรือ Firmware (.zip/.tar.gz)..."
                className="h-8 min-w-[260px] flex-1 font-mono text-xs"
              />
              <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                <Switch checked={persistFindings} onCheckedChange={setPersistFindings} />
                บันทึกเข้า Findings
              </label>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null || !targetPath.trim()}
                onClick={() =>
                  void run("code-index", async () => {
                    const res = await api.enterpriseRunCodeIndex(taskId, {
                      source_path: targetPath.trim(),
                      persist_findings: persistFindings,
                    });
                    setCodeIndexRes(res);
                    if (res.findings_recorded > 0) await onFindingsUpdated?.();
                    toast.success(`Code-Index: ${res.files_indexed} files · ${res.traces.length} traces · ${res.variants.length} variants`);
                  })
                }
              >
                {busy === "code-index" ? <Loader2Icon className="size-3.5 animate-spin" /> : <FileCode2Icon className="size-3.5" />}
                Code-Index & Variant Hunt
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null || !targetPath.trim()}
                onClick={() =>
                  void run("modelscan", async () => {
                    const res = await api.enterpriseRunModelScan(taskId, {
                      target_path: targetPath.trim(),
                      persist_findings: persistFindings,
                    });
                    setModelScanRes(res);
                    if (res.findings_recorded > 0) await onFindingsUpdated?.();
                    toast.success(`AI Model/MCP Scan: พบ ${res.report.findings.length} รายการ`);
                  })
                }
              >
                {busy === "modelscan" ? <Loader2Icon className="size-3.5 animate-spin" /> : <CpuIcon className="size-3.5" />}
                AI Model & MCP Scan
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null || !targetPath.trim()}
                onClick={() =>
                  void run("binary-audit", async () => {
                    const res = await api.enterpriseRunBinaryAudit(taskId, {
                      target_path: targetPath.trim(),
                      persist_findings: persistFindings,
                    });
                    setBinAuditRes(res);
                    if (res.findings_recorded > 0) await onFindingsUpdated?.();
                    toast.success(`Binary/Firmware Audit: ${res.report.binaries.length} binaries · ${res.report.findings.length} findings`);
                  })
                }
              >
                {busy === "binary-audit" ? <Loader2Icon className="size-3.5 animate-spin" /> : <LockIcon className="size-3.5" />}
                Binary & Firmware Hardening
              </Button>
            </div>

            {codeIndexRes && (
              <div className="rounded-md border bg-muted/30 p-2.5 font-mono text-[11px]">
                <div className="flex flex-wrap items-center gap-1.5 font-sans font-medium">
                  <span>Code-Index</span>
                  <Badge variant="outline" className="font-mono text-[10px]">files: {codeIndexRes.files_indexed}</Badge>
                  <Badge variant="outline" className="font-mono text-[10px]">symbols: {codeIndexRes.symbols_count}</Badge>
                  <Badge variant="secondary" className="font-mono text-[10px]">traces: {codeIndexRes.traces.length}</Badge>
                  <Badge variant="secondary" className="font-mono text-[10px]">variants: {codeIndexRes.variants.length}</Badge>
                </div>
                {codeIndexRes.traces.slice(0, 4).map((tr, i) => (
                  <div key={i} className="mt-1 text-muted-foreground">
                    {tr.route} → {tr.call_chain.join(" → ")} [{tr.sink_kind}] ({tr.file}:{tr.line})
                  </div>
                ))}
              </div>
            )}
            {modelScanRes && (
              <div className="rounded-md border bg-muted/30 p-2.5 font-mono text-[11px]">
                <div className="font-sans font-medium">
                  AI Model/MCP Scan · models={modelScanRes.report.model_files} · agents={modelScanRes.report.agent_configs} · findings={modelScanRes.report.findings.length}
                </div>
                {modelScanRes.report.findings.slice(0, 4).map((f, i) => (
                  <div key={i} className="mt-1 text-muted-foreground">[{f.severity.toUpperCase()}] {f.name}</div>
                ))}
              </div>
            )}
            {binAuditRes && (
              <div className="rounded-md border bg-muted/30 p-2.5 font-mono text-[11px]">
                <div className="font-sans font-medium">
                  Binary/Firmware · binaries={binAuditRes.report.binaries.length} · findings={binAuditRes.report.findings.length}
                </div>
                {binAuditRes.report.binaries.slice(0, 4).map((b, i) => (
                  <div key={i} className="mt-1 text-muted-foreground">
                    {b.file} ({b.format}/{b.arch}) NX={String(b.nx_enabled)} PIE={String(b.pie_enabled)}
                  </div>
                ))}
              </div>
            )}

            {/* Safe Sandbox Fix Verifier */}
            <div className="grid gap-2 rounded-md border p-2.5">
              <div className="flex items-center gap-1.5 font-medium">
                <WrenchIcon className="size-3.5" /> Safe Sandbox Fix Verification Runner (Isolated Temp Copy · Secret Redacted)
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                <Input value={fixSource} onChange={(e) => setFixSource(e.target.value)} placeholder="Source directory path" className="h-8 font-mono text-xs" />
                <Input value={fixCmd} onChange={(e) => setFixCmd(e.target.value)} placeholder="go test ./... | pytest | npm test" className="h-8 font-mono text-xs" />
              </div>
              <Textarea rows={2} value={fixDiff} onChange={(e) => setFixDiff(e.target.value)} placeholder="Optional unified diff (patch)..." className="font-mono text-[11px]" />
              <div>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy !== null || !fixSource.trim()}
                  onClick={() =>
                    void run("verify-fix", async () => {
                      const res = await api.enterpriseVerifyFixInSandbox(taskId, {
                        source_path: fixSource.trim(),
                        patch_diff: fixDiff,
                        test_command: fixCmd.trim() ? fixCmd.trim().split(/\s+/) : [],
                      });
                      setFixRes(res);
                      toast.success(`Sandbox Fix Verifier: ${res.verdict}`);
                    })
                  }
                >
                  {busy === "verify-fix" ? <Loader2Icon className="size-3.5 animate-spin" /> : <WrenchIcon className="size-3.5" />}
                  Verify Fix in Isolated Sandbox
                </Button>
              </div>
              {fixRes && (
                <div className="rounded bg-muted/40 p-2 font-mono text-[11px]">
                  <Badge variant={fixRes.ok ? "default" : "destructive"} className="mr-2 text-[10px]">{fixRes.verdict}</Badge>
                  traces: {fixRes.before_traces} → {fixRes.after_traces} · exit: {fixRes.test_exit}
                  {fixRes.test_output && <pre className="mt-1 max-h-28 overflow-auto whitespace-pre-wrap text-[10px] text-muted-foreground">{fixRes.test_output}</pre>}
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 2: Ledger, DSSE Sign/Verify, SARIF/CDX/SPDX Export & Import */}
        {section === "assurance" && (
          <div className="grid gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null}
                onClick={() =>
                  void run("verify-ledger", async () => {
                    const res = await api.enterpriseVerifyAuditLedger();
                    setLedgerData(res);
                    toast.success(res.verification.valid ? `Hash-Chain ถูกต้อง (${res.verification.total_chained} entries)` : `Chain broken!`);
                  })
                }
              >
                {busy === "verify-ledger" ? <Loader2Icon className="size-3.5 animate-spin" /> : <FingerprintIcon className="size-3.5" />}
                Verify Audit Chain
              </Button>
              <Button
                size="sm"
                disabled={busy !== null}
                onClick={() =>
                  void run("sign-dsse", async () => {
                    const res = await api.enterpriseSignTaskEvidence(taskId);
                    setDsseRes(res);
                    setVerifyDSSEJson(JSON.stringify(res, null, 2));
                    downloadJSON(`malaria_task_${taskId}_dsse_attestation.json`, res);
                    toast.success(`ลงนาม Ed25519 DSSE Bundle สำหรับ Task #${taskId} แล้ว`);
                  })
                }
              >
                <LockIcon className="size-3.5" /> Sign & Download DSSE
              </Button>
              <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => void run("sarif", () => api.enterpriseDownloadTaskSARIF(taskId))}>
                <DownloadIcon className="size-3.5" /> SARIF 2.1.0
              </Button>
              <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => void run("sbom", () => api.enterpriseDownloadTaskSBOM(taskId, targetPath.trim() || undefined))}>
                <DownloadIcon className="size-3.5" /> CycloneDX 1.5
              </Button>
              <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => void run("spdx", () => api.enterpriseDownloadTaskSPDX(taskId, targetPath.trim() || undefined))}>
                <DownloadIcon className="size-3.5" /> SPDX 2.3
              </Button>
            </div>

            {/* External SARIF & SBOM Import */}
            <div className="flex flex-wrap items-center gap-2 rounded-md border bg-muted/20 p-2">
              <span className="text-[11px] font-medium">Import External Reports:</span>
              <input
                ref={sarifInputRef}
                type="file"
                accept=".sarif,.json"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = "";
                  if (!file) return;
                  void run("import-sarif", async () => {
                    const parsed = JSON.parse(await file.text()) as Record<string, unknown>;
                    const res = await api.enterpriseImportTaskSARIF(taskId, parsed);
                    await onFindingsUpdated?.();
                    toast.success(`นำเข้า SARIF สำเร็จ: ${res.findings_recorded}/${res.parsed_results} findings`);
                  });
                }}
              />
              <input
                ref={sbomInputRef}
                type="file"
                accept=".json"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = "";
                  if (!file) return;
                  void run("import-sbom", async () => {
                    const parsed = JSON.parse(await file.text()) as Record<string, unknown>;
                    const res = await api.enterpriseImportTaskSBOM(taskId, parsed);
                    await onFindingsUpdated?.();
                    toast.success(`นำเข้า ${res.format} SBOM สำเร็จ: ${res.components_count} components · +${res.findings_recorded} vulns`);
                  });
                }}
              />
              <Button size="sm" variant="outline" className="h-7 text-[11px]" disabled={busy !== null} onClick={() => sarifInputRef.current?.click()}>
                <UploadIcon className="size-3" /> Import SARIF 2.1.0
              </Button>
              <Button size="sm" variant="outline" className="h-7 text-[11px]" disabled={busy !== null} onClick={() => sbomInputRef.current?.click()}>
                <UploadIcon className="size-3" /> Import CycloneDX / SPDX
              </Button>
              <span className="ml-auto font-mono text-[10px] text-muted-foreground">
                Offline CLI: <code>malaria-verify ledger|dsse|anchor &lt;file&gt;</code>
              </span>
            </div>

            {/* RFC 3161 Anchor & Ledger Export */}
            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={tsaUrl}
                onChange={(e) => setTsaUrl(e.target.value)}
                placeholder="Optional HTTPS RFC 3161 TSA URL (เว้นว่าง = Local Ed25519 Anchor Receipt)"
                className="h-8 min-w-[240px] flex-1 font-mono text-xs"
              />
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null}
                onClick={() =>
                  void run("anchor", async () => {
                    const res = await api.enterpriseAnchorAuditLedger(tsaUrl.trim());
                    setLedgerData(await api.enterpriseVerifyAuditLedger());
                    toast.success(`Anchor #${res.receipt.id} (${res.receipt.anchor_mode}) สำเร็จ`);
                  })
                }
              >
                Anchor Ledger (RFC 3161)
              </Button>
              {(["ndjson", "cef", "syslog"] as const).map((fmt) => (
                <Button key={fmt} size="sm" variant="ghost" className="h-7 px-2 font-mono text-[11px] uppercase" disabled={busy !== null} onClick={() => void run(`exp-${fmt}`, () => api.enterpriseDownloadAuditLedger(fmt))}>
                  <DownloadIcon className="mr-1 size-3" /> {fmt}
                </Button>
              ))}
            </div>

            {ledgerData && (
              <div className="rounded-md border bg-muted/30 p-2.5 font-mono text-[11px]">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={ledgerData.verification.valid ? "default" : "destructive"} className="text-[10px]">
                    {ledgerData.verification.valid ? "CHAIN VALID" : "CHAIN BROKEN"}
                  </Badge>
                  <span>chained={ledgerData.verification.total_chained}</span>
                  <span>head_seq={ledgerData.verification.head_seq}</span>
                  <span>anchors={ledgerData.anchors?.length ?? 0}</span>
                  <span>key={ledgerData.key_id}</span>
                </div>
                {ledgerData.verification.head_hash && <div className="mt-0.5 truncate text-muted-foreground">head={ledgerData.verification.head_hash}</div>}
              </div>
            )}

            {/* DSSE Verification Form */}
            <div className="grid gap-1.5 rounded-md border p-2.5">
              <div className="flex items-center justify-between">
                <span className="font-medium">Verify DSSE Ed25519 Attestation Envelope</span>
                {verifyDSSERes && (
                  <Badge variant={verifyDSSERes.valid ? "default" : "destructive"} className="text-[10px]">
                    {verifyDSSERes.valid ? "SIGNATURE VALID" : verifyDSSERes.message}
                  </Badge>
                )}
              </div>
              <Textarea
                rows={2}
                value={verifyDSSEJson}
                onChange={(e) => setVerifyDSSEJson(e.target.value)}
                placeholder='วาง JSON ของ DSSE Bundle ({"envelope":{...},"pubkey_hex":"..."}) เพื่อตรวจสอบลายเซ็น Ed25519...'
                className="font-mono text-[11px]"
              />
              <div>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-[11px]"
                  disabled={busy !== null || !verifyDSSEJson.trim()}
                  onClick={() =>
                    void run("verify-dsse", async () => {
                      const parsed = JSON.parse(verifyDSSEJson) as { envelope?: Record<string, unknown>; pubkey_hex?: string };
                      const env = parsed.envelope ?? (parsed as Record<string, unknown>);
                      const res = await api.enterpriseVerifyDSSE(env, parsed.pubkey_hex);
                      setVerifyDSSERes({ valid: res.valid, message: res.message });
                      toast[res.valid ? "success" : "error"](res.valid ? "ลายเซ็น Ed25519 DSSE ถูกต้องสมบูรณ์!" : `ไม่ผ่าน: ${res.message}`);
                    })
                  }
                >
                  Verify DSSE Signature
                </Button>
                {dsseRes && <span className="ml-2 font-mono text-[10px] text-muted-foreground">pubkey={dsseRes.pubkey_hex.slice(0, 16)}...</span>}
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: Compliance Control Matrix, Custom Framework Packs, Central Policy & Suppressions */}
        {section === "compliance" && (
          <div className="grid gap-3">
            {/* Live Compliance Control Pass/Fail Matrix */}
            <div className="grid gap-2 rounded-md border p-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">Live Compliance Control Matrix (Pass / Fail ต่อ Control)</span>
                <div className="flex gap-1.5">
                  <Button size="sm" variant="outline" className="h-7 text-[11px]" disabled={busy !== null} onClick={() => void run("matrix", async () => setMatrix(await api.enterpriseTaskComplianceReport(taskId)))}>
                    <RefreshCwIcon className="size-3" /> Evaluate Matrix
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-[11px]"
                    disabled={busy !== null}
                    onClick={() =>
                      void run("matrix-sign", async () => {
                        const res = await api.enterpriseTaskComplianceReport(taskId, undefined, true);
                        setMatrix(res);
                        downloadJSON(`malaria_task_${taskId}_compliance_matrix_signed.json`, res);
                        toast.success("ดาวน์โหลด Compliance Control Matrix (DSSE Signed) แล้ว");
                      })
                    }
                  >
                    <DownloadIcon className="size-3" /> Signed Matrix JSON
                  </Button>
                </div>
              </div>
              {(matrix?.framework_matrix ?? []).map((fw) => (
                <div key={fw.pack_id} className="rounded border bg-muted/20 p-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 font-medium">
                    <span>{fw.name} <span className="font-mono text-[10px] text-muted-foreground">({fw.jurisdiction} · v{fw.version})</span></span>
                    <div className="flex items-center gap-1.5 font-mono text-[10px]">
                      {fw.assessed === false ? (
                        <Badge variant="outline" className="text-[10px]">NOT ASSESSED</Badge>
                      ) : (
                        <Badge variant={fw.failed_controls === 0 ? "default" : "destructive"} className="text-[10px]">{fw.score_pct}% PASS</Badge>
                      )}
                      <span>pass={fw.passed_controls}</span>
                      <span>fail={fw.failed_controls}</span>
                      <span>warn={fw.warn_controls}</span>
                    </div>
                  </div>
                  <div className="mt-1.5 grid gap-1 sm:grid-cols-2">
                    {fw.controls.map((c) => (
                      <div key={c.control_id} className="flex items-center justify-between gap-2 rounded bg-background px-2 py-1 text-[11px]">
                        <span className="truncate font-mono">{c.control_id} · {c.title}</span>
                        <Badge variant={c.status === "pass" ? "outline" : c.status === "fail" ? "destructive" : "secondary"} className="font-mono text-[9px] uppercase">
                          {c.status.replace("_", " ")}
                        </Badge>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>

            {/* Create Custom Ed25519-Signed Framework Pack */}
            <div className="grid gap-2 rounded-md border p-2.5">
              <div className="font-medium">Create Custom Ed25519-Signed Compliance Pack (มีอยู่แล้ว {packs.length} packs)</div>
              <div className="grid gap-2 sm:grid-cols-5">
                <Input value={newPackID} onChange={(e) => setNewPackID(e.target.value)} placeholder="pack-id (e.g. org-sec-v1)" className="h-8 font-mono text-xs" />
                <Input value={newPackName} onChange={(e) => setNewPackName(e.target.value)} placeholder="Pack Name" className="h-8 text-xs" />
                <Input value={newPackCtrlID} onChange={(e) => setNewPackCtrlID(e.target.value)} placeholder="Control ID" className="h-8 font-mono text-xs" />
                <Input value={newPackCtrlTitle} onChange={(e) => setNewPackCtrlTitle(e.target.value)} placeholder="Control Title" className="h-8 text-xs" />
                <Input value={newPackCWEs} onChange={(e) => setNewPackCWEs(e.target.value)} placeholder="CWE-89,CWE-78" className="h-8 font-mono text-xs" />
              </div>
              <div>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-[11px]"
                  disabled={busy !== null || !newPackID.trim() || !newPackName.trim()}
                  onClick={() =>
                    void run("save-pack", async () => {
                      await api.enterpriseSaveFrameworkPack({
                        pack_id: newPackID.trim(),
                        name: newPackName.trim(),
                        version: "1.0",
                        jurisdiction: "ORG-CUSTOM",
                        controls: [
                          {
                            control_id: newPackCtrlID.trim() || "CTRL-01",
                            title: newPackCtrlTitle.trim() || "Custom Control",
                            description: "Organization custom security requirement",
                            cwes: newPackCWEs.split(",").map((x) => x.trim()).filter(Boolean),
                            severity_min: "medium",
                          },
                        ],
                      });
                      setPacks((await api.enterpriseListFrameworkPacks()).packs ?? []);
                      setMatrix(await api.enterpriseTaskComplianceReport(taskId));
                      setNewPackID("");
                      setNewPackName("");
                      toast.success("สร้างและลงนาม Ed25519 Custom Framework Pack แล้ว");
                    })
                  }
                >
                  <PlusIcon className="size-3" /> Sign & Save Custom Pack
                </Button>
              </div>
            </div>

            {/* Central Signed Policy & Committed Suppressions */}
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="grid gap-2 rounded-md border p-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-medium">Central Signed Policy Distribution</span>
                  {policy && (
                    <Badge variant={policy.signature_valid ? "default" : "destructive"} className="text-[10px]">
                      {policy.signature_valid ? "DSSE VERIFIED" : "UNSIGNED"}
                    </Badge>
                  )}
                </div>
                <div className="grid gap-2 sm:grid-cols-2">
                  <Select value={polFailSev} onValueChange={setPolFailSev}>
                    <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="critical">Fail on Critical</SelectItem>
                      <SelectItem value="high">Fail on High+</SelectItem>
                      <SelectItem value="medium">Fail on Medium+</SelectItem>
                      <SelectItem value="none">Audit Only</SelectItem>
                    </SelectContent>
                  </Select>
                  <Input value={polBlockedCWEs} onChange={(e) => setPolBlockedCWEs(e.target.value)} placeholder="Blocked CWEs" className="h-8 font-mono text-xs" />
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 w-fit text-[11px]"
                  disabled={busy !== null}
                  onClick={() =>
                    void run("save-policy", async () => {
                      await api.enterpriseSaveCentralPolicy({
                        policy_id: policy?.policy?.policy_id || "malaria-default-org-policy",
                        name: policy?.policy?.name || "Malaria Enterprise Default Security Policy",
                        version: "1.1",
                        fail_on_severity: polFailSev,
                        blocked_cwes: polBlockedCWEs.split(",").map((x) => x.trim()).filter(Boolean),
                        enforce_signed: true,
                      });
                      setPolicy(await api.enterpriseGetCentralPolicy());
                      toast.success("บันทึกและลงนาม Central Policy Bundle แล้ว");
                    })
                  }
                >
                  Sign & Publish Policy
                </Button>
              </div>

              <div className="grid gap-2 rounded-md border p-2.5">
                <div className="font-medium">Committed Repo Suppressions (.malaria-suppressions.json · {suppressions.length})</div>
                <div className="flex gap-1.5">
                  <Input value={suppPath} onChange={(e) => setSuppPath(e.target.value)} placeholder="Repo directory containing .malaria-suppressions.json" className="h-8 flex-1 font-mono text-xs" />
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 text-[11px]"
                    disabled={busy !== null || !suppPath.trim()}
                    onClick={() =>
                      void run("sync-supp", async () => {
                        const res = await api.enterpriseSyncTaskSuppressions(taskId, { repo_path: suppPath.trim() });
                        setSuppressions((await api.enterpriseListTaskSuppressions(taskId)).suppressions ?? []);
                        toast.success(`Synced suppressions: active=${res.active}, expired=${res.expired}`);
                      })
                    }
                  >
                    Sync File
                  </Button>
                </div>
                {suppressions.slice(0, 3).map((s) => (
                  <div key={s.id} className="font-mono text-[10px] text-muted-foreground">
                    [{s.status}] {s.cwe || s.rule_id} — {s.reason} (by {s.approved_by})
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* TAB 4: Durable SIEM Multi-Sink, PR Sentinels, Ticket Sync, SAML/SCIM, HA & Retention */}
        {section === "ops" && (
          <div className="grid gap-3">
            {/* Durable Multi-Sink SIEM Queue & Health */}
            <div className="grid gap-2 rounded-md border p-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">Durable Background SIEM Multi-Sink Queue & Health</span>
                {siemHealth && (
                  <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                    <Badge variant={siemHealth.ha_leader ? "default" : "outline"} className="text-[10px]">
                      {siemHealth.ha_leader ? "LEADER WORKER" : "STANDBY"}
                    </Badge>
                    <span>pending={siemHealth.queue.pending}</span>
                    <span>delivered={siemHealth.queue.delivered}</span>
                    <span>dead={siemHealth.queue.dead_letter}</span>
                  </div>
                )}
              </div>
              <div className="grid gap-2 sm:grid-cols-5">
                <Input value={sinkName} onChange={(e) => setSinkName(e.target.value)} placeholder="Sink Name" className="h-8 text-xs" />
                <Select value={sinkProvider} onValueChange={setSinkProvider}>
                  <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="splunk_hec">Splunk HEC</SelectItem>
                    <SelectItem value="elastic">Elastic Bulk</SelectItem>
                    <SelectItem value="sentinel">MS Sentinel</SelectItem>
                    <SelectItem value="datadog">Datadog Logs</SelectItem>
                    <SelectItem value="webhook">JSON Webhook</SelectItem>
                  </SelectContent>
                </Select>
                <Input value={sinkUrl} onChange={(e) => setSinkUrl(e.target.value)} placeholder="https://siem-endpoint/..." className="h-8 font-mono text-xs sm:col-span-2" />
                <Input value={sinkToken} onChange={(e) => setSinkToken(e.target.value)} type="password" placeholder="API / HEC Token" className="h-8 font-mono text-xs" />
              </div>
              <div className="flex flex-wrap gap-1.5">
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-[11px]"
                  disabled={busy !== null || !sinkUrl.trim()}
                  onClick={() =>
                    void run("add-sink", async () => {
                      await api.enterpriseSaveSIEMSink({
                        name: sinkName.trim() || `${sinkProvider.toUpperCase()} Sink`,
                        provider: sinkProvider,
                        url: sinkUrl.trim(),
                        token: sinkToken,
                        verify_tls: true,
                        enabled: true,
                      });
                      setSinkName("");
                      setSinkUrl("");
                      setSinkToken("");
                      setSiemHealth(await api.enterpriseSIEMHealth());
                      toast.success("เพิ่ม Durable SIEM Sink แล้ว");
                    })
                  }
                >
                  <PlusIcon className="size-3" /> Add SIEM Sink
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-[11px]"
                  disabled={busy !== null}
                  onClick={() =>
                    void run("backfill-siem", async () => {
                      const res = await api.enterpriseBackfillSIEM({ from_seq: 0, limit: 200 });
                      setSiemHealth(await api.enterpriseSIEMHealth());
                      toast.success(`Backfill เข้าคิว ${res.enqueued_batches} batches (${res.events_scanned} events)`);
                    })
                  }
                >
                  <SendIcon className="size-3" /> Backfill Queue
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 text-[11px]"
                  disabled={busy !== null}
                  onClick={() =>
                    void run("ret-dry", async () => {
                      const res = await api.enterpriseApplyRetention({ dry_run: true });
                      setRetentionRes(res);
                      toast.success(`Retention Dry-Run: protected=${res.chained_audit_protected_count}`);
                    })
                  }
                >
                  Retention Dry-Run
                </Button>
              </div>
              {(siemHealth?.sinks ?? []).map((sk) => (
                <div key={sk.id} className="flex items-center justify-between gap-2 rounded bg-muted/30 px-2 py-1 font-mono text-[11px]">
                  <span className="truncate">{sk.name} ({sk.provider}) · status={sk.last_status} · lag={sk.lag_events}</span>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-6"
                    onClick={() =>
                      void run(`del-sink-${sk.id}`, async () => {
                        await api.enterpriseDeleteSIEMSink(sk.id);
                        setSiemHealth(await api.enterpriseSIEMHealth());
                      })
                    }
                  >
                    <Trash2Icon className="size-3" />
                  </Button>
                </div>
              ))}
              {retentionRes && (
                <div className="font-mono text-[10px] text-muted-foreground">
                  Retention dry-run: chained_protected={retentionRes.chained_audit_protected_count} · expired_logs={retentionRes.expired_server_logs_count}
                </div>
              )}
            </div>

            {/* Git PR Sentinels & Ticket Sync */}
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="grid gap-2 rounded-md border p-2.5">
                <div className="flex items-center gap-1.5 font-medium">
                  <GitPullRequestIcon className="size-3.5" /> Git PR / Webhook Sentinels ({sentinels?.sentinels?.length ?? 0})
                </div>
                <div className="grid gap-1.5 sm:grid-cols-2">
                  <Input value={sentName} onChange={(e) => setSentName(e.target.value)} placeholder="Repo Name" className="h-8 text-xs" />
                  <Select value={sentProvider} onValueChange={setSentProvider}>
                    <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="github">GitHub</SelectItem>
                      <SelectItem value="gitlab">GitLab</SelectItem>
                      <SelectItem value="bitbucket">Bitbucket</SelectItem>
                    </SelectContent>
                  </Select>
                  <Input value={sentLocalPath} onChange={(e) => setSentLocalPath(e.target.value)} placeholder="Local repo path (for diff review)" className="h-8 font-mono text-xs" />
                  <Input value={sentSecret} onChange={(e) => setSentSecret(e.target.value)} type="password" placeholder="Webhook HMAC Secret" className="h-8 font-mono text-xs" />
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 w-fit text-[11px]"
                  disabled={busy !== null || !sentName.trim()}
                  onClick={() =>
                    void run("add-sentinel", async () => {
                      await api.enterpriseSaveSentinel({
                        name: sentName.trim(),
                        provider: sentProvider,
                        local_path: sentLocalPath.trim(),
                        webhook_secret: sentSecret.trim(),
                        enabled: true,
                      });
                      setSentName("");
                      setSentLocalPath("");
                      setSentSecret("");
                      setSentinels(await api.enterpriseListSentinels());
                      toast.success("เพิ่ม Git PR Sentinel แล้ว");
                    })
                  }
                >
                  <PlusIcon className="size-3" /> Add PR Sentinel
                </Button>
                {(sentinels?.sentinels ?? []).slice(0, 3).map((sr) => (
                  <div key={sr.id} className="flex items-center justify-between gap-1 rounded bg-muted/30 px-2 py-1 font-mono text-[10px]">
                    <span className="truncate">{sr.name} ({sr.provider})</span>
                    <div className="flex gap-1">
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-6 px-1.5 text-[10px]"
                        onClick={() =>
                          void run(`trig-sent-${sr.id}`, async () => {
                            const r = await api.enterpriseTriggerSentinel(sr.id, { pr_number: "manual" });
                            setSentinels(await api.enterpriseListSentinels());
                            toast.success(`Sentinel Verdict: ${r.event.verdict} (${r.event.findings_count} findings)`);
                          })
                        }
                      >
                        Run PR Check
                      </Button>
                      <Button
                        size="icon"
                        variant="ghost"
                        className="size-6"
                        onClick={() =>
                          void run(`del-sent-${sr.id}`, async () => {
                            await api.enterpriseDeleteSentinel(sr.id);
                            setSentinels(await api.enterpriseListSentinels());
                          })
                        }
                      >
                        <Trash2Icon className="size-3" />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>

              <div className="grid gap-2 rounded-md border p-2.5">
                <div className="flex items-center justify-between font-medium">
                  <span>Jira / GitHub / Bitbucket Ticket Sync</span>
                  <Switch checked={ticketEnabled} onCheckedChange={setTicketEnabled} />
                </div>
                <div className="grid gap-1.5 sm:grid-cols-2">
                  <Select value={ticketProvider} onValueChange={setTicketProvider}>
                    <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="jira">Jira Cloud/DC</SelectItem>
                      <SelectItem value="github">GitHub Issues</SelectItem>
                      <SelectItem value="bitbucket">Bitbucket Insights</SelectItem>
                    </SelectContent>
                  </Select>
                  <Input value={ticketProject} onChange={(e) => setTicketProject(e.target.value)} placeholder="SEC / org/repo" className="h-8 font-mono text-xs" />
                  <Input value={ticketBaseUrl} onChange={(e) => setTicketBaseUrl(e.target.value)} placeholder="https://org.atlassian.net" className="h-8 font-mono text-xs" />
                  <Input value={ticketToken} onChange={(e) => setTicketToken(e.target.value)} type="password" placeholder="API Token" className="h-8 font-mono text-xs" />
                </div>
                <div className="flex gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-[11px]"
                    disabled={busy !== null}
                    onClick={() =>
                      void run("save-ticket", async () => {
                        await api.enterpriseSaveTicketConfig({
                          enabled: ticketEnabled,
                          provider: ticketProvider,
                          base_url: ticketBaseUrl.trim(),
                          project_key: ticketProject.trim(),
                          token: ticketToken,
                          min_severity: "high",
                        });
                        toast.success("บันทึกการตั้งค่า Ticket Sync แล้ว");
                      })
                    }
                  >
                    Save Config
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-[11px]"
                    disabled={busy !== null}
                    onClick={() =>
                      void run("sync-tickets", async () => {
                        const res = await api.enterpriseSyncTaskTickets(taskId, !ticketEnabled);
                        toast.success(`Ticket Sync (${res.dry_run ? "dry-run" : res.provider}): ${res.synced} findings`);
                      })
                    }
                  >
                    Sync Findings
                  </Button>
                </div>
              </div>
            </div>

            {/* Enterprise Identity (SAML 2.0 + SCIM 2.0) & HA Cluster Status */}
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="grid gap-2 rounded-md border p-2.5">
                <div className="flex items-center gap-1.5 font-medium">
                  <KeyRoundIcon className="size-3.5" /> Enterprise Identity (SAML 2.0 SSO & SCIM 2.0)
                </div>
                <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
                  <Badge variant={samlCfg?.config.enabled ? "default" : "outline"} className="text-[10px]">
                    SAML 2.0: {samlCfg?.config.enabled ? "ON" : "OFF"}
                  </Badge>
                  <Badge variant={scimCfg?.enabled ? "default" : "outline"} className="text-[10px]">
                    SCIM 2.0: {scimCfg?.enabled ? "ON" : "OFF"}
                  </Badge>
                  <a href="/artex-api/api/auth/saml/metadata" target="_blank" rel="noreferrer" className="underline">
                    SP Metadata XML
                  </a>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-[11px]"
                    disabled={busy !== null}
                    onClick={() =>
                      void run("scim-toggle", async () => {
                        const res = await api.enterpriseSaveSCIMConfig({
                          enabled: !(scimCfg?.enabled ?? false),
                          rotate_token: !(scimCfg?.has_token ?? false),
                        });
                        setScimCfg(await api.enterpriseGetSCIMConfig());
                        if (res.bearer_token_once) setScimTokenOnce(res.bearer_token_once);
                        toast.success(`SCIM 2.0 ${res.enabled ? "Enabled" : "Disabled"}`);
                      })
                    }
                  >
                    {scimCfg?.enabled ? "Disable SCIM 2.0" : "Enable SCIM 2.0"}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-[11px]"
                    disabled={busy !== null}
                    onClick={() =>
                      void run("scim-rotate", async () => {
                        const res = await api.enterpriseSaveSCIMConfig({ enabled: true, rotate_token: true });
                        setScimCfg(await api.enterpriseGetSCIMConfig());
                        if (res.bearer_token_once) setScimTokenOnce(res.bearer_token_once);
                        toast.success("สร้าง SCIM 2.0 Bearer Token ใหม่แล้ว (แสดงครั้งเดียว)");
                      })
                    }
                  >
                    Rotate SCIM Token
                  </Button>
                </div>
                {scimTokenOnce && (
                  <div className="rounded bg-muted/50 p-1.5 font-mono text-[10px] break-all">
                    SCIM Bearer (copy now): {scimTokenOnce}
                  </div>
                )}
              </div>

              <div className="grid gap-1.5 rounded-md border p-2.5">
                <div className="flex items-center justify-between font-medium">
                  <span className="flex items-center gap-1.5"><ServerIcon className="size-3.5" /> SIEM Worker Leader Lease (Postgres)</span>
                  {haStatus && (
                    <Badge variant={haStatus.is_leader ? "default" : "secondary"} className="font-mono text-[10px]">
                      {haStatus.is_leader ? "ACTIVE LEADER" : "REPLICA"} · {haStatus.replica_count} node(s)
                    </Badge>
                  )}
                </div>
                {haStatus && (
                  <div className="grid gap-1 font-mono text-[10px] text-muted-foreground">
                    <div>this_node={haStatus.this_node_id}</div>
                    {haStatus.single_instance_note && <div className="font-sans text-[10px]">{haStatus.single_instance_note}</div>}
                    {haStatus.nodes.slice(0, 3).map((n) => (
                      <div key={n.node_id} className="flex items-center gap-1.5">
                        {n.is_leader ? <CheckCircle2Icon className="size-3 text-foreground" /> : <CircleAlertIcon className="size-3" />}
                        <span className="truncate">{n.node_id} ({n.hostname})</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
