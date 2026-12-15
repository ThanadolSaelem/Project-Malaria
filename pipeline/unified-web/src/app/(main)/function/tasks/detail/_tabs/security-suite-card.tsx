"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  CircleAlertIcon,
  CpuIcon,
  DownloadIcon,
  FileCode2Icon,
  FingerprintIcon,
  Loader2Icon,
  LockIcon,
  SendIcon,
  ShieldCheckIcon,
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

type SectionKey = "scanners" | "assurance" | "enterprise";

export function SecuritySuiteCard({
  taskId,
  onFindingsUpdated,
}: {
  taskId: string;
  onFindingsUpdated?: () => Promise<void> | void;
}) {
  const [section, setSection] = React.useState<SectionKey>("scanners");
  const [busy, setBusy] = React.useState<string | null>(null);

  // Pillar 1–3 inputs & results
  const [targetPath, setTargetPath] = React.useState("");
  const [persistFindings, setPersistFindings] = React.useState(true);
  const [codeIndexRes, setCodeIndexRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseRunCodeIndex>> | null>(null);
  const [modelScanRes, setModelScanRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseRunModelScan>> | null>(null);
  const [binAuditRes, setBinAuditRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseRunBinaryAudit>> | null>(null);

  // Pillar 4–5 Ledger, Anchor, DSSE
  const [ledgerData, setLedgerData] = React.useState<Awaited<ReturnType<typeof api.enterpriseVerifyAuditLedger>> | null>(null);
  const [tsaUrl, setTsaUrl] = React.useState("");
  const [dsseRes, setDsseRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseSignTaskEvidence>> | null>(null);

  // Pillar 5 SIEM, Framework Packs, Retention
  const [siemProvider, setSiemProvider] = React.useState("webhook");
  const [siemUrl, setSiemUrl] = React.useState("");
  const [siemToken, setSiemToken] = React.useState("");
  const [siemIndex, setSiemIndex] = React.useState("malaria-audit");
  const [siemEnabled, setSiemEnabled] = React.useState(false);
  const [packs, setPacks] = React.useState<Awaited<ReturnType<typeof api.enterpriseListFrameworkPacks>>["packs"]>([]);
  const [retentionRes, setRetentionRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseApplyRetention>> | null>(null);

  // Pillar 6 Sandbox Fix Verifier
  const [fixSource, setFixSource] = React.useState("");
  const [fixCmd, setFixCmd] = React.useState("go test ./...");
  const [fixDiff, setFixDiff] = React.useState("");
  const [fixRes, setFixRes] = React.useState<Awaited<ReturnType<typeof api.enterpriseVerifyFixInSandbox>> | null>(null);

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
    if (section === "enterprise") {
      if (packs.length === 0) {
        void api.enterpriseListFrameworkPacks().then((r) => setPacks(r.packs ?? [])).catch(() => {});
      }
      void api
        .enterpriseGetSIEMConfig()
        .then((r) => {
          if (r.config) {
            setSiemProvider(r.config.provider || "webhook");
            setSiemUrl(r.config.url || "");
            setSiemToken(r.config.token || "");
            setSiemIndex(r.config.index || "malaria-audit");
            setSiemEnabled(Boolean(r.config.enabled));
          }
        })
        .catch(() => {});
    }
  }, [section, ledgerData, packs.length]);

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
            <ShieldCheckIcon className="size-4" /> Security Suite & Enterprise Assurance
          </CardTitle>
          <CardDescription className="text-xs">
            Code-Index Taint/Variant · AI Model & MCP Supply-Chain · Binary/Firmware Hardening · Hash-Chained Ledger · DSSE · RFC 3161 · SARIF/SBOM · SIEM · Sandbox Fix Verifier
          </CardDescription>
        </div>
        <div className="flex flex-wrap gap-1">
          {(
            [
              ["scanners", "Code · Model · Binary"],
              ["assurance", "Ledger · DSSE · SARIF/SBOM"],
              ["enterprise", "SIEM · Packs · Fix Verifier"],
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
        {section === "scanners" && (
          <div className="grid gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={targetPath}
                onChange={(e) => setTargetPath(e.target.value)}
                placeholder="Path โค้ด / โมเดล AI (.gguf/.pkl/.onnx/mcp.json) / Binary หรือ Firmware (.zip/.tar.gz) ภายในเครื่อง..."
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
                    toast.success(`Code-Index เสร็จ: ${res.files_indexed} files · ${res.traces.length} taint traces · ${res.variants.length} variants`);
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
                    toast.success(`AI Model/MCP Scan เสร็จ: พบ ${res.report.findings.length} รายการ`);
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
                    toast.success(`Binary/Firmware Audit เสร็จ: ${res.report.binaries.length} binaries · ${res.report.findings.length} findings`);
                  })
                }
              >
                {busy === "binary-audit" ? <Loader2Icon className="size-3.5 animate-spin" /> : <LockIcon className="size-3.5" />}
                Binary & Firmware Hardening
              </Button>
            </div>

            {codeIndexRes && (
              <div className="rounded-md border bg-muted/30 p-2.5">
                <div className="flex flex-wrap items-center gap-1.5 font-medium">
                  <span>Code-Index Result</span>
                  <Badge variant="outline" className="font-mono text-[10px]">files: {codeIndexRes.files_indexed}</Badge>
                  <Badge variant="outline" className="font-mono text-[10px]">symbols: {codeIndexRes.symbols_count}</Badge>
                  <Badge variant="outline" className="font-mono text-[10px]">routes: {codeIndexRes.routes_count}</Badge>
                  <Badge variant="secondary" className="font-mono text-[10px]">traces: {codeIndexRes.traces.length}</Badge>
                  <Badge variant="secondary" className="font-mono text-[10px]">variants: {codeIndexRes.variants.length}</Badge>
                  {codeIndexRes.findings_recorded > 0 && (
                    <Badge variant="default" className="font-mono text-[10px]">+{codeIndexRes.findings_recorded} findings</Badge>
                  )}
                </div>
                {codeIndexRes.traces.slice(0, 5).map((tr, idx) => (
                  <div key={idx} className="mt-1 font-mono text-[11px] text-muted-foreground">
                    {tr.route} → {tr.call_chain.join(" → ")} [{tr.sink_kind}] ({tr.file}:{tr.line})
                  </div>
                ))}
              </div>
            )}

            {modelScanRes && (
              <div className="rounded-md border bg-muted/30 p-2.5">
                <div className="flex flex-wrap items-center gap-1.5 font-medium">
                  <span>AI Model & MCP Supply-Chain</span>
                  <Badge variant="outline" className="font-mono text-[10px]">models: {modelScanRes.report.model_files}</Badge>
                  <Badge variant="outline" className="font-mono text-[10px]">agent configs: {modelScanRes.report.agent_configs}</Badge>
                  <Badge variant="secondary" className="font-mono text-[10px]">findings: {modelScanRes.report.findings.length}</Badge>
                </div>
                {modelScanRes.report.findings.slice(0, 5).map((f, idx) => (
                  <div key={idx} className="mt-1 font-mono text-[11px] text-muted-foreground">
                    [{f.severity.toUpperCase()}] {f.name} — {f.summary}
                  </div>
                ))}
              </div>
            )}

            {binAuditRes && (
              <div className="rounded-md border bg-muted/30 p-2.5">
                <div className="flex flex-wrap items-center gap-1.5 font-medium">
                  <span>Binary & Firmware Hardening</span>
                  <Badge variant="outline" className="font-mono text-[10px]">binaries: {binAuditRes.report.binaries.length}</Badge>
                  <Badge variant="secondary" className="font-mono text-[10px]">findings: {binAuditRes.report.findings.length}</Badge>
                </div>
                {binAuditRes.report.binaries.slice(0, 5).map((b, idx) => (
                  <div key={idx} className="mt-1 font-mono text-[11px] text-muted-foreground">
                    {b.file} ({b.format}/{b.arch}) · NX={String(b.nx_enabled)} · PIE={String(b.pie_enabled)}
                    {b.format === "ELF" ? ` · RELRO=${String(b.full_relro)} · Canary=${String(b.stack_canary)}` : ""}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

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
                    toast.success(
                      res.verification.valid
                        ? `Hash-Chain ถูกต้องสมบูรณ์ (${res.verification.total_chained} entries)`
                        : `ตรวจพบ chain ผิดปกติที่ seq #${res.verification.broken_seq}`,
                    );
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
                    downloadJSON(`malaria_task_${taskId}_dsse_attestation.json`, res);
                    toast.success(`ลงนาม Ed25519 DSSE Evidence Bundle สำหรับ Task #${taskId} แล้ว`);
                  })
                }
              >
                {busy === "sign-dsse" ? <Loader2Icon className="size-3.5 animate-spin" /> : <LockIcon className="size-3.5" />}
                Sign & Download DSSE Bundle
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null}
                onClick={() => void run("sarif", () => api.enterpriseDownloadTaskSARIF(taskId))}
              >
                <DownloadIcon className="size-3.5" /> SARIF 2.1.0
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null}
                onClick={() => void run("sbom", () => api.enterpriseDownloadTaskSBOM(taskId, targetPath.trim() || undefined))}
              >
                <DownloadIcon className="size-3.5" /> CycloneDX 1.5 SBOM
              </Button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={tsaUrl}
                onChange={(e) => setTsaUrl(e.target.value)}
                placeholder="Optional HTTPS RFC 3161 TSA URL (เว้นว่าง = ลงนาม Local Ed25519 Anchor Receipt สำหรับระบบ Air-Gapped)"
                className="h-8 min-w-[260px] flex-1 font-mono text-xs"
              />
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null}
                onClick={() =>
                  void run("anchor", async () => {
                    const res = await api.enterpriseAnchorAuditLedger(tsaUrl.trim());
                    const refreshed = await api.enterpriseVerifyAuditLedger();
                    setLedgerData(refreshed);
                    toast.success(`Anchor Receipt #${res.receipt.id} (${res.receipt.anchor_mode}) สำเร็จ${res.warning ? ` — ${res.warning}` : ""}`);
                  })
                }
              >
                {busy === "anchor" ? <Loader2Icon className="size-3.5 animate-spin" /> : <ShieldCheckIcon className="size-3.5" />}
                Anchor Ledger (RFC 3161)
              </Button>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-muted-foreground">Export Tamper-Evident Audit Ledger:</span>
              {(["ndjson", "cef", "syslog"] as const).map((fmt) => (
                <Button
                  key={fmt}
                  size="sm"
                  variant="ghost"
                  className="h-7 px-2 font-mono text-[11px] uppercase"
                  disabled={busy !== null}
                  onClick={() => void run(`export-${fmt}`, () => api.enterpriseDownloadAuditLedger(fmt))}
                >
                  <DownloadIcon className="mr-1 size-3" /> {fmt}
                </Button>
              ))}
            </div>

            {ledgerData && (
              <div className="grid gap-1.5 rounded-md border bg-muted/30 p-2.5 font-mono text-[11px]">
                <div className="flex flex-wrap items-center gap-2">
                  {ledgerData.verification.valid ? (
                    <Badge variant="default" className="gap-1 text-[10px]">
                      <CheckCircle2Icon className="size-3" /> CHAIN VALID
                    </Badge>
                  ) : (
                    <Badge variant="destructive" className="gap-1 text-[10px]">
                      <CircleAlertIcon className="size-3" /> CHAIN BROKEN
                    </Badge>
                  )}
                  <span>chained={ledgerData.verification.total_chained}</span>
                  <span>head_seq={ledgerData.verification.head_seq}</span>
                  <span>anchors={ledgerData.anchors?.length ?? 0}</span>
                  <span>key={ledgerData.key_id}</span>
                </div>
                {ledgerData.verification.head_hash && (
                  <div className="truncate text-muted-foreground">head_sha256={ledgerData.verification.head_hash}</div>
                )}
              </div>
            )}

            {dsseRes && (
              <div className="rounded-md border bg-muted/30 p-2.5 font-mono text-[11px]">
                <div className="font-medium text-foreground">
                  DSSE Attestation Ready · key={dsseRes.envelope.signatures[0]?.keyid} · type={dsseRes.envelope.payloadType}
                </div>
                <div className="truncate text-muted-foreground">pubkey_ed25519={dsseRes.pubkey_hex}</div>
              </div>
            )}
          </div>
        )}

        {section === "enterprise" && (
          <div className="grid gap-3">
            {/* SIEM Push Sink */}
            <div className="grid gap-2 rounded-md border p-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">SIEM Push Sink (Splunk HEC / Elastic / Sentinel / Webhook)</span>
                <label className="flex items-center gap-1.5 text-[11px]">
                  <Switch checked={siemEnabled} onCheckedChange={setSiemEnabled} />
                  Enabled
                </label>
              </div>
              <div className="grid gap-2 sm:grid-cols-4">
                <Select value={siemProvider} onValueChange={setSiemProvider}>
                  <SelectTrigger className="h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="splunk_hec">Splunk HEC</SelectItem>
                    <SelectItem value="elastic">Elastic Bulk</SelectItem>
                    <SelectItem value="sentinel">MS Sentinel</SelectItem>
                    <SelectItem value="webhook">JSON Webhook</SelectItem>
                  </SelectContent>
                </Select>
                <Input
                  value={siemUrl}
                  onChange={(e) => setSiemUrl(e.target.value)}
                  placeholder="https://siem.example.local/services/collector"
                  className="h-8 font-mono text-xs sm:col-span-2"
                />
                <Input
                  value={siemToken}
                  onChange={(e) => setSiemToken(e.target.value)}
                  type="password"
                  placeholder="HEC / API Token"
                  className="h-8 font-mono text-xs"
                />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  value={siemIndex}
                  onChange={(e) => setSiemIndex(e.target.value)}
                  placeholder="Index (e.g. malaria-audit)"
                  className="h-7 w-44 font-mono text-[11px]"
                />
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-[11px]"
                  disabled={busy !== null}
                  onClick={() =>
                    void run("save-siem", async () => {
                      await api.enterpriseSaveSIEMConfig({
                        enabled: siemEnabled,
                        provider: siemProvider,
                        url: siemUrl.trim(),
                        token: siemToken,
                        index: siemIndex.trim(),
                        verify_tls: true,
                      });
                      toast.success("บันทึกการตั้งค่า SIEM Push Sink เรียบร้อย");
                    })
                  }
                >
                  Save SIEM
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-[11px]"
                  disabled={busy !== null}
                  onClick={() =>
                    void run("push-siem", async () => {
                      const res = await api.enterprisePushSIEM({ limit: 50, dry_run: !siemEnabled || !siemUrl.trim() });
                      toast.success(
                        res.dry_run
                          ? `SIEM Dry-Run พร้อมส่ง ${res.event_count} events (${res.provider})`
                          : `ส่ง ${res.event_count} events ไปยัง ${res.provider} (HTTP ${res.http_status}) สำเร็จ`,
                      );
                    })
                  }
                >
                  <SendIcon className="size-3" /> {siemEnabled && siemUrl.trim() ? "Push Now" : "Dry-Run Push"}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 text-[11px]"
                  disabled={busy !== null}
                  onClick={() =>
                    void run("retention-dry", async () => {
                      const res = await api.enterpriseApplyRetention({ dry_run: true });
                      setRetentionRes(res);
                      toast.success(`Retention Dry-Run: protected=${res.chained_audit_protected_count} chained rows`);
                    })
                  }
                >
                  Retention Dry-Run
                </Button>
              </div>
              {retentionRes && (
                <div className="font-mono text-[11px] text-muted-foreground">
                  Retention ({retentionRes.dry_run ? "dry-run" : "applied"}): chained_protected={retentionRes.chained_audit_protected_count} · expired_logs={retentionRes.expired_server_logs_count} · expired_noise={retentionRes.expired_noise_findings_count}
                </div>
              )}
            </div>

            {/* Signed Compliance Framework Packs */}
            <div className="grid gap-1.5 rounded-md border p-2.5">
              <div className="font-medium">Ed25519-Signed Compliance Framework Packs ({packs.length})</div>
              <div className="grid gap-1.5 sm:grid-cols-3">
                {packs.map((p) => (
                  <div key={p.pack_id} className="rounded border bg-muted/20 p-2">
                    <div className="flex items-center justify-between gap-1 font-medium">
                      <span className="truncate">{p.name}</span>
                      <Badge variant="outline" className="font-mono text-[9px]">{p.jurisdiction}</Badge>
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                      v{p.version} · {p.controls?.length ?? 0} controls · {p.signed_by || "signed"}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Pillar 6: Safe Sandbox Fix Verifier */}
            <div className="grid gap-2 rounded-md border p-2.5">
              <div className="flex items-center gap-1.5 font-medium">
                <WrenchIcon className="size-3.5" /> Safe Sandbox Fix Verification Runner (Isolated Copy · Secret Redacted)
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                <Input
                  value={fixSource}
                  onChange={(e) => setFixSource(e.target.value)}
                  placeholder="Source directory path (คัดลอกลง Temp Sandbox อัตโนมัติ ไม่แก้ไฟล์จริง)"
                  className="h-8 font-mono text-xs"
                />
                <Input
                  value={fixCmd}
                  onChange={(e) => setFixCmd(e.target.value)}
                  placeholder="Test command (go test ./... | pytest | npm test)"
                  className="h-8 font-mono text-xs"
                />
              </div>
              <Textarea
                rows={2}
                value={fixDiff}
                onChange={(e) => setFixDiff(e.target.value)}
                placeholder="Optional unified diff (patch) ที่ต้องการทดสอบใน Sandbox..."
                className="font-mono text-[11px]"
              />
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy !== null || !fixSource.trim()}
                  onClick={() =>
                    void run("verify-fix", async () => {
                      const cmdParts = fixCmd.trim() ? fixCmd.trim().split(/\s+/) : [];
                      const res = await api.enterpriseVerifyFixInSandbox(taskId, {
                        source_path: fixSource.trim(),
                        patch_diff: fixDiff,
                        test_command: cmdParts,
                      });
                      setFixRes(res);
                      toast.success(`Sandbox Fix Verifier: ${res.verdict} (traces ${res.before_traces} → ${res.after_traces})`);
                    })
                  }
                >
                  {busy === "verify-fix" ? <Loader2Icon className="size-3.5 animate-spin" /> : <WrenchIcon className="size-3.5" />}
                  Verify Fix in Isolated Sandbox
                </Button>
              </div>
              {fixRes && (
                <div className="grid gap-1 rounded bg-muted/40 p-2 font-mono text-[11px]">
                  <div className="flex flex-wrap gap-2">
                    <Badge variant={fixRes.ok ? "default" : "destructive"} className="text-[10px]">
                      {fixRes.verdict}
                    </Badge>
                    <span>traces: {fixRes.before_traces} → {fixRes.after_traces}</span>
                    <span>patch: {fixRes.patch_applied ? "applied" : "none"}</span>
                    <span>exit: {fixRes.test_exit}</span>
                  </div>
                  {fixRes.test_output && (
                    <pre className="max-h-32 overflow-auto whitespace-pre-wrap text-[10px] text-muted-foreground">
                      {fixRes.test_output}
                    </pre>
                  )}
                </div>
              )}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
