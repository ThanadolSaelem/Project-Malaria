"use client";

import * as React from "react";

import {
  BrainIcon,
  CheckCircle2Icon,
  CircleAlertIcon,
  DownloadIcon,
  GitBranchIcon,
  LayersIcon,
  Loader2Icon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldCheckIcon,
  SquareIcon,
  TerminalIcon,
  Trash2Icon,
  UploadIcon,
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

type OverviewData = Awaited<ReturnType<typeof api.enterpriseTaskOverview>>;
type CveIntelItem = Awaited<ReturnType<typeof api.enterpriseEnrichCves>>["items"][number];
type PlaybookItem = Awaited<ReturnType<typeof api.enterpriseListPlaybooks>>["playbooks"][number];
type SandboxInfo = Awaited<ReturnType<typeof api.sandboxStatus>>["sandbox"];

const SCAN_MODES = [
  { id: "full", label: "Full Scan", desc: "Explore → Test → Correlate → Gate" },
  { id: "explore_only", label: "Explore Only", desc: "เก็บแผนที่ระบบและบันทึกเป็น Baseline" },
  { id: "test_only", label: "Test Only", desc: "ข้าม Recon ใช้ Baseline เดิมแล้วยิง Test ทันที" },
  { id: "retest", label: "Re-Test Open", desc: "ตรวจซ้ำเฉพาะช่องโหว่เดิมเพื่อยืนยัน Fixed/Reopened" },
  { id: "retry_failed", label: "Retry Failed Gates", desc: "รันซ้ำเฉพาะด่านที่ติด WAF / Error / Auth" },
  { id: "report_only", label: "Report Only", desc: "ไม่สแกนใหม่ อัปเดต Gate + เตรียมออกรายงานทันที" },
];

const QUICK_TEMPLATES = [
  { value: "__keep__", label: "คง Template ปัจจุบัน" },
  { value: "adaptive_hunter", label: "Adaptive Hunter (6 Gates)" },
  { value: "owasp_top10_2021", label: "OWASP Top 10:2021" },
  { value: "owasp_api_2023", label: "OWASP API Top 10:2023" },
  { value: "owasp_wstg_v42", label: "OWASP WSTG v4.2" },
];

function gateOutcomeBadge(outcome: string): { label: string; tone: string } {
  switch (outcome) {
    case "passed":
      return { label: "Logic Pass", tone: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300" };
    case "passed_ai_refined":
      return { label: "AI Refined", tone: "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300" };
    case "passed_ai_fallback":
      return { label: "AI Fallback Pass", tone: "border-indigo-500/40 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300" };
    case "failed_waf_blocked":
      return { label: "WAF Blocked", tone: "border-amber-500/50 bg-amber-500/15 text-amber-700 dark:text-amber-300" };
    case "failed_auth_required":
      return { label: "Auth Required", tone: "border-amber-500/50 bg-amber-500/15 text-amber-700 dark:text-amber-300" };
    case "failed_unreachable":
      return { label: "Unreachable", tone: "border-destructive/50 bg-destructive/10 text-destructive" };
    case "failed_tool_error":
      return { label: "Error", tone: "border-destructive/50 bg-destructive/10 text-destructive" };
    case "running":
      return { label: "Running…", tone: "border-foreground/40 bg-muted text-foreground" };
    default:
      return { label: "Skipped", tone: "border-border bg-muted/40 text-muted-foreground" };
  }
}

const TRIAGE_OPTIONS = ["new", "open", "in_progress", "noise", "fixed", "reopened"];
const VEX_OPTIONS = [
  { value: "none", label: "— VEX —" },
  { value: "affected", label: "Affected" },
  { value: "not_affected", label: "Not Affected" },
  { value: "fixed", label: "Fixed" },
  { value: "under_investigation", label: "Investigating" },
];

export function GovernanceTab({ taskId, onOpenReport }: { taskId: string; onOpenReport?: () => void }) {
  const [data, setData] = React.useState<OverviewData | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState<string | null>(null);
  const [cveIntel, setCveIntel] = React.useState<Record<string, CveIntelItem>>({});
  const [scanEngine, setScanEngine] = React.useState<"quick" | "deep">("deep");
  const engineInitializedRef = React.useRef(false);
  const [rerunTemplate, setRerunTemplate] = React.useState<string>("__keep__");
  const [sastSourcePath, setSastSourcePath] = React.useState<string>("");

  // Bundle editor state
  const [showNewBundle, setShowNewBundle] = React.useState(false);
  const [bName, setBName] = React.useState("");
  const [bPattern, setBPattern] = React.useState("");
  const [bAuthType, setBAuthType] = React.useState("bearer_token");
  const [bAuthHeader, setBAuthHeader] = React.useState("");
  const [bOpenAPI, setBOpenAPI] = React.useState("");
  const [bPostman, setBPostman] = React.useState("");
  const [bManualExplore, setBManualExplore] = React.useState("");
  const [bPolicy, setBPolicy] = React.useState("standard");
  const [bRateLimit, setBRateLimit] = React.useState("5");
  const [bExcludes, setBExcludes] = React.useState("");
  const [bNotes, setBNotes] = React.useState("");

  // PentAGI-inspired Semantic Playbooks & Per-Task Kali Sandbox state
  const [playbooks, setPlaybooks] = React.useState<PlaybookItem[]>([]);
  const [playbookTotal, setPlaybookTotal] = React.useState(0);
  const [pbQuery, setPbQuery] = React.useState("");
  const [showNewPlaybook, setShowNewPlaybook] = React.useState(false);
  const [pbTitle, setPbTitle] = React.useState("");
  const [pbTags, setPbTags] = React.useState("");
  const [pbBody, setPbBody] = React.useState("");

  const [sandbox, setSandbox] = React.useState<SandboxInfo | null>(null);
  const [sbCommand, setSbCommand] = React.useState("");
  const [sbOutput, setSbOutput] = React.useState("");

  // BugTraceAI-inspired URL Pattern Dedup + JS Endpoint Mining + SPA/Wayback state
  const [dedupTargetUrl, setDedupTargetUrl] = React.useState("");
  const [dedupUrlsInput, setDedupUrlsInput] = React.useState("");
  const [dedupMineJs, setDedupMineJs] = React.useState(true);
  const [dedupSpaHydration, setDedupSpaHydration] = React.useState(false);
  const [dedupWayback, setDedupWayback] = React.useState(false);
  const [dedupResult, setDedupResult] = React.useState<Awaited<ReturnType<typeof api.webDedupMine>> | null>(null);
  const [fpMemory, setFpMemory] = React.useState<Awaited<ReturnType<typeof api.getFpMemory>> | null>(null);

  // AntiFox-merged Project Docs (2-Tier RAG) & Per-Task Egress Proxy state
  const [kbDocs, setKbDocs] = React.useState<Awaited<ReturnType<typeof api.knowledgeDocs>>["docs"]>([]);
  const [kbTitle, setKbTitle] = React.useState("");
  const [kbKind, setKbKind] = React.useState("scope");
  const [kbScope, setKbScope] = React.useState<"task" | "global">("task");
  const [kbContent, setKbContent] = React.useState("");
  const [kbQuery, setKbQuery] = React.useState("");
  const [kbHits, setKbHits] = React.useState<Awaited<ReturnType<typeof api.searchKnowledge>>["hits"]>([]);
  const [egressMode, setEgressMode] = React.useState<"global_proxy" | "direct">("global_proxy");
  const [egressCustomProxy, setEgressCustomProxy] = React.useState("");
  const [globalProxyInfo, setGlobalProxyInfo] = React.useState("");
  const docUploadRef = React.useRef<HTMLInputElement>(null);

  const openApiInputRef = React.useRef<HTMLInputElement>(null);
  const postmanInputRef = React.useRef<HTMLInputElement>(null);
  const manualExploreInputRef = React.useRef<HTMLInputElement>(null);

  const loadPentagiModules = React.useCallback(
    async (searchQ?: string) => {
      const [pbRes, sbRes, fpRes, kbRes, egRes] = await Promise.all([
        api.enterpriseListPlaybooks({ q: searchQ ?? pbQuery, task_id: taskId }).catch(() => null),
        api.sandboxStatus(taskId).catch(() => null),
        api.getFpMemory().catch(() => null),
        api.knowledgeDocs(taskId, "all").catch(() => null),
        api.getTaskEgressPolicy(taskId).catch(() => null),
      ]);
      if (pbRes?.ok) {
        setPlaybooks(pbRes.playbooks ?? []);
        setPlaybookTotal(pbRes.total_store ?? 0);
      }
      if (sbRes?.ok) {
        setSandbox(sbRes.sandbox);
      }
      if (fpRes?.ok) {
        setFpMemory(fpRes);
      }
      if (kbRes?.ok) {
        setKbDocs(kbRes.docs ?? []);
      }
      if (egRes?.ok) {
        setEgressMode(egRes.policy.egress_mode);
        setEgressCustomProxy(egRes.policy.custom_proxy_url || "");
        setGlobalProxyInfo(egRes.global_proxy || "");
      }
    },
    [pbQuery, taskId],
  );

  const loadOverview = React.useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const ov = await api.enterpriseTaskOverview(taskId);
      setData(ov);
      if (!engineInitializedRef.current && (ov.profile?.scan_engine === "quick" || ov.profile?.scan_engine === "deep")) {
        engineInitializedRef.current = true;
        setScanEngine(ov.profile.scan_engine);
      }
      if (ov.profile?.source_path) {
        setSastSourcePath((prev) => (prev ? prev : ov.profile?.source_path || ""));
      }
      // Collect unique CVEs and enrich with EPSS + CISA KEV + VEX
      const cves = new Set<string>();
      const vexMap: Record<string, { status: string; justification: string }> = {};
      for (const f of ov.findings ?? []) {
        for (const c of f.cves ?? []) {
          cves.add(c);
          if (f.vex_status) {
            vexMap[c] = { status: f.vex_status, justification: f.vex_justification || "" };
          }
        }
      }
      if (cves.size > 0) {
        api
          .enterpriseEnrichCves([...cves], vexMap)
          .then((res) => {
            const byId: Record<string, CveIntelItem> = {};
            for (const it of res.items ?? []) byId[it.cve] = it;
            setCveIntel(byId);
          })
          .catch(() => { });
      }
    } catch (e) {
      if (!silent) {
        toast.error("โหลดข้อมูล Governance ไม่สำเร็จ: " + (e as Error).message);
      }
    } finally {
      if (!silent) setLoading(false);
    }
  }, [taskId]);

  // Reset per-task local state cleanly when switching between tasks so stale engine/SAST paths never bleed across tasks.
  React.useEffect(() => {
    engineInitializedRef.current = false;
    setSastSourcePath("");
    setCveIntel({});
    setKbHits([]);
  }, [taskId]);

  React.useEffect(() => {
    void loadOverview(false);
    void loadPentagiModules("");
  }, [loadOverview, loadPentagiModules]);

  // Auto-poll Live Telemetry & Gate Scorecard while Quick Scan is actively running (no full-page spinner flicker).
  const isQuickRunning = Boolean(
    data?.quick_scan_running ||
      data?.profile?.telemetry?.exit_code === "Running" ||
      (data?.profile?.gate_results ?? []).some((g) => g.outcome === "running" || g.stage === "pending"),
  );
  React.useEffect(() => {
    if (!isQuickRunning) return;
    const timer = window.setInterval(() => {
      void loadOverview(true);
    }, 2500);
    return () => window.clearInterval(timer);
  }, [isQuickRunning, loadOverview]);

  async function runAction(key: string, fn: () => Promise<void>) {
    setBusy(key);
    try {
      await fn();
      await loadOverview();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function uploadSpec(kind: "openapi" | "postman" | "manual_explore", file: File) {
    setBusy(`upload-${kind}`);
    try {
      const res = await api.enterpriseUploadBundleSpec(kind, file);
      if (kind === "openapi") setBOpenAPI(res.path);
      else if (kind === "postman") setBPostman(res.path);
      else setBManualExplore(res.path);
      toast.success(`อัปโหลดไฟล์ ${res.name} ลง ${res.path} สำเร็จ`);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function saveNewBundle() {
    if (!bName.trim()) {
      toast.error("กรุณากรอกชื่อ Bundle");
      return;
    }
    await runAction("save-bundle", async () => {
      let authConfig: Record<string, unknown> = {};
      if (bAuthType !== "none" && bAuthHeader.trim()) {
        if (bAuthType === "cookie_session") authConfig.cookie = bAuthHeader.trim();
        else if (bAuthType === "api_key") authConfig.value = bAuthHeader.trim();
        else if (bAuthType === "login_sequence") {
          try {
            const parsed = JSON.parse(bAuthHeader.trim());
            if (parsed && typeof parsed === "object") authConfig = parsed as Record<string, unknown>;
            else authConfig.login_steps = bAuthHeader.trim();
          } catch {
            authConfig.login_steps = bAuthHeader.trim();
          }
        } else authConfig.token = bAuthHeader.trim();
      }
      const excludes = bExcludes
        .split(/[\n,]/)
        .map((x) => x.trim())
        .filter(Boolean);
      const saved = await api.enterpriseSaveBundle({
        name: bName.trim(),
        target_pattern: bPattern.trim(),
        auth_type: bAuthType,
        auth_config: authConfig,
        openapi_path: bOpenAPI.trim(),
        postman_path: bPostman.trim(),
        manual_explore_path: bManualExplore.trim(),
        test_policy: bPolicy,
        exclude_paths: excludes,
        rate_limit_rps: Number(bRateLimit) || 5,
        notes: bNotes.trim(),
      });
      await api.enterpriseAttachBundle({ bundle_id: saved.id, task_id: Number(taskId) || 0 });
      setShowNewBundle(false);
      setBName("");
      setBPattern("");
      setBAuthHeader("");
      setBOpenAPI("");
      setBPostman("");
      setBManualExplore("");
      setBExcludes("");
      setBNotes("");
      toast.success("บันทึกและผูก Scan Context Bundle กับภารกิจนี้แล้ว");
    });
  }

  if (loading && !data) {
    return (
      <div className="flex items-center justify-center py-16 text-muted-foreground text-sm">
        <Loader2Icon className="mr-2 size-4 animate-spin" /> กำลังโหลด Enterprise Governance...
      </div>
    );
  }

  const gate = data?.gate;
  const profile = data?.profile;
  const corr = data?.correlation;
  const fixGroups = data?.fix_groups ?? [];
  const findings = data?.findings ?? [];
  const baselines = data?.baselines ?? [];
  const bundles = data?.bundles ?? [];

  return (
    <div className="flex flex-col gap-4">
      {/* 1. Control-Plane Quality Gate (Engine != Ready) */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheckIcon className="size-4" /> Control-Plane Quality Gate (Engine ≠ Ready)
            </CardTitle>
            <CardDescription className="text-xs">
              Control Plane ตรวจความสมบูรณ์ของ Auth, WAF, Asset Coverage, หลักฐาน PoC และ Goals แยกขาดจากโมเดล AI ก่อนอนุมัติสถานะ Ready
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {gate && (
              <>
                <Badge
                  variant={gate.gate_status === "ready" ? "default" : "outline"}
                  className={cn(
                    "font-mono text-xs uppercase",
                    gate.gate_status === "ready"
                      ? "bg-foreground text-background"
                      : "border-foreground/50 text-foreground",
                  )}
                >
                  {gate.gate_status}
                </Badge>
                <Badge variant="secondary" className="font-mono text-xs">
                  Exit: {gate.exit_code}
                </Badge>
              </>
            )}
            <Button
              size="sm"
              variant="outline"
              disabled={busy !== null}
              onClick={() =>
                void runAction("eval-gate", async () => {
                  await api.enterpriseEvaluateGate(taskId);
                  toast.success("ประเมิน Control-Plane Quality Gate ใหม่เรียบร้อย");
                })
              }
            >
              {busy === "eval-gate" ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
              Re-Evaluate Gate
            </Button>
            {gate && gate.gate_status !== "ready" && (
              <Button
                size="sm"
                disabled={busy !== null}
                onClick={() =>
                  void runAction("override-gate", async () => {
                    await api.enterpriseOverrideGate(taskId, {
                      gate_status: "ready",
                      exit_code: "OperatorApproved",
                      exit_reason: "ผู้ปฏิบัติงานตรวจสอบแล้วและอนุมัติสถานะ Ready",
                    });
                    toast.success("อนุมัติสถานะ Ready โดยผู้ปฏิบัติงานแล้ว");
                  })
                }
              >
                Approve Ready
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent className="grid gap-3">
          {gate?.exit_reason && (
            <div className="rounded-md border bg-muted/40 px-3 py-2 text-xs text-foreground">
              <span className="font-semibold">คำวินิจฉัย: </span>
              {gate.exit_reason}
              <span className="ml-2 font-mono text-muted-foreground">({gate.evaluated_by})</span>
            </div>
          )}
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            {(gate?.checks ?? []).map((chk) => (
              <div key={chk.name} className="rounded-lg border bg-card/60 p-2.5 text-xs">
                <div className="flex items-center justify-between gap-1 font-mono font-medium">
                  <span className="truncate">{chk.name}</span>
                  {chk.passed ? (
                    <CheckCircle2Icon className="size-3.5 shrink-0 text-foreground" />
                  ) : (
                    <CircleAlertIcon className="size-3.5 shrink-0 text-muted-foreground" />
                  )}
                </div>
                <p className="mt-1 text-[11px] text-muted-foreground leading-snug">{chk.detail}</p>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* 2. Scan Operation Modes, 2-Tier Engine (Quick Scan vs Deep Scan) & Reference Baseline */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              <GitBranchIcon className="size-4" /> Scan Operation Modes & 2-Tier Scan Engine
            </CardTitle>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Badge variant={profile?.scan_engine === "quick" ? "default" : "outline"} className="text-[10px]">
                Active: {profile?.scan_engine === "quick" ? "Quick Scan" : "Deep Scan"}
              </Badge>
              {profile?.quick_running && (
                <Badge variant="secondary" className="gap-1 text-[10px]">
                  <Loader2Icon className="size-3 animate-spin" /> Quick Scan Running
                </Badge>
              )}
            </div>
          </div>
          <CardDescription className="text-xs">
            เลือกโหมดเครื่องยนต์สแกน (<b>Quick Scan</b> = Gate-based + โมเดลเดี่ยวความเร็วสูง · <b>Deep Scan</b> = AI เต็มรูปแบบ) และ Template ก่อนสั่งรันซ้ำหรือยกระดับการตรวจสอบ
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-3">
          <div className="flex flex-wrap items-center gap-3 rounded-lg border bg-muted/30 p-3 text-xs">
            <div className="flex items-center gap-2">
              <span className="font-medium text-foreground">Scan Engine:</span>
              <Select
                value={scanEngine}
                onValueChange={(v) => setScanEngine(v as "quick" | "deep")}
                disabled={busy !== null}
              >
                <SelectTrigger className="h-8 w-52 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="quick">Quick Scan (เร็ว · Gate Pipeline)</SelectItem>
                  <SelectItem value="deep">Deep Scan (AI เต็มรูปแบบ)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-center gap-2">
              <span className="font-medium text-foreground">Template:</span>
              <Select value={rerunTemplate} onValueChange={setRerunTemplate} disabled={busy !== null}>
                <SelectTrigger className="h-8 w-56 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {QUICK_TEMPLATES.map((t) => (
                    <SelectItem key={t.value} value={t.value}>
                      {t.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {SCAN_MODES.map((m) => {
              const active = (profile?.scan_mode || "full") === m.id;
              return (
                <button
                  key={m.id}
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction(`op-${m.id}`, async () => {
                      const res = await api.enterpriseRunScanOperation(taskId, {
                        operation: m.id,
                        scan_engine: scanEngine,
                        template_id: rerunTemplate === "__keep__" ? undefined : rerunTemplate,
                        baseline_task_id: profile?.baseline_task_id || 0,
                        bundle_id: profile?.bundle_id || 0,
                      });
                      toast.success(
                        res.message ||
                        `รันโหมด ${m.label} (${scanEngine === "quick" ? "Quick Scan" : "Deep Scan"}) เรียบร้อย`,
                      );
                      if (m.id === "report_only" && onOpenReport) onOpenReport();
                    })
                  }
                  className={cn(
                    "flex flex-col gap-1 rounded-lg border p-2.5 text-left transition-colors",
                    active ? "border-foreground bg-muted/60" : "border-border bg-card/50 hover:border-foreground/50",
                  )}
                >
                  <div className="flex items-center justify-between gap-1 text-xs font-medium">
                    <span>{m.label}</span>
                    <PlayIcon className="size-3 text-muted-foreground" />
                  </div>
                  <span className="text-[11px] text-muted-foreground leading-snug">{m.desc}</span>
                </button>
              );
            })}
          </div>

          {/* Live Installed Engine Readiness Strip (DAST / SAST / SCA / Browser SSO / IAST) */}
          {(data?.engine_capabilities?.length ?? 0) > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 rounded-lg border bg-muted/15 px-3 py-2 text-[11px]">
              <span className="mr-1 font-medium text-muted-foreground">Active Engines:</span>
              {(data?.engine_capabilities ?? []).map((cap) => (
                <Badge
                  key={cap.id}
                  variant={cap.ready ? "secondary" : "outline"}
                  title={cap.detail}
                  className={cn(
                    "font-mono text-[10px]",
                    cap.ready ? "border-emerald-500/40 text-emerald-700 dark:text-emerald-300" : "text-muted-foreground",
                  )}
                >
                  {cap.ready ? "●" : "○"} {cap.name}
                </Badge>
              ))}
            </div>
          )}

          {/* 5-Stage SAST Quick Scan Runner */}
          <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-muted/20 p-3 text-xs">
            <div className="flex flex-col gap-0.5 mr-2">
              <span className="font-medium text-foreground">SAST Quick Scan (5-Stage + AI IFA)</span>
              <span className="text-[11px] text-muted-foreground">
                Discovery → Exclusions → Static RE2 / Semgrep → AI IFA False-Positive Filter → Report Studio
              </span>
            </div>
            <Input
              value={sastSourcePath}
              onChange={(e) => setSastSourcePath(e.target.value)}
              placeholder="/workspace/task-repo หรือ https://github.com/org/repo.git"
              className="h-8 min-w-[260px] flex-1 font-mono text-xs"
            />
            <Button
              size="sm"
              variant="secondary"
              disabled={busy !== null}
              onClick={() =>
                void runAction("op-sast", async () => {
                  const res = await api.enterpriseRunScanOperation(taskId, {
                    operation: "sast",
                    scan_engine: "quick",
                    source_path: sastSourcePath.trim(),
                    bundle_id: profile?.bundle_id || 0,
                  });
                  toast.success(res.message || "เริ่ม SAST Quick Scan (5-Stage + AI IFA) เรียบร้อย");
                })
              }
            >
              {busy === "op-sast" ? <Loader2Icon className="mr-1.5 size-3.5 animate-spin" /> : <PlayIcon className="mr-1.5 size-3.5" />}
              Run SAST Quick Scan
            </Button>
          </div>

          {profile?.telemetry && (
            <div className="flex flex-wrap items-center gap-3 rounded-lg border bg-card/60 px-3 py-2 font-mono text-[11px] text-muted-foreground">
              <Badge variant="outline" className="text-[10px] uppercase">
                {profile.telemetry.scan_kind === "sast" ? "SAST + SCA Telemetry" : "DAST Assurance Telemetry"}
              </Badge>
              {typeof profile.telemetry.trust_score === "number" && (
                <Badge
                  variant={profile.telemetry.trust_score >= 85 ? "default" : "secondary"}
                  className="text-[10px]"
                >
                  Trust: {profile.telemetry.trust_score}/100 · {profile.telemetry.assurance_level || "Verified"}
                </Badge>
              )}
              {profile.telemetry.scan_kind === "sast" ? (
                <>
                  <span>files: <b className="text-foreground">{profile.telemetry.files_scanned ?? 0}</b></span>
                  <span>skipped: <b className="text-foreground">{profile.telemetry.files_skipped ?? 0}</b></span>
                  {(profile.telemetry.dependencies_count ?? 0) > 0 && (
                    <span>deps(SBOM): <b className="text-foreground">{profile.telemetry.dependencies_count}</b></span>
                  )}
                  {(profile.telemetry.languages?.length ?? 0) > 0 && (
                    <span>langs: <b className="text-foreground">{profile.telemetry.languages?.join(", ")}</b></span>
                  )}
                </>
              ) : (
                <>
                  <span>visited_pages: <b className="text-foreground">{profile.telemetry.visited_pages}</b></span>
                  <span>requests_sent: <b className="text-foreground">{profile.telemetry.requests_sent}</b></span>
                  {profile.telemetry.soft404_calibrated && (
                    <span>soft404_fp_blocked: <b className="text-foreground">{profile.telemetry.soft404_suppressed ?? 0}</b></span>
                  )}
                </>
              )}
              <span>findings: <b className="text-foreground">{profile.telemetry.findings_total}</b></span>
              {profile.telemetry.current_phase && (
                <span>phase: <b className="text-foreground">{profile.telemetry.current_phase}{profile.telemetry.current_gate ? ` (${profile.telemetry.current_gate})` : ""}</b></span>
              )}
              {(profile.telemetry.active_tools?.length ?? 0) > 0 && (
                <span>tools: <b className="text-foreground">{profile.telemetry.active_tools?.join(", ")}</b></span>
              )}
              {profile.telemetry.exit_code && (
                <Badge variant="secondary" className="ml-auto text-[10px]">
                  exit: {profile.telemetry.exit_code}
                </Badge>
              )}
            </div>
          )}

          {(profile?.gate_results?.length ?? 0) > 0 && (
            <div className="grid gap-2 rounded-lg border bg-muted/15 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-foreground">Quick Scan Gate Scorecard</span>
                  {isQuickRunning && (
                    <Badge variant="default" className="gap-1 font-mono text-[10px]">
                      <Loader2Icon className="size-3 animate-spin" /> Running · Live
                    </Badge>
                  )}
                </div>
                <span className="text-[11px] text-muted-foreground">
                  ด่านที่ติด WAF / Auth / Error จะถูกปล่อยตามสภาพ — เลือก Engine + Template ด้านบนแล้วกด Retry Failed Gates หรือ Test Only ได้ทันที
                </span>
              </div>
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {(profile?.gate_results ?? []).map((gr) => {
                  const badge = gateOutcomeBadge(gr.outcome);
                  return (
                    <div key={gr.gate_id} className="rounded-md border bg-card/60 p-2.5 text-xs">
                      <div className="flex items-center justify-between gap-1.5">
                        <span className="font-medium truncate">
                          {gr.gate_id} · {gr.gate_name}
                        </span>
                        <span className={cn("shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-medium", badge.tone)}>
                          {badge.label}
                        </span>
                      </div>
                      <p className="mt-1 line-clamp-2 text-[11px] text-muted-foreground">{gr.summary}</p>
                      <div className="mt-1.5 flex flex-wrap items-center gap-2 font-mono text-[10px] text-muted-foreground">
                        <span>{gr.duration_ms}ms</span>
                        {(gr.visited_pages ?? 0) > 0 && <span>{gr.visited_pages}p</span>}
                        {(gr.requests_sent ?? 0) > 0 && <span>{gr.requests_sent} req</span>}
                        {gr.assets_count > 0 && <span>+{gr.assets_count} assets</span>}
                        {gr.findings_count > 0 && <span>+{gr.findings_count} findings</span>}
                        {(gr.tools_used?.length ?? 0) > 0 && <span>[{gr.tools_used?.join("+")}]</span>}
                        {gr.ai_used && <span>AI: {gr.model_used || "quickscan"}</span>}
                        {gr.failure_code && <span className="text-amber-600 dark:text-amber-400">{gr.failure_code}</span>}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {/* Clean-Room IAST Runtime Sensor Panel (Python / Node.js / Go / Java) */}
          <div className="grid gap-2 rounded-lg border bg-muted/15 p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <span className="font-medium text-foreground">IAST Runtime Sensor Ingest (POE L3 · Multi-Runtime)</span>
                <p className="text-[11px] text-muted-foreground">
                  แนบ middleware ในระบบ UAT/Staging เพื่อส่งข้อมูล runtime sink & session จริงกลับมาที่{" "}
                  <code className="rounded bg-muted px-1 py-0.5 font-mono text-[10px]">
                    POST /artex-api/api/enterprise/tasks/{taskId}/iast/events
                  </code>{" "}
                  (พร้อม <code className="rounded bg-muted px-1 py-0.5 font-mono text-[10px]">Authorization: Bearer &lt;token&gt;</code>)
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {[
                  { file: "malaria_iast.py", label: "Python SDK" },
                  { file: "malaria_iast.js", label: "Node.js SDK" },
                  { file: "malaria_iast.go", label: "Go SDK" },
                  { file: "MalariaIastFilter.java", label: "Java Filter" },
                ].map((sdk) => (
                  <Button
                    key={sdk.file}
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy !== null}
                    className="h-7 gap-1 px-2 font-mono text-[10px]"
                    onClick={() =>
                      void runAction(`dl-iast-${sdk.file}`, async () => {
                        await api.enterpriseDownloadIASTSDK(sdk.file);
                        toast.success(`ดาวน์โหลด ${sdk.file} เรียบร้อย`);
                      })
                    }
                  >
                    {busy === `dl-iast-${sdk.file}` ? (
                      <Loader2Icon className="size-3 animate-spin" />
                    ) : (
                      <DownloadIcon className="size-3" />
                    )}
                    {sdk.label}
                  </Button>
                ))}
              </div>
            </div>
            {(data?.iast_events?.length ?? 0) > 0 && (
              <div className="grid gap-1.5">
                {(data?.iast_events ?? []).slice(0, 5).map((ev) => (
                  <div key={ev.id} className="flex flex-wrap items-center justify-between gap-2 rounded border bg-card/60 px-2.5 py-1.5 font-mono text-[10px]">
                    <span className="truncate">
                      <Badge variant="outline" className="mr-1.5 text-[9px] uppercase">{ev.runtime}</Badge>
                      <b>{ev.vulnclass}</b> · {ev.method} {ev.route} (sink: {ev.sink})
                    </span>
                    <span className="text-muted-foreground">
                      {ev.finding_id ? `Finding #${ev.finding_id} · POE L3` : ev.sanitized ? "sanitized" : "observed"}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 rounded-lg border bg-muted/20 p-3 text-xs">
            <div className="flex items-center gap-2">
              <span className="font-medium text-muted-foreground">Reference Baseline:</span>
              <Select
                value={String(profile?.baseline_task_id || 0)}
                onValueChange={(v) =>
                  void runAction("set-baseline", async () => {
                    const res = await api.enterpriseUpdateScanProfile(taskId, { baseline_task_id: Number(v) });
                    toast.success(
                      res.baseline_assets_inherited
                        ? `ผูก Baseline และสืบทอด ${res.baseline_assets_inherited} assets เรียบร้อย`
                        : "อัปเดต Reference Baseline แล้ว",
                    );
                  })
                }
              >
                <SelectTrigger className="h-8 w-64 text-xs">
                  <SelectValue placeholder="เลือก Baseline Task" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="0">— ไม่ใช้ Baseline —</SelectItem>
                  {baselines
                    .filter((b) => String(b.task_id) !== String(taskId))
                    .map((b) => (
                      <SelectItem key={b.task_id} value={String(b.task_id)}>
                        #{b.task_id} · {(b.name || b.description).slice(0, 34)} ({b.asset_count} assets)
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
            </div>

            <div className="flex items-center gap-2">
              <span className="font-medium text-muted-foreground">Scan Bundle:</span>
              <Select
                value={String(profile?.bundle_id || 0)}
                onValueChange={(v) =>
                  void runAction("attach-bundle", async () => {
                    await api.enterpriseAttachBundle({ bundle_id: Number(v), task_id: Number(taskId) || 0 });
                    toast.success("อัปเดต Auth / OpenAPI Bundle สำหรับภารกิจนี้แล้ว");
                  })
                }
              >
                <SelectTrigger className="h-8 w-56 text-xs">
                  <SelectValue placeholder="เลือก Scan Bundle" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="0">— ไม่ผูก Bundle —</SelectItem>
                  {bundles.map((b) => (
                    <SelectItem key={b.id} value={String(b.id)}>
                      {b.name} ({b.test_policy})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="ml-auto flex items-center gap-2">
              <Switch
                checked={Boolean(profile?.is_reference_baseline)}
                onCheckedChange={(checked) =>
                  void runAction("toggle-ref", async () => {
                    await api.enterpriseUpdateScanProfile(taskId, { is_reference_baseline: checked });
                    toast.success(checked ? "บันทึก Task นี้เป็น Reference Baseline แล้ว" : "ยกเลิก Reference Baseline แล้ว");
                  })
                }
              />
              <span className="font-medium">Preserve as Reference Baseline</span>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* 3. Root-Cause FixGroups & Cross-Run Correlation */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <LayersIcon className="size-4" /> Root-Cause FixGroups & Cross-Run Issue Correlation
            </CardTitle>
            <CardDescription className="text-xs">
              จัดกลุ่มช่องโหว่ตามจุดแก้ไขจริง ("แก้ 1 จุด ปิดได้ N ช่องโหว่") และจับคู่ Fingerprint ข้ามรอบเพื่อคัดกรอง Noise / ตรวจจับ Reopened / ปิด Fixed อัตโนมัติ
            </CardDescription>
          </div>
          <Button
            size="sm"
            variant="outline"
            disabled={busy !== null}
            onClick={() =>
              void runAction("correlate", async () => {
                await api.enterpriseCorrelateTask(taskId);
                toast.success("รัน Cross-Run Correlation และจัดกลุ่ม FixGroups เรียบร้อย");
              })
            }
          >
            {busy === "correlate" ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
            Run Correlation
          </Button>
        </CardHeader>
        <CardContent className="grid gap-3">
          {corr && (
            <div className="flex flex-wrap gap-2 font-mono text-xs">
              <Badge variant="secondary">Total: {corr.total}</Badge>
              <Badge variant="outline">New: {corr.new_count}</Badge>
              <Badge variant="outline">Open: {corr.open_count}</Badge>
              <Badge variant="outline">Reopened: {corr.reopened_count}</Badge>
              <Badge variant="outline">Fixed: {corr.fixed_count}</Badge>
              <Badge variant="secondary">Noise Suppressed: {corr.noise_count}</Badge>
              <Badge className="bg-foreground text-background hover:bg-foreground">FixGroups: {corr.fix_group_count}</Badge>
            </div>
          )}

          {fixGroups.length === 0 ? (
            <div className="rounded-md border border-dashed py-8 text-center text-muted-foreground text-xs">
              ยังไม่มี FixGroup สำหรับ Task #{taskId}
            </div>
          ) : (
            <div className="grid gap-2">
              {fixGroups.map((fg) => (
                <div key={fg.fix_group_key} className="rounded-lg border bg-card/50 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline" className="font-mono text-[10px] uppercase">
                        {fg.highest_severity}
                      </Badge>
                      <Badge variant="secondary" className="font-mono text-[10px]">
                        {fg.type}
                      </Badge>
                      <span className="font-medium text-foreground">{fg.subject}</span>
                    </div>
                    <Badge className="bg-foreground text-background font-mono text-[10px] hover:bg-foreground">
                      แก้จุดเดียว ปิดได้ {fg.active_count} ช่องโหว่ (รวม {fg.total_count})
                    </Badge>
                  </div>
                  <p className="mt-1.5 text-muted-foreground">{fg.remediation_hint}</p>
                  {fg.cves && fg.cves.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[10px]">
                      {fg.cves.map((c) => {
                        const intel = cveIntel[c];
                        return (
                          <Badge key={c} variant="outline" className="font-mono text-[10px]">
                            {c}
                            {intel?.epss_pct != null ? ` · EPSS ${intel.epss_pct}%` : ""}
                            {intel?.in_cisa_kev ? " · CISA KEV" : ""}
                          </Badge>
                        );
                      })}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 4. Finding Lifecycle Triage, Fingerprints, VEX & Live EPSS/KEV */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-sm">Finding Fingerprint Lifecycle, VEX & EPSS / CISA KEV</CardTitle>
          <CardDescription className="text-xs">
            ตั้งสถานะเป็น <code className="font-mono">noise</code> เพื่อปิด False Positive ถาวรข้ามรอบสแกน หรือระบุ VEX (<code className="font-mono">not_affected</code>) เพื่อให้ Report Studio นำไปคำนวณความเสี่ยงจริง
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-2">
          {findings.length === 0 ? (
            <div className="rounded-md border border-dashed py-8 text-center text-muted-foreground text-xs">
              ยังไม่มี Finding ใน Task #{taskId}
            </div>
          ) : (
            findings.map((f) => (
              <div
                key={f.id}
                className={cn(
                  "flex flex-col gap-2 rounded-lg border p-3 text-xs",
                  f.triage_status === "noise" ? "border-dashed bg-muted/20 opacity-70" : "bg-card/60",
                )}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
                    <Badge variant="outline" className="font-mono text-[10px] uppercase">
                      {f.severity || "info"}
                    </Badge>
                    <span className="truncate font-medium text-foreground">
                      #{f.id} {f.name || f.vulnclass}
                    </span>
                    <span className="font-mono text-[10px] text-muted-foreground">fp:{f.fingerprint.slice(0, 10)}</span>
                    {f.seen_count > 1 && (
                      <Badge variant="secondary" className="font-mono text-[10px]">
                        seen {f.seen_count}x
                      </Badge>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Select
                      value={f.triage_status || "new"}
                      onValueChange={(v) =>
                        void runAction(`triage-${f.id}`, async () => {
                          await api.enterpriseTriageFinding(f.id, { triage_status: v });
                          toast.success(`อัปเดต Finding #${f.id} เป็น ${v}`);
                        })
                      }
                    >
                      <SelectTrigger className="h-7 w-32 font-mono text-[11px]">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {TRIAGE_OPTIONS.map((opt) => (
                          <SelectItem key={opt} value={opt} className="font-mono text-xs">
                            {opt}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>

                    <Select
                      value={f.vex_status || "none"}
                      onValueChange={(v) =>
                        void runAction(`vex-${f.id}`, async () => {
                          await api.enterpriseTriageFinding(f.id, { vex_status: v === "none" ? "" : v });
                          toast.success(`บันทึก VEX ของ Finding #${f.id} แล้ว`);
                        })
                      }
                    >
                      <SelectTrigger className="h-7 w-32 font-mono text-[11px]">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {VEX_OPTIONS.map((opt) => (
                          <SelectItem key={opt.value} value={opt.value} className="text-xs">
                            {opt.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                {f.cves && f.cves.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 font-mono text-[10px]">
                    {f.cves.map((c) => {
                      const intel = cveIntel[c];
                      return (
                        <Badge
                          key={c}
                          variant={intel?.in_cisa_kev ? "default" : "secondary"}
                          className={cn(
                            "font-mono text-[10px]",
                            intel?.in_cisa_kev && "bg-foreground text-background",
                          )}
                        >
                          {c}
                          {intel?.cvss ? ` · CVSS ${intel.cvss}` : ""}
                          {intel?.epss_pct != null ? ` · EPSS ${intel.epss_pct}%` : ""}
                          {intel?.in_cisa_kev ? " · CISA KEV" : ""}
                        </Badge>
                      );
                    })}
                  </div>
                )}
                {f.triage_note && <p className="text-[11px] text-muted-foreground">{f.triage_note}</p>}
              </div>
            ))
          )}
        </CardContent>
      </Card>

      {/* 5. Reusable Auth, OpenAPI / Postman & TestPolicy Bundles */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <CardTitle className="text-sm">Reusable Auth, OpenAPI / Postman & TestPolicy Bundles</CardTitle>
            <CardDescription className="text-xs">
              บันทึกข้อมูล Login / API Key / OpenAPI / Postman และ Exclude Paths ครั้งเดียว ใช้ซ้ำได้ทั้งใน Agent Chat (`/chat`) และ Pentest Missions (Workers)
            </CardDescription>
          </div>
          <Button size="sm" variant="outline" onClick={() => setShowNewBundle((v) => !v)}>
            <PlusIcon className="size-3.5" /> {showNewBundle ? "ปิดฟอร์ม" : "New Bundle"}
          </Button>
        </CardHeader>
        <CardContent className="grid gap-3">
          {showNewBundle && (
            <div className="grid gap-2.5 rounded-lg border bg-muted/30 p-3 text-xs">
              <div className="grid gap-2 sm:grid-cols-2">
                <Input placeholder="ชื่อ Bundle เช่น Staging API Admin" value={bName} onChange={(e) => setBName(e.target.value)} className="h-8 text-xs" />
                <Input placeholder="Target Pattern เช่น api.example.com" value={bPattern} onChange={(e) => setBPattern(e.target.value)} className="h-8 text-xs" />
              </div>
              <div className="grid gap-2 sm:grid-cols-3">
                <Select value={bAuthType} onValueChange={setBAuthType}>
                  <SelectTrigger className="h-8 text-xs"><SelectValue placeholder="Auth Type" /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="none">No Auth</SelectItem>
                    <SelectItem value="bearer_token">Bearer Token</SelectItem>
                    <SelectItem value="api_key">API Key Header</SelectItem>
                    <SelectItem value="cookie_session">Cookie Session</SelectItem>
                    <SelectItem value="login_sequence">Login Sequence</SelectItem>
                  </SelectContent>
                </Select>
                <Select value={bPolicy} onValueChange={setBPolicy}>
                  <SelectTrigger className="h-8 text-xs"><SelectValue placeholder="Test Policy" /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="standard">Standard Balanced</SelectItem>
                    <SelectItem value="fast_passive">Fast / Passive Only</SelectItem>
                    <SelectItem value="owasp_api_top10">OWASP API Top 10</SelectItem>
                    <SelectItem value="owasp_web_full">OWASP Web Full</SelectItem>
                    <SelectItem value="code_script_audit">Code & Script Audit</SelectItem>
                  </SelectContent>
                </Select>
                <Input placeholder="Rate Limit (RPS)" value={bRateLimit} onChange={(e) => setBRateLimit(e.target.value)} className="h-8 text-xs" />
              </div>

              {bAuthType !== "none" && (
                <Input
                  placeholder={
                    bAuthType === "login_sequence"
                      ? `API JSON หรือ Playwright Browser SSO: {"mode":"browser","login_url":"/login","steps":[{"action":"fill","selector":"#user","value":"..."},{"action":"click","selector":"button[type=submit]"}]}`
                      : "Authorization token / Cookie / API Key"
                  }
                  value={bAuthHeader}
                  onChange={(e) => setBAuthHeader(e.target.value)}
                  className="h-8 font-mono text-xs"
                />
              )}

              <div className="grid gap-2 sm:grid-cols-3">
                <div className="flex gap-1.5">
                  <Input placeholder="/workspace/profiles/openapi.json" value={bOpenAPI} onChange={(e) => setBOpenAPI(e.target.value)} className="h-8 font-mono text-xs" />
                  <input ref={openApiInputRef} type="file" accept=".json,.yaml,.yml" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) void uploadSpec("openapi", f); }} />
                  <Button size="sm" variant="outline" className="h-8 shrink-0" onClick={() => openApiInputRef.current?.click()}>
                    <UploadIcon className="size-3.5" /> OpenAPI
                  </Button>
                </div>
                <div className="flex gap-1.5">
                  <Input placeholder="/workspace/profiles/postman.json" value={bPostman} onChange={(e) => setBPostman(e.target.value)} className="h-8 font-mono text-xs" />
                  <input ref={postmanInputRef} type="file" accept=".json" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) void uploadSpec("postman", f); }} />
                  <Button size="sm" variant="outline" className="h-8 shrink-0" onClick={() => postmanInputRef.current?.click()}>
                    <UploadIcon className="size-3.5" /> Postman
                  </Button>
                </div>
                <div className="flex gap-1.5">
                  <Input placeholder="/workspace/profiles/explore.har หรือ urls.txt" value={bManualExplore} onChange={(e) => setBManualExplore(e.target.value)} className="h-8 font-mono text-xs" />
                  <input ref={manualExploreInputRef} type="file" accept=".har,.json,.txt" className="hidden" onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) void uploadSpec("manual_explore", f); }} />
                  <Button size="sm" variant="outline" className="h-8 shrink-0" onClick={() => manualExploreInputRef.current?.click()}>
                    <UploadIcon className="size-3.5" /> HAR/URLs
                  </Button>
                </div>
              </div>

              <Input placeholder="Exclude Paths คั่นด้วยลูกน้ำ เช่น /logout, /admin/delete, /billing/charge" value={bExcludes} onChange={(e) => setBExcludes(e.target.value)} className="h-8 font-mono text-xs" />
              <Textarea rows={2} placeholder="หมายเหตุ Policy / ขอบเขตเพิ่มเติม" value={bNotes} onChange={(e) => setBNotes(e.target.value)} className="text-xs" />
              <div className="flex justify-end">
                <Button size="sm" disabled={busy !== null} onClick={() => void saveNewBundle()}>
                  Save & Attach Bundle
                </Button>
              </div>
            </div>
          )}

          {bundles.length === 0 ? (
            <div className="rounded-md border border-dashed py-6 text-center text-muted-foreground text-xs">
              ยังไม่มี Scan Context Bundle — กด New Bundle เพื่อเก็บ Auth / OpenAPI / Postman ไว้ใช้ซ้ำ
            </div>
          ) : (
            <div className="grid gap-2">
              {bundles.map((b) => {
                const isAttached = profile?.bundle_id === b.id;
                return (
                  <div
                    key={b.id}
                    className={cn(
                      "flex flex-wrap items-center justify-between gap-2 rounded-lg border p-2.5 text-xs",
                      isAttached ? "border-foreground bg-muted/50" : "bg-card/50",
                    )}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-medium text-foreground">{b.name}</span>
                        <Badge variant="outline" className="font-mono text-[10px]">{b.auth_type}</Badge>
                        <Badge variant="secondary" className="font-mono text-[10px]">{b.test_policy} · {b.rate_limit_rps} rps</Badge>
                        {isAttached && <Badge className="bg-foreground text-background text-[10px]">Attached</Badge>}
                      </div>
                      <div className="mt-1 flex flex-wrap gap-2 font-mono text-[10px] text-muted-foreground">
                        {b.target_pattern && <span>target: {b.target_pattern}</span>}
                        {b.openapi_path && <span>openapi: {b.openapi_path.split("/").pop()}</span>}
                        {b.postman_path && <span>postman: {b.postman_path.split("/").pop()}</span>}
                        {b.manual_explore_path && <span>har/urls: {b.manual_explore_path.split("/").pop()}</span>}
                        {b.exclude_paths?.length > 0 && <span>exclude: {b.exclude_paths.join(", ")}</span>}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      {!isAttached && (
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-7 text-xs"
                          onClick={() =>
                            void runAction(`att-${b.id}`, async () => {
                              await api.enterpriseAttachBundle({ bundle_id: b.id, task_id: Number(taskId) || 0 });
                              toast.success(`ผูก Bundle "${b.name}" แล้ว`);
                            })
                          }
                        >
                          Attach
                        </Button>
                      )}
                      <Button
                        size="icon"
                        variant="ghost"
                        className="size-7 text-muted-foreground hover:text-foreground"
                        onClick={() =>
                          void runAction(`del-${b.id}`, async () => {
                            await api.enterpriseDeleteBundle(b.id);
                            toast.success(`ลบ Bundle "${b.name}" แล้ว`);
                          })
                        }
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 6. pgvector Semantic Playbook Memory */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <BrainIcon className="size-4" /> pgvector Semantic Playbook Memory
            </CardTitle>
            <CardDescription className="text-xs">
              หน่วยความจำเชิงความหมายบน PostgreSQL (pgvector + pg_trgm) ดึงเทคนิคเจาะและรูปแบบ CMS/Tech ที่เคยสำเร็จจากเคสเก่ามาฉีดให้ Cyber-Tiel อัตโนมัติ
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="secondary" className="font-mono text-xs">
              Indexed: {playbookTotal}
            </Badge>
            <Button
              size="sm"
              variant="outline"
              disabled={busy !== null}
              onClick={() =>
                void runAction("sync-pb", async () => {
                  const res = await api.enterpriseSyncPlaybooks(0);
                  await loadPentagiModules(pbQuery);
                  toast.success(`ซิงก์บทเรียนเข้า pgvector เพิ่ม ${res.synced} รายการ (รวม ${res.total_store})`);
                })
              }
            >
              {busy === "sync-pb" ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
              Sync History
            </Button>
            <Button size="sm" variant="outline" onClick={() => setShowNewPlaybook((v) => !v)}>
              <PlusIcon className="size-3.5" /> Add Playbook
            </Button>
          </div>
        </CardHeader>
        <CardContent className="grid gap-3">
          <div className="flex gap-2">
            <Input
              value={pbQuery}
              onChange={(e) => setPbQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void loadPentagiModules(pbQuery);
              }}
              placeholder="ค้นหา Playbook เชิงความหมาย เช่น Laravel, WordPress, custom PHP PHPSESSID, JWT, IDOR..."
              className="h-8 text-xs"
            />
            <Button size="sm" variant="outline" className="h-8" onClick={() => void loadPentagiModules(pbQuery)}>
              <SearchIcon className="size-3.5" /> Search
            </Button>
          </div>

          {showNewPlaybook && (
            <div className="grid gap-2 rounded-lg border bg-muted/20 p-3 text-xs">
              <div className="grid gap-2 sm:grid-cols-2">
                <Input placeholder="หัวข้อ Playbook เช่น Laravel XSRF + Route Bypass" value={pbTitle} onChange={(e) => setPbTitle(e.target.value)} className="h-8 text-xs" />
                <Input placeholder="Tech Tags คั่นด้วยลูกน้ำ เช่น laravel, php, waf" value={pbTags} onChange={(e) => setPbTags(e.target.value)} className="h-8 font-mono text-xs" />
              </div>
              <Textarea rows={3} placeholder="ขั้นตอน เทคนิค หรือ payload ที่พิสูจน์แล้วว่าได้ผล..." value={pbBody} onChange={(e) => setPbBody(e.target.value)} className="font-mono text-xs" />
              <div className="flex justify-end">
                <Button
                  size="sm"
                  disabled={busy !== null}
                  onClick={() =>
                    void runAction("save-pb", async () => {
                      if (!pbTitle.trim() || !pbBody.trim()) {
                        toast.error("กรุณากรอกหัวข้อและเนื้อหา Playbook");
                        return;
                      }
                      await api.enterpriseSavePlaybook({
                        title: pbTitle.trim(),
                        playbook_text: pbBody.trim(),
                        tech_tags: pbTags.split(",").map((x) => x.trim()).filter(Boolean),
                        task_id: Number(taskId) || 0,
                      });
                      setPbTitle("");
                      setPbTags("");
                      setPbBody("");
                      setShowNewPlaybook(false);
                      await loadPentagiModules(pbQuery);
                      toast.success("บันทึก Playbook ลง pgvector เรียบร้อย");
                    })
                  }
                >
                  Save to pgvector
                </Button>
              </div>
            </div>
          )}

          {playbooks.length === 0 ? (
            <div className="rounded-md border border-dashed py-6 text-center text-muted-foreground text-xs">
              ยังไม่มี Playbook ที่ตรงเงื่อนไข — กด Sync History เพื่อสกัดบทเรียนจาก Findings และ Recon Facts เดิมเข้า pgvector
            </div>
          ) : (
            <div className="grid gap-2">
              {playbooks.slice(0, 6).map((pb) => (
                <div key={pb.id} className="rounded-lg border bg-card/50 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium text-foreground">{pb.title}</span>
                      {pb.similarity != null && (
                        <Badge className="bg-foreground text-background font-mono text-[10px]">
                          {Math.round(pb.similarity * 100)}% match
                        </Badge>
                      )}
                      <Badge variant="outline" className="font-mono text-[10px]">{pb.source_kind}</Badge>
                      {(pb.tech_tags ?? []).map((t) => (
                        <Badge key={t} variant="secondary" className="font-mono text-[10px]">{t}</Badge>
                      ))}
                    </div>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-6 text-muted-foreground hover:text-foreground"
                      onClick={() =>
                        void runAction(`del-pb-${pb.id}`, async () => {
                          await api.enterpriseDeletePlaybook(pb.id);
                          await loadPentagiModules(pbQuery);
                          toast.success("ลบ Playbook แล้ว");
                        })
                      }
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                  <p className="mt-1.5 line-clamp-3 whitespace-pre-wrap font-mono text-[11px] text-muted-foreground leading-relaxed">
                    {pb.playbook_text}
                  </p>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 7. Isolated Per-Task Ephemeral Kali Sandbox */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <TerminalIcon className="size-4" /> Isolated Per-Task Kali Sandbox Worker
            </CardTitle>
            <CardDescription className="text-xs">
              คอนเทนเนอร์ Kali Linux ชั่วคราวแยกขาดเฉพาะ Task #{taskId} (จำกัด 2 CPU · 2 GiB RAM · ไม่มี docker.sock) สำหรับคอมไพล์ exploit หรือรันเครื่องมือเฉพาะกิจโดยไม่ทำให้ระบบหลักรก
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Badge
              variant={sandbox?.running ? "default" : "outline"}
              className={cn("font-mono text-xs uppercase", sandbox?.running ? "bg-foreground text-background" : "")}
            >
              {sandbox?.running ? `RUNNING · ${sandbox.container}` : "NOT SPAWNED"}
            </Badge>
            {!sandbox?.running ? (
              <Button
                size="sm"
                disabled={busy !== null}
                onClick={() =>
                  void runAction("spawn-sb", async () => {
                    await api.sandboxSpawn(taskId);
                    await loadPentagiModules(pbQuery);
                    toast.success(`เปิด Kali Sandbox แยกสำหรับ Task #${taskId} แล้ว`);
                  })
                }
              >
                {busy === "spawn-sb" ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
                Spawn Kali Sandbox
              </Button>
            ) : (
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null}
                onClick={() =>
                  void runAction("destroy-sb", async () => {
                    await api.sandboxDestroy(taskId, false);
                    setSbOutput("");
                    await loadPentagiModules(pbQuery);
                    toast.success("ทำลายคอนเทนเนอร์ชั่วคราวเรียบร้อย (คืนทรัพยากรทันที)");
                  })
                }
              >
                {busy === "destroy-sb" ? <Loader2Icon className="size-3.5 animate-spin" /> : <SquareIcon className="size-3.5" />}
                Destroy Sandbox
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent className="grid gap-3 text-xs">
          {sandbox && (
            <div className="flex flex-wrap gap-2 font-mono text-[11px] text-muted-foreground">
              <span>Image: {sandbox.image}</span>
              <span>· Limits: {sandbox.limits.cpus} CPU / {sandbox.limits.memory} RAM / {sandbox.limits.pids} PIDs</span>
              <span>· Scratch files (/sandbox): {sandbox.scratch_files}</span>
              <span>· Auto-Reap TTL: {sandbox.ttl_minutes}m</span>
            </div>
          )}
          <div className="flex gap-2">
            <Input
              value={sbCommand}
              onChange={(e) => setSbCommand(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && sbCommand.trim()) {
                  void runAction("exec-sb", async () => {
                    const res = await api.sandboxExec(taskId, sbCommand, 60);
                    setSbOutput(
                      `[exit=${res.exit_code ?? "?"} · ${res.duration_ms ?? 0}ms · ${res.container ?? ""}]\n` +
                      (res.stdout || "") +
                      (res.stderr ? `\n[stderr]\n${res.stderr}` : "") +
                      (res.error ? `\n[error] ${res.error}` : ""),
                    );
                    await loadPentagiModules(pbQuery);
                  });
                }
              }}
              placeholder="รันคำสั่งทดสอบใน Kali Sandbox เฉพาะกิจ เช่น uname -a; which nmap sqlmap ffuf gcc..."
              className="h-8 font-mono text-xs"
            />
            <Button
              size="sm"
              variant="outline"
              className="h-8"
              disabled={busy !== null || !sbCommand.trim()}
              onClick={() =>
                void runAction("exec-sb", async () => {
                  const res = await api.sandboxExec(taskId, sbCommand, 60);
                  setSbOutput(
                    `[exit=${res.exit_code ?? "?"} · ${res.duration_ms ?? 0}ms · ${res.container ?? ""}]\n` +
                    (res.stdout || "") +
                    (res.stderr ? `\n[stderr]\n${res.stderr}` : "") +
                    (res.error ? `\n[error] ${res.error}` : ""),
                  );
                  await loadPentagiModules(pbQuery);
                })
              }
            >
              {busy === "exec-sb" ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
              Exec
            </Button>
          </div>
          {sbOutput && (
            <pre className="max-h-52 overflow-auto whitespace-pre-wrap rounded-md border bg-muted/40 p-2.5 font-mono text-[11px] leading-relaxed">
              {sbOutput}
            </pre>
          )}
        </CardContent>
      </Card>

      {/* 8. Web Surface Pre-Filter: URL Pattern Dedup + JS Endpoint Mining */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <LayersIcon className="size-4" /> Web Surface Pre-Filter (URL Pattern Dedup + JS Endpoint Mining)
            </CardTitle>
            <CardDescription className="text-xs">
              ยุบ URL รูปแบบซ้ำ (เช่น <code>/products/1</code>, <code>/products/2</code> → <code>/products/&#123;int&#125;</code>) และสกัด API Endpoint จากไฟล์ JS ก่อนส่งให้ ARTEX สแกนจริง ช่วยลดงานซ้ำและประหยัด Token (เรียกผ่าน MCP <code>web_dedup_and_mine_js</code> ได้เช่นกัน)
            </CardDescription>
          </div>
          {dedupResult && (
            <Badge variant="default" className="bg-foreground text-background font-mono text-xs">
              {dedupResult.dedup.input_count} → {dedupResult.dedup.kept_count} URLs ({dedupResult.dedup.savings_percent}% saved) · {dedupResult.js_mining.mined_count} JS endpoints
            </Badge>
          )}
        </CardHeader>
        <CardContent className="grid gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              value={dedupTargetUrl}
              onChange={(e) => setDedupTargetUrl(e.target.value)}
              placeholder="Target Root URL (optional, เช่น https://target.example.com เพื่อดึง JS bundle อัตโนมัติ)"
              className="h-8 min-w-64 flex-1 font-mono text-xs"
            />
            <label className="flex items-center gap-2 text-xs text-muted-foreground">
              <Switch checked={dedupMineJs} onCheckedChange={setDedupMineJs} />
              Mine JS
            </label>
            <label className="flex items-center gap-2 text-xs text-muted-foreground">
              <Switch checked={dedupSpaHydration} onCheckedChange={setDedupSpaHydration} />
              SPA Hydration
            </label>
            <label className="flex items-center gap-2 text-xs text-muted-foreground">
              <Switch checked={dedupWayback} onCheckedChange={setDedupWayback} />
              Wayback Archive
            </label>
            <Button
              size="sm"
              className="h-8"
              disabled={busy !== null || (!dedupTargetUrl.trim() && !dedupUrlsInput.trim())}
              onClick={() =>
                void runAction("web-dedup", async () => {
                  const res = await api.webDedupMine({
                    task_id: Number(taskId) || 0,
                    target_url: dedupTargetUrl.trim() || undefined,
                    urls: dedupUrlsInput,
                    mine_js: dedupMineJs,
                    use_spa_hydration: dedupSpaHydration,
                    use_wayback: dedupWayback,
                    max_per_pattern: 1,
                  });
                  setDedupResult(res);
                  toast.success(
                    `Dedup สำเร็จ: เหลือ ${res.dedup.kept_count}/${res.dedup.input_count} URLs (ประหยัด ${res.dedup.savings_percent}%) · JS ${res.js_mining.mined_count} · Wayback ${res.js_mining.wayback_count ?? 0}`,
                  );
                })
              }
            >
              {busy === "web-dedup" ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
              Run Dedup & Mine JS
            </Button>
          </div>
          <Textarea
            rows={4}
            className="font-mono text-xs"
            placeholder={"วางรายการ URL ที่ Crawl มา (บรรทัดละ 1 URL) เช่น:\nhttps://app.example.com/products/101?ref=a\nhttps://app.example.com/products/102?ref=b\nhttps://app.example.com/api/v1/users/550e8400-e29b-41d4-a716-446655440000"}
            value={dedupUrlsInput}
            onChange={(e) => setDedupUrlsInput(e.target.value)}
          />
          {dedupResult && (
            <div className="grid gap-3 md:grid-cols-2">
              <div className="rounded-md border bg-muted/30 p-2.5">
                <div className="mb-1.5 font-medium text-foreground">
                  Unique Route Patterns ({dedupResult.dedup.unique_patterns})
                </div>
                <div className="max-h-48 space-y-1 overflow-auto font-mono text-[11px]">
                  {dedupResult.dedup.patterns.map((p) => (
                    <div key={p.pattern} className="flex items-center justify-between gap-2 rounded bg-background px-2 py-1">
                      <span className="truncate" title={p.representative}>{p.pattern}</span>
                      <Badge variant="outline" className="shrink-0 text-[10px]">×{p.count}</Badge>
                    </div>
                  ))}
                </div>
              </div>
              <div className="rounded-md border bg-muted/30 p-2.5">
                <div className="mb-1.5 font-medium text-foreground">
                  Mined JS Endpoints ({dedupResult.js_mining.mined_count}) · JS Scanned: {dedupResult.js_mining.js_files_scanned.length}
                </div>
                <div className="max-h-48 space-y-1 overflow-auto font-mono text-[11px]">
                  {dedupResult.js_mining.endpoints.length === 0 ? (
                    <div className="text-muted-foreground">ไม่พบ JS endpoint เพิ่มเติม (หรือยังไม่ได้ระบุ Target URL)</div>
                  ) : (
                    dedupResult.js_mining.endpoints.slice(0, 50).map((ep, idx) => (
                      <div key={`${ep.endpoint}-${idx}`} className="truncate rounded bg-background px-2 py-1" title={`from ${ep.source}`}>
                        {ep.endpoint}
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* 9. Adaptive FP-Learning Memory (Q-Learning Mistake Filter) */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheckIcon className="size-4" /> Adaptive FP-Learning Memory (Q-Learning Mistake Filter)
            </CardTitle>
            <CardDescription className="text-xs">
              เรียนรู้จากข้อผิดพลาดทุกครั้งที่คุณกดปรับ Finding เป็น <code>false_positive</code> / <code>noise</code> หรือ <code>confirmed</code> ด้วยอัลกอริทึม Q-Learning เพื่อนำไปหักคะแนนและคัดกรอง False Positive อัตโนมัติในงานถัดไป
            </CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Badge variant="outline" className="font-mono text-xs">
              Feedback: {fpMemory?.total_feedback ?? 0} (FP {fpMemory?.total_fp ?? 0} · TP {fpMemory?.total_tp ?? 0})
            </Badge>
            <Button
              size="sm"
              variant="outline"
              className="h-7 text-xs"
              disabled={busy !== null}
              onClick={() =>
                void runAction("auto-judge-gov", async () => {
                  const res = await api.autoJudgeTask(taskId, true, false);
                  await loadPentagiModules(pbQuery);
                  toast.success(
                    `Skeptical Anti-FP Gate ตรวจครบ ${res.total_findings} รายการ: Confirmed ${res.counts.confirmed} · Verify ${res.counts.needs_verification} · Likely FP ${res.counts.likely_false_positive}`,
                  );
                })
              }
            >
              {busy === "auto-judge-gov" ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
              Auto-Judge Task
            </Button>
          </div>
        </CardHeader>
        <CardContent className="grid gap-3 text-xs">
          {!fpMemory || (fpMemory.patterns.length === 0 && fpMemory.lessons.length === 0) ? (
            <div className="rounded-md border border-dashed py-5 text-center text-muted-foreground">
              ยังไม่มีประวัติ FP Q-Learning — เมื่อคุณมาร์ก Finding ว่าเป็น <code>false_positive</code> หรือ <code>confirmed</code> ในแท็บ Findings ระบบจะจดจำรูปแบบความผิดพลาดไว้ที่นี่โดยอัตโนมัติ
            </div>
          ) : (
            <div className="grid gap-3 md:grid-cols-2">
              <div className="rounded-md border bg-muted/30 p-2.5">
                <div className="mb-1.5 font-medium text-foreground">
                  Learned FP Risk Q-Table ({fpMemory.pattern_count} patterns · α={fpMemory.alpha})
                </div>
                <div className="max-h-48 space-y-1 overflow-auto font-mono text-[11px]">
                  {fpMemory.patterns.slice(0, 15).map((p) => (
                    <div key={p.key} className="flex items-center justify-between gap-2 rounded bg-background px-2 py-1">
                      <span className="truncate" title={p.key}>{p.key}</span>
                      <div className="flex shrink-0 items-center gap-1">
                        <Badge variant={p.q_fp >= 0.65 ? "destructive" : "outline"} className="text-[10px]">
                          Q={p.q_fp.toFixed(2)}
                        </Badge>
                        <span className="text-[10px] text-muted-foreground">
                          FP:{p.fp_count}/TP:{p.tp_count}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
              <div className="rounded-md border bg-muted/30 p-2.5">
                <div className="mb-1.5 font-medium text-foreground">
                  Recent Learned Mistake Lessons ({fpMemory.lessons.length})
                </div>
                <div className="max-h-48 space-y-1.5 overflow-auto text-[11px]">
                  {fpMemory.lessons.slice(0, 10).map((ls, idx) => (
                    <div key={`${ls.ts}-${idx}`} className="rounded bg-background p-2">
                      <div className="flex items-center gap-1.5">
                        <Badge variant={ls.label === "false_positive" ? "destructive" : "default"} className="font-mono text-[10px]">
                          {ls.label}
                        </Badge>
                        <Badge variant="outline" className="font-mono text-[10px]">{ls.vuln_class}</Badge>
                        {ls.domain && <span className="font-mono text-[10px] text-muted-foreground">{ls.domain}</span>}
                      </div>
                      <p className="mt-1 text-muted-foreground leading-snug">{ls.lesson_th}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* 10. AntiFox-Merged: Project Docs (PDF/DOCX/YAML) + 2-Tier Knowledge RAG & Per-Task Egress Proxy */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <BrainIcon className="size-4" /> Project Docs & 2-Tier Knowledge Base RAG + Per-Task Egress Proxy
            </CardTitle>
            <CardDescription className="text-xs">
              อัปโหลดเอกสารโครงการ (ใบอนุญาต, Scope, RoE, กติกา, คู่มือ — รองรับ PDF/DOCX/MD/TXT/CSV/JSON/YAML) เพื่อฉีดเข้า System Prompt + ค้นหาผ่าน <code>pgvector</code> RAG (MCP <code>search_project_knowledge</code>) และเลือกเส้นทาง Egress Proxy เฉพาะ Task นี้
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Select value={egressMode} onValueChange={(v) => setEgressMode(v as "global_proxy" | "direct")}>
              <SelectTrigger className="h-8 w-40 text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="global_proxy">Egress: Global Proxy</SelectItem>
                <SelectItem value="direct">Egress: Direct</SelectItem>
              </SelectContent>
            </Select>
            <Input
              value={egressCustomProxy}
              onChange={(e) => setEgressCustomProxy(e.target.value)}
              placeholder={globalProxyInfo ? `Global: ${globalProxyInfo}` : "Custom proxy (optional)"}
              className="h-8 w-52 font-mono text-xs"
            />
            <Button
              size="sm"
              variant="outline"
              className="h-8 text-xs"
              disabled={busy !== null}
              onClick={() =>
                void runAction("save-egress", async () => {
                  await api.setTaskEgressPolicy(taskId, egressMode, egressCustomProxy.trim());
                  toast.success(`บันทึกเส้นทาง Egress ของ Task #${taskId} เป็น ${egressMode} แล้ว`);
                })
              }
            >
              Save Egress
            </Button>
          </div>
        </CardHeader>
        <CardContent className="grid gap-3 text-xs">
          <div className="grid gap-2 sm:grid-cols-[1fr_130px_120px_auto]">
            <Input
              value={kbTitle}
              onChange={(e) => setKbTitle(e.target.value)}
              placeholder="ชื่อเอกสาร เช่น ใบอนุญาต Pentest / Scope & RoE / API Spec"
              className="h-8 text-xs"
            />
            <Select value={kbKind} onValueChange={setKbKind}>
              <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="scope">Scope / RoE</SelectItem>
                <SelectItem value="authorization">Authorization</SelectItem>
                <SelectItem value="credentials">Credentials</SelectItem>
                <SelectItem value="architecture">Architecture</SelectItem>
                <SelectItem value="reference">Reference</SelectItem>
              </SelectContent>
            </Select>
            <Select value={kbScope} onValueChange={(v) => setKbScope(v as "task" | "global")}>
              <SelectTrigger className="h-8 text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="task">Task #{taskId}</SelectItem>
                <SelectItem value="global">Global KB</SelectItem>
              </SelectContent>
            </Select>
            <div className="flex items-center gap-1.5">
              <input
                ref={docUploadRef}
                type="file"
                accept=".pdf,.docx,.md,.txt,.csv,.json,.yaml,.yml"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (!file) return;
                  const reader = new FileReader();
                  reader.onload = () => {
                    const b64 = String(reader.result || "");
                    void runAction("upload-kb-file", async () => {
                      const res = await api.uploadKnowledgeDoc({
                        task_id: kbScope === "task" ? Number(taskId) || 0 : 0,
                        title: kbTitle.trim() || file.name,
                        filename: file.name,
                        doc_kind: kbKind,
                        content_b64: b64,
                        inject_system_prompt: true,
                      });
                      setKbTitle("");
                      await loadPentagiModules(pbQuery);
                      toast.success(`อัปโหลดและทำดัชนี ${res.doc.title} (${res.doc.chunk_count} chunks) เข้า pgvector แล้ว`);
                    });
                  };
                  reader.readAsDataURL(file);
                  e.target.value = "";
                }}
              />
              <Button size="sm" variant="outline" className="h-8 text-xs" disabled={busy !== null} onClick={() => docUploadRef.current?.click()}>
                <UploadIcon className="size-3.5" /> PDF/DOCX/YAML
              </Button>
              <Button
                size="sm"
                className="h-8 text-xs"
                disabled={busy !== null || !kbContent.trim()}
                onClick={() =>
                  void runAction("save-kb-text", async () => {
                    const res = await api.uploadKnowledgeDoc({
                      task_id: kbScope === "task" ? Number(taskId) || 0 : 0,
                      title: kbTitle.trim() || "Project Scope Note",
                      doc_kind: kbKind,
                      content: kbContent.trim(),
                      inject_system_prompt: true,
                    });
                    setKbTitle("");
                    setKbContent("");
                    await loadPentagiModules(pbQuery);
                    toast.success(`บันทึกเอกสาร ${res.doc.title} (${res.doc.chunk_count} chunks) แล้ว`);
                  })
                }
              >
                <PlusIcon className="size-3.5" /> Add Note
              </Button>
            </div>
          </div>

          <Textarea
            rows={2}
            value={kbContent}
            onChange={(e) => setKbContent(e.target.value)}
            placeholder="หรือวางข้อความ Scope / กติกา / โดเมนที่ห้ามแตะ / เงื่อนไขพิเศษ เพื่อฉีดให้ AI อ่านทุกครั้ง..."
            className="font-mono text-xs"
          />

          <div className="flex items-center gap-2">
            <Input
              value={kbQuery}
              onChange={(e) => setKbQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && kbQuery.trim()) {
                  void api.searchKnowledge(kbQuery.trim(), taskId, 5).then((r) => setKbHits(r.hits ?? []));
                }
              }}
              placeholder="ทดสอบค้นหา Semantic RAG ใน Project Docs + Global KB..."
              className="h-8 text-xs"
            />
            <Button
              size="sm"
              variant="outline"
              className="h-8 text-xs"
              disabled={!kbQuery.trim()}
              onClick={() => void api.searchKnowledge(kbQuery.trim(), taskId, 5).then((r) => setKbHits(r.hits ?? []))}
            >
              <SearchIcon className="size-3.5" /> RAG Search
            </Button>
          </div>

          {kbHits.length > 0 && (
            <div className="grid gap-1.5 rounded-md border bg-muted/30 p-2.5">
              <div className="font-medium text-foreground">RAG Search Results ({kbHits.length})</div>
              {kbHits.map((h) => (
                <div key={h.chunk_id} className="rounded bg-background p-2">
                  <div className="flex items-center gap-1.5">
                    <Badge variant="default" className="font-mono text-[10px]">{Math.round(h.similarity * 100)}%</Badge>
                    <Badge variant="outline" className="font-mono text-[10px]">{h.scope}</Badge>
                    <span className="font-medium">{h.title}</span>
                  </div>
                  <p className="mt-1 line-clamp-3 font-mono text-[11px] text-muted-foreground">{h.content}</p>
                </div>
              ))}
            </div>
          )}

          {kbDocs.length > 0 && (
            <div className="grid gap-1.5">
              {kbDocs.map((d) => (
                <div key={d.id} className="flex items-start justify-between gap-2 rounded-md border bg-card/50 p-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium text-foreground">{d.title}</span>
                      <Badge variant={d.scope === "task" ? "default" : "secondary"} className="font-mono text-[10px] uppercase">{d.scope}</Badge>
                      <Badge variant="outline" className="font-mono text-[10px]">{d.doc_kind}</Badge>
                      <Badge variant="outline" className="font-mono text-[10px]">{d.chunk_count} chunks</Badge>
                    </div>
                    <p className="mt-1 line-clamp-2 text-[11px] text-muted-foreground">{d.content_preview}</p>
                  </div>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-6 shrink-0 text-muted-foreground hover:text-destructive"
                    onClick={() =>
                      void runAction(`del-kb-${d.id}`, async () => {
                        await api.deleteKnowledgeDoc(d.id);
                        await loadPentagiModules(pbQuery);
                        toast.success("ลบเอกสารออกจาก Knowledge Base แล้ว");
                      })
                    }
                  >
                    <Trash2Icon className="size-3.5" />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
