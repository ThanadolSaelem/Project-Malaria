"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CopyIcon,
  DownloadIcon,
  FileTextIcon,
  LayersIcon,
  Loader2Icon,
  RefreshCwIcon,
  ShieldCheckIcon,
  SparklesIcon,
  StarIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { api } from "@/lib/api";
import { cn, copyText } from "@/lib/utils";

interface TemplateSectionSummary {
  id: string;
  title: string;
  subsections: string[];
  table_headers: string[][];
  placeholders: string[];
}

interface ReportTemplateInfo {
  id: string;
  name: string;
  description: string;
  format: "docx" | "md";
  builtin: boolean;
  is_default: boolean;
  created_at: string;
  section_count: number;
  subsection_count: number;
  table_count: number;
  placeholder_count: number;
  sections: TemplateSectionSummary[];
}

interface GeneratedReportMeta {
  id: string;
  task_id: number;
  title: string;
  template_id: string;
  template_name: string;
  model: string;
  created_at: string;
  download_docx_url: string;
  download_md_url: string;
  warnings?: string[];
  stats?: {
    sections: number;
    subsections: number;
    tables: number;
    blocks: number;
    chars: number;
    gate_repairs: number;
    docx_size_bytes: number;
    md_size_bytes: number;
  };
}

interface ReportJobState {
  job_id: string;
  status: "queued" | "running" | "completed" | "failed";
  stage: string;
  model?: string;
  created_at?: string;
  updated_at?: string;
  completed_sections: number;
  total_sections: number;
  error?: string;
  report?: GeneratedReportMeta;
}

interface LinkedAssetRef {
  id: number;
  type: string;
  label: string;
  domain?: string;
  url?: string;
  ip?: string;
  port?: number | null;
}

interface SourceEvidenceRef {
  kind: "finding" | "fact";
  id?: number | string;
  title: string;
  excerpt: string;
}

interface CveIntelEntry {
  cve: string;
  cvss?: number | null;
  cvss_severity?: string;
  vector?: string;
  published?: string;
  epss_pct?: number | null;
  in_cisa_kev?: boolean;
  cwe?: string;
  mitre_techniques?: string[];
  summary?: string;
  thai_summary?: string;
  has_ai_summary?: boolean;
  vex_status?: string;
  risk_priority?: string;
  confirmation_status?: "confirmed" | "candidate";
  backport_suspected?: boolean;
  verification_note?: string;
  matched_software?: string[];
  affected_assets?: LinkedAssetRef[];
  affected_paths?: string[];
  source_refs?: SourceEvidenceRef[];
  reproduce_steps?: string;
}

interface FilteredCveEntry {
  cve: string;
  software?: string;
  reason: string;
  vex_dismissed?: boolean;
  cvss?: number | null;
  summary?: string;
}

type ReportDossierFilter = "assets" | "findings" | "fixgroups" | "cves" | "kev" | "cwes" | "owasp" | "mitre" | "facts";

type EnterpriseOverviewData = Awaited<ReturnType<typeof api.enterpriseTaskOverview>>;

const TRIAGE_OPTIONS = ["new", "open", "in_progress", "noise", "fixed", "reopened"] as const;
const VEX_OPTIONS = [
  { value: "none", label: "— VEX —" },
  { value: "affected", label: "Affected" },
  { value: "not_affected", label: "Not Affected" },
  { value: "fixed", label: "Fixed" },
  { value: "under_investigation", label: "Investigating" },
] as const;

interface DossierCatalogItem {
  key: string;
  label: string;
  meta: string;
  related: string[];
}

interface FindingStandardEntry {
  finding_id?: number | string;
  title: string;
  severity: string;
  vulnclass: string;
  summary?: string;
  verification_status?: string;
  fix_group_subject?: string;
  cves: string[];
  cve_source: string;
  matched_software: string[];
  cwes: string[];
  owasp: string;
  mitre_attack: string[];
  affected_assets?: LinkedAssetRef[];
  affected_paths?: string[];
  evidence_excerpt?: string;
  http_traffic_excerpt?: string;
  reproduce_steps?: string;
}

interface ReconFactEntry {
  id?: number | string;
  origin?: string;
  source?: string;
  headline: string;
  detail: string;
  assets: LinkedAssetRef[];
  paths: string[];
}

interface TaskStandardsMapping {
  ok: boolean;
  task_id: number;
  task_title?: string;
  task_target?: string;
  assessment_mode?: "attacker_infra" | "webapp" | "own_asset" | string;
  active_finding_count: number;
  suppressed_noise_count?: number;
  cve_count: number;
  confirmed_cve_count?: number;
  candidate_cve_count?: number;
  filtered_cve_count?: number;
  filtered_cves?: FilteredCveEntry[];
  kev_count: number;
  cwe_count: number;
  owasp_count: number;
  mitre_count: number;
  cwes: string[];
  owasp_categories: string[];
  mitre_techniques: string[];
  asset_counts?: {
    total: number;
    root_domains: number;
    subdomains: number;
    services: number;
    endpoints: number;
  };
  quality_gate?: {
    gate_status: string;
    exit_code: string;
    exit_reason: string;
  } | null;
  software_cves: { software: string; cves: string[] }[];
  cve_intel: CveIntelEntry[];
  findings: FindingStandardEntry[];
  recon_facts?: ReconFactEntry[];
}

async function reportStudioApi<T = Record<string, unknown>>(
  path: string,
  options?: { method?: "GET" | "POST"; body?: unknown },
): Promise<T> {
  const res = await fetch(`/model-studio-api/reports${path}`, {
    method: options?.method ?? "GET",
    headers: options?.body ? { "Content-Type": "application/json" } : undefined,
    body: options?.body ? JSON.stringify(options.body) : undefined,
    cache: "no-store",
  });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error(text || `HTTP ${res.status}`);
  }
  if (!res.ok) {
    const errObj = data as { error?: string; message?: string };
    throw new Error(errObj.error || errObj.message || `HTTP ${res.status}`);
  }
  return data as T;
}

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const res = String(reader.result || "");
      const comma = res.indexOf(",");
      resolve(comma >= 0 ? res.slice(comma + 1) : res);
    };
    reader.onerror = () => reject(new Error("อ่านไฟล์ไม่สำเร็จ"));
    reader.readAsDataURL(file);
  });
}

function fmtKb(bytes?: number): string {
  if (!bytes || bytes <= 0) return "";
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

interface ReportModelOption {
  alias: string;
  label: string;
  group: "profile" | "cloud" | "local";
  ready: boolean;
  is_default?: boolean;
  meta: string;
}

export function ReportTab({ taskId }: { taskId: string }) {
  const [templates, setTemplates] = React.useState<ReportTemplateInfo[]>([]);
  const [selectedTemplateId, setSelectedTemplateId] = React.useState<string>("");
  const [expandedTemplateId, setExpandedTemplateId] = React.useState<string | null>(null);
  const [uploadingTpl, setUploadingTpl] = React.useState(false);

  const [modelOptions, setModelOptions] = React.useState<ReportModelOption[]>([]);
  const [modelAlias, setModelAlias] = React.useState<string>(() => {
    if (typeof window !== "undefined") {
      return window.localStorage.getItem("malaria_report_model_alias") || "";
    }
    return "";
  });
  const modelInitializedRef = React.useRef(false);
  const [cancellingJob, setCancellingJob] = React.useState(false);

  const handleSelectModel = React.useCallback((nextModel: string) => {
    setModelAlias(nextModel);
    modelInitializedRef.current = true;
    try {
      window.localStorage.setItem("malaria_report_model_alias", nextModel);
    } catch {
      /* ignore storage errors */
    }
  }, []);
  const [extraNotes, setExtraNotes] = React.useState<string>("");
  const [assessmentMode, setAssessmentMode] = React.useState<"auto" | "attacker_infra" | "webapp" | "own_asset">("auto");
  const [thinkingMode, setThinkingMode] = React.useState<"low" | "model_default" | "off">(() => {
    if (typeof window === "undefined") return "low";
    try {
      const saved = window.localStorage.getItem("malaria.reportStudio.thinkingMode");
      if (saved === "low" || saved === "model_default" || saved === "off") return saved;
    } catch {
      /* ignore storage errors */
    }
    return "low";
  });
  const handleThinkingModeChange = React.useCallback((v: "low" | "model_default" | "off") => {
    setThinkingMode(v);
    try {
      window.localStorage.setItem("malaria.reportStudio.thinkingMode", v);
    } catch {
      /* ignore storage errors */
    }
  }, []);
  const [activeJob, setActiveJob] = React.useState<ReportJobState | null>(null);

  const [generatedReports, setGeneratedReports] = React.useState<GeneratedReportMeta[]>([]);
  const [selectedReportId, setSelectedReportId] = React.useState<string>("");
  const [previewMarkdown, setPreviewMarkdown] = React.useState<string>("");
  const [legacyReport, setLegacyReport] = React.useState<string>("");
  const [mappingData, setMappingData] = React.useState<TaskStandardsMapping | null>(null);
  const [enterpriseData, setEnterpriseData] = React.useState<EnterpriseOverviewData | null>(null);
  const [showNoiseFindings, setShowNoiseFindings] = React.useState(false);
  const [triageBusyKey, setTriageBusyKey] = React.useState<string | null>(null);
  const [correlating, setCorrelating] = React.useState(false);
  const [refreshingMapping, setRefreshingMapping] = React.useState(false);
  const [expandedCves, setExpandedCves] = React.useState<Record<string, boolean>>({});
  const [cveFilter, setCveFilter] = React.useState<"all" | "confirmed" | "candidate" | "filtered">("all");
  const [dossierFilter, setDossierFilter] = React.useState<ReportDossierFilter>("findings");
  const [expandedCatalogItems, setExpandedCatalogItems] = React.useState<Record<string, boolean>>({});
  const [dismissingCve, setDismissingCve] = React.useState<string | null>(null);
  const [expandedFindings, setExpandedFindings] = React.useState<Record<string, boolean>>({});
  const [expandedFacts, setExpandedFacts] = React.useState<Record<string, boolean>>({});
  const [aiSummaries, setAiSummaries] = React.useState<Record<string, string>>({});
  const [summarizingKey, setSummarizingKey] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);

  const tplInputRef = React.useRef<HTMLInputElement>(null);

  function toggleExpand(setter: React.Dispatch<React.SetStateAction<Record<string, boolean>>>, key: string) {
    setter((prev) => ({ ...prev, [key]: !prev[key] }));
  }

  async function requestAiSummary(kind: "cve" | "finding", id: string, contextText: string) {
    const stateKey = `${kind}:${id}`;
    setSummarizingKey(stateKey);
    try {
      const res = await reportStudioApi<{ ok: boolean; thai_summary_ai: string }>("/summarize-item", {
        method: "POST",
        body: { kind, id, context: contextText },
      });
      if (res.thai_summary_ai) {
        setAiSummaries((prev) => ({ ...prev, [stateKey]: res.thai_summary_ai }));
        toast.success(`สรุปคำอธิบายเชิงลึกสำหรับ ${id} เรียบร้อย`);
      }
    } catch (e) {
      toast.error("เรียก Summarizer ไม่สำเร็จ: " + (e as Error).message);
    } finally {
      setSummarizingKey(null);
    }
  }

  const loadMapping = React.useCallback(async (showSpinner = false) => {
    if (showSpinner) setRefreshingMapping(true);
    try {
      const [mRes, ovRes] = await Promise.all([
        reportStudioApi<TaskStandardsMapping>(
          `/mapping?task_id=${encodeURIComponent(taskId)}${showSpinner ? "&refresh=1" : ""}`,
        ).catch(() => null),
        api.enterpriseTaskOverview(taskId).catch(() => null),
      ]);
      if (mRes?.ok) setMappingData(mRes);
      if (ovRes?.ok) setEnterpriseData(ovRes);
    } finally {
      if (showSpinner) setRefreshingMapping(false);
    }
  }, [taskId]);

  async function handleRunCorrelation() {
    setCorrelating(true);
    try {
      await api.enterpriseCorrelateTask(taskId);
      toast.success("รัน Cross-Run Correlation และจัดกลุ่ม FixGroups เรียบร้อย");
      await loadMapping(true);
    } catch (e) {
      toast.error("รัน Correlation ไม่สำเร็จ: " + (e as Error).message);
    } finally {
      setCorrelating(false);
    }
  }

  async function handleFindingLifecycleUpdate(
    findingId: number,
    patch: { triage_status?: string; vex_status?: string },
    successMsg: string,
  ) {
    const key = `${findingId}:${patch.triage_status ?? patch.vex_status ?? "upd"}`;
    setTriageBusyKey(key);
    try {
      await api.enterpriseTriageFinding(findingId, patch);
      toast.success(successMsg);
      await loadMapping(true);
    } catch (e) {
      toast.error("อัปเดตสถานะ Finding ไม่สำเร็จ: " + (e as Error).message);
    } finally {
      setTriageBusyKey(null);
    }
  }

  async function handleDismissCve(cve: string, action: "dismiss" | "restore") {
    setDismissingCve(cve);
    try {
      await reportStudioApi<{ ok: boolean }>("/cve/dismiss", {
        method: "POST",
        body: {
          task_id: taskId,
          cve,
          action,
          reason: "Operator marked as False Positive / Not Affected",
        },
      });
      toast.success(action === "dismiss" ? `คัดกรอง ${cve} เป็น False Positive แล้ว` : `กู้คืน ${cve} กลับมาในรายการแล้ว`);
      await loadMapping(true);
    } catch (e) {
      toast.error("อัปเดตสถานะ CVE ไม่สำเร็จ: " + (e as Error).message);
    } finally {
      setDismissingCve(null);
    }
  }

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [tplRes, listRes, jobsRes, mapRes, ovRes, legacyTxt, reportModelsRes] = await Promise.all([
        reportStudioApi<{ ok: boolean; templates: ReportTemplateInfo[] }>("/templates").catch(() => ({
          ok: false,
          templates: [],
        })),
        reportStudioApi<{ ok: boolean; reports: GeneratedReportMeta[] }>(
          `/list?task_id=${encodeURIComponent(taskId)}`,
        ).catch(() => ({ ok: false, reports: [] })),
        reportStudioApi<{ ok: boolean; jobs: ReportJobState[]; active_job?: ReportJobState | null }>(
          `/jobs?task_id=${encodeURIComponent(taskId)}`,
        ).catch(() => ({ ok: false, jobs: [], active_job: null })),
        reportStudioApi<TaskStandardsMapping>(
          `/mapping?task_id=${encodeURIComponent(taskId)}`,
        ).catch(() => null),
        api.enterpriseTaskOverview(taskId).catch(() => null),
        api.report(taskId).catch(() => ""),
        reportStudioApi<{ ok: boolean; models?: ReportModelOption[] }>("/models").catch(() => ({
          ok: false,
          models: [],
        })),
      ]);

      const opts = Array.isArray(reportModelsRes?.models) ? reportModelsRes.models : [];
      if (opts.length > 0) {
        setModelOptions(opts);
        if (!modelInitializedRef.current) {
          modelInitializedRef.current = true;
          const activeModel = jobsRes.active_job?.model ? String(jobsRes.active_job.model) : "";
          const savedModel =
            typeof window !== "undefined"
              ? window.localStorage.getItem("malaria_report_model_alias") || ""
              : "";
          if (activeModel && opts.some((o) => o.alias === activeModel && o.ready)) {
            setModelAlias(activeModel);
          } else if (savedModel && opts.some((o) => o.alias === savedModel && o.ready)) {
            setModelAlias(savedModel);
          } else {
            const preferred =
              opts.find((o) => o.is_default && o.ready) ??
              opts.find((o) => o.group === "profile" && o.ready) ??
              opts.find((o) => o.group === "local" && o.ready) ??
              opts.find((o) => o.group === "cloud" && o.ready) ??
              opts[0];
            if (preferred) setModelAlias(preferred.alias);
          }
        }
      }

      if (mapRes?.ok) {
        setMappingData(mapRes);
      }
      if (ovRes?.ok) {
        setEnterpriseData(ovRes);
      }

      // Automatically re-attach to any in-flight backend report job when returning to this tab or refreshing!
      // Also surface the latest failed job (if newer than any completed report) so errors never vanish silently.
      const latestJob = (jobsRes.jobs ?? [])[0] ?? null;
      const latestReportTime = (listRes.reports ?? [])[0]?.created_at || "";
      if (jobsRes.active_job) {
        setActiveJob(jobsRes.active_job);
        if (jobsRes.active_job.model) {
          setModelAlias(jobsRes.active_job.model);
        }
      } else if (
        latestJob &&
        latestJob.status === "failed" &&
        latestJob.error !== "cancelled_by_user" &&
        latestJob.error !== "interrupted_by_restart" &&
        (!latestReportTime || String(latestJob.updated_at || latestJob.created_at || "") > latestReportTime)
      ) {
        setActiveJob(latestJob);
      }

      const tpls = tplRes.templates ?? [];
      setTemplates(tpls);
      setSelectedTemplateId((prev) => {
        if (prev && tpls.some((t) => t.id === prev)) return prev;
        return (tpls.find((t) => t.is_default) ?? tpls[0])?.id ?? "";
      });

      const rpts = listRes.reports ?? [];
      setGeneratedReports(rpts);
      setLegacyReport(legacyTxt || "");

      if (rpts.length > 0) {
        const chosenId = rpts[0].id;
        setSelectedReportId(chosenId);
        const contentRes = await reportStudioApi<{ ok: boolean; markdown?: string }>(
          `/content?id=${encodeURIComponent(chosenId)}`,
        ).catch(() => ({ ok: false, markdown: "" }));
        setPreviewMarkdown(contentRes.markdown || "");
      } else {
        setSelectedReportId("");
        setPreviewMarkdown(legacyTxt || "");
      }
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function selectReportVersion(reportId: string) {
    setSelectedReportId(reportId);
    if (reportId === "__legacy__") {
      setPreviewMarkdown(legacyReport);
      return;
    }
    try {
      const res = await reportStudioApi<{ ok: boolean; markdown?: string }>(
        `/content?id=${encodeURIComponent(reportId)}`,
      );
      setPreviewMarkdown(res.markdown || "");
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleUploadTemplate(files: File[]) {
    const file = files[0];
    if (!file) return;
    setUploadingTpl(true);
    try {
      const b64 = await readFileAsBase64(file);
      const baseName = file.name.replace(/\.(docx|md|markdown)$/i, "");
      const res = await reportStudioApi<{
        ok: boolean;
        template_id: string;
        templates: ReportTemplateInfo[];
      }>("/templates/upload", {
        method: "POST",
        body: {
          name: baseName,
          filename: file.name,
          content_base64: b64,
          set_default: true,
        },
      });
      setTemplates(res.templates ?? []);
      setSelectedTemplateId(res.template_id);
      setExpandedTemplateId(res.template_id);
      toast.success(`อัปโหลดและสกัดโครงสร้างแม่แบบ "${file.name}" สำเร็จ`);
    } catch (e) {
      toast.error("อัปโหลดแม่แบบไม่สำเร็จ: " + (e as Error).message);
    } finally {
      setUploadingTpl(false);
    }
  }

  async function handleSetDefault(id: string) {
    try {
      const res = await reportStudioApi<{ ok: boolean; templates: ReportTemplateInfo[] }>("/templates/default", {
        method: "POST",
        body: { id },
      });
      setTemplates(res.templates ?? []);
      setSelectedTemplateId(id);
      toast.success("ตั้งเป็นแม่แบบเริ่มต้นแล้ว");
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleDeleteTemplate(tpl: ReportTemplateInfo) {
    try {
      const res = await reportStudioApi<{ ok: boolean; templates: ReportTemplateInfo[] }>("/templates/delete", {
        method: "POST",
        body: { id: tpl.id },
      });
      const next = res.templates ?? [];
      setTemplates(next);
      if (selectedTemplateId === tpl.id) {
        setSelectedTemplateId((next.find((t) => t.is_default) ?? next[0])?.id ?? "");
      }
      toast.success(`ลบแม่แบบ "${tpl.name}" แล้ว`);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function handleGenerateReport() {
    if (!selectedTemplateId) {
      toast.error("กรุณาเลือกแม่แบบรายงานก่อน");
      return;
    }
    try {
      const startRes = await reportStudioApi<{ ok: boolean; job_id: string; job: ReportJobState }>("/generate", {
        method: "POST",
        body: {
          task_id: Number(taskId) || 0,
          template_id: selectedTemplateId,
          model: modelAlias,
          extra_notes: extraNotes.trim(),
          assessment_mode: assessmentMode === "auto" ? "" : assessmentMode,
          thinking_mode: thinkingMode,
          wait: false,
        },
      });
      setActiveJob(startRes.job);
    } catch (e) {
      toast.error("เริ่มสร้างรายงานไม่สำเร็จ: " + (e as Error).message);
    }
  }

  async function handleCancelReport() {
    if (!activeJob) return;
    setCancellingJob(true);
    try {
      await reportStudioApi<{ ok: boolean }>("/cancel", {
        method: "POST",
        body: { job_id: activeJob.job_id, task_id: Number(taskId) || 0 },
      });
      setActiveJob((prev) =>
        prev ? { ...prev, status: "failed", stage: "ยกเลิกการสร้างรายงานแล้ว", error: "cancelled_by_user" } : null,
      );
      toast.info("ยกเลิกการสร้างรายงานเรียบร้อยแล้ว");
    } catch (e) {
      toast.error("ยกเลิกไม่สำเร็จ: " + (e as Error).message);
    } finally {
      setCancellingJob(false);
    }
  }

  // Poll active background report job
  React.useEffect(() => {
    if (!activeJob || activeJob.status === "completed" || activeJob.status === "failed") return;
    const timer = window.setInterval(async () => {
      try {
        const res = await reportStudioApi<{ ok: boolean; job: ReportJobState }>(
          `/job?job_id=${encodeURIComponent(activeJob.job_id)}`,
        );
        setActiveJob(res.job);
        if (res.job.status === "completed" && res.job.report) {
          toast.success("สร้างรายงานเชิงลึกครบทุกหัวข้อพร้อมดาวน์โหลดแล้ว");
          await loadAll();
          await selectReportVersion(res.job.report.id);
        } else if (res.job.status === "failed") {
          toast.error("สร้างรายงานไม่สำเร็จ: " + (res.job.error || res.job.stage));
        }
      } catch {
        /* retry next poll */
      }
    }, 2000);
    return () => window.clearInterval(timer);
  }, [activeJob, loadAll]);

  async function copy() {
    if (!previewMarkdown) return;
    const ok = await copyText(previewMarkdown);
    if (ok) {
      setCopied(true);
      toast.success("คัดลอกเนื้อหา Markdown แล้ว");
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error("คัดลอกไม่สำเร็จ");
    }
  }

  const activeMeta = generatedReports.find((r) => r.id === selectedReportId) ?? null;
  const isGenerating = activeJob !== null && (activeJob.status === "queued" || activeJob.status === "running");
  const selectedModelReady = modelOptions.find((m) => m.alias === modelAlias)?.ready ?? false;
  const linkedAssets = React.useMemo(() => {
    if (!mappingData) return [];
    const byId = new Map<number, LinkedAssetRef>();
    [
      ...mappingData.cve_intel.flatMap((c) => c.affected_assets ?? []),
      ...mappingData.findings.flatMap((f) => f.affected_assets ?? []),
      ...(mappingData.recon_facts ?? []).flatMap((f) => f.assets ?? []),
    ].forEach((asset) => {
      if (!byId.has(asset.id)) byId.set(asset.id, asset);
    });
    return [...byId.values()].sort((a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: "base" }));
  }, [mappingData]);
  const cweValues = React.useMemo(
    () => [...new Set([
      ...(mappingData?.cwes ?? []),
      ...(mappingData?.findings ?? []).flatMap((f) => f.cwes ?? []),
      ...(mappingData?.cve_intel ?? []).map((c) => c.cwe ?? ""),
    ].map((v) => v.trim()).filter(Boolean))].sort(),
    [mappingData],
  );
  const owaspValues = React.useMemo(
    () => [...new Set([
      ...(mappingData?.owasp_categories ?? []),
      ...(mappingData?.findings ?? []).flatMap((f) => f.owasp.split(/[;,]/)),
    ].map((v) => v.trim()).filter(Boolean))].sort(),
    [mappingData],
  );
  const mitreValues = React.useMemo(
    () => [...new Set([
      ...(mappingData?.mitre_techniques ?? []),
      ...(mappingData?.findings ?? []).flatMap((f) => f.mitre_attack ?? []),
      ...(mappingData?.cve_intel ?? []).flatMap((c) => c.mitre_techniques ?? []),
    ].map((v) => v.trim()).filter(Boolean))].sort(),
    [mappingData],
  );
  const kevEntries = React.useMemo(
    () => (mappingData?.cve_intel ?? []).filter((c) => c.in_cisa_kev),
    [mappingData],
  );
  const cveRows = React.useMemo(() => {
    if (!mappingData) return [];
    if (dossierFilter === "kev") return kevEntries;
    if (dossierFilter !== "cves" || cveFilter === "filtered") return [];
    return mappingData.cve_intel.filter((c) => cveFilter === "all" || c.confirmation_status === cveFilter);
  }, [mappingData, dossierFilter, cveFilter, kevEntries]);
  const enterpriseFindingsById = React.useMemo(() => {
    const m = new Map<number, EnterpriseOverviewData["findings"][number]>();
    for (const f of enterpriseData?.findings ?? []) m.set(f.id, f);
    return m;
  }, [enterpriseData]);
  const noiseFindings = React.useMemo(
    () => (enterpriseData?.findings ?? []).filter((f) => f.triage_status === "noise"),
    [enterpriseData],
  );
  const fixGroups = enterpriseData?.fix_groups ?? [];
  const corr = enterpriseData?.correlation ?? null;
  const cveIntelById = React.useMemo(() => {
    const m = new Map<string, CveIntelEntry>();
    for (const c of mappingData?.cve_intel ?? []) m.set(c.cve, c);
    return m;
  }, [mappingData]);

  const assetTotal = mappingData?.asset_counts?.total ?? linkedAssets.length;
  const dossierFilterOptions: {
    key: ReportDossierFilter;
    label: string;
    count: number;
    countLabel?: string;
    title?: string;
  }[] = [
    {
      key: "assets",
      label: "Assets",
      count: linkedAssets.length,
      countLabel: `${linkedAssets.length}/${assetTotal}`,
      title: `Asset ที่เชื่อมกับ dossier ${linkedAssets.length} รายการ จากทั้งหมด ${assetTotal} รายการใน Task นี้ (${mappingData?.asset_counts?.subdomains ?? 0} sub · ${mappingData?.asset_counts?.services ?? 0} http)`,
    },
    { key: "findings", label: "Findings & Triage/VEX", count: mappingData?.findings.length ?? 0 },
    { key: "fixgroups", label: "Root-Cause FixGroups", count: fixGroups.length },
    {
      key: "cves",
      label: "CVEs",
      count: mappingData?.cve_intel.length ?? 0,
      title: `${mappingData?.confirmed_cve_count ?? 0} confirmed · ${mappingData?.candidate_cve_count ?? 0} candidate`,
    },
    { key: "kev", label: "CISA KEV", count: kevEntries.length },
    { key: "cwes", label: "CWEs", count: cweValues.length },
    { key: "owasp", label: "OWASP", count: owaspValues.length },
    { key: "mitre", label: "MITRE ATT&CK", count: mitreValues.length },
    { key: "facts", label: "Recon Facts", count: mappingData?.recon_facts?.length ?? 0 },
  ];
  const dossierCatalogItems = React.useMemo((): DossierCatalogItem[] => {
    if (!mappingData) return [];
    if (dossierFilter === "assets") {
      return linkedAssets.map((asset) => ({
        key: `asset:${asset.id}`,
        label: asset.label,
        meta: `${asset.type} · #${asset.id}`,
        related: [
          ...mappingData.findings.filter((f) => f.affected_assets?.some((a) => a.id === asset.id)).map((f) => `Finding: ${f.title}`),
          ...mappingData.cve_intel.filter((c) => c.affected_assets?.some((a) => a.id === asset.id)).map((c) => `CVE: ${c.cve}`),
          ...(mappingData.recon_facts ?? []).filter((f) => f.assets?.some((a) => a.id === asset.id)).map((f) => `Recon fact: ${f.headline}`),
        ],
      }));
    }
    if (dossierFilter === "cwes") {
      return cweValues.map((value) => ({
        key: `cwe:${value}`,
        label: value,
        meta: "CWE",
        related: [
          ...mappingData.findings.filter((f) => f.cwes.includes(value)).map((f) => `Finding: ${f.title}`),
          ...mappingData.cve_intel.filter((c) => c.cwe === value).map((c) => `CVE: ${c.cve}`),
        ],
      }));
    }
    if (dossierFilter === "owasp") {
      return owaspValues.map((value) => ({
        key: `owasp:${value}`,
        label: value,
        meta: "OWASP",
        related: mappingData.findings
          .filter((f) => f.owasp.split(/[;,]/).some((item) => item.trim() === value))
          .map((f) => `Finding: ${f.title}`),
      }));
    }
    if (dossierFilter === "mitre") {
      return mitreValues.map((value) => ({
        key: `mitre:${value}`,
        label: value,
        meta: "MITRE ATT&CK",
        related: [
          ...mappingData.findings.filter((f) => f.mitre_attack?.includes(value)).map((f) => `Finding: ${f.title}`),
          ...mappingData.cve_intel.filter((c) => c.mitre_techniques?.includes(value)).map((c) => `CVE: ${c.cve}`),
        ],
      }));
    }
    return [];
  }, [mappingData, dossierFilter, linkedAssets, cweValues, owaspValues, mitreValues]);
  const progressPct =
    activeJob && activeJob.total_sections > 0
      ? Math.min(100, Math.round((activeJob.completed_sections / activeJob.total_sections) * 100))
      : 10;

  return (
    <div className="flex min-w-0 w-full flex-col gap-4">
      {/* Card 1: Template Library (Upload .docx / .md + Extracted Blueprints) */}
      <Card className="min-w-0 w-full overflow-hidden">
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div className="min-w-0 flex-1">
            <CardTitle className="flex items-center gap-2 text-sm">
              <FileTextIcon className="size-4 shrink-0" /> Report Templates & Completeness Blueprint
            </CardTitle>
            <p className="mt-1 text-muted-foreground text-xs">
              อัปโหลดไฟล์แม่แบบ Word (.docx) หรือ Markdown (.md) ของคุณเอง ระบบจะสกัดหัวข้อ หัวข้อย่อย และตารางทั้งหมดเพื่อบังคับให้โมเดลเติมข้อมูลจนครบ 100%
            </p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <input
              ref={tplInputRef}
              type="file"
              accept=".docx,.md,.markdown"
              className="hidden"
              onChange={(e) => {
                const picked = Array.from(e.target.files ?? []);
                e.target.value = "";
                if (picked.length > 0) void handleUploadTemplate(picked);
              }}
            />
            <Button
              size="sm"
              variant="outline"
              disabled={uploadingTpl}
              onClick={() => tplInputRef.current?.click()}
            >
              {uploadingTpl ? <Loader2Icon className="size-3.5 animate-spin" /> : <UploadIcon className="size-3.5" />}
              Upload Template (.docx / .md)
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex min-w-0 flex-col gap-2">
          {templates.map((tpl) => {
            const isSelected = selectedTemplateId === tpl.id;
            const isExpanded = expandedTemplateId === tpl.id;
            return (
              <div
                key={tpl.id}
                className={cn(
                  "min-w-0 w-full overflow-hidden rounded-lg border p-3 transition-colors",
                  isSelected ? "border-foreground bg-muted/50" : "border-border bg-card/50 hover:border-foreground/40",
                )}
              >
                <div className="flex min-w-0 flex-wrap items-center justify-between gap-x-3 gap-y-2 sm:flex-nowrap">
                  <button
                    type="button"
                    className="flex min-w-0 flex-1 items-start gap-2.5 text-left"
                    onClick={() => setSelectedTemplateId(tpl.id)}
                  >
                    <span
                      className={cn(
                        "mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border",
                        isSelected ? "border-foreground bg-foreground text-background" : "border-muted-foreground/40",
                      )}
                    >
                      {isSelected && <CheckIcon className="size-2.5" />}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <span className="break-words font-medium text-sm">{tpl.name}</span>
                        <Badge variant="outline" className="shrink-0 font-mono text-[10px] uppercase">
                          .{tpl.format}
                        </Badge>
                        {tpl.is_default && (
                          <Badge className="shrink-0 bg-foreground text-background text-[10px] hover:bg-foreground">
                            Default
                          </Badge>
                        )}
                      </div>
                      <p className="mt-0.5 line-clamp-2 break-words text-muted-foreground text-xs">{tpl.description}</p>
                    </div>
                  </button>

                  <div className="flex shrink-0 items-center gap-1.5">
                    <span className="whitespace-nowrap font-mono text-[11px] text-muted-foreground">
                      {tpl.section_count} บท · {tpl.subsection_count} ข้อย่อย · {tpl.table_count} ตาราง
                    </span>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 shrink-0 px-2 text-xs"
                      onClick={() => setExpandedTemplateId(isExpanded ? null : tpl.id)}
                    >
                      {isExpanded ? <ChevronDownIcon className="size-3.5" /> : <ChevronRightIcon className="size-3.5" />}
                      โครงสร้าง
                    </Button>
                    {!tpl.is_default && (
                      <Button
                        size="icon"
                        variant="ghost"
                        className="size-7 shrink-0"
                        title="ตั้งเป็นค่าเริ่มต้น"
                        onClick={() => void handleSetDefault(tpl.id)}
                      >
                        <StarIcon className="size-3.5" />
                      </Button>
                    )}
                    {!tpl.builtin && (
                      <Button
                        size="icon"
                        variant="ghost"
                        className="size-7 shrink-0 text-muted-foreground hover:text-foreground"
                        title="ลบแม่แบบ"
                        onClick={() => void handleDeleteTemplate(tpl)}
                      >
                        <Trash2Icon className="size-3.5" />
                      </Button>
                    )}
                  </div>
                </div>

                {isExpanded && (
                  <div className="mt-2.5 flex min-w-0 flex-col gap-1.5 border-t pt-2.5 text-xs">
                    {tpl.sections.map((sec) => (
                      <div key={sec.id} className="min-w-0 rounded-md bg-muted/40 px-2.5 py-2">
                        <div className="break-words font-medium text-foreground">{sec.title}</div>
                        {sec.subsections.length > 0 && (
                          <div className="mt-1 flex flex-wrap gap-1.5 text-[11px] text-muted-foreground">
                            {sec.subsections.map((sub) => (
                              <span key={sub} className="break-words rounded border bg-background px-1.5 py-0.5">
                                {sub}
                              </span>
                            ))}
                          </div>
                        )}
                        {sec.table_headers.length > 0 && (
                          <div className="mt-1 break-words font-mono text-[11px] text-muted-foreground">
                            ตารางบังคับ:{" "}
                            {sec.table_headers.map((cols, idx) => `[${idx + 1}] ${cols.join(" | ")}`).join(" · ")}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </CardContent>
      </Card>

      {/* Card 2: Generate Detailed Report Controls */}
      <Card>
        <CardContent className="flex flex-col gap-3 pt-4">
          <div className="flex flex-wrap items-center gap-2">
            <Select value={modelAlias} onValueChange={handleSelectModel} disabled={isGenerating}>
              <SelectTrigger className="w-64 sm:w-72 text-xs">
                <SelectValue placeholder="Select Model" />
              </SelectTrigger>
              <SelectContent>
                {modelOptions.some((m) => m.group === "profile") && (
                  <SelectGroup>
                    <SelectLabel className="text-[11px] text-muted-foreground">External / Agent Profiles</SelectLabel>
                    {modelOptions
                      .filter((m) => m.group === "profile")
                      .map((m) => (
                        <SelectItem key={m.alias} value={m.alias} disabled={!m.ready}>
                          {m.label} ({m.meta})
                        </SelectItem>
                      ))}
                  </SelectGroup>
                )}
                {modelOptions.some((m) => m.group === "profile") &&
                  (modelOptions.some((m) => m.group === "cloud") || modelOptions.some((m) => m.group === "local")) && (
                    <SelectSeparator />
                  )}
                {modelOptions.some((m) => m.group === "cloud") && (
                  <SelectGroup>
                    <SelectLabel className="text-[11px] text-muted-foreground">Cloud Models</SelectLabel>
                    {modelOptions
                      .filter((m) => m.group === "cloud")
                      .map((m) => (
                        <SelectItem key={m.alias} value={m.alias} disabled={!m.ready}>
                          {m.label} ({m.meta})
                        </SelectItem>
                      ))}
                  </SelectGroup>
                )}
                {modelOptions.some((m) => m.group === "cloud") &&
                  modelOptions.some((m) => m.group === "local") && <SelectSeparator />}
                {modelOptions.some((m) => m.group === "local") && (
                  <SelectGroup>
                    <SelectLabel className="text-[11px] text-muted-foreground">Local Models</SelectLabel>
                    {modelOptions
                      .filter((m) => m.group === "local")
                      .map((m) => (
                        <SelectItem key={m.alias} value={m.alias} disabled={!m.ready}>
                          {m.label} ({m.meta})
                        </SelectItem>
                      ))}
                  </SelectGroup>
                )}
              </SelectContent>
            </Select>
            <Select
              value={assessmentMode}
              onValueChange={(v) => setAssessmentMode(v as "auto" | "attacker_infra" | "webapp" | "own_asset")}
              disabled={isGenerating}
            >
              <SelectTrigger className="w-56 text-xs" title="โหมดการประเมิน (กำหนดรูปแบบการแมปมาตรฐานและแนวทางแก้ไข)">
                <SelectValue placeholder="Assessment Mode" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">
                  Auto{mappingData?.assessment_mode ? ` (${mappingData.assessment_mode})` : " (ตรวจจับอัตโนมัติ)"}
                </SelectItem>
                <SelectItem value="attacker_infra">Attacker Infra / C2 (เครื่องภายนอก)</SelectItem>
                <SelectItem value="webapp">WebApp Pentest / VA</SelectItem>
                <SelectItem value="own_asset">Own Asset / Host (ระบบองค์กร)</SelectItem>
              </SelectContent>
            </Select>
            <Select
              value={thinkingMode}
              onValueChange={(v) => handleThinkingModeChange(v as "low" | "model_default" | "off")}
              disabled={isGenerating}
            >
              <SelectTrigger className="w-48 text-xs" title="โหมดการคิด (Reasoning) ตอนเขียนรายงาน">
                <SelectValue placeholder="Reasoning Mode" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="low">Reasoning: Low (สมดุล·แนะนำ)</SelectItem>
                <SelectItem value="model_default">ตามค่าโมเดล (Model Default)</SelectItem>
                <SelectItem value="off">ปิด Thinking (เร็วที่สุด)</SelectItem>
              </SelectContent>
            </Select>
            <Input
              value={extraNotes}
              onChange={(e) => setExtraNotes(e.target.value)}
              disabled={isGenerating}
              placeholder="คำสั่งเน้นเพิ่มเติม (เช่น เน้นอธิบายสคริปต์ทีละไฟล์ + ตาราง IOC + วิธีแก้โค้ด)..."
              className="min-w-[220px] flex-1 text-xs"
            />
            <Button
              size="sm"
              disabled={isGenerating || !selectedTemplateId || !selectedModelReady}
              onClick={() => void handleGenerateReport()}
            >
              {isGenerating ? (
                <Loader2Icon className="size-3.5 animate-spin" />
              ) : (
                <SparklesIcon className="size-3.5" />
              )}
              {isGenerating ? "กำลังเขียนและตรวจความครบถ้วน..." : "Generate Detailed Report"}
            </Button>
          </div>

          {!isGenerating && !selectedModelReady && (
            <p className="text-xs text-amber-600 dark:text-amber-500" role="status">
              โมเดลที่เลือกยังไม่พร้อมใช้งาน กรุณาเลือกโมเดลที่แสดงสถานะ Ready/Running ก่อนเริ่มสร้างรายงาน
            </p>
          )}

          {activeJob && (
            <div className="rounded-lg border bg-muted/40 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 font-medium text-foreground">
                  {activeJob.status === "completed" ? (
                    <CheckCircle2Icon className="size-3.5" />
                  ) : activeJob.status === "failed" ? null : (
                    <Loader2Icon className="size-3.5 animate-spin" />
                  )}
                  {activeJob.stage}
                </span>
                <div className="flex items-center gap-2">
                  {activeJob.model && (
                    <Badge variant="outline" className="font-mono text-[11px]">
                      {activeJob.model}
                    </Badge>
                  )}
                  {activeJob.total_sections > 0 && (
                    <span className="font-mono text-muted-foreground">
                      {activeJob.completed_sections} / {activeJob.total_sections} บท ({progressPct}%)
                    </span>
                  )}
                  {isGenerating && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-6 px-2 text-[11px]"
                      disabled={cancellingJob}
                      onClick={() => void handleCancelReport()}
                    >
                      {cancellingJob ? "กำลังยกเลิก..." : "ยกเลิก"}
                    </Button>
                  )}
                </div>
              </div>
              {isGenerating && (
                <>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-muted">
                    <div
                      className="h-full bg-foreground transition-all duration-500"
                      style={{ width: `${progressPct}%` }}
                    />
                  </div>
                  <p className="mt-1.5 text-[11px] text-muted-foreground">
                    งานกำลังประมวลผลเบื้องหลังบน Backend — สามารถสลับแท็บหรือไปหน้าอื่นได้เลย เมื่อกลับมาจะเห็นความคืบหน้าและไฟล์ดาวน์โหลดต่อเนื่องโดยไม่เริ่มใหม่
                  </p>
                </>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Card 2.5: Interactive Dossier — Expandable CVE, Finding, Asset/Path, Evidence & Reproduce Explorer */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 pb-3">
          <div>
            <CardTitle className="flex items-center gap-2 text-sm">
              <ShieldCheckIcon className="size-4" /> Mission Intelligence, FixGroups & Evidence Explorer (CVE · CWE · Triage/VEX · PoC)
            </CardTitle>
            <p className="mt-1 text-muted-foreground text-xs">
              รวมการคัดกรอง Finding (Fingerprint · Triage · Noise · VEX), การจัดกลุ่ม Root-Cause FixGroups, Asset/Path, หลักฐานจริง และวิธี Reproduce ไว้ครบในหน้า Report เดียว
            </p>
          </div>
          <Button
            size="sm"
            variant="outline"
            disabled={refreshingMapping}
            onClick={() => void loadMapping(true)}
          >
            <RefreshCwIcon className={cn("size-3.5", refreshingMapping && "animate-spin")} />
            Re-Sync Dossier
          </Button>
        </CardHeader>
        <CardContent className="flex flex-col gap-4 text-xs">
          {mappingData ? (
            <>
              {/* Unified Mission Summary + Dossier Explorer — the summary chips ARE the filter buttons */}
              <div className="rounded-lg border bg-card/40 p-3">
                <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    {mappingData.quality_gate && (
                      <Badge
                        className={cn(
                          "font-mono uppercase transition-colors duration-300",
                          mappingData.quality_gate.gate_status === "ready"
                            ? "bg-foreground text-background"
                            : "border-foreground/50 text-foreground",
                        )}
                        variant={mappingData.quality_gate.gate_status === "ready" ? "default" : "outline"}
                        title={mappingData.quality_gate.exit_reason}
                      >
                        Gate: {mappingData.quality_gate.gate_status}
                      </Badge>
                    )}
                    <span className="text-[11px] text-muted-foreground">
                      คลิกชิปเพื่อเปิดหมวดข้อมูลของ Task นี้ด้านล่าง
                    </span>
                  </div>
                  {noiseFindings.length > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        setDossierFilter("findings");
                        setShowNoiseFindings(true);
                      }}
                      className="rounded-md border border-dashed px-2 py-1 font-mono text-[11px] text-muted-foreground transition-all duration-200 ease-out hover:border-foreground/50 hover:text-foreground active:scale-95 motion-reduce:transition-none"
                    >
                      Noise Suppressed: {noiseFindings.length}
                    </button>
                  )}
                </div>
                <div className="flex flex-wrap gap-1.5" role="group" aria-label="Report dossier filters">
                  {dossierFilterOptions.map((option) => {
                    const isActive = dossierFilter === option.key;
                    return (
                      <button
                        key={option.key}
                        type="button"
                        aria-pressed={isActive}
                        title={option.title}
                        onClick={() => {
                          setDossierFilter(option.key);
                          if (option.key === "cves") setCveFilter("all");
                        }}
                        className={cn(
                          "inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium",
                          "transition-all duration-200 ease-out motion-reduce:transition-none motion-reduce:transform-none",
                          "hover:-translate-y-px hover:shadow-sm active:scale-95",
                          "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/60",
                          isActive
                            ? "scale-[1.03] border-foreground bg-foreground text-background shadow-sm"
                            : "border-border bg-background text-muted-foreground hover:border-foreground/40 hover:text-foreground",
                          !isActive && option.count === 0 && "opacity-60",
                        )}
                      >
                        {option.label}
                        <span
                          className={cn(
                            "rounded px-1 font-mono text-[11px] tabular-nums transition-colors duration-200",
                            isActive ? "bg-background/20" : "bg-muted",
                          )}
                        >
                          {option.countLabel ?? option.count}
                        </span>
                      </button>
                    );
                  })}
                </div>
                {(() => {
                  const hintText =
                    dossierFilter === "cves"
                      ? `${mappingData.cve_intel.filter((c) => c.confirmation_status === "confirmed").length} confirmed · ${mappingData.cve_intel.filter((c) => c.confirmation_status === "candidate").length} candidate · ${kevEntries.length} in CISA KEV · ใช้ตัวกรองย่อยด้านล่างเพื่อเลือกสถานะ`
                      : dossierFilter === "assets"
                        ? `แสดงเฉพาะ asset ที่เชื่อมโยงกับ CVE, finding หรือ recon fact ใน dossier นี้: ${linkedAssets.length} รายการ จาก asset ทั้งหมดใน task ${mappingData.asset_counts?.total ?? "ไม่ทราบจำนวน"} รายการ (${mappingData.asset_counts?.subdomains ?? 0} sub · ${mappingData.asset_counts?.services ?? 0} http)`
                        : "";
                  return (
                    <div
                      className={cn(
                        "grid transition-all duration-300 ease-out motion-reduce:transition-none",
                        hintText ? "mt-2 grid-rows-[1fr] opacity-100" : "mt-0 grid-rows-[0fr] opacity-0",
                      )}
                      aria-hidden={!hintText}
                    >
                      <p className="overflow-hidden text-[11px] text-muted-foreground">{hintText}</p>
                    </div>
                  );
                })()}
              </div>

              {/* Animated panel: re-keyed per filter so each category fades/slides in smoothly */}
              <div
                key={dossierFilter}
                className="flex flex-col gap-4 duration-300 ease-out animate-in fade-in-0 slide-in-from-bottom-2 motion-reduce:animate-none"
              >

              {/* CVE and KEV share one detailed list; the main filter chooses the subset. */}
              {(dossierFilter === "cves" || dossierFilter === "kev") && (
                <div className="flex flex-col gap-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold text-foreground">
                      {dossierFilter === "kev" ? "CISA Known Exploited Vulnerabilities · คลิกเพื่อดูความเสี่ยงและหลักฐาน" : "CVE & ข้อมูลความเสี่ยง · คลิกแถวเพื่อดู Asset, Path, หลักฐาน และวิธี Reproduce"}
                    </span>
                    {dossierFilter === "cves" && (
                    <div className="flex flex-wrap items-center gap-1">
                      {(
                        [
                          { id: "all", label: `Active (${mappingData.cve_intel.length})` },
                          { id: "confirmed", label: `Confirmed (${mappingData.confirmed_cve_count ?? 0})` },
                          { id: "candidate", label: `Candidate (${mappingData.candidate_cve_count ?? 0})` },
                          { id: "filtered", label: `Filtered / FP (${mappingData.filtered_cve_count ?? mappingData.filtered_cves?.length ?? 0})` },
                        ] as const
                      ).map((pill) => (
                        <button
                          key={pill.id}
                          type="button"
                          onClick={() => setCveFilter(pill.id)}
                          className={cn(
                            "rounded-md border px-2 py-0.5 font-mono text-[11px] transition-colors",
                            cveFilter === pill.id
                              ? "border-foreground bg-foreground text-background"
                              : "border-border bg-card/60 text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {pill.label}
                        </button>
                      ))}
                    </div>
                    )}
                  </div>

                  {dossierFilter === "cves" && cveFilter === "filtered" ? (
                    <div className="divide-y rounded-md border bg-muted/10">
                      {(mappingData.filtered_cves ?? []).length === 0 ? (
                        <div className="p-4 text-center text-muted-foreground text-xs">
                          ไม่มีรายการ CVE ที่ถูกกรองเป็น False Positive ในภารกิจนี้
                        </div>
                      ) : (
                        (mappingData.filtered_cves ?? []).map((fc, idx) => (
                          <div key={`${fc.cve}-${idx}`} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono font-semibold text-xs line-through opacity-75">{fc.cve}</span>
                                {fc.software && (
                                  <Badge variant="outline" className="font-mono text-[10px]">
                                    {fc.software}
                                  </Badge>
                                )}
                                <Badge variant="secondary" className="font-mono text-[10px]">
                                  {fc.vex_dismissed ? "Operator Dismissed (VEX)" : "Auto-Filtered FP"}
                                </Badge>
                              </div>
                              <p className="mt-0.5 text-muted-foreground text-[11px]">{fc.reason}</p>
                            </div>
                            {fc.vex_dismissed && (
                              <Button
                                size="sm"
                                variant="outline"
                                className="h-6 px-2 text-[11px]"
                                disabled={dismissingCve === fc.cve}
                                onClick={() => void handleDismissCve(fc.cve, "restore")}
                              >
                                {dismissingCve === fc.cve ? <Loader2Icon className="size-3 animate-spin" /> : "กู้คืน"}
                              </Button>
                            )}
                          </div>
                        ))
                      )}
                    </div>
                  ) : (
                  <div className="divide-y rounded-md border">
                    {cveRows.map((c) => {
                      const isOpen = Boolean(expandedCves[c.cve]);
                      const aiText = aiSummaries[`cve:${c.cve}`];
                      const primaryAsset = c.affected_assets?.[0]?.label ?? c.matched_software?.[0] ?? "—";
                      const primaryPath = c.affected_paths?.[0] ?? "";
                      return (
                        <div key={c.cve} className="bg-card/40">
                          <button
                            type="button"
                            onClick={() => toggleExpand(setExpandedCves, c.cve)}
                            className="flex w-full flex-col gap-1.5 px-3 py-2.5 text-left transition-colors hover:bg-muted/40"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-2">
                                {isOpen ? (
                                  <ChevronDownIcon className="size-4 shrink-0 text-foreground" />
                                ) : (
                                  <ChevronRightIcon className="size-4 shrink-0 text-muted-foreground" />
                                )}
                                <span className="font-mono font-semibold text-sm">{c.cve}</span>
                                <Badge
                                  variant={c.confirmation_status === "confirmed" ? "default" : "outline"}
                                  className={cn(
                                    "font-mono text-[10px] uppercase",
                                    c.confirmation_status === "confirmed" ? "bg-foreground text-background" : "",
                                  )}
                                >
                                  {c.confirmation_status === "confirmed" ? "Confirmed" : "Candidate (เทียบเวอร์ชัน)"}
                                </Badge>
                                {c.backport_suspected && (
                                  <Badge
                                    variant="outline"
                                    className="border-amber-500/60 text-amber-600 dark:text-amber-400 font-mono text-[10px]"
                                    title="ตรวจพบ Banner ของ Linux Distro (Ubuntu/Debian/RHEL) ซึ่งมัก Backport แพตช์ความปลอดภัยแล้วโดยไม่เปลี่ยนเลขเวอร์ชันหลัก"
                                  >
                                    Distro Backport Risk
                                  </Badge>
                                )}
                                {c.cvss != null && (
                                  <Badge variant="secondary" className="font-mono text-[10px]">
                                    CVSS {c.cvss} {c.cvss_severity || ""}
                                  </Badge>
                                )}
                                {c.epss_pct != null && (
                                  <Badge variant="outline" className="font-mono text-[10px]">
                                    EPSS {c.epss_pct}%
                                  </Badge>
                                )}
                                {c.in_cisa_kev && (
                                  <Badge className="bg-foreground text-background font-mono text-[10px]">
                                    CISA KEV
                                  </Badge>
                                )}
                                {c.cwe && (
                                  <Badge variant="outline" className="font-mono text-[10px]">
                                    {c.cwe}
                                  </Badge>
                                )}
                              </div>
                              <div className="flex items-center gap-2 font-mono text-[11px] text-muted-foreground">
                                <span className="max-w-[260px] truncate" title={`${primaryAsset} ${primaryPath}`}>
                                  {primaryAsset}{primaryPath ? ` · ${primaryPath}` : ""}
                                </span>
                              </div>
                            </div>
                            <p className="pl-6 text-muted-foreground text-xs leading-relaxed line-clamp-2">
                              {aiText || c.thai_summary || c.summary || "คลิกเพื่อดูรายละเอียดช่องโหว่"}
                            </p>
                          </button>

                          {isOpen && (
                            <div className="grid gap-3 border-t bg-muted/20 px-4 py-3.5 lg:grid-cols-2">
                              {/* Box 1: What is it (Thai + NVD) */}
                              <div className="flex flex-col gap-2 rounded-md border bg-background p-3">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-semibold text-foreground">Summary</span>
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    className="h-6 px-2 text-[11px]"
                                    disabled={summarizingKey === `cve:${c.cve}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      const ctx = [
                                        `CVE: ${c.cve} (CVSS: ${c.cvss ?? "N/A"} ${c.vector ?? ""}, CWE: ${c.cwe ?? "N/A"}, EPSS: ${c.epss_pct ?? "N/A"}%)`,
                                        `Status: ${c.verification_note || c.confirmation_status}`,
                                        `Matched Software: ${(c.matched_software ?? []).join(", ")}`,
                                        `Assets: ${(c.affected_assets ?? []).map((a) => a.label).join(", ")}`,
                                        `Paths: ${(c.affected_paths ?? []).join(", ")}`,
                                        `NVD Description: ${c.summary ?? ""}`,
                                        `Evidence: ${(c.source_refs ?? []).map((s) => s.excerpt).join("\n")}`,
                                      ].join("\n");
                                      void requestAiSummary("cve", c.cve, ctx);
                                    }}
                                  >
                                    {summarizingKey === `cve:${c.cve}` ? (
                                      <Loader2Icon className="size-3 animate-spin" />
                                    ) : (
                                      <SparklesIcon className="size-3" />
                                    )}
                                    สรุปด้วย Summarizer AI
                                  </Button>
                                </div>
                                <div className="whitespace-pre-wrap text-foreground leading-relaxed">
                                  {aiText || c.thai_summary || "—"}
                                </div>
                                {c.summary && (
                                  <div className="rounded border bg-muted/30 p-2 text-[11px] text-muted-foreground leading-relaxed">
                                    <span className="font-mono font-semibold text-foreground">NVD Official: </span>
                                    {c.summary}
                                  </div>
                                )}
                                <div className="flex flex-wrap gap-2 pt-1 font-mono text-[11px] text-muted-foreground">
                                  {c.vector && <span>Vector: {c.vector}</span>}
                                  {c.published && <span>· Published: {c.published}</span>}
                                  {c.risk_priority && <span>· {c.risk_priority}</span>}
                                </div>
                              </div>

                              {/* Box 2: Asset, Path & Status Note */}
                              <div className="flex flex-col gap-2 rounded-md border bg-background p-3">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-semibold text-foreground">
                                    Information
                                  </span>
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    className="h-6 border-destructive/40 px-2 text-destructive text-[11px] hover:bg-destructive/10 hover:text-destructive"
                                    disabled={dismissingCve === c.cve}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void handleDismissCve(c.cve, "dismiss");
                                    }}
                                  >
                                    {dismissingCve === c.cve ? (
                                      <Loader2Icon className="size-3 animate-spin" />
                                    ) : (
                                      <Trash2Icon className="size-3" />
                                    )}
                                    Mark False Positive
                                  </Button>
                                </div>
                                {c.verification_note && (
                                  <div className="rounded border bg-muted/40 px-2.5 py-2 text-[11px] text-foreground leading-relaxed">
                                    <span className="font-semibold">สถานะการจับคู่: </span>
                                    {c.verification_note}
                                  </div>
                                )}
                                <div className="flex flex-col gap-1.5">
                                  <div>
                                    <span className="text-muted-foreground">Affected Assets: </span>
                                    {(c.affected_assets?.length ?? 0) > 0 ? (
                                      <span className="inline-flex flex-wrap gap-1">
                                        {c.affected_assets?.map((a) => (
                                          <Badge key={a.id} variant="secondary" className="font-mono text-[11px]">
                                            {a.label} (#{a.id} · {a.type})
                                          </Badge>
                                        ))}
                                      </span>
                                    ) : (
                                      <span className="text-muted-foreground">อ้างอิงจากระดับภารกิจ</span>
                                    )}
                                  </div>
                                  <div>
                                    <span className="text-muted-foreground">Observed Paths / Endpoints: </span>
                                    {(c.affected_paths?.length ?? 0) > 0 ? (
                                      <span className="inline-flex flex-wrap gap-1">
                                        {c.affected_paths?.map((p) => (
                                          <code key={p} className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                                            {p}
                                          </code>
                                        ))}
                                      </span>
                                    ) : (
                                      <span className="text-muted-foreground">—</span>
                                    )}
                                  </div>
                                  {(c.matched_software?.length ?? 0) > 0 && (
                                    <div>
                                      <span className="text-muted-foreground">Matched Software Banner: </span>
                                      <span className="font-mono font-medium">{c.matched_software?.join(", ")}</span>
                                    </div>
                                  )}
                                </div>
                              </div>

                              {/* Box 3: Raw Evidence from Recon/Finding */}
                              <div className="flex flex-col gap-2 rounded-md border bg-background p-3">
                                <span className="font-semibold text-foreground">
                                  Evidence
                                </span>
                                {(c.source_refs?.length ?? 0) > 0 ? (
                                  c.source_refs?.map((sr, i) => (
                                    <div key={`${sr.kind}-${sr.id ?? i}`} className="flex flex-col gap-1">
                                      <span className="font-mono text-[11px] font-medium text-muted-foreground">
                                        {sr.title}
                                      </span>
                                      <pre className="max-h-40 overflow-auto whitespace-pre-wrap rounded border bg-muted/40 p-2 font-mono text-[11px] leading-relaxed">
                                        {sr.excerpt}
                                      </pre>
                                    </div>
                                  ))
                                ) : (
                                  <span className="text-muted-foreground">ไม่มีข้อความหลักฐานแนบ</span>
                                )}
                              </div>

                              {/* Box 4: How to Verify / Reproduce */}
                              <div className="flex flex-col gap-2 rounded-md border bg-background p-3">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-semibold text-foreground">
                                    Verification
                                  </span>
                                  {c.reproduce_steps && (
                                    <Button
                                      size="sm"
                                      variant="ghost"
                                      className="h-6 px-2 text-[11px]"
                                      onClick={() => {
                                        void copyText(c.reproduce_steps || "");
                                        toast.success("คัดลอกขั้นตอนตรวจสอบแล้ว");
                                      }}
                                    >
                                      <CopyIcon className="size-3" /> Copy
                                    </Button>
                                  )}
                                </div>
                                <pre className="max-h-44 overflow-auto whitespace-pre-wrap rounded border bg-muted/40 p-2.5 font-mono text-[11px] leading-relaxed">
                                  {c.reproduce_steps || "—"}
                                </pre>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                    {cveRows.length === 0 && (
                      <div className="p-4 text-center text-muted-foreground text-xs">
                        {dossierFilter === "kev" ? "ไม่มีรายการ CVE ใน CISA KEV สำหรับ task นี้" : "ไม่มีรายการ CVE ในหมวดที่เลือก (ดูรายการที่ระบบคัดกรองออกได้ในปุ่ม Filtered / FP ด้านบน)"}
                      </div>
                    )}
                  </div>
                  )}
                </div>
              )}

              {/* Active Findings + Inline Fingerprint Lifecycle, Triage & VEX */}
              {dossierFilter === "findings" && <div className="flex flex-col gap-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="font-semibold text-foreground">
                      Findings · Fingerprint Lifecycle, Triage/VEX & PoC Evidence
                    </span>
                    <p className="text-[11px] text-muted-foreground">
                      ตั้งสถานะเป็น <code className="font-mono">noise</code> เพื่อปิด False Positive ถาวรข้ามรอบ หรือระบุ VEX (<code className="font-mono">not_affected</code>) เพื่อให้ Report Studio คำนวณความเสี่ยงจริงทันที · คลิกแถวเพื่อกางดู PoC และวิธี Reproduce
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {noiseFindings.length > 0 && (
                      <Button
                        size="sm"
                        variant={showNoiseFindings ? "default" : "outline"}
                        className="h-7 px-2.5 text-[11px]"
                        onClick={() => setShowNoiseFindings((v) => !v)}
                      >
                        {showNoiseFindings ? "ซ่อน Noise" : `ดู Noise ที่ปิดไว้ (${noiseFindings.length})`}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 px-2.5 text-[11px]"
                      disabled={correlating}
                      onClick={() => void handleRunCorrelation()}
                    >
                      {correlating ? <Loader2Icon className="size-3 animate-spin" /> : <LayersIcon className="size-3" />}
                      Run Correlation
                    </Button>
                  </div>
                </div>
                {mappingData.findings.length === 0 && (!showNoiseFindings || noiseFindings.length === 0) ? (
                  <div className="rounded-md border border-dashed py-5 text-center text-muted-foreground">
                    ยังไม่มี Active Finding ใน task นี้ — เลือกหมวด CVEs, FixGroups หรือ Recon Facts ด้านบนเพื่อตรวจข้อมูลประเภทอื่น
                  </div>
                ) : (
                  <div className="divide-y rounded-md border">
                    {mappingData.findings.map((fm, idx) => {
                      const fKey = String(fm.finding_id ?? idx);
                      const isOpen = Boolean(expandedFindings[fKey]);
                      const aiText = aiSummaries[`finding:${fKey}`];
                      const primaryAsset = fm.affected_assets?.[0]?.label ?? "—";
                      const primaryPath = fm.affected_paths?.[0] ?? "";
                      const numericId = typeof fm.finding_id === "number" ? fm.finding_id : Number(fm.finding_id) || 0;
                      const ent = numericId > 0 ? enterpriseFindingsById.get(numericId) : undefined;
                      const isBusy = triageBusyKey !== null && triageBusyKey.startsWith(`${numericId}:`);
                      return (
                        <div key={fKey} className="bg-card/40">
                          <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 transition-colors hover:bg-muted/40">
                            <button
                              type="button"
                              onClick={() => toggleExpand(setExpandedFindings, fKey)}
                              className="flex min-w-0 flex-1 flex-wrap items-center gap-2 text-left"
                            >
                              {isOpen ? (
                                <ChevronDownIcon className="size-4 shrink-0 text-foreground" />
                              ) : (
                                <ChevronRightIcon className="size-4 shrink-0 text-muted-foreground" />
                              )}
                              <Badge className="bg-foreground text-background font-mono text-[10px] uppercase">
                                {fm.severity}
                              </Badge>
                              <span className="font-medium text-sm">
                                {numericId > 0 ? `#${numericId} ` : ""}{fm.title}
                              </span>
                              {fm.cves.length > 0 ? (
                                <Badge variant="default" className="font-mono text-[10px]">
                                  {fm.cves.join(", ")}
                                </Badge>
                              ) : (
                                <Badge variant="outline" className="font-mono text-[10px]">
                                  {fm.cwes.join(", ")}
                                </Badge>
                              )}
                              {ent?.fingerprint && (
                                <span className="font-mono text-[10px] text-muted-foreground">
                                  fp:{ent.fingerprint.slice(0, 10)}
                                </span>
                              )}
                              {(ent?.seen_count ?? 0) > 1 && (
                                <Badge variant="secondary" className="font-mono text-[10px]">
                                  seen {ent?.seen_count}x
                                </Badge>
                              )}
                              <span className="text-[11px] text-muted-foreground">{fm.owasp}</span>
                              <span className="max-w-[220px] truncate font-mono text-[11px] text-muted-foreground">
                                {primaryAsset}{primaryPath ? ` · ${primaryPath}` : ""}
                              </span>
                            </button>

                            {numericId > 0 && (
                              <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                                <Select
                                  value={ent?.triage_status || "new"}
                                  disabled={isBusy}
                                  onValueChange={(v) =>
                                    void handleFindingLifecycleUpdate(
                                      numericId,
                                      { triage_status: v },
                                      `อัปเดต Finding #${numericId} เป็น ${v}`,
                                    )
                                  }
                                >
                                  <SelectTrigger className="h-7 w-28 font-mono text-[11px]">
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
                                  value={ent?.vex_status || "none"}
                                  disabled={isBusy}
                                  onValueChange={(v) =>
                                    void handleFindingLifecycleUpdate(
                                      numericId,
                                      { vex_status: v === "none" ? "" : v },
                                      `บันทึก VEX ของ Finding #${numericId} แล้ว`,
                                    )
                                  }
                                >
                                  <SelectTrigger className="h-7 w-28 font-mono text-[11px]">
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
                            )}
                          </div>

                          {isOpen && (
                            <div className="grid gap-3 border-t bg-muted/20 px-4 py-3.5 lg:grid-cols-2">
                              <div className="flex flex-col gap-2 rounded-md border bg-background p-3">
                                <div className="flex items-center justify-between gap-2">
                                  <span className="font-semibold text-foreground">Summary</span>
                                  <Button
                                    size="sm"
                                    variant="outline"
                                    className="h-6 px-2 text-[11px]"
                                    disabled={summarizingKey === `finding:${fKey}`}
                                    onClick={() => {
                                      const ctx = [
                                        `Title: ${fm.title} (${fm.severity})`,
                                        `Class: ${fm.vulnclass} | CWE: ${fm.cwes.join(", ")} | OWASP: ${fm.owasp}`,
                                        `Assets: ${(fm.affected_assets ?? []).map((a) => a.label).join(", ")}`,
                                        `Paths: ${(fm.affected_paths ?? []).join(", ")}`,
                                        `Summary: ${fm.summary ?? ""}`,
                                        `Evidence: ${fm.evidence_excerpt ?? ""}`,
                                      ].join("\n");
                                      void requestAiSummary("finding", fKey, ctx);
                                    }}
                                  >
                                    {summarizingKey === `finding:${fKey}` ? (
                                      <Loader2Icon className="size-3 animate-spin" />
                                    ) : (
                                      <SparklesIcon className="size-3" />
                                    )}
                                    สรุปด้วย Summarizer AI
                                  </Button>
                                </div>
                                <p className="whitespace-pre-wrap leading-relaxed">
                                  {aiText || fm.summary || fm.title}
                                </p>
                                <div className="flex flex-wrap gap-1.5 pt-1 font-mono text-[11px]">
                                  <Badge variant="outline">CVE: {fm.cves.length > 0 ? fm.cves.join(", ") : "N/A (Logic/Config)"}</Badge>
                                  <Badge variant="outline">{fm.cwes.join(", ")}</Badge>
                                  <Badge variant="secondary">{fm.mitre_attack.join(", ")}</Badge>
                                </div>
                              </div>

                              <div className="flex flex-col gap-2 rounded-md border bg-background p-3">
                                <span className="font-semibold text-foreground">Information</span>
                                <div>
                                  <span className="text-muted-foreground">Assets: </span>
                                  {(fm.affected_assets?.length ?? 0) > 0 ? (
                                    <span className="inline-flex flex-wrap gap-1">
                                      {fm.affected_assets?.map((a) => (
                                        <Badge key={a.id} variant="secondary" className="font-mono text-[11px]">
                                          {a.label} (#{a.id})
                                        </Badge>
                                      ))}
                                    </span>
                                  ) : (
                                    <span>—</span>
                                  )}
                                </div>
                                <div>
                                  <span className="text-muted-foreground">Paths / URLs: </span>
                                  {(fm.affected_paths?.length ?? 0) > 0 ? (
                                    <span className="inline-flex flex-wrap gap-1">
                                      {fm.affected_paths?.map((p) => (
                                        <code key={p} className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                                          {p}
                                        </code>
                                      ))}
                                    </span>
                                  ) : (
                                    <span>—</span>
                                  )}
                                </div>
                                {fm.fix_group_subject && (
                                  <div>
                                    <span className="text-muted-foreground">Root-Cause FixGroup: </span>
                                    <span className="font-mono">{fm.fix_group_subject}</span>
                                  </div>
                                )}
                              </div>

                              <div className="flex flex-col gap-2 rounded-md border bg-background p-3">
                                <span className="font-semibold text-foreground">Evidence</span>
                                <pre className="max-h-44 overflow-auto whitespace-pre-wrap rounded border bg-muted/40 p-2 font-mono text-[11px] leading-relaxed">
                                  {fm.evidence_excerpt || "—"}
                                </pre>
                                {fm.http_traffic_excerpt && (
                                  <pre className="max-h-36 overflow-auto whitespace-pre-wrap rounded border bg-muted/40 p-2 font-mono text-[11px]">
                                    {fm.http_traffic_excerpt}
                                  </pre>
                                )}
                              </div>

                              <div className="flex flex-col gap-2 rounded-md border bg-background p-3">
                                <span className="font-semibold text-foreground">Verification</span>
                                <pre className="max-h-44 overflow-auto whitespace-pre-wrap rounded border bg-muted/40 p-2.5 font-mono text-[11px] leading-relaxed">
                                  {fm.reproduce_steps || "—"}
                                </pre>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                    {showNoiseFindings &&
                      noiseFindings.map((nf) => {
                        const isBusy = triageBusyKey !== null && triageBusyKey.startsWith(`${nf.id}:`);
                        return (
                          <div
                            key={`noise-${nf.id}`}
                            className="flex flex-wrap items-center justify-between gap-2 bg-muted/20 px-3 py-2.5 opacity-75"
                          >
                            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                              <Badge variant="outline" className="font-mono text-[10px] uppercase">
                                {nf.severity || "info"}
                              </Badge>
                              <span className="truncate font-medium line-through">
                                #{nf.id} {nf.name || nf.vulnclass}
                              </span>
                              <Badge variant="secondary" className="font-mono text-[10px]">
                                noise
                              </Badge>
                              {nf.fingerprint && (
                                <span className="font-mono text-[10px] text-muted-foreground">
                                  fp:{nf.fingerprint.slice(0, 10)}
                                </span>
                              )}
                            </div>
                            <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                              <Select
                                value={nf.triage_status || "noise"}
                                disabled={isBusy}
                                onValueChange={(v) =>
                                  void handleFindingLifecycleUpdate(
                                    nf.id,
                                    { triage_status: v },
                                    `อัปเดต Finding #${nf.id} เป็น ${v}`,
                                  )
                                }
                              >
                                <SelectTrigger className="h-7 w-28 font-mono text-[11px]">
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
                                value={nf.vex_status || "none"}
                                disabled={isBusy}
                                onValueChange={(v) =>
                                  void handleFindingLifecycleUpdate(
                                    nf.id,
                                    { vex_status: v === "none" ? "" : v },
                                    `บันทึก VEX ของ Finding #${nf.id} แล้ว`,
                                  )
                                }
                              >
                                <SelectTrigger className="h-7 w-28 font-mono text-[11px]">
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
                        );
                      })}
                  </div>
                )}
              </div>}

              {/* Root-Cause FixGroups & Cross-Run Issue Correlation (merged from Governance) */}
              {dossierFilter === "fixgroups" && (
                <div className="flex flex-col gap-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-semibold text-foreground">
                        Root-Cause FixGroups & Cross-Run Issue Correlation
                      </span>
                      <p className="text-[11px] text-muted-foreground">
                        จัดกลุ่มช่องโหว่ตามจุดแก้ไขจริง (&ldquo;แก้ 1 จุด ปิดได้ N ช่องโหว่&rdquo;) และจับคู่ Fingerprint ข้ามรอบเพื่อคัดกรอง Noise / ตรวจจับ Reopened / ปิด Fixed อัตโนมัติ
                      </p>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 px-2.5 text-[11px]"
                      disabled={correlating}
                      onClick={() => void handleRunCorrelation()}
                    >
                      {correlating ? <Loader2Icon className="size-3 animate-spin" /> : <RefreshCwIcon className="size-3" />}
                      Run Correlation
                    </Button>
                  </div>

                  {corr && (
                    <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
                      <Badge variant="secondary">Total: {corr.total}</Badge>
                      <Badge variant="outline">New: {corr.new_count}</Badge>
                      <Badge variant="outline">Open: {corr.open_count}</Badge>
                      <Badge variant="outline">Reopened: {corr.reopened_count}</Badge>
                      <Badge variant="outline">Fixed: {corr.fixed_count}</Badge>
                      <Badge variant="secondary">Noise Suppressed: {corr.noise_count}</Badge>
                      <Badge className="bg-foreground text-background hover:bg-foreground">
                        FixGroups: {corr.fix_group_count}
                      </Badge>
                    </div>
                  )}

                  {fixGroups.length === 0 ? (
                    <div className="rounded-md border border-dashed py-6 text-center text-muted-foreground text-xs">
                      ยังไม่มี FixGroup สำหรับ Task #{taskId} — กดปุ่ม Run Correlation ด้านบนเพื่อจัดกลุ่มช่องโหว่ตาม Root Cause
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
                                const intel = cveIntelById.get(c);
                                return (
                                  <Badge
                                    key={c}
                                    variant={intel?.in_cisa_kev ? "default" : "outline"}
                                    className={cn(
                                      "font-mono text-[10px]",
                                      intel?.in_cisa_kev && "bg-foreground text-background",
                                    )}
                                  >
                                    {c}
                                    {intel?.cvss != null ? ` · CVSS ${intel.cvss}` : ""}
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
                </div>
              )}

              {/* Technical Recon Facts */}
              {dossierFilter === "facts" && (
                <div className="flex flex-col gap-2">
                  <span className="font-semibold text-foreground">
                    Technical Recon Facts · คลิกเพื่อกางดูหลักฐานรายซับโดเมน/Path
                  </span>
                  <div className="divide-y rounded-md border">
                    {(mappingData.recon_facts?.length ?? 0) === 0 && (
                      <div className="p-4 text-center text-muted-foreground text-xs">ไม่มี Recon Facts ใน task นี้</div>
                    )}
                    {mappingData.recon_facts?.map((rf, idx) => {
                      const rKey = String(rf.id ?? idx);
                      const isOpen = Boolean(expandedFacts[rKey]);
                      return (
                        <div key={rKey} className="bg-card/30">
                          <button
                            type="button"
                            onClick={() => toggleExpand(setExpandedFacts, rKey)}
                            className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors hover:bg-muted/40"
                          >
                            <div className="flex min-w-0 items-center gap-2">
                              {isOpen ? (
                                <ChevronDownIcon className="size-4 shrink-0 text-foreground" />
                              ) : (
                                <ChevronRightIcon className="size-4 shrink-0 text-muted-foreground" />
                              )}
                              <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                                Fact #{rf.id}
                              </Badge>
                              <span className="truncate font-medium">{rf.headline}</span>
                            </div>
                            <span className="shrink-0 font-mono text-[11px] text-muted-foreground">
                              {rf.assets.length > 0 ? `${rf.assets.length} assets` : ""}{rf.paths.length > 0 ? ` · ${rf.paths.length} paths` : ""}
                            </span>
                          </button>
                          {isOpen && (
                            <div className="flex flex-col gap-2 border-t bg-muted/20 px-4 py-3">
                              {(rf.assets.length > 0 || rf.paths.length > 0) && (
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {rf.assets.map((a) => (
                                    <Badge key={a.id} variant="secondary" className="font-mono text-[10px]">
                                      {a.label} (#{a.id})
                                    </Badge>
                                  ))}
                                  {rf.paths.map((p) => (
                                    <code key={p} className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                                      {p}
                                    </code>
                                  ))}
                                </div>
                              )}
                              <pre className="max-h-56 overflow-auto whitespace-pre-wrap rounded border bg-background p-3 font-mono text-[11px] leading-relaxed">
                                {rf.detail}
                              </pre>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {(dossierFilter === "assets" || dossierFilter === "cwes" || dossierFilter === "owasp" || dossierFilter === "mitre") && (
                <div className="flex flex-col gap-2">
                  <span className="font-semibold text-foreground">
                    {dossierFilter === "assets" ? "Assets linked in this dossier" : dossierFilter === "cwes" ? "CWE categories" : dossierFilter === "owasp" ? "OWASP categories" : "MITRE ATT&CK techniques"}
                  </span>
                  <p className="text-muted-foreground text-[11px]">
                    คลิกแต่ละรายการเพื่อดู CVE, finding หรือ recon fact ที่เชื่อมโยงอยู่
                  </p>
                  <div className="divide-y rounded-md border">
                    {dossierCatalogItems.length === 0 ? (
                      <div className="p-4 text-center text-muted-foreground text-xs">ไม่มีรายการในหมวดนี้สำหรับ task นี้</div>
                    ) : dossierCatalogItems.map((item) => {
                      const isOpen = Boolean(expandedCatalogItems[item.key]);
                      return (
                        <div key={item.key} className="bg-card/30">
                          <button
                            type="button"
                            aria-expanded={isOpen}
                            onClick={() => setExpandedCatalogItems((prev) => ({ ...prev, [item.key]: !prev[item.key] }))}
                            className="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left transition-colors hover:bg-muted/40"
                          >
                            <span className="flex min-w-0 items-center gap-2">
                              {isOpen ? <ChevronDownIcon className="size-4 shrink-0" /> : <ChevronRightIcon className="size-4 shrink-0 text-muted-foreground" />}
                              <Badge variant="outline" className="shrink-0 font-mono text-[10px]">{item.meta}</Badge>
                              <span className="truncate font-medium">{item.label}</span>
                            </span>
                            <span className="shrink-0 text-[11px] text-muted-foreground">{item.related.length} linked</span>
                          </button>
                          {isOpen && (
                            <div className="flex flex-col gap-1 border-t bg-muted/20 px-4 py-3">
                              {item.related.length === 0 ? (
                                <span className="text-muted-foreground">ไม่พบการเชื่อมโยงโดยตรงใน dossier สำหรับหมวดนี้</span>
                              ) : item.related.map((related) => (
                                <div key={related} className="rounded bg-background px-2.5 py-1.5 text-foreground">{related}</div>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
              </div>
            </>
          ) : (
            <div className="py-4 text-center text-muted-foreground">กำลังดึงข้อมูลภารกิจและหลักฐานการจับคู่...</div>
          )}
        </CardContent>
      </Card>

      {/* Card 3: Preview & 1-Click Download (.docx / .md) */}
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle className="flex items-center gap-2 text-sm">
              <FileTextIcon className="size-4" /> Generated Report Preview & Download
            </CardTitle>
            {generatedReports.length > 0 && (
              <Select value={selectedReportId} onValueChange={(v) => void selectReportVersion(v)}>
                <SelectTrigger className="h-8 w-64 text-xs">
                  <SelectValue placeholder="เลือกเวอร์ชันรายงาน" />
                </SelectTrigger>
                <SelectContent>
                  {generatedReports.map((r) => (
                    <SelectItem key={r.id} value={r.id}>
                      {r.template_name.slice(0, 32)} · {new Date(r.created_at).toLocaleString("th-TH")}
                    </SelectItem>
                  ))}
                  {legacyReport && <SelectItem value="__legacy__">ARTEX Auto Summary (Legacy)</SelectItem>}
                </SelectContent>
              </Select>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {activeMeta && (
              <>
                <Button
                  size="sm"
                  onClick={() => window.open(activeMeta.download_docx_url, "_blank")}
                >
                  <DownloadIcon className="size-3.5" />
                  Download .docx {activeMeta.stats?.docx_size_bytes ? `(${fmtKb(activeMeta.stats.docx_size_bytes)})` : ""}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => window.open(activeMeta.download_md_url, "_blank")}
                >
                  <DownloadIcon className="size-3.5" />
                  Download .md
                </Button>
              </>
            )}
            {previewMarkdown && (
              <Button size="sm" variant="outline" onClick={() => void copy()}>
                {copied ? <CheckIcon className="size-3.5" /> : <CopyIcon className="size-3.5" />}
                Copy
              </Button>
            )}
          </div>
        </CardHeader>

        <CardContent className="flex flex-col gap-3">
          {activeMeta?.stats && (
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
              <Badge variant="secondary" className="font-mono text-[11px]">
                {activeMeta.stats.sections} หัวข้อหลัก
              </Badge>
              <Badge variant="secondary" className="font-mono text-[11px]">
                {activeMeta.stats.subsections} หัวข้อย่อย
              </Badge>
              <Badge variant="secondary" className="font-mono text-[11px]">
                {activeMeta.stats.tables} ตารางข้อมูล
              </Badge>
              <Badge variant="outline" className="font-mono text-[11px]">
                {activeMeta.stats.chars.toLocaleString()} ตัวอักษร
              </Badge>
              {activeMeta.stats.gate_repairs > 0 && (
                <Badge variant="outline" className="font-mono text-[11px]">
                  Completeness Gate Expanded {activeMeta.stats.gate_repairs}x
                </Badge>
              )}
            </div>
          )}

          {loading ? (
            <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
              <Loader2Icon className="size-7 animate-spin opacity-50" />
              กำลังโหลดข้อมูลรายงาน...
            </div>
          ) : previewMarkdown ? (
            <div className="max-h-[65vh] overflow-auto rounded-md border bg-muted/20 p-5">
              <Markdown text={previewMarkdown} />
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
              <FileTextIcon className="size-8 opacity-40" />
              <span>ยังไม่มีรายงานสำหรับ Task #{taskId} — เลือกแม่แบบด้านบนแล้วกด Generate Detailed Report ได้เลย</span>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
