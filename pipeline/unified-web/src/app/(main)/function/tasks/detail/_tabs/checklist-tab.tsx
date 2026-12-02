"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  DownloadIcon,
  HelpCircleIcon,
  Loader2Icon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  UploadIcon,
  XIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { cn } from "@/lib/utils";

interface ComplianceTemplateMeta {
  id: string;
  name: string;
  subtitle: string;
  badge: string;
  mode: "adaptive" | "standard";
  builtin: boolean;
  description: string;
  item_count: number;
  categories: { name: string; count: number }[];
}

interface ChecklistCategoryStat {
  category: string;
  total: number;
  done: number;
  pass: number;
  issues: number;
  na: number;
  not_started: number;
}

interface ChecklistItem {
  id: string;
  category: string;
  name: string;
  objectives: string;
  status: "Not Started" | "Pass" | "Issues" | "N/A";
  notes: string;
  finding_id?: number;
  affected_target?: string;
  likelihood?: string | number | null;
  impact?: string | number | null;
  risk?: string;
  evidence_ref?: string;
  updated_at?: string;
  updated_by?: string;
}

interface TaskChecklistResponse {
  ok: boolean;
  task_id: number;
  template_id: string;
  template_name: string;
  template_badge: string;
  mode: "adaptive" | "standard";
  selected_categories: string[];
  updated_at: string;
  progress: {
    total: number;
    completed: number;
    percent: number;
    not_started: number;
    pass: number;
    issues: number;
    na: number;
    by_category: ChecklistCategoryStat[];
  };
  items: ChecklistItem[];
  export_csv_url: string;
}

function riskBadgeClass(risk?: string): string {
  switch ((risk || "").toLowerCase()) {
    case "critical":
      return "bg-rose-600 text-white";
    case "high":
      return "bg-red-500/15 text-red-600 dark:text-red-400 border-red-500/30";
    case "moderate":
    case "medium":
      return "bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/30";
    case "low":
      return "bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/30";
    default:
      return "bg-muted text-muted-foreground";
  }
}

export function ChecklistTab({ taskId }: { taskId: string }) {
  const [templates, setTemplates] = React.useState<ComplianceTemplateMeta[]>([]);
  const [data, setData] = React.useState<TaskChecklistResponse | null>(null);
  const [selectedTpl, setSelectedTpl] = React.useState<string>("adaptive_hunter");
  const [loading, setLoading] = React.useState(true);
  const [applying, setApplying] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const [showFormatGuide, setShowFormatGuide] = React.useState(false);

  const [statusFilter, setStatusFilter] = React.useState<string>("all");
  const [categoryFilter, setCategoryFilter] = React.useState<string>("all");
  const [search, setSearch] = React.useState("");
  const [expandedObj, setExpandedObj] = React.useState<Record<string, boolean>>({});
  const [draftNotes, setDraftNotes] = React.useState<Record<string, string>>({});
  const [savingId, setSavingId] = React.useState<string | null>(null);

  const uploadRef = React.useRef<HTMLInputElement>(null);

  const loadAll = React.useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const [tplRes, taskRes] = await Promise.all([
          fetch("/model-studio-api/compliance/templates", { cache: "no-store" })
            .then((r) => (r.ok ? r.json() : null))
            .catch(() => null),
          fetch(`/model-studio-api/compliance/task?task_id=${encodeURIComponent(taskId)}`, {
            cache: "no-store",
          })
            .then((r) => (r.ok ? r.json() : null))
            .catch(() => null),
        ]);
        if (tplRes?.ok && Array.isArray(tplRes.templates)) {
          setTemplates(tplRes.templates);
        }
        if (taskRes?.ok) {
          setData(taskRes as TaskChecklistResponse);
          setSelectedTpl(taskRes.template_id || "adaptive_hunter");
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [taskId],
  );

  React.useEffect(() => {
    void loadAll(false);
  }, [loadAll]);

  async function handleApplyTemplate(tplId: string) {
    setApplying(true);
    try {
      const res = await fetch("/model-studio-api/compliance/task/apply", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          task_id: Number(taskId),
          template_id: tplId,
          preserve_existing: true,
        }),
      });
      const out = (await res.json()) as TaskChecklistResponse & { error?: string };
      if (!res.ok || !out.ok) throw new Error(out.error || `HTTP ${res.status}`);
      setData(out);
      setSelectedTpl(out.template_id);
      setCategoryFilter("all");
      setStatusFilter("all");
      toast.success(`ใช้มาตรฐาน ${out.template_name} กับ Task #${taskId} แล้ว`);
    } catch (err) {
      toast.error("เปลี่ยนมาตรฐานไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setApplying(false);
    }
  }

  async function handleUploadFile(file: File) {
    setUploading(true);
    try {
      const b64 = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const s = String(reader.result || "");
          const idx = s.indexOf(",");
          resolve(idx >= 0 ? s.slice(idx + 1) : s);
        };
        reader.onerror = () => reject(new Error("อ่านไฟล์ไม่สำเร็จ"));
        reader.readAsDataURL(file);
      });
      const res = await fetch("/model-studio-api/compliance/templates/upload", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: file.name.replace(/\.(csv|xlsx)$/i, ""),
          filename: file.name,
          content_b64: b64,
        }),
      });
      const out = (await res.json()) as {
        ok?: boolean;
        error?: string;
        template?: ComplianceTemplateMeta;
      };
      if (!res.ok || !out.ok || !out.template) {
        throw new Error(out.error || `HTTP ${res.status}`);
      }
      await handleApplyTemplate(out.template.id);
      await loadAll(true);
    } catch (err) {
      toast.error("อัปโหลดไฟล์ไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setUploading(false);
    }
  }

  async function updateItem(
    testId: string,
    patch: {
      status?: ChecklistItem["status"];
      notes?: string;
      likelihood?: string;
      impact?: string;
    },
  ) {
    setSavingId(testId);
    try {
      const res = await fetch("/model-studio-api/compliance/task/update", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          task_id: Number(taskId),
          test_id: testId,
          updated_by: "operator",
          ...patch,
        }),
      });
      const out = (await res.json()) as { ok?: boolean; error?: string };
      if (!res.ok || !out.ok) throw new Error(out.error || `HTTP ${res.status}`);
      await loadAll(true);
    } catch (err) {
      toast.error("บันทึกสถานะไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setSavingId(null);
    }
  }

  const filteredItems = React.useMemo(() => {
    const items = data?.items || [];
    const q = search.trim().toLowerCase();
    return items.filter((it) => {
      if (statusFilter !== "all" && it.status !== statusFilter) return false;
      if (categoryFilter !== "all" && it.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        it.id.toLowerCase().includes(q) ||
        it.category.toLowerCase().includes(q) ||
        it.name.toLowerCase().includes(q) ||
        (it.objectives || "").toLowerCase().includes(q) ||
        (it.notes || "").toLowerCase().includes(q)
      );
    });
  }, [data?.items, statusFilter, categoryFilter, search]);

  const prog = data?.progress;

  return (
    <div className="space-y-4">
      {/* Header Control Card */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {data?.mode === "standard" ? (
                <ShieldCheckIcon className="size-4 text-emerald-500" />
              ) : (
                <ZapIcon className="size-4 text-amber-500" />
              )}
              <CardTitle className="text-sm">
                Assessment Policy & Compliance Checklist ({data?.template_name || "Adaptive Hunter"})
              </CardTitle>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Select value={selectedTpl} onValueChange={setSelectedTpl}>
                <SelectTrigger className="h-8 w-64 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {templates.map((t) => (
                    <SelectItem key={t.id} value={t.id}>
                      {t.name} {t.item_count > 0 ? `(${t.item_count} ข้อ)` : "· Autonomous"}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button
                type="button"
                size="sm"
                disabled={applying || selectedTpl === data?.template_id}
                onClick={() => void handleApplyTemplate(selectedTpl)}
              >
                {applying ? <Loader2Icon className="size-3.5 animate-spin" /> : null}
                <span>Apply Template</span>
              </Button>
              <input
                ref={uploadRef}
                type="file"
                accept=".csv,.xlsx"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  if (f) void handleUploadFile(f);
                }}
              />
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={uploading}
                onClick={() => uploadRef.current?.click()}
              >
                {uploading ? <Loader2Icon className="size-3.5 animate-spin" /> : <UploadIcon className="size-3.5" />}
                <span>Upload CSV/XLSX</span>
              </Button>
              <Button
                type="button"
                size="sm"
                variant={showFormatGuide ? "secondary" : "ghost"}
                onClick={() => setShowFormatGuide((v) => !v)}
              >
                <HelpCircleIcon className="size-3.5" />
                <span>Format Guide</span>
              </Button>
              {data?.mode === "standard" && data.items.length > 0 && (
                <Button type="button" size="sm" variant="outline" asChild>
                  <a href={data.export_csv_url}>
                    <DownloadIcon className="size-3.5" />
                    <span>Export Excel CSV</span>
                  </a>
                </Button>
              )}
              <Button type="button" size="icon-sm" variant="ghost" onClick={() => void loadAll(false)}>
                <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
              </Button>
            </div>
          </div>
        </CardHeader>

        {showFormatGuide && (
          <CardContent className="border-t bg-muted/30 py-3 text-xs space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-medium text-foreground">
                รูปแบบไฟล์ Custom Checklist (.csv UTF-8 หรือ .xlsx Sheet แรก)
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button type="button" size="sm" variant="outline" className="h-7 text-[11px]" asChild>
                  <a href="/model-studio-api/compliance/templates/sample?style=flat">
                    <DownloadIcon className="size-3" />
                    <span>Download Sample Flat CSV</span>
                  </a>
                </Button>
                <Button type="button" size="sm" variant="outline" className="h-7 text-[11px]" asChild>
                  <a href="/model-studio-api/compliance/templates/sample?style=wstg">
                    <DownloadIcon className="size-3" />
                    <span>Download Sample WSTG CSV</span>
                  </a>
                </Button>
              </div>
            </div>
            <div className="grid gap-2 md:grid-cols-2">
              <div className="rounded-md border bg-background p-2.5 space-y-1">
                <div className="font-medium text-[11px]">
                  แบบที่ 1: Flat Table (แนะนำ — ASVS / NIST / ISO / ลูกค้าเฉพาะราย)
                </div>
                <pre className="overflow-x-auto rounded bg-muted/60 p-1.5 font-mono text-[10px] leading-relaxed">
{`Test ID,Category,Test Name,Objectives
ASVS-2.1.1,Authentication,Password Length,Verify >=12 chars
NIST-AC-2,Access Control,Account Lifecycle,Require approval`}
                </pre>
                <p className="text-[11px] text-muted-foreground">
                  รองรับ 3 คอลัมน์ (<code>Category, Test Name, Objectives</code>) โดยระบบรันรหัส <code>CHK-001</code> ให้อัตโนมัติ และรองรับชื่อคอลัมน์ Alias เช่น <code>ID/Code</code>, <code>Domain</code>, <code>Title/Control</code>, <code>Description/Criteria</code>
                </p>
              </div>
              <div className="rounded-md border bg-background p-2.5 space-y-1">
                <div className="font-medium text-[11px]">
                  แบบที่ 2: WSTG Grouped (แบบไฟล์ OWASP Excel)
                </div>
                <pre className="overflow-x-auto rounded bg-muted/60 p-1.5 font-mono text-[10px] leading-relaxed">
{`Authentication,Test Name,Objectives,Status,Notes
ASVS-2.1.1,Password Length,Verify >=12 chars,Not Started,
Access Control,Test Name,Objectives,Status,Notes
ASVS-4.1.1,Server-Side Authz,Enforce on server,Not Started,`}
                </pre>
                <p className="text-[11px] text-muted-foreground">
                  <code>Test ID</code> ต้องขึ้นต้นด้วยตัวอักษร ยาว 3-25 ตัว (A-Z, 0-9, ., _, :, -) เช่น <code>WSTG-INFO-01</code>, <code>A01:2021</code>, <code>ISO-A.8.28</code> และระบบหยุดอ่านก่อนตารางสรุปท้ายไฟล์อัตโนมัติ
                </p>
              </div>
            </div>
          </CardContent>
        )}

        {data?.mode === "standard" && prog ? (
          <CardContent className="space-y-3 pt-0">
            {/* Multi-segment progress bar */}
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-medium">
                  Completion: {prog.completed}/{prog.total} ({prog.percent}%)
                </span>
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                  <span className="text-emerald-600 dark:text-emerald-400">Pass: {prog.pass}</span>
                  <span className="text-rose-600 dark:text-rose-400">Issues: {prog.issues}</span>
                  <span className="text-slate-500">N/A: {prog.na}</span>
                  <span className="text-muted-foreground">Not Started: {prog.not_started}</span>
                </div>
              </div>
              <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-muted">
                {prog.total > 0 && (
                  <>
                    <div
                      className="bg-emerald-500 transition-all"
                      style={{ width: `${(prog.pass / prog.total) * 100}%` }}
                    />
                    <div
                      className="bg-rose-500 transition-all"
                      style={{ width: `${(prog.issues / prog.total) * 100}%` }}
                    />
                    <div
                      className="bg-slate-400 transition-all"
                      style={{ width: `${(prog.na / prog.total) * 100}%` }}
                    />
                  </>
                )}
              </div>
            </div>

            {/* Category filter chips */}
            {prog.by_category.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={() => setCategoryFilter("all")}
                  className={cn(
                    "rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition-colors",
                    categoryFilter === "all"
                      ? "border-foreground bg-foreground text-background"
                      : "border-border bg-background text-muted-foreground hover:text-foreground",
                  )}
                >
                  All Categories ({prog.total})
                </button>
                {prog.by_category.map((cat) => (
                  <button
                    key={cat.category}
                    type="button"
                    onClick={() => setCategoryFilter(cat.category)}
                    className={cn(
                      "rounded-full border px-2.5 py-0.5 text-[11px] transition-colors",
                      categoryFilter === cat.category
                        ? "border-foreground bg-foreground text-background font-medium"
                        : "border-border bg-background text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {cat.category} ({cat.done}/{cat.total})
                    {cat.issues > 0 && <span className="ml-1 font-semibold text-rose-500">· {cat.issues}!</span>}
                  </button>
                ))}
              </div>
            )}
          </CardContent>
        ) : null}
      </Card>

      {/* Body: Adaptive Hunter Callout OR Interactive Standard Checklist */}
      {loading && !data ? (
        <div className="flex items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
          <Loader2Icon className="size-5 animate-spin" />
          <span>Loading compliance checklist…</span>
        </div>
      ) : data?.mode !== "standard" ? (
        <Card className="border-dashed">
          <CardContent className="flex flex-col items-center justify-center gap-3 py-12 text-center">
            <div className="flex size-12 items-center justify-center rounded-full bg-amber-500/10">
              <ZapIcon className="size-6 text-amber-500" />
            </div>
            <div className="space-y-1">
              <h3 className="font-semibold text-sm">Active Mode: Adaptive Hunter (Autonomous Discovery)</h3>
              <p className="max-w-lg text-xs text-muted-foreground">
                ภารกิจนี้กำลังทำงานแบบอิสระเชิงรุกตาม Attack Surface จริง หากต้องการให้ Agent ตรวจไล่เรียงและบันทึกผลตามเช็กลิสต์มาตรฐาน สามารถกดเปิดใช้มาตรฐานด้านล่างได้ทันที
              </p>
            </div>
            <div className="flex flex-wrap justify-center gap-2">
              <Button type="button" size="sm" onClick={() => void handleApplyTemplate("owasp_wstg_v42")}>
                <ShieldCheckIcon className="size-3.5" />
                <span>ใช้ OWASP WSTG v4.2 (97 Checks)</span>
              </Button>
              <Button type="button" size="sm" variant="outline" onClick={() => void handleApplyTemplate("owasp_top10_2021")}>
                <span>ใช้ OWASP Top 10:2021 (10 Checks)</span>
              </Button>
              <Button type="button" size="sm" variant="outline" onClick={() => void handleApplyTemplate("owasp_api_2023")}>
                <span>ใช้ OWASP API Top 10:2023</span>
              </Button>
            </div>
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-3">
          {/* Status Filter & Search Row */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[220px] flex-1">
              <SearchIcon className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="ค้นหา Test ID (เช่น WSTG-INPV-05), ชื่อรายการ, หรือ Notes..."
                className="h-8 pr-8 pl-8 text-xs"
              />
              {search && (
                <button
                  type="button"
                  onClick={() => setSearch("")}
                  className="absolute top-1/2 right-2.5 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                >
                  <XIcon className="size-3.5" />
                </button>
              )}
            </div>
            {(["all", "Not Started", "Issues", "Pass", "N/A"] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={cn(
                  "rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors",
                  statusFilter === st
                    ? "border-foreground bg-foreground text-background"
                    : "border-border bg-card text-muted-foreground hover:text-foreground",
                )}
              >
                {st === "all" ? `All (${data.items.length})` : st}
              </button>
            ))}
          </div>

          {/* Checklist Items */}
          <div className="space-y-2">
            {filteredItems.map((it) => {
              const showObj = !!expandedObj[it.id];
              const noteVal = draftNotes[it.id] !== undefined ? draftNotes[it.id] : it.notes;
              const isDirty = draftNotes[it.id] !== undefined && draftNotes[it.id] !== it.notes;
              const isSaving = savingId === it.id;

              return (
                <div key={it.id} className="rounded-xl border bg-card p-3 shadow-xs">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge variant="outline" className="font-mono text-[11px]">
                          {it.id}
                        </Badge>
                        <span className="text-[11px] text-muted-foreground">{it.category}</span>
                        {it.risk && (
                          <Badge className={cn("h-4 border px-1.5 text-[10px]", riskBadgeClass(it.risk))}>
                            Risk: {it.risk}
                          </Badge>
                        )}
                        {it.finding_id ? (
                          <Badge variant="destructive" className="h-4 px-1.5 font-mono text-[10px]">
                            Finding #{it.finding_id}
                          </Badge>
                        ) : null}
                      </div>
                      <div className="font-medium text-sm">{it.name}</div>
                      {it.objectives && (
                        <div>
                          <button
                            type="button"
                            onClick={() => setExpandedObj((p) => ({ ...p, [it.id]: !p[it.id] }))}
                            className="text-[11px] text-primary hover:underline"
                          >
                            {showObj ? "ซ่อน Objectives" : "ดู Objectives"}
                          </button>
                          {showObj && (
                            <pre className="mt-1 rounded-md bg-muted/50 p-2 font-sans text-xs whitespace-pre-wrap text-muted-foreground">
                              {it.objectives}
                            </pre>
                          )}
                        </div>
                      )}
                    </div>

                    {/* Inline Status Selector & OWASP Risk Bands */}
                    <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                      {it.status === "Pass" && <CheckCircle2Icon className="size-4 text-emerald-500" />}
                      {it.status === "Issues" && <ShieldAlertIcon className="size-4 text-rose-500" />}
                      <select
                        value={it.status}
                        disabled={isSaving}
                        onChange={(e) =>
                          void updateItem(it.id, { status: e.target.value as ChecklistItem["status"] })
                        }
                        className="h-8 rounded-md border bg-background px-2 text-xs font-medium"
                      >
                        <option value="Not Started">Not Started</option>
                        <option value="Pass">Pass</option>
                        <option value="Issues">Issues</option>
                        <option value="N/A">N/A</option>
                      </select>

                      {it.status === "Issues" && (
                        <>
                          <select
                            title="Likelihood"
                            value={typeof it.likelihood === "string" ? it.likelihood : ""}
                            onChange={(e) => void updateItem(it.id, { likelihood: e.target.value })}
                            className="h-8 rounded-md border bg-background px-1.5 text-[11px]"
                          >
                            <option value="">Likelihood</option>
                            <option value="Low">L: Low</option>
                            <option value="Moderate">L: Moderate</option>
                            <option value="High">L: High</option>
                          </select>
                          <select
                            title="Impact"
                            value={typeof it.impact === "string" ? it.impact : ""}
                            onChange={(e) => void updateItem(it.id, { impact: e.target.value })}
                            className="h-8 rounded-md border bg-background px-1.5 text-[11px]"
                          >
                            <option value="">Impact</option>
                            <option value="Low">I: Low</option>
                            <option value="Moderate">I: Moderate</option>
                            <option value="High">I: High</option>
                          </select>
                        </>
                      )}
                    </div>
                  </div>

                  {/* Notes input */}
                  <div className="mt-2 flex items-center gap-2">
                    <Input
                      value={noteVal}
                      onChange={(e) => setDraftNotes((p) => ({ ...p, [it.id]: e.target.value }))}
                      placeholder="บันทึก Notes / หลักฐาน / เหตุผลที่ Pass หรือ N/A..."
                      className="h-7 flex-1 text-xs"
                    />
                    {isDirty && (
                      <Button
                        type="button"
                        size="sm"
                        disabled={isSaving}
                        onClick={() => void updateItem(it.id, { notes: noteVal })}
                        className="h-7 text-xs"
                      >
                        {isSaving ? <Loader2Icon className="size-3 animate-spin" /> : "Save"}
                      </Button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
