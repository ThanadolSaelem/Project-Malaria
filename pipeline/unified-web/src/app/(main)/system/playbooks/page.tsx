"use client";

import * as React from "react";
import Link from "next/link";
import { toast } from "sonner";
import {
  BrainCircuitIcon,
  CopyIcon,
  DatabaseIcon,
  DownloadIcon,
  ExternalLinkIcon,
  FlameIcon,
  Loader2Icon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  SparklesIcon,
  TagIcon,
  Trash2Icon,
  UploadIcon,
  WrenchIcon,
  XIcon,
} from "lucide-react";

import { Markdown } from "@/components/markdown";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { cn, copyText } from "@/lib/utils";

type PlaybookItem = Awaited<ReturnType<typeof api.enterpriseListPlaybooks>>["playbooks"][number];
type EmbeddingStatus = NonNullable<Awaited<ReturnType<typeof api.enterpriseListPlaybooks>>["embedding_status"]>;

type SourceFilter = "all" | "crystallized_technique" | "manual" | "auto";

const DEFAULT_PLAYBOOK_TEMPLATE = `## 1. Fingerprint & Trigger Signals
- Target indicators, headers, error patterns, or endpoints that trigger this technique.

## 2. Step-by-Step Verification Pipeline
1. Establish baseline normal request on <BASE_URL><ENDPOINT>.
2. Perform controlled differential test with placeholder parameters.

## 3. Bypass Tricks & Payload Patterns
- Encoding / header / parameter tricks verified in practice.

## 4. Proof Oracle (Anti-False-Positive Bar)
- Objective evidence required to confirm a genuine finding.`;

function fmtTime(ts?: string) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString("en-GB", {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function sourceBadgeLabel(kind?: string) {
  switch (kind) {
    case "crystallized_technique":
      return "Crystallized";
    case "manual":
      return "Manual";
    case "rsi_lesson":
      return "RSI Lesson";
    case "recon_pattern":
      return "Recon Pattern";
    case "finding":
      return "Finding";
    default:
      return kind || "Playbook";
  }
}

export default function PlaybooksPage() {
  const [playbooks, setPlaybooks] = React.useState<PlaybookItem[]>([]);
  const [totalStore, setTotalStore] = React.useState(0);
  const [embedStatus, setEmbedStatus] = React.useState<EmbeddingStatus | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [syncing, setSyncing] = React.useState(false);
  const [reembedding, setReembedding] = React.useState(false);
  const [exporting, setExporting] = React.useState(false);
  const [importing, setImporting] = React.useState(false);
  const importInputRef = React.useRef<HTMLInputElement>(null);

  const [queryInput, setQueryInput] = React.useState("");
  const [activeQuery, setActiveQuery] = React.useState("");
  const [sourceFilter, setSourceFilter] = React.useState<SourceFilter>("all");
  const [selectedTag, setSelectedTag] = React.useState<string>("");
  const [selectedId, setSelectedId] = React.useState<number | null>(null);

  // Create / Edit Sheet state
  const [editorOpen, setEditorOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [editingFingerprint, setEditingFingerprint] = React.useState<string>("");
  const [formTitle, setFormTitle] = React.useState("");
  const [formVulnClass, setFormVulnClass] = React.useState("");
  const [formTactic, setFormTactic] = React.useState("");
  const [formSourceKind, setFormSourceKind] = React.useState<"crystallized_technique" | "manual">("crystallized_technique");
  const [formTags, setFormTags] = React.useState("");
  const [formBody, setFormBody] = React.useState("");

  // Delete confirmation state
  const [deleteTarget, setDeleteTarget] = React.useState<PlaybookItem | null>(null);
  const [deleting, setDeleting] = React.useState(false);

  const loadPlaybooks = React.useCallback(async (qStr: string) => {
    setLoading(true);
    try {
      const res = await api.enterpriseListPlaybooks({ q: qStr.trim() || undefined, limit: 150 });
      const items = res.playbooks ?? [];
      setPlaybooks(items);
      setTotalStore(res.total_store ?? items.length);
      if (res.embedding_status) setEmbedStatus(res.embedding_status);
      setSelectedId((prev) => {
        if (prev != null && items.some((p) => p.id === prev)) return prev;
        return items[0]?.id ?? null;
      });
    } catch (err) {
      toast.error("โหลดคลัง Playbook ไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadPlaybooks("");
  }, [loadPlaybooks]);

  const topTags = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const pb of playbooks) {
      for (const t of pb.tech_tags || []) {
        const clean = t.trim().toLowerCase();
        if (clean) counts.set(clean, (counts.get(clean) ?? 0) + 1);
      }
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 14)
      .map(([tag, count]) => ({ tag, count }));
  }, [playbooks]);

  const filteredPlaybooks = React.useMemo(() => {
    return playbooks.filter((pb) => {
      if (sourceFilter === "crystallized_technique" && pb.source_kind !== "crystallized_technique") return false;
      if (sourceFilter === "manual" && pb.source_kind !== "manual") return false;
      if (sourceFilter === "auto" && (pb.source_kind === "crystallized_technique" || pb.source_kind === "manual")) {
        return false;
      }
      if (selectedTag) {
        const tags = (pb.tech_tags || []).map((t) => t.trim().toLowerCase());
        if (!tags.includes(selectedTag)) return false;
      }
      return true;
    });
  }, [playbooks, sourceFilter, selectedTag]);

  const selected = React.useMemo(
    () => filteredPlaybooks.find((p) => p.id === selectedId) ?? filteredPlaybooks[0] ?? null,
    [filteredPlaybooks, selectedId],
  );

  function openCreateSheet() {
    setEditingFingerprint("");
    setFormTitle("");
    setFormVulnClass("");
    setFormTactic("");
    setFormSourceKind("crystallized_technique");
    setFormTags("");
    setFormBody(DEFAULT_PLAYBOOK_TEMPLATE);
    setEditorOpen(true);
  }

  function openEditSheet(pb: PlaybookItem) {
    setEditingFingerprint(pb.fingerprint || "");
    setFormTitle(pb.title || "");
    setFormVulnClass(pb.vuln_class || "");
    setFormTactic(pb.tactic || "");
    setFormSourceKind(pb.source_kind === "manual" ? "manual" : "crystallized_technique");
    setFormTags((pb.tech_tags || []).join(", "));
    setFormBody(pb.playbook_text || "");
    setEditorOpen(true);
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!formTitle.trim() || !formBody.trim()) {
      toast.error("กรุณาระบุ Title และเนื้อหา Playbook");
      return;
    }
    setSaving(true);
    try {
      const tags = formTags
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      await api.enterpriseSavePlaybook({
        fingerprint: editingFingerprint || undefined,
        title: formTitle.trim(),
        vuln_class: formVulnClass.trim() || undefined,
        tactic: formTactic.trim() || undefined,
        source_kind: formSourceKind,
        tech_tags: tags,
        playbook_text: formBody.trim(),
      });
      toast.success(editingFingerprint ? "อัปเดต Playbook แล้ว" : "บันทึก Playbook ใหม่ลงคลัง pgvector แล้ว");
      setEditorOpen(false);
      await loadPlaybooks(activeQuery);
    } catch (err) {
      toast.error("บันทึก Playbook ไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function handleSync() {
    setSyncing(true);
    try {
      const res = await api.enterpriseSyncPlaybooks(0);
      toast.success(`ซิงก์ Playbook จาก Findings ทั้งหมดสำเร็จ (+${res.synced}, รวม ${res.total_store} รายการ)`);
      await loadPlaybooks(activeQuery);
    } catch (err) {
      toast.error("ซิงก์ Playbook ไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setSyncing(false);
    }
  }

  async function handleReembed() {
    setReembedding(true);
    try {
      const res = await api.enterpriseReembedPlaybooks(true);
      if (res.embedding_status) setEmbedStatus(res.embedding_status);
      toast.success(
        `Re-embed Neural ${res.embedding_status?.dim ?? 1024}-dim สำเร็จ (${res.playbooks_updated} playbooks, ${res.doc_chunks_updated} chunks · ${res.elapsed_ms}ms)`,
      );
      await loadPlaybooks(activeQuery);
    } catch (err) {
      toast.error("Re-embed ไม่สำเร็จ (ตรวจสอบว่าสล็อต Embedding :8095 เปิดอยู่): " + (err as Error).message);
    } finally {
      setReembedding(false);
    }
  }

  async function handleExportJson() {
    setExporting(true);
    try {
      const bundle = await api.enterpriseExportPlaybooks();
      const jsonStr = JSON.stringify(
        {
          version: bundle.version || "1.0",
          exported_at: bundle.exported_at || new Date().toISOString(),
          count: bundle.count ?? bundle.playbooks?.length ?? 0,
          playbooks: bundle.playbooks ?? [],
        },
        null,
        2,
      );
      const blob = new Blob([jsonStr], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      const stamp = new Date().toISOString().slice(0, 10);
      a.href = url;
      a.download = `malaria-playbooks-${stamp}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success(`ส่งออก Playbook จำนวน ${bundle.count ?? bundle.playbooks?.length ?? 0} รายการเป็นไฟล์ .json แล้ว`);
    } catch (err) {
      toast.error("Export JSON ไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setExporting(false);
    }
  }

  async function handleImportJson(file: File) {
    setImporting(true);
    try {
      const text = await file.text();
      const parsed: unknown = JSON.parse(text);
      const items = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === "object" && Array.isArray((parsed as { playbooks?: unknown }).playbooks)
          ? (parsed as { playbooks: unknown[] }).playbooks
          : null;
      if (!items || items.length === 0) {
        throw new Error("ไม่พบรายการ playbooks ในไฟล์ JSON (ต้องเป็น array หรือ { playbooks: [...] })");
      }
      const res = await api.enterpriseImportPlaybooks(items as Record<string, unknown>[]);
      toast.success(
        `นำเข้า Playbook สำเร็จ ${res.imported} รายการ${res.skipped ? ` (ข้าม ${res.skipped})` : ""} — รวมในคลัง ${res.total_store} รายการ`,
      );
      await loadPlaybooks(activeQuery);
    } catch (err) {
      toast.error("Import JSON ไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setImporting(false);
    }
  }

  async function handleConfirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.enterpriseDeletePlaybook(deleteTarget.id);
      toast.success(`ลบ "${deleteTarget.title}" แล้ว`);
      if (selectedId === deleteTarget.id) setSelectedId(null);
      setDeleteTarget(null);
      await loadPlaybooks(activeQuery);
    } catch (err) {
      toast.error("ลบไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setDeleting(false);
    }
  }

  function handleSearchSubmit(e: React.FormEvent) {
    e.preventDefault();
    const q = queryInput.trim();
    setActiveQuery(q);
    void loadPlaybooks(q);
  }

  return (
    <div className="flex h-[calc(100vh-8.5rem)] min-h-[540px] flex-col gap-3">
      {/* Header Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-card px-4 py-3">
        <div className="flex items-center gap-2.5">
          <div className="flex size-8 items-center justify-center rounded-lg bg-primary/10 text-primary">
            <BrainCircuitIcon className="size-4" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-sm font-semibold tracking-tight">Playbook Library</h1>
              <Badge variant="secondary" className="font-mono text-[11px]">
                <DatabaseIcon className="mr-1 size-3" />
                {totalStore} Playbooks
              </Badge>
              {embedStatus && (
                <Badge
                  variant="outline"
                  className={cn(
                    "font-mono text-[11px]",
                    embedStatus.online
                      ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                      : "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400",
                  )}
                  title={
                    embedStatus.online
                      ? `Dual-column Neural RAG (${embedStatus.model} · ${embedStatus.dim}-dim · ${embedStatus.url})`
                      : `Embedding server offline — ใช้งานโหมด 256-dim Hash Fallback อัตโนมัติ (${embedStatus.last_error || embedStatus.url})`
                  }
                >
                  {embedStatus.online
                    ? `Neural ${embedStatus.dim}d · ${embedStatus.playbooks_neural}/${embedStatus.playbooks_total}`
                    : "Hash 256d Fallback"}
                </Badge>
              )}
            </div>
            <p className="text-xs text-muted-foreground">
              คลังเทคนิค pgvector กลางสำหรับทุกภารกิจ (ดึงใช้อัตโนมัติเมื่อ Tech Stack ตรงกัน)
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={importInputRef}
            type="file"
            accept=".json,application/json"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (f) void handleImportJson(f);
            }}
          />
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={exporting}
            onClick={() => void handleExportJson()}
            title="ส่งออกคลัง Playbook ทั้งหมดเป็นไฟล์ .json เพื่อย้ายไปเครื่องอื่น"
          >
            {exporting ? <Loader2Icon className="size-3.5 animate-spin" /> : <DownloadIcon className="size-3.5" />}
            <span>Export JSON</span>
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={importing}
            onClick={() => importInputRef.current?.click()}
            title="นำเข้าไฟล์ .json ที่ส่งออกจากเครื่องอื่นเข้าคลัง pgvector"
          >
            {importing ? <Loader2Icon className="size-3.5 animate-spin" /> : <UploadIcon className="size-3.5" />}
            <span>Import JSON</span>
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={reembedding}
            onClick={() => void handleReembed()}
            title="Re-embed Playbooks & Project Knowledge Chunks ด้วย Qwen3-Embedding 1024-dim"
          >
            {reembedding ? <Loader2Icon className="size-3.5 animate-spin" /> : <BrainCircuitIcon className="size-3.5" />}
            <span>Re-embed</span>
          </Button>
          <Button type="button" size="sm" variant="outline" disabled={syncing} onClick={() => void handleSync()}>
            {syncing ? <Loader2Icon className="size-3.5 animate-spin" /> : <SparklesIcon className="size-3.5" />}
            <span>Sync from Findings</span>
          </Button>
          <Button type="button" size="sm" onClick={openCreateSheet}>
            <PlusIcon className="size-3.5" />
            <span>New Playbook</span>
          </Button>
          <Button
            type="button"
            size="icon-sm"
            variant="ghost"
            onClick={() => void loadPlaybooks(activeQuery)}
            title="Refresh"
          >
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>
      </div>

      {/* Search + Filters */}
      <div className="flex flex-col gap-2 rounded-xl border bg-card px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <form onSubmit={handleSearchSubmit} className="relative flex min-w-60 flex-1 items-center gap-1.5">
            <div className="relative flex-1">
              <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={queryInput}
                onChange={(e) => setQueryInput(e.target.value)}
                placeholder="ค้นหาแบบ Semantic (เช่น jwt kid sqli, idor laravel, waf bypass upload)..."
                className="h-8 pr-7 pl-8 text-xs"
              />
              {queryInput && (
                <button
                  type="button"
                  onClick={() => {
                    setQueryInput("");
                    if (activeQuery) {
                      setActiveQuery("");
                      void loadPlaybooks("");
                    }
                  }}
                  className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                >
                  <XIcon className="size-3.5" />
                </button>
              )}
            </div>
            <Button type="submit" size="sm" variant="secondary" className="h-8 px-3 text-xs">
              Search
            </Button>
          </form>

          {/* Source Kind Filter Pills */}
          <div className="flex flex-wrap items-center gap-1">
            {(
              [
                { id: "all", label: "All" },
                { id: "crystallized_technique", label: "Crystallized" },
                { id: "manual", label: "Manual" },
                { id: "auto", label: "Auto / Findings" },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setSourceFilter(f.id)}
                className={cn(
                  "rounded-full border px-2.5 py-0.5 text-[11px] font-medium transition-colors",
                  sourceFilter === f.id
                    ? "border-foreground bg-foreground text-background"
                    : "border-border bg-background text-muted-foreground hover:text-foreground",
                )}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        {/* Dynamic Tech Tag Chips */}
        {topTags.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
            <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
              <TagIcon className="size-3" /> Tags:
            </span>
            {selectedTag && (
              <button
                type="button"
                onClick={() => setSelectedTag("")}
                className="rounded-full border border-border px-2 py-0.5 text-[10px] text-muted-foreground hover:text-foreground"
              >
                Clear tag ×
              </button>
            )}
            {topTags.map(({ tag, count }) => (
              <button
                key={tag}
                type="button"
                onClick={() => setSelectedTag((cur) => (cur === tag ? "" : tag))}
                className={cn(
                  "rounded-full border px-2 py-0.5 font-mono text-[10px] transition-colors",
                  selectedTag === tag
                    ? "border-primary bg-primary text-primary-foreground"
                    : "border-border bg-muted/40 text-muted-foreground hover:text-foreground",
                )}
              >
                {tag} ({count})
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Main Split View */}
      {loading && playbooks.length === 0 ? (
        <div className="flex flex-1 items-center justify-center gap-2 rounded-xl border bg-card text-sm text-muted-foreground">
          <Loader2Icon className="size-5 animate-spin" />
          <span>Loading pgvector Playbook Library…</span>
        </div>
      ) : filteredPlaybooks.length === 0 ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 rounded-xl border border-dashed bg-card p-8 text-center">
          <BrainCircuitIcon className="size-10 text-muted-foreground/50" />
          <div className="space-y-1">
            <p className="text-sm font-medium">
              {playbooks.length === 0 ? "ยังไม่มี Playbook ในคลัง pgvector" : "ไม่พบ Playbook ที่ตรงกับเงื่อนไข"}
            </p>
            <p className="max-w-md text-xs text-muted-foreground">
              คุณสามารถกด <strong>New Playbook</strong> เพื่อเพิ่มเอง, กด <strong>Sync from Findings</strong> เพื่อดึงจากงานเก่า, หรือแนบไฟล์เฉลยใน <strong>AI Pentest Studio</strong> ให้โมเดลช่วยสกัดเก็บเป็น Playbook ได้เลย
            </p>
          </div>
          {playbooks.length === 0 && (
            <div className="flex flex-wrap justify-center gap-2">
              <Button type="button" size="sm" onClick={openCreateSheet}>
                <PlusIcon className="size-3.5" />
                <span>New Playbook</span>
              </Button>
              <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={reembedding}
            onClick={() => void handleReembed()}
            title="Re-embed Playbooks & Project Knowledge Chunks ด้วย Qwen3-Embedding 1024-dim"
          >
            {reembedding ? <Loader2Icon className="size-3.5 animate-spin" /> : <BrainCircuitIcon className="size-3.5" />}
            <span>Re-embed</span>
          </Button>
          <Button type="button" size="sm" variant="outline" disabled={syncing} onClick={() => void handleSync()}>
                <SparklesIcon className="size-3.5" />
                <span>Sync from Findings</span>
              </Button>
            </div>
          )}
        </div>
      ) : (
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-12">
          {/* Left: Playbook List */}
          <ScrollArea className="min-h-0 rounded-xl border bg-card lg:col-span-5">
            <div className="divide-y p-1.5">
              {filteredPlaybooks.map((pb) => {
                const isSelected = selected?.id === pb.id;
                const tags = pb.tech_tags || [];
                return (
                  <button
                    key={pb.id}
                    type="button"
                    onClick={() => setSelectedId(pb.id)}
                    className={cn(
                      "flex w-full flex-col gap-1.5 rounded-lg p-3 text-left transition-colors",
                      isSelected ? "bg-accent text-accent-foreground" : "hover:bg-muted/50",
                    )}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="line-clamp-2 text-xs font-semibold leading-snug">{pb.title}</span>
                      <Badge
                        variant={pb.source_kind === "crystallized_technique" ? "default" : "secondary"}
                        className="shrink-0 px-1.5 py-0 text-[10px]"
                      >
                        {sourceBadgeLabel(pb.source_kind)}
                      </Badge>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-[10px] text-muted-foreground">
                      {pb.vuln_class && <span className="font-mono">{pb.vuln_class}</span>}
                      {pb.tactic && <span>· {pb.tactic}</span>}
                      {typeof pb.success_count === "number" && pb.success_count > 0 && (
                        <span className="inline-flex items-center gap-0.5 text-amber-600 dark:text-amber-400">
                          · <FlameIcon className="size-2.5" /> {pb.success_count}w
                        </span>
                      )}
                      {typeof pb.similarity === "number" && activeQuery && (
                        <span className="font-mono text-emerald-600 dark:text-emerald-400">
                          · {(pb.similarity * 100).toFixed(0)}% match
                        </span>
                      )}
                    </div>

                    {tags.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {tags.slice(0, 4).map((t) => (
                          <span
                            key={t}
                            className="rounded bg-background/80 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground ring-1 ring-border"
                          >
                            {t}
                          </span>
                        ))}
                        {tags.length > 4 && (
                          <span className="text-[10px] text-muted-foreground">+{tags.length - 4}</span>
                        )}
                      </div>
                    )}
                  </button>
                );
              })}
            </div>
          </ScrollArea>

          {/* Right: Playbook Detail */}
          <ScrollArea className="min-h-0 rounded-xl border bg-card lg:col-span-7">
            {selected ? (
              <div className="space-y-4 p-4">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b pb-3">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant={selected.source_kind === "crystallized_technique" ? "default" : "secondary"}>
                        {sourceBadgeLabel(selected.source_kind)}
                      </Badge>
                      {selected.vuln_class && (
                        <Badge variant="outline" className="font-mono text-[11px]">
                          {selected.vuln_class}
                        </Badge>
                      )}
                      {selected.tactic && (
                        <Badge variant="outline" className="text-[11px]">
                          {selected.tactic}
                        </Badge>
                      )}
                      {selected.skill_slug && (
                        <Badge variant="secondary" className="gap-1 text-[11px]" asChild>
                          <Link href="/system/skills">
                            <WrenchIcon className="size-3" />
                            <span>{selected.skill_slug}</span>
                          </Link>
                        </Badge>
                      )}
                      {selected.source_task_id ? (
                        <Badge variant="outline" className="gap-1 text-[11px]" asChild>
                          <Link href={`/function/tasks/detail?id=${selected.source_task_id}&tab=vector_store`}>
                            <span>Task #{selected.source_task_id}</span>
                            <ExternalLinkIcon className="size-2.5" />
                          </Link>
                        </Badge>
                      ) : null}
                    </div>
                    <h2 className="text-base font-semibold leading-snug">{selected.title}</h2>
                    <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-muted-foreground">
                      <span>ID #{selected.id}</span>
                      <span>Updated {fmtTime(selected.updated_at)}</span>
                      {typeof selected.hit_count === "number" && <span>Hits: {selected.hit_count}</span>}
                      {selected.fingerprint && <span className="truncate max-w-xs">fp: {selected.fingerprint}</span>}
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5">
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        void copyText(`# ${selected.title}\n\n${selected.playbook_text}`);
                        toast.success("คัดลอก Playbook Markdown แล้ว");
                      }}
                    >
                      <CopyIcon className="size-3.5" />
                      <span>Copy</span>
                    </Button>
                    <Button type="button" size="sm" variant="outline" onClick={() => openEditSheet(selected)}>
                      <PencilIcon className="size-3.5" />
                      <span>Edit</span>
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="text-destructive hover:text-destructive"
                      onClick={() => setDeleteTarget(selected)}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </div>

                {(selected.tech_tags || []).length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(selected.tech_tags || []).map((t) => (
                      <Badge key={t} variant="secondary" className="font-mono text-[10px]">
                        {t}
                      </Badge>
                    ))}
                  </div>
                )}

                <div className="prose-sm max-w-none text-xs">
                  <Markdown text={selected.playbook_text || ""} />
                </div>
              </div>
            ) : null}
          </ScrollArea>
        </div>
      )}

      {/* Create / Edit Playbook Sheet */}
      <Sheet open={editorOpen} onOpenChange={setEditorOpen}>
        <SheetContent side="right" className="flex w-full flex-col sm:max-w-xl">
          <SheetHeader className="border-b pb-3">
            <SheetTitle>{editingFingerprint ? "Edit Playbook" : "New Reusable Playbook"}</SheetTitle>
            <SheetDescription>
              บันทึกลง PostgreSQL pgvector เพื่อให้งานอื่นค้นหาและดึงไปใช้ซ้ำอัตโนมัติ
            </SheetDescription>
          </SheetHeader>

          <form onSubmit={handleSave} className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-4">
            <div className="space-y-1.5">
              <Label htmlFor="pb-title">Title *</Label>
              <Input
                id="pb-title"
                value={formTitle}
                onChange={(e) => setFormTitle(e.target.value)}
                placeholder="e.g. JWT Kid Header SQLi Auth Bypass"
                required
              />
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="space-y-1.5">
                <Label htmlFor="pb-vuln">Vuln Class / CWE</Label>
                <Input
                  id="pb-vuln"
                  value={formVulnClass}
                  onChange={(e) => setFormVulnClass(e.target.value)}
                  placeholder="e.g. CWE-639 / IDOR"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="pb-tactic">Tactic</Label>
                <Input
                  id="pb-tactic"
                  value={formTactic}
                  onChange={(e) => setFormTactic(e.target.value)}
                  placeholder="e.g. Auth Bypass"
                />
              </div>
              <div className="space-y-1.5">
                <Label>Source Kind</Label>
                <Select
                  value={formSourceKind}
                  onValueChange={(v) => setFormSourceKind(v === "manual" ? "manual" : "crystallized_technique")}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="crystallized_technique">Crystallized (Priority)</SelectItem>
                    <SelectItem value="manual">Manual Note</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="pb-tags">Tech Tags (comma-separated)</Label>
              <Input
                id="pb-tags"
                value={formTags}
                onChange={(e) => setFormTags(e.target.value)}
                placeholder="e.g. jwt, sqli, auth-session, nodejs"
              />
            </div>

            <div className="flex min-h-0 flex-1 flex-col space-y-1.5">
              <Label htmlFor="pb-body">Playbook Content (Markdown) *</Label>
              <Textarea
                id="pb-body"
                value={formBody}
                onChange={(e) => setFormBody(e.target.value)}
                className="min-h-[260px] flex-1 font-mono text-xs"
                required
              />
            </div>

            <SheetFooter className="border-t px-0 pt-3">
              <Button type="button" variant="outline" onClick={() => setEditorOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={saving}>
                {saving && <Loader2Icon className="size-3.5 animate-spin" />}
                <span>{editingFingerprint ? "Save Changes" : "Save Playbook"}</span>
              </Button>
            </SheetFooter>
          </form>
        </SheetContent>
      </Sheet>

      {/* Delete Confirmation */}
      <AlertDialog open={!!deleteTarget} onOpenChange={(o) => !o && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>ลบ Playbook นี้ใช่ไหม?</AlertDialogTitle>
            <AlertDialogDescription>
              รายการ <strong>{deleteTarget?.title}</strong> จะถูกลบออกจากคลัง pgvector ถาวร
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>ยกเลิก</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting}
              onClick={(e) => {
                e.preventDefault();
                void handleConfirmDelete();
              }}
            >
              {deleting ? "กำลังลบ..." : "ลบถาวร"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
