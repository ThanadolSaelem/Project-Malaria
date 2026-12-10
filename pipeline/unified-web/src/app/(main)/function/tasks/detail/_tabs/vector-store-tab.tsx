"use client";

import * as React from "react";

import {
  ArrowDownToLineIcon,
  BrainCircuitIcon,
  CopyIcon,
  DatabaseIcon,
  FlameIcon,
  Loader2Icon,
  RefreshCwIcon,
  SearchIcon,
  SparklesIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn, copyText } from "@/lib/utils";

interface VectorLogItem {
  id: string;
  task_id: number;
  action: "retrieve" | "store";
  doc_type?: string;
  tech_tags?: string[];
  query: string;
  result?: string;
  initiator?: string;
  executor?: string;
  created_at: string;
}

interface PlaybookRecord {
  id: number;
  fingerprint?: string;
  title: string;
  vuln_class?: string;
  tactic?: string;
  tech_tags?: string[];
  playbook_text: string;
  source_kind?: string;
  source_task_id?: number | null;
  skill_slug?: string;
  hit_count?: number;
  updated_at?: string;
}

interface LearnedSkillRecord {
  slug: string;
  name?: string;
  title?: string;
  description?: string;
  path?: string;
}

interface VectorStoreResponse {
  ok: boolean;
  task_id: number;
  summary: {
    total_playbooks: number;
    total_hits: number;
    task_playbooks: number;
    learned_skills_count: number;
    logs_count: number;
  };
  logs: VectorLogItem[];
  playbooks: PlaybookRecord[];
  learned_skills: LearnedSkillRecord[];
}

function formatTime(iso?: string): string {
  if (!iso) return "";
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleTimeString("en-GB", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  } catch {
    return iso;
  }
}

const VectorLogCard = React.memo(function VectorLogCard({ log }: { log: VectorLogItem }) {
  const [expanded, setExpanded] = React.useState(false);
  const isStore = log.action === "store";

  return (
    <div className="flex flex-col items-start">
      <div className={cn("bg-card text-card-foreground max-w-full rounded-xl border p-3 shadow-sm", expanded && "w-full")}>
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
            <span className="inline-flex items-center gap-1.5">
              {isStore ? (
                <DatabaseIcon className="size-4 text-emerald-500" />
              ) : (
                <ArrowDownToLineIcon className="size-4 text-sky-500" />
              )}
              <span>
                {isStore ? "Stored in memory" : "Retrieved from memory"}
                {log.doc_type ? ` (${log.doc_type})` : ""}
              </span>
            </span>
          </div>

          <p className="break-words text-sm text-foreground/90">{log.query}</p>

          {log.tech_tags && log.tech_tags.length > 0 && (
            <div className="mt-1 flex flex-wrap gap-1">
              {log.tech_tags.slice(0, 8).map((tag) => (
                <Badge key={tag} variant="outline" className="h-4 px-1.5 font-mono text-[10px]">
                  {tag}
                </Badge>
              ))}
            </div>
          )}
        </div>

        {log.result ? (
          <div className="mt-2 text-xs text-muted-foreground">
            <button
              type="button"
              onClick={() => setExpanded((v) => !v)}
              className="cursor-pointer font-medium hover:text-foreground"
            >
              {expanded ? "Hide details" : "Show details"}
            </button>
            {expanded && (
              <>
                <div className="my-2.5 border-t" />
                <div className="prose-xs max-w-none break-words text-foreground">
                  <Markdown text={log.result} />
                </div>
              </>
            )}
          </div>
        ) : null}
      </div>

      <div className="mt-1 flex items-center gap-1.5 px-1 text-xs text-muted-foreground">
        <span className="font-mono text-[11px]">
          {log.initiator || "agent"} → {log.executor || "pgvector"}
        </span>
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              type="button"
              onClick={() => {
                void copyText(`${log.query}\n\n${log.result || ""}`);
                toast.success("คัดลอกข้อมูล Vector Store แล้ว");
              }}
              className="rounded p-0.5 hover:text-foreground"
            >
              <CopyIcon className="size-3" />
            </button>
          </TooltipTrigger>
          <TooltipContent>Copy</TooltipContent>
        </Tooltip>
        <span className="font-mono text-muted-foreground/60">{formatTime(log.created_at)}</span>
      </div>
    </div>
  );
});

export function VectorStoreTab({
  taskId,
  onCountChange,
}: {
  taskId: string;
  onCountChange?: (total: number) => void;
}) {
  const [data, setData] = React.useState<VectorStoreResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [subView, setSubView] = React.useState<"logs" | "playbooks" | "skills">("logs");
  const [search, setSearch] = React.useState("");
  const [semanticQuery, setSemanticQuery] = React.useState("");
  const [querying, setQuerying] = React.useState(false);
  const [crystallizing, setCrystallizing] = React.useState(false);
  const [expandedPlaybookId, setExpandedPlaybookId] = React.useState<number | null>(null);

  const load = React.useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await fetch(
          `/model-studio-api/observability/vector-store?task_id=${encodeURIComponent(taskId)}`,
          { cache: "no-store" },
        );
        const parsed = (await res.json()) as VectorStoreResponse;
        if (parsed?.ok) {
          setData(parsed);
          onCountChange?.(parsed.summary?.total_playbooks ?? 0);
        }
      } catch {
        // Keep last state
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [taskId, onCountChange],
  );

  React.useEffect(() => {
    void load(false);
  }, [load]);

  async function handleSemanticQuery(e: React.FormEvent) {
    e.preventDefault();
    const q = semanticQuery.trim();
    if (!q) return;
    setQuerying(true);
    try {
      const res = await fetch("/model-studio-api/observability/vector-store/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ task_id: Number(taskId), query: q, limit: 8 }),
      });
      const out = (await res.json()) as { ok: boolean; count?: number; error?: string };
      if (!res.ok || !out.ok) throw new Error(out.error || `HTTP ${res.status}`);
      setSemanticQuery("");
      setSubView("logs");
      await load(true);
      toast.success(`ดึงความรู้จาก pgvector พบ ${out.count ?? 0} เทคนิค`);
    } catch (err) {
      toast.error("Query ไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setQuerying(false);
    }
  }

  async function handleCrystallize() {
    setCrystallizing(true);
    try {
      const res = await fetch("/model-studio-api/learning/crystallize", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ task_id: Number(taskId), use_llm: true, force: false }),
      });
      const out = (await res.json()) as { ok: boolean; saved_playbooks?: number; error?: string };
      if (!res.ok || !out.ok) throw new Error(out.error || `HTTP ${res.status}`);
      await load(true);
      toast.success(`Crystallize ความรู้จาก Task #${taskId} ลง pgvector เรียบร้อย`);
    } catch (err) {
      toast.error("Crystallize ไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setCrystallizing(false);
    }
  }

  const qLow = search.trim().toLowerCase();
  const logs = React.useMemo(
    () =>
      (data?.logs || []).filter(
        (l) =>
          !qLow ||
          l.query.toLowerCase().includes(qLow) ||
          (l.result || "").toLowerCase().includes(qLow) ||
          (l.tech_tags || []).some((t) => t.toLowerCase().includes(qLow)),
      ),
    [data?.logs, qLow],
  );
  const playbooks = React.useMemo(
    () =>
      (data?.playbooks || []).filter(
        (p) =>
          !qLow ||
          p.title.toLowerCase().includes(qLow) ||
          (p.vuln_class || "").toLowerCase().includes(qLow) ||
          (p.playbook_text || "").toLowerCase().includes(qLow) ||
          (p.tech_tags || []).some((t) => t.toLowerCase().includes(qLow)),
      ),
    [data?.playbooks, qLow],
  );
  const skills = React.useMemo(
    () =>
      (data?.learned_skills || []).filter(
        (s) =>
          !qLow ||
          (s.slug || "").toLowerCase().includes(qLow) ||
          (s.title || s.name || "").toLowerCase().includes(qLow) ||
          (s.description || "").toLowerCase().includes(qLow),
      ),
    [data?.learned_skills, qLow],
  );

  const summary = data?.summary;

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col overflow-hidden">
      {/* Pinned Header + Stats + Search + Live pgvector Query */}
      <div className="shrink-0 space-y-2.5 pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="secondary" className="gap-1 font-mono text-xs">
              <DatabaseIcon className="size-3" />
              {summary?.total_playbooks ?? 0} Playbooks
            </Badge>
            <Badge variant="secondary" className="gap-1 font-mono text-xs">
              <FlameIcon className="size-3 text-amber-500" />
              {summary?.total_hits ?? 0} Reuse Hits
            </Badge>
            <Badge variant="secondary" className="gap-1 font-mono text-xs">
              <BrainCircuitIcon className="size-3 text-violet-500" />
              {summary?.learned_skills_count ?? 0} Learned Skills
            </Badge>
            {(summary?.task_playbooks ?? 0) > 0 && (
              <Badge variant="outline" className="font-mono text-xs">
                Task #{taskId}: {summary?.task_playbooks} saved
              </Badge>
            )}
          </div>

          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              size="sm"
              variant="default"
              disabled={crystallizing}
              onClick={() => void handleCrystallize()}
            >
              {crystallizing ? <Loader2Icon className="size-3.5 animate-spin" /> : <SparklesIcon className="size-3.5" />}
              <span>Crystallize Task</span>
            </Button>
            <Button type="button" size="icon-sm" variant="ghost" onClick={() => void load(false)}>
              <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
            </Button>
          </div>
        </div>

        {/* Sub-view Switcher + Filter + Test Semantic Query */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1">
            {(
              [
                { id: "logs", label: `Memory Logs (${data?.logs?.length ?? 0})` },
                { id: "playbooks", label: `pgvector Playbooks (${data?.playbooks?.length ?? 0})` },
                { id: "skills", label: `Learned Skills (${data?.learned_skills?.length ?? 0})` },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setSubView(item.id)}
                className={cn(
                  "rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors",
                  subView === item.id
                    ? "border-foreground bg-foreground text-background"
                    : "border-border bg-card/60 text-muted-foreground hover:text-foreground",
                )}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="relative min-w-[200px] flex-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter vector store..."
              className="h-8 pr-8 pl-8 text-xs"
            />
            {search && (
              <button
                type="button"
                onClick={() => setSearch("")}
                className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
              >
                <XIcon className="size-3.5" />
              </button>
            )}
          </div>
        </div>

        <form onSubmit={(e) => void handleSemanticQuery(e)} className="flex items-center gap-2">
          <Input
            value={semanticQuery}
            onChange={(e) => setSemanticQuery(e.target.value)}
            placeholder="ทดสอบค้นความจำใน pgvector (เช่น IDOR role matrix, PHP upload WAF bypass, RCE backtick)..."
            className="h-8 flex-1 text-xs"
          />
          <Button type="submit" size="sm" variant="outline" disabled={querying || !semanticQuery.trim()}>
            {querying ? <Loader2Icon className="size-3.5 animate-spin" /> : <ArrowDownToLineIcon className="size-3.5" />}
            <span>Retrieve</span>
          </Button>
        </form>
      </div>

      {/* Independent Scrollable Body */}
      <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto overscroll-contain pr-1 pb-6">
        {loading && !data ? (
          <div className="flex flex-1 items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
            <Loader2Icon className="size-5 animate-spin" />
            <span>Loading Vector Store…</span>
          </div>
        ) : subView === "logs" ? (
          logs.length > 0 ? (
            logs.map((ev) => <VectorLogCard key={ev.id} log={ev} />)
          ) : (
            <div className="flex flex-1 flex-col items-center justify-center gap-2 rounded-xl border border-dashed py-12 text-center text-xs text-muted-foreground">
              <DatabaseIcon className="size-6 opacity-40" />
              <p className="font-medium text-sm text-foreground">No vector store activity for this filter</p>
              <p>ลองกด Retrieve ด้านบนเพื่อค้นจาก pgvector หรือสลับไปดูแท็บ pgvector Playbooks</p>
            </div>
          )
        ) : subView === "playbooks" ? (
          playbooks.map((pb) => {
            const isOpen = expandedPlaybookId === pb.id;
            const isFromTask = Number(pb.source_task_id || 0) === Number(taskId);
            return (
              <div key={pb.id} className="rounded-xl border bg-card p-3 shadow-xs">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-semibold text-sm">{pb.title}</span>
                      {isFromTask && (
                        <Badge variant="default" className="h-4 px-1.5 text-[10px]">
                          From Task #{taskId}
                        </Badge>
                      )}
                      {pb.skill_slug && (
                        <Badge variant="secondary" className="h-4 px-1.5 font-mono text-[10px]">
                          Skill: {pb.skill_slug}
                        </Badge>
                      )}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                      {pb.vuln_class && <span className="font-mono">{pb.vuln_class}</span>}
                      {pb.tactic && <span>· {pb.tactic}</span>}
                      <span>· {pb.hit_count ?? 0} hits</span>
                      {(pb.tech_tags || []).slice(0, 6).map((t) => (
                        <Badge key={t} variant="outline" className="h-4 px-1 font-mono text-[10px]">
                          {t}
                        </Badge>
                      ))}
                    </div>
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => setExpandedPlaybookId(isOpen ? null : pb.id)}
                  >
                    {isOpen ? "Hide" : "Show"}
                  </Button>
                </div>
                {isOpen && (
                  <div className="mt-2.5 border-t pt-2.5 text-xs">
                    <Markdown text={pb.playbook_text || ""} />
                  </div>
                )}
              </div>
            );
          })
        ) : skills.length > 0 ? (
          skills.map((sk) => (
            <div key={sk.slug} className="rounded-xl border bg-card p-3 shadow-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <BrainCircuitIcon className="size-4 text-violet-500" />
                  <span className="font-mono font-semibold text-sm">{sk.slug}</span>
                </div>
                <Badge variant="secondary" className="text-[10px]">
                  Auto-Learned Skill
                </Badge>
              </div>
              {sk.description && <p className="mt-1.5 text-xs text-muted-foreground">{sk.description}</p>}
            </div>
          ))
        ) : (
          <div className="flex flex-1 flex-col items-center justify-center gap-2 rounded-xl border border-dashed py-12 text-xs text-muted-foreground">
            <BrainCircuitIcon className="size-6 opacity-40" />
            <p>ยังไม่มี Auto-Learned Skills</p>
          </div>
        )}
      </div>
    </div>
  );
}
