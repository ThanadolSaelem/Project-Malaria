"use client";

import * as React from "react";

import {
  BotIcon,
  ChevronDownIcon,
  CopyIcon,
  GlobeIcon,
  HammerIcon,
  Loader2Icon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn, copyText } from "@/lib/utils";

export interface SearchLogItem {
  id: string;
  task_id: number;
  engine: string;
  query: string;
  result?: string;
  result_count?: number;
  initiator?: string;
  executor?: string;
  created_at: string;
}

interface SearchesResponse {
  ok: boolean;
  task_id: number;
  total: number;
  count: number;
  engines: string[];
  logs: SearchLogItem[];
}

function formatEngineLabel(engine: string): string {
  switch ((engine || "").toLowerCase()) {
    case "sploitus":
      return "Sploitus (Exploits & PoCs)";
    case "duckduckgo":
      return "Duckduckgo";
    case "cve_mcp":
      return "CVE / CISA KEV";
    case "web_search":
      return "Web Search";
    default:
      return engine ? engine.charAt(0).toUpperCase() + engine.slice(1) : "Search";
  }
}

function formatTimeOnly(iso: string): string {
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

const SearchLogCard = React.memo(function SearchLogCard({
  log,
  searchValue,
}: {
  log: SearchLogItem;
  searchValue: string;
}) {
  const resultMatches = React.useMemo(() => {
    const q = searchValue.trim().toLowerCase();
    return Boolean(q && (log.result || "").toLowerCase().includes(q));
  }, [searchValue, log.result]);

  const [expanded, setExpanded] = React.useState(false);

  React.useEffect(() => {
    if (searchValue.trim()) {
      if (resultMatches) setExpanded(true);
    } else {
      setExpanded(false);
    }
  }, [searchValue, resultMatches]);

  const isSploitus = (log.engine || "").toLowerCase() === "sploitus";

  async function handleCopy() {
    const payload = log.result ? `${log.query}\n\n${log.result}` : log.query;
    await copyText(payload);
    toast.success("คัดลอกคำค้นและผลลัพธ์แล้ว");
  }

  return (
    <div className="flex flex-col items-start">
      <div className={cn("bg-card text-card-foreground max-w-full rounded-xl border p-3 shadow-sm", expanded && "w-full")}>
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2 text-sm font-semibold">
            <span className="inline-flex items-center gap-1.5">
              {isSploitus ? (
                <ShieldAlertIcon className="size-4 text-rose-500" />
              ) : (
                <HammerIcon className="size-4 text-muted-foreground" />
              )}
              <span>{formatEngineLabel(log.engine)}</span>
            </span>
            {typeof log.result_count === "number" && log.result_count > 0 && (
              <Badge variant="secondary" className="h-4 px-1.5 font-mono text-[10px]">
                {log.result_count} hits
              </Badge>
            )}
          </div>

          <p className="break-words text-sm text-foreground/90">{log.query}</p>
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

      {/* PentAGI-style agent flow & timestamp footer */}
      <div className="mt-1 flex items-center gap-1.5 px-1 text-xs text-muted-foreground">
        <span className="inline-flex items-center gap-1 font-mono text-[11px]">
          <BotIcon className="size-3 opacity-70" />
          <span>{log.initiator || "agent"}</span>
          <span className="opacity-50">→</span>
          <GlobeIcon className="size-3 opacity-70" />
          <span>{log.executor || log.engine}</span>
        </span>
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="mx-0.5 rounded p-0.5 hover:text-foreground"
              aria-label="Copy search log"
            >
              <CopyIcon className="size-3" />
            </button>
          </TooltipTrigger>
          <TooltipContent>Copy query & results</TooltipContent>
        </Tooltip>
        <span className="font-mono text-muted-foreground/60">{formatTimeOnly(log.created_at)}</span>
      </div>
    </div>
  );
});

export function SearchesTab({
  taskId,
  taskRunning = false,
  onCountChange,
}: {
  taskId: string;
  taskRunning?: boolean;
  onCountChange?: (total: number) => void;
}) {
  const [logs, setLogs] = React.useState<SearchLogItem[]>([]);
  const [engines, setEngines] = React.useState<string[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [filterText, setFilterText] = React.useState("");
  const [engineFilter, setEngineFilter] = React.useState<string>("all");

  const [showLiveSearch, setShowLiveSearch] = React.useState(false);
  const [liveQuery, setLiveQuery] = React.useState("");
  const [liveEngine, setLiveEngine] = React.useState<"auto" | "sploitus" | "duckduckgo">("auto");
  const [runningSearch, setRunningSearch] = React.useState(false);

  const scrollRef = React.useRef<HTMLDivElement>(null);
  const [showScrollBottom, setShowScrollBottom] = React.useState(false);

  const fetchLogs = React.useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await fetch(
          `/model-studio-api/observability/searches?task_id=${encodeURIComponent(taskId)}`,
          { cache: "no-store" },
        );
        const data = (await res.json()) as SearchesResponse;
        if (data?.ok) {
          setLogs(data.logs || []);
          setEngines(data.engines || []);
          onCountChange?.(data.total ?? (data.logs || []).length);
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
    void fetchLogs(false);
  }, [fetchLogs]);

  React.useEffect(() => {
    if (!taskRunning) return;
    const t = setInterval(() => void fetchLogs(true), 6000);
    return () => clearInterval(t);
  }, [taskRunning, fetchLogs]);

  const filteredLogs = React.useMemo(() => {
    const q = filterText.trim().toLowerCase();
    return logs.filter((item) => {
      if (engineFilter !== "all" && (item.engine || "").toLowerCase() !== engineFilter) {
        return false;
      }
      if (!q) return true;
      return (
        (item.engine || "").toLowerCase().includes(q) ||
        (item.query || "").toLowerCase().includes(q) ||
        (item.result || "").toLowerCase().includes(q) ||
        (item.initiator || "").toLowerCase().includes(q)
      );
    });
  }, [logs, filterText, engineFilter]);

  const handleScroll = React.useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    setShowScrollBottom(el.scrollHeight - el.scrollTop - el.clientHeight > 140);
  }, []);

  const scrollToBottom = React.useCallback(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" });
  }, []);

  async function handleRunLiveSearch(e: React.FormEvent) {
    e.preventDefault();
    const q = liveQuery.trim();
    if (!q) return;
    setRunningSearch(true);
    try {
      const res = await fetch("/model-studio-api/observability/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          task_id: Number(taskId),
          query: q,
          engine: liveEngine,
          max_results: 8,
          initiator: "operator",
          executor: liveEngine === "sploitus" ? "sploitus" : "searcher",
        }),
      });
      const data = (await res.json()) as { ok: boolean; count?: number; error?: string };
      if (!res.ok || !data.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      setLiveQuery("");
      await fetchLogs(true);
      toast.success(`ค้นหาสำเร็จ (${data.count ?? 0} รายการ)`);
      setTimeout(scrollToBottom, 120);
    } catch (err) {
      toast.error("ค้นหาไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setRunningSearch(false);
    }
  }

  return (
    <div className="relative flex h-full min-h-0 flex-1 flex-col overflow-hidden">
      {/* Pinned Top Bar (PentAGI Searches style) */}
      <div className="shrink-0 space-y-2.5 pb-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder="Search tool logs..."
              className="h-9 pr-9 pl-9"
            />
            {filterText ? (
              <button
                type="button"
                onClick={() => setFilterText("")}
                className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground"
              >
                <XIcon className="size-3.5" />
              </button>
            ) : null}
          </div>

          <Button
            type="button"
            size="sm"
            variant={showLiveSearch ? "secondary" : "default"}
            onClick={() => setShowLiveSearch((v) => !v)}
          >
            <PlusIcon className="size-3.5" />
            <span>Run Sploitus / Web Search</span>
          </Button>

          <Button
            type="button"
            size="icon-sm"
            variant="ghost"
            onClick={() => void fetchLogs(false)}
            title="Refresh search logs"
          >
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>

        {/* Engine Filter Pills */}
        <div className="flex flex-wrap items-center gap-1.5">
          {["all", "sploitus", "duckduckgo", ...engines.filter((e) => !["sploitus", "duckduckgo"].includes(e))].map(
            (eng) => {
              const active = engineFilter === eng;
              return (
                <button
                  key={eng}
                  type="button"
                  onClick={() => setEngineFilter(eng)}
                  className={cn(
                    "rounded-full border px-2.5 py-0.5 text-xs font-medium transition-colors",
                    active
                      ? "border-foreground bg-foreground text-background"
                      : "border-border bg-card/60 text-muted-foreground hover:text-foreground",
                  )}
                >
                  {eng === "all" ? `All (${logs.length})` : formatEngineLabel(eng)}
                </button>
              );
            },
          )}
        </div>

        {/* Interactive Sploitus / DuckDuckGo Runner */}
        {showLiveSearch && (
          <form
            onSubmit={(e) => void handleRunLiveSearch(e)}
            className="flex flex-wrap items-center gap-2 rounded-xl border bg-card/80 p-2.5 shadow-xs"
          >
            <select
              value={liveEngine}
              onChange={(e) => setLiveEngine(e.target.value as "auto" | "sploitus" | "duckduckgo")}
              className="h-8 rounded-md border bg-background px-2 text-xs"
            >
              <option value="auto">Auto (Sploitus + DDG)</option>
              <option value="sploitus">Sploitus (Exploits/PoCs)</option>
              <option value="duckduckgo">DuckDuckGo (Web)</option>
            </select>
            <Input
              value={liveQuery}
              onChange={(e) => setLiveQuery(e.target.value)}
              placeholder="เช่น CVE-2020-11023 jQuery 3.4.1 หรือ Apache 2.4.49 exploit หรือ Railway CSP headers"
              className="h-8 min-w-[260px] flex-1 text-xs"
              required
            />
            <Button type="submit" size="sm" disabled={runningSearch || !liveQuery.trim()}>
              {runningSearch ? <Loader2Icon className="size-3.5 animate-spin" /> : <SearchIcon className="size-3.5" />}
              <span>Search Now</span>
            </Button>
          </form>
        )}
      </div>

      {/* Independent Scrollable Feed */}
      <div
        ref={scrollRef}
        onScroll={handleScroll}
        className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto overscroll-contain pr-1 pb-6"
      >
        {loading && logs.length === 0 ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
            <Loader2Icon className="size-6 animate-spin opacity-60" />
            <span>Loading search tool logs…</span>
          </div>
        ) : filteredLogs.length > 0 ? (
          filteredLogs.map((item) => (
            <SearchLogCard key={item.id} log={item} searchValue={filterText} />
          ))
        ) : (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 rounded-xl border border-dashed py-14 text-center">
            <div className="flex size-11 items-center justify-center rounded-full bg-muted">
              <SearchIcon className="size-5 text-muted-foreground" />
            </div>
            <div className="space-y-1">
              <p className="font-medium text-sm">
                {filterText ? "No matching search logs" : "No search queries logged yet"}
              </p>
              <p className="max-w-md text-xs text-muted-foreground">
                ทุกคำค้นหาจากเครื่องมือ <code className="font-mono">search_exploits_and_web</code> (Sploitus Exploit-DB/PoCs และ DuckDuckGo) ของ Agent จะบันทึกแสดงที่นี่อัตโนมัติ หรือกดค้นหาสดด้านบนได้ทันที
              </p>
            </div>
            {!showLiveSearch && (
              <Button type="button" size="sm" onClick={() => setShowLiveSearch(true)}>
                <PlusIcon className="size-3.5" />
                <span>Run Sploitus / Web Search</span>
              </Button>
            )}
          </div>
        )}
      </div>

      {showScrollBottom && (
        <Button
          type="button"
          size="icon"
          variant="outline"
          onClick={scrollToBottom}
          aria-label="Scroll to latest search"
          className="absolute right-4 bottom-4 z-10 size-9 rounded-lg bg-background/95 shadow-md backdrop-blur"
        >
          <ChevronDownIcon className="size-4" />
        </Button>
      )}
    </div>
  );
}
