"use client";

import * as React from "react";

import {
  CameraIcon,
  ChevronDownIcon,
  DownloadIcon,
  ExternalLinkIcon,
  ImageIcon,
  Loader2Icon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  SparklesIcon,
  Trash2Icon,
  XIcon,
  ZoomInIcon,
  ZoomOutIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

export interface TaskScreenshotItem {
  id: string;
  task_id: number;
  name: string;
  rel_path: string;
  url: string;
  title?: string;
  caption?: string;
  finding_id?: number;
  source?: string;
  full_page?: boolean;
  http_status?: number | null;
  size_bytes?: number;
  created_at: string;
  image_url: string;
}

interface ScreenshotsListResponse {
  ok: boolean;
  task_id: number;
  total: number;
  count: number;
  screenshots: TaskScreenshotItem[];
  error?: string;
}

interface AutoCaptureResponse {
  ok: boolean;
  newly_captured?: number;
  already_captured?: number;
  total?: number;
  screenshots?: TaskScreenshotItem[];
  errors?: { url: string; error: string }[];
  error?: string;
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

function formatFullDate(iso: string): string {
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString("th-TH", {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  } catch {
    return iso;
  }
}

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return "";
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function sourceBadgeLabel(src?: string): string {
  switch ((src || "").toLowerCase()) {
    case "auto_finding":
      return "Finding PoC";
    case "auto_task":
      return "Target";
    case "auto_asset":
      return "Asset";
    case "agent":
      return "Agent";
    case "manual":
      return "Manual";
    default:
      return src || "Evidence";
  }
}

// Ported directly from PentAGI's FlowScreenshot card pattern:
// URL header + lazy IntersectionObserver thumbnail (320x240) -> click-to-expand full width + timestamp below.
const ScreenshotCard = React.memo(function ScreenshotCard({
  screenshot,
  onDelete,
  deleting,
}: {
  screenshot: TaskScreenshotItem;
  onDelete: (id: string) => void;
  deleting: boolean;
}) {
  const [expanded, setExpanded] = React.useState(false);
  const [hasError, setHasError] = React.useState(false);
  const [inView, setInView] = React.useState(false);
  const containerRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    const el = containerRef.current;
    if (!el || inView) return;
    if (typeof IntersectionObserver === "undefined") {
      setInView(true);
      return;
    }
    const obs = new IntersectionObserver(
      ([entry]) => {
        if (entry?.isIntersecting) {
          setInView(true);
          obs.disconnect();
        }
      },
      { rootMargin: "200px" },
    );
    obs.observe(el);
    return () => obs.disconnect();
  }, [inView]);

  return (
    <div className={cn("flex flex-col items-start", expanded && "w-full")}>
      <div
        className={cn(
          "bg-card text-card-foreground max-w-full rounded-xl border p-3 shadow-sm transition-all",
          expanded && "w-full",
        )}
      >
        {/* Top URL + metadata row (PentAGI style) */}
        <div className="mb-2 flex items-start justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <Tooltip>
                <TooltipTrigger asChild>
                  <a
                    href={screenshot.url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex max-w-full items-center gap-1.5 font-semibold text-sm text-primary hover:underline"
                  >
                    <ImageIcon className="size-4 shrink-0 text-muted-foreground" />
                    <span className="truncate">{screenshot.url}</span>
                    <ExternalLinkIcon className="size-3 shrink-0 opacity-60" />
                  </a>
                </TooltipTrigger>
                <TooltipContent side="top" className="max-w-md break-all">
                  {screenshot.url}
                </TooltipContent>
              </Tooltip>
            </div>
            {(screenshot.caption || screenshot.finding_id) && (
              <div className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                {screenshot.finding_id ? (
                  <Badge variant="destructive" className="h-4 px-1.5 font-mono text-[10px]">
                    Finding #{screenshot.finding_id}
                  </Badge>
                ) : null}
                <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">
                  {sourceBadgeLabel(screenshot.source)}
                </Badge>
                {screenshot.http_status ? (
                  <span className="font-mono text-[10px] opacity-75">HTTP {screenshot.http_status}</span>
                ) : null}
                {screenshot.caption ? <span className="truncate">{screenshot.caption}</span> : null}
              </div>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-1">
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  type="button"
                  size="icon-sm"
                  variant="ghost"
                  onClick={() => setExpanded((v) => !v)}
                  aria-label={expanded ? "Shrink preview" : "Expand screenshot"}
                >
                  {expanded ? <ZoomOutIcon className="size-3.5" /> : <ZoomInIcon className="size-3.5" />}
                </Button>
              </TooltipTrigger>
              <TooltipContent>{expanded ? "ย่อขนาดภาพ" : "ขยายดูเต็มความกว้าง"}</TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger asChild>
                <Button type="button" size="icon-sm" variant="ghost" asChild>
                  <a href={screenshot.image_url} download={screenshot.name || `${screenshot.id}.png`}>
                    <DownloadIcon className="size-3.5" />
                  </a>
                </Button>
              </TooltipTrigger>
              <TooltipContent>ดาวน์โหลดไฟล์ PNG</TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  type="button"
                  size="icon-sm"
                  variant="ghost"
                  disabled={deleting}
                  onClick={() => onDelete(screenshot.id)}
                  className="text-muted-foreground hover:text-destructive"
                  aria-label="Delete screenshot"
                >
                  {deleting ? <Loader2Icon className="size-3.5 animate-spin" /> : <Trash2Icon className="size-3.5" />}
                </Button>
              </TooltipTrigger>
              <TooltipContent>ลบภาพหลักฐานนี้</TooltipContent>
            </Tooltip>
          </div>
        </div>

        {/* Click-to-expand screenshot canvas (exact PentAGI 320x240 -> full width behavior) */}
        <div
          ref={containerRef}
          onClick={() => !hasError && setExpanded((prev) => !prev)}
          className={cn(
            "relative overflow-hidden rounded-lg border bg-muted/20 transition-all",
            expanded
              ? "w-full cursor-zoom-out"
              : "h-[240px] w-[320px] max-w-full cursor-zoom-in",
          )}
        >
          {hasError ? (
            <div className="flex h-[240px] w-full flex-col items-center justify-center gap-2 p-4 text-xs text-muted-foreground">
              <ImageIcon className="size-8 opacity-40" />
              <span>Failed to load screenshot image</span>
            </div>
          ) : inView ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img
              alt={screenshot.caption || screenshot.url}
              src={screenshot.image_url}
              loading="lazy"
              onError={() => setHasError(true)}
              className={cn(
                "block transition-transform",
                expanded ? "h-auto w-full object-contain" : "size-full object-cover object-top",
              )}
            />
          ) : (
            <div className="size-full animate-pulse bg-muted/40" />
          )}
        </div>
      </div>

      {/* Timestamp underneath card (PentAGI style) */}
      <div className="mt-1 flex items-center gap-2 px-1 font-mono text-xs text-muted-foreground/70">
        <Tooltip>
          <TooltipTrigger asChild>
            <span className="cursor-default">{formatTimeOnly(screenshot.created_at)}</span>
          </TooltipTrigger>
          <TooltipContent side="bottom">{formatFullDate(screenshot.created_at)}</TooltipContent>
        </Tooltip>
        {screenshot.size_bytes ? <span className="opacity-70">· {formatBytes(screenshot.size_bytes)}</span> : null}
        {screenshot.full_page ? <span className="opacity-70">· Full page</span> : null}
      </div>
    </div>
  );
});

export function ScreenshotsTab({
  taskId,
  taskRunning = false,
  onCountChange,
}: {
  taskId: string;
  taskRunning?: boolean;
  onCountChange?: (total: number) => void;
}) {
  const [screenshots, setScreenshots] = React.useState<TaskScreenshotItem[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [search, setSearch] = React.useState("");
  const [debouncedSearch, setDebouncedSearch] = React.useState("");

  const [autoCapturing, setAutoCapturing] = React.useState(false);
  const [showCaptureForm, setShowCaptureForm] = React.useState(false);
  const [captureUrl, setCaptureUrl] = React.useState("");
  const [captureCaption, setCaptureCaption] = React.useState("");
  const [captureFullPage, setCaptureFullPage] = React.useState(false);
  const [capturingManual, setCapturingManual] = React.useState(false);
  const [deletingId, setDeletingId] = React.useState<string | null>(null);

  const scrollRef = React.useRef<HTMLDivElement>(null);
  const [showScrollBottom, setShowScrollBottom] = React.useState(false);

  React.useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search.trim().toLowerCase()), 180);
    return () => clearTimeout(t);
  }, [search]);

  const fetchScreenshots = React.useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await fetch(
          `/model-studio-api/screenshots?task_id=${encodeURIComponent(taskId)}`,
          { cache: "no-store" },
        );
        const data = (await res.json()) as ScreenshotsListResponse;
        if (data?.ok) {
          setScreenshots(data.screenshots || []);
          onCountChange?.(data.total ?? (data.screenshots || []).length);
        }
      } catch {
        // Keep last state on transient error
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [taskId, onCountChange],
  );

  React.useEffect(() => {
    void fetchScreenshots(false);
  }, [fetchScreenshots]);

  // Live polling while task is active so new agent screenshots appear automatically
  React.useEffect(() => {
    if (!taskRunning) return;
    const timer = setInterval(() => {
      void fetchScreenshots(true);
    }, 6000);
    return () => clearInterval(timer);
  }, [taskRunning, fetchScreenshots]);

  const filteredScreenshots = React.useMemo(() => {
    if (!debouncedSearch) return screenshots;
    return screenshots.filter((s) => {
      return (
        s.url.toLowerCase().includes(debouncedSearch) ||
        (s.caption || "").toLowerCase().includes(debouncedSearch) ||
        (s.title || "").toLowerCase().includes(debouncedSearch) ||
        (s.source || "").toLowerCase().includes(debouncedSearch) ||
        (s.finding_id ? `finding #${s.finding_id}`.includes(debouncedSearch) : false)
      );
    });
  }, [screenshots, debouncedSearch]);

  const handleScroll = React.useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    setShowScrollBottom(distanceFromBottom > 140);
  }, []);

  const scrollToBottom = React.useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
  }, []);

  async function handleAutoCapture() {
    setAutoCapturing(true);
    try {
      const res = await fetch("/model-studio-api/screenshots/auto-capture", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ task_id: Number(taskId), max_shots: 8, force: false }),
      });
      const data = (await res.json()) as AutoCaptureResponse;
      if (!res.ok || !data.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      if (Array.isArray(data.screenshots)) {
        setScreenshots(data.screenshots);
        onCountChange?.(data.total ?? data.screenshots.length);
      } else {
        await fetchScreenshots(true);
      }
      const nNew = data.newly_captured ?? 0;
      const nDup = data.already_captured ?? 0;
      if (nNew > 0) {
        toast.success(`จับภาพหน้าจอหลักฐานเพิ่ม ${nNew} ภาพสำเร็จ`);
        setTimeout(scrollToBottom, 120);
      } else if (nDup > 0) {
        toast.info(`มีภาพหลักฐานของเป้าหมายและช่องโหว่ครบอยู่แล้ว (${nDup} ภาพ)`);
      } else {
        toast.warning("ไม่พบ HTTP URL ที่จับภาพได้ในภารกิจนี้ ลองกด + Capture URL ด้านบน");
      }
    } catch (e) {
      toast.error("Auto-Capture ไม่สำเร็จ: " + (e as Error).message);
    } finally {
      setAutoCapturing(false);
    }
  }

  async function handleManualCapture(e: React.FormEvent) {
    e.preventDefault();
    const u = captureUrl.trim();
    if (!u) return;
    setCapturingManual(true);
    try {
      const res = await fetch("/model-studio-api/screenshots/capture", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          task_id: Number(taskId),
          url: u,
          caption: captureCaption.trim(),
          full_page: captureFullPage,
          source: "manual",
          dedupe: false,
        }),
      });
      const data = (await res.json()) as { ok: boolean; screenshot?: TaskScreenshotItem; error?: string };
      if (!res.ok || !data.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      setCaptureUrl("");
      setCaptureCaption("");
      await fetchScreenshots(true);
      toast.success("บันทึกภาพหลักฐานเรียบร้อย");
      setTimeout(scrollToBottom, 120);
    } catch (err) {
      toast.error("จับภาพไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setCapturingManual(false);
    }
  }

  async function handleDelete(shotId: string) {
    setDeletingId(shotId);
    try {
      const res = await fetch("/model-studio-api/screenshots/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ task_id: Number(taskId), id: shotId }),
      });
      const data = (await res.json()) as { ok: boolean; error?: string };
      if (!res.ok || !data.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      setScreenshots((prev) => {
        const next = prev.filter((item) => item.id !== shotId);
        onCountChange?.(next.length);
        return next;
      });
      toast.success("ลบภาพหลักฐานแล้ว");
    } catch (err) {
      toast.error("ลบไม่สำเร็จ: " + (err as Error).message);
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <div className="relative flex h-full min-h-0 flex-1 flex-col overflow-hidden">
      {/* Pinned Top Search & Action Bar (PentAGI Screenshots style) */}
      <div className="shrink-0 space-y-2.5 pb-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search screenshots..."
              className="h-9 pr-9 pl-9"
            />
            {search ? (
              <button
                type="button"
                onClick={() => setSearch("")}
                className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground"
                aria-label="Clear search"
              >
                <XIcon className="size-3.5" />
              </button>
            ) : null}
          </div>

          <Button
            type="button"
            size="sm"
            variant="default"
            disabled={autoCapturing}
            onClick={() => void handleAutoCapture()}
          >
            {autoCapturing ? (
              <Loader2Icon className="size-3.5 animate-spin" />
            ) : (
              <SparklesIcon className="size-3.5" />
            )}
            <span>{autoCapturing ? "Capturing..." : "Auto-Capture"}</span>
          </Button>

          <Button
            type="button"
            size="sm"
            variant={showCaptureForm ? "secondary" : "outline"}
            onClick={() => setShowCaptureForm((v) => !v)}
          >
            <PlusIcon className="size-3.5" />
            <span>Capture URL</span>
          </Button>

          <Button
            type="button"
            size="icon-sm"
            variant="ghost"
            onClick={() => void fetchScreenshots(false)}
            title="Refresh screenshots"
          >
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>

        {/* Optional Quick Manual Capture Form */}
        {showCaptureForm && (
          <form
            onSubmit={(e) => void handleManualCapture(e)}
            className="flex flex-wrap items-center gap-2 rounded-xl border bg-card/80 p-2.5 shadow-xs"
          >
            <Input
              value={captureUrl}
              onChange={(e) => setCaptureUrl(e.target.value)}
              placeholder="https://target.example.com/app.js หรือหน้าที่มีช่องโหว่"
              className="h-8 min-w-[240px] flex-1 text-xs"
              required
            />
            <Input
              value={captureCaption}
              onChange={(e) => setCaptureCaption(e.target.value)}
              placeholder="คำอธิบายหลักฐาน (ไม่บังคับ)"
              className="h-8 min-w-[180px] flex-1 text-xs"
            />
            <label className="flex cursor-pointer items-center gap-1.5 px-1 text-xs text-muted-foreground select-none">
              <input
                type="checkbox"
                checked={captureFullPage}
                onChange={(e) => setCaptureFullPage(e.target.checked)}
                className="rounded border-border"
              />
              Full page
            </label>
            <Button type="submit" size="sm" disabled={capturingManual || !captureUrl.trim()}>
              {capturingManual ? <Loader2Icon className="size-3.5 animate-spin" /> : <CameraIcon className="size-3.5" />}
              <span>Take Shot</span>
            </Button>
          </form>
        )}
      </div>

      {/* Independent Scrollable Screenshot Gallery */}
      <div
        ref={scrollRef}
        onScroll={handleScroll}
        className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto overscroll-contain pr-1 pb-6"
      >
        {loading && screenshots.length === 0 ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-2 py-12 text-sm text-muted-foreground">
            <Loader2Icon className="size-6 animate-spin opacity-60" />
            <span>Loading evidence screenshots…</span>
          </div>
        ) : filteredScreenshots.length > 0 ? (
          filteredScreenshots.map((shot) => (
            <ScreenshotCard
              key={shot.id}
              screenshot={shot}
              deleting={deletingId === shot.id}
              onDelete={(sid) => void handleDelete(sid)}
            />
          ))
        ) : search ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-2 py-12 text-center">
            <SearchIcon className="size-8 text-muted-foreground/40" />
            <p className="font-medium text-sm">No screenshots found</p>
            <p className="text-xs text-muted-foreground">
              Try adjusting your search query or clear the filter.
            </p>
          </div>
        ) : (
          <div className="flex flex-1 flex-col items-center justify-center gap-3 rounded-xl border border-dashed py-14 text-center">
            <div className="flex size-11 items-center justify-center rounded-full bg-muted">
              <CameraIcon className="size-5 text-muted-foreground" />
            </div>
            <div className="space-y-1">
              <p className="font-medium text-sm">No screenshots available</p>
              <p className="max-w-md text-xs text-muted-foreground">
                ภาพหน้าจอหลักฐานจากการตรวจสอบ (หน้าเป้าหมาย, ซอร์ส JS/CSS, หรือ Endpoint ที่มีช่องโหว่) จะแสดงที่นี่และแนบเข้าในรายงาน Word (.docx) อัตโนมัติ
              </p>
            </div>
            <Button
              type="button"
              size="sm"
              disabled={autoCapturing}
              onClick={() => void handleAutoCapture()}
            >
              {autoCapturing ? <Loader2Icon className="size-3.5 animate-spin" /> : <SparklesIcon className="size-3.5" />}
              <span>Auto-Capture Findings & Assets Now</span>
            </Button>
          </div>
        )}
      </div>

      {/* Floating Scroll-to-Bottom Button (exact PentAGI UX) */}
      {showScrollBottom && (
        <Button
          type="button"
          size="icon"
          variant="outline"
          onClick={scrollToBottom}
          aria-label="Scroll to latest screenshot"
          className="absolute right-4 bottom-4 z-10 size-9 rounded-lg bg-background/95 shadow-md backdrop-blur"
        >
          <ChevronDownIcon className="size-4" />
        </Button>
      )}
    </div>
  );
}
