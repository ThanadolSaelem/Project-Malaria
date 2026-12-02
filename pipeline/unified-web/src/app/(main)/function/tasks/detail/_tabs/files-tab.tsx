"use client";

import * as React from "react";

import {
  CopyIcon,
  DownloadIcon,
  FileCodeIcon,
  FileIcon,
  FileImageIcon,
  FileJsonIcon,
  FileTextIcon,
  FolderOpenIcon,
  Loader2Icon,
  RefreshCwIcon,
  SearchIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn, copyText } from "@/lib/utils";

interface TaskFileEntry {
  id: string;
  group: string;
  group_label: string;
  name: string;
  path: string;
  ext: string;
  size_bytes: number;
  modified_at: string;
  is_text: boolean;
  is_image: boolean;
  download_url: string;
}

interface TaskFileGroup {
  key: string;
  label: string;
  count: number;
}

interface FilesListResponse {
  ok: boolean;
  task_id: number;
  total: number;
  count: number;
  groups: TaskFileGroup[];
  files: TaskFileEntry[];
}

interface FilePreviewResponse {
  ok: boolean;
  kind: "text" | "image" | "binary";
  name: string;
  path: string;
  group: string;
  ext?: string;
  mime?: string;
  size_bytes: number;
  truncated?: boolean;
  download_url: string;
  preview_url?: string;
  content?: string;
  error?: string;
}

function fmtSize(bytes?: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  return `${bytes} B`;
}

function FileTypeIcon({ ext, isImage }: { ext: string; isImage: boolean }) {
  if (isImage) return <FileImageIcon className="size-4 shrink-0 text-sky-500" />;
  if (ext === ".json") return <FileJsonIcon className="size-4 shrink-0 text-amber-500" />;
  if ([".py", ".go", ".js", ".ts", ".tsx", ".sh", ".php", ".html", ".css", ".sql"].includes(ext)) {
    return <FileCodeIcon className="size-4 shrink-0 text-emerald-500" />;
  }
  if ([".md", ".txt", ".log", ".yaml", ".yml"].includes(ext)) {
    return <FileTextIcon className="size-4 shrink-0 text-muted-foreground" />;
  }
  return <FileIcon className="size-4 shrink-0 text-muted-foreground" />;
}

export function FilesTab({
  taskId,
  onCountChange,
}: {
  taskId: string;
  onCountChange?: (total: number) => void;
}) {
  const [files, setFiles] = React.useState<TaskFileEntry[]>([]);
  const [groups, setGroups] = React.useState<TaskFileGroup[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [search, setSearch] = React.useState("");
  const [groupFilter, setGroupFilter] = React.useState<string>("all");

  const [selected, setSelected] = React.useState<TaskFileEntry | null>(null);
  const [preview, setPreview] = React.useState<FilePreviewResponse | null>(null);
  const [loadingPreview, setLoadingPreview] = React.useState(false);
  const [renderMarkdown, setRenderMarkdown] = React.useState(true);

  const loadFiles = React.useCallback(
    async (silent = false) => {
      if (!silent) setLoading(true);
      try {
        const res = await fetch(
          `/model-studio-api/observability/files?task_id=${encodeURIComponent(taskId)}`,
          { cache: "no-store" },
        );
        const data = (await res.json()) as FilesListResponse;
        if (data?.ok) {
          setFiles(data.files || []);
          setGroups(data.groups || []);
          onCountChange?.(data.total ?? (data.files || []).length);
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
    void loadFiles(false);
  }, [loadFiles]);

  const openFile = React.useCallback(
    async (file: TaskFileEntry) => {
      setSelected(file);
      setLoadingPreview(true);
      setPreview(null);
      try {
        const url =
          `/model-studio-api/observability/files/content?task_id=${encodeURIComponent(taskId)}` +
          `&group=${encodeURIComponent(file.group)}&path=${encodeURIComponent(file.path)}`;
        const res = await fetch(url, { cache: "no-store" });
        const data = (await res.json()) as FilePreviewResponse;
        if (data?.ok) {
          setPreview(data);
        } else {
          toast.error(data?.error || "ไม่สามารถเปิดอ่านไฟล์ได้");
        }
      } catch (e) {
        toast.error("โหลดไฟล์ไม่สำเร็จ: " + (e as Error).message);
      } finally {
        setLoadingPreview(false);
      }
    },
    [taskId],
  );

  const filteredFiles = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return files.filter((f) => {
      if (groupFilter !== "all" && f.group !== groupFilter) return false;
      if (!q) return true;
      return (
        f.name.toLowerCase().includes(q) ||
        f.path.toLowerCase().includes(q) ||
        f.group_label.toLowerCase().includes(q)
      );
    });
  }, [files, search, groupFilter]);

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col overflow-hidden">
      {/* Pinned Search & Group Filter Bar */}
      <div className="shrink-0 space-y-2 pb-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search task files, PoC scripts, reports, evidence..."
              className="h-9 pr-9 pl-9"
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
          <Button type="button" size="icon-sm" variant="ghost" onClick={() => void loadFiles(false)}>
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => setGroupFilter("all")}
            className={cn(
              "rounded-full border px-2.5 py-0.5 text-xs font-medium transition-colors",
              groupFilter === "all"
                ? "border-foreground bg-foreground text-background"
                : "border-border bg-card/60 text-muted-foreground hover:text-foreground",
            )}
          >
            All ({files.length})
          </button>
          {groups.map((g) => (
            <button
              key={g.key}
              type="button"
              onClick={() => setGroupFilter(g.key)}
              className={cn(
                "rounded-full border px-2.5 py-0.5 text-xs font-medium transition-colors",
                groupFilter === g.key
                  ? "border-foreground bg-foreground text-background"
                  : "border-border bg-card/60 text-muted-foreground hover:text-foreground",
              )}
            >
              {g.label} ({g.count})
            </button>
          ))}
        </div>
      </div>

      {/* Split-Pane Independent Scroll Explorer */}
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 overflow-hidden lg:grid-cols-12">
        {/* Left Pane: File Tree List */}
        <div className="flex min-h-0 flex-col overflow-y-auto overscroll-contain rounded-xl border bg-card/50 p-2 lg:col-span-5">
          {loading && files.length === 0 ? (
            <div className="flex flex-1 items-center justify-center gap-2 py-12 text-xs text-muted-foreground">
              <Loader2Icon className="size-4 animate-spin" />
              <span>Scanning task files…</span>
            </div>
          ) : filteredFiles.length === 0 ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-2 py-12 text-center text-xs text-muted-foreground">
              <FolderOpenIcon className="size-6 opacity-40" />
              <span>No files found</span>
            </div>
          ) : (
            <div className="space-y-1">
              {filteredFiles.map((f) => {
                const isSelected = selected?.id === f.id;
                return (
                  <div
                    key={f.id}
                    onClick={() => void openFile(f)}
                    className={cn(
                      "group flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-xs transition-colors",
                      isSelected
                        ? "border-primary/40 bg-accent text-accent-foreground"
                        : "border-transparent hover:bg-muted/60",
                    )}
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2">
                      <FileTypeIcon ext={f.ext} isImage={f.is_image} />
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-medium">{f.path}</div>
                        <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
                          <span>{f.group_label}</span>
                          <span>·</span>
                          <span className="font-mono">{fmtSize(f.size_bytes)}</span>
                        </div>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-0.5 opacity-70 group-hover:opacity-100">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void copyText(f.path);
                          toast.success("คัดลอก path ไฟล์แล้ว");
                        }}
                        className="rounded p-1 hover:bg-background"
                        title="Copy path"
                      >
                        <CopyIcon className="size-3" />
                      </button>
                      <a
                        href={f.download_url}
                        download={f.name}
                        onClick={(e) => e.stopPropagation()}
                        className="rounded p-1 hover:bg-background"
                        title="Download file"
                      >
                        <DownloadIcon className="size-3" />
                      </a>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right Pane: Code / Markdown / Image Preview */}
        <div className="flex min-h-0 flex-col overflow-hidden rounded-xl border bg-card lg:col-span-7">
          {!selected ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-2 p-8 text-center text-xs text-muted-foreground">
              <FileCodeIcon className="size-8 opacity-30" />
              <p className="font-medium text-sm text-foreground">เลือกไฟล์ทางซ้ายเพื่อดูโค้ดหรือหลักฐาน</p>
              <p>รองรับพรีวิวโค้ด PoC, Markdown, JSON, Log, และภาพหลักฐาน PNG พร้อมดาวน์โหลดได้ทันที</p>
            </div>
          ) : (
            <>
              <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b px-3 py-2">
                <div className="min-w-0 flex-1">
                  <div className="truncate font-mono font-semibold text-xs">{selected.path}</div>
                  <div className="flex items-center gap-2 text-[10px] text-muted-foreground">
                    <Badge variant="outline" className="h-4 px-1.5 text-[10px]">
                      {selected.group_label}
                    </Badge>
                    <span className="font-mono">{fmtSize(selected.size_bytes)}</span>
                    {preview?.truncated && <span className="text-amber-500">Truncated preview (220 KB)</span>}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  {preview?.kind === "text" && selected.ext === ".md" && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => setRenderMarkdown((v) => !v)}
                    >
                      {renderMarkdown ? "Raw" : "Rendered"}
                    </Button>
                  )}
                  {preview?.kind === "text" && preview.content && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        void copyText(preview.content || "");
                        toast.success("คัดลอกเนื้อหาไฟล์แล้ว");
                      }}
                    >
                      <CopyIcon className="size-3.5" />
                      <span>Copy</span>
                    </Button>
                  )}
                  <Button type="button" size="sm" variant="default" asChild>
                    <a href={selected.download_url} download={selected.name}>
                      <DownloadIcon className="size-3.5" />
                      <span>Download</span>
                    </a>
                  </Button>
                </div>
              </div>

              <div className="min-h-0 flex-1 overflow-auto overscroll-contain p-3">
                {loadingPreview ? (
                  <div className="flex h-full items-center justify-center gap-2 text-xs text-muted-foreground">
                    <Loader2Icon className="size-4 animate-spin" />
                    <span>Loading file preview…</span>
                  </div>
                ) : preview?.kind === "image" && preview.preview_url ? (
                  <div className="flex justify-center">
                    {/* eslint-disable-next-line @next/next/no-img-element */}
                    <img
                      src={preview.preview_url}
                      alt={preview.name}
                      className="max-w-full rounded-lg border shadow-xs"
                    />
                  </div>
                ) : preview?.kind === "text" ? (
                  selected.ext === ".md" && renderMarkdown ? (
                    <div className="prose-sm max-w-none">
                      <Markdown text={preview.content || ""} />
                    </div>
                  ) : (
                    <pre className="font-mono text-xs leading-relaxed whitespace-pre-wrap break-words text-foreground/90">
                      {preview.content || "(empty file)"}
                    </pre>
                  )
                ) : (
                  <div className="flex h-full flex-col items-center justify-center gap-3 py-10 text-center text-xs text-muted-foreground">
                    <FileIcon className="size-8 opacity-40" />
                    <p className="font-medium text-sm text-foreground">{selected.name}</p>
                    <p>ไฟล์ไบนารี ({preview?.mime || selected.ext || "binary"}) — กดปุ่ม Download เพื่อเปิดดู</p>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
