"use client";

import * as React from "react";
import {
  CheckIcon,
  ChevronsDownUpIcon,
  ChevronsUpDownIcon,
  CopyIcon,
  DownloadIcon,
  EyeIcon,
  EyeOffIcon,
  FileJsonIcon,
  GaugeIcon,
  GitForkIcon,
  Loader2Icon,
  MoreHorizontalIcon,
  SearchIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import type { Conversation, ConversationExportResponse, LLMProfile } from "@/lib/types";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";

function fmtTok(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

function parseUserTextForExport(raw: string): string {
  if (raw.startsWith("{")) {
    try {
      const p = JSON.parse(raw);
      if (p && typeof p.text === "string" && Array.isArray(p.attachments)) {
        const names = p.attachments.map((a: { name?: string }) => a?.name).filter(Boolean);
        return names.length > 0 ? `${p.text}\n\n_Attachments: ${names.join(", ")}_` : p.text;
      }
    } catch {
      /* plain text */
    }
  }
  return raw;
}

function buildMarkdownTranscript(data: ConversationExportResponse): string {
  const { conversation, items } = data;
  const lines: string[] = [
    `# ${conversation.title || `Conversation #${conversation.id}`}`,
    "",
    `- **Conversation ID:** #${conversation.id}`,
    `- **Agent:** ${conversation.agent_key}`,
    `- **Created:** ${conversation.created_at}`,
    ...(conversation.forked_from_conversation_id
      ? [`- **Forked from:** Conversation #${conversation.forked_from_conversation_id}`]
      : []),
    "",
    "---",
    "",
  ];
  for (const item of items) {
    if (item.kind === "usage" || item.kind === "thinking") continue;
    const body = (item.detail || item.summary || "").trim();
    if (!body) continue;
    if (item.kind === "user") {
      lines.push(`## User (${item.ts})`, "", parseUserTextForExport(body), "");
    } else if (item.kind === "result" || item.kind === "text") {
      lines.push(`## Assistant (${item.ts})`, "", body, "");
    } else if (item.kind === "tool_use") {
      lines.push(`> **Tool:** \`${item.tool || "Tool"}\` — ${item.summary}`, "");
    }
  }
  return lines.join("\n");
}

function triggerFileDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ChatHeaderControls({
  conv,
  activeProfile,
  tokenTotal,
  running,
  compactMode,
  onToggleCompactMode,
  onExpandAll,
  onCollapseAll,
  onOpenSearch,
  onForkFull,
  onStartDeleteMode,
  hasTurns,
}: {
  conv: Conversation;
  activeProfile?: LLMProfile;
  tokenTotal: { i: number; o: number; cr: number; turns: number; any: boolean; latestContextTokens: number };
  running: boolean;
  compactMode: boolean;
  onToggleCompactMode: () => void;
  onExpandAll: () => void;
  onCollapseAll: () => void;
  onOpenSearch: () => void;
  onForkFull: () => Promise<void>;
  onStartDeleteMode: () => void;
  hasTurns: boolean;
}) {
  const [forking, setForking] = React.useState(false);
  const [exporting, setExporting] = React.useState(false);
  const [copiedAll, setCopiedAll] = React.useState(false);

  const windowK = activeProfile?.context_window_k && activeProfile.context_window_k > 0 ? activeProfile.context_window_k : 200;
  const windowTokens = windowK * 1000;
  const usedCtx = tokenTotal.latestContextTokens;
  const pct = usedCtx > 0 ? Math.min(100, Math.round((usedCtx / windowTokens) * 100)) : 0;

  async function handleExport(format: "md" | "json" | "copy") {
    if (exporting) return;
    setExporting(true);
    try {
      const data = await api.exportConversation(conv.id);
      const slug = (conv.title || `conversation-${conv.id}`)
        .replace(/[^\p{L}\p{N}_-]+/gu, "_")
        .replace(/^_+|_+$/g, "")
        .slice(0, 48) || `conv-${conv.id}`;
      if (format === "json") {
        triggerFileDownload(`${slug}_${conv.id}.json`, JSON.stringify(data, null, 2), "application/json;charset=utf-8");
        toast.success("Export ไฟล์ JSON เรียบร้อย");
      } else if (format === "md") {
        triggerFileDownload(`${slug}_${conv.id}.md`, buildMarkdownTranscript(data), "text/markdown;charset=utf-8");
        toast.success("Export ไฟล์ Markdown เรียบร้อย");
      } else {
        await navigator.clipboard.writeText(buildMarkdownTranscript(data));
        setCopiedAll(true);
        setTimeout(() => setCopiedAll(false), 1600);
        toast.success("คัดลอกบทสนทนาทั้งหมดเป็น Markdown แล้ว");
      }
    } catch (e) {
      toast.error("Export ไม่สำเร็จ: " + (e as Error).message);
    } finally {
      setExporting(false);
    }
  }

  return (
    <div className="flex shrink-0 items-center gap-1">
      {/* Context Window Usage Popover (Qwen ContextUsagePopover style) */}
      {(tokenTotal.any || usedCtx > 0) && (
        <Popover>
          <PopoverTrigger asChild>
            <button
              type="button"
              className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border/70 bg-muted/30 px-2 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
              title="ดูการใช้ Context Window และ Token"
            >
              <GaugeIcon className="size-3 shrink-0" />
              {usedCtx > 0 ? (
                <>
                  <span className="h-1.5 w-10 overflow-hidden rounded-full bg-muted">
                    <span
                      className={cn(
                        "block h-full rounded-full transition-all",
                        pct >= 85 ? "bg-destructive" : pct >= 65 ? "bg-amber-500" : "bg-foreground/70",
                      )}
                      style={{ width: `${Math.max(4, pct)}%` }}
                    />
                  </span>
                  <span className="font-mono tabular-nums">{pct}%</span>
                </>
              ) : (
                <span className="font-mono tabular-nums">{fmtTok(tokenTotal.i + tokenTotal.o)} tok</span>
              )}
            </button>
          </PopoverTrigger>
          <PopoverContent align="end" className="w-64 p-3 text-xs">
            <div className="mb-2 flex items-center justify-between">
              <span className="font-semibold text-foreground">Context &amp; Token Usage</span>
              <span className="font-mono text-[11px] text-muted-foreground">{windowK}K window</span>
            </div>
            {usedCtx > 0 && (
              <div className="mb-2.5 space-y-1">
                <div className="flex justify-between text-[11px]">
                  <span className="text-muted-foreground">รอบล่าสุดใน Context</span>
                  <span className="font-mono tabular-nums">
                    {fmtTok(usedCtx)} / {windowK}K ({pct}%)
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                  <div
                    className={cn(
                      "h-full rounded-full transition-all",
                      pct >= 85 ? "bg-destructive" : pct >= 65 ? "bg-amber-500" : "bg-foreground",
                    )}
                    style={{ width: `${Math.max(3, pct)}%` }}
                  />
                </div>
              </div>
            )}
            <div className="grid grid-cols-2 gap-y-1 text-[11px]">
              <span className="text-muted-foreground">Model Calls</span>
              <span className="text-right font-mono tabular-nums">{tokenTotal.turns}</span>
              <span className="text-muted-foreground">Input Tokens</span>
              <span className="text-right font-mono tabular-nums">{fmtTok(tokenTotal.i)}</span>
              <span className="text-muted-foreground">Cache Read</span>
              <span className="text-right font-mono tabular-nums">{fmtTok(tokenTotal.cr)}</span>
              <span className="text-muted-foreground">Output Tokens</span>
              <span className="text-right font-mono tabular-nums">{fmtTok(tokenTotal.o)}</span>
            </div>
          </PopoverContent>
        </Popover>
      )}

      {/* In-conversation Search (⌘F / Ctrl+F) */}
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        onClick={onOpenSearch}
        title="ค้นหาในบทสนทนา (⌘F / Ctrl+F)"
        aria-label="ค้นหาในบทสนทนา"
        className="size-7 text-muted-foreground hover:text-foreground"
      >
        <SearchIcon className="size-3.5" />
      </Button>

      {/* Fork entire conversation quick button */}
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        disabled={running || forking || !hasTurns}
        onClick={async () => {
          setForking(true);
          try {
            await onForkFull();
          } finally {
            setForking(false);
          }
        }}
        title="Fork บทสนทนานี้เป็นแชทใหม่ (พร้อมประวัติและบริบทโมเดล)"
        aria-label="Fork บทสนทนานี้"
        className="size-7 text-muted-foreground hover:text-foreground"
      >
        {forking ? <Loader2Icon className="size-3.5 animate-spin" /> : <GitForkIcon className="size-3.5" />}
      </Button>

      {/* Chat Window Overflow Menu */}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            title="ตัวเลือกหน้าต่างแชท"
            aria-label="ตัวเลือกหน้าต่างแชท"
            className="size-7 text-muted-foreground hover:text-foreground"
          >
            <MoreHorizontalIcon className="size-4" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-56">
          <DropdownMenuLabel className="text-[11px] text-muted-foreground">มุมมองหน้าต่างแชท</DropdownMenuLabel>
          <DropdownMenuItem onSelect={onToggleCompactMode}>
            {compactMode ? <EyeIcon className="size-3.5" /> : <EyeOffIcon className="size-3.5" />}
            {compactMode ? "แสดง Thinking ทั้งหมด" : "โหมดกระชับ (ซ่อน Thinking)"}
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={onExpandAll}>
            <ChevronsUpDownIcon className="size-3.5" />
            ขยาย Tools &amp; Thinking ทั้งหมด
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={onCollapseAll}>
            <ChevronsDownUpIcon className="size-3.5" />
            พับ Tools &amp; Thinking ทั้งหมด
          </DropdownMenuItem>

          <DropdownMenuSeparator />
          <DropdownMenuLabel className="text-[11px] text-muted-foreground">จัดการบทสนทนา</DropdownMenuLabel>
          <DropdownMenuItem
            disabled={running || !hasTurns}
            onSelect={() => void onForkFull()}
          >
            <GitForkIcon className="size-3.5" />
            Fork บทสนทนานี้
          </DropdownMenuItem>
          <DropdownMenuItem
            disabled={running || !hasTurns}
            onSelect={onStartDeleteMode}
          >
            <Trash2Icon className="size-3.5" />
            เลือกข้อความเพื่อลบ…
          </DropdownMenuItem>

          <DropdownMenuSeparator />
          <DropdownMenuLabel className="text-[11px] text-muted-foreground">ส่งออก (Export)</DropdownMenuLabel>
          <DropdownMenuItem disabled={exporting || !hasTurns} onSelect={() => void handleExport("copy")}>
            {copiedAll ? <CheckIcon className="size-3.5 text-emerald-600" /> : <CopyIcon className="size-3.5" />}
            คัดลอกบทสนทนา (Markdown)
          </DropdownMenuItem>
          <DropdownMenuItem disabled={exporting || !hasTurns} onSelect={() => void handleExport("md")}>
            <DownloadIcon className="size-3.5" />
            ดาวน์โหลด Markdown (.md)
          </DropdownMenuItem>
          <DropdownMenuItem disabled={exporting || !hasTurns} onSelect={() => void handleExport("json")}>
            <FileJsonIcon className="size-3.5" />
            ดาวน์โหลด JSON (.json)
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </div>
  );
}
