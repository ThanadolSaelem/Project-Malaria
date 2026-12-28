"use client";

import * as React from "react";
import { BotIcon, Loader2Icon, SearchIcon, UserIcon, XIcon } from "lucide-react";
import { api } from "@/lib/api";
import type { ConversationSearchHit } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

function HighlightSnippet({ snippet, needle }: { snippet: string; needle: string }) {
  const q = needle.trim();
  if (!q) return <>{snippet}</>;
  const lower = snippet.toLowerCase();
  const qLower = q.toLowerCase();
  const idx = lower.indexOf(qLower);
  if (idx < 0) return <>{snippet}</>;
  return (
    <>
      {snippet.slice(0, idx)}
      <mark className="rounded bg-primary/20 px-0.5 font-medium text-foreground">
        {snippet.slice(idx, idx + q.length)}
      </mark>
      {snippet.slice(idx + q.length)}
    </>
  );
}

export function ConversationSearchDialog({
  convId,
  open,
  onOpenChange,
  onSelectSeq,
}: {
  convId: number;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSelectSeq: (seq: number) => void;
}) {
  const [query, setQuery] = React.useState("");
  const [hits, setHits] = React.useState<ConversationSearchHit[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [activeIdx, setActiveIdx] = React.useState(0);
  const inputRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    if (!open) return;
    requestAnimationFrame(() => inputRef.current?.focus());
  }, [open]);

  React.useEffect(() => {
    setQuery("");
    setHits([]);
    setActiveIdx(0);
  }, [convId]);

  React.useEffect(() => {
    if (!open) return;
    const trimmed = query.trim();
    if (!trimmed) {
      setHits([]);
      setLoading(false);
      setActiveIdx(0);
      return;
    }
    let live = true;
    setLoading(true);
    const timer = setTimeout(() => {
      api
        .searchConversationMessages(convId, trimmed, 80)
        .then((res) => {
          if (!live) return;
          setHits(res);
          setActiveIdx(0);
        })
        .catch(() => {
          if (live) setHits([]);
        })
        .finally(() => {
          if (live) setLoading(false);
        });
    }, 180);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [convId, open, query]);

  const jump = React.useCallback(
    (hit: ConversationSearchHit) => {
      onOpenChange(false);
      onSelectSeq(hit.seq);
    },
    [onOpenChange, onSelectSeq],
  );

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="gap-0 overflow-hidden p-0 sm:max-w-xl">
        <DialogHeader className="sr-only">
          <DialogTitle>ค้นหาข้อความในบทสนทนา</DialogTitle>
        </DialogHeader>
        <div className="flex items-center gap-2 border-b px-3 py-2.5">
          <SearchIcon className="size-4 shrink-0 text-muted-foreground" />
          <Input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIdx((i) => Math.min(Math.max(0, hits.length - 1), i + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIdx((i) => Math.max(0, i - 1));
              } else if (e.key === "Enter" && hits[activeIdx]) {
                e.preventDefault();
                jump(hits[activeIdx]);
              }
            }}
            placeholder="ค้นหาข้อความทั้งหมดในแชทนี้ (รองรับประวัติย้อนหลัง)…"
            className="h-8 border-0 bg-transparent px-0 text-sm shadow-none focus-visible:ring-0"
          />
          {loading && <Loader2Icon className="size-4 shrink-0 animate-spin text-muted-foreground" />}
          {query && (
            <button
              type="button"
              onClick={() => setQuery("")}
              className="rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
              aria-label="ล้างคำค้นหา"
            >
              <XIcon className="size-3.5" />
            </button>
          )}
        </div>

        <div className="max-h-96 overflow-y-auto p-1.5">
          {!query.trim() ? (
            <div className="px-3 py-8 text-center text-xs text-muted-foreground">
              พิมพ์คำที่ต้องการค้นหาในแชทนี้ · ใช้ลูกศร ↑↓ เลือก และ Enter เพื่อกระโดดไปที่ข้อความ
            </div>
          ) : loading && hits.length === 0 ? (
            <div className="px-3 py-8 text-center text-xs text-muted-foreground">กำลังค้นหา…</div>
          ) : hits.length === 0 ? (
            <div className="px-3 py-8 text-center text-xs text-muted-foreground">
              ไม่พบข้อความที่ตรงกับ “{query.trim()}”
            </div>
          ) : (
            <div className="flex flex-col gap-0.5">
              <div className="px-2 py-1 text-[11px] text-muted-foreground">พบ {hits.length} รายการ</div>
              {hits.map((hit, idx) => {
                const isUser = hit.kind === "user";
                return (
                  <button
                    key={hit.seq}
                    type="button"
                    onMouseEnter={() => setActiveIdx(idx)}
                    onClick={() => jump(hit)}
                    className={cn(
                      "flex w-full flex-col gap-1 rounded-lg px-2.5 py-2 text-left transition-colors",
                      idx === activeIdx ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <Badge variant="outline" className="h-4 gap-1 px-1.5 text-[10px]">
                        {isUser ? <UserIcon className="size-2.5" /> : <BotIcon className="size-2.5" />}
                        {isUser ? "คุณ" : "Agent"}
                      </Badge>
                      <span className="text-[10px] text-muted-foreground tabular-nums">
                        {new Date(hit.created_at).toLocaleString("th-TH", {
                          month: "2-digit",
                          day: "2-digit",
                          hour: "2-digit",
                          minute: "2-digit",
                          hour12: false,
                        })}
                      </span>
                    </div>
                    <div className="line-clamp-2 text-xs leading-relaxed text-foreground/90">
                      <HighlightSnippet snippet={hit.snippet} needle={query} />
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
