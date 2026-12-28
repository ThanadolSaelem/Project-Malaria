"use client";

import * as React from "react";
import type { ConversationTurnSummary } from "@/lib/types";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

/**
 * Qwen-inspired slim right-edge vertical turn timeline (GlobalTurnNavigation).
 * Renders one subtle horizontal tick per user turn; hovering previews the prompt
 * and clicking smoothly jumps to that turn anywhere in the conversation.
 */
export function TurnTimelineRail({
  turns,
  activeSeq,
  onSelectSeq,
}: {
  turns: ConversationTurnSummary[];
  activeSeq: number | null;
  onSelectSeq: (seq: number) => void;
}) {
  if (turns.length < 2) return null;

  return (
    <TooltipProvider delayDuration={120}>
      <nav
        aria-label="Turn timeline"
        className="pointer-events-none hidden w-6 shrink-0 flex-col items-end justify-center py-4 pr-1.5 sm:flex"
      >
        <div className="pointer-events-auto flex max-h-80 flex-col items-end gap-1 overflow-y-auto py-1 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden">
          {turns.map((turn) => {
            const isCurrent = activeSeq === turn.seq;
            const preview = (turn.summary || "").trim() || "(ข้อความแนบไฟล์)";
            return (
              <Tooltip key={turn.seq}>
                <TooltipTrigger asChild>
                  <button
                    type="button"
                    onClick={() => onSelectSeq(turn.seq)}
                    aria-label={`รอบที่ ${turn.ordinal + 1}: ${preview}`}
                    aria-current={isCurrent ? "location" : undefined}
                    className="group flex h-3 w-5 items-center justify-end focus:outline-none"
                  >
                    <span
                      className={cn(
                        "block h-[2px] rounded-full transition-all duration-150",
                        isCurrent
                          ? "w-4 bg-foreground"
                          : "w-2 bg-muted-foreground/40 group-hover:w-4 group-hover:bg-foreground/80",
                      )}
                    />
                  </button>
                </TooltipTrigger>
                <TooltipContent side="left" className="max-w-72">
                  <div className="flex flex-col gap-0.5">
                    <span className="font-mono text-[10px] opacity-75">
                      Turn {turn.ordinal + 1} / {turns.length}
                    </span>
                    <span className="line-clamp-2 text-xs">{preview}</span>
                  </div>
                </TooltipContent>
              </Tooltip>
            );
          })}
        </div>
      </nav>
    </TooltipProvider>
  );
}
