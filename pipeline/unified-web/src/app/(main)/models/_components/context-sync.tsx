"use client";

import * as React from "react";

import { AlertTriangleIcon, ArrowRightIcon, CheckCircle2Icon, Link2Icon, RefreshCwIcon, SparklesIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type { LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

import type { SlotConfig } from "./types";

/** Convert llama-server total ctx_size and parallel_slots (-np) into per-slot K units (e.g. 131072 / 3 => 42). */
export function slotCtxToProfileK(ctxSize: number, parallelSlots = 1): number {
  const np = Math.max(1, Math.floor(Number(parallelSlots) || 1));
  const perSlot = Math.floor((ctxSize || 0) / np);
  return Math.max(1, Math.floor(perSlot / 1024));
}

/**
 * Mirrors ARTEX Go backend `agent.Config.CompactionWindow()`:
 * 0/unset => 200K default; otherwise clamped to [32K, 1000K].
 */
export function effectiveCompactionK(profileK: number): number {
  if (!Number.isFinite(profileK) || profileK <= 0) return 200;
  if (profileK < 32) return 32;
  if (profileK > 1000) return 1000;
  return Math.trunc(profileK);
}

function normModelName(raw?: string): string {
  return (raw ?? "")
    .trim()
    .toLowerCase()
    .replace(/^openai\//, "")
    .replace(/^litellm\//, "");
}

function slotCandidateNames(slot: SlotConfig): Set<string> {
  const names = new Set<string>();
  const add = (v?: string) => {
    const n = normModelName(v);
    if (n) names.add(n);
  };
  add(slot.id);
  add(slot.alias);
  add(slot.target_alias);
  for (const a of slot.aliases ?? []) add(a);
  return names;
}

/** Find the Local GGUF Slot backing an Agent Routing Profile (by alias/model or direct port URL). */
export function findMatchedSlotForProfile(
  profile: { model?: string; base_url?: string },
  slots: SlotConfig[],
): SlotConfig | null {
  const modelKey = normModelName(profile.model);
  const baseUrl = (profile.base_url ?? "").toLowerCase();

  for (const s of slots) {
    if (modelKey && slotCandidateNames(s).has(modelKey)) {
      return s;
    }
  }
  for (const s of slots) {
    if (s.port && baseUrl.includes(`:${s.port}`)) {
      return s;
    }
  }
  return null;
}

/** Find all Agent Routing Profiles that point to a given Local GGUF Slot. */
export function findLinkedProfilesForSlot(slot: SlotConfig, profiles: LLMProfile[]): LLMProfile[] {
  const candidates = slotCandidateNames(slot);
  return profiles.filter((p) => {
    const modelKey = normModelName(p.model);
    if (modelKey && candidates.has(modelKey)) return true;
    const baseUrl = (p.base_url ?? "").toLowerCase();
    return Boolean(slot.port && baseUrl.includes(`:${slot.port}`));
  });
}

/** Build a safe SaveLLMProfile payload preserving all existing fields and stored API key. */
export function buildProfileUpdatePayload(
  p: LLMProfile,
  overrides: Partial<{ context_window_k: number; priority: number; pool_exclude: boolean }>,
) {
  return {
    id: Number(p.id),
    name: p.name,
    format: p.format,
    model: p.model,
    base_url: p.base_url ?? "",
    proxy: p.proxy ?? "",
    api_key: "", // empty keeps existing stored API key
    rate_per_second: p.rate_per_second ?? 0,
    rate_per_minute: p.rate_per_minute ?? 0,
    context_window_k: overrides.context_window_k ?? p.context_window_k ?? 0,
    thinking_type: p.thinking_type ?? "",
    reasoning_effort: p.reasoning_effort ?? "",
    priority: overrides.priority ?? p.priority ?? 0,
    pool_exclude: overrides.pool_exclude ?? p.pool_exclude ?? false,
    streaming: p.streaming ?? true,
    max_tokens: p.max_tokens ?? 0,
    max_tokens_field: p.max_tokens_field ?? "",
    session_header_key: p.session_header_key ?? "",
    user_agent: p.user_agent ?? "",
    skip_ssl_verify: p.skip_ssl_verify ?? false,
    retry: p.retry,
  };
}

/** Shared global Context Compression (noa compaction) toggle rendered next to Context settings. */
export function CompressionEngineToggle({
  noaCompaction,
  saving,
  onToggle,
}: {
  noaCompaction: boolean;
  saving?: boolean;
  onToggle: (next: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
      <div className="grid min-w-0 gap-0.5">
        <div className="flex flex-wrap items-center gap-2">
          <SparklesIcon className="size-3.5 shrink-0 text-foreground" />
          <Label className="text-sm">Context Compression Engine (noa compaction)</Label>
          <Badge
            variant="outline"
            className={cn(
              "font-mono text-[10px]",
              noaCompaction
                ? "border-foreground/40 bg-foreground text-background"
                : "border-border text-muted-foreground",
            )}
          >
            {noaCompaction ? "noa Model-Driven" : "Built-in Compaction"}
          </Badge>
        </div>
        <p className="text-muted-foreground text-xs leading-relaxed">
          เมื่อแชทยาวใกล้เต็ม Context Window ระบบจะบีบอัดประวัติอัตโนมัติ (Planner / Worker / Main / Chat) · เปิด{" "}
          <span className="font-medium text-foreground">noa</span> เพื่อให้โมเดลสรุปและเก็บต้นฉบับลง task workspace มีผลทันทีไม่ต้องรีสตาร์ท
        </p>
      </div>
      <Switch
        checked={noaCompaction}
        disabled={saving}
        onCheckedChange={onToggle}
        aria-label="Toggle noa context compaction"
      />
    </div>
  );
}

/** Inline summary of linked Agent Profiles inside a Local GGUF Slot's Context Length card. */
export function SlotLinkedCompressionBox({
  slotCtxSize,
  parallelSlots = 1,
  linkedProfiles,
  autoSyncOnSave,
  onAutoSyncChange,
  syncing,
  onSyncNow,
  onSelectProfile,
}: {
  slotCtxSize: number;
  parallelSlots?: number;
  linkedProfiles: LLMProfile[];
  autoSyncOnSave: boolean;
  onAutoSyncChange: (next: boolean) => void;
  syncing: boolean;
  onSyncNow: () => void;
  onSelectProfile?: (profileId: string) => void;
}) {
  const np = Math.max(1, Math.floor(Number(parallelSlots) || 1));
  const perSlotTok = Math.floor((slotCtxSize || 0) / np);
  const slotK = slotCtxToProfileK(slotCtxSize, np);
  const mismatched = linkedProfiles.filter((p) => {
    const eff = effectiveCompactionK(p.context_window_k ?? 0);
    return eff !== slotK && (eff > slotK || (p.context_window_k ?? 0) !== slotK);
  });
  const overflowed = linkedProfiles.filter((p) => effectiveCompactionK(p.context_window_k ?? 0) > slotK);

  return (
    <div
      className={cn(
        "grid gap-2.5 rounded-xl border p-3 text-xs",
        overflowed.length > 0 ? "border-destructive/50 bg-destructive/5" : "border-border bg-muted/20",
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-medium">
          {overflowed.length > 0 ? (
            <AlertTriangleIcon className="size-3.5 shrink-0 text-destructive" />
          ) : (
            <Link2Icon className="size-3.5 shrink-0 text-foreground" />
          )}
          <span>Agent Auto-Compression Sync</span>
          <Badge variant="outline" className="font-mono text-[10px]">
            {np > 1
              ? `Per-Slot = ${slotK}K (${perSlotTok.toLocaleString()} tok × ${np} slots)`
              : `Server = ${slotK}K (${slotCtxSize.toLocaleString()} tok)`}
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
            <Switch checked={autoSyncOnSave} onCheckedChange={onAutoSyncChange} />
            Auto-sync on Save
          </label>
          {mismatched.length > 0 && (
            <Button
              type="button"
              size="sm"
              variant={overflowed.length > 0 ? "default" : "outline"}
              className="h-7 gap-1 px-2.5 text-xs"
              disabled={syncing}
              onClick={onSyncNow}
            >
              <RefreshCwIcon className={cn("size-3", syncing && "animate-spin")} />
              Sync {mismatched.length} Profile → {slotK}K
            </Button>
          )}
        </div>
      </div>

      {linkedProfiles.length === 0 ? (
        <p className="text-muted-foreground text-[11px]">
          ยังไม่มี Agent Routing Profile ที่ชี้มาที่ Slot นี้ (เมื่อสร้างโปรไฟล์ที่เชื่อมกับ Slot นี้ ระบบจะซิงก์เพดาน Compression ให้อัตโนมัติ)
        </p>
      ) : (
        <div className="grid gap-1.5">
          {linkedProfiles.map((p) => {
            const rawK = p.context_window_k ?? 0;
            const effK = effectiveCompactionK(rawK);
            const isOver = effK > slotK;
            const isExact = rawK === slotK || (slotK < 32 && rawK === slotK);
            return (
              <div
                key={p.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-card/70 px-2.5 py-1.5"
              >
                <div className="flex min-w-0 items-center gap-2">
                  {isOver ? (
                    <AlertTriangleIcon className="size-3.5 shrink-0 text-destructive" />
                  ) : (
                    <CheckCircle2Icon className="size-3.5 shrink-0 text-foreground" />
                  )}
                  {onSelectProfile ? (
                    <button
                      type="button"
                      onClick={() => onSelectProfile(p.id)}
                      className="flex items-center gap-1 truncate font-medium hover:underline"
                    >
                      <span className="truncate">{p.name}</span>
                      <ArrowRightIcon className="size-3 text-muted-foreground" />
                    </button>
                  ) : (
                    <span className="truncate font-medium">{p.name}</span>
                  )}
                  <span className="font-mono text-[11px] text-muted-foreground">({p.model})</span>
                </div>
                <div className="flex items-center gap-1.5 font-mono text-[11px]">
                  <span className={cn(isOver ? "font-semibold text-destructive" : "text-muted-foreground")}>
                    Compression Window: {rawK === 0 ? `Default (${effK}K)` : `${rawK}K`}
                  </span>
                  {isOver ? (
                    <Badge variant="outline" className="border-destructive/50 text-destructive text-[10px]">
                      เกิน {slotK}K
                    </Badge>
                  ) : isExact ? (
                    <Badge variant="outline" className="border-foreground/30 text-foreground text-[10px]">
                      Synced
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="text-[10px]">
                      Safe (≤ {slotK}K)
                    </Badge>
                  )}
                </div>
              </div>
            );
          })}
          {overflowed.length > 0 && (
            <p className="text-destructive text-[11px]">
              เพดาน Compression ของ Agent Profile สูงกว่าความจุจริงของ Local Slot — อาจยิงเกิน {slotCtxSize.toLocaleString()} tokens ก่อนระบบจะย่อแชท กดปุ่ม Sync เพื่อปรับให้ตรงกันทันที
            </p>
          )}
        </div>
      )}
    </div>
  );
}
