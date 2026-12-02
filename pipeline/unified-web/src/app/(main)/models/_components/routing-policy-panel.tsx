"use client";

import * as React from "react";

import {
  ArrowDownIcon,
  ArrowRightIcon,
  ArrowUpIcon,
  GripVerticalIcon,
  Loader2Icon,
  RefreshCwIcon,
  RotateCcwIcon,
  ShieldCheckIcon,
  StarIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { LLMPoolMember, LLMPoolStatus, LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

import { RetryPolicyPanel } from "../../system/llm/_components/retry";
import { cooldownText } from "./agent-profile-panel";

function profileToSavePayload(p: LLMProfile, overrides: { priority?: number; pool_exclude?: boolean }) {
  return {
    id: Number(p.id),
    name: p.name,
    format: p.format,
    model: p.model,
    base_url: p.base_url ?? "",
    proxy: p.proxy ?? "",
    api_key: "", // empty keeps existing stored API key on backend
    rate_per_second: p.rate_per_second ?? 0,
    rate_per_minute: p.rate_per_minute ?? 0,
    context_window_k: p.context_window_k ?? 0,
    thinking_type: p.thinking_type ?? "",
    reasoning_effort: p.reasoning_effort ?? "",
    priority: overrides.priority ?? p.priority ?? 0,
    pool_exclude: overrides.pool_exclude ?? p.pool_exclude ?? false,
    streaming: p.streaming ?? true,
    max_tokens: p.max_tokens ?? 0,
    max_tokens_field: p.max_tokens_field ?? "",
    session_header_key: p.session_header_key ?? "",
    user_agent: p.user_agent ?? "",
    retry: p.retry,
  };
}

export function FailoverAndRetryPanel({
  initialTab = "pool",
  pool,
  profiles,
  onReloadAll,
  onSelectProfile,
}: {
  initialTab?: "pool" | "retry";
  pool: LLMPoolStatus | null;
  profiles: LLMProfile[];
  onReloadAll: () => Promise<void>;
  onSelectProfile: (profileId: string) => void;
}) {
  const [subTab, setSubTab] = React.useState<"pool" | "retry">(initialTab);
  const [busy, setBusy] = React.useState(false);
  const [reordering, setReordering] = React.useState(false);
  const [orderedChain, setOrderedChain] = React.useState<LLMPoolMember[]>([]);
  const [dragId, setDragId] = React.useState<string | null>(null);
  const [dragOverId, setDragOverId] = React.useState<string | null>(null);

  React.useEffect(() => {
    setSubTab(initialTab);
  }, [initialTab]);

  // Keep local drag-and-drop list synced with backend pool order (active first, then priority DESC)
  React.useEffect(() => {
    const incoming = pool?.chain ?? [];
    if (incoming.length > 0) {
      const participating = incoming.filter((m) => m.active || !m.excluded);
      const excluded = incoming.filter((m) => m.excluded && !m.active);
      setOrderedChain([...participating, ...excluded]);
    } else if (profiles.length > 0) {
      // Fallback view if pool chain is empty/disabled on backend
      const synthetic: LLMPoolMember[] = [...profiles]
        .sort((a, b) => {
          if (a.is_default !== b.is_default) return a.is_default ? -1 : 1;
          return (b.priority ?? 0) - (a.priority ?? 0);
        })
        .map((p) => ({
          profile_id: p.id,
          name: p.name,
          format: p.format,
          model: p.model,
          active: p.is_default,
          priority: p.priority ?? 0,
          excluded: p.pool_exclude ?? false,
          state: "ok",
          fails: 0,
          trips: 0,
          cooldown_secs: 0,
          last_error: "",
        }));
      setOrderedChain(synthetic);
    } else {
      setOrderedChain([]);
    }
  }, [pool, profiles]);

  // Keep cooldown countdown fresh every 10s while any member is unhealthy
  React.useEffect(() => {
    if (!pool?.enabled || !pool.chain.some((m) => m.state !== "ok")) return;
    const t = setInterval(() => void onReloadAll(), 10_000);
    return () => clearInterval(t);
  }, [pool, onReloadAll]);

  const profileMap = React.useMemo(() => {
    const map = new Map<string, LLMProfile>();
    for (const p of profiles) map.set(p.id, p);
    return map;
  }, [profiles]);

  async function toggle(patch: { llm_pool_enabled?: boolean; llm_pool_bind_fallback?: boolean }) {
    if (busy) return;
    setBusy(true);
    try {
      await api.setSettings(patch);
      await onReloadAll();
      if (patch.llm_pool_enabled !== undefined) {
        toast.success(patch.llm_pool_enabled ? "เปิดใช้งาน Failover Pool แล้ว" : "ปิดใช้งาน Failover Pool แล้ว");
      } else {
        toast.success("อัปเดตการตั้งค่า Fallback เรียบร้อย");
      }
    } catch (e) {
      toast.error(`อัปเดตไม่สำเร็จ: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function recover(id?: string) {
    try {
      await api.resetLLMPool(id);
      await onReloadAll();
      toast.success(id ? "รีเซ็ต Circuit Breaker ของโปรไฟล์นี้แล้ว" : "รีเซ็ต Circuit Breaker ทุกโปรไฟล์แล้ว");
    } catch (e) {
      toast.error(`รีเซ็ตไม่สำเร็จ: ${(e as Error).message}`);
    }
  }

  async function persistOrder(nextParticipating: LLMPoolMember[], excludedList: LLMPoolMember[]) {
    if (reordering) return;
    const nextCombined = [...nextParticipating, ...excludedList];
    setOrderedChain(nextCombined);
    setReordering(true);
    try {
      // 1) Slot #1 always becomes the Active primary profile so backend chain matches drag order 1-to-1
      const newPrimary = nextParticipating[0];
      if (newPrimary && !newPrimary.active) {
        await api.activateLLMProfile(newPrimary.profile_id);
      }
      // 2) Assign clean descending priorities (e.g. 40, 30, 20, 10) for every participating profile
      const total = nextParticipating.length;
      for (let i = 0; i < total; i++) {
        const m = nextParticipating[i];
        const full = profileMap.get(m.profile_id);
        if (!full) continue;
        const targetPriority = (total - i) * 10;
        if ((full.priority ?? 0) !== targetPriority || full.pool_exclude) {
          await api.saveLLMProfile(
            profileToSavePayload(full, {
              priority: targetPriority,
              pool_exclude: false,
            }),
          );
        }
      }
      await onReloadAll();
      toast.success(
        newPrimary && !newPrimary.active
          ? `อัปเดตลำดับ Failover แล้ว — ตั้ง "${newPrimary.name}" เป็นลำดับ #1 (Active)`
          : "บันทึกลำดับ Failover เรียบร้อย",
      );
    } catch (e) {
      toast.error(`บันทึกลำดับไม่สำเร็จ: ${(e as Error).message}`);
      await onReloadAll();
    } finally {
      setReordering(false);
    }
  }

  async function toggleExclude(member: LLMPoolMember) {
    if (member.active || reordering) return;
    const full = profileMap.get(member.profile_id);
    if (!full) return;
    setReordering(true);
    try {
      const nextExcluded = !member.excluded;
      await api.saveLLMProfile(profileToSavePayload(full, { pool_exclude: nextExcluded }));
      await onReloadAll();
      toast.success(nextExcluded ? `นำ "${member.name}" ออกจาก Failover Pool` : `เพิ่ม "${member.name}" เข้า Failover Pool`);
    } catch (e) {
      toast.error(`อัปเดตไม่สำเร็จ: ${(e as Error).message}`);
    } finally {
      setReordering(false);
    }
  }

  const enabled = pool?.enabled ?? false;
  const participating = orderedChain.filter((m) => m.active || !m.excluded);
  const excluded = orderedChain.filter((m) => m.excluded && !m.active);
  const tripped = orderedChain.filter((m) => m.state === "tripped");

  function moveParticipating(fromIdx: number, toIdx: number) {
    if (fromIdx === toIdx || fromIdx < 0 || toIdx < 0 || toIdx >= participating.length) return;
    const next = [...participating];
    const [moved] = next.splice(fromIdx, 1);
    next.splice(toIdx, 0, moved);
    void persistOrder(next, excluded);
  }

  function handleDrop(targetProfileId: string) {
    setDragOverId(null);
    if (!dragId || dragId === targetProfileId) {
      setDragId(null);
      return;
    }
    const fromIdx = participating.findIndex((m) => m.profile_id === dragId);
    const toIdx = participating.findIndex((m) => m.profile_id === targetProfileId);
    setDragId(null);
    if (fromIdx === -1 || toIdx === -1) return;
    moveParticipating(fromIdx, toIdx);
  }

  return (
    <div className="flex min-w-0 w-full flex-col gap-4">
      {/* Header bar — identical geometry & monochrome theme to RunSettingsPanel */}
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-3 rounded-xl border bg-card/60 px-4 py-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <ZapIcon className="size-4 shrink-0 text-foreground" />
            <h2 className="truncate font-semibold text-base tracking-tight">Failover &amp; Retry Policy</h2>
            <Badge
              variant="outline"
              className={cn(
                "text-xs",
                enabled
                  ? "border-foreground/40 bg-foreground text-background"
                  : "border-border text-muted-foreground",
              )}
            >
              {enabled ? `Pool ON · ${participating.length} models` : "Pool OFF"}
            </Badge>
            {tripped.length > 0 && (
              <Badge variant="outline" className="border-destructive/50 text-destructive text-xs">
                {tripped.length} tripped
              </Badge>
            )}
            {reordering && (
              <Badge variant="outline" className="gap-1 font-mono text-xs">
                <Loader2Icon className="size-3 animate-spin" /> Saving order…
              </Badge>
            )}
          </div>
          <p className="mt-1 text-muted-foreground text-xs">
            ลากวาง (Drag &amp; Drop) เพื่อจัดลำดับโมเดลหลักและโมเดลสำรองเมื่อเกิด Error / Rate Limit พร้อมตั้งค่า Retry 5 ชั้น
          </p>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          {tripped.length > 0 && (
            <Button size="sm" variant="outline" onClick={() => void recover()}>
              <RotateCcwIcon className="size-3.5" /> Recover All
            </Button>
          )}
          <Button size="sm" variant="outline" onClick={() => void onReloadAll()}>
            <RefreshCwIcon className="size-3.5" /> Refresh
          </Button>
        </div>
      </div>

      <Tabs value={subTab} onValueChange={(v) => setSubTab(v === "retry" ? "retry" : "pool")}>
        <TabsList>
          <TabsTrigger value="pool" className="gap-1.5">
            <ZapIcon className="size-3.5" />
            Failover Order &amp; Pool
          </TabsTrigger>
          <TabsTrigger value="retry" className="gap-1.5">
            <ShieldCheckIcon className="size-3.5" />
            Retry &amp; Backoff (5 Layers)
          </TabsTrigger>
        </TabsList>

        <TabsContent value="pool" className="mt-4 flex flex-col gap-4">
          {/* Pool Switches */}
          <Card className="py-4">
            <CardContent className="grid gap-3 px-4">
              <div className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">Pool Behavior</div>

              <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
                <div className="grid gap-0.5">
                  <Label className="text-sm">Enable Failover Pool</Label>
                  <p className="text-muted-foreground text-xs">
                    เมื่อเปิด ระบบจะสลับไปยังโมเดลลำดับถัดไปอัตโนมัติตามลำดับด้านล่างเมื่อโมเดลก่อนหน้าล่มหรือติด Rate Limit
                  </p>
                </div>
                <Switch
                  checked={enabled}
                  disabled={busy}
                  onCheckedChange={(v) => void toggle({ llm_pool_enabled: v })}
                  aria-label="Enable Failover Pool"
                />
              </div>

              {enabled && (
                <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
                  <div className="grid gap-0.5">
                    <Label className="text-sm">Also fall back when a pinned profile fails</Label>
                    <p className="text-muted-foreground text-xs">
                      เปิดเพื่อให้ Agent/Task ที่ Pin โมเดลไว้สลับลงมาใช้ลำดับสำรองใน Pool นี้ได้ด้วยเมื่อโมเดลที่ Pin ล่ม
                    </p>
                  </div>
                  <Switch
                    checked={pool?.bind_fallback ?? false}
                    disabled={busy}
                    onCheckedChange={(v) => void toggle({ llm_pool_bind_fallback: v })}
                    aria-label="Pinned fallback toggle"
                  />
                </div>
              )}
            </CardContent>
          </Card>

          {/* Drag-and-Drop Priority Chain */}
          <Card className="py-4">
            <CardContent className="grid gap-3 px-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                    Failover Priority Order
                  </span>
                  <Badge variant="outline" className="font-mono text-[10px]">
                    Drag &amp; Drop to reorder
                  </Badge>
                </div>
                <span className="font-mono text-muted-foreground text-xs">
                  #1 = Primary (Active) · Cooldown 60s → 5min → 30min
                </span>
              </div>

              {enabled && participating.length < 2 && (
                <div className="rounded-xl border border-dashed bg-muted/20 p-3 text-muted-foreground text-xs">
                  มีโปรไฟล์ใน Failover Chain เพียง {participating.length} รายการ — ต้องมีอย่างน้อย 2 โปรไฟล์จึงจะสลับสำรองอัตโนมัติได้
                </div>
              )}

              <div className="grid gap-2">
                {participating.map((m, idx) => {
                  const isDragging = dragId === m.profile_id;
                  const isDragOver = dragOverId === m.profile_id && dragId !== m.profile_id;
                  return (
                    <div
                      key={m.profile_id}
                      draggable={!reordering}
                      onDragStart={(e) => {
                        setDragId(m.profile_id);
                        e.dataTransfer.effectAllowed = "move";
                        e.dataTransfer.setData("text/plain", m.profile_id);
                      }}
                      onDragOver={(e) => {
                        e.preventDefault();
                        e.dataTransfer.dropEffect = "move";
                        if (dragOverId !== m.profile_id) setDragOverId(m.profile_id);
                      }}
                      onDragLeave={() => {
                        if (dragOverId === m.profile_id) setDragOverId(null);
                      }}
                      onDrop={(e) => {
                        e.preventDefault();
                        handleDrop(m.profile_id);
                      }}
                      onDragEnd={() => {
                        setDragId(null);
                        setDragOverId(null);
                      }}
                      className={cn(
                        "flex min-w-0 flex-col gap-1.5 rounded-xl border bg-card/50 p-3 transition-all select-none",
                        !reordering && "cursor-grab active:cursor-grabbing",
                        idx === 0 && "border-foreground/50 bg-muted/40",
                        m.state === "tripped" && "border-destructive/50",
                        isDragging && "opacity-45 scale-[0.99]",
                        isDragOver && "border-foreground ring-2 ring-foreground/30 bg-muted/70",
                      )}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <GripVerticalIcon className="size-4 shrink-0 text-muted-foreground" />
                        <span
                          className={cn(
                            "flex size-6 shrink-0 items-center justify-center rounded-md border font-mono text-xs font-semibold",
                            idx === 0
                              ? "border-foreground bg-foreground text-background"
                              : "border-border text-muted-foreground",
                          )}
                        >
                          {idx + 1}
                        </span>
                        {idx === 0 && <StarIcon className="size-3.5 shrink-0 fill-foreground text-foreground" />}
                        <button
                          type="button"
                          onClick={() => onSelectProfile(m.profile_id)}
                          className="flex items-center gap-1 font-medium text-sm hover:underline"
                        >
                          <span>{m.name}</span>
                          <ArrowRightIcon className="size-3 text-muted-foreground" />
                        </button>
                        {idx === 0 ? (
                          <Badge
                            variant="outline"
                            className="border-foreground/40 bg-foreground text-background text-[10px]"
                          >
                            Primary · Active
                          </Badge>
                        ) : (
                          <Badge variant="outline" className="font-mono text-[10px]">
                            Fallback #{idx}
                          </Badge>
                        )}

                        <div className="ml-auto flex items-center gap-1">
                          {m.state === "ok" && (
                            <Badge variant="outline" className="border-foreground/30 text-[10px] text-foreground">
                              Healthy
                            </Badge>
                          )}
                          {m.state === "degraded" && (
                            <Badge variant="outline" className="border-foreground/50 text-[10px] text-foreground">
                              {m.fails} fails
                            </Badge>
                          )}
                          {m.state === "tripped" && (
                            <Badge variant="outline" className="border-destructive/50 text-[10px] text-destructive">
                              Tripped{m.cooldown_secs > 0 ? ` · ${cooldownText(m.cooldown_secs)}` : ""}
                            </Badge>
                          )}
                          {m.state !== "ok" && (
                            <Button
                              size="icon"
                              variant="ghost"
                              className="size-7"
                              aria-label="Recover now"
                              title="Recover now: clear circuit breaker"
                              onClick={() => void recover(m.profile_id)}
                            >
                              <RotateCcwIcon className="size-3.5" />
                            </Button>
                          )}
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-7"
                            aria-label="Move up"
                            title="เลื่อนขึ้น"
                            disabled={reordering || idx === 0}
                            onClick={() => moveParticipating(idx, idx - 1)}
                          >
                            <ArrowUpIcon className="size-3.5" />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-7"
                            aria-label="Move down"
                            title="เลื่อนลง"
                            disabled={reordering || idx === participating.length - 1}
                            onClick={() => moveParticipating(idx, idx + 1)}
                          >
                            <ArrowDownIcon className="size-3.5" />
                          </Button>
                          {!m.active && (
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 px-2 text-muted-foreground text-[11px] hover:text-foreground"
                              disabled={reordering}
                              onClick={() => void toggleExclude(m)}
                              title="นำออกจาก Failover Pool ชั่วคราว"
                            >
                              Exclude
                            </Button>
                          )}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-3 pl-12 font-mono text-muted-foreground text-xs">
                        <span className="truncate">{m.model}</span>
                        <span>· prio {m.priority}</span>
                      </div>
                      {m.last_error && (
                        <p className="truncate pl-12 font-mono text-destructive text-xs" title={m.last_error}>
                          {m.last_error}
                        </p>
                      )}
                    </div>
                  );
                })}

                {participating.length === 0 && (
                  <div className="rounded-xl border border-dashed p-6 text-center text-muted-foreground text-sm">
                    ยังไม่มี Agent Routing Profile — กด &ldquo;+ New&rdquo; ที่แถบด้านซ้ายเพื่อสร้างโปรไฟล์แรก
                  </div>
                )}
              </div>

              {/* Excluded Profiles (with 1-click Re-include) */}
              {excluded.length > 0 && (
                <div className="mt-2 grid gap-2 border-t pt-3">
                  <div className="font-semibold text-muted-foreground text-[11px] uppercase tracking-wider">
                    Excluded from Failover ({excluded.length})
                  </div>
                  {excluded.map((m) => (
                    <div
                      key={m.profile_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-dashed bg-card/30 px-3 py-2 opacity-75"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onSelectProfile(m.profile_id)}
                            className="truncate font-medium text-sm hover:underline"
                          >
                            {m.name}
                          </button>
                          <Badge variant="outline" className="text-[10px]">
                            Excluded
                          </Badge>
                        </div>
                        <div className="truncate font-mono text-muted-foreground text-xs">{m.model}</div>
                      </div>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 text-xs"
                        disabled={reordering}
                        onClick={() => void toggleExclude(m)}
                      >
                        Add to Pool
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="retry" className="mt-4">
          <Card className="py-4">
            <CardContent className="px-4">
              <RetryPolicyPanel />
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
