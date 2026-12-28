"use client";

import * as React from "react";

import {
  BrainIcon,
  CloudIcon,
  CpuIcon,
  GlobeIcon,
  HardDriveIcon,
  Loader2Icon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  StarIcon,
  Trash2Icon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { useSmartPoll } from "@/hooks/use-smart-poll";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { LLMPoolMember, LLMPoolStatus, LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

import { AddModelPanel } from "./add-model-panel";
import { AgentProfilePanel, profileHealthOf } from "./agent-profile-panel";
import { CloudProviderModal } from "./cloud-modal";
import { findLinkedProfilesForSlot, findMatchedSlotForProfile } from "./context-sync";
import { FailoverAndRetryPanel } from "./routing-policy-panel";
import { RunSettingsPanel } from "./run-settings-panel";
import {
  type CloudModelInfo,
  type ModelStudioState,
  type RoleRoutingConfig,
  type SlotConfig,
  studioApi,
} from "./types";

type InspectorSelection =
  | { kind: "slot"; id: string }
  | { kind: "profile"; id: string }
  | { kind: "new-profile" }
  | { kind: "pool" }
  | { kind: "retry" };

const ROUTED_AGENT_ROLES = [
  { key: "planner", label: "Planner / Orchestrator (Deep)" },
  { key: "worker", label: "Worker / Executor (Deep)" },
  { key: "mainagent", label: "Main Coordinator / Chat (Deep)" },
  { key: "quickscan", label: "Quick Scan · Single Model" },
] as const;

export function UnifiedModelsView({
  defaultFocus = "slot",
}: {
  defaultFocus?: "slot" | "profile" | "pool" | "retry";
}) {
  // Model Studio (:8010) state
  const [state, setState] = React.useState<ModelStudioState | null>(null);
  const [studioLoading, setStudioLoading] = React.useState(true);
  const [studioError, setStudioError] = React.useState<string | null>(null);

  // ARTEX Agent Routing Profiles + Failover Pool + Compression Engine state
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [pool, setPool] = React.useState<LLMPoolStatus | null>(null);
  const [profilesLoading, setProfilesLoading] = React.useState(true);
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  const [savingNoa, setSavingNoa] = React.useState(false);
  const [routingSaving, setRoutingSaving] = React.useState(false);

  // Master-Detail unified selection
  const [selection, setSelection] = React.useState<InspectorSelection>(() => {
    if (defaultFocus === "pool") return { kind: "pool" };
    if (defaultFocus === "retry") return { kind: "retry" };
    if (defaultFocus === "profile") return { kind: "profile", id: "" };
    return { kind: "slot", id: "orchestrator" };
  });
  const [autoRefresh, setAutoRefresh] = React.useState(true);
  const [cloudOpen, setCloudOpen] = React.useState(false);
  const [editingCloud, setEditingCloud] = React.useState<CloudModelInfo | null>(null);

  // Sync URL query param on initial mount (?view=profiles|pool|retry, legacy ?tab=profiles, ?profile=<id>)
  React.useEffect(() => {
    try {
      const qs = new URLSearchParams(window.location.search);
      const view = qs.get("view") ?? qs.get("tab");
      const profileId = qs.get("profile");
      if (profileId) {
        setSelection({ kind: "profile", id: profileId });
      } else if (view === "profiles" || view === "llm" || view === "profile") {
        setSelection({ kind: "profile", id: "" });
      } else if (view === "pool") {
        setSelection({ kind: "pool" });
      } else if (view === "retry") {
        setSelection({ kind: "retry" });
      }
    } catch {
      // ignore
    }
  }, []);

  const loadStudioState = React.useCallback(async () => {
    try {
      const res = await studioApi<ModelStudioState>("/state");
      setState(res);
      setStudioError(null);
    } catch (e) {
      setStudioError((e as Error).message);
    } finally {
      setStudioLoading(false);
    }
  }, []);

  const loadPool = React.useCallback(async () => {
    try {
      setPool(await api.llmPool());
    } catch {
      // ignore
    }
  }, []);

  const loadProfiles = React.useCallback(async () => {
    try {
      const [profs, settings] = await Promise.all([
        api.llmProfiles().catch(() => null),
        api.settings().catch(() => null),
      ]);
      if (profs) setProfiles(profs);
      if (settings) setNoaCompaction(!!settings.noa_compaction);
    } finally {
      setProfilesLoading(false);
    }
    await loadPool();
  }, [loadPool]);

  const toggleNoaCompaction = React.useCallback(async (next: boolean) => {
    setNoaCompaction(next);
    setSavingNoa(true);
    try {
      const s = await api.setSettings({ noa_compaction: next });
      setNoaCompaction(!!s.noa_compaction);
      toast.success(
        next
          ? "เปิดใช้งาน noa context compaction แล้ว (มีผลกับรอบการทำงานถัดไปทันที)"
          : "สลับกลับเป็น Built-in compaction เรียบร้อย",
      );
    } catch (e) {
      setNoaCompaction(!next);
      toast.error(`เปลี่ยนโหมด Compression ไม่สำเร็จ: ${(e as Error).message}`);
    } finally {
      setSavingNoa(false);
    }
  }, []);

  const reloadAll = React.useCallback(async () => {
    await Promise.all([loadStudioState(), loadProfiles()]);
  }, [loadStudioState, loadProfiles]);

  React.useEffect(() => {
    void reloadAll();
  }, [reloadAll]);

  useSmartPoll(
    async () => {
      await Promise.all([loadStudioState(), loadPool()]);
    },
    8000,
    { enabled: autoRefresh },
  );

  const slots = state?.slots ?? [];
  const activeProfile = React.useMemo(
    () => profiles.find((p) => p.is_default) ?? profiles[0] ?? null,
    [profiles],
  );

  // Merge Local GGUF Slots with their linked ARTEX Profiles so "1 Model = 1 Card" (no duplicate cards!)
  const absorbedProfileIds = React.useMemo(() => {
    const ids = new Set<string>();
    for (const s of slots) {
      for (const p of findLinkedProfilesForSlot(s, profiles)) {
        ids.add(p.id);
      }
    }
    return ids;
  }, [slots, profiles]);

  const externalProfiles = React.useMemo(
    () => profiles.filter((p) => !absorbedProfileIds.has(p.id)),
    [profiles, absorbedProfileIds],
  );

  // Route any profile selection smartly: if it belongs to a Local GGUF Slot, open that unified Local Model card!
  const selectByProfileId = React.useCallback(
    (profileId: string) => {
      const target = profiles.find((p) => p.id === profileId);
      if (target) {
        const matchedSlot = findMatchedSlotForProfile(target, slots);
        if (matchedSlot) {
          setSelection({ kind: "slot", id: matchedSlot.id });
          return;
        }
      }
      setSelection({ kind: "profile", id: profileId });
    },
    [profiles, slots],
  );

  // Auto-resolve selection cleanly once slots and profiles load
  React.useEffect(() => {
    if (selection.kind === "slot") {
      if (slots.length > 0 && !slots.some((s) => s.id === selection.id)) {
        setSelection({ kind: "slot", id: slots[0].id });
      } else if (!studioLoading && slots.length === 0 && externalProfiles[0]) {
        setSelection({ kind: "profile", id: externalProfiles[0].id });
      }
    } else if (selection.kind === "profile") {
      if (profilesLoading) return;
      const target = profiles.find((p) => p.id === selection.id) ?? activeProfile;
      if (target) {
        const matchedSlot = findMatchedSlotForProfile(target, slots);
        if (matchedSlot) {
          setSelection({ kind: "slot", id: matchedSlot.id });
          return;
        }
        if (selection.id !== target.id) {
          setSelection({ kind: "profile", id: target.id });
        }
      } else if (slots[0]) {
        setSelection({ kind: "slot", id: slots[0].id });
      } else {
        setSelection({ kind: "new-profile" });
      }
    }
  }, [selection, slots, profiles, externalProfiles, activeProfile, studioLoading, profilesLoading]);

  const healthMap = React.useMemo(() => {
    const m = new Map<string, LLMPoolMember>();
    for (const c of pool?.chain ?? []) m.set(c.profile_id, c);
    return m;
  }, [pool]);

  async function rescanGgufs() {
    try {
      await studioApi("/ggufs");
      await loadStudioState();
      toast.success("สแกนไฟล์ .gguf ใหม่เรียบร้อยแล้ว");
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function toggleCloud(c: CloudModelInfo, enabled: boolean) {
    try {
      await studioApi("/cloud/save", {
        method: "POST",
        body: { ...c, enabled },
      });
      await loadStudioState();
      toast.success(`${c.label}: ${enabled ? "เปิดใช้งาน" : "ปิดใช้งาน"}`);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function removeCloud(c: CloudModelInfo) {
    try {
      await studioApi("/cloud/delete", { method: "POST", body: { id: c.id } });
      await loadStudioState();
      toast.success(`ลบ ${c.label} แล้ว`);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function activateProfile(id: string, name: string) {
    try {
      await api.activateLLMProfile(id);
      toast.success(`ตั้งเป็นโมเดลหลักแล้ว: ${name}`);
      await loadProfiles();
    } catch (e) {
      toast.error(`เปิดใช้งานไม่สำเร็จ: ${(e as Error).message}`);
    }
  }

  async function saveRoleModel(role: string, choice: string) {
    const next: Record<string, RoleRoutingConfig> = {
      ...(state?.role_routing ?? {}),
      planner: state?.role_routing?.planner ?? { mode: "auto", slot_id: "", profile_id: null },
      worker: state?.role_routing?.worker ?? { mode: "auto", slot_id: "", profile_id: null },
      mainagent: state?.role_routing?.mainagent ?? { mode: "auto", slot_id: "", profile_id: null },
      quickscan: state?.role_routing?.quickscan ?? { mode: "auto", slot_id: "", profile_id: null },
    };
    if (choice.startsWith("local:")) {
      next[role] = { mode: "local", slot_id: choice.slice("local:".length), profile_id: null };
    } else if (choice.startsWith("profile:")) {
      const id = Number(choice.slice("profile:".length));
      next[role] = { mode: "profile", slot_id: "", profile_id: Number.isFinite(id) ? id : null };
    } else {
      next[role] = { mode: "auto", slot_id: "", profile_id: null };
    }
    setRoutingSaving(true);
    try {
      const result = await studioApi<{
        ok: boolean;
        restarted_slots?: string[];
        restart_failures?: { slot_id: string; error: string }[];
        synced_agents?: Record<string, { ok?: boolean; note?: string }>;
      }>("/routing/save", {
        method: "POST",
        body: { role_routing: next, auto_scale_slots: true, auto_restart: true },
      });
      await Promise.all([loadStudioState(), loadProfiles()]);
      const syncFailed = Object.entries(result.synced_agents ?? {}).some(([, value]) => value?.ok === false);
      const failures = result.restart_failures ?? [];
      if (syncFailed || failures.length > 0) {
        const details = [
          syncFailed ? "ARTEX agent sync failed/offline" : "",
          failures.length > 0
            ? `server reload failed: ${failures.map((x) => `${x.slot_id} (${x.error})`).join(", ")}`
            : "",
        ]
          .filter(Boolean)
          .join("; ");
        toast.warning(`บันทึก model choice แล้ว แต่มีขั้นตอนที่ต้องตรวจ: ${details}`);
      } else {
        toast.success("บันทึกโมเดลต่อบทบาทแล้ว — ระบบจัด slot และ reload server ที่จำเป็นให้อัตโนมัติ");
      }
    } catch (e) {
      toast.error(`บันทึก role model routing ไม่สำเร็จ: ${(e as Error).message}`);
    } finally {
      setRoutingSaving(false);
    }
  }

  async function deleteCustomSlot(slot: SlotConfig) {
    const linked = findLinkedProfilesForSlot(slot, profiles);
    if (linked.some((p) => p.is_default)) {
      toast.error("ไม่สามารถลบโมเดลที่กำลังเป็น Active Route ได้ — กรุณาเปลี่ยนโมเดลหลักก่อน");
      return;
    }
    if (typeof window !== "undefined" && !window.confirm(`ต้องการลบ Local Model "${slot.label}" ออกจากระบบใช่ไหม? (ระบบจะหยุดเซิร์ฟเวอร์และลบโปรไฟล์ที่เชื่อมอยู่ให้ด้วย)`)) {
      return;
    }
    try {
      const res = await studioApi<{ ok: boolean; error?: string }>("/slot/delete", {
        method: "POST",
        body: { id: slot.id },
      });
      if (!res.ok) throw new Error(res.error || "Delete failed");
      for (const p of linked) {
        if (!p.is_default) {
          await api.deleteLLMProfile(p.id).catch(() => {});
        }
      }
      toast.success(`ลบ Local Model "${slot.label}" เรียบร้อยแล้ว`);
      await reloadAll();
      const nextSlot = slots.find((s) => s.id !== slot.id);
      if (nextSlot) setSelection({ kind: "slot", id: nextSlot.id });
      else if (externalProfiles[0]) setSelection({ kind: "profile", id: externalProfiles[0].id });
      else setSelection({ kind: "new-profile" });
    } catch (e) {
      toast.error(`ลบไม่สำเร็จ: ${(e as Error).message}`);
    }
  }

  async function deleteProfile(p: LLMProfile) {
    if (p.is_default) {
      toast.error("ไม่สามารถลบโมเดลที่กำลังใช้งานอยู่ได้");
      return;
    }
    try {
      await api.deleteLLMProfile(p.id);
      toast.success(`ลบโมเดล: ${p.name}`);
      await loadProfiles();
      if (slots[0]) {
        setSelection({ kind: "slot", id: slots[0].id });
      } else if (externalProfiles.find((x) => x.id !== p.id)) {
        setSelection({ kind: "profile", id: externalProfiles.find((x) => x.id !== p.id)!.id });
      } else {
        setSelection({ kind: "new-profile" });
      }
    } catch (e) {
      toast.error(`ลบไม่สำเร็จ: ${(e as Error).message}`);
    }
  }

  const totalRam = state?.system.total_ram_gib ?? 128;
  const activeRss = state?.system.active_rss_gib ?? 0;
  const ramPct = Math.min(100, Math.round((activeRss / totalRam) * 100));
  const runningSlotsCount = slots.filter((s) => s.live.status === "running").length;

  const poolOn = pool?.enabled ?? false;
  const poolChain = pool?.chain ?? [];
  const poolInChainCount = poolChain.filter((m) => m.active || !m.excluded).length;
  const poolTrippedCount = poolChain.filter((m) => m.state === "tripped").length;

  const selectedSlot =
    selection.kind === "slot" ? (slots.find((s) => s.id === selection.id) ?? slots[0] ?? null) : null;
  const selectedProfile =
    selection.kind === "profile"
      ? (externalProfiles.find((p) => p.id === selection.id) ?? externalProfiles[0] ?? null)
      : null;
  const activeHealth = activeProfile ? profileHealthOf(activeProfile, healthMap.get(activeProfile.id)) : null;
  const totalModelsCount = slots.length + externalProfiles.length;

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 md:gap-5">
      {/* Top Unified Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
            <BrainIcon className="size-5 text-foreground" />
            AI Models &amp; Routing
          </h1>
          <p className="text-muted-foreground text-xs">
            จัดการโมเดล Local GGUF, Cloud API, Context Compression และ Failover Pool ในหน้าเดียว (1 โมเดล = 1 การ์ด)
          </p>
        </div>

        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-muted-foreground text-xs">
            <Switch checked={autoRefresh} onCheckedChange={setAutoRefresh} />
            Auto-refresh (8s)
          </label>
          <Button size="sm" variant="outline" onClick={() => void reloadAll()}>
            <RefreshCwIcon className="mr-1 size-3.5" /> Refresh
          </Button>
        </div>
      </div>

      {/* Unified Top Status Strip: Hardware Memory + Active Agent Route */}
      <Card className="py-3">
        <CardContent className="grid grid-cols-1 gap-4 px-4 lg:grid-cols-2 lg:divide-x">
          {/* Left: Unified Memory Overview */}
          <div className="grid gap-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2 font-medium">
                <HardDriveIcon className="size-4 text-foreground" />
                <span>Unified Memory Overview</span>
                <span className="font-mono text-muted-foreground">
                  {state ? `(${runningSlotsCount} / ${slots.length} local active)` : "(local offline)"}
                </span>
              </div>
              <div className="font-mono">
                <span className="font-semibold text-foreground">{activeRss.toFixed(1)} GiB</span>
                <span className="text-muted-foreground">
                  {" "}
                  / {totalRam} GiB ({ramPct}%)
                </span>
              </div>
            </div>
            <Progress value={ramPct} className="h-2" />
          </div>

          {/* Right: Active Agent Routing & Failover Pool */}
          <div className="flex flex-wrap items-center justify-between gap-3 lg:pl-4">
            <button
              type="button"
              onClick={() =>
                activeProfile ? selectByProfileId(activeProfile.id) : setSelection({ kind: "new-profile" })
              }
              className="flex min-w-0 flex-1 flex-col gap-0.5 text-left transition-opacity hover:opacity-80"
            >
              <div className="flex items-center gap-1.5 text-xs">
                <StarIcon className="size-3.5 shrink-0 fill-foreground text-foreground" />
                <span className="font-medium">Active Agent Model</span>
                {activeHealth && (
                  <Badge variant="outline" className={cn("px-1.5 py-0 text-[10px]", activeHealth.cls)}>
                    {activeHealth.label}
                  </Badge>
                )}
              </div>
              <div className="truncate font-mono text-muted-foreground text-xs">
                {activeProfile
                  ? `${activeProfile.name} · ${activeProfile.model}`
                  : "ยังไม่ได้ตั้งค่าโมเดลหลัก — คลิกเลือกโมเดลแล้วกด Set as Active"}
              </div>
            </button>

            <Button
              size="sm"
              variant="outline"
              className={cn(
                "h-7 shrink-0 gap-1.5 font-mono text-xs",
                (selection.kind === "pool" || selection.kind === "retry") && "border-foreground bg-muted/60",
              )}
              onClick={() => setSelection({ kind: "pool" })}
            >
              <ZapIcon className="size-3.5" />
              {poolOn ? `Failover ON · ${poolInChainCount}` : "Failover OFF"}
              {poolTrippedCount > 0 && <span className="text-destructive">· {poolTrippedCount} tripped</span>}
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card className="py-4">
        <CardContent className="grid gap-4 px-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 className="font-semibold text-sm">Automatic role model routing</h2>
              <p className="mt-1 max-w-3xl text-muted-foreground text-xs">
                เลือกโมเดลสำหรับแต่ละบทบาทเท่านั้น ระบบจะตรวจเองว่าใช้ llama-server เดียวกันหรือไม่, เพิ่ม parallel slots, กำหนด KV
                slot id, sync profile/context window และ reload server เมื่อจำเป็น
              </p>
            </div>
            <Badge variant="outline" className="font-mono text-[10px]">
              {(() => {
                if (!state?.routing_analysis) return "Automatic routing · checking";
                if (state.routing_analysis.ready) return "Automatic routing · ready";
                return "Automatic routing · action required";
              })()}
            </Badge>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {ROUTED_AGENT_ROLES.map(({ key, label }) => {
              const route = state?.role_routing?.[key] ?? { mode: "auto" as const, slot_id: "", profile_id: null };
              let choice = "auto";
              if (route.mode === "local") choice = `local:${route.slot_id}`;
              else if (route.mode === "profile" && route.profile_id !== null) choice = `profile:${route.profile_id}`;
              const assignment = state?.routing_analysis?.roles?.find((role) => role.role === key);
              let resolved = "No model resolved yet";
              if (assignment?.backing_kind === "local") {
                resolved =
                  key === "quickscan"
                    ? `${assignment.model_alias || assignment.slot_label} · :${assignment.port} · single-model orchestrator`
                    : `${assignment.model_alias || assignment.slot_label} · :${assignment.port} · automatic KV slot ${assignment.assigned_slot_id}`;
              } else if (assignment?.backing_kind === "external") {
                resolved = `${assignment.profile_name || assignment.model_alias} · external profile`;
              }
              return (
                <label key={key} className="grid min-w-0 gap-1.5 text-xs">
                  <span className="truncate font-medium">{label}</span>
                  <select
                    className="h-9 w-full min-w-0 truncate rounded-md border border-input bg-background px-2 text-xs"
                    value={choice}
                    disabled={!state || routingSaving}
                    onChange={(event) => void saveRoleModel(key, event.target.value)}
                  >
                    <option value="auto">Follow active / task model automatically</option>
                    {slots.length > 0 && (
                      <optgroup label="Local llama-server models">
                        {slots.map((slot) => {
                          const fileName = slot.model_path.split("/").pop() || "";
                          const suffix = fileName && !fileName.toLowerCase().startsWith(slot.label.toLowerCase()) ? ` · ${fileName}` : "";
                          return (
                            <option key={slot.id} value={`local:${slot.id}`}>
                              {slot.label} · :{slot.port}{suffix}
                            </option>
                          );
                        })}
                      </optgroup>
                    )}
                    {profiles.length > 0 && (
                      <optgroup label="LLM profiles">
                        {profiles.map((profile) => (
                          <option key={profile.id} value={`profile:${profile.id}`}>
                            {profile.name} ({profile.model})
                          </option>
                        ))}
                      </optgroup>
                    )}
                  </select>
                  <span className="block min-w-0 truncate font-mono text-[10px] text-muted-foreground" title={resolved}>
                    {resolved}
                  </span>
                </label>
              );
            })}
          </div>

          <div
            className={cn(
              "grid gap-1 rounded-lg border p-3 text-xs",
              state?.routing_analysis?.ready ? "border-border bg-muted/30" : "border-foreground/30 bg-muted/50",
            )}
          >
            <div className="font-medium">
              {state?.routing_analysis?.status_label_th ?? "กำลังตรวจ topology และ slot assignment..."}
            </div>
            {(state?.routing_analysis?.servers ?? []).map((server) => (
              <div key={`${server.port}-${server.slot_id}`} className="text-muted-foreground">
                llama-server :{server.port} · {server.roles_using.join(" / ")} · {server.configured_slots}/
                {server.required_slots} slots · {Math.floor(server.per_slot_ctx / 1024)}K ctx/slot
                {server.needs_slot_bump ? " · auto-expansion pending" : ""}
                {server.needs_restart ? " · reload required" : ""}
              </div>
            ))}
            {routingSaving && (
              <div className="flex items-center gap-1.5 text-muted-foreground">
                <Loader2Icon className="size-3 animate-spin" /> Applying routing and restarting affected servers…
              </div>
            )}
          </div>
        </CardContent>
      </Card>

      {studioError && (
        <Card className="border-foreground/40 bg-muted/40 py-2.5">
          <CardContent className="px-4 text-foreground text-xs">
            เชื่อมต่อ Local Model Studio API ไม่ได้ ({studioError}) — ตรวจสอบว่า{" "}
            <code className="font-mono">control_plane.py</code> กำลังรันบนพอร์ต :8010 (ยังสามารถจัดการ Cloud API Models และ Failover Pool ได้ตามปกติ)
          </CardContent>
        </Card>
      )}

      {/* Unified Master-Detail Workspace: 1 Model = 1 Card */}
      <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-[320px_minmax(0,1fr)]">
        {/* Left Navigation Rail */}
        <div className="flex min-w-0 w-full flex-col gap-4 overflow-hidden">
          {/* 1. Unified MODELS list (Local GGUF + External Cloud APIs — Zero Duplicates!) */}
          <div className="grid min-w-0 gap-2">
            <div className="flex items-center justify-between px-1">
              <span className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                Models ({totalModelsCount})
              </span>
              <Button
                size="sm"
                variant="ghost"
                className={cn("h-6 px-2 text-xs", selection.kind === "new-profile" && "bg-muted font-medium")}
                onClick={() => setSelection({ kind: "new-profile" })}
              >
                <PlusIcon className="mr-1 size-3" /> Add Model
              </Button>
            </div>

            {studioLoading && profilesLoading ? (
              <div className="flex items-center gap-2 rounded-xl border border-dashed p-3 text-muted-foreground text-xs">
                <Loader2Icon className="size-3.5 animate-spin" /> กำลังโหลดรายชื่อโมเดล...
              </div>
            ) : totalModelsCount === 0 ? (
              <button
                type="button"
                onClick={() => setSelection({ kind: "new-profile" })}
                className="rounded-xl border border-dashed p-3 text-left text-muted-foreground text-xs hover:border-foreground/40 hover:text-foreground"
              >
                ยังไม่มีโมเดล — คลิกเพื่อเพิ่ม Cloud API หรือตรวจสอบ Local GGUF
              </button>
            ) : (
              <>
                {/* Local GGUF Models (each absorbs its linked ARTEX routing profile) */}
                {slots.map((s) => {
                  const isSelected = selection.kind === "slot" && selectedSlot?.id === s.id;
                  const fileName = s.model_path.split("/").pop() || s.model_path;
                  const linked = findLinkedProfilesForSlot(s, profiles);
                  const isActiveRoute = linked.some((p) => p.is_default);
                  return (
                    <button
                      key={`slot-${s.id}`}
                      type="button"
                      onClick={() => setSelection({ kind: "slot", id: s.id })}
                      className={cn(
                        "flex min-w-0 w-full flex-col gap-1.5 overflow-hidden rounded-xl border p-3 text-left transition-all",
                        isSelected
                          ? "border-foreground bg-muted/60 shadow-xs"
                          : "border-border bg-card/60 hover:border-foreground/40",
                      )}
                    >
                      <div className="flex min-w-0 w-full items-center justify-between gap-2">
                        <span className="flex min-w-0 flex-1 items-center gap-1.5 font-medium text-sm">
                          {isActiveRoute ? (
                            <StarIcon className="size-3.5 shrink-0 fill-foreground text-foreground" />
                          ) : (
                            <CpuIcon className="size-3.5 shrink-0 text-muted-foreground" />
                          )}
                          <span className="truncate">{s.label}</span>
                        </span>
                        <div className="flex shrink-0 items-center gap-1">
                          {isActiveRoute && (
                            <Badge
                              variant="outline"
                              className="border-foreground/40 bg-foreground font-mono text-[10px] text-background"
                            >
                              Active
                            </Badge>
                          )}
                          <Badge
                            variant="outline"
                            className={cn(
                              "font-mono text-[10px]",
                              s.live.status === "running" &&
                                !isActiveRoute &&
                                "border-foreground/40 bg-foreground text-background",
                              s.live.status === "running" && isActiveRoute && "border-foreground/40 text-foreground",
                              s.live.status === "loading" && "border-foreground/40 text-foreground",
                              s.live.status === "stopped" && "border-border text-muted-foreground",
                            )}
                          >
                            :{s.port} · {s.live.status}
                          </Badge>
                        </div>
                      </div>
                      <div className="w-full truncate font-mono text-muted-foreground text-xs">{fileName}</div>
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                        <span>Local GGUF</span>
                        <span>· {Math.floor(s.ctx_size / 1024)}K ctx</span>
                        {s.model_path && s.live.model_meta && !s.live.model_meta.exists && (
                          <span className="text-destructive">· ไม่พบไฟล์</span>
                        )}
                        {s.live.rss_gib > 0 && <span className="text-foreground">· {s.live.rss_gib} GiB</span>}
                        {s.live.timings.last_tg_tok_s !== null && (
                          <span className="text-foreground">· {s.live.timings.last_tg_tok_s} tok/s</span>
                        )}
                      </div>
                    </button>
                  );
                })}

                {/* External / Cloud API Models (only those NOT absorbed by a Local GGUF Slot) */}
                {externalProfiles.map((p) => {
                  const isSelected = selection.kind === "profile" && selectedProfile?.id === p.id;
                  const h = profileHealthOf(p, healthMap.get(p.id));
                  return (
                    <button
                      key={`profile-${p.id}`}
                      type="button"
                      onClick={() => setSelection({ kind: "profile", id: p.id })}
                      className={cn(
                        "flex min-w-0 w-full flex-col gap-1.5 overflow-hidden rounded-xl border p-3 text-left transition-all",
                        isSelected
                          ? "border-foreground bg-muted/60 shadow-xs"
                          : "border-border bg-card/60 hover:border-foreground/40",
                      )}
                    >
                      <div className="flex min-w-0 w-full items-center justify-between gap-2">
                        <span className="flex min-w-0 flex-1 items-center gap-1.5 font-medium text-sm">
                          {p.is_default ? (
                            <StarIcon className="size-3.5 shrink-0 fill-foreground text-foreground" />
                          ) : (
                            <GlobeIcon className="size-3.5 shrink-0 text-muted-foreground" />
                          )}
                          <span className="truncate">{p.name}</span>
                        </span>
                        {p.is_default ? (
                          <Badge
                            variant="outline"
                            className="shrink-0 border-foreground/40 bg-foreground font-mono text-[10px] text-background"
                          >
                            Active
                          </Badge>
                        ) : (
                          <Badge
                            variant="outline"
                            className={cn("shrink-0 font-mono text-[10px]", h.cls)}
                            title={h.hint}
                          >
                            {h.label}
                          </Badge>
                        )}
                      </div>
                      <div className="w-full truncate font-mono text-muted-foreground text-xs">
                        {p.format} · {p.model}
                      </div>
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                        <span>Cloud API</span>
                        {(p.context_window_k ?? 0) > 0 && <span>· {p.context_window_k}K ctx</span>}
                        {poolOn && !p.is_default && (
                          <span>· {p.pool_exclude ? "excluded" : `prio ${p.priority ?? 0}`}</span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </>
            )}
          </div>

          {/* 2. Failover & Retry (Unified Entry) */}
          <div className="grid min-w-0 gap-2">
            <div className="px-1 font-semibold text-muted-foreground text-xs uppercase tracking-wider">
              Failover &amp; Retry
            </div>

            <button
              type="button"
              onClick={() => setSelection({ kind: "pool" })}
              className={cn(
                "flex min-w-0 w-full flex-col gap-1 overflow-hidden rounded-xl border p-3 text-left transition-all",
                selection.kind === "pool" || selection.kind === "retry"
                  ? "border-foreground bg-muted/60 shadow-xs"
                  : "border-border bg-card/60 hover:border-foreground/40",
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 font-medium text-sm">
                  <ZapIcon className="size-3.5 shrink-0 text-muted-foreground" />
                  Failover &amp; Retry Policy
                </span>
                <Badge
                  variant="outline"
                  className={cn(
                    "font-mono text-[10px]",
                    poolOn ? "border-foreground/40 bg-foreground text-background" : "border-border text-muted-foreground",
                  )}
                >
                  {poolOn ? `ON · ${poolInChainCount}` : "OFF"}
                </Badge>
              </div>
              <div className="truncate text-muted-foreground text-xs">
                Drag &amp; Drop ลำดับโมเดลสำรอง + Retry 5 ชั้น
              </div>
            </button>
          </div>

          {/* 3. LiteLLM Gateway Cloud Routes (:4000) */}
          <div className="grid min-w-0 gap-2">
            <div className="flex items-center justify-between px-1">
              <span className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                LiteLLM Cloud Routes (:4000)
              </span>
              <Button
                size="sm"
                variant="ghost"
                className="h-6 px-2 text-xs"
                onClick={() => {
                  setEditingCloud(null);
                  setCloudOpen(true);
                }}
              >
                <PlusIcon className="mr-1 size-3" /> Add
              </Button>
            </div>
            {(state?.cloud_models ?? []).length === 0 ? (
              <div className="rounded-xl border border-dashed p-3 text-muted-foreground text-xs">
                ยังไม่มี Cloud Route บน LiteLLM (:4000)
              </div>
            ) : (
              (state?.cloud_models ?? []).map((c) => (
                <div
                  key={c.id}
                  className="flex min-w-0 w-full flex-col gap-1.5 overflow-hidden rounded-xl border bg-card/50 p-3"
                >
                  <div className="flex min-w-0 items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-1 items-center gap-1.5">
                      <CloudIcon className="size-3.5 shrink-0 text-foreground" />
                      <span className="min-w-0 flex-1 truncate font-medium text-xs">{c.label}</span>
                    </div>
                    <Switch checked={c.enabled} onCheckedChange={(v) => void toggleCloud(c, v)} />
                  </div>
                  <div className="w-full truncate font-mono text-[11px] text-muted-foreground">{c.target_model}</div>
                  {c.ssl_verify === false && (
                    <Badge variant="outline" className="w-fit font-mono text-[10px] text-muted-foreground">
                      Skip SSL (-k)
                    </Badge>
                  )}
                  <div className="flex items-center justify-end gap-1 pt-0.5">
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-6"
                      onClick={() => {
                        setEditingCloud(c);
                        setCloudOpen(true);
                      }}
                    >
                      <PencilIcon className="size-3" />
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="size-6 text-muted-foreground hover:text-foreground"
                      onClick={() => void removeCloud(c)}
                    >
                      <Trash2Icon className="size-3" />
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Right Contextual Inspector — 100% Unified Theme */}
        <div className="min-w-0 w-full overflow-hidden">
          {selection.kind === "slot" && selectedSlot && state && (
            <RunSettingsPanel
              slot={selectedSlot}
              engines={state.engines}
              ggufs={state.ggufs}
              totalRamGib={totalRam}
              profiles={profiles}
              noaCompaction={noaCompaction}
              savingNoa={savingNoa}
              onToggleNoa={(next) => void toggleNoaCompaction(next)}
              onActivatedProfile={activateProfile}
              onDeleteSlot={deleteCustomSlot}
              onReloadState={loadStudioState}
              onReloadProfiles={loadProfiles}
              onRescanGgufs={rescanGgufs}
            />
          )}

          {selection.kind === "slot" && !selectedSlot && (
            <Card className="py-12">
              <CardContent className="flex flex-col items-center justify-center gap-2 text-center text-muted-foreground text-sm">
                {studioLoading ? (
                  <>
                    <Loader2Icon className="size-5 animate-spin" />
                    <span>กำลังโหลด Local GGUF Runtime...</span>
                  </>
                ) : (
                  <span>เลือกโมเดลจากแถบด้านซ้ายเพื่อตั้งค่า</span>
                )}
              </CardContent>
            </Card>
          )}

          {selection.kind === "profile" && (
            <AgentProfilePanel
              profile={selectedProfile}
              poolMember={selectedProfile ? healthMap.get(selectedProfile.id) : undefined}
              localSlots={slots}
              noaCompaction={noaCompaction}
              savingNoa={savingNoa}
              onToggleNoa={(next) => void toggleNoaCompaction(next)}
              onSelectSlot={(slotId) => setSelection({ kind: "slot", id: slotId })}
              onSaved={async (savedId) => {
                await loadProfiles();
                selectByProfileId(savedId);
              }}
              onActivated={activateProfile}
              onDeleted={deleteProfile}
            />
          )}

          {selection.kind === "new-profile" && (
            <AddModelPanel
              localSlots={slots}
              engines={state?.engines ?? []}
              ggufs={state?.ggufs ?? []}
              studioOnline={Boolean(state && !studioError)}
              noaCompaction={noaCompaction}
              savingNoa={savingNoa}
              onToggleNoa={(next) => void toggleNoaCompaction(next)}
              onRescanGgufs={rescanGgufs}
              onLocalCreated={async (slotId) => {
                await reloadAll();
                setSelection({ kind: "slot", id: slotId });
              }}
              onCloudSaved={async (savedId) => {
                await loadProfiles();
                selectByProfileId(savedId);
              }}
              onActivated={activateProfile}
              onDeleted={deleteProfile}
            />
          )}

          {(selection.kind === "pool" || selection.kind === "retry") && (
            <FailoverAndRetryPanel
              initialTab={selection.kind === "retry" ? "retry" : "pool"}
              pool={pool}
              profiles={profiles}
              onReloadAll={loadProfiles}
              onSelectProfile={selectByProfileId}
            />
          )}
        </div>
      </div>

      <CloudProviderModal
        open={cloudOpen}
        onOpenChange={setCloudOpen}
        editing={editingCloud}
        onSaved={loadStudioState}
      />
    </div>
  );
}
