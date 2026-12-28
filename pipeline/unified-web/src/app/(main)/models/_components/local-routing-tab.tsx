"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  Loader2Icon,
  PlugZapIcon,
  PlusIcon,
  SaveIcon,
  StarIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { LLMProfile, LLMRetryOverride } from "@/lib/types";
import { cn } from "@/lib/utils";

import { ProfileRetryFields, ZERO_OVERRIDE } from "../../system/llm/_components/retry";
import { slotCtxToProfileK } from "./context-sync";
import type { SlotConfig } from "./types";

export function LocalRoutingTab({
  slot,
  slotCtxSize,
  slotReasoningEffort,
  linkedProfiles,
  onReloadProfiles,
  onActivated,
}: {
  slot: SlotConfig;
  slotCtxSize: number;
  slotReasoningEffort: string;
  linkedProfiles: LLMProfile[];
  onReloadProfiles: () => Promise<void>;
  onActivated: (id: string, name: string) => Promise<void>;
}) {
  const [selectedId, setSelectedId] = React.useState<string>(() => {
    const active = linkedProfiles.find((p) => p.is_default);
    return active?.id ?? linkedProfiles[0]?.id ?? "";
  });

  React.useEffect(() => {
    if (linkedProfiles.length === 0) {
      setSelectedId("");
      return;
    }
    if (!linkedProfiles.some((p) => p.id === selectedId)) {
      const active = linkedProfiles.find((p) => p.is_default);
      setSelectedId(active?.id ?? linkedProfiles[0].id);
    }
  }, [linkedProfiles, selectedId]);

  const profile = linkedProfiles.find((p) => p.id === selectedId) ?? linkedProfiles[0] ?? null;
  const slotK = slotCtxToProfileK(slotCtxSize, slot.parallel_slots);

  const [name, setName] = React.useState("");
  const [baseUrl, setBaseUrl] = React.useState("http://litellm:4000/v1");
  const [model, setModel] = React.useState(slot.alias || slot.id);
  const [apiKey, setApiKey] = React.useState("");
  const [keyHint, setKeyHint] = React.useState("");
  const [rps, setRps] = React.useState("0");
  const [rpm, setRpm] = React.useState("0");
  const [maxTokens, setMaxTokens] = React.useState("0");
  const [priority, setPriority] = React.useState("0");
  const [poolExclude, setPoolExclude] = React.useState(false);
  const [streaming, setStreaming] = React.useState(true);
  const [sessionHeaderKey, setSessionHeaderKey] = React.useState("");
  const [userAgent, setUserAgent] = React.useState("");
  const [retry, setRetry] = React.useState<LLMRetryOverride>(ZERO_OVERRIDE);

  const [dirty, setDirty] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [creating, setCreating] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [testBanner, setTestBanner] = React.useState<{ ok: boolean; summary: string; detail?: string } | null>(null);

  React.useEffect(() => {
    if (!profile) return;
    setName(profile.name ?? "");
    setBaseUrl(profile.base_url ?? "http://litellm:4000/v1");
    setModel(profile.model ?? (slot.alias || slot.id));
    setApiKey("");
    setKeyHint(profile.api_key_hint ?? "");
    setRps(String(profile.rate_per_second ?? 0));
    setRpm(String(profile.rate_per_minute ?? 0));
    setMaxTokens(String(profile.max_tokens ?? 0));
    setPriority(String(profile.priority ?? 0));
    setPoolExclude(profile.pool_exclude ?? false);
    setStreaming(profile.streaming ?? true);
    setSessionHeaderKey(profile.session_header_key ?? "");
    setUserAgent(profile.user_agent ?? "");
    setRetry(profile.retry ?? ZERO_OVERRIDE);
    setDirty(false);
    setTestBanner(null);
  }, [profile, slot.alias, slot.id]);

  async function createDefaultBinding(activateImmediately: boolean) {
    if (creating) return;
    setCreating(true);
    try {
      const profileName = `Local · ${slot.label}`;
      const { id } = await api.saveLLMProfile({
        name: profileName,
        format: "openai",
        model: slot.alias || slot.id,
        base_url: "http://litellm:4000/v1",
        api_key: "sk-local-litellm",
        context_window_k: slotK,
        streaming: true,
        priority: 20,
      });
      if (activateImmediately) {
        await api.activateLLMProfile(String(id));
        toast.success(`สร้างและตั้ง "${profileName}" เป็นโมเดลหลักของ Agent แล้ว (${slotK}K)`);
      } else {
        toast.success(`เปิดใช้งาน Agent Routing สำหรับ "${slot.label}" แล้ว (${slotK}K)`);
      }
      await onReloadProfiles();
      setSelectedId(String(id));
    } catch (e) {
      toast.error(`สร้างเส้นทางไม่สำเร็จ: ${(e as Error).message}`);
    } finally {
      setCreating(false);
    }
  }

  async function testConnection() {
    if (!profile || testing) return;
    setTesting(true);
    setTestBanner(null);
    try {
      const r = await api.testLLM(
        profile.format || "openai",
        model,
        baseUrl,
        apiKey,
        profile.proxy ?? "",
        "",
        "",
        Number(profile.id),
        streaming,
        sessionHeaderKey.trim(),
        userAgent.trim(),
      );
      if (r.ok) {
        const summary = `Connected · ${r.latency_ms ?? "?"}ms · ${r.model ?? model}`;
        setTestBanner({ ok: true, summary, detail: r.reply });
        toast.success(summary);
      } else {
        const err = r.error ?? "unknown";
        setTestBanner({ ok: false, summary: "Connection failed", detail: err });
        toast.error(`Connection failed: ${err}`);
      }
    } catch (e) {
      const msg = (e as Error).message;
      setTestBanner({ ok: false, summary: "Test error", detail: msg });
      toast.error(`Test error: ${msg}`);
    } finally {
      setTesting(false);
    }
  }

  async function saveRouting() {
    if (!profile || saving) return;
    if (!name.trim() || !model.trim()) {
      toast.error("กรุณากรอกชื่อโปรไฟล์และ Model alias");
      return;
    }
    setSaving(true);
    try {
      await api.saveLLMProfile({
        id: Number(profile.id),
        name: name.trim(),
        format: profile.format || "openai",
        model: model.trim(),
        base_url: baseUrl.trim(),
        proxy: profile.proxy ?? "",
        api_key: apiKey,
        skip_ssl_verify: profile.skip_ssl_verify ?? false,
        rate_per_second: Number(rps) || 0,
        rate_per_minute: Number(rpm) || 0,
        // Always lock compaction window to Local Slot's Context Length (Single Source of Truth)
        context_window_k: slotK,
        // Keep client-side thinking/reasoning unset so Local Slot's Reasoning Effort drives llama-server cleanly
        thinking_type: "",
        reasoning_effort: "",
        priority: Number(priority) || 0,
        pool_exclude: poolExclude,
        streaming,
        max_tokens: Math.max(0, Number(maxTokens) || 0),
        max_tokens_field: profile.max_tokens_field ?? "",
        session_header_key: sessionHeaderKey.trim(),
        user_agent: userAgent.trim(),
        retry,
      });
      setDirty(false);
      toast.success("บันทึกการตั้งค่า Agent Routing เรียบร้อย (มีผลทันที)");
      await onReloadProfiles();
    } catch (e) {
      toast.error(`บันทึกไม่สำเร็จ: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function deleteBinding() {
    if (!profile || profile.is_default || deleting) return;
    setDeleting(true);
    try {
      await api.deleteLLMProfile(profile.id);
      toast.success(`ลบโปรไฟล์ "${profile.name}" แล้ว`);
      await onReloadProfiles();
    } catch (e) {
      toast.error(`ลบไม่สำเร็จ: ${(e as Error).message}`);
    } finally {
      setDeleting(false);
    }
  }

  if (!profile) {
    return (
      <Card className="py-8">
        <CardContent className="flex flex-col items-center justify-center gap-3 px-4 text-center">
          <p className="font-medium text-sm">Local Slot นี้ยังไม่ได้เปิดเส้นทางให้ Agent ใช้งาน</p>
          <p className="max-w-md text-muted-foreground text-xs leading-relaxed">
            ระบบจะเชื่อมต่อผ่าน LiteLLM Gateway (<code className="font-mono">http://litellm:4000/v1</code>) ด้วย alias{" "}
            <code className="font-mono">{slot.alias}</code> และใช้ Context Length ({slotK}K) จากแท็บ Engine &amp; Context โดยอัตโนมัติ
          </p>
          <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
            <Button size="sm" disabled={creating} onClick={() => void createDefaultBinding(true)}>
              {creating ? <Loader2Icon className="animate-spin" /> : <StarIcon />}
              Enable &amp; Set as Active Route
            </Button>
            <Button size="sm" variant="outline" disabled={creating} onClick={() => void createDefaultBinding(false)}>
              {creating ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}
              Enable as Failover Backup
            </Button>
          </div>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="flex min-w-0 flex-col gap-4">
      {/* Single-source-of-truth status strip + multi-profile selector if >1 */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-muted/25 px-3.5 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <CheckCircle2Icon className="size-3.5 shrink-0 text-foreground" />
          <span>
            <b>Context ({slotK}K)</b> และ <b>Reasoning ({slotReasoningEffort || "Default"})</b> ใช้ค่าเดียวกับแท็บ{" "}
            <b>Engine &amp; Context</b> โดยอัตโนมัติ — ไม่ต้องตั้งซ้ำ
          </span>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          {linkedProfiles.length > 1 &&
            linkedProfiles.map((lp) => (
              <button
                key={lp.id}
                type="button"
                onClick={() => setSelectedId(lp.id)}
                className={cn(
                  "rounded-md border px-2 py-0.5 text-[11px] transition-colors",
                  lp.id === profile.id
                    ? "border-foreground bg-foreground text-background"
                    : "border-border text-muted-foreground hover:text-foreground",
                )}
              >
                {lp.name}
                {lp.is_default ? " ★" : ""}
              </button>
            ))}
          <Button size="sm" variant="outline" className="h-7 gap-1 px-2.5 text-xs" disabled={testing} onClick={() => void testConnection()}>
            {testing ? <Loader2Icon className="size-3 animate-spin" /> : <PlugZapIcon className="size-3" />}
            Test API
          </Button>
          {!profile.is_default && (
            <Button
              size="sm"
              variant="outline"
              className="h-7 gap-1 px-2.5 text-xs"
              onClick={() => void onActivated(profile.id, profile.name)}
            >
              <StarIcon className="size-3" /> Set Active
            </Button>
          )}
          <Button size="sm" className="h-7 gap-1 px-2.5 text-xs" disabled={saving} onClick={() => void saveRouting()}>
            {saving ? <Loader2Icon className="size-3 animate-spin" /> : <SaveIcon className="size-3" />}
            Save Routing
          </Button>
          {!profile.is_default && (
            <Button
              size="icon"
              variant="ghost"
              className="size-7 text-muted-foreground hover:text-destructive"
              aria-label="Unlink agent routing profile"
              title="ยกเลิกเส้นทาง Agent (ถ้าต้องการลบ Local Model ออกจากระบบ ใช้ปุ่ม ลบโมเดล ด้านขวาบน)"
              disabled={deleting}
              onClick={() => void deleteBinding()}
            >
              {deleting ? <Loader2Icon className="size-3.5 animate-spin" /> : <Trash2Icon className="size-3.5" />}
            </Button>
          )}
        </div>
      </div>

      {testBanner && (
        <Card className={cn("py-3", testBanner.ok ? "border-foreground/40 bg-muted/40" : "border-destructive/50 bg-muted/50")}>
          <CardContent className="flex flex-col gap-1 px-4 text-xs">
            <span className="font-mono font-semibold text-sm">{testBanner.summary}</span>
            {testBanner.detail && <p className="font-mono text-muted-foreground">{testBanner.detail}</p>}
          </CardContent>
        </Card>
      )}

      {/* Gateway Endpoint Card */}
      <Card className="py-4">
        <CardContent className="grid gap-4 px-4">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
              Agent Gateway Endpoint
            </span>
            <div className="flex items-center gap-1.5">
              {profile.is_default && (
                <Badge variant="outline" className="border-foreground/40 bg-foreground text-background text-[10px]">
                  Active Route
                </Badge>
              )}
              {dirty && (
                <Badge variant="outline" className="border-foreground/50 text-[10px]">
                  Unsaved
                </Badge>
              )}
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="lr-name">Route Name</Label>
              <Input
                id="lr-name"
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                  setDirty(true);
                }}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="lr-model">LiteLLM Model Alias</Label>
              <Input
                id="lr-model"
                className="font-mono"
                value={model}
                onChange={(e) => {
                  setModel(e.target.value);
                  setDirty(true);
                }}
              />
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="lr-base-url">Gateway Base URL</Label>
              <Input
                id="lr-base-url"
                className="font-mono"
                value={baseUrl}
                onChange={(e) => {
                  setBaseUrl(e.target.value);
                  setDirty(true);
                }}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="lr-key">Gateway API Key</Label>
              <Input
                id="lr-key"
                type="password"
                placeholder={keyHint ? `Set (${keyHint}) — leave empty to keep` : "sk-local-litellm"}
                value={apiKey}
                onChange={(e) => {
                  setApiKey(e.target.value);
                  setDirty(true);
                }}
              />
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Rate Limits, Pool & Streaming */}
      <Card className="py-4">
        <CardContent className="grid gap-4 px-4">
          <div className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
            Rate Limits, Failover Pool &amp; Streaming
          </div>

          <div className="grid gap-4 sm:grid-cols-3">
            <div className="grid gap-2">
              <Label htmlFor="lr-rps">Rate limit / sec (0 = unlimited)</Label>
              <Input
                id="lr-rps"
                type="number"
                min={0}
                className="font-mono"
                value={rps}
                onChange={(e) => {
                  setRps(e.target.value);
                  setDirty(true);
                }}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="lr-rpm">Rate limit / min (0 = unlimited)</Label>
              <Input
                id="lr-rpm"
                type="number"
                min={0}
                className="font-mono"
                value={rpm}
                onChange={(e) => {
                  setRpm(e.target.value);
                  setDirty(true);
                }}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="lr-max-tok">Output cap · max tokens (0 = default)</Label>
              <Input
                id="lr-max-tok"
                type="number"
                min={0}
                className="font-mono"
                value={maxTokens}
                onChange={(e) => {
                  setMaxTokens(e.target.value);
                  setDirty(true);
                }}
              />
            </div>
          </div>

          <div className="grid gap-3 pt-1">
            <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
              <div className="grid gap-0.5">
                <Label htmlFor="lr-prio" className="text-sm">
                  Failover Pool Priority
                </Label>
                <p className="text-muted-foreground text-xs">
                  เลขมากถูกเลือกก่อนใน Failover Pool (หรือลากวางจัดลำดับในเมนู Failover &amp; Retry)
                </p>
              </div>
              <Input
                id="lr-prio"
                type="number"
                className="w-24 shrink-0 font-mono"
                value={priority}
                onChange={(e) => {
                  setPriority(e.target.value);
                  setDirty(true);
                }}
              />
            </div>

            <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
              <div className="grid gap-0.5">
                <Label className="text-sm">Exclude from failover pool</Label>
                <p className="text-muted-foreground text-xs">ไม่ใช้เป็นตัวสำรองอัตโนมัติ (เรียกใช้เฉพาะตอน Active หรือ Pin ตรง)</p>
              </div>
              <Switch
                checked={poolExclude}
                onCheckedChange={(v) => {
                  setPoolExclude(v);
                  setDirty(true);
                }}
              />
            </div>

            <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
              <div className="grid gap-0.5">
                <Label className="text-sm">Streaming output (SSE)</Label>
                <p className="text-muted-foreground text-xs">สตรีมโทเคนแบบเรียลไทม์ (แนะนำเปิดไว้)</p>
              </div>
              <Switch
                checked={streaming}
                onCheckedChange={(v) => {
                  setStreaming(v);
                  setDirty(true);
                }}
              />
            </div>
          </div>

          <div className="grid gap-4 border-t pt-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="lr-session-h">Custom session header (optional)</Label>
              <Input
                id="lr-session-h"
                className="font-mono"
                placeholder="e.g. x-session-id"
                value={sessionHeaderKey}
                onChange={(e) => {
                  setSessionHeaderKey(e.target.value);
                  setDirty(true);
                }}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="lr-ua">Custom User-Agent (optional)</Label>
              <Input
                id="lr-ua"
                className="font-mono"
                placeholder="e.g. my-app/1.0"
                value={userAgent}
                onChange={(e) => {
                  setUserAgent(e.target.value);
                  setDirty(true);
                }}
              />
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Per-endpoint Retry Overrides */}
      <Card className="py-4">
        <CardContent className="px-4">
          <ProfileRetryFields
            value={retry}
            onChange={(r) => {
              setRetry(r);
              setDirty(true);
            }}
          />
        </CardContent>
      </Card>
    </div>
  );
}
