"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckCircle2Icon,
  Link2Icon,
  Loader2Icon,
  PlugZapIcon,
  PlusIcon,
  RefreshCwIcon,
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
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { LLMPoolMember, LLMProfile, LLMRetryOverride } from "@/lib/types";
import { cn } from "@/lib/utils";

import { ProfileRetryFields, ZERO_OVERRIDE } from "../../system/llm/_components/retry";
import {
  CompressionEngineToggle,
  effectiveCompactionK,
  findMatchedSlotForProfile,
  slotCtxToProfileK,
} from "./context-sync";
import type { SlotConfig } from "./types";

const NONE = "none";
const fromStore = (v?: string) => (v ? v : NONE);
const toStore = (v: string) => (v === NONE ? "" : v);

type ProfileFormat = "anthropic" | "openai" | "openai-responses" | "ollama";
const OLLAMA_DEFAULT_BASE_URL = "http://127.0.0.1:11434/v1";

const THINKING_TYPES: { value: string; label: string }[] = [
  { value: NONE, label: "Not sent (default)" },
  { value: "disabled", label: "Disabled" },
  { value: "enabled", label: "Enabled" },
];

const MAX_TOKENS_FIELDS: { value: string; label: string }[] = [
  { value: NONE, label: "max_tokens (default)" },
  { value: "max_completion_tokens", label: "max_completion_tokens" },
];

const MAX_TOKENS_FIELD_HINTS: Record<string, string> = {
  openai:
    "Which key carries the output cap. max_tokens is default; OpenAI reasoning models (o-series / GPT-5) require max_completion_tokens.",
  anthropic: "Only selectable for openai format. Anthropic always uses max_tokens.",
  "openai-responses": "Only selectable for openai format. Responses API always uses max_output_tokens.",
  ollama: "Only selectable for openai format. Ollama always uses max_tokens.",
};

const EFFORT_LEVELS: { value: string; label: string }[] = [
  { value: NONE, label: "Not sent (default)" },
  { value: "low", label: "low" },
  { value: "medium", label: "medium" },
  { value: "high", label: "high" },
  { value: "xhigh", label: "xhigh" },
  { value: "max", label: "max" },
];

export function cooldownText(secs: number) {
  if (secs <= 0) return "";
  if (secs < 60) return `${secs}s`;
  return `${Math.ceil(secs / 60)}min`;
}

export type ProfileHealth = { label: string; cls: string; hint?: string };

/** Monochrome Model-Studio-aligned health pill for an LLM profile. */
export function profileHealthOf(p: LLMProfile, m?: LLMPoolMember): ProfileHealth {
  if (!p.api_key_hint && p.format !== "ollama") {
    return {
      label: "No Key",
      cls: "border-border text-muted-foreground",
      hint: "No API Key set; cannot be called",
    };
  }
  if (m?.state === "tripped") {
    return {
      label: m.cooldown_secs > 0 ? `Tripped · ${cooldownText(m.cooldown_secs)}` : "Tripped",
      cls: "border-destructive/50 text-destructive",
      hint: m.last_error,
    };
  }
  if (m?.state === "degraded") {
    return {
      label: `Degraded · ${m.fails} fails`,
      cls: "border-foreground/50 text-foreground",
      hint: m.last_error,
    };
  }
  return {
    label: "Healthy",
    cls: "border-foreground/30 text-foreground",
  };
}

export function AgentProfilePanel({
  profile,
  poolMember,
  localSlots,
  noaCompaction,
  savingNoa,
  onToggleNoa,
  onSelectSlot,
  onSaved,
  onActivated,
  onDeleted,
}: {
  profile: LLMProfile | null; // null = create new
  poolMember?: LLMPoolMember;
  localSlots: SlotConfig[];
  noaCompaction: boolean;
  savingNoa?: boolean;
  onToggleNoa: (next: boolean) => void;
  onSelectSlot?: (slotId: string) => void;
  onSaved: (id: string) => Promise<void>;
  onActivated: (id: string, name: string) => Promise<void>;
  onDeleted: (profile: LLMProfile) => Promise<void>;
}) {
  const isNew = !profile;
  const [name, setName] = React.useState("");
  const [format, setFormat] = React.useState<ProfileFormat>("openai");
  const [model, setModel] = React.useState("");
  const [baseUrl, setBaseUrl] = React.useState("");
  const [proxy, setProxy] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [keyHint, setKeyHint] = React.useState("");
  const [rps, setRps] = React.useState("0");
  const [rpm, setRpm] = React.useState("0");
  const [cw, setCw] = React.useState("0");
  const [thinkingType, setThinkingType] = React.useState(NONE);
  const [effort, setEffort] = React.useState(NONE);
  const [priority, setPriority] = React.useState("0");
  const [poolExclude, setPoolExclude] = React.useState(false);
  const [streaming, setStreaming] = React.useState(true);
  const [maxTokens, setMaxTokens] = React.useState("0");
  const [maxTokensField, setMaxTokensField] = React.useState(NONE);
  const [sessionHeaderKey, setSessionHeaderKey] = React.useState("");
  const [userAgent, setUserAgent] = React.useState("");
  const [skipSslVerify, setSkipSslVerify] = React.useState(false);
  const [retry, setRetry] = React.useState<LLMRetryOverride>(ZERO_OVERRIDE);
  const [dirty, setDirty] = React.useState(false);

  const [testing, setTesting] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [activating, setActivating] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const [models, setModels] = React.useState<string[]>([]);
  const [loadingModels, setLoadingModels] = React.useState(false);
  const [modelsOpen, setModelsOpen] = React.useState(false);
  const [testBanner, setTestBanner] = React.useState<{
    ok: boolean;
    summary: string;
    detail?: string;
  } | null>(null);

  const lastProfileIdRef = React.useRef<string>(String(profile?.id ?? "__new__"));
  const lastProfileSigRef = React.useRef<string>("");
  const dirtyRef = React.useRef(false);
  dirtyRef.current = dirty;

  const profileSig = React.useMemo(() => JSON.stringify(profile ?? null), [profile]);

  React.useEffect(() => {
    const nextId = String(profile?.id ?? "__new__");
    const switched = nextId !== lastProfileIdRef.current;
    if (!switched && dirtyRef.current) {
      return;
    }
    if (!switched && profileSig === lastProfileSigRef.current) {
      return;
    }
    lastProfileIdRef.current = nextId;
    lastProfileSigRef.current = profileSig;
    dirtyRef.current = false;
    setName(profile?.name ?? "");
    setFormat(
      profile?.format === "openai" || profile?.format === "openai-responses" || profile?.format === "ollama"
        ? profile.format
        : profile
          ? "anthropic"
          : "openai",
    );
    setModel(profile?.model ?? "");
    setBaseUrl(profile?.base_url ?? "");
    setProxy(profile?.proxy ?? "");
    setRps(String(profile?.rate_per_second ?? 0));
    setRpm(String(profile?.rate_per_minute ?? 0));
    setCw(String(profile?.context_window_k ?? 0));
    setThinkingType(fromStore(profile?.thinking_type));
    setEffort(fromStore(profile?.reasoning_effort));
    setPriority(String(profile?.priority ?? 0));
    setPoolExclude(profile?.pool_exclude ?? false);
    setStreaming(profile?.streaming ?? true);
    setMaxTokens(String(profile?.max_tokens ?? 0));
    setMaxTokensField(fromStore(profile?.max_tokens_field));
    setSessionHeaderKey(profile?.session_header_key ?? "");
    setUserAgent(profile?.user_agent ?? "");
    setSkipSslVerify(profile?.skip_ssl_verify ?? false);
    setRetry(profile?.retry ?? ZERO_OVERRIDE);
    setApiKey("");
    setKeyHint(profile?.api_key_hint ?? "");
    if (switched) {
      setModels([]);
      setModelsOpen(false);
      setTestBanner(null);
    }
    setDirty(false);
  }, [profile, profileSig]);

  const profileId = profile ? Number(profile.id) : undefined;
  const markDirty = () => {
    dirtyRef.current = true;
    setDirty(true);
  };

  const matchedSlot = React.useMemo(
    () => findMatchedSlotForProfile({ model, base_url: baseUrl }, localSlots),
    [model, baseUrl, localSlots],
  );
  const rawCwK = Math.max(0, Number(cw) || 0);
  const effCwK = effectiveCompactionK(rawCwK);
  const matchedSlotK = matchedSlot ? slotCtxToProfileK(matchedSlot.ctx_size, matchedSlot.parallel_slots) : null;
  const isCwOverSlot = matchedSlotK !== null && effCwK > matchedSlotK;
  const isEffortConflict = Boolean(matchedSlot?.reasoning_effort && effort !== NONE);

  async function loadModels() {
    if (loadingModels) return;
    setLoadingModels(true);
    setModels([]);
    try {
      const r = await api.fetchLLMModels(format, baseUrl, apiKey, proxy, profileId, skipSslVerify);
      if (r.ok && r.models && r.models.length > 0) {
        setModels(r.models);
        setModelsOpen(true);
        toast.success(`โหลดรายชื่อโมเดลได้ ${r.models.length} รายการ`);
      } else {
        toast.error(`โหลดรายชื่อโมเดลไม่สำเร็จ: ${r.error ?? "no models returned"}`);
      }
    } catch (e) {
      toast.error(`โหลดรายชื่อโมเดลผิดพลาด: ${(e as Error).message}`);
    } finally {
      setLoadingModels(false);
    }
  }

  async function testConnection() {
    if (testing) return;
    setTesting(true);
    setTestBanner(null);
    try {
      const r = await api.testLLM(
        format,
        model,
        baseUrl,
        apiKey,
        proxy,
        toStore(thinkingType),
        toStore(effort),
        profileId,
        streaming,
        sessionHeaderKey.trim(),
        userAgent.trim(),
        skipSslVerify,
      );
      if (r.ok) {
        const summary = `Connected · ${r.latency_ms ?? "?"}ms · ${r.model ?? model}`;
        setTestBanner({ ok: true, summary, detail: r.reply });
        toast.success(summary, { description: r.reply ? `Reply: ${r.reply}` : undefined });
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

  async function save() {
    if (!name.trim() || !model.trim()) {
      toast.error("กรุณากรอกชื่อโปรไฟล์และชื่อโมเดล");
      return;
    }
    if (saving) return;
    setSaving(true);
    try {
      const { id } = await api.saveLLMProfile({
        ...(profile ? { id: Number(profile.id) } : {}),
        name: name.trim(),
        format,
        model: model.trim(),
        base_url: baseUrl.trim(),
        proxy: proxy.trim(),
        api_key: apiKey,
        rate_per_second: Number(rps) || 0,
        rate_per_minute: Number(rpm) || 0,
        context_window_k: Number(cw) || 0,
        thinking_type: toStore(thinkingType),
        reasoning_effort: toStore(effort),
        priority: Number(priority) || 0,
        pool_exclude: poolExclude,
        streaming,
        max_tokens: Math.max(0, Number(maxTokens) || 0),
        max_tokens_field: format === "openai" ? toStore(maxTokensField) : "",
        session_header_key: sessionHeaderKey.trim(),
        user_agent: userAgent.trim(),
        skip_ssl_verify: skipSslVerify,
        retry,
      });
      dirtyRef.current = false;
      setDirty(false);
      if (isNew) {
        toast.success(`สร้างโปรไฟล์ "${name.trim()}" แล้ว (กด Set as Active เพื่อเปิดใช้งาน)`);
      } else {
        toast.success(
          profile?.is_default
            ? "บันทึกเรียบร้อย — มีผลกับ Agent ที่ใช้งานอยู่ทันทีโดยไม่ต้องรีสตาร์ท"
            : "บันทึกโปรไฟล์เรียบร้อย",
        );
      }
      await onSaved(String(id));
    } catch (e) {
      toast.error(`บันทึกไม่สำเร็จ: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function handleActivate() {
    if (!profile || profile.is_default || activating) return;
    setActivating(true);
    try {
      await onActivated(profile.id, profile.name);
    } finally {
      setActivating(false);
    }
  }

  async function handleDelete() {
    if (!profile || profile.is_default || deleting) return;
    setDeleting(true);
    try {
      await onDeleted(profile);
    } finally {
      setDeleting(false);
    }
  }

  const health = profile ? profileHealthOf(profile, poolMember) : null;

  let keyPlaceholder = "sk-…";
  if (format === "ollama") {
    keyPlaceholder = "optional — local Ollama server runs keyless";
  } else if (keyHint) {
    keyPlaceholder = `Set (${keyHint}) — leave empty to keep existing key`;
  }

  return (
    <div className="flex min-w-0 w-full flex-col gap-4">
      {/* Header bar — identical geometry & monochrome theme to RunSettingsPanel */}
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-3 rounded-xl border bg-card/60 px-4 py-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <StarIcon
              className={cn(
                "size-4 shrink-0",
                profile?.is_default ? "fill-foreground text-foreground" : "text-muted-foreground",
              )}
            />
            <h2 className="truncate font-semibold text-base tracking-tight">
              {isNew ? "Add Cloud / External API Model" : profile.name}
            </h2>
            <Badge variant="outline" className="font-mono text-xs uppercase">
              {format}
            </Badge>
            {profile?.is_default && (
              <Badge variant="outline" className="border-foreground/40 bg-foreground text-background text-xs">
                Active Route
              </Badge>
            )}
            {health && !profile?.is_default && (
              <Badge variant="outline" className={cn("text-xs", health.cls)} title={health.hint}>
                {health.label}
              </Badge>
            )}
            {dirty && (
              <Badge variant="outline" className="border-foreground/50 text-foreground text-xs">
                Unsaved changes
              </Badge>
            )}
          </div>
          <p className="mt-1 truncate font-mono text-muted-foreground text-xs">
            {isNew
              ? "เชื่อมต่อโมเดลภายนอก (Claude, OpenAI, Gemini, OpenRouter, Ollama) สำหรับ Pentest Agents"
              : `${profile.model}${profile.base_url ? ` · ${profile.base_url}` : ""}`}
          </p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => void testConnection()} disabled={testing}>
            {testing ? <Loader2Icon className="animate-spin" /> : <PlugZapIcon />}
            {testing ? "Testing…" : "Test"}
          </Button>
          {profile && !profile.is_default && (
            <Button size="sm" variant="outline" onClick={() => void handleActivate()} disabled={activating}>
              {activating ? <Loader2Icon className="animate-spin" /> : <StarIcon />}
              Set as Active
            </Button>
          )}
          <Button size="sm" onClick={() => void save()} disabled={saving}>
            {saving ? <Loader2Icon className="animate-spin" /> : isNew ? <PlusIcon /> : <SaveIcon />}
            {isNew ? "Create Profile" : "Save"}
          </Button>
          {profile && !profile.is_default && (
            <Button
              size="icon"
              variant="outline"
              className="size-8 text-muted-foreground hover:text-destructive"
              aria-label="Delete profile"
              title="Delete profile"
              disabled={deleting}
              onClick={() => void handleDelete()}
            >
              {deleting ? <Loader2Icon className="size-3.5 animate-spin" /> : <Trash2Icon className="size-3.5" />}
            </Button>
          )}
        </div>
      </div>

      {/* Test result banner */}
      {testBanner && (
        <Card
          className={cn(
            "py-3",
            testBanner.ok ? "border-foreground/40 bg-muted/40" : "border-destructive/50 bg-muted/50",
          )}
        >
          <CardContent className="flex flex-col gap-1 px-4 text-xs">
            <div className="flex items-center gap-2 font-mono font-semibold text-sm">
              <span>{testBanner.summary}</span>
            </div>
            {testBanner.detail && <p className="font-mono text-muted-foreground">{testBanner.detail}</p>}
          </CardContent>
        </Card>
      )}

      <Tabs defaultValue="config">
        <TabsList>
          <TabsTrigger value="config">Profile Settings</TabsTrigger>
          <TabsTrigger value="retry">Endpoint Retry Overrides</TabsTrigger>
        </TabsList>

        <TabsContent value="config" className="mt-4 flex flex-col gap-4">
          {/* Card 1: Connection & Model */}
          <Card className="py-4">
            <CardContent className="grid gap-4 px-4">
              <div className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                Connection &amp; Endpoint
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="grid gap-2">
                  <Label htmlFor="ap-name">Profile Name</Label>
                  <Input
                    id="ap-name"
                    placeholder="e.g. Local Orchestrator (:4000)"
                    value={name}
                    onChange={(e) => {
                      setName(e.target.value);
                      markDirty();
                    }}
                  />
                </div>
                <div className="grid gap-2">
                  <Label>API Format</Label>
                  <Select
                    value={format}
                    onValueChange={(v) => {
                      setFormat(v as ProfileFormat);
                      markDirty();
                    }}
                  >
                    <SelectTrigger>
                      <SelectValue placeholder="Select a format" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="openai">OpenAI (Chat Completions / LiteLLM)</SelectItem>
                      <SelectItem value="anthropic">Anthropic</SelectItem>
                      <SelectItem value="openai-responses">OpenAI (Responses API)</SelectItem>
                      <SelectItem value="ollama">Ollama (local, no key needed)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="grid gap-2">
                  <Label htmlFor="ap-model">Model / Alias</Label>
                  <div className="flex gap-2">
                    <Input
                      id="ap-model"
                      className="font-mono"
                      placeholder={format === "ollama" ? "llama3.2" : "orchestrator"}
                      value={model}
                      onChange={(e) => {
                        setModel(e.target.value);
                        markDirty();
                      }}
                    />
                    <Popover open={modelsOpen} onOpenChange={setModelsOpen} modal>
                      <PopoverTrigger asChild>
                        <Button
                          type="button"
                          variant="outline"
                          size="icon"
                          className="shrink-0"
                          disabled={loadingModels}
                          onClick={() => void loadModels()}
                          title="Load available models from the API"
                        >
                          {loadingModels ? <Loader2Icon className="animate-spin" /> : <RefreshCwIcon />}
                        </Button>
                      </PopoverTrigger>
                      {models.length > 0 && (
                        <PopoverContent
                          className="max-h-72 w-72 gap-0 overflow-y-auto overscroll-contain p-1"
                          align="end"
                        >
                          {models.map((m) => (
                            <button
                              key={m}
                              type="button"
                              className="w-full shrink-0 rounded-md px-2 py-1.5 text-left font-mono text-xs hover:bg-accent hover:text-accent-foreground"
                              onClick={() => {
                                setModel(m);
                                setModelsOpen(false);
                                markDirty();
                              }}
                            >
                              {m}
                            </button>
                          ))}
                        </PopoverContent>
                      )}
                    </Popover>
                  </div>
                </div>

                <div className="grid gap-2">
                  <Label htmlFor="ap-base-url">Base URL (optional)</Label>
                  <Input
                    id="ap-base-url"
                    className="font-mono"
                    placeholder={format === "ollama" ? OLLAMA_DEFAULT_BASE_URL : "http://litellm:4000/v1"}
                    value={baseUrl}
                    onChange={(e) => {
                      setBaseUrl(e.target.value);
                      markDirty();
                    }}
                  />
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="grid gap-2">
                  <Label htmlFor="ap-api-key">
                    {format === "ollama" ? "API Key (optional for Ollama)" : "API Key"}
                  </Label>
                  <Input
                    id="ap-api-key"
                    type="password"
                    placeholder={keyPlaceholder}
                    value={apiKey}
                    onChange={(e) => {
                      setApiKey(e.target.value);
                      markDirty();
                    }}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="ap-proxy">Outbound Proxy (optional)</Label>
                  <Input
                    id="ap-proxy"
                    className="font-mono"
                    placeholder="socks5://user:pass@127.0.0.1:1080"
                    value={proxy}
                    onChange={(e) => {
                      setProxy(e.target.value);
                      markDirty();
                    }}
                  />
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 rounded-lg border bg-muted/20 px-3 py-2.5">
                <div className="grid gap-0.5">
                  <Label htmlFor="ap-skip-ssl" className="text-xs font-medium">
                    ข้ามการตรวจ SSL Certificate (-k)
                  </Label>
                  <span className="text-[11px] text-muted-foreground">
                    สำหรับ self-signed HTTPS endpoint — มีผลทันทีทั้งตอนกด Test, โหลดรายชื่อโมเดล และตอน Agent ใช้งานจริง (เฉพาะโปรไฟล์นี้)
                  </span>
                </div>
                <Switch
                  id="ap-skip-ssl"
                  checked={skipSslVerify}
                  onCheckedChange={(v) => {
                    setSkipSslVerify(v);
                    markDirty();
                  }}
                />
              </div>
            </CardContent>
          </Card>

          {/* Card 2: Dedicated Context Window & Auto-Compression (Compaction) */}
          <Card className={cn("py-4", isCwOverSlot && "border-destructive/50")}>
            <CardContent className="grid gap-4 px-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                  Context Window &amp; Auto-Compression (Compaction)
                </div>
                <Badge variant="outline" className="font-mono text-[10px]">
                  Effective Budget: {effCwK}K ({(effCwK * 1000).toLocaleString()} tokens)
                </Badge>
              </div>

              {/* Live Linked Local Slot status + 1-click sync */}
              {matchedSlot && matchedSlotK !== null && (
                <div
                  className={cn(
                    "flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3 py-2.5 text-xs",
                    isCwOverSlot ? "border-destructive/50 bg-destructive/5" : "border-border bg-muted/25",
                  )}
                >
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                    {isCwOverSlot ? (
                      <AlertTriangleIcon className="size-4 shrink-0 text-destructive" />
                    ) : (
                      <CheckCircle2Icon className="size-4 shrink-0 text-foreground" />
                    )}
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5 font-medium">
                        <Link2Icon className="size-3 text-muted-foreground" />
                        <span>เชื่อมกับ Local Slot: {matchedSlot.label}</span>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          :{matchedSlot.port} · {matchedSlotK}K ({matchedSlot.ctx_size.toLocaleString()} tok)
                        </Badge>
                      </div>
                      <p className={cn("mt-0.5 text-[11px]", isCwOverSlot ? "text-destructive" : "text-muted-foreground")}>
                        {isCwOverSlot
                          ? `เพดาน Auto-Compression (${effCwK}K) สูงกว่าความจุจริงของ Local Slot (${matchedSlotK}K) — เสี่ยงเกิด error "context length exceeded" ก่อนระบบจะย่อแชท`
                          : `สอดคล้องกับความจุจริงของ Local Slot (≤ ${matchedSlotK}K) — ระบบจะบีบอัดประวัติแชทก่อนเกินขีดจำกัดเซิร์ฟเวอร์`}
                      </p>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {rawCwK !== matchedSlotK && (
                      <Button
                        type="button"
                        size="sm"
                        variant={isCwOverSlot ? "default" : "outline"}
                        className="h-7 px-2.5 text-xs"
                        onClick={() => {
                          setCw(String(matchedSlotK));
                          markDirty();
                        }}
                      >
                        ปรับเป็น {matchedSlotK}K ให้ตรง Slot
                      </Button>
                    )}
                    {onSelectSlot && (
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        className="h-7 gap-1 px-2 text-xs"
                        onClick={() => onSelectSlot(matchedSlot.id)}
                      >
                        เปิด Slot <ArrowRightIcon className="size-3" />
                      </Button>
                    )}
                  </div>
                </div>
              )}

              <div className="grid gap-4 sm:grid-cols-2">
                <div className="grid gap-2">
                  <Label htmlFor="ap-cw">Compaction Context Window (K tokens)</Label>
                  <Input
                    id="ap-cw"
                    type="number"
                    min={0}
                    max={1000}
                    className={cn("font-mono", isCwOverSlot && "border-destructive")}
                    placeholder={matchedSlotK ? String(matchedSlotK) : "200"}
                    value={cw}
                    onChange={(e) => {
                      setCw(e.target.value);
                      markDirty();
                    }}
                  />
                  <p className="text-muted-foreground text-[11px] leading-relaxed">
                    ใช้คำนวณจุดเริ่ม <b>Auto-Compression (บีบอัดประวัติแชท)</b> ของ Agent · ตั้ง{" "}
                    <code className="font-mono">0</code> = ค่าเริ่มต้น 200K (จำกัดช่วง 32K–1000K) · สำหรับ Local GGUF ควรตั้งให้ ≤ Context Length ของ Local Slot
                  </p>
                </div>

                <div className="grid gap-2">
                  <Label htmlFor="ap-max-tokens">Output cap · max tokens (0 = server default)</Label>
                  <Input
                    id="ap-max-tokens"
                    type="number"
                    min={0}
                    className="font-mono"
                    value={maxTokens}
                    onChange={(e) => {
                      setMaxTokens(e.target.value);
                      markDirty();
                    }}
                  />
                  <p className="text-muted-foreground text-[11px] leading-relaxed">
                    จำนวนโทเคนสูงสุดที่โมเดลตอบได้ต่อ 1 รอบ (แยกจาก Context Window ด้านซ้าย) · <code className="font-mono">0</code> = ใช้ค่าเริ่มต้นของเซิร์ฟเวอร์
                  </p>
                </div>
              </div>

              <CompressionEngineToggle
                noaCompaction={noaCompaction}
                saving={savingNoa}
                onToggle={onToggleNoa}
              />
            </CardContent>
          </Card>

          {/* Card 3: Rate Limits & Headers */}
          <Card className="py-4">
            <CardContent className="grid gap-4 px-4">
              <div className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                Rate Limits &amp; Request Headers
              </div>

              <div className="grid gap-4 sm:grid-cols-3">
                <div className="grid gap-2">
                  <Label htmlFor="ap-rps">Rate limit / sec</Label>
                  <Input
                    id="ap-rps"
                    type="number"
                    min={0}
                    className="font-mono"
                    value={rps}
                    onChange={(e) => {
                      setRps(e.target.value);
                      markDirty();
                    }}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="ap-rpm">Rate limit / min</Label>
                  <Input
                    id="ap-rpm"
                    type="number"
                    min={0}
                    className="font-mono"
                    value={rpm}
                    onChange={(e) => {
                      setRpm(e.target.value);
                      markDirty();
                    }}
                  />
                </div>
                <div className="grid gap-2">
                  <Label>Output cap field name</Label>
                  <Select
                    value={format === "openai" ? maxTokensField : NONE}
                    onValueChange={(v) => {
                      setMaxTokensField(v);
                      markDirty();
                    }}
                    disabled={format !== "openai"}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {MAX_TOKENS_FIELDS.map((o) => (
                        <SelectItem key={o.value} value={o.value}>
                          {o.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <p className="-mt-2 text-muted-foreground text-xs">
                Rate limit = 0 หมายถึงไม่จำกัด (แชร์รวมทุก Agent) · {MAX_TOKENS_FIELD_HINTS[format]}
              </p>

              <div className="grid gap-4 border-t pt-4 sm:grid-cols-2">
                <div className="grid gap-2">
                  <Label htmlFor="ap-session-header">Custom session header (optional)</Label>
                  <Input
                    id="ap-session-header"
                    className="font-mono"
                    placeholder="e.g. x-session-id (sticky prompt cache)"
                    value={sessionHeaderKey}
                    onChange={(e) => {
                      setSessionHeaderKey(e.target.value);
                      markDirty();
                    }}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="ap-ua">Custom User-Agent (optional)</Label>
                  <Input
                    id="ap-ua"
                    className="font-mono"
                    placeholder="e.g. my-app/1.0"
                    value={userAgent}
                    onChange={(e) => {
                      setUserAgent(e.target.value);
                      markDirty();
                    }}
                  />
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Card 4: Pool Routing, Streaming & Reasoning */}
          <Card className="py-4">
            <CardContent className="grid gap-3 px-4">
              <div className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                Pool Priority, Streaming &amp; Thinking
              </div>

              <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
                <div className="grid gap-0.5">
                  <Label htmlFor="ap-priority" className="text-sm">
                    Pool priority
                  </Label>
                  <p className="text-muted-foreground text-xs">
                    เลขมากถูกเลือกก่อนใน Failover Pool (จัดลำดับด้วยการ Drag &amp; Drop ในเมนู Failover &amp; Retry ได้)
                  </p>
                </div>
                <Input
                  id="ap-priority"
                  type="number"
                  className="w-24 shrink-0 font-mono"
                  value={priority}
                  onChange={(e) => {
                    setPriority(e.target.value);
                    markDirty();
                  }}
                />
              </div>

              <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
                <div className="grid gap-0.5">
                  <Label className="text-sm">Exclude from failover pool</Label>
                  <p className="text-muted-foreground text-xs">
                    ไม่ใช้เป็นตัวสำรองอัตโนมัติ (เหมาะกับโมเดลราคาแพงที่สงวนไว้เฉพาะ Agent ที่ Pin ตรง)
                  </p>
                </div>
                <Switch
                  checked={poolExclude}
                  onCheckedChange={(v) => {
                    setPoolExclude(v);
                    markDirty();
                  }}
                />
              </div>

              <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
                <div className="grid gap-0.5">
                  <Label className="text-sm">Streaming output (SSE)</Label>
                  <p className="text-muted-foreground text-xs">
                    เปิด (แนะนำ) เพื่อดูโทเคนแบบเรียลไทม์ · ปิดเพื่อรับคำตอบก้อนเดียวสำหรับ Gateway ที่ SSE ไม่สมบูรณ์
                  </p>
                </div>
                <Switch
                  checked={streaming}
                  onCheckedChange={(v) => {
                    setStreaming(v);
                    markDirty();
                  }}
                />
              </div>

              {isEffortConflict && matchedSlot && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-foreground/40 bg-muted/40 px-3 py-2 text-xs">
                  <span>
                    Local Slot <b>{matchedSlot.label}</b> ตั้งค่า Reasoning Effort ={" "}
                    <code className="font-mono">{matchedSlot.reasoning_effort}</code> ไว้ที่ฝั่งเซิร์ฟเวอร์แล้ว — แนะนำให้ตั้งฝั่ง Profile เป็น{" "}
                    <b>Not sent (default)</b> เพื่อไม่ให้ส่งค่าซ้ำซ้อน
                  </span>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 text-xs"
                    onClick={() => {
                      setEffort(NONE);
                      markDirty();
                    }}
                  >
                    ใช้ค่าจาก Local Slot
                  </Button>
                </div>
              )}

              <div className="grid gap-3 pt-1 sm:grid-cols-2">
                <div className="flex min-w-0 flex-col gap-2 rounded-xl border bg-card/50 p-3">
                  <div className="grid gap-0.5">
                    <Label className="text-sm">thinking.type</Label>
                    <p className="text-muted-foreground text-[11px]">
                      ส่งฟิลด์ thinking ไปกับ Request (สำหรับ Cloud API · Local GGUF แนะนำปล่อย Not sent)
                    </p>
                  </div>
                  <Select
                    value={thinkingType}
                    onValueChange={(v) => {
                      setThinkingType(v);
                      markDirty();
                    }}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {THINKING_TYPES.map((o) => (
                        <SelectItem key={o.value} value={o.value}>
                          {o.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>

                <div className="flex min-w-0 flex-col gap-2 rounded-xl border bg-card/50 p-3">
                  <div className="grid gap-0.5">
                    <Label className="text-sm">reasoning_effort</Label>
                    <p className="text-muted-foreground text-[11px]">
                      ระดับความลึกการคิดฝั่ง Client (สำหรับ Cloud API · Local GGUF คุมที่หน้า Local Slot)
                    </p>
                  </div>
                  <Select
                    value={effort}
                    onValueChange={(v) => {
                      setEffort(v);
                      markDirty();
                    }}
                  >
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {EFFORT_LEVELS.map((o) => (
                        <SelectItem key={o.value} value={o.value}>
                          {o.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="retry" className="mt-4">
          <Card className="py-4">
            <CardContent className="px-4">
              <ProfileRetryFields
                value={retry}
                onChange={(r) => {
                  setRetry(r);
                  markDirty();
                }}
              />
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
