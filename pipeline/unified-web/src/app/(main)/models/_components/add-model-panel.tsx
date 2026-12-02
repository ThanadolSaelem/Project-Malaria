"use client";

import * as React from "react";

import {
  CpuIcon,
  FolderOpenIcon,
  FolderSearchIcon,
  GlobeIcon,
  Loader2Icon,
  PlusIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

import { AgentProfilePanel } from "./agent-profile-panel";
import { slotCtxToProfileK } from "./context-sync";
import { FileBrowserModal, type FileBrowserFilter } from "./file-browser-modal";
import { type EngineInfo, type GGUFInfo, type SlotConfig, studioApi } from "./types";

const CTX_PRESETS = [8192, 16384, 32768, 49152, 65536, 131072];
const EFFORT_CHOICES = [
  { value: "", label: "Default" },
  { value: "none", label: "None" },
  { value: "low", label: "Low" },
  { value: "medium", label: "Medium" },
  { value: "high", label: "High" },
];

function slugifyAlias(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/\.gguf$/i, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function nextFreePort(slots: SlotConfig[]): number {
  const used = new Set(slots.map((s) => s.port));
  let port = 8094;
  while (used.has(port)) port += 1;
  return port;
}

export function AddModelPanel({
  localSlots,
  engines,
  ggufs,
  studioOnline,
  noaCompaction,
  savingNoa,
  onToggleNoa,
  onRescanGgufs,
  onLocalCreated,
  onCloudSaved,
  onActivated,
  onDeleted,
}: {
  localSlots: SlotConfig[];
  engines: EngineInfo[];
  ggufs: GGUFInfo[];
  studioOnline: boolean;
  noaCompaction: boolean;
  savingNoa?: boolean;
  onToggleNoa: (next: boolean) => void;
  onRescanGgufs: () => Promise<void>;
  onLocalCreated: (slotId: string) => Promise<void>;
  onCloudSaved: (profileId: string) => Promise<void>;
  onActivated: (id: string, name: string) => Promise<void>;
  onDeleted: (profile: LLMProfile) => Promise<void>;
}) {
  const [mode, setMode] = React.useState<"local" | "cloud">(studioOnline ? "local" : "cloud");

  // Local GGUF creation form state
  const [label, setLabel] = React.useState("");
  const [alias, setAlias] = React.useState("");
  const [port, setPort] = React.useState(() => String(nextFreePort(localSlots)));
  const [modelPath, setModelPath] = React.useState("");
  const [binary, setBinary] = React.useState(
    () => engines.find((e) => e.available)?.path ?? engines[0]?.path ?? "",
  );
  const [ctxSize, setCtxSize] = React.useState(32768);
  const [kvCacheType, setKvCacheType] = React.useState<"f16" | "q8_0" | "q4_0">("q8_0");
  const [gpuLayers, setGpuLayers] = React.useState("99");
  const [reasoningEffort, setReasoningEffort] = React.useState("");
  const [mmprojEnabled, setMmprojEnabled] = React.useState(false);
  const [mmprojPath, setMmprojPath] = React.useState("");
  const [bindAgentRoute, setBindAgentRoute] = React.useState(true);
  const [startNow, setStartNow] = React.useState(false);
  const [creating, setCreating] = React.useState(false);

  const [browserTarget, setBrowserTarget] = React.useState<{
    field: "model_path" | "binary" | "mmproj_path";
    title: string;
    filterMode: FileBrowserFilter;
    initialPath: string;
  } | null>(null);

  React.useEffect(() => {
    setPort(String(nextFreePort(localSlots)));
  }, [localSlots]);

  React.useEffect(() => {
    if (!binary && engines.length > 0) {
      setBinary(engines.find((e) => e.available)?.path ?? engines[0]?.path ?? "");
    }
  }, [binary, engines]);

  const modelFiles = React.useMemo(() => ggufs.filter((g) => g.kind === "model"), [ggufs]);
  const mmprojFiles = React.useMemo(() => ggufs.filter((g) => g.kind === "mmproj"), [ggufs]);

  function pickGgufPath(path: string) {
    setModelPath(path);
    const stem = (path.split("/").pop() || "").replace(/\.gguf$/i, "");
    if (stem) {
      if (!label.trim()) setLabel(stem);
      if (!alias.trim()) setAlias(slugifyAlias(stem));
    }
  }

  async function createLocalModel() {
    if (creating) return;
    const cleanPath = modelPath.trim();
    const cleanLabel = label.trim() || (cleanPath.split("/").pop() || "").replace(/\.gguf$/i, "");
    if (!cleanLabel) {
      toast.error("กรุณากรอกชื่อโมเดลหรือเลือกไฟล์ .gguf");
      return;
    }
    if (!cleanPath) {
      toast.error("กรุณาเลือกไฟล์ .gguf สำหรับโมเดล Local");
      return;
    }
    const cleanAlias = slugifyAlias(alias.trim() || cleanLabel);
    setCreating(true);
    try {
      const res = await studioApi<{ ok: boolean; id?: string; error?: string; slot?: SlotConfig }>("/slot/create", {
        method: "POST",
        body: {
          label: cleanLabel,
          alias: cleanAlias,
          aliases: [cleanAlias],
          port: Number(port) || 0,
          model_path: cleanPath,
          binary: binary.trim(),
          ctx_size: Math.max(2048, Number(ctxSize) || 32768),
          kv_cache_type: kvCacheType,
          gpu_layers: Number(gpuLayers) || 99,
          reasoning_effort: reasoningEffort,
          mmproj_enabled: mmprojEnabled,
          mmproj_path: mmprojPath.trim(),
          start_now: startNow,
        },
      });
      if (!res.ok || !res.id) {
        throw new Error(res.error || "สร้าง Local Model ไม่สำเร็จ");
      }

      if (bindAgentRoute) {
        const finalAlias = res.slot?.alias || cleanAlias;
        const ctxK = slotCtxToProfileK(Math.max(2048, Number(ctxSize) || 32768));
        try {
          await api.saveLLMProfile({
            name: `Local · ${cleanLabel}`,
            format: "openai",
            model: finalAlias,
            base_url: "http://litellm:4000/v1",
            api_key: "sk-local-litellm",
            context_window_k: ctxK,
            streaming: true,
            priority: 10,
          });
        } catch (err) {
          toast.error(`สร้าง Local Slot สำเร็จ แต่ผูก Agent Route ไม่สำเร็จ: ${(err as Error).message}`);
        }
      }

      toast.success(
        startNow
          ? `เพิ่มและสตาร์ต Local Model "${cleanLabel}" บนพอร์ต :${res.slot?.port ?? port} แล้ว`
          : `เพิ่ม Local Model "${cleanLabel}" บนพอร์ต :${res.slot?.port ?? port} เรียบร้อย`,
      );
      await onLocalCreated(res.id);
    } catch (e) {
      toast.error(`เพิ่ม Local Model ไม่สำเร็จ: ${(e as Error).message}`);
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="flex min-w-0 w-full flex-col gap-4">
      {/* Unified Type Selector: Local GGUF vs Cloud / External API */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border bg-card/60 px-4 py-3">
        <div className="min-w-0">
          <h2 className="font-semibold text-base tracking-tight">Add New Model</h2>
          <p className="text-muted-foreground text-xs">
            เลือกประเภทโมเดลที่ต้องการเพิ่ม — รันไฟล์ <code className="font-mono">.gguf</code> บนเครื่อง (Local) หรือเชื่อมต่อ Cloud / External API
          </p>
        </div>

        <div className="grid grid-cols-2 gap-1 rounded-lg border bg-muted/30 p-1">
          <button
            type="button"
            onClick={() => setMode("local")}
            className={cn(
              "inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 font-medium text-xs transition-colors",
              mode === "local"
                ? "bg-foreground text-background shadow-xs"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            <CpuIcon className="size-3.5" />
            Local GGUF
          </button>
          <button
            type="button"
            onClick={() => setMode("cloud")}
            className={cn(
              "inline-flex items-center justify-center gap-1.5 rounded-md px-3 py-1.5 font-medium text-xs transition-colors",
              mode === "cloud"
                ? "bg-foreground text-background shadow-xs"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            <GlobeIcon className="size-3.5" />
            Cloud / External API
          </button>
        </div>
      </div>

      {mode === "cloud" ? (
        <AgentProfilePanel
          profile={null}
          localSlots={localSlots}
          noaCompaction={noaCompaction}
          savingNoa={savingNoa}
          onToggleNoa={onToggleNoa}
          onSaved={onCloudSaved}
          onActivated={onActivated}
          onDeleted={onDeleted}
        />
      ) : (
        <div className="flex min-w-0 flex-col gap-4">
          {!studioOnline && (
            <Card className="border-destructive/50 bg-destructive/5 py-3">
              <CardContent className="px-4 text-destructive text-xs">
                Model Studio API (<code className="font-mono">control_plane.py :8010</code>) ยังไม่พร้อมใช้งาน — กรุณาสตาร์ต control_plane.py ก่อนเพิ่ม Local GGUF Slot
              </CardContent>
            </Card>
          )}

          {/* Card 1: Model File & Identity */}
          <Card className="py-4">
            <CardContent className="grid gap-4 px-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                  Local GGUF Model &amp; Port
                </span>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-7 gap-1 px-2 text-xs"
                  onClick={() => void onRescanGgufs()}
                >
                  <FolderSearchIcon className="size-3.5" />
                  Rescan .gguf
                </Button>
              </div>

              <div className="grid gap-2">
                <Label className="text-xs">GGUF Model File</Label>
                <Select
                  value={
                    modelFiles.some((g) => g.display_path === modelPath || g.path === modelPath)
                      ? modelPath
                      : "__custom__"
                  }
                  onValueChange={(v) => {
                    if (v !== "__custom__") pickGgufPath(v);
                  }}
                >
                  <SelectTrigger className="w-full min-w-0">
                    <SelectValue placeholder="เลือกไฟล์ .gguf จากเครื่อง..." />
                  </SelectTrigger>
                  <SelectContent>
                    {modelFiles.map((g) => (
                      <SelectItem key={g.path} value={g.display_path || g.path}>
                        {g.name} ({g.size_gib} GiB{g.architecture ? ` · ${g.architecture}` : ""})
                      </SelectItem>
                    ))}
                    <SelectItem value="__custom__">ระบุ Path เองด้านล่าง...</SelectItem>
                  </SelectContent>
                </Select>
                <div className="flex items-center gap-1.5">
                  <Input
                    value={modelPath}
                    onChange={(e) => pickGgufPath(e.target.value)}
                    placeholder="/Users/.../model.gguf"
                    className="flex-1 font-mono text-xs"
                  />
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="shrink-0 text-xs"
                    onClick={() =>
                      setBrowserTarget({
                        field: "model_path",
                        title: "เลือกไฟล์ GGUF Model",
                        filterMode: ".gguf",
                        initialPath: modelPath,
                      })
                    }
                  >
                    <FolderOpenIcon className="mr-1.5 size-3.5" />
                    Browse...
                  </Button>
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-3">
                <div className="grid gap-2">
                  <Label htmlFor="nl-label">Display Name</Label>
                  <Input
                    id="nl-label"
                    placeholder="e.g. Qwen3 Coder 32B"
                    value={label}
                    onChange={(e) => {
                      setLabel(e.target.value);
                      if (!alias) setAlias(slugifyAlias(e.target.value));
                    }}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="nl-alias">LiteLLM Alias</Label>
                  <Input
                    id="nl-alias"
                    className="font-mono"
                    placeholder="qwen3-coder-32b"
                    value={alias}
                    onChange={(e) => setAlias(e.target.value)}
                  />
                </div>
                <div className="grid gap-2">
                  <Label htmlFor="nl-port">Local Port</Label>
                  <Input
                    id="nl-port"
                    type="number"
                    min={1024}
                    max={65535}
                    className="font-mono"
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                  />
                </div>
              </div>

              <div className="grid gap-2">
                <Label className="text-xs">Inference Engine Binary (llama-server)</Label>
                <Select
                  value={engines.some((e) => e.path === binary) ? binary : "__custom__"}
                  onValueChange={(v) => {
                    if (v !== "__custom__") setBinary(v);
                  }}
                >
                  <SelectTrigger className="w-full min-w-0">
                    <SelectValue placeholder="เลือก llama-server binary..." />
                  </SelectTrigger>
                  <SelectContent>
                    {engines.map((eng) => (
                      <SelectItem key={eng.id} value={eng.path} disabled={!eng.available}>
                        {eng.label} {!eng.available ? "(ไม่พบไฟล์)" : ""}
                      </SelectItem>
                    ))}
                    <SelectItem value="__custom__">Custom binary path...</SelectItem>
                  </SelectContent>
                </Select>
                <div className="flex items-center gap-1.5">
                  <Input
                    value={binary}
                    onChange={(e) => setBinary(e.target.value)}
                    className="flex-1 font-mono text-xs"
                  />
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="shrink-0 text-xs"
                    onClick={() =>
                      setBrowserTarget({
                        field: "binary",
                        title: "เลือกไฟล์ Inference Engine (llama-server)",
                        filterMode: "binary",
                        initialPath: binary,
                      })
                    }
                  >
                    <FolderOpenIcon className="mr-1.5 size-3.5" />
                    Browse...
                  </Button>
                </div>
              </div>
            </CardContent>
          </Card>

          {/* Card 2: Context, Memory & Reasoning */}
          <Card className="py-4">
            <CardContent className="grid gap-4 px-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                  Context Length, KV Cache &amp; Reasoning
                </span>
                <Badge variant="outline" className="font-mono text-[10px]">
                  Auto-Compression: {slotCtxToProfileK(ctxSize)}K
                </Badge>
              </div>

              <div className="grid gap-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Label className="font-medium text-sm">Context Length</Label>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {CTX_PRESETS.map((c) => (
                      <button
                        key={c}
                        type="button"
                        onClick={() => setCtxSize(c)}
                        className={cn(
                          "rounded-md border px-2 py-0.5 font-mono text-xs transition-colors",
                          ctxSize === c
                            ? "border-foreground bg-foreground text-background"
                            : "border-border text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {Math.round(c / 1024)}K
                      </button>
                    ))}
                    <Input
                      type="number"
                      min={2048}
                      max={1048576}
                      step={1024}
                      value={ctxSize}
                      onChange={(e) => setCtxSize(Math.max(2048, Number(e.target.value) || 8192))}
                      className="h-7 w-24 font-mono text-xs"
                    />
                  </div>
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-3">
                <div className="grid gap-2">
                  <Label className="text-xs">KV Cache Dtype</Label>
                  <Select value={kvCacheType} onValueChange={(v) => setKvCacheType(v as "f16" | "q8_0" | "q4_0")}>
                    <SelectTrigger className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="q8_0">q8_0 (สมดุล ประหยัด RAM 50%)</SelectItem>
                      <SelectItem value="f16">f16 (คุณภาพสูงสุด)</SelectItem>
                      <SelectItem value="q4_0">q4_0 (ประหยัด RAM สูงสุด)</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="grid gap-2">
                  <Label htmlFor="nl-ngl" className="text-xs">
                    GPU Layers (-ngl)
                  </Label>
                  <Input
                    id="nl-ngl"
                    type="number"
                    min={0}
                    max={999}
                    className="font-mono"
                    value={gpuLayers}
                    onChange={(e) => setGpuLayers(e.target.value)}
                  />
                </div>

                <div className="grid gap-2">
                  <Label className="text-xs">Reasoning Effort</Label>
                  <div className="grid grid-cols-5 gap-1 rounded-lg border bg-muted/30 p-1">
                    {EFFORT_CHOICES.map((opt) => (
                      <button
                        key={opt.label}
                        type="button"
                        onClick={() => setReasoningEffort(opt.value)}
                        className={cn(
                          "rounded-md py-1 font-medium text-[11px] transition-colors",
                          reasoningEffort === opt.value
                            ? "bg-foreground text-background shadow-xs"
                            : "text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Optional Vision mmproj */}
              <div className="grid gap-2 rounded-xl border bg-card/50 p-3">
                <div className="flex items-center justify-between">
                  <Label className="text-xs">Vision (mmproj)</Label>
                  <Switch checked={mmprojEnabled} onCheckedChange={setMmprojEnabled} />
                </div>
                {mmprojEnabled && (
                  <div className="grid gap-2 pt-1">
                    <Select
                      value={
                        mmprojFiles.some((g) => g.display_path === mmprojPath || g.path === mmprojPath)
                          ? mmprojPath
                          : "__none__"
                      }
                      onValueChange={(v) => {
                        if (v !== "__none__") setMmprojPath(v);
                      }}
                    >
                      <SelectTrigger className="w-full min-w-0">
                        <SelectValue placeholder="เลือกไฟล์ mmproj .gguf..." />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="__none__">กำหนด Path เองด้านล่าง...</SelectItem>
                        {mmprojFiles.map((g) => (
                          <SelectItem key={g.path} value={g.display_path || g.path}>
                            {g.name} ({g.size_gib} GiB)
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                    <div className="flex items-center gap-1.5">
                      <Input
                        value={mmprojPath}
                        onChange={(e) => setMmprojPath(e.target.value)}
                        placeholder="/Users/.../mmproj.gguf"
                        className="flex-1 font-mono text-xs"
                      />
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        className="shrink-0 text-xs"
                        onClick={() =>
                          setBrowserTarget({
                            field: "mmproj_path",
                            title: "เลือกไฟล์ Vision mmproj (.gguf)",
                            filterMode: ".gguf",
                            initialPath: mmprojPath,
                          })
                        }
                      >
                        <FolderOpenIcon className="mr-1.5 size-3.5" />
                        Browse...
                      </Button>
                    </div>
                  </div>
                )}
              </div>

              {/* Auto-bind & Start options */}
              <div className="grid gap-2">
                <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
                  <div className="grid gap-0.5">
                    <Label className="text-sm">เปิดเส้นทางให้ ARTEX Agent และ Failover Pool ทันที</Label>
                    <p className="text-muted-foreground text-xs">
                      สร้าง Agent Route เชื่อมผ่าน LiteLLM (:4000) และล็อก Auto-Compression Window ที่ {slotCtxToProfileK(ctxSize)}K อัตโนมัติ
                    </p>
                  </div>
                  <Switch checked={bindAgentRoute} onCheckedChange={setBindAgentRoute} />
                </div>

                <div className="flex items-center justify-between gap-4 rounded-xl border bg-card/50 p-3">
                  <div className="grid gap-0.5">
                    <Label className="text-sm">สตาร์ต llama-server ทันทีหลังสร้าง</Label>
                    <p className="text-muted-foreground text-xs">
                      เปิดพอร์ต :{port} พร้อมใช้งานทันที (หากปิดไว้สามารถกด Start ทีหลังได้)
                    </p>
                  </div>
                  <Switch checked={startNow} onCheckedChange={setStartNow} />
                </div>
              </div>

              <div className="flex justify-end pt-1">
                <Button
                  type="button"
                  disabled={creating || !studioOnline}
                  onClick={() => void createLocalModel()}
                >
                  {creating ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}
                  {creating ? "กำลังสร้าง Local Model..." : "Create Local Model"}
                </Button>
              </div>
            </CardContent>
          </Card>

          <FileBrowserModal
            open={browserTarget !== null}
            onOpenChange={(open) => {
              if (!open) setBrowserTarget(null);
            }}
            title={browserTarget?.title ?? "เลือกไฟล์"}
            filterMode={browserTarget?.filterMode ?? ".gguf"}
            initialPath={browserTarget?.initialPath ?? ""}
            onSelect={(selectedPath) => {
              if (!browserTarget) return;
              if (browserTarget.field === "model_path") pickGgufPath(selectedPath);
              else if (browserTarget.field === "binary") setBinary(selectedPath);
              else if (browserTarget.field === "mmproj_path") setMmprojPath(selectedPath);
            }}
          />
        </div>
      )}
    </div>
  );
}
