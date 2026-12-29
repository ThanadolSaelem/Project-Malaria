"use client";

import * as React from "react";
import {
  ArrowLeftIcon,
  ArrowRightIcon,
  CameraIcon,
  GlobeIcon,
  HandIcon,
  LaptopIcon,
  Loader2Icon,
  MonitorIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  Settings2Icon,
  ShieldCheckIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { ComputerUseSessionState, ComputerUseSettings, ComputerUseStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

interface ComputerUsePanelProps {
  sessionKey: string;
  agentRunning: boolean;
  onClose: () => void;
}

export function ComputerUsePanel({ sessionKey, agentRunning, onClose }: ComputerUsePanelProps) {
  const [status, setStatus] = React.useState<ComputerUseStatus | null>(null);
  const [mode, setMode] = React.useState<"browser" | "host">("browser");
  const [state, setState] = React.useState<ComputerUseSessionState | null>(null);
  const [frameUrl, setFrameUrl] = React.useState<string>("");
  const [urlInput, setUrlInput] = React.useState<string>("");
  const [busy, setBusy] = React.useState<boolean>(false);
  const [settingsOpen, setSettingsOpen] = React.useState<boolean>(false);
  const [clickPulse, setClickPulse] = React.useState<{ xPct: number; yPct: number; id: number } | null>(null);
  const [panelWidth, setPanelWidth] = React.useState<number>(460);
  const draggingRef = React.useRef<{ startX: number; startW: number } | null>(null);

  React.useEffect(() => {
    const onMove = (e: PointerEvent) => {
      if (!draggingRef.current) return;
      const delta = draggingRef.current.startX - e.clientX;
      const next = Math.max(340, Math.min(780, draggingRef.current.startW + delta));
      setPanelWidth(next);
    };
    const onUp = () => {
      draggingRef.current = null;
      document.body.style.cursor = "";
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    return () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };
  }, []);

  // Settings form drafts
  const [allowedDomainsDraft, setAllowedDomainsDraft] = React.useState("");
  const [blockedDomainsDraft, setBlockedDomainsDraft] = React.useState("");
  const [allowedAppsDraft, setAllowedAppsDraft] = React.useState("");
  const [blockedAppsDraft, setBlockedAppsDraft] = React.useState("");
  const [selectedDisplay, setSelectedDisplay] = React.useState<number>(1);
  const modeSyncedRef = React.useRef<boolean>(false);

  const frameUrlRef = React.useRef<string>("");
  const lastFrameVerRef = React.useRef<number>(-1);
  const frameReqSeqRef = React.useRef<number>(0);
  const imgRef = React.useRef<HTMLImageElement | null>(null);
  const urlFocusedRef = React.useRef<boolean>(false);

  const loadStatus = React.useCallback(async () => {
    try {
      const s = await api.computerUseStatus();
      setStatus(s);
      if (!modeSyncedRef.current && (s.settings.mode === "browser" || s.settings.mode === "host")) {
        modeSyncedRef.current = true;
        setMode(s.settings.mode);
      }
      setAllowedDomainsDraft((s.settings.allowed_domains ?? []).join(", "));
      setBlockedDomainsDraft((s.settings.blocked_domains ?? []).join(", "));
      setAllowedAppsDraft((s.settings.allowed_apps ?? []).join(", "));
      setBlockedAppsDraft((s.settings.blocked_apps ?? []).join(", "));
    } catch {
      /* ignore transient */
    }
  }, []);

  React.useEffect(() => {
    void loadStatus();
    const onFocus = () => void loadStatus();
    const onVis = () => {
      if (document.visibilityState === "visible") void loadStatus();
    };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [loadStatus]);

  const refreshFrame = React.useCallback(
    async (fresh = false) => {
      const reqId = ++frameReqSeqRef.current;
      try {
        const blob = await api.computerUseFetchScreenshot(sessionKey, mode, fresh, mode === "host" ? selectedDisplay : undefined);
        // Discard stale response if user switched tabs/sessions/displays while fetching
        if (reqId !== frameReqSeqRef.current) return;
        if (!blob) return;
        const nextUrl = URL.createObjectURL(blob);
        if (frameUrlRef.current) URL.revokeObjectURL(frameUrlRef.current);
        frameUrlRef.current = nextUrl;
        setFrameUrl(nextUrl);
      } catch {
        /* ignore */
      }
    },
    [sessionKey, mode, selectedDisplay],
  );

  const pollStateAndFrame = React.useCallback(
    async (forceFrame = false) => {
      const startSeq = frameReqSeqRef.current;
      try {
        const st = await api.computerUseSessionState(sessionKey, mode);
        if (startSeq !== frameReqSeqRef.current) return;
        setState(st);
        if (mode === "browser" && !urlFocusedRef.current && st.url) {
          setUrlInput(st.url);
        }
        const ver = mode === "host" ? (st.frame_version ?? 0) : (st.version ?? 0);
        if (forceFrame || (st.active && (ver !== lastFrameVerRef.current || !frameUrlRef.current))) {
          lastFrameVerRef.current = ver;
          if (st.active || mode === "host") {
            await refreshFrame(mode === "host" && forceFrame);
          }
        } else if (mode === "host" && st.active) {
          // Host macOS screen changes continuously outside tool calls; refresh smoothly
          await refreshFrame(true);
        }
      } catch {
        /* ignore */
      }
    },
    [sessionKey, mode, refreshFrame],
  );

  // Reset cached frame & invalidate any in-flight fetches when switching session, mode, or display
  React.useEffect(() => {
    frameReqSeqRef.current += 1;
    lastFrameVerRef.current = -1;
    if (frameUrlRef.current) {
      URL.revokeObjectURL(frameUrlRef.current);
      frameUrlRef.current = "";
    }
    setFrameUrl("");
    void pollStateAndFrame(true);
  }, [sessionKey, mode, selectedDisplay, pollStateAndFrame]);

  // Revoke object URL on unmount
  React.useEffect(() => {
    return () => {
      if (frameUrlRef.current) URL.revokeObjectURL(frameUrlRef.current);
    };
  }, []);

  // Poll interval: smooth updates backed by Go RAM cache (<1ms in browser mode)
  React.useEffect(() => {
    const intervalMs = agentRunning ? 1200 : mode === "host" ? 1800 : 2500;
    const id = window.setInterval(() => {
      void pollStateAndFrame(false);
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [agentRunning, mode, pollStateAndFrame]);

  async function interact(payload: Record<string, unknown>, quiet = false) {
    setBusy(true);
    try {
      await api.computerUseInteract(sessionKey, {
        mode,
        ...(mode === "host" ? { display: selectedDisplay } : {}),
        ...payload,
      });
      await pollStateAndFrame(true);
    } catch (e) {
      if (!quiet) toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleNavigate(e?: React.FormEvent) {
    if (e) e.preventDefault();
    let target = urlInput.trim();
    if (!target) return;
    if (!/^https?:\/\//i.test(target) && !["back", "forward", "reload"].includes(target.toLowerCase())) {
      target = "https://" + target;
      setUrlInput(target);
    }
    await interact({ action: "navigate", url: target });
  }

  function coordsFromMouseEvent(e: React.MouseEvent<HTMLImageElement>): { x: number; y: number; xPct: number; yPct: number } | null {
    const img = imgRef.current;
    if (!img) return null;
    const rect = img.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const rx = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    const ry = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
    const vw = state?.viewport?.width ?? (img.naturalWidth || 1280);
    const vh = state?.viewport?.height ?? (img.naturalHeight || 800);
    return {
      x: Math.round(rx * vw),
      y: Math.round(ry * vh),
      xPct: rx * 100,
      yPct: ry * 100,
    };
  }

  async function handleImageClick(e: React.MouseEvent<HTMLImageElement>, op: "click" | "double_click" | "right_click") {
    const pt = coordsFromMouseEvent(e);
    if (!pt) return;
    setClickPulse({ xPct: pt.xPct, yPct: pt.yPct, id: Date.now() });
    await interact({ action: op, x: pt.x, y: pt.y });
  }

  async function handleWheel(e: React.WheelEvent<HTMLDivElement>) {
    if (!frameUrl || busy) return;
    const dir = Math.abs(e.deltaY) >= Math.abs(e.deltaX) ? (e.deltaY > 0 ? "down" : "up") : e.deltaX > 0 ? "right" : "left";
    await interact({ action: "scroll", direction: dir, amount: 3 }, true);
  }

  async function handleViewportKeyDown(e: React.KeyboardEvent<HTMLDivElement>) {
    // Only forward direct physical keystrokes in Sandboxed Browser mode (Host Mac uses your real keyboard directly)
    if (mode !== "browser" || !frameUrl || busy) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const specialKeys = new Set([
      "Enter", "Tab", "Escape", "Backspace", "Delete",
      "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight",
      "Home", "End", "PageUp", "PageDown",
    ]);
    if (specialKeys.has(e.key)) {
      e.preventDefault();
      await interact({ action: "key", keys: e.key }, true);
    } else if (e.key.length === 1) {
      e.preventDefault();
      await interact({ action: "type", text: e.key, submit: false }, true);
    }
  }

  async function togglePause() {
    const nextPaused = !state?.paused;
    await interact({ action: nextPaused ? "pause" : "resume" });
    toast.success(nextPaused ? "Takeover เปิดอยู่ — พักการควบคุมของ AI ชั่วคราวแล้ว" : "คืนการควบคุมให้ AI แล้ว");
  }

  async function saveSettingsPatch(patch: Partial<ComputerUseSettings>) {
    try {
      const res = await api.updateComputerUseSettings(patch);
      setStatus((prev) => (prev ? { ...prev, settings: res.settings } : prev));
      toast.success("บันทึกการตั้งค่า Computer Use แล้ว");
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  async function requestHostPerm(kind: "screen" | "input") {
    try {
      await api.computerUseRequestHostPermission(kind);
      toast.info(
        kind === "screen"
          ? "เปิดหน้าต่างขอสิทธิ์ Screen Recording บน macOS แล้ว"
          : "เปิดหน้าต่างขอสิทธิ์ Accessibility บน macOS แล้ว",
      );
      window.setTimeout(() => void loadStatus(), 2000);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const hostAvailable = Boolean(status?.host?.available);
  const hostPlatform = status?.host?.platform;
  const isWindowsHost = hostPlatform === "windows";
  const hostModeLabel = isWindowsHost ? "Host Windows" : hostPlatform === "macos" ? "Host Mac" : "Host Desktop";
  const hostOsName = isWindowsHost ? "Windows" : hostPlatform === "macos" ? "macOS" : "Desktop";
  const paused = Boolean(state?.paused);
  const cfg = status?.settings;

  return (
    <aside
      style={{ width: `${panelWidth}px` }}
      className="relative flex h-full min-h-0 max-w-[60vw] shrink-0 flex-col border-l bg-background"
    >
      {/* Left drag-to-resize handle */}
      <div
        role="separator"
        aria-orientation="vertical"
        title="ลากเพื่อปรับขนาดแผง Computer Use"
        onPointerDown={(e) => {
          e.preventDefault();
          draggingRef.current = { startX: e.clientX, startW: panelWidth };
          document.body.style.cursor = "col-resize";
        }}
        className="absolute inset-y-0 -left-1 z-20 w-2 cursor-col-resize transition-colors hover:bg-primary/25"
      />
      {/* Header */}
      <div className="flex shrink-0 items-center gap-1.5 border-b px-3 py-2">
        <MonitorIcon className="size-4 shrink-0 text-primary" />
        <span className="text-xs font-semibold">Computer Use</span>
        {state?.active && (
          <span
            className={cn(
              "size-2 shrink-0 rounded-full",
              paused ? "bg-amber-500" : "animate-pulse bg-emerald-500",
            )}
            title={paused ? "Human Takeover (AI paused)" : "Live session active"}
          />
        )}

        {/* Mode toggle */}
        <div className="ml-1 inline-flex rounded-md border bg-muted/40 p-0.5 text-[11px]">
          <button
            type="button"
            onClick={() => {
              setMode("browser");
              void saveSettingsPatch({ mode: "browser" });
            }}
            className={cn(
              "inline-flex items-center gap-1 rounded px-2 py-0.5 transition-colors",
              mode === "browser" ? "bg-background font-medium text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
            )}
          >
            <GlobeIcon className="size-3" />
            Browser
          </button>
          <button
            type="button"
            onClick={() => {
              setMode("host");
              void saveSettingsPatch({ mode: "host" });
            }}
            className={cn(
              "inline-flex items-center gap-1 rounded px-2 py-0.5 transition-colors",
              mode === "host" ? "bg-background font-medium text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
            )}
            title={hostAvailable ? `${hostOsName} Host Bridge online` : status?.host?.reason || "Host Desktop Bridge offline"}
          >
            <LaptopIcon className="size-3" />
            {hostModeLabel}
            <span className={cn("size-1.5 rounded-full", hostAvailable ? "bg-emerald-500" : "bg-amber-500/70")} />
          </button>
        </div>

        <div className="ml-auto flex items-center gap-1">
          <Button
            type="button"
            size="sm"
            variant={paused ? "default" : "outline"}
            className={cn("h-6 gap-1 px-2 text-[11px]", paused && "bg-amber-600 text-white hover:bg-amber-700")}
            onClick={() => void togglePause()}
            title={paused ? "คลิกเพื่อให้ AI ควบคุมต่อ" : "คลิกเพื่อพัก AI และคุมหน้าจอเอง (Takeover)"}
          >
            {paused ? <PlayIcon className="size-3" /> : <HandIcon className="size-3" />}
            {paused ? "Resume AI" : "Takeover"}
          </Button>
          <Button
            type="button"
            size="icon"
            variant={settingsOpen ? "secondary" : "ghost"}
            className="size-6"
            onClick={() => setSettingsOpen((v) => !v)}
            title="ตั้งค่า Computer Use & Safety Policy"
          >
            <Settings2Icon className="size-3.5" />
          </Button>
          <Button type="button" size="icon" variant="ghost" className="size-6" onClick={onClose} title="ปิดแผง Computer Use">
            <XIcon className="size-3.5" />
          </Button>
        </div>
      </div>

      {/* Collapsible inline Settings & Safety Policy drawer */}
      {settingsOpen && cfg && (
        <div className="shrink-0 space-y-2.5 border-b bg-muted/25 px-3 py-2.5 text-xs">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5 font-medium">
              <ShieldCheckIcon className="size-3.5 text-emerald-600" />
              <span>เปิดใช้งานเครื่องมือ Computer Use</span>
            </div>
            <Switch checked={cfg.enabled} onCheckedChange={(v) => void saveSettingsPatch({ enabled: v })} />
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="min-w-0 space-y-1">
              <Label className="text-[11px] text-muted-foreground">Safety Approval Policy</Label>
              <Select
                value={cfg.approval_policy}
                onValueChange={(v) => void saveSettingsPatch({ approval_policy: v as ComputerUseSettings["approval_policy"] })}
              >
                <SelectTrigger className="h-7 w-full min-w-0 text-xs [&>span]:truncate">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="risky">Risky only (แนะนำ)</SelectItem>
                  <SelectItem value="always">Always ask (ทุก action)</SelectItem>
                  <SelectItem value="auto">Auto (ไม่ถามเพิ่ม)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="min-w-0 space-y-1">
              <Label className="text-[11px] text-muted-foreground">Coordinate Mode</Label>
              <Select
                value={cfg.coordinates}
                onValueChange={(v) => void saveSettingsPatch({ coordinates: v as ComputerUseSettings["coordinates"] })}
              >
                <SelectTrigger className="h-7 w-full min-w-0 text-xs [&>span]:truncate">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="auto">Auto</SelectItem>
                  <SelectItem value="pixels">Pixels (1280×800)</SelectItem>
                  <SelectItem value="grid">Grid (0–1000)</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">Allowed Apps ({hostOsName})</Label>
              <Input
                value={allowedAppsDraft}
                onChange={(e) => setAllowedAppsDraft(e.target.value)}
                onBlur={() =>
                  void saveSettingsPatch({
                    allowed_apps: allowedAppsDraft.split(",").map((s) => s.trim()).filter(Boolean),
                  })
                }
                placeholder={isWindowsHost ? "Chrome, Edge, Notepad" : "Safari, Chrome (เว้นว่าง = อนุญาตทั่วไป)"}
                className="h-7 text-xs"
              />
            </div>
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">Blocked Apps ({hostOsName})</Label>
              <Input
                value={blockedAppsDraft}
                onChange={(e) => setBlockedAppsDraft(e.target.value)}
                onBlur={() =>
                  void saveSettingsPatch({
                    blocked_apps: blockedAppsDraft.split(",").map((s) => s.trim()).filter(Boolean),
                  })
                }
                placeholder={isWindowsHost ? "1Password, PowerShell, Regedit" : "1Password, Keychain"}
                className="h-7 text-xs"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">Allowed Domains</Label>
              <Input
                value={allowedDomainsDraft}
                onChange={(e) => setAllowedDomainsDraft(e.target.value)}
                onBlur={() =>
                  void saveSettingsPatch({
                    allowed_domains: allowedDomainsDraft.split(",").map((s) => s.trim()).filter(Boolean),
                  })
                }
                placeholder="เว้นว่าง = เปิดได้ทุกเว็บ"
                className="h-7 text-xs"
              />
            </div>
            <div className="space-y-1">
              <Label className="text-[11px] text-muted-foreground">Blocked Domains</Label>
              <Input
                value={blockedDomainsDraft}
                onChange={(e) => setBlockedDomainsDraft(e.target.value)}
                onBlur={() =>
                  void saveSettingsPatch({
                    blocked_domains: blockedDomainsDraft.split(",").map((s) => s.trim()).filter(Boolean),
                  })
                }
                placeholder="bank.com, admin.corp"
                className="h-7 text-xs"
              />
            </div>
          </div>

          {/* Host Desktop bridge permissions */}
          <div className="rounded-md border bg-background/80 p-2">
            <div className="flex items-center justify-between">
              <span className="font-medium text-[11px]">{hostOsName} Host Bridge ({cfg.host_url})</span>
              <Badge variant={hostAvailable ? "default" : "secondary"} className="h-4 px-1.5 text-[10px]">
                {hostAvailable ? "Online" : "Offline"}
              </Badge>
            </div>
            {hostAvailable ? (
              isWindowsHost ? (
                <p className="mt-1 text-[11px] text-emerald-700 dark:text-emerald-400">
                  Win32 Screen Capture + SendInput + UI Automation พร้อมใช้งานแล้ว ✓
                </p>
              ) : (
                <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                  <Button
                    type="button"
                    size="sm"
                    variant={status?.host?.permissions?.screen ? "secondary" : "outline"}
                    className="h-6 px-2 text-[11px]"
                    onClick={() => void requestHostPerm("screen")}
                  >
                    Screen Recording: {status?.host?.permissions?.screen ? "OK ✓" : "Grant"}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant={status?.host?.permissions?.input ? "secondary" : "outline"}
                    className="h-6 px-2 text-[11px]"
                    onClick={() => void requestHostPerm("input")}
                  >
                    Accessibility: {status?.host?.permissions?.input ? "OK ✓" : "Grant"}
                  </Button>
                </div>
              )
            ) : (
              <p className="mt-1 text-[11px] text-muted-foreground">
                รัน <code className="font-mono">start.command</code> (macOS) หรือ <code className="font-mono">start-windows.ps1</code> (Windows) เพื่อเปิดโหมดควบคุมแอปจริง
              </p>
            )}
          </div>
        </div>
      )}

      {/* Browser Address Bar & Tabs */}
      {mode === "browser" ? (
        <div className="shrink-0 space-y-1.5 border-b bg-muted/20 px-2.5 py-2">
          <form onSubmit={(e) => void handleNavigate(e)} className="flex items-center gap-1">
            <Button
              type="button"
              size="icon"
              variant="ghost"
              className="size-7 shrink-0"
              disabled={busy}
              onClick={() => void interact({ action: "navigate", url: "back" })}
              title="Back"
            >
              <ArrowLeftIcon className="size-3.5" />
            </Button>
            <Button
              type="button"
              size="icon"
              variant="ghost"
              className="size-7 shrink-0"
              disabled={busy}
              onClick={() => void interact({ action: "navigate", url: "forward" })}
              title="Forward"
            >
              <ArrowRightIcon className="size-3.5" />
            </Button>
            <Button
              type="button"
              size="icon"
              variant="ghost"
              className="size-7 shrink-0"
              disabled={busy}
              onClick={() => void interact({ action: "navigate", url: "reload" })}
              title="Reload"
            >
              <RefreshCwIcon className={cn("size-3.5", busy && "animate-spin")} />
            </Button>
            <Input
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              onFocus={() => {
                urlFocusedRef.current = true;
              }}
              onBlur={() => {
                urlFocusedRef.current = false;
              }}
              placeholder="https://target.example.com"
              className="h-7 min-w-0 flex-1 font-mono text-xs"
            />
            <Button
              type="button"
              size="icon"
              variant="ghost"
              className="size-7 shrink-0"
              disabled={busy || !state?.active}
              onClick={() => {
                void interact({ action: "screenshot", label: "manual" }).then(() =>
                  toast.success("บันทึกภาพหน้าจอลงโฟลเดอร์เซสชันแล้ว"),
                );
              }}
              title="บันทึกภาพหน้าจอหลักฐาน"
            >
              <CameraIcon className="size-3.5" />
            </Button>
            <Button
              type="button"
              size="icon"
              variant="ghost"
              className="size-7 shrink-0 text-muted-foreground hover:text-destructive"
              disabled={busy || !state?.active}
              onClick={() => void interact({ action: "close" })}
              title="ปิดเซสชันเบราว์เซอร์"
            >
              <Trash2Icon className="size-3.5" />
            </Button>
          </form>

          {state?.tabs && state.tabs.length > 0 && (
            <div className="flex items-center gap-1 overflow-x-auto pb-0.5 text-[11px]">
              {state.tabs.map((tab) => (
                <button
                  key={tab.index}
                  type="button"
                  onClick={() => void interact({ action: "tabs", tab_action: "switch", tab_index: tab.index })}
                  className={cn(
                    "inline-flex max-w-40 items-center gap-1 truncate rounded border px-2 py-0.5 transition-colors",
                    tab.active
                      ? "border-primary/40 bg-background font-medium text-foreground"
                      : "border-transparent bg-muted/50 text-muted-foreground hover:text-foreground",
                  )}
                  title={tab.url}
                >
                  <span className="truncate">{tab.title || tab.url || `Tab ${tab.index + 1}`}</span>
                </button>
              ))}
              <button
                type="button"
                onClick={() => void interact({ action: "tabs", tab_action: "new" })}
                className="inline-flex size-5 shrink-0 items-center justify-center rounded border border-dashed text-muted-foreground hover:text-foreground"
                title="เปิดแท็บใหม่"
              >
                <PlusIcon className="size-3" />
              </button>
            </div>
          )}
        </div>
      ) : (
        <div className="shrink-0 space-y-1 border-b bg-muted/20 px-3 py-1.5 text-[11px] text-muted-foreground">
          <div className="flex items-center justify-between gap-2">
            <span className="truncate">
              Active app: <strong className="text-foreground">{state?.front_window?.app || "—"}</strong>
              {state?.front_window?.title ? ` · ${state.front_window.title}` : ""}
            </span>
            <div className="flex shrink-0 items-center gap-1">
              {(state?.displays ?? status?.host?.displays ?? []).length > 1 &&
                (state?.displays ?? status?.host?.displays ?? []).map((d) => (
                  <button
                    key={d.index}
                    type="button"
                    onClick={() => setSelectedDisplay(d.index)}
                    className={cn(
                      "rounded border px-1.5 py-0.5 text-[10px]",
                      selectedDisplay === d.index
                        ? "border-primary/40 bg-background font-medium text-foreground"
                        : "border-transparent bg-muted/50 text-muted-foreground hover:text-foreground",
                    )}
                    title={`Display ${d.index} (${d.width}×${d.height})`}
                  >
                    จอ {d.index}
                  </button>
                ))}
              <Button type="button" size="sm" variant="ghost" className="h-6 gap-1 px-2 text-[11px]" onClick={() => void pollStateAndFrame(true)}>
                <RefreshCwIcon className={cn("size-3", busy && "animate-spin")} />
                Refresh
              </Button>
            </div>
          </div>
          {hostAvailable && !isWindowsHost && (state?.permissions?.input === false || status?.host?.permissions?.input === false) && (
            <div className="flex items-center justify-between gap-2 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[10px] text-amber-800 dark:text-amber-300">
              <span>สิทธิ์ Accessibility ยังไม่เปิด (AI เปิด URL/แอปและดูจอได้ แต่ยังคลิก/พิมพ์ไม่ได้)</span>
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-5 shrink-0 px-1.5 text-[10px]"
                onClick={() => void requestHostPerm("input")}
              >
                เปิดสิทธิ์
              </Button>
            </div>
          )}
        </div>
      )}

      {/* Paused / AI Takeover Handoff banner */}
      {paused && (
        <div className="flex shrink-0 items-center justify-between gap-2.5 border-b border-amber-500/35 bg-amber-500/12 px-3 py-2 text-[11px] text-amber-900 dark:text-amber-200">
          <div className="min-w-0 space-y-0.5">
            <div className="font-semibold">
              {state?.waiting_for_user ? "AI กำลังรอคุณดำเนินการบนหน้าจอ (Takeover)" : "โหมด Takeover เปิดอยู่ — พักการควบคุมของ AI"}
            </div>
            <p className="leading-snug opacity-90">
              {state?.pause_reason?.trim()
                ? state.pause_reason
                : "คุณสามารถคลิก/กรอก Login, 2FA หรือ CAPTCHA บนจอได้อิสระ เมื่อเสร็จแล้วกดปุ่ม 'ทำต่อ' AI จะอ่านหน้าจอล่าสุดแล้วเดินงานต่อทันที"}
            </p>
          </div>
          <Button
            type="button"
            size="sm"
            className="h-7 shrink-0 gap-1 bg-emerald-600 px-2.5 text-[11px] font-semibold text-white hover:bg-emerald-700"
            onClick={() => void togglePause()}
          >
            <PlayIcon className="size-3" />
            ทำต่อ (Resume AI)
          </Button>
        </div>
      )}

      {/* Live Interactive Viewport */}
      <div
        tabIndex={mode === "browser" && frameUrl ? 0 : undefined}
        onKeyDown={(e) => void handleViewportKeyDown(e)}
        className={cn(
          "relative flex min-h-0 flex-1 items-center justify-center overflow-auto p-3 select-none outline-none focus:ring-1 focus:ring-inset focus:ring-primary/30",
          frameUrl ? "bg-zinc-950/90" : "bg-muted/25",
        )}
        onWheel={(e) => void handleWheel(e)}
      >
        {frameUrl ? (
          <div className="relative inline-block max-h-full max-w-full">
            <img
              ref={imgRef}
              src={frameUrl}
              alt="Live Computer Use screen"
              draggable={false}
              onClick={(e) => void handleImageClick(e, "click")}
              onDoubleClick={(e) => void handleImageClick(e, "double_click")}
              onContextMenu={(e) => {
                e.preventDefault();
                void handleImageClick(e, "right_click");
              }}
              className={cn(
                "max-h-full max-w-full rounded-md border border-zinc-800 object-contain shadow-lg",
                busy ? "cursor-wait opacity-90" : "cursor-crosshair",
              )}
            />
            {clickPulse && (
              <span
                key={clickPulse.id}
                style={{ left: `${clickPulse.xPct}%`, top: `${clickPulse.yPct}%` }}
                className="pointer-events-none absolute -ml-2.5 -mt-2.5 size-5 animate-ping rounded-full border-2 border-emerald-400 bg-emerald-400/30"
              />
            )}
            {busy && (
              <div className="pointer-events-none absolute right-2 top-2 inline-flex items-center gap-1 rounded bg-black/70 px-2 py-0.5 text-[10px] text-white">
                <Loader2Icon className="size-3 animate-spin" />
                Updating…
              </div>
            )}
          </div>
        ) : (
          <div className="flex max-w-xs flex-col items-center gap-2 rounded-xl border border-dashed border-border/80 bg-background/70 px-5 py-6 text-center text-xs text-muted-foreground shadow-xs">
            <div className="flex size-10 items-center justify-center rounded-full bg-primary/10 text-primary">
              <MonitorIcon className="size-5" />
            </div>
            <p className="font-medium text-foreground">
              {mode === "browser" ? "พร้อมเปิดหน้าเว็บแบบสด" : hostAvailable ? `พร้อมดูหน้าจอ ${hostOsName}` : "Host Desktop Bridge ออฟไลน์"}
            </p>
            <p className="leading-relaxed">
              {mode === "browser"
                ? "พิมพ์ URL ด้านบนเพื่อเปิดดูเอง หรือสั่ง AI ในแชทให้เปิดเว็บด้วย Computer Use — ทราฟฟิกเข้า Proxy :8788 อัตโนมัติ"
                : hostAvailable
                  ? isWindowsHost
                    ? "กดปุ่ม Refresh ด้านบนเพื่อดึงภาพหน้าจอ Windows ปัจจุบัน"
                    : "กดปุ่ม Refresh ด้านบนเพื่อดึงภาพหน้าจอปัจจุบัน (ต้องอนุญาต Screen Recording บน macOS)"
                  : "รัน start.command (macOS) หรือ start-windows.ps1 (Windows) เพื่อใช้งานโหมดควบคุมแอปจริง"}
            </p>
          </div>
        )}
      </div>
    </aside>
  );
}

/**
 * Unsloth-style Computer Use toggle pill rendered directly inside the Chat Composer toolbar
 * (visible on both New Chat and active conversations). Lets the user turn Computer Use ON/OFF,
 * pick Browser vs Host Mac mode, adjust Safety Approval Policy, and open the live side screen.
 */
export function ComputerUseComposerButton({
  panelOpen,
  onTogglePanel,
}: {
  panelOpen?: boolean;
  onTogglePanel?: () => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [status, setStatus] = React.useState<ComputerUseStatus | null>(null);
  const [saving, setSaving] = React.useState(false);
  const pendingScreenRecheckRef = React.useRef(false);

  const refresh = React.useCallback(async () => {
    try {
      setStatus(await api.computerUseStatus());
    } catch {
      /* ignore */
    }
  }, []);

  // Auto-refresh permissions whenever the user returns from macOS System Settings
  React.useEffect(() => {
    void refresh();
    const onReturn = () => {
      if (document.visibilityState === "hidden") return;
      if (pendingScreenRecheckRef.current) {
        pendingScreenRecheckRef.current = false;
        void api
          .computerUseRequestHostPermission("recheck")
          .catch(() => {})
          .finally(() => {
            window.setTimeout(() => void refresh(), 1200);
          });
      } else {
        void refresh();
      }
    };
    window.addEventListener("focus", onReturn);
    document.addEventListener("visibilitychange", onReturn);
    return () => {
      window.removeEventListener("focus", onReturn);
      document.removeEventListener("visibilitychange", onReturn);
    };
  }, [refresh]);

  // Live 2s polling while the popover is open so toggling Accessibility updates immediately
  React.useEffect(() => {
    if (!open) return;
    const id = window.setInterval(() => void refresh(), 2000);
    return () => window.clearInterval(id);
  }, [open, refresh]);

  async function patchSettings(patch: Partial<ComputerUseSettings>) {
    setSaving(true);
    try {
      const res = await api.updateComputerUseSettings(patch);
      setStatus((prev) => (prev ? { ...prev, settings: res.settings } : prev));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function requestPerm(kind: "screen" | "input" | "recheck") {
    try {
      await api.computerUseRequestHostPermission(kind);
      if (kind === "recheck") {
        toast.info("กำลังรีเช็คสิทธิ์ macOS สดจากระบบ…");
        window.setTimeout(() => void refresh(), 1200);
        return;
      }
      if (kind === "screen") {
        pendingScreenRecheckRef.current = true;
      }
      toast.info(
        kind === "screen"
          ? "เปิดหน้าต่าง Screen Recording บน macOS แล้ว — กลับมาที่หน้านี้ระบบจะรีเช็คสิทธิ์ให้อัตโนมัติ"
          : "เปิดหน้าต่าง Accessibility บน macOS แล้ว — เปิดสวิตช์แล้วสถานะจะอัปเดตอัตโนมัติ",
      );
      window.setTimeout(() => void refresh(), 2500);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const cfg = status?.settings;
  const enabled = cfg?.enabled ?? true;
  const mode = cfg?.mode ?? "browser";
  const hostOnline = Boolean(status?.host?.available);
  const hostPlatform = status?.host?.platform;
  const isWindowsHost = hostPlatform === "windows";
  const hostLabel = isWindowsHost ? "Host Windows" : hostPlatform === "macos" ? "Host Mac" : "Host Desktop";
  const screenOk = Boolean(status?.host?.permissions?.screen);
  const inputOk = Boolean(status?.host?.permissions?.input);

  return (
    <Popover
      open={open}
      onOpenChange={(v) => {
        setOpen(v);
        if (v) void refresh();
      }}
    >
      <PopoverTrigger asChild>
        <Button
          type="button"
          size="sm"
          variant={enabled ? "secondary" : "outline"}
          className={cn(
            "h-7 shrink-0 gap-1.5 px-2 text-[11px]",
            enabled && "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-300",
          )}
          title="Computer Use — เปิด/ปิดให้ AI ควบคุมเบราว์เซอร์หรือหน้าจอ Desktop (macOS / Windows) แบบสด"
        >
          <MonitorIcon className="size-3" />
          <span className="hidden sm:inline">Computer Use</span>
          <span
            className={cn(
              "size-1.5 rounded-full",
              enabled ? "bg-emerald-500" : "bg-muted-foreground/40",
            )}
          />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-[336px] max-w-[calc(100vw-2rem)] space-y-3 overflow-hidden p-3.5 text-xs shadow-lg">
        <div className="flex items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-1.5 font-medium text-foreground">
            <MonitorIcon className="size-3.5 shrink-0 text-primary" />
            <span className="truncate">Computer Use</span>
            <Badge variant={enabled ? "default" : "secondary"} className="h-4 shrink-0 px-1.5 text-[10px]">
              {enabled ? "ON" : "OFF"}
            </Badge>
          </div>
          <Switch
            checked={enabled}
            disabled={saving}
            onCheckedChange={(v) => {
              void patchSettings({ enabled: v });
              toast.success(v ? "เปิดใช้งาน Computer Use แล้ว" : "ปิดใช้งาน Computer Use แล้ว");
            }}
          />
        </div>

        <div className="space-y-1.5">
          <span className="text-[11px] font-medium text-muted-foreground">โหมดการทำงาน (Target Mode)</span>
          <div className="grid grid-cols-2 gap-1 rounded-lg border bg-muted/30 p-1">
            <button
              type="button"
              onClick={() => void patchSettings({ mode: "browser" })}
              className={cn(
                "flex min-w-0 flex-col items-start rounded-md px-2.5 py-1.5 text-left transition-colors",
                mode === "browser" ? "bg-background font-medium text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
              )}
            >
              <span className="inline-flex items-center gap-1 text-[11px]">
                <GlobeIcon className="size-3 shrink-0" /> Browser
              </span>
              <span className="w-full truncate text-[10px] opacity-75">Sandbox · Proxy :8788</span>
            </button>
            <button
              type="button"
              onClick={() => void patchSettings({ mode: "host" })}
              className={cn(
                "flex min-w-0 flex-col items-start rounded-md px-2.5 py-1.5 text-left transition-colors",
                mode === "host" ? "bg-background font-medium text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
              )}
            >
              <span className="inline-flex items-center gap-1 text-[11px]">
                <LaptopIcon className="size-3 shrink-0" /> {hostLabel}
                <span className={cn("size-1.5 shrink-0 rounded-full", hostOnline ? "bg-emerald-500" : "bg-amber-500")} />
              </span>
              <span className="w-full truncate text-[10px] opacity-75">{hostOnline ? "Bridge Online" : "Bridge Offline"}</span>
            </button>
          </div>
        </div>

        <div className="min-w-0 space-y-1.5">
          <Label className="text-[11px] font-medium text-muted-foreground">Safety Approval Policy</Label>
          <Select
            value={cfg?.approval_policy ?? "risky"}
            onValueChange={(v) => void patchSettings({ approval_policy: v as ComputerUseSettings["approval_policy"] })}
          >
            <SelectTrigger className="h-8 w-full min-w-0 text-xs [&>span]:truncate">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="risky">Risky only (แนะนำ)</SelectItem>
              <SelectItem value="always">Always ask (ขออนุมัติทุก action)</SelectItem>
              <SelectItem value="auto">Auto (ตามกฎ Blocklist)</SelectItem>
            </SelectContent>
          </Select>
          <p className="text-[10px] leading-snug text-muted-foreground">
            {(cfg?.approval_policy ?? "risky") === "risky"
              ? "ขออนุมัติเฉพาะจุดเสี่ยง เช่น รัน JS, ล็อกอิน/รหัสผ่าน หรือแอปอ่อนไหว"
              : cfg?.approval_policy === "always"
                ? "หยุดถามยืนยันก่อนทุกการคลิก พิมพ์ หรือควบคุมหน้าจอ"
                : "ทำงานอัตโนมัติโดยยังบังคับกฎ Blocked Apps/Domains และ Corner Failsafe"}
          </p>
        </div>

        {mode === "host" && hostOnline && (
          <div className="space-y-2 rounded-lg border bg-muted/25 p-2.5">
            {isWindowsHost ? (
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-muted-foreground">Windows Host Bridge (Win32 + UIA)</span>
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
                  Ready ✓
                </span>
              </div>
            ) : (
              <>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-medium text-muted-foreground">สิทธิ์ macOS (Malaria Host Bridge)</span>
                  <button
                    type="button"
                    onClick={() => void requestPerm("recheck")}
                    className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-muted-foreground transition-colors hover:bg-background hover:text-foreground"
                    title="รีสตาร์ท Host Bridge เพื่ออัปเดตสถานะสิทธิ์ Screen Recording สดจาก macOS"
                  >
                    <RefreshCwIcon className="size-2.5" />
                    รีเช็ค
                  </button>
                </div>
                <div className="grid grid-cols-2 gap-1.5">
                  <Button
                    type="button"
                    size="sm"
                    variant={screenOk ? "secondary" : "outline"}
                    className={cn(
                      "h-7 w-full justify-between px-2 text-[11px]",
                      screenOk
                        ? "border border-emerald-500/25 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-300"
                        : "border-amber-500/40 bg-amber-500/10 text-amber-800 hover:bg-amber-500/15 dark:text-amber-300",
                    )}
                    onClick={() => void requestPerm("screen")}
                  >
                    <span className="truncate">Screen</span>
                    <span className="shrink-0 font-medium">{screenOk ? "OK ✓" : "Grant"}</span>
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant={inputOk ? "secondary" : "outline"}
                    className={cn(
                      "h-7 w-full justify-between px-2 text-[11px]",
                      inputOk
                        ? "border border-emerald-500/25 bg-emerald-500/10 text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-300"
                        : "border-amber-500/40 bg-amber-500/10 text-amber-800 hover:bg-amber-500/15 dark:text-amber-300",
                    )}
                    onClick={() => void requestPerm("input")}
                  >
                    <span className="truncate">Input</span>
                    <span className="shrink-0 font-medium">{inputOk ? "OK ✓" : "Grant"}</span>
                  </Button>
                </div>
              </>
            )}
            <div className="space-y-1.5 border-t pt-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-foreground">Floating Overlay + Mini-Chat</span>
                <Switch
                  checked={cfg?.overlay_enabled ?? true}
                  disabled={saving}
                  onCheckedChange={(v) => void patchSettings({ overlay_enabled: v })}
                />
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-muted-foreground">กรอบเรืองแสงรอบจอ (Zoom/Teams)</span>
                <Switch
                  checked={cfg?.overlay_glow ?? true}
                  disabled={saving || !(cfg?.overlay_enabled ?? true)}
                  onCheckedChange={(v) => void patchSettings({ overlay_glow: v })}
                />
              </div>
            </div>
          </div>
        )}

        {onTogglePanel && (
          <Button
            type="button"
            size="sm"
            variant={panelOpen ? "outline" : "default"}
            className="h-8 w-full gap-1.5 text-xs"
            onClick={() => {
              setOpen(false);
              onTogglePanel();
            }}
          >
            <MonitorIcon className="size-3.5" />
            {panelOpen ? "ซ่อนจอ Computer Use ข้างแชท" : "เปิดจอ Computer Use ข้างแชท"}
          </Button>
        )}
      </PopoverContent>
    </Popover>
  );
}

/**
 * Full Computer Use settings card for /system/settings (mirrors Unsloth Studio's Settings > Computer use tab).
 */
export function ComputerUseSettingsCard() {
  const [status, setStatus] = React.useState<ComputerUseStatus | null>(null);
  const [allowedDomains, setAllowedDomains] = React.useState("");
  const [blockedDomains, setBlockedDomains] = React.useState("");
  const [allowedApps, setAllowedApps] = React.useState("");
  const [blockedApps, setBlockedApps] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const s = await api.computerUseStatus();
      setStatus(s);
      setAllowedDomains((s.settings.allowed_domains ?? []).join(", "));
      setBlockedDomains((s.settings.blocked_domains ?? []).join(", "));
      setAllowedApps((s.settings.allowed_apps ?? []).join(", "));
      setBlockedApps((s.settings.blocked_apps ?? []).join(", "));
    } catch {
      /* ignore */
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function save(patch: Partial<ComputerUseSettings>) {
    setSaving(true);
    try {
      const res = await api.updateComputerUseSettings(patch);
      setStatus((prev) => (prev ? { ...prev, settings: res.settings } : prev));
      toast.success("บันทึกการตั้งค่า Computer Use แล้ว");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function grantPerm(kind: "screen" | "input") {
    try {
      await api.computerUseRequestHostPermission(kind);
      toast.info(kind === "screen" ? "เปิดหน้าต่างขอสิทธิ์ Screen Recording บน macOS แล้ว" : "เปิดหน้าต่างขอสิทธิ์ Accessibility บน macOS แล้ว");
      window.setTimeout(() => void load(), 2000);
    } catch (e) {
      toast.error((e as Error).message);
    }
  }

  const cfg = status?.settings;
  const hostOnline = Boolean(status?.host?.available);
  const hostPlatform = status?.host?.platform;
  const isWindowsHost = hostPlatform === "windows";
  const hostOsName = isWindowsHost ? "Windows" : hostPlatform === "macos" ? "macOS" : "Desktop (macOS / Windows)";

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <MonitorIcon className="size-4 text-primary" />
            Computer Use (Interactive Browser &amp; Host Desktop)
          </CardTitle>
          <Switch
            checked={cfg?.enabled ?? true}
            disabled={!cfg || saving}
            onCheckedChange={(v) => void save({ enabled: v })}
          />
        </div>
        <CardDescription>
          ให้ AI โต้ตอบกับหน้าเว็บผ่านเบราว์เซอร์ Sandbox (ทราฟฟิกเข้า Proxy :8788 อัตโนมัติ) และเลือกสลับไปควบคุมแอปบนเครื่อง macOS หรือ Windows ผ่าน Host Bridge ได้ พร้อมจอสดและปุ่ม Takeover ข้างห้องแชท
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="min-w-0 space-y-1">
            <Label className="text-xs text-muted-foreground">Default Mode</Label>
            <Select
              value={cfg?.mode ?? "browser"}
              disabled={!cfg || saving}
              onValueChange={(v) => void save({ mode: v as ComputerUseSettings["mode"] })}
            >
              <SelectTrigger className="h-8 w-full min-w-0 text-xs [&>span]:truncate">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="browser">Browser (Sandboxed · Proxy :8788)</SelectItem>
                <SelectItem value="host">Host Desktop (macOS / Windows Bridge)</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="min-w-0 space-y-1">
            <Label className="text-xs text-muted-foreground">Safety Approval Policy</Label>
            <Select
              value={cfg?.approval_policy ?? "risky"}
              disabled={!cfg || saving}
              onValueChange={(v) => void save({ approval_policy: v as ComputerUseSettings["approval_policy"] })}
            >
              <SelectTrigger className="h-8 w-full min-w-0 text-xs [&>span]:truncate">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="risky">Risky only (แนะนำ)</SelectItem>
                <SelectItem value="always">Always ask (ทุก action)</SelectItem>
                <SelectItem value="auto">Auto (ไม่ถามเพิ่ม)</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="min-w-0 space-y-1">
            <Label className="text-xs text-muted-foreground">Coordinate Mode</Label>
            <Select
              value={cfg?.coordinates ?? "auto"}
              disabled={!cfg || saving}
              onValueChange={(v) => void save({ coordinates: v as ComputerUseSettings["coordinates"] })}
            >
              <SelectTrigger className="h-8 w-full min-w-0 text-xs [&>span]:truncate">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">Auto</SelectItem>
                <SelectItem value="pixels">Pixels (1280×800)</SelectItem>
                <SelectItem value="grid">Grid (0–1000)</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">Allowed Domains (เว้นว่าง = เปิดได้ทุกเว็บ)</Label>
            <Input
              value={allowedDomains}
              onChange={(e) => setAllowedDomains(e.target.value)}
              onBlur={() =>
                void save({ allowed_domains: allowedDomains.split(",").map((s) => s.trim()).filter(Boolean) })
              }
              placeholder="example.com, target.local"
              className="h-8 text-xs"
            />
          </div>
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">Blocked Domains (คั่นด้วยจุลภาค)</Label>
            <Input
              value={blockedDomains}
              onChange={(e) => setBlockedDomains(e.target.value)}
              onBlur={() =>
                void save({ blocked_domains: blockedDomains.split(",").map((s) => s.trim()).filter(Boolean) })
              }
              placeholder="bank.example.com, prod-admin.corp"
              className="h-8 text-xs"
            />
          </div>
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">Allowed Desktop Apps (อนุญาตอัตโนมัติในโหมด Host)</Label>
            <Input
              value={allowedApps}
              onChange={(e) => setAllowedApps(e.target.value)}
              onBlur={() =>
                void save({ allowed_apps: allowedApps.split(",").map((s) => s.trim()).filter(Boolean) })
              }
              placeholder="Safari, Google Chrome, Edge, Notes"
              className="h-8 text-xs"
            />
          </div>
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">Blocked Desktop Apps (บล็อกถาวรในโหมด Host)</Label>
            <Input
              value={blockedApps}
              onChange={(e) => setBlockedApps(e.target.value)}
              onBlur={() =>
                void save({ blocked_apps: blockedApps.split(",").map((s) => s.trim()).filter(Boolean) })
              }
              placeholder="1Password, Keychain Access, PowerShell"
              className="h-8 text-xs"
            />
          </div>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/20 px-3 py-2 text-xs">
            <div className="space-y-0.5">
              <div className="font-medium">Floating Overlay + Mini-Chat (Host Desktop)</div>
              <p className="text-[11px] text-muted-foreground">แถบสถานะลอยสไตล์ Zoom/Teams พร้อมแชทสั่งงานต่อได้ทุกหน้าต่าง (ล่องหนต่อสายตา AI ทั้ง macOS &amp; Windows)</p>
            </div>
            <Switch
              checked={cfg?.overlay_enabled ?? true}
              disabled={!cfg || saving}
              onCheckedChange={(v) => void save({ overlay_enabled: v })}
            />
          </div>
          <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/20 px-3 py-2 text-xs">
            <div className="space-y-0.5">
              <div className="font-medium">กรอบเรืองแสงรอบจอ (Screen-Share Glow)</div>
              <p className="text-[11px] text-muted-foreground">เส้นขอบสีเขียวมรกต/อำพันรอบหน้าจอระหว่างที่ AI กำลังคุมเครื่อง</p>
            </div>
            <Switch
              checked={cfg?.overlay_glow ?? true}
              disabled={!cfg || saving || !(cfg?.overlay_enabled ?? true)}
              onCheckedChange={(v) => void save({ overlay_glow: v })}
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/25 px-3 py-2 text-xs">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2 font-medium">
              <LaptopIcon className="size-3.5" />
              <span>{hostOsName} Host Bridge</span>
              <Badge variant={hostOnline ? "default" : "secondary"} className="h-4 px-1.5 text-[10px]">
                {hostOnline ? "Online" : "Offline"}
              </Badge>
            </div>
            <p className="text-[11px] text-muted-foreground">
              {hostOnline
                ? `เชื่อมต่อแล้ว (${cfg?.host_url}) · หน้าจอ ${status?.host?.display?.width ?? 0}×${status?.host?.display?.height ?? 0}`
                : "รัน start.command (macOS) หรือ start-windows.ps1 (Windows) เพื่อเปิดโหมดควบคุมแอปจริง"}
            </p>
          </div>
          {hostOnline && !isWindowsHost && (
            <div className="flex flex-wrap gap-1.5">
              <Button
                type="button"
                size="sm"
                variant={status?.host?.permissions?.screen ? "secondary" : "outline"}
                className="h-7 text-xs"
                onClick={() => void grantPerm("screen")}
              >
                Screen Recording: {status?.host?.permissions?.screen ? "OK ✓" : "Grant"}
              </Button>
              <Button
                type="button"
                size="sm"
                variant={status?.host?.permissions?.input ? "secondary" : "outline"}
                className="h-7 text-xs"
                onClick={() => void grantPerm("input")}
              >
                Accessibility: {status?.host?.permissions?.input ? "OK ✓" : "Grant"}
              </Button>
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
