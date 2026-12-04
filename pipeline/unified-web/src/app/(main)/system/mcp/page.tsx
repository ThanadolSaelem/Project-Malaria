"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  CheckCircle2Icon,
  Code2Icon,
  Loader2Icon,
  PlusIcon,
  RefreshCwIcon,
  RotateCwIcon,
  SearchIcon,
  ServerIcon,
  ShieldCheckIcon,
  SlidersHorizontalIcon,
  Trash2Icon,
  WrenchIcon,
  XIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Agent, MCPServer, MCPTool } from "@/lib/types";
import { cn } from "@/lib/utils";

type Transport = "stdio" | "http" | "sse";
type ScopeFilter = "all" | "unified" | "artex" | "ide";

interface IdeMcpEntry {
  name: string;
  transport: Transport;
  url: string;
  command: string;
  args: string[];
  headers: Record<string, string>;
  env: Record<string, string>;
  trust: boolean;
  protected?: boolean;
}

interface UnifiedIdeResponse {
  ok: boolean;
  ide_servers?: Record<string, IdeMcpEntry>;
  ide_disabled?: string[];
  qwen_container?: string;
  qwen_running?: boolean;
  live?: {
    container?: string;
    live_pushed?: boolean;
    restarted?: boolean;
  };
}

type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
  timeoutSeconds: string;
  syncToIde: boolean;
};

const emptyForm: FormState = {
  name: "",
  transport: "http",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
  timeoutSeconds: "",
  syncToIde: true,
};

function findIdeEntry(ideServers: Record<string, IdeMcpEntry>, name: string): IdeMcpEntry | undefined {
  const low = name.trim().toLowerCase();
  for (const [k, v] of Object.entries(ideServers)) {
    if (k.trim().toLowerCase() === low) return v;
  }
  return undefined;
}

export default function MCPPage() {
  const [servers, setServers] = React.useState<MCPServer[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [visibility, setVisibility] = React.useState<Record<number, string[]>>({});
  const [loading, setLoading] = React.useState(true);

  // Unified IDE (Qwen Code) state
  const [ideServers, setIdeServers] = React.useState<Record<string, IdeMcpEntry>>({});
  const [ideApiOk, setIdeApiOk] = React.useState(true);
  const [qwenRunning, setQwenRunning] = React.useState(false);
  const [ideSyncing, setIdeSyncing] = React.useState(false);
  const [restartingIde, setRestartingIde] = React.useState(false);
  const [ideDirty, setIdeDirty] = React.useState(false);

  // IDE-Plugins-style search & filter bar
  const [search, setSearch] = React.useState("");
  const [scopeFilter, setScopeFilter] = React.useState<ScopeFilter>("all");

  // Right-side Sheet drawer state
  const [drawerOpen, setDrawerOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<MCPServer | null>(null);
  const [selectedIdeOnly, setSelectedIdeOnly] = React.useState<IdeMcpEntry | null>(null);
  const [drawerTab, setDrawerTab] = React.useState<"access" | "config" | "tools">("access");
  const [form, setForm] = React.useState<FormState>(emptyForm);
  const [saving, setSaving] = React.useState(false);
  const [tools, setTools] = React.useState<MCPTool[]>([]);
  const [toolsLoading, setToolsLoading] = React.useState(false);
  const [refreshingTools, setRefreshingTools] = React.useState(false);

  const loadIdeState = React.useCallback(async () => {
    try {
      const r = await fetch("/model-studio-api/mcp-unified", { cache: "no-store" });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const out = (await r.json()) as UnifiedIdeResponse;
      if (!out.ok) throw new Error("unavailable");
      setIdeServers(out.ide_servers ?? {});
      setQwenRunning(Boolean(out.qwen_running));
      setIdeApiOk(true);
    } catch {
      setIdeApiOk(false);
    }
  }, []);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [agList, ss] = await Promise.all([
        api.agents().catch(() => [] as Agent[]),
        api.mcpServers().catch(() => [] as MCPServer[]),
      ]);
      setAgents(agList);
      setServers(ss);
      await Promise.all([
        loadIdeState(),
        ...ss.map((s) =>
          api
            .resourceVisibility("mcp", s.id)
            .then((ids) => setVisibility((v) => ({ ...v, [s.id]: ids })))
            .catch(() => {}),
        ),
      ]);
    } finally {
      setLoading(false);
    }
  }, [loadIdeState]);

  React.useEffect(() => {
    void load();
  }, [load]);

  // Keep editing reference fresh after reloads
  const liveEditing = React.useMemo(
    () => (editing ? servers.find((s) => s.id === editing.id) ?? editing : null),
    [editing, servers],
  );

  function setF(patch: Partial<FormState>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function parseEnv(text: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        const key = trimmed.slice(0, idx).trim();
        if (key) out[key] = trimmed.slice(idx + 1).trim();
      }
    }
    return out;
  }

  function envToText(env: Record<string, string> | undefined): string {
    return Object.entries(env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  }

  async function syncIdePayload(payload: Record<string, unknown>, silent = false): Promise<UnifiedIdeResponse | null> {
    try {
      const r = await fetch("/model-studio-api/mcp-unified/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const out = (await r.json()) as UnifiedIdeResponse & { error?: string };
      if (!r.ok || !out.ok) throw new Error(out.error || `HTTP ${r.status}`);
      setIdeServers(out.ide_servers ?? {});
      setQwenRunning(Boolean(out.qwen_running));
      setIdeApiOk(true);
      setIdeDirty(!out.live?.restarted);
      return out;
    } catch (e) {
      if (!silent) toast.error("ซิงก์ไปยัง IDE (Qwen Code) ไม่สำเร็จ: " + (e as Error).message);
      return null;
    }
  }

  function openAddDrawer() {
    setEditing(null);
    setSelectedIdeOnly(null);
    setForm(emptyForm);
    setTools([]);
    setDrawerTab("config");
    setDrawerOpen(true);
  }

  function openServerDrawer(s: MCPServer) {
    setEditing(s);
    setSelectedIdeOnly(null);
    const inIde = Boolean(findIdeEntry(ideServers, s.name));
    setForm({
      name: s.name,
      transport: s.transport,
      command: s.command ?? "",
      args: (s.args ?? []).join(" "),
      url: s.url ?? "",
      env: envToText(s.env),
      insecure: s.insecure ?? false,
      timeoutSeconds: s.timeout_seconds ? String(s.timeout_seconds) : "",
      syncToIde: inIde,
    });
    setDrawerTab("access");
    setDrawerOpen(true);
    void loadTools(s.id);
  }

  function openIdeOnlyDrawer(entry: IdeMcpEntry) {
    setEditing(null);
    setSelectedIdeOnly(entry);
    setDrawerOpen(true);
  }

  async function loadTools(id: number) {
    setToolsLoading(true);
    try {
      setTools(await api.mcpTools(id));
    } catch {
      setTools([]);
    } finally {
      setToolsLoading(false);
    }
  }

  async function saveForm() {
    if (!form.name.trim()) {
      toast.error("Please fill in the name");
      return;
    }
    if (form.transport === "stdio" && !form.command.trim()) {
      toast.error("Please fill in the command");
      return;
    }
    if (form.transport !== "stdio" && !form.url.trim()) {
      toast.error("Please fill in the remote URL");
      return;
    }
    setSaving(true);
    try {
      const parsedEnv = parseEnv(form.env);
      const parsedArgs = form.args.trim() ? form.args.trim().split(/\s+/) : [];
      const base =
        form.transport !== "stdio"
          ? {
              transport: form.transport,
              url: form.url.trim(),
              command: "",
              args: [] as string[],
              env: parsedEnv,
              insecure: form.insecure,
              ...(Number.isFinite(Number(form.timeoutSeconds)) && Number(form.timeoutSeconds) > 0
                ? { timeout_seconds: Number(form.timeoutSeconds) }
                : {}),
            }
          : {
              transport: "stdio" as const,
              command: form.command.trim(),
              args: parsedArgs,
              env: parsedEnv,
              insecure: false,
            };

      const isEnabled = liveEditing ? liveEditing.enabled : true;
      await api.saveMcpServer({
        ...(liveEditing ? { id: liveEditing.id } : {}),
        name: form.name.trim(),
        enabled: isEnabled,
        ...base,
      });

      if (ideApiOk) {
        const removeNames =
          liveEditing && liveEditing.name.trim().toLowerCase() !== form.name.trim().toLowerCase()
            ? [liveEditing.name.trim()]
            : [];
        await syncIdePayload(
          {
            remove_names: removeNames,
            servers: [
              {
                name: form.name.trim(),
                transport: form.transport,
                url: form.transport !== "stdio" ? form.url.trim() : "",
                command: form.transport === "stdio" ? form.command.trim() : "",
                args: form.transport === "stdio" ? parsedArgs : [],
                env: form.transport === "stdio" ? parsedEnv : {},
                headers: form.transport !== "stdio" ? parsedEnv : {},
                enabled: isEnabled,
                ide_enabled: isEnabled && form.syncToIde,
              },
            ],
          },
          true,
        );
      }

      toast.success(
        form.syncToIde && ideApiOk
          ? liveEditing
            ? "บันทึกการตั้งค่า MCP ทั้ง ARTEX และ IDE แล้ว"
            : "เพิ่ม MCP Server ให้ทั้ง ARTEX และ IDE แล้ว"
          : liveEditing
            ? "บันทึกแล้ว"
            : "เพิ่ม MCP Server แล้ว",
      );
      if (!liveEditing) setDrawerOpen(false);
      await load();
    } catch (e) {
      toast.error("Save failed: " + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function refreshTools() {
    if (!liveEditing) return;
    setRefreshingTools(true);
    try {
      const t = await api.refreshMcpServer(liveEditing.id);
      setTools(t);
      toast.success(`พบ ${t.length} tools`);
      await load();
    } catch (e) {
      toast.error("Refresh failed: " + (e as Error).message);
    } finally {
      setRefreshingTools(false);
    }
  }

  async function removeServer(s: MCPServer) {
    try {
      await api.deleteMcpServer(s.id);
      if (ideApiOk && findIdeEntry(ideServers, s.name)) {
        await syncIdePayload({ remove_names: [s.name] }, true);
      }
      toast.success(`ลบ ${s.name} ออกจาก ARTEX และ IDE แล้ว`);
      setDrawerOpen(false);
      setEditing(null);
      await load();
    } catch (e) {
      toast.error("Delete failed: " + (e as Error).message);
    }
  }

  async function toggleEnabled(s: MCPServer) {
    const nextEnabled = !s.enabled;
    try {
      await api.saveMcpServer({ ...s, enabled: nextEnabled });
      if (ideApiOk) {
        const wasInIde = Boolean(findIdeEntry(ideServers, s.name));
        if (wasInIde) {
          await syncIdePayload(
            {
              servers: [
                {
                  name: s.name,
                  transport: s.transport,
                  url: s.url ?? "",
                  command: s.command ?? "",
                  args: s.args ?? [],
                  env: s.transport === "stdio" ? (s.env ?? {}) : {},
                  headers: s.transport !== "stdio" ? (s.env ?? {}) : {},
                  enabled: nextEnabled,
                  ide_enabled: nextEnabled,
                },
              ],
            },
            true,
          );
        }
      }
      await load();
    } catch (e) {
      toast.error("Operation failed: " + (e as Error).message);
    }
  }

  async function toggleIdeForServer(s: MCPServer) {
    if (!ideApiOk) {
      toast.error("ยังเชื่อมต่อ Control Plane (:8010) ไม่ได้");
      return;
    }
    const currentlyInIde = Boolean(findIdeEntry(ideServers, s.name));
    const nextIde = !currentlyInIde;
    const out = await syncIdePayload({
      servers: [
        {
          name: s.name,
          transport: s.transport,
          url: s.url ?? "",
          command: s.command ?? "",
          args: s.args ?? [],
          env: s.transport === "stdio" ? (s.env ?? {}) : {},
          headers: s.transport !== "stdio" ? (s.env ?? {}) : {},
          enabled: s.enabled,
          ide_enabled: nextIde,
        },
      ],
    });
    if (out) {
      setF({ syncToIde: nextIde });
      toast.success(
        nextIde ? `เปิดใช้ "${s.name}" บน IDE (Qwen Code) แล้ว` : `ปิด "${s.name}" จาก IDE (Qwen Code) แล้ว`,
      );
    }
  }

  async function toggleVisibility(serverId: number, agentId: string, agentName: string) {
    const on = (visibility[serverId] ?? []).includes(agentId);
    try {
      await api.toggleVisibility(agentId, "mcp", serverId, !on);
      toast.success(`${on ? "ปิดสิทธิ์" : "เปิดสิทธิ์"} Agent "${agentName}" แล้ว`);
      await load();
    } catch (e) {
      toast.error("Operation failed: " + (e as Error).message);
    }
  }

  async function handleSyncAllToIde() {
    if (!ideApiOk) {
      toast.error("ยังเชื่อมต่อ Control Plane (:8010) ไม่ได้");
      return;
    }
    setIdeSyncing(true);
    try {
      const payloadServers = servers.map((s) => ({
        name: s.name,
        transport: s.transport,
        url: s.url ?? "",
        command: s.command ?? "",
        args: s.args ?? [],
        env: s.transport === "stdio" ? (s.env ?? {}) : {},
        headers: s.transport !== "stdio" ? (s.env ?? {}) : {},
        enabled: s.enabled,
        ide_enabled: s.enabled,
      }));
      const out = await syncIdePayload({ servers: payloadServers });
      if (out) {
        toast.success(`ซิงก์ MCP ทั้งหมด (${Object.keys(out.ide_servers ?? {}).length} ตัว) ไปยัง IDE แล้ว`);
      }
    } finally {
      setIdeSyncing(false);
    }
  }

  async function handleRestartIdeMcp() {
    setRestartingIde(true);
    try {
      const out = await syncIdePayload({ action: "restart_only", restart_qwen: true });
      if (out?.live?.restarted) {
        toast.success("รีสตาร์ต IDE (Qwen Code) เพื่อโหลด MCP ใหม่แล้ว");
      } else {
        toast.message("อัปเดต settings.json แล้ว");
      }
    } finally {
      setRestartingIde(false);
    }
  }

  async function importIdeServerToArtex(entry: IdeMcpEntry) {
    try {
      await api.saveMcpServer({
        name: entry.name,
        enabled: true,
        transport: entry.transport,
        url: entry.transport !== "stdio" ? entry.url : "",
        command: entry.transport === "stdio" ? entry.command : "",
        args: entry.transport === "stdio" ? entry.args : [],
        env: entry.transport === "stdio" ? entry.env : entry.headers,
        insecure: false,
      });
      toast.success(`นำเข้า "${entry.name}" เข้าสู่ ARTEX แล้ว`);
      setDrawerOpen(false);
      setSelectedIdeOnly(null);
      await load();
    } catch (e) {
      toast.error("นำเข้าไม่สำเร็จ: " + (e as Error).message);
    }
  }

  async function removeIdeOnlyServer(name: string) {
    const out = await syncIdePayload({ remove_names: [name] });
    if (out) {
      toast.success(`นำ "${name}" ออกจาก IDE แล้ว`);
      setDrawerOpen(false);
      setSelectedIdeOnly(null);
    }
  }

  // Unified tile list combining ARTEX servers + IDE-only bridges
  const ideOnlyEntries = React.useMemo(() => {
    const artexNames = new Set(servers.map((s) => s.name.trim().toLowerCase()));
    return Object.values(ideServers).filter((e) => !artexNames.has(e.name.trim().toLowerCase()));
  }, [ideServers, servers]);

  const qLow = search.trim().toLowerCase();

  const filteredArtex = React.useMemo(() => {
    return servers.filter((s) => {
      const inIde = Boolean(findIdeEntry(ideServers, s.name));
      if (scopeFilter === "unified" && !inIde) return false;
      if (scopeFilter === "artex" && inIde) return false;
      if (scopeFilter === "ide" && !inIde) return false;
      if (!qLow) return true;
      return (
        s.name.toLowerCase().includes(qLow) ||
        (s.url || "").toLowerCase().includes(qLow) ||
        (s.command || "").toLowerCase().includes(qLow) ||
        s.transport.toLowerCase().includes(qLow)
      );
    });
  }, [servers, ideServers, scopeFilter, qLow]);

  const filteredIdeOnly = React.useMemo(() => {
    if (scopeFilter === "artex" || scopeFilter === "unified") return [];
    return ideOnlyEntries.filter((e) => {
      if (!qLow) return true;
      return (
        e.name.toLowerCase().includes(qLow) ||
        (e.url || "").toLowerCase().includes(qLow) ||
        (e.command || "").toLowerCase().includes(qLow)
      );
    });
  }, [ideOnlyEntries, scopeFilter, qLow]);

  function renderConfigForm() {
    return (
      <div className="grid gap-4 py-4">
        <div className="grid gap-2">
          <Label>Transport</Label>
          <div className="flex gap-2">
            {(["http", "sse", "stdio"] as const).map((tr) => (
              <Button
                key={tr}
                type="button"
                size="sm"
                variant={form.transport === tr ? "default" : "outline"}
                onClick={() => setF({ transport: tr })}
                className="uppercase"
              >
                {tr}
              </Button>
            ))}
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-name">Name</Label>
          <Input
            id="m-name"
            placeholder="filesystem"
            value={form.name}
            onChange={(e) => setF({ name: e.target.value })}
          />
        </div>
        {form.transport === "stdio" ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="m-cmd">Command</Label>
              <Input
                id="m-cmd"
                className="font-mono"
                placeholder="npx"
                value={form.command}
                onChange={(e) => setF({ command: e.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="m-args">Arguments (space-separated)</Label>
              <Input
                id="m-args"
                className="font-mono"
                placeholder="-y @modelcontextprotocol/server-filesystem /data"
                value={form.args}
                onChange={(e) => setF({ args: e.target.value })}
              />
            </div>
          </>
        ) : (
          <div className="grid gap-2">
            <Label htmlFor="m-url">Remote URL</Label>
            <Input
              id="m-url"
              className="font-mono"
              placeholder="http://hexstrike-mcp:8001/mcp"
              value={form.url}
              onChange={(e) => setF({ url: e.target.value })}
            />
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={form.insecure} onCheckedChange={(v) => setF({ insecure: v === true })} />
              Skip TLS certificate verification (self-signed certs)
            </label>
            <Label htmlFor="m-timeout">Request timeout (seconds, default 120)</Label>
            <Input
              id="m-timeout"
              type="number"
              min={5}
              placeholder="120"
              value={form.timeoutSeconds}
              onChange={(e) => setF({ timeoutSeconds: e.target.value })}
            />
          </div>
        )}
        <div className="grid gap-2">
          <Label htmlFor="m-env">
            {form.transport !== "stdio"
              ? "Request headers (KEY=VALUE per line)"
              : "Environment variables (KEY=VALUE per line)"}
          </Label>
          <Textarea
            id="m-env"
            className="font-mono text-xs"
            rows={3}
            placeholder={form.transport !== "stdio" ? "X-API-Key=xxxx" : "API_KEY=xxxx"}
            value={form.env}
            onChange={(e) => setF({ env: e.target.value })}
          />
        </div>
        <label className="flex items-center gap-2.5 rounded-lg border bg-muted/30 p-3 text-xs">
          <Checkbox checked={form.syncToIde} onCheckedChange={(v) => setF({ syncToIde: v === true })} />
          <span>เปิดใช้งานบน IDE (Qwen Code) ร่วมด้วยอัตโนมัติ</span>
        </label>
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4">
      {/* IDE-Plugins-Style Clean Search & Action Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-60">
          <div className="relative w-full max-w-xs">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search MCP…"
              className="h-8 pr-7 pl-8 text-xs"
            />
            {search && (
              <button
                type="button"
                onClick={() => setSearch("")}
                className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
              >
                <XIcon className="size-3.5" />
              </button>
            )}
          </div>

          <div className="flex items-center gap-1 rounded-lg border bg-muted/40 p-0.5">
            {(
              [
                { id: "all", label: `All (${servers.length + ideOnlyEntries.length})` },
                { id: "unified", label: "ARTEX + IDE" },
                { id: "artex", label: "ARTEX Only" },
                { id: "ide", label: "IDE" },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setScopeFilter(f.id)}
                className={cn(
                  "rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors",
                  scopeFilter === f.id
                    ? "bg-background text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Button type="button" size="sm" onClick={openAddDrawer}>
            <PlusIcon className="size-3.5" />
            <span>Add MCP</span>
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={!ideApiOk || ideSyncing}
            onClick={() => void handleSyncAllToIde()}
            title="ซิงก์ MCP ที่เปิดใช้งานทั้งหมดไปยัง IDE (Qwen Code)"
          >
            {ideSyncing ? <Loader2Icon className="size-3.5 animate-spin" /> : <Code2Icon className="size-3.5" />}
            <span>Sync IDE</span>
          </Button>
          {qwenRunning && (
            <Button
              type="button"
              size="sm"
              variant={ideDirty ? "default" : "outline"}
              disabled={restartingIde}
              onClick={() => void handleRestartIdeMcp()}
              title="รีสตาร์ต qwen-code เพื่อให้ IDE โหลด MCP ที่เปลี่ยนใหม่ทันที"
            >
              {restartingIde ? <Loader2Icon className="size-3.5 animate-spin" /> : <RotateCwIcon className="size-3.5" />}
              <span>{ideDirty ? "Reload IDE" : "Reload"}</span>
            </Button>
          )}
          <Button type="button" size="icon-sm" variant="ghost" onClick={() => void load()} title="Refresh">
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>
      </div>

      {/* Clean IDE-Plugins-Style Icon Tile Grid (click any tile -> Right Sidebar Sheet) */}
      {filteredArtex.length === 0 && filteredIdeOnly.length === 0 ? (
        <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed py-14 text-center">
          <ServerIcon className="size-8 text-muted-foreground/50" />
          <p className="text-sm font-medium">No MCP servers found</p>
          <p className="text-xs text-muted-foreground">
            คลิก <strong>Add MCP</strong> เพื่อเพิ่มเซิร์ฟเวอร์ หรือคลิกที่การ์ดเพื่อเปิดแถบตั้งค่าด้านขวา
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {filteredArtex.map((s) => {
            const inIde = Boolean(findIdeEntry(ideServers, s.name));
            const visCount = (visibility[s.id] ?? []).length;
            const subtitle =
              s.url ||
              (s.command ? `${s.command} ${(s.args ?? []).join(" ")}`.trim() : `${s.tools?.length ?? 0} tools`);
            const statusBadge = !s.enabled ? (
              <Badge variant="outline" className="text-[10px] text-muted-foreground">
                Disabled
              </Badge>
            ) : s.last_connect_ok === false ? (
              <Badge variant="destructive" className="text-[10px]">
                Error
              </Badge>
            ) : s.last_connect_ok === true ? (
              <Badge
                variant="outline"
                className="border-emerald-500/40 bg-emerald-500/10 text-[10px] text-emerald-600 dark:text-emerald-400"
              >
                Ready
              </Badge>
            ) : (
              <Badge variant="secondary" className="text-[10px]">
                Idle
              </Badge>
            );

            return (
              <Card
                key={s.id}
                role="button"
                tabIndex={0}
                onClick={() => openServerDrawer(s)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    openServerDrawer(s);
                  }
                }}
                className="min-w-0 cursor-pointer py-3.5 transition-colors hover:border-primary/50 hover:bg-accent/30 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
              >
                <CardHeader className="block px-4 py-0">
                  <div className="flex items-start gap-3">
                    <div
                      className={cn(
                        "flex size-10 shrink-0 items-center justify-center rounded-lg",
                        s.enabled ? "bg-muted text-foreground" : "bg-muted/50 text-muted-foreground",
                      )}
                    >
                      <ServerIcon className="size-5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex min-w-0 items-center justify-between gap-2">
                        <CardTitle className="min-w-0 flex-1 truncate text-sm font-medium">
                          {s.name}
                        </CardTitle>
                        <div className="flex shrink-0 items-center gap-1">
                          {inIde && (
                            <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                              IDE
                            </Badge>
                          )}
                          {statusBadge}
                        </div>
                      </div>
                      <CardDescription className="mt-1 truncate font-mono text-[11px]">
                        {subtitle}
                      </CardDescription>
                      <div className="mt-1.5 flex items-center gap-2 text-[10px] text-muted-foreground">
                        <span className="uppercase">{s.transport}</span>
                        <span>·</span>
                        <span>{s.tools?.length ?? 0} tools</span>
                        <span>·</span>
                        <span>{visCount} agents</span>
                      </div>
                    </div>
                  </div>
                </CardHeader>
              </Card>
            );
          })}

          {filteredIdeOnly.map((entry) => (
            <Card
              key={`ide-${entry.name}`}
              role="button"
              tabIndex={0}
              onClick={() => openIdeOnlyDrawer(entry)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  openIdeOnlyDrawer(entry);
                }
              }}
              className="min-w-0 cursor-pointer py-3.5 transition-colors hover:border-primary/50 hover:bg-accent/30 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
            >
              <CardHeader className="block px-4 py-0">
                <div className="flex items-start gap-3">
                  <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
                    {entry.protected ? <ShieldCheckIcon className="size-5" /> : <Code2Icon className="size-5" />}
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex min-w-0 items-center justify-between gap-2">
                      <CardTitle className="min-w-0 flex-1 truncate text-sm font-medium">
                        {entry.name}
                      </CardTitle>
                      <Badge variant="outline" className="shrink-0 text-[10px]">
                        {entry.protected ? "IDE Bridge" : "IDE Only"}
                      </Badge>
                    </div>
                    <CardDescription className="mt-1 truncate font-mono text-[11px]">
                      {entry.url || `${entry.command} ${entry.args.join(" ")}`.trim()}
                    </CardDescription>
                    <div className="mt-1.5 flex items-center gap-2 text-[10px] text-muted-foreground">
                      <span className="uppercase">{entry.transport}</span>
                      <span>·</span>
                      <span>{entry.protected ? "Built-in IDE → ARTEX" : "Click to import or remove"}</span>
                    </div>
                  </div>
                </div>
              </CardHeader>
            </Card>
          ))}
        </div>
      )}

      {/* Right-Side Sidebar (Sheet) — Hides all ARTEX + IDE settings cleanly */}
      <Sheet open={drawerOpen} onOpenChange={setDrawerOpen}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg">
          {selectedIdeOnly ? (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="flex items-center gap-2">
                  {selectedIdeOnly.protected ? (
                    <ShieldCheckIcon className="size-4 text-primary" />
                  ) : (
                    <Code2Icon className="size-4" />
                  )}
                  <span>{selectedIdeOnly.name}</span>
                  <Badge variant="outline" className="uppercase text-[10px]">
                    {selectedIdeOnly.transport}
                  </Badge>
                </SheetTitle>
                <SheetDescription>
                  {selectedIdeOnly.protected
                    ? "Built-in IDE → ARTEX MCP Bridge (จัดการอัตโนมัติเพื่อให้ IDE ควบคุมภารกิจ ARTEX ได้)"
                    : "เซิร์ฟเวอร์นี้มีอยู่ใน IDE (Qwen Code) แต่ยังไม่ได้ลงทะเบียนใน ARTEX"}
                </SheetDescription>
              </SheetHeader>
              <div className="flex flex-1 flex-col gap-4 overflow-y-auto p-5 text-sm">
                <div className="space-y-1">
                  <div className="text-xs font-medium text-muted-foreground">Endpoint / Command</div>
                  <code className="block rounded-md bg-muted p-2.5 font-mono text-xs break-all">
                    {selectedIdeOnly.url || `${selectedIdeOnly.command} ${selectedIdeOnly.args.join(" ")}`.trim()}
                  </code>
                </div>
                {!selectedIdeOnly.protected && (
                  <div className="flex flex-wrap gap-2 pt-2">
                    <Button type="button" size="sm" onClick={() => void importIdeServerToArtex(selectedIdeOnly)}>
                      <PlusIcon className="size-3.5" />
                      <span>Import into ARTEX (Unified)</span>
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="destructive"
                      onClick={() => void removeIdeOnlyServer(selectedIdeOnly.name)}
                    >
                      <Trash2Icon className="size-3.5" />
                      <span>Remove from IDE</span>
                    </Button>
                  </div>
                )}
              </div>
            </>
          ) : liveEditing ? (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="flex items-center gap-2">
                  <ServerIcon className="size-4 text-muted-foreground" />
                  <span className="truncate">{liveEditing.name}</span>
                  <Badge variant="outline" className="uppercase text-[10px]">
                    {liveEditing.transport}
                  </Badge>
                </SheetTitle>
                <SheetDescription className="truncate font-mono text-xs">
                  {liveEditing.url || liveEditing.command}
                </SheetDescription>
              </SheetHeader>

              <Tabs
                value={drawerTab}
                onValueChange={(v) => setDrawerTab(v as "access" | "config" | "tools")}
                className="flex min-h-0 flex-1 flex-col px-5 pt-3"
              >
                <TabsList className="w-full">
                  <TabsTrigger value="access" className="flex-1 gap-1.5 text-xs">
                    <SlidersHorizontalIcon className="size-3.5" />
                    <span>Targets & Access</span>
                  </TabsTrigger>
                  <TabsTrigger value="config" className="flex-1 text-xs">
                    Config
                  </TabsTrigger>
                  <TabsTrigger value="tools" className="flex-1 gap-1 text-xs">
                    <WrenchIcon className="size-3.5" />
                    <span>Tools ({tools.length})</span>
                  </TabsTrigger>
                </TabsList>

                <TabsContent value="access" className="min-h-0 flex-1 space-y-4 overflow-y-auto py-4">
                  {/* Master Switches */}
                  <div className="space-y-3 rounded-lg border p-3.5">
                    <div className="flex items-center justify-between gap-3">
                      <div>
                        <div className="text-sm font-medium">ARTEX Pentest Agents</div>
                        <div className="text-xs text-muted-foreground">
                          เปิดใช้งาน MCP Server นี้ในฝั่ง ARTEX Engine
                        </div>
                      </div>
                      <Switch
                        checked={liveEditing.enabled}
                        onCheckedChange={() => void toggleEnabled(liveEditing)}
                      />
                    </div>
                    <div className="border-t pt-3 flex items-center justify-between gap-3">
                      <div>
                        <div className="flex items-center gap-1.5 text-sm font-medium">
                          <span>IDE (Qwen Code)</span>
                          {Boolean(findIdeEntry(ideServers, liveEditing.name)) && (
                            <CheckCircle2Icon className="size-3.5 text-emerald-500" />
                          )}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          ซิงก์ลง <code>qwen-code/settings.json</code> เพื่อใช้ใน IDE ร่วมกัน
                        </div>
                      </div>
                      <Switch
                        checked={Boolean(findIdeEntry(ideServers, liveEditing.name))}
                        disabled={!ideApiOk}
                        onCheckedChange={() => void toggleIdeForServer(liveEditing)}
                      />
                    </div>
                  </div>

                  {/* ARTEX Agent Visibility */}
                  <div className="space-y-2.5 rounded-lg border p-3.5">
                    <div>
                      <div className="text-sm font-medium">ARTEX Agent Visibility</div>
                      <div className="text-xs text-muted-foreground">
                        เลือก Agent ที่อนุญาตให้เห็นและเรียกใช้ Tool จาก MCP Server นี้
                      </div>
                    </div>
                    <div className="grid grid-cols-1 gap-2 pt-1 sm:grid-cols-2">
                      {agents.map((a) => (
                        <label
                          key={a.key}
                          className="flex items-center gap-2 rounded-md border px-2.5 py-2 text-xs hover:bg-muted/40"
                        >
                          <Checkbox
                            checked={(visibility[liveEditing.id] ?? []).includes(a.id)}
                            onCheckedChange={() => void toggleVisibility(liveEditing.id, a.id, a.name)}
                          />
                          <span className="truncate font-medium">{a.name}</span>
                        </label>
                      ))}
                    </div>
                  </div>

                  {/* Connection Diagnostics */}
                  {liveEditing.last_connect_err && (
                    <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-3 text-xs text-destructive">
                      <div className="font-medium">Last Connection Error</div>
                      <p className="mt-1 font-mono break-all">{liveEditing.last_connect_err}</p>
                    </div>
                  )}

                  {/* Danger Zone */}
                  <div className="flex items-center justify-between rounded-lg border border-destructive/30 p-3">
                    <div className="text-xs text-muted-foreground">ลบเซิร์ฟเวอร์นี้ออกจากทั้ง ARTEX และ IDE</div>
                    <Button
                      type="button"
                      size="sm"
                      variant="destructive"
                      onClick={() => void removeServer(liveEditing)}
                    >
                      <Trash2Icon className="size-3.5" />
                      <span>Delete</span>
                    </Button>
                  </div>
                </TabsContent>

                <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                  {renderConfigForm()}
                  <div className="flex gap-2 pb-6">
                    <Button onClick={() => void saveForm()} disabled={saving}>
                      {saving && <Loader2Icon className="size-3.5 animate-spin" />}
                      <span>Save Changes</span>
                    </Button>
                  </div>
                </TabsContent>

                <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto py-4">
                  <div className="mb-3 flex items-center justify-between">
                    <span className="text-xs text-muted-foreground">{tools.length} discovered tools</span>
                    <Button size="sm" variant="outline" disabled={refreshingTools} onClick={() => void refreshTools()}>
                      <RefreshCwIcon className={cn("size-3.5", refreshingTools && "animate-spin")} />
                      <span>Refresh Tools</span>
                    </Button>
                  </div>
                  {toolsLoading ? (
                    <p className="text-xs text-muted-foreground">Loading tools…</p>
                  ) : tools.length === 0 ? (
                    <p className="text-xs text-muted-foreground">
                      ยังไม่มีรายการ tools — กด Refresh Tools เพื่อเชื่อมต่อและดึงรายการใหม่
                    </p>
                  ) : (
                    <div className="divide-y rounded-lg border">
                      {tools.map((t) => (
                        <div key={t.name} className="p-2.5">
                          <code className="font-mono text-xs font-medium">{t.name}</code>
                          {t.description && (
                            <p className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground">{t.description}</p>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </TabsContent>
              </Tabs>
            </>
          ) : (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle>Add Unified MCP Server</SheetTitle>
                <SheetDescription>
                  ตั้งค่าครั้งเดียว ซิงก์ใช้งานได้ทั้ง ARTEX Agents และ IDE (Qwen Code)
                </SheetDescription>
              </SheetHeader>
              <div className="min-h-0 flex-1 overflow-y-auto px-5">
                {renderConfigForm()}
                <div className="pb-6">
                  <Button onClick={() => void saveForm()} disabled={saving}>
                    {saving ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlusIcon className="size-3.5" />}
                    <span>Add MCP Server</span>
                  </Button>
                </div>
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
