"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  BotIcon,
  Code2Icon,
  Loader2Icon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  SparklesIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";

import { AgentEditor } from "@/components/agent-editor";
import { Markdown } from "@/components/markdown";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Agent } from "@/lib/types";
import { cn } from "@/lib/utils";

type AgentFilter = "all" | "artex_builtin" | "artex_custom" | "ide";

interface IdeSubagent {
  filename: string;
  name: string;
  description: string;
  model: string;
  content: string;
  body: string;
}

function CreateAgentDialog({ onCreated }: { onCreated: (key: string) => void }) {
  const [open, setOpen] = React.useState(false);
  const [key, setKey] = React.useState("");
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  async function create() {
    setBusy(true);
    try {
      const a = await api.createAgent(key.trim(), name.trim(), description.trim());
      toast.success(`สร้าง Agent "${a.name}" แล้ว`);
      setOpen(false);
      setKey("");
      setName("");
      setDescription("");
      onCreated(a.key);
    } catch (e) {
      toast.error("Create failed: " + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const keyOk = /^[a-z][a-z0-9_]*$/.test(key.trim());
  const canCreate = keyOk && name.trim().length > 0 && !busy;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm">
          <PlusIcon className="size-3.5" />
          <span>Create Agent</span>
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Create custom ARTEX agent</DialogTitle>
          <DialogDescription>
            สร้าง Agent ใหม่แล้วตั้งค่า Prompt, Model, MCP, Skills และ Tools ในแถบด้านขวาได้ทันที
          </DialogDescription>
        </DialogHeader>
        <div className="grid gap-4 py-2">
          <div className="grid gap-1.5">
            <Label htmlFor="agent-key">Key</Label>
            <Input
              id="agent-key"
              placeholder="e.g. research_helper"
              value={key}
              onChange={(e) => setKey(e.target.value)}
              className="font-mono"
            />
            {key.length > 0 && !keyOk && (
              <span className="text-destructive text-xs">
                Must start with a lowercase letter; only lowercase letters/digits/underscores
              </span>
            )}
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="agent-name">Name</Label>
            <Input
              id="agent-name"
              placeholder="e.g. Research assistant"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="agent-desc">Description</Label>
            <Textarea
              id="agent-desc"
              placeholder="One line on what this agent does"
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
        </div>
        <DialogFooter>
          <Button onClick={() => void create()} disabled={!canCreate}>
            Create
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export default function AgentsPage() {
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [ideAgents, setIdeAgents] = React.useState<IdeSubagent[]>([]);
  const [loading, setLoading] = React.useState(true);

  const [search, setSearch] = React.useState("");
  const [filter, setFilter] = React.useState<AgentFilter>("all");

  // Right-side Sheet drawer state
  const [editKey, setEditKey] = React.useState<string | null>(null);
  const [selectedIde, setSelectedIde] = React.useState<IdeSubagent | null>(null);
  const [ideTab, setIdeTab] = React.useState<"preview" | "edit">("preview");
  const [ideDraft, setIdeDraft] = React.useState("");
  const [savingIde, setSavingIde] = React.useState(false);

  const reload = React.useCallback(async () => {
    setLoading(true);
    try {
      const [artexList, ideRes] = await Promise.all([
        api.agents().catch(() => [] as Agent[]),
        fetch("/model-studio-api/ide-agents", { cache: "no-store" })
          .then((r) => (r.ok ? r.json() : null))
          .catch(() => null),
      ]);
      setAgents(artexList);
      if (ideRes?.ok && Array.isArray(ideRes.agents)) {
        setIdeAgents(ideRes.agents as IdeSubagent[]);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void reload();
  }, [reload]);

  const editing = agents.find((a) => a.key === editKey) ?? null;

  function openIdeAgent(a: IdeSubagent) {
    setEditKey(null);
    setSelectedIde(a);
    setIdeDraft(a.content);
    setIdeTab("preview");
  }

  async function saveIdeAgent() {
    if (!selectedIde) return;
    setSavingIde(true);
    try {
      const r = await fetch("/model-studio-api/ide-agents/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: selectedIde.filename, content: ideDraft }),
      });
      const out = (await r.json()) as { ok?: boolean; error?: string; live_pushed?: boolean };
      if (!r.ok || !out.ok) throw new Error(out.error || `HTTP ${r.status}`);
      toast.success(
        out.live_pushed
          ? `บันทึก IDE Subagent "${selectedIde.name}" และซิงก์เข้า container แล้ว`
          : `บันทึกไฟล์ ${selectedIde.filename} แล้ว`,
      );
      await reload();
      setSelectedIde((prev) => (prev ? { ...prev, content: ideDraft, body: ideDraft } : null));
      setIdeTab("preview");
    } catch (e) {
      toast.error("Save failed: " + (e as Error).message);
    } finally {
      setSavingIde(false);
    }
  }

  async function deleteArtexAgent(a: Agent) {
    try {
      await api.deleteAgent(a.key);
      toast.success(`ลบ Agent "${a.name}" แล้ว`);
      setEditKey(null);
      await reload();
    } catch (e) {
      toast.error("Delete failed: " + (e as Error).message);
    }
  }

  const qLow = search.trim().toLowerCase();

  const filteredArtex = React.useMemo(() => {
    if (filter === "ide") return [];
    return agents.filter((a) => {
      if (filter === "artex_builtin" && !a.builtin) return false;
      if (filter === "artex_custom" && a.builtin) return false;
      if (!qLow) return true;
      return (
        a.name.toLowerCase().includes(qLow) ||
        a.key.toLowerCase().includes(qLow) ||
        (a.description || "").toLowerCase().includes(qLow)
      );
    });
  }, [agents, filter, qLow]);

  const filteredIde = React.useMemo(() => {
    if (filter === "artex_builtin" || filter === "artex_custom") return [];
    return ideAgents.filter((a) => {
      if (!qLow) return true;
      return (
        a.name.toLowerCase().includes(qLow) ||
        a.filename.toLowerCase().includes(qLow) ||
        (a.description || "").toLowerCase().includes(qLow) ||
        (a.model || "").toLowerCase().includes(qLow)
      );
    });
  }, [ideAgents, filter, qLow]);

  return (
    <div className="flex flex-1 flex-col gap-4">
      {/* IDE-Plugins-Style Clean Search & Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-60">
          <div className="relative w-full max-w-xs">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search agents…"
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
                { id: "all", label: `All (${agents.length + ideAgents.length})` },
                { id: "artex_builtin", label: "ARTEX Core" },
                { id: "artex_custom", label: "Custom" },
                { id: "ide", label: `IDE (${ideAgents.length})` },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setFilter(f.id)}
                className={cn(
                  "rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors",
                  filter === f.id
                    ? "bg-background text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          <CreateAgentDialog
            onCreated={(key) => {
              void reload();
              setEditKey(key);
            }}
          />
          <Button type="button" size="icon-sm" variant="ghost" onClick={() => void reload()} title="Refresh">
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>
      </div>

      {/* Clean IDE-Plugins-Style Icon Tile Grid */}
      {filteredArtex.length === 0 && filteredIde.length === 0 ? (
        <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed py-14 text-center">
          <BotIcon className="size-8 text-muted-foreground/50" />
          <p className="text-sm font-medium">No agents found</p>
          <p className="text-xs text-muted-foreground">
            คลิกที่ไอคอนการ์ดของ Agent เพื่อเปิดแถบตั้งค่าด้านขวา
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {filteredArtex.map((a) => (
            <Card
              key={a.key}
              role="button"
              tabIndex={0}
              onClick={() => {
                setSelectedIde(null);
                setEditKey(a.key);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  setSelectedIde(null);
                  setEditKey(a.key);
                }
              }}
              className="min-w-0 cursor-pointer py-3.5 transition-colors hover:border-primary/50 hover:bg-accent/30 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
            >
              <CardHeader className="block px-4 py-0">
                <div className="flex items-start gap-3">
                  <div
                    className={cn(
                      "flex size-10 shrink-0 items-center justify-center rounded-lg",
                      a.enabled ? "bg-muted text-foreground" : "bg-muted/50 text-muted-foreground",
                    )}
                  >
                    <BotIcon className="size-5" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex min-w-0 items-center justify-between gap-2">
                      <CardTitle className="min-w-0 flex-1 truncate text-sm font-medium">
                        {a.name}
                      </CardTitle>
                      <div className="flex shrink-0 items-center gap-1">
                        {!a.enabled && (
                          <Badge variant="outline" className="px-1.5 py-0 text-[10px] text-destructive">
                            Off
                          </Badge>
                        )}
                        <Badge variant={a.builtin ? "secondary" : "outline"} className="px-1.5 py-0 text-[10px]">
                          {a.builtin ? "ARTEX" : "Custom"}
                        </Badge>
                      </div>
                    </div>
                    <CardDescription className="mt-1 truncate text-xs">
                      {a.description || a.key}
                    </CardDescription>
                    <div className="mt-1.5 flex items-center gap-2 text-[10px] text-muted-foreground">
                      <span>MCP {a.mcp_count ?? 0}</span>
                      <span>·</span>
                      <span>Skills {a.skill_count ?? 0}</span>
                      <span>·</span>
                      <span>Tools {a.tool_count ?? 0}</span>
                    </div>
                  </div>
                </div>
              </CardHeader>
            </Card>
          ))}

          {filteredIde.map((a) => (
            <Card
              key={`ide-${a.filename}`}
              role="button"
              tabIndex={0}
              onClick={() => openIdeAgent(a)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  openIdeAgent(a);
                }
              }}
              className="min-w-0 cursor-pointer py-3.5 transition-colors hover:border-primary/50 hover:bg-accent/30 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
            >
              <CardHeader className="block px-4 py-0">
                <div className="flex items-start gap-3">
                  <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
                    <SparklesIcon className="size-5" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex min-w-0 items-center justify-between gap-2">
                      <CardTitle className="min-w-0 flex-1 truncate text-sm font-medium">
                        {a.name}
                      </CardTitle>
                      <Badge variant="outline" className="shrink-0 gap-1 px-1.5 py-0 text-[10px]">
                        <Code2Icon className="size-2.5" />
                        IDE
                      </Badge>
                    </div>
                    <CardDescription className="mt-1 truncate text-xs">
                      {a.description || a.filename}
                    </CardDescription>
                    <div className="mt-1.5 flex items-center gap-2 font-mono text-[10px] text-muted-foreground">
                      <span>{a.model ? `model: ${a.model}` : a.filename}</span>
                    </div>
                  </div>
                </div>
              </CardHeader>
            </Card>
          ))}
        </div>
      )}

      {/* Right-Side Sidebar (Sheet) for ARTEX Agent */}
      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditKey(null)}>
        <SheetContent
          side="right"
          className="flex flex-col gap-0 p-0 data-[side=right]:w-[48vw] data-[side=right]:sm:max-w-[48vw]"
        >
          {editing && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <div className="flex items-center justify-between gap-2 pr-6">
                  <SheetTitle className="flex items-center gap-2">
                    <BotIcon className="size-4 text-muted-foreground" />
                    <span>{editing.name}</span>
                    <span className="font-mono text-xs font-normal text-muted-foreground">{editing.key}</span>
                    <Badge variant={editing.builtin ? "secondary" : "outline"} className="px-1.5 py-0 text-[10px]">
                      {editing.builtin ? "ARTEX Built-in" : "Custom"}
                    </Badge>
                  </SheetTitle>
                  {!editing.builtin && (
                    <AlertDialog>
                      <AlertDialogTrigger asChild>
                        <Button variant="ghost" size="sm" className="h-7 text-destructive hover:text-destructive">
                          <Trash2Icon className="size-3.5" />
                          <span>Delete</span>
                        </Button>
                      </AlertDialogTrigger>
                      <AlertDialogContent>
                        <AlertDialogHeader>
                          <AlertDialogTitle>Delete agent "{editing.name}"?</AlertDialogTitle>
                          <AlertDialogDescription>
                            This also deletes its prompt, variables, visibility and tool bindings.
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <AlertDialogFooter>
                          <AlertDialogCancel>Cancel</AlertDialogCancel>
                          <AlertDialogAction onClick={() => void deleteArtexAgent(editing)}>Delete</AlertDialogAction>
                        </AlertDialogFooter>
                      </AlertDialogContent>
                    </AlertDialog>
                  )}
                </div>
                <SheetDescription>
                  {editing.description || "Prompt, model, MCP visibility, skills and tool bindings"}
                </SheetDescription>
              </SheetHeader>
              <AgentEditor agentKey={editing.key} onSaved={() => void reload()} />
            </>
          )}
        </SheetContent>
      </Sheet>

      {/* Right-Side Sidebar (Sheet) for IDE Subagent */}
      <Sheet open={!!selectedIde} onOpenChange={(o) => !o && setSelectedIde(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-xl">
          {selectedIde && (
            <>
              <SheetHeader className="border-b px-5 py-4">
                <SheetTitle className="flex items-center gap-2">
                  <SparklesIcon className="size-4 text-primary" />
                  <span>{selectedIde.name}</span>
                  <Badge variant="outline" className="text-[10px]">
                    IDE Subagent
                  </Badge>
                </SheetTitle>
                <SheetDescription className="font-mono text-xs">
                  pipeline/qwen-code/agents/{selectedIde.filename}
                  {selectedIde.model ? ` · model: ${selectedIde.model}` : ""}
                </SheetDescription>
              </SheetHeader>

              <Tabs
                value={ideTab}
                onValueChange={(v) => setIdeTab(v as "preview" | "edit")}
                className="flex min-h-0 flex-1 flex-col px-5 pt-3"
              >
                <TabsList className="w-full">
                  <TabsTrigger value="preview" className="flex-1 text-xs">
                    Instructions
                  </TabsTrigger>
                  <TabsTrigger value="edit" className="flex-1 text-xs">
                    Edit Markdown
                  </TabsTrigger>
                </TabsList>

                <TabsContent value="preview" className="min-h-0 flex-1 overflow-y-auto py-4">
                  {selectedIde.description && (
                    <p className="mb-3 rounded-lg border bg-muted/30 p-3 text-xs text-muted-foreground">
                      {selectedIde.description}
                    </p>
                  )}
                  <div className="prose-sm max-w-none text-xs">
                    <Markdown text={selectedIde.body || selectedIde.content} />
                  </div>
                </TabsContent>

                <TabsContent value="edit" className="flex min-h-0 flex-1 flex-col gap-3 py-4">
                  <Textarea
                    value={ideDraft}
                    onChange={(e) => setIdeDraft(e.target.value)}
                    className="min-h-[340px] flex-1 font-mono text-xs"
                  />
                  <div className="flex justify-end gap-2 pb-2">
                    <Button variant="outline" size="sm" onClick={() => setIdeTab("preview")}>
                      Cancel
                    </Button>
                    <Button size="sm" disabled={savingIde} onClick={() => void saveIdeAgent()}>
                      {savingIde && <Loader2Icon className="size-3.5 animate-spin" />}
                      <span>Save & Push to IDE</span>
                    </Button>
                  </div>
                </TabsContent>
              </Tabs>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
